// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::capture::frame::{extract, Frame};
use crate::capture::pcap::LinkType;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

const PAYLOAD: &[u8] = b"dns payload";
const V6_SRC: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42);
const V6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

fn mdns(frame: Frame<'_>) -> (SocketAddr, IpAddr, Option<u32>, Vec<u8>) {
    match frame {
        Frame::Mdns(d) => (d.source, d.dst, d.ifindex, d.payload.to_vec()),
        other => panic!("expected an mDNS datagram, got {other:?}"),
    }
}

#[test]
fn ethernet_ipv4_mdns_yields_addresses_and_payload() {
    let frame = eth_v4_mdns([192, 168, 1, 7], PAYLOAD);
    let (src, dst, idx, payload) = mdns(extract(LinkType::Ethernet, &frame));
    assert_eq!(src, "192.168.1.7:5353".parse().unwrap());
    assert_eq!(dst, "224.0.0.251".parse::<IpAddr>().unwrap());
    assert_eq!(idx, None);
    assert_eq!(payload, PAYLOAD);
}

#[test]
fn ethernet_ipv6_mdns_skips_extension_headers() {
    // Hop-by-hop options (MLD reports carry one): 8 bytes, next = UDP.
    let mut body = vec![17, 0, 5, 2, 0, 0, 1, 0];
    body.extend(udp(MDNS_PORT, MDNS_PORT, PAYLOAD));
    let frame = ethernet(0x86dd, &ipv6(V6_SRC, V6_GROUP, 0, &body));
    let (src, dst, _, payload) = mdns(extract(LinkType::Ethernet, &frame));
    assert_eq!(src, SocketAddr::new(IpAddr::V6(V6_SRC), 5353));
    assert_eq!(dst, IpAddr::V6(V6_GROUP));
    assert_eq!(payload, PAYLOAD);
}

#[test]
fn vlan_tags_are_skipped() {
    let inner = ipv4(
        [10, 0, 0, 1],
        [224, 0, 0, 251],
        17,
        &udp(MDNS_PORT, MDNS_PORT, PAYLOAD),
    );
    // 802.1ad outer tag, then 802.1Q inner tag, then IPv4.
    let mut tagged = vec![0x00, 0x0a, 0x81, 0x00, 0x00, 0x14, 0x08, 0x00];
    tagged.extend(&inner);
    let frame = ethernet(0x88a8, &tagged);
    assert_eq!(mdns(extract(LinkType::Ethernet, &frame)).3, PAYLOAD);
}

#[test]
fn linux_cooked_captures_are_read_and_v2_names_the_interface() {
    let ip = ipv4(
        [10, 0, 0, 1],
        [224, 0, 0, 251],
        17,
        &udp(MDNS_PORT, MDNS_PORT, PAYLOAD),
    );
    // SLL v1: packet type, ARPHRD, address length, 8 address bytes,
    // protocol.
    let mut sll = vec![0, 2, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x08, 0x00];
    sll.extend(&ip);
    let (_, _, idx, payload) = mdns(extract(LinkType::LinuxSll, &sll));
    assert_eq!((idx, payload.as_slice()), (None, PAYLOAD));
    // SLL v2: protocol, reserved, interface index, ARPHRD, packet type,
    // address length, 8 address bytes.
    let mut sll2 = vec![0x08, 0x00, 0, 0, 0, 0, 0, 7, 0, 1, 2, 6];
    sll2.extend([2, 0, 0, 0, 0, 1, 0, 0]);
    sll2.extend(&ip);
    let (_, _, idx, payload) = mdns(extract(LinkType::LinuxSll2, &sll2));
    assert_eq!((idx, payload.as_slice()), (Some(7), PAYLOAD));
}

#[test]
fn raw_and_loopback_link_types_carry_bare_ip() {
    let v4 = ipv4(
        [10, 0, 0, 1],
        [224, 0, 0, 251],
        17,
        &udp(MDNS_PORT, MDNS_PORT, PAYLOAD),
    );
    let v6 = ipv6(V6_SRC, V6_GROUP, 17, &udp(MDNS_PORT, MDNS_PORT, PAYLOAD));
    assert_eq!(mdns(extract(LinkType::Raw, &v4)).3, PAYLOAD);
    assert_eq!(mdns(extract(LinkType::Raw, &v6)).3, PAYLOAD);
    assert_eq!(mdns(extract(LinkType::Ipv4, &v4)).3, PAYLOAD);
    assert_eq!(mdns(extract(LinkType::Ipv6, &v6)).3, PAYLOAD);
    // BSD loopback: host-order family 2 (inet) or 30 (macOS inet6).
    let mut null4 = 2u32.to_le_bytes().to_vec();
    null4.extend(&v4);
    assert_eq!(mdns(extract(LinkType::Null, &null4)).3, PAYLOAD);
    let mut null6 = 30u32.to_be_bytes().to_vec();
    null6.extend(&v6);
    assert_eq!(mdns(extract(LinkType::Null, &null6)).3, PAYLOAD);
}

#[test]
fn traffic_not_sent_to_the_mdns_port_is_other() {
    // ARP, TCP, UDP to another port, and a reply from 5353 to an
    // ephemeral port (a legacy unicast answer mex's socket never hears).
    let arp = ethernet(0x0806, &[0; 28]);
    let tcp = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, &[0; 20]));
    let ssdp = ethernet(
        0x0800,
        &ipv4(
            [10, 0, 0, 1],
            [239, 255, 255, 250],
            17,
            &udp(1900, 1900, PAYLOAD),
        ),
    );
    let legacy = ethernet(
        0x0800,
        &ipv4(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            17,
            &udp(MDNS_PORT, 40000, PAYLOAD),
        ),
    );
    for frame in [arp, tcp, ssdp, legacy] {
        assert!(matches!(extract(LinkType::Ethernet, &frame), Frame::Other));
    }
}

#[test]
fn fragments_are_other_not_malformed() {
    // More-fragments set: mex reassembles nothing.
    let mut ip = ipv4(
        [10, 0, 0, 1],
        [224, 0, 0, 251],
        17,
        &udp(MDNS_PORT, MDNS_PORT, PAYLOAD),
    );
    ip[6] = 0x20;
    assert!(matches!(extract(LinkType::Raw, &ip), Frame::Other));
    // IPv6 fragment header.
    let mut body = vec![17, 0, 0, 1, 0, 0, 0, 1];
    body.extend(udp(MDNS_PORT, MDNS_PORT, PAYLOAD));
    let ip6 = ipv6(V6_SRC, V6_GROUP, 44, &body);
    assert!(matches!(extract(LinkType::Raw, &ip6), Frame::Other));
}

#[test]
fn an_mdns_datagram_cut_short_is_malformed() {
    // The snaplen cut the payload: the UDP length claims more than the
    // capture holds.
    let mut frame = eth_v4_mdns([10, 0, 0, 1], PAYLOAD);
    frame.truncate(frame.len() - 3);
    assert!(matches!(
        extract(LinkType::Ethernet, &frame),
        Frame::Malformed
    ));
}

#[test]
fn headers_cut_short_are_other() {
    let frame = eth_v4_mdns([10, 0, 0, 1], PAYLOAD);
    for len in [0, 10, 14, 20, 33] {
        assert!(
            matches!(extract(LinkType::Ethernet, &frame[..len]), Frame::Other),
            "cut at {len}"
        );
    }
}

#[test]
fn ethernet_padding_past_the_ip_length_is_dropped() {
    // Short frames are padded to 60 bytes: the IP total length bounds
    // the payload, not the frame.
    let mut frame = eth_v4_mdns([10, 0, 0, 1], b"q");
    frame.extend([0; 20]);
    assert_eq!(mdns(extract(LinkType::Ethernet, &frame)).3, b"q");
}
