// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use std::time::Duration;

mod frame;
mod pcap;
mod replay;

/// Microsecond-resolution classic pcap magic.
const MAGIC_US: u32 = 0xa1b2_c3d4;
/// Nanosecond-resolution classic pcap magic.
const MAGIC_NS: u32 = 0xa1b2_3c4d;

/// A classic pcap file: the global header, then one record per
/// `(timestamp since the epoch, frame)`. `big` writes it big-endian, as
/// a capture taken on a big-endian host reads.
fn pcap_bytes(magic: u32, big: bool, linktype: u32, packets: &[(Duration, Vec<u8>)]) -> Vec<u8> {
    let u32b = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u16b = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut out = Vec::new();
    out.extend(u32b(magic));
    out.extend(u16b(2));
    out.extend(u16b(4));
    out.extend(u32b(0)); // thiszone
    out.extend(u32b(0)); // sigfigs
    out.extend(u32b(65535)); // snaplen
    out.extend(u32b(linktype));
    for (ts, frame) in packets {
        let frac = if magic == MAGIC_NS {
            ts.subsec_nanos()
        } else {
            ts.subsec_micros()
        };
        out.extend(u32b(ts.as_secs() as u32));
        out.extend(u32b(frac));
        out.extend(u32b(frame.len() as u32));
        out.extend(u32b(frame.len() as u32));
        out.extend(frame);
    }
    out
}

fn pcap_le(linktype: u32, packets: &[(Duration, Vec<u8>)]) -> Vec<u8> {
    pcap_bytes(MAGIC_US, false, linktype, packets)
}

const MDNS_PORT: u16 = 5353;

/// A UDP datagram: header plus payload, checksum left zero.
fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(sport.to_be_bytes());
    out.extend(dport.to_be_bytes());
    out.extend(((8 + payload.len()) as u16).to_be_bytes());
    out.extend([0, 0]);
    out.extend(payload);
    out
}

/// An IPv4 packet (no options) carrying `proto`'s `body`.
fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x45, 0];
    out.extend(((20 + body.len()) as u16).to_be_bytes());
    out.extend([0, 0, 0, 0, 255, proto, 0, 0]);
    out.extend(src);
    out.extend(dst);
    out.extend(body);
    out
}

/// An IPv6 packet whose first header is `next`.
fn ipv6(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, next: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend([next, 255]);
    out.extend(src.octets());
    out.extend(dst.octets());
    out.extend(body);
    out
}

/// An Ethernet frame of `ethertype`.
fn ethernet(ethertype: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01, 0x00, 0x5e, 0, 0, 0xfb, 2, 0, 0, 0, 0, 1];
    out.extend(ethertype.to_be_bytes());
    out.extend(body);
    out
}

/// An mDNS query over IPv4 multicast, Ethernet-framed.
fn eth_v4_mdns(src: [u8; 4], payload: &[u8]) -> Vec<u8> {
    ethernet(
        0x0800,
        &ipv4(
            src,
            [224, 0, 0, 251],
            17,
            &udp(MDNS_PORT, MDNS_PORT, payload),
        ),
    )
}
