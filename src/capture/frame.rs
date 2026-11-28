// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Link-layer frame to mDNS datagram: just enough of the link, IP and
//! UDP headers to find a datagram sent to port 5353, its addresses, and
//! (Linux cooked v2) the interface it was captured on. Nothing is
//! dissected past that; fragments are not reassembled (a first fragment
//! to 5353 reads as malformed).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::pcap::LinkType;

const MDNS_PORT: u16 = 5353;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
/// 802.1Q, 802.1ad and the pre-standard QinQ tag: each 4 bytes, the
/// last 2 the next ethertype.
const VLAN_TAGS: [u16; 3] = [0x8100, 0x88a8, 0x9100];
const PROTO_UDP: u8 = 17;
/// IPv6 extension headers walked over: hop-by-hop, routing, destination
/// options.
const IPV6_EXT: [u8; 3] = [0, 43, 60];
/// The IPv6 Authentication Header, sized in 4-byte words.
const IPV6_AUTH: u8 = 51;
/// The IPv6 fragment header: always 8 bytes.
const IPV6_FRAGMENT: u8 = 44;

/// A UDP datagram sent to the mDNS port.
#[derive(Debug)]
pub struct Datagram<'a> {
    pub source: SocketAddr,
    pub dst: IpAddr,
    /// The capturing interface's index, when the link layer names it
    /// (Linux cooked v2).
    pub ifindex: Option<u32>,
    pub payload: &'a [u8],
}

#[derive(Debug)]
pub enum Frame<'a> {
    Mdns(Datagram<'a>),
    /// Sent to the mDNS port, but unreadable: cut short (the UDP length
    /// claims more than the capture holds) or the first fragment of a
    /// message mex does not reassemble. Carries the sender.
    Malformed(SocketAddr),
    /// Anything else: not IP, not UDP, another port, a later fragment,
    /// or headers cut short before the port could be read.
    Other,
}

/// A UDP segment and the IP header facts around it.
struct Segment<'a> {
    src: IpAddr,
    dst: IpAddr,
    udp: &'a [u8],
    /// The first fragment of a fragmented packet: the UDP header is
    /// there, the rest of the datagram is not.
    fragment: bool,
}

pub fn extract(linktype: LinkType, data: &[u8]) -> Frame<'_> {
    let (ip, ifindex) = match linktype {
        LinkType::Ethernet => match data.get(12..14) {
            Some(t) => (
                ethertype_payload(u16::from_be_bytes([t[0], t[1]]), &data[14..]),
                None,
            ),
            None => (None, None),
        },
        LinkType::LinuxSll => match data.get(14..16) {
            Some(t) => (
                ethertype_payload(u16::from_be_bytes([t[0], t[1]]), &data[16..]),
                None,
            ),
            None => (None, None),
        },
        LinkType::LinuxSll2 => match (data.get(0..2), data.get(4..8), data.get(20..)) {
            (Some(t), Some(i), Some(rest)) => (
                ethertype_payload(u16::from_be_bytes([t[0], t[1]]), rest),
                Some(u32::from_be_bytes([i[0], i[1], i[2], i[3]])),
            ),
            _ => (None, None),
        },
        // The family word is host order, of whatever host captured it;
        // the IP version nibble says the same and has no byte order.
        LinkType::Null => (data.get(4..), None),
        LinkType::Raw | LinkType::Ipv4 | LinkType::Ipv6 => (Some(data), None),
    };
    match ip {
        Some(ip) => ip_datagram(ip, ifindex),
        None => Frame::Other,
    }
}

/// The IP packet behind an ethertype, past any VLAN tags.
fn ethertype_payload(mut ethertype: u16, mut rest: &[u8]) -> Option<&[u8]> {
    while VLAN_TAGS.contains(&ethertype) {
        let next = rest.get(2..4)?;
        ethertype = u16::from_be_bytes([next[0], next[1]]);
        rest = &rest[4..];
    }
    matches!(ethertype, ETHERTYPE_IPV4 | ETHERTYPE_IPV6).then_some(rest)
}

fn ip_datagram(ip: &[u8], ifindex: Option<u32>) -> Frame<'_> {
    let parsed = match ip.first().map(|b| b >> 4) {
        Some(4) => ipv4_udp(ip),
        Some(6) => ipv6_udp(ip),
        _ => None,
    };
    let Some(segment) = parsed else {
        return Frame::Other;
    };
    let Some(header) = segment.udp.get(..8) else {
        return Frame::Other;
    };
    let sport = u16::from_be_bytes([header[0], header[1]]);
    let dport = u16::from_be_bytes([header[2], header[3]]);
    // mex's socket listens on 5353: only datagrams sent to it are what
    // live capture would have heard.
    if dport != MDNS_PORT {
        return Frame::Other;
    }
    let source = SocketAddr::new(segment.src, sport);
    if segment.fragment {
        return Frame::Malformed(source);
    }
    let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    match segment.udp.get(8..len.max(8)) {
        Some(payload) if len >= 8 => Frame::Mdns(Datagram {
            source,
            dst: segment.dst,
            ifindex,
            payload,
        }),
        _ => Frame::Malformed(source),
    }
}

/// The UDP segment of an IPv4 packet, bounded by its total length
/// (Ethernet pads short frames). Later fragments carry no UDP header and
/// read as none.
fn ipv4_udp(ip: &[u8]) -> Option<Segment<'_>> {
    let header = ip.get(..20)?;
    let ihl = usize::from(header[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let more_fragments = header[6] & 0x20 != 0;
    let offset = u16::from_be_bytes([header[6] & 0x1f, header[7]]);
    if header[9] != PROTO_UDP || offset != 0 || ihl < 20 {
        return None;
    }
    let src = Ipv4Addr::new(header[12], header[13], header[14], header[15]);
    let dst = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
    Some(Segment {
        src: src.into(),
        dst: dst.into(),
        udp: ip.get(ihl..total.min(ip.len()))?,
        fragment: more_fragments,
    })
}

/// The UDP segment of an IPv6 packet, past the extension headers that
/// may precede UDP, bounded by its payload length. A fragment header
/// yields the first fragment's UDP header (or, for an atomic fragment,
/// the whole datagram); later fragments none.
fn ipv6_udp(ip: &[u8]) -> Option<Segment<'_>> {
    let header = ip.get(..40)?;
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let mut next = header[6];
    let octets = |at: usize| -> [u8; 16] {
        let mut o = [0u8; 16];
        o.copy_from_slice(&header[at..at + 16]);
        o
    };
    let src = Ipv6Addr::from(octets(8));
    let dst = Ipv6Addr::from(octets(24));
    let end = (40 + payload_len).min(ip.len());
    let mut body = ip.get(40..end)?;
    let mut fragment = false;
    let mut seen_fragment_header = false;
    loop {
        if IPV6_EXT.contains(&next) {
            let ext = body.get(..2)?;
            let len = (usize::from(ext[1]) + 1) * 8;
            next = ext[0];
            body = body.get(len..)?;
        } else if next == IPV6_AUTH {
            // Its length counts 4-byte words, minus 2 (RFC 4302 §2.2).
            let ext = body.get(..2)?;
            let len = (usize::from(ext[1]) + 2) * 4;
            next = ext[0];
            body = body.get(len..)?;
        } else if next == IPV6_FRAGMENT && !seen_fragment_header {
            let ext = body.get(..8)?;
            let word = u16::from_be_bytes([ext[2], ext[3]]);
            if word >> 3 != 0 {
                return None;
            }
            next = ext[0];
            body = &body[8..];
            // M clear at offset 0: an atomic fragment (RFC 6946), the
            // whole datagram.
            fragment = word & 1 != 0;
            seen_fragment_header = true;
        } else {
            break;
        }
    }
    (next == PROTO_UDP).then_some(Segment {
        src: src.into(),
        dst: dst.into(),
        udp: body,
        fragment,
    })
}
