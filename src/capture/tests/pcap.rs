// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::capture::pcap::{LinkType, Reader};

fn read_all(bytes: &[u8]) -> (LinkType, Vec<(Duration, Vec<u8>)>) {
    let mut reader = Reader::new(bytes).unwrap();
    let mut out = Vec::new();
    while let Some(p) = reader.next_packet().unwrap() {
        out.push((p.ts, p.data));
    }
    (reader.linktype(), out)
}

#[test]
fn reads_records_of_every_classic_pcap_flavour() {
    let packets = vec![
        (Duration::new(1_700_000_000, 123_456_000), vec![1, 2, 3]),
        (Duration::new(1_700_000_001, 0), vec![4]),
    ];
    for (magic, big) in [
        (MAGIC_US, false),
        (MAGIC_US, true),
        (MAGIC_NS, false),
        (MAGIC_NS, true),
    ] {
        let (lt, got) = read_all(&pcap_bytes(magic, big, 1, &packets));
        assert_eq!(lt, LinkType::Ethernet, "magic {magic:#x} big={big}");
        assert_eq!(got, packets, "magic {magic:#x} big={big}");
    }
}

#[test]
fn nanosecond_captures_keep_their_resolution() {
    let packets = vec![(Duration::new(5, 1), vec![0])];
    let (_, got) = read_all(&pcap_bytes(MAGIC_NS, false, 1, &packets));
    assert_eq!(got[0].0, Duration::new(5, 1));
}

#[test]
fn pcapng_is_refused_with_a_conversion_hint() {
    // Section Header Block type, then length and byte-order magic.
    let ng = [
        0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
    ];
    let err = Reader::new(&ng[..]).unwrap_err().to_string();
    assert!(err.contains("pcapng"), "{err}");
    assert!(err.contains("editcap -F pcap"), "{err}");
}

#[test]
fn unknown_magic_and_short_headers_are_refused() {
    let err = Reader::new(&[0u8; 24][..]).unwrap_err().to_string();
    assert!(err.contains("not a pcap"), "{err}");
    let err = Reader::new(&[0xd4, 0xc3, 0xb2][..])
        .unwrap_err()
        .to_string();
    assert!(err.contains("header"), "{err}");
}

#[test]
fn unsupported_link_types_are_refused_by_number() {
    // 105: IEEE 802.11 without radiotap.
    let err = Reader::new(&pcap_le(105, &[])[..]).unwrap_err().to_string();
    assert!(err.contains("105"), "{err}");
    assert!(err.contains("unsupported"), "{err}");
}

#[test]
fn every_supported_link_type_is_recognised() {
    for (code, lt) in [
        (0, LinkType::Null),
        (1, LinkType::Ethernet),
        (12, LinkType::Raw),
        (14, LinkType::Raw),
        (101, LinkType::Raw),
        (113, LinkType::LinuxSll),
        (228, LinkType::Ipv4),
        (229, LinkType::Ipv6),
        (276, LinkType::LinuxSll2),
    ] {
        assert_eq!(read_all(&pcap_le(code, &[])).0, lt, "linktype {code}");
    }
}

#[test]
fn a_record_cut_short_at_the_end_reads_as_end_of_capture() {
    // A capture still being written (or cut by `head -c`) ends mid-record:
    // the whole records before it still replay.
    let mut bytes = pcap_le(1, &[(Duration::from_secs(1), vec![9; 8])]);
    bytes.extend(pcap_le(1, &[(Duration::from_secs(2), vec![7; 8])])[24..30].to_vec());
    let mut reader = Reader::new(&bytes[..]).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().data, vec![9; 8]);
    assert!(reader.next_packet().unwrap().is_none());
    assert!(reader.truncated());
}

#[test]
fn a_record_longer_than_any_frame_is_an_error() {
    let mut bytes = pcap_le(1, &[]);
    bytes.extend(1u32.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(u32::MAX.to_le_bytes());
    bytes.extend(u32::MAX.to_le_bytes());
    let mut reader = Reader::new(&bytes[..]).unwrap();
    let err = reader.next_packet().unwrap_err().to_string();
    assert!(err.contains("record length"), "{err}");
}

#[test]
fn the_link_type_is_the_low_16_bits_of_its_word() {
    // Bits 28-31 carry the FCS length (here 4 bytes of FCS, F bit set).
    let (lt, _) = read_all(&pcap_le(0x2400_0001, &[]));
    assert_eq!(lt, LinkType::Ethernet);
    assert_eq!(
        Reader::new(&pcap_le(0x2400_0001, &[])[..])
            .unwrap()
            .linktype_code(),
        1
    );
}

#[test]
fn link_types_are_named_as_libpcap_names_them() {
    for (lt, name) in [
        (LinkType::Null, "NULL"),
        (LinkType::Ethernet, "ETHERNET"),
        (LinkType::Raw, "RAW"),
        (LinkType::LinuxSll, "LINUX_SLL"),
        (LinkType::LinuxSll2, "LINUX_SLL2"),
        (LinkType::Ipv4, "IPV4"),
        (LinkType::Ipv6, "IPV6"),
    ] {
        assert_eq!(lt.name(), name);
    }
}

#[test]
fn a_frame_cut_short_at_the_end_reads_as_end_of_capture() {
    let mut bytes = pcap_le(1, &[(Duration::from_secs(1), vec![9; 8])]);
    bytes.truncate(bytes.len() - 3);
    let mut reader = Reader::new(&bytes[..]).unwrap();
    assert!(reader.next_packet().unwrap().is_none());
    assert!(reader.truncated());
}

/// Interrupts every other read, then fails once the bytes run out.
struct Flaky {
    bytes: std::io::Cursor<Vec<u8>>,
    interrupt: bool,
}

impl std::io::Read for Flaky {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        match self.bytes.read(buf)? {
            0 => Err(std::io::Error::other("device gone")),
            n => Ok(n),
        }
    }
}

#[test]
fn interrupted_reads_are_retried_and_errors_are_reported() {
    let bytes = pcap_le(1, &[(Duration::from_secs(1), vec![9; 8])]);
    let mut reader = Reader::new(Flaky {
        bytes: std::io::Cursor::new(bytes),
        interrupt: false,
    })
    .unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().data, vec![9; 8]);
    let err = format!("{:#}", reader.next_packet().unwrap_err());
    assert!(err.contains("device gone"), "{err}");
}
