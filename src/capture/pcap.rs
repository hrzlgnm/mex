// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Classic pcap (libpcap) reader: the 24-byte global header, then
//! 16-byte record headers each followed by the captured frame. Both byte
//! orders and both timestamp resolutions (micro and nano) are read;
//! pcapng is refused with a conversion hint.

use std::io::Read;
use std::time::Duration;

use anyhow::{bail, Context, Result};

/// The largest record any libpcap writes (its maximum snaplen); a longer
/// one means the file is corrupt, not that a frame is that big.
const MAX_RECORD: u32 = 262_144;

const MAGIC_US: u32 = 0xa1b2_c3d4;
const MAGIC_NS: u32 = 0xa1b2_3c4d;
/// pcapng Section Header Block type, the first word of every pcapng file.
const PCAPNG_SHB: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// The capture's link layer (the header's LINKTYPE), the ones mex can
/// dig an IP packet out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// BSD loopback: a 4-byte host-order address family (macOS `lo0`).
    Null,
    Ethernet,
    /// Bare IPv4 or IPv6, told apart by the version nibble.
    Raw,
    /// Linux cooked capture v1 (`tcpdump -i any`).
    LinuxSll,
    /// Linux cooked capture v2, which names the interface index.
    LinuxSll2,
    Ipv4,
    Ipv6,
}

impl LinkType {
    fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => LinkType::Null,
            1 => LinkType::Ethernet,
            // DLT_RAW is 12 on most platforms and 14 on OpenBSD; pcap
            // files should carry LINKTYPE_RAW (101), but both occur.
            12 | 14 | 101 => LinkType::Raw,
            113 => LinkType::LinuxSll,
            228 => LinkType::Ipv4,
            229 => LinkType::Ipv6,
            276 => LinkType::LinuxSll2,
            _ => return None,
        })
    }

    /// The LINKTYPE name, for logs and dumps.
    pub fn name(self) -> &'static str {
        match self {
            LinkType::Null => "NULL",
            LinkType::Ethernet => "ETHERNET",
            LinkType::Raw => "RAW",
            LinkType::LinuxSll => "LINUX_SLL",
            LinkType::LinuxSll2 => "LINUX_SLL2",
            LinkType::Ipv4 => "IPV4",
            LinkType::Ipv6 => "IPV6",
        }
    }
}

/// One captured frame.
#[derive(Debug)]
pub struct Record {
    /// Capture timestamp, since the Unix epoch.
    pub ts: Duration,
    /// The captured bytes (`incl_len` of them).
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub struct Reader<R> {
    inner: R,
    big_endian: bool,
    nanos: bool,
    linktype: LinkType,
    linktype_code: u32,
    truncated: bool,
}

impl<R: Read> Reader<R> {
    /// Read and check the global header.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut header = [0u8; 24];
        let got = read_full(&mut inner, &mut header).context("reading the pcap header")?;
        if got >= 4 && header[..4] == PCAPNG_SHB {
            bail!(
                "this is a pcapng capture; mex reads classic pcap only: \
                 convert it with `editcap -F pcap <in> <out>` or save it \
                 from Wireshark as \"Wireshark/tcpdump - pcap\""
            );
        }
        if got < header.len() {
            bail!("capture too short for a pcap header ({got} of 24 bytes)");
        }
        let word = [header[0], header[1], header[2], header[3]];
        let (big_endian, nanos) = match (u32::from_le_bytes(word), u32::from_be_bytes(word)) {
            (MAGIC_US, _) => (false, false),
            (MAGIC_NS, _) => (false, true),
            (_, MAGIC_US) => (true, false),
            (_, MAGIC_NS) => (true, true),
            _ => bail!("not a pcap capture (magic {word:02x?})"),
        };
        // LINKTYPE is the low 16 bits; the upper ones may carry the FCS
        // length (bits 28-31) and its flag (bit 26), which the IP length
        // already bounds the payload past.
        let linktype_code = read_u32(&header[20..24], big_endian) & 0xffff;
        let Some(linktype) = LinkType::from_code(linktype_code) else {
            bail!(
                "unsupported capture link type {linktype_code}; mex reads \
                 Ethernet (1), raw IP (12, 14, 101, 228, 229), BSD loopback \
                 (0) and Linux cooked (113, 276) captures"
            );
        };
        Ok(Self {
            inner,
            big_endian,
            nanos,
            linktype,
            linktype_code,
            truncated: false,
        })
    }

    pub fn linktype(&self) -> LinkType {
        self.linktype
    }

    /// The header's LINKTYPE number.
    pub fn linktype_code(&self) -> u32 {
        self.linktype_code
    }

    /// Whether the capture ended inside a record (a file still being
    /// written, or cut short): the records before it were all read.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The next record, `None` at the end of the capture.
    pub fn next_packet(&mut self) -> Result<Option<Record>> {
        let mut header = [0u8; 16];
        let got = read_full(&mut self.inner, &mut header).context("reading a pcap record")?;
        if got == 0 {
            return Ok(None);
        }
        if got < header.len() {
            self.truncated = true;
            return Ok(None);
        }
        let field = |at: usize| read_u32(&header[at..at + 4], self.big_endian);
        let (secs, frac, incl_len) = (field(0), field(4), field(8));
        if incl_len > MAX_RECORD {
            bail!("pcap record length {incl_len} exceeds {MAX_RECORD}: corrupt capture");
        }
        let mut data = vec![0u8; incl_len as usize];
        let got = read_full(&mut self.inner, &mut data).context("reading a pcap record")?;
        if got < data.len() {
            self.truncated = true;
            return Ok(None);
        }
        let nanos = if self.nanos {
            u64::from(frac)
        } else {
            u64::from(frac) * 1000
        };
        // A sub-second field past one second is corrupt; carrying it into
        // the seconds keeps the record rather than failing the capture.
        let ts = Duration::from_secs(u64::from(secs)) + Duration::from_nanos(nanos);
        Ok(Some(Record { ts, data }))
    }
}

fn read_u32(bytes: &[u8], big_endian: bool) -> u32 {
    let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

/// Fill `buf` as far as the reader goes; returns how many bytes were
/// read (fewer than `buf.len()` only at the end of the input).
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
