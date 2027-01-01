// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Decoder for received DNS messages. The input is untrusted: every read
//! is bounds-checked, and a message that can't be followed is `None`,
//! never a panic.

use super::*;

/// Compression pointers followed per name. The octet limit doesn't bound
/// them: a pointer straight to another pointer adds no label.
const MAX_NAME_POINTERS: usize = 128;

/// The header's reserved Z bit (RFC 1035 §4.1.1).
const Z_BIT: u16 = 0x0040;
const RESPONSE_BIT: u16 = 0x8000;
/// Top bit of the class field: cache-flush in a record (RFC 6762 §10.2),
/// QU in a question (§5.4).
const TOP_CLASS_BIT: u16 = 0x8000;

/// A decoded name: its raw label bytes, compression resolved.
#[derive(Debug)]
pub(super) struct Name<'a>(Vec<&'a [u8]>);

impl Name<'_> {
    pub(super) fn owned_labels(&self) -> Vec<Vec<u8>> {
        self.0.iter().map(|label| label.to_vec()).collect()
    }

    /// Whether the name holds bytes outside UTF-8. Must run on raw label
    /// bytes: after lossy display a genuine U+FFFD character and invalid
    /// bytes are indistinguishable.
    pub(super) fn has_invalid_utf8(&self) -> bool {
        self.0.iter().any(|l| std::str::from_utf8(l).is_err())
    }

    /// Presentation form (RFC 1035 §5.1): labels as UTF-8 (lossy), each
    /// escaped by `escape_label`, joined by dots, with a trailing dot.
    /// Non-UTF-8 bytes render as U+FFFD (RFC 6762 §16 names are UTF-8).
    /// A dot inside a DNS-SD instance label (RFC 6763 §4.1.1) stays
    /// `\.`, so the name keeps its label boundaries: it is the identity
    /// every record, question and query owner is keyed by (#386). Views
    /// show `unescape_name` of it; names without a dot or backslash
    /// inside a label read the same either way.
    pub(super) fn display(&self) -> String {
        let labels: Vec<String> = self
            .0
            .iter()
            .map(|label| escape_label(&String::from_utf8_lossy(label)))
            .collect();
        labels.join(".") + "."
    }

    /// Append the name written out in full, without compression.
    fn write_expanded(&self, out: &mut Vec<u8>) {
        for label in &self.0 {
            // At most 63 octets: longer ones don't decode.
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
    }
}

/// Rdata of an in-scope record (`anomalies::is_mdns_answer_type`).
#[derive(Debug)]
pub(super) enum Rdata<'a> {
    /// RDLENGTH 0, accepted for any type.
    Empty,
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// PTR, CNAME and NS.
    Target(Name<'a>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name<'a>,
    },
    /// Character strings, in wire order.
    Txt(Vec<&'a [u8]>),
    Hinfo {
        cpu: &'a [u8],
        os: &'a [u8],
    },
    /// The bitmap blocks as window number and bitmap (RFC 4034 §4.1.2).
    Nsec {
        next_name: Name<'a>,
        windows: Vec<(u8, &'a [u8])>,
    },
}

impl Rdata<'_> {
    /// The name the rdata holds. TXT values and HINFO strings aren't
    /// names: opaque binary is legitimate there.
    pub(super) fn name(&self) -> Option<&Name<'_>> {
        match self {
            Rdata::Target(name)
            | Rdata::Srv { target: name, .. }
            | Rdata::Nsec {
                next_name: name, ..
            } => Some(name),
            _ => None,
        }
    }

    /// Row text of the rdata.
    pub(super) fn label(&self) -> String {
        match self {
            Rdata::Empty => String::new(),
            Rdata::A(address) => address.to_string(),
            Rdata::Aaaa(address) => address.to_string(),
            Rdata::Target(name) => name.display(),
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {}", target.display()),
            // A string without a key (empty, or starting with `=`) is
            // silently ignored (RFC 6763 §6.4).
            Rdata::Txt(strings) => strings
                .iter()
                .filter(|s| !matches!(s.first(), None | Some(b'=')))
                .map(|s| txt_label(s))
                .collect::<Vec<_>>()
                .join("; "),
            Rdata::Hinfo { cpu, os } => format!(
                "{} {}",
                String::from_utf8_lossy(cpu),
                String::from_utf8_lossy(os)
            ),
            Rdata::Nsec { next_name, windows } => std::iter::once(next_name.display())
                .chain(nsec_types(windows).map(rtype_label))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// Append the rdata with its names written out in full.
    fn write_expanded(&self, out: &mut Vec<u8>) {
        match self {
            Rdata::Empty => {}
            Rdata::A(address) => out.extend(address.octets()),
            Rdata::Aaaa(address) => out.extend(address.octets()),
            Rdata::Target(name) => name.write_expanded(out),
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                for field in [priority, weight, port] {
                    out.extend(field.to_be_bytes());
                }
                target.write_expanded(out);
            }
            Rdata::Txt(strings) => strings.iter().for_each(|s| write_string(s, out)),
            Rdata::Hinfo { cpu, os } => {
                write_string(cpu, out);
                write_string(os, out);
            }
            Rdata::Nsec { next_name, windows } => {
                next_name.write_expanded(out);
                for (window, bitmap) in windows {
                    out.push(*window);
                    write_string(bitmap, out);
                }
            }
        }
    }
}

/// Text of one TXT string. Key and value are made lossy apart, so an
/// invalid sequence never swallows the `=` between them.
fn txt_label(string: &[u8]) -> String {
    string
        .splitn(2, |b| *b == b'=')
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("=")
}

/// Append a length-prefixed string, its length read from one octet.
fn write_string(string: &[u8], out: &mut Vec<u8>) {
    out.push(string.len() as u8);
    out.extend_from_slice(string);
}

/// Type codes set in an NSEC bitmap, in ascending order.
fn nsec_types<'a>(windows: &'a [(u8, &'a [u8])]) -> impl Iterator<Item = u16> + 'a {
    windows.iter().flat_map(|&(window, bitmap)| {
        // A bitmap holds at most 32 octets, 256 types.
        (0u16..)
            .zip(bitmap)
            .flat_map(move |(index, &byte)| {
                (0..8u16)
                    .filter(move |bit| byte & (0x80 >> bit) != 0)
                    .map(move |bit| index * 8 + bit)
            })
            .map(move |low| u16::from(window) << 8 | low)
    })
}

/// One question, with where its name starts and ends in the message.
#[derive(Debug)]
pub(super) struct Question<'a> {
    pub(super) name: Name<'a>,
    pub(super) rtype: u16,
    pub(super) qu: bool,
    pub(super) start: usize,
    pub(super) name_end: usize,
}

/// One resource record, never an OPT pseudo-record.
#[derive(Debug)]
pub(super) struct Record<'a> {
    pub(super) name: Name<'a>,
    pub(super) rtype: u16,
    /// Class field as sent, cache-flush bit included.
    class: u16,
    pub(super) ttl: u32,
    /// Rdata bytes as sent, RDLENGTH of them.
    pub(super) raw_rdata: &'a [u8],
    /// `None` for an out-of-scope type: its rdata is never decoded, so
    /// a malformed one can't fail the message.
    pub(super) rdata: Option<Rdata<'a>>,
}

impl Record<'_> {
    pub(super) fn cache_flush(&self) -> bool {
        self.class & TOP_CLASS_BIT != 0
    }

    /// Standalone wire encoding for the hex pane, names written out in
    /// full so the slice is self-contained. Empty for an out-of-scope
    /// type.
    pub(super) fn expanded_wire(&self) -> Vec<u8> {
        let Some(rdata) = &self.rdata else {
            return Vec::new();
        };
        let mut body = Vec::new();
        rdata.write_expanded(&mut body);
        let mut out = Vec::new();
        self.name.write_expanded(&mut out);
        out.extend(self.rtype.to_be_bytes());
        out.extend(self.class.to_be_bytes());
        out.extend(self.ttl.to_be_bytes());
        // Fits: a TXT body is as long as it was sent, and any other
        // holds one name of at most 255 octets and under 9 KiB besides.
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }
}

/// A decoded message, its OPT pseudo-records left out.
#[derive(Debug)]
pub(super) struct Message<'a> {
    pub(super) is_response: bool,
    /// The 12-bit RCODE: the header holds the low 4 bits, the first OPT
    /// in Additional the upper 8 (RFC 6891 §6.1.3).
    pub(super) rcode: u16,
    pub(super) questions: Vec<Question<'a>>,
    pub(super) answers: Vec<Record<'a>>,
    pub(super) authority: Vec<Record<'a>>,
    pub(super) additional: Vec<Record<'a>>,
}

impl<'a> Message<'a> {
    /// Decode `raw`, or `None` when any part of it is malformed. The
    /// rdata of OPT and out-of-scope records is never looked at, so it
    /// can't fail the message. Bytes after the last record are ignored.
    pub(super) fn decode(raw: &'a [u8]) -> Option<Self> {
        let mut r = Reader { bytes: raw, at: 0 };
        r.u16()?; // ID
        let flags = r.u16()?;
        // RFC 6762 §18.8 says to ignore it on reception; mex counts such
        // a packet as malformed.
        if flags & Z_BIT != 0 {
            return None;
        }
        let [questions, answers, authority, additional] = [r.u16()?, r.u16()?, r.u16()?, r.u16()?];
        // The counts are the sender's claim: nothing is reserved from
        // them, and a count past the end fails at the first short read.
        let questions = (0..questions)
            .map(|_| r.question())
            .collect::<Option<_>>()?;
        let (answers, _) = r.records(answers)?;
        let (authority, _) = r.records(authority)?;
        let (additional, opt_ttl) = r.records(additional)?;
        let extended = opt_ttl.map_or(0, |ttl| (ttl >> 24) as u16);
        Some(Self {
            is_response: flags & RESPONSE_BIT != 0,
            rcode: extended << 4 | flags & 0x0f,
            questions,
            answers,
            authority,
            additional,
        })
    }
}

/// Bounds-checked cursor. `bytes` starts at the message's first octet,
/// so compression pointers index it, and ends where reading must stop.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn is_at_end(&self) -> bool {
        self.at >= self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// A string prefixed by its length in one octet.
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// A name, compression pointers followed. The cursor ends after the
    /// name as it stands here, its first pointer included.
    fn name(&mut self) -> Option<Name<'a>> {
        let mut labels = Vec::new();
        let mut octets = 1; // the root label
        let mut pointers = 0;
        let mut end = None;
        loop {
            let at = self.at;
            let len = self.u8()?;
            match len & 0xc0 {
                0 if len == 0 => break,
                0 => {
                    octets += 1 + usize::from(len);
                    if octets > MAX_NAME_OCTETS {
                        return None;
                    }
                    labels.push(self.take(usize::from(len))?);
                }
                0xc0 => {
                    let target = usize::from(len & 0x3f) << 8 | usize::from(self.u8()?);
                    pointers += 1;
                    // Only backwards (RFC 1035 §4.1.4: a prior
                    // occurrence), so never to itself.
                    if target >= at || pointers > MAX_NAME_POINTERS {
                        return None;
                    }
                    end.get_or_insert(self.at);
                    self.at = target;
                }
                // 0x40 and 0x80 are reserved (RFC 1035 §4.1.4).
                _ => return None,
            }
        }
        if let Some(end) = end {
            self.at = end;
        }
        Some(Name(labels))
    }

    fn question(&mut self) -> Option<Question<'a>> {
        let start = self.at;
        let name = self.name()?;
        let name_end = self.at;
        let rtype = self.u16()?;
        let class = self.u16()?;
        const ANY_CLASS: u16 = 255;
        let code = class & !TOP_CLASS_BIT;
        (is_known_class(code) || code == ANY_CLASS).then_some(Question {
            name,
            rtype,
            qu: class & TOP_CLASS_BIT != 0,
            start,
            name_end,
        })
    }

    /// The `count` records of a section without its OPT pseudo-records,
    /// and the first OPT's TTL field.
    fn records(&mut self, count: u16) -> Option<(Vec<Record<'a>>, Option<u32>)> {
        let mut records = Vec::new();
        let mut opt_ttl = None;
        for _ in 0..count {
            let name = self.name()?;
            let rtype = self.u16()?;
            let class = self.u16()?;
            let ttl = self.u32()?;
            let rdlength = usize::from(self.u16()?);
            let start = self.at;
            let raw_rdata = self.take(rdlength)?;
            // OPT reuses class and TTL for other fields (RFC 6891
            // §6.1.3), so it goes before the class is judged.
            if rtype == rtype::OPT {
                opt_ttl.get_or_insert(ttl);
                continue;
            }
            if !is_known_class(class & !TOP_CLASS_BIT) {
                return None;
            }
            let rdata = if crate::anomalies::is_mdns_answer_type(rtype) {
                let mut body = Reader {
                    bytes: &self.bytes[..self.at],
                    at: start,
                };
                Some(body.rdata(rtype)?)
            } else {
                None
            };
            records.push(Record {
                name,
                rtype,
                class,
                ttl,
                raw_rdata,
                rdata,
            });
        }
        Some((records, opt_ttl))
    }

    /// Rdata of an in-scope type, up to the end of the reader. Bytes
    /// left over after a type's last field are ignored.
    fn rdata(&mut self, rtype: u16) -> Option<Rdata<'a>> {
        if self.is_at_end() {
            return Some(Rdata::Empty);
        }
        Some(match rtype {
            rtype::A => Rdata::A(self.array::<4>()?.into()),
            rtype::AAAA => Rdata::Aaaa(self.array::<16>()?.into()),
            rtype::PTR | rtype::CNAME | rtype::NS => Rdata::Target(self.name()?),
            rtype::SRV => Rdata::Srv {
                priority: self.u16()?,
                weight: self.u16()?,
                port: self.u16()?,
                target: self.name()?,
            },
            rtype::TXT => {
                let mut strings = Vec::new();
                while !self.is_at_end() {
                    strings.push(self.string()?);
                }
                Rdata::Txt(strings)
            }
            rtype::HINFO => Rdata::Hinfo {
                cpu: self.string()?,
                os: self.string()?,
            },
            rtype::NSEC => Rdata::Nsec {
                next_name: self.name()?,
                windows: self.nsec_windows()?,
            },
            _ => return None,
        })
    }

    /// NSEC bitmap blocks: ascending windows of at most 32 octets
    /// (RFC 4034 §4.1.2). An empty block is let through.
    fn nsec_windows(&mut self) -> Option<Vec<(u8, &'a [u8])>> {
        let mut windows: Vec<(u8, &[u8])> = Vec::new();
        while !self.is_at_end() {
            let window = self.u8()?;
            let bitmap = self.string()?;
            if bitmap.len() > 32 || windows.last().is_some_and(|(last, _)| window <= *last) {
                return None;
            }
            windows.push((window, bitmap));
        }
        Some(windows)
    }
}

/// Classes a record may carry: IN, CS, CH, HS (RFC 1035 §3.2.4) and NONE
/// (RFC 2136 §2.4).
fn is_known_class(class: u16) -> bool {
    matches!(class, 1..=4 | 254)
}
