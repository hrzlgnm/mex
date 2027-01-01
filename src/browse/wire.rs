// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

mod decode;
use decode::{Message, Question, Record};

/// One label in presentation form (RFC 1035 §5.1, RFC 6763 §4.3): `\`
/// and `.` take a backslash, so a dot inside the label never reads as
/// a separator. Everything else stays as is (UTF-8 is not escaped).
pub(crate) fn escape_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if matches!(c, '.' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Labels of a presentation-form name: split on unescaped dots, each
/// escape dropped (`\X` is `X`). A trailing root dot adds no label.
pub(crate) fn presentation_labels(name: &str) -> Vec<String> {
    split_presentation(name).0
}

/// `presentation_labels` plus whether the name ends in the root (an
/// unescaped trailing dot).
fn split_presentation(name: &str) -> (Vec<String>, bool) {
    let mut labels = Vec::new();
    let mut label = String::new();
    let mut rooted = false;
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        rooted = c == '.';
        match c {
            '\\' => label.extend(chars.next()),
            '.' => labels.push(std::mem::take(&mut label)),
            _ => label.push(c),
        }
    }
    if !rooted {
        labels.push(label);
    }
    (labels, rooted)
}

/// A presentation-form name without its root dot: the trailing dot goes
/// only when it is unescaped (an even run of backslashes before it), so
/// `odd\..` keeps the literal dot its last label ends in (`odd\.`).
pub(crate) fn unrooted(name: &str) -> &str {
    let Some(head) = name.strip_suffix('.') else {
        return name;
    };
    let escapes = head.bytes().rev().take_while(|&b| b == b'\\').count();
    if escapes % 2 == 0 {
        head
    } else {
        name
    }
}

/// Display form of a presentation-form name: escapes dropped, labels
/// joined by plain dots (the trailing root dot kept when present). For
/// views only: it is ambiguous where a label holds a dot.
pub(crate) fn unescape_name(name: &str) -> String {
    if !name.contains('\\') {
        return name.to_string();
    }
    let (labels, rooted) = split_presentation(name);
    let mut out = labels.join(".");
    if rooted {
        out.push('.');
    }
    out
}

/// View text of a record's rdata: the name it holds (PTR, CNAME and NS
/// targets, the SRV target, the NSEC next name) without escapes, like
/// `unescape_name`; any other rdata (TXT text) exactly as stored.
pub(crate) fn display_rdata(rtype: u16, rdata: &str) -> String {
    match rtype {
        rtype::NS | rtype::CNAME | rtype::PTR | rtype::SRV | rtype::NSEC => unescape_name(rdata),
        _ => rdata.to_string(),
    }
}

/// Whether `head`, the text of a presentation-form name before one of
/// its dots, ends in an unpaired backslash: then that dot is escaped
/// (inside a label), not a separator.
pub(crate) fn escapes_next(head: &str) -> bool {
    head.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

/// Presentation-form name of a service instance: its instance label
/// escaped (`escape_label`) and joined to its service type, which is
/// already in presentation form. Wire case; fold ASCII to compare. Two
/// instances share it only if they share both the instance label and
/// the type, so `a.b` of `_x._tcp.local` and `a` of `b._x._tcp.local`
/// stay apart (#386).
pub(crate) fn instance_name(instance: &str, service_type: &str) -> String {
    format!("{}.{service_type}", escape_label(instance))
}

pub(crate) fn parse_packet(
    raw: &[u8],
    source: SocketAddr,
    dst: std::net::IpAddr,
    iface: &str,
    ifindex: u32,
) -> Option<Event> {
    parse_packet_at(raw, source, dst, iface, ifindex, Instant::now())
}

/// `parse_packet` with the receive time supplied: capture replay (#471)
/// stamps the event and every row with the packet's capture time, so
/// record ages and rate windows keep their original spacing.
pub(crate) fn parse_packet_at(
    raw: &[u8],
    source: SocketAddr,
    dst: std::net::IpAddr,
    iface: &str,
    ifindex: u32,
    received_at: Instant,
) -> Option<Event> {
    let message = Message::decode(raw)?;
    let dst_is_multicast = mdns_multicast_dest(&dst);
    let is_response = message.is_response;
    let ing = Ingress {
        source,
        iface,
        ifindex,
        dst_is_multicast,
        received_at,
    };

    let rows = |records: &[Record<'_>], section| -> Vec<RawRecord> {
        records
            .iter()
            .map(|rec| record_row(rec, section, ing))
            .collect()
    };

    let mut answers = Vec::new();
    let mut questions = Vec::new();
    // Known answers in queries are kept apart for duplicate question
    // suppression (§7.3) and never filed as answers.
    let mut query_kas = Vec::new();
    // A query's authority section holds a probe's proposed records
    // (RFC 6762 §8.1): kept apart, never filed, only to tell probes.
    let mut query_authority = Vec::new();
    // A query's additional section: misplaced known answers (#424), kept
    // apart and never filed, like the authority section.
    let mut query_additional = Vec::new();
    // Only responses carry authoritative answers. Queries may carry the
    // same answers as known answers (RFC 6762 §7.1 suppression), which
    // are beliefs, not facts: the querier (e.g. another browser on the
    // interface; our own looped-back copies are dropped on receive) is not their
    // source. Filing them would conjure phantom sightings on interfaces the
    // device never touched.
    if is_response {
        // RFC 6762 §6: responses MUST NOT carry questions, and received
        // ones MUST be silently ignored — never filed as observed queries.
        answers = rows(&message.answers, RecordSection::Answer);
        answers.extend(rows(&message.authority, RecordSection::Authority));
        answers.extend(rows(&message.additional, RecordSection::Additional));
    } else {
        questions = message
            .questions
            .iter()
            .map(|q| question_row(q, ing))
            .collect();
        query_kas = rows(&message.answers, RecordSection::KnownAnswer);
        query_authority = rows(&message.authority, RecordSection::Authority);
        query_additional = rows(&message.additional, RecordSection::Additional);
    }

    Some(Event {
        answers,
        questions,
        query_kas,
        query_authority,
        query_additional,
        rcode: is_response.then_some(message.rcode),
        received_at,
        raw_bytes: raw.to_vec(),
        source,
    })
}

/// Per-packet ingress context threaded into every row so the three
/// record/question pushes share one construction path.
#[derive(Clone, Copy)]
pub(super) struct Ingress<'a> {
    pub(super) source: SocketAddr,
    pub(super) iface: &'a str,
    pub(super) ifindex: u32,
    pub(super) dst_is_multicast: bool,
    pub(super) received_at: Instant,
}

/// One parsed resource record. Out-of-scope types
/// (`anomalies::is_mdns_answer_type` false) are never decoded: they keep
/// owner, type, class bits, TTL and their RDLENGTH (`rdlength=<n>`),
/// with no rdata bytes, so nothing downstream holds or interprets data
/// mex does not support.
fn record_row(rec: &Record<'_>, section: RecordSection, ing: Ingress<'_>) -> RawRecord {
    let rtype = rec.rtype;
    // Known answers never reach the hex pane, so they skip the encode.
    let wire = if section == RecordSection::KnownAnswer {
        Vec::new()
    } else {
        rec.expanded_wire()
    };
    let target = rec.rdata.as_ref().and_then(|rdata| rdata.name());
    RawRecord {
        name: rec.name.display(),
        owner_labels: rec.name.owned_labels(),
        ptr_target_labels: target
            .filter(|_| rtype == rtype::PTR)
            .map(|name| name.owned_labels()),
        rtype,
        rtype_str: rtype_label(rtype),
        flush_bit: rec.cache_flush(),
        qu: false,
        invalid_utf8: rec.name.has_invalid_utf8()
            || target.is_some_and(|name| name.has_invalid_utf8()),
        ttl: rec.ttl,
        rdata: rec.rdata.as_ref().map_or_else(
            || format!("rdlength={}", rec.raw_rdata.len()),
            |rdata| rdata.label(),
        ),
        wire,
        source: ing.source,
        iface: ing.iface.to_string(),
        ifindex: ing.ifindex,
        dst_is_multicast: ing.dst_is_multicast,
        section,
        received_at: ing.received_at,
        trigger: None,
        rdata_digest: rec.rdata.is_none().then(|| opaque_digest(rec.raw_rdata)),
        topology_flushed_at: None,
        cache_flushed_at: None,
        poof_flushed_at: None,
    }
}

/// Digest of an out-of-scope record's rdata bytes: an identity without
/// holding the data.
fn opaque_digest(rdata: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    rdata.hash(&mut h);
    h.finish()
}

fn question_row(q: &Question<'_>, ing: Ingress<'_>) -> RawRecord {
    let rtype = q.rtype;
    RawRecord {
        name: q.name.display(),
        owner_labels: q.name.owned_labels(),
        ptr_target_labels: None,
        rtype,
        rtype_str: rtype_label(rtype),
        flush_bit: false,
        qu: q.qu,
        invalid_utf8: q.name.has_invalid_utf8(),
        ttl: 0,
        rdata: String::new(),
        wire: Vec::new(),
        source: ing.source,
        iface: ing.iface.to_string(),
        ifindex: ing.ifindex,
        dst_is_multicast: ing.dst_is_multicast,
        section: RecordSection::Question,
        received_at: ing.received_at,
        trigger: None,
        rdata_digest: None,
        topology_flushed_at: None,
        cache_flushed_at: None,
        poof_flushed_at: None,
    }
}

/// Where the encoders write: an in-memory buffer in the app, a failing
/// one in tests (the codec only fails on writer errors). Taken as a
/// trait object, so each encoder is compiled once and its success and
/// error arms count as one function's answers.
pub(super) trait WireSink: std::io::Write + std::io::Seek {
    /// The bytes written so far, leaving the sink empty and ready for
    /// the next packet.
    fn take_bytes(&mut self) -> Vec<u8>;
}

impl WireSink for std::io::Cursor<Vec<u8>> {
    fn take_bytes(&mut self) -> Vec<u8> {
        // Rewind too: a write at the old position would pad with zeros.
        self.set_position(0);
        std::mem::take(self.get_mut())
    }
}

/// DNS TYPE / QTYPE codes mex names (IANA DNS parameters registry): the
/// in-scope answer and question types (`anomalies::is_mdns_answer_type`
/// / `is_mdns_question_type`), plus SOA and OPT, which mex recognises
/// without ever filing them as rows. Raw `u16`s, as `RawRecord::rtype`
/// holds them; simple-dns exposes no public `const` codes.
///
/// Use them qualified (`rtype::SRV`) or imported by name: in a pattern
/// an uppercase identifier that is not in scope is a catch-all binding.
pub mod rtype {
    /// Host address, IPv4 (RFC 1035).
    pub const A: u16 = 1;
    /// Authoritative name server (RFC 1035).
    pub const NS: u16 = 2;
    /// Canonical name (RFC 1035).
    pub const CNAME: u16 = 5;
    /// Start of a zone of authority (RFC 1035): unicast-style, never in
    /// scope.
    pub const SOA: u16 = 6;
    /// Domain name pointer (RFC 1035).
    pub const PTR: u16 = 12;
    /// Host information (RFC 1035).
    pub const HINFO: u16 = 13;
    /// Text strings (RFC 1035).
    pub const TXT: u16 = 16;
    /// Host address, IPv6 (RFC 3596).
    pub const AAAA: u16 = 28;
    /// Service location (RFC 2782).
    pub const SRV: u16 = 33;
    /// EDNS0 OPT pseudo-record (RFC 6891): carries options such as
    /// Apple's Owner option, not data about any name, so it is never a
    /// row or a sighting.
    pub const OPT: u16 = 41;
    /// Next secure record (RFC 4034; mDNS negative answers, RFC 6762 §6.1).
    pub const NSEC: u16 = 47;
    /// QTYPE-only wildcard, every type (RFC 1035 §3.2.3).
    pub const ANY: u16 = 255;
}

pub fn record_fields(wire: &[u8], rtype: u16) -> Vec<RecordField> {
    let Some(owner_end) = wire_name_end(wire, 0) else {
        return whole_record_field(wire);
    };
    // `owner_end` is within `wire`, so these sums cannot overflow.
    let type_end = owner_end + 2;
    let class_end = type_end + 2;
    let ttl_end = class_end + 4;
    let length_end = ttl_end + 2;
    let Some(header) = wire.get(owner_end..length_end) else {
        return whole_record_field(wire);
    };
    let rdata_len = u16::from_be_bytes([header[8], header[9]]) as usize;
    let rdata_end = length_end.saturating_add(rdata_len);
    if rdata_end != wire.len() {
        return whole_record_field(wire);
    }

    let mut fields = vec![
        record_field("Owner name", 0, owner_end),
        record_field("Record type", owner_end, type_end),
        record_field("Class / cache-flush", type_end, class_end),
        record_field("TTL", class_end, ttl_end),
        record_field("RDATA length", ttl_end, length_end),
        record_field("RDATA", length_end, rdata_end),
    ];

    let data_fields = match rtype {
        rtype::A if rdata_len == 4 => vec![record_field("IPv4 address", length_end, rdata_end)],
        rtype::AAAA if rdata_len == 16 => vec![record_field("IPv6 address", length_end, rdata_end)],
        rtype::NS | rtype::CNAME | rtype::PTR => wire_name_end(wire, length_end)
            .filter(|end| *end == rdata_end)
            .map(|end| {
                let label = match rtype {
                    rtype::NS => "Name server",
                    rtype::CNAME => "Canonical name",
                    _ => "PTR target",
                };
                vec![record_field(label, length_end, end)]
            })
            .unwrap_or_default(),
        rtype::SRV if rdata_len >= 7 => {
            let target_start = length_end + 6;
            wire_name_end(wire, target_start)
                .filter(|end| *end == rdata_end)
                .map(|end| {
                    vec![
                        record_field("Priority", length_end, length_end + 2),
                        record_field("Weight", length_end + 2, length_end + 4),
                        record_field("Port", length_end + 4, target_start),
                        record_field("Target", target_start, end),
                    ]
                })
                .unwrap_or_default()
        }
        rtype::TXT => txt_string_fields(wire, length_end, rdata_end),
        _ => Vec::new(),
    };
    fields.extend(data_fields);
    fields
}

pub fn question_fields(wire: &[u8], name: &str, rtype_str: &str) -> Option<Vec<RecordField>> {
    let message = Message::decode(wire)?;
    if message.is_response {
        return None;
    }
    let mut matching = message.questions.iter().filter(|q| {
        q.name.display().trim_end_matches('.') == name.trim_end_matches('.')
            && rtype_label(q.rtype) == rtype_str
    });
    // Two equal questions: no telling which one is meant.
    let (Some(question), None) = (matching.next(), matching.next()) else {
        return None;
    };
    let type_end = question.name_end + 2;
    let class_end = type_end + 2;
    Some(vec![
        record_field("QNAME", question.start, question.name_end),
        record_field("QTYPE", question.name_end, type_end),
        record_field("QCLASS / QU", type_end, class_end),
    ])
}

fn record_field(label: &str, start: usize, end: usize) -> RecordField {
    RecordField {
        label: label.to_string(),
        start,
        end,
    }
}

pub(super) fn whole_record_field(wire: &[u8]) -> Vec<RecordField> {
    if wire.is_empty() {
        Vec::new()
    } else {
        vec![record_field("Record", 0, wire.len())]
    }
}

/// RDLENGTH of a standalone record wire encoding (uncompressed owner,
/// type, class, TTL, RDLENGTH, RDATA): the exact on-wire RDATA size.
/// `None` when the encoding is missing or truncated.
pub(crate) fn wire_rdata_len(wire: &[u8]) -> Option<usize> {
    let rdlen_at = wire_name_end(wire, 0)?.checked_add(8)?;
    let rdlen = wire.get(rdlen_at..rdlen_at.checked_add(2)?)?;
    Some(usize::from(u16::from_be_bytes([rdlen[0], rdlen[1]])))
}

/// End of the name at `start` in a standalone record, where names are
/// written out in full: a compression pointer ends the walk.
pub(super) fn wire_name_end(wire: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    loop {
        let length = *wire.get(offset)?;
        // 0x40 and 0x80 are reserved (RFC 1035 §4.1.4), 0xc0 is a pointer.
        if length & 0xc0 != 0 {
            return None;
        }
        offset += 1 + usize::from(length);
        wire.get(start..offset)?;
        if length == 0 {
            return Some(offset);
        }
    }
}

pub(super) fn txt_string_fields(wire: &[u8], start: usize, end: usize) -> Vec<RecordField> {
    let mut fields = Vec::new();
    let mut offset = start;
    while offset < end {
        let Some(length) = wire.get(offset).copied().map(usize::from) else {
            return Vec::new();
        };
        let string_end = offset.saturating_add(1).saturating_add(length);
        if string_end > end {
            return Vec::new();
        }
        fields.push(record_field(
            &format!("TXT string {}", fields.len() + 1),
            offset,
            string_end,
        ));
        offset = string_end;
    }
    fields
}

/// The record types this browser maintains interest in (RFC 6762 §5.2:
/// no queries without active interest). Single source of truth for the
/// u16 wire code → query type mapping; the scheduler and the refresh
/// pass share it. Kept separate from `rtype_label` on purpose: the label
/// map must stay keyed by raw u16 because it also renders QTYPE-only
/// codes such as ANY (255), which have no `TYPE` counterpart.
pub fn record_type_from_u16(rtype: u16) -> Option<TYPE> {
    match rtype {
        rtype::PTR => Some(TYPE::PTR),
        rtype::SRV => Some(TYPE::SRV),
        rtype::TXT => Some(TYPE::TXT),
        rtype::A => Some(TYPE::A),
        rtype::AAAA => Some(TYPE::AAAA),
        _ => None,
    }
}

/// Whether a label is a DNS-SD protocol label, `_tcp` or `_udp`
/// (RFC 6763 §7), ignoring case.
pub(crate) fn is_proto_label(label: &[u8]) -> bool {
    label.eq_ignore_ascii_case(b"_tcp") || label.eq_ignore_ascii_case(b"_udp")
}

/// Whether a label is the DNS-SD subtype keyword `_sub` (RFC 6763
/// §7.1), ignoring case.
pub(crate) fn is_sub_label(label: &[u8]) -> bool {
    label.eq_ignore_ascii_case(b"_sub")
}

/// Byte offset of a case-insensitive `.local` suffix in a dot-trimmed
/// name. Byte-wise compare: a match on the ASCII suffix also proves the
/// offset is a char boundary, so slicing there cannot panic.
pub(super) fn local_suffix_offset(trimmed: &str) -> Option<usize> {
    let off = trimmed.len().checked_sub(".local".len())?;
    // In presentation form `foo\.local` is one label, not under `.local`.
    (trimmed.as_bytes()[off..].eq_ignore_ascii_case(b".local") && !escapes_next(&trimmed[..off]))
        .then_some(off)
}

/// `name` without trailing root dots and its `.local` suffix
/// (`printer.local.` → `printer`), matched case-insensitively. `None`
/// when the name is not under `.local` or nothing precedes the suffix.
pub(crate) fn strip_local_suffix(name: &str) -> Option<&str> {
    let trimmed = name.trim_end_matches('.');
    local_suffix_offset(trimmed)
        .filter(|&off| off > 0)
        .map(|off| &trimmed[..off])
}

/// Whether `name` is `local` itself or ends in `.local` (RFC 6762 §3),
/// ignoring case and trailing root dots.
pub(crate) fn is_local_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("local") || local_suffix_offset(trimmed).is_some()
}

/// Mnemonics for the in-scope record/question types
/// (`anomalies::is_mdns_answer_type` / `is_mdns_question_type`),
/// including QTYPE-only codes such as ANY (255) that have no `TYPE`
/// counterpart — which is why this stays keyed by raw u16 instead of
/// the query-type enum. Every other type renders as RFC 3597 `TYPEnn`,
/// so mex never names a type it does not support. Single source for
/// both directions of the mapping.
pub(super) const RTYPE_NAMES: &[(u16, &str)] = &[
    (rtype::A, "A"),
    (rtype::NS, "NS"),
    (rtype::CNAME, "CNAME"),
    (rtype::PTR, "PTR"),
    (rtype::HINFO, "HINFO"),
    (rtype::TXT, "TXT"),
    (rtype::AAAA, "AAAA"),
    (rtype::SRV, "SRV"),
    (rtype::NSEC, "NSEC"),
    (rtype::ANY, "ANY"),
];

/// Mnemonic for a numeric type, if it has one in `RTYPE_NAMES`.
pub(crate) fn rtype_name(rtype: u16) -> Option<&'static str> {
    RTYPE_NAMES
        .iter()
        .find_map(|&(code, name)| (code == rtype).then_some(name))
}

/// Human label for a numeric record/question type: its mnemonic, or the
/// RFC 3597 `TYPEnn` form for anything else.
pub(crate) fn rtype_label(rtype: u16) -> String {
    rtype_name(rtype).map_or_else(|| format!("TYPE{rtype}"), str::to_string)
}

/// Address types (A, AAAA) named in an NSEC row's rendered bitmap
/// (`next_name. TYPE…`), and whether it names any other type. Shared by
/// address denials (app) and the inverted-bitmap finding (analyzer), so
/// both read the same rule.
pub(crate) fn nsec_address_types(rdata: &str) -> (Vec<u16>, bool) {
    let mut address = Vec::new();
    let mut other = false;
    // The next name may hold spaces (instance names do, e.g. "My A
    // Printer"), but it always ends in "." and no type mnemonic contains
    // one: the bitmap is everything after the last ". ".
    // An empty bitmap leaves the rdata ending in the name's "." (no type
    // mnemonic ends in one); only otherwise does the last ". " start it.
    let rdata = rdata.trim_end();
    let bitmap = if rdata.ends_with('.') {
        ""
    } else {
        rdata.rsplit_once(". ").map_or("", |(_, types)| types)
    };
    for t in bitmap.split_whitespace().filter_map(rtype_from_str) {
        match t {
            rtype::A | rtype::AAAA => address.push(t),
            _ => other = true,
        }
    }
    (address, other)
}

/// Numeric type for a displayed label (`A` → 1, …, `TYPE47` → 47); the
/// inverse of `rtype_label`. `None` means unrecognised: callers stay
/// quiet rather than guessing.
pub(crate) fn rtype_from_str(s: &str) -> Option<u16> {
    RTYPE_NAMES
        .iter()
        .find_map(|&(code, name)| (name == s).then_some(code))
        .or_else(|| s.strip_prefix("TYPE").and_then(|n| n.parse().ok()))
}
