// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, HashMap};
use std::time::{Instant, SystemTime};

/// Experimental dump of mex's own browse state. Field names follow the
/// Rust model (snake_case); derived convenience fields are marked as such.

#[derive(serde::Serialize)]
pub struct Metadata {
    pub dump_timestamp: String,
    pub application_name: String,
    pub version: String,
}

#[derive(serde::Serialize)]
pub struct DumpAnswer {
    pub name: String,
    pub rtype: u16,
    pub rtype_str: String,
    pub ttl: u32,
    pub ttl_remaining: u32,
    /// Seconds since the record was flushed because its interface went
    /// away: a cache flush on topology change (RFC 6762 §10.3, #533).
    /// Absent for a record never flushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topology_flushed_secs: Option<u64>,
    /// Seconds since the record was superseded: the same source sent its
    /// name and type with other rdata and the cache-flush bit, which
    /// flushed it one second later (RFC 6762 §10.2, #710). Absent for a
    /// record not superseded, or one flushed or lapsed first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_flushed_secs: Option<u64>,
    /// Seconds since the record was POOF-flushed: other hosts' queries it
    /// should have answered went unanswered (RFC 6762 §10.5, #723).
    /// Absent for a record not POOF-flushed, or one flushed or lapsed
    /// first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poof_flushed_secs: Option<u64>,
    pub rdata: String,
    pub source: String,
    /// Device names the source address resolves to (#246), preferred
    /// first; omitted when nothing announced names it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_names: Vec<String>,
    /// The name was matched by IPv6 interface ID, not exactly.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_name_inferred: bool,
    pub iface: String,
    pub ifindex: u32,
    pub flush: bool,
    pub section: String,
    pub multicast_dst: bool,
    pub received_at: String,
    pub age_secs: u64,
}

#[derive(serde::Serialize)]
pub struct DumpQuestion {
    pub name: String,
    pub rtype_str: String,
    pub source: String,
    /// Device names the source address resolves to (#246), preferred
    /// first; omitted when nothing announced names it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_names: Vec<String>,
    /// The name was matched by IPv6 interface ID, not exactly.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_name_inferred: bool,
    pub received_at: String,
    pub age_secs: u64,
}

/// One confirmed service, as mex tracks it.
#[derive(serde::Serialize)]
pub struct DumpService {
    pub instance: String,
    pub service_type: String,
    pub hostname: String,
    pub port: u16,
    pub subtypes: Vec<String>,
    pub addresses: Vec<String>,
    /// Live TXT pairs, derived from the TXT records below.
    pub txt_records: Vec<String>,
    pub is_active: bool,
    /// `live` or `gone` (#531): a gone service is kept for the session.
    pub state: String,
    /// How long a gone service has been gone (#531).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone_for_secs: Option<u64>,
    pub last_seen_age_secs: u64,
    pub answers: Vec<DumpAnswer>,
    pub questions: Vec<DumpQuestion>,
    /// The questions list is capped; when rows were evicted, this marks
    /// the list as incomplete and counts the dropped rows so consumers
    /// do not mistake it for a complete packet log.
    pub questions_truncated: bool,
    pub questions_dropped: u64,
    /// Address types this service's own responder denies via NSEC; their
    /// rows are absent from `answers` (#245).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub address_denials: Vec<DumpDenial>,
}

/// One live NSEC address denial of a service.
#[derive(serde::Serialize)]
pub struct DumpDenial {
    pub rtype_str: String,
    /// `rfc` (hostname-owned NSEC with the SRV) or `legacy` (instance-owned
    /// NSEC listing the missing types).
    pub form: String,
    /// Host the denial applies to (RFC form); absent for every host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub source: String,
    pub ttl_remaining_secs: u64,
}

/// A group outside any service: an enumeration row or an unresolved instance.
#[derive(serde::Serialize)]
pub struct RawGroup {
    pub name: String,
    /// `live` or `gone` (#531), for an unresolved instance; absent on an
    /// enumeration group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// How long a gone unresolved instance has been gone (#531).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone_for_secs: Option<u64>,
    pub answers: Vec<DumpAnswer>,
    pub questions: Vec<DumpQuestion>,
    pub questions_truncated: bool,
    pub questions_dropped: u64,
}

/// Authoritative per-interest query state: the latest query event,
/// cache-maintenance attempt count, next deadline, owning timer, and lifecycle
/// status. Rows here survive Questions-pane caps; the pane shows
/// transient observations, this section shows the schedule truth.
#[derive(serde::Serialize)]
pub struct DumpInterest {
    pub name: String,
    pub rtype: u16,
    pub rtype_str: String,
    /// Owning schedule: `cache refresh`, `continuous`, or `expired`.
    pub timer: String,
    /// Lifecycle: `transmitted`, `suppressed`, `answered`, or `abandoned`.
    pub status: String,
    /// Unanswered maintenance queries (0 when none is pending).
    pub attempt: u8,
    pub next_due_in_secs: Option<u64>,
    /// The interfaces a continuous DUE asks, when fewer than every usable
    /// interface (#510); empty for one on every interface, or no
    /// continuous DUE.
    pub interfaces: Vec<String>,
    /// Kind of the latest query event, if any.
    pub last_origin: Option<String>,
    pub last_event_age_secs: Option<u64>,
    /// Per-origin ages: the latest event alone cannot distinguish a
    /// transmitted maintenance query later re-asked by a neighbor from the
    /// reverse order once the schedule clears.
    pub last_transmitted_age_secs: Option<u64>,
    pub last_suppressed_age_secs: Option<u64>,
    pub last_observed_age_secs: Option<u64>,
    /// Querier and ingress interface of the latest observed remote question,
    /// if any — the only provenance event with a network source.
    pub last_observed_from: Option<String>,
    pub last_observed_iface: Option<String>,
}

/// One responder group of a `conflicting-answers` finding (#247).
#[derive(serde::Serialize)]
pub struct DumpResponder {
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub addresses: Vec<String>,
}

#[derive(serde::Serialize)]
pub struct DumpAnomaly {
    pub kind: String,
    pub severity: String,
    pub service: String,
    /// Further services the same question finding filed on (one observed
    /// question routes to every service whose name it asks for). Listed
    /// once in the dump; omitted when the finding has a single service.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_services: Vec<String>,
    /// The host a host-owned finding is about, when it is counted on a
    /// header that may be another host's (#489); omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub record_name: Option<String>,
    pub rtype: Option<u16>,
    pub rtype_str: Option<String>,
    pub rdata: Option<String>,
    pub source: Option<String>,
    /// Responder groups and their sorted address sets, for
    /// `conflicting-answers`; omitted for other kinds.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub responders: Vec<DumpResponder>,
    /// Device names the source address resolves to (#246), preferred
    /// first; omitted when nothing announced names it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_names: Vec<String>,
    /// The name was matched by IPv6 interface ID, not exactly.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_name_inferred: bool,
    pub message: String,
    pub rfc: String,
    pub requirement: String,
    /// DNS section that carried the flagged record (`answer`,
    /// `authority`, `additional`, `known-answer`), for findings whose
    /// verdict depends on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// The question the flagged response most likely answered
    /// (`name TYPE`), when one was seen shortly before it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_response_to: Option<String>,
    /// Whether this mex instance sent that question, so findings it
    /// caused itself can be filtered out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_response_to_own: Option<bool>,
}

/// The capture a replayed state came from (`--capture`, #471). Record
/// `received_at` and ages are replay times; the capture's own clock is
/// `first_packet`/`last_packet`.
#[derive(serde::Serialize)]
pub struct DumpCapture {
    /// The capture path, or `stdin`.
    pub source: String,
    /// `--replay-speed`; 0 delivered everything at once.
    pub replay_speed: f64,
    /// `--replay-anchor`: which packet fast replay stamped now (`last`,
    /// `first`); paced replay always starts at the earliest.
    pub replay_anchor: String,
    pub linktype: String,
    pub linktype_code: u32,
    pub packets: u64,
    pub mdns_candidates: u64,
    pub parsed: u64,
    pub malformed: u64,
    pub skipped: u64,
    /// Capture timestamps (ISO8601, UTC) of the first and latest record;
    /// empty for a capture without records.
    pub first_packet: String,
    pub last_packet: String,
    pub span_secs: f64,
    /// The whole capture was replayed.
    pub complete: bool,
    /// The capture ended inside a record.
    pub truncated: bool,
    /// The read error that ended the replay early.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The raw record cache (#473), one list per store in a fixed order.
/// Owners sorted by key; rows in the cache's first-seen order, live,
/// expired and goodbye alike. No view rules apply.
#[derive(serde::Serialize, Default)]
pub struct DumpRecords {
    pub ptr: Vec<DumpOwner>,
    pub subtypes: Vec<DumpOwner>,
    pub instances: Vec<DumpOwner>,
    pub hosts: Vec<DumpOwner>,
}

/// One owner of a cache store: its name key as filed (ASCII case
/// folded, root dot dropped) and every observation it holds.
#[derive(serde::Serialize)]
pub struct DumpOwner {
    pub owner: String,
    /// `live` or `gone` (#531), for a host; absent in the other stores.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// How long a gone host has been gone (#531).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone_for_secs: Option<u64>,
    pub answers: Vec<DumpAnswer>,
}

/// One entry of the device address book (#575): an announced address on
/// one ingress interface with every owner name that claimed it, ranked as
/// the panes rank them. Explains every `source_names` field in the dump.
#[derive(serde::Serialize)]
pub struct DumpAddressBookEntry {
    /// The announced address, redacted like other address literals.
    pub address: String,
    pub iface: String,
    pub ifindex: u32,
    /// The link-local source that resolves here by interface-ID inference
    /// (the `~` display form), for IPv6 global/ULA entries, once such a
    /// source was actually heard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_from: Option<String>,
    /// The longest remaining TTL among the owners' announcements: how
    /// long the entry stays live.
    pub ttl_remaining_secs: u32,
    /// Other ingress interfaces the same address was announced on: what a
    /// bare source label's cross-interface fallback can reach; an unnamed
    /// one reads `if#<index>`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_on: Vec<String>,
    /// Owner names, preferred first.
    pub owners: Vec<DumpAddressOwner>,
}

/// One candidate owner name of an address-book entry.
#[derive(serde::Serialize)]
pub struct DumpAddressOwner {
    pub name: String,
    /// Announcing source: the owner itself, or another address
    /// announcing it.
    pub announcer: String,
    /// Announced by the address itself, not a third party.
    pub own: bool,
    /// Why the name ranks where it does (own, host, local, alpha).
    pub basis: String,
}

#[derive(serde::Serialize)]
pub struct StateDump {
    pub metadata: Metadata,
    /// Present for a capture replay only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<DumpCapture>,
    pub passive: bool,
    pub services: Vec<DumpService>,
    /// Live browse set, as stored (lowercase, dotless).
    pub service_types: Vec<String>,
    pub diagnostics: BTreeMap<String, u64>,
    pub enum_groups: Vec<RawGroup>,
    pub unresolved: Vec<RawGroup>,
    /// Authoritative per-interest query state (uncapped).
    pub interests: Vec<DumpInterest>,
    /// How long a question row stays listed after its querier last
    /// asked (#238): the time span every `questions` list covers.
    /// `questions_truncated` means only the safety cap dropped rows.
    pub question_window_secs: u64,
    pub anomalies: Vec<DumpAnomaly>,
    /// The record cache itself, whatever the views show (#473).
    pub records: DumpRecords,
    /// What the device address book knows (#575), the same snapshot the
    /// overlay shows: every `source_names` field resolves from here.
    pub address_book: Vec<DumpAddressBookEntry>,
}

/// Wall-clock ISO8601 (`%Y-%m-%dT%H:%M:%S%.6fZ`) for an `Instant` by
/// subtracting its elapsed time from now. Falls back to now on underflow.
pub fn instant_to_iso(at: Instant) -> String {
    let (now, wall) = (Instant::now(), SystemTime::now());
    // A first-anchored capture replay stamps later packets ahead of now
    // (#471); `elapsed` would clamp them to now.
    let st = if at > now {
        wall.checked_add(at - now)
    } else {
        wall.checked_sub(now - at)
    };
    system_time_to_iso(st.unwrap_or(wall))
}

pub fn system_time_to_iso(st: SystemTime) -> String {
    let ts = jiff::Timestamp::try_from(st).unwrap_or_else(|_| jiff::Timestamp::now());
    ts.to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%S%.6fZ")
        .to_string()
}

pub fn dump_timestamp_iso() -> String {
    system_time_to_iso(SystemTime::now())
}

/// Shannon entropy in bits per character.
fn shannon_entropy(s: &str) -> f64 {
    let mut counts = HashMap::new();
    let mut n = 0u64;
    for c in s.chars() {
        *counts.entry(c).or_insert(0u64) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Whether a TXT value looks like a token/key/hash: long, single-token
/// charset (hex/base64/UUID-style, no spaces), and dense. Short values
/// and human-readable text (URLs, names, phrases) never match. The 3.2
/// floor also catches repetitive hex device IDs, which carry less
/// entropy but are fingerprints all the same.
pub fn is_high_entropy_value(v: &str) -> bool {
    v.len() >= 20
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-' | '.'))
        && shannon_entropy(v) >= 3.2
}

/// Whether an IP literal is publicly routable (i.e. not private,
/// loopback, link-local, unique-local, multicast, or documentation).
/// IPv4-mapped IPv6 addresses are judged by their IPv4 part.
fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let first = v.octets()[0];
            // 0/8 ("this network") and 240/4 (reserved, broadcast) have
            // no stable std predicate.
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || first == 0
                || first >= 240)
        }
        std::net::IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public_ip(&std::net::IpAddr::V4(v4));
            }
            let s = v.segments();
            // 2001:db8::/32 (documentation) has no stable std predicate.
            let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
            !(is_documentation
                || v.is_loopback()
                || v.is_unspecified()
                || v.is_unicast_link_local()
                || v.is_unique_local()
                || v.is_multicast())
        }
    }
}

/// Whether a URL host is publicly reachable. Single-label names and
/// home-network suffixes (mDNS, homenet, router pseudo-TLDs) count as
/// private; anything else (e.g. a DynDNS hostname) counts as public.
fn is_public_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    // `url` keeps IPv6 hosts bracketed in `host_str`.
    if let Ok(ip) = h
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        return is_public_ip(&ip);
    }
    if !h.contains('.') {
        return false;
    }
    for suf in [
        ".local",
        ".localhost",
        ".invalid",
        ".internal",
        ".lan",
        ".home",
        ".home.arpa",
        ".repeater",
    ] {
        if h.ends_with(suf) {
            return false;
        }
    }
    true
}

/// Whether a TXT value is a URL (`scheme://...`) pointing at a publicly
/// reachable host. Parsing follows the WHATWG URL standard via the `url`
/// crate (userinfo, ports, bracketed IPv6 handled there); the
/// public/private verdict stays local policy below. LAN URLs (RFC 1918,
/// link-local, `.local`, home-router names) stay visible since they are
/// the debugging payload.
pub fn is_public_url(v: &str) -> bool {
    let Ok(url) = url::Url::parse(v) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    is_public_host(host)
}

/// The masked form of a public IPv6 literal, keeping the first and last
/// hextet (`2003:*REDACTED*:7927`) so prefix and host tail stay useful
/// for debugging; `None` for anything else. Global unicast addresses are
/// stable device fingerprints; link-local, unique-local, loopback,
/// multicast, documentation and plain IPv4 stay visible. An IPv4-mapped
/// address is masked when its IPv4 part is public. A `%scope` suffix is
/// ignored.
fn masked_public_ipv6(addr: &str) -> Option<String> {
    let unscoped = addr.trim().split('%').next().unwrap_or("");
    match unscoped.parse::<std::net::IpAddr>() {
        Ok(ip @ std::net::IpAddr::V6(v6)) if is_public_ip(&ip) => {
            let s = v6.segments();
            Some(format!("{:x}:*REDACTED*:{:x}", s[0], s[7]))
        }
        _ => None,
    }
}

/// Mask a source label's public IPv6 address (`[addr]:port`, optionally
/// followed by `@iface`), keeping the port and interface; `None` for
/// anything else.
fn masked_source_label(label: &str) -> Option<String> {
    let (addr, tail) = label.strip_prefix('[')?.split_once(']')?;
    masked_public_ipv6(addr).map(|masked| format!("[{masked}]{tail}"))
}

/// Mask every public IPv6 literal and source label among the words of
/// `text`, ignoring a leading `(` and a trailing `,`, `;` or `)`, leaving
/// everything else as is. Word-wise, so an address that prefixes another
/// never rewrites part of the longer one.
pub fn redact_ip_words(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            let inner = word.trim_start_matches('(');
            let head = &word[..word.len() - inner.len()];
            let token = inner.trim_end_matches([',', ';', ')']);
            let tail = &inner[token.len()..];
            match masked_public_ipv6(token).or_else(|| masked_source_label(token)) {
                Some(masked) => format!("{head}{masked}{tail}"),
                None => word.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Redact a bare public IPv6 literal (see `masked_public_ipv6`);
/// anything else passes through unchanged.
pub fn redact_ip_literal(rdata: &str) -> String {
    masked_public_ipv6(rdata).unwrap_or_else(|| rdata.to_string())
}

/// Redact the addresses of a source label (`[addr]:port`, optionally
/// followed by `@iface`, as `RawRecord::source_label` writes it), or of a
/// `, `-joined list of them, keeping ports and interfaces. IPv4,
/// link-local and other non-public sources pass through unchanged.
pub fn redact_source(labels: &str) -> String {
    labels
        .split(", ")
        .map(|label| masked_source_label(label).unwrap_or_else(|| label.to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Redact a `key=value` pair, keeping the key so dumps stay comparable:
/// high-entropy tokens and publicly reachable URLs become `key=*REDACTED*`,
/// public IPv6 literals keep their first and last hextet
/// (`key=2003:*REDACTED*:7927`). Pairs without `=` or with ordinary
/// values pass through.
pub fn redact_txt_value(pair: &str) -> String {
    let Some((k, v)) = pair.split_once('=') else {
        return pair.to_string();
    };
    if is_high_entropy_value(v) || is_public_url(v) {
        format!("{k}=*REDACTED*")
    } else if let Some(masked) = masked_public_ipv6(v) {
        format!("{k}={masked}")
    } else {
        pair.to_string()
    }
}

/// Redact an `"; "`-joined TXT rdata string pair-wise.
pub fn redact_txt_rdata(rdata: &str) -> String {
    rdata
        .split("; ")
        .map(redact_txt_value)
        .collect::<Vec<_>>()
        .join("; ")
}

/// File stem (`20260207T120102.089898`).
pub fn file_stem_iso() -> String {
    file_stem_of(SystemTime::now())
}

fn file_stem_of(st: SystemTime) -> String {
    let ts = jiff::Timestamp::try_from(st).unwrap_or_else(|_| jiff::Timestamp::now());
    ts.to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .strftime("%Y%m%dT%H%M%S%.6f")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instant_to_iso_places_a_future_instant_in_the_future() {
        // A first-anchored replay stamps later packets ahead of now.
        let at = Instant::now() + std::time::Duration::from_secs(100);
        let iso: jiff::Timestamp = instant_to_iso(at).parse().unwrap();
        let ahead = iso.as_second() - jiff::Timestamp::now().as_second();
        assert!((99..=100).contains(&ahead), "{ahead}");
    }

    #[test]
    fn instant_to_iso_is_parseable() {
        let s = instant_to_iso(Instant::now());
        assert!(s.ends_with('Z'), "got: {s}");
        assert!(s.parse::<jiff::Timestamp>().is_ok(), "got: {s}");
    }

    #[test]
    fn system_time_to_iso_pins_the_dump_format() {
        assert_eq!(
            system_time_to_iso(SystemTime::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
        // Worked from the epoch: 2023-11-14T22:13:20.001234Z.
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 1_234_567);
        assert_eq!(system_time_to_iso(t), "2023-11-14T22:13:20.001234Z");
    }

    #[test]
    fn file_stem_pins_the_dump_file_name_format() {
        assert_eq!(
            file_stem_of(SystemTime::UNIX_EPOCH),
            "19700101T000000.000000"
        );
        // Worked from the epoch: 20231114T221320.001234.
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 1_234_567);
        assert_eq!(file_stem_of(t), "20231114T221320.001234");
    }

    #[test]
    fn redact_source_masks_public_ipv6_keeping_port_and_iface() {
        assert_eq!(
            redact_source("[2003:e8:bf10:9500::1]:5353@eth0"),
            "[2003:*REDACTED*:1]:5353@eth0"
        );
        assert_eq!(
            redact_source("[2003:e8:bf10:9500::1]:5353"),
            "[2003:*REDACTED*:1]:5353"
        );
        for kept in [
            "192.168.1.3:5353@eth0",
            "[fe80::1%2]:5353",
            "[fe80::1]:5353%eth0",
            "[fd00::1]:5353@eth0",
            "self",
            "[2003::1",
        ] {
            assert_eq!(redact_source(kept), kept);
        }
        // Several responders' labels, joined.
        assert_eq!(
            redact_source("[2003::1]:5353@eth0, 192.168.1.3:5353@eth0, [2003::2]:5353@wlan0"),
            "[2003:*REDACTED*:1]:5353@eth0, 192.168.1.3:5353@eth0, [2003:*REDACTED*:2]:5353@wlan0"
        );
    }

    #[test]
    fn redact_ip_words_masks_source_labels_in_text() {
        assert_eq!(
            redact_ip_words("box ([2003::1]:5353@eth0, [fd00::1]:5353) answers 2003::2;"),
            "box ([2003:*REDACTED*:1]:5353@eth0, [fd00::1]:5353) answers 2003:*REDACTED*:2;"
        );
    }

    #[test]
    fn redaction_keeps_keys_and_ordinary_values() {
        // Real device fingerprints are redacted, keys kept.
        assert_eq!(
            redact_txt_value("id=328FEBD442638273B38340E9AFE1E9CB"),
            "id=*REDACTED*"
        );
        // Repetitive hex still counts: low entropy, but a fingerprint.
        assert_eq!(
            redact_txt_value("id=8CED8754FF25F0C2D5A6E25CCD5E8A5F"),
            "id=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("pk=23d94723d5f4df84cfa99ae4e131ec1d6fe081864b7456de66a09ab037021af8"),
            "pk=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("gid=01518384-aa7a-4445-b1f2-1b0438a16d5a"),
            "gid=*REDACTED*"
        );
        // Short values, human text, and keyless pairs pass through.
        assert_eq!(redact_txt_value("fn=Schreibtisch"), "fn=Schreibtisch");
        assert_eq!(redact_txt_value("rm="), "rm=");
        assert_eq!(redact_txt_value("bare-flag"), "bare-flag");
        assert_eq!(
            redact_txt_rdata("id=328FEBD442638273B38340E9AFE1E9CB; fn=Schreibtisch"),
            "id=*REDACTED*; fn=Schreibtisch"
        );
    }

    #[test]
    fn redaction_redacts_public_urls_keeps_lan_urls() {
        // Public DynDNS hostname: redacted.
        assert_eq!(
            redact_txt_value("external_url=https://ha.knulp.home64.de"),
            "external_url=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("base_url=https://example.com:443/a?b=c"),
            "base_url=*REDACTED*"
        );
        // LAN literals, link-local, and home-network names stay visible.
        assert_eq!(
            redact_txt_value("internal_url=http://192.168.178.27:8095"),
            "internal_url=http://192.168.178.27:8095"
        );
        assert_eq!(
            redact_txt_value("path=http://fritz.box:49000/avmnexusdesc.xml"),
            "path=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("x=http://[fe80::1]:8123/"),
            "x=http://[fe80::1]:8123/"
        );
        // Userinfo and odd ports are the parser's problem, not ours.
        assert_eq!(
            redact_txt_value("x=http://user:pass@public.example.com:8080/a"),
            "x=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("x=rtsp://camera.example.com/stream"),
            "x=*REDACTED*"
        );
        assert_eq!(
            redact_txt_value("path=http://printer.local.:9100/x"),
            "path=http://printer.local.:9100/x"
        );
        assert_eq!(
            redact_txt_value("x=http://router.home.arpa/"),
            "x=http://router.home.arpa/"
        );
        assert_eq!(
            redact_txt_value("external_url=https://nic.box/account"),
            "external_url=*REDACTED*"
        );
        // Not a URL at all: untouched.
        assert_eq!(
            redact_txt_value("model=SHIELD Android TV"),
            "model=SHIELD Android TV"
        );
    }

    #[test]
    fn redaction_redacts_public_ipv6_keeps_scope() {
        // Global unicast keeps first and last hextet only.
        assert_eq!(
            redact_txt_value("ipv6=2003:e8:bf10:9500:38e1:a9ff:fe2c:7927"),
            "ipv6=2003:*REDACTED*:7927"
        );
        assert_eq!(
            redact_ip_literal("2003:e8:bf10:9500:38e1:a9ff:fe2c:7927"),
            "2003:*REDACTED*:7927"
        );
        // Link-local, ULA, loopback, and IPv4 stay visible.
        assert_eq!(
            redact_txt_value("ipv6=fe80::38e1:a9ff:fe2c:7927"),
            "ipv6=fe80::38e1:a9ff:fe2c:7927"
        );
        assert_eq!(redact_txt_value("ip6=fd00::1"), "ip6=fd00::1");
        assert_eq!(redact_ip_literal("::1"), "::1");
        assert_eq!(redact_ip_literal("192.168.178.30"), "192.168.178.30");
    }

    #[test]
    fn redaction_masks_scoped_public_ipv6_everywhere() {
        let scoped = "2003:e8:bf10:9500:38e1:a9ff:fe2c:7927%eth0";
        assert_eq!(
            redact_txt_value(&format!("ipv6={scoped}")),
            "ipv6=2003:*REDACTED*:7927"
        );
        assert_eq!(redact_ip_literal(scoped), "2003:*REDACTED*:7927");
        assert_eq!(
            redact_ip_words(&format!("seen at {scoped}, fe80::1%eth0")),
            "seen at 2003:*REDACTED*:7927, fe80::1%eth0"
        );
    }

    #[test]
    fn redaction_judges_bracketed_ipv6_url_hosts() {
        assert_eq!(
            redact_txt_value("x=http://[2003:e8::1]:8123/"),
            "x=*REDACTED*"
        );
        for pair in [
            "x=http://[fe80::1]:8123/",
            "x=http://[fd00::1]/",
            "x=http://[::1]/",
        ] {
            assert_eq!(redact_txt_value(pair), pair);
        }
    }

    #[test]
    fn redaction_keeps_ipv4_url_hosts_at_private_range_edges() {
        for pair in [
            "x=http://10.0.0.1/",
            "x=http://172.31.255.1/",
            "x=http://169.254.1.1/",
            "x=http://127.0.0.1:8080/",
            "x=http://0.0.0.0/",
            "x=http://255.255.255.255/",
        ] {
            assert_eq!(redact_txt_value(pair), pair);
        }
        assert_eq!(redact_txt_value("x=http://172.32.0.1/"), "x=*REDACTED*");
        assert_eq!(redact_txt_value("x=http://8.8.8.8/"), "x=*REDACTED*");
    }

    #[test]
    fn redaction_keeps_mapped_private_and_documentation_ipv6() {
        assert_eq!(
            redact_ip_literal("::ffff:192.168.1.1"),
            "::ffff:192.168.1.1"
        );
        assert_eq!(redact_ip_literal("2001:db8::1"), "2001:db8::1");
        assert_eq!(redact_txt_value("ip6=2001:db8::1"), "ip6=2001:db8::1");
        // A public IPv4 part keeps the mapped address masked as IPv6.
        assert_eq!(redact_ip_literal("::ffff:8.8.8.8"), "0:*REDACTED*:808");
    }
}
