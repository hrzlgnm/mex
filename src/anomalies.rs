// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use crate::browse::rtype;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::browse::{is_enum_name, rtype_from_str, RawRecord, ENUM_SERVICE};

mod header;
mod naming;
mod placement;
mod questions;
mod rate;
mod records;
mod resolve;
mod scope;
pub(crate) use naming::display_subtype;
pub(crate) use naming::is_mdns_domain;
use naming::*;
pub(crate) use questions::is_one_shot_querier;
pub(crate) use questions::unicast_style_verdict;
pub(crate) use questions::unsupported_type_verdict;
use questions::*;
use records::*;
use resolve::*;
pub(crate) use scope::collapse_questions;
pub(crate) use scope::identity_counts;
pub(crate) use scope::visible_scope;

/// Service identity carried by findings: the service's presentation-form
/// name (`browse::instance_name`, instance label escaped), or
/// `enumeration` for enumeration-row answers. Single definition shared
/// by the analyzer and the pane filters so the two cannot drift.
pub const ENUMERATION_SERVICE: &str = "enumeration";

/// Catch-all service identity for out-of-scope sightings whose owner
/// name matches no known service, unresolved instance or host (e.g. a
/// router's `fritz.box.` SOA). Shown in the diagnostics overlay and dumps.
pub const UNATTRIBUTED_SERVICE: &str = "unattributed";

/// Types mex accepts both as mDNS answers and as questions: A, NS,
/// CNAME, PTR, HINFO, TXT, AAAA, SRV. HINFO is in because Avahi can
/// publish it (`publish-hinfo=yes`). `browse::RTYPE_NAMES` names exactly
/// these plus NSEC and ANY (a test keeps them in step).
fn is_mdns_common_type(rtype: u16) -> bool {
    matches!(
        rtype,
        rtype::A
            | rtype::NS
            | rtype::CNAME
            | rtype::PTR
            | rtype::HINFO
            | rtype::TXT
            | rtype::AAAA
            | rtype::SRV
    )
}

/// Record types mex accepts as mDNS answers: the common types plus
/// NSEC (negative answers, RFC 6762 §6.1). Every other type is out of
/// scope: never decoded, never an Answers row, only a sighting behind
/// a finding. Single source of truth for ingest routing, parsing and
/// verdicts.
pub(crate) fn is_mdns_answer_type(rtype: u16) -> bool {
    is_mdns_common_type(rtype) || rtype == rtype::NSEC
}

/// Question types mex accepts: the common types plus ANY (255); NSEC
/// is answer-only (responders send it unasked). Every other QTYPE is
/// out of scope: never a Questions row, only a sighting behind a
/// finding.
pub(crate) fn is_mdns_question_type(rtype: u16) -> bool {
    is_mdns_common_type(rtype) || rtype == rtype::ANY
}

/// Service identity for a confirmed or unresolved instance: its
/// presentation-form name (`browse::instance_name`), so a dot inside
/// the instance label never merges two instances (#386).
pub fn service_id(instance: &str, service_type: &str) -> String {
    crate::browse::instance_name(instance, service_type)
}

/// Finding owner for a record or question owned by a hostname (an SRV
/// target): the lowercased name without its root dot. One host backs
/// many services, so host-owned evidence is recorded once, under the
/// host, and every service on it shows it in a `host` block.
pub fn host_id(hostname: &str) -> String {
    name_key(hostname)
}

/// A name as a comparison key: ASCII case folded (RFC 6762 §16) and the
/// root dot dropped, so `Host.local.` and `host.local` are one name.
pub fn name_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// The one-second floor between two multicasts of one thing on one interface
/// (RFC 6762 §5.2, §6), also how far back a copy's trigger can lie.
pub(crate) use rate::MIN_GAP;

/// Severity of an anomaly: errors are clear RFC violations, warnings are
/// likely misconfigurations, informational notes are observations.
/// Ordered lowest first. The default is the lowest, `Info`: as a
/// `--min-severity` it hides nothing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Severity {
    #[default]
    Info,
    Warning,
    Error,
}

impl Severity {
    /// Order for picking the worst of several findings (error highest).
    pub fn rank(self) -> u8 {
        severity_rank(self)
    }

    /// Every severity, lowest first.
    pub const ALL: [Severity; 3] = [Severity::Info, Severity::Warning, Severity::Error];

    /// The severity named by `name` (`as_str`), ignoring ASCII case.
    pub fn from_name(name: &str) -> Option<Severity> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str().eq_ignore_ascii_case(name))
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// Stable machine-readable identifier for an anomaly kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AnomalyKind {
    UnresolvedSrvTarget,
    UnicastStyleResponse,
    UnsupportedType,
    UnsupportedQuestion,
    NsecInvertedBitmap,
    TtlLow,
    TtlHigh,
    TtlMismatch,
    TtlUnstable,
    NonUtf8,
    SharedFlush,
    NoFlush,
    TxtOversize,
    SrvTarget,
    SrvPriorityWeight,
    TypeFormat,
    EnumSubtype,
    ConflictingAnswers,
    QueryRateLimit,
    MulticastStorm,
    QueryAaBit,
    MisplacedKnownAnswer,
    KnownAnswerIgnored,
}

impl AnomalyKind {
    /// Every kind, in declaration order: the `--no-<kind>` flags are
    /// generated from it (#506).
    pub const ALL: [AnomalyKind; 23] = [
        AnomalyKind::UnresolvedSrvTarget,
        AnomalyKind::UnicastStyleResponse,
        AnomalyKind::UnsupportedType,
        AnomalyKind::UnsupportedQuestion,
        AnomalyKind::NsecInvertedBitmap,
        AnomalyKind::TtlLow,
        AnomalyKind::TtlHigh,
        AnomalyKind::TtlMismatch,
        AnomalyKind::TtlUnstable,
        AnomalyKind::NonUtf8,
        AnomalyKind::SharedFlush,
        AnomalyKind::NoFlush,
        AnomalyKind::TxtOversize,
        AnomalyKind::SrvTarget,
        AnomalyKind::SrvPriorityWeight,
        AnomalyKind::TypeFormat,
        AnomalyKind::EnumSubtype,
        AnomalyKind::ConflictingAnswers,
        AnomalyKind::QueryRateLimit,
        AnomalyKind::MulticastStorm,
        AnomalyKind::QueryAaBit,
        AnomalyKind::MisplacedKnownAnswer,
        AnomalyKind::KnownAnswerIgnored,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            AnomalyKind::UnresolvedSrvTarget => "unresolved-srv-target",
            AnomalyKind::UnicastStyleResponse => "unicast-style-response",
            AnomalyKind::UnsupportedType => "unsupported-type",
            AnomalyKind::UnsupportedQuestion => "unsupported-question",
            AnomalyKind::NsecInvertedBitmap => "nsec-inverted-bitmap",
            AnomalyKind::TtlLow => "ttl-low",
            AnomalyKind::TtlHigh => "ttl-high",
            AnomalyKind::TtlMismatch => "ttl-mismatch",
            AnomalyKind::TtlUnstable => "ttl-unstable",
            AnomalyKind::NonUtf8 => "non-utf8-name",
            AnomalyKind::SharedFlush => "shared-flush",
            AnomalyKind::NoFlush => "no-flush",
            AnomalyKind::TxtOversize => "txt-oversize",
            AnomalyKind::SrvTarget => "srv-target",
            AnomalyKind::SrvPriorityWeight => "srv-priority-weight",
            AnomalyKind::TypeFormat => "type-format",
            AnomalyKind::EnumSubtype => "enum-subtype",
            AnomalyKind::ConflictingAnswers => "conflicting-answers",
            AnomalyKind::QueryRateLimit => "query-rate-limit",
            AnomalyKind::MulticastStorm => "multicast-storm",
            AnomalyKind::QueryAaBit => "query-aa-bit",
            AnomalyKind::MisplacedKnownAnswer => "misplaced-known-answer",
            AnomalyKind::KnownAnswerIgnored => "known-answer-ignored",
        }
    }

    /// Whether the TTL itself is the problem (marks the TTL cell, not the type).
    pub fn is_ttl(self) -> bool {
        matches!(
            self,
            AnomalyKind::TtlLow
                | AnomalyKind::TtlHigh
                | AnomalyKind::TtlMismatch
                | AnomalyKind::TtlUnstable
        )
    }

    /// Whether this is a demand-side (observed question) finding.
    pub fn is_question(self) -> bool {
        matches!(
            self,
            AnomalyKind::UnsupportedQuestion
                | AnomalyKind::QueryRateLimit
                | AnomalyKind::QueryAaBit
                | AnomalyKind::MisplacedKnownAnswer
        )
    }
}

impl std::fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialOrd for AnomalyKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AnomalyKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

/// One RFC-referenced anomaly. All strings are owned so the analyzer stays
/// a pure snapshot function with no borrows into browser state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anomaly {
    /// Stable machine-readable identifier (`unresolved-srv-target`, `unicast-style-response`, ...).
    pub kind: AnomalyKind,
    pub severity: Severity,
    /// Owning service as its presentation-form name (`service_id`), or
    /// `enumeration` for enumeration-row answers.
    pub service: String,
    pub record_name: Option<String>,
    pub rtype: Option<u16>,
    pub rtype_str: Option<String>,
    pub rdata: Option<String>,
    pub source: Option<String>,
    pub message: String,
    /// RFC reference, e.g. `RFC 6762 §10.2`.
    pub rfc: &'static str,
    /// RFC obligation level: `MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`,
    /// or `MAY`. Separates violations from recommendation deviations.
    /// Empty when the cited text carries no RFC 2119 keyword (descriptive
    /// statements and heuristics); views then show the citation alone.
    pub requirement: &'static str,
    /// Response context for record-level findings whose verdict depends
    /// on where and why the record arrived (unicast-style responses):
    /// the DNS section, and the question it most likely answered.
    pub response: Option<ResponseContext>,
    /// Responder groups behind a `conflicting-answers` finding (#247):
    /// sources announcing one identical address set. Empty otherwise.
    pub responders: Vec<Responder>,
    /// The host a host-owned finding is about (host id form). It is set
    /// by the app after analysis, when it files the finding on that host's
    /// header (`service`), which for an alternate SRV target is another
    /// host's (#489). `None` for findings no claimed host owns. Not part
    /// of the dedup key.
    pub host: Option<String>,
}

/// Sources that announce the same address set for a hostname on one
/// interface, with the device name behind them when one is known (#246).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Responder {
    pub sources: Vec<String>,
    pub name: Option<String>,
    pub addresses: Vec<String>,
}

/// Where a flagged record sat in its response and what asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseContext {
    pub section: crate::browse::RecordSection,
    pub trigger: Option<crate::browse::QueryTrigger>,
}

/// A service slice for analysis: borrows browser state, owns nothing.
/// The answers are the rows the service shows — its own plus its
/// hosts' (#460) — borrowed from the caller's row storage.
pub struct ServiceView<'a> {
    pub instance: &'a str,
    pub service_type: &'a str,
    pub answers: &'a [&'a RawRecord],
    pub subtypes: &'a [Vec<u8>],
    /// Address types (1, 28) the service's own responder denies via NSEC
    /// (#245), each for one host or (`None`) every host of the service:
    /// their lookups are not judged.
    pub denied_address_types: Vec<(u16, Option<String>)>,
}

/// Snapshot input for the analyzer. Built by the caller from live browser
/// state; the analyzer never touches query scheduling, ingest, or expiry.
pub struct Snapshot<'a> {
    pub services: Vec<ServiceView<'a>>,
    pub enum_answers: Vec<&'a RawRecord>,
    /// Lowercased hostnames with a queued address (suppresses
    /// `unresolved-srv-target` while the address is in flight).
    pub pending_hosts: HashSet<String>,
    /// Observed questions flattened across services, unresolved instances,
    /// and enumeration rows. The owning service id rides along
    /// (`service_id`, or `enumeration`).
    pub questions: Vec<QuestionView<'a>>,
    /// Out-of-scope records kept only as evidence (never answer rows),
    /// with their attributed service id (or `unattributed`).
    pub sightings: Vec<(String, &'a RawRecord)>,
    /// Live A/AAAA announcements per hostname that a live service points
    /// at (selected host or live SRV target), for `conflicting-answers`.
    pub host_addresses: Vec<HostAddressView<'a>>,
    /// The cache's host store as filed (#478): every host with its rows
    /// (A/AAAA, host NSEC, HINFO, …), each held once, whether or not a
    /// service claims the host. The rate check reads host-owned records
    /// here, once per host, instead of once per service that shows them.
    pub host_rows: Vec<HostRowsView<'a>>,
    /// Every host a service claims (live SRV target or last-known
    /// hostname), host id form: who may own a per-responder finding
    /// (bursts, known answers) instead of `unattributed` (#489).
    pub claimed_hosts: HashSet<String>,
    /// Devices behind responder and querier sources (#246), keyed by
    /// address plus ingress interface: for finding messages only, never
    /// part of a finding's identity.
    pub device_names: BTreeMap<(std::net::IpAddr, String, u32), DeviceLabel>,
}

/// The device behind a source address, as finding messages name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLabel {
    /// The device's identity (`host_id` of its preferred name): an
    /// exact and an inferred match of one device share it.
    pub id: String,
    /// Display form, `~`-prefixed when inferred.
    pub name: String,
}

/// Every A/AAAA record mex holds for one hostname (host id form).
pub struct HostAddressView<'a> {
    pub host: String,
    pub records: Vec<&'a RawRecord>,
}

/// One host's rows in the cache's host store (#478): the host header its
/// findings go on (host id form: the host itself, or for an alternate SRV
/// target the header of a service naming it, #484), every row it owns
/// whatever its liveness, and whether a service claims it (live SRV
/// target or last-known hostname); unclaimed, its findings go under
/// `unattributed`.
pub struct HostRowsView<'a> {
    pub host: String,
    pub records: Vec<&'a RawRecord>,
    pub claimed: bool,
}

/// One observed question for analysis: borrows the row, owns the small
/// service id string.
#[derive(Clone, Debug)]
pub struct QuestionView<'a> {
    pub service: String,
    pub name: &'a str,
    pub rtype: u16,
    pub rtype_str: &'a str,
    /// The querier's socket address: port checks (one-shot, our own
    /// port-0 sends) need it as an address.
    pub source: SocketAddr,
    /// The querier as findings name it: `address@iface` (or the IPv6
    /// zone) when the ingress interface is known, like
    /// `RawRecord::source_label`, so one address on two interfaces stays two
    /// findings.
    pub source_label: String,
    /// The ingress interface it was asked on (interface name and index), when
    /// the view stands for one asking: a question sighting. `None` for a
    /// Questions row, which stands for every interface the querier asked on.
    pub iface: Option<(&'a str, u32)>,
}

/// One transmitted A/AAAA lookup for a live SRV target.
#[derive(Clone, Debug)]
pub struct AddressQueryView {
    pub service: String,
    pub hostname: String,
    pub rtype: u16,
    pub transmitted_at: Instant,
    pub interfaces: String,
}

fn is_live(rec: &RawRecord, now: Instant) -> bool {
    rec.is_live_at(now)
}

/// Responders on one interface announcing different live address sets for one
/// hostname and family (#247). Sources with identical sets form one
/// responder group (one device on several transports); a source with no
/// address of a family is absent from that family. Groups that answer
/// from an address the hostname announces on that interface (either family)
/// are the host itself, one NIC each, and merge into one responder: a
/// multi-homed host answering per interface (RFC 6762 §6.2, §14) is not
/// a conflict (#271). Warning when any
/// disagreeing record claims uniqueness (cache-flush, RFC 6762 §9) or the
/// name is in an mDNS domain (unique there, §8/§9); Info otherwise
/// (e.g. `fritz.box` from a mesh: an observation, not a violation).
fn check_conflicting_answers(
    view: &HostAddressView<'_>,
    names: &BTreeMap<(std::net::IpAddr, String, u32), DeviceLabel>,
    now: Instant,
    out: &mut Vec<Anomaly>,
) {
    use std::collections::{BTreeMap, BTreeSet};
    // (family, interface) -> source -> (label, addresses), plus any flush bit.
    type Sets = BTreeMap<SocketAddr, (String, BTreeSet<String>)>;
    // Interface = interface name plus index: a name can be unknown, and two
    // unnamed interfaces must not merge.
    let mut groups: BTreeMap<(u16, String, u32), (Sets, bool)> = BTreeMap::new();
    // (interface) -> every address the hostname announces there, both families.
    let mut host_ips: BTreeMap<(String, u32), BTreeSet<std::net::IpAddr>> = BTreeMap::new();
    for rec in &view.records {
        if !matches!(rec.rtype, rtype::A | rtype::AAAA) || !is_live(rec, now) {
            continue;
        }
        let ip = rec.rdata.trim().parse::<std::net::IpAddr>();
        if let Ok(ip) = ip {
            host_ips
                .entry((rec.iface.clone(), rec.ifindex))
                .or_default()
                .insert(ip);
        }
        let addr = ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| rec.rdata.trim().to_string());
        let (sets, flush) = groups
            .entry((rec.rtype, rec.iface.clone(), rec.ifindex))
            .or_default();
        *flush |= rec.flush_bit;
        sets.entry(rec.source)
            .or_insert_with(|| (rec.source_label(), BTreeSet::new()))
            .1
            .insert(addr);
    }
    for ((rtype, iface, ifindex), (sets, flush)) in groups {
        // Identical sets are one responder (one device, several sources).
        let mut by_set: BTreeMap<BTreeSet<String>, Vec<(SocketAddr, String)>> = BTreeMap::new();
        for (source, (label, addrs)) in sets {
            by_set.entry(addrs).or_default().push((source, label));
        }
        // The host's own groups (one per NIC) merge into one responder.
        let own = host_ips.get(&(iface.clone(), ifindex));
        let is_host = |sources: &[(SocketAddr, String)]| {
            own.is_some_and(|ips| sources.iter().any(|(s, _)| ips.contains(&s.ip())))
        };
        // Re-keyed by the merged set, so a responder agreeing with the
        // host as a whole is still the same set.
        let (host, mut by_set): (BTreeMap<_, _>, BTreeMap<_, _>) = by_set
            .into_iter()
            .partition(|(_, sources)| is_host(sources));
        if !host.is_empty() {
            let mut host_addrs = BTreeSet::new();
            let mut host_sources = Vec::new();
            for (addrs, sources) in host {
                host_addrs.extend(addrs);
                host_sources.extend(sources);
            }
            by_set.entry(host_addrs).or_default().extend(host_sources);
        }
        if by_set.len() < 2 {
            continue;
        }
        let responders: Vec<Responder> = by_set
            .into_iter()
            .map(|(addrs, sources)| Responder {
                name: sources.iter().find_map(|(s, _)| {
                    names
                        .get(&(s.ip(), iface.clone(), ifindex))
                        .map(|d| d.name.clone())
                }),
                sources: sources.into_iter().map(|(_, label)| label).collect(),
                addresses: addrs.into_iter().collect(),
            })
            .collect();
        let family = if rtype == rtype::A { "A" } else { "AAAA" };
        let severity = if flush || is_mdns_domain(&view.host) {
            Severity::Warning
        } else {
            Severity::Info
        };
        let iface = match (iface.is_empty(), ifindex) {
            (false, _) => format!(" on {iface}"),
            (true, 0) => String::new(),
            (true, index) => format!(" on #{index}"),
        };
        let detail: Vec<String> = responders
            .iter()
            .map(|r| {
                let who = match &r.name {
                    Some(name) => format!("{} ({name})", r.sources.join(", ")),
                    None => r.sources.join(", "),
                };
                format!("{who} → {}", r.addresses.join(", "))
            })
            .collect();
        out.push(Anomaly {
            host: None,
            kind: AnomalyKind::ConflictingAnswers,
            severity,
            service: view.host.clone(),
            record_name: Some(view.host.clone()),
            rtype: Some(rtype),
            rtype_str: Some(family.to_string()),
            rdata: None,
            source: None,
            message: format!(
                "{} responders disagree on {} {family}{iface}: {}",
                responders.len(),
                view.host,
                detail.join("; ")
            ),
            rfc: "RFC 6762 §9",
            requirement: "",
            response: None,
            responders,
        });
    }
}

/// Analyze a snapshot, returning deduped anomalies sorted by severity then kind.
/// Dedup key is (kind, service, name, type, rdata, source): the same record
/// seen from several sources yields one anomaly per source, so each source's
/// Answers row shows its own finding.
#[cfg(test)]
pub fn analyze(snap: &Snapshot) -> Vec<Anomaly> {
    analyze_observations(snap, &[], &[], &[])
}

/// Analyze browser state and retained response packets. Packet-scoped checks
/// use `events` rather than inferring responder behavior from the cache.
pub fn analyze_observations(
    snap: &Snapshot,
    events: &[crate::browse::Event],
    own_sends: &[crate::browse::OwnSend],
    address_queries: &[AddressQueryView],
) -> Vec<Anomaly> {
    // RFC 6762 §18.3, §18.11: a message with a non-zero OPCODE, or a
    // response with a non-zero RCODE, carries no mDNS meaning, so no check
    // counts it (#427, #435). Copied only when one is retained, which is
    // rare.
    let kept: Vec<crate::browse::Event>;
    let events = if events.iter().any(crate::browse::Event::is_ignored) {
        kept = events
            .iter()
            .filter(|ev| !ev.is_ignored())
            .cloned()
            .collect();
        &kept[..]
    } else {
        events
    };
    let now = Instant::now();
    let mut out: Vec<Anomaly> = Vec::new();

    let mut host_has_addr: HashSet<(String, u16)> = HashSet::new();
    let mut host_addr_latest: HashMap<(String, u16), Instant> = HashMap::new();
    for svc in &snap.services {
        for rec in svc.answers {
            if matches!(rec.rtype, rtype::A | rtype::AAAA) {
                let key = rec.name.trim_end_matches('.').to_ascii_lowercase();
                if rec.ttl > 0 {
                    host_addr_latest
                        .entry((key.clone(), rec.rtype))
                        .and_modify(|at| *at = (*at).max(rec.received_at))
                        .or_insert(rec.received_at);
                }
                if is_live(rec, now) {
                    host_has_addr.insert((key, rec.rtype));
                }
            }
        }
    }

    let address_evidence = AddressEvidence {
        host_has_addr: &host_has_addr,
        host_addr_latest: &host_addr_latest,
        pending_hosts: &snap.pending_hosts,
        queries: address_queries,
        events,
        now,
    };

    // Multicast responses per responder, indexed once for the storm check.
    let multicasts = rate::MulticastIndex::new(events, own_sends, &snap.device_names);
    // A responder flooding the link with multicast responses: one finding
    // on its host header (#572): any host a service claims, the
    // last-known hostname included (#489).
    let hosts: HashSet<&str> = snap
        .host_addresses
        .iter()
        .map(|v| v.host.as_str())
        .chain(snap.claimed_hosts.iter().map(String::as_str))
        .collect();
    multicasts.check_storms(&hosts, &mut out);
    // Likewise responders that answer what the query already listed (#443).
    multicasts.check_known_answers(&hosts, &mut out);

    // Host-owned records are checked once per host, from the host store
    // (every per-record check #490): a host with several services isn't
    // reported once per service, and a host with none is still checked.
    // Findings name the host when a service claims it (the app files them
    // on its header, #489), else `unattributed`. The services' views hold
    // the same rows by reference and skip them.
    //
    // Every check reads live rows only; the storm check judges packets
    // already seen, so it needs no row at all.
    let mut host_store_rows: HashSet<*const RawRecord> = HashSet::new();
    for view in &snap.host_rows {
        let owner = if view.claimed {
            view.host.as_str()
        } else {
            UNATTRIBUTED_SERVICE
        };
        for &rec in &view.records {
            host_store_rows.insert(std::ptr::from_ref(rec));
            if is_live(rec, now) {
                check_host_record(owner, rec, &mut out);
            }
        }
        // A view holds one host's (or one reverse name's) rows: their TTL
        // bases are judged here, once, like their per-record checks.
        check_ttl_stable(&view.records, owner, now, &mut out);
    }

    for svc in &snap.services {
        let service_id = service_id(svc.instance, svc.service_type);
        check_unresolved_srv_target(svc, &service_id, &address_evidence, &mut out);
        // A retained hostname outlives its SRV (expiry, goodbye): only a
        // live SRV proves the service still claims the host.
        check_type_format(svc, &service_id, &mut out);
        check_subtypes(svc, &service_id, &mut out);
        // The service's own records only: host-store rows were checked
        // once per host above, and a reverse-mapping row from its own view
        // (it reaches a service otherwise only through a malformed SRV).
        let own_rows: Vec<&RawRecord> = svc
            .answers
            .iter()
            .copied()
            .filter(|r| {
                !host_store_rows.contains(&std::ptr::from_ref(*r)) && !is_reverse_ptr(&r.name)
            })
            .collect();
        for &rec in &own_rows {
            if is_live(rec, now) {
                check_record(&service_id, rec, &mut out);
            }
        }
        check_ttl_stable(&own_rows, &service_id, now, &mut out);
        check_srv_priority_weight(&service_id, &own_rows, now, &mut out);
    }

    for (service, rec) in &snap.sightings {
        if is_live(rec, now) {
            check_record(service, rec, &mut out);
        }
    }

    for rec in &snap.enum_answers {
        if !is_live(rec, now) {
            continue;
        }
        check_record(ENUMERATION_SERVICE, rec, &mut out);
        // Enumeration PTR targets name service types (or subtypes): a
        // malformed target means the name itself violates DNS-SD naming,
        // so flag the PTR row itself (with full record identity, so the
        // Answers table marks it).
        if rec.rtype == rtype::PTR {
            let target = rec.rdata.trim_end_matches('.');
            let target_labels = rec.ptr_target_labels.as_deref();
            let type_problem = target_labels
                .map(service_type_wire_labels_problem)
                .unwrap_or_else(|| service_type_problem(target));
            let subtype = target_labels
                .map(is_subtype_wire_labels)
                .unwrap_or_else(|| is_subtype_target(target));
            let target_display = target_labels
                .map(display_type_target)
                .unwrap_or_else(|| crate::browse::unescape_name(target));
            if let Some(reason) = type_problem {
                out.push(Anomaly {
                    host: None,
                    kind: AnomalyKind::TypeFormat,
                    severity: Severity::Warning,
                    service: ENUMERATION_SERVICE.to_string(),
                    record_name: Some(rec.name.clone()),
                    rtype: Some(rec.rtype),
                    rtype_str: Some(rec.rtype_str.clone()),
                    rdata: Some(rec.rdata.clone()),
                    source: Some(rec.source_label()),
                    message: format!("bad enumerated type {target_display}: {reason}"),
                    rfc: "RFC 6763 §7",
                    requirement: "MUST",
                    response: None,
                    responders: Vec::new(),
                });
            } else if subtype {
                // RFC 6763 §9 enumerates base service types; a subtype
                // (e.g. _T35._sub._matterd._udp.local) is queried
                // separately and does not belong in the enumeration list.
                out.push(Anomaly {
                    host: None,
                    kind: AnomalyKind::EnumSubtype,
                    severity: Severity::Warning,
                    service: ENUMERATION_SERVICE.to_string(),
                    record_name: Some(rec.name.clone()),
                    rtype: Some(rec.rtype),
                    rtype_str: Some(rec.rtype_str.clone()),
                    rdata: Some(rec.rdata.clone()),
                    source: Some(rec.source_label()),
                    message: format!("{target_display} is a subtype; want base type"),
                    rfc: "RFC 6763 §9",
                    requirement: "",
                    response: None,
                    responders: Vec::new(),
                });
            }
        }
    }

    // Observed questions for out-of-scope types: the demand-side twin
    // of an out-of-scope response record. They arrive as sightings
    // (never Questions rows), bounded and refreshed on re-ask.
    for q in &snap.questions {
        check_question(q, &mut out);
    }
    rate::check_query_rate(&snap.questions, events, &mut out);
    header::check_query_aa_bit(&snap.questions, events, &mut out);
    placement::check_misplaced_known_answers(&snap.questions, events, &mut out);

    for view in &snap.host_addresses {
        check_conflicting_answers(view, &snap.device_names, now, &mut out);
    }

    out.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.service.cmp(&b.service))
            .then_with(|| a.record_name.cmp(&b.record_name))
            .then_with(|| a.rdata.cmp(&b.rdata))
    });
    dedup(out)
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Error => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    }
}

fn dedup(mut items: Vec<Anomaly>) -> Vec<Anomaly> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for a in items.drain(..) {
        // Out-of-scope sightings carry only `rdlength=<n>`: rdata churn
        // (e.g. SOA serial bumps) must not multiply findings, so their
        // identity ignores it.
        let rdata_key = match (a.kind, a.rtype) {
            (AnomalyKind::UnicastStyleResponse | AnomalyKind::UnsupportedType, _) => String::new(),
            (AnomalyKind::EnumSubtype | AnomalyKind::TypeFormat, Some(rtype::PTR))
                if a.service == ENUMERATION_SERVICE =>
            {
                a.message.clone()
            }
            _ => a.rdata.clone().unwrap_or_default(),
        };
        // One finding per source: questions carry no rdata, so queriers
        // differ only by source; out-of-scope records have no Answers row,
        // so their findings are the only per-source record; and record
        // findings sit next to the row of the source that sent them
        // (`finding_matches_record`), so a record announced from several
        // sources (IPv4 and IPv6, several NICs) must keep a finding per
        // source, or only the first source's row would show it. Record
        // findings name the interface-qualified `source_label()`, so one
        // address heard on two interfaces also keeps a finding per interface.
        // Context-gated kinds also key on the message below, where the
        // same rdata via multicast vs unicast (or answer vs authority) is
        // a different verdict and must not collapse.
        let source_key = a.source.clone().unwrap_or_default();
        let context_key = match a.kind {
            AnomalyKind::UnicastStyleResponse
            | AnomalyKind::UnsupportedType
            | AnomalyKind::NoFlush
            | AnomalyKind::UnresolvedSrvTarget => a.message.clone(),
            // One finding per (host, family, interface): the analyzer emits
            // one per group, and the message names the interface.
            AnomalyKind::ConflictingAnswers => a.message.clone(),
            _ => String::new(),
        };
        // DNS names compare case-insensitively (RFC 6762 §16): a querier
        // re-asking the same name in another case is the same question.
        let name_key = match (a.kind.is_question(), a.record_name.as_deref()) {
            (true, Some(name)) => name.trim_end_matches('.').to_ascii_lowercase(),
            (_, name) => name.unwrap_or_default().to_string(),
        };
        let key = (
            a.kind,
            a.service.clone(),
            name_key,
            a.rtype.unwrap_or(0),
            rdata_key,
            source_key,
            context_key,
        );
        if seen.insert(key) {
            out.push(a);
        }
    }
    out
}

/// Whether a PTR owner name is a reverse-mapping name. Those PTRs are
/// unique (one address, one owner), unlike service/enumeration PTRs.
pub(crate) fn is_reverse_ptr(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".in-addr.arpa") || lower.ends_with(".ip6.arpa")
}

/// The address a reverse-mapping name encodes (#480): four decimal
/// octets reversed under `in-addr.arpa`, 32 hex nibbles reversed under
/// `ip6.arpa`. `None` for any other name, or one that is incomplete or
/// malformed (a zone like `168.192.in-addr.arpa` names no address).
pub(crate) fn reverse_address(name: &str) -> Option<std::net::IpAddr> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(labels) = lower.strip_suffix(".in-addr.arpa") {
        let octets: Vec<u8> = labels
            .split('.')
            .rev()
            .map(|l| {
                // Canonical decimal only: `010` or `+1` name no octet.
                let canonical = !l.is_empty()
                    && l.bytes().all(|b| b.is_ascii_digit())
                    && (l == "0" || !l.starts_with('0'));
                canonical.then(|| l.parse::<u8>().ok()).flatten()
            })
            .collect::<Option<_>>()?;
        let octets: [u8; 4] = octets.try_into().ok()?;
        return Some(std::net::IpAddr::from(octets));
    }
    let labels = lower.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<u8> = labels
        .split('.')
        .rev()
        .map(|l| {
            let mut chars = l.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => c.to_digit(16).map(|d| d as u8),
                _ => None,
            }
        })
        .collect::<Option<_>>()?;
    if nibbles.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, pair) in nibbles.chunks(2).enumerate() {
        bytes[i] = (pair[0] << 4) | pair[1];
    }
    Some(std::net::IpAddr::from(bytes))
}

#[cfg(test)]
mod tests;
