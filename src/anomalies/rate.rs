// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Rate checks over the retained packets: a continuous querier asking
//! again within a second (RFC 6762 §5.2, #408), a responder flooding the
//! link with multicast responses (judged by §6's purpose, #572), and
//! answers to queries that already listed them (#443).

use crate::browse::rtype;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::*;
use crate::browse::{Event, OwnSend};

/// The RFC floor between two sends of the same thing on one interface.
pub(crate) const MIN_GAP: Duration = Duration::from_secs(1);

/// How long a responder's multicast responses must keep coming, each
/// within a second of the previous one, to count as a storm (#572). On
/// the captures at hand the longest such run that stops is 3.46 s; a
/// storm like a querier asking every 250 ms lasts for minutes. The
/// threshold is a constant, not configurable.
pub(super) const STORM_MIN: Duration = Duration::from_secs(10);

/// How one identity repeated within the retained packets.
#[derive(Debug, PartialEq)]
pub(super) struct Repeats {
    /// Sends seen, one per packet.
    pub count: usize,
    /// From the first send to the last.
    pub span: Duration,
    /// The shortest gap between two consecutive sends.
    pub min_gap: Duration,
}

impl Repeats {
    /// `asked 27 times in 6 s, as little as 0.2 s apart`.
    pub fn describe(&self, verb: &str) -> String {
        format!(
            "{verb} {} times in {}, as little as {} apart",
            self.count,
            fmt_duration(self.span),
            fmt_duration(self.min_gap)
        )
    }
}

/// The repeats of one identity, given each packet's receive time (one
/// per packet: copies inside a packet are one send), or `None` while
/// every gap keeps the one-second floor.
pub(super) fn repeats(times: Vec<Instant>) -> Option<Repeats> {
    repeats_except(times.into_iter().map(|at| (at, false)).collect())
}

/// `repeats`, where a send flagged `true` is allowed to come early (an
/// answer to a probe, RFC 6762 §6): the gap ending in it is not judged,
/// but it still counts as a send, and the next gap starts from it.
fn repeats_except(mut sends: Vec<(Instant, bool)>) -> Option<Repeats> {
    // By time only, stable: copies stamped alike keep their arrival
    // order, so an exempt copy received first still precedes the judged
    // one (sorting by the flag too would put the judged copy first and
    // drop the gap).
    sends.sort_by_key(|(at, _)| *at);
    let min_gap = sends
        .windows(2)
        .filter(|w| !w[1].1)
        .map(|w| w[1].0 - w[0].0)
        .min()?;
    (min_gap < MIN_GAP).then(|| Repeats {
        count: sends.len(),
        span: sends[sends.len() - 1].0 - sends[0].0,
        min_gap,
    })
}

/// The longest storm run over counted packets (`packets`, in arrival
/// order): the `Repeats` plus its start and end indices into `packets`.
/// A run broken by a gap of a second or more is two runs, judged
/// separately; only the longest run lasting at least `STORM_MIN` is
/// reported.
fn longest_storm(packets: &[(Instant, usize)]) -> Option<(Repeats, usize, usize)> {
    let mut best: Option<(Repeats, usize, usize)> = None;
    let mut start = 0;
    for end in 1..=packets.len() {
        if end < packets.len() && packets[end].0 - packets[end - 1].0 < MIN_GAP {
            continue;
        }
        let run = &packets[start..end];
        if run.len() > 1 {
            let span = run[run.len() - 1].0 - run[0].0;
            if span >= STORM_MIN
                && best
                    .as_ref()
                    .is_none_or(|(b, _, _): &(Repeats, usize, usize)| span > b.span)
            {
                let min_gap = run
                    .windows(2)
                    .map(|w| w[1].0 - w[0].0)
                    .min()
                    .unwrap_or_default();
                best = Some((
                    Repeats {
                        count: run.len(),
                        span,
                        min_gap,
                    },
                    start,
                    end,
                ));
            }
        }
        start = end;
    }
    best
}

/// A duration rendered in the unit that keeps it readable: nanoseconds
/// below 1 us, microseconds below 1 ms, milliseconds below 1 s, seconds
/// otherwise. Truncated, never rounded up: a 999 ms gap reads `999 ms`,
/// not `1 s`, which would look like it kept the one-second floor.
pub(super) fn fmt_duration(d: Duration) -> String {
    // Use the unit that keeps the value readable, down to nanoseconds.
    let ns = d.as_nanos();
    if ns < 1000 {
        format!("{} ns", ns)
    } else {
        let us = ns / 1000;
        if us < 1000 {
            format!("{} us", us)
        } else {
            let ms = us / 1000;
            if ms < 1000 {
                format!("{} ms", ms)
            } else {
                let s = format!("{}.{:03}", ms / 1000, ms % 1000);
                format!("{} s", s.trim_end_matches('0').trim_end_matches('.'))
            }
        }
    }
}

/// Identity of one question as a Questions row knows it: the name folded
/// ASCII-only (RFC 6762 §16), the type, and the querier address. Rows
/// carry no ingress interface, so interfaces are told apart below it.
type AskingKey = (String, u16, SocketAddr);

/// An ingress interface: interface name and index, so two unnamed interfaces stay
/// two.
type Iface = (String, u32);

fn asking_key(name: &str, rtype: u16, source: SocketAddr) -> AskingKey {
    (name.to_ascii_lowercase(), rtype, source)
}

/// A tally per question over the retained queries, for the findings that
/// count a querier's queries (#423, #424): per querier over every interface,
/// and per querier and interface label. Questions rows carry no ingress interface,
/// so they read the first; a sighting row labelled with its interface
/// (`address@iface`) reads only its own interface (an IPv6 zone already sits
/// in the address).
pub(super) struct QuestionTally<T> {
    all: HashMap<AskingKey, T>,
    per_iface: HashMap<(AskingKey, String), T>,
}

impl<T: Default> QuestionTally<T> {
    pub(super) fn new() -> Self {
        Self {
            all: HashMap::new(),
            per_iface: HashMap::new(),
        }
    }

    /// Apply `add` once per question of `ev`, with that question: a
    /// question asked twice in one packet is one query.
    pub(super) fn add_packet(&mut self, ev: &Event, add: impl Fn(&mut T, &RawRecord)) {
        let mut in_packet = HashSet::new();
        for q in &ev.questions {
            let key = asking_key(&q.name, q.rtype, q.source);
            if in_packet.insert(key.clone()) {
                add(self.all.entry(key.clone()).or_default(), q);
                add(
                    self.per_iface.entry((key, q.source_label())).or_default(),
                    q,
                );
            }
        }
    }

    /// The tally for the row `q`.
    pub(super) fn get(&self, q: &QuestionView<'_>) -> Option<&T> {
        let key = asking_key(q.name, q.rtype, q.source);
        if q.source_label == q.source.to_string() {
            self.all.get(&key)
        } else {
            self.per_iface.get(&(key, q.source_label.clone()))
        }
    }
}

/// A continuous querier, the only kind RFC 6762 §5.2 binds: it asks
/// from port 5353. Any other port is a one-shot querier (§5.1) or our
/// own inferred send (port 0); unlike `is_one_shot_querier`, which tags
/// only ephemeral ports, this excludes every port but 5353.
fn is_continuous_querier(source: &SocketAddr) -> bool {
    source.port() == 5353
}

/// `query-rate-limit` (#408): a continuous querier asking one question
/// on one interface again within a second breaks RFC 6762 §5.2 (the first two
/// queries MUST be at least one second apart). Only the one-second
/// floor is checked; the doubling half needs a longer history than the
/// retained packets hold. Probes (§8.1, 250 ms apart) are exempt. Each
/// finding goes on the querier's Questions row of every service the
/// question files under.
pub(super) fn check_query_rate(
    questions: &[QuestionView<'_>],
    events: &[Event],
    out: &mut Vec<Anomaly>,
) {
    if questions.is_empty() {
        return;
    }
    // Each question's askings, per interface: one querier asking once on each
    // of two interfaces is not a repeat.
    let mut times: HashMap<AskingKey, HashMap<Iface, Vec<Instant>>> = HashMap::new();
    for ev in events.iter().filter(|ev| !ev.is_probe()) {
        let mut in_packet = HashSet::new();
        for q in ev
            .questions
            .iter()
            .filter(|q| is_continuous_querier(&q.source))
        {
            let key = asking_key(&q.name, q.rtype, q.source);
            let iface = (q.iface.clone(), q.ifindex);
            if in_packet.insert((key.clone(), iface.clone())) {
                times
                    .entry(key)
                    .or_default()
                    .entry(iface)
                    .or_default()
                    .push(ev.received_at);
            }
        }
    }
    let mut verdicts: HashMap<(AskingKey, Option<Iface>), Option<Repeats>> = HashMap::new();
    for q in questions
        .iter()
        .filter(|q| is_continuous_querier(&q.source))
    {
        let key = asking_key(q.name, q.rtype, q.source);
        let iface = q.iface.map(|(iface, index)| (iface.to_string(), index));
        // A sighting is one asking on its own interface, judged on that interface. A
        // row stands for every interface the querier asked on: its worst interface
        // (the shortest gap) decides.
        let verdict = verdicts
            .entry((key.clone(), iface.clone()))
            .or_insert_with(|| {
                let ifaces = times.get(&key)?;
                match &iface {
                    Some(iface) => repeats(ifaces.get(iface)?.clone()),
                    None => ifaces
                        .values()
                        .filter_map(|t| repeats(t.clone()))
                        .min_by_key(|r| r.min_gap),
                }
            });
        let Some(rep) = verdict else {
            continue;
        };
        out.push(Anomaly {
            host: None,
            kind: AnomalyKind::QueryRateLimit,
            severity: Severity::Warning,
            service: q.service.clone(),
            record_name: Some(q.name.to_string()),
            rtype: Some(q.rtype),
            rtype_str: Some(q.rtype_str.to_string()),
            rdata: None,
            source: Some(q.source_label.clone()),
            message: format!("{} (at least 1 s, then doubling)", rep.describe("asked")),
            rfc: "RFC 6762 §5.2",
            requirement: "MUST",
            response: None,
            responders: Vec::new(),
        });
    }
}

/// Identity of one record transmission: the owner name folded ASCII-only
/// (RFC 6762 §16), the type, the content, the responder address, and its
/// interface (interface name and index, so two unnamed interfaces stay two).
type SendKey = (String, u16, String, SocketAddr, Iface);

/// A record's content as an identity: one record sent twice, or listed
/// twice, compares equal.
pub(super) fn record_content(r: &RawRecord) -> String {
    match r.rdata_digest {
        // Out-of-scope rdata shows only `rdlength=<n>`: its digest tells
        // a repeat from new content of one length (an SOA serial bump).
        Some(digest) => format!("#{digest:016x}"),
        // Name-valued rdata (PTR, CNAME, NS targets, the SRV target, the
        // NSEC next name) folds ASCII case like any name, so a responder
        // varying that case still repeats one record. The NSEC bitmap's
        // mnemonics stay distinct when folded. Other rdata (TXT) compares
        // exactly.
        None if matches!(
            r.rtype,
            rtype::NS | rtype::CNAME | rtype::PTR | rtype::SRV | rtype::NSEC
        ) =>
        {
            r.rdata.to_ascii_lowercase()
        }
        None => r.rdata.clone(),
    }
}

/// The question of a packet a copy of `rec` most likely answered: one
/// asking `rec`'s own name and type (or ANY), else the first asking any
/// name of the copy's packet (`names`, as `name_key`s). A packed query
/// (#430) asks SRV and TXT, or A and AAAA, of one name together, so the
/// name alone can pick the wrong type.
fn pick_question<'q, Q>(
    questions: &'q [Q],
    rec: &RawRecord,
    names: &HashSet<String>,
    ask: impl Fn(&Q) -> (&str, u16),
) -> Option<&'q Q> {
    let own = name_key(&rec.name);
    questions
        .iter()
        .find(|q| {
            let (name, rtype) = ask(q);
            (rtype == rec.rtype || rtype == rtype::ANY) && name_key(name) == own
        })
        .or_else(|| {
            questions
                .iter()
                .find(|q| names.contains(&name_key(ask(q).0)))
        })
}

fn send_key(r: &RawRecord) -> SendKey {
    (
        r.name.to_ascii_lowercase(),
        r.rtype,
        record_content(r),
        r.source,
        (r.iface.clone(), r.ifindex),
    )
}

/// A probe query seen on an interface (RFC 6762 §8.1): the owner names it asks
/// about or proposes records for, folded ASCII-only.
struct Probe<'a> {
    at: Instant,
    names: HashSet<String>,
    /// The records the probe proposes (its authority section), kept so the
    /// rate check can tell a conflicting probe (real name defense) from
    /// the responder's own probe or a mirror of its data. Borrowed from
    /// the retained events to avoid cloning on every analysis.
    authority: Vec<&'a RawRecord>,
    iface: String,
    ifindex: u32,
}

/// One device asking one question on one interface: the device identity
/// (`DeviceLabel::id`), the question name folded ASCII-only, its type,
/// and the interface.
type DeviceAskingKey = (String, String, u16, Iface);

/// Multicast responses in the retained packets, indexed once per
/// analysis for the storm check (#572) and the known-answer check (#443).
/// A question's name (`name_key`) and the interface it was asked on.
type AskedKey = (String, String, u32);

/// One question asked by another querier: when, and in which packet.
struct Asked {
    at: Instant,
    packet: usize,
}

/// The Known-Answer records of a chain, by its query packet: each with
/// the arrival time and index of the packet that carried it.
type ChainKas<'a> = HashMap<usize, Vec<(&'a RawRecord, Instant, usize)>>;

/// One responder's counted packets: receive time and packet index, one
/// per response packet sent to the multicast group, whatever it carries.
type ResponderPackets = Vec<(Instant, usize)>;

pub(super) struct MulticastIndex<'a> {
    /// The retained packets, in arrival order (one listener thread
    /// stamps and queues them).
    events: &'a [Event],
    /// Our own sent query copies (#431), in send order, on the clock of
    /// `events`: a copy may answer one of them.
    own_sends: &'a [OwnSend],
    /// Each identity's sends: receive time and packet index, one per
    /// packet (a record in two sections of one response is one send).
    /// Only multicast answers with a positive TTL count, for the
    /// known-answer check (#443).
    sends: HashMap<SendKey, Vec<(Instant, usize)>>,
    /// Each responder's counted response packets (one per packet sent to
    /// the multicast group carrying at least one record, whatever its
    /// sections, records or TTLs), in arrival order, with the first
    /// multicast record for naming it.
    responses: BTreeMap<(SocketAddr, Iface), (ResponderPackets, &'a RawRecord)>,
    /// Event indices in receive-time order (stable sort, so equal
    /// timestamps keep file order): merged captures can arrive out of
    /// order, and time-windowed lookups walk this instead of file order.
    order: Vec<usize>,
    probes: Vec<Probe<'a>>,
    /// Every non-probe question by name (`name_key`) and interface, in arrival
    /// order: finds a copy's trigger with a binary search, not a walk
    /// back through the retained packets for every copy.
    asked: HashMap<AskedKey, Vec<Asked>>,
    /// For a question-less Known-Answer packet continuing a truncated
    /// query (RFC 6762 §7.2), the packet index of the query it continues.
    /// `None` for every other packet.
    chain_root: Vec<Option<usize>>,
    /// The Known-Answer records of a truncated query's whole chain, by
    /// the query packet index: its own and every continuation's, with the
    /// arrival time that carried each, so a responder answering any of
    /// them ignored a known answer (#443) it could already have seen.
    chain_kas: ChainKas<'a>,
    /// Each record with copies that answered only queries already
    /// listing it (#443), and how many.
    ignored: Vec<(&'a RawRecord, usize)>,
    /// Device names behind sources (address plus ingress interface),
    /// for naming triggers and responders.
    device_names: &'a BTreeMap<(IpAddr, String, u32), DeviceLabel>,
    /// Each device's display name, by identity: an exact match's name
    /// beats an inferred (`~`) one, so the name doesn't depend on which
    /// address asked last.
    device_display: HashMap<&'a str, &'a str>,
    /// Each known device's querier labels per question and interface, sorted:
    /// one device asking over IPv4 and IPv6 names both addresses.
    device_askers: HashMap<DeviceAskingKey, BTreeSet<String>>,
}

/// One display name per device identity: an exact match's name over an
/// inferred one (`~`-prefixed), then the alphabetically first.
fn display_names(devices: &BTreeMap<(IpAddr, String, u32), DeviceLabel>) -> HashMap<&str, &str> {
    let mut out: HashMap<&str, &str> = HashMap::new();
    for d in devices.values() {
        out.entry(d.id.as_str())
            .and_modify(|cur| {
                if (d.name.starts_with('~'), d.name.as_str()) < (cur.starts_with('~'), *cur) {
                    *cur = d.name.as_str();
                }
            })
            .or_insert(d.name.as_str());
    }
    out
}

/// The Known-Answer chains of truncated queries (RFC 6762 §7.2): a query
/// with the TC bit set is followed by question-less packets carrying more
/// known answers, each with TC set until the last. Returns, per packet,
/// the query a continuation belongs to (`None` for every other packet),
/// and per query the known answers of its whole chain.
///
/// A continuation belongs to the open chain from the same querier (source
/// IP address, whatever the port, as responders tie them, §15.2) and
/// interface while the packets stay `MIN_GAP` apart: the RFC sends them
/// back to back. A new question from that querier, a response from it on
/// that interface, a question-less packet without known answers, or a gap
/// ends the chain,
/// so a stray question-less packet is not mistaken for a continuation. A
/// chain whose continuation never arrives is just a query with the known
/// answers it carried; no finding is raised for the missing packets.
fn known_answer_chains<'a>(
    events: &'a [Event],
    order: &[usize],
) -> (Vec<Option<usize>>, ChainKas<'a>) {
    let mut chain_root: Vec<Option<usize>> = vec![None; events.len()];
    let mut chain_kas: ChainKas<'a> = HashMap::new();
    // The open chain per querier and interface: its query packet, and when
    // its latest packet arrived.
    let mut open: HashMap<(IpAddr, Iface), (usize, Instant)> = HashMap::new();
    for &i in order {
        let ev = &events[i];
        // Responses never continue a query chain. One from the querier
        // ends its chain on that interface: the RFC sends a chain's
        // packets back to back.
        if ev.rcode.is_some() {
            end_chain(&mut open, ev);
            continue;
        }
        if let Some(q) = ev.questions.first() {
            let key = (ev.source.ip(), (q.iface.clone(), q.ifindex));
            open.remove(&key);
            // Every query starts its own Known-Answer list; a TC query's
            // continuation packets add to it below.
            chain_kas
                .entry(i)
                .or_default()
                .extend(ev.query_kas.iter().map(|ka| (ka, ev.received_at, i)));
            if ev.is_truncated_query() {
                open.insert(key, (i, ev.received_at));
            }
            continue;
        }
        let Some(first) = ev.query_kas.first() else {
            // A question-less packet without known answers is no
            // continuation; it breaks the chain.
            end_chain(&mut open, ev);
            continue;
        };
        let key = (ev.source.ip(), (first.iface.clone(), first.ifindex));
        let Some(&(root, last_at)) = open.get(&key) else {
            continue;
        };
        if ev.received_at.saturating_duration_since(last_at) > MIN_GAP {
            open.remove(&key);
            continue;
        }
        chain_root[i] = Some(root);
        chain_kas
            .entry(root)
            .or_default()
            .extend(ev.query_kas.iter().map(|ka| (ka, ev.received_at, i)));
        if ev.is_truncated_query() {
            open.insert(key, (root, ev.received_at));
        } else {
            open.remove(&key);
        }
    }
    (chain_root, chain_kas)
}

/// Our own send at `idx` in `sends` and, while it and each packet after
/// it set TC, the question-less packets continuing its Known-Answer chain
/// (RFC 6762 §7.2) on its interface and family. The listener sends a
/// chain's packets back to back on one interface, so nothing of that
/// interface and family comes between them.
fn own_chain(sends: &[OwnSend], idx: usize) -> impl Iterator<Item = &OwnSend> {
    let root = &sends[idx];
    let mut more = root.tc;
    std::iter::once(root).chain(
        sends[idx + 1..]
            .iter()
            .filter(move |s| s.iface == root.iface && s.ifindex == root.ifindex && s.v6 == root.v6)
            .take_while(move |s| {
                let continues = more && s.questions.is_empty();
                more = s.tc;
                continues
            }),
    )
}

/// End the chain `ev`'s sender has open on `ev`'s interface; every one it
/// has open when the packet holds no record to tell the interface by.
fn end_chain(open: &mut HashMap<(IpAddr, Iface), (usize, Instant)>, ev: &Event) {
    let ingress = ev.ingress();
    open.retain(|(source, (iface, ifindex)), _| {
        *source != ev.source.ip()
            || ingress.is_some_and(|(i, x)| (i, x) != (iface.as_str(), *ifindex))
    });
}

impl<'a> MulticastIndex<'a> {
    pub fn new(
        events: &'a [Event],
        own_sends: &'a [OwnSend],
        device_names: &'a BTreeMap<(IpAddr, String, u32), DeviceLabel>,
    ) -> Self {
        let mut sends: HashMap<SendKey, Vec<(Instant, usize)>> = HashMap::new();
        // One record per identity, for the known-answer check below.
        let mut records: HashMap<SendKey, &'a RawRecord> = HashMap::new();
        let mut asked: HashMap<AskedKey, Vec<Asked>> = HashMap::new();
        let mut probes: Vec<Probe<'a>> = Vec::new();
        let mut device_askers: HashMap<DeviceAskingKey, BTreeSet<String>> = HashMap::new();
        let mut responses: BTreeMap<(SocketAddr, Iface), (ResponderPackets, &'a RawRecord)> =
            BTreeMap::new();
        // Time order for windowed lookups (stable: ties keep file order).
        let mut order: Vec<usize> = (0..events.len()).collect();
        order.sort_by_key(|&i| events[i].received_at);
        let (chain_root, chain_kas) = known_answer_chains(events, &order);
        for (i, ev) in events.iter().enumerate() {
            if ev.is_probe() {
                // Every record of a packet shares its ingress interface.
                let first = &ev.query_authority[0];
                probes.push(Probe {
                    at: ev.received_at,
                    names: ev
                        .questions
                        .iter()
                        .chain(&ev.query_authority)
                        .map(|r| r.name.to_ascii_lowercase())
                        .collect(),
                    authority: ev.query_authority.iter().collect(),
                    iface: first.iface.clone(),
                    ifindex: first.ifindex,
                });
            } else {
                for q in &ev.questions {
                    asked
                        .entry((name_key(&q.name), q.iface.clone(), q.ifindex))
                        .or_default()
                        .push(Asked {
                            at: ev.received_at,
                            packet: i,
                        });
                    if let Some(device) =
                        device_names.get(&(q.source.ip(), q.iface.clone(), q.ifindex))
                    {
                        device_askers
                            .entry((
                                device.id.clone(),
                                q.name.to_ascii_lowercase(),
                                q.rtype,
                                (q.iface.clone(), q.ifindex),
                            ))
                            .or_default()
                            .insert(q.source_label());
                    }
                }
            }
            // A continuation packet has no question of its own: it stands
            // for its chain's question, at its own arrival time, so an
            // answer to a chain whose first packet is already a second old
            // is still attributed to that question (RFC 6762 §7.2).
            if let Some(root) = chain_root[i].filter(|&root| !events[root].is_probe()) {
                for q in &events[root].questions {
                    asked
                        .entry((name_key(&q.name), q.iface.clone(), q.ifindex))
                        .or_default()
                        .push(Asked {
                            at: ev.received_at,
                            packet: i,
                        });
                }
            }
            let mut in_packet = HashSet::new();
            // Only multicast answers with a positive TTL count towards the
            // known-answer check; a goodbye is a withdrawal, not a repeat.
            for r in ev
                .answers
                .iter()
                .filter(|r| r.dst_is_multicast && r.ttl > 0)
            {
                let key = send_key(r);
                if in_packet.insert(key.clone()) {
                    records.entry(key.clone()).or_insert(r);
                    sends.entry(key).or_default().push((ev.received_at, i));
                }
            }
            // Every response packet sent to the multicast group counts
            // towards a storm, one per packet, whatever it carries: probe
            // answers, goodbyes and additional-only packets included;
            // unicast replies left out. Ignored packets (non-zero OPCODE
            // or RCODE) never reach this index.
            if let Some(first) = ev.answers.iter().find(|r| r.dst_is_multicast) {
                responses
                    .entry((ev.source, (first.iface.clone(), first.ifindex)))
                    .or_insert_with(|| (Vec::new(), first))
                    .0
                    .push((ev.received_at, i));
            }
        }
        // Merged captures can arrive in file order with timestamps that go
        // backward; measuring gaps in arrival order would split a run that
        // is continuous in time. Order each responder's packets by receive
        // time (stable, so equal timestamps keep file order) and keep
        // query/response ordering consistent for the trigger lookup below.
        for (packets, _) in responses.values_mut() {
            packets.sort_by_key(|(at, _)| *at);
        }
        let mut index = Self {
            events,
            own_sends,
            sends,
            responses,
            order,
            probes,
            asked,
            chain_root,
            chain_kas,
            ignored: Vec::new(),
            device_display: display_names(device_names),
            device_names,
            device_askers,
        };
        // Records answering queries that already listed them (#443).
        index.ignored = records
            .iter()
            .filter_map(|(key, &rec)| {
                let copies = index.sends.get(key)?;
                let probed = index.probed_copies(rec, copies);
                let n = index.ignored_copies(rec, copies, &probed);
                (n > 0).then_some((rec, n))
            })
            .collect();
        index
    }

    /// Whether the copy at `at` answers a *conflicting* probe: one for
    /// `rec`'s owner name arrived on its interface in the second before, and
    /// after the previous copy (`since`), which would otherwise have
    /// answered it, and its proposed records for that name conflict with
    /// the responder's own data. Answering a probe is conflict defense,
    /// the one exception RFC 6762 §6 allows; only conflicting probes
    /// exempt a copy, so a responder's own probe (or a mirror of its
    /// data) excuses nothing.
    fn probed(&self, rec: &RawRecord, at: Instant, since: Option<Instant>) -> bool {
        let name = rec.name.to_ascii_lowercase();
        self.probes.iter().any(|p| {
            p.at <= at
                && at - p.at <= MIN_GAP
                && since.is_none_or(|prev| p.at > prev)
                && p.iface == rec.iface
                && p.ifindex == rec.ifindex
                && p.names.contains(&name)
                && self.probe_conflicts(p, rec, at)
        })
    }

    /// Whether `probe` conflicts with `rec`'s responder data for `rec`'s
    /// owner name on its interface: it proposes at least one record for that
    /// name whose type and content the responder has not itself multicast
    /// there. A probe proposing nothing for the name conflicts (today's
    /// behaviour). Only conflicting probes exempt a copy from the
    /// one-second floor (RFC 6762 §6, §8.2, §9).
    fn probe_conflicts(&self, probe: &Probe<'a>, rec: &RawRecord, at: Instant) -> bool {
        let name = rec.name.to_ascii_lowercase();
        let iface = (rec.iface.clone(), rec.ifindex);
        // First, see whether the probe proposes anything for this name.
        let mut proposed_any = false;
        for pr in probe.authority.iter().copied() {
            if pr.rtype == rtype::OPT || pr.name.to_ascii_lowercase() != name {
                continue;
            }
            proposed_any = true;
            let key = (
                name.clone(),
                pr.rtype,
                record_content(pr),
                rec.source,
                iface.clone(),
            );
            // Responder has not multicast this type+content: a real
            // conflict, so the probe defends the name.
            // Only sends no later than this copy count; future sends must
            // not excuse a probe that was a real conflict at this point.
            let available = self
                .sends
                .get(&key)
                .is_some_and(|times| times.iter().any(|(t, _)| *t <= at));
            if !available {
                return true;
            }
        }
        // Proposes nothing for the name: conflict, as before.
        !proposed_any
    }

    /// The question a copy most likely answered (mDNS responses carry no
    /// question section, so timing is all there is): a query from
    /// another source on the copy's interface, up to a second before it,
    /// asking a name present in that response packet. `querier asking
    /// name TYPE`.
    ///
    /// A querier often sends one query over IPv4 and IPv6 within a
    /// millisecond, in either order, so "the latest" alternates between
    /// its two addresses. To keep the text stable: a querier that
    /// resolves to a device is named as that device, with every address
    /// it asked this question from on the interface; otherwise the latest
    /// query of the copy's own address family wins, then the latest of
    /// any family.
    ///
    /// Our own query (#431) wins when it is the latest asking: it reads
    /// `mex (this host) asking name TYPE`, never through the address
    /// book, so this host's own announced name doesn't stand in for mex.
    fn trigger(&self, rec: &RawRecord, at: Instant, packet: usize) -> Option<String> {
        let names = self.packet_names(packet);
        let foreign = self.foreign_askings(rec, at, &names);
        if let Some((sent_at, (name, rtype))) = self.own_askings(rec, at, &names).next() {
            if foreign
                .first()
                .is_none_or(|(asked_at, _)| sent_at > *asked_at)
            {
                return Some(format!(
                    "mex (this host) asking {}. {}",
                    name.trim_end_matches('.'),
                    crate::browse::rtype_label(*rtype)
                ));
            }
        }
        let askings: Vec<&RawRecord> = foreign.into_iter().map(|(_, q)| q).collect();
        let device = askings.iter().find_map(|q| {
            let device = self
                .device_names
                .get(&(q.source.ip(), q.iface.clone(), q.ifindex))?;
            let key = (
                device.id.clone(),
                q.name.to_ascii_lowercase(),
                q.rtype,
                (q.iface.clone(), q.ifindex),
            );
            let labels = self.device_askers.get(&key)?;
            let name = self.device_display.get(device.id.as_str())?;
            Some((q, name, labels))
        });
        if let Some((q, device, labels)) = device {
            let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
            return Some(format!(
                "{device} ({}) asking {} {}",
                labels.join(", "),
                q.name,
                q.rtype_str
            ));
        }
        let q = askings
            .iter()
            .find(|q| q.source.is_ipv4() == rec.source.is_ipv4())
            .or(askings.first())?;
        Some(format!(
            "{} asking {} {}",
            q.source_label(),
            q.name,
            q.rtype_str
        ))
    }

    /// `multicast-storm` (#572): a responder flooding the link with
    /// multicast responses. Every response packet sent to the multicast
    /// group counts, one per packet, whatever it carries (probe answers,
    /// goodbyes and additional-only packets included; unicast replies
    /// left out). The longest run in which each packet follows the
    /// previous one within a second is a storm when it lasts at least
    /// `STORM_MIN`. One finding per responder, on its host header (or
    /// `(unattributed)` when it heads no host in `hosts`); no per-row
    /// placement. The message says how many responses in how long, at
    /// what rate and with what shortest gap, and names the question that
    /// triggered most of the run's packets when one did.
    pub fn check_storms(&self, hosts: &HashSet<&str>, out: &mut Vec<Anomaly>) {
        for (packets, rec) in self.responses.values() {
            let Some((run, start, end)) = longest_storm(packets) else {
                continue;
            };
            let (owner, _, who) = self.responder(rec, hosts);
            let source = rec.source_label();
            let rate = run.count as f64 / run.span.as_secs_f64();
            // What drove the run: the question that triggered most of its
            // packets, through the existing trigger lookup (our own queries
            // included). Unsolicited packets have no trigger. Each vote uses
            // the packet's own record for exact name/type matching, and
            // votes are tallied by normalized question identity (case-folded
            // display) so the same question asked in different case still
            // counts together; the message names the most common display,
            // ties broken alphabetically for determinism.
            let mut votes: std::collections::BTreeMap<
                String,
                (usize, std::collections::BTreeMap<String, usize>),
            > = std::collections::BTreeMap::new();
            for (at, packet) in &packets[start..end] {
                let vote_rec = self.events[*packet]
                    .answers
                    .iter()
                    .find(|r| r.dst_is_multicast)
                    .unwrap_or(rec);
                if let Some(t) = self.trigger(vote_rec, *at, *packet) {
                    let e = votes.entry(t.to_ascii_lowercase()).or_default();
                    e.0 += 1;
                    *e.1.entry(t).or_default() += 1;
                }
            }
            let trigger = votes
                .into_iter()
                .max_by_key(|(_, (n, _))| *n)
                .filter(|(_, (n, _))| *n * 2 > run.count)
                .map(|(_, (_, displays))| {
                    displays
                        .into_iter()
                        .max_by_key(|(_, n)| *n)
                        .map(|(t, _)| t)
                        .unwrap_or_default()
                })
                .map(|t| format!(", answering {t}"))
                .unwrap_or_default();
            out.push(Anomaly {
                host: None,
                kind: AnomalyKind::MulticastStorm,
                severity: Severity::Warning,
                service: owner,
                record_name: None,
                rtype: None,
                rtype_str: None,
                rdata: None,
                source: Some(source.clone()),
                message: format!(
                    "{who} ({source}) multicast {} responses in {} without a second's pause \
                     ({rate:.1} per second, as little as {} apart){trigger}",
                    run.count,
                    fmt_duration(run.span),
                    fmt_duration(run.min_gap)
                ),
                rfc: "RFC 6762 §6",
                requirement: "MUST NOT",
                response: None,
                responders: Vec::new(),
            });
        }
    }

    /// The responder behind `rec` for a per-responder finding: the host
    /// header it goes on (`(unattributed)` when the device heads none of
    /// `hosts`), its identity, and its display name. One device by its
    /// identity (host id), not its display name: two devices can share a
    /// short name. Unknown ones by address.
    fn responder(&self, rec: &RawRecord, hosts: &HashSet<&str>) -> (String, String, String) {
        let device = self
            .device_names
            .get(&(rec.source.ip(), rec.iface.clone(), rec.ifindex));
        let owner = match device {
            Some(d) if hosts.contains(d.id.as_str()) => d.id.clone(),
            _ => UNATTRIBUTED_SERVICE.to_string(),
        };
        let name = device
            .and_then(|d| {
                self.device_display
                    .get(d.id.as_str())
                    .map(|n| n.to_string())
            })
            .unwrap_or_else(|| rec.source.ip().to_string());
        let identity = device.map_or_else(|| rec.source.ip().to_string(), |d| d.id.clone());
        (owner, identity, name)
    }

    /// Whether each copy answers a probe (`probed`): copies are in arrival
    /// order, so each one's previous copy bounds which probes it can
    /// answer.
    fn probed_copies(&self, rec: &RawRecord, copies: &[(Instant, usize)]) -> Vec<bool> {
        copies
            .iter()
            .enumerate()
            .map(|(i, (at, _))| {
                let since = i.checked_sub(1).map(|prev| copies[prev].0);
                self.probed(rec, *at, since)
            })
            .collect()
    }

    /// Other queriers' questions a copy at `at` may answer, latest first:
    /// asked on the copy's interface in the second before it (by receive
    /// time, not file position: merged captures can arrive out of order),
    /// naming one of its packet's `names`. The walk covers only the
    /// second before the copy, found by binary search over the
    /// time-ordered index; equal timestamps keep file order, latest file
    /// position first.
    fn foreign_askings(
        &self,
        rec: &RawRecord,
        at: Instant,
        names: &HashSet<String>,
    ) -> Vec<(Instant, &RawRecord)> {
        let end = self
            .order
            .partition_point(|&i| self.events[i].received_at <= at);
        let start = self.order[..end]
            .partition_point(|&i| at.duration_since(self.events[i].received_at) > MIN_GAP);
        self.order[start..end]
            .iter()
            .rev()
            .filter(|&&i| {
                // A continuation asks nothing itself: its chain's query
                // raised the questions, and its own arrival time puts the
                // deferred answer inside the window.
                let root = self.chain_root[i].unwrap_or(i);
                let ev = &self.events[root];
                ev.source != rec.source && !ev.is_probe()
            })
            .filter_map(|&i| {
                let root = self.chain_root[i].unwrap_or(i);
                let asker = &self.events[root];
                let on_iface: Vec<&RawRecord> = asker
                    .questions
                    .iter()
                    .filter(|q| q.iface == rec.iface && q.ifindex == rec.ifindex)
                    .collect();
                pick_question(&on_iface, rec, names, |q| (q.name.as_str(), q.rtype))
                    .map(|q| (self.events[i].received_at, *q))
            })
            .collect()
    }

    /// The owner names of a response packet's records, as `name_key`
    /// keys: the names a question must ask to have triggered it.
    fn packet_names(&self, packet: usize) -> HashSet<String> {
        self.events[packet]
            .answers
            .iter()
            .map(|r| name_key(&r.name))
            .collect()
    }

    /// Our own sends a copy at `at` may answer, latest first: sent on
    /// the copy's interface (interface name and index, as for other queriers;
    /// both families count) in the second before it,
    /// asking one of its packet's `names`. Each with the question asked.
    fn own_askings<'s>(
        &'s self,
        rec: &'s RawRecord,
        at: Instant,
        names: &'s HashSet<String>,
    ) -> impl Iterator<Item = (Instant, &'s (String, u16))> + 's {
        // In send order: start at the last send at or before `at`, so the
        // walk covers only the second before it.
        let end = self.own_sends.partition_point(|s| s.sent_at <= at);
        self.own_sends[..end]
            .iter()
            .rev()
            .take_while(move |s| at - s.sent_at <= MIN_GAP)
            .filter(move |s| s.iface == rec.iface && s.ifindex == rec.ifindex)
            .filter_map(move |s| {
                pick_question(&s.questions, rec, names, |(name, rtype)| (name, *rtype))
                    .map(|q| (s.sent_at, q))
            })
    }

    /// `known-answer-ignored` (#443): RFC 6762 §7.1 says a responder MUST
    /// NOT answer a query whose Answer section already lists that answer
    /// with at least half its TTL. A multicast copy is such an answer when
    /// queries asked its name and type (or ANY) on its interface in the second
    /// before, and every one of them listed it: other queriers' known
    /// answers and our own (`OwnSend::known_answers`) alike. A query that
    /// didn't list it excuses the copy. Probe answers are left out;
    /// unicast replies and goodbyes never count as copies. Like the storm
    /// finding (#572), each responder gets one finding, on its host header
    /// (or `(unattributed)` when it heads no host in `hosts`), not one per
    /// record row: a responder that ignores known answers does so for all.
    pub fn check_known_answers(&self, hosts: &HashSet<&str>, out: &mut Vec<Anomaly>) {
        #[derive(Default)]
        struct Responder {
            name: String,
            sources: BTreeSet<String>,
            copies: usize,
            rows: usize,
        }
        let mut responders: BTreeMap<(String, String), Responder> = BTreeMap::new();
        for &(rec, copies) in &self.ignored {
            let (owner, identity, name) = self.responder(rec, hosts);
            let r = responders.entry((owner, identity)).or_default();
            r.name = name;
            r.sources.insert(rec.source_label());
            r.copies += copies;
            r.rows += 1;
        }
        for ((owner, _), r) in responders {
            let sources: Vec<&str> = r.sources.iter().map(String::as_str).collect();
            let times = if r.copies == 1 { "answer" } else { "answers" };
            let rows = if r.rows == 1 { "record" } else { "records" };
            out.push(Anomaly {
                host: None,
                kind: AnomalyKind::KnownAnswerIgnored,
                severity: Severity::Warning,
                service: owner,
                record_name: None,
                rtype: None,
                rtype_str: None,
                rdata: None,
                source: Some(sources.join(", ")),
                message: format!(
                    "{} ({}) answers queries that already list the answer as known \
                     ({} {times}, {} {rows})",
                    r.name,
                    sources.join(", "),
                    r.copies,
                    r.rows
                ),
                rfc: "RFC 6762 §7.1",
                requirement: "MUST NOT",
                response: None,
                responders: Vec::new(),
            });
        }
    }

    /// How many of `rec`'s multicast copies answered only queries that
    /// already listed it (#443); probe answers aside.
    fn ignored_copies(
        &self,
        rec: &RawRecord,
        copies: &[(Instant, usize)],
        probed: &[bool],
    ) -> usize {
        copies
            .iter()
            .zip(probed)
            .filter(|(_, probe)| !**probe)
            .filter(|((at, packet), _)| self.ignores_known_answers(rec, *at, *packet))
            .count()
    }

    /// Whether the copy of `rec` at `at` (in `packet`) answered only
    /// queries that already listed it as a known answer (#443).
    fn ignores_known_answers(&self, rec: &RawRecord, at: Instant, packet: usize) -> bool {
        let name = name_key(&rec.name);
        let content = record_content(rec);
        let asks = |q_name: &str, q_type: u16| {
            name_key(q_name) == name && (q_type == rec.rtype || q_type == rtype::ANY)
        };
        // Listed with at least half the copy's TTL (u64: twice a TTL
        // overflows u32).
        let enough = |ttl: u32| u64::from(ttl) * 2 >= u64::from(rec.ttl);
        let mut asked = false;
        // Queries in the second before the copy, on its interface, the
        // responder's own included: its stack asks from the same address,
        // and those queries are answered too. Found through the `asked`
        // index, as the trigger lookup does, not by walking the retained
        // packets; one packet asking the name twice is judged once.
        if let Some(list) = self
            .asked
            .get(&(name.clone(), rec.iface.clone(), rec.ifindex))
        {
            let end = list.partition_point(|q| q.packet < packet);
            let mut last = None;
            for q in list[..end]
                .iter()
                .rev()
                .take_while(|q| at.saturating_duration_since(q.at) <= MIN_GAP)
            {
                // Every packet of a chain stands for the same query: judge
                // it once, by its chain's question and whole Known-Answer
                // list (RFC 6762 §7.2).
                let root = self.chain_root[q.packet].unwrap_or(q.packet);
                if last.replace(root) == Some(root) {
                    continue;
                }
                let ev = &self.events[root];
                let on_iface = ev.questions.iter().any(|q| {
                    q.iface == rec.iface && q.ifindex == rec.ifindex && asks(&q.name, q.rtype)
                });
                if !on_iface {
                    continue;
                }
                asked = true;
                // Only the known answers of chain packets before the copy:
                // by arrival time, which a merged capture's file order may
                // not follow, and by packet order for equal timestamps.
                let listed = self.chain_kas.get(&root).is_some_and(|kas| {
                    kas.iter().any(|&(ka, seen_at, ka_packet)| {
                        (seen_at < at || (seen_at == at && ka_packet < packet))
                            && name_key(&ka.name) == name
                            && ka.rtype == rec.rtype
                            && record_content(ka) == content
                            && enough(ka.ttl)
                    })
                });
                if !listed {
                    return false;
                }
            }
        }
        // Our own sends, which list only PTR known answers: a question's
        // packet and, for a Known-Answer chain, the continuations sent
        // before the copy.
        let end = self.own_sends.partition_point(|s| s.sent_at <= at);
        let sent_before = &self.own_sends[..end];
        for (idx, _) in sent_before
            .iter()
            .enumerate()
            .rev()
            .take_while(|(_, s)| at - s.sent_at <= MIN_GAP)
            .filter(|(_, s)| s.iface == rec.iface && s.ifindex == rec.ifindex)
            .filter(|(_, s)| s.questions.iter().any(|(n, t)| asks(n, *t)))
        {
            asked = true;
            let listed = rec.rtype == rtype::PTR
                && own_chain(sent_before, idx).any(|sent| {
                    sent.known_answers.iter().any(|(owner, target, ttl)| {
                        name_key(owner) == name
                            && name_key(target) == name_key(&rec.rdata)
                            && enough(*ttl)
                    })
                });
            if !listed {
                return false;
            }
        }
        asked
    }
}
