// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Rate checks over the retained packets: one source sending the same
//! thing on one interface again within a second (questions: RFC 6762 §5.2,
//! #408; records: §6, #407).

use crate::browse::rtype;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::*;
use crate::browse::{Event, OwnSend, RecordSection};

/// The RFC floor between two sends of the same thing on one interface.
pub(crate) const MIN_GAP: Duration = Duration::from_secs(1);

/// The reply delay RFC 6762 §6 lets a responder add (a random 20–120 ms),
/// used as a tolerance when judging its answers (#442): queries this close
/// together are one round, and answers to queries a second apart may land
/// this much closer than a second.
const REPLY_DELAY: Duration = Duration::from_millis(120);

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

/// Multicast record sends in the retained packets, indexed once per
/// analysis so every row is checked against them cheaply (#407).
/// A question's name (`name_key`) and the interface it was asked on.
type AskedKey = (String, String, u32);

/// One question asked by another querier: when, in which packet, by whom.
struct Asked {
    at: Instant,
    packet: usize,
    source: SocketAddr,
}

/// One identity's copies, grouped once per analysis (#442).
struct Grouped<'a> {
    /// The record the copies carry.
    rec: &'a RawRecord,
    /// Which copies answer a probe.
    probed: Vec<bool>,
    /// Which copies went out as answers (#567): only those are judged
    /// against the one-second floor.
    answered: Vec<bool>,
    bursts: Bursts,
}

/// A record's copies grouped by the query they answered (#442).
#[derive(Default)]
struct Bursts {
    /// Most copies sent for one query.
    per_query: usize,
    /// Longest time from the first to the last copy for one query.
    span: Duration,
    /// When each query answered with more than one copy was asked.
    queries: HashSet<Instant>,
    /// The shortest repeat within a second that isn't part of a burst
    /// (it answers another query, or none), measured from the first copy
    /// of the burst before it, if any.
    unexplained: Option<Duration>,
}

pub(super) struct MulticastIndex<'a> {
    /// The retained packets, in arrival order (one listener thread
    /// stamps and queues them).
    events: &'a [Event],
    /// Our own sent query copies (#431), in send order, on the clock of
    /// `events`: a copy may answer one of them.
    own_sends: &'a [OwnSend],
    /// Each identity's sends: receive time and packet index, one per
    /// packet (a record in two sections of one response is one send).
    sends: HashMap<SendKey, Vec<(Instant, usize)>>,
    probes: Vec<Probe<'a>>,
    /// Every non-probe question by name (`name_key`) and interface, in arrival
    /// order: finds a copy's trigger with a binary search, not a walk
    /// back through the retained packets for every copy.
    asked: HashMap<AskedKey, Vec<Asked>>,
    /// Each identity sent more than once, grouped once per analysis
    /// (#442): its record, which copies answer a probe, and its bursts.
    /// A single copy can't repeat, so it's left out.
    grouped: HashMap<SendKey, Grouped<'a>>,
    /// Each record with copies that answered only queries already
    /// listing it (#443), and how many.
    ignored: Vec<(&'a RawRecord, usize)>,
    /// Device names behind source addresses, for naming a trigger.
    device_names: &'a HashMap<IpAddr, DeviceLabel>,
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
fn display_names(devices: &HashMap<IpAddr, DeviceLabel>) -> HashMap<&str, &str> {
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

impl<'a> MulticastIndex<'a> {
    pub fn new(
        events: &'a [Event],
        own_sends: &'a [OwnSend],
        device_names: &'a HashMap<IpAddr, DeviceLabel>,
    ) -> Self {
        let mut sends: HashMap<SendKey, Vec<(Instant, usize)>> = HashMap::new();
        // One record per identity, for grouping its copies below.
        let mut records: HashMap<SendKey, &'a RawRecord> = HashMap::new();
        let mut asked: HashMap<AskedKey, Vec<Asked>> = HashMap::new();
        let mut probes: Vec<Probe<'a>> = Vec::new();
        let mut device_askers: HashMap<DeviceAskingKey, BTreeSet<String>> = HashMap::new();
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
                            source: q.source,
                        });
                    if let Some(device) = device_names.get(&q.source.ip()) {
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
            let mut in_packet = HashSet::new();
            // Only multicast copies count, and a goodbye is a withdrawal,
            // not a repeat.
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
        }
        let mut index = Self {
            events,
            own_sends,
            sends,
            probes,
            asked,
            grouped: HashMap::new(),
            ignored: Vec::new(),
            device_display: display_names(device_names),
            device_names,
            device_askers,
        };
        // Each copy's trigger is found once here, not again for every row
        // that shows the record and for the responder findings.
        let grouped = records
            .iter()
            .map(|(key, &rec)| (key.clone(), rec))
            .filter_map(|(key, rec)| {
                let copies = index.sends.get(&key)?;
                if copies.len() < 2 {
                    return None;
                }
                let probed = index.probed_copies(rec, copies);
                let answered = index.answer_copies(&key, copies);
                let bursts = index.bursts(rec, copies, &probed, &answered);
                Some((
                    key,
                    Grouped {
                        rec,
                        probed,
                        answered,
                        bursts,
                    },
                ))
            })
            .collect();
        index.grouped = grouped;
        // Records answering queries that already listed them (#443): a
        // grouped record's probe marks are reused, a single copy's found.
        index.ignored = records
            .iter()
            .filter_map(|(key, &rec)| {
                let copies = index.sends.get(key)?;
                let probed = match index.grouped.get(key) {
                    Some(g) => std::borrow::Cow::Borrowed(&g.probed[..]),
                    None => std::borrow::Cow::Owned(index.probed_copies(rec, copies)),
                };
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
        let foreign = self.foreign_askings(rec, at, packet, &names);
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
            let device = self.device_names.get(&q.source.ip())?;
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

    /// When the query a copy at `at` most likely answered was asked: the
    /// latest asking among other queriers' questions and our own sends,
    /// as the trigger picks them. `None` for an unsolicited copy.
    fn trigger_at(&self, rec: &RawRecord, at: Instant, packet: usize) -> Option<Instant> {
        let names = self.packet_names(packet);
        // The latest question for any of the packet's names, asked on the
        // copy's interface by another source in the second before it.
        let foreign = names
            .iter()
            .filter_map(|name| {
                let list = self
                    .asked
                    .get(&(name.clone(), rec.iface.clone(), rec.ifindex))?;
                let end = list.partition_point(|q| q.packet < packet);
                list[..end]
                    .iter()
                    .rev()
                    .take_while(|q| at.saturating_duration_since(q.at) <= MIN_GAP)
                    .find(|q| q.source != rec.source)
                    .map(|q| q.at)
            })
            .max();
        let own = self.own_askings(rec, at, &names).next().map(|(t, _)| t);
        foreign.max(own)
    }

    /// Whether each copy went out as an answer (#567): the record is in
    /// its packet's Answer section (a record listed in both sections of one
    /// packet is one send, an answer). RFC 6762 §6's one-second floor is
    /// applied to answers only, as Apple's mDNSResponder applies it: it
    /// multicasts an answer only "at least one second since the last time
    /// we multicast it", while "additional records are an optimization
    /// anyway" and go out with any answer, without that check.
    fn answer_copies(&self, key: &SendKey, copies: &[(Instant, usize)]) -> Vec<bool> {
        copies
            .iter()
            .map(|(_, packet)| {
                self.events[*packet].answers.iter().any(|r| {
                    r.section == RecordSection::Answer
                        && r.dst_is_multicast
                        && r.ttl > 0
                        && send_key(r) == *key
                })
            })
            .collect()
    }

    /// A record's copies (`copies`, in arrival order, `probed` marking
    /// probe answers, `answered` the copies sent as answers) split by the
    /// query they answered (#442). Copies in a row that answer one query
    /// are one burst: the responder sent its answer several times for one
    /// question; only answer copies count toward it (#567). A repeat within
    /// a second that isn't part of a burst (a new query's answer, or
    /// unsolicited) is `unexplained`, judged only where the later round
    /// starts with an answer copy, measured from the round before of any
    /// section.
    fn bursts(
        &self,
        rec: &RawRecord,
        copies: &[(Instant, usize)],
        probed: &[bool],
        answered: &[bool],
    ) -> Bursts {
        let triggers: Vec<Option<Instant>> = copies
            .iter()
            .map(|(at, packet)| self.trigger_at(rec, *at, *packet))
            .collect();
        // Rounds, each `(first, end)`: a copy joins the open round when it
        // and the round's first copy are judged (a probe answer stands
        // alone), its trigger is within a reply delay of the round's first
        // trigger (a querier sending several questions in packets a few ms
        // apart is one round; measured from the first, so rounds can't
        // chain), and it was sent within a second of the round's first
        // copy (only then is it a repeat at all). An answer copy doesn't
        // join a round of additional copies only (#567): it went out
        // after the record was already multicast for that round, so it
        // starts its own round and its gap from them is judged.
        let mut rounds: Vec<(usize, usize)> = Vec::new();
        let mut first = 0;
        let mut round_answered = answered.first().copied().unwrap_or(false);
        for k in 1..copies.len() {
            let joins = !probed[k]
                && !probed[first]
                && copies[k].0 - copies[first].0 < MIN_GAP
                && (round_answered || !answered[k])
                && match (triggers[k], triggers[first]) {
                    (Some(a), Some(b)) => a.max(b) - a.min(b) <= REPLY_DELAY,
                    _ => false,
                };
            if joins {
                round_answered |= answered[k];
            } else {
                rounds.push((first, k));
                first = k;
                round_answered = answered[k];
            }
        }
        rounds.push((first, copies.len()));
        let mut b = Bursts::default();
        for &(first, end) in &rounds {
            // A round's answer copies: several are one answer sent several
            // times for one query; additional copies make no burst.
            let sent: Vec<usize> = (first..end).filter(|&k| answered[k]).collect();
            if let (true, Some(&a), Some(&z)) = (sent.len() > 1, sent.first(), sent.last()) {
                b.per_query = b.per_query.max(sent.len());
                b.span = b.span.max(copies[z].0 - copies[a].0);
                b.queries.extend(triggers[first]);
            }
        }
        // A burst is one answer sent several times: the next send is
        // judged from the burst's first copy, so a responder answering two
        // queries a second apart isn't flagged again for its own
        // duplicates, which the copies-per-query count already reports.
        // A probe answer may come early (§6). Between two answers to
        // queries, the reply delay may bring them closer than a second;
        // an unsolicited copy, or one after a probe answer, gets no such
        // tolerance.
        b.unexplained = rounds
            .windows(2)
            .filter(|w| !probed[w[1].0] && answered[w[1].0])
            .filter_map(|w| {
                let (prev, cur) = (w[0].0, w[1].0);
                let answers = triggers[prev].is_some() && triggers[cur].is_some() && !probed[prev];
                let floor = if answers {
                    MIN_GAP - REPLY_DELAY
                } else {
                    MIN_GAP
                };
                // From the record's last multicast before this round
                // (#567): the round before's first copy, or a later
                // additional copy in it, as `LastMCTime` moves with every
                // send in mDNSResponder. A burst's duplicate answers stay
                // with the copies-per-query count.
                let since = (w[0].0..w[0].1)
                    .filter(|&k| !answered[k])
                    .map(|k| copies[k].0)
                    .fold(copies[prev].0, Instant::max);
                let gap = copies[cur].0 - since;
                (gap < floor).then_some(gap)
            })
            .min();
        b
    }

    /// `multicast-rate-limit` per responder (#442): a responder whose
    /// records repeat within a second only because it sends its answer
    /// several times per query gets one finding, on its host header (or
    /// `(unattributed)` when it heads no host in `hosts`), instead of one
    /// per record row (`check` stays quiet for those rows). The message
    /// says how many copies per query and within how long.
    pub fn check_bursts(&self, hosts: &HashSet<&str>, out: &mut Vec<Anomaly>) {
        #[derive(Default)]
        struct Responder {
            name: String,
            sources: BTreeSet<String>,
            per_query: usize,
            span: Duration,
            queries: HashSet<Instant>,
            rows: usize,
        }
        // By owner (host header) and device identity, sorted for a stable list.
        let mut responders: BTreeMap<(String, String), Responder> = BTreeMap::new();
        for Grouped { rec, bursts: b, .. } in self.grouped.values() {
            if b.per_query < 2 || b.unexplained.is_some() {
                continue;
            }
            let (owner, identity, who) = self.responder(rec, hosts);
            let r = responders.entry((owner, identity)).or_default();
            r.name = who;
            r.sources.insert(rec.source_label());
            r.per_query = r.per_query.max(b.per_query);
            r.span = r.span.max(b.span);
            r.queries.extend(b.queries.iter().copied());
            r.rows += 1;
        }
        for ((owner, _), r) in responders {
            let sources: Vec<&str> = r.sources.iter().map(String::as_str).collect();
            let noun = if r.queries.len() == 1 {
                "query"
            } else {
                "queries"
            };
            let rows = if r.rows == 1 { "record" } else { "records" };
            out.push(Anomaly {
                host: None,
                kind: AnomalyKind::MulticastRateLimit,
                severity: Severity::Warning,
                service: owner,
                record_name: None,
                rtype: None,
                rtype_str: None,
                rdata: None,
                source: Some(sources.join(", ")),
                message: format!(
                    "{} ({}) sends its answers up to {} times per query, within {} ms \
                     ({} {noun}, {} {rows})",
                    r.name,
                    sources.join(", "),
                    r.per_query,
                    r.span.as_millis(),
                    r.queries.len(),
                    r.rows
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
        let device = self.device_names.get(&rec.source.ip());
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
    /// asked on the copy's interface in the second before it, naming one of its
    /// packet's `names`. Packets arrive in order, so only the second
    /// before the copy is walked, not the whole retained buffer.
    fn foreign_askings(
        &self,
        rec: &RawRecord,
        at: Instant,
        packet: usize,
        names: &HashSet<String>,
    ) -> Vec<(Instant, &RawRecord)> {
        self.events[..packet]
            .iter()
            .rev()
            .take_while(|ev| at.saturating_duration_since(ev.received_at) <= MIN_GAP)
            .filter(|ev| ev.source != rec.source && !ev.is_probe())
            .filter_map(|ev| {
                let on_iface: Vec<&RawRecord> = ev
                    .questions
                    .iter()
                    .filter(|q| q.iface == rec.iface && q.ifindex == rec.ifindex)
                    .collect();
                pick_question(&on_iface, rec, names, |q| (q.name.as_str(), q.rtype))
                    .map(|q| (ev.received_at, *q))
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

    /// `multicast-rate-limit` (#407): a responder multicasting one record
    /// on one interface again within a second breaks RFC 6762 §6 (MUST NOT,
    /// except answering a probe). Each repeat renews the cached row, so
    /// its TTL never counts down and its refresh never fires. The finding
    /// takes `rec`'s full identity, so it sits on that Answers row of
    /// `service`, and names what the repeats most likely answered.
    /// `known-answer-ignored` (#443): RFC 6762 §7.1 says a responder MUST
    /// NOT answer a query whose Answer section already lists that answer
    /// with at least half its TTL. A multicast copy is such an answer when
    /// queries asked its name and type (or ANY) on its interface in the second
    /// before, and every one of them listed it: other queriers' known
    /// answers and our own (`OwnSend::known_answers`) alike. A query that
    /// didn't list it excuses the copy. Probe answers are left out;
    /// unicast replies and goodbyes never count as copies. Like the burst
    /// findings (#442), each responder gets one finding, on its host header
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
                if last.replace(q.packet) == Some(q.packet) {
                    continue;
                }
                let ev = &self.events[q.packet];
                let on_iface = ev.questions.iter().any(|q| {
                    q.iface == rec.iface && q.ifindex == rec.ifindex && asks(&q.name, q.rtype)
                });
                if !on_iface {
                    continue;
                }
                asked = true;
                let listed = ev.query_kas.iter().any(|ka| {
                    name_key(&ka.name) == name
                        && ka.rtype == rec.rtype
                        && record_content(ka) == content
                        && enough(ka.ttl)
                });
                if !listed {
                    return false;
                }
            }
        }
        // Our own sends, which list only PTR known answers.
        let end = self.own_sends.partition_point(|s| s.sent_at <= at);
        for sent in self.own_sends[..end]
            .iter()
            .rev()
            .take_while(|s| at - s.sent_at <= MIN_GAP)
            .filter(|s| s.iface == rec.iface && s.ifindex == rec.ifindex)
            .filter(|s| s.questions.iter().any(|(n, t)| asks(n, *t)))
        {
            asked = true;
            let listed = rec.rtype == rtype::PTR
                && sent.known_answers.iter().any(|(owner, target, ttl)| {
                    name_key(owner) == name
                        && name_key(target) == name_key(&rec.rdata)
                        && enough(*ttl)
                });
            if !listed {
                return false;
            }
        }
        asked
    }

    pub fn check(&self, service: &str, rec: &RawRecord, out: &mut Vec<Anomaly>) {
        // Sent once (or never): nothing repeats.
        let key = send_key(rec);
        let (
            Some(copies),
            Some(Grouped {
                probed,
                answered,
                bursts,
                ..
            }),
        ) = (self.sends.get(&key), self.grouped.get(&key))
        else {
            return;
        };
        // The copies judged against the floor: answers (#567), probe
        // answers aside. A probe answer may come early, and an additional
        // copy is not judged, but both are still multicasts: the next
        // answer must wait a second after them (RFC 6762 §6).
        let judged_copy: Vec<bool> = probed.iter().zip(answered).map(|(p, a)| !p && *a).collect();
        let sends = copies
            .iter()
            .zip(&judged_copy)
            .map(|((at, _), j)| (*at, !j));
        let Some(rep) = repeats_except(sends.collect()) else {
            return;
        };
        // Repeats only because the responder answers each query several
        // times: one finding for the responder (`check_bursts`), none
        // per row (#442).
        let Some(min_gap) = bursts.unexplained else {
            return;
        };
        // The row stands for repeats across queries: their shortest gap,
        // not one inside a burst, which the copies-per-query count names.
        let rep = Repeats { min_gap, ..rep };
        let per_query = if bursts.per_query > 1 {
            format!(", up to {} copies per query", bursts.per_query)
        } else {
            String::new()
        };
        // What drove the repeats, from the judged copies: probe answers
        // answered the probe.
        let trigger = copies
            .iter()
            .zip(&judged_copy)
            .rev()
            .filter(|(_, j)| **j)
            .find_map(|((at, packet), _)| self.trigger(rec, *at, *packet))
            .map(|t| format!(", answering {t}"))
            .unwrap_or_default();
        // How many judged copies followed one of our own queries (#431):
        // did mex provoke the repeats?
        let judged: Vec<&(Instant, usize)> = copies
            .iter()
            .zip(&judged_copy)
            .filter(|(_, j)| **j)
            .map(|(copy, _)| copy)
            .collect();
        let after_own = judged
            .iter()
            .filter(|(at, packet)| {
                let names = self.packet_names(*packet);
                let asked = self.own_askings(rec, *at, &names).next().is_some();
                asked
            })
            .count();
        let caused = if after_own > 0 {
            format!(", {after_own} of {} after mex's own queries", judged.len())
        } else {
            String::new()
        };
        out.push(Anomaly {
            host: None,
            kind: AnomalyKind::MulticastRateLimit,
            severity: Severity::Warning,
            service: service.to_string(),
            record_name: Some(rec.name.clone()),
            rtype: Some(rec.rtype),
            rtype_str: Some(rec.rtype_str.clone()),
            rdata: Some(rec.rdata.clone()),
            source: Some(rec.source_label()),
            message: format!("{}{per_query}{caused}{trigger}", rep.describe("multicast")),
            rfc: "RFC 6762 §6",
            requirement: "MUST NOT",
            response: None,
            responders: Vec::new(),
        });
    }
}
