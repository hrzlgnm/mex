// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #408: questions repeated within one second (RFC 6762 §5.2) ---

use super::*;
use crate::browse::{Event, OwnSend, RecordSection};

const SERVICE: &str = "Inst._http._tcp.local";
const NAME: &str = "Inst._http._tcp.local.";

fn querier() -> SocketAddr {
    "192.168.1.70:5353".parse().unwrap()
}

/// A fixed point in the past that the events offset from.
fn base() -> Instant {
    Instant::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap_or_else(Instant::now)
}

/// One question row as a query packet carries it.
fn question(name: &str, rtype: u16, rtype_str: &str, source: SocketAddr, iface: &str) -> RawRecord {
    let mut q = rec_with(
        name,
        rtype,
        rtype_str,
        "",
        0,
        false,
        true,
        RecordSection::Question,
    );
    q.source = source;
    q.iface = iface.to_string();
    q.ifindex = if iface.is_empty() { 0 } else { 2 };
    q
}

/// A query packet carrying `questions`, received `ms` after `base`.
fn query_at(at: Instant, ms: u64, questions: Vec<RawRecord>) -> Event {
    let received_at = at + Duration::from_millis(ms);
    let source = questions.first().map(|q| q.source).unwrap_or_else(querier);
    Event {
        answers: Vec::new(),
        questions: questions
            .into_iter()
            .map(|mut q| {
                q.received_at = received_at;
                q
            })
            .collect(),
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: None,
        received_at,
        raw_bytes: Vec::new(),
        source,
    }
}

/// `source` asking `NAME` SRV on `iface` at each offset (ms).
fn askings(source: SocketAddr, iface: &str, offsets: &[u64]) -> Vec<Event> {
    let at = base();
    offsets
        .iter()
        .map(|ms| {
            query_at(
                at,
                *ms,
                vec![question(NAME, rtype::SRV, "SRV", source, iface)],
            )
        })
        .collect()
}

/// The snapshot's Questions row for `q` under `service`, as the app
/// builds it: rows carry no ingress interface, so the label is the address.
fn row<'a>(service: &str, q: &'a RawRecord) -> QuestionView<'a> {
    QuestionView {
        service: service.to_string(),
        name: &q.name,
        rtype: q.rtype,
        rtype_str: &q.rtype_str,
        source: q.source,
        source_label: q.source.to_string(),
        iface: None,
    }
}

/// Analyze `rows` (the observed questions) against `events`.
fn analyze_questions(rows: Vec<QuestionView<'_>>, events: &[Event]) -> Vec<Anomaly> {
    let snap = Snapshot {
        services: Vec::new(),
        enum_answers: Vec::new(),
        pending_hosts: HashSet::new(),
        questions: rows,
        sightings: Vec::new(),
        host_rows: Vec::new(),
        claimed_hosts: HashSet::new(),
        host_addresses: Vec::new(),
        device_names: BTreeMap::new(),
    };
    analyze_observations(&snap, events, &[], &[])
}

fn rate_findings(found: &[Anomaly]) -> Vec<&Anomaly> {
    found
        .iter()
        .filter(|a| a.kind == AnomalyKind::QueryRateLimit)
        .collect()
}

#[test]
fn querier_repeating_a_question_within_a_second_is_flagged() {
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    let events = askings(querier(), "", &[0, 250, 500, 750, 1000]);
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    let rate = rate_findings(&found);
    assert_eq!(rate.len(), 1, "{found:#?}");
    let a = rate[0];
    assert_eq!(a.severity, Severity::Warning);
    assert_eq!(a.rfc, "RFC 6762 §5.2");
    assert_eq!(a.requirement, "MUST");
    assert_eq!(a.service, SERVICE);
    assert_eq!(a.record_name.as_deref(), Some(NAME));
    assert_eq!(a.rtype, Some(rtype::SRV));
    assert_eq!(a.source.as_deref(), Some("192.168.1.70:5353"));
    assert!(a.message.contains("asked 5 times in 1 s"), "{}", a.message);
    assert!(
        a.message.contains("as little as 250 ms apart"),
        "{}",
        a.message
    );
}

#[test]
fn askings_a_second_or_more_apart_stay_quiet() {
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    // Exactly the floor, then the RFC 6762 §5.2 startup spacing.
    for offsets in [&[0, 1000, 2000][..], &[0, 1000, 3000, 7000][..]] {
        let events = askings(querier(), "", offsets);
        let found = analyze_questions(vec![row(SERVICE, &q)], &events);
        assert!(rate_findings(&found).is_empty(), "{offsets:?}: {found:#?}");
    }
}

#[test]
fn different_queriers_asking_close_together_stay_quiet() {
    let other: SocketAddr = "192.168.1.71:5353".parse().unwrap();
    let mine = question(NAME, rtype::SRV, "SRV", querier(), "");
    let theirs = question(NAME, rtype::SRV, "SRV", other, "");
    let mut events = askings(querier(), "", &[0]);
    events.extend(askings(other, "", &[250]));
    let found = analyze_questions(vec![row(SERVICE, &mine), row(SERVICE, &theirs)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn one_querier_on_two_ifaces_stays_quiet() {
    // One Questions row (rows carry no interface), asked once on each interface.
    let q = question(NAME, rtype::SRV, "SRV", querier(), "eth0");
    let mut events = askings(querier(), "eth0", &[0]);
    events.extend(askings(querier(), "wlan0", &[250]));
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
    // Two unnamed interfaces stay apart too, by interface index.
    let mut first = askings(querier(), "", &[0]);
    let mut second = askings(querier(), "", &[250]);
    first[0].questions[0].ifindex = 3;
    second[0].questions[0].ifindex = 4;
    first.extend(second);
    let found = analyze_questions(vec![row(SERVICE, &q)], &first);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn querier_repeating_on_a_named_iface_is_flagged_on_its_row() {
    // Packets know their interface; the Questions row doesn't. The repeats on
    // eth0 still land on the querier's row.
    let q = question(NAME, rtype::SRV, "SRV", querier(), "eth0");
    let events = askings(querier(), "eth0", &[0, 300]);
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    let rate = rate_findings(&found);
    assert_eq!(rate.len(), 1, "{found:#?}");
    assert_eq!(rate[0].source.as_deref(), Some("192.168.1.70:5353"));
}

#[test]
fn a_gap_just_under_a_second_never_reads_as_one() {
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    let events = askings(querier(), "", &[0, 999]);
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    let rate = rate_findings(&found);
    assert_eq!(rate.len(), 1, "{found:#?}");
    assert!(
        rate[0].message.contains("as little as 999 ms apart"),
        "{}",
        rate[0].message
    );
}

#[test]
fn an_opt_only_authority_section_is_no_probe() {
    // OPT belongs in the additional section; a query carrying only an
    // OPT in its authority section proposes nothing, so it isn't a probe.
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    let mut events = askings(querier(), "", &[0, 250]);
    for ev in &mut events {
        ev.query_authority = vec![rec("", rtype::OPT, "OPT", "", 0, false)];
    }
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert_eq!(rate_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_duplicate_question_in_one_packet_counts_once() {
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    let events = vec![query_at(base(), 0, vec![q.clone(), q.clone()])];
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn one_shot_queriers_stay_quiet() {
    let stub: SocketAddr = "192.168.1.70:45678".parse().unwrap();
    let q = question(NAME, rtype::SRV, "SRV", stub, "");
    let events = askings(stub, "", &[0, 250, 500]);
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn probes_stay_quiet() {
    // RFC 6762 §8.1: three probes 250 ms apart, each with its proposed
    // record in the authority section.
    let q = question(NAME, rtype::ANY, "ANY", querier(), "");
    let at = base();
    let events: Vec<Event> = [0, 250, 500]
        .iter()
        .map(|ms| {
            let mut ev = query_at(at, *ms, vec![q.clone()]);
            ev.query_authority = vec![rec(
                NAME,
                rtype::SRV,
                "SRV",
                "0 0 80 host.local.",
                120,
                false,
            )];
            ev
        })
        .collect();
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn names_fold_ascii_case_only() {
    let q = question(NAME, rtype::SRV, "SRV", querier(), "");
    let at = base();
    // ASCII case only: one question, asked twice 250 ms apart.
    let events = vec![
        query_at(
            at,
            0,
            vec![question(NAME, rtype::SRV, "SRV", querier(), "")],
        ),
        query_at(
            at,
            250,
            vec![question(
                "INST._HTTP._tcp.local.",
                rtype::SRV,
                "SRV",
                querier(),
                "",
            )],
        ),
    ];
    let found = analyze_questions(vec![row(SERVICE, &q)], &events);
    assert_eq!(rate_findings(&found).len(), 1, "{found:#?}");
    // `É` and `é` are two names (§16): two questions, once each.
    let accented = question("Éclair._http._tcp.local.", rtype::SRV, "SRV", querier(), "");
    let events = vec![
        query_at(at, 0, vec![accented.clone()]),
        query_at(
            at,
            250,
            vec![question(
                "éclair._http._tcp.local.",
                rtype::SRV,
                "SRV",
                querier(),
                "",
            )],
        ),
    ];
    let found = analyze_questions(vec![row(SERVICE, &accented)], &events);
    assert!(rate_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn an_enumeration_question_is_flagged_under_the_enumeration_row() {
    let q = question(ENUM_SERVICE, rtype::PTR, "PTR", querier(), "");
    let at = base();
    let events: Vec<Event> = [0, 300]
        .iter()
        .map(|ms| query_at(at, *ms, vec![q.clone()]))
        .collect();
    let found = analyze_questions(vec![row(ENUMERATION_SERVICE, &q)], &events);
    let rate = rate_findings(&found);
    assert_eq!(rate.len(), 1, "{found:#?}");
    assert_eq!(rate[0].service, ENUMERATION_SERVICE);
    assert!(
        rate[0].message.contains("asked 2 times in 300 ms"),
        "{}",
        rate[0].message
    );
}

#[test]
fn repeats_report_count_span_and_closest_gap() {
    let at = base();
    let ms = |n| at + Duration::from_millis(n);
    assert_eq!(
        crate::anomalies::rate::repeats(vec![ms(0)]),
        None,
        "one send"
    );
    assert_eq!(
        crate::anomalies::rate::repeats(vec![ms(0), ms(1000)]),
        None,
        "the floor"
    );
    assert_eq!(
        crate::anomalies::rate::repeats(vec![ms(2000), ms(0), ms(1800)]),
        Some(crate::anomalies::rate::Repeats {
            count: 3,
            span: Duration::from_millis(2000),
            min_gap: Duration::from_millis(200),
        })
    );
    assert_eq!(
        crate::anomalies::rate::fmt_duration(Duration::from_millis(6000)),
        "6 s"
    );
    assert_eq!(
        crate::anomalies::rate::fmt_duration(Duration::from_millis(250)),
        "250 ms"
    );
    assert_eq!(
        crate::anomalies::rate::fmt_duration(Duration::from_millis(200)),
        "200 ms"
    );
}

// --- #572: a responder flooding the link with multicast responses (RFC 6762 §6) ---

const HOST: &str = "Repeater.local.";

fn responder() -> SocketAddr {
    "192.168.1.109:5353".parse().unwrap()
}

/// The repeater's A record as one response carries it.
fn host_a(source: SocketAddr, iface: &str) -> RawRecord {
    let mut r = rec_with(
        HOST,
        rtype::A,
        "A",
        "192.168.1.109",
        120,
        false,
        true,
        RecordSection::Answer,
    );
    r.source = source;
    r.iface = iface.to_string();
    r.ifindex = if iface.is_empty() { 0 } else { 2 };
    r
}

/// The repeater's A record with a *different* address, for a probe that
/// proposes conflicting data (real name defense).
fn host_a_conflicting(source: SocketAddr, iface: &str) -> RawRecord {
    let mut r = host_a(source, iface);
    r.rdata = "192.168.1.50".to_string();
    r
}

/// A response packet carrying `records`, received `ms` after `at`.
fn response_at(at: Instant, ms: u64, records: Vec<RawRecord>) -> Event {
    let received_at = at + Duration::from_millis(ms);
    let source = records.first().map(|r| r.source).unwrap_or_else(responder);
    Event {
        answers: records
            .into_iter()
            .map(|mut r| {
                r.received_at = received_at;
                r
            })
            .collect(),
        questions: Vec::new(),
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: Some(0),
        received_at,
        raw_bytes: Vec::new(),
        source,
    }
}

/// `record` multicast at each offset (ms) from `at`, one response each.
/// Callers pass one `at` to every `sends` they combine, so their gaps
/// stay exact however long the test runs between calls.
fn sends(at: Instant, record: &RawRecord, offsets: &[u64]) -> Vec<Event> {
    offsets
        .iter()
        .map(|ms| response_at(at, *ms, vec![record.clone()]))
        .collect()
}

/// Analyze one service holding `answers` against `events`.
fn analyze_answers(answers: &[RawRecord], events: &[Event]) -> Vec<Anomaly> {
    analyze_answers_own(answers, events, &[])
}

/// `analyze_answers`, with our own sent query copies `own`.
fn analyze_answers_own(answers: &[RawRecord], events: &[Event], own: &[OwnSend]) -> Vec<Anomaly> {
    let rows: Vec<&RawRecord> = answers.iter().collect();
    let snap = Snapshot {
        services: vec![ServiceView {
            instance: "Inst",
            service_type: "_http._tcp.local",
            answers: &rows,
            subtypes: &[],
            denied_address_types: Vec::new(),
        }],
        enum_answers: Vec::new(),
        pending_hosts: HashSet::new(),
        questions: Vec::new(),
        sightings: Vec::new(),
        host_rows: Vec::new(),
        claimed_hosts: HashSet::new(),
        host_addresses: Vec::new(),
        device_names: BTreeMap::new(),
    };
    analyze_observations(&snap, events, own, &[])
}

fn storm_findings(found: &[Anomaly]) -> Vec<&Anomaly> {
    found
        .iter()
        .filter(|a| a.kind == AnomalyKind::MulticastStorm)
        .collect()
}

/// The cached row: the latest copy of `r`.
fn cached(r: &RawRecord) -> RawRecord {
    let mut c = r.clone();
    c.received_at = base() + Duration::from_millis(1000);
    c
}

/// Analyze one service holding `answers` against `events`, with our own
/// sends `own`, `device_names` known and `hosts` heading the pane.
fn analyze_full(
    answers: &[RawRecord],
    events: &[Event],
    own: &[OwnSend],
    device_names: BTreeMap<(std::net::IpAddr, String, u32), DeviceLabel>,
    hosts: &[&str],
) -> Vec<Anomaly> {
    let rows: Vec<&RawRecord> = answers.iter().collect();
    let snap = Snapshot {
        services: vec![ServiceView {
            instance: "Inst",
            service_type: "_http._tcp.local",
            answers: &rows,
            subtypes: &[],
            denied_address_types: Vec::new(),
        }],
        enum_answers: Vec::new(),
        pending_hosts: HashSet::new(),
        questions: Vec::new(),
        sightings: Vec::new(),
        host_rows: Vec::new(),
        claimed_hosts: HashSet::new(),
        host_addresses: hosts
            .iter()
            .map(|h| HostAddressView {
                host: h.to_string(),
                records: Vec::new(),
            })
            .collect(),
        device_names,
    };
    analyze_observations(&snap, events, own, &[])
}

/// The repeater device, its host heading the pane (on eth0, like its answers).
fn repeater_device() -> BTreeMap<(std::net::IpAddr, String, u32), DeviceLabel> {
    [(
        (responder().ip(), "eth0".to_string(), 2),
        DeviceLabel {
            id: "repeater".to_string(),
            name: "Repeater.local".to_string(),
        },
    )]
    .into()
}

/// Our own query copy asking `name` for `rtype` on `iface`, sent `ms`
/// after `at`.
fn own_at(at: Instant, ms: u64, name: &str, rtype: u16, iface: &str) -> OwnSend {
    OwnSend {
        known_answers: Vec::new(),
        questions: vec![(name.to_string(), rtype)],
        iface: iface.to_string(),
        ifindex: if iface == "eth0" { 2 } else { 3 },
        v6: false,
        sent_at: at + Duration::from_millis(ms),
        tc: false,
    }
}

/// `events` re-stamped with a header whose OPCODE is `opcode`, QR set
/// for responses.
fn with_opcode(events: Vec<Event>, opcode: u8) -> Vec<Event> {
    events
        .into_iter()
        .map(|mut ev| {
            let qr = if ev.questions.is_empty() { 0x84 } else { 0 };
            ev.raw_bytes = vec![0, 0, qr | (opcode << 3), 0, 0, 0, 0, 0, 0, 0, 0, 0];
            ev
        })
        .collect()
}

/// `events` with every response's RCODE set to `rcode`.
fn with_rcode(events: Vec<Event>, rcode: u16) -> Vec<Event> {
    events
        .into_iter()
        .map(|mut ev| {
            if ev.rcode.is_some() {
                ev.rcode = Some(rcode);
            }
            ev
        })
        .collect()
}

/// A storm: `record` multicast every `gap_ms` for `count` packets,
/// starting at `start_ms` after `at`.
fn storm(at: Instant, record: &RawRecord, start_ms: u64, gap_ms: u64, count: usize) -> Vec<Event> {
    (0..count)
        .map(|i| start_ms + i as u64 * gap_ms)
        .collect::<Vec<_>>()
        .as_slice()
        .to_vec()
        .into_iter()
        .map(|ms| response_at(at, ms, vec![record.clone()]))
        .collect()
}

#[test]
fn answering_a_query_every_250ms_for_20s_is_one_storm_on_its_host() {
    // Home Assistant style: a querier asks every 250 ms for 20 s and the
    // responder answers each one.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut events = Vec::new();
    for round in 0..81u64 {
        let ms = round * 250;
        events.push(query_at(
            at,
            ms,
            vec![question(HOST, rtype::A, "A", querier(), "eth0")],
        ));
        events.push(response_at(at, ms + 5, vec![a.clone()]));
    }
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_full(
        &[cached(&a)],
        &events,
        &[],
        repeater_device(),
        &["repeater"],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    let f = storms[0];
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!(f.rfc, "RFC 6762 §6");
    assert_eq!(f.requirement, "MUST NOT");
    assert_eq!(f.service, "repeater");
    assert_eq!(f.record_name, None);
    assert_eq!(f.rtype, None);
    assert_eq!(f.source.as_deref(), Some("192.168.1.109:5353@eth0"));
    assert!(
        f.message.contains("multicast 81 responses in 20 s"),
        "{}",
        f.message
    );
    assert!(
        f.message.contains("without a second's pause"),
        "{}",
        f.message
    );
    assert!(f.message.contains("per second"), "{}", f.message);
    assert!(f.message.contains("as little as"), "{}", f.message);
    assert!(
        f.message
            .contains("answering 192.168.1.70:5353@eth0 asking Repeater.local. A"),
        "{}",
        f.message
    );
}

#[test]
fn a_different_record_in_every_packet_is_still_one_storm() {
    // The check measures load on the link, not a record's identity: 61
    // different TXT records, 250 ms apart for 15 s, no query at all.
    let at = base();
    let mut events = Vec::new();
    for i in 0..61u64 {
        let mut txt = rec_with(
            HOST,
            rtype::TXT,
            "TXT",
            &format!("n={i}"),
            120,
            false,
            true,
            RecordSection::Answer,
        );
        txt.source = responder();
        txt.iface = "eth0".to_string();
        txt.ifindex = 2;
        events.push(response_at(at, i * 250, vec![txt]));
    }
    let a = host_a(responder(), "eth0");
    let found = analyze_full(
        &[cached(&a)],
        &events,
        &[],
        repeater_device(),
        &["repeater"],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0].message.contains("multicast 61 responses in 15 s"),
        "{}",
        storms[0].message
    );
    assert!(
        !storms[0].message.contains("answering"),
        "unsolicited: {}",
        storms[0].message
    );
}

#[test]
fn short_bursts_and_short_runs_stay_quiet_10s_is_a_storm() {
    let a = host_a(responder(), "eth0");
    // Three copies within 300 ms: a burst that stops, not a storm.
    let found = analyze_answers(&[cached(&a)], &sends(base(), &a, &[0, 150, 300]));
    assert!(storm_findings(&found).is_empty(), "{found:#?}");
    // 9.9 s of responses every 300 ms: still no storm.
    let at = base();
    let offsets: Vec<u64> = (0..34).map(|i| i * 300).collect();
    let found = analyze_answers(&[cached(&a)], &sends(at, &a, &offsets));
    assert!(storm_findings(&found).is_empty(), "9.9 s: {found:#?}");
    // Exactly 10 s: one storm.
    let at = base();
    let offsets: Vec<u64> = (0..41).map(|i| i * 250).collect();
    let found = analyze_answers(&[cached(&a)], &sends(at, &a, &offsets));
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0].message.contains("multicast 41 responses in 10 s"),
        "{}",
        storms[0].message
    );
}

#[test]
fn the_longest_qualifying_run_wins() {
    // Three storms separated by 2 s gaps: 10 s, 12.5 s, then 10 s again.
    // Only the longest run is reported.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut offsets: Vec<u64> = (0..41).map(|i| i * 250).collect();
    offsets.extend((0..51).map(|i| 12000 + i * 250));
    offsets.extend((0..41).map(|i| 26500 + i * 250));
    let found = analyze_answers(&[cached(&a)], &sends(at, &a, &offsets));
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0]
            .message
            .contains("multicast 51 responses in 12.5 s"),
        "{}",
        storms[0].message
    );
}

#[test]
fn a_run_broken_by_a_second_gap_is_two_runs() {
    // Two 6 s runs separated by more than a second: each judged alone,
    // neither a storm.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut offsets: Vec<u64> = (0..25).map(|i| i * 250).collect();
    offsets.extend((0..25).map(|i| 7250 + i * 250));
    let found = analyze_answers(&[cached(&a)], &sends(at, &a, &offsets));
    assert!(storm_findings(&found).is_empty(), "{found:#?}");
    // A gap of exactly a second breaks the run too.
    let mut offsets: Vec<u64> = (0..21).map(|i| i * 250).collect();
    offsets.extend((0..21).map(|i| 6000 + i * 250));
    let found = analyze_answers(&[cached(&a)], &sends(at, &a, &offsets));
    assert!(
        storm_findings(&found).is_empty(),
        "exact 1 s gap: {found:#?}"
    );
}

#[test]
fn probe_goodbye_and_additional_only_packets_count_unicast_does_not() {
    let at = base();
    let a = host_a(responder(), "eth0");
    // Goodbyes (TTL 0) count: every other packet a goodbye, still a storm.
    let mut events = Vec::new();
    for i in 0..41u64 {
        let mut r = a.clone();
        if i % 2 == 1 {
            r.ttl = 0;
        }
        events.push(response_at(at, i * 250, vec![r]));
    }
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(storm_findings(&found).len(), 1, "goodbyes: {found:#?}");
    // Additional-only packets count.
    let mut additional = a.clone();
    additional.section = RecordSection::Additional;
    let events = sends(
        at,
        &additional,
        &(0..41).map(|i| i * 250).collect::<Vec<_>>(),
    );
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(storm_findings(&found).len(), 1, "additionals: {found:#?}");
    // Probe answers count: a conflicting probe just before a response
    // does not break the run; the probe's answer is the 41st packet.
    let prober: SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let mut probe = query_at(
        at,
        4995,
        vec![question(HOST, rtype::ANY, "ANY", prober, "eth0")],
    );
    probe.query_authority = vec![{
        let mut conflicting = a.clone();
        conflicting.source = prober;
        conflicting.rdata = "192.168.1.50".to_string();
        conflicting
    }];
    let mut events = sends(at, &a, &(0..41).map(|i| i * 250).collect::<Vec<_>>());
    events.push(probe);
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_answers(&[cached(&a)], &events);
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "probe: {found:#?}");
    assert!(
        storms[0].message.contains("41 responses in 10 s"),
        "probe answer counts: {}",
        storms[0].message
    );
    // Unicast replies do not count: packets every 600 ms alternating
    // multicast and unicast look like a storm only when the unicast
    // copies are counted; the multicast gaps alone are 1.2 s.
    let mut events = Vec::new();
    for i in 0..34u64 {
        let mut r = a.clone();
        if i % 2 == 1 {
            r.dst_is_multicast = false;
        }
        events.push(response_at(at, i * 600, vec![r]));
    }
    let found = analyze_answers(&[cached(&a)], &events);
    assert!(storm_findings(&found).is_empty(), "unicast: {found:#?}");
}

#[test]
fn two_responders_and_v4_v6_are_judged_separately() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let other: SocketAddr = "192.168.1.110:5353".parse().unwrap();
    let mut b = host_a(other, "eth0");
    b.rdata = "192.168.1.110".to_string();
    // Only A storms; B sends a short burst.
    let mut events = storm(at, &a, 0, 250, 41);
    events.extend(sends(at, &b, &[0, 150, 300]));
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_full(
        &[cached(&a), cached(&b)],
        &events,
        &[],
        BTreeMap::new(),
        &[],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    // Both storm: two findings.
    let mut events = storm(at, &a, 0, 250, 41);
    events.extend(storm(at, &b, 0, 250, 41));
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_full(
        &[cached(&a), cached(&b)],
        &events,
        &[],
        BTreeMap::new(),
        &[],
    );
    assert_eq!(storm_findings(&found).len(), 2, "{found:#?}");
    // One device's IPv4 and IPv6 traffic are two responders.
    let v6: SocketAddr = "[fe80::1]:5353".parse().unwrap();
    let mut a6 = host_a(v6, "eth0");
    a6.rtype = rtype::AAAA;
    a6.rtype_str = "AAAA".to_string();
    a6.rdata = "fe80::1".to_string();
    let mut events = storm(at, &a, 0, 250, 41);
    events.extend(storm(at, &a6, 0, 250, 41));
    events.sort_by_key(|ev| ev.received_at);
    let mut names = repeater_device();
    let v4key = (responder().ip(), "eth0".to_string(), 2);
    let v6key = (v6.ip(), "eth0".to_string(), 2);
    names.insert(v6key, names[&v4key].clone());
    let found = analyze_full(
        &[cached(&a), cached(&a6)],
        &events,
        &[],
        names,
        &["repeater"],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 2, "{found:#?}");
}

#[test]
fn ignored_responses_do_not_count_towards_a_storm() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let offsets: Vec<u64> = (0..41).map(|i| i * 250).collect();
    let events = sends(at, &a, &offsets);
    // Non-zero RCODE: ignored at ingest, so no storm.
    let found = analyze_answers(&[cached(&a)], &with_rcode(events.clone(), 3));
    assert!(storm_findings(&found).is_empty(), "{found:#?}");
    assert_eq!(
        storm_findings(&analyze_answers(&[cached(&a)], &events)).len(),
        1
    );
    // Non-zero OPCODE: ignored too.
    let found = analyze_answers(&[cached(&a)], &with_opcode(events.clone(), 5));
    assert!(storm_findings(&found).is_empty(), "{found:#?}");
    assert_eq!(
        storm_findings(&analyze_answers(&[cached(&a)], &with_opcode(events, 0))).len(),
        1
    );
}

#[test]
fn trigger_lookup_reads_time_order_not_file_order() {
    // Merged captures can arrive out of order: A's queries precede its
    // responses in time but follow them in the file, while B's queries
    // all lie after its run. The trigger follows timestamps, so A names
    // its querier and B stays unsolicited.
    let at = base();
    let a = host_a(responder(), "eth0");
    let other: SocketAddr = "192.168.1.110:5353".parse().unwrap();
    let mut b = host_a(other, "eth0");
    b.name = "Other.local.".to_string();
    b.rdata = "192.168.1.110".to_string();
    let mut events = Vec::new();
    for i in 0..41u64 {
        events.push(response_at(at, 1000 + i * 250, vec![a.clone()]));
    }
    for i in 0..41u64 {
        events.push(response_at(at, 1000 + i * 250, vec![b.clone()]));
    }
    for i in 0..41u64 {
        events.push(query_at(
            at,
            995 + i * 250,
            vec![question(HOST, rtype::A, "A", querier(), "eth0")],
        ));
    }
    for i in 0..41u64 {
        events.push(query_at(
            at,
            12000 + i * 250,
            vec![question("Other.local.", rtype::A, "A", querier(), "eth0")],
        ));
    }
    // File order scrambled on purpose: no time sort here.
    let found = analyze_full(
        &[cached(&a), cached(&b)],
        &events,
        &[],
        BTreeMap::new(),
        &[],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 2, "{found:#?}");
    let triggered = storms
        .iter()
        .find(|f| f.message.contains("answering"))
        .expect("time-prior queries trigger despite file order");
    assert!(
        triggered
            .message
            .contains("answering 192.168.1.70:5353@eth0 asking Repeater.local. A"),
        "{}",
        triggered.message
    );
    assert_eq!(
        storms
            .iter()
            .filter(|f| f.message.contains("answering"))
            .count(),
        1,
        "future-dated queries trigger nothing: {found:#?}"
    );
}

#[test]
fn device_display_prefers_the_alphabetical_exact_match() {
    // One device identity announced under two names on two links
    // (BTreeMap order is deterministic): the alphabetically first exact
    // name wins the display, whichever entry was filed first.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut events = storm(at, &a, 0, 250, 41);
    for i in 0..41u64 {
        events.push(query_at(
            at,
            5 + i * 250,
            vec![question(HOST, rtype::A, "A", querier(), "eth0")],
        ));
    }
    let device_names: BTreeMap<_, _> = [
        (
            (querier().ip(), "eth0".to_string(), 2),
            DeviceLabel {
                id: "q".to_string(),
                name: "Zebra".to_string(),
            },
        ),
        (
            (querier().ip(), "wlan0".to_string(), 4),
            DeviceLabel {
                id: "q".to_string(),
                name: "Apple".to_string(),
            },
        ),
    ]
    .into();
    let found = analyze_full(&[cached(&a)], &events, &[], device_names, &[]);
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0]
            .message
            .contains("Apple (192.168.1.70:5353@eth0) asking Repeater.local. A"),
        "{}",
        storms[0].message
    );
}

#[test]
fn a_tied_display_vote_resolves_deterministically() {
    // The same question asked in alternating case: one normalized group
    // holds every vote, and the tied displays resolve alphabetically,
    // so identical captures always render the same message.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut events = Vec::new();
    for i in 0..42u64 {
        let ms = i * 250;
        let name = if i % 2 == 0 { HOST } else { "repeater.local." };
        events.push(query_at(
            at,
            ms,
            vec![question(name, rtype::A, "A", querier(), "eth0")],
        ));
        events.push(response_at(at, ms + 5, vec![a.clone()]));
    }
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_answers(&[cached(&a)], &events);
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0]
            .message
            .ends_with("answering 192.168.1.70:5353@eth0 asking repeater.local. A"),
        "{}",
        storms[0].message
    );
}

#[test]
fn a_storm_without_a_majority_trigger_names_no_question() {
    // Two questions alternate as the trigger: neither triggered most of
    // the run, so the message names no question.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other = a.clone();
    other.name = "Other.local.".to_string();
    other.rdata = "192.168.1.110".to_string();
    let mut events = Vec::new();
    for i in 0..42u64 {
        let ms = i * 250;
        if i % 2 == 0 {
            events.push(query_at(
                at,
                ms,
                vec![question(HOST, rtype::A, "A", querier(), "eth0")],
            ));
            events.push(response_at(at, ms + 5, vec![a.clone()]));
        } else {
            events.push(query_at(
                at,
                ms,
                vec![question("Other.local.", rtype::A, "A", querier(), "eth0")],
            ));
            events.push(response_at(at, ms + 5, vec![other.clone()]));
        }
    }
    events.sort_by_key(|ev| ev.received_at);
    let found = analyze_full(
        &[cached(&a)],
        &events,
        &[],
        repeater_device(),
        &["repeater"],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        !storms[0].message.contains("answering"),
        "{}",
        storms[0].message
    );
}

#[test]
fn our_own_queries_are_named_as_the_storm_trigger() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut events = storm(at, &a, 5, 250, 81);
    // An earlier foreign query for the same question: our own sends are
    // still the latest asking, so the trigger stays mex.
    events.push(query_at(
        at,
        14990,
        vec![question(HOST, rtype::A, "A", querier(), "eth0")],
    ));
    let own: Vec<_> = (0..81)
        .map(|i| own_at(at, i * 250, "Repeater.local", rtype::A, "eth0"))
        .collect();
    let found = analyze_full(
        &[cached(&a)],
        &events,
        &own,
        repeater_device(),
        &["repeater"],
    );
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0]
            .message
            .ends_with("answering mex (this host) asking Repeater.local. A"),
        "{}",
        storms[0].message
    );
}

#[test]
fn a_foreign_query_after_ours_wins_the_trigger() {
    // Our own sends and another querier's queries interleave, but the
    // foreign asking is always the latest: the storm names the querier.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut events = storm(at, &a, 1020, 250, 41);
    for i in 0..41u64 {
        events.push(query_at(
            at,
            15 + i * 250,
            vec![question(HOST, rtype::A, "A", querier(), "eth0")],
        ));
    }
    let own: Vec<_> = (0..41)
        .map(|i| own_at(at, i * 250, "Repeater.local", rtype::A, "eth0"))
        .collect();
    let found = analyze_answers_own(&[cached(&a)], &events, &own);
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert!(
        storms[0]
            .message
            .ends_with("answering 192.168.1.70:5353@eth0 asking Repeater.local. A"),
        "{}",
        storms[0].message
    );
    assert!(
        !storms[0].message.contains("mex (this host)"),
        "{}",
        storms[0].message
    );
}

#[test]
fn a_storming_responder_without_a_host_header_files_unattributed() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = storm(at, &a, 0, 250, 41);
    let found = analyze_answers(&[cached(&a)], &events);
    let storms = storm_findings(&found);
    assert_eq!(storms.len(), 1, "{found:#?}");
    assert_eq!(storms[0].service, UNATTRIBUTED_SERVICE);
}

// --- #443: responders answering what the query already listed ---

fn known_answer_findings(found: &[Anomaly]) -> Vec<&Anomaly> {
    found
        .iter()
        .filter(|a| a.kind == AnomalyKind::KnownAnswerIgnored)
        .collect()
}

/// A query for HOST A on eth0 at `ms`, listing `kas` as known answers.
fn asking_with(at: Instant, ms: u64, kas: Vec<RawRecord>) -> Event {
    let mut ev = query_at(
        at,
        ms,
        vec![question(HOST, rtype::A, "A", querier(), "eth0")],
    );
    ev.query_kas = kas;
    ev
}

/// `a` as a querier lists it: in its Answer section with `ttl` left.
fn known(a: &RawRecord, ttl: u32) -> RawRecord {
    let mut ka = a.clone();
    ka.section = RecordSection::KnownAnswer;
    ka.ttl = ttl;
    ka.source = querier();
    ka
}

#[test]
fn an_answer_the_query_listed_is_flagged_once_on_the_responder_s_host() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        response_at(at, 20, vec![a.clone()]),
        asking_with(at, 2000, vec![known(&a, 100)]),
        response_at(at, 2020, vec![a.clone()]),
    ];
    let found = analyze_full(
        &[cached(&a)],
        &events,
        &[],
        repeater_device(),
        &["repeater"],
    );
    let flagged = known_answer_findings(&found);
    assert_eq!(flagged.len(), 1, "{found:#?}");
    let f = flagged[0];
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!((f.rfc, f.requirement), ("RFC 6762 §7.1", "MUST NOT"));
    assert_eq!(f.service, "repeater", "on the host header");
    assert_eq!(f.record_name, None, "no record row");
    assert_eq!(f.source.as_deref(), Some("192.168.1.109:5353@eth0"));
    assert_eq!(
        f.message,
        "Repeater.local (192.168.1.109:5353@eth0) answers queries that already list the \
         answer as known (2 answers, 1 record)"
    );
    assert_eq!(
        AnomalyKind::KnownAnswerIgnored.as_str(),
        "known-answer-ignored"
    );
}

#[test]
fn a_responder_ignoring_known_answers_for_several_records_gets_one_finding() {
    // #443 like #442: one finding per responder, however many rows.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut aaaa = a.clone();
    aaaa.rtype = rtype::AAAA;
    aaaa.rtype_str = "AAAA".to_string();
    aaaa.rdata = "fe80::1".to_string();
    let mut ev = asking_with(at, 0, vec![known(&a, 120), known(&aaaa, 120)]);
    ev.questions
        .push(question(HOST, rtype::AAAA, "AAAA", querier(), "eth0"));
    let events = vec![ev, response_at(at, 20, vec![a.clone(), aaaa.clone()])];
    let found = analyze_full(
        &[cached(&a), cached(&aaaa)],
        &events,
        &[],
        repeater_device(),
        &["repeater"],
    );
    let flagged = known_answer_findings(&found);
    assert_eq!(flagged.len(), 1, "{found:#?}");
    assert!(
        flagged[0].message.ends_with("(2 answers, 2 records)"),
        "{}",
        flagged[0].message
    );
}

#[test]
fn a_responder_heading_no_host_is_flagged_unattributed() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        response_at(at, 20, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    let flagged = known_answer_findings(&found);
    assert_eq!(flagged.len(), 1, "{found:#?}");
    assert_eq!(flagged[0].service, UNATTRIBUTED_SERVICE);
    assert_eq!(
        flagged[0].message,
        "192.168.1.109 (192.168.1.109:5353@eth0) answers queries that already list the \
         answer as known (1 answer, 1 record)"
    );
}

#[test]
fn an_answer_the_query_did_not_list_is_fine() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        asking_with(at, 0, Vec::new()),
        response_at(at, 20, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_known_answer_under_half_its_ttl_does_not_count() {
    // §7.1: below half the TTL the responder must answer, to refresh it.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        asking_with(at, 0, vec![known(&a, 59)]),
        response_at(at, 20, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn another_query_without_the_known_answer_excuses_the_copy() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let other: SocketAddr = "192.168.1.71:5353".parse().unwrap();
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        query_at(at, 5, vec![question(HOST, rtype::A, "A", other, "eth0")]),
        response_at(at, 20, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn our_own_known_answers_count() {
    // mex lists PTR known answers; the responder answers the PTR anyway.
    let at = base();
    let mut ptr = rec_with(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Inst._http._tcp.local.",
        4500,
        false,
        true,
        RecordSection::Answer,
    );
    ptr.source = responder();
    ptr.iface = "eth0".to_string();
    ptr.ifindex = 2;
    let events = vec![response_at(at, 20, vec![ptr.clone()])];
    let mut own = own_at(at, 0, "_http._tcp.local", rtype::PTR, "eth0");
    own.known_answers = vec![(
        "_http._tcp.local".to_string(),
        "Inst._http._tcp.local".to_string(),
        4500,
    )];
    let found = analyze_answers_own(&[cached(&ptr)], &events, &[own.clone()]);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
    // Without the known answer, answering is right.
    own.known_answers.clear();
    let found = analyze_answers_own(&[cached(&ptr)], &events, &[own]);
    assert!(known_answer_findings(&found).is_empty(), "{found:#?}");
}

/// Mark `ev` as a TC query: QR clear, TC set in the header flags byte.
fn truncated(mut ev: Event) -> Event {
    ev.raw_bytes = vec![0, 0, 0x02, 0, 0, 0, 0, 0];
    ev
}

/// A question-less Known-Answer packet continuing a truncated query,
/// received `ms` after `at`, from `from` on eth0, carrying `kas`. `tc`
/// sets the TC bit for a chain that continues further.
fn continuation_at(at: Instant, ms: u64, from: SocketAddr, tc: bool, kas: Vec<RawRecord>) -> Event {
    let received_at = at + Duration::from_millis(ms);
    Event {
        answers: Vec::new(),
        questions: Vec::new(),
        query_kas: kas
            .into_iter()
            .map(|mut ka| {
                ka.received_at = received_at;
                ka.source = from;
                ka
            })
            .collect(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: None,
        received_at,
        raw_bytes: if tc {
            vec![0, 0, 0x02, 0, 0, 0, 0, 0]
        } else {
            vec![0, 0, 0x00, 0, 0, 0, 0, 0]
        },
        source: from,
    }
}

#[test]
fn a_known_answer_only_in_a_continuation_packet_counts() {
    // RFC 6762 §7.2: the chain, not just its first packet, is the query.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_chain_accumulates_known_answers_across_continuations() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other = a.clone();
    other.rdata = "192.168.1.99".to_string();
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 5, querier(), true, vec![known(&other, 120)]),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn an_answer_no_chain_packet_listed_is_fine() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other = a.clone();
    other.rdata = "192.168.1.99".to_string();
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 10, querier(), false, vec![known(&other, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_later_continuation_does_not_blame_an_earlier_answer() {
    // A responder cannot ignore a known answer it has not seen yet: only
    // continuation packets up to the answer count.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other = a.clone();
    other.rdata = "192.168.1.99".to_string();
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 600, querier(), true, vec![known(&other, 120)]),
        response_at(at, 700, vec![a.clone()]),
        continuation_at(at, 800, querier(), false, vec![known(&a, 120)]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_response_after_the_last_continuation_is_judged_against_the_chain() {
    // RFC 6762 §7.2 lets a responder defer its answer by 400–500 ms
    // after the last Known-Answer packet. The chain's last packet is the
    // trigger, even when the first packet is already more than a second
    // old.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other = a.clone();
    other.rdata = "192.168.1.99".to_string();
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 600, querier(), true, vec![known(&other, 120)]),
        continuation_at(at, 800, querier(), false, vec![known(&a, 120)]),
        response_at(at, 1250, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_response_from_the_querier_ends_its_chain() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        response_at(at, 5, vec![host_a(querier(), "eth0")]),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_continuation_from_another_port_of_the_querier_continues_its_chain() {
    // Responders tie a continuation to its query by source IP address
    // (RFC 6762 §15.2), whatever port it comes from.
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut other_port = querier();
    other_port.set_port(querier().port().wrapping_add(1));
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 10, other_port, false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_response_from_the_querier_on_another_iface_leaves_its_chain_open() {
    // The chain is the querier's on eth0; what it sends on wlan0 says
    // nothing about it.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        response_at(at, 5, vec![host_a(querier(), "wlan0")]),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_continuation_after_the_answer_at_the_same_instant_does_not_count() {
    // Equal receive times keep packet order: the responder had not seen
    // a known answer that arrived after its answer.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        response_at(at, 450, vec![a.clone()]),
        continuation_at(at, 450, querier(), false, vec![known(&a, 120)]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
    // The same continuation just before the answer counts.
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 450, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn an_earlier_continuation_retained_after_the_answer_counts() {
    // A merged capture can keep a continuation after the answer in file
    // order though it arrived first: arrival time decides.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        response_at(at, 450, vec![a.clone()]),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn our_own_continuation_known_answers_count() {
    // mex sends a dense PTR question as a chain (RFC 6762 §7.2): a known
    // answer only its question-less continuation lists still counts.
    let at = base();
    let mut ptr = rec_with(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Inst._http._tcp.local.",
        4500,
        false,
        true,
        RecordSection::Answer,
    );
    ptr.source = responder();
    ptr.iface = "eth0".to_string();
    ptr.ifindex = 2;
    let events = vec![response_at(at, 450, vec![ptr.clone()])];
    let mut root = own_at(at, 0, "_http._tcp.local", rtype::PTR, "eth0");
    root.tc = true;
    root.known_answers = vec![(
        "_http._tcp.local".to_string(),
        "Other._http._tcp.local".to_string(),
        4500,
    )];
    // The same chain on wlan0 between them belongs to another interface.
    let mut elsewhere = own_at(at, 0, "_http._tcp.local", rtype::PTR, "wlan0");
    elsewhere.tc = true;
    let mut continuation = own_at(at, 1, "_http._tcp.local", rtype::PTR, "eth0");
    continuation.questions.clear();
    continuation.known_answers = vec![(
        "_http._tcp.local".to_string(),
        "Inst._http._tcp.local".to_string(),
        4500,
    )];
    let sends = [root.clone(), elsewhere, continuation.clone()];
    let found = analyze_answers_own(&[cached(&ptr)], &events, &sends);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
    // A question-less packet after a packet without TC is no
    // continuation: answering the question is right.
    root.tc = false;
    let found = analyze_answers_own(
        &[cached(&ptr)],
        &events,
        &[root.clone(), continuation.clone()],
    );
    assert!(known_answer_findings(&found).is_empty(), "{found:#?}");
    // Nor is a continuation sent after the answer.
    root.tc = true;
    continuation.sent_at = at + Duration::from_millis(500);
    let found = analyze_answers_own(&[cached(&ptr)], &events, &[root, continuation]);
    assert!(known_answer_findings(&found).is_empty(), "{found:#?}");
}

#[test]
fn a_continuation_after_the_gap_is_no_part_of_the_chain() {
    // Chain packets follow each other immediately (RFC 6762 §7.2): one
    // more than `MIN_GAP` after the previous packet continues nothing, so
    // it is no trigger and the answer after it answers no query.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 1100, querier(), false, vec![known(&a, 120)]),
        response_at(at, 1500, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_questionless_packet_without_known_answers_ends_the_chain() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, Vec::new())),
        continuation_at(at, 5, querier(), true, Vec::new()),
        continuation_at(at, 10, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_continuation_without_a_truncated_query_asks_nothing() {
    // A stray question-less known-answer packet is no chain tail: it
    // raises no question, so it cannot excuse or blame a response.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        continuation_at(at, 0, querier(), false, vec![known(&a, 120)]),
        response_at(at, 450, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn a_truncated_query_without_a_continuation_keeps_its_own_known_answers() {
    // A chain whose continuation never arrives raises no finding of its
    // own; the query is judged by the known answers it carried.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        truncated(asking_with(at, 0, vec![known(&a, 120)])),
        response_at(at, 450, vec![a.clone()]),
    ];
    let found = analyze_answers(&[cached(&a)], &events);
    assert_eq!(known_answer_findings(&found).len(), 1, "{found:#?}");
}

#[test]
fn a_query_on_another_iface_does_not_count() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut ev = query_at(
        at,
        0,
        vec![question(HOST, rtype::A, "A", querier(), "wlan0")],
    );
    ev.questions[0].ifindex = 3;
    ev.query_kas = vec![known(&a, 120)];
    let events = vec![ev, response_at(at, 20, vec![a.clone()])];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn probe_answers_unicast_replies_and_goodbyes_stay_quiet() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let prober: SocketAddr = "192.168.1.50:5353".parse().unwrap();
    let mut probe = query_at(
        at,
        0,
        vec![question(HOST, rtype::ANY, "ANY", prober, "eth0")],
    );
    probe.query_authority = vec![host_a_conflicting(prober, "eth0")];
    probe.query_kas = vec![known(&a, 120)];
    let found = analyze_answers(
        &[cached(&a)],
        &[probe, response_at(at, 10, vec![a.clone()])],
    );
    assert!(
        known_answer_findings(&found).is_empty(),
        "probe: {found:#?}"
    );

    let mut unicast = a.clone();
    unicast.dst_is_multicast = false;
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        response_at(at, 20, vec![unicast]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());

    let mut bye = a.clone();
    bye.ttl = 0;
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        response_at(at, 20, vec![bye]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

/// A query for HOST A on eth0 at `ms` from `from`, listing `kas`.
fn asking_from(at: Instant, ms: u64, from: SocketAddr, kas: Vec<RawRecord>) -> Event {
    let mut ev = query_at(at, ms, vec![question(HOST, rtype::A, "A", from, "eth0")]);
    ev.query_kas = kas;
    ev
}

#[test]
fn the_responder_s_own_query_without_the_known_answer_excuses_the_copy() {
    // Its stack asks from the same address; that query didn't know it.
    let at = base();
    let a = host_a(responder(), "eth0");
    let events = vec![
        asking_with(at, 0, vec![known(&a, 120)]),
        asking_from(at, 5, responder(), Vec::new()),
        response_at(at, 20, vec![a.clone()]),
    ];
    assert!(known_answer_findings(&analyze_answers(&[cached(&a)], &events)).is_empty());
}

#[test]
fn the_responder_s_own_query_listing_the_answer_counts() {
    let at = base();
    let a = host_a(responder(), "eth0");
    let mut ka = known(&a, 120);
    ka.source = responder();
    let events = vec![
        asking_from(at, 0, responder(), vec![ka]),
        response_at(at, 20, vec![a.clone()]),
    ];
    assert_eq!(
        known_answer_findings(&analyze_answers(&[cached(&a)], &events)).len(),
        1
    );
}
