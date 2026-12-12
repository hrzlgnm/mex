// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #424: known answers in a query's Additional section (RFC 6762 §7.1) ---

use super::*;
use crate::browse::{Event, RecordSection};

const SERVICE: &str = "fritz-box._igd2._tcp.local";
const NAME: &str = "fritz-box._igd2._tcp.local.";
const SUFFIX: &str = "; responders suppress only on the Answer section";

fn querier() -> SocketAddr {
    "192.168.1.70:5353".parse().unwrap()
}

/// One question row as a query packet carries it.
fn question(name: &str, rtype: u16, rtype_str: &str, source: SocketAddr) -> RawRecord {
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
    q
}

/// A record the querier carries, in `section`.
fn carried(name: &str, rtype: u16, rtype_str: &str, section: RecordSection) -> RawRecord {
    let mut r = rec_with(
        name,
        rtype,
        rtype_str,
        "0 0 49000 fritz-box.fritz.box.",
        120,
        false,
        true,
        section,
    );
    r.source = querier();
    r
}

/// The SRV record the querier knows, misplaced.
fn misplaced_srv() -> RawRecord {
    carried(NAME, rtype::SRV, "SRV", RecordSection::Additional)
}

/// A query carrying `questions` and `additional`.
fn packet(questions: Vec<RawRecord>, additional: Vec<RawRecord>) -> Event {
    let source = questions.first().map(|q| q.source).unwrap_or_else(querier);
    Event {
        answers: Vec::new(),
        questions,
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: additional,
        rcode: None,
        received_at: Instant::now(),
        raw_bytes: Vec::new(),
        source,
    }
}

/// The snapshot's Questions row for `q` under `service`.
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

fn findings(rows: Vec<QuestionView<'_>>, events: &[Event]) -> Vec<Anomaly> {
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
        .into_iter()
        .filter(|a| a.kind == AnomalyKind::MisplacedKnownAnswer)
        .collect()
}

#[test]
fn a_record_in_the_additional_section_is_flagged() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let events: Vec<_> = (0..3)
        .map(|_| packet(vec![q.clone()], vec![misplaced_srv()]))
        .collect();
    let found = findings(vec![row(SERVICE, &q)], &events);
    assert_eq!(found.len(), 1, "{found:#?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!(f.rfc, "RFC 6762 §7.1");
    assert_eq!(f.requirement, "");
    assert_eq!(f.service, SERVICE);
    assert_eq!(f.record_name.as_deref(), Some(NAME));
    assert_eq!(f.rtype, Some(rtype::SRV));
    assert_eq!(f.source.as_deref(), Some("192.168.1.70:5353"));
    assert_eq!(
        f.message,
        format!("known answer {NAME} SRV in the Additional section of 3 queries{SUFFIX}")
    );
    assert!(AnomalyKind::MisplacedKnownAnswer.is_question());
    assert_eq!(
        AnomalyKind::MisplacedKnownAnswer.as_str(),
        "misplaced-known-answer"
    );
}

#[test]
fn only_queries_carrying_such_records_are_counted() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let events = vec![
        packet(vec![q.clone()], vec![misplaced_srv()]),
        packet(vec![q.clone()], Vec::new()),
        packet(vec![q.clone()], Vec::new()),
    ];
    let found = findings(vec![row(SERVICE, &q)], &events);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!("known answer {NAME} SRV in the Additional section of 1 query{SUFFIX}")
    );
}

#[test]
fn known_answers_in_the_answer_section_stay_quiet() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut ev = packet(vec![q.clone()], Vec::new());
    ev.query_kas = vec![carried(NAME, rtype::SRV, "SRV", RecordSection::KnownAnswer)];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert!(found.is_empty(), "{found:#?}");
}

/// A record the same query also lists in its Answer section suppresses
/// there (RFC 6762 §7.1), so its Additional twin is not misplaced (#722).
#[test]
fn a_record_in_both_sections_stays_quiet() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut ev = packet(vec![q.clone()], vec![misplaced_srv()]);
    ev.query_kas = vec![carried(NAME, rtype::SRV, "SRV", RecordSection::KnownAnswer)];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert!(found.is_empty(), "{found:#?}");
}

/// Only the twin is excused: a second answering record carried in
/// Additional alone is still flagged, named and counted (#722).
#[test]
fn an_answer_copy_excuses_only_its_twin() {
    let q = question(NAME, rtype::ANY, "ANY", querier());
    let mut ev = packet(
        vec![q.clone()],
        vec![
            misplaced_srv(),
            carried(NAME, rtype::TXT, "TXT", RecordSection::Additional),
        ],
    );
    ev.query_kas = vec![carried(NAME, rtype::SRV, "SRV", RecordSection::KnownAnswer)];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!("known answer {NAME} TXT in the Additional section of 1 query{SUFFIX}")
    );
}

/// The Answer-section copy matches its twin ASCII-case-insensitively, in
/// the owner name and in name-valued rdata (#722).
#[test]
fn a_case_variant_answer_copy_excuses_its_twin() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut upper = carried(
        "FRITZ-BOX._igd2._tcp.local.",
        rtype::SRV,
        "SRV",
        RecordSection::KnownAnswer,
    );
    upper.rdata = "0 0 49000 FRITZ-BOX.fritz.box.".to_string();
    let mut ev = packet(vec![q.clone()], vec![misplaced_srv()]);
    ev.query_kas = vec![upper];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert!(found.is_empty(), "{found:#?}");
}

/// The same name and type with different content in the Answer section
/// does not excuse the Additional record (#722).
#[test]
fn a_different_record_in_the_answer_section_does_not_excuse() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut other = carried(NAME, rtype::SRV, "SRV", RecordSection::KnownAnswer);
    other.rdata = "0 0 49000 fritz-box-2.fritz.box.".to_string();
    let mut ev = packet(vec![q.clone()], vec![misplaced_srv()]);
    ev.query_kas = vec![other];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!("known answer {NAME} SRV in the Additional section of 1 query{SUFFIX}")
    );
}

/// Only the same packet's Answer section excuses: a copy listed there by
/// an earlier query does not (#722).
#[test]
fn an_answer_copy_in_another_packet_does_not_excuse() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut earlier = packet(vec![q.clone()], Vec::new());
    earlier.query_kas = vec![carried(NAME, rtype::SRV, "SRV", RecordSection::KnownAnswer)];
    let later = packet(vec![q.clone()], vec![misplaced_srv()]);
    let found = findings(vec![row(SERVICE, &q)], &[earlier, later]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!("known answer {NAME} SRV in the Additional section of 1 query{SUFFIX}")
    );
}

#[test]
fn probes_stay_quiet() {
    let q = question(NAME, rtype::ANY, "ANY", querier());
    let mut ev = packet(vec![q.clone()], vec![misplaced_srv()]);
    ev.query_authority = vec![carried(NAME, rtype::SRV, "SRV", RecordSection::Authority)];
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn one_shot_queriers_are_flagged() {
    let q = question(
        NAME,
        rtype::SRV,
        "SRV",
        "192.168.1.70:49152".parse().unwrap(),
    );
    let found = findings(
        vec![row(SERVICE, &q)],
        &[packet(vec![q.clone()], vec![misplaced_srv()])],
    );
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].source.as_deref(), Some("192.168.1.70:49152"));
}

#[test]
fn every_question_a_misplaced_record_answers_is_marked() {
    let srv = question(NAME, rtype::SRV, "SRV", querier());
    let txt = question(NAME, rtype::TXT, "TXT", querier());
    let ev = packet(
        vec![srv.clone(), txt.clone()],
        vec![
            misplaced_srv(),
            carried(NAME, rtype::TXT, "TXT", RecordSection::Additional),
        ],
    );
    let found = findings(vec![row(SERVICE, &srv), row(SERVICE, &txt)], &[ev]);
    let mut types: Vec<_> = found.iter().map(|a| a.rtype).collect();
    types.sort();
    assert_eq!(types, vec![Some(16), Some(33)], "{found:#?}");
}

/// Only a record answering the question is a known answer for it: a
/// query asking SRV and TXT with only the SRV misplaced marks the SRV row.
#[test]
fn a_question_nothing_answers_stays_quiet() {
    let srv = question(NAME, rtype::SRV, "SRV", querier());
    let txt = question(NAME, rtype::TXT, "TXT", querier());
    let ev = packet(vec![srv.clone(), txt.clone()], vec![misplaced_srv()]);
    let found = findings(vec![row(SERVICE, &srv), row(SERVICE, &txt)], &[ev]);
    let types: Vec<_> = found.iter().map(|a| a.rtype).collect();
    assert_eq!(types, vec![Some(33)], "{found:#?}");
}

#[test]
fn records_answering_no_question_stay_quiet() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let host = carried(
        "fritz-box.fritz.box.",
        rtype::A,
        "A",
        RecordSection::Additional,
    );
    let found = findings(
        vec![row(SERVICE, &q)],
        &[packet(vec![q.clone()], vec![host])],
    );
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn an_any_question_is_answered_by_every_type_of_its_name() {
    let q = question(NAME, rtype::ANY, "ANY", querier());
    let ev = packet(
        vec![q.clone()],
        vec![
            misplaced_srv(),
            carried(NAME, rtype::TXT, "TXT", RecordSection::Additional),
        ],
    );
    let found = findings(vec![row(SERVICE, &q)], &[ev]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!("known answers {NAME} SRV and 1 more in the Additional section of 1 query{SUFFIX}")
    );
}

/// Records differing in rdata are two (two addresses, two SRV targets);
/// owner names or SRV targets differing only in ASCII case are one.
#[test]
fn several_records_are_summed_up_and_case_folded() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let mut upper = carried(
        "FRITZ-BOX._igd2._tcp.local.",
        rtype::SRV,
        "SRV",
        RecordSection::Additional,
    );
    upper.rdata = "0 0 49000 FRITZ-BOX.fritz.box.".to_string();
    let mut other_target = misplaced_srv();
    other_target.rdata = "0 0 49000 fritz-box-2.fritz.box.".to_string();
    let events = vec![
        packet(vec![q.clone()], vec![misplaced_srv(), upper]),
        packet(vec![q.clone()], vec![other_target]),
    ];
    let found = findings(vec![row(SERVICE, &q)], &events);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].message,
        format!(
            "known answers {NAME} SRV and 1 more in the Additional section of 2 queries{SUFFIX}"
        )
    );
}

#[test]
fn other_queriers_are_not_blamed() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let other = question(
        NAME,
        rtype::SRV,
        "SRV",
        "192.168.1.71:5353".parse().unwrap(),
    );
    let found = findings(
        vec![row(SERVICE, &q)],
        &[packet(vec![other], vec![misplaced_srv()])],
    );
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn an_enumeration_question_is_flagged_there() {
    let q = question(ENUM_SERVICE, rtype::PTR, "PTR", querier());
    let ka = carried(ENUM_SERVICE, rtype::PTR, "PTR", RecordSection::Additional);
    let found = findings(
        vec![row(ENUMERATION_SERVICE, &q)],
        &[packet(vec![q.clone()], vec![ka])],
    );
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].service, ENUMERATION_SERVICE);
}

/// A sighting row names its interface: it counts that interface's queries only.
#[test]
fn an_iface_labelled_row_counts_its_own_iface() {
    let q = question(NAME, rtype::SRV, "SRV", querier());
    let on_iface = |iface: &str, ifindex| {
        let mut q = q.clone();
        q.iface = iface.to_string();
        q.ifindex = ifindex;
        q
    };
    let (eth0, wlan0) = (on_iface("eth0", 2), on_iface("wlan0", 3));
    let events = vec![
        packet(vec![eth0.clone()], vec![misplaced_srv()]),
        packet(vec![wlan0.clone()], Vec::new()),
    ];
    let sighting = |q: &RawRecord| q.source_label();
    let rows = [&eth0, &wlan0]
        .into_iter()
        .map(|q| QuestionView {
            source_label: sighting(q),
            iface: None,
            ..row(SERVICE, q)
        })
        .collect();
    let found = findings(rows, &events);
    let sources: Vec<_> = found.iter().map(|a| a.source.as_deref()).collect();
    assert_eq!(sources, vec![Some("192.168.1.70:5353@eth0")], "{found:#?}");
}
