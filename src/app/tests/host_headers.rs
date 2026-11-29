// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Every host-owned finding on a header, with its actual host (#489):
//! an alternate SRV target's bursts, known-answer, conflict and sighting
//! findings are counted on a header and shown only where the target is.

use super::host_rate::{a, ptr, replay, response, srv_to, HOST, QUERIER};
use super::*;
use simple_dns::{rdata, Name, Packet, Question, ResourceRecord, CLASS, QCLASS, QTYPE, TYPE};

const ALT: [u8; 4] = [192, 168, 1, 8];
const PROXY: [u8; 4] = [192, 168, 1, 9];

/// A and B shown on host.local; only B also names alt.local (its older
/// SRV), so alt.local is an alternate target on host.local's header.
fn two_services() -> Vec<(u64, [u8; 4], Vec<u8>)> {
    vec![
        (
            0,
            HOST,
            response(vec![
                ptr("A._http._tcp.local"),
                srv_to("A._http._tcp.local", "host.local", 120),
                a("host.local", HOST, 120),
            ]),
        ),
        (
            5,
            HOST,
            response(vec![
                ptr("B._http._tcp.local"),
                srv_to("B._http._tcp.local", "alt.local", 120),
            ]),
        ),
        (
            10,
            HOST,
            response(vec![srv_to("B._http._tcp.local", "host.local", 120)]),
        ),
    ]
}

/// A query for `name` A listing `known` as a known answer.
fn query_knowing(name: &'static str, known: ResourceRecord<'static>) -> Vec<u8> {
    let mut p = Packet::new_query(0);
    p.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    p.answers.push(known);
    p.build_bytes_vec().unwrap()
}

/// An out-of-scope MX record owned by `host`: a sighting, never a row.
fn mx(host: &'static str) -> ResourceRecord<'static> {
    ResourceRecord::new(
        Name::new_unchecked(host),
        CLASS::IN,
        120,
        rdata::RData::MX(rdata::MX {
            preference: 10,
            exchange: Name::new_unchecked("mail.local"),
        }),
    )
}

fn findings_of(app: &App, kind: anomalies::AnomalyKind) -> Vec<anomalies::Anomaly> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == kind)
        .collect()
}

/// `(block label, under a row)` of each `kind` finding in `instance`'s
/// Answers pane.
fn pane(app: &mut App, instance: &str, kind: anomalies::AnomalyKind) -> Vec<(String, bool)> {
    select_instance(app, instance);
    let target = app.display_detail().unwrap();
    let mut block = String::new();
    let mut out = Vec::new();
    for line in app.answers_layout(&target, &app.anomalies()) {
        match line {
            AnswerLine::Block(label) => block = label,
            AnswerLine::Record(_) => block.clear(),
            AnswerLine::Finding { anomaly, record } if anomaly.kind == kind => {
                out.push((block.clone(), record.is_some()));
            }
            _ => {}
        }
    }
    out
}

fn owner_and_host(a: &anomalies::Anomaly) -> (String, Option<String>) {
    (a.service.clone(), a.host.clone())
}

fn on_header(host: &str) -> (String, Option<String>) {
    ("host.local".to_string(), Some(host.to_string()))
}

#[test]
fn an_alternate_targets_burst_goes_on_the_header_and_shows_where_it_is() {
    let mut packets = two_services();
    packets.extend([
        (20, QUERIER, super::host_rate::query("alt.local", TYPE::A)),
        (40, ALT, response(vec![a("alt.local", ALT, 120)])),
        (50, ALT, response(vec![a("alt.local", ALT, 120)])),
    ]);
    let mut app = replay(&packets, true);
    let bursts: Vec<_> = findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit)
        .into_iter()
        .filter(|a| a.record_name.is_none())
        .collect();
    assert_eq!(bursts.len(), 1, "{bursts:#?}");
    assert_eq!(owner_and_host(&bursts[0]), on_header("alt.local"));
    assert_eq!(app.anomaly_counts().get("alt.local"), None, "no header");
    let in_b = pane(&mut app, "B", anomalies::AnomalyKind::MulticastRateLimit);
    assert!(in_b.contains(&("host alt".to_string(), false)), "{in_b:?}");
    let in_a = pane(&mut app, "A", anomalies::AnomalyKind::MulticastRateLimit);
    assert!(in_a.is_empty(), "A doesn't show alt.local: {in_a:?}");
}

#[test]
fn an_ignored_known_answer_of_an_alternate_target_goes_on_the_header() {
    let mut packets = two_services();
    packets.extend([
        (15, ALT, response(vec![a("alt.local", ALT, 120)])),
        (
            1200,
            QUERIER,
            query_knowing("alt.local", a("alt.local", ALT, 120)),
        ),
        (1220, ALT, response(vec![a("alt.local", ALT, 120)])),
    ]);
    let mut app = replay(&packets, false);
    let ignored = findings_of(&app, anomalies::AnomalyKind::KnownAnswerIgnored);
    assert_eq!(ignored.len(), 1, "{ignored:#?}");
    assert_eq!(owner_and_host(&ignored[0]), on_header("alt.local"));
    assert!(!pane(&mut app, "B", anomalies::AnomalyKind::KnownAnswerIgnored).is_empty());
    assert!(pane(&mut app, "A", anomalies::AnomalyKind::KnownAnswerIgnored).is_empty());
}

#[test]
fn conflicting_answers_for_an_alternate_target_go_on_the_header() {
    // alt.local announces 192.168.1.8; a proxy announces a different
    // address for it.
    let mut packets = two_services();
    packets.extend([
        (15, ALT, response(vec![a("alt.local", ALT, 120)])),
        (
            20,
            PROXY,
            response(vec![a("alt.local", [192, 168, 1, 99], 120)]),
        ),
    ]);
    let mut app = replay(&packets, false);
    let conflicts = findings_of(&app, anomalies::AnomalyKind::ConflictingAnswers);
    assert_eq!(conflicts.len(), 1, "{conflicts:#?}");
    assert_eq!(owner_and_host(&conflicts[0]), on_header("alt.local"));
    assert!(!pane(&mut app, "B", anomalies::AnomalyKind::ConflictingAnswers).is_empty());
    assert!(pane(&mut app, "A", anomalies::AnomalyKind::ConflictingAnswers).is_empty());
}

#[test]
fn a_sighting_of_an_alternate_target_goes_on_the_header() {
    let mut packets = two_services();
    packets.push((15, ALT, response(vec![mx("alt.local")])));
    let mut app = replay(&packets, false);
    let sighted = findings_of(&app, anomalies::AnomalyKind::UnsupportedType);
    assert_eq!(sighted.len(), 1, "{sighted:#?}");
    assert_eq!(owner_and_host(&sighted[0]), on_header("alt.local"));
    assert_eq!(
        pane(&mut app, "B", anomalies::AnomalyKind::UnsupportedType),
        [("host alt".to_string(), false)]
    );
    assert!(pane(&mut app, "A", anomalies::AnomalyKind::UnsupportedType).is_empty());
}

#[test]
fn a_headers_own_finding_shows_in_every_service_on_it() {
    let mut packets = two_services();
    packets.push((15, HOST, response(vec![mx("host.local")])));
    let mut app = replay(&packets, false);
    let sighted = findings_of(&app, anomalies::AnomalyKind::UnsupportedType);
    assert_eq!(sighted.len(), 1, "{sighted:#?}");
    assert_eq!(owner_and_host(&sighted[0]), on_header("host.local"));
    for instance in ["A", "B"] {
        assert_eq!(
            pane(&mut app, instance, anomalies::AnomalyKind::UnsupportedType),
            [("host host".to_string(), false)],
            "{instance}"
        );
    }
}

#[test]
fn an_alternate_target_of_a_service_without_a_hostname_stays_unattributed() {
    // B's newest SRV names the root: B heads no header, so alt.local,
    // named only by B, has none.
    let packets = vec![
        (
            0,
            HOST,
            response(vec![
                ptr("B._http._tcp.local"),
                srv_to("B._http._tcp.local", "alt.local", 120),
            ]),
        ),
        (
            10,
            HOST,
            response(vec![srv_to("B._http._tcp.local", ".", 120)]),
        ),
        (15, ALT, response(vec![mx("alt.local")])),
    ];
    let app = replay(&packets, false);
    let sighted = findings_of(&app, anomalies::AnomalyKind::UnsupportedType);
    assert_eq!(sighted.len(), 1, "{sighted:#?}");
    assert_eq!(
        owner_and_host(&sighted[0]),
        ("unattributed".to_string(), Some("alt.local".to_string()))
    );
    assert!(app.has_unattributed());
}

/// B's older SRV names alt.local, its newest the root: B heads no
/// header, so alt.local is a claimed host with none.
fn hostless_service() -> Vec<(u64, [u8; 4], Vec<u8>)> {
    vec![
        (
            0,
            HOST,
            response(vec![
                ptr("B._http._tcp.local"),
                srv_to("B._http._tcp.local", "alt.local", 120),
            ]),
        ),
        (
            10,
            HOST,
            response(vec![srv_to("B._http._tcp.local", ".", 120)]),
        ),
    ]
}

#[test]
fn a_headerless_hosts_rate_finding_keeps_its_host_under_unattributed() {
    // The host-store path: alt.local's repeated A.
    let mut packets = hostless_service();
    packets.extend([
        (20, ALT, response(vec![a("alt.local", ALT, 120)])),
        (120, ALT, response(vec![a("alt.local", ALT, 120)])),
    ]);
    let mut app = replay(&packets, true);
    let rate: Vec<_> = findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit)
        .into_iter()
        .filter(|a| a.record_name.is_some())
        .collect();
    assert_eq!(rate.len(), 1, "{rate:#?}");
    assert_eq!(
        owner_and_host(&rate[0]),
        ("unattributed".to_string(), Some("alt.local".to_string()))
    );
    assert_eq!(
        pane(&mut app, "B", anomalies::AnomalyKind::MulticastRateLimit),
        [(String::new(), true)],
        "under alt.local's A row in B's pane"
    );
}

#[test]
fn a_headerless_hosts_burst_keeps_its_host_under_unattributed() {
    // The per-responder path: alt.local answers one query twice.
    let mut packets = hostless_service();
    packets.extend([
        (20, QUERIER, super::host_rate::query("alt.local", TYPE::A)),
        (40, ALT, response(vec![a("alt.local", ALT, 120)])),
        (50, ALT, response(vec![a("alt.local", ALT, 120)])),
    ]);
    let app = replay(&packets, true);
    let bursts: Vec<_> = findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit)
        .into_iter()
        .filter(|a| a.record_name.is_none())
        .collect();
    assert_eq!(bursts.len(), 1, "{bursts:#?}");
    assert_eq!(
        owner_and_host(&bursts[0]),
        ("unattributed".to_string(), Some("alt.local".to_string()))
    );
}
