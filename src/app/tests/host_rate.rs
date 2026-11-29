// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Host-owned records rate-checked once per host, from the host store
//! (#478): replayed captures in, findings and Answers rows out.

use super::capture::{at, pcap};
use super::*;
use crate::capture;
use simple_dns::{rdata, Name, Packet, Question, ResourceRecord, CLASS, QCLASS, QTYPE, TYPE};

pub(super) const PHONE: [u8; 4] = [192, 168, 1, 20];
pub(super) const HOST: [u8; 4] = [192, 168, 1, 7];
pub(super) const PROBER: [u8; 4] = [192, 168, 1, 50];
pub(super) const QUERIER: [u8; 4] = [192, 168, 1, 70];

/// An Ethernet/IPv4/UDP frame from `src` to the mDNS group.
pub(super) fn frame(src: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend(5353u16.to_be_bytes());
    udp.extend(5353u16.to_be_bytes());
    udp.extend(((8 + payload.len()) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    let mut ip = vec![0x45, 0];
    ip.extend(((20 + udp.len()) as u16).to_be_bytes());
    ip.extend([0, 0, 0, 0, 255, 17, 0, 0]);
    ip.extend(src);
    ip.extend([224, 0, 0, 251]);
    ip.extend(udp);
    let mut eth = vec![
        0x01, 0x00, 0x5e, 0, 0, 0xfb, 2, 0, 0, 0, 0, src[3], 0x08, 0x00,
    ];
    eth.extend(ip);
    eth
}

pub(super) fn unique(mut rr: ResourceRecord<'static>) -> ResourceRecord<'static> {
    rr.cache_flush = true;
    rr
}

pub(super) fn a(host: &'static str, ip: [u8; 4], ttl: u32) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(host),
        CLASS::IN,
        ttl,
        rdata::RData::A(rdata::A {
            address: u32::from(std::net::Ipv4Addr::from(ip)),
        }),
    ))
}

pub(super) fn aaaa(host: &'static str, ttl: u32) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(host),
        CLASS::IN,
        ttl,
        rdata::RData::AAAA(rdata::AAAA {
            address: u128::from("fe80::20".parse::<std::net::Ipv6Addr>().unwrap()),
        }),
    ))
}

pub(super) fn ptr(instance: &'static str) -> ResourceRecord<'static> {
    ResourceRecord::new(
        Name::new_unchecked("_http._tcp.local"),
        CLASS::IN,
        4500,
        rdata::RData::PTR(Name::new_unchecked(instance).into()),
    )
}

pub(super) fn srv(instance: &'static str, ttl: u32) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(instance),
        CLASS::IN,
        ttl,
        rdata::RData::SRV(rdata::SRV {
            priority: 0,
            weight: 0,
            port: 80,
            target: Name::new_unchecked("host.local"),
        }),
    ))
}

/// A reverse-mapping NSEC listing PTR, as Apple stacks announce one.
pub(super) fn reverse_nsec(name: &'static str) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(name),
        CLASS::IN,
        120,
        rdata::RData::NSEC(rdata::NSEC {
            next_name: Name::new_unchecked(name),
            type_bit_maps: vec![rdata::NsecTypeBitMap {
                window_block: 0,
                bitmap: vec![0x00, 0x08].into(),
            }],
        }),
    ))
}

pub(super) fn response(answers: Vec<ResourceRecord<'static>>) -> Vec<u8> {
    let mut p = Packet::new_reply(0);
    p.answers = answers;
    p.build_bytes_vec().unwrap()
}

pub(super) fn query(name: &'static str, qtype: TYPE) -> Vec<u8> {
    let mut p = Packet::new_query(0);
    p.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::TYPE(qtype),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    p.build_bytes_vec().unwrap()
}

/// A probe (RFC 6762 §8.1): an ANY question with the proposed records
/// in the authority section.
pub(super) fn probe(name: &'static str, proposed: Vec<ResourceRecord<'static>>) -> Vec<u8> {
    let mut p = Packet::new_query(0);
    p.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::ANY,
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    p.name_servers = proposed;
    p.build_bytes_vec().unwrap()
}

/// Replay `packets` (offset ms, source, payload) all at once, the last
/// packet now, with rate findings switched as asked.
pub(super) fn replay(packets: &[(u64, [u8; 4], Vec<u8>)], rate_findings: bool) -> App {
    let frames: Vec<_> = packets
        .iter()
        .map(|(ms, src, payload)| (at(*ms), frame(*src, payload)))
        .collect();
    let replay = capture::start(
        Box::new(std::io::Cursor::new(pcap(&frames))),
        "host-rate.pcap".to_string(),
        capture::Options {
            speed: 0.0,
            iface: Some("eth0".to_string()),
            anchor: capture::Anchor::Last,
        },
    )
    .unwrap();
    let mut app = App::from_capture(replay).unwrap();
    if !rate_findings {
        app.set_disabled_findings([anomalies::AnomalyKind::MulticastRateLimit].into());
    }
    app.replay_to_end();
    app
}

pub(super) fn rate_findings(app: &App) -> Vec<anomalies::Anomaly> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::MulticastRateLimit)
        .collect()
}

/// `(owner, record name, type)` of each rate finding, sorted.
pub(super) fn owners(app: &App) -> Vec<(String, String, String)> {
    let mut out: Vec<_> = rate_findings(app)
        .into_iter()
        .map(|a| {
            (
                a.service,
                a.record_name.unwrap_or_default(),
                a.rtype_str.unwrap_or_default(),
            )
        })
        .collect();
    out.sort();
    out
}

fn host_announcement() -> Vec<u8> {
    response(vec![a("phone.local", PHONE, 120), aaaa("phone.local", 120)])
}

#[test]
fn a_service_less_host_repeating_its_addresses_is_flagged_under_unattributed() {
    let app = replay(
        &[
            (0, PHONE, host_announcement()),
            (100, PHONE, host_announcement()),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [
            ("unattributed".into(), "phone.local.".into(), "A".into()),
            ("unattributed".into(), "phone.local.".into(), "AAAA".into()),
        ]
    );
    let found = rate_findings(&app);
    assert!(
        found[0].message.contains("as little as 100 ms apart"),
        "{found:#?}"
    );
    assert!(
        app.has_unattributed(),
        "the (unattributed) header shows them"
    );
}

#[test]
fn a_service_less_host_keeping_the_floor_is_not_flagged() {
    let app = replay(
        &[
            (0, PHONE, host_announcement()),
            (1200, PHONE, host_announcement()),
        ],
        true,
    );
    assert!(owners(&app).is_empty(), "{:#?}", rate_findings(&app));
}

#[test]
fn a_host_with_two_services_gets_one_finding_per_record_on_its_header() {
    let both = response(vec![
        ptr("A._http._tcp.local"),
        srv("A._http._tcp.local", 120),
        ptr("B._http._tcp.local"),
        srv("B._http._tcp.local", 120),
        a("host.local", HOST, 120),
    ]);
    let mut app = replay(
        &[
            (0, HOST, both),
            (100, HOST, response(vec![a("host.local", HOST, 120)])),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("host.local".into(), "host.local.".into(), "A".into())],
        "once, on the host, not once per service"
    );
    let counts = app.anomaly_counts();
    assert_eq!(counts.get("host.local"), Some(&1), "{counts:?}");
    for instance in ["A", "B"] {
        select_instance(&mut app, instance);
        let target = app.display_detail().unwrap();
        let rows = app.detail_ordered_answers(&target);
        let flagged: Vec<u16> = shown(&app)
            .into_iter()
            .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastRateLimit)
            .filter_map(|(_, row)| row.map(|r| rows[r].rtype))
            .collect();
        assert_eq!(flagged, [rtype::A], "{instance}: under the A row");
    }
}

#[test]
fn a_last_known_host_keeps_its_finding_on_its_header() {
    // The SRV (TTL 1 s) is long expired when the capture ends; the host
    // is still the service's last-known one.
    let app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv("A._http._tcp.local", 1),
                    a("host.local", HOST, 120),
                ]),
            ),
            (100, HOST, response(vec![a("host.local", HOST, 120)])),
            (5000, QUERIER, query("other.local", TYPE::A)),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("host.local".into(), "host.local.".into(), "A".into())]
    );
}

#[test]
fn answering_another_devices_probe_is_not_flagged() {
    let app = replay(
        &[
            (0, PHONE, response(vec![a("phone.local", PHONE, 120)])),
            (
                200,
                PROBER,
                probe("phone.local", vec![a("phone.local", PROBER, 120)]),
            ),
            (250, PHONE, response(vec![a("phone.local", PHONE, 120)])),
        ],
        true,
    );
    assert!(owners(&app).is_empty(), "{:#?}", rate_findings(&app));
}

#[test]
fn answers_to_queries_a_second_apart_get_the_reply_delay() {
    let app = replay(
        &[
            (0, QUERIER, query("phone.local", TYPE::A)),
            (110, PHONE, response(vec![a("phone.local", PHONE, 120)])),
            (990, QUERIER, query("phone.local", TYPE::A)),
            (1010, PHONE, response(vec![a("phone.local", PHONE, 120)])),
        ],
        true,
    );
    assert!(owners(&app).is_empty(), "{:#?}", rate_findings(&app));
}

#[test]
fn instance_records_stay_owned_by_their_service() {
    let app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv("A._http._tcp.local", 120),
                ]),
            ),
            (100, HOST, response(vec![srv("A._http._tcp.local", 120)])),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [(
            anomalies::service_id("A", "_http._tcp.local"),
            "A._http._tcp.local.".into(),
            "SRV".into()
        )]
    );
}

#[test]
fn rate_findings_can_be_turned_off() {
    let app = replay(
        &[
            (0, PHONE, host_announcement()),
            (100, PHONE, host_announcement()),
        ],
        false,
    );
    assert!(owners(&app).is_empty());
    assert_eq!(
        app.anomaly_counts().get(anomalies::UNATTRIBUTED_SERVICE),
        None,
        "no badge for the hidden finding"
    );
}

/// An SRV of `instance` naming `target`.
pub(super) fn srv_to(
    instance: &'static str,
    target: &'static str,
    ttl: u32,
) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(instance),
        CLASS::IN,
        ttl,
        rdata::RData::SRV(rdata::SRV {
            priority: 0,
            weight: 0,
            port: 80,
            target: Name::new_unchecked(target),
        }),
    ))
}

/// Rate findings shown in `instance`'s Answers pane: under a row
/// (`Some(type)`) or in a block (`None`).
pub(super) fn pane_rate_findings(app: &mut App, instance: &str) -> Vec<Option<u16>> {
    select_instance(app, instance);
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    shown(app)
        .into_iter()
        .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastRateLimit)
        .map(|(_, row)| row.map(|r| rows[r].rtype))
        .collect()
}

#[test]
fn an_srv_naming_its_own_instance_shows_its_finding_once() {
    // The target folds to the service id: a service-owned finding must
    // not be placed again as a host-owned one.
    let me = "a._http._tcp.local";
    let announce = || response(vec![ptr(me), srv_to(me, me, 120)]);
    let mut app = replay(&[(0, HOST, announce()), (100, HOST, announce())], true);
    let mut placed = pane_rate_findings(&mut app, "a");
    placed.sort();
    assert_eq!(placed, [Some(rtype::PTR), Some(rtype::SRV)], "each once");
}

#[test]
fn a_last_known_hosts_rowless_finding_stays_in_the_pane() {
    // The hostname NSEC arriving with the SRV denies AAAA to the
    // service (#245), so host.local's repeated AAAA has no row there; the
    // SRV (TTL 1 s) has long expired, leaving host.local the last-known
    // host. Its finding still shows, in the host block.
    let deny_aaaa = unique(ResourceRecord::new(
        Name::new_unchecked("host.local"),
        CLASS::IN,
        120,
        rdata::RData::NSEC(rdata::NSEC {
            next_name: Name::new_unchecked("host.local"),
            type_bit_maps: vec![rdata::NsecTypeBitMap {
                window_block: 0,
                bitmap: vec![0x40].into(),
            }],
        }),
    ));
    let mut app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv("A._http._tcp.local", 1),
                    a("host.local", HOST, 120),
                    deny_aaaa,
                ]),
            ),
            (100, HOST, response(vec![aaaa("host.local", 120)])),
            (200, HOST, response(vec![aaaa("host.local", 120)])),
            (5000, QUERIER, query("other.local", TYPE::A)),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("host.local".into(), "host.local.".into(), "AAAA".into())]
    );
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [None],
        "in the host block"
    );
}

#[test]
fn an_alternate_srv_targets_findings_go_on_its_services_header() {
    // A's SRVs name alt.local and, newer, host.local (its displayed host). The
    // services list has no alt.local header, so alt.local's repeated A
    // goes on host.local's, and still sits under its row in A's pane.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let mut app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv_to("A._http._tcp.local", "alt.local", 120),
                ]),
            ),
            (
                10,
                HOST,
                response(vec![
                    srv_to("A._http._tcp.local", "host.local", 120),
                    a("host.local", HOST, 120),
                ]),
            ),
            (20, ALT, response(vec![a("alt.local", ALT, 120)])),
            (120, ALT, response(vec![a("alt.local", ALT, 120)])),
        ],
        true,
    );
    assert_eq!(app.services[0].hostname.trim_end_matches('.'), "host.local");
    assert_eq!(
        owners(&app),
        [("host.local".into(), "alt.local.".into(), "A".into())]
    );
    assert_eq!(app.anomaly_counts().get("alt.local"), None, "no header");
    assert_eq!(pane_rate_findings(&mut app, "A"), [Some(rtype::A)]);
}

#[test]
fn a_withdrawn_address_does_not_name_its_next_holder() {
    // old.local (192.168.1.30) answers one query twice, then withdraws
    // its address, which new.local now announces through a proxy. The
    // burst finding names the sender by address, not as new.local.
    const OLD: [u8; 4] = [192, 168, 1, 30];
    const PROXY: [u8; 4] = [192, 168, 1, 31];
    let app = replay(
        &[
            (0, QUERIER, query("old.local", TYPE::A)),
            (20, OLD, response(vec![a("old.local", OLD, 120)])),
            (30, OLD, response(vec![a("old.local", OLD, 120)])),
            (40, OLD, response(vec![a("old.local", OLD, 0)])),
            (50, PROXY, response(vec![a("new.local", OLD, 120)])),
        ],
        true,
    );
    let bursts: Vec<String> = rate_findings(&app)
        .into_iter()
        .filter(|a| a.record_name.is_none())
        .map(|a| a.message)
        .collect();
    assert_eq!(bursts.len(), 1, "{bursts:?}");
    assert!(bursts[0].starts_with("192.168.1.30 ("), "{}", bursts[0]);
}

#[test]
fn a_reverse_name_an_srv_targets_draws_no_per_service_rate_finding() {
    // A malformed SRV naming a reverse-mapping name pulls that name's rows
    // into the service's view. They are checked once, from the reverse
    // name's own view (#480): unresolved here, so under unattributed,
    // never per service.
    let name = "20.1.168.192.in-addr.arpa";
    let reverse = || response(vec![reverse_nsec(name)]);
    let app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv_to("A._http._tcp.local", name, 120),
                ]),
            ),
            (10, PHONE, reverse()),
            (110, PHONE, reverse()),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("unattributed".into(), format!("{name}."), "NSEC".into())]
    );
}

#[test]
fn an_alternate_target_of_a_service_without_a_hostname_goes_under_unattributed() {
    // The newest SRV names the root (RFC 2782: no service there), so the
    // service shows no hostname and heads no header; alt.local, named only
    // by its older SRV, has nowhere else to go.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv_to("A._http._tcp.local", "alt.local", 120),
                ]),
            ),
            (
                10,
                HOST,
                response(vec![srv_to("A._http._tcp.local", ".", 120)]),
            ),
            (20, ALT, response(vec![a("alt.local", ALT, 120)])),
            (120, ALT, response(vec![a("alt.local", ALT, 120)])),
        ],
        true,
    );
    assert_eq!(app.services[0].hostname, ".");
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "alt.local.".into(), "A".into())]
    );
}

#[test]
fn an_alternate_target_of_two_services_goes_on_the_first_header_by_name() {
    // A (shown on b-host.local, seen first), B (on a-host.local) and C (on
    // c-host.local) all name alt.local: its finding goes on a-host.local,
    // which displaces b-host.local and is not displaced by c-host.local.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let announce = |instance: &'static str, host: &'static str| {
        response(vec![
            ptr(instance),
            srv_to(instance, "alt.local", 120),
            srv_to(instance, host, 120),
        ])
    };
    let app = replay(
        &[
            (0, HOST, announce("A._http._tcp.local", "b-host.local")),
            (10, HOST, announce("B._http._tcp.local", "a-host.local")),
            (15, HOST, announce("C._http._tcp.local", "c-host.local")),
            (20, ALT, response(vec![a("alt.local", ALT, 120)])),
            (120, ALT, response(vec![a("alt.local", ALT, 120)])),
        ],
        true,
    );
    let shown: Vec<(&str, &str)> = app
        .services
        .iter()
        .map(|s| (s.instance.as_str(), s.hostname.trim_end_matches('.')))
        .collect();
    assert_eq!(
        shown,
        [
            ("A", "b-host.local"),
            ("B", "a-host.local"),
            ("C", "c-host.local")
        ]
    );
    assert_eq!(
        owners(&app),
        [("a-host.local".into(), "alt.local.".into(), "A".into())]
    );
}

#[test]
fn a_rehomed_finding_shows_only_where_its_host_is_shown() {
    // A and B both show on host.local; only B also names alt.local. The
    // finding for alt.local's repeated A is owned by host.local's header,
    // but it is alt.local's: under its row in B's pane, absent from A's.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let mut app = replay(
        &[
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
            (20, ALT, response(vec![a("alt.local", ALT, 120)])),
            (120, ALT, response(vec![a("alt.local", ALT, 120)])),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("host.local".into(), "alt.local.".into(), "A".into())]
    );
    assert_eq!(pane_rate_findings(&mut app, "B"), [Some(rtype::A)]);
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [],
        "A doesn't show alt.local"
    );
}

#[test]
fn a_rehomed_reverse_finding_shows_only_where_its_host_is_shown() {
    // As above, with alt.local's reverse NSEC repeated: it resolves to
    // alt.local by address, goes on host.local's header, and shows in B's
    // pane (which shows alt.local) and not in A's.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let name = "8.1.168.192.in-addr.arpa";
    let mut app = replay(
        &[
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
            (15, ALT, response(vec![a("alt.local", ALT, 120)])),
            (20, ALT, response(vec![reverse_nsec(name)])),
            (120, ALT, response(vec![reverse_nsec(name)])),
        ],
        true,
    );
    assert_eq!(
        owners(&app),
        [("host.local".into(), format!("{name}."), "NSEC".into())]
    );
    assert_eq!(pane_rate_findings(&mut app, "B"), [Some(rtype::NSEC)]);
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [],
        "A doesn't show alt.local"
    );
}
