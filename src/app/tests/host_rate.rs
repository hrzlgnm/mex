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
    crate::browse::mdns_bytes(&p)
}

pub(super) fn query(name: &'static str, qtype: TYPE) -> Vec<u8> {
    let mut p = Packet::new_query(0);
    p.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::TYPE(qtype),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    crate::browse::mdns_bytes(&p)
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
    crate::browse::mdns_bytes(&p)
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
        app.set_disabled_findings([anomalies::AnomalyKind::MulticastStorm].into());
    }
    app.replay_to_end();
    app
}

pub(super) fn rate_findings(app: &App) -> Vec<anomalies::Anomaly> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::MulticastStorm)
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
    let packets: Vec<_> = (0..41)
        .map(|i| (i * 250, PHONE, host_announcement()))
        .collect();
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into()),]
    );
    let found = rate_findings(&app);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].message.contains("41 responses in 10 s"),
        "{found:#?}"
    );
    assert!(
        found[0].message.contains("without a second's pause"),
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
fn a_host_with_two_services_gets_one_storm_on_its_header() {
    let both = response(vec![
        ptr("A._http._tcp.local"),
        srv("A._http._tcp.local", 120),
        ptr("B._http._tcp.local"),
        srv("B._http._tcp.local", 120),
        a("host.local", HOST, 120),
    ]);
    let mut packets = vec![(0, HOST, both)];
    packets.extend((1..42).map(|i| (i * 250, HOST, response(vec![a("host.local", HOST, 120)]))));
    let mut app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("host.local".into(), "".into(), "".into())],
        "once, on the host, not once per service"
    );
    let counts = app.anomaly_counts();
    assert_eq!(counts.get("host.local"), Some(&1), "{counts:?}");
    for instance in ["A", "B"] {
        select_instance(&mut app, instance);
        let target = app.display_detail().unwrap();
        let rows = app.detail_ordered_answers(&target);
        let flagged: Vec<Option<u16>> = shown(&app)
            .into_iter()
            .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastStorm)
            .map(|(_, row)| row.map(|r| rows[r].rtype))
            .collect();
        assert_eq!(
            flagged,
            [None],
            "{instance}: in the host block, not under a row"
        );
    }
}

#[test]
fn a_last_known_host_keeps_its_finding_on_its_header() {
    // The SRV (TTL 1 s) is long expired when the capture ends; the host
    // is still the service's last-known one. A storm of its A records
    // goes on its header.
    let mut packets = vec![(
        0,
        HOST,
        response(vec![
            ptr("A._http._tcp.local"),
            srv("A._http._tcp.local", 1),
            a("host.local", HOST, 120),
        ]),
    )];
    packets.extend((1..42).map(|i| (i * 250, HOST, response(vec![a("host.local", HOST, 120)]))));
    packets.push((11000, QUERIER, query("other.local", TYPE::A)));
    let app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
}

#[test]
fn a_last_known_host_still_matches_its_kept_finding_in_the_quick_filter() {
    // The same capture: the SRV naming the host expired long before the
    // capture ends, so it is its service's last-known host only, and
    // its storm stays on its header (#669).
    let mut packets = vec![(
        0,
        HOST,
        response(vec![
            ptr("A._http._tcp.local"),
            srv("A._http._tcp.local", 1),
            a("host.local", HOST, 120),
        ]),
    )];
    packets.extend((1..42).map(|i| (i * 250, HOST, response(vec![a("host.local", HOST, 120)]))));
    packets.push((11000, QUERIER, query("other.local", TYPE::A)));
    let mut app = replay(&packets, true);
    app.anomalies();
    press(&mut app, '/');
    press(&mut app, 's');
    press(&mut app, 't');
    press(&mut app, 'o');
    press(&mut app, 'r');
    press(&mut app, 'm');
    let headers: Vec<_> = app
        .display_items()
        .iter()
        .filter_map(|it| match it {
            DisplayItem::Host { label } => Some(label.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(headers, ["host.local"]);
}

fn press(app: &mut App, key: char) {
    app.handle_key(&KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE));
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
fn instance_records_still_storm_on_a_host_header() {
    // A storm of service-owned SRV records is one per-responder finding
    // on a host header (here unattributed, the responder heads no host),
    // not one per record row.
    let mut packets = vec![(
        0,
        HOST,
        response(vec![
            ptr("A._http._tcp.local"),
            srv("A._http._tcp.local", 120),
        ]),
    )];
    packets.extend((1..42).map(|i| {
        (
            i * 250,
            HOST,
            response(vec![srv("A._http._tcp.local", 120)]),
        )
    }));
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
}

#[test]
fn rate_findings_can_be_turned_off() {
    let packets: Vec<_> = (0..41)
        .map(|i| (i * 250, PHONE, host_announcement()))
        .collect();
    let app = replay(&packets, false);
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
        .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastStorm)
        .map(|(_, row)| row.map(|r| rows[r].rtype))
        .collect()
}

#[test]
fn an_srv_naming_its_own_instance_shows_its_finding_once() {
    // The target folds to the service id: the per-responder storm stays
    // the service's, shown once in its service block, not again as a
    // host-owned finding.
    let me = "a._http._tcp.local";
    let announce = || response(vec![ptr(me), srv_to(me, me, 120), a(me, HOST, 120)]);
    let packets: Vec<_> = (0..41).map(|i| (i * 250, HOST, announce())).collect();
    let mut app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("a._http._tcp.local".into(), "".into(), "".into())]
    );
    assert_eq!(
        pane_rate_findings(&mut app, "a"),
        [None],
        "once, in the pane"
    );
    let found = rate_findings(&app);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].message.contains("responses in"), "{found:#?}");
    assert!(
        found[0].message.contains("without a second's pause"),
        "{found:#?}"
    );
}

#[test]
fn a_last_known_hosts_rowless_finding_stays_in_the_pane() {
    // The hostname NSEC arriving with the SRV denies AAAA to the
    // service (#245), so host.local's repeated AAAA has no row there; the
    // SRV (TTL 1 s) has long expired, leaving host.local the last-known
    // host. Its storm still shows, in the host block.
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
    let mut packets = vec![(
        0,
        HOST,
        response(vec![
            ptr("A._http._tcp.local"),
            srv("A._http._tcp.local", 1),
            a("host.local", HOST, 120),
            deny_aaaa,
        ]),
    )];
    packets.extend((1..42).map(|i| (i * 250, HOST, response(vec![aaaa("host.local", 120)]))));
    packets.push((11000, QUERIER, query("other.local", TYPE::A)));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [None],
        "in the host block"
    );
    let found = rate_findings(&app);
    assert!(found[0].message.contains("responses in"), "{found:#?}");
    assert!(
        found[0].message.contains("without a second's pause"),
        "{found:#?}"
    );
}

#[test]
fn an_alternate_srv_targets_findings_go_on_its_services_header() {
    // A's SRVs name alt.local and, newer, host.local (its displayed host). The
    // services list has no alt.local header, so alt.local's storm
    // goes on host.local's, and still sits in the host block in A's pane.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let mut packets = vec![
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
    ];
    packets.extend((0..41).map(|i| (20 + i * 250, ALT, response(vec![a("alt.local", ALT, 120)]))));
    let mut app = replay(&packets, true);
    assert_eq!(app.services[0].hostname.trim_end_matches('.'), "host.local");
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    assert_eq!(app.anomaly_counts().get("alt.local"), None, "no header");
    assert_eq!(pane_rate_findings(&mut app, "A"), [None]);
}

#[test]
fn a_withdrawn_address_does_not_name_its_next_holder() {
    // old.local (192.168.1.30) storms its address, then withdraws
    // it, which new.local now announces through a proxy. The
    // storm finding names the sender by address, not as new.local.
    const OLD: [u8; 4] = [192, 168, 1, 30];
    const PROXY: [u8; 4] = [192, 168, 1, 31];
    let mut packets = vec![(0, QUERIER, query("old.local", TYPE::A))];
    packets.extend((0..41).map(|i| (20 + i * 250, OLD, response(vec![a("old.local", OLD, 120)]))));
    packets.push((10300, OLD, response(vec![a("old.local", OLD, 0)])));
    packets.push((10400, PROXY, response(vec![a("new.local", OLD, 120)])));
    let app = replay(&packets, true);
    let bursts: Vec<String> = rate_findings(&app)
        .into_iter()
        .filter(|a| a.record_name.is_none())
        .map(|a| a.message)
        .collect();
    assert_eq!(bursts.len(), 1, "{bursts:?}");
    assert!(bursts[0].starts_with("192.168.1.30 ("), "{}", bursts[0]);
    assert!(bursts[0].contains("responses in"), "{}", bursts[0]);
    assert!(
        bursts[0].contains("without a second's pause"),
        "{}",
        bursts[0]
    );
}

#[test]
fn a_reverse_name_an_srv_targets_draws_no_per_service_rate_finding() {
    // A malformed SRV naming a reverse-mapping name pulls that name's rows
    // into the service's view. They are checked once, from the reverse
    // name's own view (#480): unresolved here, so under unattributed,
    // never per service.
    let name = "20.1.168.192.in-addr.arpa";
    let reverse = || response(vec![reverse_nsec(name)]);
    let mut packets = vec![(
        0,
        HOST,
        response(vec![
            ptr("A._http._tcp.local"),
            srv_to("A._http._tcp.local", name, 120),
        ]),
    )];
    packets.extend((0..41).map(|i| (10 + i * 250, PHONE, reverse())));
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
}

#[test]
fn an_alternate_target_of_a_service_without_a_hostname_goes_under_unattributed() {
    // The newest SRV names the root (RFC 2782: no service there), so the
    // service shows no hostname and heads no header; alt.local's storm,
    // named only by its older SRV, has nowhere else to go.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let mut packets = vec![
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
    ];
    packets.extend((0..41).map(|i| (20 + i * 250, ALT, response(vec![a("alt.local", ALT, 120)]))));
    let app = replay(&packets, true);
    assert_eq!(app.services[0].hostname, ".");
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
}

#[test]
fn an_alternate_target_of_two_services_goes_on_the_first_header_by_name() {
    // A (shown on b-host.local, seen first), B (on a-host.local) and C (on
    // c-host.local) all name alt.local: its storm goes on a-host.local,
    // which displaces b-host.local and is not displaced by c-host.local.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let announce = |instance: &'static str, host: &'static str| {
        response(vec![
            ptr(instance),
            srv_to(instance, "alt.local", 120),
            srv_to(instance, host, 120),
        ])
    };
    let mut packets = vec![
        (0, HOST, announce("A._http._tcp.local", "b-host.local")),
        (10, HOST, announce("B._http._tcp.local", "a-host.local")),
        (15, HOST, announce("C._http._tcp.local", "c-host.local")),
    ];
    packets.extend((0..41).map(|i| (20 + i * 250, ALT, response(vec![a("alt.local", ALT, 120)]))));
    let app = replay(&packets, true);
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
        [("a-host.local".into(), "".into(), "".into())]
    );
}

#[test]
fn a_rehomed_finding_shows_only_where_its_host_is_shown() {
    // A and B both show on host.local; only B also names alt.local. The
    // storm for alt.local is owned by host.local's header,
    // but it is alt.local's: in the host block in B's pane, absent from A's.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let mut packets = vec![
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
    ];
    packets.extend((0..41).map(|i| (20 + i * 250, ALT, response(vec![a("alt.local", ALT, 120)]))));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    assert_eq!(pane_rate_findings(&mut app, "B"), [None]);
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [],
        "A doesn't show alt.local"
    );
}

#[test]
fn a_rehomed_reverse_finding_shows_only_where_its_host_is_shown() {
    // As above, with alt.local's reverse NSEC storming: it resolves to
    // alt.local by address, goes on host.local's header, and shows in B's
    // pane (which shows alt.local) and not in A's.
    const ALT: [u8; 4] = [192, 168, 1, 8];
    let name = "8.1.168.192.in-addr.arpa";
    let mut packets = vec![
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
    ];
    packets.extend((0..41).map(|i| (20 + i * 250, ALT, response(vec![reverse_nsec(name)]))));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    assert_eq!(pane_rate_findings(&mut app, "B"), [None]);
    assert_eq!(
        pane_rate_findings(&mut app, "A"),
        [],
        "A doesn't show alt.local"
    );
}
