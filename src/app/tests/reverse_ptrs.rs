// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Reverse-mapping PTRs and NSECs as host records (#480): filed under
//! their reverse name, owned by the host they resolve to, shown and
//! checked with that host's rows, never queried.

use super::host_rate::{
    a, aaaa, owners, ptr, replay, response, reverse_nsec, srv, unique, HOST, PHONE,
};
use super::*;
use simple_dns::{rdata, Name, ResourceRecord, CLASS};

/// `host.local`'s IPv4 reverse name (192.168.1.7).
const HOST_V4: &str = "7.1.168.192.in-addr.arpa";

/// The nibble-form reverse name of `address`, leaked for the builders'
/// `'static` names.
fn v6_reverse(address: &str) -> &'static str {
    let ip: std::net::Ipv6Addr = address.parse().unwrap();
    let hex: String = ip.octets().iter().map(|b| format!("{b:02x}")).collect();
    let mut labels: Vec<String> = hex.chars().rev().map(String::from).collect();
    labels.push("ip6.arpa".to_string());
    Box::leak(labels.join(".").into_boxed_str())
}

fn reverse_ptr(name: &'static str, target: &'static str, ttl: u32) -> ResourceRecord<'static> {
    unique(ResourceRecord::new(
        Name::new_unchecked(name),
        CLASS::IN,
        ttl,
        rdata::RData::PTR(Name::new_unchecked(target).into()),
    ))
}

/// Services A and B on `host.local`, with its address.
fn two_services() -> Vec<u8> {
    response(vec![
        ptr("A._http._tcp.local"),
        srv("A._http._tcp.local", 120),
        ptr("B._http._tcp.local"),
        srv("B._http._tcp.local", 120),
        a("host.local", HOST, 120),
        aaaa("host.local", 120),
    ])
}

fn findings_of(app: &App, kind: anomalies::AnomalyKind) -> Vec<anomalies::Anomaly> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == kind)
        .collect()
}

#[test]
fn reverse_rows_show_with_their_host_and_in_the_dump() {
    let mut app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 120)]),
            ),
        ],
        true,
    );
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    assert!(
        rows.iter()
            .any(|r| r.rtype == rtype::PTR && r.name.trim_end_matches('.') == HOST_V4),
        "the reverse PTR shows with host.local's rows"
    );
    let dump: serde_json::Value = serde_json::from_str(&app.state_dump_json().unwrap()).unwrap();
    let hosts = dump["records"]["hosts"].as_array().unwrap();
    assert!(
        hosts.iter().any(|h| h["owner"] == HOST_V4),
        "filed under its reverse name: {hosts:#?}"
    );
}

#[test]
fn a_reverse_ptr_ttl_gets_the_host_name_base_once_on_its_host() {
    // Out of the TTL band (RFC 6762 §10): reported against the 120 s
    // host-name base, once, on the host.
    let app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 7300)]),
            ),
        ],
        false,
    );
    let ttl = findings_of(&app, anomalies::AnomalyKind::TtlHigh);
    assert_eq!(ttl.len(), 1, "once, not per service: {ttl:#?}");
    assert_eq!(ttl[0].service, "host.local");
    assert_eq!(ttl[0].message, "TTL 7300s, want ~120s");
}

#[test]
fn a_unique_reverse_ptr_at_120_s_is_no_shared_ptr_finding() {
    // Unique with a 120 s base: neither the flush bit nor the TTL a
    // shared service PTR would be faulted for is a finding here.
    let app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 120)]),
            ),
        ],
        false,
    );
    assert!(findings_of(&app, anomalies::AnomalyKind::SharedFlush).is_empty());
    assert!(findings_of(&app, anomalies::AnomalyKind::TtlMismatch).is_empty());
}

#[test]
fn a_repeated_reverse_ptr_storms_once_on_its_host_in_its_block() {
    let reverse = || response(vec![reverse_ptr(HOST_V4, "host.local", 120)]);
    let mut packets = vec![(0, HOST, two_services())];
    packets.extend((1..42).map(|i| (i * 250, HOST, reverse())));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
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
fn a_reverse_nsec_without_a_ptr_finds_its_host_by_address() {
    let reverse = || response(vec![reverse_nsec(HOST_V4)]);
    let mut packets = vec![(0, HOST, two_services())];
    packets.extend((1..42).map(|i| (i * 250, HOST, reverse())));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    // Reverse ownership still resolves by address: the NSEC shows with
    // host.local's rows in A's pane.
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    assert!(
        rows.iter()
            .any(|r| r.rtype == rtype::NSEC && r.name.trim_end_matches('.') == HOST_V4),
        "reverse NSEC with host.local's rows: {rows:#?}"
    );
}

#[test]
fn an_ipv6_reverse_name_resolves_like_an_ipv4_one() {
    let name = v6_reverse("fe80::20");
    let reverse = || response(vec![reverse_nsec(name)]);
    let mut packets = vec![(0, HOST, two_services())];
    packets.extend((1..42).map(|i| (i * 250, HOST, reverse())));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    assert!(
        rows.iter().any(|r| r.rtype == rtype::NSEC
            && r.name.trim_end_matches('.') == name.trim_end_matches('.')),
        "v6 reverse NSEC with host.local's rows: {rows:#?}"
    );
}

#[test]
fn the_ptr_target_wins_over_the_address() {
    // host.local holds 192.168.1.7, but the reverse PTR names
    // phone.local, which no service claims. A storm still files on the
    // responder's host (host.local), not on the PTR target; the reverse
    // row itself follows the live PTR target, so it stays out of A's
    // host.local rows.
    let reverse = || response(vec![reverse_ptr(HOST_V4, "phone.local", 120)]);
    let mut packets = vec![(0, HOST, two_services())];
    packets.extend((1..42).map(|i| (i * 250, HOST, reverse())));
    let mut app = replay(&packets, true);
    assert_eq!(owners(&app), [("host.local".into(), "".into(), "".into())]);
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    assert!(
        !rows
            .iter()
            .any(|r| r.rtype == rtype::PTR && r.name.trim_end_matches('.') == HOST_V4),
        "live PTR target wins: reverse PTR not with host.local: {rows:#?}"
    );
}

#[test]
fn a_claimed_ptr_target_wins_over_a_newer_unclaimed_one() {
    // One reverse PTR per hostname, as the D-Link plugs announce them:
    // host.local (claimed by A and B) and phone.local (no service). The
    // owner stays host.local whichever arrived last.
    for (first, last) in [("host.local", "phone.local"), ("phone.local", "host.local")] {
        let both = || {
            response(vec![
                reverse_ptr(HOST_V4, first, 120),
                reverse_ptr(HOST_V4, last, 120),
            ])
        };
        let mut packets = vec![(0, HOST, two_services())];
        packets.extend((1..42).map(|i| (i * 250, HOST, both())));
        let app = replay(&packets, true);
        let owned: Vec<String> = owners(&app).into_iter().map(|(owner, ..)| owner).collect();
        assert_eq!(owned, ["host.local"], "{first} then {last}");
    }
}

#[test]
fn a_reverse_name_matching_no_host_goes_under_unattributed() {
    let reverse = || response(vec![reverse_nsec("20.1.168.192.in-addr.arpa")]);
    let packets: Vec<_> = (0..41).map(|i| (i * 250, PHONE, reverse())).collect();
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
    assert!(app.has_unattributed());
}

#[test]
fn a_reverse_ptr_alone_seeds_no_service() {
    // #130 stands: a reverse PTR is no service type.
    let app = replay(
        &[(
            0,
            PHONE,
            response(vec![reverse_ptr(
                "20.1.168.192.in-addr.arpa",
                "phone.local",
                120,
            )]),
        )],
        false,
    );
    assert!(app.services.is_empty());
    assert!(app.unresolved_instances.is_empty());
    assert!(
        app.enum_entries
            .iter()
            .all(|e| !anomalies::is_reverse_ptr(&e.name)),
        "no enumeration row for it"
    );
    assert!(findings_of(&app, anomalies::AnomalyKind::TypeFormat).is_empty());
}

#[test]
fn a_reverse_ptr_goodbye_shows_the_row_as_gone() {
    let mut app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 120)]),
            ),
            (
                20,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 0)]),
            ),
        ],
        false,
    );
    // Gone, the PTR no longer names the host; the address does.
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    let reverse: Vec<_> = rows
        .iter()
        .filter(|r| r.name.trim_end_matches('.') == HOST_V4)
        .collect();
    assert_eq!(reverse.len(), 1, "{rows:#?}");
    assert_eq!(record_liveness(reverse[0]), RecordLiveness::Goodbye);
}

#[test]
fn mex_never_queries_reverse_names() {
    let mut app = App::new().unwrap();
    let rx = capture(&mut app);
    let mut announcement = vec![
        ptr_record(4500),
        srv_record(120),
        raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    ];
    // A reverse PTR at 95% of its TTL: a refresh would be due if the
    // scan reached it.
    let mut reverse = raw_record(
        "2.1.168.192.in-addr.arpa.",
        rtype::PTR,
        "PTR",
        "test.local.",
        120,
    );
    reverse.received_at = Instant::now() - Duration::from_secs(114);
    announcement.push(reverse);
    for rec in &announcement {
        ingest(&mut app, rec);
    }
    for _ in 0..4 {
        let now = Instant::now() - Duration::from_millis(1);
        for entry in app.scheduler.continuous_mut().values_mut() {
            entry.next_due = now;
        }
        app.send_queries();
    }
    let asked: Vec<String> = rx
        .try_iter()
        .flat_map(|batch| batch.iter().map(|q| q.name.clone()).collect::<Vec<_>>())
        .collect();
    assert!(!asked.is_empty(), "the service is still browsed");
    assert!(
        asked.iter().all(|name| !anomalies::is_reverse_ptr(name)),
        "{asked:?}"
    );
}

#[test]
fn reverse_names_decode_to_their_address() {
    use anomalies::reverse_address;
    assert_eq!(
        reverse_address("7.1.168.192.in-addr.arpa."),
        Some("192.168.1.7".parse().unwrap())
    );
    assert_eq!(
        reverse_address(
            &v6_reverse("fe80::20")
                .to_ascii_uppercase()
                .replace("IP6.ARPA", "ip6.arpa")
        ),
        Some("fe80::20".parse().unwrap())
    );
    for not_an_address in [
        "168.192.in-addr.arpa",
        "1.7.1.168.192.in-addr.arpa",
        "07.1.168.192.in-addr.arpa",
        "256.1.168.192.in-addr.arpa",
        "x.1.168.192.in-addr.arpa",
        "0.2.ip6.arpa",
        "host.local",
    ] {
        assert_eq!(reverse_address(not_an_address), None, "{not_an_address}");
    }
    let wide = v6_reverse("fe80::20").replacen("0.", "00.", 1);
    assert_eq!(reverse_address(&wide), None, "a label is one nibble");
}

#[test]
fn mixed_reverse_ptr_ttls_are_judged_once_on_their_host() {
    // Two responders announce host.local's reverse PTR with different
    // TTL bases: one ttl-unstable finding, on the host, not one per
    // service (A and B both show the rows).
    let app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "host.local", 120)]),
            ),
            (
                20,
                PHONE,
                response(vec![reverse_ptr(HOST_V4, "host.local", 240)]),
            ),
        ],
        false,
    );
    let unstable = findings_of(&app, anomalies::AnomalyKind::TtlUnstable);
    assert_eq!(unstable.len(), 1, "{unstable:#?}");
    assert_eq!(unstable[0].service, "host.local");
    assert_eq!(unstable[0].message, "mixed TTL bases [120, 240]");
}

#[test]
fn mixed_reverse_ptr_ttls_of_a_host_with_no_service_go_under_unattributed() {
    let app = replay(
        &[
            (
                10,
                PHONE,
                response(vec![reverse_ptr(HOST_V4, "phone.local", 120)]),
            ),
            (
                20,
                HOST,
                response(vec![reverse_ptr(HOST_V4, "phone.local", 240)]),
            ),
        ],
        false,
    );
    let unstable = findings_of(&app, anomalies::AnomalyKind::TtlUnstable);
    assert_eq!(unstable.len(), 1, "{unstable:#?}");
    assert_eq!(unstable[0].service, "unattributed");
}

#[test]
fn the_packet_fallback_searches_reverse_rows_too() {
    let mut app = replay(
        &[
            (0, HOST, two_services()),
            (
                10,
                PHONE,
                response(vec![reverse_ptr(HOST_V4, "host.local", 120)]),
            ),
        ],
        false,
    );
    select_instance(&mut app, "A");
    let target = app.display_detail().unwrap();
    let all = app.detail_all_answers(&target);
    assert!(
        all.iter()
            .any(|r| r.rtype == rtype::PTR && r.name.trim_end_matches('.') == HOST_V4),
        "the reverse row's responder is searched"
    );
}
