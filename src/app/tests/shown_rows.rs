// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Storm findings are never on rows (#572): a storm is one per-responder
//! finding on a host header, so gone rows draw no storm finding; every
//! check reads live rows only.

use super::host_rate::{owners, ptr, replay, response, srv, unique, HOST, QUERIER};
use super::*;
use simple_dns::{rdata, Name, ResourceRecord, CLASS, TYPE};

const INSTANCE: &str = "A._http._tcp.local";

fn announce(ttl: u32) -> Vec<u8> {
    response(vec![ptr(INSTANCE), srv(INSTANCE, ttl)])
}

fn srv_only(ttl: u32) -> Vec<u8> {
    response(vec![srv(INSTANCE, ttl)])
}

fn kinds(app: &App) -> Vec<&'static str> {
    app.anomalies().iter().map(|a| a.kind.as_str()).collect()
}

/// The liveness of the row each rate finding sits under in A's pane.
fn rate_rows(app: &mut App) -> Vec<RecordLiveness> {
    select_instance(app, "A");
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    shown(app)
        .into_iter()
        .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastStorm)
        .filter_map(|(_, row)| row.map(|r| record_liveness(rows[r])))
        .collect()
}

#[test]
fn a_goodbye_draws_no_storm_under_the_gone_row() {
    // A storm then a goodbye: the storm stays on its host header, never
    // under the gone row.
    let mut packets: Vec<(u64, [u8; 4], Vec<u8>)> =
        [(0, HOST, announce(120))].into_iter().collect();
    packets.extend((1..42).map(|i| (i * 250, HOST, srv_only(120))));
    packets.push((11000, HOST, srv_only(0)));
    let mut app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
    assert_eq!(rate_rows(&mut app), [], "storms sit in no row");
}

#[test]
fn an_expired_row_draws_no_storm() {
    // TTL 2 s; the capture ends 5 s later, the row expired but shown.
    // A storm of its SRV still files on unattributed, never under the row.
    let mut packets: Vec<(u64, [u8; 4], Vec<u8>)> = [(0, HOST, announce(2))].into_iter().collect();
    packets.extend((1..42).map(|i| (i * 250, HOST, srv_only(2))));
    packets.push((
        15000,
        QUERIER,
        super::host_rate::query("other.local", TYPE::A),
    ));
    let mut app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
    assert_eq!(rate_rows(&mut app), [], "storms sit in no row");
}

#[test]
fn the_storm_stays_on_its_header_when_its_row_is_gone() {
    // TTL 1 s, 130 s later: the row is long expired, but kept (#531).
    // The storm stays on unattributed, not with the gone row.
    let mut packets: Vec<(u64, [u8; 4], Vec<u8>)> = [(0, HOST, announce(1))].into_iter().collect();
    packets.extend((1..42).map(|i| (i * 250, HOST, srv_only(1))));
    packets.push((
        140_000,
        QUERIER,
        super::host_rate::query("other.local", TYPE::A),
    ));
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
}

#[test]
fn a_gone_row_draws_no_other_finding() {
    // Live, TTL 7300 would be ttl-high; withdrawn, no per-row finding
    // stays (storms never sit under rows).
    let mut packets: Vec<(u64, [u8; 4], Vec<u8>)> =
        [(0, HOST, announce(7300))].into_iter().collect();
    packets.extend((1..42).map(|i| (i * 250, HOST, srv_only(7300))));
    packets.push((11000, HOST, srv_only(0)));
    let app = replay(&packets, true);
    assert_eq!(
        owners(&app),
        [("unattributed".into(), "".into(), "".into())]
    );
    assert!(!kinds(&app).contains(&"ttl-high"), "{:?}", kinds(&app));
}

#[test]
fn an_expired_shared_ptr_draws_no_flush_or_ttl_finding() {
    // A service PTR with the flush bit and a 2 s TTL: both findings while
    // live, neither once it expired.
    let flushed_ptr = || {
        unique(ResourceRecord::new(
            Name::new_unchecked("_http._tcp.local"),
            CLASS::IN,
            2,
            rdata::RData::PTR(Name::new_unchecked(INSTANCE).into()),
        ))
    };
    let ending_at = |ms| {
        replay(
            &[
                (0, HOST, response(vec![flushed_ptr(), srv(INSTANCE, 120)])),
                (ms, QUERIER, super::host_rate::query("other.local", TYPE::A)),
            ],
            true,
        )
    };
    let live = kinds(&ending_at(500));
    assert!(live.contains(&"shared-flush"), "live: {live:?}");
    assert!(live.contains(&"ttl-low"), "live: {live:?}");
    let expired = kinds(&ending_at(5000));
    assert!(!expired.contains(&"shared-flush"), "{expired:?}");
    assert!(!expired.contains(&"ttl-low"), "{expired:?}");
}
