// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Rate findings on rows still shown (#481): a repeat within a second
//! keeps its `multicast-rate-limit` finding after the record is
//! withdrawn or expires, for as long as the row stays on screen; every
//! other check still reads live rows only.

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
        .filter(|(a, _)| a.kind == anomalies::AnomalyKind::MulticastRateLimit)
        .filter_map(|(_, row)| row.map(|r| record_liveness(rows[r])))
        .collect()
}

fn srv_rate_finding() -> Vec<(String, String, String)> {
    vec![(
        anomalies::service_id("A", "_http._tcp.local"),
        format!("{INSTANCE}."),
        "SRV".into(),
    )]
}

#[test]
fn a_goodbye_keeps_the_repeats_finding_under_the_gone_row() {
    let mut app = replay(
        &[
            (0, HOST, announce(120)),
            (500, HOST, srv_only(120)),
            (1000, HOST, srv_only(120)),
            (1100, HOST, srv_only(0)),
        ],
        true,
    );
    assert_eq!(owners(&app), srv_rate_finding());
    assert_eq!(rate_rows(&mut app), [RecordLiveness::Goodbye]);
}

#[test]
fn an_expired_row_keeps_the_repeats_finding() {
    // TTL 2 s; the capture ends 5 s later, the row expired but shown.
    let mut app = replay(
        &[
            (0, HOST, announce(2)),
            (500, HOST, srv_only(2)),
            (
                5000,
                QUERIER,
                super::host_rate::query("other.local", TYPE::A),
            ),
        ],
        true,
    );
    assert_eq!(owners(&app), srv_rate_finding());
    assert_eq!(rate_rows(&mut app), [RecordLiveness::Expired]);
}

#[test]
fn the_finding_stays_with_the_gone_row() {
    // TTL 1 s, 130 s later: the row is long expired, but kept (#531), so
    // the finding it carries stays where it is shown.
    let app = replay(
        &[
            (0, HOST, announce(1)),
            (500, HOST, srv_only(1)),
            (
                130_000,
                QUERIER,
                super::host_rate::query("other.local", TYPE::A),
            ),
        ],
        true,
    );
    assert!(!owners(&app).is_empty(), "{:?}", owners(&app));
}

#[test]
fn a_gone_row_draws_no_other_finding() {
    // Live, TTL 7300 would be ttl-high; withdrawn, only the repeat stays.
    let app = replay(
        &[
            (0, HOST, announce(7300)),
            (500, HOST, srv_only(7300)),
            (600, HOST, srv_only(0)),
        ],
        true,
    );
    assert_eq!(owners(&app), srv_rate_finding());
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
