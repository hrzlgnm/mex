// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #509: the interest view shows a browse DUE only when the next browse
//! tick really sends.

use super::per_link::pin_links;
use super::*;

const INSTANCE: &str = "test._http._tcp.local";

fn srv_view(app: &App) -> InterestView {
    app.interest_view(&(INSTANCE.to_string(), rtype::SRV))
}

#[test]
fn a_covered_srv_with_a_long_ttl_shows_its_refresh() {
    // TTL 7200: the 80% refresh (5760 s) falls after the hourly tick,
    // which would send nothing on the one covered link.
    let mut app = App::new().unwrap();
    pin_links(&mut app, &["eth0"]);
    ingest(&mut app, &on_link(ptr_record(7200), "eth0", 2));
    ingest(&mut app, &on_link(srv_record(7200), "eth0", 2));
    app.send_queries();
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Refresh);
    let secs = view
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!((5755..=5760).contains(&secs), "due in {secs}s");
    assert_eq!(view.status, InterestStatus::Answered);
}

/// A pending instance on `links`, its PTR and SRV seen on `eth0`, the
/// streams started, and its queries captured.
fn srv_on_eth0(links: &[&str], ttl: u32) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_links(&mut app, links);
    let rx = capture(&mut app);
    ingest(&mut app, &on_link(ptr_record(ttl), "eth0", 2));
    ingest(&mut app, &on_link(srv_record(ttl), "eth0", 2));
    app.send_queries();
    (app, rx)
}

#[test]
fn a_covered_srv_with_its_refreshes_used_shows_no_due_and_stays_answered() {
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 7200);
    let rows: Vec<browse::RawRecord> = app
        .records
        .instance_rows(&service_key("Test", "_http._tcp.local"))
        .into_iter()
        .filter(|r| r.rtype == rtype::SRV)
        .cloned()
        .collect();
    assert!(!rows.is_empty());
    for row in &rows {
        app.scheduler.refresh_rows_mut().insert(
            refresh_row(row),
            RowRefresh {
                next_due: Instant::now(),
                attempts: REFRESH_ATTEMPTS,
            },
        );
    }
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Expired);
    assert!(view.next_due.is_none());
    assert_eq!(view.status, InterestStatus::Answered);
}

#[test]
fn a_partly_covered_stream_still_shows_browse() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    assert_eq!(srv_view(&app).timer, TimerKind::Browse);
}

#[test]
fn a_passive_browser_shows_no_browse_due() {
    let mut app = App::new_with(true, None).unwrap();
    pin_links(&mut app, &["eth0"]);
    ingest(&mut app, &ptr_record(120));
    // The streams exist (as after a switch to passive), yet nothing is sent.
    app.poll_continuous();
    let ptr = app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR));
    assert!(!app.scheduler.continuous().is_empty());
    assert_ne!(ptr.timer, TimerKind::Browse);
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
}

/// Make every stream, dampened or not, due now.
fn every_stream_due(app: &mut App) {
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
}

fn sent(rx: &mpsc::Receiver<browse::QueryBatch>, rtype: u16) -> bool {
    rx.try_iter()
        .flatten()
        .any(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(INSTANCE))
}

#[test]
fn the_view_shows_a_browse_exactly_when_the_due_stream_sends() {
    // One link covered of two: browse shown, and sent. Both covered:
    // neither.
    for (links, sends) in [(&["eth0", "wlan0"][..], true), (&["eth0"][..], false)] {
        let (mut app, rx) = srv_on_eth0(links, 7200);
        rx.try_iter().count();
        let shows = srv_view(&app).timer == TimerKind::Browse;
        every_stream_due(&mut app);
        app.send_queries();
        assert_eq!(sent(&rx, rtype::SRV), sends, "links {links:?}");
        assert_eq!(shows, sends, "links {links:?}");
    }
}

#[test]
fn a_link_stream_about_to_send_owns_the_due() {
    // eth0 answered and dampened the SRV; wlan0 comes up and starts its
    // own startup stream, due within the 20–120 ms first delay.
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 7200);
    pin_links(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    let due = view
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now());
    assert!(due <= Duration::from_millis(120), "due in {due:?}");
}

#[test]
fn no_browse_due_while_transmission_is_on_hold() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    app.query_tx.transmit().pin(false, false);
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
}
