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

/// A pending instance on `links`, its PTR seen on an unknown link (so
/// every link asks its SRV, #511) and its SRV on `eth0`, the streams
/// started, and its queries captured.
fn srv_on_eth0(links: &[&str], ttl: u32) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_links(&mut app, links);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(ttl));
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

// --- #510: a partial browse names its links ---

fn ptr_view(app: &App) -> InterestView {
    app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR))
}

#[test]
fn a_partial_browse_names_the_uncovered_link() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert_eq!(view.browse_links, vec!["wlan0".to_string()]);
}

#[test]
fn a_browse_on_every_link_names_none() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let view = ptr_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert!(view.browse_links.is_empty(), "{:?}", view.browse_links);
}

#[test]
fn a_due_browse_goes_out_on_exactly_the_links_its_view_names() {
    let (mut app, rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    rx.try_iter().count();
    let shown = |app: &App, view: InterestView| {
        if view.browse_links.is_empty() {
            app.query_links().into_iter().collect()
        } else {
            view.browse_links
        }
    };
    let srv = shown(&app, srv_view(&app));
    let ptr = shown(&app, ptr_view(&app));
    every_stream_due(&mut app);
    app.send_queries();
    let batch: Vec<browse::QueryRequest> = rx.try_iter().flatten().collect();
    let sent_on = |rtype: u16, name: &str| -> Vec<String> {
        let q = batch
            .iter()
            .find(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("{name} not sent"));
        if q.links.is_empty() {
            app.query_links().into_iter().collect()
        } else {
            q.links.clone()
        }
    };
    assert_eq!(sent_on(rtype::SRV, INSTANCE), srv);
    assert_eq!(sent_on(rtype::PTR, "_http._tcp.local"), ptr);
}

#[test]
fn the_state_dump_carries_a_partial_browse_s_links() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let dump = app.state_dump();
    let links = |name: &str, rtype: u16| {
        dump.interests
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(name) && i.rtype == rtype)
            .unwrap_or_else(|| panic!("{name} not dumped"))
            .browse_links
            .clone()
    };
    assert_eq!(links(INSTANCE, rtype::SRV), vec!["wlan0".to_string()]);
    assert!(links("_http._tcp.local", rtype::PTR).is_empty());
}

#[test]
fn the_due_cell_names_a_partial_browse_s_links() {
    let (mut app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    // Send once, so both questions have self rows.
    every_stream_due(&mut app);
    app.send_queries();
    app.evict_expired();
    select_instance(&mut app, "Test");
    let buf = render_to_buffer(&app, 160, 40);
    let text = rect_text(&buf, app.layout.questions_rect.get());
    let row = |rtype: &str| {
        text.lines()
            .map(|l| l.trim_matches('│'))
            .find(|l| l.starts_with(&format!("{rtype} ")))
            .unwrap_or_else(|| panic!("no {rtype} row:\n{text}"))
            .to_string()
    };
    assert!(row("SRV").contains(" browse wlan0 "), "{}", row("SRV"));
    assert!(row("PTR").contains(" browse  "), "{}", row("PTR"));
}

#[test]
fn a_link_stream_s_due_names_its_link() {
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 7200);
    pin_links(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert_eq!(srv_view(&app).browse_links, vec!["wlan0".to_string()]);
}

#[test]
fn the_due_cell_shows_long_link_names_in_full() {
    let mut app = App::new().unwrap();
    pin_links(&mut app, &["enp12s0", "wlp13s0"]);
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &on_link(srv_record(120), "enp12s0", 2));
    app.send_queries();
    every_stream_due(&mut app);
    app.send_queries();
    app.evict_expired();
    select_instance(&mut app, "Test");
    let buf = render_to_buffer(&app, 160, 40);
    let text = rect_text(&buf, app.layout.questions_rect.get());
    let row = text
        .lines()
        .map(|l| l.trim_matches('│'))
        .find(|l| l.starts_with("SRV "))
        .unwrap_or_else(|| panic!("no SRV row:\n{text}"));
    assert!(row.contains(" browse wlp13s0 "), "{row}");
}
