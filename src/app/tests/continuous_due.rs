// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #509: the interest view shows a continuous DUE only when the next continuous-query
//! tick really sends.

use super::per_iface::pin_ifaces;
use super::*;
use crossterm::event::KeyCode;

const INSTANCE: &str = "test._http._tcp.local";

fn srv_view(app: &App) -> InterestView {
    app.interest_view(&(INSTANCE.to_string(), rtype::SRV))
}

#[test]
fn an_answered_srv_with_a_long_ttl_shows_its_maintenance() {
    // TTL 7200: the 80% maintenance query (5760 s) falls after the hourly tick,
    // which would send nothing on the one answered interface.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(&mut app, &on_iface(ptr_record(7200), "eth0", 2));
    ingest(&mut app, &on_iface(srv_record(7200), "eth0", 2));
    app.send_queries();
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Maintenance);
    let secs = view
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!((5755..=5760).contains(&secs), "due in {secs}s");
    assert_eq!(view.status, InterestStatus::Answered);
}

/// An unresolved instance on `ifaces`, its PTR seen on an unknown interface (so
/// every interface asks its SRV, #511) and its SRV on `eth0`, the queries
/// started, and its queries captured.
fn srv_on_eth0(ifaces: &[&str], ttl: u32) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, ifaces);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(ttl));
    ingest(&mut app, &on_iface(srv_record(ttl), "eth0", 2));
    app.send_queries();
    (app, rx)
}

#[test]
fn an_answered_srv_with_its_maintenance_used_shows_no_due_and_stays_answered() {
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
        app.scheduler.maintenance_rows_mut().insert(
            maintenance_row(row),
            RowMaintenance {
                next_due: Instant::now(),
                attempts: MAINTENANCE_ATTEMPTS,
            },
        );
    }
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Expired);
    assert!(view.next_due.is_none());
    assert_eq!(view.status, InterestStatus::Answered);
}

#[test]
fn a_partly_answered_query_still_shows_continuous() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    assert_eq!(srv_view(&app).timer, TimerKind::Continuous);
}

#[test]
fn a_passive_browser_shows_no_continuous_due() {
    let mut app = App::new_with(true, None).unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(&mut app, &ptr_record(120));
    // The queries exist (as after a switch to passive), yet nothing is sent.
    app.poll_continuous();
    let ptr = app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR));
    assert!(!app.scheduler.continuous().is_empty());
    assert_ne!(ptr.timer, TimerKind::Continuous);
    assert_ne!(srv_view(&app).timer, TimerKind::Continuous);
}

/// Make every continuous query, at the steady state or not, due now.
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
fn the_view_shows_a_continuous_query_exactly_when_the_due_query_sends() {
    // One interface answered of two: the continuous query shown, and sent. Both answered:
    // neither.
    for (ifaces, sends) in [(&["eth0", "wlan0"][..], true), (&["eth0"][..], false)] {
        let (mut app, rx) = srv_on_eth0(ifaces, 7200);
        rx.try_iter().count();
        let shows = srv_view(&app).timer == TimerKind::Continuous;
        every_stream_due(&mut app);
        app.send_queries();
        assert_eq!(sent(&rx, rtype::SRV), sends, "interfaces {ifaces:?}");
        assert_eq!(shows, sends, "interfaces {ifaces:?}");
    }
}

#[test]
fn an_interface_startup_about_to_send_owns_the_due() {
    // eth0 answered the SRV, now at the steady state; wlan0 comes up and starts its
    // own startup query, due within the 20–120 ms first delay.
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 7200);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Continuous);
    let due = view
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now());
    assert!(due <= Duration::from_millis(120), "due in {due:?}");
}

#[test]
fn no_continuous_due_while_transmission_is_on_hold() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    app.query_tx.transmit().pin(false, false);
    assert_ne!(srv_view(&app).timer, TimerKind::Continuous);
}

#[test]
fn a_transmit_hold_pauses_the_continuous_interest_instead_of_expiring_it() {
    // The hold stops every send, but it lapses nothing: the interest
    // still owns its continuous query, so it reads paused, not expired
    // (the word the glossary reserves for a lapsed local demand).
    let (mut app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    let enum_ = app.interest_view(&(ENUM_SERVICE.to_string(), rtype::PTR));
    assert_eq!(enum_.timer, TimerKind::Paused);
    assert!(enum_.next_due.is_none());
}

#[test]
fn a_projected_cache_refresh_tied_with_the_continuous_due_owns_it() {
    // `maintain_expiring` runs before the poll and postpones the
    // continuous query, so at equal instants the maintenance query is
    // the next send — not the continuous one the display would name.
    let (mut app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let key = (INSTANCE.to_string(), rtype::SRV);
    let ckey = Scheduler::continuous_key(&key.0, key.1);
    // Read the projection alone: without the continuous entry, the view
    // shows the projected cache refresh.
    let continuous = app
        .scheduler
        .continuous_mut()
        .remove(&ckey)
        .expect("continuous entry");
    let projected = app.interest_view(&key).next_due.expect("projected refresh");
    app.scheduler.continuous_mut().insert(
        ckey,
        ContinuousQuery {
            next_due: projected,
            ..continuous
        },
    );
    let view = app.interest_view(&key);
    assert_eq!(view.timer, TimerKind::Maintenance);
    assert_eq!(view.next_due, Some(projected));
}

// --- #510: a partial continuous query names its interfaces ---

fn ptr_view(app: &App) -> InterestView {
    app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR))
}

#[test]
fn a_partial_continuous_query_names_the_unanswered_iface() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Continuous);
    assert_eq!(view.continuous_ifaces, vec!["wlan0".to_string()]);
}

#[test]
fn a_continuous_query_on_every_iface_names_none() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let view = ptr_view(&app);
    assert_eq!(view.timer, TimerKind::Continuous);
    assert!(
        view.continuous_ifaces.is_empty(),
        "{:?}",
        view.continuous_ifaces
    );
}

#[test]
fn a_due_continuous_query_goes_out_on_exactly_the_ifaces_its_view_names() {
    let (mut app, rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    rx.try_iter().count();
    let shown = |app: &App, view: InterestView| {
        if view.continuous_ifaces.is_empty() {
            app.query_ifaces().into_iter().collect()
        } else {
            view.continuous_ifaces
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
        if q.ifaces.is_empty() {
            app.query_ifaces().into_iter().collect()
        } else {
            q.ifaces.clone()
        }
    };
    assert_eq!(sent_on(rtype::SRV, INSTANCE), srv);
    assert_eq!(sent_on(rtype::PTR, "_http._tcp.local"), ptr);
}

#[test]
fn the_state_dump_carries_a_partial_continuous_query_s_ifaces() {
    let (app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    let dump = app.state_dump();
    let ifaces = |name: &str, rtype: u16| {
        dump.interests
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(name) && i.rtype == rtype)
            .unwrap_or_else(|| panic!("{name} not dumped"))
            .interfaces
            .clone()
    };
    assert_eq!(ifaces(INSTANCE, rtype::SRV), vec!["wlan0".to_string()]);
    assert!(ifaces("_http._tcp.local", rtype::PTR).is_empty());
}

#[test]
fn the_overlay_row_names_a_partial_continuous_query_s_ifaces() {
    let (mut app, _rx) = srv_on_eth0(&["eth0", "wlan0"], 120);
    // Send once, so both questions have provenance rows.
    every_stream_due(&mut app);
    app.send_queries();
    app.evict_expired();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    let srv = text
        .lines()
        .find(|l| l.contains("SRV") && l.contains("Test._http._tcp.local"))
        .unwrap_or_else(|| panic!("no SRV row:\n{text}"));
    assert!(srv.contains("wlan0"), "{srv}");
    assert!(!srv.contains("eth0"), "a partial ask names its part: {srv}");
    let ptr = text
        .lines()
        .find(|l| l.contains("PTR") && l.contains("_http._tcp.local") && !l.contains("Test"))
        .unwrap_or_else(|| panic!("no PTR row:\n{text}"));
    assert!(
        ptr.contains("eth0,wlan0"),
        "a browse asks the whole usable set: {ptr}"
    );
}

#[test]
fn an_interface_startup_s_due_names_its_iface() {
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 7200);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert_eq!(srv_view(&app).continuous_ifaces, vec!["wlan0".to_string()]);
}

#[test]
fn the_overlay_shows_long_iface_names_in_full() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["enp12s0", "wlp13s0"]);
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &on_iface(srv_record(120), "enp12s0", 2));
    app.send_queries();
    every_stream_due(&mut app);
    app.send_queries();
    app.evict_expired();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines()
            .any(|l| l.contains("SRV") && l.contains("wlp13s0")),
        "the long interface name in full:\n{text}"
    );
}

// --- #520: DUE speaks RFC 6762 §5.2's words, #548's among them ---

#[test]
fn overlay_sections_read_continuous_and_cache_refresh_never_browse_or_maintenance() {
    let (mut app, _rx) = srv_on_eth0(&["eth0"], 120);
    every_stream_due(&mut app);
    app.send_queries();
    // Age the SRV into its maintenance window: cache maintenance owns its DUE.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    app.evict_expired();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    // The timer words are section headers now (#548): cache refresh is
    // the display name of cache maintenance.
    assert!(
        text.lines().any(|l| l.contains("cache refresh")),
        "cache refresh section:\n{text}"
    );
    assert!(
        text.lines().any(|l| l.contains("continuous")),
        "continuous section:\n{text}"
    );
    let srv = text
        .lines()
        .find(|l| l.contains("SRV") && l.contains("Test._http._tcp.local"))
        .unwrap_or_else(|| panic!("no SRV row:\n{text}"));
    assert!(srv.contains("1/4"), "attempt cell: {srv}");
    assert!(
        !text.contains(" maintenance "),
        "the jargon word stays out of the overlay:\n{text}"
    );
    assert!(
        !text.contains(" browse"),
        "the pre-#520 label never returns"
    );
}
