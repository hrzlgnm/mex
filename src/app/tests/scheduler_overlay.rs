// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #548: the scheduler overlay — every interest with the schedule that
//! asks it, one key away, and the Questions pane keeps only who asked
//! when (DUE moved here).

use super::per_iface::pin_ifaces;
use super::*;

/// An app with the SRV of `Test._http._tcp.local` seen on `eth0` (so
/// its host answers there), its PTR on an unknown interface, discovery
/// started, and the first send gone out.
fn scheduler_app(ifaces: &[&str], ttl: u32) -> App {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, ifaces);
    ingest(&mut app, &ptr_record(ttl));
    ingest(&mut app, &on_iface(srv_record(ttl), "eth0", 2));
    app.send_queries();
    app
}

/// Make every continuous query, at the steady state or not, due now.
fn every_stream_due(app: &mut App) {
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
}

/// The overlay row for one interest, by ASCII-folded name and type.
fn row(app: &App, name: &str, rtype: u16) -> SchedulerRow {
    app.scheduler_rows()
        .into_iter()
        .find(|r| {
            r.name.trim_end_matches('.').eq_ignore_ascii_case(name)
                && r.rtype_str == browse::rtype_label(rtype)
        })
        .unwrap_or_else(|| panic!("no {name} row"))
}

#[test]
fn s_opens_the_overlay_and_esc_closes_it() {
    let mut app = scheduler_app(&["eth0"], 120);
    let closed = screen(&app, 120, 40);
    assert!(
        !closed.iter().any(|l| l.contains(" Scheduler: ")),
        "overlay closed by default"
    );
    press(&mut app, KeyCode::Char('s'));
    let open = screen(&app, 120, 40);
    assert!(
        open.iter()
            .any(|l| l.contains(" Scheduler: ") && l.contains("(s/Esc close")),
        "overlay title shown"
    );
    assert!(
        open.iter()
            .any(|l| l.contains("TYPE") && l.contains("TIMER")),
        "column header shown"
    );
    press(&mut app, KeyCode::Esc);
    let closed = screen(&app, 120, 40);
    assert!(
        !closed.iter().any(|l| l.contains(" Scheduler: ")),
        "overlay closed"
    );
}

#[test]
fn opening_one_overlay_closes_the_other() {
    let mut app = scheduler_app(&["eth0"], 120);
    // Diagnostics first, then the scheduler takes over.
    press(&mut app, KeyCode::Char('d'));
    assert!(app.view_state.show_diagnostics);
    press(&mut app, KeyCode::Char('s'));
    assert!(app.view_state.show_scheduler);
    assert!(!app.view_state.show_diagnostics);
    // And back: the scheduler hands input to the diagnostics overlay.
    press(&mut app, KeyCode::Char('d'));
    assert!(app.view_state.show_diagnostics);
    assert!(!app.view_state.show_scheduler);
}

#[test]
fn s_does_nothing_in_passive_mode() {
    let mut app = App::new_with(true, None).unwrap();
    press(&mut app, KeyCode::Char('s'));
    assert!(!app.view_state.show_scheduler, "nothing scheduled");
    // The key falls through: the diagnostics overlay still opens, and
    // `s` there neither replaces nor closes it.
    press(&mut app, KeyCode::Char('d'));
    press(&mut app, KeyCode::Char('s'));
    assert!(app.view_state.show_diagnostics, "diagnostics untouched");
    assert!(!app.view_state.show_scheduler, "no scheduler overlay");
}

#[test]
fn s_does_nothing_in_capture_replay() {
    // A capture replay app is passive (#471): nothing is ever scheduled,
    // so `s` does nothing there either.
    let bytes = super::capture::pcap(&[]);
    let replay = crate::capture::start(
        Box::new(std::io::Cursor::new(bytes)),
        "test.pcap".to_string(),
        crate::capture::Options::default(),
    )
    .unwrap();
    let mut app = App::from_capture(replay).unwrap();
    app.replay_to_end();
    press(&mut app, KeyCode::Char('s'));
    assert!(!app.view_state.show_scheduler, "capture app stays bare");
}

#[test]
fn rows_carry_their_schedule_and_partial_ifaces() {
    let app = scheduler_app(&["eth0", "wlan0"], 120);
    // The SRV's interest was seen on eth0 (answered) with its PTR on an
    // unknown interface, so every interface is a candidate (#511) and
    // only wlan0 is left to ask (#510).
    let srv = row(&app, "Test._http._tcp.local", rtype::SRV);
    assert_eq!(srv.timer, "continuous");
    assert!(srv.due_in_secs.is_some(), "SRV due");
    assert_eq!(srv.ifaces, vec!["wlan0".to_string()]);
    assert!(!srv.startup_qu, "an SRV startup asks QM");
    // A shared PTR asks every usable interface: no names.
    let ptr = row(&app, "_http._tcp.local", rtype::PTR);
    assert_eq!(ptr.timer, "continuous");
    assert!(ptr.ifaces.is_empty(), "{:?}", ptr.ifaces);
    // Enumeration is scheduled from the start.
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert_eq!(enum_.timer, "continuous");
}

#[test]
fn a_steady_state_query_shows_its_hourly_due() {
    let mut app = scheduler_app(&["eth0"], 120);
    // The enumeration question at the steady state (RFC 6762 §5.2's
    // one-per-hour cap): no cached answer exists for it in this
    // fixture, so no cache maintenance competes, and the row keeps its
    // hourly due — a settled query reads settled, not stopped.
    let entry = app
        .scheduler
        .continuous_mut()
        .get_mut(&(ENUM_SERVICE.to_ascii_lowercase(), rtype::PTR))
        .expect("enumeration continuous query");
    entry.next_due = Instant::now() + Duration::from_secs(3600);
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert_eq!(enum_.timer, "continuous");
    let secs = enum_.due_in_secs.expect("hourly due");
    assert!((3595..=3600).contains(&secs), "due in {secs}s");
}

#[test]
fn a_maintenance_row_carries_its_attempt_count() {
    let mut app = scheduler_app(&["eth0"], 120);
    // Age the SRV into its maintenance window and spend one attempt.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    let srv = row(&app, "Test._http._tcp.local", rtype::SRV);
    assert_eq!(srv.timer, "maintenance");
    assert_eq!(srv.attempt, "1/4");
    // Rendered in the overlay.
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    let line = text
        .lines()
        .find(|l| l.contains("SRV") && l.contains("maintenance") && l.contains("1/4"))
        .unwrap_or_else(|| panic!("no SRV maintenance row:\n{text}"));
    assert!(line.contains("Test._http._tcp.local"), "{line}");
}

#[test]
fn an_interest_without_a_schedule_sorts_last() {
    let mut app = scheduler_app(&["eth0"], 120);
    // A foreign question for a name nobody owns: provenance records it,
    // no schedule ever does, so DUE stays blank, not "expired" (#509:
    // "expired" is only for a lapsed local demand).
    app.ingest_event(&query_event(
        "gone._http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    ));
    // A lapsed one: we transmitted for it once, but no schedule exists.
    app.note_query(
        "dropped._ipp._tcp.local",
        rtype::PTR,
        crate::app::OwnQuery::Transmitted,
        Instant::now() - Duration::from_secs(600),
    );
    let rows = app.scheduler_rows();
    let unscheduled: Vec<&SchedulerRow> = rows.iter().filter(|r| r.due_in_secs.is_none()).collect();
    assert_eq!(unscheduled.len(), 2, "two interests without a schedule");
    // Unscheduled rows sort by their last event, newest first: the
    // observed one, then the lapsed one.
    assert_eq!(unscheduled[0].timer, "—", "never scheduled");
    assert_eq!(unscheduled[1].timer, "expired", "lapsed local demand");
    assert_eq!(
        rows.last().map(|r| r.name.trim_end_matches('.')),
        Some("dropped._ipp._tcp.local")
    );
    // Scheduled interests come first, soonest on top.
    assert!(rows
        .iter()
        .take(rows.len() - 2)
        .all(|r| r.due_in_secs.is_some()));
}

#[test]
fn an_interface_startup_marks_its_qu_next_send() {
    // eth0 answered the SRV (its own row there); wlan0 becomes usable
    // and starts discovery there with QU first on the enumeration and
    // browse questions (RFC 6762 §5.4, #533).
    let mut app = scheduler_app(&["eth0"], 7200);
    // One real send, so each continuous query's next tick is a second
    // out and the startup (due in 20-120 ms) owns the row.
    every_stream_due(&mut app);
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    let ptr = row(&app, "_http._tcp.local", rtype::PTR);
    assert!(
        ptr.ifaces.contains(&"wlan0".to_string()),
        "{:?}",
        ptr.ifaces
    );
    assert!(ptr.startup_qu, "browse startup asks QU");
    // The enumeration startup asks QU as well; the SRV startup doesn't.
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert!(enum_.startup_qu, "enumeration startup asks QU");
    let srv = row(&app, "Test._http._tcp.local", rtype::SRV);
    assert!(!srv.startup_qu, "SRV startup asks QM");
}

#[test]
fn the_title_counts_interests_and_names_the_transmit_hold() {
    let mut app = scheduler_app(&["eth0", "wlan0"], 120);
    let sum = app.scheduler_summary();
    assert_eq!(sum.continuous, app.scheduler.continuous().len());
    assert_eq!(sum.maintenance_pending, app.scheduler.maintenance().len());
    assert!(!sum.transmit_hold);
    app.query_tx.transmit().pin(false, false);
    let sum = app.scheduler_summary();
    assert!(sum.transmit_hold, "no family can send");
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.contains("transmit hold"),
        "hold named in the title:\n{text}"
    );
    assert!(
        text.lines().any(|l| l.contains("Scheduler: ")),
        "counts in the title:\n{text}"
    );
}

#[test]
fn overlay_scroll_keys_stay_clamped() {
    let mut app = scheduler_app(&["eth0"], 120);
    press(&mut app, KeyCode::Char('s'));
    // Past the end: clamped at render time to the last row.
    press(&mut app, KeyCode::End);
    screen(&app, 160, 20);
    let total = app.scheduler_rows().len();
    let offset = app.layout.scheduler_scroll.get();
    assert!(
        offset + 16 >= total,
        "offset {offset} near the end of {total} rows"
    );
    // Home jumps back to the top.
    press(&mut app, KeyCode::Home);
    screen(&app, 160, 20);
    assert_eq!(app.layout.scheduler_scroll.get(), 0);
}

#[test]
fn the_questions_pane_keeps_four_columns_and_uses_the_freed_width() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    // A question row with a name long enough that the DUE column's
    // width (8 here, up to 40 with interfaces named) used to squeeze it
    // out of the QUESTION cell.
    let long = format!("{}.local.", "a".repeat(29));
    app.services[0].questions = vec![(
        long.clone(),
        "SRV".to_string(),
        remote_source(),
        Instant::now(),
        Vec::new(),
    )];
    let buf = render_to_buffer(&app, 120, 40);
    let text = rect_text(&buf, app.layout.questions_rect.get());
    assert!(text.contains("LAST"), "header shows LAST:\n{text}");
    assert!(!text.contains("DUE"), "DUE column gone (#548):\n{text}");
    assert!(
        text.contains("SOURCE") && text.contains("QUESTION"),
        "headers intact:\n{text}"
    );
    assert!(
        text.contains(long.trim_end_matches('.')),
        "the name keeps DUE's width:\n{text}"
    );
}
