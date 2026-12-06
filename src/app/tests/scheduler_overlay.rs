// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #548: the scheduler overlay — every interest with the schedule that
//! asks it, one key away, and the Questions pane keeps only who asked
//! when (DUE moved here).

use super::per_iface::pin_ifaces;
use super::*;
use crossterm::event::KeyModifiers;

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

/// The base fixture plus a second service type, so the overlay's list
/// outgrows a short terminal: #550 removed the address rows that used
/// to fill the continuous section.
fn scrollable_overlay_app() -> App {
    let mut app = scheduler_app(&["eth0"], 120);
    ingest(
        &mut app,
        &raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "P._ipp._tcp.local.",
            4500,
        ),
    );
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
        !closed.iter().any(|l| l.contains(" Scheduler")),
        "overlay closed by default"
    );
    press(&mut app, KeyCode::Char('s'));
    let open = screen(&app, 120, 40);
    assert!(
        open.iter()
            .any(|l| l.contains(" Scheduler") && l.contains("(s/Esc close")),
        "overlay title shown"
    );
    assert!(
        open.iter()
            .any(|l| l.contains("TYPE") && l.contains("QUESTION") && l.contains("DUE")),
        "column header shown"
    );
    press(&mut app, KeyCode::Esc);
    let closed = screen(&app, 120, 40);
    assert!(
        !closed.iter().any(|l| l.contains(" Scheduler")),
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
    // A passive browser projects no cache maintenance either.
    assert_eq!(
        app.next_maintenance_due(&("x.local".to_string(), rtype::A)),
        None
    );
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
    assert!(srv.qu_ifaces.is_empty(), "an SRV startup asks QM");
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
    assert_eq!(srv.timer, "cache refresh");
    assert_eq!(srv.attempt, "1/4");
    // Rendered in the overlay, under its own section header.
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines()
            .any(|l| l.contains("SRV") && l.contains("Test._http._tcp.local") && l.contains("1/4")),
        "no SRV cache-refresh row:\n{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("cache refresh") && !l.contains("SRV")),
        "the section header carries the word:\n{text}"
    );
    assert!(
        !text.contains(" maintenance "),
        "the old jargon word is gone:\n{text}"
    );
}

#[test]
fn never_scheduled_interests_are_left_out_entirely() {
    let mut app = scheduler_app(&["eth0"], 120);
    // A foreign question for a name nobody owns: provenance records it,
    // but it was never scheduled, so the plan has nothing to say about
    // it (#548) — it stays in the sightings and the dump, not here.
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
    assert!(
        !rows
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case("gone._http._tcp.local.")),
        "never scheduled stays out:\n{:?}",
        rows.iter().map(|r| r.name.clone()).collect::<Vec<_>>()
    );
    // The lapsed one closes the list under its own section.
    let lapsed = rows
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case("dropped._ipp._tcp.local."))
        .expect("lapsed interest listed");
    assert_eq!(lapsed.timer, "expired");
    assert_eq!(
        rows.last().map(|r| r.name.trim_end_matches('.')),
        Some("dropped._ipp._tcp.local")
    );
    // Scheduled interests come first, soonest on top.
    assert!(rows
        .iter()
        .take(rows.len() - 1)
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
    assert!(
        ptr.qu_ifaces.contains(&"wlan0".to_string()),
        "browse startup asks QU on its interface"
    );
    // The enumeration startup asks QU as well; the SRV startup doesn't.
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert!(
        enum_.qu_ifaces.contains(&"wlan0".to_string()),
        "enumeration startup asks QU on its interface"
    );
    let srv = row(&app, "Test._http._tcp.local", rtype::SRV);
    assert!(srv.qu_ifaces.is_empty(), "SRV startup asks QM");
    // Rendered: the QU next send rides the row that names its interface.
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines().any(|l| l.contains("wlan0(QU)")),
        "the QU mark rendered:\n{text}"
    );
}

#[test]
fn section_headers_carry_their_row_counts_and_the_title_the_hold() {
    // The counts sit on the sections they describe, matching the rows
    // listed under each — never the internal maps' sizes, which count
    // machinery an answered network keeps around silently.
    let mut app = scheduler_app(&["eth0"], 120);
    // The SRV into its cache-refresh window on the one interface it
    // answers, so both sections exist.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    let rows = app.scheduler_rows();
    let count_of = |t: &str| rows.iter().filter(|r| r.timer == t).count();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines()
            .any(|l| l.contains(&format!("continuous ({})", count_of("continuous")))),
        "the continuous section names its rows:\n{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains(&format!("cache refresh ({})", count_of("cache refresh")))),
        "the cache-refresh section names its rows:\n{text}"
    );
    // The transmit hold is the title's own.
    app.query_tx.transmit().pin(false, false);
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines()
            .any(|l| l.contains(" Scheduler") && l.contains("transmit hold")),
        "hold named in the title:\n{text}"
    );
}

/// The overlay's line count: one row per interest plus one section
/// header per timer word.
fn overlay_lines(app: &App) -> usize {
    let rows = app.scheduler_rows();
    let mut words: Vec<&str> = Vec::new();
    for r in &rows {
        if !words.contains(&r.timer.as_str()) {
            words.push(r.timer.as_str());
        }
    }
    rows.len() + words.len()
}

#[test]
fn overlay_scroll_keys_stay_clamped() {
    let mut app = scrollable_overlay_app();
    press(&mut app, KeyCode::Char('s'));
    // Past the end on a short terminal: clamped at render time so the
    // last line lands on the last viewport row.
    press(&mut app, KeyCode::End);
    screen(&app, 160, 12);
    let total = overlay_lines(&app);
    let viewport = app.layout.scheduler_viewport.get();
    let offset = app.layout.scheduler_scroll.get();
    assert!(
        offset + viewport >= total,
        "offset {offset} reaches the end of {total} lines"
    );
    assert!(offset > 0, "a short terminal really scrolls");
    // Home jumps back to the top.
    press(&mut app, KeyCode::Home);
    screen(&app, 160, 12);
    assert_eq!(app.layout.scheduler_scroll.get(), 0);
}

#[test]
fn the_title_shows_where_the_viewport_sits_when_it_scrolls() {
    let mut app = scrollable_overlay_app();
    press(&mut app, KeyCode::Char('s'));
    // Tall enough to fit: no indicator.
    let fits = screen(&app, 160, 40).join("\n");
    assert!(
        !fits.lines().any(|l| l.contains(" of ")),
        "no indicator when the list fits:\n{fits}"
    );
    // A short terminal scrolls, and the title names the visible slice.
    let scrolled = screen(&app, 160, 12).join("\n");
    let title = |text: &str| {
        text.lines()
            .find(|l| l.contains(" Scheduler"))
            .unwrap_or_else(|| panic!("no title:\n{text}"))
            .to_string()
    };
    let total = overlay_lines(&app);
    let viewport = app.layout.scheduler_viewport.get();
    assert!(
        title(&scrolled).contains(&format!("1-{viewport} of {total}")),
        "indicator at the top:\n{}",
        title(&scrolled)
    );
    // The end of the list lands on the last line.
    press(&mut app, KeyCode::End);
    let end = screen(&app, 160, 12).join("\n");
    assert!(
        title(&end).contains(&format!("{}-{total} of {total}", total - viewport + 1)),
        "indicator at the end:\n{}",
        title(&end)
    );
}

#[test]
fn the_overlay_spells_out_the_interfaces_it_asks() {
    // "ATTEMPT 2/4" said nothing (and clipped to "ATTEM"); the columns
    // now read as what they count. A send on every interface names the
    // whole usable set, and the title anchors it, so a partial row
    // reads as partial against it.
    let mut app = scheduler_app(&["eth0", "wlan0"], 120);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines().any(|l| l.contains("MISSED")),
        "the misses column says what it counts:\n{text}"
    );
    assert!(!text.contains("ATTEM"), "no clipped header:\n{text}");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(
        title.contains("on eth0,wlan0"),
        "the title names the stage:\n{title}"
    );
    // A shared browse asks the whole set, said in full.
    let ptr = text
        .lines()
        .find(|l| l.contains("PTR") && l.contains("_http._tcp.local") && !l.contains("Test"))
        .unwrap_or_else(|| panic!("no PTR row:\n{text}"));
    assert!(
        ptr.contains("eth0,wlan0"),
        "a browse asks every usable interface:\n{ptr}"
    );
    // The SRV still discovering on one of them names just that one.
    let srv = text
        .lines()
        .find(|l| l.contains("SRV") && l.contains("Test._http._tcp.local"))
        .unwrap_or_else(|| panic!("no SRV row:\n{text}"));
    assert!(srv.contains("wlan0"), "{srv}");
    assert!(
        !srv.contains("eth0"),
        "a partial ask names its part:\n{srv}"
    );
}

#[test]
fn narrow_terminals_keep_the_fixed_columns_inside() {
    // The question column shrinks to what is left after the fixed
    // columns, so they and the border stay inside the popup.
    let mut app = scheduler_app(&["eth0", "wlan0"], 120);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 60, 20).join("\n");
    // The question column shrinks (its header may clip with it); the
    // fixed columns and the border stay inside the popup.
    let header = text
        .lines()
        .find(|l| l.contains("TYPE") && l.contains("MISSED"))
        .unwrap_or_else(|| panic!("no header line:\n{text}"));
    assert!(header.contains("DUE"), "{header}");
    assert!(header.contains("IFACES"), "{header}");
}

#[test]
fn wide_utf8_names_pan_to_their_end() {
    // The pan limit measures display cells on what remains: a name of
    // wide characters stays pannable to its end, and stops at the
    // longest tail that fits rather than skipping into its ASCII end. The key also never
    // saw a poll, so the row's candidates come from the computing
    // fallback.
    let mut app = scheduler_app(&["eth0"], 120);
    let qname = format!("{}._zzz._tcp.local", "日本語".repeat(30));
    app.scheduler.continuous_mut().insert(
        (qname.to_ascii_lowercase(), rtype::PTR),
        ContinuousQuery {
            next_due: Instant::now() + Duration::from_secs(4),
            interval: Duration::from_secs(1),
            qname,
        },
    );
    app.layout.scheduler_hscroll.set(usize::MAX);
    // `s` resets the pan on open, so pan after opening.
    press(&mut app, KeyCode::Char('s'));
    app.layout.scheduler_hscroll.set(usize::MAX);
    let text = screen(&app, 160, 40).join("\n");
    // At the limit the head has panned away, the name's end is in view,
    // and the wide characters that still fit stay shown.
    assert!(
        app.layout.scheduler_hscroll.get() > 0,
        "the head has panned"
    );
    let row = text
        .lines()
        .find(|l| l.contains("PTR") && l.contains("._zzz._tcp.local."))
        .unwrap_or_else(|| panic!("no panned wide-name row:\n{text}"));
    assert!(row.contains('語'), "the fitting wide tail stays:\n{row}");
}

#[test]
fn the_overlay_s_keys_scroll_page_and_pan() {
    let mut app = scrollable_overlay_app();
    press(&mut app, KeyCode::Char('s'));
    // Vertical: j/k scroll, b/f/Space page, Home/End jump.
    press(&mut app, KeyCode::Char('j'));
    let after_j = app.layout.scheduler_scroll.get();
    assert!(after_j >= 1, "j scrolls");
    press(&mut app, KeyCode::Char('k'));
    assert!(
        app.layout.scheduler_scroll.get() < after_j,
        "k scrolls back"
    );
    press(&mut app, KeyCode::PageUp);
    assert!(
        app.layout.scheduler_scroll.get() < after_j,
        "PageUp pages back"
    );
    press(&mut app, KeyCode::Char('b'));
    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::Char('f'));
    press(&mut app, KeyCode::Char(' '));
    // Panning: h/l nudge, Ctrl jumps ten, `0` resets.
    press(&mut app, KeyCode::Char('l'));
    let pan = app.layout.scheduler_hscroll.get();
    assert!(pan >= 1, "l pans");
    press(&mut app, KeyCode::Char('h'));
    press_with(&mut app, KeyCode::Right, KeyModifiers::CONTROL);
    press_with(&mut app, KeyCode::Left, KeyModifiers::CONTROL);
    press(&mut app, KeyCode::Char('0'));
    assert_eq!(app.layout.scheduler_hscroll.get(), 0, "0 resets the pan");
    // Unknown keys reach the overlay's catch-all and do nothing.
    press(&mut app, KeyCode::Char('x'));
    assert!(app.running, "still running");
    // q quits from the overlay, as from the diagnostics one.
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.running, "q quits from the overlay");
}

#[test]
fn the_wheel_scrolls_and_pans_the_open_overlay() {
    let mut app = scrollable_overlay_app();
    press(&mut app, KeyCode::Char('s'));
    app.mouse_wheel(1);
    assert!(app.layout.scheduler_scroll.get() >= 1, "the wheel scrolls");
    app.mouse_wheel(-1);
    app.mouse_hwheel(2);
    assert!(
        app.layout.scheduler_hscroll.get() >= 1,
        "the side wheel pans"
    );
    app.mouse_hwheel(-1);
}

#[test]
fn a_host_without_usable_interfaces_names_no_stage() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &[]);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 120, 40).join("\n");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(!title.contains(" on "), "no stage to name:\n{title}");
}

#[test]
fn a_held_address_row_shows_under_cache_refresh() {
    // #550 left held addresses out of every map the row union reads;
    // their 80%-TTL projection is their first sign of life in the
    // overlay.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    let mut a = raw_record("test.local.", rtype::A, "A", "192.168.1.10", 120);
    a.flush_bit = true;
    ingest(&mut app, &a);
    let row = row(&app, "test.local", rtype::A);
    assert_eq!(row.timer, "cache refresh");
    let due = row.due_in_secs.expect("the 80% projection");
    assert!(due <= 96, "due in {due}s");
}

#[test]
fn a_denied_by_all_family_still_projects_its_refresh() {
    // `update_maintenance` refreshes a family every service denies (it
    // walks maintained hosts' rows with no denial filter); the
    // projection must predict what the scan actually sends.
    let mut app = knulp_app();
    app.ingest_event(&packet(vec![
        srv_on_knulp(DACP),
        srv_on_knulp(SMB),
        raw_record("knulp.local.", rtype::NSEC, "NSEC", "knulp.local. A", 120),
    ]));
    let aaaa = row(&app, "knulp.local", rtype::AAAA);
    assert_eq!(aaaa.timer, "cache refresh");
    assert!(aaaa.due_in_secs.is_some(), "the scan still refreshes it");
}

#[test]
fn the_startup_enumeration_s_first_send_is_marked_qu() {
    // The startup batch is the one QU base send (RFC 6762 §5.4): before
    // it goes out, the enumeration's next tick says QU.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    app.poll_continuous();
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert_eq!(enum_.timer, "continuous");
    assert!(!enum_.qu_ifaces.is_empty(), "the startup batch asks QU");
    // Once it has gone out, the next ask is QM.
    every_stream_due(&mut app);
    app.send_queries();
    assert!(
        row(&app, ENUM_SERVICE, rtype::PTR).qu_ifaces.is_empty(),
        "QM afterwards"
    );
}

#[test]
fn a_mixed_tick_marks_only_the_startup_s_interface_qu() {
    // A QM base tick due beside a QU startup: the row names both
    // interfaces, but the mark rides only the startup's own name.
    let mut app = scheduler_app(&["eth0"], 7200);
    every_stream_due(&mut app);
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    // The continuous tick and the wlan0 startup both due at the same
    // instant: two `Instant::now()` reads differ, so set both from one.
    let now = Instant::now() - Duration::from_millis(1);
    for ((k, _), ls) in app.scheduler.interface_startups_mut().iter_mut() {
        if k.1 == rtype::PTR {
            ls.next_due = now;
        }
    }
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
    let ptr = row(&app, "_http._tcp.local", rtype::PTR);
    assert!(
        ptr.ifaces.is_empty(),
        "the QM tick's eth0 and the startup's wlan0 cover every usable \
         interface, so the row asks everywhere: {:?}",
        ptr.ifaces
    );
    assert_eq!(
        ptr.qu_ifaces,
        vec!["wlan0".to_string()],
        "only the startup's interface is QU"
    );
    // Rendered: both interfaces named, the mark on the startup's own.
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines()
            .any(|l| l.contains("eth0,wlan0(QU)") && l.contains("_http._tcp.local")),
        "the mixed row names both and marks one:\n{text}"
    );
}

#[test]
fn pointer_motion_does_not_glow_behind_the_open_overlay() {
    let mut app = scrollable_overlay_app();
    screen(&app, 160, 40);
    let (col, row) = seam_grab_cell(&app, DragMode::Vertical);
    press(&mut app, KeyCode::Char('s'));
    app.mouse_moved(col, row);
    assert_eq!(
        app.view_state.hover.get(),
        DragMode::None,
        "no glow behind the overlay"
    );
    // Closing it finds no stale glow either.
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view_state.hover.get(), DragMode::None);
}

#[test]
fn wire_case_variants_of_one_interest_fold_to_earliest_and_highest() {
    // If the maintenance summary ever holds wire-case variants of one
    // interest, the pass index folds them deterministically: earliest
    // due, highest attempts — not whichever iterates last.
    let mut app = scheduler_app(&["eth0"], 120);
    let now = Instant::now();
    app.scheduler.maintenance_mut().insert(
        ("Test._http._tcp.local".to_string(), rtype::SRV),
        (now + Duration::from_secs(50), 1),
    );
    app.scheduler.maintenance_mut().insert(
        ("test._http._tcp.local".to_string(), rtype::SRV),
        (now + Duration::from_secs(10), 2),
    );
    let srv = row(&app, "Test._http._tcp.local", rtype::SRV);
    assert_eq!(srv.attempt, "2/4", "highest attempts win");
    let due = srv.due_in_secs.expect("pending maintenance");
    assert!(due <= 10, "earliest due wins: {due}");
}

#[test]
fn a_wide_name_never_pans_to_blank() {
    // The pan skips characters while the cell counts display cells: on a
    // narrow popup it stops at the longest tail that fits, never past the
    // name's end into a blank cell.
    let mut app = scheduler_app(&["eth0"], 120);
    let qname = format!("{}._zzz._tcp.local", "日本語".repeat(30));
    app.scheduler.continuous_mut().insert(
        (qname.to_ascii_lowercase(), rtype::PTR),
        ContinuousQuery {
            next_due: Instant::now() + Duration::from_secs(4),
            interval: Duration::from_secs(1),
            qname: qname.clone(),
        },
    );
    press(&mut app, KeyCode::Char('s'));
    app.layout.scheduler_hscroll.set(usize::MAX);
    let text = screen(&app, 60, 20).join("\n");
    // The row name carries the root dot; the pan stops well short of it.
    assert!(
        app.layout.scheduler_hscroll.get() < qname.chars().count(),
        "stops before the last character"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("PTR") && l.contains("zzz._tcp.local.")),
        "the name's end stays in view:\n{text}"
    );
}

#[test]
fn panning_reaches_a_clipped_interface_list() {
    // A docker host has more bridges than the third-width cap shows, while
    // its question names all fit. The pan falls through to the IFACES list
    // once the names are at their end, so `h/l` is never a dead key.
    let bridges = [
        "br-0123456789ab",
        "br-abcdefabcdef",
        "br-111111111111",
        "br-222222222222",
        "br-333333333333",
    ];
    let mut app = scheduler_app(&bridges, 4500);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 100, 40).join("\n");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(
        title.contains("h/l ↔"),
        "the clipped list can pan:\n{title}"
    );
    let row = text
        .lines()
        .find(|l| l.contains("PTR") && l.contains("_http._tcp.local"))
        .unwrap_or_else(|| panic!("no PTR row:\n{text}"));
    assert!(
        row.contains("br-0123456789ab"),
        "the first interface shows:\n{row}"
    );
    assert!(
        !row.contains("br-abcdefabcdef"),
        "the cap clips the tail:\n{row}"
    );
    for _ in 0..200 {
        press(&mut app, KeyCode::Char('l'));
    }
    let text = screen(&app, 100, 40).join("\n");
    let row = text
        .lines()
        .find(|l| l.contains("PTR") && l.contains("_http._tcp.local"))
        .unwrap_or_else(|| panic!("no PTR row:\n{text}"));
    assert!(
        row.contains("br-abcdefabcdef"),
        "the tail pans into view:\n{row}"
    );
    assert!(
        !row.contains("br-0123456789ab"),
        "the head panned away:\n{row}"
    );
}

#[test]
fn a_plan_that_fits_advertises_no_pan() {
    // Nothing clips: the title must not promise a pan that cannot move
    // (#552 review).
    let mut app = scheduler_app(&["eth0"], 120);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(title.contains("(s/Esc close"), "{title}");
    assert!(!title.contains("h/l"), "no pan to promise:\n{title}");
}

#[test]
fn an_open_overlay_drops_the_pane_hints_from_the_header() {
    // Tab, j/k and Enter would name moves an overlay never makes; `q`,
    // `d` and `s` still work from it, so their hints stay.
    let mut app = scheduler_app(&["eth0"], 120);
    let closed = screen(&app, 160, 40).join("\n");
    let header = closed
        .lines()
        .find(|l| l.contains(" mex "))
        .unwrap_or_else(|| panic!("no header:\n{closed}"));
    assert!(header.contains("[tab] pane"), "{header}");
    assert!(header.contains("[enter] fold"), "{header}");
    press(&mut app, KeyCode::Char('s'));
    let open = screen(&app, 160, 40).join("\n");
    let header = open
        .lines()
        .find(|l| l.contains(" mex "))
        .unwrap_or_else(|| panic!("no header:\n{open}"));
    assert!(header.contains("[q] quit"), "{header}");
    assert!(header.contains("[d] diagnostics"), "{header}");
    assert!(header.contains("[s] scheduler"), "{header}");
    for stale in ["[tab] pane", "[j/k] move", "[enter] fold", "[*] all"] {
        assert!(!header.contains(stale), "{stale} while open:\n{header}");
    }
    // The overlay title carries the keys the header dropped.
    let title = open
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{open}"));
    assert!(title.contains("s/Esc close"), "{title}");
}

#[test]
fn a_many_interface_host_abbreviates_the_stage() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["a0", "b1", "c2", "d3", "e4"]);
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 120, 40).join("\n");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(
        title.contains("on a0,b1 +3"),
        "the stage abbreviates:\n{title}"
    );
}

#[test]
fn a_transmit_hold_resume_remarks_the_startup_qu() {
    // After a hold resumes, discovery restarts with the startup
    // schedule and a QU batch (RFC 6762 §5.4): the interest view must
    // mark that send QU again, so the flag starts over with it.
    let mut app = scheduler_app(&["eth0"], 120);
    every_stream_due(&mut app);
    app.send_queries();
    assert!(
        row(&app, ENUM_SERVICE, rtype::PTR).qu_ifaces.is_empty(),
        "the first batch went out: QM afterwards"
    );
    // The hold, then the resume.
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    app.query_tx.transmit().pin(true, false);
    app.send_queries();
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert!(
        !enum_.qu_ifaces.is_empty(),
        "the restarted batch asks QU again"
    );
}

#[test]
fn rows_due_within_one_second_order_by_their_exact_deadlines() {
    // The whole-second display value ties them; the real instants must
    // not.
    let mut app = scheduler_app(&["eth0"], 120);
    let now = Instant::now();
    let soon = now + Duration::from_millis(100);
    let later = now + Duration::from_millis(900);
    for (name, due) in [("_b._x._tcp.local", soon), ("_a._x._tcp.local", later)] {
        app.scheduler.continuous_mut().insert(
            (name.to_string(), rtype::PTR),
            ContinuousQuery {
                next_due: due,
                interval: Duration::from_secs(1),
                qname: name.to_string(),
            },
        );
    }
    let rows = app.scheduler_rows();
    let at = |name: &str| {
        rows.iter()
            .position(|r| r.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("no {name} row"))
    };
    assert!(
        at("_b._x._tcp.local.") < at("_a._x._tcp.local."),
        "the sooner deadline sits on top despite the name order"
    );
}

#[test]
fn a_three_line_terminal_reports_no_range() {
    // No body rows fit, so there is no valid `1-0 of N` to report.
    let mut app = scrollable_overlay_app();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 60, 3).join("\n");
    let title = text
        .lines()
        .find(|l| l.contains(" Scheduler"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(
        !title.contains(" of "),
        "no invalid range on a zero viewport:\n{title}"
    );
}

#[test]
fn a_transmit_hold_lists_continuous_interests_as_paused() {
    // The hold names itself in the title; the rows it stops keep their
    // continuous interest as `paused` with no due, instead of claiming
    // the demand expired.
    let mut app = scheduler_app(&["eth0"], 120);
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    let rows = app.scheduler_rows();
    assert!(
        !rows.iter().any(|r| r.timer == "expired"),
        "a hold lapses nothing: {:?}",
        rows.iter().map(|r| (&r.name, &r.timer)).collect::<Vec<_>>()
    );
    let enum_ = row(&app, ENUM_SERVICE, rtype::PTR);
    assert_eq!(enum_.timer, "paused");
    assert!(enum_.due_in_secs.is_none());
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines().any(|l| l.contains("paused (")),
        "no paused section:\n{text}"
    );
    // Sending resumes: the interest is a continuous query again.
    app.query_tx.transmit().pin(true, false);
    app.send_queries();
    assert_eq!(row(&app, ENUM_SERVICE, rtype::PTR).timer, "continuous");
}

#[test]
fn an_empty_plan_says_so() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 120, 40).join("\n");
    assert!(text.contains("No interests yet"), "{text}");
}

#[test]
fn lapsed_rows_render_under_their_own_section() {
    let mut app = scheduler_app(&["eth0"], 120);
    // Two lapsed interests: we transmitted for each once, and no
    // schedule exists. Nothing is due, so their cells read as blank.
    app.note_query(
        "a._old._tcp.local",
        rtype::PTR,
        crate::app::OwnQuery::Transmitted,
        Instant::now() - Duration::from_secs(600),
    );
    app.note_query(
        "b._old._tcp.local",
        rtype::PTR,
        crate::app::OwnQuery::Transmitted,
        Instant::now() - Duration::from_secs(900),
    );
    press(&mut app, KeyCode::Char('s'));
    let text = screen(&app, 160, 40).join("\n");
    assert!(
        text.lines().any(|l| l.contains("expired")),
        "the lapsed section:\n{text}"
    );
    let at = |name: &str| {
        text.lines()
            .position(|l| l.contains(name))
            .unwrap_or_else(|| panic!("no {name} row:\n{text}"))
    };
    let (a, b) = (at("a._old._tcp.local"), at("b._old._tcp.local"));
    assert!(a < b, "newest lapsed first");
    assert!(
        text.lines().nth(a).is_some_and(|l| l.contains("—")),
        "nothing asks:\n{}",
        text.lines().nth(a).unwrap()
    );
}

#[test]
fn the_questions_pane_keeps_four_columns_and_uses_the_freed_width() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    // A question row with a name long enough that the DUE column's
    // width (8 here, up to 40 with interfaces named) used to squeeze it
    // out of the QUESTION cell, and one whose type label no code maps
    // to (`TYPEnn` all round-trip, so nothing real gets here): the pane
    // renders whatever it holds, with a blank LAST rather than a panic.
    let long = format!("{}.local.", "a".repeat(29));
    app.services[0].questions = vec![
        (
            long.clone(),
            "SRV".to_string(),
            remote_source(),
            Instant::now(),
            Vec::new(),
        ),
        (
            "opaque.local.".to_string(),
            "?".to_string(),
            remote_source(),
            Instant::now(),
            Vec::new(),
        ),
    ];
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
    let opaque = text
        .lines()
        .map(|l| l.trim_matches('│'))
        .find(|l| l.starts_with("?"))
        .unwrap_or_else(|| panic!("no opaque row:\n{text}"))
        .to_string();
    assert!(opaque.contains("—"), "a blank LAST, not a panic: {opaque}");
}
