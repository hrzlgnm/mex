// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::app::rusage;

#[test]
fn diagnostics_hosts_exclude_enumeration_group() {
    let app = App::new().unwrap();
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "hosts")
        .expect("hosts row");
    assert_eq!(row.1, "0 (0 gone)");
    let app = two_group_app();
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "hosts")
        .expect("hosts row");
    assert_eq!(row.1, "2 (0 gone)");
}

#[test]
fn diagnostics_queriers_exclude_self() {
    let mut app = two_group_app();
    app.route_own_question("_http._tcp.local.", rtype::PTR, false);
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "questions")
        .expect("questions row");
    assert!(
        row.1.starts_with("1 current (0 queriers)"),
        "got: {}",
        row.1
    );
}

#[test]
fn diagnostics_questions_count_one_shot_queriers() {
    let mut app = two_group_app();
    let stub: std::net::SocketAddr = "192.168.1.9:45678".parse().unwrap();
    app.ingest_event(&query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        vec![],
        stub,
    ));
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "questions")
        .expect("questions row");
    assert!(row.1.contains("(1 queriers, 1 one-shot)"), "got: {}", row.1);
}

/// Other queriers asking the enumeration name count in its own row and
/// in the overall total, distinct by address; our own sends count in
/// neither.
#[test]
fn diagnostics_count_enumeration_queriers() {
    let mut app = App::new().unwrap();
    let enumeration = "_services._dns-sd._udp.local.";
    app.route_own_question(enumeration, rtype::PTR, false);
    for source in ["192.168.1.9:5353", "192.168.1.9:5353", "192.168.1.10:5353"] {
        app.ingest_event(&query_event(
            enumeration,
            rtype::PTR,
            "PTR",
            false,
            vec![],
            source.parse().unwrap(),
        ));
    }
    let rows = app.diagnostics_rows();
    let row = |key: &str| {
        rows.iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("no {key} row: {rows:?}"))
            .1
            .clone()
    };
    let own = row("enum _services._dns-sd._udp.local");
    assert!(own.starts_with("3 Q current (2 queriers)"), "got: {own}");
    let total = row("questions");
    assert!(total.starts_with("3 current (2 queriers)"), "got: {total}");
}

#[test]
fn packet_diagnostics_count_by_type_and_iface() {
    let mut app = App::new().unwrap();
    let mut rec = ptr_record(120);
    rec.iface = "br0".to_string();
    rec.flush_bit = true;
    let ev = browse::Event {
        answers: vec![rec],
        questions: Vec::new(),
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: Some(0),
        received_at: Instant::now(),
        raw_bytes: vec![0u8; 100],
        source: test_source(),
    };
    app.note_packet_diagnostics(&ev);
    assert_eq!(app.diagnostics.records_total, 1);
    assert_eq!(app.diagnostics.records_by_type.get(&rtype::PTR), Some(&1));
    assert_eq!(app.diagnostics.flush_seen, 1);
    assert_eq!(app.diagnostics.bytes_total, 100);
    assert_eq!(app.diagnostics.iface_rx.get("br0"), Some(&1));
    assert_eq!(app.diagnostics.source_rx.get(&test_source()), Some(&1));
    assert!(app.diagnostics.last_packet_at.is_some());
}

#[test]
fn packet_diagnostics_buckets_unmapped_iface_by_index() {
    let mut app = App::new().unwrap();
    let mut rec = ptr_record(120);
    rec.iface = String::new();
    rec.ifindex = 7;
    app.note_packet_diagnostics(&event_for(&rec));
    assert_eq!(app.diagnostics.iface_rx.get("if#7"), Some(&1));
    assert!(
        !app.diagnostics.iface_rx.contains_key(""),
        "no opaque empty bucket"
    );
    assert_eq!(App::iface_key("", 0), "if#0");
    assert_eq!(App::iface_key("br0", 2), "br0");
}

#[test]
fn packet_diagnostics_counts_goodbyes_and_qu() {
    let mut app = App::new().unwrap();
    let ev = browse::Event {
        answers: vec![ptr_record(0)],
        questions: vec![browse::RawRecord {
            name: "_http._tcp.local.".to_string(),
            owner_labels: vec![b"_http".to_vec(), b"_tcp".to_vec(), b"local".to_vec()],
            ptr_target_labels: None,
            rtype: rtype::PTR,
            rtype_str: "PTR".to_string(),
            flush_bit: false,
            qu: true,
            invalid_utf8: false,
            ttl: 0,
            rdata: String::new(),
            wire: Vec::new(),
            source: remote_source(),
            iface: String::new(),
            ifindex: 0,
            dst_is_multicast: true,
            section: browse::RecordSection::Question,
            received_at: Instant::now(),
            trigger: None,
            rdata_digest: None,
            topology_flushed_at: None,
            cache_flushed_at: None,
            poof_flushed_at: None,
        }],
        query_kas: vec![ptr_record(120)],
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: Some(0),
        received_at: Instant::now(),
        raw_bytes: Vec::new(),
        source: remote_source(),
    };
    app.note_packet_diagnostics(&ev);
    assert_eq!(app.diagnostics.goodbyes_seen, 1);
    assert_eq!(app.diagnostics.questions_total, 1);
    assert_eq!(app.diagnostics.qu_questions_seen, 1);
    assert_eq!(app.diagnostics.qm_questions_seen, 0);
    assert_eq!(app.diagnostics.kas_seen, 1);
}

#[test]
fn diagnostics_toggle_and_scroll_keys() {
    use crossterm::event::{KeyEventKind, KeyEventState, KeyModifiers};
    let mut app = App::new().unwrap();
    let key = |code| KeyEvent {
        code,
        modifiers: KeyModifiers::empty(),
        kind: KeyEventKind::Press,
        state: KeyEventState::empty(),
    };
    assert!(!app.view_state.show_diagnostics);
    app.handle_key(&key(KeyCode::Char('d')));
    assert!(app.view_state.show_diagnostics);
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    assert_eq!(app.layout.diagnostics_hscroll.get(), 0);
    app.handle_key(&key(KeyCode::Char('j')));
    assert_eq!(app.layout.diagnostics_scroll.get(), 1);
    app.handle_key(&key(KeyCode::Char('k')));
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    // Uppercase reports the same intent.
    app.handle_key(&key(KeyCode::Char('J')));
    assert_eq!(app.layout.diagnostics_scroll.get(), 1);
    app.handle_key(&key(KeyCode::Char('K')));
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    // Horizontal pan: h/l and arrows move one char, Ctrl jumps ten,
    // `0` jumps back. The key column stays frozen (no vertical move).
    app.handle_key(&key(KeyCode::Char('l')));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 1);
    app.handle_key(&key(KeyCode::Right));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 2);
    app.handle_key(&key(KeyCode::Char('h')));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 1);
    app.handle_key(&key(KeyCode::Left));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 0);
    app.handle_key(&key(KeyCode::Char('h')));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 0);
    let ctrl = |code| KeyEvent {
        code,
        modifiers: KeyModifiers::CONTROL,
        kind: KeyEventKind::Press,
        state: KeyEventState::empty(),
    };
    app.handle_key(&ctrl(KeyCode::Char('l')));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 10);
    app.handle_key(&ctrl(KeyCode::Right));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 20);
    app.handle_key(&key(KeyCode::Char('0')));
    assert_eq!(app.layout.diagnostics_hscroll.get(), 0);
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    app.handle_key(&key(KeyCode::Char('k')));
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    // Tab must not escape the overlay.
    app.handle_key(&key(KeyCode::Tab));
    assert!(app.view_state.show_diagnostics);
    assert_eq!(app.view_state.focus, Focus::Services);
    app.handle_key(&key(KeyCode::Esc));
    assert!(!app.view_state.show_diagnostics);
}

#[test]
fn diagnostics_rows_has_all_sections() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let rows = app.diagnostics_rows();
    // mex's own cost sits between the network sections and the
    // anomalies summary. Nothing measurable — Windows, or a failed
    // rusage read (a supported degrade) — means no section at all,
    // so the expectations follow the live sample instead of
    // assuming it.
    let process = rusage::rows(&rusage::sample());
    let mut headers = vec!["Session", "Discovery", "Queries", "Interfaces"];
    if !process.is_empty() {
        headers.push("Process");
    }
    headers.push("Anomalies");
    let shown: Vec<&str> = rows
        .iter()
        .filter(|(_, v)| v.is_empty())
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(shown, headers);
    assert!(rows.iter().any(|(k, _)| k == "packets"));
    assert!(rows.iter().any(|(k, _)| k == "sent"));
    assert!(rows.iter().any(|(k, _)| k == "usable v4"));
    if !process.is_empty() {
        for key in ["cpu", "memory", "page faults", "ctx switches"] {
            assert!(
                rows.iter().any(|(k, _)| k == key),
                "missing Process row {key}"
            );
        }
    }
}

#[test]
fn diagnostics_service_counters() {
    let mut app = App::new().unwrap();
    assert_eq!(app.diagnostics.services_seen_total, 0);
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert_eq!(app.diagnostics.services_seen_total, 1);
    assert_eq!(app.diagnostics.services_expired_total, 0);
    // A goodbye makes the service gone (#531): kept, and counted once.
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    assert_eq!(app.services.len(), 1);
    assert!(!app.services[0].is_active);
    assert_eq!(app.diagnostics.services_expired_total, 1);
}

#[test]
fn diagnostics_suppression_counter() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let ckey = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        ckey.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(2),
            qname: "_http._tcp.local".to_string(),
        },
    );
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    app.poll_continuous();
    assert_eq!(app.diagnostics.suppressed_continuous, 1);
    assert_eq!(app.diagnostics.q_sent_continuous, 0);
}

#[test]
fn diagnostics_offlink_row_counts_refusals() {
    let app = App::new().unwrap();
    let rows = app.diagnostics_rows();
    let (_, value) = rows
        .iter()
        .find(|(k, _)| k == "refused off-link")
        .expect("refused row");
    assert_eq!(value, "0 total");
    app.drop_stats.note("203.0.113.9:5353".parse().unwrap());
    let rows = app.diagnostics_rows();
    let (_, value) = rows
        .iter()
        .find(|(k, _)| k == "refused off-link")
        .expect("refused row");
    assert!(value.contains("1 total"), "got: {value}");
    assert!(value.contains("203.0.113.9:5353"), "got: {value}");
}

#[test]
fn interface_selection_is_stored_and_shown_in_diagnostics() {
    use std::collections::HashSet;
    let sel = HashSet::from(["br0".to_string()]);
    let app = App::new_with(false, Some(sel)).unwrap();
    let rows = app.diagnostics_rows();
    let (_, value) = rows
        .iter()
        .find(|(k, _)| k == "selected")
        .expect("selected row");
    assert_eq!(value, "br0");
    // No selection: no row, default behavior unchanged.
    let app = App::new().unwrap();
    assert!(app.diagnostics_rows().iter().all(|(k, _)| k != "selected"));
}

#[test]
fn diagnostics_suppression_row_shows_recency() {
    let mut app = App::new().unwrap();
    app.diagnostics.suppressed_continuous = 2;
    app.diagnostics.suppressed_times.push_back(Instant::now());
    app.diagnostics
        .suppressed_times
        .push_back(Instant::now() - Duration::from_secs(120));
    let rows = app.diagnostics_rows();
    let (_, value) = rows
        .iter()
        .find(|(k, _)| k == "suppressed queries")
        .expect("suppression row");
    assert!(value.contains("2 total"), "got: {value}");
    assert!(value.contains("1 last 60s"), "got: {value}");
}

#[test]
fn diagnostics_has_no_flickering_duplicate_question_rows() {
    let mut app = App::new().unwrap();
    // A live duplicate QM question must not sprout short-lived rows:
    // suppression context lives in the counter row (total + last
    // 60s), not in a feed of 2s-lifetime entries.
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    assert_eq!(app.scheduler.duplicate_questions().len(), 1);
    let rows = app.diagnostics_rows();
    assert!(
        rows.iter()
            .all(|(k, _)| !k.starts_with("heard ") && k != "overheard now"),
        "no per-entry overheard rows"
    );
    assert!(
        rows.iter().any(|(k, _)| k == "suppressed queries"),
        "counter row carries the context"
    );
}

#[test]
fn diagnostics_overlay_suppresses_resize_hover() {
    use crossterm::event::{
        KeyCode, KeyEventKind, KeyEventState, KeyModifiers, MouseEvent, MouseEventKind,
    };
    use ratatui::layout::Rect;
    let mut app = App::new().unwrap();
    app.layout.left_rect.set(Rect::new(0, 3, 33, 30));
    app.layout.right_rect.set(Rect::new(33, 3, 67, 30));
    app.layout.answers_rect.set(Rect::new(33, 3, 67, 10));
    app.layout.questions_rect.set(Rect::new(33, 13, 67, 8));
    app.layout.hex_rect.set(Rect::new(33, 21, 67, 12));
    let moved = MouseEvent {
        kind: MouseEventKind::Moved,
        column: 32,
        row: 5,
        modifiers: KeyModifiers::empty(),
    };
    app.handle_mouse(&moved);
    assert_eq!(app.view_state.hover.get(), DragMode::Vertical);
    // Opening the overlay clears resize state...
    let d = KeyEvent {
        code: KeyCode::Char('d'),
        modifiers: KeyModifiers::empty(),
        kind: KeyEventKind::Press,
        state: KeyEventState::empty(),
    };
    app.handle_key(&d);
    assert!(app.view_state.show_diagnostics);
    assert_eq!(app.view_state.drag, DragMode::None);
    assert_eq!(app.view_state.hover.get(), DragMode::None);
    // ...and motion over a seam while open stays inert.
    app.handle_mouse(&moved);
    assert_eq!(app.view_state.hover.get(), DragMode::None);
    app.handle_mouse(&mouse_down(32, 5));
    assert_eq!(app.view_state.drag, DragMode::None);
    // A release while the overlay is open is inert too: no resize
    // state may resurface behind it.
    app.handle_mouse(&mouse_up(32, 5));
    assert_eq!(app.view_state.drag, DragMode::None);
    assert_eq!(
        app.view_state.hover.get(),
        DragMode::None,
        "release behind the overlay must not set the hover glow"
    );
    // Closing restores hover tracking; nothing resurfaces before the
    // next motion event.
    app.handle_key(&d);
    assert!(!app.view_state.show_diagnostics);
    assert_eq!(app.view_state.hover.get(), DragMode::None);
    app.handle_mouse(&moved);
    assert_eq!(app.view_state.hover.get(), DragMode::Vertical);
}

#[test]
fn per_source_counters_stay_bounded_and_keep_the_top_talker() {
    // Spoofed or churning source addresses must not grow the per-source
    // map without bound; the overlay shows only the top talkers.
    let mut m = DiagnosticsCounters::default();
    let busy: SocketAddr = "192.168.1.2:5353".parse().unwrap();
    for _ in 0..50 {
        m.count_source(busy);
    }
    for i in 0..10_000u32 {
        let src = SocketAddr::from(([10, (i >> 16) as u8, (i >> 8) as u8, i as u8], 5353));
        m.count_source(src);
    }
    assert!(m.source_rx.len() <= SOURCE_RX_CAP);
    assert_eq!(m.source_rx.get(&busy), Some(&50));
}

#[test]
fn diagnostics_describe_received_traffic() {
    let mut app = App::new().unwrap();
    assert_eq!(diagnostics_value(&app, "last packet"), "—");
    let on_eth0 = |mut rec: browse::RawRecord| {
        rec.iface = "eth0".to_string();
        rec
    };
    // One response: PTR, SRV (flush bit) and an out-of-scope MX.
    let mut response = packet(vec![
        on_eth0(ptr_record(120)),
        on_eth0(srv_record(120)),
        on_eth0(raw_record("Test.local.", 15, "MX", "10 mx.local.", 120)),
    ]);
    response.raw_bytes = vec![0; 300];
    ingest_packet(&mut app, response);
    // One QM question from the same responder.
    let mut ask = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        vec![],
        test_source(),
    );
    ask.questions[0].iface = "eth0".to_string();
    ingest_packet(&mut app, ask);

    assert!(
        diagnostics_value(&app, "last packet").ends_with(" ago"),
        "a packet arrived"
    );
    assert!(diagnostics_value(&app, "answers ever").ends_with("other 1)"));
    assert!(diagnostics_value(&app, "flush-bit / goodbyes").starts_with("33% flush"));
    assert!(diagnostics_value(&app, "questions").contains("(0 QU / 1 QM)"));
    assert_eq!(diagnostics_value(&app, "rx eth0"), "2");
    assert_eq!(
        diagnostics_value(&app, &format!("talker {}", test_source())),
        "2 pkts"
    );
}

#[test]
fn diagnostics_summarize_discovery_and_maintenance_schedules() {
    let app = App::new_with(true, None).unwrap();
    assert_eq!(
        diagnostics_value(&app, "continuous interests"),
        "0 · next in — · no interests"
    );
    assert_eq!(
        diagnostics_value(&app, "cache refresh"),
        "0 pending · 0 overdue · none unanswered"
    );
    // Enumeration, the type browse and the TXT ask at the 1 s startup
    // interval; the SRV, answered on the one usable interface, is
    // listed by its projected cache refresh instead (#652).
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    let continuous = diagnostics_value(&app, "continuous interests");
    assert!(
        continuous.starts_with("3 · next in ") && continuous.ends_with("ms · 1s×3"),
        "{continuous}"
    );
    assert_eq!(
        diagnostics_value(&app, "cache refresh"),
        "1 pending · 0 overdue · none unanswered"
    );
    // Backed off: buckets by minute and hour, shortest first.
    for (name, rtype, secs) in [
        ("_http._tcp.local", rtype::PTR, 180),
        (ENUM_SERVICE, rtype::PTR, 7200),
    ] {
        let entry = app
            .scheduler
            .continuous_mut()
            .get_mut(&(name.to_ascii_lowercase(), rtype))
            .unwrap_or_else(|| panic!("{name} continuous query"));
        entry.interval = Duration::from_secs(secs);
    }
    let continuous = diagnostics_value(&app, "continuous interests");
    assert!(continuous.ends_with(" · 1s×1 3m×1 1h×1"), "{continuous}");
    // Nothing due within a second: the wait reads as an age.
    // (30 s: before any row's 80%-TTL refresh, so each stays continuous.)
    let later = Instant::now() + Duration::from_secs(30);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = later;
    }
    let continuous = diagnostics_value(&app, "continuous interests");
    assert!(
        continuous.starts_with("3 · next in 29s ·") || continuous.starts_with("3 · next in 30s ·"),
        "{continuous}"
    );
    // Past its 80% point: overdue, no attempt spent yet.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    assert_eq!(
        diagnostics_value(&app, "cache refresh"),
        "1 pending · 1 overdue · none unanswered"
    );
    // Asked once: one attempt spent, the next one pending.
    app.maintain_expiring();
    app.flush_outbox();
    assert_eq!(
        diagnostics_value(&app, "cache refresh"),
        "1 pending · 0 overdue · miss×1:1 ×2:0 ×3:0 ×4:0"
    );
}

#[test]
fn diagnostics_split_current_answers_by_liveness() {
    let mut app = test_service_app();
    assert_eq!(
        diagnostics_value(&app, "answers current"),
        "2 live, 0 expired, 0 goodbye",
        "the fixture's PTR and SRV"
    );
    // The SRV outlives its TTL; the PTR is withdrawn by a goodbye.
    age_srv_rows(&mut app, "Test._http._tcp.local", 121);
    ingest(&mut app, &ptr_record(0));
    assert_eq!(
        diagnostics_value(&app, "answers current"),
        "0 live, 1 expired, 1 goodbye"
    );
}

#[test]
fn diagnostics_overlay_opens_with_d_and_closes_with_esc() {
    use crossterm::event::KeyCode;
    let mut app = two_group_app();
    let closed = screen(&app, 100, 40);
    assert!(!closed.iter().any(|l| l.contains("KEY")));

    press(&mut app, KeyCode::Char('d'));
    let open = screen(&app, 100, 40);
    assert!(
        open.iter().any(|l| l.contains(" Diagnostics (d/Esc close")),
        "overlay title shown"
    );
    assert!(open
        .iter()
        .any(|l| l.contains("KEY") && l.contains("VALUE")));
    assert!(open.iter().any(|l| l.contains("Session")), "first section");
    assert!(shows_row(&open, "hosts", "2"), "live state in the table");

    press(&mut app, KeyCode::Esc);
    let closed = screen(&app, 100, 40);
    assert!(!closed.iter().any(|l| l.contains("KEY")), "Esc closes");
}

#[test]
fn diagnostics_overlay_scrolls_to_the_ends_and_by_pages() {
    use crossterm::event::KeyCode;
    // 20 rows leave the overlay far fewer lines than it has rows.
    let mut app = two_group_app();
    // The popup's lines only: the header above it shows `uptime` too.
    let overlay_lines = |app: &App| screen(app, 100, 20).split_off(3);
    press(&mut app, KeyCode::Char('d'));
    let last_key = app.diagnostics_rows().last().expect("rows").0.clone();
    let first_page = overlay_lines(&app);
    assert!(first_page.iter().any(|l| l.contains("uptime")));
    assert!(!first_page.iter().any(|l| l.contains(&last_key)));

    press(&mut app, KeyCode::End);
    let end = overlay_lines(&app);
    assert!(
        end.iter().any(|l| l.contains(&last_key)),
        "End shows the last row"
    );
    assert!(!end.iter().any(|l| l.contains("uptime")));

    // On the first page, by rows: `uptime`'s value ticks between frames.
    let on_first_page = |lines: &[String]| {
        lines.iter().any(|l| l.contains("uptime")) && !lines.iter().any(|l| l.contains(&last_key))
    };

    press(&mut app, KeyCode::Home);
    assert!(
        on_first_page(&overlay_lines(&app)),
        "Home returns to the top"
    );

    press(&mut app, KeyCode::PageDown);
    let paged = overlay_lines(&app);
    assert!(
        !paged.iter().any(|l| l.contains("uptime")),
        "a page down leaves the first page"
    );
    assert!(
        !paged.iter().any(|l| l.contains(&last_key)),
        "not to the end"
    );
    press(&mut app, KeyCode::PageUp);
    assert!(on_first_page(&overlay_lines(&app)), "a page up comes back");
}

#[test]
fn diagnostics_overlay_pans_to_the_last_cell_of_the_value_column() {
    use crossterm::event::{KeyCode, KeyModifiers};
    let mut app = two_group_app();
    press(&mut app, KeyCode::Char('d'));
    // Far past any value's end (the host's interface list can run to
    // hundreds of characters): the draw clamps to the pan limit.
    for _ in 0..1000 {
        press_with(&mut app, KeyCode::Char('l'), KeyModifiers::CONTROL);
    }
    // Tall enough to show every row, so the widest value is on screen.
    let lines: Vec<Vec<char>> = screen(&app, 40, 200)
        .iter()
        .map(|l| l.chars().collect())
        .collect();
    let top = lines
        .iter()
        .position(|l| l.iter().collect::<String>().contains("Diagnostics"))
        .expect("overlay drawn");
    let right = lines[top]
        .iter()
        .position(|&c| c == '┐')
        .expect("top-right corner");
    // Fully panned, the widest value ends in the column's last cell, just
    // inside the border: no cells left over.
    assert!(
        lines[top + 2..]
            .iter()
            .take_while(|l| l.get(right) == Some(&'│'))
            .any(|l| l[right - 1] != ' '),
        "no value reaches the border:\n{}",
        lines[top..]
            .iter()
            .map(|l| l.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn fully_panned_a_short_diagnostics_value_stays_at_its_end() {
    use crossterm::event::{KeyCode, KeyModifiers};
    let mut app = two_group_app();
    press(&mut app, KeyCode::Char('d'));
    // No packet seen: a one-cell value that never changes under the test.
    let last = diagnostics_value(&app, "last packet");
    assert_eq!(last, "—");
    // Past every value's end: the widest pans on, a short one stops whole.
    for _ in 0..1000 {
        press_with(&mut app, KeyCode::Char('l'), KeyModifiers::CONTROL);
    }
    let lines = screen(&app, 40, 200);
    assert!(
        shows_row(&lines, "last packet", &last),
        "last packet gone:\n{}",
        lines.join("\n")
    );
}

#[test]
fn diagnostics_overlay_pans_long_values_and_resets() {
    use crossterm::event::{KeyCode, KeyModifiers};
    // 40 columns leave values only a few cells; the key column stays put.
    let mut app = two_group_app();
    press(&mut app, KeyCode::Char('d'));
    // Each value stops at its own end (#641): watch one long enough for
    // every step below to move it.
    let value = diagnostics_value(&app, "answers ever");
    assert!(value.chars().count() > 30, "long enough to pan: {value}");
    // `shows_row` skips the gap after the key, so match from the first
    // visible non-blank character.
    let shown_from = |skip: usize| {
        let rest: String = value.chars().skip(skip).collect();
        rest.trim_start().chars().take(4).collect::<String>()
    };
    // The positions compared below must look different on screen.
    assert_ne!(shown_from(0), shown_from(4));
    assert_ne!(shown_from(4), shown_from(5));
    assert_ne!(shown_from(4), shown_from(14));
    assert!(shows_row(
        &screen(&app, 40, 40),
        "answers ever",
        &shown_from(0)
    ));

    for _ in 0..4 {
        press(&mut app, KeyCode::Char('l'));
    }
    press(&mut app, KeyCode::Right);
    assert!(
        shows_row(&screen(&app, 40, 40), "answers ever", &shown_from(5)),
        "five steps right"
    );
    press(&mut app, KeyCode::Char('h'));
    assert!(
        shows_row(&screen(&app, 40, 40), "answers ever", &shown_from(4)),
        "one step back"
    );

    press_with(&mut app, KeyCode::Char('l'), KeyModifiers::CONTROL);
    assert!(
        shows_row(&screen(&app, 40, 40), "answers ever", &shown_from(14)),
        "Ctrl pans ten right"
    );
    press_with(&mut app, KeyCode::Left, KeyModifiers::CONTROL);
    assert!(
        shows_row(&screen(&app, 40, 40), "answers ever", &shown_from(4)),
        "Ctrl pans ten and back"
    );

    press(&mut app, KeyCode::Char('0'));
    assert!(
        shows_row(&screen(&app, 40, 40), "answers ever", &shown_from(0)),
        "0 resets the pan"
    );
}

#[test]
fn diagnostics_list_skipped_and_inactive_interfaces() {
    let mut app = App::new().unwrap();
    app.ifaces_pinned = true;
    app.iface_stats = browse::InterfaceStats {
        skipped: vec!["docker0".into()],
        inactive: vec!["wlan0".into(), "eth1".into()],
        ..Default::default()
    };
    let rows = app.diagnostics_rows();
    let value = rows
        .iter()
        .find(|(k, _)| k == "skipped / inactive")
        .map(|(_, v)| v.as_str())
        .expect("skipped / inactive row");
    assert_eq!(value, "docker0/wlan0, eth1");
}

#[test]
fn diagnostics_fold_receive_counts_past_eight_interfaces() {
    let mut app = App::new().unwrap();
    for i in 0..10u64 {
        app.diagnostics.iface_rx.insert(format!("eth{i}"), 100 - i);
    }
    let rows = app.diagnostics_rows();
    let rx: Vec<&str> = rows
        .iter()
        .filter(|(k, _)| k.starts_with("rx eth"))
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(rx.len(), 8, "{rx:?}");
    let more = rows
        .iter()
        .find(|(k, _)| k == "rx more interfaces")
        .map(|(_, v)| v.as_str());
    assert_eq!(more, Some("+2 more"));
}

/// The leading count of a diagnostics schedule row (`4 · next in …`,
/// `2 pending · …`).
fn leading_count(app: &App, key: &str) -> usize {
    let value = diagnostics_value(app, key);
    value
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{key}: no count in {value:?}"))
}

/// The number of scheduler overlay rows under one timer word.
fn section_len(app: &App, timer: &str) -> usize {
    app.scheduler_rows()
        .iter()
        .filter(|r| r.timer == timer)
        .count()
}

#[test]
fn schedule_counts_match_the_scheduler_overlay_sections() {
    // #652: the SRV in its cache-refresh window, so its continuous
    // query is overtaken by the refresh, and the host's addresses refresh
    // only from a projection (#550). Diagnostics must count what the
    // scheduler overlay lists, not the internal maps.
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    ingest(
        &mut app,
        &on_iface(
            raw_record("test.local.", rtype::A, "A", "192.168.1.9", 120),
            "eth0",
            2,
        ),
    );
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    assert!(section_len(&app, "cache refresh") > 0, "fixture refreshes");
    assert_eq!(
        leading_count(&app, "continuous interests"),
        section_len(&app, "continuous")
    );
    assert_eq!(
        leading_count(&app, "cache refresh"),
        section_len(&app, "cache refresh")
    );
}

#[test]
fn a_transmit_hold_counts_paused_interests_as_the_overlay_lists_them() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    let paused = section_len(&app, "paused");
    assert!(paused > 0, "fixture pauses");
    assert_eq!(
        diagnostics_value(&app, "continuous interests"),
        format!("0 · next in — · {paused} paused")
    );
}

#[test]
fn the_state_dump_counts_the_overlay_sections() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    let count = |app: &App, key: &str| {
        let v = serde_json::to_value(app.state_dump()).unwrap();
        v["diagnostics"][key]
            .as_u64()
            .unwrap_or_else(|| panic!("no {key}"))
    };
    assert_eq!(
        count(&app, "continuous_interests"),
        section_len(&app, "continuous") as u64
    );
    assert_eq!(
        count(&app, "maintenance_pending"),
        section_len(&app, "cache refresh") as u64
    );
    assert_eq!(count(&app, "paused_interests"), 0);
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    assert_eq!(
        count(&app, "paused_interests"),
        section_len(&app, "paused") as u64
    );
}

#[test]
fn a_scheduler_quick_filter_leaves_the_diagnostics_counts_whole() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    let continuous = section_len(&app, "continuous");
    press(&mut app, KeyCode::Char('s'));
    super::quick_filter::filter(&mut app, "test._http");
    assert!(
        section_len(&app, "continuous") < continuous,
        "filter applied"
    );
    assert_eq!(leading_count(&app, "continuous interests"), continuous);
}

#[test]
fn passive_mode_counts_no_schedules() {
    // Nothing sends in passive mode: the overlay lists nothing, and
    // neither does diagnostics, even with continuous interests held.
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert!(app.scheduler_rows().is_empty());
    assert_eq!(leading_count(&app, "continuous interests"), 0);
    assert_eq!(leading_count(&app, "cache refresh"), 0);
}

#[test]
fn a_resume_before_the_next_send_counts_continuous_and_paused_together() {
    // The SRV's goodbye leaves its continuous query nothing to ask (its
    // interface answered, no row to refresh). Transmission resumes, but
    // until the next send the hold still stands for that interest
    // alone, while the others ask again.
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    ingest(&mut app, &on_iface(srv_record(0), "eth0", 2));
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    app.query_tx.transmit().pin(true, false);
    assert_eq!(section_len(&app, "continuous"), 3);
    assert_eq!(section_len(&app, "paused"), 1);
    let continuous = diagnostics_value(&app, "continuous interests");
    assert!(
        continuous.starts_with("3 · next in ") && continuous.ends_with(" · 1s×3 · 1 paused"),
        "{continuous}"
    );
}
