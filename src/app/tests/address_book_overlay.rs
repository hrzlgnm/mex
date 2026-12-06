// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #575: the address-book overlay — what a source address means, beside
//! diagnostics (what arrived) and the scheduler (what is asked).

use super::per_iface::pin_ifaces;
use super::*;
use crossterm::event::KeyModifiers;

/// An app with one address announced on eth0 and one on wlan0, so the
/// overlay has two links to tell apart.
fn two_link_app() -> App {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Repeater.local.", rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Other.local.", rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.9:5353",
            ),
            "wlan0",
            3,
        ),
    );
    app
}

#[test]
fn a_opens_and_closes_and_excludes_the_other_overlays() {
    let mut app = two_link_app();
    assert!(!app.view_state.show_address_book);
    press(&mut app, KeyCode::Char('a'));
    assert!(app.view_state.show_address_book);
    assert_eq!(app.layout.address_book_scroll.get(), 0);
    assert_eq!(app.layout.address_book_hscroll.get(), 0);
    // Diagnostics takes over from the address book.
    press(&mut app, KeyCode::Char('d'));
    assert!(app.view_state.show_diagnostics);
    assert!(!app.view_state.show_address_book);
    // And the scheduler takes over from diagnostics.
    press(&mut app, KeyCode::Char('s'));
    assert!(app.view_state.show_scheduler);
    assert!(!app.view_state.show_diagnostics);
    // The address book takes over from the scheduler.
    press(&mut app, KeyCode::Char('a'));
    assert!(app.view_state.show_address_book);
    assert!(!app.view_state.show_scheduler);
    // The toggle key closes it too, and Esc.
    press(&mut app, KeyCode::Char('a'));
    assert!(!app.view_state.show_address_book);
    press(&mut app, KeyCode::Char('a'));
    press(&mut app, KeyCode::Esc);
    assert!(!app.view_state.show_address_book);
}

#[test]
fn a_works_in_passive_and_capture_modes() {
    // The book is traffic-derived, not schedule-derived: unlike `s`, the
    // key opens in passive mode.
    let mut passive = App::new_with(true, None).unwrap();
    press(&mut passive, KeyCode::Char('a'));
    assert!(passive.view_state.show_address_book);

    let bytes = super::capture::pcap(&[]);
    let replay = crate::capture::start(
        Box::new(std::io::Cursor::new(bytes)),
        "test.pcap".to_string(),
        crate::capture::Options::default(),
    )
    .unwrap();
    let mut app = App::from_capture(replay).unwrap();
    app.replay_to_end();
    press(&mut app, KeyCode::Char('a'));
    assert!(app.view_state.show_address_book);
}

#[test]
fn the_overlay_owns_its_keys() {
    let mut app = two_link_app();
    press(&mut app, KeyCode::Char('a'));
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(app.layout.address_book_scroll.get(), 1);
    press(&mut app, KeyCode::Char('k'));
    assert_eq!(app.layout.address_book_scroll.get(), 0);
    press(&mut app, KeyCode::Char('J'));
    assert_eq!(app.layout.address_book_scroll.get(), 1);
    press(&mut app, KeyCode::Char('K'));
    press(&mut app, KeyCode::Char('l'));
    assert_eq!(app.layout.address_book_hscroll.get(), 1);
    press(&mut app, KeyCode::Char('h'));
    assert_eq!(app.layout.address_book_hscroll.get(), 0);
    press_with(&mut app, KeyCode::Right, KeyModifiers::CONTROL);
    assert_eq!(app.layout.address_book_hscroll.get(), 10);
    press(&mut app, KeyCode::Char('0'));
    assert_eq!(app.layout.address_book_hscroll.get(), 0);
    // Tab must not escape the modal.
    press(&mut app, KeyCode::Tab);
    assert!(app.view_state.show_address_book);
    assert_eq!(app.view_state.focus, Focus::Services);
    // The wheel scrolls and pans while it owns input.
    app.mouse_wheel(1);
    assert!(app.layout.address_book_scroll.get() >= 1);
    app.mouse_hwheel(2);
    assert!(app.layout.address_book_hscroll.get() >= 1);
}

#[test]
fn the_overlay_lists_entries_and_shows_an_empty_state() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('a'));
    let empty = screen(&app, 120, 40).join("\n");
    assert!(empty.contains(" Address book"), "{empty}");
    assert!(empty.contains("No addresses yet"), "{empty}");
    assert!(empty.contains("NAME") && empty.contains("SOURCE") && empty.contains("RANK"));

    let mut app = two_link_app();
    press(&mut app, KeyCode::Char('a'));
    let text = screen(&app, 160, 40).join("\n");
    // One section per address and interface, each with its preferred name.
    assert!(text.contains("192.168.1.9 @eth0[2]"), "{text}");
    assert!(text.contains("192.168.1.9 @wlan0[3]"), "{text}");
    assert!(text.contains("Repeater.local"), "{text}");
    assert!(text.contains("Other.local"), "{text}");
    // The source cell carries the ingress interface, IPv4 included.
    assert!(text.contains("192.168.1.9@eth0"), "{text}");
    let title = text
        .lines()
        .find(|l| l.contains(" Address book"))
        .unwrap_or_else(|| panic!("no title:\n{text}"));
    assert!(title.contains("on eth0,wlan0"), "{title}");
    // The count is the rows listed: one section plus one owner each.
    assert!(title.contains("(4)"), "row count: {title}");
}

#[test]
fn overlay_scroll_clamps_at_render_time() {
    let mut app = two_link_app();
    press(&mut app, KeyCode::Char('a'));
    // Nothing to scroll on a tall terminal: the draw clamps back to 0.
    press(&mut app, KeyCode::End);
    screen(&app, 160, 40);
    assert_eq!(app.layout.address_book_scroll.get(), 0);
    // A short terminal really scrolls, and Home returns to the top.
    screen(&app, 160, 6);
    press(&mut app, KeyCode::End);
    screen(&app, 160, 6);
    assert!(app.layout.address_book_scroll.get() > 0);
    press(&mut app, KeyCode::Home);
    screen(&app, 160, 6);
    assert_eq!(app.layout.address_book_scroll.get(), 0);
}

#[test]
fn horizontal_pan_clamps_at_render_time() {
    let mut app = App::new().unwrap();
    let long = format!("{}.local.", "very-long-owner-".repeat(8));
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record(&long, rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    press(&mut app, KeyCode::Char('a'));
    app.layout.address_book_hscroll.set(usize::MAX);
    screen(&app, 60, 20);
    let pan = app.layout.address_book_hscroll.get();
    assert!(pan > 0, "the long name really pans");
    assert!(pan < usize::MAX, "clamped to the longest cell");
    // A second draw at the same width is stable.
    screen(&app, 60, 20);
    assert_eq!(app.layout.address_book_hscroll.get(), pan);
    press(&mut app, KeyCode::Char('0'));
    assert_eq!(app.layout.address_book_hscroll.get(), 0);
}

#[test]
fn a_long_source_pans_into_view_after_the_names() {
    let mut app = App::new().unwrap();
    let source = "[2001:db8:1234:5678:9abc:def0:1234:5678]:5353";
    ingest(
        &mut app,
        &on_iface(aaaa("Host.local.", "fd00::7", source), "eth0", 2),
    );
    press(&mut app, KeyCode::Char('a'));
    let unpanned = screen(&app, 120, 40).join("\n");
    assert!(
        unpanned.contains("2001:db8"),
        "the head is visible at first"
    );
    // The SOURCE column is capped; the pan reaches its tail anyway.
    app.layout.address_book_hscroll.set(usize::MAX);
    let panned = screen(&app, 120, 40).join("\n");
    assert!(!panned.contains("2001:db8"), "the head has panned away");
    assert!(panned.contains("@eth0"), "the interface tail is reachable");
}

#[test]
fn the_header_drops_hints_that_do_not_fit_instead_of_clipping() {
    let app = two_link_app();
    let text = screen(&app, 70, 40).join("\n");
    let header = text
        .lines()
        .find(|l| l.contains(" mex "))
        .unwrap_or_else(|| panic!("no header:\n{text}"));
    assert!(header.contains("[q] quit"), "{header}");
    // Low-priority hints go whole on a narrow terminal.
    assert!(!header.contains("[s] scheduler"), "{header}");
    // No hint is cut mid-word: every opened bracket is closed.
    assert_eq!(
        header.matches('[').count(),
        header.matches(']').count(),
        "{header}"
    );
}

#[test]
fn entries_rank_own_first_and_stay_per_link() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Repeater.local.", rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    // Another address announces the same address under another name.
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Proxy.local.", rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.50:5353",
            ),
            "eth0",
            2,
        ),
    );
    let entries = app.address_book_entries();
    let eth0 = entries.iter().find(|e| e.iface == "eth0").unwrap();
    assert_eq!(
        eth0.owners
            .iter()
            .map(|o| o.name.as_str())
            .collect::<Vec<_>>(),
        ["Repeater.local", "Proxy.local"]
    );
    assert!(eth0.owners[0].own);
    assert!(!eth0.owners[1].own);
    // An address on another link is another entry, not a name here.
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Elsewhere.local.", rtype::A, "A", "192.168.1.9", 120),
                "192.168.1.9:5353",
            ),
            "wlan0",
            3,
        ),
    );
    let eth0 = app
        .address_book_entries()
        .into_iter()
        .find(|e| e.iface == "eth0")
        .unwrap();
    assert!(!eth0.owners.iter().any(|o| o.name == "Elsewhere.local"));
}

#[test]
fn goodbye_and_expired_announcements_leave_no_rows() {
    for gone in ["goodbye", "expired"] {
        let mut app = App::new().unwrap();
        let live = from(
            raw_record("H.local.", rtype::A, "A", "192.168.1.9", 120),
            "192.168.1.9:5353",
        );
        if gone == "goodbye" {
            ingest(&mut app, &live);
            let mut bye = live.clone();
            bye.ttl = 0;
            ingest(&mut app, &bye);
        } else {
            let mut aged = live.clone();
            aged.received_at = Instant::now()
                .checked_sub(Duration::from_secs(500))
                .unwrap_or_else(Instant::now);
            ingest(&mut app, &aged);
        }
        assert!(
            app.address_book_entries().is_empty(),
            "{gone}: only live announcements make rows"
        );
    }
}

#[test]
fn dump_carries_the_address_book_snapshot() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &on_iface(aaaa("Host.local.", "fd00::7", "[fd00::7]:5353"), "eth0", 2),
    );
    // A link-local source sharing the interface ID: the evidence the
    // inferred marker rests on.
    ingest(
        &mut app,
        &on_iface(aaaa("Peer.local.", "fd00::7", "[fe80::7]:5353"), "eth0", 2),
    );
    let dump = app.state_dump();
    let entry = dump
        .address_book
        .iter()
        .find(|e| e.address == "fd00::7")
        .expect("address-book entry");
    assert_eq!(entry.iface, "eth0");
    assert_eq!(entry.ifindex, 2);
    assert_eq!(entry.inferred_from.as_deref(), Some("fe80::7"));
    assert_eq!(entry.owners[0].name, "Host.local");
    assert!(entry.owners[0].own);
    // Top-level in the JSON, so a shared dump explains every source name.
    let json = serde_json::to_value(&dump).unwrap();
    assert!(json["address_book"].is_array());
    assert_eq!(json["address_book"][0]["owners"][0]["name"], "Host.local");
}

/// A link-local source heard only asking (no address announcement of
/// its own) is the evidence a global entry's `~fe80::…` marker needs.
#[test]
fn a_link_local_querier_marks_the_inference() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    let entry = |app: &App| app.address_book_entries()[0].inferred_from;
    assert_eq!(entry(&app), None);
    let source = "[fe80::7]:5353".parse().unwrap();
    let mut query = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        source,
    );
    query.questions[0].iface = "eth0".to_string();
    query.questions[0].ifindex = 2;
    ingest_packet(&mut app, query);
    assert_eq!(entry(&app), Some("fe80::7".parse().unwrap()));
}

/// Paging moves by the viewport, `Ctrl+←` pans back ten, and `q` quits
/// straight from the overlay.
#[test]
fn the_overlay_pages_pans_back_by_ten_and_quits() {
    let mut app = two_link_app();
    press(&mut app, KeyCode::Char('a'));
    screen(&app, 160, 6);
    let page = app.layout.address_book_viewport.get();
    assert!(page > 0);
    for key in [KeyCode::PageDown, KeyCode::Char('f'), KeyCode::Char(' ')] {
        app.layout.address_book_scroll.set(0);
        press(&mut app, key);
        assert_eq!(app.layout.address_book_scroll.get(), page, "{key:?}");
    }
    for key in [KeyCode::PageUp, KeyCode::Char('b')] {
        app.layout.address_book_scroll.set(page);
        press(&mut app, key);
        assert_eq!(app.layout.address_book_scroll.get(), 0, "{key:?}");
    }
    app.layout.address_book_hscroll.set(12);
    press_with(&mut app, KeyCode::Left, KeyModifiers::CONTROL);
    assert_eq!(app.layout.address_book_hscroll.get(), 2);
    assert!(app.running);
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.running);
}

/// The title abbreviates past three usable interfaces and names none
/// when there are none.
#[test]
fn the_title_abbreviates_many_interfaces_and_omits_none() {
    let title = |app: &App| {
        screen(app, 160, 20)
            .into_iter()
            .find(|l| l.contains(" Address book"))
            .expect("title")
    };
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "eth1", "wlan0", "wlan1"]);
    press(&mut app, KeyCode::Char('a'));
    let many = title(&app);
    assert!(many.contains(" · on eth0,eth1 +2"), "{many}");
    pin_ifaces(&mut app, &[]);
    let none = title(&app);
    assert!(!none.contains(" · on"), "{none}");
}

/// A section whose address correlates with a heard link-local source
/// carries the `~fe80::…` marker.
#[test]
fn the_section_header_shows_the_inference_marker() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                "[fe80::7]:5353",
            ),
            "eth0",
            2,
        ),
    );
    press(&mut app, KeyCode::Char('a'));
    let text = screen(&app, 160, 20).join("\n");
    assert!(text.contains("fd00::7 @eth0[2]"), "{text}");
    assert!(text.contains(" · ~fe80::7"), "{text}");
}

/// On a narrow terminal RANK yields before NAME: the owner name keeps a
/// third of the popup instead of being squeezed out.
#[test]
fn a_narrow_overlay_keeps_room_for_the_names() {
    let mut app = two_link_app();
    press(&mut app, KeyCode::Char('a'));
    let lines = screen(&app, 30, 20);
    // The owner row (not the section header, which spells the name in
    // full) shows seven of the name's characters, not four.
    let row = lines
        .iter()
        .find_map(|l| {
            l.split('│')
                .find(|cell| cell.starts_with("Repe") && cell.contains("own"))
        })
        .unwrap_or_else(|| panic!("{lines:#?}"));
    let shown = row.split(' ').next().unwrap();
    assert_eq!(shown.chars().count(), 7, "{row}");
}

/// A link-local responder's correlation outlives the retained-packet
/// window: its cached rows keep their source for the session (#531).
#[test]
fn a_cached_link_local_responder_keeps_the_inference() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record(
                    "Web._http._tcp.local.",
                    rtype::SRV,
                    "SRV",
                    "0 0 80 Host.local.",
                    120,
                ),
                "[fe80::7]:5353",
            ),
            "eth0",
            2,
        ),
    );
    // Newer traffic pushed every packet out of the analyzer's window.
    app.raw_events.clear();
    assert_eq!(
        app.address_book_entries()[0].inferred_from,
        Some("fe80::7".parse().unwrap())
    ); // The panes' per-redraw book skips the cache walk: it names sources
       // alike but carries no evidence.
    assert_eq!(app.address_book().entries()[0].inferred_from, None);
    assert_eq!(
        app.address_book()
            .resolve("fe80::7".parse().unwrap(), "eth0", 2),
        app.address_book_with_evidence()
            .resolve("fe80::7".parse().unwrap(), "eth0", 2)
    );
}
