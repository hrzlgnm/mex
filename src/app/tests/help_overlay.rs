// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #606: the help view (`?`) — every key binding grouped by the context it
//! applies in, beside a top bar slimmed to status, `[q] quit` and
//! `[?] help`.

use super::*;

/// `?` opens and closes the help view, `Esc` closes it, and it is
/// mutually exclusive with the other overlays both ways.
#[test]
fn question_mark_toggles_and_excludes_the_other_overlays() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('?'));
    assert!(app.view_state.show_help);
    assert!(app.overlay_open());
    press(&mut app, KeyCode::Char('?'));
    assert!(!app.view_state.show_help);
    press(&mut app, KeyCode::Char('?'));
    press(&mut app, KeyCode::Esc);
    assert!(!app.view_state.show_help);

    for other in ['d', 's', 'a'] {
        press(&mut app, KeyCode::Char('?'));
        press(&mut app, KeyCode::Char(other));
        assert!(!app.view_state.show_help, "{other} closes help");
        press(&mut app, KeyCode::Char('?'));
        assert!(app.view_state.show_help);
        assert!(
            !app.view_state.show_diagnostics
                && !app.view_state.show_scheduler
                && !app.view_state.show_address_book,
            "help closes {other}"
        );
        press(&mut app, KeyCode::Esc);
    }
}

/// The help lists every binding in one section per context, in the
/// spec's workflow order, with the conditional keys' rules spelled out.
#[test]
fn help_lists_a_section_per_context_with_the_key_rules() {
    let app = App::new().unwrap();
    let sections = app.help_sections();
    let titles: Vec<&str> = sections.iter().map(|s| s.title).collect();
    assert_eq!(
        titles,
        [
            "Global",
            "Hosts",
            "Answers",
            "Questions",
            "Hex",
            "Overlays",
            "Mouse"
        ]
    );
    let row = |section: &str, keys: &str| {
        sections
            .iter()
            .find(|s| s.title == section)
            .and_then(|s| s.rows.iter().find(|r| r.keys == keys))
            .unwrap_or_else(|| panic!("no `{keys}` row under {section}"))
            .action
    };
    assert!(row("Global", "?").contains("help"));
    assert!(row("Global", "q / Esc / Ctrl+C").contains("quit"));
    assert!(row("Questions", "r").contains("self"));
    assert!(row("Overlays", "s").contains("passive"));
    assert!(row("Hosts", "*").contains("collapse"));
    assert!(sections.iter().all(|s| !s.rows.is_empty()));
}

/// The popup lists every section and binding, works in passive mode, and
/// its title offers `j/k ↕` and `h/l ↔` only when they can move.
#[test]
fn the_popup_lists_the_bindings_and_hints_only_real_moves() {
    let mut app = App::new_with(true, None).unwrap();
    press(&mut app, KeyCode::Char('?'));
    assert!(app.view_state.show_help, "help opens in passive mode");

    let tall = screen(&app, 200, 80).join("\n");
    assert!(tall.contains(" Help "), "{tall}");
    assert!(tall.contains(env!("CARGO_PKG_VERSION")), "{tall}");
    assert!(tall.contains("?/Esc close"), "{tall}");
    for section in [
        "Global",
        "Hosts",
        "Answers",
        "Questions",
        "Hex",
        "Overlays",
        "Mouse",
    ] {
        assert!(tall.contains(section), "{section} missing:\n{tall}");
    }
    assert!(tall.contains("collapse all host groups"), "{tall}");
    assert!(!tall.contains("j/k ↕") && !tall.contains("h/l ↔"), "{tall}");

    let small = screen(&app, 90, 20).join("\n");
    assert!(
        small.contains("j/k ↕") && small.contains("h/l ↔"),
        "{small}"
    );
    // The visible-line range shows only while the list scrolls.
    assert!(small.contains(" · 1-"), "{small}");
    assert!(!tall.contains(" · 1-"), "{tall}");
}

/// The help overlay names the running mex version (from Cargo metadata),
/// in every mode, without displacing the close hint on a narrow terminal.
#[test]
fn the_help_overlay_shows_the_version() {
    let ver = env!("CARGO_PKG_VERSION");
    for passive in [false, true] {
        let mut app = App::new_with(passive, None).unwrap();
        press(&mut app, KeyCode::Char('?'));
        let wide = screen(&app, 200, 80).join("\n");
        let title = wide
            .lines()
            .find(|l| l.contains("Help") && l.contains("?/Esc close"))
            .unwrap_or_else(|| panic!("no help title:\n{wide}"));
        assert!(title.contains(ver), "version missing:\n{wide}");
        assert!(title.contains("?/Esc close"), "close hint missing:\n{wide}");

        let narrow = screen(&app, 90, 20).join("\n");
        let narrow_title = narrow
            .lines()
            .find(|l| l.contains("Help") && l.contains("?/Esc close"))
            .unwrap_or_else(|| panic!("no help title:\n{narrow}"));
        assert!(
            narrow_title.contains("?/Esc close"),
            "close hint displaced:\n{narrow}"
        );
        // Version is shown when there is room (this width has plenty).
        assert!(
            narrow_title.contains(ver),
            "version missing on narrow:\n{narrow}"
        );

        let tiny = screen(&app, 48, 20).join("\n");
        let tiny_title = tiny
            .lines()
            .find(|l| l.contains("Help") && l.contains("?/Esc close"))
            .unwrap_or_else(|| panic!("no help title:\n{tiny}"));
        assert!(
            tiny_title.contains("?/Esc close"),
            "close hint displaced at 48x20:\n{tiny}"
        );
        assert!(
            !tiny_title.contains(ver),
            "version should give way at 48x20:\n{tiny}"
        );
        press(&mut app, KeyCode::Esc);
    }
}

/// Scrolling and panning clamp at the content's end, and the wheels
/// drive the open help view.
#[test]
fn scroll_and_pan_clamp_and_the_wheels_drive_it() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('?'));
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Char('l'));
    for _ in 0..200 {
        press(&mut app, KeyCode::Char('l'));
    }
    screen(&app, 60, 20);
    let (end, pan) = (app.layout.help_scroll.get(), app.layout.help_hscroll.get());
    assert!(
        end > 0 && end < 100,
        "scroll clamps to the last page: {end}"
    );
    assert!(pan > 0 && pan < 200, "pan clamps to the overflow: {pan}");
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char('0'));
    assert_eq!(app.layout.help_scroll.get(), 0);
    assert_eq!(app.layout.help_hscroll.get(), 0);
    app.mouse_wheel(3);
    app.mouse_hwheel(2);
    assert_eq!(app.layout.help_scroll.get(), 3);
    assert_eq!(app.layout.help_hscroll.get(), 2);
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.running, "q quits from help");
}

/// The top bar carries live status plus `[q] quit` and `[?] help`, and
/// nothing else, with or without an overlay open, in every mode.
#[test]
fn the_header_shows_only_status_quit_and_help() {
    let header = |app: &App| {
        let text = screen(app, 200, 40).join("\n");
        text.lines()
            .find(|l| l.contains(" mex "))
            .unwrap_or_else(|| panic!("no header:\n{text}"))
            .to_string()
    };
    for passive in [false, true] {
        let mut app = App::new_with(passive, None).unwrap();
        for overlay in [None, Some('d'), Some('a'), Some('?')] {
            if let Some(key) = overlay {
                press(&mut app, KeyCode::Char(key));
            }
            let line = header(&app);
            for live in ["pkts", "svcs", "uptime", "[q] quit", "[?] help"] {
                assert!(line.contains(live), "{live} missing:\n{line}");
            }
            assert_eq!(line.contains("passive"), passive, "{line}");
            assert_eq!(line.matches('[').count(), 2, "only two hints:\n{line}");
            if overlay.is_some() {
                press(&mut app, KeyCode::Esc);
            }
        }
    }
}

/// Every overlay sits in the body below the header, so on a short
/// terminal the status and `[?] help` stay visible behind any of them.
#[test]
fn overlays_leave_the_header_visible_on_a_short_terminal() {
    let mut app = App::new().unwrap();
    for key in ['?', 'd', 's', 'a'] {
        press(&mut app, KeyCode::Char(key));
        assert!(app.overlay_open(), "{key} opens an overlay");
        let lines = screen(&app, 100, 20);
        let header = lines[1].as_str();
        assert!(
            header.contains("pkts") && header.contains("[?] help"),
            "{key} covers the header:\n{}",
            lines.join("\n")
        );
        press(&mut app, KeyCode::Esc);
    }
}
