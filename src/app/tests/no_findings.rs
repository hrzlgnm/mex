// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #537: `--no-findings` turns every finding off for the session: the
//! analyzer doesn't run, and browsing, querying and the raw evidence stay
//! exactly as with findings on.

use super::*;

/// The test service with a 7201 s PTR: a `ttl-high` finding at least.
fn app_with_findings() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(7201));
    ingest(&mut app, &srv_record(120));
    assert!(
        !app.anomalies().is_empty(),
        "the fixture must produce findings"
    );
    app
}

#[test]
fn with_findings_off_there_are_none_anywhere() {
    let mut app = app_with_findings();
    app.set_findings_enabled(false);
    assert!(app.anomalies().is_empty());
    let dump = app.state_dump();
    assert!(dump.anomalies.is_empty());
    for key in ["anomalies_total", "anomalies_error", "anomalies_warning"] {
        assert_eq!(dump.diagnostics.get(key), Some(&0), "{key}");
    }
    assert_eq!(summary(&app), "off (F or --no-findings)");
}

#[test]
fn with_findings_off_no_unattributed_entry_appears() {
    let mut app = test_service_app();
    app.set_findings_enabled(false);
    // A sighting no service owns: with findings on it can file findings
    // under `(unattributed)`; with them off there is nothing to show.
    ask(&mut app, "nobody.local.", remote_source());
    app.anomalies();
    assert!(!app
        .display_items()
        .iter()
        .any(|i| matches!(i, DisplayItem::Unattributed)));
}

#[test]
fn findings_off_change_nothing_on_the_wire() {
    let sent = |findings: bool| {
        let mut app = App::new().unwrap();
        app.set_findings_enabled(findings);
        let rx = capture(&mut app);
        ingest(&mut app, &ptr_record(7201));
        ingest(&mut app, &srv_record(120));
        app.send_queries();
        for q in app.scheduler.continuous_mut().values_mut() {
            q.next_due = Instant::now() - Duration::from_millis(1);
        }
        app.send_queries();
        let mut qs: Vec<(String, u16, bool)> = rx
            .try_iter()
            .flatten()
            .map(|q| (q.name, u16::from(q.record_type), q.qu))
            .collect();
        qs.sort();
        qs
    };
    let on = sent(true);
    assert!(!on.is_empty());
    assert_eq!(on, sent(false));
}

#[test]
fn a_replay_with_findings_off_dumps_the_same_services_and_records_without_findings() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/captures/mex-home-network.pcap"
    );
    let replay = |findings: bool| {
        let bytes = std::fs::read(path).unwrap();
        let replay = crate::capture::start(
            Box::new(std::io::Cursor::new(bytes)),
            "mex-home-network.pcap".to_string(),
            crate::capture::Options {
                speed: 0.0,
                ..crate::capture::Options::default()
            },
        )
        .unwrap();
        let mut app = App::from_capture(replay).unwrap();
        app.set_findings_enabled(findings);
        app.replay_to_end();
        serde_json::to_value(app.state_dump()).unwrap()
    };
    let (mut on, mut off) = (replay(true), replay(false));
    assert!(
        !on["anomalies"].as_array().unwrap().is_empty(),
        "the capture has findings"
    );
    assert!(off["anomalies"].as_array().unwrap().is_empty());
    // Two replays differ only in wall-clock timing.
    strip_timing(&mut on);
    strip_timing(&mut off);
    for key in ["services", "records"] {
        assert_eq!(on[key], off[key], "{key} differ");
    }
}

/// Drop the keys that depend on when a replay ran, not on what it holds.
fn strip_timing(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for key in [
                "received_at",
                "age_secs",
                "last_seen_age_secs",
                "ttl_remaining",
                "ttl_remaining_secs",
                "gone_for_secs",
                "poof_flushed_secs",
            ] {
                map.remove(key);
            }
            map.values_mut().for_each(strip_timing);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_timing),
        _ => {}
    }
}

#[test]
fn turning_findings_off_drops_an_unattributed_entry_at_once() {
    let mut app = test_service_app();
    // As a previous analysis leaves it: a finding filed under
    // `(unattributed)`, cached so the pane needn't rerun the analyzer.
    app.unattributed_findings.set(true);
    let unattributed = |app: &App| {
        app.display_items()
            .iter()
            .any(|i| matches!(i, DisplayItem::Unattributed))
    };
    assert!(unattributed(&app));
    app.set_findings_enabled(false);
    // Before any further analysis: the cached flag must not keep it.
    assert!(!unattributed(&app));
}

#[test]
fn shift_f_toggles_every_finding_off_and_back_on() {
    use crossterm::event::KeyCode;
    let mut app = app_with_findings();
    press(&mut app, KeyCode::Char('F'));
    assert!(!app.findings_enabled());
    assert!(app.anomalies().is_empty());
    assert_eq!(app.status_popup().as_deref(), Some("Findings off"));
    assert_eq!(summary(&app), "off (F or --no-findings)");
    press(&mut app, KeyCode::Char('F'));
    assert!(app.findings_enabled());
    assert!(!app.anomalies().is_empty(), "the analyzer runs again");
    assert_eq!(app.status_popup().as_deref(), Some("Findings on"));
}

#[test]
fn lowercase_f_still_pages() {
    use crossterm::event::KeyCode;
    let mut app = app_with_findings();
    press(&mut app, KeyCode::Char('f'));
    assert!(
        app.findings_enabled(),
        "`f` pages down, it doesn't toggle findings"
    );
}

#[test]
fn f_toggles_findings_with_the_diagnostics_overlay_open() {
    use crossterm::event::KeyCode;
    let mut app = app_with_findings();
    press(&mut app, KeyCode::Char('d'));
    assert!(app.view_state.show_diagnostics);
    press(&mut app, KeyCode::Char('F'));
    assert!(!app.findings_enabled(), "F works inside the overlay too");
    assert!(app.view_state.show_diagnostics, "the overlay stays open");
    assert_eq!(summary(&app), "off (F or --no-findings)");
    // Lowercase `f` still pages the overlay, toggling nothing.
    press(&mut app, KeyCode::Char('f'));
    assert!(!app.findings_enabled());
}

#[test]
fn shift_with_lowercase_f_toggles_like_uppercase_f() {
    // Some terminals report Shift+f as `f` with the SHIFT modifier.
    use crossterm::event::{KeyCode, KeyModifiers};
    let mut app = app_with_findings();
    press_with(&mut app, KeyCode::Char('f'), KeyModifiers::SHIFT);
    assert!(!app.findings_enabled());
}
