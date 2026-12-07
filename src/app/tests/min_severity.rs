// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #666: `--min-severity` hides findings below a severity, judged per
//! finding, from every view and dump.

use super::*;
use anomalies::{AnomalyKind, Severity};

const SVC: &str = "Box._http._tcp.local.";

/// One service whose two SRVs raise `srv-target` at two severities: a
/// target outside `.local` (info) and a non-numeric port (warning).
fn app_with_srv_target_info_and_warning() -> App {
    let mut app = App::new().unwrap();
    for rdata in ["0 0 80 far.example.com.", "0 0 x box.local."] {
        ingest(&mut app, &raw_record(SVC, rtype::SRV, "SRV", rdata, 120));
    }
    assert_eq!(
        app.anomalies()
            .iter()
            .filter(|a| a.kind == AnomalyKind::SrvTarget)
            .map(|a| a.service.as_str())
            .collect::<HashSet<_>>()
            .len(),
        1,
        "both findings belong to one service"
    );
    app
}

fn srv_target_severities(app: &App) -> Vec<Severity> {
    let mut found: Vec<Severity> = findings_of(app, AnomalyKind::SrvTarget)
        .iter()
        .map(|a| a.severity)
        .collect();
    found.sort_by_key(|s| s.rank());
    found
}

#[test]
fn hides_findings_below_the_minimum_per_finding() {
    let mut app = app_with_srv_target_info_and_warning();
    assert_eq!(
        srv_target_severities(&app),
        [Severity::Info, Severity::Warning]
    );
    app.set_min_severity(Severity::Warning);
    assert_eq!(srv_target_severities(&app), [Severity::Warning]);
    app.set_min_severity(Severity::Error);
    assert!(srv_target_severities(&app).is_empty());
    app.set_min_severity(Severity::Info);
    assert_eq!(
        srv_target_severities(&app),
        [Severity::Info, Severity::Warning]
    );
}

fn has_unattributed(app: &App) -> bool {
    app.display_items()
        .iter()
        .any(|i| matches!(i, DisplayItem::Unattributed))
}

#[test]
fn no_unattributed_entry_from_only_hidden_findings() {
    // An SOA sighting no service owns raises findings below error only,
    // filed under `(unattributed)`.
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    ingest(
        &mut app,
        &raw_record(
            "Late._http._tcp.local.",
            rtype::SOA,
            "TYPE6",
            "rdlength=22",
            4500,
        ),
    );
    let found = app.anomalies();
    let unattributed: Vec<_> = found
        .iter()
        .filter(|a| a.service == anomalies::UNATTRIBUTED_SERVICE)
        .collect();
    assert!(!unattributed.is_empty(), "{found:#?}");
    assert!(
        unattributed.iter().all(|a| a.severity != Severity::Error),
        "{unattributed:#?}"
    );
    assert!(has_unattributed(&app));

    app.set_min_severity(Severity::Error);
    // Before any further analysis the entry must not linger on the cached
    // verdict, nor come back from the live sighting afterwards.
    assert!(!has_unattributed(&app));
    app.anomalies();
    assert!(!has_unattributed(&app));
}

#[test]
fn findings_back_on_keep_the_minimum() {
    let mut app = app_with_srv_target_info_and_warning();
    app.set_min_severity(Severity::Warning);
    app.set_findings_enabled(false);
    assert!(app.anomalies().is_empty());
    app.set_findings_enabled(true);
    assert_eq!(srv_target_severities(&app), [Severity::Warning]);
}

#[test]
fn combines_with_kinds_turned_off() {
    let mut app = app_with_srv_target_info_and_warning();
    app.set_min_severity(Severity::Warning);
    assert!(app.anomalies().iter().all(|a| a.severity != Severity::Info));
    assert!(!app.anomalies().is_empty());
    app.set_disabled_findings([AnomalyKind::SrvTarget].into());
    assert!(srv_target_severities(&app).is_empty());
}

#[test]
fn the_state_dump_and_counts_leave_hidden_findings_out() {
    let mut app = app_with_srv_target_info_and_warning();
    let info_before = app
        .state_dump()
        .anomalies
        .iter()
        .filter(|a| a.severity == "info")
        .count();
    assert!(info_before > 0);
    app.set_min_severity(Severity::Warning);
    let dump = app.state_dump();
    assert!(dump.anomalies.iter().all(|a| a.severity != "info"));
    assert_eq!(
        dump.diagnostics.get("anomalies_total"),
        Some(&(dump.anomalies.len() as u64))
    );
    let counted: usize = app.anomaly_counts().values().sum();
    assert_eq!(counted, dump.anomalies.len());
}

/// A finding's identity without wall-clock-dependent text.
type Key = (
    AnomalyKind,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    u8,
);

fn key(a: &anomalies::Anomaly) -> Key {
    (
        a.kind,
        a.service.clone(),
        a.record_name.clone(),
        a.rdata.clone(),
        a.source.clone(),
        a.severity.rank(),
    )
}

#[test]
fn a_replay_at_warning_keeps_every_warning_and_error_and_no_info() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/captures/mex-home-network.pcap"
    );
    let replay = |min: Severity| -> Vec<Key> {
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
        app.set_min_severity(min);
        app.replay_to_end();
        let mut found: Vec<Key> = app.anomalies().iter().map(key).collect();
        found.sort();
        found
    };
    let info = Severity::Info.rank();
    let all = replay(Severity::Info);
    assert!(
        all.iter().any(|k| k.5 == info),
        "the capture has info findings"
    );
    let expected: Vec<Key> = all.into_iter().filter(|k| k.5 != info).collect();
    assert!(!expected.is_empty(), "and warnings or errors");
    assert_eq!(replay(Severity::Warning), expected);
}

/// The service's badge: how many findings and the worst severity.
fn badge(app: &App) -> (usize, Severity) {
    let found: Vec<_> = app
        .anomalies()
        .into_iter()
        .filter(|a| a.kind == AnomalyKind::SrvTarget)
        .collect();
    let counts = App::anomaly_counts_in(&found);
    assert_eq!(counts.len(), 1, "{counts:?}");
    counts.into_values().next().unwrap()
}

#[test]
fn the_badge_counts_and_colours_only_the_findings_shown() {
    let mut app = app_with_srv_target_info_and_warning();
    assert_eq!(badge(&app), (2, Severity::Warning));
    app.set_min_severity(Severity::Warning);
    assert_eq!(badge(&app), (1, Severity::Warning));
}

#[test]
fn the_diagnostics_summary_leaves_hidden_findings_out() {
    let mut app = app_with_srv_target_info_and_warning();
    assert!(!summary(&app).ends_with(" 0 info"), "{}", summary(&app));
    app.set_min_severity(Severity::Warning);
    let warnings = app.anomalies().len();
    assert_eq!(
        summary(&app),
        format!("0 error · {warnings} warning · 0 info")
    );
}
