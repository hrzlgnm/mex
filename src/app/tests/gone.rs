// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #531: a service, unresolved instance or host whose records all lapsed
//! or said goodbye is gone, not deleted: it stays for the whole session
//! with its last-known records, asks nothing, and comes back to life in
//! place when its records return.

use super::*;
use ratatui::style::Color;

const INSTANCE: &str = "Test._http._tcp.local";

/// Backdate every cached row of the test service by `secs`.
fn age_service_rows(app: &mut App, secs: u64) {
    let past = Instant::now() - Duration::from_secs(secs);
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local") {
        rec.received_at = past;
    }
    for rec in app.records.instance_rows_mut(INSTANCE) {
        rec.received_at = past;
    }
}

/// Let `secs` pass for the service's own clock too (its gone time).
fn age_services(app: &mut App, secs: u64) {
    for s in app.services.iter_mut() {
        if let Some(t) = &mut s.gone_since {
            *t -= Duration::from_secs(secs);
        }
    }
}

/// The test service (PTR and SRV, TTL 120), gone by lapse: its rows
/// lapsed 300 s ago, and another 300 s have passed since it went.
fn gone_service() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert!(app.services[0].is_active);
    age_service_rows(&mut app, 420);
    app.evict_expired();
    age_services(&mut app, 300);
    app.evict_expired();
    app
}

#[test]
fn a_lapsed_service_stays_listed_as_gone_long_after_the_old_grace() {
    let app = gone_service();
    assert_eq!(app.services().len(), 1, "kept, not deleted");
    let svc = &app.services()[0];
    assert!(!svc.is_active, "gone");
    let rows: Vec<u16> = app.service_answers(svc).iter().map(|r| r.rtype).collect();
    assert!(
        rows.contains(&rtype::SRV),
        "its last-known SRV is kept: {rows:?}"
    );
    assert!(
        rows.contains(&rtype::PTR),
        "its last-known PTR is kept: {rows:?}"
    );
}

#[test]
fn a_gone_service_asks_nothing_but_its_type_is_still_browsed() {
    let mut app = gone_service();
    let desired = app.desired_continuous();
    let full = "test._http._tcp.local".to_string();
    assert!(
        !desired.contains_key(&(full.clone(), rtype::SRV)),
        "no SRV query"
    );
    assert!(!desired.contains_key(&(full, rtype::TXT)), "no TXT query");
    // Browsing its type goes on: that is how a returning device is heard.
    assert!(desired.contains_key(&("_http._tcp.local".to_string(), rtype::PTR)));
    app.maintain_expiring();
    assert!(
        app.scheduler.maintenance().is_empty(),
        "no cache maintenance for expired rows: {:?}",
        app.scheduler.maintenance()
    );
}

#[test]
fn a_returning_service_comes_back_to_life_in_place() {
    let mut app = gone_service();
    let seen_total = app.diagnostics.services_seen_total;
    // It announces again (RFC 6762 §8.3), as it would after a reconnect,
    // or answers another querier's browse: either way its PTR is filed.
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    app.evict_expired();
    assert_eq!(app.services().len(), 1, "the same entry, no duplicate");
    let svc = &app.services()[0];
    assert!(svc.is_active, "live again");
    assert_eq!(svc.gone_since, None);
    assert_eq!(app.diagnostics.services_seen_total, seen_total);
    // And it asks again like any live service.
    let desired = app.desired_continuous();
    assert!(desired.contains_key(&("test._http._tcp.local".to_string(), rtype::SRV)));
}

#[test]
fn a_gone_service_keeps_its_query_history() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // A maintenance query at 83% of the SRV's TTL gives it history.
    age_srv_rows(&mut app, INSTANCE, 100);
    app.maintain_expiring();
    app.flush_outbox();
    let key = Scheduler::provenance_key(INSTANCE, rtype::SRV);
    assert!(app.scheduler.history(&key).is_some(), "the SRV was asked");
    age_service_rows(&mut app, 420);
    app.evict_expired();
    // Long past the old 120 s interest grace.
    for state in app.scheduler.query_history_mut().values_mut() {
        for t in [&mut state.transmitted, &mut state.suppressed]
            .into_iter()
            .flatten()
        {
            *t -= Duration::from_secs(400);
        }
    }
    app.evict_expired();
    let dump = app.state_dump();
    assert!(
        dump.interests
            .iter()
            .any(|i| i.rtype == rtype::SRV && i.name.eq_ignore_ascii_case(INSTANCE)),
        "the gone service's SRV interest is still dumped: {:?}",
        dump.interests
            .iter()
            .map(|i| (&i.name, i.rtype))
            .collect::<Vec<_>>()
    );
}

/// A lone PTR (TTL 120, no SRV ever) filed `age` seconds ago.
fn lone_ptr_aged(age: u64) -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    assert!(app.services.is_empty());
    let past = Instant::now() - Duration::from_secs(age);
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local") {
        rec.received_at = past;
    }
    app
}

#[test]
fn an_unresolved_instance_whose_ptr_lapsed_is_gone_and_asks_nothing() {
    // Lapsed 330 s ago, long past the old 120 s grace.
    let mut app = lone_ptr_aged(450);
    // Another querier asks for it: the question parks on the instance.
    ask(&mut app, "Test._http._tcp.local.", remote_source());
    app.evict_expired();
    let dump = app.state_dump();
    assert_eq!(
        dump.unresolved[0].questions.len(),
        1,
        "its question is dumped"
    );
    let groups: Vec<(&str, Option<&str>)> = dump
        .unresolved
        .iter()
        .map(|g| (g.name.as_str(), g.state.as_deref()))
        .collect();
    assert_eq!(groups, [(INSTANCE, Some("gone"))]);
    let gone_for = dump.unresolved[0].gone_for_secs.expect("gone_for_secs");
    assert!((329..=331).contains(&gone_for), "gone for {gone_for} s");
    let desired = app.desired_continuous();
    assert!(!desired.contains_key(&("test._http._tcp.local".to_string(), rtype::SRV)));
    // Its PTR returns: live again, the same entry.
    ingest(&mut app, &ptr_record(120));
    app.evict_expired();
    let dump = app.state_dump();
    assert_eq!(dump.unresolved.len(), 1);
    assert_eq!(dump.unresolved[0].state.as_deref(), Some("live"));
    assert_eq!(dump.unresolved[0].gone_for_secs, None);
}

/// The test service on `test.local`, with the host's A record; every
/// row TTL 120.
fn service_with_host() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.20", 120),
    );
    app
}

fn age_host_rows(app: &mut App, secs: u64) {
    let past = Instant::now() - Duration::from_secs(secs);
    for rec in app.records.host_rows_mut("test.local") {
        rec.received_at = past;
    }
}

/// The dump's host owner `test.local`: its state and gone time.
fn dumped_host(app: &App) -> (Option<String>, Option<u64>) {
    let v = serde_json::to_value(app.state_dump()).unwrap();
    let host = v["records"]["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["owner"] == "test.local")
        .expect("test.local dumped")
        .clone();
    (
        host["state"].as_str().map(str::to_string),
        host["gone_for_secs"].as_u64(),
    )
}

#[test]
fn a_host_whose_records_and_services_lapsed_is_gone() {
    let mut app = service_with_host();
    assert!(!app.host_is_gone("test.local"));
    assert_eq!(dumped_host(&app), (Some("live".to_string()), None));
    age_service_rows(&mut app, 420);
    age_host_rows(&mut app, 420);
    app.evict_expired();
    assert!(app.host_is_gone("test.local"), "gone, and still listed");
    assert_eq!(app.host_service_count("test.local"), 1);
    let (state, gone_for) = dumped_host(&app);
    assert_eq!(state.as_deref(), Some("gone"));
    let gone_for = gone_for.expect("gone_for_secs");
    assert!((299..=301).contains(&gone_for), "gone for {gone_for} s");
}

#[test]
fn a_host_still_announcing_its_address_is_live_though_its_service_is_gone() {
    let mut app = service_with_host();
    age_service_rows(&mut app, 420);
    app.evict_expired();
    assert!(!app.services()[0].is_active, "the service is gone");
    assert!(
        !app.host_is_gone("test.local"),
        "its live A keeps the host live"
    );
    assert_eq!(dumped_host(&app), (Some("live".to_string()), None));
}

#[test]
fn a_gone_host_comes_back_with_its_address() {
    let mut app = service_with_host();
    age_service_rows(&mut app, 420);
    age_host_rows(&mut app, 420);
    app.evict_expired();
    assert!(app.host_is_gone("test.local"));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.20", 120),
    );
    app.evict_expired();
    assert!(!app.host_is_gone("test.local"));
    assert_eq!(dumped_host(&app), (Some("live".to_string()), None));
}

#[test]
fn the_dump_and_diagnostics_tell_gone_from_live() {
    let mut app = gone_service();
    // A second, live service keeps the counts honest.
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Other._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Other._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 81 other.local.",
            120,
        ),
    );
    let dump = app.state_dump();
    let state = |instance: &str| {
        let s = dump
            .services
            .iter()
            .find(|s| s.instance == instance)
            .expect("dumped");
        (s.state.clone(), s.gone_for_secs)
    };
    let (gone, gone_for) = state("Test");
    assert_eq!(gone, "gone");
    let gone_for = gone_for.expect("gone_for_secs");
    assert!((599..=601).contains(&gone_for), "gone for {gone_for} s");
    assert_eq!(state("Other"), ("live".to_string(), None));
    let diag = &dump.diagnostics;
    assert_eq!(diag.get("services_gone"), Some(&1));
    assert_eq!(diag.get("hosts_gone"), Some(&1), "test.local is gone");
    assert_eq!(diag.get("unresolved_gone"), Some(&0));
    assert_eq!(diagnostics_value(&app, "services"), "2 (1 live, 1 gone)");
    assert_eq!(diagnostics_value(&app, "hosts"), "2 (1 gone)");
}

/// Add a live service `instance` on `host` (PTR and SRV, TTL 120).
fn add_live_service(app: &mut App, instance: &str, host: &str) {
    ingest(
        app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            &format!("{instance}._http._tcp.local."),
            120,
        ),
    );
    ingest(
        app,
        &raw_record(
            &format!("{instance}._http._tcp.local."),
            rtype::SRV,
            "SRV",
            &format!("0 0 80 {host}"),
            120,
        ),
    );
}

/// The Hosts pane's rows: host labels and instance names, in order.
fn pane_order(app: &App) -> Vec<String> {
    app.display_items()
        .into_iter()
        .filter_map(|item| match item {
            DisplayItem::Host { label } if label != ENUM_HOST => Some(label),
            DisplayItem::Instance { index } => Some(app.services()[index].instance.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_gone_service_sorts_after_the_live_ones_of_its_host() {
    // `Test` sorts first by name, but it is gone.
    let mut app = gone_service();
    add_live_service(&mut app, "Zed", "test.local.");
    assert_eq!(pane_order(&app), ["test.local", "Zed", "Test"]);
}

#[test]
fn a_gone_host_sorts_after_the_live_hosts() {
    // test.local sorts before zeta.local by name, but it is gone.
    let mut app = gone_service();
    add_live_service(&mut app, "Other", "zeta.local.");
    assert_eq!(
        pane_order(&app),
        ["zeta.local", "Other", "test.local", "Test"]
    );
}

#[test]
fn the_hosts_pane_marks_a_gone_host_and_lists_it_after_the_live_ones() {
    let mut app = gone_service();
    add_live_service(&mut app, "Other", "zeta.local.");
    let buf = render_to_buffer(&app, 120, 30);
    let lines: Vec<String> = rect_text(&buf, app.layout.left_rect.get())
        .lines()
        .map(|l| l.trim_matches('│').trim_end().to_string())
        .collect();
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle:?} in:\n{}", lines.join("\n")))
    };
    let (zeta, test) = (at("zeta"), at("test (1)"));
    assert!(zeta < test, "the live host first:\n{}", lines.join("\n"));
    // Marked up front, as gone service rows are: `▾ ○ test (1)`.
    assert!(lines[test].contains("○ test (1)"), "{}", lines[test]);
    assert!(!lines[zeta].contains('○'), "{}", lines[zeta]);
    // The gone service keeps its inactive marker.
    assert!(lines[at("Test [")].contains('○'), "{}", lines[at("Test [")]);
}

#[test]
fn a_gone_host_keeps_its_address_query_history() {
    let mut app = service_with_host();
    // A maintenance query at 83% of the A record's TTL gives it history.
    age_host_rows(&mut app, 100);
    app.maintain_expiring();
    app.flush_outbox();
    let key = Scheduler::provenance_key("test.local", rtype::A);
    assert!(app.scheduler.history(&key).is_some(), "the A was asked");
    age_service_rows(&mut app, 420);
    age_host_rows(&mut app, 420);
    app.evict_expired();
    assert!(app.host_is_gone("test.local"));
    for state in app.scheduler.query_history_mut().values_mut() {
        for t in [&mut state.transmitted, &mut state.suppressed]
            .into_iter()
            .flatten()
        {
            *t -= Duration::from_secs(400);
        }
    }
    app.evict_expired();
    assert!(
        app.scheduler.history(&key).is_some(),
        "kept with the gone host, past the old 120 s interest grace"
    );
}

#[test]
fn a_reverse_mapping_name_carries_no_host_state() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "20.1.168.192.in-addr.arpa.",
            rtype::PTR,
            "PTR",
            "test.local.",
            120,
        ),
    );
    let v = serde_json::to_value(app.state_dump()).unwrap();
    let owner = v["records"]["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["owner"] == "20.1.168.192.in-addr.arpa")
        .expect("reverse name dumped")
        .clone();
    assert!(owner.get("state").is_none(), "{owner}");
}

#[test]
fn a_service_known_only_by_its_srv_comes_back_with_its_srv() {
    // Never enumerated: no PTR, so its own rows decide (as when it went).
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    assert_eq!(app.services().len(), 1);
    age_service_rows(&mut app, 420);
    app.evict_expired();
    assert!(!app.services()[0].is_active, "gone");
    ingest(&mut app, &srv_record(120));
    app.evict_expired();
    assert_eq!(app.services().len(), 1);
    assert!(app.services()[0].is_active, "its live SRV brings it back");
}

#[test]
fn a_gone_unresolved_instance_drops_its_address_denials() {
    // An unresolved _dacp instance (PTR, no SRV) with a legacy NSEC
    // denying AAAA; both TTL 120.
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record("_dacp._tcp.local.", rtype::PTR, "PTR", DACP, 120),
    );
    ingest(&mut app, &legacy_aaaa_denial());
    let key = service_key("iTunes_Ctrl", "_dacp._tcp.local");
    assert!(!app.address_denials.denied_types(&key).is_empty());
    let past = Instant::now() - Duration::from_secs(420);
    for rec in app.records.ptrs_of_type_mut("_dacp._tcp.local") {
        rec.received_at = past;
    }
    for rec in app.records.instance_rows_mut(&key) {
        rec.received_at = past;
    }
    app.evict_expired();
    assert!(app
        .records
        .instance_gone_since("iTunes_Ctrl", "_dacp._tcp.local")
        .is_some());
    assert!(
        app.address_denials.denied_types(&key).is_empty(),
        "gone, it drops its denials as a gone service does"
    );
}

#[test]
fn a_service_that_said_goodbye_stays_listed_as_gone() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    age_services(&mut app, 600);
    app.evict_expired();
    assert_eq!(app.services().len(), 1);
    let svc = &app.services()[0];
    assert!(!svc.is_active);
    let ptr = app
        .service_answers(svc)
        .into_iter()
        .find(|r| r.rtype == rtype::PTR)
        .expect("its goodbye PTR is kept");
    assert_eq!(record_liveness(ptr), RecordLiveness::Goodbye);
}

#[test]
fn a_flapping_device_stays_one_entry() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    for _ in 0..3 {
        ingest(&mut app, &ptr_record(0));
        app.evict_expired();
        assert!(!app.services()[0].is_active, "gone");
        ingest(&mut app, &ptr_record(120));
        app.evict_expired();
        assert!(app.services()[0].is_active, "back");
    }
    assert_eq!(app.services().len(), 1);
    assert_eq!(app.diagnostics.services_seen_total, 1);
    assert_eq!(app.diagnostics.services_expired_total, 3);
}

#[test]
fn a_returning_host_regroups_its_services() {
    let mut app = service_with_host();
    age_service_rows(&mut app, 420);
    age_host_rows(&mut app, 420);
    app.evict_expired();
    assert_eq!(pane_order(&app), ["test.local", "Test"]);
    // The device comes back: address, PTR and SRV.
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.20", 120),
    );
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    app.evict_expired();
    assert!(!app.host_is_gone("test.local"));
    assert!(app.services()[0].is_active);
    assert_eq!(
        pane_order(&app),
        ["test.local", "Test"],
        "one group, one entry"
    );
    assert_eq!(app.host_addresses("test.local"), ["192.168.1.20"]);
}

#[test]
fn the_answers_pane_shows_a_gone_service_s_records_as_expired() {
    let mut app = gone_service();
    select_instance(&mut app, "Test");
    let lines = answers_text(&app);
    assert!(
        lines.iter().any(|l| l.contains("SRV") && l.contains("exp")),
        "{}",
        lines.join("\n")
    );
}

#[test]
fn a_txt_update_keeps_a_service_with_a_live_ptr_live() {
    // A responder changing its TXT says goodbye to the old one (RFC 6762
    // §10.1) and announces the new; the goodbye may be filed first.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &txt_record("v=1"));
    let mut bye = txt_record("v=1");
    bye.ttl = 0;
    ingest(&mut app, &bye);
    app.evict_expired();
    assert!(app.services()[0].is_active, "its live PTR keeps it live");
    ingest(&mut app, &txt_record("v=2"));
    app.evict_expired();
    assert!(app.services()[0].is_active);
    assert_eq!(app.diagnostics.services_expired_total, 0);
}

#[test]
fn a_withdrawn_service_with_a_live_srv_gets_no_cache_maintenance() {
    // Its PTR said goodbye, its SRV is still live: gone, so the SRV (and
    // the host it names) is not maintained.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    assert!(!app.services()[0].is_active, "gone");
    age_srv_rows(&mut app, INSTANCE, 100);
    // Nor is any projected: DUE must not promise it.
    let key = Scheduler::provenance_key(INSTANCE, rtype::SRV);
    assert_eq!(app.next_maintenance_due(&key), None);
    app.maintain_expiring();
    assert!(
        !app.scheduler
            .maintenance()
            .contains_key(&("Test._http._tcp.local".to_string(), rtype::SRV)),
        "{:?}",
        app.scheduler.maintenance()
    );
}

#[test]
fn the_selection_stays_on_its_service_when_another_goes_gone_and_reorders() {
    let mut app = App::new().unwrap();
    add_live_service(&mut app, "Alpha", "test.local.");
    add_live_service(&mut app, "Zed", "test.local.");
    select_instance(&mut app, "Zed");
    assert_eq!(pane_order(&app), ["test.local", "Alpha", "Zed"]);
    // Alpha's records lapse: it goes gone and sorts after Zed.
    let past = Instant::now() - Duration::from_secs(420);
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local") {
        if rec.rdata.starts_with("Alpha") {
            rec.received_at = past;
        }
    }
    for rec in app.records.instance_rows_mut("Alpha._http._tcp.local") {
        rec.received_at = past;
    }
    app.tick();
    assert_eq!(pane_order(&app), ["test.local", "Zed", "Alpha"]);
    assert_eq!(
        app.selected_service().map(|s| s.instance.as_str()),
        Some("Zed"),
        "the cursor follows its service, not its old row"
    );
}

#[test]
fn a_service_back_before_eviction_does_not_keep_its_old_denial() {
    let mut app = knulp_app();
    ingest(&mut app, &legacy_aaaa_denial());
    let key = service_key("iTunes_Ctrl", "_dacp._tcp.local");
    assert!(!app.address_denials.denied_types(&key).is_empty());
    // Goodbye and return, with no eviction pass in between.
    ingest(
        &mut app,
        &raw_record("_dacp._tcp.local.", rtype::PTR, "PTR", DACP, 0),
    );
    ingest(
        &mut app,
        &raw_record("_dacp._tcp.local.", rtype::PTR, "PTR", DACP, 4500),
    );
    assert!(app
        .services
        .iter()
        .any(|s| s.instance == "iTunes_Ctrl" && s.is_active));
    app.evict_expired();
    assert!(
        app.address_denials.denied_types(&key).is_empty(),
        "the previous life's denial is gone"
    );
}

#[test]
fn a_host_is_gone_from_the_lapse_of_the_last_srv_naming_it() {
    let mut app = service_with_host();
    // PTR and A lapsed 300 s ago; the SRV naming test.local only 80 s ago.
    age_service_rows(&mut app, 420);
    age_host_rows(&mut app, 420);
    age_srv_rows(&mut app, INSTANCE, 200);
    app.evict_expired();
    let (state, gone_for) = dumped_host(&app);
    assert_eq!(state.as_deref(), Some("gone"));
    let gone_for = gone_for.expect("gone_for_secs");
    assert!((79..=81).contains(&gone_for), "gone for {gone_for} s");
}

#[test]
fn a_host_a_service_moved_away_from_keeps_its_address_query_history() {
    let mut app = service_with_host();
    // A maintenance query at 83% of the A record's TTL gives it history.
    age_host_rows(&mut app, 100);
    app.maintain_expiring();
    app.flush_outbox();
    let key = Scheduler::provenance_key("test.local", rtype::A);
    assert!(app.scheduler.history(&key).is_some(), "the A was asked");
    // The service moves to new.local; test.local stays cached.
    ingest(
        &mut app,
        &raw_record(INSTANCE, rtype::SRV, "SRV", "0 0 80 new.local.", 120),
    );
    app.services[0].hostname = "new.local.".to_string();
    // The old SRV naming test.local lapses with the host's rows.
    let past = Instant::now() - Duration::from_secs(420);
    for rec in app.records.instance_rows_mut(INSTANCE) {
        if rec.rdata.contains("test.local") {
            rec.received_at = past;
        }
    }
    age_host_rows(&mut app, 420);
    app.evict_expired();
    for state in app.scheduler.query_history_mut().values_mut() {
        for t in [&mut state.transmitted, &mut state.suppressed]
            .into_iter()
            .flatten()
        {
            *t -= Duration::from_secs(400);
        }
    }
    app.evict_expired();
    assert!(
        app.scheduler.history(&key).is_some(),
        "kept with the cached host, past the old 120 s interest grace"
    );
}

#[test]
fn a_selected_item_that_vanished_leaves_the_cursor_where_it_is() {
    let mut app = App::new().unwrap();
    add_live_service(&mut app, "Alpha", "test.local.");
    add_live_service(&mut app, "Zed", "test.local.");
    select_instance(&mut app, "Zed");
    let before = app.view_state.selected_display;
    app.follow_selection(Some(DisplayItem::Instance { index: 99 }));
    assert_eq!(app.view_state.selected_display, before);
}

#[test]
fn a_narrow_hosts_pane_still_shows_a_gone_host_s_marker() {
    let app = gone_service();
    // So narrow the header's end is clipped: the marker leads, so it stays.
    let buf = render_to_buffer(&app, 40, 20);
    let text = rect_text(&buf, app.layout.left_rect.get());
    let header = text
        .lines()
        .find(|l| l.contains("▾") && !l.contains("(enum"))
        .unwrap_or_else(|| panic!("no header in:\n{text}"));
    assert!(header.contains("▾ ○"), "{header}");
}

#[test]
fn r_on_a_gone_service_s_own_question_sends_nothing_but_its_type_s_browse_does() {
    use crossterm::event::KeyCode;
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    app.route_own_question(INSTANCE, rtype::SRV, false);
    app.route_own_question("_http._tcp.local", rtype::PTR, false);
    // Its PTR says goodbye while its SRV is still live: gone.
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    assert!(!app.services()[0].is_active, "gone");
    select_instance(&mut app, "Test");
    render_to_buffer(&app, 120, 40);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    super::manual_query::cursor_to_question(&mut app, |_, t, s| t == "SRV" && s == SELF_SOURCE);
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(
        app.diagnostics.q_sent_manual, 0,
        "a gone service asks nothing"
    );
    // Its type is still browsed continuously: that query stays allowed.
    super::manual_query::cursor_to_question(&mut app, |_, t, s| t == "PTR" && s == SELF_SOURCE);
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(app.diagnostics.q_sent_manual, 1);
}

/// Foreground color of the Answers pane's `subt` row for the test
/// service, after its `_printer` subtype PTRs `subs` arrived in order.
fn subtype_row_fg(subs: &[browse::RawRecord]) -> Option<Color> {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(4500));
    for sub in subs {
        ingest(&mut app, sub);
    }
    app.evict_expired();
    select_instance(&mut app, "Test");
    let buf = render_to_buffer(&app, 160, 40);
    let area = app.layout.answers_rect.get();
    (area.y..area.y + area.height).find_map(|y| {
        let row: String = (area.x..area.x + area.width)
            .filter_map(|x| buf.cell((x, y)).map(|c| c.symbol().to_string()))
            .collect();
        let x = area.x + row.find("subt")? as u16;
        buf.cell((x, y)).map(|c| c.fg)
    })
}

fn printer_subtype_ptr(ttl: u32, age: u64) -> browse::RawRecord {
    let mut rec = raw_record(
        "_printer._sub._http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Test._http._tcp.local.",
        ttl,
    );
    rec.received_at = Instant::now() - Duration::from_secs(age);
    rec
}

#[test]
fn a_live_subtype_reads_green() {
    assert_eq!(
        subtype_row_fg(&[printer_subtype_ptr(120, 0)]),
        Some(Color::Green)
    );
}

#[test]
fn an_expired_subtype_ptr_greys_its_subtype_line() {
    assert_eq!(
        subtype_row_fg(&[printer_subtype_ptr(120, 300)]),
        Some(Color::DarkGray)
    );
}

#[test]
fn a_withdrawn_subtype_ptr_greys_its_subtype_line() {
    assert_eq!(
        subtype_row_fg(&[printer_subtype_ptr(120, 0), printer_subtype_ptr(0, 0)]),
        Some(Color::DarkGray)
    );
}

#[test]
fn a_subtype_ptr_at_its_ttl_greys_its_subtype_line_as_its_row_reads_exp() {
    assert_eq!(
        subtype_row_fg(&[printer_subtype_ptr(120, 120)]),
        Some(Color::DarkGray)
    );
}
