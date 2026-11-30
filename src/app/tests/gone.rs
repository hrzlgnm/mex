// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #531: a service, unresolved instance or host whose records all lapsed
//! or said goodbye is gone, not deleted: it stays for the whole session
//! with its last-known records, asks nothing, and comes back to life in
//! place when its records return.

use super::*;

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
    for s in &mut app.services {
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
    app.evict_expired();
    let dump = app.state_dump();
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
