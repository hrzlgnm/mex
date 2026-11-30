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
