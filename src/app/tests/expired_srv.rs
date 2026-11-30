// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #453: a host no live SRV names any more. The pane keeps the last known
//! host; address queries and cache maintenance stop for it.

use super::*;

/// Host group labels in pane order, enumeration header left out.
fn host_groups(app: &App) -> Vec<String> {
    app.display_items()
        .into_iter()
        .filter_map(|item| match item {
            DisplayItem::Host { label } if label != ENUM_HOST => Some(label),
            _ => None,
        })
        .collect()
}

#[test]
fn an_expired_srv_keeps_the_header_but_stops_address_queries() {
    // A quiet device keeps its last known host in the pane; mex stops
    // asking for that host's addresses until a new SRV names it.
    let mut app = service_with_expired_srv();
    app.evict_expired();
    assert_eq!(app.services[0].hostname, "test.local.", "last known host");
    assert_eq!(host_groups(&app), ["test.local"], "the header stays");
    let wanted = app.desired_continuous();
    assert!(
        !wanted.keys().any(|(name, _)| name == "test.local"),
        "no address queries for the former host: {wanted:?}"
    );
    ingest(&mut app, &srv_record(120));
    assert!(app
        .desired_continuous()
        .contains_key(&("test.local".to_string(), rtype::A)));
}

#[test]
fn a_dot_target_names_no_host() {
    // RFC 2782: a `.` target means the service isn't offered here, so
    // it names no host and drives no address queries.
    let mut app = service_with_expired_srv();
    let mut none = raw_record("Test._http._tcp.local.", rtype::SRV, "SRV", "0 0 0 .", 120);
    none.flush_bit = true;
    ingest(&mut app, &none);
    assert!(app.service_live_hosts(&app.services[0]).is_empty());
    assert!(app.service_live_host_names(&app.services[0]).is_empty());
}

/// An A record for test.local at 83% of its 120 s TTL: maintenance due.
fn address_due() -> browse::RawRecord {
    let mut a = raw_record("test.local.", rtype::A, "A", "192.168.1.10", 120);
    a.flush_bit = true;
    a.received_at = Instant::now() - Duration::from_secs(100);
    a
}

fn refreshes_address(app: &App) -> bool {
    app.scheduler
        .maintenance_rows()
        .keys()
        .any(|r| r.0 == "test.local" && r.1 == rtype::A)
}

#[test]
fn an_address_outliving_its_srv_is_not_maintained() {
    let mut app = service_with_expired_srv();
    ingest(&mut app, &address_due());
    app.maintain_expiring();
    assert!(
        !refreshes_address(&app),
        "no cache maintenance for a host no live SRV names"
    );
}

#[test]
fn a_sibling_naming_the_host_keeps_its_address_maintained() {
    let mut app = service_with_expired_srv();
    let mut ptr = raw_record(
        "_ipp._tcp.local.",
        rtype::PTR,
        "PTR",
        "Other._ipp._tcp.local.",
        4500,
    );
    ptr.flush_bit = false;
    ingest(&mut app, &ptr);
    let mut srv = raw_record(
        "Other._ipp._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 631 test.local.",
        120,
    );
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    ingest(&mut app, &address_due());
    app.maintain_expiring();
    assert!(
        refreshes_address(&app),
        "the sibling's live SRV names the host"
    );
}

#[test]
fn every_live_host_is_asked_for_its_addresses() {
    // Alternate targets too, while the stored host is live and after its
    // SRV lapses.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    let mut alt = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 8080 Alt.local.",
        120,
    );
    alt.flush_bit = true;
    ingest(&mut app, &alt);
    ingest(&mut app, &srv_record(120));
    assert_eq!(app.services[0].hostname, "test.local.");
    let asked = |app: &App, host: &str| {
        let wanted = app.desired_continuous();
        [rtype::A, rtype::AAAA]
            .iter()
            .all(|t| wanted.contains_key(&(host.to_string(), *t)))
    };
    assert!(asked(&app, "test.local") && asked(&app, "alt.local"));
    assert_eq!(
        app.desired_continuous()[&("alt.local".to_string(), rtype::A)],
        "Alt.local",
        "wire case kept"
    );
    for rec in app
        .records
        .instance_rows_mut("Test._http._tcp.local")
        .iter_mut()
        .filter(|r| r.rtype == rtype::SRV && r.rdata.ends_with(" test.local."))
    {
        rec.received_at = Instant::now() - Duration::from_secs(200);
    }
    assert!(!asked(&app, "test.local"), "the lapsed host");
    assert!(asked(&app, "alt.local"), "the live alternate");
}
