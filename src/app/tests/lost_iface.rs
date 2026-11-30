// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #533: when an interface goes away, every record that arrived on it
//! lapses at once, so what was only heard there goes gone (#531); when it
//! comes back, discovery on it starts over as at startup.

use super::per_iface::pin_ifaces;
use super::*;

const INSTANCE: &str = "Test._http._tcp.local";

/// The test service (PTR, SRV, and its host's A, TTL 4500) heard on
/// `ifaces`, with eth0 (index 2) and wlan0 (index 3) both usable and
/// learned by one eviction pass.
fn heard_on(ifaces: &[(&str, u32)]) -> App {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    for &(iface, index) in ifaces {
        ingest(&mut app, &on_iface(ptr_record(4500), iface, index));
        ingest(&mut app, &on_iface(srv_record(4500), iface, index));
        ingest(
            &mut app,
            &on_iface(
                raw_record("test.local.", rtype::A, "A", "192.168.1.20", 4500),
                iface,
                index,
            ),
        );
    }
    app.evict_expired();
    app
}

/// wlan0 goes away, noticed by the next eviction pass.
fn lose_wlan0(app: &mut App) {
    pin_ifaces(app, &["eth0"]);
    app.evict_expired();
}

#[test]
fn what_was_only_heard_on_a_lost_interface_goes_gone_at_once() {
    let mut app = heard_on(&[("wlan0", 3)]);
    assert!(app.services()[0].is_active);
    lose_wlan0(&mut app);
    let svc = &app.services()[0];
    assert!(!svc.is_active, "its PTR lapsed with wlan0");
    assert!(
        svc.gone_since
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2)),
        "gone as of the loss"
    );
    assert!(app.host_is_gone("test.local"));
    for rec in app.service_answers(svc) {
        assert_eq!(
            record_liveness(rec),
            RecordLiveness::Expired,
            "{} {} still reads live",
            rec.rtype_str,
            rec.rdata
        );
        assert_eq!(rec.ttl, 4500, "keeps its original TTL");
    }
}

#[test]
fn a_device_also_heard_on_another_interface_stays_live() {
    let mut app = heard_on(&[("eth0", 2), ("wlan0", 3)]);
    lose_wlan0(&mut app);
    assert!(app.services()[0].is_active, "eth0 still hears it");
    assert!(!app.host_is_gone("test.local"));
    for rec in app.service_answers(&app.services()[0]) {
        let want = if rec.iface == "wlan0" {
            RecordLiveness::Expired
        } else {
            RecordLiveness::Live
        };
        assert_eq!(
            record_liveness(rec),
            want,
            "{} on {}",
            rec.rtype_str,
            rec.iface
        );
    }
}

#[test]
fn a_record_with_no_known_interface_is_untouched() {
    let mut app = heard_on(&[("wlan0", 3)]);
    // An SRV whose ingress interface was never known.
    ingest(&mut app, &srv_record(4500));
    lose_wlan0(&mut app);
    let srv_live: Vec<RecordLiveness> = app
        .records
        .instance_rows(INSTANCE)
        .into_iter()
        .filter(|r| r.iface.is_empty())
        .map(record_liveness)
        .collect();
    assert_eq!(srv_live, [RecordLiveness::Live]);
}

#[test]
fn a_record_whose_interface_name_was_unresolved_lapses_by_its_index() {
    let mut app = heard_on(&[("eth0", 2)]);
    // A v6 copy on wlan0 whose name the kernel never resolved: index 3.
    ingest(
        &mut app,
        &on_iface(
            raw_record("test.local.", rtype::AAAA, "AAAA", "fe80::20", 4500),
            "",
            3,
        ),
    );
    app.evict_expired();
    lose_wlan0(&mut app);
    let aaaa = app
        .records
        .host_rows("test.local")
        .into_iter()
        .find(|r| r.rtype == rtype::AAAA)
        .expect("AAAA kept");
    assert_eq!(record_liveness(aaaa), RecordLiveness::Expired);
}

#[test]
fn a_lost_interface_s_records_get_no_cache_maintenance() {
    let mut app = heard_on(&[("wlan0", 3)]);
    // 83% of their TTL: due for maintenance, were they live.
    let past = Instant::now() - Duration::from_secs(3750);
    for rec in app.records.instance_rows_mut(INSTANCE) {
        rec.received_at = past;
    }
    for rec in app.records.host_rows_mut("test.local") {
        rec.received_at = past;
    }
    lose_wlan0(&mut app);
    app.maintain_expiring();
    assert!(
        app.scheduler.maintenance().is_empty(),
        "{:?}",
        app.scheduler.maintenance()
    );
    let key = Scheduler::provenance_key(INSTANCE, rtype::SRV);
    assert_eq!(app.next_maintenance_due(&key), None);
}
