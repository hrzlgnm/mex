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

/// The questions of every batch sent so far on `rx`: (name, type, QU,
/// interfaces).
fn sent(rx: &mpsc::Receiver<browse::QueryBatch>) -> Vec<(String, u16, bool, Vec<String>)> {
    rx.try_iter()
        .flatten()
        .map(|q| {
            (
                q.name.trim_end_matches('.').to_ascii_lowercase(),
                u16::from(q.record_type),
                q.qu,
                q.ifaces,
            )
        })
        .collect()
}

/// Make every interface startup due now.
fn startups_due(app: &mut App) {
    for s in app.scheduler.interface_startups_mut().values_mut() {
        s.next_due = Instant::now() - Duration::from_millis(1);
    }
}

#[test]
fn a_returning_interface_starts_enumeration_and_browsing_over_with_qu() {
    let mut app = heard_on(&[("eth0", 2)]);
    app.send_queries();
    lose_wlan0(&mut app);
    app.send_queries();
    // The schedules have backed off meanwhile, as on a network running a
    // while, so wlan0's startups don't join them after one send.
    for q in app.scheduler.continuous_mut().values_mut() {
        q.interval = Duration::from_secs(64);
        q.next_due = Instant::now() + Duration::from_secs(64);
    }
    let before: Vec<((String, u16), Instant)> = app
        .scheduler
        .continuous()
        .iter()
        .map(|(k, q)| (k.clone(), q.next_due))
        .collect();
    // wlan0 comes back.
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    app.send_queries();
    startups_due(&mut app);
    app.send_queries();
    let first = sent(&rx);
    for (name, rtype) in [
        (ENUM_SERVICE.to_string(), rtype::PTR),
        ("_http._tcp.local".to_string(), rtype::PTR),
    ] {
        assert!(
            first.contains(&(name.clone(), rtype, true, vec!["wlan0".to_string()])),
            "{name} not asked QU on wlan0 alone: {first:?}"
        );
    }
    // Later sends there ask QM.
    startups_due(&mut app);
    app.send_queries();
    let later = sent(&rx);
    assert!(
        later
            .iter()
            .any(|(n, _, qu, ifaces)| n == "_http._tcp.local" && !qu && ifaces == &["wlan0"]),
        "{later:?}"
    );
    // eth0's schedules are left alone.
    for (key, due) in before {
        let now_due = app.scheduler.continuous().get(&key).map(|q| q.next_due);
        assert_eq!(now_due, Some(due), "{key:?}'s continuous query moved");
    }
}

#[test]
fn an_answer_on_the_returning_interface_revives_the_gone_service_and_asks_its_srv_there() {
    let mut app = heard_on(&[("wlan0", 3)]);
    app.send_queries();
    lose_wlan0(&mut app);
    app.send_queries();
    assert!(!app.services()[0].is_active, "gone with wlan0");
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    // The browse on wlan0 is answered: its PTR comes back there.
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    app.evict_expired();
    assert_eq!(app.services().len(), 1, "the same entry");
    assert!(app.services()[0].is_active, "live again");
    // Its SRV, lapsed with wlan0, is asked there again.
    let rx = capture(&mut app);
    app.send_queries();
    startups_due(&mut app);
    for q in app.scheduler.continuous_mut().values_mut() {
        q.next_due = Instant::now() - Duration::from_millis(1);
    }
    app.send_queries();
    let srv = "test._http._tcp.local".to_string();
    assert!(
        sent(&rx).iter().any(|(n, t, _, ifaces)| *n == srv
            && *t == rtype::SRV
            && (ifaces.is_empty() || ifaces.contains(&"wlan0".to_string()))),
        "SRV not asked on wlan0"
    );
}

#[test]
fn losing_the_last_interface_lapses_every_interface_s_records() {
    let mut app = heard_on(&[("eth0", 2), ("wlan0", 3)]);
    pin_ifaces(&mut app, &[]);
    app.evict_expired();
    assert!(!app.services()[0].is_active);
    assert!(app
        .service_answers(&app.services()[0])
        .iter()
        .all(|r| record_liveness(r) == RecordLiveness::Expired));
}

#[test]
fn an_interface_outside_the_selection_changes_nothing() {
    let mut app = App::new().unwrap();
    app.interfaces = Some(["eth0".to_string()].into_iter().collect());
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    ingest(&mut app, &on_iface(srv_record(4500), "wlan0", 3));
    app.evict_expired();
    lose_wlan0(&mut app);
    assert!(
        app.services()[0].is_active,
        "wlan0 was never one of mex's interfaces"
    );
}

#[test]
fn the_dump_shows_a_lost_interface_s_records_with_no_ttl_left() {
    let mut app = heard_on(&[("wlan0", 3)]);
    lose_wlan0(&mut app);
    let v = serde_json::to_value(app.state_dump()).unwrap();
    let svc = &v["services"][0];
    assert_eq!(svc["state"], "gone");
    assert!(
        svc["gone_for_secs"].as_u64().is_some_and(|s| s <= 1),
        "{svc}"
    );
    for answer in svc["answers"].as_array().unwrap() {
        assert_eq!(answer["ttl"], 4500, "{answer}");
        assert_eq!(answer["ttl_remaining"], 0, "{answer}");
    }
}
