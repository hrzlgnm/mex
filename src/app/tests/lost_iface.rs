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
        assert!(
            answer["topology_flushed_secs"]
                .as_u64()
                .is_some_and(|s| s <= 1),
            "{answer}"
        );
    }
}

#[test]
fn a_returning_interface_s_enumeration_lists_no_known_answer_from_before_the_loss() {
    let mut app = heard_on(&[("wlan0", 3)]);
    // Service Type Enumeration was answered on wlan0: _http._tcp.
    ingest(
        &mut app,
        &on_iface(
            raw_record(
                "_services._dns-sd._udp.local.",
                rtype::PTR,
                "PTR",
                "_http._tcp.local.",
                4500,
            ),
            "wlan0",
            3,
        ),
    );
    app.send_queries();
    lose_wlan0(&mut app);
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    app.send_queries();
    startups_due(&mut app);
    app.send_queries();
    let enumeration: Vec<browse::QueryRequest> = rx
        .try_iter()
        .flatten()
        .filter(|q| {
            q.name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(ENUM_SERVICE)
                && q.qu
        })
        .collect();
    assert_eq!(enumeration.len(), 1, "one QU enumeration on wlan0");
    assert!(
        enumeration[0].known_answers.is_empty(),
        "answers learned before the loss suppress nothing: {:?}",
        enumeration[0].known_answers
    );
}

#[test]
fn a_denial_heard_only_on_a_lost_interface_goes_with_it() {
    let mut app = heard_on(&[("eth0", 2), ("wlan0", 3)]);
    // The instance NSEC (legacy form) denying AAAA came in on wlan0 only.
    ingest(
        &mut app,
        &on_iface(
            raw_record(
                INSTANCE,
                rtype::NSEC,
                "NSEC",
                "Test._http._tcp.local. AAAA",
                4500,
            ),
            "wlan0",
            3,
        ),
    );
    let key = service_key("Test", "_http._tcp.local");
    assert!(!app.address_denials.denied_types(&key).is_empty());
    lose_wlan0(&mut app);
    assert!(app.services()[0].is_active, "eth0 still hears the service");
    assert!(
        app.address_denials.denied_types(&key).is_empty(),
        "flushed with wlan0"
    );
}

#[test]
fn an_unresolved_instance_only_heard_on_a_lost_interface_goes_gone() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    app.evict_expired();
    assert!(app.services().is_empty(), "no SRV: unresolved");
    lose_wlan0(&mut app);
    let dump = app.state_dump();
    assert_eq!(dump.unresolved.len(), 1, "kept");
    assert_eq!(dump.unresolved[0].state.as_deref(), Some("gone"));
    assert!(dump.unresolved[0].gone_for_secs.is_some_and(|s| s <= 1));
    let desired = app.desired_continuous();
    assert!(
        !desired.contains_key(&("test._http._tcp.local".to_string(), rtype::SRV)),
        "it stops asking for its SRV"
    );
}

#[test]
fn the_dump_shows_the_lost_host_gone() {
    let mut app = heard_on(&[("wlan0", 3)]);
    lose_wlan0(&mut app);
    let v = serde_json::to_value(app.state_dump()).unwrap();
    let host = v["records"]["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["owner"] == "test.local")
        .expect("test.local dumped")
        .clone();
    assert_eq!(host["state"], "gone", "{host}");
    assert!(
        host["gone_for_secs"].as_u64().is_some_and(|s| s <= 1),
        "{host}"
    );
    assert_eq!(host["answers"][0]["ttl_remaining"], 0, "{host}");
}

#[test]
fn a_renamed_interface_keeping_its_index_does_not_flush_its_own_records() {
    let mut app = heard_on(&[("eth0", 2)]);
    // An AAAA whose interface name was never resolved, on index 3 (wlan0).
    ingest(
        &mut app,
        &on_iface(
            raw_record("test.local.", rtype::AAAA, "AAAA", "fe80::20", 4500),
            "",
            3,
        ),
    );
    app.evict_expired();
    // wlan0 is renamed wlp3s0 but keeps index 3: the name went away, the
    // interface didn't.
    app.iface_stats = browse::InterfaceStats {
        v4: vec![("eth0".into(), "192.168.1.2".parse().unwrap())],
        v6: vec![("eth0".into(), 2), ("wlp3s0".into(), 3)],
        ..Default::default()
    };
    app.evict_expired();
    let aaaa = app
        .records
        .host_rows("test.local")
        .into_iter()
        .find(|r| r.rtype == rtype::AAAA)
        .expect("AAAA kept");
    assert_eq!(record_liveness(aaaa), RecordLiveness::Live);
}

#[test]
fn a_record_never_flushed_carries_no_topology_flush_in_the_dump() {
    let app = heard_on(&[("eth0", 2)]);
    let v = serde_json::to_value(app.state_dump()).unwrap();
    for answer in v["services"][0]["answers"].as_array().unwrap() {
        assert!(answer.get("topology_flushed_secs").is_none(), "{answer}");
    }
}

/// wlan0 back after a loss, eth0's schedules backed off; returns the app
/// with its sent batches captured from the return on.
fn returned_wlan0() -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = heard_on(&[("eth0", 2)]);
    app.send_queries();
    lose_wlan0(&mut app);
    app.send_queries();
    for q in app.scheduler.continuous_mut().values_mut() {
        q.interval = Duration::from_secs(64);
        q.next_due = Instant::now() + Duration::from_secs(64);
    }
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    app.send_queries();
    (app, rx)
}

#[test]
fn the_returning_interface_s_qu_sends_count_as_qu() {
    let (mut app, _rx) = returned_wlan0();
    let before = app.diagnostics.qu_sent;
    startups_due(&mut app);
    app.send_queries();
    assert_eq!(
        app.diagnostics.qu_sent,
        before + 2,
        "enumeration and the _http browse, QU on wlan0"
    );
}

#[test]
fn a_qu_startup_due_with_another_interface_s_qm_query_stays_apart() {
    let (mut app, rx) = returned_wlan0();
    // wlan0's QU browse and eth0's QM browse fall due on the same tick.
    startups_due(&mut app);
    for q in app.scheduler.continuous_mut().values_mut() {
        q.next_due = Instant::now() - Duration::from_millis(1);
    }
    app.send_queries();
    let http: Vec<(bool, Vec<String>)> = sent(&rx)
        .into_iter()
        .filter(|(n, t, _, _)| n == "_http._tcp.local" && *t == rtype::PTR)
        .map(|(_, _, qu, ifaces)| (qu, ifaces))
        .collect();
    assert!(
        http.contains(&(true, vec!["wlan0".to_string()])),
        "wlan0 asks QU alone: {http:?}"
    );
    assert!(
        http.iter().all(|(qu, ifaces)| !qu || ifaces == &["wlan0"]),
        "QU never reaches eth0: {http:?}"
    );
}

#[test]
fn a_flushed_record_with_the_largest_ttl_still_expires() {
    let mut rec = raw_record("test.local.", rtype::A, "A", "192.168.1.20", u32::MAX);
    assert!(rec.is_live());
    rec.topology_flushed_at = Some(Instant::now());
    assert!(!rec.is_live(), "TTL + 1 must not saturate it back to live");
    assert_eq!(rec.remaining_ttl(), 0);
    assert_eq!(record_liveness(&rec), RecordLiveness::Expired);
}

#[test]
fn a_denial_also_heard_on_another_interface_survives_the_loss() {
    let mut app = heard_on(&[("eth0", 2), ("wlan0", 3)]);
    let nsec = |ttl| {
        raw_record(
            INSTANCE,
            rtype::NSEC,
            "NSEC",
            "Test._http._tcp.local. AAAA",
            ttl,
        )
    };
    ingest(&mut app, &on_iface(nsec(4500), "eth0", 2));
    // wlan0's copy has less TTL left: the dump keeps eth0's.
    ingest(&mut app, &on_iface(nsec(120), "wlan0", 3));
    let key = service_key("Test", "_http._tcp.local");
    let dumped = app.address_denials.dump(&key);
    assert_eq!(dumped.len(), 1, "dumped once");
    assert!(
        dumped[0].ttl_remaining_secs > 4000,
        "the copy with most TTL left"
    );
    assert_eq!(
        app.address_denials.denied_types(&key).len(),
        1,
        "listed once"
    );
    lose_wlan0(&mut app);
    assert!(
        !app.address_denials.denied_types(&key).is_empty(),
        "eth0's copy still denies AAAA"
    );
}

#[test]
fn a_flushed_srv_with_the_largest_ttl_gets_no_cache_maintenance() {
    let mut app = heard_on(&[("eth0", 2)]);
    // A second copy of its SRV, TTL u32::MAX, heard on wlan0 only.
    let mut srv = srv_record(u32::MAX);
    srv.source = "192.168.1.3:5353".parse().unwrap();
    ingest(&mut app, &on_iface(srv, "wlan0", 3));
    lose_wlan0(&mut app);
    assert!(app.services()[0].is_active, "eth0 still hears it");
    app.maintain_expiring();
    assert!(
        !app.scheduler
            .maintenance()
            .contains_key(&(INSTANCE.to_string(), rtype::SRV)),
        "{:?}",
        app.scheduler.maintenance()
    );
}

// --- #535: enumeration known answers come from the cache, per interface ---

/// An enumeration answer naming `_http._tcp`, heard on `iface`.
fn enum_answer_on(iface: &str, index: u32) -> browse::RawRecord {
    on_iface(
        raw_record(
            "_services._dns-sd._udp.local.",
            rtype::PTR,
            "PTR",
            "_http._tcp.local.",
            4500,
        ),
        iface,
        index,
    )
}

/// The enumeration known answers by interface: (target, interface).
fn enum_kas(app: &App) -> Vec<(String, String)> {
    let mut kas: Vec<(String, String)> = app
        .known_enum_answers()
        .into_iter()
        .map(|k| (k.ptr_target().unwrap().to_ascii_lowercase(), k.iface))
        .collect();
    kas.sort();
    kas
}

#[test]
fn a_type_heard_on_two_interfaces_is_a_known_answer_on_both() {
    let mut app = heard_on(&[]);
    ingest(&mut app, &enum_answer_on("eth0", 2));
    ingest(&mut app, &enum_answer_on("wlan0", 3));
    assert_eq!(
        enum_kas(&app),
        [
            ("_http._tcp.local".to_string(), "eth0".to_string()),
            ("_http._tcp.local".to_string(), "wlan0".to_string()),
        ]
    );
}

#[test]
fn losing_one_interface_keeps_the_other_s_enumeration_known_answer() {
    let mut app = heard_on(&[]);
    ingest(&mut app, &enum_answer_on("eth0", 2));
    // Heard on wlan0 last.
    ingest(&mut app, &enum_answer_on("wlan0", 3));
    lose_wlan0(&mut app);
    assert_eq!(
        enum_kas(&app),
        [("_http._tcp.local".to_string(), "eth0".to_string())]
    );
}
