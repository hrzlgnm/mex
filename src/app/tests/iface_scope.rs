// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #511: SRV/TXT are asked only on the interfaces where their interest
//! was seen (a host's A/AAAA had candidates until #550 made addresses
//! never continuous); PTR browsing asks every usable interface.

use super::per_iface::pin_ifaces;
use super::*;

const INSTANCE: &str = "test._http._tcp.local";

fn app_on(ifaces: &[&str]) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, ifaces);
    let rx = capture(&mut app);
    (app, rx)
}

/// Make every query and interface startup due now, send, and return the
/// questions that went out.
fn send_due(app: &mut App, rx: &mpsc::Receiver<browse::QueryBatch>) -> Vec<browse::QueryRequest> {
    rx.try_iter().count();
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
    for stream in app.scheduler.interface_startups_mut().values_mut() {
        stream.next_due = now;
    }
    app.send_queries();
    rx.try_iter().flatten().collect()
}

/// The interfaces `name`/`rtype` went out on in `sent` (empty: every usable
/// interface), `None` when it didn't.
fn ifaces(sent: &[browse::QueryRequest], name: &str, rtype: u16) -> Option<Vec<String>> {
    let mut found: Option<Vec<String>> = None;
    for q in sent
        .iter()
        .filter(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(name))
    {
        found
            .get_or_insert_with(Vec::new)
            .extend(q.ifaces.iter().cloned());
    }
    found
}

fn interface_startup(app: &mut App, name: &str, rtype: u16, iface: &str) -> bool {
    app.scheduler
        .interface_startups_mut()
        .contains_key(&((name.to_string(), rtype), iface.to_string()))
}

fn eth0() -> Option<Vec<String>> {
    Some(vec!["eth0".to_string()])
}

#[test]
fn a_ptr_seen_on_one_iface_puts_srv_and_txt_there_only() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), eth0());
    assert_eq!(ifaces(&sent, INSTANCE, rtype::TXT), eth0());
    assert_eq!(
        ifaces(&sent, "_http._tcp.local", rtype::PTR),
        Some(Vec::new())
    );
}

#[test]
fn the_ptr_arriving_on_another_iface_starts_an_interface_startup_there() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    send_due(&mut app, &rx);
    assert!(!interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    app.send_queries();
    assert!(interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    assert!(interface_startup(&mut app, INSTANCE, rtype::TXT, "wlan0"));
    // The interface startup asks wlan0 alone; the query keeps asking eth0.
    let sent = send_due(&mut app, &rx);
    let mut srv = ifaces(&sent, INSTANCE, rtype::SRV).unwrap();
    srv.sort();
    assert_eq!(srv, vec!["eth0".to_string(), "wlan0".to_string()]);
}

#[test]
fn an_iface_becoming_usable_asks_only_the_questions_seen_there() {
    let (mut app, rx) = app_on(&["eth0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    send_due(&mut app, &rx);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert!(interface_startup(
        &mut app,
        "_http._tcp.local",
        rtype::PTR,
        "wlan0"
    ));
    assert!(!interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"));
}

#[test]
fn a_record_on_an_unknown_iface_keeps_every_iface_a_candidate() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    ingest(&mut app, &on_iface(ptr_record(4500), "", 0));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), Some(Vec::new()));
}

#[test]
fn an_interface_selection_still_bounds_the_candidates() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    app.interfaces = Some(HashSet::from(["eth0".to_string(), "wlan0".to_string()]));
    ingest(&mut app, &on_iface(ptr_record(4500), "usb0", 4));
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), eth0());
}

#[test]
fn a_scoped_continuous_query_names_its_iface_in_the_view() {
    let (mut app, _rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let view = app.interest_view(&(INSTANCE.to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Continuous);
    assert_eq!(view.continuous_ifaces, vec!["eth0".to_string()]);
}

#[test]
fn an_iface_whose_rows_expired_is_no_longer_asked() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(120), "eth0", 2));
    ingest(&mut app, &on_iface(ptr_record(120), "wlan0", 3));
    app.send_queries();
    // The wlan0 copy runs out (held for a while after expiry).
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        if rec.iface == "wlan0" {
            rec.received_at -= Duration::from_secs(130);
        }
    }
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), eth0());
}

#[test]
fn an_iface_seen_right_after_the_query_started_gets_an_interface_startup() {
    // The SRV query starts at the steady state (eth0 answered, eth0 its only
    // candidate); a PTR on wlan0 before the next poll must still be
    // asked there, not wait for the hourly tick.
    let (mut app, _rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    ingest(&mut app, &on_iface(srv_record(120), "eth0", 2));
    app.send_queries();
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    app.send_queries();
    assert!(interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"));
}

#[test]
fn expired_placing_rows_never_widen_to_every_iface() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(120), "eth0", 2));
    app.send_queries();
    // The PTR runs out but is still held, so the interest lives on.
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        rec.received_at -= Duration::from_secs(130);
    }
    let sent = send_due(&mut app, &rx);
    let srv = ifaces(&sent, INSTANCE, rtype::SRV);
    assert!(
        !srv.as_ref()
            .is_some_and(|l| l.is_empty() || l.contains(&"wlan0".to_string())),
        "SRV asked on {srv:?}"
    );
}

#[test]
fn an_iface_seen_during_the_transmit_hold_is_asked_by_the_restarted_query() {
    // The resume restarts discovery on every candidate interface, so the
    // interface seen meanwhile needs no interface startup of its own.
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_iface(ptr_record(4500), "eth0", 2));
    app.send_queries();
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    ingest(&mut app, &on_iface(ptr_record(4500), "wlan0", 3));
    app.query_tx.transmit().pin(true, true);
    app.send_queries();
    assert!(!interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), Some(Vec::new()));
}

// #643: placement cases the candidate index must keep. Each pins today's
// interfaces before the per-pass index replaces the per-question walk.

fn ptr_to(target: &str, iface: &str, ifindex: u32) -> browse::RawRecord {
    on_iface(
        raw_record("_http._tcp.local.", rtype::PTR, "PTR", target, 4500),
        iface,
        ifindex,
    )
}

fn sorted(found: Option<Vec<String>>) -> Option<Vec<String>> {
    found.map(|mut v| {
        v.sort();
        v
    })
}

fn names(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|s| s.to_string()).collect())
}

#[test]
fn a_subtype_ptr_places_the_instance_on_its_iface() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    ingest(&mut app, &ptr_to("Test._http._tcp.local.", "eth0", 2));
    ingest(
        &mut app,
        &on_iface(
            raw_record(
                "_printer._sub._http._tcp.local.",
                rtype::PTR,
                "PTR",
                "Test._http._tcp.local.",
                4500,
            ),
            "wlan0",
            3,
        ),
    );
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(
        sorted(ifaces(&sent, INSTANCE, rtype::SRV)),
        names(&["eth0", "wlan0"])
    );
}

#[test]
fn a_multi_label_target_places_the_deeper_types_instance() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &ptr_to("a._ipp._http._tcp.local.", "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, "a._ipp._http._tcp.local", rtype::SRV), eth0());
}

#[test]
fn a_promoted_instance_keeps_its_ptrs_iface_and_adds_its_srvs() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    ingest(&mut app, &ptr_to("Test._http._tcp.local.", "eth0", 2));
    app.send_queries();
    // Unresolved, placed by its PTR alone.
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::TXT), eth0());
    ingest(&mut app, &on_iface(srv_record(120), "wlan0", 3));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    // TXT is still unanswered: asked where the PTR and the SRV came in.
    assert_eq!(
        sorted(ifaces(&sent, INSTANCE, rtype::TXT)),
        names(&["eth0", "wlan0"])
    );
}

#[test]
fn wire_case_variants_place_one_question_set() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    ingest(&mut app, &ptr_to("Test._http._tcp.local.", "eth0", 2));
    ingest(&mut app, &ptr_to("TEST._http._tcp.local.", "wlan0", 3));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(
        sorted(ifaces(&sent, INSTANCE, rtype::SRV)),
        names(&["eth0", "wlan0"])
    );
    let srv_queries = app
        .scheduler
        .continuous()
        .keys()
        .filter(|k| k.1 == rtype::SRV && k.0.eq_ignore_ascii_case(INSTANCE))
        .count();
    assert_eq!(srv_queries, 1);
}

#[test]
fn a_goodbye_ptr_places_nothing_next_to_a_live_one() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    ingest(&mut app, &ptr_to("Test._http._tcp.local.", "eth0", 2));
    let mut bye = ptr_to("Test._http._tcp.local.", "wlan0", 3);
    bye.ttl = 0;
    ingest(&mut app, &bye);
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, INSTANCE, rtype::SRV), eth0());
}

#[test]
fn instances_of_one_type_are_each_asked_on_their_own_iface() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &ptr_to("A._http._tcp.local.", "eth0", 2));
    ingest(&mut app, &ptr_to("B._http._tcp.local.", "wlan0", 3));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(ifaces(&sent, "a._http._tcp.local", rtype::SRV), eth0());
    assert_eq!(
        ifaces(&sent, "b._http._tcp.local", rtype::TXT),
        names(&["wlan0"])
    );
}
