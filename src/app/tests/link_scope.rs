// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #511: SRV/TXT/A/AAAA are asked only on the links where their
//! interest was seen; PTR browsing asks every usable link.

use super::per_link::pin_links;
use super::*;

const INSTANCE: &str = "test._http._tcp.local";
const HOST: &str = "test.local";

fn app_on(links: &[&str]) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_links(&mut app, links);
    let rx = capture(&mut app);
    (app, rx)
}

/// Make every stream and link stream due now, send, and return the
/// questions that went out.
fn send_due(app: &mut App, rx: &mpsc::Receiver<browse::QueryBatch>) -> Vec<browse::QueryRequest> {
    rx.try_iter().count();
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
    for stream in app.scheduler.link_streams_mut().values_mut() {
        stream.next_due = now;
    }
    app.send_queries();
    rx.try_iter().flatten().collect()
}

/// The links `name`/`rtype` went out on in `sent` (empty: every usable
/// link), `None` when it didn't.
fn links(sent: &[browse::QueryRequest], name: &str, rtype: u16) -> Option<Vec<String>> {
    let mut found: Option<Vec<String>> = None;
    for q in sent
        .iter()
        .filter(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(name))
    {
        found
            .get_or_insert_with(Vec::new)
            .extend(q.links.iter().cloned());
    }
    found
}

fn link_stream(app: &mut App, name: &str, rtype: u16, link: &str) -> bool {
    app.scheduler
        .link_streams_mut()
        .contains_key(&((name.to_string(), rtype), link.to_string()))
}

fn eth0() -> Option<Vec<String>> {
    Some(vec!["eth0".to_string()])
}

#[test]
fn a_ptr_seen_on_one_link_puts_srv_and_txt_there_only() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, INSTANCE, rtype::SRV), eth0());
    assert_eq!(links(&sent, INSTANCE, rtype::TXT), eth0());
    assert_eq!(
        links(&sent, "_http._tcp.local", rtype::PTR),
        Some(Vec::new())
    );
}

#[test]
fn an_srv_seen_on_one_link_puts_its_host_s_addresses_there_only() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    ingest(&mut app, &on_link(srv_record(120), "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, HOST, rtype::A), eth0());
    assert_eq!(links(&sent, HOST, rtype::AAAA), eth0());
}

#[test]
fn the_ptr_arriving_on_another_link_starts_a_link_stream_there() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    send_due(&mut app, &rx);
    assert!(!link_stream(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    ingest(&mut app, &on_link(ptr_record(4500), "wlan0", 3));
    app.send_queries();
    assert!(link_stream(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    assert!(link_stream(&mut app, INSTANCE, rtype::TXT, "wlan0"));
    // The link stream asks wlan0 alone; the stream keeps asking eth0.
    let sent = send_due(&mut app, &rx);
    let mut srv = links(&sent, INSTANCE, rtype::SRV).unwrap();
    srv.sort();
    assert_eq!(srv, vec!["eth0".to_string(), "wlan0".to_string()]);
}

#[test]
fn a_link_becoming_usable_asks_only_the_questions_seen_there() {
    let (mut app, rx) = app_on(&["eth0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    send_due(&mut app, &rx);
    pin_links(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert!(link_stream(
        &mut app,
        "_http._tcp.local",
        rtype::PTR,
        "wlan0"
    ));
    assert!(!link_stream(&mut app, INSTANCE, rtype::SRV, "wlan0"));
}

#[test]
fn a_record_on_an_unknown_link_keeps_every_link_a_candidate() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    ingest(&mut app, &on_link(ptr_record(4500), "", 0));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, INSTANCE, rtype::SRV), Some(Vec::new()));
}

#[test]
fn an_interface_selection_still_bounds_the_candidates() {
    let (mut app, rx) = app_on(&["eth0", "wlan0", "usb0"]);
    app.interfaces = Some(HashSet::from(["eth0".to_string(), "wlan0".to_string()]));
    ingest(&mut app, &on_link(ptr_record(4500), "usb0", 4));
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, INSTANCE, rtype::SRV), eth0());
}

#[test]
fn a_scoped_browse_names_its_link_in_the_view() {
    let (mut app, _rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    let view = app.interest_view(&(INSTANCE.to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Browse);
    assert_eq!(view.browse_links, vec!["eth0".to_string()]);
}

#[test]
fn a_link_whose_rows_expired_is_no_longer_asked() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(120), "eth0", 2));
    ingest(&mut app, &on_link(ptr_record(120), "wlan0", 3));
    app.send_queries();
    // The wlan0 copy runs out (held for a while after expiry).
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        if rec.iface == "wlan0" {
            rec.received_at -= Duration::from_secs(130);
        }
    }
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, INSTANCE, rtype::SRV), eth0());
}

#[test]
fn a_link_seen_right_after_the_stream_started_gets_a_link_stream() {
    // The SRV stream starts dampened (eth0 answered, eth0 its only
    // candidate); a PTR on wlan0 before the next poll must still be
    // asked there, not wait for the hourly tick.
    let (mut app, _rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    ingest(&mut app, &on_link(srv_record(120), "eth0", 2));
    app.send_queries();
    ingest(&mut app, &on_link(ptr_record(4500), "wlan0", 3));
    app.send_queries();
    assert!(link_stream(&mut app, INSTANCE, rtype::SRV, "wlan0"));
}

#[test]
fn expired_placing_rows_never_widen_to_every_link() {
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(120), "eth0", 2));
    app.send_queries();
    // The PTR runs out but is still held, so the interest lives on.
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        rec.received_at -= Duration::from_secs(130);
    }
    let sent = send_due(&mut app, &rx);
    let srv = links(&sent, INSTANCE, rtype::SRV);
    assert!(
        !srv.as_ref()
            .is_some_and(|l| l.is_empty() || l.contains(&"wlan0".to_string())),
        "SRV asked on {srv:?}"
    );
}

#[test]
fn a_link_seen_during_the_transmit_hold_is_asked_by_the_restarted_stream() {
    // The resume restarts discovery on every candidate link, so the
    // link seen meanwhile needs no link stream of its own.
    let (mut app, rx) = app_on(&["eth0", "wlan0"]);
    ingest(&mut app, &on_link(ptr_record(4500), "eth0", 2));
    app.send_queries();
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    ingest(&mut app, &on_link(ptr_record(4500), "wlan0", 3));
    app.query_tx.transmit().pin(true, true);
    app.send_queries();
    assert!(!link_stream(&mut app, INSTANCE, rtype::SRV, "wlan0"));
    let sent = send_due(&mut app, &rx);
    assert_eq!(links(&sent, INSTANCE, rtype::SRV), Some(Vec::new()));
}
