// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #558: an instance's SRV and TXT questions list its host's addresses
//! as known answers, so the responder needn't repeat them as additional
//! records within a second of its last multicast (RFC 6762 §6, §7.1).

use super::*;

const INSTANCE: &str = "Test._http._tcp.local";

/// An address of `host`, heard from the test source.
fn address(host: &str, rtype: u16, rdata: &str, ttl: u32) -> browse::RawRecord {
    let label = if rtype == rtype::A { "A" } else { "AAAA" };
    let mut r = raw_record(host, rtype, label, rdata, ttl);
    r.flush_bit = true;
    r
}

/// The responder that named `Test` (its PTR came from 192.168.1.2) and
/// its addresses, the first of them the PTR's source.
fn app_with_responder() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(
        &mut app,
        &address("Responder.local.", rtype::A, "192.168.1.2", 120),
    );
    ingest(
        &mut app,
        &address("Responder.local.", rtype::AAAA, "fd00::2", 120),
    );
    app
}

/// Send every continuous query now and return the batch handed over.
fn send_all_due(app: &mut App) -> Vec<browse::QueryRequest> {
    let rx = capture(app);
    // The first tick starts the continuous queries (20-120 ms out).
    app.send_queries();
    rx.try_iter().for_each(drop);
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
    app.send_queries();
    rx.try_iter().flatten().collect()
}

/// The host addresses a question lists: (owner, address, TTL, interface).
fn host_kas(q: &browse::QueryRequest) -> Vec<(String, String, u32, String)> {
    let mut out: Vec<_> = q
        .known_answers
        .iter()
        .filter_map(|ka| match &ka.record {
            browse::KnownRecord::Address { owner, addr } => {
                Some((owner.clone(), addr.to_string(), ka.ttl, ka.iface.clone()))
            }
            browse::KnownRecord::Ptr { .. } => None,
        })
        .collect();
    out.sort();
    out
}

fn question(batch: &[browse::QueryRequest], rtype: TYPE) -> &browse::QueryRequest {
    batch
        .iter()
        .find(|q| q.record_type == rtype && q.name.eq_ignore_ascii_case(INSTANCE))
        .unwrap_or_else(|| panic!("no {rtype:?} question for {INSTANCE}: {batch:#?}"))
}

/// Age every cached row of `host` by `by`.
fn age_host(app: &mut App, host: &str, by: Duration) {
    for r in app.records.host_rows_mut(host) {
        r.received_at -= by;
    }
}

#[test]
fn an_unresolved_instance_lists_the_addresses_of_the_responder_that_named_it() {
    let mut app = app_with_responder();
    let batch = send_all_due(&mut app);
    for rt in [TYPE::SRV, TYPE::TXT] {
        let kas = host_kas(question(&batch, rt));
        let listed: Vec<(&str, &str)> = kas
            .iter()
            .map(|(owner, addr, _, _)| (owner.as_str(), addr.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("Responder.local", "192.168.1.2"),
                ("Responder.local", "fd00::2")
            ],
            "{rt:?}"
        );
        // With their remaining TTL, at least half of it left.
        assert!(kas.iter().all(|(_, _, ttl, _)| (60..=120).contains(ttl)));
    }
}

#[test]
fn a_held_srv_s_target_supplies_the_addresses() {
    let mut app = app_with_responder();
    let mut srv = srv_record(120);
    srv.rdata = "0 0 80 Target.local.".to_string();
    ingest(&mut app, &srv);
    ingest(
        &mut app,
        &address("Target.local.", rtype::A, "10.0.0.9", 120),
    );
    let batch = send_all_due(&mut app);
    // The SRV is answered; the TXT is still asked.
    let kas = host_kas(question(&batch, TYPE::TXT));
    let listed: Vec<&str> = kas.iter().map(|(_, addr, _, _)| addr.as_str()).collect();
    assert_eq!(listed, ["10.0.0.9"]);
}

#[test]
fn an_address_under_half_its_ttl_or_gone_is_not_listed() {
    let mut app = app_with_responder();
    age_host(&mut app, "Responder.local", Duration::from_secs(61));
    let batch = send_all_due(&mut app);
    assert!(host_kas(question(&batch, TYPE::SRV)).is_empty());

    let mut app = app_with_responder();
    ingest(
        &mut app,
        &address("Responder.local.", rtype::AAAA, "fd00::2", 0),
    );
    let batch = send_all_due(&mut app);
    let listed: Vec<String> = host_kas(question(&batch, TYPE::SRV))
        .into_iter()
        .map(|(_, addr, _, _)| addr)
        .collect();
    assert_eq!(
        listed,
        ["192.168.1.2"],
        "the goodbye's address is not listed"
    );
}

#[test]
fn an_address_keeps_the_interface_it_was_heard_on() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    let mut a = address("Responder.local.", rtype::A, "192.168.1.2", 120);
    a.iface = "eth1".to_string();
    ingest(&mut app, &a);
    let batch = send_all_due(&mut app);
    let ifaces: Vec<String> = host_kas(question(&batch, TYPE::SRV))
        .into_iter()
        .map(|(_, _, _, iface)| iface)
        .collect();
    assert_eq!(ifaces, ["eth1"]);
}

#[test]
fn without_a_known_host_address_nothing_is_listed() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    // An address of another device, not the source that named `Test`.
    ingest(
        &mut app,
        &address("Other.local.", rtype::A, "192.168.1.99", 120),
    );
    let batch = send_all_due(&mut app);
    for rt in [TYPE::SRV, TYPE::TXT] {
        assert!(question(&batch, rt).known_answers.is_empty(), "{rt:?}");
    }
}

#[test]
fn ptr_questions_list_only_ptr_answers() {
    let mut app = app_with_responder();
    let batch = send_all_due(&mut app);
    for q in batch.iter().filter(|q| q.record_type == TYPE::PTR) {
        assert!(
            q.known_answers.iter().all(|ka| ka.ptr_target().is_some()),
            "{q:#?}"
        );
    }
}

#[test]
fn cache_maintenance_of_an_srv_lists_no_host_addresses() {
    let mut app = app_with_responder();
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &address("test.local.", rtype::A, "192.168.1.2", 120),
    );
    // The SRV at 80% of its TTL, its first maintenance due.
    for r in app.records.instance_rows_mut(INSTANCE) {
        r.received_at -= Duration::from_secs(97);
    }
    let rx = capture(&mut app);
    app.maintain_expiring();
    app.send_queries();
    let batch: Vec<browse::QueryRequest> = rx.try_iter().flatten().collect();
    let srv = question(&batch, TYPE::SRV);
    assert!(srv.known_answers.is_empty(), "{srv:#?}");
}
