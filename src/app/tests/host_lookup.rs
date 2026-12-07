// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Ingest routes a host's records to the services on it, and files a
//! repeated PTR over its row, by lookup rather than by a scan of every
//! service (#656). These pin the routing those lookups must answer.

use super::*;

fn srv(instance: &str, target: &str, ttl: u32) -> browse::RawRecord {
    raw_record(
        &format!("{instance}._http._tcp.local."),
        rtype::SRV,
        "SRV",
        &format!("0 0 80 {target}."),
        ttl,
    )
}

fn ptr(instance: &str) -> browse::RawRecord {
    raw_record(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        &format!("{instance}._http._tcp.local."),
        4500,
    )
}

/// The services whose newest packet is the one carrying `rec`, by
/// instance label, sorted.
fn marked_by(app: &mut App, rec: browse::RawRecord) -> Vec<String> {
    // Bytes no earlier packet carried, so only this one matches.
    let marker = (app.packet_count as u32 + 1).to_be_bytes().to_vec();
    let mut ev = event_for(&rec);
    ev.raw_bytes = marker.clone();
    ingest_packet(app, ev);
    let mut marked: Vec<String> = app
        .services
        .iter()
        .filter(|s| {
            s.last_event
                .as_ref()
                .is_some_and(|ev| ev.raw_bytes == marker)
        })
        .map(|s| s.instance.clone())
        .collect();
    marked.sort();
    marked
}

/// Five services around `test.local`: `Main` lives there, `Alt` names
/// it as an alternate SRV target, `Lapsed` last lived there (its SRV
/// lapsed, its hostname kept), `Moved` named it once and lives on
/// `new.local` now, `Other` never named it.
fn hosts_app() -> App {
    let mut app = App::new().unwrap();
    for name in ["Main", "Alt", "Lapsed", "Moved", "Other"] {
        ingest(&mut app, &ptr(name));
    }
    ingest(&mut app, &srv("Main", "test.local", 120));
    ingest(&mut app, &srv("Alt", "TEST.local", 120));
    ingest(&mut app, &srv("Alt", "alt.local", 120));
    let mut lapsed = srv("Lapsed", "test.local", 120);
    lapsed.received_at = Instant::now() - Duration::from_secs(200);
    ingest(&mut app, &lapsed);
    let mut moved = srv("Moved", "test.local", 120);
    moved.received_at = Instant::now() - Duration::from_secs(200);
    ingest(&mut app, &moved);
    ingest(&mut app, &srv("Moved", "new.local", 120));
    ingest(&mut app, &srv("Other", "other.local", 120));
    app
}

#[test]
fn a_host_record_marks_every_service_on_that_host() {
    let mut app = hosts_app();
    // Only a live SRV puts `Alt` on `test.local`; only its kept
    // hostname puts `Lapsed` there.
    assert_eq!(
        service_of(&app, "Alt").hostname.trim_end_matches('.'),
        "alt.local"
    );
    assert_eq!(
        service_of(&app, "Moved").hostname.trim_end_matches('.'),
        "new.local"
    );
    let a = raw_record("Test.local.", rtype::A, "A", "192.168.1.9", 120);
    assert_eq!(marked_by(&mut app, a), ["Alt", "Lapsed", "Main"]);
    let hinfo = raw_record(
        "test.local.",
        rtype::HINFO,
        "HINFO",
        "\"x86\" \"linux\"",
        120,
    );
    assert_eq!(marked_by(&mut app, hinfo), ["Alt", "Lapsed", "Main"]);
    let moved = raw_record("new.local.", rtype::A, "A", "192.168.1.10", 120);
    assert_eq!(marked_by(&mut app, moved), ["Moved"]);
}

#[test]
fn an_instance_record_marks_its_own_service() {
    let mut app = hosts_app();
    let nsec = raw_record(
        "main._HTTP._tcp.local.",
        rtype::NSEC,
        "NSEC",
        "Main._http._tcp.local. SRV TXT",
        120,
    );
    assert_eq!(marked_by(&mut app, nsec), ["Main"]);
}

#[test]
fn a_repeated_ptr_replaces_its_row() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr("Main"));
    ingest(&mut app, &srv("Main", "test.local", 120));
    let mut folded = ptr("MAIN");
    folded.name = "_HTTP._tcp.local.".to_string();
    for _ in 0..3 {
        ingest(&mut app, &ptr("Main"));
        ingest(&mut app, &folded);
    }
    // The type's store, as filed: the service's view would hide a
    // duplicate row, the cache would still hold (and grow by) it.
    let count = |app: &App| app.records.ptrs_of_type("_http._tcp.local").len();
    assert_eq!(count(&app), 1, "same identity, ASCII case folded");
    ingest(&mut app, &from(ptr("Main"), "192.168.1.77:5353"));
    assert_eq!(
        count(&app),
        2,
        "another responder's copy is a row of its own"
    );
}

#[test]
fn a_dotted_instance_without_wire_labels_still_gets_its_hosts_records() {
    // No wire labels (a hand-built record): the owner splits from its
    // presentation form, the escaped dot inside the instance label
    // (#386). The service it names and the cache's owner key must agree,
    // so the host's records reach it. (An unescaped `Fire.TV` before a
    // known type is no instance of it, so it never splits as one label.)
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr("Main"));
    let mut srv = raw_record(
        "Fire\\.TV._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 fire.local.",
        120,
    );
    srv.owner_labels.clear();
    ingest(&mut app, &srv);
    assert!(
        app.services.iter().any(|s| s.instance == "Fire.TV"),
        "split as one label"
    );
    let a = raw_record("fire.local.", rtype::A, "A", "192.168.1.20", 120);
    assert_eq!(marked_by(&mut app, a), ["Fire.TV"]);
}

/// Instances heard only by their PTRs (passive mode hears no SRV for
/// most), each unresolved; `Middle` also has a subtype and a parked
/// question.
fn ptr_only_app() -> App {
    let mut app = App::new_with(true, None).unwrap();
    for name in ["First", "Middle", "Last"] {
        ingest(&mut app, &ptr(name));
    }
    ingest(
        &mut app,
        &raw_record(
            "_printer._sub._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Middle._http._tcp.local.",
            4500,
        ),
    );
    app.route_own_question("Middle._http._tcp.local.", rtype::SRV, false);
    app
}

#[test]
fn an_srv_promotes_its_own_unresolved_instance_only() {
    // Promotion takes `Middle` out of the middle of the list: the
    // instance moved into its place must still be found by its name.
    let mut app = ptr_only_app();
    ingest(&mut app, &srv("MIDDLE", "middle.local", 120));
    // Found by its name ASCII case folded; the SRV's spelling names it.
    let svc = service_of(&app, "MIDDLE");
    assert_eq!(svc.subtypes, vec![b"_printer".to_vec()]);
    assert_eq!(svc.questions.len(), 1, "the parked question moves along");
    let mut left: Vec<&str> = app
        .unresolved_instances
        .iter()
        .map(|p| p.instance.as_str())
        .collect();
    left.sort();
    assert_eq!(left, ["First", "Last"]);
    // Each one left promotes in turn, with nothing else.
    ingest(&mut app, &srv("Last", "last.local", 120));
    ingest(&mut app, &srv("First", "first.local", 120));
    assert!(app.unresolved_instances.is_empty());
    assert_eq!(app.services.len(), 3);
    assert!(service_of(&app, "Last").subtypes.is_empty());
}

#[test]
fn an_nsec_before_the_srv_notes_its_unresolved_instance() {
    let mut app = ptr_only_app();
    let seen = |app: &App, name: &str| {
        app.unresolved_instances
            .iter()
            .find(|p| p.instance == name)
            .map(|p| p.last_seen)
            .unwrap()
    };
    let (first, middle) = (seen(&app, "First"), seen(&app, "Middle"));
    std::thread::sleep(Duration::from_millis(2));
    let nsec = raw_record(
        "middle._http._TCP.local.",
        rtype::NSEC,
        "NSEC",
        "Middle._http._tcp.local. SRV TXT",
        120,
    );
    ingest(&mut app, &nsec);
    assert!(seen(&app, "Middle") > middle);
    assert_eq!(seen(&app, "First"), first);
}

fn subtype_ptr(subtype: &str, instance: &str) -> browse::RawRecord {
    raw_record(
        &format!("{subtype}._sub._http._tcp.local."),
        rtype::PTR,
        "PTR",
        &format!("{instance}._http._tcp.local."),
        4500,
    )
}

#[test]
fn promotion_carries_every_subtype_once() {
    // Two subtypes, one heard twice in another case: the service gets
    // each once (ASCII case folded), in the order first heard.
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr("Main"));
    ingest(&mut app, &subtype_ptr("_printer", "Main"));
    ingest(&mut app, &subtype_ptr("_scanner", "Main"));
    ingest(&mut app, &subtype_ptr("_PRINTER", "Main"));
    ingest(&mut app, &srv("Main", "main.local", 120));
    assert_eq!(
        service_of(&app, "Main").subtypes,
        vec![b"_printer".to_vec(), b"_scanner".to_vec()]
    );
}

#[test]
fn a_record_on_a_name_both_instance_and_host_reaches_its_service() {
    // An SRV may target its own instance name: a record there is both
    // the instance's and the host's, and still reaches the service.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr("Main"));
    ingest(&mut app, &srv("Main", "Main._http._tcp.local", 120));
    let hinfo = raw_record(
        "Main._http._tcp.local.",
        rtype::HINFO,
        "HINFO",
        "\"x86\" \"linux\"",
        120,
    );
    assert_eq!(marked_by(&mut app, hinfo), ["Main"]);
}
