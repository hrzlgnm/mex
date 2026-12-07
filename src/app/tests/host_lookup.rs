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

/// A goodbye (TTL 0) copy of `rec`.
fn goodbye(mut rec: browse::RawRecord) -> browse::RawRecord {
    rec.ttl = 0;
    rec
}

#[test]
fn a_goodbye_marks_the_services_its_names_reach() {
    // #661: by the record's own name and a PTR's target, each matched as
    // a full instance name, a host (last-known or live alternate SRV
    // target) or a bare instance label.
    let mut app = hosts_app();
    let a = goodbye(raw_record("TEST.local.", rtype::A, "A", "192.168.1.9", 120));
    assert_eq!(marked_by(&mut app, a), ["Alt", "Lapsed", "Main"]);
    let txt = goodbye(raw_record(
        "Other._HTTP._tcp.local.",
        rtype::TXT,
        "TXT",
        "a=b",
        120,
    ));
    assert_eq!(marked_by(&mut app, txt), ["Other"]);
    let ptr = goodbye(ptr("MOVED"));
    assert_eq!(marked_by(&mut app, ptr), ["Moved"]);
    let bare = goodbye(raw_record("main.", rtype::A, "A", "192.168.1.30", 120));
    assert_eq!(marked_by(&mut app, bare), ["Main"]);
    let stranger = goodbye(raw_record(
        "nobody.local.",
        rtype::A,
        "A",
        "192.168.1.31",
        120,
    ));
    assert!(marked_by(&mut app, stranger).is_empty());
}

#[test]
fn a_goodbye_naming_a_lapsed_service_sends_it_gone() {
    // A service never enumerated, its only SRV lapsed: the next goodbye
    // naming it, by full instance name or bare label, sends it gone; one
    // naming another service leaves it.
    for name in ["Solo._http._tcp.local.", "SOLO."] {
        let mut app = App::new().unwrap();
        let mut srv = srv("Solo", "solo.local", 120);
        srv.received_at = Instant::now() - Duration::from_secs(200);
        ingest(&mut app, &srv);
        assert!(service_of(&app, "Solo").is_active);
        ingest(
            &mut app,
            &goodbye(raw_record(
                "Else._http._tcp.local.",
                rtype::TXT,
                "TXT",
                "",
                120,
            )),
        );
        assert!(service_of(&app, "Solo").is_active, "{name}: not named");
        ingest(
            &mut app,
            &goodbye(raw_record(name, rtype::TXT, "TXT", "", 120)),
        );
        assert!(!service_of(&app, "Solo").is_active, "{name}");
    }
}

#[test]
fn the_instance_list_keeps_its_indexes_through_a_removal() {
    // Taking an entry out moves the last one into its slot: both the
    // name and the label index follow it, the label's list in list order.
    let mut list = Services::default();
    for (instance, ty) in [
        ("Main", "_http._tcp.local"),
        ("main", "_ipp._tcp.local"),
        ("Other", "_http._tcp.local"),
        ("MAIN", "_ssh._tcp.local"),
    ] {
        list.push(bare_service_of(instance, ty));
    }
    assert_eq!(list.by_label("main"), [0, 1, 3]);
    let gone = list.swap_remove(0);
    assert_eq!(gone.service_type, "_http._tcp.local");
    assert_eq!(list.by_label("main"), [0, 1], "MAIN moved into slot 0");
    assert_eq!(list[0].service_type, "_ssh._tcp.local");
    assert_eq!(list.by_key("main._ssh._tcp.local"), Some(0));
    assert_eq!(list.by_key("main._http._tcp.local"), None);
    assert_eq!(list.by_label("other"), [2]);
    let gone = list.swap_remove(2);
    assert_eq!(gone.instance, "Other");
    assert!(list.by_label("other").is_empty());
    assert_eq!(list.by_label("main"), [0, 1]);
}

fn bare_service_of(instance: &str, service_type: &str) -> ServiceEntry {
    let mut svc = super::view::bare_service(instance, "", 0);
    svc.service_type = service_type.to_string();
    svc
}

#[test]
fn a_goodbye_naming_several_services_sends_only_the_first_gone() {
    // A bare label two lapsed services share: as before #661, the
    // first in list order goes gone, the other stays until eviction.
    let mut app = App::new().unwrap();
    for ty in ["_http._tcp.local", "_ipp._tcp.local"] {
        let mut srv = raw_record(
            &format!("Solo.{ty}."),
            rtype::SRV,
            "SRV",
            "0 0 80 solo.local.",
            120,
        );
        srv.received_at = Instant::now() - Duration::from_secs(200);
        ingest(&mut app, &srv);
    }
    ingest(
        &mut app,
        &goodbye(raw_record("solo.", rtype::TXT, "TXT", "", 120)),
    );
    let active: Vec<(&str, bool)> = app
        .services
        .iter()
        .map(|s| (s.service_type.as_str(), s.is_active))
        .collect();
    assert_eq!(
        active,
        [("_http._tcp.local", false), ("_ipp._tcp.local", true)]
    );
}

#[test]
fn a_goodbye_for_the_root_name_marks_services_that_name_no_host() {
    // An SRV whose target is the root (RFC 6763 §6.1's "service not
    // available") names no host: a goodbye whose name or PTR target is
    // the root reaches that service, and no service on a real host.
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv("Down", "", 120));
    ingest(&mut app, &srv("Up", "up.local", 120));
    assert_eq!(service_of(&app, "Down").hostname, ".");
    let rooted = goodbye(raw_record(".", rtype::A, "A", "192.168.1.40", 120));
    assert_eq!(marked_by(&mut app, rooted), ["Down"]);
    let ptr = goodbye(raw_record("_http._tcp.local.", rtype::PTR, "PTR", ".", 120));
    assert_eq!(marked_by(&mut app, ptr), ["Down"]);
}
