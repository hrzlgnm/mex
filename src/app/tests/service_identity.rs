// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Instance identity (#386): instance `a.b` of `_x._tcp.local` and
//! instance `a` of `b._x._tcp.local` read the same once flattened. Names
//! are keyed in presentation form, so the first is `a\.b._x._tcp.local`
//! and the two never share a key, a denial, a finding, a question, a
//! refresh row or a query.

use super::*;

/// Well-formed: one instance label `a.b`.
const DOTTED: &str = "a\\.b._x._tcp.local.";
/// Malformed: instance `a` of the type `b._x._tcp.local`.
const PLAIN: &str = "a.b._x._tcp.local.";

fn srv(owner: &str, port: u16) -> browse::RawRecord {
    let mut srv = raw_record(
        owner,
        rtype::SRV,
        "SRV",
        &format!("0 0 {port} h.local."),
        120,
    );
    srv.flush_bit = true;
    srv
}

/// Both instances live on host `h.local`, each with its own SRV and TXT.
fn colliding_app() -> App {
    let mut app = App::new().unwrap();
    for (owner, port, txt) in [(DOTTED, 80, "who=dotted"), (PLAIN, 81, "who=plain")] {
        ingest(&mut app, &srv(owner, port));
        ingest(&mut app, &raw_record(owner, rtype::TXT, "TXT", txt, 120));
    }
    ingest(
        &mut app,
        &raw_record("h.local.", rtype::AAAA, "AAAA", "fd00::1", 120),
    );
    app
}

fn service<'a>(app: &'a App, instance: &str, service_type: &str) -> &'a ServiceEntry {
    app.services
        .iter()
        .find(|s| s.instance == instance && s.service_type == service_type)
        .unwrap_or_else(|| panic!("no service {instance} of {service_type}"))
}

fn dotted(app: &App) -> &ServiceEntry {
    service(app, "a.b", "_x._tcp.local")
}

fn plain(app: &App) -> &ServiceEntry {
    service(app, "a", "b._x._tcp.local")
}

fn rows_of<'a>(app: &'a App, svc: &'a ServiceEntry, rtype: u16) -> Vec<&'a browse::RawRecord> {
    app.service_answers(svc)
        .into_iter()
        .filter(|r| r.rtype == rtype)
        .collect()
}

#[test]
fn colliding_instances_are_two_services_with_their_own_rows() {
    let app = colliding_app();
    assert_eq!(app.services.len(), 2);
    for (svc, port, txt) in [
        (dotted(&app), 80, "who=dotted"),
        (plain(&app), 81, "who=plain"),
    ] {
        assert_eq!(svc.port, port);
        let txts = rows_of(&app, svc, rtype::TXT);
        assert_eq!(txts.len(), 1, "{}: {txts:?}", svc.instance);
        assert_eq!(txts[0].rdata, txt);
        assert_eq!(rows_of(&app, svc, rtype::SRV).len(), 1);
    }
}

#[test]
fn legacy_denial_keeps_addresses_off_only_its_own_instance() {
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record(DOTTED, rtype::NSEC, "NSEC", &format!("{DOTTED} AAAA"), 120),
    );
    assert!(
        rows_of(&app, dotted(&app), rtype::AAAA).is_empty(),
        "denied on a.b"
    );
    assert_eq!(
        rows_of(&app, plain(&app), rtype::AAAA).len(),
        1,
        "kept on a"
    );
}

#[test]
fn own_question_is_filed_on_its_instance_only() {
    let mut app = colliding_app();
    app.route_own_question(DOTTED, rtype::SRV, false);
    assert_eq!(dotted(&app).questions.len(), 1);
    assert!(plain(&app).questions.is_empty());
}

#[test]
fn observed_question_is_filed_on_its_instance_only() {
    let mut app = colliding_app();
    app.ingest_event(&query_event(
        PLAIN,
        rtype::TXT,
        "TXT",
        false,
        Vec::new(),
        remote_source(),
    ));
    assert_eq!(plain(&app).questions.len(), 1);
    assert!(dotted(&app).questions.is_empty());
}

#[test]
fn sighting_resolves_to_the_instance_it_names() {
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record(DOTTED, 15, "TYPE15", "rdlength=9", 120),
    );
    let found = findings_of(&app, anomalies::AnomalyKind::UnsupportedType);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].service, "a\\.b._x._tcp.local");
}

#[test]
fn type_format_finding_lands_on_the_malformed_instance_only() {
    let app = colliding_app();
    let found = findings_of(&app, anomalies::AnomalyKind::TypeFormat);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].service, "a.b._x._tcp.local");
    // The message shows the type as it reads, without escapes.
    assert!(
        found[0].message.starts_with("bad type b._x._tcp.local:"),
        "{}",
        found[0].message
    );
}

#[test]
fn maintenance_state_is_kept_per_instance() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv(DOTTED, 80));
    let dotted_key = ("a\\.b._x._tcp.local".to_string(), rtype::SRV);
    let plain_key = ("a.b._x._tcp.local".to_string(), rtype::SRV);
    assert!(app.has_live_answer(&dotted_key));
    assert!(
        !app.has_live_answer(&plain_key),
        "a.b's SRV is no answer for a"
    );
    assert!(app.has_fresh_unique_answer(&dotted_key));
    assert!(!app.has_fresh_unique_answer(&plain_key));
}

#[test]
fn query_interests_are_kept_per_instance() {
    let app = colliding_app();
    let desired = app.desired_continuous();
    for rtype in [rtype::SRV, rtype::TXT] {
        assert_eq!(
            desired.get(&("a\\.b._x._tcp.local".to_string(), rtype)),
            Some(&"a\\.b._x._tcp.local".to_string())
        );
        assert_eq!(
            desired.get(&("a.b._x._tcp.local".to_string(), rtype)),
            Some(&"a.b._x._tcp.local".to_string())
        );
    }
}

#[test]
fn expiry_keeps_each_instance_on_its_own_records() {
    let mut app = colliding_app();
    // Only the malformed instance's TXT runs out.
    for rec in app
        .records
        .instance_rows_mut("a.b._x._tcp.local")
        .iter_mut()
        .filter(|r| r.rtype == rtype::TXT)
    {
        rec.received_at = Instant::now() - Duration::from_secs(121);
    }
    app.evict_expired();
    let live: Vec<_> = app
        .desired_continuous()
        .into_keys()
        .filter(|(_, rtype)| *rtype == rtype::TXT)
        .collect();
    assert!(live.contains(&("a\\.b._x._tcp.local".to_string(), rtype::TXT)));
    assert_eq!(app.services.len(), 2, "both still within their SRV");
}

#[test]
fn state_dump_lists_colliding_instances_apart() {
    let mut app = colliding_app();
    app.route_own_question(DOTTED, rtype::SRV, false);
    let dump = app.state_dump();
    assert_eq!(dump.services.len(), 2);
    let find = |instance: &str| {
        dump.services
            .iter()
            .find(|s| s.instance == instance)
            .unwrap_or_else(|| panic!("no dumped {instance}"))
    };
    assert_eq!(find("a.b").service_type, "_x._tcp.local");
    assert_eq!(find("a").service_type, "b._x._tcp.local");
    assert_eq!(find("a.b").questions.len(), 1);
    assert!(find("a").questions.is_empty());
}

#[test]
fn late_ptr_for_dotted_instance_finds_its_service() {
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record("_x._tcp.local.", rtype::PTR, "PTR", DOTTED, 4500),
    );
    assert!(app.unresolved_instances.is_empty());
    assert_eq!(rows_of(&app, dotted(&app), rtype::PTR).len(), 1);
    assert!(rows_of(&app, plain(&app), rtype::PTR).is_empty());
}

#[test]
fn views_show_names_without_escapes() {
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record("_x._tcp.local.", rtype::PTR, "PTR", DOTTED, 4500),
    );
    // The PTR row's target reads as the instance name, unescaped.
    let ptr = rows_of(&app, dotted(&app), rtype::PTR)[0].clone();
    assert_eq!(
        browse::display_rdata(ptr.rtype, &ptr.rdata),
        "a.b._x._tcp.local."
    );
    // TXT text keeps its backslashes.
    assert_eq!(browse::display_rdata(rtype::TXT, "k=a\\.b"), "k=a\\.b");
}

#[test]
fn unresolved_dotted_instance_is_dumped_under_its_own_name() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record("_x._tcp.local.", rtype::PTR, "PTR", DOTTED, 4500),
    );
    let dump = app.state_dump();
    let names: Vec<_> = dump.unresolved.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["a\\.b._x._tcp.local"]);
}

#[test]
fn known_type_split_keeps_an_escaped_dot_in_the_instance() {
    // Owners without wire labels fall back to known types.
    let mut app = App::new().unwrap();
    app.scheduler
        .known_types_mut()
        .insert("_x._tcp.local".to_string());
    assert_eq!(
        app.split_instance_type("a\\.b._x._tcp.local"),
        Some(("a.b".to_string(), "_x._tcp.local".to_string()))
    );
    // The dot before the known type is escaped: no label starts there.
    assert_eq!(app.split_instance_type("a\\._x._tcp.local"), None);
}

#[test]
fn ptr_to_a_deeper_target_files_on_the_instance_its_labels_name() {
    // `_x._tcp.local` browsing to instance `a` of `b._x._tcp.local`
    // (labels a, b, _x, _tcp, local): the prefix `a.b` is two labels,
    // so it never names the dotted instance `a\.b`.
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record("_x._tcp.local.", rtype::PTR, "PTR", PLAIN, 4500),
    );
    assert!(app.unresolved_instances.is_empty());
    assert!(
        rows_of(&app, dotted(&app), rtype::PTR).is_empty(),
        "not a.b's PTR"
    );
    assert_eq!(rows_of(&app, plain(&app), rtype::PTR).len(), 1);
}

#[test]
fn ptr_to_a_deeper_target_parks_under_its_own_type() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record("_x._tcp.local.", rtype::PTR, "PTR", PLAIN, 4500),
    );
    let pending: Vec<_> = app
        .unresolved_instances
        .iter()
        .map(|p| (p.instance.as_str(), p.service_type.as_str()))
        .collect();
    assert_eq!(pending, [("a", "b._x._tcp.local")]);
}

#[test]
fn subtype_ptr_to_a_deeper_target_files_on_the_instance_its_labels_name() {
    let mut app = colliding_app();
    ingest(
        &mut app,
        &raw_record("_s._sub._x._tcp.local.", rtype::PTR, "PTR", PLAIN, 4500),
    );
    assert!(app.unresolved_instances.is_empty());
    assert!(dotted(&app).subtypes.is_empty(), "not a.b's subtype");
    assert_eq!(plain(&app).subtypes, [b"_s".to_vec()]);
}

#[test]
fn ptr_target_outside_its_type_stays_the_instance_of_that_type() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_x._tcp.local.",
            rtype::PTR,
            "PTR",
            "foo._y._tcp.local.",
            4500,
        ),
    );
    let pending: Vec<_> = app
        .unresolved_instances
        .iter()
        .map(|p| (p.instance.as_str(), p.service_type.as_str()))
        .collect();
    assert_eq!(pending, [("foo._y._tcp.local", "_x._tcp.local")]);
}

#[test]
fn deeper_ptr_target_without_wire_labels_splits_its_name() {
    let mut ptr = raw_record("_x._tcp.local.", rtype::PTR, "PTR", PLAIN, 4500);
    ptr.ptr_target_labels = None;
    assert_eq!(
        App::ptr_instance(&ptr, PLAIN.trim_end_matches('.'), "_x._tcp.local"),
        ("a".to_string(), "b._x._tcp.local".to_string())
    );
}

#[test]
fn ptr_target_with_disagreeing_wire_labels_stays_whole() {
    // Never from the parser: one wire label for a three-label prefix.
    let mut ptr = raw_record("_x._tcp.local.", rtype::PTR, "PTR", PLAIN, 4500);
    ptr.ptr_target_labels = Some(vec![b"a".to_vec()]);
    assert_eq!(
        App::ptr_instance(&ptr, PLAIN.trim_end_matches('.'), "_x._tcp.local"),
        ("a.b._x._tcp.local".to_string(), "_x._tcp.local".to_string())
    );
}

#[test]
fn known_type_split_rejects_a_multi_label_instance() {
    let mut app = App::new().unwrap();
    app.scheduler
        .known_types_mut()
        .insert("_x._tcp.local".to_string());
    assert_eq!(app.split_instance_type("a.b._x._tcp.local"), None);
}

#[test]
fn srv_target_checks_measure_wire_labels_not_escapes() {
    // 63 bytes on the wire (valid), 64 characters once its backslash is
    // escaped.
    let label = format!("{}\\\\", "h".repeat(62));
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            DOTTED,
            rtype::SRV,
            "SRV",
            &format!("0 0 80 {label}.local."),
            120,
        ),
    );
    // One label `foo.local`, not a name under `.local`.
    ingest(
        &mut app,
        &raw_record(PLAIN, rtype::SRV, "SRV", "0 0 81 foo\\.local.", 120),
    );
    let found = findings_of(&app, anomalies::AnomalyKind::SrvTarget);
    let messages: Vec<_> = found
        .iter()
        .map(|a| (a.service.as_str(), a.message.as_str()))
        .collect();
    assert_eq!(
        messages,
        [("a.b._x._tcp.local", "target needs unicast DNS")],
        "{found:?}"
    );
}

#[test]
fn host_views_show_names_without_escapes() {
    assert_eq!(App::short_hostname("a\\.b.local."), "a.b");
    let device = crate::devices::DeviceName {
        names: vec!["a\\.b.local".to_string()],
        inferred: false,
    };
    assert_eq!(device.display(), "a.b");
}
