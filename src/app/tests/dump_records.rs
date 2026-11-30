// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The state dump's `records` section (#473): the raw record cache,
//! by store and owner, read only through `App::state_dump()`.

use super::*;

const STORES: [&str; 4] = ["ptr", "subtypes", "instances", "hosts"];

fn records(app: &App) -> serde_json::Value {
    serde_json::to_value(app.state_dump()).unwrap()["records"].clone()
}

#[test]
fn every_store_is_listed_even_when_empty() {
    let app = App::new_with(true, None).unwrap();
    let records = records(&app);
    for store in STORES {
        assert_eq!(records[store], serde_json::json!([]), "store {store}");
    }
}

/// The owner keys of one store, in dump order.
fn owners(records: &serde_json::Value, store: &str) -> Vec<String> {
    records[store]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["owner"].as_str().unwrap().to_string())
        .collect()
}

/// The rows of one owner: `(rtype_str, rdata, ttl)`.
fn rows(records: &serde_json::Value, store: &str, owner: &str) -> Vec<(String, String, u64)> {
    records[store]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["owner"] == owner)
        .unwrap_or_else(|| panic!("no {store} owner {owner}"))["answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["rtype_str"].as_str().unwrap().to_string(),
                r["rdata"].as_str().unwrap().to_string(),
                r["ttl"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn row(rtype_str: &str, rdata: &str, ttl: u64) -> (String, String, u64) {
    (rtype_str.to_string(), rdata.to_string(), ttl)
}

#[test]
fn a_service_files_under_its_type_instance_and_host() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &txt_record("a=1"));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    let records = records(&app);
    assert_eq!(owners(&records, "ptr"), ["_http._tcp.local"]);
    assert_eq!(
        rows(&records, "ptr", "_http._tcp.local"),
        [row("PTR", "Test._http._tcp.local.", 4500)]
    );
    // Rows in first-seen order, as the cache keeps them.
    assert_eq!(
        rows(&records, "instances", "test._http._tcp.local"),
        [
            row("SRV", "0 0 80 test.local.", 120),
            row("TXT", "a=1", 120)
        ]
    );
    assert_eq!(
        rows(&records, "hosts", "test.local"),
        [row("A", "192.168.1.2", 120)]
    );
    assert_eq!(owners(&records, "subtypes"), Vec::<String>::new());
    // Same row shape as `answers` rows.
    let srv = &records["instances"][0]["answers"][0];
    for key in [
        "name",
        "rtype",
        "rtype_str",
        "ttl",
        "ttl_remaining",
        "rdata",
        "source",
        "iface",
        "ifindex",
        "flush",
        "section",
        "multicast_dst",
        "received_at",
        "age_secs",
    ] {
        assert!(srv.get(key).is_some(), "missing {key}");
    }
    assert_eq!(srv["name"], "Test._http._tcp.local.");
}

#[test]
fn owner_keys_fold_ascii_case_and_drop_the_root_dot() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(
        &mut app,
        &raw_record("Box.LOCAL.", rtype::A, "A", "192.168.1.7", 120),
    );
    ingest(
        &mut app,
        &raw_record("box.local", rtype::AAAA, "AAAA", "fd00::7", 120),
    );
    // Non-ASCII bytes compare exactly (RFC 6762 §16): two owners.
    ingest(
        &mut app,
        &raw_record("Émile.local.", rtype::A, "A", "192.168.1.8", 120),
    );
    ingest(
        &mut app,
        &raw_record("émile.local.", rtype::A, "A", "192.168.1.9", 120),
    );
    let records = records(&app);
    let mut expected = vec!["box.local", "Émile.local", "émile.local"];
    expected.sort();
    assert_eq!(owners(&records, "hosts"), expected);
    assert_eq!(
        rows(&records, "hosts", "box.local"),
        [row("A", "192.168.1.7", 120), row("AAAA", "fd00::7", 120)]
    );
}

#[test]
fn diagnostics_count_owners_and_rows_per_store() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &txt_record("a=1"));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    ingest(
        &mut app,
        &raw_record("other.local.", rtype::A, "A", "192.168.1.3", 120),
    );
    let diag = app.state_dump().diagnostics;
    for (key, want) in [
        ("cache_ptr_owners", 1),
        ("cache_ptr_rows", 1),
        ("cache_subtypes_owners", 0),
        ("cache_subtypes_rows", 0),
        ("cache_instances_owners", 1),
        ("cache_instances_rows", 2),
        ("cache_hosts_owners", 2),
        ("cache_hosts_rows", 2),
    ] {
        assert_eq!(diag.get(key), Some(&want), "{key}");
    }
}

#[test]
fn a_host_no_live_srv_names_keeps_its_rows() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    // The service moves: its old SRV says goodbye, a new one names
    // another host.
    ingest(&mut app, &srv_record(0));
    let mut moved = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 moved.local.",
        120,
    );
    moved.flush_bit = true;
    ingest(&mut app, &moved);
    let records = records(&app);
    assert_eq!(
        rows(&records, "hosts", "test.local"),
        [row("A", "192.168.1.2", 120)]
    );
}

#[test]
fn an_nsec_denied_address_still_lists_under_its_host() {
    let mut app = knulp_app();
    app.ingest_event(&packet(vec![
        srv_on_knulp(DACP),
        a_knulp(),
        raw_record("knulp.local.", rtype::NSEC, "NSEC", "knulp.local. A", 120),
    ]));
    let dump = serde_json::to_value(app.state_dump()).unwrap();
    let dacp = dump["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["service_type"] == "_dacp._tcp.local")
        .expect("dacp service");
    assert!(
        !dacp["answers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rtype_str"] == "AAAA"),
        "the view hides the denied AAAA"
    );
    let host = rows(&dump["records"], "hosts", "knulp.local");
    assert!(host.contains(&row("AAAA", "fd00::1", 120)), "{host:?}");
    assert!(host.contains(&row("A", "192.168.178.27", 120)), "{host:?}");
}

#[test]
fn a_subtype_ptr_lists_under_its_subtype_owner() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &raw_record(
            "_printer._sub._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Test._http._tcp.local.",
            4500,
        ),
    );
    let records = records(&app);
    assert_eq!(
        owners(&records, "subtypes"),
        ["_printer._sub._http._tcp.local"]
    );
    assert_eq!(
        rows(&records, "subtypes", "_printer._sub._http._tcp.local"),
        [row("PTR", "Test._http._tcp.local.", 4500)]
    );
    assert_eq!(owners(&records, "ptr"), ["_http._tcp.local"]);
}

fn backdated(mut rec: browse::RawRecord, secs: u64) -> browse::RawRecord {
    rec.received_at = Instant::now() - Duration::from_secs(secs);
    rec
}

#[test]
fn a_goodbye_lists_as_a_ttl_zero_row() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    let records = records(&app);
    assert_eq!(
        rows(&records, "ptr", "_http._tcp.local"),
        [row("PTR", "Test._http._tcp.local.", 0)]
    );
    assert_eq!(records["ptr"][0]["answers"][0]["ttl_remaining"], 0);
}

#[test]
fn expired_rows_stay_listed_for_the_session() {
    let mut app = App::new_with(true, None).unwrap();
    // Expired 40 s ago.
    ingest(
        &mut app,
        &backdated(
            raw_record("stale.local.", rtype::A, "A", "192.168.1.5", 10),
            50,
        ),
    );
    // Expired 190 s ago, past the old 120 s entry grace: kept too (#531).
    ingest(
        &mut app,
        &backdated(
            raw_record("gone.local.", rtype::A, "A", "192.168.1.6", 10),
            200,
        ),
    );
    app.evict_expired();
    let records = records(&app);
    assert_eq!(owners(&records, "hosts"), ["gone.local", "stale.local"]);
    for owner in records["hosts"].as_array().unwrap() {
        let row = &owner["answers"][0];
        assert_eq!(row["ttl"], 10);
        assert_eq!(row["ttl_remaining"], 0);
    }
    assert_eq!(
        app.state_dump().diagnostics.get("cache_hosts_rows"),
        Some(&2)
    );
}

#[test]
fn each_source_of_a_record_is_its_own_row() {
    let mut app = App::new_with(true, None).unwrap();
    let a = raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120);
    ingest(&mut app, &a);
    ingest(&mut app, &from(a.clone(), "192.168.1.9:5353"));
    let records = records(&app);
    let sources: Vec<_> = records["hosts"][0]["answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["source"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(sources, ["192.168.1.2:5353", "192.168.1.9:5353"]);
}

#[test]
fn rows_are_redacted_like_answers() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &txt_record("id=328FEBD442638273B38340E9AFE1E9CB; fn=Schreibtisch"),
    );
    ingest(
        &mut app,
        &raw_record(
            "test.local.",
            rtype::AAAA,
            "AAAA",
            "2003:e8:bf10:9500::1",
            120,
        ),
    );
    let records = records(&app);
    assert_eq!(
        rows(&records, "instances", "test._http._tcp.local")[1],
        row("TXT", "id=*REDACTED*; fn=Schreibtisch", 120)
    );
    assert_eq!(
        rows(&records, "hosts", "test.local"),
        [row("AAAA", "2003:*REDACTED*:1", 120)]
    );
}

#[test]
fn source_names_resolve_through_the_address_book() {
    let mut app = App::new_with(true, None).unwrap();
    // test.local announces the address its records come from.
    ingest(
        &mut app,
        &raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    let records = records(&app);
    assert_eq!(
        records["hosts"][0]["answers"][0]["source_names"],
        serde_json::json!(["test.local"])
    );
}

#[test]
fn reverse_ptrs_file_under_their_name_and_out_of_scope_records_stay_out() {
    // A reverse-mapping PTR is a host record under its reverse name
    // (#480); an out-of-scope MX is never a row.
    let mut app = App::new_with(true, None).unwrap();
    ingest(
        &mut app,
        &raw_record(
            "2.1.168.192.in-addr.arpa.",
            rtype::PTR,
            "PTR",
            "test.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record("test.local.", 15, "MX", "rdlength=12", 120),
    );
    let records = records(&app);
    assert_eq!(
        rows(&records, "hosts", "2.1.168.192.in-addr.arpa"),
        [row("PTR", "test.local.", 120)]
    );
    assert_eq!(
        records["hosts"].as_array().unwrap().len(),
        1,
        "nothing for the MX"
    );
    for store in STORES.iter().filter(|s| **s != "hosts") {
        assert_eq!(records[*store], serde_json::json!([]), "store {store}");
    }
}

#[test]
fn every_store_row_count_matches_its_list() {
    let mut app = knulp_app();
    ingest(&mut app, &a_knulp());
    ingest(
        &mut app,
        &raw_record(
            "_printer._sub._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Test._http._tcp.local.",
            4500,
        ),
    );
    let dump = serde_json::to_value(app.state_dump()).unwrap();
    let stores = dump["records"].as_object().unwrap();
    assert_eq!(stores.len(), STORES.len());
    for (label, owners) in stores {
        let owners = owners.as_array().unwrap();
        let rows: usize = owners
            .iter()
            .map(|o| o["answers"].as_array().unwrap().len())
            .sum();
        assert_eq!(
            dump["diagnostics"][format!("cache_{label}_rows")],
            rows as u64,
            "{label}"
        );
        assert_eq!(
            dump["diagnostics"][format!("cache_{label}_owners")],
            owners.len() as u64,
            "{label}"
        );
    }
}
