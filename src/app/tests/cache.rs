// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! RecordCache rules on their own, without an App (#459).

use super::*;
use crate::app::cache::RecordCache;

fn backdated(mut rec: browse::RawRecord, secs: u64) -> browse::RawRecord {
    rec.received_at = Instant::now() - Duration::from_secs(secs);
    rec
}

fn on_iface(mut rec: browse::RawRecord, ifindex: u32) -> browse::RawRecord {
    rec.ifindex = ifindex;
    rec
}

fn from_source(mut rec: browse::RawRecord, ip: &str) -> browse::RawRecord {
    rec.source = format!("{ip}:5353").parse().unwrap();
    rec
}

fn ptr_for(owner: &str, target: &str, ttl: u32) -> browse::RawRecord {
    raw_record(owner, rtype::PTR, "PTR", target, ttl)
}

#[test]
fn insert_replaces_by_identity_newest_wins() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    // Same owner (ASCII case varied), rdata, source and interface: one row,
    // refreshed in place.
    cache.insert(&ptr_for("_HTTP._tcp.local.", "Test._http._tcp.local.", 120));
    let rows = cache.ptrs_of_type("_http._tcp.local.");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ttl, 120, "the newest observation wins");

    // Different rdata is a different observation, and first-seen order
    // is kept (`ordered_answers` iterates it).
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Other._http._tcp.local.",
        4500,
    ));
    let rows = cache.ptrs_of_type("_HTTP._tcp.local.");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].rdata, "Test._http._tcp.local.");
    assert_eq!(rows[1].rdata, "Other._http._tcp.local.");
}

#[test]
fn one_row_per_source_and_ingress_iface() {
    let mut cache = RecordCache::default();
    let base = ptr_for("_http._tcp.local.", "Test._http._tcp.local.", 4500);
    cache.insert(&base);
    cache.insert(&on_iface(base.clone(), 2));
    cache.insert(&from_source(base.clone(), "192.168.1.9"));
    assert_eq!(cache.ptrs_of_type("_http._tcp.local").len(), 3, "#264");
}

#[test]
fn goodbye_replaces_the_announcement() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    // A goodbye (TTL 0) files under the same identity, so the row shows
    // as gone instead of vanishing.
    cache.insert(&ptr_for("_http._tcp.local.", "Test._http._tcp.local.", 0));
    let rows = cache.ptrs_of_type("_http._tcp.local.");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ttl, 0);
    assert_eq!(record_liveness(rows[0]), RecordLiveness::Goodbye);
}

#[test]
fn lapsed_and_goodbye_rows_stay_for_the_session() {
    // #531: nothing seen is deleted. A row past its TTL, long past the old
    // 120 s entry grace, stays as its owner's last-known observation, and
    // so does a goodbye.
    let mut cache = RecordCache::default();
    cache.insert(&backdated(
        raw_record("older.local.", rtype::A, "A", "192.168.1.9", 10),
        400,
    ));
    assert_eq!(cache.host_rows("older.local").len(), 1);
    cache.insert(&backdated(
        ptr_for("_gone._tcp.local.", "Test._gone._tcp.local.", 0),
        400,
    ));
    let rows = cache.ptrs_of_type("_gone._tcp.local");
    assert_eq!(rows.len(), 1);
    assert_eq!(record_liveness(rows[0]), RecordLiveness::Goodbye);
}

#[test]
fn each_kind_has_its_own_store() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    cache.insert(&ptr_for(
        "_sub._sub._http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    cache.insert(&raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 test.local.",
        120,
    ));
    cache.insert(&raw_record(
        "Test._http._tcp.local.",
        rtype::TXT,
        "TXT",
        "note=1",
        4500,
    ));
    // Legacy-form denial: an instance-owned NSEC.
    cache.insert(&raw_record(
        "Test._http._tcp.local.",
        rtype::NSEC,
        "NSEC",
        "Test._http._tcp.local. TXT",
        120,
    ));
    // RFC form: a hostname-owned NSEC, plus a plain host record.
    cache.insert(&raw_record(
        "test.local.",
        rtype::NSEC,
        "NSEC",
        "test.local. A",
        120,
    ));
    cache.insert(&raw_record(
        "test.local.",
        rtype::HINFO,
        "HINFO",
        "PC Unix",
        120,
    ));
    cache.insert(&raw_record(
        "test.local.",
        rtype::A,
        "A",
        "192.168.1.9",
        120,
    ));
    cache.insert(&raw_record(
        ENUM_SERVICE,
        rtype::PTR,
        "PTR",
        "_http._tcp.local.",
        4500,
    ));

    let instance = cache.instance_rows("Test._http._tcp.local");
    assert_eq!(instance.len(), 3, "SRV, TXT and the instance NSEC");
    assert_eq!(
        instance.iter().filter(|r| r.rtype == rtype::NSEC).count(),
        1,
        "the instance NSEC is instance-owned"
    );
    // Subtype PTRs sit in their own store; the type's PTR store holds
    // only its own PTRs.
    assert_eq!(cache.ptrs_of_type("_http._tcp.local").len(), 1);
    let host = cache.host_rows("Test.local");
    assert_eq!(host.len(), 3, "host NSEC, HINFO and A/AAAA");
    assert_eq!(
        host.iter().filter(|r| r.rtype == rtype::NSEC).count(),
        1,
        "the host NSEC is host-owned"
    );
    // The enumeration name is just a type-shaped PTR owner.
    assert_eq!(cache.ptrs_of_type(ENUM_SERVICE).len(), 1);
}

#[test]
fn out_of_scope_types_never_enter_and_reverse_ptrs_are_no_service_type() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "test.local.",
        rtype::ANY,
        "TYPE255",
        "rdlength=2",
        120,
    ));
    cache.insert(&ptr_for("9.1.168.192.in-addr.arpa.", "test.local.", 120));
    assert!(cache.host_rows("test.local").is_empty());
    assert!(cache.ptrs_of_type("9.1.168.192.in-addr.arpa").is_empty());
}

#[test]
fn name_keys_fold_ascii_only() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_ECHO._tcp.local.",
        "Test._echo._tcp.local.",
        4500,
    ));
    cache.insert(&ptr_for(
        "_echo._tcp.local.",
        "Test._echo._tcp.local.",
        4500,
    ));
    assert_eq!(
        cache.ptrs_of_type("_echo._tcp.local").len(),
        1,
        "ECHO and echo are one name (RFC 6762 §16)"
    );

    // Non-ASCII case is distinct: É and é are two names.
    cache.insert(&raw_record(
        "É.local.",
        rtype::HINFO,
        "HINFO",
        "PC Unix",
        120,
    ));
    cache.insert(&raw_record(
        "é.local.",
        rtype::HINFO,
        "HINFO",
        "PC Unix",
        120,
    ));
    assert_eq!(cache.host_rows("É.local").len(), 1);
    assert_eq!(cache.host_rows("é.local").len(), 1);
    assert_eq!(
        cache.host_rows("É.local")[0].name,
        "É.local.",
        "the root dot is dropped from the key, nothing else folds"
    );
}

#[test]
fn live_hosts_follow_the_srv_targets_both_ways() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 Test.local.",
        120,
    ));
    // An alternate target: a second live SRV of the same instance.
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 8080 Alt.local.",
        120,
    ));
    cache.insert(&raw_record(
        "B._ipp._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 631 test.local.",
        120,
    ));

    assert_eq!(
        cache.live_hosts_of("A._http._tcp.local"),
        vec!["test.local", "alt.local"],
        "alternate targets included, folded"
    );
    assert_eq!(
        cache.live_host_names_of("A._HTTP._tcp.local"),
        vec!["Test.local", "Alt.local"],
        "wire case kept, one name per host"
    );
    assert_eq!(
        cache.instances_on("TEST.local."),
        vec!["a._http._tcp.local", "b._ipp._tcp.local"],
        "the host rule answers the other way, keys folded and sorted"
    );
    assert_eq!(cache.instances_on("alt.local"), vec!["a._http._tcp.local"]);
    assert!(cache.instances_on("other.local").is_empty());
}

#[test]
fn a_lapsed_srv_drops_its_host() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 test.local.",
        120,
    ));
    cache.insert(&backdated(
        raw_record(
            "A._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 alt.local.",
            120,
        ),
        200,
    ));
    assert_eq!(
        cache.live_hosts_of("A._http._tcp.local"),
        vec!["test.local"],
        "a host whose SRV lapsed is no longer one (#453)"
    );
    assert!(cache.instances_on("alt.local").is_empty());
    // The lapsed row itself stays readable until the entry goes.
    assert_eq!(cache.instance_rows("A._http._tcp.local").len(), 2);
}

#[test]
fn a_root_target_names_no_host() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 .",
        120,
    ));
    assert!(cache.live_hosts_of("A._http._tcp.local").is_empty());
    assert!(cache.live_host_names_of("A._http._tcp.local").is_empty());
    assert!(cache.instances_on(".").is_empty());
    // The observation itself is kept: only the host rule refuses it.
    assert_eq!(cache.instance_rows("A._http._tcp.local").len(), 1);
}

#[test]
fn duplicate_host_targets_are_not_repeated() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 Test.local.",
        120,
    ));
    // Same host, different port — alternate target, same host identity.
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 8080 test.local.",
        120,
    ));
    assert_eq!(
        cache.live_hosts_of("A._http._tcp.local"),
        vec!["test.local"]
    );
    assert_eq!(
        cache.live_host_names_of("A._http._tcp.local"),
        vec!["Test.local"]
    );
}

#[test]
fn instance_nsec_with_empty_owner_labels_routes_by_name() {
    let mut cache = RecordCache::default();
    let mut rec = raw_record(
        "A._http._tcp.local.",
        rtype::NSEC,
        "NSEC",
        "A._http._tcp.local. SRV TXT",
        120,
    );
    rec.owner_labels.clear();
    cache.insert(&rec);
    assert_eq!(cache.instance_rows("A._http._tcp.local.").len(), 1);
    assert!(cache.host_rows("A._http._tcp.local.").is_empty());
}

#[test]
fn a_reverse_ptr_files_as_a_host_record_under_its_name() {
    // #480: next to the reverse name's NSEC, never in the PTR store.
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "1.1.168.192.IN-ADDR.ARPA.",
        rtype::PTR,
        "PTR",
        "host.local.",
        120,
    ));
    assert!(cache.ptrs_of_type("1.1.168.192.in-addr.arpa.").is_empty());
    let rows = cache.host_rows("1.1.168.192.in-addr.arpa");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].rdata, "host.local.");
    assert!(cache.host_rows("host.local").is_empty(), "filed by owner");
}

#[test]
fn observation_identity_matches_across_root_dot_variants() {
    let mut cache = RecordCache::default();
    cache.insert(&raw_record(
        "A._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 host.local.",
        120,
    ));
    // Same observation, owner written without the root dot: replaces.
    cache.insert(&raw_record(
        "A._http._tcp.local",
        rtype::SRV,
        "SRV",
        "0 0 80 host.local.",
        4500,
    ));
    let rows = cache.instance_rows("A._http._tcp.local.");
    assert_eq!(rows.len(), 1, "root-dot variant replaces, not appends");
    assert_eq!(rows[0].ttl, 4500);

    // A goodbye with the opposite root-dot form files over the row.
    cache.insert(&raw_record(
        "A._http._tcp.local",
        rtype::SRV,
        "SRV",
        "0 0 80 host.local.",
        0,
    ));
    let rows = cache.instance_rows("A._http._tcp.local.");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ttl, 0, "goodbye across root-dot variant filed");
}

#[test]
fn ptr_goodbye_matches_case_varied_target() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    // PTR rdata is a DNS name; a case-varied TTL-0 goodbye must replace
    // the announcement, not become a second row.
    cache.insert(&ptr_for("_http._tcp.local.", "TEST._HTTP._TCP.LOCAL.", 0));
    let rows = cache.ptrs_of_type("_http._tcp.local.");
    assert_eq!(rows.len(), 1, "case-varied goodbye replaces");
    assert_eq!(rows[0].ttl, 0);
}

#[test]
fn instance_owned_hinfo_ns_cname_stay_with_the_instance() {
    let mut cache = RecordCache::default();
    for (rtype, rtype_str, rdata) in [
        (13, "HINFO", "PC Unix"),
        (2, "NS", "ns.test.local."),
        (5, "CNAME", "alias.test.local."),
    ] {
        cache.insert(&raw_record(
            "Test._http._tcp.local.",
            rtype,
            rtype_str,
            rdata,
            120,
        ));
    }
    assert!(
        cache.host_rows("Test._http._tcp.local.").is_empty(),
        "instance-owned rows must not sit in the host store"
    );
    let rows = cache.instance_rows("Test._http._tcp.local.");
    assert_eq!(rows.len(), 3);
}

// #646: what `instance_ptrs` returns for one instance, pinned before
// the lookup reads a per-instance index instead of scanning the type.

fn owners_and_targets(rows: &[&browse::RawRecord]) -> Vec<(String, String)> {
    rows.iter()
        .map(|r| (r.name.clone(), r.rdata.clone()))
        .collect()
}

#[test]
fn an_instances_ptrs_are_its_own_typed_and_subtype_rows() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_printer._sub._http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Other._http._tcp.local.",
        4500,
    ));
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    // Typed rows first, then subtype rows; another instance's left out.
    assert_eq!(
        owners_and_targets(&cache.instance_ptrs("Test", "_http._tcp.local")),
        vec![
            (
                "_http._tcp.local.".to_string(),
                "Test._http._tcp.local.".to_string()
            ),
            (
                "_printer._sub._http._tcp.local.".to_string(),
                "Test._http._tcp.local.".to_string()
            ),
        ]
    );
    assert_eq!(cache.instance_ptrs("Other", "_http._tcp.local").len(), 1);
    assert!(cache
        .instance_ptrs("Missing", "_http._tcp.local")
        .is_empty());
}

#[test]
fn a_replaced_ptr_keeps_its_first_seen_place_among_the_instances_rows() {
    let mut cache = RecordCache::default();
    cache.insert(&from_source(
        ptr_for("_http._tcp.local.", "Test._http._tcp.local.", 4500),
        "192.168.1.2",
    ));
    cache.insert(&from_source(
        ptr_for("_http._tcp.local.", "Test._http._tcp.local.", 4500),
        "192.168.1.3",
    ));
    // The first source again, target case varied: replaced where it was.
    cache.insert(&from_source(
        ptr_for("_http._tcp.local.", "TEST._http._tcp.local.", 120),
        "192.168.1.2",
    ));
    let rows = cache.instance_ptrs("Test", "_http._tcp.local");
    let seen: Vec<(String, u32)> = rows
        .iter()
        .map(|r| (r.source.ip().to_string(), r.ttl))
        .collect();
    assert_eq!(
        seen,
        vec![
            ("192.168.1.2".to_string(), 120),
            ("192.168.1.3".to_string(), 4500)
        ]
    );
}

#[test]
fn a_multi_label_target_names_the_deeper_types_instance() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "a._ipp._http._tcp.local.",
        4500,
    ));
    assert_eq!(cache.instance_ptrs("a", "_ipp._http._tcp.local").len(), 1);
    // Not an instance of the shorter type.
    assert!(cache.instance_ptrs("a._ipp", "_http._tcp.local").is_empty());
}

#[test]
fn a_case_varied_ptr_and_its_goodbye_stay_one_row_of_the_instance() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for(
        "_http._tcp.local.",
        "Test._http._tcp.local.",
        4500,
    ));
    cache.insert(&ptr_for("_http._tcp.local.", "TEST._http._tcp.local.", 120));
    let rows = cache.instance_ptrs("test", "_HTTP._tcp.local");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ttl, 120, "replaced in place");
    cache.insert(&ptr_for("_http._tcp.local.", "test._http._tcp.local.", 0));
    let rows = cache.instance_ptrs("Test", "_http._tcp.local");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ttl, 0, "the goodbye is the instance's row");
}

#[test]
fn a_reverse_ptr_names_no_instance() {
    let mut cache = RecordCache::default();
    cache.insert(&ptr_for("4.3.2.1.in-addr.arpa.", "host.local.", 120));
    assert!(cache
        .instance_ptrs("host.local", "4.3.2.1.in-addr.arpa")
        .is_empty());
    assert!(cache.instance_ptrs("host", "local").is_empty());
}
