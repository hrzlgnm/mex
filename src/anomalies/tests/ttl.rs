// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

#[test]
fn service_ptr_with_short_base_ttl_is_quiet() {
    // Short TTLs are common on service PTRs: only Service Type
    // Enumeration PTRs are held to the 4500s base (#707).
    for name in ["_http._tcp.local.", "_printer._sub._http._tcp.local."] {
        for ttl in [60, 120] {
            let answers = vec![rec(
                name,
                rtype::PTR,
                "PTR",
                "X._http._tcp.local.",
                ttl,
                false,
            )];
            let found = analyze_service("X", "_http._tcp.local", "", &answers);
            assert!(
                !found.iter().any(|a| a.kind == AnomalyKind::TtlMismatch),
                "{name} PTR@{ttl} should be quiet"
            );
        }
    }
}

/// The `ttl-mismatch` finding on an enumeration PTR owned by `name`.
fn enumeration_mismatch(name: &str, ttl: u32) -> Option<Anomaly> {
    let enum_rec = rec(name, rtype::PTR, "PTR", "_http._tcp.local.", ttl, false);
    let snap = Snapshot {
        services: Vec::new(),
        enum_answers: vec![&enum_rec],
        pending_hosts: HashSet::new(),
        questions: Vec::new(),
        sightings: Vec::new(),
        host_rows: Vec::new(),
        claimed_hosts: HashSet::new(),
        host_addresses: Vec::new(),
        device_names: BTreeMap::new(),
    };
    analyze(&snap)
        .into_iter()
        .find(|a| a.kind == AnomalyKind::TtlMismatch)
}

#[test]
fn enumeration_ptr_with_short_base_ttl_is_flagged() {
    for name in [
        "_services._dns-sd._udp.local.",
        "_Services._DNS-SD._udp.Local.",
    ] {
        for ttl in [60, 120] {
            let item = enumeration_mismatch(name, ttl)
                .unwrap_or_else(|| panic!("{name} PTR@{ttl} should be flagged"));
            assert_eq!(item.severity, Severity::Info);
        }
    }
}

#[test]
fn enumeration_ttl_mismatch_names_type_and_source() {
    let item = enumeration_mismatch("_services._dns-sd._udp.local.", 120)
        .expect("expected enumeration ttl-mismatch");
    assert_eq!(
        item.rdata.as_deref(),
        Some("_http._tcp.local."),
        "finding should point at the enumerated type, got: {:?}",
        item.rdata
    );
    assert_eq!(
        item.source.as_deref(),
        Some("192.168.1.2:5353"),
        "finding should name the announcer, got: {:?}",
        item.source
    );
}

#[test]
fn enumeration_ptr_with_4500_base_is_quiet() {
    assert!(enumeration_mismatch("_services._dns-sd._udp.local.", 4500).is_none());
}

#[test]
fn reverse_ptr_with_120_base_is_quiet() {
    // Reverse-mapping PTRs are unique with a 120s base, not the 4500s
    // shared one, so they must not flag ttl-mismatch.
    for name in [
        "1.0.0.127.in-addr.arpa.",
        "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
    ] {
        let answers = vec![rec(name, rtype::PTR, "PTR", "myhost.local.", 120, true)];
        let found = analyze_service("X", "_http._tcp.local", "", &answers);
        assert!(
            !found.iter().any(|a| a.kind == AnomalyKind::TtlMismatch),
            "reverse PTR {name} at 120s should be quiet"
        );
    }
}

#[test]
fn srv_with_120_base_is_quiet() {
    // 120s is the normal SRV base; the 4500 expectation is for enumeration PTRs.
    let answers = vec![rec(
        "X._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 myhost.local.",
        120,
        true,
    )];
    let found = analyze_service("X", "_http._tcp.local", "myhost.local.", &answers);
    assert!(!found.iter().any(|a| a.kind == AnomalyKind::TtlMismatch));
}

#[test]
fn ttl_band_keeps_120_and_4500_quiet() {
    let answers = vec![
        rec("a.local.", rtype::A, "A", "192.168.1.1", 120, true),
        rec(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "X._http._tcp.local.",
            4500,
            false,
        ),
        rec("X._http._tcp.local.", rtype::TXT, "TXT", "k=v", 4500, true),
    ];
    let found = analyze_service("X", "_http._tcp.local", "a.local.", &answers);
    assert!(!found
        .iter()
        .any(|a| a.kind == AnomalyKind::TtlLow || a.kind == AnomalyKind::TtlHigh));
}

#[test]
fn ttl_extremes_flagged() {
    let answers = vec![
        rec("a.local.", rtype::A, "A", "192.168.1.1", 5, true),
        rec("b.local.", rtype::AAAA, "AAAA", "fe80::1", 20000, true),
    ];
    let found = analyze_service("X", "_http._tcp.local", "a.local.", &answers);
    assert!(found.iter().any(|a| a.kind == AnomalyKind::TtlLow));
    assert!(found.iter().any(|a| a.kind == AnomalyKind::TtlHigh));
}

#[test]
fn ttl_unstable_flags_mixed_bases() {
    let mut r1 = rec("a.local.", rtype::A, "A", "192.168.1.1", 120, true);
    let mut r2 = rec("a.local.", rtype::A, "A", "192.168.1.2", 4500, true);
    // Distinct rdata keeps both live; distinct TTL bases are the signal.
    let _ = (&mut r1, &mut r2);
    let answers = vec![r1, r2];
    let found = analyze_service("X", "_http._tcp.local", "a.local.", &answers);
    assert!(found.iter().any(|a| a.kind == AnomalyKind::TtlUnstable));
}

/// Analyze one reverse-mapping row the way the app hands it over
/// (#480): in a service's answers and in the host store, standing for
/// `host.local`.
fn analyze_reverse(row: &RawRecord) -> Vec<Anomaly> {
    let rows = vec![row];
    let snap = Snapshot {
        services: vec![ServiceView {
            instance: "X",
            service_type: "_http._tcp.local",
            answers: &rows,
            subtypes: &[],
            denied_address_types: Vec::new(),
        }],
        enum_answers: Vec::new(),
        pending_hosts: HashSet::new(),
        questions: Vec::new(),
        sightings: Vec::new(),
        host_rows: vec![HostRowsView {
            host: "host.local".to_string(),
            records: rows.clone(),
            claimed: true,
        }],
        claimed_hosts: HashSet::new(),
        host_addresses: Vec::new(),
        device_names: BTreeMap::new(),
    };
    analyze(&snap)
}

#[test]
fn reverse_ptr_ttl_wants_host_name_base() {
    // RFC 6762 §10: reverse mapping PTRs carry a host name in rdata,
    // so their recommended TTL is 120 s, not 4500 s.
    let row = rec(
        "10.1.168.192.in-addr.arpa.",
        rtype::PTR,
        "PTR",
        "host.local.",
        7300,
        true,
    );
    let found = analyze_reverse(&row);
    let items: Vec<&Anomaly> = found
        .iter()
        .filter(|a| a.kind == AnomalyKind::TtlHigh)
        .collect();
    assert_eq!(items.len(), 1, "checked once, not per service: {found:#?}");
    assert_eq!(items[0].message, "TTL 7300s, want ~120s");
    assert_eq!(items[0].service, "host.local", "owned by the host");
}
