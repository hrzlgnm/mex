// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

#[test]
fn record_carries_ingress_interface() {
    let mut app = App::new().unwrap();
    let mut rec = ptr_record(120);
    rec.iface = "br0".to_string();
    ingest(&mut app, &rec);
    ingest(&mut app, &srv_record(120));
    let ptrs = live_ptr_rows(&app);
    assert_eq!(ptrs.len(), 1);
    assert_eq!(ptrs[0].iface, "br0");
}

#[test]
fn goodbye_then_comeback_reactivates() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert_eq!(app.services.len(), 1);
    assert!(app.services[0].is_active);

    // Goodbye takes the service offline but keeps it during grace.
    ingest(&mut app, &ptr_record(0));
    assert_eq!(app.services.len(), 1);
    assert!(!app.services[0].is_active);

    // Comeback with valid TTL must show the service as online again.
    ingest(&mut app, &ptr_record(120));
    assert!(app.services[0].is_active);
    let ptrs = live_ptr_rows(&app);
    assert_eq!(ptrs.len(), 1);
    assert_eq!(ptrs[0].ttl, 120);

    // A fresh SRV burst merges pending state without duplicating the
    // PTR row or dropping back offline.
    ingest(&mut app, &srv_record(120));
    assert!(app.services[0].is_active);
    let ptrs = live_ptr_rows(&app);
    assert_eq!(ptrs.len(), 1);
    assert_eq!(ptrs[0].ttl, 120);
}

#[test]
fn txt_after_srv_lands_on_live_service() {
    // Passive-mode order: PTR, SRV (service confirmed), then TXT.
    // The late TXT must not strand in pending.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .all(|r| r.rtype != rtype::TXT));
    ingest(&mut app, &txt_record("a=1; b=2"));
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .any(|r| r.rtype == rtype::TXT));
}

#[test]
fn subtype_after_srv_merges_into_live_service() {
    // Same passive-mode order for DNS-SD subtypes (e.g. Google Cast
    // group IDs under `..._sub._googlecast._tcp.local`).
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    assert!(app.services[0].subtypes.is_empty());
    ingest(
        &mut app,
        &raw_record(
            "_printer._sub._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Test._http._tcp.local.",
            120,
        ),
    );
    assert_eq!(app.services[0].subtypes, vec![b"_printer".to_vec()]);
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .any(|r| r.rtype == rtype::PTR && r.name == "_printer._sub._http._tcp.local."));
    // No stranded pending entry for the confirmed instance.
    assert!(app.unresolved_instances.is_empty());
}

#[test]
fn subtype_without_underscore_and_restricted_characters_is_valid() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "%%0B3BFD96-5017-44DB-96E1-BEC3451F7DE2._sub._googlecast._tcp.local.",
            rtype::PTR,
            "PTR",
            "Google-Home._googlecast._tcp.local.",
            4500,
        ),
    );

    assert_eq!(
        app.unresolved_instances[0].subtypes,
        vec![b"%%0B3BFD96-5017-44DB-96E1-BEC3451F7DE2".to_vec()]
    );
    assert!(!app
        .anomalies()
        .iter()
        .any(|a| a.kind == anomalies::AnomalyKind::TypeFormat));
}

#[test]
fn service_types_match_case_insensitively() {
    // `_HTTP` and `_http` are one service (RFC 6763 §7); same for the
    // `._sub.` marker and instance matching.
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_HTTP._TCP.LOCAL.",
            rtype::PTR,
            "PTR",
            "Test._HTTP._TCP.LOCAL.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Test._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 test.local.",
            120,
        ),
    );
    assert_eq!(app.services.len(), 1);
    ingest(
        &mut app,
        &raw_record(
            "_PRINTER._SUB._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Test._http._tcp.local.",
            120,
        ),
    );
    assert_eq!(app.services.len(), 1);
    assert_eq!(app.services[0].subtypes.len(), 1);
    // One continuous interest, not one per case variant.
    let desired = app.desired_continuous();
    let ptr_keys: Vec<_> = desired.keys().filter(|(_, t)| *t == rtype::PTR).collect();
    assert!(ptr_keys.iter().any(|(n, _)| n == "_http._tcp.local"));
    assert_eq!(
        ptr_keys
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("_http._tcp.local"))
            .count(),
        1
    );
}

#[test]
fn non_ascii_instance_names_do_not_panic_split() {
    // `é` is two bytes in UTF-8: byte-slicing at `len - known.len()`
    // can land inside the character. Splitting must skip such
    // candidates instead of panicking in `split_at`.
    let mut app = App::new().unwrap();
    app.scheduler
        .known_types_mut()
        .insert("_https._tcp.local".to_string());
    assert!(app.split_instance_type("é._ssh._tcp.local").is_none());
    assert_eq!(
        App::strip_suffix_ci("é._ssh._tcp.local", "_https._tcp.local"),
        None
    );
    // Sanity: ASCII suffix matching still works.
    assert_eq!(
        App::strip_suffix_ci("Test._http._tcp.local", "_HTTP._TCP.LOCAL"),
        Some("Test")
    );
}

#[test]
fn enum_query_kas_never_become_answers() {
    // Sibling-style enumeration query: one question plus known answers
    // (RFC 6762 §7.1). KAs are beliefs, not sightings: in passive mode
    // (or any mode) they must never land in the Answers pane nor in the
    // known-answer bookkeeping. A genuine response still files normally.
    let mut app = App::new().unwrap();
    app.passive = true;
    let kas = [
        "_dacp._tcp.local.",
        "_mass._tcp.local.",
        "_http._tcp.local.",
    ]
    .iter()
    .map(|t| ka_record("_services._dns-sd._udp.local.", t))
    .collect();
    let ev = query_event(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        false,
        kas,
        remote_source(),
    );
    app.ingest_event(&ev);
    assert_eq!(app.enum_entries[0].questions.len(), 1);
    assert!(
        app.enum_ordered_answers(&app.enum_entries[0]).is_empty(),
        "query KAs must not become enumeration answers"
    );
    assert!(
        app.scheduler.enum_known().is_empty(),
        "query KAs must not seed known-answer bookkeeping"
    );
    assert!(app.scheduler.known_types().is_empty());

    let ans = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_dacp._tcp.local.",
        4500,
    );
    let ev = event_for(&ans);
    app.ingest_event(&ev);
    assert_eq!(app.enum_ordered_answers(&app.enum_entries[0]).len(), 1);
    assert!(app.scheduler.enum_known().contains_key("_dacp._tcp.local"));
    assert!(app.scheduler.known_types().contains("_dacp._tcp.local"));
}

#[test]
fn enum_answers_coalesce_wire_case_variants() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_services._dns-sd._udp.local.",
            rtype::PTR,
            "PTR",
            "_http._tcp.local.",
            120,
        ),
    );
    // Same answer in different wire case: DNS names compare
    // case-insensitively, so this refreshes the row instead of
    // growing the list.
    ingest(
        &mut app,
        &raw_record(
            "_SERVICES._DNS-SD._UDP.LOCAL.",
            rtype::PTR,
            "PTR",
            "_HTTP._TCP.LOCAL.",
            120,
        ),
    );
    assert_eq!(app.enum_ordered_answers(&app.enum_entries[0]).len(), 1);
}

#[test]
fn enum_subtype_targets_with_lossy_collisions_remain_distinct() {
    let target = |byte: u8| {
        let subtype: &'static [u8] = Box::leak(vec![byte].into_boxed_slice());
        let labels: &'static [simple_dns::Label<'static>] = Box::leak(
            vec![
                simple_dns::Label::new_unchecked(subtype),
                simple_dns::Label::new_unchecked(&b"_sub"[..]),
                simple_dns::Label::new_unchecked(&b"_http"[..]),
                simple_dns::Label::new_unchecked(&b"_tcp"[..]),
                simple_dns::Label::new_unchecked(&b"local"[..]),
            ]
            .into_boxed_slice(),
        );
        simple_dns::Name::new_with_labels(labels)
    };
    let mut packet = simple_dns::Packet::new_reply(0);
    for byte in [0xfe, 0xff] {
        packet.answers.push(simple_dns::ResourceRecord::new(
            simple_dns::Name::new_unchecked("_services._dns-sd._udp.local."),
            simple_dns::CLASS::IN,
            4500,
            simple_dns::rdata::RData::PTR(target(byte).into()),
        ));
    }
    let bytes = packet.build_bytes_vec().unwrap();
    let event = browse::parse_packet(
        &bytes,
        test_source(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(224, 0, 0, 251)),
        "br0",
        3,
    )
    .unwrap();
    let mut app = App::new().unwrap();
    app.ingest_event(&event);

    assert_eq!(app.enum_ordered_answers(&app.enum_entries[0]).len(), 2);
    let messages: Vec<_> = app
        .anomalies()
        .into_iter()
        .filter(|anomaly| anomaly.kind == anomalies::AnomalyKind::EnumSubtype)
        .map(|anomaly| anomaly.message)
        .collect();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().any(|message| message.contains(r"\xFE")));
    assert!(messages.iter().any(|message| message.contains(r"\xFF")));
}

#[test]
fn reverse_ptr_creates_no_unresolved_instance() {
    // Reverse-mapping PTRs map addresses to hostnames; they are not
    // service enumeration and must not seed (phantom) services.
    let mut app = App::new().unwrap();
    let rec = raw_record(
        "Android.local.37.178.168.192.in-addr.arpa.",
        rtype::PTR,
        "PTR",
        "Android.local.",
        120,
    );
    let ev = browse::Event {
        answers: vec![rec],
        questions: vec![],
        query_kas: vec![],
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: Some(0),
        received_at: Instant::now(),
        raw_bytes: vec![],
        source: test_source(),
    };
    app.ingest_event(&ev);
    assert!(app.services.is_empty());
    assert!(app.unresolved_instances.is_empty());
    assert!(
        app.anomalies()
            .iter()
            .all(|a| a.kind != anomalies::AnomalyKind::TypeFormat),
        "reverse name must not flag"
    );
}

#[test]
fn shared_hostname_a_record_reaches_every_service() {
    let mut app = two_on_shared_host_app();
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    assert!(has_live_a(&app, "One"), "A missing on One");
    assert!(has_live_a(&app, "Two"), "A missing on Two");
}

#[test]
fn late_joiner_shows_the_hosts_live_addresses_without_a_backfill() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "One._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Two._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "One._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 shared.local.",
            120,
        ),
    );
    // Address lands while only One is confirmed: Two reads it through
    // the host rule once its SRV claims the host — no backfill (#460).
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    ingest(
        &mut app,
        &raw_record(
            "Two._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 shared.local.",
            120,
        ),
    );
    assert_eq!(app.services.len(), 2);
    assert!(has_live_a(&app, "One"), "A missing on One");
    assert!(has_live_a(&app, "Two"), "A missing on late joiner Two");
}

#[test]
fn a_host_with_n_services_holds_each_address_once() {
    let mut app = App::new().unwrap();
    for (instance, port) in [("One", 80), ("Two", 8080), ("Three", 81)] {
        ingest(
            &mut app,
            &raw_record(
                "_http._tcp.local.",
                rtype::PTR,
                "PTR",
                &format!("{instance}._http._tcp.local."),
                120,
            ),
        );
        ingest(
            &mut app,
            &raw_record(
                &format!("{instance}._http._tcp.local."),
                rtype::SRV,
                "SRV",
                &format!("0 0 {port} shared.local."),
                120,
            ),
        );
    }
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::AAAA, "AAAA", "fe80::1", 120),
    );
    // Held once, however many services live on the host (#460): one
    // observation per identity in the host's store, and every
    // service shows both through the host rule.
    let rows = app.records.host_rows("shared.local");
    assert_eq!(rows.len(), 2, "{rows:?}");
    for instance in ["One", "Two", "Three"] {
        let rtypes = live_rows(&app, instance);
        assert!(rtypes.contains(&1) && rtypes.contains(&28), "{instance}");
    }
}

#[test]
fn shared_hostname_a_goodbye_reaches_every_service() {
    let mut app = two_on_shared_host_app();
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    assert!(has_live_a(&app, "One") && has_live_a(&app, "Two"));
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 0),
    );
    // Both services keep the row as an expired goodbye; neither keeps
    // a live address, and both stay browsable (A never deactivates).
    for instance in ["One", "Two"] {
        assert!(
            app.service_answers(service_of(&app, instance))
                .iter()
                .any(|r| r.rtype == rtype::A && r.rdata == "192.168.1.10" && r.ttl == 0),
            "goodbye row missing on {instance}"
        );
        assert!(!has_live_a(&app, instance), "live A stranded on {instance}");
        assert!(
            service_of(&app, instance).is_active,
            "{instance} deactivated by an A goodbye"
        );
    }
}

#[test]
fn address_before_any_srv_shows_on_the_service_once_one_does() {
    let mut app = App::new().unwrap();
    // Addresses arrive before either SRV: no service claims their host
    // yet, so they wait in the per-host store — no separate pending
    // home, no flush to remember (#460).
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.11", 120),
    );
    assert!(app.services.is_empty());
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "One._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Two._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "One._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 shared.local.",
            120,
        ),
    );
    // The first SRV already claims the host: its service reads both
    // addresses through the host rule, with no backfill either.
    assert!(has_live_a(&app, "One"));
    ingest(
        &mut app,
        &raw_record(
            "Two._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 shared.local.",
            120,
        ),
    );
    for instance in ["One", "Two"] {
        assert!(
            app.service_answers(service_of(&app, instance))
                .iter()
                .filter(|r| r.rtype == rtype::A)
                .count()
                == 2,
            "host A records missing on {instance}"
        );
    }
}

#[test]
fn alternate_srv_target_address_reaches_the_service() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Svc._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 host-a.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 host-b.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 120),
    );

    assert_eq!(app.services[0].hostname, "host-b.local.");
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .any(|r| r.rtype == rtype::A && r.rdata == "192.168.1.10"));
}

#[test]
fn old_host_rows_do_not_leak_onto_sibling_services() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "One._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Two._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "One._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 old.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record("old.local.", rtype::A, "A", "192.168.0.5", 120),
    );
    // One moves to the shared host: the old host's row stays with the
    // old host in the store, claimed by nobody on the new one.
    ingest(
        &mut app,
        &raw_record(
            "One._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 shared.local.",
            120,
        ),
    );
    // Promoting Two must not inherit One's old-host address.
    ingest(
        &mut app,
        &raw_record(
            "Two._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 shared.local.",
            120,
        ),
    );
    // Two never claims the old host: no leak.
    assert!(
        !app.service_answers(service_of(&app, "Two"))
            .iter()
            .any(|r| r.rdata == "192.168.0.5"),
        "old-host address leaked onto Two"
    );
    // One still shows the old host's row while its old SRV keeps the
    // host claimed (#453: the live-SRV rule, now the one place).
    assert!(app
        .service_answers(service_of(&app, "One"))
        .iter()
        .any(|r| r.rdata == "192.168.0.5"));
    for rec in app
        .records
        .instance_rows_mut("One._http._tcp.local")
        .iter_mut()
        .filter(|r| r.rtype == rtype::SRV && r.rdata.ends_with("old.local."))
    {
        rec.received_at = Instant::now() - Duration::from_secs(121);
    }
    assert!(
        !app.service_answers(service_of(&app, "One"))
            .iter()
            .any(|r| r.rdata == "192.168.0.5"),
        "the lapsed SRV takes the old host's rows with it"
    );
    // The old host still holds its own row, for whoever returns to it.
    assert!(app
        .records
        .host_rows("old.local")
        .iter()
        .any(|r| r.rdata == "192.168.0.5"));
}

#[test]
fn host_name_does_not_flap_on_alternating_srv_targets() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Svc._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 host-a.local.",
            120,
        ),
    );
    assert_eq!(app.services[0].hostname, "host-a.local.");
    assert_eq!(app.services[0].port, 80);
    // A genuinely new target moves the service.
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 host-b.local.",
            120,
        ),
    );
    assert_eq!(app.services[0].hostname, "host-b.local.");
    assert_eq!(app.services[0].port, 8080);
    // Refreshing the now-known alternate target must not flip back or
    // change the selected target's port.
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 host-a.local.",
            120,
        ),
    );
    assert_eq!(app.services[0].hostname, "host-b.local.");
    assert_eq!(app.services[0].port, 8080);
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 host-b.local.",
            120,
        ),
    );
    assert_eq!(app.services[0].hostname, "host-b.local.");
    assert_eq!(app.services[0].port, 8080);
    // Addresses published only under the alternate target are still
    // filed on the service and surfaced on the selected host.
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .any(|r| r.rtype == rtype::A && r.rdata == "192.168.1.10"));
    assert!(app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
    // A refresh after expiry of the alternate-target address is still
    // routed and displayed.
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 0),
    );
    assert!(!app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    assert!(app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
    let mut aged = raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 120);
    aged.received_at = Instant::now() - Duration::from_secs(121);
    ingest(&mut app, &aged);
    assert!(!app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    assert!(app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
}

#[test]
fn stale_alternate_target_does_not_route_addr_goodbye() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Svc._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Svc._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 host-b.local.",
            120,
        ),
    );
    // A different responder withdraws only the alternate target's SRV.
    let mut bye_srv = raw_record(
        "Svc._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 host-a.local.",
        0,
    );
    bye_srv.source = remote_source();
    ingest(&mut app, &bye_srv);
    ingest(
        &mut app,
        &raw_record("host-a.local.", rtype::A, "A", "192.168.1.10", 0),
    );
    assert!(
        !app.service_answers(&app.services[0])
            .iter()
            .any(|r| r.rtype == rtype::A && r.rdata == "192.168.1.10"),
        "the goodbye A of a dead alternate target is no row here"
    );
    assert!(!app
        .host_addresses("host-b.local")
        .contains(&"192.168.1.10".to_string()));
}

#[test]
fn addr_on_withdrawn_service_keeps_grace_deadline() {
    let mut app = two_on_shared_host_app();
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.10", 120),
    );
    // Withdraw One; it lingers inactive through the grace period.
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "One._http._tcp.local.",
            0,
        ),
    );
    let deadline = app
        .services
        .iter()
        .find(|s| s.instance == "One")
        .expect("One present")
        .last_seen;
    assert!(
        !app.services
            .iter()
            .find(|s| s.instance == "One")
            .expect("One present")
            .is_active
    );
    // A subsequent shared-host announcement still files its row...
    ingest(
        &mut app,
        &raw_record("shared.local.", rtype::A, "A", "192.168.1.11", 120),
    );
    assert!(app
        .service_answers(service_of(&app, "One"))
        .iter()
        .any(|r| r.rtype == rtype::A && r.rdata == "192.168.1.11"));
    // ...without extending the grace deadline; the sibling is unaffected.
    assert_eq!(service_of(&app, "One").last_seen, deadline);
    assert!(has_live_a(&app, "Two"));
}

#[test]
fn unmatched_addresses_count_as_live_answers() {
    let mut app = App::new().unwrap();
    // An A record arrives before any SRV names the host: held by the
    // host store, still a live answer for the interest.
    let mut rec = raw_record("lonely.local.", rtype::A, "A", "192.168.1.9", 120);
    rec.source = remote_source();
    ingest(&mut app, &rec);
    assert_eq!(app.records.host_rows("lonely.local").len(), 1);
    let view = app.interest_view(&("lonely.local".to_string(), rtype::A));
    assert_eq!(view.status, InterestStatus::Answered);
}

#[test]
fn repeated_unmatched_addresses_do_not_accumulate() {
    let mut app = App::new().unwrap();
    for _ in 0..8 {
        ingest(
            &mut app,
            &raw_record("lonely.local.", rtype::A, "A", "192.168.1.9", 120),
        );
    }
    // One observation per identity, however often re-announced.
    assert_eq!(app.records.host_rows("lonely.local").len(), 1);
}

#[test]
fn expired_unmatched_addresses_are_evicted() {
    let mut app = App::new().unwrap();
    let mut rec = raw_record("lonely.local.", rtype::A, "A", "192.168.1.9", 1);
    rec.received_at = Instant::now() - Duration::from_secs(122);
    ingest(&mut app, &rec);
    assert_eq!(app.records.host_rows("lonely.local").len(), 1);

    // Stale rows stay readable for the entry grace, then the host
    // entry goes (`ttl` + 120, like the enumeration prune).
    app.evict_expired();

    assert!(app.records.host_rows("lonely.local").is_empty());
}

#[test]
fn nonzero_rcode_response_records_are_not_ingested() {
    // RFC 6762 §18.11: the whole message is ignored, so an address in
    // an RCODE 3 reply neither resolves the SRV target nor files a row.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    mark_address_queries(&mut app, "test.local", Duration::from_secs(2));
    ingest_packet(
        &mut app,
        browse::Event {
            answers: vec![raw_record(
                "test.local.",
                rtype::A,
                "A",
                "192.168.1.10",
                120,
            )],
            questions: Vec::new(),
            query_kas: Vec::new(),
            query_authority: Vec::new(),
            query_additional: Vec::new(),
            rcode: Some(3),
            received_at: Instant::now(),
            raw_bytes: vec![0x01],
            source: test_source(),
        },
    );
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .all(|r| r.rtype != rtype::A));
    assert!(!app.records.host_records().any(|r| r.name == "test.local."));
    assert_eq!(
        app.ignored_events.len(),
        1,
        "packet log keeps the raw packet"
    );
    let finding = app
        .anomalies()
        .into_iter()
        .find(|a| a.kind.as_str() == "unresolved-srv-target")
        .expect("target stays unresolved");
    assert!(finding.message.contains("A: no response"));
}

fn live_ptr_rows(app: &App) -> Vec<browse::RawRecord> {
    app.services
        .iter()
        .flat_map(|s| app.service_answers(s))
        .filter(|r| r.rtype == rtype::PTR)
        .cloned()
        .collect()
}

/// Two instances of one type sharing a single hostname: the shape
/// behind the fan-out bug (many SRVs, one host).
fn two_on_shared_host_app() -> App {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "One._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Two._http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "One._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 shared.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Two._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 8080 shared.local.",
            120,
        ),
    );
    assert_eq!(app.services.len(), 2);
    app
}

fn has_live_a(app: &App, instance: &str) -> bool {
    app.service_answers(service_of(app, instance))
        .into_iter()
        .any(|r| {
            r.rtype == rtype::A
                && r.rdata == "192.168.1.10"
                && r.ttl > r.received_at.elapsed().as_secs() as u32
        })
}

/// Backdate every answer of `rtype` past its TTL. PTR rows live in the
/// cache's per-type store (#462), the instance kinds in its
/// per-instance store (#461).
fn expire_answers(app: &mut App, rtype: u16) {
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local").iter_mut() {
        if rec.rtype == rtype {
            rec.received_at = Instant::now() - Duration::from_secs(u64::from(rec.ttl) + 1);
        }
    }
    let keys: Vec<String> = app
        .services
        .iter()
        .map(|s| service_key(&s.instance, &s.service_type))
        .collect();
    for key in keys {
        for rec in app.records.instance_rows_mut(&key).iter_mut() {
            if rec.rtype == rtype {
                rec.received_at = Instant::now() - Duration::from_secs(u64::from(rec.ttl) + 1);
            }
        }
    }
}

#[test]
fn a_service_whose_ptr_expires_turns_inactive_even_with_a_live_srv() {
    let mut app = test_service_app();
    assert_eq!(
        diagnostics_value(&app, "services"),
        "1 (1 active, 0 inactive)"
    );
    expire_answers(&mut app, rtype::PTR);
    app.evict_expired();
    assert_eq!(
        diagnostics_value(&app, "services"),
        "1 (0 active, 1 inactive)",
        "withdrawn although the SRV is still answered"
    );
}

#[test]
fn a_service_seen_only_by_its_srv_turns_inactive_when_it_expires() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    assert_eq!(
        diagnostics_value(&app, "services"),
        "1 (1 active, 0 inactive)"
    );
    expire_answers(&mut app, rtype::SRV);
    app.evict_expired();
    assert_eq!(
        diagnostics_value(&app, "services"),
        "1 (0 active, 1 inactive)"
    );
}

#[test]
fn subtype_without_wire_labels_is_parsed_from_its_name() {
    // Records without raw owner labels fall back to the text name.
    let mut app = test_service_app();
    let mut sub = raw_record(
        "_printer._sub._http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Test._http._tcp.local.",
        120,
    );
    sub.owner_labels.clear();
    ingest(&mut app, &sub);
    assert_eq!(app.services[0].subtypes, vec![b"_printer".to_vec()]);
}

#[test]
fn enumeration_goodbyes_withdraw_the_row_or_file_a_new_one() {
    let mut app = App::new().unwrap();
    let responder = "192.168.1.2:5353";
    ingest(&mut app, &enum_row("_http._tcp.local.", 4500, responder, 0));
    let enum_answers = |app: &App| {
        app.enum_ordered_answers(&app.enum_entries[0])
            .into_iter()
            .map(|r| (r.rdata.clone(), r.ttl))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        enum_answers(&app),
        vec![("_http._tcp.local.".to_string(), 4500)]
    );

    // A goodbye for the announced type replaces its row...
    ingest(&mut app, &enum_row("_http._tcp.local.", 0, responder, 0));
    assert_eq!(
        enum_answers(&app),
        vec![("_http._tcp.local.".to_string(), 0)]
    );
    // ...and one for a type never announced is still shown.
    ingest(&mut app, &enum_row("_ipp._tcp.local.", 0, responder, 0));
    assert_eq!(
        enum_answers(&app),
        vec![
            ("_http._tcp.local.".to_string(), 0),
            ("_ipp._tcp.local.".to_string(), 0)
        ]
    );
}

#[test]
fn ptr_targets_compare_by_labels_or_rdata_never_mixed() {
    let with_labels = raw_record(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        "A._http._tcp.local.",
        120,
    );
    let mut upper = with_labels.clone();
    upper.ptr_target_labels = Some(vec![
        b"a".to_vec(),
        b"_HTTP".to_vec(),
        b"_tcp".to_vec(),
        b"local".to_vec(),
    ]);
    assert!(same_ptr_target(&with_labels, &upper), "labels ignore case");
    let mut no_labels = with_labels.clone();
    no_labels.ptr_target_labels = None;
    let mut no_labels_upper = no_labels.clone();
    no_labels_upper.rdata = "a._HTTP._tcp.local.".to_string();
    assert!(
        same_ptr_target(&no_labels, &no_labels_upper),
        "rdata ignores case"
    );
    assert!(
        !same_ptr_target(&with_labels, &no_labels),
        "mixed forms differ"
    );
}

#[test]
fn five_label_owner_without_sub_is_no_subtype() {
    let rec = raw_record(
        "printer.ipp._ipp._tcp.local.",
        rtype::PTR,
        "PTR",
        "P._ipp._tcp.local.",
        120,
    );
    assert!(subtype_owner_parts(&rec).is_none());
}

#[test]
fn raw_event_history_keeps_the_newest_2000() {
    let mut app = App::new().unwrap();
    let (tx, rx) = mpsc::channel();
    app.rx = rx;
    for ttl in 0..2001 {
        tx.send(event_for(&ptr_record(ttl))).unwrap();
    }
    app.drain_events();
    assert_eq!(app.raw_events.len(), 2000);
    assert_eq!(app.raw_events[0].answers[0].ttl, 1, "the oldest went");
}

#[test]
fn rate_windows_drop_entries_past_the_window_on_idle_ticks() {
    let Some(old) = Instant::now().checked_sub(DIAGNOSTICS_WINDOW + Duration::from_secs(1)) else {
        return; // host clock too young to backdate past the window
    };
    let mut app = App::new().unwrap();
    // No live traffic: a packet arriving mid-test would add a fresh entry.
    let (_tx, rx) = mpsc::channel();
    app.rx = rx;
    app.diagnostics.packet_times.push_back(old);
    app.diagnostics.suppressed_times.push_back(old);
    app.drain_events();
    assert!(app.diagnostics.packet_times.is_empty());
    assert!(app.diagnostics.suppressed_times.is_empty());
}

#[test]
fn srv_without_target_claims_no_pending_addresses() {
    // RFC 2782: target "." means "no service here". Such an SRV, and a
    // service with no hostname yet, never pick up a host's addresses.
    let mut app = App::new().unwrap();
    // Ingested SRV, so the cache holds the row like for any service
    // (#461): a target of "." names no host (RFC 2782).
    ingest(
        &mut app,
        &raw_record(
            "Lonely._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 0 .",
            120,
        ),
    );
    ingest_packet(
        &mut app,
        event_for(&raw_record(
            "test.local.",
            rtype::A,
            "A",
            "192.168.1.10",
            120,
        )),
    );
    ingest_packet(&mut app, event_for(&ptr_record(120)));
    ingest_packet(&mut app, event_for(&srv_record(120)));
    assert!(
        app.service_answers(service_of(&app, "Lonely"))
            .iter()
            .all(|r| r.rtype != rtype::A),
        "no host to claim, no address"
    );
    assert!(app
        .service_answers(service_of(&app, "Test"))
        .iter()
        .any(|r| r.rtype == rtype::A));
}

#[test]
fn enumeration_rows_long_past_ttl_expire_with_their_entry() {
    // The enumeration row's PTRs live in the cache's store under the
    // enumeration name (#462): a row long past its TTL goes with its
    // whole entry (`ttl` + 120, like every other kind), not per-row.
    let mut app = App::new().unwrap();
    let stale = enum_row("_http._tcp.local.", 10, "192.168.1.2:5353", 200);
    app.records.ptrs_of_type_mut(ENUM_SERVICE).push(stale);
    app.evict_expired();
    assert!(app.records.ptrs_of_type(ENUM_SERVICE).is_empty());
    assert!(app.enum_ordered_answers(&app.enum_entries[0]).is_empty());
}

#[test]
fn a_live_txt_row_keeps_its_expansion_through_eviction() {
    // TXT rows keep their expansion while they live: the pruning walks
    // the services' live TXT keys.
    let mut app = test_service_app();
    ingest(&mut app, &txt_record("a=1"));
    let txt = app
        .records
        .instance_rows_mut("Test._http._tcp.local")
        .iter_mut()
        .find(|r| r.rtype == rtype::TXT)
        .expect("the service's TXT")
        .clone();
    app.expanded_txt.insert(App::txt_key(&txt));
    app.evict_expired();
    assert!(app.is_txt_expanded(&txt));
}

#[test]
fn names_fold_ascii_case_only_per_rfc_6762_section_16() {
    // A-Z match a-z; every other byte compares exactly, so `É`
    // (U+00C9) and `é` (U+00E9) name different instances and hosts.
    let mut app = App::new().unwrap();
    for (instance, host) in [
        ("\u{00C9}clair", "\u{00C9}vent.local."),
        ("\u{00E9}clair", "\u{00E9}vent.local."),
    ] {
        let full = format!("{instance}._http._tcp.local.");
        ingest(
            &mut app,
            &raw_record("_http._tcp.local.", rtype::PTR, "PTR", &full, 120),
        );
        ingest(
            &mut app,
            &raw_record(&full, rtype::SRV, "SRV", &format!("0 0 80 {host}"), 120),
        );
    }
    // Another ASCII case of the first name is the same instance.
    ingest(
        &mut app,
        &raw_record(
            "\u{00C9}CLAIR._HTTP._tcp.local.",
            rtype::TXT,
            "TXT",
            "a=1",
            120,
        ),
    );
    app.evict_expired();
    let mut instances: Vec<&str> = app.services.iter().map(|s| s.instance.as_str()).collect();
    instances.sort();
    assert_eq!(instances, ["\u{00C9}clair", "\u{00E9}clair"]);
    let upper = app
        .services
        .iter()
        .find(|s| s.instance == "\u{00C9}clair")
        .unwrap();
    let key = service_key(&upper.instance, &upper.service_type);
    assert!(
        app.records
            .instance_rows(&key)
            .iter()
            .any(|r| r.rtype == rtype::TXT),
        "TXT filed on \u{00C9}clair"
    );
    let groups: Vec<String> = app
        .group_labels()
        .into_iter()
        .filter(|l| l.ends_with("vent.local"))
        .collect();
    assert_eq!(groups.len(), 2, "two hosts: {groups:?}");
}

/// `avahi-publish-service Á.a _test._tcp 443`: one instance label that
/// holds a dot. Its display name `Á.a._test._tcp.local.` can't tell the
/// label boundary; the wire labels can.
fn dotted_instance_record(rtype: u16, rtype_str: &str, rdata: &str) -> browse::RawRecord {
    let mut rec = raw_record("Á\\.a._test._tcp.local.", rtype, rtype_str, rdata, 120);
    rec.owner_labels = ["Á.a", "_test", "_tcp", "local"]
        .iter()
        .map(|label| label.as_bytes().to_vec())
        .collect();
    rec
}

#[test]
fn srv_before_ptr_keeps_dotted_instance_label() {
    let mut app = App::new().unwrap();
    let mut srv = dotted_instance_record(rtype::SRV, "SRV", "0 0 443 host.local.");
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    assert_eq!(app.services.len(), 1);
    assert_eq!(app.services[0].instance, "Á.a");
    assert_eq!(app.services[0].service_type, "_test._tcp.local");
    assert!(findings_of(&app, anomalies::AnomalyKind::TypeFormat).is_empty());
}

#[test]
fn txt_before_ptr_keeps_dotted_instance_label() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &dotted_instance_record(rtype::TXT, "TXT", "uga=http://uga.bung"),
    );
    assert_eq!(app.unresolved_instances.len(), 1);
    assert_eq!(app.unresolved_instances[0].instance, "Á.a");
    assert_eq!(app.unresolved_instances[0].service_type, "_test._tcp.local");
}

#[test]
fn owner_without_wire_labels_falls_back_to_display_split() {
    let app = App::new().unwrap();
    let mut rec = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 t.local.",
        120,
    );
    rec.owner_labels.clear();
    assert_eq!(
        app.split_owner(&rec),
        Some(("Test".to_string(), "_http._tcp.local".to_string()))
    );
    rec.owner_labels = vec![b"local".to_vec()];
    assert_eq!(app.split_owner(&rec), None);
}

#[test]
fn single_label_srv_and_txt_owners_are_ignored() {
    // A one-label owner names no instance: neither a service nor a
    // pending entry may appear for it.
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record("local.", rtype::SRV, "SRV", "0 0 80 host.local.", 120),
    );
    ingest(
        &mut app,
        &raw_record("local.", rtype::TXT, "TXT", "k=v", 120),
    );
    assert!(app.services.is_empty());
    assert!(app.unresolved_instances.is_empty());
}

/// The diagnostics "unresolved inst" value.
fn unresolved_instance_count(app: &App) -> String {
    let rows = app.diagnostics_rows();
    let (_, value) = rows
        .iter()
        .find(|(k, _)| k == "unresolved inst")
        .expect("unresolved inst row");
    value.trim().to_string()
}

#[test]
fn late_ptr_lands_on_confirmed_service_without_unresolved_copy() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &ptr_record(4500));
    assert_eq!(app.services.len(), 1);
    assert!(app.unresolved_instances.is_empty());
    assert_eq!(live_ptr_rows(&app).len(), 1);
    assert_eq!(unresolved_instance_count(&app), "0");
}

#[test]
fn repeated_late_ptrs_refresh_the_service_row_only() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    for _ in 0..3 {
        ingest(&mut app, &ptr_record(4500));
    }
    assert!(app.unresolved_instances.is_empty());
    assert_eq!(live_ptr_rows(&app).len(), 1);
}

#[test]
fn late_ptr_after_goodbye_reactivates_without_unresolved_copy() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &ptr_record(0));
    assert!(!app.services[0].is_active);
    ingest(&mut app, &ptr_record(4500));
    assert!(app.services[0].is_active);
    assert!(app.unresolved_instances.is_empty());
}

#[test]
fn late_ptr_with_other_wire_case_matches_confirmed_service() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &raw_record(
            "_HTTP._tcp.local.",
            rtype::PTR,
            "PTR",
            "TEST._HTTP._tcp.local.",
            4500,
        ),
    );
    assert_eq!(app.services.len(), 1);
    assert!(app.unresolved_instances.is_empty());
}

#[test]
fn late_ptr_for_dotted_instance_lands_on_confirmed_service() {
    let mut app = App::new().unwrap();
    let mut srv = dotted_instance_record(rtype::SRV, "SRV", "0 0 443 host.local.");
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    let mut ptr = raw_record(
        "_test._tcp.local.",
        rtype::PTR,
        "PTR",
        "Á\\.a._test._tcp.local.",
        4500,
    );
    ptr.ptr_target_labels = Some(
        ["Á.a", "_test", "_tcp", "local"]
            .iter()
            .map(|label| label.as_bytes().to_vec())
            .collect(),
    );
    ingest(&mut app, &ptr);
    assert_eq!(app.services.len(), 1);
    assert!(app.unresolved_instances.is_empty());
}

#[test]
fn own_question_after_late_ptr_is_filed_once_on_the_service() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &srv_record(120));
    ingest(&mut app, &ptr_record(4500));
    app.route_own_question("Test._http._tcp.local.", rtype::TXT, false);
    assert_eq!(app.services[0].questions.len(), 1);
    assert!(app.unresolved_instances.is_empty());
}

#[test]
fn ptr_before_srv_still_parks_unresolved_until_promotion() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    assert_eq!(app.unresolved_instances.len(), 1);
    assert_eq!(unresolved_instance_count(&app), "1");
    ingest(&mut app, &srv_record(120));
    assert!(app.unresolved_instances.is_empty());
    assert_eq!(live_ptr_rows(&app).len(), 1);
}

#[test]
fn service_records_coalesce_owner_name_case_variants() {
    // DNS names fold ASCII case (RFC 6762 §16): a newer copy in another
    // wire case replaces the row instead of filing a second one (#402).
    let mut app = test_service_app();
    let mut upper = srv_record(120);
    upper.name = "TEST._HTTP._tcp.local.".to_string();
    upper.owner_labels = wire_labels(&upper.name);
    upper.section = browse::RecordSection::Additional;
    ingest(&mut app, &upper);
    let srvs: Vec<_> = app
        .records
        .instance_rows("Test._http._tcp.local")
        .into_iter()
        .filter(|r| r.rtype == rtype::SRV)
        .collect();
    assert_eq!(srvs.len(), 1, "{srvs:#?}");
    assert_eq!(srvs[0].name, "TEST._HTTP._tcp.local.", "latest copy wins");
    assert_eq!(srvs[0].section, browse::RecordSection::Additional);
}

#[test]
fn service_records_keep_non_ascii_case_variants_apart() {
    // Only A-Z fold: `É` (U+00C9) and `é` (U+00E9) owner names under one
    // instance stay two rows.
    let mut app = test_service_app();
    for name in ["\u{00C9}x.test.local.", "\u{00E9}x.test.local."] {
        app.records
            .insert(&raw_record(name, rtype::TXT, "TXT", "a=1", 120));
    }
    let txts = app.records.instance_rows("\u{00C9}x.test.local.").len()
        + app.records.instance_rows("\u{00E9}x.test.local.").len();
    assert_eq!(txts, 2);
    assert_eq!(
        app.records.instance_rows("\u{00C9}x.test.local.").len(),
        1,
        "\u{00C9} keeps its own row"
    );
    assert_eq!(
        app.records.instance_rows("\u{00E9}x.test.local.").len(),
        1,
        "\u{00E9} keeps its own row"
    );
}

#[test]
fn service_records_keep_rdata_case() {
    // TXT data is case-sensitive: only the owner name folds.
    let mut app = test_service_app();
    ingest(&mut app, &txt_record("a=1"));
    ingest(&mut app, &txt_record("A=1"));
    let txts = app
        .records
        .instance_rows("Test._http._tcp.local")
        .into_iter()
        .filter(|r| r.rtype == rtype::TXT)
        .count();
    assert_eq!(txts, 2);
}

#[test]
fn a_query_s_additional_records_are_never_filed_nor_known_answers() {
    // #424: a querier listing its known answers in the Additional section.
    // They are beliefs like known answers, but in the wrong place: no
    // answers, no sightings, and no known answers for §7.3 suppression.
    let mut app = App::new().unwrap();
    let mut ev = query_event(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.query_additional = vec![ka_record(
        "_services._dns-sd._udp.local.",
        "_http._tcp.local.",
    )];
    app.ingest_event(&ev);
    assert_eq!(app.enum_entries[0].questions.len(), 1);
    assert!(app.enum_ordered_answers(&app.enum_entries[0]).is_empty());
    assert!(app.scheduler.enum_known().is_empty());
    assert!(app.sightings.is_empty(), "{:#?}", app.sightings.len());
    let duplicate_questions = app
        .scheduler
        .duplicate_questions()
        .get(&("_services._dns-sd._udp.local".to_string(), rtype::PTR))
        .expect("the duplicate question is kept");
    assert!(
        duplicate_questions.1.is_empty(),
        "no known answers: {:?}",
        duplicate_questions.1
    );
}

/// A query from 192.168.1.70 for `Test._http._tcp.local.` of type
/// `qtype` whose Additional section holds `additional` (each a whole
/// record, the owner compressed to the question at offset 12).
fn query_with_additional(qtype: u8, additional: &[&[u8]]) -> browse::Event {
    let mut raw = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, additional.len() as u8];
    raw.extend_from_slice(b"\x04Test\x05_http\x04_tcp\x05local\x00");
    raw.extend_from_slice(&[0, qtype, 0, 1]);
    for record in additional {
        raw.extend_from_slice(record);
    }
    browse::parse_packet(
        &raw,
        "192.168.1.70:5353".parse().unwrap(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(224, 0, 0, 251)),
        "br0",
        3,
    )
    .expect("packet parses")
}

const OPT: &[u8] = &[0, 0, 41, 0x05, 0xa0, 0, 0, 0, 0, 0, 0];
/// TYPE6 with 3 bytes of garbage: out of scope, never decoded.
const OPAQUE: &[u8] = &[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 120, 0, 3, 0xff, 0xff, 0xff];

fn misplaced_findings(app: &App) -> Vec<String> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::MisplacedKnownAnswer)
        .map(|a| a.message)
        .collect()
}

#[test]
fn a_query_with_only_opt_in_additional_raises_no_misplaced_known_answer() {
    // #424: EDNS0 OPT is no known answer, wherever it sits.
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1");
    ingest_packet(&mut app, query_with_additional(33, &[OPT, OPT]));
    assert!(misplaced_findings(&app).is_empty());
}

#[test]
fn an_out_of_scope_record_in_a_query_s_additional_is_flagged_never_sighted() {
    // #424: an out-of-scope record in a response becomes a sighting; in a
    // query's Additional section it is a misplaced belief: flagged, opaque,
    // never filed. The question is ANY, so the TYPE6 record answers it.
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1");
    let sightings = app.sightings.len();
    ingest_packet(&mut app, query_with_additional(255, &[OPT, OPAQUE]));
    assert_eq!(app.sightings.len(), sightings, "no sighting filed");
    assert_eq!(
        misplaced_findings(&app),
        vec![
            "known answer Test._http._tcp.local. TYPE6 in the Additional section of 1 query; \
             responders suppress only on the Answer section"
                .to_string()
        ]
    );
}

/// DNS header flags byte for OPCODE 5 (UPDATE): bits 3–6.
const OPCODE_UPDATE: u8 = 5 << 3;

/// A header with `flags` in its flags byte, no counts: enough for the
/// event accessors, which read only the stored bytes.
fn header(flags: u8) -> Vec<u8> {
    vec![0, 0, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[test]
fn nonzero_opcode_response_is_ignored_but_logged_and_counted() {
    // RFC 6762 §18.3 (#427): the message is silently ignored, so neither
    // its address nor its out-of-scope record reaches state, but the
    // packet log keeps it and diagnostics count it.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    let sightings = app.sightings.len();
    ingest_packet(
        &mut app,
        browse::Event {
            answers: vec![
                raw_record("test.local.", rtype::A, "A", "192.168.1.10", 120),
                raw_record("test.local.", rtype::SOA, "TYPE6", "rdlength=3", 120),
            ],
            questions: Vec::new(),
            query_kas: Vec::new(),
            query_authority: Vec::new(),
            query_additional: Vec::new(),
            rcode: Some(0),
            received_at: Instant::now(),
            raw_bytes: header(0x84 | OPCODE_UPDATE),
            source: test_source(),
        },
    );
    assert!(app
        .service_answers(&app.services[0])
        .iter()
        .all(|r| r.rtype != rtype::A));
    assert!(!app.records.host_records().any(|r| r.name == "test.local."));
    assert_eq!(app.sightings.len(), sightings, "no sighting filed");
    assert_eq!(
        app.ignored_events.len(),
        1,
        "packet log keeps the raw packet"
    );
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "ignored opcode")
        .expect("ignored opcode row");
    assert!(
        row.1.starts_with("1 total · last 192.168.1.2:5353 "),
        "{}",
        row.1
    );
    assert_eq!(
        app.state_dump().diagnostics.get("opcode_ignored_packets"),
        Some(&1)
    );
}

#[test]
fn nonzero_opcode_query_files_no_question_and_moves_no_schedule() {
    // RFC 6762 §18.3 (#427): no Questions row, and no duplicate-question entry
    // for §7.3 duplicate suppression.
    let mut app = App::new().unwrap();
    let mut ev = query_event(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.raw_bytes = header(OPCODE_UPDATE);
    ingest_packet(&mut app, ev);
    assert!(app.enum_entries.iter().all(|e| e.questions.is_empty()));
    assert!(app.scheduler.duplicate_questions().is_empty());
    assert_eq!(app.diagnostics.opcode_ignored, 1);
    // OPCODE 0 is handled as before.
    let mut ev = query_event(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.raw_bytes = header(0);
    ingest_packet(&mut app, ev);
    assert_eq!(app.enum_entries[0].questions.len(), 1);
    assert!(!app.scheduler.duplicate_questions().is_empty());
    assert_eq!(app.diagnostics.opcode_ignored, 1);
}

#[test]
fn the_ignored_opcode_row_reads_zero_without_any() {
    let app = App::new().unwrap();
    let row = app
        .diagnostics_rows()
        .into_iter()
        .find(|(k, _)| k == "ignored opcode")
        .expect("ignored opcode row");
    assert_eq!(row.1, "0 total");
    assert_eq!(
        app.state_dump().diagnostics.get("opcode_ignored_packets"),
        Some(&0)
    );
}

#[test]
fn a_message_with_nonzero_opcode_and_rcode_is_still_counted() {
    // #427: the OPCODE check runs first, so the RCODE return can't hide it.
    let mut app = App::new().unwrap();
    ingest_packet(
        &mut app,
        browse::Event {
            answers: vec![raw_record(
                "test.local.",
                rtype::A,
                "A",
                "192.168.1.10",
                120,
            )],
            questions: Vec::new(),
            query_kas: Vec::new(),
            query_authority: Vec::new(),
            query_additional: Vec::new(),
            rcode: Some(3),
            received_at: Instant::now(),
            raw_bytes: header(0x84 | OPCODE_UPDATE),
            source: test_source(),
        },
    );
    assert_eq!(app.diagnostics.opcode_ignored, 1);
}

#[test]
fn a_nonzero_rcode_response_never_decides_the_evidence_iface() {
    // #435: with the address query's interfaces unknown, the unresolved-target
    // evidence takes its interface from the retained responses for the host. An
    // RCODE 3 reply is ignored, so its interface (eth9) never stands in.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    mark_address_queries(&mut app, "test.local", Duration::from_secs(2));
    let mut a = raw_record("test.local.", rtype::A, "A", "192.168.1.10", 120);
    a.iface = "eth9".to_string();
    a.ifindex = 9;
    ingest_packet(
        &mut app,
        browse::Event {
            answers: vec![a],
            questions: Vec::new(),
            query_kas: Vec::new(),
            query_authority: Vec::new(),
            query_additional: Vec::new(),
            rcode: Some(3),
            received_at: Instant::now(),
            raw_bytes: vec![0x01],
            source: test_source(),
        },
    );
    let found = app
        .anomalies()
        .into_iter()
        .filter(|a| a.kind.as_str() == "unresolved-srv-target")
        .collect::<Vec<_>>();
    assert!(!found.is_empty());
    assert!(
        found.iter().all(|f| !f.message.contains("eth9")),
        "{found:#?}"
    );
}

#[test]
fn a_nonzero_rcode_alone_is_not_counted_as_ignored_opcode() {
    let mut app = App::new().unwrap();
    ingest_packet(
        &mut app,
        browse::Event {
            answers: vec![raw_record(
                "test.local.",
                rtype::A,
                "A",
                "192.168.1.10",
                120,
            )],
            questions: Vec::new(),
            query_kas: Vec::new(),
            query_authority: Vec::new(),
            query_additional: Vec::new(),
            rcode: Some(3),
            received_at: Instant::now(),
            raw_bytes: header(0x84),
            source: test_source(),
        },
    );
    assert_eq!(app.diagnostics.opcode_ignored, 0);
    assert_eq!(app.ignored_events.len(), 1, "still in the packet log");
}

// --- #452: ignored packets keep their own cap ---

/// A record repeated 300 ms apart, unsolicited: a multicast-rate-limit
/// finding, then `flood` ignored packets built by `ignored`.
fn repeat_then_flood(flood: usize, ignored: impl Fn() -> browse::Event) -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    let srv = srv_record(120);
    let base = Instant::now() - Duration::from_secs(2);
    for i in 0..2u32 {
        let mut ev = event_for(&srv);
        ev.received_at = base + Duration::from_millis(300) * i;
        ingest_packet(&mut app, ev);
    }
    let (tx, rx) = mpsc::channel();
    app.rx = rx;
    for _ in 0..flood {
        tx.send(ignored()).unwrap();
    }
    app.drain_events();
    app
}

fn rcode_3_reply() -> browse::Event {
    let mut ev = event_for(&raw_record(
        "other.local.",
        rtype::A,
        "A",
        "192.168.1.99",
        120,
    ));
    ev.rcode = Some(3);
    ev.raw_bytes = header(0x84);
    ev
}

fn opcode_update_reply() -> browse::Event {
    let mut ev = event_for(&raw_record(
        "other.local.",
        rtype::A,
        "A",
        "192.168.1.99",
        120,
    ));
    ev.raw_bytes = header(0x84 | OPCODE_UPDATE);
    ev
}

#[test]
fn a_flood_of_nonzero_rcode_replies_keeps_the_rate_finding() {
    let app = repeat_then_flood(2100, rcode_3_reply);
    assert!(!findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit).is_empty());
    assert_eq!(app.raw_events.len(), 2, "valid packets untouched");
}

#[test]
fn a_flood_of_nonzero_opcode_packets_keeps_the_rate_finding() {
    let app = repeat_then_flood(2100, opcode_update_reply);
    assert!(!findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit).is_empty());
}

#[test]
fn ignored_packets_are_capped_on_their_own() {
    let app = repeat_then_flood(250, rcode_3_reply);
    assert_eq!(app.ignored_events.len(), 200);
    assert_eq!(app.raw_events.len(), 2);
}

#[test]
fn the_hex_pane_shows_an_ignored_reply_when_it_is_the_source_s_newest() {
    let mut app = App::new().unwrap();
    ingest_packet(&mut app, event_for(&ptr_record(4500)));
    let target = srv_record(120);
    ingest_packet(&mut app, event_for(&target));
    select_instance(&mut app, "Test");
    assert!(app
        .latest_event_for_selected()
        .is_some_and(|ev| !ev.is_ignored()));
    let mut ev = event_for(&target);
    ev.rcode = Some(3);
    ev.raw_bytes = header(0x84);
    ev.received_at = Instant::now() + Duration::from_millis(5);
    ingest_packet(&mut app, ev);
    assert!(
        app.latest_event_for_selected()
            .is_some_and(|ev| ev.is_ignored()),
        "the newer ignored reply"
    );
}

#[test]
fn multicast_rate_findings_are_on_by_default_and_can_be_disabled() {
    // On by default; `--no-multicast-rate-limit` drops them from every
    // view, other kinds stay.
    let mut app = repeat_then_flood(0, rcode_3_reply);
    // A TXT below the TTL floor: a `ttl-low` finding that must stay.
    let mut txt = txt_record("k=v");
    txt.ttl = 5;
    ingest(&mut app, &txt);
    assert!(!findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit).is_empty());
    let others: Vec<_> = app
        .anomalies()
        .into_iter()
        .filter(|a| a.kind != anomalies::AnomalyKind::MulticastRateLimit)
        .collect();
    assert!(!others.is_empty(), "the fixture raises other kinds too");
    app.set_disabled_findings([anomalies::AnomalyKind::MulticastRateLimit].into());
    assert!(findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit).is_empty());
    assert_eq!(app.anomalies(), others, "other kinds unchanged");
    app.set_disabled_findings(Default::default());
    assert!(!findings_of(&app, anomalies::AnomalyKind::MulticastRateLimit).is_empty());
}

#[test]
fn stale_cached_ptr_does_not_reactivate_service_on_promotion() {
    let mut app = test_service_app();
    assert!(app.services[0].is_active);

    ingest(&mut app, &ptr_record(0));
    assert!(!app.services[0].is_active);

    // A stale PTR (expired, still in grace) sitting in the cache for a
    // unresolved instance of the same name. Promoting it must not replay it
    // as a live announcement.
    let mut stale = ptr_record(10);
    stale.received_at = Instant::now() - Duration::from_secs(50);
    app.records.insert(&stale);
    app.unresolved_instances.push(UnresolvedInstance {
        instance: "Test".to_string(),
        service_type: "_http._tcp.local.".to_string(),
        subtypes: Vec::new(),
        questions: Vec::new(),
        questions_dropped: 0,
        last_seen: Instant::now(),
    });

    ingest(&mut app, &srv_record(120));
    assert!(
        !app.services[0].is_active,
        "stale grace-period PTR must not reactivate a withdrawn service"
    );
}
