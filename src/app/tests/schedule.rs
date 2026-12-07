// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

#[test]
fn known_answers_carry_their_ingress_interface() {
    let mut app = App::new().unwrap();
    let mut a = ptr_record(120);
    a.iface = "br0".to_string();
    ingest(&mut app, &a);
    // Same instance seen on another interface: distinct source, distinct row.
    let mut b = ptr_record(120);
    b.iface = "enx".to_string();
    b.source = "192.168.178.61:5353".parse().unwrap();
    ingest(&mut app, &b);
    ingest(&mut app, &srv_record(120));
    let mut ifaces: Vec<String> = app
        .known_ptrs("_http._tcp.local")
        .into_iter()
        .map(|ka| ka.iface)
        .collect();
    ifaces.sort();
    assert_eq!(ifaces, vec!["br0".to_string(), "enx".to_string()]);
}

#[test]
fn huge_ttl_ptr_is_a_known_answer_without_overflow() {
    // A responder may announce any 32-bit TTL; the half-TTL check must
    // not overflow (debug builds panicked here).
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(u32::MAX));
    ingest(&mut app, &srv_record(120));
    let kas = app.known_ptrs("_http._tcp.local");
    assert_eq!(kas.len(), 1, "a fresh huge-TTL PTR is still a known answer");
}

#[test]
fn huge_ttl_enumeration_answer_is_a_known_answer_without_overflow() {
    let mut app = App::new().unwrap();
    let mut rec = ptr_record(u32::MAX);
    rec.name = "_services._dns-sd._udp.local.".to_string();
    rec.rdata = "_http._tcp.local.".to_string();
    ingest(&mut app, &rec);
    let kas = app.known_enum_answers();
    assert_eq!(kas.len(), 1);
    assert_eq!(kas[0].target, "_http._tcp.local");
}

#[test]
fn addresses_never_become_continuous_questions() {
    // #550: an address record is never a continuous question, held or
    // missing — the network delivers addresses unprompted (§6.2
    // additionals, §8.3 announcements, overheard answers), and asking
    // cannot discover a family the host does not offer. Held rows
    // refresh through cache maintenance, never through this map.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    // Missing: never asked, never wanted.
    app.poll_continuous();
    for rtype in [rtype::A, rtype::AAAA] {
        assert!(
            !app.desired_continuous()
                .contains_key(&("test.local".to_string(), rtype)),
            "a missing address is not browsed"
        );
        assert!(
            app.scheduler
                .continuous()
                .get(&("test.local".to_string(), rtype))
                .is_none(),
            "no discovery stream for it"
        );
    }
    // Held, fresh and unique — additionals style: still never asked.
    ingest_srv_with_addresses(&mut app, true);
    app.poll_continuous();
    for rtype in [rtype::A, rtype::AAAA] {
        assert!(
            app.scheduler
                .continuous()
                .get(&("test.local".to_string(), rtype))
                .is_none(),
            "a held address is not browsed either"
        );
    }
}

#[test]
fn settled_address_rows_are_maintained_not_queried() {
    // Addresses that arrived with the SRV's additionals show as rows and
    // are refreshed at 80% of their TTL (#550); no pending self row and
    // no continuous query exist for them.
    let mut app = App::new().unwrap();
    ingest_srv_with_addresses(&mut app, true);
    app.poll_continuous();
    let svc = app
        .services
        .iter()
        .find(|s| s.hostname.trim_end_matches('.') == "test.local")
        .expect("service");
    assert!(
        !svc.questions
            .iter()
            .any(|q| q.name == "test.local." && matches!(q.rtype_str.as_str(), "A" | "AAAA")),
        "no pending self row for an address"
    );
    for rtype in [rtype::A, rtype::AAAA] {
        assert!(app
            .scheduler
            .continuous()
            .get(&("test.local".to_string(), rtype))
            .is_none());
    }
    // Nothing was sent, and the held rows stay refreshed: projected
    // cache maintenance owns the interest.
    let s = app.interest_summary("test.local", rtype::A);
    assert!(s.last_transmitted_at.is_none());
    assert!(s.last_suppressed_at.is_none());
    let view = app.interest_view(&("test.local".to_string(), rtype::A));
    assert_eq!(view.timer, TimerKind::Maintenance);
    assert!(view.next_due.is_some());
}

#[test]
fn hostname_case_preserved_in_maintenance_queries() {
    // The query name keeps wire case (#550: asked by cache maintenance
    // now, from the held row, not by a continuous query).
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(
        &mut app,
        &raw_record(
            "Test._http._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 80 MyHost.local.",
            120,
        ),
    );
    // MyHost's A row at 83% of its 120 s TTL: maintenance due now.
    let mut a = raw_record("MyHost.local.", rtype::A, "A", "192.168.1.10", 120);
    a.flush_bit = true;
    a.received_at = Instant::now() - Duration::from_secs(100);
    ingest(&mut app, &a);
    let rx = capture(&mut app);
    app.maintain_expiring();
    app.flush_outbox();
    assert!(
        rx.try_iter()
            .flatten()
            .any(|q| u16::from(q.record_type) == rtype::A && q.name == "MyHost.local"),
        "the maintenance query keeps the row's wire case"
    );
}

#[test]
fn cached_unique_txt_of_an_unresolved_instance_skips_initial_query() {
    // PTR and a unique TXT, no SRV yet: the instance stays pending, but
    // its TXT interest already has a fresh unique answer (RFC 6762 §5.2).
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    let mut txt = txt_record("a=1");
    txt.flush_bit = true;
    ingest(&mut app, &txt);
    assert!(
        app.services.is_empty(),
        "no SRV: the instance is still pending"
    );
    app.poll_continuous();
    let entry = app
        .scheduler
        .continuous()
        .get(&("test._http._tcp.local".to_string(), rtype::TXT))
        .expect("TXT interest of the unresolved instance");
    assert_eq!(entry.interval, MAX_CONTINUOUS_INTERVAL);
}

#[test]
fn unresolved_instance_rows_get_the_80_percent_maintenance() {
    // Settling an unresolved instance's TXT query relies on the 80%-TTL
    // cache maintenance taking over (§5.2); it must cover pending rows too, or a
    // short-TTL TXT expires unrefreshed while the instance waits for SRV.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    let mut txt = txt_record("a=1");
    txt.flush_bit = true;
    ingest(&mut app, &txt);
    assert!(
        app.services.is_empty(),
        "no SRV: the instance is still pending"
    );
    let key = Scheduler::provenance_key("Test._http._tcp.local", rtype::TXT);
    assert!(
        app.next_maintenance_due(&key).is_some(),
        "cache maintenance is projected"
    );
    // Age the TXT (TTL 120) past 80% of its lifetime.
    for rec in app
        .records
        .instance_rows_mut(&service_key("Test", "_http._tcp.local."))
    {
        if rec.rtype == rtype::TXT {
            rec.received_at = Instant::now() - Duration::from_secs(100);
        }
    }
    app.maintain_expiring();
    assert!(
        app.scheduler
            .maintenance()
            .keys()
            .any(|k| k.1 == 16 && k.0.eq_ignore_ascii_case("Test._http._tcp.local")),
        "the unresolved TXT row gets cache maintenance"
    );
}

#[test]
fn huge_ttl_unique_answer_does_not_overflow() {
    let mut app = App::new().unwrap();
    ingest_srv_with_addresses(&mut app, true);
    let mut huge = raw_record("test.local.", rtype::A, "A", "192.168.1.10", u32::MAX);
    huge.flush_bit = true;
    ingest(&mut app, &huge);
    assert!(app.has_fresh_unique_answer(&Scheduler::continuous_key("test.local", rtype::A)));
}

#[test]
fn unique_answer_matches_ascii_case_only() {
    // RFC 6762 §16: A-Z match a-z; UTF-8 multibyte characters compare
    // by their raw bytes, so `É` (U+00C9) and `é` (U+00E9) differ.
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Svc._http._tcp.local.",
            4500,
        ),
    );
    let mut srv = raw_record(
        "Svc._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 \u{00C9}VENT.local.",
        120,
    );
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    let mut a = raw_record("\u{00C9}VENT.local.", rtype::A, "A", "192.168.1.10", 120);
    a.flush_bit = true;
    ingest(&mut app, &a);
    assert!(app.has_fresh_unique_answer(&Scheduler::continuous_key("\u{00C9}vent.local", rtype::A)));
    assert!(
        !app.has_fresh_unique_answer(&Scheduler::continuous_key("\u{00E9}vent.local", rtype::A))
    );
}

#[test]
fn enum_gets_qu_on_first_send() {
    let mut app = App::new().unwrap();
    app.poll_continuous(); // seeds the enumeration interest
    let past = Instant::now() - Duration::from_millis(1);
    app.scheduler
        .continuous_mut()
        .get_mut(&(ENUM_SERVICE.to_string().to_lowercase(), rtype::PTR))
        .expect("enum interest seeded")
        .next_due = past;
    app.poll_continuous();
    assert_eq!(app.diagnostics.qu_sent, 1);
    assert_eq!(app.diagnostics.q_sent_continuous, 1);
}

#[test]
fn continuous_backoff_is_1s_then_doubling() {
    let mut app = App::new().unwrap();
    app.scheduler
        .known_types_mut()
        .insert("_http._tcp.local".to_string());
    let key = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        key.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(1),
            qname: "_http._tcp.local".to_string(),
        },
    );
    app.poll_continuous();
    let entry = app
        .scheduler
        .continuous()
        .get(&key)
        .expect("still scheduled");
    assert_eq!(entry.interval, Duration::from_secs(2));
    // First gap uses the 1s interval, not the doubled 2s.
    assert!(entry.next_due > Instant::now() + Duration::from_millis(500));
    assert!(entry.next_due <= Instant::now() + Duration::from_secs(1));

    // Second gap uses the 2s interval, then doubles to 4s.
    app.scheduler
        .continuous_mut()
        .get_mut(&key)
        .unwrap()
        .next_due = Instant::now() - Duration::from_millis(1);
    app.poll_continuous();
    let entry = app
        .scheduler
        .continuous()
        .get(&key)
        .expect("still scheduled");
    assert_eq!(entry.interval, Duration::from_secs(4));
    assert!(entry.next_due > Instant::now() + Duration::from_secs(1));
    assert!(entry.next_due <= Instant::now() + Duration::from_secs(2));
}

#[test]
fn huge_ttl_does_not_overflow_maintenance_window() {
    // TTLs come unbounded from the wire; caching and maintaining a
    // record with TTL >= 2^30 s must not overflow (debug panic).
    assert!(!in_maintenance_window(0, u32::MAX));
    assert!(in_maintenance_window(u32::MAX, u32::MAX));
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(u32::MAX));
    ingest(&mut app, &srv_record(u32::MAX));
    ingest(&mut app, &srv_record(u32::MAX));
    app.maintain_expiring();
}

#[test]
fn maintenance_step_has_no_1s_floor() {
    // TTL 120: classic 6s + 0-2.4s jitter.
    assert_eq!(maintenance_step(120, 0), Duration::from_millis(6000));
    assert_eq!(maintenance_step(120, 200), Duration::from_millis(8400));
    // TTL 10: 0.5s + 0-0.2s must stay sub-second so the 85/90/95%
    // windows are still reachable; the old 1s floor pushed them
    // past 100%.
    assert_eq!(maintenance_step(10, 0), Duration::from_millis(500));
    assert_eq!(maintenance_step(10, 200), Duration::from_millis(700));
}

#[test]
fn maintenance_ignores_expired_rows() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // Age the PTR past 100% TTL: no live row remains for the key.
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        if rec.rtype == rtype::PTR {
            rec.received_at = Instant::now() - Duration::from_secs(130);
        }
    }
    app.maintain_expiring();
    let key = ("_http._tcp.local".to_string(), rtype::PTR);
    assert!(
        !app.scheduler.maintenance().contains_key(&key),
        "expired rows must not schedule maintenance queries"
    );
}

#[test]
fn stale_row_gets_four_maintenance_queries_then_stops() {
    let mut app = app_with_stale_enum_row();
    for _ in 0..12 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, "_services._dns-sd._udp.local", rtype::PTR);
    }
    assert_eq!(
        app.diagnostics.q_sent_maintenance, 4,
        "after four misses the row expires at 100%; no new cycle"
    );
}

#[test]
fn maintenance_step_follows_the_triggering_row_ttl() {
    let mut app = app_with_stale_enum_row();
    app.maintain_expiring();
    let key = ("_services._dns-sd._udp.local".to_string(), rtype::PTR);
    let (due, count) = app.scheduler.maintenance_mut()[&key];
    assert_eq!(count, 1);
    // 5% of the stale row's 4500s TTL, not of the sibling's 60s.
    assert!(
        due >= Instant::now() + Duration::from_secs(200),
        "step must come from the row inside its maintenance window"
    );
}

#[test]
fn new_answer_rearms_a_spent_row() {
    let mut app = app_with_stale_enum_row();
    for _ in 0..6 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, "_services._dns-sd._udp.local", rtype::PTR);
    }
    assert_eq!(app.diagnostics.q_sent_maintenance, 4);
    // The responder re-announces late, then that row ages into its
    // window again: it is a new row and gets its own maintenance cycle.
    let row = app
        .records
        .ptrs_of_type_mut("_services._dns-sd._udp.local.")
        .iter_mut()
        .find(|r| r.ttl == 4500)
        .unwrap();
    row.received_at = Instant::now() - Duration::from_secs(3700);
    app.maintain_expiring();
    assert_eq!(app.diagnostics.q_sent_maintenance, 5);
}

#[test]
fn shared_address_row_counts_one_attempt_per_query() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Other._http._tcp.local.",
            120,
        ),
    );
    let mut srv = raw_record(
        "Other._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 81 test.local.",
        120,
    );
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    let mut addr = raw_record("test.local.", rtype::A, "A", "192.168.1.2", 120);
    addr.flush_bit = true;
    ingest(&mut app, &addr);
    // One host backs both services: the A row is held once (#460).
    assert_eq!(app.records.host_rows("test.local").len(), 1);
    let mut aged = addr.clone();
    aged.received_at = Instant::now() - Duration::from_secs(100);
    ingest(&mut app, &aged);
    for _ in 0..8 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, "test.local", rtype::A);
    }
    assert_eq!(app.diagnostics.q_sent_maintenance, 4);
}

#[test]
fn newly_due_sibling_is_not_held_by_a_pending_deadline() {
    let mut app = App::new().unwrap();
    app.records.insert(&enum_row(
        "_ipp._tcp.local.",
        4500,
        "192.168.1.4:5353",
        3600,
    ));
    app.maintain_expiring();
    assert_eq!(app.diagnostics.q_sent_maintenance, 1);
    // A TTL 60 sibling reaches 80% while the 4500s row's next attempt
    // is ~225s away: it must be asked about in its own window.
    app.records
        .insert(&enum_row("_http._tcp.local.", 60, "192.168.1.3:5353", 48));
    app.maintain_expiring();
    assert_eq!(app.diagnostics.q_sent_maintenance, 2);
}

#[test]
fn late_sibling_gets_its_own_four_attempts() {
    let mut app = App::new().unwrap();
    app.records
        .insert(&enum_row("_ipp._tcp.local.", 100, "192.168.1.4:5353", 80));
    let key = "_services._dns-sd._udp.local";
    for _ in 0..3 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, key, rtype::PTR);
    }
    assert_eq!(app.diagnostics.q_sent_maintenance, 3);
    // The sibling enters its window just before the first row's
    // fourth attempt; that shared query is only its first.
    app.records
        .insert(&enum_row("_http._tcp.local.", 100, "192.168.1.3:5353", 80));
    for _ in 0..8 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, key, rtype::PTR);
    }
    assert_eq!(app.diagnostics.q_sent_maintenance, 7);
}

#[test]
fn spent_rows_are_not_projected_as_due() {
    let mut app = app_with_stale_enum_row();
    for _ in 0..6 {
        app.maintain_expiring();
        make_maintenance_due(&mut app, "_services._dns-sd._udp.local", rtype::PTR);
    }
    assert_eq!(app.diagnostics.q_sent_maintenance, 4);
    let key = ("_services._dns-sd._udp.local".to_string(), rtype::PTR);
    assert!(!app.scheduler.maintenance().contains_key(&key));
    // Only the fresh TTL 60 row is left to maintain, at 80% (48s).
    let due = app.next_maintenance_due(&key).expect("fresh row projected");
    assert!(due >= Instant::now() + Duration::from_secs(40));
}

#[test]
fn query_provenance_records_transmit_suppress_observe() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // Age the SRV into the maintenance window so a maintenance query is due.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    // No duplicate question: the SRV maintenance query is transmitted.
    let srv_key = ("test._http._tcp.local".to_string(), rtype::SRV);
    let prov = app
        .scheduler
        .query_history()
        .get(&srv_key)
        .expect("provenance recorded");
    assert!(prov.transmitted.is_some());
    assert!(matches!(
        prov.last().map(|(o, _)| o),
        Some(QueryOrigin::Transmitted)
    ));

    // A remote QM question for the same key suppresses the next
    // cache maintenance (§7.3): the KA set is empty on both sides.
    let ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    let prov = app
        .scheduler
        .query_history()
        .get(&srv_key)
        .expect("observed recorded");
    assert!(prov.observed.is_some());
    // Make cache maintenance due again: the schedule spaces attempts ~5%
    // of TTL apart, so without backdating the second run skips it.
    make_maintenance_due(&mut app, "Test._http._tcp.local", rtype::SRV);
    app.maintain_expiring();
    app.flush_outbox();
    let prov = app
        .scheduler
        .query_history()
        .get(&srv_key)
        .expect("still there");
    assert!(prov.suppressed.is_some());
    assert!(matches!(
        prov.last().map(|(o, _)| o),
        Some(QueryOrigin::Suppressed)
    ));

    // An unrelated observed question records observation only.
    let ev = query_event(
        "_printer._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    let prov = app
        .scheduler
        .query_history()
        .get(&("_printer._tcp.local".to_string(), rtype::PTR))
        .expect("observed recorded");
    assert!(prov.observed.is_some());
    assert!(prov.transmitted.is_none());
    assert!(prov.suppressed.is_none());
}

#[test]
fn query_provenance_prunes_dead_interests() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    // Recent provenance for a live interest survives eviction.
    app.note_query(
        "_http._tcp.local",
        rtype::PTR,
        OwnQuery::Transmitted,
        Instant::now(),
    );
    // Stale provenance with no live schedule is dropped.
    app.scheduler.query_history_mut().insert(
        ("gone._tcp.local".to_string(), rtype::PTR),
        InterestQueryState {
            transmitted: Some(Instant::now() - Duration::from_secs(3600)),
            ..Default::default()
        },
    );
    app.evict_expired();
    assert!(app
        .scheduler
        .query_history()
        .contains_key(&("_http._tcp.local".to_string(), rtype::PTR)));
    assert!(!app
        .scheduler
        .query_history()
        .contains_key(&("gone._tcp.local".to_string(), rtype::PTR)));
}

#[test]
fn interest_view_reports_timer_and_status() {
    let mut app = App::new().unwrap();
    // Unknown interest: no schedule, no answers, no history.
    let view = app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR));
    assert_eq!(view.timer, TimerKind::Expired);
    assert_eq!(view.status, InterestStatus::Abandoned);
    assert_eq!(view.attempt, 0);
    assert!(view.next_due.is_none());
    assert!(view.origin().is_none());

    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // Continuous query exists after a poll; no maintenance query due yet.
    app.poll_continuous();
    app.flush_outbox();
    let view = app.interest_view(&("_http._tcp.local".to_string(), rtype::PTR));
    assert_eq!(view.timer, TimerKind::Continuous);
    assert!(view.next_due.is_some());
    // Live answers, nothing pending: answered.
    assert_eq!(view.status, InterestStatus::Answered);

    // Age the SRV into the maintenance window: the maintenance timer wins
    // over the continuous query and the send is recorded.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    let view = app.interest_view(&("test._http._tcp.local".to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Maintenance);
    assert_eq!(view.status, InterestStatus::Transmitted);
    assert_eq!(view.attempt, 1);
    assert_eq!(view.origin(), Some(QueryOrigin::Transmitted));
}

#[test]
fn pihole_cycle_expires_after_four_misses_then_rescues() {
    // Regression fixture for the observed Pi-hole sequence: repeated
    // 120s SRV records expiring after unanswered maintenance queries, then
    // renewed when another querier's browse elicits the SRV as additional data.
    let mut app = App::new().unwrap();
    super::per_iface::pin_ifaces(&mut app, &["eth0"]);
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let age_srv = |app: &mut App, secs: u64| {
        age_srv_rows(app, "Test._http._tcp.local", secs);
    };
    age_srv(&mut app, 100);
    // Four unanswered maintenance queries: attempts 1-3 stay pending, the
    // fourth expires the schedule.
    for expected in 1u8..=4u8 {
        make_maintenance_due(&mut app, "Test._http._tcp.local", rtype::SRV);
        app.maintain_expiring();
        app.flush_outbox();
        if expected < 4 {
            let view = app.interest_view(&("test._http._tcp.local".to_string(), rtype::SRV));
            assert_eq!(view.status, InterestStatus::Transmitted);
            assert_eq!(view.attempt, expected);
        }
    }
    assert!(!app
        .scheduler
        .maintenance()
        .keys()
        .any(|(n, t)| n == "Test._http._tcp.local" && *t == rtype::SRV));
    assert_eq!(app.diagnostics.q_sent_maintenance, 4);
    // Row past TTL with no pending maintenance query: abandoned. The SRV (on an
    // unknown interface) answered every interface, and expiry doesn't lift that
    // cover, so the hourly continuous-query tick sends nothing and shows no DUE
    // (#509).
    age_srv(&mut app, 130);
    let key = ("test._http._tcp.local".to_string(), rtype::SRV);
    let view = app.interest_view(&key);
    assert_eq!(view.timer, TimerKind::Expired);
    assert_eq!(view.status, InterestStatus::Abandoned);
    // Another browser's PTR browse rescues the SRV as additional
    // data: fresh row, no false self query, provenance intact.
    let questions_before: usize = app.services.iter().map(|s| s.questions.len()).sum();
    let mut rescue = event_for(&srv_record(120));
    rescue.source = remote_source();
    for rec in &mut rescue.answers {
        rec.source = remote_source();
    }
    app.ingest_event(&rescue);
    let view = app.interest_view(&key);
    assert_eq!(view.status, InterestStatus::Answered);
    assert_eq!(view.attempt, 0);
    assert_eq!(view.origin(), Some(QueryOrigin::Transmitted));
    let questions_after: usize = app.services.iter().map(|s| s.questions.len()).sum();
    assert_eq!(questions_before, questions_after);
}

#[test]
fn provenance_lookup_folds_ascii_case_only() {
    let mut app = App::new().unwrap();
    // A requery entry keyed in wire case is found through any ASCII
    // case of the name, but not through a different non-ASCII case
    // (RFC 6762 §16). Explicit code points (U+00C9 É, U+00E9 é) keep
    // the test independent of the editor's accent handling.
    let wire_case = "\u{00C9}tag\u{00E9}._HTTP._tcp.local";
    app.scheduler.maintenance_mut().insert(
        (wire_case.to_string(), rtype::PTR),
        (Instant::now() + Duration::from_secs(60), 2),
    );
    let view = app.interest_view(&(
        "\u{00C9}tag\u{00E9}._http._tcp.local".to_string(),
        rtype::PTR,
    ));
    assert_eq!(view.timer, TimerKind::Maintenance);
    assert_eq!(view.attempt, 2);
    let other = app.interest_view(&(
        "\u{00E9}tag\u{00E9}._http._tcp.local".to_string(),
        rtype::PTR,
    ));
    assert_ne!(other.timer, TimerKind::Maintenance, "a different name");
}

#[test]
fn projected_maintenance_beats_backed_off_continuous_query() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    app.poll_continuous();
    // Back the continuous query off to hourly: the projected
    // cache maintenance at receipt + 80% TTL must own DUE instead.
    let key = ("test._http._tcp.local".to_string(), rtype::SRV);
    app.scheduler
        .continuous_mut()
        .get_mut(&key)
        .unwrap()
        .next_due = Instant::now() + Duration::from_secs(3600);
    let view = app.interest_view(&key);
    assert_eq!(view.timer, TimerKind::Maintenance);
    let secs = view
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!((90..=96).contains(&secs), "due {secs}s out of window");
}

#[test]
fn passive_browser_projects_no_maintenance() {
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // Live answers, but a passive browser transmits nothing: no
    // schedule, no projection, no false maintenance countdown.
    let view = app.interest_view(&("test._http._tcp.local".to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Expired);
    assert_eq!(view.status, InterestStatus::Answered);
    assert!(view.next_due.is_none());
}

#[test]
fn maintenance_postpones_continuous_for_same_key() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    // Age PTR into the 80-100% window so a maintenance query is due.
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local.") {
        if rec.rtype == rtype::PTR {
            rec.received_at = Instant::now() - Duration::from_secs(100);
        }
    }
    // Continuous query is due right now.
    let ckey = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        ckey.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(2),
            qname: "_http._tcp.local".to_string(),
        },
    );
    app.maintain_expiring();
    let entry = app
        .scheduler
        .continuous()
        .get(&ckey)
        .expect("still scheduled");
    // A maintenance query sent now, so the exponential query must wait at
    // least its interval instead of firing on the same tick.
    assert!(entry.next_due > Instant::now() + Duration::from_millis(500));
}

#[test]
fn duplicate_qm_with_subset_ka_suppresses_continuous() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let ckey = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        ckey.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(2),
            qname: "_http._tcp.local".to_string(),
        },
    );
    // Remote asks the same QM question with a KA subset (empty ⊆ ours).
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    app.poll_continuous();
    let entry = app
        .scheduler
        .continuous()
        .get(&ckey)
        .expect("still scheduled");
    // Treated as sent: backed off instead of transmitting.
    assert_eq!(entry.interval, Duration::from_secs(4));
    assert!(entry.next_due > Instant::now() + Duration::from_secs(1));
    // Single-use: entry consumed.
    assert!(!app
        .scheduler
        .duplicate_questions()
        .contains_key(&("_http._tcp.local".to_string(), rtype::PTR)));
}

#[test]
fn duplicate_qm_with_extra_ka_does_not_suppress() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let ckey = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        ckey.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(2),
            qname: "_http._tcp.local".to_string(),
        },
    );
    // Remote KA holds a target we don't know — must not suppress.
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        vec![ka_record("_http._tcp.local.", "Other._http._tcp.local.")],
        remote_source(),
    );
    app.ingest_event(&ev);
    app.poll_continuous();
    let entry = app
        .scheduler
        .continuous()
        .get(&ckey)
        .expect("still scheduled");
    assert_eq!(entry.interval, Duration::from_secs(4));
    // Not suppressed: next_due is now+2s from the real send, but the
    // duplicate-question entry remains since it wasn't consumed.
    assert!(app
        .scheduler
        .duplicate_questions()
        .contains_key(&("_http._tcp.local".to_string(), rtype::PTR)));
}

#[test]
fn qu_and_local_source_never_suppress() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let ckey = ("_http._tcp.local".to_string(), rtype::PTR);
    app.scheduler.continuous_mut().insert(
        ckey.clone(),
        ContinuousQuery {
            next_due: Instant::now() - Duration::from_millis(1),
            interval: Duration::from_secs(2),
            qname: "_http._tcp.local".to_string(),
        },
    );
    // QU bit set: not a QM question.
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        true,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    assert!(app.scheduler.duplicate_questions().is_empty());
    // Loopback from ourselves: ignored even with subset KA.
    let local: std::net::SocketAddr = test_source();
    app.local_ips.insert(local.ip());
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        local,
    );
    app.ingest_event(&ev);
    assert!(app.scheduler.duplicate_questions().is_empty());
}

#[test]
fn active_mode_sends_due_queries() {
    let mut app = due_query_setup();
    app.send_queries();
    assert_eq!(app.diagnostics.q_sent_maintenance, 1);
    // Cache maintenance postpones the continuous twin for the same key
    // instead of emitting back-to-back duplicates.
    assert_eq!(app.diagnostics.q_sent_continuous, 0);
    let entry = app
        .scheduler
        .continuous()
        .get(&("_http._tcp.local".to_string(), rtype::PTR))
        .expect("still scheduled");
    assert!(entry.next_due > Instant::now());
}

#[test]
fn passive_mode_sends_nothing() {
    let setup = due_query_setup();
    let due = setup
        .scheduler
        .continuous()
        .get(&("_http._tcp.local".to_string(), rtype::PTR))
        .expect("seeded entry")
        .next_due;
    let mut app = setup;
    app.passive = true;
    app.send_queries();
    let entry = app
        .scheduler
        .continuous()
        .get(&("_http._tcp.local".to_string(), rtype::PTR))
        .expect("still scheduled");
    assert_eq!(entry.next_due, due);
    assert_eq!(entry.interval, Duration::from_secs(2));
    assert_eq!(app.diagnostics.q_sent_continuous, 0);
    assert_eq!(app.diagnostics.q_sent_maintenance, 0);
    assert!(app.scheduler.maintenance().is_empty());
    assert!(!*app.scheduler.startup_qu_sent_mut());
}

#[test]
fn passive_constructor_sets_flag() {
    assert!(!App::new().unwrap().passive);
    assert!(App::new_with(true, None).unwrap().passive);
}

#[test]
fn query_interfaces_survive_iface_changes_and_exclude_inactive_selection() {
    let mut app = App::new().unwrap();
    app.interfaces = Some(
        ["br0".to_string(), "down0".to_string()]
            .into_iter()
            .collect(),
    );
    app.iface_stats.v4 = vec![("br0".into(), "192.168.1.2".parse().unwrap())];
    app.iface_stats.v6.clear();
    app.note_query(
        "test.local",
        rtype::A,
        OwnQuery::Transmitted,
        Instant::now(),
    );
    app.iface_stats.v4.clear();
    app.interfaces = None;
    assert_eq!(
        app.scheduler.query_history_mut()[&Scheduler::provenance_key("test.local", rtype::A)]
            .transmitted_interfaces,
        "br0"
    );
}

/// Ingest PTR + SRV + A/AAAA as one response packet (addresses as
/// additionals), with the given cache-flush bit on the addresses.
fn ingest_srv_with_addresses(app: &mut App, addr_flush: bool) {
    let mut a = raw_record("test.local.", rtype::A, "A", "192.168.1.10", 120);
    a.flush_bit = addr_flush;
    let mut aaaa = raw_record("test.local.", rtype::AAAA, "AAAA", "fe80::1", 120);
    aaaa.flush_bit = addr_flush;
    let mut ev = event_for(&ptr_record(4500));
    ev.answers.extend([srv_record(120), a, aaaa]);
    ingest_packet(app, ev);
}

#[test]
fn maintenance_of_a_non_ascii_name_postpones_its_continuous_query() {
    // A due SRV maintenance query for `Éclair` must push back the discovery
    // query of the same question, or both RFC 6762 §5.2 timers fire
    // back to back. Maintenance keys keep wire case, queries are keyed by
    // `continuous_key`: both must agree on what one name is.
    let Some(old) = Instant::now().checked_sub(Duration::from_secs(100)) else {
        return; // host clock too young to backdate
    };
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Éclair._http._tcp.local.",
            4500,
        ),
    );
    let mut srv = raw_record(
        "Éclair._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 e.local.",
        120,
    );
    srv.received_at = old; // 83%: maintenance due
    ingest(&mut app, &srv);
    let stream = Scheduler::continuous_key("Éclair._http._tcp.local", rtype::SRV);
    let now = Instant::now();
    app.scheduler.continuous_mut().insert(
        stream.clone(),
        ContinuousQuery {
            next_due: now,
            interval: Duration::from_secs(8),
            qname: "Éclair._http._tcp.local".to_string(),
        },
    );
    app.maintain_expiring();
    assert!(
        app.scheduler
            .maintenance_rows()
            .keys()
            .any(|r| r.1 == rtype::SRV),
        "the SRV maintenance query was sent"
    );
    assert!(
        app.scheduler.continuous()[&stream].next_due >= now + Duration::from_secs(8),
        "the discovery stream was postponed"
    );
}

#[test]
fn known_ptrs_cover_the_type_once_per_iface_and_its_unresolved_instances() {
    let mut app = App::new().unwrap();
    // A confirmed _http instance, announced by two sources on one interface.
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let mut again = ptr_record(120);
    again.source = "192.168.1.9:5353".parse().unwrap();
    ingest(&mut app, &again);
    // Another type's service, and a pending _http instance (no SRV yet).
    ingest(
        &mut app,
        &raw_record(
            "_ssh._tcp.local.",
            rtype::PTR,
            "PTR",
            "Shell._ssh._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "Shell._ssh._tcp.local.",
            rtype::SRV,
            "SRV",
            "0 0 22 shell.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Later._http._tcp.local.",
            120,
        ),
    );
    // An unresolved instance of another type is no _http answer either.
    ingest(
        &mut app,
        &raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "Printer._ipp._tcp.local.",
            120,
        ),
    );
    for pending in ["Later", "Printer"] {
        assert!(
            app.unresolved_instances
                .iter()
                .any(|p| p.instance == pending),
            "{pending} is pending"
        );
    }
    let mut targets: Vec<String> = app
        .known_ptrs("_http._tcp.local")
        .into_iter()
        .map(|ka| ka.target)
        .collect();
    targets.sort();
    assert_eq!(
        targets,
        ["Later._http._tcp.local", "Test._http._tcp.local"],
        "one per target and interface; no _ssh answers"
    );
}

#[test]
fn enumeration_answers_past_half_their_ttl_are_no_known_answers() {
    let Some(old) = Instant::now().checked_sub(Duration::from_secs(70)) else {
        return; // host clock too young to backdate
    };
    let mut app = App::new().unwrap();
    let mut rec = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_http._tcp.local.",
        120,
    );
    rec.received_at = old;
    ingest(&mut app, &rec);
    assert!(app.known_enum_answers().is_empty(), "50 of 120 s left");
}

#[test]
fn goodbyes_and_unmaintainable_types_get_no_maintenance() {
    let Some(old) = Instant::now().checked_sub(Duration::from_secs(9)) else {
        return; // host clock too young to backdate
    };
    let mut app = test_service_app();
    // Inside the 80% window (9 of 10 s), but HINFO gets no cache maintenance,
    // and a goodbye (TTL 0) never gets any.
    let mut hinfo = raw_record("Test._http._tcp.local.", rtype::HINFO, "HINFO", "x y", 10);
    hinfo.received_at = old;
    let goodbye = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_x._tcp.local.",
        0,
    );
    app.records.insert(&hinfo);
    app.records.insert(&goodbye.clone());
    app.update_maintenance(true);
    assert!(!app
        .scheduler
        .maintenance_rows()
        .keys()
        .any(|r| r.1 == rtype::HINFO));
    assert!(!app
        .scheduler
        .maintenance_rows()
        .keys()
        .any(|r| r.0 == "_services._dns-sd._udp.local"));
    // A goodbye promises no maintenance query either.
    let key = Scheduler::provenance_key("_services._dns-sd._udp.local", rtype::PTR);
    *app.records
        .ptrs_of_type_mut("_services._dns-sd._udp.local.") = vec![goodbye];
    assert_eq!(app.next_maintenance_due(&key), None);
}

#[test]
fn unresolved_instance_answers_are_live_answers() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    assert!(app.services.is_empty() && !app.unresolved_instances.is_empty());
    assert!(app.has_live_answer(&Scheduler::provenance_key("_http._tcp.local.", rtype::PTR)));
}

#[test]
fn suffix_strip_needs_a_longer_name_and_a_matching_tail() {
    assert_eq!(
        App::strip_suffix_ci("_http._tcp.local", "_http._tcp.local"),
        None
    );
    assert_eq!(App::strip_suffix_ci("a.local", "_http._tcp.local"), None);
    assert_eq!(
        App::strip_suffix_ci("A._ssh._tcp.local", "_http._tcp.local"),
        None
    );
    // Same length tail, dot-separated prefix: only the tail differs.
    assert_eq!(
        App::strip_suffix_ci("A._ipp1._tcp.local", "_http._tcp.local"),
        None
    );
    assert_eq!(
        App::strip_suffix_ci("A._HTTP._tcp.local", "_http._tcp.local"),
        Some("A")
    );
}

#[test]
fn a_service_without_a_hostname_asks_for_no_addresses() {
    let mut app = App::new().unwrap();
    app.services.push(ServiceEntry {
        instance: "Lonely".to_string(),
        service_type: "_http._tcp.local".to_string(),
        hostname: String::new(),
        port: 0,
        subtypes: Vec::new(),
        questions: Vec::new(),
        questions_dropped: 0,
        last_seen: Instant::now(),
        is_active: true,
        gone_since: None,
        last_event: None,
    });
    let desired = app.desired_continuous();
    assert!(desired.contains_key(&("lonely._http._tcp.local".to_string(), rtype::SRV)));
    assert!(!desired
        .keys()
        .any(|(_, t)| *t == rtype::A || *t == rtype::AAAA));
}

#[test]
fn due_non_ptr_interest_goes_out_without_known_answers() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120)); // pending: SRV/TXT wanted
    let srv = ("test._http._tcp.local".to_string(), rtype::SRV);
    app.poll_continuous(); // creates the queries
    app.flush_outbox();
    app.scheduler
        .continuous_mut()
        .get_mut(&srv)
        .unwrap()
        .next_due = Instant::now() - Duration::from_millis(1);
    let ka_before = app.diagnostics.ka_sent;
    let sent_before = app.diagnostics.q_sent_continuous;
    for entry in app.scheduler.continuous_mut().values_mut() {
        if entry.qname != "Test._http._tcp.local" {
            entry.next_due = Instant::now() + Duration::from_secs(3600);
        }
    }
    app.poll_continuous();
    app.flush_outbox();
    assert_eq!(app.diagnostics.q_sent_continuous, sent_before + 1);
    assert_eq!(
        app.diagnostics.ka_sent, ka_before,
        "SRV carries no known answers"
    );
    let state = app
        .scheduler
        .history(&Scheduler::provenance_key(&srv.0, rtype::SRV));
    assert!(state.is_some_and(|s| s.transmitted.is_some()));
}

#[test]
fn queries_the_listener_never_got_are_not_recorded_as_sent() {
    let mut app = due_query_setup();
    app.query_tx = browse::QueryTx::disconnected();
    // Both a continuous query and a maintenance query are due for _http.
    app.send_queries();
    let state = app
        .scheduler
        .history(&Scheduler::provenance_key("_http._tcp.local", rtype::PTR));
    assert!(state.is_none_or(|s| s.transmitted.is_none()));
    assert!(app.running, "a closed listener is logged, not fatal");

    // A continuous query alone (no maintenance query due) is not recorded either.
    let mut app = App::new().unwrap();
    app.query_tx = browse::QueryTx::disconnected();
    app.poll_continuous(); // creates the enumeration query
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = Instant::now() - Duration::from_millis(1);
    }
    let sent_before = app.diagnostics.q_sent_continuous;
    app.poll_continuous();
    assert!(
        app.diagnostics.q_sent_continuous > sent_before,
        "it was due"
    );
    let state = app.scheduler.history(&Scheduler::provenance_key(
        "_services._dns-sd._udp.local",
        rtype::PTR,
    ));
    assert!(state.is_none_or(|s| s.transmitted.is_none()));
}

#[test]
fn enumeration_types_are_browsed_even_after_the_type_cache_was_pruned() {
    let mut app = App::new().unwrap();
    let rec = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_ipp._tcp.local.",
        4500,
    );
    ingest(&mut app, &rec);
    app.scheduler.known_types_mut().clear();
    app.send_queries();
    assert!(app.scheduler.known_types().contains("_ipp._tcp.local"));
    assert!(app
        .scheduler
        .continuous()
        .contains_key(&("_ipp._tcp.local".to_string(), rtype::PTR)));
}

#[test]
fn local_addresses_are_refreshed_every_ten_seconds() {
    let Some(old) = Instant::now().checked_sub(LOCAL_IPS_REFRESH + Duration::from_secs(1)) else {
        return; // host clock too young to backdate
    };
    let mut app = App::new().unwrap();
    app.passive = true; // cache maintenance runs in passive mode too
    app.last_ip_refresh = old;
    app.send_queries();
    assert!(app.last_ip_refresh.elapsed() < LOCAL_IPS_REFRESH);
}

// --- #527: an unresolved instance lives as long as its live PTR ---

/// A lone PTR (TTL 300, no SRV ever) filed `age` seconds ago, its
/// unresolved instance last touched then too, as with no traffic since.
fn lone_ptr_aged(age: u64) -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(300));
    assert!(app.services.is_empty());
    assert_eq!(app.unresolved_instances.len(), 1);
    let past = Instant::now() - Duration::from_secs(age);
    for p in &mut app.unresolved_instances {
        p.last_seen = past;
    }
    for rec in app.records.ptrs_of_type_mut("_http._tcp.local") {
        rec.received_at = past;
    }
    app
}

#[test]
fn a_lone_ptr_keeps_its_unresolved_instance_and_maintenance_past_the_grace() {
    // 250 s of 300 (83%), past the 120 s grace: the PTR is live and
    // inside its maintenance window.
    let mut app = lone_ptr_aged(250);
    app.evict_expired();
    assert_eq!(app.unresolved_instances.len(), 1, "the live PTR keeps it");
    app.maintain_expiring();
    assert!(
        app.scheduler
            .maintenance()
            .contains_key(&("_http._tcp.local".to_string(), rtype::PTR)),
        "the PTR gets its cache maintenance"
    );
    // Its SRV is still wanted, so the continuous query keeps asking.
    app.poll_continuous();
    assert!(
        app.scheduler
            .continuous()
            .contains_key(&Scheduler::continuous_key(
                "Test._http._tcp.local",
                rtype::SRV
            )),
        "the SRV is still asked"
    );
}

#[test]
fn a_goodbye_makes_the_unresolved_instance_gone() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(300));
    ingest(&mut app, &ptr_record(0));
    app.evict_expired();
    // Kept for the session (#531), but gone.
    assert_eq!(app.unresolved_instances.len(), 1);
    assert!(app
        .records
        .instance_gone_since("Test", "_http._tcp.local")
        .is_some());
}

#[test]
fn a_sibling_ptr_does_not_keep_a_lapsed_unresolved_instance_live() {
    // Two instances under one type share its PTR entry; only the lapsed
    // one's rows decide its state, not the entry its sibling keeps live.
    let mut app = lone_ptr_aged(450);
    let other = raw_record(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        "Other._http._tcp.local.",
        300,
    );
    ingest(&mut app, &other);
    app.evict_expired();
    assert_eq!(app.unresolved_instances.len(), 2, "both kept (#531)");
    let gone = |instance: &str| {
        app.records
            .instance_gone_since(instance, "_http._tcp.local")
            .is_some()
    };
    assert!(gone("Test"));
    assert!(!gone("Other"));
}

#[test]
fn an_enumeration_goodbye_drops_the_known_answer_then_the_type_at_eviction() {
    // #535: the known answer is the cache's record, so its goodbye ends it.
    // The type stays learned until the next eviction pass, which prunes it
    // since nothing (no live enumeration record, no service) vouches for it.
    let mut app = App::new().unwrap();
    let mut rec = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_ipp._tcp.local.",
        4500,
    );
    ingest(&mut app, &rec);
    assert_eq!(app.known_enum_answers().len(), 1);
    rec.ttl = 0;
    ingest(&mut app, &rec);
    assert!(
        app.known_enum_answers().is_empty(),
        "a goodbye is no known answer"
    );
    assert!(app.scheduler.known_types().contains("_ipp._tcp.local"));
    app.evict_expired();
    assert!(
        !app.scheduler.known_types().contains("_ipp._tcp.local"),
        "nothing vouches for the type any more"
    );
}

// #648: which cached answers count as fresh unique answers to a question,
// and on which interfaces, pinned before the lookup reads by name.

fn received_on_ago(mut rec: browse::RawRecord, iface: &str, age_secs: u64) -> browse::RawRecord {
    rec.iface = iface.to_string();
    rec.received_at = Instant::now() - Duration::from_secs(age_secs);
    rec
}

fn with_flush_bit(mut rec: browse::RawRecord) -> browse::RawRecord {
    rec.flush_bit = true;
    rec
}

fn http_ptr(instance: &str) -> browse::RawRecord {
    raw_record(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        &format!("{instance}._http._tcp.local."),
        4500,
    )
}

fn instance_srv(instance: &str) -> browse::RawRecord {
    with_flush_bit(raw_record(
        &format!("{instance}._http._tcp.local."),
        rtype::SRV,
        "SRV",
        "0 0 80 host.local.",
        120,
    ))
}

fn instance_txt(instance: &str, ttl: u32) -> browse::RawRecord {
    with_flush_bit(raw_record(
        &format!("{instance}._http._tcp.local."),
        rtype::TXT,
        "TXT",
        "path=/",
        ttl,
    ))
}

fn fresh_answer_ifaces(app: &App, name: &str, rtype: u16) -> (bool, Vec<String>) {
    let (unknown, ifaces) = app.fresh_unique_ifaces(&Scheduler::continuous_key(name, rtype));
    (unknown, ifaces.into_iter().collect())
}

#[test]
fn a_services_fresh_srv_and_txt_count_where_they_came_in() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &received_on_ago(http_ptr("Svc"), "eth0", 0));
    ingest(&mut app, &received_on_ago(instance_srv("Svc"), "eth0", 0));
    ingest(
        &mut app,
        &received_on_ago(instance_txt("Svc", 4500), "wlan0", 0),
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "SVC._http._tcp.local", rtype::SRV),
        (false, vec!["eth0".to_string()]),
        "ASCII case folds (RFC 6762 §16)"
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "Svc._http._tcp.local", rtype::TXT),
        (false, vec!["wlan0".to_string()])
    );
}

#[test]
fn rows_in_maintenance_goodbyes_and_expired_rows_are_not_fresh() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &received_on_ago(http_ptr("Svc"), "eth0", 0));
    // 100 s into 120 s: inside the 80% maintenance window.
    ingest(&mut app, &received_on_ago(instance_srv("Svc"), "eth0", 100));
    ingest(
        &mut app,
        &received_on_ago(instance_txt("Svc", 0), "eth0", 0),
    );
    ingest(&mut app, &received_on_ago(http_ptr("Old"), "eth0", 0));
    ingest(&mut app, &received_on_ago(instance_srv("Old"), "eth0", 200));
    for (name, rtype) in [
        ("Svc._http._tcp.local", rtype::SRV),
        ("Svc._http._tcp.local", rtype::TXT),
        ("Old._http._tcp.local", rtype::SRV),
    ] {
        assert_eq!(
            fresh_answer_ifaces(&app, name, rtype),
            (false, vec![]),
            "{name}"
        );
    }
}

#[test]
fn another_instances_fresh_rows_answer_nothing() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &received_on_ago(http_ptr("A"), "eth0", 0));
    ingest(&mut app, &received_on_ago(instance_srv("A"), "eth0", 0));
    ingest(&mut app, &received_on_ago(http_ptr("B"), "wlan0", 0));
    ingest(&mut app, &received_on_ago(instance_srv("B"), "wlan0", 0));
    assert_eq!(
        fresh_answer_ifaces(&app, "A._http._tcp.local", rtype::SRV),
        (false, vec!["eth0".to_string()])
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "C._http._tcp.local", rtype::SRV),
        (false, vec![])
    );
}

#[test]
fn a_flush_bit_ptr_counts_for_its_type_only_when_it_names_an_instance() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &received_on_ago(with_flush_bit(http_ptr("Svc")), "eth0", 0),
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "_http._tcp.local", rtype::PTR),
        (false, vec!["eth0".to_string()])
    );
    // An enumeration answer names a type, no instance: never a row a
    // view shows, so never fresh.
    ingest(
        &mut app,
        &received_on_ago(
            with_flush_bit(raw_record(
                "_services._dns-sd._udp.local.",
                rtype::PTR,
                "PTR",
                "_http._tcp.local.",
                4500,
            )),
            "eth0",
            0,
        ),
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "_services._dns-sd._udp.local", rtype::PTR),
        (false, vec![])
    );
}

#[test]
fn an_unresolved_instances_fresh_txt_counts() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &received_on_ago(http_ptr("Wait"), "eth0", 0));
    ingest(
        &mut app,
        &received_on_ago(instance_txt("Wait", 4500), "wlan0", 0),
    );
    assert!(app.services.is_empty(), "no SRV yet: unresolved");
    assert_eq!(
        fresh_answer_ifaces(&app, "Wait._http._tcp.local", rtype::TXT),
        (false, vec!["wlan0".to_string()])
    );
}

#[test]
fn an_answer_on_an_unknown_interface_counts_everywhere() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &received_on_ago(http_ptr("Svc"), "eth0", 0));
    ingest(&mut app, &received_on_ago(instance_srv("Svc"), "", 0));
    assert_eq!(
        fresh_answer_ifaces(&app, "Svc._http._tcp.local", rtype::SRV),
        (true, vec![])
    );
}

#[test]
fn a_host_row_counts_only_where_a_service_shows_its_family() {
    let mut app = App::new().unwrap();
    // No SRV names orphan.local: no view shows its address.
    ingest(
        &mut app,
        &received_on_ago(
            with_flush_bit(raw_record(
                "orphan.local.",
                rtype::A,
                "A",
                "192.168.1.9",
                120,
            )),
            "eth0",
            0,
        ),
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "orphan.local", rtype::A),
        (false, vec![])
    );

    // knulp's one service denies AAAA (legacy instance NSEC): its A
    // counts, its AAAA doesn't.
    ingest(
        &mut app,
        &raw_record("_dacp._tcp.local.", rtype::PTR, "PTR", DACP, 4500),
    );
    ingest(&mut app, &srv_on_knulp(DACP));
    ingest(
        &mut app,
        &received_on_ago(with_flush_bit(a_knulp()), "eth0", 0),
    );
    ingest(
        &mut app,
        &received_on_ago(with_flush_bit(aaaa_knulp()), "eth0", 0),
    );
    ingest(&mut app, &legacy_aaaa_denial());
    assert_eq!(
        fresh_answer_ifaces(&app, "knulp.local", rtype::A),
        (false, vec!["eth0".to_string()])
    );
    assert_eq!(
        fresh_answer_ifaces(&app, "knulp.local", rtype::AAAA),
        (false, vec![])
    );
}
