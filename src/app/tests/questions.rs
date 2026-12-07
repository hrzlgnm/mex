// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

#[test]
fn own_questions_filed_on_type_full_and_host() {
    let mut app = two_group_app();
    // Type-level: only the _http service matches.
    app.route_own_question("_http._tcp.local.", rtype::PTR, false);
    assert_eq!(app.services[0].questions.len(), 1);
    assert!(app.services[1].questions.is_empty());
    let q = &app.services[0].questions[0];
    assert_eq!(q.name, "_http._tcp.local.");
    assert_eq!(q.rtype_str, "PTR");
    assert_eq!(q.source, SELF_SOURCE);
    assert!(browse::question_fields(&q.bytes, &q.name, &q.rtype_str).is_some());
    // Full instance name and host name file further rows.
    app.route_own_question("Test._http._tcp.local.", rtype::SRV, false);
    app.route_own_question("test.local.", rtype::A, false);
    assert_eq!(app.services[0].questions.len(), 3);
    // Re-sending refreshes instead of duplicating.
    app.route_own_question("_http._tcp.local.", rtype::PTR, false);
    assert_eq!(app.services[0].questions.len(), 3);
    // Enumeration files on its own row, unknown types file nothing.
    app.route_own_question("_services._dns-sd._udp.local.", rtype::PTR, false);
    app.route_own_question("_http._tcp.local.", 99, false);
    assert_eq!(app.services[0].questions.len(), 3);
    assert!(app.services[1].questions.is_empty());
    assert_eq!(app.enum_entries.len(), 1);
    assert_eq!(app.enum_entries[0].questions.len(), 1);
}

#[test]
fn own_question_packet_preserves_qu_bit() {
    let mut app = two_group_app();
    app.route_own_question("Shell._ssh._tcp.local.", rtype::PTR, true);
    let question = app
        .services
        .iter()
        .flat_map(|service| &service.questions)
        .find(|question| question.source == SELF_SOURCE)
        .expect("self question was filed");
    let fields = browse::question_fields(&question.bytes, &question.name, &question.rtype_str)
        .expect("inferred query packet has question fields");
    let qclass = fields
        .iter()
        .find(|field| field.label == "QCLASS / QU")
        .expect("question has QCLASS / QU field");
    assert_eq!(&question.bytes[qclass.start..qclass.end], &[0x80, 0x01]);
}

#[test]
fn discovery_self_question_survives_promotion() {
    let mut app = App::new().unwrap();
    // PTR first: the instance lives in pending, no service yet.
    ingest(&mut app, &ptr_record(120));
    assert!(app.services.is_empty());
    assert_eq!(app.unresolved_instances.len(), 1);
    // Our continuous stream asks for the pending SRV: parked, not dropped.
    app.route_own_question("Test._http._tcp.local.", rtype::SRV, false);
    assert!(app.services.is_empty());
    assert_eq!(app.unresolved_instances[0].questions.len(), 1);
    // The SRV reply promotes the service with the question kept.
    ingest(&mut app, &srv_record(120));
    assert!(app.unresolved_instances.is_empty());
    let filed: Vec<_> = app.services[0]
        .questions
        .iter()
        .filter(|q| q.source == SELF_SOURCE)
        .collect();
    assert_eq!(filed.len(), 1);
    assert_eq!(filed[0].rtype_str, "SRV");
}

#[test]
fn active_sends_file_self_questions() {
    let mut app = due_query_setup();
    assert!(app.services[0].questions.is_empty());
    app.send_queries();
    assert_eq!(app.diagnostics.q_sent_maintenance, 1);
    // Interests at the steady state with cached unique answers file pending
    // rows too; the maintenance send itself files exactly one PTR row.
    let filed: Vec<_> = app.services[0]
        .questions
        .iter()
        .filter(|q| q.source == SELF_SOURCE && q.rtype_str == "PTR")
        .collect();
    assert_eq!(filed.len(), 1);
}

#[test]
fn unsupported_question_routes_as_info_with_display_key() {
    // End-to-end through the real routing path: an observed SOA
    // question for a service's host lands on that host as an
    // info-level unsupported-question finding (RFC 6762 §3 makes
    // asking compliant), badges the host once (info counts, #248),
    // and carries the (name, type, querier) triple.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let querier: SocketAddr = "192.168.1.9:5353".parse().unwrap();
    let mut q = raw_record("test.local.", rtype::SOA, "TYPE6", "", 120);
    q.source = querier;
    app.ingest_event(&browse::Event {
        answers: Vec::new(),
        questions: vec![q],
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: None,
        received_at: Instant::now(),
        raw_bytes: vec![0x01, 0x02],
        source: querier,
    });
    let item = app
        .anomalies()
        .into_iter()
        .find(|a| a.kind == anomalies::AnomalyKind::UnsupportedQuestion)
        .expect("expected routed SOA unicast question");
    assert_eq!(item.service, "test.local");
    assert_eq!(item.severity, crate::anomalies::Severity::Info);
    assert_eq!(
        app.anomaly_counts().get("test.local").copied(),
        Some(1),
        "info-level host findings badge the host header once"
    );
    assert_eq!(
        (
            item.record_name
                .unwrap()
                .trim_end_matches('.')
                .to_lowercase(),
            item.rtype.unwrap(),
            item.source.unwrap(),
        ),
        ("test.local".to_string(), 6, querier.to_string()),
        "finding must carry the exact display lookup triple"
    );
}

#[test]
fn enum_questions_observed_and_own() {
    let mut app = App::new().unwrap();
    let ev = query_event(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    assert_eq!(app.enum_entries[0].questions.len(), 1);
    assert!(app.services.iter().all(|s| s.questions.is_empty()));
    app.route_own_question("_services._dns-sd._udp.local.", rtype::PTR, false);
    assert_eq!(app.enum_entries[0].questions.len(), 2);
    assert_eq!(app.enum_entries[0].questions[1].source, SELF_SOURCE);
}

#[test]
fn passive_mode_files_no_self_questions() {
    let setup = due_query_setup();
    let mut app = setup;
    app.passive = true;
    app.send_queries();
    assert!(app.services.iter().all(|s| s.questions.is_empty()));
}

#[test]
fn questions_pane_shows_last() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    // Continuous query exists (continuous timer); SRV maintenance query due now.
    app.poll_continuous();
    app.flush_outbox();
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    app.flush_outbox();
    // An observed PTR question from a peer.
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    // An observed-only question for a type we never schedule.
    let mut soa = raw_record("test.local.", rtype::SOA, "TYPE6", "", 120);
    soa.source = remote_source();
    app.ingest_event(&browse::Event {
        answers: Vec::new(),
        questions: vec![soa],
        query_kas: Vec::new(),
        query_authority: Vec::new(),
        query_additional: Vec::new(),
        rcode: None,
        received_at: Instant::now(),
        raw_bytes: vec![0x01, 0x02],
        source: remote_source(),
    });
    // Backdate the last transmit a week: `10080m00s transmitted` (21
    // cells) must survive whole — the full kind word, and within the
    // LAST column's 24-cell cap.
    if let Some(s) = app
        .scheduler
        .query_history_mut()
        .get_mut(&("test._http._tcp.local".to_string(), rtype::SRV))
    {
        s.transmitted = Some(Instant::now() - Duration::from_secs(7 * 24 * 3600));
    }
    let text = questions_pane_text(&app);
    assert!(text.contains("LAST"), "header shows LAST:\n{text}");
    assert!(!text.contains("DUE"), "DUE column removed (#548):\n{text}");
    assert!(!text.contains("AGE"), "AGE column removed:\n{text}");
    assert!(text.contains("observed"), "observed kind shown:\n{text}");
    assert!(
        text.contains("10080m00s transmitted"),
        "the week-old kind word survives whole:\n{text}"
    );
    // The schedule lives in the scheduler overlay (#548): the pane never
    // renders the timer words.
    assert!(
        !text.contains("cache refresh"),
        "schedule words stay in the overlay:\n{text}"
    );
}

#[test]
fn questions_pane_last_self_suppressed_only() {
    // A stand-in suppression without any transmit of our own: LAST
    // reads `suppressed`, never `observed` or blank.
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    app.poll_continuous();
    select_instance(&mut app, "Test");
    app.scheduler.query_history_mut().insert(
        ("test._http._tcp.local".to_string(), rtype::SRV),
        InterestQueryState {
            suppressed: Some(Instant::now() - Duration::from_secs(45)),
            ..Default::default()
        },
    );
    let text = questions_pane_text(&app);
    assert!(
        text.contains("suppressed"),
        "suppressed kind shown:\n{text}"
    );
    // With a transmit before it, the newer suppression still wins.
    app.scheduler.query_history_mut().insert(
        ("test._http._tcp.local".to_string(), rtype::SRV),
        InterestQueryState {
            transmitted: Some(Instant::now() - Duration::from_secs(90)),
            suppressed: Some(Instant::now() - Duration::from_secs(45)),
            ..Default::default()
        },
    );
    let text = questions_pane_text(&app);
    assert!(
        text.contains("suppressed"),
        "the newer suppression wins:\n{text}"
    );
    assert!(
        !text.contains("transmitted"),
        "the older transmit is not the LAST:\n{text}"
    );
}

#[test]
fn questions_pane_last_self_suppressed() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    app.poll_continuous();
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.maintain_expiring();
    // Overhear a peer's SRV question so the next maintenance query is suppressed.
    let ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    make_maintenance_due(&mut app, "Test._http._tcp.local", rtype::SRV);
    app.maintain_expiring();
    let text = questions_pane_text(&app);
    assert!(
        text.contains("suppressed"),
        "suppressed kind shown:\n{text}"
    );
    // The dump's interest status reads the same suppression.
    let dump = app.state_dump();
    let srv = dump
        .interests
        .iter()
        .find(|i| i.rtype == rtype::SRV)
        .expect("srv interest");
    assert_eq!(srv.status, "suppressed", "the dump agrees");
}

#[test]
fn questions_pane_last_self_no_provenance() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    // File a self row without recording provenance: LAST must be blank.
    app.route_own_question("_http._tcp.local.", rtype::PTR, false);
    let text = questions_pane_text(&app);
    assert!(text.contains("—"), "blank LAST shown:\n{text}");
    assert!(text.contains("PTR"), "ptr row shown:\n{text}");
}

#[test]
fn questions_pane_last_foreign_observed() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    select_instance(&mut app, "Test");
    let ev = query_event(
        "_http._tcp.local.",
        rtype::PTR,
        "PTR",
        false,
        Vec::new(),
        remote_source(),
    );
    app.ingest_event(&ev);
    let text = questions_pane_text(&app);
    assert!(text.contains("observed"), "foreign row observed:\n{text}");
}

#[test]
fn ordered_questions_sort_by_type_then_newest_first() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(120));
    ingest(&mut app, &srv_record(120));
    let svc = &mut app.services[0];
    let old = Instant::now() - Duration::from_secs(30);
    let new = Instant::now();
    let src: std::net::SocketAddr = "192.168.1.9:5353".parse().unwrap();
    svc.questions = vec![
        question_row("h.local".to_string(), "SRV".to_string(), src, old, vec![]),
        question_row("h.local".to_string(), "A".to_string(), src, old, vec![]),
        question_row("h.local".to_string(), "A".to_string(), src, new, vec![]),
    ];
    let ordered = app.services[0].ordered_questions();
    let got: Vec<(&str, bool)> = ordered
        .iter()
        .map(|q| {
            (
                q.rtype_str.as_str(),
                q.at.duration_since(old) > Duration::from_secs(1),
            )
        })
        .collect();
    // Type first, then newest first within a type.
    assert_eq!(got, vec![("A", true), ("A", false), ("SRV", false)]);
}

/// Full text of the Questions pane (header + body) for render
/// assertions on columns and cell labels.
fn questions_pane_text(app: &App) -> String {
    let buf = render_to_buffer(app, 120, 40);
    let area = app.layout.questions_rect.get();
    let mut out = String::new();
    for y in area.y..(area.y + area.height) {
        for x in area.x..(area.x + area.width) {
            if let Some(cell) = buf.cell((x, y)) {
                out.push_str(cell.symbol());
            }
        }
        out.push('\n');
    }
    out
}

#[test]
fn question_rows_dedup_names_case_insensitively() {
    // DNS names compare case-insensitively (RFC 4343): the same querier
    // re-asking in another case refreshes its row instead of taking a
    // second slot of the capped list.
    let src: SocketAddr = "192.168.1.9:5353".parse().unwrap();
    let mut rows = Vec::new();
    for name in ["_HTTP._tcp.local", "_http._tcp.local"] {
        App::file_question_row(
            &mut rows,
            question_row(name, "PTR", src, Instant::now(), Vec::new()),
        );
    }
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].name, "_http._tcp.local",
        "the latest asking's case is shown"
    );
}

#[test]
fn querier_repeating_a_question_gets_a_rate_finding_on_its_row() {
    // #408: one querier asks the instance's SRV again and again, far
    // faster than once a second (RFC 6762 §5.2).
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let chatty: SocketAddr = "192.168.1.70:5353".parse().unwrap();
    for _ in 0..4 {
        let mut ev = query_event(
            "Test._http._tcp.local.",
            rtype::SRV,
            "SRV",
            false,
            Vec::new(),
            chatty,
        );
        // On a named interface, as live traffic is: the Questions row itself
        // keeps no interface, and must still get the finding.
        ev.questions[0].iface = "eth0".to_string();
        ev.questions[0].ifindex = 2;
        ingest_packet(&mut app, ev);
    }
    let found = app.anomalies();
    let target = app.display_detail().unwrap();
    let rows = app.question_findings(&target, &found);
    let questions = target.ordered_questions();
    let row = questions
        .iter()
        .position(|q| q.source == chatty && q.rtype_str == "SRV")
        .expect("the chatty querier's SRV row");
    let rate: Vec<_> = rows[row]
        .iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::QueryRateLimit)
        .collect();
    assert_eq!(rate.len(), 1, "{:#?}", rows[row]);
    assert!(
        rate[0].message.contains("asked 4 times"),
        "{}",
        rate[0].message
    );
}

#[test]
fn querier_setting_the_aa_bit_gets_a_finding_on_its_row() {
    // #423: the query arrives on a named interface, as live traffic does; the
    // Questions row keeps no interface and must still get the finding.
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let querier: SocketAddr = "192.168.1.70:5353".parse().unwrap();
    let mut ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        querier,
    );
    ev.questions[0].iface = "eth0".to_string();
    ev.questions[0].ifindex = 2;
    // Header: ID 0, flags 0x0400 (query, AA set), one question.
    ev.raw_bytes = vec![0, 0, 0x04, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    ingest_packet(&mut app, ev);
    let found = app.anomalies();
    let target = app.display_detail().unwrap();
    let rows = app.question_findings(&target, &found);
    let questions = target.ordered_questions();
    let row = questions
        .iter()
        .position(|q| q.source == querier && q.rtype_str == "SRV")
        .expect("the querier's SRV row");
    let aa: Vec<_> = rows[row]
        .iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::QueryAaBit)
        .collect();
    assert_eq!(aa.len(), 1, "{:#?}", rows[row]);
    assert_eq!(
        aa[0].message,
        "AA bit set in 1 of 1 query (must be zero in queries)"
    );
}

#[test]
fn querier_misplacing_a_known_answer_gets_a_finding_on_its_row() {
    // #424: the known SRV rides in the query's Additional section.
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let querier: SocketAddr = "192.168.1.70:5353".parse().unwrap();
    let mut ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        querier,
    );
    ev.questions[0].iface = "eth0".to_string();
    ev.questions[0].ifindex = 2;
    let mut srv = srv_record(120);
    srv.source = querier;
    srv.section = browse::RecordSection::Additional;
    ev.query_additional = vec![srv];
    ingest_packet(&mut app, ev);
    let found = app.anomalies();
    let target = app.display_detail().unwrap();
    let rows = app.question_findings(&target, &found);
    let questions = target.ordered_questions();
    let row = questions
        .iter()
        .position(|q| q.source == querier && q.rtype_str == "SRV")
        .expect("the querier's SRV row");
    let misplaced: Vec<_> = rows[row]
        .iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::MisplacedKnownAnswer)
        .collect();
    assert_eq!(misplaced.len(), 1, "{:#?}", rows[row]);
    assert_eq!(
        misplaced[0].message,
        "known answer Test._http._tcp.local. SRV in the Additional section \
         of 1 query; responders suppress only on the Answer section"
    );
}

// #650: where a tick's own sends file, pinned before filing reads a
// per-pass map of who claims each name. Every record is 100 s into a
// 120 s TTL (the PTRs 3700 s into 4500 s), inside the 80% window, so
// the first tick sends cache maintenance for each of them.

fn aged_by(mut rec: browse::RawRecord, secs: u64) -> browse::RawRecord {
    rec.received_at = Instant::now() - Duration::from_secs(secs);
    rec
}

fn routing_app() -> App {
    let mut app = App::new().unwrap();
    let services = [
        ("A", "_http._tcp.local.", "host1.local."),
        ("B", "_http._tcp.local.", "HOST1.local."),
        ("C", "_http._tcp.local.", "host2.local."),
        ("D", "_ipp._tcp.local.", "host1.local."),
        ("E", "_http._tcp.local.", "host1.local."),
        // RFC 6762 §16 folds A-Z only: `É` and `é` are two hosts.
        ("G", "_http._tcp.local.", "\u{00C9}vent.local."),
        ("H", "_http._tcp.local.", "\u{00E9}vent.local."),
    ];
    for (inst, ty, host) in services {
        let full = format!("{inst}.{ty}");
        ingest(
            &mut app,
            &aged_by(raw_record(ty, rtype::PTR, "PTR", &full, 4500), 3700),
        );
        let mut srv = raw_record(&full, rtype::SRV, "SRV", &format!("0 0 80 {host}"), 120);
        srv.flush_bit = true;
        // E's SRV has lapsed: E no longer lives on host1 (#453).
        let age = if inst == "E" { 200 } else { 100 };
        ingest(&mut app, &aged_by(srv, age));
        let mut txt = raw_record(&full, rtype::TXT, "TXT", "path=/", 120);
        txt.flush_bit = true;
        ingest(&mut app, &aged_by(txt, 100));
    }
    // U is unresolved: a PTR and a TXT, no SRV.
    ingest(
        &mut app,
        &aged_by(
            raw_record(
                "_http._tcp.local.",
                rtype::PTR,
                "PTR",
                "U._http._tcp.local.",
                4500,
            ),
            3700,
        ),
    );
    let mut txt = raw_record("U._http._tcp.local.", rtype::TXT, "TXT", "path=/", 120);
    txt.flush_bit = true;
    ingest(&mut app, &aged_by(txt, 100));
    for (host, addr) in [
        ("Host1.Local.", "192.168.1.1"),
        ("host2.local.", "192.168.1.2"),
        ("\u{00C9}vent.local.", "192.168.1.3"),
        ("\u{00E9}vent.local.", "192.168.1.4"),
    ] {
        let mut a = raw_record(host, rtype::A, "A", addr, 120);
        a.flush_bit = true;
        ingest(&mut app, &aged_by(a, 100));
    }
    app
}

fn own_asked(rows: &[QuestionRow]) -> Vec<(String, String)> {
    let mut asked: Vec<(String, String)> = rows
        .iter()
        .filter(|q| q.source == SELF_SOURCE)
        .map(|q| (anomalies::name_key(&q.name), q.rtype_str.clone()))
        .collect();
    asked.sort();
    asked
}

fn asked_by(app: &App, instance: &str) -> Vec<(String, String)> {
    own_asked(&service_of(app, instance).questions)
}

fn q(name: &str, rtype: &str) -> (String, String) {
    (name.to_string(), rtype.to_string())
}

#[test]
fn a_ticks_own_sends_file_on_every_service_that_claims_them() {
    let mut app = routing_app();
    let rx = capture(&mut app);
    app.send_queries();
    assert!(rx.try_iter().count() > 0, "the tick sent its maintenance");

    // A: its own SRV and TXT, its type, and its host's address (the
    // address row's case differs from the SRV target's: ASCII folds).
    assert_eq!(
        asked_by(&app, "A"),
        vec![
            q("_http._tcp.local", "PTR"),
            q("a._http._tcp.local", "SRV"),
            q("a._http._tcp.local", "TXT"),
            q("host1.local", "A"),
        ]
    );
    // B lives on host1 too; none of A's own questions.
    assert_eq!(
        asked_by(&app, "B"),
        vec![
            q("_http._tcp.local", "PTR"),
            q("b._http._tcp.local", "SRV"),
            q("b._http._tcp.local", "TXT"),
            q("host1.local", "A"),
        ]
    );
    // C is on host2.
    assert_eq!(
        asked_by(&app, "C"),
        vec![
            q("_http._tcp.local", "PTR"),
            q("c._http._tcp.local", "SRV"),
            q("c._http._tcp.local", "TXT"),
            q("host2.local", "A"),
        ]
    );
    // D is another type on host1: its own type's PTR, not _http's.
    assert_eq!(
        asked_by(&app, "D"),
        vec![
            q("_ipp._tcp.local", "PTR"),
            q("d._ipp._tcp.local", "SRV"),
            q("d._ipp._tcp.local", "TXT"),
            q("host1.local", "A"),
        ]
    );
    // E's SRV lapsed: no SRV question, and host1 is no longer its host.
    assert_eq!(
        asked_by(&app, "E"),
        vec![q("_http._tcp.local", "PTR"), q("e._http._tcp.local", "TXT")]
    );
    // Each `vent` host's address files on its own service only.
    assert!(asked_by(&app, "G").contains(&q("\u{00C9}vent.local", "A")));
    assert!(!asked_by(&app, "G").contains(&q("\u{00E9}vent.local", "A")));
    assert!(asked_by(&app, "H").contains(&q("\u{00E9}vent.local", "A")));
    assert!(!asked_by(&app, "H").contains(&q("\u{00C9}vent.local", "A")));
    // The unresolved instance shows its own TXT and its type's PTR.
    let u = app
        .unresolved_instances
        .iter()
        .find(|p| p.instance == "U")
        .expect("U is unresolved");
    assert_eq!(
        own_asked(&u.questions),
        vec![q("_http._tcp.local", "PTR"), q("u._http._tcp.local", "TXT")]
    );
}

/// Every service's and unresolved instance's own questions, by name.
fn every_pane(app: &App) -> Vec<(String, Vec<(String, String)>)> {
    app.services
        .iter()
        .map(|s| (s.instance.clone(), own_asked(&s.questions)))
        .chain(app.unresolved_instances.iter().map(|p| {
            (
                format!("unresolved {}", p.instance),
                own_asked(&p.questions),
            )
        }))
        .collect()
}

#[test]
fn a_ticks_sends_file_where_the_same_questions_filed_one_by_one_do() {
    let mut in_pass = routing_app();
    let rx = capture(&mut in_pass);
    in_pass.send_queries();
    let sent: Vec<(String, u16, bool)> = rx
        .try_iter()
        .flatten()
        .map(|r| (r.name, u16::from(r.record_type), r.qu))
        .collect();
    assert!(sent.len() > 10, "{sent:?}");

    let mut one_by_one = routing_app();
    for (name, rtype, qu) in &sent {
        one_by_one.route_own_question(name, *rtype, *qu);
    }
    assert_eq!(every_pane(&in_pass), every_pane(&one_by_one));
}

#[test]
fn a_service_learned_between_ticks_gets_the_next_ticks_sends() {
    let mut app = routing_app();
    let rx = capture(&mut app);
    app.send_queries();
    // F arrives on host1 after the first tick.
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "F._http._tcp.local.",
            4500,
        ),
    );
    let mut srv = raw_record(
        "F._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 host1.local.",
        120,
    );
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    assert!(asked_by(&app, "F").is_empty());
    make_maintenance_due(&mut app, "Host1.Local", rtype::A);
    app.send_queries();
    assert!(rx.try_iter().count() > 0);
    assert!(
        asked_by(&app, "F").contains(&q("host1.local", "A")),
        "{:?}",
        asked_by(&app, "F")
    );
}

#[test]
fn a_service_claiming_a_name_twice_files_it_once() {
    // The SRV names the instance itself as its host: the service claims
    // that name as its instance and as its host.
    let full = "Box._x._tcp.local.";
    let records = |app: &mut App| {
        ingest(
            app,
            &aged_by(
                raw_record("_x._tcp.local.", rtype::PTR, "PTR", full, 4500),
                3700,
            ),
        );
        let mut srv = raw_record(full, rtype::SRV, "SRV", &format!("0 0 80 {full}"), 120);
        srv.flush_bit = true;
        ingest(app, &aged_by(srv, 100));
        let mut a = raw_record(full, rtype::A, "A", "192.168.1.5", 120);
        a.flush_bit = true;
        ingest(app, &aged_by(a, 100));
    };
    let mut app = App::new().unwrap();
    records(&mut app);
    let rx = capture(&mut app);
    app.send_queries();
    let sent: Vec<(String, u16, bool)> = rx
        .try_iter()
        .flatten()
        .map(|r| (r.name, u16::from(r.record_type), r.qu))
        .collect();
    assert_eq!(
        asked_by(&app, "Box"),
        vec![
            q("_x._tcp.local", "PTR"),
            q("box._x._tcp.local", "A"),
            q("box._x._tcp.local", "SRV"),
        ]
    );
    let rows = service_of(&app, "Box")
        .questions
        .iter()
        .filter(|r| r.source == SELF_SOURCE)
        .count();
    assert_eq!(rows, 3, "one row per question");

    let mut one_by_one = App::new().unwrap();
    records(&mut one_by_one);
    for (name, rtype, qu) in &sent {
        one_by_one.route_own_question(name, *rtype, *qu);
    }
    assert_eq!(every_pane(&app), every_pane(&one_by_one));
}
