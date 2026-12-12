// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Passive Observation Of Failures (RFC 6762 §10.5, #723): other hosts'
//! queries a cached record should have drawn, left unanswered for ten
//! seconds, flush it after two.

use super::*;

/// The service type every test browses.
const TYPE: &str = "_http._tcp.local.";

/// A packet's receive time, `secs_ago` seconds before now.
fn at(secs_ago: u64) -> Instant {
    Instant::now() - Duration::from_secs(secs_ago)
}

/// The test PTR (4500 s), received `secs_ago` seconds ago.
fn ptr_at(secs_ago: u64) -> browse::RawRecord {
    let mut rec = ptr_record(4500);
    rec.received_at = at(secs_ago);
    rec
}

/// A response carrying `rec`, sent by `source` and received with it.
fn response(rec: &browse::RawRecord, source: SocketAddr) -> browse::Event {
    let mut rec = rec.clone();
    rec.source = source;
    let mut ev = event_for(&rec);
    ev.source = source;
    ev.received_at = rec.received_at;
    ev
}

/// A QM query for the type's PTRs from `source`, received `secs_ago`
/// seconds ago, listing `kas` as known answers.
fn browse_query(source: SocketAddr, secs_ago: u64, kas: Vec<browse::RawRecord>) -> browse::Event {
    let mut ev = query_event(TYPE, rtype::PTR, "PTR", false, kas, source);
    let t = at(secs_ago);
    ev.received_at = t;
    for q in &mut ev.questions {
        q.received_at = t;
    }
    ev
}

fn other_querier() -> SocketAddr {
    "192.168.1.50:5353".parse().unwrap()
}

/// The type's PTR rows naming the Test instance, from the cache.
fn ptr_rows(app: &App) -> Vec<browse::RawRecord> {
    type_ptrs(app, "Test._http._tcp.local.")
}

/// The type's PTR rows naming `target`.
fn type_ptrs(app: &App, target: &str) -> Vec<browse::RawRecord> {
    app.records
        .rows_named(TYPE)
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| r.rtype == rtype::PTR && r.rdata.eq_ignore_ascii_case(target))
        .cloned()
        .collect()
}

fn ptr_live(app: &App) -> bool {
    ptr_rows(app).iter().any(browse::RawRecord::is_live)
}

fn ptr_poofed(app: &App) -> bool {
    ptr_rows(app)
        .iter()
        .any(|r| r.is_poof_flushed_at(Instant::now()))
}

/// The Test service, heard 60 s ago: PTR (4500 s) and SRV.
fn heard_service() -> App {
    let mut app = App::new().unwrap();
    app.ingest_event(&response(&ptr_at(60), test_source()));
    let mut srv = srv_record(120);
    srv.received_at = at(60);
    app.ingest_event(&response(&srv, test_source()));
    app
}

/// A second responder for the test records.
fn proxy_source() -> SocketAddr {
    "192.168.1.77:5353".parse().unwrap()
}

/// Three counting queries, 55, 40 and 25 s ago: one short of a flush.
fn three_failures() -> Vec<browse::Event> {
    vec![
        browse_query(other_querier(), 55, Vec::new()),
        browse_query(remote_source(), 40, Vec::new()),
        browse_query(other_querier(), 25, Vec::new()),
    ]
}

/// Feed `events` in order, then run the eviction pass.
fn feed(app: &mut App, events: &[browse::Event]) {
    for ev in events {
        app.ingest_event(ev);
    }
    app.evict_expired();
}

#[test]
fn four_unanswered_queries_flush_the_record() {
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    assert!(!ptr_live(&app), "{:#?}", ptr_rows(&app));
    assert!(ptr_poofed(&app));
}

#[test]
fn three_unanswered_queries_do_not() {
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
    assert!(!ptr_poofed(&app));
}

#[test]
fn copies_of_one_query_within_a_second_count_once() {
    // A dual-stack querier sends each query over IPv4 and IPv6 at once.
    let mut app = heard_service();
    let mut copy = browse_query(other_querier(), 25, Vec::new());
    copy.received_at += Duration::from_millis(1);
    let mut events = three_failures();
    events.push(copy);
    feed(&mut app, &events);
    assert!(ptr_live(&app));
}

#[test]
fn a_query_still_within_its_ten_seconds_is_no_failure_yet() {
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 5, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn an_answer_from_another_source_clears_the_failures() {
    // Duplicate Answer Suppression (§7.4): a proxy or second responder
    // answering is an answer, whoever sent it.
    let mut app = heard_service();
    let proxy: SocketAddr = "192.168.1.77:5353".parse().unwrap();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 58, Vec::new()),
            browse_query(remote_source(), 56, Vec::new()),
            browse_query(other_querier(), 54, Vec::new()),
            response(&ptr_at(40), proxy),
            browse_query(remote_source(), 35, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 15, Vec::new()),
        ],
    );
    assert!(ptr_live(&app), "three failures left after the answer");
}

#[test]
fn an_answer_after_the_flush_revives_the_row() {
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    assert!(!ptr_live(&app));
    feed(&mut app, &[response(&ptr_at(1), test_source())]);
    assert!(ptr_live(&app));
    assert!(!ptr_poofed(&app));
}

#[test]
fn excluded_queries_do_not_count() {
    let qu = |secs| {
        let mut ev = browse_query(other_querier(), secs, Vec::new());
        ev.questions[0].qu = true;
        ev
    };
    let legacy = |secs| browse_query("192.168.1.50:49152".parse().unwrap(), secs, Vec::new());
    let probe = |secs| {
        let mut ev = browse_query(other_querier(), secs, Vec::new());
        ev.query_authority = vec![raw_record(
            TYPE,
            rtype::PTR,
            "PTR",
            "x._http._tcp.local.",
            120,
        )];
        ev
    };
    let listing = |secs| browse_query(other_querier(), secs, vec![ptr_record(4500)]);
    let unicast = |secs| {
        let mut ev = browse_query(other_querier(), secs, Vec::new());
        ev.questions[0].dst_is_multicast = false;
        ev
    };
    let other_iface = |secs| {
        let mut ev = browse_query(other_querier(), secs, Vec::new());
        ev.questions[0].iface = "wlan0".to_string();
        ev
    };
    let kinds: [(&str, &dyn Fn(u64) -> browse::Event); 6] = [
        ("QU", &qu),
        ("legacy port", &legacy),
        ("probe", &probe),
        ("known answer listed", &listing),
        ("unicast destination", &unicast),
        ("other interface", &other_iface),
    ];
    for (kind, make) in kinds {
        let mut app = heard_service();
        let mut events = three_failures();
        events.push(make(12));
        feed(&mut app, &events);
        assert!(ptr_live(&app), "{kind} counted");
    }
}

#[test]
fn a_query_right_after_a_multicast_answer_expects_none() {
    // §6: the responder may not multicast the record again within a
    // second, so a query that soon after expects no answer.
    let mut app = heard_service();
    let mut q = browse_query(remote_source(), 50, Vec::new());
    q.received_at += Duration::from_millis(500);
    feed(
        &mut app,
        &[
            response(&ptr_at(50), proxy_source()),
            q,
            browse_query(other_querier(), 40, Vec::new()),
            browse_query(remote_source(), 25, Vec::new()),
            browse_query(other_querier(), 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn a_truncated_query_does_not_count() {
    // Its continuations may still list the record (§7.2).
    let mut app = heard_service();
    let mut tc = browse_query(remote_source(), 12, Vec::new());
    tc.raw_bytes = vec![0, 0, 0x02, 0];
    let mut events = three_failures();
    events.push(tc);
    feed(&mut app, &events);
    assert!(ptr_live(&app));
}

#[test]
fn a_record_over_1024_bytes_is_not_expected() {
    // Responders often leave a large record out of a multicast answer
    // that has to fit one packet (mDNSResponder's SmallRecordLimit).
    let instance = "Test._http._tcp.local.";
    let mut app = heard_service();
    let big = |len: u16| {
        let mut r = raw_record(instance, rtype::TXT, "TXT", "big", 4500);
        r.received_at = at(60);
        let mut wire = Vec::new();
        for l in &r.owner_labels {
            wire.push(l.len() as u8);
            wire.extend_from_slice(l);
        }
        wire.push(0);
        wire.extend_from_slice(&[0, 16, 0x80, 1, 0, 0, 0x11, 0x94]);
        wire.extend_from_slice(&len.to_be_bytes());
        wire.resize(wire.len() + usize::from(len), b'a');
        r.wire = wire;
        r
    };
    let ask_txt = |source, secs| {
        let mut ev = browse_query(source, secs, Vec::new());
        ev.questions[0].name = instance.to_string();
        ev.questions[0].rtype = rtype::TXT;
        ev.questions[0].rtype_str = "TXT".to_string();
        ev
    };
    let txt_live = |app: &App| {
        app.records
            .rows_named(instance)
            .into_iter()
            .any(|(_, r)| r.rtype == rtype::TXT && r.is_live())
    };
    let asks = [
        ask_txt(other_querier(), 55),
        ask_txt(remote_source(), 40),
        ask_txt(other_querier(), 25),
        ask_txt(remote_source(), 12),
    ];
    let mut large = heard_service();
    large.ingest_event(&response(&big(1025), test_source()));
    feed(&mut large, &asks);
    assert!(txt_live(&large), "a 1025-byte TXT was expected");
    app.ingest_event(&response(&big(1024), test_source()));
    feed(&mut app, &asks);
    assert!(!txt_live(&app), "a 1024-byte TXT was not expected");
}

#[test]
fn an_ignored_opcode_does_not_count() {
    let mut app = heard_service();
    let mut ignored = browse_query(remote_source(), 12, Vec::new());
    ignored.raw_bytes = vec![0, 0, 0x08, 0];
    let mut events = three_failures();
    events.push(ignored);
    feed(&mut app, &events);
    assert!(ptr_live(&app));
}

#[test]
fn an_any_question_expects_every_record_of_its_name() {
    let mut app = heard_service();
    let any = |source, secs| {
        let mut ev = browse_query(source, secs, Vec::new());
        ev.questions[0].rtype = rtype::ANY;
        ev.questions[0].rtype_str = "ANY".to_string();
        ev
    };
    feed(
        &mut app,
        &[
            any(other_querier(), 55),
            any(remote_source(), 40),
            any(other_querier(), 25),
            any(remote_source(), 12),
        ],
    );
    assert!(!ptr_live(&app));
}

#[test]
fn the_flush_stays_on_the_queries_interface() {
    // The device is still heard on wlan0: only its eth0 row goes.
    let mut app = App::new().unwrap();
    let on = |iface: &str, ifindex| {
        let mut rec = ptr_at(60);
        rec.iface = iface.to_string();
        rec.ifindex = ifindex;
        response(&rec, test_source())
    };
    app.ingest_event(&on("eth0", 2));
    app.ingest_event(&on("wlan0", 3));
    let eth0 = |source, secs| {
        let mut ev = browse_query(source, secs, Vec::new());
        ev.questions[0].iface = "eth0".to_string();
        ev.questions[0].ifindex = 2;
        ev
    };
    feed(
        &mut app,
        &[
            eth0(other_querier(), 55),
            eth0(remote_source(), 40),
            eth0(other_querier(), 25),
            eth0(remote_source(), 12),
        ],
    );
    let live: Vec<_> = ptr_rows(&app)
        .into_iter()
        .map(|r| (r.iface.clone(), r.is_live()))
        .collect();
    assert!(live.contains(&("eth0".to_string(), false)), "{live:?}");
    assert!(live.contains(&("wlan0".to_string(), true)), "{live:?}");
}

#[test]
fn every_sources_copy_of_the_record_goes_but_other_rdata_stays() {
    let mut app = heard_service();
    let other_source: SocketAddr = "192.168.1.77:5353".parse().unwrap();
    app.ingest_event(&response(&ptr_at(60), other_source));
    let mut sibling = ptr_at(60);
    sibling.rdata = "Other._http._tcp.local.".to_string();
    sibling.ptr_target_labels = Some(wire_labels(&sibling.rdata));
    app.ingest_event(&response(&sibling, test_source()));
    // Only the Test PTR is expected: the Other PTR is listed known.
    let mut known = ptr_record(4500);
    known.rdata = sibling.rdata.clone();
    known.ptr_target_labels = sibling.ptr_target_labels.clone();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, vec![known.clone()]),
            browse_query(remote_source(), 40, vec![known.clone()]),
            browse_query(other_querier(), 25, vec![known.clone()]),
            browse_query(remote_source(), 12, vec![known]),
        ],
    );
    assert!(
        ptr_rows(&app).iter().all(|r| !r.is_live()),
        "{:#?}",
        ptr_rows(&app)
    );
    assert_eq!(ptr_rows(&app).len(), 2, "both sources' Test rows");
    assert!(type_ptrs(&app, "Other._http._tcp.local.")
        .iter()
        .all(browse::RawRecord::is_live));
}

#[test]
fn a_service_whose_ptrs_poof_goes_gone_and_its_host_follows() {
    let mut app = App::new().unwrap();
    app.ingest_event(&response(&ptr_at(300), test_source()));
    let mut srv = srv_record(120);
    srv.received_at = at(300);
    app.ingest_event(&response(&srv, test_source()));
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    let svc = app
        .services()
        .iter()
        .find(|s| s.instance == "Test")
        .unwrap();
    assert!(svc.gone_since.is_some(), "service gone");
    assert!(app.host_gone_since("test.local").is_some(), "host gone");
}

#[test]
fn an_earlier_goodbye_or_cache_flush_keeps_its_word() {
    // The goodbye: the row says `bye`, never `poof`.
    let mut app = heard_service();
    let mut bye = ptr_at(45);
    bye.ttl = 0;
    feed(
        &mut app,
        &[
            response(&bye, test_source()),
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    assert!(!ptr_poofed(&app));

    // A TXT superseded (§10.2) before queries for it went unanswered.
    let mut app = heard_service();
    let txt = |rdata: &str, secs| {
        let mut r = raw_record("Test._http._tcp.local.", rtype::TXT, "TXT", rdata, 4500);
        r.flush_bit = true;
        r.received_at = at(secs);
        response(&r, test_source())
    };
    let ask_txt = |source, secs| {
        let mut ev = browse_query(source, secs, Vec::new());
        ev.questions[0].name = "Test._http._tcp.local.".to_string();
        ev.questions[0].rtype = rtype::TXT;
        ev.questions[0].rtype_str = "TXT".to_string();
        ev
    };
    feed(
        &mut app,
        &[
            txt("st=0", 120),
            ask_txt(other_querier(), 100),
            ask_txt(remote_source(), 80),
            ask_txt(other_querier(), 60),
            ask_txt(remote_source(), 40),
            txt("st=1", 2),
        ],
    );
    select_instance(&mut app, "Test");
    let lines = answers_text(&app);
    let old = lines
        .iter()
        .find(|l| l.contains("TXT") && l.contains("st=0"))
        .unwrap_or_else(|| panic!("{}", lines.join("\n")));
    // st=0 was POOF-flushed (its fourth query unanswered 30 s ago) before
    // st=1 superseded it: `poof` names the first.
    assert!(old.contains("poof"), "{old}");
}

#[test]
fn the_answers_pane_reads_poof_and_the_dump_says_when() {
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    select_instance(&mut app, "Test");
    let lines = answers_text(&app);
    let row = lines
        .iter()
        .find(|l| l.contains("PTR") && l.contains(" poof "))
        .unwrap_or_else(|| panic!("{}", lines.join("\n")));
    assert!(!row.contains("exp"), "{row}");

    let v = serde_json::to_value(app.state_dump()).unwrap();
    let answers = v["services"][0]["answers"].as_array().unwrap();
    let ptr = answers
        .iter()
        .find(|a| a["rtype_str"] == "PTR")
        .unwrap_or_else(|| panic!("{answers:#?}"));
    // Flushed when the fourth query's ten seconds ran out, 2 s ago.
    assert_eq!(ptr["poof_flushed_secs"], 2, "{ptr}");
    assert!(ptr.get("cache_flushed_secs").is_none(), "{ptr}");
}

#[test]
fn queries_over_the_other_family_expect_nothing() {
    // An IPv4-only responder never hears an IPv6 query.
    let mut app = heard_service();
    let v6: SocketAddr = "[fe80::50]:5353".parse().unwrap();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(v6, 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn the_queriers_own_records_are_not_expected_of_others() {
    // A responder doesn't multicast answers to its own query.
    let mut app = heard_service();
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(test_source(), 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn a_unicast_answer_clears_nothing() {
    // §10.5 waits for a multicast answer: a unicast reply reached one
    // querier only.
    let mut app = heard_service();
    let mut unicast = response(&ptr_at(40), test_source());
    for r in &mut unicast.answers {
        r.dst_is_multicast = false;
    }
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 58, Vec::new()),
            browse_query(remote_source(), 56, Vec::new()),
            browse_query(other_querier(), 54, Vec::new()),
            unicast,
            browse_query(remote_source(), 30, Vec::new()),
        ],
    );
    assert!(ptr_poofed(&app));
}

#[test]
fn failures_add_up_however_far_apart() {
    // As in mDNSResponder and avahi: only the record arriving again
    // starts the count over, not time.
    let mut app = App::new().unwrap();
    app.ingest_event(&response(&ptr_at(2000), test_source()));
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 1800, Vec::new()),
            browse_query(remote_source(), 1200, Vec::new()),
            browse_query(other_querier(), 600, Vec::new()),
            browse_query(remote_source(), 60, Vec::new()),
        ],
    );
    assert!(ptr_poofed(&app));
}

#[test]
fn a_query_just_past_ten_seconds_waits_for_answers_still_in_the_channel() {
    let mut app = heard_service();
    let mut late = browse_query(remote_source(), 0, Vec::new());
    late.received_at = Instant::now() - Duration::from_millis(10_300);
    let mut events = three_failures();
    events.push(late);
    feed(&mut app, &events);
    assert!(ptr_live(&app));
}

#[test]
fn an_any_question_expects_no_nsec() {
    // Responders send NSEC as a negative answer in the Additional
    // section (RFC 6762 §6.1), not in answer to ANY.
    let instance = "Test._http._tcp.local.";
    let mut app = heard_service();
    let mut nsec = raw_record(
        instance,
        rtype::NSEC,
        "NSEC",
        "Test._http._tcp.local. TXT SRV",
        4500,
    );
    nsec.received_at = at(60);
    app.ingest_event(&response(&nsec, test_source()));
    let any = |source, secs| {
        let mut ev = query_event(instance, rtype::ANY, "ANY", false, Vec::new(), source);
        ev.received_at = at(secs);
        for q in &mut ev.questions {
            q.received_at = at(secs);
        }
        ev
    };
    feed(
        &mut app,
        &[
            any(other_querier(), 55),
            any(remote_source(), 40),
            any(other_querier(), 25),
            any(remote_source(), 12),
        ],
    );
    let nsecs: Vec<_> = app
        .records
        .rows_named(instance)
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| r.rtype == rtype::NSEC)
        .cloned()
        .collect();
    assert!(!nsecs.is_empty());
    assert!(nsecs.iter().all(browse::RawRecord::is_live), "{nsecs:#?}");
}

#[test]
fn a_unicast_copy_keeps_the_last_multicast_arrival() {
    // The multicast PTR arrives 50 s ago, a unicast copy from the same
    // responder replaces its row 0.2 s later: a query 0.5 s after the
    // multicast still falls within §6's second and expects nothing.
    let mut app = App::new().unwrap();
    let mut multicast = response(&ptr_at(50), test_source());
    let mut unicast_rec = ptr_at(50);
    unicast_rec.received_at += Duration::from_millis(200);
    unicast_rec.dst_is_multicast = false;
    let unicast = response(&unicast_rec, test_source());
    multicast.answers[0].dst_is_multicast = true;
    let mut q = browse_query(remote_source(), 50, Vec::new());
    q.received_at += Duration::from_millis(500);
    feed(
        &mut app,
        &[
            multicast,
            unicast,
            q,
            browse_query(other_querier(), 40, Vec::new()),
            browse_query(remote_source(), 25, Vec::new()),
            browse_query(other_querier(), 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn a_dot_inside_a_ptr_targets_label_keeps_the_targets_apart() {
    // `a\.b._http._tcp.local.` (one label `a.b`) and `a.b._http._tcp.local.`
    // are two records: listing one as known answer keeps nothing of the other.
    let mut app = App::new().unwrap();
    let target = |labels: &[&str], rdata: &str| {
        let mut rec = ptr_at(60);
        let mut all: Vec<Vec<u8>> = labels.iter().map(|l| l.as_bytes().to_vec()).collect();
        all.extend(wire_labels("_http._tcp.local."));
        rec.ptr_target_labels = Some(all);
        rec.rdata = rdata.to_string();
        rec
    };
    let escaped = target(&["a.b"], "a\\.b._http._tcp.local.");
    let plain = target(&["a", "b"], "a.b._http._tcp.local.");
    app.ingest_event(&response(&escaped, test_source()));
    app.ingest_event(&response(&plain, test_source()));
    let asks: Vec<_> = [55, 40, 25, 12]
        .into_iter()
        .enumerate()
        .map(|(i, secs)| {
            let source = if i % 2 == 0 {
                other_querier()
            } else {
                remote_source()
            };
            browse_query(source, secs, vec![plain.clone()])
        })
        .collect();
    feed(&mut app, &asks);
    assert!(!type_ptrs(&app, &escaped.rdata)
        .iter()
        .any(browse::RawRecord::is_live));
    assert!(type_ptrs(&app, &plain.rdata)
        .iter()
        .all(browse::RawRecord::is_live));
}

#[test]
fn a_known_srv_matches_whatever_the_case_of_its_target() {
    // RFC 6762 §16: `HOST.LOCAL.` and `test.local.` fold alike.
    let instance = "Test._http._tcp.local.";
    let mut app = heard_service();
    let mut known = srv_record(120);
    known.rdata = known.rdata.to_ascii_uppercase();
    let ask_srv = |source, secs| {
        let mut ev = browse_query(source, secs, vec![known.clone()]);
        ev.questions[0].name = instance.to_string();
        ev.questions[0].rtype = rtype::SRV;
        ev.questions[0].rtype_str = "SRV".to_string();
        ev
    };
    feed(
        &mut app,
        &[
            ask_srv(other_querier(), 55),
            ask_srv(remote_source(), 40),
            ask_srv(other_querier(), 25),
            ask_srv(remote_source(), 12),
        ],
    );
    assert!(app
        .records
        .rows_named(instance)
        .into_iter()
        .any(|(_, r)| r.rtype == rtype::SRV && r.is_live()));
}

#[test]
fn queries_exactly_a_second_apart_each_count() {
    let mut app = heard_service();
    let base = at(30);
    let events: Vec<_> = (0..4u64)
        .map(|i| {
            let mut ev = browse_query(other_querier(), 30, Vec::new());
            let t = base + Duration::from_secs(i);
            ev.received_at = t;
            for q in &mut ev.questions {
                q.received_at = t;
            }
            ev
        })
        .collect();
    feed(&mut app, &events);
    assert!(ptr_poofed(&app));
}

#[test]
fn a_record_beyond_the_tracking_cap_is_never_flushed() {
    // POOF tracks at most 4096 records at once: one arriving once the
    // cap is full is neither answered nor expected, so it lives out its
    // TTL as before POOF.
    let mut app = App::new().unwrap();
    let mut fill = response(&ptr_at(60), test_source());
    fill.answers = (0..4096)
        .map(|i| {
            let mut r = raw_record(
                "_filler._tcp.local.",
                rtype::PTR,
                "PTR",
                &format!("f{i}._filler._tcp.local."),
                4500,
            );
            r.received_at = at(60);
            r.ptr_target_labels = Some(wire_labels(&r.rdata));
            r
        })
        .collect();
    app.ingest_event(&fill);
    app.ingest_event(&response(&ptr_at(60), test_source()));
    feed(
        &mut app,
        &[
            browse_query(other_querier(), 55, Vec::new()),
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}

#[test]
fn a_poof_flush_before_a_cache_flush_takes_effect_reads_poof() {
    // A cache flush takes effect a second after its record arrives
    // (§10.2): a POOF flush landing in that second came first.
    let instance = "Test._http._tcp.local.";
    let mut app = heard_service();
    let txt = |rdata: &str, received: Instant| {
        let mut r = raw_record(instance, rtype::TXT, "TXT", rdata, 4500);
        r.flush_bit = true;
        r.received_at = received;
        response(&r, test_source())
    };
    let ask_txt = |source, secs| {
        let mut ev = browse_query(source, secs, Vec::new());
        ev.questions[0].name = instance.to_string();
        ev.questions[0].rtype = rtype::TXT;
        ev.questions[0].rtype_str = "TXT".to_string();
        ev
    };
    // The fourth query 20 s ago runs out 10 s ago; st=1 arrives 10.5 s
    // ago, so its cache flush of st=0 takes effect 9.5 s ago.
    feed(
        &mut app,
        &[
            txt("st=0", at(120)),
            ask_txt(other_querier(), 65),
            ask_txt(remote_source(), 50),
            ask_txt(other_querier(), 35),
            ask_txt(remote_source(), 20),
            txt("st=1", at(10) - Duration::from_millis(500)),
        ],
    );
    let old = app
        .records
        .rows_named(instance)
        .into_iter()
        .map(|(_, r)| r)
        .find(|r| r.rtype == rtype::TXT && r.rdata == "st=0")
        .cloned()
        .expect("st=0");
    let now = Instant::now();
    assert!(old.cache_flushed_at.is_some(), "{old:#?}");
    assert!(old.is_poof_flushed_at(now), "{old:#?}");
    assert!(!old.is_superseded_at(now), "{old:#?}");
}

#[test]
fn an_answer_stamped_just_after_a_later_packet_still_counts() {
    // The listener drains its sockets in turns: an answer read 10.2 s
    // after the fourth query, right after an unrelated packet stamped
    // 10.1 s after it, was still in time on the wire.
    let mut app = heard_service();
    let fourth = at(20);
    let mut events = three_failures();
    let mut q = browse_query(remote_source(), 30, Vec::new());
    q.received_at = fourth;
    q.questions[0].received_at = fourth;
    events.push(q);
    let mut unrelated = response(&srv_record(120), test_source());
    unrelated.received_at = fourth + Duration::from_millis(10_100);
    events.push(unrelated);
    let mut answer = ptr_at(0);
    answer.received_at = fourth + Duration::from_millis(10_200);
    events.push(response(&answer, proxy_source()));
    feed(&mut app, &events);
    let rows = ptr_rows(&app);
    assert!(
        rows.iter().all(|r| r.poof_flushed_at.is_none()),
        "{rows:#?}"
    );
}

#[test]
fn the_eviction_pass_judges_one_second_behind_the_clock() {
    // The fourth query's window ran out 1.5 s ago: past the eviction
    // pass's one-second grace, so it flushes now.
    let mut app = heard_service();
    let mut events = three_failures();
    let mut q = browse_query(remote_source(), 0, Vec::new());
    let t = Instant::now() - Duration::from_millis(11_500);
    q.received_at = t;
    q.questions[0].received_at = t;
    events.push(q);
    feed(&mut app, &events);
    assert!(ptr_poofed(&app));
}

#[test]
fn a_multicast_arrival_dropped_at_the_cap_still_holds_off_queries() {
    // The cap is full when the PTR arrives by multicast, so its arrival
    // goes unrecorded; a unicast copy then replaces the row and the
    // fillers' slots free up. A query within the multicast's second may
    // go unanswered (§6) and must not count.
    let mut app = App::new().unwrap();
    let mut fill = response(&ptr_at(100), test_source());
    fill.answers = (0..4096)
        .map(|i| {
            let mut r = raw_record(
                "_filler._tcp.local.",
                rtype::PTR,
                "PTR",
                &format!("f{i}._filler._tcp.local."),
                4500,
            );
            r.received_at = at(100);
            r.ptr_target_labels = Some(wire_labels(&r.rdata));
            r
        })
        .collect();
    app.ingest_event(&fill);
    let arrival = at(50);
    let mut multicast = ptr_at(50);
    multicast.received_at = arrival;
    app.ingest_event(&response(&multicast, test_source()));
    let mut unicast = multicast.clone();
    unicast.received_at = arrival + Duration::from_millis(200);
    unicast.dst_is_multicast = false;
    app.ingest_event(&response(&unicast, test_source()));
    app.evict_expired();
    let mut first = browse_query(other_querier(), 50, Vec::new());
    first.received_at = arrival + Duration::from_millis(600);
    first.questions[0].received_at = first.received_at;
    feed(
        &mut app,
        &[
            first,
            browse_query(remote_source(), 40, Vec::new()),
            browse_query(other_querier(), 25, Vec::new()),
            browse_query(remote_source(), 12, Vec::new()),
        ],
    );
    assert!(ptr_live(&app));
}
