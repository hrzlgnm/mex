// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #431: our own sent query copies feed the multicast-storm check ---

use super::*;

/// Our query copy for `name` SRV on `iface`, sent at `at`.
fn own(at: Instant, name: &str, iface: &str) -> browse::OwnSend {
    browse::OwnSend {
        known_answers: Vec::new(),
        questions: vec![(name.to_string(), rtype::SRV)],
        iface: iface.to_string(),
        ifindex: 2,
        v6: false,
        sent_at: at,
        tc: false,
    }
}

/// Hand the app `events` and our own sends `sent` through its channels,
/// as the listener does, and drain them in one tick.
fn deliver(app: &mut App, events: Vec<browse::Event>, sent: Vec<browse::OwnSend>) {
    let (tx, rx) = mpsc::channel();
    let (own_tx, own_rx) = mpsc::channel();
    app.rx = rx;
    app.own_rx = own_rx;
    for ev in events {
        tx.send(ev).unwrap();
    }
    for s in sent {
        own_tx.send(s).unwrap();
    }
    app.drain_events();
}

/// The SRV row's copy on `eth0`, received at `at`.
fn srv_copy(at: Instant) -> browse::Event {
    let mut rec = srv_record(120);
    rec.iface = "eth0".to_string();
    rec.ifindex = 2;
    rec.received_at = at;
    let mut ev = event_for(&rec);
    ev.received_at = at;
    ev
}

#[test]
fn a_storm_after_our_queries_names_mex_on_its_host() {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    let base = Instant::now() - Duration::from_secs(15);
    let ms = |n| base + Duration::from_millis(n);
    let mut events = Vec::new();
    let mut sent = Vec::new();
    for i in 0..41u64 {
        events.push(srv_copy(ms(i * 250 + 20)));
        sent.push(own(ms(i * 250), "Test._http._tcp.local", "eth0"));
    }
    deliver(&mut app, events, sent);
    let flood: Vec<_> = app
        .anomalies()
        .into_iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::MulticastStorm)
        .collect();
    assert_eq!(flood.len(), 1, "{flood:#?}");
    let f = &flood[0];
    assert_eq!(f.service, anomalies::UNATTRIBUTED_SERVICE);
    assert_eq!(f.record_name, None);
    let expected = "192.168.1.2 (192.168.1.2:5353@eth0) multicast 41 responses in 10 s without a \
                    second's pause (4.1 per second, as little as 250 ms apart), answering mex \
                    (this host) asking Test._http._tcp.local. SRV";
    assert_eq!(f.message, expected);
    // The state dump carries the same text.
    let dumped: Vec<_> = app
        .state_dump()
        .anomalies
        .into_iter()
        .filter(|a| a.kind == "multicast-storm")
        .map(|a| a.message)
        .collect();
    assert_eq!(dumped, [expected]);
}

#[test]
fn a_passive_browser_records_no_own_sends() {
    // #431: passive mode sends nothing, so nothing names mex.
    let mut app = App::new_with(true, None).unwrap();
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    app.poll_continuous();
    // Give the listener time to report anything it might have sent.
    std::thread::sleep(Duration::from_millis(100));
    app.drain_events();
    assert!(app.own_sends.is_empty());
}

#[test]
fn own_sends_touch_no_view_or_counter() {
    let mut app = App::new().unwrap();
    let packets = app.packet_count;
    let sent = (0..3)
        .map(|_| own(Instant::now(), "_http._tcp.local", "eth0"))
        .collect();
    deliver(&mut app, Vec::new(), sent);
    assert_eq!(app.own_sends.len(), 3, "retained for the rate check");
    assert_eq!(app.packet_count, packets);
    assert!(app.raw_events.is_empty());
    assert!(app.diagnostics.packet_times.is_empty());
    assert_eq!(app.diagnostics.questions_total, 0);
    assert!(app.sightings.is_empty());
    assert!(app.scheduler.duplicate_questions().is_empty());
    assert!(app.enum_entries.iter().all(|e| e.questions.is_empty()));
}

#[test]
fn own_sends_older_than_the_retained_window_are_pruned() {
    let mut app = App::new().unwrap();
    let base = Instant::now() - Duration::from_secs(10);
    let ms = |n| base + Duration::from_millis(n);
    // The oldest retained packet arrives at 5 s: a copy then can answer
    // our sends from 4 s on, not earlier.
    deliver(
        &mut app,
        vec![srv_copy(ms(5000))],
        vec![
            own(ms(3000), "a.local", "eth0"),
            own(ms(4000), "b.local", "eth0"),
            own(ms(4500), "c.local", "eth0"),
        ],
    );
    let kept: Vec<_> = app
        .own_sends
        .iter()
        .map(|s| s.questions[0].0.as_str())
        .collect();
    assert_eq!(kept, ["b.local", "c.local"]);
}

#[test]
fn own_sends_wait_for_a_reply_while_nothing_is_retained() {
    let mut app = App::new().unwrap();
    let long_ago = Instant::now() - Duration::from_secs(60);
    deliver(&mut app, Vec::new(), vec![own(long_ago, "a.local", "eth0")]);
    assert_eq!(app.own_sends.len(), 1, "only the cap applies");
}

#[test]
fn own_sends_are_capped() {
    let mut app = App::new().unwrap();
    let now = Instant::now();
    let sent = (0..OWN_SENDS_CAP + 5)
        .map(|i| own(now, &format!("n{i}.local"), "eth0"))
        .collect();
    deliver(&mut app, Vec::new(), sent);
    assert_eq!(app.own_sends.len(), OWN_SENDS_CAP);
    assert_eq!(
        app.own_sends[0].questions[0].0, "n5.local",
        "oldest dropped"
    );
}

#[test]
fn a_responder_answering_our_known_answer_is_flagged() {
    // #443 end to end: our PTR query listed the instance; the responder
    // multicasts that PTR anyway.
    let mut app = App::new().unwrap();
    let base = Instant::now() - Duration::from_secs(2);
    let mut ptr = ptr_record(4500);
    ptr.iface = "eth0".to_string();
    ptr.ifindex = 2;
    ptr.received_at = base + Duration::from_millis(20);
    let mut ev = event_for(&ptr);
    ev.received_at = ptr.received_at;
    let mut sent = own(base, "_http._tcp.local", "eth0");
    sent.questions = vec![("_http._tcp.local".to_string(), rtype::PTR)];
    sent.known_answers = vec![(
        "_http._tcp.local".to_string(),
        "Test._http._tcp.local".to_string(),
        4500,
    )];
    deliver(&mut app, vec![ev], vec![sent]);
    let found: Vec<_> = app
        .anomalies()
        .into_iter()
        .filter(|a| a.kind == anomalies::AnomalyKind::KnownAnswerIgnored)
        .collect();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].record_name, None, "per responder, not per row");
    assert!(app
        .state_dump()
        .anomalies
        .iter()
        .any(|a| a.kind == "known-answer-ignored"));
}
