// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Scheduler rules on their own, without an App (#294).

use super::*;

fn key(name: &str, rtype: u16) -> (String, u16) {
    (name.to_string(), rtype)
}

fn seeded(name: &str, rtype: u16, interval: Duration, now: Instant) -> Scheduler {
    let mut s = Scheduler::default();
    s.continuous_mut().insert(
        key(name, rtype),
        ContinuousQuery {
            next_due: now,
            interval,
            qname: name.to_string(),
        },
    );
    s
}

#[test]
fn continuous_backoff_doubles_to_the_hourly_cap() {
    let now = Instant::now();
    let k = key("_http._tcp.local", rtype::PTR);
    let mut s = seeded(&k.0, k.1, Duration::from_secs(1), now);
    let mut waits = Vec::new();
    for _ in 0..14 {
        s.advance_continuous(&k, now);
        waits.push(s.continuous()[&k].next_due - now);
    }
    assert_eq!(waits[0], Duration::from_secs(1));
    assert_eq!(waits[1], Duration::from_secs(2));
    assert_eq!(waits[2], Duration::from_secs(4));
    assert_eq!(*waits.last().unwrap(), MAX_CONTINUOUS_INTERVAL);
    assert!(waits.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn maintenance_postpones_the_query_or_starts_one() {
    let now = Instant::now();
    let k = key("_http._tcp.local", rtype::PTR);
    let mut s = seeded(&k.0, k.1, Duration::from_secs(8), now);
    s.postpone_continuous_for_maintenance(&key("_HTTP._tcp.local", rtype::PTR), now);
    assert_eq!(
        s.continuous()[&k].next_due,
        now + Duration::from_secs(8),
        "case-insensitive match is floored at now + interval"
    );

    let mut fresh = Scheduler::default();
    let host = key("printer.local", rtype::A);
    fresh.postpone_continuous_for_maintenance(&host, now);
    let entry = &fresh.continuous()[&Scheduler::continuous_key(&host.0, host.1)];
    assert_eq!(entry.next_due, now + Duration::from_secs(1));
    assert_eq!(entry.qname, "printer.local");
}

#[test]
fn duplicate_question_suppresses_our_send_once() {
    let q = raw_record("_ipp._tcp.local.", rtype::PTR, "PTR", "", 0);
    let ka = raw_record(
        "_ipp._tcp.local.",
        rtype::PTR,
        "PTR",
        "printer._ipp._tcp.local.",
        4500,
    );
    let mut s = Scheduler::default();
    s.note_duplicate(&q, std::slice::from_ref(&ka));
    let local = [browse::KnownAnswer {
        target: "Printer._ipp._tcp.local".to_string(),
        ttl: 4500,
        iface: String::new(),
    }];
    let k = key("_ipp._tcp.local", rtype::PTR);
    assert!(s.suppressed_by_duplicate(&k, &local), "remote KAs ⊆ ours");
    assert!(
        !s.suppressed_by_duplicate(&k, &local),
        "an overheard question suppresses only once"
    );
}

#[test]
fn duplicate_question_with_extra_known_answers_does_not_suppress() {
    let q = raw_record("_ipp._tcp.local.", rtype::PTR, "PTR", "", 0);
    let kas = [
        raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "a._ipp._tcp.local.",
            4500,
        ),
        raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "b._ipp._tcp.local.",
            4500,
        ),
    ];
    let mut s = Scheduler::default();
    s.note_duplicate(&q, &kas);
    let local = [browse::KnownAnswer {
        target: "a._ipp._tcp.local".to_string(),
        ttl: 4500,
        iface: String::new(),
    }];
    assert!(!s.suppressed_by_duplicate(&key("_ipp._tcp.local", rtype::PTR), &local));
}

#[test]
fn response_names_the_question_sent_just_before_it() {
    let answer = raw_record("printer.local.", rtype::A, "A", "192.168.1.9", 120);
    let sent = answer
        .received_at
        .checked_sub(Duration::from_millis(300))
        .unwrap();
    let mut s = Scheduler::default();
    s.note_query(
        "printer.local",
        rtype::AAAA,
        OwnQuery::Transmitted,
        sent,
        "eth0".into(),
    );
    let trigger = s
        .response_trigger(&answer)
        .expect("own AAAA query within 1s");
    assert!(trigger.own);
    assert_eq!(trigger.question, "printer.local. AAAA");

    let late = answer
        .received_at
        .checked_sub(TRIGGER_WINDOW + Duration::from_millis(1))
        .unwrap();
    let mut stale = Scheduler::default();
    stale.note_query(
        "printer.local",
        rtype::AAAA,
        OwnQuery::Transmitted,
        late,
        "eth0".into(),
    );
    assert!(stale.response_trigger(&answer).is_none());
}

#[test]
fn a_response_to_questions_asked_together_names_one_question_every_time() {
    // One packet asked the name's A, AAAA and TXT: the three tie on time.
    // A record of one of those types names its own question; any other
    // (an SOA a router answers with) the lowest type code, the same way
    // on every run, whatever order the map holds them in.
    for _ in 0..32 {
        let soa = raw_record("router.local.", rtype::SOA, "SOA", "", 120);
        let sent = soa
            .received_at
            .checked_sub(Duration::from_millis(50))
            .unwrap();
        let mut s = Scheduler::default();
        for qtype in [rtype::TXT, rtype::AAAA, rtype::A] {
            s.note_query(
                "router.local",
                qtype,
                OwnQuery::Transmitted,
                sent,
                "eth0".into(),
            );
        }
        assert_eq!(
            s.response_trigger(&soa).unwrap().question,
            "router.local. A"
        );
        let mut aaaa = soa.clone();
        aaaa.rtype = rtype::AAAA;
        assert_eq!(
            s.response_trigger(&aaaa).unwrap().question,
            "router.local. AAAA"
        );
    }
}

#[test]
fn maintenance_postpones_the_query_of_the_same_name_only() {
    // RFC 6762 §16: A-Z fold, other bytes compare exactly. A maintenance query in
    // another ASCII case postpones the query of its name...
    let now = Instant::now();
    let stream = Scheduler::continuous_key("\u{00C9}clair._http._tcp.local", rtype::SRV);
    let mut s = seeded(&stream.0, stream.1, Duration::from_secs(8), now);
    s.postpone_continuous_for_maintenance(&key("\u{00C9}CLAIR._HTTP._tcp.local", rtype::SRV), now);
    assert_eq!(
        s.continuous()[&stream].next_due,
        now + Duration::from_secs(8),
        "the existing stream is floored at now + its interval"
    );
    assert_eq!(
        s.continuous().len(),
        1,
        "no second stream for the same name"
    );
    // ...while `é` (U+00E9) is another name: its own query starts,
    // and the `É` query keeps its time.
    let later = now + Duration::from_secs(30);
    s.postpone_continuous_for_maintenance(
        &key("\u{00E9}clair._http._tcp.local", rtype::SRV),
        later,
    );
    assert_eq!(s.continuous().len(), 2);
    assert_eq!(
        s.continuous()[&stream].next_due,
        now + Duration::from_secs(8)
    );
}

#[test]
fn eviction_keeps_maintenance_summaries_of_live_names_by_ascii_case_only() {
    // Requery keys keep wire case; live names are ASCII-lowercased.
    // `ÉCLAIR` is the live `Éclair`, while `éclair` (U+00E9) is another,
    // dead name (RFC 6762 §16).
    let now = Instant::now();
    let mut s = Scheduler::default();
    s.maintenance_mut()
        .insert(key("\u{00C9}CLAIR._HTTP._tcp.local", rtype::SRV), (now, 1));
    s.maintenance_mut()
        .insert(key("\u{00E9}clair._http._tcp.local", rtype::SRV), (now, 1));
    s.evict(HashSet::from([Scheduler::continuous_key(
        "\u{00C9}clair._http._tcp.local",
        rtype::SRV,
    )]));
    let left: Vec<_> = s.maintenance().keys().cloned().collect();
    assert_eq!(left, [key("\u{00C9}CLAIR._HTTP._tcp.local", rtype::SRV)]);
}

#[test]
fn enumeration_goodbye_drops_the_known_answer_but_keeps_the_type() {
    let mut s = Scheduler::default();
    let mut rec = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_ipp._tcp.local.",
        4500,
    );
    s.note_enum_type("_IPP._tcp.local", &rec);
    assert!(s.enum_known().contains_key("_ipp._tcp.local"));
    rec.ttl = 0;
    s.note_enum_type("_ipp._tcp.local", &rec);
    assert!(s.enum_known().is_empty(), "a goodbye is no known answer");
    assert!(
        s.known_types().contains("_ipp._tcp.local"),
        "the type stays learned"
    );
}

#[test]
fn stale_duplicate_question_suppresses_nothing() {
    let Some(old) = Instant::now().checked_sub(DUPLICATE_WINDOW + Duration::from_secs(1)) else {
        return; // host clock too young to backdate
    };
    let mut s = Scheduler::default();
    let q = raw_record("_ipp._tcp.local.", rtype::PTR, "PTR", "", 0);
    s.note_duplicate(&q, &[]);
    for (seen, _, _) in s.duplicate_questions_mut().values_mut() {
        *seen = old;
    }
    assert!(!s.suppressed_by_duplicate(&key("_ipp._tcp.local", rtype::PTR), &[]));
}

#[test]
fn duplicate_question_known_answers_only_count_on_their_own_iface() {
    let mut q = raw_record("_ipp._tcp.local.", rtype::PTR, "PTR", "", 0);
    q.iface = "eth0".to_string();
    let ka = raw_record(
        "_ipp._tcp.local.",
        rtype::PTR,
        "PTR",
        "P._ipp._tcp.local.",
        4500,
    );
    let local = |iface: &str| {
        vec![browse::KnownAnswer {
            target: "P._ipp._tcp.local".to_string(),
            ttl: 4500,
            iface: iface.to_string(),
        }]
    };
    let k = key("_ipp._tcp.local", rtype::PTR);
    let mut s = Scheduler::default();
    s.note_duplicate(&q, std::slice::from_ref(&ka));
    // The remote querier listed P; we know P only from another interface,
    // so our query would not carry it there: not a duplicate.
    assert!(!s.suppressed_by_duplicate(&k, &local("wlan0")));
    // Known on the same interface: the duplicate question stands in for ours.
    assert!(s.suppressed_by_duplicate(&k, &local("eth0")));
}

#[test]
fn advancing_or_postponing_keeps_existing_deadlines_honest() {
    let now = Instant::now();
    // No query for the key: advancing creates none.
    let mut s = Scheduler::default();
    s.advance_continuous(&key("_ipp._tcp.local", rtype::PTR), now);
    assert!(s.continuous().is_empty());
    // A query already due later than the maintenance floor keeps its time.
    let k = key("_http._tcp.local", rtype::PTR);
    let mut s = seeded(&k.0, k.1, Duration::from_secs(8), now);
    let later = now + Duration::from_secs(3600);
    s.continuous_mut().get_mut(&k).unwrap().next_due = later;
    s.postpone_continuous_for_maintenance(&k, now);
    assert_eq!(s.continuous()[&k].next_due, later);
}

#[test]
fn eviction_drops_maintenance_summaries_of_dead_interests() {
    let now = Instant::now();
    let mut s = Scheduler::default();
    s.maintenance_mut()
        .insert(key("_HTTP._tcp.local", rtype::PTR), (now, 1));
    s.maintenance_mut()
        .insert(key("gone.local", rtype::A), (now, 1));
    s.evict(HashSet::from([key("_http._tcp.local", rtype::PTR)]));
    let left: Vec<_> = s.maintenance().keys().cloned().collect();
    assert_eq!(
        left,
        [key("_HTTP._tcp.local", rtype::PTR)],
        "matched case-insensitively"
    );
}
