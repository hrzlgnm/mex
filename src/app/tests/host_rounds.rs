// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #559: a host's cache maintenance is one refresh round: its A/AAAA and
//! its instances' SRV/TXT questions due within the grouping lead go out
//! in one tick, and keep one pace, so the responder doesn't attach the
//! host's addresses to several answers within a second (RFC 6762 §6).

use super::*;

const INSTANCE: &str = "Test._http._tcp.local";
const HOST: &str = "test.local";

/// The SRV/TXT of `Test` on test.local, and its A/AAAA, all with a
/// 120 s TTL.
fn app_with_host() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    let mut txt = txt_record("path=/");
    txt.flush_bit = true;
    ingest(&mut app, &txt);
    for (rtype, label, rdata) in [
        (rtype::A, "A", "192.168.1.2"),
        (rtype::AAAA, "AAAA", "fd00::2"),
    ] {
        let mut r = raw_record("test.local.", rtype, label, rdata, 120);
        r.flush_bit = true;
        ingest(&mut app, &r);
    }
    app
}

/// Received `ago` before now: every row of the instance `instance`.
fn instance_received(app: &mut App, instance: &str, ago: Duration) {
    let at = Instant::now() - ago;
    for r in app.records.instance_rows_mut(instance) {
        r.received_at = at;
    }
}

/// Received `ago` before now: every row of `host`.
fn host_received(app: &mut App, host: &str, ago: Duration) {
    let at = Instant::now() - ago;
    for r in app.records.host_rows_mut(host) {
        r.received_at = at;
    }
}

/// The SRV/TXT at their 80% point (96 s of 120 s), the host's addresses
/// received `later` after them.
fn srv_due_host_later(app: &mut App, later: Duration) {
    let srv_age = Duration::from_millis(96_100);
    instance_received(app, INSTANCE, srv_age);
    host_received(app, HOST, srv_age - later);
}

/// One maintenance pass: the questions it queued, as (lowercased name,
/// type), sorted.
fn maintenance_pass(app: &mut App) -> Vec<(String, u16)> {
    app.outbox.clear();
    app.maintain_expiring();
    let mut asked: Vec<(String, u16)> = app
        .outbox
        .drain(..)
        .map(|q| (q.name.to_ascii_lowercase(), u16::from(q.record_type)))
        .collect();
    asked.sort();
    asked
}

fn round(questions: &[(&str, u16)]) -> Vec<(String, u16)> {
    let mut out: Vec<(String, u16)> = questions
        .iter()
        .map(|(n, t)| (n.to_ascii_lowercase(), *t))
        .collect();
    out.sort();
    out
}

/// Each tracked row's maintenance state: (name, type) -> (next due,
/// attempts).
fn row_states(app: &App) -> Vec<((String, u16), Instant, u8)> {
    let mut out: Vec<_> = app
        .scheduler
        .maintenance_rows()
        .iter()
        .map(|(row, s)| ((row.0.to_ascii_lowercase(), row.1), s.next_due, s.attempts))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn whole_round() -> Vec<(String, u16)> {
    round(&[
        (INSTANCE, rtype::SRV),
        (INSTANCE, rtype::TXT),
        (HOST, rtype::A),
        (HOST, rtype::AAAA),
    ])
}

#[test]
fn a_host_s_addresses_due_just_after_its_srv_join_its_refresh() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    assert_eq!(maintenance_pass(&mut app), whole_round());
}

#[test]
fn addresses_due_beyond_the_lead_keep_their_own_tick() {
    let mut app = app_with_host();
    // 2% of a 120 s TTL is 2.4 s.
    srv_due_host_later(&mut app, Duration::from_secs(3));
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[(INSTANCE, rtype::SRV), (INSTANCE, rtype::TXT)])
    );
}

#[test]
fn a_round_keeps_one_pace_and_each_row_spends_one_attempt() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    maintenance_pass(&mut app);
    let states = row_states(&app);
    assert_eq!(states.len(), 4, "{states:?}");
    let next = states[0].1;
    for (key, next_due, attempts) in &states {
        assert_eq!(*next_due, next, "{key:?} keeps the round's pace");
        assert_eq!(*attempts, 1, "{key:?}");
    }
    // At the next attempt (85%) the round goes out together again.
    for state in app.scheduler.maintenance_rows_mut().values_mut() {
        state.next_due = Instant::now() - Duration::from_millis(1);
    }
    assert_eq!(maintenance_pass(&mut app), whole_round());
}

#[test]
fn the_type_s_ptr_is_not_pulled_into_a_host_s_round() {
    let mut app = app_with_host();
    // A PTR with the same short TTL, due with the addresses.
    ingest(&mut app, &ptr_record(120));
    srv_due_host_later(&mut app, Duration::from_millis(300));
    for r in app.records.ptrs_of_type_mut("_http._tcp.local") {
        r.received_at = Instant::now() - Duration::from_millis(95_800);
    }
    let asked = maintenance_pass(&mut app);
    assert!(!asked.iter().any(|(_, t)| *t == rtype::PTR), "{asked:?}");
    assert_eq!(asked, whole_round());
}

#[test]
fn another_host_s_round_is_not_pulled_in() {
    let mut app = app_with_host();
    let other = "Other._http._tcp.local.";
    ingest(
        &mut app,
        &raw_record("_http._tcp.local.", rtype::PTR, "PTR", other, 4500),
    );
    let mut srv = raw_record(other, rtype::SRV, "SRV", "0 0 80 other.local.", 120);
    srv.flush_bit = true;
    ingest(&mut app, &srv);
    ingest(
        &mut app,
        &raw_record("other.local.", rtype::A, "A", "192.168.1.3", 120),
    );
    srv_due_host_later(&mut app, Duration::from_millis(300));
    // Due within the lead too, but no question of its group fires.
    instance_received(
        &mut app,
        "Other._http._tcp.local",
        Duration::from_millis(95_800),
    );
    host_received(&mut app, "other.local", Duration::from_millis(95_800));
    assert_eq!(maintenance_pass(&mut app), whole_round());
}

#[test]
fn a_question_held_by_a_manual_query_stays_out_of_the_round() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    app.scheduler
        .query_history_mut()
        .entry(Scheduler::provenance_key(HOST, rtype::A))
        .or_default()
        .manual = Some(Instant::now());
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[
            (INSTANCE, rtype::SRV),
            (INSTANCE, rtype::TXT),
            (HOST, rtype::AAAA)
        ])
    );
}

#[test]
fn a_topology_flushed_address_is_not_pulled_in() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    for r in app.records.host_rows_mut(HOST) {
        if r.rtype == rtype::A {
            r.topology_flushed_at = Some(Instant::now());
        }
    }
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[
            (INSTANCE, rtype::SRV),
            (INSTANCE, rtype::TXT),
            (HOST, rtype::AAAA)
        ])
    );
}

#[test]
fn a_duplicate_question_stands_in_for_one_pulled_question_only() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    // Another querier just asked test.local A (RFC 6762 §7.3).
    let mut q = raw_record("test.local.", rtype::A, "A", "", 0);
    q.section = browse::RecordSection::Question;
    app.scheduler.note_duplicate(&q, &[]);
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[
            (INSTANCE, rtype::SRV),
            (INSTANCE, rtype::TXT),
            (HOST, rtype::AAAA)
        ])
    );
    // The suppressed question still spent its attempt, with the round.
    let states = row_states(&app);
    assert!(
        states.iter().all(|(_, _, attempts)| *attempts == 1),
        "{states:?}"
    );
}

#[test]
fn an_instance_on_two_hosts_brings_the_second_host_s_round_along() {
    let mut app = app_with_host();
    // `Test` also names alt.local (an alternate SRV target).
    let mut alt_srv = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 81 alt.local.",
        120,
    );
    alt_srv.flush_bit = true;
    ingest(&mut app, &alt_srv);
    let mut alt_a = raw_record("alt.local.", rtype::A, "A", "192.168.1.4", 120);
    alt_a.flush_bit = true;
    ingest(&mut app, &alt_a);
    // test.local's addresses fall due now; the SRV/TXT, and alt.local's
    // address, within the lead.
    host_received(&mut app, HOST, Duration::from_millis(96_100));
    instance_received(&mut app, INSTANCE, Duration::from_millis(95_800));
    host_received(&mut app, "alt.local", Duration::from_millis(95_800));
    let mut expected = whole_round();
    expected.push(("alt.local".to_string(), rtype::A));
    expected.sort();
    assert_eq!(maintenance_pass(&mut app), expected);
}

#[test]
fn a_short_ttl_row_is_pulled_in_at_most_two_percent_early() {
    // With a 5 s TTL, 2% is 100 ms: an address due 500 ms after the SRV
    // keeps its own tick, so a short-TTL row can't be pulled in again and
    // again until its attempts are spent before its 80% point.
    let mut app = app_with_host();
    for r in app.records.instance_rows_mut(INSTANCE) {
        r.ttl = 5;
        r.received_at = Instant::now() - Duration::from_millis(4_050);
    }
    for r in app.records.host_rows_mut(HOST) {
        r.ttl = 5;
        r.received_at = Instant::now() - Duration::from_millis(3_550);
    }
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[(INSTANCE, rtype::SRV), (INSTANCE, rtype::TXT)])
    );
}

#[test]
fn a_row_pulled_in_before_its_80_percent_keeps_its_next_due_in_view() {
    let mut app = app_with_host();
    // The addresses' 80% point is 1.5 s away (within the 2.4 s lead).
    srv_due_host_later(&mut app, Duration::from_millis(1_500));
    assert_eq!(maintenance_pass(&mut app), whole_round());
    // A later pass still lists the addresses' questions with the next
    // due their pulled-in attempt set, not the 80% point.
    maintenance_pass(&mut app);
    let next = row_states(&app)
        .into_iter()
        .find(|(key, _, _)| *key == (HOST.to_string(), rtype::A))
        .map(|(_, due, _)| due)
        .expect("tracked");
    let shown = app
        .scheduler
        .maintenance()
        .iter()
        .find(|((name, rtype), _)| name.eq_ignore_ascii_case(HOST) && *rtype == rtype::A)
        .map(|(_, (due, attempts))| (*due, *attempts));
    assert_eq!(shown, Some((next, 1)));
}

#[test]
fn a_group_with_nothing_near_pulls_in_nothing_from_another() {
    // test.local's whole round falls due together, other.local's address
    // within the lead: test.local's group has nothing to pull in, and
    // other.local's group doesn't fire.
    let mut app = app_with_host();
    let mut other = raw_record("other.local.", rtype::A, "A", "192.168.1.3", 120);
    other.flush_bit = true;
    ingest(&mut app, &other);
    let mut srv = raw_record(
        "Other._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 other.local.",
        120,
    );
    srv.flush_bit = true;
    ingest(
        &mut app,
        &raw_record(
            "_http._tcp.local.",
            rtype::PTR,
            "PTR",
            "Other._http._tcp.local.",
            4500,
        ),
    );
    ingest(&mut app, &srv);
    srv_due_host_later(&mut app, Duration::ZERO);
    instance_received(&mut app, "Other._http._tcp.local", Duration::from_secs(80));
    host_received(&mut app, "other.local", Duration::from_millis(95_800));
    assert_eq!(maintenance_pass(&mut app), whole_round());
}

#[test]
fn a_tracked_row_due_within_the_lead_joins_the_next_round() {
    let mut app = app_with_host();
    srv_due_host_later(&mut app, Duration::from_millis(300));
    maintenance_pass(&mut app);
    // The SRV's next attempt falls due now, the address's 500 ms later:
    // the address joins the SRV's round although its row is already
    // tracked and waiting.
    let now = Instant::now();
    for (row, state) in app.scheduler.maintenance_rows_mut().iter_mut() {
        state.next_due = if row.1 == rtype::A {
            now + Duration::from_millis(500)
        } else if row.1 == rtype::AAAA {
            now + Duration::from_secs(30)
        } else {
            now - Duration::from_millis(1)
        };
    }
    assert_eq!(
        maintenance_pass(&mut app),
        round(&[
            (INSTANCE, rtype::SRV),
            (INSTANCE, rtype::TXT),
            (HOST, rtype::A)
        ])
    );
}
