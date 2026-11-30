// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #516: a fresh PTR for an instance whose SRV/TXT is gone on its link
//! asks for them there again, with the startup schedule.

use super::per_link::pin_links;
use super::*;

const INSTANCE: &str = "test._http._tcp.local";
const WIRE: &str = "Test._http._tcp.local";

fn app_on(links: &[&str]) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_links(&mut app, links);
    let rx = capture(&mut app);
    (app, rx)
}

/// Make every stream and link stream due now, send, and return the
/// questions that went out.
fn send_due(app: &mut App, rx: &mpsc::Receiver<browse::QueryBatch>) -> Vec<browse::QueryRequest> {
    rx.try_iter().count();
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        entry.next_due = now;
    }
    for stream in app.scheduler.link_streams_mut().values_mut() {
        stream.next_due = now;
    }
    app.send_queries();
    rx.try_iter().flatten().collect()
}

/// The links `rtype` for the instance went out on in `sent` (empty: every
/// usable link), `None` when it didn't.
fn sent_on(sent: &[browse::QueryRequest], rtype: u16) -> Option<Vec<String>> {
    let mut found: Option<Vec<String>> = None;
    for q in sent
        .iter()
        .filter(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(INSTANCE))
    {
        found
            .get_or_insert_with(Vec::new)
            .extend(q.links.iter().cloned());
    }
    found.map(|mut l| {
        l.sort();
        l
    })
}

fn links(names: &[&str]) -> Option<Vec<String>> {
    Some(names.iter().map(|n| n.to_string()).collect())
}

fn ptr_on(iface: &str, ifindex: u32) -> browse::RawRecord {
    on_link(ptr_record(4500), iface, ifindex)
}

/// The instance seen on each of `links` (PTR and a 120 s SRV), the
/// streams started; every link answered, so the SRV is at the
/// steady-state rate.
fn answered_on(links: &[&str]) -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let (mut app, rx) = app_on(links);
    for (i, link) in links.iter().enumerate() {
        let ifindex = i as u32 + 2;
        ingest(&mut app, &ptr_on(link, ifindex));
        ingest(&mut app, &on_link(srv_record(120), link, ifindex));
    }
    app.send_queries();
    (app, rx)
}

#[test]
fn a_fresh_ptr_after_the_srv_expired_asks_for_it_again() {
    let (mut app, rx) = answered_on(&["eth0"]);
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    // One link: the browse DUE names none, and it goes out there.
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert!(view.browse_links.is_empty(), "{:?}", view.browse_links);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), links(&["eth0"]));
}

fn srv_view(app: &App) -> InterestView {
    app.interest_view(&(INSTANCE.to_string(), rtype::SRV))
}

#[test]
fn a_fresh_ptr_after_the_txt_expired_asks_for_it_again() {
    let (mut app, rx) = app_on(&["eth0"]);
    ingest(&mut app, &ptr_on("eth0", 2));
    ingest(&mut app, &on_link(srv_record(4500), "eth0", 2));
    ingest(&mut app, &on_link(txt_record("path=/"), "eth0", 2));
    app.send_queries();
    age_rows(&mut app, WIRE, rtype::TXT, "", 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::TXT), links(&["eth0"]));
    assert_eq!(sent_on(&sent, rtype::SRV), None, "the SRV is still live");
}

#[test]
fn expiry_alone_asks_nothing() {
    let (mut app, rx) = answered_on(&["eth0"]);
    age_srv_rows(&mut app, WIRE, 130);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
}

#[test]
fn a_goodbye_ptr_asks_nothing() {
    let (mut app, rx) = answered_on(&["eth0"]);
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &on_link(ptr_record(0), "eth0", 2));
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
}

#[test]
fn a_fresh_ptr_while_the_srv_is_live_asks_nothing_more() {
    let (mut app, rx) = answered_on(&["eth0"]);
    ingest(&mut app, &ptr_on("eth0", 2));
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
}

#[test]
fn a_fresh_ptr_while_the_srv_awaits_maintenance_leaves_it_to_maintenance() {
    let (mut app, rx) = answered_on(&["eth0", "wlan0"]);
    // 100 s of 120: inside the 80–100% window, still live.
    age_srv_rows(&mut app, WIRE, 100);
    ingest(&mut app, &ptr_on("eth0", 2));
    assert_eq!(srv_view(&app).timer, TimerKind::Refresh);
    // Only the maintenance query goes out, once, on every link: no
    // re-armed copy scoped to eth0.
    let sent = send_due(&mut app, &rx);
    let srv: Vec<&browse::QueryRequest> = sent
        .iter()
        .filter(|q| u16::from(q.record_type) == rtype::SRV)
        .collect();
    assert_eq!(srv.len(), 1, "{srv:?}");
    assert!(srv[0].links.is_empty(), "{:?}", srv[0].links);
    // A re-armed copy would merge into that send, then keep asking eth0;
    // maintenance waits for its 85% point.
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
}

#[test]
fn only_the_link_whose_srv_expired_is_asked_again() {
    let (mut app, rx) = answered_on(&["eth0", "wlan0"]);
    age_rows(&mut app, WIRE, rtype::SRV, "eth0", 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert_eq!(view.browse_links, vec!["eth0".to_string()]);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), links(&["eth0"]));
}

#[test]
fn a_ptr_on_an_unknown_link_with_no_live_srv_asks_every_candidate_link() {
    let (mut app, rx) = answered_on(&["eth0", "wlan0"]);
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    // Every usable link: the browse DUE names none.
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert!(view.browse_links.is_empty(), "{:?}", view.browse_links);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), links(&["eth0", "wlan0"]));
}

#[test]
fn the_returning_srv_ends_the_ask() {
    let (mut app, rx) = answered_on(&["eth0"]);
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    ingest(&mut app, &on_link(srv_record(120), "eth0", 2));
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
}

#[test]
fn a_device_that_never_answers_srv_keeps_its_backoff() {
    let (mut app, rx) = answered_on(&["eth0", "wlan0"]);
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    // Run the re-armed startup schedule out, unanswered, until it has
    // joined the question's hourly stream.
    for _ in 0..20 {
        send_due(&mut app, &rx);
    }
    let backed_off = |app: &App| {
        srv_view(app)
            .next_due
            .is_some_and(|d| d.saturating_duration_since(Instant::now()) > Duration::from_secs(60))
    };
    assert!(backed_off(&app), "the startup schedule ran out");
    // Hourly PTR answers keep coming: none restarts the schedule.
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    assert!(backed_off(&app), "a later PTR left the backoff alone");
}

#[test]
fn a_passive_browser_sends_nothing_on_a_fresh_ptr() {
    let mut app = App::new_with(true, None).unwrap();
    pin_links(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_on("eth0", 2));
    ingest(&mut app, &on_link(srv_record(120), "eth0", 2));
    app.send_queries();
    age_srv_rows(&mut app, WIRE, 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    let sent = send_due(&mut app, &rx);
    assert!(sent.is_empty(), "{sent:?}");
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
}

#[test]
fn nothing_is_sent_on_a_fresh_ptr_while_transmission_is_on_hold() {
    let (mut app, rx) = answered_on(&["eth0"]);
    age_srv_rows(&mut app, WIRE, 130);
    app.query_tx.transmit().pin(false, false);
    ingest(&mut app, &ptr_on("eth0", 2));
    let sent = send_due(&mut app, &rx);
    assert!(sent.is_empty(), "{sent:?}");
    assert_ne!(srv_view(&app).timer, TimerKind::Browse);
}

#[test]
fn a_ptr_already_past_its_ttl_re_arms_nothing() {
    let (mut app, rx) = answered_on(&["eth0"]);
    // A live TXT keeps eth0 a candidate of the SRV question.
    ingest(&mut app, &on_link(txt_record("path=/"), "eth0", 2));
    age_srv_rows(&mut app, WIRE, 130);
    let mut stale = ptr_on("eth0", 2);
    stale.received_at = Instant::now() - Duration::from_secs(5000);
    ingest(&mut app, &stale);
    let sent = send_due(&mut app, &rx);
    assert_eq!(sent_on(&sent, rtype::SRV), None);
}

#[test]
fn a_manual_query_holds_back_the_re_armed_link_stream() {
    use crossterm::event::KeyCode;
    let (mut app, rx) = answered_on(&["eth0"]);
    ingest(&mut app, &on_link(txt_record("path=/"), "eth0", 2));
    app.send_queries();
    // SRV and TXT both gone: one fresh PTR re-arms both on eth0.
    age_srv_rows(&mut app, WIRE, 130);
    age_rows(&mut app, WIRE, rtype::TXT, "", 130);
    ingest(&mut app, &ptr_on("eth0", 2));
    app.send_queries();
    app.evict_expired();
    select_instance(&mut app, "Test");
    render_to_buffer(&app, 120, 40);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    super::manual_refresh::cursor_to_question(&mut app, |n, t, s| {
        t == "SRV" && n.eq_ignore_ascii_case("Test._http._tcp.local.") && s == SELF_SOURCE
    });
    rx.try_iter().count();
    press(&mut app, KeyCode::Char('r'));
    assert!(sent_on(&rx.try_iter().flatten().collect::<Vec<_>>(), rtype::SRV).is_some());
    // The re-armed link stream was due within 120 ms: it now waits out
    // the manual query's one-second spacing.
    let due = srv_view(&app)
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now());
    assert!(
        due >= Duration::from_millis(900),
        "next SRV send in {due:?}"
    );
    // The TXT question's link stream is no business of the manual SRV
    // query: still due within its first delay.
    let txt_due = app
        .interest_view(&(INSTANCE.to_string(), rtype::TXT))
        .next_due
        .unwrap()
        .saturating_duration_since(Instant::now());
    assert!(
        txt_due <= Duration::from_millis(120),
        "next TXT send in {txt_due:?}"
    );
}

#[test]
fn an_earlier_re_armed_browse_owns_the_due_over_a_pending_maintenance_query() {
    let (mut app, _rx) = answered_on(&["eth0", "wlan0"]);
    age_rows(&mut app, WIRE, rtype::SRV, "eth0", 130);
    age_rows(&mut app, WIRE, rtype::SRV, "wlan0", 100);
    // wlan0's SRV gets its maintenance query; the next is due at 85%.
    app.send_queries();
    assert_eq!(srv_view(&app).timer, TimerKind::Refresh);
    // eth0's SRV is gone: a fresh PTR there re-arms it, due within 120 ms.
    ingest(&mut app, &ptr_on("eth0", 2));
    let view = srv_view(&app);
    assert_eq!(view.timer, TimerKind::Browse);
    assert_eq!(view.browse_links, vec!["eth0".to_string()]);
}
