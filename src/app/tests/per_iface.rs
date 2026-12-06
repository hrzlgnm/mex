// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #441: discovery settles per ingress interface ---

use super::*;

const INSTANCE: &str = "test._http._tcp.local";

/// Pin the usable interfaces to `names` (both families, IPv6 index 2, 3, …),
/// so tests don't depend on this host's interfaces; snapshot refreshes
/// keep them.
pub(super) fn pin_ifaces(app: &mut App, names: &[&str]) {
    app.ifaces_pinned = true;
    app.iface_stats = browse::InterfaceStats {
        v4: names
            .iter()
            .map(|n| (n.to_string(), std::net::Ipv4Addr::new(192, 168, 1, 2)))
            .collect(),
        v6: names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.to_string(), i as u32 + 2))
            .collect(),
        ..Default::default()
    };
}

/// An unresolved instance (PTR seen) on two interfaces, its SRV/TXT queries
/// started, and its queries captured.
fn two_iface_app() -> (App, mpsc::Receiver<browse::QueryBatch>) {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    (app, rx)
}

/// `srv_record` received on `iface` (index `ifindex`), without the
/// interface name when `iface` is empty.
fn srv_on(iface: &str, ifindex: u32) -> browse::RawRecord {
    let mut srv = srv_record(120);
    srv.iface = iface.to_string();
    srv.ifindex = ifindex;
    srv
}

fn interval(app: &App, rtype: u16) -> Duration {
    app.scheduler.continuous()[&(INSTANCE.to_string(), rtype)].interval
}

/// Make every live continuous query not at the steady state due now.
fn all_due(app: &mut App) {
    let now = Instant::now() - Duration::from_millis(1);
    for entry in app.scheduler.continuous_mut().values_mut() {
        if entry.interval < MAX_CONTINUOUS_INTERVAL {
            entry.next_due = now;
        }
    }
}

/// The interfaces each question of the last batch goes out on, by type.
fn ifaces_of(rx: &mpsc::Receiver<browse::QueryBatch>, rtype: u16) -> Option<Vec<String>> {
    rx.try_iter()
        .last()?
        .into_iter()
        .find(|q| u16::from(q.record_type) == rtype && q.name.eq_ignore_ascii_case(INSTANCE))
        .map(|q| q.ifaces)
}

#[test]
fn an_unique_answer_on_one_iface_settles_that_iface_only() {
    let (mut app, rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    assert!(
        interval(&app, rtype::SRV) < MAX_CONTINUOUS_INTERVAL,
        "wlan0 still asks"
    );
    rx.try_iter().count();
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
}

#[test]
fn answers_on_every_iface_settle_the_query() {
    let (mut app, _rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    ingest(&mut app, &srv_on("wlan0", 3));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
}

#[test]
fn an_answer_on_an_iface_without_a_resolved_name_answers_it_by_index() {
    // IP_PKTINFO always gives the index; an unresolved name still maps to
    // its interface through the IPv6 index.
    let (mut app, rx) = two_iface_app();
    ingest(&mut app, &srv_on("", 3));
    rx.try_iter().count();
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["eth0".to_string()]));
}

#[test]
fn a_single_iface_app_settles_as_before() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    ingest(&mut app, &srv_on("eth0", 2));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
}

#[test]
fn an_answer_cached_on_one_iface_starts_the_query_on_the_others() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_on("eth0", 2));
    app.send_queries(); // the SRV query is created now
    assert!(interval(&app, rtype::SRV) < MAX_CONTINUOUS_INTERVAL);
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
}

#[test]
fn a_duplicate_question_on_one_iface_stands_in_for_ours_there_only() {
    // RFC 6762 §7.3 per interface: another querier asked on eth0, so ours goes
    // out on wlan0 alone and still counts as sent.
    let (mut app, rx) = two_iface_app();
    let mut ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.questions[0].iface = "eth0".to_string();
    ev.questions[0].ifindex = 2;
    app.ingest_event(&ev);
    rx.try_iter().count();
    let suppressed = app.diagnostics.suppressed_continuous;
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
    assert_eq!(app.diagnostics.suppressed_continuous, suppressed);
}

#[test]
fn per_iface_sends_keep_one_self_row_per_question() {
    let (mut app, _rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    all_due(&mut app);
    app.send_queries();
    let rows = app
        .unresolved_instances
        .iter()
        .flat_map(|p| p.questions.iter())
        .filter(|q| q.rtype_str == "SRV" && q.source == SELF_SOURCE)
        .count()
        + app
            .services
            .iter()
            .flat_map(|s| s.questions.iter())
            .filter(|q| q.rtype_str == "SRV" && q.source == SELF_SOURCE)
            .count();
    assert_eq!(rows, 1);
}

#[test]
fn a_question_queued_for_two_iface_sets_asks_their_union() {
    let mut app = App::new().unwrap();
    let ptr = |ifaces: &[&str]| browse::QueryRequest {
        name: "_http._tcp.local".to_string(),
        record_type: TYPE::PTR,
        known_answers: Vec::new(),
        qu: false,
        ifaces: ifaces.iter().map(|l| l.to_string()).collect(),
    };
    app.queue_question(ptr(&["eth0"]));
    app.queue_question(ptr(&["wlan0", "eth0"]));
    assert_eq!(app.outbox.len(), 1);
    assert_eq!(app.outbox[0].ifaces, ["eth0", "wlan0"]);
    // One copy for every interface wins.
    app.queue_question(ptr(&[]));
    assert!(app.outbox[0].ifaces.is_empty());
}

#[test]
fn a_duplicate_question_skips_its_iface_among_the_unanswered_ones() {
    // Three interfaces: eth0 answered, the duplicate question on wlan0, so ours
    // goes out on usb0 alone.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "usb0", "wlan0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    ingest(&mut app, &srv_on("eth0", 2));
    let mut ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.questions[0].iface = "wlan0".to_string();
    ev.questions[0].ifindex = 4;
    app.ingest_event(&ev);
    rx.try_iter().count();
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["usb0".to_string()]));
}

#[test]
fn an_interface_selection_limits_the_ifaces_to_answer() {
    // With `-i eth0`, wlan0 isn't asked at all: one answer on eth0 answers
    // every usable interface and settles the query.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.interfaces = Some(HashSet::from(["eth0".to_string()]));
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    ingest(&mut app, &srv_on("eth0", 2));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
}

/// A remote query for the instance's SRV, a duplicate question on `iface`.
fn overhear_srv(app: &mut App, iface: &str, ifindex: u32) {
    let mut ev = query_event(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        false,
        Vec::new(),
        remote_source(),
    );
    ev.questions[0].iface = iface.to_string();
    ev.questions[0].ifindex = ifindex;
    app.ingest_event(&ev);
}

#[test]
fn a_duplicate_question_on_an_answered_iface_leaves_ours_in_place() {
    // eth0 answered, so we ask wlan0 alone; a duplicate question on eth0
    // can't stand in for ours on wlan0, and isn't used up.
    let (mut app, rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    overhear_srv(&mut app, "eth0", 2);
    rx.try_iter().count();
    let suppressed = app.diagnostics.suppressed_continuous;
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
    assert_eq!(app.diagnostics.suppressed_continuous, suppressed);
    assert!(app
        .scheduler
        .duplicate_questions()
        .contains_key(&(INSTANCE.to_string(), rtype::SRV)));
}

#[test]
fn a_maintenance_duplicate_question_on_one_iface_still_goes_out_on_the_others() {
    // §7.3 per interface for the cache maintenance too: the duplicate question on
    // eth0 stands in there; wlan0 gets its maintenance query, which counts as sent.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    overhear_srv(&mut app, "eth0", 2);
    let (sent, suppressed) = (
        app.diagnostics.q_sent_maintenance,
        app.diagnostics.suppressed_maintenance,
    );
    app.maintain_expiring();
    app.flush_outbox();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
    assert_eq!(app.diagnostics.q_sent_maintenance, sent + 1);
    assert_eq!(app.diagnostics.suppressed_maintenance, suppressed);
}

#[test]
fn capped_backoff_on_an_unanswered_iface_is_kept() {
    // eth0 answered, wlan0 not: the query backs off to the hourly cap
    // normally, and nothing restarts it while the interfaces stay the same.
    let (mut app, _rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    let later = Instant::now() + MAX_CONTINUOUS_INTERVAL;
    let entry = app
        .scheduler
        .continuous_mut()
        .get_mut(&(INSTANCE.to_string(), rtype::SRV))
        .unwrap();
    entry.interval = MAX_CONTINUOUS_INTERVAL;
    entry.next_due = later;
    app.send_queries();
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
}

#[test]
fn a_scoped_query_records_only_its_ifaces() {
    let (mut app, _rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    all_due(&mut app);
    app.send_queries();
    let state = app
        .scheduler
        .history(&Scheduler::provenance_key(INSTANCE, rtype::SRV))
        .expect("sent");
    assert_eq!(state.transmitted_interfaces, "wlan0");
}

/// Make every interface startup due now.
fn interface_startups_due(app: &mut App) {
    let now = Instant::now() - Duration::from_millis(1);
    for stream in app.scheduler.interface_startups_mut().values_mut() {
        stream.next_due = now;
    }
}

/// The interval of `rtype`'s interface startup on `iface`, if one runs.
fn interface_startup(app: &mut App, name: &str, rtype: u16, iface: &str) -> Option<Duration> {
    app.scheduler
        .interface_startups_mut()
        .get(&((name.to_string(), rtype), iface.to_string()))
        .map(|s| s.interval)
}

/// Park `name`/`rtype`'s query at the hourly cap, as backoff or
/// steady state leaves it.
fn park(app: &mut App, name: &str, rtype: u16) {
    let entry = app
        .scheduler
        .continuous_mut()
        .get_mut(&(name.to_string(), rtype))
        .unwrap();
    entry.interval = MAX_CONTINUOUS_INTERVAL;
    entry.next_due = Instant::now() + MAX_CONTINUOUS_INTERVAL;
}

#[test]
fn an_iface_appearing_later_is_asked_alone_on_a_steady_state_query() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    ingest(&mut app, &srv_on("eth0", 2));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert_eq!(
        interval(&app, rtype::SRV),
        MAX_CONTINUOUS_INTERVAL,
        "eth0 keeps its schedule"
    );
    assert_eq!(
        interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"),
        Some(Duration::from_secs(1))
    );
    rx.try_iter().count();
    interface_startups_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
}

#[test]
fn a_reconnecting_iface_never_restarts_continuous_query_on_the_others() {
    // A PTR browse covers no interface: when wlan0 (re)connects, it starts over
    // on wlan0 alone, and eth0 keeps its backed-off schedule.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    let browse = "_http._tcp.local";
    park(&mut app, browse, rtype::PTR);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert_eq!(
        app.scheduler.continuous()[&(browse.to_string(), rtype::PTR)].interval,
        MAX_CONTINUOUS_INTERVAL
    );
    rx.try_iter().count();
    interface_startups_due(&mut app);
    app.send_queries();
    let asked: Vec<_> = rx
        .try_iter()
        .flatten()
        .filter(|q| q.name == browse)
        .map(|q| q.ifaces)
        .collect();
    assert_eq!(asked, [vec!["wlan0".to_string()]], "eth0 not asked");
}

#[test]
fn an_iface_that_comes_back_is_asked_again_alone() {
    // Both interfaces answered (at the steady state); wlan0 goes away and returns: its old
    // answer no longer counts, so wlan0 alone is asked again.
    let (mut app, rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    ingest(&mut app, &srv_on("wlan0", 3));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
    pin_ifaces(&mut app, &["eth0"]);
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
    rx.try_iter().count();
    interface_startups_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
}

#[test]
fn an_interface_startup_starts_at_the_startup_delay() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let _rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    let before = Instant::now();
    app.send_queries();
    let next = app.scheduler.interface_startups_mut()
        [&((INSTANCE.to_string(), rtype::SRV), "wlan0".to_string())]
        .next_due;
    assert!(next <= before + Duration::from_millis(200), "startup delay");
}

#[test]
fn a_new_iface_leaves_the_other_ifaces_schedule_alone() {
    let (mut app, _rx) = two_iface_app();
    all_due(&mut app);
    app.send_queries();
    let key = (INSTANCE.to_string(), rtype::SRV);
    let (due, step) = {
        let e = &app.scheduler.continuous()[&key];
        (e.next_due, e.interval)
    };
    pin_ifaces(&mut app, &["eth0", "usb0", "wlan0"]);
    app.send_queries();
    let e = &app.scheduler.continuous()[&key];
    assert_eq!((e.next_due, e.interval), (due, step));
}

#[test]
fn an_answer_on_an_unknown_iface_still_lets_a_new_iface_be_asked() {
    // Its interface unknown, the answer settles at once and marks the interfaces
    // usable then answered; an interface appearing later is unanswered and asked alone.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    ingest(&mut app, &srv_on("", 0));
    assert_eq!(interval(&app, rtype::SRV), MAX_CONTINUOUS_INTERVAL);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    rx.try_iter().count();
    interface_startups_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["wlan0".to_string()]));
}

#[test]
fn an_interface_startup_joins_the_continuous_query_once_caught_up() {
    // The question's query is at 4 s: the new interface's query asks at 1 s
    // and 2 s, then joins, and the question goes out on every interface again.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    let browse = "_http._tcp.local";
    let entry = app
        .scheduler
        .continuous_mut()
        .get_mut(&(browse.to_string(), rtype::PTR))
        .unwrap();
    entry.interval = Duration::from_secs(4);
    entry.next_due = Instant::now() + MAX_CONTINUOUS_INTERVAL;
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    for _ in 0..2 {
        interface_startups_due(&mut app);
        app.send_queries();
    }
    assert_eq!(
        interface_startup(&mut app, browse, rtype::PTR, "wlan0"),
        None,
        "joined"
    );
    rx.try_iter().count();
    let entry = app
        .scheduler
        .continuous_mut()
        .get_mut(&(browse.to_string(), rtype::PTR))
        .unwrap();
    entry.next_due = Instant::now() - Duration::from_millis(1);
    app.send_queries();
    let asked: Vec<_> = rx
        .try_iter()
        .flatten()
        .filter(|q| q.name == browse)
        .map(|q| q.ifaces)
        .collect();
    assert_eq!(asked, [Vec::<String>::new()], "every interface");
}

#[test]
fn an_answer_on_the_new_iface_ends_its_interface_startup() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let _rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert!(interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0").is_some());
    ingest(&mut app, &srv_on("wlan0", 3));
    assert_eq!(
        interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"),
        None
    );
}

#[test]
fn a_duplicate_question_on_the_new_iface_stands_in_for_its_query_send() {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    park(&mut app, INSTANCE, rtype::SRV);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    overhear_srv(&mut app, "wlan0", 3);
    rx.try_iter().count();
    let suppressed = app.diagnostics.suppressed_continuous;
    interface_startups_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), None, "no SRV sent");
    assert_eq!(app.diagnostics.suppressed_continuous, suppressed + 1);
    assert_eq!(
        interface_startup(&mut app, INSTANCE, rtype::SRV, "wlan0"),
        Some(Duration::from_secs(2)),
        "the stream still doubles"
    );
}

#[test]
fn the_question_s_query_skips_an_iface_on_its_own_interface_startup() {
    // wlan0 just came up and runs its own startup query: when the
    // question's query comes due meanwhile, it asks eth0 only.
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    let rx = capture(&mut app);
    ingest(&mut app, &ptr_record(4500));
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    for stream in app.scheduler.interface_startups_mut().values_mut() {
        stream.next_due = Instant::now() + MAX_CONTINUOUS_INTERVAL;
    }
    rx.try_iter().count();
    all_due(&mut app);
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), Some(vec!["eth0".to_string()]));
}

#[test]
fn with_every_iface_answered_or_starting_up_the_question_s_query_only_advances() {
    // eth0 answered, wlan0 on its own query: the question's query has
    // no interface left this round, so it sends nothing and moves on.
    let (mut app, rx) = two_iface_app();
    ingest(&mut app, &srv_on("eth0", 2));
    pin_ifaces(&mut app, &["eth0"]);
    app.send_queries();
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    for stream in app.scheduler.interface_startups_mut().values_mut() {
        stream.next_due = Instant::now() + MAX_CONTINUOUS_INTERVAL;
    }
    rx.try_iter().count();
    all_due(&mut app);
    let before = app.scheduler.continuous()[&(INSTANCE.to_string(), rtype::SRV)].interval;
    app.send_queries();
    assert_eq!(ifaces_of(&rx, rtype::SRV), None, "no SRV this round");
    assert!(app.scheduler.continuous()[&(INSTANCE.to_string(), rtype::SRV)].interval > before);
}

/// The instance answered on eth0 alone (PTR on an unknown interface, so every
/// interface is a candidate; SRV/TXT on eth0), then wlan0 coming up: the
/// SRV and TXT questions start interface startups there, due within the
/// 20–120 ms first delay.
fn wlan0_joins_an_answered_instance(srv_ttl: u32) -> App {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &on_iface(srv_record(srv_ttl), "eth0", 2));
    ingest(&mut app, &on_iface(txt_record("path=/"), "eth0", 2));
    app.send_queries();
    app
}

fn due_in(app: &App, name: &str, rtype: u16) -> Duration {
    app.interest_view(&(name.to_string(), rtype))
        .next_due
        .expect("a DUE")
        .saturating_duration_since(Instant::now())
}

#[test]
fn a_manual_query_holds_back_that_question_s_interface_startups() {
    use crossterm::event::KeyCode;
    let mut app = wlan0_joins_an_answered_instance(4500);
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    assert!(due_in(&app, INSTANCE, rtype::SRV) <= Duration::from_millis(120));
    let _rx = capture(&mut app);
    app.evict_expired();
    select_instance(&mut app, "Test");
    render_to_buffer(&app, 120, 40);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    super::manual_query::cursor_to_question(&mut app, |n, t, s| {
        t == "SRV" && n.eq_ignore_ascii_case("Test._http._tcp.local.") && s == SELF_SOURCE
    });
    press(&mut app, KeyCode::Char('r'));
    assert_eq!(app.diagnostics.q_sent_manual, 1);
    // The SRV interface startup waits out the manual query's one-second
    // spacing (RFC 6762 §5.2); the TXT question's is untouched.
    let srv = due_in(&app, INSTANCE, rtype::SRV);
    assert!(
        srv >= Duration::from_millis(900),
        "next SRV send in {srv:?}"
    );
    let txt = due_in(&app, INSTANCE, rtype::TXT);
    assert!(
        txt <= Duration::from_millis(120),
        "next TXT send in {txt:?}"
    );
}

#[test]
fn an_interface_startup_due_before_a_pending_maintenance_owns_the_due() {
    let mut app = wlan0_joins_an_answered_instance(120);
    // 100 s of 120: the SRV's maintenance query goes out; the next is due at 85%.
    age_srv_rows(&mut app, "Test._http._tcp.local", 100);
    app.send_queries();
    let view = app.interest_view(&(INSTANCE.to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Maintenance);
    // wlan0 comes up: its SRV interface startup fires within 120 ms.
    pin_ifaces(&mut app, &["eth0", "wlan0"]);
    app.send_queries();
    let view = app.interest_view(&(INSTANCE.to_string(), rtype::SRV));
    assert_eq!(view.timer, TimerKind::Continuous);
    assert_eq!(view.continuous_ifaces, vec!["wlan0".to_string()]);
}
