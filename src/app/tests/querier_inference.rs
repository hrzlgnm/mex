// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! #612: a link-local querier's address-book inference marker lasts as
//! long as one of its Questions rows is held, not only while its packet
//! sits among the retained packets.

use super::per_iface::pin_ifaces;
use super::question_window::{age_questions, PAST_WINDOW};
use super::*;

/// An app holding `Host.local`'s ULA `fd00::7`, announced from IPv4 on
/// eth0 (index 2): nothing link-local heard yet.
fn host_app() -> App {
    let mut app = App::new().unwrap();
    pin_ifaces(&mut app, &["eth0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                "192.168.1.9:5353",
            ),
            "eth0",
            2,
        ),
    );
    app
}

/// A query for `name`/`rtype` from `source`, heard on `iface`/`ifindex`.
fn ask_on(
    app: &mut App,
    name: &str,
    rtype: u16,
    label: &str,
    source: &str,
    iface: &str,
    ifindex: u32,
) {
    let mut query = query_event(
        name,
        rtype,
        label,
        false,
        Vec::new(),
        source.parse().unwrap(),
    );
    query.questions[0].iface = iface.to_string();
    query.questions[0].ifindex = ifindex;
    ingest_packet(app, query);
}

fn marker(app: &App) -> Option<std::net::Ipv6Addr> {
    app.address_book_entries()[0].inferred_from
}

const FE80_7: &str = "fe80::7";

/// The enumeration name: its Questions row always has an owner, so the
/// question files a row and no sighting.
const ENUM: &str = "_services._dns-sd._udp.local.";

/// The marker outlives the retained packets while the Questions row is
/// held, and the dump says the same.
#[test]
fn a_querier_keeps_the_marker_after_its_packet_is_gone() {
    let mut app = host_app();
    ask_on(
        &mut app,
        ENUM,
        rtype::PTR,
        "PTR",
        "[fe80::7]:5353",
        "eth0",
        2,
    );
    assert!(app.sightings.is_empty(), "the enumeration row owns it");
    // Newer traffic pushed every packet out of the retained window.
    app.raw_events.clear();
    assert_eq!(marker(&app), Some(FE80_7.parse().unwrap()));
    let dump = serde_json::to_value(app.state_dump()).unwrap();
    assert_eq!(dump["address_book"][0]["inferred_from"], FE80_7, "{dump:#}");
}

/// The marker goes once the querier's last Questions row ages out of the
/// question window: no evidence is kept beyond what mex holds.
#[test]
fn the_marker_goes_with_the_last_questions_row() {
    let mut app = host_app();
    let source: SocketAddr = "[fe80::7]:5353".parse().unwrap();
    ask_on(
        &mut app,
        ENUM,
        rtype::PTR,
        "PTR",
        "[fe80::7]:5353",
        "eth0",
        2,
    );
    app.raw_events.clear();
    age_questions(&mut app, source, PAST_WINDOW);
    app.evict_expired();
    assert!(app.enum_entries[0].questions.is_empty(), "the row aged out");
    assert_eq!(marker(&app), None);
}

/// A querier heard on another link, or on another index of the same
/// name, is no evidence for the eth0 (index 2) entry.
#[test]
fn a_querier_elsewhere_gives_no_marker() {
    for (iface, ifindex) in [("wlan0", 3), ("eth0", 5)] {
        let mut app = host_app();
        ask_on(
            &mut app,
            ENUM,
            rtype::PTR,
            "PTR",
            "[fe80::7]:5353",
            iface,
            ifindex,
        );
        app.raw_events.clear();
        assert_eq!(marker(&app), None, "{iface}[{ifindex}]");
    }
}

/// An interface whose name never resolved matches by index, as the
/// overlay's rows tell unnamed links apart.
#[test]
fn an_unnamed_interface_matches_by_index() {
    for (ifindex, expected) in [(4, Some(FE80_7.parse().unwrap())), (6, None)] {
        let mut app = App::new().unwrap();
        ingest(
            &mut app,
            &on_iface(
                from(
                    raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                    "192.168.1.9:5353",
                ),
                "",
                4,
            ),
        );
        ask_on(
            &mut app,
            ENUM,
            rtype::PTR,
            "PTR",
            "[fe80::7]:5353",
            "",
            ifindex,
        );
        app.raw_events.clear();
        assert_eq!(marker(&app), expected, "if#{ifindex}");
    }
}

/// A question no row owns (an in-scope question sighting) counts while
/// the sighting is held, and stops counting when it lapses.
#[test]
fn an_unowned_question_counts_while_held() {
    let mut app = host_app();
    ask_on(
        &mut app,
        "Nobody.local.",
        rtype::A,
        "A",
        "[fe80::7]:5353",
        "eth0",
        2,
    );
    assert_eq!(app.sightings.len(), 1, "no row owns Nobody.local A");
    app.raw_events.clear();
    assert_eq!(marker(&app), Some(FE80_7.parse().unwrap()));
    let lapsed = Instant::now()
        .checked_sub(Duration::from_secs(PAST_WINDOW))
        .unwrap_or_else(Instant::now);
    for s in &mut app.sightings {
        s.rec.received_at = lapsed;
    }
    app.evict_expired();
    assert!(app.sightings.is_empty(), "the sighting lapsed");
    assert_eq!(marker(&app), None);
}

/// Our own sends (`self` rows) carry no ingress and never correlate.
#[test]
fn our_own_questions_never_count() {
    let mut app = host_app();
    app.route_own_question(ENUM, rtype::PTR, false);
    assert!(
        app.enum_entries[0]
            .questions
            .iter()
            .any(|q| q.source == SELF_SOURCE),
        "a self row is filed"
    );
    app.raw_events.clear();
    assert_eq!(marker(&app), None);
}

/// The evidence never changes naming: the panes' per-redraw book and the
/// overlay's book resolve the querier alike.
#[test]
fn resolution_is_the_same_with_and_without_the_evidence() {
    let mut app = host_app();
    ask_on(
        &mut app,
        ENUM,
        rtype::PTR,
        "PTR",
        "[fe80::7]:5353",
        "eth0",
        2,
    );
    app.raw_events.clear();
    let ip = FE80_7.parse().unwrap();
    assert_eq!(app.address_book().entries()[0].inferred_from, None);
    assert_eq!(
        app.address_book().resolve(ip, "eth0", 2),
        app.address_book_with_evidence().resolve(ip, "eth0", 2)
    );
}

/// An out-of-scope question (here TYPE65, HTTPS) is sighted but is no
/// evidence once its packet is gone: only in-scope questions count.
#[test]
fn an_out_of_scope_question_is_no_evidence() {
    let mut app = host_app();
    ask_on(
        &mut app,
        "Nobody.local.",
        65,
        "TYPE65",
        "[fe80::7]:5353",
        "eth0",
        2,
    );
    assert_eq!(app.sightings.len(), 1, "the question is sighted");
    app.raw_events.clear();
    assert_eq!(marker(&app), None);
}
