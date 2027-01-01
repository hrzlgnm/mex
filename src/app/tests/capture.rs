// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Capture replay (#471): a pcap file through the app's ingest path,
//! observed through the state dump and diagnostics.

use super::*;
use crate::capture;
use simple_dns::{rdata, Name, Packet, ResourceRecord, CLASS};
use std::time::Duration;

const T0: u64 = 1_700_000_000;

pub(super) fn announcement(instance: &str) -> Vec<u8> {
    announcement_with(instance, 80, 120)
}

/// An announcement whose SRV names `port`, every record living `ttl`
/// seconds (the PTR 4500 when `ttl` is 120, as in the helper above).
fn announcement_with(instance: &str, port: u16, ttl: u32) -> Vec<u8> {
    let full = format!("{instance}._http._tcp.local");
    let ptr_ttl = if ttl == 120 { 4500 } else { ttl };
    let mut p = Packet::new_reply(0);
    p.answers.push(ResourceRecord::new(
        Name::new_unchecked("_http._tcp.local"),
        CLASS::IN,
        ptr_ttl,
        rdata::RData::PTR(Name::new_unchecked(&full).into()),
    ));
    let mut srv = ResourceRecord::new(
        Name::new_unchecked(&full),
        CLASS::IN,
        ttl,
        rdata::RData::SRV(rdata::SRV {
            priority: 0,
            weight: 0,
            port,
            target: Name::new_unchecked("host.local"),
        }),
    );
    srv.cache_flush = true;
    p.answers.push(srv);
    let mut a = ResourceRecord::new(
        Name::new_unchecked("host.local"),
        CLASS::IN,
        ttl,
        rdata::RData::A(rdata::A {
            address: u32::from(std::net::Ipv4Addr::new(192, 168, 1, 7)),
        }),
    );
    a.cache_flush = true;
    p.additional_records.push(a);
    crate::browse::mdns_bytes(&p)
}

/// An Ethernet/IPv4/UDP frame to the mDNS group from 192.168.1.7.
pub(super) fn mdns_frame(payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend(5353u16.to_be_bytes());
    udp.extend(5353u16.to_be_bytes());
    udp.extend(((8 + payload.len()) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    let mut ip = vec![0x45, 0];
    ip.extend(((20 + udp.len()) as u16).to_be_bytes());
    ip.extend([0, 0, 0, 0, 255, 17, 0, 0, 192, 168, 1, 7, 224, 0, 0, 251]);
    ip.extend(udp);
    let mut eth = vec![0x01, 0x00, 0x5e, 0, 0, 0xfb, 2, 0, 0, 0, 0, 7, 0x08, 0x00];
    eth.extend(ip);
    eth
}

/// A classic little-endian microsecond pcap of Ethernet frames.
pub(super) fn pcap(packets: &[(Duration, Vec<u8>)]) -> Vec<u8> {
    pcap_of(1, packets)
}

/// A classic little-endian microsecond pcap of `linktype` frames.
fn pcap_of(linktype: u32, packets: &[(Duration, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(4u16.to_le_bytes());
    out.extend([0; 8]);
    out.extend(65535u32.to_le_bytes());
    out.extend(linktype.to_le_bytes());
    for (ts, frame) in packets {
        out.extend((ts.as_secs() as u32).to_le_bytes());
        out.extend(ts.subsec_micros().to_le_bytes());
        out.extend((frame.len() as u32).to_le_bytes());
        out.extend((frame.len() as u32).to_le_bytes());
        out.extend(frame);
    }
    out
}

fn replay(bytes: Vec<u8>, speed: f64, iface: Option<&str>) -> App {
    replay_from(Box::new(std::io::Cursor::new(bytes)), speed, iface)
}

fn replay_from(reader: Box<dyn std::io::Read + Send>, speed: f64, iface: Option<&str>) -> App {
    replay_with(
        reader,
        capture::Options {
            speed,
            iface: iface.map(str::to_string),
            ..capture::Options::default()
        },
    )
}

fn replay_with(reader: Box<dyn std::io::Read + Send>, options: capture::Options) -> App {
    let replay = capture::start(reader, "test.pcap".to_string(), options).unwrap();
    let mut app = App::from_capture(replay).unwrap();
    app.replay_to_end();
    app
}

pub(super) fn at(offset_ms: u64) -> Duration {
    Duration::from_secs(T0) + Duration::from_millis(offset_ms)
}

#[test]
fn a_replayed_announcement_shows_up_as_a_service() {
    let app = replay(
        pcap(&[(at(0), mdns_frame(&announcement("Printer")))]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    assert!(dump.passive, "capture replay never transmits");
    assert_eq!(dump.services.len(), 1);
    let svc = &dump.services[0];
    assert_eq!(svc.instance, "Printer");
    assert_eq!(svc.hostname, "host.local.");
    assert_eq!(svc.port, 80);
    let a = svc.answers.iter().find(|r| r.rtype_str == "A").unwrap();
    assert_eq!(a.source, "192.168.1.7:5353");
    assert_eq!(a.iface, "capture");
    assert_eq!(a.ifindex, 0);
    assert_eq!(dump.diagnostics["packets"], 1);
}

#[test]
fn the_interface_override_names_every_replayed_row() {
    let app = replay(
        pcap(&[(at(0), mdns_frame(&announcement("Printer")))]),
        0.0,
        Some("br0"),
    );
    let dump = app.state_dump();
    assert!(dump.services[0].answers.iter().all(|r| r.iface == "br0"));
}

#[test]
fn fast_replay_makes_the_last_packet_now_and_keeps_relative_ages() {
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement("Old"))),
            (at(100_000), mdns_frame(&announcement("New"))),
        ]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    let age = |instance: &str| ptr_age(&dump, instance);
    assert_eq!(age("New"), 0);
    assert_eq!(age("Old"), 100);
}

#[test]
fn paced_replay_keeps_the_capture_spacing() {
    let start = Instant::now();
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement("A"))),
            (at(300), mdns_frame(&announcement("B"))),
        ]),
        1.0,
        None,
    );
    assert!(start.elapsed() >= Duration::from_millis(300));
    let received: Vec<Instant> = app.raw_events.iter().map(|e| e.received_at).collect();
    let gap = received[1] - received[0];
    assert!(
        gap >= Duration::from_millis(300) && gap < Duration::from_millis(450),
        "{gap:?}"
    );
}

#[test]
fn replay_speed_scales_the_pacing() {
    let start = Instant::now();
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement("A"))),
            (at(1000), mdns_frame(&announcement("B"))),
        ]),
        10.0,
        None,
    );
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(100) && took < Duration::from_millis(600),
        "{took:?}"
    );
    assert_eq!(app.state_dump().services.len(), 2);
}

#[test]
fn mixed_traffic_is_summarised_and_malformed_mdns_is_counted() {
    let arp = {
        let mut f = vec![0xff; 12];
        f.extend([0x08, 0x06]);
        f.extend([0; 28]);
        f
    };
    let app = replay(
        pcap(&[
            (at(0), arp),
            (at(10), mdns_frame(&announcement("Printer"))),
            (at(20), mdns_frame(b"\x00\x01garbage")),
            (at(2500), mdns_frame(&announcement("Printer"))),
        ]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    let cap = dump.capture.as_ref().expect("capture metadata in the dump");
    assert_eq!(cap.source, "test.pcap");
    assert_eq!(cap.replay_speed, 0.0);
    assert_eq!(cap.linktype, "ETHERNET");
    assert_eq!(cap.linktype_code, 1);
    assert_eq!(cap.packets, 4);
    assert_eq!(cap.mdns_candidates, 3);
    assert_eq!(cap.parsed, 2);
    assert_eq!(cap.malformed, 1);
    assert_eq!(cap.skipped, 1);
    assert!(cap.complete);
    assert!(!cap.truncated);
    assert_eq!(cap.span_secs, 2.5);
    assert!(
        cap.first_packet.starts_with("2023-11-14T22:13:20"),
        "{}",
        cap.first_packet
    );
    assert!(
        cap.last_packet.starts_with("2023-11-14T22:13:22.5"),
        "{}",
        cap.last_packet
    );
    // The malformed datagram lands in the same counter live capture uses.
    assert_eq!(dump.diagnostics["packets"], 2);
    assert_eq!(dump.diagnostics["malformed_packets"], 1);
}

#[test]
fn every_malformed_candidate_lands_in_the_diagnostics_counter() {
    // Cut short by the snaplen, and undecodable: the summary and the
    // counter live capture uses agree.
    let mut cut = mdns_frame(&announcement("Printer"));
    cut.truncate(cut.len() - 10);
    let app = replay(
        pcap(&[(at(0), cut), (at(10), mdns_frame(b"\x00\x01garbage"))]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    assert_eq!(dump.capture.as_ref().unwrap().malformed, 2);
    assert_eq!(dump.diagnostics["malformed_packets"], 2);
}

#[test]
fn fast_replay_of_a_capture_out_of_order_measures_from_its_earliest_packet() {
    // Merged captures may list a later packet first: the span runs from
    // the earliest packet to the latest, and the latest is now.
    let app = replay(
        pcap(&[
            (at(50_000), mdns_frame(&announcement("Middle"))),
            (at(0), mdns_frame(&announcement("Old"))),
            (at(100_000), mdns_frame(&announcement("New"))),
        ]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    let age = |instance: &str| ptr_age(&dump, instance);
    assert_eq!((age("Old"), age("Middle"), age("New")), (100, 50, 0));
    let cap = dump.capture.as_ref().unwrap();
    assert_eq!(cap.span_secs, 100.0);
    assert!(
        cap.first_packet.starts_with("2023-11-14T22:13:20"),
        "{}",
        cap.first_packet
    );
}

#[test]
fn the_diagnostics_overlay_shows_a_capture_section() {
    let app = replay(
        pcap(&[(at(0), mdns_frame(&announcement("Printer")))]),
        0.0,
        None,
    );
    let rows = app.diagnostics_rows();
    let at = rows
        .iter()
        .position(|(k, v)| k == "Capture" && v.is_empty())
        .expect("Capture section");
    let value = |key: &str| {
        rows[at..]
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(value("source"), "test.pcap");
    assert_eq!(value("link type"), "ETHERNET (1)");
    assert!(
        value("packets").starts_with("1 read"),
        "{}",
        value("packets")
    );
    assert_eq!(value("replay"), "complete, speed 0 (fast)");
}

#[test]
fn a_capture_on_stdin_replays_under_that_name() {
    let bytes = pcap(&[(at(0), mdns_frame(&announcement("Printer")))]);
    let replay = capture::open(
        &capture::Source::from_arg("-"),
        capture::Options {
            speed: 0.0,
            ..capture::Options::default()
        },
        Box::new(std::io::Cursor::new(bytes)),
    )
    .unwrap();
    let mut app = App::from_capture(replay).unwrap();
    app.replay_to_end();
    let dump = app.state_dump();
    assert_eq!(dump.capture.as_ref().unwrap().source, "stdin");
    assert_eq!(dump.services.len(), 1);
}

#[test]
fn a_live_app_dumps_no_capture_metadata() {
    let app = App::new().unwrap();
    let json = serde_json::to_value(app.state_dump()).unwrap();
    assert!(json.get("capture").is_none());
}

/// Reads `bytes`, then fails: a capture on a disk that went away.
struct FailingAfter(std::io::Cursor<Vec<u8>>);

impl std::io::Read for FailingAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf)? {
            0 => Err(std::io::Error::other("device gone")),
            n => Ok(n),
        }
    }
}

fn diag_value(app: &App, key: &str) -> String {
    let rows = app.diagnostics_rows();
    let at = rows
        .iter()
        .position(|(k, v)| k == "Capture" && v.is_empty())
        .expect("Capture section");
    rows[at..]
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .unwrap()
}

fn ptr_age(dump: &dump::StateDump, instance: &str) -> u64 {
    dump.services
        .iter()
        .find(|s| s.instance == instance)
        .unwrap()
        .answers
        .iter()
        .find(|r| r.rtype_str == "PTR")
        .unwrap()
        .age_secs
}

#[test]
fn a_tiny_replay_speed_ends_the_replay_with_an_error_instead_of_a_panic() {
    // One second at speed 1e-300 is past any clock.
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement("A"))),
            (at(1000), mdns_frame(&announcement("B"))),
        ]),
        1e-300,
        None,
    );
    let dump = app.state_dump();
    let cap = dump.capture.as_ref().unwrap();
    assert!(!cap.complete);
    assert!(
        cap.error.as_deref().unwrap().contains("replay speed"),
        "{:?}",
        cap.error
    );
    assert_eq!(dump.services.len(), 1, "the packet before it was replayed");
    assert!(app.replay_error().is_some());
}

#[test]
fn fast_replay_delivers_a_merged_capture_in_time_order() {
    // The newer SRV is listed first: it must still be the one that holds.
    let app = replay(
        pcap(&[
            (
                at(10_000),
                mdns_frame(&announcement_with("Printer", 8081, 120)),
            ),
            (at(0), mdns_frame(&announcement_with("Printer", 80, 120))),
        ]),
        0.0,
        None,
    );
    assert_eq!(app.state_dump().services[0].port, 8081);
}

#[test]
fn paced_replay_delivers_a_merged_capture_in_time_order() {
    // The newer SRV is listed first: paced replay reads the whole capture
    // first, so the older one arrives first, the newer 300 ms later, and
    // the newer one holds. Offsets run from the earliest packet.
    let start = Instant::now();
    let app = replay(
        pcap(&[
            (
                at(10_300),
                mdns_frame(&announcement_with("Printer", 8081, 120)),
            ),
            (
                at(10_000),
                mdns_frame(&announcement_with("Printer", 80, 120)),
            ),
        ]),
        1.0,
        None,
    );
    assert!(start.elapsed() >= Duration::from_millis(300));
    let received: Vec<Instant> = app.raw_events.iter().map(|e| e.received_at).collect();
    let gap = received[1] - received[0];
    assert!(
        gap >= Duration::from_millis(300) && gap < Duration::from_millis(450),
        "{gap:?}"
    );
    assert_eq!(app.state_dump().services[0].port, 8081);
}

#[test]
fn a_service_replayed_from_records_already_gone_is_not_active() {
    // Announced with 10 s TTLs 1000 s before the capture ends: its rows
    // lapse and leave the cache in the tick that files them.
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement_with("Gone", 80, 10))),
            (at(1_000_000), mdns_frame(&announcement("Here"))),
        ]),
        0.0,
        None,
    );
    let dump = app.state_dump();
    let active = |instance: &str| {
        dump.services
            .iter()
            .find(|s| s.instance == instance)
            .map(|s| s.is_active)
    };
    assert_eq!(active("Here"), Some(true));
    assert_ne!(active("Gone"), Some(true));
}

#[test]
fn a_read_error_mid_capture_keeps_what_was_replayed_and_is_reported() {
    let mut bytes = pcap(&[(at(0), mdns_frame(&announcement("Printer")))]);
    // A record header promising a frame the reader never delivers.
    bytes.extend(1u32.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(100u32.to_le_bytes());
    bytes.extend(100u32.to_le_bytes());
    for speed in [0.0, 1.0] {
        let app = replay_from(
            Box::new(FailingAfter(std::io::Cursor::new(bytes.clone()))),
            speed,
            None,
        );
        let dump = app.state_dump();
        let cap = dump.capture.as_ref().unwrap();
        assert_eq!(dump.services.len(), 1, "speed {speed}");
        assert!(!cap.complete, "speed {speed}");
        assert!(
            cap.error.as_deref().unwrap().contains("device gone"),
            "{:?}",
            cap.error
        );
        assert!(app.replay_error().unwrap().contains("device gone"));
        assert!(diag_value(&app, "replay").starts_with("stopped early ("));
        assert!(app.replay_summary().unwrap().contains("stopped early: "));
    }
}

#[test]
fn a_linux_cooked_v2_capture_names_its_interface_index() {
    let eth = mdns_frame(&announcement("Printer"));
    let mut sll2 = vec![0x08, 0x00, 0, 0, 0, 0, 0, 4, 0, 1, 0, 6];
    sll2.extend([2, 0, 0, 0, 0, 7, 0, 0]);
    sll2.extend(&eth[14..]);
    let app = replay(pcap_of(276, &[(at(0), sll2)]), 0.0, None);
    let dump = app.state_dump();
    let a = dump.services[0]
        .answers
        .iter()
        .find(|r| r.rtype_str == "A")
        .unwrap();
    assert_eq!((a.iface.as_str(), a.ifindex), ("capture4", 4));
    assert_eq!(dump.capture.as_ref().unwrap().linktype, "LINUX_SLL2");
}

#[test]
fn an_empty_capture_replays_to_an_empty_state() {
    let app = replay(pcap(&[]), 0.0, None);
    let dump = app.state_dump();
    let cap = dump.capture.as_ref().unwrap();
    assert_eq!((cap.packets, cap.span_secs), (0, 0.0));
    assert_eq!(
        (cap.first_packet.as_str(), cap.last_packet.as_str()),
        ("", "")
    );
    assert!(cap.complete);
    assert_eq!(diag_value(&app, "span"), "—");
}

#[test]
fn a_capture_cut_mid_record_says_so() {
    let mut bytes = pcap(&[(at(0), mdns_frame(&announcement("Printer")))]);
    bytes.extend([1, 0, 0]);
    let app = replay(bytes, 0.0, None);
    assert!(app.state_dump().capture.unwrap().truncated);
    assert_eq!(
        diag_value(&app, "replay"),
        "complete, speed 0 (fast), ends mid-record"
    );
    assert!(app
        .replay_summary()
        .unwrap()
        .ends_with("; capture ends mid-record"));
}

/// A capture that serves its 24-byte global header (read by
/// `capture::start` on the caller's thread), then holds every record
/// back until the test opens `gate`, so the test can set the stage
/// before the replay thread reads its first packet.
struct GatedReader {
    bytes: std::io::Cursor<Vec<u8>>,
    gate: Option<std::sync::mpsc::Receiver<()>>,
}

impl std::io::Read for GatedReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        const HEADER: u64 = 24;
        let pos = self.bytes.position();
        if pos < HEADER {
            let n = buf.len().min((HEADER - pos) as usize);
            return self.bytes.read(&mut buf[..n]);
        }
        if let Some(gate) = self.gate.take() {
            // A dropped sender opens the gate too: never block forever.
            let _ = gate.recv();
        }
        self.bytes.read(buf)
    }
}

#[test]
fn a_replay_stops_once_the_app_is_gone() {
    for speed in [0.0, 1.0] {
        let (open, gate) = std::sync::mpsc::channel();
        let replay = capture::start(
            Box::new(GatedReader {
                bytes: std::io::Cursor::new(pcap(&[
                    (at(0), mdns_frame(&announcement("A"))),
                    (at(1), mdns_frame(&announcement("B"))),
                ])),
                gate: Some(gate),
            }),
            "test.pcap".to_string(),
            capture::Options {
                speed,
                ..capture::Options::default()
            },
        )
        .unwrap();
        let info = replay.info.clone();
        // The app goes before the replay reads a packet. Without the
        // gate a fast replay could deliver both packets (and a paced one
        // the second, 1 ms later) before this drop: a flaky `parsed 2`.
        drop(replay.events);
        open.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !info.summary().complete && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        // The first send failed: nothing after it was parsed.
        assert_eq!(info.summary().parsed, 1, "speed {speed}");
    }
}

#[test]
fn a_running_paced_replay_shows_as_running_at_its_speed() {
    let mut app = App::from_capture(
        capture::start(
            Box::new(std::io::Cursor::new(pcap(&[
                (at(0), mdns_frame(&announcement("A"))),
                (at(60_000), mdns_frame(&announcement("B"))),
            ]))),
            "test.pcap".to_string(),
            capture::Options {
                speed: 2.0,
                ..capture::Options::default()
            },
        )
        .unwrap(),
    )
    .unwrap();
    app.tick();
    assert_eq!(diag_value(&app, "replay"), "running, speed 2");
    assert!(app.replay_summary().is_none());
    assert!(app.replay_error().is_none());
}

#[test]
fn headless_a_replay_runs_to_the_end_of_its_capture() {
    let mut app = App::from_capture(
        capture::start(
            Box::new(std::io::Cursor::new(pcap(&[(
                at(0),
                mdns_frame(&announcement("Printer")),
            )]))),
            "test.pcap".to_string(),
            capture::Options {
                speed: 0.0,
                ..capture::Options::default()
            },
        )
        .unwrap(),
    )
    .unwrap();
    app.run(&mut None).unwrap();
    assert_eq!(app.state_dump().services.len(), 1);
    // Later ticks find the replay still over, and stay quiet.
    assert!(!app.tick());
    assert!(app.replay_summary().is_some());
}

#[test]
fn a_replay_never_takes_this_hosts_ifaces_or_addresses() {
    let mut app = replay(pcap(&[]), 0.0, None);
    app.last_ip_refresh = Instant::now() - Duration::from_secs(3600);
    app.tick();
    assert!(app.local_ips.is_empty());
    assert!(app.iface_stats.v4.is_empty() && app.iface_stats.v6.is_empty());
}

#[test]
fn a_live_app_has_no_replay_to_run() {
    let mut app = App::new().unwrap();
    app.replay_to_end();
    assert!(app.replay_summary().is_none());
    assert!(app.replay_error().is_none());
}

#[test]
fn paced_replay_counts_other_traffic_and_delivers_none_of_it() {
    // An ARP frame between two announcements: counted, never delivered.
    let mut arp = vec![0xff; 12];
    arp.extend([0x08, 0x06]);
    arp.extend([0; 28]);
    let app = replay(
        pcap(&[
            (at(0), mdns_frame(&announcement("A"))),
            (at(50), arp),
            (at(100), mdns_frame(&announcement("B"))),
        ]),
        1.0,
        None,
    );
    let cap = app.state_dump().capture.unwrap();
    assert_eq!((cap.parsed, cap.skipped), (2, 1));
}

#[test]
fn a_live_app_stopped_before_its_headless_loop_returns_at_once() {
    let mut app = App::new().unwrap();
    app.running = false;
    app.run(&mut None).unwrap();
}

#[test]
fn a_live_listener_closing_its_channel_ends_no_replay() {
    // Live, a closed channel means the listener stopped: there is no
    // replay to finish, no summary to show.
    let mut app = App::new().unwrap();
    let (tx, rx) = mpsc::channel();
    drop(tx);
    app.rx = rx;
    app.tick();
    assert!(!app.replay_done);
    assert!(app.status_msg.is_none());
}

#[test]
fn first_anchored_fast_replay_starts_now_and_keeps_later_packets_ahead() {
    let app = replay_with(
        Box::new(std::io::Cursor::new(pcap(&[
            (at(0), mdns_frame(&announcement("Old"))),
            (at(100_000), mdns_frame(&announcement("New"))),
        ]))),
        capture::Options {
            speed: 0.0,
            anchor: capture::Anchor::First,
            ..capture::Options::default()
        },
    );
    let dump = app.state_dump();
    let received = |instance: &str| {
        let row = dump
            .services
            .iter()
            .find(|s| s.instance == instance)
            .unwrap()
            .answers
            .iter()
            .find(|r| r.rtype_str == "PTR")
            .unwrap();
        (
            row.received_at.parse::<jiff::Timestamp>().unwrap(),
            row.age_secs,
            row.ttl_remaining,
        )
    };
    let (old_at, old_age, _) = received("Old");
    let (new_at, new_age, new_remaining) = received("New");
    // The first packet is now; the later one keeps its 100 s offset, in
    // the future, and has not started ageing. Compare at the microsecond
    // precision the ISO strings carry — no whole-second truncation, whose
    // boundary could shave or add a second — and allow half a second of
    // slack: each `received_at` is calibrated against the wall clock
    // independently, so a scheduler pause between the clock reads shifts
    // one stamp by the pause. Exact formatting stays pinned in dump.rs
    // with fixed clock inputs.
    let delta_micros = new_at.as_microsecond() - old_at.as_microsecond();
    assert!(
        delta_micros.abs_diff(100_000_000) < 500_000,
        "delta micros: {delta_micros}"
    );
    assert_eq!((old_age, new_age), (0, 0));
    assert_eq!(new_remaining, 4500);
    let now = jiff::Timestamp::now();
    assert!((old_at.as_second() - now.as_second()).abs() <= 1);
    let cap = dump.capture.as_ref().unwrap();
    assert_eq!(cap.replay_anchor, "first");
    assert_eq!(
        diag_value(&app, "replay"),
        "complete, speed 0 (fast, first packet now)"
    );
}

#[test]
fn the_default_fast_replay_anchor_is_the_last_packet() {
    let app = replay(pcap(&[(at(0), mdns_frame(&announcement("A")))]), 0.0, None);
    assert_eq!(app.state_dump().capture.unwrap().replay_anchor, "last");
    assert_eq!(diag_value(&app, "replay"), "complete, speed 0 (fast)");
}

#[test]
fn paced_replay_lasts_the_whole_capture_even_when_it_ends_in_other_traffic() {
    // The capture's last 300 ms hold only ARP: the replay still ends
    // when the capture did, so headless mode doesn't exit early.
    let mut arp = vec![0xff; 12];
    arp.extend([0x08, 0x06]);
    arp.extend([0; 28]);
    let start = Instant::now();
    let app = replay(
        pcap(&[(at(0), mdns_frame(&announcement("A"))), (at(300), arp)]),
        1.0,
        None,
    );
    assert!(
        start.elapsed() >= Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(app.state_dump().capture.unwrap().skipped, 1);
}
