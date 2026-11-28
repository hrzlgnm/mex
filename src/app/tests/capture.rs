// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Capture replay (#471): a pcap file through the app's ingest path,
//! observed through the state dump and diagnostics.

use super::*;
use crate::capture;
use simple_dns::{rdata, Name, Packet, ResourceRecord, CLASS};
use std::time::Duration;

const T0: u64 = 1_700_000_000;

fn announcement(instance: &str) -> Vec<u8> {
    let full = format!("{instance}._http._tcp.local");
    let mut p = Packet::new_reply(0);
    p.answers.push(ResourceRecord::new(
        Name::new_unchecked("_http._tcp.local"),
        CLASS::IN,
        4500,
        rdata::RData::PTR(Name::new_unchecked(&full).into()),
    ));
    let mut srv = ResourceRecord::new(
        Name::new_unchecked(&full),
        CLASS::IN,
        120,
        rdata::RData::SRV(rdata::SRV {
            priority: 0,
            weight: 0,
            port: 80,
            target: Name::new_unchecked("host.local"),
        }),
    );
    srv.cache_flush = true;
    p.answers.push(srv);
    let mut a = ResourceRecord::new(
        Name::new_unchecked("host.local"),
        CLASS::IN,
        120,
        rdata::RData::A(rdata::A {
            address: u32::from(std::net::Ipv4Addr::new(192, 168, 1, 7)),
        }),
    );
    a.cache_flush = true;
    p.additional_records.push(a);
    p.build_bytes_vec().unwrap()
}

/// An Ethernet/IPv4/UDP frame to the mDNS group from 192.168.1.7.
fn mdns_frame(payload: &[u8]) -> Vec<u8> {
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
fn pcap(packets: &[(Duration, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(4u16.to_le_bytes());
    out.extend([0; 8]);
    out.extend(65535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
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
    let replay = capture::start(
        Box::new(std::io::Cursor::new(bytes)),
        "test.pcap".to_string(),
        speed,
        iface.map(str::to_string),
    )
    .unwrap();
    let mut app = App::from_capture(replay).unwrap();
    app.replay_to_end();
    app
}

fn at(offset_ms: u64) -> Duration {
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
    let age = |instance: &str| {
        dump.services
            .iter()
            .find(|s| s.instance == instance)
            .unwrap()
            .answers
            .iter()
            .find(|r| r.rtype_str == "PTR")
            .unwrap()
            .age_secs
    };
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
    let age = |instance: &str| {
        dump.services
            .iter()
            .find(|s| s.instance == instance)
            .unwrap()
            .answers
            .iter()
            .find(|r| r.rtype_str == "PTR")
            .unwrap()
            .age_secs
    };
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
        0.0,
        None,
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
