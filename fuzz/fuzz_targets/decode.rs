// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Fuzzes the decoder for received packets through `parse_packet`, as live
//! capture calls it; capture replay calls the `parse_packet_at` it wraps.
//! A rejected packet is fine; an accepted one must not contradict itself.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use browse::{Event, RawRecord, RecordField};
use libfuzzer_sys::fuzz_target;

/// mex is a binary without a library, so its modules are included by
/// path. The inline module makes their own submodules resolve.
#[allow(dead_code, unused_imports)]
#[path = "../../src"]
mod mex {
    pub mod anomalies;
    pub mod browse;
}
// They refer to each other from the crate root.
use mex::{anomalies, browse};

fuzz_target!(|raw: &[u8]| {
    let Some(event) = parse(raw) else { return };
    let sections = [
        &event.answers,
        &event.query_kas,
        &event.query_authority,
        &event.query_additional,
    ];
    // Known answers and out-of-scope types carry no hex pane bytes.
    for record in sections
        .into_iter()
        .flatten()
        .filter(|r| !r.wire.is_empty())
    {
        check_ranges(
            &browse::record_fields(&record.wire, record.rtype),
            &record.wire,
        );
        check_round_trip(record);
    }
    for question in &event.questions {
        if let Some(fields) = browse::question_fields(raw, &question.name, &question.rtype_str) {
            check_ranges(&fields, raw);
        }
    }
});

fn parse(raw: &[u8]) -> Option<Event> {
    let source = SocketAddr::from(([192, 0, 2, 1], 5353));
    let group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251));
    browse::parse_packet(raw, source, group, "fuzz0", 1)
}

fn check_ranges(fields: &[RecordField], bytes: &[u8]) {
    for field in fields {
        assert!(
            field.start <= field.end && field.end <= bytes.len(),
            "{field:?} outside {} bytes",
            bytes.len()
        );
    }
}

/// The hex pane's bytes must decode to the record they stand for.
fn check_round_trip(record: &RawRecord) {
    // A response with one answer.
    let mut raw = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    raw.extend_from_slice(&record.wire);
    let event = parse(&raw).expect("hex pane bytes decode");
    let [again] = &event.answers[..] else {
        panic!("one record expected, got {:?}", event.answers);
    };
    assert_eq!(again.owner_labels, record.owner_labels);
    assert_eq!(again.name, record.name);
    assert_eq!(again.rtype, record.rtype);
    assert_eq!(again.ttl, record.ttl);
    assert_eq!(again.flush_bit, record.flush_bit);
    assert_eq!(again.rdata, record.rdata);
    assert_eq!(again.ptr_target_labels, record.ptr_target_labels);
    assert_eq!(again.invalid_utf8, record.invalid_utf8);
    // Row text is lossy, the bytes are not.
    assert_eq!(again.wire, record.wire);
}
