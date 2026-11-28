// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::capture::{fast_base, Info, Summary};
use std::time::Instant;

#[test]
fn fast_replay_anchors_the_span_so_its_latest_packet_is_now() {
    let now = Instant::now();
    assert_eq!(
        fast_base(now, Duration::from_secs(5)),
        Some(now - Duration::from_secs(5))
    );
    assert_eq!(fast_base(now, Duration::ZERO), Some(now));
}

#[test]
fn a_span_past_what_the_clock_reaches_back_has_no_anchor() {
    // No clock reaches back this far: the packets are stamped now.
    assert_eq!(fast_base(Instant::now(), Duration::MAX), None);
}

#[test]
fn a_summary_poisoned_by_a_panic_still_reads_and_updates() {
    let info = std::sync::Arc::new(Info {
        source: "test.pcap".to_string(),
        speed: 0.0,
        anchor: crate::capture::Anchor::Last,
        linktype_name: "ETHERNET",
        linktype_code: 1,
        summary: std::sync::Mutex::new(Summary::default()),
    });
    let poisoner = info.clone();
    let _ = std::thread::spawn(move || {
        let _guard = poisoner.summary.lock().unwrap();
        panic!("poison the summary");
    })
    .join();
    assert!(info.summary.is_poisoned());
    info.update(|s| s.packets = 3);
    assert_eq!(info.summary().packets, 3);
}
