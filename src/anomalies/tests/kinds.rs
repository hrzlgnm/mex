// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use std::collections::HashSet;

/// Each variant's position in `AnomalyKind::ALL`. The match is
/// exhaustive, so a new kind fails to compile here until it gets an arm,
/// and the test below fails until it is in `ALL` too.
fn declared_index(kind: AnomalyKind) -> usize {
    match kind {
        AnomalyKind::UnresolvedSrvTarget => 0,
        AnomalyKind::UnicastStyleResponse => 1,
        AnomalyKind::UnsupportedType => 2,
        AnomalyKind::UnsupportedQuestion => 3,
        AnomalyKind::NsecInvertedBitmap => 4,
        AnomalyKind::TtlLow => 5,
        AnomalyKind::TtlHigh => 6,
        AnomalyKind::TtlMismatch => 7,
        AnomalyKind::TtlUnstable => 8,
        AnomalyKind::NonUtf8 => 9,
        AnomalyKind::SharedFlush => 10,
        AnomalyKind::NoFlush => 11,
        AnomalyKind::TxtOversize => 12,
        AnomalyKind::SrvTarget => 13,
        AnomalyKind::SrvPriorityWeight => 14,
        AnomalyKind::TypeFormat => 15,
        AnomalyKind::EnumSubtype => 16,
        AnomalyKind::ConflictingAnswers => 17,
        AnomalyKind::QueryRateLimit => 18,
        AnomalyKind::MulticastStorm => 19,
        AnomalyKind::QueryAaBit => 20,
        AnomalyKind::MisplacedKnownAnswer => 21,
        AnomalyKind::KnownAnswerIgnored => 22,
    }
}

#[test]
fn all_lists_every_kind_once() {
    let indices: Vec<usize> = AnomalyKind::ALL.into_iter().map(declared_index).collect();
    assert_eq!(indices, (0..AnomalyKind::ALL.len()).collect::<Vec<_>>());
}

#[test]
fn every_kind_has_its_own_name() {
    let names: HashSet<&str> = AnomalyKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(names.len(), AnomalyKind::ALL.len());
}
