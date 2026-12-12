// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Passive Observation Of Failures (RFC 6762 §10.5, #723): other hosts'
//! queries that a cached record should have drawn as a multicast answer,
//! with no multicast response carrying it within ten seconds, are
//! failures; two flush the record before its TTL runs out. mex sends no
//! query of its own to confirm (§10.5 SHOULD NOT).
//!
//! The pending queries and failure counts live here, keyed by the exact
//! record on one interface; the rows they flush live in the cache's
//! stores (`RecordCache::poof_observe`, `RecordCache::poof_judge`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::anomalies;
use crate::browse::{self, rtype};

/// How long a responder has to answer a query multicast (§10.5).
pub(super) const ANSWER_WINDOW: Duration = Duration::from_secs(10);

/// Unanswered queries that flush a record: more than §10.5's minimum of
/// two, as mDNSResponder (`MaxUnansweredQueries`, 4) and avahi (5) do,
/// so one or two lost packets don't flush a live record. Failures never
/// lapse; only the record arriving again starts the count over.
const FAILURES_TO_FLUSH: u8 = 4;

/// Records larger than this a query doesn't expect: responders often
/// leave them out of a multicast answer that has to fit one packet
/// (mDNSResponder's `SmallRecordLimit`).
pub(super) const LARGE_RECORD: usize = 1024;

/// A responder MUST NOT multicast a record on an interface within a
/// second of its last multicast there (RFC 6762 §6): a query arriving
/// that soon after the record was multicast expects no answer.
pub(super) const MULTICAST_RATE: Duration = Duration::from_secs(1);

/// How far behind the wall clock a live eviction pass judges: packets
/// the listener read in that time may not be drained yet.
pub(super) const JUDGE_GRACE: Duration = Duration::from_secs(1);

/// Records with pending queries or failures at once: bounds the state
/// against a flood of queries for many names, like the other per-record
/// maps. New records are not tracked while it is full.
pub(super) const POOF_CAP: usize = 4096;

/// One record on one interface and address family: ASCII-folded owner
/// name, type, rdata (a PTR target folded too, as the cache's identity
/// folds it), ingress interface (name and IPv6 index) and whether it was
/// heard over IPv6. A query over one family expects nothing of a record
/// heard over the other: an IPv4-only responder never hears an IPv6
/// query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RecordKey {
    pub(super) name: String,
    pub(super) rtype: u16,
    pub(super) rdata: String,
    pub(super) iface: String,
    pub(super) ifindex: u32,
    pub(super) v6: bool,
}

impl RecordKey {
    pub(super) fn of(rec: &browse::RawRecord) -> Self {
        let rdata = if rec.rtype == rtype::PTR {
            match &rec.ptr_target_labels {
                // Escaped as the cache renders names, so a dot inside a
                // label (RFC 6763 §4.1.1) keeps its label boundary.
                Some(labels) => labels
                    .iter()
                    .map(|l| browse::escape_label(&String::from_utf8_lossy(l)).to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join("."),
                None => rec.rdata.to_ascii_lowercase(),
            }
        } else if matches!(
            rec.rtype,
            rtype::SRV | rtype::CNAME | rtype::NS | rtype::NSEC
        ) {
            // Names inside the rdata compare ASCII case-insensitively
            // (RFC 6762 §16), as a known answer listing one must.
            rec.rdata.to_ascii_lowercase()
        } else {
            rec.rdata.clone()
        };
        Self {
            name: anomalies::name_key(&rec.name),
            rtype: rec.rtype,
            rdata,
            iface: rec.iface.clone(),
            ifindex: rec.ifindex,
            v6: rec.source.is_ipv6(),
        }
    }

    /// Whether `rec` is this record as heard on this interface.
    pub(super) fn matches(&self, rec: &browse::RawRecord) -> bool {
        *self == Self::of(rec)
    }
}

/// The queries waiting on one record and the failures it has had.
#[derive(Debug, Default)]
struct Watch {
    /// Arrival time of each query still waiting for an answer, in
    /// arrival order; queries within `MULTICAST_RATE` of the last one
    /// are one entry, so a flood of queries can't grow it.
    pending: Vec<Instant>,
    failures: u8,
    /// Arrival time of the query behind the last failure counted.
    last_failure: Option<Instant>,
    /// When the record last arrived by multicast, whichever row now
    /// holds it (a later unicast copy may have replaced that row).
    last_multicast: Option<Instant>,
}

impl Watch {
    /// Whether the watch holds nothing worth keeping as of `now`.
    fn is_idle(&self, now: Instant) -> bool {
        self.pending.is_empty()
            && self.failures == 0
            && self
                .last_multicast
                .is_none_or(|at| now.saturating_duration_since(at) > MULTICAST_RATE)
    }
}

/// Pending queries and failure counts per record (`RecordKey`).
#[derive(Debug, Default)]
pub(super) struct Poof {
    watches: HashMap<RecordKey, Watch>,
}

impl Poof {
    /// A counting query that arrived `at` expects `key`, unless the
    /// record arrived by multicast within the last second (§6: the
    /// responder may not multicast it again yet) or another query did
    /// within a second (one failure at most, as `judge` counts them).
    pub(super) fn expect(&mut self, key: RecordKey, at: Instant) {
        if !self.watches.contains_key(&key) && self.watches.len() >= POOF_CAP {
            return;
        }
        let watch = self.watches.entry(key).or_default();
        let since = |t: Instant| at.saturating_duration_since(t);
        // Inclusive for the multicast arrival, as the cache's own §6
        // check; exclusive for the last pending query, matching how
        // `judge` counts failures, so queries a second apart stay two.
        if watch
            .last_multicast
            .is_some_and(|t| since(t) <= MULTICAST_RATE)
            || watch
                .pending
                .last()
                .is_some_and(|&t| since(t) < MULTICAST_RATE)
        {
            return;
        }
        watch.pending.push(at);
    }

    /// The record `key` arrived by multicast `at`: whatever waited on it
    /// is answered, and its failures start over.
    pub(super) fn answered(&mut self, key: RecordKey, at: Instant) {
        if !self.watches.contains_key(&key) && self.watches.len() >= POOF_CAP {
            return;
        }
        *self.watches.entry(key).or_default() = Watch {
            last_multicast: Some(at),
            ..Watch::default()
        };
    }

    /// Count every query left unanswered past its window as of `now`, and
    /// return each record that reached its failures to flush with the
    /// instant it did (its last failing query's window end), forgetting
    /// it.
    pub(super) fn judge(&mut self, now: Instant) -> Vec<(RecordKey, Instant)> {
        let mut flush = Vec::new();
        self.watches.retain(|key, watch| {
            let overdue = watch
                .pending
                .iter()
                .take_while(|at| now.saturating_duration_since(**at) > ANSWER_WINDOW)
                .count();
            for at in watch.pending.drain(..overdue) {
                // Queries within a second of the last failed one are one
                // failure: a dual-stack querier's IPv4 and IPv6 copies, or
                // a burst, a responder may answer once (§6).
                if watch
                    .last_failure
                    .is_some_and(|last| at.saturating_duration_since(last) < MULTICAST_RATE)
                {
                    continue;
                }
                watch.last_failure = Some(at);
                watch.failures = watch.failures.saturating_add(1);
                if watch.failures >= FAILURES_TO_FLUSH {
                    flush.push((key.clone(), at + ANSWER_WINDOW));
                    return false;
                }
            }
            true
        });
        flush
    }

    /// Keep only the records `keep` says still have a live row (an
    /// expired, flushed or withdrawn record has nothing left to flush)
    /// and that still hold something as of `now`.
    pub(super) fn retain(&mut self, now: Instant, mut keep: impl FnMut(&RecordKey) -> bool) {
        self.watches
            .retain(|key, watch| !watch.is_idle(now) && keep(key));
    }
}
