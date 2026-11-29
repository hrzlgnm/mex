// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Query header checks over the retained packets: header bits a querier
//! must not set (RFC 6762 §18, #423).

use super::rate::QuestionTally;
use super::*;
use crate::browse::Event;

/// How often one question went out with the AA bit set.
#[derive(Default)]
struct AaCount {
    /// Query packets carrying the question.
    queries: usize,
    /// Those of them with the AA bit set.
    authoritative: usize,
}

/// `query-aa-bit` (#423): a querier setting the Authoritative Answer bit
/// in a query breaks RFC 6762 §18.4 (MUST be zero in queries; receivers
/// ignore it). Every querier is held to it, one-shot or probing alike.
/// Each finding goes on the querier's Questions row of every service the
/// question files under, with how many of that question's retained
/// queries carried the bit, counted per link as `QuestionTally` says.
pub(super) fn check_query_aa_bit(
    questions: &[QuestionView<'_>],
    events: &[Event],
    out: &mut Vec<Anomaly>,
) {
    // Nearly every querier keeps AA clear: count nothing until one
    // retained query has it set.
    if questions.is_empty() || !events.iter().any(Event::is_authoritative_query) {
        return;
    }
    let mut counts = QuestionTally::<AaCount>::new();
    for ev in events {
        let aa = usize::from(ev.is_authoritative_query());
        counts.add_packet(ev, |count, _| {
            count.queries += 1;
            count.authoritative += aa;
        });
    }
    for q in questions {
        let Some(count) = counts.get(q) else {
            continue;
        };
        if count.authoritative == 0 {
            continue;
        }
        let noun = if count.queries == 1 {
            "query"
        } else {
            "queries"
        };
        out.push(Anomaly {
            host: None,
            sends: Vec::new(),
            kind: AnomalyKind::QueryAaBit,
            severity: Severity::Warning,
            service: q.service.clone(),
            record_name: Some(q.name.to_string()),
            rtype: Some(q.rtype),
            rtype_str: Some(q.rtype_str.to_string()),
            rdata: None,
            source: Some(q.source_label.clone()),
            message: format!(
                "AA bit set in {} of {} {noun} (must be zero in queries)",
                count.authoritative, count.queries
            ),
            rfc: "RFC 6762 §18.4",
            requirement: "MUST",
            response: None,
            responders: Vec::new(),
        });
    }
}
