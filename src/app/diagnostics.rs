// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

impl App {
    /// Cumulative per-packet accounting for the diagnostics overlay.
    pub(super) fn note_packet_diagnostics(&mut self, ev: &browse::Event) {
        let now = Instant::now();
        let diag = &mut self.diagnostics;
        diag.bytes_total += ev.raw_bytes.len() as u64;
        diag.packet_times.push_back(now);
        diag.last_packet_at = Some(now);
        diag.records_total += ev.answers.len() as u64;
        for rec in &ev.answers {
            *diag.records_by_type.entry(rec.rtype).or_insert(0) += 1;
            if rec.flush_bit {
                diag.flush_seen += 1;
            }
            if rec.ttl == 0 {
                diag.goodbyes_seen += 1;
            }
        }
        diag.questions_total += ev.questions.len() as u64;
        for q in &ev.questions {
            if q.qu {
                diag.qu_questions_seen += 1;
            } else {
                diag.qm_questions_seen += 1;
            }
        }
        diag.kas_seen += ev.query_kas.len() as u64;
        // Ingress interface of the packet: first record/question/KA. A name
        // that never resolved falls back to the kernel index (`if#7`)
        // so unmapped traffic stays identifiable instead of piling up
        // under one opaque bucket.
        let (iface, ifindex) = ev
            .answers
            .first()
            .or(ev.questions.first())
            .or(ev.query_kas.first())
            .map(|r| (r.iface.as_str(), r.ifindex))
            .unwrap_or(("", 0));
        *diag
            .iface_rx
            .entry(Self::iface_key(iface, ifindex))
            .or_insert(0) += 1;
        diag.count_source(ev.source);
    }

    /// Rows for the diagnostics overlay: `(key, value)` with an empty value
    /// marking a section header. Pure snapshot of cumulative counters plus
    /// live state; cheap enough to rebuild every frame.
    #[cfg(test)]
    pub fn diagnostics_rows(&self) -> Vec<(String, String)> {
        self.diagnostics_rows_in(&self.anomalies())
    }

    /// `diagnostics_rows` over a precomputed finding set (see
    /// `anomaly_counts_in`), so the overlay shares the frame's analyzer run.
    /// The overlay's quick filter (#618) applies.
    pub fn diagnostics_rows_in(&self, found: &[anomalies::Anomaly]) -> Vec<(String, String)> {
        self.note_filter_tier(
            Some(super::input::Overlay::Diagnostics),
            self.filter_diagnostics_rows(self.all_diagnostics_rows(found)),
        )
    }

    /// `diagnostics_rows_in` before the overlay's quick filter.
    pub(super) fn all_diagnostics_rows(
        &self,
        found: &[anomalies::Anomaly],
    ) -> Vec<(String, String)> {
        let mut rows = Vec::new();
        self.append_diagnostics_session_rows(&mut rows);
        self.append_diagnostics_capture_rows(&mut rows);
        self.append_diagnostics_discovery_rows(&mut rows);
        self.append_diagnostics_query_rows(&mut rows);
        self.append_diagnostics_interface_rows(&mut rows);
        self.append_diagnostics_process_rows(&mut rows);
        self.append_diagnostics_anomaly_rows(&mut rows, found);
        rows
    }

    /// Session and traffic rows for the diagnostics overlay.
    fn append_diagnostics_session_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // Session / traffic.
        section(rows, "Session");
        let uptime_secs = self.start_time.elapsed().as_secs();
        kv(rows, "uptime", fmt_age(uptime_secs));
        kv(rows, "packets", self.packet_count.to_string());
        let per_min = if uptime_secs > 0 {
            self.packet_count as f64 * 60.0 / uptime_secs as f64
        } else {
            0.0
        };
        kv(rows, "pkt/min overall", format!("{per_min:.1}"));
        let last_60 = self
            .diagnostics
            .packet_times
            .iter()
            .filter(|t| t.elapsed() <= Duration::from_secs(60))
            .count();
        kv(rows, "pkt/min last 60s", last_60.to_string());
        let avg = self
            .diagnostics
            .bytes_total
            .checked_div(self.packet_count)
            .unwrap_or(0);
        kv(
            rows,
            "bytes",
            format!(
                "{} (avg {avg} B/pkt)",
                fmt_bytes(self.diagnostics.bytes_total)
            ),
        );
        kv(
            rows,
            "last packet",
            self.diagnostics
                .last_packet_at
                .map(|t| format!("{} ago", fmt_age(t.elapsed().as_secs())))
                .unwrap_or_else(|| "—".to_string()),
        );
    }

    /// The replayed capture's rows, right under the session it feeds.
    fn append_diagnostics_capture_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // The capture being replayed (#471), right under the session
        // it feeds.
        if let Some(info) = &self.capture {
            let summary = info.summary();
            section(rows, "Capture");
            kv(rows, "source", info.source.clone());
            kv(
                rows,
                "link type",
                format!("{} ({})", info.linktype_name, info.linktype_code),
            );
            kv(
                rows,
                "packets",
                format!(
                    "{} read, {} mDNS, {} parsed, {} malformed, {} skipped",
                    summary.packets,
                    summary.mdns_candidates,
                    summary.parsed,
                    summary.malformed,
                    summary.skipped
                ),
            );
            kv(
                rows,
                "span",
                match summary.first_ts {
                    Some(first) => format!(
                        "{:.3}s from {}",
                        summary.span().as_secs_f64(),
                        dump::system_time_to_iso(crate::capture::Summary::wall_clock(first))
                    ),
                    None => "—".to_string(),
                },
            );
            let state = if let Some(e) = &summary.error {
                format!("stopped early ({e})")
            } else if self.replay_done {
                "complete".to_string()
            } else {
                "running".to_string()
            };
            let speed = if info.speed > 0.0 {
                format!("speed {}", info.speed)
            } else if info.anchor == crate::capture::Anchor::First {
                "speed 0 (fast, first packet now)".to_string()
            } else {
                "speed 0 (fast)".to_string()
            };
            let cut = if summary.truncated {
                ", ends mid-record"
            } else {
                ""
            };
            kv(rows, "replay", format!("{state}, {speed}{cut}"));
        }
    }

    /// Discovery and record counters for the diagnostics overlay.
    fn append_diagnostics_discovery_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // Discovery.
        section(rows, "Discovery");
        let (services_gone, hosts_gone, unresolved_gone) = self.gone_counts();
        kv(
            rows,
            "services",
            format!(
                "{} ({} live, {services_gone} gone)",
                self.services.len(),
                self.services.len().saturating_sub(services_gone),
            ),
        );
        kv(
            rows,
            "out-of-scope sightings / dropped",
            format!(
                "{} / {}",
                self.sightings.len(),
                self.diagnostics.sightings_dropped
            ),
        );
        let (tx_v4, tx_v6) = self.query_tx.transmit().flags();
        let state = |ok: bool| if ok { "ok" } else { "paused" };
        kv(
            rows,
            "transmit",
            format!("v4 {} · v6 {}", state(tx_v4), state(tx_v6)),
        );
        kv(
            rows,
            "services ever / expired",
            format!(
                "{} / {}",
                self.diagnostics.services_seen_total, self.diagnostics.services_expired_total
            ),
        );
        kv(
            rows,
            "hosts",
            // The `(enumeration)` group is navigation, not a host.
            format!(
                "{} ({hosts_gone} gone)",
                self.group_labels()
                    .iter()
                    .filter(|l| *l != ENUM_HOST)
                    .count()
            ),
        );
        kv(
            rows,
            "types / enum",
            format!(
                "{} / {}",
                self.scheduler.known_types().len(),
                self.live_enum_types().len()
            ),
        );
        for entry in &self.enum_entries {
            // The row's PTRs are the cache's, filed under the
            // enumeration name (#462).
            let answers = self.records.ptrs_of_type(&entry.name);
            let live_answers = answers.iter().filter(|r| r.is_live()).count();
            let mut eq = HashSet::new();
            for q in &entry.questions {
                if q.source != SELF_SOURCE {
                    eq.insert(q.source);
                }
            }
            kv(
                rows,
                &format!("enum {}", entry.name.trim_end_matches('.')),
                format!(
                    "{} Q current ({} queriers) · {} answers ({} live)",
                    entry.questions.len(),
                    eq.len(),
                    answers.len(),
                    live_answers,
                ),
            );
        }
        kv(
            rows,
            "unresolved inst",
            format!(
                "{} ({unresolved_gone} gone)",
                self.unresolved_instances.len()
            ),
        );
        let (live, expired, goodbye) = self.current_record_liveness();
        kv(
            rows,
            "answers current",
            format!("{live} live, {expired} expired, {goodbye} goodbye"),
        );
        kv(
            rows,
            "answers ever",
            format!(
                "{} (PTR {} · SRV {} · TXT {} · A {} · AAAA {} · other {})",
                self.diagnostics.records_total,
                self.diagnostics
                    .records_by_type
                    .get(&rtype::PTR)
                    .copied()
                    .unwrap_or(0),
                self.diagnostics
                    .records_by_type
                    .get(&rtype::SRV)
                    .copied()
                    .unwrap_or(0),
                self.diagnostics
                    .records_by_type
                    .get(&rtype::TXT)
                    .copied()
                    .unwrap_or(0),
                self.diagnostics
                    .records_by_type
                    .get(&rtype::A)
                    .copied()
                    .unwrap_or(0),
                self.diagnostics
                    .records_by_type
                    .get(&rtype::AAAA)
                    .copied()
                    .unwrap_or(0),
                self.other_records_total(),
            ),
        );
        let flush_pct = if self.diagnostics.records_total > 0 {
            self.diagnostics.flush_seen as f64 * 100.0 / self.diagnostics.records_total as f64
        } else {
            0.0
        };
        kv(
            rows,
            "flush-bit / goodbyes",
            format!(
                "{:.0}% flush · {} goodbyes",
                flush_pct, self.diagnostics.goodbyes_seen
            ),
        );
        let current_q: usize = self
            .services
            .iter()
            .map(|s| s.questions.len())
            .sum::<usize>()
            + self
                .enum_entries
                .iter()
                .map(|e| e.questions.len())
                .sum::<usize>();
        let mut queriers = HashSet::new();
        for s in &self.services {
            for q in &s.questions {
                // Own inferred sends are demand, not queriers.
                if q.source != SELF_SOURCE {
                    queriers.insert(q.source);
                }
            }
        }
        for e in &self.enum_entries {
            for q in &e.questions {
                if q.source != SELF_SOURCE {
                    queriers.insert(q.source);
                }
            }
        }
        // One-shot resolvers (§5.1) ask from ephemeral ports; the rest are
        // full queriers on 5353. Quiet when none, to keep the common line.
        let one_shots = queriers
            .iter()
            .filter(|q| anomalies::is_one_shot_querier(q))
            .count();
        let querier_breakdown = if one_shots > 0 {
            format!(", {one_shots} one-shot")
        } else {
            String::new()
        };
        kv(
            rows,
            "questions",
            format!(
                "{current_q} current ({} queriers{querier_breakdown}) · {} ever ({} QU / {} QM) · {} KAs seen",
                queriers.len(),
                self.diagnostics.questions_total,
                self.diagnostics.qu_questions_seen,
                self.diagnostics.qm_questions_seen,
                self.diagnostics.kas_seen,
            ),
        );
    }

    /// Query engine rows for the diagnostics overlay.
    fn append_diagnostics_query_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // Query engine.
        section(rows, "Queries");
        // Scheduled sends only: suppression applies to due queries, never
        // to manual ones (#394).
        let scheduled = self.diagnostics.q_sent_continuous + self.diagnostics.q_sent_maintenance;
        let sent = scheduled + self.diagnostics.q_sent_manual;
        let supp = self.diagnostics.suppressed_continuous + self.diagnostics.suppressed_maintenance;
        let supp_pct = if scheduled + supp > 0 {
            supp as f64 * 100.0 / (scheduled + supp) as f64
        } else {
            0.0
        };
        kv(
            rows,
            "sent",
            format!(
                "{sent} ({} continuous · {} maintenance · {} manual · {} QU)",
                self.diagnostics.q_sent_continuous,
                self.diagnostics.q_sent_maintenance,
                self.diagnostics.q_sent_manual,
                self.diagnostics.qu_sent
            ),
        );
        kv(
            rows,
            "suppressed queries",
            format!(
                "{supp} total · {} last 60s · {supp_pct:.0}% of due queries asked by a neighbor first",
                self.suppressions_last_60s(),
            ),
        );
        kv(
            rows,
            "KAs attached",
            format!(
                "{} ({:.1}/query)",
                self.diagnostics.ka_sent,
                if sent > 0 {
                    self.diagnostics.ka_sent as f64 / sent as f64
                } else {
                    0.0
                }
            ),
        );
        // Counted as the scheduler overlay lists them (#652), never the
        // internal maps.
        let tally = self.schedule_tally(&self.build_interest_index());
        // A transmit hold leaves nothing asking: the paused count stands
        // in for the histogram rather than beside "no interests".
        let intervals = match tally.paused {
            0 => interval_histogram(&tally.continuous_intervals),
            n if tally.continuous == 0 => format!("{n} paused"),
            n => format!(
                "{} · {n} paused",
                interval_histogram(&tally.continuous_intervals)
            ),
        };
        kv(
            rows,
            "continuous interests",
            format!(
                "{} · next in {} · {intervals}",
                tally.continuous,
                next_due_in(tally.continuous_next_due),
            ),
        );
        kv(
            rows,
            "cache refresh",
            format!(
                "{} pending · {} overdue · {}",
                tally.refresh,
                tally.refresh_overdue,
                miss_histogram(&tally.refresh_misses)
            ),
        );
    }

    /// Interface and traffic-source rows for the diagnostics overlay.
    fn append_diagnostics_interface_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // Interfaces.
        section(rows, "Interfaces");
        kv(rows, "local addrs", self.local_ips.len().to_string());
        let v4names: Vec<String> = self.iface_stats.v4.iter().map(|(n, _)| n.clone()).collect();
        let v6names: Vec<String> = self.iface_stats.v6.iter().map(|(n, _)| n.clone()).collect();
        if let Some(sel) = &self.interfaces {
            let mut names: Vec<&str> = sel.iter().map(String::as_str).collect();
            names.sort();
            kv(rows, "selected", names.join(", "));
        }
        kv(
            rows,
            "usable v4",
            if v4names.is_empty() {
                "—".to_string()
            } else {
                v4names.join(", ")
            },
        );
        kv(
            rows,
            "usable v6",
            if v6names.is_empty() {
                "—".to_string()
            } else {
                v6names.join(", ")
            },
        );
        kv(
            rows,
            "skipped / inactive",
            format!(
                "{}/{}",
                if self.iface_stats.skipped.is_empty() {
                    "—".to_string()
                } else {
                    self.iface_stats.skipped.join(", ")
                },
                if self.iface_stats.inactive.is_empty() {
                    "—".to_string()
                } else {
                    self.iface_stats.inactive.join(", ")
                }
            ),
        );
        kv(
            rows,
            "fan-out per query",
            format!(
                "{} v4 + {} v6 copies",
                v4names.len().max(1),
                v6names.len().max(1)
            ),
        );
        kv(rows, "refused off-link", self.offlink_row());
        kv(rows, "malformed packets", self.malformed_row());
        kv(rows, "ignored opcode", self.opcode_ignored_row());
        let mut iface_rows: Vec<(&String, &u64)> = self.diagnostics.iface_rx.iter().collect();
        iface_rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (iface, count) in iface_rows.iter().take(8) {
            kv(rows, &format!("rx {iface}"), count.to_string());
        }
        if iface_rows.len() > 8 {
            kv(
                rows,
                "rx more interfaces",
                format!("+{} more", iface_rows.len() - 8),
            );
        }
        let mut talkers: Vec<(&std::net::SocketAddr, &u64)> =
            self.diagnostics.source_rx.iter().collect();
        talkers.sort_by(|a, b| b.1.cmp(a.1));
        for (src, count) in talkers.iter().take(5) {
            kv(rows, &format!("talker {src}"), format!("{count} pkts"));
        }
    }

    /// mex's own resource usage, sampled live per open frame (one cheap
    /// rusage read plus a small procfs read on Linux). Nothing measurable
    /// (Windows): no section at all.
    fn append_diagnostics_process_rows(&self, rows: &mut Vec<(String, String)>) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        // mex's own cost, sampled live per open frame (one cheap
        // rusage read plus a small procfs read on Linux): the network
        // sections above, then the tool. Nothing measurable
        // (Windows): no section at all.
        let process = rusage::rows(&rusage::sample());
        if !process.is_empty() {
            section(rows, "Process");
            rows.extend(process);
        }
    }

    /// Anomalies last: only the session-wide summary. Each finding sits
    /// next to its owner in the main panes (#248), and `Ctrl+J` dumps the
    /// full list.
    fn append_diagnostics_anomaly_rows(
        &self,
        rows: &mut Vec<(String, String)>,
        found: &[anomalies::Anomaly],
    ) {
        let section = |rows: &mut Vec<(String, String)>, name: &str| {
            rows.push((name.to_string(), String::new()));
        };
        let kv = |rows: &mut Vec<(String, String)>, k: &str, v: String| {
            rows.push((k.to_string(), v));
        };
        // Anomalies last: only the session-wide summary. Each finding
        // sits next to its owner in the main panes (#248), and `Ctrl+J`
        // dumps the full list.
        section(rows, "Anomalies");
        // One question filed on several services is one finding here:
        // the overlay is session-wide, not per service.
        let collapsed = anomalies::collapse_questions(found);
        let errors = collapsed
            .iter()
            .filter(|(a, _)| matches!(a.severity, anomalies::Severity::Error))
            .count();
        let warnings = collapsed
            .iter()
            .filter(|(a, _)| matches!(a.severity, anomalies::Severity::Warning))
            .count();
        let infos = collapsed.len().saturating_sub(errors + warnings);
        kv(
            rows,
            "summary",
            if !self.findings_enabled {
                // Nothing was checked: not the same as a clean network.
                "off (F or --no-findings)".to_string()
            } else if collapsed.is_empty() {
                "none".to_string()
            } else {
                format!("{errors} error · {warnings} warning · {infos} info")
            },
        );
    }

    pub(super) fn current_record_liveness(&self) -> (usize, usize, usize) {
        let mut live = 0;
        let mut expired = 0;
        let mut goodbye = 0;
        let mut count = |rec: &browse::RawRecord| match record_liveness(rec) {
            RecordLiveness::Live => live += 1,
            RecordLiveness::Expired => expired += 1,
            RecordLiveness::Goodbye => goodbye += 1,
        };
        // The service views: each service's own rows plus its hosts',
        // so a shared host row counts once per service showing it, as
        // the per-service copies did (#460).
        let reverse = self.reverse_owners();
        for svc in &self.services {
            for rec in self.service_answers_with(svc, &reverse) {
                count(rec);
            }
        }
        for entry in &self.enum_entries {
            // Enumeration rows are views over the cache's PTR store
            // (#462); their rows count like the copies' did.
            for rec in self.records.ptrs_of_type(&entry.name) {
                count(rec);
            }
        }
        (live, expired, goodbye)
    }

    pub(super) fn other_records_total(&self) -> u64 {
        self.diagnostics
            .records_by_type
            .iter()
            .filter(|(t, _)| {
                !matches!(
                    **t,
                    rtype::PTR | rtype::SRV | rtype::TXT | rtype::A | rtype::AAAA
                )
            })
            .map(|(_, c)| *c)
            .sum()
    }

    pub(super) fn suppressions_last_60s(&self) -> usize {
        self.diagnostics
            .suppressed_times
            .iter()
            .filter(|t| t.elapsed() <= Duration::from_secs(60))
            .count()
    }

    /// RFC 6762 §11 refusal counter: unicast-destination packets from
    /// off-link sources, silently discarded by the listeners.
    pub(super) fn offlink_row(&self) -> String {
        let total = self.drop_stats.total();
        match self.drop_stats.last() {
            Some((src, at)) => format!(
                "{total} total · last {src} {} ago",
                fmt_age(at.elapsed().as_secs())
            ),
            None => format!("{total} total"),
        }
    }

    /// Message-level decode failures: counted in the listener thread so
    /// a garbage storm reads differently from a quiet network.
    pub(super) fn malformed_row(&self) -> String {
        let total = self.drop_stats.malformed_total();
        match self.drop_stats.malformed_last() {
            Some((src, at)) => format!(
                "{total} total · last {src} {} ago",
                fmt_age(at.elapsed().as_secs())
            ),
            None => format!("{total} total"),
        }
    }

    /// Messages with a non-zero OPCODE, silently ignored (RFC 6762 §18.3)
    /// but counted, so a device sending them stays identifiable.
    pub(super) fn opcode_ignored_row(&self) -> String {
        let total = self.diagnostics.opcode_ignored;
        match self.diagnostics.opcode_ignored_last {
            Some((src, at)) => format!(
                "{total} total · last {src} {} ago",
                fmt_age(at.elapsed().as_secs())
            ),
            None => format!("{total} total"),
        }
    }
}

/// Time until the soonest continuous query is due: milliseconds under a
/// second, an age above.
fn next_due_in(due: Option<Instant>) -> String {
    let Some(due) = due else {
        return "—".to_string();
    };
    let d = due.saturating_duration_since(Instant::now());
    if d.as_millis() < 1000 {
        format!("{}ms", d.as_millis())
    } else {
        fmt_age(d.as_secs())
    }
}

/// The continuous queries' intervals bucketed (seconds, minutes, an
/// hour), shortest first: `2s×2 3m×1 1h×1`.
fn interval_histogram(intervals: &[Duration]) -> String {
    if intervals.is_empty() {
        return "no interests".to_string();
    }
    let mut buckets: BTreeMap<u64, usize> = BTreeMap::new();
    for i in intervals {
        let secs = i.as_secs();
        let bucket = if secs >= 3600 {
            3600
        } else if secs >= 60 {
            secs / 60 * 60
        } else {
            secs
        };
        *buckets.entry(bucket).or_insert(0) += 1;
    }
    buckets
        .into_iter()
        .map(|(secs, count)| {
            let label = if secs >= 3600 {
                "1h".to_string()
            } else if secs >= 60 {
                format!("{}m", secs / 60)
            } else {
                format!("{secs}s")
            };
            format!("{label}×{count}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Cache refreshes by attempts already spent (`ScheduleTally::refresh_misses`).
fn miss_histogram(misses: &[usize; 4]) -> String {
    if misses.iter().all(|&n| n == 0) {
        return "none unanswered".to_string();
    }
    format!(
        "miss×1:{} ×2:{} ×3:{} ×4:{}",
        misses[0], misses[1], misses[2], misses[3]
    )
}
