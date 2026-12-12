// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::browse::rtype;

impl App {
    /// Live TXT pairs, deduped and sorted by key (expired and goodbye
    /// rows omitted). High-entropy values are redacted (keys kept) so
    /// dumps are safe to share; dedup runs after redaction so identical
    /// keys collapse to one `key=*REDACTED*` row. TXT rows are the
    /// instance's in the cache (#461).
    pub(super) fn txt_records_for_dump(&self, svc: &ServiceEntry) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rec in self
            .records
            .instance_rows(&service_key(&svc.instance, &svc.service_type))
        {
            if rec.rtype != rtype::TXT || rec.ttl == 0 {
                continue;
            }
            if !rec.is_live() {
                continue;
            }
            for pair in rec.rdata.split("; ") {
                if pair.is_empty() {
                    continue;
                }
                let redacted = dump::redact_txt_value(pair);
                if seen.insert(redacted.clone()) {
                    out.push(redacted);
                }
            }
        }
        out.sort_by(|a, b| {
            let ka = a.split('=').next().unwrap_or(a);
            let kb = b.split('=').next().unwrap_or(b);
            ka.cmp(kb)
        });
        out
    }

    pub(super) fn dump_answer_row(rec: &browse::RawRecord, book: &AddressBook) -> dump::DumpAnswer {
        let device = book.resolve(rec.source.ip(), &rec.iface, rec.ifindex);
        // One clock read for every time field, so a flush taking effect
        // mid-row can't leave TTL left beside a flush already past.
        let now = Instant::now();
        dump::DumpAnswer {
            source_names: device.as_ref().map(|d| d.names.clone()).unwrap_or_default(),
            source_name_inferred: device.as_ref().is_some_and(|d| d.inferred),
            name: rec.name.clone(),
            rtype: rec.rtype,
            rtype_str: rec.rtype_str.clone(),
            ttl: rec.ttl,
            ttl_remaining: rec.remaining_ttl_at(now),
            // High-entropy TXT values and public IPv6 literals are
            // redacted for safe sharing.
            rdata: if rec.rtype == rtype::TXT {
                dump::redact_txt_rdata(&rec.rdata)
            } else if rec.rtype == rtype::AAAA {
                dump::redact_ip_literal(&rec.rdata)
            } else {
                rec.rdata.clone()
            },
            source: dump::redact_source(&rec.source.to_string()),
            iface: rec.iface.clone(),
            ifindex: rec.ifindex,
            flush: rec.flush_bit,
            section: format!("{:?}", rec.section).to_lowercase(),
            multicast_dst: rec.dst_is_multicast,
            received_at: dump::instant_to_iso(rec.received_at),
            age_secs: now.saturating_duration_since(rec.received_at).as_secs(),
            topology_flushed_secs: rec
                .topology_flushed_at
                .map(|at| now.saturating_duration_since(at).as_secs()),
            cache_flushed_secs: rec
                .cache_flushed_at
                .filter(|_| rec.is_superseded_at(now))
                .map(|at| now.saturating_duration_since(at).as_secs()),
            poof_flushed_secs: rec
                .poof_flushed_at
                .filter(|_| rec.is_poof_flushed_at(now))
                .map(|at| now.saturating_duration_since(at).as_secs()),
        }
    }

    pub(super) fn dump_question_row(q: &QuestionRow, book: &AddressBook) -> dump::DumpQuestion {
        // Our own inferred sends stay `self`, unnamed. A row's ingress is
        // address-book evidence only (#612), so naming goes by label, as
        // the Questions pane names it.
        let device = (q.source != SELF_SOURCE)
            .then(|| book.resolve_label(&q.source.to_string()))
            .flatten();
        dump::DumpQuestion {
            source_names: device.as_ref().map(|d| d.names.clone()).unwrap_or_default(),
            source_name_inferred: device.as_ref().is_some_and(|d| d.inferred),
            name: q.name.clone(),
            rtype_str: q.rtype_str.clone(),
            source: if q.source == SELF_SOURCE {
                SELF_SOURCE_LABEL.to_string()
            } else {
                dump::redact_source(&q.source.to_string())
            },
            received_at: dump::instant_to_iso(q.at),
            age_secs: q.at.elapsed().as_secs(),
        }
    }

    pub(super) fn dump_service(&self, svc: &ServiceEntry, book: &AddressBook) -> dump::DumpService {
        let mut subtypes: Vec<String> = svc
            .subtypes
            .iter()
            .map(|subtype| anomalies::display_subtype(subtype))
            .collect();
        subtypes.sort();
        // Public IPv6 literals keep first/last hextet only; identical
        // markers dedup here.
        let mut seen_addrs = HashSet::new();
        let mut addresses = Vec::new();
        for addr in self.host_addresses(&Self::host_key(&svc.hostname)) {
            let redacted = dump::redact_ip_literal(&addr);
            if seen_addrs.insert(redacted.clone()) {
                addresses.push(redacted);
            }
        }
        dump::DumpService {
            instance: svc.instance.clone(),
            service_type: svc.service_type.clone(),
            hostname: svc.hostname.clone(),
            port: svc.port,
            addresses,
            txt_records: self.txt_records_for_dump(svc),
            is_active: svc.is_active,
            state: dump_lifetime(svc.gone_since).0,
            gone_for_secs: dump_lifetime(svc.gone_since).1,
            last_seen_age_secs: svc.last_seen.elapsed().as_secs(),
            subtypes,
            answers: self
                .service_answers(svc)
                .into_iter()
                .map(|r| Self::dump_answer_row(r, book))
                .collect(),
            questions: svc
                .questions
                .iter()
                .map(|q| Self::dump_question_row(q, book))
                .collect(),
            questions_truncated: svc.questions_dropped > 0,
            questions_dropped: svc.questions_dropped,
            address_denials: self
                .address_denials
                .dump(&service_key(&svc.instance, &svc.service_type)),
        }
    }

    /// The record cache as filed (#473): every store, owners sorted by
    /// key, rows in first-seen order, through the answer-row builder so
    /// redaction and device names match the view sections.
    fn dump_records(&self, book: &AddressBook) -> dump::DumpRecords {
        let store = |kind| {
            let mut owners: Vec<dump::DumpOwner> = self
                .records
                .owners(kind)
                .map(|(owner, rows)| {
                    // Hosts only: a reverse-mapping name files in the host
                    // store (#480) but is no host of its own.
                    let host = kind == cache::Store::Hosts && !anomalies::is_reverse_ptr(owner);
                    let (state, gone_for_secs) = if host {
                        let (state, gone_for) = dump_lifetime(self.host_gone_since(owner));
                        (Some(state), gone_for)
                    } else {
                        (None, None)
                    };
                    dump::DumpOwner {
                        owner: owner.to_string(),
                        state,
                        gone_for_secs,
                        answers: rows
                            .iter()
                            .map(|r| Self::dump_answer_row(r, book))
                            .collect(),
                    }
                })
                .collect();
            owners.sort_by(|a, b| a.owner.cmp(&b.owner));
            owners
        };
        let mut records = dump::DumpRecords::default();
        for kind in cache::Store::ALL {
            // Exhaustive: a new store fails to compile until the dump
            // model lists it.
            let list = match kind {
                cache::Store::Ptr => &mut records.ptr,
                cache::Store::Subtypes => &mut records.subtypes,
                cache::Store::Instances => &mut records.instances,
                cache::Store::Hosts => &mut records.hosts,
            };
            *list = store(kind);
        }
        records
    }

    /// Snapshot of mex's own browse state.
    pub(super) fn state_dump(&self) -> dump::StateDump {
        let book = self.address_book_with_evidence();
        let mut service_types: Vec<String> = self.scheduler.known_types().iter().cloned().collect();
        service_types.sort();
        let mut diagnostics = std::collections::BTreeMap::new();
        let diag = &self.diagnostics;
        diagnostics.insert("packets".to_string(), self.packet_count);
        diagnostics.insert("bytes_total".to_string(), diag.bytes_total);
        diagnostics.insert("records_total".to_string(), diag.records_total);
        for (t, label) in [
            (rtype::PTR, "ptr"),
            (rtype::SRV, "srv"),
            (rtype::TXT, "txt"),
            (rtype::A, "a"),
            (rtype::AAAA, "aaaa"),
        ] {
            diagnostics.insert(
                format!("records_{label}"),
                diag.records_by_type.get(&t).copied().unwrap_or(0),
            );
        }
        diagnostics.insert("records_other".to_string(), self.other_records_total());
        // The record cache's size per store, as the `records` section
        // lists it (#473).
        for store in cache::Store::ALL {
            let label = store.label();
            let (mut owners, mut rows) = (0u64, 0u64);
            for (_, recs) in self.records.owners(store) {
                owners += 1;
                rows += recs.len() as u64;
            }
            diagnostics.insert(format!("cache_{label}_owners"), owners);
            diagnostics.insert(format!("cache_{label}_rows"), rows);
        }
        diagnostics.insert("questions_total".to_string(), diag.questions_total);
        diagnostics.insert("questions_qu".to_string(), diag.qu_questions_seen);
        diagnostics.insert("questions_qm".to_string(), diag.qm_questions_seen);
        diagnostics.insert("kas_seen".to_string(), diag.kas_seen);
        diagnostics.insert("goodbyes_seen".to_string(), diag.goodbyes_seen);
        diagnostics.insert("flush_seen".to_string(), diag.flush_seen);
        diagnostics.insert("q_sent_continuous".to_string(), diag.q_sent_continuous);
        diagnostics.insert("q_sent_maintenance".to_string(), diag.q_sent_maintenance);
        diagnostics.insert("q_sent_manual".to_string(), diag.q_sent_manual);
        diagnostics.insert("qu_sent".to_string(), diag.qu_sent);
        diagnostics.insert("ka_sent".to_string(), diag.ka_sent);
        diagnostics.insert(
            "suppressed_continuous".to_string(),
            diag.suppressed_continuous,
        );
        diagnostics.insert(
            "suppressed_maintenance".to_string(),
            diag.suppressed_maintenance,
        );
        diagnostics.insert("services_current".to_string(), self.services.len() as u64);
        diagnostics.insert(
            "services_active".to_string(),
            self.services.iter().filter(|s| s.is_active).count() as u64,
        );
        diagnostics.insert("services_seen_total".to_string(), diag.services_seen_total);
        let (services_gone, hosts_gone, unresolved_gone) = self.gone_counts();
        diagnostics.insert("services_gone".to_string(), services_gone as u64);
        diagnostics.insert("hosts_gone".to_string(), hosts_gone as u64);
        diagnostics.insert("unresolved_gone".to_string(), unresolved_gone as u64);
        let (tx_v4, tx_v6) = self.query_tx.transmit().flags();
        diagnostics.insert("transmit_v4".to_string(), u64::from(tx_v4));
        diagnostics.insert("transmit_v6".to_string(), u64::from(tx_v6));
        diagnostics.insert("sightings_current".to_string(), self.sightings.len() as u64);
        diagnostics.insert("sightings_dropped".to_string(), diag.sightings_dropped);
        diagnostics.insert(
            "services_expired_total".to_string(),
            diag.services_expired_total,
        );
        diagnostics.insert("service_types".to_string(), service_types.len() as u64);
        diagnostics.insert(
            "enum_known".to_string(),
            self.live_enum_types().len() as u64,
        );
        // One pass index (#548), read by the section counts and the
        // per-interest snapshot below: O(1) lookups instead of a rescan
        // of the maps and the cache per interest.
        let index = self.build_interest_index();
        // The scheduler overlay's sections counted (#652): what each
        // lists, not the internal maps.
        let tally = self.schedule_tally(&index);
        diagnostics.insert("continuous_interests".to_string(), tally.continuous as u64);
        diagnostics.insert("paused_interests".to_string(), tally.paused as u64);
        diagnostics.insert("maintenance_pending".to_string(), tally.refresh as u64);
        diagnostics.insert(
            "uptime_secs".to_string(),
            self.start_time.elapsed().as_secs(),
        );
        let now = Instant::now();
        let mut interest_keys: HashSet<(String, u16)> =
            self.scheduler.query_history().keys().cloned().collect();
        for key in self.scheduler.maintenance().keys() {
            interest_keys.insert(Scheduler::provenance_key(&key.0, key.1));
        }
        for key in self.scheduler.continuous().keys() {
            interest_keys.insert(Scheduler::provenance_key(&key.0, key.1));
        }
        // Answer-only interests (e.g. passive captures, answers without
        // any observed query): provenance and schedules know nothing
        // about them, but the dump must still list what was retained.
        // Origin stays absent rather than invented.
        let mut answer_key = |name: &str, rtype: u16| {
            interest_keys.insert(Scheduler::provenance_key(name, rtype));
        };
        for svc in &self.services {
            // The service's PTR and subtype PTR rows are the cache's
            // (#462); its instance rows are too (#461): their
            // interests count like the copies' did.
            for rec in self
                .records
                .instance_ptrs(&svc.instance, &svc.service_type)
                .into_iter()
                .chain(
                    self.records
                        .instance_rows(&service_key(&svc.instance, &svc.service_type)),
                )
            {
                answer_key(&rec.name, rec.rtype);
            }
            // The instance's SRV, TXT and NSEC rows are the cache's
            // (#461): their interests count like the copies' did.
            for rec in self
                .records
                .instance_ptrs(&svc.instance, &svc.service_type)
                .into_iter()
                .chain(
                    self.records
                        .instance_rows(&service_key(&svc.instance, &svc.service_type)),
                )
            {
                answer_key(&rec.name, rec.rtype);
            }
        }
        for entry in &self.enum_entries {
            for rec in self.records.ptrs_of_type(&entry.name) {
                answer_key(&rec.name, rec.rtype);
            }
        }
        for p in &self.unresolved_instances {
            for rec in self.unresolved_answers(p) {
                answer_key(&rec.name, rec.rtype);
            }
        }
        // Host-owned rows are held once per host (#460): claimed or
        // not, the dump lists the interests they answer.
        for rec in self.records.host_records() {
            answer_key(&rec.name, rec.rtype);
        }
        let mut interest_keys: Vec<(String, u16)> = interest_keys.into_iter().collect();
        interest_keys.sort();
        let interests = interest_keys
            .iter()
            .map(|key| {
                let view = self.interest_view_indexed(key, &index);
                dump::DumpInterest {
                    name: key.0.clone(),
                    rtype: key.1,
                    rtype_str: browse::rtype_label(key.1),
                    timer: view.timer.as_str().to_string(),
                    status: view.status.as_str().to_string(),
                    attempt: view.attempt,
                    next_due_in_secs: view
                        .next_due
                        .map(|d| d.saturating_duration_since(now).as_secs()),
                    interfaces: view.continuous_ifaces.clone(),
                    last_origin: view.origin().map(|o| o.as_str().to_string()),
                    last_event_age_secs: view
                        .last_at()
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    last_transmitted_age_secs: view
                        .at(QueryOrigin::Transmitted)
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    last_suppressed_age_secs: view
                        .at(QueryOrigin::Suppressed)
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    last_observed_age_secs: view
                        .at(QueryOrigin::Observed)
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    last_observed_from: view
                        .observed()
                        .map(|o| dump::redact_source(&o.from.to_string())),
                    last_observed_iface: view.observed().map(|o| o.iface.clone()),
                }
            })
            .collect();
        let all = self.anomalies();
        // The dump is session-wide: a question filed on several services
        // is listed once, naming the other services in `also_services`.
        let found = anomalies::collapse_questions(&all);
        diagnostics.insert("anomalies_total".to_string(), found.len() as u64);
        diagnostics.insert(
            "anomalies_error".to_string(),
            found
                .iter()
                .filter(|(a, _)| matches!(a.severity, anomalies::Severity::Error))
                .count() as u64,
        );
        diagnostics.insert(
            "anomalies_warning".to_string(),
            found
                .iter()
                .filter(|(a, _)| matches!(a.severity, anomalies::Severity::Warning))
                .count() as u64,
        );
        diagnostics.insert(
            "malformed_packets".to_string(),
            self.drop_stats.malformed_total(),
        );
        diagnostics.insert(
            "opcode_ignored_packets".to_string(),
            self.diagnostics.opcode_ignored,
        );
        // mex's own process cost: `dump_entries` inserts a key only
        // where the platform measures it.
        for (key, value) in rusage::dump_entries(&rusage::sample()) {
            diagnostics.insert(key.to_string(), value);
        }
        dump::StateDump {
            metadata: dump::Metadata {
                dump_timestamp: dump::dump_timestamp_iso(),
                application_name: crate::APP_NAME.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            capture: self.capture.as_ref().map(|info| {
                let summary = info.summary();
                let iso = |ts: Option<std::time::Duration>| {
                    ts.map(|t| dump::system_time_to_iso(crate::capture::Summary::wall_clock(t)))
                        .unwrap_or_default()
                };
                dump::DumpCapture {
                    source: info.source.clone(),
                    replay_speed: info.speed,
                    replay_anchor: info.anchor.as_str().to_string(),
                    linktype: info.linktype_name.to_string(),
                    linktype_code: info.linktype_code,
                    packets: summary.packets,
                    mdns_candidates: summary.mdns_candidates,
                    parsed: summary.parsed,
                    malformed: summary.malformed,
                    skipped: summary.skipped,
                    first_packet: iso(summary.first_ts),
                    last_packet: iso(summary.last_ts),
                    span_secs: summary.span().as_secs_f64(),
                    complete: summary.complete,
                    truncated: summary.truncated,
                    error: summary.error.clone(),
                }
            }),
            services: self
                .services
                .iter()
                .map(|s| self.dump_service(s, &book))
                .collect(),
            service_types,
            diagnostics,
            passive: self.passive,
            enum_groups: self
                .enum_entries
                .iter()
                .map(|e| dump::RawGroup {
                    name: e.name.clone(),
                    state: None,
                    gone_for_secs: None,
                    // First-seen order, as the copies' arrival order was
                    // (#462); the dump's consumers sort their own view.
                    answers: self
                        .records
                        .ptrs_of_type(&e.name)
                        .into_iter()
                        .map(|r| Self::dump_answer_row(r, &book))
                        .collect(),
                    questions: e
                        .questions
                        .iter()
                        .map(|q| Self::dump_question_row(q, &book))
                        .collect(),
                    questions_truncated: e.questions_dropped > 0,
                    questions_dropped: e.questions_dropped,
                })
                .collect(),
            unresolved: self
                .unresolved_instances
                .iter()
                .map(|p| {
                    let (state, gone_for_secs) = dump_lifetime(
                        self.records
                            .instance_gone_since(&p.instance, &p.service_type),
                    );
                    dump::RawGroup {
                        name: crate::browse::instance_name(&p.instance, &p.service_type),
                        state: Some(state),
                        gone_for_secs,
                        answers: self
                            .unresolved_answers(p)
                            .into_iter()
                            .map(|r| Self::dump_answer_row(r, &book))
                            .collect(),
                        questions: p
                            .questions
                            .iter()
                            .map(|q| Self::dump_question_row(q, &book))
                            .collect(),
                        questions_truncated: p.questions_dropped > 0,
                        questions_dropped: p.questions_dropped,
                    }
                })
                .collect(),
            interests,
            question_window_secs: QUESTION_WINDOW.as_secs(),
            anomalies: found
                .iter()
                .map(|(a, also)| {
                    let device = a.source.as_deref().and_then(|s| book.resolve_label(s));
                    dump::DumpAnomaly {
                        source_names: device.as_ref().map(|d| d.names.clone()).unwrap_or_default(),
                        source_name_inferred: device.as_ref().is_some_and(|d| d.inferred),
                        kind: a.kind.as_str().to_string(),
                        severity: a.severity.as_str().to_string(),
                        service: a.service.clone(),
                        also_services: also.iter().map(|s| s.to_string()).collect(),
                        host: a.host.clone(),
                        record_name: a.record_name.clone(),
                        rtype: a.rtype,
                        rtype_str: a.rtype_str.clone(),
                        // Reuse the safe-sharing redaction policy: TXT pairs
                        // redacted, public IPv6 literals masked.
                        rdata: a.rdata.clone().map(|d| match a.rtype {
                            Some(rtype::TXT) => dump::redact_txt_rdata(&d),
                            Some(rtype::AAAA) => dump::redact_ip_literal(&d),
                            _ => d,
                        }),
                        source: a.source.as_deref().map(dump::redact_source),
                        responders: a
                            .responders
                            .iter()
                            .map(|r| dump::DumpResponder {
                                sources: r.sources.iter().map(|s| dump::redact_source(s)).collect(),
                                name: r.name.clone(),
                                // Same safe-sharing policy as AAAA rdata.
                                addresses: r
                                    .addresses
                                    .iter()
                                    .map(|addr| dump::redact_ip_literal(addr))
                                    .collect(),
                            })
                            .collect(),
                        // Messages spell out addresses and source labels
                        // (conflicts, known-answer and rate findings):
                        // mask public IPv6 there too, word by word.
                        message: dump::redact_ip_words(&a.message),
                        rfc: a.rfc.to_string(),
                        requirement: a.requirement.to_string(),
                        section: a.response.as_ref().map(|r| r.section.as_str().to_string()),
                        in_response_to: a
                            .response
                            .as_ref()
                            .and_then(|r| r.trigger.as_ref())
                            .map(|t| t.question.clone()),
                        in_response_to_own: a
                            .response
                            .as_ref()
                            .and_then(|r| r.trigger.as_ref())
                            .map(|t| t.own),
                    }
                })
                .collect(),
            records: self.dump_records(&book),
            address_book: book
                .entries()
                .into_iter()
                .map(|e| dump::DumpAddressBookEntry {
                    // Same safe-sharing policy as every address literal.
                    address: dump::redact_ip_literal(&e.address.to_string()),
                    iface: e.iface,
                    ifindex: e.ifindex,
                    inferred_from: e
                        .inferred_from
                        .map(|a| dump::redact_ip_literal(&a.to_string())),
                    ttl_remaining_secs: e.ttl_remaining_secs,
                    also_on: e.also_on,
                    owners: e
                        .owners
                        .into_iter()
                        .map(|o| {
                            let basis = o.basis();
                            dump::DumpAddressOwner {
                                name: o.name,
                                announcer: dump::redact_ip_literal(&o.announcer.to_string()),
                                own: o.own,
                                basis,
                            }
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    pub(super) fn save_state_dump(&self) -> Result<String> {
        let json_path = self.save_state_dump_to(&self.state_dump_dir)?;
        Ok(json_path.to_string_lossy().into_owned())
    }

    pub(super) fn save_state_dump_to(&self, dir: &std::path::Path) -> Result<std::path::PathBuf> {
        let json = self.state_dump_json()?;
        let stem = dump::file_stem_iso();
        let json_path = dir.join(format!(
            "{stem}-{appname}-{version}.json",
            appname = env!("CARGO_PKG_NAME"),
            version = env!("CARGO_PKG_VERSION")
        ));
        std::fs::write(&json_path, &json)?;
        Ok(json_path)
    }
}

/// A kept entry's dump `state` and `gone_for_secs` (#531) from when it
/// went gone: `live` with no age while it is live.
fn dump_lifetime(gone_since: Option<Instant>) -> (String, Option<u64>) {
    match gone_since {
        Some(t) => (
            "gone".to_string(),
            Some(Instant::now().saturating_duration_since(t).as_secs()),
        ),
        None => ("live".to_string(), None),
    }
}
