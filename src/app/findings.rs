// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::browse::rtype;

/// One owner's findings from the last analysis, as the Hosts quick
/// filter searches them (#669): their text (kind, severity, scope,
/// message, RFC, requirement, record, rdata, source) and their sources
/// as the `(unattributed)` row names them by device (its only reader).
pub(super) struct OwnerFindings {
    pub(super) text: Vec<String>,
    pub(super) sources: Vec<String>,
}

impl App {
    /// Nerd Font level icon for an anomaly severity, shown in place of the
    /// severity word in diagnostics keys. FontAwesome subset (single cell in
    /// every Nerd Font): U+F057 times-circle (error), U+F071 warning
    /// (warning), U+F05A info-circle (info).
    pub(crate) fn anomaly_level_icon(severity: anomalies::Severity) -> char {
        match severity {
            anomalies::Severity::Error => '\u{f057}',
            anomalies::Severity::Warning => '\u{f071}',
            anomalies::Severity::Info => '\u{f05a}',
        }
    }

    /// Pure anomaly snapshot over live browser state. Read-only: never
    /// touches query scheduling, ingest, or expiry. Cheap enough to rebuild
    /// per overlay frame (tens of services, hundreds of records).
    /// Flatten one question list into analyzer views, resolving the
    /// displayed type label back to its numeric type. Labels the parser
    /// never emits stay quiet.
    pub(super) fn push_question_views<'a>(
        out: &mut Vec<anomalies::QuestionView<'a>>,
        service: String,
        rows: &'a [QuestionRow],
    ) {
        for QuestionRow {
            name,
            rtype_str,
            source,
            ..
        } in rows
        {
            if let Some(rtype) = browse::rtype_from_str(rtype_str) {
                out.push(anomalies::QuestionView {
                    service: service.clone(),
                    name,
                    rtype,
                    rtype_str,
                    source: *source,
                    // Labelled by address alone, as the Questions pane
                    // labels it; the row's ingress (#612) is address-book
                    // evidence only.
                    source_label: source.to_string(),
                    iface: None,
                });
            }
        }
    }

    pub fn anomalies(&self) -> Vec<anomalies::Anomaly> {
        // `--no-findings` (#537): the analyzer doesn't run at all, so a
        // plain browser costs no analysis per frame.
        if !self.findings_enabled {
            self.unattributed_findings.set(false);
            self.finding_text.borrow_mut().clear();
            return Vec::new();
        }
        // Service views over the cache (#460, #461): each service's
        // instance rows plus its PTR rows plus its hosts' rows,
        // denials applied per service — the same rows the per-service
        // copies held. Reverse names resolve once for every view (#480).
        let reverse = self.reverse_owners();
        let view_rows: Vec<Vec<&browse::RawRecord>> = self
            .services
            .iter()
            .map(|s| self.service_answers_with(s, &reverse))
            .collect();
        let mut services: Vec<anomalies::ServiceView<'_>> = self
            .services
            .iter()
            .zip(&view_rows)
            .map(|(s, rows)| anomalies::ServiceView {
                instance: &s.instance,
                service_type: &s.service_type,
                answers: rows,
                subtypes: &s.subtypes,
                denied_address_types: self
                    .address_denials
                    .denied_types(&service_key(&s.instance, &s.service_type)),
            })
            .collect();
        // Unresolved instances hold rows that arrived before their SRV
        // (PTR, subtype PTR, TXT, instance NSEC): they deserve the same
        // checks, read from the cache (#462). Dedup in the analyzer keeps
        // rows already represented on a confirmed service to one finding;
        // the identity format matches so shared findings collapse.
        let mut unresolved_rows: Vec<Vec<&browse::RawRecord>> = Vec::new();
        for p in &self.unresolved_instances {
            unresolved_rows.push(self.unresolved_answers(p));
        }
        for (p, rows) in self.unresolved_instances.iter().zip(&unresolved_rows) {
            services.push(anomalies::ServiceView {
                instance: &p.instance,
                service_type: &p.service_type,
                answers: rows,
                subtypes: &p.subtypes,
                denied_address_types: self
                    .address_denials
                    .denied_types(&service_key(&p.instance, &p.service_type)),
            });
        }
        let enum_answers: Vec<&browse::RawRecord> = self
            .enum_entries
            .iter()
            .flat_map(|e| self.records.ptrs_of_type(&e.name))
            .collect();
        // Hosts with observations no service claims — the parked
        // addresses of old, still suppressing unresolved targets.
        let pending_hosts: HashSet<String> = self
            .records
            .host_owners()
            .filter(|host| !self.host_claimed(host))
            .cloned()
            .collect();
        let address_queries: Vec<_> = self
            .services
            .iter()
            .flat_map(|service| {
                let service_id = anomalies::service_id(&service.instance, &service.service_type);
                let mut targets = HashSet::new();
                // The instance's live SRVs, read from the cache (#461).
                for rec in self
                    .records
                    .instance_rows(&service_key(&service.instance, &service.service_type))
                    .into_iter()
                    .filter(|rec| rec.rtype == rtype::SRV && rec.is_live())
                {
                    if let Some(host) = rec.rdata.split_whitespace().last() {
                        targets.insert(host.trim_end_matches('.').to_ascii_lowercase());
                    }
                }
                targets.into_iter().flat_map(move |hostname| {
                    let service_id = service_id.clone();
                    [rtype::A, rtype::AAAA]
                        .into_iter()
                        .filter_map(move |rtype| {
                            self.scheduler
                                .history(&Scheduler::provenance_key(&hostname, rtype))
                                .and_then(|state| state.transmitted.map(|at| (state, at)))
                                .map(|(state, transmitted_at)| anomalies::AddressQueryView {
                                    service: service_id.clone(),
                                    hostname: hostname.clone(),
                                    rtype,
                                    transmitted_at,
                                    interfaces: state.transmitted_interfaces.clone(),
                                })
                        })
                })
            })
            .collect();
        // Observed questions flattened with their owning service id, so the
        // analyzer can attribute demand-side unicast-type questions the
        // same way it does answer sightings. Unrecognised type labels stay quiet.
        let mut questions: Vec<anomalies::QuestionView<'_>> = Vec::new();
        for s in &self.services {
            Self::push_question_views(
                &mut questions,
                anomalies::service_id(&s.instance, &s.service_type),
                &s.questions,
            );
        }
        for p in &self.unresolved_instances {
            Self::push_question_views(
                &mut questions,
                anomalies::service_id(&p.instance, &p.service_type),
                &p.questions,
            );
        }
        for e in &self.enum_entries {
            Self::push_question_views(
                &mut questions,
                anomalies::ENUMERATION_SERVICE.to_string(),
                &e.questions,
            );
        }
        // Out-of-scope sightings: one analyzer entry per owner, resolved
        // now so later-appearing services claim earlier sightings.
        let now = Instant::now();
        let mut sightings = Vec::new();
        for s in self.sightings.iter().filter(|s| s.is_live(now)) {
            let mut owners = self.sighting_owners(s);
            if owners.is_empty() {
                owners.push(anomalies::UNATTRIBUTED_SERVICE.to_string());
            }
            for service in owners {
                match s.kind {
                    SightingKind::Question => questions.push(anomalies::QuestionView {
                        service,
                        name: &s.rec.name,
                        rtype: s.rec.rtype,
                        rtype_str: &s.rec.rtype_str,
                        source: s.rec.source,
                        source_label: s.rec.source_label(),
                        iface: Some((s.rec.iface.as_str(), s.rec.ifindex)),
                    }),
                    SightingKind::Response | SightingKind::KnownAnswer => {
                        sightings.push((service, &s.rec))
                    }
                }
            }
        }
        let host_addresses = self.host_address_views();
        // The header every claimed host's findings are counted on (#484,
        // #489), and the hosts some service claims (live SRV targets and
        // last-known hostnames, headers or not), resolved once for the
        // snapshot and the remapping below.
        let headers = self.host_headers();
        let claimed: HashSet<String> = self
            .services
            .iter()
            .flat_map(|s| self.service_hosts(s))
            .collect();
        let host_rows = self.host_rows_views(&reverse, &claimed);
        let book = self.address_book();
        // Responders behind the address records, and every querier in the
        // retained packets (a storm finding names what drove it).
        let queriers = self
            .raw_events
            .iter()
            .filter(|ev| !ev.questions.is_empty() && !ev.is_ignored())
            .flat_map(|ev| {
                ev.questions
                    .iter()
                    .map(|q| (q.source.ip(), q.iface.clone(), q.ifindex))
            });
        // Live host rows only: a gone row's source may since belong to
        // another device, and its finding is better left with the raw
        // address than labelled with that device.
        let device_names = host_addresses
            .iter()
            .flat_map(|v| v.records.iter())
            .chain(
                host_rows
                    .iter()
                    .flat_map(|v| v.records.iter())
                    .filter(|r| record_liveness(r) == RecordLiveness::Live),
            )
            .map(|r| (r.source.ip(), r.iface.clone(), r.ifindex))
            .chain(queriers)
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|(ip, iface, ifindex)| {
                book.resolve(ip, &iface, ifindex).map(|d| {
                    let label = anomalies::DeviceLabel {
                        id: d.host_id(),
                        name: d.display(),
                    };
                    ((ip, iface, ifindex), label)
                })
            })
            .collect();
        let snap = anomalies::Snapshot {
            services,
            enum_answers,
            pending_hosts,
            questions,
            sightings,
            host_addresses,
            host_rows,
            claimed_hosts: claimed.clone(),
            device_names,
        };
        let mut found = anomalies::analyze_observations(
            &snap,
            &self.raw_events,
            &self.own_sends,
            &address_queries,
        );
        // Kinds turned off with `--no-<kind>` (#506), and findings below
        // `--min-severity` (#666).
        found.retain(|a| {
            !self.disabled_findings.contains(&a.kind) && a.severity >= self.min_severity
        });
        // Every finding a claimed host owns moves to that host's header and
        // keeps the host it is about (#489): an alternate SRV target has no
        // header of its own. A service id that happens to equal a host id
        // (an SRV naming its own instance) stays the service's.
        let service_ids: HashSet<String> = self
            .services
            .iter()
            .map(|s| anomalies::service_id(&s.instance, &s.service_type))
            .chain(
                self.unresolved_instances
                    .iter()
                    .map(|p| anomalies::service_id(&p.instance, &p.service_type)),
            )
            .collect();
        // A claimed host with no header (only a hostless service names it)
        // files under `unattributed`, keeping its host like any other.
        for finding in &mut found {
            if finding.host.is_some() || service_ids.contains(&finding.service) {
                continue;
            }
            let header = match headers.get(&finding.service) {
                Some(header) => header.clone(),
                None if claimed.contains(&finding.service) => {
                    anomalies::UNATTRIBUTED_SERVICE.to_string()
                }
                None => continue,
            };
            finding.host = Some(std::mem::replace(&mut finding.service, header));
        }
        self.unattributed_findings.set(
            found
                .iter()
                .any(|a| a.service == anomalies::UNATTRIBUTED_SERVICE),
        );
        // What the Hosts quick filter searches of them (#618, #669),
        // per owner: the key the badge counts by, a service id or the
        // host header a finding was moved onto. A finding's scope as its
        // row shows it (`TXT name`, `QRY …`, `= rdata` where identities
        // repeat), counted over its owner's findings.
        let mut by_owner: HashMap<&str, Vec<&anomalies::Anomaly>> = HashMap::new();
        for a in &found {
            by_owner.entry(&a.service).or_default().push(a);
        }
        *self.finding_text.borrow_mut() = by_owner
            .into_iter()
            .map(|(owner, findings)| {
                let counts = anomalies::identity_counts(findings.iter().copied());
                let text = findings
                    .iter()
                    .flat_map(|a| {
                        [
                            Some(a.kind.as_str().to_string()),
                            Some(a.severity.as_str().to_string()),
                            Some(anomalies::visible_scope(a, &counts)),
                            Some(a.message.clone()),
                            Some(a.rfc.to_string()),
                            Some(a.requirement.to_string()),
                            a.record_name.clone(),
                            a.rdata.clone(),
                            a.source.clone(),
                        ]
                        .into_iter()
                        .flatten()
                    })
                    .collect();
                let sources = findings.iter().filter_map(|a| a.source.clone()).collect();
                (owner.to_string(), OwnerFindings { text, sources })
            })
            .collect();
        found
    }

    /// Per-service anomaly counts keyed by service id (`anomalies::service_id`).
    /// Used for host-list markers and the Answers table
    /// without recomputing per row. Informational notes never count.
    #[cfg(test)]
    pub fn anomaly_counts(&self) -> HashMap<String, usize> {
        Self::anomaly_counts_in(&self.anomalies())
            .into_iter()
            .map(|(owner, (n, _))| (owner, n))
            .collect()
    }

    /// `anomaly_counts` over a precomputed finding set, so a frame runs
    /// the analyzer once instead of once per pane.
    pub fn anomaly_counts_in(
        found: &[anomalies::Anomaly],
    ) -> HashMap<String, (usize, anomalies::Severity)> {
        // Every finding counts, info included (#248): each owner's badge
        // names how many findings sit next to it and the worst level.
        let mut counts: HashMap<String, (usize, anomalies::Severity)> = HashMap::new();
        for a in found {
            let entry = counts.entry(a.service.clone()).or_insert((0, a.severity));
            entry.0 += 1;
            if a.severity.rank() > entry.1.rank() {
                entry.1 = a.severity;
            }
        }
        counts
    }

    /// Findings shown under each Questions row of `target`, aligned with
    /// `ordered_questions` (#248).
    pub fn question_findings(
        &self,
        target: &DetailTarget<'_>,
        found: &[anomalies::Anomaly],
    ) -> Vec<Vec<anomalies::Anomaly>> {
        let id = Self::detail_service_id(target);
        target
            .ordered_questions()
            .iter()
            .map(|q| {
                found
                    .iter()
                    .filter(|a| a.service == id)
                    .filter(|a| finding_matches_question(a, &q.name, &q.rtype_str, &q.source))
                    .cloned()
                    .collect()
            })
            .collect()
    }
}
