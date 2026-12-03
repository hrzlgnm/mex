// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::cache::{is_instance_owner, same_observation};
use super::*;
use crate::browse::rtype;

/// The open Multipacket Known-Answer chain (RFC 6762 §7.2) per querier
/// and ingress interface, as packets are ingested. A querier is its source
/// IP address, whatever the port: responders tie a continuation to its
/// query that way (§15.2). A TC query opens one;
/// each question-less Known-Answer packet continues it while the packets
/// stay within [`anomalies::MIN_GAP`]; a question, a response from that
/// querier on that interface or a gap ends it. Only the continuation
/// decision is kept: the analyzer groups the retained events again for
/// `known-answer-ignored`.
#[derive(Default)]
pub(super) struct KnownAnswerChains {
    /// Arrival time of each open chain's latest packet.
    pub(super) open: HashMap<(std::net::IpAddr, String, u32), Instant>,
}

impl KnownAnswerChains {
    /// Whether `ev` is a question-less Known-Answer packet continuing the
    /// chain of a TC query, updating the open chains. A response never
    /// continues a chain, a question starts a new one, and a gap ends it,
    /// so a stray question-less packet is not mistaken for a continuation.
    pub(super) fn observe(&mut self, ev: &browse::Event) -> bool {
        // A chain whose next packet is overdue is over, continued or not:
        // nothing can join it any more, so it is not kept.
        let now = ev.received_at;
        self.open
            .retain(|_, at| now.saturating_duration_since(*at) <= anomalies::MIN_GAP);
        if ev.rcode.is_some() {
            // A response from the querier ends its chain on that
            // interface: the RFC sends a chain's packets back to back, so
            // anything else from it means the rest would not belong to the
            // same query.
            self.end(ev);
            return false;
        }
        if let Some(q) = ev.questions.first() {
            let key = (ev.source.ip(), q.iface.clone(), q.ifindex);
            self.open.remove(&key);
            if ev.is_truncated_query() {
                self.open.insert(key, now);
            }
            return false;
        }
        let Some(first) = ev.query_kas.first() else {
            // A question-less packet without known answers is no
            // continuation; it breaks the chain.
            self.end(ev);
            return false;
        };
        let key = (ev.source.ip(), first.iface.clone(), first.ifindex);
        // A packet older than the chain's latest one (a capture whose
        // timestamps go backwards) continues nothing: the analyzer, which
        // walks packets by arrival, puts it before the chain too.
        if !self.open.get(&key).is_some_and(|&last_at| last_at <= now) {
            return false;
        }
        if ev.is_truncated_query() {
            self.open.insert(key, now);
        } else {
            self.open.remove(&key);
        }
        true
    }

    /// End the chain `ev`'s sender has open on `ev`'s interface; every
    /// one it has open when the packet holds no record to tell the
    /// interface by.
    fn end(&mut self, ev: &browse::Event) {
        let ingress = ev.ingress();
        self.open.retain(|(source, iface, ifindex), _| {
            *source != ev.source.ip()
                || ingress.is_some_and(|(i, x)| (i, x) != (iface.as_str(), *ifindex))
        });
    }
}

/// Whether `rec` is held once per host in the cache (#460): an address,
/// or a host-owned record (HINFO, host NSEC, NS, CNAME) whose owner is
/// not a service instance. Everything else is a PTR row on its service
/// (#462 moves that store) or an instance row the cache holds per
/// instance (#461).
fn is_host_owned(rec: &browse::RawRecord) -> bool {
    matches!(rec.rtype, rtype::A | rtype::AAAA)
        // A reverse-mapping PTR is a host record too (#480).
        || (rec.rtype == rtype::PTR && anomalies::is_reverse_ptr(&rec.name))
        || (matches!(
            rec.rtype,
            rtype::NS | rtype::CNAME | rtype::HINFO | rtype::NSEC
        ) && !is_instance_owner(rec))
}

impl App {
    pub(super) fn ingest_event(&mut self, ev: &browse::Event) {
        self.touch();
        // RFC 6762 §18.3: a message with a non-zero OPCODE, query or
        // response, MUST be silently ignored. The raw packet stays in the
        // packet log for inspection, but none of its records or questions
        // reach state. Checked first, so one with a non-zero RCODE as well
        // is still counted, and the overlay shows something sends them.
        if ev.has_nonzero_opcode() {
            log::debug!(
                "mex: ignoring message from {} with OPCODE {}",
                ev.source,
                ev.opcode()
            );
            self.diagnostics.opcode_ignored += 1;
            self.diagnostics.opcode_ignored_last = Some((ev.source, Instant::now()));
            return;
        }
        // RFC 6762 §18.11: likewise for a response with a non-zero RCODE.
        if ev.has_nonzero_rcode() {
            log::debug!(
                "mex: ignoring response from {} with RCODE {:?}",
                ev.source,
                ev.rcode
            );
            return;
        }
        log::trace!(
            "mex: ingesting packet from {} ({} answer(s), {} question(s))",
            ev.source,
            ev.answers.len(),
            ev.questions.len()
        );
        // Whether this is a Known-Answer packet continuing a truncated
        // query: its answers belong to that query's chain, not to a
        // statement of its own, so they are never sighted on their own
        // (RFC 6762 §7.2). Tracked before the records are filed, since it
        // only concerns the packet's known answers.
        let continuation = self.known_answer_chains.observe(ev);
        // Denials first: the filing gate then keeps this packet's own
        // address additionals off a denying service, with no side effects
        // (e.g. cache-flush damping) for rows it never keeps.
        self.ingest_address_denials(ev);
        // NSEC rows go last, so an NSEC placed before its SRV in the
        // packet still finds the service that SRV creates.
        let (others, nsecs): (Vec<_>, Vec<_>) =
            ev.answers.iter().partition(|r| r.rtype != rtype::NSEC);
        for rec in others.into_iter().chain(nsecs) {
            // Out-of-scope types never become rows: they are kept only as
            // sightings behind findings, goodbyes included.
            if !anomalies::is_mdns_answer_type(rec.rtype) {
                // Remember the question that most likely triggered the
                // record, so findings can tell a reply to our own query
                // from one to someone else's.
                let mut rec = rec.clone();
                rec.trigger = self.scheduler.response_trigger(&rec);
                self.ingest_sighting(SightingKind::Response, rec);
                continue;
            }
            // File every observation with its owner once (#456): host
            // rows per host (#460), SRV, TXT and instance NSEC per
            // instance (#461), PTR and subtype PTR per type (#462)
            // — a goodbye replacing the row it withdraws. `replaced`
            // keeps the pre-filing view the SRV host-stability rule
            // reads.
            let replaced = self.records.insert(rec);
            if rec.ttl == 0 {
                self.mark_goodbye(rec);
                self.ingest_goodbye(rec, ev);
                continue;
            }
            self.ingest_record(rec, ev, replaced);
        }
        for q in &ev.questions {
            if !anomalies::is_mdns_question_type(q.rtype) {
                // Provenance still notes the ask, so a response it
                // triggers can name it.
                self.scheduler.note_observed(q, ev.source);
                self.ingest_sighting(SightingKind::Question, q.clone());
                continue;
            }
            self.note_duplicate(q, ev);
            self.route_question(q, ev);
        }
        // Out-of-scope known answers are beliefs, not facts, but still
        // out-of-scope data on the wire: sighted, never filed as rows. A
        // continuation packet's answers belong to its chain's query, which
        // carried the statement, so they are not sighted on their own.
        if !continuation {
            for ka in &ev.query_kas {
                if !anomalies::is_mdns_answer_type(ka.rtype) {
                    self.ingest_sighting(SightingKind::KnownAnswer, ka.clone());
                }
            }
        }
    }

    /// Lowercased keys of the services and unresolved instances that are
    /// live (#531): the owners a denial may outlast eviction with. A gone
    /// service loses its denials when it goes, so a returning one never
    /// inherits a stale one; its fresh NSECs file them again.
    pub(super) fn live_owner_keys(&self) -> HashSet<String> {
        self.services
            .iter()
            .filter(|s| s.is_active)
            .map(|s| service_key(&s.instance, &s.service_type))
            .chain(
                self.unresolved_instances
                    .iter()
                    .filter(|p| {
                        self.records
                            .instance_gone_since(&p.instance, &p.service_type)
                            .is_none()
                    })
                    .map(|p| service_key(&p.instance, &p.service_type)),
            )
            .collect()
    }

    /// Lowercased keys of every kept service and unresolved instance,
    /// live or gone. Denials are filed against these, so a gone service
    /// that returns in the same packet keeps its fresh NSEC; one that
    /// stays gone drops it at the next eviction (`live_owner_keys`).
    pub(super) fn kept_service_keys(&self) -> HashSet<String> {
        self.services
            .iter()
            .map(|s| service_key(&s.instance, &s.service_type))
            .chain(
                self.unresolved_instances
                    .iter()
                    .map(|p| service_key(&p.instance, &p.service_type)),
            )
            .collect()
    }

    /// File a goodbye (TTL 0) record with the matching services so it
    /// renders as an expired row instead of vanishing silently. PTR
    /// goodbyes name the type, so the withdrawn instance is matched via
    /// the rdata.
    pub(super) fn ingest_goodbye(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        if is_enum_name(rec.name.trim_end_matches('.')) {
            // The row itself already withdrew in the cache's PTR store
            // under the enumeration name (#462); the selectable row
            // only notes the packet.
            if let Some(entry) = self
                .enum_entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(rec.name.trim_end_matches('.')))
            {
                entry.last_seen = Instant::now();
                entry.last_event = Some(ev.clone());
            }
            return;
        }
        // The goodbye row itself already replaced its observation in
        // the cache: every claiming service reads the withdrawal
        // through its view (#460 host rows, #461 instance kinds, #462
        // PTRs). The touched services note the packet and run the
        // filing effects, storage none.
        let hits = self.goodbye_hits(rec);
        for i in hits {
            self.services[i].last_event = Some(ev.clone());
            if is_host_owned(rec) {
                continue;
            }
            self.note_filed_record(i, rec);
        }
    }

    /// Services a goodbye touches, by the names it withdraws: the
    /// record's owner, and for a PTR its target. A service matches by
    /// full instance name, instance label, selected hostname or a live
    /// SRV target (alternate hosts count, as for addresses) — the host
    /// rule, answered by the cache (#453, #461).
    fn goodbye_hits(&self, rec: &browse::RawRecord) -> Vec<usize> {
        let mut names = vec![rec.name.trim_end_matches('.').to_ascii_lowercase()];
        if rec.rtype == rtype::PTR {
            names.push(rec.rdata.trim_end_matches('.').to_ascii_lowercase());
        }
        self.services
            .iter()
            .enumerate()
            .filter(|(_, svc)| {
                let full = crate::browse::instance_name(&svc.instance, &svc.service_type)
                    .to_ascii_lowercase();
                let host = svc.hostname.trim_end_matches('.').to_ascii_lowercase();
                let inst = browse::escape_label(&svc.instance).to_ascii_lowercase();
                let alternate = self
                    .service_live_hosts(svc)
                    .iter()
                    .any(|target| names.contains(target));
                names.iter().any(|n| *n == full || *n == host || *n == inst) || alternate
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub(super) fn ingest_record(
        &mut self,
        rec: &browse::RawRecord,
        ev: &browse::Event,
        replaced: Option<browse::RawRecord>,
    ) {
        log::trace!(
            "mex: ingesting {} record {} from {}",
            rec.rtype_str,
            rec.name,
            ev.source
        );
        match rec.rtype {
            rtype::PTR => self.handle_ptr(rec, ev),
            rtype::SRV => self.handle_srv(rec, ev, replaced),
            rtype::TXT => self.handle_txt(rec, ev),
            rtype::A | rtype::AAAA => self.handle_addr(rec, ev),
            _ => self.handle_other(rec, ev),
        }
    }

    pub(super) fn handle_ptr(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let st = rec.name.trim_end_matches('.');
        let target = rec.rdata.trim_end_matches('.');

        if is_enum_name(st) {
            // Track enumeration answers for known-answer suppression and
            // for the continuous query set; polling itself runs through
            // the §5.2 backoff in poll_continuous. Keys are lowercased so
            // `_HTTP` and `_http` announcements coalesce (RFC 6763 §7).
            // The answer itself files in the cache's PTR store under the
            // enumeration name (#462); the selectable row only notes the
            // packet.
            self.scheduler.note_enum_type(target);
            if let Some(entry) = self
                .enum_entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(st))
            {
                entry.last_seen = Instant::now();
                entry.last_event = Some(ev.clone());
                // A fresh answer resets the cache maintenance schedule unless a
                // sibling row is still inside its 80%-TTL window.
                let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
                let still_expiring = self
                    .records
                    .ptrs_of_type(&rec.name)
                    .into_iter()
                    .any(|r| row_in_maintenance_window(r, &key));
                if !still_expiring {
                    self.scheduler.maintenance_answered(&key);
                }
            }
            return;
        }

        // Reverse-mapping PTRs (in-addr.arpa / ip6.arpa) map addresses to
        // hostnames: the cache already filed them as host records under
        // their reverse name (#480). They are not service enumeration and
        // must not seed unresolved instances (which check_type_format would
        // then flag).
        if crate::anomalies::is_reverse_ptr(st) {
            return;
        }

        if let Some((subtype, svc_type)) = subtype_owner_parts(rec) {
            let (instance, svc_type) = Self::ptr_instance(rec, target, &svc_type);
            let instance = &instance;
            // Late subtype PTRs (arriving after the SRV already promoted
            // the service, the normal passive-mode order) land on the live
            // service directly; otherwise they wait in pending for the SRV
            // merge. Touching pending when the service exists strands a
            // duplicate entry, kept for the session (#531).
            if let Some(idx) = self.services.iter().position(|s| {
                s.instance.eq_ignore_ascii_case(instance)
                    && s.service_type.eq_ignore_ascii_case(&svc_type)
            }) {
                if !self.services[idx]
                    .subtypes
                    .iter()
                    .any(|s| s.as_slice().eq_ignore_ascii_case(&subtype))
                {
                    self.services[idx].subtypes.push(subtype);
                }
                self.services[idx].last_event = Some(ev.clone());
                // The row itself is the cache's already (#462); only its
                // filing effects remain.
                self.note_filed_record(idx, rec);
                return;
            }
            let pi = self.ensure_unresolved(instance, &svc_type);
            if !self.unresolved_instances[pi]
                .subtypes
                .iter()
                .any(|s| s.as_slice().eq_ignore_ascii_case(&subtype))
            {
                self.unresolved_instances[pi].subtypes.push(subtype);
            }
            return;
        }

        let (instance, st) = Self::ptr_instance(rec, target, st);
        let (instance, st) = (instance.as_str(), st.as_str());
        // A PTR for an already-confirmed service (SRV first, the passive
        // order) lands on that service only, like late TXT and subtype
        // PTRs. A pending copy here would be refreshed by every later PTR
        // and only absorbed by the next SRV. It must still reactivate the
        // service: after a goodbye the service is inactive, and
        // note_filed_record reactivates on a live PTR (SRV/TXT answers
        // still cannot resurrect a withdrawn service).
        if let Some(idx) = self.services.iter().position(|s| {
            s.instance.eq_ignore_ascii_case(instance) && s.service_type.eq_ignore_ascii_case(st)
        }) {
            self.services[idx].last_event = Some(ev.clone());
            // The row itself is the cache's already (#462); only its
            // filing effects remain.
            self.note_filed_record(idx, rec);
            return;
        }
        // No service yet: the row waits in the cache as a pending
        // instance's PTR (PTR seen, SRV not yet, #462).
        self.ensure_unresolved(instance, st);
    }

    /// (instance, service type) a PTR target names under the browsed
    /// `svc_type`. Instances are kept as plain label text; the target is in
    /// presentation form. One label before `svc_type` is the instance. More
    /// labels there name an instance of a deeper type, so the target splits
    /// like an SRV owner, first wire label as the instance: read as one
    /// label, `a.b` would be the dotted instance `a\.b` (#386). A target
    /// outside `svc_type` stays its instance, as it always has.
    pub(super) fn ptr_instance(
        rec: &browse::RawRecord,
        target: &str,
        svc_type: &str,
    ) -> (String, String) {
        let Some(prefix) = Self::strip_suffix_ci(target, svc_type) else {
            return (browse::unescape_name(target), svc_type.to_string());
        };
        let mut labels = browse::presentation_labels(prefix);
        if labels.len() == 1 {
            return (labels.remove(0), svc_type.to_string());
        }
        let labels = match rec.ptr_target_labels.as_deref() {
            Some(wire) => wire
                .iter()
                .map(|label| String::from_utf8_lossy(label).into_owned())
                .collect(),
            None => browse::presentation_labels(target),
        };
        // Wire labels that disagree with the target name (never from the
        // parser) leave the target whole, as for a target outside the type.
        let (instance, service_type) = match labels.as_slice() {
            [instance, service_type @ ..] if !service_type.is_empty() => (instance, service_type),
            _ => return (browse::unescape_name(target), svc_type.to_string()),
        };
        let service_type = service_type
            .iter()
            .map(|label| browse::escape_label(label))
            .collect::<Vec<_>>()
            .join(".");
        (instance.clone(), service_type)
    }

    /// Split an SRV/TXT owner into (instance, service type). The wire
    /// labels are exact: the instance is the first label (RFC 6763 §4.1),
    /// even when it holds dots (`Á.a._test._tcp.local`). The instance is
    /// the plain label text; the type is in presentation form, like the
    /// record names it is matched against. Without wire labels, the
    /// presentation-form owner name splits at its first unescaped dot,
    /// unless a known service type matches first.
    pub(super) fn split_owner(&self, rec: &browse::RawRecord) -> Option<(String, String)> {
        if let [instance, service_type @ ..] = rec.owner_labels.as_slice() {
            if service_type.is_empty() {
                return None;
            }
            let service_type = service_type
                .iter()
                .map(|label| browse::escape_label(&String::from_utf8_lossy(label)))
                .collect::<Vec<_>>()
                .join(".");
            return Some((String::from_utf8_lossy(instance).into_owned(), service_type));
        }
        let name = rec.name.trim_end_matches('.');
        self.split_instance_type(name).or_else(|| {
            let mut labels = browse::presentation_labels(name).into_iter();
            let instance = labels.next()?;
            let service_type = labels
                .map(|label| browse::escape_label(&label))
                .collect::<Vec<_>>()
                .join(".");
            (!service_type.is_empty()).then_some((instance, service_type))
        })
    }

    /// Split a full instance name ("inst._svc._tcp.local") into (instance,
    /// service type). Instance names may legally contain dots (e.g. Fire TV
    /// style "amzn.dmgr:...:..."), so splitting on the first dot misparses
    /// them. Match against known service types instead (longest suffix
    /// wins, case-insensitively per RFC 6763 §7); the caller falls back to
    /// the naive split when nothing is known yet. Both parts keep wire
    /// case; callers compare case-insensitively.
    pub(super) fn split_instance_type(&self, full_name: &str) -> Option<(String, String)> {
        let mut best: Option<(String, String)> = None;
        let mut consider = |known: &str| {
            if known.is_empty() {
                return;
            }
            if full_name.len() <= known.len() {
                return;
            }
            // Instance names may hold multi-byte UTF-8 (RFC 6763 §4.1.1):
            // skip offsets landing inside a character instead of panicking
            // in `split_at` (e.g. `é._ssh._tcp.local` vs `_https._tcp.local`).
            let off = full_name.len() - known.len();
            if !full_name.is_char_boundary(off) {
                return;
            }
            let (prefix, tail) = full_name.split_at(off);
            if !tail.eq_ignore_ascii_case(known) {
                return;
            }
            let Some(instance) = prefix.strip_suffix('.') else {
                return;
            };
            // An escaped dot (`\.`) is inside the instance label, and the
            // instance is one label: `a.b` before a known type is no
            // instance of it (that would be the dotted `a\.b`, #386).
            if instance.is_empty()
                || browse::escapes_next(instance)
                || browse::presentation_labels(instance).len() != 1
            {
                return;
            }
            let replace = match &best {
                Some((_, current)) => known.len() > current.len(),
                None => true,
            };
            if replace {
                best = Some((browse::unescape_name(instance), tail.to_string()));
            }
        };
        for s in &self.services {
            consider(&s.service_type);
        }
        for p in &self.unresolved_instances {
            consider(&p.service_type);
        }
        for t in self.scheduler.type_names() {
            consider(t);
        }
        best
    }

    pub(super) fn handle_srv(
        &mut self,
        rec: &browse::RawRecord,
        ev: &browse::Event,
        replaced: Option<browse::RawRecord>,
    ) {
        let Some((instance, service_type)) = self.split_owner(rec) else {
            return;
        };
        let idx = self.ensure_svc(&instance, &service_type);

        let sv: Vec<&str> = rec.rdata.split_whitespace().collect();
        if sv.len() >= 4 {
            let new_host = rec
                .rdata
                .splitn(4, ' ')
                .nth(3)
                .unwrap_or("")
                .trim()
                .to_string();
            // Keep a host name stable when several SRVs for the same
            // instance advertise different targets (e.g. a device reachable
            // under both a `.local` and a unicast name): once both targets
            // are known, a refresh of either must not flip the host grouping
            // back and forth. A genuinely new target (one never seen before
            // for this instance) still moves the service, and an expired
            // current host gives way to whatever is live.
            let current_host = self.services[idx].hostname.clone();
            let current_norm = current_host.trim_end_matches('.').to_ascii_lowercase();
            let new_norm = new_host.trim_end_matches('.').to_ascii_lowercase();
            let update = if current_host.is_empty() || current_norm == new_norm {
                true
            } else {
                // The live SRVs the cache holds for this instance,
                // `rec` itself excluded — it already filed, and this
                // very record has not moved anything yet. The row it
                // replaced is gone with its old self; `replaced`
                // carries it, same target and its own liveness.
                let key = service_key(&instance, &service_type);
                let live_target = |target_norm: &str| {
                    self.records.instance_rows(&key).into_iter().any(|r| {
                        !same_observation(r, rec)
                            && r.rtype == rtype::SRV
                            && r.is_live()
                            && srv_target(&r.rdata)
                                .is_some_and(|t| t.eq_ignore_ascii_case(target_norm))
                    })
                };
                let current_live = live_target(&current_norm);
                let target_known = live_target(&new_norm)
                    || replaced.is_some_and(|old| {
                        // Same identity means same rdata, so the
                        // replaced row named `new_norm` too.
                        old.is_live()
                    });
                !current_live || !target_known
            };
            if update {
                self.services[idx].port = sv[2].parse().unwrap_or(0);
                self.services[idx].hostname = new_host;
            }
        }
        self.note_filed_record(idx, rec);
        self.services[idx].last_event = Some(ev.clone());
        // No record copy to move: SRV, TXT and instance NSEC live in the
        // cache per instance (#461), the hosts' rows per host (#460), the
        // PTR and subtype PTR rows per type (#462), so a service promoted
        // after they arrived reads them like every sibling.

        // Merge the matching unresolved instance's non-record state:
        // subtypes and parked questions move, and the pending's rows —
        // the cache's already — only run their filing effects on the
        // service, live PTRs reactivating a returned one (and goodbye
        // rows not), exactly as the merge routed them (#462: promotion
        // moves no records).
        let svc_idx = idx;
        let mut promoted: Vec<(String, String)> = Vec::new();
        let mut i = 0;
        while i < self.unresolved_instances.len() {
            if self.unresolved_instances[i]
                .instance
                .eq_ignore_ascii_case(&instance)
                && self.unresolved_instances[i]
                    .service_type
                    .eq_ignore_ascii_case(&service_type)
            {
                let p = self.unresolved_instances.swap_remove(i);
                for sub in p.subtypes {
                    if !self.services[svc_idx]
                        .subtypes
                        .iter()
                        .any(|s| s.as_slice().eq_ignore_ascii_case(&sub))
                    {
                        self.services[svc_idx].subtypes.push(sub);
                    }
                }
                for q in p.questions {
                    let svc = &mut self.services[svc_idx];
                    Self::file_question_counted(
                        &mut svc.questions,
                        &mut svc.questions_dropped,
                        q.0,
                        q.1,
                        q.2,
                        q.3,
                        q.4,
                    );
                }
                // Evicted pending rows never reappear: carry the count so
                // the dump still marks the promoted list as truncated.
                self.services[svc_idx].questions_dropped += p.questions_dropped;
                self.services[svc_idx].last_seen =
                    self.services[svc_idx].last_seen.max(p.last_seen);
                promoted.push((p.instance.clone(), p.service_type.clone()));
            } else {
                i += 1;
            }
        }
        for (p_instance, p_type) in &promoted {
            // Collected: `note_filed_record` needs `&mut self`, the
            // rows' shared borrow of the cache ends here.
            let rows: Vec<browse::RawRecord> = self
                .records
                .instance_ptrs(p_instance, p_type)
                .into_iter()
                .chain(self.records.instance_rows(&service_key(p_instance, p_type)))
                .cloned()
                .collect();
            for rec in &rows {
                // A row past its TTL stays in the cache (#531); replaying
                // it as a live announcement would
                // wrongly reactivate a withdrawn service.
                if record_liveness(rec) == RecordLiveness::Live {
                    self.note_filed_record(svc_idx, rec);
                }
            }
        }
    }

    pub(super) fn handle_txt(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let Some((instance, service_type)) = self.split_owner(rec) else {
            return;
        };
        // Late TXT (arriving after the SRV already promoted the service,
        // the normal passive-mode order) lands on the live service
        // directly; otherwise the row waits in the cache as a pending
        // instance's (#462) for the SRV promotion to run its effects.
        if let Some(idx) = self.services.iter().position(|s| {
            s.instance.eq_ignore_ascii_case(&instance)
                && s.service_type.eq_ignore_ascii_case(&service_type)
        }) {
            self.services[idx].last_event = Some(ev.clone());
            self.note_filed_record(idx, rec);
            return;
        }
        self.ensure_unresolved(&instance, &service_type);
        // The unresolved instance already drives the TXT query: a TXT
        // arriving before its SRV answers it too (#438).
        self.mark_answered_if_unique(rec);
    }

    /// RFC 6762 §5.2: a unique answer (`is_unique_answer`: cache-flush
    /// bit, or a type unique by definition) means no other answers are
    /// forthcoming, so move its question's exponential continuous query
    /// and let the 80%-TTL cache maintenance take over. Only a fresh answer does,
    /// as at query creation (`has_fresh_unique_answer`): a goodbye, or a
    /// row that expired or reached its maintenance window while it waited on a
    /// unresolved instance, leaves the query asking, since cache maintenance won't
    /// maintain it.
    fn mark_answered_if_unique(&mut self, rec: &browse::RawRecord) {
        let elapsed = rec.ttl_elapsed_secs();
        let fresh = rec.ttl > 0 && elapsed < rec.ttl && !in_maintenance_window(elapsed, rec.ttl);
        if fresh && is_unique_answer(rec) {
            let ckey = Scheduler::continuous_key(rec.name.trim_end_matches('.'), rec.rtype);
            // Per interface (#441): the answer marks the interface it came in on answered;
            // the query reaches the steady state once every interface it asks (its
            // candidates, #511) is answered, or at once when the answer's
            // interface is unknown.
            let candidates = self.candidate_ifaces(&ckey, &self.query_ifaces());
            let Some(iface) = self.answer_iface(rec) else {
                // An unknown interface marks every interface usable now answered
                // (steady state at once, as before), so an interface appearing later is still
                // noticed and asked.
                for iface in &candidates {
                    self.scheduler
                        .mark_answered(&ckey, iface.clone(), &candidates);
                }
                self.scheduler.enter_steady_state(&ckey);
                return;
            };
            if self.scheduler.mark_answered(&ckey, iface, &candidates) {
                self.scheduler.enter_steady_state(&ckey);
            }
        }
    }

    /// File an address with its host, once (#460): the cache holds the
    /// observation per source and interface, and every service on the host
    /// shows it through the host rule — the selected hostname or any
    /// live SRV target, as the hit scan that decides which services the
    /// packet touched.
    pub(super) fn handle_addr(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let host = rec.name.trim_end_matches('.').to_ascii_lowercase();
        let mut hits = Vec::new();
        for (i, svc) in self.services.iter().enumerate() {
            let selected = svc.hostname.trim_end_matches('.').to_ascii_lowercase() == host;
            let alternate = self.service_live_hosts(svc).contains(&host);
            if selected || alternate {
                hits.push(i);
            }
        }
        for i in &hits {
            self.services[*i].last_event = Some(ev.clone());
        }
        if rec.ttl == 0 {
            return;
        }
        // The filing gate of old, once per record instead of per copy:
        // schedule side effects only when some claiming service would
        // have filed it, i.e. does not deny the family (#245).
        let files_on = hits.iter().any(|&i| {
            let key = service_key(&self.services[i].instance, &self.services[i].service_type);
            !self.address_denials.denies(&key, rec)
        });
        if !files_on {
            return;
        }
        // Fresh answer resets the RFC 6762 §5.2 cache maintenance schedule, but only
        // if no row for this key is still inside its 80%-TTL window —
        // read off the host's own rows, the one copy there is.
        let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
        let still_expiring = self.records.host_rows(&host).into_iter().any(|r| {
            if r.ttl == 0 || r.rtype != rec.rtype {
                return false;
            }
            let elapsed = r.ttl_elapsed_secs();
            r.name.trim_end_matches('.') == key.0.as_str()
                && r.is_live()
                && in_maintenance_window(elapsed, r.ttl)
        });
        if !still_expiring {
            self.scheduler.maintenance_answered(&key);
        }
        self.mark_answered_if_unique(rec);
    }

    /// In-scope records other than PTR/SRV/TXT/A/AAAA (NS, CNAME,
    /// HINFO, NSEC). An instance-owned row (e.g. an instance NSEC)
    /// is the cache's per-instance row (#461), noted on the services
    /// it names; a host-owned one is held by the cache once per host
    /// (#460), shown by every service on it through the host rule.
    pub(super) fn handle_other(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let name = rec.name.trim_end_matches('.').to_ascii_lowercase();
        let hits: Vec<usize> = self
            .services
            .iter()
            .enumerate()
            .filter(|(_, svc)| {
                // Instance name, selected hostname, or any live SRV target
                // (alternate targets own host records too, as for
                // addresses) — the host rule, answered by the cache.
                crate::browse::instance_name(&svc.instance, &svc.service_type).to_ascii_lowercase()
                    == name
                    || svc.hostname.trim_end_matches('.').to_ascii_lowercase() == name
                    || self.service_live_hosts(svc).contains(&name)
            })
            .map(|(i, _)| i)
            .collect();
        for i in &hits {
            self.services[*i].last_event = Some(ev.clone());
        }
        if !is_host_owned(rec) {
            for i in hits {
                self.note_filed_record(i, rec);
            }
            // An instance NSEC before the SRV: the row is the cache's
            // per-instance already (#462); the unresolved instance only
            // notes the packet.
            if rec.rtype == rtype::NSEC {
                for p in &mut self.unresolved_instances {
                    let full = crate::browse::instance_name(&p.instance, &p.service_type)
                        .to_ascii_lowercase();
                    if full != name {
                        continue;
                    }
                    p.last_seen = Instant::now();
                }
            }
            return;
        }
        // Held once per host already: only the filing side effects of
        // the old per-service copies remain, once (they are per record
        // key, not per service). A host-owned row is never NSEC-denied.
        if rec.ttl > 0 && !hits.is_empty() {
            let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
            let still_expiring = self.records.host_rows(&name).into_iter().any(|r| {
                if r.ttl == 0 || r.rtype != rec.rtype {
                    return false;
                }
                let elapsed = r.ttl_elapsed_secs();
                r.name.trim_end_matches('.') == key.0.as_str()
                    && r.is_live()
                    && in_maintenance_window(elapsed, r.ttl)
            });
            if !still_expiring {
                self.scheduler.maintenance_answered(&key);
            }
            self.mark_answered_if_unique(rec);
        }
    }

    pub(super) fn ensure_unresolved(&mut self, instance: &str, service_type: &str) -> usize {
        for (i, p) in self.unresolved_instances.iter().enumerate() {
            if p.instance.eq_ignore_ascii_case(instance)
                && p.service_type.eq_ignore_ascii_case(service_type)
            {
                self.unresolved_instances[i].last_seen = Instant::now();
                return i;
            }
        }
        let i = self.unresolved_instances.len();
        self.unresolved_instances.push(UnresolvedInstance {
            instance: instance.to_string(),
            service_type: service_type.to_string(),
            subtypes: Vec::new(),
            questions: Vec::new(),
            questions_dropped: 0,
            last_seen: Instant::now(),
        });
        i
    }

    pub(super) fn ensure_svc(&mut self, instance: &str, service_type: &str) -> usize {
        let now = Instant::now();
        for (i, s) in self.services.iter().enumerate() {
            if s.instance.eq_ignore_ascii_case(instance)
                && s.service_type.eq_ignore_ascii_case(service_type)
            {
                self.services[i].last_seen = now;
                return i;
            }
        }
        self.services.push(ServiceEntry {
            instance: instance.to_string(),
            service_type: service_type.to_string(),
            hostname: String::new(),
            port: 0,
            subtypes: Vec::new(),
            questions: Vec::new(),
            questions_dropped: 0,
            last_seen: now,
            is_active: true,
            gone_since: None,
            last_event: None,
        });
        self.diagnostics.services_seen_total += 1;
        self.services.len() - 1
    }

    /// The per-service effects of filing `rec`; the row itself lives in
    /// the cache (PTRs and subtype PTRs per type since #462, the
    /// instance kinds per instance #461, host rows per host #460) and
    /// was inserted there before dispatch. Activity, reactivation on a
    /// live PTR, the RFC 6762 §5.2 cache maintenance reset and §7.1 steady state
    /// are what remains of the old `push_record`; a goodbye (TTL 0)
    /// passes through with its packet noted and nothing reactivated.
    fn note_filed_record(&mut self, svc_idx: usize, rec: &browse::RawRecord) {
        // Host addresses are not signs of service life: filing one on an
        // already-withdrawn service must not move its `last_seen`.
        // Only live PTRs reactivate, so an address never clears `withdrawn`.
        let withdrawn = !self.services[svc_idx].is_active;
        let prev_seen = self.services[svc_idx].last_seen;
        self.services[svc_idx].last_seen = Instant::now();
        if rec.ttl > 0 && rec.rtype == rtype::PTR {
            // Only a live PTR (re)announcement puts the service back on
            // the browse list. Answers to our own SRV re-queries must not
            // resurrect a withdrawn service: the phone is still on the
            // network and answers, but it no longer browses the service.
            // TTL 0 goodbyes pass through without reactivating; mark_goodbye
            // runs first anyway.
            self.services[svc_idx].revive();
        } else if withdrawn && rec.ttl > 0 {
            // A service never enumerated (no PTR rows at all) went gone by
            // its own rows (`expire_stale_services`), so a live row of its
            // own brings it back (#531). One that holds a PTR, a goodbye
            // included, still needs a live PTR.
            let svc = &self.services[svc_idx];
            let own =
                rec.name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&crate::browse::instance_name(
                        &svc.instance,
                        &svc.service_type,
                    ));
            if own
                && self
                    .records
                    .instance_ptrs(&svc.instance, &svc.service_type)
                    .is_empty()
            {
                self.services[svc_idx].revive();
            }
        }
        // Fresh answer resets the RFC 6762 §5.2 cache maintenance schedule, but only
        // if no row for this key is still inside its 80%-TTL window:
        // sibling rows with other rdata/sources may still need their
        // backoff, and clearing on every unrelated answer re-arms the
        // trigger each loop iteration (reset-driven storm). The row
        // itself already filed fresh, so the scan reads where rows of
        // its key live: the service's PTR rows in the per-type stores
        // (#462), or the instance's rows in the cache for SRV/TXT/NSEC
        // (#461).
        if rec.ttl > 0 {
            let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
            let still_expiring = if rec.rtype == rtype::PTR {
                self.records
                    .instance_ptrs(
                        &self.services[svc_idx].instance,
                        &self.services[svc_idx].service_type,
                    )
                    .into_iter()
                    .any(|r| row_in_maintenance_window(r, &key))
            } else {
                let instance = service_key(
                    &self.services[svc_idx].instance,
                    &self.services[svc_idx].service_type,
                );
                self.records
                    .instance_rows(&instance)
                    .into_iter()
                    .any(|r| row_in_maintenance_window(r, &key))
            };
            if !still_expiring {
                self.scheduler.maintenance_answered(&key);
            }
            self.mark_answered_if_unique(rec);
        }
        // Host-owned records (addresses, and e.g. HINFO for the host
        // name) say the host is alive, not the service. They never
        // reactivate, so a withdrawn service is still withdrawn here:
        // keep its original `last_seen`.
        let host_owned = {
            let host = self.services[svc_idx].hostname.trim_end_matches('.');
            !host.is_empty() && rec.name.trim_end_matches('.').eq_ignore_ascii_case(host)
        };
        if withdrawn && (rec.rtype == rtype::A || rec.rtype == rtype::AAAA || host_owned) {
            self.services[svc_idx].last_seen = prev_seen;
        }
    }

    /// Flip a service inactive when a goodbye names it. For a PTR goodbye
    /// the withdrawn instance is the rdata (base-type withdrawal, e.g. a
    /// phone stopping its share), so match that too. DNS names are
    /// case-insensitive.
    pub(super) fn mark_goodbye(&mut self, rec: &browse::RawRecord) {
        let mut candidates = vec![rec.name.trim_end_matches('.').to_ascii_lowercase()];
        if rec.rtype == rtype::PTR {
            candidates.push(rec.rdata.trim_end_matches('.').to_ascii_lowercase());
        }
        let Some(idx) = self.services.iter().position(|svc| {
            let full =
                crate::browse::instance_name(&svc.instance, &svc.service_type).to_ascii_lowercase();
            candidates.iter().any(|n| {
                n == &full || *n == browse::escape_label(&svc.instance).to_ascii_lowercase()
            })
        }) else {
            return;
        };
        // The goodbye already replaced its own observation in the cache,
        // so the service goes gone only by the usual rule (#531): no live
        // PTR left (another source's, or the same source's on another
        // interface, #264, keeps it up), or for a service never
        // enumerated no live row of its own. A goodbye for one TXT or SRV
        // of several (a TXT update says goodbye to the old one) leaves a
        // service with a live PTR live.
        if let Some(at) = Self::service_gone_since(&self.records, &self.services[idx]) {
            if self.services[idx].go(at) {
                self.diagnostics.services_expired_total += 1;
                let key = service_key(
                    &self.services[idx].instance,
                    &self.services[idx].service_type,
                );
                self.address_denials.forget(&key);
            }
        }
    }
}

/// Whether `r` is a live row of `key` still inside its 80%-TTL cache maintenance
/// window — the sibling that keeps a fresh answer from resetting the
/// question's cache maintenance schedule.
fn row_in_maintenance_window(r: &browse::RawRecord, key: &(String, u16)) -> bool {
    if r.ttl == 0 || r.name.trim_end_matches('.') != key.0.as_str() || r.rtype != key.1 {
        return false;
    }
    r.is_live() && in_maintenance_window(r.ttl_elapsed_secs(), r.ttl)
}
