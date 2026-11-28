// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::cache::{is_instance_owner, same_observation};
use super::*;

/// Whether `rec` is held once per host in the cache (#460): an address,
/// or a host-owned record (HINFO, host NSEC, NS, CNAME) whose owner is
/// not a service instance. Everything else is a PTR row on its service
/// (#462 moves that store) or an instance row the cache holds per
/// instance (#461).
fn is_host_owned(rec: &browse::RawRecord) -> bool {
    matches!(rec.rtype, 1 | 28) || (matches!(rec.rtype, 2 | 5 | 13 | 47) && !is_instance_owner(rec))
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
        // Denials first: the filing gate then keeps this packet's own
        // address additionals off a denying service, with no side effects
        // (e.g. cache-flush damping) for rows it never keeps.
        self.ingest_address_denials(ev);
        // NSEC rows go last, so an NSEC placed before its SRV in the
        // packet still finds the service that SRV creates.
        let (others, nsecs): (Vec<_>, Vec<_>) = ev.answers.iter().partition(|r| r.rtype != 47);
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
            // instance (#461) — a goodbye replacing the row it
            // withdraws. `replaced` keeps the pre-filing view the SRV
            // host-stability rule reads; the PTR stores still wait for
            // their readers (#462).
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
            self.note_overheard(q, ev);
            self.route_question(q, ev);
        }
        // Out-of-scope known answers are beliefs, not facts, but still
        // out-of-scope data on the wire: sighted, never filed as rows.
        for ka in &ev.query_kas {
            if !anomalies::is_mdns_answer_type(ka.rtype) {
                self.ingest_sighting(SightingKind::KnownAnswer, ka.clone());
            }
        }
    }

    /// Lowercased keys of every live and pending service instance.
    pub(super) fn live_service_keys(&self) -> HashSet<String> {
        self.services
            .iter()
            .map(|s| service_key(&s.instance, &s.service_type))
            .chain(
                self.pending_instances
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
            if let Some(entry) = self
                .enum_entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(rec.name.trim_end_matches('.')))
            {
                entry.last_seen = Instant::now();
                entry.last_event = Some(ev.clone());
                // DNS names compare case-insensitively (RFC 6763 §7): a
                // peer varying the wire case must refresh the row, not
                // grow the list.
                if let Some(pos) = entry.answers.iter().position(|r| {
                    r.name.eq_ignore_ascii_case(&rec.name)
                        && r.rtype == rec.rtype
                        && same_ptr_target(r, rec)
                        && r.source == rec.source
                        && r.ifindex == rec.ifindex
                }) {
                    entry.answers[pos] = rec.clone();
                } else {
                    entry.answers.push(rec.clone());
                }
            }
            return;
        }
        // The goodbye row itself already replaced its observation in
        // the cache (#460 host rows, #461 instance kinds): every
        // claiming service reads the withdrawal through its view or
        // the host rule. The touched services note the packet; PTR
        // rows still keep their per-service copies (#462).
        let hits = self.goodbye_hits(rec);
        for i in hits {
            self.services[i].last_event = Some(ev.clone());
            if is_host_owned(rec) {
                continue;
            }
            if rec.rtype == 12 {
                self.push_record(i, rec);
            } else {
                self.note_filed_record(i, rec);
            }
        }
    }

    /// Services a goodbye touches, by the names it withdraws: the
    /// record's owner, and for a PTR its target. A service matches by
    /// full instance name, instance label, selected hostname or a live
    /// SRV target (alternate hosts count, as for addresses) — the host
    /// rule, answered by the cache (#453, #461).
    fn goodbye_hits(&self, rec: &browse::RawRecord) -> Vec<usize> {
        let mut names = vec![rec.name.trim_end_matches('.').to_ascii_lowercase()];
        if rec.rtype == 12 {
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
            12 => self.handle_ptr(rec, ev),
            33 => self.handle_srv(rec, ev, replaced),
            16 => self.handle_txt(rec, ev),
            1 | 28 => self.handle_addr(rec, ev),
            _ => self.handle_other(rec, ev),
        }
    }

    pub(super) fn handle_ptr(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let st = rec.name.trim_end_matches('.');
        let target = rec.rdata.trim_end_matches('.');

        if is_enum_name(st) {
            // Track enumeration answers for known-answer suppression and
            // for the continuous browse set; polling itself runs through
            // the §5.2 backoff in poll_continuous. Keys are lowercased so
            // `_HTTP` and `_http` announcements coalesce (RFC 6763 §7).
            // The full answer is also filed on the selectable enumeration
            // row so the Answers pane shows what each link advertises.
            self.scheduler.note_enum_type(target, rec);
            if let Some(entry) = self
                .enum_entries
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(st))
            {
                entry.last_seen = Instant::now();
                entry.last_event = Some(ev.clone());
                // DNS names compare case-insensitively (RFC 6763 §7): a
                // peer varying the wire case must refresh the row, not
                // grow the list.
                if let Some(pos) = entry.answers.iter().position(|r| {
                    r.name.eq_ignore_ascii_case(&rec.name)
                        && r.rtype == rec.rtype
                        && same_ptr_target(r, rec)
                        && r.source == rec.source
                        && r.ifindex == rec.ifindex
                }) {
                    entry.answers[pos] = rec.clone();
                } else {
                    entry.answers.push(rec.clone());
                }
                // A fresh answer resets the requery schedule unless a
                // sibling row is still inside its 80%-TTL window.
                let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
                let still_expiring = entry.answers.iter().any(|r| {
                    if r.ttl == 0
                        || r.name.trim_end_matches('.') != key.0.as_str()
                        || r.rtype != key.1
                    {
                        return false;
                    }
                    let elapsed = r.received_at.elapsed().as_secs() as u32;
                    elapsed <= r.ttl && in_refresh_window(elapsed, r.ttl)
                });
                if !still_expiring {
                    self.scheduler.refresh_answered(&key);
                }
            }
            return;
        }

        // Reverse-mapping PTRs (in-addr.arpa / ip6.arpa) map addresses to
        // hostnames; they are not service enumeration and must not seed
        // pending services (which check_type_format would then flag).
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
            // duplicate entry that only expires via the grace timeout.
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
                self.push_record(idx, rec);
                return;
            }
            let pi = self.ensure_pending(instance, &svc_type);
            if !self.pending_instances[pi]
                .subtypes
                .iter()
                .any(|s| s.as_slice().eq_ignore_ascii_case(&subtype))
            {
                self.pending_instances[pi].subtypes.push(subtype);
            }
            self.pending_instances[pi].answers.push(rec.clone());
            return;
        }

        let (instance, st) = Self::ptr_instance(rec, target, st);
        let (instance, st) = (instance.as_str(), st.as_str());
        // A PTR for an already-confirmed service (SRV first, the passive
        // order) lands on that service only, like late TXT and subtype
        // PTRs. A pending copy here would be refreshed by every later PTR
        // and only absorbed by the next SRV. It must still reactivate the
        // service: after a goodbye the service is inactive, and push_record
        // reactivates on a live PTR (SRV/TXT answers still cannot resurrect
        // a withdrawn service).
        if let Some(idx) = self.services.iter().position(|s| {
            s.instance.eq_ignore_ascii_case(instance) && s.service_type.eq_ignore_ascii_case(st)
        }) {
            self.services[idx].last_event = Some(ev.clone());
            self.push_record(idx, rec);
            return;
        }
        let pi = self.ensure_pending(instance, st);
        self.pending_instances[pi].answers.push(rec.clone());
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
        for p in &self.pending_instances {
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
                            && r.rtype == 33
                            && r.ttl > r.received_at.elapsed().as_secs() as u32
                            && srv_target(&r.rdata)
                                .is_some_and(|t| t.eq_ignore_ascii_case(target_norm))
                    })
                };
                let current_live = live_target(&current_norm);
                let target_known = live_target(&new_norm)
                    || replaced.is_some_and(|old| {
                        // Same identity means same rdata, so the
                        // replaced row named `new_norm` too.
                        old.ttl > old.received_at.elapsed().as_secs() as u32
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
        // cache per instance (#461), the hosts' rows per host (#460), so
        // a service promoted after they arrived reads them like every
        // sibling.

        // merge any cached data from pending_instances, routing each
        // record through its filing path so live PTRs reactivate a
        // returned service (and replace their goodbye rows) instead of
        // duplicating them via a blind extend. TXT and instance NSEC
        // rows are the cache's already (#461); only their filing
        // effects on the service remain to run.
        let svc_idx = idx;
        let mut i = 0;
        while i < self.pending_instances.len() {
            if self.pending_instances[i]
                .instance
                .eq_ignore_ascii_case(&instance)
                && self.pending_instances[i]
                    .service_type
                    .eq_ignore_ascii_case(&service_type)
            {
                let p = self.pending_instances.swap_remove(i);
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
                let answers = p.answers;
                for rec in &answers {
                    if rec.rtype == 12 {
                        self.push_record(svc_idx, rec);
                    } else {
                        self.note_filed_record(svc_idx, rec);
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    pub(super) fn handle_txt(&mut self, rec: &browse::RawRecord, ev: &browse::Event) {
        let Some((instance, service_type)) = self.split_owner(rec) else {
            return;
        };
        // Late TXT (arriving after the SRV already promoted the service,
        // the normal passive-mode order) lands on the live service
        // directly; otherwise it waits in pending for the SRV merge.
        if let Some(idx) = self.services.iter().position(|s| {
            s.instance.eq_ignore_ascii_case(&instance)
                && s.service_type.eq_ignore_ascii_case(&service_type)
        }) {
            self.services[idx].last_event = Some(ev.clone());
            self.note_filed_record(idx, rec);
            return;
        }
        let pi = self.ensure_pending(&instance, &service_type);

        self.pending_instances[pi].answers.push(rec.clone());
        // The pending instance already drives the TXT stream: a TXT
        // arriving before its SRV answers it too (#438).
        self.dampen_if_unique(rec);
    }

    /// RFC 6762 §5.2: a unique answer (`is_unique_answer`: cache-flush
    /// bit, or a type unique by definition) means no other answers are
    /// forthcoming, so dampen its question's exponential discovery stream
    /// and let the 80%-TTL refresh take over. Only a fresh answer does,
    /// as at stream creation (`has_fresh_unique_answer`): a goodbye, or a
    /// row that expired or reached its refresh window while it waited on a
    /// pending instance, leaves the stream asking, since the refresh won't
    /// maintain it.
    fn dampen_if_unique(&mut self, rec: &browse::RawRecord) {
        let elapsed = rec.received_at.elapsed().as_secs() as u32;
        let fresh = rec.ttl > 0 && elapsed < rec.ttl && !in_refresh_window(elapsed, rec.ttl);
        if fresh && is_unique_answer(rec) {
            let ckey = Scheduler::continuous_key(rec.name.trim_end_matches('.'), rec.rtype);
            // Per link (#441): the answer covers the link it came in on;
            // the stream is dampened once every usable link is covered,
            // or at once when the answer's link is unknown.
            let usable = self.query_links();
            let Some(link) = self.answer_link(rec) else {
                // An unknown link covers every link usable now (dampening
                // at once, as before), so a link appearing later is still
                // noticed and asked.
                for link in &usable {
                    self.scheduler.cover(&ckey, link.clone(), &usable);
                }
                self.scheduler.dampen(&ckey);
                return;
            };
            if self.scheduler.cover(&ckey, link, &usable) {
                self.scheduler.dampen(&ckey);
            }
        }
    }

    /// File an address with its host, once (#460): the cache holds the
    /// observation per source and link, and every service on the host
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
        // Fresh answer resets the RFC 6762 §5.2 requery schedule, but only
        // if no row for this key is still inside its 80%-TTL window —
        // read off the host's own rows, the one copy there is.
        let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
        let still_expiring = self.records.host_rows(&host).into_iter().any(|r| {
            if r.ttl == 0 || r.rtype != rec.rtype {
                return false;
            }
            let elapsed = r.received_at.elapsed().as_secs() as u32;
            r.name.trim_end_matches('.') == key.0.as_str()
                && elapsed <= r.ttl
                && in_refresh_window(elapsed, r.ttl)
        });
        if !still_expiring {
            self.scheduler.refresh_answered(&key);
        }
        self.dampen_if_unique(rec);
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
            // An instance NSEC before the SRV: keep it on the pending
            // instance, which hands its rows over on promotion.
            if rec.rtype == 47 {
                for p in &mut self.pending_instances {
                    let full = crate::browse::instance_name(&p.instance, &p.service_type)
                        .to_ascii_lowercase();
                    if full != name {
                        continue;
                    }
                    p.answers.retain(|r| {
                        !(r.rtype == rec.rtype
                            && r.name.eq_ignore_ascii_case(&rec.name)
                            && r.source == rec.source
                            && r.ifindex == rec.ifindex)
                    });
                    p.answers.push(rec.clone());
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
                let elapsed = r.received_at.elapsed().as_secs() as u32;
                r.name.trim_end_matches('.') == key.0.as_str()
                    && elapsed <= r.ttl
                    && in_refresh_window(elapsed, r.ttl)
            });
            if !still_expiring {
                self.scheduler.refresh_answered(&key);
            }
            self.dampen_if_unique(rec);
        }
    }

    pub(super) fn ensure_pending(&mut self, instance: &str, service_type: &str) -> usize {
        for (i, p) in self.pending_instances.iter().enumerate() {
            if p.instance.eq_ignore_ascii_case(instance)
                && p.service_type.eq_ignore_ascii_case(service_type)
            {
                self.pending_instances[i].last_seen = Instant::now();
                return i;
            }
        }
        let i = self.pending_instances.len();
        self.pending_instances.push(PendingService {
            instance: instance.to_string(),
            service_type: service_type.to_string(),
            answers: Vec::new(),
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
            answers: Vec::new(),
            questions: Vec::new(),
            questions_dropped: 0,
            last_seen: now,
            is_active: true,
            last_event: None,
        });
        self.diagnostics.services_seen_total += 1;
        self.services.len() - 1
    }

    /// File a service-owned row — a PTR of the service type or a
    /// subtype PTR, the kinds whose store #462 moves — on its service,
    /// with the filing effects of [`App::note_filed_record`]. SRV, TXT
    /// and instance NSEC rows live in the cache per instance (#461),
    /// addresses and host-owned rows per host (#460): neither passes
    /// through here any more.
    pub(super) fn push_record(&mut self, svc_idx: usize, rec: &browse::RawRecord) {
        let s = &mut self.services[svc_idx];
        // Replace the stale copy of the same record (name, type, rdata,
        // source, link): per link, so one source heard on two links keeps
        // a row on each (#264). Owner names fold ASCII case (RFC 6762
        // §16), so a copy in another wire case replaces the row (#402);
        // rdata compares exactly (TXT data is case-sensitive).
        if let Some(pos) = s.answers.iter().position(|r| {
            r.name.eq_ignore_ascii_case(&rec.name)
                && r.rtype == rec.rtype
                && r.rdata == rec.rdata
                && r.source == rec.source
                && r.ifindex == rec.ifindex
        }) {
            s.answers[pos] = rec.clone();
        } else {
            s.answers.push(rec.clone());
        }
        self.note_filed_record(svc_idx, rec);
    }

    /// The per-service effects of filing `rec`, whatever store holds
    /// the row: activity, reactivation on a live PTR, the RFC 6762
    /// §5.2 requery reset, and §7.1 dampening. Storage is the
    /// caller's business (see [`App::push_record`]); a goodbye (TTL 0)
    /// passes through with its packet noted and nothing reactivated.
    fn note_filed_record(&mut self, svc_idx: usize, rec: &browse::RawRecord) {
        // Host addresses are not signs of service life: filing one on an
        // already-withdrawn service must not extend its grace deadline.
        // Only live PTRs reactivate, so an address never clears `withdrawn`.
        let withdrawn = !self.services[svc_idx].is_active;
        let prev_seen = self.services[svc_idx].last_seen;
        self.services[svc_idx].last_seen = Instant::now();
        if rec.ttl > 0 && rec.rtype == 12 {
            // Only a live PTR (re)announcement puts the service back on
            // the browse list. Answers to our own SRV re-queries must not
            // resurrect a withdrawn service: the phone is still on the
            // network and answers, but it no longer browses the service.
            // TTL 0 goodbyes pass through without reactivating; mark_goodbye
            // runs first anyway.
            self.services[svc_idx].is_active = true;
        }
        // Fresh answer resets the RFC 6762 §5.2 requery schedule, but only
        // if no row for this key is still inside its 80%-TTL window:
        // sibling rows with other rdata/sources may still need their
        // backoff, and clearing on every unrelated answer re-arms the
        // trigger each loop iteration (reset-driven storm). The row
        // itself already filed fresh, so the scan reads where rows of
        // its key live: the service's PTR rows, or the instance's rows
        // in the cache for SRV/TXT/NSEC (#461).
        if rec.ttl > 0 {
            let key = (rec.name.trim_end_matches('.').to_string(), rec.rtype);
            let still_expiring = if rec.rtype == 12 {
                self.services[svc_idx]
                    .answers
                    .iter()
                    .any(|r| row_in_refresh_window(r, &key))
            } else {
                let instance = service_key(
                    &self.services[svc_idx].instance,
                    &self.services[svc_idx].service_type,
                );
                self.records
                    .instance_rows(&instance)
                    .into_iter()
                    .any(|r| row_in_refresh_window(r, &key))
            };
            if !still_expiring {
                self.scheduler.refresh_answered(&key);
            }
            self.dampen_if_unique(rec);
        }
        // Host-owned records (addresses, and e.g. HINFO for the host
        // name) say the host is alive, not the service. They never
        // reactivate, so a withdrawn service is still withdrawn here:
        // keep its original grace deadline.
        let host_owned = {
            let host = self.services[svc_idx].hostname.trim_end_matches('.');
            !host.is_empty() && rec.name.trim_end_matches('.').eq_ignore_ascii_case(host)
        };
        if withdrawn && (rec.rtype == 1 || rec.rtype == 28 || host_owned) {
            self.services[svc_idx].last_seen = prev_seen;
        }
    }

    /// Flip a service inactive when a goodbye names it. For a PTR goodbye
    /// the withdrawn instance is the rdata (base-type withdrawal, e.g. a
    /// phone stopping its share), so match that too. DNS names are
    /// case-insensitive.
    pub(super) fn mark_goodbye(&mut self, rec: &browse::RawRecord) {
        let mut candidates = vec![rec.name.trim_end_matches('.').to_ascii_lowercase()];
        if rec.rtype == 12 {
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
        // Another live copy of the withdrawn record (another source, or
        // the same source on another link, #264) keeps the service up:
        // only this copy's row goes `bye`. The goodbye already replaced
        // its own observation in the cache, so the instance kinds read
        // their rows there (#461); PTR rows still sit on the service
        // (#462).
        let still_announced = if rec.rtype == 12 {
            self.services[idx].answers.iter().any(|r| {
                r.rtype == rec.rtype
                    && r.name.eq_ignore_ascii_case(&rec.name)
                    && r.rdata.eq_ignore_ascii_case(&rec.rdata)
                    && !(r.source == rec.source && r.ifindex == rec.ifindex)
                    && record_liveness(r) == RecordLiveness::Live
            })
        } else {
            let key = service_key(
                &self.services[idx].instance,
                &self.services[idx].service_type,
            );
            // Any other live row of the same name+type keeps the service
            // up: a different SRV target from the same responder is still
            // an active announcement. The withdrawn observation itself is
            // already a goodbye in the cache, so it cannot match Live.
            self.records.instance_rows(&key).into_iter().any(|r| {
                r.rtype == rec.rtype
                    && r.name.eq_ignore_ascii_case(&rec.name)
                    && record_liveness(r) == RecordLiveness::Live
            })
        };
        if !still_announced {
            self.services[idx].is_active = false;
        }
    }
}

/// Whether `r` is a live row of `key` still inside its 80%-TTL refresh
/// window — the sibling that keeps a fresh answer from resetting the
/// question's requery schedule.
fn row_in_refresh_window(r: &browse::RawRecord, key: &(String, u16)) -> bool {
    if r.ttl == 0 || r.name.trim_end_matches('.') != key.0.as_str() || r.rtype != key.1 {
        return false;
    }
    let elapsed = r.received_at.elapsed().as_secs() as u32;
    elapsed <= r.ttl && in_refresh_window(elapsed, r.ttl)
}
