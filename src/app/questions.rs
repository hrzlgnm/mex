// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

impl App {
    /// Whether an unresolved instance's Questions pane shows a question
    /// for `name` (a lowercased, dot-less key): its instance or its type.
    fn unresolved_claims_question(p: &UnresolvedInstance, name: &str) -> bool {
        crate::browse::instance_name(&p.instance, &p.service_type).to_ascii_lowercase() == name
            || p.service_type.to_ascii_lowercase() == name
    }

    /// Who claims each name (#650): `claims_question` and
    /// `unresolved_claims_question` turned around, list positions in
    /// list order, each once per name.
    fn build_question_claims(&self) -> QuestionClaims {
        fn claim(map: &mut HashMap<String, Vec<usize>>, name: String, i: usize) {
            let owners = map.entry(name).or_default();
            if owners.last() != Some(&i) {
                owners.push(i);
            }
        }
        let mut claims = QuestionClaims::default();
        for (i, svc) in self.services.iter().enumerate() {
            let instance =
                crate::browse::instance_name(&svc.instance, &svc.service_type).to_ascii_lowercase();
            claim(&mut claims.services, instance, i);
            for host in self.service_live_hosts(svc) {
                claim(&mut claims.services, host, i);
            }
            claim(
                &mut claims.services,
                svc.service_type.to_ascii_lowercase(),
                i,
            );
        }
        for (i, p) in self.unresolved_instances.iter().enumerate() {
            let instance =
                crate::browse::instance_name(&p.instance, &p.service_type).to_ascii_lowercase();
            claim(&mut claims.unresolved, instance, i);
            claim(
                &mut claims.unresolved,
                p.service_type.to_ascii_lowercase(),
                i,
            );
        }
        claims
    }

    /// The services and unresolved instances claiming `key`, by list
    /// position: from this pass's map, or a walk outside a pass.
    fn question_claimants(&self, key: &str) -> (Vec<usize>, Vec<usize>) {
        if let Some(cell) = &self.own_question_claims {
            let claims = cell.get_or_init(|| self.build_question_claims());
            let at = |map: &HashMap<String, Vec<usize>>| map.get(key).cloned().unwrap_or_default();
            return (at(&claims.services), at(&claims.unresolved));
        }
        let services = (0..self.services.len())
            .filter(|&i| self.claims_question(&self.services[i], key))
            .collect();
        let unresolved = (0..self.unresolved_instances.len())
            .filter(|&i| Self::unresolved_claims_question(&self.unresolved_instances[i], key))
            .collect();
        (services, unresolved)
    }

    /// Whether a question for `name` (an ASCII-folded key, no root dot)
    /// asks for this service: its instance name, a host it lives on by
    /// the live-SRV rule (the cache answers it, #453/#461), or its
    /// service type.
    pub(super) fn claims_question(&self, svc: &ServiceEntry, name: &str) -> bool {
        crate::browse::instance_name(&svc.instance, &svc.service_type).to_ascii_lowercase() == name
            || self.service_live_hosts(svc).iter().any(|h| h == name)
            || svc.service_type.to_ascii_lowercase() == name
    }

    /// The row an observed question files: its querier, its packet, and
    /// the interface it came in on (#612).
    fn observed_question_row(q: &browse::RawRecord, ev: &browse::Event) -> QuestionRow {
        QuestionRow {
            name: q.name.clone(),
            rtype_str: q.rtype_str.clone(),
            source: ev.source,
            at: q.received_at,
            bytes: ev.raw_bytes.clone(),
            iface: q.iface.clone(),
            ifindex: q.ifindex,
        }
    }

    /// File a question asking for a service, so the Records view can show
    /// who is asking (and the hex pane can show the query packet).
    /// Enumeration questions file on their selectable enumeration row.
    /// A question no row owns becomes a sighting (#429).
    pub(super) fn route_question(&mut self, q: &browse::RawRecord, ev: &browse::Event) {
        self.scheduler.note_observed(q, ev.source);
        let name = q.name.trim_end_matches('.').to_ascii_lowercase();
        let mut owned = false;
        if is_enum_name(&name) {
            for entry in &mut self.enum_entries {
                if entry.name.to_ascii_lowercase() == name {
                    owned = true;
                    Self::file_question_counted(
                        &mut entry.questions,
                        &mut entry.questions_dropped,
                        Self::observed_question_row(q, ev),
                    );
                    entry.last_seen = Instant::now();
                    entry.last_event = Some(ev.clone());
                }
            }
        } else {
            for i in 0..self.services.len() {
                if self.claims_question(&self.services[i], &name) {
                    owned = true;
                    let svc = &mut self.services[i];
                    Self::file_question_counted(
                        &mut svc.questions,
                        &mut svc.questions_dropped,
                        Self::observed_question_row(q, ev),
                    );
                }
            }
        }
        // Questions for an instance still waiting for its SRV park on it,
        // as our own do (`route_own_question`), and move to the service on
        // promotion.
        if !is_enum_name(&name) {
            for p in &mut self.unresolved_instances {
                let full =
                    crate::browse::instance_name(&p.instance, &p.service_type).to_ascii_lowercase();
                if full == name || p.service_type.to_ascii_lowercase() == name {
                    owned = true;
                    Self::file_question_counted(
                        &mut p.questions,
                        &mut p.questions_dropped,
                        Self::observed_question_row(q, ev),
                    );
                }
            }
        }
        // #429: a question nothing here owns yet (e.g. a storm for a host no
        // service names) is sighted instead, like out-of-scope questions,
        // so the analyzer still judges its rate; ownership resolves when it
        // runs, so a service that appears later claims it.
        if owned {
            // A row now stands for this asking: a sighting filed while
            // nothing owned the name would count the same storm twice.
            self.drop_question_sightings(q);
        } else {
            self.ingest_sighting(SightingKind::Question, q.clone());
        }
    }

    /// File one question row (see `file_question_row`) and count an
    /// evicted row in `drops`, for the dump truncation marker.
    pub(super) fn file_question_counted(
        rows: &mut Vec<QuestionRow>,
        drops: &mut u64,
        row: QuestionRow,
    ) {
        if Self::file_question_row(rows, row) {
            *drops += 1;
        }
    }

    /// File one question row, refreshing it in place (seen-at, case,
    /// bytes and ingress) when the same (name, type, source) asks again.
    /// Caps the list at `QUESTION_CAP` rows (the window ages rows out
    /// separately, in `evict_expired`). Returns true when an old row was
    /// evicted, so callers can count drops for the dump truncation
    /// marker.
    ///
    /// Prefer `file_question_counted` at call sites: it files the row
    /// and bumps the entry's eviction counter in one call.
    pub(super) fn file_question_row(rows: &mut Vec<QuestionRow>, row: QuestionRow) -> bool {
        // DNS names compare case-insensitively (RFC 4343); the row keeps
        // the latest asking's case for display.
        let key = row.name.to_ascii_lowercase();
        match rows.iter().position(|q| {
            q.name.to_ascii_lowercase() == key
                && q.rtype_str == row.rtype_str
                && q.source == row.source
        }) {
            Some(pos) => {
                rows[pos] = row;
                false
            }
            None => {
                rows.push(row);
                if rows.len() <= QUESTION_CAP {
                    return false;
                }
                // Rows already past the window would age out on the next
                // expiry pass anyway: drop them first, uncounted, so they
                // never cost a live row its slot.
                let now = Instant::now();
                rows.retain(|q| now.saturating_duration_since(q.at) <= QUESTION_WINDOW);
                if rows.len() <= QUESTION_CAP {
                    return false;
                }
                // Still full of live rows: evict the stalest by seen-at, not
                // the first in the list (a re-ask refreshes in place, so the
                // front row can be the freshest).
                if let Some(stalest) = rows
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, q)| q.at)
                    .map(|(i, _)| i)
                {
                    rows.remove(stalest);
                }
                true
            }
        }
    }

    /// File a question we sent ourselves, inferred from the send path:
    /// the listener drops our own looped-back copies, so our transmissions
    /// never arrive as events. Store a minimal query packet for the question fields rather
    /// than reusing unrelated latest-event bytes. Filed for real sends and
    /// §7.3 suppressions alike: both are continuous-query demand. Discovery sends
    /// precede the service, so matching unresolved instances park them until
    /// `handle_srv` moves them over on promotion. Passive mode sends nothing.
    pub(super) fn route_own_question(&mut self, name: &str, rtype: u16, qu: bool) {
        // Display in the same fully-qualified form as observed questions
        // (`display_name` adds the root dot); match on the dot-less key.
        let bare = name.trim_end_matches('.');
        let display = format!("{bare}.");
        let key = bare.to_ascii_lowercase();
        // Only the types we ever transmit (`record_type_from_u16`) can
        // reach this path.
        let Some(label) = browse::record_type_from_u16(rtype).and(browse::rtype_name(rtype)) else {
            return;
        };
        let bytes = browse::inferred_question_packet(name, rtype, qu).unwrap_or_else(|| {
            log::warn!("mex: cannot encode inferred query packet for {name} TYPE{rtype}");
            Vec::new()
        });
        let at = Instant::now();
        // Our own send: no querier but us, no ingress.
        let own_row = || QuestionRow {
            name: display.clone(),
            rtype_str: label.to_string(),
            source: SELF_SOURCE,
            at,
            bytes: bytes.clone(),
            iface: String::new(),
            ifindex: 0,
        };
        if is_enum_name(&key) {
            for entry in &mut self.enum_entries {
                if entry.name.to_ascii_lowercase() == key {
                    Self::file_question_counted(
                        &mut entry.questions,
                        &mut entry.questions_dropped,
                        own_row(),
                    );
                    entry.last_seen = at;
                }
            }
            return;
        }
        let (services, unresolved) = self.question_claimants(&key);
        for i in services {
            if let Some(svc) = self.services.get_mut(i) {
                Self::file_question_counted(
                    &mut svc.questions,
                    &mut svc.questions_dropped,
                    own_row(),
                );
            }
        }
        for i in unresolved {
            if let Some(p) = self.unresolved_instances.get_mut(i) {
                Self::file_question_counted(&mut p.questions, &mut p.questions_dropped, own_row());
            }
        }
    }
}

/// Who claims each name for our own questions (#650): positions in
/// `App::services` and `App::unresolved_instances` by lowercased,
/// dot-less name.
#[derive(Debug, Default)]
pub(super) struct QuestionClaims {
    services: HashMap<String, Vec<usize>>,
    unresolved: HashMap<String, Vec<usize>>,
}
