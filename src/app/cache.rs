// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The record cache (#456): one store per record kind, every entry the
//! observations of one owner name, keyed by `anomalies::name_key`
//! (ASCII case folded, root dot dropped, RFC 6762 §16). A deep module:
//! callers insert records and ask for rows or hosts, never its maps.
//!
//! Since #460 every in-scope response record files here at ingest, and
//! A/AAAA and host-owned rows are read out of the per-host store: one
//! observation per host, shown by every service on it through the host
//! rule. Since #461 a service's SRV, TXT and instance NSEC rows are
//! the per-instance store's, read through the service view, and the
//! live-SRV host rule (#453) is a cache lookup. Since #462 the PTR
//! and subtype PTR stores hold those rows per type, so services,
//! unresolved instances and enumeration rows are views over them: a
//! unresolved instance is a cache entry without an SRV yet, and
//! promotion moves no records.

use super::*;
use crate::browse::rtype;

mod poof;

/// One store of the [`RecordCache`], named for readers that list the
/// cache as filed (the state dump, #473).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Store {
    Ptr,
    Subtypes,
    Instances,
    Hosts,
}

impl Store {
    /// Every store, in the order the dump lists them.
    pub(super) const ALL: [Store; 4] =
        [Store::Ptr, Store::Subtypes, Store::Instances, Store::Hosts];

    /// The store's name in the dump: its `records` key and its
    /// `cache_<label>_*` diagnostics.
    pub(super) fn label(self) -> &'static str {
        match self {
            Store::Ptr => "ptr",
            Store::Subtypes => "subtypes",
            Store::Instances => "instances",
            Store::Hosts => "hosts",
        }
    }
}

/// The record cache (#459): one store per record kind.
///
/// Each entry holds one observation per source and ingress interface (#264),
/// the full raw record as seen — the identity `push_record` replaces by
/// today: ASCII-folded owner name (the store key already folds it),
/// exact rdata, source, ifindex.
#[derive(Debug, Default)]
pub(super) struct RecordCache {
    /// PTR observations by service type (the PTR owner; the
    /// enumeration name is just a type-shaped owner).
    ptr: HashMap<String, Vec<browse::RawRecord>>,
    /// Subtype PTR observations (`sub._sub._svc._tcp.local`) by
    /// subtype owner.
    subtypes: HashMap<String, Vec<browse::RawRecord>>,
    /// SRV, TXT and instance NSEC observations by instance (the full
    /// owner name).
    instances: HashMap<String, Vec<browse::RawRecord>>,
    /// A/AAAA and host-owned records (HINFO, host NSEC, NS, CNAME) by
    /// hostname.
    hosts: HashMap<String, Vec<browse::RawRecord>>,
    /// Where the PTR and subtype PTR rows naming each instance sit, by
    /// the instance's name key (#646), so `instance_ptrs` reads one
    /// instance's rows instead of scanning its type. Filing keeps it
    /// right on its own: a row is recorded when appended; a replacement
    /// names the same instance (a PTR's identity includes its target);
    /// rows are never removed (#531).
    ptrs_by_instance: HashMap<String, Vec<PtrSlot>>,
    /// The instances whose SRV rows name each host, live or not, by
    /// host key (#656), so the host rule's reverse (`instances_naming`,
    /// `instances_on`) reads one host's instances instead of scanning
    /// every instance. Kept right by filing alone, as `ptrs_by_instance`
    /// is: an SRV's identity includes its target, so a replacement names
    /// the same host, and rows are never removed (#531).
    srvs_by_host: HashMap<String, HashSet<String>>,
    /// Passive Observation Of Failures (RFC 6762 §10.5, #723): the
    /// queries waiting on each record and its failures.
    poof: poof::Poof,
    /// The latest packet receive time seen, the clock POOF judges a
    /// capture replay by.
    poof_clock: Option<Instant>,
}

/// One indexed PTR row: its store (`Store::Ptr` or `Store::Subtypes`),
/// owner key and position in that owner's rows.
#[derive(Debug)]
struct PtrSlot {
    store: Store,
    owner: String,
    pos: usize,
}

impl RecordCache {
    /// File one response record into its kind's store, replacing the
    /// observation with the same identity (newest wins, first-seen
    /// position kept, as `push_record` does today). A TTL-0 goodbye
    /// files under the same identity, so the row shows as gone instead
    /// of vanishing — exactly what `ingest_goodbye` files through
    /// `push_record` today. Out-of-scope types (sightings, never rows)
    /// never enter; reverse-mapping PTRs file as host records under their
    /// reverse name (#480), never as service enumeration.
    /// Returns the observation it replaced, for callers that need the
    /// pre-filing view — the SRV host-stability rule reads what the
    /// instance's SRVs said before this record filed.
    pub(super) fn insert(&mut self, rec: &browse::RawRecord) -> Option<browse::RawRecord> {
        if !anomalies::is_mdns_answer_type(rec.rtype) {
            return None;
        }
        let store = Self::store_for(rec);
        let owner = anomalies::name_key(&rec.name);
        if matches!(store, Store::Ptr | Store::Subtypes) {
            return self.insert_ptr(store, owner, rec);
        }
        let rows = self.store_mut(store).entry(owner.clone()).or_default();
        supersede(rows, rec);
        let replaced = Self::push(rows, rec);
        if replaced.is_none() && rec.rtype == rtype::SRV {
            if let Some(target) = srv_target(&rec.rdata) {
                // A set: a host with many services pays one insert per
                // new SRV, not a scan of its instances.
                self.srvs_by_host
                    .entry(anomalies::host_id(target))
                    .or_default()
                    .insert(owner);
            }
        }
        replaced
    }

    /// `insert` for a PTR or subtype PTR row. A type's store holds a row
    /// per instance, so the observation it replaces is looked up among
    /// the rows naming the same instance (`ptrs_by_instance`), not by a
    /// scan of the whole store (#656): one with the same identity names
    /// the same target, hence the same instance. A new row is indexed
    /// under the instance it names (a reverse-mapping PTR files as a host
    /// record, #480, and names none); a replacement keeps its slot.
    fn insert_ptr(
        &mut self,
        store: Store,
        owner: String,
        rec: &browse::RawRecord,
    ) -> Option<browse::RawRecord> {
        let (instance, service_type) = ptr_row_instance(rec);
        let instance_key = anomalies::name_key(&browse::instance_name(&instance, &service_type));
        let slots = self.ptrs_by_instance.entry(instance_key).or_default();
        let rows = match store {
            Store::Ptr => &mut self.ptr,
            _ => &mut self.subtypes,
        }
        .entry(owner.clone())
        .or_default();
        let same = slots.iter().find_map(|slot| {
            (slot.store == store && slot.owner == owner)
                .then_some(slot.pos)
                .filter(|&pos| rows.get(pos).is_some_and(|r| same_observation(r, rec)))
        });
        if let Some(pos) = same {
            return Some(std::mem::replace(&mut rows[pos], rec.clone()));
        }
        rows.push(rec.clone());
        slots.push(PtrSlot {
            store,
            owner,
            pos: rows.len() - 1,
        });
        None
    }

    /// The PTR observations of one service type (the PTR owner name;
    /// the enumeration name included). First-seen order.
    pub(super) fn ptrs_of_type(&self, service_type: &str) -> Vec<&browse::RawRecord> {
        self.ptr
            .get(&anomalies::name_key(service_type))
            .into_iter()
            .flatten()
            .collect()
    }

    /// The PTR and subtype PTR observations that name one service
    /// instance `(instance, service_type)`: the rows `handle_ptr`
    /// files on the service (or its unresolved instance) — its type's
    /// PTRs, a shorter type's PTRs whose multi-label target names it
    /// as the deeper type, and the subtype PTRs naming it. Typed rows
    /// first, then subtype rows, each first-seen. What the per-service
    /// copies held until #462. Read from the per-instance index (#646):
    /// it costs this instance's rows, not its type's.
    pub(super) fn instance_ptrs(
        &self,
        instance: &str,
        service_type: &str,
    ) -> Vec<&browse::RawRecord> {
        let key = anomalies::name_key(&browse::instance_name(instance, service_type));
        let mut typed = Vec::new();
        let mut subtyped = Vec::new();
        for slot in self.ptrs_by_instance.get(&key).into_iter().flatten() {
            // Checked, not trusted: a store reshaped by hand (tests) can
            // only leave rows out, never panic or add another's.
            let Some(row) = self
                .store(slot.store)
                .get(&slot.owner)
                .and_then(|rows| rows.get(slot.pos))
            else {
                continue;
            };
            // A subtype PTR may name the instance from any owner.
            let subtype = slot.store == Store::Subtypes;
            let owner = (!subtype).then_some(slot.owner.as_str());
            if ptr_names(owner, &ptr_row_instance(row), instance, service_type) {
                if subtype {
                    subtyped.push(row);
                } else {
                    typed.push(row);
                }
            }
        }
        // The type's (and a shorter type's) PTRs first, then subtype
        // PTRs, each first-seen.
        typed.extend(subtyped);
        typed
    }

    /// Every PTR and subtype PTR observation in one walk, each with the
    /// (instance, service type) its target names (`ptr_row_instance`)
    /// and the PTR store's owner key (`None` for a subtype PTR, which
    /// `instance_ptrs` matches under any owner): what the per-pass
    /// candidate index groups (#643) instead of asking `instance_ptrs`
    /// once per question.
    pub(super) fn ptr_rows_with_instance(
        &self,
    ) -> impl Iterator<Item = (Option<&str>, (String, String), &browse::RawRecord)> {
        let typed = self
            .ptr
            .iter()
            .flat_map(|(owner, rows)| rows.iter().map(move |r| (Some(owner.as_str()), r)));
        let subtypes = self.subtypes.values().flatten().map(|r| (None, r));
        typed
            .chain(subtypes)
            .map(|(owner, r)| (owner, ptr_row_instance(r), r))
    }

    /// The SRV, TXT and instance-NSEC observations of one instance (its
    /// full owner name). First-seen order.
    pub(super) fn instance_rows(&self, instance: &str) -> Vec<&browse::RawRecord> {
        self.instances
            .get(&anomalies::name_key(instance))
            .into_iter()
            .flatten()
            .collect()
    }

    /// The observations one host owns: its A/AAAA and host records
    /// (HINFO, host NSEC, NS, CNAME). First-seen order.
    pub(super) fn host_rows(&self, host: &str) -> Vec<&browse::RawRecord> {
        self.hosts
            .get(&anomalies::name_key(host))
            .into_iter()
            .flatten()
            .collect()
    }

    /// Every observation filed under one name, in every store, with the
    /// store it's in (#648): what a question's own name holds.
    pub(super) fn rows_named(&self, name: &str) -> Vec<(Store, &browse::RawRecord)> {
        let key = anomalies::name_key(name);
        Store::ALL
            .into_iter()
            .flat_map(|store| {
                self.store(store)
                    .get(&key)
                    .into_iter()
                    .flatten()
                    .map(move |r| (store, r))
            })
            .collect()
    }

    /// Every host-owned observation, of every host: what the views,
    /// the dump's interest list and the device names read (#460).
    pub(super) fn host_records(&self) -> impl Iterator<Item = &browse::RawRecord> {
        self.hosts.values().flatten()
    }

    /// Every host that owns observations, name keys as filed.
    pub(super) fn host_owners(&self) -> impl Iterator<Item = &String> {
        self.hosts.keys()
    }

    /// One store as filed: each owner key with its observations in
    /// first-seen order, live, expired and goodbye rows alike, no view
    /// rules applied. Owners come in no particular order (#473).
    pub(super) fn owners(
        &self,
        store: Store,
    ) -> impl Iterator<Item = (&str, &[browse::RawRecord])> {
        self.store(store)
            .iter()
            .map(|(key, rows)| (key.as_str(), rows.as_slice()))
    }

    /// The hosts an instance lives on (`anomalies::host_id`): its live
    /// SRVs' targets, alternate targets included. A host whose SRV
    /// lapsed or said goodbye is no longer one (#453).
    pub(super) fn live_hosts_of(&self, instance: &str) -> Vec<String> {
        let mut hosts = Vec::new();
        for target in self
            .live_srvs_of(instance)
            .filter_map(|r| srv_target(&r.rdata))
        {
            let host = anomalies::host_id(target);
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts
    }

    /// The same hosts in the wire case its live SRVs name them, one per
    /// host, without the root dot: for address queries and interest
    /// pruning (#453).
    pub(super) fn live_host_names_of(&self, instance: &str) -> Vec<String> {
        let mut seen = Vec::new();
        let mut names = Vec::new();
        for target in self
            .live_srvs_of(instance)
            .filter_map(|r| srv_target(&r.rdata))
        {
            let key = anomalies::host_id(target);
            if !seen.contains(&key) {
                seen.push(key);
                names.push(target.to_string());
            }
        }
        names
    }

    /// The instances that live on `host`, the host rule the other way
    /// around: every instance whose live SRVs name it, alternate
    /// targets included. Owner keys (ASCII-folded full instance names),
    /// sorted so the answer is stable.
    pub(super) fn instances_on(&self, host: &str) -> Vec<String> {
        let host = anomalies::host_id(host);
        let mut instances: Vec<String> = self
            .instances_naming(&host)
            .filter(|key| self.live_srv_names(key, &host))
            .map(str::to_string)
            .collect();
        instances.sort();
        instances
    }

    /// The instances (owner keys) with an SRV row naming `host` (a host
    /// key), live or not, in no order: every instance that lives on
    /// the host or ever named it, for a caller that applies its own rule.
    pub(super) fn instances_naming<'s>(&'s self, host: &str) -> impl Iterator<Item = &'s str> {
        self.srvs_by_host
            .get(host)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// Whether a live SRV of `instance` (owner key) names `host` (a host
    /// key): the live-SRV rule (#453) for one pair.
    pub(super) fn live_srv_names(&self, instance: &str, host: &str) -> bool {
        self.live_srvs_of(instance)
            .any(|r| srv_target(&r.rdata).is_some_and(|t| anomalies::host_id(t) == host))
    }

    /// Flush, as of `at`, every live record that arrived on the interface
    /// `name`, which went away: a cache flush on topology change (RFC
    /// 6762 §10.3, #533). A record matches by its interface name, or by
    /// the IPv6 `index` when its name was unresolved (`None` when that
    /// index is still in use). Goodbyes and records already expired or
    /// flushed stay as they are.
    pub(super) fn flush_on_topology_change(&mut self, name: &str, index: Option<u32>, at: Instant) {
        let on_it = |r: &browse::RawRecord| {
            r.iface == name || (r.iface.is_empty() && r.ifindex != 0 && index == Some(r.ifindex))
        };
        for rows in [
            &mut self.ptr,
            &mut self.subtypes,
            &mut self.instances,
            &mut self.hosts,
        ]
        .into_iter()
        .flat_map(|store| store.values_mut())
        {
            for r in rows.iter_mut() {
                if r.is_live_at(at) && on_it(r) {
                    r.topology_flushed_at = Some(at);
                }
            }
        }
    }

    /// Feed one packet to Passive Observation Of Failures (RFC 6762
    /// §10.5, #723), before its records are filed. First, every query
    /// left unanswered for ten seconds as of a second before this packet
    /// counts as a
    /// failure, and a record with four is flushed. Then a response's
    /// records answer what waited on them; and a counting query (`counts_for_poof`) waits on every live
    /// row its questions should draw on its ingress interface, except the
    /// ones it lists as known answers and the ones multicast there within
    /// the last second, which a responder may not multicast again yet
    /// (§6).
    /// Returns whether a record was flushed.
    pub(super) fn poof_observe(&mut self, ev: &browse::Event) -> bool {
        let now = ev.received_at;
        self.poof_clock = Some(self.poof_clock.map_or(now, |c| c.max(now)));
        // Judged `JUDGE_GRACE` behind this packet: the listener drains
        // its sockets in turns, so a timely answer may be read, and
        // stamped, after a later packet on the other socket.
        let flushed = self.poof_flush_due(now.checked_sub(poof::JUDGE_GRACE).unwrap_or(now));
        if ev.rcode.is_some() {
            // §10.5 asks for a multicast answer: a unicast reply reached
            // one querier, not the others waiting.
            for rec in ev
                .answers
                .iter()
                .filter(|r| r.dst_is_multicast && anomalies::is_mdns_answer_type(r.rtype))
            {
                self.poof.answered(poof::RecordKey::of(rec), now);
            }
            return flushed;
        }
        if !counts_for_poof(ev) {
            return flushed;
        }
        let known: HashSet<poof::RecordKey> =
            ev.query_kas.iter().map(poof::RecordKey::of).collect();
        let mut expected = HashSet::new();
        let mut recent = HashSet::new();
        for q in ev
            .questions
            .iter()
            .filter(|q| !q.qu && q.dst_is_multicast && anomalies::is_mdns_question_type(q.rtype))
        {
            for (_, r) in self.rows_named(&q.name).into_iter().filter(|(_, r)| {
                // RFC 6762 §6: a question draws its own type, every
                // type for ANY (§6.5) but NSEC, which responders send as
                // a negative answer in the Additional section (§6.1), and
                // a CNAME of its name. Only rows heard on the query's
                // interface and family, and not the querier's own: a
                // responder doesn't multicast answers to its own query.
                let draws = match q.rtype {
                    rtype::ANY => r.rtype != rtype::NSEC,
                    t => r.rtype == t || r.rtype == rtype::CNAME,
                };
                draws
                    && r.iface == q.iface
                    && r.ifindex == q.ifindex
                    && r.source.is_ipv6() == ev.source.is_ipv6()
                    && r.source.ip() != ev.source.ip()
                    && r.ttl > 0
                    && record_rdlength(r) <= poof::LARGE_RECORD
            }) {
                let key = poof::RecordKey::of(r);
                if r.dst_is_multicast
                    && now.saturating_duration_since(r.received_at) <= poof::MULTICAST_RATE
                {
                    recent.insert(key.clone());
                }
                if r.is_live_at(now) && !known.contains(&key) {
                    expected.insert(key);
                }
            }
        }
        for key in expected.into_iter().filter(|k| !recent.contains(k)) {
            self.poof.expect(key, now);
        }
        flushed
    }

    /// Judge Passive Observation Of Failures (RFC 6762 §10.5, #723) as of
    /// `now` less `poof::JUDGE_GRACE` (an answer the listener read just
    /// before may still wait in the channel), or, for a capture replay
    /// (`None`), as of the latest packet received, and forget what waits
    /// on records no longer live.
    /// Returns whether a record was flushed.
    pub(super) fn poof_judge(&mut self, now: Option<Instant>) -> bool {
        let Some(now) = now
            .map(|n| n.checked_sub(poof::JUDGE_GRACE).unwrap_or(n))
            .or(self.poof_clock)
        else {
            return false;
        };
        let flushed = self.poof_flush_due(now.checked_sub(poof::JUDGE_GRACE).unwrap_or(now));
        let stores = [&self.ptr, &self.subtypes, &self.instances, &self.hosts];
        self.poof.retain(now, |key| {
            stores
                .iter()
                .filter_map(|store| store.get(&key.name))
                .flatten()
                .any(|r| key.matches(r) && r.is_live_at(now))
        });
        flushed
    }

    /// POOF-flush, as of the instant each reached its failures, every
    /// record judged failed by `now`: every live row of it heard on that
    /// interface, whichever source sent it. Returns whether any was.
    fn poof_flush_due(&mut self, now: Instant) -> bool {
        let mut flushed = false;
        for (key, at) in self.poof.judge(now) {
            for store in [
                &mut self.ptr,
                &mut self.subtypes,
                &mut self.instances,
                &mut self.hosts,
            ] {
                for r in store.get_mut(&key.name).into_iter().flatten() {
                    if key.matches(r) && r.is_live_at(at) {
                        r.poof_flushed_at = Some(at);
                        flushed = true;
                    }
                }
            }
        }
        flushed
    }

    /// When the instance `(instance, service_type)` went gone (#531): the
    /// latest lapse of its rows, its PTR and subtype PTR rows and its own
    /// (a TXT or NSEC ahead of its SRV), once none of them is live; `None`
    /// while one is, or when it has no rows. Checked per row, since a
    /// type's PTR entry also holds other instances' PTRs.
    pub(super) fn instance_gone_since(
        &self,
        instance: &str,
        service_type: &str,
    ) -> Option<Instant> {
        gone_since(
            self.instance_ptrs(instance, service_type)
                .into_iter()
                .chain(self.instance_rows(&service_key(instance, service_type))),
        )
    }

    /// Direct row access for tests setting up state the ingest path
    /// cannot express — backdating a row's `received_at`, planting a
    /// row with wire bytes for the hex pane. The cache is otherwise
    /// written only through ingest.
    #[cfg(test)]
    pub(super) fn instance_rows_mut(&mut self, instance: &str) -> &mut Vec<browse::RawRecord> {
        self.instances
            .entry(anomalies::name_key(instance))
            .or_default()
    }

    /// [`RecordCache::instance_rows_mut`] for a host's rows.
    #[cfg(test)]
    pub(super) fn host_rows_mut(&mut self, host: &str) -> &mut Vec<browse::RawRecord> {
        self.hosts.entry(anomalies::name_key(host)).or_default()
    }

    /// [`RecordCache::instance_rows_mut`] for a type's PTR rows (the
    /// enumeration name included). Rows pushed here bypass the
    /// per-instance index, so neither `instance_ptrs` nor `insert`'s
    /// replacement lookup sees them: file through `insert` for that.
    /// Edit only what leaves a row's identity (`same_observation`) as is.
    #[cfg(test)]
    pub(super) fn ptrs_of_type_mut(&mut self, service_type: &str) -> &mut Vec<browse::RawRecord> {
        self.ptr
            .entry(anomalies::name_key(service_type))
            .or_default()
    }

    /// The store `rec` belongs in, by kind: PTRs by service type (a
    /// subtype owner's PTRs separately), SRV/TXT and instance NSECs by
    /// instance, everything host-owned by hostname. An odd row an
    /// instance owns (NS, CNAME, HINFO for the instance name) belongs
    /// with its instance, as `handle_other` files it on the service.
    fn store_for(rec: &browse::RawRecord) -> Store {
        match rec.rtype {
            // Reverse-mapping PTRs map addresses to hostnames (#480):
            // host records under their reverse name, next to that name's
            // NSEC, never service enumeration (`handle_ptr` keeps them off
            // services).
            rtype::PTR if anomalies::is_reverse_ptr(&rec.name) => Store::Hosts,
            rtype::PTR if subtype_owner_parts(rec).is_some() => Store::Subtypes,
            rtype::PTR => Store::Ptr,
            // An instance NSEC (legacy-form address denial, denials.rs)
            // carries a service type in its owner; a host NSEC (RFC
            // form) names a host.
            rtype::NSEC if is_instance_owner(rec) => Store::Instances,
            rtype::SRV | rtype::TXT => Store::Instances,
            rtype::NS | rtype::CNAME | rtype::HINFO if is_instance_owner(rec) => Store::Instances,
            _ => Store::Hosts,
        }
    }

    /// One store's rows by owner key.
    fn store(&self, store: Store) -> &HashMap<String, Vec<browse::RawRecord>> {
        match store {
            Store::Ptr => &self.ptr,
            Store::Subtypes => &self.subtypes,
            Store::Instances => &self.instances,
            Store::Hosts => &self.hosts,
        }
    }

    /// [`RecordCache::store`], to file into.
    fn store_mut(&mut self, store: Store) -> &mut HashMap<String, Vec<browse::RawRecord>> {
        match store {
            Store::Ptr => &mut self.ptr,
            Store::Subtypes => &mut self.subtypes,
            Store::Instances => &mut self.instances,
            Store::Hosts => &mut self.hosts,
        }
    }

    /// The instance's live SRVs, oldest first, as the host rule reads
    /// them (#453).
    fn live_srvs_of(&self, instance: &str) -> impl Iterator<Item = &browse::RawRecord> {
        self.instances
            .get(&anomalies::name_key(instance))
            .into_iter()
            .flatten()
            .filter(|r| r.rtype == rtype::SRV && r.is_live())
    }

    /// Replace-by-identity insert (`push_record` semantics): one row per
    /// (owner, rtype, rdata, source, interface); the newest observation wins
    /// and keeps the first-seen position, returning the observation it
    /// replaced.
    fn push(
        rows: &mut Vec<browse::RawRecord>,
        rec: &browse::RawRecord,
    ) -> Option<browse::RawRecord> {
        if let Some(pos) = rows.iter().position(|r| same_observation(r, rec)) {
            Some(std::mem::replace(&mut rows[pos], rec.clone()))
        } else {
            rows.push(rec.clone());
            None
        }
    }
}

/// RFC 6762 §10.2 (#710): a cache-flush record from a source flushes that
/// source's live rows of its name and type with other rdata on the same
/// ingress interface, received more than one second before it, as of one
/// second after it arrived; they stay listed (#531), superseded. Scoped to
/// the sender, narrower than §10.2's every record of the name: other
/// responders' rows stay live for `conflicting-answers` (#247). `rows` is
/// one owner's entry of the instances or hosts store; shared PTRs (the PTR
/// and subtype stores) never come here, flush bit or not, since §10.2
/// forbids the bit on them and the `shared-flush` finding reports it. A
/// goodbye (TTL 0) supersedes nothing.
fn supersede(rows: &mut [browse::RawRecord], rec: &browse::RawRecord) {
    if !rec.flush_bit || rec.ttl == 0 {
        return;
    }
    let grace = Duration::from_secs(1);
    let at = rec.received_at + grace;
    for r in rows.iter_mut() {
        let older = rec.received_at.saturating_duration_since(r.received_at) > grace;
        if older
            && r.rtype == rec.rtype
            && r.source == rec.source
            && r.ifindex == rec.ifindex
            && !same_observation(r, rec)
            && r.is_live_at(rec.received_at)
            && r.cache_flushed_at.is_none_or(|t| t > at)
        {
            r.cache_flushed_at = Some(at);
        }
    }
}

/// Whether a query counts for Passive Observation Of Failures (RFC 6762
/// §10.5, #723): a multicast question-carrying query from port 5353 that
/// is no probe and not truncated. A legacy one-shot query (another port)
/// gets a unicast reply mex can't hear, a probe asks whether a name is
/// free, not for an answer, and a truncated query's continuations may
/// still list what it seems to expect (§7.2; mDNSResponder skips them
/// too). Its QU questions and unicast-destined ones are left out
/// per question. Mex's own sends never reach ingest as queries.
fn counts_for_poof(ev: &browse::Event) -> bool {
    ev.rcode.is_none()
        && !ev.questions.is_empty()
        && ev.source.port() == crate::browse::MDNS_PORT
        && !ev.is_probe()
        && !ev.is_truncated_query()
}

/// The RDLENGTH of a cached row, read from its wire encoding (owner
/// name, then type, class, TTL and RDLENGTH); 0 when unknown.
fn record_rdlength(r: &browse::RawRecord) -> usize {
    let name_len = r.owner_labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1;
    r.wire
        .get(name_len + 8..name_len + 10)
        .map_or(0, |b| usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// The observation identity `push_record` replaced by: ASCII-folded
/// owner name (the store key already folds it, so the name comparison
/// normalizes root-dot variants too), rdata, source and ingress interface
/// (#264). A PTR target is a name and folds ASCII case
/// (`same_ptr_target`); any other rdata is exact (TXT data is
/// case-sensitive).
pub(super) fn same_observation(a: &browse::RawRecord, b: &browse::RawRecord) -> bool {
    a.rtype == b.rtype
        && anomalies::name_key(&a.name) == anomalies::name_key(&b.name)
        && (if a.rtype == rtype::PTR {
            same_ptr_target(a, b)
        } else {
            a.rdata == b.rdata
        })
        && a.source == b.source
        && a.ifindex == b.ifindex
}

/// Whether `rec` is a PTR or subtype PTR that names the service
/// instance `(instance, service_type)` — the routing `handle_ptr`
/// applies when it files the row on a service or its pending
/// instance: the target splits into exactly this instance label and
/// type (`App::ptr_instance`). ASCII case folds (RFC 6762 §16).
/// Whether a PTR or subtype PTR row names the service instance
/// `(instance, service_type)`: `named` is the (instance, type) its target
/// names (`ptr_row_instance`), `owner_key` its PTR store owner (`None` for
/// a subtype PTR, which may name it from any owner). The one rule
/// `instance_ptrs` and the per-pass candidate index (#643) both match by.
pub(super) fn ptr_names(
    owner_key: Option<&str>,
    named: &(String, String),
    instance: &str,
    service_type: &str,
) -> bool {
    // The names first: they rule out nearly every row before the owner
    // check builds a name key.
    named.0.eq_ignore_ascii_case(instance)
        && named.1.eq_ignore_ascii_case(service_type)
        && owner_key.is_none_or(|o| ptr_owner_covers(o, &anomalies::name_key(service_type)))
}

/// The (instance, service type) a PTR or subtype PTR row's target names,
/// as `handle_ptr` files it: a subtype owner routes like a PTR of its
/// service part.
pub(super) fn ptr_row_instance(rec: &browse::RawRecord) -> (String, String) {
    let target = rec.rdata.trim_end_matches('.');
    let owner_type = match subtype_owner_parts(rec) {
        Some((_, svc_type)) => svc_type,
        None => rec.name.trim_end_matches('.').to_string(),
    };
    App::ptr_instance(rec, target, &owner_type)
}

/// Whether PTRs filed under `owner_key` can name instances of the type
/// `type_key` (both name keys): its own PTRs, and a shorter type's,
/// whose multi-label target names an instance of the deeper type.
fn ptr_owner_covers(owner_key: &str, type_key: &str) -> bool {
    owner_key == type_key || type_key.ends_with(&format!(".{owner_key}"))
}

/// When a set of rows went gone (#531): the latest lapse among them
/// (`received_at` plus TTL; a goodbye's is its arrival), once none is
/// live. `None` while one is live, or for no rows at all.
pub(super) fn gone_since<'a>(
    rows: impl IntoIterator<Item = &'a browse::RawRecord>,
) -> Option<Instant> {
    let mut latest: Option<Instant> = None;
    for r in rows {
        if record_liveness(r) == RecordLiveness::Live {
            return None;
        }
        let lapse = r.expires_at();
        latest = Some(latest.map_or(lapse, |l| l.max(lapse)));
    }
    latest
}

/// Whether a record's owner names a service instance
/// (`instance._svc._tcp.local`) rather than a host: the label before
/// `local` is `_tcp`/`_udp`. Ingest routes by this (#460): a record an
/// instance owns files on its service, host-owned ones on the host.
pub(super) fn is_instance_owner(rec: &browse::RawRecord) -> bool {
    let fallback = if rec.owner_labels.is_empty() {
        browse::presentation_labels(&rec.name)
            .into_iter()
            .map(String::into_bytes)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let labels: &[Vec<u8>] = if rec.owner_labels.is_empty() {
        &fallback
    } else {
        &rec.owner_labels
    };
    matches!(labels,
        [_, _, proto, local]
            if browse::is_proto_label(proto) && local.eq_ignore_ascii_case(b"local"))
}
