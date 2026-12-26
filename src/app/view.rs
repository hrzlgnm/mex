// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use crate::browse::rtype;
use std::cmp::Ordering;

use super::*;

/// Reverse-mapping names resolved to their hosts (#480), built once per
/// pass by `App::reverse_owners`.
pub(super) struct ReverseOwners {
    owner: HashMap<String, String>,
}

impl ReverseOwners {
    /// The host a reverse name stands for, when it resolves.
    pub(super) fn owner(&self, name: &str) -> Option<&String> {
        self.owner.get(name)
    }

    /// The reverse names resolving to one of `hosts`, sorted.
    pub(super) fn names_of(&self, hosts: &[String]) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .owner
            .iter()
            .filter(|(_, host)| hosts.contains(host))
            .map(|(name, _)| name.as_str())
            .collect();
        names.sort_unstable();
        names
    }
}

/// Row order for the Answers pane: by type string, then source, then
/// owner name, rdata and interface index — a total order over distinct rows,
/// matching `ordered_answers` before the cache refactor.
fn cmp_record_rows(a: &browse::RawRecord, b: &browse::RawRecord) -> Ordering {
    (&a.rtype_str, a.source, &a.name, &a.rdata, a.ifindex).cmp(&(
        &b.rtype_str,
        b.source,
        &b.name,
        &b.rdata,
        b.ifindex,
    ))
}

/// Dedup key for the merged service view: the cache observation identity
/// folded as names are (ASCII case), so a case-variant copy never slips
/// through the cross-store merge.
fn record_view_key(rec: &browse::RawRecord) -> (String, u16, String, std::net::SocketAddr, u32) {
    let rdata = if rec.rtype == rtype::PTR {
        rec.rdata.to_ascii_lowercase()
    } else {
        rec.rdata.clone()
    };
    (
        rec.name.to_ascii_lowercase(),
        rec.rtype,
        rdata,
        rec.source,
        rec.ifindex,
    )
}

impl App {
    pub fn display_items(&self) -> Vec<DisplayItem> {
        self.display_items_with(&self.gone_hosts())
    }

    /// `display_items` with the gone hosts (#531) already known, so a
    /// frame that also marks the headers finds them once.
    pub fn display_items_with(&self, gone: &HashSet<String>) -> Vec<DisplayItem> {
        self.flatten_groups(&self.host_groups_with(gone))
    }

    /// The Hosts pane's groups in display order, each with the rows the
    /// quick filter (#618) leaves it, before folding: a group whose
    /// header matches keeps every row, one whose header doesn't keeps
    /// its matching rows, and one with neither drops out; nothing is
    /// reordered. A header counts its group's rows.
    pub fn host_groups_with(&self, gone: &HashSet<String>) -> Vec<HostGroup> {
        self.note_filter_tier(None, self.host_groups_tiered(gone))
    }

    /// `host_groups_with` and the tier the pane's query matched in
    /// (#678), chosen over every group, folded ones included.
    pub(super) fn host_groups_tiered(&self, gone: &HashSet<String>) -> (Vec<HostGroup>, MatchTier) {
        struct G {
            label: String,
            indices: Vec<usize>,
        }

        let mut groups: Vec<G> = Vec::new();
        for (i, s) in self.services.iter().enumerate() {
            let key = Self::host_key(&s.hostname);
            match groups.iter_mut().find(|g| g.label == key) {
                Some(g) => g.indices.push(i),
                None => groups.push(G {
                    label: key,
                    indices: vec![i],
                }),
            }
        }

        let mut all: Vec<HostGroup> = Vec::new();
        let mut push_group = |label: &str, members: Vec<DisplayItem>| {
            all.push((label.to_string(), members));
        };
        // Enumeration group first: global browse state, always present so
        // our own enumeration demand has a home even before any answer.
        push_group(ENUM_HOST, self.enum_members());
        // Unknown hosts (empty key) sort last; gone hosts (#531) after
        // the live ones, so the live network stays on top.
        groups
            .sort_by_cached_key(|g| (g.label.is_empty(), gone.contains(&g.label), g.label.clone()));
        for g in &groups {
            let mut sorted = g.indices.clone();
            // Gone services after the live ones of their host (#531).
            sorted.sort_by(|&a, &b| {
                let (a, b) = (&self.services[a], &self.services[b]);
                (!a.is_active, &a.instance).cmp(&(!b.is_active, &b.instance))
            });
            let members = sorted
                .into_iter()
                .map(|index| DisplayItem::Instance { index })
                .collect();
            push_group(&g.label, members);
        }
        // Findings with no owner, after the host groups; only while any
        // exist, so a clean network shows no extra entry.
        if self.has_unattributed() {
            push_group(UNATTRIBUTED_HOST, vec![DisplayItem::Unattributed]);
        }
        let query = self.filter_of(None);
        // No lookups at all without a query: the pane builds this list
        // several times per frame.
        if query.is_empty() {
            return (all, MatchTier::Exact);
        }
        let hosts = HostFields::default();
        query.tiered(|tier| {
            all.iter()
                .filter_map(|(label, members)| {
                    let kept = self.filter_group(label, members.clone(), &hosts, tier)?;
                    Some((label.clone(), kept))
                })
                .collect()
        })
    }

    /// The Hosts pane's rows: each group's header, then its rows unless
    /// it is folded.
    pub fn flatten_groups(&self, groups: &[HostGroup]) -> Vec<DisplayItem> {
        let mut items = Vec::new();
        for (label, members) in groups {
            items.push(DisplayItem::Host {
                label: label.clone(),
            });
            if !self.collapsed_hosts.contains(label) {
                items.extend(members.iter().cloned());
            }
        }
        items
    }

    /// The hosts a service lives on by the live-SRV rule (#453): the
    /// targets of the live SRVs the cache holds for its instance,
    /// alternate targets included. A host whose SRV lapsed or said
    /// goodbye is no longer one.
    pub(super) fn service_live_hosts(&self, svc: &ServiceEntry) -> Vec<String> {
        self.records
            .live_hosts_of(&service_key(&svc.instance, &svc.service_type))
    }

    /// The services on `host` (a host key), in list order: those whose
    /// last-known hostname it is, or whose live SRVs name it (alternate
    /// targets included) — the host rule both ways, as a scan of every
    /// service would answer it. Both are among the instances whose SRVs
    /// ever named the host, since the hostname comes from an SRV and the
    /// cache keeps every row (#531): one lookup per record (#656).
    pub(super) fn services_on_host(&self, host: &str) -> Vec<usize> {
        let mut hits: Vec<usize> = self
            .records
            .instances_naming(host)
            .filter_map(|key| {
                let i = self.services.by_key(key)?;
                let svc = &self.services[i];
                (anomalies::host_id(&svc.hostname) == host
                    || self.records.live_srv_names(key, host))
                .then_some(i)
            })
            .collect();
        hits.sort_unstable();
        hits
    }

    /// The same hosts as its live SRVs name them, wire case kept,
    /// without the root dot, one per host: for address queries and
    /// interest pruning (#453).
    pub(super) fn service_live_host_names(&self, svc: &ServiceEntry) -> Vec<String> {
        self.records
            .live_host_names_of(&service_key(&svc.instance, &svc.service_type))
    }

    /// Hosts the displayed target lives on (its last-known hostname
    /// and its live SRV targets, the cache's host rule, #453/#461):
    /// records answered by these need no device name.
    pub fn detail_own_hosts(&self, target: &DetailTarget<'_>) -> HashSet<String> {
        match target {
            DetailTarget::Service(svc) => self.service_hosts(svc).into_iter().collect(),
            _ => HashSet::new(),
        }
    }

    /// The hosts a service shows records of (host-id keys): its live
    /// SRVs' targets — the host rule of #453, answered by the cache
    /// (#461) — plus its last-known hostname (#455), so a device that
    /// goes quiet keeps its rows.
    pub(super) fn service_hosts(&self, svc: &ServiceEntry) -> Vec<String> {
        let mut hosts = self.service_live_hosts(svc);
        let last = anomalies::host_id(&svc.hostname);
        if !last.is_empty() && !hosts.contains(&last) {
            hosts.push(last);
        }
        hosts
    }

    /// Every host a live SRV of some service names: the hosts whose
    /// cached rows stay fresh and count for scheduling (#453, #460).
    pub(super) fn live_host_union(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for svc in &self.services {
            for host in self.service_live_hosts(svc) {
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
        hosts
    }

    /// Whether any service claims `host` (name key): it lives on the
    /// host by the host rule, or keeps it as its last known one.
    pub(super) fn host_claimed(&self, host: &str) -> bool {
        self.services
            .iter()
            .any(|svc| self.service_hosts(svc).iter().any(|h| h == host))
    }

    /// Whether any service shows `host`'s rows of `rtype`: it claims
    /// the host and no live NSEC denial keeps the family off it
    /// (#245). The filing rule of the per-service copies, read through
    /// the cache.
    pub(super) fn host_family_shown(&self, host: &str, rtype: u16) -> bool {
        self.services.iter().any(|svc| {
            self.service_hosts(svc).iter().any(|h| h == host)
                && !self.address_denials.covers(
                    &service_key(&svc.instance, &svc.service_type),
                    rtype,
                    host,
                )
        })
    }

    /// The rows a service shows: its instance's own records (SRV, TXT,
    /// instance NSEC) out of the cache's per-instance store (#461),
    /// its PTR and subtype PTR rows out of the cache's per-type
    /// stores (#462), plus the host-owned rows (A/AAAA, HINFO, host
    /// NSEC, NS, CNAME) of every host it lives on (#460), with NSEC
    /// address denials applied per service while the host keeps them.
    /// One row per identity, sorted as `ordered_answers` always was —
    /// the sort key totally orders distinct rows, so no store's rows
    /// can move another's.
    pub fn service_answers<'a>(&'a self, svc: &'a ServiceEntry) -> Vec<&'a browse::RawRecord> {
        self.service_answers_with(svc, &self.reverse_owners())
    }

    /// `service_answers` with the reverse names already resolved, for
    /// callers composing every service at once (findings, dump,
    /// diagnostics): resolving is one pass over the host store, not one
    /// per service.
    pub(super) fn service_answers_with<'a>(
        &'a self,
        svc: &'a ServiceEntry,
        reverse: &ReverseOwners,
    ) -> Vec<&'a browse::RawRecord> {
        let key = service_key(&svc.instance, &svc.service_type);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        // One row per interface too (#264): the same record from one source
        // on two interfaces is two observations — each store already keeps
        // them apart, so this only guards the merge across stores.
        let mut file = |rec: &'a browse::RawRecord, out: &mut Vec<&'a browse::RawRecord>| {
            if seen.insert(record_view_key(rec)) {
                out.push(rec);
            }
        };
        for rec in self.records.instance_ptrs(&svc.instance, &svc.service_type) {
            file(rec, &mut out);
        }
        for rec in self.records.instance_rows(&key) {
            file(rec, &mut out);
        }
        let hosts = self.service_hosts(svc);
        for host in &hosts {
            for rec in self.records.host_rows(host) {
                // A denied address type stays off this service (#245);
                // the host header still lists the row.
                if matches!(rec.rtype, rtype::A | rtype::AAAA)
                    && self.address_denials.covers(&key, rec.rtype, host)
                {
                    continue;
                }
                file(rec, &mut out);
            }
        }
        // Reverse-mapping rows of the service's hosts (#480): denials
        // cover addresses only, so these always show.
        for name in reverse.names_of(&hosts) {
            for rec in self.records.host_rows(name) {
                file(rec, &mut out);
            }
        }
        out.sort_by(|a, b| cmp_record_rows(a, b));
        out
    }

    /// The enumeration row's PTR rows, straight from the cache's store
    /// for the enumeration name (#462), sorted as the Answers pane has
    /// always shown them.
    pub fn enum_ordered_answers(&self, entry: &EnumEntry) -> Vec<&browse::RawRecord> {
        let mut rows = self.records.ptrs_of_type(&entry.name);
        rows.sort_by(|a, b| cmp_record_rows(a, b));
        rows
    }

    /// An unresolved instance's rows, all held by the cache (#462): the
    /// PTR and subtype PTR rows that name it, plus its instance's own
    /// rows (TXT, instance NSEC — an SRV would have promoted it). A
    /// unresolved instance is a cache entry without an SRV yet, so
    /// promotion moves no records; the dump, the analyzer and the
    /// maintenance scan read this view.
    pub(super) fn unresolved_answers(&self, p: &UnresolvedInstance) -> Vec<&browse::RawRecord> {
        let mut rows = self
            .records
            .instance_ptrs(&p.instance, &p.service_type)
            .into_iter()
            .collect::<Vec<_>>();
        rows.extend(
            self.records
                .instance_rows(&service_key(&p.instance, &p.service_type)),
        );
        rows
    }

    /// The right panes' record rows, ordered as the service's view
    /// (or the enumeration row's own answers).
    pub fn detail_ordered_answers<'a>(
        &'a self,
        target: &DetailTarget<'a>,
    ) -> Vec<&'a browse::RawRecord> {
        match target {
            DetailTarget::Service(svc) => self.service_answers(svc),
            DetailTarget::Enum(entry) => self.enum_ordered_answers(entry),
            DetailTarget::Unattributed => Vec::new(),
        }
    }

    /// Every record row of the target in filing order, newest last:
    /// the hex pane's fallback walks it backwards to find the newest
    /// packet still retained for the target's sources.
    pub fn detail_all_answers<'a>(
        &'a self,
        target: &DetailTarget<'a>,
    ) -> Vec<&'a browse::RawRecord> {
        match target {
            DetailTarget::Service(svc) => {
                let mut rows: Vec<&browse::RawRecord> = self
                    .records
                    .instance_ptrs(&svc.instance, &svc.service_type)
                    .into_iter()
                    .collect();
                rows.extend(
                    self.records
                        .instance_rows(&service_key(&svc.instance, &svc.service_type)),
                );
                let hosts = self.service_hosts(svc);
                for host in &hosts {
                    rows.extend(self.records.host_rows(host));
                }
                // The reverse rows the pane shows for these hosts (#480),
                // so their responders' packets are searched too.
                for name in self.reverse_owners().names_of(&hosts) {
                    rows.extend(self.records.host_rows(name));
                }
                rows
            }
            DetailTarget::Enum(entry) => self.records.ptrs_of_type(&entry.name),
            DetailTarget::Unattributed => Vec::new(),
        }
    }

    /// Every A/AAAA record held for each hostname a live service points
    /// at (live SRV targets), straight from the host's own cache rows
    /// (#460). Input of `conflicting-answers` (#247).
    pub(super) fn host_address_views(&self) -> Vec<anomalies::HostAddressView<'_>> {
        self.live_host_union()
            .into_iter()
            .map(|host| {
                // Live copies only, from every source: one row per
                // identity is already guaranteed by the store.
                let records = self
                    .records
                    .host_rows(&host)
                    .into_iter()
                    .filter(|r| {
                        matches!(r.rtype, rtype::A | rtype::AAAA)
                            && record_liveness(r) == RecordLiveness::Live
                    })
                    .collect();
                anomalies::HostAddressView { host, records }
            })
            .collect()
    }

    /// The cache's host store for the analyzer (#478): every host with
    /// all its rows, and whether a service claims it (`claimed`: live SRV
    /// targets and last-known hostnames, with a header or not). A reverse-mapping name is no host of its own
    /// (#480): its rows (PTR, NSEC) come as one view each, standing for
    /// the host they resolve to (`ReverseOwners`), claimed only when that
    /// host is. Findings name the host itself; `App::anomalies` moves them
    /// to its header (#489).
    pub(super) fn host_rows_views(
        &self,
        reverse: &ReverseOwners,
        claimed: &HashSet<String>,
    ) -> Vec<anomalies::HostRowsView<'_>> {
        let mut owners: Vec<&String> = self.records.host_owners().collect();
        owners.sort();
        owners
            .into_iter()
            .map(|owner| {
                let host = if anomalies::is_reverse_ptr(owner) {
                    reverse.owner(owner).cloned()
                } else {
                    Some(owner.clone())
                };
                anomalies::HostRowsView {
                    claimed: host.as_deref().is_some_and(|h| claimed.contains(h)),
                    host: host.unwrap_or_else(|| owner.clone()),
                    records: self.records.host_rows(owner),
                }
            })
            .collect()
    }

    /// The services-pane header each claimed host's findings go on
    /// (#484). Headers are the services' displayed hostnames, and each
    /// stands for itself. A host only a live SRV names (an alternate
    /// target) has no header of its own: it goes on the header of a
    /// service that names it, the first by name when several do. A
    /// service with no hostname yet heads nothing, so a host only it
    /// claims is in no header.
    pub(super) fn host_headers(&self) -> HashMap<String, String> {
        let header_of = |svc: &ServiceEntry| Self::host_key(&svc.hostname);
        let mut headers: HashMap<String, String> = self
            .services
            .iter()
            .map(header_of)
            .filter(|h| !h.is_empty())
            .map(|h| (h.clone(), h))
            .collect();
        let mut alternates: HashMap<String, String> = HashMap::new();
        for svc in &self.services {
            let header = header_of(svc);
            if header.is_empty() {
                continue;
            }
            for host in self.service_hosts(svc) {
                if headers.contains_key(&host) {
                    continue;
                }
                alternates
                    .entry(host)
                    .and_modify(|h| {
                        if header < *h {
                            h.clone_from(&header);
                        }
                    })
                    .or_insert_with(|| header.clone());
            }
        }
        headers.extend(alternates);
        headers
    }

    /// Every reverse-mapping name resolved to its host (#480), in one pass
    /// over the host store, recomputed per call so an address moving
    /// re-homes its reverse rows. A name belongs to the target of a live
    /// reverse PTR (what the record claims), else to the host whose live
    /// A/AAAA holds the address it encodes, else to none. A device
    /// announcing one reverse PTR per hostname has several live targets:
    /// one a service claims wins over one none does, then the newest, so
    /// the owner doesn't hop with every re-announcement.
    pub(super) fn reverse_owners(&self) -> ReverseOwners {
        let claimed: HashSet<String> = self
            .services
            .iter()
            .flat_map(|svc| self.service_hosts(svc))
            .collect();
        let mut hosts: Vec<&String> = self
            .records
            .host_owners()
            .filter(|h| !anomalies::is_reverse_ptr(h))
            .collect();
        hosts.sort();
        // Address → host, first host by name when two hold one address.
        let mut by_address: HashMap<std::net::IpAddr, &String> = HashMap::new();
        for host in hosts {
            for r in self.records.host_rows(host) {
                if !matches!(r.rtype, rtype::A | rtype::AAAA)
                    || record_liveness(r) != RecordLiveness::Live
                {
                    continue;
                }
                if let Ok(address) = r.rdata.trim().parse() {
                    by_address.entry(address).or_insert(host);
                }
            }
        }
        let mut owner = HashMap::new();
        for name in self
            .records
            .host_owners()
            .filter(|h| anomalies::is_reverse_ptr(h))
        {
            let target = self
                .records
                .host_rows(name)
                .iter()
                .filter(|r| r.rtype == rtype::PTR && record_liveness(r) == RecordLiveness::Live)
                .map(|r| (anomalies::host_id(&r.rdata), r.received_at))
                .max_by_key(|(host, at)| (claimed.contains(host), *at))
                .map(|(host, _)| host)
                .or_else(|| {
                    anomalies::reverse_address(name)
                        .and_then(|address| by_address.get(&address))
                        .map(|host| (*host).clone())
                });
            if let Some(host) = target {
                owner.insert(name.clone(), host);
            }
        }
        ReverseOwners { owner }
    }

    /// The address book as render-ready rows (#575): one entry per
    /// address and ingress interface, owner names ranked. Rebuilt on
    /// demand from the same live records the panes resolve against;
    /// never cached, so it always matches them.
    /// The overlay's quick filter (#618) applies.
    pub fn address_book_entries(&self) -> Vec<crate::devices::AddressEntry> {
        self.note_filter_tier(
            Some(super::input::Overlay::AddressBook),
            self.filter_address_book(self.address_book_with_evidence().entries()),
        )
    }

    /// Device names for source addresses (#246), from live A/AAAA
    /// records: every address lives once per host in the cache (#460).
    /// What the panes and the analyzer resolve against, rebuilt per
    /// redraw, so it reads the host store alone; never cached.
    pub fn address_book(&self) -> AddressBook {
        let host_keys = self
            .services
            .iter()
            .map(|s| Self::host_key(&s.hostname))
            .filter(|k| !k.is_empty())
            .collect();
        let mut book = AddressBook::new(host_keys);
        for rec in self.records.host_records() {
            book.add(rec);
        }
        book
    }

    /// `address_book` plus the inference evidence only the overlay and
    /// the dump show (`AddressEntry::inferred_from`; resolution is the
    /// same): the sources of every cached record (kept for the session,
    /// #531), of the retained packets, and of every held question (a
    /// Questions row or an unowned in-scope question sighting, with the
    /// interface it came in on, #612), so a source heard only asking keeps its
    /// evidence as long as one of its questions is held. Walks the whole
    /// cache, so only those two on-demand views build it.
    pub(super) fn address_book_with_evidence(&self) -> AddressBook {
        let mut book = self.address_book();
        for store in cache::Store::ALL {
            for (_, rows) in self.records.owners(store) {
                for rec in rows {
                    book.note_source(rec.source, &rec.iface, rec.ifindex);
                }
            }
        }
        for event in &self.raw_events {
            if let Some((iface, ifindex)) = event.ingress() {
                book.note_source(event.source, iface, ifindex);
            }
        }
        let rows = self
            .services
            .iter()
            .map(|s| &s.questions)
            .chain(self.unresolved_instances.iter().map(|p| &p.questions))
            .chain(self.enum_entries.iter().map(|e| &e.questions));
        // Our own sends (`SELF_SOURCE`) carry no ingress, and the source
        // is no link-local address: `note_source` passes them by.
        for q in rows.flatten() {
            book.note_source(q.source, &q.iface, q.ifindex);
        }
        // Only in-scope questions: out-of-scope ones are sighted for a
        // shorter, separate lifetime and say nothing about a device.
        for s in &self.sightings {
            if s.kind == SightingKind::Question && anomalies::is_mdns_question_type(s.rec.rtype) {
                book.note_source(s.rec.source, &s.rec.iface, s.rec.ifindex);
            }
        }
        book
    }

    /// Whether anything is filed under `anomalies::UNATTRIBUTED_SERVICE`:
    /// a live sighting with no owner, or a finding the last analysis put
    /// there (`unattributed_findings`). Cheap: no analyzer run. With
    /// kinds turned off (`--no-<kind>`) or a minimum above info
    /// (`--min-severity`), a sighting may raise only hidden findings, so
    /// only the last analysis decides: no empty entry.
    pub(super) fn has_unattributed(&self) -> bool {
        let now = Instant::now();
        self.unattributed_findings.get()
            || (self.findings_enabled
                && self.disabled_findings.is_empty()
                && self.min_severity == anomalies::Severity::Info
                && self
                    .sightings
                    .iter()
                    .any(|s| s.is_live(now) && self.sighting_owners(s).is_empty()))
    }

    /// Normalized group key for host grouping: lowercased hostname without
    /// trailing dot, `""` when the service has no hostname yet.
    /// Same normalization as `anomalies::host_id`, so a host group's
    /// key is also the owner id of its host-owned findings.
    pub(super) fn host_key(hostname: &str) -> String {
        anomalies::host_id(hostname)
    }

    /// Display name for a host group key: first-seen hostname without its
    /// trailing dot or redundant `.local` suffix, or `(unknown host)` when
    /// no hostname is known yet. Grouping keys keep the full name; this
    /// is display-only.
    pub fn host_display_name(&self, key: &str) -> String {
        if key.is_empty() {
            return "(unknown host)".to_string();
        }
        if key == ENUM_HOST {
            return ENUM_GROUP_NAME.to_string();
        }
        if key == UNATTRIBUTED_HOST {
            return UNATTRIBUTED_GROUP_NAME.to_string();
        }
        for s in &self.services {
            if Self::host_key(&s.hostname) == key {
                let trimmed = s.hostname.trim_end_matches('.');
                if !trimmed.is_empty() {
                    return Self::short_hostname(trimmed);
                }
            }
        }
        Self::short_hostname(key)
    }

    /// Short display form for a service type: `_http._tcp.local.` →
    /// `http.tcp`.
    pub fn short_service_type(label: &str) -> String {
        let label = crate::browse::unescape_name(label);
        let trimmed = label.trim_end_matches('.');
        let base = crate::browse::strip_local_suffix(trimmed).unwrap_or(trimmed);
        let joined: Vec<&str> = base
            .split('.')
            .map(|part| part.strip_prefix('_').unwrap_or(part))
            .collect();
        let joined = joined.join(".");
        if joined.is_empty() {
            label.to_string()
        } else {
            joined
        }
    }

    /// Short display form of a hostname: the redundant `.local` suffix
    /// removed (`printer.local.` → `printer`). Case-insensitive; names
    /// that merely contain `local` elsewhere are untouched.
    pub(super) fn short_hostname(name: &str) -> String {
        browse::unescape_name(
            browse::strip_local_suffix(name).unwrap_or_else(|| name.trim_end_matches('.')),
        )
    }

    /// Live addresses (A/AAAA rdata) of one host and the live alternate
    /// SRV targets of every service selecting it, read once from the
    /// host's cache rows (#460), deduped with IPv4 first. Expired rows
    /// are omitted.
    pub fn host_addresses(&self, key: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        // Every target whose rows count here: the host itself plus the
        // alternate SRV targets of its services, so addresses published
        // under a non-selected target still surface on the selected host.
        let mut all_targets: HashSet<String> = HashSet::from([key.to_string()]);
        for s in &self.services {
            if Self::host_key(&s.hostname) != key {
                continue;
            }
            all_targets.extend(
                self.service_live_host_names(s)
                    .iter()
                    .map(|t| t.to_ascii_lowercase()),
            );
        }
        for target in &all_targets {
            for rec in self.records.host_rows(target) {
                if !matches!(rec.rtype, rtype::A | rtype::AAAA) {
                    continue;
                }
                if !rec.is_live() {
                    continue;
                }
                let ip = rec.rdata.trim().to_string();
                if ip.is_empty() || !seen.insert(ip.clone()) {
                    continue;
                }
                if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
                    if addr.is_ipv4() {
                        v4.push(ip);
                    } else {
                        v6.push(ip);
                    }
                } else if rec.rtype == rtype::A {
                    v4.push(ip);
                } else {
                    v6.push(ip);
                }
            }
        }
        v4.sort();
        v6.sort();
        v4.extend(v6);
        v4
    }

    /// When the host `key` went gone (#531): no live SRV names it, none of
    /// its own rows (addresses, host-owned records) is live, and every
    /// service in its group is gone. The latest of those lapses; `None`
    /// while the host is live, or when nothing about it was ever seen.
    pub(super) fn host_gone_since(&self, key: &str) -> Option<Instant> {
        let mut since: Option<Instant> = None;
        let mut fold = |t: Instant| since = Some(since.map_or(t, |s: Instant| s.max(t)));
        for s in &self.services {
            let names_it = self
                .service_live_host_names(s)
                .iter()
                .any(|h| Self::host_key(h) == key);
            if names_it {
                return None;
            }
            if Self::host_key(&s.hostname) == key {
                fold(s.gone_since?);
            }
            // None of its SRVs naming the host is live (checked above):
            // the last of them to lapse counts too, so a host named by an
            // SRV that outlived the service's PTR goes when that SRV does.
            for r in self
                .records
                .instance_rows(&service_key(&s.instance, &s.service_type))
            {
                if r.rtype == rtype::SRV
                    && srv_target(&r.rdata).is_some_and(|t| Self::host_key(t) == key)
                {
                    fold(r.expires_at());
                }
            }
        }
        let rows = self.records.host_rows(key);
        if rows
            .iter()
            .any(|r| record_liveness(r) == RecordLiveness::Live)
        {
            return None;
        }
        // The latest lapse: the services' and the host's own rows'.
        since.into_iter().chain(cache::gone_since(rows)).max()
    }

    /// The host keys the Hosts pane groups services under, unknown left out.
    pub(super) fn host_keys(&self) -> BTreeSet<String> {
        self.services
            .iter()
            .map(|s| Self::host_key(&s.hostname))
            .filter(|h| !h.is_empty())
            .collect()
    }

    /// How many services, hosts and unresolved instances are gone (#531).
    pub(super) fn gone_counts(&self) -> (usize, usize, usize) {
        let services = self.services.iter().filter(|s| !s.is_active).count();
        let hosts = self.gone_hosts().len();
        let unresolved = self
            .unresolved_instances
            .iter()
            .filter(|p| {
                self.records
                    .instance_gone_since(&p.instance, &p.service_type)
                    .is_some()
            })
            .count();
        (services, hosts, unresolved)
    }

    /// The Hosts pane's gone hosts (#531), found in one pass over the
    /// services (the same rule as `host_gone_since`), so the pane's sort
    /// and headers cost O(services) a frame rather than per host.
    pub fn gone_hosts(&self) -> HashSet<String> {
        let mut named_live: HashSet<String> = HashSet::new();
        let mut has_live_service: HashSet<String> = HashSet::new();
        for s in &self.services {
            named_live.extend(
                self.service_live_host_names(s)
                    .iter()
                    .map(|h| Self::host_key(h)),
            );
            if s.is_active {
                has_live_service.insert(Self::host_key(&s.hostname));
            }
        }
        self.host_keys()
            .into_iter()
            .filter(|h| !named_live.contains(h) && !has_live_service.contains(h))
            .filter(|h| {
                !self
                    .records
                    .host_rows(h)
                    .iter()
                    .any(|r| record_liveness(r) == RecordLiveness::Live)
            })
            .collect()
    }

    /// Whether the host `key` is gone (#531), as the Hosts pane reads it
    /// (`App::gone_hosts`). Tests only: the pane computes the set once.
    #[cfg(test)]
    pub(super) fn host_is_gone(&self, key: &str) -> bool {
        self.gone_hosts().contains(key)
    }

    /// Rows the group `key` lists, as the filter (#618) leaves them:
    /// the count its header shows, folded or not. The pane reads the
    /// counts off `host_groups_with` instead.
    #[cfg(test)]
    pub fn host_service_count(&self, key: &str) -> usize {
        self.host_groups_with(&self.gone_hosts())
            .into_iter()
            .find(|(label, _)| label == key)
            .map_or(0, |(_, members)| members.len())
    }

    /// The enumeration group's rows, unfiltered.
    pub(super) fn enum_members(&self) -> Vec<DisplayItem> {
        (0..self.enum_entries.len())
            .map(|index| DisplayItem::Enum { index })
            .collect()
    }

    /// Confirmation popup text while fresh (3s); `None` once expired.
    pub fn status_popup(&self) -> Option<String> {
        let (text, since) = self.status_msg.as_ref()?;
        if since.elapsed() <= Duration::from_secs(3) {
            Some(text.clone())
        } else {
            None
        }
    }

    pub fn is_host_collapsed(&self, label: &str) -> bool {
        self.collapsed_hosts.contains(label)
    }

    /// Number of distinct non-empty `; `-separated pairs in TXT rdata.
    pub fn txt_pair_count(rdata: &str) -> usize {
        let mut seen = HashSet::new();
        rdata
            .split("; ")
            .filter(|pair| !pair.is_empty() && seen.insert(*pair))
            .count()
    }

    /// Whether a record renders with collapsible TXT child rows (multi-pair TXT).
    pub fn is_expandable_txt(rec: &browse::RawRecord) -> bool {
        rec.rtype == rtype::TXT && Self::txt_pair_count(&rec.rdata) > 1
    }

    pub(super) fn txt_key(rec: &browse::RawRecord) -> TxtKey {
        (rec.name.clone(), rec.rdata.clone(), rec.source, rec.ifindex)
    }

    /// Collapsed by default: only answers explicitly expanded via `Enter`
    /// show their child rows.
    pub fn is_txt_expanded(&self, rec: &browse::RawRecord) -> bool {
        self.expanded_txt.contains(&Self::txt_key(rec))
    }

    pub fn is_local_record(&self, rec: &browse::RawRecord) -> bool {
        self.is_local_source(&rec.source)
    }

    pub fn is_local_source(&self, source: &std::net::SocketAddr) -> bool {
        self.local_ips.contains(&source.ip())
    }

    pub fn selected_service(&self) -> Option<&ServiceEntry> {
        let items = self.display_items();
        match items.get(self.view_state.selected_display)? {
            DisplayItem::Instance { index } => self.services.get(*index),
            _ => None,
        }
    }

    pub fn selected_enum(&self) -> Option<&EnumEntry> {
        let items = self.display_items();
        match items.get(self.view_state.selected_display)? {
            DisplayItem::Enum { index } => self.enum_entries.get(*index),
            _ => None,
        }
    }

    pub fn latest_event_for_selected(&self) -> Option<&browse::Event> {
        // Newest record first, then the target's last-seen packet: the
        // shared buffer ages with total traffic, so a quiet target's
        // packets may all be gone while its answers live on.
        // An ignored packet (#452) from the source counts when it is
        // the newer one: the pane shows what the source sent last.
        let target = self.display_detail()?;
        fn newest(log: &[browse::Event], source: std::net::SocketAddr) -> Option<&browse::Event> {
            log.iter().rev().find(|ev| ev.source == source)
        }
        for rec in self.detail_all_answers(&target).iter().rev() {
            let valid = newest(&self.raw_events, rec.source);
            let ignored = newest(&self.ignored_events, rec.source);
            if let Some(ev) = match (valid, ignored) {
                (Some(v), Some(i)) if i.received_at > v.received_at => Some(i),
                (Some(v), _) => Some(v),
                (None, i) => i,
            } {
                return Some(ev);
            }
        }
        target.last_event()
    }

    /// Service shown in the right panes: the selected one, or the last
    /// selected one while the cursor sits on a service-type header.
    /// Kept for tests; the panes render through `display_detail`.
    #[cfg(test)]
    pub fn display_service(&self) -> Option<&ServiceEntry> {
        if let Some(svc) = self.selected_service() {
            return Some(svc);
        }
        let key = self.sticky_key.as_ref()?;
        self.services
            .iter()
            .find(|s| s.service_type == key.0 && s.instance == key.1)
    }

    /// Right-pane target: the selected service or enumeration row, or the
    /// last selected one while the cursor sits on a header.
    pub fn display_detail(&self) -> Option<DetailTarget<'_>> {
        if let Some(svc) = self.selected_service() {
            return Some(DetailTarget::Service(svc));
        }
        if let Some(entry) = self.selected_enum() {
            return Some(DetailTarget::Enum(entry));
        }
        if self.unattributed_selected() {
            return Some(DetailTarget::Unattributed);
        }
        if let Some(key) = self.sticky_key.as_ref() {
            if let Some(svc) = self
                .services
                .iter()
                .find(|s| s.service_type == key.0 && s.instance == key.1)
            {
                return Some(DetailTarget::Service(svc));
            }
        }
        if let Some(key) = self.sticky_enum_key.as_ref() {
            if let Some(entry) = self.enum_entries.iter().find(|e| &e.name == key) {
                return Some(DetailTarget::Enum(entry));
            }
        }
        // Folding the group parks on its header; keep showing it while
        // it exists.
        if self.sticky_unattributed && self.has_unattributed() {
            return Some(DetailTarget::Unattributed);
        }
        None
    }

    /// Whether the Hosts cursor sits on the `(unattributed)` row.
    pub(super) fn unattributed_selected(&self) -> bool {
        matches!(
            self.display_items().get(self.view_state.selected_display),
            Some(DisplayItem::Unattributed)
        )
    }

    /// Entry under the Tab cursor in the Records table: a raw record row or
    /// a question row (table order is raw answers first, then questions
    /// by type/newest-first, matching the rendered table).
    pub fn selected_detail_entry(&self) -> Option<DetailEntry<'_>> {
        let target = self.display_detail()?;
        match &target {
            DetailTarget::Service(svc) => {
                let key = (svc.service_type.clone(), svc.instance.clone());
                if self.detail_svc_key.as_ref() != Some(&key) {
                    return None;
                }
            }
            DetailTarget::Enum(entry) => {
                if self.detail_enum_key.as_ref() != Some(&entry.name) {
                    return None;
                }
            }
            // No rows of its own: nothing for the cursor or hex pane.
            DetailTarget::Unattributed => return None,
        }
        let raws = self.detail_ordered_answers(&target);
        if self.view_state.detail_selected < raws.len() {
            return Some(DetailEntry::Record(raws[self.view_state.detail_selected]));
        }
        target
            .ordered_questions()
            .into_iter()
            .nth(self.view_state.detail_selected - raws.len())
            .map(|q| DetailEntry::Question {
                name: &q.name,
                rtype_str: &q.rtype_str,
                raw: &q.bytes,
                source: &q.source,
            })
    }

    /// The Answers table for `target`, line by line (#248): derived info
    /// rows, then the `service` block (findings of this owner with no row
    /// of their own), one `host <name>` block per host the service shows
    /// (live SRV targets and the last-known hostname) with host-owned
    /// findings no row carries, then every record row followed by its
    /// findings and (expanded) TXT pairs.
    /// The unattributed view groups its findings by name instead.
    pub fn answers_layout(
        &self,
        target: &DetailTarget<'_>,
        found: &[anomalies::Anomaly],
    ) -> Vec<AnswerLine> {
        let mut lines = Vec::new();
        let id = Self::detail_service_id(target);
        let own: Vec<&anomalies::Anomaly> = found.iter().filter(|a| a.service == id).collect();
        if self.append_target_header_rows(&mut lines, target, &own) {
            return lines;
        }

        let answers = self.detail_ordered_answers(target);
        let questions = target.ordered_questions();
        let mut placed = vec![false; own.len()];
        // Findings about one of the hosts this service shows (#478): the
        // host rows shown here carry them too, so each sibling service
        // marks the row; the rest stay in the host block below. A
        // host-owned finding is placed by the host it is about (`host`,
        // #489), whichever header counts it, so it shows only where that
        // host is shown; a finding without one by its owner.
        let host_ids = match target {
            DetailTarget::Service(svc) => self.service_hosts(svc),
            _ => Vec::new(),
        };
        let pane_host = |a: &anomalies::Anomaly| -> Option<String> {
            let host = a.host.as_ref().unwrap_or(&a.service);
            host_ids.contains(host).then(|| host.clone())
        };
        // An SRV naming its own instance gives a host id equal to the
        // service id: such findings are the service's, placed above.
        let (host_owned, host_of): (Vec<&anomalies::Anomaly>, Vec<String>) = found
            .iter()
            .filter(|a| a.service != id)
            .filter_map(|a| pane_host(a).map(|host| (a, host)))
            .unzip();
        let mut host_placed = vec![false; host_owned.len()];
        let mut row_findings =
            self.place_record_findings(&answers, &own, &host_owned, &mut placed, &mut host_placed);
        for q in &questions {
            for (j, a) in own.iter().enumerate() {
                if finding_matches_question(a, &q.name, &q.rtype_str, &q.source) {
                    placed[j] = true;
                }
            }
        }
        self.append_rowless_findings(&mut lines, target, &own, &placed);
        self.append_host_findings(&mut lines, &host_ids, &host_owned, &host_of, &host_placed);
        self.append_answer_rows(&mut lines, &answers, &mut row_findings);
        lines
    }

    /// Appends the target's header rows. Returns true when the whole layout
    /// was appended (the Unattributed target has no record rows).
    fn append_target_header_rows(
        &self,
        lines: &mut Vec<AnswerLine>,
        target: &DetailTarget<'_>,
        own: &[&anomalies::Anomaly],
    ) -> bool {
        match target {
            DetailTarget::Service(svc) => {
                lines.push(AnswerLine::Info {
                    label: "srvc",
                    text: svc.service_type.clone(),
                    live: true,
                });
                // The subtype list keeps every subtype ever seen; the
                // cache says which a live subtype PTR still names. Live
                // as the TTL cell reads it: a row at its last second
                // already shows `exp`, so it greys the line too.
                let ptrs = self.records.instance_ptrs(&svc.instance, &svc.service_type);
                let mut seen = HashSet::new();
                for sub in svc.subtypes.iter().filter(|sub| seen.insert(*sub)) {
                    let live = ptrs.iter().any(|r| {
                        r.ttl > 0
                            && r.remaining_ttl() > 0
                            && super::subtype_owner_parts(r)
                                .is_some_and(|(s, _)| s.eq_ignore_ascii_case(sub))
                    });
                    lines.push(AnswerLine::Info {
                        label: "subt",
                        text: anomalies::display_subtype(sub),
                        live,
                    });
                }
                false
            }
            DetailTarget::Enum(entry) => {
                lines.push(AnswerLine::Info {
                    label: "enum",
                    text: entry.name.clone(),
                    live: true,
                });
                false
            }
            DetailTarget::Unattributed => {
                self.append_unattributed_findings(lines, own);
                true
            }
        }
    }

    /// Rowless and grouped findings belonging to an Unattributed target.
    fn append_unattributed_findings(
        &self,
        lines: &mut Vec<AnswerLine>,
        own: &[&anomalies::Anomaly],
    ) {
        let mut names: Vec<String> = Vec::new();
        for a in own {
            let name = a.record_name.clone().unwrap_or_default();
            if !names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                names.push(name);
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        for name in names {
            // Nameless findings (storms, known answers) have no
            // sub-block of their own: list them directly instead
            // of under an empty heading.
            if name.is_empty() {
                for a in own
                    .iter()
                    .filter(|a| a.record_name.as_deref().unwrap_or_default().is_empty())
                {
                    lines.push(AnswerLine::Finding {
                        anomaly: Box::new((*a).clone()),
                        record: None,
                    });
                }
                continue;
            }
            lines.push(AnswerLine::Block(name.clone()));
            for a in own.iter().filter(|a| {
                a.record_name
                    .as_deref()
                    .unwrap_or_default()
                    .eq_ignore_ascii_case(&name)
            }) {
                lines.push(AnswerLine::Finding {
                    anomaly: Box::new((*a).clone()),
                    record: None,
                });
            }
        }
    }

    /// Places findings attached to specific record rows and marks them as
    /// placed in `placed` / `host_placed`.
    fn place_record_findings(
        &self,
        answers: &[&browse::RawRecord],
        own: &[&anomalies::Anomaly],
        host_owned: &[&anomalies::Anomaly],
        placed: &mut [bool],
        host_placed: &mut [bool],
    ) -> Vec<Vec<anomalies::Anomaly>> {
        let mut row_findings: Vec<Vec<anomalies::Anomaly>> = vec![Vec::new(); answers.len()];
        for (i, rec) in answers.iter().enumerate() {
            // Every verdict is about the live record.
            let live = record_liveness(rec) == RecordLiveness::Live;
            let fits = |a: &anomalies::Anomaly| {
                !a.kind.is_question() && live && finding_matches_record(a, rec)
            };
            for (j, a) in own.iter().enumerate() {
                if fits(a) {
                    row_findings[i].push((*a).clone());
                    placed[j] = true;
                }
            }
            for (k, a) in host_owned.iter().enumerate() {
                if fits(a) {
                    row_findings[i].push((*a).clone());
                    host_placed[k] = true;
                }
            }
        }
        row_findings
    }

    /// Appends findings that belong to the target but no record row.
    fn append_rowless_findings(
        &self,
        lines: &mut Vec<AnswerLine>,
        target: &DetailTarget<'_>,
        own: &[&anomalies::Anomaly],
        placed: &[bool],
    ) {
        let rowless: Vec<&anomalies::Anomaly> = own
            .iter()
            .zip(placed)
            .filter(|(_, placed)| !**placed)
            .map(|(a, _)| *a)
            .collect();
        if !rowless.is_empty() {
            let label = match target {
                DetailTarget::Enum(_) => "enumeration",
                _ => "service",
            };
            lines.push(AnswerLine::Block(label.to_string()));
            lines.extend(rowless.into_iter().map(|a| AnswerLine::Finding {
                anomaly: Box::new(a.clone()),
                record: None,
            }));
        }
    }

    /// Appends host-owned findings under each host block the service shows.
    fn append_host_findings(
        &self,
        lines: &mut Vec<AnswerLine>,
        host_ids: &[String],
        host_owned: &[&anomalies::Anomaly],
        host_of: &[String],
        host_placed: &[bool],
    ) {
        // The hosts whose rows this service shows: its live SRV targets
        // and its last-known hostname, so a device gone quiet keeps its
        // host findings in the pane along with its rows (#484).
        for host in host_ids {
            let host_findings: Vec<&anomalies::Anomaly> = host_owned
                .iter()
                .zip(host_of)
                .zip(host_placed)
                .filter(|((_, of), placed)| *of == host && !**placed)
                .map(|((a, _), _)| *a)
                .collect();
            if host_findings.is_empty() {
                continue;
            }
            lines.push(AnswerLine::Block(format!(
                "host {}",
                Self::short_hostname(host)
            )));
            lines.extend(host_findings.into_iter().map(|a| AnswerLine::Finding {
                anomaly: Box::new(a.clone()),
                record: None,
            }));
        }
    }

    /// Appends each record row, its attached findings and its expanded TXT
    /// pair rows.
    fn append_answer_rows(
        &self,
        lines: &mut Vec<AnswerLine>,
        answers: &[&browse::RawRecord],
        row_findings: &mut [Vec<anomalies::Anomaly>],
    ) {
        for (i, rec) in answers.iter().enumerate() {
            lines.push(AnswerLine::Record(i));
            lines.extend(
                row_findings[i]
                    .drain(..)
                    .map(|anomaly| AnswerLine::Finding {
                        anomaly: Box::new(anomaly),
                        record: Some(i),
                    }),
            );
            self.append_txt_pair_rows(lines, i, rec);
        }
    }

    /// Appends expanded TXT pair rows for a record while its multi-pair TXT
    /// is expanded (a lone pair is already the parent's rdata).
    fn append_txt_pair_rows(
        &self,
        lines: &mut Vec<AnswerLine>,
        record: usize,
        rec: &browse::RawRecord,
    ) {
        if !(Self::is_expandable_txt(rec) && self.is_txt_expanded(rec)) {
            return;
        }
        let mut seen_pair = HashSet::new();
        let mut pairs: Vec<&str> = rec
            .rdata
            .split("; ")
            .filter(|pair| !pair.is_empty() && seen_pair.insert(*pair))
            .collect();
        pairs.sort_by(|a, b| {
            let ka = a.split('=').next().unwrap_or(a);
            let kb = b.split('=').next().unwrap_or(b);
            ka.to_lowercase()
                .cmp(&kb.to_lowercase())
                .then_with(|| ka.cmp(kb))
                .then_with(|| a.cmp(b))
        });
        if pairs.len() > 1 {
            let n = pairs.len();
            for (k, pair) in pairs.into_iter().enumerate() {
                lines.push(AnswerLine::TxtPair {
                    record,
                    pair: pair.to_string(),
                    last: k + 1 == n,
                });
            }
        }
    }

    /// Service id owning a detail target, matching `Anomaly.service`.
    pub(super) fn detail_service_id(target: &DetailTarget<'_>) -> String {
        match target {
            DetailTarget::Service(s) => anomalies::service_id(&s.instance, &s.service_type),
            DetailTarget::Enum(_) => anomalies::ENUMERATION_SERVICE.to_string(),
            DetailTarget::Unattributed => anomalies::UNATTRIBUTED_SERVICE.to_string(),
        }
    }

    /// Field ranges for the selected record or uniquely matched query question.
    pub fn selected_detail_fields(&self) -> Option<Vec<browse::RecordField>> {
        match self.selected_detail_entry()? {
            DetailEntry::Record(record) => Some(browse::record_fields(&record.wire, record.rtype)),
            DetailEntry::Question {
                name,
                rtype_str,
                raw,
                ..
            } if !raw.is_empty() => browse::question_fields(raw, name, rtype_str),
            DetailEntry::Question { .. } => None,
        }
    }

    /// Hex dump payload: selected record bytes or the stored query packet.
    pub fn selected_detail_bytes(&self) -> Option<(Vec<u8>, String)> {
        match self.selected_detail_entry()? {
            DetailEntry::Record(rec) => {
                if rec.wire.is_empty() {
                    return None;
                }
                Some((
                    rec.wire.clone(),
                    format!(" {} {} ", rec.rtype_str, browse::unescape_name(&rec.name)),
                ))
            }
            DetailEntry::Question {
                name,
                rtype_str,
                raw,
                source,
            } => {
                let title = format!(" QRY {rtype_str} {} ", browse::unescape_name(name));
                if *source == SELF_SOURCE {
                    return Some((raw.to_vec(), format!("{title}(inferred) ")));
                }
                if raw.is_empty() {
                    let fallback = self
                        .latest_event_for_selected()
                        .map(|ev| ev.raw_bytes.clone())
                        .unwrap_or_default();
                    return Some((fallback, format!("{title}(raw packet) ")));
                }
                Some((raw.to_vec(), title))
            }
        }
    }

    /// Services currently browsed, indexed by `DisplayItem::Service`.
    pub fn services(&self) -> &[ServiceEntry] {
        &self.services
    }

    /// Enumeration rows, indexed by `DisplayItem::Enum`.
    pub fn enum_entries(&self) -> &[EnumEntry] {
        &self.enum_entries
    }

    /// mDNS packets received since startup.
    pub fn packet_count(&self) -> u64 {
        self.packet_count
    }

    /// When browsing started, for the uptime in the header.
    pub fn start_time(&self) -> Instant {
        self.start_time
    }

    /// Whether findings of `kind` are reported (not turned off with
    /// `--no-<kind>`).
    #[cfg(test)]
    pub fn finding_enabled(&self, kind: crate::anomalies::AnomalyKind) -> bool {
        !self.disabled_findings.contains(&kind)
    }

    /// Listen-only mode (`--passive`): never transmit queries.
    pub fn is_passive(&self) -> bool {
        self.passive
    }

    /// The usable interfaces by name, in the order the scheduler keeps
    /// them: read by the scheduler overlay (#548), which fills a row's
    /// interfaces cell from them when the next send asks every one.
    pub fn usable_ifaces(&self) -> Vec<String> {
        self.query_ifaces().into_iter().collect()
    }

    /// Whether a modal overlay (diagnostics, the scheduler #548, the
    /// address book #575, or help #606) owns all input. While one is
    /// open, mouse and resize events leave the panes alone, and panes
    /// never glow behind it.
    pub fn overlay_open(&self) -> bool {
        self.open_overlay().is_some()
    }

    /// Whether a seam glows as hovered or dragged: never behind an
    /// overlay, which owns all input while open. The pointer shape reads
    /// the same rule, so the two cues always agree.
    pub fn resize_active(&self, mode: DragMode) -> bool {
        mode != DragMode::None
            && !self.overlay_open()
            && (self.view_state.drag == mode || self.view_state.hover.get() == mode)
    }

    /// The pointer shape to show (#691): the dragged seam's, else the
    /// hovered seam's, else the default; always the default behind an
    /// overlay.
    pub fn pointer_shape(&self) -> PointerShape {
        let mode = match self.view_state.drag {
            DragMode::None => self.view_state.hover.get(),
            dragged => dragged,
        };
        if !self.resize_active(mode) {
            return PointerShape::Default;
        }
        match mode {
            DragMode::Vertical => PointerShape::ColResize,
            DragMode::HorizUpper | DragMode::HorizLower => PointerShape::RowResize,
            DragMode::None => PointerShape::Default,
        }
    }
}
