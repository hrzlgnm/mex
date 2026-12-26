---
paths:
  - "src/app.rs"
  - "src/app/**"
  - "src/devices.rs"
---

# Browser state and device names

* `src/app.rs` — browser state, query scheduling, ingest/expire, selection.
  Our own sent copies (`OwnSend`, #431) are kept apart from received
  packets, no older than a second before the oldest retained one and
  capped; only the analyzer reads them (the storm check as triggers,
  and the known-answer check for our own known answers), never a view,
  counter or other check.
  Messages with a non-zero OPCODE (RFC 6762 §18.3) and responses with a
  non-zero RCODE (§18.11), both `Event::is_ignored`, stop at ingest but
  stay in the packet log, and are dropped before the analyzer (#435);
  non-zero-OPCODE ones are also counted in diagnostics. They are kept in
  `App::ignored_events` (newest 200, the hex pane only), apart from the
  2000 retained packets the analyzer reads (#452).
  Out-of-scope records, known answers and questions, and in-scope
  questions no row owns (#429), go to `sightings`
  (never rows, never query drivers; capped, expired by TTL/time; an
  unowned in-scope question lives as long as a Questions row), with
  owners resolved at analysis time: instance names to their service,
  hostnames once to the host (`anomalies::host_id`), shown in every
  sibling service's pane. A Known-Answer packet continuing a truncated
  query (RFC 6762 §7.2) is not sighted: its answers belong to the
  chain's query, not to a statement of their own.
  Questions for an unresolved instance park on it,
  ours and other queriers' alike, and move to the service on promotion.
  A service lives on a host only while a live SRV of its names it
  (the live-SRV rule, #453, answered by the cache:
  `RecordCache::live_hosts_of`/`live_host_names_of` behind
  `App::service_live_hosts`/`service_live_host_names`; the reverse,
  a host's services, is `App::services_on_host` over the cache's
  SRV-target index, #656) for question
  routing, sightings and its A/AAAA cache maintenance — the only
  asker of addresses since #550 made them never continuous questions
  (harvested from §6.2 additionals, §8.3 announcements and overheard
  answers; wire case kept from the held row, alternate targets
  included). `hostname` stays the last known host for pane grouping and record
  routing, so a device that goes quiet keeps its header and its rows.
  All in-scope records are held once in `app::cache::RecordCache`, one
  store per kind (#456): A/AAAA and host-owned records (HINFO, host
  NSEC, NS, CNAME) per host (#460), SRV/TXT and instance NSEC per
  instance (#461), and PTR/subtype PTR per type (#462). Services,
  unresolved instances and enumeration rows are views over the cache, not
  owners of copies; an unresolved instance is a cache entry without an SRV
  yet and promotion moves no records; it lives while the cache holds one
  of its rows (`RecordCache::holds_instance`: a PTR, or one of its own rows,
  a TXT or NSEC ahead of its SRV), so a lone PTR keeps its cache maintenance (#527). Reverse-mapping PTRs (#480) file in
  the host store under their reverse name, next to its NSEC, and never
  seed services, enumeration rows or queries (#130). `App::service_answers`
  composes the instance's PTR and instance rows plus its hosts' rows and
  the reverse rows resolving to those hosts, with NSEC address denials
  applied at view time; `App::enum_ordered_answers`
  and `App::unresolved_answers` read the per-type/instance stores.
  `App::service_hosts` is the live-SRV target set plus the last-known
  hostname. Ingest files every observation in the cache
  (`RecordCache::insert` returns the replaced observation, so the SRV
  host-stability rule reads the pre-filing view); nothing seen is
  deleted (#531): every row stays for the session as its owner's
  last-known observation, shown expired or goodbye. A record costs the
  same to ingest whatever the cache holds (#656, #661): a PTR finds
  the row it replaces through the per-instance index, a record its
  service or unresolved instance through `app::InstanceList` (the list
  plus indexes by full instance name key and by bare instance label,
  kept by `push` and `swap_remove`), a goodbye the services it names
  through those and `App::services_on_host`; only a goodbye for the
  root name still scans the services. A service whose PTRs
  all lapsed or said goodbye is gone (`ServiceEntry::gone_since`), an
  unresolved instance once its last row lapsed
  (`RecordCache::instance_gone_since`), a host once no live SRV names
  it, none of its rows is live and its services are gone
  (`App::host_gone_since`). Gone entries stay listed, after the live
  ones, ask nothing (their type is still browsed), and come back to
  life in place when a live row returns; for a service that is a live
  PTR, as for a withdrawn one. A gone service drops its address
  denials. The dump carries `state` and `gone_for_secs` on services,
  unresolved groups and host owners, and `services_gone`, `hosts_gone`
  and `unresolved_gone` in diagnostics.
  NSEC address denials (`address_denials`): a hostname NSEC arriving with
  a service's SRV (RFC form) or an instance NSEC listing only A/AAAA
  (legacy zeroconf form) keeps that address type off that one service
  — a view-time filter on the service's rows (`App::service_answers`),
  applied from the moment the denial lands — while the host header
  still lists the address from the host's own rows, and the service
  drives no query interest for it.
  `app::denials::AddressDenials` owns the denials.
  `App` methods live in child modules by job: `cache` (`RecordCache`,
  one store per record kind, keyed by name: host rows per host, #460;
  SRV/TXT and instance NSEC per instance, #461; PTR and subtype PTR
  per type, #462), `schedule`
  (continuous
  query, cache maintenance, known answers, §7.3 Duplicate Question Suppression; its state and
  the cache-independent rules (backoff, maintenance postponing, §7.3
  duplicate suppression, provenance, response triggers) live on
  `Scheduler`, unit-tested without an `App` in `app/tests/scheduler.rs`;
  it also renders the scheduler overlay's rows, `App::scheduler_rows`,
  #548, over the same per-interest snapshot the dump reads — both
  through one pass index, `App::build_interest_index`, so a snapshot
  costs one walk of the maps and the cache, not one per interest; the
  poll finds every question's candidate interfaces through another,
  `App::build_candidate_index` (#643: services, unresolved instances
  and PTR rows by instance name key, matched by `cache::ptr_names`),
  while one answer at ingest walks for its own instance alone;
  the view reads the poll's own candidates map; the row set includes
  projected cache refreshes so a held row missing from every map (an
  address, since #550) still gets one; the diagnostics overlay's
  `continuous interests` and `cache refresh` rows and the dump's
  `continuous_interests`, `paused_interests` and `maintenance_pending`
  count that same listing's sections, `App::schedule_tally`, #652,
  never the maps), `ingest`
  (record handlers, filing effects, goodbyes), `denials`, `sightings`,
  `questions` (question routing; while `send_queries` runs the
  schedules, our own sends file through one map of who claims each
  name, built by the first one, #650; outside it they walk the
  services), `input` (keys, mouse, selection; the
  four overlays share one toggle and one scroll/pan key set through its
  `Overlay`), `help` (the help overlay's static key table, #606, which
  the README's Keys table mirrors),
  `view` (read-only accessors for `ui`, the service views over the
  cache; `App` has no public fields), `diagnostics`, `findings`
  (analyzer snapshot; also keeps the last analysis's findings as the
  quick filter's per-owner text, `App::finding_text`, keyed as the
  badges count, #669), `filter` (the quick filter, #618: per-surface
  `/` queries; a Hosts row matches its names and the findings its badge
  counts; `FilterQuery::tiered` picks one `MatchTier` per surface,
  #678: gap matches only when no row matches as written; the surface
  in front notes its tier in `Layout::filter_tier` as its list is
  built, and the header, drawn last, reads it for its `(loose)` mark),
  `state_dump`, `rusage` (mex's own process cost:
  rusage plus current-memory sample, pure rows and dump entries).
  `app.rs` keeps the types, constants,
  free helpers, construction, run loops and eviction. Child-module
  methods are `pub(super)` (same reach as a private `app` method).
  Its tests live in `src/app/tests/`: shared fixtures in `mod.rs`, one
  file per topic (scheduling, ingest, input, …, or the issue they cover).
* `src/devices.rs` — device names behind source addresses (#246): an
  `AddressBook` built on demand from live A/AAAA records
  (`App::address_book`), exact match first (own announcement beats a
  proxy), then IPv6 interface-ID match for link-local sources
  (inferred). Presentation and dumps only; never feeds the analyzer.
