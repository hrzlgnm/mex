# AGENTS.md — mex

## Build & check

```sh
cargo build
cargo nextest run
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Tests run on [cargo-nextest](https://nexte.st/), each in its own process.
CI adds `--locked --profile ci` (`.config/nextest.toml`), which keeps going
after a failure, kills hung tests and writes the JUnit report shown on the
pull request. Plain `cargo test` works too. Never add retries for a flaky
test: fix it.

Test coverage (CI's informational `📊 Coverage` job does the same and
attaches `lcov.info` plus an HTML report to the run):

```sh
rustup component add llvm-tools-preview                  # once
cargo install --locked cargo-llvm-cov --version 0.9.1    # once, as CI
cargo llvm-cov --locked --ignore-filename-regex '(^|/)src/.*/tests/|(^|/)src/app/help\.rs$' --summary-only
cargo llvm-cov --locked --ignore-filename-regex '(^|/)src/.*/tests/|(^|/)src/app/help\.rs$' --open
```

No codegen, no external commands. Multicast sockets need no root.
Headless run (no TTY) logs to stderr.
Every finding kind is reported by default; `--no-<kind>` (generated from
`AnomalyKind::ALL`) and `App::set_disabled_findings` turn kinds off.
`--no-findings` (`App::set_findings_enabled`, #537), or `F` in the TUI as
a runtime toggle, turns them all off:
`App::anomalies()` returns nothing before building its snapshot, so the
analyzer doesn't run. Besides the findings themselves, only the
`(unattributed)` entry changes: it holds only findings, so an unowned
sighting no longer creates it.

## Layout

* `src/main.rs` — entry, TUI init/restore.
* `src/logging.rs` — the logger: stderr/file sink, size-rotated log file,
  `take_log_error` for the TUI status line.
* `src/browse.rs` — raw mDNS transport: v4/v6 sockets on `224.0.0.251:5353` /
  `[FF02::FB]:5353` via `socket-pktinfo`, query batches (`QueryBatch`:
  one tick's questions, each QM/QU with its known answers and the interfaces it
  goes out on, packed into as few packets as fit per egress interface, one
  copy per interface that has a question for it),
  packet parse with ingress interface.
  One listener thread drives both sockets from a `mio` poll loop
  (readiness via a duplicate handle, reads via pktinfo, drained with a
  per-pass budget, then re-armed); `QueryTx::send` wakes it, queued queries
  are sent with a per-pass budget too, and the poll timeout is the 10 s
  interface refresh. Dropping the app's `QueryTx` wakes the loop and
  stops it, so the sockets close with the app. The v6 socket is
  v6-only. Startup fails only when neither family's socket opens.
  Down, point-to-point, `lo`/`docker`/`veth` interfaces are skipped,
  unless explicitly selected via `-i/--interfaces` (user intent wins;
  selected-but-down interfaces wait for the next interface refresh). A family with no
  usable interface sends nothing (no unpinned fallback); its pause and resume
  are logged once each.
  Multicast loop enabled, so responders on this host (avahi,
  python-zeroconf) hear our queries; our own looped-back query copies are
  dropped by exact bytes (`SentCopies`, one drop per sent copy); each
  copy that left is instead reported to the app as a `browse::OwnSend`
  (questions, egress interface, family, send instant) on its own channel. The
  loopback interface stays out unless selected with `-i`. Unicast-dst
  packets from off-link subnets are refused (RFC 6762 §11) with a diagnostics
  counter.
  Only in-scope types (`anomalies::is_mdns_answer_type` /
  `is_mdns_question_type`) are decoded or named; every other record keeps
  just `rdlength=<n>` (on-wire RDLENGTH) and renders as `TYPEnn`; the
  packet walk relabels them opaque before `Packet::parse`, so their rdata
  is never decoded. EDNS0 OPT pseudo-records are skipped entirely.
  Child modules: `iface` (interface discovery and `-i` selection),
  `listener` (sockets, mio loop, budgets), `send` (query encoding,
  per-interface sending, `SentCopies`), `wire` (packet walk, record and
  question rows, field extraction, type names). `browse.rs` keeps the
  shared types (`RawRecord`, `Event`, `QueryTx`, `TransmitState`,
  `DropStats`) and `spawn`, and re-exports the public API at its old
  paths. Tests live in `src/browse/tests/`, one file per child module
  plus `transmit`.
* `src/capture.rs` — offline replay of a classic pcap (`--capture`,
  #471): a thread reads the capture and parses each UDP-to-5353 datagram
  with `browse::parse_packet_at` (the capture time as receive time),
  sending events on the channel the listener would; closing it ends the
  replay. Every speed reads the whole capture first and delivers its mDNS
  datagrams sorted by capture time (only those are held), so receive
  times never run backwards: ingest and the analyzer may assume packets
  arrive in time order. Paced by `--replay-speed` (from the earliest
  packet; 0: all at once, the last packet now, or the first with
  `--replay-anchor first`, later ones in the future).
  `App::from_capture` builds the app with no sockets, no host interfaces or
  local addresses, passive; `App::replay_to_end` ticks until the channel
  closed and drained (`--dump-state`, tests). Child modules: `pcap`
  (file reader, pcapng refused), `frame` (link layer, VLAN, IPv4/IPv6,
  UDP: just enough to find the datagram). Tests in `src/capture/tests/`;
  the app-level ones in `src/app/tests/capture.rs`. Snapshot tests on
  real captures (#482, `src/app/tests/capture_snapshots.rs`): every
  `tests/captures/*.pcap` is replayed (speed 0, rate findings on) and
  its summary and sorted findings compared with its `.snap`;
  `UPDATE_SNAPSHOTS=1 cargo test capture_snapshots` rewrites them, and a
  PR that changes analyzer output commits the updated snapshots. Only
  MIT/BSD captures, trimmed to UDP 5353; each fixture's source, upstream
  commit, license and trimming command go in `tests/captures/README.md`,
  the license texts in `tests/captures/licenses/`. No permissive capture
  carries Apple-style traffic, so `src/app/tests/apple_shaped.rs`
  synthesizes mDNSResponder's record layout (host NSEC `A AAAA`, several
  AAAAs, reverse PTRs and NSECs, `_device-info`, instance NSECs) and pins
  every finding on it.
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
* `src/anomalies.rs` — the analyzer: finding types, the snapshot views,
  `analyze_observations`, dedup and the conflicting-answers check. Child
  modules: `records` (record claims, SRV targets, TTLs), `resolve`
  (unresolved targets, address-query evidence), `naming` (service type,
  label and subtype checks), `questions` (question verdicts), `rate`
  (sends repeated within a second and answers to queries that already
  listed them, `known-answer-ignored`, over the retained packets, and
  `QuestionTally`, the per-question, per-interface query count `header` and
  `placement` share; a probe exempts a copy only when it conflicts with
  the responder's own data, RFC 6762 §6/§8.2/§9; an incoming truncated
  query's chain, the TC query and its question-less Known-Answer
  continuations, counts as one query for `known-answer-ignored` and as
  the trigger, so a 400–500 ms deferred answer still belongs to it,
  #544), `header`
  (query header bits, over the retained packets), `placement` (records in
  query sections responders ignore), `scope`
  (finding display scopes). Tests live in `src/anomalies/tests/`, one file
  per topic.
  Host-owned records (A/AAAA, host NSEC, HINFO, …) are checked once per
  host from the snapshot's `host_rows` (the cache's host store): the rate
  check (#478) and every per-record check and TTL-stability check (#490),
  not through each service's answers. Services check only their own
  records (PTR, SRV, TXT, instance NSEC). A claimed host's findings go on
  its host header (`App::host_headers`: an alternate SRV target with no
  header of its own goes on a service's that names it, the first by name)
  and sit under the matching row in every sibling service's Answers pane;
  a host no service claims files them under `unattributed`. A
  reverse-mapping name (#480) is no host of its own but stands for the
  host it resolves to (`App::reverse_owners`, all names in one pass: a
  live PTR's target, one a service claims before one none does, then the
  newest; else the host whose live A/AAAA holds the address it encodes;
  else `unattributed`), and its checks run once, from its own view.
  The rate check reads every row still shown (#481): live rows, and
  goodbye or expired rows, kept for the session (#531), since it judges
  packets already seen; a gone row carries its rate findings in the
  Answers pane. Every other check reads live rows only.
  Every host-owned finding (rate, burst, known-answer, conflict, sighting,
  question) names a header and a host (#489): the analyzer owns it by the
  host itself; `App::anomalies` then moves it to the host's header
  (`App::host_headers`; `unattributed` for a claimed host with no
  header) and keeps the host in `Anomaly::host`. Badges count by header;
  the Answers pane places by host, so a finding shows only in services
  that show its host, in that host's `host <name>` block when no row
  carries it.
* `src/ui.rs` — ratatui rendering only. It reads focus, selection and
  pane splits through `App::view_state()` (`app::ViewState`, changed only
  by input). The only state draw writes is
  `app::Layout` (via `App::layout()`): pane geometry, viewport heights,
  row maps (`app::DrawnRows`: each drawn row's owner, by identity so a
  reorder before a click can't retarget it, and its height, since
  wrapped findings take several lines), hex hit boxes and the scroll
  offsets it clamps.
  Child modules per pane: `services`, `records`, `questions`, `hex`,
  `diagnostics` (overlay), `scheduler` (overlay, #548: every interest
  with the schedule that asks it, one section per timer word —
  continuous, paused, cache refresh, expired; never-scheduled interests
  stay out; each header carries its row count in the Hosts pane's
  group-header notation (`continuous (4)`), the title never the
  internal maps' sizes — the home of
  what the Questions pane's
  DUE column used to show; the title offers `j/k ↕` and `h/l ↔` only
  when the list scrolls or a cell clips, and the pan walks the question
  names first, then the third-width-capped IFACES list);
  `address_book` (overlay, #575: the device book's entries with their
  remaining TTL, ranked owner names, announcing source with its interface,
  and inferred link-local correlation; `a` toggles it and it works in
  passive mode too); `help` (overlay, #606: every binding from
  `App::help_sections`, one section per context; `?` toggles it, in
  every mode); `ui.rs` keeps terminal init/restore/suspend, the frame
  layout, the header (status plus `[q] quit` and `[?] help` only) and
  shared cell/finding helpers, plus the mouse pointer shape (#691): after
  each frame `sync_pointer` sends OSC 22 (`ew-resize`, `ns-resize`,
  `default`) for `App::pointer_shape` only when it changed; init (start
  and resume) always sends `default`, and restore and suspend reset it. The shape reads the same rule as the
  seam glow (`App::resize_active`), so the two cues never disagree.
  Init also turns on focus reporting (restore turns it off): a drag
  whose release may never arrive, on focus loss (#693) or Ctrl+Z, ends
  through `App::drop_drag`, clearing drag and hover.
  Answers and Questions draw scroll cues (#695, `draw_scroll_cues`):
  `↑ N more` / `↓ N more` right-aligned on the top and bottom border,
  counted in table rows (a wrapped finding is one) from the offset and
  row heights the same draw used; the title wins over the top cue.

## Query scheduling (RFC 6762 §5.2, §5.4, §7.1, §7.3)

The words below are the glossary's (`GLOSSARY.md`): RFC 6762/6763
terms where they exist, mex's own marked there.

* Continuous query (`Scheduler::continuous`): first query after 20–120ms
  random, then ≥1s, doubling each time, up to the steady state of
  1/hour. No fixed 60s re-poll. Continuous queries first created in one
  pass share one 20–120ms delay, so questions learned together stay due
  on the same tick.
* Packing (#430): every question due in one tick (continuous query and
  cache maintenance, §7.3-suppressed ones left out, a question due twice
  in once with the union of its known answers, unless one copy asks QU
  and the other QM for other interfaces, #533) goes into `App::outbox`
  and leaves as one `QueryBatch` at the end of `send_queries`. The
  listener encodes it per egress interface into as few packets as fit
  1452 bytes of UDP payload (a 1500-byte MTU less IPv6 and UDP headers,
  #542: §17 sizes messages to the interface MTU, and a fragmented packet
  may carry only one record), splitting at question boundaries; only a
  question too large alone leaves as a Known-Answer chain (RFC 6762
  §7.2, #544): the TC query with as many known answers as fit, then
  question-less packets with the rest, TC on all but the last, sent
  whole or not at all. Each packet's `OwnSend` lists its own known
  answers; `known-answer-ignored` reads the chain's together. The send
  budget counts packets.
  The cap is fixed on purpose: sizing packets to each interface's MTU is
  out of scope for mDNS (Ethernet/Wi-Fi links; lower-MTU point-to-point
  links are skipped unless selected with `-i`). Don't add it, and leave
  review comments asking for it unapplied.
  The manual query sends its own one-question batch at once.
* Cache maintenance (`Scheduler::maintenance`, per row in
  `maintenance_rows`): re-ask at ~80/85/90/95% of TTL with 0–2% random
  variation; after four misses the record expires at 100% TTL. Cache
  maintenance never goes hourly; hourly is only the continuous query's
  steady state. Each address is asked once however many services live
  on its host: the scan walks the cache's host rows directly (#460), and
  each instance's SRV/TXT rows once (#461). A host's refresh round
  (#559): when a question of a host group fires (the host's A/AAAA and
  the SRV/TXT of the instances a live SRV places on it), the group's
  other questions with a row due within the lead (2% of its TTL, no
  floor, so a short-TTL row can't spend its attempts early; before the
  first attempt, its 80% point) fire in the same tick, those rows
  spending their attempt (and counting as in maintenance from then on),
  so the responder answers the
  round once instead of attaching its addresses to several answers
  within a second. One 0–2% jitter draw per tick keeps the round
  together; PTR rows join no group; a question held by a manual query
  stays held, and a §7.3 duplicate stands in per question as before.
* Known-Answer Suppression is PTR-only (shared records, §7.1): only
  answers with ≥half the original TTL remaining, sent with remaining
  TTL, scoped to the egress interface. They come from the cache's live
  PTR records, one per target and interface, for a type browse
  (`App::known_ptrs`) and for Service Type Enumeration alike
  (`App::known_enum_answers`, the records filed under the enumeration
  name, #535).
* QU bit only on the startup enumeration batch, and on the first
  enumeration and browse send of an interface startup begun because the
  interface became usable (RFC 6762 §5.4, #533); everything else is QM.
  A QU send is never stood in for by a duplicate question.
* Cache flush (RFC 6762 §10.2, #710): `RecordCache::insert` files a
  record with the cache-flush bit (TTL > 0) after marking its source's
  live rows of the same name and type with other rdata, on the same
  ingress interface and received more than one second earlier,
  superseded as of one second after it arrived
  (`RawRecord::cache_flushed_at`). Scoped to the sender on purpose,
  narrower than §10.2: other responders' rows stay live, so
  `conflicting-answers` (#247) still sees both. Instance and host
  stores only (reverse PTRs included); shared PTRs (PTR and subtype
  stores) never supersede, since §10.2 forbids the bit on them and
  `shared-flush` reports it. `RawRecord::flushed_at`, the earlier of
  both flushes, is what every liveness and TTL accessor reads; the TTL
  cell reads `old` (dark gray) and the dump `cache_flushed_secs` only
  while `is_superseded_at` (the cache flush came first). A row the
  source sends again with the same rdata is refreshed in place, live.
* Topology-change flush (RFC 6762 §10.3, #533): an interface that
  leaves the usable set (seen at the eviction pass after an interface
  refresh, within the `-i` selection) flushes every live cached record
  that arrived on it (`RecordCache::flush_on_topology_change`, setting
  `RawRecord::topology_flushed_at`): by interface name, or by IPv6
  index for a record whose name was unresolved and whose index no
  current interface uses. Goodbyes and expired records stay as they
  are. A flushed record keeps its original TTL but reads as expired:
  every liveness and TTL check on a cached record asks the record
  (`is_live`, `remaining_ttl`, `ttl_elapsed_secs`, `expires_at`)
  rather than reading `received_at`, and the dump adds
  `topology_flushed_secs`. What was only heard there goes gone (#531);
  copies heard on other interfaces stay live. The interface's address
  denials and duplicate questions go with it
  (`Scheduler::forget_learned_on`); its enumeration answers are flushed
  records, so the restart there lists none of them as known answers and
  hears those types again, while other interfaces keep theirs. Out-of-scope sightings and Questions rows keep their own
  lifetimes. One info line names the interface and how many services,
  unresolved instances and hosts went gone.
* POOF (RFC 6762 §10.5, #723): `RecordCache::poof_observe` reads
  every packet at ingest before its records file (`app::cache::poof`
  holds the state): a counting query (another host's multicast QM
  question from port 5353, no probe, not truncated, not ignored) waits
  on each live row of at most 1024 bytes it should draw on its ingress
  interface and address family (its type, every type but NSEC for ANY,
  a CNAME), minus rows the querier itself sent, the query's known
  answers and rows multicast there within the last second (§6); a
  multicast response's records answer what waits on them, whoever sent
  them (a unicast reply answers nothing). Unanswered after 10 s (judged
  at the next packet, or at an eviction pass 1 s behind the clock for
  answers still in the channel, by packet receive time in a capture
  replay) is one failure; queries less than a second apart wait as
  one; failures never lapse. Four (mDNSResponder's count; the
  RFC's minimum is two) set `RawRecord::poof_flushed_at` on every live
  row of that record (name, type, rdata, family) heard on that
  interface, any source, every store. The TTL cell reads `poof` (red)
  when it came first (`is_poof_flushed_at`), the dump
  `poof_flushed_secs`. Mex sends no query to confirm. State capped at
  `POOF_CAP` records.
* A/AAAA are never continuous questions (#550): the network hands
  addresses over unprompted — any response carrying one SHOULD carry
  the sibling family too (RFC 6762 §6.2), DNS-SD SRV answers carry the
  target's as additionals, hosts announce them (§8.3), and other
  queriers' questions are answered multicast where mex overhears. Held
  rows still refresh: cache maintenance asks them, keeping the row's
  wire case. Nothing hunts a family the host does not offer (the
  never-answered AAAA of an IPv4-only responder), and a §6.1 NSEC
  denial needs no query to suppress.
* No queries for dead interests: `evict_expired` prunes `continuous`,
  `maintenance`, `known_types` to live names (the types a live
  enumeration record names included, `App::live_enum_types`), and gone
  services and unresolved instances drive no interest (#531).
* Records show the ingress interface (`%iface` for IPv6 link-local,
  `@iface` otherwise) from IP_PKTINFO.
* Unique answers (flush bit, or SRV/TXT, unique by type even when a
  responder leaves the bit off; RFC 6762 §7.1, #438 — A/AAAA have no
  continuous query to settle since #550) settle the
  continuous query per interface (#441): an answer marks the interface it
  came in on answered (`Scheduler::answered_ifaces`, by interface name,
  or the IPv6 index when the name is unresolved), the continuous query
  then asks only the other usable interfaces (`QueryRequest::ifaces`),
  and drops to the steady state once every usable interface is answered
  (or at once for an answer whose interface is unknown, which marks every
  interface usable then answered). An interface that becomes usable
  (new, newly selected, or back after going away) gets an interface
  startup per question (`Scheduler::interface_startups`): the startup
  schedule on that interface alone, so a reconnecting Wi-Fi never
  restarts discovery on the other interfaces; it ends when the interface
  is answered, or joins the question's continuous query once its
  interval catches up. An interface that goes away is dropped from the
  answered interfaces. Reaching the steady state by backoff restarts
  nothing. A §7.3 duplicate question stands in for ours, continuous
  query or cache maintenance, only on its own interface, and for nothing
  when that's an interface we don't ask (`App::duplicate_scope`). One
  usable interface behaves as before: the continuous query drops to the
  steady state, also when cached before the interest appeared (e.g.
  SRV/TXT riding a PTR answer's additionals); the 80%-TTL cache
  maintenance takes over.
* `Scheduler::continuous_ifaces` decides the interfaces a continuous
  query's next tick asks, for both the poll and the interest view
  (#509): DUE (now the scheduler overlay's sections and rows, `s`,
  #548; the timer word for cache maintenance is `cache refresh`) shows
  the continuous query (`continuous`) only when that
  tick, or one of the question's interface startups, sends on some
  interface (never in passive mode), and comes before any pending cache
  maintenance; otherwise the cache maintenance (`cache refresh`,
  pending or projected), or none. While transmission is on hold the
  continuous interest keeps its word as `paused` with no due, rather
  than reading `expired`: the hold lapses nothing. One on fewer than
  every usable interface names them (a row under the `continuous`
  section, `… wlan0`, #510), in the scheduler overlay and the dump's
  `interfaces`.
* Unique records' continuous queries ask only on their candidate
  interfaces, where their interest was seen (#511,
  `App::candidate_ifaces`): an instance's SRV/TXT on the interfaces its
  live PTR, subtype PTR or own SRV/TXT rows came in on; a goodbye or
  an expired row places nothing (no live row: asked nowhere), an unknown
  interface makes every usable interface a candidate. PTR and
  enumeration ask on every usable interface. A candidate interface that
  appears later, or an interface that becomes usable, gets an interface
  startup only for the questions it is a candidate of; the continuous
  query settles once every candidate is answered. Cache maintenance and
  the manual query are unscoped. (A host's A/AAAA had candidates once;
  #550 removed their continuous queries, so only SRV/TXT scope this
  way.)
* While no family can transmit (`browse::TransmitState`, set by the
  listener's pause/resume), the transmit hold: both schedules hold,
  nothing is counted as sent, discovery doesn't back off, maintenance
  attempts aren't used (records still expire at 100% TTL). On resume
  `continuous` is cleared, so discovery restarts with the startup
  schedule (jitter, startup QU).
* Manual query (`r` on a `self` Questions row): one QM query now, with
  the scheduled known answers, recorded as `QueryOrigin::Manual` (LAST
  reads `manual`; no popup). Not §7.3-suppressed (and it consumes a
  duplicate-question entry), uses no maintenance attempt, moves no
  backoff, starts no continuous query (only postpones an existing one,
  and that question's interface startups, by at least 1 s), and cache
  maintenance due within 1 s after it waits. Held back within 1 s of
  any send of that question, for NSEC-denied address types, for a gone
  service's own SRV, TXT and address questions (#531; its type's PTR may
  still be sent), in passive mode and while transmission is on hold.

## Workflow

* Run every git command that talks to the remote (`fetch`, `pull`, `push`)
  after `export GIT_SSH_COMMAND="ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes"`
  in the same shell command: the SSH agent offers hardware security keys
  first, and those fail without a human at the device.
* Before making any change for a new task, run `git fetch origin`, then
  `git worktree add --no-track -b <branch> ../mex-wt-<topic> origin/main`: a
  worktree created for this task, never one left from an earlier task, on a
  new branch cut from `origin/main`. `--no-track` keeps the branch from
  tracking `main`; publish it with `git push -u origin <branch>`.
* Do all edits in the task's worktree, leaving the primary checkout as is.
  Continue an open pull request's branch where `git worktree list` shows it
  checked out; if nowhere, recreate a worktree with
  `git worktree add ../mex-wt-<topic> <branch>`.
* Changes land via pull requests against `main`; never push to `main` directly.
* Each branch/PR carries one logical change. Never mix unrelated edits
  (code, CI, docs, deps) in one branch — split them into separate PRs.
* Commit messages must follow Conventional Commits (`feat:`, `fix:`, `docs:`,
  …): release-please owns the changelog and derives releases from them.
* Before opening a PR, proofread the title/body plus any new user-facing
  text and run `typos` (CI enforces it via `typos.toml`).
* When implementing an issue, ensure it is closed by adding `Closes #<issue>`
  to the PR body, so GitHub auto-closes the linked issue on merge.

## Conventions

* `cargo fmt` before commit; clippy with `-D warnings` must pass.
* Prefer editing existing files; no new deps without need
  (`simple-dns` exposes the mDNS QU bit and cache-flush bit natively).
* README table rows stay one phrase: a Keys row says what the key does,
  an Anomalies row what triggers the finding, plus at most one short
  condition (pane, passive mode, severity split). No `;` chains, row
  formats, dump fields or rationale. Behaviour a user needs goes in a
  short README subsection the row links to (State dumps, Quick filter);
  internals stay here. The help overlay's rows follow the same rule.
* Random jitter uses the std-only `rand_u32` helper in `app.rs`.
* DNS type codes are `browse::rtype` constants (`rtype::SRV`), never bare
  numbers; use them qualified, since an unqualified uppercase name not in
  scope is a catch-all binding in a pattern.
* Names fold ASCII only: keys and comparisons use `to_ascii_lowercase` /
  `eq_ignore_ascii_case` (RFC 6762 §16: `A`-`Z` match `a`-`z`, every other
  byte compares exactly, so `É` and `é` are two names). `to_lowercase` is for
  display sort orders.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues (via `gh`). See `docs/agents/issue-tracker.md`.

### Domain docs

Single-context: `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.
