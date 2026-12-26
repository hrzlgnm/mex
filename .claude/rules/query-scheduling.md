---
paths:
  - "src/app.rs"
  - "src/app/**"
  - "src/browse.rs"
  - "src/browse/**"
---

# Query scheduling (RFC 6762 §5.2, §5.4, §7.1, §7.3)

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
