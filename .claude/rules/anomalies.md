---
paths:
  - "src/anomalies.rs"
  - "src/anomalies/**"
---

# Analyzer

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
