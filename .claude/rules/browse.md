---
paths:
  - "src/browse.rs"
  - "src/browse/**"
---

# mDNS transport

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
  just `rdlength=<n>` (on-wire RDLENGTH) and renders as `TYPEnn`.
  Received packets are decoded by mex's own parser
  (`src/browse/wire/decode.rs`, #781), so mex decides which malformed
  packets it accepts: names stay raw label bytes (non-UTF-8 ones are a
  finding, not an error), out-of-scope and OPT rdata is skipped by
  RDLENGTH unread, and anything else malformed drops the whole packet as
  malformed. simple-dns only builds what mex sends, with its mDNS option
  on (without it the QU bit is dropped). EDNS0 OPT pseudo-records are
  skipped entirely.
