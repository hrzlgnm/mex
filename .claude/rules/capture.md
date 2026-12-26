---
paths:
  - "src/capture.rs"
  - "src/capture/**"
  - "tests/captures/**"
---

# Capture replay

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
