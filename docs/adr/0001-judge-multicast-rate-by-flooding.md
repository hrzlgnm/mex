# 1. Judge multicast rate by flooding

Date: 2026-12-02
Status: accepted

## Context

`multicast-rate-limit` (#407, refined by #442, #479, #481, #567, #568)
applied RFC 6762 §6 per record: a responder must not multicast a record
on an interface again within a second.

On real networks it reported dozens of findings that no other tool or
implementation complains about, and nothing breaks:

- Passive run, avahi-browse browsing, home network (2026-12-02): 53
  findings on 9 devices (AVM FRITZ!Box and repeaters, Android phones, a
  Steinel camera). The literal per-record rule would flag 119 of the 191
  records sent more than once; mex already let 73 of those through
  (additional copies, per-query bursts, the 880 ms tolerance between
  answers to different queries, the probe-answer exemption).
- `mex-home-network` fixture: 146 findings; 255 of 384 records under the
  literal rule.

What the findings were, checked packet by packet:

- Real re-sends, not network duplicates. Every repeated pair had a new
  IPv4 ID and the device's own source MAC; no copy was duplicated by the
  network.
- Short bursts that stop. The AVM repeater sent one 599-byte response 5
  times within 989 ms; the FRITZ!Box and Android phones sent each answer
  twice, 1–3 ms apart; the FRITZ!Box answered two overlapping queries
  13 ms apart (avahi's truncated browse and its follow-up resolve).
  Across all 9 captures, the longest stretch in which any responder kept
  multicasting without a one-second pause was 3.46 s.
- Undecidable from one link. §6's "on that particular interface" means
  the responder's interface. A device bridging several ports or radios
  under one address and sending once per port puts several byte-identical
  copies on our link with the same source IP and MAC; each port may be
  compliant. From our side this is indistinguishable from a stack that
  simply sends everything twice. Devices with separate addresses per
  interface are already told apart by source address.
- The reference implementation is lenient too. Apple's mDNSResponder
  applies its one-second check to answers only; "additional records are
  an optimization anyway" and go out with any answer. #568 followed that,
  but per-record judgement still flagged the patterns above.

§6 gives the rule's purpose: "To protect the network against excessive
packet flooding due to software bugs or malicious attack". The one real
problem observed was a flood: Home Assistant's multicast add-on asked
`fritz-box._igd2._tcp.local` SRV every 250 ms for minutes and a FRITZ!Box
repeater answered every one (`query-rate-limit` caught the querier).
Short bursts flood nothing, yet they made up every response-side finding
and buried the one case that matters.

## Decision

Replace `multicast-rate-limit` with `multicast-storm`: one finding per
responder whose multicast responses keep coming, each within a second of
the previous one, for at least 10 s, regardless of what they carry. It
judges the rule by its stated purpose (flooding) instead of its
per-record wording, which a single link cannot apply reliably.

A PoC on the captures above: 0 findings on every capture (was 53, 146,
75 on the D-Link captures); a synthetic Home Assistant-style storm (an
answer every 250 ms for 20 s) and a storm of a different record in every
packet are each flagged once.

Supersedes the rate parts of #442, #567 and #568 and the rate side of
#479.

## Consequences

- Healthy home networks show no rate warnings; a responder that floods
  the link stands out.
- `AnomalyKind::MulticastRateLimit` becomes `AnomalyKind::MulticastStorm`
  (`multicast-storm`); `--no-multicast-storm` replaces
  `--no-multicast-rate-limit` with no alias.
- The per-record round, burst and section machinery is removed from
  `rate.rs`; only the storm rule, `query-rate-limit` and
  `known-answer-ignored` remain.
- No capture holds a storm; all snapshots lose their per-record rows.
