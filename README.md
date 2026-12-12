# mex

[![Scc Count Badge](https://sloc.xyz/github/hrzlgnm/mex)](https://github.com/hrzlgnm/mex)
![GitHub Downloads (all assets, all releases)](https://img.shields.io/github/downloads/hrzlgnm/mex/total)
[![GitHub Downloads (all assets, latest release)](https://img.shields.io/github/downloads/hrzlgnm/mex/latest/total)](https://github.com/hrzlgnm/mex/releases/latest)
[![GitHub Release](https://img.shields.io/github/v/release/hrzlgnm/mex)](https://github.com/hrzlgnm/mex/releases/latest)
[![GitHub Release Date](https://img.shields.io/github/release-date/hrzlgnm/mex)](https://github.com/hrzlgnm/mex/releases/latest)
[![AUR Version](https://img.shields.io/aur/version/mex)](https://aur.archlinux.org/packages/mex)
[![License: MIT](https://img.shields.io/github/license/hrzlgnm/mex)](https://github.com/hrzlgnm/mex/blob/main/LICENSE)
[![Build Status](https://img.shields.io/github/actions/workflow/status/hrzlgnm/mex/ci.yml)](https://github.com/hrzlgnm/mex/actions)
[![Test Coverage](https://codecov.io/gh/hrzlgnm/mex/branch/main/graph/badge.svg)](https://codecov.io/gh/hrzlgnm/mex)

<p align="center">
  <img src="packaging/linux/mex.svg" width="128" height="128" alt="mex icon">
</p>

Terminal UI to browse and debug mDNS/DNS-SD on the local link — live
services, records, queries, and raw packets. It also replays a saved
pcap capture through the same analysis, offline
([`--capture`](#replaying-a-capture)).

Built with Rust ([ratatui](https://ratatui.rs/), [crossterm](https://github.com/crossterm-rs/crossterm),
[simple-dns](https://github.com/balliegojr/simple-dns)). Listens
passively on UDP port 5353 (IPv4 + IPv6 multicast) and also sends the
standard DNS-SD queries (Service Type Enumeration, browsing,
SRV/TXT); addresses are harvested from additionals, announcements and
overheard answers, and refreshed as held rows.

## Contents

- [Install](#install)
- [Usage](#usage)
  - [Replaying a capture](#replaying-a-capture)
  - [State dumps](#state-dumps)
- [Layout](#layout)
  - [Device names](#device-names)
  - [Mouse](#mouse)
- [Keys](#keys)
  - [Quick filter](#quick-filter)
- [Anomalies](#anomalies)
- [Build & run](#build--run)
- [Known limitations](#known-limitations)

## Install

Prebuilt binaries are attached to
[GitHub releases](https://github.com/hrzlgnm/mex/releases): Linux
binaries (x86_64 glibc + musl static) and macOS DMGs (Apple Silicon +
Intel). On Arch Linux, install from the
[AUR](https://aur.archlinux.org/packages/mex) instead:

```sh
yay -S mex
```

On macOS, install via [Homebrew](https://brew.sh/):

```sh
brew tap hrzlgnm/tap
brew install --cask mex
```

Or directly without tapping:

```sh
brew install --cask hrzlgnm/tap/mex
```

## Usage

```sh
mex [OPTIONS]

Options:
      --passive            Listen only: never transmit queries, just observe announcements
  -i, --interfaces <IFACES>  Network interfaces to use for mDNS discovery (e.g., br0, eth0)
      --capture <PATH>     Replay a classic pcap capture (`-` for stdin) instead of
                           listening live; implies --passive
      --replay-speed <FACTOR>
                           Capture replay pacing: 1 real time (default), 2 twice as
                           fast, 0 all at once
      --replay-anchor <PACKET>
                           Packet --replay-speed 0 stamps now: last (default) or first
      --capture-iface <NAME>
                           Interface name replayed packets carry (default: capture,
                           or capture<index> for Linux cooked v2)
      --dump-state <PATH>  After replaying the capture, write the state dump to PATH
                           (`-` for stdout) and exit
      --log-file <PATH>    Override the default log file (state-dir mex.log on Linux,
                           ~/Library/Logs/mex on macOS, %LOCALAPPDATA%\mex\logs on Windows).
                           Appended; rotated past 5 MiB with 3 backups kept. Without it,
                           both modes log to the default file; headless mode additionally
                           logs warnings to stderr.
      --log-level <LEVEL>  Minimum log level recorded by every active sink
                           (off, error, warn, info, debug, trace). Default: split
                           defaults (file info, stderr warn).
  -h, --help               Print help
  -V, --version            Print version

Findings:
      --no-findings        Don't report any finding
      --min-severity <SEVERITY>
                           Hide findings below this severity (info, warning,
                           error) [default: info]
      --no-<KIND>          Don't report findings of KIND, one flag per finding
                           kind (e.g. --no-multicast-storm, --no-ttl-low)
```

`--help` lists every `--no-<kind>` flag; the block above abridges them.

With `--passive`, mex transmits nothing: no startup QU batch, no continuous
queries, no cache maintenance — the view shows recently heard traffic
decaying by TTL instead of actively maintained state.

Every finding kind is reported by default. `--no-<kind>`, named by the
kind's identifier from the [anomalies table](#anomalies) (`--no-ttl-low`,
`--no-multicast-storm`, ...), keeps that kind out of every pane and
dump; repeat it to hide several. Only what is reported changes: queries,
the cache and the packet and cache diagnostics stay the same; the
Diagnostics overlay's Anomalies summary and the dump's anomaly totals
leave hidden kinds out.

`--min-severity warning` hides info findings, and `--min-severity error`
hides warnings too, judged by each finding's own severity: a kind that
can be info or warning keeps its warnings. It hides findings the way
`--no-<kind>` does, and the two combine.

`--no-findings` turns every finding off and skips the analyzer
entirely, so mex is a plain mDNS/DNS-SD browser that costs no analysis
per frame (handy on a Raspberry Pi or a router). No badges, no finding
rows, no `(unattributed)` entry; the Diagnostics overlay's Anomalies
summary reads `off (F or --no-findings)`, and a state dump keeps its anomaly
list and totals, empty and zero. Browsing, querying, the cache,
sightings, the packet log and the hex pane are unchanged, and it
combines with `--capture … --dump-state` for a dump of a capture's
services and records without analysis. In the TUI, `F` (Shift+f)
turns every finding off or back on at any time, whatever mex started
with.

With `-i/--interfaces`, mex joins, queries, and ingests only the named
interfaces (repeatable and comma-separated: `-i br0,eth0`). Unknown names abort
at startup with the available list; an explicit selection overrides the
default loopback/container skip. Without the flag, every usable interface
is used as before.

### Replaying a capture

`--capture <PATH>` replays a saved capture through the same analysis as
live traffic, instead of opening sockets: services, records, questions,
findings and diagnostics read as they would have live. It implies
`--passive` and refuses `-i`. Only classic pcap is read; Wireshark saves
pcapng by default, so convert first (`editcap -F pcap in.pcapng out.pcap`,
or *Save As* "Wireshark/tcpdump - pcap"). Ethernet (VLAN tags skipped),
raw IP, BSD loopback and Linux cooked v1/v2 captures work; only UDP
datagrams to port 5353 are replayed, everything else is counted as
skipped, and undecodable mDNS datagrams as malformed.

```sh
dumpcap -i eth0 -f "udp port 5353" -F pcap -w lan.pcap   # record
mex --capture lan.pcap                                    # inspect in the TUI
mex --capture lan.pcap --replay-speed 0 --dump-state -    # JSON on stdout
```

At the default `--replay-speed 1` each packet arrives at its original
offset from the earliest, so TTLs age and rate windows run as captured;
`2` halves the offsets. `0` delivers the whole capture at once, shifted so
the last packet arrives now and earlier ones keep their age; with
`--replay-anchor first` the earliest packet arrives now instead and later
ones keep their offsets ahead of it, reading as age 0 until the clock
reaches them, so the capture's timeline plays out from its start. A capture
holds no interface metadata, so rows carry the interface `capture`
(`capture<index>` for a Linux cooked v2 capture, which names it), or the
name given with `--capture-iface`. `--dump-state` waits until every
packet was ingested, writes the dump (with a `capture` section: source,
speed, link type, packet counts and capture time span), prints the replay
summary to stderr and exits. Without it, the replay runs in the TUI (the
diagnostics overlay gets a Capture section); headless (stdin not a
terminal, as with `--capture -`), mex exits at the end of the capture.

A replay is as faithful as a capture can be, not more: it has no notion
of the capturing host, so that host's own queries read as another
querier's, and unicast replies are not checked against local subnets
(RFC 6762 §11) as live ones are. IP fragments are not reassembled: a
first fragment sent to 5353 counts as malformed. At a speed other than 0 or
1, record ages scale with it while TTLs do not, so expiry and cache maintenance
timing read as at that speed. Every speed reads the whole capture before
replaying it and holds its mDNS datagrams (not the rest of its traffic)
in memory, so packets arrive in capture-time order even from a merged
capture that lists a newer packet first; a paced replay starts once the
file is read. A capture on stdin replays once the pipe closes, so mex is
no viewer for a live `tcpdump -w -` stream: listen live instead. A replay that a read error stops early keeps what it replayed, and
mex exits with an error (after writing the dump, with `--dump-state`).

### State dumps

A state dump is a JSON snapshot of mex's state, for bug reports and
debugging; the format is experimental. `Ctrl+J` writes one to
`<timestamp>-mex-<version>.json` in the current directory (not while an
overlay is open); `--dump-state` writes one after a capture replay (see
above). Its `records` section lists the raw record cache by store
(`ptr`, `subtypes`, `instances`, `hosts`) and owner, expired and goodbye
rows included, whatever the panes show.

Redaction is heuristic, so review a dump before sharing it. TXT values
that look like tokens or public URLs become `key=*REDACTED*`, and public
IPv6 addresses, in record data, source addresses, finding messages and the
address book, keep only their first and last hextet
(`2003:*REDACTED*:7927`). Everything else stays: hostnames, host-only
devices, CNAME/NS targets, IPv4, link-local and unique-local addresses.

## Layout

- **Left — Hosts.** Collapsible tree grouped by hostname (`printer`,
  `.local` stripped as redundant, hostname in *italic* as app-side
  grouping, not a wire record);
  each header shows `(service count) · primary address (+extra)` — e.g.
  `printer (2) · 192.168.1.10 (+1)` — with `(+N)` only when more
  than one live address is known. Each row shows `instance [short
  type:port]` (`http.tcp` is short for `_http._tcp.local`, e.g.
  `My Printer [http.tcp:9100]`) with the state dot
  up front: `●` live, `○` gone. mex forgets nothing it has seen during a
  session: a service whose records all lapsed or said goodbye stays
  listed as gone, with its last-known records, after the live ones of
  its host, and a host with nothing live left is marked with a dim `○`
  before its name (`▾ ○ printer (1)`) and listed after the live hosts.
  Gone entries are never queried; one comes back to life in place when
  the device announces itself again or answers a browse. When one of
  this host's interfaces goes away, every record heard on it expires at
  the next interface refresh (within 10 s), so a device heard only there
  goes gone; when it comes back, enumeration and browsing start over on
  it. `Up`/`Down` skips open headers (collapsed ones stay
  selectable), the selection is inverted, and the pane title always names
  the selected row's host.
- **Right top — Answers.** For the selected service: derived rows
  (`srvc`, `subt`, in *italic* as constructed summaries, not wire
  records), then one row per observed raw record
  (one row per source and ingress interface, sorted by type then source) with
  remaining TTL (heat-colored by cache maintenance (RFC 6762 §5.2): yellow
  once past 80% elapsed (the cache maintenance window), red past ~95% or
  expired), flush bit,
  source, and rdata. A row whose owner the pane header doesn't name (a
  subtype PTR, another SRV target's address, a reverse-mapping PTR by
  the address it maps) leads its rdata with an owner tag and a dark grey
  `›`, `_printer › …`. A tag longer than 32 cells (or half a narrow rdata column) ends in `…`. Multi-pair TXT records
  expand into unlabeled child rows. Records announced by this host are
  highlighted; goodbye (TTL 0) records show `bye` (dimmed, dark gray: a clean
  withdrawal), records their responder replaced with a newer cache-flush
  record `old` (dimmed too), records flushed because other hosts' queries for
  them went unanswered `poof` (red, [RFC 6762 §10.5](https://www.rfc-editor.org/rfc/rfc6762#section-10.5)),
  and expired ones `exp` (red) in TTL. Only the mDNS
  answer types A, AAAA, NS, CNAME, PTR, TXT, SRV, NSEC and HINFO become
  rows; see [Out-of-scope types](#out-of-scope-types). An address family
  the service's own responder denies with an NSEC (e.g. an IPv4-only
  service on a host that also has IPv6) shows no rows on that service;
  sibling services and the host header keep it.
- **Right middle — Questions.** Recently observed queries asking for this
  service, newest first, with per-query age instead of TTL. A row
  stays while its querier asked within the last 75 minutes (the long
  mDNS TTL), so steady queriers keep theirs; up to 100 per list.
  Only questions for A, AAAA, NS, CNAME, PTR, TXT, SRV, HINFO and ANY
  become rows.
  Questions from this host are highlighted like local records.
  Queriers asking from an ephemeral port ([RFC 6762 §5.1](https://www.rfc-editor.org/rfc/rfc6762#section-5.1)) are tagged
  `(one-shot)`: stub resolvers, not full continuous queriers.
  On mex's own (`self`) rows, LAST is mex's latest query event (`transmitted`,
  `manual`, `suppressed` by a duplicate question, RFC 6762 §7.3). When
  mex asks next, and which schedule asks, lives in the scheduler
  overlay (`s`).

  When Answers or Questions hold more rows than fit, the top border
  reads `↑ N more` for rows scrolled off above and the bottom border
  `↓ N more` for rows below, where the border has room (the pane title
  comes first).
- **Right bottom — Hex.** Wire bytes of the selected record or question
  packet, falling back to the service's latest packet. `Tab` focuses it
  for scrolling.

### Device names

A source address is named after the device that announces it:
`192.168.178.109:5353 (FritzBoxRepeater)`. The name comes from a live
A/AAAA record carrying that address (an announcement from the address
itself wins over one from another address), shortened to its first
label. An IPv6 link-local source that no record names exactly is
matched by its interface ID against the device's global/ULA AAAA and
marked inferred (`(~fritz)`). Unannounced addresses stay bare.

Querier sources (Questions) and the source a block or `(unattributed)`
finding row shows are always named; answer-row sources (Answers) only
when the responder is not the service's own host. Dumps carry every candidate name (`source_names`,
`source_name_inferred`). The address-book overlay (`a`, see
[Keys](#keys)) lists what the device book knows.

### Mouse

Drag the shared pane borders to resize Hosts vs detail and
Answers / Questions / Hex (the seam lights up, and terminals that
support the OSC 22 pointer shape, such as kitty, foot, ghostty, WezTerm
and xterm, show a resize pointer there). A drag ends when the terminal
loses focus, in terminals that report it. Click a row to
focus its pane and move the cursor there; clicking a host header
folds it. While mouse input is captured, use Shift+drag to select
text in most terminals.

## Keys

| Key | Action |
| --- | ------ |
| `?` | help overlay: every key, by where it applies (also in passive/capture mode) |
| `Tab` / `Shift+Tab` | switch pane (Hosts → Answers → Questions → Hex; not while an overlay is open) |
| `Up` / `Down`, `j` / `k` | move within the focused pane (scroll Hex when focused) |
| `h` / `l`, `←` / `→` | jump between host groups |
| `H` / `L` | first / last host group |
| `Home` / `End` | first / last row of the focused pane (top / bottom of Hex) |
| `PageUp` / `PageDown`, `b` / `f`, `Space` | page (viewport scroll in Hex) |
| `Enter` | fold / unfold host (Hosts) or TXT record (Answers) |
| `+` / `-` | fold / unfold host (Hosts) |
| `r` | send the `self` question under the cursor now (Questions; at most once per second per question, never in passive mode) |
| `*` | collapse all host groups / unfold all |
| `/` | [quick filter](#quick-filter) for the Hosts pane, or the open overlay (`Enter` keeps it, `Esc` clears it) |
| `n` | clear the Hosts filter (in an overlay, its own filter) |
| `F` | turn every finding off / back on (like `--no-findings`; `f` pages) |
| `Ctrl+↑/↓`, `Ctrl+k`, `Shift+↑/↓`, `J` / `K` | scroll Answers viewport freely (Hex viewport when Hex focused) |
| `Ctrl+J` | write a [state dump](#state-dumps) |
| `d` | diagnostics overlay (traffic, discovery, queries, interfaces, process) |
| `a` | address-book overlay: what the device book knows about each source address (also in passive/capture mode) |
| `s` | scheduler overlay: every interest and the schedule that asks it (does nothing in passive/capture mode) |
| `q` / `Esc` / `Ctrl+C` | quit (`Esc` closes an open overlay first) |
| `Ctrl+Z` (unix) | suspend to shell (`fg` resumes) |
| mouse drag on pane borders | resize panes |
| mouse click | focus pane + move cursor (host header folds) |
| mouse wheel | move cursor one row / scroll one line (pane under the pointer; overlay when open) |
| horizontal mouse wheel | pan the open overlay |

The header shows live status plus `[q] quit` and `[?] help`; `?` lists
every other key. In the diagnostics, address-book, scheduler and help
overlays, `j`/`k`, paging keys and `Home`/`End` scroll instead,
`h`/`l` and `←`/`→` pan long cells (`Ctrl` ten characters, `0` back to
the start), and `Tab`/`Enter` do nothing.

### Quick filter

`/` narrows the Hosts pane as you type. Every space-separated term must
match some field of a row: instance, type, subtype (label or full name,
so `sub` finds every service that has one), host, port, TXT or address.
Every row also matches the findings its badge counts by kind, severity (`error`, `warning`, `info`), message, RFC and record. The
`[enum]` row matches its name and the types it lists, `(unattributed)` its
findings' text and the devices behind them. ASCII case is ignored. Terms
match as written; only when no row matches that way do terms longer than
three characters match their characters in order with gaps allowed, and
the header marks the query `(loose)`. A matching host header keeps its
whole group. The filter only changes what's shown, never what mex sends
or reports.

In an overlay, `/` filters that overlay with its own query, kept while
it's closed. A section whose title matches stays whole, and the
scheduler matches each interest's type, name, timer word and
interfaces.

## Anomalies

mex checks the traffic it sees against the mDNS and DNS-SD RFCs and
reports each deviation as a finding with a severity:

- **error**: a definite RFC violation, e.g. a shared record with the
  cache-flush bit set.
- **warning**: a likely problem, or a violation mex can't fully confirm,
  e.g. a subtype listed in service enumeration.
- **info**: a SHOULD-level deviation or an observation, e.g. an
  enumeration PTR announced with a 120 s TTL instead of 4500 s.

Findings sit next to what they're about:

- A record's findings sit under its Answers row, and the row shows the
  icon of its worst finding. A record heard from several sources carries
  them on each source's row.
- Findings about a whole service sit in a `service` block at the top of
  the Answers pane (`enumeration` on the enumeration entry). Findings
  about its host sit under the matching record row, or in a
  `host <name>` block when no row carries them, on every service of that
  host.
- Findings with no owner go under `(unattributed)` in the Hosts pane.
- Hosts-pane entries with findings carry a `[<worst icon> N]` badge, and the Answers
  and Questions titles add `· <worst icon> N`.
- The cursor skips finding rows.

A finding row names its kind and what it's about, then the message and
the cited RFC with its requirement level. The requirement is left out
when the cited text has no RFC 2119 keyword.
In a block or under `(unattributed)`, the row also shows the icon and the
source. The diagnostics overlay (`d`) shows the session's totals, and a
state dump lists every finding.

| Finding | Severity | Meaning |
| --- | --- | --- |
| `non-utf8-name` | warning | a record's name, or a name in its data such as an SRV target, with bytes that aren't valid UTF-8 ([RFC 6762 §16](https://www.rfc-editor.org/rfc/rfc6762#section-16), MUST NOT) |
| `type-format` | warning | malformed service type, subtype or enumerated type ([RFC 6763 §7](https://www.rfc-editor.org/rfc/rfc6763#section-7), MUST) |
| `enum-subtype` | warning | subtype listed in service enumeration instead of a base type ([RFC 6763 §9](https://www.rfc-editor.org/rfc/rfc6763#section-9)) |
| `conflicting-answers` | warning, or info for shared records outside mDNS domains | responders on one link announce different A or AAAA sets for the same hostname. On that link, one device on several transports or NICs counts as one responder ([RFC 6762 §9](https://www.rfc-editor.org/rfc/rfc6762#section-9)) |
| `unresolved-srv-target` | warning when NSEC denies both A and AAAA, else info | a live SRV target whose addresses mex couldn't resolve over mDNS. Not raised when the service's own NSEC denies both ([RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1)) |
| `shared-flush` | error | shared PTR with the cache-flush bit set ([RFC 6762 §10.2](https://www.rfc-editor.org/rfc/rfc6762#section-10.2), MUST NOT) |
| `no-flush` | warning in a response's Answer or Additional section, else info | unique SRV/TXT record without the cache-flush bit ([RFC 6762 §10.2](https://www.rfc-editor.org/rfc/rfc6762#section-10.2), MUST) |
| `unicast-style-response` | error, warning or info | response carrying a unicast DNS record: ANY is an error ([RFC 1035 §3.2.3](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.3)), SOA a warning, or info for a name outside mDNS domains such as a router's `fritz.box` unless it's in the Authority section ([RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1), [§12](https://www.rfc-editor.org/rfc/rfc6762#section-12)) |
| `unsupported-type` | warning | response carrying another out-of-scope record type, such as MX or an unknown `TYPEnn` ([RFC 6763 §12](https://www.rfc-editor.org/rfc/rfc6763#section-12)) |
| `nsec-inverted-bitmap` | info | instance NSEC listing the *missing* address types instead of the existing ones, as older python-zeroconf does. mex still honours it ([RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1)) |
| `unsupported-question` | info | question for an out-of-scope type. ANY questions are probes and stay quiet ([RFC 6762 §12](https://www.rfc-editor.org/rfc/rfc6762#section-12), [RFC 6763 §12](https://www.rfc-editor.org/rfc/rfc6763#section-12)) |
| `query-rate-limit` | warning | querier repeated a question on one link within a second. Probes and one-shot queriers are exempt ([RFC 6762 §5.2](https://www.rfc-editor.org/rfc/rfc6762#section-5.2), MUST) |
| `multicast-storm` | warning | responder sent multicast responses less than a second apart for at least 10 s ([RFC 6762 §6](https://www.rfc-editor.org/rfc/rfc6762#section-6), MUST NOT) |
| `query-aa-bit` | warning | query with the Authoritative Answer bit set ([RFC 6762 §18.4](https://www.rfc-editor.org/rfc/rfc6762#section-18.4), MUST) |
| `misplaced-known-answer` | warning | query carrying known answers in its Additional section instead of its Answer section, so responders answer anyway ([RFC 6762 §7.1](https://www.rfc-editor.org/rfc/rfc6762#section-7.1)) |
| `known-answer-ignored` | warning | responder multicast a record that every query on that link in the second before listed as a known answer ([RFC 6762 §7.1](https://www.rfc-editor.org/rfc/rfc6762#section-7.1), MUST NOT) |
| `ttl-low` / `ttl-high` | warning | TTL below 10 s or above 7200 s. Known answers, which carry the querier's remaining TTL, aren't checked ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10), SHOULD) |
| `ttl-mismatch` | info | enumeration PTR at 120 s or less instead of 4500 s ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10), SHOULD) |
| `ttl-unstable` | warning | same name and type announced with different original TTLs ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10)) |
| `srv-target` | warning when malformed, else info | SRV target malformed, outside mDNS, or `.` (service not available) ([RFC 2782](https://www.rfc-editor.org/rfc/rfc2782)) |
| `srv-priority-weight` | info | a service's only SRV with non-zero priority or weight ([RFC 6763 §5](https://www.rfc-editor.org/rfc/rfc6763#section-5), SHOULD) |
| `txt-oversize` | warning | TXT record over 1300 bytes ([RFC 6763 §6.2](https://www.rfc-editor.org/rfc/rfc6763#section-6.2), SHOULD NOT) |

### Out-of-scope types

mex decodes a fixed set of types:

- **Answers:** A, AAAA, NS, CNAME, PTR, TXT, SRV, NSEC and HINFO.
- **Questions:** A, AAAA, NS, CNAME, PTR, TXT, SRV, HINFO and ANY.

Every other type is out of scope, except EDNS0 OPT, which mex skips.
It's named by number only (`TYPE6` for SOA) and keeps only its length
(`rdlength=<n>`), so a malformed body can't break the rest of its
packet. It never becomes an Answers or Questions row, at most a
`unicast-style-response`, `unsupported-type` or `unsupported-question`
finding. The finding goes to the service or host whose name it was seen
for, or to `(unattributed)`, e.g. a router's `fritz.box.` SOA. Each
responder keeps its own, until the record's TTL runs out or a goodbye
clears it. mex keeps at most 256 such sightings and drops the least
recently seen first. Findings from known answers in a query are always
info.

### Not flagged

- A/AAAA records left out of PTR/SRV replies (`unresolved-srv-target`
  covers a live SRV target whose address lookups fail).
- A/AAAA records without the cache-flush bit, and TXT records at 120 s.
- Reverse-mapping PTRs (`*.in-addr.arpa`, `*.ip6.arpa`): they are unique
  records, so the shared-record rules don't apply.
- EDNS0 OPT pseudo-records.
- Messages with a non-zero OPCODE ([RFC 6762
  §18.3](https://www.rfc-editor.org/rfc/rfc6762#section-18.3)) and
  responses with a non-zero RCODE
  ([§18.11](https://www.rfc-editor.org/rfc/rfc6762#section-18.11)). mex
  ignores them: they stay in the packet log for the Hex pane but file no
  rows and raise no findings. The diagnostics overlay counts the ignored
  OPCODEs.

## Build & run

```sh
cargo build
./target/debug/mex
```

Requires no external commands — interface enumeration goes through the
`if-addrs` crate. No root needed. Without a TTY it runs headless and logs
to stderr.

### Test captures

`cargo test` also replays a few real mDNS captures from `tests/captures/`
and compares what mex reports with a stored snapshot, so changes to the
analysis show up as a diff. After an intended change, rewrite them with
`UPDATE_SNAPSHOTS=1 cargo test capture_snapshots`.

The captures are third-party test data, trimmed to mDNS traffic:

- [Zeek](https://github.com/zeek/zeek) test traces, under Zeek's
  BSD-style license;
- device-setup captures from the
  [IoT Sentinel](https://github.com/andypitcher/IoT_Sentinel) dataset,
  under the MIT license.

[`tests/captures/README.md`](tests/captures/README.md) lists each file's
upstream path and commit, what it exercises, and how it was trimmed. The
license texts are in [`tests/captures/licenses/`](tests/captures/licenses/).
mex's own MIT license covers the code, not this test data.

## Known limitations

**Subtypes of quiet publishers can remain hidden.** DNS-SD has no query
that enumerates a service type's subtypes, so mex learns a subtype (e.g.
`_printer._sub._http._tcp`) only from traffic: the publisher's
announcement, another client's subtype query or response, or a service
enumeration that lists it (non-standard, flagged as `enum-subtype`).

Start mex before the publisher, or trigger subtype traffic. Once seen,
the subtype gets cache maintenance like any other record.

## Verifying releases

The source tarball AUR builds from is signed with the project's GPG key.
Import the public key from `packaging/gpg/hrzlgnm-release.asc`
(fingerprint `030E86C19549819CB9BA36B8A97DB931AA7EFF13`) and verify:

```sh
gpg --import packaging/gpg/hrzlgnm-release.asc

# source archive and its detached signature from release v<version>
curl -LO https://github.com/hrzlgnm/mex/archive/refs/tags/v<version>.tar.gz
curl -LO https://github.com/hrzlgnm/mex/releases/download/v<version>/v<version>.tar.gz.asc
gpg --verify v<version>.tar.gz.asc v<version>.tar.gz
```

Built binaries and packages have build attestations instead of GPG
signatures. Source archives have SHA-256 checksum files. The source ZIP
and compressed SBOM downloads do not have build attestations.

AUR packages set `validpgpkeys` and verify the upstream signature
automatically via `makepkg --verifysource`.
