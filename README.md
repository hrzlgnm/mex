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
- [Layout](#layout)
  - [Device names](#device-names)
  - [Mouse](#mouse)
- [Keys](#keys)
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
  source, and rdata. Multi-pair TXT records
  expand into unlabeled child rows. Records announced by this host are
  highlighted; goodbye (TTL 0) records show `bye` (dimmed, dark gray: a clean
  withdrawal) and expired ones `exp` (red) in TTL. Only the mDNS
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
Answers / Questions / Hex (the seam lights up). Click a row to
focus its pane and move the cursor there; clicking a host header
folds it. While mouse input is captured, use Shift+drag to select
text in most terminals.

## Keys

| Key | Action |
| --- | ------ |
| `?` | help overlay: every key below, grouped by where it applies (global, each pane, the overlays, the mouse); scrolls and pans like the other overlays, and works in passive/capture mode too |
| `Tab` / `Shift+Tab` | switch pane (Hosts → Answers → Questions → Hex; not while an overlay is open) |
| `Up` / `Down`, `j` / `k` | move within the focused pane (scroll Hex when focused) |
| `h` / `l`, `←` / `→` | jump between host groups |
| `H` / `L` | first / last host group |
| `Home` / `End` | first / last row of the focused pane (top / bottom of Hex) |
| `PageUp` / `PageDown`, `b` / `f`, `Space` | page (viewport scroll in Hex) |
| `Enter` | fold / unfold host (Hosts) or TXT record (Answers) |
| `+` / `-` | fold / unfold host (Hosts) |
| `r` | send the `self` question under the cursor now (Questions; its LAST then reads `manual`; QM, at most once per second per question, never in passive mode) |
| `*` | collapse all host groups / unfold all |
| `/` | quick filter for the Hosts pane (from any pane): narrows the list as you type, `Enter` keeps the filter, `Esc` clears it, `Backspace` deletes; every whitespace-separated term must match one field of a row (instance, type, subtype, host, port, TXT, address; for the `(unattributed)` row, its findings' text), ASCII case ignored: a term of up to three characters as a contiguous run, a longer one with its characters in order; a host header that matches keeps its whole group, otherwise only its matching rows show, and the header counts what it lists; while editing, every other unmodified character (`q`, `?`, `d`, …) is text, `Ctrl+C` still quits and `Ctrl+Z` suspends, with any other modifier too, and other keys and `Ctrl` or `Alt` chords do nothing (`Ctrl`+`Alt` together is AltGr, so its characters are text); the header shows the query as its last item, black on yellow while editing and bold yellow once applied; presentation only, so nothing mex sends, caches or reports changes |
| `n` | clear the Hosts filter (in an overlay, its own filter) |
| `F` | turn every finding off / back on (like `--no-findings`; `f` pages) |
| `Ctrl+↑/↓`, `Ctrl+k`, `Shift+↑/↓`, `J` / `K` | scroll Answers viewport freely (Hex viewport when Hex focused) |
| `Ctrl+J` | dump mex state to JSON, `<timestamp>-mex-<version>.json` (experimental; redaction is heuristic, review before sharing; does nothing while an overlay is open); its `records` section lists the raw record cache by store (`ptr`, `subtypes`, `instances`, `hosts`) and owner, expired and goodbye rows included, whatever the panes show; it is the unfiltered cache (hostnames, host-only devices, CNAME/NS targets included; only TXT values and public IPv6 literals are redacted, as elsewhere), so review it before sharing |
| `d` | diagnostics overlay (traffic, discovery, queries, interfaces, process) |
| `a` | address-book overlay: what the device book knows, one section per announced address and ingress interface (`address @iface[index] (names) · ttl Ns`), each owner name ranked (own announcement first, then Hosts-pane group key, `.local`, alphabetical) with its announcing source (`ip@iface`, `ip%iface` for a link-local IPv6 source) and ranking basis; a global/ULA IPv6 entry marks a link-local source heard sending on the same link with the same interface ID (`~fe80::…`), for as long as mex holds something that source sent (a cached record, a retained packet, or one of its in-scope questions): a correlation only, since a source with an exact entry of its own still resolves to that entry first, and an address heard on several links lists the others (`also wlan0`) so a bare label's cross-interface fallback is visible; the title names the usable interfaces and the row count, an empty book says `No addresses yet`; `j/k`, paging, `Home`/`End` scroll and `h/l` pans, and it works in passive/capture mode too (the book is traffic-derived) |
| `s` | scheduler overlay: every interest mex holds with the schedule that asks it, grouped into one section per timer word (`continuous`, `paused`, `cache refresh`, `expired`; interests never scheduled stay out, and a continuous interest a transmit hold stops reads `paused`, not `expired`), each header carrying its row count (`continuous (4)`, the Hosts pane's group-header notation) — rows show next-due age, missed cache-refresh count (`n/4`; the record expires after four misses), and the interfaces the next send asks, spelled out (the whole usable set when it asks everywhere; a QU send marked on its own interface); the title names the usable interfaces (`on eth0,wlan0`), the transmit hold, and the visible-line range whenever the list scrolls, and offers only the hints it can honour (`j/k ↕` when it scrolls, `h/l ↔` when a cell clips; the pan walks the question names first, then the third-width-capped interfaces list, so a docker host's many bridges stay reachable); does nothing in passive/capture mode, where nothing is ever scheduled |
| `q` / `Esc` / `Ctrl+C` | quit (`Esc`, or the open overlay's own `d` / `a` / `s` / `?`, closes the overlay first; `s` does nothing in passive/capture mode, so there `a` or `Esc` closes the address book) |
| `Ctrl+Z` (unix) | suspend to shell (`fg` resumes) |
| mouse drag on pane borders | resize panes |
| mouse click | focus pane + move cursor (host header folds) |
| mouse wheel | move cursor one row / scroll one line (focused pane; overlay when open) |
| horizontal mouse wheel | pan the open overlay |

The header shows live status plus `[q] quit` and `[?] help`; `?` lists
every other key. In the diagnostics, address-book, scheduler and help
overlays, `j`/`k`, paging keys and `Home`/`End` scroll instead,
`h`/`l` and `←`/`→` pan long cells (`Ctrl` ten characters, `0` back to
the start), and `Tab`/`Enter` do nothing. `/` filters the open overlay
with its own query, kept while it is closed and independent of the
Hosts filter (`n` clears it): a diagnostics section, address-book entry
or help section whose title matches stays whole, otherwise only its
matching rows show and a section with none drops out; the scheduler
matches each interest's type, name, timer word and interfaces, and its
section counts follow. A query that matches nothing shows `No matches`.

## Anomalies

mex continuously checks observed traffic against the mDNS/DNS-SD RFCs
and surfaces each deviation as an anomaly with a severity:

- **error** — a definite RFC violation in confirmed packet context
  (e.g. a shared record with the cache-flush bit set, an ANY record in
  a response).
- **warning** — a likely misconfiguration (e.g. a `.local` service with
  no address records, a subtype listed in service enumeration, an SOA
  sent as a unicast-style negative answer).
- **info** — a SHOULD-level deviation or an observation (e.g. a PTR
  re-announced with a 120 s TTL instead of the recommended 4500 s, a
  unique record missing its cache-flush bit, an SRV target outside
  `.local`, a question for SOA).

Findings sit next to their owner:

- A record's findings follow its Answers row as child rows (before any
  TXT pairs, never folded by `Enter`); the row itself carries the level
  icon of its worst finding, severity-colored, on the TTL cell for TTL
  kinds and on the type cell otherwise. Goodbye and expired rows carry
  neither. A record announced from several sources (IPv4 and IPv6, or
  several interfaces) carries its findings on each source's row.
- Findings about the service as a whole sit in a `service` block at the
  top of the Answers pane (an `enumeration` block on the enumeration
  entry); findings owned by the service's host sit in a `host <name>`
  block, on every service of that host.
- Findings with no owner (no service, host or enumeration entry matches)
  are listed under an `(unattributed)` Hosts-pane entry, grouped by
  name, shown only while such findings exist.
- The cursor skips finding rows and blocks.
- Hosts-pane instances and `[enum]` carry a `[<worst icon> N]` badge
  counting every finding, info included; host headers and
  `(unattributed)` carry one for their own findings, counted once.
- The Answers and Questions pane titles append `· <worst icon> N` for
  the findings they show.

A finding row reads `<kind> <record>: <message> (<rfc>, <requirement>)`
— the requirement is omitted when the cited text has no RFC 2119 keyword,
the level icon carries the severity (no severity word), and
enumeration-row findings omit their constant scope. Under its record or
question, a finding row starts in the second column (TTL / LAST) and
repeats neither the source nor the icon: the parent row shows both. In
`service` / `host` blocks and the `(unattributed)` view, where no parent
row names the responder, it shows `<icon>` and the announcer/querier
(with its device name) in the source column. The diagnostics overlay
(`d`) shows only a session-wide summary (`N error · N warning · N info`);
`Ctrl+J` state dumps include the full list. A question that asks for a
name shared by several services (e.g. an SRV target) shows on each of
their panes, but the summary and the dump count it once
(`also_services`).

Omitting A/AAAA records from PTR/SRV replies is not flagged.
`unresolved-srv-target` reports outcomes of transmitted address queries for live
SRV targets on each mDNS interface (warning when NSEC denies both A and AAAA,
info for inconclusive lookups).

| Finding | Meaning |
| --- | --- |
| `type-format` (warning) | malformed service type, subtype, or enumerated type ([RFC 6763 §7](https://www.rfc-editor.org/rfc/rfc6763#section-7), MUST) |
| `enum-subtype` (warning) | subtype listed in service enumeration instead of a base type ([RFC 6763 §9](https://www.rfc-editor.org/rfc/rfc6763#section-9)) |
| `conflicting-answers` (warning: cache-flush bit or mDNS domain, info: shared records elsewhere) | responders on one link announce different live A or AAAA sets for a hostname a service points at; sources with identical sets count as one responder (one device on several transports), as do sources answering from an address the hostname announces on that link (one host with several NICs, answering per interface: [RFC 6762 §6.2](https://www.rfc-editor.org/rfc/rfc6762#section-6.2), [§14](https://www.rfc-editor.org/rfc/rfc6762#section-14)), and each group is named after its device; owned by the host ([RFC 6762 §9](https://www.rfc-editor.org/rfc/rfc6762#section-9)) |
| `shared-flush` (error) | shared PTR record with the cache-flush bit set ([RFC 6762 §10.2](https://www.rfc-editor.org/rfc/rfc6762#section-10.2), MUST NOT) |
| `no-flush` (warning when confirmed, else info) | unique SRV/TXT record missing the cache-flush bit ([RFC 6762 §10.2](https://www.rfc-editor.org/rfc/rfc6762#section-10.2), MUST when confirmed); confirmed in the answer or additional section of any response mex receives, including unicast replies, since mex only listens on port 5353 and so never gets legacy unicast responses ([RFC 6762 §6.7](https://www.rfc-editor.org/rfc/rfc6762#section-6.7)) |
| `unicast-style-response` (error, warning or info) | an mDNS response carrying unicast DNS-style records, one finding per record, naming its section: ANY is error (a query type, never a record type, [RFC 1035 §3.2.3](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.3)); SOA in the Authority section is a warning (a unicast-style negative answer, where mDNS uses NSEC, [RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1)); other SOA is a warning for names in mDNS domains (`.local` and the link-local reverse zones; mDNS zones have none, [RFC 6762 §12](https://www.rfc-editor.org/rfc/rfc6762#section-12)) and info for names outside them, such as a router's `fritz.box` zone ([RFC 6762 §3](https://www.rfc-editor.org/rfc/rfc6762#section-3)); known answers are always info. State dumps add `section` and, when a question for the same name was seen up to 1 s before, `in_response_to` (`name TYPE`) and `in_response_to_own` (whether this mex instance asked) |
| `unsupported-type` (warning; known answers info) | an mDNS response carrying any other out-of-scope record type (MX, unknown `TYPEnn`, …); DNS-SD over mDNS uses only the in-scope types ([RFC 6763 §12](https://www.rfc-editor.org/rfc/rfc6763#section-12)); state dumps add `section` and `in_response_to` like `unicast-style-response` |
| `nsec-inverted-bitmap` (info) | an NSEC owned by a service instance whose bitmap lists only the *missing* address types (older python-zeroconf); RFC 6762 §6.1 has the bitmap list the types that exist ([RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1)); mex still honours it as an address denial |
| `unsupported-question` (info) | multicast question for an out-of-scope type: SOA never exists in mDNS ([RFC 6762 §12](https://www.rfc-editor.org/rfc/rfc6762#section-12)), others are outside mDNS scope ([RFC 6763 §12](https://www.rfc-editor.org/rfc/rfc6763#section-12)); asking is compliant, since [RFC 6762 §3](https://www.rfc-editor.org/rfc/rfc6762#section-3) requires `.local` queries on multicast; ANY questions are ownership probes and stay quiet; ephemeral-port queriers are tagged one-shot |
| `query-rate-limit` (warning) | a querier on port 5353 asked the same question on one link again less than a second later, within the retained packets; the message gives the count and the shortest gap ([RFC 6762 §5.2](https://www.rfc-editor.org/rfc/rfc6762#section-5.2), MUST: at least 1 s, then doubling; only the 1 s floor is checked); probes and one-shot queriers stay quiet. A question for a name no service here names yet (a storm for some other device's host) goes on `(unattributed)` until a service claims it |
| `multicast-storm` (warning) | a responder flooding the link with multicast responses: its responses keep coming, each within a second of the previous one, for at least 10 s, regardless of what they carry ([RFC 6762 §6](https://www.rfc-editor.org/rfc/rfc6762#section-6), MUST NOT). It judges §6 by its stated purpose (protecting the network against flooding) rather than its per-record wording, which a single link cannot apply reliably: a bridge sending once per port looks like repeats, and short bursts that stop (mesh repeaters, stacks answering twice) flood nothing yet made up every per-record finding. Every response packet to the multicast group that carries at least one record counts, one per packet (probe answers, goodbyes and additional-only packets included; unicast replies and empty/OPT-only packets left out). One finding per responder on its host header (or `(unattributed)`); the message gives how many responses in how long, at what rate and with what shortest gap, and names the question that triggered most of the run when one did |
| `query-aa-bit` (warning) | a querier set the Authoritative Answer bit in a query, within the retained packets; the message gives how many of that question's queries carried it ([RFC 6762 §18.4](https://www.rfc-editor.org/rfc/rfc6762#section-18.4), MUST be zero in queries; receivers ignore it). Probes and one-shot queriers are held to it too; responses never raise it |
| `misplaced-known-answer` (warning) | a querier put known answers (records answering its question) in its query's Additional section, within the retained packets; known answers belong in the Answer section, so responders don't suppress on them and answer anyway ([RFC 6762 §7.1](https://www.rfc-editor.org/rfc/rfc6762#section-7.1)). The message names the record and counts the queries; EDNS0 OPT and probes never raise it |
| `known-answer-ignored` (warning) | a responder multicast a record although every query asking it on that link in the second before already listed it as a known answer with at least half its TTL ([RFC 6762 §7.1](https://www.rfc-editor.org/rfc/rfc6762#section-7.1), MUST NOT). Our own queries' known answers count as well as other queriers'; a query that didn't list it excuses the copy. Like the burst finding, one per responder, on its host header (or `(unattributed)`), with how many answers and records; probe answers, unicast replies and goodbyes stay quiet |
| `ttl-low` / `ttl-high` (warning) | TTL below 10 s (churn risk) or above 7200 s (stale-cache risk) ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10), SHOULD) |
| `ttl-mismatch` (info) | service PTR at ≤ 120 s instead of the recommended 4500 s base ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10), SHOULD) |
| `ttl-unstable` (warning) | same name and type announced with different TTL bases ([RFC 6762 §10](https://www.rfc-editor.org/rfc/rfc6762#section-10)) |
| `srv-target` (warning: malformed, info: target needs unicast DNS or is `.`) | SRV target malformed (MUST), resolving outside mDNS, or `.` (service decidedly not available) ([RFC 2782](https://www.rfc-editor.org/rfc/rfc2782)) |
| `txt-oversize` (warning) | TXT RDATA (wire bytes) over 1300 B, risking fragmentation ([RFC 6763 §6.2](https://www.rfc-editor.org/rfc/rfc6763#section-6.2), SHOULD NOT) |

### Out-of-scope types

mex supports a fixed set of mDNS types:

- **Answers:** A, AAAA, NS, CNAME, PTR, TXT, SRV, NSEC (negative
  answers, [RFC 6762 §6.1](https://www.rfc-editor.org/rfc/rfc6762#section-6.1))
  and HINFO (Avahi publishes it with `publish-hinfo=yes`).
- **Questions:** A, AAAA, NS, CNAME, PTR, TXT, SRV, HINFO and ANY.

Every other type is out of scope. Such a record or question (including
a known answer carried in a query, whose finding names the Known-Answer
section and stays info) never becomes an Answers or Questions row; it
is kept only as evidence for a `unicast-style-response`,
`unsupported-type` or `unsupported-question`
finding, owned by the name
it was seen for: a service instance, or a hostname (any live SRV target)
once for all services on that host, or `enumeration` for the Service
Type Enumeration name (`_services._dns-sd._udp.local.`), or
`unattributed` when nothing
matches (e.g. a router's `fritz.box.` SOA before any service points at
it). Ownership is resolved live, so a service that appears later claims
its host's earlier sightings for that host. A `multicast-storm` finding
is never owned by a record's name: every response packet counts toward
its responder's run, whatever section or type it carries, and the
finding files on the responder's host header (or `(unattributed)`). Out-of-scope types are named only by number
(`TYPE6` for SOA, `TYPE15` for MX), and their rdata is never decoded,
so a malformed one cannot drop the rest of its packet: mex keeps only
its length (`rdlength=<n>`). A record finding lives for its TTL and is
cleared by a goodbye; repeated records from the same source in the same
section (e.g. SOA serial bumps) stay one finding, while each responder
keeps its own, named with its interface like an Answers row
(`169.254.1.1:5353@enp0s25`). Findings from known
answers are always info, and a known answer's TTL (the querier's
remaining one) gets no TTL checks. EDNS0 OPT pseudo-records are not records and
are ignored. At most 256 sightings are kept; the diagnostics overlay counts
evictions.

A message with a non-zero OPCODE (a DNS UPDATE or NOTIFY sent to the mDNS
group) has no mDNS meaning and is silently ignored ([RFC 6762
§18.3](https://www.rfc-editor.org/rfc/rfc6762#section-18.3), MUST): it
stays in the packet log for the hex pane, but files no rows, sightings or
questions, moves no query scheduling and counts in no finding. The
diagnostics overlay and state dumps count such messages (`ignored opcode`,
`opcode_ignored_packets`). A response with a non-zero RCODE is likewise
kept off the panes and out of every finding ([§18.11](https://www.rfc-editor.org/rfc/rfc6762#section-18.11)).
Ignored messages are kept for the hex pane apart from the 2000 packets the
checks read, up to the newest 200, so a burst of them never pushes valid
packets out of the findings' history.

Reverse-mapping PTRs (`*.in-addr.arpa`, `*.ip6.arpa`) are exempt from
the shared-record rules: they are unique records. Omitting the flush
bit on A/AAAA records and publishing TXT records at 120 s are
universal practice and stay quiet.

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
