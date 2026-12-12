# mex

mex is an mDNS/DNS-SD browser and analyzer: it listens to multicast DNS
on the local links, asks questions of its own, and reports what the
responders on the network do. These are the words this project uses for
that. Where RFC 6762 or RFC 6763 names a thing, mex uses that name;
terms marked _mex_ have no RFC name. _Elsewhere_ gives the closest
notion in avahi and mDNSResponder.

## Records and answers

**Unique record**:
A record only one responder may own for its name and type (SRV, TXT,
A, AAAA, or anything sent with the cache-flush bit, RFC 6762 §2).
One answer settles its question.
_Avoid_: exclusive record
_Elsewhere_: avahi and mDNSResponder alike: a unique RR set, announced
with the cache-flush bit.

**Shared record**:
A record many responders may hold under the same name, chiefly a
service type's PTR (RFC 6762 §2). Answers keep arriving, so its
question is never settled.
_Elsewhere_: same in both.

**Goodbye**:
A record sent with TTL 0: its owner withdraws it (RFC 6762 §10.1
"Goodbye Packets").
_Avoid_: withdrawal, expiry

**Superseded** (_mex_):
A cached record its responder replaced: the same source sent its name
and type with other rdata and the cache-flush bit on the same
interface, so it lapses one second later (RFC 6762 §10.2 "Announcements
to Flush Outdated Cache Entries"). Records received within that second
stay, so an RRSet sent in a burst survives whole. mex flushes only the
sender's own records, never another responder's (which §10.2 would), so
disagreeing responders stay visible; shared PTRs never supersede, flush
bit or not. The row stays listed and its TTL reads `old`.
_Avoid_: expired, stale (for this)
_Elsewhere_: avahi and mDNSResponder flush every record of the name and
type on the interface, whoever sent it.

**Gone** (_mex_):
A service, unresolved instance or host that mex keeps for the session
after it went away, with its last-known records, asking nothing for it:
- a service once its PTRs all lapsed or said goodbye, even while its
  SRV is still live; one never enumerated (no PTR) once its own records
  did;
- an unresolved instance once its last record lapsed;
- a host once no live SRV names it, none of its records is live and
  every service under it is gone.

It comes back to life in place when its records return: a service with
a live PTR (one never enumerated, with a live record of its own), the
others with any live record.
_Avoid_: expired service (for the state), deleted, removed
_Elsewhere_: avahi and mDNSResponder drop such cache entries and
report the instance removed (`AVAHI_BROWSER_REMOVE`, a browse
callback without `kDNSServiceFlagsAdd`).

**Announcement**:
The unsolicited answers a responder multicasts when it starts or
rejoins a link (RFC 6762 §8.3 "Announcing"), which revive its records
in the cache of each listener that hears them, without anyone asking.
_Elsewhere_: avahi's announcer; mDNSResponder's announcements after
probing.

**Own announcement** (_mex_):
An A/AAAA announcement whose source address is the address the record
claims: the owner speaking for itself, rather than another address
announcing the same mapping. It is a fact about the packet, not about
device identity: one device may hold several addresses and announce from
another of them, so a non-own announcement is not necessarily a
different device. The address book ranks own announcements first and the
overlay marks them `own`.
_Avoid_: authoritative announcement, verified owner

**Known answer**:
A record mex already holds, listed in its query so responders don't
repeat it (RFC 6762 §7.1 "Known-Answer Suppression"). mex lists shared
PTRs only.
_Avoid_: cached answer (in a query)

**Known-Answer chain** (_mex_):
A truncated query (TC bit set) and the question-less Known-Answer
packets continuing it, TC on every packet but the last (RFC 6762 §7.2
"Multipacket Known-Answer Suppression"). mex sends one for a question
whose known answers don't fit one packet, every known answer included,
and analyses an incoming one as one query: its known answers count for
`known-answer-ignored`, it is the trigger for a deferred answer, and a
continuation packet is never reported on its own.
_Avoid_: multipacket query, follow-up query, truncated Known-Answer list

## Service discovery

**Service Type Enumeration**:
Asking `_services._dns-sd._udp.local` for the service types on the
network (RFC 6763 §9).
_Avoid_: type browse

**Browsing**:
Service Instance Enumeration: asking a service type's PTR for its
instances (RFC 6763 §4). Only this is browsing; asking an instance's
SRV or TXT, or a host's addresses, is not.
_Avoid_: browse (for any other question)
_Elsewhere_: avahi's `AvahiServiceBrowser`; mDNSResponder's
`DNSServiceBrowse`.

**Unresolved instance**:
An instance known from a PTR whose SRV hasn't arrived yet, so it has no
host or port (RFC 6763 §5 "Service Instance Resolution").
_Avoid_: pending instance
_Elsewhere_: a browse result not yet passed to a resolver
(`AvahiServiceResolver`, `DNSServiceResolve`).

## Interests and questions

**Active interest**:
A name and record type mex currently wants answered: always Service
Type Enumeration, and from what it has seen, a service type's PTR, a
seen instance's SRV and TXT, and a host's A and AAAA while a live SRV
names it — the last for cache maintenance only: addresses are never
continuous questions (#550), they arrive with the SRV's additionals,
announcements and overheard answers, and refresh as held rows
(RFC 6762 §5.2). Short form: interest.
_Avoid_: subscription, watch
_Elsewhere_: an active browser or resolver: avahi's
`AvahiServiceBrowser` / `AvahiServiceResolver` (or a running
`avahi-browse`); mDNSResponder's active `DNSQuestion`.

**Question**:
One name and type in the question section of a query, ours or another
querier's, asked QM (multicast reply) or QU (unicast reply wanted,
RFC 6762 §5.4).
_Elsewhere_: mDNSResponder's `DNSQuestion`.

**Duplicate question**:
Another querier's QM query on an interface that asks a question of
ours and lists no known answer we wouldn't list ourselves (an empty
list qualifies). It stands in for our next send of that question there
(RFC 6762 §7.3 "Duplicate Question Suppression"); a QU query never
does.
_Avoid_: overheard query
_Elsewhere_: duplicate question suppression in both.

## Interfaces

**Interface**:
One network interface mex sends and listens on, named as the system
names it (`enp12s0`, `wlp13s0`). In RFC 6762 a link is the network an
interface is attached to (§14 "Multiple Interfaces").
_Avoid_: link (for the interface), NIC, port
_Elsewhere_: avahi's interface (one per interface and IP family);
mDNSResponder's `InterfaceID`.

**Usable interface** (_mex_):
An interface that is up and multicast-capable, within the `-i`
selection when one is given. Loopback, docker and veth interfaces count
only when selected.
_Avoid_: usable link

**Interface refresh** (_mex_):
The re-read of this host's interfaces and addresses every 10 s: when an
interface appears, goes away or comes back (re-joining its multicast
group), and which addresses are mex's own. An interface change takes
effect at the next interface refresh, not at once. When an interface
goes away, the records heard on it get a topology-change flush then.
_Avoid_: link refresh, rescan, interface poll
_Elsewhere_: avahi and mDNSResponder react to the system's interface
change notifications as they arrive instead of re-reading on a timer.

**Candidate interface** (_mex_):
A usable interface a question may be asked on. For a shared record's
question, every usable interface; for an instance's SRV or TXT, the
interfaces its interest was seen on (where the instance's PTR, subtype
PTR, SRV or TXT arrived). Addresses have no continuous query, so no
candidates.
_Avoid_: candidate link

**Answered interface** (_mex_):
An interface on which a fresh answer to a unique record's question has
arrived, so its continuous query no longer asks there (cache
maintenance still does).
_Avoid_: covered link
_Elsewhere_: both stop continuous querying for a unique record once it
is answered (RFC 6762 §5.2), per interface as they schedule per
interface.

## Scheduling

**Tick** (_mex_):
One pass of mex's background loop, several times a second: file the
packets that arrived, send every question whose time has come, expire
records. A send happens on the first tick at or after its due time.
_Avoid_: poll, cycle, frame
_Elsewhere_: the event loop running the next scheduled task (avahi's
timeout events; mDNSResponder's `mDNS_Execute`). Not mDNSResponder's
"ticks", which are its clock unit.

**Continuous query**:
The schedule of one question while its interest lasts (RFC 6762 §5.2
"Continuous Multicast DNS Querying"): first send 20–120 ms after the
interest appears (none when a fresh answer is already cached on every
candidate interface), then 1 s, doubling, up to the steady state. Once
every candidate interface is answered, sends stop.
_Avoid_: browse stream, re-poll
_Elsewhere_: avahi's per-interface query scheduling for a browser;
mDNSResponder's question interval (`ThisQInterval`), doubling to its
maximum.

**Steady state**:
A continuous query at its cap of one query per hour (RFC 6762 §5.2).
With every candidate interface answered, its hourly tick sends nothing.
_Avoid_: dampened

**Interface startup** (_mex_):
The startup schedule of a continuous query run on one interface alone,
when that interface is new to the question (it became usable, or the
interest was first seen there), while the other interfaces keep their
backed-off schedule. It ends when the interface is answered, or merges
into the continuous query once its interval has caught up. On an
interface that became usable, the enumeration and browse startups ask
QU first, as at mex's startup.
_Avoid_: link stream, per-link stream, sub-stream
_Elsewhere_: no direct equivalent. avahi and mDNSResponder keep a
schedule per interface; mex keeps one per question and adds an
interface startup where an interface needs a fresh start.

**POOF** (Passive Observation Of Failures):
Flushing a cached record, before its TTL runs out, after four queries
from other hosts that should have drawn it as a multicast answer each
went ten seconds without one (RFC 6762 §10.5 asks for at least two;
mDNSResponder waits for four, avahi five). A query counts only when it
is QM, from port 5353, neither a probe nor truncated, and does not list
the record as a known answer, and only for records of 1024 bytes or
less heard over its address family from another host; queries less
than a second apart count once, and ANY expects no NSEC. Failures
don't lapse: only the record arriving again by multicast, from any
sender, starts the count over; a unicast answer does not. Every
source's copy of that record on the query's interface and family goes;
mex sends nothing to confirm. The row stays listed, its TTL reads
`poof`, and it comes back to life when the record arrives again.
_Avoid_: unanswered expiry, failure flush
_Elsewhere_: mDNSResponder and avahi implement §10.5 as well.

**Topology-change flush**:
Expiring at once every record that arrived on an interface that went
away, instead of waiting for their TTLs (RFC 6762 §10.3 "Cache Flush on
Topology Change"). The records keep their original TTL and read as
expired; what was only heard there is gone, copies heard on other
interfaces stay live. When the interface comes back, discovery on it
starts over (an interface startup asking QU first).
_Avoid_: lapse (for this), expired by interface, interface purge
_Elsewhere_: avahi drops an interface's cache when the interface goes;
mDNSResponder purges the records of that `InterfaceID`.

**Cache maintenance**:
The query for a held PTR, SRV, TXT, A or AAAA record at about 80, 85,
90 and 95% of its TTL, up
to four times; unanswered, the record expires at 100% (RFC 6762 §5.2).
The scheduler overlay's and the dump's timer word for it is
`cache refresh` (#548) — a display name for the same concept, not a
second one. A host's addresses and its instances' SRV and TXT are
refreshed together as one round when they fall due within a moment of
each other (#559).
_Avoid_: re-query, renewal
_Elsewhere_: cache maintenance in both; mDNSResponder counts unanswered
maintenance queries per cache record.

**Manual query** (_mex_):
One query for a question sent at once by `r` on our own Questions row,
outside both the continuous query and cache maintenance.
_Avoid_: manual refresh

**Transmit hold** (_mex_):
The state where no IP family can send (no usable interface on either).
Both schedules pause, and discovery restarts when sending resumes. The
scheduler overlay lists a continuous interest that the hold stops as
`paused`, not `expired`.

**DUE**:
The scheduler overlay's sections and their rows (`s`, #548) saying when
mex next asks a question and which schedule owns it: `continuous` for
the continuous query (naming the interfaces when fewer than every
usable one), `paused` for a continuous interest no send can happen for
while transmission is on hold, `cache refresh` for cache maintenance,
or `expired` — only for a lapsed local demand; an interest mex never
scheduled is not shown at all. The Questions pane
showed it until #548 moved it there, keeping only LAST (who asked
when). The state dump's interest `timer` uses the same words, and its
`interfaces` the same names.
_Avoid_: `browse` (the label before #520)

## Findings

**Multicast storm** (_mex_):
A responder flooding the link with multicast responses: its responses
keep coming, each within a second of the previous one, for at least
10 s, regardless of what they carry. It judges RFC 6762 §6 by its
stated purpose (protecting the network against flooding) rather than
its per-record wording, which a single link cannot apply reliably.
_Avoid_: rate limit (for this), flood (as a verb for a single burst)
_Elsewhere_: no direct equivalent; the per-record one-second floor it
replaces.
