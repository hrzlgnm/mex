# mex

mex is an mDNS/DNS-SD browser and analyzer: it listens to multicast DNS
on the local links, asks questions of its own, and reports what the
responders on the network do. These are the words this project uses for
that, with the RFC 6762/6763 term and the closest notion in avahi and
mDNSResponder where one exists (_Elsewhere_).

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
service type's PTR. Answers keep arriving, so its question is never
settled.
_Elsewhere_: RFC 6762 §2 "shared resource record"; same in both.

**Goodbye**:
A record sent with TTL 0: its owner withdraws it (RFC 6762 §10.1).
_Avoid_: withdrawal, expiry

**Announcement**:
The unsolicited answers a responder multicasts when it starts or
rejoins a link (RFC 6762 §8.3), which revive its records in every
listener's cache without anyone asking.
_Elsewhere_: avahi's announcer; mDNSResponder's announcements after
probing.

**Known answer**:
A record mex already holds, listed in its query so responders don't
repeat it (RFC 6762 §7.1). mex lists shared PTRs only.
_Avoid_: cached answer (in a query)

## Interests and questions

**Interest**:
A name and record type mex currently wants answered, derived from what
it has seen: a service type's PTR, a seen instance's SRV and TXT, a
host's A and AAAA while a live SRV names it.
_Avoid_: subscription, watch
_Elsewhere_: an active browser or resolver: avahi's `AvahiServiceBrowser`
/ `AvahiServiceResolver` (or a running `avahi-browse`); mDNSResponder's
active `DNSQuestion` behind `DNSServiceBrowse` / `DNSServiceResolve`.

**Question**:
One name and type in the question section of a query, ours or another
querier's, asked QM (multicast reply) or QU (unicast reply wanted).
_Elsewhere_: RFC 6762 §5.4; mDNSResponder's `DNSQuestion`.

**Overheard query**:
Another querier's query on a link that asks a question of ours with no
known answers we would add. It stands in for our next send of that
question on that link (RFC 6762 §7.3).
_Avoid_: duplicate query
_Elsewhere_: "duplicate question suppression" in both.

## Links

**Link**:
One network interface mex sends and listens on, named as the system
names it (`enp12s0`, `wlp13s0`).
_Avoid_: NIC, port
_Elsewhere_: avahi's interface (one per interface and IP family);
mDNSResponder's `InterfaceID`.

**Usable link**:
A link that is up and multicast-capable, within the `-i` selection
when one is given. Loopback, docker and veth links count only when
selected.

**Link refresh**:
The re-read of this host's links and addresses every 10 s: when a link
appears, goes away or comes back (re-joining its multicast group), and
which addresses are mex's own. A link change takes effect at the next
link refresh, not at once.
_Avoid_: rescan, interface poll
_Elsewhere_: avahi and mDNSResponder react to the system's interface
change notifications as they arrive instead of re-reading on a timer.

**Candidate link**:
A usable link a question may be asked on. For a shared record's
question, every usable link; for a unique record's, the links its
interest was seen on (an instance's PTR, an SRV naming the host).

**Covered link**:
A link on which a fresh answer to a unique record's question has
arrived, so that question is no longer asked there. It stays covered
after that answer expires, until a fresh PTR shows the instance there
with the record gone (a PTR on an unknown link, only with the record
gone everywhere).
_Elsewhere_: both stop continuous querying for a unique record once it
is answered (RFC 6762 §5.2); avahi and mDNSResponder do it per
interface as they schedule per interface.

## Scheduling

**Tick**:
One pass of mex's background loop, several times a second: file the
packets that arrived, send every question whose time has come, expire
records. A send happens on the first tick at or after its due time.
_Avoid_: poll, cycle, frame
_Elsewhere_: the event loop running the next scheduled task (avahi's
timeout events; mDNSResponder's `mDNS_Execute`). Not mDNSResponder's
"ticks", which are its clock unit.

**Browse stream**:
The continuous-query schedule of one question (RFC 6762 §5.2): first
send 20–120 ms after the interest appears, then 1 s, doubling, capped
at one per hour. Once every candidate link is covered, sends stop.
_Avoid_: continuous query, re-poll
_Elsewhere_: avahi's per-interface query scheduling for a browser;
mDNSResponder's question interval (`ThisQInterval`), doubling to its
maximum.

**Dampened**:
A browse stream held at the hourly cap because every candidate link is
covered; its hourly tick sends nothing.

**Link stream**:
A browse stream for one question on one link alone, started when that
link becomes new to the question (it became usable, or the interest was
first seen there): the startup schedule on that link while the other
links keep their backed-off one. It ends when the link is covered, or
merges into the browse stream once its interval has caught up.
_Avoid_: per-link stream, sub-stream
_Elsewhere_: no direct equivalent. avahi and mDNSResponder keep a
schedule per interface; mex keeps one per question and adds a link
stream for the link that needs a fresh start.

**Refresh**:
The cache-maintenance query for a held record at about 80, 85, 90 and
95% of its TTL, up to four times; unanswered, the record expires at
100% (RFC 6762 §5.2).
_Avoid_: re-query, renewal
_Elsewhere_: cache maintenance in both; mDNSResponder counts unanswered
refreshes per cache record.

**Manual refresh**:
One query for a question sent at once by `r` on our own Questions row,
outside both the browse stream and the refresh.

**Transmit hold**:
The state where no IP family can send (no usable link on either). Both
schedules pause, and discovery restarts when sending resumes.

**DUE**:
The Questions pane column saying when mex next asks a question and
which schedule owns it: `browse` (naming the links when fewer than
every usable one), `refresh`, or `expired`.
