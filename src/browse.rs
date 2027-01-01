// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use simple_dns::{
    rdata::RData, Packet, ResourceRecord, WritingOptions, CLASS, QCLASS, QTYPE, TYPE,
};

use socket2::{Domain, SockAddr};
use socket_pktinfo::PktInfoUdpSocket;

mod iface;
mod listener;
mod send;
mod wire;
pub use iface::available_interfaces;
pub use iface::iface_stats;
pub use iface::local_ips;
pub use iface::validate_selection;
pub use iface::InterfaceStats;
use iface::*;
use listener::*;
pub(crate) use send::inferred_question_packet;
use send::*;
pub(crate) use wire::display_rdata;
pub(crate) use wire::escape_label;
pub(crate) use wire::escapes_next;
pub(crate) use wire::instance_name;
pub(crate) use wire::is_local_name;
pub(crate) use wire::is_proto_label;
pub(crate) use wire::is_sub_label;
pub(crate) use wire::nsec_address_types;
pub(crate) use wire::parse_packet;
pub(crate) use wire::parse_packet_at;
pub(crate) use wire::presentation_labels;
pub use wire::question_fields;
pub use wire::record_fields;
pub use wire::record_type_from_u16;
pub use wire::rtype;
pub(crate) use wire::rtype_from_str;
pub(crate) use wire::rtype_label;
pub(crate) use wire::rtype_name;
pub(crate) use wire::strip_local_suffix;
pub(crate) use wire::unescape_name;
pub(crate) use wire::unrooted;
pub(crate) use wire::wire_rdata_len;
use wire::WireSink;
#[cfg(test)]
use wire::*;

const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
pub(crate) const MDNS_PORT: u16 = 5353;

/// DNS-SD service type enumeration name (RFC 6763 §9), without the
/// trailing root dot.
pub(crate) const ENUM_SERVICE: &str = "_services._dns-sd._udp.local";

/// The enumeration name (case-insensitive, trailing dot ignored).
pub(crate) fn is_enum_name(name: &str) -> bool {
    name.trim_end_matches('.')
        .eq_ignore_ascii_case(ENUM_SERVICE)
}

/// How often the listener re-enumerates interfaces: picks up
/// bridges and other interfaces that appear at runtime, drops dead ones from
/// the transmit set, and re-joins flapped ones (replug or down/up with
/// the same name would otherwise stay deaf: the kernel join does not
/// survive the interface going away).
const IFACE_REFRESH: Duration = Duration::from_secs(10);

/// Address family of a listener socket: selects the interface list,
/// the join call, and the per-packet transmit interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Family::V4 => "v4",
            Family::V6 => "v6",
        }
    }
}

impl QuerySocket for PktInfoUdpSocket {
    fn pin(&self, egress: Egress) -> std::io::Result<()> {
        match egress {
            Egress::V4(ip) => self.set_multicast_if_v4(&ip),
            Egress::V6(idx) => self.set_multicast_if_v6(idx),
        }
    }

    fn send_to(&self, bytes: &[u8], dest: SocketAddr) -> std::io::Result<()> {
        PktInfoUdpSocket::send_to(self, bytes, &SockAddr::from(dest)).map(|_| ())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordSection {
    Answer,
    Authority,
    Additional,
    /// Known answers in query packets (RFC 6762 §7.1): beliefs, not facts.
    KnownAnswer,
    /// Question rows reuse RawRecord; section is not meaningful there.
    Question,
}

impl RecordSection {
    /// Stable lowercase label for dumps and messages.
    pub fn as_str(self) -> &'static str {
        match self {
            RecordSection::Answer => "answer",
            RecordSection::Authority => "authority",
            RecordSection::Additional => "additional",
            RecordSection::KnownAnswer => "known-answer",
            RecordSection::Question => "question",
        }
    }

    /// Short label for the Answers pane's SECT column (#399). Known
    /// answers and questions never reach that pane; they still get a
    /// label rather than a panic.
    pub fn short_label(self) -> &'static str {
        match self {
            RecordSection::Answer => "ans",
            RecordSection::Authority => "auth",
            RecordSection::Additional => "add",
            RecordSection::KnownAnswer => "ka",
            RecordSection::Question => "q",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawRecord {
    pub name: String,
    /// Original owner-name labels, retained so DNS-SD subtype identifiers
    /// can be handled as wire octets rather than lossy display text.
    pub owner_labels: Vec<Vec<u8>>,
    /// Original PTR target labels, retained for subtype validation in
    /// service enumeration records.
    pub ptr_target_labels: Option<Vec<Vec<u8>>>,
    pub rtype: u16,
    pub rtype_str: String,
    pub flush_bit: bool,
    pub qu: bool,
    /// Whether any DNS name on this row (owner, question, or name-valued
    /// rdata) contained non-UTF-8 bytes. mDNS names MUST be precomposed
    /// UTF-8 (RFC 6762 §16); the display strings are lossy, so this is
    /// detected at parse time on raw label bytes and surfaced by the
    /// analyzer instead of failing silently on refresh.
    pub invalid_utf8: bool,
    pub ttl: u32,
    pub rdata: String,
    /// Standalone wire encoding of this record, captured at parse time so
    /// the hex view doesn't depend on the shared packet buffer.
    pub wire: Vec<u8>,
    pub source: SocketAddr,
    /// Name of the interface the packet arrived on (e.g. `"br0"`), from
    /// IP_PKTINFO. Empty when unknown; used only for display/diagnosis.
    pub iface: String,
    /// Kernel interface index the packet arrived on (0 when the kernel
    /// supplied none). Survives when `iface` is empty so unmapped
    /// traffic stays identifiable (`if#7`) instead of one opaque pile.
    pub ifindex: u32,
    /// Whether the packet's destination was the mDNS multicast group.
    /// False means the packet was unicast to us; that holds for queries
    /// (question and known-answer rows) as well as responses. Since the
    /// sockets listen on 5353, a unicast response is a QU reply, never a
    /// legacy unicast one (RFC 6762 §6.7). The analyzer only uses it to
    /// name unicast replies in finding messages, never for severity.
    pub dst_is_multicast: bool,
    /// Which DNS section carried the record. Responses merge answer /
    /// authority / additional sections; known answers ride in queries.
    pub section: RecordSection,
    pub received_at: Instant,
    /// The question this response most likely answered, stamped at ingest
    /// for out-of-scope records (`anomalies::is_mdns_answer_type` false)
    /// only; `None` elsewhere or when no matching question was seen
    /// shortly before.
    pub trigger: Option<QueryTrigger>,
    /// Digest of an out-of-scope record's rdata bytes, which are never
    /// kept (`rdata` shows only `rdlength=<n>`): enough to tell a repeat
    /// from changed content of one length (an SOA serial bump) without
    /// holding or interpreting the data. `None` for in-scope records,
    /// whose `rdata` already names their content.
    pub rdata_digest: Option<u64>,
    /// When this row was flushed before its TTL ran out because its
    /// ingress interface went away: a topology-change flush (RFC 6762
    /// §10.3, #533). `None` for a row that lives out its TTL.
    pub topology_flushed_at: Option<Instant>,
    /// When this row lapses, or lapsed, because the same source sent a
    /// cache-flush record of its name and type with other rdata on the
    /// same interface: one second after that record arrived (RFC 6762
    /// §10.2, #710). The row was superseded; `None` for one never was.
    pub cache_flushed_at: Option<Instant>,
    /// When this row was flushed before its TTL ran out because other
    /// hosts' queries it should have answered went unanswered: Passive
    /// Observation Of Failures (RFC 6762 §10.5, #723). `None` for a row
    /// never POOF-flushed.
    pub poof_flushed_at: Option<Instant>,
}

impl RawRecord {
    /// When the row was, or will be, flushed before its TTL ran out: the
    /// earliest of a topology-change flush (`topology_flushed_at`), a
    /// cache flush by a newer record (`cache_flushed_at`) and a POOF
    /// flush (`poof_flushed_at`). Every liveness and TTL accessor reads
    /// this, so every flush is honoured alike.
    pub fn flushed_at(&self) -> Option<Instant> {
        [
            self.topology_flushed_at,
            self.cache_flushed_at,
            self.poof_flushed_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Whether the row was superseded as of `now`: its cache flush
    /// (`cache_flushed_at`) took effect, before any other flush and
    /// before its TTL ran out, so it was replaced, not lapsed.
    pub fn is_superseded_at(&self, now: Instant) -> bool {
        self.first_flush_at(self.cache_flushed_at, now)
    }

    /// Whether the row was POOF-flushed as of `now` (RFC 6762 §10.5,
    /// #723): its POOF flush (`poof_flushed_at`) took effect, before any
    /// other flush and before its TTL ran out, so it went unanswered,
    /// not lapsed. A cache flush at the same instant wins.
    pub fn is_poof_flushed_at(&self, now: Instant) -> bool {
        self.first_flush_at(self.poof_flushed_at, now)
            && self
                .cache_flushed_at
                .is_none_or(|c| self.poof_flushed_at < Some(c))
    }

    /// Whether `flush` took effect by `now`, within the row's TTL, and no
    /// other flush came before it: the flush that ended the row.
    fn first_flush_at(&self, flush: Option<Instant>, now: Instant) -> bool {
        let end = self.received_at + Duration::from_secs(u64::from(self.ttl));
        self.ttl > 0
            && flush.is_some_and(|at| {
                at <= now && at <= end && self.flushed_at().is_none_or(|first| at <= first)
            })
    }

    /// How many seconds of its TTL have run: its age, but the whole TTL
    /// and more once it was flushed (`flushed_at`), so it reads as expired
    /// while it keeps its original TTL. Cache maintenance reads its
    /// windows from this.
    pub fn ttl_elapsed_secs(&self) -> u32 {
        self.ttl_elapsed_secs_at(Instant::now())
    }

    /// `ttl_elapsed_secs` as of `now`.
    pub fn ttl_elapsed_secs_at(&self, now: Instant) -> u32 {
        let age = now.saturating_duration_since(self.received_at).as_secs() as u32;
        match self.flushed_at() {
            Some(at) if at <= now => age.max(self.ttl.saturating_add(1)),
            _ => age,
        }
    }

    /// Whether the row is live: not a goodbye, its TTL not run out, and
    /// not flushed (`flushed_at`).
    pub fn is_live(&self) -> bool {
        self.is_live_at(Instant::now())
    }

    /// `is_live` as of `now`. The flush is checked as such: TTL + 1
    /// saturates for a TTL of `u32::MAX`.
    pub fn is_live_at(&self, now: Instant) -> bool {
        self.ttl > 0
            && self.flushed_at().is_none_or(|at| at > now)
            && self.ttl_elapsed_secs_at(now) <= self.ttl
    }

    /// Seconds of TTL left; 0 once expired or flushed.
    pub fn remaining_ttl(&self) -> u32 {
        self.remaining_ttl_at(Instant::now())
    }

    /// `remaining_ttl` as of `now`.
    pub fn remaining_ttl_at(&self, now: Instant) -> u32 {
        if self.flushed_at().is_some_and(|at| at <= now) {
            return 0;
        }
        self.ttl.saturating_sub(self.ttl_elapsed_secs_at(now))
    }

    /// When the row expires, or expired: its TTL's end, or earlier when it
    /// was flushed (`flushed_at`).
    pub fn expires_at(&self) -> Instant {
        let end = self.received_at + Duration::from_secs(u64::from(self.ttl));
        self.flushed_at().map_or(end, |at| at.min(end))
    }

    /// The responder address, suffixed with the ingress interface when
    /// pktinfo provided one, so multi-link traffic can be told apart.
    /// The `%iface` zone notation is only valid for IPv6 link-local
    /// unicast (RFC 4007); everything else uses `@iface`. A link-local
    /// source that already carries a zone (scope id) is shown as-is
    /// instead of gaining a second suffix. Shared by the Records table
    /// and findings that stand in for rows.
    pub fn source_label(&self) -> String {
        if self.iface.is_empty() {
            return self.source.to_string();
        }
        match self.source {
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.scope_id() == 0 => {
                format!("{}%{}", self.source, self.iface)
            }
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => self.source.to_string(),
            _ => format!("{}@{}", self.source, self.iface),
        }
    }
}

/// The question a response most likely answered: the latest question for
/// the record's owner name, of any type, seen shortly before the response
/// arrived. mDNS responses carry no question section (RFC 6762 §6), so
/// this is a timing heuristic, good enough to tell responses to our own
/// queries from responses to someone else's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTrigger {
    /// `name TYPE`, e.g. `fritz.box. A`.
    pub question: String,
    /// Whether this mex instance sent it (vs. a remote querier).
    pub own: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordField {
    pub label: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub answers: Vec<RawRecord>,
    pub questions: Vec<RawRecord>,
    /// Known answers carried in query packets (RFC 6762 §7.1). Never filed
    /// as sightings (queries are beliefs, not facts); used only for
    /// duplicate question suppression (§7.3) subset checks.
    pub query_kas: Vec<RawRecord>,
    /// Authority-section records of a query packet: a probe's proposed
    /// records (RFC 6762 §8.1). Never filed; a non-empty list marks the
    /// query as a probe, which the rate checks exempt (#408, #407).
    pub query_authority: Vec<RawRecord>,
    /// Additional-section records of a query packet, EDNS0 OPT left out.
    /// Known answers belong in the Answer section (RFC 6762 §7.1), so
    /// these suppress nothing: never filed, never known answers for §7.3,
    /// only flagged (`misplaced-known-answer`, #424).
    pub query_additional: Vec<RawRecord>,
    /// DNS header response code for a response packet; queries are `None`.
    pub rcode: Option<u16>,
    pub received_at: Instant,
    pub raw_bytes: Vec<u8>,
    pub source: SocketAddr,
}

impl Event {
    /// Whether this is a probe query (RFC 6762 §8.1): it carries the
    /// records it proposes in the authority section. A question alone,
    /// even ANY, doesn't make a probe here, and neither does a stray OPT
    /// pseudo-record (its place is the additional section): it proposes
    /// nothing.
    pub fn is_probe(&self) -> bool {
        self.query_authority.iter().any(|r| r.rtype != rtype::OPT)
    }

    /// Whether this is a query with the Authoritative Answer bit set,
    /// which RFC 6762 §18.4 forbids (MUST be zero in queries, ignored on
    /// reception). Read from the header's flags byte: QR clear, AA set.
    pub fn is_authoritative_query(&self) -> bool {
        self.raw_bytes
            .get(2)
            .is_some_and(|flags| flags & 0x80 == 0 && flags & 0x04 != 0)
    }

    /// The interface the packet came in on (name and IPv6 index, as its
    /// records carry them): every record of a packet shares it. `None`
    /// for a packet with no records at all.
    pub fn ingress(&self) -> Option<(&str, u32)> {
        self.answers
            .iter()
            .chain(&self.questions)
            .chain(&self.query_kas)
            .chain(&self.query_authority)
            .chain(&self.query_additional)
            .next()
            .map(|r| (r.iface.as_str(), r.ifindex))
    }

    /// Whether this is a query with the TC (Truncated) bit set: its
    /// Known-Answer list did not fit one packet, and question-less
    /// continuation packets follow it (RFC 6762 §7.2). Read from the
    /// header's flags byte: QR clear, TC set.
    pub fn is_truncated_query(&self) -> bool {
        self.raw_bytes
            .get(2)
            .is_some_and(|flags| flags & 0x80 == 0 && flags & 0x02 != 0)
    }

    /// The header's OPCODE (bits 3–6 of the flags byte); 0 is a standard
    /// query or response.
    pub fn opcode(&self) -> u8 {
        self.raw_bytes.get(2).map_or(0, |flags| (flags >> 3) & 0x0f)
    }

    /// Whether mDNS gives this message no meaning, so it MUST be silently
    /// ignored: a non-zero OPCODE, query or response (RFC 6762 §18.3,
    /// #427), or a response with a non-zero RCODE (§18.11, #435). It stays
    /// in the packet log, but never reaches state, scheduling or the
    /// analyzer.
    pub fn is_ignored(&self) -> bool {
        self.has_nonzero_opcode() || self.has_nonzero_rcode()
    }

    /// Whether the header's OPCODE is non-zero (RFC 6762 §18.3).
    pub fn has_nonzero_opcode(&self) -> bool {
        self.opcode() != 0
    }

    /// Whether this is a response with a non-zero RCODE (RFC 6762
    /// §18.11); queries carry none.
    pub fn has_nonzero_rcode(&self) -> bool {
        self.rcode.is_some_and(|rcode| rcode != 0)
    }
}

#[derive(Debug, Clone)]
pub struct KnownAnswer {
    pub target: String,
    pub ttl: u32,
    /// Interface the answer was observed on; empty when unknown, in which
    /// case it is sent everywhere.
    pub iface: String,
}

#[derive(Debug, Clone)]
pub struct QueryRequest {
    pub name: String,
    pub record_type: TYPE,
    /// PTR target names to include as known answers (owner name = self.name).
    /// Each TTL must be the *remaining* TTL, and callers must omit targets
    /// with less than half of the original TTL left (RFC 6762 §7.1).
    pub known_answers: Vec<KnownAnswer>,
    /// mDNS unicast-response (QU) bit. Only set on the first query of the
    /// startup batch (RFC 6762 §5.4); retransmissions and later questions
    /// are QM.
    pub qu: bool,
    /// The interfaces (interface names) the question goes out on, empty for
    /// every usable interface (#441): a question already answered with a unique
    /// record on one interface is asked only where it still isn't.
    pub ifaces: Vec<String>,
}

/// One query copy mex sent (#431), reported by the listener when the
/// copy left without error: the multicast-rate check needs to know when,
/// and on which interface, mex itself asked, since our looped-back copies are
/// dropped on receive. Stamped on the listener thread, the clock of
/// `Event::received_at`. Never a received packet: it travels on its own
/// channel and reaches no view, counter or other check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnSend {
    /// The questions the copy asked: the name as sent, and the type.
    pub questions: Vec<(String, u16)>,
    /// The egress interface the copy was pinned to: interface name and kernel
    /// index, as received records carry them.
    pub iface: String,
    pub ifindex: u32,
    /// Sent over IPv6 (else IPv4).
    pub v6: bool,
    pub sent_at: Instant,
    /// The known answers the copy listed (#443): owner name, PTR target
    /// and TTL, as scoped to its interface. Only this packet's: a
    /// question too large for one packet (`send::MAX_QUERY_BYTES`) leaves
    /// as a Known-Answer chain, its first packet asking the question and
    /// the question-less ones after it (`questions` empty) carrying the
    /// rest (RFC 6762 §7.2).
    pub known_answers: Vec<(String, String, u32)>,
    /// TC bit set on this packet: more Known-Answer packets of its chain
    /// follow (RFC 6762 §7.2).
    pub tc: bool,
}

/// The questions one scheduler tick asks (#430): they leave together, as
/// few packets as fit per egress interface and family. The manual
/// query sends a batch of one.
pub type QueryBatch = Vec<QueryRequest>;

/// Query sender for the listener thread. Each request is queued once
/// and the poll loop is woken, so it leaves immediately on every usable
/// interface of both families (solicited queries reach v6-only responders
/// too).
pub struct QueryTx {
    /// `None` only while dropping: closing it stops the listener.
    tx: Option<mpsc::Sender<QueryBatch>>,
    waker: Arc<mio::Waker>,
    transmit: Arc<TransmitState>,
}

/// Whether each family can transmit right now: its socket is open and
/// it has at least one usable interface. The single source of truth: the
/// listener writes it through `update` on every interface refresh
/// (the first one runs in `spawn`, before the app's first tick), and
/// the app only reads it. Starts from socket availability, so starting
/// with no usable interface reports one pause. Both families live in one
/// atomic, written and read in one step, so a v4-to-v6 handoff in one
/// refresh never shows "no family" in between.
#[derive(Debug)]
pub struct TransmitState {
    /// `V4_BIT` | `V6_BIT` for the families that can transmit.
    bits: AtomicU8,
    /// Tests pin the flags so the real listener can't overwrite them.
    pinned: AtomicBool,
}

const V4_BIT: u8 = 0b01;
const V6_BIT: u8 = 0b10;

fn family_bit(family: Family) -> u8 {
    match family {
        Family::V4 => V4_BIT,
        Family::V6 => V6_BIT,
    }
}

fn transmit_bits(v4: bool, v6: bool) -> u8 {
    (if v4 { V4_BIT } else { 0 }) | (if v6 { V6_BIT } else { 0 })
}

impl TransmitState {
    pub fn new(v4: bool, v6: bool) -> Self {
        Self {
            bits: AtomicU8::new(transmit_bits(v4, v6)),
            pinned: AtomicBool::new(false),
        }
    }

    /// Per-family flags as (v4, v6), from one load.
    pub fn flags(&self) -> (bool, bool) {
        let bits = self.bits.load(Ordering::Relaxed);
        (bits & V4_BIT != 0, bits & V6_BIT != 0)
    }

    /// Whether any family can transmit.
    pub fn any(&self) -> bool {
        self.bits.load(Ordering::Relaxed) != 0
    }

    /// Pin both flags for a test: later listener updates are ignored,
    /// so the result doesn't depend on the host's interfaces.
    #[cfg(test)]
    pub fn pin(&self, v4: bool, v6: bool) {
        self.pinned.store(true, Ordering::Relaxed);
        self.bits.store(transmit_bits(v4, v6), Ordering::Relaxed);
    }

    /// Record, after a refresh, whether each family has usable interfaces
    /// (`None`: its socket never opened, keep it as is), stored in one
    /// step. Returns the transition to log once per family, in
    /// (v4, v6) order; pausing and resuming are never logged per
    /// skipped query.
    fn update(&self, v4: Option<bool>, v6: Option<bool>) -> [Option<PauseLog>; 2] {
        if self.pinned.load(Ordering::Relaxed) {
            return [None, None];
        }
        let old = self.bits.load(Ordering::Relaxed);
        let mut new = old;
        for (family, has_ifaces) in [(Family::V4, v4), (Family::V6, v6)] {
            match has_ifaces {
                Some(true) => new |= family_bit(family),
                Some(false) => new &= !family_bit(family),
                None => {}
            }
        }
        // The listener is the only writer: one store publishes both.
        self.bits.store(new, Ordering::Relaxed);
        [Family::V4, Family::V6].map(|family| {
            let bit = family_bit(family);
            match (old & bit != 0, new & bit != 0) {
                (true, false) => Some(PauseLog::Paused),
                (false, true) => Some(PauseLog::Resumed),
                _ => None,
            }
        })
    }
}

impl QueryTx {
    /// A sender with no listener and no family able to transmit, for an
    /// app fed from a capture (#471): it never opens a socket, and every
    /// `send` fails.
    pub fn offline() -> Result<Self> {
        let poll = mio::Poll::new()?;
        let waker = Arc::new(mio::Waker::new(poll.registry(), WAKER_TOKEN)?);
        let (tx, _closed) = mpsc::channel();
        Ok(Self {
            tx: Some(tx),
            waker,
            transmit: Arc::new(TransmitState::new(false, false)),
        })
    }

    /// A sender whose listener is gone (its queue closed), with both
    /// families able to transmit: every `send` fails, as after the
    /// listener thread stopped.
    #[cfg(test)]
    pub(crate) fn disconnected() -> Self {
        let poll = mio::Poll::new().expect("poll");
        let waker = Arc::new(mio::Waker::new(poll.registry(), WAKER_TOKEN).expect("waker"));
        let (tx, _closed) = mpsc::channel();
        Self {
            tx: Some(tx),
            waker,
            transmit: Arc::new(TransmitState::new(true, true)),
        }
    }

    /// A sender whose batches land on the returned receiver instead of a
    /// listener (#430), with both families able to transmit: tests read
    /// what one tick hands over without opening sockets.
    #[cfg(test)]
    pub(crate) fn capturing() -> (Self, mpsc::Receiver<QueryBatch>) {
        let poll = mio::Poll::new().expect("poll");
        let waker = Arc::new(mio::Waker::new(poll.registry(), WAKER_TOKEN).expect("waker"));
        let (tx, rx) = mpsc::channel();
        let query_tx = Self {
            tx: Some(tx),
            waker,
            transmit: Arc::new(TransmitState::new(true, true)),
        };
        (query_tx, rx)
    }

    /// The shared per-family transmit state.
    pub fn transmit(&self) -> &TransmitState {
        &self.transmit
    }

    /// Queue a batch of questions and wake the listener. Returns `true`
    /// when the listener accepted it — the transport may still fail to
    /// send (encode error, closed socket), which is logged on the send
    /// path and cannot be reflected here. Wakes may coalesce: the queue
    /// is the source of truth, drained on every loop pass.
    pub fn send(&self, batch: QueryBatch) -> bool {
        if self.tx.as_ref().is_none_or(|tx| tx.send(batch).is_err()) {
            return false;
        }
        if let Err(e) = self.waker.wake() {
            log::warn!("mex: cannot wake listener: {e}");
        }
        true
    }
}

/// Dropping the sender stops the listener: the closed queue is seen on
/// the wake, so the thread exits and closes its sockets with the app
/// instead of on the next datagram, which may never come.
impl Drop for QueryTx {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Err(e) = self.waker.wake() {
            log::warn!("mex: cannot wake listener to stop: {e}");
        }
    }
}

/// Refused-packet accounting shared with the App thread: RFC 6762 §11
/// off-link discards plus messages the DNS codec cannot decode at all.
/// The listener only bumps these; rendering reads them.
#[derive(Debug, Default)]
pub struct DropStats {
    count: AtomicU64,
    last: Mutex<Option<(SocketAddr, Instant)>>,
    malformed: AtomicU64,
    malformed_last: Mutex<Option<(SocketAddr, Instant)>>,
}

impl DropStats {
    pub fn note(&self, source: SocketAddr) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last) = self.last.lock() {
            *last = Some((source, Instant::now()));
        }
    }

    pub fn total(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    pub fn last(&self) -> Option<(SocketAddr, Instant)> {
        self.last.lock().ok().and_then(|last| *last)
    }

    /// A datagram that failed message-level decode: no event, no records,
    /// nothing for the browser to file. Counted so a garbage storm is
    /// distinguishable from a quiet network.
    pub fn note_malformed(&self, source: SocketAddr) {
        self.malformed.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last) = self.malformed_last.lock() {
            *last = Some((source, Instant::now()));
        }
    }

    pub fn malformed_total(&self) -> u64 {
        self.malformed.load(Ordering::Relaxed)
    }

    pub fn malformed_last(&self) -> Option<(SocketAddr, Instant)> {
        self.malformed_last.lock().ok().and_then(|last| *last)
    }
}

/// What `spawn` hands the app: received packets and our own sent copies
/// arrive on separate channels.
pub type Spawned = (
    QueryTx,
    mpsc::Receiver<Event>,
    mpsc::Receiver<OwnSend>,
    Arc<DropStats>,
);

pub fn spawn(selection: Option<HashSet<String>>) -> Result<Spawned> {
    let (tx, rx) = mpsc::channel();
    let (own_tx, own_rx) = mpsc::channel();
    let (query_tx, query_rx) = mpsc::channel();
    let drops = Arc::new(DropStats::default());
    let poll = mio::Poll::new()?;
    let waker = Arc::new(mio::Waker::new(poll.registry(), WAKER_TOKEN)?);
    // Each family opens on its own: one failing (e.g. IPv6 disabled)
    // leaves the other running, logged once.
    let v4 = FamilySocket::open(Family::V4, poll.registry());
    let v6 = FamilySocket::open(Family::V6, poll.registry());
    require_transport(v4.is_some(), v6.is_some())?;
    let transmit = Arc::new(TransmitState::new(v4.is_some(), v6.is_some()));
    let shared = SharedWithApp {
        drops: drops.clone(),
        transmit: transmit.clone(),
        waker: waker.clone(),
        own_sends: own_tx,
    };
    let mut listener = Listener::new(poll, v4, v6, tx, query_rx, shared, selection);
    // First interface refresh before returning: the transmit flags then
    // reflect usable interfaces by the app's first tick, so no startup query
    // is counted as sent while nothing can transmit.
    listener.refresh();
    listener.next_maintenance = Instant::now() + IFACE_REFRESH;
    thread::spawn(move || listener.run());
    Ok((
        QueryTx {
            tx: Some(query_tx),
            waker,
            transmit,
        },
        rx,
        own_rx,
        drops,
    ))
}

/// Uncompressed wire form of a test packet, with the QU and cache-flush
/// bits simple-dns writes only in its mDNS mode.
#[cfg(test)]
pub(crate) fn mdns_bytes(packet: &Packet<'_>) -> Vec<u8> {
    packet
        .build_bytes_vec_with(WritingOptions::new().mdns(true))
        .unwrap()
}

#[cfg(test)]
mod tests;
