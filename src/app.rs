// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use crate::browse::rtype;
use denials::AddressDenials;
#[cfg(test)]
use filter::FilterQuery;
pub use filter::Filters;
use filter::HostFields;
pub use filter::MatchTier;
use findings::OwnerFindings;
pub use layout::{DrawnRows, Layout};
use schedule::Scheduler;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub use view_state::ViewState;

use anyhow::Result;
use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use ratatui::layout::Rect;
use simple_dns::TYPE;

use crate::anomalies;
use crate::browse;
use crate::browse::{is_enum_name, ENUM_SERVICE};
use crate::devices::AddressBook;
use crate::dump;
use crate::ui;

/// Pane with keyboard focus: Tab cycles the service list, the two
/// record tables, and the hex dump. Arrows and j/k navigate inside the
/// focused pane; the hex pane has no cursor, so its keys scroll.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Focus {
    #[default]
    Services,
    Answers,
    Questions,
    Hex,
}

/// Mouse pointer shape the app wants the terminal to show (#691): a
/// resize pointer over a grabbable seam or during its drag, the
/// terminal's default everywhere else.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PointerShape {
    #[default]
    Default,
    /// Left-right: the Hosts | detail seam.
    ColResize,
    /// Up-down: the Answers / Questions and Questions / Hex seams.
    RowResize,
}

/// Which pane divider is being dragged (or hovered) with the mouse.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DragMode {
    #[default]
    None,
    Vertical,
    /// Answers | Questions.
    HorizUpper,
    /// Questions | Hex.
    HorizLower,
}

#[derive(Clone, PartialEq, Eq)]
pub enum DisplayItem {
    Host {
        label: String,
    },
    Instance {
        index: usize,
    },
    Enum {
        index: usize,
    },
    /// The selectable row under the `(unattributed)` group: findings
    /// whose evidence names no known service, host or enumeration row.
    Unattributed,
}

/// One Hosts-pane group: its header label and the rows it lists.
pub type HostGroup = (String, Vec<DisplayItem>);

/// Row selected by the j/k cursor in the Records table.
pub enum DetailEntry<'a> {
    Record(&'a browse::RawRecord),
    Question {
        name: &'a str,
        rtype_str: &'a str,
        raw: &'a [u8],
        source: &'a std::net::SocketAddr,
    },
}

/// Liveness of a record row for finding purposes. Goodbye rows (TTL 0)
/// and rows past their TTL carry no findings: only live rows get a
/// marker or finding child rows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordLiveness {
    Live,
    Goodbye,
    Expired,
}

/// Liveness of one record row, shared by the finding filter, the pane
/// copy, and the diagnostics counts so the three cannot disagree about
/// what counts as gone.
pub(crate) fn record_liveness(rec: &browse::RawRecord) -> RecordLiveness {
    if rec.ttl == 0 {
        RecordLiveness::Goodbye
    } else if !rec.is_live() {
        RecordLiveness::Expired
    } else {
        RecordLiveness::Live
    }
}

/// Identity of one expandable TXT row: per interface, like every row (#264).
type TxtKey = (String, String, std::net::SocketAddr, u32);

/// Identity of a detail row (record or question), so the cursor and
/// clicks survive resorting of the table (TTL countdowns, re-announcements
/// and new questions constantly reshuffle rows; #413). Matches the dedup
/// identities used at ingest; resolve it with `App::position_of_detail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailCursorKey {
    Record {
        name: String,
        rtype: u16,
        rdata: String,
        source: std::net::SocketAddr,
        ifindex: u32,
    },
    Question {
        name: String,
        rtype: String,
        source: std::net::SocketAddr,
    },
}

impl DetailCursorKey {
    /// Identity of a record row.
    pub fn record(r: &browse::RawRecord) -> Self {
        Self::Record {
            name: r.name.clone(),
            rtype: r.rtype,
            rdata: r.rdata.clone(),
            source: r.source,
            ifindex: r.ifindex,
        }
    }

    /// Identity of a question row.
    pub fn question(name: &str, rtype: &str, source: std::net::SocketAddr) -> Self {
        Self::Question {
            name: name.to_string(),
            rtype: rtype.to_string(),
            source,
        }
    }

    /// Whether `r` is this record row, by the ingest identities: the
    /// owner name folds ASCII case (`push_record`), and so does a PTR
    /// target, a name (enum rows replace by `same_ptr_target`). Other
    /// rdata compares exactly (TXT data is case-sensitive).
    fn is_record(&self, r: &browse::RawRecord) -> bool {
        match self {
            Self::Record {
                name,
                rtype,
                rdata,
                source,
                ifindex,
            } => {
                r.name.eq_ignore_ascii_case(name)
                    && r.rtype == *rtype
                    && same_rdata(*rtype, &r.rdata, rdata)
                    && r.source == *source
                    && r.ifindex == *ifindex
            }
            Self::Question { .. } => false,
        }
    }

    /// Whether two identities name the same row, by the rules that
    /// resolve them: names fold ASCII case (`is_record`; question rows
    /// as in `file_question_row`).
    pub fn same_row(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Record {
                    name,
                    rtype,
                    rdata,
                    source,
                    ifindex,
                },
                Self::Record {
                    name: n,
                    rtype: t,
                    rdata: d,
                    source: s,
                    ifindex: i,
                },
            ) => {
                name.eq_ignore_ascii_case(n)
                    && rtype == t
                    && same_rdata(*rtype, rdata, d)
                    && source == s
                    && ifindex == i
            }
            (
                Self::Question {
                    name,
                    rtype,
                    source,
                },
                Self::Question {
                    name: n,
                    rtype: t,
                    source: s,
                },
            ) => name.eq_ignore_ascii_case(n) && rtype == t && source == s,
            _ => false,
        }
    }

    /// Whether this question row is `(name, rtype, source)`: the name
    /// folds ASCII case, as `file_question_row` files it.
    fn is_question(&self, name: &str, rtype: &str, source: std::net::SocketAddr) -> bool {
        match self {
            Self::Question {
                name: n,
                rtype: t,
                source: s,
            } => n.eq_ignore_ascii_case(name) && t == rtype && *s == source,
            Self::Record { .. } => false,
        }
    }
}

/// Whether two rdata strings of type `rtype` are the same row's: a PTR
/// target is a name and folds ASCII case, any other rdata is exact.
fn same_rdata(rtype: u16, a: &str, b: &str) -> bool {
    if rtype == rtype::PTR {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

struct UnresolvedInstance {
    instance: String,
    service_type: String,
    subtypes: Vec<Vec<u8>>,
    questions: Vec<QuestionRow>,
    /// Rows evicted by the safety cap (`QUESTION_CAP`) inside the
    /// question window; surfaced in dumps so a capped list is never
    /// mistaken for a complete one. Age-outs don't count.
    pub questions_dropped: u64,
    last_seen: Instant,
}

/// One Questions-pane row: one querier asking one name and type, as of
/// its latest asking. `SELF_SOURCE` marks our own inferred sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionRow {
    /// The asked name, in the latest asking's case.
    pub name: String,
    /// The asked type's label (`PTR`, `SRV`, …).
    pub rtype_str: String,
    /// The querier (`SELF_SOURCE` for our own sends).
    pub source: std::net::SocketAddr,
    /// When it was last asked.
    pub at: Instant,
    /// The latest asking's query packet, for the Hex pane.
    pub bytes: Vec<u8>,
    /// The interface the latest asking came in on: name (empty when it
    /// never resolved) and kernel index (#612). Empty and 0 for our own
    /// sends. Only inference evidence for the address book reads it.
    pub iface: String,
    pub ifindex: u32,
}

/// `rows` sorted by type, then newest first — mirroring how answers
/// sort by type. Reverse age keeps the freshest query for each type on
/// top while the cursor identity (name/type/source) stays stable.
fn ordered_questions(rows: &[QuestionRow]) -> Vec<&QuestionRow> {
    let mut out: Vec<_> = rows.iter().collect();
    out.sort_by(|a, b| {
        (&a.rtype_str, std::cmp::Reverse(a.at), a.source, &a.name).cmp(&(
            &b.rtype_str,
            std::cmp::Reverse(b.at),
            b.source,
            &b.name,
        ))
    });
    out
}

/// What the latest query activity for an interest was: we transmitted
/// it on schedule, the user sent it by hand (`r`, #394), §7.3
/// suppression stood in for it, or a remote querier asked it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QueryOrigin {
    Transmitted,
    Manual,
    Suppressed,
    Observed,
}

impl QueryOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            QueryOrigin::Transmitted => "transmitted",
            QueryOrigin::Manual => "manual",
            QueryOrigin::Suppressed => "suppressed",
            QueryOrigin::Observed => "observed",
        }
    }
}

/// One of our own query events, as `note_query` records it: a scheduled
/// transmit, a manual (`r`) transmit, or a §7.3 suppression. Observed
/// remote questions are not ours and go through `note_observed`, so
/// they cannot be passed here (#396).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum OwnQuery {
    Transmitted,
    Manual,
    Suppressed,
}

/// Which schedule owns an interest's next query: the cache maintenance
/// query, the continuous query, neither (terminal), or — while a
/// transmit hold keeps every schedule from sending — the continuous
/// query still owning it, paused. Read from the live
/// `maintenance`/`continuous` maps, never stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimerKind {
    Maintenance,
    Continuous,
    Paused,
    Expired,
}

impl TimerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            // The cache-refresh word is the display name of cache
            // maintenance (#548): the glossary term stays "cache
            // maintenance", the timer says what the user sees happen.
            TimerKind::Maintenance => "cache refresh",
            TimerKind::Continuous => "continuous",
            // A continuous interest during a transmit hold: its schedule
            // is still the one that owns it, no send is due (RFC 6762
            // §5.2 pauses), and "expired" would claim the demand lapsed.
            TimerKind::Paused => "paused",
            TimerKind::Expired => "expired",
        }
    }
}

/// Lifecycle of an interest's maintenance demand: a pending maintenance query was
/// sent or suppressed, a fresh answer arrived, or the interest went
/// quiet with nothing to show for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InterestStatus {
    Transmitted,
    Suppressed,
    Answered,
    Abandoned,
}

impl InterestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            InterestStatus::Transmitted => "transmitted",
            InterestStatus::Suppressed => "suppressed",
            InterestStatus::Answered => "answered",
            InterestStatus::Abandoned => "abandoned",
        }
    }
}

/// Computed per-interest query snapshot for dumps and the TUI: last
/// query event, maintenance attempt count, next deadline, owning timer,
/// and lifecycle status. Schedules stay authoritative in
/// `maintenance`/`continuous`; nothing here is stored.
struct InterestView {
    state: Option<InterestQueryState>,
    attempt: u8,
    next_due: Option<Instant>,
    timer: TimerKind,
    status: InterestStatus,
    /// The interfaces a continuous DUE asks, when fewer than every usable interface
    /// (#510); empty for a continuous query on every interface, or no continuous DUE.
    continuous_ifaces: Vec<String>,
    /// The interfaces whose next send asks QU — an interface startup's
    /// first send after the interface became usable (RFC 6762 §5.4,
    /// #533), or the startup batch's own tick for enumeration. Only
    /// these are QU: a QM tick due beside them must not borrow the
    /// mark. Cleared with `continuous_ifaces` when no continuous DUE.
    startup_qu_ifaces: Vec<String>,
}

impl InterestView {
    fn origin(&self) -> Option<QueryOrigin> {
        self.state.as_ref().and_then(|s| s.last().map(|(o, _)| o))
    }

    fn last_at(&self) -> Option<Instant> {
        self.state.as_ref().and_then(|s| s.last().map(|(_, t)| t))
    }

    fn observed(&self) -> Option<&ObservedQuery> {
        self.state.as_ref().and_then(|s| s.observed.as_ref())
    }

    /// Timestamp of the latest event of one origin, if any.
    fn at(&self, origin: QueryOrigin) -> Option<Instant> {
        let s = self.state.as_ref()?;
        match origin {
            QueryOrigin::Transmitted => s.transmitted,
            QueryOrigin::Manual => s.manual,
            QueryOrigin::Suppressed => s.suppressed,
            QueryOrigin::Observed => s.observed.as_ref().map(|o| o.at),
        }
    }
}

/// One observed remote question: when, from whom, on which interface.
#[derive(Clone, Debug)]
struct ObservedQuery {
    at: Instant,
    from: std::net::SocketAddr,
    iface: String,
}

/// Render-ready per-interest LAST summary for the Questions pane: when
/// mex last acted on the question. The schedule itself (which timer
/// owns it, when it next sends, on which interfaces) lives in the
/// scheduler overlay's rows (#548); ui.rs stays rendering-only.
#[derive(Clone, Debug)]
pub struct InterestSummary {
    /// Instant of our last transmitted query for this interest, if any.
    pub last_transmitted_at: Option<Instant>,
    /// Instant of our last §7.3-suppressed query for this interest, if any.
    pub last_suppressed_at: Option<Instant>,
    /// Instant of our last manual (`r`) query, if any. A manual send is
    /// also a transmit: when it equals `last_transmitted_at`, the
    /// latest transmit was the manual one.
    pub last_manual_at: Option<Instant>,
}

/// One render-ready row of the scheduler overlay (#548): an interest
/// with the schedule that asks it. All schedule lookups and cell
/// composition happen on `App`; the UI only lays the cells out.
#[derive(Clone, Debug)]
pub struct SchedulerRow {
    /// Record type label (PTR, SRV, …).
    pub rtype_str: String,
    /// Display name, unescaped with the root dot: wire case where the
    /// continuous query keeps it, the scheduler's ASCII-folded key
    /// otherwise.
    pub name: String,
    /// The row's timer word, drawn as its overlay section (#548):
    /// `continuous`, `cache refresh` (the display name of cache
    /// maintenance), or `expired` — only for a lapsed local demand
    /// (DUE's rule; interests mex never scheduled never become rows).
    pub timer: String,
    /// Seconds until the next send, when a schedule owns the row.
    pub due_in_secs: Option<u64>,
    /// ATTEMPT cell: maintenance attempts spent of the RFC 6762 §5.2
    /// four (`n/4`), an em dash unless cache maintenance owns the row.
    pub attempt: String,
    /// The interfaces the next send asks, when fewer than every usable
    /// one (#510); empty when it asks them all, or asks nothing.
    pub ifaces: Vec<String>,
    /// The interfaces among those whose next send asks QU (RFC 6762
    /// §5.4, #533) — marked per name, so a QM tick due beside a QU
    /// startup never borrows the mark.
    pub qu_ifaces: Vec<String>,
}

/// Live scheduler summary for the overlay's title (#548): the counts
/// themselves live on the section headers, where they match the rows
/// each lists; the title keeps only what no section can say.
#[derive(Clone, Copy, Debug)]
pub struct SchedulerSummary {
    /// No IP family can send: both schedules hold.
    pub transmit_hold: bool,
}

/// Per-interest query provenance: when we last transmitted, last stood
/// down to §7.3 suppression, and last saw a remote querier ask. Keyed
/// like `continuous` by (lowercased name, type) — see
/// `provenance_key`. Schedules stay authoritative in
/// `maintenance`/`continuous`; this records what *happened* so dumps and
/// the TUI can tell a sent maintenance query from suppression and from someone
/// else's question.
#[derive(Clone, Debug, Default)]
struct InterestQueryState {
    /// Latest transmit, scheduled or manual.
    transmitted: Option<Instant>,
    transmitted_interfaces: String,
    /// Latest manual transmit (#394); also stamped into `transmitted`.
    manual: Option<Instant>,
    suppressed: Option<Instant>,
    observed: Option<ObservedQuery>,
}

impl InterestQueryState {
    /// Latest query event and its kind, if any.
    fn last(&self) -> Option<(QueryOrigin, Instant)> {
        [
            (QueryOrigin::Transmitted, self.transmitted),
            // After Transmitted: on the tie a manual send leaves (both
            // stamped), `max_by_key` keeps the later entry, Manual.
            (QueryOrigin::Manual, self.manual),
            (QueryOrigin::Suppressed, self.suppressed),
            (QueryOrigin::Observed, self.observed.as_ref().map(|o| o.at)),
        ]
        .into_iter()
        .filter_map(|(o, t)| t.map(|t| (o, t)))
        .max_by_key(|(_, t)| *t)
    }
}

/// How long provenance survives for an interest nothing kept owns, so a
/// recently ended one still reports its terminal state in dumps. The
/// interests of kept services and hosts, gone ones included (#531),
/// keep theirs for the session.
const INTEREST_GRACE: Duration = Duration::from_secs(120);

/// Continuous query state per (name, type), RFC 6762 §5.2: first query
/// after 20-120ms, then >=1s, doubling each time, capped at 1/hour.
struct ContinuousQuery {
    next_due: Instant,
    interval: Duration,
    /// Name as sent on the wire (original case). The map key is
    /// normalized to lowercase for host names so lookups dedup
    /// case-insensitively, but the query itself keeps wire case.
    qname: String,
}

/// A question's startup query on one newly usable interface (#441): asked
/// there alone, doubling until it catches up with the question's query.
pub(super) struct InterfaceStartup {
    pub(super) next_due: Instant,
    pub(super) interval: Duration,
    /// Its next send asks QU (RFC 6762 §5.4, interface activation): the
    /// first send of an enumeration or browse startup begun because the
    /// interface became usable (#533), as mex's startup batch does. Later
    /// sends, and SRV/TXT/address startups, ask QM.
    pub(super) qu: bool,
}

/// Small xorshift-style helper so query jitter does not need a new
/// dependency. Seeded from wall-clock time plus an atomic counter.
fn rand_u32() -> u32 {
    static CTR: AtomicU64 = AtomicU64::new(0);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() ^ (d.subsec_nanos() as u64))
        .unwrap_or(0x9e3779b9);
    let c = CTR.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
    let mut x = t.wrapping_add(c).wrapping_add(0x9e3779b97f4a7c15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    (x >> 32) as u32
}

/// Inclusive random range for scheduling jitter.
fn rand_range(lo_ms: u64, hi_ms: u64) -> Duration {
    let span = hi_ms.saturating_sub(lo_ms).saturating_add(1).max(1);
    Duration::from_millis(lo_ms + (rand_u32() as u64 % span))
}

/// Group key of the selectable enumeration row in the Hosts pane. Ends
/// in a dot, which no host key does (`host_key` strips trailing dots):
/// a host named `(enumeration).` must never share this group.
pub const ENUM_HOST: &str = "(enumeration).";
/// Group key of the `(unattributed)` findings row in the Hosts pane,
/// present only while such findings exist; dotted like `ENUM_HOST`.
pub const UNATTRIBUTED_HOST: &str = "(unattributed).";
/// The names shown for the two built-in groups.
pub const ENUM_GROUP_NAME: &str = "(enumeration)";
pub const UNATTRIBUTED_GROUP_NAME: &str = "(unattributed)";

/// Whether `rec` is a unique answer, the complete answer to its question
/// (RFC 6762 §7.1: a querier holding one "has no reason to be sending the
/// query at all"): it carries the cache-flush bit, or its type is unique
/// by definition, SRV and TXT (DNS-SD) or A/AAAA (one host's addresses),
/// which some responders send without the bit (#438). PTR stays shared.
fn is_unique_answer(rec: &browse::RawRecord) -> bool {
    rec.flush_bit || matches!(rec.rtype, rtype::A | rtype::TXT | rtype::AAAA | rtype::SRV)
}

fn same_ptr_target(a: &browse::RawRecord, b: &browse::RawRecord) -> bool {
    match (&a.ptr_target_labels, &b.ptr_target_labels) {
        (Some(a), Some(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
        }
        (None, None) => a.rdata.eq_ignore_ascii_case(&b.rdata),
        _ => false,
    }
}

fn subtype_owner_parts(rec: &browse::RawRecord) -> Option<(Vec<u8>, String)> {
    let fallback_labels = if rec.owner_labels.is_empty() {
        browse::presentation_labels(&rec.name)
            .into_iter()
            .map(String::into_bytes)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let labels = if rec.owner_labels.is_empty() {
        fallback_labels.as_slice()
    } else {
        rec.owner_labels.as_slice()
    };
    let [subtype, sub_keyword, service, protocol, local] = labels else {
        return None;
    };
    if !browse::is_sub_label(sub_keyword) {
        return None;
    }

    let service_type = [service, protocol, local]
        .iter()
        .map(|label| browse::escape_label(&String::from_utf8_lossy(label)))
        .collect::<Vec<_>>()
        .join(".");
    Some((subtype.clone(), service_type))
}

fn srv_target(rdata: &str) -> Option<&str> {
    let target = rdata.splitn(4, ' ').nth(3)?.trim().trim_end_matches('.');
    (!target.is_empty()).then_some(target)
}

/// Maximum interval between continuous queries (RFC 6762 §5.2 steady state).
const MAX_CONTINUOUS_INTERVAL: Duration = Duration::from_secs(3600);
/// Minimum gap between a manual query and any earlier send of the same
/// question (#394; RFC 6762 §5.2 spacing).
const MANUAL_QUERY_SPACING: Duration = Duration::from_secs(1);
/// Local address refresh is unrelated to querying; keep it on its own timer.
const LOCAL_IPS_REFRESH: Duration = Duration::from_secs(10);

/// Sentinel querier address marking questions inferred from our own send
/// path (our own looped-back copies are dropped by the listener, so our
/// transmissions never arrive as events). Port 0 can never be a real mDNS
/// querier.
pub const SELF_SOURCE: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// How `SELF_SOURCE` is spelled wherever a querier is shown (Questions
/// pane, state dump), instead of the meaningless `0.0.0.0:0`.
pub const SELF_SOURCE_LABEL: &str = "self";

/// Whether a record `elapsed` seconds old has reached its 80%-TTL cache maintenance
/// window (RFC 6762 §5.2). Widened to u64: TTLs are unbounded u32 from the
/// wire, so `ttl * 4` would overflow for TTLs of 2^30 s or more.
fn in_maintenance_window(elapsed: u32, ttl: u32) -> bool {
    u64::from(elapsed) * 5 >= u64::from(ttl) * 4
}

/// Identity of one cached row for maintenance bookkeeping: maintenance key, then
/// source, rdata and receive time. A re-announcement replaces the row
/// with a new `received_at`, so it gets a fresh identity.
type MaintenanceRow = (String, u16, std::net::SocketAddr, String, Instant);

/// A row inside its maintenance window this pass: identity, TTL, and
/// whether its own next attempt is due.
type PendingRow = (MaintenanceRow, u32, bool);

/// Maintenance progress of one cached row: queries so far (sent or
/// suppressed) and when the next one is due.
#[derive(Clone, Copy, Debug)]
struct RowMaintenance {
    next_due: Instant,
    attempts: u8,
}

/// Maintenance queries per row before it is left to expire (RFC 6762 §5.2).
const MAINTENANCE_ATTEMPTS: u8 = 4;

fn maintenance_row(rec: &browse::RawRecord) -> MaintenanceRow {
    (
        rec.name.trim_end_matches('.').to_string(),
        rec.rtype,
        rec.source,
        rec.rdata.clone(),
        rec.received_at,
    )
}

/// When a row's first cache maintenance falls due: at 80% of its TTL.
fn first_maintenance_at(rec: &browse::RawRecord) -> Instant {
    rec.received_at + Duration::from_millis(u64::from(rec.ttl) * 800)
}

/// How far ahead a host's refresh round pulls in its other questions
/// (#559): 2% of the TTL, the §5.2 variation. No floor: a lead longer
/// than the 5% between attempts would let a short-TTL row be pulled in
/// again and again and spend its attempts before its own 80% point.
fn group_lead(ttl: u32) -> Duration {
    Duration::from_millis(u64::from(ttl) * 20)
}

/// Cache-maintenance spacing: 5% of the TTL plus 0-2% random variation, so
/// queries land at ~80/85/90/95% with 80-82/85-87/90-92/95-97% jitter
/// (RFC 6762 §5.2). No 1s floor: the >=1s rule governs the continuous
/// query, while cache maintenance must still hit its windows for small TTLs.
fn maintenance_step(ttl_secs: u32, jitter_pct: u32) -> Duration {
    let step_millis = (ttl_secs as u64) * 50 + (ttl_secs as u64) * (jitter_pct as u64) / 10;
    Duration::from_millis(step_millis.max(1))
}

/// How long a duplicate QM question suppresses our own send (RFC 6762
/// §7.3). Checked only when our query is due, so this is the window for
/// near-simultaneous queries from multiple queriers.
const DUPLICATE_WINDOW: Duration = Duration::from_secs(2);

/// How long after a question a unicast-style response is still
/// attributed to it. RFC 6762 §6 delays responses by at most ~500ms
/// (aggregation), so 1s covers every compliant responder without
/// reaching back to an unrelated earlier question.
const TRIGGER_WINDOW: Duration = Duration::from_secs(1);
/// Packet arrival times older than this are dropped from the rate window.
const DIAGNOSTICS_WINDOW: Duration = Duration::from_secs(300);

/// Bound on out-of-scope sightings, so a peer flooding distinct
/// unsupported records cannot grow state without limit. The oldest is
/// evicted first and counted in `DiagnosticsCounters::sightings_dropped`.
const SIGHTINGS_CAP: usize = 256;

/// Most distinct packet sources counted in `DiagnosticsCounters::source_rx`.
/// The overlay shows only the top talkers; the cap keeps spoofed or
/// churning source addresses from growing the map without bound.
const SOURCE_RX_CAP: usize = 256;
/// Our own sent query copies kept for the multicast-rate check (#431):
/// twice the 2000 retained packets, so a busy round of ours on several
/// interfaces still covers the whole retained window.
const OWN_SENDS_CAP: usize = 4000;

/// How long a Questions-pane row lives after its querier last asked
/// (#238). Equal to the long mDNS TTL (4500 s): our own steady demand
/// (continuous querying capped hourly, cache maintenance at 80–95% of a 4500 s
/// TTL) and any well-behaved steady querier re-ask inside it, so their
/// rows don't flicker out between asks. Revisit if either changes.
pub(crate) const QUESTION_WINDOW: Duration = Duration::from_secs(4500);

/// How many valid packets the analyzer's window keeps.
const RETAINED_PACKETS: usize = 2000;

/// How many ignored packets (`App::ignored_events`) are kept for the hex
/// pane, apart from the retained packets (#452).
const IGNORED_PACKETS: usize = 200;

/// Safety cap per Questions list inside the window: bounds memory
/// against floods of distinct queriers. Only these evictions count as
/// drops (`questions_dropped`); ageing out is expected, not truncation.
const QUESTION_CAP: usize = 100;

/// How long an out-of-scope question sighting lives after its last ask.
/// Questions carry no TTL, so this is a fixed lifetime of its own. An
/// unowned in-scope question (#429) lives as long as a Questions row
/// (`QUESTION_WINDOW`) instead, so a storm keeps its rate finding
/// whether or not a service owns the name.
const QUESTION_SIGHTING_LIFETIME: Duration = Duration::from_secs(120);

/// Where an out-of-scope sighting came from: it decides lifetime,
/// goodbye handling and which analyzer checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SightingKind {
    /// A record in a response (answer, authority or additional).
    Response,
    /// A known answer carried in a query (RFC 6762 §7.1): a belief, so
    /// never a goodbye; its finding names the Known-Answer section.
    KnownAnswer,
    /// An observed question.
    Question,
}

/// One out-of-scope record or question, or an unowned in-scope
/// question (#429). Records carry only
/// `rdlength=<n>` as rdata and no wire bytes (see `browse::record_row`).
/// No owner is stored: attribution runs at analysis time
/// (`App::sighting_owners`), so a host that appears later still claims
/// its earlier sightings.
#[derive(Debug, Clone)]
struct Sighting {
    kind: SightingKind,
    rec: browse::RawRecord,
}

impl Sighting {
    fn is_live(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.rec.received_at);
        match self.kind {
            SightingKind::Question if anomalies::is_mdns_question_type(self.rec.rtype) => {
                age <= QUESTION_WINDOW
            }
            SightingKind::Question => age < QUESTION_SIGHTING_LIFETIME,
            SightingKind::Response | SightingKind::KnownAnswer => {
                self.rec.ttl > 0 && age.as_secs() <= u64::from(self.rec.ttl)
            }
        }
    }

    /// The record a goodbye withdraws: same kind, owner, type, source
    /// and ingress interface, in any response context. The interface counts
    /// because an IPv4 source carries no scope: the same address on two
    /// interfaces is two responders, each with its own finding.
    fn same_record(&self, kind: SightingKind, rec: &browse::RawRecord) -> bool {
        self.kind == kind
            && self.rec.rtype == rec.rtype
            && self.rec.source == rec.source
            && self.rec.ifindex == rec.ifindex
            && self.rec.name.eq_ignore_ascii_case(&rec.name)
    }

    /// Dedup identity without rdata: a newer sighting of the same record
    /// in the same response context (section, multicast vs unicast)
    /// replaces the older one (e.g. SOA serial bumps). Contexts stay
    /// apart because they carry different verdicts (e.g. SOA in
    /// Authority vs Additional).
    fn same_identity(&self, kind: SightingKind, rec: &browse::RawRecord) -> bool {
        self.same_record(kind, rec)
            && self.rec.section == rec.section
            && self.rec.dst_is_multicast == rec.dst_is_multicast
    }
}

/// Lowercased presentation-form service name (`browse::instance_name`,
/// instance label escaped), the identity address denials use.
fn service_key(instance: &str, service_type: &str) -> String {
    crate::browse::instance_name(instance, service_type).to_ascii_lowercase()
}

/// Cumulative v2 traffic/query counters for the diagnostics overlay. Derived
/// snapshot rows come from here plus live state; per-packet maps stay
/// bounded by network size (tens of responders/interfaces), and the
/// per-source map is capped at `SOURCE_RX_CAP` against spoofed sources.
#[derive(Debug, Default)]
pub struct DiagnosticsCounters {
    pub bytes_total: u64,
    pub packet_times: VecDeque<Instant>,
    pub last_packet_at: Option<Instant>,
    pub records_total: u64,
    pub records_by_type: HashMap<u16, u64>,
    pub questions_total: u64,
    pub qu_questions_seen: u64,
    pub qm_questions_seen: u64,
    pub kas_seen: u64,
    pub goodbyes_seen: u64,
    pub flush_seen: u64,
    pub iface_rx: HashMap<String, u64>,
    pub source_rx: HashMap<std::net::SocketAddr, u64>,
    pub q_sent_continuous: u64,
    pub q_sent_maintenance: u64,
    /// Queries sent by hand (`r` on a `self` question row).
    pub q_sent_manual: u64,
    pub qu_sent: u64,
    pub ka_sent: u64,
    pub suppressed_continuous: u64,
    pub suppressed_maintenance: u64,
    /// When each §7.3 suppression happened (sliding window for recency).
    pub suppressed_times: VecDeque<Instant>,
    pub services_seen_total: u64,
    pub services_expired_total: u64,
    /// Out-of-scope sightings evicted by `SIGHTINGS_CAP`.
    pub sightings_dropped: u64,
    /// Messages ignored for a non-zero OPCODE (RFC 6762 §18.3), and the
    /// last one's source and arrival.
    pub opcode_ignored: u64,
    pub opcode_ignored_last: Option<(std::net::SocketAddr, Instant)>,
}

impl DiagnosticsCounters {
    /// Count one packet from `src`. At `SOURCE_RX_CAP` distinct sources a
    /// new one evicts the quietest, so the busiest talkers stay exact.
    pub(super) fn count_source(&mut self, src: std::net::SocketAddr) {
        if !self.source_rx.contains_key(&src) && self.source_rx.len() >= SOURCE_RX_CAP {
            // At the cap the map is not empty, so a quietest source exists.
            let quietest = self
                .source_rx
                .iter()
                .min_by_key(|(_, count)| **count)
                .map(|(addr, _)| *addr);
            self.source_rx.retain(|addr, _| Some(*addr) != quietest);
        }
        *self.source_rx.entry(src).or_insert(0) += 1;
    }
}

/// What a terminal event asks of the TUI loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalAction {
    /// Applied to the app state; keep going.
    Handled,
    /// Ctrl+Z: suspend the terminal (Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Suspend,
}

/// When the TUI redraws: only when something changed (input, new
/// packets, a log popup) or the wall-clock second ticked over (TTL
/// countdowns, ages, uptime, popup expiry). The 80 ms tick itself stays
/// for query scheduling; idle ticks skip the costly frame.
#[derive(Debug)]
struct RedrawGate {
    dirty: bool,
    drawn_sec: Option<u64>,
}

impl Default for RedrawGate {
    /// The first pass always draws.
    fn default() -> Self {
        Self {
            dirty: true,
            drawn_sec: None,
        }
    }
}

impl RedrawGate {
    /// Something shown may have changed.
    fn mark(&mut self) {
        self.dirty = true;
    }

    /// Whether a frame is due at wall-clock second `sec`.
    fn due(&self, sec: u64) -> bool {
        self.dirty || self.drawn_sec != Some(sec)
    }

    /// A frame was drawn at `sec`.
    fn drawn(&mut self, sec: u64) {
        self.dirty = false;
        self.drawn_sec = Some(sec);
    }
}

/// The TUI loop's environment: terminal I/O, the redraw clock and
/// suspension. Tests drive the loop through this seam without a real
/// terminal, TTY or sleeping.
trait TuiLoop {
    /// Wall-clock seconds since the app started, for the redraw gate.
    fn now_secs(&self) -> u64;
    fn poll_event(&mut self, timeout: Duration) -> Result<bool>;
    fn read_event(&mut self) -> Result<Event>;
    fn draw(&mut self, app: &App, found: &[anomalies::Anomaly]) -> Result<()>;
    fn sync_pointer(&mut self, shape: PointerShape);
    fn suspend(&mut self) -> Result<bool>;
}

/// The real terminal-backed TUI loop environment.
struct RealTuiLoop<'a> {
    terminal: &'a mut ui::Terminal,
    start_time: Instant,
}

impl TuiLoop for RealTuiLoop<'_> {
    fn now_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    fn poll_event(&mut self, timeout: Duration) -> Result<bool> {
        Ok(event::poll(timeout)?)
    }

    fn read_event(&mut self) -> Result<Event> {
        Ok(event::read()?)
    }

    fn draw(&mut self, app: &App, found: &[anomalies::Anomaly]) -> Result<()> {
        self.terminal
            .draw(|f| ui::draw_with_findings(f, app, found))?;
        Ok(())
    }

    fn sync_pointer(&mut self, shape: PointerShape) {
        // Best effort: the pointer is only a cue, and a failed
        // write must not end the session.
        let _ = ui::sync_pointer(self.terminal, shape);
    }

    fn suspend(&mut self) -> Result<bool> {
        #[cfg(unix)]
        {
            Ok(ui::suspend(self.terminal)?)
        }
        #[cfg(not(unix))]
        {
            Ok(true)
        }
    }
}

fn fmt_age(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, secs % 3600 / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        format!("{:.1} MiB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Where an app's packets come from and its queries go: the listener's
/// channels live, a capture replay's offline (#471).
struct Transport {
    query_tx: browse::QueryTx,
    rx: mpsc::Receiver<browse::Event>,
    own_rx: mpsc::Receiver<browse::OwnSend>,
    drop_stats: Arc<browse::DropStats>,
    iface_stats: browse::InterfaceStats,
    local_ips: HashSet<std::net::IpAddr>,
}

pub struct App {
    services: Services,
    packet_count: u64,
    start_time: Instant,
    running: bool,
    /// Listen-only mode (`--passive`): never transmit queries.
    passive: bool,
    /// Finding kinds not reported (`--no-<kind>`, #506): dropped from
    /// every view and dump. Empty by default: every kind is reported.
    disabled_findings: HashSet<anomalies::AnomalyKind>,
    /// Findings below this severity are hidden (`--min-severity`, #666).
    min_severity: anomalies::Severity,
    /// Whether the analyzer runs at all (`--no-findings`, #537): off, no
    /// finding of any kind is reported and the analyzer is skipped.
    findings_enabled: bool,
    /// Explicit interface selection (`-i/--interfaces`): `None` asks on
    /// all usable interfaces; `Some` restricts joins, queries, and ingress to
    /// the named interfaces. Local-address detection stays global.
    interfaces: Option<HashSet<String>>,
    /// Cumulative v2 counters (traffic, queries, suppressions).
    diagnostics: DiagnosticsCounters,
    /// Bumped by anything that can change the list or detail selection
    /// (ingest, eviction, input); `evict_expired` re-clamps the cursors
    /// only when it moved past `clamped_gen`, not on every idle tick.
    state_gen: u64,
    clamped_gen: Option<u64>,
    /// When an idle tick last rechecked the quick filter (#618) for
    /// lapsed matches; `None` after a query change, so the next tick
    /// checks.
    filter_checked_at: Option<Instant>,
    /// Cached usable/skipped interface snapshot, refreshed on the 10s tick.
    iface_stats: browse::InterfaceStats,
    /// The usable interfaces the last eviction pass saw, each with its
    /// IPv6 index when it has one (#533): one missing from the next pass
    /// went away, and its records lapse. Empty until the first pass.
    seen_ifaces: BTreeMap<String, Option<u32>>,
    /// Tests pinned `iface_stats` to fake interfaces: a snapshot refresh (the
    /// 10 s tick, a transmit-hold resume) keeps them.
    #[cfg(test)]
    ifaces_pinned: bool,
    /// Refused-packet accounting from the listener thread (RFC 6762 §11).
    drop_stats: Arc<browse::DropStats>,
    /// Where Ctrl+J writes state dumps: the working directory (empty
    /// path) unless a test points it elsewhere.
    state_dump_dir: std::path::PathBuf,
    /// The capture being replayed (`--capture`, #471); `None` live.
    capture: Option<Arc<crate::capture::Info>>,
    /// The replay closed its channel and every event it sent was drained.
    replay_done: bool,

    rx: mpsc::Receiver<browse::Event>,
    /// Our own sent query copies, reported by the listener (#431).
    own_rx: mpsc::Receiver<browse::OwnSend>,
    /// The retained ones, in send order: no older than the second before
    /// the oldest retained packet, at most `OWN_SENDS_CAP`. Only the
    /// multicast-rate check reads them; they never displace a received
    /// packet.
    own_sends: Vec<browse::OwnSend>,
    query_tx: browse::QueryTx,
    /// The questions this tick asks (#430), sent as one batch when the
    /// tick's schedules have run (`flush_outbox`).
    outbox: browse::QueryBatch,
    /// Who claims each name, for filing our own questions (#650): set
    /// only while `send_queries` runs the schedules, built by the first
    /// question filed then, so one tick's sends share one map. `None`
    /// outside that pass: filing walks the services.
    own_question_claims: Option<OnceCell<questions::QuestionClaims>>,
    /// Whether the last analysis filed a finding under
    /// `anomalies::UNATTRIBUTED_SERVICE`, so `has_unattributed` (cheap,
    /// no analyzer run) shows the `(unattributed)` entry for findings
    /// with no sighting behind them too, such as a bursting responder
    /// that heads no host (#442). Set by `anomalies()`, which every draw
    /// runs.
    unattributed_findings: Cell<bool>,
    /// The last analysis's findings as the Hosts quick filter searches
    /// them (#618, #669), per owner: the key the badge counts by, a
    /// service id or the host header a finding was moved onto. Set by
    /// `anomalies()` beside `unattributed_findings`, after the kinds and
    /// minimum severity the user set, so the filter matches the findings
    /// the badges show.
    finding_text: RefCell<HashMap<String, OwnerFindings>>,
    /// Query scheduling state (RFC 6762 §5.2/§5.4/§7.1/§7.3); see
    /// [`Scheduler`].
    scheduler: Scheduler,
    last_ip_refresh: Instant,
    collapsed_hosts: HashSet<String>,
    /// Expanded TXT records in the Answers table, keyed by
    /// (name, rdata, source). Absent = collapsed (the default), so
    /// multi-pair TXT rows render as a single `▸ TXT` line until
    /// `Enter` expands them into `▾ TXT` plus child rows.
    expanded_txt: HashSet<TxtKey>,
    local_ips: HashSet<std::net::IpAddr>,
    detail_svc_key: Option<(String, String)>,
    detail_enum_key: Option<String>,
    /// Whether the detail cursor last synced onto `(unattributed)`.
    detail_unattributed: bool,
    detail_anchor: Option<DetailCursorKey>,
    sticky_key: Option<(String, String)>,
    sticky_enum_key: Option<String>,
    /// `(unattributed)` was the last selected target (sticky like the
    /// service and enumeration keys).
    sticky_unattributed: bool,
    /// Selectable enumeration row. Always present so our own enumeration
    /// demand has a home; answers and questions file here instead of
    /// being skipped as noise.
    enum_entries: Vec<EnumEntry>,
    unresolved_instances: UnresolvedInstances,
    /// Every in-scope record as observed, one store per kind (#456):
    /// A/AAAA and host-owned rows per host (#460), SRV, TXT and
    /// instance NSEC rows per instance (#461), PTR and subtype PTR
    /// rows per type (#462). Services, unresolved instances and
    /// enumeration rows are views over it.
    records: cache::RecordCache,
    /// The retained packets: the newest `RETAINED_PACKETS` that mDNS
    /// gives meaning, the analyzer's window and the hex pane's source.
    raw_events: Vec<browse::Event>,
    /// Packets RFC 6762 says to ignore (`Event::is_ignored`: a non-zero
    /// OPCODE, or a response with a non-zero RCODE), kept apart under
    /// their own `IGNORED_PACKETS` cap so a burst of them never pushes
    /// valid packets out of the analyzer's window (#452). Only the hex
    /// pane reads them.
    ignored_events: Vec<browse::Event>,
    /// Out-of-scope records and questions (`anomalies::is_mdns_answer_type`
    /// / `is_mdns_question_type` false), and in-scope questions no row
    /// owns (#429), kept only as evidence for findings: never Answers or
    /// Questions rows, never query drivers.
    /// Oldest first, capped at `SIGHTINGS_CAP`.
    sightings: Vec<Sighting>,
    /// Open Multipacket Known-Answer chains (RFC 6762 §7.2): a TC query
    /// and the question-less packets continuing it, per querier and
    /// interface. Keeps a continuation's known answers from being sighted
    /// as a statement of their own; the analyzer groups the same packets
    /// for `known-answer-ignored` from the retained events.
    known_answer_chains: ingest::KnownAnswerChains,
    /// NSEC address denials (#245): families kept off a service's view
    /// of its host's rows; the host's own rows stay untouched.
    address_denials: AddressDenials,
    /// Transient confirmation popup (e.g. state-dump result), shown for
    /// a few seconds and dismissed by any key.
    status_msg: Option<(String, Instant)>,
    /// Last-frame geometry and scroll offsets; see [`Layout`].
    layout: Layout,
    /// Focus, selection, pane splits and overlays; see [`ViewState`].
    view_state: ViewState,
}

/// An entry kept by its service instance: a service, or an instance
/// still waiting for its SRV.
pub(super) trait InstanceEntry {
    fn instance(&self) -> &str;
    fn service_type(&self) -> &str;
}

impl InstanceEntry for ServiceEntry {
    fn instance(&self) -> &str {
        &self.instance
    }
    fn service_type(&self) -> &str {
        &self.service_type
    }
}

impl InstanceEntry for UnresolvedInstance {
    fn instance(&self) -> &str {
        &self.instance
    }
    fn service_type(&self) -> &str {
        &self.service_type
    }
}

/// Entries in first-seen order, with an index by full instance name
/// key (#656): ingest finds a record's service or unresolved instance
/// by one lookup instead of a scan of the list. The index follows every
/// change the list allows: appending, and taking an entry out by
/// `swap_remove` (promotion). An entry's `instance` and `service_type`
/// are its identity: never write them.
pub(super) struct InstanceList<T> {
    list: Vec<T>,
    by_key: HashMap<String, usize>,
    /// The entries by bare instance label (`escape_label`, ASCII case
    /// folded), each label's in list order: several types can share one
    /// (#661).
    by_label: HashMap<String, Vec<usize>>,
}

/// The services (#656).
pub(super) type Services = InstanceList<ServiceEntry>;

/// The instances waiting for their SRV (#656).
type UnresolvedInstances = InstanceList<UnresolvedInstance>;

impl<T> Default for InstanceList<T> {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            by_key: HashMap::new(),
            by_label: HashMap::new(),
        }
    }
}

impl<T: InstanceEntry> InstanceList<T> {
    /// The index key: the full instance name as a name key, as the
    /// cache keys an instance's rows.
    fn key(instance: &str, service_type: &str) -> String {
        anomalies::name_key(&crate::browse::instance_name(instance, service_type))
    }

    fn key_of(entry: &T) -> String {
        Self::key(entry.instance(), entry.service_type())
    }

    /// The label index key: the bare instance label in presentation
    /// form, ASCII case folded.
    fn label_of(entry: &T) -> String {
        crate::browse::escape_label(entry.instance()).to_ascii_lowercase()
    }

    /// Append `entry`, returning its index.
    pub(super) fn push(&mut self, entry: T) -> usize {
        let i = self.list.len();
        let previous = self.by_key.insert(Self::key_of(&entry), i);
        // Callers push only after `position` missed this key.
        debug_assert!(previous.is_none(), "two entries share one key");
        self.by_label
            .entry(Self::label_of(&entry))
            .or_default()
            .push(i);
        self.list.push(entry);
        i
    }

    /// Take entry `i` out; the last entry moves into its place.
    pub(super) fn swap_remove(&mut self, i: usize) -> T {
        let last = self.list.len() - 1;
        let entry = self.list.swap_remove(i);
        self.by_key.remove(&Self::key_of(&entry));
        let label = Self::label_of(&entry);
        if let Some(at) = self.by_label.get_mut(&label) {
            at.retain(|&j| j != i);
            if at.is_empty() {
                self.by_label.remove(&label);
            }
        }
        if let Some(moved) = self.list.get(i) {
            self.by_key.insert(Self::key_of(moved), i);
            // The last entry took slot `i`: its label's list keeps list
            // order, so the moved index goes into its sorted place.
            if let Some(at) = self.by_label.get_mut(&Self::label_of(moved)) {
                at.retain(|&j| j != last);
                let pos = at.partition_point(|&j| j < i);
                at.insert(pos, i);
            }
        }
        entry
    }

    /// The entry of (`instance`, `service_type`), ASCII case folded.
    pub(super) fn position(&self, instance: &str, service_type: &str) -> Option<usize> {
        self.by_key(&Self::key(instance, service_type))
    }

    /// The entry whose full instance name has the name key `key`.
    pub(super) fn by_key(&self, key: &str) -> Option<usize> {
        self.by_key.get(key).copied()
    }

    /// The entries whose bare instance label (`escape_label`, ASCII case
    /// folded) is `label`, in list order.
    pub(super) fn by_label(&self, label: &str) -> &[usize] {
        self.by_label.get(label).map_or(&[], Vec::as_slice)
    }

    /// Whether some entry has the key `key`.
    pub(super) fn has_key(&self, key: &str) -> bool {
        self.by_key.contains_key(key)
    }

    /// Drop entries, for tests that stage a vanished one (mex itself
    /// keeps every service for the session, #531).
    #[cfg(test)]
    pub(super) fn retain(&mut self, f: impl FnMut(&T) -> bool) {
        self.list.retain(f);
        self.by_key = self
            .list
            .iter()
            .enumerate()
            .map(|(i, e)| (Self::key_of(e), i))
            .collect();
        self.by_label.clear();
        for (i, e) in self.list.iter().enumerate() {
            self.by_label.entry(Self::label_of(e)).or_default().push(i);
        }
    }
}

impl<T> std::ops::Deref for InstanceList<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.list
    }
}

impl<'a, T> IntoIterator for &'a InstanceList<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.list.iter()
    }
}

/// Mutable access by position only: no slice, so nothing can sort,
/// swap or drop an entry behind the index's back.
impl<T> std::ops::Index<usize> for InstanceList<T> {
    type Output = T;
    fn index(&self, i: usize) -> &T {
        &self.list[i]
    }
}

impl<T> std::ops::IndexMut<usize> for InstanceList<T> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        &mut self.list[i]
    }
}

impl<'a, T> IntoIterator for &'a mut InstanceList<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.list.iter_mut()
    }
}

impl<T> InstanceList<T> {
    pub(super) fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.list.get_mut(i)
    }

    pub(super) fn iter_mut(&mut self) -> std::slice::IterMut<'_, T> {
        self.list.iter_mut()
    }
}

pub struct ServiceEntry {
    pub instance: String,
    pub service_type: String,
    pub hostname: String,
    pub port: u16,
    pub subtypes: Vec<Vec<u8>>,
    /// Recently seen questions asking for this service:
    /// (name, type, querier, received_at, query packet bytes). Aged out
    /// after `QUESTION_WINDOW`, bounded by `QUESTION_CAP`.
    pub questions: Vec<QuestionRow>,
    pub questions_dropped: u64,
    pub last_seen: Instant,
    pub is_active: bool,
    /// When the service went gone (#531): its PTRs lapsed or said goodbye.
    /// `None` while it is live. A gone service is kept for the session.
    pub gone_since: Option<Instant>,
    /// Most recent packet that touched this service; the right panes fall
    /// back to it once the shared event buffer has moved on.
    pub last_event: Option<browse::Event>,
}

impl ServiceEntry {
    /// Mark the service gone at `now` (#531); `true` when it was live.
    pub(super) fn go(&mut self, now: Instant) -> bool {
        let was_live = self.is_active;
        self.is_active = false;
        if was_live {
            self.gone_since = Some(now);
        }
        was_live
    }

    /// Bring a gone service back to life in place (#531).
    pub(super) fn revive(&mut self) {
        self.is_active = true;
        self.gone_since = None;
    }

    pub fn ordered_questions(&self) -> Vec<&QuestionRow> {
        ordered_questions(&self.questions)
    }
}

/// One selectable enumeration row: observed answers/questions for
/// `_services._dns-sd._udp.local`.
/// Stored separately from `ServiceEntry` so enumeration never pollutes
/// service counts, expiry, or SRV/TXT/A interests. Its record rows are
/// the cache's PTR store under the enumeration name (#462); the entry
/// keeps only its questions and packet bookkeeping.
pub struct EnumEntry {
    pub name: String,
    pub questions: Vec<QuestionRow>,
    pub questions_dropped: u64,
    pub last_seen: Instant,
    pub last_event: Option<browse::Event>,
}

impl EnumEntry {
    pub fn ordered_questions(&self) -> Vec<&QuestionRow> {
        ordered_questions(&self.questions)
    }

    pub fn pane_ident(&self) -> String {
        format!("enumeration: {}", self.name.trim_end_matches('.'))
    }
}

/// Right-pane target: a real service or an enumeration row. The Answers /
/// Questions / Hex panes render through this so both kinds share one
/// cursor, one hex lookup, and one diagnostics definition.
pub enum DetailTarget<'a> {
    Service(&'a ServiceEntry),
    Enum(&'a EnumEntry),
    /// Findings with no owner: no records or questions of its own.
    Unattributed,
}

impl<'a> DetailTarget<'a> {
    /// The owner tag a record row's RDATA leads with (#684), for a row
    /// whose owner the pane header doesn't already name: a subtype PTR
    /// by its subtype (as its `subt` line reads), a reverse-mapping row
    /// by the address its name encodes (`192.168.1.3`, not
    /// `3.1.168.192.in-addr.arpa`), any other row by its owner name,
    /// unescaped as views show names, without its root dot. `None` for
    /// the target's own type, instance and host, or an enumeration
    /// row's own name, compared as held (escapes and case kept), so a
    /// name in another letter case is tagged too (RFC 6762 §16).
    pub fn owner_tag(&self, rec: &browse::RawRecord) -> Option<String> {
        let owner = browse::unrooted(&rec.name);
        let tag = || browse::unescape_name(owner);
        match self {
            DetailTarget::Service(svc) => {
                if rec.rtype == rtype::PTR {
                    if let Some((sub, _)) = subtype_owner_parts(rec) {
                        return Some(anomalies::display_subtype(&sub));
                    }
                }
                if let Some(addr) = anomalies::reverse_address(owner) {
                    return Some(addr.to_string());
                }
                let instance = browse::instance_name(&svc.instance, &svc.service_type);
                let own = [svc.service_type.as_str(), &instance, &svc.hostname];
                (!own.iter().any(|n| browse::unrooted(n) == owner)).then(tag)
            }
            DetailTarget::Enum(entry) => (browse::unrooted(&entry.name) != owner).then(tag),
            DetailTarget::Unattributed => None,
        }
    }

    pub fn ordered_questions(&self) -> Vec<&'a QuestionRow> {
        match self {
            DetailTarget::Service(s) => s.ordered_questions(),
            DetailTarget::Enum(e) => e.ordered_questions(),
            DetailTarget::Unattributed => Vec::new(),
        }
    }

    pub fn questions_len(&self) -> usize {
        match self {
            DetailTarget::Service(s) => s.questions.len(),
            DetailTarget::Enum(e) => e.questions.len(),
            DetailTarget::Unattributed => 0,
        }
    }

    pub fn last_event(&self) -> Option<&'a browse::Event> {
        match self {
            DetailTarget::Service(s) => s.last_event.as_ref(),
            DetailTarget::Enum(e) => e.last_event.as_ref(),
            DetailTarget::Unattributed => None,
        }
    }

    pub fn pane_ident(&self) -> String {
        match self {
            DetailTarget::Service(s) => {
                let host = s.hostname.trim_end_matches('.');
                if host.is_empty() {
                    s.instance.clone()
                } else if s.port > 0 {
                    format!("{} @ {}:{}", s.instance, host, s.port)
                } else {
                    format!("{} @ {host}", s.instance)
                }
            }
            DetailTarget::Enum(e) => e.pane_ident(),
            DetailTarget::Unattributed => UNATTRIBUTED_GROUP_NAME.to_string(),
        }
    }
}

/// One line of the Answers table: the single layout both rendering and
/// mouse mapping use, so they can't drift (#248).
#[derive(Debug, Clone)]
pub enum AnswerLine {
    /// Derived summary row (`srvc`, `subt`, `enum`). `live` is false
    /// for a subtype no live subtype PTR names any more (expired or
    /// withdrawn, kept for the session like its row, #531).
    Info {
        label: &'static str,
        text: String,
        live: bool,
    },
    /// Cursor-skipped header of a finding block: `service`, `host <name>`,
    /// or, in the unattributed view, the record or question name.
    Block(String),
    /// A finding shown next to its owner; `record` is the owning record's
    /// index in `ordered_answers`, `None` when it sits under a block.
    Finding {
        // Boxed: findings carry responder lists (#247), far larger than
        // the other line kinds.
        anomaly: Box<anomalies::Anomaly>,
        record: Option<usize>,
    },
    /// A record row: index into `ordered_answers` (the detail cursor's
    /// index space).
    Record(usize),
    /// One `key=value` child of a multi-pair TXT record.
    TxtPair {
        record: usize,
        pair: String,
        last: bool,
    },
}

impl AnswerLine {
    /// The record a click on this line selects, if any.
    pub fn owning_record(&self) -> Option<usize> {
        match self {
            AnswerLine::Record(i) | AnswerLine::TxtPair { record: i, .. } => Some(*i),
            AnswerLine::Finding { record, .. } => *record,
            AnswerLine::Info { .. } | AnswerLine::Block(_) => None,
        }
    }
}

/// Whether a finding is about this exact record row: same owner name,
/// type and rdata (spanning `ttl-unstable` findings carry no rdata and
/// match every row of the name and type).
fn finding_matches_record(a: &anomalies::Anomaly, rec: &browse::RawRecord) -> bool {
    // A sourced finding is about one responder's copy: another source's
    // identical row must not inherit it. Findings carry either the bare
    // socket address or the interface-qualified label.
    let same_source = a
        .source
        .as_deref()
        .is_none_or(|src| src == rec.source.to_string() || src == rec.source_label());
    same_source
        && a.rtype == Some(rec.rtype)
        && a.record_name.as_ref().is_some_and(|n| {
            n.trim_end_matches('.')
                .eq_ignore_ascii_case(rec.name.trim_end_matches('.'))
        })
        && match a.rdata.as_ref() {
            Some(rdata) => *rdata == rec.rdata,
            None => a.kind == anomalies::AnomalyKind::TtlUnstable,
        }
}

/// Whether a question finding is about this Questions row (name, type,
/// querier).
fn finding_matches_question(
    a: &anomalies::Anomaly,
    name: &str,
    rtype_str: &str,
    source: &std::net::SocketAddr,
) -> bool {
    a.kind.is_question()
        && a.rtype.is_some()
        && browse::rtype_from_str(rtype_str) == a.rtype
        && a.record_name.as_ref().is_some_and(|n| {
            n.trim_end_matches('.')
                .eq_ignore_ascii_case(name.trim_end_matches('.'))
        })
        && a.source.as_deref() == Some(source.to_string().as_str())
}

impl App {
    /// Focus, selection, pane splits and overlays; see [`ViewState`].
    pub fn view_state(&self) -> &ViewState {
        &self.view_state
    }

    /// Last-frame geometry and scroll offsets; see [`Layout`].
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn new() -> Result<Self> {
        Self::new_with(false, None)
    }

    /// Finding kinds to leave out of every view and dump
    /// (`--no-<kind>`); none by default.
    pub fn set_disabled_findings(&mut self, kinds: HashSet<anomalies::AnomalyKind>) {
        self.disabled_findings = kinds;
        self.touch();
    }

    /// Hide findings below `min` (`--min-severity`, #666), judged by each
    /// finding's own severity; `Info`, the default, hides none.
    pub fn set_min_severity(&mut self, min: anomalies::Severity) {
        self.min_severity = min;
        // The last analysis judged under the old minimum; the next one
        // decides whether `(unattributed)` still holds a shown finding.
        self.unattributed_findings.set(false);
        self.touch();
    }

    /// Turn every finding off (`--no-findings`, #537), or back on: off,
    /// the analyzer doesn't run, so no view, overlay or dump shows any.
    /// Browsing, querying and the raw evidence are unaffected.
    pub fn set_findings_enabled(&mut self, enabled: bool) {
        self.findings_enabled = enabled;
        if !enabled {
            // The last analysis may have filed a finding under
            // `(unattributed)`; none stands once findings are off.
            self.unattributed_findings.set(false);
            self.finding_text.borrow_mut().clear();
        }
        self.touch();
    }

    /// Whether findings are reported at all (`--no-findings` off).
    #[cfg(test)]
    pub fn findings_enabled(&self) -> bool {
        self.findings_enabled
    }

    /// The lowest severity still reported (`--min-severity`).
    #[cfg(test)]
    pub fn min_severity(&self) -> anomalies::Severity {
        self.min_severity
    }

    /// `passive` listens only: no QU batch, no continuous query, no
    /// cache maintenance. Everything else (ingest, expiry, display) runs
    /// as usual, so the view shows recently heard traffic decaying by
    /// TTL instead of actively maintained state.
    /// `interfaces` restricts discovery to the named interfaces (`None`
    /// asks on every usable interface).
    pub fn new_with(passive: bool, interfaces: Option<HashSet<String>>) -> Result<Self> {
        let (query_tx, rx, own_rx, drop_stats) = browse::spawn(interfaces.clone())?;
        // Tests must not depend on the host's interfaces: pin both
        // families to "can transmit"; hold tests pin their own state.
        #[cfg(test)]
        query_tx.transmit().pin(true, true);
        let iface_stats = browse::iface_stats(interfaces.as_ref());
        log::info!(
            "mex: app created (passive={}, interfaces={:?})",
            passive,
            interfaces
        );
        Ok(Self::assemble(
            passive,
            interfaces,
            Transport {
                query_tx,
                rx,
                own_rx,
                drop_stats,
                iface_stats,
                local_ips: browse::local_ips(),
            },
            None,
        ))
    }

    /// An app fed from a capture replay (#471): passive, no sockets, no
    /// host interfaces or local addresses (the capture's traffic is not this
    /// host's), events through the same drain and ingest as live ones.
    pub fn from_capture(replay: crate::capture::Replay) -> Result<Self> {
        let (_own_tx, own_rx) = mpsc::channel();
        log::info!("mex: app created from capture {}", replay.info.source);
        Ok(Self::assemble(
            true,
            None,
            Transport {
                query_tx: browse::QueryTx::offline()?,
                rx: replay.events,
                own_rx,
                drop_stats: replay.drops,
                iface_stats: browse::InterfaceStats::default(),
                local_ips: HashSet::new(),
            },
            Some(replay.info),
        ))
    }

    fn assemble(
        passive: bool,
        interfaces: Option<HashSet<String>>,
        transport: Transport,
        capture: Option<Arc<crate::capture::Info>>,
    ) -> Self {
        let Transport {
            query_tx,
            rx,
            own_rx,
            drop_stats,
            iface_stats,
            local_ips,
        } = transport;
        Self {
            view_state: ViewState::default(),
            layout: Layout::default(),
            passive,
            disabled_findings: HashSet::new(),
            min_severity: anomalies::Severity::Info,
            findings_enabled: true,
            interfaces,
            services: Services::default(),
            packet_count: 0,
            start_time: Instant::now(),
            running: true,
            rx,
            own_rx,
            own_sends: Vec::new(),
            query_tx,
            outbox: Vec::new(),
            own_question_claims: None,
            unattributed_findings: Cell::new(false),
            finding_text: RefCell::new(HashMap::new()),
            last_ip_refresh: Instant::now(),
            collapsed_hosts: HashSet::new(),
            expanded_txt: HashSet::new(),
            local_ips,
            // The Answers pane holds finding child rows (#248): it gets
            // the larger share.
            detail_svc_key: None,
            detail_enum_key: None,
            detail_unattributed: false,
            detail_anchor: None,
            sticky_key: None,
            sticky_enum_key: None,
            sticky_unattributed: false,
            enum_entries: vec![EnumEntry {
                name: ENUM_SERVICE.to_string(),
                questions: Vec::new(),
                questions_dropped: 0,
                last_seen: Instant::now(),
                last_event: None,
            }],
            unresolved_instances: UnresolvedInstances::default(),
            records: cache::RecordCache::default(),
            raw_events: Vec::new(),
            ignored_events: Vec::new(),
            sightings: Vec::new(),
            known_answer_chains: ingest::KnownAnswerChains::default(),
            address_denials: AddressDenials::default(),
            status_msg: None,
            diagnostics: DiagnosticsCounters::default(),
            scheduler: Scheduler::default(),
            state_gen: 0,
            clamped_gen: None,
            filter_checked_at: None,
            seen_ifaces: BTreeMap::new(),
            iface_stats,
            #[cfg(test)]
            ifaces_pinned: false,
            drop_stats,
            state_dump_dir: std::path::PathBuf::new(),
            capture,
            replay_done: false,
        }
    }

    pub fn run(&mut self, terminal: &mut Option<ui::Terminal>) -> Result<()> {
        log::info!("mex: run started (tui={})", terminal.is_some());
        if let Some(term) = terminal.as_mut() {
            self.run_tui(term)?;
        } else {
            self.run_headless()?;
        }
        Ok(())
    }

    fn run_tui(&mut self, terminal: &mut ui::Terminal) -> Result<()> {
        let mut io = RealTuiLoop {
            terminal,
            start_time: self.start_time,
        };
        self.run_tui_loop(&mut io)
    }

    /// The TUI event loop, parameterized over its environment so tests can
    /// drive poll, tick, draw, redraw gating and suspend decisions
    /// deterministically.
    fn run_tui_loop(&mut self, io: &mut impl TuiLoop) -> Result<()> {
        let mut redraw = RedrawGate::default();
        while self.running {
            if self.tick() {
                redraw.mark();
            }

            // Surface retained log write failures (terminal-safe: the
            // popup, not stderr, so the TUI is not corrupted).
            if let Some(msg) = crate::take_log_error() {
                self.show_status(msg);
                redraw.mark();
            }

            let sec = io.now_secs();
            if redraw.due(sec) {
                // One analysis per frame, shared with every pane that
                // marks findings; it can reorder the filtered list, so
                // it also keeps the cursor on its row.
                let found = self.prepare_draw();
                io.draw(self, &found)?;
                // Best effort: the pointer is only a cue, and a failed
                // send leaves its shape unknown, so the next frame sends
                // again. A broken stdout fails the next draw instead.
                io.sync_pointer(self.pointer_shape());
                redraw.drawn(sec);
            }

            if io.poll_event(Duration::from_millis(80))? {
                // Any input may change what is shown (keys, mouse hover,
                // resize): draw on the next pass.
                redraw.mark();
                // Drain everything pending so mouse drags stay smooth at
                // 12fps instead of handling one event per frame.
                loop {
                    let action = self.handle_terminal_event(io.read_event()?);
                    // Only Unix asks to suspend (Ctrl+Z).
                    #[cfg(unix)]
                    if action == TerminalAction::Suspend {
                        if !io.suspend()? {
                            self.running = false;
                            return Ok(());
                        }
                        // Break out to redraw immediately: the inner loop
                        // would block on `read()` until the next input
                        // event, leaving the freshly cleared screen blank.
                        break;
                    }
                    #[cfg(not(unix))]
                    let _ = action;
                    if !io.poll_event(Duration::ZERO)? {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn run_headless(&mut self) -> Result<()> {
        if self.capture.is_some() {
            log::info!("mex: started (no TUI available, replaying a capture)");
        } else {
            log::info!("mex: started (no TUI available, listening on port 5353)");
        }
        let mut logged_tens = 0;
        // Headless, a replay ends with its capture: nobody is watching.
        while self.running && !self.replay_done {
            self.tick();
            if let Some(line) = self.headless_progress(&mut logged_tens) {
                log::info!("{line}");
            }
            // Surface retained log write failures (stderr is safe here:
            // no TUI to corrupt).
            if let Some(msg) = crate::take_log_error() {
                eprintln!("mex: {msg}");
            }
            // Short tick like the TUI loop so the RFC 6762 §5.2 20-120ms
            // first-query delay is not quantized to a full second.
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// Run a capture replay to its end (#471): tick until the replay
    /// closed its channel and every event it sent was ingested. Returns
    /// at once for a live app.
    pub fn replay_to_end(&mut self) {
        if self.capture.is_none() {
            return;
        }
        loop {
            self.tick();
            if self.replay_done {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The replay's summary line, once it has ended; `None` live or while
    /// it runs.
    pub fn replay_summary(&self) -> Option<String> {
        let info = self.capture.as_ref()?;
        self.replay_done.then(|| info.line())
    }

    /// The read error that ended the replay early; `None` live, while
    /// it runs, or when it read the whole capture.
    pub fn replay_error(&self) -> Option<String> {
        self.capture.as_ref()?.error()
    }

    /// The state dump as pretty JSON (`--dump-state`, Ctrl+J).
    pub fn state_dump_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.state_dump())?)
    }

    /// One pass of background work shared by both run loops: file new
    /// packets, send due queries, expire records. Returns whether new
    /// packets arrived (the TUI then redraws).
    fn tick(&mut self) -> bool {
        let packets_before = self.packet_count;
        // The selected row by identity: a service going gone or coming
        // back reorders the Hosts pane (#531), and a new host or service
        // shifts it, so the cursor follows its item, not its old row.
        // Services are never removed, so their index is a stable identity.
        let anchor = self
            .display_items()
            .get(self.view_state.selected_display)
            .cloned();
        self.drain_events();
        self.send_queries();
        self.evict_expired();
        self.follow_selection(anchor);
        self.packet_count != packets_before
    }

    /// Flush the records of every interface that went away since the last
    /// pass (#533; RFC 6762 §10.3, cache flush on topology change): left
    /// the usable set, within the `-i` selection, at an interface refresh.
    /// What was only heard there goes gone by the usual rules (#531);
    /// copies heard on other interfaces stay live. Its address denials go
    /// too, and what was learned there (`Scheduler::forget_learned_on`).
    /// Returns the interfaces that went and the gone counts from before
    /// their flush (for the log line), `None` when none went; the first
    /// pass only learns them.
    fn follow_lost_interfaces(
        &mut self,
        now: Instant,
    ) -> Option<(Vec<String>, (usize, usize, usize))> {
        let index_of: HashMap<&str, u32> = self
            .iface_stats
            .v6
            .iter()
            .map(|(name, index)| (name.as_str(), *index))
            .collect();
        let current: BTreeMap<String, Option<u32>> = self
            .query_ifaces()
            .into_iter()
            .map(|name| {
                let index = index_of.get(name.as_str()).copied();
                (name, index)
            })
            .collect();
        let previous = std::mem::replace(&mut self.seen_ifaces, current);
        let went: Vec<(String, Option<u32>)> = previous
            .into_iter()
            .filter(|(name, _)| !self.seen_ifaces.contains_key(name))
            .collect();
        if went.is_empty() {
            return None;
        }
        let gone_before = self.gone_counts();
        let mut lost = Vec::new();
        for (name, index) in went {
            // An index still in use (the interface renamed) names another
            // interface's records now: match by name only then.
            let index = index.filter(|i| !self.seen_ifaces.values().any(|v| *v == Some(*i)));
            self.records.flush_on_topology_change(&name, index, now);
            self.address_denials.flush_on_topology_change(&name, index);
            self.scheduler.forget_learned_on(&name);
            self.touch();
            lost.push(name);
        }
        Some((lost, gone_before))
    }

    /// Put the cursor back on `anchor` (the item selected before this
    /// tick) where it now sits, when it moved; a vanished item leaves the
    /// clamped position as it is.
    fn follow_selection(&mut self, anchor: Option<DisplayItem>) {
        let Some(anchor) = anchor else { return };
        let items = self.display_items();
        let Some(pos) = items.iter().position(|it| *it == anchor) else {
            return;
        };
        if pos != self.view_state.selected_display {
            self.view_state.selected_display = pos;
            self.clamp_selection();
            self.touch();
        }
    }

    /// Show `msg` in the status line (log write failures in the TUI).
    fn show_status(&mut self, msg: String) {
        self.status_msg = Some((msg, Instant::now()));
    }

    /// Progress line for the headless log, once per ten packets:
    /// `logged_tens` holds the tens already reported, so idle ticks stay
    /// quiet and a batch jumping past a multiple of ten still reports.
    fn headless_progress(&self, logged_tens: &mut u64) -> Option<String> {
        let tens = self.packet_count / 10;
        if tens <= *logged_tens {
            return None;
        }
        *logged_tens = tens;
        Some(format!(
            "mex: {} packets, {} services seen",
            self.packet_count,
            self.services.len()
        ))
    }

    /// Apply one terminal event. Only key presses count (releases and
    /// repeats are ignored). Unix suspend precedes all key handling
    /// (even the diagnostics overlay): raw mode delivers Ctrl+Z as a
    /// key event, not SIGTSTP, so the loop must suspend the terminal.
    fn handle_terminal_event(&mut self, event: Event) -> TerminalAction {
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                #[cfg(unix)]
                if Self::is_suspend_key(&key) {
                    self.drop_drag();
                    return TerminalAction::Suspend;
                }
                self.handle_key(&key);
            }
            Event::Mouse(mouse) => self.handle_mouse(&mouse),
            Event::Resize(_, _) => self.touch(),
            Event::FocusLost => self.drop_drag(),
            _ => {}
        }
        TerminalAction::Handled
    }

    /// Take the listener's reports of our own sent copies, and keep
    /// only those a retained packet could answer: sent at most a second
    /// before the oldest one. With nothing retained yet, a reply may
    /// still come, so only the cap applies.
    fn drain_own_sends(&mut self) {
        while let Ok(sent) = self.own_rx.try_recv() {
            self.own_sends.push(sent);
        }
        if let Some(oldest) = self.raw_events.first() {
            let horizon = oldest.received_at.checked_sub(anomalies::MIN_GAP);
            let stale = self
                .own_sends
                .iter()
                .take_while(|s| horizon.is_some_and(|h| s.sent_at < h))
                .count();
            self.own_sends.drain(..stale);
        }
        if self.own_sends.len() > OWN_SENDS_CAP {
            self.own_sends.drain(..self.own_sends.len() - OWN_SENDS_CAP);
        }
    }

    fn drain_events(&mut self) {
        let mut batch: Vec<browse::Event> = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(ev) => {
                    self.packet_count += 1;
                    batch.push(ev);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                // Live, the listener only closes it as the app stops; a
                // replay closes it at the end of the capture.
                Err(mpsc::TryRecvError::Disconnected) => {
                    if !self.replay_done {
                        if let Some(info) = &self.capture {
                            self.replay_done = true;
                            let line = info.line();
                            log::info!("mex: replay finished: {line}");
                            self.show_status(format!("replay finished: {line}"));
                        }
                    }
                    break;
                }
            }
        }
        for ev in &batch {
            self.note_packet_diagnostics(ev);
            let log = if ev.is_ignored() {
                &mut self.ignored_events
            } else {
                &mut self.raw_events
            };
            log.push(ev.clone());
        }
        for (log, cap) in [
            (&mut self.raw_events, RETAINED_PACKETS),
            (&mut self.ignored_events, IGNORED_PACKETS),
        ] {
            let over = log.len().saturating_sub(cap);
            log.drain(..over);
        }
        self.drain_own_sends();
        // Prune the sliding rate windows even on idle ticks.
        while self
            .diagnostics
            .packet_times
            .front()
            .is_some_and(|t| t.elapsed() > DIAGNOSTICS_WINDOW)
        {
            self.diagnostics.packet_times.pop_front();
        }
        while self
            .diagnostics
            .suppressed_times
            .front()
            .is_some_and(|t| t.elapsed() > DIAGNOSTICS_WINDOW)
        {
            self.diagnostics.suppressed_times.pop_front();
        }

        if !batch.is_empty() {
            log::trace!("mex: drained {} packet(s)", batch.len());
        }
        for ev in &batch {
            self.ingest_event(ev);
        }
    }

    /// Display key for an ingress interface: the interface name, or the
    /// kernel index when the name never resolved.
    fn iface_key(iface: &str, ifindex: u32) -> String {
        if iface.is_empty() {
            format!("if#{ifindex}")
        } else {
            iface.to_string()
        }
    }

    /// Re-read local addresses and interface stats (the
    /// snapshot `note_query` records as a query's interfaces).
    fn refresh_iface_snapshot(&mut self) {
        self.last_ip_refresh = Instant::now();
        // A replay's traffic was captured elsewhere: this host's interfaces
        // and addresses say nothing about it.
        if self.capture.is_some() {
            return;
        }
        self.local_ips = browse::local_ips();
        #[cfg(test)]
        if self.ifaces_pinned {
            return;
        }
        self.iface_stats = browse::iface_stats(self.interfaces.as_ref());
    }

    /// Flip services with no live browse (PTR) record left to gone
    /// (#531), so a withdrawn service reads as gone even while its SRV
    /// keeps getting answered. Returns how many went. Services never
    /// enumerated (no PTR rows yet) fall back to any-record liveness,
    /// their instance rows in the cache included (#461). Re-announced
    /// PTRs reactivate via `note_filed_record`.
    fn expire_stale_services(services: &mut Services, records: &cache::RecordCache) -> u64 {
        let mut went = 0;
        for svc in services.iter_mut().filter(|s| s.is_active) {
            // Live, so going gone is always a transition here.
            if let Some(at) = Self::service_gone_since(records, svc) {
                svc.go(at);
                went += 1;
            }
        }
        went
    }

    /// When `svc` went gone by its rows (#531), or `None` while it is
    /// live: its PTR and subtype PTR rows decide (the cache's per-type
    /// stores, #462), or its own rows when it was never enumerated. The
    /// latest lapse among them, so the gone time reads the same as the
    /// host's and an unresolved instance's; liveness by `record_liveness`,
    /// as there. A service with no rows at all (tests) is gone now.
    fn service_gone_since(records: &cache::RecordCache, svc: &ServiceEntry) -> Option<Instant> {
        let ptrs = records.instance_ptrs(&svc.instance, &svc.service_type);
        let own = records.instance_rows(&service_key(&svc.instance, &svc.service_type));
        if ptrs.is_empty() && own.is_empty() {
            return Some(Instant::now());
        }
        cache::gone_since(if ptrs.is_empty() { own } else { ptrs })
    }

    fn evict_expired(&mut self) {
        let now = Instant::now();
        let lost = self.follow_lost_interfaces(now);
        // A capture replay judges POOF by its packets' receive times
        // alone: an answer still in the channel may yet arrive in time.
        let poof_now = self.capture.is_none().then_some(now);
        if self.records.poof_judge(poof_now) {
            self.touch();
        }
        // Nothing seen is deleted (#531): the cache keeps every row as
        // its owner's last-known observation, and a service whose PTRs
        // all lapsed or said goodbye goes gone and stays for the session.
        let went = Self::expire_stale_services(&mut self.services, &self.records);
        self.diagnostics.services_expired_total += went;
        if went > 0 {
            self.touch();
        }
        if let Some((lost, gone_before)) = lost {
            let (services, hosts, unresolved) = self.gone_counts();
            let gone = format!(
                "{} went away; gone with it: {} service(s), {} unresolved instance(s), {} host(s)",
                lost.join(", "),
                services.saturating_sub(gone_before.0),
                unresolved.saturating_sub(gone_before.2),
                hosts.saturating_sub(gone_before.1),
            );
            log::info!("mex: {gone}");
        }
        // Unresolved instances are kept for the session too (#531): one
        // is gone once its last row (its PTR, or a TXT or NSEC ahead of
        // its SRV) lapsed (`RecordCache::instance_gone_since`), live again
        // when one returns.
        // Denials live for their NSEC's TTL and only while their service
        // (or unresolved instance) is live: one that goes gone drops them
        // here (#531), so a returning instance never inherits a stale one.
        let owners = self.live_owner_keys();
        self.address_denials.retain_owned_by(&owners);
        // Questions rows age out once their querier stopped asking for
        // the question window (#238); not a drop, so no counter moves.
        let fresh = |q: &QuestionRow| now.saturating_duration_since(q.at) <= QUESTION_WINDOW;
        let mut aged = false;
        for rows in self
            .services
            .iter_mut()
            .map(|s| &mut s.questions)
            .chain(
                self.unresolved_instances
                    .iter_mut()
                    .map(|p| &mut p.questions),
            )
            .chain(self.enum_entries.iter_mut().map(|e| &mut e.questions))
        {
            let before = rows.len();
            rows.retain(fresh);
            aged |= rows.len() != before;
        }
        if aged {
            self.touch();
        }
        // Sightings live for their TTL (questions: a fixed window);
        // owners are resolved at analysis time, so expiry is time only.
        let before = self.sightings.len();
        self.sightings.retain(|s| s.is_live(now));
        if self.sightings.len() != before {
            self.touch();
        }
        // Drop schedules for names that no longer exist, so dead services
        // stop costing even an hourly query (RFC 6762 §5.2: no maintenance
        // without active interest). Names are normalized to lowercase so
        // `_HTTP` and `_http` share one set entry (RFC 6763 §7) and the
        // retains below stay O(1) `contains` lookups.
        let mut live: HashSet<(String, u16)> = HashSet::new();
        live.insert((ENUM_SERVICE.to_string(), rtype::PTR));
        // The types a live enumeration record names stay live interests
        // until that record expires (#535).
        for t in self.live_enum_types() {
            live.insert((t, rtype::PTR));
        }
        for entry in &self.enum_entries {
            live.insert((entry.name.to_ascii_lowercase(), rtype::PTR));
            // The row's PTRs are the cache's, filed under the
            // enumeration name (#462): their interests count like the
            // copies' did.
            for rec in self.records.ptrs_of_type(&entry.name) {
                live.insert((
                    rec.name.trim_end_matches('.').to_ascii_lowercase(),
                    rec.rtype,
                ));
            }
        }
        for svc in &self.services {
            live.insert((svc.service_type.to_ascii_lowercase(), rtype::PTR));
            let full =
                crate::browse::instance_name(&svc.instance, &svc.service_type).to_ascii_lowercase();
            live.insert((full.clone(), rtype::SRV));
            live.insert((full, rtype::TXT));
            for host in &self.service_live_host_names(svc) {
                let host = host.to_ascii_lowercase();
                live.insert((host.clone(), rtype::A));
                live.insert((host, rtype::AAAA));
            }
            // Its last-known host is kept too (#531), gone or not: its
            // address interests' history stays with it. Kept keys start
            // no query; only `desired_continuous` does.
            let host = svc.hostname.trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() {
                live.insert((host.clone(), rtype::A));
                live.insert((host, rtype::AAAA));
            }
            // The service's PTR and subtype PTR rows are the cache's
            // (#462); the instance's SRV, TXT and NSEC rows are too
            // (#461): their keys count like the per-service copies' did.
            for rec in self
                .records
                .instance_ptrs(&svc.instance, &svc.service_type)
                .into_iter()
                .chain(
                    self.records
                        .instance_rows(&service_key(&svc.instance, &svc.service_type)),
                )
            {
                live.insert((
                    rec.name.trim_end_matches('.').to_ascii_lowercase(),
                    rec.rtype,
                ));
            }
        }
        // Every host the cache keeps (#531), gone or one a service moved
        // away from, keeps its address interests' history; reverse names
        // are no hosts. Kept keys start no query: only
        // `desired_continuous` does.
        for (owner, _) in self.records.owners(cache::Store::Hosts) {
            if !anomalies::is_reverse_ptr(owner) {
                live.insert((owner.to_string(), rtype::A));
                live.insert((owner.to_string(), rtype::AAAA));
            }
        }
        for p in &self.unresolved_instances {
            live.insert((p.service_type.to_ascii_lowercase(), rtype::PTR));
            let full =
                crate::browse::instance_name(&p.instance, &p.service_type).to_ascii_lowercase();
            live.insert((full.clone(), rtype::SRV));
            live.insert((full, rtype::TXT));
        }
        self.scheduler.evict(live);
        // Drop TXT expansion state for answers that no longer exist.
        // TXT rows are the instance's in the cache (#461); the
        // enumeration rows are PTRs only (#462), so no TXT key can
        // come from them.
        let mut live_txt = HashSet::new();
        for svc in &self.services {
            for rec in self
                .records
                .instance_rows(&service_key(&svc.instance, &svc.service_type))
            {
                if rec.rtype == rtype::TXT {
                    live_txt.insert(Self::txt_key(rec));
                }
            }
        }
        self.expanded_txt.retain(|k| live_txt.contains(k));
        // Enumeration rows no longer prune per-row: their PTRs live in
        // the cache (#462), kept for the session like every other row
        // (#531).
        // Cursor clamping walks the display list and re-sorts the detail
        // rows; skip it on idle ticks where nothing it reads has changed.
        if self.clamped_gen != Some(self.state_gen) {
            self.clamp_selection();
            self.clamped_gen = Some(self.state_gen);
        } else if !self.filter_of(None).is_empty()
            && self
                .filter_checked_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
        {
            // A row can stop matching the quick filter (#618) as its data
            // lapses, which touches nothing: the cursor stays in range and
            // the detail target the query hides goes. TTLs count whole
            // seconds, so once a second sees every lapse in time without
            // rebuilding the filtered list on every tick.
            self.filter_checked_at = Some(Instant::now());
            self.clamp_selection();
        }
    }
}

mod cache;
mod denials;
mod diagnostics;
mod filter;
mod findings;
mod help;
mod ingest;
mod input;
mod layout;
mod questions;
mod rusage;
mod schedule;
mod sightings;
mod state_dump;
mod view;
mod view_state;

#[cfg(test)]
mod tests;
