// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::browse::rtype;

/// Query scheduling state (RFC 6762 §5.2, §5.4, §7.1, §7.3).
///
/// Owns the continuous-query backoff, the per-row cache maintenance, the
/// learned service types and enumeration known answers, query provenance,
/// duplicate questions for Duplicate Question Suppression, and the transmit hold.
/// Outside `app::schedule` it changes only through these methods; the
/// timing rules themselves still run on `App` here.
#[derive(Default)]
pub(super) struct Scheduler {
    /// Continuous query schedule per (name, rtype): RFC 6762 §5.2
    /// exponential backoff (1s, 2s, 4s, … capped at 1h). Replaces the old
    /// fixed 60s re-poll. TTL-driven cache maintenance lives in `maintenance`.
    continuous: HashMap<(String, u16), ContinuousQuery>,
    /// Per continuous query, the interfaces (interface names) a fresh unique
    /// answer arrived on (#441): the query asks only the other interfaces,
    /// and reaches the steady state once every usable interface is answered. Pruned with
    /// `continuous`.
    answered_ifaces: HashMap<(String, u16), BTreeSet<String>>,
    /// The usable interfaces at the last `poll_continuous`: an interface not among
    /// them is new (just up, newly selected, or back after going away),
    /// and restarts discovery there (#441).
    last_usable: BTreeSet<String>,
    /// An interface that became usable runs its own startup query for each
    /// question (#441), by (question, interface): it asks that interface alone, so
    /// a reconnecting Wi-Fi never restarts discovery on the other interfaces.
    /// It ends when the interface is answered, or joins the question's query
    /// once its interval has caught up.
    interface_startups: HashMap<((String, u16), String), InterfaceStartup>,
    /// Per continuous query, its candidate interfaces at the last poll
    /// (#511): an interface that joins them gets an interface startup. Pruned with
    /// `continuous`.
    candidates: HashMap<(String, u16), BTreeSet<String>>,
    /// Every service type ever learned (enumeration answers, PTR owners,
    /// confirmed services). Persistent: used for instance/type splitting
    /// and as the desired continuous-query set. Never cleared on a timer.
    known_types: HashSet<String>,
    /// Per-interest summary of `maintenance_rows` for the UI and dumps:
    /// (earliest next maintenance due, highest unanswered count) over the
    /// rows of a (name, type) still under cache maintenance. Rebuilt by every
    /// `maintain_expiring` pass; answers clear it early via push_record.
    maintenance: HashMap<(String, u16), (Instant, u8)>,
    /// Maintenance schedule per cached row (RFC 6762 §5.2): a querier SHOULD
    /// re-ask at 80% of the row's TTL, then 85/90/95% if no answer
    /// arrives, with ~2% random variation; after four misses the row
    /// expires at 100% (no hourly maintenance — hourly is only the cap for
    /// *unanswered* continuous querying). Rows sharing a question are
    /// tracked separately so each gets its own four attempts on its own
    /// TTL. A re-announcement replaces the row and starts it afresh.
    /// Pruned to live rows in `maintain_expiring`.
    maintenance_rows: HashMap<MaintenanceRow, RowMaintenance>,
    /// Per-interest query provenance (transmit / suppress / observe),
    /// keyed like `continuous` by (lowercased name, type) — see
    /// `provenance_key`. Pruned with dead interests in `evict_expired`.
    query_history: HashMap<(String, u16), InterestQueryState>,
    /// Whether the startup QU batch was already sent (RFC 6762 §5.4:
    /// QU only on wake/interface-activation batch, QM afterwards).
    startup_qu_sent: bool,
    /// Queries are on hold because no family can transmit (no usable
    /// interface on either, or `-i` naming only down interfaces): nothing is
    /// counted as sent and no schedule advances until one resumes.
    transmit_held: bool,
    /// Recent duplicate QM questions from other queriers (RFC 6762 §7.3):
    /// key (lowercased name, type) -> (seen_at, remote KA targets lowercased
    /// and dot-trimmed, ingress iface). Consumed to suppress our own
    /// duplicate once; pruned after DUPLICATE_WINDOW. Own loopback and QU
    /// questions are never stored.
    duplicate_questions: HashMap<(String, u16), (Instant, HashSet<String>, String)>,
}

impl Scheduler {
    /// Learn a service type from an enumeration answer. Its known
    /// answers come from the cache's enumeration records (#535).
    pub(super) fn note_enum_type(&mut self, target: &str) {
        self.known_types.insert(target.to_ascii_lowercase());
    }

    /// Every learned service type, from enumeration or announcements.
    pub(super) fn type_names(&self) -> impl Iterator<Item = &String> {
        self.known_types.iter()
    }

    /// An answer refreshed this interest: its maintenance summary is done.
    pub(super) fn maintenance_answered(&mut self, key: &(String, u16)) {
        self.maintenance.remove(key);
    }

    /// RFC 6762 §5.2: a unique answer ends discovery for this interest;
    /// the 80%-TTL cache maintenance takes over.
    /// Note that a fresh unique answer for `key` arrived on `interface`
    /// (#441). Returns whether every interface the query asks (`candidates`,
    /// #511) is answered now (or none is known), so the query can
    /// reach the steady state everywhere.
    pub(super) fn mark_answered(
        &mut self,
        key: &(String, u16),
        iface: String,
        candidates: &BTreeSet<String>,
    ) -> bool {
        self.interface_startups
            .remove(&(key.clone(), iface.clone()));
        let answered = self.answered_ifaces.entry(key.clone()).or_default();
        answered.insert(iface);
        candidates.is_empty() || candidates.is_subset(answered)
    }

    /// Start `key`'s interface startup on `iface` (#441): the startup schedule
    /// there alone, first due at `at`, its first send QU when `qu` (#533).
    fn start_interface_startup(
        &mut self,
        key: (String, u16),
        iface: String,
        at: Instant,
        qu: bool,
    ) {
        self.interface_startups.insert(
            (key, iface),
            InterfaceStartup {
                next_due: at,
                interval: Duration::from_secs(1),
                qu,
            },
        );
    }

    /// The interfaces the next tick of `key`'s continuous query asks (#509): its
    /// candidate interfaces (`App::candidate_ifaces`, #511) among the usable
    /// ones, minus those a fresh unique answer has answered (#441) and those
    /// still on their own interface startup. `Some(empty)` asks every usable
    /// interface (all candidates, nothing excluded); `None` sends nothing. The
    /// continuous poll sends on it and the interest view shows it, so
    /// DUE can't drift from what goes out.
    pub(super) fn continuous_ifaces(
        &self,
        key: &(String, u16),
        usable: &BTreeSet<String>,
        candidates: &BTreeSet<String>,
    ) -> Option<Vec<String>> {
        let startup_ifaces = self
            .interface_startups
            .keys()
            .filter(|(k, _)| k == key)
            .map(|(_, iface)| iface);
        self.continuous_ifaces_with(key, usable, candidates, startup_ifaces)
    }

    /// `continuous_ifaces` with `key`'s interface-startup interfaces
    /// given, for a caller that grouped the startups once (#654).
    fn continuous_ifaces_with<'s>(
        &'s self,
        key: &(String, u16),
        usable: &BTreeSet<String>,
        candidates: &BTreeSet<String>,
        startup_ifaces: impl Iterator<Item = &'s String>,
    ) -> Option<Vec<String>> {
        let excluded: BTreeSet<&String> = self
            .answered_ifaces
            .get(key)
            .into_iter()
            .flatten()
            .chain(startup_ifaces)
            .collect();
        if excluded.is_empty() && usable.is_subset(candidates) {
            return Some(Vec::new());
        }
        let ifaces: Vec<String> = usable
            .iter()
            .filter(|l| candidates.contains(*l) && !excluded.contains(l))
            .cloned()
            .collect();
        (!ifaces.is_empty()).then_some(ifaces)
    }

    pub(super) fn enter_steady_state(&mut self, key: &(String, u16)) {
        if let Some(entry) = self.continuous.get_mut(key) {
            entry.interval = MAX_CONTINUOUS_INTERVAL;
            entry.next_due = Instant::now() + MAX_CONTINUOUS_INTERVAL;
        }
    }

    /// Query provenance of one interest (`App::provenance_key`).
    pub(super) fn history(&self, key: &(String, u16)) -> Option<&InterestQueryState> {
        self.query_history.get(key)
    }

    pub(super) fn continuous(&self) -> &HashMap<(String, u16), ContinuousQuery> {
        &self.continuous
    }

    pub(super) fn known_types(&self) -> &HashSet<String> {
        &self.known_types
    }

    pub(super) fn maintenance(&self) -> &HashMap<(String, u16), (Instant, u8)> {
        &self.maintenance
    }

    pub(super) fn query_history(&self) -> &HashMap<(String, u16), InterestQueryState> {
        &self.query_history
    }

    /// Map key for `continuous` and `maintenance`: the name with ASCII
    /// letters lowercased. mDNS names compare case-insensitively for
    /// A-Z only; every other byte, UTF-8 multibyte characters included,
    /// compares exactly (RFC 6762 §16, RFC 4343 §3), so `É` and `é` stay
    /// distinct names. The query itself keeps wire case via `qname` /
    /// the desired-map value.
    pub(super) fn continuous_key(name: &str, rtype: u16) -> (String, u16) {
        (name.to_ascii_lowercase(), rtype)
    }

    /// Provenance map key: dot-trimmed, ASCII-lowercased name plus type,
    /// so wire case and trailing dots collapse the way the scheduler keys
    /// do (RFC 6762 §16: only A-Z fold).
    pub(super) fn provenance_key(name: &str, rtype: u16) -> (String, u16) {
        (name.trim_end_matches('.').to_ascii_lowercase(), rtype)
    }

    /// Record an observed remote question with its packet timestamp,
    /// querier, and ingress interface, so dumps can identify which interface
    /// and browser asked (RFC 6762 §5.4/§11 context).
    pub(super) fn note_observed(&mut self, q: &browse::RawRecord, from: std::net::SocketAddr) {
        let entry = self
            .query_history
            .entry(Self::provenance_key(&q.name, q.rtype))
            .or_default();
        entry.observed = Some(ObservedQuery {
            at: q.received_at,
            from,
            iface: q.iface.clone(),
        });
    }

    /// The question a response record most likely answered: the latest
    /// question for its owner name, any type, ours (transmitted) or a
    /// remote querier's (observed), at most `TRIGGER_WINDOW` before the
    /// record arrived. mDNS responses carry no question section
    /// (RFC 6762 §6), so timing is all there is. Provenance keeps only the
    /// latest timestamp per interest, which is why this runs at ingest.
    /// Questions asked at the same instant (one packet asking a name's A
    /// and AAAA) tie: the one of the record's own type wins, then the
    /// lowest type code, then ours over a duplicate one, so the choice
    /// never depends on map order.
    pub(super) fn response_trigger(&self, rec: &browse::RawRecord) -> Option<browse::QueryTrigger> {
        let name = Self::provenance_key(&rec.name, rec.rtype).0;
        self.query_history
            .iter()
            .filter(|((n, _), _)| *n == name)
            .flat_map(|((_, rtype), state)| {
                [
                    (state.transmitted, true),
                    (state.observed.as_ref().map(|o| o.at), false),
                ]
                .into_iter()
                .filter_map(move |(at, own)| at.map(|at| (at, own, *rtype)))
            })
            .filter(|(at, _, _)| {
                *at <= rec.received_at && rec.received_at.duration_since(*at) <= TRIGGER_WINDOW
            })
            .max_by_key(|(at, own, rtype)| {
                (*at, *rtype == rec.rtype, std::cmp::Reverse(*rtype), *own)
            })
            .map(|(_, own, rtype)| browse::QueryTrigger {
                question: format!(
                    "{}. {}",
                    rec.name.trim_end_matches('.'),
                    browse::rtype_label(rtype)
                ),
                own,
            })
    }

    /// The interface a duplicate copy of `key` arrived on, while it can still
    /// stand in for ours (`suppressed_by_duplicate`); `None` when there is
    /// none or its interface is unknown.
    pub(super) fn duplicate_iface(&self, key: &(String, u16)) -> Option<String> {
        let lookup = (key.0.trim_end_matches('.').to_ascii_lowercase(), key.1);
        self.duplicate_questions
            .get(&lookup)
            .filter(|(seen, _, iface)| seen.elapsed() < DUPLICATE_WINDOW && !iface.is_empty())
            .map(|(_, _, iface)| iface.clone())
    }

    /// RFC 6762 §7.3: if another querier asked the same QM question recently and its
    /// Known-Answer section holds nothing we wouldn't send ourselves,
    /// treat our query as sent. Consumes the entry so one duplicate question
    /// suppresses one transmission. `local_ka` is the KA list we computed
    /// for the send; filtering is scoped to the interface the duplicate question
    /// arrived on.
    pub(super) fn suppressed_by_duplicate(
        &mut self,
        key: &(String, u16),
        local_ka: &[browse::KnownAnswer],
    ) -> bool {
        let lookup = (key.0.trim_end_matches('.').to_ascii_lowercase(), key.1);
        let (seen, remote, iface) = match self.duplicate_questions.get(&lookup) {
            Some(v) => v.clone(),
            None => return false,
        };
        if seen.elapsed() >= DUPLICATE_WINDOW {
            return false;
        }
        let mut local = HashSet::new();
        for ka in local_ka {
            if ka.iface.is_empty() || iface.is_empty() || ka.iface == iface {
                local.insert(ka.target.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        if remote.iter().all(|r| local.contains(r)) {
            self.duplicate_questions.remove(&lookup);
            return true;
        }
        false
    }

    pub(super) fn advance_continuous(&mut self, key: &(String, u16), now: Instant) {
        if let Some(entry) = self.continuous.get_mut(key) {
            let current = entry.interval.max(Duration::from_secs(1));
            entry.next_due = now + current;
            entry.interval = (current * 2).min(MAX_CONTINUOUS_INTERVAL);
        }
    }

    /// Postpone the continuous query after a maintenance query (real or suppressed)
    /// so the two §5.2 timers don't emit back-to-back duplicates.
    pub(super) fn postpone_continuous_for_maintenance(
        &mut self,
        key: &(String, u16),
        now: Instant,
    ) {
        // Maintenance keys keep wire case; queries are keyed by
        // `continuous_key`, so look the query up by that key.
        use std::collections::hash_map::Entry;
        match self.continuous.entry(Self::continuous_key(&key.0, key.1)) {
            Entry::Occupied(mut e) => {
                let entry = e.get_mut();
                let floor = now + entry.interval.max(Duration::from_secs(1));
                if entry.next_due < floor {
                    entry.next_due = floor;
                }
            }
            Entry::Vacant(e) => {
                e.insert(ContinuousQuery {
                    next_due: now + Duration::from_secs(1),
                    interval: Duration::from_secs(1),
                    qname: key.0.clone(),
                });
            }
        }
    }

    /// Postpone an existing continuous query after a manual query
    /// (#394), like a maintenance query does, but never start one: a manual query
    /// creates no schedule.
    pub(super) fn postpone_continuous_for_manual(&mut self, key: &(String, u16), now: Instant) {
        let key = Self::continuous_key(&key.0, key.1);
        if let Some(entry) = self.continuous.get_mut(&key) {
            let floor = now + entry.interval.max(Duration::from_secs(1));
            if entry.next_due < floor {
                entry.next_due = floor;
            }
        }
        // Its interface startups (#441) keep their backoff but wait out the
        // same one-second spacing (RFC 6762 §5.2).
        let floor = now + MANUAL_QUERY_SPACING;
        for ((k, _), stream) in self.interface_startups.iter_mut() {
            if *k == key && stream.next_due < floor {
                stream.next_due = floor;
            }
        }
    }

    /// Record our own transmit or suppression for an interest, with the
    /// interfaces a transmit went out on.
    pub(super) fn note_query(
        &mut self,
        name: &str,
        rtype: u16,
        origin: OwnQuery,
        at: Instant,
        interfaces: String,
    ) {
        let entry = self
            .query_history
            .entry(Self::provenance_key(name, rtype))
            .or_default();
        match origin {
            OwnQuery::Transmitted => {
                entry.transmitted = Some(at);
                entry.transmitted_interfaces = interfaces;
            }
            // A manual send is a transmit too (spacing, demand, interfaces).
            OwnQuery::Manual => {
                entry.transmitted = Some(at);
                entry.transmitted_interfaces = interfaces;
                entry.manual = Some(at);
            }
            OwnQuery::Suppressed => entry.suppressed = Some(at),
        }
    }

    /// Remember a remote QM question and the known answers it carried
    /// (RFC 6762 §7.3), to suppress our own duplicate once.
    pub(super) fn note_duplicate(&mut self, q: &browse::RawRecord, kas: &[browse::RawRecord]) {
        let key = (q.name.trim_end_matches('.').to_ascii_lowercase(), q.rtype);
        let mut remote = HashSet::new();
        for ka in kas {
            if ka.rtype == q.rtype && ka.name.eq_ignore_ascii_case(&q.name) {
                remote.insert(ka.rdata.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        self.duplicate_questions
            .insert(key, (Instant::now(), remote, q.iface.clone()));
    }

    /// Prune schedules to live interests. `live` holds every
    /// (lowercased name, type) the cache still has, the types a live
    /// enumeration record names included.
    pub(super) fn evict(&mut self, live: HashSet<(String, u16)>) {
        self.maintenance
            .retain(|k, _| live.contains(&(k.0.to_ascii_lowercase(), k.1)));
        self.continuous.retain(|k, _| live.contains(k));
        self.answered_ifaces.retain(|k, _| live.contains(k));
        self.candidates.retain(|k, _| live.contains(k));
        // Provenance outlives short schedule gaps but not dead
        // interests: keep entries with a live schedule key or a recent
        // event, so a recently expired interest still reports its
        // terminal state in dumps.
        self.query_history.retain(|k, v| {
            live.contains(k)
                || [
                    v.transmitted,
                    v.suppressed,
                    v.observed.as_ref().map(|o| o.at),
                ]
                .into_iter()
                .flatten()
                .any(|t| t.elapsed() < INTEREST_GRACE)
        });
        // Duplicate QM questions are single-use and short-lived (§7.3).
        self.duplicate_questions
            .retain(|_, (seen, _, _)| seen.elapsed() < DUPLICATE_WINDOW);
        // Prune the type cache to live interests so it cannot grow
        // without bound.
        let live_types: HashSet<String> = live
            .iter()
            .filter(|(_, t)| *t == rtype::PTR)
            .map(|(n, _)| n.clone())
            .collect();
        self.known_types.retain(|t| live_types.contains(t));
    }

    /// Forget what was learned on `iface`, which went away (#533): the
    /// duplicate questions overheard there stand in for nothing any more.
    /// Its enumeration answers are flushed with the cache (#535).
    pub(super) fn forget_learned_on(&mut self, iface: &str) {
        self.duplicate_questions.retain(|_, (_, _, on)| on != iface);
    }

    /// Drop the duplicate copy of a question our own manual query just
    /// asked (#394): it must not stand in for a later scheduled send.
    pub(super) fn forget_duplicate(&mut self, name: &str, rtype: u16) {
        self.duplicate_questions
            .remove(&Self::provenance_key(name, rtype));
    }
}

/// Direct state access for tests that set up a schedule.
#[cfg(test)]
impl Scheduler {
    pub(super) fn maintenance_rows(&self) -> &HashMap<MaintenanceRow, RowMaintenance> {
        &self.maintenance_rows
    }

    pub(super) fn duplicate_questions(
        &self,
    ) -> &HashMap<(String, u16), (Instant, HashSet<String>, String)> {
        &self.duplicate_questions
    }

    pub(super) fn duplicate_questions_mut(
        &mut self,
    ) -> &mut HashMap<(String, u16), (Instant, HashSet<String>, String)> {
        &mut self.duplicate_questions
    }

    #[cfg(test)]
    pub(super) fn interface_startups_mut(
        &mut self,
    ) -> &mut HashMap<((String, u16), String), InterfaceStartup> {
        &mut self.interface_startups
    }

    pub(super) fn continuous_mut(&mut self) -> &mut HashMap<(String, u16), ContinuousQuery> {
        &mut self.continuous
    }

    pub(super) fn known_types_mut(&mut self) -> &mut HashSet<String> {
        &mut self.known_types
    }

    pub(super) fn maintenance_mut(&mut self) -> &mut HashMap<(String, u16), (Instant, u8)> {
        &mut self.maintenance
    }

    pub(super) fn maintenance_rows_mut(&mut self) -> &mut HashMap<MaintenanceRow, RowMaintenance> {
        &mut self.maintenance_rows
    }

    pub(super) fn query_history_mut(&mut self) -> &mut HashMap<(String, u16), InterestQueryState> {
        &mut self.query_history
    }

    pub(super) fn startup_qu_sent_mut(&mut self) -> &mut bool {
        &mut self.startup_qu_sent
    }
}

/// The scheduler overlay's sections counted (`App::schedule_tally`,
/// #652): one count per timer word, with what the diagnostics overlay
/// shows beside each.
#[derive(Default)]
pub(super) struct ScheduleTally {
    pub(super) continuous: usize,
    /// The soonest due among the continuous rows.
    pub(super) continuous_next_due: Option<Instant>,
    /// Each continuous row's continuous-query interval: the base
    /// query's backoff, also for a row an interface startup puts here.
    pub(super) continuous_intervals: Vec<Duration>,
    pub(super) paused: usize,
    pub(super) refresh: usize,
    /// Cache-refresh rows due now or earlier.
    pub(super) refresh_overdue: usize,
    /// Cache-refresh rows by attempts spent: one, two, three, four.
    pub(super) refresh_misses: [usize; 4],
}

/// A continuous query as the pass index holds it (#548): the map's own
/// key (the places that key by it: candidates, interface startups) and
/// the entry.
struct IndexedContinuous<'a> {
    key: &'a (String, u16),
    entry: &'a ContinuousQuery,
}

/// What places each instance's SRV/TXT interest, grouped once per pass
/// by instance name key (`App::build_candidate_index`, #643).
pub(super) struct CandidateIndex<'a> {
    /// The services' and unresolved instances' (instance, service type).
    entries: HashMap<String, Vec<(&'a str, &'a str)>>,
    /// The PTR and subtype PTR rows naming an instance an entry holds.
    ptrs: HashMap<String, Vec<IndexedPtr<'a>>>,
}

/// One PTR or subtype PTR row in a `CandidateIndex`: the (instance,
/// service type) its target names, and its PTR store owner (`None` for a
/// subtype PTR), as `cache::ptr_names` reads them.
struct IndexedPtr<'a> {
    owner: Option<&'a str>,
    named: (String, String),
    row: &'a browse::RawRecord,
}

/// Batched lookups behind the per-interest view (#548): built once per
/// snapshot pass — the scheduler overlay's rows, the state dump — so a
/// pass over every interest costs one walk of the scheduler's maps and
/// the cache instead of one per interest. Keyed by canonical
/// `provenance_key` (A-Z fold, other bytes exact: RFC 6762 §16).
pub(super) struct InterestIndex<'a> {
    /// Pending cache-maintenance summaries (the `maintenance` map):
    /// earliest due and highest attempts spent, per interest.
    maintenance: HashMap<(String, u16), (Instant, u8)>,
    /// Continuous queries (the `continuous` map).
    continuous: HashMap<(String, u16), IndexedContinuous<'a>>,
    /// Earliest projected cache maintenance per interest
    /// (`next_maintenance_due`'s coverage in one pass), unclamped;
    /// `projected_due` clamps at read.
    projected: HashMap<(String, u16), Instant>,
    /// Canonical names with a live answer row (`has_live_answer` in one
    /// pass): matches by name alone, as that walk always has.
    live_answers: HashSet<String>,
    /// Interface startups grouped by their question's continuous key
    /// (#654): a view reads its own, not a scan of every startup.
    startups: HashMap<&'a (String, u16), Vec<(&'a String, &'a InterfaceStartup)>>,
}

/// Which services claim each host, precomputed once per pass (#548):
/// the host rows' claimed/shown filters read it instead of re-deriving
/// each service's hosts from the cache per row. Keyed by host so a row
/// costs one lookup, not a scan of every service (#654).
#[derive(Default)]
struct HostClaims(HashMap<String, Vec<String>>);

impl HostClaims {
    /// `App::host_claimed`: some service lives on `host`.
    fn claimed(&self, host: &str) -> bool {
        self.0.contains_key(host)
    }

    /// `App::host_family_shown`: some service on `host` shows its
    /// `rtype` rows, no NSEC denial keeping the family off it.
    fn family_shown(
        &self,
        denials: &super::denials::AddressDenials,
        host: &str,
        rtype: u16,
    ) -> bool {
        self.0
            .get(host)
            .is_some_and(|keys| keys.iter().any(|key| !denials.covers(key, rtype, host)))
    }
}

/// Sort key for the overlay's rows (#548 review): the exact deadlines,
/// not the whole-second display values — two rows due within the same
/// second order by their real instants, and the lapsed section by its
/// real last events, before the name and type tiebreaks make the order
/// deterministic.
struct RowKey {
    /// Section in plan order: continuous, cache refresh, lapsed.
    section: u8,
    /// The exact next send: scheduled rows first, soonest on top.
    due: Option<Instant>,
    /// The exact last-event age for lapsed rows: newest first, no
    /// event last.
    lapsed_age: Option<Duration>,
    /// ASCII-lowercased name (RFC 6762 §16).
    name: String,
    rtype: u16,
}

/// Orders two rows' keys: section, exact deadline (scheduled rows first,
/// soonest on top), lapsed age (newest first, no event last), then name
/// and type for a deterministic tiebreak.
fn cmp_row_key(a: &RowKey, b: &RowKey) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let due = match (a.due, b.due) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    let lapsed = a
        .lapsed_age
        .unwrap_or(Duration::MAX)
        .cmp(&b.lapsed_age.unwrap_or(Duration::MAX));
    a.section
        .cmp(&b.section)
        .then(due)
        .then(lapsed)
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.rtype.cmp(&b.rtype))
}

impl App {
    /// Per-interest LAST summary for the Questions pane: when mex last
    /// acted on the question. The schedule fields DUE carried moved to
    /// the scheduler overlay's rows (#548). Unknown names yield an empty
    /// summary.
    pub fn interest_summary(&self, name: &str, rtype: u16) -> InterestSummary {
        let key = Scheduler::provenance_key(name, rtype);
        let state = self.scheduler.query_history.get(&key);
        InterestSummary {
            last_transmitted_at: state.and_then(|s| s.transmitted),
            last_suppressed_at: state.and_then(|s| s.suppressed),
            last_manual_at: state.and_then(|s| s.manual),
        }
    }

    /// Render-ready rows for the scheduler overlay (#548): every interest
    /// the session holds — the union the state dump's `interests` section
    /// lists (the continuous schedule, the maintenance summary, the
    /// query provenance, and every projected cache refresh) — with the
    /// schedule that asks it. The projections matter since #550: a held
    /// address row is never in the continuous map, so its 80%-TTL
    /// refresh is the first sign of life the overlay can show. An
    /// interest mex never scheduled is left out: it says nothing about
    /// the plan (DUE's
    /// #509 rule; observed-only questions stay in the sightings and the
    /// dump). Rows come out grouped by timer word for the overlay's
    /// sections (continuous, paused, cache refresh, expired), soonest on top
    /// within a section, newest first among the lapsed. The UI stays
    /// rendering-only.
    pub fn scheduler_rows(&self) -> Vec<SchedulerRow> {
        self.filter_scheduler_rows(self.all_scheduler_rows())
    }

    /// `scheduler_rows` before the overlay's quick filter (#618).
    fn all_scheduler_rows(&self) -> Vec<SchedulerRow> {
        let now = Instant::now();
        // One pass index: every interest's view below is O(1) lookups
        // plus its own rows (#548), not a rescan of the maps and the
        // cache per interest.
        let index = self.build_interest_index();
        // Wire case for the display name where the continuous query keeps
        // it (`qname`); the scheduler's keys are ASCII-folded otherwise.
        let wire_names: HashMap<(String, u16), &str> = self
            .scheduler
            .continuous
            .iter()
            .map(|(k, e)| (Scheduler::provenance_key(&k.0, k.1), e.qname.as_str()))
            .collect();
        let mut rows: Vec<(RowKey, SchedulerRow)> = self
            .listed_interests(&index)
            .into_iter()
            .map(|(key, view)| {
                let name = wire_names
                    .get(&key)
                    .copied()
                    .unwrap_or(key.0.as_str())
                    .to_string();
                let timer = view.timer.as_str().to_string();
                let attempt = if view.timer == TimerKind::Maintenance {
                    format!("{}/{}", view.attempt, MAINTENANCE_ATTEMPTS)
                } else {
                    "—".to_string()
                };
                let due_in_secs = view
                    .next_due
                    .map(|d| d.saturating_duration_since(now).as_secs());
                // The exact instants, not their whole-second display
                // values, order the row: two rows due within the same
                // second differ, and the display value would tie them
                // to the name tiebreak.
                let section = match timer.as_str() {
                    "continuous" => 0u8,
                    // A continuous interest held by the transmit hold:
                    // right behind what discovery asks now.
                    "paused" => 1,
                    "cache refresh" => 2,
                    // Never-scheduled interests are left out of the
                    // listing; the arm only keeps the match total.
                    _ => 3,
                };
                let row = SchedulerRow {
                    rtype_str: browse::rtype_label(key.1),
                    name: format!("{}.", browse::unescape_name(&name)),
                    timer,
                    due_in_secs,
                    attempt,
                    ifaces: view.continuous_ifaces.clone(),
                    qu_ifaces: view.startup_qu_ifaces.clone(),
                };
                (
                    RowKey {
                        section,
                        due: view.next_due,
                        lapsed_age: view.last_at().map(|t| now.saturating_duration_since(t)),
                        name: name.to_ascii_lowercase(),
                        rtype: key.1,
                    },
                    row,
                )
            })
            .collect();
        // Sections in plan order (#548): what discovery asks, what the
        // transmit hold has paused, what the TTLs keep alive, then the
        // lapsed local demand. Within a section scheduled rows sit
        // soonest on top by their exact deadlines, lapsed ones newest
        // first (no event last); name and type keep the order stable and
        // deterministic when everything else ties.
        rows.sort_by(|a, b| cmp_row_key(&a.0, &b.0));
        rows.into_iter().map(|(_, row)| row).collect()
    }

    /// Every interest the scheduler overlay lists, with its view: the
    /// query provenance, the maintenance summary, the continuous schedule
    /// and every projected cache refresh, less the interests mex never
    /// scheduled. The overlay's rows and the schedule tally both read it,
    /// so diagnostics and the dump count what the sections list (#652).
    fn listed_interests(&self, index: &InterestIndex<'_>) -> Vec<((String, u16), InterestView)> {
        let mut keys: HashSet<(String, u16)> =
            self.scheduler.query_history.keys().cloned().collect();
        for (name, rtype) in self.scheduler.maintenance.keys() {
            keys.insert(Scheduler::provenance_key(name, *rtype));
        }
        for (name, rtype) in self.scheduler.continuous.keys() {
            keys.insert(Scheduler::provenance_key(name, *rtype));
        }
        // Projected cache refreshes close the gap #550 opened: held
        // rows refresh at 80% of TTL while none of the maps above
        // knows them yet.
        for key in index.projected.keys() {
            keys.insert(key.clone());
        }
        keys.into_iter()
            .filter_map(|key| {
                let view = self.interest_view_indexed(&key, index);
                // DUE's rule (#509): "expired" is only for a lapsed local
                // demand; an interest mex never scheduled has nothing to
                // say about the plan and is left out entirely.
                let had_local_demand = view
                    .state
                    .as_ref()
                    .is_some_and(|s| s.transmitted.is_some() || s.suppressed.is_some());
                (view.timer != TimerKind::Expired || had_local_demand).then_some((key, view))
            })
            .collect()
    }

    /// The scheduler overlay's sections counted (#652), before its quick
    /// filter: what the diagnostics overlay and the state dump report,
    /// over the pass index the caller built.
    pub(super) fn schedule_tally(&self, index: &InterestIndex<'_>) -> ScheduleTally {
        let listed = self.listed_interests(index);
        // Read after the views: a projected refresh past its point is
        // clamped to the instant its view was taken, and is overdue.
        let now = Instant::now();
        let mut tally = ScheduleTally::default();
        for (key, view) in listed {
            match view.timer {
                TimerKind::Continuous => {
                    tally.continuous += 1;
                    if let Some(due) = view.next_due {
                        tally.continuous_next_due =
                            Some(tally.continuous_next_due.map_or(due, |d| d.min(due)));
                    }
                    if let Some(c) = index.continuous.get(&key) {
                        tally.continuous_intervals.push(c.entry.interval);
                    }
                }
                TimerKind::Paused => tally.paused += 1,
                TimerKind::Maintenance => {
                    tally.refresh += 1;
                    if view.next_due.is_some_and(|due| now >= due) {
                        tally.refresh_overdue += 1;
                    }
                    if view.attempt > 0 {
                        tally.refresh_misses[usize::from(view.attempt.min(4) - 1)] += 1;
                    }
                }
                TimerKind::Expired => {}
            }
        }
        tally
    }

    /// Live scheduler summary for the overlay's title (#548): whether
    /// the transmit hold keeps both schedules from sending. The row
    /// counts live on the section headers, where they match the rows
    /// each lists — not here, where they would count the internal maps
    /// and contradict the sections.
    pub fn scheduler_summary(&self) -> SchedulerSummary {
        SchedulerSummary {
            transmit_hold: !self.passive && !self.query_tx.transmit().any(),
        }
    }

    /// Known PTR answers for a service type (or enumeration), RFC 6762 §7.1:
    /// only answers with at least half of the original TTL remaining, sent
    /// with their remaining TTL so responders can suppress duplicates.
    /// Unique types (SRV/TXT/A/AAAA) are intentionally omitted: §7.1 notes
    /// known-answer suppression is for shared answers. Each answer carries
    /// the interface it was observed on; the transport only sends it back
    /// out that same interface, where it can actually suppress something.
    /// The rows come from the cache's PTR stores (#462): the rows the
    /// services and unresolved instances of the type hold — the same
    /// records, per interface, as when each held its copies.
    pub(super) fn known_ptrs(&self, owner: &str) -> Vec<browse::KnownAnswer> {
        let rows = self
            .listed_instances()
            .filter(|(_, service_type)| service_type.eq_ignore_ascii_case(owner))
            .flat_map(|(instance, service_type)| {
                self.records.instance_ptrs(instance, service_type)
            });
        known_answers(rows)
    }

    /// Service Type Enumeration's known answers (RFC 6762 §7.1), from the
    /// cache's enumeration records (#535), as for a type browse: one per
    /// type and interface it was heard on, so losing one interface never
    /// costs another its known answer.
    pub(super) fn known_enum_answers(&self) -> Vec<browse::KnownAnswer> {
        known_answers(self.records.ptrs_of_type(ENUM_SERVICE))
    }

    /// The service types a live enumeration record names (#535),
    /// lowercased: those Service Type Enumeration currently vouches for.
    pub(super) fn live_enum_types(&self) -> BTreeSet<String> {
        self.records
            .ptrs_of_type(ENUM_SERVICE)
            .into_iter()
            .filter(|r| r.is_live())
            .map(|r| r.rdata.trim_end_matches('.').to_ascii_lowercase())
            .collect()
    }

    pub(super) fn maintain_expiring(&mut self) {
        self.update_maintenance(true);
    }

    /// Track live rows' maintenance state and rebuild the per-question
    /// summaries; with `send`, also fire due maintenance queries. Without
    /// it (transmission on hold) nothing is sent and no attempt is used:
    /// expired or replaced rows just drop out.
    pub(super) fn update_maintenance(&mut self, send: bool) {
        let now = Instant::now();
        // Live rows inside their 80% window with attempts left, grouped by
        // question, each flagged whether its own next attempt is due.
        // Several rows (sources, rdata) share one question; each keeps
        // its own TTL and count, so one row can neither set another's
        // pace nor use up its attempts. Expired rows (elapsed > TTL) are
        // not maintained: RFC 6762 §5.2 deletes the record at 100% after
        // four unanswered queries.
        let mut pending: HashMap<(String, u16), Vec<PendingRow>> = HashMap::new();
        // Rows of a host's refresh round (A/AAAA, SRV, TXT) not due yet
        // but due within the grouping lead (#559): a host's question
        // that fires pulls them into its tick.
        let mut near: HashMap<(String, u16), Vec<(MaintenanceRow, u32)>> = HashMap::new();
        let mut live_rows: HashSet<MaintenanceRow> = HashSet::new();
        let tracked = &self.scheduler.maintenance_rows;
        let mut scan = |rec: &browse::RawRecord| {
            if rec.ttl == 0 {
                return;
            }
            match rec.rtype {
                rtype::PTR | rtype::SRV | rtype::TXT | rtype::A | rtype::AAAA => {}
                _ => return,
            }
            // `is_live` checks a topology-change flush as such: the
            // elapsed time saturates for a TTL of u32::MAX.
            if !rec.is_live() {
                return;
            }
            let elapsed = rec.ttl_elapsed_secs();
            let row = maintenance_row(rec);
            live_rows.insert(row.clone());
            let state = tracked.get(&row);
            if state.is_some_and(|s| s.attempts >= MAINTENANCE_ATTEMPTS) {
                return;
            }
            // A row whose first attempt a host's round pulled in early
            // (#559) is in maintenance from then on, so its saved next due
            // shows before its own 80% point.
            let in_window = in_maintenance_window(elapsed, rec.ttl) || state.is_some();
            let due = in_window && state.is_none_or(|s| now >= s.next_due);
            if !due && rec.rtype != rtype::PTR {
                // Its own next attempt, or before the first its 80% point
                // (which the whole-second window check may not have
                // reached yet).
                let due_at = state.map_or_else(|| first_maintenance_at(rec), |s| s.next_due);
                if due_at <= now + group_lead(rec.ttl) {
                    near.entry((row.0.clone(), row.1))
                        .or_default()
                        .push((row.clone(), rec.ttl));
                }
            }
            if !in_window {
                return;
            }
            pending
                .entry((row.0.clone(), row.1))
                .or_default()
                .push((row, rec.ttl, due));
        };
        // A gone service is not maintained (#531), even with a live SRV
        // left after its PTR said goodbye: gone entries ask nothing.
        for svc in self.services.iter().filter(|s| s.is_active) {
            // The service's PTR and subtype PTR rows are the cache's
            // per-type store's (#462); its SRV, TXT and instance NSEC
            // rows the per-instance store's (#461): the same rows the
            // per-service copies held, one observation per source and
            // interface.
            for rec in self
                .records
                .instance_ptrs(&svc.instance, &svc.service_type)
                .into_iter()
                .chain(
                    self.records
                        .instance_rows(&service_key(&svc.instance, &svc.service_type)),
                )
            {
                scan(rec);
            }
        }
        for entry in &self.enum_entries {
            for rec in self.records.ptrs_of_type(&entry.name) {
                scan(rec);
            }
        }
        // Unresolved instances (PTR seen, SRV not yet) keep their rows fresh
        // too: their unique answers settle the continuous query, so this maintenance query is
        // what maintains them. Their rows are the cache's (#462).
        for p in &self.unresolved_instances {
            for rec in self.unresolved_answers(p) {
                scan(rec);
            }
        }
        // Host-owned rows are held once per host (#460): the scan asks
        // each address once, however many services live on its host,
        // for every host a live SRV still names (#453) — one that
        // outlived its SRV is nobody's interest, and so is one only a
        // gone service names (#531).
        for host in self.maintained_hosts() {
            for rec in self.records.host_rows(&host) {
                scan(rec);
            }
        }
        // No maintenance without a live record (RFC 6762 §5.2 deletes at
        // 100%); a replaced row is gone with its old identity.
        self.scheduler
            .maintenance_rows
            .retain(|r, _| live_rows.contains(r));
        // A manual query (#394) under a second old already asked this:
        // hold cache maintenance (attempt kept, still due) until the
        // RFC 6762 §5.2 spacing has passed.
        let held = |key: &(String, u16)| {
            self.scheduler
                .history(&Scheduler::provenance_key(&key.0, key.1))
                .and_then(|h| h.manual)
                .is_some_and(|t| now.saturating_duration_since(t) < MANUAL_QUERY_SPACING)
        };
        let mut fired: Vec<_> = if send {
            pending
                .iter()
                .filter(|(_, rows)| rows.iter().any(|(_, _, due)| *due))
                .filter(|(key, _)| !held(key))
                .map(|(key, _)| key.clone())
                .collect()
        } else {
            Vec::new()
        };
        if !fired.is_empty() && !near.is_empty() {
            self.pull_in_host_rounds(&mut fired, &near, &mut pending, &held);
        }
        if !fired.is_empty() {
            log::debug!(
                "mex: cache maintenance triggered for {} interest(s)",
                fired.len()
            );
        }
        // 0-2% random variation so queriers do not stay in lockstep
        // (RFC 6762 §5.2: 80-82%, 85-87%, 90-92%, 95-97%). No 1s floor
        // here: the >=1s rule applies to the continuous query, while
        // maintenance spacing is 5% of the TTL (floors would push small
        // TTLs past 100%). One draw per tick (#559): the questions of a
        // host's round stay together, while other queriers still differ.
        let jitter_pct = rand_u32() % 201;
        for key in fired {
            if !self.send_maintenance(&key, now) {
                continue;
            }
            // Only rows whose own attempt was due count this query; the
            // others keep their pace.
            for (row, ttl, due) in &pending[&key] {
                if !due {
                    continue;
                }
                let state = self
                    .scheduler
                    .maintenance_rows
                    .entry(row.clone())
                    .or_insert(RowMaintenance {
                        next_due: now,
                        attempts: 0,
                    });
                state.attempts += 1;
                state.next_due = now + maintenance_step(*ttl, jitter_pct);
            }
        }
        // Per-question summary for the UI: rows that used up their four
        // attempts drop out and are left to expire at 100%.
        self.scheduler.maintenance.clear();
        for (key, rows) in pending {
            let summary = rows
                .iter()
                .filter_map(|(row, _, _)| self.scheduler.maintenance_rows.get(row))
                .filter(|s| s.attempts < MAINTENANCE_ATTEMPTS)
                .fold(None, |acc: Option<(Instant, u8)>, s| {
                    Some(match acc {
                        Some((due, n)) => (due.min(s.next_due), n.max(s.attempts)),
                        None => (s.next_due, s.attempts),
                    })
                });
            if let Some(summary) = summary {
                self.scheduler.maintenance.insert(key, summary);
            }
        }
    }

    /// A host's refresh round (#559): for each question that fires, every
    /// other question of a host group it belongs to (`maintenance_groups`)
    /// with a row due within the grouping lead (`near`) fires in the same
    /// tick, its rows marked due, so the responder answers the host's
    /// round once instead of attaching its addresses to several answers
    /// within a second (RFC 6762 §6). A question pulled in fires the other
    /// groups it belongs to as well (an instance whose live SRVs name two
    /// hosts), until no group gains a question. A question held by a
    /// manual query stays held.
    fn pull_in_host_rounds(
        &self,
        fired: &mut Vec<(String, u16)>,
        near: &HashMap<(String, u16), Vec<(MaintenanceRow, u32)>>,
        pending: &mut HashMap<(String, u16), Vec<PendingRow>>,
        held: &dyn Fn(&(String, u16)) -> bool,
    ) {
        let lower = |key: &(String, u16)| (key.0.to_ascii_lowercase(), key.1);
        let groups = self.maintenance_groups();
        let mut firing: HashSet<(String, u16)> = fired.iter().map(lower).collect();
        let mut done = vec![false; groups.len()];
        let mut joined: Vec<(String, u16)> = Vec::new();
        loop {
            let mut grew = false;
            for (g, (host, members)) in groups.iter().enumerate() {
                if done[g] || !members.iter().any(|m| firing.contains(m)) {
                    continue;
                }
                done[g] = true;
                let mut pulled: Vec<&(String, u16)> = near
                    .keys()
                    .filter(|key| members.contains(&lower(key)))
                    .filter(|key| !fired.contains(key) && !joined.contains(key) && !held(key))
                    .collect();
                pulled.sort();
                if pulled.is_empty() {
                    continue;
                }
                log::debug!(
                    "mex: cache maintenance for {host} pulls in {}",
                    pulled
                        .iter()
                        .map(|(name, rtype)| format!("{name} {}", browse::rtype_label(*rtype)))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                for key in pulled {
                    let rows = pending.entry(key.clone()).or_default();
                    for (row, ttl) in &near[key] {
                        match rows.iter_mut().find(|(r, _, _)| r == row) {
                            Some(pending_row) => pending_row.2 = true,
                            None => rows.push((row.clone(), *ttl, true)),
                        }
                    }
                    firing.insert(lower(key));
                    joined.push(key.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        fired.extend(joined);
    }

    /// The host groups of cache maintenance (#559), one per host it covers
    /// (`maintained_hosts`): the host's A/AAAA questions and the SRV and
    /// TXT questions of every instance a live SRV places on it (#453), as
    /// ASCII-folded (name, type) keys.
    fn maintenance_groups(&self) -> Vec<(String, HashSet<(String, u16)>)> {
        self.maintained_hosts()
            .into_iter()
            .map(|host| {
                let mut members: HashSet<(String, u16)> = self
                    .records
                    .host_rows(&host)
                    .iter()
                    .filter(|r| matches!(r.rtype, rtype::A | rtype::AAAA))
                    .map(|r| (anomalies::name_key(&r.name), r.rtype))
                    .collect();
                for instance in self.records.instances_on(&host) {
                    members.insert((instance.clone(), rtype::SRV));
                    members.insert((instance, rtype::TXT));
                }
                (host, members)
            })
            .collect()
    }

    /// Transmit one maintenance query for `key`, or count it as sent when an
    /// duplicate question already asked it (RFC 6762 §7.3). Returns whether
    /// the attempt counts (false only for an unsupported record type).
    pub(super) fn send_maintenance(&mut self, key: &(String, u16), now: Instant) -> bool {
        let Some(rt) = browse::record_type_from_u16(key.1) else {
            return false;
        };
        let ka = if rt == TYPE::PTR {
            if is_enum_name(&key.0) {
                self.known_enum_answers()
            } else {
                self.known_ptrs(&key.0)
            }
        } else {
            Vec::new()
        };
        // §7.3 per interface (#441): a duplicate question on one of several interfaces, the
        // cache maintenance still goes out on the others.
        if let Some(ifaces) = self.duplicate_scope(key, &ka, &[]) {
            self.diagnostics.q_sent_maintenance += 1;
            self.diagnostics.ka_sent += ka.len() as u64;
            self.queue_question(browse::QueryRequest {
                name: key.0.clone(),
                record_type: rt,
                known_answers: ka,
                qu: false,
                ifaces,
            });
        } else {
            let name = &key.0;
            log::debug!("mex: suppressed cache maintenance query for {name} (duplicate question)");
            self.diagnostics.suppressed_maintenance += 1;
            self.diagnostics.suppressed_times.push_back(now);
            self.note_query(&key.0, key.1, OwnQuery::Suppressed, now);
        }
        self.route_own_question(&key.0, key.1, false);
        // A maintenance query also elicits new answers, so postpone the
        // exponential query for the same question: otherwise the two
        // timers can fire on the same tick and emit back-to-back
        // duplicates (RFC 6762 §5.2 spacing).
        self.scheduler.postpone_continuous_for_maintenance(key, now);
        true
    }

    /// Send the `self` question under the Questions cursor once, now
    /// (#394). A one-off nudge: it uses no maintenance attempts and moves no
    /// backoff. No popup: a send shows as `manual` in the row's LAST;
    /// a press that sends nothing is only logged.
    pub(super) fn manual_query_selected(&mut self) {
        if let Err(why) = self.try_manual_query() {
            log::debug!("mex: manual query not sent: {why}");
        }
    }

    fn try_manual_query(&mut self) -> Result<(), String> {
        if self.passive {
            return Err("passive mode sends no queries".to_string());
        }
        // Like the schedules' hold: nothing queued, nothing counted.
        if !self.query_tx.transmit().any() {
            return Err("queries on hold (no interface can transmit)".to_string());
        }
        let Some(DetailEntry::Question {
            name,
            rtype_str,
            source,
            ..
        }) = self.selected_detail_entry()
        else {
            return Err("no question row selected".to_string());
        };
        if *source != SELF_SOURCE {
            return Err(format!("{name} {rtype_str} is a foreign question"));
        }
        let name = name.trim_end_matches('.').to_string();
        let rtype_str = rtype_str.to_string();
        let Some((rtype, rt)) = browse::rtype_from_str(&rtype_str)
            .and_then(|code| browse::record_type_from_u16(code).map(|rt| (code, rt)))
        else {
            return Err(format!("{rtype_str} is never queried"));
        };
        // An NSEC-denied address type drives no query interest for this
        // service, even while its old self row is still listed. Host
        // scoped like the scheduler: a denial for an old SRV target
        // never blocks the new one.
        if let Some(DetailTarget::Service(svc)) = self.display_detail() {
            // A gone service asks nothing of its own (#531): no SRV, TXT
            // or address query, even by hand. Its type's PTR is still
            // browsed continuously, so that one may be sent.
            if !svc.is_active && rtype != rtype::PTR {
                return Err(format!("{name} {rtype_str} belongs to a gone service"));
            }
            let key = service_key(&svc.instance, &svc.service_type);
            if self
                .address_denials
                .covers(&key, rtype, &name.to_ascii_lowercase())
            {
                return Err(format!("{name} {rtype_str} is denied by NSEC"));
            }
        }
        let now = Instant::now();
        // RFC 6762 §5.2 spacing: never the same question twice within a
        // second, so key repeat cannot flood the interface and a press cannot
        // land on top of a scheduled send.
        let last = self
            .scheduler
            .history(&Scheduler::provenance_key(&name, rtype))
            .and_then(|h| h.transmitted);
        if last.is_some_and(|t| now.saturating_duration_since(t) < MANUAL_QUERY_SPACING) {
            return Err(format!("{name} {rtype_str} was sent less than 1s ago"));
        }
        let ka = if rt == TYPE::PTR {
            if is_enum_name(&name) {
                self.known_enum_answers()
            } else {
                self.known_ptrs(&name.to_ascii_lowercase())
            }
        } else {
            Vec::new()
        };
        let ka_count = ka.len() as u64;
        // Immediate, alone: a nudge doesn't wait for the tick's batch.
        if !self.query_tx.send(vec![browse::QueryRequest {
            name: name.clone(),
            record_type: rt,
            known_answers: ka,
            qu: false,
            ifaces: Vec::new(),
        }]) {
            log::warn!("mex: dropped manual query for {name} (listener channels closed)");
            return Ok(());
        }
        log::debug!("mex: sending manual query for {name} {rtype_str}");
        self.diagnostics.q_sent_manual += 1;
        self.diagnostics.ka_sent += ka_count;
        self.note_query(&name, rtype, OwnQuery::Manual, now);
        // Our query answers whatever a duplicate identical question
        // asked: it must not later stand in for a scheduled send (§7.3).
        self.scheduler.forget_duplicate(&name, rtype);
        self.route_own_question(&name, rtype, false);
        self.scheduler
            .postpone_continuous_for_manual(&(name.clone(), rtype), now);
        Ok(())
    }

    /// Add a due question to this tick's batch (#430). One asked twice in
    /// a tick (continuous query and cache maintenance) goes in once: names fold ASCII-only
    /// (RFC 6762 §16), the known answers are the union and the QU bit
    /// sticks.
    pub(super) fn queue_question(&mut self, req: browse::QueryRequest) {
        // A QU and a QM request for different interfaces stay apart:
        // merged, the QU bit would reach interfaces whose schedule asks QM
        // (#533). For the same interfaces the QU bit just sticks.
        let same = |q: &browse::QueryRequest| {
            (q.qu == req.qu || q.ifaces == req.ifaces)
                && q.record_type == req.record_type
                && q.name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(req.name.trim_end_matches('.'))
        };
        let Some(queued) = self.outbox.iter_mut().find(|q| same(q)) else {
            self.outbox.push(req);
            return;
        };
        queued.qu |= req.qu;
        // Every interface (empty) wins; otherwise ask the union of both.
        if queued.ifaces.is_empty() || req.ifaces.is_empty() {
            queued.ifaces.clear();
        } else {
            for iface in req.ifaces {
                if !queued.ifaces.contains(&iface) {
                    queued.ifaces.push(iface);
                }
            }
        }
        for ka in req.known_answers {
            if !queued
                .known_answers
                .iter()
                .any(|k| k.iface == ka.iface && k.target.eq_ignore_ascii_case(&ka.target))
            {
                queued.known_answers.push(ka);
            }
        }
    }

    /// Send this tick's questions as one batch: the listener packs them
    /// into as few packets as fit per egress interface and family. Each
    /// question is noted as transmitted once the listener takes the
    /// batch; a closed channel drops them all, logged.
    pub(super) fn flush_outbox(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.outbox);
        let asked: Vec<(String, u16, Vec<String>)> = batch
            .iter()
            .map(|q| (q.name.clone(), u16::from(q.record_type), q.ifaces.clone()))
            .collect();
        if !self.query_tx.send(batch) {
            log::warn!(
                "mex: dropped {} queued question(s) (listener channels closed)",
                asked.len()
            );
            return;
        }
        let now = Instant::now();
        for (name, rtype, ifaces) in asked {
            self.note_query_on(&name, rtype, OwnQuery::Transmitted, now, &ifaces);
        }
    }

    /// Record a query event for an interest: we transmitted it or §7.3
    /// suppression stood in for it, stamped at action time.
    pub(super) fn note_query(&mut self, name: &str, rtype: u16, origin: OwnQuery, at: Instant) {
        self.note_query_on(name, rtype, origin, at, &[]);
    }

    /// `note_query` for a query sent only on `ifaces` (#441), recorded as
    /// its interfaces; empty for every usable interface.
    pub(super) fn note_query_on(
        &mut self,
        name: &str,
        rtype: u16,
        origin: OwnQuery,
        at: Instant,
        ifaces: &[String],
    ) {
        let mut query_interfaces: Vec<String> = self
            .iface_stats
            .v4
            .iter()
            .map(|(name, _)| name.clone())
            .chain(self.iface_stats.v6.iter().map(|(name, _)| name.clone()))
            .filter(|name| {
                self.interfaces
                    .as_ref()
                    .is_none_or(|selected| selected.contains(name))
            })
            .collect();
        if !ifaces.is_empty() {
            query_interfaces = ifaces.to_vec();
        }
        query_interfaces.sort();
        query_interfaces.dedup();
        let query_interfaces = query_interfaces.join(", ");
        self.scheduler
            .note_query(name, rtype, origin, at, query_interfaces);
    }

    /// The rows that mark an interest answered: services' PTR and
    /// instance rows, enumeration answers, unresolved instances, and the
    /// hosts' own rows as the views show them — an unclaimed host's rows
    /// count like the parked addresses of old, a claimed host's only
    /// where some service shows the family. `hosts` is the pass's
    /// precomputed per-service host sets (#548): the host filter reads
    /// them instead of re-deriving each service's hosts per row.
    /// Boxed: the walk is built once per pass, not per row.
    fn live_answer_rows<'a>(
        &'a self,
        claims: &'a HostClaims,
    ) -> Box<dyn Iterator<Item = &'a browse::RawRecord> + 'a> {
        Box::new(
            self.services
                .iter()
                .flat_map(|s| {
                    self.records
                        .instance_ptrs(&s.instance, &s.service_type)
                        .into_iter()
                        .chain(
                            self.records
                                .instance_rows(&service_key(&s.instance, &s.service_type)),
                        )
                })
                .chain(
                    self.enum_entries
                        .iter()
                        .flat_map(|e| self.records.ptrs_of_type(&e.name)),
                )
                .chain(
                    self.unresolved_instances
                        .iter()
                        .flat_map(|p| self.unresolved_answers(p)),
                )
                .chain(self.records.host_records().filter(|rec| {
                    let id = anomalies::host_id(&rec.name);
                    !claims.claimed(&id)
                        || claims.family_shown(&self.address_denials, &id, rec.rtype)
                })),
        )
    }

    /// Whether a live (unexpired, nonzero-TTL) answer row exists for a
    /// normalized interest key. Matches by name alone, as the walk
    /// always has (the rows' own types scope it): a live row of the
    /// interest's name answers it. One key at a time (tests); the pass
    /// index answers batch callers.
    #[cfg(test)]
    pub(super) fn has_live_answer(&self, key: &(String, u16)) -> bool {
        let claims = self.host_claims();
        let found = self.live_answer_rows(&claims).any(|rec| {
            rec.ttl > 0
                && rec.remaining_ttl() > 0
                && Scheduler::provenance_key(&rec.name, rec.rtype).0 == key.0
        });
        found
    }

    /// Live-answer names for every interest at once (#548): one walk,
    /// the live rows' canonical names. Matches by name alone, as
    /// `has_live_answer` always has (the rows' own types scope it): a
    /// live row of the interest's name answers it.
    fn live_answer_names(&self) -> HashSet<String> {
        let claims = self.host_claims();
        self.live_answer_rows(&claims)
            .filter(|rec| rec.ttl > 0 && rec.remaining_ttl() > 0)
            .map(|rec| Scheduler::provenance_key(&rec.name, rec.rtype).0)
            .collect()
    }

    /// The hosts cache maintenance walks (#460, #453): every host a live
    /// SRV of a live service names, once. One only a gone service names
    /// is nobody's interest (#531).
    pub(super) fn maintained_hosts(&self) -> Vec<String> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut hosts: Vec<String> = Vec::new();
        for svc in self.services.iter().filter(|s| s.is_active) {
            for host in self.service_live_hosts(svc) {
                // A set, not `hosts.contains`: one host per service makes
                // the list as long as the services (#656).
                if seen.insert(host.clone()) {
                    hosts.push(host);
                }
            }
        }
        hosts
    }

    /// Earliest point at which the maintenance scan will trigger for an
    /// interest: 80% of TTL past each live row's receipt, minimum
    /// across rows. Matches the scan's coverage exactly (services,
    /// enumeration answers, unresolved instances, and every row of the
    /// hosts a live SRV names, browsable types only) so the projection
    /// never predicts a cache maintenance the scheduler would not send,
    /// nor miss one it would (the scan refreshes a family every service
    /// denies; so does this). `None` in passive mode: a
    /// passive browser transmits nothing, so no maintenance query is ever due.
    ///
    /// One interest at a time (tests); batch callers read
    /// `InterestIndex::projected` through `projected_due` instead (#548).
    #[cfg(test)]
    pub(super) fn next_maintenance_due(&self, key: &(String, u16)) -> Option<Instant> {
        if self.passive {
            return None;
        }
        let index = self.build_interest_index();
        self.projected_due(&index, key)
    }

    /// `next_maintenance_due` over a pass index: the earliest projected
    /// cache maintenance for one interest, clamped to now — a row
    /// already past 80% with no entry yet fires on the next tick, so a
    /// stale past deadline never shows.
    fn projected_due(&self, index: &InterestIndex<'_>, key: &(String, u16)) -> Option<Instant> {
        index.projected.get(key).map(|d| (*d).max(Instant::now()))
    }

    /// The pass's host claims (#548): one walk of the services, read by
    /// every host-row filter.
    fn host_claims(&self) -> HostClaims {
        let mut claims = HostClaims::default();
        for svc in &self.services {
            let key = service_key(&svc.instance, &svc.service_type);
            for host in self.service_hosts(svc) {
                claims.0.entry(host).or_default().push(key.clone());
            }
        }
        claims
    }

    /// One pass over the scheduler's maps and the cache (#548), so a
    /// snapshot over every interest (`scheduler_rows`, the state dump)
    /// costs one walk of each instead of one per interest:
    /// `next_maintenance_due`'s coverage bucketed by canonical key
    /// (projected, unclamped; `projected_due` clamps at read), the
    /// pending maintenance summaries and the continuous queries,
    /// provenance-folded. Passive mode projects nothing: it never
    /// transmits.
    pub(super) fn build_interest_index(&self) -> InterestIndex<'_> {
        let maintenance = self.scheduler.maintenance.iter().fold(
            HashMap::new(),
            |mut acc: HashMap<(String, u16), (Instant, u8)>, (k, v)| {
                // Wire-case variants of one interest (if the map ever
                // holds them) fold to the earliest due and the highest
                // attempts, not whichever iterates last.
                let key = Scheduler::provenance_key(&k.0, k.1);
                match acc.get_mut(&key) {
                    Some((due, count)) => {
                        *due = (*due).min(v.0);
                        *count = (*count).max(v.1);
                    }
                    None => {
                        acc.insert(key, *v);
                    }
                }
                acc
            },
        );
        let continuous = self
            .scheduler
            .continuous
            .iter()
            .map(|(k, e)| {
                (
                    Scheduler::provenance_key(&k.0, k.1),
                    IndexedContinuous { key: k, entry: e },
                )
            })
            .collect();
        let projected = if self.passive {
            HashMap::new()
        } else {
            self.projected_maintenance()
        };
        let live_answers = self.live_answer_names();
        let mut startups: HashMap<_, Vec<_>> = HashMap::new();
        for ((key, iface), startup) in &self.scheduler.interface_startups {
            startups.entry(key).or_default().push((iface, startup));
        }
        InterestIndex {
            maintenance,
            continuous,
            projected,
            live_answers,
            startups,
        }
    }

    /// `next_maintenance_due` for every interest at once: the same
    /// coverage (active services' PTR and instance rows, enumeration
    /// answers, unresolved instances, and the maintained hosts' rows
    /// shown per family), one walk, minima bucketed by canonical key.
    fn projected_maintenance(&self) -> HashMap<(String, u16), Instant> {
        let mut projected: HashMap<(String, u16), Instant> = HashMap::new();
        // As the scan's trigger: browsable types, live rows, and rows
        // that have not used up their four attempts.
        let mut deadline = |rec: &browse::RawRecord| {
            if rec.ttl == 0
                || !matches!(
                    rec.rtype,
                    rtype::PTR | rtype::SRV | rtype::TXT | rtype::A | rtype::AAAA
                )
                || !rec.is_live()
                || self
                    .scheduler
                    .maintenance_rows
                    .get(&maintenance_row(rec))
                    .is_some_and(|s| s.attempts >= MAINTENANCE_ATTEMPTS)
            {
                return;
            }
            // Earliest whole second satisfying the scan's trigger.
            let at = rec.received_at + Duration::from_secs((rec.ttl as u64 * 4).div_ceil(5));
            let key = Scheduler::provenance_key(&rec.name, rec.rtype);
            projected
                .entry(key)
                .and_modify(|d| *d = (*d).min(at))
                .or_insert(at);
        };
        for s in self.services.iter().filter(|s| s.is_active) {
            // The service's PTR rows are the cache's per-type store's
            // (#462), alongside its instance's rows (#461).
            for rec in self
                .records
                .instance_ptrs(&s.instance, &s.service_type)
                .into_iter()
                .chain(
                    self.records
                        .instance_rows(&service_key(&s.instance, &s.service_type)),
                )
            {
                deadline(rec);
            }
        }
        for e in &self.enum_entries {
            for rec in self.records.ptrs_of_type(&e.name) {
                deadline(rec);
            }
        }
        for p in &self.unresolved_instances {
            for rec in self.unresolved_answers(p) {
                deadline(rec);
            }
        }
        // The hosts' own rows, as the scan walks them (#460/#531):
        // every row of every host a live SRV names. No denial filter —
        // `update_maintenance` refreshes a family every service denies,
        // and the projection must predict what the scan actually sends.
        let maintained: HashSet<String> = self
            .maintained_hosts()
            .iter()
            .map(|h| anomalies::host_id(h))
            .collect();
        for rec in self
            .records
            .host_records()
            .filter(|rec| maintained.contains(&anomalies::host_id(&rec.name)))
        {
            deadline(rec);
        }
        projected
    }

    /// Authoritative per-interest snapshot for dumps and the TUI.
    /// Cache maintenance state wins over the continuous query (urgent TTL
    /// maintenance outranks hourly rediscovery); with no schedule the
    /// interest is terminal. Status distinguishes a pending send from
    /// suppression, and a quiet interest with live answers (answered)
    /// from one with nothing left (abandoned).
    ///
    /// Batch callers (the scheduler overlay's rows, the state dump) pass
    /// an index built once per pass (`build_interest_index`); the
    /// single-key form builds its own.
    #[cfg(test)]
    pub(super) fn interest_view(&self, key: &(String, u16)) -> InterestView {
        self.interest_view_indexed(key, &self.build_interest_index())
    }

    /// `interest_view` over a pass index: every per-key scan became an
    /// O(1) lookup, so a pass over every interest costs one walk of the
    /// cache instead of one per interest (#548).
    pub(super) fn interest_view_indexed(
        &self,
        key: &(String, u16),
        index: &InterestIndex<'_>,
    ) -> InterestView {
        // Canonicalize once: map keys keep wire case or are lowercased
        // depending on the map, so compare through `provenance_key`
        // everywhere (A-Z fold, other bytes exact: RFC 6762 §16).
        let key = Scheduler::provenance_key(&key.0, key.1);
        let state = self.scheduler.query_history.get(&key).cloned();
        let (attempt, maintenance_due) = index
            .maintenance
            .get(&key)
            .map(|(due, count)| (*count, Some(*due)))
            .unwrap_or((0, None));
        // A continuous query owns DUE only when its next tick sends on some interface
        // (#509): the question's continuous query, when `continuous_ifaces` leaves it
        // an interface (one answered on every usable interface only advances), or one
        // of its interface startups, each asking its own interface (#441). Nothing
        // sends in passive mode or while transmission is on hold.
        let usable = self.query_ifaces();
        let sends = !self.passive && self.query_tx.transmit().any();
        let browse = sends
            .then(|| index.continuous.get(&key))
            .flatten()
            .and_then(|c| {
                let k = c.key;
                let e = c.entry;
                // Every tick that sends, with its interfaces (empty: every
                // usable interface) and QU next send: the query's, and
                // each interface startup's. The candidates come from the
                // poll's own map (#511): it is what the next send asks,
                // so DUE cannot drift from what goes out — and the view
                // stops re-walking the cache per interest (#548). A key
                // the map has not seen yet (no poll since) falls back to
                // computing.
                let candidates = self
                    .scheduler
                    .candidates
                    .get(k)
                    .cloned()
                    .unwrap_or_else(|| self.candidate_ifaces(k, &usable));
                // The startup enumeration batch is the one QU base send
                // (RFC 6762 §5.4): until it has gone out, that
                // question's next tick asks QU.
                let base_qu = !self.scheduler.startup_qu_sent
                    && *k == Scheduler::continuous_key(ENUM_SERVICE, rtype::PTR);
                let startups = index.startups.get(k).map_or(&[][..], Vec::as_slice);
                let stream = self
                    .scheduler
                    .continuous_ifaces_with(
                        k,
                        &usable,
                        &candidates,
                        startups.iter().map(|(iface, _)| *iface),
                    )
                    .map(move |ifaces| (e.next_due, ifaces, base_qu));
                let ticks: Vec<(Instant, Vec<String>, bool)> = stream
                    .into_iter()
                    .chain(
                        startups
                            .iter()
                            .map(|(iface, ls)| (ls.next_due, vec![(*iface).clone()], ls.qu)),
                    )
                    .collect();
                let due = ticks.iter().map(|(at, _, _)| *at).min()?;
                // The interfaces the earliest tick asks, across the ticks
                // due then (interface startups share their first delay),
                // and which of those sends ask QU: a startup's first
                // send after the interface became usable (§5.4, #533),
                // or the startup batch's own tick — never a QM tick due
                // beside them.
                let mut ifaces = BTreeSet::new();
                let mut qu_ifaces: Vec<String> = Vec::new();
                for (_, tick, tick_qu) in ticks.iter().filter(|(at, _, _)| *at == due) {
                    if tick.is_empty() {
                        ifaces.extend(usable.iter().cloned());
                        if *tick_qu {
                            qu_ifaces.extend(usable.iter().cloned());
                        }
                    } else {
                        ifaces.extend(tick.iter().cloned());
                        if *tick_qu {
                            qu_ifaces.extend(tick.iter().cloned());
                        }
                    }
                }
                Some((due, ifaces, qu_ifaces))
            });
        // The interfaces a partial continuous query asks (#510): named only when they
        // are fewer than every usable interface.
        let (continuous_due, mut continuous_ifaces, mut startup_qu_ifaces) = match browse {
            Some((due, ifaces, qu)) if ifaces.len() < usable.len() => {
                (Some(due), ifaces.into_iter().collect(), qu)
            }
            Some((due, _, qu)) => (Some(due), Vec::new(), qu),
            None => (None, Vec::new(), Vec::new()),
        };
        let (timer, next_due) = match (maintenance_due, continuous_due) {
            // A continuous query due before the pending maintenance query (an interface startup,
            // say) is the next send: it owns DUE (#509).
            (Some(due), Some(browse)) if browse < due => (TimerKind::Continuous, Some(browse)),
            (Some(due), _) => (TimerKind::Maintenance, Some(due)),
            (None, Some(due)) => match self.projected_due(index, &key) {
                // Projected cache maintenance beats the continuous query:
                // the earlier maintenance owns DUE. On a tie the
                // maintenance query goes first (`maintain_expiring` runs
                // before the poll, postponing the continuous one), so it
                // owns the next send too.
                Some(proj) if proj <= due => (TimerKind::Maintenance, Some(proj)),
                _ => (TimerKind::Continuous, Some(due)),
            },
            // No schedule at all, but live rows would still trigger one:
            // the scheduler fires regardless of continuous membership
            // (except passive mode, which never transmits).
            (None, None) => match self.projected_due(index, &key) {
                Some(proj) => (TimerKind::Maintenance, Some(proj)),
                // A transmit hold paused the continuous query; the
                // interest still owns it and comes back when sending
                // resumes, so it is not expired.
                None if self.scheduler.transmit_held && index.continuous.contains_key(&key) => {
                    (TimerKind::Paused, None)
                }
                None => (TimerKind::Expired, None),
            },
        };
        let last_own = state.as_ref().and_then(|s| {
            [
                (QueryOrigin::Transmitted, s.transmitted),
                (QueryOrigin::Suppressed, s.suppressed),
            ]
            .into_iter()
            .filter_map(|(o, t)| t.map(|t| (o, t)))
            .max_by_key(|(_, t)| *t)
            .map(|(o, _)| o)
        });
        // Maintenance entries are only inserted alongside a send or a
        // suppression decision (never speculatively), so a pending
        // cache maintenance always has a last own action; the Transmitted arm
        // below is the defensive fallback, not a reachable default.
        let status = match (maintenance_due.is_some(), last_own) {
            (true, Some(QueryOrigin::Suppressed)) => InterestStatus::Suppressed,
            (true, _) => InterestStatus::Transmitted,
            (false, _) if index.live_answers.contains(&key.0) => InterestStatus::Answered,
            (false, _) => InterestStatus::Abandoned,
        };
        if timer != TimerKind::Continuous {
            continuous_ifaces.clear();
            // Only a continuous DUE can be a startup's send.
            startup_qu_ifaces.clear();
        }
        InterestView {
            state,
            attempt,
            next_due,
            timer,
            status,
            continuous_ifaces,
            startup_qu_ifaces,
        }
    }

    /// Strip a dot-separated suffix case-insensitively, returning the
    /// wire-case prefix without the separating dot. The split offset must
    /// be a character boundary: instance names may hold multi-byte UTF-8
    /// (RFC 6763 §4.1.1), so byte-slicing inside a character would panic.
    pub(super) fn strip_suffix_ci<'a>(full: &'a str, suffix: &str) -> Option<&'a str> {
        if full.len() <= suffix.len() {
            return None;
        }
        let off = full.len() - suffix.len();
        if !full.is_char_boundary(off) {
            return None;
        }
        let (prefix, tail) = full.split_at(off);
        if !tail.eq_ignore_ascii_case(suffix) {
            return None;
        }
        // Names are in presentation form: an escaped dot (`\.`) sits
        // inside a label, so the suffix doesn't start a label there.
        prefix
            .strip_suffix('.')
            .filter(|head| !browse::escapes_next(head))
    }

    /// Desired continuous queries: enumeration plus every live PTR /
    /// SRV / TXT interest, as key -> wire-case name. No A/AAAA (#550):
    /// address records are harvested passively (§6.2 additionals, §8.3
    /// announcements, overheard answers) and refreshed only as held rows
    /// by cache maintenance. Derived from live state each tick so dead
    /// services stop costing queries (RFC 6762 §5.2: no maintenance
    /// without active interest).
    pub(super) fn desired_continuous(&self) -> HashMap<(String, u16), String> {
        let mut desired = HashMap::new();
        let mut want = |name: String, rtype: u16| {
            let key = Scheduler::continuous_key(&name, rtype);
            desired.entry(key).or_insert(name);
        };
        want(ENUM_SERVICE.to_string(), rtype::PTR);
        for t in &self.scheduler.known_types {
            want(t.clone(), rtype::PTR);
        }
        for p in &self.unresolved_instances {
            want(p.service_type.clone(), rtype::PTR);
            // A gone unresolved instance asks nothing of its own (#531).
            if self
                .records
                .instance_gone_since(&p.instance, &p.service_type)
                .is_some()
            {
                continue;
            }
            let full = crate::browse::instance_name(&p.instance, &p.service_type);
            want(full.clone(), rtype::SRV);
            want(full, rtype::TXT);
        }
        for svc in &self.services {
            want(svc.service_type.clone(), rtype::PTR);
            // A gone service asks nothing of its own (#531): browsing its
            // type above is how a returning device is heard.
            if !svc.is_active {
                continue;
            }
            let full = crate::browse::instance_name(&svc.instance, &svc.service_type);
            want(full.clone(), rtype::SRV);
            want(full, rtype::TXT);
            // No A/AAAA here (#550): address records are never continuous
            // questions. The network hands them over unprompted — any
            // response carrying an address SHOULD carry the sibling family
            // too (RFC 6762 §6.2), DNS-SD SRV answers carry the target's
            // addresses as additionals, hosts announce them on startup and
            // interface change (§8.3), and other queriers' address
            // questions are answered multicast where mex overhears. Held
            // rows still refresh: cache maintenance walks the host rows
            // directly (#460), not this map.
        }
        desired
    }

    pub(super) fn poll_continuous(&mut self) {
        let now = Instant::now();
        let desired = self.desired_continuous();
        // Drop interests that went away (no queries without active interest).
        self.scheduler
            .continuous
            .retain(|k, _| desired.contains_key(k));
        let continuous = &self.scheduler.continuous;
        self.scheduler
            .answered_ifaces
            .retain(|k, _| continuous.contains_key(k));
        let usable = self.query_ifaces();
        // Where each question may be asked (#511): SRV/TXT where their
        // interest was seen, the rest on every usable interface. One index
        // per pass, not a walk per question (#643).
        let index = self.build_candidate_index();
        let candidates: HashMap<(String, u16), BTreeSet<String>> = desired
            .keys()
            .map(|k| (k.clone(), self.candidate_ifaces_in(k, &usable, &index)))
            .collect();
        // Queries first seen in this pass share one first-query delay, so
        // questions learned together (a host's addresses with its SRV/TXT)
        // stay due on one tick and keep sharing packets as they double.
        let mut first_delay: Option<Duration> = None;
        self.follow_interface_changes(&usable, &candidates, now, &mut first_delay);
        self.follow_candidate_changes(&usable, &candidates, now, &mut first_delay);
        for (key, qname) in desired {
            let cands = &candidates[&key];
            let (due, send_name) = match self.scheduler.continuous.get(&key) {
                Some(entry) => (now >= entry.next_due, entry.qname.clone()),
                None => {
                    // RFC 6762 §5.2: first query delayed 20-120ms random.
                    // A unique answer cached before the interest appeared
                    // (e.g. A/AAAA shipped as additionals with the SRV)
                    // means no other answers are forthcoming: start
                    // at the steady state, as the flush-bit path would, and let
                    // 80%-TTL cache maintenance take over. The interest is still
                    // demand: file its self row now so the Questions pane
                    // shows it pending (LAST "—", DUE `maintenance`) instead
                    // of hiding it until the first cache maintenance fires.
                    let (unknown_iface, mut answered) = self.fresh_unique_ifaces(&key);
                    // An answer on an unknown interface marks every interface usable
                    // now answered, so an interface appearing later is still noticed.
                    if unknown_iface {
                        answered.extend(usable.iter().cloned());
                    }
                    let all_answered = unknown_iface
                        || (!answered.is_empty()
                            && (cands.is_empty() || cands.is_subset(&answered)));
                    if !answered.is_empty() {
                        self.scheduler.answered_ifaces.insert(key.clone(), answered);
                    }
                    let (next_due, interval) = if all_answered {
                        self.route_own_question(&qname, key.1, false);
                        (now + MAX_CONTINUOUS_INTERVAL, MAX_CONTINUOUS_INTERVAL)
                    } else {
                        let delay = *first_delay.get_or_insert_with(|| rand_range(20, 120));
                        (now + delay, Duration::from_secs(1))
                    };
                    self.scheduler.continuous.insert(
                        key.clone(),
                        ContinuousQuery {
                            next_due,
                            interval,
                            qname: qname.clone(),
                        },
                    );
                    (false, qname)
                }
            };
            if !due {
                continue;
            }
            let Some(rt) = browse::record_type_from_u16(key.1) else {
                continue;
            };
            let ka = self.scheduled_known_answers(&key.0, rt);
            // QU on the first transmission of the enumeration query
            // (RFC 6762 §5.4 startup batch); everything afterwards is QM.
            // First-transmission (interval still 1s) rather than a single
            // flag so the QU survives the 20-120ms first-query delay.
            let qu = key.1 == rtype::PTR
                && is_enum_name(&key.0)
                && self
                    .scheduler
                    .continuous
                    .get(&key)
                    .is_some_and(|e| e.interval == Duration::from_secs(1));
            // Only the interfaces no fresh unique answer has answered yet and not on
            // their own interface startup (#441); none excluded, every interface.
            let Some(mut ifaces) = self.scheduler.continuous_ifaces(&key, &usable, cands) else {
                // Nothing left to ask on this query's interfaces this round.
                self.scheduler.advance_continuous(&key, now);
                continue;
            };
            // RFC 6762 §7.3: another querier just asked the same QM
            // question with no KA we wouldn't send — treat ours as sent.
            // QU elicits unicast and is never suppressed. A duplicate on one
            // of several interfaces we'd ask, it stands in for ours there only.
            let scope = if qu {
                Some(ifaces.clone())
            } else {
                self.duplicate_scope(&key, &ka, &ifaces)
            };
            let Some(scope) = scope else {
                let name = &key.0;
                log::debug!("mex: suppressed continuous query for {name} (duplicate question)");
                let now = Instant::now();
                self.diagnostics.suppressed_continuous += 1;
                self.diagnostics.suppressed_times.push_back(now);
                self.note_query(&key.0, key.1, OwnQuery::Suppressed, now);
                self.route_own_question(&key.0, key.1, false);
                self.scheduler.advance_continuous(&key, now);
                continue;
            };
            ifaces = scope;
            if qu {
                self.scheduler.startup_qu_sent = true;
                // Keep the flag for the passive-mode test; per-name QU above
                // no longer depends on it.
            }
            self.diagnostics.q_sent_continuous += 1;
            log::debug!(
                "mex: sending continuous query for {} (qu={})",
                send_name,
                qu
            );
            if qu {
                self.diagnostics.qu_sent += 1;
            }
            self.diagnostics.ka_sent += ka.len() as u64;
            self.queue_question(browse::QueryRequest {
                name: send_name.clone(),
                record_type: rt,
                known_answers: ka,
                qu,
                ifaces,
            });
            self.route_own_question(&send_name, key.1, qu);
            // RFC 6762 §5.2: at least 1s between the first two, then at
            // least doubling, capped at one query per hour. Send using the
            // current interval, then double for the following gap, so the
            // query is 1s, 2s, 4s, ... (doubling before use would skip
            // the 1s gap and start at 2s).
            self.scheduler.advance_continuous(&key, now);
        }
        self.poll_interface_startups(now);
    }

    pub(super) fn send_queries(&mut self) {
        // Passive mode transmits nothing: no QU batch, no continuous
        // query, no cache maintenance. Filing received data and the interface
        // refresh below still run.
        if !self.passive {
            // Learn service types before scheduling so new PTR owners are
            // browsed without waiting for a record-bearing service entry.
            // Lowercased: `_HTTP` and `_http` are the same type (RFC 6763 §7).
            for svc in &self.services {
                self.scheduler
                    .known_types
                    .insert(svc.service_type.to_ascii_lowercase());
            }
            for p in &self.unresolved_instances {
                self.scheduler
                    .known_types
                    .insert(p.service_type.to_ascii_lowercase());
            }
            for t in self.live_enum_types() {
                self.scheduler.known_types.insert(t);
            }

            // While no family can transmit, queries would be queued and
            // dropped by the listener: hold both schedules instead, so
            // nothing is counted as sent, discovery doesn't back off, and
            // maintenance attempts aren't used up (records still expire at
            // 100% TTL). When a family resumes, restart discovery with the
            // RFC 6762 §5.2 startup schedule, as for an interface coming
            // up: clearing the queries re-creates them through the normal
            // first-query path (20–120 ms jitter, steady state, startup QU).
            let can_transmit = self.query_tx.transmit().any();
            if !can_transmit {
                if !self.scheduler.transmit_held {
                    log::info!("mex: no family can transmit; queries on hold");
                }
                self.scheduler.transmit_held = true;
                // Keep the maintenance bookkeeping honest without sending:
                // expired or replaced rows drop out, live rows keep their
                // attempts and next due time.
                self.update_maintenance(false);
            } else {
                if self.scheduler.transmit_held {
                    log::info!("mex: transmission resumed; restarting discovery");
                    self.scheduler.continuous.clear();
                    self.scheduler.answered_ifaces.clear();
                    // Discovery restarts with the startup schedule, QU
                    // batch included (RFC 6762 §5.4): the interest view
                    // marks that send QU, so the flag starts over too.
                    self.scheduler.startup_qu_sent = false;
                    self.scheduler.transmit_held = false;
                    // Interfaces just came back: take a fresh interface
                    // snapshot first, so resumed queries record the
                    // interfaces they really went out on.
                    self.refresh_iface_snapshot();
                }
                self.with_question_claims(|app| {
                    app.maintain_expiring();
                    app.poll_continuous();
                });
                self.flush_outbox();
            }
        }

        // Refresh in case interfaces/addresses changed (cheap: ~1 fork/min).
        // Independent of query backoff.
        if self.last_ip_refresh.elapsed() >= LOCAL_IPS_REFRESH {
            self.refresh_iface_snapshot();
        }
    }

    /// Run `pass` with one map of who claims each name for its own
    /// questions (#650), dropped when it returns. The pass must not
    /// change services, unresolved instances or the cache: the schedules
    /// only ask and file Questions rows.
    fn with_question_claims(&mut self, pass: impl FnOnce(&mut Self)) {
        self.own_question_claims = Some(OnceCell::new());
        pass(self);
        self.own_question_claims = None;
    }

    /// Record a duplicate QM question for duplicate question suppression
    /// (RFC 6762 §7.3). Own loopback and QU questions are never stored.
    /// The remote Known-Answer set is stored dot-trimmed and lowercased;
    /// the subset check runs at send time against the KA we would send.
    pub(super) fn note_duplicate(&mut self, q: &browse::RawRecord, ev: &browse::Event) {
        if q.qu {
            return;
        }
        if self.is_local_source(&ev.source) {
            return;
        }
        self.scheduler.note_duplicate(q, &ev.query_kas);
    }

    /// The known answers a scheduled query for `name` carries: PTR only
    /// (shared records, RFC 6762 §7.1), from the enumeration or the type.
    fn scheduled_known_answers(&self, name: &str, rt: TYPE) -> Vec<browse::KnownAnswer> {
        if rt != TYPE::PTR {
            Vec::new()
        } else if is_enum_name(name) {
            self.known_enum_answers()
        } else {
            self.known_ptrs(name)
        }
    }

    /// Where our query for `key` still goes after RFC 6762 §7.3 (#441):
    /// `ifaces` are the interfaces we'd ask (empty for every usable interface). An
    /// duplicate copy stands in for ours only on the interface it came in on.
    /// On an interface we don't ask it stands in for nothing: `ifaces` unchanged,
    /// and the duplicate-question entry is kept. On one of several interfaces we ask,
    /// the others remain. On the only interface we ask, or on an unknown interface,
    /// it stands in everywhere: `None`, as before per-interface suppression.
    pub(super) fn duplicate_scope(
        &mut self,
        key: &(String, u16),
        ka: &[browse::KnownAnswer],
        ifaces: &[String],
    ) -> Option<Vec<String>> {
        let asked: Vec<String> = if ifaces.is_empty() {
            self.query_ifaces().into_iter().collect()
        } else {
            ifaces.to_vec()
        };
        let on = self.scheduler.duplicate_iface(key);
        if on.as_ref().is_some_and(|on| !asked.contains(on)) {
            return Some(ifaces.to_vec());
        }
        if !self.scheduler.suppressed_by_duplicate(key, ka) {
            return Some(ifaces.to_vec());
        }
        match on {
            Some(on) if asked.len() > 1 => {
                let name = &key.0;
                log::debug!("mex: duplicate of {name} on {on}; asking the other interfaces");
                Some(asked.into_iter().filter(|l| *l != on).collect())
            }
            _ => None,
        }
    }

    /// Follow the usable interfaces since the last poll (#441). An interface that
    /// went away is dropped from every query's answered interfaces, so it counts
    /// as new when it comes back. A new interface (just up, newly selected, or
    /// back) starts an interface startup for every question: the startup
    /// schedule on that interface alone, so the other interfaces keep theirs. The
    /// first poll only learns the interfaces.
    fn follow_interface_changes(
        &mut self,
        usable: &BTreeSet<String>,
        candidates: &HashMap<(String, u16), BTreeSet<String>>,
        now: Instant,
        first_delay: &mut Option<Duration>,
    ) {
        for answered in self.scheduler.answered_ifaces.values_mut() {
            answered.retain(|iface| usable.contains(iface));
        }
        let previous = std::mem::replace(&mut self.scheduler.last_usable, usable.clone());
        // Interface startups end with their question, interface or answer, or once
        // the interface is no candidate of the question (#511).
        let (continuous, answered_ifaces) =
            (&self.scheduler.continuous, &self.scheduler.answered_ifaces);
        self.scheduler.interface_startups.retain(|(key, iface), _| {
            continuous.contains_key(key)
                && usable.contains(iface)
                && candidates.get(key).is_some_and(|c| c.contains(iface))
                && !answered_ifaces.get(key).is_some_and(|c| c.contains(iface))
        });
        let new_ifaces: Vec<String> = if previous.is_empty() {
            Vec::new()
        } else {
            usable.difference(&previous).cloned().collect()
        };
        if new_ifaces.is_empty() {
            return;
        }
        let names = new_ifaces.join(", ");
        log::info!("mex: {names} became usable; starting discovery there");
        let delay = *first_delay.get_or_insert_with(|| rand_range(20, 120));
        // Only where the question may be asked (#511): every query's
        // question is a desired one, so it has candidates.
        let starts: Vec<((String, u16), String)> = candidates
            .iter()
            .filter(|(key, _)| self.scheduler.continuous.contains_key(*key))
            .flat_map(|(key, cands)| {
                new_ifaces
                    .iter()
                    .filter(|l| cands.contains(*l))
                    .map(|l| (key.clone(), l.clone()))
            })
            .collect();
        // The interface became usable: discovery there starts over as at
        // startup, enumeration and browsing asking QU first (RFC 6762
        // §5.4, #533), like the startup batch; SRV/TXT/addresses QM.
        for (key, iface) in starts {
            let qu = key.1 == rtype::PTR;
            self.scheduler
                .start_interface_startup(key, iface, now + delay, qu);
        }
    }

    /// Follow each query's candidate interfaces since the last poll (#511):
    /// a usable interface the question's interest has just been seen on gets
    /// an interface startup, the startup schedule there alone, as an interface that
    /// became usable does (#441). A question seen for the first time
    /// only learns its candidates, recorded before its query exists so
    /// the next poll still sees an interface it joins in between.
    fn follow_candidate_changes(
        &mut self,
        usable: &BTreeSet<String>,
        candidates: &HashMap<(String, u16), BTreeSet<String>>,
        now: Instant,
        first_delay: &mut Option<Duration>,
    ) {
        let previous = std::mem::take(&mut self.scheduler.candidates);
        for (key, cands) in candidates {
            self.scheduler.candidates.insert(key.clone(), cands.clone());
            let Some(before) = previous.get(key) else {
                continue;
            };
            if !self.scheduler.continuous.contains_key(key) {
                continue;
            }
            let answered_ifaces = self.scheduler.answered_ifaces.get(key);
            let joined: Vec<String> = cands
                .difference(before)
                .filter(|l| usable.contains(*l) && !answered_ifaces.is_some_and(|c| c.contains(*l)))
                .filter(|l| {
                    !self
                        .scheduler
                        .interface_startups
                        .contains_key(&(key.clone(), (*l).clone()))
                })
                .cloned()
                .collect();
            for iface in joined {
                log::debug!("mex: {} seen on {iface}; asking there", key.0);
                let delay = *first_delay.get_or_insert_with(|| rand_range(20, 120));
                self.scheduler
                    .start_interface_startup(key.clone(), iface, now + delay, false);
            }
        }
    }

    /// The interfaces `key`'s query may ask (#511), among `usable`: an
    /// instance's SRV/TXT where its interest was seen, every usable
    /// interface for any other question. One question's answer, for the
    /// callers outside the tick (an answer at ingest, the scheduler
    /// overlay's fallback): it walks only what can name that instance.
    /// `poll_continuous` asks every question through one
    /// `CandidateIndex` per pass instead (#643).
    pub(super) fn candidate_ifaces(
        &self,
        key: &(String, u16),
        usable: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        self.candidate_ifaces_from(key, usable, None)
    }

    /// `candidate_ifaces` read from a pass's `index`.
    pub(super) fn candidate_ifaces_in(
        &self,
        key: &(String, u16),
        usable: &BTreeSet<String>,
        index: &CandidateIndex<'_>,
    ) -> BTreeSet<String> {
        self.candidate_ifaces_from(key, usable, Some(index))
    }

    /// The candidate rule, with the placing rows from a pass's `index` or,
    /// without one, from a walk for this one question. An instance's SRV/TXT:
    /// the interfaces its PTR and subtype PTR rows and its own SRV/TXT
    /// rows arrived on. Only live rows place it: a goodbye or an expired
    /// row doesn't, and a question no live row places is asked nowhere.
    /// Every usable interface when a placing row's interface is unknown
    /// (as an unknown interface marks every interface answered, #441),
    /// and for any other question. A/AAAA have had no continuous query
    /// since #550, so nothing places them.
    fn candidate_ifaces_from(
        &self,
        key: &(String, u16),
        usable: &BTreeSet<String>,
        index: Option<&CandidateIndex<'_>>,
    ) -> BTreeSet<String> {
        if !matches!(key.1, rtype::SRV | rtype::TXT) {
            return usable.clone();
        }
        let rows = match index {
            Some(index) => self.instance_interest_rows(&key.0, index),
            None => self.instance_interest_rows_walked(&key.0),
        };
        let mut ifaces = BTreeSet::new();
        let live = |r: &&browse::RawRecord| r.ttl > 0 && r.remaining_ttl() > 0;
        for row in rows.into_iter().filter(live) {
            match self.answer_iface(row) {
                Some(iface) => {
                    ifaces.insert(iface);
                }
                None => return usable.clone(),
            }
        }
        ifaces.retain(|l| usable.contains(l));
        ifaces
    }

    /// The rows placing an instance's SRV/TXT interest (#511): its own
    /// SRV/TXT rows, and the PTR rows `instance_ptrs` would give each
    /// service or unresolved instance of that name, `instance` a full
    /// name key. Read from the pass's `index`, so finding them costs a
    /// lookup, not a walk over every service and PTR (#643).
    fn instance_interest_rows<'a>(
        &'a self,
        instance: &str,
        index: &'a CandidateIndex<'a>,
    ) -> Vec<&'a browse::RawRecord> {
        let mut rows = self.own_interest_rows(instance);
        let ptrs = index.ptrs.get(instance).map(Vec::as_slice).unwrap_or(&[]);
        let named =
            index
                .entries
                .get(instance)
                .into_iter()
                .flatten()
                .flat_map(move |(inst, ty)| {
                    ptrs.iter()
                        .filter(move |p| cache::ptr_names(p.owner, &p.named, inst, ty))
                        .map(|p| p.row)
                });
        rows.extend(named);
        rows
    }

    /// `instance_interest_rows` for one question without a pass's index:
    /// the services and unresolved instances of that name, each asked for
    /// its PTRs (`instance_ptrs`, which matches by the same rules the
    /// index groups by), so one answer at ingest costs one walk, not an
    /// index build.
    fn instance_interest_rows_walked(&self, instance: &str) -> Vec<&browse::RawRecord> {
        let mut rows = self.own_interest_rows(instance);
        for (inst, ty) in self.listed_by_key(instance) {
            rows.extend(self.records.instance_ptrs(inst, ty));
        }
        rows
    }

    /// An instance's own SRV/TXT rows, `instance` a full name key.
    fn own_interest_rows(&self, instance: &str) -> Vec<&browse::RawRecord> {
        self.records
            .instance_rows(instance)
            .into_iter()
            .filter(|r| matches!(r.rtype, rtype::SRV | rtype::TXT))
            .collect()
    }

    /// Group in one pass what places every instance's SRV/TXT interest
    /// (#643): the services' and unresolved instances' names, and every
    /// PTR and subtype PTR row by the instance its target names, both by
    /// instance name key. `poll_continuous` asks each question through it
    /// instead of walking every service and PTR per question, which made
    /// a tick quadratic in the services.
    pub(super) fn build_candidate_index(&self) -> CandidateIndex<'_> {
        let mut entries: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
        for (inst, ty) in self.listed_instances() {
            entries
                .entry(anomalies::name_key(&browse::instance_name(inst, ty)))
                .or_default()
                .push((inst, ty));
        }
        let mut ptrs: HashMap<String, Vec<IndexedPtr<'_>>> = HashMap::new();
        for (owner, named, row) in self.records.ptr_rows_with_instance() {
            let key = anomalies::name_key(&browse::instance_name(&named.0, &named.1));
            // A PTR whose instance no service or unresolved instance
            // holds places nothing (none asks its SRV/TXT).
            if entries.contains_key(&key) {
                ptrs.entry(key)
                    .or_default()
                    .push(IndexedPtr { owner, named, row });
            }
        }
        CandidateIndex { entries, ptrs }
    }

    /// Ask the questions whose interface startups are due (#441): each on its
    /// own interface alone, §7.3-suppressed only by a duplicate question there,
    /// then doubling; once its interval has caught up with the question's
    /// query, the interface joins that query.
    fn poll_interface_startups(&mut self, now: Instant) {
        /// One interface startup due now.
        struct Due {
            key: (String, u16),
            iface: String,
            /// The question's name as sent (wire case).
            qname: String,
            /// The startup's current interval.
            step: Duration,
            /// The question's own interval: the startup joins it there.
            joins_at: Duration,
            /// This send asks QU (#533).
            qu: bool,
        }
        let due: Vec<Due> = self
            .scheduler
            .interface_startups
            .iter()
            .filter(|(_, stream)| now >= stream.next_due)
            .filter_map(|((key, iface), stream)| {
                let entry = self.scheduler.continuous.get(key)?;
                Some(Due {
                    key: key.clone(),
                    iface: iface.clone(),
                    qname: entry.qname.clone(),
                    step: stream.interval,
                    joins_at: entry.interval,
                    qu: stream.qu,
                })
            })
            .collect();
        for Due {
            key,
            iface,
            qname,
            step,
            joins_at,
            qu,
        } in due
        {
            let Some(rt) = browse::record_type_from_u16(key.1) else {
                continue;
            };
            let ka = self.scheduled_known_answers(&key.0, rt);
            // A QU send elicits unicast replies: no duplicate stands in
            // for it (RFC 6762 §7.3), as for the startup batch.
            let scope = if qu {
                Some(vec![iface.clone()])
            } else {
                self.duplicate_scope(&key, &ka, std::slice::from_ref(&iface))
            };
            match scope {
                None => {
                    self.diagnostics.suppressed_continuous += 1;
                    self.diagnostics.suppressed_times.push_back(now);
                    self.note_query_on(
                        &key.0,
                        key.1,
                        OwnQuery::Suppressed,
                        now,
                        std::slice::from_ref(&iface),
                    );
                }
                Some(ifaces) => {
                    self.diagnostics.q_sent_continuous += 1;
                    if qu {
                        self.diagnostics.qu_sent += 1;
                    }
                    self.diagnostics.ka_sent += ka.len() as u64;
                    self.queue_question(browse::QueryRequest {
                        name: qname.clone(),
                        record_type: rt,
                        known_answers: ka,
                        qu,
                        ifaces,
                    });
                }
            }
            self.route_own_question(&qname, key.1, qu);
            // Send using the current interval, then double (RFC 6762 §5.2);
            // caught up with the question's query, the interface joins it.
            let next = (step * 2).min(MAX_CONTINUOUS_INTERVAL);
            if next >= joins_at {
                self.scheduler.interface_startups.remove(&(key, iface));
            } else {
                self.scheduler.interface_startups.insert(
                    (key, iface),
                    InterfaceStartup {
                        next_due: now + step,
                        interval: next,
                        qu: false,
                    },
                );
            }
        }
    }

    /// The usable interfaces queries go out on: interface names of both
    /// families, within the `-i` selection.
    pub(super) fn query_ifaces(&self) -> BTreeSet<String> {
        self.iface_stats
            .v4
            .iter()
            .map(|(name, _)| name.clone())
            .chain(self.iface_stats.v6.iter().map(|(name, _)| name.clone()))
            .filter(|name| {
                self.interfaces
                    .as_ref()
                    .is_none_or(|selected| selected.contains(name))
            })
            .collect()
    }

    /// The interface (interface name) `rec` arrived on, as `query_ifaces` names
    /// it: its resolved name, else the IPv6 interface with its index. `None`
    /// when neither is known.
    pub(super) fn answer_iface(&self, rec: &browse::RawRecord) -> Option<String> {
        if !rec.iface.is_empty() {
            return Some(rec.iface.clone());
        }
        self.iface_stats
            .v6
            .iter()
            .find(|(_, idx)| *idx == rec.ifindex && rec.ifindex != 0)
            .map(|(name, _)| name.clone())
    }

    /// The interfaces fresh unique answers for `key` arrived on (#441), and
    /// whether one came on an unknown interface (which then marks them all answered,
    /// as before answers were per interface).
    pub(super) fn fresh_unique_ifaces(&self, key: &(String, u16)) -> (bool, BTreeSet<String>) {
        let mut unknown = false;
        let mut answered = BTreeSet::new();
        for r in self.fresh_unique_answers(key) {
            match self.answer_iface(r) {
                Some(iface) => {
                    answered.insert(iface);
                }
                None => unknown = true,
            }
        }
        (unknown, answered)
    }

    /// Whether a live unique answer (`is_unique_answer`) for `key` is
    /// cached and still before its 80%-TTL cache maintenance window. Scheduling reads
    /// the interfaces of those answers (`fresh_unique_answers`); this is the
    /// tests' yes/no view.
    #[cfg(test)]
    pub(super) fn has_fresh_unique_answer(&self, key: &(String, u16)) -> bool {
        self.fresh_unique_answers(key).next().is_some()
    }

    /// The live unique answers for `key` still before their 80%-TTL
    /// maintenance window, out of the rows filed under the question's
    /// name (#648). Only rows a view shows count (`shows_row`): a row
    /// denied everywhere never did (#460, #461, #462), and one parked with
    /// no service to claim it waits for its SRV.
    fn fresh_unique_answers<'s>(
        &'s self,
        key: &'s (String, u16),
    ) -> impl Iterator<Item = &'s browse::RawRecord> + 's {
        let fresh = |r: &browse::RawRecord| {
            if !is_unique_answer(r)
                || r.ttl == 0
                || r.rtype != key.1
                || r.name.trim_end_matches('.').to_ascii_lowercase() != key.0
            {
                return false;
            }
            let elapsed = r.ttl_elapsed_secs();
            !in_maintenance_window(elapsed, r.ttl)
        };
        // Freshness first: the view check walks the listed instances.
        self.records
            .rows_named(&key.0)
            .into_iter()
            .filter(move |(_, r)| fresh(r))
            .filter(|(store, r)| self.shows_row(*store, r))
            .map(|(_, r)| r)
    }

    /// The listed instances (`listed_instances`) whose full name has the
    /// name key `key`: the service of that name by its index (#656), and
    /// any unresolved instance of it (few: an instance is unresolved only
    /// until its SRV arrives).
    fn listed_by_key<'s>(&'s self, key: &'s str) -> impl Iterator<Item = (&'s str, &'s str)> {
        let service = self.services.by_key(key).map(|i| {
            (
                self.services[i].instance.as_str(),
                self.services[i].service_type.as_str(),
            )
        });
        service.into_iter().chain(
            self.unresolved_instances
                .iter()
                .filter(move |p| {
                    anomalies::name_key(&browse::instance_name(&p.instance, &p.service_type)) == key
                })
                .map(|p| (p.instance.as_str(), p.service_type.as_str())),
        )
    }

    /// Every service's and unresolved instance's (instance, service type).
    fn listed_instances(&self) -> impl Iterator<Item = (&str, &str)> {
        self.services
            .iter()
            .map(|s| (s.instance.as_str(), s.service_type.as_str()))
            .chain(
                self.unresolved_instances
                    .iter()
                    .map(|p| (p.instance.as_str(), p.service_type.as_str())),
            )
    }

    /// Whether a view shows `rec`, filed in `store`: a PTR or subtype PTR
    /// naming a service's or unresolved instance's instance, that
    /// instance's own rows (unresolved instances already drive SRV/TXT
    /// interest, `desired_continuous`), or a host row whose family a
    /// service shows.
    fn shows_row(&self, store: cache::Store, rec: &browse::RawRecord) -> bool {
        match store {
            cache::Store::Ptr | cache::Store::Subtypes => {
                // `ptr_names` matches only the instance the target
                // names, so only that one is looked up.
                let owner = (store == cache::Store::Ptr).then(|| anomalies::name_key(&rec.name));
                let named = cache::ptr_row_instance(rec);
                let key = anomalies::name_key(&browse::instance_name(&named.0, &named.1));
                let shown = self
                    .listed_by_key(&key)
                    .any(|(i, t)| cache::ptr_names(owner.as_deref(), &named, i, t));
                shown
            }
            cache::Store::Instances => {
                let key = anomalies::name_key(&rec.name);
                let shown = self.listed_by_key(&key).next().is_some();
                shown
            }
            cache::Store::Hosts => {
                self.host_family_shown(&anomalies::host_id(&rec.name), rec.rtype)
            }
        }
    }
}

/// Known answers (RFC 6762 §7.1) from cached PTR `rows`: each live one
/// with at least half its TTL left, sent with its remaining TTL and scoped
/// to the interface it arrived on, once per target and interface.
fn known_answers<'a>(
    rows: impl IntoIterator<Item = &'a browse::RawRecord>,
) -> Vec<browse::KnownAnswer> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for rec in rows {
        if rec.rtype != rtype::PTR || rec.ttl == 0 {
            continue;
        }
        let remaining = rec.remaining_ttl();
        // u64: twice a 32-bit TTL overflows u32.
        if u64::from(remaining) * 2 < u64::from(rec.ttl) {
            continue;
        }
        let target = rec.rdata.trim_end_matches('.').to_string();
        if seen.insert((target.to_ascii_lowercase(), rec.iface.clone())) {
            out.push(browse::KnownAnswer {
                target,
                ttl: remaining,
                iface: rec.iface.clone(),
            });
        }
    }
    out
}
