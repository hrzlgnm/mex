// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The quick filter (#618): a `/` query that narrows what a surface
//! lists, presentation only. Nothing here reads or changes what mex
//! browses, asks, caches or analyses.
//!
//! Each surface keeps its own query: the main view, and each overlay.
//! The Hosts pane applies its query while building its item list
//! (`App::display_items_with`), so selection, paging, group jumps,
//! folding and the detail target all see the same filtered list; each
//! overlay's row accessor applies the overlay's, so the overlay's
//! layout, counts and scrolling see only the rows it lists.
//!
//! A Hosts row also matches the findings its badge counts (#669): the
//! last analysis's text per owner (`App::finding_text`), so a finding
//! term finds every host, service, enumeration or `(unattributed)` entry
//! that carries it, exactly as badged.

use super::input::Overlay;
use super::*;

/// How a surface's query matched (#678). `Exact` while some row of the
/// surface matches every term as written; `Loose` when none does and a
/// term long enough to spread out let the query fall back to gap
/// matching. The header marks a loose surface, since its rows need not
/// contain what was typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchTier {
    Exact,
    Loose,
}

/// One surface's filter query: the text as typed and its terms.
///
/// A term matches a field when it occurs in it, folding ASCII case only
/// (RFC 6762 §16, as names fold everywhere in mex); every term must
/// match some field. A query with no terms (empty or whitespace only)
/// matches everything. How a term occurs depends on the surface's
/// `MatchTier`: as written, or, in the loose tier, with gaps allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterQuery {
    text: String,
    terms: Vec<Vec<char>>,
}

/// The longest term that matches only as written, even in the loose
/// tier: spread out, a short term matches nearly everything (`srv` in
/// `_services._dns-sd…`).
const SHORT_TERM: usize = 3;

impl FilterQuery {
    #[cfg(test)]
    pub(super) fn new(text: &str) -> Self {
        let mut query = Self::default();
        query.set(text.to_string());
        query
    }

    /// The query as typed.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether the query narrows nothing (no terms).
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Whether every term matches one of `fields` in `tier`. Each term is
    /// matched against one field at a time, so a term never spans two
    /// fields.
    pub fn matches<S: AsRef<str>>(&self, fields: &[S], tier: MatchTier) -> bool {
        self.terms.iter().all(|term| {
            fields
                .iter()
                .any(|field| Self::term_in(term, field.as_ref(), tier))
        })
    }

    /// A surface's rows as the query leaves them, and the tier that
    /// chose them: `build` lists the surface for a tier, exact first;
    /// only when that leaves nothing, and some term could match spread
    /// out, the loose listing (#678). A query is one rule for the whole
    /// surface, so a row that contains the terms as written hides every
    /// row that only holds them with gaps. A loose listing that is empty
    /// too reads as exact: there is no loose match to mark.
    pub fn tiered<R>(&self, build: impl Fn(MatchTier) -> Vec<R>) -> (Vec<R>, MatchTier) {
        let exact = build(MatchTier::Exact);
        if !exact.is_empty() || !self.terms.iter().any(|t| t.len() > SHORT_TERM) {
            return (exact, MatchTier::Exact);
        }
        let loose = build(MatchTier::Loose);
        if loose.is_empty() {
            return (loose, MatchTier::Exact);
        }
        (loose, MatchTier::Loose)
    }

    /// One group's members as the query leaves them in `tier`: every
    /// member when the query is empty or the `header` matches, else the
    /// matching members; `None` when the group drops out (a query
    /// matches neither its header nor any member).
    pub fn filter_group<T>(
        &self,
        header: &[impl AsRef<str>],
        members: Vec<T>,
        fields: impl Fn(&T) -> Vec<String>,
        tier: MatchTier,
    ) -> Option<Vec<T>> {
        if self.is_empty() || self.matches(header, tier) {
            return Some(members);
        }
        let kept: Vec<T> = members
            .into_iter()
            .filter(|m| self.matches(&fields(m), tier))
            .collect();
        (!kept.is_empty()).then_some(kept)
    }

    /// Whether `term` occurs in `field`, ASCII case folded: as a
    /// contiguous run, or in the loose tier, for a term longer than
    /// `SHORT_TERM`, with its characters in order and gaps allowed. A
    /// contiguous occurrence is one such order, so it needs no check of
    /// its own there.
    fn term_in(term: &[char], field: &str, tier: MatchTier) -> bool {
        let folded = field.chars().map(|c| c.to_ascii_lowercase());
        if tier == MatchTier::Exact || term.len() <= SHORT_TERM {
            let field: Vec<char> = folded.collect();
            return term.is_empty() || field.windows(term.len()).any(|w| w == term);
        }
        let mut want = term.iter().peekable();
        for c in folded {
            match want.peek() {
                Some(w) if **w == c => {
                    want.next();
                }
                Some(_) => {}
                None => break,
            }
        }
        want.peek().is_none()
    }

    pub(super) fn push(&mut self, c: char) {
        let mut text = std::mem::take(&mut self.text);
        text.push(c);
        self.set(text);
    }

    pub(super) fn pop(&mut self) {
        let mut text = std::mem::take(&mut self.text);
        text.pop();
        self.set(text);
    }

    fn set(&mut self, text: String) {
        self.terms = text
            .split_whitespace()
            .map(|t| t.chars().map(|c| c.to_ascii_lowercase()).collect())
            .collect();
        self.text = text;
    }
}

/// Every surface's query: the main view's (the Hosts pane) and each
/// overlay's, independent of each other and kept while an overlay is
/// closed.
#[derive(Debug, Clone, Default)]
pub struct Filters {
    main: FilterQuery,
    diagnostics: FilterQuery,
    scheduler: FilterQuery,
    address_book: FilterQuery,
    help: FilterQuery,
}

impl Filters {
    /// The query of `surface`: an overlay, or `None` for the main view.
    fn of(&self, surface: Option<Overlay>) -> &FilterQuery {
        match surface {
            None => &self.main,
            Some(Overlay::Diagnostics) => &self.diagnostics,
            Some(Overlay::Scheduler) => &self.scheduler,
            Some(Overlay::AddressBook) => &self.address_book,
            Some(Overlay::Help) => &self.help,
        }
    }

    fn of_mut(&mut self, surface: Option<Overlay>) -> &mut FilterQuery {
        match surface {
            None => &mut self.main,
            Some(Overlay::Diagnostics) => &mut self.diagnostics,
            Some(Overlay::Scheduler) => &mut self.scheduler,
            Some(Overlay::AddressBook) => &mut self.address_book,
            Some(Overlay::Help) => &mut self.help,
        }
    }
}

impl App {
    /// The query of `surface`: an overlay, or `None` for the main view.
    pub(crate) fn filter_of(&self, surface: Option<Overlay>) -> &FilterQuery {
        self.view_state.filters.of(surface)
    }

    /// The query of what's in front: the open overlay's, else the main
    /// view's. The header shows it.
    pub fn active_filter(&self) -> &FilterQuery {
        self.filter_of(self.open_overlay())
    }

    /// The tier the open surface's query matched in (#678), for the
    /// header's `(loose)` mark: the surface's list built as it is drawn,
    /// over the frame's finding set `found`. Only a query asks.
    pub fn active_filter_tier(&self, found: &[anomalies::Anomaly]) -> MatchTier {
        if self.active_filter().is_empty() {
            return MatchTier::Exact;
        }
        match self.open_overlay() {
            None => self.host_groups_tiered(&self.gone_hosts()).1,
            Some(Overlay::Diagnostics) => {
                self.filter_diagnostics_rows(self.all_diagnostics_rows(found))
                    .1
            }
            Some(Overlay::Scheduler) => self.filter_scheduler_rows(self.all_scheduler_rows()).1,
            Some(Overlay::AddressBook) => {
                self.filter_address_book(self.address_book_with_evidence().entries())
                    .1
            }
            Some(Overlay::Help) => self.help_sections_tiered().1,
        }
    }

    /// Whether the `/` filter input is taking keys. It edits the active
    /// surface's query; no surface can open or close while it does, since
    /// the overlay toggles are text then.
    pub fn filter_editing(&self) -> bool {
        self.view_state.filter_editing
    }

    /// `/`: start editing the active surface's query.
    pub(super) fn start_filter(&mut self) {
        self.view_state.filter_editing = true;
    }

    /// `n`: clear the active surface's query.
    pub(super) fn clear_filter(&mut self) {
        self.change_filter(|q| *q = FilterQuery::default());
    }

    /// A key while the filter input edits: text appends, Backspace
    /// deletes, Enter applies, Esc cancels (clears). Every other
    /// unmodified character, the overlay toggles and `q` included, is
    /// text; Ctrl or Alt chords and other keys do nothing (the caller
    /// takes Ctrl+C and Ctrl+Z first). A character with Ctrl and Alt
    /// together is text: terminals that report AltGr (`@`, `{`, `\` on
    /// many layouts) send it as that pair. Any other key with Ctrl+Alt
    /// does nothing too.
    pub(super) fn handle_filter_key(&mut self, key: &KeyEvent) {
        let chord = key.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT);
        let altgr_char = chord == KeyModifiers::CONTROL | KeyModifiers::ALT
            && matches!(key.code, KeyCode::Char(_));
        if !chord.is_empty() && !altgr_char {
            return;
        }
        match key.code {
            KeyCode::Enter => self.view_state.filter_editing = false,
            KeyCode::Esc => {
                self.view_state.filter_editing = false;
                self.clear_filter();
            }
            KeyCode::Backspace => self.change_filter(FilterQuery::pop),
            KeyCode::Char(c) => self.change_filter(|q| q.push(c)),
            _ => {}
        }
    }

    /// Change the active surface's query. An overlay scrolls back to the
    /// top (the horizontal pan stays). The Hosts pane keeps the cursor on
    /// the same row when it survives, else puts it on the first
    /// selectable stop, and restarts its scroll from the top: the draw
    /// then shows it as near the top as keeps the cursor in view. The row
    /// is named before the change, since its index means nothing in the
    /// new list.
    fn change_filter(&mut self, edit: impl FnOnce(&mut FilterQuery)) {
        // `n` on no filter, Backspace on an empty input: nothing changes,
        // so nothing scrolls.
        let surface = self.open_overlay();
        let mut query = self.filter_of(surface).clone();
        edit(&mut query);
        if query.text() == self.filter_of(surface).text() {
            return;
        }
        if let Some(overlay) = surface {
            *self.view_state.filters.of_mut(surface) = query;
            overlay.reset_scroll(&self.layout);
            return;
        }
        let before = self.selected_identity();
        *self.view_state.filters.of_mut(None) = query;
        self.filter_checked_at = None;
        let items = self.display_items();
        self.view_state.selected_display = before
            .and_then(|id| items.iter().position(|it| self.item_identity(it) == id))
            .or_else(|| items.iter().position(|it| self.is_selectable(it)))
            .unwrap_or(0);
        self.layout.list_offset.set(0);
        // Also drops a detail target the query hides.
        self.clamp_selection();
    }

    /// Forget a remembered detail target the query hides: with no row
    /// left to select, the right panes would otherwise keep showing it.
    /// A target hidden only by folding stays, as without a filter. The
    /// target counts in the tier the whole pane matched in (#678).
    pub(super) fn drop_filtered_out_detail(&mut self) {
        let hosts = HostFields::default();
        let tier = self.host_groups_tiered(&self.gone_hosts()).1;
        let mut dropped = false;
        if let Some((ty, inst)) = &self.sticky_key {
            let shown = self
                .services
                .iter()
                .position(|s| &s.service_type == ty && &s.instance == inst)
                .is_some_and(|index| {
                    let label = Self::host_key(&self.services[index].hostname);
                    self.filter_group(&label, vec![DisplayItem::Instance { index }], &hosts, tier)
                        .is_some()
                });
            if !shown {
                self.sticky_key = None;
                dropped = true;
            }
        }
        if let Some(name) = &self.sticky_enum_key {
            let shown = self
                .enum_entries
                .iter()
                .position(|e| &e.name == name)
                .is_some_and(|index| {
                    self.filter_group(ENUM_HOST, vec![DisplayItem::Enum { index }], &hosts, tier)
                        .is_some()
                });
            if !shown {
                self.sticky_enum_key = None;
                dropped = true;
            }
        }
        if self.sticky_unattributed
            && self
                .filter_group(
                    UNATTRIBUTED_HOST,
                    vec![DisplayItem::Unattributed],
                    &hosts,
                    tier,
                )
                .is_none()
        {
            self.sticky_unattributed = false;
            dropped = true;
        }
        if dropped && self.display_detail().is_none() {
            self.view_state.detail_selected = 0;
            self.restart_for_new_row();
        }
    }

    /// A Hosts row's identity, stable across a filter change (indices
    /// shift as rows drop out, names don't).
    fn item_identity(&self, item: &DisplayItem) -> ItemIdentity {
        match item {
            DisplayItem::Host { label } => ItemIdentity::Host(label.clone()),
            DisplayItem::Instance { index } => {
                let s = &self.services[*index];
                ItemIdentity::Instance(s.service_type.clone(), s.instance.clone())
            }
            DisplayItem::Enum { index } => {
                ItemIdentity::Enum(self.enum_entries[*index].name.clone())
            }
            DisplayItem::Unattributed => ItemIdentity::Unattributed,
        }
    }

    pub(super) fn selected_identity(&self) -> Option<ItemIdentity> {
        let items = self.display_items();
        items
            .get(self.view_state.selected_display)
            .map(|it| self.item_identity(it))
    }

    /// One frame's analysis, prepared once: the findings, with the
    /// cursor kept on its row. The analysis republishes the finding text
    /// the filter reads, which can reorder the filtered list under the
    /// cursor, so the row is named before it runs and followed after.
    /// Render the returned findings with the same state (`ui::draw_with_findings`).
    pub fn prepare_draw(&mut self) -> Vec<anomalies::Anomaly> {
        let anchor = self.selected_identity();
        let found = self.anomalies();
        self.follow_identity(anchor);
        found
    }

    /// Keep the cursor on its row after the list was rebuilt under it:
    /// `anchor` is the selected row's identity from before a draw ran
    /// the analysis. A finding reorders the filtered list (a group that
    /// gains one is inserted above), so the row's index means nothing
    /// afterwards. When the row is gone, the cursor is clamped as after
    /// any data change.
    pub(super) fn follow_identity(&mut self, anchor: Option<ItemIdentity>) {
        let Some(anchor) = anchor else { return };
        let items = self.display_items();
        match items.iter().position(|it| self.item_identity(it) == anchor) {
            Some(pos) if pos != self.view_state.selected_display => {
                self.view_state.selected_display = pos;
                self.clamp_selection();
                self.touch();
            }
            Some(_) => {}
            None => self.clamp_selection(),
        }
    }

    /// One host group's rows as the filter leaves them in `tier` (#618):
    /// every member when nothing filters or the header itself matches,
    /// else the matching members; `None` when the group drops out (a
    /// filter matches neither its header nor any member).
    pub(super) fn filter_group(
        &self,
        label: &str,
        members: Vec<DisplayItem>,
        hosts: &HostFields,
        tier: MatchTier,
    ) -> Option<Vec<DisplayItem>> {
        let query = self.filter_of(None);
        // No lookups at all without a query: the pane builds this list
        // several times per frame.
        if query.is_empty() {
            return Some(members);
        }
        // A header also matches the findings its group stands for
        // (#669): a host's badge, the `(unattributed)` group's, or the
        // enumeration row's, whose header alone carries the word. The
        // early return above keeps this out of an unfiltered build.
        let owner = match label {
            UNATTRIBUTED_HOST => anomalies::UNATTRIBUTED_SERVICE,
            ENUM_HOST => anomalies::ENUMERATION_SERVICE,
            _ => label,
        };
        let mut header = self.header_fields(label, hosts);
        header.extend(self.finding_fields(owner));
        query.filter_group(&header, members, |it| self.item_fields(it, hosts), tier)
    }

    /// The last analysis's text of an owner's findings (`App::anomalies`,
    /// run every draw), as `has_unattributed` reads its flag: rerunning
    /// the analyzer for every list build would cost a full analysis per
    /// keypress and per lookup. An owner's text is cloned per build
    /// only while a query narrows.
    /// The `(unattributed)` sources, the only ones kept, also as the
    /// pane names them, `label (Device)`, and by their device alone.
    fn finding_fields(&self, owner: &str) -> Vec<String> {
        let text = self.finding_text.borrow();
        let Some(findings) = text.get(owner) else {
            return Vec::new();
        };
        let mut fields = findings.text.clone();
        if owner == crate::anomalies::UNATTRIBUTED_SERVICE && !findings.sources.is_empty() {
            let book = self.address_book();
            for src in &findings.sources {
                if let Some(device) = book.resolve_label(src) {
                    fields.push(device.display());
                    fields.push(format!("{src} ({})", device.display()));
                }
            }
        }
        fields
    }

    /// What a host header shows besides its findings: its display name,
    /// key and addresses.
    fn header_fields(&self, label: &str, hosts: &HostFields) -> Vec<String> {
        if let Some(fields) = hosts.0.borrow().get(label) {
            return fields.clone();
        }
        let mut fields = vec![self.host_display_name(label), label.to_string()];
        fields.extend(self.host_addresses(label));
        hosts
            .0
            .borrow_mut()
            .insert(label.to_string(), fields.clone());
        fields
    }

    /// What a Hosts row stands for: an instance's names, type (full and
    /// short), subtypes (label and full browse name), host, port, TXT data, its hosts' addresses and
    /// the findings its badge counts (#669); an enumeration row's name,
    /// PTR targets and findings; the `(unattributed)` row's findings as
    /// rendered.
    pub(super) fn item_fields(&self, item: &DisplayItem, hosts: &HostFields) -> Vec<String> {
        match item {
            DisplayItem::Host { label } => self.header_fields(label, hosts),
            DisplayItem::Instance { index } => {
                let s = &self.services[*index];
                let mut fields = vec![
                    s.instance.clone(),
                    s.service_type.clone(),
                    Self::short_service_type(&s.service_type),
                    s.hostname.clone(),
                    s.port.to_string(),
                ];
                // As the Answers pane's `subt` row shows them (`\xNN`
                // escapes), and as text; and the full browse name with
                // its `_sub` label (RFC 6763 §7.1), the `subt` and `srvc`
                // rows' text joined, so `sub` finds every service that
                // has a subtype (#674).
                let service_type = s.service_type.trim_end_matches('.');
                for st in &s.subtypes {
                    let label = anomalies::display_subtype(st);
                    fields.push(format!("{label}._sub.{service_type}"));
                    fields.push(label);
                    fields.push(String::from_utf8_lossy(st).into_owned());
                }
                fields.extend(
                    self.records
                        .instance_rows(&service_key(&s.instance, &s.service_type))
                        .into_iter()
                        .filter(|r| r.rtype == rtype::TXT)
                        .map(|r| r.rdata.clone()),
                );
                // Its host's header fields (display name, key,
                // addresses), and those of every live SRV target.
                let mut keys = vec![Self::host_key(&s.hostname)];
                keys.extend(self.service_hosts(s).iter().map(|h| Self::host_key(h)));
                keys.sort();
                keys.dedup();
                for key in keys {
                    fields.extend(self.header_fields(&key, hosts));
                }
                // The findings its badge counts (#669).
                fields.extend(
                    self.finding_fields(&anomalies::service_id(&s.instance, &s.service_type)),
                );
                fields
            }
            DisplayItem::Enum { index } => {
                let entry = &self.enum_entries[*index];
                let mut fields = vec![entry.name.clone()];
                fields.extend(self.finding_fields(anomalies::ENUMERATION_SERVICE));
                // Its PTR targets as the Answers pane shows them
                // (`display_rdata`: escaped dots unescaped), and raw.
                for r in self.enum_ordered_answers(entry) {
                    fields.push(browse::display_rdata(r.rtype, &r.rdata));
                    fields.push(r.rdata.clone());
                }
                fields
            }
            DisplayItem::Unattributed => self.finding_fields(anomalies::UNATTRIBUTED_SERVICE),
        }
    }
}

impl App {
    /// The diagnostics overlay's rows as its query leaves them: a section
    /// stays whole when its title matches, else with its matching rows
    /// (key or value), and drops out when neither does. Rows before the
    /// first section form a group of their own with no title.
    pub(super) fn filter_diagnostics_rows(
        &self,
        rows: Vec<(String, String)>,
    ) -> (Vec<(String, String)>, MatchTier) {
        let query = self.filter_of(Some(Overlay::Diagnostics));
        if query.is_empty() {
            return (rows, MatchTier::Exact);
        }
        query.tiered(|tier| Self::filter_diagnostics_in(query, rows.clone(), tier))
    }

    /// `filter_diagnostics_rows` in one tier.
    fn filter_diagnostics_in(
        query: &FilterQuery,
        rows: Vec<(String, String)>,
        tier: MatchTier,
    ) -> Vec<(String, String)> {
        // Split at the section headers (an empty value marks one).
        type Row = (String, String);
        let mut groups: Vec<(Option<Row>, Vec<Row>)> = Vec::new();
        for row in rows {
            if row.1.is_empty() {
                groups.push((Some(row), Vec::new()));
            } else if let Some(group) = groups.last_mut() {
                group.1.push(row);
            } else {
                groups.push((None, vec![row]));
            }
        }
        let mut out = Vec::new();
        for (header, members) in groups {
            let title: Vec<&str> = header.iter().map(|(k, _)| k.as_str()).collect();
            let Some(kept) =
                query.filter_group(&title, members, |(k, v)| vec![k.clone(), v.clone()], tier)
            else {
                continue;
            };
            out.extend(header);
            out.extend(kept);
        }
        out
    }

    /// The scheduler overlay's rows as its query leaves them: a row stays
    /// when every term matches its type, name, timer word or one of its
    /// interfaces. The overlay groups the rows into sections itself, so
    /// a section with no row left drops out and the counts follow.
    pub(super) fn filter_scheduler_rows(
        &self,
        rows: Vec<SchedulerRow>,
    ) -> (Vec<SchedulerRow>, MatchTier) {
        let query = self.filter_of(Some(Overlay::Scheduler));
        if query.is_empty() {
            return (rows, MatchTier::Exact);
        }
        let usable = self.usable_ifaces();
        let fields: Vec<Vec<String>> = rows
            .iter()
            .map(|r| {
                let mut fields = vec![r.rtype_str.clone(), r.name.clone(), r.timer.clone()];
                // The interfaces as the overlay's IFACES cell shows them:
                // none without a due, every usable one for a row that
                // asks everywhere (empty `ifaces`).
                if r.due_in_secs.is_some() {
                    let ifaces = if r.ifaces.is_empty() {
                        &usable
                    } else {
                        &r.ifaces
                    };
                    for iface in ifaces {
                        // `eth0(QU)` where the cell marks a QU send.
                        if r.qu_ifaces.contains(iface) {
                            fields.push(format!("{iface}(QU)"));
                        }
                        fields.push(iface.clone());
                    }
                }
                fields
            })
            .collect();
        query.tiered(|tier| {
            rows.iter()
                .zip(&fields)
                .filter(|(_, f)| query.matches(f, tier))
                .map(|(r, _)| r.clone())
                .collect()
        })
    }

    /// The address book's entries as its query leaves them: an entry stays
    /// whole when its header matches (address, interfaces, inferred
    /// link-local source), else with its matching owners (name or
    /// announcer), and drops out when neither does.
    pub(super) fn filter_address_book(
        &self,
        entries: Vec<crate::devices::AddressEntry>,
    ) -> (Vec<crate::devices::AddressEntry>, MatchTier) {
        let query = self.filter_of(Some(Overlay::AddressBook));
        if query.is_empty() {
            return (entries, MatchTier::Exact);
        }
        query.tiered(|tier| Self::filter_address_book_in(query, entries.clone(), tier))
    }

    /// `filter_address_book` in one tier.
    fn filter_address_book_in(
        query: &FilterQuery,
        entries: Vec<crate::devices::AddressEntry>,
        tier: MatchTier,
    ) -> Vec<crate::devices::AddressEntry> {
        entries
            .into_iter()
            .filter_map(|mut entry| {
                // The header as drawn: the title's name, the address, the
                // interface label (`@eth0[2]`, `if#2` when the name never
                // resolved) and the bare interface name.
                let mut header = vec![
                    // The title's name: the preferred owner, short.
                    entry.display(),
                    entry.address.to_string(),
                    entry.iface_text(),
                    entry.iface.clone(),
                    // The remaining TTL as the title draws it. It counts
                    // down, so a number matches only while it's shown.
                    format!("ttl {}s", entry.ttl_remaining_secs),
                ];
                // The inferred link-local source as drawn (`~fe80::…`)
                // and bare.
                if let Some(link_local) = entry.inferred_from {
                    header.push(format!("~{link_local}"));
                    header.push(link_local.to_string());
                }
                header.extend(entry.also_on.iter().cloned());
                // As the header draws them: ` · also wlan0,eth1`.
                if !entry.also_on.is_empty() {
                    header.push(format!("also {}", entry.also_on.join(",")));
                }
                let owners = std::mem::take(&mut entry.owners);
                // An owner's SOURCE cell as drawn (`ip@iface`,
                // `ip%iface`) and the bare address.
                let kept = query.filter_group(
                    &header,
                    owners,
                    |o| {
                        vec![
                            o.name.clone(),
                            entry.source_text(o),
                            o.announcer.to_string(),
                        ]
                    },
                    tier,
                )?;
                entry.owners = kept;
                Some(entry)
            })
            .collect()
    }
}

/// One list build's host header fields (display name, key, addresses),
/// each host looked up once: both lookups walk every service, so asking
/// them per row would make a build quadratic in the services. Lives for
/// one build only, so it never serves stale data.
#[derive(Default)]
pub(super) struct HostFields(RefCell<HashMap<String, Vec<String>>>);

/// A Hosts row by name rather than position.
#[derive(PartialEq, Eq)]
pub(super) enum ItemIdentity {
    Host(String),
    Instance(String, String),
    Enum(String),
    Unattributed,
}
