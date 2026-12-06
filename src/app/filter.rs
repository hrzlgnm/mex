// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The quick filter (#618): a `/` query that narrows what a surface
//! lists, presentation only. Nothing here reads or changes what mex
//! browses, asks, caches or analyses.
//!
//! The Hosts pane applies it while building its item list
//! (`App::display_items_with`), so selection, paging, group jumps,
//! folding and the detail target all see the same filtered list.

use super::*;

/// One surface's filter query: the text as typed and its terms.
///
/// A term matches a field when its characters occur in it in order,
/// contiguously or not, folding ASCII case only (RFC 6762 §16, as names
/// fold everywhere in mex); every term must match some field. A query
/// with no terms (empty or whitespace only) matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterQuery {
    text: String,
    terms: Vec<Vec<char>>,
}

/// The longest term that must match contiguously (`FilterQuery::term_in`).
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

    /// Whether every term matches one of `fields`. Each term is matched
    /// against one field at a time, so a term never spans two fields.
    pub fn matches<S: AsRef<str>>(&self, fields: &[S]) -> bool {
        self.terms.iter().all(|term| {
            fields
                .iter()
                .any(|field| Self::term_in(term, field.as_ref()))
        })
    }

    /// Whether `term` occurs in `field`, ASCII case folded: a term of up
    /// to `SHORT_TERM` characters as a contiguous run, a longer one with
    /// its characters in order. A short term taken as a subsequence
    /// matches nearly everything (`srv` in `_services._dns-sd…`). A
    /// contiguous occurrence is one such order, so it needs no check of
    /// its own: the filter only keeps or drops rows, never ranks them.
    fn term_in(term: &[char], field: &str) -> bool {
        let folded = field.chars().map(|c| c.to_ascii_lowercase());
        if term.len() <= SHORT_TERM {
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

impl App {
    /// The Hosts pane's filter (#618).
    pub fn main_filter(&self) -> &FilterQuery {
        &self.view_state.main_filter
    }

    /// Whether the `/` filter input is taking keys.
    pub fn filter_editing(&self) -> bool {
        self.view_state.filter_editing
    }

    /// `/`: start editing the filter.
    pub(super) fn start_filter(&mut self) {
        self.view_state.filter_editing = true;
    }

    /// `n`: clear the applied filter.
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

    /// Change the query, then keep the cursor on the same row when it
    /// survives, else put it on the first selectable stop, and restart
    /// the list's scroll from the top: the draw then shows it as near the
    /// top as keeps the cursor in view. The row is named before the
    /// change: its index means nothing in the new list.
    fn change_filter(&mut self, edit: impl FnOnce(&mut FilterQuery)) {
        // `n` on no filter, Backspace on an empty input: nothing changes,
        // so nothing scrolls.
        let mut query = self.view_state.main_filter.clone();
        edit(&mut query);
        if query.text() == self.view_state.main_filter.text() {
            return;
        }
        let before = self.selected_identity();
        self.view_state.main_filter = query;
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
    /// A target hidden only by folding stays, as without a filter.
    pub(super) fn drop_filtered_out_detail(&mut self) {
        let hosts = HostFields::default();
        let mut dropped = false;
        if let Some((ty, inst)) = &self.sticky_key {
            let shown = self
                .services
                .iter()
                .position(|s| &s.service_type == ty && &s.instance == inst)
                .is_some_and(|index| {
                    let label = Self::host_key(&self.services[index].hostname);
                    self.filter_group(&label, vec![DisplayItem::Instance { index }], &hosts)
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
                    self.filter_group(ENUM_HOST, vec![DisplayItem::Enum { index }], &hosts)
                        .is_some()
                });
            if !shown {
                self.sticky_enum_key = None;
                dropped = true;
            }
        }
        if self.sticky_unattributed
            && self
                .filter_group(UNATTRIBUTED_HOST, vec![DisplayItem::Unattributed], &hosts)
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

    fn selected_identity(&self) -> Option<ItemIdentity> {
        let items = self.display_items();
        items
            .get(self.view_state.selected_display)
            .map(|it| self.item_identity(it))
    }

    /// One host group's rows as the filter leaves them (#618): every
    /// member when nothing filters or the header itself matches, else the
    /// matching members; `None` when the group drops out (a filter
    /// matches neither its header nor any member).
    pub(super) fn filter_group(
        &self,
        label: &str,
        members: Vec<DisplayItem>,
        hosts: &HostFields,
    ) -> Option<Vec<DisplayItem>> {
        let query = &self.view_state.main_filter;
        if query.is_empty() || query.matches(&self.header_fields(label, hosts)) {
            return Some(members);
        }
        let kept: Vec<DisplayItem> = members
            .into_iter()
            .filter(|it| query.matches(&self.item_fields(it, hosts)))
            .collect();
        (!kept.is_empty()).then_some(kept)
    }

    /// What a host header shows: its display name, key and addresses.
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
    /// short), subtypes, host, port, TXT data and its hosts' addresses;
    /// an enumeration row's name and PTR targets; the `(unattributed)`
    /// row's findings as rendered.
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
                // As the Answers pane shows them (`\xNN` escapes), and
                // as text.
                for st in &s.subtypes {
                    fields.push(anomalies::display_subtype(st));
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
                fields
            }
            DisplayItem::Enum { index } => {
                let entry = &self.enum_entries[*index];
                let mut fields = vec![entry.name.clone()];
                // Its PTR targets as the Answers pane shows them
                // (`display_rdata`: escaped dots unescaped), and raw.
                for r in self.enum_ordered_answers(entry) {
                    fields.push(browse::display_rdata(r.rtype, &r.rdata));
                    fields.push(r.rdata.clone());
                }
                fields
            }
            // The last analysis's text (`App::anomalies`, run every
            // draw), as `has_unattributed` reads its flag: rerunning the
            // analyzer for every list build would cost a full analysis
            // per keypress and per lookup. Each source also as the pane
            // names it, `label (Device)`, and by its device alone.
            DisplayItem::Unattributed => {
                let mut fields = self.unattributed_text.borrow().clone();
                let sources = self.unattributed_sources.borrow();
                if !sources.is_empty() {
                    let book = self.address_book();
                    for src in sources.iter() {
                        if let Some(device) = book.resolve_label(src) {
                            fields.push(device.display());
                            fields.push(format!("{src} ({})", device.display()));
                        }
                    }
                }
                fields
            }
        }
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
enum ItemIdentity {
    Host(String),
    Instance(String, String),
    Enum(String),
    Unattributed,
}
