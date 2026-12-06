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
    /// deletes, Enter applies, Esc cancels (clears). Every other key,
    /// the overlay toggles and `q` included, is text or nothing.
    pub(super) fn handle_filter_key(&mut self, key: &KeyEvent) {
        match key.code {
            KeyCode::Enter => self.view_state.filter_editing = false,
            KeyCode::Esc => {
                self.view_state.filter_editing = false;
                self.clear_filter();
            }
            KeyCode::Backspace => self.change_filter(FilterQuery::pop),
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.change_filter(|q| q.push(c))
            }
            _ => {}
        }
    }

    /// Change the query, then keep the cursor on the same row when it
    /// survives, else put it on the first selectable stop, and scroll the
    /// list back to the top. The row is named before the change: its
    /// index means nothing in the new list.
    fn change_filter(&mut self, edit: impl FnOnce(&mut FilterQuery)) {
        let before = self.selected_identity();
        edit(&mut self.view_state.main_filter);
        let items = self.display_items();
        self.view_state.selected_display = before
            .and_then(|id| items.iter().position(|it| self.item_identity(it) == id))
            .or_else(|| items.iter().position(|it| self.is_selectable(it)))
            .unwrap_or(0);
        self.layout.list_offset.set(0);
        self.clamp_selection();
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
    ) -> Option<Vec<DisplayItem>> {
        let query = &self.view_state.main_filter;
        if query.is_empty() || query.matches(&self.header_fields(label)) {
            return Some(members);
        }
        let kept: Vec<DisplayItem> = members
            .into_iter()
            .filter(|it| query.matches(&self.item_fields(it)))
            .collect();
        (!kept.is_empty()).then_some(kept)
    }

    /// What a host header shows: its display name, key and addresses.
    fn header_fields(&self, label: &str) -> Vec<String> {
        let mut fields = vec![self.host_display_name(label), label.to_string()];
        fields.extend(self.host_addresses(label));
        fields
    }

    /// What a Hosts row stands for: an instance's names, type (full and
    /// short), subtypes, host, port, TXT data and its hosts' addresses;
    /// an enumeration row's name and PTR targets; the `(unattributed)`
    /// row's findings as rendered.
    fn item_fields(&self, item: &DisplayItem) -> Vec<String> {
        match item {
            DisplayItem::Host { label } => self.header_fields(label),
            DisplayItem::Instance { index } => {
                let s = &self.services[*index];
                let mut fields = vec![
                    s.instance.clone(),
                    s.service_type.clone(),
                    Self::short_service_type(&s.service_type),
                    s.hostname.clone(),
                    Self::host_key(&s.hostname),
                    self.host_display_name(&Self::host_key(&s.hostname)),
                    s.port.to_string(),
                ];
                fields.extend(
                    s.subtypes
                        .iter()
                        .map(|st| String::from_utf8_lossy(st).into_owned()),
                );
                fields.extend(
                    self.records
                        .instance_rows(&service_key(&s.instance, &s.service_type))
                        .into_iter()
                        .filter(|r| r.rtype == rtype::TXT)
                        .map(|r| r.rdata.clone()),
                );
                for host in self.service_hosts(s) {
                    fields.extend(self.host_addresses(&Self::host_key(&host)));
                }
                fields
            }
            DisplayItem::Enum { index } => {
                let entry = &self.enum_entries[*index];
                let mut fields = vec![entry.name.clone()];
                fields.extend(
                    self.enum_ordered_answers(entry)
                        .into_iter()
                        .map(|r| r.rdata.clone()),
                );
                fields
            }
            DisplayItem::Unattributed => self
                .anomalies()
                .into_iter()
                .filter(|a| a.service == anomalies::UNATTRIBUTED_SERVICE)
                .flat_map(|a| {
                    [
                        Some(a.kind.as_str().to_string()),
                        Some(a.message),
                        Some(a.rfc.to_string()),
                        Some(a.requirement.to_string()),
                        a.record_name,
                        a.rdata,
                        a.source,
                    ]
                })
                .flatten()
                .collect(),
        }
    }
}

/// A Hosts row by name rather than position.
#[derive(PartialEq, Eq)]
enum ItemIdentity {
    Host(String),
    Instance(String, String),
    Enum(String),
    Unattributed,
}
