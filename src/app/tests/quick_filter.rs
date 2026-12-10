// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The Hosts pane's quick filter (#618): keys in through `handle_key`,
//! assertions on the item list the pane draws.

use super::*;
use crate::app::{FilterQuery, MatchTier};
use crossterm::event::{KeyCode, KeyModifiers};

fn announce(app: &mut App, instance: &str, stype: &str, host: &str, port: u16) {
    let full = format!("{instance}.{stype}");
    ingest(app, &raw_record(stype, rtype::PTR, "PTR", &full, 120));
    let mut srv = raw_record(&full, rtype::SRV, "SRV", &format!("0 0 {port} {host}"), 120);
    srv.flush_bit = true;
    ingest(app, &srv);
}

/// Two hosts: `printer.local` with an IPP printer, `nas.local` with a
/// web UI and an SMB share.
fn two_hosts() -> App {
    let mut app = App::new().unwrap();
    announce(
        &mut app,
        "Office Printer",
        "_ipp._tcp.local.",
        "printer.local.",
        631,
    );
    announce(&mut app, "NAS Web", "_http._tcp.local.", "nas.local.", 5000);
    announce(&mut app, "NAS Share", "_smb._tcp.local.", "nas.local.", 445);
    ingest(
        &mut app,
        &raw_record("nas.local.", rtype::A, "A", "192.168.1.20", 120),
    );
    app.evict_expired();
    app
}

fn type_str(app: &mut App, text: &str) {
    for c in text.chars() {
        press(app, KeyCode::Char(c));
    }
}

pub(super) fn filter(app: &mut App, text: &str) {
    press(app, KeyCode::Char('/'));
    type_str(app, text);
}

/// The instance names listed, in order.
fn instances(app: &App) -> Vec<String> {
    app.display_items()
        .iter()
        .filter_map(|it| match it {
            DisplayItem::Instance { index } => Some(app.services[*index].instance.clone()),
            _ => None,
        })
        .collect()
}

/// The host headers listed, in order.
fn headers(app: &App) -> Vec<String> {
    app.display_items()
        .into_iter()
        .filter_map(|it| match it {
            DisplayItem::Host { label } => Some(label),
            _ => None,
        })
        .collect()
}

fn selected(app: &App) -> Option<DisplayItem> {
    app.display_items()
        .get(app.view_state.selected_display)
        .cloned()
}

// The matcher.

const EXACT: MatchTier = MatchTier::Exact;
const LOOSE: MatchTier = MatchTier::Loose;

#[test]
fn an_empty_or_blank_query_matches_everything() {
    for text in ["", "   ", "\t"] {
        let q = FilterQuery::new(text);
        assert!(q.is_empty());
        for tier in [EXACT, LOOSE] {
            assert!(q.matches(&["anything"], tier));
            assert!(q.matches::<&str>(&[], tier));
        }
    }
}

#[test]
fn every_term_must_match_some_field_in_any_order() {
    let fields = ["Office Printer", "_ipp._tcp.local."];
    for tier in [EXACT, LOOSE] {
        assert!(FilterQuery::new("office ipp").matches(&fields, tier));
        assert!(FilterQuery::new("ipp office").matches(&fields, tier));
        assert!(!FilterQuery::new("office smb").matches(&fields, tier));
    }
}

#[test]
fn a_term_never_spans_two_fields() {
    for tier in [EXACT, LOOSE] {
        assert!(!FilterQuery::new("abcd").matches(&["ab", "cd"], tier));
    }
}

#[test]
fn the_exact_tier_matches_terms_as_written() {
    assert!(FilterQuery::new("print").matches(&["Office Printer"], EXACT));
    assert!(FilterQuery::new("e p").matches(&["Office Printer"], EXACT));
    assert!(!FilterQuery::new("offp").matches(&["Office Printer"], EXACT));
    assert!(!FilterQuery::new("nabto").matches(&["no answer before the timeout"], EXACT));
}

#[test]
fn the_loose_tier_allows_gaps_in_longer_terms_only() {
    assert!(FilterQuery::new("print").matches(&["Office Printer"], LOOSE));
    assert!(FilterQuery::new("offp").matches(&["Office Printer"], LOOSE));
    assert!(
        !FilterQuery::new("ofpo").matches(&["Office Printer"], LOOSE),
        "in order"
    );
    // Up to three characters stay contiguous even here.
    assert!(FilterQuery::new("srv").matches(&["SRV"], LOOSE));
    assert!(!FilterQuery::new("srv").matches(&["_services._dns-sd._udp.local."], LOOSE));
    assert!(!FilterQuery::new("ofp").matches(&["Office Printer"], LOOSE));
}

#[test]
fn case_folds_ascii_only_and_punctuation_matches_literally() {
    for tier in [EXACT, LOOSE] {
        assert!(FilterQuery::new("OFFICE").matches(&["office"], tier));
        assert!(FilterQuery::new("_ipp._tcp").matches(&["_ipp._tcp.local."], tier));
        assert!(!FilterQuery::new("é").matches(&["É"], tier));
        assert!(FilterQuery::new("É").matches(&["Café É"], tier));
    }
}

/// `two_hosts` plus `Nabbed Toolbox`, which holds n…a…b…t…o only with
/// gaps, on the printer, and, with `nabto`, `Nabto Cam` on the NAS.
fn nabto_hosts(nabto: bool) -> App {
    let mut app = two_hosts();
    announce(
        &mut app,
        "Nabbed Toolbox",
        "_http._tcp.local.",
        "printer.local.",
        80,
    );
    if nabto {
        announce(
            &mut app,
            "Nabto Cam",
            "_http._tcp.local.",
            "nas.local.",
            8080,
        );
    }
    app.evict_expired();
    app
}

#[test]
fn a_term_as_written_hides_rows_that_hold_it_only_with_gaps() {
    let mut app = nabto_hosts(true);
    filter(&mut app, "nabto");
    assert_eq!(instances(&app), ["Nabto Cam"]);
    assert_eq!(app.active_filter_tier(), MatchTier::Exact);
}

#[test]
fn with_no_match_as_written_the_filter_falls_back_to_gaps() {
    let mut app = nabto_hosts(false);
    filter(&mut app, "nabto");
    assert_eq!(instances(&app), ["Nabbed Toolbox"]);
    assert_eq!(app.active_filter_tier(), MatchTier::Loose);
    let mut app = two_hosts();
    filter(&mut app, "offp");
    assert_eq!(instances(&app), ["Office Printer"]);
}

#[test]
fn a_short_term_never_falls_back_to_gaps() {
    let mut app = two_hosts();
    filter(&mut app, "ofp");
    assert!(instances(&app).is_empty());
    assert_eq!(app.active_filter_tier(), MatchTier::Exact);
}

#[test]
fn a_header_matched_with_gaps_keeps_its_whole_group() {
    let mut app = two_hosts();
    filter(&mut app, "naslcl");
    assert_eq!(instances(&app), ["NAS Share", "NAS Web"]);
    assert_eq!(app.active_filter_tier(), MatchTier::Loose);
}

#[test]
fn a_row_in_a_folded_group_keeps_the_filter_exact() {
    let mut app = nabto_hosts(true);
    app.view_state.selected_display = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Host { label } if label.starts_with("nas")))
        .unwrap();
    app.toggle_collapse();
    filter(&mut app, "nabto");
    assert!(
        !instances(&app).contains(&"Nabbed Toolbox".to_string()),
        "the folded Nabto Cam matches as written"
    );
    assert_eq!(app.active_filter_tier(), MatchTier::Exact);
}

#[test]
fn each_surface_picks_its_own_tier() {
    // Through drawn frames: the header reads the tier the surface in
    // front noted while the frame built its list.
    let loose = |app: &App| screen(app, 120, 30)[1].contains("(loose)");
    let mut app = two_hosts();
    filter(&mut app, "offp");
    press(&mut app, KeyCode::Enter);
    assert!(loose(&app));
    // The help overlay's own query, over the loose Hosts pane.
    press(&mut app, KeyCode::Char('?'));
    filter(&mut app, "filt");
    assert!(!loose(&app), "the overlay matches as written");
    press(&mut app, KeyCode::Char('r'));
    assert!(loose(&app));
    assert!(!app.help_sections().is_empty());
    // Back to the Hosts pane, still loose under its own query.
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('?'));
    assert!(loose(&app));
    assert_eq!(instances(&app), ["Office Printer"]);
}

#[test]
fn nothing_matching_either_tier_shows_no_rows_and_no_mark() {
    let mut app = two_hosts();
    filter(&mut app, "zzzz");
    assert!(instances(&app).is_empty());
    assert_eq!(app.active_filter_tier(), MatchTier::Exact);
    let row = screen(&app, 120, 20)[1].clone();
    assert!(!row.contains("(loose)"), "{row}");
}

#[test]
fn slash_narrows_the_list_as_you_type() {
    let mut app = two_hosts();
    assert_eq!(instances(&app).len(), 3);
    filter(&mut app, "nas");
    assert!(app.filter_editing());
    assert_eq!(app.filter_of(None).text(), "nas");
    // `nas.local` matches as a header: its whole group stays.
    assert_eq!(instances(&app), ["NAS Share", "NAS Web"]);
    type_str(&mut app, " web");
    assert_eq!(instances(&app), ["NAS Web"]);
}

#[test]
fn enter_keeps_the_filter_and_esc_clears_it() {
    let mut app = two_hosts();
    filter(&mut app, "ipp");
    press(&mut app, KeyCode::Enter);
    assert!(!app.filter_editing());
    assert_eq!(instances(&app), ["Office Printer"]);
    // Applied, `j` moves again rather than typing.
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(app.filter_of(None).text(), "ipp");

    press(&mut app, KeyCode::Char('/'));
    type_str(&mut app, "x");
    press(&mut app, KeyCode::Esc);
    assert!(!app.filter_editing());
    assert!(app.filter_of(None).text().is_empty());
    assert_eq!(instances(&app).len(), 3);
    assert!(app.running, "Esc cancels the filter, it doesn't quit");
}

#[test]
fn n_clears_an_applied_filter() {
    let mut app = two_hosts();
    filter(&mut app, "ipp");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('n'));
    assert!(app.filter_of(None).text().is_empty());
    assert_eq!(instances(&app).len(), 3);
}

#[test]
fn backspace_widens_the_filter_again() {
    let mut app = two_hosts();
    filter(&mut app, "smbx");
    assert!(instances(&app).is_empty());
    press(&mut app, KeyCode::Backspace);
    assert_eq!(instances(&app), ["NAS Share"]);
}

#[test]
fn every_printable_key_is_text_while_editing() {
    let mut app = two_hosts();
    filter(&mut app, "q?dsaFj*n/");
    assert_eq!(app.filter_of(None).text(), "q?dsaFj*n/");
    assert!(app.running);
    assert!(app.open_overlay().is_none());
    assert!(app.findings_enabled);
    assert!(app.collapsed_hosts.is_empty());
}

#[test]
fn ctrl_c_still_quits_while_editing() {
    let mut app = two_hosts();
    filter(&mut app, "x");
    press_with(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert!(!app.running);
}

#[test]
fn a_matching_child_keeps_its_header_with_only_the_matches() {
    let mut app = two_hosts();
    filter(&mut app, "share");
    assert_eq!(headers(&app), ["nas.local"]);
    assert_eq!(instances(&app), ["NAS Share"]);
    assert_eq!(app.host_service_count("nas.local"), 1);
    assert_eq!(app.host_service_count("printer.local"), 0);
}

#[test]
fn a_header_address_keeps_the_whole_group() {
    let mut app = two_hosts();
    filter(&mut app, "192.168.1.20");
    assert_eq!(headers(&app), ["nas.local"]);
    assert_eq!(app.host_service_count("nas.local"), 2);
}

#[test]
fn rows_match_by_port_type_and_txt() {
    let mut app = two_hosts();
    filter(&mut app, "631");
    assert_eq!(instances(&app), ["Office Printer"]);
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "smb.tcp");
    assert_eq!(instances(&app), ["NAS Share"]);
    press(&mut app, KeyCode::Esc);

    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "model=LaserJet; color=T");
    announce(&mut app, "Other", "_http._tcp.local.", "other.local.", 80);
    app.evict_expired();
    filter(&mut app, "laserjet");
    assert_eq!(instances(&app), ["Test"]);
}

#[test]
fn the_enumeration_group_filters_by_its_types() {
    let mut app = two_hosts();
    for stype in ["_ipp._tcp.local.", "_http._tcp.local."] {
        ingest(
            &mut app,
            &raw_record(
                "_services._dns-sd._udp.local.",
                rtype::PTR,
                "PTR",
                stype,
                120,
            ),
        );
    }
    app.evict_expired();
    assert!(headers(&app).contains(&ENUM_HOST.to_string()));
    filter(&mut app, "printer");
    assert!(
        !headers(&app).contains(&ENUM_HOST.to_string()),
        "no enumeration row names a printer"
    );
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "_ipp");
    let enums = app
        .display_items()
        .iter()
        .filter(|it| matches!(it, DisplayItem::Enum { .. }))
        .count();
    assert!(enums >= 1);
    assert!(app.host_service_count(ENUM_HOST) <= app.enum_entries.len());
    assert_eq!(app.host_service_count(ENUM_HOST), enums);
}

#[test]
fn the_unattributed_row_matches_its_findings_text() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    ingest(
        &mut app,
        &raw_record(
            "router.fritz.box.",
            rtype::SOA,
            "TYPE6",
            "rdlength=30",
            4500,
        ),
    );
    // The row's text is the last analysis's, which every draw runs.
    app.anomalies();
    filter(&mut app, "fritz");
    let items = app.display_items();
    assert!(items
        .iter()
        .any(|it| matches!(it, DisplayItem::Unattributed)));
    assert!(instances(&app).is_empty());
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "zzz");
    assert!(!app
        .display_items()
        .iter()
        .any(|it| matches!(it, DisplayItem::Unattributed)));
}

#[test]
fn a_gone_service_still_matches() {
    let mut app = two_hosts();
    ingest(
        &mut app,
        &raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "Office Printer._ipp._tcp.local.",
            0,
        ),
    );
    app.evict_expired();
    assert!(app
        .services
        .iter()
        .any(|s| s.instance == "Office Printer" && !s.is_active));
    filter(&mut app, "office");
    assert_eq!(instances(&app), ["Office Printer"]);
}

#[test]
fn the_cursor_stays_on_its_row_when_it_survives() {
    let mut app = two_hosts();
    select_instance(&mut app, "NAS Web");
    filter(&mut app, "nas");
    assert!(matches!(
        selected(&app),
        Some(DisplayItem::Instance { index }) if app.services[index].instance == "NAS Web"
    ));
    assert_eq!(
        app.display_service().map(|s| s.instance.as_str()),
        Some("NAS Web")
    );
}

#[test]
fn the_cursor_takes_the_first_stop_when_its_row_drops_out() {
    let mut app = two_hosts();
    select_instance(&mut app, "NAS Web");
    filter(&mut app, "printer");
    let sel = selected(&app).expect("a row is selected");
    assert!(app.is_selectable(&sel));
    assert!(matches!(
        sel,
        DisplayItem::Instance { index } if app.services[index].instance == "Office Printer"
    ));
    assert_eq!(
        app.display_service().map(|s| s.instance.as_str()),
        Some("Office Printer"),
        "the detail panes follow the cursor"
    );
}

#[test]
fn navigation_stays_inside_the_filtered_list() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    press(&mut app, KeyCode::Enter);
    let len = app.display_items().len();
    for _ in 0..5 {
        press(&mut app, KeyCode::Char('j'));
    }
    assert!(app.view_state.selected_display < len);
    assert_eq!(app.group_labels(), ["nas.local"]);
    press(&mut app, KeyCode::Char('L'));
    press(&mut app, KeyCode::End);
    assert!(app.view_state.selected_display < len);
    // Folding works on the filtered group.
    press(&mut app, KeyCode::Char('*'));
    assert!(instances(&app).is_empty());
    assert_eq!(headers(&app), ["nas.local"]);
}

#[test]
fn nothing_matching_leaves_an_empty_list() {
    let mut app = two_hosts();
    filter(&mut app, "zzzz");
    assert!(app.display_items().is_empty());
    press(&mut app, KeyCode::Char('j'));
    assert!(app.display_detail().is_none() || app.display_service().is_none());
}

#[test]
fn filtering_works_in_passive_mode() {
    let mut app = two_hosts();
    app.passive = true;
    filter(&mut app, "ipp");
    assert_eq!(instances(&app), ["Office Printer"]);
}

#[test]
fn a_query_that_hides_the_shown_service_clears_the_detail_panes() {
    let mut app = two_hosts();
    let pos = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Instance { index } if app.services[*index].instance == "NAS Web"))
        .unwrap();
    app.view_state.selected_display = pos;
    app.clamp_selection();
    assert!(app.display_detail().is_some());
    filter(&mut app, "zzzz");
    assert!(app.display_items().is_empty());
    assert!(
        app.display_detail().is_none(),
        "no filtered-out service in the detail panes"
    );
    assert_eq!(app.view_state.detail_selected, 0);
}

#[test]
fn folding_keeps_the_detail_target_the_query_still_shows() {
    let mut app = two_hosts();
    let pos = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Instance { index } if app.services[*index].instance == "NAS Web"))
        .unwrap();
    app.view_state.selected_display = pos;
    app.clamp_selection();
    filter(&mut app, "nas");
    press(&mut app, KeyCode::Enter);
    // Fold the NAS group: the cursor sits on its header, and the
    // remembered target still shows.
    app.view_state.selected_display = 0;
    app.toggle_collapse();
    assert!(app.display_detail().is_some());
    press(&mut app, KeyCode::Char('/'));
    type_str(&mut app, " w");
    assert!(
        matches!(app.display_detail(), Some(DetailTarget::Service(s)) if s.instance == "NAS Web"),
        "a target hidden only by folding stays"
    );
}

#[test]
fn a_long_query_keeps_its_end_visible_in_the_header() {
    let mut app = two_hosts();
    filter(&mut app, &format!("{}tail-end", "x".repeat(200)));
    let text = screen(&app, 100, 30).join("\n");
    assert!(text.contains("…"), "{text}");
    assert!(text.contains("tail-end▏"), "{text}");
}

// The overlays: each keeps its own query.

fn diag_keys(app: &App) -> Vec<String> {
    app.diagnostics_rows().into_iter().map(|(k, _)| k).collect()
}

#[test]
fn each_surface_keeps_its_own_query() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    press(&mut app, KeyCode::Enter);
    let all = diag_keys(&app).len();
    press(&mut app, KeyCode::Char('d'));
    assert_eq!(
        diag_keys(&app).len(),
        all,
        "the main filter leaves diagnostics alone"
    );
    assert!(app.active_filter().is_empty());
    filter(&mut app, "packets");
    press(&mut app, KeyCode::Enter);
    assert!(diag_keys(&app).len() < all);
    // Closing keeps the overlay's query; the main view's comes back.
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.active_filter().text(), "nas");
    assert_eq!(instances(&app), ["NAS Share", "NAS Web"]);
    press(&mut app, KeyCode::Char('d'));
    assert_eq!(app.active_filter().text(), "packets");
    // `n` clears only the overlay's.
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(diag_keys(&app).len(), all);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.active_filter().text(), "nas");
}

#[test]
fn diagnostics_keeps_a_matching_section_whole_and_prunes_the_rest() {
    let mut app = two_hosts();
    let rows = app.diagnostics_rows();
    // The first section and its rows.
    let first = rows.iter().position(|(_, v)| v.is_empty()).unwrap();
    let title = rows[first].0.clone();
    let len = rows[first + 1..]
        .iter()
        .take_while(|(_, v)| !v.is_empty())
        .count();
    press(&mut app, KeyCode::Char('d'));
    filter(&mut app, &title);
    let kept = app.diagnostics_rows();
    let at = kept.iter().position(|(k, _)| *k == title).unwrap();
    assert_eq!(
        kept[at + 1..]
            .iter()
            .take_while(|(_, v)| !v.is_empty())
            .count(),
        len,
        "a matching title keeps every row: {kept:?}"
    );
    // A row match keeps its section header and drops sections with none.
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "packets");
    let kept = app.diagnostics_rows();
    assert!(!kept.is_empty());
    for (i, (_, v)) in kept.iter().enumerate() {
        if v.is_empty() {
            let has_rows = kept.get(i + 1).is_some_and(|(_, v)| !v.is_empty());
            assert!(
                has_rows || FilterQuery::new("packets").matches(&[&kept[i].0], MatchTier::Exact)
            );
        } else {
            assert!(
                FilterQuery::new("packets").matches(&[&kept[i].0, &kept[i].1], MatchTier::Exact)
                    || kept[..i]
                        .iter()
                        .rev()
                        .find(|(_, v)| v.is_empty())
                        .is_some_and(
                            |(k, _)| FilterQuery::new("packets").matches(&[k], MatchTier::Exact)
                        ),
                "{kept:?}"
            );
        }
    }
}

#[test]
fn an_overlay_with_no_match_says_so() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('d'));
    filter(&mut app, "zzzzzz");
    assert!(app.diagnostics_rows().is_empty());
    let text = screen(&app, 120, 40).join("\n");
    assert!(text.contains("No matches"), "{text}");
    assert!(text.contains("filter: zzzzzz"), "{text}");
}

#[test]
fn the_overlay_toggle_is_text_while_editing() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('d'));
    filter(&mut app, "das?q");
    assert!(app.view_state.show_diagnostics, "still open");
    assert!(app.running);
    assert_eq!(app.active_filter().text(), "das?q");
    // Esc cancels the edit (clearing it) before it closes the overlay.
    press(&mut app, KeyCode::Esc);
    assert!(app.view_state.show_diagnostics);
    assert!(app.active_filter().is_empty());
    press(&mut app, KeyCode::Esc);
    assert!(!app.view_state.show_diagnostics);
}

#[test]
fn a_query_change_scrolls_the_overlay_to_the_top_and_keeps_the_pan() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('d'));
    app.layout.diagnostics_scroll.set(7);
    app.layout.diagnostics_hscroll.set(3);
    filter(&mut app, "p");
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
    assert_eq!(app.layout.diagnostics_hscroll.get(), 3);
    // The mouse wheel still scrolls the filtered overlay.
    app.mouse_wheel(1);
    assert_eq!(app.layout.diagnostics_scroll.get(), 1);
}

#[test]
fn the_scheduler_filters_rows_and_recounts_sections() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    let all = app.scheduler_rows();
    assert!(all.iter().any(|r| r.rtype_str == "PTR"));
    assert!(all.iter().any(|r| r.rtype_str == "SRV"));
    press(&mut app, KeyCode::Char('s'));
    filter(&mut app, "test._http");
    let rows = app.scheduler_rows();
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|r| r.rtype_str != "PTR"), "{rows:?}");
    assert!(rows.len() < all.len());
    let text = screen(&app, 140, 40).join("\n");
    // Each remaining section counts the rows it lists.
    for timer in ["continuous", "cache refresh"] {
        let n = rows.iter().filter(|r| r.timer == timer).count();
        assert!(
            n == 0 || text.contains(&format!("{timer} ({n})")),
            "{timer} counts {n}: {text}"
        );
    }
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "nothing-like-this");
    assert!(app.scheduler_rows().is_empty());
    let text = screen(&app, 140, 40).join("\n");
    assert!(text.contains("No matches"), "{text}");
}

#[test]
fn the_address_book_keeps_an_entry_whole_or_its_matching_owners() {
    let mut app = super::address_book_overlay::two_link_app();
    press(&mut app, KeyCode::Char('a'));
    // The address is the entry's header: both links' entries, whole.
    filter(&mut app, "192.168.1.9");
    let entries = app.address_book_entries();
    assert_eq!(entries.len(), 2);
    // An owner name keeps only the entry (and owner) naming it.
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "repeater");
    let entries = app.address_book_entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].iface, "eth0");
    assert!(entries[0]
        .owners
        .iter()
        .all(|o| o.name.eq_ignore_ascii_case("Repeater.local")));
    // The interfaces are part of the header: wlan0's entry, and eth0's
    // since it lists `also wlan0`.
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "wlan0");
    let entries = app.address_book_entries();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.owners.len() == 1));
    // `also`, as the header draws it, keeps the entries that list one.
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "also");
    let entries = app.address_book_entries();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| !e.also_on.is_empty()));
    // `ttl`, in every title, keeps every entry whole.
    press(&mut app, KeyCode::Esc);
    let all = app.address_book_entries();
    filter(&mut app, "ttl");
    assert_eq!(app.address_book_entries(), all);
}

#[test]
fn help_keeps_a_matching_section_whole_or_its_matching_rows() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('?'));
    let all = app.help_sections();
    let hex = all.iter().find(|s| s.title == "Hex").unwrap().rows.len();
    filter(&mut app, "hex");
    let kept = app.help_sections();
    let hex_kept = kept.iter().find(|s| s.title == "Hex").unwrap();
    assert_eq!(hex_kept.rows.len(), hex, "the title keeps every row");
    // Rows of other sections that mention it stay, alone.
    assert!(kept.len() < all.len());
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "manual");
    let kept = app.help_sections();
    assert!(kept.iter().all(|s| !s.rows.is_empty()));
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "fg resumes");
    let kept = app.help_sections();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].title, "Global");
    assert_eq!(kept[0].rows.len(), 1);
    assert_eq!(kept[0].rows[0].keys, "Ctrl+Z");
}

#[test]
fn ctrl_and_alt_chords_leave_the_query_alone_while_editing() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    for code in [
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Backspace,
        KeyCode::Char('x'),
    ] {
        for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            press_with(&mut app, code, modifiers);
            assert!(app.filter_editing(), "{code:?} {modifiers:?}");
            assert_eq!(app.filter_of(None).text(), "nas", "{code:?} {modifiers:?}");
        }
    }
    // Ctrl+Alt together is AltGr only for a character: other keys with
    // it do nothing either.
    for code in [KeyCode::Enter, KeyCode::Esc, KeyCode::Backspace] {
        let modifiers = KeyModifiers::CONTROL | KeyModifiers::ALT;
        press_with(&mut app, code, modifiers);
        assert!(app.filter_editing(), "{code:?}");
        assert_eq!(app.filter_of(None).text(), "nas", "{code:?}");
    }
}

#[test]
fn a_subtype_matches_as_the_answers_pane_shows_it() {
    let mut app = two_hosts();
    let index = app
        .services
        .iter()
        .position(|s| s.instance == "NAS Web")
        .unwrap();
    app.services[index]
        .subtypes
        .push(b"_pr\xffint\\er".to_vec());
    for query in [r"_pr\xFFint\\er", r"_pr\xFFint\\er._sub._http._tcp.local"] {
        filter(&mut app, query);
        assert_eq!(instances(&app), ["NAS Web"], "{query}");
        // Cancel: clears the query for the next round.
        press(&mut app, KeyCode::Esc);
    }
}

/// `two_hosts` with the NAS web UI browsable under `_admin._sub._http._tcp`.
fn two_hosts_with_a_subtype() -> App {
    let mut app = two_hosts();
    ingest(
        &mut app,
        &raw_record(
            "_admin._sub._http._tcp.local.",
            rtype::PTR,
            "PTR",
            "NAS Web._http._tcp.local.",
            120,
        ),
    );
    app.evict_expired();
    app
}

#[test]
fn sub_lists_the_hosts_with_a_subtyped_service_and_only_those_services() {
    let mut app = two_hosts_with_a_subtype();
    filter(&mut app, "sub");
    // NAS Share, without a subtype, drops out of its host's group; the
    // printer's host drops out entirely.
    assert_eq!(instances(&app), ["NAS Web"]);
    assert_eq!(headers(&app), ["nas.local"]);
}

#[test]
fn a_subtype_matches_by_its_full_name_and_keyword() {
    for query in [
        "_sub",
        "SUB",
        "_admin._sub._http._tcp",
        "_Admin._SUB._http._tcp.local",
        "sub http",
    ] {
        let mut app = two_hosts_with_a_subtype();
        filter(&mut app, query);
        assert_eq!(instances(&app), ["NAS Web"], "{query}");
    }
    let mut app = two_hosts_with_a_subtype();
    filter(&mut app, "sub ipp");
    assert!(instances(&app).is_empty());
}

#[test]
fn a_narrow_header_drops_the_counters_for_the_query() {
    let mut app = two_hosts();
    filter(&mut app, "nas web");
    let narrow = screen(&app, 40, 20)[1].clone();
    assert!(narrow.contains("│ filter: nas web▏"), "{narrow}");
    assert!(!narrow.contains("pkts"), "{narrow}");
    // A hint that would squeeze the query goes too, whole.
    assert!(!narrow.contains("[?] help"), "{narrow}");
    assert!(narrow.contains("│ mex [q] quit │ filter"), "{narrow}");
    let wide = screen(&app, 120, 20)[1].clone();
    assert!(wide.contains("pkts"), "{wide}");
    assert!(wide.contains("filter: nas web▏"), "{wide}");
}

#[test]
fn the_scheduler_matches_the_interfaces_a_row_shows() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    // The enumeration PTR asks everywhere (empty `ifaces`): the overlay
    // shows every usable interface, and so does the filter.
    let ptr = app
        .scheduler_rows()
        .into_iter()
        .find(|r| r.rtype_str == "PTR" && r.due_in_secs.is_some())
        .expect("a due PTR row");
    assert!(ptr.ifaces.is_empty());
    press(&mut app, KeyCode::Char('s'));
    filter(&mut app, "eth0");
    assert!(app
        .scheduler_rows()
        .iter()
        .any(|r| r.rtype_str == "PTR" && r.name == ptr.name));
}

#[test]
fn the_address_book_matches_an_unresolved_interface_label() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('a'));
    // Heard with no interface name: the entry reads `if#0`.
    assert!(app
        .address_book_entries()
        .iter()
        .any(|e| e.iface_text() == "if#0"));
    filter(&mut app, "if#0");
    assert!(!app.address_book_entries().is_empty());
}

#[test]
fn the_address_book_matches_the_drawn_marker_and_source() {
    let mut app = App::new().unwrap();
    super::per_iface::pin_ifaces(&mut app, &["eth0"]);
    ingest(
        &mut app,
        &on_iface(
            from(
                raw_record("Host.local.", rtype::AAAA, "AAAA", "fd00::7", 120),
                "[fe80::7]:5353",
            ),
            "eth0",
            2,
        ),
    );
    press(&mut app, KeyCode::Char('a'));
    // The section header's marker, as drawn.
    filter(&mut app, "~fe80::7");
    assert_eq!(app.address_book_entries().len(), 1);
    // The owner's SOURCE cell, as drawn.
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "fe80::7%eth0");
    let entries = app.address_book_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].owners.len(), 1);
}

#[test]
fn other_keys_do_nothing_while_editing() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    let focus = app.view_state.focus;
    let selected = app.view_state.selected_display;
    for code in [KeyCode::Tab, KeyCode::Up, KeyCode::Down, KeyCode::PageDown] {
        press(&mut app, code);
        assert!(app.filter_editing(), "{code:?}");
        assert_eq!(app.filter_of(None).text(), "nas", "{code:?}");
        assert_eq!(app.view_state.focus, focus, "{code:?}");
        assert_eq!(app.view_state.selected_display, selected, "{code:?}");
    }
}

#[test]
fn a_type_with_nothing_left_after_shortening_keeps_its_label() {
    assert_eq!(App::short_service_type("_http._tcp.local."), "http.tcp");
    assert_eq!(App::short_service_type("."), ".");
}

#[test]
fn the_scheduler_matches_only_the_interfaces_a_partial_row_asks() {
    // The SRV asks only wlan0 (#510); the PTR asks everywhere.
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0", "wlan0"], 120);
    let is_srv = |r: &SchedulerRow| r.rtype_str == "SRV" && r.timer == "continuous";
    let is_ptr = |r: &SchedulerRow| r.rtype_str == "PTR" && r.name == "_http._tcp.local.";
    press(&mut app, KeyCode::Char('s'));
    filter(&mut app, "wlan0");
    let rows = app.scheduler_rows();
    assert!(rows.iter().any(is_srv), "{rows:?}");
    assert!(rows.iter().any(is_ptr), "{rows:?}");
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "eth0");
    let rows = app.scheduler_rows();
    assert!(
        !rows.iter().any(is_srv),
        "the SRV doesn't ask eth0: {rows:?}"
    );
    assert!(rows.iter().any(is_ptr), "{rows:?}");
}

#[test]
fn help_with_no_match_says_so() {
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('?'));
    filter(&mut app, "zzzzzz");
    assert!(app.help_sections().is_empty());
    let text = screen(&app, 120, 40).join("\n");
    assert!(text.contains("No matches"), "{text}");
}

#[test]
fn an_enumeration_row_matches_its_targets_as_the_answers_pane_shows_them() {
    let mut app = two_hosts();
    ingest(
        &mut app,
        &raw_record(
            "_services._dns-sd._udp.local.",
            rtype::PTR,
            "PTR",
            r"_my\.app._tcp.local.",
            120,
        ),
    );
    app.evict_expired();
    // `y.a` is contiguous only in the unescaped target.
    filter(&mut app, "y.a");
    assert!(app
        .display_items()
        .iter()
        .any(|it| matches!(it, DisplayItem::Enum { .. })));
}

#[test]
fn a_header_row_stands_for_its_header_fields() {
    // The list never filters a header as a member, but a header row's
    // fields are what its header shows: name, key and addresses.
    let app = two_hosts();
    let hosts = crate::app::filter::HostFields::default();
    let fields = app.item_fields(
        &DisplayItem::Host {
            label: "nas.local".to_string(),
        },
        &hosts,
    );
    assert_eq!(fields, ["nas", "nas.local", "192.168.1.20"]);
}

/// The header row and the style of the cell where `needle` starts.
fn header_cell(app: &App, width: u16, needle: &str) -> (String, ratatui::style::Style) {
    let buf = render_to_buffer(app, width, 20);
    let row: String = (0..width)
        .map(|x| buf[(x, 1)].symbol().to_string())
        .collect();
    let col = row[..row
        .find(needle)
        .unwrap_or_else(|| panic!("{needle} in {row}"))]
        .chars()
        .count() as u16;
    (row, buf[(col, 1)].style())
}

#[test]
fn the_filter_comes_last_in_the_header_and_stands_out() {
    use ratatui::style::{Color, Modifier};
    let mut app = two_hosts();
    filter(&mut app, "nas");
    let (row, style) = header_cell(&app, 120, "filter: nas▏");
    assert!(
        row.find("[?] help").unwrap() < row.find("filter:").unwrap(),
        "the filter follows the hints: {row}"
    );
    assert_eq!(style.bg, Some(Color::Yellow));
    assert_eq!(style.fg, Some(Color::Black), "editing: black on yellow");
    assert!(style.add_modifier.contains(Modifier::BOLD));
    // Applied, it stays last in bold yellow, with no cursor.
    press(&mut app, KeyCode::Enter);
    let (row, style) = header_cell(&app, 120, "filter: nas");
    assert!(!row.contains("nas▏"), "{row}");
    assert_eq!(style.fg, Some(Color::Yellow));
    assert_ne!(style.bg, Some(Color::Yellow));
    assert!(style.add_modifier.contains(Modifier::BOLD));
    assert!(
        !row.contains("(loose)"),
        "an exact query has no mark: {row}"
    );
    // No filter, no field.
    press(&mut app, KeyCode::Char('n'));
    let row = screen(&app, 120, 20)[1].clone();
    assert!(!row.contains("filter:"), "{row}");
}

#[test]
fn a_loose_query_is_marked_dimmed_after_it() {
    use ratatui::style::Modifier;
    let mut app = two_hosts();
    filter(&mut app, "offp");
    let (row, style) = header_cell(&app, 120, " (loose)");
    assert!(row.contains("filter: offp▏ (loose)"), "{row}");
    assert!(style.add_modifier.contains(Modifier::DIM));
    assert!(!style.add_modifier.contains(Modifier::BOLD));
    // It follows each keystroke: `offi` matches as written.
    press(&mut app, KeyCode::Backspace);
    type_str(&mut app, "i");
    let row = screen(&app, 120, 20)[1].clone();
    assert!(!row.contains("(loose)"), "{row}");
    // On a narrow header the query's start gives way, never the mark.
    press(&mut app, KeyCode::Backspace);
    type_str(&mut app, "p");
    let row = screen(&app, 30, 20)[1].clone();
    assert!(row.contains("offp▏ (loose)"), "{row}");
    // Too narrow to hold it whole beside `/ ` and a cell of query: the
    // mark goes whole, never clipped, and the query keeps its room.
    for width in 10..=24 {
        let row = screen(&app, width, 20)[1].clone();
        assert!(
            row.contains(" (loose)") || !row.contains(" (lo"),
            "width {width}: {row}"
        );
    }
    let row = screen(&app, 20, 20)[1].clone();
    assert!(!row.contains("(lo") && row.contains("p▏"), "{row}");
    // Erased while still editing: an empty query is never loose.
    for _ in "offp".chars() {
        press(&mut app, KeyCode::Backspace);
    }
    assert!(app.filter_editing());
    let row = screen(&app, 120, 20)[1].clone();
    assert!(
        row.contains("filter: ▏") && !row.contains("(loose)"),
        "{row}"
    );
}

fn select_instance(app: &mut App, name: &str) {
    let pos = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Instance { index } if app.services[*index].instance == name))
        .unwrap();
    app.view_state.selected_display = pos;
    app.clamp_selection();
}

#[test]
fn a_row_that_stops_matching_takes_its_detail_target_along() {
    let mut app = two_hosts();
    select_instance(&mut app, "NAS Web");
    // Matches by its host's address only.
    filter(&mut app, "192.168.1.20");
    press(&mut app, KeyCode::Enter);
    assert!(
        matches!(app.display_detail(), Some(DetailTarget::Service(s)) if s.instance == "NAS Web")
    );
    // The address says goodbye: the row no longer matches.
    ingest(
        &mut app,
        &raw_record("nas.local.", rtype::A, "A", "192.168.1.20", 0),
    );
    app.evict_expired();
    assert!(instances(&app).is_empty());
    assert!(
        app.display_detail().is_none(),
        "no detail for a row the filter hides"
    );
}

#[test]
fn a_lapsed_match_drops_the_detail_target_on_an_idle_tick() {
    let mut app = two_hosts();
    select_instance(&mut app, "NAS Web");
    filter(&mut app, "192.168.1.20");
    press(&mut app, KeyCode::Enter);
    app.evict_expired();
    // Nothing arrives: the address's TTL just runs out.
    for rec in app.records.host_rows_mut("nas.local") {
        rec.received_at = Instant::now() - Duration::from_secs(121);
    }
    app.evict_expired();
    assert!(instances(&app).is_empty(), "the row no longer matches");
    assert!(app.display_detail().is_none());
}

#[test]
fn n_on_no_filter_and_backspace_on_an_empty_input_keep_the_scroll() {
    let mut app = two_hosts();
    app.layout.list_offset.set(2);
    let selected = app.view_state.selected_display;
    press(&mut app, KeyCode::Char('n'));
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.layout.list_offset.get(), 2);
    assert_eq!(app.view_state.selected_display, selected);
}

#[test]
fn shifted_n_clears_the_filter_too() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('N'));
    assert!(app.filter_of(None).is_empty());
}

#[test]
fn a_very_narrow_header_shortens_the_label_to_keep_the_query() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    let row = screen(&app, 20, 20)[1].clone();
    assert!(row.contains("│ / nas▏"), "{row}");
    let row = screen(&app, 40, 20)[1].clone();
    assert!(row.contains("│ filter: nas▏"), "{row}");
}

#[test]
fn a_halfwidth_sound_mark_still_leaves_room_for_the_cursor() {
    // ｶﾞ: ratatui draws U+FF9E in a cell of its own, though
    // `unicode-width` gives it none; the cut must count it as drawn.
    let mut app = two_hosts();
    filter(
        &mut app,
        "xxxxxxxx\u{ff76}\u{ff9e}\u{1f469}\u{200d}\u{1f4bb}",
    );
    for width in 14..40 {
        let row = screen(&app, width, 20)[1].clone();
        assert!(row.contains('▏'), "cursor clipped at width {width}: {row}");
    }
}

#[test]
fn a_cut_query_shows_its_zwj_emoji_whole_or_not_at_all() {
    // 👩‍💻 is 👩, ZWJ, 💻: one symbol the header must never halve. As
    // the header narrows, the cut walks across it.
    let coder = "\u{1f469}\u{200d}\u{1f4bb}";
    let mut app = two_hosts();
    filter(&mut app, &format!("a long query {coder} for my nas"));
    let (mut whole, mut gone) = (false, false);
    for width in 20..60 {
        let row = screen(&app, width, 20)[1].clone();
        let rest = row.replace(coder, "");
        assert!(
            !rest.contains('\u{1f4bb}') && !rest.contains('\u{1f469}'),
            "half an emoji at width {width}: {row}"
        );
        whole |= row.contains(&format!("…{coder}"));
        gone |= row.contains("… for my nas▏");
    }
    assert!(
        whole && gone,
        "never kept whole: {whole}, never dropped: {gone}"
    );
}

#[test]
fn the_unattributed_row_matches_the_device_its_pane_names() {
    let mut app = App::new().unwrap();
    // A finding from 192.168.1.2, which `router.local.` announces: the
    // pane shows its source as `192.168.1.2:5353 (router)`.
    ingest(
        &mut app,
        &raw_record("fritz.box.", rtype::SOA, "TYPE6", "rdlength=30", 4500),
    );
    ingest(
        &mut app,
        &raw_record("router.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    app.anomalies();
    filter(&mut app, "router");
    assert!(app
        .display_items()
        .iter()
        .any(|it| matches!(it, DisplayItem::Unattributed)));
}

#[test]
fn a_lapsed_match_under_the_cursor_brings_the_cursor_back_in_range() {
    let mut app = two_hosts();
    filter(&mut app, "192.168.1.20");
    press(&mut app, KeyCode::Enter);
    // The last row the query lists: the address lapsing empties the list.
    app.view_state.selected_display = app.display_items().len() - 1;
    app.clamp_selection();
    assert!(app.view_state.selected_display > 0);
    app.evict_expired();
    for rec in app.records.host_rows_mut("nas.local") {
        rec.received_at = Instant::now() - Duration::from_secs(121);
    }
    app.evict_expired();
    assert!(app.display_items().is_empty());
    assert_eq!(app.view_state.selected_display, 0);
}

#[test]
fn idle_ticks_recheck_the_filter_once_a_second() {
    let mut app = two_hosts();
    filter(&mut app, "192.168.1.20");
    press(&mut app, KeyCode::Enter);
    app.view_state.selected_display = app.display_items().len() - 1;
    app.clamp_selection();
    let selected = app.view_state.selected_display;
    app.evict_expired();
    // An idle tick checks: nothing has lapsed yet.
    app.evict_expired();
    assert_eq!(app.view_state.selected_display, selected);
    for rec in app.records.host_rows_mut("nas.local") {
        rec.received_at = Instant::now() - Duration::from_secs(121);
    }
    // Within the second: not rechecked.
    app.evict_expired();
    assert_eq!(app.view_state.selected_display, selected);
    // A second later: the lapse is seen.
    app.filter_checked_at = Some(Instant::now() - Duration::from_secs(1));
    app.evict_expired();
    assert_eq!(app.view_state.selected_display, 0);
}

#[test]
fn altgr_characters_reported_as_ctrl_alt_are_text() {
    let mut app = two_hosts();
    filter(&mut app, "nas");
    press_with(
        &mut app,
        KeyCode::Char('@'),
        KeyModifiers::CONTROL | KeyModifiers::ALT,
    );
    assert_eq!(app.filter_of(None).text(), "nas@");
}

#[test]
fn the_unattributed_row_matches_its_findings_scope_as_shown() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &raw_record(
            "router.fritz.box.",
            rtype::SOA,
            "TYPE6",
            "rdlength=30",
            4500,
        ),
    );
    app.anomalies();
    // Only the row's scope, `TYPE6 router.fritz.box.`, holds both in
    // order within one field.
    filter(&mut app, "type6router");
    assert!(app
        .display_items()
        .iter()
        .any(|it| matches!(it, DisplayItem::Unattributed)));
}

#[test]
fn a_scheduler_row_with_no_due_matches_no_interface() {
    // A transmit hold pauses the continuous interests: no due, so the
    // IFACES cell reads `—` and the filter matches no interface.
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    app.query_tx.transmit().pin(false, false);
    app.send_queries();
    let paused = |app: &App| {
        app.scheduler_rows()
            .into_iter()
            .filter(|r| r.timer == "paused")
            .count()
    };
    assert!(paused(&app) > 0);
    press(&mut app, KeyCode::Char('s'));
    filter(&mut app, "eth0");
    assert_eq!(paused(&app), 0, "a paused row asks no interface");
    press(&mut app, KeyCode::Esc);
    filter(&mut app, "paused");
    assert!(paused(&app) > 0);
}

#[test]
fn diagnostics_rows_before_any_section_form_their_own_group() {
    // The overlay's rows open with a section today; rows ahead of the
    // first one still filter, as a group with no title.
    let mut app = App::new().unwrap();
    press(&mut app, KeyCode::Char('d'));
    filter(&mut app, "lead");
    let row = |k: &str, v: &str| (k.to_string(), v.to_string());
    let rows = vec![
        row("leading", "1"),
        row("other", "2"),
        row("Section", ""),
        row("inside", "3"),
    ];
    assert_eq!(app.filter_diagnostics_rows(rows).0, [row("leading", "1")]);
}

#[test]
fn the_scheduler_matches_the_drawn_qu_marker() {
    let mut app = super::scheduler_overlay::scheduler_app(&["eth0"], 120);
    let qu = app
        .scheduler_rows()
        .into_iter()
        .find(|r| r.due_in_secs.is_some() && r.qu_ifaces.contains(&"eth0".to_string()))
        .expect("a due row asking QU on eth0");
    press(&mut app, KeyCode::Char('s'));
    filter(&mut app, "eth0(QU)");
    let rows = app.scheduler_rows();
    assert!(rows
        .iter()
        .any(|r| r.name == qu.name && r.rtype_str == qu.rtype_str));
    assert!(
        rows.iter()
            .all(|r| r.qu_ifaces.contains(&"eth0".to_string())),
        "only rows drawn with the marker: {rows:?}"
    );
}

#[test]
fn the_address_book_title_name_keeps_every_owner() {
    let mut app = App::new().unwrap();
    for name in ["Alpha.local.", "Beta.local."] {
        ingest(
            &mut app,
            &raw_record(name, rtype::A, "A", "192.168.1.9", 120),
        );
    }
    let entry = app
        .address_book_entries()
        .into_iter()
        .find(|e| e.owners.len() > 1)
        .expect("an entry with several owners");
    let title = entry.display().trim_start_matches('~').to_string();
    assert!(
        entry.owners.iter().any(|o| !FilterQuery::new(&title)
            .matches(&[&o.name, &entry.source_text(o)], MatchTier::Exact)),
        "some owner doesn't match {title} on its own"
    );
    press(&mut app, KeyCode::Char('a'));
    filter(&mut app, &title);
    let kept = app
        .address_book_entries()
        .into_iter()
        .find(|e| e.address == entry.address && e.iface == entry.iface)
        .expect("the entry stays");
    assert_eq!(
        kept.owners.len(),
        entry.owners.len(),
        "a title match keeps the whole entry"
    );
}

#[test]
fn an_overlay_keeps_its_scroll_when_its_query_stays_the_same() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('d'));
    app.layout.diagnostics_scroll.set(5);
    press(&mut app, KeyCode::Char('n'));
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.layout.diagnostics_scroll.get(), 5);
    // A real change still scrolls back to the top.
    press(&mut app, KeyCode::Char('p'));
    assert_eq!(app.layout.diagnostics_scroll.get(), 0);
}

#[test]
fn shifted_n_clears_an_overlay_filter() {
    let mut app = two_hosts();
    press(&mut app, KeyCode::Char('d'));
    filter(&mut app, "packets");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('N'));
    assert!(app.active_filter().is_empty());
    assert!(app.view_state.show_diagnostics, "still open");
}

/// `two_hosts` plus a finding on every kind of owner (#669): the NAS host
/// an unstable TTL (warning, host-owned), every service a low PTR TTL
/// (info, service-owned), `[enum]` a low TTL on its listed type, and
/// `(unattributed)` an out-of-scope SOA.
fn owners_with_findings() -> App {
    let mut app = two_hosts();
    ingest(
        &mut app,
        &raw_record("nas.local.", rtype::A, "A", "192.168.1.21", 600),
    );
    ingest(
        &mut app,
        &raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "Office Printer._ipp._tcp.local.",
            4500,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "_services._dns-sd._udp.local.",
            rtype::PTR,
            "PTR",
            "_http._tcp.local.",
            120,
        ),
    );
    ingest(
        &mut app,
        &raw_record(
            "router.fritz.box.",
            rtype::SOA,
            "TYPE6",
            "rdlength=30",
            4500,
        ),
    );
    // An info finding on each NAS service, none on the printer's.
    let stub: SocketAddr = "192.168.1.9:45678".parse().unwrap();
    for name in ["NAS Web._http._tcp.local.", "NAS Share._smb._tcp.local."] {
        app.ingest_event(&query_event(
            name,
            rtype::SOA,
            "TYPE6",
            false,
            Vec::new(),
            stub,
        ));
    }
    app.anomalies();
    app
}

fn filtered(app: &mut App, text: &str) -> (Vec<String>, Vec<String>) {
    if !app.filter_of(None).is_empty() {
        press(app, KeyCode::Esc);
    }
    press(app, KeyCode::Char('/'));
    type_str(app, text);
    (host_headers(&app.display_items()), instances(app))
}

fn host_headers(items: &[DisplayItem]) -> Vec<String> {
    items
        .iter()
        .filter_map(|it| match it {
            DisplayItem::Host { label } => Some(label.clone()),
            _ => None,
        })
        .collect()
}

fn has_enum(items: &[DisplayItem]) -> bool {
    items
        .iter()
        .any(|it| matches!(it, DisplayItem::Enum { .. }))
}

#[test]
fn a_host_header_matches_its_own_findings_and_keeps_its_group() {
    for term in ["ttl-unstable", "mixed TTL", "warning"] {
        let mut app = owners_with_findings();
        let (headers, instances) = filtered(&mut app, term);
        assert_eq!(headers, ["nas.local"], "{term}");
        assert_eq!(instances, ["NAS Share", "NAS Web"], "{term}");
    }

    let mut app = owners_with_findings();
    let (headers, _) = filtered(&mut app, "nas 6762");
    assert_eq!(headers, ["nas.local"]);
}

#[test]
fn a_service_row_matches_its_own_findings() {
    let mut app = owners_with_findings();
    let (headers, instances) = filtered(&mut app, "unsupported-question");
    assert_eq!(headers, ["nas.local"]);
    assert_eq!(instances, ["NAS Share", "NAS Web"]);

    let mut app = owners_with_findings();
    let (headers, instances) = filtered(&mut app, "smb unsupported-question");
    assert_eq!(headers, ["nas.local"]);
    assert_eq!(instances, ["NAS Share"]);
}

#[test]
fn the_enumeration_row_matches_its_findings() {
    // The NAS services' PTRs are at 120 s too, but only enumeration
    // PTRs are held to 4500 s (#707).
    for term in ["ttl-mismatch", "enumeration ttl-mismatch"] {
        let mut app = owners_with_findings();
        filtered(&mut app, term);
        let items = app.display_items();
        assert!(has_enum(&items), "{term}");
        assert!(instances(&app).is_empty(), "{term}");
    }
}

#[test]
fn a_finding_term_combines_with_a_name_term() {
    let mut app = owners_with_findings();
    let (headers, instances) = filtered(&mut app, "nas warning");
    assert_eq!(headers, ["nas.local"]);
    assert_eq!(instances, ["NAS Share", "NAS Web"]);

    let mut app = owners_with_findings();
    let (headers, instances) = filtered(&mut app, "printer warning");
    assert!(headers.is_empty(), "{headers:?}");
    assert!(instances.is_empty(), "{instances:?}");

    let mut app = owners_with_findings();
    let (headers, _) = filtered(&mut app, "error");
    assert!(headers.is_empty(), "{headers:?}");
}

#[test]
fn only_the_findings_the_badges_show_match() {
    let mut app = owners_with_findings();
    app.set_disabled_findings(HashSet::from([anomalies::AnomalyKind::TtlUnstable]));
    app.anomalies();
    let (headers, _) = filtered(&mut app, "warning");
    assert!(headers.is_empty(), "{headers:?}");

    let mut app = owners_with_findings();
    app.set_min_severity(anomalies::Severity::Warning);
    app.anomalies();
    for term in ["ttl-mismatch", "unsupported-question"] {
        let (headers, instances) = filtered(&mut app, term);
        assert!(headers.is_empty(), "{term}: {headers:?}");
        assert!(instances.is_empty(), "{term}: {instances:?}");
    }
}

#[test]
fn findings_the_settings_hide_do_not_match() {
    let mut app = owners_with_findings();
    app.set_findings_enabled(false);
    app.anomalies();
    let (headers, instances) = filtered(&mut app, "ttl-unstable");
    assert!(headers.is_empty(), "{headers:?}");
    assert!(instances.is_empty(), "{instances:?}");
    let (headers, instances) = filtered(&mut app, "nas");
    assert_eq!(headers, ["nas.local"]);
    assert_eq!(instances, ["NAS Share", "NAS Web"]);
}

#[test]
fn a_row_follows_the_next_analysis() {
    let mut app = two_hosts();
    app.anomalies();
    let (headers, _) = filtered(&mut app, "ttl-unstable");
    assert!(headers.is_empty(), "{headers:?}");

    ingest(
        &mut app,
        &raw_record("nas.local.", rtype::A, "A", "192.168.1.21", 600),
    );
    app.anomalies();
    assert_eq!(host_headers(&app.display_items()), ["nas.local"]);

    app.set_findings_enabled(false);
    app.anomalies();
    assert!(host_headers(&app.display_items()).is_empty());
}

#[test]
fn the_cursor_stays_on_a_row_that_matches_by_its_findings() {
    let mut app = owners_with_findings();
    select_instance(&mut app, "NAS Share");
    filtered(&mut app, "smb unsupported-question");
    assert!(matches!(
        selected(&app),
        Some(DisplayItem::Instance { index }) if app.services[index].instance == "NAS Share"
    ));
}

#[test]
fn a_finding_query_that_hides_the_shown_service_clears_the_detail_panes() {
    let mut app = owners_with_findings();
    select_instance(&mut app, "NAS Web");
    filtered(&mut app, "printer warning");
    assert!(app.display_detail().is_none());
}

#[test]
fn the_unattributed_row_matches_by_severity_word_and_rfc() {
    let mut app = owners_with_findings();
    let (headers, _) = filtered(&mut app, "fritz info");
    assert_eq!(headers, [UNATTRIBUTED_HOST]);
    let (headers, _) = filtered(&mut app, "fritz 6762");
    assert_eq!(headers, [UNATTRIBUTED_HOST]);

    app.set_min_severity(anomalies::Severity::Warning);
    app.anomalies();
    let (headers, _) = filtered(&mut app, "fritz");
    assert!(headers.is_empty(), "{headers:?}");
}

#[test]
fn the_enumeration_row_matches_its_findings_on_its_own() {
    let mut app = owners_with_findings();
    filtered(&mut app, "_dns-sd ttl-mismatch");
    assert!(has_enum(&app.display_items()));
    assert!(instances(&app).is_empty());
}

#[test]
fn a_gone_service_matches_its_name_but_not_a_lapsed_finding() {
    let mut app = owners_with_findings();
    let ptr = |ttl| {
        raw_record(
            "_ipp._tcp.local.",
            rtype::PTR,
            "PTR",
            "Office Printer._ipp._tcp.local.",
            ttl,
        )
    };
    ingest(&mut app, &ptr(7201));
    app.anomalies();
    let (_, instances) = filtered(&mut app, "printer ttl-high");
    assert_eq!(instances, ["Office Printer"]);
    ingest(&mut app, &ptr(0));
    app.evict_expired();
    app.anomalies();
    assert!(app
        .services
        .iter()
        .any(|s| s.instance == "Office Printer" && !s.is_active));
    let (_, instances) = filtered(&mut app, "printer");
    assert_eq!(instances, ["Office Printer"]);
    // Its high-TTL PTR lapsed with it; only rate findings outlive a row.
    let (_, instances) = filtered(&mut app, "printer ttl-high");
    assert!(instances.is_empty(), "{instances:?}");
}

/// Two services, `Earlier` on `aaa.local` and `Later` on `zzz.local`;
/// only `zzz.local` carries a warning (mixed A TTLs), and `aaa.local`
/// sorts first.
fn a_warning_on_the_later_host() -> App {
    let mut app = App::new().unwrap();
    announce(&mut app, "Later", "_http._tcp.local.", "zzz.local.", 80);
    announce(&mut app, "Earlier", "_http._tcp.local.", "aaa.local.", 80);
    ingest(
        &mut app,
        &raw_record("zzz.local.", rtype::A, "A", "192.168.1.2", 120),
    );
    ingest(
        &mut app,
        &raw_record("zzz.local.", rtype::A, "A", "192.168.1.3", 600),
    );
    app.evict_expired();
    app.anomalies();
    app
}

/// The earlier host gains an unstable-TTL warning: on the next analysis
/// its group is inserted above `zzz.local`'s.
fn warn_the_earlier_host(app: &mut App) {
    ingest(
        app,
        &raw_record("aaa.local.", rtype::A, "A", "192.168.1.4", 120),
    );
    ingest(
        app,
        &raw_record("aaa.local.", rtype::A, "A", "192.168.1.5", 600),
    );
    app.evict_expired();
}

#[test]
fn the_cursor_follows_its_row_when_a_finding_reorders_the_list() {
    let mut app = a_warning_on_the_later_host();
    filter(&mut app, "warning");
    press(&mut app, KeyCode::Enter);
    select_instance(&mut app, "Later");
    let anchor = app.selected_identity();
    warn_the_earlier_host(&mut app);
    app.anomalies();
    assert!(
        !matches!(selected(&app), Some(DisplayItem::Instance { index }) if app.services[index].instance == "Later"),
        "the inserted group shifted the row under the cursor"
    );
    app.follow_identity(anchor);
    assert!(matches!(
        selected(&app),
        Some(DisplayItem::Instance { index }) if app.services[index].instance == "Later"
    ));
}

#[test]
fn prepare_draw_keeps_the_cursor_on_its_row() {
    let mut app = a_warning_on_the_later_host();
    filter(&mut app, "warning");
    press(&mut app, KeyCode::Enter);
    select_instance(&mut app, "Later");
    warn_the_earlier_host(&mut app);
    // The same analysis both publishes the earlier group and reconciles
    // the cursor against it.
    let found = app.prepare_draw();
    assert!(found.iter().any(|a| a.service == "aaa.local"), "{found:?}");
    assert!(matches!(
        selected(&app),
        Some(DisplayItem::Instance { index }) if app.services[index].instance == "Later"
    ));
    // The frame drawn from that same analysis highlights the right
    // row: the Hosts title names its host and the detail panes its
    // service.
    let text = screen(&app, 120, 30).join("\n");
    assert!(text.contains("Hosts: zzz"), "{text}");
    assert!(text.contains("Later @ zzz.local:80"), "{text}");
    // A second frame with nothing changed keeps it where it is.
    app.prepare_draw();
    assert!(matches!(
        selected(&app),
        Some(DisplayItem::Instance { index }) if app.services[index].instance == "Later"
    ));
}

#[test]
fn prepare_draw_clamps_when_the_selected_row_is_gone() {
    let mut app = owners_with_findings();
    filter(&mut app, "warning");
    press(&mut app, KeyCode::Enter);
    select_instance(&mut app, "NAS Web");
    // The unstable-TTL finding goes: the group no longer matches.
    ingest(
        &mut app,
        &raw_record("nas.local.", rtype::A, "A", "192.168.1.21", 0),
    );
    app.evict_expired();
    app.prepare_draw();
    assert_eq!(app.display_items().len(), 0);
    assert_eq!(app.view_state.selected_display, 0);
    // An empty list has no selected row to name.
    app.prepare_draw();
    assert_eq!(app.view_state.selected_display, 0);
}
