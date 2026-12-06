// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #413: clicks hit the row as drawn, even after the list reorders ---

use super::*;

/// Draw one frame of the whole UI at a size that shows every row.
fn draw(app: &App) -> ratatui::buffer::Buffer {
    render_to_buffer(app, 160, 60)
}

#[test]
fn answers_click_selects_the_drawn_record_after_a_reorder() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let buf = draw(&app);
    let area = app.layout.answers_rect.get();
    let lines = pane_lines(&buf, area);
    let srv = lines
        .iter()
        .position(|l| l.starts_with("│SRV"))
        .unwrap_or_else(|| panic!("SRV row: {lines:#?}"));
    // An address record lands before the click: it sorts above SRV.
    ingest(&mut app, &addr(rtype::AAAA, "fd00::9", "192.168.1.2:5353"));
    let reordered = app
        .display_detail()
        .map(|d| app.detail_ordered_answers(&d))
        .unwrap();
    let srv_pos = reordered
        .iter()
        .position(|r| r.rtype == rtype::SRV)
        .unwrap();
    let drawn_pos = lines[..srv]
        .iter()
        .filter(|l| l.contains("192.168.1.2:5353"))
        .count();
    assert_ne!(srv_pos, drawn_pos, "the reorder moves SRV in the list");
    app.click_answers(area.y + srv as u16);
    match app.selected_detail_entry() {
        Some(DetailEntry::Record(r)) => assert_eq!(r.rtype, rtype::SRV, "the drawn SRV"),
        _ => panic!("cursor on a record"),
    }
}

#[test]
fn questions_click_selects_the_drawn_querier_after_a_reorder() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    for i in 0..3 {
        ask(&mut app, "Test._http._tcp.local.", querier(i));
    }
    let buf = draw(&app);
    let area = app.layout.questions_rect.get();
    let lines = pane_lines(&buf, area);
    let clicked = querier(1).to_string();
    let line = lines
        .iter()
        .position(|l| l.contains(&clicked))
        .unwrap_or_else(|| panic!("{clicked} row: {lines:#?}"));
    // A newer question lands before the click: newest first, it sorts
    // above every drawn row.
    let drawn_pos = question_pos(&app, querier(1));
    ask(&mut app, "Test._http._tcp.local.", querier(9));
    assert_ne!(
        question_pos(&app, querier(1)),
        drawn_pos,
        "the new question shifts the list"
    );
    app.click_questions(area.y + line as u16);
    match app.selected_detail_entry() {
        Some(DetailEntry::Question { source, .. }) => {
            assert_eq!(source.to_string(), clicked, "the drawn querier")
        }
        _ => panic!("cursor on a question"),
    }
}

/// Position of `source`'s question in the displayed Questions list.
fn question_pos(app: &App, source: SocketAddr) -> Option<usize> {
    app.display_detail()?
        .ordered_questions()
        .iter()
        .position(|q| q.source == source)
}

#[test]
fn click_on_a_question_aged_out_since_the_draw_selects_nothing() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    for i in 0..3 {
        ask(&mut app, "Test._http._tcp.local.", querier(i));
    }
    let buf = draw(&app);
    let area = app.layout.questions_rect.get();
    let lines = pane_lines(&buf, area);
    let gone = querier(1);
    let line = lines
        .iter()
        .position(|l| l.contains(&gone.to_string()))
        .unwrap_or_else(|| panic!("{gone} row: {lines:#?}"));
    // The drawn question leaves the window before the click.
    for q in app.services.iter_mut().flat_map(|s| s.questions.iter_mut()) {
        if q.source == gone {
            q.at = Instant::now()
                .checked_sub(QUESTION_WINDOW + Duration::from_secs(60))
                .unwrap_or_else(Instant::now);
        }
    }
    app.evict_expired();
    assert_eq!(question_pos(&app, gone), None, "aged out");
    let before = app.view_state.detail_selected;
    app.click_questions(area.y + line as u16);
    assert_eq!(
        app.view_state.detail_selected, before,
        "no other row is picked"
    );
}

#[test]
fn paging_matches_drawn_records_whatever_their_name_case() {
    // A replacing copy may differ in owner-name case only (#403): the
    // drawn row still counts as that record.
    let drawn = raw_record("Test._http._tcp.local.", rtype::TXT, "TXT", "a=1", 120);
    let mut replaced = drawn.clone();
    replaced.name = "TEST._http._tcp.local.".to_string();
    let other = raw_record(
        "Test._http._tcp.local.",
        rtype::SRV,
        "SRV",
        "0 0 80 x.",
        120,
    );
    let rows = DrawnRows::new(
        vec![
            DetailCursorKey::record(&drawn),
            DetailCursorKey::record(&other),
        ],
        vec![Some(0), Some(1)],
        vec![3, 1],
    );
    assert_eq!(
        rows.lines_between_owners(
            &DetailCursorKey::record(&replaced),
            &DetailCursorKey::record(&other)
        ),
        Some(3)
    );
}

#[test]
fn row_identities_follow_the_ingest_rules() {
    let src: SocketAddr = "192.168.1.2:5353".parse().unwrap();
    // Question names fold ASCII case, like `file_question_row`.
    let asked = DetailCursorKey::question("Test._http._tcp.local.", "TXT", src);
    let reasked = DetailCursorKey::question("TEST._http._tcp.local.", "TXT", src);
    assert!(asked.same_row(&reasked));
    let other_type = DetailCursorKey::question("Test._http._tcp.local.", "SRV", src);
    assert!(!asked.same_row(&other_type));
    // A record is never a question.
    let rec = raw_record("Test._http._tcp.local.", rtype::TXT, "TXT", "a=1", 120);
    assert!(!DetailCursorKey::record(&rec).same_row(&asked));
    assert!(!asked.same_row(&DetailCursorKey::record(&rec)));
    // PTR targets are names: their case folds (enum rows replace by a
    // case-folded target); other rdata, like TXT, compares exactly.
    let ptr = raw_record(
        "_services._dns-sd._udp.local.",
        rtype::PTR,
        "PTR",
        "_ipp._tcp.local.",
        4500,
    );
    let mut ptr_upper = ptr.clone();
    ptr_upper.rdata = "_IPP._tcp.local.".to_string();
    assert!(DetailCursorKey::record(&ptr).same_row(&DetailCursorKey::record(&ptr_upper)));
    let mut txt_upper = rec.clone();
    txt_upper.rdata = "A=1".to_string();
    assert!(!DetailCursorKey::record(&rec).same_row(&DetailCursorKey::record(&txt_upper)));
}

#[test]
fn click_selects_a_question_re_asked_in_another_case() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    for i in 0..3 {
        ask(&mut app, "Test._http._tcp.local.", querier(i));
    }
    let buf = draw(&app);
    let area = app.layout.questions_rect.get();
    let lines = pane_lines(&buf, area);
    let asker = querier(1);
    let line = lines
        .iter()
        .position(|l| l.contains(&asker.to_string()))
        .unwrap_or_else(|| panic!("{asker} row: {lines:#?}"));
    // The same querier asks again in another case: the row is replaced
    // (and moves up, newest first) under the new spelling.
    ask(&mut app, "TEST._HTTP._tcp.local.", asker);
    app.click_questions(area.y + line as u16);
    match app.selected_detail_entry() {
        Some(DetailEntry::Question { source, name, .. }) => {
            assert_eq!(*source, asker);
            assert_eq!(name, "TEST._HTTP._tcp.local.");
        }
        _ => panic!("cursor on the re-asked question"),
    }
}

#[test]
fn click_selects_an_enum_row_re_announced_in_another_case() {
    let mut app = App::new().unwrap();
    ingest(
        &mut app,
        &enum_row("_http._tcp.local.", 4500, "192.168.1.3:5353", 0),
    );
    ingest(
        &mut app,
        &enum_row("_ipp._tcp.local.", 4500, "192.168.1.4:5353", 0),
    );
    let pos = app
        .display_items()
        .iter()
        .position(|it| matches!(it, DisplayItem::Enum { .. }))
        .expect("enum row");
    app.view_state.selected_display = pos;
    app.clamp_selection();
    let buf = draw(&app);
    let area = app.layout.answers_rect.get();
    let lines = pane_lines(&buf, area);
    let line = lines
        .iter()
        .position(|l| l.contains("_ipp._tcp.local"))
        .unwrap_or_else(|| panic!("_ipp row: {lines:#?}"));
    // Re-announced with the target's case changed: the row is replaced.
    ingest(
        &mut app,
        &enum_row("_IPP._tcp.local.", 4500, "192.168.1.4:5353", 0),
    );
    app.click_answers(area.y + line as u16);
    match app.selected_detail_entry() {
        Some(DetailEntry::Record(r)) => {
            assert!(
                r.rdata.eq_ignore_ascii_case("_ipp._tcp.local."),
                "{}",
                r.rdata
            )
        }
        _ => panic!("cursor on the re-announced enum row"),
    }
}
