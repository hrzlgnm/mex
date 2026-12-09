// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Scroll cues on the Answers and Questions panes (#695): `↑ N more` on
//! the top border and `↓ N more` on the bottom border while N rows sit
//! above or below the viewport.

use super::*;
use crossterm::event::KeyCode;

const WIDTH: u16 = 160;
const HEIGHT: u16 = 24;

/// Test._http._tcp.local with 30 AAAA rows, more than the Answers pane
/// at the test size holds; Answers focused, cursor on the first record.
fn tall_answers() -> App {
    let mut app = App::new().unwrap();
    ingest(&mut app, &ptr_record(4500));
    ingest(&mut app, &srv_record(120));
    for i in 1..=30 {
        ingest(
            &mut app,
            &raw_record(
                "test.local.",
                rtype::AAAA,
                "AAAA",
                &format!("fd00::{i:x}"),
                120,
            ),
        );
    }
    app.evict_expired();
    select_instance(&mut app, "Test");
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.view_state.focus, Focus::Answers);
    app
}

fn answers_rect(app: &App) -> ratatui::layout::Rect {
    app.layout.answers_rect.get()
}

fn questions_rect(app: &App) -> ratatui::layout::Rect {
    app.layout.questions_rect.get()
}

/// A pane's lines at a frame size: border lines included.
fn lines_of(app: &App, height: u16, rect: fn(&App) -> ratatui::layout::Rect) -> Vec<String> {
    let buf = render_to_buffer(app, WIDTH, height);
    pane_lines(&buf, rect(app))
}

fn answers(app: &App, height: u16) -> Vec<String> {
    lines_of(app, height, answers_rect)
}

/// Rows a pane holds in all: drawn in a frame tall enough for every
/// one of them, all on one line each in these fixtures.
fn total_rows(app: &App, rect: fn(&App) -> ratatui::layout::Rect) -> usize {
    let lines = lines_of(app, 400, rect);
    let inner = &lines[1..lines.len() - 1];
    inner
        .iter()
        .filter(|l| {
            l.chars()
                .skip(1)
                .any(|c| !c.is_whitespace() && c != '│' && c != '┃')
        })
        .count()
}

/// The `↑ N` / `↓ N` count on a border line, if any.
fn cue(line: &str, arrow: char) -> Option<usize> {
    let rest = line.split_once(&format!("{arrow} "))?.1;
    let n: String = rest.chars().take_while(char::is_ascii_digit).collect();
    assert!(rest[n.len()..].starts_with(" more"), "{line}");
    n.parse().ok()
}

pub(super) fn top_cue(lines: &[String]) -> Option<usize> {
    cue(&lines[0], '↑')
}

pub(super) fn bottom_cue(lines: &[String]) -> Option<usize> {
    cue(lines.last().unwrap(), '↓')
}

#[test]
fn top_of_a_long_answers_list_shows_only_the_rows_below() {
    let app = tall_answers();
    let total = total_rows(&app, answers_rect);
    let lines = answers(&app, HEIGHT);
    let visible = lines.len() - 2;
    assert!(total > visible, "fixture must overflow: {total} rows");
    assert_eq!(top_cue(&lines), None, "{lines:#?}");
    assert_eq!(bottom_cue(&lines), Some(total - visible), "{lines:#?}");
}

#[test]
fn end_of_a_long_answers_list_shows_only_the_rows_above() {
    let mut app = tall_answers();
    let total = total_rows(&app, answers_rect);
    press(&mut app, KeyCode::End);
    let lines = answers(&app, HEIGHT);
    let visible = lines.len() - 2;
    assert_eq!(top_cue(&lines), Some(total - visible), "{lines:#?}");
    assert_eq!(bottom_cue(&lines), None, "{lines:#?}");
}

/// One way of moving a pane's viewport.
type Move = fn(&mut App);

/// Both cues in the middle, adding up with the visible rows to the
/// list, however the viewport got there.
#[test]
fn answers_cues_follow_paging_wheel_and_free_scroll() {
    use crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};
    let moves: [(&str, Move); 3] = [
        ("PageDown", |app| press(app, KeyCode::PageDown)),
        ("wheel", |app| {
            let rect = app.layout.answers_rect.get();
            for _ in 0..15 {
                app.handle_mouse(&MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: rect.x + 5,
                    row: rect.y + 3,
                    modifiers: KeyModifiers::empty(),
                });
            }
        }),
        ("free scroll", |app| {
            for _ in 0..10 {
                press(app, KeyCode::Char('J'));
            }
        }),
    ];
    for (name, step) in moves {
        let mut app = tall_answers();
        let total = total_rows(&app, answers_rect);
        let before = answers(&app, HEIGHT);
        let visible = before.len() - 2;
        step(&mut app);
        let lines = answers(&app, HEIGHT);
        let above = top_cue(&lines);
        let below = bottom_cue(&lines);
        assert!(
            above.is_some() && below.is_some(),
            "{name}: both cues mid-list: {lines:#?}"
        );
        assert_eq!(
            above.unwrap() + below.unwrap(),
            total - visible,
            "{name}: {lines:#?}"
        );
    }
}

/// Test._http._tcp.local with 30 queriers asking for its TXT, more
/// Questions rows than the pane at the test size holds.
fn tall_questions() -> App {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    for i in 0..30 {
        ask(&mut app, "Test._http._tcp.local.", querier(i));
    }
    app
}

fn questions(app: &App, height: u16) -> Vec<String> {
    lines_of(app, height, questions_rect)
}

#[test]
fn a_long_questions_list_shows_the_rows_below() {
    let app = tall_questions();
    let total = total_rows(&app, questions_rect);
    let lines = questions(&app, HEIGHT);
    let visible = lines.len() - 2;
    assert!(total > visible, "fixture must overflow: {total} rows");
    assert_eq!(top_cue(&lines), None, "{lines:#?}");
    assert_eq!(bottom_cue(&lines), Some(total - visible), "{lines:#?}");
}

/// Too narrow for the title and the top cue: the title stays whole and
/// the top cue goes; the bottom border has room for its cue.
#[test]
fn narrow_answers_pane_keeps_its_title_over_the_top_cue() {
    let mut app = tall_answers();
    // Mid-list, so rows are hidden both ways (paging needs a drawn
    // viewport to know the page).
    answers(&app, HEIGHT);
    press(&mut app, KeyCode::PageDown);
    let wide = answers(&app, HEIGHT);
    assert!(top_cue(&wide).is_some(), "rows above: {wide:#?}");
    // Answers about as wide as its title: "Answers: Test @ test.local:80".
    let title = "Answers: Test @ test.local:80";
    app.view_state.left_pct = 100 - 100 * (title.len() as u16 + 8) / WIDTH;
    let lines = answers(&app, HEIGHT);
    let width = lines[0].chars().count();
    assert!(
        width < title.len() + " ↑ 25 more ".len() + 6,
        "pane must be narrow: {width}"
    );
    assert!(lines[0].contains(title), "{lines:#?}");
    assert_eq!(top_cue(&lines), None, "{lines:#?}");
    assert!(bottom_cue(&lines).is_some(), "{lines:#?}");
}

#[test]
fn panes_that_fit_show_no_cue() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    ask(&mut app, "Test._http._tcp.local.", querier(0));
    for lines in [answers(&app, HEIGHT), questions(&app, HEIGHT)] {
        assert_eq!(top_cue(&lines), None, "{lines:#?}");
        assert_eq!(bottom_cue(&lines), None, "{lines:#?}");
    }
}

/// Collapsed TXT children are no rows; expanded, each pair is one.
#[test]
fn expanded_txt_pairs_count_collapsed_ones_do_not() {
    let pairs: Vec<String> = (1..=30).map(|i| format!("k{i}={i}")).collect();
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, &pairs.join("; "));
    press(&mut app, KeyCode::Tab);
    let collapsed = answers(&app, HEIGHT);
    assert_eq!(bottom_cue(&collapsed), None, "{collapsed:#?}");
    press(&mut app, KeyCode::Enter);
    let total = total_rows(&app, answers_rect);
    let expanded = answers(&app, HEIGHT);
    assert!(
        expanded.iter().any(|l| l.contains("k1=1")),
        "expanded: {expanded:#?}"
    );
    let visible = expanded.len() - 2;
    let above = top_cue(&expanded).unwrap_or(0);
    let below = bottom_cue(&expanded).unwrap_or(0);
    assert!(below > 0, "pairs below: {expanded:#?}");
    assert_eq!(above + below, total - visible, "{expanded:#?}");
}

/// Dragging the Answers / Questions seam up shortens the viewport:
/// more rows go below.
#[test]
fn shrinking_the_answers_pane_raises_the_count() {
    let mut app = tall_answers();
    let before = answers(&app, HEIGHT);
    let below_before = bottom_cue(&before).expect("overflowing");
    let (col, row) = seam_grab_cell(&app, DragMode::HorizUpper);
    app.handle_mouse(&mouse_down(col, row));
    app.handle_mouse(&mouse_drag(col, row - 3));
    app.handle_mouse(&mouse_up(col, row - 3));
    let after = answers(&app, HEIGHT);
    let shrunk_by = before.len() - after.len();
    assert!(shrunk_by > 0, "the pane got shorter");
    assert_eq!(
        bottom_cue(&after),
        Some(below_before + shrunk_by),
        "{after:#?}"
    );
}

#[test]
fn questions_cues_follow_end_and_the_wheel() {
    use crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};
    let mut app = tall_questions();
    let total = total_rows(&app, questions_rect);
    let top = questions(&app, HEIGHT);
    let visible = top.len() - 2;
    // The wheel over the pane focuses it and moves its cursor down.
    let rect = app.layout.questions_rect.get();
    for _ in 0..(visible + 3) {
        app.handle_mouse(&MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: rect.x + 5,
            row: rect.y + 3,
            modifiers: KeyModifiers::empty(),
        });
    }
    let mid = questions(&app, HEIGHT);
    let (above, below) = (top_cue(&mid), bottom_cue(&mid));
    assert!(above.is_some() && below.is_some(), "{mid:#?}");
    assert_eq!(above.unwrap() + below.unwrap(), total - visible, "{mid:#?}");
    press(&mut app, KeyCode::End);
    let end = questions(&app, HEIGHT);
    assert_eq!(top_cue(&end), Some(total - visible), "{end:#?}");
    assert_eq!(bottom_cue(&end), None, "{end:#?}");
}

/// A one-line pane has no separate top and bottom border, and no room
/// for rows: no cue, even with rows hidden both ways from a taller draw.
#[test]
fn a_one_line_pane_shows_no_cue() {
    use crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};
    let mut app = tall_questions();
    questions(&app, HEIGHT);
    let rect = app.layout.questions_rect.get();
    for _ in 0..10 {
        app.handle_mouse(&MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: rect.x + 5,
            row: rect.y + 3,
            modifiers: KeyModifiers::empty(),
        });
    }
    let mid = questions(&app, HEIGHT);
    assert!(
        top_cue(&mid).is_some() && bottom_cue(&mid).is_some(),
        "{mid:#?}"
    );
    // A five-line terminal leaves Questions one line tall.
    let tiny = questions(&app, 5);
    assert_eq!(tiny.len(), 1, "one line: {tiny:#?}");
    assert!(!tiny[0].contains("more"), "{tiny:#?}");
    // Back at size, both cues return.
    let again = questions(&app, HEIGHT);
    assert!(
        top_cue(&again).is_some() && bottom_cue(&again).is_some(),
        "{again:#?}"
    );
}

/// A two-line pane has no room for rows, so its table keeps whatever
/// offset it had: once every question ages out, no `↑` may count rows
/// that no longer exist.
#[test]
fn an_emptied_two_line_pane_shows_no_top_cue() {
    use super::question_window::{age_questions, PAST_WINDOW};
    use crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};
    let mut app = tall_questions();
    questions(&app, HEIGHT);
    let rect = app.layout.questions_rect.get();
    for _ in 0..10 {
        app.handle_mouse(&MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: rect.x + 5,
            row: rect.y + 3,
            modifiers: KeyModifiers::empty(),
        });
    }
    // A click on an Answers record: the Questions viewport stays where
    // the wheel left it, unfitted.
    assert!(top_cue(&questions(&app, HEIGHT)).is_some());
    let answers = app.layout.answers_rect.get();
    app.handle_mouse(&mouse_down(answers.x + 5, answers.y + 3));
    assert!(matches!(
        app.selected_detail_entry(),
        Some(DetailEntry::Record(_))
    ));
    assert!(top_cue(&questions(&app, HEIGHT)).is_some());
    // A nine-line terminal leaves Questions two lines tall.
    assert_eq!(questions(&app, 9).len(), 2);
    for i in 0..30 {
        age_questions(&mut app, querier(i), PAST_WINDOW);
    }
    app.evict_expired();
    let lines = questions(&app, 9);
    assert_eq!(top_cue(&lines), None, "{lines:#?}");
    assert_eq!(bottom_cue(&lines), None, "{lines:#?}");
}

/// ﾃﾞﾊﾞｲｽ._http._tcp.local with 30 AAAA rows: halfwidth katakana voiced
/// marks draw wider than `Line::width` measures them.
fn tall_katakana_answers() -> App {
    let mut app = App::new().unwrap();
    let instance = "ﾃﾞﾊﾞｲｽ._http._tcp.local.";
    ingest(
        &mut app,
        &raw_record("_http._tcp.local.", rtype::PTR, "PTR", instance, 4500),
    );
    ingest(
        &mut app,
        &raw_record(instance, rtype::SRV, "SRV", "0 0 80 test.local.", 120),
    );
    for i in 1..=30 {
        ingest(
            &mut app,
            &raw_record(
                "test.local.",
                rtype::AAAA,
                "AAAA",
                &format!("fd00::{i:x}"),
                120,
            ),
        );
    }
    app.evict_expired();
    select_instance(&mut app, "ﾃﾞﾊﾞｲｽ");
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.view_state.focus, Focus::Answers);
    app
}

/// Cells of the top border up to the title's last drawn cell.
fn title_cells(top: &str) -> Vec<char> {
    let cells: Vec<char> = top.chars().collect();
    let end = cells
        .iter()
        .rposition(|c| !matches!(c, '─' | '━' | '┐' | '┓' | ' '))
        .map_or(0, |i| i + 1);
    cells[..end].to_vec()
}

/// However wide the pane, the top cue never covers a title cell, even
/// where the title draws wider than it measures.
#[test]
fn top_cue_never_covers_a_title_that_draws_wide() {
    let mut app = tall_katakana_answers();
    answers(&app, HEIGHT);
    press(&mut app, KeyCode::End);
    let mut cued = 0;
    for left in 20..=80 {
        app.view_state.left_pct = left;
        let scrolled = answers(&app, HEIGHT);
        if top_cue(&scrolled).is_none() {
            continue;
        }
        cued += 1;
        let mut home = tall_katakana_answers();
        home.view_state.left_pct = left;
        let unscrolled = answers(&home, HEIGHT);
        let title = title_cells(&unscrolled[0]);
        assert!(title.iter().any(|c| *c == 'ﾃ'), "{unscrolled:#?}");
        let shown: Vec<char> = scrolled[0].chars().take(title.len()).collect();
        assert_eq!(shown, title, "left_pct {left}: {scrolled:#?}");
    }
    assert!(cued > 0, "some width shows the top cue");
}
