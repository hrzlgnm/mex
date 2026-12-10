// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

// --- #410: long findings wrap onto multiple lines ---

use super::*;

/// A message far wider than any pane in these tests.
const LONG: &str = "alpha bravo charlie delta echo foxtrot golf hotel india juliett \
     kilo lima mike november oscar papa quebec romeo sierra tango uniform \
     victor whiskey xray yankee zulu-end";

/// Draw one frame with `found` injected; returns the buffer.
fn frame(app: &App, found: &[anomalies::Anomaly], w: u16, h: u16) -> ratatui::buffer::Buffer {
    let backend = ratatui::backend::TestBackend::new(w, h);
    let mut term = ratatui::Terminal::new(backend).unwrap();
    term.draw(|f| crate::ui::draw_with_findings(f, app, found))
        .unwrap();
    term.backend().buffer().clone()
}

/// The live findings with the `kind` one's message replaced by `msg`.
fn with_message(app: &App, kind: anomalies::AnomalyKind, msg: &str) -> Vec<anomalies::Anomaly> {
    let mut found = app.anomalies();
    found
        .iter_mut()
        .find(|a| a.kind == kind)
        .unwrap_or_else(|| panic!("expected a {kind} finding"))
        .message = msg.to_string();
    found
}

/// Char column where `needle` starts in `line`.
fn col(line: &str, needle: &str) -> usize {
    line[..line.find(needle).expect(needle)].chars().count()
}

/// The finding block starting at the line holding `head`: that line and
/// every following line indented to the same text column, joined by
/// single spaces.
fn finding_block(lines: &[String], head: &str) -> (usize, Vec<String>) {
    let first = lines.iter().position(|l| l.contains(head)).expect(head);
    let start = col(&lines[first], head);
    let mut block = vec![lines[first].chars().skip(start).collect::<String>()];
    for l in &lines[first + 1..] {
        let chars: Vec<char> = l.chars().collect();
        // Continuation: blank up to the text column, text right at it.
        let lead_blank = chars[1..start].iter().all(|c| *c == ' ');
        if !lead_blank || chars.get(start).is_none_or(|c| *c == ' ') {
            break;
        }
        block.push(chars[start..].iter().collect());
    }
    // Drop the right border and padding.
    let block = block
        .into_iter()
        .map(|s| s.trim_end_matches(['│', '┃', ' ']).to_string())
        .collect();
    (first, block)
}

/// The finding without a record row above it (#697) starting at the
/// line holding `head`: that line from `head` on, then every following
/// line that is blank up to the TTL column and starts text there.
fn parentless_block(lines: &[String], head: &str) -> (usize, Vec<String>) {
    let first = lines.iter().position(|l| l.contains(head)).expect(head);
    let ttl = col(&lines[1], "TTL");
    let from = |l: &String, start: usize| -> String {
        let text: String = l.chars().skip(start).collect();
        text.trim_end_matches(['│', '┃', ' ']).to_string()
    };
    let mut block = vec![from(&lines[first], col(&lines[first], head))];
    block.extend(
        lines[first + 1..]
            .iter()
            .take_while(|l| {
                let blank = l.chars().skip(1).take(ttl - 1).all(|c| c == ' ');
                blank && l.chars().nth(ttl).is_some_and(|c| c != ' ')
            })
            .map(|l| from(l, ttl)),
    );
    (first, block)
}

#[test]
fn long_record_finding_wraps_under_its_row() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    let a = found
        .iter()
        .find(|a| a.kind == anomalies::AnomalyKind::NoFlush)
        .unwrap();
    let buf = frame(&app, &found, 120, 40);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (first, block) = finding_block(&lines, "no-flush");
    assert!(block.len() > 1, "wrapped onto more lines: {lines:#?}");
    let expected = format!(
        "no-flush TXT Test._http._tcp.local.: {LONG} ({}, {})",
        a.rfc, a.requirement
    );
    assert_eq!(block.join(" "), expected, "nothing clipped: {lines:#?}");
    // The TXT record row sits right above.
    assert!(lines[first - 1].contains("TXT"));
}

#[test]
fn sourced_block_finding_keeps_its_source_on_the_first_line() {
    // The router zone's SOA from the box: a host-block finding that
    // names its responder.
    let mut app = fritz_mesh();
    ingest(
        &mut app,
        &from(
            raw_record("fritz.box.", rtype::SOA, "TYPE6", "rdlength=49", 4500),
            BOX_V4,
        ),
    );
    select_instance(&mut app, "Fritzel");
    let found = with_message(&app, anomalies::AnomalyKind::UnicastStyleResponse, LONG);
    let buf = frame(&app, &found, 160, 80);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (first, block) = parentless_block(&lines, "unicast-style-response");
    assert!(block.len() > 1, "{lines:#?}");
    // Line one: source in SOURCE, text in RDATA.
    assert_eq!(
        col(&lines[first], BOX_V4),
        col(&lines[1], "SOURCE"),
        "{lines:#?}"
    );
    assert_eq!(
        col(&lines[first], "unicast-style-response"),
        col(&lines[1], "RDATA"),
        "{lines:#?}"
    );
    // The rest runs from TTL, with nothing lost at the breaks.
    assert_eq!(
        block.join(" "),
        format!("unicast-style-response TYPE6 fritz.box.: {LONG} (RFC 6762 §3)"),
        "{lines:#?}"
    );
    assert!(!lines[first + 1].contains(BOX_V4), "{lines:#?}");
}

#[test]
fn cursor_follow_pulls_a_wrapped_finding_into_view() {
    use crossterm::event::KeyCode;
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    // The pane holds the records and some, not all, of the TXT
    // finding while the cursor sits on PTR at the top.
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Home);
    frame(&app, &found, 100, 26);
    press(&mut app, KeyCode::End);
    let buf = frame(&app, &found, 100, 26);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, block) = finding_block(&lines, "no-flush");
    assert!(
        block.last().unwrap().ends_with(')'),
        "the whole finding shows, RFC suffix last: {lines:#?}"
    );
}

#[test]
fn short_finding_stays_one_line() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, "short");
    let buf = frame(&app, &found, 160, 40);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, block) = finding_block(&lines, "no-flush");
    assert_eq!(block.len(), 1, "{lines:#?}");
}

#[test]
fn narrower_pane_wraps_onto_more_lines() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    let count = |w| {
        let buf = frame(&app, &found, w, 40);
        let lines = pane_lines(&buf, app.layout.answers_rect.get());
        finding_block(&lines, "no-flush").1.len()
    };
    let (wide, narrow) = (count(220), count(110));
    assert!(narrow > wide, "{narrow} lines at 110, {wide} at 220");
}

#[test]
fn word_wider_than_the_line_is_broken() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let word = "x".repeat(150);
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, &word);
    let buf = frame(&app, &found, 120, 40);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, block) = finding_block(&lines, "no-flush");
    assert!(block.concat().contains(&word), "{lines:#?}");
}

#[test]
fn finding_taller_than_the_pane_is_cut_with_an_ellipsis() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let long = [LONG; 8].join(" ");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, &long);
    // The cursor sits on TXT (`service_with_txt`), so its finding is
    // pulled into view under the pinned TXT row.
    let buf = frame(&app, &found, 100, 24);
    let area = app.layout.answers_rect.get();
    let lines = pane_lines(&buf, area);
    let (_, block) = finding_block(&lines, "no-flush");
    let viewport = usize::from(area.height) - 3;
    assert!(block.len() <= viewport, "{lines:#?}");
    assert!(
        block.last().unwrap().ends_with('…'),
        "cut shows: {lines:#?}"
    );
}

#[test]
fn tiny_panes_never_panic() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    for w in 1..=40 {
        for h in [1, 3, 5, 9] {
            frame(&app, &found, w, h);
        }
    }
}

#[test]
fn click_on_a_wrapped_line_selects_its_record() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::TtlMismatch, LONG);
    let buf = frame(&app, &found, 120, 40);
    let area = app.layout.answers_rect.get();
    let lines = pane_lines(&buf, area);
    let (first, block) = finding_block(&lines, "ttl-mismatch");
    assert!(block.len() > 2, "{lines:#?}");
    let rtype = |app: &App| match app.selected_detail_entry() {
        Some(DetailEntry::Record(r)) => r.rtype,
        _ => panic!("cursor on a record"),
    };
    // Third line of the PTR's finding: the PTR.
    app.click_answers(area.y + (first + 2) as u16);
    assert_eq!(rtype(&app), rtype::PTR);
    // First line after the finding: the next record (SRV), not a line
    // counted as if the finding were one row tall.
    app.click_answers(area.y + (first + block.len()) as u16);
    assert_eq!(rtype(&app), rtype::SRV, "{lines:#?}");
}

#[test]
fn page_down_moves_one_viewport_of_drawn_lines() {
    use crossterm::event::KeyCode;
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    // A PTR finding cut at the viewport: PTR plus it fill one page.
    let long = [LONG; 8].join(" ");
    let found = with_message(&app, anomalies::AnomalyKind::TtlMismatch, &long);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.view_state.focus, Focus::Answers);
    press(&mut app, KeyCode::Home);
    frame(&app, &found, 100, 24);
    let viewport = app.layout.record_viewport.get();
    assert!(viewport > 3, "room for more than three records");
    press(&mut app, KeyCode::PageDown);
    // One record per viewport line would run to TXT; drawn, the next
    // page starts at SRV.
    match app.selected_detail_entry() {
        Some(DetailEntry::Record(r)) => assert_eq!(r.rtype, rtype::SRV),
        _ => panic!("cursor on a record"),
    }
}

#[test]
fn page_up_stops_before_a_record_a_tall_finding_pushes_past_the_page() {
    use crossterm::event::KeyCode;
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    // PTR's finding is cut at the viewport: SRV is one line above TXT,
    // PTR more than a page.
    let long = [LONG; 8].join(" ");
    let found = with_message(&app, anomalies::AnomalyKind::TtlMismatch, &long);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::End);
    frame(&app, &found, 100, 24);
    press(&mut app, KeyCode::PageUp);
    match app.selected_detail_entry() {
        Some(DetailEntry::Record(r)) => assert_eq!(r.rtype, rtype::SRV, "the page ends on SRV"),
        _ => panic!("cursor on a record"),
    }
}

#[test]
fn click_below_the_last_row_selects_nothing_new() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    let buf = frame(&app, &found, 120, 40);
    let area = app.layout.answers_rect.get();
    let lines = pane_lines(&buf, area);
    let before = app.view_state.detail_selected;
    // The last line inside the border is blank: below every row.
    let blank = lines.len() - 2;
    assert!(
        lines[blank].trim_matches(['│', '┃', ' ']).is_empty(),
        "{lines:#?}"
    );
    app.click_answers(area.y + blank as u16);
    assert_eq!(app.view_state.detail_selected, before);
}

#[test]
fn free_scroll_stops_once_the_last_wrapped_row_is_in_view() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    // Scroll far past the end, as a spun mouse wheel does.
    app.scroll_detail(100);
    let buf = frame(&app, &found, 100, 24);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, block) = finding_block(&lines, "no-flush");
    assert!(
        block.join(" ").ends_with(')'),
        "the last row, the TXT finding, shows in full: {lines:#?}"
    );
    // Clamped by lines, not rows: the TXT record above its finding
    // still shows, instead of the finding alone at the top.
    assert!(lines.iter().any(|l| l.contains("▸ TXT")), "{lines:#?}");
}

/// The service app with a TXT question from a foreign querier and an
/// injected finding of `msg` on it.
fn questioned_app(msg: &str) -> (App, Vec<anomalies::Anomaly>) {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let querier: SocketAddr = "192.168.1.77:5353".parse().unwrap();
    app.ingest_event(&query_event(
        "Test._http._tcp.local.",
        rtype::TXT,
        "TXT",
        false,
        Vec::new(),
        querier,
    ));
    let mut found = app.anomalies();
    found.push(anomalies::Anomaly {
        host: None,
        kind: anomalies::AnomalyKind::UnsupportedQuestion,
        severity: anomalies::Severity::Info,
        service: "Test._http._tcp.local".to_string(),
        record_name: Some("Test._http._tcp.local.".to_string()),
        rtype: Some(rtype::TXT),
        rtype_str: Some("TXT".to_string()),
        rdata: None,
        source: Some(querier.to_string()),
        message: msg.to_string(),
        rfc: "RFC 6762 §5",
        requirement: "",
        response: None,
        responders: Vec::new(),
    });
    (app, found)
}

#[test]
fn long_question_finding_wraps_and_clicks_select_its_question() {
    let (mut app, found) = questioned_app(LONG);
    let buf = frame(&app, &found, 120, 60);
    let area = app.layout.questions_rect.get();
    let lines = pane_lines(&buf, area);
    let (first, block) = finding_block(&lines, "unsupported-question");
    assert!(block.len() > 1, "{lines:#?}");
    assert!(
        block.join(" ").ends_with("zulu-end (RFC 6762 §5)"),
        "{lines:#?}"
    );
    app.click_questions(area.y + (first + 1) as u16);
    match app.selected_detail_entry() {
        Some(DetailEntry::Question { source, .. }) => {
            assert_eq!(source.to_string(), "192.168.1.77:5353")
        }
        _ => panic!("cursor on the question"),
    }
}

#[test]
fn selected_question_pulls_its_wrapped_finding_into_view() {
    let (mut app, mut found) = questioned_app(LONG);
    // Many more queriers; the injected finding moves to the last
    // question, which End selects, so it sits at the bottom edge.
    for i in 0..20 {
        let querier: SocketAddr = format!("192.168.1.{}:5353", 100 + i).parse().unwrap();
        app.ingest_event(&query_event(
            "Test._http._tcp.local.",
            rtype::TXT,
            "TXT",
            false,
            Vec::new(),
            querier,
        ));
    }
    let (rtype, source) = {
        let target = app.display_detail().unwrap();
        let questions = target.ordered_questions();
        let q = questions.last().expect("questions");
        (q.rtype_str.clone(), q.source)
    };
    let injected = found.last_mut().unwrap();
    injected.rtype = crate::browse::rtype_from_str(&rtype);
    injected.rtype_str = Some(rtype);
    injected.source = Some(source.to_string());
    let querier = source.to_string();
    press(&mut app, crossterm::event::KeyCode::Tab);
    press(&mut app, crossterm::event::KeyCode::Tab);
    assert_eq!(app.view_state.focus, Focus::Questions);
    press(&mut app, crossterm::event::KeyCode::End);
    assert!(matches!(
        app.selected_detail_entry(),
        Some(DetailEntry::Question { .. })
    ));
    // Whatever the height, once the question shows, its finding never
    // ends below the bottom edge (it may be cut with `…` when taller
    // than the pane).
    let mut checked = 0;
    for h in 20..80 {
        // Scrolled to the top, as when the cursor just jumped to End.
        app.layout.questions_offset.set(0);
        let buf = frame(&app, &found, 120, h);
        let area = app.layout.questions_rect.get();
        let lines = pane_lines(&buf, area);
        let viewport = usize::from(area.height).saturating_sub(3);
        // The selected question row names its querier; the cursor keeps
        // it visible, so only a pane too small for two lines skips.
        if viewport < 2 {
            continue;
        }
        assert!(
            lines.iter().any(|l| l.contains(&querier)),
            "height {h}: the selected question shows: {lines:#?}"
        );
        checked += 1;
        assert!(
            lines.iter().any(|l| l.contains("unsupported-question")),
            "height {h}: the finding shows under its question: {lines:#?}"
        );
        let (_, block) = finding_block(&lines, "unsupported-question");
        let text = block.join(" ");
        assert!(
            text.ends_with("zulu-end (RFC 6762 §5)") || text.ends_with('…'),
            "height {h}: the whole finding shows: {lines:#?}"
        );
    }
    assert!(checked > 0, "some height leaves room for the question");
}

#[test]
fn unsourced_block_finding_starts_in_source_and_wraps_from_ttl() {
    let mut app = super::conflicting_answers::disagreeing_mesh();
    select_instance(&mut app, "Fritzel");
    let found = with_message(&app, anomalies::AnomalyKind::ConflictingAnswers, LONG);
    let buf = frame(&app, &found, 140, 60);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (first, block) = parentless_block(&lines, "conflicting-answers");
    assert!(block.len() > 1, "{lines:#?}");
    assert!(
        block
            .join(" ")
            .ends_with(&format!(": {LONG} (RFC 6762 §9)")),
        "nothing lost: {lines:#?}"
    );
    // Starts in SOURCE, so it is wider than RDATA alone.
    assert_eq!(
        col(&lines[first], "conflicting-answers"),
        col(&lines[1], "SOURCE"),
        "{lines:#?}"
    );
}

/// A host block holding a sourced `known-answer-ignored` with `msg`.
fn ignored_known_answer(msg: &str) -> (App, Vec<anomalies::Anomaly>) {
    use super::host_headers::{query_knowing, two_services};
    use super::host_rate::{a, replay, response, HOST, QUERIER};
    let host = || a("host.local", HOST, 120);
    let mut packets = two_services();
    packets.extend([
        (1200, QUERIER, query_knowing("host.local", host())),
        (1220, HOST, response(vec![host()])),
    ]);
    let mut app = replay(&packets, false);
    // The replay's summary popup would cover the pane.
    app.status_msg = None;
    select_instance(&mut app, "A");
    let found = with_message(&app, anomalies::AnomalyKind::KnownAnswerIgnored, msg);
    (app, found)
}

#[test]
fn host_block_finding_uses_the_empty_columns_with_and_without_sect() {
    let (app, found) = ignored_known_answer(LONG);
    for (width, sect) in [(90, false), (170, true)] {
        let buf = frame(&app, &found, width, 60);
        let lines = pane_lines(&buf, app.layout.answers_rect.get());
        assert_eq!(lines[1].contains("SECT"), sect, "{lines:#?}");
        let (first, block) = parentless_block(&lines, "known-answer-ignored");
        let rdata = col(&lines[1], "RDATA");
        assert_eq!(col(&lines[first], "known-answer-ignored"), rdata);
        // SOURCE may cut the interface and device behind the address.
        assert_eq!(
            col(&lines[first], "192.168.1.7:5353"),
            col(&lines[1], "SOURCE")
        );
        let text = block.join(" ");
        // Spaces aside: a word wider than RDATA breaks without one.
        let expected = format!("known-answer-ignored: {LONG} (RFC 6762 §7.1, MUST NOT)");
        assert_eq!(
            text.replace(' ', ""),
            expected.replace(' ', ""),
            "nothing lost: {lines:#?}"
        );
        // RDATA alone can't hold it in as few lines.
        let rdata_width = lines[1].chars().count() - 1 - rdata;
        assert!(
            block.len() < text.chars().count().div_ceil(rdata_width),
            "{lines:#?}"
        );
    }
}

/// A halfwidth sound mark (`ﾞ`) draws in a cell of its own, which
/// `Span::width` leaves out: the source still shows whole, and one wider
/// than SOURCE is cut at the column's edge.
#[test]
fn source_that_draws_wider_than_it_measures_stays_whole() {
    const SOURCE: &str = "192.168.178.50:5353";
    for (marks, cut) in [(3, false), (20, true)] {
        let device = "ｶﾞ".repeat(marks);
        let mut app = fritz_mesh();
        let host = format!("{device}.fritz.box.");
        ingest(
            &mut app,
            &from(
                raw_record(&host, rtype::A, "A", "192.168.178.50", 120),
                SOURCE,
            ),
        );
        ingest(
            &mut app,
            &from(
                raw_record("fritz.box.", rtype::SOA, "TYPE6", "rdlength=49", 4500),
                SOURCE,
            ),
        );
        select_instance(&mut app, "Fritzel");
        let found = with_message(&app, anomalies::AnomalyKind::UnicastStyleResponse, LONG);
        let buf = frame(&app, &found, 200, 60);
        let area = app.layout.answers_rect.get();
        let lines = pane_lines(&buf, area);
        let row = lines
            .iter()
            .position(|l| l.contains("unicast-style-response"))
            .expect("the finding");
        // Cell by cell: a cluster is one cell's symbol, blanks after it.
        let cells = |from: usize, to: usize| -> String {
            (from..to)
                .map(|x| buf[(area.x + x as u16, area.y + row as u16)].symbol())
                .collect()
        };
        let (source, rdata) = (col(&lines[1], "SOURCE"), col(&lines[1], "RDATA"));
        let drawn = cells(source, rdata);
        assert!(drawn.starts_with(&format!("{SOURCE} (ｶﾞ")), "{lines:#?}");
        assert_eq!(drawn.trim_end().ends_with(')'), !cut, "{lines:#?}");
        assert!(drawn.ends_with(' '), "a gap before RDATA: {lines:#?}");
        let head = "unicast-style-response";
        assert_eq!(cells(rdata, rdata + head.len()), head, "{lines:#?}");
    }
}

/// Sound marks in a message (#702) draw wider than `Span::width`
/// measures, control characters not at all: neither lets the RFC
/// reference draw over the message or run past the right edge, at any
/// width.
#[test]
fn message_that_draws_unlike_it_measures_is_whole_at_every_width() {
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let marks = format!("{} END", "ｶﾞ".repeat(6));
    for (message, drawn) in [
        (marks.as_str(), marks.as_str()),
        ("ab\u{7}\u{7}\u{7}cd END", "abcd END"),
    ] {
        let found = with_message(&app, anomalies::AnomalyKind::NoFlush, message);
        // Blanks aside: a cluster's extra cells read as spaces.
        let expected =
            format!("no-flush TXT Test._http._tcp.local.: {drawn} (RFC 6762 §10.2, MUST)")
                .replace(' ', "");
        let mut heights = std::collections::BTreeSet::new();
        for width in 80..=240 {
            let buf = frame(&app, &found, width, 60);
            let lines = pane_lines(&buf, app.layout.answers_rect.get());
            let (_, block) = finding_block(&lines, "no-flush");
            assert_eq!(
                block.concat().replace(' ', ""),
                expected,
                "width {width}: {lines:#?}"
            );
            heights.insert(block.len());
        }
        assert!(
            heights.contains(&1) && heights.contains(&2),
            "on one line and wrapped: {heights:?}"
        );
    }
}

#[test]
fn message_with_sound_marks_and_its_rfc_reference_keep_their_colors() {
    use ratatui::style::Color;
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, "ｶﾞｶﾞ END");
    let buf = frame(&app, &found, 200, 40);
    let area = app.layout.answers_rect.get();
    // Cells, not chars: a cluster is one cell's symbol.
    let drawn: Vec<(&str, Color)> = (area.y..area.bottom())
        .map(|y| {
            (area.x..area.right())
                .map(|x| (buf[(x, y)].symbol(), buf[(x, y)].fg))
                .collect::<Vec<_>>()
        })
        .find(|row| {
            let text: String = row.iter().map(|(s, _)| *s).collect();
            text.contains("no-flush")
        })
        .expect("the finding");
    let suffix = drawn.iter().position(|(s, _)| *s == "(").expect("suffix");
    let end = &drawn[suffix - 4..suffix];
    assert_eq!(
        end,
        [
            ("E", Color::White),
            ("N", Color::White),
            ("D", Color::White),
            (" ", Color::Gray)
        ]
    );
    assert_eq!(drawn[suffix].1, Color::Gray);
}

#[test]
fn short_block_finding_stays_one_line() {
    let (app, found) = ignored_known_answer("short");
    let buf = frame(&app, &found, 200, 60);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (first, block) = parentless_block(&lines, "known-answer-ignored");
    assert_eq!(block.len(), 1, "{lines:#?}");
    assert_eq!(
        block[0],
        "known-answer-ignored: short (RFC 6762 §7.1, MUST NOT)"
    );
    let severity = found
        .iter()
        .find(|a| a.kind == anomalies::AnomalyKind::KnownAnswerIgnored)
        .unwrap()
        .severity;
    assert_eq!(lines[first].chars().nth(3), Some(icon(severity)));
    assert_eq!(
        col(&lines[first], "192.168.1.7:5353@eth0 (host) "),
        col(&lines[1], "SOURCE"),
        "{lines:#?}"
    );
    assert_eq!(
        col(&lines[first], "known-answer-ignored"),
        col(&lines[1], "RDATA"),
        "{lines:#?}"
    );
}

#[test]
fn block_finding_taller_than_the_pane_is_cut_with_an_ellipsis() {
    let (mut app, found) = ignored_known_answer(&[LONG; 12].join(" "));
    // Scrolled past the `srvc` and `host` rows: the finding is on top.
    app.view_state.detail_free_scroll = true;
    let mut drawn = std::collections::BTreeSet::new();
    for h in 8..24 {
        app.layout.detail_offset.set(2);
        let buf = frame(&app, &found, 100, h);
        let lines = pane_lines(&buf, app.layout.answers_rect.get());
        // Borders and header; the cut leaves a line for a parent row.
        let viewport = lines.len().saturating_sub(3);
        if viewport < 2 {
            continue;
        }
        let (_, block) = parentless_block(&lines, "known-answer-");
        assert_eq!(block.len(), viewport - 1, "height {h}: {lines:#?}");
        assert!(
            block.last().unwrap().ends_with('…'),
            "height {h}: cut shows: {lines:#?}"
        );
        drawn.insert(block.len());
    }
    // Both cuts: on the indented first line and on a full-width one.
    assert!(drawn.contains(&1) && drawn.len() > 1, "{drawn:?}");
}

/// A wrapped finding is one row for the scroll cue (#695), however many
/// lines it spans.
#[test]
fn scroll_cue_counts_a_wrapped_finding_once() {
    use super::scroll_cues::{bottom_cue, top_cue};
    let mut app = App::new().unwrap();
    service_with_txt(&mut app, "a=1; b=2");
    let found = with_message(&app, anomalies::AnomalyKind::NoFlush, LONG);
    // Every row in view: above the TXT record sit the `srvc` row, the
    // PTR, its ttl-mismatch finding (wrapped over two lines here) and
    // the SRV.
    let buf = frame(&app, &found, 100, 200);
    let all = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, ttl) = finding_block(&all, "ttl-mismatch");
    assert_eq!(ttl.len(), 2, "the PTR finding wraps: {all:#?}");
    // A short pane: the cursor sits on the TXT row, so its wrapped
    // finding shows in full at the end and those four rows are hidden.
    let buf = frame(&app, &found, 100, 20);
    let lines = pane_lines(&buf, app.layout.answers_rect.get());
    let (_, shown) = finding_block(&lines, "no-flush");
    assert!(shown.join(" ").ends_with(')'), "in full: {lines:#?}");
    assert!(
        !lines.iter().any(|l| l.contains("ttl-mismatch")),
        "{lines:#?}"
    );
    assert_eq!(bottom_cue(&lines), None, "{lines:#?}");
    assert_eq!(top_cue(&lines), Some(4), "{lines:#?}");
    // The corners stay drawn around the cue.
    assert!(
        lines[0].ends_with('┐') || lines[0].ends_with('┓'),
        "{lines:#?}"
    );
}
