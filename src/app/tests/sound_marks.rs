// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Halfwidth sound marks (`ﾞ`, `ﾟ`) in names (#702): they draw in a cell
//! `Span::width` leaves out, yet a pane title or Hosts row with such a
//! name is drawn whole, the findings badge after it.

use super::*;

const NAME: &str = "ﾃﾞﾊﾞｲｽ";

/// A service and its host, both called [`NAME`].
fn marked_service() -> App {
    let mut app = App::new().unwrap();
    let instance = format!("{NAME}._http._tcp.local.");
    let host = format!("{NAME}.local.");
    ingest(
        &mut app,
        &raw_record("_http._tcp.local.", rtype::PTR, "PTR", &instance, 4500),
    );
    let target = format!("0 0 80 {host}");
    let mut srv = raw_record(&instance, rtype::SRV, "SRV", &target, 120);
    // Any bytes: the hex pane then titles itself with the record's name.
    srv.wire = vec![0; 16];
    ingest(&mut app, &srv);
    ingest(
        &mut app,
        &raw_record(&host, rtype::A, "A", "192.168.1.2", 120),
    );
    app.evict_expired();
    select_instance(&mut app, NAME);
    app.view_state.detail_selected = app
        .detail_ordered_answers(&app.display_detail().unwrap())
        .iter()
        .position(|r| r.rtype == rtype::SRV)
        .expect("the SRV row");
    app
}

/// `area`'s lines without blanks: a cluster's extra cells read as spaces.
fn squeezed(buf: &ratatui::buffer::Buffer, area: ratatui::layout::Rect) -> Vec<String> {
    pane_lines(buf, area)
        .iter()
        .map(|l| l.replace(' ', ""))
        .collect()
}

/// The frame with one finding on the service and one on its host, or
/// with none.
fn drawn(app: &App, findings: bool) -> ratatui::buffer::Buffer {
    let finding = |service: String| anomalies::Anomaly {
        host: None,
        kind: anomalies::AnomalyKind::NoFlush,
        severity: anomalies::Severity::Warning,
        service,
        record_name: None,
        rtype: None,
        rtype_str: None,
        rdata: None,
        source: None,
        message: "short".to_string(),
        rfc: "RFC 6762 §10.2",
        requirement: "",
        response: None,
        responders: Vec::new(),
    };
    let found = if findings {
        vec![
            finding(format!("{NAME}._http._tcp.local")),
            finding(format!("{NAME}.local")),
        ]
    } else {
        Vec::new()
    };
    let backend = ratatui::backend::TestBackend::new(200, 60);
    let mut term = ratatui::Terminal::new(backend).unwrap();
    term.draw(|f| crate::ui::draw_with_findings(f, app, &found))
        .unwrap();
    term.backend().buffer().clone()
}

#[test]
fn hosts_rows_with_sound_marks_keep_their_end_before_the_badge() {
    let app = marked_service();
    let buf = drawn(&app, true);
    let lines = squeezed(&buf, app.layout.left_rect.get());
    let badge = format!("[{}1]", icon(anomalies::Severity::Warning));
    for row in [
        format!("▾{NAME}(1)·192.168.1.2{badge}"),
        format!("└─●{NAME}[http.tcp:80]{badge}"),
    ] {
        assert!(lines.iter().any(|l| l.contains(&row)), "{row}: {lines:#?}");
    }
}

#[test]
fn pane_titles_with_sound_marks_are_drawn_whole() {
    let app = marked_service();
    let ident = format!("{NAME}@{NAME}.local:80");
    let count = format!("·{}2", icon(anomalies::Severity::Warning));
    for (findings, count) in [(true, count.as_str()), (false, "")] {
        let buf = drawn(&app, findings);
        let titles = [
            (app.layout.left_rect.get(), format!("Hosts:{NAME}")),
            (
                app.layout.answers_rect.get(),
                format!("Answers:{ident}{count}"),
            ),
            (
                app.layout.questions_rect.get(),
                format!("Questions:{ident}"),
            ),
            (
                app.layout.hex_rect.get(),
                format!("SRV{NAME}._http._tcp.local."),
            ),
        ];
        for (area, title) in titles {
            let top = squeezed(&buf, area).remove(0);
            let text = top.trim_matches(['┌', '┐', '─', '┏', '┓', '━']);
            assert_eq!(text, title, "{top}");
        }
    }
}
