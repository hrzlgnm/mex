// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

/// The scheduler overlay (#548): every interest mex holds with the
/// schedule that asks it — the diagnostics overlay's sibling popup, and
/// the home of what the Questions pane's DUE column used to show.
pub(super) fn draw_scheduler_overlay(frame: &mut Frame, app: &App) {
    let area = centered_rect(80, 85, frame.area());
    frame.render_widget(Clear, area);

    let rows = app.scheduler_rows();
    let total = rows.len();
    let viewport = (area.height as usize).saturating_sub(4);
    app.layout().scheduler_viewport.set(viewport);
    let offset = clamp_scroll(app.layout().scheduler_scroll.get(), total, viewport);
    app.layout().scheduler_scroll.set(offset);

    // ATTEMPT sized to its widest "n/4", IFACES to a couple of interface
    // names before the cap (as DUE's cells were, #510). The question
    // name takes the rest.
    let attempt_w = 5u16;
    let ifaces_w = rows
        .iter()
        .map(|r| ifaces_text(r).chars().count())
        .max()
        .unwrap_or(1)
        .clamp(6, 24) as u16;
    let timer_w = TimerKind::Maintenance.as_str().chars().count() as u16;
    let due_w = 8u16;
    // Inner width less the fixed columns and the five gaps between the
    // six columns: what the QUESTION cell gets, and the pan limit.
    let inner = area.width.saturating_sub(2);
    let name_w = inner
        .saturating_sub(
            8 + timer_w + due_w + attempt_w + ifaces_w + 5, // column gaps
        )
        .max(16);
    // Horizontal pan: every column but the name stays frozen while long
    // names shift left, as diagnostics values do.
    let longest = rows
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(0);
    let hscroll = app
        .layout()
        .scheduler_hscroll
        .get()
        .min(longest.saturating_sub(name_w as usize).saturating_sub(1));
    app.layout().scheduler_hscroll.set(hscroll);

    let header_style = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let row_style = |r: &SchedulerRow| {
        if r.due_in_secs.is_some() {
            Style::default().fg(Color::White)
        } else {
            Style::default().fg(Color::Gray)
        }
    };
    let body: Vec<Row> = rows
        .iter()
        .map(|r| {
            let ifaces = Cell::from(ifaces_text(r)).style(Style::default().fg(Color::Gray));
            Row::new(vec![
                Cell::from(r.rtype_str.clone()),
                // The one column that pans.
                Cell::from(shift_str(&r.name, hscroll)),
                Cell::from(r.timer.as_str()),
                Cell::from(due_text(r)).style(Style::default().fg(Color::Green)),
                Cell::from(attempt_text(r)),
                ifaces,
            ])
            .style(row_style(r))
        })
        .collect();

    let sum = app.scheduler_summary();
    let mut title = format!(
        " Scheduler: {} continuous · {} maintenance",
        sum.continuous, sum.maintenance_pending
    );
    if sum.transmit_hold {
        title.push_str(" · transmit hold");
    }
    title.push_str(" (s/Esc close · j/k ↕ · h/l ↔) ");

    let widths = [
        Constraint::Length(8),
        Constraint::Min(16),
        Constraint::Length(timer_w),
        Constraint::Length(due_w),
        Constraint::Length(attempt_w),
        Constraint::Length(ifaces_w),
    ];
    let table = Table::new(body, widths)
        .header(
            Row::new(vec![
                "TYPE", "QUESTION", "TIMER", "DUE", "ATTEMPT", "IFACES",
            ])
            .style(header_style),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::White)),
        );

    let mut state = TableState::default();
    *state.offset_mut() = offset;
    frame.render_stateful_widget(table, area, &mut state);
    app.layout().scheduler_scroll.set(state.offset());
}

/// The DUE cell: compact age of the next send, blank when no schedule
/// owns the row.
fn due_text(r: &SchedulerRow) -> String {
    r.due_in_secs
        .map(fmt_qage)
        .unwrap_or_else(|| "—".to_string())
}

/// The ATTEMPT cell: maintenance attempts spent of the RFC 6762 §5.2
/// four, blank unless cache maintenance owns the row.
fn attempt_text(r: &SchedulerRow) -> String {
    if r.timer == TimerKind::Maintenance {
        format!("{}/{}", r.attempt, crate::app::MAINTENANCE_ATTEMPTS)
    } else {
        "—".to_string()
    }
}

/// The IFACES cell: the interfaces the next send asks, with an
/// interface startup's QU next send marked (RFC 6762 §5.4, #533).
fn ifaces_text(r: &SchedulerRow) -> String {
    let joined = r.ifaces.join(",");
    if r.startup_qu {
        format!("{joined} QU")
    } else {
        joined
    }
}
