// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

/// The scheduler overlay (#548): every interest mex holds with the
/// schedule that asks it — the diagnostics overlay's sibling popup, and
/// the home of what the Questions pane's DUE column used to show. The
/// rows come grouped into one section per timer word, so the plan reads
/// in blocks instead of a busy table.
pub(super) fn draw_scheduler_overlay(frame: &mut Frame, app: &App) {
    let area = centered_rect(80, 85, frame.area());
    frame.render_widget(Clear, area);

    let rows = app.scheduler_rows();
    // Section headers are table lines too: they scroll with the rows and
    // the viewport indicator counts them.
    let mut sections: Vec<&str> = Vec::new();
    let mut total = 0;
    for r in &rows {
        if sections.last().is_none_or(|last| *last != r.timer.as_str()) {
            sections.push(r.timer.as_str());
            total += 1;
        }
        total += 1;
    }
    // Two border lines and the header leave `height - 3` body rows.
    let viewport = (area.height as usize).saturating_sub(3);
    app.layout().scheduler_viewport.set(viewport);
    let offset = clamp_scroll(app.layout().scheduler_scroll.get(), total, viewport);
    app.layout().scheduler_scroll.set(offset);

    // The usable interfaces: what a row asking everywhere really is,
    // spelled out in each cell and named once in the title.
    let usable = app.usable_ifaces();
    // MISSED sized to its header (the clipped "ATTEM" of the first cut
    // is why), IFACES to the longest interface list before the cap. The
    // question name takes the rest.
    let attempt_w = "MISSED".chars().count() as u16;
    let ifaces_w = rows
        .iter()
        .map(|r| ifaces_text(r, &usable).chars().count())
        .max()
        .unwrap_or(1)
        .clamp(6, 24) as u16;
    let due_w = 8u16;
    // Inner width less the fixed columns and the four gaps between the
    // five columns: what the QUESTION cell gets, and the pan limit. On a
    // terminal too narrow for the fixed columns, the question cell
    // shrinks to whatever is left (Min(0) below) instead of pushing the
    // fixed columns and the border outside the popup.
    let inner = area.width.saturating_sub(2);
    let name_w = inner.saturating_sub(8 + due_w + attempt_w + ifaces_w + 4); // column gaps
                                                                             // Horizontal pan: every column but the name stays frozen while long
                                                                             // names shift left, as diagnostics values do. The primary limit
                                                                             // counts display cells, not characters (a wide UTF-8 name must stay
                                                                             // pannable to its end), but the shift itself skips characters, so a
                                                                             // characters bound keeps at least the last character in view when a
                                                                             // narrow column would otherwise skip a wide name whole.
    let longest_cells = rows.iter().map(|r| name_width(&r.name)).max().unwrap_or(0);
    let longest_chars = rows
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(0);
    let hscroll = app
        .layout()
        .scheduler_hscroll
        .get()
        // No margin: at the limit the visible tail is exactly the
        // column wide, so the name's last character stays in view.
        .min(longest_cells.saturating_sub(name_w as usize))
        .min(longest_chars.saturating_sub(1));
    app.layout().scheduler_hscroll.set(hscroll);

    let section_style = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let row_style = |r: &SchedulerRow| {
        if r.due_in_secs.is_some() {
            Style::default().fg(Color::White)
        } else {
            Style::default().fg(Color::Gray)
        }
    };
    // One section header line per timer word, followed by that word's
    // rows: the timer column moved into the headers.
    let mut body: Vec<Row> = Vec::with_capacity(total);
    let mut last_section: Option<&str> = None;
    for r in &rows {
        if last_section != Some(r.timer.as_str()) {
            last_section = Some(r.timer.as_str());
            body.push(
                Row::new(vec![
                    Cell::from(section_label(r.timer.as_str())).column_span(5)
                ])
                .style(section_style),
            );
        }
        let ifaces = Cell::from(ifaces_text(r, &usable)).style(Style::default().fg(Color::Gray));
        body.push(
            Row::new(vec![
                Cell::from(r.rtype_str.clone()),
                // The one column that pans.
                Cell::from(shift_str(&r.name, hscroll)),
                Cell::from(due_text(r)).style(Style::default().fg(Color::Green)),
                Cell::from(r.attempt.clone()),
                ifaces,
            ])
            .style(row_style(r)),
        );
    }
    let empty = body.is_empty();
    if empty {
        body.push(
            Row::new(vec![Cell::from("No interests yet").column_span(5)])
                .style(Style::default().fg(Color::Gray)),
        );
    }

    let sum = app.scheduler_summary();
    let mut title = format!(
        " Scheduler: {} continuous · {} cache refresh",
        sum.continuous, sum.maintenance_pending
    );
    if sum.transmit_hold {
        title.push_str(" · transmit hold");
    }
    // The plan's stage, so every row's interfaces read against it: a
    // row naming a subset of these asks partially, one naming them all
    // asks everywhere. A host with no usable interface has no stage to
    // name; one with too many to list abbreviates, so the range and the
    // hints keep their room.
    title.push_str(&match usable.is_empty() {
        false if usable.len() > 3 => {
            format!(" · on {},{} +{}", usable[0], usable[1], usable.len() - 2)
        }
        false => format!(" · on {}", usable.join(",")),
        true => String::new(),
    });
    // Where the viewport sits, whenever the list scrolls (#548): the
    // first and last visible line of the whole, so a long plan never
    // loses the reader.
    if total > viewport {
        let last = (offset + viewport).min(total);
        title.push_str(&format!(" · {}-{} of {}", offset + 1, last, total));
    }
    title.push_str(" (s/Esc close · j/k ↕ · h/l ↔) ");

    let widths = [
        Constraint::Length(8),
        // Shrinks to what a narrow terminal leaves after the fixed
        // columns, so they and the border stay inside the popup.
        Constraint::Min(0),
        Constraint::Length(due_w),
        Constraint::Length(attempt_w),
        Constraint::Length(ifaces_w),
    ];
    let table = Table::new(body, widths)
        // The header shows even over an empty plan: the columns explain
        // what will fill them, and `No interests yet` sits beneath.
        .header(
            Row::new(vec!["TYPE", "QUESTION", "DUE", "MISSED", "IFACES"]).style(
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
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

/// A section header: the timer word in the words DUE used.
fn section_label(timer: &str) -> String {
    timer.to_string()
}

/// Display-cell width of a name: what the terminal actually shows, so a
/// wide UTF-8 name pans to its end.
fn name_width(name: &str) -> usize {
    use unicode_width::UnicodeWidthStr;
    name.width()
}

/// The DUE cell: compact age of the next send, blank when no schedule
/// owns the row.
fn due_text(r: &SchedulerRow) -> String {
    r.due_in_secs
        .map(fmt_qage)
        .unwrap_or_else(|| "—".to_string())
}

/// The IFACES cell: the interfaces the next send asks, spelled out —
/// the row's own names when fewer than every usable one (#510), the
/// whole usable set when it asks everywhere (so `how many` needs no
/// outside knowledge, and the title's `on …` anchors the comparison),
/// `—` when nothing asks (a row without a due). The interfaces whose
/// send asks QU carry the mark on their own name (RFC 6762 §5.4,
/// #533), so a QM tick due beside them never borrows it.
fn ifaces_text(r: &SchedulerRow, usable: &[String]) -> String {
    if r.due_in_secs.is_none() {
        return "—".to_string();
    }
    let names: Vec<&String> = if r.ifaces.is_empty() {
        usable.iter().collect()
    } else {
        r.ifaces.iter().collect()
    };
    names
        .iter()
        .map(|n| {
            if r.qu_ifaces.iter().any(|q| q == *n) {
                format!("{n}(QU)")
            } else {
                (*n).clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
