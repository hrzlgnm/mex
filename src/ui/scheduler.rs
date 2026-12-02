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
    // is why), IFACES to the longest interface list, capped at a third
    // of the popup: the question name (Min(0) below) keeps its room on a
    // narrow terminal, and a host with more interfaces than the cap
    // pans what the cap clips (below).
    let attempt_w = "MISSED".chars().count() as u16;
    let inner = area.width.saturating_sub(2);
    let ifaces_texts: Vec<String> = rows.iter().map(|r| ifaces_text(r, &usable)).collect();
    let ifaces_w = (ifaces_texts
        .iter()
        .map(|t| name_width(t))
        .max()
        .unwrap_or(1)
        .max("IFACES".chars().count())
        .min((inner as usize / 3).max(6))) as u16;
    // DUE sized to the longest deadline it prints, so no age clips its
    // unit (`10080m00s` is a week), and never below its own header.
    let due_w = (rows
        .iter()
        .map(|r| due_text(r).chars().count())
        .max()
        .unwrap_or(0)
        .max("DUE".chars().count())) as u16;
    // Inner width less the fixed columns and the four gaps between the
    // five columns: what the QUESTION cell gets, and the pan limit. On a
    // terminal too narrow for the fixed columns, the question cell
    // shrinks to whatever is left (Min(0) below) instead of pushing the
    // fixed columns and the border outside the popup.
    // The four gaps sit between the five columns.
    let name_w = inner.saturating_sub(8 + due_w + attempt_w + ifaces_w + 4);
    // Horizontal pan: the fixed columns stay put while the row's clipped
    // text shifts left, as diagnostics values do. Question names pan
    // first; once they reach their end, the IFACES list pans too, so the
    // third-width cap hides nothing for good (a docker host's many
    // bridges are otherwise unreachable, and `h/l` looked broken). Each
    // cell stops at its own last character instead of blanking beside a
    // longer sibling.
    let name_pan = rows
        .iter()
        .map(|r| pan_of(&r.name, name_w))
        .max()
        .unwrap_or(0);
    let ifaces_pan = ifaces_texts
        .iter()
        .map(|t| pan_of(t, ifaces_w))
        .max()
        .unwrap_or(0);
    let max_pan = name_pan.saturating_add(ifaces_pan);
    let hscroll = app
        .layout()
        .scheduler_hscroll
        .get()
        // No margin: at the limit the visible tail is exactly the
        // column wide, so the last character stays in view.
        .min(max_pan);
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
    // One section header line per timer word with its row count,
    // followed by that word's rows: the counts sit where they match
    // what is listed, not in the title where they would count the
    // internal maps and contradict the sections.
    let mut runs: Vec<(&str, usize)> = Vec::new();
    for r in &rows {
        match runs.last_mut() {
            Some((word, count)) if *word == r.timer.as_str() => *count += 1,
            _ => runs.push((r.timer.as_str(), 1)),
        }
    }
    let mut body: Vec<Row> = Vec::with_capacity(total);
    let mut run = 0usize;
    for (i, (r, ifaces_text)) in rows.iter().zip(&ifaces_texts).enumerate() {
        if i == 0 || rows[i - 1].timer != r.timer {
            let (word, count) = runs[run];
            run += 1;
            body.push(
                Row::new(vec![Cell::from(section_label(word, count)).column_span(5)])
                    .style(section_style),
            );
        }
        let ifaces = Cell::from(shift_str(
            ifaces_text,
            hscroll
                .saturating_sub(name_pan)
                .min(pan_of(ifaces_text, ifaces_w)),
        ))
        .style(Style::default().fg(Color::Gray));
        // Green marks a deadline. A row without one (paused, lapsed, or
        // nothing scheduled) keeps the row's own dim styling and an
        // uncoloured dash, so the colour never promises a send.
        let due = match r.due_in_secs {
            Some(_) => Cell::from(due_text(r)).style(Style::default().fg(Color::Green)),
            None => Cell::from(due_text(r)),
        };
        body.push(
            Row::new(vec![
                Cell::from(r.rtype_str.clone()),
                // The first column to pan; the IFACES list follows once
                // the names reach their end.
                Cell::from(shift_str(&r.name, hscroll.min(pan_of(&r.name, name_w)))),
                due,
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
    let mut title = " Scheduler".to_string();
    if sum.transmit_hold {
        title.push_str(" · transmit hold");
    }
    // The plan's stage, so every row's interfaces read against it: a
    // row naming a subset of these asks partially, one naming them all
    // asks everywhere. A host with no usable interface has no stage to
    // name; one with more than three abbreviates to the first two
    // names plus a count of the rest (`eth0,wlan0 +2`), so the range
    // and the hints keep their room.
    title.push_str(&match usable.is_empty() {
        false if usable.len() > 3 => {
            format!(" · on {},{} +{}", usable[0], usable[1], usable.len() - 2)
        }
        false => format!(" · on {}", usable.join(",")),
        true => String::new(),
    });
    // Where the viewport sits, whenever the list scrolls (#548): the
    // first and last visible line of the whole, so a long plan never
    // loses the reader. A terminal with no body rows at all reports no
    // range — there is no valid `1-0 of N`.
    if viewport > 0 && total > viewport {
        let last = (offset + viewport).min(total);
        title.push_str(&format!(" · {}-{} of {}", offset + 1, last, total));
    }
    // Hints only for what the layout can actually do: a plan that fits
    // neither scrolls nor pans, and a hint that promises a move nothing
    // makes reads as a broken key (a docker host's clipped IFACES list
    // did exactly that).
    let mut hints = vec!["s/Esc close"];
    if viewport > 0 && total > viewport {
        hints.push("j/k ↕");
    }
    if viewport > 0 && max_pan > 0 {
        hints.push("h/l ↔");
    }
    title.push_str(&format!(" ({}) ", hints.join(" · ")));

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

/// A section header: the timer word with the count of rows listed
/// under it, in the Hosts pane's group-header notion (`test (1)`).
fn section_label(timer: &str, count: usize) -> String {
    format!("{timer} ({count})")
}

/// Display-cell width of a name: what the terminal actually shows, so a
/// wide UTF-8 name pans to its end.
fn name_width(name: &str) -> usize {
    use unicode_width::UnicodeWidthStr;
    name.width()
}

/// How far a cell can pan: its overflow in display cells, bounded by the
/// characters it can skip while keeping its last one in view (the shift
/// skips characters, the width counts cells).
fn pan_of(text: &str, width: u16) -> usize {
    name_width(text)
        .saturating_sub(width as usize)
        .min(text.chars().count().saturating_sub(1))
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
