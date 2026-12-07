// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

pub(super) fn draw_diagnostics_overlay(
    frame: &mut Frame,
    app: &App,
    body: Rect,
    found: &[Anomaly],
) {
    let area = centered_rect(80, 85, body);
    frame.render_widget(Clear, area);

    let rows = app.diagnostics_rows_in(found);
    let total = rows.len();
    let viewport = (area.height as usize).saturating_sub(4);
    app.layout().diagnostics_viewport.set(viewport);
    let offset = clamp_scroll(app.layout().diagnostics_scroll.get(), total, viewport);
    app.layout().diagnostics_scroll.set(offset);

    // Compact key column: size to the longest key (single-space indent
    // plus one cell of padding) instead of a fixed 38% split, so values
    // start further left. Capped so one pathological key cannot eat the
    // popup, and to the popup width on tiny terminals.
    let key_cap = area.width.saturating_sub(12).clamp(10, 32) as usize;
    let key_w = rows
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, _)| k.chars().count() + 2)
        .max()
        .unwrap_or(10)
        .clamp(10, 32)
        .min(key_cap) as u16;

    // Horizontal pan: the key column stays frozen while values shift left
    // by `hscroll` grapheme clusters, each stopping at its own end. The
    // offset is clamped to the widest value's pan limit, so it stops at
    // that value's end. The value column is what the two borders, the key
    // column and the table's one-cell column spacing leave.
    let value_w = area.width.saturating_sub(key_w + 3);
    let max_pan = rows
        .iter()
        .map(|(_, v)| pan_of(v, value_w))
        .max()
        .unwrap_or(0);
    let hscroll = app.layout().diagnostics_hscroll.get().min(max_pan);
    app.layout().diagnostics_hscroll.set(hscroll);

    let section_style = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let key_style = Style::default().fg(Color::Gray);
    let val_style = Style::default().fg(Color::White);

    let empty = rows.is_empty();
    let mut body: Vec<Row<'_>> = rows
        .into_iter()
        .map(|(k, v)| {
            if v.is_empty() {
                Row::new(vec![Cell::from(k).style(section_style), Cell::from("")])
            } else {
                Row::new(vec![
                    Cell::from(format!(" {k}")).style(key_style),
                    Cell::from(pan_cell(&v, hscroll, value_w)).style(val_style),
                ])
            }
        })
        .collect();
    if empty {
        body.push(
            Row::new(vec![Cell::from(empty_text(app, "")).column_span(2)])
                .style(Style::default().fg(Color::Gray)),
        );
    }

    let widths = [Constraint::Length(key_w), Constraint::Min(0)];
    let table = Table::new(body, widths)
        .header(
            Row::new(vec!["KEY", "VALUE"]).style(
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Diagnostics (d/Esc close · j/k ↕ · h/l ↔) ")
                .border_style(Style::default().fg(Color::White)),
        );

    let mut state = TableState::default();
    *state.offset_mut() = offset;
    frame.render_stateful_widget(table, area, &mut state);
    app.layout().diagnostics_scroll.set(state.offset());
}
