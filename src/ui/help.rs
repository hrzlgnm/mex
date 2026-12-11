// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

/// The help overlay (#606): every key binding, one section per context.
/// Diagnostics says what arrived, the scheduler what is asked, the
/// address book what a source means; this says what can be pressed.
/// Rendering only: the rows come from `App::help_sections`.
pub(super) fn draw_help_overlay(frame: &mut Frame, app: &App, body: Rect) {
    let area = centered_rect(80, 85, body);
    frame.render_widget(Clear, area);

    let sections = app.help_sections();
    // One header line per section, then one line per binding.
    let total: usize = sections.iter().map(|s| 1 + s.rows.len()).sum();
    // Two border lines leave `height - 2` body rows (no table header).
    let viewport = (area.height as usize).saturating_sub(2);
    app.layout().help_viewport.set(viewport);
    let offset = clamp_scroll(app.layout().help_scroll.get(), total, viewport);
    app.layout().help_scroll.set(offset);

    let inner = area.width.saturating_sub(2);
    // KEYS sizes to its longest entry, capped at a third so the action
    // keeps its room; ACTION takes the rest. Each cell pans as far as its
    // own text overflows, so the caps hide nothing for good.
    let rows = sections.iter().flat_map(|s| s.rows.iter());
    let keys_w = (rows
        .clone()
        .map(|r| name_width(r.keys))
        .max()
        .unwrap_or(0)
        .min((inner as usize / 3).max(6))) as u16;
    let action_w = inner.saturating_sub(keys_w + 1);
    let max_pan = rows
        .map(|r| pan_of(r.keys, keys_w).max(pan_of(r.action, action_w)))
        .max()
        .unwrap_or(0);
    let hscroll = app.layout().help_hscroll.get().min(max_pan);
    app.layout().help_hscroll.set(hscroll);

    let section_style = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let mut body: Vec<Row> = Vec::with_capacity(total);
    for section in sections {
        body.push(Row::new(vec![Cell::from(section.title).column_span(2)]).style(section_style));
        for row in section.rows {
            body.push(Row::new(vec![
                Cell::from(pan_cell(row.keys, hscroll, keys_w))
                    .style(Style::default().fg(Color::White)),
                Cell::from(pan_cell(row.action, hscroll, action_w))
                    .style(Style::default().fg(Color::Gray)),
            ]));
        }
    }
    if body.is_empty() {
        body.push(
            Row::new(vec![Cell::from(empty_text(app, "")).column_span(2)])
                .style(Style::default().fg(Color::Gray)),
        );
    }

    // Hints only for what the layout can actually do.
    let mut hints = vec!["?/Esc close"];
    if viewport > 0 && total > viewport {
        hints.push("j/k ↕");
    }
    if viewport > 0 && max_pan > 0 {
        hints.push("h/l ↔");
    }
    let range = if viewport > 0 && total > viewport {
        let last = (offset + viewport).min(total);
        format!(" · {}-{} of {}", offset + 1, last, total)
    } else {
        String::new()
    };
    let suffix = format!("{range} ({}) ", hints.join(" · "));
    let ver = env!("CARGO_PKG_VERSION");
    let mut title = format!(" Help · {ver}{suffix}");
    // Keep hints/range visible on a narrow popup: drop the version first.
    if name_width(&title) > area.width.saturating_sub(2) as usize {
        title = format!(" Help{suffix}");
    }

    let table = Table::new(body, [Constraint::Length(keys_w), Constraint::Min(0)]).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(Color::White)),
    );
    let mut state = TableState::default();
    *state.offset_mut() = offset;
    frame.render_stateful_widget(table, area, &mut state);
    app.layout().help_scroll.set(state.offset());
}
