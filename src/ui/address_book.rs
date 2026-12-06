// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::devices::AddressEntry;

/// The address-book overlay (#575): what the device book knows, one
/// section per announced address and ingress interface, with every owner
/// name that claimed it in rank order. The diagnostics overlay says what
/// arrived and the scheduler what is asked; this says what a source
/// address means. Rendering only: the rows come from `App`.
pub(super) fn draw_address_book_overlay(frame: &mut Frame, app: &App, body: Rect) {
    let area = centered_rect(80, 85, body);
    frame.render_widget(Clear, area);

    let entries = app.address_book_entries();
    // One section header per entry, then one line per owner name.
    let total: usize = entries.iter().map(|e| 1 + e.owners.len()).sum();
    // Two border lines and the header leave `height - 3` body rows.
    let viewport = (area.height as usize).saturating_sub(3);
    app.layout().address_book_viewport.set(viewport);
    let offset = clamp_scroll(app.layout().address_book_scroll.get(), total, viewport);
    app.layout().address_book_scroll.set(offset);

    let inner = area.width.saturating_sub(2);
    // SOURCE and RANK size to their content (SOURCE capped at a third,
    // RANK at what leaves NAME a third, so the owner name keeps its room
    // on a narrow terminal); NAME takes the rest. NAME pans first, then
    // SOURCE, so the SOURCE cap hides nothing for good; a narrow RANK
    // clips its tail (`own,host,local` reads `own,host`).
    let sources: Vec<String> = entries
        .iter()
        .flat_map(|e| e.owners.iter().map(|o| e.source_text(o)))
        .collect();
    let source_w = (sources
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(0)
        .max("SOURCE".chars().count())
        .min((inner as usize / 3).max(6))) as u16;
    let basis_w = (entries
        .iter()
        .flat_map(|e| e.owners.iter())
        .map(|o| o.basis().chars().count())
        .max()
        .unwrap_or(0)
        .max("RANK".chars().count())
        .min(inner.saturating_sub(source_w + 2 + inner / 3) as usize)) as u16;
    let name_w = inner.saturating_sub(source_w + basis_w + 2);

    let entry_texts: Vec<String> = entries.iter().map(entry_text).collect();
    // The pan walks the owner names first, then the SOURCE column: each
    // stops at its own last character instead of being clipped for good.
    let name_pan = entries
        .iter()
        .flat_map(|e| e.owners.iter().map(|o| pan_of(&o.name, name_w)))
        .max()
        .unwrap_or(0);
    let source_pan = sources
        .iter()
        .map(|s| pan_of(s, source_w))
        .max()
        .unwrap_or(0);
    let header_pan = entry_texts
        .iter()
        .map(|t| pan_of(t, inner))
        .max()
        .unwrap_or(0);
    let max_pan = (name_pan + source_pan).max(header_pan);
    let hscroll = app.layout().address_book_hscroll.get().min(max_pan);
    app.layout().address_book_hscroll.set(hscroll);

    let section_style = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let mut body: Vec<Row> = Vec::with_capacity(total);
    for (entry, text) in entries.iter().zip(&entry_texts) {
        body.push(
            Row::new(vec![Cell::from(shift_str(
                text,
                hscroll.min(pan_of(text, inner)),
            ))
            .column_span(3)])
            .style(section_style),
        );
        for owner in &entry.owners {
            let source = entry.source_text(owner);
            body.push(
                Row::new(vec![
                    Cell::from(shift_str(
                        &owner.name,
                        hscroll.min(pan_of(&owner.name, name_w)),
                    ))
                    .style(if owner.own {
                        Style::default().fg(Color::White)
                    } else {
                        Style::default().fg(Color::Gray)
                    }),
                    Cell::from(shift_str(
                        &source,
                        hscroll
                            .saturating_sub(name_pan)
                            .min(pan_of(&source, source_w)),
                    ))
                    .style(Style::default().fg(Color::Gray)),
                    Cell::from(owner.basis()).style(Style::default().fg(Color::Gray)),
                ])
                .style(Style::default().fg(Color::White)),
            );
        }
    }
    if body.is_empty() {
        body.push(
            Row::new(vec![
                Cell::from(empty_text(app, "No addresses yet")).column_span(3)
            ])
            .style(Style::default().fg(Color::Gray)),
        );
    }

    let usable = app.usable_ifaces();
    // The count is the rows the overlay lists (sections included), the
    // same lines the viewport range counts.
    let mut title = format!(" Address book ({total})");
    // The stage every row resolves against, as the scheduler title names
    // it: abbreviated past three interfaces so hints keep their room.
    title.push_str(&match usable.is_empty() {
        false if usable.len() > 3 => {
            format!(" · on {},{} +{}", usable[0], usable[1], usable.len() - 2)
        }
        false => format!(" · on {}", usable.join(",")),
        true => String::new(),
    });
    if viewport > 0 && total > viewport {
        let last = (offset + viewport).min(total);
        title.push_str(&format!(" · {}-{} of {}", offset + 1, last, total));
    }
    // Hints only for what the layout can actually do.
    let mut hints = vec!["a/Esc close"];
    if viewport > 0 && total > viewport {
        hints.push("j/k ↕");
    }
    if viewport > 0 && max_pan > 0 {
        hints.push("h/l ↔");
    }
    title.push_str(&format!(" ({}) ", hints.join(" · ")));

    let widths = [
        Constraint::Min(0),
        Constraint::Length(source_w),
        Constraint::Length(basis_w),
    ];
    let table = Table::new(body, widths)
        .header(
            Row::new(vec!["NAME", "SOURCE", "RANK"]).style(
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
    app.layout().address_book_scroll.set(state.offset());
}

/// A section header: the preferred short name, the announced address and
/// the ingress interface, the owner count, the remaining TTL that makes
/// the row live, the inferred correlation when one was heard, and the
/// other links a bare source label can fall back to.
fn entry_text(entry: &AddressEntry) -> String {
    let mut text = format!(
        "{} · {} {} ({}) · ttl {}s",
        entry.display(),
        entry.address,
        entry.iface_text(),
        entry.owners.len(),
        entry.ttl_remaining_secs
    );
    if let Some(link_local) = entry.inferred_from {
        text.push_str(&format!(" · ~{link_local}"));
    }
    if !entry.also_on.is_empty() {
        text.push_str(&format!(" · also {}", entry.also_on.join(",")));
    }
    text
}
