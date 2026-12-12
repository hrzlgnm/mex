// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;

/// Widest an Answers row's owner tag (#684) is drawn: a longer one
/// keeps its leading labels and ends in `…`, so RDATA stays in view.
/// A narrow RDATA column caps it lower, at half of what the ` › `
/// leaves ([`owner_tag_width`]).
const OWNER_TAG_MAX: usize = 32;

/// Cells an owner tag may take in an RDATA column `rdata_w` cells wide:
/// [`OWNER_TAG_MAX`], or half of what the ` › ` separator leaves, so
/// RDATA keeps at least the other half.
fn owner_tag_width(rdata_w: usize) -> usize {
    OWNER_TAG_MAX.min(rdata_w.saturating_sub(3) / 2)
}

/// Width of the SECT column (`auth`).
const SECT_WIDTH: u16 = 4;

/// Inner pane width, SOURCE excluded, that SECT needs: TYPE, TTL, FLUSH
/// and SECT at full width, RDATA's minimum, and one space between each
/// of the six columns.
const SECT_PANE_MIN: u16 = 8 + 12 + 6 + SECT_WIDTH + 20 + 5;

pub(super) fn draw_records_tab(
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    app: &App,
    found: &[Anomaly],
) {
    let Some(target) = app.display_detail() else {
        // Keep the focus/resize cues even with nothing to show: the pane is
        // still a Tab stop, so it must keep its border when focused.
        let focused = app.view_state().focus == Focus::Answers;
        let empty = Paragraph::new("No service selected")
            .style(Style::default().fg(Color::Gray))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(pane_border_type(focused))
                    .title(" Answers ")
                    .border_style(border_color(
                        focused,
                        app.resize_active(DragMode::Vertical)
                            || app.resize_active(DragMode::HorizUpper),
                    )),
            );
        frame.render_widget(empty, area);
        return;
    };

    let layout = app.answers_layout(&target, found);
    let shown = worst_of(layout.iter().filter_map(|l| match l {
        crate::app::AnswerLine::Finding { anomaly, .. } => Some(&**anomaly),
        _ => None,
    }));
    let book = app.address_book();
    let own = app.detail_own_hosts(&target);
    // Size SOURCE to the longest label (record rows and finding rows,
    // device names included) so IPv6 fits, clamped to keep RDATA usable
    // on narrow terminals.
    // Only findings without a parent row draw a source (#266).
    let finding_sources = layout.iter().filter_map(|l| match l {
        crate::app::AnswerLine::Finding {
            anomaly,
            record: None,
        } => anomaly
            .source
            .as_deref()
            .map(|src| named(src.to_string(), book.resolve_label(src)).len()),
        _ => None,
    });
    let src_w = app
        .detail_all_answers(&target)
        .iter()
        .map(|r| record_source_label(r, &book, &own).len())
        .chain(finding_sources)
        .max()
        .unwrap_or(14)
        // Device names (#246) lengthen labels: a wider cap keeps
        // `addr (one-shot, Name)` whole.
        .clamp(14, 60) as u16;

    // TYPE fits `▸ TXT` / `TYPE13` plus the level marker.
    let mut widths = vec![
        Constraint::Length(8),
        Constraint::Length(12),
        Constraint::Length(6),
        Constraint::Length(src_w),
        Constraint::Min(20),
    ];
    // SECT (#399) only shows when every column keeps its full width:
    // a narrow pane drops it rather than squeezing TTL and FLUSH into
    // misleading stubs like `75m0`.
    let show_sect = area.width.saturating_sub(2) >= SECT_PANE_MIN + src_w;
    if show_sect {
        widths.insert(3, Constraint::Length(SECT_WIDTH));
    }
    // Visible data rows: borders plus the header row are chrome.
    let viewport = area.height.saturating_sub(3) as usize;
    // A finding leaves a line for its parent row (#410): pinned to the
    // top, the parent and the whole cut finding stay in view.
    let fit = FindingFit::new(area, &widths, viewport.saturating_sub(1));
    let (rows, raw_positions, heights) =
        detail_table_rows(app, &target, &layout, &book, &own, show_sect, &fit);
    // Each row's owning record by identity, so a click resolves the
    // record drawn there even if the list reorders first (#413).
    // One identity per record, which its child rows share by index.
    let keys = app
        .detail_ordered_answers(&target)
        .into_iter()
        .map(crate::app::DetailCursorKey::record)
        .collect();
    let owners = layout.iter().map(|l| l.owning_record()).collect();
    app.layout()
        .answers_rows
        .replace(Some(crate::app::DrawnRows::new(
            keys,
            owners,
            heights.clone(),
        )));
    let total_rows = rows.len();
    let mut header = vec!["TYPE", "TTL", "FLUSH", "SOURCE", "RDATA"];
    if show_sect {
        header.insert(3, "SECT");
    }

    let block_title = if app.view_state().detail_free_scroll {
        format!("Answers: {} ↕", target.pane_ident())
    } else {
        format!("Answers: {}", target.pane_ident())
    };
    let mut title_spans = vec![Span::raw(format!(" {block_title} "))];
    title_spans.extend(title_count_spans(shown));
    let title = padded_line(title_spans);
    let title_width = title.width();
    app.layout().record_viewport.set(viewport);

    let border_style = border_color(
        app.view_state().focus == Focus::Answers,
        app.resize_active(DragMode::Vertical) || app.resize_active(DragMode::HorizUpper),
    );
    let table = Table::new(rows, widths)
        .header(
            Row::new(header).style(
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(pane_border_type(app.view_state().focus == Focus::Answers))
                .title(title)
                .border_style(border_style),
        )
        // The hex pane follows the record cursor whatever holds focus, so
        // the cursor row stays marked even when unfocused — dimmed to stay
        // distinct from the focused cursor.
        .row_highlight_style(if app.view_state().focus == Focus::Answers {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::DIM)
        });

    // Highlight the record-cursor row, if the cursor is on a record, so
    // the hex source stays identifiable whatever holds focus (unfocused
    // panes mark it dimmed via the highlight style above).
    // TXT child rows are display-only; questions live in their own pane.
    // In free-scroll mode the selection is withheld so ratatui (which
    // always snaps the viewport back to the selected row) does not undo
    // the manual offset; the cursor itself is untouched (hex pane follows).
    let selected_table_row = if app.selected_detail_entry().is_some()
        && app.view_state().detail_selected < raw_positions.len()
    {
        Some(raw_positions[app.view_state().detail_selected])
    } else {
        None
    };
    // Auto-fit the selected record's child extent into view on
    // cursor-follow frames, so an `Enter` expansion near the bottom of
    // the pane reveals its children instead of clipping them. Capped to
    // keep the parent visible: oversized expansions pin the parent to
    // the top and show the first viewport-full of children (page the
    // rest with Ctrl-j/k).
    // Both count lines, so wrapped findings (#410) fit as drawn.
    let mut offset = app.layout().detail_offset.get();
    if !app.view_state().detail_free_scroll {
        if let Some(selected) = selected_table_row {
            let record = app.view_state().detail_selected;
            let extent_end = raw_positions.get(record + 1).copied().unwrap_or(total_rows);
            // Rows above the first record (info lines, service and
            // host blocks) belong to its extent, so moving back to it
            // brings them into view again (#406).
            let extent_start = if record == 0 { 0 } else { selected };
            offset = fit_row_extent(
                offset,
                extent_start,
                selected,
                extent_end,
                viewport,
                &heights,
            );
        }
    } else {
        offset = offset.min(max_row_offset(viewport, &heights));
    }
    let mut tstate = TableState::default();
    // In free-scroll mode the selection is withheld so ratatui (which
    // always snaps the viewport back to the selected row) does not undo
    // the manual offset; otherwise the marker stays visible whatever
    // holds focus, so the hex source row is always identifiable.
    tstate.select(if app.view_state().detail_free_scroll {
        None
    } else {
        selected_table_row
    });
    *tstate.offset_mut() = offset;
    frame.render_stateful_widget(table, area, &mut tstate);
    app.layout().detail_offset.set(tstate.offset());
    draw_scroll_cues(
        frame,
        area,
        title_width,
        &heights,
        tstate.offset(),
        viewport,
        border_style,
    );
}

/// Viewport offset (a row) that keeps `selected` visible and pulls its
/// extent `[start, extent_end)` into view: the child rows below it first
/// (oversized child extents pin the parent to the top), then the
/// leading rows from `start` (`start < selected` only for the first
/// record) as far as they fit. The viewport counts lines and `heights`
/// holds each row's (wrapped findings span several, #410). Pure helper,
/// unit-tested in `ui.rs`.
pub(super) fn fit_row_extent(
    offset: usize,
    start: usize,
    selected: usize,
    extent_end: usize,
    viewport: usize,
    heights: &[u16],
) -> usize {
    if viewport == 0 || heights.is_empty() {
        return 0;
    }
    let max_offset = max_row_offset(viewport, heights);
    let mut fitted = offset.min(max_offset).min(selected);
    let showing_extent = first_row_showing(extent_end, viewport, heights);
    if lines_between(heights, fitted, extent_end) > viewport {
        fitted = showing_extent.min(selected);
    }
    if start < selected {
        // Topmost row the viewport can start at while the children
        // and the selected row still fit below it.
        let lowest = start.max(showing_extent).min(selected);
        fitted = fitted.min(lowest);
    }
    fitted.min(max_offset)
}

/// Lines rows `[from, to)` take.
fn lines_between(heights: &[u16], from: usize, to: usize) -> usize {
    let to = to.min(heights.len());
    heights[from.min(to)..to]
        .iter()
        .map(|h| usize::from(*h))
        .sum()
}

/// Lowest offset whose viewport still shows every row before `end` in
/// full (`end` itself when even that row alone is too tall).
fn first_row_showing(end: usize, viewport: usize, heights: &[u16]) -> usize {
    let mut start = end.min(heights.len());
    while start > 0 && lines_between(heights, start - 1, end) <= viewport {
        start -= 1;
    }
    start
}

/// Largest useful offset: past it the table's end leaves blank lines.
fn max_row_offset(viewport: usize, heights: &[u16]) -> usize {
    first_row_showing(heights.len(), viewport, heights).min(heights.len().saturating_sub(1))
}

/// Heat color for the TTL cell, aligned to RFC 6762 §5.2 cache
/// maintenance (`maintain_expiring` in `app.rs` fires at ~80/85/90/95% of
/// the TTL): yellow while inside the maintenance window (elapsed >= 80%,
/// a maintenance query is due or in flight), red past the final one
/// (elapsed >= 95%) or expired, `None` for a healthy record (keep the
/// row style). A goodbye (TTL 0) is a clean withdrawal, not a fault:
/// dark gray, distinct from both red and the gray of live rows.
pub(super) fn ttl_cell_color(rem: u32, ttl: u32) -> Option<Color> {
    if ttl == 0 {
        Some(Color::DarkGray)
    } else if (rem as u64) * 20 <= ttl as u64 {
        Some(Color::Red)
    } else if (rem as u64) * 5 <= ttl as u64 {
        Some(Color::Yellow)
    } else {
        None
    }
}

pub(super) fn detail_table_rows<'a>(
    app: &'a App,
    target: &'a crate::app::DetailTarget<'a>,
    layout: &[crate::app::AnswerLine],
    book: &AddressBook,
    own: &HashSet<String>,
    show_sect: bool,
    fit: &FindingFit,
) -> (Vec<Row<'a>>, Vec<usize>, Vec<u16>) {
    use crate::app::AnswerLine;
    let mut rows = Vec::new();
    // Drawn height of each row: findings wrap (#410), the rest is 1.
    let mut heights = Vec::new();
    // Columns: TYPE, TTL, FLUSH, [SECT,] SOURCE, RDATA.
    let columns: u16 = if show_sect { 6 } else { 5 };
    let source_col = usize::from(columns) - 2;

    let info_style = Style::default()
        .fg(Color::Green)
        .add_modifier(Modifier::ITALIC);
    let block_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD | Modifier::ITALIC);
    // TXT pair children show verbatim wire content, so they stay
    // upright: only the constructed header rows are italic.
    let pair_style = Style::default().fg(Color::Green);

    // Raw answers, deduped and sorted by type then TTL (ordering lives on
    // the target so the j/k cursor and hex lookup share it). The layout
    // places finding child rows (always shown) before TXT pair children
    // (`Enter` folds those); the cursor skips every child row.
    // raw_positions maps each raw record to its table row.
    let answers = app.detail_ordered_answers(target);
    let identity_count = crate::anomalies::identity_counts(layout.iter().filter_map(|l| match l {
        AnswerLine::Finding { anomaly, .. } => Some(&**anomaly),
        _ => None,
    }));
    let mut raw_positions = Vec::with_capacity(answers.len());
    // Worst finding per record and cell, in one pass: TTL kinds mark the
    // TTL cell, everything else the type cell. Gone rows carry no
    // findings in the layout, so they stay unmarked.
    let mut marks: Vec<(
        Option<crate::anomalies::Severity>,
        Option<crate::anomalies::Severity>,
    )> = vec![(None, None); answers.len()];
    for line in layout {
        if let AnswerLine::Finding {
            anomaly,
            record: Some(r),
        } = line
        {
            let Some(mark) = marks.get_mut(*r) else {
                continue;
            };
            let slot = if anomaly.kind.is_ttl() {
                &mut mark.0
            } else {
                &mut mark.1
            };
            if slot.is_none_or(|s| anomaly.severity.rank() > s.rank()) {
                *slot = Some(anomaly.severity);
            }
        }
    }
    for line in layout {
        match line {
            AnswerLine::Info { label, text, live } => {
                let mut cells: Vec<Cell> = (0..columns).map(|_| Cell::from("")).collect();
                cells[0] = Cell::from(*label);
                cells[source_col + 1] = Cell::from(text.clone());
                // A subtype no live PTR names any more reads like its
                // goodbye or expired row: kept, but dimmed.
                let style = if *live {
                    info_style
                } else {
                    info_style.fg(Color::DarkGray)
                };
                rows.push(Row::new(cells).style(style));
            }
            AnswerLine::Block(label) => rows.push(
                Row::new(vec![Cell::from(label.clone()).column_span(columns)]).style(block_style),
            ),
            AnswerLine::Finding { anomaly, record } => {
                let (row, height) = finding_row(
                    anomaly,
                    &identity_count,
                    book,
                    source_col,
                    source_col + 1,
                    record.is_some(),
                    fit,
                );
                // Every other row is one line tall.
                heights.resize(rows.len(), 1);
                heights.push(height);
                rows.push(row);
            }
            AnswerLine::TxtPair { pair, last, .. } => {
                // Children span the full row width so the pair text sits
                // next to the tree glyph instead of in RDATA.
                let branch = if *last { "  └─" } else { "  ├─" };
                rows.push(
                    Row::new(vec![Cell::from(Line::from(vec![
                        Span::raw(branch),
                        Span::raw(" "),
                        Span::raw(pair.clone()),
                    ]))
                    .column_span(columns)])
                    .style(pair_style),
                );
            }
            AnswerLine::Record(i) => {
                let rec = answers[*i];
                let (ttl_mark, type_mark) = marks[*i];
                let flush = if rec.flush_bit { "flush" } else { "" };
                let rem = rec.remaining_ttl();
                // Gone rows name how they went: a goodbye (TTL 0,
                // withdrawn) reads `bye`, a row its responder replaced
                // with a newer cache-flush record (RFC 6762 §10.2, #710)
                // `old`, one other hosts' queries found unanswered
                // (§10.5, #723) `poof`, an elapsed TTL `exp`.
                let now = std::time::Instant::now();
                let superseded = rec.is_superseded_at(now);
                let ttl_str = if rec.ttl == 0 {
                    "bye".into()
                } else if superseded {
                    "old".into()
                } else if rec.is_poof_flushed_at(now) {
                    "poof".into()
                } else if rem == 0 {
                    "exp".into()
                } else if rem >= 60 {
                    format!("{}m{:02}s", rem / 60, rem % 60)
                } else {
                    format!("{rem}s")
                };
                // Records announced by this host (source is a local
                // interface address) get the same-host color so own
                // publications stand out. Records never carry the `self`
                // sentinel: our sent copies are dropped by the listener.
                let style = source_style(false, app.is_local_record(rec));
                raw_positions.push(rows.len());
                // `old` is dimmed like `bye`: a clean update, not a fault.
                let ttl_color = if superseded {
                    Some(Color::DarkGray)
                } else {
                    ttl_cell_color(rem, rec.ttl)
                };
                let ttl_style = match ttl_color {
                    Some(color) => Style::default().fg(color),
                    None => Style::default(),
                };
                let type_label = if crate::app::App::is_expandable_txt(rec) {
                    if app.is_txt_expanded(rec) {
                        "▾ TXT"
                    } else {
                        "▸ TXT"
                    }
                } else {
                    rec.rtype_str.as_str()
                };
                let mut cells = vec![
                    marked_cell(type_label.to_string(), type_mark, Style::default()),
                    marked_cell(ttl_str, ttl_mark, ttl_style),
                    Cell::from(flush),
                ];
                if show_sect {
                    cells.push(Cell::from(rec.section.short_label()));
                }
                cells.push(Cell::from(record_source_label(rec, book, own)));
                // A row whose owner the header doesn't name leads its
                // RDATA with an owner tag and a dark grey ` › ` (#684).
                let rdata = crate::browse::display_rdata(rec.rtype, &rec.rdata);
                // No room for a tag (a cell of a few cells): RDATA alone,
                // rather than a separator filling the cell.
                let tag_w = owner_tag_width(fit.width(source_col + 1));
                cells.push(Cell::from(match target.owner_tag(rec) {
                    Some(tag) if tag_w > 0 => padded_line(vec![
                        Span::raw(head_fit(&tag, tag_w)),
                        Span::styled(" › ", Style::default().fg(Color::DarkGray)),
                        Span::raw(rdata),
                    ]),
                    _ => Line::from(rdata),
                }));
                rows.push(Row::new(cells).style(style));
            }
        }
    }

    heights.resize(rows.len(), 1);
    (rows, raw_positions, heights)
}
