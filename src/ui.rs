// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use std::io;
use std::io::IsTerminal;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};

use crossterm::event::{
    DisableFocusChange, DisableMouseCapture, EnableFocusChange, EnableMouseCapture,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, HighlightSpacing, List, ListItem, ListState,
    Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

use crate::anomalies::Anomaly;
use crate::app::{App, DisplayItem, DragMode, Focus, PointerShape, SchedulerRow};
use crate::devices::{AddressBook, DeviceName};
use std::collections::HashSet;

mod address_book;
mod diagnostics;
mod help;
mod hex;
mod questions;
mod records;
mod scheduler;
mod services;
use address_book::*;
use diagnostics::*;
use help::*;
use hex::*;
use questions::*;
use records::*;
use scheduler::*;
use services::*;

pub type Terminal = ratatui::Terminal<CrosstermBackend<io::Stdout>>;

pub fn try_init() -> io::Result<Option<Terminal>> {
    if !io::stdin().is_terminal() {
        return Ok(None);
    }
    enable_raw_mode()?;
    // main restores only a terminal that came up: a later step failing
    // must not leave raw mode (or the alternate screen) behind, so undo
    // what was set before returning its error.
    enter_tui().map(Some).inspect_err(|_| {
        let _ = try_restore(true);
    })
}

/// The steps of `try_init` after raw mode.
fn enter_tui() -> io::Result<Terminal> {
    let mut stdout = io::stdout();
    // Focus reporting (#693): a drag ends on focus loss, since its
    // release may go to another window. Terminals without it ignore it.
    execute!(
        stdout,
        EnterAlternateScreen,
        EnableMouseCapture,
        EnableFocusChange
    )?;
    // An earlier mex killed while showing a resize pointer never reset
    // it, and the alternate screen may keep it: start from a known shape.
    // Best effort: the pointer is only a cue. A failed send leaves the
    // shape unknown, so the first frame sends the default again, and a
    // broken stdout fails that draw, which restores the terminal.
    let _ = POINTER.init(&mut stdout);
    let backend = CrosstermBackend::new(stdout);
    Terminal::new(backend)
}

pub fn try_restore(initialized: bool) -> io::Result<()> {
    if !initialized {
        return Ok(());
    }
    // Hand the shell back its default pointer first: a resize pointer
    // sent over a seam would outlive mex otherwise. Every step runs even
    // when an earlier one failed, so one failure can't leave raw mode or
    // the alternate screen behind; the first error is returned after.
    let pointer = POINTER.reset(&mut io::stdout());
    let raw = disable_raw_mode();
    let modes = execute!(io::stdout(), DisableFocusChange, DisableMouseCapture);
    let screen = execute!(io::stdout(), LeaveAlternateScreen);
    pointer.and(raw).and(modes).and(screen)
}

/// OSC 22 pointer-shape request (#691), with names from the standard
/// set kitty's pointer-shape spec requires of every conforming terminal
/// (`ew-resize`/`ns-resize`; CSS's `col-resize`/`row-resize` are not in
/// it). Terminals without OSC 22 ignore the sequence; the seam glow
/// stays the cue there.
fn pointer_escape(shape: PointerShape) -> &'static [u8] {
    match shape {
        PointerShape::Default => b"\x1b]22;default\x1b\\",
        PointerShape::ColResize => b"\x1b]22;ew-resize\x1b\\",
        PointerShape::RowResize => b"\x1b]22;ns-resize\x1b\\",
    }
}

/// The pointer shape last sent to the terminal, so the escape goes out
/// only when the wanted shape changes, never per frame or per motion.
pub(crate) struct PointerTracker {
    sent: AtomicU8,
}

/// `PointerTracker::sent` after a failed send: matches no shape.
const UNKNOWN: u8 = u8::MAX;

impl PointerTracker {
    pub(crate) const fn new() -> Self {
        Self {
            sent: AtomicU8::new(PointerShape::Default as u8),
        }
    }

    fn sent(&self) -> u8 {
        self.sent.load(Ordering::Relaxed)
    }

    /// Ask for `shape` if it differs from the last one sent.
    pub(crate) fn sync(&self, out: &mut impl Write, shape: PointerShape) -> io::Result<()> {
        if self.sent() == shape as u8 {
            return Ok(());
        }
        // Bytes may reach the terminal even when the write or flush
        // reports failure, so a failure leaves the shown shape unknown:
        // the next sync, and the reset on exit, always send again.
        let sent = out
            .write_all(pointer_escape(shape))
            .and_then(|()| out.flush());
        let now = if sent.is_ok() { shape as u8 } else { UNKNOWN };
        self.sent.store(now, Ordering::Relaxed);
        sent
    }

    /// Send the default pointer whatever was sent before, when entering
    /// the terminal (start, resume): a shape left by a process that
    /// never reset it would otherwise stay until the first change.
    pub(crate) fn init(&self, out: &mut impl Write) -> io::Result<()> {
        self.sent.store(UNKNOWN, Ordering::Relaxed);
        self.sync(out, PointerShape::Default)
    }

    /// Back to the default pointer, when leaving the terminal (quit,
    /// error exit, suspend). Writes only if a resize pointer was sent,
    /// or a send failed so the shown shape is unknown.
    pub(crate) fn reset(&self, out: &mut impl Write) -> io::Result<()> {
        self.sync(out, PointerShape::Default)
    }
}

/// The live terminal's pointer tracker: restore and suspend reset it
/// without the run loop handing it over.
static POINTER: PointerTracker = PointerTracker::new();

/// Show the app's wanted pointer shape on the live terminal, after a
/// frame was drawn.
pub fn sync_pointer(term: &mut Terminal, shape: PointerShape) -> io::Result<()> {
    POINTER.sync(term.backend_mut(), shape)
}

/// kill target for suspend: suspend_pid() applied to the live ids.
#[cfg(unix)]
fn suspend_target() -> nix::unistd::Pid {
    use nix::unistd::{getpgrp, getsid};
    suspend_pid(getpgrp(), getsid(None).ok())
}

/// Decide the kill target from the own process group and session id. A
/// negative pid addresses a group for kill(2): stopping the whole job
/// also suspends wrappers such as `sh -c 'mex; ...'`, so the shell gets
/// its prompt back and `fg` resumes everything. No job-control separation
/// (our group is the session leader's own group) means the interactive
/// shell shares it: stopping the group would freeze the shell with nobody
/// left to `fg`, so stop just ourselves instead (as does an unknown
/// session, where safety wins over wrapper answers).
#[cfg(unix)]
fn suspend_pid(group: nix::unistd::Pid, session: Option<nix::unistd::Pid>) -> nix::unistd::Pid {
    use nix::unistd::Pid;
    match session {
        Some(sid) if group != sid => Pid::from_raw(-group.as_raw()),
        _ => Pid::this(),
    }
}

/// Restore the terminal, stop the foreground job and re-enter the TUI on
/// resume. Returns None when the terminal is gone.
#[cfg(unix)]
fn reenter_after_suspend() -> io::Result<Option<Terminal>> {
    try_restore(true)?;
    // Stop the whole foreground job (see suspend_target), not just
    // ourselves. Use SIGSTOP, which cannot be caught, ignored, or blocked.
    let stopped = nix::sys::signal::kill(suspend_target(), nix::sys::signal::Signal::SIGSTOP);
    // Execution resumes here after `fg` (or immediately if SIGSTOP failed).
    if let Err(e) = stopped {
        eprintln!("mex: failed to suspend: {e}");
    }
    try_init()
}

/// Leave the terminal, suspend the process, and re-enter on resume:
/// Ctrl+Z arrives as a key event (raw mode disables ISIG), so the event
/// loop calls this instead of relying on SIGTSTP. Returns false when the
/// terminal is gone and the app should exit instead. Unix only.
#[cfg(unix)]
pub fn suspend(term: &mut Terminal) -> io::Result<bool> {
    // The draw loop hides the cursor and never shows it (mex sets no cursor
    // position), so reveal it explicitly: the surviving shell needs a cursor
    // while we're stopped. Ratatui hides it again on the next draw, and its
    // Drop handler stays consistent via the tracked flag.
    let _ = term.show_cursor();
    let Some(restored) = reenter_after_suspend()? else {
        return Ok(false);
    };
    *term = restored;
    // Ratatui diffs frames: clear so the resumed screen repaints fully.
    term.clear()?;
    Ok(true)
}

/// One frame from a given finding set: `App::prepare_draw` runs the
/// analyzer once per frame and shares the result with every pane that
/// marks findings (tests inject crafted findings).
pub(crate) fn draw_with_findings(frame: &mut Frame, app: &App, found: &[Anomaly]) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0)])
        .split(frame.area());

    draw_body(frame, chunks[1], app, found);
    // Overlays centre in the body, never over the header: its status and
    // `[?] help` stay readable behind any of them (#606).
    if app.view_state().show_diagnostics {
        draw_diagnostics_overlay(frame, app, chunks[1], found);
    }
    // Mutually exclusive with the diagnostics overlay: each owns all
    // input while open (#548).
    if app.view_state().show_scheduler {
        draw_scheduler_overlay(frame, app, chunks[1]);
    }
    // The third mechanism overlay (#575), mutually exclusive with both:
    // what a source address means, beside what arrived and what is asked.
    if app.view_state().show_address_book {
        draw_address_book_overlay(frame, app, chunks[1]);
    }
    // The key reference (#606), the fourth overlay, exclusive with all.
    if app.view_state().show_help {
        draw_help_overlay(frame, app, chunks[1]);
    }
    // After the body and overlays: building their lists notes the tier
    // the header marks (#678).
    draw_header(frame, chunks[0], app);
    if let Some(text) = app.status_popup() {
        draw_status_popup(frame, text);
    }
}

/// The header's uptime (`HH:MM:SS`, hours unbounded), pinned by test:
/// the header is externally visible, so the shape must not drift.
fn fmt_uptime(secs: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// The fewest cells the header's filter query keeps before the status
/// counters make way for it.
const MIN_FILTER_ROOM: usize = 8;

fn draw_header(frame: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let uptime_str = fmt_uptime(app.start_time().elapsed().as_secs());

    // Status plus two hints (#606): how to quit and where every other
    // key is explained. The help overlay lists the rest, so nothing here
    // depends on focus, mode or an open overlay.
    let hints = ["[q] quit", "[?] help"];
    let counters = format!(
        "│ {} pkts │ {} svcs │ uptime {}{}",
        app.packet_count(),
        app.services().len(),
        uptime_str,
        if app.is_passive() { " │ passive" } else { "" },
    );
    // The quick filter (#618) goes last, set off in its own colors so it
    // can't be missed: black on yellow while it edits (with a cursor
    // mark), bold yellow once applied. It comes first for room, then the
    // counters, then the hints: each of those goes whole when it would
    // leave the query fewer than a few cells. A query wider than what's
    // left keeps its end, where the typing happens, behind a leading `…`.
    let query = app.active_filter().text();
    let editing = app.filter_editing();
    let shown = editing || !query.is_empty();
    let cursor = if editing { "▏" } else { "" };
    let sep = " │ ";
    // One border cell each side: what the line can actually show.
    let avail = area.width.saturating_sub(2) as usize;
    let mut left = avail.saturating_sub(name_width(" mex "));
    // A query that fell back to gap matching (#678) says so, dimmed after
    // it; kept whole like the cursor, so only the query's start gives way.
    // A header too narrow for it beside `/ ` and one cell of query (the
    // strict `>`) drops it whole rather than clip it.
    let mark = " (loose)";
    let mark = if shown
        && app.active_filter_tier() == crate::app::MatchTier::Loose
        && left > name_width(sep) + name_width("/ ") + name_width(cursor) + name_width(mark)
    {
        mark
    } else {
        ""
    };
    let fixed = name_width(cursor) + name_width(mark);
    let need = MIN_FILTER_ROOM.min(name_width(query).max(1));
    // A header too narrow for `filter: ` and a few cells of query says
    // `/ ` instead, the key that opens it.
    let label = if left >= name_width(sep) + name_width("filter: ") + fixed + need {
        "filter: "
    } else {
        "/ "
    };
    let need = if shown {
        left = left.saturating_sub(name_width(sep) + name_width(label) + fixed);
        need
    } else {
        0
    };
    let status = if left >= name_width(&counters) + need {
        counters
    } else {
        String::new()
    };
    left -= name_width(&status);
    // The paragraph does not wrap, so on a narrow terminal a hint that
    // does not fit is dropped whole: one clipped mid-word reads as a
    // broken key.
    let mut hint_text = String::new();
    for hint in hints {
        let next = format!(" {hint}");
        let width = name_width(&next);
        if width + need > left {
            break;
        }
        left -= width;
        hint_text.push_str(&next);
    }
    let mut spans = vec![
        Span::styled(
            " mex ",
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Cyan),
        ),
        // No double gap after ` mex ` when the counters made way.
        Span::raw(if status.is_empty() {
            hint_text.trim_start().to_string()
        } else {
            status + &hint_text
        }),
    ];
    if shown {
        let style = if editing {
            Style::default().fg(Color::Black).bg(Color::Yellow)
        } else {
            Style::default().fg(Color::Yellow)
        }
        .add_modifier(Modifier::BOLD);
        spans.push(Span::raw(sep));
        spans.push(Span::styled(
            format!("{label}{}{cursor}", tail_fit(query, left)),
            style,
        ));
        if !mark.is_empty() {
            spans.push(Span::styled(
                mark,
                Style::default().add_modifier(Modifier::DIM),
            ));
        }
    }
    let line = Line::from(spans);

    let header = Paragraph::new(line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Gray)),
    );
    frame.render_widget(header, area);
}

fn draw_body(frame: &mut Frame, area: ratatui::layout::Rect, app: &App, found: &[Anomaly]) {
    app.layout().body_rect.set(area);
    // No gutter: the abutting pane borders are the drag handles, so no
    // space is lost to divider widgets.
    let left = app.view_state().left_pct.clamp(15, 80);
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(left), Constraint::Min(0)])
        .split(area);

    app.layout().left_rect.set(chunks[0]);
    app.layout().right_rect.set(chunks[1]);
    draw_service_list(frame, chunks[0], app, found);
    draw_detail_panel(frame, chunks[1], app, found);
}

/// Centered popup rect covering `pct_x`/`pct_y` percent of `area`.
fn centered_rect(pct_x: u16, pct_y: u16, area: Rect) -> Rect {
    let popup_w = area.width.saturating_mul(pct_x) / 100;
    let popup_h = area.height.saturating_mul(pct_y) / 100;
    let w = if area.width <= 20 {
        area.width.max(1)
    } else {
        popup_w.clamp(20, area.width).max(1)
    };
    let h = if area.height <= 10 {
        area.height.max(1)
    } else {
        popup_h.clamp(10, area.height).max(1)
    };
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect {
        x,
        y,
        width: w,
        height: h,
    }
}

/// Clamp a scroll offset to the valid range. Pure helper, unit-tested.
fn clamp_scroll(offset: usize, total: usize, viewport: usize) -> usize {
    if viewport == 0 || total <= viewport {
        return 0;
    }
    offset.min(total - viewport)
}

/// Display-cell width of a name: the cells the renderer lays it out in,
/// cluster by cluster, so a wide UTF-8 name pans to its end and a cut
/// fits what is drawn. ratatui counts a halfwidth (han)dakuten (U+FF9E,
/// U+FF9F) as a cell of its own, which `unicode-width` gives none. Shared
/// by the overlays that pan cells and the header's filter tail.
fn name_width(name: &str) -> usize {
    use ratatui::buffer::CellWidth;
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::UnicodeWidthStr;
    name.graphemes(true)
        .map(|g| {
            // A single byte is ASCII: `cell_width` rejects control
            // characters there, `unicode-width` measures them as before.
            if g.len() == 1 {
                g.width()
            } else {
                usize::from(g.cell_width())
            }
        })
        .sum()
}

/// `text` when it fits `width` display cells, else its longest tail of
/// whole grapheme clusters that fits behind a leading `…`: a cluster that
/// doesn't fit (a ZWJ emoji, a flag, a letter with its marks) stays out
/// whole.
fn tail_fit(text: &str, width: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    if name_width(text) <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut room = width - 1;
    let mut start = text.len();
    for (i, g) in text.grapheme_indices(true).rev() {
        let w = name_width(g);
        if w > room {
            break;
        }
        room -= w;
        start = i;
    }
    format!("…{}", &text[start..])
}

/// `text` when it fits `width` display cells, else its longest head of
/// whole grapheme clusters that fits before a trailing `…`: the mirror
/// of [`tail_fit`], for names whose leading labels tell them apart.
pub(super) fn head_fit(text: &str, width: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    if name_width(text) <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut room = width - 1;
    let mut end = 0;
    for (i, g) in text.grapheme_indices(true) {
        let w = name_width(g);
        if w > room {
            break;
        }
        room -= w;
        end = i + g.len();
    }
    format!("{}…", &text[..end])
}

/// How far a cell can pan: the fewest grapheme clusters `shift_str` must
/// skip for the rest to fit `width` display cells, keeping the last one
/// in view. Cells and clusters differ (a wide character takes two cells,
/// a stray zero-width one none), so the skip is measured on what remains.
fn pan_of(text: &str, width: u16) -> usize {
    use unicode_segmentation::UnicodeSegmentation;
    let last = text.graphemes(true).count().saturating_sub(1);
    text.grapheme_indices(true)
        .position(|(at, _)| name_width(&text[at..]) <= width as usize)
        .unwrap_or(last)
        .min(last)
}

/// `s` with its first `skip` grapheme clusters skipped, for horizontal
/// panning: a pan never opens on a bare combining mark, half a flag or
/// the tail of a ZWJ emoji. The table truncates the tail to the visible
/// width itself.
fn shift_str(s: &str, skip: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    match s.grapheme_indices(true).nth(skip) {
        Some((at, _)) => s[at..].to_string(),
        None => String::new(),
    }
}

/// A panned overlay cell: `text` shifted by the overlay's `hscroll`
/// grapheme clusters, but no further than its own pan limit at `width`
/// display cells, so a short cell stops with its end in view while longer
/// ones pan on. Every overlay that pans draws its cells through this.
fn pan_cell(text: &str, hscroll: usize, width: u16) -> String {
    shift_str(text, hscroll.min(pan_of(text, width)))
}

/// Severity color shared by markers, badges and finding rows.
fn severity_color(s: crate::anomalies::Severity) -> Color {
    match s {
        crate::anomalies::Severity::Error => Color::Red,
        crate::anomalies::Severity::Warning => Color::Yellow,
        crate::anomalies::Severity::Info => Color::Blue,
    }
}

/// Count and worst severity of a finding set, `None` when empty.
fn worst_of<'a>(
    findings: impl IntoIterator<Item = &'a Anomaly>,
) -> Option<(usize, crate::anomalies::Severity)> {
    findings.into_iter().fold(None, |acc, a| match acc {
        None => Some((1, a.severity)),
        Some((n, s)) if a.severity.rank() > s.rank() => Some((n + 1, a.severity)),
        Some((n, s)) => Some((n + 1, s)),
    })
}

/// Level icon span, severity-colored.
fn level_icon(s: crate::anomalies::Severity) -> Span<'static> {
    Span::styled(
        App::anomaly_level_icon(s).to_string(),
        Style::default().fg(severity_color(s)),
    )
}

/// ` [<worst icon> N]` Hosts-pane badge (#248), nothing for no findings.
fn badge_spans(count: Option<&(usize, crate::anomalies::Severity)>) -> Vec<Span<'static>> {
    match count {
        Some(&(n, s)) if n > 0 => vec![Span::raw(" ["), level_icon(s), Span::raw(format!(" {n}]"))],
        _ => Vec::new(),
    }
}

/// An overlay's empty-list row: `idle` when nothing is there yet, `No
/// matches` when the overlay's quick filter (#618) left nothing.
fn empty_text(app: &App, idle: &'static str) -> &'static str {
    if app.active_filter().is_empty() {
        idle
    } else {
        "No matches"
    }
}

/// Rows past the end of the viewport (#695): every row from `offset`
/// on that doesn't fit whole in `viewport` lines. Rows count once
/// whatever their height (wrapped findings span several lines).
fn rows_below(heights: &[u16], offset: usize, viewport: usize) -> usize {
    let mut used = 0;
    let mut shown = 0;
    for height in heights.iter().skip(offset) {
        used += usize::from(*height);
        if used > viewport {
            break;
        }
        shown += 1;
    }
    heights.len().saturating_sub(offset).saturating_sub(shown)
}

/// Scroll cues on a detail pane's borders (#695), right-aligned:
/// `↑ N more` on the top border while N rows are above the viewport
/// (`offset`, in rows), `↓ N more` on the bottom border while N rows
/// are below it. Drawn after the table, over its border, in `style`.
/// The pane's title (`title_width` columns, left-aligned) wins: a top
/// cue that would touch it is left out, as is a cue wider than the
/// border between the corners.
fn draw_scroll_cues(
    frame: &mut Frame,
    area: Rect,
    title_width: usize,
    heights: &[u16],
    offset: usize,
    viewport: usize,
    style: Style,
) {
    // Under two lines the top and bottom border are one line, with no
    // room for rows: two cues would land on top of each other.
    if area.height < 2 {
        return;
    }
    let between = usize::from(area.width.saturating_sub(2));
    let cue = |text: String, room: usize| {
        let line = Line::from(text).right_aligned();
        (line.width() <= room).then_some(line)
    };
    // A table with no room for rows keeps whatever offset it had, even
    // past a list that has since shrunk: count only rows that exist.
    let above = offset.min(heights.len());
    let below = rows_below(heights, offset, viewport);
    let mut cues = Block::default().title_style(style);
    if above > 0 {
        // One column of border between the title and the cue.
        let room = between.saturating_sub(title_width + 1);
        if let Some(line) = cue(format!(" ↑ {above} more "), room) {
            cues = cues.title_top(line);
        }
    }
    if below > 0 {
        if let Some(line) = cue(format!(" ↓ {below} more "), between) {
            cues = cues.title_bottom(line);
        }
    }
    // Inside the corners: the cues sit on the border lines between them.
    let between = Rect {
        x: area.x.saturating_add(1),
        width: area.width.saturating_sub(2),
        ..area
    };
    frame.render_widget(cues, between);
}

/// ` · <worst icon> N` pane-title suffix for the findings a pane shows.
fn title_count_spans(count: Option<(usize, crate::anomalies::Severity)>) -> Vec<Span<'static>> {
    match count {
        Some((n, s)) => vec![Span::raw("· "), level_icon(s), Span::raw(format!(" {n} "))],
        None => Vec::new(),
    }
}

/// Data cell of a finding child row:
/// `<kind>[ <scope>]: <message> (<rfc>[, <requirement>])`.
fn finding_text(
    a: &Anomaly,
    identity_count: &std::collections::HashMap<(String, u16), usize>,
) -> Line<'static> {
    let scope = crate::anomalies::visible_scope(a, identity_count);
    let head = if scope.is_empty() {
        a.kind.as_str().to_string()
    } else {
        format!("{} {scope}", a.kind.as_str())
    };
    Line::from(vec![
        Span::styled(
            format!("{head}: {}", a.message),
            Style::default().fg(Color::White),
        ),
        Span::styled(
            if a.requirement.is_empty() {
                format!(" ({})", a.rfc)
            } else {
                format!(" ({}, {})", a.rfc, a.requirement)
            },
            Style::default().fg(Color::Gray),
        ),
    ])
}

/// Where finding rows of one table may draw: the table's columns as
/// laid out (x and width inside the borders) and the most lines a
/// single finding may take (the viewport height).
pub(super) struct FindingFit {
    cols: Vec<Rect>,
    max_lines: usize,
}

impl FindingFit {
    /// Columns of a bordered table drawn in `area` with `widths`, laid
    /// out the way ratatui's `Table` does (start flex, one-cell
    /// spacing, no highlight symbol).
    pub(super) fn new(area: Rect, widths: &[Constraint], max_lines: usize) -> Self {
        let inner = Rect::new(0, 0, area.width.saturating_sub(2), 1);
        let cols = Layout::horizontal(widths.iter().copied())
            .flex(ratatui::layout::Flex::Start)
            .spacing(1)
            .split(inner)
            .to_vec();
        Self { cols, max_lines }
    }

    /// Cells column `col` is drawn wide.
    pub(super) fn width(&self, col: usize) -> usize {
        self.span(col, col)
    }

    /// Cells from the start of column `from` to the end of column `to`.
    fn span(&self, from: usize, to: usize) -> usize {
        self.cols
            .get(from)
            .zip(self.cols.get(to))
            .map_or(0, |(a, b)| b.right().saturating_sub(a.x) as usize)
    }

    /// Cells from the start of column `from` to the start of column `to`.
    fn offset(&self, from: usize, to: usize) -> usize {
        self.cols
            .get(from)
            .zip(self.cols.get(to))
            .map_or(0, |(a, b)| b.x.saturating_sub(a.x) as usize)
    }
}

/// One grapheme with its style: the unit ratatui draws, so wrapping
/// measures and breaks exactly where rendering does.
type Glyph<'a> = (&'a str, Style);

/// The styled graphemes of `spans`, in order.
fn glyphs<'a>(spans: &'a [Span<'a>]) -> impl Iterator<Item = Glyph<'a>> {
    spans
        .iter()
        .flat_map(|s| s.styled_graphemes(Style::default()))
        .map(|g| (g.symbol, g.style))
}

/// Display width of one grapheme in terminal cells, as ratatui draws it.
fn glyph_width(g: &str) -> usize {
    name_width(g)
}

/// The longest head of `spans` that fits `room` cells, whole graphemes
/// only.
fn head_glyphs<'a>(spans: &'a [Span<'a>], room: usize) -> Vec<Glyph<'a>> {
    let mut used = 0;
    glyphs(spans)
        .take_while(|(g, _)| {
            used += glyph_width(g);
            used <= room
        })
        .collect()
}

/// Word-wrap styled spans to `first` cells on the first line and `rest`
/// on the others (#410, #697): breaks at spaces (runs of spaces
/// collapse, none starts a line), breaks words wider than the line
/// between graphemes, and keeps every grapheme's style. Text that fits
/// the first line keeps its spaces. Control characters, never drawn, are
/// left out. At least one line.
fn wrap_spans(spans: &[Span<'_>], first: usize, rest: usize) -> Vec<Line<'static>> {
    /// A word's graphemes, each with its style.
    type Word<'a> = Vec<Glyph<'a>>;
    let (first, rest) = (first.max(1), rest.max(1));
    // Text that fits keeps its spaces as they are.
    if glyphs(spans).map(|(g, _)| glyph_width(g)).sum::<usize>() <= first {
        return vec![styled_line(glyphs(spans).collect())];
    }
    // Words, each with the style of the space before it.
    let mut words: Vec<(Option<Style>, Word)> = Vec::new();
    let mut sep = None;
    let mut word: Word = Vec::new();
    for (g, style) in glyphs(spans) {
        if g == " " {
            if !word.is_empty() {
                words.push((sep.take(), std::mem::take(&mut word)));
            }
            sep.get_or_insert(style);
        } else {
            word.push((g, style));
        }
    }
    if !word.is_empty() {
        words.push((sep.take(), word));
    }

    let mut lines: Vec<Word> = Vec::new();
    let mut cur: Word = Vec::new();
    let mut used = 0;
    let mut width = first;
    for (sep, word) in words {
        let w: usize = word.iter().map(|(g, _)| glyph_width(g)).sum();
        if !cur.is_empty() {
            if used + 1 + w <= width {
                cur.push((" ", sep.unwrap_or_default()));
                cur.extend(word);
                used += 1 + w;
                continue;
            }
            lines.push(std::mem::take(&mut cur));
            used = 0;
            width = rest;
        }
        for (g, style) in word {
            let gw = glyph_width(g);
            if used > 0 && used + gw > width {
                lines.push(std::mem::take(&mut cur));
                used = 0;
                width = rest;
            }
            cur.push((g, style));
            used += gw;
        }
    }
    // The last line: never empty unless there were no words at all.
    lines.push(cur);
    lines.into_iter().map(styled_line).collect()
}

/// One line from styled graphemes, runs of one style merged into a span.
fn styled_line(glyphs: Vec<Glyph<'_>>) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut run_style: Option<Style> = None;
    for (g, style) in glyphs {
        match run_style {
            Some(s) if s != style => spans.push(Span::styled(std::mem::take(&mut run), s)),
            _ => {}
        }
        run_style = Some(style);
        run.push_str(g);
    }
    if let Some(style) = run_style {
        spans.push(Span::styled(run, style));
    }
    Line::from(spans)
}

/// `spans` as a line that draws each one whole and measures as wide as
/// it draws (#702). `Span::width`, which places the next span and sizes a
/// title, leaves out sound marks ([`name_width`]): spaces after a span
/// make up for its marks, and whatever follows covers the rest.
fn padded_line(mut spans: Vec<Span<'_>>) -> Line<'_> {
    for span in &mut spans {
        let missing = name_width(&span.content).saturating_sub(span.width());
        if missing > 0 {
            span.content.to_mut().push_str(&" ".repeat(missing));
        }
    }
    Line::from(spans)
}

/// The finding text wrapped to `first` cells on the first line and `rest`
/// on the others, at most `max_lines` lines; a cut finding ends in `…` so
/// the clip shows.
fn finding_lines(
    a: &Anomaly,
    identity_count: &std::collections::HashMap<(String, u16), usize>,
    first: usize,
    rest: usize,
    max_lines: usize,
) -> Vec<Line<'static>> {
    let text = finding_text(a, identity_count);
    let mut lines = wrap_spans(&text.spans, first, rest);
    let max_lines = max_lines.max(1);
    if lines.len() > max_lines {
        lines.truncate(max_lines);
        // Keep the whole graphemes that leave a cell for `…`.
        let last = lines.pop().unwrap_or_default();
        let style = glyphs(&last.spans)
            .last()
            .map(|(_, s)| s)
            .unwrap_or_default();
        let width = if lines.is_empty() { first } else { rest };
        let mut kept = head_glyphs(&last.spans, width.max(1) - 1);
        kept.push(("…", style));
        let cut = styled_line(kept);
        lines.push(cut);
    }
    lines
}

/// Child row for one finding, wrapped to the width it spans (#410): from
/// the second column to the end. A finding with no parent row above it
/// puts its icon in the type column and indents its first line (#697):
/// the announcer in the source column, the text in the data column; the
/// other lines use the whole span. Returns the row and its height.
fn finding_row(
    a: &Anomaly,
    identity_count: &std::collections::HashMap<(String, u16), usize>,
    book: &AddressBook,
    source_col: usize,
    data_col: usize,
    under_parent: bool,
    fit: &FindingFit,
) -> (Row<'static>, u16) {
    let (type_cell, lead, text_col) = if under_parent {
        // Under its record or question (#266): the parent row already
        // shows the source and carries the severity mark.
        (Cell::from(""), Vec::new(), 1)
    } else {
        let type_cell = Cell::from(Line::from(vec![Span::raw("  "), level_icon(a.severity)]));
        let mut lead = vec![Span::raw(" ".repeat(fit.offset(1, source_col)))];
        let text_col = match a.source.as_deref() {
            // No parent row names the responder here (`service` / `host`
            // blocks, `(unattributed)`): name it, device included (#246).
            Some(src) => {
                let source = [Span::raw(named(src.to_string(), book.resolve_label(src)))];
                // Cut at the column's edge, as its own cell would be.
                let source = styled_line(head_glyphs(&source, fit.width(source_col)));
                let source = source.to_string();
                let pad = fit
                    .offset(source_col, data_col)
                    .saturating_sub(name_width(&source));
                lead.push(Span::styled(source, Style::default().fg(Color::Gray)));
                lead.push(Span::raw(" ".repeat(pad)));
                data_col
            }
            // Unsourced findings (e.g. `conflicting-answers`, whose
            // message names every responder) start in the empty source
            // column.
            None => source_col,
        };
        (type_cell, lead, text_col)
    };
    let mut lines = finding_lines(
        a,
        identity_count,
        fit.span(text_col, data_col),
        fit.span(1, data_col),
        fit.max_lines,
    );
    if let Some(first) = lines.first_mut() {
        first.spans.splice(0..0, lead);
    }
    let lines: Vec<Line> = lines.into_iter().map(|l| padded_line(l.spans)).collect();
    let height = lines.len() as u16;
    let body = Cell::from(ratatui::text::Text::from(lines)).column_span(data_col as u16);
    (Row::new(vec![type_cell, body]).height(height), height)
}

/// `label (Name)`, or the label alone when no device is named (#246).
fn named(label: String, device: Option<DeviceName>) -> String {
    match device {
        Some(d) => format!("{label} ({})", d.display()),
        None => label,
    }
}

/// Source cell of a record row: the device name only when it is not the
/// displayed service's own host, so proxies and foreign responders stand
/// out while ordinary rows stay uncluttered.
fn record_source_label(
    rec: &crate::browse::RawRecord,
    book: &AddressBook,
    own: &HashSet<String>,
) -> String {
    let device = book
        .resolve(rec.source.ip(), &rec.iface, rec.ifindex)
        .filter(|d| !own.contains(&d.host_id()));
    named(source_label(rec), device)
}

/// A cell's text with the worst finding's icon appended, if any.
fn marked_cell(
    text: String,
    mark: Option<crate::anomalies::Severity>,
    style: Style,
) -> Cell<'static> {
    match mark {
        Some(s) => Cell::from(Line::from(vec![
            Span::styled(text, style),
            Span::raw(" "),
            level_icon(s),
        ])),
        None => Cell::from(Span::styled(text, style)),
    }
}

/// Transient confirmation popup (state dump result): centered, 3 rows,
/// auto-expires after 3s and dismissed by any key (see `App::status_popup`).
fn draw_status_popup(frame: &mut Frame, text: String) {
    let area = frame.area();
    let width = (text.len() + 6)
        .min(area.width.saturating_sub(4) as usize)
        .max(1) as u16;
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(3) / 2,
        width,
        height: 3.min(area.height).max(1),
    };
    frame.render_widget(Clear, popup);
    let para = Paragraph::new(text)
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        );
    frame.render_widget(para, popup);
}

fn draw_detail_panel(frame: &mut Frame, area: ratatui::layout::Rect, app: &App, found: &[Anomaly]) {
    // Right side: Answers table (with its findings inline) on top, its
    // questions below with their own captions (age, not TTL), hex dump of
    // the selected entry at the bottom. The abutting pane borders are the
    // drag handles.
    let answers = app.view_state().answers_pct.clamp(10, 70);
    let questions = app
        .view_state()
        .questions_pct
        .clamp(10, 70)
        .min(90u16.saturating_sub(answers));
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(answers),
            Constraint::Percentage(questions),
            Constraint::Min(0),
        ])
        .split(area);

    app.layout().answers_rect.set(panes[0]);
    app.layout().questions_rect.set(panes[1]);
    app.layout().hex_rect.set(panes[2]);
    draw_records_tab(frame, panes[0], app, found);
    draw_questions_tab(frame, panes[1], app, found);
    draw_hex_tab(frame, panes[2], app);
}

/// Focused panes get heavy box-drawing borders so the active pane stands out
/// at a glance; unfocused panes keep the light default. The border still
/// occupies a single cell, so no layout space is lost to the emphasis.
fn pane_border_type(focused: bool) -> BorderType {
    if focused {
        BorderType::Thick
    } else {
        BorderType::Plain
    }
}

/// Border color: resize hover/drag wins (subtle cyan seam) over focus white.
fn border_color(focused: bool, resizing: bool) -> Style {
    Style::default().fg(if resizing {
        Color::Cyan
    } else if focused {
        Color::White
    } else {
        Color::Gray
    })
}

/// Source cell for the Records table (`RawRecord::source_label`).
fn source_label(rec: &crate::browse::RawRecord) -> String {
    rec.source_label()
}

/// Row style by provenance: our own sends (`self`) stand apart from other
/// queriers on this host, and both from foreign traffic. `self` dominates
/// by design, even though `SELF_SOURCE` is a sentinel that never matches a
/// real address today.
fn source_style(is_self: bool, is_local: bool) -> Style {
    if is_self {
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD)
    } else if is_local {
        Style::default().fg(Color::Magenta)
    } else {
        Style::default().fg(Color::Gray)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browse::rtype;
    use std::time::Instant;

    #[test]
    fn pointer_escapes_are_osc_22_standard_names() {
        assert_eq!(
            pointer_escape(PointerShape::Default),
            b"\x1b]22;default\x1b\\"
        );
        assert_eq!(
            pointer_escape(PointerShape::ColResize),
            b"\x1b]22;ew-resize\x1b\\"
        );
        assert_eq!(
            pointer_escape(PointerShape::RowResize),
            b"\x1b]22;ns-resize\x1b\\"
        );
    }

    #[test]
    fn pointer_tracker_writes_only_on_change() {
        let tracker = PointerTracker::new();
        let mut out = Vec::new();
        // Starts at the default: a session that never hovers a seam
        // sends nothing.
        tracker.sync(&mut out, PointerShape::Default).unwrap();
        assert!(out.is_empty());
        tracker.sync(&mut out, PointerShape::ColResize).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::ColResize));
        out.clear();
        // Repeats (every frame of a hover or drag) write nothing.
        tracker.sync(&mut out, PointerShape::ColResize).unwrap();
        assert!(out.is_empty());
        tracker.sync(&mut out, PointerShape::RowResize).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::RowResize));
        out.clear();
        tracker.sync(&mut out, PointerShape::Default).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
    }

    #[test]
    fn pointer_reset_writes_only_after_a_resize_pointer() {
        let tracker = PointerTracker::new();
        let mut out = Vec::new();
        tracker.reset(&mut out).unwrap();
        assert!(out.is_empty(), "nothing sent, nothing to undo");
        tracker.sync(&mut out, PointerShape::RowResize).unwrap();
        out.clear();
        tracker.reset(&mut out).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
        out.clear();
        // After a reset (suspend), the next wanted shape is sent again.
        tracker.reset(&mut out).unwrap();
        assert!(out.is_empty());
        tracker.sync(&mut out, PointerShape::RowResize).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::RowResize));
    }

    /// A failed write or flush never counts as shown, so the next frame
    /// retries instead of believing the shape is on screen.
    #[test]
    fn pointer_tracker_keeps_its_state_on_a_failed_write() {
        struct Broken {
            fail_write: bool,
        }
        impl Write for Broken {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail_write {
                    return Err(io::Error::other("gone"));
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("gone"))
            }
        }
        let tracker = PointerTracker::new();
        for fail_write in [true, false] {
            let mut broken = Broken { fail_write };
            assert!(tracker.sync(&mut broken, PointerShape::ColResize).is_err());
        }
        let mut out = Vec::new();
        tracker.sync(&mut out, PointerShape::ColResize).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::ColResize));
    }

    /// A flush that fails after the write may still have shown the
    /// resize pointer: the reset on exit must send the default anyway.
    #[test]
    fn pointer_reset_after_a_failed_send_always_writes() {
        struct FlushFails;
        impl Write for FlushFails {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("gone"))
            }
        }
        let tracker = PointerTracker::new();
        assert!(tracker
            .sync(&mut FlushFails, PointerShape::RowResize)
            .is_err());
        let mut out = Vec::new();
        tracker.reset(&mut out).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
    }

    #[test]
    fn pointer_init_always_writes_the_default() {
        let tracker = PointerTracker::new();
        let mut out = Vec::new();
        tracker.init(&mut out).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
        out.clear();
        // Again right after (resume): still sent, since the terminal may
        // show anything by then.
        tracker.init(&mut out).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
        out.clear();
        // Known from then on: a default sync writes nothing.
        tracker.sync(&mut out, PointerShape::Default).unwrap();
        assert!(out.is_empty());
    }

    /// `try_init` ignores a failed init: the first frame's default sync
    /// must then send again.
    #[test]
    fn pointer_init_failure_is_retried_by_the_next_sync() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("gone"))
            }
        }
        let tracker = PointerTracker::new();
        assert!(tracker.init(&mut Gone).is_err());
        let mut out = Vec::new();
        tracker.sync(&mut out, PointerShape::Default).unwrap();
        assert_eq!(out, pointer_escape(PointerShape::Default));
    }

    #[test]
    fn head_fit_keeps_the_start_before_an_ellipsis() {
        assert_eq!(head_fit("nas web", 10), "nas web");
        assert_eq!(head_fit("nas web", 4), "nas…");
        // A wide character that doesn't fit whole stays out.
        assert_eq!(head_fit("漢ab", 2), "…");
        // No room at all: nothing, not even the ellipsis.
        assert_eq!(head_fit("nas web", 0), "");
    }

    #[test]
    fn tail_fit_keeps_the_end_behind_an_ellipsis() {
        assert_eq!(tail_fit("nas web", 10), "nas web");
        assert_eq!(tail_fit("nas web", 4), "…web");
        // A wide character that doesn't fit whole stays out.
        assert_eq!(tail_fit("ab漢", 2), "…");
        // No room at all: nothing, not even the ellipsis.
        assert_eq!(tail_fit("nas", 0), "");
        assert_eq!(tail_fit("", 0), "");
        // A combining mark never outlives its cut base letter.
        assert_eq!(tail_fit("xe\u{301}abc", 4), "…abc");
        assert_eq!(tail_fit("yxe\u{301}abc", 5), "…e\u{301}abc");
    }

    #[test]
    fn tail_fit_keeps_a_zwj_sequence_whole_or_drops_it() {
        // 👩‍💻: 👩 ZWJ 💻, two cells. Room for exactly it: kept whole.
        let coder = "\u{1f469}\u{200d}\u{1f4bb}";
        assert_eq!(tail_fit(&format!("ab{coder}"), 3), format!("…{coder}"));
        // 👨‍👩‍👧 behind one cell too few: dropped whole, never a lone 👧.
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(tail_fit(&format!("abc{family}x"), 3), "…x");
    }

    #[test]
    fn tail_fit_counts_a_halfwidth_sound_mark_as_drawn() {
        // ratatui lays ｶﾞ out in three cells: the two `unicode-width`
        // gives the cluster, plus one for U+FF9E. Behind 👩‍💻 it no longer
        // fits five.
        let text = "xx\u{ff76}\u{ff9e}\u{1f469}\u{200d}\u{1f4bb}";
        assert_eq!(name_width(text), 7);
        assert_eq!(tail_fit(text, 5), "…\u{1f469}\u{200d}\u{1f4bb}");
        assert_eq!(
            tail_fit(text, 6),
            "…\u{ff76}\u{ff9e}\u{1f469}\u{200d}\u{1f4bb}"
        );
    }

    #[test]
    fn tail_fit_never_splits_a_flag_or_a_variation_sequence() {
        // 🇩🇪 is two regional indicators, one flag of two cells.
        let de = "\u{1f1e9}\u{1f1ea}";
        assert_eq!(tail_fit(&format!("ab{de}"), 2), "…");
        assert_eq!(tail_fit(&format!("ab{de}"), 3), format!("…{de}"));
        // ❤️ (U+2764 U+FE0F) is drawn two cells wide: no half of it fits one.
        assert_eq!(tail_fit("ab\u{2764}\u{fe0f}", 2), "…");
        assert_eq!(tail_fit("ab\u{2764}\u{fe0f}", 3), "…\u{2764}\u{fe0f}");
    }

    #[test]
    fn fmt_uptime_pins_the_header_format() {
        assert_eq!(fmt_uptime(0), "00:00:00");
        assert_eq!(fmt_uptime(3661), "01:01:01");
        // Hours run past a day rather than roll into days.
        assert_eq!(fmt_uptime(90061), "25:01:01");
    }

    fn test_record(iface: &str) -> crate::browse::RawRecord {
        crate::browse::RawRecord {
            name: "_http._tcp.local.".to_string(),
            owner_labels: vec![b"_http".to_vec(), b"_tcp".to_vec(), b"local".to_vec()],
            ptr_target_labels: Some(vec![
                b"Test".to_vec(),
                b"_http".to_vec(),
                b"_tcp".to_vec(),
                b"local".to_vec(),
            ]),
            rtype: rtype::PTR,
            rtype_str: "PTR".to_string(),
            flush_bit: false,
            qu: false,
            invalid_utf8: false,
            ttl: 120,
            rdata: "Test._http._tcp.local.".to_string(),
            wire: Vec::new(),
            source: "192.168.1.5:5353".parse().unwrap(),
            iface: iface.to_string(),
            ifindex: 0,
            dst_is_multicast: true,
            section: crate::browse::RecordSection::Answer,
            received_at: Instant::now(),
            trigger: None,
            rdata_digest: None,
            topology_flushed_at: None,
            cache_flushed_at: None,
            poof_flushed_at: None,
        }
    }

    #[test]
    fn source_label_shows_interface_when_known() {
        assert_eq!(source_label(&test_record("br0")), "192.168.1.5:5353@br0");
        assert_eq!(source_label(&test_record("")), "192.168.1.5:5353");
    }

    #[test]
    fn source_label_uses_zone_notation_only_for_v6_link_local() {
        let mut rec = test_record("eth0");
        rec.source = "[fe80::1]:5353".parse().unwrap();
        assert_eq!(source_label(&rec), "[fe80::1]:5353%eth0");
        rec.source = "[2001:db8::1]:5353".parse().unwrap();
        assert_eq!(source_label(&rec), "[2001:db8::1]:5353@eth0");
    }

    #[test]
    fn source_label_omits_interface_when_zone_present() {
        let mut rec = test_record("eth0");
        rec.source = "[fe80::1%2]:5353".parse().unwrap();
        assert_eq!(source_label(&rec), "[fe80::1%2]:5353");
    }

    #[test]
    fn source_style_separates_self_from_same_host() {
        let self_style = Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD);
        assert_eq!(source_style(true, false), self_style);

        let same_host = Style::default().fg(Color::Magenta);
        assert_eq!(source_style(false, true), same_host);

        // `self` is the dominant provenance even if a caller ever passes a
        // local address alongside it.
        assert_eq!(source_style(true, true), self_style);

        assert_eq!(source_style(false, false), Style::default().fg(Color::Gray));
    }

    #[test]
    fn question_source_label_marks_self() {
        assert_eq!(
            question_source_label(&crate::app::SELF_SOURCE, &AddressBook::new(HashSet::new())),
            "self"
        );
        let addr: SocketAddr = "192.168.1.5:5353".parse().unwrap();
        assert_eq!(
            question_source_label(&addr, &AddressBook::new(HashSet::new())),
            "192.168.1.5:5353"
        );
        // Ephemeral source ports (§5.1) mark one-shot resolvers; other
        // ports render bare.
        let stub: SocketAddr = "192.168.1.5:45678".parse().unwrap();
        assert_eq!(
            question_source_label(&stub, &AddressBook::new(HashSet::new())),
            "192.168.1.5:45678 (one-shot)"
        );
        let dns: SocketAddr = "192.168.1.5:53".parse().unwrap();
        assert_eq!(
            question_source_label(&dns, &AddressBook::new(HashSet::new())),
            "192.168.1.5:53"
        );
    }

    #[cfg(unix)]
    #[test]
    fn suspend_targets_foreground_process_group_not_just_self() {
        use nix::unistd::Pid;
        assert_eq!(
            suspend_pid(Pid::from_raw(100), Some(Pid::from_raw(50))),
            Pid::from_raw(-100)
        );
    }

    #[cfg(unix)]
    #[test]
    fn suspend_falls_back_to_self_in_session_leaders_group() {
        use nix::unistd::Pid;
        // No job-control separation: the interactive shell shares our
        // group, so stopping it would freeze the shell. Unknown session:
        // same safe fallback.
        assert_eq!(
            suspend_pid(Pid::from_raw(50), Some(Pid::from_raw(50))),
            Pid::this()
        );
        assert_eq!(suspend_pid(Pid::from_raw(100), None), Pid::this());
    }

    #[test]
    fn ttl_cell_color_marks_expiry_fraction() {
        // Aligned to §5.2 cache maintenance: yellow inside the
        // 80-95% maintenance window, red past the final ~95% query.
        // Expired without a goodbye stays red: the responder went silent.
        assert_eq!(ttl_cell_color(0, 120), Some(Color::Red));
        // A goodbye (TTL 0) is a clean withdrawal, dimmed rather than red.
        assert_eq!(ttl_cell_color(0, 0), Some(Color::DarkGray));
        assert_eq!(ttl_cell_color(10, 0), Some(Color::DarkGray));
        // ttl=120: yellow at rem <= 24 (elapsed >= 80%), red at rem <= 6.
        assert_eq!(ttl_cell_color(25, 120), None);
        assert_eq!(ttl_cell_color(24, 120), Some(Color::Yellow));
        assert_eq!(ttl_cell_color(23, 120), Some(Color::Yellow));
        assert_eq!(ttl_cell_color(7, 120), Some(Color::Yellow));
        assert_eq!(ttl_cell_color(6, 120), Some(Color::Red));
        assert_eq!(ttl_cell_color(60, 120), None);
        assert_eq!(ttl_cell_color(120, 120), None);
        // Clock skew (remaining beyond original) counts as healthy.
        assert_eq!(ttl_cell_color(200, 120), None);
    }

    #[test]
    fn fit_row_extent_pulls_children_into_view() {
        let one = [1; 20];
        // Parent at 8 with 3 children (extent end 12), viewport 10: the
        // old offset 0 clips the children, so scroll to 2.
        assert_eq!(fit_row_extent(0, 8, 8, 12, 10, &one), 2);
        // Already visible: offset untouched.
        assert_eq!(fit_row_extent(2, 8, 8, 12, 10, &one), 2);
        // No children (extent is the row itself): no scroll.
        assert_eq!(fit_row_extent(0, 3, 3, 4, 10, &one), 0);
    }

    #[test]
    fn fit_row_extent_pins_oversized_expansion_to_parent() {
        // 10 children in a viewport of 5: cannot fit, so pin the parent
        // (row 8) to the top; the rest pages via Ctrl-j/k.
        assert_eq!(fit_row_extent(0, 8, 8, 19, 5, &[1; 30]), 8);
    }

    /// Plain text of each line.
    fn texts(lines: &[Line<'_>]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn wrap_spans_breaks_at_spaces_and_fits_exactly() {
        let spans = [Span::raw("ab cd  ef")];
        assert_eq!(texts(&wrap_spans(&spans, 5, 5)), ["ab cd", "ef"]);
        assert_eq!(texts(&wrap_spans(&spans, 4, 4)), ["ab", "cd", "ef"]);
        // Fitting text is left alone, double space included.
        assert_eq!(texts(&wrap_spans(&spans, 20, 20)), ["ab cd  ef"]);
        assert_eq!(texts(&wrap_spans(&spans, 9, 9)), ["ab cd  ef"]);
        assert_eq!(texts(&wrap_spans(&[], 5, 5)), [""]);
        // Trailing spaces end no line; only spaces wrap to one empty line.
        assert_eq!(
            texts(&wrap_spans(&[Span::raw("ab cd  ")], 3, 3)),
            ["ab", "cd"]
        );
        assert_eq!(texts(&wrap_spans(&[Span::raw("      ")], 3, 3)), [""]);
    }

    #[test]
    fn wrap_spans_breaks_long_words_and_survives_tiny_widths() {
        let spans = [Span::raw("abcdefg h")];
        assert_eq!(texts(&wrap_spans(&spans, 3, 3)), ["abc", "def", "g h"]);
        assert_eq!(texts(&wrap_spans(&spans, 0, 0)).len(), 8);
        assert_eq!(texts(&wrap_spans(&spans, 1, 1)).len(), 8);
    }

    #[test]
    fn wrap_spans_gives_the_first_line_its_own_width() {
        let spans = [Span::raw("ab cd ef gh")];
        assert_eq!(texts(&wrap_spans(&spans, 2, 8)), ["ab", "cd ef gh"]);
        assert_eq!(texts(&wrap_spans(&spans, 5, 8)), ["ab cd", "ef gh"]);
        // It would fit the other lines, not the first: still wrapped.
        assert_eq!(texts(&wrap_spans(&spans, 5, 20)), ["ab cd", "ef gh"]);
        // A word wider than the first line fills it, then the next.
        assert_eq!(
            texts(&wrap_spans(&[Span::raw("abcdefghi j")], 3, 8)),
            ["abc", "defghi j"]
        );
    }

    #[test]
    fn wrap_spans_measures_wide_chars_by_cells() {
        // `日` takes two cells: three fit in six, not in five.
        let spans = [Span::raw("日日日")];
        assert_eq!(texts(&wrap_spans(&spans, 6, 6)), ["日日日"]);
        assert_eq!(texts(&wrap_spans(&spans, 5, 5)), ["日日", "日"]);
    }

    #[test]
    fn wrap_spans_measures_and_keeps_whole_graphemes() {
        // `❤️` is `❤` plus a variation selector: two cells as drawn,
        // though its chars measure one. `b` must move to the next line.
        let lines = wrap_spans(&[Span::raw("a❤️b")], 3, 3);
        assert_eq!(texts(&lines), ["a❤️", "b"]);
        assert!(lines.iter().all(|l| l.width() <= 3));
        // A ZWJ family is one grapheme: never split.
        let family = "👩\u{200d}👩\u{200d}👧";
        let lines = wrap_spans(&[Span::raw(format!("ab{family}"))], 3, 3);
        assert_eq!(texts(&lines), ["ab".to_string(), family.to_string()]);
    }

    #[test]
    fn wrap_spans_keeps_styles_across_breaks() {
        let white = Style::default().fg(Color::White);
        let gray = Style::default().fg(Color::Gray);
        let spans = [
            Span::styled("kind: msg", white),
            Span::styled(" (RFC 1)", gray),
        ];
        let lines = wrap_spans(&spans, 9, 9);
        assert_eq!(texts(&lines), ["kind: msg", "(RFC 1)"]);
        assert_eq!(lines[0].spans, [Span::styled("kind: msg", white)]);
        assert_eq!(lines[1].spans, [Span::styled("(RFC 1)", gray)]);
        // On one line the separator keeps the suffix's style.
        let one = wrap_spans(&spans, 40, 40);
        assert_eq!(
            one[0].spans,
            [
                Span::styled("kind: msg", white),
                Span::styled(" (RFC 1)", gray)
            ]
        );
    }

    #[test]
    fn fit_row_extent_counts_wrapped_rows_in_lines() {
        // Parent at 5 with one 4-line finding (#410), viewport 8: rows
        // 0..=4 plus 5 lines of extent need 10, so scroll by 2 rows.
        let mut heights = [1; 10];
        heights[6] = 4;
        assert_eq!(fit_row_extent(0, 5, 5, 7, 8, &heights), 2);
        // Exactly fits from row 3: lines 3..7 are 2 + 1 + 4 = 7 ≤ 8.
        assert_eq!(fit_row_extent(3, 5, 5, 7, 8, &heights), 3);
        // Taller than the viewport: pin the parent.
        heights[6] = 9;
        assert_eq!(fit_row_extent(0, 5, 5, 7, 8, &heights), 5);
        // The bottom never scrolls past the last row's end: rows 4..10
        // take 1+1+4+1+1+1 = 9 > 8, so the lowest offset is 5.
        heights[6] = 4;
        assert_eq!(fit_row_extent(9, 9, 9, 10, 8, &heights), 5);
    }

    #[test]
    fn fit_row_extent_reveals_leading_rows_of_the_first_record() {
        // First record at row 4 under four header rows, scrolled to the
        // bottom (offset 20): all of [0, 5) fits, so show from row 0.
        assert_eq!(fit_row_extent(20, 0, 4, 5, 10, &[1; 30]), 0);
        // Its two children (extent end 7) fit with the headers too.
        assert_eq!(fit_row_extent(20, 0, 4, 7, 10, &[1; 30]), 0);
    }

    #[test]
    fn fit_row_extent_keeps_the_first_record_when_headers_overflow() {
        // Six header rows over a viewport of 3: scroll up only as far as
        // keeps the record (row 6) on the last visible row.
        assert_eq!(fit_row_extent(20, 0, 6, 7, 3, &[1; 30]), 4);
        // Children that need the room still win over the headers.
        assert_eq!(fit_row_extent(20, 0, 6, 9, 3, &[1; 30]), 6);
    }

    #[test]
    fn centered_rect_covers_most_of_area() {
        let area = Rect::new(0, 0, 100, 40);
        let popup = centered_rect(80, 85, area);
        assert_eq!((popup.width, popup.height), (80, 34));
        assert_eq!((popup.x, popup.y), (10, 3));
    }

    #[test]
    fn centered_rect_clamps_to_tiny_terminals() {
        let area = Rect::new(0, 0, 10, 6);
        let popup = centered_rect(80, 85, area);
        assert!(popup.width <= area.width);
        assert!(popup.height <= area.height);
        assert!(popup.width >= 1 && popup.height >= 1);
    }

    #[test]
    fn clamp_scroll_pins_to_valid_range() {
        assert_eq!(clamp_scroll(0, 50, 10), 0);
        assert_eq!(clamp_scroll(5, 50, 10), 5);
        assert_eq!(clamp_scroll(100, 50, 10), 40);
        assert_eq!(clamp_scroll(7, 5, 10), 0);
        assert_eq!(clamp_scroll(3, 50, 0), 0);
    }

    #[test]
    fn focused_pane_gets_thick_border() {
        assert_eq!(pane_border_type(true), BorderType::Thick);
        assert_eq!(pane_border_type(false), BorderType::Plain);
    }

    #[test]
    fn pan_of_measures_what_remains() {
        // ASCII: the overflow, keeping the last character in view.
        assert_eq!(pan_of("hello", 3), 2);
        assert_eq!(pan_of("hello", 5), 0);
        assert_eq!(pan_of("hello", 0), 4);
        // Combining marks take no cell: twenty `é`s spelled `e` + U+0301
        // and `.local` are 26 cells but 46 characters; the pan skips
        // until the rest fits, so `cal` comes into view.
        let name = "e\u{0301}".repeat(20) + ".local";
        let pan = pan_of(&name, 20);
        let rest = shift_str(&name, pan);
        assert!(
            name_width(&rest) <= 20 && rest.ends_with(".local"),
            "{rest}"
        );
        assert!(name_width(&shift_str(&name, pan - 1)) > 20);
        // A wide character takes two cells: one skip frees both.
        assert_eq!(pan_of("日本語", 4), 1);
    }

    #[test]
    fn the_pan_steps_by_whole_clusters() {
        // A pan never opens on a bare mark, half a flag or a ZWJ tail.
        assert_eq!(shift_str("e\u{301}x", 1), "x");
        assert_eq!(shift_str("\u{1f1e9}\u{1f1ea}ab", 1), "ab");
        assert_eq!(shift_str("\u{1f469}\u{200d}\u{1f4bb}ab", 1), "ab");
        assert_eq!(shift_str("e\u{301}x", 2), "");
        assert_eq!(shift_str("e\u{301}x", 9), "");
        assert_eq!(shift_str("", 0), "");
        assert_eq!(shift_str("", 3), "");
        assert_eq!(pan_of("", 0), 0);
        assert_eq!(pan_of("", 5), 0);
        // Three `é`s spelled `e` + U+0301, then `x`: four cells; two
        // clusters skipped leave the last two in view.
        let name = "e\u{301}".repeat(3) + "x";
        assert_eq!(pan_of(&name, 2), 2);
        assert_eq!(shift_str(&name, 2), "e\u{301}x");
        // Nothing fits one cell: the limit still shows the last cluster
        // whole, the two-cell emoji, not its tail.
        let coder = "ab\u{1f469}\u{200d}\u{1f4bb}";
        assert_eq!(pan_of(coder, 1), 2);
        assert_eq!(shift_str(coder, 2), "\u{1f469}\u{200d}\u{1f4bb}");
    }

    #[test]
    fn a_panned_cell_stops_at_its_own_end() {
        // Fits: never moves, at any offset.
        assert_eq!(pan_cell("abc", 0, 5), "abc");
        assert_eq!(pan_cell("abc", 7, 5), "abc");
        // Longer: pans by the offset up to its own limit, then holds there.
        assert_eq!(pan_cell("abcdefgh", 0, 5), "abcdefgh");
        assert_eq!(pan_cell("abcdefgh", 2, 5), "cdefgh");
        assert_eq!(pan_cell("abcdefgh", 3, 5), "defgh");
        assert_eq!(pan_cell("abcdefgh", 4, 5), "defgh");
        assert_eq!(pan_cell("abcdefgh", 1000, 5), "defgh");
        // Whole clusters: the limit keeps the two-cell 👩‍💻 whole in view.
        let coder = "ab\u{1f469}\u{200d}\u{1f4bb}";
        assert_eq!(pan_cell(coder, 1, 2), "b\u{1f469}\u{200d}\u{1f4bb}");
        assert_eq!(pan_cell(coder, 9, 2), "\u{1f469}\u{200d}\u{1f4bb}");
        assert_eq!(pan_cell(coder, 9, 1), "\u{1f469}\u{200d}\u{1f4bb}");
        // No room: the last cluster; no text: nothing.
        assert_eq!(pan_cell("hello", 9, 0), "o");
        assert_eq!(pan_cell("", 0, 0), "");
        assert_eq!(pan_cell("", 9, 5), "");
    }

    #[test]
    fn shift_str_pans_by_clusters() {
        assert_eq!(shift_str("hello", 0), "hello");
        assert_eq!(shift_str("hello", 2), "llo");
        assert_eq!(shift_str("hello", 5), "");
        assert_eq!(shift_str("hello", 99), "");
        // Level icons are single chars, not bytes: skipping one reveals
        // the text behind the icon.
        assert_eq!(
            shift_str("\u{f057} missing-addr", 0),
            "\u{f057} missing-addr"
        );
        assert_eq!(shift_str("\u{f057} missing-addr", 1), " missing-addr");
        assert_eq!(shift_str("\u{f057} missing-addr", 2), "missing-addr");
    }
}
