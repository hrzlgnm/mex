// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The run loops' per-pass work and event dispatch; the loops
//! themselves only add terminal I/O, sleeping and drawing.

use super::*;
use crossterm::event::{KeyCode, KeyEventKind, KeyEventState, KeyModifiers};
use std::collections::VecDeque;

fn key(code: KeyCode, modifiers: KeyModifiers, kind: KeyEventKind) -> Event {
    Event::Key(KeyEvent {
        code,
        modifiers,
        kind,
        state: KeyEventState::empty(),
    })
}

fn press(code: KeyCode) -> Event {
    key(code, KeyModifiers::empty(), KeyEventKind::Press)
}

#[test]
fn tick_reports_whether_packets_arrived() {
    let mut app = App::new().unwrap();
    let (tx, rx) = mpsc::channel();
    app.rx = rx;
    assert!(!app.tick(), "nothing arrived");
    tx.send(event_for(&ptr_record(120))).unwrap();
    assert!(app.tick(), "a packet arrived");
    assert_eq!(app.packet_count, 1);
    assert!(!app.tick(), "and nothing since");
}

#[test]
fn only_key_presses_act() {
    let mut app = App::new().unwrap();
    for kind in [KeyEventKind::Release, KeyEventKind::Repeat] {
        let generation = app.state_gen;
        let action =
            app.handle_terminal_event(key(KeyCode::Char('q'), KeyModifiers::empty(), kind));
        assert_eq!(action, TerminalAction::Handled);
        assert!(app.running, "{kind:?} of q does not quit");
        assert_eq!(app.state_gen, generation, "{kind:?} changes nothing");
    }
    assert_eq!(
        app.handle_terminal_event(press(KeyCode::Char('q'))),
        TerminalAction::Handled
    );
    assert!(!app.running, "a q press quits");
}

#[cfg(unix)]
#[test]
fn ctrl_z_asks_the_loop_to_suspend_before_key_handling() {
    let mut app = App::new().unwrap();
    let generation = app.state_gen;
    let ctrl_z = key(
        KeyCode::Char('z'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
    );
    assert_eq!(app.handle_terminal_event(ctrl_z), TerminalAction::Suspend);
    assert_eq!(app.state_gen, generation, "not passed on as a key");
    assert!(app.running);
}

/// A drag interrupted by Ctrl+Z never sees its release: after `fg` the
/// drag must be gone, with no glow and the default pointer.
#[cfg(unix)]
#[test]
fn ctrl_z_mid_drag_drops_the_drag() {
    use crate::app::PointerShape;
    let mut app = two_group_app();
    render_to_buffer(&app, 100, 40);
    let (col, row) = seam_grab_cell(&app, DragMode::Vertical);
    app.handle_mouse(&mouse_down(col, row));
    assert_eq!(app.pointer_shape(), PointerShape::ColResize);
    let ctrl_z = key(
        KeyCode::Char('z'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
    );
    assert_eq!(app.handle_terminal_event(ctrl_z), TerminalAction::Suspend);
    assert_eq!(app.view_state.drag, DragMode::None);
    assert!(!app.resize_active(DragMode::Vertical));
    assert_eq!(app.pointer_shape(), PointerShape::Default);
    // A buttonless move after resume no longer resizes.
    let left_pct = app.view_state.left_pct;
    let moved = Event::Mouse(crossterm::event::MouseEvent {
        kind: crossterm::event::MouseEventKind::Moved,
        column: col + 10,
        row,
        modifiers: KeyModifiers::empty(),
    });
    app.handle_terminal_event(moved);
    assert_eq!(app.view_state.left_pct, left_pct);
}

/// Focus loss mid-drag (#693): the release may go to another window,
/// so the drag, its glow and its resize pointer end there.
#[test]
fn focus_lost_mid_drag_drops_the_drag() {
    use crate::app::PointerShape;
    let mut app = two_group_app();
    render_to_buffer(&app, 100, 40);
    for mode in [
        DragMode::Vertical,
        DragMode::HorizUpper,
        DragMode::HorizLower,
    ] {
        let (col, row) = seam_grab_cell(&app, mode);
        app.handle_mouse(&mouse_down(col, row));
        assert_ne!(app.pointer_shape(), PointerShape::Default, "{mode:?}");
        let generation = app.state_gen;
        assert_eq!(
            app.handle_terminal_event(Event::FocusLost),
            TerminalAction::Handled
        );
        assert_ne!(app.state_gen, generation, "{mode:?}: the glow goes");
        assert_eq!(app.view_state.drag, DragMode::None, "{mode:?}");
        assert!(!app.resize_active(mode), "{mode:?}");
        assert_eq!(app.pointer_shape(), PointerShape::Default, "{mode:?}");
        // A buttonless move after focus returns no longer resizes.
        let shares = (
            app.view_state.left_pct,
            app.view_state.answers_pct,
            app.view_state.questions_pct,
        );
        let (mcol, mrow) = match mode {
            DragMode::Vertical => (col + 10, row),
            _ => (col, row + 3),
        };
        app.handle_terminal_event(Event::FocusGained);
        app.handle_terminal_event(Event::Mouse(crossterm::event::MouseEvent {
            kind: crossterm::event::MouseEventKind::Moved,
            column: mcol,
            row: mrow,
            modifiers: KeyModifiers::empty(),
        }));
        assert_eq!(
            (
                app.view_state.left_pct,
                app.view_state.answers_pct,
                app.view_state.questions_pct,
            ),
            shares,
            "{mode:?}: no resize after focus loss"
        );
    }
}

/// Hover alone glows too: focus loss clears it, as the pointer may
/// come back anywhere.
#[test]
fn focus_lost_clears_a_seam_hover() {
    use crate::app::PointerShape;
    let mut app = two_group_app();
    render_to_buffer(&app, 100, 40);
    let (col, row) = seam_grab_cell(&app, DragMode::Vertical);
    app.handle_terminal_event(Event::Mouse(crossterm::event::MouseEvent {
        kind: crossterm::event::MouseEventKind::Moved,
        column: col,
        row,
        modifiers: KeyModifiers::empty(),
    }));
    assert_eq!(app.pointer_shape(), PointerShape::ColResize);
    app.handle_terminal_event(Event::FocusLost);
    assert_eq!(app.view_state.hover.get(), DragMode::None);
    assert_eq!(app.pointer_shape(), PointerShape::Default);
}

/// With no drag or hover, focus loss changes nothing shown.
#[test]
fn focus_lost_at_rest_changes_nothing() {
    let mut app = App::new().unwrap();
    let generation = app.state_gen;
    assert_eq!(
        app.handle_terminal_event(Event::FocusLost),
        TerminalAction::Handled
    );
    assert_eq!(app.state_gen, generation);
}

#[test]
fn mouse_and_resize_touch_the_view_other_events_do_not() {
    use crossterm::event::{MouseEvent, MouseEventKind};
    let mut app = App::new().unwrap();
    let mut generation = app.state_gen;
    let mouse = Event::Mouse(MouseEvent {
        kind: MouseEventKind::Moved,
        column: 0,
        row: 0,
        modifiers: KeyModifiers::empty(),
    });
    for event in [mouse, Event::Resize(80, 24)] {
        assert_eq!(app.handle_terminal_event(event), TerminalAction::Handled);
        assert_ne!(app.state_gen, generation, "touched");
        generation = app.state_gen;
    }
    assert_eq!(
        app.handle_terminal_event(Event::FocusGained),
        TerminalAction::Handled
    );
    assert_eq!(app.state_gen, generation, "focus changes nothing shown");
}

#[test]
fn redraw_waits_for_a_change_or_the_next_second() {
    let mut gate = RedrawGate::default();
    assert!(gate.due(0), "the first pass draws");
    gate.drawn(0);
    assert!(!gate.due(0), "idle within the same second");
    assert!(gate.due(1), "the clock ticked over");
    gate.drawn(1);
    gate.mark();
    assert!(gate.due(1), "something changed");
}

#[test]
fn headless_progress_once_per_ten_packets() {
    // The headless loop ticks every 50 ms: a count resting on a
    // multiple of ten logs once, and a batch jumping past one still
    // logs.
    let mut app = App::new().unwrap();
    let mut logged = 0;
    assert_eq!(app.headless_progress(&mut logged), None, "no packets yet");
    app.packet_count = 9;
    assert_eq!(app.headless_progress(&mut logged), None);
    app.packet_count = 10;
    assert_eq!(
        app.headless_progress(&mut logged).as_deref(),
        Some("mex: 10 packets, 0 services seen")
    );
    assert_eq!(app.headless_progress(&mut logged), None, "idle tick");
    app.packet_count = 19;
    assert_eq!(app.headless_progress(&mut logged), None);
    app.packet_count = 23;
    assert_eq!(
        app.headless_progress(&mut logged).as_deref(),
        Some("mex: 23 packets, 0 services seen"),
        "a batch jumped past 20"
    );
    assert_eq!(app.headless_progress(&mut logged), None);
}

#[test]
fn log_failures_show_in_the_status_line() {
    let mut app = App::new().unwrap();
    app.show_status("log file: disk full".to_string());
    assert_eq!(
        app.status_msg.as_ref().map(|(m, _)| m.as_str()),
        Some("log file: disk full")
    );
}

/// A scripted TUI loop environment: fake polls, events, draws, pointer
/// updates and suspend results, so loop tests need no terminal, TTY or
/// sleeping.
struct FakeTuiLoop {
    now: u64,
    polls: VecDeque<anyhow::Result<bool>>,
    events: VecDeque<anyhow::Result<Event>>,
    draw_results: VecDeque<anyhow::Result<()>>,
    draws: usize,
    terminal: ratatui::Terminal<ratatui::backend::TestBackend>,
    pointer_shapes: Vec<PointerShape>,
    #[cfg(unix)]
    suspends: VecDeque<anyhow::Result<bool>>,
    #[cfg(unix)]
    suspend_calls: usize,
}

impl FakeTuiLoop {
    fn new(now: u64) -> Self {
        Self {
            now,
            polls: VecDeque::new(),
            events: VecDeque::new(),
            draw_results: VecDeque::new(),
            draws: 0,
            terminal: ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap(),
            pointer_shapes: Vec::new(),
            #[cfg(unix)]
            suspends: VecDeque::new(),
            #[cfg(unix)]
            suspend_calls: 0,
        }
    }
}

impl TuiLoop for FakeTuiLoop {
    fn now_secs(&self) -> u64 {
        self.now
    }

    fn poll_event(&mut self, _timeout: Duration) -> anyhow::Result<bool> {
        self.polls.pop_front().unwrap_or(Ok(false))
    }

    fn read_event(&mut self) -> anyhow::Result<Event> {
        self.events
            .pop_front()
            .unwrap_or_else(|| Err(anyhow::anyhow!("no scripted event")))
    }

    fn draw(&mut self, app: &App, found: &[anomalies::Anomaly]) -> anyhow::Result<()> {
        self.draws += 1;
        self.terminal
            .draw(|f| crate::ui::draw_with_findings(f, app, found))?;
        self.draw_results.pop_front().unwrap_or(Ok(()))
    }

    fn sync_pointer(&mut self, shape: PointerShape) {
        self.pointer_shapes.push(shape);
    }

    #[cfg(unix)]
    fn suspend(&mut self) -> anyhow::Result<bool> {
        self.suspend_calls += 1;
        self.suspends.pop_front().unwrap_or(Ok(true))
    }
}

#[test]
fn tui_loop_ticks_and_draws_before_handling_quit() {
    let mut app = App::new().unwrap();
    let (tx, rx) = mpsc::channel();
    app.rx = rx;
    tx.send(event_for(&ptr_record(120))).unwrap();
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(press(KeyCode::Char('q'))));
    io.polls.push_back(Ok(false));

    app.run_tui_loop(&mut io).unwrap();

    assert_eq!(
        app.packet_count, 1,
        "the loop ticked and drained the packet"
    );
    assert_eq!(io.draws, 1);
    assert!(
        io.terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .any(|cell| cell.symbol() != " "),
        "the draw went through the test terminal backend"
    );
    assert_eq!(io.pointer_shapes.len(), 1);
    assert!(!app.running, "q quits");
}

#[test]
fn tui_loop_gates_redraws_until_something_changes() {
    let mut app = App::new().unwrap();
    let (_tx, rx) = mpsc::channel();
    app.rx = rx;
    let mut io = FakeTuiLoop::new(5);
    io.polls.push_back(Ok(false)); // idle pass, then quit on the next one
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(press(KeyCode::Char('q'))));
    io.polls.push_back(Ok(false));

    app.run_tui_loop(&mut io).unwrap();

    assert_eq!(io.draws, 1, "an idle pass in the same second draws nothing");
}

#[test]
fn tui_loop_filters_key_releases_and_marks_input_for_redraw() {
    let mut app = App::new().unwrap();
    let (_tx, rx) = mpsc::channel();
    app.rx = rx;
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(key(
        KeyCode::Char('q'),
        KeyModifiers::empty(),
        KeyEventKind::Release,
    )));
    io.polls.push_back(Ok(false));
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(press(KeyCode::Char('q'))));
    io.polls.push_back(Ok(false));

    app.run_tui_loop(&mut io).unwrap();

    assert_eq!(io.draws, 2, "input marks the next pass for redraw");
    assert!(!app.running, "only the press quits");
}

#[cfg(unix)]
#[test]
fn tui_loop_handles_suspend_requests_and_exit() {
    let ctrl_z = key(
        KeyCode::Char('z'),
        KeyModifiers::CONTROL,
        KeyEventKind::Press,
    );

    let mut app = App::new().unwrap();
    let (_tx, rx) = mpsc::channel();
    app.rx = rx;
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(ctrl_z.clone()));
    io.suspends.push_back(Ok(true));
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(press(KeyCode::Char('q'))));
    io.polls.push_back(Ok(false));
    app.run_tui_loop(&mut io).unwrap();
    assert_eq!(io.suspend_calls, 1);
    assert_eq!(io.draws, 2, "resume redraws immediately");
    assert!(!app.running);

    let mut app = App::new().unwrap();
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Ok(true));
    io.events.push_back(Ok(ctrl_z.clone()));
    io.suspends.push_back(Ok(false));
    app.run_tui_loop(&mut io).unwrap();
    assert_eq!(io.suspend_calls, 1);
    assert!(!app.running, "a lost terminal ends the loop");
}

#[test]
fn tui_loop_propagates_environment_errors() {
    let mut app = App::new().unwrap();
    let mut io = FakeTuiLoop::new(0);
    io.draw_results
        .push_back(Err(anyhow::anyhow!("draw failed")));
    let err = app.run_tui_loop(&mut io).unwrap_err();
    assert!(err.to_string().contains("draw failed"));

    let mut app = App::new().unwrap();
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Err(anyhow::anyhow!("poll failed")));
    let err = app.run_tui_loop(&mut io).unwrap_err();
    assert!(err.to_string().contains("poll failed"));

    let mut app = App::new().unwrap();
    let mut io = FakeTuiLoop::new(0);
    io.polls.push_back(Ok(true));
    io.events.push_back(Err(anyhow::anyhow!("read failed")));
    let err = app.run_tui_loop(&mut io).unwrap_err();
    assert!(err.to_string().contains("read failed"));

    #[cfg(unix)]
    {
        let ctrl_z = key(
            KeyCode::Char('z'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        );
        let mut app = App::new().unwrap();
        let mut io = FakeTuiLoop::new(0);
        io.polls.push_back(Ok(true));
        io.events.push_back(Ok(ctrl_z));
        io.suspends
            .push_back(Err(anyhow::anyhow!("suspend failed")));
        let err = app.run_tui_loop(&mut io).unwrap_err();
        assert!(err.to_string().contains("suspend failed"));
    }
}
