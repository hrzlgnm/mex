// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The mouse pointer shape over pane seams (#691): a resize pointer
//! wherever the seam glows, the default everywhere else.

use super::*;

fn mouse_moved(column: u16, row: u16) -> crossterm::event::MouseEvent {
    use crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};
    MouseEvent {
        kind: MouseEventKind::Moved,
        column,
        row,
        modifiers: KeyModifiers::empty(),
    }
}

/// A laid-out app with all three seams on screen.
fn laid_out_app() -> App {
    let mut app = two_group_app();
    app.view_state.left_pct = 33;
    app.view_state.answers_pct = 30;
    app.view_state.questions_pct = 25;
    render_to_buffer(&app, 100, 40);
    app
}

/// Both abutting border cells of each seam, with the shape they show.
fn seam_cells(app: &App) -> Vec<((u16, u16), PointerShape)> {
    let left = app.layout.left_rect.get();
    let right = app.layout.right_rect.get();
    let answers = app.layout.answers_rect.get();
    let questions = app.layout.questions_rect.get();
    let hex = app.layout.hex_rect.get();
    let row = left.y + 5;
    let col = answers.x + 5;
    vec![
        ((left.x + left.width - 1, row), PointerShape::ColResize),
        ((right.x, row), PointerShape::ColResize),
        (
            (col, answers.y + answers.height - 1),
            PointerShape::RowResize,
        ),
        ((col, questions.y), PointerShape::RowResize),
        (
            (col, questions.y + questions.height - 1),
            PointerShape::RowResize,
        ),
        ((col, hex.y), PointerShape::RowResize),
    ]
}

/// Whether the shape and the seam glow say the same thing.
fn assert_agrees_with_glow(app: &App, context: &str) {
    let glowing: Vec<DragMode> = [
        DragMode::Vertical,
        DragMode::HorizUpper,
        DragMode::HorizLower,
    ]
    .into_iter()
    .filter(|mode| app.resize_active(*mode))
    .collect();
    let expected = match glowing.first() {
        None => PointerShape::Default,
        Some(DragMode::Vertical) => PointerShape::ColResize,
        Some(_) => PointerShape::RowResize,
    };
    assert_eq!(app.pointer_shape(), expected, "{context}: glow {glowing:?}");
}

#[test]
fn hovering_each_seam_cell_shows_its_resize_pointer() {
    let mut app = laid_out_app();
    assert_eq!(app.pointer_shape(), PointerShape::Default);
    let off = (2, app.layout.left_rect.get().y + 1);
    for ((col, row), shape) in seam_cells(&app) {
        app.handle_mouse(&mouse_moved(col, row));
        assert_eq!(app.pointer_shape(), shape, "hover at {col},{row}");
        assert_agrees_with_glow(&app, "hover");
        app.handle_mouse(&mouse_moved(off.0, off.1));
        assert_eq!(
            app.pointer_shape(),
            PointerShape::Default,
            "moving off {col},{row} must restore the default pointer"
        );
    }
}

#[test]
fn drag_keeps_the_resize_pointer_until_release() {
    for mode in [
        DragMode::Vertical,
        DragMode::HorizUpper,
        DragMode::HorizLower,
    ] {
        let mut app = laid_out_app();
        let shape = if mode == DragMode::Vertical {
            PointerShape::ColResize
        } else {
            PointerShape::RowResize
        };
        let (col, row) = seam_grab_cell(&app, mode);
        app.handle_mouse(&mouse_down(col, row));
        assert_eq!(app.pointer_shape(), shape, "{mode:?}: press");
        // The pointer runs far ahead of the seam: the drag still owns it.
        let (dcol, drow) = match mode {
            DragMode::Vertical => (col + 20, row),
            _ => (col, row + 6),
        };
        app.handle_mouse(&mouse_drag(dcol, drow));
        assert_eq!(app.pointer_shape(), shape, "{mode:?}: drag");
        assert_agrees_with_glow(&app, "drag");
        render_to_buffer(&app, 100, 40);
        // Release away from every seam: back to the default.
        app.handle_mouse(&mouse_up(2, app.layout.left_rect.get().y + 1));
        assert_eq!(
            app.pointer_shape(),
            PointerShape::Default,
            "{mode:?}: release off a seam"
        );
        // Release on a seam keeps the resize pointer, as the glow stays.
        let (col, row) = seam_grab_cell(&app, mode);
        app.handle_mouse(&mouse_down(col, row));
        app.handle_mouse(&mouse_up(col, row));
        assert_eq!(app.pointer_shape(), shape, "{mode:?}: release on a seam");
        assert_agrees_with_glow(&app, "release on a seam");
    }
}

#[test]
fn drag_from_inside_a_pane_shows_resize_only_while_crossing_a_seam() {
    let mut app = laid_out_app();
    let left = app.layout.left_rect.get();
    let right = app.layout.right_rect.get();
    app.handle_mouse(&mouse_down(2, left.y + 1));
    app.handle_mouse(&mouse_drag(5, left.y + 1));
    assert_eq!(app.pointer_shape(), PointerShape::Default);
    app.handle_mouse(&mouse_drag(right.x, left.y + 1));
    assert_eq!(app.pointer_shape(), PointerShape::ColResize);
    assert_agrees_with_glow(&app, "crossing a seam");
    app.handle_mouse(&mouse_drag(right.x + 5, left.y + 1));
    assert_eq!(app.pointer_shape(), PointerShape::Default);
    app.handle_mouse(&mouse_up(right.x + 5, left.y + 1));
    assert_eq!(app.pointer_shape(), PointerShape::Default);
}

#[test]
fn an_overlay_drops_the_resize_pointer() {
    use crossterm::event::KeyCode;
    for overlay in ['d', 's', 'a', '?'] {
        let mut app = laid_out_app();
        let (col, row) = seam_grab_cell(&app, DragMode::Vertical);
        // Opened mid-hover.
        app.handle_mouse(&mouse_moved(col, row));
        assert_eq!(app.pointer_shape(), PointerShape::ColResize);
        press(&mut app, KeyCode::Char(overlay));
        assert!(app.overlay_open(), "{overlay}: overlay must open");
        assert_eq!(app.pointer_shape(), PointerShape::Default, "{overlay}");
        // Motion and presses on a seam behind it stay inert.
        app.handle_mouse(&mouse_moved(col, row));
        app.handle_mouse(&mouse_down(col, row));
        app.handle_mouse(&mouse_up(col, row));
        assert_eq!(app.pointer_shape(), PointerShape::Default, "{overlay}");
        assert_agrees_with_glow(&app, "behind an overlay");
        // Closing leaves the default until the next motion.
        press(&mut app, KeyCode::Esc);
        assert!(!app.overlay_open(), "{overlay}: Esc must close");
        assert_eq!(app.pointer_shape(), PointerShape::Default, "{overlay}");
        app.handle_mouse(&mouse_moved(col, row));
        assert_eq!(app.pointer_shape(), PointerShape::ColResize, "{overlay}");

        // Opened mid-drag.
        app.handle_mouse(&mouse_down(col, row));
        assert_eq!(app.pointer_shape(), PointerShape::ColResize);
        press(&mut app, KeyCode::Char(overlay));
        assert_eq!(app.pointer_shape(), PointerShape::Default, "{overlay}");
        press(&mut app, KeyCode::Esc);
    }
}
