// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! The key reference the help overlay shows (#606): every binding,
//! grouped by the context it applies in. A static table, so adding a key
//! means editing one place here (the handlers live in `input`) and its
//! long form in the README's Keys table, which this mirrors.

use super::*;

/// One context's bindings, as the help overlay lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpSection {
    pub title: &'static str,
    pub rows: &'static [HelpRow],
}

/// One binding: the keys and what they do there, conditions included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpRow {
    pub keys: &'static str,
    pub action: &'static str,
}

const fn row(keys: &'static str, action: &'static str) -> HelpRow {
    HelpRow { keys, action }
}

/// Workflow order: what works anywhere, each pane left to right, the
/// popups, then the mouse.
const SECTIONS: &[HelpSection] = &[
    HelpSection {
        title: "Global",
        rows: &[
            row("?", "help (this view)"),
            row(
                "q / Esc / Ctrl+C",
                "quit (Esc closes an open overlay first)",
            ),
            row(
                "Tab / Shift+Tab",
                "switch pane (Hosts → Answers → Questions → Hex; no overlay open)",
            ),
            row(
                "F",
                "turn every finding off / back on (like --no-findings; f pages)",
            ),
            row(
                "Ctrl+J",
                "dump mex state to JSON (experimental; review before sharing; \
                 close an open overlay first)",
            ),
            row("Ctrl+Z", "suspend to shell (unix; fg resumes)"),
        ],
    },
    HelpSection {
        title: "Hosts",
        rows: &[
            row("↑ / ↓, j / k", "move the cursor"),
            row("h / l, ← / →", "jump between host groups"),
            row("H / L", "first / last host group"),
            row("Home / End", "first / last row"),
            row("PageUp / PageDown, b / f, Space", "page"),
            row("Enter, + / -", "fold / unfold the host"),
            row("*", "collapse all host groups / unfold all (from any pane)"),
            row(
                "/",
                "filter the host list as you type (Enter keeps it, Esc clears it; \
                 from any pane)",
            ),
            row("n", "clear the filter (from any pane)"),
        ],
    },
    HelpSection {
        title: "Answers",
        rows: &[
            row("↑ / ↓, j / k", "move the cursor"),
            row("Home / End", "first / last row"),
            row("PageUp / PageDown, b / f, Space", "page"),
            row("Enter", "expand / collapse a TXT record"),
            row(
                "Ctrl+↑/↓, Ctrl+K, Shift+↑/↓, J / K",
                "scroll the Answers viewport freely, from any pane (the dump when Hex is focused)",
            ),
        ],
    },
    HelpSection {
        title: "Questions",
        rows: &[
            row("↑ / ↓, j / k", "move the cursor"),
            row("Home / End", "first / last row"),
            row("PageUp / PageDown, b / f, Space", "page"),
            row(
                "r",
                "send the self question under the cursor now (only on a self question; \
                 at most once per second, never in passive mode)",
            ),
        ],
    },
    HelpSection {
        title: "Hex",
        rows: &[
            row("↑ / ↓, j / k", "scroll the dump"),
            row("Home / End", "top / bottom"),
            row("PageUp / PageDown, b / f, Space", "page"),
        ],
    },
    HelpSection {
        title: "Overlays",
        rows: &[
            row(
                "d",
                "diagnostics: traffic, discovery, queries, interfaces, process",
            ),
            row(
                "s",
                "scheduler: every interest and the schedule that asks it \
                 (does nothing in passive/capture mode)",
            ),
            row("a", "address book: what each source address means"),
            row("its own key, Esc", "close the overlay (q still quits)"),
            row("↑ / ↓, j / k", "scroll"),
            row("PageUp / PageDown, b / f, Space", "page"),
            row("Home / End", "first / last line"),
            row("← / →, h / l", "pan long cells (Ctrl: ten chars)"),
            row("0", "pan back to the start"),
        ],
    },
    HelpSection {
        title: "Mouse",
        rows: &[
            row("drag a pane border", "resize panes"),
            row(
                "click",
                "focus the pane and move the cursor (a host header folds)",
            ),
            row(
                "wheel",
                "move the cursor one row / scroll one line (the open overlay)",
            ),
            row("horizontal wheel", "pan the open overlay"),
        ],
    },
];

impl App {
    /// The help overlay's rows (#606): every binding, one section per
    /// context, in the same order whatever the mode or focus.
    pub fn help_sections(&self) -> &'static [HelpSection] {
        SECTIONS
    }
}
