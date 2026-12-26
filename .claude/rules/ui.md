---
paths:
  - "src/ui.rs"
  - "src/ui/**"
---

# Rendering

* `src/ui.rs` — ratatui rendering only. It reads focus, selection and
  pane splits through `App::view_state()` (`app::ViewState`, changed only
  by input). The only state draw writes is
  `app::Layout` (via `App::layout()`): pane geometry, viewport heights,
  row maps (`app::DrawnRows`: each drawn row's owner, by identity so a
  reorder before a click can't retarget it, and its height, since
  wrapped findings take several lines), hex hit boxes and the scroll
  offsets it clamps.
  Child modules per pane: `services`, `records`, `questions`, `hex`,
  `diagnostics` (overlay), `scheduler` (overlay, #548: every interest
  with the schedule that asks it, one section per timer word —
  continuous, paused, cache refresh, expired; never-scheduled interests
  stay out; each header carries its row count in the Hosts pane's
  group-header notation (`continuous (4)`), the title never the
  internal maps' sizes — the home of
  what the Questions pane's
  DUE column used to show; the title offers `j/k ↕` and `h/l ↔` only
  when the list scrolls or a cell clips, and the pan walks the question
  names first, then the third-width-capped IFACES list);
  `address_book` (overlay, #575: the device book's entries with their
  remaining TTL, ranked owner names, announcing source with its interface,
  and inferred link-local correlation; `a` toggles it and it works in
  passive mode too); `help` (overlay, #606: every binding from
  `App::help_sections`, one section per context; `?` toggles it, in
  every mode); `ui.rs` keeps terminal init/restore/suspend, the frame
  layout, the header (status plus `[q] quit` and `[?] help` only) and
  shared cell/finding helpers, plus the mouse pointer shape (#691): after
  each frame `sync_pointer` sends OSC 22 (`ew-resize`, `ns-resize`,
  `default`) for `App::pointer_shape` only when it changed; init (start
  and resume) always sends `default`, and restore and suspend reset it. The shape reads the same rule as the
  seam glow (`App::resize_active`), so the two cues never disagree.
  Init also turns on focus reporting (restore turns it off): a drag
  whose release may never arrive, on focus loss (#693) or Ctrl+Z, ends
  through `App::drop_drag`, clearing drag and hover.
  Answers and Questions draw scroll cues (#695, `draw_scroll_cues`):
  `↑ N more` / `↓ N more` right-aligned on the top and bottom border,
  counted in table rows (a wrapped finding is one) from the offset and
  row heights the same draw used; the title wins over the top cue.
