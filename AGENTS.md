# AGENTS.md — mex

## Build & check

```sh
cargo build
cargo nextest run
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Tests run on [cargo-nextest](https://nexte.st/), each in its own process.
CI adds `--locked --profile ci` (`.config/nextest.toml`), which keeps going
after a failure, kills hung tests and writes the JUnit report shown on the
pull request. Plain `cargo test` works too. Never add retries for a flaky
test: fix it.

Test coverage (CI's informational `📊 Coverage` job does the same and
attaches `lcov.info` plus an HTML report to the run):

```sh
rustup component add llvm-tools-preview                  # once
cargo install --locked cargo-llvm-cov --version 0.9.1    # once, as CI
cargo llvm-cov --locked --ignore-filename-regex '(^|/)src/.*/tests/|(^|/)src/app/help\.rs$' --summary-only
cargo llvm-cov --locked --ignore-filename-regex '(^|/)src/.*/tests/|(^|/)src/app/help\.rs$' --open
```

The CRAP report reads the same production scope (test modules, the help key
table and `build.rs`) from `.cargo-crap.toml`:

```sh
cargo install --locked cargo-crap --version 0.12.0     # once, for the CRAP report
mkdir -p coverage
cargo llvm-cov report --ignore-filename-regex '(^|/)src/.*/tests/|(^|/)src/app/help\.rs$' --lcov --output-path coverage/lcov.info
cargo crap --lcov coverage/lcov.info --summary
```

The summary line reads `Analyzed: … · Crappy: 0 (threshold 30)`.

Fuzz the receive packet decoder after changing it (CI runs 60 s and blocks
the pull request on a failure):

```sh
rustup toolchain install nightly                       # once
cargo install --locked cargo-fuzz --version 0.13.2     # once, as CI
fuzz/run.sh 600                                        # seconds
# reproduce a failure, with the limits of run.sh (a prebuilt cargo-fuzz
# also needs `--target x86_64-unknown-linux-gnu`)
cargo +nightly fuzz run decode fuzz/artifacts/decode/<file> -- -timeout=1 -rss_limit_mb=512
```

`fuzz/` is a crate of its own that includes the browse and anomalies modules
by path, so a dependency they gain goes into `fuzz/Cargo.toml` too. Turn each
failing input into a test in `src/browse/tests/wire.rs`.

No codegen, no external commands. Multicast sockets need no root.
Headless run (no TTY) logs to stderr.
Every finding kind is reported by default; `--no-<kind>` (generated from
`AnomalyKind::ALL`) and `App::set_disabled_findings` turn kinds off.
`--no-findings` (`App::set_findings_enabled`, #537), or `F` in the TUI as
a runtime toggle, turns them all off:
`App::anomalies()` returns nothing before building its snapshot, so the
analyzer doesn't run. Besides the findings themselves, only the
`(unattributed)` entry changes: it holds only findings, so an unowned
sighting no longer creates it.

## Area notes

Design notes live in `.claude/rules/`. Claude Code loads each file when it
works on matching paths; with any other tool, read the file before changing
that area.

* `app.md`: `src/app.rs`, `src/app/`, `src/devices.rs`
* `query-scheduling.md`: `src/app.rs`, `src/app/`, `src/browse.rs`, `src/browse/`
* `browse.md`: `src/browse.rs`, `src/browse/`
* `capture.md`: `src/capture.rs`, `src/capture/`, `tests/captures/`
* `anomalies.md`: `src/anomalies.rs`, `src/anomalies/`
* `ui.md`: `src/ui.rs`, `src/ui/`

These hold everywhere:

* Query packets are packed to a fixed 1452 bytes of UDP payload.
  The cap is fixed on purpose: sizing packets to each interface's MTU is
  out of scope for mDNS (Ethernet/Wi-Fi links; lower-MTU point-to-point
  links are skipped unless selected with `-i`). Don't add it, and leave
  review comments asking for it unapplied.
* A PR that changes analyzer output commits the updated snapshots
  (`UPDATE_SNAPSHOTS=1 cargo test capture_snapshots`).
* Only MIT/BSD captures go in `tests/captures/`, each with its source and
  license recorded there.

## Workflow

* Before making any change for a new task, run `git fetch origin`, then
  `git worktree add --no-track -b <branch> ../mex-wt-<topic> origin/main`: a
  worktree created for this task, never one left from an earlier task, on a
  new branch cut from `origin/main`. `--no-track` keeps the branch from
  tracking `main`; publish it with `git push -u origin <branch>`.
* Do all edits in the task's worktree, leaving the primary checkout as is.
  Continue an open pull request's branch where `git worktree list` shows it
  checked out; if nowhere, recreate a worktree with
  `git worktree add ../mex-wt-<topic> <branch>`.
* Changes land via pull requests against `main`; never push to `main` directly.
* Each branch/PR carries one logical change. Never mix unrelated edits
  (code, CI, docs, deps) in one branch — split them into separate PRs.
* Commit messages must follow Conventional Commits (`feat:`, `fix:`, `docs:`,
  …): release-please owns the changelog and derives releases from them.
* Before opening a PR, proofread the title/body plus any new user-facing
  text and run `typos` (CI enforces it via `typos.toml`).
* When implementing an issue, ensure it is closed by adding `Closes #<issue>`
  to the PR body, so GitHub auto-closes the linked issue on merge.

## Conventions

* Every new tracked file starts with the license header in that file's
  comment syntax: `Copyright 2026 hrzlgnm` and
  `SPDX-License-Identifier: MIT`. CI's License headers job checks this.
* `cargo fmt` before commit; clippy with `-D warnings` must pass.
* Prefer editing existing files; no new deps without need
  (`simple-dns` exposes the mDNS QU bit and cache-flush bit natively, but
  writes them only with `WritingOptions::mdns(true)`).
* README table rows stay one phrase: a Keys row says what the key does,
  an Anomalies row what triggers the finding, plus at most one short
  condition (pane, passive mode, severity split). No `;` chains, row
  formats, dump fields or rationale. Behaviour a user needs goes in a
  short README subsection the row links to (State dumps, Quick filter);
  internals stay here. The help overlay's rows follow the same rule.
* Random jitter uses the std-only `rand_u32` helper in `app.rs`.
* DNS type codes are `browse::rtype` constants (`rtype::SRV`), never bare
  numbers; use them qualified, since an unqualified uppercase name not in
  scope is a catch-all binding in a pattern.
* Names fold ASCII only: keys and comparisons use `to_ascii_lowercase` /
  `eq_ignore_ascii_case` (RFC 6762 §16: `A`-`Z` match `a`-`z`, every other
  byte compares exactly, so `É` and `é` are two names). `to_lowercase` is for
  display sort orders.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues (via `gh`). See `docs/agents/issue-tracker.md`.

### Domain docs

Single-context: `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.
