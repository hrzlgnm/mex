// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Snapshot tests on real captures (#482): every fixture in
//! `tests/captures/` is replayed through the `--capture` path, with
//! `multicast-rate-limit` findings on, and the replay summary plus the
//! sorted findings are compared with the fixture's `.snap` file.
//!
//! `UPDATE_SNAPSHOTS=1 cargo test capture_snapshots` rewrites the
//! snapshots; commit them with the change that moved them.

use super::*;
use crate::capture;
use std::path::{Path, PathBuf};

/// Where the fixtures and their snapshots live.
fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/captures")
}

/// Whether the run should rewrite snapshots instead of comparing.
fn update_requested() -> bool {
    std::env::var_os("UPDATE_SNAPSHOTS").is_some_and(|v| v == "1")
}

/// Replay one capture to its end the way `--capture <path>
/// --replay-speed 0 --multicast-rate-limit` does, with a fixed
/// interface name so sources don't depend on the machine.
fn replay_fixture(path: &Path) -> App {
    let replay = capture::open(
        &capture::Source::Path(path.to_path_buf()),
        capture::Options {
            speed: 0.0,
            iface: Some("capture".to_string()),
            anchor: capture::Anchor::Last,
        },
        Box::new(std::io::empty()),
    )
    .unwrap_or_else(|e| panic!("open {}: {e:#}", path.display()));
    let mut app = App::from_capture(replay).unwrap();
    app.set_multicast_rate_findings(true);
    app.replay_to_end();
    app
}

/// One field of a finding line: `-` when absent. The encoding is
/// reversible, so two different values never write the same text: a
/// backslash is escaped first, then line breaks (each finding stays on
/// one line) and `|` (the column separator), and a value that is just
/// `-` reads `\-`, apart from an absent one.
fn field(value: Option<&str>) -> String {
    let Some(v) = value else {
        return "-".to_string();
    };
    if v == "-" {
        return "\\-".to_string();
    }
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
    out
}

/// A finding's record type as name and number (`SRV/33`), so a change to
/// either shows; `-` when the finding names no type.
fn type_field(name: Option<&str>, number: Option<u16>) -> String {
    match (name, number) {
        (None, None) => "-".to_string(),
        (name, number) => format!(
            "{}/{}",
            field(name),
            number.map_or_else(|| "-".to_string(), |n| n.to_string())
        ),
    }
}

/// A finding's response context as compact JSON (section, and the
/// question that asked for it): JSON quotes every part, so a name with
/// `,`, `|` or a line break can't pass for structure, and `field` then
/// escapes it for the line like any other value.
fn response_field(response: Option<&anomalies::ResponseContext>) -> String {
    let Some(r) = response else {
        return "-".to_string();
    };
    let trigger = r
        .trigger
        .as_ref()
        .map(|t| serde_json::json!({ "question": t.question, "own": t.own }));
    let json = serde_json::json!({ "section": r.section.as_str(), "trigger": trigger });
    field(Some(&json.to_string()))
}

/// A finding's responder groups as compact JSON (name, sources,
/// addresses per group), escaped like `response_field`.
fn responders_field(responders: &[anomalies::Responder]) -> String {
    if responders.is_empty() {
        return "-".to_string();
    }
    let json: Vec<serde_json::Value> = responders
        .iter()
        .map(|r| {
            serde_json::json!({
                "name": r.name,
                "sources": r.sources,
                "addresses": r.addresses,
            })
        })
        .collect();
    field(Some(&serde_json::Value::from(json).to_string()))
}

/// The snapshot text of a replayed capture: the replay summary (counts
/// and flags, no timestamps), then one sorted line per finding with
/// every field a finding carries.
fn snapshot_text(name: &str, app: &App) -> String {
    let summary = app
        .capture
        .as_ref()
        .expect("a capture app carries its capture")
        .summary();
    let mut out = format!(
        "# {name}\npackets {}\nmdns_candidates {}\nparsed {}\nmalformed {}\nskipped {}\ncomplete {}\ntruncated {}\n\n",
        summary.packets,
        summary.mdns_candidates,
        summary.parsed,
        summary.malformed,
        summary.skipped,
        summary.complete,
        summary.truncated,
    );
    let mut lines: Vec<String> = app
        .anomalies()
        .iter()
        .map(|a| {
            [
                a.kind.as_str().to_string(),
                format!("{:?}", a.severity).to_ascii_lowercase(),
                field(Some(a.rfc)),
                field(Some(a.requirement).filter(|r| !r.is_empty())),
                field(Some(&a.service)),
                field(a.host.as_deref()),
                field(a.record_name.as_deref()),
                type_field(a.rtype_str.as_deref(), a.rtype),
                field(a.rdata.as_deref()),
                field(a.source.as_deref()),
                field(Some(&a.message)),
                response_field(a.response.as_ref()),
                responders_field(&a.responders),
            ]
            .join(" | ")
        })
        .collect();
    lines.sort();
    out.push_str(&format!("findings {}\n", lines.len()));
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// A line diff of two snapshots (`-` expected, `+` actual), from their
/// longest common subsequence; snapshots are small, so O(n·m) is fine.
fn line_diff(expected: &str, actual: &str) -> String {
    let a: Vec<&str> = expected.lines().collect();
    let b: Vec<&str> = actual.lines().collect();
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = String::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            out.push_str(&format!("- {}\n", a[i]));
            i += 1;
        } else {
            out.push_str(&format!("+ {}\n", b[j]));
            j += 1;
        }
    }
    out
}

/// Files in `dir` with extension `ext`, sorted by name.
fn files_with(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    files.sort();
    files
}

/// Check (or with `update`, rewrite) the snapshot of every `.pcap` in
/// `dir`. Returns every problem found, one message each: a mismatch
/// with its diff, a missing snapshot, a snapshot with no capture.
fn check_snapshots(dir: &Path, update: bool) -> Vec<String> {
    let mut problems = Vec::new();
    let captures = files_with(dir, "pcap");
    for pcap in &captures {
        let name = pcap.file_stem().unwrap().to_string_lossy().to_string();
        let app = replay_fixture(pcap);
        // A read error, or a capture ending inside a record, stops the
        // replay early: its findings are partial, so it is never written
        // or compared as a snapshot. Fixtures are rewritten whole by
        // tshark, so either means the file is damaged.
        if let Some(error) = app.replay_error() {
            problems.push(format!("{name}: replay failed: {error}"));
            continue;
        }
        if app.capture.as_ref().is_some_and(|c| c.summary().truncated) {
            problems.push(format!(
                "{name}: replay truncated: the capture ends inside a record"
            ));
            continue;
        }
        let actual = snapshot_text(&name, &app);
        let snap = pcap.with_extension("snap");
        if update {
            std::fs::write(&snap, &actual).unwrap();
            continue;
        }
        match std::fs::read_to_string(&snap) {
            Ok(expected) if expected == actual => {}
            Ok(expected) => problems.push(format!(
                "{name}: snapshot differs\n{}",
                line_diff(&expected, &actual)
            )),
            Err(_) => problems.push(format!(
                "{name}: no snapshot {} (run with UPDATE_SNAPSHOTS=1)",
                snap.display()
            )),
        }
    }
    for snap in files_with(dir, "snap") {
        if !snap.with_extension("pcap").exists() {
            problems.push(format!("{}: snapshot without a capture", snap.display()));
        }
    }
    problems
}

#[test]
fn real_captures_match_their_snapshots() {
    let problems = check_snapshots(&fixtures_dir(), update_requested());
    assert!(
        problems.is_empty(),
        "{} capture snapshot problem(s); rerun with UPDATE_SNAPSHOTS=1 if the change is intended:\n\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn the_fixture_set_is_not_empty() {
    // A wrong directory must not make the snapshot test pass vacuously.
    assert!(!files_with(&fixtures_dir(), "pcap").is_empty());
}

// --- the harness itself, on synthetic captures ---

/// A scratch directory of its own per test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mex-capture-snapshots-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A capture of one announcement repeated 200 ms later: a rate finding.
fn repeating_capture() -> Vec<u8> {
    let frame = super::capture::mdns_frame(&super::capture::announcement("Snap"));
    super::capture::pcap(&[
        (super::capture::at(0), frame.clone()),
        (super::capture::at(200), frame),
    ])
}

#[test]
fn response_and_responders_render_every_part() {
    // No fixture yields them yet; their lines must still pin them.
    let trigger = |own| crate::browse::QueryTrigger {
        question: "fritz.box. A".to_string(),
        own,
    };
    let response = |trigger| anomalies::ResponseContext {
        section: crate::browse::RecordSection::Answer,
        trigger,
    };
    assert_eq!(response_field(None), "-");
    assert_eq!(
        response_field(Some(&response(None))),
        r#"{"section":"answer","trigger":null}"#
    );
    assert_eq!(
        response_field(Some(&response(Some(trigger(false))))),
        r#"{"section":"answer","trigger":{"own":false,"question":"fritz.box. A"}}"#
    );
    assert_eq!(
        response_field(Some(&response(Some(trigger(true))))),
        r#"{"section":"answer","trigger":{"own":true,"question":"fritz.box. A"}}"#
    );
    assert_eq!(responders_field(&[]), "-");
    let responders = [
        anomalies::Responder {
            sources: vec!["192.168.1.1:5353@capture".to_string()],
            name: Some("fritz.box".to_string()),
            addresses: vec!["192.168.1.1".to_string(), "fe80::1".to_string()],
        },
        anomalies::Responder {
            sources: vec!["192.168.1.2:5353@capture".to_string()],
            name: None,
            addresses: vec!["192.168.1.2".to_string()],
        },
    ];
    assert_eq!(
        responders_field(&responders),
        concat!(
            r#"[{"addresses":["192.168.1.1","fe80::1"],"name":"fritz.box","sources":["192.168.1.1:5353@capture"]},"#,
            r#"{"addresses":["192.168.1.2"],"name":null,"sources":["192.168.1.2:5353@capture"]}]"#
        )
    );
}

#[test]
fn response_and_responder_values_cannot_pass_for_structure() {
    // A DNS name may hold `|`, line breaks and the old separators.
    let hostile = "a|b\nc, after x; [y]";
    let response = anomalies::ResponseContext {
        section: crate::browse::RecordSection::Answer,
        trigger: Some(crate::browse::QueryTrigger {
            question: hostile.to_string(),
            own: false,
        }),
    };
    let responders = [anomalies::Responder {
        sources: vec![hostile.to_string()],
        name: Some(hostile.to_string()),
        addresses: vec![hostile.to_string()],
    }];
    for text in [
        response_field(Some(&response)),
        responders_field(&responders),
    ] {
        assert!(!text.contains('\n'), "{text}");
        assert!(!text.contains(" | "), "{text}");
        assert!(text.contains(r"a\|b\\nc, after x; [y]"), "{text}");
    }
}

#[test]
fn a_snapshot_is_deterministic() {
    let scratch = Scratch::new("deterministic");
    let pcap = scratch.0.join("repeat.pcap");
    std::fs::write(&pcap, repeating_capture()).unwrap();
    let first = snapshot_text("repeat", &replay_fixture(&pcap));
    let second = snapshot_text("repeat", &replay_fixture(&pcap));
    assert_eq!(first, second);
    assert!(first.contains("packets 2\n"), "{first}");
    assert!(first.contains("multicast-rate-limit | "), "{first}");
}

#[test]
fn a_missing_snapshot_fails_until_updated() {
    let scratch = Scratch::new("missing");
    std::fs::write(scratch.0.join("repeat.pcap"), repeating_capture()).unwrap();
    let problems = check_snapshots(&scratch.0, false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("no snapshot"), "{problems:?}");
    assert!(check_snapshots(&scratch.0, true).is_empty());
    assert!(scratch.0.join("repeat.snap").exists());
    assert!(check_snapshots(&scratch.0, false).is_empty());
}

#[test]
fn a_changed_snapshot_reports_a_diff_naming_the_capture() {
    let scratch = Scratch::new("changed");
    std::fs::write(scratch.0.join("repeat.pcap"), repeating_capture()).unwrap();
    check_snapshots(&scratch.0, true);
    let snap = scratch.0.join("repeat.snap");
    let text = std::fs::read_to_string(&snap).unwrap();
    std::fs::write(&snap, text.replace("packets 2", "packets 3")).unwrap();
    let problems = check_snapshots(&scratch.0, false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("repeat: snapshot differs"),
        "{problems:?}"
    );
    assert!(
        problems[0].contains("- packets 3\n+ packets 2\n"),
        "{problems:?}"
    );
}

#[test]
fn a_failed_replay_is_reported_and_never_snapshotted() {
    // One good packet, then a record header claiming more than any
    // capture record may hold: the reader stops with an error.
    let scratch = Scratch::new("failed");
    let mut bytes = repeating_capture();
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(u32::MAX.to_le_bytes());
    bytes.extend(u32::MAX.to_le_bytes());
    std::fs::write(scratch.0.join("corrupt.pcap"), bytes).unwrap();
    for update in [true, false] {
        let problems = check_snapshots(&scratch.0, update);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].starts_with("corrupt: replay failed: "),
            "{problems:?}"
        );
        assert!(!scratch.0.join("corrupt.snap").exists());
    }
}

#[test]
fn a_truncated_replay_is_reported_and_never_snapshotted() {
    // The second record loses its last bytes: the capture ends inside it.
    let scratch = Scratch::new("truncated");
    let mut bytes = repeating_capture();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(scratch.0.join("cut.pcap"), bytes).unwrap();
    for update in [true, false] {
        let problems = check_snapshots(&scratch.0, update);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].starts_with("cut: replay truncated"),
            "{problems:?}"
        );
        assert!(!scratch.0.join("cut.snap").exists());
    }
}

#[test]
fn fields_escape_unambiguously() {
    // Each pair once wrote the same text.
    let pairs = [
        ("a\nb", "a\\nb"),
        ("a\rb", "a\\rb"),
        ("a | b", "a \\| b"),
        ("a\\", "a\\\\"),
    ];
    for (one, other) in pairs {
        assert_ne!(field(Some(one)), field(Some(other)), "{one:?} vs {other:?}");
    }
    assert_ne!(field(Some("-")), field(None));
    assert_eq!(field(None), "-");
    assert_eq!(field(Some("-")), "\\-");
    assert_eq!(field(Some("a\nb|c\\d")), "a\\nb\\|c\\\\d");
    assert_eq!(field(Some("plain text")), "plain text");
}

#[test]
fn record_types_render_name_and_number() {
    assert_eq!(type_field(None, None), "-");
    assert_eq!(type_field(Some("SRV"), Some(rtype::SRV)), "SRV/33");
    assert_eq!(type_field(Some("TYPE65"), Some(65)), "TYPE65/65");
    assert_eq!(type_field(Some("ANY"), None), "ANY/-");
    assert_eq!(type_field(None, Some(rtype::A)), "-/1");
}

#[test]
fn a_snapshot_without_a_capture_is_reported() {
    let scratch = Scratch::new("stale");
    std::fs::write(scratch.0.join("gone.snap"), "# gone\n").unwrap();
    let problems = check_snapshots(&scratch.0, false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("snapshot without a capture"),
        "{problems:?}"
    );
}
