// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! End-to-end tests of the binary entry point: `main`'s CLI paths, exit
//! codes, stdout/stderr and log file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SCRATCH_ID: AtomicU64 = AtomicU64::new(0);

/// A private temporary directory owned exclusively by one test.
struct Scratch(PathBuf);

#[cfg(unix)]
fn create_scratch_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_scratch_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

impl Scratch {
    fn new(name: &str) -> Self {
        loop {
            let id = SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("mex-cli-{name}-{}-{id}", std::process::id()));
            match create_scratch_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create scratch directory {}: {e}", dir.display()),
            }
        }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!(
                "failed to remove scratch directory {}: {e}",
                self.0.display()
            ),
        }
    }
}

/// A classic pcap holding one Ethernet frame: an mDNS PTR answer.
fn one_packet_pcap() -> Vec<u8> {
    let mut reply = simple_dns::Packet::new_reply(0);
    reply.answers.push(simple_dns::ResourceRecord::new(
        simple_dns::Name::new_unchecked("_http._tcp.local"),
        simple_dns::CLASS::IN,
        4500,
        simple_dns::rdata::RData::PTR(
            simple_dns::Name::new_unchecked("Printer._http._tcp.local").into(),
        ),
    ));
    let dns = reply.build_bytes_vec().unwrap();
    let mut frame = vec![
        1, 0, 0x5e, 0, 0, 0xfb, 2, 0, 0, 0, 0, 7, 0x08, 0x00, 0x45, 0,
    ];
    frame.extend(((28 + dns.len()) as u16).to_be_bytes());
    frame.extend([0, 0, 0, 0, 255, 17, 0, 0, 10, 0, 0, 7, 224, 0, 0, 251]);
    frame.extend([0x14, 0xe9, 0x14, 0xe9]);
    frame.extend(((8 + dns.len()) as u16).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(&dns);
    let mut pcap = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
    pcap.extend([
        2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ]);
    pcap.extend([0; 8]);
    pcap.extend((frame.len() as u32).to_le_bytes());
    pcap.extend((frame.len() as u32).to_le_bytes());
    pcap.extend(&frame);
    pcap
}

fn write_capture(dir: &Scratch) -> PathBuf {
    let input = dir.join("in.pcap");
    std::fs::write(&input, one_packet_pcap()).unwrap();
    input
}

fn mex(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mex"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run mex")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn scratch_directories_are_fresh_and_private() {
    let first = Scratch::new("private");
    let second = Scratch::new("private");
    assert_ne!(first.path(), second.path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [first.path(), second.path()] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }
}

#[test]
fn dump_state_to_a_file_replays_the_capture_and_prints_the_summary() {
    let dir = Scratch::new("dump-file");
    let input = write_capture(&dir);
    let log = dir.join("mex.log");
    let dump_path = dir.join("dump.json");
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--replay-speed",
        "0",
        "--log-file",
        log.to_str().unwrap(),
        "--dump-state",
        dump_path.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(output.stdout.is_empty(), "the dump goes to its file");
    let err = stderr(&output);
    assert!(err.starts_with("mex: capture "), "{err}");
    assert!(err.contains("1 parsed"), "{err}");
    let dump: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dump_path).unwrap()).unwrap();
    assert_eq!(dump["capture"]["source"], input.to_str().unwrap());
    assert_eq!(dump["capture"]["parsed"], 1);
    assert_eq!(dump["capture"]["complete"], true);
    assert_eq!(dump["passive"], true);
    assert_eq!(dump["enum_groups"].as_array().map(Vec::len), Some(1));
    assert!(log.exists(), "the log file is created");
}

#[test]
fn dump_state_to_dash_writes_only_json_to_stdout() {
    let dir = Scratch::new("dump-stdout");
    let input = write_capture(&dir);
    let log = dir.join("mex.log");
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--replay-speed",
        "0",
        "--log-file",
        log.to_str().unwrap(),
        "--dump-state",
        "-",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(text.ends_with("}\n"), "one JSON document and a newline");
    let dump: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(dump["capture"]["source"], input.to_str().unwrap());
    assert_eq!(dump["capture"]["parsed"], 1);
    let err = stderr(&output);
    assert!(err.contains("1 parsed"), "{err}");
}

#[test]
fn headless_capture_replay_without_a_dump_exits_at_the_end() {
    let dir = Scratch::new("headless");
    let input = write_capture(&dir);
    let log = dir.join("mex.log");
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--replay-speed",
        "0",
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(output.stdout.is_empty());
    let err = stderr(&output);
    assert!(err.contains("1 parsed"), "{err}");
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        log_text.contains("mex: replaying capture "),
        "log: {log_text}"
    );
    assert!(
        log_text.contains("mex: started (no TUI available, replaying a capture)"),
        "log: {log_text}"
    );
}

#[test]
fn capture_read_from_stdin_replays_to_a_dump() {
    let dir = Scratch::new("stdin");
    let log = dir.join("mex.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mex"))
        .args([
            "--capture",
            "-",
            "--replay-speed",
            "0",
            "--log-file",
            log.to_str().unwrap(),
            "--dump-state",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mex");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&one_packet_pcap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let dump: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout is the JSON dump");
    assert_eq!(dump["capture"]["source"], "stdin");
    assert_eq!(dump["capture"]["parsed"], 1);
    assert_eq!(dump["capture"]["complete"], true);
    let err = stderr(&output);
    assert!(err.contains("1 parsed"), "{err}");
}

#[test]
fn passive_flag_is_logged_for_a_capture_replay() {
    let dir = Scratch::new("passive");
    let input = write_capture(&dir);
    let log = dir.join("mex.log");
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--passive",
        "--replay-speed",
        "0",
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        log_text.contains("mex: passive mode (no queries)"),
        "log: {log_text}"
    );
    assert!(
        log_text.contains("mex: replaying capture "),
        "log: {log_text}"
    );
}

#[test]
fn a_capture_that_stops_on_a_read_error_fails_after_printing_the_summary() {
    let dir = Scratch::new("replay-error");
    let input = dir.join("in.pcap");
    let mut pcap = one_packet_pcap();
    // A record longer than any frame: the replay stops there.
    pcap.extend([0; 8]);
    pcap.extend(u32::MAX.to_le_bytes());
    pcap.extend(u32::MAX.to_le_bytes());
    std::fs::write(&input, pcap).unwrap();
    let log = dir.join("mex.log");
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--replay-speed",
        "0",
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("1 parsed"), "the summary is printed: {err}");
    assert!(
        err.contains("capture replay stopped early"),
        "the run fails: {err}"
    );
}

#[test]
fn a_missing_capture_file_fails_before_starting() {
    let dir = Scratch::new("missing-capture");
    let log = dir.join("mex.log");
    let missing = dir.join("does-not-exist.pcap");
    let output = mex(&[
        "--capture",
        missing.to_str().unwrap(),
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("cannot open capture"), "{err}");
    assert!(err.contains("does-not-exist.pcap"), "{err}");
    assert!(!log.exists(), "logging starts only after the capture opens");
}

#[test]
fn an_invalid_capture_file_fails_before_starting() {
    let dir = Scratch::new("invalid-capture");
    let log = dir.join("mex.log");
    let input = dir.join("not-a-capture.pcap");
    std::fs::write(&input, [0u8; 24]).unwrap();
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("cannot replay capture"), "{err}");
    assert!(err.contains("not a pcap capture"), "{err}");
    assert!(!log.exists(), "logging starts only after the capture opens");
}

#[test]
fn an_unknown_interface_is_rejected_before_starting() {
    let dir = Scratch::new("bad-interface");
    let log = dir.join("mex.log");
    let output = mex(&[
        "--interfaces",
        "mex-no-such-interface-xyz",
        "--log-file",
        log.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(
        err.contains("Interface 'mex-no-such-interface-xyz' not found."),
        "{err}"
    );
    assert!(err.contains("Available interfaces:"), "{err}");
    assert!(
        !log.exists(),
        "logging starts only after interfaces validate"
    );
}

#[test]
fn an_unwritable_log_file_fails_before_running() {
    let dir = Scratch::new("bad-log");
    let input = write_capture(&dir);
    // The directory itself: no file can be written there.
    let output = mex(&[
        "--capture",
        input.to_str().unwrap(),
        "--replay-speed",
        "0",
        "--log-file",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("cannot open log file"), "{err}");
    assert!(err.contains(dir.path().to_str().unwrap()), "{err}");
}
