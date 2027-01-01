// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod anomalies;
mod app;
mod browse;
mod capture;
mod devices;
mod dump;
mod logging;
mod ui;

use anyhow::{Context, Result};
use clap::Parser;
use std::collections::HashSet;
use std::str::FromStr;

pub use logging::take_log_error;
use logging::*;

/// Program name, from Cargo: the CLI name, the log/state directory and
/// log file names, and the dump's `application_name` all derive from it.
pub const APP_NAME: &str = env!("CARGO_PKG_NAME");

#[derive(Parser, Debug)]
#[command(
    name = APP_NAME,
    version,
    about = "Terminal UI to browse and debug mDNS/DNS-SD on the local link — live services, records, queries, and raw packets"
)]
struct Args {
    /// Listen only: never transmit queries, just observe announcements
    #[arg(long)]
    passive: bool,

    /// Network interfaces to use for mDNS discovery
    #[arg(
        long,
        short,
        value_delimiter = ',',
        help = "Network interfaces to use for mDNS discovery (e.g., br0, eth0)"
    )]
    interfaces: Option<Vec<String>>,

    /// Replay a classic pcap capture instead of listening live
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "interfaces",
        help = "Replay a classic pcap capture (`-` for stdin) instead of listening live",
        long_help = "Replay a classic pcap capture (`-` for stdin) instead of listening live: its mDNS packets (UDP to port 5353) go through the same analysis as live traffic. Implies --passive and opens no socket. Runs in the TUI when stdin is a terminal; otherwise (as with `-`) headless, exiting at the end of the capture. Ethernet, raw IP, BSD loopback and Linux cooked (v1, v2) captures are read; pcapng is not (convert with `editcap -F pcap <in> <out>`)."
    )]
    capture: Option<String>,

    /// Replay pacing: 1 real time, 2 twice as fast, 0 all at once
    #[arg(
        long,
        value_name = "FACTOR",
        default_value_t = 1.0,
        requires = "capture",
        value_parser = parse_replay_speed,
        help = "Capture replay pacing: 1 real time, 2 twice as fast, 0 all at once",
        long_help = "Capture replay pacing. 1 (the default) delivers each packet at its original offset from the earliest; 2 at half that offset, and so on. Every speed reads the whole capture first and delivers it in capture-time order. 0 delivers the whole capture at once, its timestamps shifted so the last packet arrives now and record ages stay as captured."
    )]
    replay_speed: f64,

    /// Which packet fast replay stamps now
    #[arg(
        long,
        value_name = "PACKET",
        value_enum,
        default_value_t = capture::Anchor::Last,
        requires = "capture",
        help = "Packet --replay-speed 0 stamps now: last (default) or first",
        long_help = "Which packet --replay-speed 0 stamps now; the others keep their capture offsets from it. last (the default): the end-of-capture state, aged as captured. first: the earliest packet is now and later ones lie ahead, reading as age 0 until the clock reaches them, so the capture's timeline plays out from its start. Paced replay always starts at the earliest packet."
    )]
    replay_anchor: capture::Anchor,

    /// Interface name for replayed packets
    #[arg(
        long,
        value_name = "NAME",
        requires = "capture",
        help = "Interface name replayed packets carry (default: capture, or capture<index> for Linux cooked v2)"
    )]
    capture_iface: Option<String>,

    /// Write a state dump after the capture replay ends, then exit
    #[arg(
        long,
        value_name = "PATH",
        requires = "capture",
        help = "After replaying the capture, write the state dump to PATH (`-` for stdout) and exit",
        long_help = "After replaying the capture to its end and ingesting every packet, write the state dump (as Ctrl+J would) to PATH, or to stdout for `-`, print the replay summary to stderr, and exit without starting the TUI."
    )]
    dump_state: Option<String>,

    /// Override the default log file. Appended; rotated past 5 MiB
    /// with 3 backups kept.
    #[arg(
        long,
        value_name = "PATH",
        help = "Override the default log file",
        long_help = "Override the default log file (state-dir mex.log on Linux, ~/Library/Logs/mex on macOS, %LOCALAPPDATA%\\mex\\logs on Windows). Appended; rotated past 5 MiB with 3 backups kept. Without it, both modes log to the default file; headless mode additionally logs warnings to stderr, TUI mode without a usable log directory discards logs."
    )]
    log_file: Option<String>,

    /// Minimum log level recorded by every active sink (off, error, warn,
    /// info, debug, trace). Omitted: file sink keeps `info`, headless
    /// stderr keeps `warn`.
    #[arg(
        long,
        value_name = "LEVEL",
        value_parser = parse_log_level,
        help = "Minimum log level recorded by every active sink",
        long_help = "Minimum log level recorded by every active sink (off, error, warn, info, debug, trace). When omitted, the file sink records info and above and headless stderr records warn and above, as before. When provided, the chosen level applies to all active sinks."
    )]
    log_level: Option<log::LevelFilter>,

    /// The Findings group: `--no-findings`, `--min-severity` and one
    /// `--no-<kind>` per finding kind. Last, so its help heading covers
    /// only its own flags.
    #[command(flatten)]
    findings: FindingFlags,
}

/// The flags that choose which findings are reported: `--no-findings`
/// (#537), `--min-severity` (#666), and one `--no-<kind>` flag per
/// finding kind (#506), generated from `AnomalyKind::ALL`, so a new kind
/// gets its flag with no edit here.
#[derive(Debug, Default)]
struct FindingFlags {
    disabled: HashSet<anomalies::AnomalyKind>,
    /// `--no-findings` (#537): every finding off, the analyzer skipped.
    none: bool,
    /// `--min-severity` (#666): findings below it are hidden.
    min_severity: anomalies::Severity,
}

impl FindingFlags {
    const NO_FINDINGS: &'static str = "no-findings";
    const MIN_SEVERITY: &'static str = "min-severity";

    fn flag_id(kind: anomalies::AnomalyKind) -> String {
        format!("no-{kind}")
    }
}

impl clap::FromArgMatches for FindingFlags {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        let mut flags = Self::default();
        flags.update_from_arg_matches(matches)?;
        Ok(flags)
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.none = matches.get_flag(Self::NO_FINDINGS);
        if let Some(&min) = matches.get_one::<anomalies::Severity>(Self::MIN_SEVERITY) {
            self.min_severity = min;
        }
        for kind in anomalies::AnomalyKind::ALL {
            if matches.get_flag(&Self::flag_id(kind)) {
                self.disabled.insert(kind);
            }
        }
        Ok(())
    }
}

impl clap::Args for FindingFlags {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd.next_help_heading("Findings")
            .arg(
                clap::Arg::new(Self::NO_FINDINGS)
                    .long(Self::NO_FINDINGS)
                    .action(clap::ArgAction::SetTrue)
                    .help("Don't report any finding")
                    .long_help(
                        "Don't report any finding: no badges, no finding rows in the Answers or \
                         Questions panes, no anomaly counts in the diagnostics overlay, and an \
                         empty anomaly list in state dumps. The analyzer doesn't run at all. \
                         Browsing, querying, the packet log and the hex pane are unchanged. \
                         In the TUI, F turns findings back on (and off again).",
                    ),
            )
            .arg(
                clap::Arg::new(Self::MIN_SEVERITY)
                    .long(Self::MIN_SEVERITY)
                    .value_name("SEVERITY")
                    .value_parser(parse_severity)
                    .default_value("info")
                    .help("Hide findings below this severity (info, warning, error)")
                    .long_help(
                        "Hide findings below this severity, judged per finding: warning shows \
                         warnings and errors, error only clear RFC violations. Hidden findings \
                         are left out of every pane, badge, the diagnostics overlay and state \
                         dumps, as with --no-<kind>; the two combine.",
                    ),
            )
            .args(anomalies::AnomalyKind::ALL.map(|kind| {
                clap::Arg::new(Self::flag_id(kind))
                    .long(Self::flag_id(kind))
                    .action(clap::ArgAction::SetTrue)
                    .help(format!("Don't report {kind} findings"))
            }))
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

/// A `--min-severity` value: a severity name, any ASCII case.
fn parse_severity(value: &str) -> Result<anomalies::Severity, String> {
    anomalies::Severity::from_name(value).ok_or_else(|| {
        let names: Vec<&str> = anomalies::Severity::ALL.map(|s| s.as_str()).to_vec();
        format!("invalid severity: {value} (one of {})", names.join(", "))
    })
}

/// Apply the flags that choose which findings are reported.
fn apply_finding_flags(app: &mut app::App, args: &Args) {
    if args.findings.none {
        log::info!("mex: all findings disabled (--no-findings); the analyzer won't run");
        app.set_findings_enabled(false);
    }
    let disabled = &args.findings.disabled;
    if !disabled.is_empty() {
        let mut names: Vec<&str> = disabled.iter().map(|k| k.as_str()).collect();
        names.sort_unstable();
        log::info!("mex: findings disabled: {}", names.join(", "));
    }
    app.set_disabled_findings(disabled.clone());
    let min = args.findings.min_severity;
    if min != anomalies::Severity::Info {
        log::info!(
            "mex: findings below {} hidden (--min-severity)",
            min.as_str()
        );
    }
    app.set_min_severity(min);
}

fn parse_replay_speed(value: &str) -> Result<f64, String> {
    match value.parse::<f64>() {
        Ok(speed) if speed.is_finite() && speed >= 0.0 => Ok(speed),
        _ => Err(format!(
            "invalid replay speed: {value} (a non-negative number; 0 replays at once)"
        )),
    }
}

/// Open the `--capture` file and start its replay; the header is checked
/// before anything else starts.
fn open_capture(args: &Args) -> Result<Option<capture::Replay>> {
    let Some(path) = args.capture.as_deref() else {
        return Ok(None);
    };
    capture::open(
        &capture::Source::from_arg(path),
        capture::Options {
            speed: args.replay_speed,
            iface: args.capture_iface.clone(),
            anchor: args.replay_anchor,
        },
        Box::new(std::io::stdin()),
    )
    .map(Some)
}

/// `--capture` with `--dump-state`: replay to the end, write the dump
/// (to `stdout` for `-`), and return the summary line. A replay a read
/// error stopped early still writes what it had, then fails with the
/// summary, so scripts see the exit status.
fn run_capture_dump(args: &Args, stdout: &mut dyn std::io::Write) -> Result<String> {
    let (Some(replay), Some(target)) = (open_capture(args)?, args.dump_state.as_deref()) else {
        anyhow::bail!("--dump-state needs --capture");
    };
    log::info!(
        "mex: replaying capture {} to a state dump at {target}",
        replay.info.source
    );
    let mut app = app::App::from_capture(replay)?;
    apply_finding_flags(&mut app, args);
    app.replay_to_end();
    let json = app.state_dump_json()?;
    if target == "-" {
        stdout.write_all(json.as_bytes())?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    } else {
        std::fs::write(target, format!("{json}\n"))
            .with_context(|| format!("cannot write state dump to {target}"))?;
    }
    let summary = app.replay_summary().unwrap_or_default();
    if app.replay_error().is_some() {
        anyhow::bail!("{summary}");
    }
    Ok(summary)
}

fn parse_log_level(value: &str) -> Result<log::LevelFilter, String> {
    log::LevelFilter::from_str(value).map_err(|_| format!("invalid log level: {value}"))
}

/// `--dump-state`: log to the file and stderr, write the dump and print the
/// replay summary.
fn run_capture_dump_mode(args: &Args) -> Result<()> {
    init_logging(args.log_file.as_deref(), false, args.log_level)?;
    let summary = run_capture_dump(args, &mut std::io::stdout().lock())?;
    eprintln!("mex: {summary}");
    Ok(())
}

fn select_interfaces(requested: Option<&Vec<String>>) -> Result<Option<HashSet<String>>> {
    match requested {
        Some(ifs) => Ok(Some(browse::validate_selection(
            ifs,
            &browse::available_interfaces(),
        )?)),
        None => Ok(None),
    }
}

/// Build the app for the selected mode: capture replay, passive live
/// browsing, an interface-restricted live session, or the default live one.
fn build_app(
    passive: bool,
    replay: Option<capture::Replay>,
    interfaces: Option<HashSet<String>>,
) -> Result<app::App> {
    if let Some(replay) = replay {
        log::info!("mex: replaying capture {}", replay.info.source);
        app::App::from_capture(replay)
    } else if passive {
        app::App::new_with(true, interfaces)
    } else if let Some(sel) = interfaces {
        app::App::new_with(false, Some(sel))
    } else {
        app::App::new()
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    // Batch replay: no TUI, logs to the file and stderr, the dump to its
    // target, the summary to stderr.
    if args.dump_state.is_some() {
        return run_capture_dump_mode(&args);
    }
    // Opened before the TUI starts, so a bad capture fails on a sane
    // terminal.
    let replay = open_capture(&args)?;
    let interfaces = select_interfaces(args.interfaces.as_ref())?;
    let mut terminal = ui::try_init()?;
    let has_tui = terminal.is_some();
    if let Err(e) = init_logging(args.log_file.as_deref(), has_tui, args.log_level) {
        ui::try_restore(has_tui)?;
        return Err(e);
    }
    if args.interfaces.is_some() {
        log::info!("mex: interface selection: {:?}", args.interfaces);
    }
    if args.passive {
        log::info!("mex: passive mode (no queries)");
    }
    if has_tui {
        log::info!("mex: starting in TUI mode");
    }
    // The TUI is up by now: give the terminal back before failing.
    let mut app = match build_app(args.passive, replay, interfaces) {
        Ok(app) => app,
        Err(e) => {
            ui::try_restore(has_tui)?;
            return Err(e);
        }
    };
    apply_finding_flags(&mut app, &args);
    let res = app.run(&mut terminal);
    ui::try_restore(has_tui)?;
    // Headless, a replay ends with its capture: say what it held.
    if let Some(summary) = app.replay_summary() {
        eprintln!("mex: {summary}");
    }
    res?;
    // A replay a read error cut short fails the run, as with --dump-state.
    if let Some(e) = app.replay_error() {
        anyhow::bail!("capture replay stopped early: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disabled(argv: &[&str]) -> Vec<anomalies::AnomalyKind> {
        let mut app = app::App::new().unwrap();
        apply_finding_flags(&mut app, &Args::try_parse_from(argv).unwrap());
        anomalies::AnomalyKind::ALL
            .into_iter()
            .filter(|&kind| !app.finding_enabled(kind))
            .collect()
    }

    #[test]
    fn every_finding_kind_is_reported_by_default() {
        assert_eq!(disabled(&["mex"]), []);
    }

    #[test]
    fn a_no_kind_flag_turns_that_kind_off() {
        assert_eq!(
            disabled(&["mex", "--no-multicast-storm"]),
            [anomalies::AnomalyKind::MulticastStorm]
        );
    }

    #[test]
    fn no_kind_flags_combine() {
        let mut off = disabled(&["mex", "--no-ttl-low", "--no-known-answer-ignored"]);
        off.sort();
        assert_eq!(
            off,
            [
                anomalies::AnomalyKind::KnownAnswerIgnored,
                anomalies::AnomalyKind::TtlLow
            ]
        );
    }

    #[test]
    fn every_finding_kind_has_a_no_flag() {
        for kind in anomalies::AnomalyKind::ALL {
            let flag = format!("--no-{kind}");
            assert_eq!(disabled(&["mex", &flag]), [kind], "{flag}");
        }
    }

    fn findings_on(argv: &[&str]) -> bool {
        let mut app = app::App::new().unwrap();
        apply_finding_flags(&mut app, &Args::try_parse_from(argv).unwrap());
        app.findings_enabled()
    }

    #[test]
    fn findings_are_on_by_default_and_no_findings_turns_them_all_off() {
        assert!(findings_on(&["mex"]));
        assert!(!findings_on(&["mex", "--no-findings"]));
    }

    fn min_severity(argv: &[&str]) -> anomalies::Severity {
        let mut app = app::App::new().unwrap();
        apply_finding_flags(&mut app, &Args::try_parse_from(argv).unwrap());
        app.min_severity()
    }

    #[test]
    fn min_severity_defaults_to_info() {
        assert_eq!(min_severity(&["mex"]), anomalies::Severity::Info);
    }

    #[test]
    fn min_severity_takes_each_severity_in_any_case() {
        for (value, want) in [
            ("info", anomalies::Severity::Info),
            ("warning", anomalies::Severity::Warning),
            ("Warning", anomalies::Severity::Warning),
            ("ERROR", anomalies::Severity::Error),
        ] {
            assert_eq!(
                min_severity(&["mex", "--min-severity", value]),
                want,
                "{value}"
            );
        }
    }

    #[test]
    fn an_unknown_min_severity_is_refused_listing_the_values() {
        let err = Args::try_parse_from(["mex", "--min-severity", "loud"])
            .unwrap_err()
            .to_string();
        for value in ["info", "warning", "error"] {
            assert!(err.contains(value), "{err}");
        }
    }

    #[test]
    fn no_findings_combines_with_no_kind_flags() {
        assert!(!findings_on(&["mex", "--no-findings", "--no-ttl-low"]));
    }

    #[test]
    fn the_old_opt_in_flag_and_unknown_kinds_are_rejected() {
        assert!(Args::try_parse_from(["mex", "--multicast-storm"]).is_err());
        assert!(Args::try_parse_from(["mex", "--no-bogus"]).is_err());
    }

    #[test]
    fn passive_flag_parses() {
        let args = Args::try_parse_from(["mex"]).unwrap();
        assert!(!args.passive);
        let args = Args::try_parse_from(["mex", "--passive"]).unwrap();
        assert!(args.passive);
    }

    #[test]
    fn interfaces_flag_parses() {
        let args = Args::try_parse_from(["mex"]).unwrap();
        assert!(args.interfaces.is_none());
        let args = Args::try_parse_from(["mex", "-i", "eth0,br0"]).unwrap();
        assert_eq!(
            args.interfaces,
            Some(vec!["eth0".to_string(), "br0".to_string()])
        );
        let args =
            Args::try_parse_from(["mex", "--interfaces", "eth0", "--interfaces", "br0"]).unwrap();
        assert_eq!(
            args.interfaces,
            Some(vec!["eth0".to_string(), "br0".to_string()])
        );
    }

    #[test]
    fn log_file_flag_parses() {
        let args = Args::try_parse_from(["mex"]).unwrap();
        assert!(args.log_file.is_none());
        let args = Args::try_parse_from(["mex", "--log-file", "/tmp/mex.log"]).unwrap();
        assert_eq!(args.log_file.as_deref(), Some("/tmp/mex.log"));
    }

    #[test]
    fn log_level_flag_parses() {
        let args = Args::try_parse_from(["mex"]).unwrap();
        assert!(args.log_level.is_none());
        let args = Args::try_parse_from(["mex", "--log-level", "debug"]).unwrap();
        assert_eq!(args.log_level, Some(log::LevelFilter::Debug));
        let args = Args::try_parse_from(["mex", "--log-level", "TRACE"]).unwrap();
        assert_eq!(args.log_level, Some(log::LevelFilter::Trace));
        assert!(Args::try_parse_from(["mex", "--log-level", "nope"]).is_err());
    }

    #[test]
    fn capture_flags_parse() {
        let args = Args::try_parse_from(["mex"]).unwrap();
        assert!(args.capture.is_none());
        assert_eq!(args.replay_speed, 1.0, "real time by default");
        let args = Args::try_parse_from([
            "mex",
            "--capture",
            "trace.pcap",
            "--replay-speed",
            "0",
            "--capture-iface",
            "br0",
            "--dump-state",
            "-",
        ])
        .unwrap();
        assert_eq!(
            args.capture.as_deref().map(capture::Source::from_arg),
            Some(capture::Source::Path("trace.pcap".into()))
        );
        assert_eq!(args.replay_speed, 0.0);
        assert_eq!(args.capture_iface.as_deref(), Some("br0"));
        assert_eq!(args.dump_state.as_deref(), Some("-"));
        let args = Args::try_parse_from(["mex", "--capture", "-"]).unwrap();
        assert_eq!(
            args.capture.as_deref().map(capture::Source::from_arg),
            Some(capture::Source::Stdin)
        );
    }

    #[test]
    fn replay_anchor_flag_parses() {
        let args = Args::try_parse_from(["mex", "--capture", "t.pcap"]).unwrap();
        assert_eq!(args.replay_anchor, capture::Anchor::Last);
        let args = Args::try_parse_from(["mex", "--capture", "t.pcap", "--replay-anchor", "first"])
            .unwrap();
        assert_eq!(args.replay_anchor, capture::Anchor::First);
        assert!(
            Args::try_parse_from(["mex", "--capture", "t.pcap", "--replay-anchor", "middle"])
                .is_err()
        );
        let err = Args::try_parse_from(["mex", "--replay-anchor", "first"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn capture_refuses_live_interface_selection() {
        let err = Args::try_parse_from(["mex", "--capture", "t.pcap", "-i", "eth0"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn replay_only_flags_need_a_capture() {
        for flags in [
            &["--dump-state", "out.json"][..],
            &["--replay-speed", "2"],
            &["--capture-iface", "br0"],
        ] {
            let err = Args::try_parse_from(std::iter::once("mex").chain(flags.iter().copied()))
                .unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{flags:?}"
            );
        }
    }

    #[test]
    fn replay_speed_must_be_a_non_negative_number() {
        for bad in ["-1", "nan", "inf", "fast"] {
            assert!(
                Args::try_parse_from(["mex", "--capture", "t.pcap", "--replay-speed", bad])
                    .is_err(),
                "{bad}"
            );
        }
        let args =
            Args::try_parse_from(["mex", "--capture", "t.pcap", "--replay-speed", "2.5"]).unwrap();
        assert_eq!(args.replay_speed, 2.5);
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
        let dns = crate::browse::mdns_bytes(&reply);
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

    /// A fresh scratch directory for one test.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mex-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dump_args(input: &std::path::Path, target: &str) -> Args {
        Args::try_parse_from([
            "mex",
            "--capture",
            input.to_str().unwrap(),
            "--replay-speed",
            "0",
            "--dump-state",
            target,
        ])
        .unwrap()
    }

    #[test]
    fn a_capture_replays_to_a_state_dump_file() {
        let pcap = one_packet_pcap();
        let dir = std::env::temp_dir().join(format!("mex-capture-dump-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("in.pcap");
        let output = dir.join("out.json");
        std::fs::write(&input, pcap).unwrap();
        let args = Args::try_parse_from([
            "mex",
            "--capture",
            input.to_str().unwrap(),
            "--replay-speed",
            "0",
            "--dump-state",
            output.to_str().unwrap(),
        ])
        .unwrap();
        let mut stdout = Vec::new();
        let summary = run_capture_dump(&args, &mut stdout).unwrap();
        assert!(summary.contains("1 parsed"), "{summary}");
        assert!(stdout.is_empty(), "the dump went to its file");
        let dump: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(dump["capture"]["parsed"], 1);
        assert_eq!(dump["capture"]["complete"], true);
        assert_eq!(dump["passive"], true);
        assert_eq!(dump["enum_groups"].as_array().map(Vec::len), Some(1));
        assert!(dump["unresolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"].as_str().unwrap().starts_with("Printer")));
    }

    #[test]
    fn a_dump_to_dash_goes_to_stdout() {
        let dir = scratch("capture-stdout");
        let input = dir.join("in.pcap");
        std::fs::write(&input, one_packet_pcap()).unwrap();
        let mut stdout = Vec::new();
        run_capture_dump(&dump_args(&input, "-"), &mut stdout).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.ends_with("}\n"), "one JSON document and a newline");
        let dump: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(dump["capture"]["source"], input.to_str().unwrap());
    }

    #[test]
    fn a_dump_that_cannot_be_written_is_an_error() {
        let dir = scratch("capture-unwritable");
        let input = dir.join("in.pcap");
        std::fs::write(&input, one_packet_pcap()).unwrap();
        // The directory itself: no file can be written there.
        let err = run_capture_dump(&dump_args(&input, dir.to_str().unwrap()), &mut Vec::new())
            .unwrap_err()
            .to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(err.contains("cannot write state dump"), "{err}");
    }

    #[test]
    fn a_replay_stopped_by_an_error_writes_its_dump_and_fails() {
        // A record longer than any frame: the replay stops there.
        let mut pcap = one_packet_pcap();
        pcap.extend([0; 8]);
        pcap.extend(u32::MAX.to_le_bytes());
        pcap.extend(u32::MAX.to_le_bytes());
        let dir = scratch("capture-error");
        let input = dir.join("in.pcap");
        let output = dir.join("out.json");
        std::fs::write(&input, pcap).unwrap();
        let err = run_capture_dump(
            &dump_args(&input, output.to_str().unwrap()),
            &mut Vec::new(),
        )
        .unwrap_err();
        let written = std::fs::read_to_string(&output);
        std::fs::remove_dir_all(&dir).unwrap();
        let err = format!("{err:#}");
        assert!(err.contains("stopped early"), "{err}");
        assert!(err.contains("1 parsed"), "the summary rides along: {err}");
        let dump: serde_json::Value = serde_json::from_str(&written.unwrap()).unwrap();
        assert_eq!(dump["capture"]["complete"], false);
        assert_eq!(dump["capture"]["parsed"], 1);
    }

    #[test]
    fn without_a_capture_nothing_is_replayed() {
        assert!(open_capture(&Args::try_parse_from(["mex"]).unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_missing_capture_file_is_named_in_the_error() {
        let args = Args::try_parse_from(["mex", "--capture", "/nonexistent/x.pcap"]).unwrap();
        let err = format!("{:#}", open_capture(&args).err().unwrap());
        assert!(
            err.contains("cannot open capture /nonexistent/x.pcap"),
            "{err}"
        );
    }

    #[test]
    fn a_pcapng_capture_fails_with_a_conversion_hint() {
        let dir = std::env::temp_dir().join(format!("mex-capture-ng-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("in.pcapng");
        std::fs::write(&input, [0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0]).unwrap();
        let args = Args::try_parse_from(["mex", "--capture", input.to_str().unwrap()]).unwrap();
        let err = format!("{:#}", open_capture(&args).err().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(err.contains("editcap -F pcap"), "{err}");
    }

    #[test]
    fn standard_flags_exist() {
        use clap::error::ErrorKind;
        for flag in ["--help", "-h"] {
            let err = Args::try_parse_from(["mex", flag]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        }
        for flag in ["--version", "-V"] {
            let err = Args::try_parse_from(["mex", flag]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        }
    }

    /// The man page as shipped: `docs/mex.1`.
    const MAN_PAGE: &str = include_str!("../docs/mex.1");

    /// The man page's `.SH <name>` section, up to the next one.
    fn man_section(name: &str) -> &'static str {
        let start = MAN_PAGE
            .find(&format!("\n.SH {name}\n"))
            .unwrap_or_else(|| panic!("docs/mex.1 has no {name} section"));
        let body = &MAN_PAGE[start + 1..];
        let body = &body[body.find('\n').unwrap() + 1..];
        &body[..body.find("\n.SH ").unwrap_or(body.len())]
    }

    /// The `.B` lines that head a section's `.TP` entries, `.B ` cut off.
    fn man_entries(section: &str) -> Vec<&str> {
        man_entries_with_text(section)
            .into_iter()
            .map(|(head, _)| head)
            .collect()
    }

    /// Each `.TP` entry's `.B` head with its text, the text's lines joined
    /// by a space, up to the next request.
    fn man_entries_with_text(section: &str) -> Vec<(&str, String)> {
        let mut entries: Vec<(&str, String)> = Vec::new();
        let mut in_entry = false;
        for line in section.lines() {
            if let Some(head) = line.strip_prefix(".B ") {
                entries.push((head, String::new()));
                in_entry = true;
            } else if line.starts_with('.') {
                in_entry = false;
            } else if in_entry {
                if let Some((_, text)) = entries.last_mut() {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    text.push_str(line);
                }
            }
        }
        entries
    }

    /// Plain text as the man page spells it: roff's minus and arrows.
    fn roff(text: &str) -> String {
        text.chars()
            .map(|c| match c {
                '-' => r"\-".to_string(),
                '←' => r"\(<-".to_string(),
                '→' => r"\(->".to_string(),
                '↑' => r"\(ua".to_string(),
                '↓' => r"\(da".to_string(),
                c => c.to_string(),
            })
            .collect()
    }

    #[test]
    fn man_page_lists_exactly_the_cli_options() {
        use clap::CommandFactory;
        let mut cmd = Args::command();
        cmd.build();
        let kind_flags: HashSet<String> = anomalies::AnomalyKind::ALL
            .into_iter()
            .map(FindingFlags::flag_id)
            .collect();
        // In clap's order; the generated `--no-<kind>` flags share one
        // entry, where the first of them stands.
        let mut expected: Vec<String> = Vec::new();
        let kind_entry = r"\-\-no\-\fIKIND\fR".to_string();
        for arg in cmd.get_arguments() {
            let Some(long) = arg.get_long() else {
                continue;
            };
            if kind_flags.contains(long) {
                if !expected.contains(&kind_entry) {
                    expected.push(kind_entry.clone());
                }
                continue;
            }
            let mut line = String::new();
            if let Some(short) = arg.get_short() {
                line.push_str(&format!(r"\-{short}, "));
            }
            line.push_str(&format!(r"\-\-{}", roff(long)));
            if arg.get_action().takes_values() {
                for value in arg.get_value_names().into_iter().flatten() {
                    line.push_str(&format!(r" \fI{value}\fR"));
                }
            }
            expected.push(line);
        }
        let documented: Vec<String> = man_entries(man_section("OPTIONS"))
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(documented, expected, "docs/mex.1 OPTIONS vs mex --help");
    }

    #[test]
    fn man_page_controls_mirror_the_help_overlay() {
        let app = app::App::new().unwrap();
        let controls = man_section("CONTROLS");
        let mut subsections = controls.split("\n.SS ").skip(1);
        for section in app.help_sections() {
            let sub = subsections
                .next()
                .unwrap_or_else(|| panic!("docs/mex.1 CONTROLS lacks {}", section.title));
            let (title, body) = sub.split_once('\n').unwrap_or((sub, ""));
            assert_eq!(title, section.title, "docs/mex.1 CONTROLS order");
            let expected: Vec<(String, String)> = section
                .rows
                .iter()
                .map(|r| (roff(r.keys), roff(r.action)))
                .collect();
            let documented: Vec<(String, String)> = man_entries_with_text(body)
                .into_iter()
                .map(|(head, text)| (head.to_string(), text))
                .collect();
            assert_eq!(
                documented, expected,
                "docs/mex.1 CONTROLS {} vs the help overlay",
                section.title
            );
        }
        assert_eq!(
            subsections.next(),
            None,
            "docs/mex.1 CONTROLS has extra subsections"
        );
    }

    /// The finding identifiers of the README's Anomalies table, in its
    /// order, each row's `/`-joined kinds in their own order.
    fn readme_finding_kinds() -> Vec<String> {
        let readme = include_str!("../README.md");
        let start = readme
            .find("\n## Anomalies\n")
            .expect("README has an Anomalies section");
        let section = &readme[start + 1..];
        let section = &section[..section[1..].find("\n#").map_or(section.len(), |e| e + 1)];
        section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .flat_map(|l| {
                let cell = l.split(" |").next().unwrap_or("");
                cell.split(" / ")
                    .map(|k| k.trim_matches('`').to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn man_page_lists_every_finding_kind() {
        let readme = readme_finding_kinds();
        let mut sorted = readme.clone();
        sorted.sort();
        let mut kinds: Vec<String> = anomalies::AnomalyKind::ALL
            .into_iter()
            .map(|k| k.as_str().to_string())
            .collect();
        kinds.sort();
        assert_eq!(sorted, kinds, "README Anomalies table vs AnomalyKind::ALL");
        let documented: Vec<&str> = man_entries(man_section("FINDINGS"))
            .into_iter()
            .flat_map(|head| head.split(" / "))
            .collect();
        let expected: Vec<String> = readme.iter().map(|k| roff(k)).collect();
        assert_eq!(
            documented, expected,
            "docs/mex.1 FINDINGS vs the README's Anomalies table"
        );
    }
}
