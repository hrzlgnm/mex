// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Offline capture replay (#471): a classic pcap file read as a passive
//! event source. `pcap` reads the file, `frame` digs the mDNS UDP
//! payload out of each link-layer frame, and the replay thread parses
//! it with `browse::parse_packet_at` and hands the events to the app on
//! the channel the listener would use, then closes it at the end of the
//! capture.
//!
//! Order: the whole capture is read before any packet is delivered, at
//! every speed, and its mDNS datagrams are delivered in capture-time
//! order, so a merged capture listing a newer packet first still reaches
//! the app with time running forward. Only the datagrams are held in
//! memory, not the rest of the capture's traffic.
//!
//! Timing: at a non-zero speed each packet is delivered when its scaled
//! offset from the earliest packet has passed on the wall clock, stamped
//! with that time. At speed 0 everything is delivered at once, keeping
//! the capture offsets: anchored on the last packet (the default), it is
//! now and the others lie before it; anchored on the first, that one is
//! now and the others lie ahead, in the future.

use std::io::Read;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::browse;

mod frame;
mod pcap;

/// Interface name replayed rows carry when the capture names none and
/// no `--capture-iface` is given.
pub const DEFAULT_IFACE: &str = "capture";

type CaptureReader = pcap::Reader<Box<dyn Read + Send>>;

/// Which packet fast replay (`--replay-speed 0`) stamps now
/// (`--replay-anchor`); the others keep their capture offsets from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Anchor {
    /// The latest packet is now: the end-of-capture state, aged as
    /// captured.
    #[default]
    Last,
    /// The earliest packet is now, later ones ahead of it: they read as
    /// age 0 and start ageing as the clock reaches them, so the capture's
    /// timeline plays out from its start.
    First,
}

impl Anchor {
    pub fn as_str(self) -> &'static str {
        match self {
            Anchor::Last => "last",
            Anchor::First => "first",
        }
    }
}

/// How to replay a capture.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// `--replay-speed`: 1 real time, 0 all at once.
    pub speed: f64,
    /// `--capture-iface`: the interface name rows carry.
    pub iface: Option<String>,
    /// `--replay-anchor`, for speed 0.
    pub anchor: Anchor,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            speed: 1.0,
            iface: None,
            anchor: Anchor::Last,
        }
    }
}

/// Where the capture comes from (`--capture <PATH|->`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Stdin,
    Path(PathBuf),
}

impl Source {
    pub fn from_arg(arg: &str) -> Self {
        if arg == "-" {
            Source::Stdin
        } else {
            Source::Path(PathBuf::from(arg))
        }
    }

    pub fn label(&self) -> String {
        match self {
            Source::Stdin => "stdin".to_string(),
            Source::Path(p) => p.display().to_string(),
        }
    }
}

/// What a replay has read so far, final once `complete` (or `error`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    /// Records read from the capture.
    pub packets: u64,
    /// UDP datagrams sent to port 5353.
    pub mdns_candidates: u64,
    /// Candidates that parsed into an event.
    pub parsed: u64,
    /// Candidates that did not: cut short, or not a DNS message.
    pub malformed: u64,
    /// Everything else: not IP/UDP, another port, fragments.
    pub skipped: u64,
    /// Capture timestamps of the earliest and the latest record, since
    /// the epoch (a merged capture may list them out of order).
    pub first_ts: Option<Duration>,
    pub last_ts: Option<Duration>,
    /// The whole capture was read and delivered.
    pub complete: bool,
    /// The capture ended inside a record.
    pub truncated: bool,
    /// A read error that ended the replay early.
    pub error: Option<String>,
}

impl Summary {
    /// Time between the earliest and the latest record.
    pub fn span(&self) -> Duration {
        match (self.first_ts, self.last_ts) {
            (Some(first), Some(last)) => last.saturating_sub(first),
            _ => Duration::ZERO,
        }
    }

    /// Wall-clock time of a capture timestamp.
    pub fn wall_clock(ts: Duration) -> SystemTime {
        UNIX_EPOCH + ts
    }

    fn line(&self, info: &Info) -> String {
        let mut line = format!(
            "capture {}: {} packets read, {} mDNS candidates, {} parsed, {} malformed, {} skipped; link type {} ({}), span {:.3}s, replay speed {}",
            info.source,
            self.packets,
            self.mdns_candidates,
            self.parsed,
            self.malformed,
            self.skipped,
            info.linktype_name,
            info.linktype_code,
            self.span().as_secs_f64(),
            info.speed,
        );
        if info.speed == 0.0 && info.anchor == Anchor::First {
            line.push_str(", first packet now");
        }
        if self.truncated {
            line.push_str("; capture ends mid-record");
        }
        if let Some(e) = &self.error {
            line.push_str(&format!("; stopped early: {e}"));
        }
        line
    }
}

/// What a replay is: fixed metadata plus the live summary.
#[derive(Debug)]
pub struct Info {
    pub source: String,
    pub speed: f64,
    pub anchor: Anchor,
    pub linktype_name: &'static str,
    pub linktype_code: u32,
    summary: Mutex<Summary>,
}

impl Info {
    pub fn summary(&self) -> Summary {
        self.summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The summary as one line, for the log and stderr.
    pub fn line(&self) -> String {
        self.summary().line(self)
    }

    /// The read error that ended the replay early, if one did.
    pub fn error(&self) -> Option<String> {
        self.summary().error
    }

    fn update(&self, f: impl FnOnce(&mut Summary)) {
        let mut guard = self
            .summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard);
    }
}

/// A running replay: the events, the malformed-packet counter the app's
/// diagnostics read, and the metadata.
pub struct Replay {
    pub events: mpsc::Receiver<browse::Event>,
    pub drops: Arc<browse::DropStats>,
    pub info: Arc<Info>,
}

/// Open the capture and start replaying it, `stdin` standing in for the
/// process's own for `Source::Stdin`. The header is checked here, so a
/// pcapng or unsupported file fails before the TUI starts.
pub fn open(source: &Source, options: Options, stdin: Box<dyn Read + Send>) -> Result<Replay> {
    let reader: Box<dyn Read + Send> = match source {
        Source::Stdin => stdin,
        Source::Path(path) => Box::new(std::io::BufReader::new(
            std::fs::File::open(path)
                .with_context(|| format!("cannot open capture {}", path.display()))?,
        )),
    };
    start(reader, source.label(), options)
        .with_context(|| format!("cannot replay capture {}", source.label()))
}

/// Start replaying an open capture on its own thread.
pub fn start(reader: Box<dyn Read + Send>, label: String, options: Options) -> Result<Replay> {
    let reader = pcap::Reader::new(reader)?;
    let Options {
        speed,
        iface,
        anchor,
    } = options;
    let info = Arc::new(Info {
        source: label,
        speed,
        anchor,
        linktype_name: reader.linktype().name(),
        linktype_code: reader.linktype_code(),
        summary: Mutex::new(Summary::default()),
    });
    let drops = Arc::new(browse::DropStats::default());
    let (tx, events) = mpsc::channel();
    let player = Player {
        linktype: reader.linktype(),
        iface,
        info: info.clone(),
        drops: drops.clone(),
        tx,
    };
    thread::spawn(move || player.run(reader, speed));
    Ok(Replay {
        events,
        drops,
        info,
    })
}

/// Where fast replay puts the capture's earliest packet: `span` before
/// `now`, so the latest one lands now. `None` when the clock cannot reach
/// back that far (an unsigned clock's origin, e.g. boot); the packets are
/// then all stamped now, logged once.
fn fast_base(now: Instant, span: Duration) -> Option<Instant> {
    let base = now.checked_sub(span);
    if base.is_none() {
        log::warn!(
            "mex: capture spans {:.0}s, more than this clock reaches back; its packets are all stamped now",
            span.as_secs_f64()
        );
    }
    base
}

/// A capture read whole (`Player::read_all`): its mDNS datagrams in
/// capture-time order, with their capture timestamps, the earliest and
/// latest timestamp of any record, and the read error that ended it early.
struct Capture {
    candidates: Vec<(Duration, Candidate)>,
    span: Option<(Duration, Duration)>,
    failed: Option<anyhow::Error>,
}

/// Sleep until `at`, at once when it has passed.
fn sleep_until(at: Instant) {
    let now = Instant::now();
    if at > now {
        thread::sleep(at - now);
    }
}

/// An mDNS datagram taken out of its frame, waiting for its receive time.
struct Candidate {
    source: std::net::SocketAddr,
    dst: std::net::IpAddr,
    ifindex: Option<u32>,
    payload: Vec<u8>,
}

struct Player {
    linktype: pcap::LinkType,
    iface: Option<String>,
    info: Arc<Info>,
    drops: Arc<browse::DropStats>,
    tx: mpsc::Sender<browse::Event>,
}

impl Player {
    /// Replay the capture; returning drops the sender, which tells the
    /// app the replay is over (the app logs the summary then).
    fn run(self, mut reader: CaptureReader, speed: f64) {
        let outcome = if speed > 0.0 {
            self.paced(&mut reader, speed)
        } else {
            self.fast(&mut reader)
        };
        let truncated = reader.truncated();
        self.info.update(|s| {
            s.truncated = truncated;
            match outcome {
                Ok(()) => s.complete = true,
                Err(e) => s.error = Some(format!("{e:#}")),
            }
        });
    }

    /// Deliver each packet once its scaled capture offset from the
    /// capture's earliest packet has passed, in capture-time order: the
    /// whole capture is read first (`read_all`), so a merged capture
    /// listing a newer packet first still replays with time running
    /// forward.
    fn paced(&self, reader: &mut CaptureReader, speed: f64) -> Result<()> {
        let Capture {
            candidates,
            span,
            failed,
        } = self.read_all(reader);
        let (earliest, latest) = span.unwrap_or_default();
        let start = Instant::now();
        // A tiny speed scales an offset past any clock.
        let target = |ts: Duration| -> Result<Instant> {
            let offset = ts - earliest;
            Duration::try_from_secs_f64(offset.as_secs_f64() / speed)
                .ok()
                .and_then(|scaled| start.checked_add(scaled))
                .with_context(|| {
                    format!(
                        "replay speed {speed} puts a packet {:.3}s into the capture beyond the clock",
                        offset.as_secs_f64()
                    )
                })
        };
        for (ts, candidate) in candidates {
            let at = target(ts)?;
            sleep_until(at);
            if !self.deliver(candidate, at) {
                return Ok(());
            }
        }
        // A capture ending in other traffic still lasts its whole span.
        sleep_until(target(latest)?);
        failed.map_or(Ok(()), Err)
    }

    /// Read the whole capture, then deliver its mDNS datagrams at once,
    /// in capture-time order, each stamped its capture offset from the
    /// anchor packet, which is now.
    fn fast(&self, reader: &mut CaptureReader) -> Result<()> {
        let Capture {
            candidates,
            span,
            failed,
        } = self.read_all(reader);
        let (earliest, latest) = span.unwrap_or_default();
        let now = Instant::now();
        let base = match self.info.anchor {
            Anchor::Last => fast_base(now, latest - earliest),
            Anchor::First => Some(now),
        };
        for (ts, candidate) in candidates {
            if !self.deliver(candidate, base.map_or(now, |b| b + (ts - earliest))) {
                break;
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Read the whole capture before any of it is delivered, at every
    /// speed: a merged capture may list a newer packet first, and ingest
    /// has no clock of its own, so time must run forward in what it gets.
    /// Only the mDNS datagrams are held, in capture-time order (stable, so
    /// packets of one instant keep their order), not the frames around
    /// them. A read error ends the reading; what was read before it is
    /// still delivered.
    fn read_all(&self, reader: &mut CaptureReader) -> Capture {
        let mut candidates = Vec::new();
        let mut span: Option<(Duration, Duration)> = None;
        let mut failed = None;
        loop {
            match reader.next_packet() {
                Ok(Some(record)) => {
                    self.note_read(record.ts);
                    span = Some(span.map_or((record.ts, record.ts), |(lo, hi)| {
                        (lo.min(record.ts), hi.max(record.ts))
                    }));
                    if let Some(candidate) = self.classify(&record.data) {
                        candidates.push((record.ts, candidate));
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        candidates.sort_by_key(|(ts, _)| *ts);
        Capture {
            candidates,
            span,
            failed,
        }
    }

    /// Count a record read and widen the capture's time span.
    fn note_read(&self, ts: Duration) {
        self.info.update(|s| {
            s.packets += 1;
            s.first_ts = Some(s.first_ts.map_or(ts, |f| f.min(ts)));
            s.last_ts = Some(s.last_ts.map_or(ts, |l| l.max(ts)));
        });
    }

    /// The mDNS datagram in a frame, if any; everything else is counted
    /// here, as skipped or malformed.
    fn classify(&self, data: &[u8]) -> Option<Candidate> {
        match frame::extract(self.linktype, data) {
            frame::Frame::Mdns(d) => Some(Candidate {
                source: d.source,
                dst: d.dst,
                ifindex: d.ifindex,
                payload: d.payload.to_vec(),
            }),
            frame::Frame::Malformed(source) => {
                self.note_malformed(source);
                None
            }
            frame::Frame::Other => {
                self.info.update(|s| s.skipped += 1);
                None
            }
        }
    }

    /// Parse and send one datagram, received `at`. Returns `false` once
    /// the app is gone.
    fn deliver(&self, candidate: Candidate, at: Instant) -> bool {
        let iface = match (&self.iface, candidate.ifindex) {
            (Some(name), _) => name.clone(),
            (None, Some(idx)) => format!("{DEFAULT_IFACE}{idx}"),
            (None, None) => DEFAULT_IFACE.to_string(),
        };
        let parsed = browse::parse_packet_at(
            &candidate.payload,
            candidate.source,
            candidate.dst,
            &iface,
            candidate.ifindex.unwrap_or(0),
            at,
        );
        match parsed {
            Some(ev) => {
                self.info.update(|s| {
                    s.mdns_candidates += 1;
                    s.parsed += 1;
                });
                self.tx.send(ev).is_ok()
            }
            None => {
                self.note_malformed(candidate.source);
                true
            }
        }
    }

    /// An mDNS candidate mex cannot read: counted in the summary and in
    /// the counter live capture bumps for an undecodable datagram, so
    /// the two agree.
    fn note_malformed(&self, source: std::net::SocketAddr) {
        self.info.update(|s| {
            s.mdns_candidates += 1;
            s.malformed += 1;
        });
        self.drops.note_malformed(source);
    }
}

#[cfg(test)]
mod tests;
