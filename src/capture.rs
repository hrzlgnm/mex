// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Offline capture replay (#471): a classic pcap file read as a passive
//! event source. `pcap` reads the file, `frame` digs the mDNS UDP
//! payload out of each link-layer frame, and the replay thread parses
//! it with `browse::parse_packet_at` and hands the events to the app on
//! the channel the listener would use, then closes it at the end of the
//! capture.
//!
//! Timing: at a non-zero speed each packet is delivered when its scaled
//! offset from the first packet has passed on the wall clock, stamped
//! with that time. At speed 0 everything is delivered at once, stamped so
//! the last packet is now and the others keep their capture offsets
//! before it.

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
    /// Capture timestamps of the first and the latest record, since the
    /// epoch.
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
    /// Time between the first and the latest record.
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

    /// One line for the log and stderr.
    pub fn line(&self, info: &Info) -> String {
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

/// Open the capture and start replaying it. The header is checked here,
/// so a pcapng or unsupported file fails before the TUI starts.
pub fn open(source: &Source, speed: f64, iface: Option<String>) -> Result<Replay> {
    let reader: Box<dyn Read + Send> = match source {
        Source::Stdin => Box::new(std::io::stdin()),
        Source::Path(path) => Box::new(std::io::BufReader::new(
            std::fs::File::open(path)
                .with_context(|| format!("cannot open capture {}", path.display()))?,
        )),
    };
    start(reader, source.label(), speed, iface)
        .with_context(|| format!("cannot replay capture {}", source.label()))
}

/// Start replaying an open capture on its own thread.
pub fn start(
    reader: Box<dyn Read + Send>,
    label: String,
    speed: f64,
    iface: Option<String>,
) -> Result<Replay> {
    let reader = pcap::Reader::new(reader)?;
    let info = Arc::new(Info {
        source: label,
        speed,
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

    /// Deliver each packet once its scaled capture offset has passed.
    fn paced(&self, reader: &mut CaptureReader, speed: f64) -> Result<()> {
        let mut start = None;
        while let Some(record) = reader.next_packet()? {
            let offset = self.note_read(record.ts);
            let target = *start.get_or_insert_with(Instant::now) + offset.div_f64(speed);
            let now = Instant::now();
            if target > now {
                thread::sleep(target - now);
            }
            if !self.deliver(&record.data, target) {
                break;
            }
        }
        Ok(())
    }

    /// Read the whole capture, then deliver it at once with the last
    /// packet stamped now.
    fn fast(&self, reader: &mut CaptureReader) -> Result<()> {
        let mut records = Vec::new();
        let mut failed = None;
        loop {
            match reader.next_packet() {
                Ok(Some(record)) => {
                    let offset = self.note_read(record.ts);
                    records.push((offset, record.data));
                }
                Ok(None) => break,
                // Deliver what was read before the error, as paced
                // replay would have.
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let span = records.iter().map(|(o, _)| *o).max().unwrap_or_default();
        let now = Instant::now();
        let base = now.checked_sub(span);
        if base.is_none() {
            log::warn!(
                "mex: capture spans {:.0}s, more than this clock reaches back; its packets are all stamped now",
                span.as_secs_f64()
            );
        }
        for (offset, data) in records {
            if !self.deliver(&data, base.map_or(now, |b| b + offset)) {
                break;
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Count a record read and return its offset from the first one
    /// (zero for timestamps before it: captures merged out of order).
    fn note_read(&self, ts: Duration) -> Duration {
        let mut offset = Duration::ZERO;
        self.info.update(|s| {
            s.packets += 1;
            let first = *s.first_ts.get_or_insert(ts);
            s.last_ts = Some(s.last_ts.map_or(ts, |l| l.max(ts)));
            offset = ts.saturating_sub(first);
        });
        offset
    }

    /// Classify, parse and send one frame. Returns `false` once the app
    /// is gone.
    fn deliver(&self, data: &[u8], at: Instant) -> bool {
        let datagram = match frame::extract(self.linktype, data) {
            frame::Frame::Mdns(d) => d,
            frame::Frame::Malformed => {
                self.info.update(|s| {
                    s.mdns_candidates += 1;
                    s.malformed += 1;
                });
                return true;
            }
            frame::Frame::Other => {
                self.info.update(|s| s.skipped += 1);
                return true;
            }
        };
        let iface = match (&self.iface, datagram.ifindex) {
            (Some(name), _) => name.clone(),
            (None, Some(idx)) => format!("{DEFAULT_IFACE}{idx}"),
            (None, None) => DEFAULT_IFACE.to_string(),
        };
        let parsed = browse::parse_packet_at(
            datagram.payload,
            datagram.source,
            datagram.dst,
            &iface,
            datagram.ifindex.unwrap_or(0),
            at,
        );
        self.info.update(|s| {
            s.mdns_candidates += 1;
            if parsed.is_some() {
                s.parsed += 1;
            } else {
                s.malformed += 1;
            }
        });
        match parsed {
            Some(ev) => self.tx.send(ev).is_ok(),
            None => {
                // The counter live capture bumps for an undecodable
                // datagram, so diagnostics read the same.
                self.drops.note_malformed(datagram.source);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests;
