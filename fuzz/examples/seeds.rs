// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Writes the mDNS packets of pcap captures as fuzzing seeds, one file
//! each: `seeds <directory> <capture>...`

use std::path::PathBuf;

use anyhow::{Context, Result};

#[allow(dead_code)]
#[path = "../../src/capture"]
mod capture {
    pub mod frame;
    pub mod pcap;
}
use capture::{frame, pcap};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let out = args.next().context("no output directory given")?;
    std::fs::create_dir_all(&out)?;
    let mut count = 0;
    for path in args {
        let file = std::fs::File::open(&path).with_context(|| format!("opening {path:?}"))?;
        let mut reader = pcap::Reader::new(std::io::BufReader::new(file))?;
        let linktype = reader.linktype();
        while let Some(record) = reader.next_packet()? {
            if let frame::Frame::Mdns(datagram) = frame::extract(linktype, &record.data) {
                std::fs::write(out.join(format!("seed-{count:05}")), datagram.payload)?;
                count += 1;
            }
        }
    }
    println!("{count} seeds in {}", out.display());
    Ok(())
}
