#!/usr/bin/env bash
# Copyright 2026 hrzlgnm
# SPDX-License-Identifier: MIT

# Fuzz the receive packet decoder: fuzz/run.sh [seconds] [libFuzzer options]
# A failing input is left in fuzz/artifacts/decode/.
set -euo pipefail
cd "$(dirname "$0")/.."

seconds=${1:-60}
# Prebuilt cargo-fuzz defaults to the musl target it was built for.
target=$(rustc +nightly -vV | sed -n 's/^host: //p')

cargo +nightly run --locked --quiet --manifest-path fuzz/Cargo.toml \
    --example seeds -- fuzz/corpus/decode tests/captures/*.pcap

# AddressSanitizer holds back 256 MB of freed memory by default, which alone
# can reach the memory limit below.
export ASAN_OPTIONS="quarantine_size_mb=16${ASAN_OPTIONS:+:$ASAN_OPTIONS}"

# 9000 bytes is the most an mDNS packet may have (RFC 6762 §17).
cargo +nightly fuzz run --target "$target" decode -- \
    -dict=fuzz/decode.dict \
    -max_len=9000 \
    -timeout=1 \
    -rss_limit_mb=512 \
    -max_total_time="$seconds" \
    "${@:2}"
