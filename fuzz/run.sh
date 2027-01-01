#!/usr/bin/env bash
# Copyright 2026 hrzlgnm
# SPDX-License-Identifier: MIT

# Fuzz the receive packet decoder: fuzz/run.sh [seconds] [libFuzzer options]
# A failing input is left in fuzz/artifacts/decode/. FUZZ_TOOLCHAIN picks
# another toolchain than `nightly`.
set -euo pipefail
cd "$(dirname "$0")/.."

seconds=${1:-60}
toolchain=${FUZZ_TOOLCHAIN:-nightly}
# Prebuilt cargo-fuzz defaults to the musl target it was built for.
target=$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')

cargo "+$toolchain" run --locked --quiet --manifest-path fuzz/Cargo.toml \
    --example seeds -- fuzz/corpus/decode tests/captures/*.pcap

# 9000 bytes is the most an mDNS packet may have (RFC 6762 §17).
cargo "+$toolchain" fuzz run --target "$target" decode -- \
    -dict=fuzz/decode.dict \
    -max_len=9000 \
    -timeout=1 \
    -rss_limit_mb=512 \
    -max_total_time="$seconds" \
    "${@:2}"
