# Capture snapshots

Real mDNS captures, each with a golden snapshot of what mex reports on
it (#482). `cargo test` replays every `*.pcap` here through the
`--capture` path (`--replay-speed 0`, `multicast-storm` findings
on, interface name `capture`) and compares the replay summary and the
sorted findings with the matching `*.snap`.

A mismatch fails the test with a line diff. When the change is
intended, rewrite the snapshots and commit them with it:

```sh
UPDATE_SNAPSHOTS=1 cargo test capture_snapshots
```

A capture without a snapshot, or a snapshot without a capture, fails
the test too. To add a fixture, drop a classic pcap here (pcapng is
not read: convert with `editcap -F pcap`), run the update, and add a
row below.

Only permissively licensed captures (MIT, BSD) are kept here. Every
fixture is trimmed to mDNS traffic, original timestamps kept:

```sh
tshark -r <upstream capture> -Y 'udp.port==5353' -F pcap -w <fixture>.pcap
```

A capture of a private network is redacted before it is kept, with
`tools/redact_mdns.py`: addresses, MACs, host and instance names,
subtype labels and TXT values are replaced consistently (one original,
one replacement, throughout), so every finding keeps its shape. Check
that the raw and redacted captures replay to the same findings by kind,
and search the redacted bytes for the originals, before committing:

```sh
dumpcap -i <iface> -f 'udp port 5353' -a duration:180 -w raw.pcapng
editcap -F pcap raw.pcapng raw.pcap
python3 tools/redact_mdns.py raw.pcap <fixture>.pcap map.json
```

`map.json` maps each original to its replacement: it undoes the
redaction, so it stays private and is never committed.

## Fixtures

| Fixture | Upstream | License | What it exercises |
|---|---|---|---|
| `zeek-mdns` | [zeek/zeek] `testing/btest/Traces/dns/mdns.pcap` @ `7a1a2c8` | BSD ([zeek-COPYING]) | avahi sends a goodbye, re-probes, and announces again 0.89 s after the goodbye and 1.1 s apart: no rate finding |
| `zeek-mdns-no-assoc` | [zeek/zeek] `testing/btest/Traces/dns/mdns-no-assoc.pcap` @ `385eb58` | BSD ([zeek-COPYING]) | a minimal query and answer exchange |
| `iot-sentinel-dlink-siren-setup-c-5` | [IoT Sentinel] `D-LinkSiren/Setup-C-5-STA.pcap` @ `0ab9dc0` | MIT ([iot-sentinel-LICENSE]) | a D-Link plug re-probing and moving from 192.168.0.60 to 10.10.10.39; A/AAAA/SRV/TXT repeats flagged |
| `iot-sentinel-dlink-siren-setup-c-3` | [IoT Sentinel] `D-LinkSiren/Setup-C-3-STA.pcap` @ `0ab9dc0` | MIT ([iot-sentinel-LICENSE]) | SRV/TXT repeats 0.55 s apart, then goodbyes from the old address (#481) |
| `iot-sentinel-dlink-water-sensor-setup-a-1` | [IoT Sentinel] `D-LinkWaterSensor/Setup-A-1-STA.pcap` @ `0ab9dc0` | MIT ([iot-sentinel-LICENSE]) | repeats on rows that expire before the capture ends (#481) |
| `iot-sentinel-dlink-cam-setup-a-4` | [IoT Sentinel] `D-LinkCam/Setup-A-4-STA.pcap` @ `0ab9dc0` | MIT ([iot-sentinel-LICENSE]) | byte-identical packets 20 µs apart; the busiest fixture |
| `iot-sentinel-hue-bridge-setup-c-12` | [IoT Sentinel] `HueBridge/Setup-C-12-STA.pcap` @ `0ab9dc0` | MIT ([iot-sentinel-LICENSE]) | a Hue bridge probing with the AA bit set; no rate finding |
| `mex-home-network` | recorded for mex: 3 min on a home LAN, a fresh mex browsing for the first 2.5 min, redacted | MIT (this repository's [LICENSE]) | 43 services (AirPlay/RAOP, Google Cast, Matter, Home Assistant, ESPHome, SMB, TR-064, …), a router answering with unicast zone data: TTL mismatches, missing flush bits, unresolved SRV targets, subtype enumeration, known answers ignored, instance NSEC bitmaps, a conflict, an SRV with non-zero priority and weight |
| `ha-fritzbox-query-rate` | recorded while observing an issue on a home network (Fritz!Box and a repeater); source capture `home-assistant-fritzbox-mdns-ping-pong.pcap`. Densified by trimming to the first 12 s (`tshark -Y 'frame.time_epoch >= 1794605669.796289 && frame.time_epoch <= 1794605681.796289'`), then redacted with `tools/redact_mdns.py` (addresses, MACs, host/instance names, subtype labels, TXT values). Answers instance queries for `_fbox._tcp`/`_tr064._tcp` with the AA bit set, missing cache-flush bits, misplaced known answers, an unresolved SRV target and a query burst lasting about 10 s with gaps as short as 4 ms | MIT (this repository's [LICENSE]) | query-rate-limit, query-aa-bit, no-flush, misplaced-known-answer, srv-target, ttl-unstable findings |

The upstream projects' license texts are in `licenses/`. Zeek's
`COPYING` notes that some files may carry their own notices; the two
traces carry none.

Captures under copyleft licenses that were useful for validation
(nfstream `tests/pcaps/mdns.pcap`, nDPI test captures, Wireshark sample
captures) are deliberately not kept here.

[LICENSE]: ../../LICENSE
[zeek/zeek]: https://github.com/zeek/zeek
[IoT Sentinel]: https://github.com/andypitcher/IoT_Sentinel
[zeek-COPYING]: licenses/zeek-COPYING
[iot-sentinel-LICENSE]: licenses/iot-sentinel-LICENSE
