# Capture snapshots

Real mDNS captures, each with a golden snapshot of what mex reports on
it (#482). `cargo test` replays every `*.pcap` here through the
`--capture` path (`--replay-speed 0`, `multicast-rate-limit` findings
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

The upstream projects' license texts are in `licenses/`. Zeek's
`COPYING` notes that some files may carry their own notices; the two
traces carry none.

Captures under copyleft licenses that were useful for validation
(nfstream `tests/pcaps/mdns.pcap`, nDPI test captures, Wireshark sample
captures) are deliberately not kept here.

[zeek/zeek]: https://github.com/zeek/zeek
[IoT Sentinel]: https://github.com/andypitcher/IoT_Sentinel
[zeek-COPYING]: licenses/zeek-COPYING
[iot-sentinel-LICENSE]: licenses/iot-sentinel-LICENSE
