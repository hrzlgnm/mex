// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Apple-shaped traffic, synthesized (no third-party capture carries it
//! under a permissive license): the record layout mDNSResponder announces,
//! as seen in real captures. A host NSEC listing `A AAAA`, several AAAAs,
//! reverse-mapping PTRs and NSECs, `_device-info`, instance NSECs listing
//! `TXT SRV`. The capture snapshots pin rate findings on real traffic;
//! these pin every check on this shape, so a check that starts misreading
//! it (e.g. a host NSEC taken for an inverted instance bitmap) fails here.

use super::host_rate::{probe, replay, unique};
use super::*;
use simple_dns::{rdata, Name, Packet, ResourceRecord, CLASS};

const MAC: [u8; 4] = [192, 168, 1, 40];
const PHONE: [u8; 4] = [192, 168, 1, 41];

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn name(s: &str) -> Name<'static> {
    Name::new_unchecked(leak(s.to_string()))
}

fn rr(owner: &str, ttl: u32, data: rdata::RData<'static>) -> ResourceRecord<'static> {
    ResourceRecord::new(name(owner), CLASS::IN, ttl, data)
}

/// An NSEC naming itself next, with a type bitmap for `types` (window 0).
fn nsec(owner: &str, ttl: u32, types: &[u16]) -> ResourceRecord<'static> {
    let mut bitmap = vec![0u8; usize::from(types.iter().max().unwrap() / 8 + 1)];
    for &t in types {
        bitmap[usize::from(t / 8)] |= 0x80 >> (t % 8);
    }
    unique(rr(
        owner,
        ttl,
        rdata::RData::NSEC(rdata::NSEC {
            next_name: name(owner),
            type_bit_maps: vec![rdata::NsecTypeBitMap {
                window_block: 0,
                bitmap: bitmap.into(),
            }],
        }),
    ))
}

fn v4_reverse(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}.in-addr.arpa", ip[3], ip[2], ip[1], ip[0])
}

fn v6_reverse(ip: &str) -> String {
    let ip: std::net::Ipv6Addr = ip.parse().unwrap();
    let hex: String = ip.octets().iter().map(|b| format!("{b:02x}")).collect();
    let mut labels: Vec<String> = hex.chars().rev().map(String::from).collect();
    labels.push("ip6.arpa".to_string());
    labels.join(".")
}

/// A host as mDNSResponder announces it: its address records (cache-flush),
/// a reverse PTR per address, and in the additional section the host
/// NSEC (`A AAAA`) and a reverse NSEC (`PTR`) per address.
struct Host {
    name: &'static str,
    v4: [u8; 4],
    v6: Vec<&'static str>,
}

impl Host {
    fn answers(&self) -> Vec<ResourceRecord<'static>> {
        let mut out = vec![unique(rr(
            self.name,
            120,
            rdata::RData::A(rdata::A {
                address: u32::from(std::net::Ipv4Addr::from(self.v4)),
            }),
        ))];
        for ip in &self.v6 {
            out.push(unique(rr(
                self.name,
                120,
                rdata::RData::AAAA(rdata::AAAA {
                    address: u128::from(ip.parse::<std::net::Ipv6Addr>().unwrap()),
                }),
            )));
        }
        for reverse in self.reverse_names() {
            out.push(unique(rr(
                &reverse,
                120,
                rdata::RData::PTR(name(self.name).into()),
            )));
        }
        out
    }

    fn additionals(&self) -> Vec<ResourceRecord<'static>> {
        let mut out = vec![nsec(self.name, 120, &[rtype::A, rtype::AAAA])];
        for reverse in self.reverse_names() {
            out.push(nsec(&reverse, 120, &[rtype::PTR]));
        }
        out
    }

    fn reverse_names(&self) -> Vec<String> {
        std::iter::once(v4_reverse(self.v4))
            .chain(self.v6.iter().map(|ip| v6_reverse(ip)))
            .collect()
    }

    /// The host's records it proposes when probing: addresses only.
    fn proposed(&self) -> Vec<ResourceRecord<'static>> {
        self.answers()
            .into_iter()
            .filter(|r| matches!(r.rdata, rdata::RData::A(_) | rdata::RData::AAAA(_)))
            .collect()
    }
}

/// One service instance as announced: shared PTR, SRV and TXT (cache-
/// flush), and an instance NSEC (`TXT SRV`) in the additional section.
struct Service {
    instance: &'static str,
    service_type: &'static str,
    port: u16,
    txt: &'static str,
}

impl Service {
    fn full(&self) -> String {
        format!("{}.{}", self.instance, self.service_type)
    }

    fn answers(&self, host: &Host) -> Vec<ResourceRecord<'static>> {
        let full = self.full();
        vec![
            rr(
                self.service_type,
                4500,
                rdata::RData::PTR(name(&full).into()),
            ),
            unique(rr(
                &full,
                120,
                rdata::RData::SRV(rdata::SRV {
                    priority: 0,
                    weight: 0,
                    port: self.port,
                    target: name(host.name),
                }),
            )),
            unique(rr(&full, 4500, txt(self.txt))),
        ]
    }

    fn additionals(&self) -> Vec<ResourceRecord<'static>> {
        vec![nsec(&self.full(), 4500, &[rtype::TXT, rtype::SRV])]
    }
}

fn txt(pair: &'static str) -> rdata::RData<'static> {
    let mut t = rdata::TXT::new();
    t.add_string(pair).unwrap();
    rdata::RData::TXT(t)
}

fn announcement(
    answers: Vec<ResourceRecord<'static>>,
    additionals: Vec<ResourceRecord<'static>>,
) -> Vec<u8> {
    let mut p = Packet::new_reply(0);
    p.set_flags(simple_dns::PacketFlag::AUTHORITATIVE_ANSWER);
    p.answers = answers;
    p.additional_records = additionals;
    p.build_bytes_vec().unwrap()
}

fn mac() -> Host {
    Host {
        name: "Bryans-iMac.local",
        v4: MAC,
        v6: vec!["fe80::1c2b:3d4e:5f60:7182", "2001:db8::1c2b:3d4e:5f60:7182"],
    }
}

fn mac_services() -> Vec<Service> {
    vec![
        Service {
            instance: "Bryans iMac",
            service_type: "_companion-link._tcp.local",
            port: 49152,
            txt: "rpVr=360.4",
        },
        Service {
            instance: "Bryans iMac",
            service_type: "_airplay._tcp.local",
            port: 7000,
            txt: "model=iMac17,1",
        },
    ]
}

fn mac_announcement() -> Vec<u8> {
    let host = mac();
    let services = mac_services();
    let mut answers: Vec<_> = services.iter().flat_map(|s| s.answers(&host)).collect();
    // Device info: a TXT only, no PTR or SRV.
    answers.push(unique(rr(
        "Bryans iMac._device-info._tcp.local",
        4500,
        txt("model=iMac17,1"),
    )));
    answers.extend(host.answers());
    let mut additionals: Vec<_> = services.iter().flat_map(Service::additionals).collect();
    additionals.extend(host.additionals());
    announcement(answers, additionals)
}

fn phone() -> Host {
    Host {
        name: "Cs-iPhone.local",
        v4: PHONE,
        v6: vec!["fe80::da9e:3fff:fe65:955a"],
    }
}

fn phone_announcement() -> Vec<u8> {
    let host = phone();
    announcement(host.answers(), host.additionals())
}

/// Probes at 0, 250 and 500 ms, then announcements `gap_ms` apart.
fn probe_then_announce(
    src: [u8; 4],
    host: &Host,
    announce: fn() -> Vec<u8>,
    gap_ms: u64,
) -> Vec<(u64, [u8; 4], Vec<u8>)> {
    let mut packets: Vec<_> = [0, 250, 500]
        .into_iter()
        .map(|ms| (ms, src, probe(host.name, host.proposed())))
        .collect();
    packets.push((750, src, announce()));
    packets.push((750 + gap_ms, src, announce()));
    packets
}

/// Every finding as `kind owner record type`, sorted.
fn all_findings(app: &App) -> Vec<String> {
    let mut out: Vec<String> = app
        .anomalies()
        .into_iter()
        .map(|a| {
            format!(
                "{} {} {} {}",
                a.kind.as_str(),
                a.service,
                a.record_name.unwrap_or_default(),
                a.rtype_str.unwrap_or_default()
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_mac_announcing_services_draws_no_finding() {
    let app = replay(
        &probe_then_announce(MAC, &mac(), mac_announcement, 1000),
        true,
    );
    assert_eq!(app.services().len(), 2, "both services found");
    // The whole shape was taken in, every row under its own owner: the
    // host's A, two AAAAs and NSEC, a reverse PTR and NSEC per address,
    // each instance's SRV, TXT and NSEC, the device-info TXT, and the
    // type PTRs.
    let dump: serde_json::Value = serde_json::from_str(&app.state_dump_json().unwrap()).unwrap();
    let mut stored: Vec<String> =
        dump["records"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(store, entries)| {
                entries.as_array().unwrap().iter().flat_map(move |e| {
                    let owner = e["owner"].as_str().unwrap().to_string();
                    e["answers"].as_array().unwrap().iter().map(move |r| {
                        format!("{store} {owner} {}", r["rtype_str"].as_str().unwrap())
                    })
                })
            })
            .collect();
    stored.sort();
    let mut expected = vec![
        "hosts bryans-imac.local A".to_string(),
        "hosts bryans-imac.local AAAA".to_string(),
        "hosts bryans-imac.local AAAA".to_string(),
        "hosts bryans-imac.local NSEC".to_string(),
        "instances bryans imac._device-info._tcp.local TXT".to_string(),
    ];
    for reverse in mac().reverse_names() {
        expected.push(format!("hosts {reverse} PTR"));
        expected.push(format!("hosts {reverse} NSEC"));
    }
    for service in mac_services() {
        let full = service.full().to_ascii_lowercase();
        for rtype in ["SRV", "TXT", "NSEC"] {
            expected.push(format!("instances {full} {rtype}"));
        }
        expected.push(format!("ptr {} PTR", service.service_type));
    }
    expected.sort();
    assert_eq!(stored, expected);
    assert_eq!(all_findings(&app), Vec::<String>::new());
}

#[test]
fn an_iphone_announcing_only_its_host_draws_no_finding() {
    let app = replay(
        &probe_then_announce(PHONE, &phone(), phone_announcement, 1000),
        true,
    );
    assert_eq!(all_findings(&app), Vec::<String>::new());
}

#[test]
fn an_iphone_re_announcing_too_soon_is_flagged_once_per_record() {
    // The second announcement 0.107 s after the first, as an iPad in a
    // real capture did: every record it repeats is flagged once, under
    // unattributed (no service claims the host), reverse rows included.
    let app = replay(
        &probe_then_announce(PHONE, &phone(), phone_announcement, 107),
        true,
    );
    let reverse4 = v4_reverse(PHONE);
    let reverse6 = v6_reverse("fe80::da9e:3fff:fe65:955a");
    let mut expected = vec![
        "multicast-rate-limit unattributed Cs-iPhone.local. A".to_string(),
        "multicast-rate-limit unattributed Cs-iPhone.local. AAAA".to_string(),
        "multicast-rate-limit unattributed Cs-iPhone.local. NSEC".to_string(),
        format!("multicast-rate-limit unattributed {reverse4}. PTR"),
        format!("multicast-rate-limit unattributed {reverse4}. NSEC"),
        format!("multicast-rate-limit unattributed {reverse6}. PTR"),
        format!("multicast-rate-limit unattributed {reverse6}. NSEC"),
    ];
    expected.sort();
    assert_eq!(all_findings(&app), expected);
}
