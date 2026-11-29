// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Every per-record check on a host's own records, once per host from the
//! host store (#490): not once per service on the host, and also for a
//! host that announces no service.

use super::host_rate::{a, aaaa, ptr, replay, response, srv, srv_to, unique, HOST, PHONE};
use super::*;
use simple_dns::{rdata, Name, ResourceRecord, CLASS};

/// Services A and B on host.local (no address yet).
fn two_services(srv_ttl: u32) -> Vec<u8> {
    response(vec![
        ptr("A._http._tcp.local"),
        srv_to("A._http._tcp.local", "host.local", srv_ttl),
        ptr("B._http._tcp.local"),
        srv_to("B._http._tcp.local", "host.local", srv_ttl),
    ])
}

fn findings_of(app: &App, kind: anomalies::AnomalyKind) -> Vec<anomalies::Anomaly> {
    app.anomalies()
        .into_iter()
        .filter(|a| a.kind == kind)
        .collect()
}

/// Whether `instance`'s pane shows a `kind` finding under a row of
/// `rtype`.
fn under_row(app: &mut App, instance: &str, kind: anomalies::AnomalyKind, rtype: u16) -> bool {
    select_instance(app, instance);
    let target = app.display_detail().unwrap();
    let rows = app.detail_ordered_answers(&target);
    shown(app)
        .into_iter()
        .any(|(a, row)| a.kind == kind && row.is_some_and(|r| rows[r].rtype == rtype))
}

#[test]
fn an_out_of_band_address_ttl_is_reported_once_on_its_host() {
    let mut app = replay(
        &[
            (0, HOST, two_services(120)),
            (10, HOST, response(vec![a("host.local", HOST, 7300)])),
        ],
        false,
    );
    let high = findings_of(&app, anomalies::AnomalyKind::TtlHigh);
    assert_eq!(high.len(), 1, "once, not per service: {high:#?}");
    assert_eq!(high[0].service, "host.local");
    assert_eq!(high[0].host.as_deref(), Some("host.local"));
    let counts = app.anomaly_counts();
    assert_eq!(counts.get("host.local"), Some(&1), "{counts:?}");
    for instance in ["A", "B"] {
        let id = anomalies::service_id(instance, "_http._tcp.local");
        assert_eq!(counts.get(&id), None, "{instance}'s badge: {counts:?}");
        assert!(
            under_row(
                &mut app,
                instance,
                anomalies::AnomalyKind::TtlHigh,
                rtype::A
            ),
            "{instance}: under the A row"
        );
    }
}

#[test]
fn a_host_with_no_service_gets_its_record_checks_under_unattributed() {
    let app = replay(
        &[(0, PHONE, response(vec![a("phone.local", PHONE, 7300)]))],
        false,
    );
    let high = findings_of(&app, anomalies::AnomalyKind::TtlHigh);
    assert_eq!(high.len(), 1, "{high:#?}");
    assert_eq!(high[0].service, "unattributed");
    assert!(app.has_unattributed());
}

#[test]
fn mixed_address_ttl_bases_are_judged_once_on_their_host() {
    // Two responders announce host.local's AAAA with different TTLs.
    let app = replay(
        &[
            (0, HOST, two_services(120)),
            (10, HOST, response(vec![aaaa("host.local", 120)])),
            (20, PHONE, response(vec![aaaa("host.local", 4500)])),
        ],
        false,
    );
    let unstable = findings_of(&app, anomalies::AnomalyKind::TtlUnstable);
    assert_eq!(unstable.len(), 1, "{unstable:#?}");
    assert_eq!(unstable[0].service, "host.local");
}

#[test]
fn a_too_short_address_ttl_is_reported_once_on_its_host() {
    let app = replay(
        &[
            (0, HOST, two_services(120)),
            (10, HOST, response(vec![a("host.local", HOST, 5)])),
        ],
        false,
    );
    let low = findings_of(&app, anomalies::AnomalyKind::TtlLow);
    assert_eq!(low.len(), 1, "{low:#?}");
    assert_eq!(low[0].service, "host.local");
}

#[test]
fn a_services_own_record_stays_checked_per_service() {
    // Each service's SRV is its own record: one finding each.
    let app = replay(&[(0, HOST, two_services(7300))], false);
    let mut owners: Vec<String> = findings_of(&app, anomalies::AnomalyKind::TtlHigh)
        .into_iter()
        .map(|a| a.service)
        .collect();
    owners.sort();
    assert_eq!(
        owners,
        [
            anomalies::service_id("A", "_http._tcp.local"),
            anomalies::service_id("B", "_http._tcp.local"),
        ]
    );
}

#[test]
fn a_denied_address_is_still_checked_once_on_its_host() {
    // The hostname NSEC arriving with A's SRV denies AAAA to A (#245); the
    // AAAA, out of the TTL band, is still reported, once, on its host.
    let deny_aaaa = unique(ResourceRecord::new(
        Name::new_unchecked("host.local"),
        CLASS::IN,
        120,
        rdata::RData::NSEC(rdata::NSEC {
            next_name: Name::new_unchecked("host.local"),
            type_bit_maps: vec![rdata::NsecTypeBitMap {
                window_block: 0,
                bitmap: vec![0x40].into(),
            }],
        }),
    ));
    let app = replay(
        &[
            (
                0,
                HOST,
                response(vec![
                    ptr("A._http._tcp.local"),
                    srv("A._http._tcp.local", 120),
                    deny_aaaa,
                ]),
            ),
            (10, HOST, response(vec![aaaa("host.local", 7300)])),
        ],
        false,
    );
    let high: Vec<_> = findings_of(&app, anomalies::AnomalyKind::TtlHigh)
        .into_iter()
        .filter(|a| a.rtype == Some(rtype::AAAA))
        .collect();
    assert_eq!(high.len(), 1, "{high:#?}");
    assert_eq!(high[0].service, "host.local");
}

#[test]
fn a_host_nsec_listing_its_addresses_is_no_inverted_instance_bitmap() {
    // RFC form: the host's NSEC lists the types it has (A, AAAA). The
    // inverted-bitmap observation is about instance NSECs only; checked
    // under its own host, a host NSEC must not trip it.
    let host_nsec = unique(ResourceRecord::new(
        Name::new_unchecked("host.local"),
        CLASS::IN,
        120,
        rdata::RData::NSEC(rdata::NSEC {
            next_name: Name::new_unchecked("host.local"),
            type_bit_maps: vec![rdata::NsecTypeBitMap {
                window_block: 0,
                bitmap: vec![0x40, 0x00, 0x00, 0x08].into(),
            }],
        }),
    ));
    let app = replay(
        &[
            (0, HOST, two_services(120)),
            (
                10,
                HOST,
                response(vec![a("host.local", HOST, 120), host_nsec]),
            ),
        ],
        false,
    );
    let inverted = findings_of(&app, anomalies::AnomalyKind::NsecInvertedBitmap);
    assert!(inverted.is_empty(), "{inverted:#?}");
}
