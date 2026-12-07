// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

use super::*;
use crate::browse::rtype;

/// How a responder said an address type is absent for a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DenialForm {
    /// RFC 6762 §6.1: a hostname-owned NSEC, arriving in the same packet
    /// as the service's SRV for that host, whose bitmap lists the types
    /// that exist; absent address types are denied.
    Rfc,
    /// Older python-zeroconf: an instance-owned NSEC whose bitmap lists
    /// only the *missing* address types (inverted bitmap).
    Legacy,
}

impl DenialForm {
    fn as_str(self) -> &'static str {
        match self {
            DenialForm::Rfc => "rfc",
            DenialForm::Legacy => "legacy",
        }
    }
}

/// A service's own responder said it has no address of `rtype` (A or
/// AAAA): rows of that type stay off this service while it is live.
#[derive(Debug, Clone)]
pub(super) struct AddressDenial {
    /// Lowercased service name in presentation form (`service_key`).
    service: String,
    rtype: u16,
    /// The hostname it applies to (RFC form); `None` for every host of
    /// the service (legacy, instance-owned form).
    host: Option<String>,
    form: DenialForm,
    source: std::net::SocketAddr,
    /// Ingress interface and index of the NSEC it came from, so a
    /// topology-change flush (#533) takes it with the interface.
    iface: String,
    ifindex: u32,
    ttl: u32,
    received_at: Instant,
}

impl AddressDenial {
    fn is_live(&self) -> bool {
        self.ttl > 0 && self.received_at.elapsed().as_secs() <= u64::from(self.ttl)
    }

    /// Whether this denial is about an address of `rtype` owned by `host`.
    pub(super) fn applies_to(&self, rtype: u16, host: &str) -> bool {
        self.rtype == rtype && self.host.as_deref().is_none_or(|h| h == host)
    }

    fn covers(&self, service: &str, rtype: u16, host: &str) -> bool {
        self.service == service && self.applies_to(rtype, host) && self.is_live()
    }
}

/// NSEC address denials (#245): which services a responder said have
/// no A or AAAA. A denied family is filtered from the service's view of
/// its host's rows (`App::service_answers`); the host header still
/// lists the address, straight from the host's own cache rows.
#[derive(Debug, Default)]
pub(super) struct AddressDenials {
    denials: Vec<AddressDenial>,
}

/// What [`AddressDenials::ingest`] changed.
#[derive(Debug, Default)]
pub(super) struct DenialUpdate {
    /// Any denial was added, refreshed or lifted.
    pub(super) changed: bool,
}

impl AddressDenials {
    /// Apply NSEC address denials in a response (#245). Each NSEC states
    /// the full set of types at its owner, so it both adds and lifts:
    /// * RFC form: a hostname-owned NSEC in the same packet as a
    ///   service's SRV for that host denies the address types absent
    ///   from its bitmap and lifts those present, for that service and
    ///   host only;
    /// * legacy form: an instance-owned NSEC whose bitmap holds only A
    ///   and/or AAAA denies the listed types and lifts the others; any
    ///   other instance NSEC (the compliant SRV/TXT form) lifts them all;
    /// * a TTL-0 NSEC withdraws every denial its owner made, with or
    ///   without an SRV in the packet.
    ///
    /// `known` says whether a service key (`service_key`) names a
    /// service or unresolved instance known before this packet.
    pub(super) fn ingest(
        &mut self,
        ev: &browse::Event,
        known: impl Fn(&str) -> bool,
    ) -> DenialUpdate {
        let mut instances: HashSet<String> = HashSet::new();
        let mut update = DenialUpdate::default();
        let srvs: Vec<(String, String)> = ev
            .answers
            .iter()
            .filter(|r| r.rtype == rtype::SRV && r.ttl > 0)
            .filter_map(|r| {
                let target = srv_target(&r.rdata)?.to_ascii_lowercase();
                Some((r.name.trim_end_matches('.').to_ascii_lowercase(), target))
            })
            .collect();
        // This packet's SRVs name instances too (they are filed next).
        instances.extend(srvs.iter().map(|(service, _)| service.clone()));
        // ...and so do its PTR targets and TXT owners (an instance NSEC
        // can arrive with the PTR before any SRV).
        for r in ev.answers.iter().filter(|r| r.ttl > 0) {
            match r.rtype {
                rtype::PTR if !is_enum_name(r.name.trim_end_matches('.')) => {
                    instances.insert(r.rdata.trim_end_matches('.').to_ascii_lowercase());
                }
                rtype::TXT => {
                    instances.insert(r.name.trim_end_matches('.').to_ascii_lowercase());
                }
                _ => {}
            }
        }
        for nsec in ev.answers.iter().filter(|r| r.rtype == rtype::NSEC) {
            let owner = nsec.name.trim_end_matches('.').to_ascii_lowercase();
            let (address, other) = browse::nsec_address_types(&nsec.rdata);
            let denial =
                |service: &str, rtype: u16, host: Option<&str>, form: DenialForm| AddressDenial {
                    service: service.to_string(),
                    rtype,
                    host: host.map(str::to_string),
                    form,
                    source: nsec.source,
                    iface: nsec.iface.clone(),
                    ifindex: nsec.ifindex,
                    ttl: nsec.ttl,
                    received_at: nsec.received_at,
                };
            if nsec.ttl == 0 {
                // Goodbye: lift whatever this owner denied, anywhere.
                let before = self.denials.len();
                self.denials.retain(|d| {
                    d.host.as_deref() != Some(owner.as_str())
                        && !(d.host.is_none() && d.service == owner)
                });
                update.changed |= self.denials.len() != before;
                continue;
            }
            for (service, _) in srvs.iter().filter(|(_, target)| *target == owner) {
                for rtype in [rtype::A, rtype::AAAA] {
                    let d = denial(service, rtype, Some(&owner), DenialForm::Rfc);
                    if address.contains(&rtype) {
                        update.changed |= self.lift(&d);
                    } else {
                        self.apply(d, &mut update);
                    }
                }
            }
            if instances.contains(&owner) || known(&owner) {
                let inverted = !address.is_empty() && !other;
                for rtype in [rtype::A, rtype::AAAA] {
                    let d = denial(&owner, rtype, None, DenialForm::Legacy);
                    if inverted && address.contains(&rtype) {
                        self.apply(d, &mut update);
                    } else {
                        update.changed |= self.lift(&d);
                    }
                }
            }
        }
        update
    }

    /// Drop any denial with the same identity (service, type, host).
    fn lift(&mut self, denial: &AddressDenial) -> bool {
        let before = self.denials.len();
        self.denials.retain(|d| {
            !(d.service == denial.service && d.rtype == denial.rtype && d.host == denial.host)
        });
        self.denials.len() != before
    }

    /// Record (or refresh) one denial. Copies heard on different
    /// interfaces are kept apart, so a topology-change flush of one
    /// interface (#533) leaves the copy another one still hears.
    fn apply(&mut self, denial: AddressDenial, update: &mut DenialUpdate) {
        let before = self.denials.len();
        self.denials.retain(|d| {
            !(d.service == denial.service
                && d.rtype == denial.rtype
                && d.host == denial.host
                && d.iface == denial.iface
                && d.ifindex == denial.ifindex)
        });
        update.changed |= self.denials.len() != before;
        // An NSEC already past its TTL denies nothing: never take live
        // rows away for it.
        if !denial.is_live() {
            return;
        }
        log::debug!(
            "mex: {} denies {} via NSEC ({} form, from {})",
            denial.service,
            browse::rtype_label(denial.rtype),
            denial.form.as_str(),
            denial.source
        );
        self.denials.push(denial);
        update.changed = true;
    }

    /// Live denials of `service` as (address type, host or every host),
    /// each once however many interfaces heard it.
    pub(super) fn denied_types(&self, service: &str) -> Vec<(u16, Option<String>)> {
        self.live_of(service)
            .into_iter()
            .map(|d| (d.rtype, d.host.clone()))
            .collect()
    }

    /// Live denials of `service`, one per (type, host, form): the copy
    /// with the most TTL left when several interfaces heard it.
    fn live_of(&self, service: &str) -> Vec<&AddressDenial> {
        let mut out: Vec<&AddressDenial> = Vec::new();
        for d in self
            .denials
            .iter()
            .filter(|d| d.service == service && d.is_live())
        {
            let left = |d: &AddressDenial| d.received_at + Duration::from_secs(u64::from(d.ttl));
            match out.iter_mut().find(|o| {
                o.rtype == d.rtype && o.host == d.host && o.form.as_str() == d.form.as_str()
            }) {
                Some(o) if left(d) > left(o) => *o = d,
                Some(_) => {}
                None => out.push(d),
            }
        }
        out
    }

    /// Whether a live denial keeps `rtype` addresses of `host` (lowercased)
    /// off `service`.
    pub(super) fn covers(&self, service: &str, rtype: u16, host: &str) -> bool {
        self.denials.iter().any(|d| d.covers(service, rtype, host))
    }

    /// Whether a live denial keeps this address row off `service`.
    pub(super) fn denies(&self, service: &str, rec: &browse::RawRecord) -> bool {
        matches!(rec.rtype, rtype::A | rtype::AAAA) && {
            let host = rec.name.trim_end_matches('.').to_ascii_lowercase();
            self.covers(service, rec.rtype, &host)
        }
    }

    /// Live address denials of one service, for the dump (#245).
    pub(super) fn dump(&self, service: &str) -> Vec<dump::DumpDenial> {
        self.live_of(service)
            .into_iter()
            .map(|d| dump::DumpDenial {
                rtype_str: browse::rtype_label(d.rtype),
                form: d.form.as_str().to_string(),
                host: d.host.clone(),
                source: dump::redact_source(&d.source.to_string()),
                ttl_remaining_secs: u64::from(d.ttl)
                    .saturating_sub(d.received_at.elapsed().as_secs()),
            })
            .collect()
    }

    /// Denials live for their NSEC's TTL and only while their service
    /// (or unresolved instance) does.
    pub(super) fn retain_owned_by(&mut self, owners: &HashSet<String>) {
        self.denials
            .retain(|d| d.is_live() && owners.contains(&d.service));
    }

    /// Drop the denials whose NSEC arrived on the interface `name` (by its
    /// name, or its IPv6 `index` when the name was unresolved), which went
    /// away (#533): they go with the records flushed on that topology
    /// change (RFC 6762 §10.4).
    pub(super) fn flush_on_topology_change(&mut self, name: &str, index: Option<u32>) {
        self.denials.retain(|d| {
            !(d.iface == name || (d.iface.is_empty() && d.ifindex != 0 && index == Some(d.ifindex)))
        });
    }

    /// Drop every denial of `service` (#531): it went gone, so a later
    /// return starts without its previous life's denials, whether or not
    /// an eviction pass runs in between.
    pub(super) fn forget(&mut self, service: &str) {
        self.denials.retain(|d| d.service != service);
    }
}

impl App {
    /// Feed a response's NSEC records to the denials (#245). Nothing
    /// is taken off any service: the rows stay in the host store and
    /// the view filter applies the denial from now on.
    pub(super) fn ingest_address_denials(&mut self, ev: &browse::Event) {
        // Every kept service and unresolved instance, live or gone:
        // denials are filed against these, so a gone service that
        // returns in the same packet keeps its fresh NSEC; one that
        // stays gone drops it at the next eviction (`live_owner_keys`).
        let services = &self.services;
        let unresolved = &self.unresolved_instances;
        let known = |key: &str| {
            services.has_key(key)
                || unresolved
                    .iter()
                    .any(|p| service_key(&p.instance, &p.service_type) == key)
        };
        let update = self.address_denials.ingest(ev, known);
        if update.changed {
            self.touch();
        }
    }
}
