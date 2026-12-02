// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Device names behind source addresses (#246): which announced host
//! owns the address a packet came from. Derived on demand from live
//! A/AAAA records; never feeds the analyzer, so finding identity stays
//! keyed on raw source strings.

use crate::browse::rtype;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::browse::RawRecord;

/// Live address announcements: (address, owner name, announcing IP,
/// ingress interface name and index).
pub struct AddressBook {
    entries: Vec<(IpAddr, String, IpAddr, String, u32)>,
    /// Dedup for `entries`: a book is built twice per frame, so adding
    /// must stay linear in the record count.
    seen: HashSet<(IpAddr, String, IpAddr, String, u32)>,
    /// Hosts-pane group keys: preferred when several names tie.
    host_keys: HashSet<String>,
}

/// The device a source address resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceName {
    /// Every candidate owner name (no root dot), preferred first.
    pub names: Vec<String>,
    /// Matched by IPv6 interface ID rather than exactly.
    pub inferred: bool,
}

impl DeviceName {
    /// Short display form: the preferred name's first label (`fritz` for
    /// `fritz.box`, `FritzBoxRepeater` for `FritzBoxRepeater.local`),
    /// `~`-prefixed when inferred.
    pub fn display(&self) -> String {
        let name = self.names.first().map(String::as_str).unwrap_or_default();
        // Names are in presentation form: the first label, escapes dropped.
        let short = crate::browse::presentation_labels(name)
            .into_iter()
            .next()
            .unwrap_or_default();
        if self.inferred {
            format!("~{short}")
        } else {
            short.to_string()
        }
    }

    /// Host id (`anomalies::host_id` form) of the preferred name.
    pub fn host_id(&self) -> String {
        crate::anomalies::host_id(self.names.first().map(String::as_str).unwrap_or_default())
    }
}

impl AddressBook {
    pub fn new(host_keys: HashSet<String>) -> Self {
        Self {
            entries: Vec::new(),
            seen: HashSet::new(),
            host_keys,
        }
    }

    /// Take a record into the book if it is a live A/AAAA announcement.
    pub fn add(&mut self, rec: &RawRecord) {
        if !matches!(rec.rtype, rtype::A | rtype::AAAA) || rec.ttl == 0 {
            return;
        }
        if !rec.is_live() {
            return;
        }
        let Ok(addr) = rec.rdata.trim().parse::<IpAddr>() else {
            return;
        };
        let owner = rec.name.trim_end_matches('.').to_string();
        if owner.is_empty() {
            return;
        }
        let entry = (addr, owner, rec.source.ip(), rec.iface.clone(), rec.ifindex);
        if self.seen.insert(entry.clone()) {
            self.entries.push(entry);
        }
    }

    /// Device behind a source (address plus ingress interface): an exact
    /// match on the interface first, then, for IPv6 link-local sources
    /// only, an interface-ID match against global/ULA AAAA on that same
    /// interface (inferred). Names announced by the source itself win over
    /// third-party (proxy) announcements. No fallback to other
    /// interfaces: without a reliable match on that interface the source
    /// stays unnamed rather than taking a host from another link.
    pub fn resolve(&self, ip: IpAddr, iface: &str, ifindex: u32) -> Option<DeviceName> {
        let exact: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
            .entries
            .iter()
            .filter(|(a, _, _, f, i)| *a == ip && *f == iface && *i == ifindex)
            .collect();
        if !exact.is_empty() {
            return Some(self.rank(ip, exact, false));
        }
        let IpAddr::V6(v6) = ip else {
            return None;
        };
        if !is_link_local(v6) {
            return None;
        }
        let iid = interface_id(v6);
        let inferred: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
            .entries
            .iter()
            .filter(|(a, _, _, f, i)| {
                *f == iface
                    && *i == ifindex
                    && match a {
                        IpAddr::V6(a) => is_global_or_ula(*a) && interface_id(*a) == iid,
                        IpAddr::V4(_) => false,
                    }
            })
            .collect();
        if inferred.is_empty() {
            None
        } else {
            Some(self.rank(ip, inferred, true))
        }
    }

    /// Device behind a source label as findings and rows carry it
    /// (`1.2.3.4:5353`, `…@eth0`, `[fe80::1%2]:5353`, `[fe80::1]:5353%eth0`).
    /// The label carries the interface name but not its index, so this
    /// matches by address and interface name (any index) for display;
    /// the analyzer resolves with the full interface instead. Link-local
    /// sources fall back to an interface-ID match like `resolve` does.
    pub fn resolve_label(&self, label: &str) -> Option<DeviceName> {
        let ip = parse_source_ip(label)?;
        let iface = parse_source_iface(label).unwrap_or_default();
        let scope = parse_source_scope(label).unwrap_or(0);
        // A numeric scope (`[fe80::1%2]:5353`) identifies the interface
        // by index; match entries on that index whatever their name.
        if iface.is_empty() && scope != 0 {
            let exact: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
                .entries
                .iter()
                .filter(|(a, _, _, _, i)| *a == ip && *i == scope)
                .collect();
            if !exact.is_empty() {
                return Some(self.rank(ip, exact, false));
            }
            if let IpAddr::V6(v6) = ip {
                if is_link_local(v6) {
                    let iid = interface_id(v6);
                    let inferred: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
                        .entries
                        .iter()
                        .filter(|(a, _, _, _, i)| {
                            *i == scope
                                && match a {
                                    IpAddr::V6(a) => {
                                        is_global_or_ula(*a) && interface_id(*a) == iid
                                    }
                                    IpAddr::V4(_) => false,
                                }
                        })
                        .collect();
                    if !inferred.is_empty() {
                        return Some(self.rank(ip, inferred, true));
                    }
                }
            }
            return None;
        }
        let exact: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
            .entries
            .iter()
            .filter(|(a, _, _, f, _)| *a == ip && *f == iface)
            .collect();
        if !exact.is_empty() {
            return Some(self.rank(ip, exact, false));
        }
        if let IpAddr::V6(v6) = ip {
            if is_link_local(v6) {
                let iid = interface_id(v6);
                let inferred: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
                    .entries
                    .iter()
                    .filter(|(a, _, _, f, _)| {
                        *f == iface
                            && match a {
                                IpAddr::V6(a) => is_global_or_ula(*a) && interface_id(*a) == iid,
                                IpAddr::V4(_) => false,
                            }
                    })
                    .collect();
                if !inferred.is_empty() {
                    return Some(self.rank(ip, inferred, true));
                }
                // Unnamed link-local labels fall back across interfaces:
                // exact addresses first, then interface-ID matches. An
                // exact address on another link beats an IID correlation
                // (link-local addresses like fe80::1 collide across
                // isolated links); named ones stay strict.
                if iface.is_empty() {
                    let any: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
                        .entries
                        .iter()
                        .filter(|(a, _, _, _, _)| *a == ip)
                        .collect();
                    if !any.is_empty() {
                        return Some(self.rank(ip, any, false));
                    }
                    let any_iid: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
                        .entries
                        .iter()
                        .filter(|(a, _, _, _, _)| match a {
                            IpAddr::V6(a) => is_global_or_ula(*a) && interface_id(*a) == iid,
                            IpAddr::V4(_) => false,
                        })
                        .collect();
                    if !any_iid.is_empty() {
                        return Some(self.rank(ip, any_iid, true));
                    }
                }
            }
        }
        // Unnamed labels (no `@iface`) fall back to any interface, since
        // the display carries no index to tell unnamed links apart; named
        // labels stay strict to their link.
        if !iface.is_empty() {
            return None;
        }
        let any: Vec<&(IpAddr, String, IpAddr, String, u32)> = self
            .entries
            .iter()
            .filter(|(a, _, _, _, _)| *a == ip)
            .collect();
        if any.is_empty() {
            return None;
        }
        Some(self.rank(ip, any, false))
    }

    /// Order candidates: the source's own announcements first, then
    /// Hosts-pane group keys, `.local` names, alphabetical.
    fn rank(
        &self,
        source: IpAddr,
        found: Vec<&(IpAddr, String, IpAddr, String, u32)>,
        inferred: bool,
    ) -> DeviceName {
        let mut ranked: Vec<(bool, bool, bool, String, String)> = Vec::new();
        for (_, owner, announcer, _, _) in found {
            let key = crate::anomalies::host_id(owner);
            let own = *announcer == source;
            if let Some(existing) = ranked.iter_mut().find(|r| r.3 == key) {
                // Same name from several announcers: own announcement wins.
                existing.0 &= !own;
                continue;
            }
            ranked.push((
                !own,
                !self.host_keys.contains(&key),
                !crate::browse::is_local_name(owner),
                key,
                owner.clone(),
            ));
        }
        ranked.sort();
        DeviceName {
            names: ranked.into_iter().map(|r| r.4).collect(),
            inferred,
        }
    }
}

/// Interface name of a source label, when it carries one (`@eth0`,
/// `%eth0`): `None` for bare addresses. The label carries no interface
/// index, so display resolution matches by name only.
pub fn parse_source_iface(label: &str) -> Option<String> {
    let label = label.trim();
    for sep in ['@', '%'] {
        if let Some(at) = label.rfind(sep) {
            let after = &label[at + 1..];
            // A zone (`%2`) or port suffix is not a name; only `@name`
            // and `%name` (non-numeric, no `]` after) count. Scope IDs
            // (`[fe80::1%2]:5353`) parse as part of the address, so they
            // never reach here as a trailing suffix.
            if !after.is_empty()
                && !after.contains(']')
                && !after.contains(':')
                && after.bytes().any(|b| b.is_ascii_alphabetic())
            {
                return Some(after.to_string());
            }
        }
    }
    None
}

/// Numeric scope ID of a source label, when it carries one
/// (`[fe80::1%2]:5353`): the kernel interface index. Named suffixes
/// (`@eth0`, `%eth0`) are names, not scopes, and yield `None` here.
pub fn parse_source_scope(label: &str) -> Option<u32> {
    let label = label.trim();
    if let Ok(SocketAddr::V6(sa)) = label.parse::<SocketAddr>() {
        if sa.scope_id() != 0 {
            return Some(sa.scope_id());
        }
    }
    // Suffix after the port cannot hold a scope; only the address part.
    None
}

/// IP of a source label, ignoring the port and any `@iface` / `%iface`
/// suffix.
pub fn parse_source_ip(label: &str) -> Option<IpAddr> {
    let label = label.trim();
    if let Ok(sa) = label.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    if let Ok(ip) = label.parse::<IpAddr>() {
        return Some(ip);
    }
    // Interface suffix after the port: `addr:port@iface`, `[v6]:port%iface`.
    for sep in ['@', '%'] {
        if let Some(at) = label.rfind(sep) {
            if !label[at..].contains(']') {
                if let Ok(sa) = label[..at].parse::<SocketAddr>() {
                    return Some(sa.ip());
                }
            }
        }
    }
    None
}

fn is_link_local(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

fn is_global_or_ula(a: Ipv6Addr) -> bool {
    !is_link_local(a) && !a.is_loopback() && !a.is_multicast() && !a.is_unspecified()
}

fn interface_id(a: Ipv6Addr) -> u64 {
    (u128::from(a) & u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_labels_parse_to_their_ip() {
        let v4: IpAddr = "192.168.178.109".parse().unwrap();
        let v6: IpAddr = "fe80::ca0e:14ff:feff:416".parse().unwrap();
        assert_eq!(parse_source_ip("192.168.178.109:5353"), Some(v4));
        assert_eq!(parse_source_ip("192.168.178.109:5353@enp0s25"), Some(v4));
        assert_eq!(
            parse_source_ip("[fe80::ca0e:14ff:feff:416%2]:5353"),
            Some(v6)
        );
        assert_eq!(
            parse_source_ip("[fe80::ca0e:14ff:feff:416]:5353%enp0s25"),
            Some(v6)
        );
        assert_eq!(parse_source_ip("self"), None);
    }

    /// A bare link-local label resolves to its exact owner, not to an
    /// IID match on another link: `fe80::1` lives on `Exact.local`
    /// (`eth0`) while `fd00::1` shares its interface ID on
    /// `Other.local` (`eth1`).
    #[test]
    fn bare_link_local_label_prefers_exact_owner_over_iid_match() {
        use crate::browse::{rtype, RawRecord, RecordSection};
        use std::time::Instant;
        fn aaaa(name: &str, addr: &str, source: &str, iface: &str, ifindex: u32) -> RawRecord {
            RawRecord {
                name: name.to_string(),
                owner_labels: vec![],
                ptr_target_labels: None,
                rtype: rtype::AAAA,
                rtype_str: "AAAA".to_string(),
                flush_bit: false,
                qu: false,
                invalid_utf8: false,
                ttl: 120,
                rdata: addr.to_string(),
                wire: Vec::new(),
                source: source.parse().unwrap(),
                iface: iface.to_string(),
                ifindex,
                dst_is_multicast: true,
                section: RecordSection::Answer,
                received_at: Instant::now(),
                trigger: None,
                rdata_digest: None,
                topology_flushed_at: None,
            }
        }
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa(
            "Exact.local.",
            "fe80::1",
            "192.168.1.9:5353",
            "eth0",
            3,
        ));
        book.add(&aaaa(
            "Other.local.",
            "fd00::1",
            "192.168.1.10:5353",
            "eth1",
            4,
        ));
        let found = book.resolve_label("[fe80::1]:5353").expect("resolves");
        assert_eq!(found.names, ["Exact.local".to_string()]);
        assert!(!found.inferred);
    }
}
