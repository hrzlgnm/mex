// Copyright 2026 hrzlgnm
// SPDX-License-Identifier: MIT

//! Device names behind source addresses (#246): which announced host
//! owns the address a packet came from. Derived on demand from live
//! A/AAAA records; never feeds the analyzer, so finding identity stays
//! keyed on raw source strings.

use crate::browse::rtype;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::browse::RawRecord;

/// Live address announcements: (address, owner name, announcing IP,
/// ingress interface name and index).
pub struct AddressBook {
    entries: Vec<(IpAddr, String, IpAddr, String, u32)>,
    /// Remaining TTL of each `entries` row, kept as the latest
    /// announcement said it: the overlay's liveness basis.
    ttl: Vec<u32>,
    /// Dedup for `entries`, pointing at the row to refresh: a book is
    /// built twice per frame, so adding must stay linear in the record
    /// count.
    seen: HashMap<(IpAddr, String, IpAddr, String, u32), usize>,
    /// Link-local sources heard, by (interface name, index, interface
    /// ID): evidence that a global/ULA entry really is reachable by
    /// interface-ID inference, rather than a hypothetical correlation.
    link_local_sources: HashSet<(String, u32, u64)>,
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

/// One address the book knows on one ingress interface (#575): every
/// owner name that announced it, ranked as `resolve` ranks them for a
/// source at that address. Render-ready, rebuilt on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressEntry {
    /// The announced address.
    pub address: IpAddr,
    /// Ingress interface name, empty when the packet carried none.
    pub iface: String,
    /// Ingress interface index.
    pub ifindex: u32,
    /// Owner names, preferred first.
    pub owners: Vec<AddressOwner>,
    /// The longest remaining TTL among the owners' announcements: how
    /// long the row stays live (the book only files live A/AAAA records).
    pub ttl_remaining_secs: u32,
    /// A link-local source actually heard on this interface sharing the
    /// interface ID of a global/ULA address: the `~` display form. `None`
    /// when no such source was heard, so the marker never claims a
    /// correlation the book cannot know.
    pub inferred_from: Option<Ipv6Addr>,
    /// Other ingress interfaces the same address was announced on: what
    /// a bare (interface-less) source label's cross-interface fallback
    /// can reach; an unnamed one reads `if#<index>`.
    pub also_on: Vec<String>,
}

impl AddressEntry {
    /// Short display form of the preferred owner: its first label.
    pub fn display(&self) -> String {
        let name = self
            .owners
            .first()
            .map(|o| o.name.as_str())
            .unwrap_or_default();
        crate::browse::presentation_labels(name)
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    /// The ingress interface as source labels spell it: `@eth0` (or
    /// `%eth0` for a link-local address) with the kernel index in
    /// brackets, so the name-matched form and the numeric-scope form stay
    /// distinguishable. `if#2` when the name never resolved.
    pub fn iface_text(&self) -> String {
        if self.iface.is_empty() {
            return link_name(&self.iface, self.ifindex);
        }
        let sep = match self.address {
            IpAddr::V6(v6) if is_link_local(v6) => '%',
            _ => '@',
        };
        match self.ifindex {
            0 => format!("{sep}{}", self.iface),
            index => format!("{sep}{}[{index}]", self.iface),
        }
    }

    /// An announcing source as panes spell it: the address with the
    /// ingress interface, `@iface` (`%iface` for a link-local IPv6
    /// source), bare when the interface never resolved.
    pub fn source_text(&self, owner: &AddressOwner) -> String {
        if self.iface.is_empty() {
            return owner.announcer.to_string();
        }
        let sep = match owner.announcer {
            IpAddr::V6(v6) if is_link_local(v6) => '%',
            _ => '@',
        };
        format!("{}{sep}{}", owner.announcer, self.iface)
    }
}

/// One owner name of an [`AddressEntry`], with the announcement behind
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressOwner {
    /// Owner name, presentation form, no root dot.
    pub name: String,
    /// Source address of the announcement: the owner itself, or another
    /// address announcing it.
    pub announcer: IpAddr,
    /// The announcement came from the claimed address itself. The
    /// converse says nothing about the device: a multi-homed device can
    /// announce from another of its addresses.
    pub own: bool,
    /// The name is a Hosts-pane group key.
    pub host_key: bool,
    /// The name is a `.local` name.
    pub local: bool,
}

impl AddressOwner {
    /// Why the name ranks where it does: the tiebreaks `rank` applies in
    /// order. `own` marks an announcement from the claimed address
    /// itself; a name from another address carries no claim beyond that
    /// fact (the announcer column shows it), since one device may hold
    /// several addresses. `alpha` marks a name no tiebreak separates
    /// from its peers but the final alphabetical one.
    pub fn basis(&self) -> String {
        let mut parts = Vec::new();
        if self.own {
            parts.push("own");
        }
        if self.host_key {
            parts.push("host");
        }
        if self.local {
            parts.push("local");
        }
        if parts.is_empty() {
            parts.push("alpha");
        }
        parts.join(",")
    }
}

impl AddressBook {
    pub fn new(host_keys: HashSet<String>) -> Self {
        Self {
            entries: Vec::new(),
            ttl: Vec::new(),
            seen: HashMap::new(),
            link_local_sources: HashSet::new(),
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
        // A link-local announcer is the evidence inference rests on.
        self.note_source(rec.source, &rec.iface, rec.ifindex);
        let entry = (addr, owner, rec.source.ip(), rec.iface.clone(), rec.ifindex);
        let ttl = rec.remaining_ttl();
        match self.seen.get(&entry) {
            // Repeated announcement: refresh the remaining TTL.
            Some(index) => self.ttl[*index] = ttl,
            None => {
                self.seen.insert(entry.clone(), self.entries.len());
                self.entries.push(entry);
                self.ttl.push(ttl);
            }
        }
    }

    /// Record a packet source heard on an ingress interface (name and
    /// index): a link-local one is evidence for `AddressEntry::inferred_from`
    /// whatever the packet carried (a query, an SRV/TXT answer), not only
    /// an address announcement. Changes no resolution.
    pub fn note_source(&mut self, source: SocketAddr, iface: &str, ifindex: u32) {
        if let IpAddr::V6(v6) = source.ip() {
            if is_link_local(v6) {
                self.link_local_sources
                    .insert((iface.to_string(), ifindex, interface_id(v6)));
            }
        }
    }

    /// The book as render-ready rows (#575): one entry per distinct
    /// address and ingress interface (a name with several kernel indices
    /// keeps the lowest, since a source label carries one; unnamed
    /// interfaces stay apart by index), every owner
    /// name that claimed it ranked as `resolve` ranks them. Sorted by
    /// interface, then address, then preferred name, so per-link behavior
    /// reads together and the order is deterministic across frames.
    /// Rebuilt on demand; never cached.
    pub fn entries(&self) -> Vec<AddressEntry> {
        // Which links each address was heard on: what a bare source
        // label's cross-interface fallback can reach.
        let mut links: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
        for (addr, _, _, iface, ifindex) in &self.entries {
            links
                .entry(*addr)
                .or_default()
                .insert(link_name(iface, *ifindex));
        }
        let mut groups: BTreeMap<(String, u32, IpAddr), AddressGroup> = BTreeMap::new();
        for ((addr, owner, announcer, iface, ifindex), ttl) in self.entries.iter().zip(&self.ttl) {
            // A name is the link; without one, only the index tells
            // links apart.
            let unnamed_index = if iface.is_empty() { *ifindex } else { 0 };
            let group = groups
                .entry((iface.clone(), unnamed_index, *addr))
                .or_default();
            group.indices.insert(*ifindex);
            group.ttl = group.ttl.max(*ttl);
            group.found.push((owner.clone(), *announcer));
        }
        let mut rows: Vec<AddressEntry> = groups
            .into_iter()
            .map(|((iface, _, address), group)| {
                let AddressGroup {
                    indices,
                    ttl,
                    found,
                } = group;
                // A source label carries one index: show the lowest.
                let ifindex = indices.first().copied().unwrap_or(0);
                let owners = self
                    .ranked(address, found)
                    .into_iter()
                    .map(|r| AddressOwner {
                        name: r.name,
                        announcer: r.announcer,
                        own: !r.not_own,
                        host_key: !r.not_host_key,
                        local: !r.not_local,
                    })
                    .collect();
                // Only mark inference when a link-local source sharing the
                // interface ID was actually heard on this link, at any of
                // the indices the row folds together.
                let inferred_from = match address {
                    IpAddr::V6(v6)
                        if is_global_or_ula(v6)
                            && indices.iter().any(|index| {
                                self.link_local_sources.contains(&(
                                    iface.clone(),
                                    *index,
                                    interface_id(v6),
                                ))
                            }) =>
                    {
                        Some(link_local_with_iid(interface_id(v6)))
                    }
                    _ => None,
                };
                let own_link = link_name(&iface, ifindex);
                let also_on = links
                    .get(&address)
                    .map(|set| {
                        set.iter()
                            .filter(|name| **name != own_link)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                AddressEntry {
                    address,
                    iface,
                    ifindex,
                    owners,
                    ttl_remaining_secs: ttl,
                    inferred_from,
                    also_on,
                }
            })
            .collect();
        rows.sort_by(|a, b| {
            a.iface
                .cmp(&b.iface)
                .then(a.ifindex.cmp(&b.ifindex))
                .then(a.address.cmp(&b.address))
                .then_with(|| preferred_name(a).cmp(preferred_name(b)))
        });
        rows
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
            // Scopes only parse from IPv6 labels, so `ip` is link-local
            // or global here; anything else falls through to `None`.
            match ip {
                IpAddr::V6(v6) if is_link_local(v6) => {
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
                _ => {}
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
        let names = self
            .ranked(
                source,
                found
                    .into_iter()
                    .map(|(_, owner, announcer, _, _)| (owner.clone(), *announcer)),
            )
            .into_iter()
            .map(|r| r.name)
            .collect();
        DeviceName { names, inferred }
    }

    /// The one ranking behind `rank` and `entries`: dedup by host id,
    /// keeping an own announcement over a proxy's, then sort by the
    /// preference key. The boolean fields are the negated preferences,
    /// so plain tuple order puts the preferred name first.
    fn ranked(
        &self,
        source: IpAddr,
        found: impl IntoIterator<Item = (String, IpAddr)>,
    ) -> Vec<RankedOwner> {
        let mut ranked: Vec<RankedOwner> = Vec::new();
        for (owner, announcer) in found {
            let key = crate::anomalies::host_id(&owner);
            let own = announcer == source;
            if let Some(existing) = ranked.iter_mut().find(|r| r.key == key) {
                // Same name from several announcers: own announcement wins.
                if own {
                    existing.not_own = false;
                    existing.announcer = announcer;
                }
                continue;
            }
            ranked.push(RankedOwner {
                not_own: !own,
                not_host_key: !self.host_keys.contains(&key),
                not_local: !crate::browse::is_local_name(&owner),
                key,
                name: owner,
                announcer,
            });
        }
        ranked.sort_by(|a, b| {
            (a.not_own, a.not_host_key, a.not_local, &a.key).cmp(&(
                b.not_own,
                b.not_host_key,
                b.not_local,
                &b.key,
            ))
        });
        ranked
    }
}

/// Observations of one address on one ingress interface, gathered for
/// `entries`: the lowest kernel index seen, the latest remaining TTL,
/// and every (owner, announcer) pair.
#[derive(Default)]
struct AddressGroup {
    /// Every kernel index the row's announcements came in on.
    indices: BTreeSet<u32>,
    ttl: u32,
    found: Vec<(String, IpAddr)>,
}

/// One candidate owner during ranking, with the preference key kept as
/// separate fields so the final order reads like the old tuple sort.
struct RankedOwner {
    not_own: bool,
    not_host_key: bool,
    not_local: bool,
    key: String,
    name: String,
    announcer: IpAddr,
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

/// A link as `also_on` lists it: its name, `if#<index>` when the name
/// never resolved. Every ingress carries one or the other: the listener's
/// index comes from `IP_PKTINFO`, and a capture replay always names it.
fn link_name(iface: &str, ifindex: u32) -> String {
    if iface.is_empty() {
        format!("if#{ifindex}")
    } else {
        iface.to_string()
    }
}

/// The link-local address sharing `iid` as its interface ID: what a
/// global/ULA entry correlates with by inference.
fn link_local_with_iid(iid: u64) -> Ipv6Addr {
    Ipv6Addr::from((u128::from(0xfe80u16) << 112) | u128::from(iid))
}

/// The preferred (first-ranked) owner name of an entry, `""` when none.
fn preferred_name(entry: &AddressEntry) -> &str {
    entry
        .owners
        .first()
        .map(|o| o.name.as_str())
        .unwrap_or_default()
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

    /// The same address announced on two isolated links resolves per
    /// link, and an unknown interface resolves to nothing: no host is
    /// borrowed from another link.
    #[test]
    fn same_address_on_two_links_resolves_per_link() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&a("A.local.", "192.168.1.9", "192.168.1.9:5353", "eth0", 3));
        book.add(&a(
            "B.local.",
            "192.168.1.9",
            "192.168.1.9:5353",
            "wlan0",
            4,
        ));
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        assert_eq!(
            book.resolve(ip, "eth0", 3).map(|d| d.names),
            Some(vec!["A.local".to_string()])
        );
        assert_eq!(
            book.resolve(ip, "wlan0", 4).map(|d| d.names),
            Some(vec!["B.local".to_string()])
        );
        assert_eq!(book.resolve(ip, "eth0", 99), None);
        // Link-local inference stays on the same interface too.
        book.add(&aaaa("H.local.", "fd00::7", "192.168.1.9:5353", "eth0", 3));
        let v6: IpAddr = "fe80::7".parse().unwrap();
        let inferred = book.resolve(v6, "eth0", 3).expect("infers");
        assert_eq!(inferred.names, ["H.local".to_string()]);
        assert!(inferred.inferred);
        assert_eq!(book.resolve(v6, "wlan0", 4), None);
    }

    /// A numeric scope identifies the interface by index: `[fe80::9%2]`
    /// matches entries on index 2 whatever their name, and misses
    /// nothing on other indices.
    #[test]
    fn scoped_labels_resolve_by_interface_index() {
        assert_eq!(parse_source_scope("[fe80::1%2]:5353"), Some(2));
        assert_eq!(parse_source_scope("[fe80::1]:5353%eth0"), None);
        assert_eq!(parse_source_scope("192.168.1.5:5353"), None);
        assert_eq!(parse_source_scope("self"), None);
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa(
            "Scoped.local.",
            "fe80::9",
            "192.168.1.9:5353",
            "eth9",
            2,
        ));
        book.add(&aaaa(
            "Other.local.",
            "fd00::7",
            "192.168.1.10:5353",
            "eth0",
            2,
        ));
        // An IPv4 entry on the same index exercises the address-type
        // filter without matching.
        book.add(&a(
            "V4.local.",
            "192.168.1.5",
            "192.168.1.5:5353",
            "eth9",
            2,
        ));
        let found = book.resolve_label("[fe80::9%2]:5353").expect("resolves");
        assert_eq!(found.names, ["Scoped.local".to_string()]);
        assert!(!found.inferred);
        // Same IID, same index, no exact address: inferred on that index.
        let found = book.resolve_label("[fe80::7%2]:5353").expect("infers");
        assert_eq!(found.names, ["Other.local".to_string()]);
        assert!(found.inferred);
        // Nothing lives on index 9.
        assert_eq!(book.resolve_label("[fe80::9%9]:5353"), None);
        // A scoped global address skips interface-ID matching entirely.
        assert_eq!(book.resolve_label("[fd00::99%2]:5353"), None);
    }

    /// A bare link-local label with no exact entry still infers across
    /// interfaces, and a bare miss resolves to nothing.
    #[test]
    fn bare_link_local_fallbacks() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa(
            "Other.local.",
            "fd00::5",
            "192.168.1.10:5353",
            "eth1",
            4,
        ));
        let found = book.resolve_label("[fe80::5]:5353").expect("infers");
        assert_eq!(found.names, ["Other.local".to_string()]);
        assert!(found.inferred);
        assert_eq!(book.resolve_label("[fe80::6]:5353"), None);
        assert_eq!(book.resolve_label("192.168.1.99:5353"), None);
        assert_eq!(
            parse_source_ip("192.168.1.5"),
            Some("192.168.1.5".parse().unwrap())
        );
    }

    /// Rows group per address and ingress interface, owner names ranked
    /// own-first then by the Hosts-pane tiebreaks, and interfaces
    /// keep their links apart.
    #[test]
    fn entries_group_and_rank_per_interface() {
        let mut host_keys = HashSet::new();
        host_keys.insert(crate::anomalies::host_id("Host.local"));
        let mut book = AddressBook::new(host_keys);
        book.add(&a(
            "Zzz.local.",
            "192.168.1.9",
            "192.168.1.50:5353",
            "eth0",
            3,
        ));
        // The address itself announces a preferred name too: own wins
        // over another address's announcement.
        book.add(&a(
            "Host.local.",
            "192.168.1.9",
            "192.168.1.9:5353",
            "eth0",
            3,
        ));
        // The same address on another link is another row.
        book.add(&a(
            "Other.local.",
            "192.168.1.9",
            "192.168.1.9:5353",
            "wlan0",
            4,
        ));
        let entries = book.entries();
        assert_eq!(entries.len(), 2);
        let eth0 = entries.iter().find(|e| e.iface == "eth0").unwrap();
        assert_eq!(eth0.iface_text(), "@eth0[3]");
        assert_eq!(
            eth0.owners
                .iter()
                .map(|o| o.name.as_str())
                .collect::<Vec<_>>(),
            ["Host.local", "Zzz.local"]
        );
        assert!(eth0.owners[0].own, "own announcement ranks first");
        assert_eq!(eth0.owners[0].basis(), "own,host,local");
        assert_eq!(eth0.owners[1].basis(), "local");
        assert_eq!(eth0.inferred_from, None);
        // Sorted by interface, then address: eth0 before wlan0.
        assert_eq!(entries[0].iface, "eth0");
        assert_eq!(entries[1].iface, "wlan0");
    }

    /// A global/ULA entry names the link-local source it also answers by
    /// interface ID, but only once such a source was actually heard; an
    /// unnamed ingress for an entry falls back to its kernel index.
    #[test]
    fn entries_mark_inference_and_unnamed_interfaces() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa("H.local.", "fd00::7", "192.168.1.9:5353", "eth0", 3));
        book.add(&a("V4.local.", "192.168.1.5", "192.168.1.5:5353", "", 7));
        let entries = book.entries();
        let global = entries
            .iter()
            .find(|e| e.address == "fd00::7".parse::<IpAddr>().unwrap())
            .unwrap();
        assert_eq!(global.inferred_from, None, "no link-local source heard");
        // A link-local source sharing the interface ID makes the
        // correlation evidence, not a guess.
        book.add(&aaaa("Peer.local.", "fd00::7", "[fe80::7]:5353", "eth0", 3));
        let entries = book.entries();
        let global = entries
            .iter()
            .find(|e| e.address == "fd00::7".parse::<IpAddr>().unwrap())
            .unwrap();
        assert_eq!(global.inferred_from, Some("fe80::7".parse().unwrap()));
        let bare = entries
            .iter()
            .find(|e| e.address == "192.168.1.5".parse::<IpAddr>().unwrap())
            .unwrap();
        assert_eq!(bare.iface_text(), "if#7");
    }

    /// An address heard on two links marks each row with the other, the
    /// reach of a bare (interface-less) source label's fallback.
    #[test]
    fn entries_mark_the_other_links_of_an_address() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&a("A.local.", "192.168.1.9", "192.168.1.9:5353", "eth0", 2));
        book.add(&a(
            "B.local.",
            "192.168.1.9",
            "192.168.1.9:5353",
            "wlan0",
            3,
        ));
        let entries = book.entries();
        assert_eq!(entries.len(), 2);
        let eth0 = entries.iter().find(|e| e.iface == "eth0").unwrap();
        assert_eq!(eth0.also_on, ["wlan0"]);
        let wlan = entries.iter().find(|e| e.iface == "wlan0").unwrap();
        assert_eq!(wlan.also_on, ["eth0"]);
    }

    /// A link-local source heard sending anything (`note_source`), not
    /// only an address announcement, is inference evidence; resolution
    /// does not change.
    #[test]
    fn noted_link_local_sources_mark_inference_without_changing_resolution() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa("H.local.", "fd00::7", "192.168.1.9:5353", "eth0", 3));
        let resolved = book.resolve("fe80::7".parse().unwrap(), "eth0", 3);
        // Another link, another index, or a non-link-local source is no
        // evidence for this row.
        book.note_source("[fe80::7]:5353".parse().unwrap(), "wlan0", 4);
        book.note_source("[fd00::7]:5353".parse().unwrap(), "eth0", 3);
        book.note_source("192.168.1.9:5353".parse().unwrap(), "eth0", 3);
        assert_eq!(book.entries()[0].inferred_from, None);
        book.note_source("[fe80::7]:5353".parse().unwrap(), "eth0", 3);
        assert_eq!(
            book.entries()[0].inferred_from,
            Some("fe80::7".parse().unwrap())
        );
        assert_eq!(
            book.resolve("fe80::7".parse().unwrap(), "eth0", 3),
            resolved
        );
    }

    /// Unnamed interfaces stay apart by index, and `also_on` labels
    /// them `if#<index>` instead of an empty name.
    #[test]
    fn unnamed_links_stay_apart_and_are_labelled() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&a("A.local.", "192.168.1.9", "192.168.1.9:5353", "eth0", 2));
        book.add(&a("B.local.", "192.168.1.9", "192.168.1.9:5353", "", 3));
        book.add(&a("C.local.", "192.168.1.9", "192.168.1.9:5353", "", 4));
        let entries = book.entries();
        let summary: Vec<(String, Vec<String>, Vec<String>)> = entries
            .iter()
            .map(|e| {
                (
                    e.iface_text(),
                    e.owners.iter().map(|o| o.name.clone()).collect(),
                    e.also_on.clone(),
                )
            })
            .collect();
        let labels = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(
            summary,
            [
                (
                    "if#3".to_string(),
                    labels(&["B.local"]),
                    labels(&["eth0", "if#4"])
                ),
                (
                    "if#4".to_string(),
                    labels(&["C.local"]),
                    labels(&["eth0", "if#3"])
                ),
                (
                    "@eth0[2]".to_string(),
                    labels(&["A.local"]),
                    labels(&["if#3", "if#4"])
                ),
            ]
        );
    }

    /// A named interface without a kernel index reads bare (`@eth0`); a
    /// source on an unnamed interface reads as the bare address; a name
    /// no tiebreak separates ranks `alpha`.
    #[test]
    fn labels_without_index_or_interface_and_the_alpha_basis() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&a("printer", "192.168.1.9", "192.168.1.7:5353", "eth0", 0));
        book.add(&a("H.local.", "192.168.1.8", "192.168.1.8:5353", "", 4));
        let entries = book.entries();
        let named = entries.iter().find(|e| e.iface == "eth0").unwrap();
        assert_eq!(named.iface_text(), "@eth0");
        assert_eq!(named.owners[0].basis(), "alpha");
        let unnamed = entries.iter().find(|e| e.iface.is_empty()).unwrap();
        assert_eq!(unnamed.source_text(&unnamed.owners[0]), "192.168.1.8");
    }

    /// A name seen under two indices is one row showing the lowest, and
    /// a link-local source heard at either index is its evidence.
    #[test]
    fn grouped_indices_all_count_as_inference_evidence() {
        let mut book = AddressBook::new(HashSet::new());
        book.add(&aaaa("H.local.", "fd00::7", "192.168.1.9:5353", "br0", 3));
        book.add(&aaaa("H.local.", "fd00::7", "192.168.1.9:5353", "br0", 4));
        book.note_source("[fe80::7]:5353".parse().unwrap(), "br0", 4);
        let entries = book.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ifindex, 3);
        assert_eq!(entries[0].inferred_from, Some("fe80::7".parse().unwrap()));
    }

    /// `add` files only live A/AAAA announcements, once.
    #[test]
    fn add_ignores_non_address_records_and_duplicates() {
        let mut book = AddressBook::new(HashSet::new());
        // Not an address record.
        book.add(&rec(
            rtype::SOA,
            "fritz.box.",
            "rdlength=49",
            "192.168.1.1:5353",
            "",
            0,
            120,
        ));
        // Garbage address.
        book.add(&a("H.local.", "not-an-ip", "192.168.1.9:5353", "eth0", 3));
        // Empty owner.
        book.add(&a(".", "192.168.1.9", "192.168.1.9:5353", "eth0", 3));
        assert!(book.entries.is_empty());
        let live = a("H.local.", "192.168.1.9", "192.168.1.9:5353", "eth0", 3);
        book.add(&live);
        book.add(&live);
        assert_eq!(book.entries.len(), 1);
    }

    fn aaaa(name: &str, addr: &str, source: &str, iface: &str, ifindex: u32) -> RawRecord {
        rec(rtype::AAAA, name, addr, source, iface, ifindex, 120)
    }

    fn a(name: &str, addr: &str, source: &str, iface: &str, ifindex: u32) -> RawRecord {
        rec(rtype::A, name, addr, source, iface, ifindex, 120)
    }

    #[allow(clippy::too_many_arguments)]
    fn rec(
        rtype: u16,
        name: &str,
        addr: &str,
        source: &str,
        iface: &str,
        ifindex: u32,
        ttl: u32,
    ) -> RawRecord {
        use crate::browse::{RawRecord, RecordSection};
        use std::time::Instant;
        RawRecord {
            name: name.to_string(),
            owner_labels: vec![],
            ptr_target_labels: None,
            rtype,
            rtype_str: if rtype == rtype::AAAA { "AAAA" } else { "A" }.to_string(),
            flush_bit: false,
            qu: false,
            invalid_utf8: false,
            ttl,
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
}
