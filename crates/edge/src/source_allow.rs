//! Hostnames that only answer to named source networks (`CT_EDGE_HOST_SOURCE_ALLOW`).
//!
//! `host=cidr,cidr;host=cidr`: a browser connection for a listed hostname is relayed only when
//! its source address is inside one of the networks. Hostnames that are not listed, and every
//! deployment that leaves the variable unset, behave exactly as before.
//!
//! The check is on the TCP peer address the edge itself accepted, never on anything the client
//! sends. Mistakes close rather than open: a listed hostname whose networks do not parse admits
//! nobody, and a leg on which the client's address is not known (a browser relayed by a peer
//! edge) is refused for a listed hostname. A key origin (ADR-0030) follows its application host.
//!
//! This is about the browser plane. A holder of the tunnel's routing token reaches the agent
//! over the token-authenticated roles as before.

use std::collections::HashMap;
use std::net::IpAddr;

/// One network: the address as bits, left-aligned to its family, and the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    v4: bool,
    bits: u128,
    prefix: u32,
}

fn bits(ip: IpAddr) -> (bool, u128) {
    match ip.to_canonical() {
        IpAddr::V4(a) => (true, u128::from(u32::from(a)) << 96),
        IpAddr::V6(a) => (false, u128::from(a)),
    }
}

impl Net {
    fn parse(s: &str) -> Option<Self> {
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = addr.trim().parse().ok()?;
        let (v4, all) = bits(addr);
        // A mapped address (`::ffff:a.b.c.d/n`) would count its prefix in the other family.
        if v4 && addr.is_ipv6() {
            return None;
        }
        let max = if v4 { 32 } else { 128 };
        let prefix = match len {
            Some(l) => l.trim().parse::<u32>().ok().filter(|p| *p <= max)?,
            None => max,
        };
        let net = Self { v4, bits: all, prefix };
        Some(Self { bits: all & net.mask(), ..net })
    }

    fn mask(&self) -> u128 {
        if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let (v4, b) = bits(ip);
        v4 == self.v4 && b & self.mask() == self.bits
    }
}

/// The hostnames with a source restriction. Empty means the feature is off.
#[derive(Debug, Default)]
pub struct SourceAllow {
    hosts: HashMap<String, Vec<Net>>,
}

impl SourceAllow {
    /// Parse the variable's value. The second part is what was wrong, for the start-up log.
    pub fn parse(value: Option<&str>) -> (Self, Vec<String>) {
        let mut hosts: HashMap<String, Vec<Net>> = HashMap::new();
        let mut problems = Vec::new();
        for entry in value.unwrap_or_default().split(';').map(str::trim).filter(|e| !e.is_empty()) {
            let (host, nets) = entry.split_once('=').unwrap_or((entry, ""));
            let Some(key) = ct_common::normalize_hostname(host.trim()) else {
                problems.push(format!("{:?} is not a hostname: this entry restricts nothing", host.trim()));
                continue;
            };
            let list = hosts.entry(key.clone()).or_default();
            for n in nets.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                match Net::parse(n) {
                    Some(net) => list.push(net),
                    None => problems.push(format!("{key}: {n:?} is not a network and admits nobody")),
                }
            }
            if list.is_empty() {
                problems.push(format!("{key}: no usable network, so every browser connection is refused"));
            }
        }
        (Self { hosts }, problems)
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// Whether a browser connection for `host` from `source` may be relayed. `None` is a leg
    /// that does not know the client's address.
    pub fn admits(&self, host: &str, source: Option<IpAddr>) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        // Not a hostname: no tunnel can be bound to it, so the routing below refuses it.
        let Some(key) = ct_common::normalize_hostname(host) else { return true };
        let nets = self
            .hosts
            .get(&key)
            .or_else(|| ct_common::keyhost::app_host(&key).and_then(|app| self.hosts.get(&app)));
        match nets {
            None => true,
            Some(nets) => source.is_some_and(|ip| nets.iter().any(|n| n.contains(ip))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn unset_or_empty_restricts_nothing() {
        for v in [None, Some(""), Some(" ; ;")] {
            let (a, problems) = SourceAllow::parse(v);
            assert!(a.is_empty() && problems.is_empty());
            assert!(a.admits("app.example.test", ip("203.0.113.9")) && a.admits("app.example.test", None));
        }
    }

    #[test]
    fn a_listed_host_answers_its_networks_only() {
        let (a, problems) = SourceAllow::parse(Some("App.Example.test = 198.51.100.0/24, 2001:db8:1::/48 ; b.example.test=192.0.2.7"));
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(a.len(), 2);
        for ok in ["198.51.100.0", "198.51.100.255", "::ffff:198.51.100.9", "2001:db8:1:ffff::1"] {
            assert!(a.admits("app.example.test", ip(ok)), "{ok}");
        }
        for no in ["198.51.99.255", "198.51.101.0", "203.0.113.9", "2001:db8:2::1", "::1"] {
            assert!(!a.admits("app.example.test", ip(no)), "{no}");
        }
        assert!(a.admits("b.example.test", ip("192.0.2.7")) && !a.admits("b.example.test", ip("192.0.2.8")));
        assert!(!a.admits("app.example.test", None), "an unknown source is refused");
        assert!(a.admits("other.example.test", ip("203.0.113.9")), "other hosts are untouched");
    }

    #[test]
    fn spelling_the_host_differently_does_not_get_around_it() {
        let (a, _) = SourceAllow::parse(Some("app.example.test=198.51.100.0/24"));
        for h in ["APP.example.TEST", "app.example.test."] {
            // Either refused here, or not a hostname the routing would find.
            let routed = ct_common::normalize_hostname(h).is_some_and(|k| k == "app.example.test");
            assert!(!routed || !a.admits(h, ip("203.0.113.9")), "{h}");
        }
    }

    #[test]
    fn a_mistake_closes_the_host() {
        for v in ["app.example.test", "app.example.test=", "app.example.test=198.51.100.0/33", "app.example.test=office", "app.example.test=::ffff:198.51.100.0/24"] {
            let (a, problems) = SourceAllow::parse(Some(v));
            assert!(!problems.is_empty(), "{v}");
            assert!(!a.admits("app.example.test", ip("198.51.100.1")), "{v}");
        }
        let (a, problems) = SourceAllow::parse(Some("app.example.test=198.51.100.0/24,oops"));
        assert_eq!(problems.len(), 1);
        assert!(a.admits("app.example.test", ip("198.51.100.1")) && !a.admits("app.example.test", ip("203.0.113.9")));
    }

    #[test]
    fn prefix_zero_is_the_whole_family_only() {
        let (a, _) = SourceAllow::parse(Some("app.example.test=0.0.0.0/0"));
        assert!(a.admits("app.example.test", ip("203.0.113.9")) && !a.admits("app.example.test", ip("2001:db8::1")));
    }
}
