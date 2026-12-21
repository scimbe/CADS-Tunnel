//! Egress guard for owner-supplied webhook targets (#927).
//!
//! A tunnel owner chooses the URL the control plane POSTs to (dead-man alerts,
//! [`crate::alerts`]). Without a guard that is a server-side request forgery primitive:
//! the target could be a loopback service, a cloud metadata endpoint or any internal
//! host, and the delivery log would act as a port/status oracle. This module is the
//! single place that decides what an outbound webhook may reach:
//!
//! * **Scheme**: `https` only. Plain `http` needs the operator opt-in
//!   `CT_ALERT_WEBHOOK_ALLOW_HTTP=1` (off by default).
//! * **Address**: every address a connection is made to must be public
//!   ([`is_public_ip`]): not loopback, private (RFC1918 / ULA), link-local (incl.
//!   `169.254.169.254`), CGNAT, multicast, unspecified, reserved/documentation ranges,
//!   nor an IPv4 embedded in an IPv6 form (mapped, compatible, NAT64, 6to4).
//! * **When**: IP-literal URLs are checked on the parsed address; host names are checked
//!   by [`GuardedResolver`] at *connect time*, on the very addresses the socket then
//!   uses (no second lookup), so DNS rebinding cannot swap in an internal address
//!   between a validation and the connection. Redirects are disabled by the client, so
//!   no second target is ever followed.
//! * **Operator exception**: `CT_ALERT_WEBHOOK_ALLOW_HOSTS=host1,10.0.0.5` exempts the
//!   listed host names / IP literals (exact match) from the address check, for a
//!   receiver that deliberately lives on an internal network.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;

/// Operator-visible switches; `Default` is the strict policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebhookPolicy {
    /// Allow plain `http://` targets (still subject to the address check).
    pub allow_http: bool,
    /// Lower-cased host names / IP literals exempt from the address check.
    pub allow_hosts: Vec<String>,
}

fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Ok("1" | "true" | "yes" | "on")
    )
}

impl WebhookPolicy {
    /// `CT_ALERT_WEBHOOK_ALLOW_HTTP` (flag) and `CT_ALERT_WEBHOOK_ALLOW_HOSTS` (list).
    pub fn from_env() -> Self {
        let allow_hosts = std::env::var("CT_ALERT_WEBHOOK_ALLOW_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|h| h.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Self { allow_http: env_flag("CT_ALERT_WEBHOOK_ALLOW_HTTP"), allow_hosts }
    }

    /// Test-only: let the tests' loopback mock receiver through.
    #[cfg(test)]
    pub(crate) fn loopback_for_tests() -> Self {
        Self { allow_http: true, allow_hosts: vec!["127.0.0.1".into(), "localhost".into(), "::1".into()] }
    }

    fn host_allowed(&self, host: &str) -> bool {
        self.allow_hosts.iter().any(|h| h == host)
    }
}

/// Canonical lower-case host of a URL as used by the allow list (no brackets, no
/// trailing dot). The URL parser has already normalised numeric forms (`2130706433`,
/// `0x7f.1`, `[::ffff:7f00:1]`) so an IP literal arrives here in its canonical form.
fn host_key(url: &Url) -> Option<String> {
    Some(url.host_str()?.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase())
}

const INTERNAL: &str = "webhook URL must not point at a loopback, private or otherwise internal address";

/// Why a target is refused; the text is shown to the owner at registration time, so it
/// only ever describes the *string* they submitted.
pub fn check_url(url: &Url, policy: &WebhookPolicy) -> Result<(), &'static str> {
    let key = host_key(url).ok_or("webhook URL needs a host")?;
    match url.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        _ => return Err("webhook URL must use https://"),
    }
    if policy.host_allowed(&key) {
        return Ok(());
    }
    if let Ok(ip) = key.parse::<IpAddr>() {
        return if is_public_ip(ip) { Ok(()) } else { Err(INTERNAL) };
    }
    if key == "localhost" || key.ends_with(".localhost") {
        return Err(INTERNAL);
    }
    Ok(())
}

/// `true` only for an address a public webhook receiver can have. Builds on
/// [`ct_common::channel::is_global_unicast`] (loopback, unspecified, multicast,
/// RFC1918, link-local, CGNAT, ULA, link-local v6, v4-mapped/compatible) and closes
/// what that does not cover: `0/8`, IETF/documentation/benchmark ranges, `240/4` incl.
/// broadcast, site-local/documentation/discard/Teredo IPv6, and v4 embedded in NAT64
/// (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 (`2002::/16`).
pub fn is_public_ip(ip: IpAddr) -> bool {
    if !ct_common::channel::is_global_unicast(SocketAddr::new(ip, 0)) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !reserved_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return !reserved_v4(v4);
            }
            let s = v6.segments();
            if (s[0] & 0xffc0) == 0xfec0 {
                return false; // site-local fec0::/10
            }
            if s[0] == 0x2001 && s[1] == 0x0db8 {
                return false; // documentation 2001:db8::/32
            }
            if s[0] == 0x2001 && s[1] == 0 {
                return false; // Teredo 2001::/32
            }
            if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                return false; // discard-only 100::/64
            }
            if s[0] == 0x0064 && s[1] == 0xff9b {
                if s[2] == 1 {
                    return false; // local-use NAT64 64:ff9b:1::/48
                }
                if s[2..6] == [0, 0, 0, 0] {
                    let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                    return is_public_ip(IpAddr::V4(v4)); // 64:ff9b::/96
                }
            }
            if s[0] == 0x2002 {
                let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
                return is_public_ip(IpAddr::V4(v4)); // 6to4
            }
            true
        }
    }
}

fn reserved_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

/// A DNS resolver that only ever returns public addresses (unless the host is on the
/// operator allow list). reqwest connects to exactly the addresses returned here, so
/// the address checked is the address dialled.
pub struct GuardedResolver {
    allow_hosts: Arc<Vec<String>>,
}

impl GuardedResolver {
    pub fn new(policy: &WebhookPolicy) -> Self {
        Self { allow_hosts: Arc::new(policy.allow_hosts.clone()) }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let allowed = self.allow_hosts.iter().any(|h| *h == host);
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let kept: Vec<SocketAddr> =
                if allowed { found } else { found.into_iter().filter(|a| is_public_ip(a.ip())).collect() };
            if kept.is_empty() {
                // Logged server-side only; the owner just sees a failed delivery.
                eprintln!("ct-cp: alerts: webhook host {host} has no permitted address, refusing");
                return Err("no permitted address".into());
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifier_refuses_every_internal_class() {
        for s in [
            "127.0.0.1", "127.9.9.9", "::1", "0.0.0.0", "::", "0.1.2.3", // loopback, unspecified, 0/8
            "10.0.0.1", "172.16.5.5", "172.31.255.255", "192.168.1.1", // RFC1918
            "169.254.169.254", "169.254.0.1", "fe80::1", // link-local incl. metadata
            "100.64.0.1", "100.127.255.254", // CGNAT
            "fc00::1", "fd12:3456::1", // ULA
            "224.0.0.1", "239.255.255.250", "ff02::1", // multicast
            "255.255.255.255", "240.0.0.1", // broadcast, reserved
            "192.0.0.8", "192.0.2.1", "198.51.100.1", "203.0.113.9", "198.18.0.1", // special use
            "fec0::1", "2001:db8::1", "2001:0:4136:e378::1", "100::1", // v6 special use
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.0.1", // v4-mapped
            "::127.0.0.1", "::10.0.0.1", // v4-compatible
            "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", // NAT64
            "2002:7f00:1::1", "2002:a9fe:a9fe::1", // 6to4
        ] {
            assert!(!is_public_ip(ip(s)), "{s} must be refused");
        }
    }

    #[test]
    fn classifier_accepts_public_addresses() {
        for s in [
            "8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111",
            "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1",
        ] {
            assert!(is_public_ip(ip(s)), "{s} must be accepted");
        }
    }

    #[test]
    fn url_check_scheme_and_literals() {
        let strict = WebhookPolicy::default();
        let ok = |u: &str| check_url(&Url::parse(u).unwrap(), &strict);
        assert!(ok("https://hooks.example/ct").is_ok());
        assert!(ok("https://8.8.8.8/ct").is_ok());
        assert!(ok("http://hooks.example/ct").is_err(), "plain http is off by default");
        assert!(ok("https://127.0.0.1/ct").is_err());
        assert!(ok("https://[::1]/ct").is_err());
        assert!(ok("https://[::ffff:7f00:1]/ct").is_err());
        assert!(ok("https://169.254.169.254/latest").is_err());
        assert!(ok("https://2130706433/ct").is_err(), "decimal loopback is normalised by the URL parser");
        assert!(ok("https://0x7f.1/ct").is_err());
        assert!(ok("https://localhost/ct").is_err());
        assert!(ok("https://app.localhost./ct").is_err());
        let http = WebhookPolicy { allow_http: true, ..Default::default() };
        assert!(check_url(&Url::parse("http://hooks.example/ct").unwrap(), &http).is_ok());
        assert!(check_url(&Url::parse("http://127.0.0.1/ct").unwrap(), &http).is_err(), "http opt-in is not an address opt-in");
        let allow = WebhookPolicy { allow_hosts: vec!["10.0.0.5".into(), "hook.internal".into(), "::1".into()], ..Default::default() };
        assert!(check_url(&Url::parse("https://10.0.0.5/x").unwrap(), &allow).is_ok());
        assert!(check_url(&Url::parse("https://Hook.Internal/x").unwrap(), &allow).is_ok());
        assert!(check_url(&Url::parse("https://[::1]/x").unwrap(), &allow).is_ok());
        assert!(check_url(&Url::parse("https://10.0.0.6/x").unwrap(), &allow).is_err());
    }

    #[tokio::test]
    async fn resolver_refuses_a_name_that_resolves_to_loopback() {
        let r = GuardedResolver::new(&WebhookPolicy::default());
        let name: Name = "localhost".parse().unwrap();
        assert!(r.resolve(name).await.is_err());
        let allowed = GuardedResolver::new(&WebhookPolicy { allow_hosts: vec!["localhost".into()], ..Default::default() });
        let name: Name = "localhost".parse().unwrap();
        assert!(allowed.resolve(name).await.is_ok());
    }
}
