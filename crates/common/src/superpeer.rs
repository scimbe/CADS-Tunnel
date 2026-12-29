//! Automatic superpeer election from signed reachability reports (ADR-0031, #121 Phase C).
//!
//! [`crate::channel::elect_superpeers`] is the policy: a member is eligible when it is
//! [`Reachability::Public`] and not vetoed, winners by ascending holder key. This module is
//! the part around it that a running member needs:
//!
//! - every member that offers to relay signs a [`SuperpeerReport`] with its holder key:
//!   channel, holder, reachability class, the relay address other members dial, timestamp;
//! - the control plane only stores and hands out the signed reports (soft state, a few
//!   seconds old); it cannot forge one, so it cannot route a member through an address no
//!   member offered;
//! - every member checks each report itself and runs the same election on the same reports
//!   ([`elect_from_reports`]), so every member that sees the same view picks the same
//!   superpeers with no coordinator.
//!
//! A report expires after [`REPORT_TTL_SECS`]: a superpeer that fails stops reporting and
//! drops out of every member's election within that time; a member that sees its superpeer
//! fail sooner vetoes it locally (the `veto` argument) and takes the next one at once.

use std::net::SocketAddr;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::channel::{elect_superpeers, is_global_unicast, ChannelId, MemberReachability, Reachability};

/// How often a member renews its report.
pub const REPORT_INTERVAL_SECS: u64 = 15;
/// How long a report counts: three renewals, so one lost renewal does not end a superpeer.
pub const REPORT_TTL_SECS: u64 = 45;
/// How far a report's timestamp may lie in the future (clock skew).
pub const REPORT_MAX_SKEW_SECS: u64 = 30;
/// The longest relay address string accepted (an IPv6 `[addr]:port` is at most 47).
pub const MAX_RELAY_LEN: usize = 64;
/// The most superpeers one election may pick.
pub const MAX_SUPERPEERS: usize = 8;

/// The reachability class a member reports for itself (its [`Reachability`] without the
/// reflexive address, which the election does not use).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachClass {
    Public,
    Nat,
    RelayOnly,
}

impl ReachClass {
    pub fn of(r: &Reachability) -> Self {
        match r {
            Reachability::Public => Self::Public,
            Reachability::Nat { .. } => Self::Nat,
            Reachability::RelayOnly => Self::RelayOnly,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Nat => "nat",
            Self::RelayOnly => "relay-only",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "nat" => Some(Self::Nat),
            "relay-only" => Some(Self::RelayOnly),
            _ => None,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Public => b'P',
            Self::Nat => b'N',
            Self::RelayOnly => b'R',
        }
    }
}

/// One member's signed statement: "I am `class`, and I relay at `relay`" (or relay nothing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperpeerReport {
    pub channel: ChannelId,
    pub holder: [u8; 32],
    pub class: ReachClass,
    pub relay: Option<SocketAddr>,
    pub ts: u64,
    pub sig: [u8; 64],
}

/// The bytes a report's holder signs. Domain-separated; the relay address as its canonical
/// string, length-prefixed.
pub fn report_signing_bytes(
    channel: &ChannelId,
    holder: &[u8; 32],
    class: ReachClass,
    relay: Option<&SocketAddr>,
    ts: u64,
) -> Vec<u8> {
    let mut out = b"ct-superpeer-report:v1|".to_vec();
    out.extend_from_slice(&channel.0);
    out.push(b'|');
    out.extend_from_slice(holder);
    out.push(b'|');
    out.push(class.tag());
    out.push(b'|');
    let relay = relay.map(|a| a.to_string()).unwrap_or_default();
    out.extend_from_slice(&(relay.len() as u16).to_le_bytes());
    out.extend_from_slice(relay.as_bytes());
    out.push(b'|');
    out.extend_from_slice(&ts.to_le_bytes());
    out
}

/// The bytes a member signs to ask for its channel's reports.
pub fn view_signing_bytes(channel: &ChannelId, asker: &[u8; 32], ts: u64) -> Vec<u8> {
    let mut out = b"ct-superpeer-view:v1|".to_vec();
    out.extend_from_slice(&channel.0);
    out.push(b'|');
    out.extend_from_slice(asker);
    out.push(b'|');
    out.extend_from_slice(&ts.to_le_bytes());
    out
}

impl SuperpeerReport {
    pub fn sign(channel: ChannelId, class: ReachClass, relay: Option<SocketAddr>, ts: u64, key: &SigningKey) -> Self {
        let holder = key.verifying_key().to_bytes();
        let sig = key.sign(&report_signing_bytes(&channel, &holder, class, relay.as_ref(), ts)).to_bytes();
        Self { channel, holder, class, relay, ts, sig }
    }

    /// The holder's signature holds.
    pub fn verify(&self) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(&self.holder) else { return false };
        let msg = report_signing_bytes(&self.channel, &self.holder, self.class, self.relay.as_ref(), self.ts);
        vk.verify(&msg, &Signature::from_bytes(&self.sig)).is_ok()
    }

    /// Whether the report counts at `now`: signed, not older than [`REPORT_TTL_SECS`], not
    /// further ahead than [`REPORT_MAX_SKEW_SECS`].
    pub fn current(&self, now: u64) -> bool {
        self.ts.saturating_add(REPORT_TTL_SECS) > now && self.ts <= now.saturating_add(REPORT_MAX_SKEW_SECS) && self.verify()
    }

    pub fn to_wire(&self) -> ReportWire {
        ReportWire {
            channel: crate::hex::encode(&self.channel.0),
            holder: crate::hex::encode(&self.holder),
            class: self.class.as_str().to_string(),
            relay: self.relay.map(|a| a.to_string()),
            ts: self.ts,
            sig: crate::hex::encode(&self.sig),
        }
    }
}

/// A report as JSON carries it: keys and signature as hex, the class by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportWire {
    pub channel: String,
    pub holder: String,
    pub class: String,
    #[serde(default)]
    pub relay: Option<String>,
    pub ts: u64,
    pub sig: String,
}

impl ReportWire {
    /// Parse, without checking the signature (see [`SuperpeerReport::verify`]).
    pub fn parse(&self) -> Result<SuperpeerReport, &'static str> {
        let channel = ChannelId(crate::hex::decode_32(&self.channel).ok_or("malformed channel")?);
        let holder = crate::hex::decode_32(&self.holder).ok_or("malformed holder")?;
        let class = ReachClass::parse(&self.class).ok_or("unknown class")?;
        let relay = match &self.relay {
            None => None,
            Some(r) if r.len() > MAX_RELAY_LEN => return Err("relay address too long"),
            Some(r) => {
                let a: SocketAddr = r.parse().map_err(|_| "malformed relay address")?;
                // The canonical spelling only, so the signed bytes are the ones parsed.
                if a.to_string() != *r {
                    return Err("relay address not in canonical form");
                }
                Some(a)
            }
        };
        let sig = crate::hex::decode_array::<64>(&self.sig).ok_or("malformed sig")?;
        Ok(SuperpeerReport { channel, holder, class, relay, ts: self.ts, sig })
    }
}

/// Why a report is no candidate, for [`candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotCandidate {
    OtherChannel,
    NotCurrent,
    NotPublic,
    NoRelay,
    RelayNotGlobal,
}

/// Whether `report` makes its holder a candidate on `channel` at `now`, and at which relay.
pub fn candidate(report: &SuperpeerReport, channel: &ChannelId, now: u64) -> Result<SocketAddr, NotCandidate> {
    if report.channel != *channel {
        return Err(NotCandidate::OtherChannel);
    }
    if !report.current(now) {
        return Err(NotCandidate::NotCurrent);
    }
    if report.class != ReachClass::Public {
        return Err(NotCandidate::NotPublic);
    }
    let relay = report.relay.ok_or(NotCandidate::NoRelay)?;
    if !is_global_unicast(relay) {
        return Err(NotCandidate::RelayNotGlobal);
    }
    Ok(relay)
}

/// The election every member runs on the reports it holds: the candidates
/// ([`candidate`], the newest report per holder), then [`elect_superpeers`] with `veto`
/// and `count` (at most [`MAX_SUPERPEERS`]). Returns the winners with their relay
/// addresses, in election order; empty means no superpeer (the member stays on the edge).
pub fn elect_from_reports(
    reports: &[SuperpeerReport],
    channel: &ChannelId,
    now: u64,
    veto: &[[u8; 32]],
    count: usize,
) -> Vec<([u8; 32], SocketAddr)> {
    let mut newest: std::collections::BTreeMap<[u8; 32], (u64, Option<SocketAddr>)> = Default::default();
    for r in reports.iter().filter(|r| r.channel == *channel && r.current(now)) {
        let e = newest.entry(r.holder).or_insert((0, None));
        if r.ts >= e.0 {
            *e = (r.ts, candidate(r, channel, now).ok());
        }
    }
    let members: Vec<MemberReachability> = newest
        .iter()
        .filter(|(_, (_, relay))| relay.is_some())
        .map(|(holder, _)| MemberReachability { holder: *holder, reachability: Reachability::Public })
        .collect();
    elect_superpeers(&members, veto, count.min(MAX_SUPERPEERS))
        .into_iter()
        .filter_map(|h| newest.get(&h).and_then(|(_, relay)| relay.map(|a| (h, a))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CH: ChannelId = ChannelId([7u8; 32]);
    const NOW: u64 = 1_800_000_000;

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    fn public(b: u8, relay: &str, ts: u64) -> SuperpeerReport {
        SuperpeerReport::sign(CH, ReachClass::Public, Some(relay.parse().unwrap()), ts, &key(b))
    }

    #[test]
    fn a_signed_report_round_trips_and_a_changed_one_does_not_verify() {
        let r = public(1, "203.0.113.9:4433", NOW);
        assert!(r.verify());
        let back = r.to_wire().parse().unwrap();
        assert_eq!(back, r);
        assert!(back.verify());
        let mut moved = r.clone();
        moved.relay = Some("198.51.100.1:4433".parse().unwrap());
        assert!(!moved.verify(), "the control plane cannot change the relay address");
        let mut promoted = SuperpeerReport::sign(CH, ReachClass::Nat, None, NOW, &key(2));
        promoted.class = ReachClass::Public;
        assert!(!promoted.verify(), "nor the class");
        let mut elsewhere = r.clone();
        elsewhere.channel = ChannelId([8; 32]);
        assert!(!elsewhere.verify(), "nor the channel");
    }

    #[test]
    fn wire_parsing_refuses_what_the_signature_would_not_cover() {
        let mut w = public(1, "203.0.113.9:4433", NOW).to_wire();
        w.relay = Some("203.0.113.009:4433".into());
        assert!(w.parse().is_err());
        w.relay = Some("x".repeat(MAX_RELAY_LEN + 1));
        assert_eq!(w.parse().unwrap_err(), "relay address too long");
        let mut w = public(1, "203.0.113.9:4433", NOW).to_wire();
        w.class = "superpeer".into();
        assert_eq!(w.parse().unwrap_err(), "unknown class");
        assert!(serde_json::from_str::<ReportWire>(r#"{"channel":"","holder":"","class":"public","ts":1,"sig":"","extra":1}"#).is_err());
    }

    #[test]
    fn only_current_public_reports_with_a_global_relay_are_candidates() {
        assert!(candidate(&public(1, "203.0.113.9:4433", NOW), &CH, NOW).is_ok());
        assert_eq!(candidate(&public(1, "203.0.113.9:4433", NOW - REPORT_TTL_SECS), &CH, NOW), Err(NotCandidate::NotCurrent));
        assert_eq!(candidate(&public(1, "203.0.113.9:4433", NOW + 3_600), &CH, NOW), Err(NotCandidate::NotCurrent));
        assert_eq!(candidate(&public(1, "10.0.0.5:4433", NOW), &CH, NOW), Err(NotCandidate::RelayNotGlobal));
        assert_eq!(candidate(&public(1, "127.0.0.1:4433", NOW), &CH, NOW), Err(NotCandidate::RelayNotGlobal));
        let nat = SuperpeerReport::sign(CH, ReachClass::Nat, Some("203.0.113.9:4433".parse().unwrap()), NOW, &key(1));
        assert_eq!(candidate(&nat, &CH, NOW), Err(NotCandidate::NotPublic));
        let none = SuperpeerReport::sign(CH, ReachClass::Public, None, NOW, &key(1));
        assert_eq!(candidate(&none, &CH, NOW), Err(NotCandidate::NoRelay));
        assert_eq!(candidate(&public(1, "203.0.113.9:4433", NOW), &ChannelId([9; 32]), NOW), Err(NotCandidate::OtherChannel));
    }

    #[test]
    fn every_member_elects_the_same_superpeers_from_the_same_reports_in_any_order() {
        let a = public(1, "203.0.113.1:4433", NOW);
        let b = public(2, "203.0.113.2:4433", NOW);
        let c = public(3, "203.0.113.3:4433", NOW);
        let nat = SuperpeerReport::sign(CH, ReachClass::Nat, None, NOW, &key(4));
        let one = elect_from_reports(&[c.clone(), nat.clone(), a.clone(), b.clone()], &CH, NOW, &[], 2);
        let two = elect_from_reports(&[b.clone(), a.clone(), nat, c.clone()], &CH, NOW, &[], 2);
        assert_eq!(one, two);
        let mut want = vec![(a.holder, a.relay.unwrap()), (b.holder, b.relay.unwrap()), (c.holder, c.relay.unwrap())];
        want.sort();
        want.truncate(2);
        assert_eq!(one, want);
        // A vetoed (or locally failed) superpeer gives way to the next one.
        let after = elect_from_reports(&[a.clone(), b.clone(), c.clone()], &CH, NOW, &[want[0].0], 2);
        assert!(!after.iter().any(|(h, _)| *h == want[0].0));
        assert_eq!(after.len(), 2);
        // No candidate: no superpeer, the member stays on the edge.
        assert!(elect_from_reports(&[], &CH, NOW, &[], 1).is_empty());
    }

    #[test]
    fn the_newest_report_of_a_holder_decides_and_a_forged_one_is_ignored() {
        let old = public(1, "203.0.113.1:4433", NOW - 10);
        let withdrawn = SuperpeerReport::sign(CH, ReachClass::Public, None, NOW, &key(1));
        assert!(elect_from_reports(&[old.clone(), withdrawn], &CH, NOW, &[], 1).is_empty(), "the newer report withdrew the offer");
        let mut forged = public(1, "198.51.100.66:4433", NOW);
        forged.sig = [0; 64];
        let got = elect_from_reports(&[old.clone(), forged], &CH, NOW, &[], 1);
        assert_eq!(got, vec![(old.holder, old.relay.unwrap())], "an unsigned report changes nothing");
        assert_eq!(elect_from_reports(&[old], &CH, NOW, &[], 100).len(), 1, "count is bounded");
    }
}
