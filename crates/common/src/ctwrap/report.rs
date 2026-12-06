//! The status report an end of a `legacy-forward` channel sends to the control plane, so the
//! provider's portal page can show what each end says about itself: which suite it runs, what
//! its hop to the edge negotiated, how many sessions are up and when the last one started.
//!
//! This is **self-reported**. The control plane cannot observe an end-to-end handshake, and
//! it must not be able to: the page therefore labels every value "reported", and nothing in
//! the protocol depends on a report. What a report cannot do is name another member: it is
//! signed with the reporting member's holder key, and the control plane accepts it only from
//! a current member of the channel.
//!
//! The signature is Ed25519 (the holder key). A forged report changes a line on a status
//! page, nothing else; the promise of the profile does not rest on it.
//!
//! Replay: a report carries the time it was made. The control plane keeps only the newest
//! report per member and refuses one that is not newer than the one it has, or that is
//! further than its skew window from its own clock.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

use super::wire::Reader;
use crate::channel::{ChannelId, UnixSeconds};
use crate::preimage::Preimage;

const REPORT_MAGIC: &[u8; 4] = b"CTS1";
const REPORT_DOMAIN: &[u8] = b"ct-wrap-status-v1";
/// Longest agent version string in a report.
pub const REPORT_MAX_VERSION: usize = 32;

/// Which end of the channel reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportRole {
    /// The provider side (`ct-agent expose`).
    Expose,
    /// The user side (`ct-agent wrap`, or the browser client).
    Wrap,
}

impl ReportRole {
    fn as_byte(self) -> u8 {
        match self {
            ReportRole::Expose => 1,
            ReportRole::Wrap => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(ReportRole::Expose),
            2 => Some(ReportRole::Wrap),
            _ => None,
        }
    }

    /// `expose` or `wrap`.
    pub fn label(self) -> &'static str {
        match self {
            ReportRole::Expose => "expose",
            ReportRole::Wrap => "wrap",
        }
    }
}

/// What the reporting end's connection to the edge negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopKex {
    /// The end does not know (for example a browser, which cannot ask its TLS stack).
    Unknown,
    /// A hybrid group (X25519MLKEM768).
    Hybrid,
    /// A classical group. The end-to-end session is hybrid regardless; this is about the hop.
    Classical,
}

impl HopKex {
    fn as_byte(self) -> u8 {
        match self {
            HopKex::Unknown => 0,
            HopKex::Hybrid => 1,
            HopKex::Classical => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(HopKex::Unknown),
            1 => Some(HopKex::Hybrid),
            2 => Some(HopKex::Classical),
            _ => None,
        }
    }

    /// `unknown`, `hybrid` or `classical`.
    pub fn label(self) -> &'static str {
        match self {
            HopKex::Unknown => "unknown",
            HopKex::Hybrid => "hybrid",
            HopKex::Classical => "classical",
        }
    }
}

/// Why a report was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    /// Wire bytes malformed, or a field outside its range.
    Malformed,
    /// The holder key is not a valid Ed25519 key.
    BadKey,
    /// The holder's signature does not verify.
    BadSignature,
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReportError::Malformed => write!(f, "status report malformed"),
            ReportError::BadKey => write!(f, "status report holder key invalid"),
            ReportError::BadSignature => write!(f, "status report signature invalid"),
        }
    }
}

impl std::error::Error for ReportError {}

/// What one end says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapStatusReport {
    /// The channel.
    pub channel: ChannelId,
    /// The reporting member's holder key.
    pub holder: [u8; 32],
    /// Which end reports.
    pub role: ReportRole,
    /// The end-to-end suite id this end runs on the channel ([`super::e2e::SUITE_ID_E2E1`]).
    pub suite: u8,
    /// What the hop to the edge negotiated.
    pub hop: HopKex,
    /// Whether the edge certificate was checked against the manifest's CA list.
    pub edge_ca_pinned: bool,
    /// Whether this end runs with grant revocation checks in `require` mode.
    pub revocation_required: bool,
    /// End-to-end sessions up at the time of the report.
    pub sessions: u32,
    /// Start of the most recent end-to-end session (unix seconds); 0 if there was none yet.
    pub last_session_at: UnixSeconds,
    /// When the report was made (unix seconds).
    pub reported_at: UnixSeconds,
    /// The agent's version, for the page. Printable ASCII, at most [`REPORT_MAX_VERSION`].
    pub agent_version: String,
}

fn version_ok(v: &str) -> bool {
    v.len() <= REPORT_MAX_VERSION && v.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

impl WrapStatusReport {
    /// Canonical bytes covered by the holder's signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Preimage::new(REPORT_DOMAIN)
            .fixed(&self.channel.0)
            .fixed(&self.holder)
            .tag(self.role.as_byte())
            .tag(self.suite)
            .tag(self.hop.as_byte())
            .tag(self.edge_ca_pinned as u8)
            .tag(self.revocation_required as u8)
            .u32(self.sessions)
            .u64(self.last_session_at)
            .u64(self.reported_at)
            .var_bytes(self.agent_version.as_bytes())
            .finish()
    }

    /// Sign the report with the member's holder key. `None` if `holder` is not the key the
    /// report names or the version string is out of range.
    pub fn sign(self, holder: &SigningKey) -> Option<SignedWrapStatusReport> {
        if holder.verifying_key().to_bytes() != self.holder || !version_ok(&self.agent_version) {
            return None;
        }
        let signature = holder.sign(&self.signing_bytes()).to_bytes();
        Some(SignedWrapStatusReport { report: self, signature })
    }
}

/// A status report with the holder's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWrapStatusReport {
    /// The report.
    pub report: WrapStatusReport,
    /// Ed25519 signature of the holder over [`WrapStatusReport::signing_bytes`].
    pub signature: [u8; 64],
}

impl SignedWrapStatusReport {
    /// `"CTS1" ‖ channel(32) ‖ holder(32) ‖ role(1) ‖ suite(1) ‖ hop(1) ‖ ca_pinned(1) ‖
    /// revocation(1) ‖ sessions(u32 LE) ‖ last_session_at(u64 LE) ‖ reported_at(u64 LE) ‖
    /// version_len(1) ‖ version ‖ signature(64)`.
    pub fn encode(&self) -> Vec<u8> {
        let r = &self.report;
        let mut out = Vec::with_capacity(4 + 32 + 32 + 5 + 4 + 8 + 8 + 1 + r.agent_version.len() + 64);
        out.extend_from_slice(REPORT_MAGIC);
        out.extend_from_slice(&r.channel.0);
        out.extend_from_slice(&r.holder);
        out.push(r.role.as_byte());
        out.push(r.suite);
        out.push(r.hop.as_byte());
        out.push(r.edge_ca_pinned as u8);
        out.push(r.revocation_required as u8);
        out.extend_from_slice(&r.sessions.to_le_bytes());
        out.extend_from_slice(&r.last_session_at.to_le_bytes());
        out.extend_from_slice(&r.reported_at.to_le_bytes());
        out.push(r.agent_version.len() as u8);
        out.extend_from_slice(r.agent_version.as_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Inverse of [`SignedWrapStatusReport::encode`]. Decoding proves nothing; call
    /// [`SignedWrapStatusReport::verify`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        const M: ReportError = ReportError::Malformed;
        fn flag(b: u8) -> Result<bool, ReportError> {
            match b {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(ReportError::Malformed),
            }
        }
        let mut r = Reader::new(bytes);
        if r.take(4) != Some(&REPORT_MAGIC[..]) {
            return Err(M);
        }
        let channel = ChannelId(r.array::<32>().ok_or(M)?);
        let holder = r.array::<32>().ok_or(M)?;
        let role = ReportRole::from_byte(r.u8().ok_or(M)?).ok_or(M)?;
        let suite = r.u8().ok_or(M)?;
        let hop = HopKex::from_byte(r.u8().ok_or(M)?).ok_or(M)?;
        let edge_ca_pinned = flag(r.u8().ok_or(M)?)?;
        let revocation_required = flag(r.u8().ok_or(M)?)?;
        let sessions = r.u32_le().ok_or(M)?;
        let last_session_at = r.u64_le().ok_or(M)?;
        let reported_at = r.u64_le().ok_or(M)?;
        let version_len = r.u8().ok_or(M)? as usize;
        let agent_version = std::str::from_utf8(r.take(version_len).ok_or(M)?).map_err(|_| M)?.to_string();
        if !version_ok(&agent_version) {
            return Err(M);
        }
        let signature = r.array::<64>().ok_or(M)?;
        if !r.finish() {
            return Err(M);
        }
        Ok(Self {
            report: WrapStatusReport {
                channel,
                holder,
                role,
                suite,
                hop,
                edge_ca_pinned,
                revocation_required,
                sessions,
                last_session_at,
                reported_at,
                agent_version,
            },
            signature,
        })
    }

    /// Verify the holder's signature. The caller checks membership and freshness.
    pub fn verify(&self) -> Result<(), ReportError> {
        let vk = VerifyingKey::from_bytes(&self.report.holder).map_err(|_| ReportError::BadKey)?;
        vk.verify_strict(&self.report.signing_bytes(), &ed25519_dalek::Signature::from_bytes(&self.signature))
            .map_err(|_| ReportError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder() -> SigningKey {
        SigningKey::from_bytes(&[0x41; 32])
    }

    fn report() -> WrapStatusReport {
        WrapStatusReport {
            channel: ChannelId([0x11; 32]),
            holder: holder().verifying_key().to_bytes(),
            role: ReportRole::Wrap,
            suite: 1,
            hop: HopKex::Hybrid,
            edge_ca_pinned: true,
            revocation_required: true,
            sessions: 2,
            last_session_at: 1_700_000_000,
            reported_at: 1_700_000_100,
            agent_version: "0.9.0".to_string(),
        }
    }

    #[test]
    fn a_report_round_trips_and_verifies() {
        let signed = report().sign(&holder()).unwrap();
        let bytes = signed.encode();
        let back = SignedWrapStatusReport::decode(&bytes).unwrap();
        assert_eq!(back, signed);
        assert_eq!(back.verify(), Ok(()));
    }

    #[test]
    fn a_report_cannot_be_signed_for_another_holder_or_altered_afterwards() {
        let other = SigningKey::from_bytes(&[0x42; 32]);
        assert!(report().sign(&other).is_none(), "the report names a different holder");

        let signed = report().sign(&holder()).unwrap();
        // Every field is covered: change each in turn and the signature no longer verifies.
        let mut cases: Vec<SignedWrapStatusReport> = Vec::new();
        let edit = |f: &dyn Fn(&mut WrapStatusReport)| {
            let mut s = signed.clone();
            f(&mut s.report);
            s
        };
        cases.push(edit(&|r| r.channel = ChannelId([0x12; 32])));
        cases.push(edit(&|r| r.role = ReportRole::Expose));
        cases.push(edit(&|r| r.suite = 2));
        cases.push(edit(&|r| r.hop = HopKex::Classical));
        cases.push(edit(&|r| r.edge_ca_pinned = false));
        cases.push(edit(&|r| r.revocation_required = false));
        cases.push(edit(&|r| r.sessions = 3));
        cases.push(edit(&|r| r.last_session_at += 1));
        cases.push(edit(&|r| r.reported_at += 1));
        cases.push(edit(&|r| r.agent_version = "0.9.1".to_string()));
        for (i, c) in cases.iter().enumerate() {
            assert_eq!(c.verify(), Err(ReportError::BadSignature), "case {i}");
        }
        // Naming another holder: that holder did not sign.
        let mut swapped = signed.clone();
        swapped.report.holder = other.verifying_key().to_bytes();
        assert_eq!(swapped.verify(), Err(ReportError::BadSignature));
    }

    #[test]
    fn malformed_bytes_and_out_of_range_fields_do_not_decode() {
        let bytes = report().sign(&holder()).unwrap().encode();
        assert_eq!(SignedWrapStatusReport::decode(&bytes[..bytes.len() - 1]), Err(ReportError::Malformed));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(SignedWrapStatusReport::decode(&trailing), Err(ReportError::Malformed));
        for (offset, value) in [(0usize, b'X'), (68, 9u8), (70, 7), (71, 2), (72, 2)] {
            let mut b = bytes.clone();
            b[offset] = value;
            assert_eq!(SignedWrapStatusReport::decode(&b), Err(ReportError::Malformed), "offset {offset}");
        }
        let mut long = report();
        long.agent_version = "v".repeat(REPORT_MAX_VERSION + 1);
        assert!(long.sign(&holder()).is_none());
        let mut control = report();
        control.agent_version = "a\nb".to_string();
        assert!(control.sign(&holder()).is_none());
    }
}
