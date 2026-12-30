//! CADS Tunnel Edge — operator-run, public. Coordinates Rendezvous and relays
//! ciphertext only as fallback; never in the trust path. See ADR-0004/0015.

pub mod admin;
/// trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
pub mod agent_key;
pub mod audit_log;
pub mod blocking_writer;
/// #1064: no caller anywhere in the workspace, no timeout on its accept/read path, and
/// `verify_stateless` gives it no replay protection -- gated out of the public API surface
/// rather than deleted, so a future admission path's design decisions (timeouts, who owns
/// the `ReplayCache` for `ct_common::credential::verify_fresh`) aren't made by omission.
#[cfg(test)]
pub mod auth;
pub mod channel_authorize;
/// The client's source address toward the operator's own control plane (PROXY v2 + MAC).
pub mod client_addr;
pub mod grant_revocation;
pub mod channel_broker;
pub mod config;
pub mod edge_mesh_client;
pub mod ja4;
pub mod join_reject_guard;
pub mod log_throttle;
pub mod observe;
pub mod path_watch;
pub mod pki;
/// #782: the dedicated receipts signing key (`edge-receipts-key.bin`) and its env toggle.
pub mod receipts;
pub mod relay;
pub mod relay_gate;
pub mod serve;
pub mod shutdown;
pub mod source_allow;
pub mod source_guard;
#[cfg(test)]
mod edge_limits_tests;
pub mod sni;
pub mod state;
pub mod transport;
/// ct-wrap: admission of `legacy-forward` members (grant v2), next to the classic path.
pub mod wrap_admission;
mod sqlite_util;
pub mod tunnel_history;
pub mod ws_channel;

/// Stable crate identifier, used by the P0.1 smoke test.
pub const CRATE_NAME: &str = "ct-edge";

#[cfg(test)]
mod tests {
    #[test]
    fn depends_on_common() {
        assert_eq!(ct_common::CRATE_NAME, "ct-common");
        assert_eq!(super::CRATE_NAME, "ct-edge");
    }
}
