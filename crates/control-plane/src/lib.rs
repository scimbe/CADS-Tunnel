//! CADS Tunnel Control Plane — thin, self-hostable-ready coordination:
//! enrollment, Tunnel Registry, Rendezvous, billing. Holds no Agent/CA private
//! keys and never sees payload — but is not trust-material-free (#266): it
//! holds the credential-issuer signing key ([`credential::CredentialIssuer`],
//! currently unwired, #260), per-CA EAB credentials ([`acme_broker`]), and any
//! configured DNS-provider token ([`dns01_challenge`]) — operator secrets that
//! need the same protection/rotation care as any other. See ADR-0005
//! (enrollment/identity), ADR-0017 (thin control plane).

pub mod accounts;
pub mod acme_broker;
pub mod agent_key_issuer;
pub mod alerts;
pub mod edge_push;
pub mod ai_usage;
#[cfg(test)]
mod ai_billing_tests;
pub mod admin_identity;
pub mod audit_log;
pub mod billing;
pub mod cert_issuer;
pub mod client_addr;
pub mod cert_status;
pub mod client;
pub mod agent_challenges;
pub mod credential;
pub mod dns01_challenge;
pub mod direct_serving;
pub(crate) mod edge_admin_route;
pub mod edge_mesh;
pub mod enrollment;
pub mod gate;
pub mod host_info;
/// #438: real test scaffolding (M13.1's in-memory, unauthenticated router) that
/// otherwise read as shipping API -- gated out of every real build. Reachable from
/// this crate's own tests via `cfg(test)`; a dependent crate's tests enable
/// `test-support` on its dev-dependency to reach it too (see `ct-client`'s
/// `rendezvous.rs`).
#[cfg(any(test, feature = "test-support"))]
pub mod http;
pub mod installations;
pub(crate) mod legacy_token_layer;
pub mod installer;
pub mod issuance;
pub mod key_rotation;
pub mod membership_changes;
pub mod superpeer_board;
pub mod keycloak_admin;
pub mod oidc;
pub mod paddle;
pub mod payment;
pub mod portal;
pub mod portal_api;
#[cfg(feature = "ct-wrap")]
pub mod portal_services;
pub mod payment_provider;
pub mod pricing;
pub mod registry;
pub mod retention;
pub mod security_headers;
pub mod service;
pub mod storage;
pub mod topo_v2;
pub mod topology;
pub mod webhook_guard;
#[cfg(feature = "ct-wrap")]
pub mod wrap;
pub mod wrap_demo;

/// Stable crate identifier, used by the P0.1 smoke test.
pub const CRATE_NAME: &str = "ct-control-plane";

#[cfg(test)]
mod tests {
    #[test]
    fn depends_on_common() {
        assert_eq!(ct_common::CRATE_NAME, "ct-common");
        assert_eq!(super::CRATE_NAME, "ct-control-plane");
    }
}
