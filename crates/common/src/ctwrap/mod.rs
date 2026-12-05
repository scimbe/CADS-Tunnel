//! ct-wrap core: the hybrid (classical + post-quantum) building blocks of the `legacy-forward`
//! profile. Everything here is new and additive; the classic paths in [`crate::noise`],
//! [`crate::a2a`] and [`crate::channel`] are not touched, and
//! `tests/golden_classic_wire.rs` pins their bytes against a fixture recorded on `main`.
//!
//! | module | what it defines |
//! |---|---|
//! | [`mlkem`] | ML-KEM-768 (FIPS 203) behind a small typed API |
//! | [`hybrid_sig`] | Ed25519 + ML-DSA-65 (FIPS 204) signatures; both must verify |
//! | [`e2e`] | suite `ct-e2e/1`: `Noise_IKpsk0+psk2` with both PSKs from ML-KEM-768 |
//! | [`channel_id`] | the self-certifying channel id `ct-wrap-channel-v1` and the manifest |
//! | [`grant`] | grant format v2 (hybrid signed, profile `legacy-forward`, `pq=required`) |
//! | [`invite`] | invitation v2, the invite code and the one-time-seed redemption protocol |
//!
//! Scope of the post-quantum claim (see `formal/ct-wrap/`): the bytes
//! between `wrap` and `expose` stay confidential against a recorded transcript and a later
//! quantum computer, as long as X25519 **or** ML-KEM-768 holds. Authentication of the
//! handshake itself rests on X25519 static keys and is classical; grants, invitations and
//! manifests are signed with both Ed25519 and ML-DSA-65.
//!
//! The whole module is behind the cargo feature `ct-wrap`, which is off by default, so a crate
//! that does not ask for it compiles exactly the dependency set it compiled before.

pub mod channel_id;
pub mod e2e;
pub mod grant;
pub mod hybrid_sig;
pub mod invite;
pub mod mlkem;
mod wire;

/// Profile name carried in grant v2 and invitation v2.
pub const PROFILE_LEGACY_FORWARD: &str = "legacy-forward";
