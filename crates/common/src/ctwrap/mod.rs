//! ct-wrap core: the hybrid (classical + post-quantum) building blocks of the `legacy-forward`
//! profile. Everything here is new and additive; the classic paths in [`crate::noise`],
//! [`crate::a2a`] and [`crate::channel`] are not touched, and
//! `tests/golden_classic_wire.rs` pins their bytes against a fixture recorded on `main`.
//!
//! | module | what it defines |
//! |---|---|
//! | [`mlkem`] | ML-KEM-768 (FIPS 203) behind a small typed API |
//! | [`hybrid_sig`] | Ed25519 + ML-DSA-65 (FIPS 204) signatures; both must verify |
//! | [`e2e`] | suite `ct-e2e/1`: `Noise_IKpsk0+psk2` with both PSKs from ML-KEM-768, key confirmation |
//! | [`channel_id`] | the self-certifying channel id `ct-wrap-channel-v1` and the manifest |
//! | [`grant`] | grant format v2 (hybrid signed, names the member's X25519 and ML-KEM keys) |
//! | [`invite`] | invitation v2, the invite code and the one-time-seed redemption protocol (MAC) |
//! | [`join`] | join request v2: how a member presents a grant v2 to the edge |
//! | [`report`] | the self-reported status an end sends for the provider's portal page |
//! | [`request`] | hybrid signed requests to the control plane: Ed25519 and ML-DSA-65 over method, path, body hash, time and nonce |
//! | [`revocation`] | the operator-signed list of a channel's revoked grants |
//! | [`mesh`] | profile `mesh-pq`: `ct-e2e/1` for mesh channel sessions and `ct-client` tunnels, chosen per mesh or channel |
//! | [`mesh_rekey`] | in-band key renewal of a `mesh-pq` channel session: typed records, who starts and when, bounds, stalls (no I/O, no clock) |
//! | [`rekey`] | in-band key renewal: a session moves to the keys of a fresh handshake while its streams keep running |
//! | [`drain`] | how long a session past its key bound may finish its streams: time and bytes, never unbounded, and where the two values come from |
//!
//! Scope of the post-quantum claim (see `formal/ct-wrap/`): the bytes between `wrap` and
//! `expose` stay confidential against a recorded transcript and a later quantum computer, as
//! long as X25519 **or** ML-KEM-768 holds. Both ends of the handshake are authenticated under
//! the same condition: the responder by its X25519 and ML-KEM static keys, which the channel
//! id commits to, and the initiator by its X25519 and ML-KEM static keys, which its grant v2
//! names under the operator's hybrid signature ([`grant::authorize_handshake_peer`]); the
//! responder holds no session before the initiator has confirmed the keys. Grants,
//! invitations and manifests are signed with both Ed25519 and ML-DSA-65, and the right to
//! redeem an invitation is proved with a MAC, not with a signature ([`invite`]). The holder's
//! Ed25519 attestation of its Noise key (v1) is still carried, but nothing rests on it.
//!
//! The whole module is behind the cargo feature `ct-wrap`, which is off by default, so a crate
//! that does not ask for it compiles exactly the dependency set it compiled before: the same
//! packages, the same features and the same edges between them. `Cargo.lock` is part of that
//! promise (a re-resolved lock file can move an existing package to another version of a
//! dependency without adding or removing anything); `scripts/ct-wrap-e2e/dep-edges.py`
//! compares the production graph with `main` in CI.

pub mod channel_id;
pub mod drain;
pub mod e2e;
pub mod grant;
pub mod hybrid_sig;
pub mod invite;
pub mod join;
pub mod mesh;
pub mod mesh_rekey;
pub mod mlkem;
pub mod rekey;
pub mod report;
pub mod request;
pub mod shell;
pub mod revocation;
mod wire;

/// Profile name carried in grant v2 and invitation v2.
pub const PROFILE_LEGACY_FORWARD: &str = "legacy-forward";
