//! `ct-topology`: the model of a signed topology (format `ct-topology/2`) and everything that
//! can be decided about it without touching the outside world.
//!
//! | module | what it does |
//! |---|---|
//! | [`model`] | nodes, services, connections, limits |
//! | [`file`] | the topology file (JSON), strict reader and writer |
//! | [`canon`] | the canonical bytes and their hash, strict decoder |
//! | [`validate`] | the rules, and hints for chains and single points of failure |
//! | [`diff`] | what changed, and which changes widen access |
//! | [`compile`] | channels, admissions and the fixed settings of a channel process |
//! | `genesis`, `revision`, `lease` | the signed chain: who owns it, what was signed, how fresh (feature `ct-wrap`) |
//!
//! **Pure.** No file, no socket, no clock, no randomness, no async and no global state: the
//! current time and every random value are arguments. The same input gives the same bytes on
//! every platform; the crate builds for `wasm32-unknown-unknown`.
//!
//! **Input from an untrusted control plane** goes through the strict decoders only
//! ([`canon`], and the decoders of the signed objects): size and count limits first, one
//! encoding per value, trailing bytes and unsorted keys are errors, and each error names the
//! element it is about.
//!
//! **Not here.** Storage and routes (AP-13), keys on disk, the agent's
//! consent (AP-19), reports and health (AP-22). The plan's TOML syntax is not here either: it
//! needs a parser dependency and is the same [`file`] schema; add it where the editor needs it.

pub mod canon;
pub mod codec;
pub mod compile;
pub mod diff;
pub mod file;
pub mod model;
pub mod validate;

#[cfg(feature = "ct-wrap")]
pub mod genesis;
#[cfg(feature = "ct-wrap")]
pub mod lease;
#[cfg(feature = "ct-wrap")]
pub mod revision;
#[cfg(feature = "ct-wrap")]
pub mod seal;

pub use model::{limits, Name, Topology, FORMAT};
