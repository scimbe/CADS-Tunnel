//! The canonical binary form of a topology: the bytes that are hashed and signed.
//!
//! One value has one encoding (maps and sets in key order, no optional spellings), and the
//! decoder accepts nothing else: `encode(decode(b)) == b` for every `b` it accepts. Comments,
//! key order and white space of a file therefore never change the hash.
//!
//! ```text
//! "CTT" ‖ 0x02 ‖ name
//!   ‖ u32 nodes      { name ‖ kind(0 single | 1 many ‖ u16 max) ‖ guest(0|1)
//!                      ‖ u32 labels { name } ‖ u32 services { name ‖ host ‖ u16 port } }
//!   ‖ u32 connections{ name ‖ shape(0 pair: from ‖ to | 1 star: hub ‖ u32 spokes { name })
//!                      ‖ u32 uses { name } ‖ path(0 any | 1 relay-only) }
//! ```
//! Strings and byte strings carry a `u32` little-endian length; keys are strictly increasing.

use crate::codec::{strictly_after, Dec, DecodeError, Enc};
use crate::model::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAGIC: &[u8; 3] = b"CTT";
const VERSION: u8 = 2;
const HASH_DOMAIN: &[u8] = b"ct-topology/2 topology";

impl Topology {
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(MAGIC).u8(VERSION).str(self.name.as_str());
        e.u32(self.nodes.len() as u32);
        for (name, n) in &self.nodes {
            e.str(name.as_str());
            match n.kind {
                Kind::Single => e.u8(0),
                Kind::Many { max } => e.u8(1).u16(max),
            };
            e.u8(n.guest as u8);
            e.u32(n.labels.len() as u32);
            for l in &n.labels {
                e.str(l.as_str());
            }
            e.u32(n.services.len() as u32);
            for (s, t) in &n.services {
                e.str(s.as_str()).str(&t.host).u16(t.port);
            }
        }
        e.u32(self.connections.len() as u32);
        for (name, c) in &self.connections {
            e.str(name.as_str());
            match &c.shape {
                Shape::Pair { from, to } => e.u8(0).str(from.as_str()).str(to.as_str()),
                Shape::Star { hub, spokes } => {
                    e.u8(1).str(hub.as_str()).u32(spokes.len() as u32);
                    for s in spokes {
                        e.str(s.as_str());
                    }
                    &mut e
                }
            };
            e.u32(c.uses.len() as u32);
            for u in &c.uses {
                e.str(u.as_str());
            }
            e.u8(match c.path {
                PathPref::Any => 0,
                PathPref::RelayOnly => 1,
            });
        }
        e.finish()
    }

    /// SHA-256 over the domain and the canonical bytes. What a revision commits to.
    pub fn hash(&self) -> [u8; 32] {
        hash_bytes(&self.encode())
    }

    /// Strict reader for bytes from an untrusted source.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > limits::MAX_INPUT_BYTES {
            return Err(DecodeError { at: String::new(), reason: "input is larger than 256 KiB" });
        }
        let mut d = Dec::new(bytes);
        if &d.array::<3>()? != MAGIC {
            return Err(d.err("not a topology (bad magic)"));
        }
        if d.u8()? != VERSION {
            return Err(d.err("unknown version"));
        }
        let name = name(&mut d)?;
        let mut nodes = BTreeMap::new();
        let n = d.count(limits::MAX_NODES, 14)?;
        let mut prev = None;
        for _ in 0..n {
            let key = name_in(&mut d, "node")?;
            if !strictly_after(&prev, &key) {
                return Err(d.err("nodes are not in strictly increasing order"));
            }
            prev = Some(key.clone());
            let node = d.within(format!("node {key}"), node)?;
            nodes.insert(key, node);
        }
        let mut connections = BTreeMap::new();
        let n = d.count(limits::MAX_CONNECTIONS, 14)?;
        let mut prev = None;
        for _ in 0..n {
            let key = name_in(&mut d, "connection")?;
            if !strictly_after(&prev, &key) {
                return Err(d.err("connections are not in strictly increasing order"));
            }
            prev = Some(key.clone());
            let c = d.within(format!("connection {key}"), connection)?;
            connections.insert(key, c);
        }
        d.finish()?;
        Ok(Topology { name, nodes, connections })
    }
}

/// Hash of canonical topology bytes (same domain as [`Topology::hash`]).
pub fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((HASH_DOMAIN.len() as u32).to_le_bytes());
    h.update(HASH_DOMAIN);
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
    h.finalize().into()
}

fn name(d: &mut Dec) -> Result<Name, DecodeError> {
    let s = d.str(limits::MAX_NAME_LEN)?;
    Name::new(s).map_err(|e| d.err(name_reason(e)))
}

fn name_in(d: &mut Dec, what: &str) -> Result<Name, DecodeError> {
    d.within(what.to_string(), name)
}

fn name_reason(e: NameError) -> &'static str {
    match e {
        NameError::Empty => "name is empty",
        NameError::TooLong => "name is longer than 32 bytes",
        NameError::BadChar => "name may only hold a-z, 0-9 and '-'",
        NameError::HyphenAtEdge => "name must not start or end with '-'",
    }
}

fn name_set(d: &mut Dec, max: usize, what: &str) -> Result<BTreeSet<Name>, DecodeError> {
    let n = d.count(max, 5)?;
    let mut out = BTreeSet::new();
    let mut prev = None;
    for _ in 0..n {
        let x = name_in(d, what)?;
        if !strictly_after(&prev, &x) {
            return Err(d.err("entries are not in strictly increasing order"));
        }
        prev = Some(x.clone());
        out.insert(x);
    }
    Ok(out)
}

fn node(d: &mut Dec) -> Result<Node, DecodeError> {
    let kind = match d.u8()? {
        0 => Kind::Single,
        1 => Kind::Many { max: d.u16()? },
        _ => return Err(d.err("unknown node kind")),
    };
    let guest = d.flag()?;
    let labels = d.within("labels".into(), |d| name_set(d, limits::MAX_LABELS, "label"))?;
    let n = d.count(limits::MAX_SERVICES, 11)?;
    let mut services = BTreeMap::new();
    let mut prev = None;
    for _ in 0..n {
        let s = name_in(d, "service")?;
        if !strictly_after(&prev, &s) {
            return Err(d.err("services are not in strictly increasing order"));
        }
        prev = Some(s.clone());
        let host = d.str(limits::MAX_HOST_LEN)?;
        let port = d.u16()?;
        let t = Target::new(host, port).map_err(|r| d.err_at(&format!("service {s}"), r))?;
        services.insert(s, t);
    }
    Ok(Node { kind, guest, labels, services })
}

fn connection(d: &mut Dec) -> Result<Connection, DecodeError> {
    let shape = match d.u8()? {
        0 => Shape::Pair { from: name_in(d, "from")?, to: name_in(d, "to")? },
        1 => {
            let hub = name_in(d, "hub")?;
            let spokes = d.within("spokes".into(), |d| name_set(d, limits::MAX_SPOKES, "spoke"))?;
            Shape::Star { hub, spokes }
        }
        _ => return Err(d.err("unknown connection shape")),
    };
    let uses = d.within("use".into(), |d| name_set(d, limits::MAX_USES, "service"))?;
    let path = match d.u8()? {
        0 => PathPref::Any,
        1 => PathPref::RelayOnly,
        _ => return Err(d.err("unknown path preference")),
    };
    Ok(Connection { shape, uses, path })
}
