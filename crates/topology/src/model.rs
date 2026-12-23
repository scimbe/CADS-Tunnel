//! The topology as a value: nodes, services and connections. No keys, codes, addresses of
//! people or grants; it is safe to keep in version control.
//!
//! A node is a role that machines fill in, not a machine. A connection says who may open a
//! session to whom: in a pair `from` opens and `to` accepts, in a star the one `hub` accepts
//! and every spoke opens. Nothing here is symmetric: a connection from A to B never lets B
//! open a session to A.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Format name carried by files and by the canonical form.
pub const FORMAT: &str = "ct-topology/2";

/// Size limits. They apply to every reader (file, canonical bytes) and to `validate`.
pub mod limits {
    /// Largest input any reader looks at.
    pub const MAX_INPUT_BYTES: usize = 256 * 1024;
    pub const MAX_NODES: usize = 200;
    pub const MAX_CONNECTIONS: usize = 1000;
    /// Connections that name one node (each is one channel process on every machine of it).
    pub const MAX_PER_NODE: usize = 64;
    /// Machines on the spoke side of one star (a spoke of kind many counts as its `max`).
    pub const MAX_SPOKES: usize = 32;
    pub const MAX_LABELS: usize = 16;
    pub const MAX_SERVICES: usize = 16;
    pub const MAX_USES: usize = 16;
    /// Largest `max` of a node of kind `many`.
    pub const MAX_INSTANCES: u16 = 200;
    /// Admission lines a topology may compile to at its largest size, and places a reader keeps.
    pub const MAX_ADMISSIONS: usize = 20_000;
    pub const MAX_NAME_LEN: usize = 32;
    pub const MAX_HOST_LEN: usize = 253;
    /// Nesting depth a file may have (the schema itself needs 4).
    pub const MAX_FILE_DEPTH: usize = 8;
}

/// A name of a node, connection, service or label: lower case letters, digits and single
/// hyphens inside, 1 to 32 bytes. Fixed so a name can be quoted in an error, a path or a
/// metric label without escaping.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong,
    BadChar,
    HyphenAtEdge,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameError::Empty => "name is empty",
            NameError::TooLong => "name is longer than 32 bytes",
            NameError::BadChar => "name may only hold a-z, 0-9 and '-'",
            NameError::HyphenAtEdge => "name must not start or end with '-'",
        })
    }
}

impl Name {
    pub fn new(s: &str) -> Result<Self, NameError> {
        if s.is_empty() {
            return Err(NameError::Empty);
        }
        if s.len() > limits::MAX_NAME_LEN {
            return Err(NameError::TooLong);
        }
        if !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(NameError::BadChar);
        }
        if s.starts_with('-') || s.ends_with('-') {
            return Err(NameError::HyphenAtEdge);
        }
        Ok(Name(s.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a service of a node points on that machine: `host:port`, host in lower case letters,
/// digits, `.` and `-` (a name or an IPv4 address), port 1 to 65535.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> Result<Self, &'static str> {
        if host.is_empty() || host.len() > limits::MAX_HOST_LEN {
            return Err("target host is empty or longer than 253 bytes");
        }
        if !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-') {
            return Err("target host may only hold a-z, 0-9, '.' and '-'");
        }
        if port == 0 {
            return Err("target port is 0");
        }
        Ok(Target { host: host.to_string(), port })
    }

    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let (host, port) = s.rsplit_once(':').ok_or("target is not host:port")?;
        let port: u16 = port.parse().map_err(|_| "target port is not a number from 1 to 65535")?;
        Target::new(host, port)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Exactly one machine.
    Single,
    /// Up to `max` machines; each one gets its own channel.
    Many { max: u16 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub kind: Kind,
    /// A machine of somebody else, shared with this topology. Only in pairs.
    pub guest: bool,
    pub labels: BTreeSet<Name>,
    /// Services this node offers when it accepts.
    pub services: BTreeMap<Name, Target>,
}

impl Node {
    pub fn single() -> Self {
        Node { kind: Kind::Single, guest: false, labels: BTreeSet::new(), services: BTreeMap::new() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathPref {
    Any,
    RelayOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `from` opens, `to` accepts.
    Pair { from: Name, to: Name },
    /// The `hub` accepts; every spoke opens a session to it. Spokes never reach each other.
    Star { hub: Name, spokes: BTreeSet<Name> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub shape: Shape,
    /// Services of the accepting node this connection may use.
    pub uses: BTreeSet<Name>,
    pub path: PathPref,
}

impl Connection {
    /// The node that accepts.
    pub fn acceptor(&self) -> &Name {
        match &self.shape {
            Shape::Pair { to, .. } => to,
            Shape::Star { hub, .. } => hub,
        }
    }
    /// The nodes that open, in order.
    pub fn initiators(&self) -> Vec<&Name> {
        match &self.shape {
            Shape::Pair { from, .. } => vec![from],
            Shape::Star { spokes, .. } => spokes.iter().collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Topology {
    pub name: Name,
    pub nodes: BTreeMap<Name, Node>,
    pub connections: BTreeMap<Name, Connection>,
}
