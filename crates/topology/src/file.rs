//! The topology file. The schema is a serde structure, so the format is one thin layer on top
//! of it; JSON is read and written here. (The plan's TOML is the same structure behind a
//! different parser and needs a new dependency; see the crate documentation.)
//!
//! The reader is strict because the file may come from somebody else: size and nesting limits
//! are checked before parsing, unknown fields, duplicate keys and duplicate list entries are
//! errors, and every name and target is checked with the rules of the model. It checks syntax
//! only; the rules of the topology are [`crate::validate`].

use crate::model::*;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError {
    pub at: String,
    pub reason: String,
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.at.is_empty() {
            f.write_str(&self.reason)
        } else {
            write!(f, "{}: {}", self.at, self.reason)
        }
    }
}

impl std::error::Error for FileError {}

fn fe(at: impl Into<String>, reason: impl Into<String>) -> FileError {
    FileError { at: at.into(), reason: reason.into() }
}

/// A JSON object that refuses a key twice.
struct Unique<V>(Vec<(String, V)>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Unique<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Vis<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> Visitor<'de> for Vis<V> {
            type Value = Unique<V>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                while let Some(k) = m.next_key::<String>()? {
                    if !seen.insert(k.clone()) {
                        return Err(serde::de::Error::custom(format!("key `{k}` appears twice")));
                    }
                    out.push((k, m.next_value()?));
                }
                Ok(Unique(out))
            }
        }
        d.deserialize_map(Vis(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    format: String,
    name: String,
    #[serde(default = "empty_unique")]
    nodes: Unique<RawNode>,
    #[serde(default = "empty_unique")]
    connections: Unique<RawConn>,
}

fn empty_unique<V>() -> Unique<V> {
    Unique(Vec::new())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    kind: String,
    max: Option<u16>,
    #[serde(default)]
    guest: bool,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default = "empty_unique")]
    services: Unique<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConn {
    from: Option<String>,
    to: Option<String>,
    hub: Option<String>,
    spokes: Option<Vec<String>>,
    #[serde(default, rename = "use")]
    uses: Vec<String>,
    path: Option<String>,
}

/// Nesting depth of a JSON text, counting only brackets outside strings.
fn depth(text: &str) -> usize {
    let (mut d, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for b in text.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                d += 1;
                max = max.max(d);
            }
            b'}' | b']' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn name(at: &str, s: &str) -> Result<Name, FileError> {
    Name::new(s).map_err(|e| fe(at, format!("`{s}`: {e}")))
}

fn name_set(at: &str, list: &[String], max: usize) -> Result<BTreeSet<Name>, FileError> {
    if list.len() > max {
        return Err(fe(at, format!("{} entries, at most {max}", list.len())));
    }
    let mut out = BTreeSet::new();
    for s in list {
        if !out.insert(name(at, s)?) {
            return Err(fe(at, format!("`{s}` is listed twice")));
        }
    }
    Ok(out)
}

/// Read a topology from JSON text.
pub fn parse_json(text: &str) -> Result<Topology, FileError> {
    if text.len() > limits::MAX_INPUT_BYTES {
        return Err(fe("", "file is larger than 256 KiB"));
    }
    if depth(text) > limits::MAX_FILE_DEPTH {
        return Err(fe("", format!("nested deeper than {} levels", limits::MAX_FILE_DEPTH)));
    }
    let raw: RawFile = serde_json::from_str(text).map_err(|e| fe("file", e.to_string()))?;
    if raw.format != FORMAT {
        return Err(fe("format", format!("`{}` is not {FORMAT}", raw.format)));
    }
    let tname = name("name", &raw.name)?;
    if raw.nodes.0.len() > limits::MAX_NODES {
        return Err(fe("nodes", format!("{} nodes, at most {}", raw.nodes.0.len(), limits::MAX_NODES)));
    }
    if raw.connections.0.len() > limits::MAX_CONNECTIONS {
        return Err(fe("connections", format!("{} connections, at most {}", raw.connections.0.len(), limits::MAX_CONNECTIONS)));
    }
    let mut nodes = BTreeMap::new();
    for (k, n) in raw.nodes.0 {
        let at = format!("node {k}");
        let key = name(&at, &k)?;
        let kind = match (n.kind.as_str(), n.max) {
            ("single", None) => Kind::Single,
            ("single", Some(_)) => return Err(fe(at, "`max` belongs to kind many")),
            ("many", Some(max)) => Kind::Many { max },
            ("many", None) => return Err(fe(at, "kind many needs `max`")),
            (other, _) => return Err(fe(at, format!("kind `{other}` is neither single nor many"))),
        };
        let labels = name_set(&format!("{at} labels"), &n.labels, limits::MAX_LABELS)?;
        if n.services.0.len() > limits::MAX_SERVICES {
            return Err(fe(format!("{at} services"), format!("{} services, at most {}", n.services.0.len(), limits::MAX_SERVICES)));
        }
        let mut services = BTreeMap::new();
        for (s, target) in n.services.0 {
            let sat = format!("{at} service {s}");
            let t = Target::parse(&target).map_err(|r| fe(sat.clone(), r))?;
            services.insert(name(&sat, &s)?, t);
        }
        nodes.insert(key, Node { kind, guest: n.guest, labels, services });
    }
    let mut connections = BTreeMap::new();
    for (k, c) in raw.connections.0 {
        let at = format!("connection {k}");
        let key = name(&at, &k)?;
        let shape = match (c.from, c.to, c.hub, c.spokes) {
            (Some(f), Some(t), None, None) => Shape::Pair { from: name(&at, &f)?, to: name(&at, &t)? },
            (None, None, Some(h), Some(s)) => Shape::Star { hub: name(&at, &h)?, spokes: name_set(&format!("{at} spokes"), &s, limits::MAX_SPOKES)? },
            _ => return Err(fe(at, "give either `from` and `to`, or `hub` and `spokes`")),
        };
        let uses = name_set(&format!("{at} use"), &c.uses, limits::MAX_USES)?;
        let path = match c.path.as_deref() {
            None | Some("any") => PathPref::Any,
            Some("relay-only") => PathPref::RelayOnly,
            Some(o) => return Err(fe(at, format!("path `{o}` is neither any nor relay-only"))),
        };
        connections.insert(key, Connection { shape, uses, path });
    }
    Ok(Topology { name: tname, nodes, connections })
}

#[derive(Serialize)]
struct OutFile<'a> {
    format: &'a str,
    name: &'a str,
    nodes: BTreeMap<&'a str, OutNode>,
    connections: BTreeMap<&'a str, OutConn>,
}

#[derive(Serialize)]
struct OutNode {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max: Option<u16>,
    guest: bool,
    labels: Vec<String>,
    services: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct OutConn {
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spokes: Option<Vec<String>>,
    #[serde(rename = "use")]
    uses: Vec<String>,
    path: &'static str,
}

/// The file text of a topology (keys sorted; comments are not kept).
pub fn to_json(t: &Topology) -> String {
    let nodes = t
        .nodes
        .iter()
        .map(|(k, n)| {
            let (kind, max) = match n.kind {
                Kind::Single => ("single", None),
                Kind::Many { max } => ("many", Some(max)),
            };
            (
                k.as_str(),
                OutNode {
                    kind,
                    max,
                    guest: n.guest,
                    labels: n.labels.iter().map(|l| l.to_string()).collect(),
                    services: n.services.iter().map(|(s, t)| (s.to_string(), t.to_string())).collect(),
                },
            )
        })
        .collect();
    let connections = t
        .connections
        .iter()
        .map(|(k, c)| {
            let (from, to, hub, spokes) = match &c.shape {
                Shape::Pair { from, to } => (Some(from.to_string()), Some(to.to_string()), None, None),
                Shape::Star { hub, spokes } => (None, None, Some(hub.to_string()), Some(spokes.iter().map(|s| s.to_string()).collect())),
            };
            (
                k.as_str(),
                OutConn {
                    from,
                    to,
                    hub,
                    spokes,
                    uses: c.uses.iter().map(|u| u.to_string()).collect(),
                    path: match c.path {
                        PathPref::Any => "any",
                        PathPref::RelayOnly => "relay-only",
                    },
                },
            )
        })
        .collect();
    let out = OutFile { format: FORMAT, name: t.name.as_str(), nodes, connections };
    serde_json::to_string_pretty(&out).expect("a topology always serialises")
}
