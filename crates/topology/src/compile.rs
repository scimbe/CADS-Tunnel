//! The translator: a validated topology and the machines that fill its nodes become channels,
//! and channels become admissions (who may open, who may accept). Pure: no keys, no ids that
//! need randomness; those are added where the plan is carried out.
//!
//! Unlike the older provisioning code, which settles the direction after sorting the
//! members, the direction here is the one the topology states. Nothing ever gets `Both`.

use crate::model::*;
use crate::validate::{is_valid, validate, Finding};
use std::collections::{BTreeMap, BTreeSet};

/// A machine in the role of a node: node and number of the machine (0 for a single node).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub node: Name,
    pub index: u16,
}

/// How many machines fill each node. A missing single node counts as 1, a missing `many`
/// node as 0.
pub type Instances = BTreeMap<Name, u16>;

/// Every node at its largest size.
pub fn full_instances(t: &Topology) -> Instances {
    t.nodes
        .iter()
        .map(|(n, node)| (n.clone(), match node.kind { Kind::Single => 1, Kind::Many { max } => max }))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Initiate,
    Accept,
}

/// Names a channel without its id: the connection, the accepting machine and, in a pair, the
/// opening machine (a star is one channel for all its spokes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelKey {
    pub connection: Name,
    pub acceptor: Slot,
    pub initiator: Option<Slot>,
}

/// One line of what the provider's admission needs: this machine may take this role on this
/// channel. Never both roles.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Admission {
    pub channel: ChannelKey,
    pub member: Slot,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub key: ChannelKey,
    pub initiators: Vec<Slot>,
    /// The services the accepting side may serve on it, with their targets.
    pub services: Vec<(Name, Target)>,
    pub path: PathPref,
    /// How many sessions the accepting process has to serve at the same time.
    pub builders: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub channels: Vec<Channel>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// The topology has errors; the findings say which.
    Invalid(Vec<Finding>),
    /// More machines than the node allows.
    TooManyMachines { node: Name, count: u16, allowed: u16 },
    /// Instances for a node the topology does not have.
    UnknownNode(Name),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::Invalid(v) => write!(f, "the topology has {} error(s), first: {}", v.len(), v[0]),
            CompileError::TooManyMachines { node, count, allowed } => write!(f, "node {node}: {count} machines, at most {allowed}"),
            CompileError::UnknownNode(n) => write!(f, "machines given for node {n}, which does not exist"),
        }
    }
}

impl std::error::Error for CompileError {}

pub fn compile(t: &Topology, instances: &Instances) -> Result<Plan, CompileError> {
    let findings = validate(t);
    if !is_valid(&findings) {
        return Err(CompileError::Invalid(findings.into_iter().filter(|f| f.severity == crate::validate::Severity::Error).collect()));
    }
    for (n, count) in instances {
        let node = t.nodes.get(n).ok_or_else(|| CompileError::UnknownNode(n.clone()))?;
        let allowed = match node.kind { Kind::Single => 1, Kind::Many { max } => max };
        if *count > allowed {
            return Err(CompileError::TooManyMachines { node: n.clone(), count: *count, allowed });
        }
    }
    let count_of = |n: &Name| -> u16 {
        instances.get(n).copied().unwrap_or(match t.nodes[n].kind { Kind::Single => 1, Kind::Many { .. } => 0 })
    };
    let slots = |n: &Name| -> Vec<Slot> { (0..count_of(n)).map(|i| Slot { node: n.clone(), index: i }).collect() };

    let mut channels = Vec::new();
    for (cname, c) in &t.connections {
        let acc_node = c.acceptor();
        let services: Vec<(Name, Target)> =
            c.uses.iter().map(|u| (u.clone(), t.nodes[acc_node].services[u].clone())).collect();
        match &c.shape {
            Shape::Pair { from, to } => {
                for a in slots(to) {
                    for i in slots(from) {
                        channels.push(Channel {
                            key: ChannelKey { connection: cname.clone(), acceptor: a.clone(), initiator: Some(i.clone()) },
                            initiators: vec![i],
                            services: services.clone(),
                            path: c.path,
                            builders: 1,
                        });
                    }
                }
            }
            Shape::Star { hub, spokes } => {
                let initiators: Vec<Slot> = spokes.iter().flat_map(&slots).collect();
                for a in slots(hub) {
                    if initiators.is_empty() {
                        continue;
                    }
                    channels.push(Channel {
                        key: ChannelKey { connection: cname.clone(), acceptor: a, initiator: None },
                        builders: initiators.len() as u32,
                        initiators: initiators.clone(),
                        services: services.clone(),
                        path: c.path,
                    });
                }
            }
        }
    }
    channels.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(Plan { channels })
}

impl Plan {
    /// Every line the admission has to hold, and nothing else.
    pub fn admissions(&self) -> BTreeSet<Admission> {
        let mut out = BTreeSet::new();
        for c in &self.channels {
            out.insert(Admission { channel: c.key.clone(), member: c.key.acceptor.clone(), role: Role::Accept });
            for i in &c.initiators {
                out.insert(Admission { channel: c.key.clone(), member: i.clone(), role: Role::Initiate });
            }
        }
        out
    }

    /// May `opener` open a session to `acceptor` on some channel? The reverse is a separate
    /// question and is false unless a connection of its own says so.
    pub fn may_open(&self, opener: &Slot, acceptor: &Slot) -> bool {
        self.channels.iter().any(|c| &c.key.acceptor == acceptor && c.initiators.contains(opener))
    }
}

/// The fixed settings of a channel process of this role (nothing secret; keys, pins and the
/// control plane address come from the machine). `grace_secs` is the period of the freshness
/// proof: a control plane outage shorter than that does not end a forward.
pub fn child_settings(role: Role, builders: u32, grace_secs: u64) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("CT_CHANNEL_GRANT_RECHECK_GRACE_SECS", grace_secs.to_string()),
        ("CT_CHANNEL_REQUIRE_PEER_GRANT", "1".to_string()),
        ("CT_CHANNEL_REVOCATION", "require".to_string()),
    ];
    if role == Role::Accept {
        v.push(("CT_CHANNEL_SERVE_CONCURRENCY", builders.to_string()));
    }
    v.push(("CT_MESH_E2E", "pq-required".to_string()));
    v
}
