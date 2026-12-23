//! The rules a topology has to satisfy, and the hints it should come with.
//!
//! `validate` never stops at the first problem and never rewrites anything. Each finding names
//! the element (`node api`, `connection bus`) and has a stable [`Code`]. Errors make the
//! topology unusable for [`crate::compile`]; warnings do not, but an editor has to show them.

use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
}

/// A stable name per rule; tests and UI texts key on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Code {
    TooManyNodes,
    TooManyConnections,
    TooManyLabels,
    TooManyServices,
    TooManyUses,
    ManyMaxOutOfRange,
    GuestMany,
    UnknownNode,
    PairWithSelf,
    DuplicatePair,
    ManyToMany,
    HubNotSingle,
    StarWithoutSpokes,
    StarTooLarge,
    HubAmongSpokes,
    GuestInStar,
    UnknownService,
    TooManyConnectionsOnNode,
    /// The topology compiles to more admission lines than allowed at its largest size.
    TooManyAdmissions,
    /// Warning: A connects to B and B to C, nothing connects A to C.
    Chain,
    /// Warning: removing this node splits the rest of the topology.
    SinglePointOfFailure,
    /// Warning: a node no connection names.
    UnconnectedNode,
}

impl Code {
    pub fn name(self) -> &'static str {
        match self {
            Code::TooManyNodes => "too-many-nodes",
            Code::TooManyConnections => "too-many-connections",
            Code::TooManyLabels => "too-many-labels",
            Code::TooManyServices => "too-many-services",
            Code::TooManyUses => "too-many-uses",
            Code::ManyMaxOutOfRange => "many-max-out-of-range",
            Code::GuestMany => "guest-many",
            Code::UnknownNode => "unknown-node",
            Code::PairWithSelf => "pair-with-self",
            Code::DuplicatePair => "duplicate-pair",
            Code::ManyToMany => "many-to-many",
            Code::HubNotSingle => "hub-not-single",
            Code::StarWithoutSpokes => "star-without-spokes",
            Code::StarTooLarge => "star-too-large",
            Code::HubAmongSpokes => "hub-among-spokes",
            Code::GuestInStar => "guest-in-star",
            Code::UnknownService => "unknown-service",
            Code::TooManyConnectionsOnNode => "too-many-connections-on-node",
            Code::TooManyAdmissions => "too-many-admissions",
            Code::Chain => "chain",
            Code::SinglePointOfFailure => "single-point-of-failure",
            Code::UnconnectedNode => "unconnected-node",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub code: Code,
    /// The element, e.g. `node api` or `connection api-db`.
    pub element: String,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{s} [{}] {}: {}", self.code.name(), self.element, self.message)
    }
}

/// Machines a node can have at most.
fn machines_at_most(kind: Option<Kind>) -> u64 {
    match kind {
        Some(Kind::Single) => 1,
        Some(Kind::Many { max }) => max as u64,
        None => 0,
    }
}

/// Admission lines the topology compiles to when every node is at its largest size, counted
/// without building them (saturating, so a hostile `max` cannot overflow it). A channel has one
/// line for the machine that accepts and one for each that opens.
pub(crate) fn admissions_at_most(t: &Topology) -> u64 {
    let count = |n: &Name| machines_at_most(t.nodes.get(n).map(|x| x.kind));
    let mut total = 0u64;
    for c in t.connections.values() {
        let lines = match &c.shape {
            Shape::Pair { from, to } => count(to).saturating_mul(count(from)).saturating_mul(2),
            Shape::Star { hub, spokes } => {
                let openers = spokes.iter().map(count).fold(0u64, u64::saturating_add);
                if openers == 0 { 0 } else { count(hub).saturating_mul(openers.saturating_add(1)) }
            }
        };
        total = total.saturating_add(lines);
    }
    total
}

/// All findings, errors first, then in element order.
pub fn validate(t: &Topology) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |sev, code, element: String, message: String| out.push(Finding { severity: sev, code, element, message });
    let err = Severity::Error;

    if t.nodes.len() > limits::MAX_NODES {
        add(err, Code::TooManyNodes, "topology".into(), format!("{} nodes, at most {}", t.nodes.len(), limits::MAX_NODES));
    }
    if t.connections.len() > limits::MAX_CONNECTIONS {
        add(err, Code::TooManyConnections, "topology".into(), format!("{} connections, at most {}", t.connections.len(), limits::MAX_CONNECTIONS));
    }

    for (name, n) in &t.nodes {
        let el = format!("node {name}");
        if let Kind::Many { max } = n.kind {
            if max == 0 || max > limits::MAX_INSTANCES {
                add(err, Code::ManyMaxOutOfRange, el.clone(), format!("max is {max}, must be 1 to {}", limits::MAX_INSTANCES));
            }
            if n.guest {
                add(err, Code::GuestMany, el.clone(), "a guest is one machine; kind must be single".into());
            }
        }
        if n.labels.len() > limits::MAX_LABELS {
            add(err, Code::TooManyLabels, el.clone(), format!("{} labels, at most {}", n.labels.len(), limits::MAX_LABELS));
        }
        if n.services.len() > limits::MAX_SERVICES {
            add(err, Code::TooManyServices, el.clone(), format!("{} services, at most {}", n.services.len(), limits::MAX_SERVICES));
        }
    }

    let kind_of = |n: &Name| t.nodes.get(n).map(|x| x.kind);
    let mut seen_pairs: BTreeMap<(&Name, &Name), &Name> = BTreeMap::new();
    let mut per_node: BTreeMap<&Name, usize> = BTreeMap::new();

    for (cname, c) in &t.connections {
        let el = format!("connection {cname}");
        // Every name the connection mentions must be a node.
        let mentioned: Vec<&Name> = match &c.shape {
            Shape::Pair { from, to } => vec![from, to],
            Shape::Star { hub, spokes } => std::iter::once(hub).chain(spokes.iter()).collect(),
        };
        for m in &mentioned {
            if !t.nodes.contains_key(*m) {
                add(err, Code::UnknownNode, el.clone(), format!("names node {m}, which does not exist"));
            }
        }
        if c.uses.len() > limits::MAX_USES {
            add(err, Code::TooManyUses, el.clone(), format!("{} services in use, at most {}", c.uses.len(), limits::MAX_USES));
        }
        let distinct: BTreeSet<&Name> = mentioned.iter().copied().collect();
        for m in distinct {
            *per_node.entry(m).or_default() += 1;
        }
        match &c.shape {
            Shape::Pair { from, to } => {
                if from == to {
                    add(err, Code::PairWithSelf, el.clone(), format!("{from} cannot connect to itself"));
                }
                if let Some(other) = seen_pairs.insert((from, to), cname) {
                    add(err, Code::DuplicatePair, el.clone(), format!("same direction {from} -> {to} as connection {other}"));
                }
                if matches!(kind_of(from), Some(Kind::Many { .. })) && matches!(kind_of(to), Some(Kind::Many { .. })) {
                    add(err, Code::ManyToMany, el.clone(), format!("{from} and {to} are both kind many; make one of them a single node or a star"));
                }
            }
            Shape::Star { hub, spokes } => {
                if matches!(kind_of(hub), Some(Kind::Many { .. })) {
                    add(err, Code::HubNotSingle, el.clone(), format!("hub {hub} must be a single node: exactly one machine accepts"));
                }
                if spokes.is_empty() {
                    add(err, Code::StarWithoutSpokes, el.clone(), "a star needs at least one spoke".into());
                }
                // The cap is on machines, not nodes: the hub's process serves every spoke machine at
                // once, and a spoke of kind many is up to `max` of them.
                let machines = spokes.iter().map(|s| machines_at_most(kind_of(s))).fold(0u64, u64::saturating_add);
                if machines > limits::MAX_SPOKES as u64 {
                    add(err, Code::StarTooLarge, el.clone(), format!("{} spokes are up to {machines} machines, at most {}", spokes.len(), limits::MAX_SPOKES));
                }
                if spokes.contains(hub) {
                    add(err, Code::HubAmongSpokes, el.clone(), format!("hub {hub} is also a spoke"));
                }
                for m in std::iter::once(hub).chain(spokes.iter()) {
                    if t.nodes.get(m).is_some_and(|n| n.guest) {
                        add(err, Code::GuestInStar, el.clone(), format!("{m} is a guest; a guest only takes part in pairs, or it could keep others from pairing"));
                    }
                }
            }
        }
        if let Some(acc) = t.nodes.get(c.acceptor()) {
            for u in &c.uses {
                if !acc.services.contains_key(u) {
                    add(err, Code::UnknownService, el.clone(), format!("uses service {u}, which {} does not offer", c.acceptor()));
                }
            }
        }
    }
    for (n, count) in &per_node {
        if *count > limits::MAX_PER_NODE {
            add(err, Code::TooManyConnectionsOnNode, format!("node {n}"), format!("named by {count} connections, at most {}", limits::MAX_PER_NODE));
        }
    }

    let lines = admissions_at_most(t);
    if lines > limits::MAX_ADMISSIONS as u64 {
        add(err, Code::TooManyAdmissions, "topology".into(), format!("compiles to up to {lines} admission lines at its largest size, at most {}", limits::MAX_ADMISSIONS));
    }

    out.sort_by(|a, b| (a.severity, &a.element, a.code).cmp(&(b.severity, &b.element, b.code)));
    let has_error = out.iter().any(|f| f.severity == Severity::Error);
    if !has_error {
        out.extend(hints(t));
    }
    out
}

/// True if there is no error.
pub fn is_valid(findings: &[Finding]) -> bool {
    !findings.iter().any(|f| f.severity == Severity::Error)
}

/// Connections are pairs, not paths: `A -> B` and `B -> C` do not connect A and C. Only
/// meaningful on a topology without errors (names resolve).
fn hints(t: &Topology) -> Vec<Finding> {
    let mut out = Vec::new();
    // Undirected adjacency of who shares a connection (a star connects hub and each spoke).
    let mut adj: BTreeMap<&Name, BTreeSet<&Name>> = t.nodes.keys().map(|k| (k, BTreeSet::new())).collect();
    for c in t.connections.values() {
        let acc = c.acceptor();
        for i in c.initiators() {
            if let Some(s) = adj.get_mut(i) {
                s.insert(acc);
            }
            if let Some(s) = adj.get_mut(acc) {
                s.insert(i);
            }
        }
    }
    for (n, nb) in &adj {
        if nb.is_empty() {
            out.push(Finding { severity: Severity::Warning, code: Code::UnconnectedNode, element: format!("node {n}"), message: "no connection names this node".into() });
        }
    }
    // Chains: a middle node b with neighbours a and c that are not neighbours of each other.
    let mut reported: BTreeSet<(&Name, &Name, &Name)> = BTreeSet::new();
    for (b, nb) in &adj {
        let v: Vec<&&Name> = nb.iter().collect();
        for (i, a) in v.iter().enumerate() {
            for c in &v[i + 1..] {
                // Two spokes of one star are not linked, and the shape says so: no hint.
                let same_star = t.connections.values().any(|k| matches!(&k.shape, Shape::Star { hub, spokes } if hub == *b && spokes.contains(**a) && spokes.contains(**c)));
                let linked = adj[**a].contains(**c) || same_star;
                if !linked && reported.insert((**a, b, **c)) {
                    out.push(Finding {
                        severity: Severity::Warning,
                        code: Code::Chain,
                        element: format!("node {b}"),
                        message: format!("{a} and {c} both connect to {b}, but nothing connects {a} to {c}; a connection is between two machines, not along a path"),
                    });
                }
            }
        }
    }
    // Single points of failure: removing a node splits the remaining nodes.
    let comps = |skip: Option<&Name>| -> usize {
        let mut seen: BTreeSet<&Name> = BTreeSet::new();
        let mut count = 0;
        for start in adj.keys() {
            if Some(*start) == skip || seen.contains(start) {
                continue;
            }
            count += 1;
            let mut stack = vec![*start];
            seen.insert(*start);
            while let Some(x) = stack.pop() {
                for y in &adj[x] {
                    if Some(*y) != skip && seen.insert(*y) {
                        stack.push(*y);
                    }
                }
            }
        }
        count
    };
    let base = comps(None);
    for n in adj.keys() {
        if adj[n].len() >= 2 && comps(Some(n)) > base {
            out.push(Finding {
                severity: Severity::Warning,
                code: Code::SinglePointOfFailure,
                element: format!("node {n}"),
                message: "if this node is down, the rest of the topology falls into separate parts".into(),
            });
        }
    }
    out.sort_by(|a, b| (&a.element, a.code, &a.message).cmp(&(&b.element, b.code, &b.message)));
    out
}
