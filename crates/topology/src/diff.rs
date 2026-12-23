//! What changed between two topologies, and which changes give somebody more than before.
//!
//! The marking is conservative: a change is marked `widens` whenever it may let a machine open
//! a session, reach a service, use a path or take part where it could not before. A removal
//! never widens. The invariant, tested over random topologies: when the admissions of the new
//! topology are not a subset of the old ones, at least one change is marked.

use crate::model::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: ChangeKind,
    /// `node api`, `connection bus`, `topology`.
    pub element: String,
    pub detail: String,
    /// May give somebody more than the old topology did. Always shown to the owner.
    pub widens: bool,
}

pub fn widens(changes: &[Change]) -> bool {
    changes.iter().any(|c| c.widens)
}

fn c(kind: ChangeKind, element: String, detail: impl Into<String>, widens: bool) -> Change {
    Change { kind, element, detail: detail.into(), widens }
}

pub fn diff(old: &Topology, new: &Topology) -> Vec<Change> {
    let mut out = Vec::new();
    if old.name != new.name {
        out.push(c(ChangeKind::Changed, "topology".into(), format!("name {} -> {}", old.name, new.name), false));
    }
    for (n, a) in &old.nodes {
        match new.nodes.get(n) {
            None => out.push(c(ChangeKind::Removed, format!("node {n}"), "removed", false)),
            Some(b) => node_changes(n, a, b, &mut out),
        }
    }
    for n in new.nodes.keys().filter(|n| !old.nodes.contains_key(*n)) {
        out.push(c(ChangeKind::Added, format!("node {n}"), "added", true));
    }
    for (n, a) in &old.connections {
        match new.connections.get(n) {
            None => out.push(c(ChangeKind::Removed, format!("connection {n}"), "removed", false)),
            Some(b) => connection_changes(n, a, b, &mut out),
        }
    }
    for n in new.connections.keys().filter(|n| !old.connections.contains_key(*n)) {
        out.push(c(ChangeKind::Added, format!("connection {n}"), "added", true));
    }
    out.sort_by(|a, b| (&a.element, a.kind, &a.detail).cmp(&(&b.element, b.kind, &b.detail)));
    out
}

fn node_changes(n: &Name, a: &Node, b: &Node, out: &mut Vec<Change>) {
    let el = || format!("node {n}");
    if a.kind != b.kind {
        let cap = |k: Kind| match k { Kind::Single => 1u32, Kind::Many { max } => max as u32 };
        let grows = cap(b.kind) > cap(a.kind);
        out.push(c(ChangeKind::Changed, el(), format!("kind {:?} -> {:?}", a.kind, b.kind), grows));
    }
    if a.guest != b.guest {
        out.push(c(ChangeKind::Changed, el(), format!("guest {} -> {}", a.guest, b.guest), b.guest));
    }
    if a.labels != b.labels {
        out.push(c(ChangeKind::Changed, el(), "labels", false));
    }
    for (s, t) in &a.services {
        match b.services.get(s) {
            None => out.push(c(ChangeKind::Removed, format!("node {n} service {s}"), "removed", false)),
            Some(u) if u != t => out.push(c(ChangeKind::Changed, format!("node {n} service {s}"), format!("target {t} -> {u}"), true)),
            Some(_) => {}
        }
    }
    for s in b.services.keys().filter(|s| !a.services.contains_key(*s)) {
        // Offering a service gives nobody anything until a connection uses it.
        out.push(c(ChangeKind::Added, format!("node {n} service {s}"), "added", false));
    }
}

fn set_delta(a: &BTreeSet<Name>, b: &BTreeSet<Name>) -> (Vec<Name>, Vec<Name>) {
    (b.difference(a).cloned().collect(), a.difference(b).cloned().collect())
}

fn connection_changes(n: &Name, a: &Connection, b: &Connection, out: &mut Vec<Change>) {
    let el = || format!("connection {n}");
    match (&a.shape, &b.shape) {
        (Shape::Pair { from: f1, to: t1 }, Shape::Pair { from: f2, to: t2 }) => {
            if f1 != f2 || t1 != t2 {
                // A different pair, or the same two the other way round: a new right.
                out.push(c(ChangeKind::Changed, el(), format!("{f1} -> {t1} became {f2} -> {t2}"), true));
            }
        }
        (Shape::Star { hub: h1, spokes: s1 }, Shape::Star { hub: h2, spokes: s2 }) => {
            if h1 != h2 {
                out.push(c(ChangeKind::Changed, el(), format!("hub {h1} -> {h2}"), true));
            }
            let (added, removed) = set_delta(s1, s2);
            for s in added {
                out.push(c(ChangeKind::Added, el(), format!("spoke {s}"), true));
            }
            for s in removed {
                out.push(c(ChangeKind::Removed, el(), format!("spoke {s}"), false));
            }
        }
        _ => out.push(c(ChangeKind::Changed, el(), "shape changed between pair and star", true)),
    }
    let (added, removed) = set_delta(&a.uses, &b.uses);
    for u in added {
        out.push(c(ChangeKind::Added, el(), format!("use {u}"), true));
    }
    for u in removed {
        out.push(c(ChangeKind::Removed, el(), format!("use {u}"), false));
    }
    if a.path != b.path {
        out.push(c(ChangeKind::Changed, el(), format!("path {:?} -> {:?}", a.path, b.path), b.path == PathPref::Any));
    }
}
