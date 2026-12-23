//! Shared helpers of the tests: a tiny deterministic generator (no dependency) and builders.
#![allow(dead_code)]
pub mod golden;

use ct_topology::model::*;
use ct_topology::validate::{is_valid, validate};
use std::collections::{BTreeMap, BTreeSet};

pub fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

pub fn names(v: &[&str]) -> BTreeSet<Name> {
    v.iter().map(|s| n(s)).collect()
}

pub fn single() -> Node {
    Node::single()
}

pub fn with_service(mut node: Node, name: &str, host: &str, port: u16) -> Node {
    node.services.insert(n(name), Target::new(host, port).unwrap());
    node
}

pub fn pair(from: &str, to: &str, uses: &[&str]) -> Connection {
    Connection { shape: Shape::Pair { from: n(from), to: n(to) }, uses: names(uses), path: PathPref::Any }
}

pub fn star(hub: &str, spokes: &[&str], uses: &[&str]) -> Connection {
    Connection { shape: Shape::Star { hub: n(hub), spokes: names(spokes) }, uses: names(uses), path: PathPref::Any }
}

pub fn topo(nodes: Vec<(&str, Node)>, conns: Vec<(&str, Connection)>) -> Topology {
    Topology {
        name: n("lab"),
        nodes: nodes.into_iter().map(|(k, v)| (n(k), v)).collect(),
        connections: conns.into_iter().map(|(k, v)| (n(k), v)).collect(),
    }
}

/// db (single, postgres), api (many 5), partner (guest), connections api -> db and partner -> db.
pub fn sample() -> Topology {
    let mut api = single();
    api.kind = Kind::Many { max: 5 };
    api.labels = names(&["backend", "api"]);
    let mut partner = single();
    partner.guest = true;
    topo(
        vec![("db", with_service(single(), "postgres", "127.0.0.1", 5432)), ("api", api), ("partner", partner)],
        vec![("api-db", pair("api", "db", &["postgres"])), ("partner-db", pair("partner", "db", &["postgres"]))],
    )
}

/// xorshift64*: deterministic, good enough to shake the parsers.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
}

/// A random topology; may be invalid (unknown names, guests in stars, duplicates...).
pub fn gen_raw(r: &mut Rng) -> Topology {
    let count = 1 + r.below(7);
    let mut nodes = BTreeMap::new();
    for i in 0..count {
        let mut node = single();
        if r.chance(30) {
            node.kind = Kind::Many { max: 1 + r.below(4) as u16 };
        }
        node.guest = r.chance(10);
        for l in 0..r.below(3) {
            node.labels.insert(n(&format!("l{l}")));
        }
        for s in 0..r.below(3) {
            node.services.insert(n(&format!("s{s}")), Target::new("127.0.0.1", 1000 + r.below(5) as u16).unwrap());
        }
        nodes.insert(n(&format!("n{i}")), node);
    }
    let keys: Vec<Name> = nodes.keys().cloned().collect();
    let mut connections = BTreeMap::new();
    for i in 0..r.below(8) {
        let shape = if r.chance(70) {
            Shape::Pair { from: r.pick(&keys).clone(), to: r.pick(&keys).clone() }
        } else {
            let mut spokes = BTreeSet::new();
            for _ in 0..1 + r.below(3) {
                spokes.insert(r.pick(&keys).clone());
            }
            Shape::Star { hub: r.pick(&keys).clone(), spokes }
        };
        let acc = match &shape { Shape::Pair { to, .. } => to.clone(), Shape::Star { hub, .. } => hub.clone() };
        let mut uses = BTreeSet::new();
        for s in nodes[&acc].services.keys() {
            if r.chance(50) {
                uses.insert(s.clone());
            }
        }
        let path = if r.chance(30) { PathPref::RelayOnly } else { PathPref::Any };
        connections.insert(n(&format!("c{i}")), Connection { shape, uses, path });
    }
    Topology { name: n("gen"), nodes, connections }
}

/// A random valid topology (rejection sampling; always terminates for any seed in practice).
pub fn gen_valid(r: &mut Rng) -> Topology {
    loop {
        let t = gen_raw(r);
        if is_valid(&validate(&t)) {
            return t;
        }
    }
}

/// One random edit of a valid topology; `None` if the edit made it invalid.
pub fn mutate(t: &Topology, r: &mut Rng) -> Option<Topology> {
    let mut t = t.clone();
    let keys: Vec<Name> = t.nodes.keys().cloned().collect();
    match r.below(10) {
        0 => {
            t.nodes.insert(n(&format!("x{}", r.below(3))), single());
        }
        1 => {
            let k = r.pick(&keys).clone();
            t.nodes.remove(&k);
        }
        2 => {
            t.connections.insert(n(&format!("y{}", r.below(3))), pair(r.pick(&keys).as_str(), r.pick(&keys).as_str(), &[]));
        }
        3 => {
            if let Some(k) = t.connections.keys().next().cloned() {
                t.connections.remove(&k);
            }
        }
        4 => {
            if let Some(c) = t.connections.values_mut().next() {
                c.path = if c.path == PathPref::Any { PathPref::RelayOnly } else { PathPref::Any };
            }
        }
        5 => {
            let k = r.pick(&keys).clone();
            if let Some(node) = t.nodes.get_mut(&k) {
                node.kind = if r.chance(50) { Kind::Single } else { Kind::Many { max: 1 + r.below(5) as u16 } };
            }
        }
        6 => {
            let k = r.pick(&keys).clone();
            if let Some(node) = t.nodes.get_mut(&k) {
                node.guest = !node.guest;
            }
        }
        7 => {
            let k = r.pick(&keys).clone();
            if let Some(node) = t.nodes.get_mut(&k) {
                node.services.insert(n("s0"), Target::new("127.0.0.1", 2000 + r.below(3) as u16).unwrap());
            }
        }
        8 => {
            for c in t.connections.values_mut() {
                if let Shape::Star { spokes, .. } = &mut c.shape {
                    spokes.insert(r.pick(&keys).clone());
                }
            }
        }
        _ => {
            let acc: Vec<(Name, Vec<Name>)> = t.connections.iter().map(|(k, c)| (k.clone(), t.nodes.get(c.acceptor()).map(|a| a.services.keys().cloned().collect()).unwrap_or_default())).collect();
            for (k, svc) in acc {
                if let Some(s) = svc.first() {
                    t.connections.get_mut(&k).unwrap().uses.insert(s.clone());
                }
            }
        }
    }
    is_valid(&validate(&t)).then_some(t)
}
