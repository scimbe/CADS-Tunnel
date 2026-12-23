//! The canonical form is pinned byte for byte. If one of these fails the format changed: that
//! is a new format version, not an updated file.

mod support;
use ct_topology::compile::*;
use support::golden::{check, hex};
use support::*;

#[test]
fn canonical_bytes_and_hash_of_the_sample() {
    let t = sample();
    check("sample.canon.hex", &format!("{}\n", hex(&t.encode())));
    check("sample.hash.hex", &format!("{}\n", hex(&t.hash())));
}

#[test]
fn the_plan_of_the_sample_with_three_machines() {
    let t = sample();
    let mut inst = Instances::new();
    inst.insert(n("api"), 3);
    let plan = compile(&t, &inst).unwrap();
    let mut out = String::new();
    for c in &plan.channels {
        out.push_str(&format!("channel {} accepts {}#{}", c.key.connection, c.key.acceptor.node, c.key.acceptor.index));
        for i in &c.initiators {
            out.push_str(&format!(" opened-by {}#{}", i.node, i.index));
        }
        out.push_str(&format!(" builders={} path={:?} services={:?}\n", c.builders, c.path, c.services.iter().map(|(n, t)| format!("{n}={t}")).collect::<Vec<_>>()));
    }
    for a in plan.admissions() {
        out.push_str(&format!("admission {} {}#{} {:?}\n", a.channel.connection, a.member.node, a.member.index, a.role));
    }
    check("sample.plan.txt", &out);
}
