#!/usr/bin/env python3
"""Mutation run of the ct-topology checks (AP-11).

    python3 scripts/topology-mutations.py [filter]

Each mutation removes or inverts one check in crates/topology/src (a signature, number, epoch,
rebind, revocation, freshness or validation rule), runs the test suite of the crate with the
feature `ct-wrap`, and expects at least one test to fail. A mutation that leaves the suite green
(SURVIVED), does not apply (NOMATCH) or does not compile is a failure of this script, so a
renamed line cannot silently turn a check back into an unguarded one.

Warnings are allowed while it runs (RUSTFLAGS is emptied): a mutation that is only caught
because it leaves an unused import behind does not count as killed. The source files are put
back after every mutation, also when the script is interrupted.
No third-party modules, no network beyond what cargo needs.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "crates" / "topology" / "src"
MUTATIONS = []


def m(f, old, new, label=None):
    MUTATIONS.append((f, old, new, label or old[:70].replace("\n", " ")))


# revision.rs: accept
rev = "revision.rs"
m(rev, "b.delegation.verify(&state.genesis, KeyRole::Issuer, now).map_err(ChainError::Delegation)?;", "let _ = b.delegation.verify(&state.genesis, KeyRole::Issuer, now);")
for old in [
    "if rev.topology != id {",
    "if rev.issuer != b.delegation.body.key.fingerprint() {",
    "if b.delegation.body.key.verify(REVISION_DOMAIN, &rev.encode(), &b.revision.signature).is_err() {",
    "if rev.epoch != b.delegation.body.epoch {",
    "if rev.epoch < state.epoch {",
    "if rev.number != state.number + 1 {",
    "if rev.prev != state.head {",
    "if rev.issued_at > now.saturating_add(MAX_SKEW_SECS) {",
    "if rev.admissions_hash != admissions_hash(&b.admissions) {",
    "if !state.revoked.is_subset(&revoked) {",
    "if revoked.contains(h) {",
    "if old != h {",
    "if !used.contains(&r.body.slot) {",
]:
    m(rev, old, "if false {")
m(rev, "Some(prev) if prev != r.holder =>", "Some(prev) if false =>")
m(rev, "&& state.genesis.owner.verify(REPAIR_DOMAIN, &r.body.encode(), &r.signature).is_ok();", "&& true;")
m(rev, "&& r.body.number == rev.number", "&& true")
m(rev, "&& &r.body.old_holder == old", "&& true")
m(rev, "&& &r.body.new_holder == h", "&& true")
m(rev, "let ok = r.body.topology == id", "let ok = true")
m(rev, "let mut holders = state.holders.clone();", "let mut holders = BTreeMap::new();")
# revision.rs: check_content
m(rev, "    if rev.admissions_hash != admissions_hash(admissions) {\n        return Err(ChainError::AdmissionsHashMismatch);\n    }\n    if hash_bytes", "    if hash_bytes")
m(rev, "if hash_bytes(topology_bytes) != rev.topology_hash {", "if false {")
m(rev, "if !granted.contains(&r.order_key()) {", "if false {")
m(rev, "sha(REF_OUTER, &[secret, &inner])", "sha(REF_OUTER, &[&inner])", "refs do not depend on the naming secret")
# genesis.rs: delegation
gen = "genesis.rs"
for old in [
    "if self.body.topology != genesis.id() {",
    "if self.body.role != role {",
    "if genesis.owner.verify(DELEGATION_DOMAIN, &self.body.encode(), &self.signature).is_err() {",
    "if now > self.body.not_after {",
]:
    m(gen, old, "if false {")
# lease.rs
ls = "lease.rs"
m(ls, "delegation.verify(&state.genesis, KeyRole::Lease, now).map_err(LeaseError::Delegation)?;", "let _ = delegation.verify(&state.genesis, KeyRole::Lease, now);")
for old in [
    "if l.topology != state.id() {",
    "if delegation.body.epoch != state.epoch {",
    "if l.epoch != state.epoch {",
    "if delegation.body.key.verify(LEASE_DOMAIN, &l.encode(), &lease.signature).is_err() {",
    "if l.number != state.number {",
    "if l.head != state.head {",
    "if l.issued_at > now.saturating_add(MAX_SKEW_SECS) {",
    "if l.valid_until <= l.issued_at {",
    "if l.valid_until - l.issued_at > MAX_LEASE_SECS {",
    "if now >= l.valid_until {",
]:
    m(ls, old, "if false {")
# validate.rs: silence each error rule in turn
CLOSURE = "let mut add = |sev, code, element: String, message: String| out.push(Finding { severity: sev, code, element, message });"
for code in sorted(set(re.findall(r"add\(err, Code::(\w+)", (SRC / "validate.rs").read_text()))):
    m("validate.rs", CLOSURE, "let mut add = |sev, code, element: String, message: String| if code != Code::%s { out.push(Finding { severity: sev, code, element, message }) };" % code, "validate: rule %s silenced" % code)
# diff.rs: each widening mark
dif = "diff.rs"
m(dif, 'out.push(c(ChangeKind::Added, format!("connection {n}"), "added", true));', 'out.push(c(ChangeKind::Added, format!("connection {n}"), "added", false));')
m(dif, 'format!("{f1} -> {t1} became {f2} -> {t2}"), true)', 'format!("{f1} -> {t1} became {f2} -> {t2}"), false)')
m(dif, "b.path == PathPref::Any)", "false)")
m(dif, 'out.push(c(ChangeKind::Added, el(), format!("use {u}"), true));', 'out.push(c(ChangeKind::Added, el(), format!("use {u}"), false));')
m(dif, 'format!("spoke {s}"), true)', 'format!("spoke {s}"), false)')
# compile.rs: direction
cmp = "compile.rs"
m(cmp, "out.insert(Admission { channel: c.key.clone(), member: i.clone(), role: Role::Initiate });", "out.insert(Admission { channel: c.key.clone(), member: i.clone(), role: Role::Accept });", "an opener is admitted as acceptor")
m(cmp, "self.channels.iter().any(|c| &c.key.acceptor == acceptor && c.initiators.contains(opener))", "self.channels.iter().any(|c| (&c.key.acceptor == acceptor && c.initiators.contains(opener)) || (&c.key.acceptor == opener && c.initiators.contains(acceptor)))", "A may reach B also gives B reaches A")
# canon.rs
m("canon.rs", "        d.finish()?;\n        Ok(Topology", "        Ok(Topology", "trailing bytes accepted")
m("canon.rs", "if !strictly_after(&prev, &key) {\n                return Err(d.err(\"nodes are not", "if false {\n                return Err(d.err(\"nodes are not", "unsorted nodes accepted")


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    env = dict(os.environ, RUSTFLAGS="")
    bad = []
    todo = [x for x in MUTATIONS if only in x[3] or only in x[0]]
    for f, old, new, label in todo:
        path = SRC / f
        original = path.read_text()
        if original.count(old) < 1:
            print("NOMATCH   ", f, label, flush=True)
            bad.append(("NOMATCH", f, label))
            continue
        try:
            path.write_text(original.replace(old, new, 1))
            r = subprocess.run(["cargo", "test", "-p", "ct-topology", "--features", "ct-wrap", "--locked"], cwd=ROOT, env=env, capture_output=True, text=True)
        finally:
            path.write_text(original)
        out = r.stdout + r.stderr
        if r.returncode == 0:
            print("SURVIVED  ", f, label, flush=True)
            bad.append(("SURVIVED", f, label))
        elif "test result: FAILED" in out or "FAILED" in out:
            print("killed    ", f, label, flush=True)
        else:
            print("NO-COMPILE", f, label, flush=True)
            bad.append(("NO-COMPILE", f, label))
    print(f"{len(todo)} mutations, {len(bad)} not killed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
