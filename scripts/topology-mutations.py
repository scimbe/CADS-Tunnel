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
m(rev, "b.delegation.verify(&state.genesis, KeyRole::Issuer, rev.issued_at).map_err(ChainError::Delegation)?;", "let _ = b.delegation.verify(&state.genesis, KeyRole::Issuer, rev.issued_at);")
m(rev, "b.delegation.verify(&state.genesis, KeyRole::Issuer, rev.issued_at).map_err(ChainError::Delegation)?;", "b.delegation.verify(&state.genesis, KeyRole::Issuer, now).map_err(ChainError::Delegation)?;", "delegation checked against now, not the place in the chain")
for old in [
    "if rev.topology != id {",
    "if rev.issuer != b.delegation.body.key.fingerprint() {",
    "if b.delegation.body.key.verify(REVISION_DOMAIN, &rev.encode(), &b.revision.signature).is_err() {",
    "if rev.epoch != b.delegation.body.epoch {",
    "if rev.epoch < state.epoch {",
    "if rev.number != next {",
    "if rev.prev != state.head {",
    "if rev.issued_at > now.saturating_add(MAX_SKEW_SECS) {",
    "if rev.issued_at.saturating_add(MAX_SKEW_SECS) < state.last_issued {",
    "if !lease_secs_ok(rev.lease_secs) {",
    "if b.admissions.len() > MAX_ADMISSIONS || rev.revoked.len() > MAX_REVOKED {",
    "if rev.admissions_hash != admissions_hash(&b.admissions) {",
    "if !state.revoked.is_subset(&revoked) {",
    "if revoked.contains(h) {",
    "if old != h {",
    "if !revoked.contains(old) {",
    "if !used.contains(&r.body.slot) {",
    "if holders.len() > MAX_HOLDERS {",
]:
    m(rev, old, "if false {")
m(rev, "order.sort_by_key(|s| s.0);", "let _ = 0;", "slices root depends on the order the slices come in")
m(rev, "if let Some(w) = order.windows(2).find(|w| w[0].0 == w[1].0) {", "if let Some(w) = order.windows(2).find(|w| false && w[0].0 == w[1].0) {", "a place may hold two slices")
m(rev, "let count = (order.len() as u64).to_le_bytes();", "let count = 0u64.to_le_bytes();", "slices root without the count")
m(rev, "sha(SLICE_LEAF_DOMAIN, &[b.as_ref()])", "sha(SLICE_LEAF_DOMAIN, &[&b.as_ref()[..b.as_ref().len().min(8)]])", "slices root over a prefix of each object")
m(rev, "parts.push(&s.0);", "let _ = &s.0;", "slices root without the places")
m(rev, "    if slices.is_empty() {\n        return Ok([0; 32]);", "    if slices.is_empty() {\n        return Ok([1; 32]);", "empty case moved")
m(rev, "Ok(sha(SLICES_ROOT_DOMAIN, &parts))", "Ok(sha(ADMISSIONS_DOMAIN, &parts))", "slices root without its own domain")
m(rev, "let Some(next) = state.number.checked_add(1) else { return Err(ChainError::NumberOverflow) };", "let next = state.number.wrapping_add(1);")
m(rev, "let now = state.clock(now).map_err(ChainError::ClockBehind)?;\n\n    // Who signed", "let now = now;\n\n    // Who signed", "accept forgets the highest time seen")
m(rev, "if now.saturating_add(MAX_SKEW_SECS) < self.seen {", "if false {", "a clock set back past signed time is served")
m(rev, "Ok(now.max(self.seen))", "Ok(now)", "the clock may go back inside the skew without a floor")
m(rev, "seen: state.seen.max(rev.issued_at),", "seen: state.seen,", "revisions do not raise the signed time")
m(rev, "seen: state.seen.max(cp.issued_at),", "seen: state.seen,", "checkpoints do not raise the signed time")
m(rev, "ChainState { seen: self.seen.max(signed_at), ..self.clone() }", "ChainState { seen: self.seen, ..self.clone() }", "proofs do not raise the signed time")
m(rev, "seen: state.seen.max(rev.issued_at),", "seen: rev.issued_at,", "signed time may fall")
m(rev, "        issuer: rev.issuer,\n", "        issuer: [0; 32],\n", "issuer of the head is not remembered")
m(rev, "current_until: b.delegation.body.not_after,", "current_until: u64::MAX,", "head current whatever its issuer's delegation")
m(rev, "if cp.epoch == epoch && cp.hash() != hash {", "if false {")
m(rev, "if state.is_fresh() && now.saturating_sub(cp.issued_at) > max_age_secs {", "if false {")
m(rev, "current_until: cp.current_until,", "current_until: u64::MAX,", "checkpoint current_until ignored")
m(rev, "last_checkpoint: Some((cp.epoch, cp.hash())),", "last_checkpoint: None,", "last checkpoint not remembered")
m(rev, "if body.epoch <= h {", "if false {")
m(rev, "self.highest = Some(body.epoch);", "let _ = 0;", "signer forgets the epoch it signed")
m(rev, "Ok(if issuers[0] == issuers[1] {", "Ok(if true {", "a race of two keys counts as equivocation")
m(rev, "Ok(if issuers[0] == issuers[1] {", "Ok(if false {", "equivocation of one key counts as a race")
m(rev, "a.body.epoch == b.body.epoch && a.body.hash() != b.body.hash()", "a.body.epoch == b.body.epoch", "conflict proof for equal checkpoints")
m(rev, "if ok(a) && ok(b) &&", "if true &&", "conflict proof without signatures")
m(rev, "Some(prev) if prev != r.holder =>", "Some(prev) if false =>")
m(rev, "&& state.genesis.owner.verify(REPAIR_DOMAIN, &r.body.encode(), &r.signature).is_ok();", "&& true;")
m(rev, "&& r.body.number == rev.number", "&& true")
m(rev, "&& &r.body.old_holder == old", "&& true")
m(rev, "&& &r.body.new_holder == h", "&& true")
m(rev, "let ok = r.body.topology == id", "let ok = true")
m(rev, "let mut holders = state.holders.clone();", "let mut holders = BTreeMap::new();")
m(rev, "        revoked,\n        last_issued: rev.issued_at.max(state.last_issued),", "        revoked: BTreeSet::new(),\n        last_issued: rev.issued_at.max(state.last_issued),", "revoked keys are not carried on")
m(rev, "last_issued: rev.issued_at.max(state.last_issued),", "last_issued: 0,", "last issue date is not carried on")
# revision.rs: head, start, checkpoint, positions
m(rev, "    pub fn head_hash(&self) -> [u8; 32] {\n        self.body.head_hash()", "    pub fn head_hash(&self) -> [u8; 32] {\n        sha(HEAD_DOMAIN, &[&self.encode()])", "head covers the signature")
m(rev, "if genesis.id() != expected {", "if false {")
for old in [
    "if cp.topology != state.id() {",
    "if state.genesis.owner.verify(CHECKPOINT_DOMAIN, &cp.encode(), &c.checkpoint.signature).is_err() {",
    "if c.state.hash() != cp.state_hash {",
    "if !state.is_fresh() && cp.epoch <= state.epoch {",
    "if cp.issued_at > now.saturating_add(MAX_SKEW_SECS) {",
    "if !lease_secs_ok(cp.lease_secs) {",
    "if c.state.holders.len() > MAX_HOLDERS || c.state.revoked.len() > MAX_REVOKED {",
]:
    m(rev, old, "if false {")
m(rev, "find(|(_, h)| c.state.revoked.contains(*h))", "find(|(_, h)| false && c.state.revoked.contains(*h))")
m(rev, "epoch: cp.epoch,\n        number: cp.number,", "epoch: state.epoch,\n        number: cp.number,", "checkpoint does not set the epoch")
m(rev, "if !strictly_after(&last, &slot) {", "if false {")
m(rev, "if mine.head == theirs.head { Relation::Same } else { Relation::Diverged }", "Relation::Same")
m(rev, "} else if mine.number < theirs.number {", "} else if mine.number > theirs.number {")
m(rev, "if version != crate::codec::FORMAT_VERSION {", "if false {")
for old in [
    "if a.0.body.epoch != b.0.body.epoch {",
    "if a.0.body.number != b.0.body.number {",
    "if heads[0] == heads[1] {",
    "if rev.body.topology != g.id() {",
    "if rev.body.issuer != d.body.key.fingerprint() {",
    "if d.body.key.verify(REVISION_DOMAIN, &rev.body.encode(), &rev.signature).is_err() {",
    "if rev.body.epoch != d.body.epoch {",
]:
    m(rev, old, "if false {")
m(rev, "d.verify(g, KeyRole::Issuer, rev.body.issued_at).map_err(ChainErrorKind::Delegation)?;", "let _ = d.verify(g, KeyRole::Issuer, rev.body.issued_at);")
# revision.rs: check_content
m(rev, "    if rev.admissions_hash != admissions_hash(admissions) {\n        return Err(ChainError::AdmissionsHashMismatch);\n    }\n    if hash_bytes", "    if hash_bytes")
m(rev, "if hash_bytes(topology_bytes) != rev.topology_hash {", "if false {")
m(rev, "if !granted.contains(&r.order_key()) {", "if false {")
# revision.rs: opaque names
m(rev, "let mut all: Vec<&[u8]> = vec![master, &topology.0, &k];", "let mut all: Vec<&[u8]> = vec![&topology.0, &k];", "name keys do not depend on the naming secret")
m(rev, "sha(NAME_REF, &[key])", "*key", "a name is its key")
# codec.rs: versions
cod = "codec.rs"
m(cod, "if min_reader == 0 || min_reader > version {", "if false {")
m(cod, "if min_reader > FORMAT_VERSION {", "if false {")
m(cod, "if head.0 <= FORMAT_VERSION && !ext.is_empty() {", "if false {")
m(cod, "if version <= FORMAT_VERSION {\n            return Err(\"an extension", "if false {\n            return Err(\"an extension", "extension for a defined version")
m(cod, "if ext.len() > MAX_EXT {\n            return Err(\"extension longer", "if false {\n            return Err(\"extension longer", "unbounded extension")
# genesis.rs
gen = "genesis.rs"
m(gen, "if threshold != 1 {", "if false {")
m(gen, 'return Err(d.err_at("recovery", NEWER_VERSION))', 'Some(read_key(&mut d, "recovery")?)', "recovery key accepted")
for old in [
    "if self.body.topology != genesis.id() {",
    "if self.body.role != role {",
    "if genesis.owner.verify(DELEGATION_DOMAIN, &self.body.encode(), &self.signature).is_err() {",
    "if at > self.body.not_after {",
]:
    m(gen, old, "if false {")
# lease.rs
ls = "lease.rs"
m(ls, "delegation.verify(state.genesis(), KeyRole::Lease, now).map_err(LeaseError::Delegation)?;", "let _ = delegation.verify(state.genesis(), KeyRole::Lease, now);")
m(ls, "let now = state.clock(now).map_err(|c| LeaseError::ClockBehind(c.seen))?;", "let now = now;", "lease forgets the highest time seen")
m(ls, "issuer_end = issuer_end.max(r.body.not_after);", "issuer_end = issuer_end;", "renewal does not extend")
m(ls, "if r.body.key.fingerprint() != *state.issuer() || r.body.epoch != state.epoch() {", "if false {")
m(ls, "r.verify(state.genesis(), KeyRole::Issuer, now).map_err(LeaseError::Delegation)?;", "let _ = r.verify(state.genesis(), KeyRole::Issuer, now);")
for old in [
    "if l.topology != state.id() {",
    "if delegation.body.epoch != state.epoch() {",
    "if l.epoch != state.epoch() {",
    "if delegation.body.key.verify(LEASE_DOMAIN, &l.encode(), &lease.signature).is_err() {",
    "if l.number != state.number() {",
    "if l.head != *state.head() {",
    "if l.issued_at > now.saturating_add(MAX_SKEW_SECS) {",
    "if l.valid_until <= l.issued_at {",
    "if l.valid_until - l.issued_at > MAX_LEASE_SECS {",
    "if now >= end {",
]:
    m(ls, old, "if false {")
m(ls, ".min(delegation.body.not_after).min(issuer_end);", ".min(issuer_end);", "lease outlives its delegation")
m(ls, ".min(delegation.body.not_after).min(issuer_end);", ".min(delegation.body.not_after);", "head current without its issuer's delegation")
m(ls, "l.valid_until.min(l.issued_at.saturating_add(state.lease_secs().min(MAX_LEASE_SECS)))", "l.valid_until", "lease ignores the period of the revision")
# validate.rs: silence each error rule in turn
CLOSURE = "let mut add = |sev, code, element: String, message: String| out.push(Finding { severity: sev, code, element, message });"
for code in sorted(set(re.findall(r"add\(err, Code::(\w+)", (SRC / "validate.rs").read_text()))):
    m("validate.rs", CLOSURE, "let mut add = |sev, code, element: String, message: String| if code != Code::%s { out.push(Finding { severity: sev, code, element, message }) };" % code, "validate: rule %s silenced" % code)
m("validate.rs", ".map(|s| machines_at_most(kind_of(s)))", ".map(|_| 1u64)", "star cap counts nodes")
m("validate.rs", "count(to).saturating_mul(count(from)).saturating_mul(2)", "count(to).saturating_mul(count(from))", "pair lines undercounted")
m("validate.rs", "count(hub).saturating_mul(openers.saturating_add(1))", "count(hub).saturating_mul(openers)", "star lines undercounted")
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

# seal.rs (AP-12)
sl = "seal.rs"
for old in [
    "if env[4] != SUITE_1 {",
    "if &env[0..4] != MAGIC {",
    "if bucket as usize >= BUCKETS.len() {",
    "if n == 0 {",
    "if n > MAX_RECIPIENTS {\n        return Err(SealError::TooManyRecipients);\n    }\n    let body_len",
    "if env.len() != want {",
    "if c.topology != ctx.topology {",
    "if c.kind != ctx.kind {",
    "if c.object != ctx.object {",
    "if c.epoch != ctx.epoch {",
    "if c.serial != ctx.serial {",
    "if p.author != author.fingerprint() {",
    "if q >= &e[..32] {",
    "if len > size - 4 || padded[4 + len..size].iter().any(|b| *b != 0) {",
    "if bucket_for(len)? != p.bucket {",
    "if recipients.is_empty() {",
    "if recipients.len() > MAX_RECIPIENTS {\n        return Err(SealError::TooManyRecipients);\n    }\n    if recipients.iter()",
    "if sorted.windows(2).any(|w| w[0].0 == w[1].0) {",
    "if len > MAX_PLAINTEXT {",
]:
    head, rest = old.split("{", 1)
    new = head.replace("if len > size - 4 || ", "if false || ") + "{" + rest if "||" in head else "if false {" + rest
    m(sl, old, new, "seal: " + old[:60].replace("\n", " "))
m(sl, "if e[..32] == my_fp {", "if true {", "seal: every entry taken as mine")
m(sl, "Kind::from_byte(env[5]).ok_or(SealError::UnknownKind(env[5]))?", "Kind::from_byte(env[5]).unwrap_or(Kind::Slice)", "seal: unknown kind taken as slice")
m(sl, "author.verify(SIG_DOMAIN, p.signed, &sig).map_err(|_| SealError::BadSignature)", "{ let _ = author.verify(SIG_DOMAIN, p.signed, &sig); Ok(()) }", "seal: signature not checked")
m(sl, "len > size - 4 || padded", "len > size - 4 || false && padded", "seal: padding not checked")
m(sl, "sorted.sort_by_key(|a| a.0);", "sorted.reverse();", "seal: recipients not sorted")
m(sl, "len + 4 <= *b", "len + 4 < *b", "seal: bucket boundary")
m(sl, "len + 4 <= *b", "len <= *b", "seal: bucket ignores the prefix")
m(sl, "h.update(header);\n    h.update(author);\n    h.finalize().into()\n}\n\nfn wrap_psk", "h.update(author);\n    h.finalize().into()\n}\n\nfn wrap_psk", "seal: wrap not bound to the header")
m(sl, "h.update(header);\n    h.update(author);\n    h.finalize().into()\n}\n\nfn wrap_psk", "h.update(header);\n    h.finalize().into()\n}\n\nfn wrap_psk", "seal: wrap not bound to the author")
m(sl, "h.update(ss);\n    h.update(ct);", "h.update(ct);", "seal: ML-KEM secret not in the psk")
m(sl, "h.update(ct);\n    h.update(ek);", "h.update(ek);", "seal: ML-KEM ciphertext not in the psk")
m(sl, "h.update(ek);\n    h.update(binding);", "h.update(binding);", "seal: ML-KEM key not in the psk")
m(sl, "put_label(&mut h, b\"ct-seal/1 body\");\n    h.update(header);", "put_label(&mut h, b\"ct-seal/1 body\");", "seal: body not bound to the header")
m(sl, "h.update(header);\n    h.update(author);\n    h.update(entries);", "h.update(header);\n    h.update(entries);", "seal: body not bound to the author")
m(sl, "h.update(author);\n    h.update(entries);", "h.update(author);", "seal: body not bound to the entries")
m(sl, ".prologue(&binding)\n            .build_initiator()", ".build_initiator()", "seal: wrap without prologue")



m(sl, "if !same(&key_commitment(&content_key, &p.header[..BASE_LEN]), &committed) {", "if false {", "seal: key commitment not checked")
m(sl, "acc | (x ^ y)", "acc", "seal: commitment compare ignores the bytes")
m(sl, "h.update(key);\n    h.update(base);", "h.update(base);", "seal: commitment not over the key")
m(sl, "h.update(key);\n    h.update(base);", "h.update(key);", "seal: commitment not over the context")
m(sl, "header[BASE_LEN..].copy_from_slice(&commitment);", "header[BASE_LEN..].copy_from_slice(&[0u8; 32]);", "seal: commitment not written")
m(sl, "if recipients.iter().any(|r| low_order(&r.x25519)) {", "if false {", "seal: low-order recipient key accepted")
m(sl, "if low_order(&sender_e) {", "if false {", "seal: low-order sender key accepted")
m(sl, "!sk.diffie_hellman(&x25519_dalek::PublicKey::from(*pk)).was_contributory()", "false", "seal: no key counts as low order")
m(sl, "check_signature(&p, author)?;\n    Ok(VerifiedHeader", "Ok(VerifiedHeader", "seal: verified header not verified")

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
