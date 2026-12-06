#!/usr/bin/env python3
"""Check the ct-wrap documentation against the source it describes.

    scripts/ct-wrap-e2e/docs-check.py [repo-root]

Exit 0 only if all of the following hold:

1. The non-commitments block (between the `ct-wrap-non-commitments` markers) in
   ADR-0028 and in the threat model is byte-identical, and lists N1..N17, each once,
   in order.
2. Every constant of the code that the documents quote (frame sizes, labels, suite
   name, grant size, lemma counts, event names, error texts) is in the document AND in
   the source file it comes from. A constant that changes in the code without the
   document, or the other way round, fails here.
3. Every relative link in the ct-wrap documents points to an existing file, and a
   `#fragment` into a Markdown file names an existing heading.
4. The licence files are valid files: `LICENSE-COMMERCIAL.md` exists, carries no draft
   mark and no open value, names the contact, and the README has a "Licensing" section that
   links both licences. The working paper on standard terms says that it is not a licence.

No network, no third-party modules.
"""
import re
import sys
from pathlib import Path

ADR27 = "docs/adr/0027-hybrid-e2e-handshake.md"
ADR28 = "docs/adr/0028-ct-wrap-pq-commitment.md"
THREAT = "docs/security/threat-model.md"
LICENCE = "docs/licensing/ct-wrap-commercial-terms.md"
COMMERCIAL = "LICENSE-COMMERCIAL.md"
OPS = "docs/ct-wrap/operations.md"
QS_PROVIDER = "docs/ct-wrap/quickstart-provider.md"
QS_USER = "docs/ct-wrap/quickstart-user.md"
INDEX = "docs/ct-wrap/README.md"
DOCS = [ADR27, ADR28, THREAT, LICENCE, OPS, QS_PROVIDER, QS_USER, INDEX]

E2E = "crates/common/src/ctwrap/e2e.rs"
GRANT = "crates/common/src/ctwrap/grant.rs"
INVITE = "crates/common/src/ctwrap/invite.rs"
CHID = "crates/common/src/ctwrap/channel_id.rs"
HSIG = "crates/common/src/ctwrap/hybrid_sig.rs"
MLKEM = "crates/common/src/ctwrap/mlkem.rs"
DRAIN = "crates/common/src/ctwrap/drain.rs"
REKEY = "crates/common/src/ctwrap/rekey.rs"
FORMAL_SH = "scripts/ct-wrap-e2e/formal.sh"

BEGIN = "<!-- ct-wrap-non-commitments:begin -->"
END = "<!-- ct-wrap-non-commitments:end -->"

# (document, literal that must be in the document, source file, regex that must match the source)
FACTS = [
    (ADR27, "Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s", E2E,
     r'NOISE_PARAMS_E2E1: &str = "Noise_IKpsk0\+psk2_25519_ChaChaPoly_BLAKE2s"'),
    (ADR27, "`ct-e2e/1`", E2E, r'SUITE_NAME: &str = "ct-e2e/1"'),
    (ADR27, '`"CTH" ‖ version(1) ‖ suite(1)`', E2E, r'PREAMBLE_MAGIC: &\[u8; 3\] = b"CTH"'),
    (ADR27, '`"CTN" ‖ version(1) ‖ reason(1)`', E2E, r'REFUSAL_MAGIC: &\[u8; 3\] = b"CTN"'),
    (ADR27, "| 2368 |", E2E, r"\| message 1 \|.*\| 2368 \|"),
    (ADR27, "| 2224 |", E2E, r"\| message 2 \|.*\| 2224 \|"),
    (ADR27, '"ct-e2e/1 confirm"', E2E, r'CONFIRMATION_PLAINTEXT: &\[u8; 16\] = b"ct-e2e/1 confirm"'),
    (ADR27, "ct_static(1088)", MLKEM, r"MLKEM768_CT_LEN: usize = 1088"),
    (ADR27, "ek_eph(1184)", MLKEM, r"MLKEM768_EK_LEN: usize = 1184"),
    (ADR27, '"ct-e2e/1 psk0" ‖ ss_static ‖ ct_static ‖ ek_static ‖ channel_id', E2E,
     r'PSK0_LABEL: &\[u8\] = b"ct-e2e/1 psk0"'),
    (ADR27, '"ct-e2e/1 psk2" ‖ ss_eph ‖ ss_init ‖ ct_eph ‖ ct_init ‖ ek_eph ‖ ek_init ‖ channel_id', E2E,
     r'psk2 = SHA-256\(len‖"ct-e2e/1 psk2" ‖ ss_eph ‖ ss_init ‖ ct_eph ‖ ct_init ‖ ek_eph ‖ ek_init ‖ channel_id\)'),
    (ADR27, "`preamble ‖ channel_id ‖ ct_static`", E2E, r"Prologue on both sides: `preamble ‖ channel_id ‖ ct_static`"),
    (ADR27, "default 10 s, capped at 60 s", E2E,
     r"DEFAULT_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs\(10\);[\s\S]*MAX_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs\(60\)"),
    (ADR27, "After 1 GiB or 1 hour", E2E, r"max_bytes: 1 << 30, max_age: Duration::from_secs\(3600\)"),
    (ADR27, "`no-preamble`, `unsupported-version`, `unsupported-suite`, `busy`", E2E,
     r'"no-preamble"[\s\S]*"unsupported-version"[\s\S]*"unsupported-suite"[\s\S]*"busy"'),
    (ADR27, "it does not speak ct-e2e/1", E2E, r"it does not speak \{SUITE_NAME\}"),
    (ADR27, "`pq=required`", GRANT, r"\|pq=required\|suite=\{\}"),
    (ADR27, "`profile=legacy-forward`", GRANT, r"\|profile=\{\}\|pq=required"),
    (ADR27, "| `handshake.spthy` | 9 |", FORMAL_SH, r'"handshake\.spthy:9"'),
    (ADR27, "| `handshake_pq.spthy` | 9 |", FORMAL_SH, r'"handshake_pq\.spthy:9"'),
    (ADR27, "| `renewal_pq.spthy` | 10 |", FORMAL_SH, r'"renewal_pq\.spthy:10"'),
    (ADR27, '`"CTK" ‖ version ‖ suite ‖ channel_id ‖ ct_static ‖ previous_handshake_hash`', E2E,
     r'RENEWAL_MAGIC: \[u8; 3\] = \*b"CTK"|RENEWAL_MAGIC: &\[u8; 3\] = b"CTK"|RENEWAL_MAGIC: &\[u8\] = b"CTK"'),
    (ADR27, "(16 bytes, an AEAD tag at the next nonce", REKEY, r"SWITCH_RECORD_LEN: usize = 16;"),
    (ADR27, "| `redeem.spthy` | 6 |", FORMAL_SH, r'"redeem\.spthy:6"'),
    (ADR27, "| `hardening.spthy` | 7 |", FORMAL_SH, r'"hardening\.spthy:7"'),
    (ADR28, "`request_authentic_with_ed25519_broken`", "formal/ct-wrap/hardening.spthy",
     r"lemma request_authentic_with_ed25519_broken"),
    (ADR28, "`shell_authentic_with_ed25519_broken`", "formal/ct-wrap/hardening.spthy",
     r"lemma shell_authentic_with_ed25519_broken"),
    (ADR27, "`authenticity_initiator`", "formal/ct-wrap/handshake.spthy", r"^lemma authenticity_initiator:"),
    (ADR27, "`message1_origin_classical`", "formal/ct-wrap/handshake.spthy", r"^lemma message1_origin_classical:"),
    (ADR27, "`issue_only_for_the_code_holder`", "formal/ct-wrap/redeem.spthy",
     r"^lemma issue_only_for_the_code_holder"),
    (ADR28, "`issue_only_for_the_code_holder`", "formal/ct-wrap/redeem.spthy",
     r"^lemma issue_only_for_the_code_holder"),
    (ADR28, "`grant_authentic_hybrid_no_downgrade`", "formal/ct-wrap/redeem.spthy",
     r"^lemma grant_authentic_hybrid_no_downgrade"),
    (ADR28, "`handshake_key_authorized_only_by_an_issued_grant`", "formal/ct-wrap/redeem.spthy",
     r"^lemma handshake_key_authorized_only_by_an_issued_grant"),
    (ADR28, "redeem.spthy`, 6 lemmas", FORMAL_SH, r'"redeem\.spthy:6"'),
    (ADR28, "Ed25519 and ML-DSA-65, both must verify", HSIG, r"Ed25519MlDsa65 = 1"),
    (ADR28, "1 GiB or 1 hour", E2E, r"max_bytes: 1 << 30, max_age: Duration::from_secs\(3600\)"),
    (OPS, "`pq_refused`", E2E, r'Some\("pq_refused"\)'),
    (OPS, "`pq_refused_by_peer`", E2E, r'Some\("pq_refused_by_peer"\)'),
    (OPS, "`e2e_not_confirmed`", E2E, r'Some\("e2e_not_confirmed"\)'),
    (OPS, "within 10 seconds", E2E, r"DEFAULT_HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs\(10\)"),
    (OPS, "manifest serial is older than the pinned one", CHID, r'"manifest serial is older than the pinned one"'),
    (OPS, "manifest does not belong to the channel id of the invite code", CHID,
     r'"manifest does not belong to the channel id of the invite code"'),
    (OPS, "invitation was already redeemed by another member", INVITE,
     r'"invitation was already redeemed by another member"'),
    (OPS, "`RedemptionJournal::record_revoked`", INVITE, r"fn record_revoked\("),
    (OPS, "1 GiB or 1 hour", E2E, r"max_bytes: 1 << 30"),
    (OPS, "2 hours (7200 s)", DRAIN, r"DRAIN_DEFAULT_SECS: u64 = 7200;"),
    (OPS, "2 GiB (2147483648)", DRAIN, r"DRAIN_DEFAULT_BYTES: u64 = 2 << 30;"),
    (OPS, "30 s to 2 h (30 to 7200)", DRAIN, r"DRAIN_MIN_SECS: u64 = 30;[\s\S]*DRAIN_MAX_SECS: u64 = 2 \* 3600;"),
    (OPS, "1 MiB to 2 GiB (1048576 to 2147483648)", DRAIN,
     r"DRAIN_MIN_BYTES: u64 = 1 << 20;[\s\S]*DRAIN_MAX_BYTES: u64 = 2 << 30;"),
    (OPS, "At 80 % of either limit", DRAIN, r"DRAIN_WARN_PERCENT: u64 = 80;"),
    (OPS, "`CT_REKEY_DRAIN_MAX_SECS` and `CT_REKEY_DRAIN_MAX_BYTES`", DRAIN,
     r'ENV_DRAIN_MAX_SECS: &str = "CT_REKEY_DRAIN_MAX_SECS";[\s\S]*ENV_DRAIN_MAX_BYTES: &str = "CT_REKEY_DRAIN_MAX_BYTES";'),
    (OPS, "`--rekey-drain-max-secs N`, `--rekey-drain-max-bytes N`", DRAIN,
     r'CLI_DRAIN_MAX_SECS: &str = "rekey-drain-max-secs";[\s\S]*CLI_DRAIN_MAX_BYTES: &str = "rekey-drain-max-bytes";'),
    (OPS, "drain_max_secs = 1800\ndrain_max_bytes = 536870912", DRAIN,
     r'FILE_TABLE: &str = "rekey";[\s\S]*FILE_DRAIN_MAX_SECS: &str = "drain_max_secs";[\s\S]*FILE_DRAIN_MAX_BYTES: &str = "drain_max_bytes";'),
    (OPS, "a rekey drain is never unbounded; allowed are 30 to 7200 seconds (default 7200)", DRAIN,
     r"a rekey drain is never unbounded"),
    (ADR27, "2 hours or 2 GiB by default, configurable within 30 s to 2 h and 1 MiB to\n2 GiB", DRAIN,
     r"DRAIN_DEFAULT_SECS: u64 = 7200;[\s\S]*DRAIN_DEFAULT_BYTES: u64 = 2 << 30;"),
    (QS_USER, "starts with `ctw1-`", INVITE, r'INVITE_CODE_PREFIX: &str = "ctw1-"'),
    (QS_USER, "peer closed the stream; it does not speak ct-e2e/1", E2E,
     r'"peer closed the stream; it does not speak \{SUITE_NAME\}"'),
    (QS_USER, "manifest does not belong to the channel id of the invite code", CHID,
     r'"manifest does not belong to the channel id of the invite code"'),
    (QS_USER, "invite code checksum mismatch", INVITE, r'"invite code checksum mismatch'),
    (QS_USER, "invitation was already redeemed by another member", INVITE,
     r'"invitation was already redeemed by another member"'),
    (QS_PROVIDER, "starting with `ctw1-`", INVITE, r'INVITE_CODE_PREFIX: &str = "ctw1-"'),
    (QS_PROVIDER, "20 characters in four groups", CHID, r"20 base32 characters \(100 bits\)\s*\n?/// in four groups"),
]

# The grant v2 wire size is derived, not quoted as one literal in the source line we match;
# check the arithmetic the ADR relies on.
SIZES = [
    (ADR27, "1184 (ML-KEM key)", MLKEM, r"MLKEM768_EK_LEN: usize = 1184"),
    (ADR27, "1952 (ML-DSA key)", HSIG, r"MLDSA65_PK_LEN: usize = 1952"),
    (ADR27, "3309 (signature)", HSIG, r"MLDSA65_SIG_LEN: usize = 3309"),
]


def heading_slugs(text):
    slugs = set()
    for line in text.splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if not m:
            continue
        title = re.sub(r"[`*_]", "", m.group(1)).lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        slugs.add(slug)
    return slugs


def block(text, name, errors):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        errors.append(f"{name}: expected exactly one non-commitments block (begin/end markers)")
        return None
    return text.split(BEGIN, 1)[1].split(END, 1)[0]


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2])
    errors = []
    cache = {}

    def read(rel):
        if rel not in cache:
            path = root / rel
            if not path.is_file():
                errors.append(f"missing file: {rel}")
                cache[rel] = None
            else:
                cache[rel] = path.read_text(encoding="utf-8")
        return cache[rel]

    # 1. non-commitments
    a, t = read(ADR28), read(THREAT)
    if a is not None and t is not None:
        ba, bt = block(a, ADR28, errors), block(t, THREAT, errors)
        if ba is not None and bt is not None:
            if ba != bt:
                la, lt = ba.splitlines(), bt.splitlines()
                first = next((i for i, (x, y) in enumerate(zip(la, lt)) if x != y), min(len(la), len(lt)))
                errors.append(
                    f"non-commitments differ between {ADR28} and {THREAT} at line {first + 1} of the block:\n"
                    f"    ADR:    {la[first] if first < len(la) else '<end>'}\n"
                    f"    threat: {lt[first] if first < len(lt) else '<end>'}"
                )
            found = re.findall(r"^- \*\*N(\d+) ", ba, flags=re.M)
            want = [str(i) for i in range(1, 18)]
            if found != want:
                errors.append(f"{ADR28}: non-commitments are {found}, expected N1..N17 once each, in order")

    # 2. quoted constants
    for doc, literal, src, pattern in FACTS + SIZES:
        d, s = read(doc), read(src)
        if d is not None and literal not in d:
            errors.append(f"{doc}: expected to quote {literal!r} (source of truth: {src})")
        if s is not None and not re.search(pattern, s, flags=re.M):
            errors.append(f"{src}: no match for /{pattern}/ -- the code changed; {doc} quotes {literal!r}")

    # 3. links
    link = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
    for doc in DOCS:
        text = read(doc)
        if text is None:
            continue
        own = text
        # In the threat model only the ct-wrap section is ours to check.
        if doc == THREAT:
            start = text.find("## ct-wrap (`legacy-forward` profile)")
            if start < 0:
                errors.append(f"{THREAT}: section 'ct-wrap (`legacy-forward` profile)' is missing")
                continue
            own = text[start:]
        for target in link.findall(own):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):
                continue
            path_part, _, fragment = target.partition("#")
            dest = (root / doc).parent / path_part if path_part else root / doc
            if not dest.exists():
                errors.append(f"{doc}: link target does not exist: {target}")
                continue
            if fragment and dest.suffix == ".md":
                if fragment not in heading_slugs(dest.read_text(encoding="utf-8")):
                    errors.append(f"{doc}: no heading for fragment #{fragment} in {dest.relative_to(root)}")

    # 4. the licence files
    commercial = root / COMMERCIAL
    if not commercial.exists():
        errors.append(f"{COMMERCIAL} is missing: the commercial licence is shipped as a file, not as a draft")
    else:
        text = " ".join(commercial.read_text(encoding="utf-8").split())
        for mark in ("DRAFT", "NOT IN FORCE", "[open", "[Open"):
            if mark in text:
                errors.append(f"{COMMERCIAL}: carries the mark {mark!r}")
        if re.search(r"\[\d+\]", text):
            errors.append(f"{COMMERCIAL}: carries an open value in square brackets")
        for needed in ("PolyForm Noncommercial License 1.0.0", "(LICENSE)", "scimbe@gmail.com", "## Who needs which licence"):
            if needed not in text:
                errors.append(f"{COMMERCIAL}: does not say {needed!r}")
    if (root / "LICENSE").exists() and "PolyForm Noncommercial License 1.0.0" not in (root / "LICENSE").read_text(encoding="utf-8"):
        errors.append("LICENSE is no longer the PolyForm Noncommercial License 1.0.0")
    readme = (root / "README.md").read_text(encoding="utf-8") if (root / "README.md").exists() else ""
    section = readme.split("\n## Licensing\n", 1)
    if len(section) != 2:
        errors.append('README.md: no section "Licensing"')
    else:
        body = section[1].split("\n## ", 1)[0]
        for needed in ("(LICENSE)", "(LICENSE-COMMERCIAL.md)", "scimbe@gmail.com"):
            if needed not in body:
                errors.append(f'README.md, section "Licensing": does not name {needed}')
    for stale in sorted((root / "docs" / "licensing").glob("*DRAFT*")):
        errors.append(f"{stale.relative_to(root)}: a licence draft is shipped next to the licence files")
    lic = read(LICENCE)
    if lic is not None and "This paper is not a licence." not in lic.split("\n## ", 1)[0]:
        errors.append(f"{LICENCE}: the head does not say that the paper is not a licence")

    if errors:
        for e in errors:
            print(f"docs-check: {e}", file=sys.stderr)
        print(f"docs-check: {len(errors)} problem(s)", file=sys.stderr)
        return 1
    print(f"docs-check: ok ({len(FACTS) + len(SIZES)} quoted constants, N1..N17 identical in both files, links resolve)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
