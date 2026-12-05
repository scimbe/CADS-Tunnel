#!/usr/bin/env python3
"""Extract the ML-KEM-768 and ML-DSA-65 test groups from the NIST ACVP vector files.

The committed files under crates/common/tests/vectors/acvp/ are produced by this script and
nothing else. Source: https://github.com/usnistgov/ACVP-Server, tag TAG below, files
gen-val/json-files/<DIR>/internalProjection.json. The script refuses any input whose SHA-256
differs from the pinned value, so the committed vectors are traceable to one NIST release.

Usage: acvp-extract.py <dir with the five <DIR>/internalProjection.json> <output dir>
"""
import hashlib
import json
import sys
from pathlib import Path

TAG = "v1.1.0.44"
SOURCES = {
    "ML-KEM-keyGen-FIPS203": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-DSA-keyGen-FIPS204": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "ML-DSA-sigVer-FIPS204": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
}


def load(src: Path, name: str):
    raw = (src / name / "internalProjection.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SOURCES[name]:
        sys.exit(f"{name}: sha256 {digest} is not the pinned {SOURCES[name]}")
    return json.loads(raw)


def groups(doc, parameter_set, **where):
    for g in doc["testGroups"]:
        if g.get("parameterSet") != parameter_set:
            continue
        if all(g.get(k) == v for k, v in where.items()):
            yield g


def pick(test, group, keys):
    out = {"tcId": test["tcId"]}
    for k in keys:
        if k in test:
            out[k] = test[k]
        elif k in group:
            out[k] = group[k]
    return out


def main():
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.mkdir(parents=True, exist_ok=True)
    source = {"repository": "usnistgov/ACVP-Server", "tag": TAG, "sha256": SOURCES}

    kem = {"source": source, "parameterSet": "ML-KEM-768"}
    doc = load(src, "ML-KEM-keyGen-FIPS203")
    kem["keyGen"] = [pick(t, g, ["d", "z", "ek", "dk"]) for g in groups(doc, "ML-KEM-768") for t in g["tests"]]
    doc = load(src, "ML-KEM-encapDecap-FIPS203")
    kem["encapsulation"] = [
        pick(t, g, ["ek", "m", "c", "k"])
        for g in groups(doc, "ML-KEM-768", function="encapsulation")
        for t in g["tests"]
    ]
    kem["decapsulation"] = [
        pick(t, g, ["dk", "c", "k", "testPassed", "reason"])
        for g in groups(doc, "ML-KEM-768", function="decapsulation")
        for t in g["tests"]
    ]
    kem["encapsulationKeyCheck"] = [
        pick(t, g, ["ek", "testPassed", "reason"])
        for g in groups(doc, "ML-KEM-768", function="encapsulationKeyCheck")
        for t in g["tests"]
    ]
    kem["decapsulationKeyCheck"] = [
        pick(t, g, ["dk", "testPassed", "reason"])
        for g in groups(doc, "ML-KEM-768", function="decapsulationKeyCheck")
        for t in g["tests"]
    ]

    # ML-DSA: the external, pure interface (FIPS 204 Algorithms 2 and 3), which is the one
    # ct-common calls. The internal and pre-hash groups exercise interfaces it does not use.
    dsa = {"source": source, "parameterSet": "ML-DSA-65", "interface": "external/pure"}
    doc = load(src, "ML-DSA-keyGen-FIPS204")
    dsa["keyGen"] = [pick(t, g, ["seed", "pk", "sk"]) for g in groups(doc, "ML-DSA-65") for t in g["tests"]]
    doc = load(src, "ML-DSA-sigGen-FIPS204")
    sel = dict(signatureInterface="external", preHash="pure", externalMu=False)
    dsa["sigGenDeterministic"] = [
        pick(t, g, ["sk", "message", "context", "signature"])
        for g in groups(doc, "ML-DSA-65", deterministic=True, **sel)
        for t in g["tests"]
    ]
    dsa["sigGenHedged"] = [
        pick(t, g, ["sk", "message", "context", "rnd", "signature"])
        for g in groups(doc, "ML-DSA-65", deterministic=False, **sel)
        for t in g["tests"]
    ]
    doc = load(src, "ML-DSA-sigVer-FIPS204")
    dsa["sigVer"] = [
        pick(t, g, ["pk", "message", "context", "signature", "testPassed", "reason"])
        for g in groups(doc, "ML-DSA-65", **sel)
        for t in g["tests"]
    ]

    for name, obj in (("ml-kem-768.json", kem), ("ml-dsa-65.json", dsa)):
        path = dst / name
        path.write_text(json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n")
        counts = {k: len(v) for k, v in obj.items() if isinstance(v, list)}
        print(f"{path}: {path.stat().st_size} bytes {counts}")


if __name__ == "__main__":
    main()
