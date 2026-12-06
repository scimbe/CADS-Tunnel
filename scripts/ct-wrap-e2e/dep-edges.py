#!/usr/bin/env python3
"""Protection rule "existing services unchanged", dependency side.

Compares the PRODUCTION dependency graph (normal + build edges, every target platform, no
dev-dependencies) of two checkouts of this workspace: a base (main) and a head (the branch).

    scripts/ct-wrap-e2e/dep-edges.py <base-checkout> [<head-checkout>]   # head defaults to .

Red (exit 1) if a third-party package that the base builds
  - is gone from the head's production graph,
  - is built with a different feature set, or
  - links a different set of dependencies (name + version).

That last case is the one this gate exists for: on ct-wrap/kern @ 8dfc4bd the resolver had
silently moved quinn, quinn-udp and hyper-util from socket2 0.5.10 to socket2 0.6.5. No
package was added to or removed from the production build and every feature set was the same,
so a comparison of package lists saw nothing; the QUIC/UDP and HTTP client base of ct-edge,
ct-client, ct-control-plane and ct-dns had changed all the same.

Workspace members (their edges are spelled out in the Cargo.toml diff of the pull request) and
packages that are new in the head are listed, not judged.

The graph comes from `cargo tree --locked`, which applies the real feature resolver, so an
edge that only a dev-dependency or a switched-off feature would activate does not count.
Exit 2 if the tool itself cannot do its job (cargo failed, empty graph): an empty comparison
must not read like a clean one.
"""
import re
import subprocess
import sys

FORMAT = "{p}|{f}"
LINE = re.compile(r"^(\d+)(\S+) v(\S+)( \([^)]*\))?\|([^ ]*)( \(\*\))?$")


def graph(checkout):
    """-> ({(name, version): is_workspace_member}, {(name, version): set(features variants)},
           {(name, version): set((dep name, dep version))})"""
    cmd = ["cargo", "tree", "--locked", "--workspace", "-e", "normal,build", "--target", "all",
           "--prefix", "depth", "--format", FORMAT]
    try:
        out = subprocess.run(cmd, cwd=checkout, check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"dep-edges: cargo tree failed in {checkout}:\n{e.stderr}\n")
        sys.exit(2)
    local, features, edges = {}, {}, {}
    stack = []
    for raw in out.splitlines():
        if not raw.strip():
            stack = []
            continue
        m = LINE.match(raw)
        if not m:
            sys.stderr.write(f"dep-edges: cannot parse cargo tree line in {checkout}: {raw!r}\n")
            sys.exit(2)
        depth, name, version, source, feats = int(m[1]), m[2], m[3], m[4], m[5]
        node = (name, version)
        # A path source is a workspace member (or a path dependency of one); a registry
        # package prints no source, a git package prints its URL.
        is_local = bool(source) and source.strip().startswith("(/")
        local[node] = local.get(node, False) or is_local
        features.setdefault(node, set()).add(feats)
        edges.setdefault(node, set())
        del stack[depth:]
        if stack:
            edges[stack[-1]].add(node)
        stack.append(node)
    if len(features) < 50:
        sys.stderr.write(f"dep-edges: only {len(features)} packages in {checkout}; refusing to compare\n")
        sys.exit(2)
    return local, features, edges


def show(nodes):
    return ", ".join(f"{n} {v}" for n, v in sorted(nodes)) or "-"


def main():
    if len(sys.argv) not in (2, 3):
        sys.stderr.write(__doc__)
        sys.exit(2)
    base_dir, head_dir = sys.argv[1], (sys.argv[2] if len(sys.argv) == 3 else ".")
    b_local, b_feat, b_edges = graph(base_dir)
    h_local, h_feat, h_edges = graph(head_dir)

    bad = 0
    for node in sorted(b_feat):
        if b_local[node]:
            continue
        label = f"{node[0]} {node[1]}"
        if node not in h_feat:
            print(f"RED   {label}: built on the base, missing from the head's production graph")
            bad += 1
            continue
        if b_feat[node] != h_feat[node]:
            print(f"RED   {label}: features {sorted(b_feat[node])} -> {sorted(h_feat[node])}")
            bad += 1
        if b_edges[node] != h_edges[node]:
            print(f"RED   {label}: dependencies changed: - [{show(b_edges[node] - h_edges[node])}]"
                  f" + [{show(h_edges[node] - b_edges[node])}]")
            bad += 1

    for node in sorted(n for n in b_feat if b_local[n] and n in h_edges and b_edges[n] != h_edges[n]):
        print(f"note  workspace member {node[0]}: - [{show(b_edges[node] - h_edges[node])}]"
              f" + [{show(h_edges[node] - b_edges[node])}]")
    new = sorted(n for n in h_feat if n not in b_feat)
    if new:
        print(f"note  {len(new)} package(s) new in the head's production graph: {show(new)}")

    third_party = sum(1 for n in b_feat if not b_local[n])
    print(f"dep-edges: base {len(b_feat)} packages / {sum(map(len, b_edges.values()))} edges, "
          f"head {len(h_feat)} / {sum(map(len, h_edges.values()))}; "
          f"{third_party} third-party packages of the base compared, {bad} changed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
