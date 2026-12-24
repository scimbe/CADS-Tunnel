# Topology end-to-end lab

Real processes, no mocks: one control plane, one edge, an owner machine, nodes a/b/c, a classic client and a small web service,
all as containers on internal networks of one Linux host with Docker. The scripts drive the machines with `docker exec`, the way
a user would type the commands, and count those commands.

    E2E=~/scratch/topo/e2e ./run-all.sh [--build] [--only "s01 s04:expired"] [--keep]

`E2E` holds `bin/` (ct-control-plane, ct-edge, ct-client, ct-agent); `--build` builds them from `ct-src/` and `ag-src/` with the
`agent-harden-rust:1` image. The run copies the scripts, brings a fresh lab up for every scenario, writes `results/*.json`, prints
a table and removes the lab (`--keep` leaves it; `--long` adds two 30-minute grant runs). Exit status 1 means a FAIL or CHECK. All names carry the prefix `topo-e2e-`;
nothing else is touched.

Scenarios: s01 first connection, s02 add a machine, s03 remove one (`normal`; `withheld` = nothing new reaches nodes or edge; `slice` = only the slice is withheld; `leak` = the old leaky freeze), s04 grants (`expired`; `renewal <grant secs> <run secs>`),
s05 control plane down (`short`, `long`, `longer` = 900 s), s06 kill and restart, s07 hostile provider, s08 stolen login, s09 backup and restore,
s10 classic tunnel and channel in parallel, s11 a machine whose keys were revoked (`plan --lost`): its peers must drop it (`honest`, `ignoring`); s03 `lost` is the same removal seen from the removed machine. `extra/` next to the scripts (or a checkout) must hold `topology-lab/measure` and `channel-ops` for s10. `proxy.py` sits in front of the control plane for the nodes (port 8081) and the edge
(port 8082) and the owner (port 8083) and can withhold, replay, change or hold answers (`mode.json`, `edge-mode.json`, `owner-mode.json`; every lie is logged as `lie:*`). `sampler.sh` records CPU and memory.

A machine that was removed with `plan --lost` does not print "removed": the control plane answers every read of a machine that is no longer listed with the same 404 as for an unknown topology, so that machine never receives the revision that revokes it and learns only when its last proof ends. What is checked instead (s11) is that its peers drop it: the edge cuts the channel within its membership recheck, no data passes afterwards, and neither the machine itself nor a copy of its state can open a new channel. s03 `lost` only checks that its own session has ended by the end of its old proof.

s07 flips one byte (bit 0) in an answer and records the top-level field it fell in (the proxy writes `FLIPINFO ... field=...`). A flip in a field the node never reads (`epoch`, `number`, `head`, `hint_until`) must be accepted without a wrong peer; a flip in signed data or in broken JSON must be refused and said, and a silent accept there is a FAIL.

`s07.py flip <slice|chain|lease> [position]` runs one flipped-byte case alone (default: the last byte). Run each case on a freshly started node: the node says an unusable answer once per five minutes, so a case that follows another with the same line looks silent.
