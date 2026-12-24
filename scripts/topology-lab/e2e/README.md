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
