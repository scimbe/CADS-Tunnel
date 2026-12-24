# Topology end-to-end lab

Real processes, no mocks: one control plane, one edge, an owner machine, nodes a/b/c, a classic client and a small web service,
all as containers on internal networks of one Linux host with Docker. The scripts drive the machines with `docker exec`, the way
a user would type the commands, and count those commands.

    E2E=~/scratch/topo/e2e ./run-all.sh [--build] [--only "s01 s04:expired"] [--keep]

`E2E` holds `bin/` (ct-control-plane, ct-edge, ct-client, ct-agent); `--build` builds them from `ct-src/` and `ag-src/` with the
`agent-harden-rust:1` image. The run copies the scripts, brings a fresh lab up for every scenario, writes `results/*.json`, prints
a table and removes the lab (`--keep` leaves it). Exit status 1 means a FAIL or CHECK. All names carry the prefix `topo-e2e-`;
nothing else is touched.

Scenarios: s01 first connection, s02 add a machine, s03 remove one (`normal`, `withheld`), s04 grants (`expired`, `renewal [secs]`),
s05 control plane down (`short`, `long`), s06 kill and restart, s07 hostile provider, s08 stolen login, s09 backup and restore,
s10 classic tunnel and channel in parallel. `proxy.py` sits in front of the control plane for the nodes (port 8081) and the edge
(port 8082) and can freeze, drop or change answers (`mode.json`, `edge-mode.json`). `sampler.sh` records CPU and memory.
