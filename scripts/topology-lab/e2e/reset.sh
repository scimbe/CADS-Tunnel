#!/usr/bin/env bash
# reset.sh: a clean lab (down, new run directory, up). Needs BIN_DIR, RUN_DIR, REPO_DIR in the environment.
cd "$(dirname "$0")"; bash lab.sh down; rm -rf "$RUN_DIR"; mkdir -p "$RUN_DIR"; bash lab.sh up
for n in owner a b c k; do mkdir -p "$RUN_DIR/$n"/{home,state}; done
