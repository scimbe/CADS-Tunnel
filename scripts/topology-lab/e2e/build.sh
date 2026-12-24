#!/bin/sh
# build.sh <srcdir under $E2E> <target name> <cargo args...>
# Runs cargo in the hardened rust image, one build at a time; scratch is $E2E (default ~/scratch/topo/e2e).
E2E=${E2E:-$HOME/scratch/topo/e2e}
src=$1; name=$2; shift 2
mkdir -p "$E2E/cargo" "$E2E/target"
exec docker run --rm --name topo-e2e-build-$name -u "$(id -u):$(id -g)" \
  -v "$E2E/$src:/work" -v "$E2E/cargo:/cargo" -v "$E2E/target:/target" \
  -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target/$name -e HOME=/tmp -e RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.98.1} -w /work agent-harden-rust:1 cargo "$@"
