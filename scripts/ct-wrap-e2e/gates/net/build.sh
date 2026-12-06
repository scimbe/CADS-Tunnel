#!/usr/bin/env bash
# Build the tool image of the ct-wrap gates (tag from GATES_NET_IMAGE, default ct-wrap-gates-net:1).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
docker build -q -t "${GATES_NET_IMAGE:-ct-wrap-gates-net:1}" "$here"
