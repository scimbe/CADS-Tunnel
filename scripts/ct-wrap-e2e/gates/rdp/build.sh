#!/usr/bin/env bash
# Build the RDP client image of the ct-wrap gates (tag from GATES_RDP_IMAGE, default ct-wrap-gates-rdp:1).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
docker build -q -t "${GATES_RDP_IMAGE:-ct-wrap-gates-rdp:1}" "$here"
