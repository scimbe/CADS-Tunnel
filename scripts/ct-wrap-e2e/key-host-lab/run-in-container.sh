#!/usr/bin/env bash
# Runs key-host-lab.sh in a container that has node, Playwright's Chromium, python3 and openssl.
#   KH_DIR       dir holding the built binaries and the lab's scratch space:
#                  $KH_DIR/ct/{ct-control-plane,ct-edge}  $KH_DIR/ag/ct-agent  $KH_DIR/dist (ct-wrap bundle)
#                  $KH_DIR/app.py (the web application)   $KH_DIR/lab (scratch)
#   KH_IMAGE     the container image
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${KH_DIR:?}" "${KH_IMAGE:?}"
names=""
for h in app app-keys old old-keys; do names="$names --add-host $h.t.localhost:127.0.0.1"; done
exec docker run --rm --user "$(id -u):$(id -g)" $names \
  -e HOME=/lab/home -e PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
  -e CT=/kh/ct -e AG=/kh/ag/ct-agent -e DIST=/kh/dist -e APP=/kh/app.py -e LAB=/lab -e HERE=/here \
  -v "$KH_DIR":/kh:ro -v "$KH_DIR/lab":/lab -v "$here":/here:ro \
  "$KH_IMAGE" bash -c 'mkdir -p /lab/home && bash /here/key-host-lab.sh'
