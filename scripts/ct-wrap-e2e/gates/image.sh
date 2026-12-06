#!/usr/bin/env bash
# IMAGE gate: the testbed against the binaries of the BUILT IMAGES, in both configurations
# the image pipeline produces (.github/workflows/images.yml):
#
#   default   docker/Dockerfile without CT_FEATURES -- the build every image had before
#             ct-wrap and what is rolled out first (docs/ct-wrap/operations.md)
#   ctwrap    CT_FEATURES=ct-wrap -- edge and control plane serve the profile legacy-forward
#
# The other gates build ct-edge and ct-control-plane with cargo on this node and with
# `--features ct-wrap`. That is not the artifact a host gets: the pipeline builds in a
# container from the Dockerfile, and until this gate nothing ran against the result. Here
# the binaries are taken out of the image (docker create + docker cp, nothing is started in
# a container) and run as the bed of image-bed.sh; for the ct-wrap image G18 runs too.
#
#   scripts/ct-wrap-e2e/gates/image.sh                 builds both images from this checkout
#   CT_IMAGE_DEFAULT=<ref> CT_IMAGE_CTWRAP=<ref> ...   takes images that exist (a pull of what
#                                                      the pipeline pushed: ct:sha-<short> and
#                                                      ct:sha-<short>-ctwrap)
#   IMAGE_VARIANTS="default"                           only one of the two
#   CT_AGENT_OLD_BIN=/path/to/ct-agent-0.8.1           the released agent as the second member
#                                                      of the classic channel (mixed versions)
#
# Environment as for the other gates (lib.sh): CT_AGENT_REPO / CT_AGENT_BIN, GATES_OUT.
# Exit 0 only if every variant is green. Images this script built are removed at the end
# unless IMAGE_KEEP=1; images it was given are left alone.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=${GATES_OUT:-$repo/target/ct-wrap-gates}/image
rm -rf "$out"; mkdir -p "$out"
command -v docker >/dev/null && timeout 20 docker info >/dev/null 2>&1 || { echo "testbed: docker is not usable on this node" >&2; exit 2; }
head=$(git -C "$repo" rev-parse --short HEAD); dirty=$(git -C "$repo" status --porcelain | wc -l)
echo "note CADS-Tunnel $head ($dirty uncommitted paths)"
built=()
cleanup() { [ "${IMAGE_KEEP:-0}" = 1 ] || for i in "${built[@]:-}"; do [ -n "$i" ] && docker rmi "$i" >/dev/null 2>&1; done; }
trap cleanup EXIT
: >"$out/summary.txt"
for variant in ${IMAGE_VARIANTS:-default ctwrap}; do
  case $variant in
    default) features=""; want=none; image=${CT_IMAGE_DEFAULT:-} ;;
    ctwrap) features=ct-wrap; want=ct-wrap; image=${CT_IMAGE_CTWRAP:-} ;;
    *) echo "IMAGE_VARIANTS: $variant (default, ctwrap)" >&2; exit 2 ;;
  esac
  echo "== $variant $(date -u +%H:%M:%SZ)"
  if [ -z "$image" ]; then
    image=ct-wrap-image-gate:$variant-$head
    if ! timeout "${IMAGE_BUILD_TIMEOUT:-5400}" docker build -q -f "$repo/docker/Dockerfile" --target production \
        --build-arg "CT_FEATURES=$features" -t "$image" "$repo" >"$out/build-$variant.log" 2>&1; then
      echo "RESULT IMAGE-$variant RED (docker build failed: $(tail -1 "$out/build-$variant.log" | cut -c1-200))" | tee -a "$out/summary.txt"; continue
    fi
    built+=("$image")
  fi
  bin=$out/bin-$variant; mkdir -p "$bin"
  cid=$(docker create "$image") || { echo "RESULT IMAGE-$variant RED (no container of $image)" | tee -a "$out/summary.txt"; continue; }
  ok=1
  for b in ct-control-plane ct-edge ct-client; do docker cp -q "$cid:/usr/local/bin/$b" "$bin/$b" 2>>"$out/extract-$variant.log" || ok=0; done
  docker cp -q "$cid:/usr/local/share/ct/build-features" "$bin/build-features" 2>>"$out/extract-$variant.log" || ok=0
  docker rm "$cid" >/dev/null
  if [ "$ok" != 1 ]; then echo "RESULT IMAGE-$variant RED (the image lacks a binary or /usr/local/share/ct/build-features: $(tail -1 "$out/extract-$variant.log" | cut -c1-200))" | tee -a "$out/summary.txt"; continue; fi
  id=$(docker image inspect --format '{{.Id}}' "$image"); user=$(docker image inspect --format '{{.Config.User}}' "$image")
  echo "note image $image $id, user $user, features $(cat "$bin/build-features")"
  (cd "$bin" && sha256sum ct-control-plane ct-edge ct-client) | sed 's/^/note   /'
  GATES_OUT=$out/$variant CT_BED_BIN=$bin IMAGE_VARIANT=$variant IMAGE_WANT=$want IMAGE_USER=$user \
    timeout "${GATE_TIMEOUT:-3600}" bash "$here/image-bed.sh" 2>&1 | tee "$out/bed-$variant.log" | grep -E '^(ok|RED|note|RESULT) '
  grep -q "^RESULT IMAGE-$variant GREEN" "$out/bed-$variant.log" && echo "RESULT IMAGE-$variant GREEN" >>"$out/summary.txt" || echo "RESULT IMAGE-$variant RED" >>"$out/summary.txt"
  if [ "$variant" = ctwrap ] && [ "${IMAGE_G18:-1}" = 1 ]; then
    # G18 with the image's binaries. Its last finding ("no run on a Kubernetes node, no
    # prod-smoke") is about the rollout, not about the image: every other line must be ok.
    GATES_OUT=$out/$variant CT_BED_BIN=$bin timeout "${GATE_TIMEOUT:-3600}" bash "$here/g18.sh" >"$out/g18-$variant.log" 2>&1
    grep -E '^RED ' "$out/g18-$variant.log" | grep -v 'no run on a Kubernetes node' >"$out/g18-red.txt"
    n=$(grep -c '^ok ' "$out/g18-$variant.log")
    if [ ! -s "$out/g18-red.txt" ] && [ "$n" -ge 10 ]; then echo "RESULT IMAGE-$variant-G18 GREEN ($n checks ok with the image's edge and control plane)" | tee -a "$out/summary.txt"
    else sed 's/^/     /' "$out/g18-red.txt"; echo "RESULT IMAGE-$variant-G18 RED ($n ok)" | tee -a "$out/summary.txt"; fi
  fi
done
echo "== summary"
cat "$out/summary.txt"
[ -s "$out/summary.txt" ] && ! grep -q ' RED' "$out/summary.txt"
