#!/usr/bin/env bash
# Builds the imcp2 session canister the way releases are built: with
# scripts/build-session-canister.sh, inside the digest-pinned toolchain image
# of scripts/session-canister.Dockerfile, for linux/amd64. This is the one
# build CI, deploy-candidate.yml, the v-release custom job and
# deploy-session-canister.yml run, so a module built here on any machine has
# the digest the release page shows for the same commit.
#
# Output (the release assets):
#   <out-dir>/imcp2-session-canister.wasm.gz
#   <out-dir>/imcp2-session-canister.wasm.gz.sha256
#   <out-dir>/imcp2_session.did
#   <out-dir>/build-info.txt
#
# With --twice it builds a second time, from scratch and from a different
# checkout path inside the image, and fails unless both builds agree byte for
# byte: the reproducibility check CI runs on every change.
#
# Usage: scripts/build-session-canister-docker.sh [--twice] [out-dir]
#   out-dir   default: <repo>/build-out/session-canister
# Environment:
#   GIT_SHA   commit compiled into the module (default: git rev-parse HEAD)
#
# Needs Docker with BuildKit (docker buildx). On an arm64 host the amd64 build
# runs under emulation, which is slower but gives the same bytes.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
DOCKERFILE="$REPO_ROOT/scripts/session-canister.Dockerfile"
WASM_NAME="imcp2-session-canister.wasm.gz"

die() {
  echo "build-session-canister-docker: $*" >&2
  exit 1
}

twice=""
if [[ "${1:-}" == "--twice" ]]; then
  twice=1
  shift
fi
[[ $# -le 1 ]] || die "usage: $0 [--twice] [out-dir]"
OUT_DIR="${1:-$REPO_ROOT/build-out/session-canister}"

command -v docker >/dev/null || die "docker not found"

if [[ -z "${GIT_SHA:-}" ]]; then
  GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD)" || die "set GIT_SHA (no git checkout to read it from)"
fi
[[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || die "GIT_SHA must be a full 40-character commit id, got '$GIT_SHA'"
# The module records GIT_SHA but is built from the working tree: say so when
# the two differ, since nothing else will.
if [[ -n "$(git -C "$REPO_ROOT" status --porcelain -- Cargo.toml Cargo.lock crates scripts 2>/dev/null)" ]]; then
  echo "build-session-canister-docker: WARNING: the working tree has uncommitted changes; the module will not be the one $GIT_SHA builds" >&2
fi

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# One build into $1, with the checkout at $2 inside the image. The build stage
# is never taken from the cache (--no-cache-filter), so every call compiles
# from scratch; the toolchain stage above it is cached and shared.
build() {
  docker buildx build \
    --platform linux/amd64 \
    --progress plain \
    --target out \
    --no-cache-filter build \
    --build-arg GIT_SHA="$GIT_SHA" \
    --build-arg SRC_DIR="$2" \
    --output "type=local,dest=$1" \
    -f "$DOCKERFILE" \
    "$REPO_ROOT"
  [[ -s "$1/$WASM_NAME" ]] || die "the build exported no $WASM_NAME into $1"
}

mkdir -p "$OUT_DIR"
build "$OUT_DIR" /src
digest="$(sha256 "$OUT_DIR/$WASM_NAME")"

if [[ -n "$twice" ]]; then
  second="$(mktemp -d)"
  trap 'rm -rf "$second"' EXIT
  build "$second" /build/reproducibility-check/imcp2
  second_digest="$(sha256 "$second/$WASM_NAME")"
  echo "first build:  $digest"
  echo "second build: $second_digest"
  [[ "$digest" == "$second_digest" ]] || die "the two modules differ: the canister build is not reproducible"
  # The rest of the release files must agree too (build-info.txt names the
  # toolchain, so a difference there means the image itself is not pinned).
  for f in "$WASM_NAME.sha256" imcp2_session.did build-info.txt; do
    cmp "$OUT_DIR/$f" "$second/$f" >&2 || die "the two builds' $f differ"
  done
  echo "reproducible: both builds are byte-identical"
fi

echo "built $OUT_DIR/$WASM_NAME"
echo "sha256 $digest"
cat "$OUT_DIR/build-info.txt"
