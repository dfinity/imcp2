#!/usr/bin/env bash
# Builds the imcp2 session canister (crates/imcp2-session-canister) into a
# reproducible, release-ready wasm:
#
#   build-out/session-canister/
#     imcp2-session-canister.wasm.gz         the module to install
#     imcp2-session-canister.wasm.gz.sha256  its digest (the module hash icp canister status shows)
#     imcp2_session.did                      the interface it implements
#     build-info.txt                         toolchain versions and GIT_SHA
#
# Reproducible means the same commit built with the same toolchain gives the
# same bytes anywhere: paths are remapped out of the module (the checkout and
# the cargo home), dependencies come from the lockfile (--locked), ic-wasm
# strips debug info and names, and gzip -n leaves out the file name and time.
# CI builds twice in a digest-pinned image and compares the digests. (gzip
# implementations differ, so compare digests made with the same one.)
#
# The script then checks that the module exports exactly the query and update
# methods the .did declares, and fails otherwise.
#
# Usage: scripts/build-session-canister.sh [extra cargo build args, e.g. --offline]
# Environment:
#   GIT_SHA                   commit reported by get_status (default: git rev-parse HEAD,
#                             or "unknown" outside a git checkout)
#   SESSION_CANISTER_OUT_DIR  output directory (default: <repo>/build-out/session-canister)
#   CARGO_TARGET_DIR          cargo's target directory (default: <repo>/target)
#   IC_WASM                   ic-wasm binary (default: ic-wasm on PATH)
#
# Runnable from any directory: it works from the repository root, so the
# repository's toolchain and cargo configuration apply wherever it is started.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
CARGO_HOME="${CARGO_HOME%/}"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
OUT_DIR="${SESSION_CANISTER_OUT_DIR:-$REPO_ROOT/build-out/session-canister}"
IC_WASM="${IC_WASM:-ic-wasm}"
DID="$REPO_ROOT/crates/imcp2-session-api/imcp2_session.did"
WASM_NAME="imcp2-session-canister.wasm.gz"

cd "$REPO_ROOT"

if [[ -z "${GIT_SHA:-}" ]]; then
  GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
fi
export GIT_SHA

die() {
  echo "build-session-canister: $*" >&2
  exit 1
}

command -v "$IC_WASM" >/dev/null || die "ic-wasm not found (cargo install ic-wasm --locked, or set IC_WASM)"
command -v gzip >/dev/null || die "gzip not found"

SYSROOT="$(rustc --print sysroot)"
RUSTC_COMMIT="$(rustc -vV | sed -n 's/^commit-hash: //p')"
[[ -n "$RUSTC_COMMIT" ]] || die "cannot read rustc's commit hash from rustc -vV"

# RUSTFLAGS is split on whitespace, so a path containing it cannot be remapped.
for path in "$REPO_ROOT" "$CARGO_HOME" "$TARGET_DIR" "$SYSROOT"; do
  [[ "$path" != *[[:space:]]* ]] || die "paths with whitespace are not supported: '$path'"
done

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# --- Build ------------------------------------------------------------------------

# The remaps keep absolute paths (in panic locations) out of the module:
#   * the checkout and the cargo home (crate sources);
#   * the toolchain's rust-src, if installed: rustc points standard library
#     code inlined into this crate at the local copy instead of its canonical
#     /rustc/<commit-hash>, so map it back, and the bytes no longer depend on
#     the rustup home or on whether rust-src is installed;
#   * a target directory outside the checkout, whose build-script output can be
#     compiled in too.
rustflags="--remap-path-prefix=$REPO_ROOT=. --remap-path-prefix=$CARGO_HOME=/cargo"
rustflags="$rustflags --remap-path-prefix=$SYSROOT/lib/rustlib/src/rust=/rustc/$RUSTC_COMMIT"
case "$TARGET_DIR" in
  "$REPO_ROOT"/*) ;;
  *) rustflags="$rustflags --remap-path-prefix=$TARGET_DIR=/target" ;;
esac

# CARGO_ENCODED_RUSTFLAGS would take precedence over RUSTFLAGS.
unset CARGO_ENCODED_RUSTFLAGS
RUSTFLAGS="$rustflags" CARGO_TARGET_DIR="$TARGET_DIR" cargo build \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  --locked --release --target wasm32-unknown-unknown \
  -p imcp2-session-canister ${@+"$@"}

WASM="$TARGET_DIR/wasm32-unknown-unknown/release/imcp2_session_canister.wasm"
[[ -f "$WASM" ]] || die "cargo produced no $WASM"

# --- Package ------------------------------------------------------------------------

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

"$IC_WASM" "$WASM" -o "$WORK/shrunk.wasm" shrink
"$IC_WASM" "$WORK/shrunk.wasm" -o "$WORK/final.wasm" metadata candid:service -f "$DID" -v public

mkdir -p "$OUT_DIR"
gzip -n -9 -c "$WORK/final.wasm" >"$OUT_DIR/$WASM_NAME"
digest="$(sha256 "$OUT_DIR/$WASM_NAME")"
echo "$digest  $WASM_NAME" >"$OUT_DIR/$WASM_NAME.sha256"
cp "$DID" "$OUT_DIR/imcp2_session.did"
{
  echo "rustc: $(rustc -V)"
  echo "cargo: $(cargo -V)"
  echo "ic-wasm: $("$IC_WASM" --version)"
  echo "GIT_SHA: $GIT_SHA"
} >"$OUT_DIR/build-info.txt"

# --- Verify the interface -------------------------------------------------------------

# "query name" / "update name" for each method of the .did's service block.
did_methods() {
  awk '
    /^service[[:space:]]*:/ { in_service = 1; next }
    in_service && /^}/ { in_service = 0 }
    in_service {
      line = $0
      sub(/\/\/.*/, "", line)
      if (match(line, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*:/)) {
        name = substr(line, RSTART, RLENGTH)
        sub(/[[:space:]]*:$/, "", name)
        gsub(/[[:space:]]/, "", name)
        kind = (line ~ /\)[[:space:]]*query[[:space:]]*;/) ? "query" : "update"
        print kind " " name
      }
    }' "$DID" | LC_ALL=C sort
}

# The same for the module's exports, leaving out ic-cdk-timers' internal
# self-call target (it refuses any caller but the canister itself). Once
# shrink has dropped the name section, `ic-wasm info` lists each export as
# `"canister_query name (func_N)"`; the function index is dropped too.
wasm_methods() {
  "$IC_WASM" "$1" info |
    sed -E -n 's/^[[:space:]]*"canister_(query|update) ([^"]*)",?$/\1 \2/p' |
    sed -E 's/ \(func_[0-9]+\)$//' |
    awk '$0 !~ /^update <ic-cdk internal> /' |
    LC_ALL=C sort
}

expected="$(did_methods)"
actual="$(wasm_methods "$WORK/final.wasm")"
[[ -n "$expected" ]] || die "found no methods in $DID"
if [[ "$expected" != "$actual" ]]; then
  echo "build-session-canister: the module's methods differ from $DID:" >&2
  diff <(echo "$expected") <(echo "$actual") >&2 || true
  exit 1
fi

# ic-wasm's own check, which also refuses any export not accounted for: the
# lifecycle hooks, the timer entry points, and the candid extraction hook are
# the only non-method exports this canister may have.
cat >"$WORK/hidden.txt" <<'EOF'
canister_init
canister_post_upgrade
canister_inspect_message
canister_global_timer
canister_update:<ic-cdk internal> timer_executor
get_candid_pointer
EOF
"$IC_WASM" "$WORK/final.wasm" check-endpoints --candid "$DID" --hidden "$WORK/hidden.txt" >/dev/null ||
  die "ic-wasm check-endpoints: the module does not match $DID"

size="$(wc -c <"$OUT_DIR/$WASM_NAME" | tr -d '[:space:]')"
echo "built $OUT_DIR/$WASM_NAME ($size bytes)"
echo "sha256 $digest"
echo "methods: $(echo "$expected" | wc -l | tr -d '[:space:]') (match $DID)"
