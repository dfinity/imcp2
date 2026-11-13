#!/usr/bin/env bash
# Operates the imcp2 session canister as its controller, with dfx: the two
# modes of .github/workflows/deploy-session-canister.yml. Also runnable by hand,
# against any network, to rehearse on a local replica (dfx start) first.
#
# deploy <module.wasm.gz> <sha256> [<git commit>]
#   Upgrades the canister to the module, which must have the given digest:
#     stop -> snapshot (replacing the previous one) -> install --mode upgrade
#     with (variant { Upgrade = null }) -> start,
#   then asserts the installed module hash and smoke-tests get_status (and,
#   given the commit, that get_status reports it). Nothing is done when the
#   module is already installed, so a re-run cannot overwrite the snapshot of
#   the previous version with one of the current. A failure after the stop
#   starts the canister again on whatever module it then runs (a failed
#   upgrade leaves the previous one), so a failed deploy does not leave every
#   backend without its store. Never installs into an empty canister: the
#   first install, with its Init argument, is the runbook's.
#
# admin <method> <candid argument> [<sha256 of the installed module>]
#   Calls one admin_* method with the argument and prints the result, failing
#   on a typed Err. Given the digest, refuses unless that is the installed
#   module, so the record says exactly which interface the call went to. The
#   record marks the call submitted before dfx sends it, and adds its outcome
#   once dfx returns: a run that dies in between still shows the call.
#
# Both modes refuse unless the identity controls the canister, and append what
# they did to $GITHUB_STEP_SUMMARY when it is set: in the workflow, an admin
# run's summary is its entry in the admin journal that the runbook replays
# after a snapshot load.
#
# Environment:
#   CANISTER_ID           the session canister (required)
#   DFX_NETWORK           the network, read by dfx itself: ic, or a URL such as
#                         http://127.0.0.1:4943 for a local replica
#   DFX_IDENTITY          the dfx identity to act as, read by dfx itself
#   SESSION_CANISTER_DID  .did to type the calls with (default: the canister's
#                         own candid:service metadata)
#   DFX                   the dfx binary (default: dfx)
#   GITHUB_STEP_SUMMARY   where the record goes (unset: nowhere)

set -euo pipefail

DFX="${DFX:-dfx}"
UPGRADE_ARG='(variant { Upgrade = null })'
ADMIN_METHODS="admin_update_config admin_set_key_check admin_retire_kid admin_purge_sessions"

die() {
  echo "deploy-session-canister: $*" >&2
  exit 1
}

usage() {
  die "usage: $0 deploy <module.wasm.gz> <sha256> [<git commit>] | admin <method> <candid argument> [<sha256>]"
}

: "${CANISTER_ID:?set CANISTER_ID to the session canister id}"
# A canister id is a 10-byte principal: five base32 groups, the last of three.
[[ "$CANISTER_ID" =~ ^[a-z2-7]{5}(-[a-z2-7]{5}){3}-[a-z2-7]{3}$ ]] ||
  die "CANISTER_ID '$CANISTER_ID' is not a canister id"
command -v "$DFX" >/dev/null || die "dfx not found (set DFX)"
command -v jq >/dev/null || die "jq not found"

candid_args=()
if [[ -n "${SESSION_CANISTER_DID:-}" ]]; then
  [[ -f "$SESSION_CANISTER_DID" ]] || die "SESSION_CANISTER_DID: no such file: $SESSION_CANISTER_DID"
  candid_args=(--candid "$SESSION_CANISTER_DID")
fi

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Appends its arguments (lines of markdown) to the step summary.
summary() {
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  printf '%s\n' "$@" >>"$GITHUB_STEP_SUMMARY"
}

# A fenced block of verbatim text in the summary. Four backticks, so that a
# Candid value would have to contain four in a row to end it early.
summary_block() {
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  printf '%s\n\n````\n%s\n````\n\n' "$1" "$2" >>"$GITHUB_STEP_SUMMARY"
}

# Prints text that did not come from this script (the operator's argument, the
# canister's reply) with GitHub's workflow commands switched off, so that a
# line in it that reads `::something::` is printed rather than obeyed.
print_verbatim() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    local token
    token="verbatim-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    echo "::stop-commands::$token"
    printf '%s\n' "$1"
    echo "::$token::"
  else
    printf '%s\n' "$1"
  fi
}

# Sets `controllers` and `installed` (the module hash in lowercase hex, or
# "none") from `dfx canister info`, which anyone may read.
read_info() {
  local info
  info="$("$DFX" canister info "$CANISTER_ID")"
  controllers="$(sed -n 's/^Controllers: //p' <<<"$info")"
  installed="$(sed -n 's/^Module hash: //p' <<<"$info" | tr '[:upper:]' '[:lower:]')"
  installed="${installed#0x}"
  [[ -n "$controllers" && -n "$installed" ]] || die "unexpected output from dfx canister info: $info"
  [[ "$installed" =~ ^[0-9a-f]{64}$ ]] || installed=none
}

# Refuses unless the acting identity is one of the canister's controllers:
# the stop, snapshot and install calls would fail anyway, but only after
# doing part of the work.
require_controller() {
  me="$("$DFX" identity get-principal)"
  case " $controllers " in
    *" $me "*) ;;
    *) die "the identity $me does not control $CANISTER_ID (controllers: $controllers)" ;;
  esac
}

canister_status() {
  "$DFX" canister status "$CANISTER_ID" 2>&1 | sed -n 's/^Status: //p'
}

# get_status as the controller, through consensus (--update), so the reply is
# certified rather than one replica's word. Sets `status_json`.
smoke_test() {
  local expected_commit="$1" out commit
  out="$("$DFX" canister call "$CANISTER_ID" get_status '(record {})' --update --output json ${candid_args[@]+"${candid_args[@]}"} </dev/null)" ||
    die "get_status failed"
  status_json="$(jq -ce 'if type == "object" and has("Ok") then .Ok | {version, git_commit, epoch, sessions, tombstones, head, cycle_balance, stable_memory_bytes} else error("not Ok") end' <<<"$out" 2>/dev/null)" || {
    print_verbatim "$out"
    die "get_status did not answer Ok"
  }
  commit="$(jq -r '.git_commit' <<<"$status_json")"
  if [[ -n "$expected_commit" && "$commit" != "$expected_commit" ]]; then
    die "get_status reports commit $commit, expected $expected_commit"
  fi
  echo "get_status: $status_json"
}

cmd_deploy() {
  [[ $# -ge 2 && $# -le 3 ]] || usage
  local wasm="$1" want commit="${3:-}" got before snapshots count snapshot_id
  want="$(tr '[:upper:]' '[:lower:]' <<<"$2")"

  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "the expected digest is not a sha256: '$2'"
  [[ -z "$commit" || "$commit" =~ ^[0-9a-f]{40}$ ]] || die "not a commit id: '$commit'"
  [[ -f "$wasm" ]] || die "no such module: $wasm"
  got="$(sha256 "$wasm")"
  [[ "$got" == "$want" ]] || die "$wasm has sha256 $got, expected $want"

  read_info
  require_controller
  before="$installed"
  echo "canister $CANISTER_ID: module $before; deploying $want as $me"

  summary "### Upgrade" "" \
    "| | |" "|---|---|" \
    "| Canister | \`$CANISTER_ID\` |" \
    "| Controller acting | \`$me\` |" \
    "| Module before | \`$before\` |" \
    "| Module to install | \`$want\` |"

  if [[ "$before" == none ]]; then
    die "$CANISTER_ID has no module: install it first, with its Init argument (see the runbook); this only upgrades"
  fi

  if [[ "$before" == "$want" ]]; then
    echo "module $want is already installed: no stop, snapshot or upgrade"
    if [[ "$(canister_status)" != Running ]]; then
      echo "the canister is not running; starting it"
      "$DFX" canister start "$CANISTER_ID"
    fi
    smoke_test "$commit"
    summary "| Outcome | already installed; nothing upgraded |" \
      "| get_status | \`$status_json\` |" ""
    return 0
  fi

  # From here on, a failure must not leave the canister stopped. Armed before
  # the stop itself: a stop that fails after the IC accepted it (a timeout, a
  # dropped connection) can leave the canister Stopping or Stopped, and a
  # start cancels either.
  trap 'restart_after_failure $?' EXIT
  "$DFX" canister stop "$CANISTER_ID"

  # Keep exactly one deploy snapshot: replace it, or take the first. More than
  # one means someone took one by hand (a DR snapshot, say), and which to
  # overwrite is not this script's call. (dfx prints the list on stderr.)
  snapshots="$("$DFX" canister snapshot list "$CANISTER_ID" 2>&1)"
  count="$(grep -cE '^[0-9a-f]+:' <<<"$snapshots" || true)"
  case "$count" in
    0)
      "$DFX" canister snapshot create "$CANISTER_ID"
      ;;
    1)
      snapshot_id="$(grep -oE '^[0-9a-f]+' <<<"$snapshots")"
      echo "replacing snapshot $snapshot_id"
      "$DFX" canister snapshot create "$CANISTER_ID" --replace "$snapshot_id"
      ;;
    *)
      printf '%s\n' "$snapshots" >&2
      die "$CANISTER_ID has $count snapshots; delete the ones no longer needed (dfx canister snapshot delete) so that one is left for this deploy to replace"
      ;;
  esac
  snapshots="$("$DFX" canister snapshot list "$CANISTER_ID" 2>&1 | grep -E '^[0-9a-f]+:' || true)"
  echo "$snapshots"

  # stdin from /dev/null: should dfx ask anything (an interface compatibility
  # warning, say), the answer is no, and the deploy stops.
  "$DFX" canister install "$CANISTER_ID" --mode upgrade --wasm "$wasm" --argument "$UPGRADE_ARG" </dev/null
  "$DFX" canister start "$CANISTER_ID"
  trap - EXIT

  read_info
  [[ "$installed" == "$want" ]] || die "the canister reports module $installed after the upgrade, expected $want"
  smoke_test "$commit"
  echo "upgraded $CANISTER_ID: $before -> $want"
  summary "| Snapshot (taken before the upgrade) | \`$(head -n 1 <<<"$snapshots")\` |" \
    "| Module after | \`$installed\` |" \
    "| Outcome | upgraded and running |" \
    "| get_status | \`$status_json\` |" ""
}

restart_after_failure() {
  local rc="$1"
  [[ "$rc" -ne 0 ]] || return 0
  echo "deploy-session-canister: failed once $CANISTER_ID was being stopped; starting it again on the module it now runs" >&2
  if "$DFX" canister start "$CANISTER_ID"; then
    summary "| Outcome | **failed** (exit $rc); canister started again on the module it now runs |"
  else
    echo "deploy-session-canister: could not start $CANISTER_ID: start it by hand (dfx canister start)" >&2
    summary "| Outcome | **failed** (exit $rc); the canister could **not** be started again |"
  fi
}

cmd_admin() {
  [[ $# -ge 2 && $# -le 3 ]] || usage
  local method="$1" arg="$2" expect="${3:-}" out rc compact outcome
  case " $ADMIN_METHODS " in
    *" $method "*) ;;
    *) die "'$method' is not one of: $ADMIN_METHODS" ;;
  esac
  [[ -n "${arg//[[:space:]]/}" ]] || die "the argument is empty; even admin_update_config takes one: (record {})"

  read_info
  require_controller
  if [[ -n "$expect" ]]; then
    expect="$(tr '[:upper:]' '[:lower:]' <<<"$expect")"
    [[ "$installed" == "$expect" ]] ||
      die "$CANISTER_ID runs module $installed, not $expect: name the release that is deployed"
  fi

  echo "calling $method on $CANISTER_ID (module $installed) as $me with:"
  print_verbatim "$arg"

  # Recorded before the call: once dfx has submitted it, the IC executes the
  # call whatever becomes of this run (cancelled, timed out, its runner lost),
  # so a summary that ends here says the call may have taken effect. The
  # runbook's journal replay inspects such a run, as it does a failed call.
  summary "### Admin call \`$method\`" "" \
    "| | |" "|---|---|" \
    "| Canister | \`$CANISTER_ID\` |" \
    "| Installed module | \`$installed\` |" \
    "| Controller acting | \`$me\` |" \
    "| Outcome | submitted; if no later outcome row follows, inspect |"

  set +e
  out="$("$DFX" canister call "$CANISTER_ID" "$method" "$arg" --update ${candid_args[@]+"${candid_args[@]}"} </dev/null)"
  rc=$?
  set -e
  compact="$(tr -d '[:space:]' <<<"$out")"
  if [[ $rc -ne 0 ]]; then
    outcome="call failed (dfx exit $rc; see the log)"
  elif [[ "$compact" == '(variant{Ok='* ]]; then
    outcome="Ok"
  elif [[ "$compact" == '(variant{Err='* ]]; then
    outcome="Err"
  else
    outcome="unrecognized reply"
  fi

  echo "result ($outcome):"
  print_verbatim "$out"

  summary "| Outcome | $outcome |" ""
  summary_block "Argument:" "$arg"
  summary_block "Result:" "${out:-(none)}"

  [[ "$outcome" == Ok ]] || die "$method: $outcome"
}

[[ $# -ge 1 ]] || usage
mode="$1"
shift
case "$mode" in
  deploy) cmd_deploy "$@" ;;
  admin) cmd_admin "$@" ;;
  *) usage ;;
esac
