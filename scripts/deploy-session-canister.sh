#!/usr/bin/env bash
# Operates the imcp2 session canister as its controller, with the icp CLI: the
# two modes of .github/workflows/deploy-session-canister.yml. Also runnable by
# hand, against any network, to rehearse on a local network first (in an icp
# project: `icp network start -d`, then ICP_NETWORK=local).
#
# deploy <module.wasm.gz> <sha256> [<git commit>]
#   Upgrades the canister to the module, which must have the given digest:
#     stop -> snapshot (replacing the previous one) -> install --mode upgrade
#     with (variant { Upgrade = null }) -> start,
#   then asserts the installed module hash and smoke-tests get_status (and,
#   given the commit, that get_status reports it). Nothing is done when the
#   module is already installed, so a re-run cannot overwrite the snapshot of
#   the previous version with one of the current. Refuses, before the stop, a
#   canister with more than one snapshot (which one to replace is not its
#   call). A failure after the stop starts the canister again on whatever
#   module it then runs (a failed upgrade leaves the previous one), so a
#   failed deploy does not leave every backend without its store. Never
#   installs into an empty canister: the first install, with its Init
#   argument, is the runbook's.
#
# admin <method> <candid argument> [<sha256 of the installed module>]
#   Calls one admin_* method with the argument and prints the result, failing
#   on a typed Err. Refuses an argument that the installed module's own
#   interface (its candid:service) would partly drop. Given the digest, refuses
#   unless that is the installed module, so the record says exactly which
#   interface the call went to. The record marks the call submitted before icp
#   sends it, and adds its outcome once icp returns. It does not hold the
#   argument: GitHub reads a step's summary only when the step ends, so a
#   runner lost during the call loses both rows, and the workflow records the
#   whole argument in an earlier step instead.
#
# Both modes refuse unless the identity controls the canister, and append what
# they did to $GITHUB_STEP_SUMMARY when it is set: in the workflow, an admin
# run's summary is its entry in the admin journal that the runbook replays
# after a snapshot load.
#
# Environment:
#   CANISTER_ID           the session canister (required)
#   ICP_NETWORK           the network, read by icp itself: ic, a network of the
#                         icp project in use (local), or a URL
#   ICP_ROOT_KEY          the root key of a network given by URL (icp's
#                         --root-key: fetch, mainnet, or the key in hex)
#   ICP_IDENTITY          the icp identity to act as (default: icp's default)
#   SESSION_CANISTER_DID  .did to type the calls with (default: the canister's
#                         own candid:service metadata); admin refuses one that
#                         is not that metadata's text, and types its call with
#                         the metadata it read
#   ICP                   the icp binary (default: icp)
#   GITHUB_STEP_SUMMARY   where the record goes (unset: nowhere)
#   SESSION_CANISTER_RECORD  where a machine-readable copy of the record goes,
#                         one JSON object per line (unset: nowhere): the rows
#                         the summary gets, which the workflow's journal job
#                         reads (scripts/session-canister-journal.py)

set -euo pipefail

ICP="${ICP:-icp}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPGRADE_ARG='(variant { Upgrade = null })'
ADMIN_METHODS="admin_update_config admin_set_key_check admin_retire_kid admin_purge_sessions"

die() {
  echo "deploy-session-canister: $*" >&2
  exit 1
}

# Its argument, shell-quoted onto one line, for a message: a value from the
# caller that has not been validated yet may hold a newline, and in a GitHub
# Actions log a line that starts with `::` is a workflow command.
quoted() { printf '%q' "$1"; }

usage() {
  die "usage: $0 deploy <module.wasm.gz> <sha256> [<git commit>] | admin <method> <candid argument> [<sha256>]"
}

: "${CANISTER_ID:?set CANISTER_ID to the session canister id}"
# A canister id is a 10-byte principal: five base32 groups, the last of three.
[[ "$CANISTER_ID" =~ ^[a-z2-7]{5}(-[a-z2-7]{5}){3}-[a-z2-7]{3}$ ]] ||
  die "CANISTER_ID $(quoted "$CANISTER_ID") is not a canister id"
command -v "$ICP" >/dev/null || die "icp not found (set ICP)"
command -v jq >/dev/null || die "jq not found"
command -v python3 >/dev/null || die "python3 not found (it checks admin arguments)"

candid_args=()
if [[ -n "${SESSION_CANISTER_DID:-}" ]]; then
  [[ -f "$SESSION_CANISTER_DID" ]] || die "SESSION_CANISTER_DID: no such file: $SESSION_CANISTER_DID"
  candid_args=(--candid "$SESSION_CANISTER_DID")
fi
id_args=()
[[ -z "${ICP_IDENTITY:-}" ]] || id_args=(--identity "$ICP_IDENTITY")
net_args=()
[[ -z "${ICP_ROOT_KEY:-}" ]] || net_args=(--root-key "$ICP_ROOT_KEY")

# `icp canister <args>`, as the identity and on the network chosen above.
icp_canister() {
  "$ICP" canister "$@" ${id_args[@]+"${id_args[@]}"} ${net_args[@]+"${net_args[@]}"}
}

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

# The fence of a Markdown code block around its argument: longer than every
# run of backticks in it, and at least three. A closing fence needs at least
# as many backticks as the opening one, so no line of the text can end the
# block early (a Candid comment, say, can hold any line), and what follows it
# cannot render as rows of the record. (-a in the C locale: bytes that are not
# text would otherwise have grep report a binary match instead of the runs.)
fence_for() {
  local longest fence='```'
  longest="$({ printf '%s\n' "$1" | LC_ALL=C grep -aoE '`+' || true; } |
    awk '{ if (length > n) n = length } END { print n + 0 }')"
  while ((${#fence} <= longest)); do fence+='`'; done
  printf '%s' "$fence"
}

# Appends {"<key>": "<value>"} as one line to $SESSION_CANISTER_RECORD, when
# it is set: the machine-readable copy of a row of the record, for the admin
# journal (the workflow hands the file to its journal job). Every Outcome row
# gets one, in the order the summary gets them, so the last one is the final
# outcome, as in the summary.
record() {
  [[ -n "${SESSION_CANISTER_RECORD:-}" ]] || return 0
  # A copy for the journal: the value goes on stdin (a long reply can pass
  # the limit of one argument), and a failure is a warning, never the
  # operation's outcome.
  printf '%s' "$2" | jq -Rsc --arg k "$1" '{($k): .}' >>"$SESSION_CANISTER_RECORD" 2>/dev/null ||
    echo "deploy-session-canister: warning: could not add $1 to the journal record; the journal reads the log instead" >&2
}

# A fenced block of verbatim text in the summary (see fence_for).
summary_block() {
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  local fence
  fence="$(fence_for "$2")"
  printf '%s\n\n%s\n%s\n%s\n\n' "$1" "$fence" "$2" "$fence" >>"$GITHUB_STEP_SUMMARY"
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

# Sets `controllers` (space-separated) and `installed` (the module hash in
# lowercase hex, or "none") from the canister's public information in the
# state tree, which anyone may read.
read_info() {
  local info
  info="$(icp_canister status "$CANISTER_ID" --public --json)" ||
    die "could not read the public information of $CANISTER_ID"
  controllers="$(jq -er '.controllers | select(length > 0) | join(" ")' <<<"$info")" ||
    die "unexpected output from icp canister status --public: $info"
  installed="$(jq -r '.module_hash // "none"' <<<"$info" | tr '[:upper:]' '[:lower:]')"
  installed="${installed#0x}"
  [[ "$installed" =~ ^[0-9a-f]{64}$ ]] || installed=none
}

# Refuses unless the acting identity is one of the canister's controllers:
# the stop, snapshot and install calls would fail anyway, but only after
# doing part of the work.
require_controller() {
  me="$("$ICP" identity principal ${id_args[@]+"${id_args[@]}"})"
  case " $controllers " in
    *" $me "*) ;;
    *) die "the identity $me does not control $CANISTER_ID (controllers: $controllers)" ;;
  esac
}

canister_status() {
  icp_canister status "$CANISTER_ID" --json 2>/dev/null | jq -r '.status // empty' 2>/dev/null
}

# A field of a reply in Candid text with every space removed: a text field
# without its quotes, or a number without its separators and type. Only for
# fields whose name occurs once in the reply.
field_text() { sed -nE "s/.*[{;]$1=\"([^\"]*)\"[;}].*/\1/p" <<<"$2"; }
field_nat() { sed -nE "s/.*[{;]$1=([0-9_]+)(:[a-z0-9]+)?[;}].*/\1/p" <<<"$2" | tr -d _; }

# get_status as the controller, an update call (icp's default), so the reply
# went through consensus rather than being one replica's word. Sets
# `status_line`: the fields of Status the record keeps, those whose name the
# reply holds once (Status has sessions and tombstones, but so does each of
# its per-namespace counts).
smoke_test() {
  local expected_commit="$1" out compact commit name value
  out="$(icp_canister call "$CANISTER_ID" get_status '(record {})' --output candid ${candid_args[@]+"${candid_args[@]}"} </dev/null)" ||
    die "get_status failed"
  compact="$(tr -d '[:space:]' <<<"$out")"
  if [[ "$compact" != '(variant{Ok=record{'* ]]; then
    print_verbatim "$out"
    die "get_status did not answer Ok"
  fi
  commit="$(field_text git_commit "$compact")"
  status_line="version $(field_text version "$compact"), git_commit $commit"
  for name in epoch head cycle_balance stable_memory_bytes; do
    value="$(field_nat "$name" "$compact")"
    status_line+=", $name ${value:-?}"
  done
  if [[ -n "$expected_commit" && "$commit" != "$expected_commit" ]]; then
    die "get_status reports commit $commit, expected $expected_commit"
  fi
  echo "get_status: $status_line"
}

cmd_deploy() {
  [[ $# -ge 2 && $# -le 3 ]] || usage
  local wasm="$1" want commit="${3:-}" got before snapshots count created snapshot_id
  want="$(tr '[:upper:]' '[:lower:]' <<<"$2")"

  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "the expected digest is not a sha256: $(quoted "$2")"
  [[ -z "$commit" || "$commit" =~ ^[0-9a-f]{40}$ ]] || die "not a commit id: $(quoted "$commit")"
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
  record canister "$CANISTER_ID"
  record controller "$me"
  record module_before "$before"
  record module_to_install "$want"

  if [[ "$before" == none ]]; then
    die "$CANISTER_ID has no module: install it first, with its Init argument (see the runbook); this only upgrades"
  fi

  if [[ "$before" == "$want" ]]; then
    echo "module $want is already installed: no stop, snapshot or upgrade"
    if [[ "$(canister_status)" != Running ]]; then
      echo "the canister is not running; starting it"
      icp_canister start "$CANISTER_ID"
    fi
    smoke_test "$commit"
    summary "| Outcome | already installed; nothing upgraded |" \
      "| get_status | $status_line |" ""
    record outcome "already installed; nothing upgraded"
    record get_status "$status_line"
    return 0
  fi

  # Keep exactly one deploy snapshot: replace it, or take the first. More than
  # one means someone took one by hand (a DR snapshot, say), and which to
  # overwrite is not this script's call. Decided before the stop, which a
  # refusal then never costs: listing needs the canister in no particular
  # state, only taking the snapshot needs it stopped. (Should the listed one
  # vanish meanwhile, replacing it fails after the stop, and the canister is
  # started again as for any failure there.)
  # (JSON: icp's --quiet listing still prints the human-readable one too.)
  # Counted by the listing's length, not by the ids that look right: an id in
  # another form must not make two snapshots count as one, or none.
  listing="$(icp_canister snapshot list "$CANISTER_ID" --json)" || die "could not list the snapshots"
  count="$(jq -er '.snapshots | if type == "array" then length else error("no snapshots") end' \
    <<<"$listing")" || die "could not read the snapshot listing"
  snapshots="$(jq -r '.snapshots[].snapshot_id' <<<"$listing")"
  if [[ "$count" -gt 1 ]]; then
    icp_canister snapshot list "$CANISTER_ID" >&2 || true
    summary "| Outcome | refused before the stop: $count snapshots, where this deploy replaces one |" ""
    record outcome "refused before the stop: $count snapshots, where this deploy replaces one"
    die "$CANISTER_ID has $count snapshots; delete the ones no longer needed (icp canister snapshot delete) so that one is left for this deploy to replace"
  fi
  if [[ "$count" -eq 1 && ! "$snapshots" =~ ^[0-9a-f]+$ ]]; then
    summary "| Outcome | refused before the stop: a snapshot id this script does not recognize |" ""
    record outcome "refused before the stop: a snapshot id this script does not recognize"
    die "the snapshot of $CANISTER_ID has an id this script does not recognize (icp canister snapshot list shows it); nothing was changed"
  fi

  # From here on, a failure must not leave the canister stopped. Armed before
  # the stop itself: a stop that fails after the IC accepted it (a timeout, a
  # dropped connection) can leave the canister Stopping or Stopped, and a
  # start cancels either.
  # A cancelled or timed-out run gets INT, TERM or HUP: each exits with its
  # signal's status, so that the EXIT trap sees a failure and starts the
  # canister again (left to bash, the EXIT trap of a signalled script can see
  # the status of the last command that completed, 0).
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'restart_after_failure $?' EXIT
  icp_canister stop "$CANISTER_ID"

  if [[ "$count" -eq 0 ]]; then
    created="$(icp_canister snapshot create "$CANISTER_ID" --json)"
  else
    echo "replacing snapshot $snapshots"
    created="$(icp_canister snapshot create "$CANISTER_ID" --replace "$snapshots" --json)"
  fi
  snapshot_id="$(jq -r '.snapshot_id // empty' <<<"$created")"
  [[ "$snapshot_id" =~ ^[0-9a-f]+$ ]] || die "unexpected output from icp canister snapshot create: $created"
  echo "snapshot $snapshot_id taken"
  record snapshot_id "$snapshot_id"

  # stdin from /dev/null: should icp find anything to confirm (an interface
  # that is not compatible with the installed one, say), it refuses rather
  # than asks, and the deploy stops.
  icp_canister install "$CANISTER_ID" --mode upgrade --wasm "$wasm" --args "$UPGRADE_ARG" </dev/null
  icp_canister start "$CANISTER_ID"
  trap - EXIT HUP INT TERM

  read_info
  [[ "$installed" == "$want" ]] || die "the canister reports module $installed after the upgrade, expected $want"
  smoke_test "$commit"
  echo "upgraded $CANISTER_ID: $before -> $want"
  summary "| Snapshot (taken before the upgrade) | \`$snapshot_id\` |" \
    "| Module after | \`$installed\` |" \
    "| Outcome | upgraded and running |" \
    "| get_status | $status_line |" ""
  record module_after "$installed"
  record outcome "upgraded and running"
  record get_status "$status_line"
}

restart_after_failure() {
  local rc="$1"
  [[ "$rc" -ne 0 ]] || return 0
  echo "deploy-session-canister: failed once $CANISTER_ID was being stopped; starting it again on the module it now runs" >&2
  if icp_canister start "$CANISTER_ID"; then
    summary "| Outcome | **failed** (exit $rc); canister started again on the module it now runs |"
    record outcome "failed (exit $rc); canister started again on the module it now runs"
  else
    echo "deploy-session-canister: could not start $CANISTER_ID: start it by hand (icp canister start)" >&2
    summary "| Outcome | **failed** (exit $rc); the canister could **not** be started again |"
    record outcome "failed (exit $rc); the canister could not be started again"
  fi
}

cmd_admin() {
  [[ $# -ge 2 && $# -le 3 ]] || usage
  local method="$1" arg="$2" expect="${3:-}" out rc compact outcome
  case " $ADMIN_METHODS " in
    *" $method "*) ;;
    *) die "$(quoted "$method") is not one of: $ADMIN_METHODS" ;;
  esac
  [[ -n "${arg//[[:space:]]/}" ]] || die "the argument is empty; even admin_update_config takes one: (record {})"

  # The interface is the installed module's own candid:service, a section of
  # the module and so covered by its digest. A .did in SESSION_CANISTER_DID (in
  # the workflow, a release asset, which can be replaced after the release) must
  # be that same text: icp types the call with it, so a .did declaring a field
  # the module does not would pass the check below, and the canister would
  # drop the field.
  local did problems
  did="$(mktemp)"
  icp_canister metadata "$CANISTER_ID" candid:service </dev/null >"$did" ||
    die "cannot read the interface of $CANISTER_ID (candid:service)"
  # icp prints the section with a newline after it; $(<) drops trailing ones.
  if [[ -n "${SESSION_CANISTER_DID:-}" && "$(<"$SESSION_CANISTER_DID")" != "$(<"$did")" ]]; then
    print_verbatim "$(diff -u "$SESSION_CANISTER_DID" "$did" | head -n 40)" >&2 || true
    summary "### Admin call \`$method\`" "" \
      "| | |" "|---|---|" \
      "| Canister | \`$CANISTER_ID\` |" \
      "| Outcome | refused before the call: the given interface is not the installed module's |" ""
    record canister "$CANISTER_ID"
    record outcome "refused before the call: the given interface is not the installed module's"
    die "$SESSION_CANISTER_DID is not the interface of the module $CANISTER_ID runs (its candid:service), so nothing was called: name the release that is deployed"
  fi

  # Candid drops a record field its type does not declare, and an argument past
  # the method's parameters, and icp encodes the argument with the interface
  # before sending it, so a misspelled field (`authorised`), one nested in the
  # wrong record, or a second record would vanish unseen and the call succeed
  # without doing what it says. check-admin-argument.py walks the argument
  # against this method's parameter types and lists every label they do not
  # declare and every surplus value; one it cannot parse is refused too. Its
  # messages quote the argument, so they are printed as verbatim text.
  problems="$(python3 -I "$SCRIPT_DIR/check-admin-argument.py" "$did" "$method" "$arg" 2>&1)" || {
    summary "### Admin call \`$method\`" "" \
      "| | |" "|---|---|" \
      "| Canister | \`$CANISTER_ID\` |" \
      "| Outcome | refused before the call: the argument does not match the interface |" ""
    summary_block "Why:" "$problems"
    record canister "$CANISTER_ID"
    record outcome "refused before the call: the argument does not match the interface"
    record why "$problems"
    print_verbatim "$problems" >&2
    die "$method: the argument does not match the interface (above), so nothing was called"
  }

  read_info
  require_controller
  if [[ -n "$expect" ]]; then
    expect="$(tr '[:upper:]' '[:lower:]' <<<"$expect")"
    [[ "$installed" == "$expect" ]] ||
      die "$CANISTER_ID runs module $installed, not $(quoted "$expect"): name the release that is deployed"
  fi

  echo "calling $method on $CANISTER_ID (module $installed) as $me with:"
  print_verbatim "$arg"

  # Marked before the call: once icp has submitted it, the IC executes it
  # whatever becomes of this run (cancelled, timed out, its runner lost), so a
  # summary that ends here says the call may have taken effect. The runbook's
  # journal replay inspects such a run, as it does a failed call. GitHub reads
  # this step's summary only when the step ends, so a lost runner takes this
  # row with it; the argument in full is therefore recorded by the workflow,
  # in a step that ends before this one starts (the run's title may cut it
  # short), and is not repeated here.
  summary "### Admin call \`$method\`" "" \
    "| | |" "|---|---|" \
    "| Canister | \`$CANISTER_ID\` |" \
    "| Installed module | \`$installed\` |" \
    "| Controller acting | \`$me\` |" \
    "| Outcome | submitted; if no later outcome row follows, inspect |" ""
  record canister "$CANISTER_ID"
  record installed_module "$installed"
  record controller "$me"
  record outcome "submitted; if no later outcome row follows, inspect"

  # Typed with the interface checked above, never left to icp: without
  # --candid it fetches candid:service again, and if that fetch fails, icp
  # v1.9.0 encodes the argument with the types it infers from the text. A
  # mistyped value (`idle_timeout_secs = opt "604800"`) would then go out as
  # written, and the canister would decode it as an absent setting rather
  # than refuse it. Given SESSION_CANISTER_DID, $did holds the same text.
  # icp's own messages can quote the argument too: printed verbatim below.
  local err
  err="$(mktemp)"
  set +e
  out="$(icp_canister call "$CANISTER_ID" "$method" "$arg" --output candid --candid "$did" </dev/null 2>"$err")"
  rc=$?
  set -e
  [[ ! -s "$err" ]] || print_verbatim "$(<"$err")" >&2
  compact="$(tr -d '[:space:]' <<<"$out")"
  if [[ $rc -ne 0 ]]; then
    outcome="call failed (icp exit $rc; see the log)"
  elif [[ "$compact" == '(variant{Ok='* ]]; then
    outcome="Ok"
  elif [[ "$compact" == '(variant{Err='* ]]; then
    outcome="Err"
  else
    outcome="unrecognized reply"
  fi

  echo "result ($outcome):"
  print_verbatim "$out"

  summary "| | |" "|---|---|" "| Outcome | $outcome |" ""
  summary_block "Result:" "${out:-(none)}"
  record outcome "$outcome"
  record reply "$out"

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
