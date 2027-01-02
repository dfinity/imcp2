#!/usr/bin/env bash
#
# Tests for scripts/deploy-session-canister.sh, against a stub `icp`, and for
# the workflow step that records an admin call's argument before it is made.
#
# The script acts as the session canister's controller in
# deploy-session-canister.yml's apply job, and its failures are quiet and
# costly: an admin call sent with an argument that should have been refused,
# a deploy that stops the canister before refusing, a line of the operator's
# argument that GitHub obeys as a workflow command, or a record that leaves
# unclear whether a destructive call ran. Each case pins one of those down;
# several are fixes from the reviews of the pull request that added it.
#
# Offline and deterministic. The real script runs in a temporary directory
# with the environment the apply job gives it, and a stub `icp` first on
# PATH that logs every call and answers from canned files. So the cases
# assert which calls were made (no stop, no install, no admin call) as well
# as the exit status, the log and the step summary. CHECK_ADMIN_ARGUMENT
# puts another checker beside the script, to show that the suite fails when
# the checker fails open.
#
# Usage: deploy-session-canister.test.sh
# Exit:  0 all pass, 1 some failed.

# Single quotes keep the backticks of quoted messages literal.
# shellcheck disable=SC2016
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SCRIPT="$HERE/deploy-session-canister.sh"
CHECKER="${CHECK_ADMIN_ARGUMENT:-$HERE/check-admin-argument.py}"
DID="$ROOT/crates/imcp2-session-api/imcp2_session.did"
WORKFLOW="$ROOT/.github/workflows/deploy-session-canister.yml"
for f in "$SCRIPT" "$CHECKER" "$DID" "$WORKFLOW"; do
  [ -f "$f" ] || { echo "cannot find $f" >&2; exit 1; }
done
for tool in jq python3; do
  command -v "$tool" >/dev/null || { echo "these tests need $tool" >&2; exit 1; }
done

pass=0; fail=0; n=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

CID=uxrrr-q7777-77774-qaaaq-cai
ME=hpikg-6exdt-jn33w-ndty3-fc7jc-tl2lr-buih3-cs3y7-tftkp-sfp62-gqe
OTHER=2vxsx-fae
IDENTITY=session-canister-controller
OLD="$(printf '%064d' 0 | tr 0 a)"
ELSE="$(printf '%064d' 0 | tr 0 e)"
COMMIT="$(printf '%040d' 0 | tr 0 c)"
SNAP1=0000000000000000800000000110000a0101
SNAP2=0000000000000001800000000110000a0101
SUBMITTED='| Outcome | submitted; if no later outcome row follows, inspect |'

# --------------------------------------------------------------- the stub ---
# Logs each call to $STUB/calls, one line, each word %q-quoted (the
# arguments that matter verbatim go to files of their own), then answers from
# files in $STUB:
#   principal, controllers (a JSON array), module (a hash, or none),
#   state (Running or Stopped), snapshots (one id per line), did
#   (candid:service), reply.<method>, stderr.<method>, rc.<method>,
#   fail.<verb> (that call prints the file to stderr and exits 1), list.json
#   and create.json (raw answers), module.after (what install leaves),
#   term.install (install sends TERM to the script), kill.<method> (the call
#   kills the script, as a lost runner would; script.pid says which process).
# A call that names another canister, or one it does not know, fails loudly.
BIN="$tmp/bin"; mkdir -p "$BIN"
cat >"$BIN/icp" <<'STUB'
#!/usr/bin/env bash
set -u
s="$STUB"
{ printf '%q ' "$@"; echo; } >>"$s/calls"
words=()
while [ $# -gt 0 ]; do
  case "$1" in
    --identity|--root-key) shift 2 ;;
    *) words+=("$1"); shift ;;
  esac
done
set -- "${words[@]}"
refuse() { echo "stub icp: $*" >&2; exit 64; }
failing() { [ ! -e "$s/fail.$1" ] || { cat "$s/fail.$1" >&2; exit 1; }; }
target() { [ "$1" = "$CANISTER_ID" ] || refuse "called on $1, not $CANISTER_ID"; }
sha() {
  python3 -c 'import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}
case "$1 ${2:-}" in
  "identity principal") cat "$s/principal" ;;
  "canister status")
    target "$3"
    if [ "${4:-}" = --public ]; then
      failing status-public
      jq -n --argjson c "$(cat "$s/controllers")" --arg m "$(cat "$s/module")" \
        '{controllers: $c, module_hash: (if $m == "none" then null else "0x" + $m end)}'
    else
      failing status
      jq -n --arg st "$(cat "$s/state")" '{status: $st}'
    fi ;;
  "canister stop") target "$3"; failing stop; echo Stopped >"$s/state" ;;
  "canister start") target "$3"; failing start; echo Running >"$s/state" ;;
  "canister snapshot")
    target "$4"
    case "$3" in
      list)
        failing list
        if [ "${5:-}" = --json ]; then
          if [ -e "$s/list.json" ]; then
            cat "$s/list.json"
          else
            jq -Rn '{snapshots: [inputs | select(length > 0) | {snapshot_id: .}]}' <"$s/snapshots"
          fi
        else
          sed 's/^/snapshot /' "$s/snapshots"
        fi ;;
      create)
        failing create
        if [ "${5:-}" = --replace ]; then
          case "$6" in *$'\n'*) refuse "not a snapshot id: $6" ;; esac
          grep -qxF -- "$6" "$s/snapshots" || refuse "no snapshot $6 to replace"
        fi
        if [ -e "$s/create.json" ]; then cat "$s/create.json"
        else echo '{"snapshot_id": "00000000000000028000000001100000a0101"}'; fi ;;
      *) refuse "unexpected: $*" ;;
    esac ;;
  "canister install")
    target "$3"
    [ "$4 $5 $6" = "--mode upgrade --wasm" ] && [ "$8" = --args ] || refuse "unexpected: $*"
    printf '%s' "$9" >"$s/install.args"
    if [ -e "$s/term.install" ]; then kill -TERM "$(cat "$s/script.pid")"; fi
    failing install
    if [ -e "$s/module.after" ]; then
      cp "$s/module.after" "$s/module"
    else
      sha "$7" >"$s/module"
    fi ;;
  "canister metadata")
    target "$3"; [ "$4" = candid:service ] || refuse "unexpected: $*"
    failing metadata
    cat "$s/did"; echo ;;
  "canister call")
    target "$3"; method="$4"
    printf '%s' "$5" >"$s/arg.$method"
    # What the step summary held when the call went out.
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -e "$GITHUB_STEP_SUMMARY" ]; then
      cp "$GITHUB_STEP_SUMMARY" "$s/summary-at-call.$method"
    else
      : >"$s/summary-at-call.$method"
    fi
    # The interface the call is typed with, as it stood when the call went out.
    prev=""
    for a in "$@"; do [ "$prev" != --candid ] || cp "$a" "$s/candid.$method"; prev="$a"; done
    if [ -e "$s/kill.$method" ]; then kill -KILL "$(cat "$s/script.pid")"; fi
    [ ! -e "$s/stderr.$method" ] || cat "$s/stderr.$method" >&2
    [ ! -e "$s/reply.$method" ] || cat "$s/reply.$method"
    exit "$(cat "$s/rc.$method" 2>/dev/null || echo 0)" ;;
  *) refuse "unexpected: $*" ;;
esac
STUB
chmod +x "$BIN/icp"

# Which lines of a log GitHub Actions would run as workflow commands: `::name`
# at the start of a line once leading white space is trimmed, and the legacy
# `##[name]` anywhere in one, unless `::stop-commands::<token>` has switched
# them off until `::<token>::`. Lines end at \n, \r\n or a lone \r, as the
# runner reads them.
cat >"$tmp/commands.py" <<'EOF'
import re, sys
text = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
stop = None
for line in re.split(r"\r\n|\r|\n", text):
    s = line.lstrip()
    if stop is not None:
        if s == "::%s::" % stop:
            stop = None
        continue
    if s.startswith("::"):
        name, sep, value = s[2:].partition("::")
        if name == "stop-commands" and sep and value:
            stop = value
            continue
        print(line)
    elif "##[" in line:
        print(line)
EOF

# The step summary as Markdown reads it. `outcomes`: the Outcome rows outside
# code blocks; `block <label>`: the text of the fenced block after <label>.
# A closing fence is a line of at least as many backticks as the opening one.
cat >"$tmp/summary.py" <<'EOF'
import re, sys
lines = open(sys.argv[2], encoding="utf-8", errors="replace").read().split("\n")
parts, i = [], 0
while i < len(lines):
    m = re.match(r"^ {0,3}(`{3,})[^`]*$", lines[i])
    if m:
        closing = re.compile(r"^ {0,3}`{%d,}[ \t]*$" % len(m.group(1)))
        j = i + 1
        while j < len(lines) and not closing.match(lines[j]):
            j += 1
        parts.append(("block", "\n".join(lines[i + 1:j])))
        i = j + 1
    else:
        parts.append(("line", lines[i]))
        i += 1
if sys.argv[1] == "outcomes":
    for kind, text in parts:
        if kind == "line" and text.startswith("| Outcome |"):
            print(text)
elif sys.argv[1] == "block":
    for k, (kind, text) in enumerate(parts):
        if kind == "line" and text == sys.argv[3]:
            rest = [p for p in parts[k + 1:] if p != ("line", "")]
            if rest and rest[0][0] == "block":
                sys.stdout.write(rest[0][1])
                sys.exit(0)
    sys.exit(1)
EOF

# A sandbox holds the script under test beside a checker (by default the real
# one), as scripts/ holds them in the repository.
mk_sandbox() {  # mk_sandbox <name> <checker>
  local dir="$tmp/sandbox-$1"
  mkdir -p "$dir"
  cp "$SCRIPT" "$dir/deploy-session-canister.sh"
  cp "$2" "$dir/check-admin-argument.py"
  printf '%s' "$dir"
}
SANDBOX="$(mk_sandbox real "$CHECKER")"

# ---------------------------------------------------------------- a case ---
# begin <name>: a fresh case. The stub holds a running canister that this
# identity controls, on module OLD with one deploy snapshot, whose
# candid:service is the release's .did; RUNNER_TEMP holds the verified files
# as the workflow downloads them. Tweak the files before `run`.
begin() {
  name="$1"; why=""; n=$((n + 1))
  case_dir="$tmp/case$n"; S="$case_dir/stub"; RT="$case_dir/runner-temp"
  mkdir -p "$S" "$RT/session-canister"
  : >"$S/calls"
  printf '%s\n' "$ME" >"$S/principal"
  printf '["%s", "%s"]' "$OTHER" "$ME" >"$S/controllers"
  echo "$OLD" >"$S/module"
  echo Running >"$S/state"
  echo "$SNAP1" >"$S/snapshots"
  cp "$DID" "$S/did"
  cp "$DID" "$RT/session-canister/imcp2_session.did"
  WASM="$RT/session-canister/imcp2-session-canister.wasm.gz"
  printf 'module for case %s\n' "$n" >"$WASM"
  WANT="$(python3 -c 'import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$WASM")"
  status_reply "$COMMIT" >"$S/reply.get_status"
  echo '(variant { Ok = record { purge_batch = 2_000 : nat32 } })' >"$S/reply.admin_update_config"
  echo '(variant { Ok = record { purged = 0 : nat64; done = false } })' \
    >"$S/reply.admin_purge_sessions"
  SUMMARY="$case_dir/summary.md"
  RECORD="$case_dir/record.jsonl"
  sandbox="$SANDBOX"; cid="$CID"; release_did="$RT/session-canister/imcp2_session.did"
  extra_env=()
}

status_reply() {  # status_reply <git commit>: get_status's answer, as icp prints it
  cat <<EOF
(
  variant {
    Ok = record {
      version = "0.1.0";
      git_commit = "$1";
      epoch = 3 : nat64;
      head = 1_765_000_000_000_000_000 : nat64;
      cycle_balance = 4_000_000_000_000 : nat;
      stable_memory_bytes = 65_536 : nat64;
    }
  },
)
EOF
}

# run <mode> <args…>: the script as the apply job runs it (same environment
# names, RUNNER_TEMP paths and GITHUB_ACTIONS), from a clean environment.
# Its exit status in $rc, stdout and stderr together in $case_dir/log. The
# script's pid goes to $S/script.pid (the shell records its own, then becomes
# the script), for the stub to signal it; bash's notice of a killed child is
# kept out of this suite's output.
run() {
  { ( cd "$case_dir" && env -i PATH="$BIN:$PATH" TMPDIR="$case_dir" HOME="$case_dir" \
      STUB="$S" CANISTER_ID="$cid" ICP_IDENTITY="$IDENTITY" ICP_NETWORK=ic \
      ICP_TELEMETRY_DISABLED=1 ICP_HOME="$RT/icp-home" RUNNER_TEMP="$RT" \
      SESSION_CANISTER_DID="$release_did" GITHUB_ACTIONS=true GITHUB_STEP_SUMMARY="$SUMMARY" \
      SESSION_CANISTER_RECORD="$RECORD" \
      ${extra_env[@]+"${extra_env[@]}"} \
      bash -c 'echo "$$" >"$STUB/script.pid"; exec bash "$@"' run \
      "$sandbox/deploy-session-canister.sh" "$@" ) >"$case_dir/log" 2>&1; } 2>/dev/null
  rc=$?
}

miss() { why="${why:+$why; }$*"; }

end() {
  if [ -z "$why" ]; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: %s\n' "$name" "$why"
    # The log holds hostile lines on purpose: shown escaped, one per line,
    # so they cannot act on this suite's own CI log either.
    while IFS= read -r line; do printf '        log   %q\n' "$line"; done <"$case_dir/log"
    while IFS= read -r line; do printf '        call  %q\n' "$line"; done <"$S/calls"
  fi
}

# ------------------------------------------------------------ assertions ---
want_rc() { [ "$rc" = "$1" ] || miss "exit $rc, want $1"; }
want_failure() { [ "$rc" != 0 ] || miss "exit 0, want a failure"; }
called() { grep -qE -- "$1" "$S/calls" || miss "no call /$1/"; }
not_called() {
  local hit
  hit="$(grep -E -- "$1" "$S/calls" | head -n 1)"
  [ -z "$hit" ] || miss "unexpected call: $hit"
}
times_called() {  # times_called <n> <regex>
  local k
  k="$(grep -cE -- "$2" "$S/calls")"
  [ "$k" = "$1" ] || miss "$k calls /$2/, want $1"
}
# Only calls that match: what the record may have read before refusing.
only_called() {
  local other
  other="$(grep -vE -- "$1" "$S/calls" | head -n 1)"
  [ -z "$other" ] || miss "unexpected call: $other"
}
no_icp_calls() { [ ! -s "$S/calls" ] || miss "icp was called: $(head -n 1 "$S/calls")"; }
# Nothing that changes the canister: what a refusal must leave undone.
MUTATING='^canister (stop|start|install|snapshot (create|delete|load|restore)) '
MUTATING+='|^canister call [^ ]+ admin_'
no_mutation() { not_called "$MUTATING"; }
# The calls, in this order (each after the one before; others may come between).
in_order() {
  local at=0 pat line
  for pat in "$@"; do
    line="$(awk -v from="$at" -v re="$pat" 'NR > from && $0 ~ re { print NR; exit }' "$S/calls")"
    if [ -z "$line" ]; then miss "no call /$pat/ after call $at"; return; fi
    at="$line"
  done
}
logged() { grep -qF -- "$1" "$case_dir/log" || miss "the log lacks $(printf '%q' "$1")"; }
summary_has() {
  grep -qF -- "$1" "$SUMMARY" 2>/dev/null || miss "the summary lacks $(printf '%q' "$1")"
}
summary_lacks() {
  ! grep -qF -- "$1" "$SUMMARY" 2>/dev/null || miss "the summary has $(printf '%q' "$1")"
}
# The Outcome rows of the record, outside code blocks, in order. The
# machine-readable copy (SESSION_CANISTER_RECORD, which the journal job reads)
# must hold the same outcomes, in the same order, without the Markdown.
outcomes_are() {
  local got want rec
  got="$(python3 "$tmp/summary.py" outcomes "$SUMMARY" 2>/dev/null)"
  want="$(printf '%s\n' "$@")"
  [ "$got" = "$want" ] || miss "Outcome rows $(printf '%q' "$got"), want $(printf '%q' "$want")"
  rec="$(jq -r 'select(has("outcome")) | .outcome' "$RECORD" 2>/dev/null)"
  want="$( (($# == 0)) || printf '%s\n' "$@" | sed -E 's/^\| Outcome \| //; s/ \|$//; s/\*\*//g')"
  [ "$rec" = "$want" ] || miss "recorded outcomes $(printf '%q' "$rec"), want $(printf '%q' "$want")"
}
# One value of the machine-readable record: record_is <key> <value> (the last).
record_is() {
  local got
  got="$(jq -r --arg k "$1" 'select(has($k)) | .[$k]' "$RECORD" 2>/dev/null | tail -n 1)"
  [ "$got" = "$2" ] || miss "recorded $1 $(printf '%q' "$got"), want $(printf '%q' "$2")"
}
no_workflow_commands() {
  local cmds
  cmds="$(python3 "$tmp/commands.py" "$case_dir/log")"
  [ -z "$cmds" ] || miss "GitHub would obey: $(printf '%q' "$cmds")"
}

echo "deploy-session-canister.sh"

# ================================================================= deploy ===
echo
echo "deploy upgrades in the documented order:"

begin "first deploy: snapshots listed before the stop, then stop, snapshot, upgrade, start, checks"
: >"$S/snapshots"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 0
in_order '^canister status .* --public' '^identity principal' '^canister snapshot list .* --json' \
  '^canister stop ' '^canister snapshot create ' '^canister install ' '^canister start ' \
  '^canister status .* --public' '^canister call .* get_status '
not_called '--replace'
[ "$(cat "$S/install.args" 2>/dev/null)" = '(variant { Upgrade = null })' ] ||
  miss "install --args was $(printf '%q' "$(cat "$S/install.args" 2>/dev/null)")"
outcomes_are '| Outcome | upgraded and running |'
summary_has "| Module after | \`$WANT\` |"
record_is module_before "$OLD"
record_is module_after "$WANT"
record_is snapshot_id 00000000000000028000000001100000a0101
record_is canister "$CID"
end

begin "a later deploy replaces the one deploy snapshot"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 0
called "^canister snapshot create $CID --replace $SNAP1 --json"
in_order '^canister stop ' '^canister snapshot create ' '^canister install '
end

begin "every call acts as the given identity, with the given root key"
extra_env=(ICP_ROOT_KEY=fetch)
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 0
bare="$(grep -vE -- '--identity '"$IDENTITY"'( |$)' "$S/calls" | head -n 1)"
[ -z "$bare" ] || miss "a call without --identity $IDENTITY: $bare"
bare="$(grep -E '^canister ' "$S/calls" | grep -vE -- '--root-key fetch( |$)' | head -n 1)"
[ -z "$bare" ] || miss "a canister call without --root-key: $bare"
end

echo
echo "deploy refuses before the stop:"

# aa8b782: the snapshots were listed after the stop, so this refusal cost a
# stop and a start.
begin "two snapshots (which to replace is not the script's call) (aa8b782)"
printf '%s\n' "$SNAP1" "$SNAP2" >"$S/snapshots"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
called '^canister snapshot list '
no_mutation
outcomes_are '| Outcome | refused before the stop: 2 snapshots, where this deploy replaces one |'
logged "has 2 snapshots"
end

begin "a snapshot listing that cannot be read"
echo "network unreachable" >"$S/fail.list"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
logged "could not list the snapshots"
end

begin "a snapshot listing without its snapshots field"
echo '{}' >"$S/list.json"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
end

begin "a module whose digest is not the expected one: before any icp call"
run deploy "$WASM" "$ELSE" "$COMMIT"
want_rc 1
no_icp_calls
logged "has sha256 $WANT, expected $ELSE"
end

begin "an expected digest that is not a sha256, quoted onto one line"
run deploy "$WASM" $'abc\n::error::injected-digest' "$COMMIT"
want_rc 1
no_icp_calls
no_workflow_commands
end

begin "a commit that is not a commit id, quoted onto one line"
run deploy "$WASM" "$WANT" $'deadbeef\n::error::injected-commit'
want_rc 1
no_icp_calls
no_workflow_commands
end

begin "a CANISTER_ID that is not a canister id, quoted onto one line"
cid=$'aaaaa-aa\n::error::injected-canister-id'
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_icp_calls
no_workflow_commands
end

begin "an identity that does not control the canister"
printf '["%s"]' "$OTHER" >"$S/controllers"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
not_called '^canister snapshot '
logged "does not control $CID"
end

begin "an empty canister: the first install is the runbook's"
echo none >"$S/module"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
not_called '^canister snapshot '
logged "has no module"
end

echo
echo "deploy leaves an installed module alone:"

begin "already installed and running: no stop, snapshot, upgrade or start"
echo "$WANT" >"$S/module"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 0
no_mutation
not_called '^canister snapshot '
called '^canister call .* get_status '
times_called 1 '^canister call '
outcomes_are '| Outcome | already installed; nothing upgraded |'
end

begin "already installed but stopped: started, nothing else"
echo "$WANT" >"$S/module"
echo Stopped >"$S/state"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 0
times_called 1 '^canister start '
not_called '^canister (stop|install|snapshot) '
end

echo
echo "deploy never leaves the canister stopped after it stopped it:"

begin "a failed upgrade starts the canister again on the module it runs"
echo "upgrade rejected" >"$S/fail.install"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
in_order '^canister stop ' '^canister snapshot create ' '^canister install ' '^canister start '
[ "$(cat "$S/state")" = Running ] || miss "left $(cat "$S/state")"
outcomes_are '| Outcome | **failed** (exit 1); canister started again on the module it now runs |'
end

begin "a failed stop (perhaps accepted all the same) starts it again"
echo "timed out" >"$S/fail.stop"
run deploy "$WASM" "$WANT" "$COMMIT"
want_failure
called '^canister start '
not_called '^canister (install|snapshot create) '
end

begin "an unreadable snapshot id starts it again"
echo 'not json' >"$S/create.json"
run deploy "$WASM" "$WANT" "$COMMIT"
want_failure
in_order '^canister stop ' '^canister snapshot create ' '^canister start '
not_called '^canister install '
end

# 20469f3: a signalled script's EXIT trap saw the status of the last command
# that completed, 0, and left the canister stopped.
begin "a run cancelled during the upgrade (TERM) exits 143 and starts it again (20469f3)"
: >"$S/term.install"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 143
in_order '^canister install ' '^canister start '
outcomes_are '| Outcome | **failed** (exit 143); canister started again on the module it now runs |'
end

begin "a start that fails too says so, and to start it by hand"
echo "upgrade rejected" >"$S/fail.install"
echo "start rejected" >"$S/fail.start"
run deploy "$WASM" "$WANT" "$COMMIT"
want_failure
outcomes_are '| Outcome | **failed** (exit 1); the canister could **not** be started again |'
logged "start it by hand"
end

echo
echo "deploy checks what it installed:"

begin "the canister reports another module after the upgrade"
echo "$ELSE" >"$S/module.after"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
logged "reports module $ELSE after the upgrade, expected $WANT"
times_called 1 '^canister start '
not_called '^canister call '
end

begin "get_status reports another commit"
status_reply "$(printf '%040d' 0 | tr 0 d)" >"$S/reply.get_status"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
logged "expected $COMMIT"
end

begin "a get_status that is not Ok is printed, not obeyed"
printf '%s\n' '(variant { Err = record { err_code = 1 : nat64; err_str = "x" } })' \
  '::error::injected-by-get-status' >"$S/reply.get_status"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
logged '::error::injected-by-get-status'
no_workflow_commands
end

# The snapshots are counted by the listing's length, not by the ids that look
# right: an id in another form (upper-case hex, a null) must not make two
# snapshots count as one, which would stop the canister and then fail to
# replace a two-line "snapshot", or as none, which would take a third.
begin "two snapshots, one id not in lower-case hex: refused before the stop"
printf '%s\n' "$SNAP1" "ABCDEF0123" >"$S/snapshots"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
end

begin "one snapshot whose id is not lower-case hex: refused before the stop"
printf '%s\n' "ABCDEF0123" >"$S/snapshots"
run deploy "$WASM" "$WANT" "$COMMIT"
want_rc 1
no_mutation
end

# ================================================================== admin ===
echo
echo "admin: the record marks the call submitted before it goes out:"

begin "a documented argument: checked, submitted, called, and its outcome recorded after"
arg='(record { idle_timeout_secs = opt 604800 })'
run admin admin_update_config "$arg" "$OLD"
want_rc 0
in_order '^canister metadata .* candid:service' '^canister status .* --public' \
  '^identity principal' '^canister call .* admin_update_config '
times_called 1 '^canister call '
[ "$(cat "$S/arg.admin_update_config" 2>/dev/null)" = "$arg" ] || miss "icp got another argument"
[ "$(cat "$S/candid.admin_update_config" 2>/dev/null)" = "$(cat "$release_did")" ] ||
  miss "the call was not typed with the release's interface"
at_call="$S/summary-at-call.admin_update_config"
grep -qF -- "$SUBMITTED" "$at_call" 2>/dev/null ||
  miss "the summary did not mark the call submitted before it went out"
! grep -qF -- '| Outcome | Ok |' "$at_call" 2>/dev/null ||
  miss "an outcome was recorded before the call"
outcomes_are "$SUBMITTED" '| Outcome | Ok |'
summary_has "| Installed module | \`$OLD\` |"
summary_has "| Controller acting | \`$ME\` |"
end

# Without --candid, icp would fetch the interface a second time, and fall back
# to the types it infers from the text if that fetch failed, sending a mistyped
# setting the canister would read as absent.
begin "without a release .did, the call is typed with the candid:service it checked"
release_did=""
arg='(record { idle_timeout_secs = opt 604800 })'
run admin admin_update_config "$arg" "$OLD"
want_rc 0
times_called 1 '^canister call .* --candid '
[ "$(cat "$S/candid.admin_update_config" 2>/dev/null)" = "$(cat "$S/did")" ] ||
  miss "the call was not typed with the canister's candid:service"
end

begin "the documented purge, on several lines, reaches icp byte for byte"
arg="(record { namespace = variant { Any };
                kid = variant { Is = 1 : nat8 };
                opened_by = variant { Any };
                created_from = variant { Any };
                created_to = variant { Any } })"
run admin admin_purge_sessions "$arg" "$OLD"
want_rc 0
[ "$(cat "$S/arg.admin_purge_sessions" 2>/dev/null)" = "$arg" ] || miss "icp got another argument"
outcomes_are "$SUBMITTED" '| Outcome | Ok |'
end

begin "a run killed during the call keeps the submitted row and no outcome"
: >"$S/kill.admin_purge_sessions"
run admin admin_purge_sessions "(record { namespace = variant { Any }; kid = variant { Any };
  opened_by = variant { Any }; created_from = variant { Any };
  created_to = variant { Any } })" "$OLD"
want_failure
called '^canister call .* admin_purge_sessions '
outcomes_are "$SUBMITTED"
end

begin "a typed Err fails the run, recorded after the submitted row"
printf '%s\n' \
  '(variant { Err = record { err_code = 2 : nat64; err_str = "idle_timeout_secs: too small" } })' \
  >"$S/reply.admin_update_config"
run admin admin_update_config '(record { idle_timeout_secs = opt 1 })' "$OLD"
want_rc 1
outcomes_are "$SUBMITTED" '| Outcome | Err |'
record_is reply '(variant { Err = record { err_code = 2 : nat64; err_str = "idle_timeout_secs: too small" } })'
end

begin "a journal record that cannot be written is a warning: the call's outcome stands"
RECORD="$case_dir/no-such-dir/record.jsonl"
run admin admin_update_config '(record {})' "$OLD"
want_rc 0
summary_has '| Outcome | Ok |'
logged 'could not add outcome to the journal record'
end

begin "a reply longer than one process argument can be is recorded whole"
python3 -c 'print("(variant { Ok = record { note = \"" + "x" * 200000 + "\" } })")' >"$S/reply.admin_update_config"
run admin admin_update_config '(record {})' "$OLD"
want_rc 0
outcomes_are "$SUBMITTED" '| Outcome | Ok |'
[ "$(jq -r 'select(has("reply")) | .reply' "$RECORD" 2>/dev/null)" = "$(cat "$S/reply.admin_update_config")" ] ||
  miss "the recorded reply is not the reply"
end

begin "icp failing: recorded as a failed call, its stderr printed and not obeyed"
echo 3 >"$S/rc.admin_update_config"
: >"$S/reply.admin_update_config"
printf '%s\n' 'Error: the replica returned an error' '::error::injected-by-icp' \
  '   ::warning::indented-by-icp' >"$S/stderr.admin_update_config"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
outcomes_are "$SUBMITTED" '| Outcome | call failed (icp exit 3; see the log) |'
logged '::error::injected-by-icp'
no_workflow_commands
end

begin "an unrecognized reply fails the run"
echo 'something else' >"$S/reply.admin_update_config"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
outcomes_are "$SUBMITTED" '| Outcome | unrecognized reply |'
end

begin "the expected digest may be in upper case"
run admin admin_update_config '(record {})' "$(printf '%s' "$OLD" | tr a-f A-F)"
want_rc 0
end

echo
echo "admin refuses a bad argument before any call that changes the canister:"

begin "a misspelled field (checker exit 1): only candid:service read"
run admin admin_update_config '(record { authorised = opt vec { principal "aaaaa-aa" } })' "$OLD"
want_rc 1
only_called '^canister metadata .* candid:service'
summary_lacks "$SUBMITTED"
summary_has '| Outcome | refused before the call: the argument does not match the interface |'
logged 'declares no field `authorised`'
end

begin "a misspelled field beside all five purge-filter fields"
run admin admin_purge_sessions "(record { namespace = variant { Any };
  kid = variant { Is = 1 : nat8 }; opened_by = variant { Any }; created_from = variant { Any };
  created_to = variant { Any }; opend_by = variant { Is = principal \"aaaaa-aa\" } })" "$OLD"
want_rc 1
no_mutation
summary_lacks "$SUBMITTED"
end

begin "a surplus value"
run admin admin_retire_kid '(record { kid = 1 : nat8 }, record { kid = 2 : nat8 })' "$OLD"
want_rc 1
no_mutation
end

begin "a field behind a nested comment (64f13a3)"
run admin admin_update_config $'(record { /* /* */ // */ authorised = opt vec {}\n})' "$OLD"
want_rc 1
no_mutation
end

begin "an argument the checker cannot read (checker exit 2)"
run admin admin_update_config '(record { idle_timeout_secs = opt' "$OLD"
want_rc 1
no_mutation
summary_has '| Outcome | refused before the call: the argument does not match the interface |'
logged 'cannot check the argument'
end

begin "a candid:service the checker cannot read (checker exit 2)"
echo 'not an interface' >"$S/did"
release_did=""
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
logged 'cannot check the argument'
end

begin "a canister without candid:service"
: >"$S/did"
release_did=""
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
end

begin "candid:service that cannot be read at all"
echo "no such canister" >"$S/fail.metadata"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
logged "cannot read the interface of $CID"
end

begin "a method that is not an admin method, quoted onto one line: before any icp call"
run admin $'admin_update_config\n::error::injected-method' '(record {})' "$OLD"
want_rc 1
no_icp_calls
no_workflow_commands
end

begin "an empty argument: before any icp call"
run admin admin_update_config $' \n\t' "$OLD"
want_rc 1
no_icp_calls
end

echo
echo "admin refuses a call to an interface it cannot vouch for:"

# e2d552a: the release's .did, which types the call, can be replaced after the
# release; a field it declares and the module does not passes the check and
# is dropped by the canister.
begin "a release .did that is not the module's candid:service (e2d552a)"
{ cat "$DID"; echo 'type Extra = record { authorised : opt vec principal };'; } >"$release_did"
run admin admin_update_config '(record { idle_timeout_secs = opt 604800 })' "$OLD"
want_rc 1
no_mutation
summary_has \
  "| Outcome | refused before the call: the given interface is not the installed module's |"
summary_lacks "$SUBMITTED"
end

begin "the interface diff is printed, a line of it cannot act as a command"
printf '%s\n' '::error::injected-by-did' 'service : { a : () -> () }' >"$S/did"
printf '%s\n' '::error::injected-by-did' 'service : { b : () -> () }' >"$release_did"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
logged '::error::injected-by-did'
no_workflow_commands
end

begin "a canister running another module than the expected one"
run admin admin_update_config '(record {})' "$ELSE"
want_rc 1
no_mutation
summary_lacks "$SUBMITTED"
logged "runs module $OLD, not $ELSE"
end

begin "an identity that does not control the canister"
printf '["%s"]' "$OTHER" >"$S/controllers"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
summary_lacks "$SUBMITTED"
end

echo
echo "admin: text from the argument or the checker cannot become a workflow command:"

# aa8b782. A Candid comment can hold any line, so a checked argument can.
begin "argument lines reading as commands, inside a comment, are printed and not obeyed"
arg=$'(record { idle_timeout_secs = opt 604800 /*\n::error::injected-by-argument\n'
arg+=$'  ::warning::indented\n##[error]legacy-form\nthen\r::error::after-a-carriage-return\n*/ })'
run admin admin_update_config "$arg" "$OLD"
want_rc 0
[ "$(cat "$S/arg.admin_update_config" 2>/dev/null)" = "$arg" ] || miss "icp got another argument"
logged '::error::injected-by-argument'
no_workflow_commands
end

begin "a refused argument's lines are not obeyed either"
run admin admin_update_config \
  $'(record { authorised = opt vec {} /*\n::error::injected-by-argument\n*/ })' "$OLD"
want_rc 1
no_mutation
no_workflow_commands
end

# The checker escapes what it quotes, but the script must not rely on that:
# a checker that prints such lines as they are is held to the same rule.
begin "the checker's messages are printed verbatim, whatever they hold"
noisy="$tmp/noisy-checker.py"
cat >"$noisy" <<'EOF'
import sys
print("::error::injected-by-checker")
print("   ::warning::indented-by-checker")
print("##[error]legacy-by-checker")
sys.stdout.write("x\r::error::after-a-carriage-return\n")
sys.exit(1)
EOF
sandbox="$(mk_sandbox noisy "$noisy")"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
logged '::error::injected-by-checker'
no_workflow_commands
end

begin "any non-zero status from the checker refuses the call (3, a crash)"
crash="$tmp/crashing-checker.py"
printf 'raise SystemExit(3)\n' >"$crash"
sandbox="$(mk_sandbox crash "$crash")"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
no_mutation
end

echo
echo "admin: the record's code blocks hold, whatever their text holds:"

begin "a refusal records why: the checker's own words, whole, in the Why block"
arg='(record { "x`````" = opt vec {} }, null)'
run admin admin_update_config "$arg" "$OLD"
want_rc 1
why_block="$(python3 "$tmp/summary.py" block "$SUMMARY" 'Why:')" || miss "no Why block"
expected="$(python3 -I "$CHECKER" "$S/did" admin_update_config "$arg" 2>&1)"
[ "$why_block" = "$expected" ] || miss "the Why block is $(printf '%q' "$why_block")"
outcomes_are '| Outcome | refused before the call: the argument does not match the interface |'
end

# 56de6e0: four backticks fenced the blocks, so a run of them in the text
# ended the block early, and what followed rendered as rows of the record.
# The real checker starts every line with words; a checker that does not
# stands in for any text that holds a line of backticks.
begin "checker output holding fences and a fake row stays inside the Why block (56de6e0)"
fenced="$tmp/fenced-checker.py"
cat >"$fenced" <<'EOF'
import sys
print("argument 1 (ConfigPatch) declares no field `x`")
print("``````")
print("| Outcome | Ok |")
print("``````")
sys.exit(1)
EOF
sandbox="$(mk_sandbox fenced "$fenced")"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
outcomes_are '| Outcome | refused before the call: the argument does not match the interface |'
why_block="$(python3 "$tmp/summary.py" block "$SUMMARY" 'Why:')" || miss "no Why block"
[ "$why_block" = "$(python3 "$fenced")" ] || miss "the Why block is $(printf '%q' "$why_block")"
end

begin "a reply holding fences and a fake row stays inside the Result block (56de6e0)"
printf '%s\n' '(variant { Err = record { err_str = "x" } })' '``````' '| Outcome | Ok |' '``````' \
  >"$S/reply.admin_update_config"
run admin admin_update_config '(record {})' "$OLD"
want_rc 1
outcomes_are "$SUBMITTED" '| Outcome | Err |'
result="$(python3 "$tmp/summary.py" block "$SUMMARY" 'Result:')" || miss "no Result block"
[ "$result" = "$(cat "$S/reply.admin_update_config")" ] ||
  miss "the Result block is $(printf '%q' "$result")"
end

# ====================================================== the request record ===
# The apply job's "Record the request" step writes the admin journal's copy
# of the whole argument, in a step that ends before the call's (GitHub keeps
# a step's summary only once it ends). Its body is taken from the workflow
# and run as Actions runs it, with a stub `gh` for the approvals lookup.
echo
echo "deploy-session-canister.yml, \"Record the request\" (the step body, under bash -e):"
STEP="$tmp/record-the-request.sh"
awk '
  /^      - name: Record the request[[:space:]]*$/ { found = 1; next }
  found && !inrun && /^      - name:/ { exit }
  found && !inrun && /^        run: \|[[:space:]]*$/ { inrun = 1; next }
  inrun {
    if ($0 ~ /^[[:space:]]*$/) { print ""; next }
    if ($0 !~ /^          /) { exit }
    print substr($0, 11)
  }' "$WORKFLOW" >"$STEP"
cat >"$BIN/gh" <<'STUB'
#!/usr/bin/env bash
# Stands in for `gh api …/approvals --jq …`: one approver, offline.
echo '[{"user": "approver", "state": "approved"}]'
STUB
chmod +x "$BIN/gh"

record_request() {  # record_request <name> <argument>: runs the step, summary in $SUMMARY
  begin "$1"
  ( cd "$case_dir" && env -i PATH="$BIN:$PATH" HOME="$case_dir" GH_TOKEN=unused \
      TARGET=staging MODE=admin CANISTER_ID="$CID" METHOD=admin_purge_sessions \
      ARGUMENT="$2" TAG=v1.2.3 COMMIT="$COMMIT" SHA256="$OLD" REQUESTER=operator \
      GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 GITHUB_REF_NAME=main \
      GITHUB_SERVER_URL=https://github.com GITHUB_STEP_SUMMARY="$SUMMARY" \
      JOURNAL_DIR="$case_dir/journal" \
      bash -e "$STEP" ) >"$case_dir/log" 2>&1
  rc=$?
}

if [ -s "$STEP" ] && grep -q 'Argument:' "$STEP"; then
  pass=$((pass + 1))
  printf '  ok    extracted the step body (%s lines)\n' "$(wc -l <"$STEP" | tr -d ' ')"

  arg="(record { namespace = variant { Any }; kid = variant { Any }; opened_by = variant { Any };
  created_from = variant { Any }; created_to = variant { Any } })"
  record_request "the whole argument, on several lines, in the journal's Argument block" "$arg"
  want_rc 0
  summary_has '## Admin journal entry: `admin_purge_sessions` on staging'
  summary_has '| Approved by | approver (approved) |'
  block="$(python3 "$tmp/summary.py" block "$SUMMARY" 'Argument:')" || miss "no Argument block"
  [ "$block" = "$arg" ] || miss "the Argument block is $(printf '%q' "$block")"
  # The journal job's copy: the whole argument, byte for byte, and the rest.
  req="$case_dir/journal/request.json"
  [ "$(jq -j .argument "$req" 2>/dev/null)" = "$arg" ] ||
    miss "request.json's argument is $(jq .argument "$req" 2>&1)"
  [ "$(jq -c '[.target, .mode, .method, .canister_id, .tag, .requester, .approvals, .run_attempt]' "$req" 2>/dev/null)" = \
    "[\"staging\",\"admin\",\"admin_purge_sessions\",\"$CID\",\"v1.2.3\",\"operator\",[{\"user\":\"approver\",\"state\":\"approved\"}],\"1\"]" ] ||
    miss "request.json is $(cat "$req" 2>&1)"
  started="$(jq -r .started_at "$req" 2>/dev/null)"
  summary_has "| Started (UTC) | $started |"
  end

  # The approvals cannot be read (the API fails): null in the record, so
  # that the journal reads them itself, and said so in the summary.
  cp "$BIN/gh" "$tmp/gh-ok"
  printf '#!/usr/bin/env bash\necho "HTTP 502: Bad Gateway" >&2\nexit 1\n' >"$BIN/gh"
  record_request "approvals that cannot be read are null in the record, not an empty list" "(record {})"
  want_rc 0
  summary_has '| Approved by | (could not be read) |'
  [ "$(jq -c .approvals "$case_dir/journal/request.json" 2>/dev/null)" = null ] ||
    miss "request.json's approvals are $(jq -c .approvals "$case_dir/journal/request.json" 2>&1)"
  end
  cp "$tmp/gh-ok" "$BIN/gh"

  arg=$'(record { idle_timeout_secs = opt 604800 /*\n``````\n| Outcome | Ok |\n``````\n*/ })'
  record_request "an argument holding fences and a fake row stays inside its block" "$arg"
  want_rc 0
  outcomes_are
  block="$(python3 "$tmp/summary.py" block "$SUMMARY" 'Argument:')" || miss "no Argument block"
  [ "$block" = "$arg" ] || miss "the Argument block is $(printf '%q' "$block")"
  end
else
  fail=$((fail + 1))
  printf '  FAIL  could not extract the "Record the request" step from %s\n' "$WORKFLOW"
fi

echo
echo "  $pass passed, $fail failed"
[ "$fail" -eq 0 ]
