#!/usr/bin/env bash
#
# Tests for .claude/hooks/pr-ready-guard.sh.
#
# Every bypass case below was actually present in an earlier version of the
# guard — eight found by Copilot's review of the pull request that introduced
# it, two found by the guard blocking ordinary work. They are here so they
# cannot come back silently.
#
# The guard's contract: stay silent (ALLOW) for anything that does not
# promote, DENY every promotion it cannot prove is safe.
#
# Offline and deterministic. Cases that must reach the gate checker run
# against a sandbox holding a stub checker with a fixed verdict, so the tests
# assert the guard's own logic rather than the live state of some pull
# request — and so they pass identically on a runner with no credentials.
#
# Usage: pr-ready-guard.test.sh
# Exit:  0 all pass, 1 some failed.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && cd .. && pwd)"
HOOK="${ROOT}/.claude/hooks/pr-ready-guard.sh"
[ -f "$HOOK" ] || { echo "cannot find the hook at $HOOK" >&2; exit 1; }
command -v jq >/dev/null || { echo "these tests need jq" >&2; exit 1; }

pass=0; fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

PROMO='gh api repos/dfinity/imcp2/pulls/1/ccr/ready_for_review -X POST'

# A sandbox is a miniature repository: the real hook, plus a stub gate checker
# whose verdict we choose. "missing" leaves the checker out entirely.
mk_sandbox() {
  # Two statements, not one `local mode=... dir=...$mode`: a single `local`
  # expands every word before it assigns any, so `dir` would read `mode`
  # before it exists (and abort under `set -u`).
  local mode="$1"
  local dir="$tmp/sb-$mode"
  mkdir -p "$dir/.claude/hooks" "$dir/.github/scripts"
  cp "$HOOK" "$dir/.claude/hooks/pr-ready-guard.sh"
  case "$mode" in
    missing) ;;
    pass)
      cat > "$dir/.github/scripts/pr-gates.sh" <<'STUB'
#!/usr/bin/env bash
echo '{"gates":{"copilot_review":{"pass":true,"state":"ok","detail":"stub"},"no_conflicts":{"pass":true,"state":"ok","detail":"stub"},"ci_green":{"pass":true,"state":"ok","detail":"stub"},"threads_resolved":{"pass":true,"state":"ok","detail":"stub"}},"all_pass":true}'
exit 0
STUB
      ;;
    block)
      cat > "$dir/.github/scripts/pr-gates.sh" <<'STUB'
#!/usr/bin/env bash
echo '{"gates":{"copilot_review":{"pass":false,"state":"missing","detail":"Copilot has never reviewed this pull request"},"no_conflicts":{"pass":true,"state":"ok","detail":"stub"},"ci_green":{"pass":true,"state":"ok","detail":"stub"},"threads_resolved":{"pass":true,"state":"ok","detail":"stub"}},"all_pass":false}'
exit 1
STUB
      ;;
    error)
      cat > "$dir/.github/scripts/pr-gates.sh" <<'STUB'
#!/usr/bin/env bash
echo "pr-gates.sh: cannot read the pull request" >&2
exit 2
STUB
      ;;
  esac
  [ "$mode" = missing ] || chmod +x "$dir/.github/scripts/pr-gates.sh"
  printf '%s' "$dir/.claude/hooks/pr-ready-guard.sh"
}

decide() {  # decide <hook-path> <command>
  local out
  out="$(jq -n --arg c "$2" '{tool_name:"Bash",tool_input:{command:$c}}' | bash "$1" 2>/dev/null)"
  if [ -z "$out" ]; then printf 'allow'
  else printf '%s' "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // "allow"')"
  fi
}

check() {  # check <want> <hook> <name> <command>
  local want="$1" hook="$2" name="$3" cmd="$4" got
  got="$(decide "$hook" "$cmd")"
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1)); printf '  ok    %-6s  %s\n' "$got" "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  want %s, got %s: %s\n' "$want" "$got" "$name"
  fi
}

SB_PASS="$(mk_sandbox pass)"
SB_BLOCK="$(mk_sandbox block)"
SB_ERROR="$(mk_sandbox error)"
SB_MISSING="$(mk_sandbox missing)"

echo "pr-ready-guard.sh"
echo
echo "does not promote — must stay silent (checker never consulted):"
check allow "$SB_BLOCK" "an unrelated command"           'git status'
check allow "$SB_BLOCK" "greps for the endpoint"         'grep -r ccr/ready_for_review .'
check allow "$SB_BLOCK" "demotion via the API"           'gh api repos/dfinity/imcp2/pulls/1/ccr/convert_to_draft -X POST'
check allow "$SB_BLOCK" "demotion via the porcelain"     'gh pr ready 1 --undo'
# The guard's own first false positive: writing documentation that quotes the
# endpoint is not performing it.
check allow "$SB_BLOCK" "heredoc writing a doc about it" "$(printf 'cat > doc.md <<%sEOF%s\n%s\nEOF\n' "'" "'" "$PROMO")"

echo
echo "promotes, gates fail — must deny:"
check deny  "$SB_BLOCK" "a plain promotion"              "$PROMO"
# A heredoc fed to a shell is executable input, not inert text.
check deny  "$SB_BLOCK" "promotion inside bash <<EOF"    "$(printf 'bash <<%sEOF%s\n%s\nEOF\n' "'" "'" "$PROMO")"
# `<<<` matched as a heredoc opener on delimiter `abc`, swallowing the rest.
check deny  "$SB_BLOCK" "promotion after a here-string"  "$(printf 'cat <<<"abc"\n%s\n' "$PROMO")"
# A passing PR must not escort a second, unchecked one through.
check deny  "$SB_BLOCK" "two targets in one command"     "$PROMO && gh api repos/dfinity/imcp2/pulls/2/ccr/ready_for_review -X POST"

echo
echo "promotes, gates pass — must allow:"
check allow "$SB_PASS"  "a promotion that earned it"     "$PROMO"
check allow "$SB_PASS"  "two targets, both passing"      "$PROMO && gh api repos/dfinity/imcp2/pulls/2/ccr/ready_for_review -X POST"

echo
echo "unresolvable target — must deny (-R, --repo and GH_REPO all redirect it):"
check deny  "$SB_PASS"  "gh pr ready with -R"            'gh pr ready 1 -R other/repo'
check deny  "$SB_PASS"  "gh pr ready, bare"              'gh pr ready 1'

echo
echo "fail-closed — an unverifiable state is not a passing state:"
check deny  "$SB_MISSING" "gate checker missing"         "$PROMO"
check deny  "$SB_ERROR"   "gate checker errored"         "$PROMO"

# Without jq the hook can neither parse the payload nor judge it. PATH is
# emptied to hide jq; bash is invoked by absolute path, since an emptied PATH
# cannot find it either.
mkdir -p "$tmp/bin"
BASH_ABS="$(command -v bash)"
jq -n --arg c "$PROMO" '{tool_name:"Bash",tool_input:{command:$c}}' > "$tmp/payload.json"
if [ "$(PATH="$tmp/bin" "$BASH_ABS" "$HOOK" < "$tmp/payload.json" 2>/dev/null | grep -c '"deny"')" = "1" ]; then
  pass=$((pass + 1)); printf '  ok    deny    jq unavailable\n'
else
  fail=$((fail + 1)); printf '  FAIL  want deny, got no deny: jq unavailable\n'
fi

echo
printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
