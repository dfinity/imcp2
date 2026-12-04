#!/usr/bin/env bash
#
# PreToolUse guard: refuse to promote a pull request out of draft until all
# four gates pass.
#
# What this is. A backstop for the agent, not access control. Hooks only see
# Claude's own tool calls, so a person clicking "Ready for review" in the web
# UI is unaffected, and so is any other client. The gate that actually binds
# a merge is the repository ruleset (code-owner review, thread resolution);
# this exists so that an agent cannot promote a branch by forgetting a step
# or by believing it had checked something it had not.
#
# Fail closed, everywhere. Every uncertainty in here resolves to "deny":
# a missing `jq`, a missing gate checker, a checker that errored, a command
# whose target cannot be determined. A guard that waves through what it does
# not understand is not a guard — and an unverifiable state is never a
# passing state.
#
# Reads the hook payload on stdin; writes a PreToolUse decision on stdout.

set -uo pipefail

# Read stdin with a shell builtin rather than `cat`. The guard must still
# reach its own fail-closed branches when PATH is impoverished; depending on
# an external binary just to read the payload would make a missing coreutils
# silently allow everything, which is the same fail-open this guard is for.
payload=""
while IFS= read -r _line || [ -n "$_line" ]; do
  payload="${payload}${_line}"$'\n'
done

# ---------------------------------------------------------------------------
# jq is needed both to read the payload and to emit a decision. Without it we
# cannot tell whether this call promotes anything — so anything that even
# looks like a promotion is denied, using hand-rolled JSON. (Kept free of
# quotes, backslashes and newlines so no escaping is required.)
if ! command -v jq >/dev/null 2>&1; then
  case "$payload" in
    *ready_for_review*|*"pr ready"*)
      printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Promotion blocked: jq is not installed, so this hook cannot check the four gates. Install jq, or run the gate checker by hand and promote outside Claude."}}'
      exit 0
      ;;
    *) exit 0 ;;
  esac
fi

cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // ""' 2>/dev/null)"
[ -n "$cmd" ] || exit 0

deny() {
  jq -n --arg r "$1" '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: $r
    }
  }'
  exit 0
}

# ---------------------------------------------------------------------------
# Work out what the command actually DOES, which is not the same as what text
# it contains.
#
# Heredoc bodies that feed an ordinary command are inert text: `cat > doc.md
# <<EOF ... EOF` writing about the promotion endpoint is documentation, not a
# promotion. The first thing this guard ever did was block the command that
# was writing its own documentation, and a guard that cannot tell writing
# about an action from performing it blocks ordinary work — which is how
# guards get switched off.
#
# But a heredoc fed to a SHELL is executable input: `bash <<EOF ... EOF` runs
# every line in it. Those bodies are kept and scanned.
#
# Here-strings (`<<<`) are neutralised before the heredoc match, because
# `<<<"abc"` otherwise matches as a heredoc opening on delimiter `abc` — a
# delimiter no here-string ever supplies — and silently swallows the rest of
# the command, promotion and all.
scan="$(printf '%s' "$cmd" | awk '
  BEGIN { ind = 0; keep = 0 }
  ind == 1 {
    line = $0
    sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
    if (line == delim) { ind = 0; next }
    if (keep) print
    next
  }
  {
    print
    probe = $0
    gsub(/<<</, "@HERESTRING@", probe)          # here-strings are not heredocs
    if (match(probe, /<<-?[[:space:]]*[^[:space:];|&<)]+/)) {
      pre = substr(probe, 1, RSTART - 1)
      d   = substr(probe, RSTART, RLENGTH)
      sub(/^<<-?[[:space:]]*/, "", d)
      gsub(/[^A-Za-z0-9_]/, "", d)              # drop any quoting around it
      if (d == "") next
      delim = d; ind = 1
      # Does this heredoc feed something that will EXECUTE its body?
      keep = (pre ~ /(^|[[:space:]|;&(])(bash|sh|zsh|ksh|dash|eval|source|\.)([[:space:]]|$)/)
    }
  }')"

# ---------------------------------------------------------------------------
# The porcelain form. `gh pr` is refused in these sessions anyway, and its
# target cannot be resolved safely from the command text alone: `-R`,
# `--repo`, `--repo=` and the GH_REPO environment variable all redirect it,
# and this hook sees only the string. `gh pr ready 123 -R other/repo` would
# otherwise have the checker clear the local PR #123 while gh promotes a
# different repository's.
#
# `--undo` converts a PR back TO draft. Demoting is always allowed: it is the
# correct response to a gate that has re-opened, and blocking it would trap a
# PR in the state the guard exists to prevent.
case "$scan" in
  *"gh pr ready"*)
    case "$scan" in
      *--undo*) exit 0 ;;
    esac
    deny "Promotion blocked: this hook cannot safely determine which pull request \`gh pr ready\` would promote — -R, --repo and GH_REPO all redirect it, and only the command text is visible here. (\`gh pr\` porcelain is refused in cloud sessions regardless.) Use the explicit form instead: gh api repos/OWNER/REPO/pulls/N/ccr/ready_for_review -X POST"
    ;;
esac

# ---------------------------------------------------------------------------
# The gh api form. The target is unambiguous because owner, repo and number
# are all in the path — so collect EVERY promotion in the command, not just
# the first. A command may otherwise pair a passing PR with a second,
# unchecked one and ride through on the first.
targets="$(printf '%s' "$scan" \
  | grep -oE 'repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+/ccr/ready_for_review' \
  | sed -E 's#repos/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/pulls/([0-9]+)/ccr/ready_for_review#\1 \2#' \
  | sort -u)"

[ -n "$targets" ] || exit 0   # nothing here promotes anything

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gates="${here}/../../.github/scripts/pr-gates.sh"
[ -f "$gates" ] || deny "Promotion blocked: the gate checker ${gates} is missing, so the four gates cannot be verified. Restore it, or promote deliberately outside Claude."

blocked=""
while read -r repo pr; do
  [ -n "$pr" ] || continue

  verdict="$(bash "$gates" --repo "$repo" "$pr" --json 2>&1)"
  status=$?

  if [ "$status" -eq 2 ]; then
    blocked="${blocked}
${repo}#${pr}: the gate checker could not evaluate it — $(printf '%s' "$verdict" | tail -2 | tr '\n' ' ')"
    continue
  fi

  if [ "$status" -ne 0 ]; then
    detail="$(printf '%s' "$verdict" | jq -r '
      [ .gates | to_entries[] | select(.value.pass == false)
        | "    - \(.key) [\(.value.state)]: \(.value.detail)" ] | join("\n")' 2>/dev/null)"
    [ -n "$detail" ] || detail="    - (could not parse the gate verdict)"
    blocked="${blocked}
${repo}#${pr} does not pass all four gates:
${detail}"
  fi
done <<EOF
${targets}
EOF

if [ -n "$blocked" ]; then
  deny "Promotion blocked.
${blocked}

Fix these, or say explicitly that you are promoting despite them and do it outside Claude. Do not resolve review threads merely to clear the board: a thread that asks a question the author cannot settle must stay open and be escalated."
fi

# Every target passes. Stay silent so the normal permission flow still applies.
exit 0
