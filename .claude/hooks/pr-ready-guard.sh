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
# How it decides. It reads the Bash command Claude is about to run, and acts
# only on the ones that promote:
#
#   gh api .../pulls/{n}/ccr/ready_for_review
#   gh pr ready [n]
#
# For anything else it exits 0 silently and the call proceeds untouched.
#
# A gate checker that cannot run is NOT a pass. If pr-gates.sh is missing or
# errors (exit 2), the promotion is denied with that reason rather than waved
# through — the whole point is that an unverifiable state never promotes.
#
# Reads the hook payload on stdin; writes a PreToolUse decision on stdout.

set -uo pipefail

payload="$(cat)"
command -v jq >/dev/null 2>&1 || exit 0

cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // ""' 2>/dev/null)"
[ -n "$cmd" ] || exit 0

# Strip heredoc bodies before deciding what the command does.
#
# This is not fussiness. The first thing this guard ever did was block the
# command that was writing its own documentation, because the doc text
# contained the promotion endpoint. A command that WRITES a file mentioning
# the endpoint is not a promotion, and a guard that cannot tell the two
# apart blocks ordinary work — which is how guards get switched off.
scan="$(printf '%s' "$cmd" | awk '
  BEGIN { ind = 0 }
  ind == 1 {
    line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
    if (line == delim) { ind = 0 }
    next
  }
  {
    print
    if (match($0, /<<-?[[:space:]]*["'"'"']?[A-Za-z_][A-Za-z0-9_]*["'"'"']?/)) {
      d = substr($0, RSTART, RLENGTH)
      sub(/^<<-?[[:space:]]*/, "", d)
      gsub(/["'"'"']/, "", d)
      delim = d; ind = 1
    }
  }')"

# Only an actual promotion call is our business. Both the `gh api` form and
# the porcelain are matched; anything else exits silently and untouched.
case "$scan" in
  *"gh api"*ccr/ready_for_review*) ;;
  *"gh pr ready"*) ;;
  *) exit 0 ;;
esac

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

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gates="${here}/../../.github/scripts/pr-gates.sh"
[ -f "$gates" ] || deny "Promotion blocked: the gate checker ${gates} is missing, so the four gates cannot be verified. Restore it, or promote deliberately outside Claude."

# Pull OWNER/REPO and the PR number out of the command being run. Both forms
# are handled; an unparseable command is denied rather than guessed at.
repo="$(printf '%s' "$cmd" | sed -n 's#.*repos/\([^/ ]*/[^/ ]*\)/pulls/[0-9]*/ccr/ready_for_review.*#\1#p' | head -1)"
pr="$(printf '%s' "$cmd" | sed -n 's#.*repos/[^/ ]*/[^/ ]*/pulls/\([0-9]*\)/ccr/ready_for_review.*#\1#p' | head -1)"

if [ -z "$pr" ]; then
  pr="$(printf '%s' "$cmd" | sed -n 's#.*gh pr ready[[:space:]]\{1,\}\([0-9]\{1,\}\).*#\1#p' | head -1)"
  repo="$(printf '%s' "$cmd" | sed -n 's#.*--repo[[:space:]]\{1,\}\([^ ]*\).*#\1#p' | head -1)"
fi

[ -n "$pr" ] || deny "Promotion blocked: could not read a pull request number out of this command, so its gates could not be checked. Run .github/scripts/pr-gates.sh <pr> yourself and promote with an explicit number."

args=("$pr" --json)
[ -n "$repo" ] && args=(--repo "$repo" "$pr" --json)

verdict="$(bash "$gates" "${args[@]}" 2>&1)"
status=$?

if [ "$status" -eq 2 ]; then
  deny "Promotion blocked: the gate checker could not evaluate PR #${pr} — $(printf '%s' "$verdict" | tail -3 | tr '\n' ' '). An unverifiable state is not a passing state."
fi

if [ "$status" -ne 0 ]; then
  summary="$(printf '%s' "$verdict" | jq -r '
    [ .gates | to_entries[] | select(.value.pass == false)
      | "  - \(.key) [\(.value.state)]: \(.value.detail)" ] | join("\n")' 2>/dev/null)"
  [ -n "$summary" ] || summary="  - (could not parse the gate verdict)"
  deny "Promotion blocked — PR #${pr} does not pass all four gates:

${summary}

Fix these, or say explicitly that you are promoting despite them and do it outside Claude. Do not resolve review threads merely to clear the board: a thread that asks a question the author cannot settle must stay open and be escalated."
fi

# All four pass. Stay silent so the normal permission flow still applies.
exit 0
