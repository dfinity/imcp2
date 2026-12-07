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
# ---------------------------------------------------------------------------
# Why this is built the way it is.
#
# The first version tried to work out what a command DID by pattern-matching
# the command text, and defaulted to allowing anything it could not parse.
# Two rounds of review found nine ways through it: an unquoted heredoc whose
# body the shell expands (so `$(gh api …)` inside it runs), a delimiter with
# a hyphen that the parser mangled so the terminator never matched, an
# arithmetic `$((1<<2))` read as a heredoc, `/bin/bash <<'EOF'` and
# `cat <<'EOF' | bash` whose interpreter sat where the parser did not look,
# `gh  pr ready` with two spaces, a `--undo` anywhere exempting a real
# promotion later in the same line, and `repos/$REPO/pulls/$PR/…` or
# `repos/{owner}/{repo}/…` resolving to no literal target at all.
#
# Every one of those is the same bug: the guard defaulted to ALLOW when it
# did not understand something. Shell is not a regular language, so a parser
# built this way will always have a tenth hole.
#
# So the default is inverted. The question is no longer "does this command
# promote?" but "can I PROVE this command promotes nothing I have not
# checked?". Concretely:
#
#   1. If the raw text mentions no promotion at all, stay silent. This is
#      the overwhelming majority of commands and costs one grep.
#   2. Otherwise the command is promotion-shaped and the default is DENY.
#   3. A heredoc body is dropped only when dropping it is provably safe: the
#      delimiter is quoted (so the shell expands nothing inside), no
#      interpreter appears anywhere on the line, and there is no pipe. Any
#      doubt and nothing is stripped, which leaves the text promotion-shaped
#      and therefore denied.
#   4. Every promotion in the command must resolve to a literal
#      owner/repo/number whose gates pass. If the count of promotions does
#      not equal the count of resolvable targets, something in there cannot
#      be checked — deny.
#
# The only way to reach ALLOW is to be understood completely.
#
# Reads the hook payload on stdin; writes a PreToolUse decision on stdout.

set -uo pipefail

# Read stdin with a shell builtin rather than `cat`. The guard must still
# reach its fail-closed branches when PATH is impoverished; depending on an
# external binary just to read the payload would make missing coreutils
# silently allow everything, which is the fail-open this guard is for.
payload=""
while IFS= read -r _line || [ -n "$_line" ]; do
  payload="${payload}${_line}"$'\n'
done

# A promotion, however it is spelled. Whitespace-tolerant because `gh  pr
# ready` promotes exactly as well as `gh pr ready`.
INDICATOR='ready_for_review|pr[[:space:]]+ready|[Rr]eadyForReview'

# ---------------------------------------------------------------------------
# Without these the payload can be neither parsed nor judged, so anything
# that even looks like a promotion is denied, using hand-rolled JSON (kept
# free of quotes, backslashes and newlines so no escaping is required).
# The glob below is deliberately broader than INDICATOR: in a broken
# environment, over-denying is the correct error.
missing=""
for _t in jq awk grep sed sort tr head; do
  command -v "$_t" >/dev/null 2>&1 || missing="${missing}${missing:+ }${_t}"
done
if [ -n "$missing" ]; then
  case "$payload" in
    *ready_for_review*|*ready*|*Ready*|*READY*)
      printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Promotion blocked: this hook needs jq, awk, grep, sed and sort to check the four gates, and at least one is not installed. Install them, or run the gate checker by hand and promote outside Claude."}}'
      exit 0
      ;;
    *) exit 0 ;;
  esac
fi

if ! cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // ""' 2>/dev/null)"; then
  # The payload exists but could not be parsed. Judge the raw text.
  cmd="$payload"
fi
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
# Step 1. Does this mention a promotion at all? Almost nothing does, and that
# is the whole cost of this hook for ordinary work.
grep -Eq "$INDICATOR" <<<"$cmd" || exit 0

# ---------------------------------------------------------------------------
# Step 2. Drop heredoc bodies, but ONLY where dropping them is provably safe.
#
# The point of dropping them at all: `cat > doc.md <<'EOF' … EOF` that quotes
# the promotion endpoint is documentation, not a promotion. The guard's first
# ever action was to block the command writing its own documentation, and a
# guard that cannot tell writing about an action from performing it blocks
# ordinary work, which is how guards get switched off.
#
# The point of the conditions: a heredoc is only inert when the shell expands
# nothing inside it (quoted delimiter) and nothing executes it. `awk` exits
# non-zero the moment it meets a form it cannot classify, and the caller then
# judges the unsimplified text — which, being promotion-shaped, is denied.
scan="$(printf '%s' "$cmd" | awk '
  BEGIN { ind = 0 }
  ind == 1 {
    line = $0
    sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
    if (line == delim) { ind = 0 }
    next                                   # the body itself is dropped
  }
  {
    print
    probe = $0
    gsub(/<<</, "@HERESTRING@", probe)     # a here-string is not a heredoc

    # $((1<<2)) is arithmetic, not a heredoc, and misreading it swallows the
    # rest of the command.
    if (probe ~ /\$\(\(/) { exit 3 }

    if (match(probe, /<<-?[[:space:]]*('"'"'[^'"'"']*'"'"'|"[^"]*"|[^[:space:];|&<)]+)/)) {
      d = substr(probe, RSTART, RLENGTH)
      sub(/^<<-?[[:space:]]*/, "", d)

      # An UNQUOTED delimiter means the shell expands the body: a promotion
      # inside $( ) runs even though the body is "just text" to `cat`.
      if (d !~ /^'"'"'.*'"'"'$/ && d !~ /^".*"$/) { exit 3 }
      # The operator may sit inside a quoted string rather than open a
      # heredoc at all: committing a message that mentions the syntax is the
      # common case. Counting quotes ahead of it is crude, but it errs
      # towards exit 3, which judges the command unsimplified.
      head = substr(probe, 1, RSTART - 1)
      nq  = gsub(/"/,  "&", head)
      nsq = gsub(/'"'"'/, "&", head)
      if (nq % 2 == 1 || nsq % 2 == 1) { exit 3 }

      # ...and an operator inside a COMMENT opens no heredoc either. Checked
      # against bash: `cat /dev/null # <<EOF` followed by a command runs that
      # command, while the scanner was dropping it as a body. A word-boundary
      # hash is enough, and erring here only costs an unsimplified judgement.
      if (head ~ /(^|[[:space:]])#/) { exit 3 }

      gsub(/^['"'"'"]|['"'"'"]$/, "", d)   # quotes off, the rest VERBATIM
      # A delimiter with whitespace in it (a trailing space inside the
      # quotes) is matched verbatim by bash, but this scanner trims body
      # lines before comparing, so it would never find the terminator and
      # would swallow the rest of the command.
      if (d == "" || d ~ /[[:space:]]/) { exit 3 }

      # Strip only for a consumer PROVEN not to execute its input. Listing
      # the dangerous interpreters instead would mean enumerating them all
      # — bash, sh, python3, perl, ruby, node, php … — and the first one
      # forgotten is the next bypass. This is the same mistake one level
      # down, so it is an allow-list: cat, tee and dd write their stdin and
      # git reads it as data. Anything else, including a pipe to something
      # not visible here, is unsafe and nothing is stripped.
      pre = substr(probe, 1, RSTART - 1)
      sub(/^.*[;&|(]/, "", pre)      # keep the segment that owns the heredoc
      sub(/^[[:space:]]+/, "", pre)  # ...since `cd x && cat > f <<EOF` is one
      if (pre !~ /^([^[:space:];|&]*\/)?(cat|tee|dd|git)([[:space:]]|$)/) { exit 3 }
      if (probe ~ /\|/) { exit 3 }

      # The pipe was only one way to hand the body to something that runs
      # it. Command substitution takes the body as the output of this line,
      # and a redirection into a process substitution feeds it to a shell
      # without any pipe for the test above to find.
      if (index(probe, "$(") > 0 || index(probe, "`") > 0) { exit 3 }
      if (index(probe, ">(") > 0 || index(probe, "<(") > 0) { exit 3 }

      delim = d; ind = 1
    }
  }')"
if [ $? -ne 0 ] || [ -z "$scan" ]; then
  scan="$cmd"        # could not simplify safely; judge what was written
fi

# If the simplification removed every promotion, the command was writing
# ABOUT the endpoint rather than calling it.
grep -Eq "$INDICATOR" <<<"$scan" || exit 0

# ---------------------------------------------------------------------------
# Step 3. The porcelain form, whose target cannot be resolved from the text:
# -R, --repo, --repo= and GH_REPO all redirect it, and only the string is
# visible here. `gh pr ready 123 -R other/repo` would otherwise have the
# checker clear the local #123 while gh promotes a different repository's.
#
# Demoting is always allowed — it is the correct response to a gate that has
# re-opened, and blocking it would trap a PR in the state the guard exists to
# prevent. But ONLY as the whole command: `--undo` sitting somewhere in a
# compound line does not license a promotion elsewhere in it.
if grep -Eq '(^|[[:space:]|;&(])gh[[:space:]]+pr[[:space:]]+ready([[:space:]]|$)' <<<"$scan"; then
  lines="$(grep -c '[^[:space:]]' <<<"$scan" || true)"
  if [ "$lines" -eq 1 ] \
     && grep -Eq '^[[:space:]]*gh[[:space:]]+pr[[:space:]]+ready[[:space:]]+[^;&|]*--undo[[:space:]]*$' <<<"$scan" \
     && ! grep -q 'ready_for_review' <<<"$scan" \
     && ! grep -q '[$`(]' <<<"$scan"; then
    exit 0
  fi
  deny "Promotion blocked: this hook cannot safely determine which pull request \`gh pr ready\` would promote — -R, --repo and GH_REPO all redirect it, and only the command text is visible here. (\`gh pr\` porcelain is refused in cloud sessions regardless.) Use the explicit form instead, with owner, repo and number all in the path: gh api repos/OWNER/REPO/pulls/N/ccr/ready_for_review -X POST"
fi

# ---------------------------------------------------------------------------
# Step 4. The API form. Text that merely MENTIONS the endpoint — a grep, a
# note — calls nothing, so it must not be blocked.
#
# The first version asked the opposite question: "is a caller present?",
# naming gh, curl and wget, and allowed anything else. That is the same
# enumeration mistake the heredoc allow-list exists to avoid, and it let
# three promotions straight through: `/usr/bin/gh` and `"gh"` do not match a
# roster anchored on the bare word, and `python3 -c "...urlopen(...)"` is not
# on the roster at all. Every one of them is caught by the checks further
# down — they simply never reached them.
#
# So the test is inverted to match the rest of the guard: a command is mere
# text only when EVERY segment of it is provably incapable of promoting
# anything. Unknown is not inert.
# Tools that cannot execute anything, whatever their arguments say.
#
# The first version of this list had the same disease as the caller roster it
# replaced, one level down: it named `sed`, `awk`, `sort` and `git` as inert,
# and every one of them can run a command. Verified, not assumed:
#
#   sed -n 'e CMD' <<<x                 GNU sed's `e` executes CMD
#   awk 'BEGIN{system("CMD")}'          and `print | "sh"`, and getline
#   sort --compress-program=CMD f       sort spawns CMD
#   git -c alias.p='!CMD' p             a `!` alias is a shell command
#
# So they are gone. `diff`, `jq`, `comm` and the rest below have no execution
# primitive at all; `less` and `more` do (`!`, LESSOPEN) and are gone too.
INERT='^([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*(env[[:space:]]+)?["'"'"']?([^[:space:]]*/)?(grep|egrep|fgrep|rg|ag|ack|echo|printf|cat|tee|dd|head|tail|cut|uniq|wc|tr|comm|diff|jq|ls|basename|dirname)["'"'"']?([[:space:]]|$)'

# `git` kept, but only in a validated shape: the subcommand must follow the
# word `git` immediately. That is what excludes the execution vectors, since
# `-c`, `-C` and `--exec-path` all have to sit before it. Worth keeping
# because `git commit -m "...mark the pr ready..."` is an everyday command,
# and a guard that blocks everyday work is a guard that gets switched off.
GIT_INERT='^git[[:space:]]+(commit|log|show|diff|grep|status|add|tag|branch|describe|blame)([[:space:]]|$)'

ASSIGN_INERT='^([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]*)+$'

# Segment on every shell separator, command substitution and subshell
# included: in `gh pr ready $(gh pr ready 2) --undo` the inner command runs
# first, so it has to be judged on its own.
noninert="$(tr '\n;|&`()' '\n\n\n\n\n\n\n' <<<"$scan" \
  | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' \
  | grep -v '^$' \
  | grep -vE "$INERT" \
  | grep -vE "$GIT_INERT" \
  | grep -vE "$ASSIGN_INERT" \
  | head -3)"
[ -n "$noninert" ] || exit 0

# Every promotion must resolve to a literal owner/repo/number. If some
# promotion does not — `repos/$REPO/pulls/$PR/…`, `repos/{owner}/{repo}/…` —
# the gates cannot be checked for it, and an unverifiable promotion is not a
# permitted one. Counting rather than matching is what makes this hold even
# when a resolvable target sits beside an unresolvable one.
occurrences="$(grep -oE 'ccr/ready_for_review' <<<"$scan" | grep -c . || true)"
resolved="$(grep -oE 'repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+/ccr/ready_for_review' \
  <<<"$scan" | grep -c . || true)"

if [ "$occurrences" -ne "$resolved" ] || [ "$resolved" -eq 0 ]; then
  deny "Promotion blocked: this command promotes a pull request this hook cannot identify. $((occurrences - resolved)) of ${occurrences} promotion(s) do not resolve to a literal owner, repository and number — a variable, a {placeholder} or a redirected target. Spell it out so the gates can be checked: gh api repos/OWNER/REPO/pulls/N/ccr/ready_for_review -X POST"
fi

# A promotion must be the ONLY thing in the command.
#
# The gates are read here, before any of the command runs. So in
# `git push && gh api .../ccr/ready_for_review -X POST` the checker sees the
# old, reviewed, green head; then the push replaces it with an unreviewed
# one; then the promotion ships that. The check was honest and the answer
# was stale by the time it was used.
#
# Nothing in a PreToolUse hook can close that window, because the hook
# cannot run between two halves of one command. What it CAN do is refuse
# commands where the window exists. Promotions alongside other promotions
# are fine: promoting one pull request cannot change another's head.
# ...and it may not carry a command or process substitution either. The
# check below splits on separators, so
#
#     gh api .../ccr/ready_for_review -X POST -H "X-Preflight: $(git push)"
#
# is ONE segment of exactly the permitted shape, with nothing left over — yet
# the substitution runs first and replaces the head the gates were read
# against. The same window as `git push && promote`, hidden in an argument.
#
# Deliberately redundant: the segmentation below now splits on `(`, `)` and a
# backtick too, so it would catch this on its own, and so would this test on
# its own. Removing BOTH re-opens the hole, which is what the regression test
# pins. This one stays because it can say what is wrong, where the other can
# only report `git push` as something left over.
if grep -Eq '\$\(|`|>\(|<\(' <<<"$scan"; then
  deny "Promotion blocked: a promotion may not contain a command or process substitution.

The four gates are read before this command starts, and a substitution runs
before the promotion it sits inside — so \`-H \"X-Preflight: \$(git push)\"\`
promotes a head the gates never saw. Run the substitution as its own command
first, then promote on a line that contains nothing else."
fi

leftovers="$(printf '%s' "$scan" \
  | tr '\n;|&`()' '\n\n\n\n\n\n\n' \
  | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' \
  | grep -v '^$' \
  | grep -vE '^gh[[:space:]]+api[[:space:]]+.*repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+/ccr/ready_for_review' \
  | head -3)"
if [ -n "$leftovers" ]; then
  deny "Promotion blocked: run the promotion as a command of its own.

The four gates are checked before this command starts, so anything that runs
first can change the pull request underneath the answer — \`git push && gh api
.../ccr/ready_for_review\` promotes a head that was never reviewed. This hook
cannot re-check between two halves of one command, so it refuses the shape.

Not a promotion:
$(printf '%s' "$leftovers" | sed 's/^/    /')"
fi

# Collect EVERY target, not just the first: a passing pull request must not
# escort a second, unchecked one through on the same line.
targets="$(printf '%s' "$scan" \
  | grep -oE 'repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pulls/[0-9]+/ccr/ready_for_review' \
  | sed -E 's#repos/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/pulls/([0-9]+)/ccr/ready_for_review#\1 \2#' \
  | tr '[:upper:]' '[:lower:]' \
  | sort -u)"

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
