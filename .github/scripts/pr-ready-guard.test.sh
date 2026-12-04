#!/usr/bin/env bash
#
# Tests for .claude/hooks/pr-ready-guard.sh.
#
# Every DENY case below was a live bypass at some point: eight found by
# Copilot's first review of the pull request that introduced the guard, nine
# more by its second, two by the guard blocking ordinary work. They are here
# so they cannot come back silently.
#
# The guard's contract: stay silent (ALLOW) for anything that does not
# promote, DENY every promotion it cannot prove is safe. The ALLOW cases
# matter as much as the DENY ones — a guard that blocks ordinary work gets
# switched off, and then it guards nothing.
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

ENDPOINT='ccr/ready_for_review'
PROMO="gh api repos/dfinity/imcp2/pulls/1/${ENDPOINT} -X POST"
PROMO2="gh api repos/dfinity/imcp2/pulls/2/${ENDPOINT} -X POST"

verdict_json() {  # verdict_json <true|false> <state> <detail>
  printf '{"gates":{"copilot_review":{"pass":%s,"state":"%s","detail":"%s"},"no_conflicts":{"pass":true,"state":"ok","detail":"stub"},"ci_green":{"pass":true,"state":"ok","detail":"stub"},"threads_resolved":{"pass":true,"state":"ok","detail":"stub"}},"all_pass":%s}' \
    "$1" "$2" "$3" "$1"
}

# A sandbox is a miniature repository: the real hook, plus a stub gate
# checker whose verdict we choose. "missing" leaves the checker out entirely.
mk_sandbox() {
  # Two statements, not one `local mode=... dir=...$mode`: a single `local`
  # expands every word before it assigns any, so `dir` would read `mode`
  # before it exists (and abort under `set -u`).
  local mode="$1"
  local dir="$tmp/sb-$mode"
  mkdir -p "$dir/.claude/hooks" "$dir/.github/scripts"
  cp "$HOOK" "$dir/.claude/hooks/pr-ready-guard.sh"
  local stub="$dir/.github/scripts/pr-gates.sh"
  case "$mode" in
    missing) ;;
    pass)
      { echo '#!/usr/bin/env bash'
        echo "echo '$(verdict_json true ok stub)'"
        echo 'exit 0'; } > "$stub" ;;
    block)
      { echo '#!/usr/bin/env bash'
        echo "echo '$(verdict_json false missing "Copilot has never reviewed this pull request")'"
        echo 'exit 1'; } > "$stub" ;;
    error)
      { echo '#!/usr/bin/env bash'
        echo 'echo "pr-gates.sh: cannot read the pull request" >&2'
        echo 'exit 2'; } > "$stub" ;;
    repolog)
      # Records the slug it was handed, so a test can assert that two
      # spellings of one repository reach the checker as a single target
      # rather than twice.
      { echo '#!/usr/bin/env bash'
        echo 'for a in "$@"; do'
        echo '  case "$a" in */*) printf "%s\n" "$a" >> "$(dirname "$0")/repos.log" ;; esac'
        echo 'done'
        echo "echo '$(verdict_json true ok stub)'"
        echo 'exit 0'; } > "$stub" ;;
    mixed)
      # Passes #1, blocks #2. A stub that blocks BOTH cannot tell "checks
      # every target" apart from "checks only the first", so the two-target
      # case below would pass even if the guard regressed to checking one.
      { echo '#!/usr/bin/env bash'
        echo 'pr=""'
        echo 'for a in "$@"; do case "$a" in ""|*[!0-9]*) ;; *) pr="$a" ;; esac; done'
        echo 'if [ "$pr" = 1 ]; then'
        echo "  echo '$(verdict_json true ok stub)'"
        echo '  exit 0'
        echo 'fi'
        echo "echo '$(verdict_json false missing "#2 was never reviewed")'"
        echo 'exit 1'; } > "$stub" ;;
  esac
  [ "$mode" = missing ] || chmod +x "$stub"
  printf '%s' "$dir/.claude/hooks/pr-ready-guard.sh"
}

decide() {  # decide <hook-path> <command>
  local out f
  # The command goes to jq through a FILE, not argv: one case here is larger
  # than the 64 KiB pipe buffer on purpose, and passing it as an argument
  # hits ARG_MAX and fails the harness rather than the guard.
  f="$(mktemp)"; printf '%s' "$2" > "$f"
  out="$(jq -n --rawfile c "$f" '{tool_name:"Bash",tool_input:{command:$c}}' | bash "$1" 2>/dev/null)"
  rm -f "$f"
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
SB_MIXED="$(mk_sandbox mixed)"
SB_REPOLOG="$(mk_sandbox repolog)"

echo "pr-ready-guard.sh"
echo
echo "does not promote — must stay silent (checker never consulted):"
check allow "$SB_BLOCK" "an unrelated command"           'git status'
check allow "$SB_BLOCK" "greps for the endpoint"         "grep -r ${ENDPOINT} ."
check allow "$SB_BLOCK" "ripgreps for the endpoint"      "rg ${ENDPOINT}"
check allow "$SB_BLOCK" "demotion via the API"           'gh api repos/dfinity/imcp2/pulls/1/ccr/convert_to_draft -X POST'
check allow "$SB_BLOCK" "demotion via the porcelain"     'gh pr ready 1 --undo'
# The word "ready" alone promotes nothing; neither does prose about it.
check allow "$SB_BLOCK" "the word 'already'"             'echo already done'
check allow "$SB_BLOCK" "a commit message saying it"     'git commit -m "mark the pr ready for review later"'

echo
echo "writing ABOUT the endpoint is not performing it — must stay silent:"
# The guard's own first false positive: the command writing its own
# documentation quoted the endpoint, and the guard blocked it.
check allow "$SB_BLOCK" "cat > doc <<'EOF'"              "$(printf "cat > doc.md <<'EOF'\n%s\nEOF\n" "$PROMO")"
check allow "$SB_BLOCK" "cat behind cd … && (not col 1)" "$(printf "cd /tmp && cat > doc.md <<'EOF'\n%s\nEOF\n" "$PROMO")"
check allow "$SB_BLOCK" "tee doc <<'EOF'"                "$(printf "tee doc.md <<'EOF'\n%s\nEOF\n" "$PROMO")"
check allow "$SB_BLOCK" "git commit -F - <<'EOF'"        "$(printf "git commit -q -F - <<'EOF'\nDocument the %s endpoint\nEOF\n" "$ENDPOINT")"

echo
echo "heredocs that EXECUTE their body — must deny:"
check deny  "$SB_BLOCK" "bash <<EOF"                     "$(printf 'bash <<%sEOF%s\n%s\nEOF\n' "'" "'" "$PROMO")"
# The shell expands an UNQUOTED heredoc body, so $( ) inside it runs even
# though the body is only ever text to `cat`.
check deny  "$SB_BLOCK" "unquoted cat <<EOF with \$( )"  "$(printf 'cat > f.md <<EOF\n$(%s)\nEOF\n' "$PROMO")"
# The consumer is not always a bare name before the operator.
check deny  "$SB_BLOCK" "/bin/bash <<'EOF' (path)"       "$(printf "/bin/bash <<'EOF'\n%s\nEOF\n" "$PROMO")"
check deny  "$SB_BLOCK" "cat <<'EOF' | bash (after)"     "$(printf "cat <<'EOF' | bash\n%s\nEOF\n" "$PROMO")"
# ...and it is not always a shell. Enumerating interpreters is the bypass:
# the first one forgotten is the next hole, so the guard allow-lists the
# consumers it can prove inert instead.
check deny  "$SB_BLOCK" "python3 - <<'PY'"               "$(printf "python3 - <<'PY'\nimport os; os.system(\"%s\")\nPY\n" "$PROMO")"
check deny  "$SB_BLOCK" "perl <<'EOF'"                   "$(printf "perl <<'EOF'\nsystem(\"%s\");\nEOF\n" "$PROMO")"
check deny  "$SB_BLOCK" "node <<'JS'"                    "$(printf "node <<'JS'\nrequire('child_process').execSync('%s')\nJS\n" "$PROMO")"

echo
echo "text mistaken for a heredoc, swallowing what follows — must deny:"
# `<<<` matched as a heredoc opener on delimiter `abc`, which no here-string
# ever terminates, so the rest of the command vanished from the scan.
check deny  "$SB_BLOCK" "after a here-string"            "$(printf 'cat <<<"abc"\n%s\n' "$PROMO")"
# The delimiter was normalised to ENDDOC, so the real END-DOC never matched.
check deny  "$SB_BLOCK" "hyphenated delimiter"           "$(printf "cat > f.md <<'END-DOC'\ntext\nEND-DOC\n%s\n" "$PROMO")"
# $((1<<2)) is arithmetic, not a heredoc on delimiter `2`.
check deny  "$SB_BLOCK" "arithmetic \$((1<<2))"          "$(printf 'x=$((1<<2))\n%s\n' "$PROMO")"

echo
echo "promotes, gates fail — must deny:"
check deny  "$SB_BLOCK" "a plain promotion"              "$PROMO"
# A passing pull request must not escort a second, unchecked one through.
# The stub passes #1 and blocks #2, so this fails if only #1 is checked.
check deny  "$SB_MIXED" "two targets, the second fails"  "$PROMO && $PROMO2"

echo
echo "promotes, gates pass — must allow:"
check allow "$SB_PASS"  "a promotion that earned it"     "$PROMO"
check allow "$SB_PASS"  "two targets, both passing"      "$PROMO && $PROMO2"

echo
echo "a promotion must stand alone — must deny (gates all pass here):"
# The gates are read before the command starts, so anything running first can
# change the pull request underneath the answer: `git push && promote` ships
# a head that was never reviewed. No PreToolUse hook can re-check between two
# halves of one command, so it refuses the shape instead. These run against
# the PASSING sandbox, so a denial can only come from this rule.
check deny  "$SB_PASS"  "git push && a promotion"        "git push && $PROMO"
check deny  "$SB_PASS"  "cd /tmp && a promotion"         "cd /tmp && $PROMO"
check deny  "$SB_PASS"  "a promotion, then something"    "$PROMO; echo done"
check deny  "$SB_PASS"  "a promotion piped onward"       "$PROMO | tee log"

echo
echo "unresolvable target — must deny (nothing identifies the pull request):"
check deny  "$SB_PASS"  "gh pr ready with -R"            'gh pr ready 1 -R other/repo'
check deny  "$SB_PASS"  "gh pr ready, bare"              'gh pr ready 1'
# Shell collapses runs of whitespace; a single-space pattern does not.
check deny  "$SB_PASS"  "gh  pr  ready (extra spaces)"   'gh  pr  ready 1'
# `--undo` licenses the demotion it is attached to, not a promotion later in
# the same command.
check deny  "$SB_PASS"  "--undo, then a real promotion"  "gh pr ready 1 --undo; $PROMO"
# Nothing here resolves to an owner, repo and number the gates can check.
check deny  "$SB_PASS"  "a variable target"              "gh api \"repos/\$REPO/pulls/\$PR/${ENDPOINT}\" -X POST"
check deny  "$SB_PASS"  "a {placeholder} target"         "gh api repos/{owner}/{repo}/pulls/1/${ENDPOINT} -X POST"
# ...even standing beside one that does resolve.
check deny  "$SB_PASS"  "one literal, one unresolvable"  "$PROMO && gh api \"repos/\$R/pulls/9/${ENDPOINT}\" -X POST"

echo
echo "fail-closed — an unverifiable state is not a passing state:"
check deny  "$SB_MISSING" "gate checker missing"         "$PROMO"
check deny  "$SB_ERROR"   "gate checker errored"         "$PROMO"

# The hook cannot parse or judge the payload without its tools, so a missing
# one must deny rather than silently wave everything through. PATH is
# emptied to hide them; bash is invoked by absolute path, since an emptied
# PATH cannot find it either.
BASH_ABS="$(command -v bash)"
jq -n --arg c "$PROMO" '{tool_name:"Bash",tool_input:{command:$c}}' > "$tmp/payload-rest.json"
# Both spellings of a promotion. The fallback is a plain case-glob that runs
# BEFORE the indicator regex is reachable, and it never learned the GraphQL
# spelling when the indicator did — so with any tool missing, a GraphQL
# promotion was allowed outright while the REST form was correctly denied.
GRAPHQL_PROMO='gh api graphql -f query=mutation{markPullRequestReadyForReview}'
jq -n --arg c "$GRAPHQL_PROMO" '{tool_name:"Bash",tool_input:{command:$c}}' > "$tmp/payload-graphql.json"
# tr and head are as load-bearing as jq: the standalone-command check is a
# pipeline through both, and an empty result from a missing binary reads as
# "nothing left over", which is the ALLOW answer.
for kind in rest graphql; do
for tool in jq awk tr head; do
  bin="$tmp/bin-$tool"; mkdir -p "$bin"
  # Everything the hook needs EXCEPT the one under test.
  for t in jq awk grep sed sort tr head cat dirname mktemp; do
    [ "$t" = "$tool" ] && continue
    p="$(command -v "$t" 2>/dev/null)" && ln -sf "$p" "$bin/$t"
  done
  got="$(PATH="$bin" "$BASH_ABS" "$HOOK" < "$tmp/payload-$kind.json" 2>/dev/null | grep -c '"deny"')"
  if [ "$got" = "1" ]; then
    pass=$((pass + 1)); printf '  ok    deny    %s unavailable (%s)\n' "$tool" "$kind"
  else
    fail=$((fail + 1)); printf '  FAIL  want deny, got none: %s unavailable (%s)\n' "$tool" "$kind"
  fi
done
done

echo
echo "round-four bypasses — each reproduced before it was fixed (gates all pass):"
# Every case here runs against the PASSING sandbox, so a denial can only come
# from the guard refusing the SHAPE. Before the fixes, every one of these was
# allowed outright.

# GraphQL is a third spelling of the same act, and the indicator did not know
# it — so the command never reached a single check.
check deny  "$SB_PASS"  "graphql markPullRequestReadyForReview" \
  'gh api graphql -f query='"'"'mutation { markPullRequestReadyForReview(input:{pullRequestId:"X"}) }'"'"''

# `grep -q` exits at its first match, `printf` then dies of SIGPIPE, and
# pipefail turns a MATCH into a non-zero pipeline — which `|| exit 0` read as
# "nothing here". Only a command larger than the 64 KiB pipe buffer reaches
# it, which is why it survived two rounds of review.
_pad="$(printf 'x%.0s' $(seq 1 200))"
_filler="$(for _i in $(seq 1 800); do printf 'echo %s\n' "$_pad"; done)"
check deny  "$SB_PASS"  "a promotion ahead of 64 KiB of command" \
  "$PROMO
$_filler"

# The operator inside a quoted commit message opens no heredoc, but the
# scanner took it for one and swallowed the real promotion on the next line.
check deny  "$SB_PASS"  "heredoc operator inside a quoted string" \
  "$(printf 'git commit -m "use <<%sEOF%s syntax"\n%s\n' "'" "'" "$PROMO")"

# A delimiter with a trailing space inside the quotes: bash matches the
# terminator verbatim, the scanner trimmed body lines and never found it.
check deny  "$SB_PASS"  "padded heredoc delimiter" \
  "$(printf 'cat > f <<%sEOF %s\n%s\nEOF\n' "'" "'" "$PROMO")"

# Command substitution runs the body as the output of the line...
check deny  "$SB_PASS"  "heredoc captured by a substitution" \
  "$(printf 'x=$(cat <<%sEOF%s\n%s\nEOF\n)\n' "'" "'" "$PROMO")"

# ...and a redirection into a process substitution feeds it to a shell while
# containing no pipe for the old check to find.
check deny  "$SB_PASS"  "heredoc redirected into a shell" \
  "$(printf 'cat <<%sEOF%s > >(bash)\n%s\nEOF\n' "'" "'" "$PROMO")"

# The --undo exemption read the whole line. The inner substitution runs
# first and promotes before any of it is judged.
check deny  "$SB_PASS"  "--undo with a nested promotion" \
  'gh pr ready $(gh pr ready 2) --undo'

# Three callers the old roster did not name. Each is caught by the checks
# further down; they simply never reached them, because a missing caller was
# read as proof that nothing could be called.
check deny  "$SB_PASS"  "an absolute path to gh"          "/usr/bin/$PROMO"
check deny  "$SB_PASS"  "a quoted command name"           "\"gh\" api repos/dfinity/imcp2/pulls/1/${ENDPOINT} -X POST"
check deny  "$SB_PASS"  "an HTTP client that is not gh" \
  "python3 -c 'import urllib.request; urllib.request.urlopen(\"https://api.github.com/repos/dfinity/imcp2/pulls/1/${ENDPOINT}\")'"

# ...and the inertness test must not start denying ordinary mentions.
check allow "$SB_BLOCK" "an absolute path to grep"        "/usr/bin/grep -r ${ENDPOINT} ."
# These two asserted `allow` when they were written, on the assumption that
# awk and sed are inert. They are not — see the round-seven section below —
# so the expectation is now `deny`. Searching a file for the endpoint is
# still allowed; it just has to be done with a tool that cannot execute.
check deny  "$SB_PASS"  "awk over a file mentioning it"   "awk '/${ENDPOINT}/ {print}' notes.md"
check deny  "$SB_PASS"  "sed over a file mentioning it"   "sed -n '/${ENDPOINT}/p' notes.md"

echo
echo "round-five bypasses (gates all pass):"
# One segment of exactly the permitted shape, nothing left over — and the
# substitution still runs before the promotion it sits inside, replacing the
# head the gates were read against.
check deny  "$SB_PASS"  "a substitution inside an argument" \
  "$PROMO -H \"X-Preflight: \$(git push)\""
check deny  "$SB_PASS"  "a backtick substitution in an argument" \
  "$PROMO -H \"X-Preflight: \`git push\`\""

echo
echo "round-six: an operator that opens no heredoc at all:"
# Verified against bash, not assumed: `cat /dev/null # <<EOF` runs the next
# line, while the scanner was dropping it as a body.
check deny  "$SB_PASS"  "a commented heredoc opener" \
  "$(printf 'cat /dev/null # <<%sEOF%s\n%s\n' "'" "'" "$PROMO")"

# The companion claim — that an UNTERMINATED heredoc is a bypass — is not
# true, and this pins the behaviour so a later "fix" does not break it. Bash
# warns and treats everything to end-of-file as the body, so the promotion
# never runs; it is written to the file. Checked by running it: the command
# landed in the output file rather than executing. Allowing it is correct.
check allow "$SB_BLOCK" "an unterminated heredoc body" \
  "$(printf 'cat > f <<%sEOF%s\ndocumentation text\n%s\n' "'" "'" "$PROMO")"

echo
echo "round-seven: the inert list had the same disease, one level down:"
# Four tools that were on the allow-list and can all run a command. Each was
# verified by running it, not read off a manual page.
check deny  "$SB_PASS"  "sed -n 'e CMD' executes CMD" \
  "sed -n 'e $PROMO' <<<x"
check deny  "$SB_PASS"  "awk system() executes" \
  "awk 'BEGIN{system(\"$PROMO\")}'"
check deny  "$SB_PASS"  "a git !alias is a shell command" \
  "git -c alias.p='!$PROMO' p"
check deny  "$SB_PASS"  "sort --compress-program spawns" \
  "sort --compress-program='$PROMO' /dev/null"

# ...and the everyday git command that keeps the list worth having must
# still pass. The subcommand has to follow `git` immediately, which is what
# excludes `-c`, `-C` and --exec-path.
check allow "$SB_BLOCK" "git commit with a message about it" \
  'git commit -m "mark the pr ready for review later"'
check allow "$SB_BLOCK" "git log searching for it"          "git log --grep ${ENDPOINT}"

echo
echo "a bare assignment executes nothing:"
# Found by the guard refusing one of my own commands, not by review. A
# segment that is only variable assignments matched no inert command name,
# so an ordinary script that merely MENTIONS the endpoint was unclassifiable
# and therefore denied.
check allow "$SB_BLOCK" "an assignment beside a grep" \
  "SP=/tmp/work && grep -r ${ENDPOINT} ."
check allow "$SB_BLOCK" "two assignments beside a grep" \
  "A=1 B=2 && grep -r ${ENDPOINT} ."
# ...but an assignment must not launder a real promotion.
check deny  "$SB_PASS"  "an assignment beside a promotion" "SP=/tmp/work && $PROMO"

echo
echo "one pull request, two spellings:"
# The hook lower-cases each target before de-duplicating them, because GitHub
# resolves owner/repo case-insensitively. Without that, these are two targets:
# the same pull request gate-checked twice, and two spellings of one
# repository that any later per-repository logic would treat as unrelated.
rl_log="$tmp/sb-repolog/.github/scripts/repos.log"
rm -f "$rl_log"
rl_got="$(decide "$SB_REPOLOG" \
  "gh api repos/DFINITY/imcp2/pulls/1/ccr/ready_for_review -X POST && gh api repos/dfinity/imcp2/pulls/1/ccr/ready_for_review -X POST")"
rl_lines="$(grep -c . "$rl_log" 2>/dev/null || echo 0)"
rl_slug="$(head -1 "$rl_log" 2>/dev/null || true)"
if [ "$rl_got" = allow ] && [ "$rl_lines" = 1 ] && [ "$rl_slug" = "dfinity/imcp2" ]; then
  pass=$((pass + 1)); printf '  ok    allow   two spellings are one target (%s)\n' "$rl_slug"
else
  fail=$((fail + 1))
  printf '  FAIL  two spellings are one target: decision=%s checks=%s slug=%s\n' \
    "$rl_got" "$rl_lines" "$rl_slug"
fi

echo
printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
