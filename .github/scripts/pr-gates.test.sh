#!/usr/bin/env bash
#
# Tests for .github/scripts/pr-gates.sh and
# .github/scripts/pr-request-copilot-review.sh.
#
# The gate checker decides whether a pull request may be promoted to code
# owners. Its failure mode is silent and expensive: a gate that reads an
# unknown as a pass looks exactly like a gate that checked and approved.
# Every case below that asserts a BLOCK is guarding one of those, and several
# of them are fixes for fail-opens that were live in an earlier version.
#
# Offline and deterministic. `gh` is replaced by a stub that serves canned
# responses from a fixture directory, so these assert the script's own logic
# rather than the state of some live pull request, and they pass on a runner
# with no credentials and no network.
#
# Usage: pr-gates.test.sh
# Exit:  0 all pass, 1 some failed.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATES="${HERE}/pr-gates.sh"
REQUEST="${HERE}/pr-request-copilot-review.sh"
WORKFLOW="${HERE}/../workflows/copilot-review-drafts.yml"
for f in "$GATES" "$REQUEST" "$WORKFLOW"; do
  [ -f "$f" ] || { echo "cannot find $f" >&2; exit 1; }
done
command -v jq >/dev/null || { echo "these tests need jq" >&2; exit 1; }

pass=0; fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

BIN="$tmp/bin"; mkdir -p "$BIN"
FIXTURES="$tmp/fixtures"
COUNTDIR="$tmp/counts"

SHA=1111111111111111111111111111111111111111
SHA2=2222222222222222222222222222222222222222
OLD=9999999999999999999999999999999999999999

# --------------------------------------------------------------- the stub ---
# Serves $FIXTURES keyed by API path, with two extras the tests need:
#   * explicit paging  — `<key>.page<N>.json`, so a response can span pages
#     and prove the checker reads past the first one.
#   * call counting    — `<key>.call<N>.json`, so a value can CHANGE between
#     reads, which is the only way to build the "head moved mid-check" case.
# A `<key>.fail` (or `<key>.call<N>.fail`) makes that read fail, which is how
# the unreadable-API branches are reached.
cat > "$BIN/gh" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail
[ "${1:-}" = "api" ] || { echo "stub gh: only 'api' is supported: $*" >&2; exit 64; }
shift
path=""; jqexpr=""; method="GET"; input=""
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) jqexpr="${2:-}"; shift 2 ;;
    -X) method="${2:-}"; shift 2 ;;
    --input) input="${2:-}"; shift 2 ;;
    -f|-F) shift 2 ;;
    --) shift ;;
    -*) shift ;;
    *) [ -n "$path" ] || path="$1"; shift ;;
  esac
done

base="${path%%\?*}"
query=""; [ "$base" = "$path" ] || query="${path#*\?}"
page=1
case "$query" in *page=*) page="${query##*page=}"; page="${page%%&*}" ;; esac
key="$(printf '%s' "$base" | tr '/' '_')"

mkdir -p "$COUNTDIR"
n=$(( $(cat "$COUNTDIR/$key" 2>/dev/null || echo 0) + 1 ))
printf '%s' "$n" > "$COUNTDIR/$key"

# A POST dispatches on the review effort in the request body, so the ladder
# can be driven level by level.
if [ "$method" = "POST" ]; then
  effort="$(jq -r '.review_effort // "none"' < "$input" 2>/dev/null || echo none)"
  if [ -f "$FIXTURES/effort_${effort}.fail" ]; then
    cat "$FIXTURES/effort_${effort}.fail" >&2; exit 1
  fi
  if [ -f "$FIXTURES/effort_${effort}.json" ]; then
    cat "$FIXTURES/effort_${effort}.json"; exit 0
  fi
  echo "stub gh: no POST fixture for effort '$effort'" >&2; exit 1
fi

serve() { if [ -n "$jqexpr" ]; then jq -r "$jqexpr" < "$1"; else cat "$1"; fi; }

[ -f "$FIXTURES/$key.call$n.fail" ] && { cat "$FIXTURES/$key.call$n.fail" >&2; exit 1; }
[ -f "$FIXTURES/$key.call$n.json" ] && { serve "$FIXTURES/$key.call$n.json"; exit 0; }
[ -f "$FIXTURES/$key.page$page.json" ] && { serve "$FIXTURES/$key.page$page.json"; exit 0; }
[ -f "$FIXTURES/$key.fail" ] && { cat "$FIXTURES/$key.fail" >&2; exit 1; }
[ "$page" = 1 ] && [ -f "$FIXTURES/$key.json" ] && { serve "$FIXTURES/$key.json"; exit 0; }
# Past the last page. `{}` is the shape-neutral "nothing here": the checker
# reads it as an empty array whether or not it unwraps a key out of it.
[ "$page" != 1 ] && { echo '{}'; exit 0; }
echo "stub gh: no fixture for $base (key $key, page $page, call $n)" >&2
exit 1
STUB
chmod +x "$BIN/gh"

export FIXTURES COUNTDIR
PATH="$BIN:$PATH"; export PATH

REPO=o/r
PR=1

# pr-gates.conf supplies this repository's own required checks when the
# variable is UNSET. Every case below drives synthetic fixtures, so it is
# pinned to empty here and set deliberately where it is the subject.
export PR_GATES_REQUIRED_CHECKS=""

# ------------------------------------------------------------- fixtures -----
fx() { printf '%s' "$2" > "$FIXTURES/$1.json"; }            # fx <key> <json>
sha_key() { printf 'repos_%s_commits_%s' "$(rkey)" "$1"; }

# A pull request where all four gates pass. Each scenario starts from this and
# breaks exactly one thing, so a failing assertion names its own cause.
rkey() { printf '%s' "$REPO" | tr '/' '_'; }

scenario() {
  local r; r="$(rkey)"
  rm -rf "$FIXTURES" "$COUNTDIR"; mkdir -p "$FIXTURES" "$COUNTDIR"
  fx "repos_${r}_pulls_1" "$(jq -nc --arg sha "$SHA" \
    '{number:1, state:"open", draft:false, mergeable:true, mergeable_state:"clean",
      head:{sha:$sha}, base:{ref:"main"}}')"
  fx "repos_${r}_pulls_1_reviews" "$(jq -nc --arg sha "$SHA" \
    '[{user:{login:"copilot-pull-request-reviewer[bot]"}, commit_id:$sha, state:"COMMENTED"}]')"
  fx "repos_${r}_pulls_1_requested_reviewers" '{"users":[],"teams":[]}'
  fx "repos_${r}_issues_1_timeline" '[]'
  fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
    '{total_count:2, check_runs:[
       {name:"test", status:"completed", conclusion:"success", html_url:"u"},
       {name:"fmt",  status:"completed", conclusion:"success", html_url:"u"}]}')"
  fx "$(sha_key "$SHA")_status" '{"state":"success","statuses":[]}'
  fx "repos_${r}_pulls_1_ccr_review_threads" '[]'
  fx "repos_${r}_pulls_1_comments" '[]'
}

gates() {
  local extra=()
  [ "${allow_no_ci:-0}" = 1 ] && extra=(--allow-no-ci)
  bash "$GATES" --repo "$REPO" --json --mergeable-retries 0 "${extra[@]+"${extra[@]}"}" "$PR" 2>"$tmp/err"
}

# check_gate <want-exit> <gate> <want-state> <name>
check_gate() {
  local want_exit="$1" gate="$2" want_state="$3" name="$4" out got_state got_exit
  out="$(gates)"; got_exit=$?
  got_state="$(printf '%s' "$out" | jq -r ".gates.\"$gate\".state // \"<no json>\"" 2>/dev/null)"
  if [ "$got_exit" = "$want_exit" ] && [ "$got_state" = "$want_state" ]; then
    pass=$((pass + 1)); printf '  ok    %-8s exit %s  %s\n' "$got_state" "$got_exit" "$name"
  else
    fail=$((fail + 1))
    printf '  FAIL  %s: want %s/exit %s, got %s/exit %s\n' \
      "$name" "$want_state" "$want_exit" "$got_state" "$got_exit"
    sed -n '1,3p' "$tmp/err" | sed 's/^/        /'
  fi
}

# check_json <jq-filter> <want> <name> — assert on the verdict as a whole.
check_json() {
  local filter="$1" want="$2" name="$3" got
  got="$(gates | jq -r "$filter" 2>/dev/null)"
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1)); printf '  ok    %-8s %s\n' "$got" "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: want %s, got %s\n' "$name" "$want" "$got"
  fi
}

echo "pr-gates.sh"
echo
echo "the happy path:"
scenario
check_gate 0 copilot_review ok "all four gates pass"
scenario
check_json '.all_pass' true "verdict says all_pass"
scenario
check_json '.blocking | length' 0 "nothing is listed as blocking"

echo
echo "gate 1 — Copilot reviewed THIS head, not merely the pull request:"
scenario
fx repos_o_r_pulls_1_reviews "$(jq -nc --arg old "$OLD" \
  '[{user:{login:"copilot-pull-request-reviewer[bot]"}, commit_id:$old, state:"COMMENTED"}]')"
check_gate 1 copilot_review stale "a review of an earlier push does not count"

scenario
fx repos_o_r_pulls_1_reviews '[]'
check_gate 1 copilot_review missing "no Copilot review at all"

scenario
fx repos_o_r_pulls_1_reviews '[]'
fx repos_o_r_pulls_1_requested_reviewers \
  '{"users":[{"login":"Copilot"}],"teams":[]}'
check_gate 1 copilot_review pending "a requested review reads as in flight"

scenario
fx repos_o_r_pulls_1_reviews '[]'
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:2, check_runs:[
     {name:"test", status:"completed", conclusion:"success", html_url:"u"},
     {name:"copilot-pull-request-reviewer", status:"in_progress", conclusion:null, html_url:"u"}]}')"
check_gate 1 copilot_review pending "Copilot's own check run, still running"
# ...and that same in-flight check run must NOT be judged as CI: folding it in
# would report "CI pending" when the truth is "the Copilot gate is pending".
check_json '.gates.ci_green.state' ok "Copilot's check run is excluded from CI"

scenario
fx repos_o_r_pulls_1_reviews "$(jq -nc --arg sha "$SHA" \
  '[{user:{login:"some-human"}, commit_id:$sha, state:"APPROVED"}]')"
check_gate 1 copilot_review missing "a human review is not a Copilot review"

# A request GitHub has accepted but has not started. Nothing else shows it:
# `requested_reviewers` has already dropped Copilot and no check run exists
# yet. Measured on a live pull request this state lasted nineteen minutes
# before the review arrived, so it must read as pending — a gate that called
# it dead would send a human to clear a queue that was working.
scenario
fx repos_o_r_pulls_1_reviews '[]'
fx repos_o_r_issues_1_timeline \
  '[{"event":"review_requested","created_at":"2026-01-01T00:00:00Z","requested_reviewer":{"login":"Copilot"}}]'
check_gate 1 copilot_review pending "an accepted request that has not started yet"

# The same, with an older review on an earlier commit. Still pending, because
# the outstanding request is newer than that review. Reporting `stale` here
# would tell the caller to request again, which only answers 409.
scenario
fx repos_o_r_pulls_1_reviews "$(jq -nc --arg old "$OLD" \
  '[{user:{login:"copilot-pull-request-reviewer[bot]"}, commit_id:$old,
     state:"COMMENTED", submitted_at:"2026-01-01T00:00:00Z"}]')"
fx repos_o_r_issues_1_timeline \
  '[{"event":"review_requested","created_at":"2026-01-02T00:00:00Z","requested_reviewer":{"login":"Copilot"}}]'
check_gate 1 copilot_review pending "a request newer than the last review is still in flight"

# The reverse: a review submitted after the last request consumed it, so the
# gate must fall through to `stale` rather than wait for ever.
scenario
fx repos_o_r_pulls_1_reviews "$(jq -nc --arg old "$OLD" \
  '[{user:{login:"copilot-pull-request-reviewer[bot]"}, commit_id:$old,
     state:"COMMENTED", submitted_at:"2026-01-03T00:00:00Z"}]')"
fx repos_o_r_issues_1_timeline \
  '[{"event":"review_requested","created_at":"2026-01-02T00:00:00Z","requested_reviewer":{"login":"Copilot"}}]'
check_gate 1 copilot_review stale "a review submitted after the request consumed it"

# A withdrawn request is not outstanding.
scenario
fx repos_o_r_pulls_1_reviews '[]'
fx repos_o_r_issues_1_timeline \
  '[{"event":"review_requested","created_at":"2026-01-01T00:00:00Z","requested_reviewer":{"login":"Copilot"}},
    {"event":"review_request_removed","created_at":"2026-01-02T00:00:00Z","requested_reviewer":{"login":"Copilot"}}]'
check_gate 1 copilot_review missing "a withdrawn request does not read as in flight"

# A review requested from a TEAM is not a Copilot request. Counting it would
# make every pull request with code owners look permanently in flight.
scenario
fx repos_o_r_pulls_1_reviews '[]'
fx repos_o_r_issues_1_timeline \
  '[{"event":"review_requested","created_at":"2026-01-01T00:00:00Z","requested_team":{"slug":"sdk"}}]'
check_gate 1 copilot_review missing "a team review request is not a Copilot request"

# An unreadable timeline must not become a pass.
scenario
fx repos_o_r_pulls_1_reviews '[]'
: > "$FIXTURES/repos_o_r_issues_1_timeline.fail"
check_gate 1 copilot_review missing "an unreadable timeline still blocks"

echo
echo "gate 2 — conflicts, where a null is not a no:"
scenario
fx repos_o_r_pulls_1 "$(jq -nc --arg sha "$SHA" \
  '{number:1, state:"open", draft:false, mergeable:false, mergeable_state:"dirty",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_gate 1 no_conflicts conflict "a conflicting branch blocks"

scenario
fx repos_o_r_pulls_1 "$(jq -nc --arg sha "$SHA" \
  '{number:1, state:"open", draft:false, mergeable:null, mergeable_state:"unknown",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_gate 1 no_conflicts unknown "an uncomputed merge state blocks, never passes"

echo
echo "gate 3 — CI, where unfinished and unreadable both block:"
scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:2, check_runs:[
     {name:"test", status:"completed", conclusion:"failure", html_url:"u"},
     {name:"fmt",  status:"completed", conclusion:"success", html_url:"u"}]}')"
check_gate 1 ci_green failing "a red check run blocks"

scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:2, check_runs:[
     {name:"test", status:"in_progress", conclusion:null, html_url:"u"},
     {name:"fmt",  status:"completed", conclusion:"success", html_url:"u"}]}')"
check_gate 1 ci_green pending "a still-running check run blocks"

scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:2, check_runs:[
     {name:"release", status:"completed", conclusion:"skipped", html_url:"u"},
     {name:"nightly", status:"completed", conclusion:"neutral", html_url:"u"}]}')"
check_gate 0 ci_green ok "skipped and neutral are not failures"

scenario
fx "$(sha_key "$SHA")_check-runs" '{"total_count":0,"check_runs":[]}'
check_gate 1 ci_green none "no checks at all blocks by default"

scenario
fx "$(sha_key "$SHA")_check-runs" '{"total_count":0,"check_runs":[]}'
got="$(bash "$GATES" --repo "$REPO" --json --mergeable-retries 0 --allow-no-ci "$PR" \
  | jq -r '.gates.ci_green.pass')"
if [ "$got" = true ]; then
  pass=$((pass + 1)); printf '  ok    true     --allow-no-ci opts out deliberately\n'
else
  fail=$((fail + 1)); printf '  FAIL  --allow-no-ci: want true, got %s\n' "$got"
fi

# The fix: a failed read of the commit-status API is not an empty one.
# Defaulting to `{"statuses":[]}` on error made an unreachable API look like a
# repository with no commit statuses, and with the check runs green that
# passed the CI gate on evidence nobody could read.
scenario
printf 'gh: HTTP 503\n' > "$FIXTURES/$(sha_key "$SHA")_status.fail"
check_gate 1 ci_green unknown "an unreadable commit-status API blocks"

# The fix: `check-runs` wraps its array in an object, and `--paginate` has
# been seen to stop after page 1. Page 1 here is a full 100 green runs; the
# failure is alone on page 2. A checker that stops early, or that cannot
# unwrap the object, reports this pull request green.
scenario
fx "$(sha_key "$SHA")_check-runs.page1" "$(jq -nc \
  '{total_count:101, check_runs:[range(100) |
     {name:"job-\(.)", status:"completed", conclusion:"success", html_url:"u"}]}')"
fx "$(sha_key "$SHA")_check-runs.page2" "$(jq -nc \
  '{total_count:101, check_runs:[
     {name:"flaky", status:"completed", conclusion:"failure", html_url:"u"}]}')"
check_gate 1 ci_green failing "a failure alone on page 2 is still found"
scenario
fx "$(sha_key "$SHA")_check-runs.page1" "$(jq -nc \
  '{total_count:101, check_runs:[range(100) |
     {name:"job-\(.)", status:"completed", conclusion:"success", html_url:"u"}]}')"
fx "$(sha_key "$SHA")_check-runs.page2" "$(jq -nc \
  '{total_count:101, check_runs:[
     {name:"flaky", status:"completed", conclusion:"failure", html_url:"u"}]}')"
check_json '.gates.ci_green.detail' "flaky → failure" "and it is named in the detail"

echo
echo "gate 4 — threads, where outdated is not answered:"
scenario
fx repos_o_r_pulls_1_ccr_review_threads "$(jq -nc \
  '[{resolved:false, outdated:false, path:"a.sh", line:10, comment_ids:[7]}]')"
fx repos_o_r_pulls_1_comments "$(jq -nc \
  '[{id:7, user:{login:"copilot-pull-request-reviewer[bot]"}, body:"this leaks a file descriptor"}]')"
check_gate 1 threads_resolved open "an open thread blocks"
scenario
fx repos_o_r_pulls_1_ccr_review_threads "$(jq -nc \
  '[{resolved:false, outdated:false, path:"a.sh", line:10, comment_ids:[7]}]')"
fx repos_o_r_pulls_1_comments "$(jq -nc \
  '[{id:7, user:{login:"copilot-pull-request-reviewer[bot]"}, body:"this leaks a file descriptor"}]')"
check_json '.open_threads[0].excerpt' "this leaks a file descriptor" "the open thread is quoted back"

scenario
fx repos_o_r_pulls_1_ccr_review_threads "$(jq -nc \
  '[{resolved:false, outdated:true, path:"a.sh", line:null, comment_ids:[7]}]')"
check_gate 1 threads_resolved open "an OUTDATED open thread still blocks"

scenario
fx repos_o_r_pulls_1_ccr_review_threads "$(jq -nc \
  '[{resolved:true, outdated:false, path:"a.sh", line:10, comment_ids:[7]},
    {resolved:true, outdated:true,  path:"b.sh", line:3,  comment_ids:[8]}]')"
check_gate 0 threads_resolved ok "resolved threads pass"

# A failed read of the comments is not a crash and not a pass: the thread is
# still reported, just without its text.
scenario
fx repos_o_r_pulls_1_ccr_review_threads "$(jq -nc \
  '[{resolved:false, outdated:false, path:"a.sh", line:10, comment_ids:[7]}]')"
printf 'gh: HTTP 500\n' > "$FIXTURES/repos_o_r_pulls_1_comments.fail"
check_gate 1 threads_resolved open "unreadable comments still leave the thread open"

echo
echo "gate 3 — a check that EXISTS is not a check that RAN:"
# The race this closes: the draft-review workflow finishes and reports
# `skipped` seconds before the CI workflow registers its first check run.
# "Every check present is green" is then perfectly true and means nothing,
# so one unrelated skipped job stood in for a whole test suite.
scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:1, check_runs:[
     {name:"Request a Copilot review", status:"completed", conclusion:"skipped", html_url:"u"}]}')"
check_gate 1 ci_green none "one skipped check is not CI having run"

scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:1, check_runs:[
     {name:"Request a Copilot review", status:"completed", conclusion:"skipped", html_url:"u"}]}')"
got="$(bash "$GATES" --repo "$REPO" --json --mergeable-retries 0 --allow-no-ci "$PR" \
  | jq -r '.gates.ci_green.pass')"
if [ "$got" = true ]; then
  pass=$((pass + 1)); printf '  ok    true     --allow-no-ci still opts out\n'
else
  fail=$((fail + 1)); printf '  FAIL  --allow-no-ci with only skipped: want true, got %s\n' "$got"
fi

# A named check that never registered at all. Nothing about the checks that
# DID register can reveal an absent one, so the expected names are the only
# evidence available.
scenario
export PR_GATES_REQUIRED_CHECKS="test,Formatting"
check_gate 1 ci_green missing_checks "a required check that never registered"
export PR_GATES_REQUIRED_CHECKS=""

scenario
export PR_GATES_REQUIRED_CHECKS="test,fmt"
check_gate 0 ci_green ok "required checks all present and green"
export PR_GATES_REQUIRED_CHECKS=""

echo
echo "the head moving mid-check — a pass must describe the commit it checked:"
# Everything above is read over several API calls, and the mergeable retries
# alone can span ten seconds. Without the re-read, a push landing in that
# window produces a clean verdict for code that was never reviewed or tested.
scenario
fx repos_o_r_pulls_1.call2 "$(jq -nc --arg sha "$SHA2" \
  '{number:1, state:"open", draft:false, mergeable:true, mergeable_state:"clean",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_gate 1 copilot_review stale "a push during the check blocks the pass"

scenario
fx repos_o_r_pulls_1.call2 "$(jq -nc --arg sha "$SHA2" \
  '{number:1, state:"open", draft:false, mergeable:true, mergeable_state:"clean",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_json '.blocking[0]' head_unchanged "and it says why"

scenario
printf 'gh: HTTP 502\n' > "$FIXTURES/repos_o_r_pulls_1.call2.fail"
check_gate 1 copilot_review unknown "a head re-read that fails blocks too"

# The BASE can advance without the head moving, so a merge that was clean
# when gate 2 ran may not be by the time the verdict is used. Re-reading only
# the head would hand back a pass for a branch that now conflicts.
scenario
fx repos_o_r_pulls_1.call2 "$(jq -nc --arg sha "$SHA" \
  '{number:1, state:"open", draft:false, mergeable:false, mergeable_state:"dirty",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_gate 1 no_conflicts conflict "the base advancing mid-check blocks"

scenario
fx repos_o_r_pulls_1.call2 "$(jq -nc --arg sha "$SHA" \
  '{number:1, state:"open", draft:false, mergeable:null, mergeable_state:"unknown",
    head:{sha:$sha}, base:{ref:"main"}}')"
check_gate 1 no_conflicts unknown "a merge state that went unknown blocks"

echo
echo "usage — a malformed invocation must not look like a verdict:"
for bad in "" abc -- ; do
  out="$(bash "$GATES" --repo "$REPO" --json ${bad:+"$bad"} 2>/dev/null)"; st=$?
  name="rejects '${bad:-<no pr number>}'"
  if [ "$st" = 2 ]; then
    pass=$((pass + 1)); printf '  ok    exit 2   %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: want exit 2, got %s\n' "$name" "$st"
  fi
done

# --------------------------------------------------------------------------
echo
echo "pr-request-copilot-review.sh"
echo
req() { bash "$REQUEST" --repo "$REPO" --json "$@" "$PR" 2>/dev/null; }
check_req() {  # check_req <want-exit> <jq-filter> <want> <name>
  local want_exit="$1" filter="$2" want="$3" name="$4" out got st
  out="$(req ${5:-})"; st=$?
  got="$(printf '%s' "$out" | jq -r "$filter" 2>/dev/null)"
  if [ "$st" = "$want_exit" ] && [ "$got" = "$want" ]; then
    pass=$((pass + 1)); printf '  ok    %-10s exit %s  %s\n' "$got" "$st" "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: want %s/exit %s, got %s/exit %s\n' \
      "$name" "$want" "$want_exit" "$got" "$st"
  fi
}

INVALID='{"message":"Invalid request.","errors":[{"code":"INVALID_REVIEW_EFFORT"}]}'

scenario
fx effort_max '{"node_id":"RR_x","state":"PENDING"}'
check_req 0 '.effort' max "asks for max by default"

# The ladder steps DOWN when a level is unavailable.
scenario
printf '%s\n' "$INVALID" > "$FIXTURES/effort_max.fail"
fx effort_balanced '{"node_id":"RR_x","state":"PENDING"}'
check_req 0 '.effort' balanced "steps down from max to balanced"

# ...and ONLY down. The fix: walking the whole list from the requested level
# meant `--effort lite` falling back to `max`, spending more review budget
# than the caller asked for — a fallback that escalates is not a fallback.
# `max` is wired to succeed here, so a ladder that climbed would report it.
scenario
printf '%s\n' "$INVALID" > "$FIXTURES/effort_lite.fail"
fx effort_max '{"node_id":"RR_x","state":"PENDING"}'
fx effort_balanced '{"node_id":"RR_x","state":"PENDING"}'
check_req 1 '.error' "no effort level available" "never climbs above the level asked for" "--effort lite"

scenario
printf '%s\n' "$INVALID" > "$FIXTURES/effort_adaptive.fail"
fx effort_lite '{"node_id":"RR_x","state":"PENDING"}'
fx effort_max '{"node_id":"RR_x","state":"PENDING"}'
check_req 0 '.effort' lite "adaptive falls to lite, not to max" "--effort adaptive"

scenario
out="$(bash "$REQUEST" --repo "$REPO" --json --effort bogus "$PR" 2>/dev/null)"; st=$?
if [ "$st" = 2 ]; then
  pass=$((pass + 1)); printf '  ok    exit 2     an unknown effort level is rejected\n'
else
  fail=$((fail + 1)); printf '  FAIL  unknown effort: want exit 2, got %s\n' "$st"
fi

# 409: re-requesting would only queue a duplicate.
scenario
printf '%s\n' '{"message":"A Copilot review is already pending for this pull request."}' \
  > "$FIXTURES/effort_max.fail"
check_req 0 '.already_pending' true "an already-pending review is success, not failure"

# Anything else is a real refusal, reported verbatim rather than guessed at.
scenario
printf '%s\n' '{"message":"Copilot is not available: no license seat."}' \
  > "$FIXTURES/effort_max.fail"
check_req 1 '.requested' false "a genuine refusal fails loudly"

# --------------------------------------------------------------------------
# The workflow step, run as Actions runs it.
#
# The fix under test: a `run:` step starts with `bash -e` already in force,
# and `set -uo pipefail` does not clear errexit. Without an explicit `set +e`,
# a requester that exits non-zero (quota, licensing, rate limit) kills the
# step at the assignment — before the status is read, before the summary is
# written, and before the trailing `exit 0`. The job whose whole promise is
# that it never fails the build would then fail it, turning a Copilot outage
# into a blocked CI gate and a pull request that cannot be promoted.
#
# So the step's own body is extracted from the YAML and executed under
# `bash -e`, rather than asserting that some string appears in the file.
echo
echo "copilot-review-drafts.yml (the step body, under Actions' own bash -e)"
echo
STEP="$tmp/step.sh"
awk '
  !inrun && /^        run: \|[[:space:]]*$/ { inrun = 1; next }
  inrun {
    if ($0 ~ /^[[:space:]]*$/) { print ""; next }
    if ($0 !~ /^          /) { exit }
    print substr($0, 11)
  }' "$WORKFLOW" > "$STEP"

if [ ! -s "$STEP" ]; then
  fail=$((fail + 1))
  printf '  FAIL  could not extract the run: block from %s\n' "$WORKFLOW"
else
  pass=$((pass + 1)); printf '  ok    %-10s extracted the step body (%s lines)\n' "" "$(wc -l < "$STEP")"

  run_step() {  # run_step <requester-exit> <requester-stdout>
    local rc="$1" msg="$2" sb="$tmp/sandbox-$rc"
    rm -rf "$sb"; mkdir -p "$sb/.github/scripts"
    { printf '#!/usr/bin/env bash\n'; printf 'printf %%s\\\\n "%s"\n' "$msg"; printf 'exit %s\n' "$rc"; } \
      > "$sb/.github/scripts/pr-request-copilot-review.sh"
    : > "$sb/summary.md"
    ( cd "$sb" \
      && PR=1 GITHUB_REPOSITORY="$REPO" GITHUB_STEP_SUMMARY="$sb/summary.md" \
         bash -e "$STEP" >/dev/null 2>&1 )
    printf '%s' "$?" > "$sb/exit"
  }

  check_step() {  # check_step <requester-exit> <want-in-summary> <name>
    local rc="$1" want="$2" name="$3" sb="$tmp/sandbox-$1" st
    run_step "$rc" "requested a Copilot review of o/r#1 at effort 'max'"
    st="$(cat "$sb/exit")"
    if [ "$st" = 0 ] && grep -qF "$want" "$sb/summary.md"; then
      pass=$((pass + 1)); printf '  ok    exit 0     %s\n' "$name"
    else
      fail=$((fail + 1))
      printf '  FAIL  %s: step exit %s, summary %s\n' "$name" "$st" \
        "$(grep -qF "$want" "$sb/summary.md" && echo 'ok' || echo "missing: $want")"
    fi
  }

  # Structural, not behavioural: a job `if:` is evaluated by GitHub, and
  # nothing runnable here can exercise it. Asserting the trigger and the skip
  # condition exist at least stops them being dropped silently. Without them,
  # a 409 on a push leaves gate 1 stale with no event ever coming back.
  # Concurrency must be scoped to the JOB. At workflow level the group
  # covers runs the job condition skips, so a human review on the current
  # head cancels a requester still in flight and the skipped replacement
  # does nothing — no review is ever requested.
  if grep -qE '^concurrency:' "$WORKFLOW"; then
    fail=$((fail + 1)); printf '  FAIL  concurrency is workflow-level; it cancels skipped runs\n'
  elif grep -qE '^[[:space:]]+concurrency:' "$WORKFLOW"; then
    pass=$((pass + 1)); printf '  ok    present    concurrency is scoped to the job\n'
  else
    fail=$((fail + 1)); printf '  FAIL  workflow lost its concurrency group\n'
  fi

  for want in 'pull_request_review:' 'github.event.review.commit_id'; do
    if grep -qF "$want" "$WORKFLOW"; then
      pass=$((pass + 1)); printf '  ok    present    workflow keeps %s\n' "$want"
    else
      fail=$((fail + 1)); printf '  FAIL  workflow lost %s\n' "$want"
    fi
  done

  check_step 0 'Effort: `max`'  "a successful request is summarised"
  check_step 1 'Not requested'  "a refused request still exits 0 and explains"
  check_step 2 'Not requested'  "a crashed requester still exits 0 and explains"
fi

echo
echo "repository defaults (pr-gates.conf), with the variable UNSET:"
# The hook calls the gate checker with no environment, so the defaults have
# to come from beside the script. A conf that is empty or garbled would
# silently restore the race it exists to close, so its content is asserted
# rather than assumed.
# The conf keys its defaults on the target repository: an unguarded default
# would demand these job names of a pull request in some other repository
# whose own CI is green. So these cases run as the repository the conf
# describes, and the case after them proves another one is left alone.
CONF_REPO=dfinity/imcp2
conf_checks="$(unset PR_GATES_REQUIRED_CHECKS; REPO="$CONF_REPO"
               . "${HERE}/pr-gates.conf"; printf '%s' "${PR_GATES_REQUIRED_CHECKS:-}")"
if [ -n "$conf_checks" ]; then
  pass=$((pass + 1)); printf '  ok    %-8s pr-gates.conf names %s check(s)\n' "conf" \
    "$(awk -F, '{print NF}' <<<"$conf_checks")"
else
  fail=$((fail + 1)); printf '  FAIL  pr-gates.conf sets no required checks\n'
fi

# Every default present and green: the gate passes on the defaults alone.
export -n PR_GATES_REQUIRED_CHECKS 2>/dev/null || true
unset PR_GATES_REQUIRED_CHECKS
REPO="$CONF_REPO"
scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc --arg names "$conf_checks" \
  '{total_count:0, check_runs:
     ($names | split(",")
      | map({name: ., status:"completed", conclusion:"success", html_url:"u"}))}')"
check_gate 0 ci_green ok "the defaults are read when nothing sets them"

# ...and one of them absent must block, which is the whole point: a job that
# never registered leaves nothing behind for a count of runs to notice.
scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc --arg names "$conf_checks" \
  '{total_count:0, check_runs:
     ($names | split(",") | .[1:]
      | map({name: ., status:"completed", conclusion:"success", html_url:"u"}))}')"
check_gate 1 ci_green missing_checks "a required job that never registered blocks"

# The SAME repository under another spelling must select the same defaults.
# GitHub resolves owner/repo case-insensitively, so --repo DFINITY/imcp2 is
# this repository; a literal comparison dropped all six names for it, and the
# gate then passed on a lone green check with the build not yet registered.
for spelling in DFINITY/imcp2 dfinity/IMCP2 Dfinity/Imcp2; do
  REPO="$CONF_REPO"
  scenario
  fx "$(sha_key "$SHA")_check-runs" "$(jq -nc --arg names "$conf_checks" \
    '{total_count:0, check_runs:
       ($names | split(",") | .[1:]
        | map({name: ., status:"completed", conclusion:"success", html_url:"u"}))}')"
  REPO="$spelling"
  check_gate 1 ci_green missing_checks "$spelling selects the same defaults"
done

# ...and none of that may reach a DIFFERENT repository. Before the conf was
# scoped it was sourced above the argument loop, so --repo had not been read
# yet and these six names were demanded everywhere: a green pull request
# elsewhere blocked on check runs its CI never produces, and --allow-no-ci
# could not clear it because required checks are judged first by design.
REPO=other/repo
scenario
check_gate 0 ci_green ok "another repository does not inherit these defaults"

scenario
fx "$(sha_key "$SHA")_check-runs" '{"total_count":0,"check_runs":[]}'
fx "$(sha_key "$SHA")_status" '{"state":"pending","statuses":[]}'
allow_no_ci=1 check_gate 0 ci_green none "--allow-no-ci works in another repository"

REPO=o/r
export PR_GATES_REQUIRED_CHECKS=""

echo
echo "checks that are not evidence about the code:"
# The job that REQUESTS a Copilot review compiles nothing and tests nothing,
# yet reports success within seconds of a push. Counted as CI, it is the one
# green check on a commit whose build has not registered.
scenario
fx "$(sha_key "$SHA")_check-runs" "$(jq -nc \
  '{total_count:1, check_runs:[
     {name:"Request a Copilot review", status:"completed", conclusion:"success", html_url:"u"}]}')"
check_gate 1 ci_green none "the review requester alone is not green CI"

echo
printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
