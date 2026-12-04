#!/usr/bin/env bash
#
# Check the four gates that must hold before a draft pull request is promoted
# to "ready for review" and the code owners are pulled in.
#
#   1. copilot_review   Copilot has reviewed *this* head commit.
#   2. no_conflicts     The branch merges into its base without conflict.
#   3. ci_green         Every check run on the head commit has finished green.
#   4. threads_resolved No review thread is still open.
#
# Why a script and not four ad-hoc `gh api` calls at the keyboard. The gates
# are only worth anything if they are checked the same way every time: the
# failure mode this guards against is an agent that checks three of them,
# reads a `null` as a pass, and promotes a branch that does not build. Each
# gate below therefore has exactly one definition, and "unknown" is never a
# pass.
#
# Why `commit_id` and not "has Copilot ever reviewed this PR". A review of an
# earlier push says nothing about the code a code owner is about to read. The
# Copilot gate matches the review's `commit_id` against the PR's current head,
# so a push after the review re-opens the gate — which mirrors what the
# organisation ruleset does on its side (`review_on_push: true`).
#
# Usage: pr-gates.sh [options] <pr-number>
#
#   --repo OWNER/REPO   Default: $GITHUB_REPOSITORY, else the `origin` remote.
#   --json              Emit only the JSON verdict (for hooks and workflows).
#   --allow-no-ci       Treat "no check runs at all" as green instead of a
#                       block. Only for repositories that genuinely have no CI.
#                       It does not override PR_GATES_REQUIRED_CHECKS: a named
#                       check that has not reported still blocks.
#   --mergeable-retries N
#                       How many times to re-poll a `null` mergeable before
#                       giving up (default 5, ~2s apart). GitHub computes the
#                       merge state asynchronously, so a `null` right after a
#                       push means "not known yet", never "no conflict".
#
# Environment:
#   PR_GATES_CI_EXCLUDE       Check runs to keep out of the CI gate (regex).
#   PR_GATES_REQUIRED_CHECKS  Comma-separated check-run names that MUST have
#                             reported successfully. Use this where "every
#                             check present is green" is too weak a promise,
#                             e.g. where CI can be slow to register at all.
#
# Exit: 0 all four gates pass, 1 at least one blocks, 2 usage or API error.

set -euo pipefail

REPO="${GITHUB_REPOSITORY:-}"
JSON_ONLY=0
ALLOW_NO_CI=0
MERGEABLE_RETRIES=5
PR=""

COPILOT_LOGIN="copilot-pull-request-reviewer[bot]"

die() { printf '%s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:-}"; shift 2 ;;
    --json) JSON_ONLY=1; shift ;;
    --allow-no-ci) ALLOW_NO_CI=1; shift ;;
    --mergeable-retries) MERGEABLE_RETRIES="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "pr-gates.sh: unknown option $1" ;;
    *) PR="$1"; shift ;;
  esac
done

[ -n "$PR" ] || die "pr-gates.sh: a pull request number is required (see --help)"
case "$PR" in (*[!0-9]*|'') die "pr-gates.sh: '$PR' is not a pull request number" ;; esac

if [ -z "$REPO" ]; then
  origin="$(git remote get-url origin 2>/dev/null || true)"
  REPO="$(printf '%s' "$origin" | sed -n 's#.*github\.com[:/]\([^/]*/[^/]*\)$#\1#p' | sed 's/\.git$//')"
fi
[ -n "$REPO" ] || die "pr-gates.sh: could not determine the repository; pass --repo OWNER/REPO"

# GitHub resolves owner and repository names case-insensitively: DFINITY/imcp2
# and dfinity/imcp2 are one repository, and the API returns the canonical
# spelling for either. So anything that KEYS on the slug has to compare
# case-insensitively as well, or a capitalised --repo selects a different
# configuration for the same repository. That is not hypothetical: it dropped
# this repository's six required checks, and the CI gate then passed on a lone
# green check with the build and test jobs not yet registered. Normalised once,
# here, above everything that reads $REPO, rather than at each comparison --
# one comparison written literally later is all it takes to reopen.
REPO="$(printf '%s' "$REPO" | tr '[:upper:]' '[:lower:]')"

# Check runs that are not CI and must not be judged as CI. Copilot's own check
# run sits on the head commit like any other, and it is `in_progress` for as
# long as the review is being written — folding that into the CI gate would
# report "CI pending" when the truth is "the Copilot gate is pending". It is
# excluded here and judged by gate 1 instead.
CI_EXCLUDE="${PR_GATES_CI_EXCLUDE:-^copilot-pull-request-reviewer$}"

# Checks that are no evidence about the code, for gate 3 only. Copilot's own
# review check run belongs to gate 1 (CI_EXCLUDE above). The job that
# REQUESTS that review compiles nothing and tests nothing, yet reports
# success within seconds of a push — early enough to be the only green check
# on a commit whose build has not registered. Keeping it out of CI_EXCLUDE
# matters: gate 1 identifies Copilot's check run with that pattern, and
# folding the requester in would make the requester look like the review.
CI_IGNORE="${PR_GATES_CI_IGNORE:-^Request a Copilot review$}"
CI_SKIP="(${CI_EXCLUDE})|(${CI_IGNORE})"

# Repository defaults live beside this script, so the gate checker carries
# them wherever it is called from — including the promotion hook, which
# passes no environment at all. Sourced HERE, below the argument loop,
# because a default that describes one repository must not be applied to
# another: this checker is routinely pointed at a different repository, and
# $REPO is what a conf keys its defaults on. An explicit PR_GATES_* in the
# environment still wins, the empty string included, because the conf
# assigns with `=` (set only when unset) rather than `:=`.
_conf="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pr-gates.conf"
# shellcheck source=/dev/null
[ -f "$_conf" ] && . "$_conf"

# Checks that must have reported, named explicitly. Empty by default: most
# repositories do not need it, and a wrong list here blocks every promotion.
REQUIRED_CHECKS="${PR_GATES_REQUIRED_CHECKS:-}"

command -v gh >/dev/null || die "pr-gates.sh: gh is not installed"
command -v jq >/dev/null || die "pr-gates.sh: jq is not installed"

# Page explicitly. `gh api --paginate` has been observed to stop after the
# first page without saying so, which on the threads gate would silently
# report "all resolved" for a PR whose open threads are on page two.
# $2 is a jq expression selecting the array out of the response, for the
# endpoints that wrap it in an object (`check-runs` returns
# `{total_count, check_runs: [...]}`, not a bare array). Defaults to `.`.
api_paged() {
  local path="$1" pick="${2:-.}" sep page=1 out='[]' chunk n
  case "$path" in (*\?*) sep='&' ;; (*) sep='?' ;; esac
  while :; do
    chunk="$(gh api "${path}${sep}per_page=100&page=${page}")" || return 1
    chunk="$(jq -c "${pick} // []" <<<"$chunk")"
    n="$(jq 'length' <<<"$chunk")"
    [ "$n" -eq 0 ] && break
    out="$(printf '%s%s' "$out" "$chunk" | jq -sc 'add')"
    [ "$n" -lt 100 ] && break
    page=$((page + 1))
    [ "$page" -gt 50 ] && break
  done
  printf '%s' "$out"
}

pr_json="$(gh api "repos/${REPO}/pulls/${PR}")" || die "pr-gates.sh: cannot read ${REPO}#${PR}"

HEAD_SHA="$(jq -r '.head.sha' <<<"$pr_json")"
BASE_REF="$(jq -r '.base.ref' <<<"$pr_json")"
IS_DRAFT="$(jq -r '.draft' <<<"$pr_json")"
PR_STATE="$(jq -r '.state' <<<"$pr_json")"

# ---------------------------------------------------------------- gate 2 ----
# Conflicts. Re-poll while `mergeable` is null: GitHub kicks off the merge
# computation when asked, so the first read after a push is routinely null and
# the second is the answer. Exhausting the retries is reported as `unknown`,
# which blocks — a gate that cannot be evaluated is not a gate that passed.
mergeable="$(jq -r '.mergeable' <<<"$pr_json")"
mergeable_state="$(jq -r '.mergeable_state' <<<"$pr_json")"
tries=0
while [ "$mergeable" = "null" ] && [ "$tries" -lt "$MERGEABLE_RETRIES" ]; do
  sleep 2
  tries=$((tries + 1))
  pr_json="$(gh api "repos/${REPO}/pulls/${PR}")" || break
  mergeable="$(jq -r '.mergeable' <<<"$pr_json")"
  mergeable_state="$(jq -r '.mergeable_state' <<<"$pr_json")"
done

case "$mergeable" in
  true)  g2_pass=true;  g2_state=ok;      g2_detail="merges into ${BASE_REF} cleanly (mergeable_state: ${mergeable_state})" ;;
  false) g2_pass=false; g2_state=conflict; g2_detail="conflicts with ${BASE_REF} (mergeable_state: ${mergeable_state}); rebase or merge ${BASE_REF} and push" ;;
  *)     g2_pass=false; g2_state=unknown;  g2_detail="GitHub has not finished computing the merge state after ${MERGEABLE_RETRIES} polls; re-run before promoting" ;;
esac

# ---------------------------------------------------------------- gate 1 ----
# Copilot. Pass only on a review whose commit_id is the current head. A
# pending request is reported separately from a missing one: "the review is
# being written" and "nobody asked for a review" need different next steps.
reviews="$(api_paged "repos/${REPO}/pulls/${PR}/reviews")" || die "pr-gates.sh: cannot read reviews"
copilot_at_head="$(jq --arg sha "$HEAD_SHA" --arg who "$COPILOT_LOGIN" \
  '[.[] | select(.user.login == $who and .commit_id == $sha)] | length' <<<"$reviews")"
copilot_any="$(jq --arg who "$COPILOT_LOGIN" '[.[] | select(.user.login == $who)] | length' <<<"$reviews")"
copilot_last_sha="$(jq -r --arg who "$COPILOT_LOGIN" \
  '[.[] | select(.user.login == $who)] | last | .commit_id // "none"' <<<"$reviews")"

requested="$(gh api "repos/${REPO}/pulls/${PR}/requested_reviewers")" || requested='{"users":[],"teams":[]}'
copilot_requested="$(jq '[.users[]? | select(.login | test("copilot"; "i"))] | length' <<<"$requested")"

# Copilot's own check run on the head commit: `in_progress` is the clearest
# live signal that a review was accepted and is still being written.
checks="$(api_paged "repos/${REPO}/commits/${HEAD_SHA}/check-runs" '.check_runs')" || die "pr-gates.sh: cannot read check runs"
copilot_check_status="$(jq -r --arg re "$CI_EXCLUDE" \
  '[.[] | select(.name | test($re))] | last | .status // "none"' <<<"$checks")"

# Is a request outstanding? `requested_reviewers` drops Copilot almost
# immediately, so the timeline is the only place an accepted-but-not-started
# request stays visible. It is outstanding when the newest Copilot reviewer
# event is a `review_requested` rather than a `review_request_removed` and no
# Copilot review has been submitted since.
#
# This is wording, not a verdict. Measured here: a request sat nineteen
# minutes with no check run on any commit before Copilot picked it up — long
# enough to look wedged, and it was not. The gate therefore never tries to
# judge a queued request dead; it reports accurately and keeps blocking,
# which is the same answer either way.
timeline="$(api_paged "repos/${REPO}/issues/${PR}/timeline")" || timeline='[]'
copilot_req_at="$(jq -r '
  [ .[] | select(.event == "review_requested" or .event == "review_request_removed")
        | select((.requested_reviewer.login // "") | ascii_downcase | test("copilot")) ]
  | sort_by(.created_at) | last
  | if . == null or .event != "review_requested" then "" else .created_at end' <<<"$timeline")"
copilot_rev_at="$(jq -r --arg who "$COPILOT_LOGIN" \
  '[ .[] | select(.user.login == $who) | .submitted_at // empty ] | sort | last // ""' <<<"$reviews")"

copilot_outstanding=false
if [ -n "$copilot_req_at" ] && { [ -z "$copilot_rev_at" ] || [ "$copilot_req_at" \> "$copilot_rev_at" ]; }; then
  copilot_outstanding=true
fi

if [ "$copilot_at_head" -gt 0 ]; then
  g1_pass=true; g1_state=ok
  g1_detail="Copilot reviewed ${HEAD_SHA:0:7} (${copilot_at_head} review(s) on this commit)"
elif [ "$copilot_check_status" = "in_progress" ] || [ "$copilot_check_status" = "queued" ]; then
  g1_pass=false; g1_state=pending
  g1_detail="a Copilot review of ${HEAD_SHA:0:7} is being written; wait for it rather than re-requesting"
elif [ "$copilot_requested" -gt 0 ] || [ "$copilot_outstanding" = true ]; then
  g1_pass=false; g1_state=pending
  g1_detail="a Copilot review requested${copilot_req_at:+ at ${copilot_req_at}} has not started on ${HEAD_SHA:0:7} yet; it can queue for many minutes, and re-requesting only returns 409 until it lands"
elif [ "$copilot_any" -gt 0 ]; then
  g1_pass=false; g1_state=stale
  g1_detail="Copilot last reviewed ${copilot_last_sha:0:7}, not the current head ${HEAD_SHA:0:7}; request a review of the new push"
else
  g1_pass=false; g1_state=missing
  g1_detail="Copilot has never reviewed this pull request; request one"
fi

# ---------------------------------------------------------------- gate 3 ----
# CI. `neutral` and `skipped` pass: a job that correctly declined to run (a
# path filter, a release-only job) is not a failure. Anything unfinished is
# `pending`, which blocks — promoting on a half-finished run is the same
# mistake as promoting on a null mergeable.
ci_total="$(jq --arg re "$CI_SKIP" '[.[] | select(.name | test($re) | not)] | length' <<<"$checks")"
ci_failed="$(jq -c --arg re "$CI_SKIP" \
  '[.[] | select(.name | test($re) | not)
        | select(.status == "completed" and (.conclusion | IN("success","neutral","skipped") | not))
        | {name, conclusion, url: .html_url}]' <<<"$checks")"
ci_running="$(jq -c --arg re "$CI_SKIP" \
  '[.[] | select(.name | test($re) | not) | select(.status != "completed") | {name, status}]' <<<"$checks")"
n_failed="$(jq 'length' <<<"$ci_failed")"
n_running="$(jq 'length' <<<"$ci_running")"

# How many checks actually RAN, as opposed to merely existing. A `skipped`
# check reports that a job declined to run, which is no evidence at all about
# this commit — so counting it as CI lets one unrelated skipped job stand in
# for a whole test suite that has not started. That is a real race: the
# draft-review workflow can finish and report `skipped` seconds before the CI
# workflow registers its first check run.
ci_ran="$(jq --arg re "$CI_SKIP" \
  '[.[] | select(.name | test($re) | not)
        | select(.status == "completed" and .conclusion != "skipped")] | length' <<<"$checks")"

# Named checks that have not reported successfully, when the caller pinned a
# list. Absence is the point: this catches a check that never registered,
# which no amount of looking at the checks that DID register can reveal.
missing_required=""
if [ -n "$REQUIRED_CHECKS" ]; then
  missing_required="$(jq -r --arg want "$REQUIRED_CHECKS" '
    ($want | split(",") | map(sub("^\\s+";"") | sub("\\s+$";"")) | map(select(. != ""))) as $req
    | . as $runs
    | [ $req[] | . as $r
        | select( [ $runs[] | select(.name == $r and .status == "completed"
                            and (.conclusion | IN("success","neutral"))) ] | length == 0 ) ]
    | join(", ")' <<<"$checks")"
fi

# Legacy commit statuses (not check runs) still gate some repositories.
#
# A failed read is NOT an empty list. Defaulting to `{"statuses":[]}` on error
# would make an unreachable API look like "this repo has no commit statuses",
# and with the check runs green that silently passes the CI gate on evidence
# nobody could read.
status_read_failed=0
if status_json="$(gh api "repos/${REPO}/commits/${HEAD_SHA}/status")"; then
  status_state="$(jq -r '.state' <<<"$status_json")"
  status_count="$(jq '.statuses | length' <<<"$status_json")"
else
  status_read_failed=1
  status_state="unknown"
  status_count=0
fi

if [ "$status_read_failed" -eq 1 ]; then
  g3_pass=false; g3_state=unknown
  g3_detail="the commit-status API could not be read for ${HEAD_SHA:0:7}; CI cannot be confirmed green"
elif [ "$n_failed" -gt 0 ]; then
  g3_pass=false; g3_state=failing
  g3_detail="$(jq -r 'map("\(.name) → \(.conclusion)") | join(", ")' <<<"$ci_failed")"
elif [ "$n_running" -gt 0 ]; then
  g3_pass=false; g3_state=pending
  g3_detail="$(jq -r 'map("\(.name) → \(.status)") | join(", ")' <<<"$ci_running")"
elif [ "$status_count" -gt 0 ] && [ "$status_state" != "success" ]; then
  g3_pass=false; g3_state=failing
  g3_detail="commit status is ${status_state}"
# Ahead of the no-checks branch on purpose. --allow-no-ci means "this
# repository has no CI"; a named required check that has not reported is the
# very race the list exists to catch, so a repository that declares required
# checks cannot wave them away from the command line. Scoping the conf to its
# own repository is what keeps that from reaching across to other ones.
elif [ -n "$missing_required" ]; then
  g3_pass=false; g3_state=missing_checks
  g3_detail="required check(s) have not reported successfully on ${HEAD_SHA:0:7}: ${missing_required}"
elif [ "$ci_ran" -eq 0 ] && [ "$status_count" -eq 0 ]; then
  if [ "$ALLOW_NO_CI" -eq 1 ]; then
    g3_pass=true; g3_state=none; g3_detail="no checks ran (--allow-no-ci)"
  elif [ "$ci_total" -eq 0 ]; then
    g3_pass=false; g3_state=none
    g3_detail="no check runs on ${HEAD_SHA:0:7}; CI may not have started yet"
  else
    g3_pass=false; g3_state=none
    g3_detail="${ci_total} check run(s) on ${HEAD_SHA:0:7} but none of them ran (all skipped); CI may not have started yet"
  fi
else
  g3_pass=true; g3_state=ok
  g3_detail="${ci_ran} of ${ci_total} check run(s) ran and are green on ${HEAD_SHA:0:7}"
fi

# ---------------------------------------------------------------- gate 4 ----
# Threads. This endpoint returns every thread in one response and ignores
# per_page/page, so it is fetched once and NOT paged — asking for page 2
# returns page 1 again, which a paging loop would read as "more threads".
#
# An outdated thread still counts as open. The diff moving underneath a
# comment does not answer it, and "it went outdated" is exactly how a real
# finding gets lost.
threads="$(gh api "repos/${REPO}/pulls/${PR}/ccr/review_threads")" || die "pr-gates.sh: cannot read review threads"

# Via a file, not --argjson: a busy pull request's comment bodies run to
# hundreds of kilobytes and overflow the argument list.
comments_file="$(mktemp)"
trap 'rm -f "$comments_file"' EXIT
api_paged "repos/${REPO}/pulls/${PR}/comments" > "$comments_file" || printf '[]' > "$comments_file"

open_threads="$(jq -c --slurpfile cf "$comments_file" '
  ($cf[0] // []) as $c
  | [ .[] | select(.resolved == false)
          | . as $t
          | ($c | map(select(.id == $t.comment_ids[0])) | first) as $first
          | { path: $t.path,
              line: $t.line,
              outdated: $t.outdated,
              comment_id: $t.comment_ids[0],
              replies: (($t.comment_ids | length) - 1),
              author: ($first.user.login // "unknown"),
              excerpt: (($first.body // "") | gsub("\\s+"; " ") | .[0:160]) } ]' <<<"$threads")"
n_threads="$(jq 'length' <<<"$threads")"
n_open="$(jq 'length' <<<"$open_threads")"

if [ "$n_open" -eq 0 ]; then
  g4_pass=true; g4_state=ok; g4_detail="all ${n_threads} review thread(s) resolved"
else
  g4_pass=false; g4_state=open
  g4_detail="${n_open} of ${n_threads} thread(s) still open"
fi

# ------------------------------------------------------------------ verdict --
blocking="$(jq -cn \
  --argjson a "$([ "$g1_pass" = true ] && echo true || echo false)" \
  --argjson b "$([ "$g2_pass" = true ] && echo true || echo false)" \
  --argjson c "$([ "$g3_pass" = true ] && echo true || echo false)" \
  --argjson d "$([ "$g4_pass" = true ] && echo true || echo false)" \
  '[ {k:"copilot_review",v:$a}, {k:"no_conflicts",v:$b},
     {k:"ci_green",v:$c}, {k:"threads_resolved",v:$d} ]
   | map(select(.v == false) | .k)')"

all_pass=false
[ "$(jq 'length' <<<"$blocking")" -eq 0 ] && all_pass=true

# Re-read the head before reporting a pass. Everything above was read over
# several API calls — and the mergeable retries alone can span ten seconds —
# so a push mid-run leaves the Copilot and CI gates describing a commit that
# is no longer the head. Without this, the script can hand back a clean
# verdict for code that was never reviewed or tested. It can only ever turn a
# pass into a block, never the reverse.
if [ "$all_pass" = true ]; then
  if ! final_json="$(gh api "repos/${REPO}/pulls/${PR}")"; then
    all_pass=false
    blocking='["head_unchanged"]'
    g1_pass=false; g1_state=unknown
    g1_detail="could not re-read the pull request to confirm it had not moved during the check"
  else
    head_now="$(jq -r '.head.sha' <<<"$final_json")"
    merge_now="$(jq -r '.mergeable' <<<"$final_json")"
    if [ "$head_now" != "$HEAD_SHA" ]; then
      all_pass=false
      blocking='["head_unchanged"]'
      g1_pass=false; g1_state=stale
      g1_detail="the head moved from ${HEAD_SHA:0:7} to ${head_now:0:7} while the gates were being checked; re-run against the new commit"
    elif [ "$merge_now" != "true" ]; then
      # The BASE can advance without the head changing, and a merge that was
      # clean when gate 2 ran may not be any more. Re-reading only the head
      # would hand back all_pass for a branch that now conflicts.
      all_pass=false
      blocking='["no_conflicts"]'
      g2_pass=false
      if [ "$merge_now" = "false" ]; then
        g2_state=conflict
        g2_detail="${BASE_REF} advanced while the gates were being checked and the branch now conflicts; merge ${BASE_REF} and push"
      else
        g2_state=unknown
        g2_detail="the merge state became unknown while the gates were being checked (${BASE_REF} moved); re-run before promoting"
      fi
    fi
  fi
fi

verdict="$(jq -n \
  --arg repo "$REPO" --argjson pr "$PR" --arg sha "$HEAD_SHA" --arg base "$BASE_REF" \
  --argjson draft "$IS_DRAFT" --arg state "$PR_STATE" \
  --argjson g1p "$g1_pass" --arg g1s "$g1_state" --arg g1d "$g1_detail" \
  --argjson g2p "$g2_pass" --arg g2s "$g2_state" --arg g2d "$g2_detail" \
  --argjson g3p "$g3_pass" --arg g3s "$g3_state" --arg g3d "$g3_detail" \
  --argjson g4p "$g4_pass" --arg g4s "$g4_state" --arg g4d "$g4_detail" \
  --argjson open "$open_threads" --argjson blocking "$blocking" --argjson all "$all_pass" '
  { repo: $repo, pr: $pr, head_sha: $sha, base: $base, draft: $draft, state: $state,
    gates: {
      copilot_review:   { pass: $g1p, state: $g1s, detail: $g1d },
      no_conflicts:     { pass: $g2p, state: $g2s, detail: $g2d },
      ci_green:         { pass: $g3p, state: $g3s, detail: $g3d },
      threads_resolved: { pass: $g4p, state: $g4s, detail: $g4d }
    },
    open_threads: $open, blocking: $blocking, all_pass: $all }')"

if [ "$JSON_ONLY" -eq 1 ]; then
  printf '%s\n' "$verdict"
else
  printf '%s#%s  %s  head %s  (draft: %s)\n\n' "$REPO" "$PR" "$(jq -r '.state' <<<"$verdict")" "${HEAD_SHA:0:7}" "$IS_DRAFT"
  jq -r '.gates | to_entries[] | "  \(if .value.pass then "PASS" else "BLOCK" end)  \(.key)\n         \(.value.detail)"' <<<"$verdict"
  if [ "$n_open" -gt 0 ]; then
    printf '\n  open threads:\n'
    jq -r '.open_threads[] | "    - \(.path):\(.line // "?")  by \(.author)\(if .outdated then " (outdated)" else "" end)  comment \(.comment_id)\n      \(.excerpt)"' <<<"$verdict"
  fi
  printf '\n'
  if [ "$all_pass" = true ]; then
    printf '  => all four gates pass; this pull request may be promoted.\n'
  else
    printf '  => blocked by: %s\n' "$(jq -r '.blocking | join(", ")' <<<"$verdict")"
  fi
fi

[ "$all_pass" = true ] && exit 0 || exit 1
