#!/usr/bin/env bash
#
# Ask Copilot to review a pull request, at the most thorough effort the
# pull request will accept.
#
# Why this exists. The obvious call does not work and does not say so:
#
#   gh api repos/O/R/pulls/N/requested_reviewers -X POST \
#     -f 'reviewers[]=copilot-pull-request-reviewer[bot]'
#
# returns HTTP 200 with `requested_reviewers` unchanged and empty — a silent
# no-op, for that login and for `Copilot` and `copilot` alike. Copilot is not
# a reviewer you add, and the documented alternative (a GraphQL
# `requestReviews` mutation against the bot's node id) is unavailable to
# agents restricted to the REST API.
#
# The route that does work is a dedicated REST endpoint, usable with nothing
# but `gh api`:
#
#   POST /repos/{owner}/{repo}/pulls/{pull_number}/copilot-code-review
#   { "review_effort": "max" }
#
# Effort levels, confirmed against the API rather than the docs (which link to
# a page that 404s) by sending a deliberately invalid value and reading the
# 422 back: adaptive, lite, balanced, max. `balanced` is the default; `max` is
# the most thorough and is what this script asks for, because a review that a
# code owner is about to rely on is worth the extra budget.
#
# Effort availability is per pull request, not global — the 422 names the
# levels this pull request can have. So an unavailable level is not a failure
# here: the script walks down max → balanced → adaptive → lite rather than
# giving up, and reports which level it got.
#
# Draft pull requests. The organisation ruleset that auto-requests Copilot
# (`copilot_code_review`, `review_on_push: true`) is set with
# `review_draft_pull_requests: false`, so a draft gets no review on its own.
# This endpoint reviews a draft perfectly well when asked explicitly — which
# is what makes the "open as draft, get reviewed, then promote" convention
# work at all.
#
# Usage: pr-request-copilot-review.sh [options] <pr-number>
#
#   --repo OWNER/REPO  Default: $GITHUB_REPOSITORY, else the `origin` remote.
#   --effort LEVEL     Start at this level instead of `max`.
#   --json             Emit the JSON result only.
#
# Exit: 0 requested (or one was already pending), 1 refused, 2 usage error.

set -euo pipefail

REPO="${GITHUB_REPOSITORY:-}"
EFFORT="max"
JSON_ONLY=0
PR=""

# The fallback order, most thorough first. This is a preference order, not a
# strict ranking of depth — what it fixes is the direction of travel: the
# ladder only ever steps DOWN from the level asked for. Walking the whole
# list from the requested level would mean `--effort lite` falling back to
# `max`, spending more review budget than the caller asked for, which is the
# opposite of a fallback.
ALL_EFFORTS="max balanced adaptive lite"

die() { printf '%s\n' "$*" >&2; exit 2; }
say() { [ "$JSON_ONLY" -eq 1 ] || printf '%s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:-}"; shift 2 ;;
    --effort) EFFORT="${2:-}"; shift 2 ;;
    --json) JSON_ONLY=1; shift ;;
    -h|--help) sed -n '2,50p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "pr-request-copilot-review.sh: unknown option $1" ;;
    *) PR="$1"; shift ;;
  esac
done

[ -n "$PR" ] || die "pr-request-copilot-review.sh: a pull request number is required"
case "$PR" in (*[!0-9]*|'') die "pr-request-copilot-review.sh: '$PR' is not a pull request number" ;; esac

if [ -z "$REPO" ]; then
  origin="$(git remote get-url origin 2>/dev/null || true)"
  REPO="$(printf '%s' "$origin" | sed -n 's#.*github\.com[:/]\([^/]*/[^/]*\)$#\1#p' | sed 's/\.git$//')"
fi
[ -n "$REPO" ] || die "pr-request-copilot-review.sh: pass --repo OWNER/REPO"

# Build the ladder: the requested level, then only the levels below it.
ladder=""
for e in $ALL_EFFORTS; do
  if [ "$e" = "$EFFORT" ] || [ -n "$ladder" ]; then
    ladder="${ladder}${ladder:+ }$e"
  fi
done
[ -n "$ladder" ] || die "pr-request-copilot-review.sh: '$EFFORT' is not a known effort level (expected one of: $ALL_EFFORTS)"

body="$(mktemp)"; out="$(mktemp)"
trap 'rm -f "$body" "$out"' EXIT

for effort in $ladder; do
  jq -n --arg e "$effort" '{review_effort: $e}' > "$body"
  if gh api "repos/${REPO}/pulls/${PR}/copilot-code-review" \
       -X POST --input "$body" > "$out" 2>"${out}.err"; then
    say "requested a Copilot review of ${REPO}#${PR} at effort '${effort}'"
    jq -n --arg effort "$effort" --arg repo "$REPO" --argjson pr "$PR" \
          --slurpfile r "$out" \
          '{requested: true, repo: $repo, pr: $pr, effort: $effort, response: ($r[0] // null)}'
    exit 0
  fi

  err="$(cat "${out}.err" "$out" 2>/dev/null || true)"

  # 409: a review of this pull request is already pending. Nothing to do, and
  # re-requesting would only queue a duplicate — treat it as success.
  if printf '%s' "$err" | grep -q 'already pending'; then
    say "a Copilot review of ${REPO}#${PR} is already pending; leaving it alone"
    jq -n --arg repo "$REPO" --argjson pr "$PR" \
          '{requested: false, already_pending: true, repo: $repo, pr: $pr}'
    exit 0
  fi

  # 422 INVALID_REVIEW_EFFORT: this level is not available for this pull
  # request. Step down rather than fail.
  if printf '%s' "$err" | grep -q 'INVALID_REVIEW_EFFORT'; then
    say "effort '${effort}' is not available here; trying the next level down"
    continue
  fi

  # Anything else is a real refusal: quota, licensing, eligibility, rate
  # limit, outage. Report it verbatim rather than guessing.
  say "Copilot refused the request for ${REPO}#${PR}:"
  say "$err"
  jq -n --arg repo "$REPO" --argjson pr "$PR" --arg effort "$effort" --arg err "$err" \
        '{requested: false, repo: $repo, pr: $pr, effort: $effort, error: $err}'
  exit 1
done

say "no Copilot review effort level was available for ${REPO}#${PR}"
jq -n --arg repo "$REPO" --argjson pr "$PR" \
      '{requested: false, repo: $repo, pr: $pr, error: "no effort level available"}'
exit 1
