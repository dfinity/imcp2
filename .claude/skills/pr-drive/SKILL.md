---
name: pr-drive
description: Drive a draft pull request to Ready without a human in the loop — request a Copilot review at max effort, work every review thread to a real answer, check the four promotion gates, and promote only when all four pass. Use when asked to drive, babysit, shepherd or finish a PR, to work through review feedback, or to decide whether a PR is ready for code owners.
---

# Driving a pull request from draft to Ready

The team convention this implements: **open as draft → Copilot reviews → work
through all feedback → promote to Ready → code owners are asked
automatically.** Promotion is the signal that pulls in CODEOWNERS, so it must
mean the pull request is genuinely reviewable — not merely that you have run
out of things you felt like doing.

Promotion is allowed only when **all four** of these hold:

| # | Gate | Passes when |
|---|------|-------------|
| 1 | Copilot has reviewed the current head commit | a Copilot review exists whose `commit_id` is the head SHA |
| 2 | The branch does not conflict with the base | `mergeable == true` |
| 3 | CI is green | every check run on the head SHA finished green |
| 4 | No review thread is still open | every thread is `resolved` |

`.github/scripts/pr-gates.sh` checks all four mechanically. Do not re-derive
them by hand: its whole purpose is that they are checked the same way every
time, and that "unknown" never reads as "pass".

A `PreToolUse` hook (`.claude/hooks/pr-ready-guard.sh`) refuses a promotion
command whose gates do not pass. It is a backstop for your own slips, not
permission to skip the check — and it cannot stop a human clicking the button.

## The loop

### 1. Open as draft, then ask Copilot

```bash
.github/scripts/pr-request-copilot-review.sh --repo {owner}/{repo} <pr>
```

The requester defaults to `max`, the most thorough effort level, and steps
down the ladder (`max → balanced → adaptive → lite`) if a level is not
available for that pull request. A 409 means a review is already pending —
that is success, not an error; never re-request on top of it.

A pending request can be invisible and slow: measured here, one sat nineteen
minutes with no check run on any commit and no Copilot in
`requested_reviewers` before the review arrived. Gate 1 reports it as
`pending` with the time it was requested. Wait for it. Do not escalate to a
human, and do not keep re-requesting — every attempt answers 409, and REST
cannot cancel the request either way.

**Do not** try `requested_reviewers` with `copilot-pull-request-reviewer[bot]`.
It returns HTTP 200 and changes nothing. The script's header comment explains
why and what replaced it.

Asking explicitly matters most on a draft: the organisation ruleset that
auto-requests Copilot is set with `review_draft_pull_requests: false`, so a
draft gets no review unless something asks for one.

### 2. Wait by being woken, not by polling

```
subscribe_pr_activity(owner, repo, pullNumber)
```

Reviews, comments and CI results then arrive as turns of their own. **Never
poll and never `sleep`** waiting for Copilot or CI. Subscribe, finish whatever
else the task needs, and end the turn.

### 3. Read the threads, with their text

`ccr/review_threads` gives resolution state but not bodies, so join it against
the comments:

```bash
gh api repos/{owner}/{repo}/pulls/<pr>/ccr/review_threads
```

```bash
gh api 'repos/{owner}/{repo}/pulls/<pr>/comments?per_page=100&page=1'
```

Page `comments` explicitly (`per_page=100&page=N`) — `--paginate` can stop
after the first page without saying so. `review_threads` is the exception: it
returns everything at once and *ignores* `page`, so asking for page 2 hands
you page 1 again. Fetch it once.

`pr-gates.sh` already prints each open thread with author, path, line and an
excerpt. Start there.

### 4. Triage each open thread — the part that needs judgement

Sort every open thread into exactly one of three buckets.

**(a) Addressed — fix it, say what changed, resolve.**
The comment identifies something real and you can fix it. Change the code,
reply saying specifically what you changed, then resolve. The reply is not a
receipt; it is what the next reader uses to check your work.

```bash
jq -n --arg b "Fixed in <sha>: <what changed, and why that answers the point>." '{body:$b}' > /tmp/reply.json
```

```bash
gh api repos/{owner}/{repo}/pulls/<pr>/comments/<comment_id>/replies -X POST --input /tmp/reply.json
```

```bash
gh api repos/{owner}/{repo}/pulls/<pr>/ccr/comments/<comment_id>/resolve -X POST
```

Write owner, repo, number and id literally — one call per thread.

**(b) Answered — explain why no change is needed, resolve.**
The comment is mistaken, or describes behaviour that is deliberate. Reply with
the actual reason, in enough detail that a reader could disagree with it. "Not
applicable" is not an answer. Then resolve.

**(c) Needs a human — reply, and LEAVE IT OPEN.**
The thread asks something you cannot settle alone: a product decision, a
security trade-off, an intent you are guessing at — anything where being wrong
is expensive and you have no way to check. Reply with what you understand and
what specifically needs deciding, then **do not resolve it.** Gate 4 keeps the
PR in draft, which is the correct outcome: this is the case the gate exists
for.

Say plainly in your summary that the PR is held, which thread holds it, and
what decision is needed.

> Several of Copilot's findings on the reference PR (`dfinity/imcp2#284`) were
> real bugs, not nits. **Never resolve a thread to clear the board.** Resolving
> without fixing is the one failure this whole loop exists to prevent: it turns
> a review into a rubber stamp and hands code owners a PR that looks reviewed
> and is not.

### 5. Push the fixes, and expect the gates to re-open

A push moves the head SHA, so gate 1 goes `stale` and gate 3 goes `pending` by
design — Copilot's review of the old commit says nothing about the new one.
The org ruleset has `review_on_push: true` and re-reviews non-draft PRs by
itself; on a **draft** nothing re-reviews, so run the requester again after
pushing.

### 6. Check the gates, then promote — or say why not

```bash
.github/scripts/pr-gates.sh --repo {owner}/{repo} <pr>
```

Exit 0 = all four pass, 1 = at least one blocks, 2 = could not evaluate. Add
`--json` for the machine-readable verdict.

Only on exit 0:

```bash
gh api repos/dfinity/imcp2/pulls/287/ccr/ready_for_review -X POST
```

Substitute the real owner, repository and number — written out in full, as
above. The promotion guard refuses any promotion it cannot pin to one pull
request, so a `{placeholder}`, a `$VARIABLE` or a `-R` redirect is denied
rather than checked: it has no way to tell which pull request's gates to
read. The same applies to the `gh api` calls earlier in this file — those
are templates for you to fill in, not text to paste.

Promotion then triggers the separate CODEOWNERS-notification automation. That
is a sibling piece of automation; do not build or invoke it here.

On exit 1 or 2: **do not promote.** Report which gates blocked and what each
needs. A clear "held because X" is a success for this loop; a promotion that
skipped a gate is a failure even when nothing breaks.

## Things that will otherwise waste your time

- `gh pr` porcelain and GraphQL are refused in cloud sessions; only `gh api`
  REST works. The `ccr/*` paths exist because of that.
- `DELETE requested_reviewers` returns 200 but does not remove a **team**
  request, and converting back to draft does not clear existing CODEOWNERS
  requests either. Don't build anything that depends on either.
- Writes under `check-runs` / `check-suites` are refused. Re-run failures with
  `gh api -X POST repos/{owner}/{repo}/actions/runs/{run_id}/rerun-failed-jobs`.
- `mergeable: null` means "GitHub has not finished computing it", never "no
  conflict". `pr-gates.sh` re-polls; if you read it by hand, re-read it.
