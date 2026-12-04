# Driving a pull request from draft to Ready

The team convention is: **open as draft → Copilot reviews → work through all
the feedback → promote to Ready → code owners are asked automatically.**

Promotion is the signal. A separate automation notifies CODEOWNERS in
OpenMessaging when a pull request goes Ready, so promoting says "this is
genuinely reviewable now", and it should only ever be said when it is true.
This document describes the automation that makes that safe to do without a
human in the loop, and records what had to be discovered to build it.

Note what this is *not*. CODEOWNERS approval is already required by the
repository ruleset, and nothing here changes that. This is about driving a
pull request *forward*, not about gating merges.

## The four gates

A pull request may be promoted only when all four hold:

| # | Gate | Passes when |
|---|------|-------------|
| 1 | `copilot_review` | A Copilot review exists whose `commit_id` is the PR's current head SHA |
| 2 | `no_conflicts` | `mergeable == true` |
| 3 | `ci_green` | Every check run on the head SHA finished `success`, `neutral` or `skipped` |
| 4 | `threads_resolved` | No review thread is still unresolved |

Two deliberate choices in there:

- **Gate 1 is per-commit, not per-PR.** A review of an earlier push says
  nothing about the code a code owner is about to read, so a push after the
  review re-opens the gate. This mirrors what the organisation ruleset does on
  its side (`review_on_push: true`).
- **"Unknown" is never a pass.** `mergeable: null` means GitHub has not
  finished computing the merge state; a check run that is still `in_progress`
  means CI has not finished. Both block. The failure this guards against is an
  agent reading a `null` as "no conflict" and promoting a branch that does not
  build.

## The pieces

| Piece | Does | Needs judgement |
|---|---|---|
| `.github/scripts/pr-gates.sh` | Checks all four gates, human-readable or `--json` | no |
| `.github/scripts/pr-request-copilot-review.sh` | Requests a Copilot review at the most thorough effort available | no |
| `.github/workflows/copilot-review-drafts.yml` | Requests that review automatically on drafts | no |
| `.claude/skills/pr-drive/SKILL.md` | The agent loop: triage threads, answer them, decide whether to promote | **yes** |
| `.claude/hooks/pr-ready-guard.sh` | Refuses an agent's promotion command when the gates do not pass | no |
| `.github/scripts/pr-ready-guard.test.sh` | Tests the guard offline, against a stub checker; runs in CI | no |
| `.github/scripts/pr-gates.test.sh` | Tests the gate checker, the effort ladder and the workflow step offline, against a stubbed `gh`; runs in CI | no |

The split is deliberate: everything mechanical is a script, so it is checked
identically every time; the only part left to an agent is reading prose and
writing prose, which is the part that actually needs a model.

### Usage

```bash
.github/scripts/pr-gates.sh --repo dfinity/imcp2 <pr>
```

Exit `0` all four pass, `1` at least one blocks, `2` could not evaluate.

```bash
.github/scripts/pr-request-copilot-review.sh --repo dfinity/imcp2 <pr>
```

```bash
gh api repos/dfinity/imcp2/pulls/<pr>/ccr/ready_for_review -X POST
```

## The blocker: requesting a Copilot review

This was the part that could not be done, and the reason is worth recording
because the obvious route fails *silently*.

### What does not work

```bash
gh api repos/dfinity/imcp2/pulls/284/requested_reviewers -X POST \
  -f 'reviewers[]=copilot-pull-request-reviewer[bot]'
```

Returns **HTTP 200 with `requested_reviewers` unchanged and empty**. The same
for `Copilot` and `copilot`. No error, no warning — a no-op that looks like a
success, which is the worst possible failure mode for an automated loop.

Copilot is not a reviewer you add to that list. GitHub's documented
alternative is a GraphQL `requestReviews` mutation against the Copilot bot's
node id, and **GraphQL is refused in Claude Code cloud sessions** — only
`gh api` REST works. That is where this stalled.

### What does work

There is a dedicated REST endpoint, usable with nothing but `gh api`:

```bash
gh api repos/dfinity/imcp2/pulls/<pr>/copilot-code-review -X POST --input - <<'EOF'
{"review_effort": "max"}
EOF
```

`201` on success, `409` if a review is already pending.

### Review depth is selectable, and `max` is available

The depth question has a clean answer: `review_effort` takes **`adaptive`,
`lite`, `balanced`, `max`**, and `balanced` is the default. The documentation
page for the levels 404s, so the list was read out of the API itself by
sending a deliberately invalid value — a request that is rejected before
anything is created:

```bash
gh api repos/dfinity/imcp2/pulls/284/copilot-code-review -X POST --input - <<'EOF'
{"review_effort": "__probe__"}
EOF
```

```
HTTP 422  failure_reason: INVALID_REVIEW_EFFORT
The requested review effort is not available for this pull request.
Available review efforts: adaptive, lite, balanced, max.
```

Availability is **per pull request**, not global — the 422 names the levels
*that* PR can have. So `pr-request-copilot-review.sh` does not treat an
unavailable level as a failure: it walks `max → balanced → adaptive → lite`
and reports which level it got.

### Why a draft needs asking at all

The organisation already has a ruleset that requests Copilot automatically:

```bash
gh api repos/dfinity/imcp2/rulesets/26842029
```

```json
{
  "name": "Automatic Copilot code review",
  "source_type": "Organization",
  "enforcement": "active",
  "current_user_can_bypass": "never",
  "rules": [
    { "type": "copilot_code_review",
      "parameters": { "review_on_push": true, "review_draft_pull_requests": false } }
  ]
}
```

`review_draft_pull_requests: false` is the catch, and it points the opposite
way to the team convention: Copilot reviews every non-draft PR and re-reviews
it on every push, and reviews a draft **never**. Followed literally, "open as
draft → Copilot review" would wait forever.

The ruleset is organisation-level and cannot be bypassed from this repository,
so the gap is closed from the other side, in two places:

- `.github/workflows/copilot-review-drafts.yml` asks on `opened`, `reopened`,
  `synchronize` and `converted_to_draft`, for drafts in this repository only.
  It never fails the build: CI being green is itself a promotion gate, so a
  job going red because Copilot was rate-limited would block promotion for a
  reason that has nothing to do with the code. It writes what happened to the
  job summary and exits 0.
- The same script run from a session, which is what the `pr-drive` skill does.

The workflow runs with the built-in `GITHUB_TOKEN`. If that token turns out
not to be an eligible actor for Copilot reviews in this organisation, the job
says so in its summary and names the remedy (a PAT from a Copilot-licensed
account, or requesting from a session); the gate still holds promotion back
either way, so nothing is promoted unreviewed.

### Raising the org default instead

Longer term the cleaner fix is at the organisation, not here: set
`review_draft_pull_requests: true` on ruleset `26842029` and the workflow
becomes redundant. That needs org-admin rights this repository does not have.
Effort would still be the ruleset's default (`balanced`) rather than `max`, so
the explicit request is worth keeping for depth even then.

## Handling review threads

This is the part that cannot be mechanised, and the part most worth getting
right.

`ccr/review_threads` reports resolution state but not comment bodies, so the
threads have to be joined against `pulls/<pr>/comments` to be read at all.
`pr-gates.sh` does that join and prints each open thread with author, path,
line and an excerpt.

Every open thread goes into exactly one of three buckets:

1. **Addressed** — fix the code, reply saying specifically what changed, then
   resolve. The reply is what the next reader uses to check the work, not a
   receipt.
2. **Answered** — the comment is mistaken or the behaviour is deliberate.
   Reply with the actual reason, in enough detail that a reader could disagree
   with it, then resolve.
3. **Needs a human** — the thread asks something the author cannot settle: a
   product decision, a security trade-off, an intent being guessed at. Reply
   with what is understood and what needs deciding, and **leave it open.**

Bucket 3 is the one that matters. An unresolved thread blocks gate 4 and
therefore blocks promotion, which is the correct outcome — the PR is not
reviewable-without-a-human, and promotion would assert that it is.

On the reference pull request, `dfinity/imcp2#284`, eleven threads were worked
by hand this way: ten from Copilot and one from a human, each answered
substantively, ten resolved, and one deliberately left open because it asked a
question rather than requesting a change. Several of Copilot's findings were
real bugs, not nits.

So **"answer and resolve" must mean actually fixing things and saying what
changed.** Resolving a thread to clear the board is the single failure this
loop exists to prevent: it turns a review into a rubber stamp and hands code
owners a pull request that looks reviewed and is not.

## The promotion guardrail

`.claude/hooks/pr-ready-guard.sh`, wired up as a `PreToolUse` hook in
`.claude/settings.json`, inspects Bash commands and denies any that promote a
pull request whose gates do not pass, quoting which gates blocked and why.

Know what it is and is not. **Hooks only govern Claude's own tool calls.** A
person clicking "Ready for review" in the web UI is unaffected, and so is any
other client. It is a guardrail against an agent's own slips — forgetting a
step, or believing it had checked something it had not — not access control.
What actually binds a merge is the repository ruleset: code-owner review and
thread resolution.

### Why it refuses rather than parses

The first version of this guard asked "does this command promote?", matched
the command text to find out, and allowed anything it could not parse. Two
rounds of review found **nine** ways through it:

| Bypass | Why it worked |
|---|---|
| `cat <<EOF` with `$(gh api …)` inside | an unquoted heredoc body is expanded by the shell, so it runs |
| `<<'END-DOC'` | the delimiter was normalised to `ENDDOC`, so the real terminator never matched and the rest of the command was swallowed |
| `x=$((1<<2))` | arithmetic read as a heredoc on delimiter `2` |
| `/bin/bash <<'EOF'` | the interpreter check wanted a bare name |
| `cat <<'EOF' \| bash` | it looked only *before* the operator |
| `gh  pr ready` | the pattern matched one space |
| `gh pr ready 1 --undo; gh api …` | `--undo` anywhere exempted the whole line |
| `repos/$REPO/pulls/$PR/…` | no literal target, so no target was found |
| `repos/{owner}/{repo}/…` | likewise |

Every one is the same bug: **the guard defaulted to allow when it did not
understand something.** Shell is not a regular language, so a parser built
that way will always have a tenth hole — patching each case in turn is a
losing game.

So the default is inverted. The question is no longer "does this promote?"
but "can I *prove* this promotes nothing I have not checked?":

1. If the raw text mentions no promotion, stay silent. That is nearly every
   command, and it costs one `grep`.
2. Otherwise the command is promotion-shaped and the default is **deny**.
3. A heredoc body is dropped only when dropping it is provably safe.
4. Every promotion must resolve to a literal owner, repository and number
   whose gates pass. If the count of promotions does not equal the count of
   *resolvable* targets, something in there cannot be checked — deny.

The only route to allow is to be understood completely.

#### The tenth hole, and nine more

That prediction was right. A third round found **ten** further ways through
the inverted guard — and most were not parsing mistakes but places where the
inversion had never actually been applied:

| Bypass | Why it worked |
|---|---|
| `gh api graphql -f query='mutation { markPullRequestReadyForReview… }'` | a third spelling of the act, which the indicator did not know |
| a promotion ahead of 64 KiB of command | `printf \| grep -q` under `pipefail`: `grep` exits at its first match, `printf` dies of `SIGPIPE`, and the pipeline reports failure although it *matched* |
| `git commit -m "use <<'EOF' syntax"` | an operator inside a quoted string read as a heredoc, swallowing the promotion on the next line |
| `cat > f <<'EOF '` | bash matches the padded terminator verbatim; the scanner trimmed body lines, so it never found the end |
| `x=$(cat <<'EOF' … EOF)` | command substitution runs the body as the output of the line — the consumer being `cat` proves nothing |
| `cat <<'EOF' > >(bash)` | a redirection into a process substitution hands the body to a shell, with no `\|` for the pipe check to find |
| `gh pr ready $(gh pr ready 2) --undo` | the `--undo` exemption read the whole line; the inner command runs first |
| `/usr/bin/gh api …` | the caller roster was anchored on the bare word |
| `"gh" api …` | likewise |
| `python3 -c '…urlopen(…)'` | not on the roster at all |

The last three share one cause, and it is the original bug wearing a
different hat. Step 4 asked **"is a caller present?"**, naming `gh`, `curl`
and `wget`, and allowed everything else — a deny-list sitting in the middle
of a guard built on allow-lists. All three of those promotions are caught by
the checks below it. They simply never reached them.

So that test is inverted too. A command is mere text only when **every**
segment of it is provably inert, and the segmentation now splits on command
substitution and subshells as well as on `;`, `|` and `&` — because in
`gh pr ready $(gh pr ready 2) --undo` the inner command runs first and has to
be judged on its own.

Two are worth singling out.

**The `SIGPIPE` one was a fail-open in the cheapest line of the hook**: the
`grep` that decides whether a command is worth looking at. Under
`set -o pipefail` a pipeline whose left-hand side is killed reports failure,
so `grep -q` finding a promotion *early* made the pipeline fail, and
`|| exit 0` read that as "nothing here". It needs a command larger than the
64 KiB pipe buffer to fire, which is why it survived two rounds. Every such
pipeline is now a here-string: `grep -Eq "$INDICATOR" <<<"$cmd"`.

**Overshooting is also a bug.** The first fix for the substitution cases
rejected any line containing `$(` anywhere, which made the guard refuse
ordinary scripts — including the one writing this document. The check now
applies only to the line that *opens* the heredoc, which is the line whose
inertness is in question.

#### Two more, and one that was not a bug

A later round raised two further heredoc cases in the same breath. They are
worth recording together, because only one of them was real.

**`cat /dev/null # <<'EOF'` was a real bypass.** The operator sits inside a
comment, so bash opens no heredoc and runs the following line — while the
scanner dropped that line as a body. A word-boundary `#` ahead of the
operator is now `exit 3`.

**An unterminated heredoc was not.** The claim was that a body with no
terminator lets the scanner swallow a promotion. It does swallow it — and so
does bash, which is the point. Running it settles the question:

```
$ printf 'cat > out <<%sEOF%s\ndocumentation text\necho RAN\n' "'" "'" > t.sh
$ bash t.sh
t.sh: line 3: warning: here-document at line 1 delimited by end-of-file (wanted `EOF')
$ cat out
documentation text
echo RAN
```

`echo RAN` never executed; it was written to the file. The scanner's
behaviour matches the shell's exactly, so allowing it is correct, and a test
now pins that so a later "fix" does not break it.

The general lesson is worth more than either case: **a reviewer's claim about
shell behaviour is a hypothesis until it is run.** Both of these arrived with
equal confidence in the same comment.

#### The allow-list caught the same disease

Replacing the caller roster with an allow-list of inert tools was the right
move, and the list itself was then wrong in exactly the way the roster had
been. It named `sed`, `awk`, `sort` and `git` as incapable of executing
anything. All four can:

| On the "inert" list | What it actually does |
|---|---|
| `sed -n 'e CMD' <<<x` | GNU sed's `e` command executes `CMD` — so does the `s///e` flag |
| `awk 'BEGIN{system("CMD")}'` | plus `print \| "sh"` and `"CMD" \| getline` |
| `sort --compress-program=CMD f` | sort spawns `CMD` |
| `git -c alias.p='!CMD' p` | a `!` alias is a shell command |

Each was confirmed by running it with `echo` in place of the promotion, not
by reading a manual page. Three of the four were live bypasses; `awk` was
denied only by accident, because the segmentation happens to split on the
parentheses of `system(...)`.

The fix is not a longer list of caveats but a shorter list of tools. What
remains has no execution primitive at all — `grep`, `rg`, `echo`, `printf`,
`cat`, `tee`, `dd`, `head`, `tail`, `cut`, `uniq`, `wc`, `tr`, `comm`,
`diff`, `jq`, `ls`. `less` and `more` left with the rest (`!`, `LESSOPEN`).

`git` is the one exception, kept in a validated shape: the subcommand must
follow the word `git` immediately, which is what excludes `-c`, `-C` and
`--exec-path`, since all three must precede it. It earns the exception
because `git commit -m "...mark the pr ready..."` is an everyday command, and
a guard that blocks everyday work is a guard that gets switched off.

Two tests had to change their expectation from `allow` to `deny`: searching a
file with `awk` or `sed` is no longer treated as mere text. That is a real
cost, and the right trade — the same search with `grep` or `rg` is still
allowed, and those cannot run a command whatever their arguments say.

**The pattern to notice is the recursion.** Three rounds in a row found the
same bug at a different depth: a deny-list of dangerous heredoc interpreters,
then a deny-list of callers, then an allow-list whose members were not
actually safe. Each fix was correct in form and wrong in its contents. An
allow-list only helps when membership is *proved*, and "I cannot think of a
way to make this execute" is not a proof.

#### The fallback was never taught the second spelling

The guard checks that every tool it needs is on `PATH` before it trusts its
own answer, because a missing binary makes the pipelines report "nothing
matched", and "nothing matched" is the allow answer. When one is missing it
cannot run the indicator regex at all — the regex needs `grep` — so it falls
back to a plain shell case-glob on the raw payload and denies anything that
looks like a promotion.

That glob only ever learned the REST spelling. The indicator regex had been
widened to cover `markPullRequestReadyForReview` rounds earlier; the glob had
not, and nothing linked the two. The result was a hole that opened only when
a tool was absent:

| Payload | `jq` present | `jq` absent |
|---|---|---|
| `gh api .../ccr/ready_for_review` | deny | deny |
| `gh api graphql ...markPullRequestReadyForReview...` | deny | **allow, silently** |

Reproduced by running the hook under a `PATH` holding every tool but one, for
both spellings, which is now what the regression cases do — eight of them,
four tools against two spellings, rather than the four that only ever tested
the spelling that already worked.

The fix is a glob that matches `*Ready*` and `*READY*` too. It is deliberately
cruder than the regex: in the degraded path the only safe failure is a false
*deny*, and a command that merely contains the letters `ready` is a command
the author can re-run once the missing tool is back.

**Two spellings of the same thing, widened in one place and not the other, is
its own recurring shape** — the same shape as the deny-lists, viewed from a
different angle. The remedy is the test matrix, not vigilance: every
promotion case now runs in both spellings, so widening one without the other
fails the suite rather than waiting for a reviewer to notice.

A second, smaller hole surfaced the same day, from the opposite direction.
The guard refused one of my own commands — a `grep` with a variable
assignment in front of it — because a segment consisting only of assignments
matched no inert command name and so was unclassifiable, and unclassifiable
means deny. That is a false positive, not a bypass, but false positives are
how a guard earns its own removal. `A=1 B=2` executes nothing; it is now
recognised as inert, and a test pins that an assignment in front of a *real*
promotion is still denied.

### Writing about an action is not performing it

The guard still drops heredoc bodies, because the first thing it ever blocked
was the command writing its own documentation — the doc text quoted the
promotion endpoint. A guard that cannot tell writing *about* an action from
performing it blocks ordinary work, which is how guards get switched off.

What changed is the burden of proof. A body is dropped only when the
delimiter is quoted (so the shell expands nothing inside it), there is no
pipe, and the command owning the heredoc is one **proven not to execute its
input**: `cat`, `tee`, `dd`, `git`. Anything else — `bash`, but equally
`python3`, `perl`, `node` — is not stripped, so a promotion inside it stays
visible and is denied.

That allow-list is deliberate. Naming the *dangerous* interpreters means
enumerating them, and the first one forgotten is the next bypass — which is
exactly how `/bin/bash` and `cat <<'EOF' | bash` got through.

Here-strings are neutralised before any of this: `cat <<<"abc"` otherwise
reads as a heredoc opening on delimiter `abc`, which no here-string ever
supplies, so everything after it is swallowed as body.

**Practical consequence.** Editing these files with a `python3 - <<'PY'`
heredoc is denied, because the patch text quotes the endpoint and `python3`
cannot be proven inert. Write the script to a file with `cat` and run the
file: the command that runs it mentions no endpoint. This is the guard
working, not a bug — it was hit twice while writing this page.

### Fail closed, everywhere

Every uncertainty resolves to deny: a missing `jq`, `awk`, `grep`, `sed` or
`sort`; a missing or erroring `pr-gates.sh`; a scanner that cannot classify
what it is reading; a target that cannot be determined. An unverifiable state
is never a passing state.

`gh pr ready` is refused outright rather than parsed, because `-R`, `--repo`,
`--repo=` and `GH_REPO` all redirect it and the hook sees only the command
string — `gh pr ready 123 -R other/repo` would have the checker clear the
*local* #123 while `gh` promoted another repository's. (`gh pr` porcelain is
refused in these sessions anyway.) A lone `--undo` is allowed, since demoting
is the correct response to a gate that has re-opened and blocking it would
trap a PR in the state the guard exists to prevent — but only as the whole
command, never as a licence for a promotion later on the same line.

The guard checks *every* promotion in a command, not the first, so a passing
pull request cannot escort an unchecked one through beside it.

### A promotion must stand alone

The gates are read when the hook fires — *before* any of the command runs. So
in:

```bash
git push && gh api repos/OWNER/REPO/pulls/N/ccr/ready_for_review -X POST
```

the checker sees the old head: reviewed, green, clean. Then the push replaces
it with an unreviewed commit. Then the promotion ships that. The check was
honest; the answer was stale by the time it was used.

No `PreToolUse` hook can close that window, because it cannot run between two
halves of one command. What it can do is refuse the shape. Every segment of
the command must itself be a promotion, so `git push && …`, `cd x && …` and
`… ; something-else` are denied with a message saying to issue the promotion
on its own. Several promotions together stay allowed — promoting one pull
request cannot change another's head.

### The hook must see every Bash call

`.claude/settings.json` carries **no** `if` filter. A filter such as
`Bash(gh *)` reads the start of the command string, so the hook would never
be invoked for `bash -c 'gh api …'`, `env GH_TOKEN=x gh api …`, or anything
behind `cd x && …` — commands the guard can judge perfectly well once it sees
them. The offline tests cannot catch that, because they invoke the script
directly rather than through the config.

### What the guard does not do

The guard reads the command string. It cannot read what the command will
read. So a promotion that is not *in* the command is not visible to it, and
every one of these is allowed even with a checker that blocks the pull
request:

```
bash promote.sh          . promote.sh          cat promote.sh | bash
bash < promote.sh        bash <(cat promote.sh)
```

That is not a hole to be patched. It follows from what a `PreToolUse` hook
is: the command string is all it gets. Closing it would mean resolving and
scanning whatever a command might execute — unbounded (a script that sources
another, a path in a variable, a file written by an earlier step) and racy,
since the file can change between the hook's read and the shell's. A guard
that half-reads files would mostly offer false assurance.

The first step of that two-step is allowed on purpose, and must be: writing
a file that quotes the promotion endpoint is how this document gets written.
The guard's own first refusal was a command writing its own documentation.
A rule that denied it would make the repository unmaintainable, and a guard
that blocks ordinary work is a guard that gets switched off.

So be exact about what this is. The hook is a **guardrail against promoting
by accident** — a direct promotion, a promotion riding along on another
command, one aimed at a pull request whose gates were never read. It is not
a sandbox, and it does not try to be one. Reaching the two-step path takes
deliberately writing a promotion to a file and then running that file, which
is not something done by mistake.

What actually governs a merge is elsewhere, and unaffected: the repository
ruleset requires code-owner approval, and the `Promotion guard` CI job
re-runs both suites on every head. The gate checker is the thing that
decides whether a pull request is *ready*; the hook only keeps this agent
from stepping around it inattentively.

## Testing the machinery

Both halves of the mechanical path are tested offline, in the CI job
`Promotion guard`. Neither suite touches the network or needs credentials:
the hook tests run the real hook against a stub gate checker with a chosen
verdict, and the gate tests run the real checker against a stubbed `gh` that
serves canned API responses from fixtures.

| Suite | Covers |
|---|---|
| `.github/scripts/pr-ready-guard.test.sh` | 40 cases: the guard allows what does not promote, denies what it cannot prove safe |
| `.github/scripts/pr-gates.test.sh` | 49 cases: all four gates, the effort ladder, and the draft workflow's step body |

Run them directly:

```bash
bash .github/scripts/pr-ready-guard.test.sh
```

```bash
bash .github/scripts/pr-gates.test.sh
```

Why they exist at all. Both scripts fail *silently* when they fail: a hook
that waves a promotion through looks exactly like one that checked and
approved it, and a gate that reads an unknown as a pass looks exactly like a
gate that passed. Nearly every case in either suite is a fail-open that was
once live — the guard's bypasses found by Copilot reviewing the pull request
that introduced it, over two rounds.

A test can also look like it covers a regression without doing so. The
two-target case originally ran against a stub that blocked *both* pull
requests, so it passed whether the guard checked both targets or only the
first — the very regression it existed to catch. It now runs against a stub
that **passes #1 and blocks #2**, and that change was confirmed by making the
guard check only the first target and watching the case go red.

Two cases are worth knowing about because they cannot be written any other
way:

- **The head moving mid-check.** The stub counts reads of each endpoint, so a
  fixture can return a *different* head SHA on the second read. That is the
  only way to reproduce a push landing between the first API call and the
  verdict — which, without the re-read, yields a clean pass for code that was
  never reviewed or tested.
- **The base branch moving under a passing verdict.** The final re-read
  originally checked only the head SHA. But `main` can advance without the
  head changing, and a merge that was clean when gate 2 ran may conflict by
  the time the verdict is used — so `all_pass` came back for a branch that
  no longer merged. The re-read now re-checks `mergeable` as well, and a
  `null` there blocks like any other unknown.
- **A check that exists versus a check that ran.** The CI gate once passed
  when the only check present was a `skipped` one — the draft-review workflow
  reporting seconds before the CI workflow registered anything. "Every check
  present is green" was true and meant nothing. The gate now counts checks
  that actually ran, and `PR_GATES_REQUIRED_CHECKS` can pin names that must
  have reported, since nothing about the checks that *did* register can
  reveal an absent one.
- **The workflow's `set +e`.** The test extracts the `run:` body straight out
  of `copilot-review-drafts.yml` and executes it under `bash -e`, the way
  Actions does. Asserting that the string `set +e` appears in the file would
  pass just as happily with the line commented out; running the body catches
  it losing errexit and turning a Copilot outage into a failed build.

Each suite was checked by reintroducing the bug it guards and confirming the
relevant case goes red — a test that has never failed is not yet evidence.

## API notes for this repository

Endpoints that work from a restricted cloud session (REST only, no GraphQL, no
`gh pr` porcelain):

| Need | Call |
|---|---|
| Request a Copilot review | `POST .../pulls/{n}/copilot-code-review` with `{"review_effort":"max"}` |
| Threads with resolution state | `GET .../pulls/{n}/ccr/review_threads` |
| Resolve one thread | `POST .../pulls/{n}/ccr/comments/{comment_id}/resolve` |
| Reply to a review comment | `POST .../pulls/{n}/comments/{comment_id}/replies` |
| Promote / demote | `POST .../pulls/{n}/ccr/ready_for_review`, `.../ccr/convert_to_draft` |
| Conflict state | `GET .../pulls/{n}` → `.mergeable`, `.mergeable_state` |
| CI | `GET .../commits/{sha}/check-runs` |
| Re-run failed CI | `POST .../actions/runs/{run_id}/rerun-failed-jobs` |

Traps worth knowing:

- **`--paginate` can stop after the first page without saying so.** Page
  explicitly with `per_page=100&page=N`. `pr-gates.sh` does.
- **`ccr/review_threads` ignores paging parameters.** It returns every thread
  in one response; `page=2` returns page 1 again, which a paging loop would
  read as "more threads". Fetch it once, do not page it.
- **`check-runs` returns an object**, `{total_count, check_runs: [...]}`, not
  a bare array — a paging helper that assumes an array merges objects and
  produces nonsense.
- **`DELETE requested_reviewers` returns 200 but does not remove a team
  request**, and converting back to draft does not clear existing CODEOWNERS
  requests either.
- **Writes under `check-runs` / `check-suites` are refused.**
- **`check-suites` is not a usable "has CI finished?" signal.** The obvious
  fix for a CI gate that passes too early is to require every check suite on
  the head commit to be `completed`. On this repository that blocks forever:
  three suites (`zeropath-ai`, `cursor`, `claude`) sit `queued` with zero
  check runs permanently, even on commits whose CI finished long ago. Worse,
  Copilot's own review runs as a `github-actions` suite, so requiring all of
  them folds the Copilot gate into the CI gate — the exact confusion
  `PR_GATES_CI_EXCLUDE` exists to prevent. Count check *runs* that actually
  ran instead.
- **`409 already pending` can strand the Copilot gate.** Push while Copilot
  is reviewing the previous head and the request is refused as a duplicate;
  that review then lands on the *old* commit, so gate 1 reads `stale` and no
  further `pull_request` event is ever coming. The draft workflow therefore
  also triggers on `pull_request_review: [submitted]`, skipping when the
  review already covers the current head.
- **A pending Copilot request can look wedged for a long time.** Measured on
  this repository: a request sat **nineteen minutes** before Copilot started
  it — no check run on any commit, no Copilot in `requested_reviewers`, and
  every new request answered `409`. It was not wedged; it was queued. During
  that window the gate cannot tell the two apart, and it must not guess: a
  grace period long enough to be safe is too long to be useful, and calling a
  healthy queue dead sends a human to fix nothing. Gate 1 reports `pending`
  with the request time (read from the issue timeline, the only place an
  accepted-but-unstarted request is visible) and keeps blocking, which is the
  same answer either way. Worth knowing if it ever *is* wedged: REST offers
  no way out — `DELETE` on `.../copilot-code-review` is `404`, and removing
  the bot through `requested_reviewers` is `422`, the same endpoint that
  silently ignores it on the way in.
- **An unset `PR_GATES_REQUIRED_CHECKS` leaves the CI gate open to a race.**
  A check run that has not registered yet is invisible, so a commit whose
  build has not started looks like one with nothing left to run. Counting
  runs cannot close that; only asserting presence by name can. The
  repository's own list therefore lives in `.github/scripts/pr-gates.conf`,
  beside the checker and sourced by it, because the promotion hook calls the
  checker with no environment of its own. That file is sourced *below* the
  argument loop, once `--repo` has been read, and every default in it is
  guarded by the repository it describes. Sourced above the loop and
  unguarded, as it first was, these six job names were demanded of every
  repository the checker was pointed at: a pull request elsewhere whose own
  CI was entirely green blocked on check runs its CI does not produce, and
  `--allow-no-ci` could not clear it, because a named required check
  deliberately outranks that flag. Repository-specific configuration read
  before the target repository is known is configuration applied to the
  wrong repository. Scoping it then needed a second fix of its own:
  GitHub resolves owner and repository names case-insensitively and returns
  the canonical spelling for either, so a guard that compared the slug
  literally dropped all six names for `DFINITY/imcp2` — the same repository,
  differently typed — and the CI gate passed on a lone green check with the
  build not yet registered. The slug is now lower-cased once, where the
  repository is resolved, above everything that reads it, and the promotion
  hook lower-cases each target too, so two spellings of one pull request are
  one target rather than two. Normalising at the point of resolution rather
  than at each comparison is the part that matters: one comparison written
  literally later is all it takes to reopen.
- **Don't poll.** `subscribe_pr_activity` delivers comments, reviews and CI
  results into a session as turns, so the loop waits by being woken rather
  than by sleeping.
- **A `run:` step in GitHub Actions already has `errexit` set.** Actions
  invokes it as `bash -e`, and `set -uo pipefail` does not clear that. A job
  that means to handle a non-zero exit itself must `set +e` explicitly, or it
  dies at the failing assignment — before the error handling it was written
  to perform.
