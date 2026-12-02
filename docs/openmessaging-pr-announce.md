# Announcing ready pull requests in Open Messaging

When a pull request becomes human-reviewable, the repository's code owners are
told in Open Messaging automatically. No person and no agent session is in the
loop: the GitHub event drives it.

This does **not** enforce review. CODEOWNERS approval is already required by
repository settings. This only drives the work forward, so nobody has to
hand-announce each pull request.

## What is in the repository

| File | Role |
| --- | --- |
| `.github/workflows/openmessaging-pr-announce.yml` | The reusable workflow. All the logic lives here. |
| `.github/workflows/announce-ready-for-review.yml` | The per-repository caller: the trigger, and the secret handed through. |

The split is the point: one copy of the logic, a short caller in each
repository, and the webhook address held once as an organization secret. One
source of truth and no drift.

## The gateway address

Incoming webhook posts go to Open Messaging's **gateway satellite**, which is a
canister of its own, separate from the Open Messaging backend and frontend. It
is not listed in the app's `/.well-known/ic-architecture`, nor in the suite
catalog that `open-directory`'s `suite_manifest()` serves. It is published as
`PUBLIC_CANISTER_ID:gateway` in the `ic_env` cookie the HTTP gateway sets on
every Open Messaging page load, which is where the app's own settings UI reads
it from when it shows an owner the address to copy:

```
PUBLIC_CANISTER_ID:gateway = hjhf7-7qaaa-aaaaz-qadaq-cai
```

So the door this workflow posts to is:

```
https://hjhf7-7qaaa-aaaaz-qadaq-cai.icp0.io/webhooks/<token>
```

`https://hjhf7-7qaaa-aaaaz-qadaq-cai.icp.net/webhooks/<token>` is the same door
and answers identically. Do not retype the canister id from this document —
**use whatever address Open Messaging prints when the webhook is minted.** This
is recorded so the value can be recognised, not so it can be typed from memory.

The gateway describes its own doors when asked for a path it does not serve:

```
POST /api/hooks/<id>/<secret>           a Slack-format JSON payload, or a form field payload=…   (≤ 16 KiB)
POST /webhooks/<token>                  {"text":"…"}                                             (≤ 16 KiB)
POST /api/hooks/<id>/<secret>/github    a native GitHub delivery, with X-GitHub-Event,
                                        X-GitHub-Delivery and X-Hub-Signature-256               (≤ 2 MiB)
GET  /                                  the Nostr gateway
```

It answers `404 {"error":"not found"}` to an unknown token, `405` to anything
that is not a POST, and `400`/`413` to an oversized body.

## Setting it up

Steps 1 and 2 are a human's, once per destination channel. The token is shown
**exactly once** and only its sha256 is stored, so it must go straight from
Open Messaging into GitHub — never through a chat, an issue, a ticket or a log.

### 1. Choose the channel

It must be an **open standard** channel. The webhook binds to exactly one, and
private, DM and archived bindings are refused at the door. One webhook per
destination channel.

Posts arrive as kind-90 service posts with `via` set to the webhook's name, so
they read as an integration and impersonate nobody. They are DLP-screened and
rate-limited per token.

### 2. Mint the webhook

Minting needs the **owner** role in Open Messaging. Roles come only from Open
Team's `team_app_roles("open-messaging")`.

1. Open Messaging → **Settings → Governance** → *Incoming webhooks*.
2. Mint one bound to the channel from step 1. Name it for what it is —
   `github-pr-ready` — because the name is what shows as `via` on every post.
3. Copy the address it shows. Copy it once; it is not shown again.

### 3. Store it as an organization secret

In GitHub: **Organization → Settings → Secrets and variables → Actions → New
organization secret**.

- Name: `OPENMESSAGING_WEBHOOK_URL`
- Value: the full address, token included.
- Repository access: the repositories joining the rollout.

An organization secret is what makes this scale — the address is stored once,
and no repository holds a copy.

### 4. Add the caller to a repository

Copy `.github/workflows/announce-ready-for-review.yml`. In this repository it
calls the local path, which is what makes the pilot self-contained. For the
rollout, move the reusable workflow to a central repository and change one
line:

```yaml
    uses: dfinity/<central-repo>/.github/workflows/openmessaging-pr-announce.yml@v1
```

Pin to a tag or a commit SHA, not a branch. Nothing else in the caller changes
between repositories.

### 5. Check it

Open a pull request as a draft and promote it to ready. The `announce` job
should run and post. If it did not fire at all, check that the repository's
CODEOWNERS actually names teams, and that the organization secret is shared
with the repository.

## Why the trigger is what it is

```yaml
on:
  pull_request:
    types: [ready_for_review, opened]
```

`ready_for_review` fires only on the draft → ready transition — GitHub
documents it as *"A draft pull request was marked as ready for review."* A pull
request **opened straight as ready never fires it**.

That is verified against this repository, not assumed.
[dfinity/imcp2#283](https://github.com/dfinity/imcp2/pull/283) was opened
non-draft, was reviewed and merged, and the whole set of events in its timeline
is `closed, committed, copilot_work_started, merged, review_requested,
reviewed` — no `ready_for_review` anywhere, while its code owners were
requested one second after it was created. A workflow listening on
`ready_for_review` alone would have announced nothing for it.

So `opened` is included, and the job carries the draft guard:

```yaml
    if: ${{ github.event.pull_request != null && !github.event.pull_request.draft }}
```

A pull request opened as a draft is therefore silent at `opened`, and is
announced when it is promoted. That matches the team convention: open as draft
→ request a Copilot review → work through the feedback → promote to Ready →
code owners are asked.

## Who the post names

The workflow reads the live pending-review list
(`repos/{owner}/{repo}/pulls/{n}/requested_reviewers`) rather than the event
payload. GitHub applies CODEOWNERS about a second after a pull request becomes
reviewable — after the webhook payload is snapshotted, but long before a runner
starts — so the payload's `requested_teams` can be empty while the API is
already correct. Reading it live also picks up anyone **explicitly** added as a
reviewer, at no extra cost.

If the API returns no teams at all — a code owner reviewed before the pull
request went back to draft, so nothing is pending — the workflow falls back to
the `CODEOWNERS` file on the base branch and labels the line `code owners:`
instead of `asking`, so the post never claims a review is pending when it is
not.

A pull request that is sent back to draft and promoted again is announced
again — it became reviewable twice, and
[dfinity/imcp2#284](https://github.com/dfinity/imcp2/pull/284) did exactly that
in a single day. That is the intended behaviour, not a double-post.

A post looks like this:

```
*dfinity/imcp2* · pull request #285 is ready for review
Close sessions Internet Identity has ended, checked every 10 minutes
by @aterga — asking @dfinity/sdk, @dfinity/identity
https://github.com/dfinity/imcp2/pull/285
```

## Pull requests from forks

Apart from `GITHUB_TOKEN`, **secrets are not passed to a run triggered from a
forked repository**. On a fork pull request the address arrives empty, and the
workflow says so in a notice and stops, rather than failing a check the
contributor cannot fix.

For repositories that take fork contributions and want them announced too,
switch the caller to `pull_request_target`, which runs in the base
repository's context and does receive secrets. That is only safe because this
workflow **never checks out the pull request's code** — it reads metadata and
posts. Do not add a checkout step to it under `pull_request_target`.

## Safety notes for anyone editing the workflow

- A pull request title is written by whoever opened it. Every author-controlled
  value reaches the script as an **environment variable** and is encoded with
  `jq --arg`. Do not interpolate `${{ github.event.pull_request.title }}`, or
  any other author-controlled value, into a `run:` body — that is how a crafted
  title becomes shell. The composition step is tested against a title carrying
  quotes, newlines, backticks and `$(…)`.
- The address is the credential. `curl` is given the body as
  `--data-binary @payload.json` so it never reaches the command line, and never
  `-v`.
- No third-party actions: `gh`, `jq` and `curl` are on the runner. Nothing to
  pin, and nothing outside the repository sees the address.
- The job asks for `contents: read` and `pull-requests: read`, and nothing else.

## If the token leaks

Revoke it (`revokeWebhook`, or the Governance tab), mint a replacement, and
update the organization secret. The old token dies immediately; the row stays
with `active = false` so the list and the audit trail keep naming it.

## The road not taken: the native GitHub door

Open Messaging can receive **GitHub's own webhook deliveries** at
`/api/hooks/<id>/<secret>/github`, with HMAC verification over
`X-Hub-Signature-256`, a repository allowlist, event filters and a
drop-bot-authors toggle. An organization-level GitHub webhook pointed at it
would need no workflow files and no org secret at all — strictly less
machinery.

It is not used here for two reasons, both checked against the deployed app:

1. **Its filter granularity is the whole event, not the activity type.** The
   event list it offers is `push, pull_request, pull_request_review, …` — so
   subscribing to `pull_request` delivers `opened`, `closed`, `synchronize`,
   `labeled` and the rest alike. There is no way to say "only when it becomes
   ready for review", which is exactly the moment this is about.
2. **It renders its own message.** It cannot name which CODEOWNERS teams are
   being asked, because GitHub's payload does not reliably carry them at that
   instant and the receiver does not go and look.

It is a good fit for a general firehose channel. It is not a substitute for
this. The two can coexist: they are different webhooks into different channels.

## Nice-to-have: naming a DFINITY person, not just a team

Mentioning the **individual** added as an explicit reviewer, rather than
printing their GitHub login as text, is possible but needs a mapping that does
not exist today.

**The Open Messaging half is solved.** Incoming webhooks accept Slack-form
mentions: an `<@UM0000007>` token in the text mentions that member — the app
calls it the *integration id*, "the member id with a U in front", offered as
*Copy integration id* on a person's menu and on Settings → General. Nothing is
stored for it; it is derived from the Open Team member id. Two caveats: it is
documented for the **Slack-format door** (`/api/hooks/<id>/<secret>`), not the
plain `{"text"}` door this workflow uses, so moving to per-person mentions
means moving doors; and the exact spelling should be read off *Copy integration
id* in the app rather than derived from a member id by hand.

**The GitHub half is the gap.** Open Team's `member` entity holds `memberId`,
`firstName`, `lastName`, `email`, `phone`, `phoneVisibility`, `title`,
`departmentId`, `managerId`, `kind` and `status` — and no GitHub field. So
there is no `githubLogin → memberId` edge anywhere in the directory, and the
only identifier the two systems share is **email**.

That leaves three ways to build it, cheapest first:

1. **A checked-in mapping file**, `github-login: M-0000007`, in the central
   workflow repository. Honest about being a hand-maintained list; needs a line
   per person and goes stale silently when someone leaves. Fine for the handful
   of people who are regularly added as explicit reviewers.
2. **Resolve through email.** GitHub's SCIM/SAML external-identity APIs give
   the org's verified email for a login, which Open Team can be queried by
   (`member.email`). This is the only route that stays correct by itself. Two
   obstacles: it needs org-admin-scoped credentials in CI, and the external
   identity data is reached through GraphQL, which these agent sessions cannot
   call — a REST-only or pre-synced path would have to be found.
3. **Add the field upstream.** A `githubLogin` on the Open Team member record
   would make this a single lookup and serve every other GitHub integration the
   suite ever grows. The largest change, and the only one that stops being a
   workaround.

Teams need none of this: `@dfinity/identity` is already meaningful text, and
the must-have works today without any mapping.
