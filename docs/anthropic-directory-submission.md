# Publishing IMCP2 to the Anthropic Connectors Directory

Everything needed to submit the production deployment
(`https://mcp.internetcomputer.org/mcp`) to Anthropic's Connectors Directory —
the catalog that serves Claude.ai, Claude Desktop, Claude Mobile, Cowork, and
Claude Code. The listing passed review and is **published** at
<https://claude.ai/directory/connectors/icp> (see the log below). The field drafts
further down are what the submission was built from, with the fields
submitted differently marked inline; keep them current for the next edit of
the listing.

Verified against the official docs on **2026-07-31**; the portal location,
who can submit, the status model, and the review model re-verified
**2026-10-23**. The portal UI may add details (e.g. exact icon dimensions)
not published in the docs.

> **Server-state claims re-verified 2026-09-01.** Tool-surface numbers below
> were regenerated from a live scan of a deployed instance of the current
> build plus the code at `main` (the count is unit-pinned in
> [`crates/imcp2-core/src/tools.rs`](../crates/imcp2-core/src/tools.rs),
> `the_default_composition_defers_the_protocol_tools`). Production probes the
> same day found `mcp.internetcomputer.org` now fronted by Internet Computer
> HTTP-gateway infrastructure: `/mcp` and the OAuth discovery documents pass
> through, but `/version` and `/status/` answer with a redirect at that edge —
> the rows and steps below that relied on them say so inline.

## Submission log

- **2026-07-31** — pre-submission email to <mcp-review@anthropic.com> asking
  ahead about the financial-transactions acknowledgment. It got an automated
  acknowledgement (ticket `#120537913`, from directory@mail.anthropic.com)
  and no human reply. The question it asked is moot now: the funding tools it
  described were removed, and ledger methods are refused (blocker 2).
- **2026-09-28** — submitted through the portal as **"Internet Computer"**,
  URL slug **`icp`** (manage page: <https://claude.ai/directory/manage/icp>).
  Status **In review** from then on, with no reviewer contact for four weeks.
- **2026-09-25 to early October** — OAuth disruption overlapping the
  submission date. The switch to CIMD-by-default alongside DCR
  ([#191](https://github.com/dfinity/imcp2/pull/191) and
  [#203](https://github.com/dfinity/imcp2/pull/203), merged 2026-09-23/24)
  broke dynamic client registration for ChatGPT: a user wrote to
  mcp@dfinity.org on 2026-09-25 that reinstalling the connector failed with
  HTTP 400, redirect URI
  `https://chatgpt.com/connector_platform_oauth_redirect` not permitted,
  before Internet Identity sign-in, and OpenAI's reviewer reported on
  2026-10-01 being unable to complete the sign-in or OAuth flow (see
  [`openai-directory-submission.md`](openai-directory-submission.md)). A
  reviewer trying the connector from ChatGPT in that window would have
  failed before sign-in; whether claude.ai's registration was affected is
  not recorded. On 2026-10-05 the reporter was told the migration was
  complete and all clients should work again; what changed on the server is
  not recorded in this repository. The Anthropic reviewer did not try the
  connector until 2026-10-27.
- **2026-10-27** — a status email to <directory@anthropic.com> (the address
  the portal's *Get help* card gives; <mcp-review@anthropic.com> had never
  answered) opened ticket `#149984160`, and a reviewer picked the listing up
  the same day. Two rounds were about reviewer access: the Okta-backed SSO
  test account in the portal instructions (blocker 3) was reported as not
  working, and the Okta System Log showed why — every attempt carried a
  zero-width space (U+200B) before the `@` of the username, inserted
  somewhere between the portal's text and the reviewer's clipboard. The
  portal instructions were changed to the bare username, which Okta's
  short-match sign-in accepts, and the reviewer got in. The review itself
  passed all 10 tools and the three example use cases end to end against
  YetToDo, and raised one *Critical Priority* finding: the financial guard
  matched method names only, so update calls named `transfer`, `withdraw`
  and `swap` reached the target canister (which rejected them as unknown).
  Asked for: detecting a ledger from the canister itself (ICRC-1, ICRC-2 or
  ICP-ledger interfaces), refusing common non-standard value names, a short
  description of what the guard covers and how it decides, and server
  instructions that no longer describe the guard as incomplete. One optional
  suggestion: the unknown-app error should ask the user for the app's URL
  rather than suggest a web search.
- **2026-10-28** — all of it shipped as **0.6.0**: the unknown-app error asks
  for the URL ([#212](https://github.com/dfinity/imcp2/pull/212)), every
  update to a canister whose published interface declares ICRC-1/ICRC-2
  methods is refused and an unreadable or missing interface refuses the call
  ([#213](https://github.com/dfinity/imcp2/pull/213)), whole-word financial
  keywords in a method name are refused on every canister
  ([#214](https://github.com/dfinity/imcp2/pull/214)), the server
  instructions describe the three checks and the exemption list is gone
  ([#215](https://github.com/dfinity/imcp2/pull/215)), version bump
  ([#217](https://github.com/dfinity/imcp2/pull/217)); `rc-0.6.0-1` went to
  staging and `v0.6.0` to crates.io and the GitHub release, and production
  was updated. Verified on production through the directory connector: the
  three calls from the review are refused by keyword, an update to the Oisy
  backend is refused by destination, a legitimate YetToDo create/verify/delete
  flow still runs, and the unknown-app error asks for the URL. The reply on
  the ticket thread described the three checks and quoted the new
  instructions paragraph. **Approved** the same day; **Published** by the
  submitter at <https://claude.ai/directory/connectors/icp>. The public
  catalog behind the directory page took about 80 minutes to pick the record
  up (it answered nothing for the slug until ~00:10 UTC on 2026-10-29, then
  consistently). The record carries the *partner* tier — the human review's
  outcome, shown as the **Verified** checkmark — rather than the *Community*
  label the directory gives by default, and lists all 10 tools. It carries no
  icon (`media.icons` is empty, so the listing shows a placeholder letter) and
  no categories, both fixable through a listing edit (see the checklist).

## Where and how submission happens

- **Portal:** <https://claude.ai/directory/manage> — new listings, and the
  status and reviewer feedback of submitted ones. This listing's page is
  <https://claude.ai/directory/manage/icp>.
- **Who can submit:** anyone on a **paid Claude plan** can submit through the
  portal; no organization role is required.
- **Governing documents:**
  [Anthropic Software Directory Policy](https://support.claude.com/en/articles/13145358)
  (effective 2026-04-15) and
  [Anthropic Software Directory Terms](https://support.claude.com/en/articles/13145338)
  (effective 2026-03-16).
- **Process docs:**
  [Submission](https://claude.com/docs/connectors/building/submission),
  [Review criteria](https://claude.com/docs/connectors/building/review-criteria),
  [Submission status](https://claude.com/docs/directory/submission-status),
  [Authentication](https://claude.com/docs/connectors/building/authentication).
- **Review:** automated policy scan first, then listing as a *Community*
  connector; Anthropic may escalate to a human *Verified* review on its own,
  in which reviewers run a functional test of each tool (hence the
  test-credentials requirement under blocker 3). No published SLA ("review
  times vary with queue volume").
- **Statuses** an MCP connector listing moves through: *Draft*, *In review*,
  *Changes requested*, *Not approved*, *Approved*, *Published*. *In review*
  means a person is checking the listing and the next move is Anthropic's.
  Editing an *Approved* listing before it is published returns it to draft
  for another review.
- **Escalations and special requests:** <mcp-review@anthropic.com>, giving
  the listing name, the submitting organization, and the status the portal
  shows. In practice <directory@anthropic.com>, the address on the portal's
  *Get help* card, is what reached a person: it opened a ticket and got a
  reviewer's reply within hours, where mcp-review had stayed silent since
  July.
- **Not required:** listing in the open MCP Registry
  (registry.modelcontextprotocol.io) — the directory docs state its
  domain-ownership proof "applies only to the open MCP Registry, not the
  Anthropic Directory".

## Readiness: requirements already met

Transport and auth rows were verified against the live production
deployment (2026-07-31, re-probed 2026-09-01). The tool-surface rows
(annotations, counts, names, schemas) describe `main` — the build under
submission — and match a live scan of a deployed instance of that build
(2026-09-01); production's exact commit can no longer be read externally
(see blocker 4), so have the operators confirm it before submitting:

| Requirement | Status |
|---|---|
| HTTPS remote server, Streamable HTTP transport | ✅ `rmcp` streamable-HTTP, stateless, JSON responses ([`src/lib.rs`](../src/lib.rs)) |
| OAuth 2.0, authorization-code + PKCE **S256**, advertised in metadata | ✅ `code_challenge_methods_supported: ["S256"]` in the live RFC 8414 document |
| Dynamic Client Registration (RFC 7591) — the out-of-the-box `oauth_dcr` mode | ✅ live probe: `POST /mcp/oauth/register` with the claude.ai callback → `201` |
| Client ID Metadata Documents — the `oauth_cimd` mode Anthropic recommends over DCR for directory listings | ✅ implemented, trust-policy-gated per the scoping in PR #143; advertised as `client_id_metadata_document_supported: true` alongside `"none"` in `token_endpoint_auth_methods_supported` — the two flags Claude requires to select CIMD — by default (`McpConfig::cimd_enabled`; the `imcp2` binary has it on unless `OAUTH_CIMD_ENABLED=0`). Claude Code's live document (`https://claude.ai/oauth/claude-code-client-metadata`) is a fixture of the parsing test ([`src/auth.rs`](../src/auth.rs), `cimd_client_id` / `parse_client_metadata`) |
| Claude's hosted callback `https://claude.ai/api/mcp/auth_callback` accepted | ✅ seeded in the redirect allow-list ([`src/auth.rs`](../src/auth.rs), `DEFAULT_ALLOWED_REDIRECTS`) |
| Claude Code loopback redirects (RFC 8252) | ✅ loopback redirects are exempt from the hosted allow-list |
| Discovery documents (RFC 8414 + RFC 9728, path-scoped + root fallback) | ✅ all four live, `WWW-Authenticate` on the 401 points at the resource metadata |
| Every tool: `title` + `readOnlyHint`/`destructiveHint` (+ `idempotentHint`, `openWorldHint`) | ✅ on all 10 tools, enforced by a unit test ([`crates/imcp2-core/src/tools.rs`](../crates/imcp2-core/src/tools.rs)) |
| No catch-all read/write tool; reads and writes are separate tools | ✅ 9 of the 10 tools are read-only; the one write is `canister_update_call`. |
| Tool names ≤ 64 chars | ✅ longest is 23 (`get_canister_oql_schema`) |
| `outputSchema` + structured content on every tool | ✅ enforced by a unit test |
| Certificates from a recognized authority | ✅ Let's Encrypt via Caddy |
| OAuth endpoint latency ≤ 10 s (discovery/registration/token) | ✅ all sub-second in probes |
| Support channel | ✅ <mcp@dfinity.org> (shown on every error screen) |
| Security-vulnerability reporting mechanism (a Software Directory Terms obligation) | ✅ [`SECURITY.md`](../SECURITY.md) → Hackenproof bug bounty |
| Public documentation by publish date | ✅ this repo's README + the landing page at <https://internetcomputer.org/icp-mcp/> (its one home, maintained in dfinity/internetcomputer-org; `https://mcp.internetcomputer.org` permanently redirects there) |
| Status/health visibility | ✅ <https://status.internetcomputer.org/> — the **ICP MCP** component on the ICP Statuspage, driven by the deployment's status dashboard (`monitoring/mcp-status`) through its Statuspage pusher. This is the only public status surface: the dashboard itself is published on staging alone (`SERVE_STATUS`, see `deploy/native/README.md`), not on `mcp.internetcomputer.org` (whose origin answers `/status/` with a redirect at the gateway) nor under `internetcomputer.org/icp-mcp/` |

Notes on auth mode: pure M2M `client_credentials` is unsupported by Claude
(every connection needs a user in the loop) — IMCP2's user-consent flow via
Internet Identity is exactly the supported shape. Against a DCR-only server
Claude registers a new client on each fresh connection (the registration store
is a bounded LRU of 10,000, which tolerates that churn); Anthropic recommends
**CIMD** (Client ID Metadata Documents) for high-traffic directory listings,
and the server implements it (PR #143's trust-policy-gated design) and
advertises it by default (`McpConfig::cimd_enabled`; the `imcp2` binary has it
on unless `OAUTH_CIMD_ENABLED=0`), so Claude selects CIMD and registers nothing.

## Blockers to resolve before submitting

### 1. Privacy policy URL (hard blocker) — resolved

> "Missing or incomplete privacy policies result in immediate rejection."

The two existing DFINITY policies don't cover this service:

- The [Internet Identity Privacy Policy](https://identitysupport.dfinity.org/hc/en-us/articles/36662081856148-DFINITY-Internet-Identity-Privacy-Policy)
  (effective 2026-04-07) scopes itself solely to processing "when you link
  your Internet Identity account with your Google account" and states "This
  Privacy Policy does not apply to any other data processing". It never
  mentions the MCP server, OAuth sessions, or AI-assistant connections — it
  cannot be cited for this connector, though it is the precedent for
  publishing a service-specific policy on the help center.
- <https://dfinity.org/privacy> is the foundation-wide website policy; legal
  would need to confirm (unlikely as-is) that it covers this service's
  processing.

So a **dedicated ICP MCP privacy policy** is needed. Anthropic's review
checks that the linked policy covers data collection, use/storage,
third-party sharing, retention, and a contact channel. Mapped to what this
server actually does, it should cover at least:

- **Collected/processed:** the time-boxed delegation (session key, chosen
  duration and access level), named account labels, OAuth client
  registrations (generated client id, redirect URI, last-used timestamp —
  `client_name` is echoed in the response but not stored), issued tokens and
  auth codes, and tool-call arguments passing through the server (canister
  ids, Candid/OQL arguments — whatever the user's chat sends).
- **Storage/retention:** session, token, and account state is held in bounded
  **in-memory** stores (lost on restart; sessions capped at the II grant
  duration, ≤30 days) — but OAuth client registrations are **persisted to
  disk** (`oauth-clients.json` in `IMCP2_STATE_DIR`, kept in the unit's
  `StateDirectory` so client ids survive redeploys) with no time-based expiry,
  only LRU eviction at 10,000 entries; they contain no user personal data
  (client id, redirect URI, last-used timestamp). Host-side tracing logs
  record method, path, status, and latency per request (never query strings or
  bodies) plus auth events that include session ids and the Service-scoped
  principal; the Service's own logs do not systematically record client IPs or
  user agents (Caddy runs without access logs). When a deployment enables
  shared sessions (several backends sharing sign-ins; off unless
  `IMCP2_SHARED_CANISTER_ID` is set), the storage changes: each session is
  also stored as an **encrypted record in an Internet Computer canister the
  deployment operates**. The record is the session key sealed
  (XChaCha20-Poly1305) under the operator's keyring, with the session id,
  grant expiry and access level inside the seal; it holds no user principal,
  anchor, client id or redirect URI. It is kept until the grant expires (at
  most 30 days) or the configured idle purge removes it, and **sessions then
  survive process restarts**. Separately, the canister's one pre-upgrade
  snapshot keeps a copy of the records present when the last upgrade attempt
  took it, successful or not, until the next attempt replaces it, which has no
  fixed deadline; a snapshot an operator takes by hand for maintenance keeps
  the records present then until it is deleted, by the next upgrade at the
  latest. New client
  registrations are no longer stored (the `imcp2_dcr1.` client id carries its
  redirect URIs); registrations made before sharing was turned on stay in each
  backend's `oauth-clients.json`, as before. Codes and tokens are
  self-contained sealed values, stored nowhere durably. The backend that ran a
  sign-in keeps the redirect that carried its code (the sealed code, the
  redirect URI and the client's state) in memory for about ten minutes, and
  the backend that issues an access token keeps it, sealed, in memory for
  about seven minutes (somewhat longer while that backend is slow to clean up,
  e.g. rebuilding its copy of the session records), so that a repeated step
  gets the same answer. See
  [`scoping-shared-sessions.md`](scoping-shared-sessions.md), 9.1, for
  everything the canister holds.
- **Public-network consequence:** calls the user makes execute on the
  Internet Computer, a public network, as the user's per-app principal; what
  an application records or publishes when called is governed by that
  application and may be publicly accessible — under the user's control, not
  a data-sharing choice of the server.
- **Third parties:** the connected AI assistant (results go back to it and
  its provider); the Internet Computer's public API boundary nodes
  (`icp-api.io`) and Internet Identity (`id.ai`), both **DAO-governed via
  the NNS, not DFINITY-operated**; the DFINITY-operated
  `dashboard.internetcomputer.org`; and,
  at the user's direction, the applications the user chooses to interact
  with — a call carries its arguments and the user's per-app principal to
  that application's operator, and app discovery fetches metadata from
  user-supplied origins. No analytics on the MCP endpoints today (say so
  explicitly, or disclose them if added).
- **Controller and contact:** DFINITY Stiftung; <mcp@dfinity.org>.

Publication venue: `https://internetcomputer.org/icp-mcp/privacy-policy/` —
the page's one home, maintained in dfinity/internetcomputer-org
(`public/icp-mcp/privacy-policy/`) and live there
(dfinity/internetcomputer-org#77, merged 2026-08-28, brought its text to the
current draft: the identifier-linkability wording and the updated third-party
list). The MCP server no longer serves a copy:
`https://mcp.internetcomputer.org/privacy-policy` answers with a permanent
redirect to that home ([#165](https://github.com/dfinity/imcp2/pull/165); the
gateway front redirects it as well). That canonical URL is what the
2026-09-28 submission entered in the portal. The reviewed source
text is [`icp-mcp-privacy-policy-draft.md`](icp-mcp-privacy-policy-draft.md).

### 2. Financial-transactions policy

The Directory Policy **prohibits connectors that transfer money,
cryptocurrency, or other financial assets, or execute financial
transactions**, and the portal's compliance step requires acknowledging this.

**The server is not a financial tool, and does not support financial
transactions:**

- **The connector serves no funding, creation, or canister-management
  tools.** Creating and funding canisters is work the user does with the icp
  CLI in their own terminal; deploying happens there as well, or through a
  proxy deployment service. The generic `canister_update_call`
  is not a way around that either: management-canister lifecycle calls must
  carry the TARGET canister as the request's effective canister id, which the
  update-call path does not set (it defaults to the callee, `aaaaa-aa`), so
  the boundary node rejects them. No dedicated management tooling is served,
  and
  none of this moves funds.
- `canister_update_call` **refuses the standardized value-moving methods** —
  the ICRC-standard transfer/approval names
  (ICRC-1/ICRC-2 plus ICRC-4/-7/-37) and the NNS/SNS governance method
  `manage_neuron` (neuron staking and disbursement, on every SNS DAO's
  governance as well as the NNS's) on every canister, and the ICP and
  cycles ledgers' own `transfer`/`send_dfx`/`withdraw`/`create_canister`
  methods on those ledgers, the cycles-minting canister's funding-completion
  methods (`notify_top_up`, `notify_create_canister`, `notify_mint_cycles`,
  `create_canister`), refuses any method whose name carries a financial
  keyword as a whole word (`transfer`, `withdraw`, `swap`, `trade`,
  `exchange`, `pay`, `buy`, `deposit`, …, with no exemptions) on every
  canister,
  and refuses **every** update call to a canister whose
  own Candid interface declares ICRC-1 or ICRC-2 methods — every ICRC ledger
  and the ICP ledger, detected from the canister itself; an update call needs
  that published interface, so a canister that publishes none, or whose
  interface cannot be read, is refused outright — and to the
  financial-service canisters it carries; the refusal tells the user to
  perform the operation
  outside the connector, in a trusted interface they control, and names no
  venue (a refused canister-creation or funding-completion call points at the
  user-run icp CLI). The policy is stated in the server-level instructions —
  the field the directories scan — where it covers the whole surface at once,
  and a unit test holds it there. Those instructions state the policy and
  describe the three checks that enforce it — by method name, by destination,
  and by the canister's own published interface — plus the one thing none of
  them judges, so a reader knows what the guard covers without being told it
  is incomplete (the review asked for exactly that). The keyword list, the
  interface markers and the canister ids are in the guard and in the refusal
  an attempted call receives, so the instructions carry no copy of them to
  keep in sync; the three example keywords they do name are pinned to the
  guard by the same unit test.
- The README and the server instructions both state explicitly that
  financial transactions are not supported. The landing page is no longer one
  of them: #165 moved it to <https://internetcomputer.org/icp-mcp/>,
  maintained in dfinity/internetcomputer-org, and the page committed there
  carries no policy text. Stating otherwise here would be a claim about
  content this repository cannot keep true, so adding the posture to that
  page belongs in that repository.

**Posture, stated plainly — the black-and-white answer the compliance step
needs:** no tool initiates or executes a transfer of the user's funds.
Financial ledger methods are refused, and no funding or management tools are
served at all — users run those operations themselves with the icp CLI. The
financial-transactions acknowledgment is made on that basis, without
qualifications.

**mcp-review thread:** an email to <mcp-review@anthropic.com> (2026-07-31)
asked ahead about this acknowledgment, describing the funding tools the
server served at the time. It got an automated acknowledgement only (ticket
`#120537913`, from directory@mail.anthropic.com) and no human reply, and the
question is moot: those tools are gone and ledger methods are refused, as
above. The submission made the acknowledgment on that basis; if a reviewer
raises it, answer with the posture above.

Related point for the same step: the **model-readable metadata describes the
surface and the constraints on using it, without attempting to manipulate
Claude**. The server instructions, all 10 tool descriptions, and every
argument and reply schema each say what their tool does, returns, rejects, and
requires — the guidance a caller needs to use it correctly and safely, which
both directories expect a description to carry, including `open_app`'s "do not
construct a domain from the name". What none of them carries is the set of
manipulations the directories prohibit: unrelated behavioral instructions,
overly broad triggering, preference over or interference with other tools,
calls to unrelated external software, and hidden or obfuscated instructions. A
unit test (`model_readable_metadata_respects_marketplace_policy`) guards that
across every one of those surfaces, and what it guarantees is worth stating
exactly: it rejects an enumerated set of phrasings — the ones that appeared here
before, plus the ones review named — and, completely, any character outside a
small allowlist, so nothing invisible can ride along in a field doc. Judging a
novel phrasing of a prohibited intent stays human review's job.
`the_policy_gate_catches_what_it_lists` keeps the gate live from both sides, and
`open_app_metadata_forbids_a_constructed_domain` pins the safeguard itself.
Each description also matches the tool's behavior, so no side effect is
implicit — with one deliberate exception: the financial-transactions policy is
stated in the server-level instructions and in no tool description (a policy
paragraph inside `canister_update_call`'s description would read as a hint that
the tool is usable for financial transactions), and a test
(`financial_policy_is_a_server_instruction_not_a_description`) keeps it that
way. The refusal itself is the tool's error text at call time.

Related honesty point for the same step: there is **no per-call confirmation**
for sensitive methods server-side today —
mitigations are the explicit access-level choice on the II consent screen
("Questions only" vs "Actions & questions", enforced at IC ingress),
revocability at any time via id.ai/manage/settings (≤5 min latency), and
accurate `destructiveHint` annotations (which make Claude prompt before each
destructive call).

### 3. Reviewer access — self-serve, no shared identity

**Decided:** reviewers create their own Internet Identity rather than being
handed a shared test account, and the test-credentials field points them at
the setup instructions on <https://internetcomputer.org/icp-mcp/>. This is the
right call for this connector: Internet Identity is passkey-based and
device-bound, so a "shared account" would mean circulating a recovery phrase,
and every read-only tool works against public network state, so a
freshly-created identity exercises the bulk of the surface within a minute.
The instructions went in with the 2026-09-28 submission package (the draft is
under *Reviewer test instructions* below).

One tension to be ready for: the review criteria say *"Test credentials:
required, and they must be for a fully populated account"*, and in a Verified
review the reviewers run a functional test of each tool. Self-serve sign-up
is a reasonable answer for an authentication system nobody can pre-provision
into, but a reviewer may still ask for a populated account — most plausibly
to exercise `canister_update_call` against an app where the identity has
data.
If that comes back, the fallback is a dedicated identity with a recovery
phrase in the team vault and an account at a demo app. (No controlled canister or
cycles balance is needed: the connector has no canister-management tools.)

**What went in, and what the review taught (2026-10-27):** the portal's
test-credentials field was filled with an SSO test account instead of the
self-serve text — Internet Identity's *SSO* option with the company domain
`yettodo.org`, signing in through an Okta integrator org (user
`anthropic-icp-mcp`, password in the portal field) to an
account at the YetToDo demo app that already holds data, which is exactly the
"populated account" the criteria ask for. The reviewer's first attempts
failed because the username reached Okta with an invisible zero-width space
before the `@`; the fix was to give the bare username with no domain (Okta's
*Allow short match* setting accepts it) and to ask the reviewer to type it.
Keep the credentials field free of `@` and of anything that could be
mistaken for Markdown, and verify a sign-in from a clean browser after every
edit of that field. The Okta integrator org is free and is deactivated after
a period of inactivity, so sign in to its admin console every couple of months.

### 4. Production build can no longer be verified from outside

Production has been redeployed since this document first flagged it as
behind `main` (it then reported `bbf0844`, v0.1.1, the old 26-tool surface):
as of 2026-09-01 the live `/mcp` endpoint, the OAuth discovery documents,
and the II callbacks document all match the current codebase's shape, and a
deployed instance of the current build serves the 10-tool surface this
document describes. What can NO longer be confirmed externally is the exact
commit: `mcp.internetcomputer.org` now sits behind Internet Computer
HTTP-gateway infrastructure that forwards only the MCP and OAuth paths, so
`/version` answers with a redirect at that edge instead of the build report.
Before submitting, have the operators confirm production runs a `vX.Y.Z`
release cut from current `main` (on-host `curl localhost:8000/version`, or the
deploy workflow's record) — or have the fronting layer forward `/version`
again so the check works from anywhere.

Since then the release scheme from
[#204](https://github.com/dfinity/imcp2/pull/204) is in place — an
`rc-X.Y.Z-N` tag deploys a candidate to staging, the matching `vX.Y.Z` tag
publishes the crates (which production embeds) and the local MCP — and the
crates are at 0.6.0. The on-host check above is still how the exact commit
production runs gets confirmed.

### 5. Icon asset — ready

The official ICP mark is committed at
[`assets/icp-logo.svg`](assets/icp-logo.svg), with square, transparent PNG
exports beside it for the portal's icon field:
[1024×1024](assets/icp-logo-1024.png) and [512×512](assets/icp-logo-512.png).
Upload whichever the portal asks for; exact specs surface in its UI, and any
smaller size downscales cleanly from the 1024.

The mark is ~2.05:1, so the exports centre it at 84% of the canvas width on a
square transparent field — no cropping, even margins, and it sits correctly on
both light and dark listing backgrounds. Regenerate with the Chromium
rasteriser if the source ever changes (lighter rasterisers mis-render its
`linearGradient` with a `rotate` transform). This is the *listing* icon only:
the served pages keep using the DFINITY wordmark
([`crates/imcp2-core/src/assets/dfinity-logo.svg`](../crates/imcp2-core/src/assets/dfinity-logo.svg)) for their
"Hosted by" footer.

## Portal field drafts

What the 2026-09-28 submission was built from; portal limits in parentheses.
Two fields went in differently from their drafts and are marked
**superseded** below with what was submitted. Keep the rest current for the
next edit of the listing.

- **Server URL:** `https://mcp.internetcomputer.org/mcp`
- **Transport:** Streamable HTTP
- **Authentication mode:** OAuth 2.0 with Dynamic Client Registration
  (`oauth_dcr`)
- **Name** (≤100 chars): **submitted as `Internet Computer`**, which
  supersedes the draft `Internet Computer (ICP)` (the landing page's `ICP MCP`
  was the other alternative). The display name is hard to change after
  publication.
- **URL slug** (permanent once published): **submitted as `icp`**, which
  supersedes the draft `internet-computer`; the manage page is
  <https://claude.ai/directory/manage/icp>.
- **Tagline** (≤55 chars): `Connect your AI chat to the Internet Computer`
- **Description** (≤2000 chars, draft):

  > The official connector between Claude and the Internet Computer, hosted by
  > DFINITY. Sign in once with Internet Identity — no keys or seed phrases in
  > the chat — and Claude can work with the IC directly: fetch a canister's
  > Candid interface, read app data via typed queries
  > or OQL, and discover the canisters behind any IC app from its name or URL.
  > With your consent it can also act as your Internet Identity accounts at a
  > specific app. Financial transactions are not supported: token-ledger
  > transfer and approval methods are refused to protect you, and there are
  > no funding or canister-management tools.
  >
  > On the Internet Identity consent screen you explicitly choose the session
  > duration (10 minutes to 30 days) and the access level: "Questions only"
  > or "Actions & questions". For a Questions-only session, the Internet
  > Computer itself rejects actions at ingress, not just this server, and you
  > can revoke any connection at https://id.ai/manage/settings. Every tool
  > declares what it does (read-only, state-changing, or destructive — the
  > destructive ones prompt before running), returns structured results, and
  > identity-bearing results echo the app origin they were derived for, so
  > mismatches are visible. The server never guesses domains from app names —
  > lookalike domains are refused rather than resolved.
- **Categories** (1–5): Developer tools; plus whatever the portal offers
  closest to data/productivity/web3.
- **Documentation URL:** `https://internetcomputer.org/icp-mcp/` (the landing
  page's home; `https://mcp.internetcomputer.org` permanently redirects there.
  README as backup: `https://github.com/dfinity/imcp2#readme`)
- **Privacy policy URL:** `https://internetcomputer.org/icp-mcp/privacy-policy/`
  (live; the old `https://mcp.internetcomputer.org/privacy-policy` permanently
  redirects there). A missing or incomplete
  policy is documented as immediate rejection. Do not substitute the
  foundation-wide `dfinity.org/privacy`.
- **Support contact:** `mcp@dfinity.org`
- **Company:** DFINITY Foundation / DFINITY Stiftung, `https://dfinity.org`,
  plus a named primary contact for review updates.
- **Data handling:** declare the gateway model honestly. DFINITY operates
  the server itself plus `dashboard.internetcomputer.org`, but **not** the
  rest of what it talks to:
  the API boundary nodes (`icp-api.io`) and Internet Identity (`id.ai`) are
  DAO-governed through the NNS. So this is not "first-party APIs only" on
  two counts: that, and user-directed calls being forwarded to third-party
  application canisters chosen by the user (carrying the call arguments and
  the user's per-app principal), plus app discovery fetching metadata from
  user-supplied origins. Pick the portal option matching a
  legitimately-proxied/gateway service; if the options don't fit, put this to
  mcp-review as a follow-up (the 2026-07-31 email did not cover it) rather
  than self-certifying "own API". No personal-health data. No ads or
  sponsored content.
- **Icon:** [`docs/assets/icp-logo-1024.png`](assets/icp-logo-1024.png)
  (square, transparent; 512 variant beside it).
- **Allowed link URIs:** none needed (no `ui/open-link` usage).
- **Example prompts** (≥3 required; all work with a fresh Questions-only
  session):
  1. *"What interface does canister gftcp-myaaa-aaaar-qcaaa-cai expose,
     and what can it do?"*
  2. *"Open opencloud.org and list my accounts there."*
  3. *"Does the canister behind https://opencloud.org expose an API doc, and
     what does its interface look like?"*
  4. *"What canisters are behind https://opencloud.org, and which one holds
     the app's data?"*

### Reviewer test instructions (draft for the test-credentials field)

**Superseded in the portal** by the SSO test-account instructions described
under blocker 3; the draft below is the self-serve version it replaced, kept
for the next listing that cannot provision an account.

> 1. No shared test account is needed, and none would work well: Internet
>    Identity is passkey-based and device-bound. Create your own at
>    https://id.ai — it takes under a minute — then add the connector by
>    following the setup instructions at https://internetcomputer.org/icp-mcp/.
>    Every read-only tool works with any identity, because it reads public
>    network state.
> 2. On the consent screen pick a session duration and an access level:
>    "Questions only" exercises the 9 read-only-annotated tools; "Actions &
>    questions" additionally allows state-changing calls
>    (`canister_update_call`).
> 3. Try the example prompts above. On a Questions-only session a
>    state-changing call made AS YOUR APP ACCOUNT (`canister_update_call`
>    with a `derivation_origin`, so it is signed with that session's
>    delegation) is rejected by the network, and the tool reports the
>    failed call — that behavior is intended, and reconnecting under
>    "Actions & questions" is what permits such calls. A call with no
>    `derivation_origin` is not signed with the delegation at all: it runs
>    as the anonymous principal, so the access level does not decide it.
>    The connector's own checks still do — the financial-transactions guard's
>    name and canister-id checks run before any identity resolution or network
>    I/O, and its interface check runs once the canister's declared interface
>    is read, before the call is signed or sent (an update call needs that
>    published interface: a canister that publishes none, or whose interface
>    cannot be read, is refused rather than called), so a call it refuses is
>    refused with or without an origin — and past that the canister
>    decides. The server instructions describe both, so the assistant can
>    explain which case a call is in. Access is revocable at
>    any time at https://id.ai/manage/settings.
> 4. No canister creation, funding, or dedicated management tool is served,
>    so there is nothing to provision: that work happens outside the
>    connector, with the icp CLI. (`canister_update_call` is not a substitute:
>    management-canister lifecycle calls need the target as the effective
>    canister id, which that path does not set, so the boundary node rejects
>    them.)
> 5. Financial ledger operations are refused by design: asking the assistant
>    to move tokens returns a policy message saying financial transactions
>    are not supported and recommending the operation be performed outside
>    this connector, in a trusted interface you control — that behavior is
>    intended. The message names no specific venue, and a test enforces
>    that, so do not expect it to name a wallet.

### The seven compliance acknowledgments

Topics: directory guidelines, first-party API usage, financial transactions,
AI media generation, prompt injection, conversation-data collection, public
documentation. **Financial transactions** is a clean acknowledgment: no
tool initiates or executes a transfer of the user's funds — financial ledger
methods are refused on every canister, every update call to a canister whose
published interface declares ICRC-1/ICRC-2 methods is refused, and no funding
or management tools are served (users run those operations with the icp CLI).
State the limit in the same breath rather than implying a seal: every update
call needs the canister's published interface — a canister that publishes
none, or whose interface cannot be read, is refused outright — and the guard
refuses every canister whose interface declares ICRC-1/ICRC-2 methods; what it
does not judge is a bespoke method on a canister whose published interface is
not a ledger's.
**First-party API usage** is answered by describing the architecture as it
is: DFINITY operates the connector itself; it reaches the network through
public Internet Computer infrastructure (`icp-api.io`, `id.ai`) and forwards
user-directed calls to the application canisters the user names — state
exactly that in the acknowledgment. The **prompt-injection** acknowledgment is a clean yes: tool
descriptions are static and contain no hidden instructions, and the
`skill://` resources return DFINITY-authored how-to documents from a
reviewed, versioned bundle compiled into the binary at build time — the
server retrieves no instructions over the network. The rest
are straightforwardly true: the server collects nothing from the
conversation beyond tool arguments and generates no media.

## Submission-day checklist

- [x] Privacy policy entered in the portal — `https://internetcomputer.org/icp-mcp/privacy-policy/`, the page's one home (live; the old mcp.internetcomputer.org URL permanently redirects there), entered with the 2026-09-28 submission (blocker 1)
- [x] Financial-transactions acknowledgment is a clean yes (blocker 2): the server does not support financial transactions. No mcp-review reply is needed; if one arrives, answer with the stated posture. The first-party-API/data-handling question was NOT in the 2026-07-31 email: raise it with mcp-review only if the portal's data-handling options don't fit
- [x] Reviewer access settled: self-serve Internet Identity, test-account instructions included in the submission package (blocker 3) — if a reviewer asks for a populated account, provision a demo-app account (no funding needed: there are no funding or canister-management tools)
- [x] Release cut: the crates are at 0.6.0 and the `rc-*` (staging candidate) / `v*` (release) tag scheme from [#204](https://github.com/dfinity/imcp2/pull/204) is in place. Confirming the exact commit production runs stays an on-host check or the deploy workflow's record — externally `/version` is cut off by the gateway front (blocker 4)
- [x] Square PNG icon exported — `docs/assets/icp-logo-{1024,512}.png` (blocker 5)
- [x] Every tool exercised once by the submitter (portal asks you to confirm this; MCP Inspector or a custom connector in Claude both count) — confirmed with the 2026-09-28 submission; the reviewer's own run then passed all 10 tools
- [x] Submitter is on a paid Claude plan (the portal's only access requirement; no organization role is needed)
- [x] Review passed (2026-10-28, after the 0.6.0 guard change the reviewer asked for) and the listing published at <https://claude.ai/directory/connectors/icp>, with the Verified checkmark
- [ ] Icon and categories: the live catalog record has no icon and no categories, so the listing shows a placeholder letter and is not browsable by topic. Add the 1024×1024 PNG from blocker 5 and pick categories through a listing edit in the portal; edits go through review, and the live listing stays up meanwhile
- [ ] <!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. --> **[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** Before production enables shared sessions (release 0.20.0 ships them off): legal and product sign off the privacy-policy wording for encrypted session records in an Internet Computer canister and sessions surviving restarts (the "Storage/retention" bullet above, and the marked passages of [`icp-mcp-privacy-policy-draft.md`](icp-mcp-privacy-policy-draft.md)), the served policy is updated, and whether the listing's data-handling answers need a change is decided
- [ ] <!-- NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records. --> **[NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records]** Before production sets `IMCP2_DEPLOY_SHARED_RECORDS` (off by default): legal and product sign off the privacy-policy wording for encrypted deploy records in the session canister (canister ids, log tails and results, kept one day, not deletable earlier) and for uploaded bundles staying on disk across a restart (the passages marked "deploy records" in [`icp-mcp-privacy-policy-draft.md`](icp-mcp-privacy-policy-draft.md)), the served policy is updated, and whether the listing's data-handling answers need a change is decided. This document does not describe the deploy tools (`icp_deploy`, `icp_deploy_upload`) or their data yet; that comes first
