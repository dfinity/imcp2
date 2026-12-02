# Cloud Engine deployment: consolidated documentation fixes

Research + live testing, 2026-12-01. Grounded in tests against a real cloud engine, all
performed through ICP MCP with no `icp` CLI. Engine-specific identifiers (engine id, subnet,
operator and principals) are redacted to placeholders throughout — this repo is public.

Organised as **one section per repo** so each can land as a single PR.

---

## 0. The finding in one paragraph

`icp_deploy` already deploys to Cloud Engines, completely, in one call. Pass the engine's
subnet id as `subnet` and the icp-project library detects a `CloudEngine` subnet, resolves
the engine's operator via `getEngineOperatorBySubnet`, and creates the canisters **on the
Engine Operator** — free, 0 cycles — instead of buying them from the cycles ledger.
Everything after the create (settings, env vars, Candid check, install, chunking, asset
sync) is identical to mainnet. No `proxy` calls, no CLI, no identity linking. **Not one
document says so.** The ICP MCP side does not mention Cloud Engines at all, and the OpenCloud
side still presents the low-level `proxy` → `create_canister` → `install_code` mechanism as
*the* way to deploy.

The fix is **not** to replace one with the other. Both paths are supported and the choice is
forced by the deployment setup: where `icp_deploy` takes an uploaded bundle and the sandbox
that built it has no outbound network (today, ChatGPT Chat), the only route is `proxy`. A
server that reads the bundle by path needs no upload and is unaffected. What is missing on
both sides is the router between them, and the fact that the two paths act as *different*
principals. See D7.

### Verified behaviour

| Mechanism | Evidence |
|---|---|
| `get_subnet()` resolves: explicit `subnet` → else subnet of first canister in `canister_ids` → else **a random public subnet** | `icp-project` 0.2 `operations/create.rs` |
| `CloudEngine` subnet → create on the Engine Operator (free, `amount` ignored); fallback to subnet-scoped mgmt create only if no operator registered (also free, needs subnet-admin) | same |
| non-engine subnet → cycles-ledger create, ~$4/canister | same |
| `subnet` is parsed as a Principal — an `engine-<uuid>` id is rejected | `deploy/mod.rs:392` |
| `icp_deploy` signs as the II principal derived at **`https://cli.id.ai`** | `deploy/mod.rs:548` (`CLI_ORIGIN`) |
| wasms > 2 MiB are chunked automatically (1 MiB chunks, `upload_chunk`/`install_chunked_code`) | `operations/install.rs:176` |
| canister settings are **merge-only** — controllers are never removed | `operations/settings.rs:128` |

### Live tests

| # | Test | Result |
|---|---|---|
| 1 | Hand-built bundle → `icp_deploy(environment:"ic", subnet:"<engine-subnet-id>")` | `deployed`; created `<canister-a>`; 0 cycles; one call |
| 2 | 2-canister bundle, `canister_ids` set, **no `subnet`** | probe1 upgraded in place, probe2 created `<canister-b>` **still on the engine** → subnet inherited from `canister_ids` |
| 3 | `getEngineOperatorBySubnet(<engine-subnet-id>)` | → `<engine-operator-id>`; both canisters allocated from the operator's own canister-id range |
| 4 | `__META_*` in bundle `settings.environment_variables` | applied via `update_environment_variables`, `created: []` — console naming works through `icp_deploy`, no operator calls |
| 5 | `settings.controllers: [<engine-operator-id>]` in the bundle | accepted and applied — **an agent can set arbitrary controllers at deploy time** |
| 6 | Candid `query` to the Engine Operator | **refused** — operator declares OQL, server routes reads through OQL |
| 7 | OQL `{"start":"canister"}` as a non-member | `caller not allowed to read 'canister'`; only `custom_domain, inference_provider, node` visible |
| 8 | `derivation_origin: "https://cli.id.ai"` on a canister tool | rejected (host does not resolve) |

### The identity trap, measured

Same user, same session, three origins → three principals → three different roles:

| Derivation origin | Principal | Role on the Engine Operator |
|---|---|---|
| `https://opencloud.org` (console) | `<owner-principal>` | **EngineOwner** |
| `https://cli.id.ai` — **what `icp_deploy` signs as** | `<deploy-principal>` | **EngineDeveloper** |
| `https://<operator>.icp.net` (operator app) | `<operator-origin-principal>` | **none** |

The registry doc currently tells agents to enroll the *third*. `icp_deploy` needs the
*second*. Nothing documents that, or how to obtain it
(`get_app_principal` with `derivation_origin: "https://cli.id.ai"`).

**The `cli.id.ai` principal is stable** — it survives reconnecting the connector and starting
a new session. Enrollment is therefore **one-time per engine**, not per session. Say so
wherever enrollment is described: an agent that hits an authorization failure should not
assume its principal rotated and re-ask the owner to enroll, and a user should not expect to
repeat the step. Corollary worth stating in the same breath: the principal is per *user*, so
a second person deploying to the same engine needs their own enrollment.

---

## 1. Decisions taken (settle these before writing)

**D1 — Canonical home: `skill://deploy-with-mcp`.** It is owned by this repo (served by the
deploy server via `DEPLOY_SKILL_MD`, *not* in `BUNDLED_SKILLS`), so it ships without upstream
coordination; and it is the skill `icp_deploy`'s own description points at, so it is what an
agent holding the tool actually loads. `deploy-to-cloud-engine` is a verbatim mirror of
`skills.internetcomputer.org` and changes slowly — it gets a router at the top, not the
procedure.

**D2 — One `subnet` rule, pasted verbatim everywhere:**
> Pass the engine's subnet id as `subnet` on **every** deploy of that app. It is required on
> the first deploy (empty `canister_ids`) and harmless afterwards. Omitting it later happens
> to work only because the subnet is inherited from `canister_ids`.

Simplest rule that is never wrong. Replaces the three conflicting rules the drafts produced.

**D3 — Recovery from a first deploy that missed `subnet`.** Canisters cannot be moved between
subnets. The procedure is: record the stray ids but **do not** write them into the mapping the
next deploy will read; redeploy from an **empty** `canister_ids` with the correct `subnet`;
tell the user to delete the strays. The app's canister ids change. Do not suggest the `icp`
CLI in any MCP-facing document.

**D4 — Console app naming: default to `__META_*`.** It rides in the bundle's canister settings
and survives every `icp_deploy` with no authenticated call (test 4). `setApp` is richer but
needs a principal that both holds a role at the operator origin *and* controls the canisters —
reachable only by enrolling the operator-origin principal *and* listing it in the bundle's
`settings.controllers`. Present it as the opt-in path, not the default.

**D5 — Engine Operator reads go through OQL where OQL covers them.** Do not document the
`canister_update_call` workaround; it works but is semantically wrong and costs a round of
consensus. For the reads OQL does *not* model — `myRole`, `getRole`, `canisterLogs`,
`canisterMetrics` — the supported route is a Candid query with `not_in_oql: true`, added to
`canister_query` by the code change in this PR (§2.7). Written before that change, earlier
revisions of this document said Candid queries to the operator were refused outright; they
are not, once this PR lands.

**D6 — Landing order: imcp2 → OpenCloud canisters → skill registry.** Each PR must be correct
on its own, since the three ship on different cadences. Do not write sentences that describe
another surface's current contents.

**D7 — Two supported deploy paths, chosen by one testable condition.** This is the routing
rule every surface must agree on, and it is *not* "use `icp_deploy` unless it is missing":

> **Look at the `icp_deploy` tool you were given, then at your sandbox.**
>
> - It takes **`bundle_path`** (and there is no `icp_deploy_upload` tool): the server reads
>   the bundle off the filesystem. Nothing is uploaded, so outbound network does not come
>   into it. Use `icp_deploy`.
> - It takes **`bundle_upload`**: the bundle must be `PUT` to the server first, by a `curl`
>   that runs **in the environment that built it**. With outbound HTTPS from there, use
>   `icp_deploy`. Without it, deploy through the Engine Operator's `proxy` instead: its
>   `create_canister` and `install_code` calls travel as MCP tool calls, which the host
>   makes, so they need nothing from the build sandbox.
>
> Both paths reach the same engine and produce the same result.

The server decides which of the two it offers and advertises exactly one: `IcDeployTools::tools()`
(`deploy/mod.rs:648–667`) strips the argument it does not take from `icp_deploy`'s input schema,
drops the upload tool entirely when it reads by path, and rewrites the bundle sentence in the
description. So the branch above is readable straight off the tool list — do not infer it from
the client's name.

Today the one product in scope that falls on the `proxy` side is **ChatGPT Chat**, whose code
sandbox has no outbound upload. ChatGPT Work, Codex and the Anthropic clients can all upload,
so they take `icp_deploy`.

Consequences that must be reflected everywhere:

- The `proxy` path is **not legacy and must not be demoted to a footnote**. It is the required
  and only path for a supported client, and its documentation has to stay complete and
  correct, including chunked install.
- The two paths need **different enrollments**: `icp_deploy` acts as the `https://cli.id.ai`
  principal, the `proxy` path acts as the operator-origin principal
  (`get_app_principal` at `https://<engine_operator_id>.icp.net`). Neither enrollment helps
  the other path.
- Chunking cuts both ways, and the two paths have **different limits**: `icp_deploy` chunks
  automatically above 2 MiB of wasm (`operations/install.rs:176`), so a large wasm is no
  reason to *choose* the `proxy` path. **On** the `proxy` path the agent hand-drives
  installation through `canister_update_call`, and the binding limit there is not the wasm
  and not the ingress message — it is `MAX_CANDID_TEXT_BYTES`, 1 MiB, applied to the complete
  **textual Candid `args`** before parsing (`calls.rs:517`, enforced in `encode_args` at
  `calls.rs:825–829`). The wasm travels inside that text as a blob literal, where escaped
  bytes cost three characters each, and the `proxy` wrapper record is counted too. So the
  practical ceiling is roughly **300 KB of wasm**, not 2 MB, and chunk sizes must be computed
  from the encoded `args` rather than from the module. Size the chunks against the text, with
  headroom for the wrapper.

---

## 2. PR for `dfinity/imcp2` (this repo)

Highest leverage and fully self-contained — no coordination with anyone.

### 2.1 `crates/imcp2-core/src/deploy/mod.rs` — `subnet` parameter description

Current text is the whole problem: *"Subnet to create canisters on. Default: picked by the
network."* An agent cannot learn from that that this is the cloud-engine switch, nor that
omitting it costs money. Replace with something like:

> Subnet to create canisters on, as a subnet **principal** (not an `engine-…` id).
> **This is how you deploy to a cloud engine:** pass the engine's subnet id and the canisters
> are created by the engine, free and holding 0 cycles, instead of being bought from the
> user's cycles balance. Pass it on every deploy of that app; it is required on the first one.
> Omitted, the subnet of the first canister already in `canister_ids` is used, and when that
> is empty too, a random public application subnet — which bills the user. See
> `skill://deploy-with-mcp`.

### 2.2 `deploy/mod.rs` — `cycles` parameter description

Append: *"Ignored on a cloud-engine deploy: engine canisters are free and hold 0 cycles."*

### 2.3 `deploy/mod.rs:704` — tool description

Append one sentence after the `ic`-network clause: a cloud engine **is** on the `ic` network;
`subnet` selects it; `skill://deploy-with-mcp` has the procedure. Also qualify the
NOT ENOUGH CYCLES sentence — that error cannot occur on an engine deploy, so seeing it means
`subnet` was missing or wrong and the deploy is about to create billed public canisters.

Also mirror the upload prerequisite from §2.4b, but **only in the `UPLOAD_STEP` text**, which
`tools()` replaces with `PATH_STEP` on a server that reads the bundle by path — otherwise a
path-based server serves an upload caveat that does not apply to it. Inside that step: if the
environment that builds the bundle has no outbound HTTPS, this tool is not the path — use the
Engine Operator `proxy`. An agent that reads only this description should still route
correctly.

### 2.4 `deploy/server.rs:91` — the "DEPLOYING." blurb

"creating new canisters from the user's cycles balance" is now conditional. Make it
*"from the user's cycles balance, or free on a cloud engine's subnet (`subnet`)."*

### 2.4b `deploy/mod.rs` — `icp_deploy_upload` description

This is the **single highest-value string change in the set**, and it belongs at the *front*
of the description, not appended to it.

The ordering matters. An agent reads `icp_deploy`'s description, learns it needs an upload,
calls `icp_deploy_upload`, and only then discovers its sandbox cannot run the returned `curl`.
For a client class that can *never* run it, that failed `curl` is a wasted turn on every
single deploy, and an agent that reads the failure as transient will retry it. The routing
hint has to be the first thing in the description, so the agent can rule the path out before
spending the call.

Proposed opening sentence, before the existing text:

> **Before calling this: the `curl` it returns must run in the environment that built the
> bundle, with outbound HTTPS from there.** If your sandbox has no outbound network, this
> tool and `icp_deploy` are not your path — deploy to a cloud engine through the engine's
> Engine Operator `proxy` (`create_canister`, then `install_code`), which travels as MCP tool
> calls and needs nothing from your sandbox. Chunk there with `upload_chunk` /
> `install_chunked_code`, sizing chunks against the textual Candid `args` (1 MiB limit,
> escaped bytes cost three characters each), not against the wasm.

Then the existing description (ticket, limits, `upload_id`, expiry) follows unchanged. Add to
its error guidance that a `curl` which cannot reach the network at all is **not** the
too-large case the description already covers, and is not retryable — switch paths instead.

Worth mirroring the first sentence in `icp_deploy`'s own description (§2.3) so an agent that
reads only that one still routes correctly, and in `deploy-with-mcp.md` (§2.5) so the skill
and the tools agree.

### 2.5 `static/skills/deploy-with-mcp.md` — the main work

This file is owned here (it is not part of the upstream mirror), so it can be edited freely.

- **Up front, before the three steps: the D7 router.** State the branch — `bundle_path` means
  no upload is involved; `bundle_upload` means outbound HTTPS from the build environment is
  required — so an agent that cannot upload stops immediately and goes to the Engine Operator
  `proxy` path instead of burning turns on a `curl` that cannot work. This skill should name
  the condition, not the client.

- **Frontmatter `description`:** add cloud engine / OpenCloud / engine subnet trigger words,
  so the skill is routed to when the user says "deploy to my engine".
- **New section "Deploying to a cloud engine"**, after Step 3 and before Common Pitfalls:
  - same three steps, one extra argument; the engine is on the `ic` network
  - explicitly: do **not** use the Engine Operator `proxy` path, and do **not** hand off to
    `icp deploy` with a linked identity
  - **finding the subnet id** — read it: `listMyEngines` then `getEngineViews([id])` on the
    registry `q6cfj-fyaaa-aaaar-qb77q-cai`, signed at `derivation_origin:
    "https://opencloud.org"`. The registry is Candid-queryable (`oql: false`), so normal
    `canister_query` works. Or ask the user (console → Settings).
  - **mandatory gate** before a first deploy: `getEngineOperatorBySubnet(<subnet>)` must
    return an operator. If it does not, the id is not an engine's or the engine is not
    provisioned — **do not call `icp_deploy`**.
  - **identity preflight**: `get_app_principal` at `https://cli.id.ai`; that principal needs a
    role on the engine; owner grants it with `enrollEngineDeveloper(<engine id>, <principal>)`
    or the console invite link. Note that it cannot be verified from the agent side
    (see the gap in §5), so if it is unconfirmed, ask the user rather than deploying.
  - the D2 subnet rule, verbatim
  - **stop rule**: if the subnet id cannot be established or enrollment is unconfirmed, do not
    deploy at all. Never deploy without `subnet` as a way to make progress.
  - **"app already deployed?" branch**: `subnet` only affects canisters being *created*.
    An app with a populated `canister_ids` on another subnet **cannot be moved** to an engine;
    it must be redeployed from an empty mapping with new ids.
  - keep a user-facing confirmation on the engine path too — name the engine, the subnet id,
    the number of canisters, and that it is free. If the agent's own sentence says
    "~$8 from your balance", the user catches the wrong subnet.
- **Step 2 "Call the tool":** a `subnet` bullet with the default-resolution order, so an agent
  skimming to the call site cannot miss it.
- **Prerequisites:** qualify the cycles bullet for engines; add a bullet that an engine
  deploy needs a role on the engine.
- **Common Pitfalls** — add:
  - *first cloud-engine deploy without `subnet`* — the expensive one, with the D3 recovery
    written as ordered steps
  - *enrolling the wrong principal* (console or operator origin instead of `cli.id.ai`)
  - *passing an `engine-…` id as `subnet`* — it must be the subnet principal
  - *expecting `cycles` to matter on an engine*
  - *trying to verify or delete engine canisters afterwards* — the controlling principal is
    `cli.id.ai`, which no other MCP tool can sign as

### 2.6 Optional, worth considering

- Have `icp_deploy` **report which path it took** in the phase log (`create X on engine
  operator <id>` vs `create X via cycles ledger`). Today both paths log an identical
  `create X: ok`, so neither the agent nor the user can tell that a deploy was billed. This is
  the single cheapest guard against the cost bug and is a code change, not a doc change.
- Consider warning (or requiring confirmation) when `canister_ids` is empty **and** `subnet`
  is absent — that exact combination is the money-losing case.
- `subnet_uses_engine_operator` (`deploy/calls.rs:265`) is a **live trait hook, not dead
  code** — an earlier revision of this document had that wrong and recommended dropping it.
  `deploy/run.rs` hands `AgentCalls` to the library as `dyn CanisterCalls`, `UntilStopped`
  forwards the method (`deploy/calls.rs:368–370`), and the library's own creation path calls
  it to detect an engine subnet. Grepping this repo for call sites finds none precisely
  because the only caller is upstream, through the trait. The warning above would be an
  *additional* use of the existing hook, called directly as a preflight before the deploy
  starts — nothing to remove.

### 2.7 `not_in_oql` on `canister_query` — **done, in this PR**

Unlike everything else in this document, this one is implemented here rather than proposed.

`canister_query` refused every Candid `method` query to a canister declaring an OQL surface
(a `schema` + `execute` pair). That treats the surface as a total view of the canister's
reads, and it is not: a surface models a canister's **data**, so reads that are not records —
the caller's own role, a canister's logs or metrics — routinely have no entity. Those methods
were unreachable through this server, with no way back, because the refusal said "use OQL"
and OQL had nothing to offer. The Engine Operator is the live example: its API doc tells
agents to call `myRole`, `getRole`, `list_canisters`, `canisterStatus`, `canisterMetrics`,
`canisterLogs`, `listDomains`, `getCanisterRegistry` and `getApps` as queries, every one of
which this server refused, while its OQL schema exposes none of the role, log or metric reads.

`not_in_oql: true` is the caller's assertion that the surface does not cover this method, and
runs the Candid query. The default is unchanged, so the steer still lands on every caller that
has not read the schema, and the refusal now names the flag and the precondition. Nothing
verifies the assertion; the steer is a preference, not an authorization boundary — the
canister authorizes every read by the caller's principal whichever path it arrives on — so the
worst case is a caller taking a less expressive path than it could have.

Changed with it, since all three stated the refusal as absolute: `canister_query`'s tool
description, the server instructions, `README.md` (the tool table, the read step, the OQL
design section) and `static/oql-primer.md` — the last of which matters most, because the new
refusal's step (1) sends the caller there to read it.

---

## 3. PR for OpenCloud — engine registry canister (`q6cfj-fyaaa-aaaar-qb77q-cai`, `getApiDoc`)

### 3.1 "Creating an engine" → step 5 "Prepare the app"

Currently: "create the app canister, build with its returned ID, install, and verify."
Replace with the `icp_deploy` flow: build an `icp project bundle`, then one `icp_deploy` call
with `environment: "ic"` and `subnet` = the engine's `subnet_id`; write the returned
`canister_ids` back. Keep the existing advice to read `cloud-engine-canisters` and to do the
app work while the engine provisions.

### 3.2 "Developer access" — complete it for the second path

The current line says to enroll "your own principal on the engine's operator (ICP MCP
`get_app_principal`)". That is **correct for the `proxy` path** and incomplete rather than
wrong: an agent deploying through the Engine Operator does act as the operator-origin
principal. What is missing is that `icp_deploy` acts as a *different* principal, so an agent
on that path enrolls the wrong one by following this text. Rewrite as a two-row table keyed
by path (D7):

| Deploy path | Principal to enroll | How to get it |
|---|---|---|
| `icp_deploy` (bundle upload possible) | the `cli.id.ai` principal | `get_app_principal` with `derivation_origin: "https://cli.id.ai"` |
| Engine Operator `proxy` (bundle upload required but impossible, e.g. ChatGPT Chat) | the operator-origin principal | `get_app_principal` at `https://<engine_operator_id>.icp.net` |

Both are enrolled the same way (`enrollEngineDeveloper`, owner-only, idempotent, or the
console invite link). The operator-origin principal is additionally what any agent needs for
operator reads, `setApp` and domains, whichever path it deployed by — so an agent that
deploys with `icp_deploy` and then wants to manage the app in the console needs both.

### 3.3 Say that the subnet id is readable here

`getEngineViews` returns `subnet_id` — that is exactly the value `icp_deploy` needs. Say so on
the `listMyEngines` / `getEngineViews` entries. The current framing ("the user finds it on the
Settings page") sends agents to ask a human for something they can read.

### 3.4 Add a short "Deploying an app to an engine" section

Near the top, so it is not buried inside the engine-creation walkthrough — agents deploying to
an *existing* engine never read step 5.

---

## 4. PR for OpenCloud — Engine Operator canister (`getApiDoc`)

### 4.1 "Creating a canister and installing a wasm" — add the router, keep the content

**Do not delete or demote this section.** Per D7 it is the required path for ChatGPT Chat,
whose sandbox cannot upload a bundle, so it must stay complete and accurate — including the
chunked-install instructions, which are load-bearing there precisely because the agent
hand-drives installation and the textual Candid `args` cap at 1 MiB (roughly 300 KB of wasm
once blob escaping is counted), well below any wasm-size intuition.

What it needs is a **router at the top of the section**, so agents that *can* upload stop
reading and use the one-call path:

> Which path applies to you depends on the `icp_deploy` tool you were given. If it takes
> `bundle_path`, it reads the bundle off the filesystem and nothing is uploaded — use it. If
> it takes `bundle_upload`, the bundle must be `PUT` from the environment that built it:
> with outbound HTTPS there, use `icp_deploy` (it creates the canisters through this operator
> for you, chunks large wasms itself, and needs none of the steps below). Only when that
> upload cannot be made is this your path: create and install through `proxy` as described
> here, entirely through MCP tool calls.

Then adjust the surrounding text:

- Rephrase the opening "ICP MCP may not call the IC management canister (`aaaaa-aa`) directly.
  `proxy` calls it for you." It is true, but as written it reads as "therefore `proxy` is how
  you deploy", which is only so for the no-upload case. Make the *reason* the upload
  constraint, not the management-canister restriction.
- Keep `upload_chunk` / `install_chunked_code`, and state the threshold explicitly so an agent
  on this path knows when it must chunk.
- Also list the cases where `proxy` is needed **in addition** to `icp_deploy`, by any client:
  management operations `icp_deploy` does not perform — `start_canister`, `stop_canister`,
  snapshots, ad-hoc `update_settings` — and installing a bare wasm with no bundle.

### 4.2 Fix the query advice — this doc currently breaks agents

The doc says "Call them as queries" for `list_canisters`, `canisterStatus`, `canisterMetrics`,
`canisterLogs`, `myRole`, `getRole`, `listDomains`, `getCanisterRegistry`, `getApps`. **ICP MCP
refuses a plain Candid `query` to this canister** because it declares an OQL surface. Agents
following this doc hit a refusal.

Change those instructions to direct agents to the OQL surface (`schema` then `execute`, or ICP
MCP's `get_canister_oql_schema` + `canister_query` with `oql`) for the reads OQL models — and,
for the ones it does not (`myRole`, `getRole`, `canisterLogs`, `canisterMetrics`), to a Candid
query with `not_in_oql: true` (§2.7). Also note that a caller with no
role sees only the three public entities, which looks like an empty engine rather than an
authorization error — this doc is the right place to say so, since the "empty vs denied" gotcha
is already there.

### 4.3 Note the controller consequence of `icp_deploy`

Canisters created by `icp_deploy` list only the deploying (`cli.id.ai`) principal as
controller — this operator is **not** a controller unless the bundle says so. Without it,
`proxy` cannot reach the canister and members cannot read its status. The fix is one line in
the project manifest, and it works (test 5):

```yaml
settings:
  controllers:
    - <this operator's canister id>
```

Recommend it for any app that should be manageable from the console.

### 4.4 `setApp` vs `__META_*`

State that on the `icp_deploy` path `__META_*` is the practical default (bundle settings, no
authenticated call), and that `setApp` additionally requires a principal that holds a role here
**and** controls the canisters — i.e. enroll the operator-origin principal and list it in
`settings.controllers`. Today the doc frames `setApp` as simply current and `__META_*` as
"the older way", which is misleading for the agent path.

### 4.5 Gotchas

Replace "https://opencloud.org and the engine deploy tooling wrap this flow" with an explicit
pointer to `icp_deploy` + `skill://deploy-with-mcp`.

---

## 5. PR for the DFINITY skill registry (`skills.internetcomputer.org`)

`crates/imcp2-core/static/skills/` is a **verbatim mirror** — its README says corrections
belong upstream. These land in the registry, then get re-bundled.

### 5.1 `deploy-to-cloud-engine`

Add a router at the very top, above everything else:

> **If you have the ICP MCP `icp_deploy` tool and your environment can upload the bundle,
> stop here and use `skill://deploy-with-mcp`.** One call deploys a bundle to a cloud engine:
> `environment: "ic"` plus the engine's subnet id as `subnet`. If you have the tool but your
> sandbox has no outbound network to upload with, deploy through the Engine Operator's
> `proxy` instead — its API doc has the steps, and it needs nothing from your sandbox. The
> rest of this skill is the `icp` CLI path, for when neither applies.

Then: replace "There is no default; never guess it … ask the user" with "read it from the
registry (`listMyEngines` → `getEngineViews`) or ask the user"; gate the Step 1 identity
linking, the sandbox/delegation handoff and the no-network script hand-off as **CLI-path only**
(they are the bulk of the skill and are entirely moot for MCP users); and keep universally
relevant material (derivation-origin pinning, the three balances, the chain-key proxy, console
naming) outside the gate.

Do **not** move the CE procedure here — see D1.

Also worth flagging: this skill's "proxy" (chain-key services: XRC, threshold signing, vetKD)
and the Engine Operator's `proxy` **method** (management-call relay) are different things with
the same name. One sentence disambiguating them would save real confusion.

### 5.2 `icp-cli`

Line ~475's one-line summary of `deploy-to-cloud-engine` reinforces the CLI-only framing; and
`icp_deploy` appears in **exactly one of the 25 bundled skills**. Add a mention of the MCP
deploy path to the skill index entry.

### 5.3 `cloud-engine-canisters`

No changes needed — it is about writing engine *code* and is accurate. Optionally add the
`proxy` name-collision note from 5.1.

---

## 6. Known gaps worth fixing in product, not docs

1. **An agent cannot check its own enrollment.** Partly addressed: `myRole`/`getRole` are now
   reachable via `not_in_oql: true` (§2.7), so the read is no longer blocked by this server.
   What remains is on the OpenCloud side — the role a `cli.id.ai` principal holds still cannot
   be read *as* that principal, because no canister tool can sign as it (gap 3), so an agent
   still cannot confirm its own deploy enrollment before trying. A public OQL entity for the
   caller's own role would not close that either; only reaching the deploy identity would.
2. ~~**No OQL equivalent** for `canisterLogs`, `canisterMetrics`, `myRole`, `getRole`.~~
   **Fixed in this PR** (§2.7): `not_in_oql: true` runs a Candid query for the reads an OQL
   surface does not model, so these are reachable through ICP MCP. Kept here as the record of
   what the gap was.
3. **`cli.id.ai` is unreachable from the other MCP tools** (test 8), so an agent cannot read
   back, verify or manage what it just deployed as the principal that deployed it, nor delete
   it. Accepted as-is for now; `settings.controllers` is the workaround for making deployed
   canisters operable (test 5).
4. **The engine's platform domain is not usable by an agent.** `open_app` on
   `<engine-name>--<slug>.opencloud.me` is refused: the operator serves no
   `/.well-known/ii-alternative-origins` (HTTP 503, "Certification values not found"), so the
   platform domain is not authorized against the derivation origin it declares. The registry
   doc tells agents to hand this domain to the user — worth checking whether this is a
   provisioning lag or a persistent gap. Observed on one engine only.
5. ~~**Derivation-origin normalisation.**~~ **Tested, and benign.** ICP MCP reports the
   operator's derivation origin as `https://<id>.ic0.app` while the operator's own
   `/.well-known/ii-derivation-origin` serves `https://<id>.icp.net`, which looked like it
   might derive two different principals. It does not: asking `get_app_principal` for the
   same canister at `.icp.net`, `.ic0.app` and `.icp0.io` returns `derived_for_origin:
   <id>.ic0.app` and the **same principal** in all three cases. So this is a general
   canonicalisation of canister origins on the official gateways to one form, not a rewrite of
   `.icp.net` in particular, and it matches what the operator's own doc promises — that the
   principal is built from the canister id and survives renaming the engine or moving its
   domain. Strictly unverified: that a browser sign-in at `.icp.net` lands on the same
   principal. Low risk given the above, and cheap to confirm if anyone signs in there.
6. **Engine canisters are invisible to mainnet tooling.** `ic-api.internetcomputer.org` returns
   404 for both the operator and engine canisters. Expected, but it means the usual
   "check it on the dashboard" advice does not apply.
