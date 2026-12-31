# IMCP2

Minimal MCP server that bridges an LLM to the Internet Computer — packaged as
an embeddable Rust **library crate** (`imcp2`) plus a thin deployment binary.

The LLM only ever speaks **textual Candid**; this server does all the
encoding/decoding and signing against the IC via
[`ic-agent`](https://github.com/dfinity/agent-rs). The MCP layer is the
[official Rust SDK](https://github.com/modelcontextprotocol/rust-sdk) (`rmcp`).

**This server reaches only canisters an app opted in.** A canister being publicly
callable is not a statement by its operators that they want an agent reading it
or driving it, so every tool that touches one — `get_canister_candid`,
`get_canister_api_doc`, `get_canister_oql_schema`, `canister_query` and
`canister_update_call` — works **only** on a canister the owning app declares in
its
[service-discoverability](https://docs.internetcomputer.org/guides/frontends/service-discoverability/)
manifest at `/.well-known/ic-architecture`. Publishing that manifest is how an
app's operators opt in; an app that publishes none can still be resolved and
discovered, but none of its canisters can be read or called through this server.
See [Reaching a canister is gated on the discoverability manifest](#reaching-a-canister-is-gated-on-the-discoverability-manifest).

**Not for financial operations.** IMCP2 is infrastructure tooling for reading,
building, and operating canisters — it is not a wallet or trading tool, and
financial operations (token transfers, spending approvals, payments, trades)
are unsupported by policy. The ledger surface is refused mechanically:
`canister_update_call` rejects the ICRC-1/ICRC-2 and related ledger-standard
transfer/approval methods and any method whose name carries a financial keyword
(`transfer`, `withdraw`, `swap`, `trade`, `exchange`, `pay`, `buy`, `deposit`,
… as whole words, with no exemptions) on every canister, and refuses every update call to a
canister whose own Candid interface declares ICRC-1 or ICRC-2 methods — every
ICRC ledger and the ICP ledger, detected from the canister itself — or that is
one of the financial-service canisters it carries. An update call needs the
canister's published interface: a canister that publishes none, or whose
interface cannot be read, receives no update call through this server, so
every update the server sends was checked against the canister's own
interface. The connector serves no
funding or management tools: creating, funding, and topping up
canisters is done by the user with the
[`icp` CLI](https://github.com/dfinity/icp-cli) in their own terminal.
For financial operations, users act themselves outside the connector, in a
trusted interface they control.

## Use as a library

Published on [crates.io](https://crates.io/crates/imcp2), API docs on
[docs.rs](https://docs.rs/imcp2):

```toml
[dependencies]
imcp2 = "0.20"
```

One `McpServer` serves one Internet Identity instance as two
[`axum`](https://github.com/tokio-rs/axum) routers:

- **`McpServer::mcp_router()`** — the MCP streamable-HTTP endpoint (the router
  fallback, bearer-token gated) plus the OAuth authorization server under
  `/oauth`, nested at the mount path of your choice.
- **`McpServer::well_known_router()`** — the OAuth discovery documents, merged
  at the application root (well-known URIs are origin-scoped), **parametric on
  the mount path**: the AS issuer is `{public_url}{mcp_path}` (an RFC 8414 path
  issuer) and the documents live at the path-inserted well-known locations.
  `root_well_known_router()` adds the plain-root fallback documents for the
  origin's default instance, and `auth_callbacks_router(&[…])` the
  origin-global II auth-callback allow-list covering every instance.

The IC `Agent` is **inherited from the caller**, not built by the library: a
host — an API boundary node or a gateway — passes in its own route-configured
agent, so the whole process links one `ic-agent` and shares one boundary-node
client. (`ic-agent` stays a direct dependency until
[`ic-bn-lib`](https://github.com/dfinity/ic-bn-lib) — the shared BN/gateway
crate it should eventually be sourced through — releases against the same
ic-agent line; see `Cargo.toml`.)

```rust
use imcp2::{auth_callbacks_router, Agent, IiInstance, McpConfig, McpServer, IC_URL};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Standalone: a default mainnet agent. Embedded: hand in the host's own.
    let agent = Agent::builder().with_url(IC_URL).build()?;
    let server = McpServer::new(McpConfig {
        agent,
        instance: IiInstance::beta().map_err(anyhow::Error::msg)?,
        public_url: "https://mcp.example.com".into(),
        mcp_path: "/mcp".into(),
        // Where imcp2 keeps operational state (the client-registration store,
        // and the deploy tools' uploads and records).
        state_dir: "/var/lib/imcp2".into(),
        require_resource: true, // strict RFC 8707 (reject a missing `resource`)
        cimd_enabled: true, // Client ID Metadata Documents (URL client_ids); false turns them off
        deploy: Default::default(), // the deploy tools' caps (see `imcp2::deploy`)
    })?;
    server.spawn_session_reaper();
    let app = axum::Router::new()
        // nest_service (not nest): it also forwards the trailing-slash form.
        .nest_service(server.mcp_path(), server.mcp_router())
        .merge(server.well_known_router())
        // Exactly one instance per origin also answers the root probes and
        // serves the origin-global II auth-callback allow-list.
        .merge(server.root_well_known_router())
        .merge(auth_callbacks_router(&[&server]));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

Mounted at `/mcp`, that serves:

```
POST /mcp                          the MCP endpoint (401 + WWW-Authenticate until authorized)
GET  /mcp/oauth/authorize         ─┐
GET  /mcp/oauth/connect/callback   │ the OAuth authorization server
POST /mcp/oauth/connect/redeem     │ (login via Internet Identity;
POST /mcp/oauth/token              │  issuer https://mcp.example.com/mcp)
POST /mcp/oauth/register          ─┘
GET  /.well-known/oauth-authorization-server/mcp   (+ root + /mcp/.well-known/… alternates)
GET  /.well-known/oauth-protected-resource/mcp     (+ root fallback)
GET  /.well-known/ii-auth-callbacks                (origin-global, all instances)
GET  /.well-known/ii-app-metadata                  (origin-global: name + legal links shown by II)
```

Several instances share one origin by giving each its own `McpServer` (the
first from `McpServer::new`, the others from its `sibling`, which shares the
client registrations and the deploy state; one `auth_callbacks_router` over
all of them) — exactly
what the bundled binary does on staging, serving production Internet Identity at
`/mcp` and beta at `/mcp-beta` (see below).

A server built with `McpServer::new` keeps its sign-ins in its own memory, so a
client has to come back to that process. To run several interchangeable processes
behind a load balancer that is not sticky, build the server with
**`McpServer::with_shared_sessions(config, &shared)`** instead, on one
`SharedSessions` per process (its siblings follow it onto the same engine): see
[Shared sessions](#shared-sessions-several-processes) below.

### Metrics (`imcp2::metrics`)

Prometheus instrumentation, usable from the library (the `prometheus` crate at
the version `dfinity/ic` pins). **The registry belongs to the caller**:
`Metrics::new` registers into a `Registry` you supply — exposition stays your
job, and there is no `render` here.

```rust
let registry = prometheus::Registry::new();          // or the host's own
let metrics = imcp2::metrics::Metrics::new(
    &registry, version, commit, started_at, &[&server])?;
let app = app
    .layer(axum::middleware::from_fn_with_state(
        metrics.clone(), imcp2::metrics::write_request_metrics))
    .layer(axum::middleware::from_fn(imcp2::metrics::write_request_logs));
// in your exposition path (or on a timer): metrics.refresh().await
```

Published as `imcp2_*`: request counts and a latency histogram (`route` and
`method` labels are bounded — a label an outsider picks is a memory-exhaustion
primitive; see the module docs), `live_sessions` / `active_sessions` per II
instance (labelled `ii_instance`, because Prometheus's own `instance` target
label renames a colliding exposed one to `exported_instance`), `build_info`, and
process start time. `register_process_collector(&registry)` adds CPU/RSS/fd
separately — un-namespaced `process_*` belongs to the application, not the crate.
With [shared sessions](#shared-sessions-several-processes), register the
engine's `imcp2_shared_*` series once per process with
`SharedSessions::register_metrics(&registry)`; `live_sessions` and
`active_sessions` then count the sessions open on that process.

The bundled binary serves `/metrics` only when `$MCP_SERVE_METRICS` is set: the
native deployment sets it and has Caddy hide the path publicly; a PaaS deployment
from the bundled `Dockerfile` has no proxy in front and leaves it off.

## Tools

Every tool declares an MCP `outputSchema` and, on success, attaches
**structured content** — a machine-readable object matching that schema —
alongside the human-readable text, so a model knows the expected shape of each
reply. The text is always present; the structured object is attached whenever
the reply serializes to an object (which the schema guarantees for normal
results). `get_canister_candid` carries its interface text in both, as the text
and as the structured `candid` field: clients that read the structured object
show the model nothing else, and a reply is kept to 5 KB.

| Tool | Args | Returns |
|------|------|---------|
| `open_app` | `app` (name **or** URL) | **One-call entry point** when a user names/links an app: resolves the Internet Identity `derivation_origin` *and* discovers the canisters behind it, together. A name or bare host is matched to the known-app registry first (so a wrong-TLD guess repairs to the canonical URL); an explicit `https://` URL is resolved as given. An unknown bare name is *refused*, and so is a URL that would need its own origin assumed as the derivation origin while showing no IC evidence (never guessed). Also probes the app's own **declared** canisters and reports per-canister `oql`/`api_doc_available` capability flags — for **up to eight** eligible canisters, with both fields *omitted* (not false) on any beyond that, and on any candidate the app does not declare (which this connector cannot read, so it is not probed) — plus a data-access note (which canister is read through the OQL path, and the origin that path requires). No auth |
| `get_canister_candid` | `canister_id`, `app_url?`, `derivation_origin?`, `methods?` | The canister's `candid:service` interface (`.did` text) — the published text verbatim when it keeps to 5 KB; a larger interface is refused with the list of every method it declares (one that cannot be parsed comes back whole, there being no list to offer). **On a large interface, read less:** `methods` (a list of names, which the API doc from `get_canister_api_doc` supplies) returns only those methods with every type definition they use, transitively, in the interface's own order and with its `//` comments on the service, those methods, types and fields (nested records included, inside `opt` and `vec` too), as a small valid `.did` (init arguments omitted). A selection that comes to more than 5 KB with its comments is refused with the list of every declared method, so ask for fewer at a time; a single method is always answered, with its comments stripped if that is what it takes (`best_effort: true` only when they were; one over the limit with no comment to strip comes back whole, and the note says so). A name the service does not declare is an error listing the declared ones, and an empty list is refused rather than read as no restriction. Methods come sorted by name, as the Candid parser orders them. The structured object carries `candid` (the interface text), `methods`, `bytes` (the interface text's size, comments included), `best_effort`, and two capability flags: `oql` (`true` when it exposes an OQL query surface — a `schema` + `execute` pair — with a pointer to `icp_oql_guide`) and `api_doc_available` (`true` when it declares a `getApiDoc`/`get_api_doc` method, gating `get_canister_api_doc`) |
| `get_canister_api_doc` | `canister_id`, `app_url?`, `derivation_origin?` | The canister's own prose API guide ("how this app behaves" — units, auth, lifecycle, mutation safety, polling, gotchas), from its `getApiDoc`/`get_api_doc` method. Call **only** when `get_canister_candid`/`open_app` report `api_doc_available`. Returns a **structured** result for every documentation outcome — `available` + the doc on success, else `available:false` with `expected`/`retry`/`next`, so "no compatible method was detected" is distinct from "no answer was obtained". An unusable `canister_id` is rejected before any lookup and is a plain error, not that shape; and `expected:true` is not proof of absence, since an interface the parser cannot read also comes up empty |
| `canister_query` | `canister_id`, `method?` **or** `oql?`, `args?` (textual Candid), `app_url?`, `derivation_origin?`, `account?`, `candid?`, `not_in_oql?` | READ a canister — provide EITHER a Candid `query` `method` (with `args`) OR an `oql` query (a JSON object string, run against `execute`). A Candid `method` query may be anonymous or as your account and returns textual Candid; an `oql` query **requires** `derivation_origin` and returns `columns` + `rows` (a table) with `has_more`, validating `start` against the schema on an empty result. On an OQL canister a Candid `method` query is rejected — use `oql`. An OQL surface models a canister's **data** and is often partial, so reads that are not records (the caller's own role, a canister's logs or metrics) may have no entity at all: when nothing in the surface answers the question, `not_in_oql: true` runs the Candid `method` anyway. Establish that from `get_canister_oql_schema` where you can read it, else from the canister's API doc or Candid interface — the schema needs an origin, so an anonymous caller cannot get it. `schema` and `execute` **are** the OQL surface and stay on the OQL tools whatever the flag says. The default is unchanged, so the steer still lands on every caller that has not looked. `candid` is a fallback: the `.did` interface text to encode/decode against when the canister exposes no `candid:service` metadata. Echoes `derived_for_origin` / `requested` so an origin mismatch is visible (never the principal — `get_app_principal` returns it on request) |
| `canister_update_call` | `canister_id`, `method`, `args` (textual Candid), `app_url?`, `derivation_origin?`, `account?` | Make an UPDATE (state-changing) call; reply as textual Candid; anonymous, or as your account at an app (identified by its canonical II `derivation_origin`, obtained once from `open_app`). **The target must be declared by its app**: the call is made only when the app at `app_url` (from `open_app`; falling back to `derivation_origin` when no `app_url` is given) declares `canister_id` in its `/.well-known/ic-architecture` manifest — see [Reaching a canister is gated on the discoverability manifest](#reaching-a-canister-is-gated-on-the-discoverability-manifest). When `derivation_origin` is also given, the two must belong to the same app — the app at `app_url` is resolved to the derivation origin II derives its users from, and a mismatch is refused rather than signed. The reply echoes `declared_by` / `declared_at` (which origin authorized the write, and at which path). **Financial transactions are refused**: the ICRC-standard transfer/approval methods (ICRC-1/ICRC-2 and the ICRC-4/-7/-37 equivalents) and the NNS/SNS governance method `manage_neuron` (neuron staking and disbursement) are disallowed on every canister, and the ICP and cycles ledgers' own value-moving methods (the legacy `transfer`, `withdraw`, the `create_canister` spends) and the cycles-minting canister's funding-completion methods (`notify_top_up`, `notify_create_canister`, `notify_mint_cycles`, `create_canister`) on those canisters; any other `icrc1_*`/`icrc2_*` method is refused by name as well, as is any method whose name carries a financial keyword as a whole word (`transfer`, `withdraw`, `swap`, `trade`, `exchange`, `pay`, `buy`, `deposit`, `mint`, `stake`, … — `swapTokens` and `withdraw_all` match, `payload` does not — with no exemptions, so `transfer_ownership` is refused too); and **every** update call is refused on a canister whose own Candid interface declares ICRC-1 or ICRC-2 methods — every ICRC ledger and the ICP ledger, detected from the interface the canister publishes — and on the financial-service canisters the guard carries — all to protect the user. **The canister must publish its interface**: an update call to a canister that publishes none, or whose interface cannot be read, is refused (there is no `candid` fallback here, unlike `canister_query`), so every update the server sends was checked against the canister's own interface. The refusal directs the user to perform the operation outside the connector, in a trusted interface they control — or, for canister creation and funding, with the [icp CLI](https://github.com/dfinity/icp-cli) in their own terminal. The policy is stated in the server-level instructions, deliberately not in any tool description. Echoes `derived_for_origin` / `requested` so an origin mismatch is visible (never the principal — `get_app_principal` returns it on request) |
| `get_app_principal` | `derivation_origin`, `account?` | The principal you act as at an app. Identify the app by its `derivation_origin` (from `open_app`). Echoes `derived_for_origin` / `requested` so an origin mismatch is visible |
| `list_app_accounts` | `derivation_origin` | The user's Internet Identity accounts at an app — the default account plus any named ones — with name, number, and the derivation origin they were listed for (no principals and no last-used timestamps: the listing exists to pick an account). Identify the app by its `derivation_origin` (from `open_app`) |
| `candid_syntax_guide` | — | The textual-Candid value syntax the `args` of `canister_query` / `canister_update_call` take and their replies come back in: the literal form for each Candid type, and when a value needs an explicit `: type` annotation. The full type system stays available as the `candid://reference` MCP resource |
| `icp_oql_guide` | — | The OQL query-surface dialect guide (for canisters where `get_canister_candid` reports `oql: true`): the JSON query object, predicate grammar, edges, and paged result shape. The entity/field names come from `get_canister_oql_schema` and queries run through `canister_query` (the `oql` argument) |
| `get_canister_oql_schema` | `canister_id`, `derivation_origin`, `app_url?`, `account?` | The canister's OQL schema catalogue (entities, primary keys, fields, edges) as JSON — wraps its `schema` method — plus a ready-to-run `canister_query` example per entity. **`derivation_origin` is required**: this server rejects an anonymous read (for now) with guidance — its own rule, not an inference about the canister — rather than calling `schema` anonymously and returning an empty list |

Every row above that names a `canister_id` takes `app_url`, and for the same
reason: the app at that URL must declare the canister in its
`/.well-known/ic-architecture` manifest, or the call is refused before the
canister is contacted. `open_app` returns the `app_url` alongside the canisters
it discovered, and marks the declared ones `[declared]`. Omitted, `app_url` falls
back to `derivation_origin`; given both, they must belong to the same app. Each
successful reply echoes `declared_by` / `declared_at` — which origin authorized
the call, and at which path. See
[Reaching a canister is gated on the discoverability manifest](#reaching-a-canister-is-gated-on-the-discoverability-manifest).

`open_app` (its `app` argument takes a name **or** a URL) is the one-call entry point
when the user names or links an app: it resolves the Internet Identity
`derivation_origin` **and** discovers the
canisters behind the app together (see [Typical flow](#typical-flow)).
Its canister sources are listed in the table row above (app-declared metadata
first, then the `x-ic-canister-id` frontend header, then backend candidates
mined from `/env.json` + the JS bundle); among the mined candidates, pick by
label, prefer production/`IC_` ids, and confirm with `get_canister_candid`.

### Typical flow

Acting **for the user** at an app:

0–2. **`open_app(name-or-URL)`** — the one-call entry point. Pass the *name* the user
   said (well-known apps resolve offline) or a URL you have (e.g.
   `https://opencloud.org`); it returns the `derivation_origin` **and** the app's canisters in one shot
   (it resolves the origin and discovers the canisters concurrently under the hood).
   **Never guess a domain from a name** — a lookalike like `<name>.com` is an
   unrelated or squatted site. The tool enforces this: a bare *unknown* name is
   refused (ask the user for the real URL), and a URL that resolves
   to `app_url_default` while showing **no IC evidence** (no valid `x-ic-canister-id`
   gateway header, no declared derivation origin) is refused too; when the host
   resembles a known app the error names it and gives the real URL (a
   "did you mean" repair).
3. **`list_app_accounts`** — if there's more than one account, ask which to use (and
   remember it).
4. **`get_app_principal`** — only when you need the principal *value* itself;
   `canister_query` / `canister_update_call` act as the account without pre-fetching it.
5. **`get_canister_candid`** to learn the interface, passing the `app_url` from step
   0–2 — its `oql` flag says whether OQL is available, its `api_doc_available` flag
   whether to call **`get_canister_api_doc`** (call it only when that's true). On a
   canister with many methods, read the API doc first — it names the methods to
   call — and then ask `get_canister_candid` for just those with `methods`, rather
   than reading the whole interface. For an
   OQL canister, get the entity/field names from **`get_canister_oql_schema`** (pass
   the `derivation_origin` too).
6. **Read** with `canister_query`: use the `oql` argument when OQL is available,
   passing the `derivation_origin` — an OQL read **requires** it (an anonymous per-app
   read is rejected for now, and a Candid `method` query is rejected on an OQL
   canister, unless the surface does not cover that method — then `not_in_oql: true`
   runs it). Otherwise pass a Candid `method`.
7. **Act** with `canister_update_call`, passing `derivation_origin` + `account` to
   act as the user.

Steps 5–7 all take the `app_url` from step 0–2: it is what authorizes reaching
the canister at all, and only the canisters `open_app` marked `[declared]` are
within reach. A canister id from anywhere else — a mined candidate, a dashboard
lookup, the user's clipboard — needs the URL of the app that declares it before
any of these tools will touch it. Identity is a separate question: a Candid
`method` query can still run anonymously (no `derivation_origin`), while an OQL
read always needs one, so steps 3/4 are skippable but step 0–2 is not. The
per-canister inspection (5) is independent of the identity steps (3/4), so they
can run in parallel. Managing your
**own** canisters is not part of this connector: create and manage them with the
[`icp` CLI](https://github.com/dfinity/icp-cli) in your own terminal.

### App-declared canister metadata

The authoritative statement about which canisters an app comprises is the one
the app publishes itself. Two such statements are read, both from bytes the app
serves:

**The service-discoverability manifest** (`/.well-known/ic-architecture`) —
[Layer 1 of the protocol](https://docs.internetcomputer.org/guides/frontends/service-discoverability/)
— enumerates *every* canister the app comprises, with roles:

```json
{
  "version": "1.0.0",
  "canisters": [
    { "id": "aaaaa-…-cai", "name": "backend", "role": "the backend",
      "description": "orders + inventory API; call getApiDoc() first" },
    { "id": "bbbbb-…-cai", "name": "frontend", "role": "the frontend" }
  ]
}
```

Each entry needs an `id` (a canister principal); `name`, `role`, and
`description` are optional and become the finding's label (`role — description`,
falling back to `name`). Unknown fields are ignored, so the format can grow.
The gate holds `id` to the protocol's own type rule — an entry must be a
**canister** principal (a 10-byte opaque id) to authorize anything, so a manifest
cannot declare a user principal, the anonymous principal, or the management
canister `aaaaa-aa` (all of which parse as principals) and have a call follow.
This manifest is also the **only** thing that permits reaching a canister — see
[Reaching a canister is gated on the discoverability manifest](#reaching-a-canister-is-gated-on-the-discoverability-manifest).

Before the protocol was published this server proposed the same document at
`/.well-known/ic-app.json`, with an extra top-level `derivation_origin` field.
That path is still read for discovery, at lower authority, so those apps stay
legible — but it does not authorize a call (see below); new apps should publish
`/.well-known/ic-architecture`
and, if they pin a custom derivation origin, `/.well-known/ii-derivation-origin`
(the protocol's Layer 5 — one canonical `https://host` on a single line, which
takes precedence over the legacy field).

Both are the app's own claim about its composition — stronger than anything
mined from client code. Both also **fail closed** on the most common
misconfiguration, an SPA catch-all serving `index.html` at these paths: the JSON
parse fails, and the derivation-origin file's first line is not an origin. Every
id is validated as a principal before it is kept.

### Reaching a canister is gated on the discoverability manifest

A canister being publicly callable is not a statement by its operators that they
want an agent reading it or driving it. So every tool that reaches a canister —
`get_canister_candid`, `get_canister_api_doc`, `get_canister_oql_schema`,
`canister_query` (both paths) and `canister_update_call` — is restricted to
canisters an app **declares** in its `/.well-known/ic-architecture` manifest.
Publishing that manifest is a deliberate act, and per the protocol guide it is
exactly how an app's operators say "these are my canisters; an agent handed my
URL may work them out and use them".

Reads and writes run the *same* check and differ only in what a refusal says: it
names the operation that was actually attempted, so an agent never relays "a
state-changing call was refused" about a read it tried to make.

**Only the standard path authorizes.** The legacy `/.well-known/ic-app.json`
document is still read during discovery, but it does not authorize a call: the apps
serving it adopted a proposal this server made before the protocol existed, under
different terms, and never agreed to the ones publishing the standard manifest now
signifies. Consent that was never given cannot be inherited from a path this server
invented. An origin serving only the older document gets a refusal of its own,
naming the document it *does* publish — reporting it as publishing nothing would
send its operators hunting for a file that is already there — and saying that
serving the same JSON at `/.well-known/ic-architecture` is the whole fix.

**The manifest and the identity are bound.** `app_url` picks which manifest is
read; `derivation_origin` picks whose principal signs — and for an authenticated
read as much as for a write, since a read runs as the user's principal at
whichever app they named. Left unbound those are
separable, and separable is exploitable: publishing a manifest is free and the
gate deliberately does not prove ownership, so an attacker's origin could declare
someone else's canister while the call went out under the principal the user holds
at an app they actually trust. So when a call carries both, the app at `app_url`
is resolved to the derivation origin Internet Identity derives its users from, and
a call naming a different one is refused. The comparison is against what the app
*resolves to* — its declared Layer 5 origin, else a known-app value, else its own
origin — so the many apps whose derivation origin differs from their website (13
of 17 in the built-in registry) still pass, and Internet Identity's own
`ii-alternative-origins` rule is enforced on the way, so an app cannot simply
claim another's identity to satisfy the check. An attacker's manifest can then
only authorize calls made as the attacker's own app identity, which is worth
nothing to them. `open_app` returns a matching pair, so the normal flow never
trips this.

The manifest lives at the app's origin, not on chain, so the tool has to be told
which app owns the target: that is the `app_url` argument (`open_app` returns it),
falling back to `derivation_origin` when the app serves its manifest at that same
origin. The gate then fetches the manifest — under the same SSRF hardening and
size caps as the rest of discovery — and refuses unless the target is listed.
Every refusal names the standard path, links the guide, and distinguishes its
cause (no origin given / origin unreachable / no manifest published / only the
legacy document published / published but this canister is not in it — that last
one lists what the app *does* declare). What it can no longer say is "read it
instead", so what stops an agent from concluding the whole app is off limits is
the sentence naming what still works: `open_app` resolves the app and lists what
it declares, and those canisters are the ones within reach. A successful call
echoes `declared_by` and `declared_at`, so the call's provenance is visible in
the reply.

Four things this gate is not:

- **It is not proof of ownership.** Whoever controls a domain controls what its
  manifest says, so a manifest can name a canister its publisher does not own.
  What the gate establishes is that *someone* published a document, at an origin
  the caller named, claiming that canister as part of their app — and that a
  call can be traced back to that claim. Two limits worth stating outright: an
  anonymous call skips the identity binding (there is no app identity to
  protect), and an authenticated one binds to the *caller's* app while still
  reaching any victim method that accepts an arbitrary principal. Neither grants
  a capability an attacker lacked — the IC accepts ingress from anywhere, so both
  calls can be sent with an ordinary agent — so what the gate withholds is this
  connector's willingness to make them **on a user's behalf**, and the binding is
  what keeps the user's own app principals out of it. Closing the rest needs an
  association the *target* attests to, which the protocol does not define today.
- **It is not a substitute for the canister's own authorization.** The IC still
  decides what the calling principal may do; this only decides what this server
  is willing to send.
- **On reads, it is stricter than the protocol asks for.** The guide frames
  discoverability as an aid to *reading*, and reading the IC is open to anyone
  with an ordinary agent, so gating reads withholds nothing from an attacker: it
  is a statement about whose canisters this connector will read **on a user's
  behalf**. The cost is real and lands on discovery — a candidate mined from an
  app's `/env.json` or JS bundle can no longer be confirmed by reading its
  interface, so a manifest is now the only route from an app to a usable
  canister, and `open_app` leaves the capability flags of an undeclared candidate
  blank rather than probing it.
- **It is not a restriction on discovery.** `open_app` resolves an app and lists
  its canisters exactly as before, the guides are static, and the identity tools
  (`get_app_principal`, `list_app_accounts`) touch no canister. An agent refused
  here can still say which app it meant and what that app declares.

Discovery fetches are **SSRF-hardened** (CWE-918). Only `https` URLs with a real
host are fetched, and every outbound fetch runs under a redirect guard (a 3xx may only
go to a **globally-routable** IP or the same host, never a different private
target; capped at 10 hops) with per-body and aggregate size caps, so a hostile or
accidental large body can't exhaust memory. The untrusted **user-supplied** site
fetches (an app origin from `open_app`, or
the `app_url` the gate checks on every canister-reaching tool)
additionally resolve the target host up front and **pin** the connection to that
validated globally-routable address, so a name resolving to a
private/loopback/link-local address is refused and re-resolution can't rebind
mid-flight. Fixed public-host enrichment (the IC dashboard)
uses the redirect guard but is not separately address-pinned. No JavaScript is
executed, and every extracted id is validated as a principal.

Note that the gate makes every canister-reaching tool an **outbound-fetching**
one: touching a canister now contacts the owning app's website (once per call) to
read its manifest, where previously only the discovery/resolution tools did.
There is no manifest cache, so that fetch is paid per call — on the read path
that is a per-query DNS resolve, TLS handshake and two HTTP GETs ahead of the
boundary-node call. A
manifest is only honoured when the origin the connector **probed** is the origin
that **answered** — a redirect can't let one origin borrow another's declaration
and have `declared_by` name the wrong app.

The optional top-level **`derivation_origin`** is this document's own declaration
of the Internet Identity derivation origin an app's frontends pin (see the
identity section above). The protocol moved that declaration to its own file, so
**a new app should publish `/.well-known/ii-derivation-origin`** instead — one
canonical `https://host` on a single line, which takes precedence over this field.
The field is still read for the apps that shipped against it. Either is the only
authoritative way for `open_app` to learn a **custom** derivation
origin from an app URL — there is no reverse lookup from an app URL to it — so an
app that pins one should declare it; otherwise the connector assumes the
derivation origin equals the application origin and flags that assumption.

When the user names a **token, project, or service** rather than a website or
id, web search the canister id or ask the user for it.
(`open_app` results are annotated with the dashboard's labels
inline.)

`canister_query` and `canister_update_call` run anonymously by default; pass a
`derivation_origin` to call as
your account at that app. (Anonymous still means anonymous *identity* — every
call that reaches a canister additionally needs an app origin, via `app_url` or
`derivation_origin`, for the manifest check above; there is no origin-less read
or write.) The server mints a **short-lived account delegation on
demand** using the connection's registered Internet Identity session key (see
[Domain identities](#domain-identities-on-demand)) — there is no per-app sign-in
step. `get_app_principal` returns that account's principal
without a call. A user may hold several accounts at an app — a default account
everyone gets automatically (the anchor's current, user-controllable default at
that origin), plus any they have named — so `list_app_accounts` lists them (via II's
`get_accounts`), and `canister_query`/`canister_update_call`/`get_app_principal`/`list_app_accounts` identify the
app by its `derivation_origin` (obtained once from `open_app` — see the
note below), and take an optional `account` (a name from that list) to act as a
specific one; omit it for the default account. All these tools require a bearer
token (see Auth).

> **The derivation origin is explicit — and echoed.** Internet Identity derives
> the per-app principal from a **derivation origin**, which is *usually* but **not
> always** the visible website URL: an app can pin a *custom* derivation origin
> (via `derivationOrigin` + `/.well-known/ii-alternative-origins`) that browsers
> honour. The identity-bearing tools (`canister_query`, `canister_update_call`,
> `get_app_principal`, `list_app_accounts`)
> therefore take the derivation origin **explicitly** as `derivation_origin` (the
> exact canonical origin — never inferred from an alternative-origins list, which is
> the *inverse* relation), and **only** that — they do **not** accept a raw website
> URL. A derivation origin is a *stable per-app value*, so you **resolve it once**
> and reuse it: `open_app` turns an app name/URL into it and
> reports how — `derivation_origin_source`: **declared**
> (`/.well-known/ii-derivation-origin`, else the legacy `/.well-known/ic-app.json`
> → `derivation_origin`), else a built-in **known-app**
> value for a few apps that pin a custom origin without declaring it (an app's
> own declaration always overrides this), else the app origin *assumed*
> (**app_url_default**). Feeding that resolved origin to an identity tool records
> `derivation_origin_source` = **explicit**. Every identity result echoes
> `derived_for_origin` (the origin actually used) alongside `requested` (what you
> passed), so a canonicalization mismatch is **immediately visible**. Why not accept
> a URL directly on every tool? Because the server is **stateless** — resolving a
> URL costs a network round-trip each call, and the derivation origin never changes
> per-app; forcing a single up-front `open_app` avoids re-resolving on
> every invocation and gives the agent **one** way to identify an app. The
> **guessed-domain gate** lives at that resolution step: `open_app`
> *refuse* an `app_url` whose `app_url_default` assumption would apply while the
> origin shows **no IC evidence** — the gateway's `x-ic-canister-id` header (a valid
> canister principal, from the origin itself, not a redirect target; checked on the
> manifest response, else the origin root) — since that's the signature of a domain
> **guessed** from an app name (a lookalike/squatted site), and the refusal names
> the well-known app the host resembles when there is one. A genuinely non-IC-hosted
> app that uses Internet Identity can still be targeted deliberately by passing its
> origin as `derivation_origin` (which is trusted verbatim as an *identity*, ungated
> — reaching that app's canisters still needs its declaration). Under the hood
> the origin goes through the same canonicalizer the delegation path uses (bare
> `https://<host>`, with the `*.icp0.io`/`*.icp.net` → `*.ic0.app` gateway remap
> below). For backward compatibility the identity tools still accept the legacy
> parameter name `domain` as an alias for `derivation_origin`.

### Skills awareness

The official Internet Computer
[skills](https://skills.internetcomputer.org) — DFINITY-authored how-to
guides for authoring and shipping IC apps (the Motoko language, the `mops` and
`icp` CLIs, cycles management, stable memory & upgrades, canister security,
auth, …) — are served as MCP **resources** (`skill://<name>`) alongside the
`candid://` references. The documents come from a reviewed, versioned bundle
compiled into the binary at build time (`crates/imcp2-core/static/skills/`,
provenance and refresh procedure in the bundle's README); the server
retrieves no instructions over the network, so what an agent reads is
exactly what was reviewed at release. The companion documents a skill links
to are bundled and served the same way, as
`skill://<name>/references/<file>`, so following a link inside a skill
resolves to another served resource rather than sending the agent back to
the network.

### OQL query surfaces

Some canisters expose **OQL** — a self-describing, agent-queryable surface over
their data via two Candid query methods: `schema : () -> (text) query` (a JSON
catalogue of entities, fields, and edges) and `execute : (text) -> (Result)
query` (a JSON query language with filters, aggregation, ordering, and edge
traversal). `get_canister_candid` detects the pair and reports `oql: true`, parsing
the interface behind the same **CWE-674 guard** the encode/decode path uses. That
guard is a pre-parse structural check that rejects textual Candid over 1 MiB or
nested past 128 levels before the parser runs, so a malicious input can't
stack-overflow and abort the whole process, taking every concurrent session with
it; it covers the textual-Candid inputs (tool `args`, `.did` interfaces, and
install `arg`), and is fail-closed, so a malformed `.did` degrades to `oql: false`.
The same ceiling is enforced past the parser on the untrusted structures
themselves: type-alias chains in a fetched interface are depth-bounded during
resolution, and the type-less reply decode/render path is depth-bounded too, so
a hostile canister's `.did` or reply can't recurse the decoder even when each
individual layer is small.
The OQL query path is JSON rather than Candid, so it shares the same 1 MiB size cap
but is parsed by the JSON parser, not this structural guard. Rather than inline the
whole dialect into every interface read, `get_canister_candid` emits only that flag plus a
one-line pointer; the full guide is served on demand by `icp_oql_guide` and as
the `oql://usage` MCP **resource**.

Two tools drive the surface: **`get_canister_oql_schema`** returns the entity/field
catalogue (wrapping the `schema` method), and **`canister_query`** takes the query in
its `oql` argument as a plain JSON object string, wraps it as `execute`'s single
`text` argument (so the model never hand-escapes JSON inside a Candid literal), and
decodes the reply into `columns` + `rows` — rendered as a markdown table, with
`has_more` for paging. Both **require** a
`derivation_origin` (with an optional `account`) to query as the user's account —
this server **rejects** an anonymous per-app read (for now) with guidance to pass
the origin rather than silently returning empty — the connector's rule, not a claim
about how any given canister authorizes callers
(same on-demand delegation as a `canister_query` Candid `method` query, which stays
permissive so genuinely public canisters can still be read anonymously). Because OQL
is the preferred read path when a canister offers it, a Candid `method` **query**
through `canister_query` is rejected on an OQL canister (it returns a pointer to the
`oql` argument); `canister_update_call` then handles that canister's update calls.
That preference is not a gate, because an OQL surface models a canister's **data** and
need not be total: reads that are not records — the caller's own role, a canister's logs
or metrics — may have no entity, and refusing them outright would put them out of reach
entirely. `not_in_oql: true` is the caller's assertion that the schema has no entity for
this method, and runs the Candid query. Nothing verifies it; the steer is a preference,
not an authorization boundary (the canister authorizes every read by the caller's
principal whichever path it arrives on), so the worst case is a caller taking a less
expressive path than it could have.
Detection stays name-based and the decode is fail-closed: a
reply that isn't a recognizable OQL result degrades to the raw Candid rather than
erroring. The design mirrors the reference IC connector's OQL primer (detect +
teach), adding an ergonomic executor suited to this server's structured-output
conventions.

## Deploying a project bundle

The server also serves the deploy tools (`imcp2_core::deploy`) on the MCP
endpoint, configured at `McpConfig::deploy`: `icp_deploy`
deploys an [icp CLI](https://github.com/dfinity/icp-cli) project bundle to the
Internet Computer as the user — every phase of `icp deploy`, creating the
canisters that do not exist yet from the user's cycles balance and upgrading
those named in `canister_ids` — and the `skill://deploy-with-mcp` resource
walks an agent through the loop. The deploy runs as a job of the server's, not
inside the call: a call answers within `DeployConfig::answer_within` (25
seconds by default, under the minute the hosted AI clients give a tool call),
with the result if the deploy has ended and with status `in_progress` and the
canisters created so far if not, and the same call made again follows the same
deploy or reads its result again. So a call that timed out is repeated, not
started over: while a server that knows of the deploy answers, the same call
begins no second one. That is weaker than idempotent, and the tool says so
(`idempotent_hint` is false): a node that crashes mid-deploy hands nothing
on. A node that heard that deploy begin refuses to run it again and says
so, until the first can be asked what it came to; one that never heard of
it can still run the same call again
(`docs/scoping-shared-deploys.md`, §7.9, lists what is and is not covered).
In a fleet, upgrade every node to this version before agents rely on
repeating a call: a node of the version before it runs a deploy the old way,
for as long as its call, and knows nothing of the deploys of the others
(§7.9, *Versions*).

It signs as the Internet Identity account
the user has made their default at the origin the deploy lands on —
`https://opencloud.org` for a [Cloud Engine](https://opencloud.org),
`https://cli.id.ai` for the public Internet Computer. `icp identity link web`
links an icp CLI identity at those same origins, with and without `--auth`,
but always to the **unnamed** account there, so the two are one principal
only while no named account is set as that default. On an engine they are
held to it: a deploy resolving to a named account is refused before it
creates anything, the engine making the creating identity the canister's
sole controller at creation. A deploy lands wholly in one
or the other or it is refused, so one app's canisters never straddle the two;
`crates/imcp2-local/README.md` says what that means for sharing canisters and
cycles with the CLI.

A deploy does not make the canisters reachable by the canister tools on the
same server: those reach only canisters an app declares at
`/.well-known/ic-architecture` ([Reaching a canister is gated on the
discoverability manifest](#reaching-a-canister-is-gated-on-the-discoverability-manifest)),
so a bundle that publishes no manifest deploys, and unless another app's
manifest lists them its canisters cannot be read or called here afterwards,
even by the principal that deployed and controls them. The tool's description says so, and `skill://deploy-with-mcp`
has the agent add the manifest before bundling when the app should be
reachable. Publishing it accepts the [ICP MCP App Operator
Terms](https://internetcomputer.org/icp-mcp/app-operator-terms/), so the
agent tells the user when the app is clearly within them, and otherwise
asks, defaulting to no. The manifest is generated in the frontend's `build` commands from the ids file (a
static-site `presync` hook is a script sync step, which a bundle cannot
carry), over two deploys the first time, and served by a small static-site
canister in a backend-only project.

What the hosted composition adds to the local one:

- **The bundle arrives by upload.** The agent's machine cannot hand this server
  a file, and a tool call carries only what the model writes, so
  `icp_deploy_upload` mints a one-time ticket inside the authenticated call and
  returns the `curl` command that `PUT`s the archive to
  `{mcp_path}/deploy/upload`. The ticket is 256 random bits, single use, good
  for five minutes, bound to the session that minted it (the upload it produces
  is deployable by that session alone), and sent in a request header so it
  stays out of proxy logs. The route is outside the bearer gate — the ticket is
  its authentication. An upload is held five minutes for its deploy. A
  deploy that succeeds uses it up; one that ran and ended failed or
  interrupted leaves it, held five minutes more, for the next deploy of it
  under the same id, five deploys in all (so a large bundle is uploaded once
  for all the deploys it takes). A
  session has one upload at a time — a `PUT` while another of its own is
  arriving is refused (409), and one that is let in replaces the bundle the
  session was holding. The upload is the only way in: `icp_deploy`
  lists `bundle_upload` here and refuses the local server's `bundle_path`, so
  this server opens no file a caller names.
- **The archive is extracted as it arrives, and never kept.** The body is fed
  to the bundle extractor a chunk at a time, so the archive is nowhere whole,
  in memory or on disk; what the server holds for the deploy is the extracted
  bundle, which each deploy of it works on a copy of (its files linked, nothing
  extracted again). Both of its sizes are held while it is still
  arriving, and the upload is stopped at the byte that passes either:
  `$MCP_DEPLOY_MAX_UPLOAD_BYTES` of archive (a declared length over it is
  refused unread), and `$MCP_DEPLOY_MAX_EXTRACTED_BYTES` extracted — each
  entry counted from its header, before it is written. Both answer `413`, the
  body saying which; a client still sending may see the connection close
  rather than the answer. What arrives and is not a bundle (not a `.tar.gz`,
  an entry a bundle never carries, no manifest) is refused on the upload too
  (`422`), not on the deploy. A body that stalls for thirty seconds, or takes
  more than ten minutes, is given up on, and a `PUT` that fails or is
  abandoned leaves nothing behind.
- **What the server keeps is bounded in the bytes it occupies.** The state
  directory may be a RAM filesystem, where a bundle is memory, so a bundle's
  size is counted as what its files and directories occupy: each file in
  whole 4 KiB blocks, and 1 KiB for each file and directory (a quarter of a
  million one-byte files are a gigabyte of pages, not a quarter of a
  megabyte). `$MCP_DEPLOY_MAX_EXTRACTED_BYTES` (default 512 MiB) holds one
  bundle to that, and with it the copy of each canister's module that its
  deploy keeps beside it — checked before the deploy makes any, so fifty
  canisters naming one module cannot have it written fifty times. Every
  bundle the server has counts against `$MCP_DEPLOY_MAX_STORED_BYTES`
  (default: one bundle for each deploy that runs at once, and one more): one
  that is arriving or being deployed as the most a bundle may come to, since
  that is what it may grow to, and one that is waiting as what it did come
  to. One thing is on disk and uncounted: while a deploy builds its
  canisters, the icp library holds a scratch copy of each module in the
  deploy's directory until that module's build returns, so a running deploy
  can pass `$MCP_DEPLOY_MAX_EXTRACTED_BYTES` for a moment by one scratch copy
  for each canister — as much as the counted copies come to, so less than
  the cap again (a bundle of one 60 MiB module passes the 512 MiB check at
  120 MiB and takes about 180 MiB while it builds; four canisters naming one
  100 MiB module pass it at 500 MiB and take about 900 MiB).
  Size a RAM-backed state directory with the cap again as headroom for each
  deploy that runs at once: with the defaults, 1536 MiB counted and 1024 MiB
  more. Past
  the budget a `PUT` is refused (507), and so is a deploy with no room to
  run in, its upload kept for another try. So the most the deploy tools keep
  under the state directory is that budget — 1536 MiB by default — beside
  what a running deploy holds on the heap (a module at a time, read to check
  it).
- **A deploy is the server's job, and a call follows it.** The call that asks
  for a deploy begins a job, named by a digest of the session and of every
  argument, and follows it until the deploy ends or the call's time
  (`DeployConfig::answer_within`) is up, whichever comes first. The same call
  made again finds the same job: it follows the deploy while it runs, and
  reads its result once it has ended, for a day. A job is also named by the
  principal its deploy signs as, in the session's place, so the same user's
  same call finds it under a later session too: after a new sign-in, or
  after a restart of a server that keeps its sessions in memory. Any other call (another
  mapping, another upload, another `attempt`) is another deploy, refused while
  the session's first one runs. `attempt` (1 to 5) is how a deploy is asked
  for again with nothing else changed. A call refused before its deploy began
  leaves no job, and asks afresh when repeated.
- **The deploy call is answered as an event stream.** The endpoint answers a
  POST with plain JSON, the one message a handler returns; a call following a
  deploy passes on each phase as a progress notification before its result, so
  a `tools/call` of `icp_deploy` is dispatched to a second rmcp service
  configured for Server-Sent-Events responses, still stateless. Every other
  request keeps the JSON service.
- **A client that goes away, or cancels, ends its call and not the deploy.**
  The event stream's body is wrapped so that its drop — the client
  disconnecting — cancels a token the call watches, and the dispatch keeps
  each deploy call's token by its session and JSON-RPC id, so that a
  `notifications/cancelled` from the same session naming that id cancels it
  too (the stateless transport drops notifications unread). Either ends the
  call, which answers at once with how far the deploy has got. The deploy runs
  on: a client's timeout is exactly the case it has to survive.
- **What ends a deploy is the server.** It stops (below), or the deploy
  passes `DeployConfig::max_duration` (30 minutes by default) and is
  interrupted as a stop interrupts it: nothing else would end a deploy that
  hangs, and it holds one of `$MCP_DEPLOY_MAX_CONCURRENT`.
- **Results are written down.** Each job is written under
  `{state_dir}/deploys/jobs` as it goes (its keys, which name neither session
  nor principal, and its mapping at each canister created), and its result as
  it ends, before any call is answered with it. A deploy whose first record
  cannot be written does not begin. A server that starts over that directory
  answers for the deploys the one before it had begun: with their results,
  and for one it was stopped in, with `interrupted` and every canister that
  deploy had recorded (the record's own mapping, and what the deploy's id
  store had written under its working directory, which is up to a second
  ahead of it). At most 4096 jobs are remembered, 128 of one session's, and
  256 MiB of results in all; past any of these no deploy begins until a
  result lapses, since one given up
  early would let the same call deploy again. These bound the deploys a
  node begins. The results it takes in from other nodes of a fleet are kept
  beside them and are not refused for the count: a result turned away is a
  deploy that could run twice. They are counted in the 256 MiB all the
  same, so a node that has taken many in begins fewer deploys of its own. A deploy's
  working directory also stays under `{state_dir}/deploys`, cut down to the
  ids it recorded (`.icp/data/mappings/<environment>.ids.json`), for an
  operator to read.
- **A server that is stopping interrupts its deploys.** A deploy lasts
  minutes and a restart gives the process seconds, so on the shutdown signal
  every running deploy is told to stop before the drain begins: it ends at
  its next step with the canisters it had created, the calls following it
  answer with that result and the drain waits for them, and a deploy asked
  for meanwhile is refused. A
  stop never drops a canister call in flight — the call may already have
  created, and funded, a canister that only its answer names — so the
  deploy waits for that answer and makes no further call; it waits twenty
  seconds at most, and says so in its answer if a call was given up on. The
  process in turn waits for its deploys to have ended before it exits, drain
  or no drain: a deploy holds no connection open. A deploy that finishes
  after it was asked to stop keeps its working directory too, as an
  interrupted one does, and so does any deploy that created a canister.
- **Bounds.** One deploy per session and `$MCP_DEPLOY_MAX_CONCURRENT` across
  sessions and endpoints (the slots are the server's, shared by `/mcp` and
  `/mcp-beta`), refused past the cap rather than queued. Each deploy's
  directory is made under `{state_dir}/deploys`, readable by the server's user
  alone, and removed when the deploy returns unless it is kept as a record
  (above). What an interruption or a
  killed process leaves there is bounded too: a start removes the uploads of
  the run before (unless the server keeps them, `DeployConfig::keep_uploads`:
  see [Deploys across several processes](#deploys-across-several-processes))
  and cuts each cut-off deploy's directory down to its ids
  (having first locked the directory, `deploys/.lock`: a second server
  started over a state directory in use is refused, since it would clear the
  first one's uploads and deploys as leftovers),
  and a sweep every minute removes lapsed uploads and id records older than
  seven days. The number of files and directories a bundle holds, and what
  its modules expand to, are bounded by the bundle host as well.
- **Only the sync plugins the server knows are run.** A sync plugin is a
  program the bundle brings and the server runs — in WASI, with read-only
  access to its own deploy directory and no network, inside the server's own
  process. Each run is held to limits the server sets and a bundle cannot:
  `$MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES` of linear memory,
  `$MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS` of CPU time (waiting on a canister
  call is not counted) and `$MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS` from
  start to finish. Unset, each is the icp CLI's own default — 4 GiB, 60
  seconds, and no limit on the whole run — which stops nothing a plugin does
  today; a plugin runs for each deploy at once, so the memory limit times
  `$MCP_DEPLOY_MAX_CONCURRENT` is the linear memory plugins can take
  together. That is not all a run takes: compiling the plugin, its tables
  and the host's buffers are the runtime's own allocations, outside the
  limit, so leave headroom over it. A zero, a value that is not a whole
  number, or one that is not valid UTF-8 stops the server from starting; a
  blank one (`NAME=`) is read as unset, as for every `$MCP_DEPLOY_*`
  variable.
  And this server runs the plugin releases it knows and
  no others, each known by the sha256 of its module (which is what `icp
  project bundle` records for it), never by the name or path the bundle
  gives it:

  | sha256 | Plugin |
  |---|---|
  | `8535a16887c7bf40109e416325e87f472d5fc3ee8469ccf4180022b79eea8512` | [static-site sync](https://github.com/dfinity/certified-assets/releases/tag/v1.1.0) (`plugin-release.wasm`), v1.1.0 |
  | `6deedcc2127a3bda014af9e08aff83ee58c95125050acb296676aa234906a08e` | static-site sync, v1.0.0 |
  | `afb5d626761e891a42e5c36e8799bf521823de9f55c5102860bd3a237d3b164f` | static-site sync, v0.4.3 |
  | `ca7cb5666c30d2875f8d5e10535f8a53f97a86c79c263f7d5bdac2fdd1bbf83c` | asset canister sync |
  | `67164eb4fc7b0f8811170cd9aa248040b800960d34096e30eb6fc67a0ff5b41f` | [QuickJS sync](https://github.com/dfinity/icp-cli-quickjs-plugin/releases/tag/0.1.0) (`icp_js_plugin.wasm`), v0.1.0 |

  `$MCP_DEPLOY_ALLOWED_PLUGINS` adds to the list (hashes separated by commas
  or spaces), for a release newer than the build; an entry that is not a
  sha256 stops the server from starting. A bundle with a plugin not on it is
  refused twice over: on the upload (`422`), where every canister the
  project declares is looked at, and again by the deploy, on the modules it
  is about to run for the canisters it is deploying, before anything is
  created. The refusal names the plugin's hash and what the server runs. A
  bundle with no sync plugin is unaffected, and the local server, where the
  bundle is the user's own, runs whatever it brings.
- **The server log has every deploy.** Each deploy's events — the directory it
  works in, every phase and canister step as the client sees them, and how it
  ended — are logged at `info` under a `deploy` span carrying the session id,
  so `journalctl -u imcp2 | grep 'session="…"'` is the record of one run.
  Upload tickets minted, bundles received or refused, and uploads taken by a
  deploy are logged at `info` with the session and upload id. The default
  `RUST_LOG=info` shows all of it.

- **Deploys are counted.** A deploy is one `tools/call` inside a `POST`,
  answered `200` however it went, so the request metrics do not see it. With
  the deploy tools on, `imcp2::metrics::Metrics` also publishes, as totals for
  the process:

  | Series | What it answers |
  |---|---|
  | `imcp2_deploys_running`, `imcp2_deploy_slots` | How full the server is: deploys holding a slot against the cap. |
  | `imcp2_deploy_refusals_total{reason}` | Deploys not begun: `busy` (every slot held; a sustained rate means the cap is too low), `session_busy`, `stopping`, `no_room` (the store had no room for the deploy to run in). |
  | `imcp2_deploys_total{outcome}` | Deploys that held a slot: `succeeded`, `failed`, `rejected` (refused before anything was created, for the request, the bundle, or an identity that could not be derived), `setup_failed` (the server could not prepare it; nothing wrong with the request), `interrupted`. |
  | `imcp2_deploy_duration_seconds` | How long a deploy held its slot. |
  | `imcp2_deploy_uploads_total{outcome}` | Uploads: `accepted`, `bad_ticket`, `too_large` (the archive), `extracts_too_large` (what it extracts to), `not_a_bundle`, `plugin_not_allowed`, `store_full`, `session_busy`, `body_error`, `storage_error`, `stopping` (the server was stopping). |
  | `imcp2_deploy_upload_bytes`, `imcp2_deploy_bundle_extracted_bytes` | The size of each accepted archive, and what it extracted to: where the two limits should sit is read off these. |
  | `imcp2_deploy_upload_store_bytes`, `imcp2_deploy_upload_store_capacity_bytes` | What the deploy tools keep under the state directory, in extracted bytes, against the budget. |
  | `imcp2_deploy_uploads_held`, `imcp2_deploy_uploads_arriving` | Uploads waiting for their deploy, and arriving. |
  | `imcp2_deploy_claims_total{outcome}` | Where deploys are shared through the session canister ([below](#deploys-across-several-processes)), each deploy's claim there: `claimed`, `begun` (another process had begun it, so nothing ran here), `session_busy`, `unavailable` (no deploy began for want of the canister). |
  | `imcp2_deploy_lease_lost_total` | In the same mode, deploys this process stopped because it could not keep its session's lease. |

  Every label value is one of those listed; nothing a client sends becomes
  one. An embedder gets them by building `Metrics` over its servers as it
  already does: the counters are fed as things happen and the gauges by
  `Metrics::refresh`.

The deploy tools are part of every build and of every server: there is no
feature and no setting to turn them on. The bundled binary serves them, and
so does an application that embeds the `imcp2` crate — including the bundle
upload route, which is outside the bearer gate and authenticated by its
one-time ticket.
Nothing here is read from the environment by the library: the `$MCP_DEPLOY_*` variables above are the bundled binary's, which
maps them onto `imcp2::deploy::DeployConfig`, and an embedder sets that
struct's fields from its own configuration, at `McpConfig::deploy`. The
server makes its deploy state under its state directory as it is
built, and a second instance on the same origin is made from the first
(`McpServer::sibling`), not built again: the caps hold per
`McpServer::new` — per state directory — and are shared by its siblings,
and a second server over a directory in use would clear the uploads and
deploys of the first, so `McpServer::new` refuses one. Servers built by
separate `McpServer::new` calls (another origin, over another state
directory) each have caps of their own, so a process that runs several
sizes them together. Nothing
more is needed to run it — `spawn_session_reaper` starts the deploy sweeper
and `shutdown` stops the running deploys — but an embedder that drains
in-flight requests calls `Deploys::stop` (on `McpServer::deploys`) *before* the drain, as the bundled
binary does: a drain that began first would wait on deploys nothing had told
to stop. After the drain, and before `shutdown` or exiting, it awaits
`Deploys::stopped`: a bounded wait for each deploy to have ended, which a
drain does not cover when a deploy's client has already gone.

## Connect from an MCP client

Add the server to Claude Code (replace the URL with wherever it's hosted):

```bash
claude mcp add --transport http ic-poc https://YOUR-HOST/mcp
```

Then run `/mcp` → **ic-poc** → authenticate: the client sends the browser to
**Internet Identity**'s `/mcp` handshake; you sign in once, II registers the
connection's session key as a time-boxed grant and returns you to the client, and
the tools become available. All clients use the same **authorization-code + PKCE**
flow.

> II's consent screen makes you choose an access level: **"Questions only"** or
> **"Actions & questions"**. Choose **Actions & questions** if you want the
> agent to make state-changing calls (`canister_update_call`) — a
> Questions-only session rejects them at ingress (see
> [Read-only sessions](#read-only-sessions) below).

## Run

```bash
cargo run
# serves http://0.0.0.0:8000  (MCP at /mcp against production II, OAuth under it; / redirects to the landing site)
# honours $PORT (default 8000), $PUBLIC_URL (default http://localhost:8000),
# $MCP_SERVE_BETA (set it to also serve the beta II instance at /mcp-beta, for staging),
# $MCP_SERVE_METRICS (set it to serve the Prometheus exposition at /metrics),
# and $MCP_MAX_REQUEST_BODY (the cap on an MCP request body in bytes, default 4 MiB).
# It also serves the deploy tools, with
# $MCP_DEPLOY_MAX_CONCURRENT deploys at once (default 2), archives of at most
# $MCP_DEPLOY_MAX_UPLOAD_BYTES (default 128 MiB) that extract to at most
# $MCP_DEPLOY_MAX_EXTRACTED_BYTES (default 512 MiB), and
# $MCP_DEPLOY_MAX_STORED_BYTES of extracted bundles in all (default: one for
# each deploy at once, and one more), and running the sync plugins it knows
# plus those named in $MCP_DEPLOY_ALLOWED_PLUGINS, each run held to
# $MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES, $MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS and
# $MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS (default: the icp CLI's 4 GiB, 60 s
# and no wall-clock limit); see "Deploying a project bundle".

cargo run -- --help               # every environment variable, the IMCP2_SHARED_* ones included
cargo run -- shared-config-check  # check the shared-sessions configuration as a start would, then stop
cargo run -- shared-key-check     # print the shared-sessions key checks (see Shared sessions)
```

Any other argument is refused (exit status 2).

The human-facing pages — the landing page and the `/privacy-policy`,
`/support`, and `/terms` documents the connector directories require — are
maintained in [dfinity/internetcomputer-org] (`public/icp-mcp/`) and served at
<https://internetcomputer.org/icp-mcp/>, so the content exists exactly once.
This origin answers their old paths (`/`, `/privacy-policy`, `/support`,
`/terms`) with permanent redirects there, keeping every published link
working. `GET /version` is the operations probe (see [Auth](#auth-oauth-21-login-via-internet-identity)).

[dfinity/internetcomputer-org]: https://github.com/dfinity/internetcomputer-org

For the OpenAI directory's domain-verification check, `GET
/.well-known/openai-apps-challenge` returns `$OPENAI_APPS_CHALLENGE_TOKEN`
verbatim as `text/plain` (trimmed), and 404s while the variable is unset or
blank — so the endpoint is inert except during a submission window.

## Deploy

The deployment binary is **self-contained**: the connect HTML, CSS, and SVG
(`src/assets/` and `crates/imcp2-core/src/assets/`) and the reference
docs (`crates/imcp2-core/static/`) are compiled in with `include_str!`,
so nothing has to ship next to it (both are build-time inputs only). The
only runtime file is the OAuth clients store, which the server always uses: it reads
the file on startup and writes it (best-effort) as client registrations change, so
give it a writable directory. imcp2 creates its operational files in
`IMCP2_STATE_DIR` (the clients store at `<dir>/oauth-clients.json`); it defaults to
the working directory, and a relative path is resolved against the working
directory at startup. With [shared sessions](#shared-sessions-several-processes)
on, it also reads two files at start (this process's identity PEM and the keyring)
and keeps no session state of its own on disk. On `SIGTERM` (what
`systemctl stop`/`restart` sends) or `SIGINT`, the server drains in-flight requests
before exiting, so a redeploy doesn't cut off calls mid-flight. Two requirements
when hosting:

- **HTTPS** — the id.ai passkey (WebAuthn) only works in a secure context.
- **`PUBLIC_URL`** — set it to the public https URL; it's used in the OAuth
  discovery documents, the sign-in redirect/callback, and the allowed-Host list.
  (II derives the MCP server origin from the connect callback, and each user
  must add this exact origin as their trusted MCP server in II Settings — there
  is no longer a deploy-time `mcp_server_origin` on II's side.)
- **`OAUTH_REQUIRE_RESOURCE`** — strict RFC 8707 resource indicators, **on by
  default**: both OAuth legs require a `resource` naming this server, so a token
  can never be minted for (and replayed from) a different MCP server. Set it to a
  falsey value (`0`/`false`/`no`/`off`) only if you must serve a client too old to
  send `resource`; that reopens the confused-deputy path for such clients, so
  prefer updating the client.
- **`OAUTH_CIMD_ENABLED`** — Client ID Metadata Documents, **on by default**. A
  falsey value (`0`/`false`/`no`/`off`) switches them off, in which case Claude
  and ChatGPT register through DCR instead. A kill switch for the roll-out only,
  to be removed once CIMD has run in production for a while.

A `Dockerfile` is included (works on Render / Fly / Cloud Run / Koyeb). The
reference deployment (`deploy/native/`, see its README) instead runs the binary
and Caddy as native systemd units: an `rc-X.Y.Z-N` tag deploys that candidate to
staging (attaching the deployed binary to a GitHub prerelease), and the matching
`vX.Y.Z` tag publishes the crates and the local MCP binaries; production embeds
the published crate. For a
zero-signup public URL during testing, expose the local server with a tunnel:

```bash
cargo run &                                   # local server on :8000
cloudflared tunnel --url http://localhost:8000   # prints https://<name>.trycloudflare.com
# restart the server with PUBLIC_URL set to that URL:
PUBLIC_URL=https://<name>.trycloudflare.com cargo run
```

## Probe it (curl)

The MCP endpoint is bearer-gated (see Auth), so tool calls need an OAuth-capable
MCP client — but the discovery surface and the auth handshake are probeable:

```bash
# OAuth discovery documents (path-inserted; root fallbacks also served)
curl -s http://127.0.0.1:8000/.well-known/oauth-authorization-server/mcp | jq
curl -s http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp | jq
curl -s http://127.0.0.1:8000/.well-known/ii-auth-callbacks | jq

# Unauthenticated MCP calls answer 401 with the RFC 9728 challenge clients
# use to find the authorization server:
curl -si -X POST \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' \
  http://127.0.0.1:8000/mcp | grep -i www-authenticate
# -> WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"
```

Once you hold an access token (run the OAuth flow from an MCP client, see
[Connect](#connect-from-an-mcp-client)), you can call a tool directly. The service
runs **stateless** with plain-JSON responses: each POST is handled independently
(no `initialize` handshake and no `Mcp-Session-Id`), and a `tools/call` returns a
single JSON-RPC object, not an SSE stream. The POST handler still requires the dual
`Accept` header.

```bash
TOKEN=mcp-token-…   # from the OAuth flow (client -> Internet Identity sign-in); imcp2_at1.… with shared sessions
H=(-H "Accept: application/json, text/event-stream" -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN")

# anonymous public read from a real mainnet canister (ICP ledger); pass
# derivation_origin to call as your account at an app instead
curl -s "${H[@]}" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canister_query","arguments":{"canister_id":"ryjl3-tyaaa-aaaaa-aaaba-cai","method":"icrc1_name","args":"()"}}}' \
  http://127.0.0.1:8000/mcp | jq -r '.result.content[0].text'
# => ("Internet Computer")
```

## Auth (OAuth 2.1, login via Internet Identity)

`/mcp` is gated by a bearer token, with login via Internet Identity's
**registration-delegation** connect handshake. II's `/mcp` handshake logs the user
in and navigates the browser back to a **pinned callback page** on our origin,
carrying a canister-signed delegation in the URL fragment. We bridge that to a
single **authorization-code + PKCE** flow, so any OAuth 2.1 client works:

- `/mcp/oauth/authorize` validates the client + redirect and PKCE, sets a
  **browser-binding cookie** (see below), and redirects to II's handshake, carrying
  this connect's registration public key `pub(X)` in the link fragment
  (`registration_key`). II certifies a short-lived, two-hop delegation chain and
  navigates the browser back to our pinned callback page (`GET
  /mcp/oauth/connect/callback`) with the chain in the fragment. That page POSTs the
  chain (with the cookie) to `/mcp/oauth/connect/redeem`, which redeems it (one
  `mcp_register_v2` call), mints a PKCE-bound code, and returns the client
  `redirect_uri?code=…&state=…` for the page to navigate to.

The **RFC 8628 device grant was dropped**: no listed MCP client uses it, and it
adds a device-code phishing surface with none of the PKCE binding the rest of the
flow relies on.

Endpoints:

The production instance is mounted at `/mcp` (the origin's default instance), so
its AS issuer is `<PUBLIC_URL>/mcp` and everything OAuth lives under it:

- `GET /.well-known/oauth-authorization-server/mcp` — AS metadata (RFC 8414
  path-inserted; also served at the OIDC-style `/mcp/.well-known/…` alternate
  and, for this default instance, at the plain root; advertises
  `grant_types_supported: ["authorization_code"]`)
- `GET /.well-known/oauth-protected-resource/mcp` — points clients at the AS
  (RFC 9728 §3.1 path-inserted; root fallback also served)
- `POST /mcp/oauth/register` — dynamic client registration (RFC 7591); `redirect_uris`
  are stored and persisted to `oauth-clients.json` in `IMCP2_STATE_DIR` (a bounded,
  LRU-evicted store — see [Bounded state](#bounded-state-memory--disk)); requested `grant_types` are
  honoured (intersected with `authorization_code`). A **hosted** `redirect_uri` is
  rejected unless its host is on the allow-list (see the Companion-control note
  below); loopback redirects are always accepted. With
  [shared sessions](#shared-sessions-several-processes) on, nothing is stored:
  the server answers with a self-describing `imcp2_dcr1.…` client id that carries
  the redirect URIs themselves (unsealed, at most 2048 characters), so every
  process accepts it and it survives restarts without a file. Such ids are
  accepted with sharing off too; `client-…` ids from the store keep working on the
  process that issued them.
- **Client ID Metadata Documents** — the MCP authorization spec's preferred
  registration, advertised as `client_id_metadata_document_supported: true`. A
  client may skip `/register` and use the https URL of its metadata document as
  its `client_id`; `/mcp/oauth/authorize` fetches that document under the same
  SSRF guard as app discovery (https only, public addresses only, pinned, no
  redirects, 8 KiB cap, 5 s including DNS), requires its `client_id` to equal the URL, and checks the requested
  redirect against the document's `redirect_uris` exactly as it would a DCR
  registration's — hosted-redirect allow-list included, and checked before any
  fetch, so a document can neither admit a redirect a DCR client couldn't
  register nor make the server fetch a URL for a redirect it would refuse. A
  hosted redirect must also be same-origin with the document URL (loopback
  excepted), so a self-asserted document cannot point the code at another
  party. Only clients that can authenticate as PUBLIC clients are accepted: a
  `token_endpoint_auth_method` of `none` (or none given), or `none` among the
  document's `token_endpoint_auth_methods_supported` — ChatGPT's case, since it
  prefers `private_key_jwt` but lists `none`, which is what it uses here.
  Documents must be served as `application/json`, and are cached (bounded; the
  origin's remaining freshness — `max-age` less `Age` — honoured up to 24 h,
  10 min when it sends none, not at all on `no-store`), so a directory client
  connecting thousands of times mints no registrations. Concurrent requests for
  one document share a single fetch, and at most sixteen fetches are in flight at
  once per process (however many instances the binary mounts), four per host, so
  one slow host cannot hold up the rest. The fetch connects directly, never
  through a proxy from the environment, so the address pin always binds. Claude and ChatGPT both select CIMD over DCR when it is
  advertised — which it is by default: `McpConfig::cimd_enabled` for an embedding
  host, and the `imcp2` binary has it on unless `OAUTH_CIMD_ENABLED` is falsey
  (a roll-out kill switch, to be removed; the deploy template takes it from the
  GitHub Environment's variable of that name and the value is read once at
  start-up, so switching means setting it and redeploying — clients then re-read
  the metadata within minutes and fall back to DCR). Only a
  document on a vetted vendor origin is fetched at all — a host on or under an
  allow-listed domain, default port (the trust policy of PR #143); any other URL
  `client_id` is refused before any request and pointed at the allow-listing
  contact. A document-intrinsic failure (no document there, not JSON, about
  another URL) is remembered for a minute so a repeat is cheap; a transient one
  is not.

- `GET  /mcp/oauth/authorize` — validates the client + redirect, requires PKCE, sets
  the binding cookie, then redirects to II's handshake (with `registration_key`)
- `GET  /mcp/oauth/connect/callback` — the **pinned callback page**: II navigates here
  with the delegation in the URL fragment; the page reads it client-side and POSTs
  it to the redeem endpoint (it is the sole fragment reader and reflects nothing
  into the DOM)
- `POST /mcp/oauth/connect/redeem` — redeems the fragment delegation (requires the
  binding cookie), binds the session key via `mcp_register_v2`, mints a PKCE-bound
  code, and returns the client `redirect_uri?code=…&state=…`
- `POST /mcp/oauth/token` — exchanges an authorization `code` (PKCE) for the access token

Registration is **proven synchronously**: redemption is a signed `mcp_register_v2`
that must return `Ok`. Unauthenticated `/mcp` requests get `401` with a
`WWW-Authenticate` header pointing at the resource metadata, as the MCP spec expects.

### Browser-facing error screens

`/oauth/authorize` and the pinned connect callback are **front-channel** endpoints
the user reaches in a browser, so any error they stumble upon during sign-in or the
II handshake renders as a **nicely formatted, on-brand screen** — an editorial
headline, a best-effort diagnostic ("your client may be out of date; remove and
re-add the connector", etc.), and always the line *"If this error is unexpected,
please contact mcp@dfinity.org to report it."* — rather than a raw JSON blob. The
shared shell lives in `src/assets/connect-error.html` +
`crates/imcp2-core/src/assets/connect.css` (reused from
the connect callback page: same parchment grid, serif display, foot-of-page "Hosted
by" mark, light/dark theming) and is fully self-contained under a strict, nonce'd,
non-scripted, unframeable CSP that reflects no request value. Authorize errors
**content-negotiate**: a browser (`Accept: text/html`) gets the screen, a
programmatic OAuth caller keeps the RFC-style JSON error. Handshake/redeem failures
surface on the callback page, which reveals the same contact line once it enters its
error state. The dedicated allow-list rejection (below) is a distinct, actionable
screen: it names the concrete next step (request access) instead of the report line.
The **back-channel** endpoints (`/oauth/token`, `/oauth/register`, the `/mcp` bearer
gate) stay JSON — no browser ever lands on them.

### Consent-Bound Completion (split-browser injection defense)

The `state` in the II connect link is echoed back to the client in the final
redirect, so it **cannot by itself prove** that the browser redeeming at
`…/oauth/connect/redeem` is the one that started at `…/oauth/authorize` — nor that it
is the one that actually **consented** at II. Without a binding there's a
session-fixation takeover: an attacker registers a client (open DCR) with their own
`redirect_uri` + PKCE challenge, calls `…/oauth/authorize`, reads the II connect link
from the 302, and phishes it to a victim who already trusts this origin in II
Settings (II's consent screen names only the *origin*, never the OAuth client, so
nothing warns the victim). The victim consents; the attacker completes the flow and
redeems the code with their own PKCE verifier — a token acting as the victim. (An
initiator-only cookie does *not* close this: the attacker is the initiator, so it
holds the cookie.)

**The fix.** `…/oauth/connect/redeem` mints a code only when the requesting browser
presents **both** proofs, which can co-reside in one browser only in the legitimate
same-browser flow:

1. **initiator** — an unguessable `HttpOnly; SameSite=Lax` connect cookie set
   at `…/oauth/authorize`. Whenever `PUBLIC_URL` is https (everywhere but
   plain-HTTP local development) it is a `__Host-` cookie named per instance
   (`__Host-mcp_connect.mcp`, `__Host-mcp_connect.mcp-beta`; `Secure; Path=/`, no
   `Domain`), so a same-named cookie planted by a sibling subdomain or over plain
   HTTP cannot exist in the browser; locally it is `mcp_connect`, scoped to the
   instance's `…/oauth` path. A code already minted is handed out again only to a
   replay of the delegation that minted it, never for the `state` and cookie alone;
2. **consenter** — the canister-signed delegation chain, delivered by II *only* to
   the consenting browser as a URL fragment and *required* to redeem, so only the
   browser that drove the II consent holds it;
3. plus **proven** registration — redemption is a signed `mcp_register_v2` that
   must return `Ok`, so it is synchronous and on-chain, never a bare notification.

In the confused-deputy path the delegation lands in the honest pinned page in the
**victim's** browser, whose connect cookie does not match the one the connect (and its
registration key `X`) was bound to, so the redeem aborts. An attacker who initiates
then phishes the II link holds the cookie but never the delegation (it reaches only the
consenting victim's browser); the victim holds the delegation but never the cookie.
Neither can redeem. This closes the split-browser injection for **all transports
incl. loopback** (a loopback redirect resolves on the consenter's own machine).
`SameSite=Lax` still rides the top-level cross-site GET II uses to navigate back to
the callback page.

> **Companion control: the hosted-redirect allow-list.** The *same-browser* variant
> (a victim socially engineered into running the whole flow toward an
> attacker-registered **hosted** `redirect_uri`) is not closed by Consent-Bound
> Completion alone, since the victim's browser legitimately holds both proofs. It
> **is** closed by a **hosted-redirect allow-list**: dynamic client registration
> accepts only a loopback redirect, or a hosted redirect whose host is (a subdomain
> of) an allow-listed registrable domain **and** whose path falls within that
> vendor's pinned OAuth-callback prefix (percent-encoded slashes and dots in the
> path are rejected, so the prefix check cannot be dodged by encoding), so an
> attacker cannot register a hosted destination it controls. The path pin
> matters because several allow-listed
> origins also serve third-party, script-capable content on the same origin
> (`perplexity.ai/page/…`, `chatgpt.com/g/…`, `/share/…`); a domain-only rule would
> let an attacker register such a path and capture the code from on-origin JS.
> Pinning to the vendor's dedicated callback path keeps every registration on a
> vendor-controlled, non-user-content endpoint. The list is seeded with the known
> MCP connector vendors' callback paths and widened per deployment with
> `OAUTH_ALLOWED_REDIRECT_PREFIXES` (additive; each entry a full `https://host/path`
> URL prefix, a bare domain is refused); loopback/native clients are exempt (the code
> resolves on the consenter's own machine). No redirect (loopback or hosted) may
> carry a **query or fragment**: the authorization endpoint appends `?code=…&state=…`,
> so a pre-existing query would risk `code=…&code=…` parameter pollution, and a
> fragment is meaningless on a redirect target. Enforced at both `…/oauth/register` and `…/oauth/authorize`. A client
> turned away is pointed at a contact address to request approval:
> `…/oauth/register` says so in its JSON `error_description`, and a browser that
> reaches `…/oauth/authorize` gets an on-brand "not allowed" page (not a raw error)
> naming the same contact.

### The registration-delegation connect handshake

The connect flow never lets II bind a session key it was merely **shown**. Instead
it uses a **short-lived (~5 min), two-hop delegation chain `P_reg → Y → X`**
delivered to a **pinned callback page** as a URL fragment: II's canister signs
`P_reg → Y` toward an ephemeral key `Y` held only by II's frontend — so the piece
that transits the IC (replicas, boundary nodes, the public state tree) is inert on
its own — and the frontend extends it browser-side with a `Y`-signed hop to the
server's registration key `X`, assembling the redeemable chain only in the
consenting browser. The backend redeems it by signing **one** `mcp_register_v2`
call as `X`, binding the long-lived session key `S` to the anchor. II never binds a
bare key it was shown.

`/version` is the unauthenticated operations probe. It reports the running
build (`version`, `commit`, `built_at`, `started_at`), the served **II
pairings** (`instances`: each mount path with the II origin and canister it
hands off to — the only way an external monitor can learn the pairing, since
neither the mount path nor the server's origin implies it and the `II_URL*`
variables can move it), and two real-time
per-instance **session gauges** — `live_sessions` (open grants) and
`active_sessions` (a subset: those also requesting recently):

```bash
curl -s https://<host>/version | jq '{live: .live_sessions, active: .active_sessions}'
# => { "live": { "beta": 0, "prod": 3 }, "active": { "beta": 0, "prod": 1 } }
```

**`live_sessions`** counts authenticated sessions whose II grant has not yet
expired. It tracks the grant lifecycle: a session is counted from the moment its
grant is redeemed until the grant expires, and sitting idle does not remove it —
an ongoing MCP session is often quiet for long stretches between tool calls and
is still a live session the whole time. The flip side: the server runs MCP
statelessly, so a client that disconnects for good produces no server-side
event, and its session keeps counting until the grant expires (the session
duration is what the user picked on II's consent screen, 10 minutes up to 30
days).

A grant can also end early at II: II holds at most one grant per identity, so a
newer connection from the same identity (another client, or a reconnect)
replaces it, and revoking MCP access at id.ai deletes it. II tells the server
neither, so the server asks. Every 10 minutes, `spawn_session_reaper`'s sweep
sends II's public `mcp_filter_live_sessions` the principals of this instance's
live sessions (anonymously, in batches of 1000) and closes the ones II no longer
holds. A query is answered by a single replica, which may lag a registration
made a moment ago or misreport, so the sessions it leaves out are confirmed with
the same call made as an update call before any is closed, and a failed call
closes nothing. An ended session therefore leaves `live_sessions` within about
10 minutes, whatever its client does.

Between sweeps the server also learns of an ended grant as soon as II answers
`Unauthorized` to the update call (`mcp_prepare_delegation`) it makes, signed
with the session key, whenever it needs a fresh per-app identity for the user's
default account at an app (acting as it, `get_app_principal`). A named
account's refusal does not count, since II gives the same answer when that
account no longer exists; nor do the queries (`mcp_get_accounts`,
`mcp_get_delegation`), for the replica lag above.

Closing a session takes it off `live_sessions` at once, and further calls
needing the user's identity get the reconnect message without asking II again.
Its access token stays valid until the grant's recorded expiry, so public tools
keep working on it.

`mcp_filter_live_sessions` arrived with
[dfinity/internet-identity#4535](https://github.com/dfinity/internet-identity/pull/4535).
Against an II that does not serve it yet, each sweep logs a warning and closes
nothing.

**`active_sessions`** is the subset of live sessions seen active within the last
~15 minutes — a ballpark of who is actually using the server right now. "Active"
means an authenticated request in that window, and also the connect that redeems
the grant (which is itself treated as activity) — so a freshly-connected session
counts immediately, before its first tool call; it is not strictly "made an
authenticated request". Prefer it for **timing a redeploy**: without shared
sessions, a restart wipes the in-memory session and token maps, forcing every
connected client to reconnect, so the disruption falls on whoever is active at
that moment, not on long-idle grants. (With
[shared sessions](#shared-sessions-several-processes) a restart signs nobody
out, since the sessions live in the session canister; both gauges then count
the sessions open on this process, not the deployment's.)
Because it is activity-based, a single reading is a point-in-time snapshot;
sample it over time (scrape `/version` on a schedule, or read request rate from
the request logs below) to find a genuinely low-traffic window before deploying.
`active_sessions ≤ live_sessions` always.

```bash
curl -s https://<host>/version | jq '.active_sessions'
# => { "beta": 0, "prod": 1 }
```

Session grants are also traceable in the logs (unit `imcp2`): a session logs
`session opened` (with `instance` and `session_id`) when its grant goes live,
and `session closed` when the grant expires and the per-instance reaper (60s
cadence) evicts it. These bracket what `live_sessions` counts, modulo the
reaper's cadence: the gauge drops the instant a grant expires, while the paired
`closed` log lands on the reaper's next sweep (up to 60s later), so `opened`
minus `closed` can momentarily exceed the gauge by the sessions expired since
that sweep. A session closed because II reported its grant gone logs its
`session closed` (with `reason = "grant gone at Internet Identity"`) right
then, and the reaper later drops it without a second line. The reaper's sweep
also logs `abandoned connects reaped` (with a `count`) for sign-ins that were
started but never completed — those never opened a session, so they get no
paired `closed` line. See
[Bounded state](#bounded-state-memory--disk) for everything the sweep covers.
With shared sessions, `session opened` / `session closed` are `info` only on the
process that ran the sign-in's redeem or token step; a process that later opens
the session to serve it logs them at `debug`.

**Callback allow-list (`/.well-known/ii-auth-callbacks`).** II is moving to
validate the connect callback named in the (attacker-craftable) link fragment
against a **server-declared allow-list**
([dfinity/internet-identity#4091](https://github.com/dfinity/internet-identity/pull/4091)):
before contacting the callback, II fetches
`<callback origin>/.well-known/ii-auth-callbacks` (`redirect: "error"`, no
credentials, `no-store`, 8 KB cap, `application/json` required) and requires the
callback URL to be **exactly** (string-equal) one of the declared entries —
**fail-closed**, so serving this document is mandatory once #4091 ships. This
server serves it for both instances (one origin-global document listing each
instance's `{mcp_path}/oauth/connect/callback`), built from the same helper that
builds the II links' callback URLs so the two can never drift.

The check applies to this hosted server only. II exempts a server on loopback,
because browsers block its https document from fetching a `http://127.0.0.1`
URL and the check would fail closed on every local sign-in — so `imcp2-local`
serves no such document.

The wire shapes match the **merged II contract** (verified against the
beta II canister's live `.did`, `fgte5-ciaaa-aaaad-aaatq-cai`): the connect
link carries `registration_key` = base64url(DER(`pub(X)`)); II navigates back
to the allow-listed callback with the chain **plus the connect state**:
`#delegation=<DelegationChain JSON>&state=…`
(agent-js `DelegationChain.toJSON()`: hex byte fields, hex-string expiration);
and redemption calls `mcp_register_v2(session_key)
-> variant { Ok : record { expiration; permissions }; Err : text }` (the server
decodes the outer `variant`; the `Ok` payload carries the grant expiry and the
access level). The access level and lifetime are
**not sent by the server**: the user chose them at consent, and II stored them at
`prepare_mcp_registration_delegation` on an index keyed by `P_reg`, so
`mcp_register_v2` recovers both the consent and the anchor from
`caller() == P_reg`. The server therefore sends only `pub(S)` and can alter
neither the anchor, the permissions, nor the TTL; the anchor number never
reaches (or is logged by) this server. (The chosen access level does come
*back* on the reply, feeding the read-only guard.)

Server side:

- **`X`, a per-connect registration keypair** bound to the connect cookie;
  `priv(X)` never leaves the backend in the clear, and `pub(X)` rides the II link
  (`registration_key`, base64url DER). (With shared sessions, X and S are both
  derived from a random connect secret that rides sealed in the cookie, so any
  backend can redeem; without the keyring the cookie is opaque.)
- **A pinned callback page** at `GET …/oauth/connect/callback` — the *sole* reader
  of the returned fragment. It reads `location.hash` client-side, POSTs it (with
  the connect cookie) to `POST …/oauth/connect/redeem`, and reflects nothing into
  the DOM; it ships a strict CSP (`default-src 'none'`, a per-response script
  nonce, `connect-src 'self'`).
- **Redemption** builds a `DelegatedIdentity` from `priv(X)` + the delegation and
  calls `mcp_register_v2` to bind the long-lived session key `S` to the anchor
  (which II recovers from `caller() == P_reg` — the server never names it).
  Registration is synchronous, so there is no separate liveness probe or polling
  page. The read-only level comes back on the `mcp_register_v2` reply (feeding the
  `require_write` guard).

> **Verified against deployed beta II.** `mcp_register_v2` and the
> delegation-minting methods (`prepare_mcp_registration_delegation`,
> `get_mcp_registration_delegation`) are **live on the beta II canister**
> (`fgte5-ciaaa-aaaad-aaatq-cai`); the shapes here (link param, fragment
> `DelegationChain` JSON, the one-argument `mcp_register_v2` candid, and the
> callback allow-list) match its published `.did`; re-verify if it ever moves.
> The design tracked II's implementation PRs
> [#4091](https://github.com/dfinity/internet-identity/pull/4091) /
> [#4092](https://github.com/dfinity/internet-identity/pull/4092) /
> [#4093](https://github.com/dfinity/internet-identity/pull/4093) through to
> this merged shape. This also relies on the callback allow-list (an II-side
> validation) as its security precondition.

### Bounded state (memory + disk)

Every map the server keeps is capped, because two of the endpoints that fill them
are reachable **without authentication**: `POST /oauth/register` (open dynamic
client registration, which MCP clients require) and `GET /oauth/authorize` (which
mints a session with two Ed25519 keypairs per call). Left unbounded, a bare
request loop against either was an unauthenticated memory-growth primitive, and
registration additionally rewrote the whole persisted store on every call —
O(N²) disk I/O for N registrations. Each map now has an **admission bound**
(what caps it between sweeps) and a **reaper** (what returns the memory), and
none of them can be filled at the expense of an authenticated user:

| State | Cap | When full |
| --- | --- | --- |
| Client registrations (`POST /oauth/register`) | 10 000 | least-recently-used registration is evicted; every `/oauth/authorize` marks its client used, so a flood evicts its own unused entries first, and an evicted client re-registers (DCR is automatic) |
| Connects in flight (`GET /oauth/authorize`, one session + one pending-authz entry each) | 1 024, each entry about 6 KiB at most | oldest pending connect is evicted; sessions holding a live grant are never touched |
| Sessions overall | 20 000 | a **new connect is refused** (`503`, on-brand "server is busy, try again" screen) rather than evicting an authenticated user's live grant |
| Authorization codes | 4 096 | closest-to-expiry code is evicted (inserting one requires a completed II consent) |
| Access tokens | 20 000 | closest-to-expiry token is evicted |
| Per-app delegation cache, **per session** | 64 origins/accounts | entry nearest expiry is evicted (it would be re-derived anyway) |

A count bounds a map only as far as its entries are bounded too. Each
registration holds at most 16 redirect URIs of at most 2 KiB. Each connect in
flight holds strings the request chose, and `GET /oauth/authorize` refuses one
(`400 invalid_request`, before the session is minted) unless the client's `state`
is at most 2 KiB, the `code_challenge` has the S256 shape (exactly 43 base64url
characters, the only shape `/oauth/token` can ever match), and the
`redirect_uri` is at most 2 KiB plus a `:port`. A loopback redirect needs that
last cap because it is matched after URL parsing but stored as sent, so padding
the parser discards (tabs, `/.` segments, a zero-padded port) would otherwise
be stored too. With a `client_id` of at most 2 KiB as well, a connect's strings
come to about 6 KiB at most, and 1 024 of them to about 6 MiB per instance.
Without the caps, hyper's 64 KiB request-URI limit was the only bound, which is
about 64 MiB per instance.

The per-instance reaper (60s cadence — `spawn_session_reaper`, which a deployment
must call) drops expired grants, **connects abandoned mid-handshake** (a session
that never redeemed a grant, after 15 minutes), pending authorizations an hour
after their 10-minute TTL (kept that long so a sign-in finished late is told it
expired, not that it is unknown), unexchanged authorization codes, and expired
access tokens.
Registrations are the one long-lived map: they must survive a restart, so they
are persisted — now on a coalescing background writer (at most one full write per
2s) instead of one full rewrite per registration.

Note the server itself does **no rate limiting**; these bounds cap what a flood
can cost in memory and disk, not the request rate. Put a rate limiter in front
(the reverse proxy) if you need that.

With [shared sessions](#shared-sessions-several-processes), `/oauth/register` and
`/oauth/authorize` store nothing: a registration is a self-describing client id, and
a connect in flight rides in its sealed `mcp_connect` cookie (so `redirect_uri` plus
`state` may come to at most 2600 bytes). A session a process opens, at sign-in or
for a request, stays in its memory, signing key included, until its grant expires,
or until the process learns its record was deleted (an idle purge, an eviction at a
cap, an admin purge): that removes it, signing key and all. II reporting the grant
gone is different: it ends the session's use at once, but keeps its entry until one
of those. At most `IMCP2_SHARED_ADOPTED_CAP` (50 000) are held per instance: only
when that cache is full does a session idle for 15 minutes make room, and a cache
full of active sessions answers `503`, never evicting anyone. The other per-process
bounds are the mirror of sealed records (`IMCP2_SHARED_MIRROR_CAP`, 500 000), a
redeem claim per connect (1 024), the token-exchange cache (10 000 codes for 360 s),
the activity reports (200 000) and the negative and replicated-read caches (10 000
each). The canister bounds the rest (see the design record).

### Read-only sessions

II's consent screen requires an explicit access-level choice: **"Questions
only"** or **"Actions & questions"**. A user who picks Questions only gets a
session whose per-app delegations are `permissions = "queries"`,
and the IC **rejects update calls made through them at ingress**. That makes
`canister_update_call` inert. To handle this
without opaque low-level errors:

- The `mcp_register_v2` reply carries `permissions: "queries" | "all"`, so the
  server learns the level at connect without minting a probe delegation. A
  missing or unrecognized value leaves the level **unknown** (not assumed
  writable): the update is attempted and the IC's ingress rejection is the
  fallback signal.
- The deploy tools (`icp_deploy`, `icp_deploy_upload`) check it up front and, for a
  *known* read-only session, return an actionable *"reconnect under Actions &
  questions"* message instead of an ingress error.
- `get_app_principal` reflects a read-only session in its output, so the agent won't
  attempt updates it can't make.

**The server generates a fresh per-connection Ed25519 session key `S` and binds it
itself.** At connect redemption it signs one `mcp_register_v2(pub(S))` call as the
registration key `X` (see the handshake above), which binds `S` to the user's
anchor as a time-boxed grant. `priv(S)` never leaves the backend in the clear: with
[shared sessions](#shared-sessions-several-processes) it is also stored in the
session canister, sealed under the deployment keyring the backends hold. The issued access
token is bound to the session key's principal
(`self_authenticating(session_pubkey)`), which is exactly the identity the grant is
bound to.

**PKCE (S256)** is required for the authorization-code flow; auth codes live 120s,
and the access token's lifetime **tracks the II grant** — it expires exactly when
the grant does, so the session duration the user picks on II's consent screen (10
minutes up to 30 days) is how long the client's token stays valid. Refresh tokens
remain a deliberate non-goal: with the token matched to the grant there is nothing
to refresh against — when the grant lapses, so does the token, and the client
re-runs the authorization-code flow. (If the grant expiration isn't known at issue
time, the token falls back to a 1h TTL; the grant is the hard ceiling at II either
way. A shared-sessions token always carries the grant's expiry from the session
record, so it never falls back.) Treat any `Unauthorized` from II
as "session over → reconnect": the server surfaces a reconnect message and does
not retry.

Set the public base URL (used in the discovery docs and as the MCP origin) with
`PUBLIC_URL`. The `/mcp` endpoint is
**production** Internet Identity: `II_URL_PROD` (browser login, default
`https://id.ai`) plus `II_CANISTER_ID_PROD` (the canister the `mcp_*` calls target,
default `rdmx6-jaaaa-aaaaa-aaadq-cai`); both point at the same II.

### Staging: beta instance (`/mcp-beta`)

The staging deployment exposes a second, fully isolated instance connected to
**beta** Internet Identity at `/mcp-beta`, opt in with `MCP_SERVE_BETA`
(`1`/`true`/`yes`/`on`). It is off by default, so a production deployment serves
`/mcp` alone. When served it has its own authorization server under
`/mcp-beta/oauth/*` (issuer `<PUBLIC_URL>/mcp-beta`, an RFC 8414 path issuer; AS
metadata at `/.well-known/oauth-authorization-server/mcp-beta` plus the
OIDC-style `/mcp-beta/.well-known/…` alternate, resource metadata at
`/.well-known/oauth-protected-resource/mcp-beta`). Configure the beta II with
`II_URL` (default `https://beta.id.ai`) and `II_CANISTER_ID` (default
`fgte5-ciaaa-aaaad-aaatq-cai`).

Sessions and tokens belong to one II instance (a `/mcp` token is not valid on
`/mcp-beta` and vice versa), with or without shared sessions: shared, each
instance is its own namespace in the session canister, and nothing sealed for one
opens for the other. Dynamic client registrations are shared between instances
(they only pin redirect URIs). II trust is by origin, so users enable this
server's origin as their trusted MCP server in their **beta.id.ai** settings
(a separate identity from their production anchor).

## Shared sessions (several processes)

Out of the box, each `imcp2` process keeps its sign-ins in memory: a client must keep
reaching the process that signed it in, and a restart signs everyone out. **Shared
sessions** lift both limits. Several processes, behind a load balancer that need not be
sticky, share their OAuth and Internet Identity sessions through one ICP canister, the
**session canister** (`crates/imcp2-session-canister`, shipped as a reproducibly built
wasm with every release). Any process can then serve any hop of a sign-in and every
later request, with one exception: a hosted deploy ([Deploying a project
bundle](#deploying-a-project-bundle)) keeps its upload ticket, its bundle and the running
deploy in the process that minted the ticket. A deployment that serves the deploy tools
from several processes configures a deploy fleet ([Deploys across several
processes](#deploys-across-several-processes)), which routes each hop to that process.
Without one, it sends every hop of a deploy (the mint, the `PUT`, `icp_deploy` and its
cancellation) to one process. Affinity for the MCP endpoint is not enough then: the
upload is a `curl` the agent runs, perhaps from another machine, carrying only its
ticket. Route the MCP endpoint and the upload path to one fixed upstream, or run a
single process.

**When to use it:** to run more than one process for one public origin, or to redeploy
without signing users out. With sharing off (the default), imcp2 behaves as before; the
one difference is that it also accepts the `imcp2_dcr1.` client ids a sharing deployment
issues.

How it works:

- **One sealed record per session.** At `/oauth/connect/redeem` the process stores the
  session in the canister: the session key S with its session id, grant expiry and
  access level, sealed (XChaCha20-Poly1305) under a **keyring** every process of the
  deployment holds. The canister never sees inside, and no user principal, anchor,
  client id or redirect URI is stored. A record goes when its grant expires (at most
  30 days), or earlier if an idle timeout below the 30-day default is configured.
- **Self-contained credentials.** The client id (`imcp2_dcr1.…`), the connect cookie
  (`imcp2_cx1.…`), the code (`imcp2_ac1.…`) and the access token (`imcp2_at1.…`) carry
  what the next hop needs, so no hop depends on the memory of the process that served
  the previous one.
- **Two canister updates per sign-in, none per request in the common case.**
  `put_session` at redeem and `consume_code` at `/oauth/token`, about 2 s each. Every
  process mirrors the canister's records (a free poll every second), so an authenticated
  MCP request for a mirrored session is served from memory. A miss (a session the mirror
  has not received yet, or one a full mirror left out) reads through: free queries
  first, then a replicated `get_sessions` update (at most one per session per 30 s per
  node), and a 503 if the canister cannot answer. In the background each process also
  makes paid calls: a replicated `list_changes`, at most every 30 s while the feed moves and
  every 300 s otherwise, a `get_status` every 900 s,
  and, when an idle timeout below the default makes them count, its activity reports,
  batched once a minute.
- **Trouble is a 503, not a sign-out.** A canister outage, replication lag, key drift
  or a newer release's format answers `503` with `Retry-After: 5`, and at `/mcp` without
  `WWW-Authenticate`, so clients retry. A client is sent to sign in again (401) only on
  an authoritative fact: the session was purged, its grant expired, or its key was
  retired.
- **Restarts lose nothing.** A process keeps no session state on disk; on start it
  rebuilds its mirror from the canister.

The bundled binary turns it on with `IMCP2_SHARED_CANISTER_ID` (`imcp2 --help` lists the
same variables; a blank value counts as unset):

| Variable | Meaning | Default |
|---|---|---|
| `IMCP2_SHARED_CANISTER_ID` | The session canister. Set: sharing is on. | unset: off |
| `IMCP2_SHARED_IDENTITY_PEM_FILE` | This process's own identity, an unencrypted PEM: secp256k1 (`EC PRIVATE KEY` or PKCS#8) or Ed25519 (PKCS#8). Its principal must be on the canister's allow-list. | required |
| `IMCP2_SHARED_KEYS_FILE` | The keyring file: `kid:base64` entries (kid 1 to 255, 32-byte keys), comma- or line-separated, in sealing-preference order. The same on every process. | set this or the next |
| `IMCP2_SHARED_KEYS` | The keyring inline. Prefer the file: an environment is readable by every process of the same user. Both set is an error. | |
| `IMCP2_SHARED_IC_URL` | The IC API endpoint the canister is called through. | `https://icp-api.io` |
| `IMCP2_SHARED_FETCH_ROOT_KEY` | `1`/`true`/`yes`/`on`: trust the root key the endpoint reports. Local and test replicas only; refused for a mainnet endpoint. | off |
| `IMCP2_SHARED_MIRROR_CAP` | Sealed records mirrored in memory (about 300 B each), 1000 to 5 000 000. | 500 000 |
| `IMCP2_SHARED_ADOPTED_CAP` | Sessions each instance keeps open in memory, 100 to 500 000. | 50 000 |
| `IMCP2_SHARED_POLL_MS` | The poll interval in ms, 100 to 30 000. | 1000 |

Every setting is checked, and both files are read, before the server binds: a bad one
exits with status 1 and an `Error:` line naming the variable (never quoting a key). An
unreachable canister does not stop the start; the process runs, not ready, until the
canister answers. On shutdown, after the drain, pending activity reports get at most 5 s.

`imcp2 shared-config-check` runs exactly those checks on the same environment, then
stops, with no network call: it prints the canister id, this process's principal (the
one the allow-list must hold) and the keyring's kids and fingerprints, or exits 1 with
the `Error:` line a start would print. With sharing off it says so and exits 0. Run it
after changing the configuration or either file, before restarting onto them; the
native deploy (`deploy/native`) runs the new binary's check on the host before it
installs that binary or restarts anything.

**What a deployment needs** (the runbook has every step):

1. the session canister, installed from a release's `imcp2-session-canister.wasm.gz`,
   with every process's principal on its allow-list;
2. one identity (PEM) per process;
3. one keyring for the whole deployment, and its key checks published in the canister.
   `imcp2 shared-key-check` prints them from the keyring alone, with no network call, one
   line per kid that is the Candid argument as is:

   ```bash
   IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys imcp2 shared-key-check
   # (record { kid = 1 : nat8; check = blob "\ea\f4\8e…" }) /* fingerprint eaf48e9dd7cc754f */
   icp canister call <canister-id> admin_set_key_check '<that line>' -n ic
   ```

   Prefer the deploy workflow's admin mode, which journals the call; record a call made by
   hand in the admin journal too, so a snapshot load can replay it (runbook 2.3, 4.3).
4. the same advertised OAuth issuer and the same II canister on every process that serves
   one MCP route: together they make the server's namespace (`McpServer::attach_shared`),
   and processes that differ in either are ready, yet refuse each other's cookies, codes and
   tokens.

**Probes:**

- **`GET /ready/shared`** answers `200 ready` once this process can serve shared
  sessions (its first sync done, a verified key to seal under, its identity allowed),
  `503 not ready` otherwise, and `404` with sharing off. Use it **only** to choose
  upstreams for the MCP routes (for example Caddy's `health_uri /ready/shared`), never
  as a liveness check or a gateway's global health: a process stays ready through a
  canister outage on purpose, serving every session it holds, so a canister problem
  never drains every process at once. The one exception is a snapshot load older than
  a key rotation: no process then has a verified key to seal under until the key
  checks are published again (runbook, 8.10).
- **`/version`** gains a `shared` block: the canister, this process's principal, `up`,
  `ready`, `synced`, `identity_refused`, the state of each key (`kids`), the feed
  position and the time since the canister last answered. With sharing off the key is
  absent.
- **`/metrics`** gains the `imcp2_shared_*` series: reachability (`imcp2_shared_up`),
  readiness, every canister call, key states, 503s by endpoint and reason, and the
  canister's own counts (aggregate those with `max()`).

**In a library,** build each server with `McpServer::with_shared_sessions` on one
`SharedSessions` per process (`McpConfig` and `McpServer::new` are unchanged):

```rust
use imcp2::{Agent, McpServer, SealingKeys, SharedSessions, SharedSessionsConfig, IC_URL};

// This process's own identity, on the canister's allow-list, in an agent of its own
// (not McpConfig::agent). Keep query signature verification on (the default).
let node_agent = Agent::builder().with_url(IC_URL).with_boxed_identity(node_identity).build()?;
let mut cfg = SharedSessionsConfig::new(
    node_agent,
    canister_id,                                // the session canister
    SealingKeys::from_file("/etc/imcp2/keys")?, // the same keyring on every process
);
cfg.mirror_cap = 500_000;                       // optional: every field has a default
let shared = SharedSessions::new(cfg);          // no network call, no task yet
shared.register_metrics(&registry)?;            // once per process

let server = McpServer::with_shared_sessions(config, &shared)?; // not McpServer::new
server.spawn_session_reaper();                  // also starts the engine's sync loop, once
// ... nest and merge the routers, and stop, exactly as for McpServer::new: on the
// shutdown signal, server.deploys().stop() before the drain. Then, after draining:
let (_all_ended, _) = tokio::join!(
    server.deploys().stopped(),                       // the bounded wait for deploys
    tokio::time::timeout(flush_limit, shared.flush()), // pending activity reports
);
server.shutdown();
```

Bound the flush (the bundled binary gives it 5 s) and run it beside the deploys' wait,
not after it: a canister that does not answer must not hold the stop past what the
service manager allows, and one wait after the other might not fit.

- **One engine, many servers.** A `sibling` of a sharing server (beta II beside
  production, say) shares through the same `SharedSessions`; each server is its own
  namespace, so nothing crosses instances.
- **`SharedSessionsConfig`** (`#[non_exhaustive]`, so set fields after `new`):
  `poll_interval` 1 s, `replicated_debounce` 30 s, `replicated_interval` 300 s,
  `touch_flush_interval` 60 s, `status_interval` 900 s, `call_timeout` 10 s,
  `token_call_deadline` 8 s, `mirror_cap` 500 000, `adopted_cap` 50 000.
- **`SharedSessions::ready()`** is for choosing MCP upstreams only, as `/ready/shared`
  above; `SharedSessions::status()` (or `McpServer::shared_status()`) is the `/version`
  block, and holds nothing secret.
- **Dropping the `McpServer` handle** once its routers are built is safe, as with
  `McpServer::new`: the routers and the reaper keep the server attached until
  `shutdown()`.

Further reading: the design record,
[`docs/scoping-shared-sessions.md`](docs/scoping-shared-sessions.md) (formats, the
canister, the sync rules, the security analysis), and the operations runbook,
[`docs/shared-sessions-operations.md`](docs/shared-sessions-operations.md) (creating the
canister, keys and rotation, enabling and rolling back, incidents, monitoring). The
staging host's wiring is in [`deploy/native/README.md`](deploy/native/README.md).

### Deploys across several processes

Shared sessions let any process serve any request, but a hosted deploy is three requests
that need state one process holds: the ticket `icp_deploy_upload` mints, the bundle the
`PUT` brings, and the deploy `icp_deploy` runs. A **deploy fleet** routes them, so a
deploy works whichever process the load balancer picks for each:

- **Each session has a home,** the process with the highest rendezvous score for its id
  among those up. The mint goes there; tickets and upload ids name the process that
  holds them (`<name>.<hex>`), and the `PUT` and the deploy go where their id says, so
  they reach the state even if the home moved in between. A cancellation not found
  where it lands goes to every process.
- **Each upload has copies.** The home streams the archive, as it arrives, to the next
  processes in the session's ranking (two more by default), and the upload id names the
  processes holding it. If the home is down, restarted or stopping, the deploy runs from
  a copy, with no new upload. That covers a deploy a restart cut short too: the stopping
  process hands it back once it has ended, and a retry with the same `bundle_upload` and
  the returned `canister_ids` runs from a copy. A copy is deployed only once every
  holder above it has handed the upload back, restarted, or been unreachable for 60 s,
  long enough for a home cut off from the network to have stopped a deploy it was
  running. Copies are best effort: a process down, full or slow gets none, and an
  upload is never refused for want of them.
- **The hops travel over a peer channel:** mutual TLS 1.3 between the processes, each
  end authenticated by a raw public key derived from the deployment keyring (RFC 7250),
  over HTTP/2 with keep-alive pings, on a listener of its own. There is nothing more to
  provision: a key retired in the canister is refused on the channel too. The process a
  hop reaches still checks the bearer token or the ticket itself.

The bundled binary turns it on, with sharing on, with these variables (`imcp2 --help`):

| Variable | Meaning | Default |
|---|---|---|
| `IMCP2_DEPLOY_PEERS` | Every process's peer listener, `name=https://host:port,…`, this one included. Names are `[a-z0-9-]{1,32}` and the same on every process. | unset: no fleet |
| `IMCP2_DEPLOY_SELF` | This process's name in that list. | with the peers |
| `IMCP2_DEPLOY_PEER_LISTEN` | The address the peer listener binds, such as `0.0.0.0:8443`. | with the peers |
| `IMCP2_DEPLOY_UPLOAD_COPIES` | How many processes hold each upload, the home included; 1 keeps no copies. | 3 |
| `IMCP2_DEPLOY_SHARED_RECORDS` | Share each deploy's record, and a lease per session, through the session canister, and keep uploads across a restart (below). With a fleet or without; on every process or on none. | off |

The first three are set together. `imcp2 shared-config-check` checks them with the rest and
prints the fleet and this process's peer-key fingerprint under each kid, the one the
other processes see. Copies take room: each process holds copies of the others' uploads,
so size `MCP_DEPLOY_MAX_STORED_BYTES` for about `IMCP2_DEPLOY_UPLOAD_COPIES` times what
one process holds alone. `/metrics` gains `imcp2_deploy_forwarded_total`,
`imcp2_deploy_peer_failures_total`, `imcp2_deploy_peers_up`, `imcp2_deploy_upload_copies`,
`imcp2_deploy_replica_total` and `imcp2_deploy_failover_total`. The design, with its
failure cases, is [`docs/scoping-shared-deploys.md`](docs/scoping-shared-deploys.md).

**Deploy records in the session canister.** A fleet tells only the holders of an upload's
copies what became of its deploys, and settles by messages and a fence whether a second
process may begin one. With `IMCP2_DEPLOY_SHARED_RECORDS` on, the processes also share their
deploys through the session canister, with a fleet or without one:

- **Any process answers for any deploy.** Each deploy's record (its mapping, the end of its
  log, its result) is stored there at each canister created and at its end, sealed under
  the keyring as a session is, and kept for a day. The same call made again is answered
  from it by whichever process the call reaches, also while the one that ran the deploy
  is down.
- **A deploy begins once, and a session has one at a time.** Before a deploy creates
  anything, its process claims it in the canister together with the session's lease, in
  one update that consensus orders. A second process asked for the same deploy is given
  the first one's record, and another deploy of the session is refused while the lease
  stands. The lease stands 120 s and is renewed every 30 s; a process that cannot renew it
  for 75 s stops its own deploy before it lapses.
- **A process that goes down mid-deploy is answered for.** Once its record has not been
  written for two minutes, the others answer `interrupted`, with the canisters it had
  reported, and say that it may have created more. Back up, it publishes what the deploy
  came to.
- **Uploads outlive a restart.** A process keeps its bundles on disk, each with a small
  record beside it, and holds them again at its next start for what is left of their five
  minutes. After a restart or an update, `icp_deploy` with the same `bundle_upload` and the
  `canister_ids` the interrupted deploy returned runs with no new upload, on one process
  as in a fleet.

The price: every deploy waits on one canister update before it begins (about 2 s), and
none begins while the canister cannot be reached. Bundles never go to the canister. Turn
it on once the canister has the deploy-record methods and every process runs a release
that knows the setting (runbook, 6.6). `/metrics` gains `imcp2_deploy_claims_total` and
`imcp2_deploy_lease_lost_total`, and the canister's `imcp2_shared_canister_deploy_records`
and `imcp2_shared_canister_deploy_bytes`. The design is §7.10 of the same document.

**In a library,** set `keep_uploads` in `McpConfig::deploy`, and once the server is built,
before it serves, call `server.deploys().share_through(&shared, node)` with this
process's name among the others: its name in the fleet, or
`shared.status().node_principal` without one.

## Domain identities (on demand)

There is no per-app browser sign-in. Instead the model is:

- **One registered session key per connection.** When you connect, the backend
  generates a per-connection Ed25519 **session key** and II's frontend registers
  it as a time-boxed grant bound to your anchor. The backend signs II's `mcp_*`
  calls directly with that key (its principal `self_authenticating(session_pubkey)`
  is what the grant is bound to). Reconnect when the grant expires or is revoked.
- **App delegations minted on demand.** When `canister_query` / `canister_update_call` (or `get_app_principal`)
  is invoked with a `derivation_origin` (resolved once via `open_app`), the backend mints a **short-lived
  per-app account delegation on demand**: signing *as the session key*, it calls
  Internet Identity's account-derivation methods directly — no browser round-trip
  — with the app's target origin and a fresh **per-app key** as `session_key`.
  The returned delegation is issued to that per-app key, so the backend signs the
  canister call with `ic-agent`'s `DelegatedIdentity` over `[user_key → per-app key]`.

The on-demand derivation calls these II canister methods (per
[dfinity/internet-identity#4086](https://github.com/dfinity/internet-identity/pull/4086)):

```candid
mcp_prepare_delegation :
  (target_origin: text, account_number: opt nat64, session_key: blob, max_ttl: opt nat64)
    -> (variant {
         Ok: record { user_key: blob; account_number: opt nat64; expiration: nat64 };
         Err: AccountDelegationError });
mcp_get_delegation :
  (target_origin: text, account_number: opt nat64, session_key: blob, expiration: nat64)
    -> (variant { Ok: SignedDelegation; Err: AccountDelegationError }) query;
```

- `session_key` is the DER pubkey of a **fresh per-app key**, distinct from the
  connection's session key; the minted delegation is issued to it.
- `target_origin` is the app's **bare** `https://<host>` origin. II derives the
  principal from an anchored regex on that bare origin, so the server first strips
  any path, query, fragment, trailing slash, or redundant `:443` (a stray one
  would derive a *different* principal), then applies the gateway remap:
  `*.icp0.io` / `*.icp.net` → `*.ic0.app`. `target_origin` replicates only II's
  *domain-based* derivation: a raw `derivation_origin` is canonicalized and used
  verbatim, with no recovery of a custom derivation origin from it. When an
  `app_url` is passed instead, the server resolves the derivation origin by
  precedence **declared** (`/.well-known/ii-derivation-origin`, else the legacy
  `/.well-known/ic-app.json` `derivation_origin`) >
  built-in **known-app** registry > application origin, so a custom origin an app
  declares (or that ships in the registry, e.g. `oisy.com`) **is** honoured, and
  the app's `/.well-known/ii-alternative-origins` list is fetched and surfaced by
  `open_app` (see the caveat under [Tools](#tools)). The one genuine limitation:
  there is no reverse lookup from an app URL to a custom origin the app has not
  declared.
- `account_number` names which of the anchor's accounts at `target_origin` to act
  as; `null` selects the (mutable) default account there. `prepare` resolves it
  and returns the concrete account in its reply, which is threaded back into
  `get` so both calls sign for the same account. The server passes `null` for the
  default account, or a specific number when an `account` name was given — resolved
  from `mcp_get_accounts` (see [Listing accounts](#listing-accounts) below).
- `max_ttl` is in **nanoseconds**; the server passes `null`, so II applies its
  own cap: an MCP delegation lives at most **5 minutes**
  (`MCP_MAX_EXPIRATION_PERIOD_NS` in II's `mcp.rs`), and never past the grant.
- These methods live on the **same II instance** as the connect-time login:
  `II_URL` (default `https://beta.id.ai`) is the browser login origin and
  `II_CANISTER_ID` (default `fgte5-ciaaa-aaaad-aaatq-cai`, that instance's
  canister) is the canister these calls target, over `https://icp-api.io`.
- Derived delegations are cached per `(session, derivation_origin, account_number)` and
  reused until they near expiry, then re-derived. With the 5-minute cap and the
  server's 30 s re-derive margin, a cached delegation serves for at most about
  4.5 minutes, so an app in continuous use re-derives every few minutes — one
  `mcp_prepare_delegation` update plus a `mcp_get_delegation` query each time.
- That query is answered by a single replica, which may not yet have caught up
  with the `prepare` update; II then answers `NoSuchDelegation` even though the
  delegation exists. The server re-sends the same `get` (same per-app key, same
  prepared account and expiration) after 1, 2 and 3 seconds — as II's own
  frontend does — and only reports the failure if the delegation still has not
  appeared. `Unauthorized` is never retried: it means the grant is gone.

### Listing accounts

A user can hold several accounts at one app: a default account everyone gets
automatically (the anchor's current, user-controllable default at that origin),
plus any **named** accounts they created there. Each account is a **distinct
per-origin principal** — the app never sees a global, cross-app identity.
`list_app_accounts(derivation_origin)` returns them by calling II's

```candid
mcp_get_accounts : (target_origin: text)
  -> (variant { Ok: vec AccountInfo; Err: AccountDelegationError }) query;
type AccountInfo = record {
  account_number: opt nat64; origin: text; last_used: opt nat64; name: opt text;
};
```

signed as the session key. Like the delegation methods, II **recovers the anchor
from the caller** (the registered session-key principal), so no anchor number is
needed. To act as a non-default account, pass its `name` to
`canister_query`/`canister_update_call`/`get_app_principal` as `account`; the server resolves the name to its
`account_number` via `mcp_get_accounts` and threads that into the on-demand
delegation. Omitting `account` uses the default account.

> **Status:** the connect handshake and the `mcp_register_v2` / `mcp_get_accounts` /
> `mcp_prepare_delegation` / `mcp_get_delegation` canister methods are the
> session-key registration model from
> [dfinity/internet-identity#4086](https://github.com/dfinity/internet-identity/pull/4086)
> (the server is built against that candid contract). #4086 renames the on-demand
> delegation methods from the earlier `mcp_prepare_account_delegation` /
> `mcp_get_account_delegation` and removes `mcp_set_access` / `mcp_access_enabled`.
> Passing `account_number = null` resolves to the anchor's current
> (user-controllable) default account at the origin — which may be a named account
> the user set as their default there, not necessarily the anchor's base account.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Copyright © DFINITY Stiftung.

## Contribution mode

This repository is **public but closed to external code contributions**: pull
requests from outside the DFINITY organization are not merged (and may be closed
automatically). **Bug reports and suggestions are welcome** — please open an
[issue](../../issues).

If this repository is later opened to external contributions, contributors will
be required to sign the [DFINITY CLA](https://github.com/dfinity/cla/), and this
section will be updated accordingly.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build and test the project, and
[SECURITY.md](SECURITY.md) for reporting security vulnerabilities. Participation
is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
