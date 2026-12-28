---
name: deploy-with-mcp
description: "Deploy an icp project to the Internet Computer through this MCP server's icp_deploy tool instead of running icp deploy yourself. Covers the three steps an agent performs: bundle the project with icp project bundle, call icp_deploy with the bundle and the environment's canister ids file (calling it again with the same arguments while it answers in_progress, or after a call that timed out), and write the canister ids the tool returns back to that file. Covers what a project needs before bundling so that its deployed canisters can be read and called through this server afterwards: a /.well-known/ic-architecture manifest generated at build time, and a small site canister to serve it for a backend-only project. Covers deploying to the public Internet Computer and to a Cloud Engine, which is the same tool with the engine's subnet passed as subnet. Use when the user asks you to deploy, ship, publish, upgrade or redeploy an icp project, asks what icp_deploy needs, or asks how to deploy to their Cloud Engine. Do NOT use for projects targeting a local network (run icp deploy there) or for building the project (see the icp-cli skill)."
license: Apache-2.0
metadata:
  title: Deploy with this MCP server
  category: Infrastructure
---

# Deploy with this MCP server

## What This Is

This server has one tool that deploys: `icp_deploy`. It takes a
project bundle, an environment name and the environment's canister-id
mapping, runs every phase of `icp deploy` on the server's side (create,
wire ids, apply settings, install or upgrade, sync), and returns the status
and the resulting mapping. The project itself stays on your side: you build
it, bundle it, and keep its canister ids.

The deploy runs on the server, not inside your call. A call answers within
about half a minute: with the final result if the deploy has ended by then,
and otherwise with status `in_progress`. **The same call made again follows
the deploy already running, or returns its result again**, for as long as
the server knows of that deploy (a day); it does not begin a second one.
That is how a deploy longer than one call is followed to its end, and what
to do after any call that timed out or was cut off. It is the safest thing
to do, not a guarantee: see "A server that lost track of a deploy" under the
pitfalls for the one case where the same call can run a deploy again, and
how to tell.

A deploy is three steps, in order:

1. Bundle the project with the icp CLI.
2. Call `icp_deploy` with the bundle, the environment, and the
   environment's current canister-id mapping, and call it again with exactly
   the same arguments for as long as it answers `in_progress`. On a server
   that runs elsewhere than the project (one that lists `icp_deploy_upload`)
   the bundle is uploaded first, once, on a ticket that tool returns.
3. Write the mapping the final answer returns back into the project.

Skipping step 3 is the mistake that costs the most: the next deploy would
not know the canisters already exist and would create a second set.

Deploying does not by itself make the canisters reachable through this
server. Its canister tools reach only canisters an app declares in a
`/.well-known/ic-architecture` manifest, so a project that should be read or
called through this server afterwards publishes one. See "Before you bundle:
make the app reachable here" below.

## Prerequisites

- The icp CLI (0.3.0 or later) on the machine that builds the project.
  Installation and project configuration are in the `icp-cli` skill.
- A signed-in session with the "Actions & questions" access level. If a
  tool answers that it needs an authenticated session, or that the session
  is over, how to sign in depends on the server. One that lists an
  `authenticate` tool (the local server) signs in through it: call it, have
  the user open the returned id.ai link, then retry; check with
  `auth_status`. One that does not (a hosted server) is signed in to by the
  MCP client as it connects: ask the user to reconnect the server in their
  client, then retry.
- Cycles, when deploying to the public Internet Computer. Each new canister
  is created from the user's cycles balance, 2T
  cycles unless `cycles` says otherwise. Before a deploy that will create canisters, tell the
  user how many and confirm; creation is not undone by a later failure. The
  balance spent is the deploy account's (the user's Internet Identity account
  at `https://cli.id.ai`). A deploy to a **Cloud Engine** spends nothing and
  needs no balance — see "Deploying to a Cloud Engine" below — but it needs
  `subnet` on the FIRST deploy, when there is no mapping to take a subnet
  from: omit it then and the app is created on the public IC at the user's
  expense. Once the app's canisters are in the mapping they carry the engine
  forward, so a later deploy that omits `subnet` stays on the engine.
- An environment on the `ic` network (mainnet), which every manifest has.
  The tool deploys to the Internet Computer only: an environment on any other
  network — the default `local`, a testnet — is refused. Deploy those with
  `icp deploy` in the project directory instead.

## Before you bundle: make the app reachable here

`icp_deploy` deploys any project. But this server's tools that reach a
canister (`get_canister_candid`, `get_canister_api_doc`,
`get_canister_oql_schema`, `canister_query`, `canister_update_call`) work
only on canisters that an app declares in its
`/.well-known/ic-architecture` manifest. That manifest is how an app's
operators agree to have agents read and call its canisters. **A project
deployed without that manifest deploys fine, but neither you nor the user
can read or call its canisters through this server afterwards**, unless
some other app the user runs declares them. Every call is refused because
no app declares the canister. Holding the canister ids, or controlling the
canisters, does not change that.

So before bundling, find out whether the user, or you on their behalf, will
want to read or call the deployed canisters through this server. That
covers checking it works, reading its state, or operating it. If so, the
project should follow `skill://service-discoverability`:

- **Composition (required):** serve `/.well-known/ic-architecture` from the
  app's frontend, listing every canister with its **real** id on the network
  you deploy to. Never commit hard-coded ids. Any app origin can declare
  them: the gate checks the origin named as `app_url`, not the bundle the
  canisters came in. So the manifest can also live on a site the user
  already runs elsewhere.
- **Interface:** keep `candid:service` metadata in each backend wasm. The
  Motoko and Rust recipes embed it by default. Without it no update call
  is made, because this server reads the interface before encoding one.
- **Behavior (recommended):** a `getApiDoc` (or `get_api_doc`) query that
  returns a markdown guide to the canister, which `get_canister_api_doc`
  reads.

If the project already publishes a manifest, check that it is generated in
a way that survives bundling (next section). If the user only wants the app
deployed and will never use it through this server, skip all of this. In
that case, tell them after the deploy that the canisters are not reachable
here (see "Read the answer").

Adding the manifest changes the user's project, and for a backend-only
project it adds a canister. Say what you will add before you add it.

### The ICP MCP App Operator Terms

**Publishing the manifest accepts the [ICP MCP App Operator
Terms](https://internetcomputer.org/icp-mcp/app-operator-terms/)** for the
app. No signature or form is involved: the published file is the
acceptance, and removing it ends participation. Before adding a manifest,
or listing the canisters on a site the user already runs, decide which of
two cases applies.

**The app is clearly within the terms.** Tell the user before the deploy
that publishes the manifest, then pause and wait for their reply so they
have a chance to opt out first.
For example:

> This deploy will publish `/.well-known/ic-architecture`, which accepts
> the ICP MCP App Operator Terms (link) for your app, so that agents
> (including me) can read and call it through this connector. Say so if
> you'd rather not, and I'll deploy without it.

"Clearly within" means every condition the terms set holds, as far as you
can tell from the project and from what the user has said. Judge by these
conditions alone, and add no others of your own:

- **Operator (§1):** the user operates the app, or is authorized to act for
  its operator. Only the operator can accept.
- **Canisters (§5):** every canister the manifest lists is operated by them
  or under their authority.
- **Published interface (§6):** the Candid interface and `getApiDoc`
  describe the methods accurately. They do not present a state-changing
  method as read-only or harmless, or hide a fee or transfer a method
  performs. Nothing in them tries to steer an agent beyond using the API.
- **Privacy policy (§8):** an accurate privacy policy is available to the
  app's users.
- **Participation rules (§9):** the app does not impersonate a person,
  organization or other app, or misrepresent its operator. It is not
  designed to deceive or defraud users or to facilitate unlawful activity,
  and it does not interfere with the connector, with other apps, or with
  how users authorize and revoke access. It does not use participation to
  probe the connector for vulnerabilities outside the bug bounty's rules,
  or to collect data about users beyond what their own requests carry.

**Otherwise, ask, and default to no.** Summarize the specific concern and
let the user choose. For example:

> I couldn't find a privacy policy for your app, and the ICP MCP App
> Operator Terms (link) require the operator to keep one available to its
> users, so accepting them may not be compliant.
> Do you still want to accept the terms (y), or should we
> deploy this app without accepting them (N)? Without them, agents,
> including me, won't be able to talk to this app directly through the
> Internet Computer MCP.

Name the condition in question and what you saw: a canister the user does
not operate, an app built for someone else who operates it, no privacy
policy, an API doc that hides a transfer, or another of the conditions
above. If the user answers no, or does not answer, deploy without the
manifest. Then say in the result that the canisters are not reachable here.

When the concern is authority (the user may not operate the app, or one of
the listed canisters), a plain "yes" to the terms is not enough. Only the
operator can accept them. Ask the user to confirm that the operator
authorizes publishing the manifest for the app and for every canister it
lists. Without that confirmation, deploy without the manifest, or leave
the canisters they cannot vouch for out of it.

Either way, mention that registering is optional. The terms describe it,
by email to `mcp@dfinity.org`, so that DFINITY can reach the operator.
Registration is the operator's step, not yours.

### Generate the manifest at build time, not in `presync`

`skill://service-discoverability` writes the manifest in the
`@dfinity/static-site` recipe's `presync` hook. **That project cannot be
bundled.** The recipe turns `presync` into a `script` sync step, and
`icp project bundle` refuses any canister with a script sync step (see Step
1). Use the recipe's `build` commands instead. They run on your machine when
`icp project bundle` builds, with the canister's directory as the working
directory. They read the ids from the environment's ids file, the one Step
3 writes. The script below finds that file through `ICP_CLI_ENVIRONMENT`.
The icp CLI sets that variable in build commands from v1.4.0, so older
versions need an upgrade for this pattern. `icp project bundle` builds for
the environment named by `-e` (default `ic`, not the CLI's usual `local`).
Bundle with `-e <environment>`, matching the environment you pass to
`icp_deploy`. Otherwise the script reads another environment's ids:

```yaml
# frontend/canister.yaml
name: frontend
recipe:
  type: "@dfinity/static-site@<version>"   # a release whose sync plugin the server runs
  configuration:
    build:
      - npm ci
      - npm run build
      - sh ic-architecture/generate.sh
    dir: dist
```

```sh
# frontend/ic-architecture/generate.sh: run from frontend/, the canister's directory
set -eu
env="${ICP_CLI_ENVIRONMENT:?the icp CLI did not set it: v1.4.0 or later is needed}"
ids="../.icp/data/mappings/${env}.ids.json"
mkdir -p dist/.well-known
# Drop a manifest left from an earlier build, which may list another
# environment's canisters.
rm -f dist/.well-known/ic-architecture
if [ ! -f "$ids" ]; then
  echo "no $ids yet (first deploy): no ic-architecture manifest in this bundle" >&2
  exit 0
fi
jq '{version: "1.0.0", canisters: ([
  {id: .frontend, name: "frontend", role: "the frontend"},
  {id: .backend, name: "backend", role: "the backend",
   description: "call getApiDoc() first"}
] | map(select(.id != null)))}' "$ids" > dist/.well-known/ic-architecture
```

Adjust the canister names to the project's, and the `../` to where the
canister's directory sits relative to the project root. Any script that
writes the same JSON works; `jq` is not required. Add the `_headers` rule
from `skill://service-discoverability` so the manifest is served as
`application/json`. The `.well-known/` directory in `dir` is uploaded by the
static-site sync plugin like any other asset.

The ids exist only after the canisters do, so **a first deploy takes two
passes**:

1. Bundle with `-e <environment>` and deploy as usual. The bundle carries
   no manifest yet, because the ids file does not exist. Do Step 3.
2. Bundle again with the same `-e` (the build now reads the ids file Step 3
   wrote) and deploy
   again with the updated mapping. Nothing is created this time: the
   canisters are upgraded and the frontend's assets, manifest included, are
   synced.

Every later deploy has the ids file from the start and needs one pass. A
deploy that adds a canister needs the second pass again, to list it.

### A backend-only project

The manifest is served by a frontend, and a project with only backend
canisters has none. If the user already runs a site that belongs with these
canisters, its manifest can list them. Check with `open_app` on that site
before adding a canister. Otherwise add one: a small `@dfinity/static-site` canister (for
example `www`) whose `dir` holds just `.well-known/ic-architecture`, a
`_headers` file and, optionally, an `index.html` that says what the app is.
Generate the manifest in its `build` commands as above. List the backend
canisters in it, and the site canister too if you like. This is one more
canister to create, at the usual cost on the public Internet Computer and
free on a Cloud Engine, so include it when you tell the user what the
deploy will create. There is no route without a website: this server
reads the manifest only from a website origin, never from a canister's
metadata or from the deploy.

### Reaching the canisters after the deploy

The app is the URL its users visit: a custom domain if it has one,
otherwise the site canister's URL, for example
`https://<frontend-id>.icp0.io`. Call `open_app` with it. A canister URL in
place of a custom domain can resolve to another derivation origin, and so
to another principal for the user. Its answer gives the `app_url` and
`derivation_origin` to pass to the canister tools, and marks the canisters
the manifest declares as `[declared]`. If none are marked, the manifest is
missing or wrong. Fetch `/.well-known/ic-architecture` from that URL and
check that it is JSON listing the ids in the mapping, not the SPA's HTML.

Calls through this server act as one of two principals. One is the
anonymous principal. The other is the user's principal at **the app's**
derivation origin, which is not the principal that deployed the app.
`icp_deploy` signs as the user at `https://cli.id.ai`, or at the Open Cloud
console for a Cloud Engine, and that principal is the canisters' controller.
The canister tools cannot sign as it. A `derivation_origin` of
`https://cli.id.ai` names an origin that declares no canisters, and paired
with the app's `app_url` it is refused as another app's identity. So a
method that only a controller may call cannot be called through this
server. If the user should operate the app here, the canister must
authorize their app principal, for example on an admin list. Get that
principal with `get_app_principal` at the app's derivation origin.

## Step 1: Bundle the project

From the project root (the directory holding `icp.yaml`):

```bash
icp project bundle --output /absolute/path/to/myapp.tar.gz
```

This builds every canister, then writes a gzipped tar archive holding the
built wasms, the plugins the sync steps need, and a rewritten `icp.yaml`
whose build steps reference the bundled wasms, pinned by sha256. The bundle
is self-contained: the server needs no toolchain to deploy it.

Rules that matter here:

- Use an absolute output path outside any directory a canister syncs (a
  frontend's `dist/`, for example), or the archive would include itself.
- Only `plugin` sync steps can be replayed from a bundle. A canister with a
  `script` sync step cannot be bundled; the CLI says so. The static-site
  recipe's `presync` is one, so generate a discoverability manifest in
  `build` instead (see "Before you bundle" above).
- A server that deploys for others runs only the sync plugins it knows: the
  released plugins that upload a frontend's assets, each known by the hash
  of its module. A bundle whose canister is synced by any other plugin — a
  build of your own, a release the server has not been told of — is refused
  on the upload (`422`) or by the deploy, and the refusal lists the hashes
  the server runs. That is not something to retry or work around: tell the
  user, who can switch the project to a listed plugin release and bundle
  again, or deploy with a server of their own (`imcp2-local`, or `icp
  deploy`), which runs whatever the project brings.
- The bundle is built for the environments the manifest declares. Pick the
  one you will deploy in step 2 now, and build with the matching settings.

If the build fails, fix the project and rebuild. Nothing has been sent yet.

## Step 2: Request the deployment

### Read the environment's canister ids file

The project keeps one file per environment, the record of which canisters
on the network are this app's:

```
.icp/data/mappings/<environment>.ids.json
```

Read it if it exists and pass its content on unchanged; there is nothing in
it to interpret or edit. If it does not exist, this is the first deploy of
that environment and every canister will be created.

### Upload the bundle, on a server that cannot read your files

A server takes the bundle one way, and `icp_deploy` lists the one
argument for it: `bundle_path` on a server running on the project's machine,
`bundle_upload` on one that is not. A server that lists `icp_deploy_upload`
is of the second kind: it cannot open a path of yours, and a tool call cannot
carry the archive itself. Upload it first:

1. Call `icp_deploy_upload`. It returns a one-time ticket, good for a few
   minutes, and the exact `curl` command to run.
2. Run that command with the archive's path in place of `<bundle.tar.gz>`.
   It `PUT`s the archive to the server and prints a JSON answer whose
   `upload_id` names the upload, held for five minutes: deploy it next. A
   refused upload exits non-zero and prints the server's reason instead
   (the limit it passed, why it is not a bundle, the plugin hash a server
   does not run): read it before trying again. The command needs curl 7.76
   or later for `--fail-with-body`; with an older one, drop the flag and
   read the outcome off the printed answer. One
   upload at a time: a new one replaces the one before it, so upload again
   only to replace. A server that answers that it is full is holding other
   users' bundles: ask for a new ticket and try again in a few minutes.

   The server extracts the archive as it arrives, and stops the upload if
   the archive, or what it extracts to, passes the limit the ticket's answer
   names (`max_bytes`, `max_extracted_bytes`). It answers `413` and says
   which, but `curl` is still sending and often reports only a failed
   transfer: `Broken pipe`, `Connection reset`, exit code 55 or 56. If
   `curl` printed the server's answer, go by that. If it printed only the
   failed transfer, take the bundle for too large before taking the network
   for faulty: check the archive's size, and what it extracts to
   (`tar -tzvf <bundle.tar.gz>`), against the two limits. Only a bundle
   within both was cut off for another reason (a ticket already spent, a
   server that is full or restarting, the network): ask for a new ticket
   and upload once more. What a bundle
   extracts to is counted as the space it occupies, so thousands of small
   files weigh more than their bytes: each takes at least 5 KiB. An answer
   of `422` means the server read the file and it is not a bundle; rebuild
   it with `icp project bundle`. A new ticket is needed after any of these.
3. Pass that id to `icp_deploy` as `bundle_upload`, in place of
   `bundle_path`.

A ticket is spent by one upload, successful or not. An upload is used up by
a deploy that succeeds, and by a call refused before its deploy ran (the
refusal says so). A deploy that ran and ended `failed` or `interrupted`
leaves the upload where it is, for five more minutes: deploy again with the
same `bundle_upload`, without uploading again. One upload is deployed five
times at the most, and the answer of the fifth says the bundle is gone. If a
ticket or an upload lapses, ask for a new ticket and upload again. Each
kind of server refuses the other's argument: one that lists
`icp_deploy_upload` refuses `bundle_path`, one that does not refuses
`bundle_upload`.

### Call the tool

Pass the bundle, the environment name, and the file's content as
`canister_ids`:

```json
{
  "bundle_path": "/absolute/path/to/myapp.tar.gz",
  "environment": "ic",
  "canister_ids": { "backend": "rrkah-fqaaa-aaaaa-aaaaq-cai" }
}
```

- `bundle_path` must be absolute. On a server that cannot read your
  filesystem, pass `bundle_upload` from the upload above in its place.
- `environment` is the name as the manifest declares it, `ic` for a default
  project.
- `canister_ids` is the file's content. Omit it, or send `{}`, on a first
  deploy. Every canister named in it is upgraded in place; every canister the
  bundle names that is missing from it is created.

Canisters named in `canister_ids` are upgraded with the Candid compatibility
check; an incompatible interface change fails the deploy before any code is
replaced. Pass `skip_candid_check: true` only when the user has accepted the
break. `mode` (default `auto`; `install`, `reinstall`, `upgrade`),
`cycles`, `subnet` and `no_create` mirror the flags of `icp deploy`.
`subnet` is also how a deploy reaches a Cloud Engine rather than the public
Internet Computer, which the next section covers; on a project that targets
one, it is not optional.

`attempt` (1 to 5, default 1) tells a deploy asked for again from the one
before it, when nothing else in the call changes. Leave it out on a first
call. See "Deploy again after a failure" below.

### Follow it to the end

Creating canisters, installing code and syncing a frontend's assets take
from seconds to many minutes, and the deploy runs on the server for as long
as that takes, whatever happens to your call. Each call follows the deploy
for about half a minute and then answers:

- with a final status, if the deploy ended in that time: go on to "Read the
  answer";
- with status `in_progress`, which is not an error: **call `icp_deploy`
  again with exactly the same arguments**, and keep doing so until the
  status is final. The answer lists the canisters created so far and the log
  so far, for telling the user how it is going.

While a call follows the deploy, the tool reports each phase and canister
step the moment it completes, as a progress notification when your call
carries a `progressToken` (most clients attach one), else as a server log
message.

The arguments are what identify the deploy. While it runs:

- do not change `canister_ids`, pass another `attempt`, or upload again:
  each of those asks for a second deploy, which is refused while the first
  runs;
- do not write the `canister_ids` of an `in_progress` answer to the
  project. They are not final.

**A call that timed out, was cancelled, lost its connection, or errored
without an answer did not stop the deploy, and tells you nothing about how
it went.** Make the same call again, before anything else: it follows the
deploy if it is still running, and returns the result if it has ended. Do
not bundle again, upload again or start over, and do not tell the user the
deploy failed. Results are kept for a day.

### Read the answer

The tool returns:

- `status`: `in_progress` (see above), or one of the final statuses
  `deployed`, `failed`, `interrupted` and `nothing_to_deploy`.
- `canister_ids`: the mapping after this run, the ids you passed in plus
  every id created. Step 3 uses this, once the status is final.
- `created`: the canisters created by this run, in order.
- `error`: what failed, when the status is `failed` or `interrupted`.
- `log`: one line per phase and per canister task, with the cause of each
  failure.
- `attempt` and `elapsed_secs`: which attempt this deploy is, and how long
  it has run or ran.
- `next`: what to do next, when there is something to do: how to follow a
  deploy in progress, or how to deploy again after one that did not finish
  and whether the upload is still there.

A final status stays the answer: the same call returns the same result
again, and runs nothing.

A deploy that fails, or is interrupted (the server restarted, or the deploy
passed the time the server gives one), still returns every canister it
created before that, in both `canister_ids` and `created`. Do step 3 on that
answer too, then deploy again.

When you report a `deployed` result, also say whether the user can reach
the canisters through this server:

- If the bundle published **no** `/.well-known/ic-architecture` manifest,
  and no other site of the user's declares these canisters, tell the user
  plainly. The canisters are deployed, but this connector
  cannot read or call them, not even as their controller, until an app
  declares them. Name the fix: the manifest from "Before you bundle", then
  another deploy.
- If this was the first pass of a two-pass first deploy, say that the
  second pass is still to come and why. Then do it.
- If the manifest was published, call `open_app` on the app's URL and check
  that the canisters are marked `[declared]` before you say they are
  reachable.

### Deploy again after a failure

1. Do step 3 with the failed deploy's `canister_ids`.
2. Fix the cause the `error` and the log name.
3. Call `icp_deploy` again with the updated mapping. A changed argument
   makes it a new deploy, which upgrades what exists and creates only what
   is still missing.
4. If no argument would change (the failed deploy created nothing, and what
   was wrong was outside the call, such as the cycles balance), pass
   `attempt` one higher than before. Without it the call is the same call,
   and returns the old failure again.

On a server that takes uploads, deploy again with the same `bundle_upload`
(see the upload section above for how long it lasts). If the project itself
had to change, bundle and upload again: a new bundle starts from
`attempt` 1.

`attempt` stops at 5. A deploy that has failed five times with nothing
changed will not succeed on a sixth: tell the user what keeps failing.

## Step 3: Update the project's mapping file

Write the returned `canister_ids` to the environment's file, unchanged, in
place of what was there (it holds every id you passed in, plus the new
ones):

```
.icp/data/mappings/<environment>.ids.json
```

Create the `.icp/data/mappings/` directory if it does not exist. The file is
the project's only record of which on-chain canisters belong to it; the
`icp-cli` skill lists committing `.icp/data/` to version control as the
rule, and losing the file as the pitfall. Tell the user which canisters were
created and their ids.

## Deploying to a Cloud Engine

A **Cloud Engine** is a slice of Internet Computer capacity the user rents
through [opencloud.org](https://opencloud.org) and owns: a dedicated subnet
of their own nodes. Canisters on it are created by the engine, free, and
held at 0 cycles; execution, storage, messaging and HTTPS outcalls cost the
user nothing beyond the rent. It is reached by the same `icp_deploy` tool as
the public Internet Computer, and the whole difference is one argument.

### Pass the engine's subnet

```json
{
  "bundle_path": "/absolute/path/to/myapp.tar.gz",
  "environment": "ic",
  "subnet": "to2jb-mo7pm-...-5qe",
  "canister_ids": {}
}
```

`subnet` is a **subnet principal**, not the `engine-...` id. Read it from the
engine registry at `opencloud.org` rather than asking the user for it:
`listMyEngines` names the engines the caller owns or is a member of, and
`getEngineViews` takes those `engine_id`s and answers each engine's
`subnet_id`.

Use that pair, not `getEngine`. Engine reads by principal — `getEngine` and
`listVisibleEngines` — serve only the engine's registry owner-and-admin set,
and answer `Unauthorized` to anyone else. A developer enrolled to deploy is a
member of the engine's operator and *not* of that set, so for the identity
that usually does the deploying those calls fail. `getEngineViews` is public
and answers by id.

`cycles` is sent on an engine deploy like any other — the operator takes the
same request the cycles ledger does — but the engine funds the canisters
itself, so raising or lowering it changes nothing the user pays.

### Where the deploy lands, and why omitting `subnet` costs money

The deploy picks the subnet for the canisters it **creates**, in this order:

1. `subnet`, when you pass it.
2. Otherwise the subnet of a canister already in `canister_ids` — the one
   whose **name sorts first**, not the first line of the ids file. The
   mapping is read as a sorted map, so the file's own order is gone before
   the deploy sees it.
3. Otherwise **a subnet the protocol picks at random** from its default
   list, billed to the user's cycles balance.

Three consequences are worth holding on to, because the deploy reports
`deployed` in every case and nothing else warns you:

- **Omitting `subnet` on a first deploy to an engine puts the app on the
  public Internet Computer and charges the user for it.** Rule 2 cannot save
  you: on a first deploy `canister_ids` is empty.
- **Passing `subnet` does not move an app that is already deployed.** The
  subnet governs creation only; a canister named in `canister_ids` is
  upgraded where it already stands. A later `subnet` moves nothing, but it
  is not ignored either: it must parse as a principal, and it must name the
  same place the mapped canisters are on — this engine, or the public
  Internet Computer along with them. One that does neither fails the deploy
  even on a fully mapped call that would never have used it. Pass this
  engine's subnet, or none at all.
- **A public `subnet` is billed like no `subnet` at all.** The deploy
  creates where you named, whatever that is: it asks whether that subnet
  is a Cloud Engine, and when it is a real subnet that is not one it buys
  the canisters from the user's balance. NOT ENOUGH CYCLES catches this
  only if the balance runs short; a funded balance is charged in silence.
  Read the subnet id for *this* engine rather than carrying one over from
  notes or another project.

  Two neighbouring mistakes fail differently, and reading either as a
  billed misroute sends you after the wrong fix. A principal that names
  no subnet at all — a canister id, a typo that still parses — fails the
  deploy outright, because the subnet is looked up before anything is
  created. And **another engine's subnet is still a Cloud Engine**: the
  check is on the subnet's type, not on who owns it, so the deploy
  reaches that engine's operator and is refused for want of enrolment.
  Nothing is bought in either case.

A third case is the nastiest, because it arrives mid-deploy. A deploy that
runs out of cycles partway has already created and paid for some canisters
on the public subnet, and they are in the mapping it returns. Correcting
`subnet` and deploying again from that mapping does **not** move them: the
retry now spans an engine and the public Internet Computer, so it is refused
before it creates anything (see *Enrolment* below for why one identity
cannot do both). The NOT ENOUGH CYCLES error says so when it happens. Do not
retry past it: tell the user which canisters exist and where, and settle
what to do with them first.

If an app was created in the wrong place, say so plainly and let the user
decide. For a throwaway first deploy, deploying again from an empty mapping
is the simple fix. For anything with users or state, it is not: the canister
id is what its users and its controllers refer to, so preserve the id and
the mapping and work out a migration with the user before replacing
anything.

### Enrolment

A deploy to a Cloud Engine signs as the user's Internet Identity account at
the **Open Cloud console**, `https://opencloud.org` — the same principal
they own the engine with, and the same one `icp identity link web --auth
https://opencloud.org` gives the icp CLI. So for the engine's **owner there
is nothing to enrol**: owning it in the console is the enrolment, and the
CLI picks the app up later with no origin override.

(A deployment of this server can be pointed at a staging console instead of
`https://opencloud.org`. Everything here then holds with that origin in its
place, and a deploy's refusals name the console it actually signs at.)

That holds as long as the account that owns the engine is the **unnamed**
account at `https://opencloud.org` — the one you have there unless you set
some other account as your default for that origin in Internet Identity. An
engine deploy is held to the unnamed account and refuses rather than sign as
any other, so if you have set a default there, the deploy stops before
creating anything and tells you to clear it. Two reasons: `icp identity link
web --auth https://opencloud.org` always picks the unnamed account, so
anything created under another one the CLI could never upgrade; and a
default is yours to change, while a canister on an engine answers to its
creator alone, so changing it later would strand the app with no way back.

If you own the engine with a *named* account at that origin, you are not the
owner as far as a deploy is concerned: enrol the unnamed account's principal
as a developer and it deploys from then on. That is the principal
`get_app_principal` reports at the console once no default account is set
there — with one set, it reports that account instead, and enrolling what it
reports would not help, because the deploy refuses before it uses it.

A deploy to mainnet signs at `https://cli.id.ai` instead. Internet Identity
derives one principal per origin, so these are different identities. Which
one a deploy uses follows from where the whole deploy lands, not from
`subnet` alone: the subnet it would create on, and the subnet each canister
already in `canister_ids` sits on. All on one engine's subnet and it signs
as the console identity — so a mapped app on an engine keeps that identity even
when the call passes no `subnet`, which it need not once the app exists.
None on an engine and it signs as the `cli.id.ai` one. Both are stable
across reconnects.

**One bundle, one engine.** An app bundle goes to a single Cloud Engine, or
to the public Internet Computer, and to nothing else. A deploy that would
span both is **refused before anything is created**: no one identity can
upgrade canisters the `cli.id.ai` principal controls and also create on an
engine that knows the console one. So is a deploy spanning *two engines* —
the console principal is the same at every engine, so that one would
otherwise go through unnoticed and leave one app half on each, enrolled
separately and upgradable only a half at a time. Either way, split the app
into one bundle per engine and deploy each on its own.

The rule is about where the app lands, not about what this particular call
does. A `subnet` that contradicts the mapping is refused even when the call
would never have used it — a fully mapped upgrade with the wrong `subnet` is
a mistake worth stopping, and dropping `subnet` is the fix.

| Deploy path | Principal | How to get it |
| --- | --- | --- |
| `icp_deploy` to a Cloud Engine | the console principal | `get_app_principal` with `derivation_origin: "https://opencloud.org"` |
| `icp_deploy` to mainnet | the `cli.id.ai` principal | `get_app_principal` with `derivation_origin: "https://cli.id.ai"` |
| the engine operator's `proxy` | the operator-origin principal | `get_app_principal` at `https://<engine_operator_id>.icp.net` |

Enrolment is still a step for anyone who is **not** the engine's owner: a
developer deploying to someone else's engine is enrolled by that owner, by
their console principal, one time per engine. Get it the right way:

```json
{ "derivation_origin": "https://opencloud.org" }
```

Do not use a session or login principal in its place — `auth_status` on the
local server reports the signed-in session, which is a different principal
at a different origin. Enrolling that one looks like it worked and leaves
deploys unauthorised.

An authorisation failure after a successful enrolment does not mean the
principal rotated — check you enrolled the one for the path you are on. The
operator-origin principal is a third identity again, and operator reads
(`canisterStatus` and the rest) need it enrolled whichever path deployed the
app.

Enrolment can be checked without acting as that identity, if the operator
exposes a read-only query that takes a principal — the console calls this a
role. Read the operator's own Candid or `getApiDoc` for the method and its
argument rather than assuming a name.

Whether an identity may create on the engine is the **operator's** decision,
not the deploy's: on an engine subnet the deploy asks the registry which
operator serves it and relays that operator's refusal unchanged. Upgrading a
canister that already exists is a separate matter and does not go through
the operator at all — it is `install_code` on that canister as the deploy
principal, so that identity needs controller rights on it. At creation the
engine gives a canister exactly one controller: the identity that created
it. That is the isolation — a developer reaches the canisters they deployed
to the engine and no one else's — and it is why the origin a deploy signs at
decides who can upgrade the app afterwards. Neither the operator nor the
engine's owner is a controller of a canister another developer created, so
neither can upgrade it or relay a management call for it through `proxy`.

Read that as *at creation*, not as a standing guarantee, on two counts.
A canister's `canister.yaml` may declare `controllers`, and the deploy's
settings phase adds them to the list (it only ever adds, never removes) — so
an app can have more than one by design. And the identity that created a
canister is whichever one did it at the time: a canister deployed to an
engine before this server signed engine deploys at the console is controlled
by the `cli.id.ai` principal, and one created through the operator's `proxy`
by the operator-origin principal. Upgrading either from a mapping now fails
as a non-controller, and no origin available here can fix that from outside
— the current controller has to add the console principal (declaring it in
`controllers` and deploying as itself, or an `update_settings` call as
itself). For a test app from before the change, deploying again from an
empty mapping is usually simpler than migrating it.

### When the bundle cannot be uploaded

`icp_deploy` needs the bundle to reach the server: by path where the server
reads your filesystem, by upload otherwise. The two conditions are
independent, so check the path route before giving up on the tool — a server
on the same machine as the build reads `bundle_path` whatever the network
allows, with no outbound HTTPS at all.

Both routes fail together only on a server that cannot read your filesystem
*and* cannot be reached with an upload. Only then is the engine's own
**operator `proxy`** the way in — it relays management-canister calls, so you
create and install through it instead of deploying a bundle.

Three things to know before taking it:

- It acts as the **operator-origin** principal, not the console one, so it
  needs its own enrolment (see the table above), and what it creates is
  controlled by that principal rather than the one `icp_deploy` would have
  used.
- It relays management-canister calls only. It does not sync an asset
  canister's frontend files, so a project with a frontend is not fully
  deployed by it.
- Its arguments travel as textual Candid, which bounds how large a wasm it
  can carry in one call — far below what `icp_deploy` handles, since
  `icp_deploy` chunks large wasms by itself.

The mechanics are the operator's own: read its `getApiDoc` at
`https://<engine_operator_id>.icp.net`. Prefer `icp_deploy` whenever the
bundle can reach the server at all.

### Is the engine ready?

A freshly bought engine is provisioned over some minutes, and the registry
populates its fields as it goes — a record can already carry a status, a
subnet and nodes while the engine itself is not finished. The field that
says the engine has an operator is `engine_operator_id`: while it is `null`
there is none, `enrollEngineDeveloper` is refused, and there is nothing to
talk to. Wait for it rather than reading readiness off the other fields.

A deploy aimed at that subnet meanwhile does not stop with a clean "no
operator": finding none, it falls back to creating through the management
canister on that subnet, which needs subnet-administrator rights and
normally fails for want of them. Read that failure as *the engine is not
ready yet*, not as a wrong `subnet`.

`engine_operator_id` being set is necessary and not quite sufficient: the
operator's subnet-admin setup can still be finishing, and a canister creation
that arrives then is explicitly rejected for that reason. Wait and retry when
it is; do not treat it as a wrong `subnet`.

None of this blocks the rest of the work, as long as you keep *having* the
deploy principal apart from *enrolling* it. Build and bundle the project,
settle the manifest, and get the principal in hand — `get_app_principal`
answers from the identity, not the engine, so it works throughout
provisioning. Enrolling it does not: `enrollEngineDeveloper` is refused while
`engine_operator_id` is `null`, so that step waits for the operator, as the
deploy itself does.

## Common Pitfalls

1. **Deploying twice without writing the mapping back.** The second deploy
   creates new canisters next to the first ones, spending cycles on
   duplicates. Always do step 3, including after a failure.
2. **Passing a relative `bundle_path`.** The tool refuses it; the server's
   working directory is not the project's.
3. **Deploying `local`.** Refused: this tool deploys to the `ic` network
   only. Use `icp deploy` in the project directory for local work and for
   other networks.
4. **Bundling a stale build.** `icp project bundle` builds first, so the
   bundle is current, but a bundle written earlier is not. Rebundle after
   every change.
5. **Mapping entries that are not canisters of the environment.** A name in
   `canister_ids` that the bundle's manifest does not declare for that
   environment is rejected before anything runs. Remove canisters from the
   file when they are removed from the project.
6. **Treating a timed-out call as a failed deploy.** The deploy is not
   your call's: a call that timed out, was cancelled or lost its connection
   left it running. Starting over (a new bundle, a new upload, an empty or
   stale mapping) is how a second set of canisters gets created and paid
   for. Make the same call again instead, with exactly the same arguments;
   it follows the deploy or returns its result.
7. **Changing the arguments while a deploy runs.** One deploy runs at a
   time per session; a call with other arguments (another mapping, another
   `attempt`, another upload) is refused, not queued, and says that another
   deploy is running. Follow the running one to its end with its own
   arguments, do step 3, then deploy again from the updated file. A server
   that answers that it is busy is deploying for others: make the same call
   again in a few minutes.
8. **Reusing a result that is not final, or not yours to reuse.** The
   `canister_ids` of an `in_progress` answer grow as the deploy goes: write
   only a final answer's to the project. And the server remembers a deploy's
   result for a day, by its arguments: a call you mean as a new deploy but
   that changes nothing returns the old result. Pass the next `attempt`.
9. **A deploy the server interrupted.** A server that restarts, or a deploy
   that passes the time the server gives one, ends the deploy as
   `interrupted` at its next step; a canister call already in flight is
   waited for and what it did is recorded, so a canister it created is in
   the result. The same call returns that result, also from the server that
   comes back after the restart, and also after signing in again, as long
   as it is the same Internet Identity account: do step 3 with its
   `canister_ids` and deploy again. One exception, which the result's error names: if it says
   a call **went unanswered** or **was given up on**, or that the server
   **was stopped while the deploy ran**, a canister that was being created
   at that moment may exist without being listed. Do not deploy again yet,
   and do not go looking for it yourself: nothing here can list the
   canisters an identity controls (`icp canister list` shows the project's
   canister names, not what exists), and a cycles balance that dropped by
   one canister's funding more than the mapping accounts for says that one
   was created, not which. Tell the user what happened and that they must
   find out before deploying again; a deploy from the mapping as it stands
   may create, and fund, a second canister. If they establish the
   canister's id, add it to the mapping first. If the same call does not
   return a result at all after a restart (it answers that there is no such
   upload, or begins again), the server no longer has its record of the
   deploy: on the local server the deploy's working directory under the
   user's local data directory (`~/.local/share/imcp2-local/deploys/` on
   Linux, `~/Library/Application Support/imcp2-local/deploys/` on macOS,
   `%LOCALAPPDATA%\imcp2-local\deploys\` on Windows) still holds
   `.icp/data/mappings/<environment>.ids.json` with every canister the
   deploy had created; do step 3 with it before deploying again. On a hosted
   server, ask the user to get it from the server's operators.
10. **NOT ENOUGH CYCLES.** Whoever was to fund a new canister was short —
    the user's deploy account on the public Internet Computer, the engine's
    own operator on a Cloud Engine. Do not name one before you know which.
    On a deploy that reached a Cloud Engine's operator this error
    should not appear, because the engine funds the canisters rather than the
    user: seeing it on a deploy meant for one almost always means `subnet`
    was missing or wrong and the deploy was about to create billed canisters
    on a public subnet. Check `subnet` before you relay anything to the user;
    do not have them buy cycles to make a misrouted deploy succeed. It is not
    a guarantee, though — an engine's operator answers the same request the
    cycles ledger does, so an operator reporting its own shortfall surfaces
    as the same error. If `subnet` is right, say so rather than relaying a
    payment link that would not help.

    On a deploy that was meant for the public Internet Computer, the error is
    what it says. It says what the funds needed are estimated at, $4 for
    each canister still to be created and $5 at the least, and gives a
    CyclePay link
    (`https://www.cyclepay.org/?dest=ledger&to=<principal>&usd=<amount>&from=icp-cli`)
    where the user can buy cycles by card, for the deploy principal and that
    amount — but above $100 the link preselects $100, the most CyclePay takes
    by card without a sign-in, and the error says so. That caps what the LINK
    names, not what a payment can carry: signing in at CyclePay lifts the
    ceiling, so do not tell the user one payment cannot settle it. Treat the
    figure as an estimate in any case. It is a flat $4 a canister and follows
    neither the `cycles` each canister is created with nor the balance already
    there, so a deploy that raised `cycles` may still be short after paying
    it, while one only a little short may be covered by less. First do step 3
    with the returned `canister_ids`, right away and whether or not the user
    pays: a canister created before the failure is in
    the mapping and is not created again. Then relay the estimate and the
    link to the user as given, and do not deploy again until they say they
    have paid; then deploy again with the same bundle and that mapping. If
    the failed deploy created nothing, that mapping is the one you passed,
    so pass the next `attempt` too: the same call would return the same
    failure.
11. **A FIRST deploy to a Cloud Engine without `subnet`.** With an empty
    mapping there is nothing to take a subnet from, so the app is created on
    a random public subnet and the user is billed for it — and the deploy
    reports `deployed`, because it did deploy, just not where it was meant
    to. Pass `subnet` on the first deploy of an engine project. A later
    deploy inherits the engine from the mapping, so omitting it then is not
    the same mistake; pass it anyway, so the intended destination is stated
    rather than inferred.
12. **Expecting `subnet` to move an app that already exists.** It takes
    effect only for the canisters a deploy creates. Adding it to a deploy whose
    canisters are all in `canister_ids` changes nothing, and reports
    `deployed`. See "Deploying to a Cloud Engine" for what to do instead.
13. **A server that lost track of a deploy.** Making the same call again is
    the right thing after any call that did not answer, but it is not a
    guarantee. A server that crashed while it deployed (not one that was
    stopped or restarted in the ordinary way, which records what it did) may
    no longer answer for that deploy, and the same call can then run it
    again from the mapping you passed. So remember the `canister_ids` of
    every answer, `in_progress` ones included, though you write only a final
    answer's to the project. If a later answer to the same call lists fewer
    ids than an earlier one did, names other ids for the same canisters, or
    has a smaller `elapsed_secs`, a second run began: the canisters the
    first run created exist and are funded, and this answer does not list
    them. Follow the run to its end, then tell the user both sets of ids and
    let them decide what to keep before anything is deployed again. The same
    holds on the local server when two MCP clients are open at once: each
    starts a server of its own, and one does not know of the other's
    deploys.
    A hosted server may also refuse outright, saying that a deploy of the
    upload **was begun on a server that cannot be reached** (or that no
    longer has what it came to) and may have created canisters. Do what it
    says: make the call that began that deploy again in a minute, which is
    answered with its result once that server can give it, and if that does
    not come within a few minutes, tell the user. Do not upload again and
    deploy from the mapping you have to get past it: that is the second set
    of canisters the refusal is there to prevent.
14. **Deploying an app nothing declares, then trying to call it.** The
    deploy succeeds, and every canister tool then refuses the canisters
    because no app declares them at `/.well-known/ic-architecture`. Retrying
    with another `derivation_origin` (`https://cli.id.ai`, the deploy's own)
    does not help. Before bundling, decide whether the app should be reachable
    here and add the manifest if so. For a backend-only project, that means
    a small site canister to serve it. Publishing the manifest accepts the ICP
    MCP App Operator Terms, so first settle that as "The ICP MCP App Operator
    Terms" describes. See "Before you bundle: make the app reachable here".
