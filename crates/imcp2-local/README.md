# imcp2-local

The Internet Computer MCP server for **local use**: a single-user binary your
AI tool (Claude Desktop, Claude Code, Codex, Cursor, Antigravity, the
Perplexity macOS app, …) spawns on your machine and talks to over **stdio**.
It serves the same tools as the hosted server at
[mcp.internetcomputer.org](https://mcp.internetcomputer.org) — canister reads
and writes in textual Candid, app discovery, OQL —
against the same **IC mainnet** and the same **production Internet
Identity**, plus a tool of its own: `icp_deploy`, which deploys an
icp project bundle (see [Deploying a project bundle](#deploying-a-project-bundle)).
What it drops is the hosted server's entire OAuth 2.1 layer: a
single-user process reached over a pipe needs no bearer tokens, so your II
login never passes through a third-party server.

Cloud-only AI surfaces (claude.ai web/mobile, Perplexity web, Codex Cloud)
cannot spawn local processes; they keep using the hosted server.

## Install

Release binaries (macOS arm64/x64, Linux x64/arm64, Windows x64) ship from
this repository's GitHub releases, built by `dist` from the `vX.Y.Z` tags that
also publish the crates. Candidates (`rc-*`) are prereleases, so GitHub's
`latest` release is always a promoted version.

**Verified install.** This binary acts as your Internet Identity, so prefer the
path that establishes where the artifact came from. Download the archive, check
that this repository's release workflow built it for that very release, then
install it into a directory on your `PATH`:

```sh
# Resolve the newest release: candidates are prereleases and never `latest`.
TAG=$(gh api repos/dfinity/imcp2/releases/latest --jq .tag_name)
TARGET=aarch64-apple-darwin   # or x86_64-apple-darwin, {x86_64,aarch64}-unknown-linux-gnu

# Chained: a failed download or a failed attestation stops the install.
# --source-ref pins the attestation to $TAG itself: archive names repeat
# across releases, so without it an older release's archive would pass.
curl -fLO "https://github.com/dfinity/imcp2/releases/download/$TAG/imcp2-local-$TARGET.tar.xz" &&
  gh attestation verify "imcp2-local-$TARGET.tar.xz" -R dfinity/imcp2 \
    --signer-workflow dfinity/imcp2/.github/workflows/v-release.yml \
    --source-ref "refs/tags/$TAG" --deny-self-hosted-runners &&
  tar xf "imcp2-local-$TARGET.tar.xz" &&
  mkdir -p ~/.local/bin &&
  install "imcp2-local-$TARGET/imcp2-local" ~/.local/bin/
```

`~/.local/bin` stands in for any directory already on your `PATH`; the last
two commands create it and copy the binary there, nothing edits your shell
configuration.

Releases tagged `imcp2-local-vX.Y.Z` predate this scheme: they are not what
`latest` resolves to, and their archives were attested by
`imcp2-local-release.yml`, the workflow's name at the time. To install one of
those, set `TAG` to its tag and pass that filename to `--signer-workflow`;
everything else above is the same.

(Windows ships `imcp2-local-x86_64-pc-windows-msvc.zip`; verify it the same way.)

**Installer script.** Shorter, and what the release notes lead with. It
downloads the binary for your platform, installs it plus an auto-updater into
`~/.cargo/bin`, and adds that directory to your PATH by appending a line to
every shell profile it can find — `IMCP2_LOCAL_NO_MODIFY_PATH=1` and
`IMCP2_LOCAL_DISABLE_UPDATE=1` opt out of those two. The shell script also
compares a checksum baked into itself, but where `sha256sum` is missing (older
macOS releases, for one) it prints a one-line "skipping" notice and installs
anyway; the PowerShell installer checks none at all. Even where the shell
checksum runs, it ships inside the very script being piped to a shell, so it
catches a corrupted download rather than a bad release. On both platforms the
attestation above is what establishes provenance.

```sh
# `latest` is the newest promoted release; each release's notes carry the
# same command pinned to that release's tag.
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/dfinity/imcp2/releases/latest/download/imcp2-local-installer.sh | sh
```

**Claude Desktop bundle.** Each release also carries `imcp2-local.mcpb`.
Download it and double-click it: Claude Desktop installs and manages the
server itself — nothing lands on your `PATH`, and no `setup` is needed. It
holds a universal macOS binary (Apple Silicon and Intel) and the Windows one.
It is not yet code-signed, so expect Claude Desktop's unverified-developer
warning; on macOS, Gatekeeper may also refuse the server's first launch until
you allow it under System Settings → Privacy & Security. Organizations that
limit Claude Desktop to directory-listed extensions block it outright. The
bundle is attested like the archives, but by its own workflow, and pinned to
its release the same way:

```sh
# TAG: the release you downloaded the bundle from (resolved as above).
gh attestation verify imcp2-local.mcpb -R dfinity/imcp2 \
  --signer-workflow dfinity/imcp2/.github/workflows/imcp2-local-mcpb.yml \
  --source-ref "refs/tags/$TAG" --deny-self-hosted-runners
```

**From source.**

```sh
cargo build --release -p imcp2-local
# binary at target/release/imcp2-local
```

## Register it with your AI tools

One command detects the clients installed on your machine and writes each
one's own MCP registration (with a one-time backup next to any file it
modifies):

```sh
imcp2-local setup            # register everywhere it can
imcp2-local setup --remove   # remove those imcp2 registrations
imcp2-local setup --print    # only show the per-client steps
```

Per client, that amounts to:

| Client | Registration |
|---|---|
| Claude Desktop | `claude_desktop_config.json` → `mcpServers.imcp2` |
| Claude Code | `claude mcp add --scope user --transport stdio imcp2 -- <path>` |
| Codex | `codex mcp add imcp2 -- <path>` when a recent `codex` is on PATH; else `$CODEX_HOME/config.toml` (default `~/.codex`) → `[mcp_servers.imcp2]` |
| Cursor | `~/.cursor/mcp.json` → `mcpServers.imcp2` |
| Antigravity | `~/.gemini/config/mcp_config.json` → `mcpServers.imcp2` |
| Perplexity (macOS) | Settings → Connectors → Add Connector → Advanced (the app's UI; `setup` prints the JSON to paste) |

Restart the client afterwards so it picks the server up.

## Signing in

On the first tool call that needs your identity, the agent calls the
`authenticate` tool: it answers with an [id.ai](https://id.ai) sign-in link
(and best-effort opens your browser), without blocking. Sign in with your
Internet Identity, pick the access level and session length on II's consent
screen, and the tab says it can be closed — the session is live. `auth_status`
(or simply retrying the original tool) confirms it.

Sessions are **in memory only**: you sign in again after a restart, when the
grant expires, or if you revoke it at id.ai (Manage access). Signing in again
is the same one-step browser round-trip — no client restart needed.

## Deploying a project bundle

`icp_deploy` deploys an [icp CLI](https://github.com/dfinity/icp-cli)
project to the Internet Computer as you, running the same phases as
`icp deploy` through the CLI's own project library: it creates the canisters
that do not exist yet (funded from your cycles-ledger balance, 2T cycles each
by default), wires their ids into each other's environment variables, applies
the manifest's settings, installs or upgrades the code (with the Candid
compatibility check on upgrades), and runs the sync steps that upload a
frontend's assets.

It takes:

- the **bundle** — the self-contained archive `icp project bundle --output
  <file>` writes, by absolute path (`bundle_path`);
- the **environment** to deploy, by name, among those the bundle declares
  (`ic` for a bundle built with the defaults). It must be on the `ic`
  network: the tool deploys to the Internet Computer only, so a locally
  launched network or a testnet is refused;
- optionally the **canister ids** from an earlier deploy (`canister_ids`, a
  name → id map: the contents of the CLI's `<environment>.ids.json`, or what a
  previous call returned). Canisters named there are upgraded in place; the
  rest are created;
- optionally an **attempt** number (`attempt`, 1 to 5), to deploy again with
  nothing else changed.

The deploy runs in the server, not inside the call. A call follows it for
about half a minute, reporting each phase and canister step as it completes
(as an MCP progress notification when the client's call carries a progress
token, else as a server log message), and then answers: with the result if
the deploy has ended, and with the status `in_progress` and the canisters
created so far if it has not. The agent then makes the same call again. A
call is the same deploy as long as its arguments are the same, so repeating
one follows the deploy that is running, or returns the result of the one
that ended (kept for a day), and begins no second one. That is also what a
call that timed out in the client, was cancelled, or lost its connection
calls for; none of those stops the deploy. It holds within one running
server: see below for two MCP clients at once.

The final answer has the status (`deployed`, `failed`, `interrupted`,
`nothing_to_deploy`), the resulting canister-id mapping (pass it back next
time to upgrade), the canisters created, and a log of each phase. A failed
or interrupted deploy still reports every canister it created before that,
so the run can be picked up rather than repeated. A deploy is interrupted by
the server stopping, or by lasting more than thirty minutes. To deploy again
after a failure, the agent passes the updated mapping; when nothing in the
call would change (a bundle is told apart by its file's size and time of
writing, so one built again is a new deploy), it passes the next `attempt`. A deploy that fails because the deploy account cannot pay for a new
canister says so with an error starting `NOT ENOUGH CYCLES`: it says what the
funds needed are estimated at, $4 for each canister still to be created and $5
at the least, and gives a [CyclePay](https://www.cyclepay.org) link that buys
cycles by card for that account's principal and that amount
(`https://www.cyclepay.org/?dest=ledger&to=<principal>&usd=<amount>&from=icp-cli`), for the
agent to relay to you.

Calls are signed as the **Internet Identity account you have made your
default at the origin the deploy lands on** — `https://opencloud.org` for a Cloud Engine,
`https://cli.id.ai` for the public Internet Computer. Where it lands follows
from the subnet it would create on and from where each canister in
`canister_ids` already sits, so a deploy to an engine keeps signing at the
console once the app is mapped, with no `subnet` passed. One that would span
an engine and the public Internet Computer, or two engines, is refused before
anything is created: a bundle belongs to one place.

Each origin is one `icp identity link web` links an icp CLI identity to —
`--auth https://opencloud.org` for the console one, no `--auth` for the
other — and that link is always to your **unnamed** account there, while a
deploy signs as whichever account you have made your default. So the two are
one principal only while no named account is that default; on a Cloud Engine
a deploy resolving to a named one is refused outright, the engine making the
creating identity the canister's sole controller at creation.

When the CLI's selected identity is such a link to the same account at the
same origin, `icp` and this tool deploy as the same principal: the canisters
are the ones `icp` lists and controls, and on the public Internet Computer
they are funded from the same cycles balance (an engine funds what it creates
itself, so nothing is billed to you there). An `icp` identity that is a local
key (`icp identity new`), a link to another account, or a link at the other
origin is a different principal, which shares neither. The session must have
been granted "Actions & questions" at sign-in.

Deploying a canister does not make it reachable by this server's other
tools. `get_canister_candid`, `canister_query`, `canister_update_call` and the
rest reach only canisters an app declares in a `/.well-known/ic-architecture`
manifest, so you cannot read or call a canister this way unless the project,
or another site of yours, publishes one. That holds even though you deployed it and control it. The
`skill://deploy-with-mcp` guide covers this before the bundle is built. The
manifest is generated in a frontend's `build` commands, because a bundle
cannot carry the static-site `presync` hook. A first deploy takes two passes.
A backend-only project gets a small static-site canister to serve the
manifest. Publishing the manifest accepts the [ICP MCP App Operator
Terms](https://internetcomputer.org/icp-mcp/app-operator-terms/) for your
app. The agent tells you when it adds one, so you can opt out. If your app
may not meet a condition of those terms, for example because it lists a
canister you don't operate or has no privacy policy, the agent asks first,
and the default answer is no.

One deploy runs at a time: a call for another deploy while one is running is
refused rather than queued, since the mapping it carries would be stale by
the time it ran. The bundle is extracted into a working directory under your local
data directory — `~/.local/share/imcp2-local/deploys/` on Linux,
`~/Library/Application Support/imcp2-local/deploys/` on macOS,
`%LOCALAPPDATA%\imcp2-local\deploys\` on Windows — removed once the deploy
has returned its answer, unless it created canisters. A deploy that created
canisters, that never returns (the server stopped mid-way) or that is
interrupted leaves its directory there, cut down to
`.icp/data/mappings/<environment>.ids.json`, which records every canister the
deploy had created. The agent does not need it: what each deploy came to is
also kept under `deploys/jobs/`, which is what a repeated call is answered
from, after a restart of the server and a new sign-in too, as long as you
sign in to the same Internet Identity account (a deploy the server was
stopped in answers `interrupted`, with the canisters it had recorded). One
running server keeps those records at a time. Each MCP client starts a
server of its own, so with two clients open the second server remembers its
own deploys only until it ends, and the two know nothing of each other's:
the same deploy asked for in both runs twice. Follow a deploy to its end in
the client that began it. The directory is
a second record for you to read, and can be deleted once the project's
mapping has the ids. Nothing is written to the project the
bundle came from.

The server also serves a skill for the agent, `skill://deploy-with-mcp`,
next to the IC skills the core surface bundles. It walks through the loop
above from the agent's side: bundle the project with `icp project bundle`,
call `icp_deploy` with the environment's
`.icp/data/mappings/<environment>.ids.json` as `canister_ids`, and write the
mapping the tool returns back into that file so the next deploy upgrades
rather than creates. It lives at
`crates/imcp2-core/static/skills/deploy-with-mcp.md`.

The tool is built on `icp-project`, the icp CLI's project library, which
brings the wasmtime runtime its sync plugins run on. It lives in `imcp2-core`
(`imcp2_core::deploy`), shared with the hosted server (see the repository
README), where the bundle arrives through an upload ticket since that server
cannot read the user's files.

## Upgrading

Client registrations point at a stable installed path, so an upgrade is a
binary swap at that path — nothing to re-register, and no state to migrate
(the binary keeps nothing on disk). Installs made by the release installers
include the standalone updater: run `imcp2-local-update` to upgrade in place.

## Configuration

The defaults are production: IC mainnet (`https://icp-api.io`) and production
Internet Identity (`https://id.ai`). Environment overrides, mainly for tests:

| Variable | Effect |
|---|---|
| `IMCP2_IC_URL` | IC API endpoint. |
| `IMCP2_FETCH_ROOT_KEY` | Truthy: trust the endpoint's fetched root key — honoured **only** when `IMCP2_IC_URL` targets loopback (a local replica / PocketIC); startup refuses otherwise. |
| `II_URL_PROD` / `II_CANISTER_ID_PROD` | Override the Internet Identity instance (e.g. beta II, or an II canister in PocketIC). |
| `IMCP2_NO_OPEN` | Truthy: never auto-open the browser on sign-in (the link is still returned in-band). |

All diagnostics go to stderr (`RUST_LOG` filters them; the default is `info`);
stdout is the MCP JSON-RPC channel. A deploy's events — the directory it works
in, each phase as it completes, how it ended — are logged at `info`, so the
client's record of a run is also on stderr.

## Security model — treat it like a wallet

Whoever drives this binary **acts as your real Internet Identity accounts on
mainnet**, up to the access level and lifetime you chose on II's consent
screen. Concretely:

- The AI client that spawns the binary can call every tool as you — including,
  with full access, transfers and canister management. Prefer clients that ask
  before tool calls, and prefer **read-only** grants unless you need writes.
- Anything that can edit your client's MCP registration or replace the binary
  on disk can substitute a malicious server. Install from this repository's
  releases only, and verify downloads (below).
- The session key lives in the binary's memory and is never written to disk;
  the sign-in listener exists only during a login, on `127.0.0.1`, and serves
  only the login handshake. Revoke a session any time at id.ai.

## Verifying a download

Every platform archive carries a keyless provenance attestation proving it
was built by this repository's release workflow from that release's tag (the
Claude Desktop bundle is attested the same way by `imcp2-local-mcpb.yml`,
which assembles it — see Install). Check both: archive names repeat across
releases, so the tag is what tells this release's archive from an older one's:

```sh
# <tag>: the release the archive came from. (Windows archives are .zip.)
gh attestation verify imcp2-local-<target>.tar.xz -R dfinity/imcp2 \
  --signer-workflow dfinity/imcp2/.github/workflows/v-release.yml \
  --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

plus a SHA256 checksum alongside each archive. The convenience installers
(`.sh`/`.ps1`) and the checksum files themselves are assembled by the release
pipeline without their own attestations — verify the archive, or read an
installer before running it. macOS (Developer ID +
notarization) and Windows (Authenticode) code signing for the double-click
paths hooks into the same release pipeline once the organization's signing
credentials are in place — until then, install via the shell/PowerShell
installers, which are not subject to those OS gates.

## Releasing (maintainers)

Binary releases ship with every promoted version: the `vX.Y.Z` tag that
publishes the crates also runs `.github/workflows/v-release.yml` (generated by
`dist` from `dist-workspace.toml`), which builds the five platform archives, the
installers, the updater companions, checksums, the GitHub attestations, and then
the Claude Desktop bundle. The version must match this crate's `Cargo.toml`;
the candidate workflow checks that before anything is deployed to staging, so a
mismatched candidate never gets a prerelease and cannot be promoted (see the
repository's CONTRIBUTING.md, "Releasing"), and dist checks it again.
`v*` and `rc-*` tags must stay covered by the protected-tag ruleset: the
generated workflow publishes whatever commit the tag names, so who can push the
tag is the control that decides what ships.
