# Shared sessions: operations runbook

Status: **draft**, for release 0.20.0, in review (dfinity/imcp2#244).

This runbook is for the on-call engineer who runs imcp2 on the staging and production hosts and
operates the session canister. It assumes you know `icp` (the ICP CLI) and systemd, but not this
design. The design record is [scoping-shared-sessions.md](scoping-shared-sessions.md). The host
deploy is described in [deploy/native/README.md](../deploy/native/README.md), and the canister
workflow in the header of [deploy-session-canister.yml](../.github/workflows/deploy-session-canister.yml).

Everything this runbook describes exists in the code: the canister, its reproducible build, the
release assets, the `deploy-session-canister.yml` workflow, the staging host's systemd drop-in, and
in the binary its configuration, `imcp2 shared-config-check`, `imcp2 shared-key-check`,
`/ready/shared` and the `/version` block. It has been exercised locally (tests, and a smoke run
against a local PocketIC), not yet on staging. A `TODO(reconcile)` comment marks what only staging
or an owner can settle: a measurement, an ownership decision, a threshold.

## Contents

1. [How it works in 60 seconds](#1-how-it-works-in-60-seconds)
2. [Reference](#2-reference)
3. [Creating the canister](#3-creating-the-canister)
4. [Keys](#4-keys)
5. [Enabling, disabling and rolling back imcp2](#5-enabling-disabling-and-rolling-back-imcp2)
6. [Configuration changes](#6-configuration-changes)
7. [Canister upgrades and rollback](#7-canister-upgrades-and-rollback)
8. [Incidents](#8-incidents)
9. [Monitoring](#9-monitoring)
10. [Appendix A: a key check without the binary](#appendix-a-a-key-check-without-the-binary)
11. [Appendix B: Candid arguments](#appendix-b-candid-arguments)

## 1. How it works in 60 seconds

- **One canister per deployment.** Several imcp2 nodes sit behind a load balancer that is not
  sticky, and share their OAuth / Internet Identity sessions through **one session canister**.
  Staging and prod each have their own.
- **A sign-in makes two canister update calls,** about 2 s each:
  - `put_session` at `/oauth/connect/redeem` stores the session record;
  - `consume_code` at `/oauth/token` makes the authorization code single-use and moves the
    record into the canister's **change feed**.

  The rest of the sign-in makes no canister call. The connect cookie, the code, the access token
  and the client id are self-contained.
- **Every node mirrors the feed.** It polls by query every second (`list_changes_non_replicated`,
  a hint) and confirms with replicated reads (`list_changes`, an update; at most 30 s apart while
  anything changes, every 5 minutes otherwise). `/mcp` makes no canister call for a mirrored
  session; a miss reads through by query (`get_sessions_non_replicated`), then by an update
  (`get_sessions`). Nothing is kept on disk: a
  restarted node rebuilds its mirror from the canister, and **a restart signs nobody out**.
- **Records are sealed** (XChaCha20-Poly1305) under a **keyring** that every node holds:
  `kid:base64` entries. The canister never sees inside a record. It publishes one **key check**
  per kid, and a node seals only under a kid whose check matches its own key (`Verified`).
- **Each node has its own identity** (a PEM), which must be on the canister's allow-list
  (`authorized`, at most 32 principals). Only controllers can call the `admin_*` methods. A node
  cannot ask for a deletion, but once the idle timeout is lowered, its `put_session` at a capacity
  cap can evict an idle session, whichever node opened it (6.2). So can a stolen identity (8.6).
- **Trouble answers 503, not 401.** An outage, replication lag, key drift or a newer format gets
  `503` with `Retry-After: 5`: at `/mcp` the body `{"error":"temporarily_unavailable"}` and no
  `WWW-Authenticate`, so MCP clients retry rather than sign in again. Only an authoritative fact
  gets 401, which makes the client sign in again: the session was purged, its grant expired, or
  its kid was retired.
- **The canister purges on a timer,** every 60 s by default:
  - sign-ins abandoned for 6 minutes;
  - sessions at grant expiry (II grants last at most 30 days);
  - idle sessions, but only if the idle timeout is lowered below its 30-day default.
- **Admin changes go through the workflow.** Every one runs in the `admin` mode of
  `deploy-session-canister.yml`, and that mode's run history is the **admin journal**.
- **A snapshot load is disaster recovery only.**
  - The canister detects it from its own history and bumps its `epoch`.
  - Every node then discards its mirror and resyncs.
  - Sessions created or signed in after the snapshot must sign in again, and so must sign-ins
    under way when the load is detected whose code is not exchanged yet.
  - Admin changes made since the snapshot are replayed from the journal.
- **With `IMCP2_SHARED_CANISTER_ID` unset, imcp2 behaves as before.** The one exception: it
  still accepts the `imcp2_dcr1.` client ids that shared mode issues.

## 2. Reference

### 2.1 Environment variables of the imcp2 binary

`imcp2 --help` lists them too. A blank value counts as unset.

| Variable | Meaning | Default |
|---|---|---|
| `IMCP2_SHARED_CANISTER_ID` | Turns shared mode on: the session canister's id. It must be a canister id; the anonymous, management (`aaaaa-aa`) and self-authenticating principals are refused. Unset, imcp2 behaves as before. | unset |
| `IMCP2_SHARED_IDENTITY_PEM_FILE` | This node's identity for the canister, one per node, on the allow-list ([3.2](#32-generate-one-identity-per-node)). An unencrypted secp256k1 key (`EC PRIVATE KEY` as `openssl ecparam` writes it, or PKCS#8 `PRIVATE KEY` as `icp identity export` does) or Ed25519 key (PKCS#8, as `openssl genpkey -algorithm ed25519` writes it). Encrypted keys, other curves (P-256 included) and algorithms, and files with more than one private key are refused. | required in shared mode |
| `IMCP2_SHARED_KEYS_FILE` (preferred) | A file holding the keyring ([4.1](#41-generate-a-key-and-the-keyring)). | exactly one of the two |
| `IMCP2_SHARED_KEYS` | The keyring inline, e.g. `2:<base64>,1:<base64>`. Prefer the file: processes running as the same user can read each other's environment. Setting both is an error. | |
| `IMCP2_SHARED_IC_URL` | The IC API endpoint the node calls the canister through: an `http://` or `https://` URL with a host. | `https://icp-api.io` |
| `IMCP2_SHARED_FETCH_ROOT_KEY` | Trust the root key the endpoint reports. Only for a local or test replica: refused with a mainnet endpoint (`icp-api.io`, `ic0.app`, `icp0.io` or a subdomain), and a loud warning with any other remote one. Exactly `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`; anything else is an error. | off |
| `IMCP2_SHARED_MIRROR_CAP` | Records in this node's mirror, across all namespaces, about 300 B each. Over the cap, the soonest-expiring records are evicted, and an evicted record is read through on its next use. 1000 to 5 000 000. | 500 000 (about 150 MB) |
| `IMCP2_SHARED_ADOPTED_CAP` | Sessions one server (`/mcp`, `/mcp-beta`) keeps opened. At the cap a session idle for 15 minutes makes room; a cache full of active sessions answers 503 at `/oauth/token`, and on `/mcp` for sessions not yet adopted. 100 to 500 000. | 50 000 per server |
| `IMCP2_SHARED_POLL_MS` | Interval of the feed poll (a free query). 100 to 30 000. | 1000 |
| `IMCP2_DEPLOY_PEERS` | The deploy fleet ([6.5](#65-deploy-fleet)): every node's peer listener, `name=https://host:port,…`, this node included. Names are `[a-z0-9-]{1,32}` and the same on every node. | unset: no fleet |
| `IMCP2_DEPLOY_SELF` | This node's name in that list. | with the peers |
| `IMCP2_DEPLOY_PEER_LISTEN` | The address this node's peer listener binds, such as `0.0.0.0:8443`. | with the peers |
| `IMCP2_DEPLOY_UPLOAD_COPIES` | How many nodes hold each upload, the home included, 1 to 255; 1 keeps no copies. | 3 |
| `IMCP2_DEPLOY_SHARED_RECORDS` | Deploy records ([6.6](#66-deploy-records)): share each deploy's record, and a lease per session, through the session canister, and keep uploads across a restart. With a fleet or without. Exactly `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`. Set it on every node or on none. | off |

**At startup:**

- **Bad configuration fails it.** Every setting is checked, and the keyring and the PEM are read,
  before the listener binds. The process exits with status 1 and one line, `Error: <message>`,
  naming the variable and never quoting a key. Under systemd (`Restart=always`, `RestartSec=3`)
  that is a restart every 3 s: read `journalctl -u imcp2`.
- **`imcp2 shared-config-check` runs the same checks without starting.** It reads the same
  variables and both files through the very code a start uses, then stops, with no network call.
  It prints the canister id, the node's principal (the one the allow-list must hold), the
  keyring's kids and fingerprints, whether deploy records are shared through the canister or
  kept on this node alone (6.6), and, with a deploy fleet configured (`IMCP2_DEPLOY_*`), the
  peers and this node's peer-key fingerprint per kid, and exits 0; or it exits 1 with the
  `Error:` line a start would print. With `IMCP2_SHARED_CANISTER_ID` unset it says so and exits
  0; any argument but `--help` (or `-h`) exits 2.
  The staging deploy runs it with the new binary before installing anything (5.2). On a host, as
  root, with the files the drop-in names, and from a root-owned copy of the binary, which exists
  only if it matched the last deploy's digest (2.2, *Running the binary as root*):

  ```sh
  sudo env -i IMCP2_SHARED_CANISTER_ID=<CANISTER_ID> \
    IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys \
    IMCP2_SHARED_IDENTITY_PEM_FILE=/etc/imcp2/identity.pem \
    "$d/imcp2" shared-config-check
  ```

  Run it after changing either file and before `sudo systemctl restart imcp2`: the files are read
  only at start, so a restart onto a bad one is the exit loop above. A setting from another
  drop-in is checked only if you add it to the command.
- **An unreachable canister does not.** The node starts, but is not ready
  ([8.3](#83-a-node-is-not-ready)).
- **With `IMCP2_SHARED_CANISTER_ID` unset,** any other `IMCP2_SHARED_*` variable that is set is
  named in one warning (never its value) and ignored.
- **It logs** (info) `shared sessions on: the canister's allow-list must hold node_principal`,
  with `canister_id`, `node_principal`, `node_key`, `ic_url`, `fetch_root_key`, `mirror_cap`,
  `adopted_cap`, `poll_interval`, then the keyring as `kid 2 (fingerprint …), kid 1 (fingerprint …)`.

On the staging host, `imcp2.service` caps memory at 2 GB (`MemoryMax=2G`), which leaves room for a
full default mirror.

### 2.2 On the staging host

The `staging` environment's `IMCP2_SHARED_CANISTER_ID` variable makes `deploy.sh` render
`/etc/systemd/system/imcp2.service.d/shared.conf`. When the variable is unset, `deploy.sh` removes
that file.

```ini
[Service]
Environment=IMCP2_SHARED_CANISTER_ID=<CANISTER_ID>
LoadCredential=keys:/etc/imcp2/keys
LoadCredential=identity.pem:/etc/imcp2/identity.pem
Environment=IMCP2_SHARED_KEYS_FILE=%d/keys IMCP2_SHARED_IDENTITY_PEM_FILE=%d/identity.pem
```

| File | Content | Owner, mode |
|---|---|---|
| `/etc/imcp2/` | | `root:root`, `700` (`deploy.sh` creates it on every host) |
| `/etc/imcp2/keys` | The keyring, the same on every node of the deployment | `root:root`, `600` |
| `/etc/imcp2/identity.pem` | This node's identity | `root:root`, `600` |

- **Before shipping anything,** `deploy.sh` checks that both files are regular files (not
  symlinks), owned by root, mode `600` and not empty. If they are not, it stops and leaves the host
  as it was.
- **Before installing anything,** it checks what is in them, which the check above cannot see: it
  ships the new binary beside the running one, under a name of the run's own
  (`/opt/imcp2/imcp2.new.XXXXXXXX`, so an overlapping deploy cannot replace it), logging its
  digest (`>> shipping binary (sha256 …)`), and runs its `shared-config-check` (2.1) on both
  files, as root, with the drop-in's three variables. Root runs a root-owned copy whose digest it
  checks against the shipped one, never the staged file itself. If that fails, it stops with the binary's
  `Error:` line: nothing is installed, and imcp2 keeps running, and would restart into, its old
  binary and drop-in (5.2).
- **After the restart,** it checks that systemd loaded the drop-in, or did not when sharing is off.
  It also reports, without failing, whether `/ready/shared` answers 200.
- **Running the binary as root** (the checks of 2.1, 4.2 and 4.3). `/opt/imcp2/imcp2` belongs to
  the deploy user, which is also the user the internet-facing service runs as: a compromised
  service could replace it, and root would then run its code with the keys readable. So root runs
  only a root-owned copy whose digest is the one the last deploy logged
  (`>> shipping binary (sha256 …)`, in that run's log), `<DIGEST>` below:

  ```sh
  d="$(sudo mktemp -d /root/imcp2-check.XXXXXXXX)"
  sudo install -m 700 -o root -g root /opt/imcp2/imcp2 "$d/imcp2"
  echo "<DIGEST>  $d/imcp2" | sudo sha256sum --check --strict || sudo rm -rf "$d"
  ```

  The comparison is the gate. `sha256sum` prints `…/imcp2: OK`; on any other digest it prints
  `FAILED` and the copy is removed, so every command of this runbook that runs `"$d/imcp2"` fails
  (`No such file or directory`) instead of running it, even when pasted in one block with these
  lines. Then stop, and find out why: a deploy you did not count (use its digest), or a replaced
  binary, which means a compromised service ([8.6](#86-stolen-node-identity)). Taking the copy first
  and checking it after closes the window: whatever was swapped in before the copy fails the digest.
  Each check takes a directory of its own (root's, from `mktemp`), as the deploy does, so a check
  run at the same time cannot put its copy where this one checked the digest and is about to run
  it. Remove the directory afterwards with `sudo rm -rf "$d"`; the commands below that use it end
  with that.
- **The credentials are read when the service starts.** After changing either file, check it with
  the command of 2.1, and restart only if that passes (a restart onto a bad file is an exit loop):

  ```sh
  sudo env -i IMCP2_SHARED_CANISTER_ID=<CANISTER_ID> \
    IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys \
    IMCP2_SHARED_IDENTITY_PEM_FILE=/etc/imcp2/identity.pem \
    "$d/imcp2" shared-config-check && sudo systemctl restart imcp2
  sudo rm -rf "$d"
  ```

  Neither file ever goes in the repository or a GitHub secret.
- **The drop-in sets three variables only.** Everything else keeps its default: mainnet
  (`https://icp-api.io`, no root-key fetch) and the default caps and poll interval. To tune one,
  put its `Environment=` line in another drop-in of `imcp2.service.d/`; `deploy.sh` manages only
  `shared.conf`.

<!-- TODO(reconcile): staging verification. LoadCredential= and %d on the host's systemd (AL2023, systemd 252) are untested; the drop-in rendering was only checked with a stubbed ssh. -->

Production is not deployed from this repository; it embeds the imcp2 crate. Its nodes need the
same three things: a keyring, one identity per node, and that identity on the allow-list.
<!-- TODO(reconcile): not built yet. The production wiring is the ic-gateway follow-up (design record, 14); add its flags and file locations here when it lands. -->

### 2.3 The deploy-session-canister workflow

The workflow runs only on manual dispatch, from the Actions tab or with `gh workflow run`.

| Input | Values |
|---|---|
| `tag` | `rc-X.Y.Z-N` or `vX.Y.Z`. **deploy:** the release to install. **admin:** the release installed now. The run refuses if the canister runs any other module, and the release's `imcp2_session.did` types the call. |
| `target` | `staging` or `prod`. It selects the environment `session-canister-<target>`, and with it the canister and the controller key. |
| `mode` | `deploy` or `admin` |
| `method` | `none` for deploy. For admin: `admin_update_config`, `admin_set_key_check`, `admin_retire_kid` or `admin_purge_sessions`. |
| `argument` | Admin only: the method's whole Candid argument, e.g. `(record {})` ([Appendix B](#appendix-b-candid-arguments)). |

```sh
# Dispatch from main: the environments only admit main.
gh workflow run deploy-session-canister.yml --ref main \
  -f tag=<TAG> -f target=<staging|prod> -f mode=admin \
  -f method=admin_update_config -f argument='(record {})'
```

- **Approval.** The `apply` job holds the controller key, and runs only after someone other than
  the requester approves it in the environment.
- **The release job's summary** shows the digest it verified.
- **The apply job's summary** records the method, argument, target, canister, release, requester,
  approvers and result.
- **Finding the release installed now.** Read the module hash, and name the release whose
  `imcp2-session-canister.wasm.gz.sha256` holds the same digest. An `rc-X.Y.Z-N` and the
  `vX.Y.Z` promoted from it carry the same module, so either tag names it. The last successful
  deploy run's title is only a hint: a deploy that fails after its install (its hash check or
  smoke test) leaves its new module running, so go by the hash.

  ```sh
  icp canister status <CANISTER_ID> -n ic --public   # "Module hash:"
  gh release download <TAG> --repo dfinity/imcp2 \
    --pattern imcp2-session-canister.wasm.gz.sha256 --output -
  ```

**The admin journal.** Every `admin_*` call goes through this workflow, so that its run history
records it, and a snapshot load can be followed by a replay ([8.10](#810-disaster-recovery-snapshot-load)).

- The run name (`<target>: <method> <argument>`) is kept permanently, but it can cut a long
  argument short.
- The summaries are kept only as long as the repository's log retention: the whole argument
  (*Record the request*), and each attempt's *Outcome* rows and approvers. A load replays every
  run since its snapshot (8.10, step 2), and the deploy job's snapshot is as old as the last
  upgrade, which can be older than that retention. So archive each attempt's summaries somewhere
  durable before its logs expire, and keep them until an upgrade has taken a newer snapshot. Keep
  older entries as long as that snapshot: the last `admin_purge_sessions` run before it that
  answered `Ok`, and every later one before it that may have been submitted (no final *Outcome*,
  8.10, step 2). A deploy does not wait for a purge to finish, so the snapshot can hold such a job
  part-way, and a load counts it (8.10, step 2).
  <!-- TODO(reconcile): ownership decision. Name the durable place for journal entries (design record, 13 item 12). -->
- If you ever call an `admin_*` method by hand, record it in the incident notes as a journal entry.
- **The argument is checked before the call** against the method's parameter types in the
  installed module's own interface (its `candid:service` metadata, which the release's `.did` must
  equal; `scripts/check-admin-argument.py`). A field or tag they do not declare, at any depth and
  quoted or not, is refused (`authorised`, `namspace`, or a field nested in the wrong record), and
  so are an argument the check cannot parse, a value past the method's parameters, and a type
  annotation other than a primitive type (`: record {}` or `: reserved` would drop what they
  annotate). Candid would drop such a field unseen, so
  `admin_update_config(record { authorised = … })` would succeed as the empty patch and change
  nothing. Such a run's *Outcome* reads `refused before the call`, with the reason; it changed
  nothing. Calling by hand, run the same check first (`python3 scripts/check-admin-argument.py
  <did> <method> '<argument>'`), and read the returned config, or `purge_job`.
- **One run at a time.** Dispatch the next run only once the previous one has finished. The
  workflow's concurrency group (per target) is not a queue: it keeps one running run and one
  pending one, and a newer dispatch cancels a pending older one. During a rotation or a journal
  replay, that would drop a key check or a retirement, or change their order. A cancelled run that
  never reached its *Admin call* step changed nothing: dispatch it again.
- **Repeating a call.** `admin_update_config`, `admin_set_key_check` and `admin_retire_kid` are
  idempotent. `admin_purge_sessions` is not: once its job is done, the same filter starts a new
  purge, which also removes the matching sessions created since. Before repeating a purge whose run
  has no final outcome, look for its filter in `get_status`'s `purge_job` (running, or done with a
  `started_at` after the run began).
- **When a call was made** is when its run's apply job (named `admin on <target>`) started, which
  each attempt's summary shows as *Started (UTC)*. It is not the run's creation time: a run waits
  for approval, and a re-run makes its call again later under the same run.

```sh
# Every run, both targets and modes, newest first, every page (gh run list stops at its --limit):
gh api --paginate \
  'repos/dfinity/imcp2/actions/workflows/deploy-session-canister.yml/runs?per_page=100' \
  --jq '.workflow_runs[] | [.id, .run_attempt, .conclusion, .created_at, .updated_at,
        .display_title, .html_url] | @tsv' > journal-runs.tsv
# It must list as many runs as there are: compare the two counts before going on.
wc -l < journal-runs.tsv
gh api 'repos/dfinity/imcp2/actions/workflows/deploy-session-canister.yml/runs?per_page=1' \
  --jq .total_count
# When attempt <N> of run <RUN_ID> made its call:
gh run view <RUN_ID> --attempt <N> --json jobs \
  --jq '.jobs[] | select(.name | startswith("admin on")) | .startedAt'
```

### 2.4 Conventions in this runbook

- **Placeholders.**
  - `<CANISTER_ID>` is the target's canister: the `SESSION_CANISTER_ID` variable of
    `session-canister-<target>`.
  - `<NODE_n_PRINCIPAL>` is a node identity's principal.
  - `<TAG>` is a release tag.
- **Who can run the `icp` commands.** They run as a **controller** unless marked *anyone*. The CI
  controller key never leaves its GitHub environment, so commands you run by hand use the
  break-glass controller ([3.4](#34-set-the-freezing-threshold-and-the-controllers)), as icp's
  default identity or with `--identity <NAME>`.
- **icp version.** The workflow pins icp 1.9.0; use 1.9.0 or later for the manual commands too.
  `-n ic` targets mainnet. A call is an update unless it says `--query`, and is typed by the
  canister's own interface (its `candid:service` metadata). `icp canister install` is the
  exception: it sends its `--args` as written (3.5).
- **Rehearsed with icp 1.9.0** on a local network (`icp network start -d` in a directory holding
  an `icp.yaml`, then `-n local`): 3.2, 3.3 (`--detached`), 3.5, and both modes of
  `deploy-session-canister.sh` (an upgrade, a re-run, a downgrade replacing the snapshot, the
  refusal at two snapshots, and admin calls answering `Ok` and `Err`). The other flags were
  checked against icp's help and sources: `settings update`, `top-up`, `cycles mint`, `logs` and
  `snapshot restore`.

## 3. Creating the canister

Do this once per target (staging, prod). The canister is useless until the key check is
published ([4.3](#43-publish-the-key-check)) and the nodes are enabled ([5.2](#52-enable)).

### 3.1 Choose the subnet

- **Cost.** Use an application subnet. The cycle estimate assumes a 13-node subnet; a 34-node
  subnet costs about 2.6 times more.
- **Trust.** The canister's state is visible to the node operators of its subnet. Without the
  keyring they still cannot open a record.
- **Record the choice.** Write down the subnet id (the ICP dashboard lists the subnets): every
  later procedure assumes this one canister. `--subnet` below pins it.

<!-- TODO(reconcile): ownership decision. Which subnet staging and prod use (design record, 13 item 12). -->

### 3.2 Generate one identity per node

Each node gets its own identity, so that a compromised node can be removed, and its sessions
purged, on its own ([8.6](#86-stolen-node-identity)). For each node:

```sh
umask 077
openssl ecparam -name secp256k1 -genkey -noout -out node-<NAME>.pem
# Read its principal, then drop icp's copy of the key.
icp identity import imcp2-node-<NAME> --from-pem node-<NAME>.pem --storage plaintext
icp identity principal --identity imcp2-node-<NAME>
icp identity delete imcp2-node-<NAME>
```

Note each principal. The PEM goes to its node only ([4.2](#42-deploy-a-keyring-and-an-identity-to-a-node)).
Never make a node identity a controller: a controller can call every `admin_*` method and can
download the canister's state in a snapshot.

- **imcp2 reads this file as is.** It loads the SEC1 `EC PRIVATE KEY` that `openssl ecparam`
  writes (with or without an `EC PARAMETERS` block), and the PKCS#8 key `icp identity export`
  writes, to the same principal icp reports.
- **imcp2 also tells you the principal.** `imcp2 shared-config-check` prints it, a node started
  with the PEM logs it at startup (`node_principal=…`), and its `/version` shows it as
  `shared.node_principal`, so you can check a node's identity without icp.
- **Ed25519 works too:** `openssl genpkey -algorithm ed25519 -out node-<NAME>.pem` (PKCS#8). Not
  P-256: imcp2 refuses an EC key on any curve but secp256k1.

### 3.3 Create and fund the canister

Work in a directory that holds the release's module; no icp project is needed:

```sh
mkdir session-canister-<TARGET> && cd session-canister-<TARGET> &&
  gh release download <TAG> --repo dfinity/imcp2 \
    --pattern 'imcp2-session-canister.wasm.gz*' --pattern imcp2_session.did &&
  sha256sum -c imcp2-session-canister.wasm.gz.sha256 &&
  icp cycles balance -n ic &&
  icp canister create --detached -n ic --cycles 20t --subnet <SUBNET_ID>
```

- **Each command runs only if the one before it succeeded,** even when the block is pasted whole:
  a failed download or digest check stops it before the canister is created and the cycles spent.
  On macOS, use `shasum -a 256 -c` in place of `sha256sum -c`.
- **The balance.** Fund the identity first if it is short:
  `icp cycles mint --cycles 20t -n ic` (from ICP). The create prints `<CANISTER_ID>`.
- **The subnet.** Leave `--subnet` out for an application subnet the IC picks.
- **The fee.** `--cycles` includes the creation fee, so the canister starts slightly below 20 T.
- **Use a release's module.** Then the workflow's admin mode can name that release.
- **Check the digest yourself if you like.** A checkout of the tag rebuilds the module to the same
  digest:

  ```sh
  GIT_SHA=<commit> scripts/build-session-canister-docker.sh <out-dir>
  ```

  The build needs Docker.

### 3.4 Set the freezing threshold and the controllers

```sh
icp canister settings update <CANISTER_ID> -n ic --freezing-threshold 90d
icp canister settings update <CANISTER_ID> -n ic --add-controller <CI_CONTROLLER_PRINCIPAL>
icp canister status <CANISTER_ID> -n ic   # check controllers, freezing threshold, cycles
```

The canister has two kinds of controller:

- **The CI controller.** Generate its PEM as in 3.2. It goes in the environment secret
  `SESSION_CANISTER_CONTROLLER_PEM` and nowhere else.
- **The identity that created the canister.** It stays a controller as the break-glass identity
  for the manual commands in this runbook. Keep it password-protected or in a hardware key, never
  in plaintext on a shared machine.

<!-- TODO(reconcile): ownership decision. Who holds the break-glass controller, and whether there is more than one (design record, 13 item 12). -->

### 3.5 Install with `Init`

The first install is manual. `deploy-session-canister.sh` refuses an empty canister, because it
only upgrades. Run it in the 3.3 directory:

```sh
icp canister install <CANISTER_ID> -n ic --mode install --wasm imcp2-session-canister.wasm.gz \
  --args '(variant { Init = record { authorized = opt vec { principal "<NODE_1_PRINCIPAL>"; principal "<NODE_2_PRINCIPAL>" } } })'
icp canister status <CANISTER_ID> -n ic --public   # Module hash: the release's .sha256
icp canister call <CANISTER_ID> get_status '(record {})' -n ic
```

- **The module as released.** icp installs the `.wasm.gz` byte for byte, so the module hash
  equals the release's `.sha256`, which the workflow's admin mode checks.
- **Typing.** `icp canister install` sends `--args` as written: it does not type them against
  the interface, as a call does. So give every number its type, as Appendix B does:
  `idle_timeout_secs = opt (604800 : nat64)`. An untyped `opt 604800` would arrive as an `int`,
  which the canister reads as `null` inside an `opt`, so that setting would silently keep its
  default.
- **Never reinstall.** Do not run `icp canister install --mode reinstall` on this canister, now
  or later; a wrong `Init` is fixed with `admin_update_config` (6). A reinstall wipes the store
  (records, key checks, retirements) and starts the epoch again at 0. The nodes rebuild their
  mirrors only when the epoch changes, which a reinstall does only if a snapshot load had moved
  it, so they keep the wiped sessions in their mirrors and serve them again once the key checks
  are back, until those grants expire. If a reinstall ever happens, restart every node, so that
  each starts from an empty mirror, or move the fleet to a new canister id.
- **Defaults.** Fields left out of the `Init` record keep their defaults:

  | Field | Default |
  |---|---|
  | `idle_timeout_secs` | 2 592 000 (30 d) |
  | `max_sessions` | 2 000 000 |
  | `max_sessions_per_namespace` | 1 000 000 |
  | `purge_interval_secs` | 60 |
  | `purge_batch` | 2 000 |

  An empty or missing `authorized` admits nobody.
- **Check.** `get_status` should show the list under `config.authorized`, and the release's
  `version` and `git_commit`.
- **After this.** From here on, every change goes through the workflow. The throwaway directory
  is no longer needed.

### 3.6 Configure the GitHub environment

In **Settings → Environments**, create `session-canister-<target>` with:

- **secret** `SESSION_CANISTER_CONTROLLER_PEM`: the CI controller's PEM;
- **variable** `SESSION_CANISTER_ID`: `<CANISTER_ID>`;
- **protection rules:** required reviewers with *Prevent self-review*, and deployment branches
  limited to `main`.

Create the environment, with its rules, before the first run of the workflow for that target. A run
that names an environment which does not exist yet creates it with no rules at all. That run fails
for want of the secret, but the unprotected environment stays behind.

Do not put the PEM in the `staging` environment. It has no reviewers, and every host-deploy job
can read its secrets. Leave `IMCP2_SHARED_CANISTER_ID` on `staging` unset until you enable sharing
([5.2](#52-enable)).

### 3.7 Cycles

- **Provisioning:** 20 T to start, a 90-day freezing threshold, and an alert below 3 T
  ([9.2](#92-alerts)).
- **The estimate:** about 6 to 7 T a month for 8 nodes and 2000 sign-ins a day on a 13-node
  subnet. It excludes the history probe, one management-canister call per timer run (about 43 000
  a month at the 60 s default).
- **The freeze line.** A canister freezes when its balance falls below what it would burn idle
  during the freezing threshold. `icp canister status` shows *Idle cycles burned per day*;
  90 times that is the line.

<!-- TODO(reconcile): staging measurement. The cycles estimate predates any node running against a canister; re-measure it on the staging canister, the history probe included. -->

## 4. Keys

### 4.1 Generate a key and the keyring

```sh
umask 077
printf '%s:%s\n' <KID> "$(openssl rand -base64 32)" > keys.txt
```

**Keyring format.**

- `kid:base64` entries, separated by commas or line breaks. Whitespace around entries is ignored.
- A kid is a decimal number from 1 to 255, and appears once.
- A key is exactly 32 bytes, in standard or URL-safe base64, padded or not.
- **Order is the sealing preference:** a node seals under the first kid whose key check is
  `Verified`.

**Rules.**

- **Every node of a deployment holds the same keyring.** Each target has its own.
- **A kid number is used once.** A retired kid can never be published again, so a new key always
  takes a kid number that was never used.
- **Keep the master copy** in the team's secret store. Never put it in the repository, a GitHub
  secret, a log or a ticket.
  <!-- TODO(reconcile): ownership decision. Name the secret store (design record, 13 item 12). -->

### 4.2 Deploy a keyring and an identity to a node

"Deploy a keyring" in the procedures below means doing this on **every** node. On the staging
host:

```sh
scp keys.txt node-<NAME>.pem <HOST>:      # the SSH path the deploy uses
ssh <HOST>
sudo install -d -m 700 -o root -g root /etc/imcp2
sudo install -m 600 -o root -g root keys.txt /etc/imcp2/keys
sudo install -m 600 -o root -g root node-<NAME>.pem /etc/imcp2/identity.pem   # identity: once per node
shred -u keys.txt node-<NAME>.pem
d="$(sudo mktemp -d /root/imcp2-check.XXXXXXXX)"                          # 2.2
sudo install -m 700 -o root -g root /opt/imcp2/imcp2 "$d/imcp2"
echo "<DIGEST>  $d/imcp2" | sudo sha256sum --check --strict || sudo rm -rf "$d"
sudo env -i IMCP2_SHARED_CANISTER_ID=<CANISTER_ID> \
  IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys \
  IMCP2_SHARED_IDENTITY_PEM_FILE=/etc/imcp2/identity.pem \
  "$d/imcp2" shared-config-check \
  && systemctl show imcp2 -p DropInPaths --value | grep -q 'imcp2\.service\.d/shared\.conf' \
  && sudo systemctl restart imcp2         # 2.1; restarts only once the drop-in is installed
sudo rm -rf "$d"
curl -s http://127.0.0.1:8000/metrics | grep '^imcp2_shared_key_info'
```

- **The digest line** is the gate of 2.2: `<DIGEST>` is the one the last deploy logged. On a
  mismatch it removes the copy, so the check cannot run, imcp2 is not restarted, and root runs
  nothing the service user could have swapped in. Stop there (2.2).
- **The check** prints the node's principal and the keyring's kids and fingerprints, or exits 1
  with the `Error:` line a start would print (2.1). Fix the file before restarting: the credentials
  are read at start, and a restart onto a bad one is an exit loop.
- **The last line** should list the kids of the new keyring ([4.4](#44-verify-on-every-node)).
- **Restarting a node** discards nothing durable. It answers some shared requests with 503 until
  its first sync completes; with several nodes, the load balancer skips it meanwhile. That sync is
  one `get_key_checks` and then the whole feed as update calls, one per 1000 entries (about 2 s
  each). The feed holds the consumed sessions and the tombstones of removed ones, each kept until
  its grant would have expired plus ten minutes, so after a large purge it can hold far more
  entries than there are live sessions. The time to ready grows with it: about 2 s per 1000 feed
  entries, plus a few seconds; `get_status`'s `sessions` plus `tombstones` bounds the count.
  <!-- TODO(reconcile): staging measurement. Measure how long a restarted node takes to become ready, against a store of realistic size. -->

### 4.3 Publish the key check

The key check of a kid is `HKDF-SHA256(key, info = "imcp2/keycheck/v1")`, first 16 bytes. It is
public: it reveals nothing about the key. Print it on a host that holds the keyring, with a
root-owned copy of the binary checked against the last deploy's digest (2.2, *Running the binary
as root*); on a mismatch the copy is removed and the last line runs nothing:

```sh
d="$(sudo mktemp -d /root/imcp2-check.XXXXXXXX)"                          # 2.2
sudo install -m 700 -o root -g root /opt/imcp2/imcp2 "$d/imcp2"
echo "<DIGEST>  $d/imcp2" | sudo sha256sum --check --strict || sudo rm -rf "$d"
sudo env IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys "$d/imcp2" shared-key-check
sudo rm -rf "$d"
```

It reads only the keyring, from `IMCP2_SHARED_KEYS_FILE` or `IMCP2_SHARED_KEYS` by the server's
rules, and makes no network call. It prints one line per kid, in keyring order: the whole Candid
argument of `admin_set_key_check`, with the kid's fingerprint in a Candid comment.

```text
(record { kid = 2 : nat8; check = blob "\79\fb\95\75\ed\18\e1\c5\09\c1\bc\27\e1\a7\e2\77" }) /* fingerprint 79fb9575ed18e1c5 */
(record { kid = 1 : nat8; check = blob "\ea\f4\8e\9d\d7\cc\75\4f\02\7f\54\93\06\d8\6a\2f" }) /* fingerprint eaf48e9dd7cc754f */
```

Every byte of the blob is escaped, so the whole line, comment included, is the argument below as it
stands. A keyring it cannot read exits 1 with `Error: …` (naming the variable or the entry, never a
key); an argument after `shared-key-check` exits 2. Appendix A computes the same lines without the
binary.

Then publish it with the workflow:

| Input | Value |
|---|---|
| `tag` | the release installed now |
| `target` | the canister's target |
| `mode` | `admin` |
| `method` | `admin_set_key_check` |
| `argument` | the printed line, e.g. `(record { kid = 2 : nat8; check = blob "\79\fb\95\75\ed\18\e1\c5\09\c1\bc\27\e1\a7\e2\77" }) /* fingerprint 79fb9575ed18e1c5 */` |

By hand, as a controller: `icp canister call <CANISTER_ID> admin_set_key_check '<the printed
line>' -n ic` (then record it in the journal, 2.3).

What the canister does with it:

- **The same check again changes nothing,** so a journal replay is harmless.
- **A different check for a kid that already has one is refused,** unless the argument says
  `replace = opt true` (add `; replace = opt true` inside the record of the printed line). Left
  out, as printed, it is `null`, which means no.
  - Replace only to correct a wrongly published check.
  - Every node that holds the old key then turns `Mismatch` on that kid.
- **A retired kid is refused** for good.
- **Each change bumps the key-checks version,** which tells the nodes to fetch the checks again.

### 4.4 Verify on every node

The fingerprint of a kid is the first 8 bytes of its key check, in hex. Two nodes show the same
fingerprint exactly when they hold the same key under that kid. On each node:

```sh
curl -s http://127.0.0.1:8000/metrics | grep '^imcp2_shared_key_info'
# imcp2_shared_key_info{fingerprint="79fb9575ed18e1c5",kid="2",sealing="true",state="verified"} 1
```

Across the fleet, in PromQL:

- `count(imcp2_shared_key_info{kid="2",state="verified"})` equals the number of nodes;
- `count by (kid) (count by (kid, fingerprint) (imcp2_shared_key_info)) > 1` returns nothing (no
  kid with two different keys).

| `state` | Meaning | Action |
|---|---|---|
| `verified` | The canister's check equals this node's. | None. |
| `unpublished` | The canister has no check for this kid. | Publish it (4.3), if the kid is meant to be used. |
| `mismatch` | The canister holds a different check. | [8.4](#84-key-drift) |
| `retired` | The kid has been retired. | Remove it from the keyring. |
| `unknown` | This node has never fetched the checks. | [8.3](#83-a-node-is-not-ready) |

### 4.5 Planned rotation

The procedure below rotates from `K1` (kid 1) to `K2` (kid 2). Records keep their keys across a
rotation. A record sealed under kid 1 stays readable while every node still holds kid 1, and no
record lives longer than 31 days.

1. **Publish kid 2's check.** Run `imcp2 shared-key-check` for K2, then `admin_set_key_check` with
   the line it prints for kid 2, as is (4.3). The nodes do not hold K2 yet, so compute the check
   from the new keyring file where you generated it (Appendix A, or `shared-key-check` with
   `IMCP2_SHARED_KEYS_FILE` pointing at that file).
2. **Deploy `1:K1,2:K2`** to every node (4.2). Every node should show
   `imcp2_shared_key_info{kid="2",state="verified"}` (4.4). Nodes still seal under kid 1.
   **Do not go on until every node is verified on kid 2:** a node without K2 answers 503 to
   anything sealed under kid 2.
3. **Deploy `2:K2,1:K1`.** Nodes now seal under kid 2. Check `sealing="true"` on kid 2 on every
   node.
4. **After 31 days,** nothing sealed under kid 1 can still be live:
   1. deploy `2:K2`;
   2. run `admin_retire_kid` with `(record { kid = 1 : nat8 })`.

### 4.6 Emergency rotation

Use this when kid `k` has leaked. Pick a new, never-used kid `n` with a fresh key `Kn` (4.1).

**If the key leaked with a host,** isolate that host before step 1. Whoever controls it gets every
credential deployed to it later, `Kn` included, and a new node identity on the same host changes
nothing.

- Take it out of the load balancer, and shut it down or cut it off the network.
- Remove its identity from the allow-list ([8.6](#86-stolen-node-identity), step 1).
- "Every node" below then means the nodes you trust (with a single host, rebuild it before step
  2). The host rejoins only rebuilt from a clean image, with a new identity (8.6, step 4) and the
  keyring of that moment.
- **The host held the whole keyring,** so every kid in it leaked, not just one: treat each of them
  as kid `k` in steps 3 to 5.

1. **Publish kid n's check:** `admin_set_key_check` with kid n's line, as is (4.3).
2. **Deploy `n:Kn` ahead of the current keyring** to every node, kid k and every other kid it holds
   included: `n:Kn,k:Kk`, or `3:K3,2:K2,1:K1` if kid 2 leaks while 4.5 waits out kid 1. Confirm
   `verified` on kid n everywhere (4.4). A node that drops a kid before it is retired answers 503
   (`missing_key`) to every value still sealed under it, instead of serving it.
   - **The deploy fleet splits during this roll** ([6.5](#65-deploy-fleet)). A restarted node
     presents its peer key under kid n, which the nodes not yet restarted cannot check, so the two
     groups refuse each other's handshakes until the roll ends. A hop to the other group fails
     over or tells the client to retry or upload again, an upload gets copies only in its own
     group, and the holders' messages to the other group wait. Roll quickly, and avoid starting
     long deploys meanwhile. When the incident allows a few more minutes, roll in two steps
     instead, as 4.5 does: `k:Kk,n:Kn` everywhere first (nodes still present kid k), then
     `n:Kn,k:Kk`.
3. **Retire kid k:** `admin_retire_kid` with `(record { kid = k : nat8 })`.
   - Within about 35 s, every node answers 401 to every value sealed under kid k (reason
     `retired_kid`). That is a poll (1 s) seeing the key-checks version move, the replicated
     fetch's debounce (at most 30 s after the previous one), then `get_key_checks` (an update).
   - Clients sign in again, under kid n.
   - The deploy peer channel ([6.5](#65-deploy-fleet)) refuses kid k's keys in the same time,
     on new connections and on each request of an open one: it re-keys with no further step.
   - Deploy records sealed under kid k ([6.6](#66-deploy-records)) stop opening too. A call for
     such a deploy is answered only by the node that ran it; from another node the client is
     told to call again. Each node stores its own results again, under kid n, when it restarts
     in step 5, and seals the pointers to them again, so that a user who signs in anew finds
     them from any node. No purge removes the kid-k copies that are left (another node's
     results it took in, leases): they lapse within 26 h. They hold canister ids and log tails
     of the last day, no credential.
   <!-- TODO(reconcile): staging measurement. The ~35 s is derived from the sync loop's timings; measure it on staging. -->
4. **Purge kid k's records:** `admin_purge_sessions` with this argument (every filter field is
   required, Appendix B):

   ```
   (record { namespace = variant { Any }; kid = variant { Is = (k : nat8) };
             opened_by = variant { Any }; created_from = variant { Any };
             created_to = variant { Any } })
   ```

   This tombstones every record sealed under kid k. With several leaked kids, purge them one at a
   time: a purge started while another runs is refused (`PurgeInProgress`), so wait for
   `purge_job.done` in `get_status` before the next.
5. **Deploy the keyring without kid k:** `n:Kn`, followed by any kid still in use that did not
   leak. In step 2's example that is `3:K3,1:K1`, and kid 1 leaves when its 31 days are up, as in
   4.5, step 4: deploy `3:K3`, then retire kid 1.

**Residual risk:** a session key S already extracted with the leaked key stays valid at Internet
Identity until its grant expires (at most 30 days). imcp2 cannot revoke it.

If the key leaked with a host, the node's identity leaked too: also follow the rest of
[8.6](#86-stolen-node-identity) (its step 1 is done above).

## 5. Enabling, disabling and rolling back imcp2

### 5.1 Before enabling

1. **Have the privacy policy settled first,** for staging as much as for production: the policy
   covers "any pre-release deployments of the same software", and sharing stores sessions in the
   canister. Its shared-session passages (`docs/icp-mcp-privacy-policy-draft.md`, marked *NEEDS
   LEGAL/PRODUCT SIGN-OFF*) need legal and product sign-off, and the served page must say what
   they decided before any deployment it covers turns sharing on.
2. **Ship 0.20.0 with sharing off first,** and run it for at least one release.
   - Every release you might roll back to must already decode `imcp2_dcr1.` client ids, which
     0.20.0 and later do even with sharing off.
   - An older binary does not know these ids, so the clients that registered while sharing was on
     would have to register again.
3. **Create the canister** (3), with every node's principal on the allow-list.
4. **Generate the keyring** (4.1), and **publish its key check** (4.3).
5. **Provision the credentials** on every node (4.2), and **check them there** with
   `imcp2 shared-config-check` (2.1). Sharing is still off, so nothing reads them yet: the check
   is the first thing that does. Compare the principal it prints with the allow-list, and the
   fingerprints with the ones you published.

### 5.2 Enable

On the staging host:

1. **Set the variable.** In **Settings → Environments → staging → Variables**, set
   `IMCP2_SHARED_CANISTER_ID` to `<CANISTER_ID>`. It is normally the same canister as
   `SESSION_CANISTER_ID` on `session-canister-staging`.
2. **Redeploy.** Run `deploy-candidate.yml` from the Actions tab, with the rc tag that staging runs
   now as its `ref` input. The variable takes effect only at a deploy. `deploy.sh` then:
   - checks the credentials' owner, mode and size;
   - ships the new binary beside the running one (`/opt/imcp2/imcp2.new.XXXXXXXX`) and runs its
     `shared-config-check` on the credentials, as root, with the drop-in's variables (2.1);
   - if that fails, stops with the binary's `Error:` line: nothing is installed, and imcp2 keeps
     running, and would restart into, its old binary and drop-in. Fix the file, then redeploy;
   - otherwise installs the binary and the drop-in and restarts imcp2;
   - fails unless systemd loaded the drop-in;
   - reports whether `/ready/shared` answered 200.
3. **Verify:**
   - the deploy log says `shared sessions: /ready/shared -> 200`;
   - `imcp2_shared_up` and `imcp2_shared_ready` are 1;
   - kid states are as in 4.4;
   - `/version` has a `shared` block ([9.4](#94-version));
   - sign in with an MCP client (e.g. `claude mcp add --transport http imcp2 <origin>/mcp`), call
     a tool, and check that `imcp2_shared_resolve_total{result="ready"}` grows while
     `imcp2_shared_unavailable_total` stays flat;
   - watch for unexpected 401s, and check how Claude, ChatGPT and Cursor handle a 503 from `/mcp`.

Users signed in before the restart sign in once more, as after any deploy: legacy sessions live
in process memory. From then on, restarts and deploys no longer sign anyone out: a restarted node
rebuilds its mirror from the canister.

With several nodes:

- **Give every process that serves the same MCP route the same OAuth issuer and II canister.**
  The two define a server's namespace, `SHA-256("imcp2/ns/v1\0" ‖ ii_canister ‖ "\0" ‖
  issuer)[..16]`: the first 16 bytes of the digest, where `ii_canister` is the II canister's
  principal bytes and `issuer` is `{public_url}{mcp_path}`. That is the value
  `get_status.per_namespace` shows and a purge's `namespace` filter takes. Processes that differ
  in either are ready, yet refuse each other's cookies, codes and tokens.
- Enable them all together, after the key check is published.
- Point the load balancer's upstream selection for the MCP routes at `/ready/shared`
  ([9.3](#93-readyshared)), **keeping its affinity** (or the single upstream) until the merge
  below is done on every node.
- **Then merge `oauth-clients.json` across the nodes.** Legacy client ids (`client-…`, issued
  before sharing) live in each node's `/var/lib/imcp2/oauth-clients.json`, and work only on the
  node that issued them until the client registers again. Give every node the union. Merge only
  now: with sharing on, a node registers new clients as `imcp2_dcr1.` ids, which every node
  accepts, and writes nothing to the file, so the files no longer change. Merged earlier, a client
  registered between the copy and the enabling restart would stay on its node, or be overwritten
  by the install. Each file is one JSON object keyed by client id:

  ```sh
  jq -s 'add' node-a.json node-b.json > oauth-clients.json || rm -f oauth-clients.json
  # On every node: imcp2 reads the file at start. A restart signs no one out now.
  sudo systemctl stop imcp2
  sudo install -m 600 -o ec2-user -g ec2-user oauth-clients.json /var/lib/imcp2/oauth-clients.json
  sudo systemctl start imcp2
  ```

  - **A failed merge leaves no file,** so the install fails and the node starts again on the file
    it had. An empty one would start it with no legacy clients (`could not parse …; starting with
    no clients`).
  - **The 10 000 cap** applies when a client registers, by evicting the least recently used. With
    sharing on, nothing registers into the file, so the union is kept whole.
  - **Only then drop the affinity.** Until every node has the union, a legacy id works only on
    the node that issued it, and `/oauth/authorize` on another node answers `invalid_client`.
  - **Except for deploys.** The hosted deploy tools keep their upload tickets, bundles and
    running deploys in the process that minted the ticket, and sharing does not change that. A
    deployment that serves them configures a deploy fleet first (6.5), which routes each hop to
    that process. Without one, it sends every hop of a deploy (the mint, the upload `PUT`,
    `icp_deploy` and its cancellation) to one node, and affinity for the MCP endpoint is not
    enough: the upload is a `curl` the agent runs, perhaps from another machine, carrying only its
    ticket. Route the MCP endpoint and the upload path to one fixed upstream, or run one node.
  - **Staging has one host,** so there is nothing to merge there.

### 5.3 Disable

**With several nodes, change the load balancer first.** With sharing off, a node keeps its
sign-ins in its own memory again, as before sharing: a connect, code, token or session it issued,
and a client that registers with it (in its own `oauth-clients.json`), work on that node only. And
it no longer routes `/ready/shared` (404, [9.3](#93-readyshared)). Before step 1:

- send every hop of a client (`/oauth/register` through `/mcp`) to the same node: restore
  affinity on the OAuth and MCP routes, or route them to a single upstream;
- replace the `/ready/shared` upstream check of 5.2 with the one you used before sharing. Left in
  place, it marks every node down once the redeploy turns sharing off.

Staging has one host, so neither applies there.

1. Delete (or empty) the `IMCP2_SHARED_CANISTER_ID` variable of `staging`.
2. Redeploy as in 5.2. `deploy.sh` runs no `shared-config-check` (there is nothing to check),
   removes the drop-in, and fails if systemd still loads it.
3. Expect every client to sign in once more. A node with sharing off never opens shared values:
   it answers an access token (`imcp2_at1.`) with today's 401, and a code (`imcp2_ac1.`) with
   `invalid_grant`, as any unknown one (the multi-instance test
   `a_server_without_sharing_behaves_as_today_beside_the_fleet`). `imcp2_dcr1.` client ids keep
   working.

The canister keeps its records until their grants expire, and nothing needs doing. To decommission
the node as well:

- remove its principal from the allow-list ([6.3](#63-allow-list));
- `sudo shred -u /etc/imcp2/keys /etc/imcp2/identity.pem` on the host.

### 5.4 Roll back an imcp2 release

- **Staging:** run `deploy-candidate.yml` with an earlier `rc-*` tag (or a full commit SHA) as its
  `ref` input. See [deploy/native/README.md](../deploy/native/README.md), "Rolling back staging".
- **One release back, sharing on:** safe. The codec's two-release rule ships readers one release
  before writers, so the earlier release reads every value the later one wrote.
  - A value in a format a node cannot read answers 503 (reason `newer_format`), never 401.
  - Records live at most 31 days.
- **Never roll back below 0.20.0 once sharing has been on.** Those binaries do not know
  `imcp2_dcr1.` client ids.
- **`imcp2_dcr1.` ids keep working** on any 0.20.0 or later binary, with sharing on or off.
- **Below the release that has `IMCP2_DEPLOY_SHARED_RECORDS`:** turn deploy records off on every
  node first (6.6, *Turning it off*). An older binary does not know the variable and ignores it
  without a warning, so a fleet rolled back with it set is a mixed fleet.

## 6. Configuration changes

Every change is an `admin_update_config` run of the workflow (admin mode).

- **The patch.** Each field you set replaces the current value; fields you leave out stay. The
  whole resulting configuration is validated.
- **A refused patch changes nothing.** It answers `Err` with `err_case = opt variant {
  InvalidArgument }` (code 2) and an `err_str` that names the bound, and the run fails.
- **The current configuration** is in `get_status` (`config`):

  ```sh
  icp canister call <CANISTER_ID> get_status '(record {})' -n ic
  ```

| Field | Default | Allowed |
|---|---|---|
| `authorized` | empty (nobody) | at most 32 principals, none anonymous, no duplicates. **Replaces the whole list.** |
| `idle_timeout_secs` | 2 592 000 (30 d) | 3 600 to 31 536 000 |
| `max_sessions` | 2 000 000 | at least 1 |
| `max_sessions_per_namespace` | 1 000 000 | 1 to `max_sessions` |
| `purge_interval_secs` | 60 | 10 to 3 600 |
| `purge_batch` | 2 000 | 100 to 20 000 |
| `max_deploy_records` | 50 000 | at least 1 (6.6) |
| `max_deploy_bytes` | 1 073 741 824 (1 GiB) | at least 131 072 (6.6) |

### 6.1 Idle timeout

**At the 30-day default the idle purge never fires.** II grants last at most 30 days, so grant
expiry always comes first, and nodes send no activity reports ("touches") at all.

**Lowering it at time T,** e.g. with `(record { idle_timeout_secs = opt (604800 : nat64) })`
(7 days):

1. **The idle floor is set to T.** Nodes learn the new values within about 30 s.
2. **Touches start,** seeded by each session's next request. They run only while the timeout is
   below 2 570 160 s (about 29.75 days): above that, grant expiry always wins.
3. **No session is idle before T + idle + granularity + 300 s.** The granularity is
   `clamp(idle / 48, 5 min, 6 h)`. Activity after T is reported, and activity before T does not
   count, so lowering the timeout logs out no active user.
4. **At its deadline, an idle session gets a tombstone** (reason `idle`). Nodes apply it within
   about 30 s; the session's next request gets 401, and the client signs in again.

| New timeout | Granularity | First idle purges |
|---|---|---|
| 1 h (`3600`, the minimum) | 5 min | T + 1 h 10 min |
| 1 d (`86400`) | 30 min | T + 1 d 35 min |
| 7 d (`604800`) | 3.5 h | T + 7 d 3 h 35 min |
| 14 d (`1209600`) | 6 h | T + 14 d 6 h 5 min |

- **Touches cost update calls.** Each node flushes every 60 s, in batches of at most 2000, and
  reports a session only once its activity has advanced by at least the granularity. A session
  that comes back after a long idle period is reported sooner, on the next round but at most once
  every 5 s per node, so that a put at a cap does not evict it first (6.2).
  `imcp2_shared_touch_backlog` shows what is pending.
- **Raising the timeout** needs no floor: every deadline only moves later.
- **"Within about 30 s"** is the sync loop's timing: a node's 1 s poll sees the new values or the
  tombstone, and the replicated fetch that makes them authoritative runs at most 30 s after the
  previous one (its debounce). `/version` shows what a node holds as `shared.idle_timeout_secs`,
  `shared.idle_floor_at` and `shared.touches_effective`.

### 6.2 Capacity caps and the CapacityExceeded alert

- **Every put needs room under both caps.** Records still in sign-in count too.
- **Eviction.** At a cap, a put evicts at most one record, and only one whose idleness can be
  trusted:
  - it is consumed;
  - touches are in effect (6.1);
  - its grant outlives one more idle span: now + idle + granularity + 300 s + 60 s < grant expiry;
  - it has been idle, measured from the later of its last activity and the idle floor, for at
    least the granularity + 2 × 60 s + 1 h.
- **At the 30-day default nothing can be evicted.** A full store answers `CapacityExceeded`:
  - the node fails the sign-in at redeem with a 503, which the sign-in page shows as "We couldn't
    save your sign-in just now. Wait a moment, then restart from your client.", and logs
    `storing the session record failed` with `reason=capacity_exceeded`;
  - **nobody already signed in is logged out**, but new sign-ins fail until there is room.
- **The 65th namespace is refused** (`CapacityExceeded`). Each pair of II instance and MCP issuer
  is one namespace: staging's `/mcp` and `/mcp-beta` are two.
- **Memory.** A session takes about 450 B with its indexes, so 1 M sessions take about 450 MB. The
  default caps are memory tripwires, not operating points.

**Alert:**

- on growth towards the caps: `max by (ii_instance) (imcp2_shared_canister_sessions)` against
  `max_sessions_per_namespace`, and the sum against `max_sessions`;
- on `imcp2_shared_unavailable_total{endpoint="redeem",reason="capacity_exceeded"}`, which counts
  exactly the sign-ins refused for capacity;
- on `imcp2_shared_canister_calls_total{method="put_session",outcome="canister_error"}`, which
  counts every typed refusal of a put, `CapacityExceeded` included.

<!-- TODO(reconcile): threshold decision. Pick the warning level for growth towards the caps (a fraction of max_sessions_per_namespace and max_sessions). -->

**Response:**

- **Raise the caps,** if stable memory allows:
  `(record { max_sessions = opt (<TOTAL> : nat64); max_sessions_per_namespace = opt (<PER_NAMESPACE> : nat64) })`.
- **Purge what you can identify** with `admin_purge_sessions`, by namespace or by creation time
  ([Appendix B](#appendix-b-candid-arguments)).
- **Lower the idle timeout** (6.1). Eviction becomes possible once touches are in effect, and the
  idle floor delays it: no earlier than the granularity + 2 min + 1 h after the lowering. The
  trade-off: a user who returns to a session idle that long can lose it to a put in the seconds
  before their node reports them, and signs in again (design record 4.5).

### 6.3 Allow-list

`authorized` **replaces the whole list.** Always send the full list you want: read the current one
from `get_status` first.

- **Add a node:** generate its identity (3.2), then send the current list plus its principal:
  `(record { authorized = opt vec { principal "<NODE_1_PRINCIPAL>"; principal "<NODE_2_PRINCIPAL>"; principal "<NEW_NODE_PRINCIPAL>" } })`.
- **Remove a node:** send the list without it.
  - The removed node gets `Unauthorized` on its queries and rejects on its updates. It then stops
    being ready, and the load balancer skips it.
  - Removing a node does not remove its sessions; [8.6](#86-stolen-node-identity) does.
- **An empty list** locks out every node.

### 6.4 Purge timer

- **`purge_interval_secs`** sets how often the timer runs. It also bounds how long a snapshot
  load can go unnoticed when nothing re-arms the timer after it (8.10, step 3's upgrade, or
  `admin_update_config(record {})`).
- **`purge_batch`** bounds the removals per run, and so the instructions one run may spend. When a
  run uses its whole budget with work left, another follows at once. A removal costs about 0.4 M
  instructions (measured in PocketIC), so the default 2000 is about 0.8 B a run, and the maximum
  20 000 about 8 B, under the 40 B a message may use.
- **Raise the batch** if the purge backlog keeps growing ([8.9](#89-purge-backlog)).

### 6.5 Deploy fleet

With several nodes serving one origin, the deploy fleet routes each session's deploy hops to its
home node and copies each upload to the next nodes, so that a deploy works whichever node each
request reaches and outlives its home (design: `docs/scoping-shared-deploys.md`).

- **Settings ([2.1](#21-environment-variables-of-the-imcp2-binary)).** Every node lists every
  node, itself included, under the same names, names itself, and binds its peer listener. Open
  that port to the other nodes. The handshake does not rely on a firewall, but one that admits
  only the nodes' addresses is good practice. The channel is keyed by the keyring: nothing more
  to provision. A fleet node takes up to 36 s to stop (the public drain, which a deploy it relays
  can hold for 25 s, then 5 s for activity reports, 3 s for its hand-backs and 3 s for its peer
  listener, one after the other), so give it `TimeoutStopSec=45` (`deploy/native/README.md`).
- **Checking.** `imcp2 shared-config-check` prints the fleet and this node's peer-key
  fingerprint under each kid. Every node derives every node's key, so a node whose printed
  fingerprints differ from what another node's check prints for the same name and kid holds
  another keyring.
- **Adding or removing a node.** Update every node's list, then restart the nodes one at a time.
  A session moves only if the new node ranks first for it. While the lists differ, a hop may
  reach a node that does not hold its state, and the client is told to upload again.
- **Rolling restarts.** Restart one node at a time, and wait for it to be up (ready) before the
  next. A stopping node hands back the uploads waiting on it at once, and each deploy its stop
  cut short once that deploy has ended, so a retry runs from a copy with no new upload. A node
  comes back without the uploads it held, and nothing copies them again: an upload outlives the
  roll only while one of its holders has not restarted. With 3 copies, restarting any two nodes
  loses no upload, but a roll of every node loses the uploads made before it that are still
  waiting when their last holder restarts; their clients are told to upload again. Before a
  full roll, let the deploys in progress finish if a new upload would cost their clients much.
  With deploy records on (6.6) a node holds its uploads again after its restart, for what is
  left of their five minutes, so a roll loses none that is still within its time.
- **Room.** Each node holds copies of other nodes' uploads: size `MCP_DEPLOY_MAX_STORED_BYTES`
  for about `IMCP2_DEPLOY_UPLOAD_COPIES` times one node's own. A full node is passed over for
  copies (`imcp2_deploy_replica_total{outcome="refused"}`); an upload is never refused for want
  of them (`imcp2_deploy_upload_copies` shows how many each got).
- **A peer down.** `imcp2_deploy_peers_up` drops, and `imcp2_deploy_peer_failures_total` counts
  by reason: `connect` (the process or the port), `handshake` (another keyring, a name not in
  the list, a retired kid, or no key checks fetched yet on either side), `handshake_in` (the
  same, seen by this node's listener). A node that fails is passed over for 30 s and probed
  every 10 s.
- **Deploys waiting on the fence.** A copy is deployed only once every holder above it has
  handed the upload back, restarted, or been unreachable for 60 s. Until then the client is told
  when to retry, and `imcp2_deploy_failover_total{outcome="waiting"}` counts it; `served`
  counts the deploys run from a copy. `unusable` counts refusals because a node answered with
  something other than a state (the client's message names the status): that is no outage to
  wait out, but a node to look at (a version that answers otherwise, a retired kid it presents).

### 6.6 Deploy records

With `IMCP2_DEPLOY_SHARED_RECORDS` on, the nodes share each deploy's record and a lease per
session through the session canister, and keep their uploaded bundles across a restart (design:
`docs/scoping-shared-deploys.md` §7.10). It works with a deploy fleet (6.5) or without one.

**What it changes for clients:**

- **Any node answers for any deploy.** The same `icp_deploy` call made again is answered with
  the deploy's result, or with how far it has got, whichever node it reaches and whichever ran
  the deploy. That holds with no fleet, with `IMCP2_DEPLOY_UPLOAD_COPIES=1`, and while the node
  that ran it is down.
- **A deploy begins once, and a session has one at a time,** on whichever nodes its calls land.
- **A restart costs no new upload,** if the node is back within the upload's five minutes.
- **No deploy begins while the canister cannot be reached**
  ([8.1](#81-canister-stopped-or-unreachable)).

**Enable it in this order.** A node with the setting off neither claims a deploy nor honours a
lease, so a fleet that is half on is no safer than one that is off.

1. **Upgrade the canister** to a release whose module has the deploy-record methods (7.1).
   `get_status` then shows `deploy_records = opt (0 : nat64)`; an older module's answer has no
   such field. That release adds to the interface, so the workflow cannot roll it back (7.2):
   roll forward with a fix instead.
2. **Run a release that knows the setting on every node,** with the setting still off.
3. **Set `IMCP2_DEPLOY_SHARED_RECORDS=1` on every node,** in a drop-in beside the others
   (`deploy/native/README.md`), and restart the nodes one at a time. Add the variable to the
   `shared-config-check` command (2.1) first: it then prints `deploy records: shared through the
   session canister, with a lease per session …`.
4. **Verify:**
   - each node logs `deploy records are shared through the session canister: …` (info) at its
     start, with its `node` name: its name in the fleet, or its principal without one;
   - run a deploy, then make the same `icp_deploy` call through another node: it is answered
     with the first node's result, and `imcp2_deploy_claims_total{outcome="claimed"}` grew on
     the node that ran it;
   - `max(imcp2_shared_canister_deploy_records)` is above 0 at the nodes' next status read
     (every 15 minutes).

**Each node needs an identity of its own** (3.2). A record is its owner's to replace, by the
principal that stored it, so two nodes on one identity could store over each other's.

**A canister without the methods.** A node with the setting on logs, right after its first sync
and every 15 minutes after, `this node shares its deploys through the session canister
(IMCP2_DEPLOY_SHARED_RECORDS), and the canister has no deploy-record methods: …` (error). Every
deploy is refused meanwhile, after 12 s, with "it could not record the deploy with the servers
it shares deploys with". Upgrade the canister (step 1), or turn the setting off on every node.

**The caps.** The canister holds at most `max_deploy_records` (50 000) deploy records and
`max_deploy_bytes` (1 GiB) of them. A deploy stores three: its record, a few KiB to
128 KiB, and a small pointer, both for a day, and its lease while it runs. One that succeeds
leaves another small one for two hours, the word that its upload is used up.

- **At a cap** `put_deploy_records` answers `CapacityExceeded`. No deploy begins, and one that
  runs is interrupted after 75 s in which its record could not be stored.
- **Nothing is evicted, and nothing can be purged.** A result given up early would let the same
  call deploy again. Records lapse by themselves, within 26 h.
- **Alert** on `max(imcp2_shared_canister_deploy_records)` and
  `max(imcp2_shared_canister_deploy_bytes)` against the caps, and on
  `increase(imcp2_shared_canister_events_total{event="deploy_refused"}[15m]) > 0`.
- **Raise a cap** with `admin_update_config` ([Appendix B](#appendix-b-candid-arguments)), if
  stable memory allows.

<!-- TODO(reconcile): staging measurement. The size of a deploy's record, the cycles a deploy costs (design record 4.10) and a warning level for the caps have not been measured. -->

**Rolling restarts** go as in 6.5, with two differences:

- **A node comes back holding the uploads it had,** for what is left of their five minutes. One
  whose deploy was running is held again if the node is back within 35 minutes of that deploy's
  start. Its log says `read the uploads an earlier run left` (info), with how many it holds
  again (`held`) and how many it removed (`left`).
- **A deploy its stop cut short is published as `interrupted` before the process exits,** if
  the canister answers within 5 s, and otherwise at the node's next start. Either way the same
  call through any node is answered with it, and the next call with the returned `canister_ids`
  deploys again with no new upload.

**A node that crashed and stays down.** The other nodes answer `in_progress` for a deploy it was
running for two minutes, then `interrupted` with the canisters it had reported, and a warning
that it may have created more. When the node is back it publishes what the deploy came to, and
that is the answer from then on. Nothing needs doing; bring the node back.

**Turning it off.** Set the variable to `0`, or remove it, on every node, and restart them one
at a time. Until the last one has restarted the fleet is mixed (above). The records in the
canister lapse by themselves within 26 h. A node started with the setting off removes the
uploads it finds, as before.

## 7. Canister upgrades and rollback

### 7.1 Upgrade

Run the workflow with `tag` = the release to install, `target`, `mode` = `deploy`,
`method` = `none`, and an empty `argument`.

1. **The `release` job** (no environment, read-only token) rebuilds the module from the tag. It
   refuses unless the digest equals the release's `.sha256`.
2. **A reviewer approves** the `apply` job.
3. **The `apply` job,** as the controller:
   1. stop;
   2. snapshot, replacing the previous deploy snapshot (it keeps the sealed records of that
      moment, even after the canister purges them, until the next deploy replaces it);
   3. `icp canister install --mode upgrade --args '(variant { Upgrade = null })'`, which refuses
      a module whose interface is not compatible with the installed one;
   4. start;
   5. check the module hash, and that `get_status` reports the tag's commit.

**What the job refuses or skips:**

- **The module is already installed:** nothing is stopped, snapshotted or upgraded.
- **The canister has more than one snapshot:** delete the ones you no longer need with
  `icp canister snapshot delete <CANISTER_ID> <SNAPSHOT_ID> -n ic`.
- **The canister is empty:** the first install is 3.5.
- **A prod deploy of an `rc-*` tag** is allowed, with a warning.

**When something fails after the stop,** the job starts the canister again, on whatever module it
then runs. A failed upgrade keeps the previous module. A run whose runner is lost after the stop
(its machine gone, or the run cancelled or timed out before the job could act) starts nothing:
the canister stays stopped, which the alert on `imcp2_shared_up` 0 on every node catches (8.1).
If the summary says the canister could **not** be started again, or the run has no final
summary at all:

```sh
icp canister start <CANISTER_ID> -n ic
```

**While the canister is stopped:**

- register and authorize work;
- redeem asks the user to retry;
- `/oauth/token` answers 503 within about 8 s;
- `/mcp` works for mirrored sessions, and answers 503 for the others;
- nodes stay ready (`/ready/shared` 200), and `imcp2_shared_up` drops to 0 within 30 s.

<!-- TODO(reconcile): staging measurement. Measure the stop-to-start window of a deploy on staging. -->

**Staging the canister.** The staging host deploys itself on every `rc-*` tag push. The canister
moves only when someone runs the workflow.

- Deploy the candidate's module to staging while you test the candidate.
- Then deploy the promoted `vX.Y.Z` to prod. It is byte-identical to the candidate's module.

The interface only grows: methods are added, records gain only `opt` fields, and returned variants
never gain cases.

<!-- TODO(reconcile): process decision. No rule yet says whether a release may need the canister upgraded before its nodes; decide it with the first interface change. -->

### 7.2 Roll back canister code

**Deploy the previous release** with the workflow (deploy mode, the previous tag). It installs the
previous module with `--mode upgrade`, and stable layouts are append-only, so the older code reads
the newer state. Two kinds of release cannot be rolled back that way; roll forward with a fix
instead:

- **A release that added to the interface.** Before an upgrade, icp checks that the new module's
  interface (its `candid:service`) is a subtype of the installed one's. The interface only grows
  (7.1), so going back fails that check whenever the installed release added a method or a variant
  case to an argument: `Method <name> is only in the expected type`, say. The workflow runs icp with
  no terminal and no `--yes`, so icp refuses rather than asks. Compare the two releases'
  `imcp2_session.did` before dispatching. Do not force it with `--yes` by hand: calls to what the
  older module lacks would then fail.
- **A release that migrated the stable schema.** The older module refuses memory of a schema it
  does not know, and the upgrade fails.
- **Either way the run fails after the stop and the snapshot:** the canister is started again on
  the newer module, and the deploy snapshot now holds the state of that moment, on the newer
  module, in place of the one taken before the last upgrade (8.10, *Which snapshot*).
- **Never load a snapshot to roll back code.** A load rewinds the data too:
  - sessions created since the snapshot are lost;
  - admin changes made since the snapshot are undone.

  Snapshot loads are for [8.10](#810-disaster-recovery-snapshot-load) only.

## 8. Incidents

| Symptom | Section |
|---|---|
| `imcp2_shared_up` 0 on every node | [8.1](#81-canister-stopped-or-unreachable), [8.2](#82-canister-frozen-or-low-on-cycles) |
| `imcp2_shared_ready` 0 on one node, `/ready/shared` 503 | [8.3](#83-a-node-is-not-ready) |
| `key_info` not `verified`, `sealed_rejected_total{reason="kid_drift"}` | [8.4](#84-key-drift) |
| `abs(imcp2_shared_clock_skew_seconds) >= 60` | [8.5](#85-clock-skew) |
| A node identity or host is compromised | [8.6](#86-stolen-node-identity) |
| A key has leaked | [8.7](#87-leaked-key) |
| Sign-ins fail with "We couldn't save your sign-in just now" while the canister is up | [8.8](#88-capacity-exceeded) |
| `imcp2_shared_canister_purge_backlog_seconds` growing | [8.9](#89-purge-backlog) |
| Canister state lost or corrupted | [8.10](#810-disaster-recovery-snapshot-load) |

What clients see, per condition:

| Condition | register, authorize | redeem | token | `/mcp`, mirrored | `/mcp`, not mirrored |
|---|---|---|---|---|---|
| Canister stopped, frozen or down (upgrade windows too) | ok | "couldn't save" (503) | 503 (within 8 s) | ok | 503 |
| Node not allow-listed, or started while the canister was down | authorize redirects with `temporarily_unavailable` | 503 | 503 | 503 | 503; not ready, so the load balancer skips it |
| Wrong key on this node (`Mismatch` for one kid) | sealed under another verified kid; with none, authorize redirects with `temporarily_unavailable` | ok under another verified kid, else 503 | a code under the mismatched kid: 503; others ok | a token under the mismatched kid: 503 (`kid_drift`), never 401; others ok | the same |
| Adopted-session cache full of active sessions | ok | ok | 503 | 503 if not adopted | 503 |
| Store at capacity, default idle timeout | ok | "couldn't save" (503) | ok | ok | ok |
| Snapshot load | ok | ok | ok, but a code whose record was stored before the load was detected and is still unconsumed gets 400 `invalid_grant` ("code expired"), and that sign-in starts again | ok after the resync; a session the load lost, or brought back unconsumed (signed in after the snapshot), gets 401 and signs in again | same |

Each row is a test in the code (`src/shared/failure_matrix.rs`, and the multi-instance suite
through the real routers); the stopped canister was also checked against the real canister in
PocketIC. A frozen canister is in the first row: the IC rejects its queries as well as its updates
(8.2). "retry" and "couldn't save" are what the sign-in page shows: "Sign-in is briefly
unavailable…" before anything was spent, "We couldn't save your sign-in just now…" after.

### 8.1 Canister stopped or unreachable

**Symptoms:**

- `imcp2_shared_up` is 0 on every node;
- `imcp2_shared_canister_calls_total` shows outcomes `reject`, `timeout` or `transport`;
- `imcp2_shared_unavailable_total` climbs at redeem and token;
- mirrored sessions keep working;
- with deploy records on (6.6), no deploy begins: `imcp2_deploy_claims_total{outcome="unavailable"}`
  climbs, and the client is told to call again in a few minutes. A deploy that was running is
  interrupted after 75 s (`imcp2_deploy_lease_lost_total`) and answers `interrupted`, with the
  canisters it created. Its node publishes that result once the canister answers again.

**Check:**

```sh
icp canister status <CANISTER_ID> -n ic   # Status: Running / Stopping / Stopped
icp canister logs <CANISTER_ID> -n ic
```

Also check whether a deploy run is in progress: it stops the canister on purpose.

**Fix:**

- **Stopped outside a deploy:** `icp canister start <CANISTER_ID> -n ic`.
- **Running, with `reject` outcomes on every node:** it may be frozen (8.2).
- **Running but unreachable from every node:** suspect the subnet or the boundary nodes.
- **Down on one node only:** see 8.3.

Nodes need no action. They back off from 1 s to 60 s, keep all their state, and recover by
themselves. Their logs say `fetching the session feed failed` (warn) meanwhile; they stay ready.

### 8.2 Canister frozen or low on cycles

**Frozen:** the balance fell below the freezing threshold.

- The IC rejects every call to it, queries included (`CanisterOutOfCycles`, IC0207: "unable to
  process query calls because it's frozen"), so the nodes see what a stopped canister shows them
  (8.1).
- `imcp2_shared_up` drops to 0 within about 30 s, when the last query that answered is 30 s old;
  the nodes stay ready.
- Sign-ins fail at redeem and token; `/mcp` serves mirrored sessions, and answers 503 for the
  others.
- `icp canister status` shows the balance (*Cycles*) and the threshold.

**Low cycles:** `max(imcp2_shared_canister_cycles)` is below 3 T.

**Fix either one** by topping up. Anyone can, no controller needed:

```sh
icp cycles balance -n ic        # below 20 T? first: icp cycles mint --cycles 20t -n ic (from ICP)
icp canister top-up <CANISTER_ID> --amount 20t -n ic   # from that cycles ledger balance
icp canister status <CANISTER_ID> -n ic                # as a controller: the new Cycles
```

A frozen canister unfreezes once its balance is back above the threshold. Nodes see `up` return
by themselves.

**After a long stop or freeze,** the canister log may show `[ic-cdk-timers] canister_global_timer:
too many concurrent timer calls (250), deferring timer to next round`: the timer library replays
the purge intervals it missed. Each replay only schedules a run, so this is harmless and stops by
itself. Any upgrade re-arms the timer and ends it at once.

### 8.3 A node is not ready

`ready` requires three things since the node started:

- its initial sync completed (the key checks, then a full replicated fetch of the feed);
- it holds a `Verified` sealing kid;
- the canister does not refuse its identity: its queries answered `Unauthorized` **and** its
  updates rejected, or an update answered `Unauthorized`. A reject alone (a stopped or frozen
  canister) does not count.

The load balancer skips a node that is not ready: readiness steers the choice of upstreams, it does
not gate requests. A request that reaches the node anyway gets what the cause allows:

- **Its identity refused:** `/oauth/authorize` sends the client back to its `redirect_uri` with
  `error=temporarily_unavailable` (a 302, or a 503 sign-in page when that redirect cannot be
  sent); every other shared path answers 503.
- **No verified kid:** it issues nothing new (authorize sends the client back with
  `temporarily_unavailable`, and redeem and the token exchange answer 503: they seal), but it
  still serves a token or record that opens under a key it holds and the canister has not
  retired; a value whose key differs from the fleet's answers 503 (`kid_drift`) only when it does
  not open.
- **Only its first sync pending:** served. A code exchanges, and a token resolves through a
  replicated read of the canister (the multi-instance test
  `a_token_exchanged_before_a_nodes_first_page_does_not_outlive_a_snapshot_load`).

`deploy.sh` prints a warning pointing here when `/ready/shared` does not answer 200 within 30 s.

**Start with `/version`** on the node: `curl -s http://127.0.0.1:8000/version | jq .shared`
([9.4](#94-version)). `identity_refused`, `kids[].state`, `synced`, `epoch` and the
`last_*_ok_s_ago` fields tell the cases below apart.

**Not on the allow-list:** `shared.identity_refused` is `true`.

- `imcp2_shared_canister_calls_total{outcome="unauthorized"}` counts its queries;
- `outcome="reject"` counts its updates, which `inspect_message` refuses before the method runs.

Compare the node's principal (`shared.node_principal`, also logged at startup as
`node_principal=…`) with `config.authorized` in `get_status`, then fix the list (6.3). The node
becomes ready by itself once it is listed; no restart is needed.

**No verified kid:** `imcp2_shared_key_info` shows the reason (4.4).

- `unknown` means the node never fetched the checks: the canister is unreachable, or the node is
  refused. Its log repeats `cannot read the session canister's key checks; nothing is sealed until
  then` (warn), with the error.
- `unpublished`: publish the check (4.3). On every node at once right after a snapshot load, the
  load rewound the key checks: replay them from the journal (8.10, step 5).
- `mismatch`: see 8.4.
- `retired`: deploy a keyring without that kid.

When the node has fetched the checks but none of its kids is verified, it logs `no kid of this
node's keyring is verified by the session canister: nothing can be sealed`; once one is, `shared
sessions seal under kid` (info).

**Initial sync pending:** the canister was down when the node started (`shared.synced` is
`false`). The node becomes ready once a full replicated fetch completes; with a large store that
takes a while (4.2).

**Root key not fetched** (local and test networks only, `IMCP2_SHARED_FETCH_ROOT_KEY` on): the log
says `could not fetch the root key; retrying in the background`, and every call fails
verification until a retry succeeds.

### 8.4 Key drift

**Symptoms:**

- one node shows `imcp2_shared_key_info{state="mismatch"}`, or one kid shows two fingerprints
  across the nodes;
- `imcp2_shared_sealed_rejected_total{reason="kid_drift"}` grows.

**Effect:**

- The node seals under another verified kid if it has one; with none, it issues nothing new
  (authorize sends the client back to its `redirect_uri` with `error=temporarily_unavailable`, and
  redeem and the token exchange answer 503).
- A value sealed elsewhere under the drifted kid answers 503 there (`kid_drift`), never 401, when
  it does not open under this node's key. Values that do open, under any key it holds and the
  canister has not retired, are served.

**Find the odd node.** Compare the `fingerprint` labels across the nodes, and with the canister's
check: its first 8 bytes, in hex, are the fingerprint.

```sh
icp canister call <CANISTER_ID> get_key_checks '(record {})' -n ic
```

**Fix the node, not the canister.** Copy the keyring from the master copy, install it (4.2),
restart, and verify (4.4).

- Do not "fix" it with `admin_set_key_check` and `replace = opt true` to match one node. That would
  turn every other node to `Mismatch`.
- `sealed_rejected_total{reason="missing_key"}` means a value under a published kid that this node
  lacks: its keyring is behind. Deploy the full keyring.

### 8.5 Clock skew

`imcp2_shared_clock_skew_seconds` is the node's clock minus the canister's, at the last
replicated read. A positive value means the node is ahead. It includes the reply's latency, so a
small positive value is normal.

- **Why it matters.** The connect cookie's and the code's age tolerate 60 s (`CLOCK_SKEW`); beyond
  that they are judged expired too early or too late. A grant's expiry has no margin: a node judges
  a token's grant by its own clock, so a node ahead ends sessions early by its lead, however small,
  and one behind serves them late by its lag. The alert threshold is not a grace period.
- **When to page.** Page at 60 s. `src/shared/metrics.rs` advises alerting well before that.
  `/version` shows the same value as `shared.clock_skew_s`.
  <!-- TODO(reconcile): threshold decision. Choose the warning threshold below 60 s. -->
- **Fix** the host's time sync: `chronyc tracking` and `timedatectl status`, then restart
  `chronyd` or repair its sources.

### 8.6 Stolen node identity

**What a stolen identity can do:**

- flood `put_session` up to the caps. At a cap, with the idle timeout lowered below the 30 d
  default, each such put can evict an idle session (6.2): those users sign in again, and purging
  its records does not bring theirs back;
- read every record with its metadata (`get_sessions`, `list_changes`): key, timestamps, the
  sealed envelope. Without the keyring an envelope is useless, but a copy kept becomes readable if
  that key ever leaks;
- report activity for any consumed record (`touch_sessions` does not check who opened it), which
  keeps sessions from the idle purge and from eviction, up to their grants' expiry;
- spend the canister's cycles on update calls;
- store deploy records up to their caps (6.6). No node then begins a deploy until they lapse,
  within 26 h, or the caps are raised. It cannot replace or release another node's records.

It cannot consume other users' codes (it lacks their code proof), and it cannot read any session
key (it lacks the keyring).

**If the host itself was compromised,** isolate it first: take it out of the load balancer, and
shut it down or cut it off the network. Whoever controls it has the keyring too, and would get
every credential deployed to it from now on. So after step 1, do [8.7](#87-leaked-key) as well,
on the trusted nodes only (4.6 says how), and give step 4's identity to a rebuilt host, never to
this one as it is.

**Scope it** from `get_status` `callers`: per principal, `opened`, `consumed`, `last_seen_at`.

1. **Remove it from the allow-list,** and add its replacement in the same call
   (`admin_update_config`, the full list without the stolen principal, plus the new one; 6.3).
2. **Purge the sessions it opened** with `admin_purge_sessions`. First look the principal up in
   `get_status` `callers`. The table records at most 1 024 principals, and never forgets one; a
   session opened by a caller it could not record is marked as opened by nobody in particular.
   So if the principal is **not** in a full table, this purge also matches every session such an
   unrecorded caller opened, other nodes' among them, and while it runs it refuses their sign-ins
   it would match (`PurgeInProgress`). It errs towards purging too much: those users sign in
   again. There are no per-caller figures for it either, so the scope above is unknown.

   ```
   (record { namespace = variant { Any }; kid = variant { Any };
             opened_by = variant { Is = principal "<STOLEN_PRINCIPAL>" };
             created_from = variant { Any }; created_to = variant { Any } })
   ```

   - This tombstones every session that node opened at redeem. Those users sign in again.
   - One purge job runs at a time. Starting another meanwhile is refused with `PurgeInProgress`
     (code 30). `get_status` shows `purge_job` and when it is `done`.
   - Activity it reported for other sessions stays: they are judged idle from that report on.
     Purging those is a judgement call (by namespace and creation time, Appendix B); left alone,
     they go at their idle deadline or their grant's expiry.
3. **Check the cycle balance** (`icp canister status <CANISTER_ID> -n ic`, *Cycles*), and top it
   up if the flood drained it (8.2). Check the deploy records too: if `get_status` shows
   `counters.deploy_refused` growing, or `deploy_records` near its cap, raise the deploy caps
   (6.6). The records that identity stored cannot be purged, and lapse within 26 h.
4. **Give the node a new identity** (3.2): install the PEM (4.2), restart, and check `ready`.
   After a host compromise, that is a host rebuilt from a clean image, with the rotated keyring.
5. **If the keyring may leak later,** treat the records as copied. The emergency rotation (4.6)
   ends every session sealed under the current key in imcp2, but it does not revoke anything at
   Internet Identity: a copied record opened with a key that leaks later yields its session key S,
   usable at II until that session's grant expires (at most 30 days: 4.6, *Residual risk*).

### 8.7 Leaked key

Run the emergency rotation, [4.6](#46-emergency-rotation).

### 8.8 Capacity exceeded

See [6.2](#62-capacity-caps-and-the-capacityexceeded-alert). Nobody signed in is logged out, but
new sign-ins fail until there is room.

### 8.9 Purge backlog

`imcp2_shared_canister_purge_backlog_seconds` is the age of the oldest record overdue for
removal. It includes how long a running admin purge job has been running, so it grows during a
large `admin_purge_sessions`. While a job runs, half of each run's `purge_batch` is held back for
it, so routine removals slow down but cannot keep it waiting.

**Check the canister log.** Each run that removed something logs
`purge: <n> processed, more due: <bool>, <instructions> instructions`. A failed history probe logs
`restore probe: canister_info failed: …` or `restore probe: unreadable canister_info reply: …`.

```sh
icp canister logs <CANISTER_ID> -n ic
```

**A failing probe holds the idle purge back.** A run whose history probe fails cannot rule out a
snapshot load it would have detected, so it skips the idle purge (abandoned sign-ins, expired
sessions, tombstone collection and a running admin purge still proceed), and the next run probes
again. While the probe keeps failing, idle sessions due for removal stay, and
`imcp2_shared_canister_purge_backlog_seconds` grows with them. Nothing is lost: the first run whose
probe succeeds purges those still idle (after a snapshot load, that probe first raises the idle
floor to now, 8.10).

**Fix:**

- **The runs keep saying `more due: true`:** raise `purge_batch` (6.4).
- **The log shows `restore probe: …` lines run after run:** the idle purge waits for a probe that
  succeeds. `admin_update_config` with `(record {})` starts a run, and so a probe, at once.
- **No runs at all:** re-arm the timer with `admin_update_config` and `(record {})`, which also
  starts a run at once.

### 8.10 Disaster recovery: snapshot load

Use this only when the canister's state is lost or corrupted and cannot be fixed forward. Never
use it to roll back code (7.2).

**What a load costs:**

- **Sessions created after the snapshot are gone.** Their next request gets 401, and the client
  signs in again. So do sessions signed in after it: the load brings their record back
  unconsumed, and no token is accepted for an unconsumed record.
- **Sign-ins under way when the load is detected start again.** A code whose record was stored
  before the detection and is still unconsumed is refused at the token endpoint (400
  `invalid_grant`, "code expired"), even one never exchanged: the canister cannot tell it from a
  code whose exchange the load undid (design record 4.7). A record the restored store holds
  consumed answers a repeat of the same exchange as it did before; the fence applies only to
  unconsumed ones.
- **Sessions purged or evicted after the snapshot come back** until they are purged again. A
  purge that revoked sessions (a stolen identity's, 8.6, or a leaked key's, 4.6) is undone too, so
  step 5 replays it at once; one still running at the snapshot is undone in part, until it resumes
  and finishes (step 2). For the rest their II grants were still valid, so this is hygiene only.
- **Admin changes made after the snapshot are undone** until you replay them (steps 5 and 8).
- **A key rotation finished after the snapshot drains every node** until its key checks and
  retirements are replayed (step 5). The load restores the snapshot's key list, in which a kid
  published since is `unpublished`. A node whose keyring holds only such kids has no sealing kid
  (4.1), so `imcp2_shared_ready` and `imcp2_shared_up` drop to 0 on it at its next replicated
  fetch; when every node is there, the load balancer marks every upstream down. The restored list
  also un-retires every kid retired since, a leaked one included.
- **An allow-list change made after the snapshot is undone,** so the canister is started with the
  right list (step 3): the restored one would admit again a node identity removed since (a stolen
  one, 8.6), and refuse a node added since.
- **No active user is idle-purged:** a timer run idle-purges only after its history probe
  succeeds, and the first probe after the load sees it and raises the idle floor to now. A run
  whose probe fails skips the idle purge, and the next run probes again. Eviction at a capacity
  cap (6.2) waits for a probe too: a put at a cap evicts only within two purge intervals and a
  minute of one, and the load brings back the snapshot's, so puts at a cap refuse until the first
  probe after the start (unless the snapshot was taken just minutes before the load).
- **Deploy records are as of the snapshot** (6.6). Results stored since are missing until each
  node stores its own again, which it does when it sees the new epoch (step 7). The recovery
  keeps the canister stopped for longer than a lease stands, so every deploy that was running
  through it has been interrupted by its own node (75 s without a renewal), and is published as
  `interrupted` once the canister runs. Until a node has stored its results again, the same
  `icp_deploy` call reaching another node finds no record of that deploy and could begin it
  again: one more reason to lift the block on the MCP paths only after step 7.
- **The timer is not restored.** A load restores the canister's memory but not its system timer,
  so the next purge run would come whenever the timer set before the load fires, up to a pre-load
  purge interval (an hour at most) away. Step 3 re-arms it.

**Which snapshot.** The deploy job keeps exactly one snapshot, replaced by every deploy attempt
that gets as far as its upgrade: taken just before the install, whether the attempt then
succeeds or fails (a failed install, hash check or smoke test).

- **Read its id and time from the canister** (`icp canister snapshot list`, step 1), not from the
  last successful run: a later attempt that failed may have replaced it. The *Snapshot (taken
  before the upgrade)* row is written only once an attempt succeeds, and has no time.
- **Find the attempt that took it,** failed ones included: its log says `snapshot <id> taken`
  with that id. That attempt's *Module before* row, written before the stop, names the module
  the snapshot holds.
- It carries that module: **loading it also rolls the code back** to that release.

**Hold the target for the whole recovery.** Steps 1 and 3 run by hand, outside the workflow's
turn-taking (one concurrency group per target), so nothing else may run on this target from step 1
until step 8 is done. A deploy that overlapped step 3 could start the restored canister before its
allow-list patch, and an admin call made after step 2 would miss the replay list. Before step 1:
let a running run of this target's workflow end, approve no waiting one, and dispatch or re-run
none, deploy or admin, other than this recovery's own replays (steps 5 and 8, one at a time).

Steps:

1. **Note the snapshot's id and time** `T_snap`, and the release whose module it holds (the
   *Module before* of the attempt whose log says `snapshot <id> taken`, as above):

   ```sh
   icp canister snapshot list <CANISTER_ID> -n ic
   ```

2. **Pick the journal entries to replay, before the load:** step 3 sets the allow-list before the
   canister starts, and step 5 replays the key entries as soon as it is back, so have them at
   hand. List the admin journal (2.3), and keep this target's `admin` runs whose apply job
   started after `T_snap`, in any attempt (for a run whose logs have expired, read its archived
   summaries, 2.3): a run created before the snapshot counts if it was approved, or re-run, after
   it.
   Every such run's `updated_at` is after `T_snap`, so check the attempts of those runs. Order the
   entries by that start time; "oldest first" in steps 5 and 8 means this order.
   - **Replay** every run whose last *Outcome* row is `Ok`.
   - **Inspect** a run whose last outcome is `call failed` or `unrecognized reply`, and a run that
     reached its *Admin call* step but has no final outcome (cancelled, timed out, failed, or its
     runner lost): its summary's last *Outcome* row says `submitted`, or it has no *Admin call*
     section at all. `gh run view <RUN_ID> --verbose` lists the steps a run reached. Once icp has
     submitted a call, the IC executes it whatever becomes of the run, so such a call may or may
     not have taken effect: compare its intent with `get_status` and `get_key_checks` now, while
     they still show the state the run left (after the load they show the snapshot's), or simply
     replay it. Here that is safe for every method: the load undoes whatever the call did, so a
     purge has to be made again anyway, and the other methods are idempotent.
   - **Skip** runs that stopped before their *Admin call* step, runs whose outcome is `Err` (the
     canister refused the call), and runs `refused before the call` (2.3). They changed nothing.
   - **Skip** the `admin_update_config(record {})` runs of this procedure (step 4).
   - **Add** any admin call made by hand since `T_snap`.
   - **Count a revocation purge still running at `T_snap`,** though its run started before. A
     deploy takes its snapshot without waiting for `purge_job.done`, so the snapshot can hold a
     job part-way: the load brings back the sessions it removed after `T_snap`, until the job,
     which resumes from where the snapshot left it, reaches them again. One job runs at a time,
     so only the last `admin_purge_sessions` run before `T_snap` that answered `Ok` can be such a
     job, or a later one before `T_snap` that may have been submitted (no final *Outcome*, as
     above): a lost reply does not mean no job started. The journal does not say when any of them
     finished. If such a run is a revocation purge, count it as a revocation since `T_snap` for
     step 3, unless you saw its job `done` before the snapshot was taken (a `get_status` taken
     before `T_snap` whose `purge_job` names its filter and is `done`). It needs no replay: step 5
     waits for it.
   - **Split them:** step 5 replays the `admin_set_key_check` and `admin_retire_kid` entries and
     the **revocation purges** (`admin_purge_sessions` by `opened_by` for a stolen identity, 8.6, or
     by `kid` for a leaked key, 4.6); step 3 sets the allow-list; step 8 replays everything else
     (the rest of the configuration, other purges). `authorized` replaces the whole list (6.3), so
     restoring it takes one list, the one the latest entry that set `authorized` sent; replaying
     older lists, even for a moment, would admit again a node removed since. Note that list, and
     leave `authorized` out of the `admin_update_config` entries step 8 replays.
3. **Load it, and set the allow-list before the canister runs anything.** Upgrade the stopped,
   restored canister in place to the module it now runs, with an `Upgrade` patch for
   `authorized`. That replaces the snapshot's allow-list before the first message, and re-arms the
   purge timer with a run scheduled at once, which a load alone does not. Both blocks run in a
   fail-fast subshell (`set -e`): the first command that fails ends it, so nothing after it runs,
   even when pasted whole. First stop and load:

   ```sh
   ( set -e
     icp canister stop <CANISTER_ID> -n ic
     icp canister snapshot restore <CANISTER_ID> <SNAPSHOT_ID> -n ic
     icp canister status <CANISTER_ID> -n ic --public )
   ```

   Go on only if it printed the status, and its *Module hash* is the one step 1 noted (*Module
   before*). Then fetch that release's module, check its digest, upgrade, and only then start,
   never with the snapshot's allow-list:

   ```sh
   ( set -e
     gh release download <TAG> --repo dfinity/imcp2 --pattern 'imcp2-session-canister.wasm.gz*' \
       --clobber
     sha256sum --check imcp2-session-canister.wasm.gz.sha256
     icp canister install <CANISTER_ID> -n ic --mode upgrade --wasm imcp2-session-canister.wasm.gz \
       --args '(variant { Upgrade = opt record { authorized = opt vec { <ALLOW_LIST> } } })'
     icp canister start <CANISTER_ID> -n ic )
   ```

   - **`<ALLOW_LIST>`:** the list the latest entry since `T_snap` that set `authorized` sent (step
     2), else the current one.
   - **Fence instead** when step 2 found revocations since `T_snap` (a removed identity, a
     revocation purge, one running at `T_snap` included, a retirement): give
     `authorized = opt vec {}`.
     - No node can then read anything from the canister, so none can learn a session the load
       brought back. Their mirrors still hold the tombstones of the revocations made before the
       load, so a revoked token keeps getting 401.
     - Each node keeps serving its mirror until it notices the refusal, within about 30 s. From
       then on it is not ready and answers 503 on the shared paths, an outage of the shared paths
       for the length of step 5.
     - While the fence holds, the load balancer need not block anything. What matters is the
       end: restore the list only once every revocation purge is `done` (step 5), and **block
       the shared paths at the load balancer before you restore it.**
     - **Why the block.** Once the list is back, each node reads the new epoch and resyncs: it
       drops its mirror, the pre-load tombstones with it, and fetches the feed again from the
       start. It is ready again as soon as the canister stops refusing it, before that rebuild
       has reached the replayed purges' tombstones. Meanwhile a token the mirror does not hold is
       looked up with a query, and a lying query replica can answer with the genuine record a
       revocation purge removed: the node would serve that token until its rebuild reaches the
       tombstone. Readiness alone does not show the rebuild is done. Lift the block only once
       every serving node reports the new epoch and `shared.synced = true` (step 7).
     - **What a replayed purge cannot remove:** a session created and revoked between `T_snap`
       and the load. The restored store does not hold it, so the replay leaves no tombstone for
       it, and once a node resyncs its mirror holds none either: a lying query replica that kept
       the sealed record can replay it, and its token then works until the grant expires or II
       reports the grant gone (design record 9.2). Where such a revocation must hold (a stolen
       identity's sessions, say), retire the kid those sessions were sealed under as well (the
       emergency rotation, 4.6), and keep the shared paths blocked at the load balancer until
       every node that still holds that kid reports it `retired` in `imcp2_shared_key_info`
       (4.4); a node whose keyring no longer holds it cannot open a record under it at all. A
       record under a retired kid then opens on no node.
     - Without revocations, the plain list is enough.
   - **`install_code` may be rate limited** right after the restore (`Canister … is rate limited
     because it executed too many instructions in the previous install_code messages`). The
     subshell then ends before the start, so the canister stays stopped: run the second block
     again after a few minutes (`--clobber` lets it download again). Rehearsed on a local icp
     network: icp runs the upgrade although the module is the same, `post_upgrade` applies the
     patch before the start, and the first run after the start detects the load.
   - Record this install in the incident notes as an admin-journal entry (2.3).
4. **Check that the first run probed the history:** `get_status` shows the new `epoch` (step 6).
   - That run's history probe sees the `load_snapshot` change. It sets
     `epoch = max(epoch + 1, now_ns + change count)` and `idle_floor_at = now`, and adds 1 to
     `restores_detected`.
   - A run whose probe fails skips the idle purge (nothing is judged idle on the snapshot's
     stale activity times), and the next run, within `purge_interval_secs`, probes again.
   - **Step 3's upgrade is not optional.** It is the only way to replace the snapshot's
     allow-list before the canister serves anything: a stopped canister takes no calls, and once
     it runs, the restored list admits again an identity removed since, and the sessions the
     load brought back are served until the revocations are replayed. So if the canister was
     started without it, stop it again and do step 3. `admin_update_config(record {})` re-arms
     the timer as the upgrade does, but changes no list: it is no substitute for step 3.
5. **Replay the key checks, retirements and revocation purges right away,** before the checks
   below: the `admin_set_key_check` and `admin_retire_kid` entries of step 2, oldest first, with
   the same argument, and `tag` = the release now installed. They are idempotent. A purge job the
   snapshot held part-way resumes by itself (`get_status` shows `purge_job` with a `started_at`
   before `T_snap` and `done = false`), and refuses a new purge with `PurgeInProgress` until it
   is `done`: wait for it first. Then start the revocation purges step 2 picked, one at a time
   (wait for `purge_job.done` in `get_status` before the next). If step 3 fenced the canister,
   restore the allow-list last, once they are done, and with the shared paths blocked at the load
   balancer until step 7 shows every node synced (step 3, *Why the block*): `admin_update_config`
   with `(record { authorized = opt vec { … } })` and the list step 3 would have used
   (Appendix B).
   - **Until then, a key rotation finished since `T_snap` takes every node down.** The restored
     key list is the snapshot's, so a kid published since is `unpublished` in it. A node that
     holds no kid the snapshot verified has no sealing kid (4.1): at its next replicated fetch,
     which re-reads the key checks, `imcp2_shared_ready` and `imcp2_shared_up` drop to 0, on
     every node at once. The *Node not ready* and *Canister unreachable* alerts fire, and the load
     balancer marks every upstream down. Within about 35 s of the replay (as in 4.6 step 3) the
     nodes read the key checks again and come back, without a restart.
   - **Replaying first also closes a hole.** The restored list un-retires every kid retired since
     `T_snap`. A node that still holds such a kid (an emergency rotation before its step 5, 4.6)
     would accept values under it until the retirement is replayed, and seal under it too when no
     earlier kid of its keyring is verified, as kid n is not if its check was published since.
   - **Step 3 closed the allow-list's hole.** The restored allow-list is the snapshot's: it would
     admit again a node identity removed since `T_snap` (a stolen one, 8.6), which could read the
     records and flood `put_session`, and refuse a node added since. The upgrade's patch replaced
     it before the canister ran a message.
   - **And replaying the revocation purges.** The load brought back the sessions they removed,
     and every node mirrors them again at its resync: until the purge runs again, their tokens
     work, unless step 3 fenced the canister.
6. **Check the canister:**
   - its log shows
     `restore check: the canister history shows a snapshot load; epoch <a> -> <b>, idle floor raised to now`;
   - `get_status` shows the new `epoch` and `counters.restores_detected`.
7. **Check every node** (within about 30 s, its next replicated fetch):
   - `/version` `shared.epoch` equals the new epoch, and `imcp2_shared_epoch` does too, to about
     ±256: epochs are nanosecond-sized after a load, and Prometheus stores values as float64;
   - `imcp2_shared_resyncs_total{reason="epoch"}` went up by 1, and the log says `the session
     canister's epoch changed (a snapshot load); rebuilding the mirror`. A node (re)started during
     the restore, whose first replicated page already carried the new epoch, had no epoch to
     change: it counts no `epoch` resync and logs no such line, but
     `imcp2_shared_resyncs_total{reason="first_page"}` if requests had mirrored anything before
     that page (9.1), and nothing otherwise. Its `imcp2_shared_epoch` is what shows it caught up;
   - `imcp2_shared_ready` is 1 (a node that dropped before step 5 is back within about 35 s of
     it), and `shared.synced` is `true` again once the rebuild is done. A fenced canister keeps
     every node not ready until step 5 restores the list; then they come back with no restart
     (8.3). After a fence, lift the load balancer's block on the shared paths only once every
     serving node shows the new epoch and `shared.synced = true`;
   - with deploy records on (6.6), the log says `published the deploy results kept here` (info),
     with how many (`results`) and how many got no answer (`failed`), a few seconds after the
     node saw the new epoch. Those are tried again, after 1 s and then with growing pauses up
     to a minute, and the line comes again each time until `failed` is 0. A node that held no
     result of its own logs nothing.
8. **Replay the rest** of step 2's entries (the rest of the configuration, other purges), oldest
   first, with the same method and argument (an `admin_update_config` entry without its `authorized`
   field, which step 3 or 5 restored; one that set nothing else is done), and `tag` = the release
   now installed.
   - Purges run one at a time: wait for `purge_job.done` in `get_status` before the next.
   - **Bound each replayed purge to `T_snap`:** its `created_to` becomes
     `variant { Is = (<T_SNAP> : nat64) }` (`T_snap` in Unix seconds), or stays the original's when
     that is earlier; its other fields stay as they were. Skip a purge whose `created_from` is
     after `T_snap`: the restored store holds nothing it matches, and bounded, its interval would
     be empty, which `admin_purge_sessions` refuses (`InvalidArgument`). The load brought back only sessions
     created by `T_snap`, and by now the nodes store new sign-ins again: replayed unbounded, the
     purge would remove those too, and refuse matching sign-ins while it runs. (The revocation
     purges of step 5 run while the canister is fenced, so nothing new is stored then.)
9. **Redeploy when ready.** Once the cause is understood, deploy the release you want (7.1). That
   deploy replaces the loaded snapshot with one of the restored state.

**Snapshots taken by hand.** Take them only with the canister stopped
(`icp canister snapshot create <CANISTER_ID> -n ic`), and with no run of this target's
workflow in progress from the stop until the canister is started again. The workflow's own runs
take turns (one concurrency group per target), but a snapshot taken by hand is outside that
turn: an admin run whose apply job started before the snapshot could submit its call after the
restart, and step 2, which counts only apply jobs started after `T_snap`, would leave that call
out of the replay. Before you stop the canister, let the running run end, approve no waiting one
and dispatch or re-run none until the canister runs again. Delete such snapshots before the next
deploy, which refuses to run with more than one snapshot. Each snapshot is about the size of
stable memory: about 128 MiB for an empty canister.

## 9. Monitoring

### 9.1 Metrics

Each node serves these at `/metrics` on its own port. Caddy answers 404 on the public origin.

| Series | What it tells you |
|---|---|
| `imcp2_shared_up` | 1 while an update-path call succeeded within 360 s, a query within 30 s, and a verified sealing kid exists. Catches a frozen canister. (With a longer `replicated_interval` or poll interval than the defaults, the windows stretch to the interval + 60 s and two polls.) |
| `imcp2_shared_ready` | Node-local readiness (8.3). It stays 1 through canister-wide outages and resyncs, so the load balancer never drains every node at once. The exception is a snapshot load older than a key rotation: the restored key checks leave no verified sealing kid, and it drops to 0 on every node until they are replayed (8.10, step 5). |
| `imcp2_shared_canister_calls_total{method,mode,outcome}`, `…_call_duration_seconds{method,mode}` | Every canister call, under the name of the method called: `mode` is `query` (the hint twins `get_sessions_non_replicated`, `list_changes_non_replicated` and `get_deploy_records_non_replicated`), `replicated` (a read sent as an update: `get_sessions`, `list_changes`, `get_key_checks`, `get_status`) or `update` (a write, `put_deploy_records` among them); `outcome` is `ok`, `unauthorized`, `canister_error`, `timeout`, `transport`, `reject` or `decode`. |
| `imcp2_shared_cursor`, `imcp2_shared_head`, `imcp2_shared_epoch` | Feed position applied by replicated reads, the canister's latest position, its epoch. A lasting gap between `head` and `cursor` means the node is not applying replicated pages. |
| `imcp2_shared_mirrored_records`, `imcp2_shared_adopted_sessions` | Mirror size; sessions opened on this node. |
| `imcp2_shared_resolve_total{result}` | Token resolutions: `ready`, `invalid` (401: garbage, forged, or a retired kid), `gone` (401: purged or absent, authoritatively), `unavailable` (503). |
| `imcp2_shared_sealed_rejected_total{kind,reason}` | Values that did not open. `kind`: `record`, `connect`, `code`, `access_token`. 503 reasons: `kid_drift`, `missing_key`, `newer_format`, `newer_payload`. 401 reasons: `retired_kid`, `unknown_kid`, `bad_seal`, `malformed`, `malformed_payload`, `sid_mismatch`, `wrong_family`, `wrong_purpose`, `bad_base64`, `too_short`, `too_long`. |
| `imcp2_shared_unavailable_total{endpoint,reason}` | Requests answered 503 (or, at `authorize`, sent back with `temporarily_unavailable`) by shared mode. `endpoint`: `authorize`, `redeem`, `token`, `mcp`. `reason` names the cause, e.g. `no_sealing_kid`, `identity_refused`, `kid_drift`, `missing_key`, `capacity_exceeded`, `purge_in_progress` (a running purge refuses the sign-in), `timeout`, `reject`, `transport`, `at_capacity`, `read_budget`, `resync`, and at `token` the exchange budget's `deadline`, `spacing`, `budget`. |
| `imcp2_shared_key_info{kid,fingerprint,state,sealing}` | Always 1, one series per kid of the keyring (4.4). |
| `imcp2_shared_clock_skew_seconds` | 8.5. |
| `imcp2_shared_touch_backlog` | Activity reports pending (only with a lowered idle timeout). |
| `imcp2_shared_resyncs_total{reason}` | Mirror rebuilds. `epoch`: the canister's epoch changed, after a snapshot load. `first_page`: at a node's first replicated page since its start, the mirror already held what requests had read through or exchanged before the node knew the epoch, and it was dropped and fetched again (logged at info). That happens on a start under traffic, not a restore, so no alert watches it. A node (re)started during a restore whose first page already carried the new epoch counts no `epoch` resync, at most this (8.10, step 7). |
| `imcp2_shared_canister_sessions{ii_instance}`, `…_canister_tombstones`, `…_canister_events_total{event}`, `…_canister_cycles`, `…_canister_stable_memory_bytes`, `…_canister_purge_backlog_seconds`, `…_canister_deploy_records`, `…_canister_deploy_bytes` | The canister's `get_status`, read by every node as an update. Every node reports the same values: **aggregate with `max()`**. `event` is one of `opened`, `consumed`, `abandoned`, `expired`, `idle_purged`, `evicted`, `admin_purged`, `tombstones_collected`, `restores_detected`, and, from a canister that has deploy records (6.6), `deploy_stored`, `deploy_removed` (lapsed or released) and `deploy_refused` (calls refused at a cap). The two deploy gauges read 0 from a canister without them. |
| `imcp2_deploy_claims_total{outcome}` | With deploy records on (6.6), each deploy's claim: `claimed` (this node runs it), `begun` (another node had begun it: nothing ran here), `session_busy` (another deploy of the session holds the lease), `unavailable` (no deploy began for want of the canister: 8.1, or a canister without the methods, or its cap). |
| `imcp2_deploy_lease_lost_total` | Deploys this node stopped because it could not keep its session's lease: no renewal for 75 s, or the canister said the lease is another node's. One node alone: its reach to the canister, or a process that stood still. Every node: 8.1. |

In shared mode, `imcp2_live_sessions` and `imcp2_active_sessions` count the sessions adopted **on
this node**: summed over nodes, a client served by several counts several times. There is no
deduplicated deployment-wide count of live or active sessions. The nearest is the canister's count
of stored records, `max by (ii_instance) (imcp2_shared_canister_sessions)`, and it counts more:
sign-ins not yet exchanged for a token, and sessions II has ended, whose local grants close while
their records stay until the grant expires or a purge removes them, which can be weeks.

The canister gauges are read right after a node's first sync, then every 15 minutes (60 s after a
failed read), so they lag the canister by up to that much.

### 9.2 Alerts

| Alert | Condition | Action |
|---|---|---|
| Canister unreachable | `max(imcp2_shared_up) == 0` (every node) | 8.1, 8.2 |
| Node not ready | `imcp2_shared_ready == 0` on a node | 8.3 |
| 503s served | `sum by (endpoint, reason) (rate(imcp2_shared_unavailable_total[5m])) > 0` | by `reason` |
| Unexpected sign-outs | `rate(imcp2_shared_resolve_total{result="gone"}[5m])` well above its baseline, with no purge or retirement under way | check the journal and `canister_events_total` |
| Key drift | `imcp2_shared_key_info{state="mismatch"}` exists, or `count by (kid) (count by (kid, fingerprint) (imcp2_shared_key_info)) > 1` | 8.4 |
| Values not openable here | `rate(imcp2_shared_sealed_rejected_total{reason="kid_drift"}[5m]) > 0`, and the same for `missing_key` and `newer_format` | 8.4; `newer_format` means a rollback past the two-release rule |
| Clock skew | `abs(imcp2_shared_clock_skew_seconds) >= 60` | 8.5 |
| Low cycles | `max(imcp2_shared_canister_cycles) < 3e12` | 8.2 |
| Near capacity | `max by (ii_instance) (imcp2_shared_canister_sessions)` above your warning level for `max_sessions_per_namespace` | 6.2 |
| Puts refused | `rate(imcp2_shared_canister_calls_total{method="put_session",outcome="canister_error"}[5m]) > 0`, or `rate(imcp2_shared_unavailable_total{endpoint="redeem",reason="capacity_exceeded"}[5m]) > 0` | 6.2 |
| Purge falling behind | `max(imcp2_shared_canister_purge_backlog_seconds)` growing over a few purge intervals | 8.9 |
| Restore detected (informational) | `increase(imcp2_shared_resyncs_total{reason="epoch"}[15m]) > 0` | 8.10, steps 2 and 5 to 8 |
| Deploys refused for want of the canister | `sum(rate(imcp2_deploy_claims_total{outcome="unavailable"}[5m])) > 0` | 8.1; 6.6 (a canister without the methods, the caps) |
| A deploy stopped for its lease | `increase(imcp2_deploy_lease_lost_total[15m]) > 0` | 8.1 if on every node; else that node |
| Deploy records near a cap, or refused | `max(imcp2_shared_canister_deploy_records)` or `max(imcp2_shared_canister_deploy_bytes)` above your warning level, or `increase(imcp2_shared_canister_events_total{event="deploy_refused"}[15m]) > 0` | 6.6 |

<!-- TODO(reconcile): staging tuning. Hold durations, the 503 and sign-out baselines and the capacity warning level are not specified by the design; tune them on staging. The 60 s skew and 3 T cycles thresholds are the design's. -->

### 9.3 `/ready/shared`

- **Answers:** `200` with the body `ready` when the node is ready, `503` with `not ready` when it
  is not (`text/plain`, `Cache-Control: no-store`), and `404` when sharing is off.
- **Use it only to select upstreams for the MCP routes,** e.g. Caddy's `health_uri /ready/shared`
  in front of several nodes.
- **Never feed it into a gateway's global health or a host's liveness check.** A node stays ready
  through canister outages on purpose, so that the MCP routes are never drained everywhere at
  once. The one exception: after a snapshot load older than a key rotation, the restored key
  checks leave no node a verified sealing kid, so every node is not ready (and `up` is 0) until
  the key checks are replayed ([8.10](#810-disaster-recovery-snapshot-load), step 5).
- **It is public.** Unauthenticated, like `/version`, and the staging Caddy proxies it with every
  other path; it reveals one bit. `robots.txt` disallows `/ready/`.
- **Staging** has one host behind Caddy, so nothing selects on it there. `deploy.sh` reports it
  after each deploy.

### 9.4 `/version`

With sharing on, `/version` gains a `shared` block with this node's status; with sharing off the
key is absent. Values not known yet are `null`. A node started against a canister it cannot reach:

```json
"shared": {
  "canister_id": "<CANISTER_ID>",
  "node_principal": "<NODE_PRINCIPAL>",
  "up": false, "ready": false, "synced": false, "identity_refused": false,
  "epoch": null, "cursor": 0, "hint": 0, "head": 0,
  "key_checks_version": null, "sealing_kid": null,
  "kids": [
    { "kid": 2, "fingerprint": "79fb9575ed18e1c5", "state": "unknown", "sealing": false },
    { "kid": 1, "fingerprint": "eaf48e9dd7cc754f", "state": "unknown", "sealing": false }
  ],
  "idle_timeout_secs": null, "idle_floor_at": null, "touches_effective": false,
  "clock_skew_s": null,
  "mirrored_records": 0, "final_tombstones": 0, "adopted_sessions": 0, "resyncs": 0,
  "last_update_ok_s_ago": null, "last_query_ok_s_ago": null, "last_replicated_fetch_s_ago": null,
  "instances": ["prod"], "loop_running": true
}
```

| Field | Meaning |
|---|---|
| `node_principal` | This node's identity: the principal the allow-list must hold. |
| `up`, `ready` | As the metrics (9.1). |
| `synced` | The mirror is complete for the current epoch: true once the first complete replicated fetch after a start or a resync is applied. |
| `identity_refused` | The canister refuses this node (8.3). |
| `epoch`, `cursor`, `hint`, `head` | The canister's epoch; the feed position applied from replicated reads, the one polls reached, and the canister's latest. |
| `key_checks_version`, `sealing_kid`, `kids` | The key checks held, the kid new values are sealed under, and each kid of the keyring in sealing order, with its state (4.4). |
| `idle_timeout_secs`, `idle_floor_at`, `touches_effective` | The canister's idle settings as last read, and whether this node reports activity under them (6.1). |
| `clock_skew_s` | 8.5. |
| `mirrored_records`, `final_tombstones`, `adopted_sessions`, `resyncs` | The mirror's size, the deletions held as final, the sessions opened on this node, and the epoch resyncs since start. |
| `last_update_ok_s_ago`, `last_query_ok_s_ago`, `last_replicated_fetch_s_ago` | Seconds since the canister last answered an update-path call, a query, and since the last complete replicated fetch. |
| `instances`, `loop_running` | The servers attached (`prod`, `beta`), and whether the sync loop runs. |

Use the block to check one node quickly, without Prometheus.

### 9.5 Node log lines

What a node logs about shared sessions (unit `imcp2`; never a key, a cookie, a code or a token):

| Level | Line | Meaning |
|---|---|---|
| info | `shared sessions on: the canister's allow-list must hold node_principal` | Startup, with the settings and the node's principal (2.1). |
| info | `shared-sessions keyring: new values are sealed under the first kid, …` | Startup: the kids and fingerprints, in sealing order. |
| warn | `IMCP2_SHARED_CANISTER_ID is unset, so shared sessions are off and these settings are ignored` | Sharing off, with other `IMCP2_SHARED_*` variables set (names only). |
| info | `shared-session sync loop started` / `stopped` | The loop's lifetime. |
| warn | `cannot read the session canister's key checks; nothing is sealed until then` | Startup, until the canister answers (8.3). |
| info | `shared sessions seal under kid` | A kid became the sealing kid. |
| warn | `no kid of this node's keyring is verified by the session canister: nothing can be sealed …` | 8.3, 8.4. |
| warn | `fetching the session feed failed` | A replicated fetch failed; it backs off and retries (8.1). |
| warn | `the session canister's epoch changed (a snapshot load); rebuilding the mirror` | 8.10. |
| info | `shared sessions: the first page of the feed; dropping what was mirrored before the epoch was known` | A start under traffic: `resyncs_total{reason="first_page"}` (9.1). |
| warn | `storing the session record failed` | A redeem's `put_session` failed, with its `reason` (6.2, 8.1). |
| warn | `the shared-session activity reports were not sent within 5s; dropped` | Shutdown: the flush timed out (it only keeps sessions from the idle purge). |
| info | `deploy records are shared through the session canister: a deploy is claimed there before it begins, with its session's lease` | Startup, with deploy records on (6.6), and the `node` name records carry. |
| error | `this node shares its deploys through the session canister (IMCP2_DEPLOY_SHARED_RECORDS), and the canister has no deploy-record methods: …` | At each status read: every deploy is refused until the canister is upgraded (6.6). |
| error | `deploy not begun: it could not be claimed` | A deploy was refused because its claim got no usable answer, with the reason (8.1, 6.6). |
| warn | `a deploy's lease could not be renewed` | A renewal failed; it is tried again every 5 s. |
| error | `a deploy's lease could not be renewed in time: the deploy is interrupted`, or `a deploy's lease is no longer this node's: the deploy is interrupted` | The node stopped its own deploy (`imcp2_deploy_lease_lost_total`). |
| warn | `a running deploy's shared record is behind`, `a deploy's result is not shared yet` | A publish failed; the next one, or a retry, carries it. |
| info | `published the deploy results kept here` | At a start and after a snapshot load: this node's own results, stored again (8.10, step 7). With `failed` above 0, those are tried again and the line repeats. |
| warn | `a deploy result kept here was not taken again`, `a deploy's result was not taken by the other nodes` | The canister answered and stored nothing: a newer state of that record stands there. Not tried again. |
| warn | `a refused deploy is still on record` | The withdrawal of a deploy refused after its claim got no answer; tried again for ten minutes. |
| info | `read the uploads an earlier run left` | Startup: the uploads held again (`held`) and removed (`left`). |

The `session opened` and `session closed` lines are `info` only on the nodes that ran the
sign-in's redeem and token steps (one node, or two when those steps landed on different nodes);
nodes that adopt the session later, to serve `/mcp`, log them at `debug`.

### 9.6 The canister itself

| Command | Who | Shows |
|---|---|---|
| `icp canister status <CANISTER_ID> -n ic --public` | anyone | controllers, module hash |
| `icp canister status <CANISTER_ID> -n ic` | controller | running status, balance, freezing threshold, idle burn, memory |
| `icp canister call <CANISTER_ID> get_status '(record {})' -n ic` | controller, or an allow-listed node | version, commit, config, sessions and tombstones per namespace, head, epoch, idle floor, key checks, per-caller statistics, purge job, counters, purge backlog, cycles, stable memory, deploy records and their bytes |
| `icp canister call <CANISTER_ID> get_key_checks '(record {})' -n ic` | controller, or an allow-listed node | published checks, retired kids, version |
| `icp canister logs <CANISTER_ID> -n ic` | controller | install and upgrade lines, purge runs, restore probes and detections |

The canister has no HTTP interface and no public metrics. The nodes' `imcp2_shared_canister_*`
gauges are the way to watch it continuously.

Its log lines:

- `imcp2-session-canister <version> (<commit>) installed`, or `… upgraded`;
- `purge: <n> processed, more due: <bool>, <instructions> instructions`, one per purge step that
  did something;
- `restore check: the canister history shows a snapshot load; epoch <a> -> <b>, idle floor raised
  to now` (8.10);
- `restore probe: canister_info failed: …` or `restore probe: unreadable canister_info reply: …`
  (that run skips the idle purge, 8.9);
- `[ic-cdk-timers] … too many concurrent timer calls (250), deferring timer to next round`, after a
  long stop or freeze (8.2).

An update call refused by `inspect_message` fails with the trap message `inspect_message: <caller>
may not call <method>` (error code `IC0503`): that is what icp shows when, say, a non-controller
calls an `admin_*` method or a stranger calls `get_status`. Only the three query methods
(`get_sessions_non_replicated`, `list_changes_non_replicated`,
`get_deploy_records_non_replicated`) reach the method from a caller not on the allow-list, and
answer `Err = record { err_code = 1; err_case = opt variant { Unauthorized }; … }`.

Every error is such a record: `err_case` names the case, and `err_code` is a code that keeps its
meaning across releases (listed at the top of the `.did`), which a reader older than the canister
still gets when it shows `err_case = null`.

## Appendix A: a key check without the binary

This prints, for every entry of a keyring file, the same lines `imcp2 shared-key-check` prints
(byte for byte: checked against the binary with the test keyring below):

```sh
cat > keycheck.py <<'EOF'
import base64, hashlib, hmac, re, sys
text = open(sys.argv[1]).read()
for entry in filter(None, (e.strip() for e in re.split(r"[,\r\n]", text))):
    kid, b64 = (part.strip() for part in entry.split(":", 1))
    b64 = b64.replace("-", "+").replace("_", "/")
    key = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
    if len(key) != 32 or not 1 <= int(kid) <= 255:
        sys.exit(f"entry for kid {kid}: expected a kid in 1..=255 and a 32-byte key")
    prk = hmac.new(b"", key, hashlib.sha256).digest()          # HKDF-Extract, empty salt
    check = hmac.new(prk, b"imcp2/keycheck/v1\x01", hashlib.sha256).digest()[:16]
    blob = "".join(f"\\{b:02x}" for b in check)
    print(f'(record {{ kid = {int(kid)} : nat8; check = blob "{blob}" }}) /* fingerprint {check[:8].hex()} */')
EOF
python3 -I keycheck.py keys.txt
```

- **Where to run it:** on the machine where you generated the keyring.
- **What it reads:** only the file named on its command line. Nothing reaches the process list.
- **Why to trust it:** it reproduces the key-check vectors in `src/shared/keys.rs`'s tests. Kid 1
  with the key bytes `0x00..=0x1f` gives `eaf48e9dd7cc754f027f549306d86a2f`, and kid 2 with
  `0x20..=0x3f` gives `79fb9575ed18e1c509c1bc27e1a7e277`: the two lines shown in 4.3.
- **It is more lenient than the binary.** It does not refuse a repeated kid, nor every malformed
  entry the binary refuses. If the binary refuses a keyring, fix the keyring; do not publish the
  script's lines for it.

## Appendix B: Candid arguments

Every argument below was checked to decode into the API crate's types (`imcp2-session-api`), with
placeholders replaced by real values. Numbers carry their type, so an argument also encodes
correctly when nothing types it against the `.did`.

| Purpose | Method | Argument |
|---|---|---|
| First install | (install) | `(variant { Init = record { authorized = opt vec { principal "<NODE_1_PRINCIPAL>"; principal "<NODE_2_PRINCIPAL>" } } })` |
| Upgrade (the workflow) | (install) | `(variant { Upgrade = null })` |
| No change: re-arm the timer, detect a load | `admin_update_config` | `(record {})` |
| Idle timeout 7 days | `admin_update_config` | `(record { idle_timeout_secs = opt (604800 : nat64) })` |
| Allow-list | `admin_update_config` | `(record { authorized = opt vec { principal "<NODE_1_PRINCIPAL>"; principal "<NODE_2_PRINCIPAL>" } })` |
| Capacity caps | `admin_update_config` | `(record { max_sessions = opt (<TOTAL> : nat64); max_sessions_per_namespace = opt (<PER_NAMESPACE> : nat64) })` |
| Purge batch | `admin_update_config` | `(record { purge_batch = opt (<N> : nat32) })` |
| Deploy record caps (6.6) | `admin_update_config` | `(record { max_deploy_records = opt (<RECORDS> : nat64); max_deploy_bytes = opt (<BYTES> : nat64) })` |
| Read the status | `get_status` | `(record {})` |
| Read the key checks | `get_key_checks` | `(record {})` |
| Publish a key check (what `shared-key-check` prints) | `admin_set_key_check` | `(record { kid = <KID> : nat8; check = blob "<16 bytes as \hh escapes>" })` |
| Replace a kid's published check | `admin_set_key_check` | `(record { kid = <KID> : nat8; check = blob "<16 bytes as \hh escapes>"; replace = opt true })` |
| Retire a kid | `admin_retire_kid` | `(record { kid = <KID> : nat8 })` |
| Purge one kid's records | `admin_purge_sessions` | `(record { namespace = variant { Any }; kid = variant { Is = (<KID> : nat8) }; opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })` |
| Purge one node's sessions | `admin_purge_sessions` | `(record { namespace = variant { Any }; kid = variant { Any }; opened_by = variant { Is = principal "<PRINCIPAL>" }; created_from = variant { Any }; created_to = variant { Any } })` |
| Purge one namespace, by creation time | `admin_purge_sessions` | `(record { namespace = variant { Is = blob "<16 bytes as \hh escapes>" }; kid = variant { Any }; opened_by = variant { Any }; created_from = variant { Is = (<UNIX_SECONDS> : nat64) }; created_to = variant { Is = (<UNIX_SECONDS> : nat64) } })` |
| Purge everything (every session, every namespace) | `admin_purge_sessions` | `(record { namespace = variant { Any }; kid = variant { Any }; opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })` |

**Purge filters.**

- A purge removes the live records that match **every** condition. `variant { Any }` places none;
  `variant { Is = … }` requires that value.
- **Every field is required.** Candid drops record fields a type does not declare, so with optional
  fields a misspelled one (`namspace`) would silently have purged more: everything, if it was the
  only one. As required variants, a misspelled tag, or a field missing because it was misspelled,
  is refused by icp before the call is made. Purging everything has to be written out, every field
  `Any`. A misspelled field written beside all five correct ones would still be dropped; the
  workflow refuses it (2.3).
- **While a purge runs, it refuses the sessions it would remove.** A sign-in its filter matches
  fails with "couldn't save" (`imcp2_shared_unavailable_total{endpoint="redeem",
  reason="purge_in_progress"}`) until `purge_job.done`, so a finished purge leaves no matching
  session behind. Revoke what creates them first (the identity, the kid), then purge.
- **Not idempotent.** Once a job is done, the same filter starts a new purge (2.3).
- `kid` is matched against byte 2 of the sealed envelope.
- Namespaces appear in `get_status` `per_namespace`.
- `created_from` and `created_to` are inclusive: they match sessions created at or after, and at or
  before, the given time (`created_at`, Unix seconds). `created_from` must not be after
  `created_to`.
