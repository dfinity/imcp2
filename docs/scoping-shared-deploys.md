# Shared deploys: one node per session's deploy, copies of its upload, an authenticated channel

**Status: design, not implemented.** It follows the shared-sessions stack (#235, #290, #291,
#244; design record `docs/scoping-shared-sessions.md`). Nothing here changes the session
canister or its interface.

## 1. The problem

With shared sessions, several imcp2 processes sit behind a load balancer that is not sticky, and
any request can reach any of them. Sign-ins and tool calls work everywhere, because what they need
is either in the session canister or carried by the client. The hosted deploy flow does not: it
is three requests, and each one needs state that only one process holds.

| Hop | Request | What it needs |
|---|---|---|
| 1 | `icp_deploy_upload` tool call (`crates/imcp2-core/src/deploy/mod.rs`, `UPLOAD_TOOL`) | Mints a ticket into this process's `Uploads` (`Uploads::mint`, `deploy/uploads.rs:539`) |
| 2 | `PUT {mcp_path}/deploy/upload`, authenticated by the ticket alone (`src/deploy.rs`, `upload` at `:727`) | That process's ticket map. The archive is extracted while it arrives into `{state_dir}/deploys/uploads/<upload_id>/`, on that host's disk |
| 3 | `icp_deploy` tool call with `bundle_upload: <upload_id>`, answered over SSE for minutes | That process's upload map and extracted tree, its `DeploySlots` (one deploy per session, N per process; `mod.rs:449`, `for_session` at `:520`), and its `InFlight` map, which is how `notifications/cancelled` stops a deploy (`src/deploy.rs:497`, `cancel_named` at `:619`) |

All of this is per process by construction:

- `Uploads` is "one store per process" (`uploads.rs:435`);
- the state directory carries an exclusive `.lock`, and every start removes leftover uploads;
- tickets and upload ids are 256 random bits (`random_token`, `uploads.rs:871`);
- tickets live 5 min, uploads 5 min (`TICKET_TTL`, `UPLOAD_TTL`, `uploads.rs:103, 106`).

The only id that is the same on every node is the shared session's `sid`: the bearer gate puts
`Bearer::Session(session.sid)` in the request (`src/auth/shared_flow.rs:867`).

With two or more nodes, a hop that lands on a different node from the previous one fails: "unknown
ticket", or "no such upload". The same gap is behind the two Copilot comments on #291 that were
left for later:

- the per-session deploy guard and the process caps can be bypassed across nodes;
- a cancellation that reaches another node does not stop the deploy.

## 2. Why not keep bundles in the session canister

The canister already holds the shared state, so storing bundles there, fetched by sha256, is the
obvious idea. It is **feasible but not advisable** at the sizes in question: 100–300 MB
compressed. Today's hosted caps are a 64 MiB archive and 128 MiB extracted
(`DEFAULT_MAX_UPLOAD_BYTES`, `DEFAULT_MAX_EXTRACTED_BYTES`, `uploads.rs:94, 97`).

**How it would work:**
- An allow-listed node uploads the archive in 2 MiB updates (the ingress message limit).
- They go into a new stable memory (id 13, under the append-only rules of
  `crates/imcp2-session-canister/src/storage.rs`), keyed by `sha256 ‖ chunk index`, and are purged
  by TTL.
- Other nodes read chunks with free query calls and check the whole against the sha256. Content
  addressing makes a single replica's answer safe.

**What it would cost.** Figures for a 13-node application subnet; multiply by about 2.6 on a
34-node subnet.

| | 300 MB bundle | Source |
|---|---|---|
| Ingress messages | about 150 updates of 2 MiB | 2 MiB ingress message limit |
| Cycles to upload | **≈ 0.6 T, about $0.80** | IC cost table: 2,000 cycles per ingress byte, plus 1.2 M per message |
| 50 such deploys a day | ≈ 30 T a day, about $40 a day | Every agent iteration uploads the bundle again |
| The canister's whole session workload today | ≈ 6–7 T a month | design record 4.10 |
| Time to upload | **minutes**; at least about 75 s even with the subnet's entire ingress | Ingress per block of about 4 MiB, *from memory of the subnet settings, not checked* |
| Time to read on another node | 150 free queries | Throughput through the API boundary nodes is *not measured*; rate limits are a risk |
| Storage while held | negligible: 127,000 cycles per GiB-second | IC cost table |

**Why it is the wrong place:**

- **It competes with sign-ins.** An upload can take the subnet's ingress for minutes, while
  `put_session` and `consume_code` run on the same canister and subnet under an 8 s token
  deadline.
- **Cycles and freezing.** Upload traffic would burn far more cycles than everything else the
  canister does. A drained canister freezes sign-ins for the whole fleet.
- **Snapshots and disaster recovery.**
  - The deploy snapshot copies stable memory; that is about 106 MiB for an empty canister today
    (runbook). With bundles it would be GBs, re-created on every deploy.
  - A snapshot load brings old bundles back, and stable memory never shrinks below its peak.
- **Privacy and retention.**
  - A bundle holds user wasm, frontend files and init args, possibly secrets.
  - In the canister they would sit on every node of the subnet and in snapshots: a new category
    for the privacy draft.
  - Sealing them with the keyring fixes the content, not the retention.
- **Blast radius.** A bug or abuse in bulk storage would reach the canister that holds every
  session.
- **The bytes travel twice.** The deploy still pushes every module and asset to the target
  canisters (1 MiB `upload_chunk` calls; the sync plugins). Staging on the IC doubles the IC
  ingress per deploy.
- **Storage alone does not fix the flow.** Tickets, upload ids, the per-session guard and
  cancellation would still be per node.

The nodes can reach each other over the network, which is public. So this design keeps the bytes
on the nodes, and moves the requests instead: each session's deploy hops go to one node, which
copies each upload to two more (§7) so that the upload outlives it.

## 3. Goals and non-goals

**Goals:**
- Every hop of one session's deploy runs on the same node, whichever node the load balancer
  picked.
- An upload outlives its node. Copies on up to two more nodes let its deploy run while any one of
  them is up, whether the upload was waiting or its deploy was interrupted (§7).
- Bundles travel only between the fleet's nodes, over the peer channel: to the home, and from it
  to the nodes that keep copies. They never touch the IC before the deploy itself.
- Node-to-node traffic is mutually authenticated and encrypted over a public network, with
  nothing new to provision: the deployment keyring is the root of trust.
- No change to the session canister, the deploy pipeline (`crates/imcp2-core/src/deploy/run.rs`)
  or the tool contracts. A single node, or sharing off, behaves exactly as today.

**Non-goals:**
- Surviving the loss of the home while an upload is still arriving, or after a ticket is minted
  and before its upload. The client takes a new ticket and uploads again.
- Resuming a deploy mid-way. A deploy retried from a copy starts over.
- A fleet-wide deploy cap. Each node keeps its own `MCP_DEPLOY_MAX_CONCURRENT`.
- Larger bundles (§11), which is separate work.

## 4. Design

### 4.1 Configuration

The first three settings are given together, and only with sharing on
(`IMCP2_SHARED_CANISTER_ID`). `imcp2 shared-config-check` refuses a partial set. The fourth is
optional.

| Variable (ic-gateway flag) | Meaning |
|---|---|
| `IMCP2_DEPLOY_PEERS` (`--mcp-deploy-peers`) | `name=https://host:port,…`: every node's peer endpoint, this node's included. Names are short and stable (`[a-z0-9-]{1,32}`), and identical on every node |
| `IMCP2_DEPLOY_SELF` (`--mcp-deploy-self`) | This node's name in that list |
| `IMCP2_DEPLOY_PEER_LISTEN` (`--mcp-deploy-peer-listen`) | The address the peer listener binds to (§5.6) |
| `IMCP2_DEPLOY_UPLOAD_COPIES` (`--mcp-deploy-upload-copies`) | How many nodes hold each upload, the home included (§7). Default 3; 1 keeps no copies |

With none of them set, nothing below happens.

### 4.2 The session's home node

`home(sid)` is the peer with the highest rendezvous score `SHA-256("imcp2/deploy-home/v1\0" ‖ sid
‖ "\0" ‖ name)`, among the peers not currently marked down (§8):

- every node computes the same answer from the same list, with no shared state;
- adding or removing a node moves only the sessions whose highest score was, or becomes, that
  node;
- the `sid` is the same on every node in shared mode (§1).

### 4.3 Ids that name their nodes

Tickets become `<home>.<64 hex>`, and upload ids name every node that holds the upload, home
first: `<home>.<node>.<node>.<64 hex>` (§7.2), or `<home>.<64 hex>` with no copies.
- `Uploads` gets an optional prefix, used by `random_token`. Node names have no dots, so the last
  part is always the random one.
- The prefix is routing information only, and the random part remains the secret.
- A client that edits the prefix only sends its own request to a node that does not know the
  ticket or upload (403, or "no such upload"), or that refuses to deploy its copy out of turn
  (§7.4).

Routing the later hops by the id they carry, rather than by `home(sid)` again, sends them to where
the state actually is, even if the home moved in between (§8).

### 4.4 What goes where

The routing hooks sit in `dispatch` (`src/deploy.rs:569`), which runs behind the bearer gate,
already reads the JSON-RPC body to tell deploy calls apart (`is_deploy_call`, `:669`) and knows
the session; and in the `upload` handler (`:727`).

| Request | Routed to | Decided by |
|---|---|---|
| `tools/call` of `icp_deploy_upload` | `home(sid)` | the bearer's session |
| `PUT {mcp_path}/deploy/upload` | the node named by the ticket | the `x-deploy-upload-ticket` prefix (there is no bearer on this route) |
| `tools/call` of `icp_deploy` | the first node named by `bundle_upload` that deploys it (§7.4) | the argument's prefix, then each holder's answer |
| `notifications/cancelled` | this node if its `InFlight` holds the id, else every peer that is up (§7.5) | the local map |
| anything else | this node, as today | |

In the steady state every hop of a session therefore runs on its home node, so everything
per-process works unchanged there:
- the per-session guard in `DeploySlots`;
- the upload budget, `InFlight`, progress over SSE;
- the session's delegations (`RefreshingIdentity`). The home adopts the session through the
  forwarded bearer, as any node does.

## 5. The peer channel

A forward crosses the public internet carrying the client's bearer token, and on hop 2 the user's
bundle. Before sending anything, each end must know the other is a node of this fleet: the client
that it reached the intended peer, the server who is calling.

### 5.1 Why not TLS with a pre-shared key

The deployment already shares a secret: the sealing keyring (`IMCP2_SHARED_KEYS_FILE`). TLS 1.3
can authenticate both ends with an external pre-shared key (RFC 8446 §2.2), but:

- **rustls 0.23** (the lock file pins 0.23.46), which imcp2, its HTTP client (reqwest 0.13,
  hyper-rustls 0.27) and the agents use, implements pre-shared keys only for session resumption.
  It has no API for external ones.
- An OpenSSL-based stack could do it, but that brings a second TLS implementation and a C
  dependency into the binary.
- A group PSK also needs care against reflection (RFC 9257). Per-pair identities avoid it.

### 5.2 Keys derived from the keyring: raw public keys

rustls does implement **RFC 7250 raw public keys** for TLS 1.3:
- `rustls/src/manual/features.rs` lists it;
- the resolvers are `AlwaysResolvesClientRawPublicKeys` and `AlwaysResolvesServerRawPublicKeys`;
- verifiers declare `requires_raw_public_keys()`, and
  `rustls::crypto::verify_tls13_signature_with_raw_key` checks a handshake signature against an
  SPKI.

So the keyring can produce TLS keys directly, with no certificates. Each node derives one Ed25519
key per name and kid:

```
seed(kid, name) = HKDF-SHA256(ikm = K[kid], info = "imcp2/peer-tls/v1\0" ‖ name)[..32]
```

- **Key separation.** The `info` label is distinct from every sealing purpose
  (`src/shared/keys.rs`, `subkey` at `:246`), and it gets test vectors next to the existing ones
  (`src/shared/test_vectors.rs`).
- **Encodings.** The private key goes to rustls as PKCS#8 v1, the fixed 16-byte Ed25519 prefix
  plus the seed. The public key goes as the 44-byte Ed25519 `SubjectPublicKeyInfo`.
- **Dependencies.** `hkdf` and `ed25519-dalek` are already in the tree. Both crypto providers in
  the lock file (ring, aws-lc-rs) sign and verify Ed25519 in TLS 1.3.

Since every node holds the keyring, every node can compute every peer's public key. The peers list
needs no pins, and adding a node is a list change only.

### 5.3 The handshake

TLS 1.3 only, raw public keys on both sides, client authentication required.

- **The client** (the forwarding node) presents `seed(kid_s, self)`, where `kid_s` is its sealing
  kid. It accepts the server's key only if it equals `pub(kid, target)` for some kid it holds that
  is not retired. The server is bound to the name it was meant to reach.
- **The server** (the peer listener) presents `seed(kid_s, self)`. It accepts a client key only if
  it equals `pub(kid, name)` for some configured name and some kid it holds that is not retired.
  The matching name is the caller's verified identity, logged and counted.

The candidate set is small (a few kids times a few names), so checking means comparing against
precomputed keys. They are recomputed when the key checks change.

### 5.4 Rotation

Keys follow the keyring's kids:
- **During a rotation** (runbook 4.1–4.6), nodes whose sealing kids differ still connect, because
  each side accepts every kid it holds that is not retired.
- **Once a kid is retired,** keys derived from it are refused everywhere, in the same ~35 s that
  values sealed under it are.
- **The emergency rotation after a host compromise** (runbook 4.6) therefore re-keys the peer
  channel too, with no extra step.

### 5.5 What it guarantees, and what it does not

**Guarantees:**
- Both ends hold the deployment keyring, and each is bound to its configured name. Distinct keys
  per name rule out reflection and misbinding: a node never accepts its own key for another name.
- Confidentiality and integrity of the forwarded request and response, with forward secrecy:
  rustls always uses an (EC)DHE key exchange, so a keyring that leaks later does not open recorded
  traffic.
- A stolen node identity PEM (runbook 8.6) without the keyring cannot join the channel.

**Not guaranteed:**
- Anyone holding the keyring can derive any node's key and act as any node. That is the trust root
  the sealed sessions already have: a keyring holder can read every session record. Node
  identities are not used here, because revoking one (allow-list) is not needed for a holder of
  the keyring anyway.
- A compromised host leaks the keyring. The answer is the emergency rotation (§5.4).

### 5.6 The peer listener

- **A separate listener** at `IMCP2_DEPLOY_PEER_LISTEN`, serving TLS as in §5.3. It is not the
  public MCP listener, which stays behind Caddy or ic-gateway with WebPKI certificates.
- **It exposes only the four deploy hops** of §4.4, on the same paths, and the copy endpoints of
  §7 (`/peer/v1/replicas/…`), which the public listener does not serve. A request there is served
  locally and **never forwarded again**: that is the loop guard, so no marker header is needed. A
  node that will not serve one answers 421 (§7.4) instead.
- **Keepalive.** Both sides of a peer connection send HTTP/2 pings every 10 s, and close the
  connection after 10 s without an answer. So a node cut off from the peer that forwarded a
  request to it sees that request's client go within 20 s. The fence of §7.4 counts on that.
- **`X-Forwarded-For` is trusted only on this listener,** for logs and metrics.
- **Authorization is unchanged.** The home still checks the forwarded bearer, or the ticket,
  itself. The peer channel authenticates the node, never the user.
- A firewall that admits only the peers' addresses is good practice, but the handshake does not
  rely on it.

## 6. Forwarding mechanics

- **Request.**
  - Same method and path; the headers that matter (`Authorization`, `x-deploy-upload-ticket`,
    `Content-Type`, `Accept`, the MCP protocol headers), plus `X-Forwarded-For`.
  - Hop-by-hop headers are dropped.
- **Bodies.**
  - Hop 2's archive is streamed through as it arrives, never buffered.
  - `dispatch` already holds the tool call bodies, within the 4 MiB MCP cap. So hop 3 can be sent
    to one holder after another (§7.4): a holder that will not deploy the upload answers 421
    before it streams anything, and the next one is tried. Holders marked down are tried last.
- **Response.**
  - Streamed back as it comes, the SSE deploy progress included.
  - If the client goes away, the downstream body is dropped, which drops the upstream connection.
    The home's `cancel_on_drop` (`src/deploy.rs:679`) then fires `ClientGone`
    (`deploy/mod.rs:126`) exactly as for a local client.
- **Client.** reqwest 0.13 (already a dependency) with a preconfigured rustls `ClientConfig`:
  - the raw-public-key resolver;
  - the verifier of §5.3;
  - one pooled client per peer.
- **Timeouts.**
  - Connecting, TLS included, must finish within 2 s.
  - On hop 2, the stream is cut after the upload's own idle limit (`UPLOAD_IDLE`, 30 s).
  - Otherwise a forward runs as long as the request it carries: a deploy is bounded by its own
    stop logic, not by the proxy.
- **Shutdown.** A forwarding node that is stopping lets its forwarded streams finish within the
  existing grace, as it does for its own deploys.

## 7. Copies of each upload

With routing alone, an upload lives on one node, its home. A restart of that node, which a rolling
update does to every node in turn, then loses:
- every upload waiting there;
- every deploy running there. Each one ends within `STOP_GRACE`, 20 s
  (`crates/imcp2-core/src/deploy/run.rs:672`), and answers with the canister ids it created. Its
  upload is used up (`take`, `deploy/uploads.rs:700`).

Either way the client uploads the bundle again, which takes minutes at 100–300 MB. So each upload
is also kept on up to two more nodes, and its deploy can run from any of them.

### 7.1 Where the copies go

`IMCP2_DEPLOY_UPLOAD_COPIES` (default 3) is how many nodes hold an upload, the home included.

- The copies go to the next peers in the session's rendezvous order (§4.2) that are up and take
  them. A peer that is full, stopping or unreachable is passed over for the next.
- So when the home goes down, `home(sid)` usually moves to the first copy's node (unless that
  peer was passed over). New tickets and the deploy from the copy then land on the same node.
- **Copies are best effort.** With fewer peers up, or fewer with room, an upload gets fewer
  copies, down to the home's alone. It is never refused for want of them; a metric counts how
  many each upload got (§9).

### 7.2 Making the copies

The home makes them while the archive arrives (hop 2):

1. Once the ticket is spent and room is reserved, the home opens `PUT /peer/v1/replicas/<hex>` on
   each chosen peer. The request carries the session's `sid`, the ranked list of holders and the
   declared length. Its body is the archive, passed on as it arrives.
2. Each peer receives it as the home does (`Uploads::receive`, `uploads.rs:561`), without a
   ticket:
   - extracted as it arrives, within the same limits, its plugins vetted;
   - charged to that node's budget (`MCP_DEPLOY_MAX_STORED_BYTES`);
   - bound to the same session (uploads are bound to the `sid`, `deploy/mod.rs:795`), and
     replacing the session's earlier bundle on that node, as on the home.
   - The copy is *pending*: nothing deploys it yet.
3. Each peer gets an 8 MiB buffer. A peer that falls that far behind the client is cut off, so a
   copy never slows the upload.
4. Both ends hash the archive (sha256) as it passes; nothing hashes it today.
5. Once its own extraction is done, the home waits up to 10 s for the peers' answers. It commits
   each copy whose hash and size match its own (`POST /peer/v1/replicas/<hex>/commit`, with the
   final list of holders), and then answers the client.
6. A pending copy that is not committed within 60 s is removed.

The upload id names the holders that committed, in rank order, home first (§4.3). Every node names
the directory by the random part alone, as today (`remove_leftovers`, `uploads.rs:801`). The `PUT`
answer adds `copies`, the number of holders.

### 7.3 What the holders tell each other

The node that takes an upload for a deploy tells the other holders
(`POST /peer/v1/replicas/<hex>/state`):

| Message | Sent when | The other holders |
|---|---|---|
| `taken` | the deploy starts, and every 60 s while it runs | keep the copy, pinned: it lapses `UPLOAD_TTL` (5 min) after the last `taken`, not after the upload |
| `done` | the deploy ended other than by its node's stop: deployed, failed, cancelled, or its client went | remove the copy. The upload is used up, as on a single node |
| `handed back` | the node is stopping: at once for each upload waiting there, and for each deploy its stop interrupted once that deploy has ended | may deploy the copy (§7.4), for `UPLOAD_TTL` |

Every holder remembers each upload it took, running or done, for as long as a copy of it may live.
So it can answer a peer's "do you hold this upload?" truthfully: `held`, `running`, `done`,
`handed back` or `unknown`. A node that restarted knows nothing, and answers `unknown`. A
holder that learns from `taken` that another node runs the upload does not deploy its own copy
until `handed back`.

A message is sent again until it is delivered or the copy lapses, and `taken` is sent every 60 s
anyway. A copy that never got `done` may be deployed again, but only once the holders above it
are gone (§7.4). That is a second run of a deploy the session asked for again, as if it had
uploaded the bundle again.

### 7.4 Deploying from a copy

**Routing.** On hop 3 the forwarding node sends `icp_deploy` to the holders in the id's order
(§6):
- A holder that will not deploy the upload answers **421 Misdirected Request** with its reason,
  before it streams anything, and the next one is tried.
- When none takes it, the client gets the last reason: "retry in N seconds", or "no such upload;
  upload again".

**The order a holder trusts.** The client can edit the id's order, so a holder ignores it and uses
the ranked list stored with its copy. It deploys from its copy only if every holder ranked above
it is gone. A holder above counts as gone when:
- it answers `unknown` (it restarted);
- it handed the upload back, which a stopping node does only once its own deploy of it has
  ended; or
- this holder has been unable to reach it for **60 s**.

A holder above that answers `held` or `running` is not gone: this one answers 421, and the client
is sent to that holder or asked to retry.

**Why 60 s.** The wait is the fence against a home that is cut off from the network while it runs
the deploy:
- 20 s for peer keepalive (§5.6). A home cut off from the forwarding node sees its deploy's client
  go within that, and `ClientGone` stops the deploy.
- 20 s for `STOP_GRACE`, within which a stopped deploy ends.
- 20 s of margin.

So by the time a copy is deployed, the home's run has ended. The fence does not cover a home
process paused for longer than that (a frozen VM) that then resumes mid-deploy. The per-session
lease (§8) would.

**Running it.** A deploy from a copy runs like any other:
- The node adopts the session through the forwarded bearer.
- The per-session guard, the process cap, `InFlight` and the delegations work as they do on the
  home.
- The node sends `taken`, then `done` or `handed back`, as the home would.

**It starts over.** Canisters the interrupted run created are upgraded, not created again, when
the client passes back the `canister_ids` that run returned. A run cut off by a crash returned
none, so a retry may create some canisters again, as a retry after a crash does today.

### 7.5 Cancellation

`notifications/cancelled` names a request, not an upload, and the deploy may run on any holder.
So a node whose own `InFlight` does not hold the request sends the notification to every peer that
is up. Each one cancels only a request of that session that its own `InFlight` holds.

### 7.6 What the copies cover

| The home… | With routing alone | With copies |
|---|---|---|
| restarts while an upload waits there | upload again | the deploy runs from the first copy at once: the home handed the upload back while stopping, or answers `unknown` once restarted |
| stops during a deploy (a rolling restart) | upload again | retry `icp_deploy` with the same id and the `canister_ids` returned: it runs from a copy |
| crashes during a deploy | upload again | retry: it runs from a copy once the home restarts and answers `unknown`, or after 60 s if it stays down |
| is on a host that goes down | upload again | retry after 60 s |
| dies while the archive is arriving | upload again | upload again (no resumable uploads, and tickets are not copied) |
| ends the deploy, deployed or failed | the upload is used up | the same |

### 7.7 What they cost

- **Traffic between nodes.** The home sends the archive to each copy: (copies − 1) times its size,
  600 MB for a 300 MB bundle. That comes on top of the hop-2 forward when the upload reached
  another node first. Fifty such uploads a day are about 30–45 GB a day.
- **Disk and budget.** Each node also holds copies of other nodes' uploads, about `copies` times
  what it holds alone. Size `MCP_DEPLOY_MAX_STORED_BYTES` for that (§11).
- **CPU.** Each copy is extracted and vetted where it is kept.
- **Time.** An upload is answered once its copies have committed, at most 10 s after the home is
  done. A copy normally keeps pace: the link between nodes is faster than the client's link to the
  fleet.

### 7.8 What remains

- A home paused for longer than the fence (§7.4).
- Copies are placed by name, not by failure domain, so two holders can share a host or a data
  center (§14).
- An upload still arriving when its home goes down is lost, and its ticket with it.

## 8. Failures

| Situation | Effect | Answer to the client |
|---|---|---|
| A peer refuses the connection, times out, or fails the handshake (wrong keyring, unknown name, kid drift) | Marked down for 30 s, counted in `imcp2_deploy_peer_handshake_failures_total{peer,reason}`; `home()` skips it | Hop 1 goes to the next home. Hop 2 to that peer: 503 "the node holding your ticket is unavailable; call icp_deploy_upload again". Hop 3 goes to the next holder (§7.4) |
| A hop names a node not in the peers list (list changed) | | 410 "upload again" |
| The home crashes or restarts | Uploads arriving there are lost (the start removes leftover uploads). Waiting uploads and interrupted deploys survive on their copies | An arriving upload is sent again; hop 3, or the retry of an interrupted deploy, runs from a copy (§7.6) |
| A peer making a copy falls 8 MiB behind the client, or fails | Cut off; the upload goes on with one copy fewer | none: the id lists fewer holders |
| A copy's hash or size differs from the home's, or its commit is lost | Not in the id; removed after 60 s | none |
| Fewer peers than copies are up, or have room | Fewer copies, counted in `imcp2_deploy_upload_copies` | none |
| Every holder of an upload is gone | | "no such upload; upload again" |
| A home that is cut off but alive runs a deploy, and the client retries | The next holder waits until the home has been unreachable for 60 s; the home's deploy has stopped by then (§7.4) | 503 "retry in N seconds" until then |
| A holder can reach the home but the forwarding node cannot | The holder refuses to deploy its copy: the home is up | 503 "retry in N seconds" |
| Two nodes disagree on the peers list | No loop (§5.6). A hop may land on a node that has no such upload | 403 or "no such upload", then upload again |
| Membership changes while a session is mid-chain | The chain's later hops follow their ids (§4.3) and still reach the nodes holding the state | none |
| The client drops a forwarded deploy stream | Upstream dropped, `ClientGone` on the node running it | none (the client left) |

**Residual risk.**
- Around a membership change, one session can briefly have two chains on two nodes, so two
  concurrent deploys of the same project could each create canisters (the #291 concern).
- A home paused for longer than the fence of §7.4 can resume a deploy while a copy runs it too.

The later hardening for both needs no change now:
- a per-session deploy lease in the session canister: a small record with expiry, an additive
  method under the interface's evolution rules;
- whichever node runs a deploy takes it before running, renews it while running, and releases it
  after.

## 9. Operations

- **Provisioning.** Nothing new is secret. The keyring and node identity are provisioned as today
  (runbook 4.1–4.2). Each node needs its name, the peers list and an open peer port.
- **`imcp2 shared-config-check`** (`src/shared_setup.rs`) also validates the peers settings:
  - the names, the URLs (https only), this node in the list, the listen address;
  - the number of copies: at least 1, and a warning when it exceeds the number of peers;
  - it prints this node's peer-key fingerprint per kid, so an operator can match what a peer
    reports.
- **Metrics:**
  - `imcp2_deploy_forwarded_total{route,outcome}`;
  - `imcp2_deploy_forward_seconds{route}` (time to the response head);
  - `imcp2_deploy_peer_handshake_failures_total{peer,reason}`;
  - `imcp2_deploy_peer_up{peer}`;
  - `imcp2_deploy_upload_copies`, a histogram of the holders each upload got;
  - `imcp2_deploy_replica_total{outcome}`: copies committed, cut off, mismatched, lapsed;
  - `imcp2_deploy_failover_total{reason}`: deploys run from a copy, by why the holders above
    were gone, and refusals while the fence waits.
- **Runbook additions:**
  - "Peer down": firewall, port, keyring and name checks;
  - "Adding or removing a node": update every node's list; sessions move as in §4.2;
  - "Rolling restarts": restart one node at a time, and wait for it to be up before the next.
    Every upload then keeps a holder, and deploys interrupted by a restart can be retried from a
    copy;
  - budget sizing with copies (§7.7);
  - the emergency rotation notes that it also re-keys the peer channel.
- **Docs to update with the code:**
  - README's "Deploying a project bundle" (which today says caps are per state directory);
  - `deploy/native/README.md`;
  - the shared-sessions design record §13, an item pointing here.

## 10. ic-gateway wiring

Additions to the follow-up in the design record §14:
- the four `--mcp-deploy-*` flags;
- a peer listener per gateway node, on an address the other nodes can reach;
- the same peers list on every node.

The gateway's public TLS is untouched.

## 11. Bundles of 100–300 MB (separate work)

These are independent of routing, and needed for the sizes in question either way:
- raise `MCP_DEPLOY_MAX_UPLOAD_BYTES` and `MCP_DEPLOY_MAX_EXTRACTED_BYTES` (today 64 and
  128 MiB), and keep the state directory on disk rather than tmpfs;
- raise `MCP_DEPLOY_MAX_STORED_BYTES` with them, and by about the number of copies (§7.7);
- review `MemoryMax=2G` (`deploy/native/imcp2.service:74`), and Caddy's `read_body 30s`
  (`deploy/native/Caddyfile:18`), which already asks a full-size upload for about 2 MB/s;
- forwarding adds the bytes of one archive to a hop-2 upload (client to node, node to home), and
  copies add (copies − 1) more, from the home. That stays inside the provider's network when the
  nodes share a region.

## 12. Code it would touch

| Where | What |
|---|---|
| `src/deploy.rs` | The routing hooks in `dispatch` and `upload`; the peer router (the four hops and the copy endpoints only); trying hop 3 on each holder on 421; cancellations sent to every peer |
| `src/deploy_forward.rs` (new) | The peers list, `home()`, health, the streaming proxy, metrics |
| `src/deploy_replicas.rs` (new) | Placing copies, streaming the archive to them, commit, the holders' messages, the fence |
| `src/shared/peer_tls.rs` (new) | Key derivation, the PKCS#8 and SPKI encodings, the rustls client and server configs, the verifiers |
| `crates/imcp2-core/src/deploy/uploads.rs` | The id prefix; the archive's hash; receiving a copy without a ticket, pending until commit; holder states, pins and what each holder remembers of the uploads it took |
| `src/main.rs`, `src/lib.rs`, `src/shared_setup.rs` | Settings, the peer listener and its keepalive, the config check |
| `src/shared/test_vectors.rs` | The derivation's vectors |

## 13. Test plan

- **Unit tests:**
  - the derivation against fixed vectors;
  - the PKCS#8 and SPKI encodings;
  - `home()` is stable, and moves only one node's sessions when a peer is added or removed;
  - parsing of the peers settings.
- **Handshake tests** (rustls in memory):
  - two named peers connect;
  - a client key outside the list is refused, and so is a server key for another name;
  - a node with a different keyring fails;
  - two nodes on different kids mid-rotation connect;
  - a retired kid's key is refused.
- **Multi-node tests** (three servers, each with a real peer listener on `127.0.0.1:0`):
  - mint, upload, deploy and cancel each sent to a different node end on the home, and the deploy
    streams its progress back through the proxy (deploy pipeline on the existing test doubles);
  - a client dropping the forwarded stream stops the deploy;
  - with copies set to 1, the home down gives 503 "upload again" on hop 3, and a new mint goes to
    the next home;
  - a request on the peer listener is not forwarded again;
  - an unknown or edited id prefix gives 403 or 410.
- **Copies** (the same three servers):
  - an upload gets three holders, and its id names them in rank order;
  - a peer that is slow by 8 MiB is cut off, and the upload succeeds with two holders;
  - a copy whose hash differs is left out of the id, and removed after 60 s;
  - with one peer up, the upload succeeds with fewer copies, and the metric says so;
  - the home stopped after an upload: the deploy runs from the first copy at once;
  - the home stopped during a deploy: it hands the upload back, and a retry runs from a copy
    without a new upload;
  - the home killed during a deploy and restarted: it answers `unknown`, and a retry runs from a
    copy;
  - the home unreachable but alive: the next holder refuses until 60 s have passed;
  - an id with its holders reordered: the copy refuses to deploy while the home holds the upload;
  - `done` removes the copies, and a second deploy of the same id is refused everywhere;
  - a cancellation reaches the node running a deploy from a copy;
  - copies set to 1 behaves as routing alone.
- **The existing suites stay green with the settings unset** (no behaviour change).

## 14. Open questions

1. **The peer port:** one fixed port fleet-wide, or per node in the list? (The list allows either.)
2. **Resumable uploads:** should a later version let an upload cut off by its home going down go
   on at the next home, from where it stopped? Copies cover every later moment (§7.6).
3. **When the per-session lease (§8) becomes worth its interface change:** first sign of duplicate
   canisters, or before production enables sharing? It now closes two residual risks: the
   membership change and the paused home.
4. **Failure domains:** should the peers list carry a zone per node, so that copies go to other
   hosts or data centers first?
5. **The fence's figures:** the keepalive (10 s and 10 s) and the 60 s wait are tunables. A
   shorter keepalive shortens the wait after a host goes down, at the cost of more pings.
