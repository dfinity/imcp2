# Shared deploys: one node per session's deploy, copies of its upload, an authenticated channel

**Status: implemented** (`src/deploy_fleet`, `src/shared/peer_tls.rs`, and the copies in
`crates/imcp2-core/src/deploy/uploads.rs`). It follows the shared-sessions stack (#235, #290,
#291, #244; design record `docs/scoping-shared-sessions.md`). Nothing here changes the session
canister or its interface. Where the code settled a detail differently from the first draft,
this document says what the code does.

## 1. The problem

With shared sessions, several imcp2 processes sit behind a load balancer that is not sticky, and
any request can reach any of them. Sign-ins and tool calls work everywhere, because what they need
is either in the session canister or carried by the client. The hosted deploy flow does not: it
is three requests, and each one needs state that only one process holds.

| Hop | Request | What it needs |
|---|---|---|
| 1 | `icp_deploy_upload` tool call (`crates/imcp2-core/src/deploy/mod.rs`, `UPLOAD_TOOL`) | Mints a ticket into this process's `Uploads` (`Uploads::mint`, `crates/imcp2-core/src/deploy/uploads.rs`) |
| 2 | `PUT {mcp_path}/deploy/upload`, authenticated by the ticket alone (`upload`, `src/deploy.rs`) | That process's ticket map. The archive is extracted while it arrives into `{state_dir}/deploys/uploads/<upload_id>/`, on that host's disk |
| 3 | `icp_deploy` tool call with `bundle_upload: <upload_id>`, answered over SSE for minutes | That process's upload map and extracted tree, its `DeploySlots` (one deploy per session, N per process; `DeploySlots::for_session`, `deploy/mod.rs`), and its `InFlight` map, which is how `notifications/cancelled` stops a deploy (`InFlight` and `cancel_named`, `src/deploy.rs`) |

All of this is per process by construction:

- `Uploads` is "one store per process" (its directory's doc, `deploy/uploads.rs`);
- the state directory carries an exclusive `.lock`, and every start removes leftover uploads;
- tickets and upload ids are 256 random bits (`random_token`, `deploy/uploads.rs`);
- tickets live 5 min, uploads 5 min (`TICKET_TTL`, `UPLOAD_TTL`, `deploy/uploads.rs`).

The only id that is the same on every node is the shared session's `sid`: the bearer gate puts
`Bearer::Session(session.sid)` in the request (`src/auth/shared_flow.rs`).

With two or more nodes, a hop that lands on a different node from the previous one fails: "unknown
ticket", or "no such upload". The same gap is behind the two Copilot comments on #291 that were
left for later:

- the per-session deploy guard and the process caps can be bypassed across nodes;
- a cancellation that reaches another node does not stop the deploy.

## 2. Why not keep bundles in the session canister

The canister already holds the shared state, so storing bundles there, fetched by sha256, is the
obvious idea. It is **feasible but not advisable** at the sizes in question: 100–300 MB
compressed. Today's hosted caps are a 64 MiB archive and 128 MiB extracted
(`DEFAULT_MAX_UPLOAD_BYTES`, `DEFAULT_MAX_EXTRACTED_BYTES`, `deploy/uploads.rs`).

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
  (The tool contract has changed since, in its own right: a deploy now outlives its call, and
  the same call made again follows it. §7.9 says what that changes here; where an earlier
  section and §7.9 differ, §7.9 is what the code does.)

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

The routing hooks sit in `dispatch` (`src/deploy.rs`), which runs behind the bearer gate, reads
the JSON-RPC body to tell the deploy hops apart (`hop_of`) and knows the session; and in the
`upload` handler, in the same file.

| Request | Routed to | Decided by |
|---|---|---|
| `tools/call` of `icp_deploy_upload` | `home(sid)` | the bearer's session |
| `PUT {mcp_path}/deploy/upload` | the node named by the ticket | the `x-deploy-upload-ticket` prefix (there is no bearer on this route) |
| `tools/call` of `icp_deploy` | the first node named by `bundle_upload` that deploys it (§7.4) | the argument's prefix, then each holder's answer |
| `notifications/cancelled` | this node if its `InFlight` holds the id, else every peer (§7.5) | the local map |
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
  (`subkey`, `src/shared/keys.rs`), and it gets test vectors next to the existing ones
  (`src/shared/test_vectors.rs`).
- **Encodings.** The private key goes to rustls as PKCS#8 v1, the fixed 16-byte Ed25519 prefix
  plus the seed. The public key goes as the 44-byte Ed25519 `SubjectPublicKeyInfo`.
- **The keys themselves.** rustls loads the PKCS#8 through its aws-lc-rs provider
  (`any_eddsa_type`), and the signing key gives its own SPKI. No other Ed25519 crate is used.
  The provider is named in the code, not left to rustls: the `e2e` build also compiles ring, and
  with two providers rustls picks none.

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
- **Before the key checks are first fetched,** a node has no sealing kid and knows no
  retirements: it neither presents a key nor accepts one, exactly as it seals nothing then. A
  forward to it fails, the node is marked down, and its hops are served elsewhere.
- **No resumption.** TLS session resumption would skip the verifiers, so it is off on both
  sides; and since a connection outlives the key checks it was made under, each side keeps the
  key the other proved itself with and judges it again by its bytes, under any kid that holds
  them and is still accepted: the listener on every request, the client on every reuse. A key
  no longer accepted gets 421 at the listener, so the node that sent the request tries another
  (an upload, whose ticket names that node, gets 503: ask for a new ticket).

The candidate set is small (a few kids times a few names), so checking means comparing against
precomputed keys. They are derived once, at start, for every kid of the keyring and every name
in the list, both fixed for the life of the process; a change of the key checks changes only
which of them a node presents and accepts.

### 5.4 Rotation

Keys follow the keyring's kids:
- **During a rotation** (runbook 4.1–4.6), nodes whose sealing kids differ still connect, because
  each side accepts every kid it holds that is not retired. A keyring holding the same key bytes
  under two kids derives the same peer keys for both: a key is recognized under any of them still
  accepted, so retiring one does not refuse the other.
- **Once a kid is retired,** keys derived from it are refused everywhere, in the same ~35 s that
  values sealed under it are.
- **A node whose identity the canister refuses** takes no part: it no longer learns retirements,
  so its view of the kids may be stale (a leaked kid retired since would still look good to it),
  and it presents and accepts no key until it is allowed again, as it seals nothing meanwhile.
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
- **It exposes only the four deploy hops** of §4.4, on the same paths, and the fleet's own
  routes (`/peer/v1/health`, and the copy endpoints of §7, `/peer/v1/replicas/…`), which the
  public listener does not serve. A request there is served locally and **never forwarded
  again**: that is the loop guard, so no marker header is needed. Any other JSON-RPC message
  gets 403. A deploy the node does not hold gets 410, and one it holds but may not deploy now
  gets 421 with the reason (§7.4).
- **`Host`.** The transport checks the `Host` (or HTTP/2 `:authority`) against the public URL,
  and a forward is addressed to the peer, so the listener puts the public host back. The node a
  hop first reaches applies the transport's own `Host` and `Origin` check before it routes the
  hop, so a request the transport would refuse is refused there, and goes nowhere; a
  cancellation under such a `Host` stops nothing.
- **Keepalive.** Both sides of a peer connection send HTTP/2 pings every 10 s, and close the
  connection after 10 s without an answer. So a node cut off from the peer that forwarded a
  request to it sees that request's client go within 20 s. The fence of §7.4 counts on that.
- **Flow control.** Both sides size their HTTP/2 windows adaptively. hyper's fixed 1 MiB, shared
  by every upload and copy on a connection, would hold a healthy copy on a high-latency link
  behind its upload by more than its 8 MiB buffer, and have it cut off (§7.2).
- **Refused handshakes** on the listener are counted (`handshake_in`) and logged at debug: the
  port may be reachable from the internet, and a warning per connection would let a scanner flood
  the journal. A node of the fleet that is refused logs its own side as a failed forward.
- **Authorization is unchanged.** The home still checks the forwarded bearer, or the ticket,
  itself. The peer channel authenticates the node, never the user.
- A firewall that admits only the peers' addresses is good practice, but the handshake does not
  rely on it.

## 6. Forwarding mechanics

- **Request.**
  - Same method; the endpoint itself for an MCP hop (the router takes any sub-path for it, the
    peer listener the mount alone), the upload path for an upload. The headers that matter
    (`Authorization`, `x-deploy-upload-ticket`, `Content-Type`, `Content-Length`, `Accept`,
    `User-Agent`, the MCP protocol headers). The calling node is known by its key, so no
    `X-Forwarded-For` is added.
  - Hop-by-hop headers are dropped.
- **Bodies.**
  - Hop 2's archive is streamed through as it arrives, never buffered.
  - `dispatch` already holds the tool call bodies, within the 4 MiB MCP cap. So hop 3 can be sent
    to one holder after another (§7.4): a holder that does not hold the upload (410), or may not
    deploy it now (421), answers before it streams anything, and the next one is tried. Holders
    marked down are tried last.
- **Response.**
  - Streamed back as it comes, the SSE deploy progress included.
  - If the client goes away, the downstream body is dropped, which drops the upstream connection.
    The home's `cancel_on_drop` (`src/deploy.rs`) then fires `ClientGone`
    (`crates/imcp2-core/src/deploy/mod.rs`) exactly as for a local client.
- **Client.** hyper's HTTP/2 client, over tokio-rustls with the configuration of §5.3, one
  connection per peer, opened again when it closes or either side's kid is no longer accepted.
  Each handshake presents the kid chosen as it began, so the client knows which of its keys a
  connection stands on.
  Not reqwest: its HTTP/2 feature would switch the IC client to HTTP/2 as well. HTTP/2 is
  enabled in hyper alone, so the public listener (`axum::serve`, through hyper-util) stays on
  HTTP/1.1.
- **Timeouts.**
  - The TCP connect, then the TLS handshake, must each finish within 2 s.
  - A forwarded mint, deploy or cancellation waits at most 15 s for its response head; an
    upload's head comes once its body has arrived, bounded by the upload's own limits
    (`UPLOAD_IDLE`, 30 s idle; `UPLOAD_TIME`, 10 min in all), and then within the commit wait
    and a head timeout (25 s) of the body's end. The relay holds the node to those limits too: a
    node that stops taking the body (flow control then stops the relay reading it, and the body
    never ends) fails the forward once no byte has gone to it for `UPLOAD_IDLE` and a head
    timeout (45 s), and the whole forward fails after `UPLOAD_TIME` and the answer's wait. A
    client that stops sending is the node's to give up on, at its own idle limit. The upload's
    answer, a short JSON body, is read whole within the same deadlines: a node that sends its head
    and stalls the rest is given up on as one that sends nothing. A forward that fails because the
    client's own body failed is held against no peer, nor counted or warned of as one.
  - A holder's refusal (421) must arrive whole within 5 s of its head, and its reading gives way
    to a cancellation of the call and to the drain deadline below.
  - Otherwise a forward runs as long as the request it carries: a deploy is bounded by its own
    stop logic, not by the proxy.
- **A node marked down** is probed every 10 s (`GET /peer/v1/health`) until it answers, which
  keeps the fence's measure of how long it has been unreachable current. All of them are probed
  at once, so a pass takes one connect timeout however many there are, and ends well within the
  30 s down mark.
- **Shutdown.** A forwarding node that is stopping ends the deploy calls it relays: it asks
  each one's node to stop that call over the peer channel (`POST
  /peer/v1/calls/stop`, authenticated by the channel, so the client's bearer need not still be
  valid). That node ends the call, which answers with how far its deploy has got (`in_progress`),
  and the deploy runs on there: the client makes the same call again through another node and
  follows it (§7.9). Nothing is handed back for a relay's stop any more. The per-call hand-back
  word (`HandBack`) is still set by this path and read by nothing; it can go once this lands. A node keeps a
  forwarded call only once it has checked its bearer, so the relay asks again every 250 ms until
  the stop is confirmed, as long as the call is forwarded. The answer, naming the canisters it
  created, still comes back through the stream within the existing grace. A stopping node starts
  no holder's attempt at a deploy it would relay, and says so; the one under way has until the
  grace and a margin (25 s) to answer and to stream its answer back: one deadline for both, so
  holders that never answer cannot hold the drain. The deadline runs from the stop itself, not
  from when each call notices it, so a call routed late gets no fresh 25 s of its own. An upload the node is forwarding is given up
  as it stops, as one it receives is. A stopping node mints no ticket, for itself or a peer: the
  mint goes to the next node, and the nodes it asks share that 25 s deadline, so that peers which
  never answer cannot hold the drain; the deadline holds over a mint's answer body too, as over a
  relayed deploy's. A node checks that it is not stopping where it mints the ticket, and a mint a
  peer forwards is answered whole: a node that began to stop by then answers 421, so the peer
  mints at the next node rather than hand out a ticket whose upload would be refused. A node's
  peer listener, stopping, closes its socket first, so a peer connecting meanwhile is refused at
  once and tries the next node, and lets the streams it carries finish (bounded) before the MCP
  services behind it are shut down.

## 7. Copies of each upload

With routing alone, an upload lives on one node, its home. A restart of that node, which a rolling
update does to every node in turn, then loses:
- every upload waiting there;
- every deploy running there. Each one ends within `STOP_GRACE`, 20 s
  (`crates/imcp2-core/src/deploy/run.rs`), with the canister ids it created, which the calls
  following it answer with and which the node writes down (§7.9). On one node its upload would
  be gone with the process (`Uploads::take_for`, `deploy/uploads.rs`).

Either way the client uploads the bundle again, which takes minutes at 100–300 MB. So each upload
is also kept on up to two more nodes, and its deploy can run from any of them.

### 7.1 Where the copies go

`IMCP2_DEPLOY_UPLOAD_COPIES` (default 3) is how many nodes hold an upload, the home included.

- The copies go to the next peers in the session's rendezvous order (§4.2) that are up and take
  them: every peer not marked down is offered the copy at once (`POST
  /peer/v1/replicas/<key>/offer`), within one budget of two connect timeouts while the client's
  body waits unread, and the first in rank order that say yes get it. One that is full,
  stopping, receiving for the session or slow to answer is passed over.
- So when the home goes down, `home(sid)` usually moves to the first copy's node (unless that
  peer was passed over). New tickets and the deploy from the copy then land on the same node.
- **Copies are best effort.** With fewer peers up, or fewer with room, an upload gets fewer
  copies, down to the home's alone. It is never refused for want of them; a metric counts how
  many each upload got (§9).

### 7.2 Making the copies

The home makes them while the archive arrives (hop 2):

1. Once the ticket is spent and room is reserved, the home opens `PUT /peer/v1/replicas/<hex>` on
   each chosen peer. The request carries the session's `sid`, the ranked list of holders, the
   declared length, and the upload's generation: when the home let it in, in Unix nanoseconds,
   greater than any upload let in there before. Its body is the archive, passed on as it arrives.
2. Each peer receives it as the home does (`Uploads::receive_copy`, which lets it in and
   extracts it as `Uploads::receive` does), without a ticket:
   - extracted as it arrives, within the same limits, its plugins vetted;
   - charged to that node's budget (`MCP_DEPLOY_MAX_STORED_BYTES`);
   - bound to the same session (an upload is taken only for its own `sid`, `Uploads::take_for`), and
     replacing the session's earlier bundle on that node, as on the home. A replaced upload with
     copies is over, as a deployed one is: each node it is replaced on remembers it as `done`
     and tells its holders, so a copy the new upload missed is dropped rather than deployed.
   - A copy older than the session's upload the peer holds (by generation) is refused, so one
     delayed on its way cannot take a newer upload's place and end it. Generations come from
     each home's clock, so they order only one home's uploads: a copy whose home differs from
     that of the upload held is refused as well, its order unknown (its home has one copy fewer).
     An upload let in on a ticket, here, is the session's newest, and replaces any.
   - The copy is *pending*: nothing deploys it yet. It hears its holders' messages already (its
     holders came with it), so a `done` that overtakes a delayed commit ends the copy, and the
     commit then finds nothing to make deployable.
3. Each peer gets an 8 MiB buffer. A peer that falls that far behind the client is cut off, so a
   copy never slows the upload.
4. Both ends hash the archive (sha256) as it passes; nothing hashes it today.
5. Once its own extraction is done, the home waits for the peers' answers for up to two thirds
   of 10 s, and commits each copy whose hash and size match its own (`POST
   /peer/v1/replicas/<hex>/commit`, with the final list of holders) within the rest, so a copy
   whose answer stalls cannot leave the others no time to commit. A commit is confirmed, refused
   (any answer but 200: not committed), or unanswered. A copy whose commit went unanswered may
   hold the upload, so it stays a holder, named in the id and in every copy's list and waited on
   like any holder (it answers `unknown` once a commit that never landed lapses): left out of
   the lists, it and a copy below it could each pass the fence and deploy the upload twice. Only
   a refused copy is left out, and the copies kept are sent their commit again without it, which
   a committed copy takes only when it drops holders (the home first, the rest in their order),
   best effort within half a head timeout past the wait. Then the home answers the client.
   Every copy left out (different, cut off, failed, or refused) is withdrawn
   (`DELETE /peer/v1/replicas/<hex>`), and its request is dropped with it. An upload that a newer
   one of its session replaced on the home during the wait is over: every copy is withdrawn, and
   the id names the home alone, which no longer holds it. A peer that is stopping commits no copy,
   and its home leaves it out. A home that began to stop during the wait hands the upload back as
   it names the holders, since the hand-back of the uploads waiting there may have passed it by.
6. A pending copy that is not committed within 60 s is removed.

The upload id names the holders that committed or may have, in rank order, home first (§4.3).
Every node names the directory by the random part alone, as today (`remove_leftovers`,
`deploy/uploads.rs`). The `PUT` answer adds `copies`, the number of holders.

### 7.3 What the holders tell each other

The node that takes an upload for a deploy tells the other holders
(`POST /peer/v1/replicas/<hex>/state`):

| Message | Sent when | The other holders |
|---|---|---|
| `taken`, with the session and the number of this deploy of the upload | the deploy starts, and every 20 s while it runs | keep the copy, pinned: it lapses `UPLOAD_TTL` (5 min) after the last `taken`, not after the upload. Whether they hold a copy or not, they start no other deploy of the session meanwhile (§7.4) |
| `done`, with the results of the upload's deploys there (§7.9) | the upload is used up: its deploy succeeded, was refused before it ran, or was its fifth; or a newer upload of the session replaced it | take in the results, and remove the copy |
| `kept`, with the results of the upload's deploys there (§7.9) and how many deploys have taken it | a deploy ran and ended failed or interrupted, other than by the node stopping: the upload waits at that node again, for another deploy (§7.9) | take in the results and the count, and are no longer sent `taken`. Their copies stay pinned to that node, which answers `held`, and lapse `UPLOAD_TTL` after the last `taken`, about when the upload does there |
| `handed back` (on the wire `handed_back_with_results`, see *Versions* in §7.9), with the results of the upload's deploys there (§7.9) and how many deploys have taken it | the node is stopping: at once for each upload waiting there (one whose session still has a deploy running there once that deploy has ended, see *One deploy per session* in §7.4), and for each deploy its stop interrupted once that deploy has ended | take in the results, and may deploy the copy (§7.4), for `UPLOAD_TTL` |

Every node of a fleet remembers each upload it took or a newer one replaced, running or done, for
as long as a copy of it may live, an upload whose id names no copy included: a copy whose commit went unconfirmed still
holds a list naming its home, and asks it. So it can answer a peer's "do you hold this upload?"
truthfully: `held`, `running`, `done`, `handed back` or `unknown`. A node that restarted knows
nothing, and answers `unknown`. A deploy its stop cuts short is remembered as handed back, never as
done: the stop marks the upload store stopping before it interrupts the deploys. A
holder that learns from `taken` that another node runs the upload does not deploy its own copy
until `handed back`.

A message is sent again until it is delivered or the copy lapses, and `taken` is sent every 20 s
anyway, a third of the fence (§7.4): each one that reaches a holder restarts its count for the
sender, so a holder the runner can reach but that cannot reach the runner never waits it out
while the deploy runs. Two `taken` arrive at most 35 s apart, the refresh and a reply as slow as
a response head may be (15 s). A copy that never got `done` may be deployed again, but only once
the holders above it are gone (§7.4). That is a second run of a deploy the session asked for
again, as if it had uploaded the bundle again.

### 7.4 Deploying from a copy

**Routing.** On hop 3 the forwarding node sends `icp_deploy` to the holders in the id's order
(§6):
- A holder that does not hold the upload answers **410 Gone**, and one that holds it but will
  not deploy it now answers **421 Misdirected Request** with its reason, before it streams
  anything; either way the next one is tried. A copy not committed yet is refused (421), not
  passed over as absent: passed over, the last holder would hand the call to the deploy tool,
  which takes what it holds by then without the fence, should the commit land meanwhile.
- When none takes it, the client gets the last reason: "retry in N seconds", or "no such upload;
  upload again".

**The order a holder trusts.** The client can edit the id's order, so a holder ignores it and uses
the ranked list stored with its copy. It deploys from its copy only if every holder ranked above
it is gone. A holder above counts as gone when:
- it answers `unknown` (it restarted);
- it handed the upload back, which a stopping node does only once its own deploy of it has
  ended; or
- this holder has been unable to reach it for **60 s**, counted from its last contact either way:
  an authenticated request from that holder (an upload, a copy, a `taken`) restarts the count, as
  it was alive and connected then.

A holder above that answers `held` or `running` is not gone: this one answers 421, and the client
is sent to that holder or asked to retry. Every node that said it runs this upload (`taken`) is
asked as well, wherever it ranks, unless it handed the upload back since: not only the latest
`taken`, which one that comes late, from a node whose hand-back this one never heard, would
replace. A node that answers but not with a state (another status, a body that names none) is
neither gone nor unreachable: this one answers 421 with what it got (counted as `unusable`), and
no fence runs down for it.

**One deploy per session.** A node that heard from another node's `taken` that it runs a deploy
of the session, of another upload, asks that node before it starts one: while it answers
`running`, this one answers 421 ("retry once it has ended"); `done`, `handed back` or `unknown`
end it, and so does the fence if it cannot be reached. A home holding an upload with no copy named
asks every run it heard of, that upload's included: a copy left out unconfirmed can still run it.
Each node's run of each upload is kept and asked on its own, so a `taken` that comes late, after its deploy ended, cannot hide another node's
run that goes on. So a home that restarted while a copy runs the session's deploy, and then
receives a new upload of the session, does not run both at once, as one node would not. It does
not cover a node that never heard the `taken` (§8, residual risk). One way to reach that is closed
at the stop: a stopping node hands back a session's waiting upload only once every deploy of that
session running there has ended, and says it holds it meanwhile. Handed back at once, a holder of
the new upload that the running one had no copy on, and so never told `taken`, could deploy it
while the first deploy was still ending.

**Why 60 s.** The wait is the fence against a home that is cut off from the network while it runs
the deploy:
- 30 s, half the fence, for the home to notice. A deploy is not its client's (§7.9), so a client
  that leaves no longer stops it; the node running it stops it itself once no other holder of the
  upload could be told `taken` for that long (`on_taken`, `src/deploy_fleet/copies.rs`). A
  holder counts the home unreachable from its last contact, which is no earlier than the last
  `taken` it took. The node counts from when it *sent* the last `taken` that was taken, not
  from when the reply came, since the holder counts from when the request reached it. So that
  a slow reply is not taken for a lost holder, a `taken` waits 5 s for its reply
  (`Timing::taken_reply`) and the next goes 7.5 s after one was taken (`Timing::taken_every`):
  17.5 s of the 30 between two that are taken, 23.5 s with one lost between.
- 20 s for `STOP_GRACE`, within which a stopped deploy ends.
- 10 s of margin.

One holder that takes a `taken` is enough for the home to go on, so a holder that is down (a
restart) does not end the deploys of the others. The price is the first case below. Only
holders that could deploy the upload count: not one that handed it back, before the deploy
began or while it runs (`Fleet::unwatch`), nor one the node could not reach for the whole fence
when it took the upload, which is how a copy comes to deploy at all. A copy deploying while its
home is down has nobody to lose, and runs on; so does a home whose only copy is on a node that
restarts.

A deploy the home ends this way hands its upload back, as a home that stops does: the upload
is the other holders' alone from then on, so that a call reaching the cut-off home meanwhile
does not deploy it there while one of them deploys its copy. If the home was wrong about being
cut off (every other holder was merely down, and lost its copy on the way back up), the upload
is gone, and the client uploads again.

So by the time a copy is deployed, the home's run has ended. The fence does not cover:
- a home that can tell one holder but not another: the one it cannot reach in either direction
  waits out the fence and may deploy its copy while the home's deploy runs, if a call reaches it
  (the node the call came to could not reach the home either). Ending the deploy when any one
  holder cannot be told would close this, and would end every deploy whose upload has a copy on
  a node that restarts;
- a home process paused for longer than that (a frozen VM) that then resumes mid-deploy;
- a home cut off from the peer channel both ways (it can neither be reached nor reach the other
  holders) while a client connected straight to it (not through another node) keeps its deploy's
  stream open, and sends the same deploy again through another node: its first run goes on, and
  after the fence a copy runs the second. A home whose peer port alone is cut keeps restarting
  the copies' count with its `taken` (§7.3), so they wait for as long as it runs.

The per-session lease (§8) would close both.

**Running it.** A deploy from a copy runs like any other:
- The node adopts the session through the forwarded bearer.
- The per-session guard, the process cap, `InFlight` and the delegations work as they do on the
  home.
- The node sends `taken`, then `done` or `handed back`, as the home would.

**It starts over.** Canisters the interrupted run created are upgraded, not created again, when
the client passes back the `canister_ids` that run returned. A client that never read that
result makes the same call again, and is answered with it by the node holding the copy, which
took the results in with the hand-back (§7.9); the copy runs only for a call that is a new
deploy. A run cut off by a crash handed nothing on, so the same call made again at a copy,
after the fence, runs the deploy again and may create some canisters again. On the node that
crashed, the same call is answered from its record once it is back.

### 7.5 Cancellation

A cancellation ends the call it names, which answers at once with how far its deploy has got.
It does not end the deploy (§7.9). What follows is how it finds the call.

`notifications/cancelled` names a request, not an upload, and the deploy may run on any holder.
So a node whose own `InFlight` does not hold the request sends the notification to every peer,
those marked down included: the mark says only that a request to that peer failed lately, not that
it has stopped the deploys it runs for its own clients. Each one cancels only a request of that
session that its own `InFlight` holds. A deploy
call is in `InFlight` from the moment a node routes it, on the node that received it and on each
holder it is forwarded to, while the fence is asked: a cancellation that comes before the deploy
has begun stops it there, and the call answers that nothing was deployed. While a node waits for
a holder or relays its answer, it passes a cancellation it receives on to that holder, over the
peer channel as a stop at the client's word (`POST /peer/v1/calls/stop`), again until the holder
confirms it.

A holder whose `taken` did not reach another holder (unreachable as the deploy began) tells it
again within seconds while the deploy runs, not only at the next refresh, so that a
home back from a cut hears of the run before it could start its own.

### 7.6 What the copies cover

| The home… | With routing alone | With copies |
|---|---|---|
| restarts while an upload waits there | upload again | the deploy runs from the first copy at once: the home handed the upload back while stopping, or answers `unknown` once restarted |
| stops during a deploy (a rolling restart) | upload again | the same call is answered with the interrupted deploy's result, by the home while it stops and by a copy's node after; `icp_deploy` with the same id and the `canister_ids` returned then runs from a copy |
| crashes during a deploy | upload again | the same call: answered from the home's record once it has restarted. While it stays down, a copy that heard the deploy begin refuses to run it again and says so (§7.9); one that never heard of it deploys after 60 s (which may create again what the first run created) |
| is on a host that goes down | upload again | retry after 60 s |
| dies while the archive is arriving | upload again | upload again (no resumable uploads, and tickets are not copied) |
| ends the deploy, deployed | the upload is used up | the same; the holders keep the result |
| ends the deploy, failed or interrupted by its time limit | the upload waits there again, for five deploys in all | the same; the copies wait with it |

### 7.7 What they cost

- **Traffic between nodes.** The home sends the archive to each copy: (copies − 1) times its size,
  600 MB for a 300 MB bundle. That comes on top of the hop-2 forward when the upload reached
  another node first. Fifty such uploads a day are about 30–45 GB a day.
- **Disk and budget.** Each node also holds copies of other nodes' uploads, about `copies` times
  what it holds alone. Size `MCP_DEPLOY_MAX_STORED_BYTES` for that (§11).
- **CPU.** Each copy is extracted and vetted where it is kept.
- **Time.** An upload is answered once its copies have committed: by default at most 10 s after
  the home is done (`commit_wait`), and up to 7.5 s more (half a response head) when a refused
  commit has the kept copies sent their narrowed commit (§7.2, step 5), 17.5 s in all. The
  upload's life runs from when the home stored it, so the `expires_in_secs` the answer gives is
  what is left of `UPLOAD_TTL` by then. A copy normally keeps pace: the link between nodes is
  faster than the client's link to the fleet.

### 7.8 What remains

- A home paused for longer than the fence, or cut off from its peers both ways while a client
  still reaches it (§7.4).
- Copies are not made again. An upload outlives restarts only while one of its holders has not
  restarted, so a roll of every node loses the uploads still waiting when their last holder
  restarts.
- Copies are placed by name, not by failure domain, so two holders can share a host or a data
  center (§14).
- An upload still arriving when its home goes down is lost, and its ticket with it.

### 7.9 Deploys that outlive their calls

The hosted AI clients give a tool call about a minute, and a deploy of any size lasts longer. So
a deploy is no longer its call's (`crates/imcp2-core/src/deploy/jobs.rs`, and the module docs of
`crates/imcp2-core/src/deploy/mod.rs`):

- **A job.** The call that asks for a deploy begins a job on the node that runs it, named by a
  digest of the `sid` and of every argument, and follows it for 25 s (`DeployConfig::answer_within`).
  It answers with the result if the deploy has ended, and with `in_progress` if not. The same
  call made again follows the same job, or reads its result, for a day. The `sid` is the same
  on every node in shared mode (§1), so the digest is too. A job has a second name, the same
  digest with the principal its deploy signs as in the `sid`'s place, by which the same user
  finds it under a later session.
- **What ends a deploy** is its node: it is stopping, the deploy passed 30 min
  (`DeployConfig::max_duration`), or the node can tell no other holder that it runs (§7.4). A
  cancelled call, or a client that left, ends only the call.
- **An upload survives a deploy that did not succeed.** It waits at the node that ran it for
  another `UPLOAD_TTL`, under the same id, for five deploys in all (`TakenUpload::keep`). A
  deploy works on a copy of the upload's tree, its files linked. The five are the upload's, not
  each node's: a `handed back` says how many it has had, and the fifth uses it up (`done`) even
  on a node that is stopping.

What that changes in this design:

- **Routing a repeated call.** The node that began a deploy is the one that can answer for it.
  Asked whether it runs an upload, it says `running` or `done`, which sends hop 3 on to the
  next holder, who refuses. So before the fence is asked, a node serves any deploy call whose
  job it knows (`follows`, `src/deploy.rs`): from a client and from a peer, stopping or not.
  It knows a job by the session that asked, and also by what was asked alone: the same
  arguments under another session may be the same user back after a new sign-in, which the
  tool settles with the caller's identity. Such a call begins nothing either way, an upload
  being its session's alone.
- **A relay's stop** ends the calls it relays and leaves their deploys running (§6).
- **Results travel with the upload.** A `done`, a `kept` and a `handed back` carry the results of the
  upload's deploys on the node that sends them (`Jobs::results_of`: each with the end of its
  log alone, the newest first, and 6 MiB of them at the most, a mapping going whole or not at
  all), and a holder takes them in before it acts on the message (`Jobs::adopt`). A node asked for an upload's state answers with them too, since a
  holder may ask, and deploy a handed-back copy, before the push has reached it. So a call for a deploy that ended is answered
  by any holder when its node cannot be reached, and a copy handed an upload does not run
  again a deploy whose result it has. A record carries the job's key, the upload's key, the
  mapping and the log: nothing of the session but the digest.
- **Results go as soon as a deploy ends**, not only when the upload is used up or handed back:
  a deploy that ends and leaves its upload says `kept`. A node that ends a deploy and then
  cannot be reached is, after the fence, a node whose copies are deployed, and a holder that
  did not have the result would run the same deploy again.
- **Records on disk.** Each node writes its jobs under `{state_dir}/deploys/jobs`, and reads
  them as it starts: the start that removes leftover uploads keeps the results. A deploy the
  process was stopped in is read back as `interrupted`, with the canisters it had recorded.
  A deploy takes no step before its working directory is in its record, and none at all if
  that could not be written: the ids it creates are recorded under that directory.
- **A deploy that began is not run again unheard.** A `taken` gives the number of its
  deploy of the upload, and a `kept`, a `handed back` and a holder asked while it holds the
  upload give how many deploys the upload has had. A copy that has heard a deploy begin and
  not heard that many end does not deploy the upload when the node that began it cannot be
  reached, fence or no fence, nor when that node is back without its records: the deploy may
  have created canisters, and run again from the call's mapping it would create and fund them
  twice. The call is told that a deploy began there, to make the call that began it again
  (answered with the result once the node can give it), and to bring it to the user if that
  does not come. A node that never took the upload is passed over after the fence as before:
  nothing of it was deployed. A node back from a restart with its records answers with what
  its deploys came to, which settles them.
- **Who ranks first.** A holder is asked by those below it, and a node that said it runs the
  upload by everyone. A deploy that runs anywhere is said before any other reason. A holder
  that ran a deploy and holds the upload again (`held`) keeps no holder above it from
  deploying: left to, the two would each wait on the other for as long as the upload lives.
  A node asked to deploy an upload whose deploy runs on that very node refuses, and says so:
  passed over as absent, a relayed call would be told the upload is held nowhere.
- **Versions.** A node from before results were handed on reads a `handed back`, drops the
  results and the count that came with it, and deploys its copy. So a hand-back is no longer
  said in the word that node knows (`handed_back`), in what is pushed or in what is answered
  when a holder asks: it is `handed_back_with_results`, and so is `kept` a new word. An older
  node refuses both (400), and is then told `done`, which has it drop its copy; asked, it
  cannot read the state and deploys nothing. A node of this version still reads `handed_back`
  from an older one, which has no results to send. What a mixed fleet cannot do is make an
  older node answer for a deploy, or keep it from running one a client asks it for the old
  way: **roll every node to this version before agents are told that a call can be repeated**
  (the tool's description says so from the first node that has it).
- **The fence** counts on the node that runs a deploy ending it when it is cut off (§7.4).

What it leaves:

- A node that crashes hands nothing on, and what its deploy created is known to nobody while
  it is down. A copy that heard the deploy begin does not run it again (below); the call is
  told so, and is answered from the node's record once it is back. What is left is a copy
  that never heard the `taken` at all (the node was cut off from it from the moment the
  deploy began, which also has the node end that deploy within half the fence): that copy
  deploys the upload once the fence lets it, as before.
- A fleet with nodes of the version before this one is the old fleet for any call that reaches
  one of them (*Versions* above): an upgrade is finished before repeated calls are relied on.
- Results reach holders only. With `IMCP2_DEPLOY_UPLOAD_COPIES=1`, or for an upload that got
  no copy, a call for a deploy whose node is down is told to call again in a minute, and not
  to upload again.
- The job's record is a wire format between nodes of different versions during a roll: fields
  are added with defaults, never renamed.

## 8. Failures

| Situation | Effect | Answer to the client |
|---|---|---|
| A peer refuses the connection, times out, or fails the handshake (wrong keyring, unknown name, kid drift) | Marked down for 30 s, counted in `imcp2_deploy_peer_failures_total{reason}`; `home()` skips it | Hop 1 goes to the next home. Hop 2 to that peer: 503 "the node holding your ticket is unavailable; call icp_deploy_upload again". Hop 3 goes to the next holder (§7.4) |
| A hop names a node not in the peers list (list changed) | A ticket's is looked for here; an id's names are passed over, and the upload looked for here | a ticket held nowhere here: 403; an upload held nowhere: the tool's "no such upload; upload again" |
| The home crashes or restarts | Uploads arriving there are lost (the start removes leftover uploads). Waiting uploads and interrupted deploys survive on their copies | An arriving upload is sent again; hop 3, or the retry of an interrupted deploy, runs from a copy (§7.6) |
| A peer making a copy falls 8 MiB behind the client, or fails | Cut off; the upload goes on with one copy fewer | none: the id lists fewer holders |
| A copy's hash or size differs from the home's, or its commit is refused | Not in the id; the home withdraws it (`DELETE /peer/v1/replicas/<key>`), or a pending one lapses after 60 s | none |
| A copy's commit goes unanswered | It may hold the upload, so it stays a holder: named in the id and in every copy's list, and waited on until it answers (`unknown` once a commit that never landed lapses after 60 s) | none |
| Fewer peers than copies are up, or have room | Fewer copies, counted in `imcp2_deploy_upload_copies` | none |
| Every holder of an upload is gone | | "no such upload; upload again" |
| A home that is cut off but alive runs a deploy, and the client calls again | The next holder waits until the home has been unreachable for 60 s; the home has ended its deploy by then, having told no holder for 30 s (§7.4) | a tool error (HTTP 200): "retry in N seconds", until then |
| A holder can reach the home but the forwarding node cannot | The holder refuses to deploy its copy: the home is up | a tool error (HTTP 200): "retry in N seconds" |
| Two nodes disagree on the peers list | No loop (§5.6). A hop may land on a node that has no such upload | 403 or "no such upload", then upload again |
| Membership changes while a session is mid-chain | The chain's later hops follow their ids (§4.3) and still reach the nodes holding the state | none |
| The client drops a forwarded deploy stream | Upstream dropped, `ClientGone` on the node running it: the call ends, the deploy runs on | none (the client left); the same call made again follows the deploy (§7.9) |

**Residual risk.**
- Around a membership change, one session can briefly have two chains on two nodes, so two
  concurrent deploys of the same project could each create canisters (the #291 concern).
- A home paused for longer than the fence of §7.4 can resume a deploy while a copy runs it too,
  and so can a home cut off from its peers both ways whose client sends the deploy again
  elsewhere.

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
  - the number of copies, 1 to 255, and what is in effect when it exceeds the number of nodes;
  - it prints this node's peer-key fingerprint per kid, so an operator can match what a peer
    reports.
- **Metrics** (`src/deploy_fleet/metrics.rs`). Peer names come from configuration, so they are
  not labels; the logs name the peer.
  - `imcp2_deploy_forwarded_total{route,outcome}`: `mint`, `upload`, `deploy`, `cancel`, by
    `answered`, `refused` (421) or `unreachable`;
  - `imcp2_deploy_peer_failures_total{reason}`: `connect`, `handshake`, `connection`, and
    `handshake_in` (refused on this node's listener);
  - `imcp2_deploy_peers_up`;
  - `imcp2_deploy_upload_copies`, a histogram of the holders each upload got;
  - `imcp2_deploy_replica_total{outcome}`: copies `committed`, `refused` (the offer),
    `cut_off`, `mismatched`, `failed` (unreachable, no receipt in time, or a commit refused or
    unanswered; a copy whose commit went unanswered is still named, as it may hold the upload);
  - `imcp2_deploy_failover_total{outcome}`: `served` (a copy deployed), and the refusals
    `waiting` (the fence), `held_above`, `used_up`, `stopping`, `session_elsewhere` (another node
    runs a deploy of the session), `unusable` (a node asked gave an answer this one cannot read).
- **Runbook:** section 6.5 (settings, checking, adding or removing a node, rolling restarts,
  room, a peer down, deploys waiting on the fence), and a line in the emergency rotation (4.6):
  it re-keys the peer channel too.
- **Docs:** the README's "Deploys across several processes", and `deploy/native/README.md`.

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

## 12. Code

| Where | What |
|---|---|
| `src/deploy.rs` | The routing in `dispatch` (mint to the home, deploy to the holders in order, cancellations to every node) and in `upload` (by the ticket's node; copies at the home); the deploy calls in flight, now the process's; joining a fleet and handing back at a stop |
| `src/deploy_fleet/mod.rs` | `Fleet`: the peers, the rendezvous ranking, health, the forwarding and the prober |
| `src/deploy_fleet/client.rs`, `listener.rs` | The peer channel's client (one HTTP/2 connection per peer) and listener (TLS, HTTP/2 keep-alive, the guard) |
| `src/deploy_fleet/copies.rs` | Placing copies, the tap that streams the archive to them, commit, the fence, the holders' messages, the copy endpoints |
| `src/deploy_fleet/config.rs`, `health.rs`, `metrics.rs` | The settings, the peers' health, the series |
| `src/shared/peer_tls.rs`, `src/shared/keys.rs` | The key derivation, the PKCS#8 and SPKI, the rustls configurations and verifiers |
| `crates/imcp2-core/src/deploy/jobs.rs` | The deploys a node has begun, each by a digest of the session and the arguments; their results, on disk and as handed between nodes (§7.9) |
| `crates/imcp2-core/src/deploy/uploads.rs` | Tickets that name their node; ids read by their random part; receiving a copy without a ticket, pending until commit; holder states, pins, and what each holder remembers of the uploads it took; the events |
| `src/main.rs`, `src/shared_setup.rs`, `src/metrics.rs` | The settings, the config check, the peer listener and the shutdown, the series' registration |

## 13. Tests

- **Unit tests:** the derivation against independent vectors (Python's `hmac` for the seed, the
  `cryptography` package for the public key); the fingerprints; the settings
  (`deploy_fleet::config`, `shared_setup`); the peers' health; rendezvous stability (adding a
  node moves only the sessions it now ranks first); the store's copies, holder states,
  messages, events and hand-back, a stopping store's naming and commits, a stopping store holding
  a session's waiting upload until that session's deploy there has ended, and an older copy
  refused in favour of a newer upload (`uploads.rs`).
- **Handshake tests** (`peer_tls.rs`, rustls over an in-memory duplex): two named peers
  connect and learn each other's names; a server answering as another node, a client key
  outside the list, and either end on another keyring are refused; nodes on different kids
  mid-rotation connect, and a retired kid is refused; a node without key checks takes no part;
  the same key under two kids survives retiring one, and the listener judges each request by the
  peer key's bytes (421 once it is no longer accepted), and a request from a failing peer restarts
  the time it has been failing.
- **Multi-node tests** (`src/deploy_fleet/tests.rs`: four servers on the memory canister, each
  with a real peer listener on `127.0.0.1:0`; client requests reach a node in process, the
  forwards cross real TLS):
  - mint, upload and deploy, each sent to a node other than the home, all end on the home;
  - a cancellation sent to another node reaches the node running the deploy, and ends the call
    there, not the deploy;
  - a client leaving a forwarded deploy leaves it running at the home, and the same call
    through any node follows it;
  - a relay that stops ends the call it relays and leaves the deploy for the same call to
    follow, with nothing handed back;
  - an upload handed back brings the results of its deploys, and the same call is answered by
    the copy's node with the home's result;
  - a node that can tell no other holder that its deploy runs ends it;
  - with copies set to 1, a home cut off: a `PUT` on its ticket answers 503, a deploy of its
    upload says to upload again, and a new mint goes to the next node;
  - the peer listener serves the deploy hops alone;
  - an upload gets three holders, named in rank order; fewer when nodes are down;
  - a copy that falls behind is cut off;
  - a deploy at the home removes the copies, and the id deploys nowhere again;
  - a stopping home hands back, and a copy deploys at once;
  - a home cut off is waited out for the fence (shortened in the test), then a copy deploys;
  - a home running a deploy whose peer port alone is cut keeps the copies waiting with its
    `taken`, for three fences, and the default refresh and response head stay within the fence;
  - the peers marked down are probed at once, and an upload's answer counts the time its copies
    took to commit against the life it gives;
  - a restarted home lets the first copy deploy;
  - a reordered id still deploys at the home;
  - a deploy cut short by its home stopping is retried from a copy;
  - a stopping relay starts no holder's attempt, and a holder that never answers holds it no
    longer than its drain;
  - a relay's stop that comes before the holder keeps the call is sent again until it holds;
  - a copy that never answers is let go with its request;
  - an upload replaced while its copies commit leaves no copy;
  - a holder that stalls its refusal's body holds the routing no longer than 5 s;
  - a stopping node's mint attempts share one deadline;
  - a cancellation reaches a node marked down;
  - an upload named as its home stops is handed back, and a copy deploys it at once;
  - a stopping node commits no copy;
  - a restarted home runs no second deploy of a session a copy runs;
  - a hop under a `Host` the transport refuses goes nowhere, and a cancellation under one stops
    nothing;
  - a hop sent to a sub-path of the endpoint reaches the home;
  - a home that takes a forwarded upload and never answers fails the forward;
  - a second fleet is turned away whole;
  - a node that keeps a forwarded upload open but stops taking its body is given up on;
  - a client body failing on a forwarded upload marks no peer down, and is not counted as one
    unreachable;
  - a late `taken` hides no other node's run of the session;
  - a copy whose commit goes unanswered stays a holder (counted as failed), and one whose commit
    is refused is left out of the id and the kept copies' lists;
  - a late `taken` for the same upload hides no run of it;
  - a holder that gives no usable answer is said so, not waited out as unreachable, and so is
    one that stalls its answer's body;
  - a stopping listener refuses new connections while others drain;
  - a copy that arrives different (its hash, extracted size or archive size) is left out,
    withdrawn and counted;
  - a node that stalls an upload's answer body is given up on, and a stalled mint answer cannot
    hold a stopping relay;
  - a copy not committed yet is refused, not passed over;
  - a stopping relay's drain deadline runs from its stop;
  - a copy whose commit went unanswered waits on its home's run, and a home back from a cut hears
    the run of such a copy.
- **Not covered by a test:** the keep-alive timing on a real partition.
- **The existing suites stay green with the settings unset** (no behaviour change).

## 14. Open questions

1. **The peer port:** one fixed port fleet-wide, or per node in the list? (The list allows either.)
2. **Resumable uploads:** should a later version let an upload cut off by its home going down go
   on at the next home, from where it stopped? Copies cover every later moment (§7.6).
3. **When the per-session lease (§8) becomes worth its interface change:** first sign of duplicate
   canisters, or before production enables sharing? It now closes two residual risks: the
   membership change, and the home paused or cut off from its peers both ways.
4. **Failure domains:** should the peers list carry a zone per node, so that copies go to other
   hosts or data centers first?
5. **The fence's figures:** the keepalive (10 s and 10 s) and the 60 s wait are tunables. A
   shorter keepalive shortens the wait after a host goes down, at the cost of more pings.
