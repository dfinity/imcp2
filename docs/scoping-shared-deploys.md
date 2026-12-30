# Shared deploys: one node per session's deploy, copies of its upload, an authenticated channel

**Status: implemented** (`src/deploy_fleet`, `src/shared/peer_tls.rs`, and the copies in
`crates/imcp2-core/src/deploy/uploads.rs`). It follows the shared-sessions stack (#235, #290,
#291, #244; design record `docs/scoping-shared-sessions.md`). Sections 1 to 7.9 change nothing in
the session canister or its interface. §7.10 does: with `IMCP2_DEPLOY_SHARED_RECORDS` on, the
nodes also share each deploy's record and a lease per session through the canister, and keep
their uploads across a restart. Where the code settled a detail differently from the first
draft, this document says what the code does.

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
- the state directory carries an exclusive `.lock`, and every start removes leftover uploads
  (unless the node keeps them, §7.10);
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
  - The deploy snapshot copies stable memory; that is about 128 MiB for an empty canister today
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
  section and §7.9 differ, §7.9 is what the code does. The session canister has changed since
  too: it can hold the deploys' records and a lease per session, for the nodes that are told to
  use it. That is §7.10, and it replaces nothing in the sections before it.)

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

A fifth setting stands apart from the fleet. `IMCP2_DEPLOY_SHARED_RECORDS` needs sharing on, and
works with the four above or without them: §7.10.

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
  - A deploy call waits on the node it is forwarded to for no longer than the call itself has
    (`DeployConfig::answer_within`, 25 s from when it reached this node), where that is less
    than the 15 s above. A node that took the hop and has not begun its answer by then is given
    up on for this call: the call is told that the node did not answer, that the deploy may be
    running there, and to make the same call again, whatever a holder asked before it refused
    the call for. That is not held against the node, which only the 15 s wait marks down. A node asked when the call's time is already up is given the
    connect timeout (2 s) to begin its answer: the hop tells it how much time is left, so a
    node that has the answer gives it at once.
  - An answer that has begun is over within the call's time and 15 s: the node was told the
    call's time, and answers by it. One that stalls its answer is ended there by the relay, as
    at a stop: the stream ends without a result, the deploy runs on, and the same call made
    again follows it.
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

Where the nodes share their deploys through the session canister, the claim and the session's
lease close all three (§7.10).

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
crashed, the same call is answered from its record once it is back. With §7.10 the copy's claim
finds the first run on record, and nothing runs again.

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

With §7.10 on, the same call is also answered by a node that holds no copy, in every row; a home
that crashed during a deploy and stays down is answered for by the others after two minutes; and
a home that restarts holds its upload again.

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
  still reaches it (§7.4). Closed where the nodes share their deploys through the canister
  (§7.10).
- Copies are not made again. An upload outlives restarts only while one of its holders has not
  restarted, so a roll of every node loses the uploads still waiting when their last holder
  restarts. With §7.10 each node holds its uploads again after its restart, for what is left of
  their five minutes.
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

Of these, §7.10 closes the first and the third where it is on: a copy's claim finds a deploy
that began, heard or not, and every node answers for every deploy from the canister.

### 7.10 Deploy records and a session's lease in the session canister

Sections 7.1 to 7.9 leave what a node knows of a deploy on that node, and hand it on only to the
holders of the upload's copies. Two things follow, both listed above as what remains:

- a node that holds no copy cannot answer for a deploy, and no node can while the one that ran it
  is down and handed nothing on (a crash, `IMCP2_DEPLOY_UPLOAD_COPIES=1`, no fleet at all);
- whether a second node may begin a deploy rests on `taken` messages and the fence, which a
  partition, a paused process or a membership change can get past (§7.4, §8).

With `IMCP2_DEPLOY_SHARED_RECORDS` on, the nodes also share their deploys through the session
canister (`crates/imcp2-core/src/deploy/jobs/shared.rs`, `src/shared/deploy_records.rs`). It
needs shared sessions, and works with a fleet or without one. The setting is off by default, and
nothing of §7.1 to §7.9 is replaced: a node's own disk stays what it answers for its own deploys
from, and the fleet's messages and fence work as before.

**What is stored.** Four kinds of record, each a sealed blob under a key that is a digest,
`SHA-256("imcp2/deploy-record/v1\0" ‖ kind ‖ "\0" ‖ name)`. The canister learns nothing of a
session, a principal or a bundle from either:

| Kind | Named by | Holds | Kept for |
|---|---|---|---|
| job | the job's key (§7.9) | the job's record as nodes hand it on (`jobs::handed`): the mapping whole, the last 100 log lines, the result, the node that runs it, and the lease its deploy holds, by that lease's canister key and revision | the rest of its day once ended; while it runs, a day and the 30 min a deploy may take |
| asked | the digest of what was asked, whoever asked | the job's key | as the job |
| lease | the `sid` | the key of the job whose deploy holds it | 120 s from its last renewal |
| used up | the upload's key | the key of the job whose deploy used the upload up, by succeeding | 2 h (`USED_UP_FOR`): well past the time a copy of the upload can outlive that deploy on any node |

- **Sealed and bound.** Each is sealed under the keyring for a purpose of its own
  (`Purpose::DeployRecord`) and bound to its canister key. A record cannot be replayed under
  another key, and one that opens was stored by a node of this deployment.
- **Bounded.** A record is at most 96 KiB of JSON (`SHARED_RECORD_BYTES`; the canister takes
  128 KiB sealed). One past that loses its log. One still past it, a mapping of thousands of
  canisters, is stored as a stub that says only that the deploy began, on which node, and how it
  ended: that node has the rest, and a call is sent there.
- **Nothing else.** Bundles, working directories and whole logs never go to the canister (§2).

**The canister's part** is a second record store beside the sessions, generic and additive
(design record 4.11): `put_deploy_records` (at most 4 puts, applied all or none, each a `Create`,
`Keep`, `Update`, `Release` or `Absent`), `get_deploy_records` and its query twin. An `Absent`
put stores nothing: the call is applied only if no record stands under its key, which is how a
claim is made to depend on no deploy having used its upload up. It keeps each blob with
the principal that stored it, a revision and an expiry, and a record past its expiry counts as
absent. Only the node that stored a record replaces or releases it, which is why each node
needs an identity of its own (runbook 3.2). A release names the revision it gives up and
removes that state alone, so one that lands late takes nothing a later claim stored.

**Revisions.** A node numbers every record it shares, and every lease it claims, from one
counter: the time in nanoseconds, and always greater than the last number it gave out. A start
begins that counter after the highest number its records on disk carry, and a node goes on
after the number of any record of its own that it ends as cut off, by whichever way it comes
to: a lease it then claims is numbered after any that the earlier process held, so a renewal
of that process's still on its way cannot store over it. A clock set back between two
processes of a node then does not number a record below the state the canister holds of it,
which the canister would refuse. The disk can still be a number behind: a result is written
before its last publish is numbered. So a result a start publishes again and has refused is
read by consensus, and published once more after the number that stands. Not an end pinned to
the revision it was read at: that one is refused so as to leave a later word standing. A job's
record gets a new number at each publish. A lease keeps the number of the claim that took it,
through every renewal, so that number stands for the claim.

**A claim begins a deploy.** Once the job's first record is on disk, and before anything is
created, the node makes one update call: `Create` the job's record, `Keep` the asked pointer,
`Create` the session's lease, and check (`Absent`) that no deploy has used the upload up.
Consensus orders the calls, so of two nodes one stores all three, and the other is answered
with what stands in its way:

| The claim finds | The node |
|---|---|
| nothing | runs the deploy, and renews the lease while it does |
| the job, ended | takes the result in (`Jobs::adopt`) and answers with it. Nothing runs, and the upload is kept |
| the job, running on another node | answers that it was begun by an earlier call and runs on another server, and to make the same call again. Nothing runs, and nothing of the answer is kept |
| the job, running on a node that has gone silent (below) | answers that the same call made again reads what that deploy had come to. Nothing runs |
| the word that a deploy used the upload up, and no record of this job | refuses as for any upload that is gone ("no upload … upload the archive again"). Nothing was stored. The node keeps the word, and lets the bundle it held go, telling the other holders (`done`). Said after a record of the job itself, so the call that succeeded still gets its result, and before the lease |
| the session's lease, held by another deploy | refuses as one node does (`SESSION_BUSY`): one deploy per session, on whichever nodes its calls land |
| anything else but nothing | leaves the upload as it was. A deploy its claim kept from beginning is none of the five the upload gets, and gives it no more time (`TakenUpload::not_begun`): each of these answers says to call again, and calling again must not use the upload up |
| no usable answer: the canister is not reached for 12 s (`CLAIM_WINDOW`), refuses the call (its cap, this node's identity), or has no such method | refuses: "nothing was deployed, call again in a few minutes". A deploy is never begun unclaimed. The claim may have been stored and its answer lost, or be stored yet (the call that carried it lives three minutes), so the node takes the record, the pointer and the lease off again every 30 s for five minutes, by that claim's own revisions: no node is then told of a deploy that never began |

What a node itself left behind does not stand in its way. A record or a lease it stored for a
deploy that this very process has since given up, and whose withdrawal has not landed, is stored
over. That withdrawal, when it does land, names the revisions of the claim it is of and finds
others: the new claim's record and lease stay.

**While a deploy runs:**

- **Its record follows it.** It is published again at each canister created, on a task the
  deploy does not wait for (one publish at a time, the newest state winning), and with each
  renewal of the lease, every 30 s.
- **A node that cannot renew stops its own deploy.** A renewal that gets no answer is tried again
  every 5 s. With none taken for 75 s, counted from when the last one that succeeded was sent,
  the node interrupts the deploy (`imcp2_deploy_lease_lost_total`), which ends within
  `STOP_GRACE` (20 s): before the 120 s the lease stands. The first count runs from when the
  claim was sent, not from when its answer was acted on: a claim can be long in the answering,
  and the process can have stood still since. One already 75 s old by then begins no deploy. Whichever node takes the lease next is
  then the only one deploying for the session.
- **A renewal the canister refuses stops it at once.** That answer means the lease lapsed and is
  another node's: this process stood still for longer than a lease stands.

**At the end** the result and the release of the lease go in one call, before any call following
the deploy is told: whoever hears the end can deploy again through any node. Where the deploy
succeeded, the word that its upload is used up goes in the same call (`Keep`: stored where there
is none, and never replaced or removed, since it does not stop being so). The node waits 5 s
for that call, then leaves it to go on by itself, with growing pauses of 30 s at the most (what
a lease goes between renewals), for as long as it keeps the result. The deploy holds its slot meanwhile, so a stopping process does not exit under it.
The release names the lease by the revision it was claimed with. One that is no longer that
(it lapsed and another node took it, or the session's next deploy on this node has taken it
while this end was still on its way) is left where it is, and the result is stored all the
same. A deploy refused after its claim is taken off the record, so the same call asks afresh.
A renewal sent before that refusal can be stored after it, if it got no answer or was given up
on, and stores the record and the lease again where it finds neither. So that withdrawal is
repeated as one after an unanswered claim is, every 30 s for as long as anything the job sent
can still land.

**Reading is a hint.** A call for a deploy the node does not know asks the canister by query:
one replica's word. A record it returns is checked under the keyring, so it was stored, though
it may not be the latest, and a replica can withhold it. A hint answers a call or sends it
elsewhere. It never begins a deploy: that is the claim's alone.

The same query reads the word that a deploy has used the call's upload up. A word that opens is
the nodes' own, and nothing takes it back, so the node keeps it and the call is refused before
its upload is taken or an identity is asked for. One a replica withholds is caught by the claim.

A call that is over begins nothing by its look: its time being up, or its having ended, is
looked at before what the look found, and the clock is asked, not a timer alone. A call
forwarded with no time left is so told to ask again, though its look was answered at once.

| The record says | The call is |
|---|---|
| ended | answered with the result, which the node takes in and answers with from then on, while it has room for it: within the bounds it begins a deploy within (4096 jobs, 256 MiB of results, 128 jobs of one owner). Past them the call is answered from the record all the same, and nothing of the result is kept, so the results of every node's deploys do not fill the node that is asked for them. That its upload is used up is kept all the same, where the deploy succeeded. An end an earlier start gave a deploy (it is pinned to the revision that start read) is read again by consensus before it is kept: the process that ran the deploy may have said more since |
| running on another node | sent to that node first, where there is a fleet, past the holders and the fence: it begins nothing, and only that node follows the deploy as it goes. If the node cannot be reached, or there is no fleet, it is answered here: `in_progress` with the mapping so far, read again every 5 s for the call's time |
| running on this very node, which knows no such job (its state directory was lost) | read again by consensus first: a replica may show a deploy running long after the canister took its result, and that result is then what the node takes in. If the record still says so, the call is answered as for a deploy cut off with its process: `interrupted`, with the mapping on record. The node stores that end under the revision it read, so it replaces that state and nothing newer, and with the alias the record had, so the same user under a later session still finds it |
| running, and not written for 120 s | answered here at once as `interrupted` (below). The holders are not asked: one of them would take the call for a new deploy |
| a stub | kept in one respect: if it says the deploy succeeded, the node that reads it (by a look, or by the claim of the same call) keeps the word that the upload is used up (*Used-up uploads*, below), so a copy of the upload that outlived the deploy there is not deployed again. The call is sent to the node it names, which has the result. If that fails, told to call again in a minute: at once where the stub says the deploy has ended, since looking again brings nothing more, and after the call's time where it still runs |
| nothing, or the query fails | handled as before this section: whether a deploy begins is the claim's to say. A node that holds no such upload does not say so on that: it reads the record by consensus first, under the session's key and, by the pointer, under what was asked. A deploy that was begun is answered from it. A result under an earlier session is taken in, and a deploy that still runs there is said to run, each only to the user whose principal the record's alias gives. A record that is there and cannot be read (its key was retired) still says that a deploy began. If the canister gives no answer the caller is told to call again and not to upload. With a fleet, an upload every holder disowns is likewise left to the tool on the node the call came to |

The same user under a later session (§7.9) is found the same way, by the node a call comes to
and by the node that routes it. The asked pointer names the job, and a result found by it is
theirs if its alias is the one their principal gives. Where the node has no room to keep that
result, both looks hand on what the deploy came to with the alias its record gives: the user
it is theirs by is answered with it, from the record, and is not told to upload again. A node
that routes such a call answers it itself, and asks no holder: the upload is the earlier
session's, so a holder has nothing to deploy for it.

Each look at the record, the first one included, is under the call's own time and
cancellation: a canister slow to answer holds a call no longer than a deploy on this node
would. A call whose time runs out before the first look is answered begins nothing, and is told
to ask again.

That time is one, from when the call reached the first node (`DeployConfig::answer_within`,
25 s). The look a node takes to route a call is under it, and what that spends is not given
again where the call is served. A call forwarded to another node says how much is left
(`imcp2-answer-in-ms`, a header one node sends another, read from a peer alone and never
counted for more than a call gets), and that node gives it no more. A call that reaches the
node serving it with none left is answered at once: with how far its deploy has got if that
node runs it, and otherwise to ask again, with nothing begun.

A look that ran out of time says nothing, and the call goes on to the holders as it does where
nothing is shared: a canister slow to answer must not cost a call the node that runs its
deploy. The node a call is then sent to, a holder or the node a record names, is waited on for
the call's own time (§7.3). When that runs out on the node a record names, the call is told
that its deploy runs there, and to make the same call again.

**A node that goes silent.** A deploy's record is written with every renewal, and its node stops
the deploy long before the lease lapses if it cannot renew. So a record that says the deploy
runs, and has not been written for as long as a lease stands, is of a deploy that has ended on a
node that could not say so: it crashed, or lost the canister. The age is the canister's to say,
its time less the record's last write.

- **The other nodes answer for it** as `interrupted`, with the mapping that node had published,
  and say that it may have created more than that lists. The record follows the deploy by a
  write, and a node cut off from the canister goes on deploying for up to 95 s.
- **They keep nothing of that answer.** Once the node is back, it publishes what the deploy came
  to, from its own disk and id store (§7.9), and that is the answer from then on.
- **The session is free.** The lease has lapsed, so another deploy of the session can begin on
  any node.

**A node that is back before the lease has lapsed** ends that deploy itself: at its start,
where its disk recorded the deploy, and otherwise when a call for the deploy reaches it. The
record is its own by the identity that stored it, under whatever name: a node's name can change
(turning a fleet on gives every node one), and the name a record gives is only where calls for
a deploy that runs are sent. The record names the lease the deploy held, by its canister key
and revision and by no session, so the write that ends the deploy gives the lease up too, and
the session's next deploy can begin at once on any node. A lease left standing there kept every
other node refusing that deploy, as one already running, for up to two minutes: with the
node's own bundle gone, a copy on another node is where it would run.

**At a start, and after a snapshot load,** a node publishes every result of its own that it still
holds. At a start, so that a deploy cut off with the process shows as `interrupted`, with the
mapping its id store had. And when the canister shows a new epoch (design record 4.7), since a
load brings back the records of the snapshot and not what was stored since. A result taken in
from another node is that node's to publish, and is marked as taken in on the disk that keeps
it. Everything else a node keeps is its own, under whatever name it ran: a name is where calls
are sent, and changes when a fleet is turned on. It goes out again under the name the node has
now. So is a result the node stored itself and reads back from the canister, its disk lost: the
canister says who stored a record, and one this node stored is kept as its own, not as one
taken in. Who stored it, and its revision, are read by consensus before that: a query is one
replica's word for both, and a revision taken from a replica could be past every other, after
which the node's claims could no longer be told apart by their numbers. With no answer by
consensus the result stays as it was taken in. One the canister gives no answer for is tried
again with growing pauses, for as long as the node keeps it: a start can come before the node
has a key to seal with. The results go one at a time, and the registry is held only for the one
on its way: a server dropped meanwhile lets go of its directory once that one is answered.

A deploy the start itself ended (its disk says the deploy ran, and the process that ran it is
gone) is set against the record before that end is published, by a read by consensus. The disk
can be behind the canister: a result is published though its write to disk failed.

| The record holds | The node |
|---|---|
| the deploy's result, stored by this node | takes it as what the deploy came to, in memory and on disk, and publishes nothing. An end an earlier start made is taken with the revision it is pinned to, so what is published of it later is never stored over a later word of the process that ran the deploy |
| a stub of that result (it was too large to share) | keeps the mapping its disk has, since the stub says how the deploy ended and no more, and leaves the stub. That end stays marked as the disk's reading: it is set against the record again at every later start and epoch, and never published over the stub. Where the stub says the deploy succeeded, the node keeps the word that the upload is used up. A result of the node's own, whole or a stub, that still names its deploy's lease (it was stored by a publish that took the end before the end itself was said, by a process that went in between) has that lease given up first, by the name and revision the record gives: nothing publishes that record again, and the lease would keep every other node from the session's next deploy until it lapsed. So it is by a look or a claim that comes across such a record |
| the deploy, running | stores `interrupted` over that state at the revision read, as a node without its records does (above), and gives up the lease the record names. The deploy is the node's from then on under the name it has now |
| nothing | publishes `interrupted` like any result. That end stays the disk's reading until the canister has taken it: another node can claim the deploy between the read and the publish. An end the canister then refuses is set against that node's record at the next turn, as below |
| another node's result | takes it in the place it kept, as that node's: its earlier process recorded the call and went before it claimed the deploy, which the other node then claimed and ran. The same call is answered with it here, and an upload that deploy used up is known here to be used up |
| anything else of another node's (its deploy runs, a stub, a record that cannot be read) | gives up the place it kept. Calls are answered from the record, as for any deploy another node runs. A stub that says the deploy succeeded carries no result to take, but its upload is used up: the node keeps that word first, so that at no moment is the upload free to be taken |
| another node's record, where the disk records a canister as created | keeps what the disk has, the one trace of that canister, marked as above and published nowhere, and keeps the word that the upload is used up where the deploy on record succeeded |
| no answer | publishes nothing until there is one. Calls that reach the node meanwhile are answered `interrupted`, from its disk |

Until it has been set against the record, such an end is not handed to another node with the
upload either (§7.9): a node that took it in would know the deploy by it, and take in nothing
after. That node finds the deploy on the shared record meanwhile, where its claim finds it too.
Nor does a deploy take that deploy's upload before then: it may have succeeded, and used the
upload up. The call is refused as the server's doing, told to make the same call again in a
few seconds, and the upload is kept. Each process asks once, so this lasts for one read by
consensus after a start, or for as long as the canister gives no answer. That the record was
asked shows in the same step as what it said, so no deploy sees the one without the other.

**Used-up uploads.** A deploy that succeeds uses its upload up, on every node that holds a copy,
and the node that ran it tells the others (§7.4). A node that missed that word, or holds the
upload again after a restart, could deploy the bundle again under another attempt or mapping:
that is another call, with another claim. So a node that learns from the shared record that a
deploy succeeded keeps that as the upload's own word, whatever becomes of the result: taken in,
left on the record for want of room, or a stub with nothing to take.

That alone holds only a node that reads that deploy's record, and a call under another attempt
or mapping reads none: it is another job, under another key. A node that kept its bundle across
a restart, and was down as another node deployed a copy, heard nothing and read nothing. So the
word is on record too, under the upload's own key, stored with the result that says so, and
every claim checks it in the step that would store the claim. The canister refuses the claim
whole while the word stands, whichever node stored it and whatever the claiming node has heard.

- **What is kept** is the upload's key and a time: two hours, well past the time a copy can
  outlive the deploy, and 4096 of them at the most, the one soonest to lapse giving way. In a
  file of its own beside the job records, so a start has it before it can ask anything, and
  written by a task of its own, so a call that gives up or runs out of time does not leave it
  in memory alone. A server's bundles are uploads from its start, so the results it publishes
  then carry the word too.
- **It is not a result.** It answers no call, is found by nothing that was asked, and takes no
  deploy's place in the registry.
- **A deploy of such an upload** discards the bundle and is told what a call for any upload
  used up is told. So is one whose own result, or one taken in, says it succeeded.

**Uploads kept across a restart.** Without this section every start removes the uploads it
finds: they belonged to the sessions and tickets of a process that is gone. With shared sessions
the session outlives the process, so a node with `IMCP2_DEPLOY_SHARED_RECORDS` on keeps its
bundles (`Uploads::kept_across_restarts`):

- **A record beside each bundle** (`<key>.json`), written whole and moved into place once the
  bundle has arrived and been vetted, and again as its state changes (a copy committed, a deploy
  taking it, kept after a deploy, its holders narrowed, and on a copy each `taken` and
  hand-back that moves its time and each count of deploys a holder gives). It holds a digest of
  the session, the
  size, the holders, how many deploys have taken the upload, and when it lapses. It names no session: the store keeps uploads by that digest. It is written and
  named under the store's lock, which orders it against every other change to the upload, and
  flushed to disk off that lock, by a thread of the store's own: flushed there, every other
  upload and a worker of the runtime would wait on the disk. The take of an upload waits for
  its own record to be on disk before the deploy has its bundle, so a host that goes down with
  the deploy running comes back with it counted. Where the disk will not flush it, the deploy
  is not begun (`TakeError::NotRecorded`), and the upload is left as for a deploy that never
  began. A start, which holds up nothing, flushes each
  record before it names it.
- **A start holds again** each bundle with a record it can read and time left, with its count
  and its share of the budget (the newest first, should the budget have shrunk). One whose
  deploy was running when the process went is held as that deploy's end would have left it:
  waiting, that deploy counted, for what is left of its time and `UPLOAD_TTL` at the most. Its
  time is 35 minutes from when the deploy took it, what a deploy may last and the wait its end
  leaves: a start later than that finds it lapsed. Of a session's bundles only the newest is
  held, since an upload replaces the one before it. (The newest that still has its record: a
  bundle whose deploy was running, and whose replacement lapsed meanwhile, is held again, as
  that deploy's end would have left it in a process that had not gone.) Everything else the store named is removed,
  as before: a bundle that never arrived whole, a copy not committed, one past its time or its
  five deploys. Tickets are not kept. A bundle held again gets its record written
  anew, as no deploy's and for the wait that start gives it. A start that cannot write it takes
  the old record away, so that no later start holds the bundle again by it, and does not hold
  the bundle at all if it cannot do that either.
- **Used up comes first.** A deploy that succeeds takes its upload's record away before its
  result is written, so a process that went between the two does not hold again a bundle its
  own records call used up. Should that record not be removable (a disk that takes no write),
  the node logs an error, and a start may hold the bundle again. It is then the result that
  keeps the upload from another deploy: a deploy of an upload that a result known to the node
  says has succeeded, its own or one taken in, discards the bundle and is told there is no
  such upload.
- **The record says how the upload stands, or is not there.** One that cannot be written takes
  the one before it away: the next start then removes the bundle, where the older record would
  have it held again with a deploy fewer than it has had. If that one cannot be removed either,
  a deploy about to take the upload is not begun (`TakeError::NotRecorded`), and the upload
  stays for the call that follows. An upload that leaves the store (a holder says it was
  deployed, it lapsed, a newer one took its place, its deploy used it up) is off the record
  there and then, before its tree is removed on a thread of its own.
- **Asked for an upload it holds again,** a node answers `held`, with the results of its deploys
  and their count. A copy below defers to it as to any holder above (§7.4), and one that had
  heard a deploy begin there has now heard it end.
- **A stop leaves an interrupted deploy's bundle in place** too, though it hands the upload back
  to its copies. After the restart the node and its copies all hold it. A copy treats the node
  as one that left (it does not wait on it, and takes no `taken` from it), so either may run the
  next deploy. The lease keeps that to one at a time, the claim keeps one call to one run, and a
  deploy that succeeds on either tells the other (`done`) and puts the word that the upload is
  used up on record, which holds a node that missed `done`. Each counts the upload's five deploys
  from what it last heard, so an upload held twice can get a few more.
- **Why the setting is the condition.** Without shared sessions nobody could reach a kept bundle,
  and a bundle held again beside its copies is safe only under the lease.
- **Its limit is the upload's life:** five minutes, and five more after a deploy that did not
  succeed. A restart fits in that. A longer outage does not, and the upload has lapsed.

**What it closes:**

| Before | With this section |
|---|---|
| Results reach holders only. With one copy, or none made, a call for a deploy whose node is down is told to call again (§7.9) | Any node answers, from the canister |
| A copy that never heard `taken` deploys the upload again after the fence (§7.9) | Its claim finds the job, and nothing runs |
| A holder that missed `done` (it was down, or is back with nothing in memory) deploys a used-up upload again, asked under another attempt or mapping (§7.3) | Its claim is refused: the word that the upload is used up is on record |
| A home paused past the fence, or cut off from its peers both ways, deploys while a copy runs the same call or another of the session (§7.4, §8) | The same call is one claim. Another deploy of the session is refused while the lease stands, and the paused or cut-off node stops its own |
| Around a membership change one session can have a chain on each of two nodes (§8) | The lease is the session's, whatever the nodes think of each other |
| A roll of every node loses the uploads still waiting (§7.8) | Each node holds its uploads again after its restart, within their five minutes |

**What it costs, and leaves:**

- **A deploy waits on the canister before it begins:** one update, about 2 s. None begins while
  the canister cannot be reached, as no sign-in does in shared mode, and a deploy under way when
  it goes is interrupted after 75 s.
- **A crash leaves the canister a write behind.** What the other nodes say of that deploy can
  miss the last canisters it created until the node is back. The answer says so.
- **A node that never comes back** leaves its deploy's last published state as the answer, for
  the record's day. Its bundle went with it, unless a copy holds it.
- **A deploy that stalled is answered to the session that began it.** The same user under a new
  session finds results, not a record that never ended.
- **A process frozen for longer than a lease stands,** whose clock stood still with it, learns
  of it at its next renewal: up to 30 s after it runs again, and its deploy ends within 20 s
  more, beside a deploy that took the lease in between. One whose clock ran on stops its deploy
  as it wakes.
- **A pointer under a retired key is sealed again** by the node that stored it, at its next
  publish of the job: the restart that ends an emergency rotation does that for every result
  the node holds (runbook 4.6). Until then a result is found by its own key and not by what
  was asked.
- **A withdrawal takes its pointer first, and gives up the job only where no pointer stands:**
  the job and its lease go in a call the canister applies only while nothing stands under what
  was asked (`Absent`). While the job's record stands no other node can claim the job, so none
  comes to run a deploy under a pointer of this claim's: it would find its deploy by a pointer
  it does not own, and could not store again were this node to take it later, or its sealing
  key to be retired. The claim being withdrawn can land once more between the two calls and
  store the pointer anew: the second call then finds it, the job stays, and the withdrawal
  goes round again. A pointer another claim stored is none of this one's, and the job goes all
  the same.
- **A pointer follows the claim that holds its job.** A claim that got no answer is given up,
  and its withdrawal takes the pointer by that claim's revision whenever it lands. When the
  same call has claimed the job again meanwhile, the pointer is stored again under the new
  claim's revision: by that claim, and by each renewal and by the end after it, should the
  claim's own try have failed. The late withdrawal then finds another revision, and leaves it.
- **A pointer that could not be put right fails the publish,** where that may be the job's last:
  its end, or a result a node says again at a start. The publish is then made again until the
  pointer is stored too. A renewal goes through all the same, and the next one looks again.
- **A pointer is kept as long as its record, within 45 minutes.** It is stored with the claim,
  for as long as the record is then, and a publish leaves it as it stands. Where the record
  comes to outlast it by more than that (the end a node gives, hours later, to a deploy its
  earlier process left running is kept a day from then), the node's publish stores its own
  pointer again, to last as long. A deploy that ran its course costs no such write, and a
  pointer that names another job is left.
- **A deploy that never began is still numbered** among an upload's deploys, so that what the
  holders tell each other of a deploy's number stays in order. Neither its holder nor a copy holds it against
  the upload's five: how many never began goes to the copies with how many took it, at each
  `kept` and hand-back. What a holder takes in is how many were taken and how many of them
  ran, the most either side knows of each. Two holders can each have taken the deploy of one
  number, of which one ran and the other was kept from beginning by the first's claim: the
  one that ran is counted, and is not taken back by the other's word. A node from before this says the one count, and a copy then counts
  them all. The number
  is a byte, so an upload is handed to a deploy 255 times at the most
  (`MAX_TAKES_PER_UPLOAD`), begun or not, and the last time uses it up: a count that stood
  still there would take every later deploy for one that never began.
- **The fleet's own refusals stand.** A copy that heard a deploy begin and never heard its end
  still refuses to deploy that upload (§7.9), though the canister may hold the result by now.
  The next deploy then takes a new upload. Letting the fence read the records is later work.
- **A mixed fleet.** A node with the setting off neither claims nor honours a lease, and removes
  its uploads at a start. Upgrade the canister, roll every node to a version that has the
  setting, then turn it on everywhere (runbook 6.6).
- **At the canister's cap** (`max_deploy_records`, `max_deploy_bytes`) no deploy begins, and one
  that runs is interrupted after 75 s in which its record could not be stored. Nothing is
  evicted to make room: a result given up early would let the same call deploy again. A deploy
  that was admitted can so be unable to store its end until records lapse (its result grows
  the record). Reserving that room at the claim is later work. A success adds no record by
  count: its write gives the lease up as it stores the used-up word.
- **Only a success is put on record as using an upload up.** An upload used up by a refusal
  before its deploy ran, or by its fifth deploy, is known to the nodes that were told. One that
  missed it refuses the bundle again for the same reason, or runs it once more.
- **A success that cannot be stored while its lease lapses** leaves the upload free on record
  until the write lands. That takes a node cut off from the canister from before the deploy
  ended and for most of the two minutes a lease stands: the end is tried again every 30 s at
  the most. The other holders are still told directly (`done`).
- **A result taken in is kept within the bounds a deploy is begun within,** judged in the step
  that takes its place in the registry: a deploy begun in the same moment may have taken the
  last place there was, and the result is then answered from the record.
- **New data in the canister:** canister ids and log tails, sealed, for a day. The privacy draft
  says so, pending sign-off.
- **The pointer by what was asked is one user's.** On a server that takes uploads, what was
  asked names an upload, and an upload is one session's. Were bundles named by path shared this
  way, two users deploying the same path with the same arguments would share one pointer, and
  only the first one's result would be found by it.
- **Queries can be withheld or stale.** At worst one call is answered `in_progress` or
  `interrupted` wrongly, or goes on to a claim. Nothing begins by a hint, and nothing is ended
  on record by one: that takes a read by consensus.
- **An earlier process's last word can cross a recovery.** A node that ends a deploy its
  earlier process left running stores that end at the revision it read, and keeps that revision
  for it, on disk too. So does a node that finds such an end on record, by a claim or at a
  start, and comes to publish it again. If that process's own end is still on its way and lands after, the
  canister holds the real result, which nothing this node publishes later writes over, and this
  node keeps answering with the end it made until its record lapses.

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
| With §7.10: the session canister cannot be reached | No deploy begins. One that runs is interrupted after 75 s without a renewal, and its end is published once the canister is back. Calls for deploys a node knows are answered as before | a tool error (HTTP 200): "it could not record the deploy with the servers it shares deploys with … call icp_deploy again with the same arguments in a few minutes" |
| With §7.10: the node that runs a deploy crashes and stays down | After 120 s without a write of its record, the other nodes answer for it, and the session's lease has lapsed | `interrupted`, with the mapping that node had published and a warning that it may list less than was created; until then `in_progress` |
| With §7.10: a process frozen past its lease runs again | It stops its deploy at once if its clock ran on, and otherwise at its next renewal if another node took the lease meanwhile (if none did, it renews and goes on) | `interrupted`: "this server could no longer confirm … that this deploy was the session's only one, and stopped it" |

**Residual risk.**
- Around a membership change, one session can briefly have two chains on two nodes, so two
  concurrent deploys of the same project could each create canisters (the #291 concern).
- A home paused for longer than the fence of §7.4 can resume a deploy while a copy runs it too,
  and so can a home cut off from its peers both ways whose client sends the deploy again
  elsewhere.

Both are closed where the nodes share their deploys through the session canister (§7.10):
- a deploy is claimed there before it runs, so the same call begins one deploy;
- whichever node runs a deploy takes the session's lease with that claim, renews it while
  running, and releases it after, so a session has one deploy at a time.

What is left with it on is a process frozen for longer than a lease stands whose clock stood
still with it: it stops its deploy up to 50 s after it runs again (§7.10, *What it costs, and
leaves*). With it off, both risks stand.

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
- **Deploy records (§7.10).** `IMCP2_DEPLOY_SHARED_RECORDS` turns them on, with sharing on and
  with a fleet or without.
  - `imcp2 shared-config-check` says whether deploy records are shared or on this node alone.
  - `imcp2_deploy_claims_total{outcome}` counts the claims: `claimed`, `begun` (another node had
    begun the deploy), `used_up` (a deploy had used the upload up), `session_busy`, `unavailable`
    (no deploy began for want of the canister).
  - `imcp2_deploy_lease_lost_total` counts the deploys a node stopped because it could not keep
    its session's lease.
  - `imcp2_shared_canister_deploy_records` and `imcp2_shared_canister_deploy_bytes` show what
    the canister holds against its caps, and `imcp2_shared_canister_events_total` gains
    `deploy_stored`, `deploy_removed` and `deploy_refused` (refused at a cap).
  - The calls themselves are in `imcp2_shared_canister_calls_total`, under `put_deploy_records`
    and `get_deploy_records_non_replicated`.
  - A node with the setting on logs an error at each status read (every 15 minutes) if the
    canister has no deploy-record methods: every deploy is refused until it is upgraded.
- **Runbook:** section 6.5 (settings, checking, adding or removing a node, rolling restarts,
  room, a peer down, deploys waiting on the fence), section 6.6 (deploy records: enabling order,
  what to watch, the caps, turning them off), and a line in the emergency rotation (4.6): it
  re-keys the peer channel too.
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
| `crates/imcp2-core/src/deploy/jobs/shared.rs` | Sharing the deploys with the other nodes (§7.10): the `Shared` store an embedder provides, the claim, the lease and its renewal, publishing, what a record found there says of a deploy (`Began`), and a deploy whose node went silent |
| `src/shared/deploy_records.rs` | The session canister as that store: the four kinds of record, their keys, sealing, the claim as one `put_deploy_records` call, lookups by query, reads by consensus, a record's age |
| `crates/imcp2-session-api`, `crates/imcp2-session-canister` | The deploy-record methods, types, caps and storage (design record 4.11) |
| `crates/imcp2-core/src/deploy/uploads.rs` | Tickets that name their node; ids read by their random part; receiving a copy without a ticket, pending until commit; holder states, pins, and what each holder remembers of the uploads it took; the events; bundles kept across a restart, each with a record beside it (§7.10) |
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
- **Shared records (§7.10):**
  - *the canister* (`crates/imcp2-session-canister/src/state/tests.rs`, `mod deploy_records`):
    the four modes, a put in conflict answered with the record in its way, all or none, expiry
    as absence, the caps with no eviction, the purge phase and its budget, access, and a seeded
    model run that checks the indexes and the counts after every operation;
  - *the store over the canister* (`src/shared/deploy_records.rs`): a claim is one node's and
    every node reads it; a lease lapses unless renewed, under the revision it was claimed with,
    and a node that lost it still publishes its end; a late release removes nothing a later
    claim stored; a withdrawal takes a record under the revisions its job gave it and no
    other, takes the pointer its claim stored, and goes through though the lease is another
    node's by now; a read by consensus is not a replica's word, and follows the pointer; a
    record that cannot be read is on record all the same; a pointer that cannot be read is
    sealed again by its node, and one that would lapse long before its record is stored again;
    a pointer an abandoned claim left is taken along by the next; a withdrawal takes its
    pointer before the job can be claimed again; a pointer that could not be
    put right has the publish made again;
    a record's age runs from its last
    write by the canister's clock; a node's own leftovers are stored over only when it says
    so; a claim is retried within its window; a replica cannot forge or move a record; a node
    on another keyring shares nothing; a new epoch is told;
  - *the registry* (`jobs/shared.rs`, two registries over an in-memory store with the same
    rules): one node claims and all answer; a session's second deploy is refused on any node; a
    lease is renewed while its deploy runs and lost with the store; a lease another node took
    ends the deploy at once; a deploy whose node went silent is said to have stalled, and its
    node's later word replaces that; a record this process left is stored over, and one an
    earlier process left running is cut off; a stale hint does not end a deploy that has its
    result; a recovered end is stored at the revision it was read at; a job begun meanwhile is
    not taken for the recovered result; a late end leaves the lease the session's next deploy
    took; a claim whose answer was lost is taken off the record, and one that lands after its
    withdrawal is taken off too; a recovered end keeps its number across a restart; a result
    unsaid does not keep the registry; a deploy a hint shows nothing of is confirmed by
    consensus, and so is one under an earlier session, by what was asked; a retry of a
    forgotten job writes nothing over the one in its place; a recovered end is tried until it
    is taken; a result not published at the start is tried again; a record too large is cut
    down and said so; a renewal that lands after the withdrawal is taken off too; what is kept
    is published with the registry held for one record at a time; a deploy cut off stays the
    user's it was; a start asks the record before it says a deploy was cut off, and says so
    over the state that was read; a place kept for a deploy another node ran is given up at
    the start, and takes what that node's deploy came to where it has ended; a place given up
    for a stub leaves word that the upload is used up, and so does a look or a claim that
    meets a stub that says its deploy succeeded; the uploads known to be used up are bounded
    and outlive a start; a stub of a result is written over by
    no start; an end a start made is handed
    on only once it is settled; an end taken from the record keeps the number it is pinned to,
    and so does one a claim finds; an earlier start's end is confirmed before it is kept; a
    result on record is kept only while there is room, and one under an earlier session that
    there is no room for goes to the caller;
  - *the tool* (`deploy/mod.rs`): a deploy another server ran is answered and not run again; one
    that cannot be claimed is refused and forgotten, and does not use its upload up; one whose
    server went silent is answered from its record; a result under another session is found
    by what was asked when routing; a user's running deploy under an earlier session is not
    taken for no upload, and their result under one is answered where it is not kept; a deploy
    that cannot record taking its upload is not begun; an upload a deploy used up is not
    deployed again though it is held, and is not taken before its earlier deploy is settled;
  - *four nodes over HTTP* (`src/deploy_fleet/tests.rs`): a result is answered where no copy
    went; a deploy whose node cannot be reached is followed from its record; one whose node
    stays down is answered as interrupted, and by that node's result once it is back; a node
    back without its records answers its own deploy as cut off; a slow canister holds a
    followed call no longer than its time; a node without the upload asks the canister before
    saying so; a call whose time is up before the first look begins nothing, within that
    time; a forwarded call is given what is left of its time; a result only its node holds is
    said so at once; a holder that never answers, and a runner that never does, hold a call
    for its own time; a holder out of time is said over an earlier holder's refusal; a relayed answer that
    stalls is ended in the call's time; a result
    a node has no room for is answered from the record;
  - *kept uploads* (`uploads.rs`, `src/deploy.rs`): a bundle whole at the stop is held again
    with its session, count and time left; a partial one, a lapsed one, a pending copy and one
    with an unreadable record are removed; a deploy cut off with the process leaves its bundle
    waiting, that deploy counted; a taken upload is not held again past its deploy's time; a
    start holds neither a replaced upload nor one used up; a deploy that never began is none
    of the upload's five; what a copy's holders say is on
    its record for the next process; an upload that leaves is off the record before its tree is
    removed; a record that cannot be written takes the one before it away; a deploy whose
    taking cannot be recorded is not begun; a used-up upload whose record cannot be removed is
    said so; an upload is handed out no more often than its count holds; deploys that never began are
    none of the five on a copy either (and over HTTP: a copy is told how many never began); a store that keeps nothing clears what a keeping one
    left; a state that shares its deploys lets go of its directory when it is dropped; a claim
    and a lost lease are counted through the state's own observer.
  - *an upload used up, on record:* the canister's put that only checks stores nothing, is in
    the way of its whole call, and reads neither a time nor bytes (and the seeded run has it);
    over the canister, a success stores the word, a claim of another job of the upload is
    refused whole, the call that succeeded still finds its deploy, another upload is claimed
    as ever, and the word is no bar once its time is up; at the registry, a node that never
    heard is told by its look and held by its claim, and an end the store did not take is
    tried again within a renewal; through the tool, a node back with its bundle deploys no
    upload another node used up, by the look and by the claim;
  - *a fleet restarted over its disks* (`Deployment::restart_keeping`): every holder of an
    upload restarted in turn holds its bundle again, and the next deploy begins from it; a home
    back with its bundle after its copy's deploy succeeded is refused the next attempt before
    anything begins, and the bundle goes from every node that held it;
  - *a renamed node:* a deploy cut off is settled after its node is renamed, and a node ends
    its own deploy left running under an earlier name, as its own under the name it has now;
    - *from the review after those:* a withdrawal leaves its pointer to a job claimed meanwhile,
    and a claim that lands again amid its withdrawal is taken off whole; a start numbers what
    it shares after the numbers its records carry, and a node after its own records on the
    store; the used-up word is written though its caller gave up; a deploy that ran is counted
    whatever another holder was spared; a start that cannot rewrite a bundle's record takes it
    away; a start publishes its successes with the word that their uploads are used up; a result
    numbered behind the store is published again after its number, and a pinned end is not; a
    bundle's record is flushed off the store's lock, and a take let go of meanwhile, or one
    whose record the disk would not flush, leaves the upload as it was; a call that is over
    is not served by a wait answered at once; an end published where nothing stood is settled
    once it is taken, and one refused there is set against the record again; a node goes on
    numbering after a record it ends by a look; a lease is watched from when its claim was
    sent; the lease a result on record still names is given up, at a start, by a look and by
    a claim; a withdrawal takes its pointer before the job can be claimed again, takes a claim
    that lands again amid it off whole, and gives up its job beside another claim's pointer;
    the canister takes a call that leaves an over-full store no fuller; a node publishes its
    own results again under whatever name it ran them, and not one it took in; a result is not
    taken in over a deploy begun in the same moment; a result a node stored and reads back
    from the record is its own, under the name it has now, by what the canister holds and not
    by a replica's word for who stored it or its number;
  - *the lease of a deploy cut off* is given up with its end: by the look a call takes, where
    the claim of the same call finds the deploy, by the start that settles it (from the record
    where the disk is behind), and by the try that lands where one did not; over the fleet,
    the session's next deploy is another node's to claim at once.
- **Not covered by a test:** the keep-alive timing on a real partition. For §7.10: the place
  where a deploy that succeeded takes its upload off the record (the harness cannot take a
  deploy to success; the store's part of it is tested), two real
  deploys racing for one claim over HTTP (the harness cannot take a deploy past its identity
  step, so the race is tested at the registry and at the store; for the same reason a claim
  refused for a used-up upload is tested there and through the tool, and over HTTP by the look
  that comes before it), a start that can neither rewrite nor remove a bundle's record (a store
  makes its directory its own again at every start, so a test cannot keep it from both), that an
  upload's record is flushed before it takes its name, and the canister's methods in PocketIC.
- **The existing suites stay green with the settings unset** (no behaviour change).

## 14. Open questions

1. **The peer port:** one fixed port fleet-wide, or per node in the list? (The list allows either.)
2. **Resumable uploads:** should a later version let an upload cut off by its home going down go
   on at the next home, from where it stopped? Copies cover every later moment (§7.6).
3. ~~When the per-session lease (§8) becomes worth its interface change.~~ Settled: it is in the
   canister with the deploys' records (§7.10), behind `IMCP2_DEPLOY_SHARED_RECORDS`. What is
   open is when to turn it on by default, and whether the fence should then read the records
   instead of asking the holders.
4. **Failure domains:** should the peers list carry a zone per node, so that copies go to other
   hosts or data centers first?
5. **The fence's figures:** the keepalive (10 s and 10 s) and the 60 s wait are tunables. A
   shorter keepalive shortens the wait after a host goes down, at the cost of more pings.
