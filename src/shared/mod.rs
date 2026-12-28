//! Sessions shared between imcp2 processes through an ICP canister.
//!
//! Behind a non-sticky load balancer, every hop of a sign-in
//! (`/oauth/register → /oauth/authorize → II → /oauth/connect/redeem →
//! /oauth/token → /mcp`) may land on a different node. In shared mode the
//! granted II sessions live in one canister, sealed under a keyring every node
//! holds ([`SealingKeys`]), and every short-lived credential (the connect
//! cookie, the authorization code, the access token, the client id) is
//! self-contained, so no hop depends on the memory of the node that served the
//! previous one.
//!
//! The design record is `docs/scoping-shared-sessions.md`; comments here cite
//! its sections ("design record §7") and decisions ("design record D4"). The
//! operator's runbook is `docs/shared-sessions-operations.md`.
//!
//! The formats and the cryptography are pure (no network, no clock of their
//! own):
//!
//! - `keys`: the keyring, the states of its kids against the key checks the
//!   canister publishes, and the protocol's fixed derivations (namespace,
//!   record key, the connect's X and S seeds, code proof, token binding).
//! - `seal`: the XChaCha20-Poly1305 envelope, its text forms, and the opening
//!   table that decides between a definitive refusal and "unavailable here".
//! - `codec`: the versioned plaintext payloads (record, cookie, code, token).
//! - `dcr`: the self-describing `imcp2_dcr1.` client ids, decoded in both modes.
//! - `clock`: the clock seam the expiry checks read.
//!
//! The runtime pieces built on them hold state and policy but make no canister
//! calls (the canister client and the sync loop come on top), so each is
//! tested on its own:
//!
//! - `mirror`: this node's copy of the canister's records (sealed, all
//!   namespaces), the final tombstones and negative answers that decide what it
//!   may still honour, the index of sessions opened into an `Identities`, the
//!   budget of replicated reads, the generation that keeps answers read before
//!   an epoch resync out of the rebuilt mirror, and the single-flight helper
//!   that makes concurrent requests for one key share one call.
//! - `exchange`: the per-node cache and budget of `/oauth/token`'s code
//!   exchange (single flight, cached outcomes, bounded retries).
//! - `touch`: the activity reports that keep a session from the idle purge,
//!   sent only when they can matter.
//! - `registrar`: the redeem seam (Internet Identity in production, a stub in
//!   tests).
//! - `metrics`: the `imcp2_shared_*` collectors, created unregistered.
//!
//! The canister client talks to the canister:
//!
//! - `backend`: the seven methods a node calls, as queries, replicated reads or
//!   updates, each bounded by a call timeout and counted in the metrics, with
//!   the failures that bring no answer told apart from the canister's typed
//!   errors. In test builds it can also call `memory_canister`, the canister's
//!   real state machine run in process, with fault injection, lagging and lying
//!   queries, snapshots and call counters, for the multi-node tests.
//!
//! The engine puts it all together, one per process:
//!
//! - `sessions`: [`SharedSessions`], its configuration, status and readiness,
//!   the servers attached to it, and the crate-internal capabilities the shared
//!   OAuth flow builds on (sealing under the verified kid, the retried
//!   `put_session`, one `consume_code`, mirroring and adopting an opened
//!   record, noting activity).
//! - `sync`: the one loop that keeps the mirror current: startup key checks, a
//!   full replicated fetch, then free query polls that may only add, replicated
//!   fetches that alone move the cursor, delete for good and notice a restore,
//!   touch flushes, status reads and housekeeping. Each step is an `async fn`
//!   tests call directly; the loop only schedules them by the clock.
//! - `resolve`: whether an access token names a session this node may serve,
//!   with the mirror as the existence authority, query read-throughs that may
//!   add but never refuse, and a budgeted replicated read for the rest.
//! - `test_support` (test builds only): a cluster of nodes over one in-process
//!   canister and one mock clock, a session granted end to end, and the token
//!   step through the exchange cache.
//! - `failure_matrix` (test builds only): the plan's failure matrix, row by
//!   row, at the engine level.
//! - `multi_instance_tests` (test builds only): four servers of one deployment
//!   over one canister, driven through their real routers as a non-sticky
//!   load balancer would, with the MCP client, its browser and Internet
//!   Identity played by the tests.
//!
//! The OAuth flow consumes it in `auth/shared_flow.rs` (register, authorize,
//! redeem, token and the `/mcp` gate of a sharing server), and
//! [`McpServer::with_shared_sessions`](crate::McpServer::with_shared_sessions)
//! attaches each server to the engine.
//!
//! # Wire contract
//!
//! Every label, prefix and byte layout in these files is read by other nodes,
//! possibly running another release, and outlives a deploy: records stay in the
//! canister up to a grant's 31 days, and clients hold codes, tokens and client
//! ids. None changes in place. A change is a new label or version, readers ship
//! one release before writers, and golden vectors in each file's tests pin the
//! current bytes.

// Everything here is reached from the shared branches of the OAuth flow
// (`crate::auth::shared_flow`) and `McpServer::with_shared_sessions`; what only
// the tests use is compiled only for them, so the compiler still says when a
// piece stops being used.
pub(crate) mod backend;
pub(crate) mod clock;
pub(crate) mod codec;
pub(crate) mod dcr;
pub(crate) mod deploy_records;
pub(crate) mod exchange;
#[cfg(test)]
mod failure_matrix;
pub(crate) mod keys;
#[cfg(test)]
pub(crate) mod memory_canister;
pub(crate) mod metrics;
pub(crate) mod mirror;
#[cfg(test)]
pub(crate) mod multi_instance_tests;
pub(crate) mod peer_tls;
pub(crate) mod registrar;
pub(crate) mod resolve;
pub(crate) mod seal;
pub(crate) mod sessions;
mod sync;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) mod test_vectors;
pub(crate) mod touch;

pub use keys::{KeysError, SealingKeys};
pub use peer_tls::{peer_key_fingerprint, PeerKeys, PeerTlsError};
pub use sessions::{KidStatus, SharedSessions, SharedSessionsConfig, SharedStatus};
