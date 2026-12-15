//! On-demand per-app delegated identities.
//!
//! Session model (per the Internet Identity MCP server guide): at connect time
//! the server generates a fresh Ed25519 **session key `S` per user-connection**,
//! and II binds a time-boxed **grant** for it to the user's anchor — the session
//! key's principal `self_authenticating(session_pubkey)` IS the identity the
//! grant is bound to. It gets bound via the **registration-delegation** connect
//! flow (see `crate::auth`): the server also mints a per-connect **registration
//! key `X`**; II delivers a short-lived, TWO-hop chain `P_reg -> Y -> X` to the
//! pinned callback page — the canister-signed `P_reg -> Y` targets an ephemeral
//! key `Y` held only by II's frontend (so the piece that transits the IC is inert
//! on its own), and the browser-signed `Y -> X` extends it to our registration
//! key — and the server redeems it with ONE `mcp_register_v2(pub(S))` call signed
//! as `X`. The anchor and the consent values (permissions, max_ttl) are NOT sent:
//! the consent was captured earlier by II's frontend at
//! `prepare_mcp_registration_delegation` and stored server-side keyed by `P_reg`,
//! and II recovers both it and the anchor from `caller() == P_reg`
//! ([`Identities::redeem_registration_delegation`]).
//!
//! From registration on, the server signs II's `mcp_*` calls directly with `S`
//! until the grant expires or is revoked.
//!
//! To call a canister as the user's account for a given app (e.g. `oisy.com`)
//! the server mints a **short-lived per-app account delegation ON DEMAND**:
//! signing the II calls DIRECTLY with the session key, it calls II's
//! `mcp_get_accounts` / `mcp_prepare_delegation` / `mcp_get_delegation`, passing a
//! fresh **per-app key** as the `session_key` argument. The returned delegation
//! is issued to that per-app key, so the server acts as the user's app account
//! via a `DelegatedIdentity` over the chain `[user_key -> per-app key]`. There is
//! no per-app browser sign-in flow.
//!
//! The derived `(user_key, chain, expiration)` is cached per `(session_id,
//! domain, account_number)` with a margin under the delegation's expiration; it
//! is reused until near-expiry, then re-derived. II caps every MCP account
//! delegation at **5 minutes** (`MCP_MAX_EXPIRATION_PERIOD_NS` in II's
//! `mcp.rs`; the server passes `max_ttl = null` and gets exactly that cap, or
//! less near the grant's end), so with [`REDERIVE_MARGIN_NS`] a cached entry
//! serves for at most about 4.5 minutes: an app in continuous use is re-derived
//! every few minutes, at the cost of one `mcp_prepare_delegation` update plus a
//! `mcp_get_delegation` query. That query is answered by a single replica that
//! may not yet have caught up with the update, so it is retried on
//! `NoSuchDelegation` ([`get_delegation_with_retry`]).
//!
//! ## Bounded state (CWE-770)
//!
//! Everything held here is capped, because the connect entry point is reachable
//! without authentication: `/oauth/authorize` mints one `Session` (two Ed25519
//! keypairs) per request, so an unauthenticated `GET` loop would otherwise grow
//! the map forever. Two mechanisms, working together:
//!
//!   * **Admission** ([`make_room`], on every session creation): prune what is
//!     stale, evict the oldest PENDING connects past [`MAX_PENDING_CONNECTS`],
//!     and refuse a new session outright past [`MAX_SESSIONS`] — never evicting a
//!     live grant to make room. This is what bounds the map *between* sweeps.
//!   * **Reaping** ([`Identities::reap_expired_sessions`], on a 60s timer):
//!     expired grants and abandoned connects (pending for more than
//!     [`PENDING_CONNECT_TTL_NS`]) leave the map.
//!
//! Per session, the delegation cache is capped at [`MAX_APP_DELEGATIONS`]
//! entries, evicted by nearest expiry — a session picks its own cache keys
//! (one per `(origin, account)` it asks for), so that map is caller-driven too.
//!
//! ## Sessions owned elsewhere (shared mode)
//!
//! By default this store is the only place a session exists: it mints `S` and
//! `X`, and redeems the chain itself. A deployment that shares sessions across
//! processes keeps the authoritative copy elsewhere and uses this store as a
//! per-process cache of it, through a few additive seams that change nothing
//! for a store built with [`Identities::new`] alone:
//!
//!   * [`MissingSession::Refuse`] ([`Identities::with_missing_session`]): a call
//!     naming a session the cache does not hold fails with the reconnect
//!     message instead of minting a fresh, never-registered `S` for it.
//!   * [`Identities::verify_registration_chain`] then
//!     [`Identities::register_session_key`]: the two halves of
//!     [`Identities::redeem_registration_delegation`], over key seeds the caller
//!     supplies, and neither touches the session map.
//!   * [`Identities::adopt_session`] / [`Identities::remove_session`]: put a
//!     granted session from the shared store into the cache, or drop it. The
//!     cache has its own cap ([`Identities::with_session_cap`]); at that cap
//!     only sessions idle past [`ACTIVE_SESSION_WINDOW_NS`] are evicted, so a
//!     session in use is never dropped to make room ([`AtCapacity`] instead).

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use candid::{CandidType, Decode, Encode, Principal};
use ic_agent::{
    identity::{
        AnonymousIdentity, BasicIdentity, DelegatedIdentity, Delegation, DelegationPermissions,
        SignedDelegation,
    },
    Agent, Identity,
};
// rmcp re-exports schemars 1.x; the `#[tool]` output-schema machinery requires
// THAT version's `JsonSchema`, so derive the MCP output types against it.
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// Re-derive once the cached delegation is within this margin of expiry, so a
/// call never goes out with an about-to-expire delegation. Against II's
/// 5-minute cap on MCP delegations this leaves a cached entry about 4.5 minutes
/// of use before the next `prepare`/`get` round trip.
const REDERIVE_MARGIN_NS: u64 = 30 * 1_000_000_000;

/// Waits between successive `mcp_get_delegation` attempts when II answers
/// `NoSuchDelegation` for a delegation `mcp_prepare_delegation` has JUST
/// minted. `prepare` is an update: `call_and_wait` returns once the subnet has
/// certified it. `get` is a query, answered by whichever single replica the
/// boundary node picks, and that replica may still be a block or two behind
/// the certified state — the signature is simply not in its copy of II's
/// signature map yet. Nothing is wrong with the request, so the SAME request
/// (same origin, account, per-app key and expiration) is sent again after a
/// pause, as II's own frontend does (`retryGetDelegation` in
/// `fetchDelegation.ts`: up to five tries, waiting 0, 1, 2, 3, 4 s). One
/// immediate try plus these three waits — six seconds in all — covers the lag
/// comfortably without stalling a tool call for long when something else is
/// wrong. Only `NoSuchDelegation` is retried: `Unauthorized` means the grant is
/// gone, and a transport or decode failure is reported as is.
const GET_DELEGATION_BACKOFF: [Duration; 3] =
    [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3)];

/// Ceiling on **connects in flight** — sessions minted by `/oauth/authorize`
/// that have not (yet) redeemed a grant. That endpoint is UNAUTHENTICATED, so
/// each request would otherwise add a permanent `Session` (holding two Ed25519
/// keypairs) to the map: a bare `GET` loop is an unbounded-growth primitive
/// (CWE-770). Once the cap is reached a new connect evicts the OLDEST pending
/// one ([`make_room`]) rather than being refused, so a flood churns its own
/// entries out instead of blocking sign-in, and granted sessions are never
/// touched. Also the cap on `AuthStore.authz`, which holds one entry per
/// pending connect (see `crate::auth`), so the two maps stay in step.
pub const MAX_PENDING_CONNECTS: usize = 1_024;

/// Hard ceiling on the session map. Only sessions holding a redeemed grant can
/// push toward it (pending ones are bounded far lower by
/// [`MAX_PENDING_CONNECTS`]), and each of those costs a real II consent, so this
/// is a backstop rather than an attacker-reachable limit: a live grant is never
/// evicted to make room, and a connect that would exceed the cap is refused with
/// [`AT_CAPACITY_MSG`]. The default of [`Identities::with_session_cap`].
const MAX_SESSIONS: usize = 20_000;

/// How long a session that never redeemed a grant is kept before the reaper
/// treats the connect as abandoned. Comfortably past the hosted server's
/// 10-minute `CONNECT_TTL`, after which no new redemption can start, so the
/// redemptions this can cut short are ones that started in time and then ran
/// past the 15 minutes. Those fail with [`SIGN_IN_DROPPED_MSG`] (see
/// [`Identities::redeem_registration_delegation`]) rather than re-create the
/// session with a key II never registered.
const PENDING_CONNECT_TTL_NS: u64 = 15 * 60 * 1_000_000_000;

/// What a redemption answers when its connect's session is gone: reaped (see
/// [`PENDING_CONNECT_TTL_NS`]) or evicted at capacity, before or while the
/// `mcp_register_v2` call ran. Shown to the user on the callback page.
pub const SIGN_IN_DROPPED_MSG: &str = "This sign-in was dropped before it could finish: it took \
     too long, or the server was busy. Start the sign-in again.";

/// Per-session ceiling on cached per-app delegations. `store` inserts one per
/// distinct `(derivation origin, account)` a session asks for, so a single
/// authenticated session could otherwise inflate its own map without limit by
/// requesting delegations at many origins. Generous next to real use (an agent
/// touches a handful of apps per session); eviction is by expiry, and an evicted
/// entry is simply re-derived on the next call.
const MAX_APP_DELEGATIONS: usize = 64;

/// Shown when a connect can't be started because the session map is at
/// [`MAX_SESSIONS`]. Actionable: the caller should retry, not re-register.
const AT_CAPACITY_MSG: &str =
    "This server is at capacity for Internet Identity sessions right now. \
     Wait a few minutes and start the sign-in again.";

/// Internet Identity instance, single source of truth. Default: **`beta.id.ai`**.
/// A real domain is required: the raw `<canister>.icp0.io` origin is rate-limited
/// (HTTP 429) for the browser login SPA, leaving the II popup blank. Used for the
/// connect-time `/mcp-beta` (staging) handshake (browser). Override with `II_URL`.
const II_URL_DEFAULT: &str = "https://beta.id.ai";

/// Canister id of that same II instance, used for the on-demand account
/// delegation calls (`mcp_get_accounts` / `mcp_prepare_delegation` /
/// `mcp_get_delegation`). Default is the `beta.id.ai` canister. Override with
/// `II_CANISTER_ID`.
const II_CANISTER_ID_DEFAULT: &str = "fgte5-ciaaa-aaaad-aaatq-cai";

/// Production Internet Identity origin, used by the `/mcp` (production) instance.
/// Override with `II_URL_PROD`.
const II_URL_PROD_DEFAULT: &str = "https://id.ai";

/// Canister id of production Internet Identity (the canonical II canister).
/// Override with `II_CANISTER_ID_PROD`.
const II_CANISTER_ID_PROD_DEFAULT: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";

/// Message shown whenever II reports the grant is gone (`Unauthorized`) or the
/// stored grant expiration has passed. Per the spec, any `Unauthorized` means the
/// session is over — the caller must start a fresh connect with a fresh session
/// key; it must NOT retry.
/// The one answer that ends a session for good: the grant expired, was revoked
/// at id.ai, or was replaced by a newer connection, as Internet Identity itself
/// reported it. Every other failure to derive or refresh a delegation is
/// transient. Public so an embedder holding a long-lived signer (the local
/// server's deploy tools) can tell the two apart and stop signing on this one.
pub const RECONNECT_MSG: &str = "Your Internet Identity session is over (the grant expired, was revoked, \
     or was replaced by a newer connection). Reconnect with Internet Identity to continue — do not retry.";

/// Shown when a tool needs update (write) access but the II session is
/// query-only (`permissions = "queries"`). II's consent screen requires the user
/// to pick an access level — "Questions only" or "Actions & questions" — and this
/// is what the former grants; there is no read-only toggle to turn off, so the
/// message names the choice the user actually has to make. The IC rejects update
/// calls made through such a session's delegations at ingress, which would
/// otherwise surface as an opaque low-level rejection — so we stop early with an
/// actionable message (H2).
const READ_ONLY_MSG: &str = "This Internet Identity session was authorized for \"Questions only\", so it \
     can't make changes. Creating, installing, starting, stopping, or deleting canisters — and even \
     reading canister status — are update calls a Questions-only session can't make. Reconnect with \
     Internet Identity and choose \"Actions & questions\" on the consent screen, then try again.";

/// One Internet Identity instance this server can connect users against —
/// purely *which II* (origin + canister), nothing about where the instance is
/// mounted on this server: the mount path is deployment composition, chosen in
/// `McpConfig` when the instance's routers are built. Each instance gets its
/// own `Identities` + `AuthStore`, so sessions/tokens never cross instances;
/// II trust in the user's settings is by ORIGIN, which all instances share.
#[derive(Clone, Debug)]
pub struct IiInstance {
    /// Short name for logging ("beta", "prod").
    pub name: &'static str,
    /// Origin of the II instance (no trailing slash), e.g. <https://beta.id.ai>.
    pub ii_url: String,
    /// Canister id of that II instance — the target of the `mcp_*` calls.
    pub ii_canister: Principal,
}

impl IiInstance {
    /// The default instance: beta Internet Identity (`II_URL` / `II_CANISTER_ID`).
    pub fn beta() -> Result<Self, String> {
        Ok(Self {
            name: "beta",
            ii_url: env_origin("II_URL", II_URL_DEFAULT),
            ii_canister: env_principal("II_CANISTER_ID", II_CANISTER_ID_DEFAULT)?,
        })
    }

    /// The production instance (`II_URL_PROD` / `II_CANISTER_ID_PROD`).
    pub fn prod() -> Result<Self, String> {
        Ok(Self {
            name: "prod",
            ii_url: env_origin("II_URL_PROD", II_URL_PROD_DEFAULT),
            ii_canister: env_principal("II_CANISTER_ID_PROD", II_CANISTER_ID_PROD_DEFAULT)?,
        })
    }
}

/// An origin from the environment (no trailing slash), with a default.
fn env_origin(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string()).trim_end_matches('/').to_string()
}

/// A principal from the environment, with a default.
fn env_principal(var: &str, default: &str) -> Result<Principal, String> {
    let raw = std::env::var(var).unwrap_or_else(|_| default.to_string());
    Principal::from_text(&raw).map_err(|e| format!("invalid {var} '{raw}': {e}"))
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
}

/// A session counts as *active* on the `/version` `active_sessions` gauge if it
/// showed activity within this window. Activity is any authenticated MCP request
/// (bumped via [`Identities::touch_session`]) plus the connect that redeems the
/// grant (`set_grant_expiration` stamps the same field), so a freshly-connected
/// session is active from the start, before its first tool call. Unlike `live_sessions`
/// (open grants), this tracks who is USING the server right now, so operators
/// can time a redeploy for a low-traffic moment: a restart wipes the in-memory
/// session/token maps and forces every currently-connected client to reconnect,
/// so the disruption falls on whoever is active around the deploy. 15 minutes is
/// long enough to ride out the idle gaps between an agent's tool calls (so a
/// user mid-task doesn't flicker off — the bug that motivated splitting this
/// from `live_sessions`), short enough that a client gone quiet drops off well
/// before it would matter for deploy timing. In stateless mode a disconnect is
/// unobservable, so activity is the only available proxy for "still here".
const ACTIVE_SESSION_WINDOW_NS: u64 = 15 * 60 * 1_000_000_000;

/// How often a deployment asks II which of its sessions have ended
/// ([`Identities::sweep_ended_sessions`]): a replaced or revoked session leaves
/// the live gauge within about this long. Ten minutes matches the shortest
/// grant II issues, so it is as fine as a session's own lifetime is coarse, and
/// costs II one query per thousand sessions per sweep.
pub const LIVE_SESSION_SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Most session principals one II `mcp_filter_live_sessions` call looks up:
/// II's own limit, past which it refuses the whole call.
const FILTER_LIVE_SESSIONS_MAX_PRINCIPALS: usize = 1_000;

/// How long a sweep waits for one `mcp_filter_live_sessions` call before
/// giving the round up as failed. An update call is answered within seconds;
/// this bounds the wait even when the injected agent's HTTP client sets no
/// timeout of its own, which would otherwise leave a sweep parked on a silent
/// connection forever and every later round with it.
const FILTER_LIVE_SESSIONS_CALL_DEADLINE: Duration = Duration::from_secs(120);

/// The two `/version` session gauges, returned together by
/// [`McpServer::session_gauges`](crate::McpServer::session_gauges) so a scrape
/// locks and iterates the session map once and reports a consistent
/// `active <= live` pair.
#[derive(Debug, Clone, Copy)]
pub struct SessionGauges {
    /// Sessions holding a currently-valid II grant (the `live_sessions` gauge).
    pub live: usize,
    /// The subset also active within the last 15 minutes (the
    /// `active_sessions` gauge). Always `<= live`.
    pub active: usize,
}

/// What an [`Identities`] does when a call names a session it does not hold.
/// Set once with [`Identities::with_missing_session`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MissingSession {
    /// Create the session on the spot, with a fresh session key `S`. Right when
    /// this store is the only place sessions live: the connect that registers
    /// `S` starts here, so an unknown id is simply a connect that has not begun.
    #[default]
    Mint,
    /// Fail with the reconnect message and insert nothing. Right when the
    /// sessions live elsewhere and this store only caches them
    /// ([`Identities::adopt_session`]): a miss means the session is not
    /// (or no longer) known, and minting would hand the caller an `S` that II
    /// never bound to anyone, whose calls could only fail later and less
    /// clearly.
    Refuse,
}

/// A granted session as the shared store records it, ready for
/// [`Identities::adopt_session`]: the session key and what II's
/// `mcp_register_v2` reply said about its grant.
///
/// `Debug` prints everything but the seed. The seed is not wiped on drop: it
/// is a `Copy` array that the session map, every `BasicIdentity` built from
/// it, and the stack copy freely, as with every key seed in this module, so
/// wiping this one copy would promise more than it delivers. A caller holding
/// it longer than a request should keep it in its own zeroizing storage.
#[derive(Clone)]
pub struct GrantedSession {
    /// Ed25519 seed of the session key `S`.
    pub key_seed: [u8; 32],
    /// The grant's expiration (ns since the Unix epoch).
    pub grant_expiration_ns: u64,
    /// The access level: `Some(true)` = read-only (`"queries"`), `Some(false)`
    /// = full (`"all"`), `None` = unknown. See [`read_only_from_permissions`].
    pub read_only: Option<bool>,
}

impl fmt::Debug for GrantedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantedSession")
            .field("key_seed", &"<redacted>")
            .field("grant_expiration_ns", &self.grant_expiration_ns)
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// How a session came into this process's cache, recorded by
/// [`Identities::adopt_session`]. It only sets how loudly the session's
/// lifecycle is logged: "session opened" / "session closed" go out at `info`
/// for a session this process opened (or one created the legacy way, which
/// records no origin), and at `debug` for one merely adopted, so a session
/// shared across N processes produces a bounded number of `info` pairs in the
/// fleet's journal rather than N: one for each process that took part in its
/// sign-in (an embedder that redeems on one process and exchanges the code on
/// another records both as opened), and none for the processes that only
/// served it afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOrigin {
    /// This process ran the sign-in that granted the session.
    Opened,
    /// The session was granted elsewhere and is cached here for use.
    Adopted,
}

/// [`Identities::adopt_session`] could not make room: the cache is at its cap
/// ([`Identities::with_session_cap`]) and every session in it was used within
/// the last 15 minutes ([`ACTIVE_SESSION_WINDOW_NS`]) or is a connect still in
/// progress, so evicting one would cut off someone working right now.
/// Transient — the caller should answer "try again shortly", never "sign in
/// again".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtCapacity;

impl fmt::Display for AtCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the session cache is full of active sessions")
    }
}

impl std::error::Error for AtCapacity {}

/// A registration chain `P_reg -> Y -> X` that
/// [`Identities::verify_registration_chain`] has checked against the agent's
/// root key and found to end at `X`: the identity that signs as `X` while
/// presenting it, ready for [`Identities::register_session_key`]. Opaque, so
/// the only way to obtain one is through that check.
pub struct VerifiedRegistration {
    /// `priv(X)` signing at the end of the verified chain.
    identity: DelegatedIdentity,
}

impl fmt::Debug for VerifiedRegistration {
    /// Prints nothing of the identity: it holds `priv(X)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRegistration").finish_non_exhaustive()
    }
}

/// Remap a domain to the `target_origin` II expects for account derivation.
/// IC gateway domains (`*.icp0.io`, `*.icp.net`) map to the canonical
/// `*.ic0.app` origin; any other domain is passed through as `https://<host>`.
///
/// II derives the app principal from an anchored regex on a bare origin, so we
/// first reduce the input to its authority (`host[:port]`): drop the scheme, then
/// anything from the first path/query/fragment separator, then a redundant `:443`
/// (the default HTTPS port). Without this, a `target_origin` carrying a path,
/// `:443`, or a trailing slash would fall through un-remapped and derive a
/// DIFFERENT principal (H1). Note this only replicates II's *domain-based*
/// derivation — a dapp declaring a custom derivation origin via
/// `/.well-known/ii-alternative-origins` is NOT handled here (a known limitation).
pub(crate) fn target_origin(domain: &str) -> String {
    let host = domain.trim();
    // Case-insensitively: an origin can arrive from configuration rather
    // than from a caller, and `HTTPS://x` left alone would split at the
    // first `/` into the scheme, yielding `https://HTTPS:` as the host.
    // Through `get`, which answers `None` for a length that falls inside a
    // character rather than panicking: a bare internationalized domain can
    // reach here, and enough bytes is not the same as a boundary. A match
    // means the first bytes are that ASCII scheme, so the index it is then
    // cut at is one.
    let host = ["https://", "http://"]
        .into_iter()
        .find(|s| host.get(..s.len()).is_some_and(|p| p.eq_ignore_ascii_case(s)))
        .map_or(host, |s| &host[s.len()..]);
    let host = host.split(['/', '?', '#']).next().unwrap_or(host);
    let host = host.strip_suffix(":443").unwrap_or(host);
    for gateway in [".icp0.io", ".icp.net"] {
        if let Some(label) = host.strip_suffix(gateway) {
            return format!("https://{label}.ic0.app");
        }
    }
    format!("https://{host}")
}

struct Session {
    /// Ed25519 session-key seed; rebuild a `BasicIdentity` from it on demand.
    /// This is the key generated for this connection and bound to the anchor by
    /// `mcp_register_v2` (which the backend signs during connect redemption); the
    /// server signs II's `mcp_*` calls directly with it. Only its public key is
    /// ever sent to II. Its private half never leaves the backend, with one
    /// exception: a deployment that shares sessions across processes stores it
    /// AEAD-sealed under the deployment key — in the session canister's record
    /// and in every backend's mirror of it — and decrypts it only in backend
    /// memory ([`Identities::adopt_session`]).
    key_seed: [u8; 32],
    /// DER public key of the session key.
    pubkey_der: Vec<u8>,
    /// The grant's expiration (ns since the Unix epoch), from the `mcp_register_v2`
    /// reply recorded at connect redemption. `None` until redemption records it;
    /// a missing value is not treated as expired — an `Unauthorized` from a signed
    /// call is the authoritative "session over" signal.
    grant_expiration_ns: Option<u64>,
    /// Set when II answered an update call signed with the session key
    /// (`mcp_prepare_delegation` for an app's default account, see
    /// [`Identities::prepare_reply`]) with `Unauthorized` while the recorded grant
    /// was still live ([`Identities::end_grant`]): the grant is gone before
    /// `grant_expiration_ns`. II holds at most one grant per identity, so a
    /// newer connection replaces this one; revoking MCP access at id.ai deletes
    /// it. Neither tells the server, so such a call after it is the earliest
    /// this can be learned. A session marked so is closed: it leaves the live
    /// gauge, its "session closed" line is logged then, signing refuses at once
    /// with [`RECONNECT_MSG`], and its per-app delegation cache stays empty.
    ///
    /// The entry itself stays in the map until `grant_expiration_ns`, when the
    /// reaper drops it without a second "closed" line. The client's access
    /// token is valid until that same instant (it was issued to match the
    /// grant), and a request on it for a session no longer in the map would
    /// re-create one with a fresh, unregistered key.
    grant_gone: bool,
    /// Wall-clock (ns since the epoch) this session was created at, i.e. when
    /// `/oauth/authorize` started the connect. Never updated. Two bounds read
    /// it: the reaper drops a session that still holds no grant
    /// [`PENDING_CONNECT_TTL_NS`] after this (an abandoned connect), and
    /// [`make_room`] evicts the oldest pending connects first when the map hits
    /// [`MAX_PENDING_CONNECTS`].
    created_ns: u64,
    /// Wall-clock (ns since the epoch) of this session's most recent
    /// authenticated request, bumped per request via [`Identities::touch_session`]
    /// (and on connect). Drives ONLY the `/version` `active_sessions` gauge's
    /// activity window ([`ACTIVE_SESSION_WINDOW_NS`]): a session that goes quiet
    /// stops counting as *active* once it exceeds the window, even while its grant
    /// stays valid (so it still counts as *live*). Atomic so the per-request touch
    /// needs only a read lock on the session map.
    last_seen_ns: AtomicU64,
    /// **Registration keypair `X`** for the registration-delegation connect flow
    /// (see `crate::auth`). Minted once per connect, bound to this session (which
    /// is keyed by the connect `sid`); its private half NEVER leaves the backend.
    /// II certifies a short-lived, two-hop chain (`P_reg -> Y -> X`) whose final
    /// hop targets it, and the backend redeems it by signing an `mcp_register_v2`
    /// ingress AS `X` while presenting that chain. `None` until
    /// [`Identities::registration_pubkey_b64`] mints it. Distinct from the
    /// long-lived **session key `S`** (`key_seed`/`pubkey_der`), which is what
    /// `mcp_register_v2` registers. (A deployment that shares sessions across
    /// processes mints no `X` here: it derives `X` from a per-connect secret
    /// that travels AEAD-sealed under the deployment key in the connect cookie,
    /// and redeems through [`Identities::verify_registration_chain`], so this
    /// stays `None`.)
    reg_key_seed: Option<[u8; 32]>,
    /// DER public key of the registration key `X` (mirrors `pubkey_der` for `S`).
    reg_pubkey_der: Option<Vec<u8>>,
    /// The session's access level from the `mcp_register_v2` reply's `permissions`
    /// field: `Some(true)` = read-only (`"queries"`), `Some(false)` = full
    /// (`"all"`), `None` = not yet learned. Update calls are rejected by the IC at
    /// ingress under a read-only session, so tools consult this to fail early with
    /// an actionable message.
    read_only: Option<bool>,
    /// How the session entered the map when [`Identities::adopt_session`] put
    /// it there; `None` for every session created the legacy way (a connect
    /// minted by `ensure_session`). Only picks the level of its lifecycle logs
    /// (see [`SessionOrigin`]).
    origin: Option<SessionOrigin>,
    /// `(domain, account_number)` -> most recently derived per-app delegation.
    /// Keyed by account too, since each account at an origin signs as a distinct
    /// principal (`account_number == None` is that origin's default account).
    app_delegations: HashMap<(String, Option<u64>), AppDelegation>,
}

impl Session {
    /// Whether this session holds a live grant at `now`: one recorded, not yet
    /// expired, and not reported gone by II. What the live gauge counts.
    fn holds_live_grant(&self, now: u64) -> bool {
        !self.grant_gone && self.grant_expiration_ns.is_some_and(|e| e > now)
    }

    /// Whether removing this session from the map closes it, so the removal
    /// logs "session closed": it opened (recorded a grant) and was not already
    /// closed early by [`Identities::end_grant`], which logged that line itself.
    fn closes_on_removal(&self) -> bool {
        self.grant_expiration_ns.is_some() && !self.grant_gone
    }

    /// A session for [`Identities::adopt_session`]: granted elsewhere, so it
    /// arrives with its grant and access level, and with no registration key
    /// (its connect is over). Created and seen at `now`.
    fn granted(granted: &GrantedSession, origin: SessionOrigin, now: u64) -> Self {
        Self {
            key_seed: granted.key_seed,
            pubkey_der: ed25519_pubkey_der(&granted.key_seed),
            grant_expiration_ns: Some(granted.grant_expiration_ns),
            grant_gone: false,
            created_ns: now,
            last_seen_ns: AtomicU64::new(now),
            reg_key_seed: None,
            reg_pubkey_der: None,
            read_only: granted.read_only,
            origin: Some(origin),
            app_delegations: HashMap::new(),
        }
    }
}

/// A cached on-demand per-app account delegation. The chain ends at a per-app key
/// distinct from the session key; its seed is kept so the identity can be rebuilt.
struct AppDelegation {
    /// The account II resolved the delegation to: the number it was asked
    /// for, or, asked for the default (`None`), the concrete account that was
    /// the default at prepare time (`None` when that is the unnamed one).
    account_number: Option<u64>,
    user_key: Vec<u8>,
    chain: Vec<SignedDelegation>,
    expiration_ns: u64,
    /// Ed25519 seed of the per-app key the delegation is issued to.
    app_key_seed: [u8; 32],
}

impl AppDelegation {
    /// Whether this cached delegation is still safe to reuse.
    fn fresh(&self) -> bool {
        self.expiration_ns > now_ns().saturating_add(REDERIVE_MARGIN_NS)
    }
}

/// One of the user's Internet Identity accounts at an app origin, as returned by
/// [`Identities::list_accounts`] (II's `mcp_get_accounts`). Each account is a
/// distinct per-origin principal; `account_number == None`/`name == None` selects
/// the anchor's current (user-controllable) default account at that origin.
pub struct AccountInfo {
    /// II account number — `None` for the origin's default account. Pass the
    /// account's `name` to the acting tools to use a non-default account; the
    /// server resolves it back to this number for the delegation.
    pub account_number: Option<u64>,
    /// User-given account name — `None` for the default account.
    pub name: Option<String>,
}

/// Arguments for `get_app_principal`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetPrincipalArgs {
    /// The app's derivation origin, from open_app. This is the origin Internet
    /// Identity derives the principal from, which is not always the app's website URL, and
    /// never an alternative-origins entry.
    #[serde(alias = "domain")]
    pub derivation_origin: String,
    /// Which of the user's accounts to resolve, by name (see list_app_accounts). Omit for the
    /// app's default account.
    #[serde(default)]
    pub account: Option<String>,
}

/// Structured output of `get_app_principal`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct PrincipalOutput {
    /// The effective Internet Identity derivation origin the principal was
    /// derived for. Compare against `requested` to spot an origin mismatch.
    pub derived_for_origin: String,
    /// Exactly what you supplied as `derivation_origin`.
    pub requested: String,
    /// How `derived_for_origin` was determined.
    pub derivation_origin_source: String,
    /// The account name resolved, or null for the app's default account.
    pub account: Option<String>,
    /// The principal you act as at that app.
    pub principal: String,
    /// True if this session is query-only, so state-changing calls are rejected by the
    /// network. False also covers a session whose access level is not known.
    pub read_only: bool,
}

/// Arguments for `list_app_accounts`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ListAccountsArgs {
    /// The app's derivation origin, from open_app. This is the origin Internet
    /// Identity derives the principal from, which is not always the app's website URL, and
    /// never an alternative-origins entry.
    #[serde(alias = "domain")]
    pub derivation_origin: String,
}

/// One account in the `list_app_accounts` MCP output. Deliberately carries no
/// last-used timestamp and no principal: the name (and number) is all a caller
/// needs to select an account, and the routine listing should not disclose
/// more than that (get_app_principal returns the principal on request).
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct AccountEntry {
    /// The user-given account name, or null for the default account.
    pub name: Option<String>,
    /// The II account number, or null for the default account.
    pub account_number: Option<u64>,
}

impl From<&AccountInfo> for AccountEntry {
    fn from(a: &AccountInfo) -> Self {
        Self { name: a.name.clone(), account_number: a.account_number }
    }
}

/// Structured output of `list_app_accounts`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct AccountsOutput {
    /// The effective Internet Identity derivation origin the accounts belong to.
    pub derived_for_origin: String,
    /// Exactly what you supplied as `derivation_origin`.
    pub requested: String,
    /// How `derived_for_origin` was determined.
    pub derivation_origin_source: String,
    /// The user's accounts at that origin (empty if none).
    pub accounts: Vec<AccountEntry>,
}

#[derive(Clone)]
pub struct Identities {
    /// The II instance every session in this store is registered against.
    instance: IiInstance,
    /// The injected base agent (see `McpConfig::agent`). Every identity-bearing
    /// agent is a clone of it with the identity swapped, so delegated and II
    /// calls inherit the host's boundary-node routing and transport.
    agent: Agent,
    sessions: Arc<RwLock<HashMap<String, Session>>>,
    /// What a call naming an unknown session does ([`Self::with_missing_session`]).
    /// A plain `Copy` value rather than shared state: it is fixed before the
    /// store is cloned out to its users, and never changes afterwards.
    missing: MissingSession,
    /// Ceiling on the session map ([`Self::with_session_cap`]); [`MAX_SESSIONS`]
    /// unless set. Copied into each clone, like `missing`.
    cap: usize,
}

impl Identities {
    pub fn new(instance: IiInstance, agent: Agent) -> Self {
        Self {
            instance,
            agent,
            sessions: Arc::default(),
            missing: MissingSession::Mint,
            cap: MAX_SESSIONS,
        }
    }

    /// Set what a call naming a session this store does not hold does (see
    /// [`MissingSession`]; the default is [`MissingSession::Mint`]). Applies to
    /// every caller that would otherwise create the session on the spot,
    /// except [`Self::registration_pubkey_b64`], which starts a connect and so
    /// always mints.
    ///
    /// Call it **before cloning** the store: clones share the session map but
    /// each carries its own copy of this setting, taken when it was cloned, so
    /// a clone made earlier keeps the old policy.
    pub fn with_missing_session(mut self, policy: MissingSession) -> Self {
        self.missing = policy;
        self
    }

    /// Set the ceiling on the session map (20 000 by default), which bounds
    /// both legacy connects ([`make_room`] refuses past it) and adopted
    /// sessions ([`Self::adopt_session`] evicts idle ones or reports
    /// [`AtCapacity`] at it). A cap below [`MAX_PENDING_CONNECTS`] also lowers
    /// the pending-connect bound to the cap.
    ///
    /// A cap of 0 is taken as 1. A map that may hold nothing would refuse
    /// every adoption, and every new connect would first evict every pending
    /// connect to make room it can then never use.
    ///
    /// Call it **before cloning** the store, as with
    /// [`Self::with_missing_session`]: a clone made earlier keeps the old cap.
    pub fn with_session_cap(mut self, cap: usize) -> Self {
        self.cap = cap.max(1);
        self
    }

    /// The injected base agent with `identity` swapped in: a clone shares the
    /// transport, route provider, and root key, so calls signed as `identity`
    /// go through the embedding application's boundary-node routing — never a
    /// second, hard-coded endpoint.
    /// A clone of the injected base agent signing as `identity`: the same
    /// endpoint, root key and boundary-node routing as every other call.
    pub fn agent_as<I: ic_agent::Identity + 'static>(&self, identity: I) -> Agent {
        let mut agent = self.agent.clone();
        agent.set_identity(identity);
        agent
    }

    /// The II instance this store connects against.
    pub fn instance(&self) -> &IiInstance {
        &self.instance
    }

    /// [`Self::ensure_session_with`] under this store's own policy
    /// ([`Self::with_missing_session`]).
    async fn ensure_session(&self, session_id: &str) -> Result<(), String> {
        self.ensure_session_with(session_id, self.missing).await
    }

    /// Make sure this session exists. An EXISTING session is returned as-is,
    /// with no scan, so the authenticated hot path pays nothing. A missing one
    /// is handled per `policy`:
    ///
    ///   * [`MissingSession::Mint`] creates it, enforcing the map's bounds on
    ///     the way in (see [`make_room`]): stale entries are pruned, pending
    ///     connects beyond [`MAX_PENDING_CONNECTS`] are evicted oldest-first,
    ///     and a map already at the cap ([`Self::with_session_cap`]) refuses
    ///     the new one with [`AT_CAPACITY_MSG`].
    ///   * [`MissingSession::Refuse`] fails with [`RECONNECT_MSG`] and inserts
    ///     nothing. It needs only the read lock, since it never writes.
    async fn ensure_session_with(
        &self,
        session_id: &str,
        policy: MissingSession,
    ) -> Result<(), String> {
        if policy == MissingSession::Refuse {
            return if self.sessions.read().await.contains_key(session_id) {
                Ok(())
            } else {
                Err(RECONNECT_MSG.to_string())
            };
        }
        let now = now_ns();
        let closed = {
            let mut sessions = self.sessions.write().await;
            if sessions.contains_key(session_id) {
                return Ok(());
            }
            let closed = make_room(&mut sessions, now, self.cap)?;
            let (key_seed, pubkey_der) = fresh_ed25519();
            sessions.insert(
                session_id.to_string(),
                Session {
                    key_seed,
                    pubkey_der,
                    grant_expiration_ns: None,
                    grant_gone: false,
                    created_ns: now,
                    last_seen_ns: AtomicU64::new(now),
                    reg_key_seed: None,
                    reg_pubkey_der: None,
                    read_only: None,
                    origin: None,
                    app_delegations: HashMap::new(),
                },
            );
            closed
        };
        // A grant that expired since the last sweep may have been reclaimed to
        // make room. Log it exactly as the reaper would (outside the lock), so
        // every "session opened" still gets its paired "session closed".
        self.log_closed(&closed);
        Ok(())
    }

    /// Log "session closed" for each session that left the map, at the level
    /// its "session opened" went out at (see [`SessionOrigin`]). Called after
    /// the map's lock is released, so a slow log sink stalls no one.
    fn log_closed(&self, closed: &[Closed]) {
        for (sid, origin) in closed {
            if *origin == Some(SessionOrigin::Adopted) {
                tracing::debug!(instance = self.instance.name, session_id = %sid, "session closed");
            } else {
                tracing::info!(instance = self.instance.name, session_id = %sid, "session closed");
            }
        }
    }

    /// Log "session opened" for a session whose grant just went live in this
    /// map, at the level its origin calls for (see [`SessionOrigin`]).
    fn log_opened(&self, session_id: &str, expiration_ns: u64, origin: Option<SessionOrigin>) {
        if origin == Some(SessionOrigin::Adopted) {
            tracing::debug!(
                instance = self.instance.name,
                session_id = %session_id,
                expiration_ns,
                "session opened"
            );
        } else {
            tracing::info!(
                instance = self.instance.name,
                session_id = %session_id,
                expiration_ns,
                "session opened"
            );
        }
    }

    /// The backend session key seed and its DER pubkey.
    async fn session_key(&self, session_id: &str) -> Option<([u8; 32], Vec<u8>)> {
        let sessions = self.sessions.read().await;
        let s = sessions.get(session_id)?;
        Some((s.key_seed, s.pubkey_der.clone()))
    }

    /// Ensure a **registration key `X`** exists for this connect and return its
    /// public key (base64url, no pad, DER). This is what the connect link
    /// carries outbound to II (`pub(X)`); II certifies a two-hop chain
    /// `P_reg -> Y -> X` whose final hop targets it. `priv(X)` never leaves the
    /// backend — only this public half is ever exposed. Minting is idempotent
    /// per session, so the same `X` is used for the whole connect (a re-issued
    /// link reuses it). See [`Self::redeem_registration_delegation`] for the
    /// redemption that consumes `priv(X)`.
    ///
    /// A deployment that shares sessions across processes does not mint `X`
    /// here: it derives `X` from a per-connect secret that travels AEAD-sealed
    /// under the deployment key in the connect cookie, so in that mode
    /// `priv(X)` does leave the process, sealed. It puts
    /// [`ed25519_pubkey_b64`] of that key on the link instead.
    ///
    /// Errors when the session map is at capacity ([`make_room`]) — the connect
    /// cannot be started, and `/oauth/authorize` surfaces that as a "try again in
    /// a moment" screen rather than handing II a key it isn't tracking.
    ///
    /// Always mints a missing session, whatever [`Self::with_missing_session`]
    /// says: this is where a connect — and so its session — begins.
    pub async fn registration_pubkey_b64(&self, session_id: &str) -> Result<String, String> {
        self.ensure_session_with(session_id, MissingSession::Mint).await?;
        let mut sessions = self.sessions.write().await;
        let s = sessions.get_mut(session_id).ok_or("no such session")?;
        if s.reg_key_seed.is_none() {
            let (seed, der) = fresh_ed25519();
            s.reg_key_seed = Some(seed);
            s.reg_pubkey_der = Some(der);
        }
        Ok(pubkey_b64(s.reg_pubkey_der.as_ref().expect("just set")))
    }

    /// The session's principal (`self_authenticating(session_pubkey)`), the
    /// identity the II grant is bound to. Used for logging/attribution.
    pub async fn session_principal(&self, session_id: &str) -> Option<String> {
        let (_, der) = self.session_key(session_id).await?;
        Some(Principal::self_authenticating(&der).to_text())
    }

    /// Record a grant expiring at `expiration_ns` (nanoseconds since the epoch)
    /// on `session_id`, creating the session if it doesn't exist. Connect
    /// redemption does NOT use this: it records through `record_registration`,
    /// which refuses rather than re-creates a session reaped mid-call, since a
    /// re-created session's fresh key is not the one II registered.
    pub async fn set_grant_expiration(&self, session_id: &str, expiration_ns: u64) {
        // Best effort: a capacity refusal leaves nothing to record, and the
        // client's next call gets the reconnect message.
        if let Err(e) = self.ensure_session(session_id).await {
            tracing::warn!(session_id = %session_id, "could not record the grant expiration: {e}");
            return;
        }
        // Read the clock once (before taking the lock), so the "was it live"
        // and "is it now live" checks use a single consistent instant and we
        // don't hold the write lock across a syscall.
        let now = now_ns();
        // Record whether this is a genuine not-live -> live transition inside the
        // lock (with the session's origin, which sets the log level), then log
        // AFTER releasing it: a slow log sink must not stall other
        // readers/writers of the session map.
        let opened = {
            let mut sessions = self.sessions.write().await;
            sessions
                .get_mut(session_id)
                .and_then(|s| record_grant(s, expiration_ns, now).then_some(s.origin))
        };
        if let Some(origin) = opened {
            self.log_opened(session_id, expiration_ns, origin);
        }
    }

    /// Record the session's access level from the `mcp_register_v2` reply's
    /// `permissions` field (see [`read_only_from_permissions`]). Any
    /// UNRECOGNIZED value leaves the level as it was rather than assuming full
    /// access — so an unexpected/future value falls through to the ingress
    /// rejection fallback instead of the server wrongly considering the
    /// session writable.
    pub async fn set_permissions(&self, session_id: &str, permissions: &str) {
        let Some(level) = access_level(permissions) else {
            return;
        };
        let level = Some(level);
        // Same best-effort posture as `set_grant_expiration` (and, like it, not
        // what connect redemption uses).
        if let Err(e) = self.ensure_session(session_id).await {
            tracing::warn!(session_id = %session_id, "could not record the access level: {e}");
            return;
        }
        let mut sessions = self.sessions.write().await;
        if let Some(s) = sessions.get_mut(session_id) {
            s.read_only = level;
        }
    }

    /// Forget `session_id` outright, grant or not. For a connect whose
    /// registration went through but whose authorization code will never be
    /// issued: nothing can reach that session, yet with its grant recorded
    /// neither the reaper nor the admission bound drops it before the grant
    /// expires, up to 30 days on. A session that held a grant gets the "session
    /// closed" log that pairs with its "session opened".
    ///
    /// The removal runs in a task of its own, so it completes even if the caller
    /// is cut off while it waits for the lock (a dropped request): left behind,
    /// the session would hold its slot for the rest of its grant.
    pub async fn discard_session(&self, session_id: &str) {
        let sessions = Arc::clone(&self.sessions);
        let session_id = session_id.to_owned();
        let discard = tokio::spawn(async move {
            let removed = sessions.write().await.remove(&session_id);
            removed.filter(Session::closes_on_removal).map(|s| (session_id, s.origin))
        });
        // The task only removes a map entry; a join error (a panic in it) has
        // nothing left for the caller to act on.
        if let Ok(Some(closed)) = discard.await {
            self.log_closed(&[closed]);
        }
    }

    /// The session's recorded grant expiration (ns since the epoch), if known —
    /// set authoritatively from the `mcp_register_v2` reply at connect redemption.
    /// Used to bound the OAuth access-token lifetime so a token never outlives the
    /// grant.
    pub async fn grant_expiration_ns(&self, session_id: &str) -> Option<u64> {
        self.sessions.read().await.get(session_id).and_then(|s| s.grant_expiration_ns)
    }

    /// Close `session_id` because II answered an update call signed with its
    /// key with `Unauthorized` — its grant is gone before its recorded expiration
    /// (replaced by a newer connection from the same identity, or revoked at
    /// id.ai; see [`Session::grant_gone`]). From here the session is off the
    /// live gauge, signing refuses with [`RECONNECT_MSG`] without asking II
    /// again, and its cached per-app delegations are dropped — and kept out:
    /// a derivation still in flight neither caches nor returns its result
    /// afterwards ([`Self::accept_derived`]), and none is served
    /// ([`Self::cached_fresh`]).
    ///
    /// Only a session holding a live grant is changed, and it logs its "session
    /// closed" here, once: the reaper later removes the entry silently. One
    /// whose grant already expired is left to the reaper, which logs its close
    /// as for any expiry; one that never opened has nothing to close.
    ///
    /// With `seen_expiration_ns`, only the grant that expires then is ended: a
    /// caller acting on an earlier II answer passes the expiration it saw, so
    /// a grant recorded since (II bound the key again, as a retried connect
    /// redemption does) is left alone. II stamps every registration with a
    /// fresh expiration, so a different value means a different grant.
    ///
    /// Returns whether it closed the session.
    async fn end_grant(&self, session_id: &str, seen_expiration_ns: Option<u64>) -> bool {
        let now = now_ns();
        let closed = {
            let mut sessions = self.sessions.write().await;
            match sessions.get_mut(session_id) {
                Some(s)
                    if s.holds_live_grant(now)
                        && seen_expiration_ns
                            .is_none_or(|seen| s.grant_expiration_ns == Some(seen)) =>
                {
                    s.grant_gone = true;
                    s.app_delegations.clear();
                    Some(s.origin)
                }
                _ => None,
            }
        };
        // At the level its "session opened" went out at (see `SessionOrigin`):
        // a session shared across processes is reported gone on each one that
        // signs for it, and only those that opened it log at `info`.
        let reason = "grant gone at Internet Identity";
        match closed {
            Some(Some(SessionOrigin::Adopted)) => tracing::debug!(
                instance = self.instance.name,
                session_id = %session_id,
                reason,
                "session closed"
            ),
            Some(_) => tracing::info!(
                instance = self.instance.name,
                session_id = %session_id,
                reason,
                "session closed"
            ),
            None => {}
        }
        closed.is_some()
    }

    /// Close every session whose grant Internet Identity no longer holds, and
    /// return how many were closed. II tells the server neither when a newer
    /// connection from the same identity replaces a grant nor when the user
    /// revokes it at id.ai, so without this such a session would count as
    /// live until its recorded expiry. Run periodically
    /// ([`LIVE_SESSION_SWEEP_INTERVAL`]).
    ///
    /// Asks II's public `mcp_filter_live_sessions` which of this store's live
    /// session principals it still holds, anonymously and in batches of
    /// 1000 (`FILTER_LIVE_SESSIONS_MAX_PRINCIPALS`). A query is answered by one
    /// replica, which may lag behind a registration made a moment ago or
    /// misreport, so the sessions it leaves out are asked about once more in an
    /// update call, answered from the state the subnet agreed on. Only those
    /// left out again are closed (`end_grant`), and only if the session still
    /// holds the grant it held when the sweep began. Any failed call, including
    /// one unanswered after 2 minutes (`FILTER_LIVE_SESSIONS_CALL_DEADLINE`), closes
    /// nothing and is returned as the error; the next sweep retries. That
    /// includes an II that does not serve the method yet.
    pub async fn sweep_ended_sessions(&self) -> Result<usize, String> {
        let agent = self.agent_as(AnonymousIdentity);
        let canister = self.instance.ii_canister;
        self.sweep_ended_sessions_with(|session_principals, call_mode| {
            let agent = agent.clone();
            async move {
                filter_live_sessions(&agent, canister, session_principals, call_mode).await
            }
        })
        .await
    }

    /// [`Self::sweep_ended_sessions`] with II's `mcp_filter_live_sessions`
    /// injected: `filter_live` sends one call for the given session principals,
    /// as a query or an update call per [`IiCallMode`], and yields the ones II
    /// reports live.
    async fn sweep_ended_sessions_with<F, Fut>(&self, mut filter_live: F) -> Result<usize, String>
    where
        F: FnMut(Vec<Principal>, IiCallMode) -> Fut,
        Fut: Future<Output = Result<Vec<Principal>, String>>,
    {
        let now = now_ns();
        // Each session with the grant expiration seen now: II's answers below
        // are about that grant, and only that grant may be ended on them.
        let seen_grants: HashMap<Principal, (String, u64)> = {
            let sessions = self.sessions.read().await;
            sessions
                .iter()
                .filter(|(_, s)| s.holds_live_grant(now))
                .filter_map(|(sid, s)| {
                    let expiration_ns = s.grant_expiration_ns?;
                    Some((
                        Principal::self_authenticating(&s.pubkey_der),
                        (sid.clone(), expiration_ns),
                    ))
                })
                .collect()
        };
        let candidates: Vec<Principal> = seen_grants.keys().copied().collect();

        let mut left_out: Vec<Principal> = Vec::new();
        for batch in candidates.chunks(FILTER_LIVE_SESSIONS_MAX_PRINCIPALS) {
            let live: HashSet<Principal> =
                within_call_deadline(filter_live(batch.to_vec(), IiCallMode::Query))
                    .await?
                    .into_iter()
                    .collect();
            left_out.extend(batch.iter().filter(|p| !live.contains(p)));
        }

        let mut ended: Vec<Principal> = Vec::new();
        for batch in left_out.chunks(FILTER_LIVE_SESSIONS_MAX_PRINCIPALS) {
            let live: HashSet<Principal> =
                within_call_deadline(filter_live(batch.to_vec(), IiCallMode::Update))
                    .await?
                    .into_iter()
                    .collect();
            ended.extend(batch.iter().filter(|p| !live.contains(p)));
        }

        let mut closed = 0;
        for principal in &ended {
            let Some((session_id, expiration_ns)) = seen_grants.get(principal) else {
                continue;
            };
            if self.end_grant(session_id, Some(*expiration_ns)).await {
                closed += 1;
            }
        }
        Ok(closed)
    }

    /// II's answer to `mcp_prepare_delegation` for `account_number`, as
    /// [`Self::ii_reply`] makes of it where an `Unauthorized` can mean nothing
    /// but a grant gone: for the default account (`None`), which II always
    /// resolves. For a named account (`Some(n)`), II also answers
    /// `Unauthorized` when that account does not exist (any more) — a stale
    /// number, such as one a long deploy pinned before the user removed the
    /// account — so its refusal is reported without ending the session.
    async fn prepare_reply(
        &self,
        session_id: &str,
        account_number: Option<u64>,
        reply: PrepareReply,
    ) -> Result<PreparedDelegation, String> {
        match account_number {
            None => self.ii_reply(session_id, reply).await,
            Some(_) => reply.map_err(map_delegation_error),
        }
    }

    /// Turn II's answer to an UPDATE call signed as `session_id`'s key into an
    /// actionable result: an error becomes its message
    /// ([`map_delegation_error`]), and an `Unauthorized` also ends the session
    /// ([`Self::end_grant`]) — per the II MCP spec it means the grant is gone,
    /// and the reply is the only way the server learns that.
    ///
    /// Updates only: an update's answer comes from the certified state the
    /// subnet agreed on. A query (`mcp_get_accounts`, `mcp_get_delegation`) is
    /// answered by a single replica that may be a block or two behind it (see
    /// [`GET_DELEGATION_BACKOFF`]), so right after a connect it can answer
    /// `Unauthorized` for a grant registered a moment ago. Ending the session on
    /// that would close a valid one for good; a query's error is reported
    /// ([`map_delegation_error`]) and the session left as it is.
    async fn ii_reply<T>(
        &self,
        session_id: &str,
        reply: Result<T, AccountDelegationError>,
    ) -> Result<T, String> {
        match reply {
            Ok(v) => Ok(v),
            Err(e) => {
                if matches!(e, AccountDelegationError::Unauthorized(_)) {
                    self.end_grant(session_id, None).await;
                }
                Err(map_delegation_error(e))
            }
        }
    }

    /// Record that `session_id` just made an authenticated request, refreshing
    /// its activity window for the `/version` `active_sessions` gauge. Read-lock
    /// only: `last_seen_ns` is atomic, so this stays cheap on the per-request hot
    /// path. A no-op for an unknown session — this never creates one
    /// (`ensure_session` does that on the connect path).
    pub async fn touch_session(&self, session_id: &str) {
        // Read the clock BEFORE taking the lock: even a read lock blocks writers
        // (set_grant_expiration, the reaper), so keep the syscall off the lock on
        // this per-request hot path.
        let now = now_ns();
        let sessions = self.sessions.read().await;
        if let Some(s) = sessions.get(session_id) {
            s.last_seen_ns.store(now, Ordering::Relaxed);
        }
    }

    /// Both `/version` session gauges from a SINGLE lock + iteration:
    ///
    /// - **`live`**: sessions holding a currently-valid grant
    ///   (`grant_expiration_ns` in the future, and not reported gone by II). Tracks
    ///   the GRANT lifecycle — a session counts from the moment its grant is
    ///   redeemed ("session opened") until it expires, no matter how long it sits
    ///   quiet in between (an ongoing MCP session is often idle between tool
    ///   calls, and is still live the whole time). The flip side: MCP runs
    ///   statelessly here, so a client that disconnects for good produces no
    ///   server-side event and keeps counting until its grant expires. A grant
    ///   that ends early at II — replaced by a newer connection from the same
    ///   identity, or revoked at id.ai — stops counting once the server learns
    ///   of it: at the next sweep ([`Self::sweep_ended_sessions`]), or sooner
    ///   from a signed update call (`end_grant`). Sessions mid-connect, and v1
    ///   sessions whose completion POST never delivered an expiry (`None`), are
    ///   not counted.
    ///   Brackets the "session opened"/"session closed" lifecycle logs modulo the
    ///   reaper's cadence: the count drops the instant a grant expires, whereas
    ///   the paired "closed" log lands on the reaper's next sweep (up to 60s
    ///   later), so `opened - closed` can momentarily exceed `live` by the
    ///   sessions expired since that last sweep. A grant ended early logs its
    ///   "closed" at the moment it leaves the count.
    /// - **`active`**: the subset of `live` also seen making a request within
    ///   [`ACTIVE_SESSION_WINDOW_NS`] — a ballpark of who is working right now, so
    ///   a redeploy (which wipes the in-memory session/token maps and forces every
    ///   connected client to reconnect) can be timed for a quiet moment. Being
    ///   activity-based, it's a point-in-time reading; sample it over time (or read
    ///   request rate from the logs) to find a low-traffic window.
    ///
    /// Computing both in one pass keeps `/version` scrapes O(N) rather than 2·O(N)
    /// and, because both come from the same locked snapshot, guarantees the
    /// reported pair is consistent (`active <= live`) — two separate reads could
    /// straddle a grant expiry and momentarily report `active > live`. A cheap
    /// read-lock snapshot.
    pub async fn session_gauges(&self) -> SessionGauges {
        let now = now_ns();
        let sessions = self.sessions.read().await;
        let mut g = SessionGauges { live: 0, active: 0 };
        for s in sessions.values() {
            if s.holds_live_grant(now) {
                g.live += 1;
                if now.saturating_sub(s.last_seen_ns.load(Ordering::Relaxed))
                    <= ACTIVE_SESSION_WINDOW_NS
                {
                    g.active += 1;
                }
            }
        }
        g
    }

    /// Single-gauge test conveniences over [`Self::session_gauges`] (which is what
    /// `/version` uses — it needs both counts, so production has no caller for
    /// these). Kept test-only so the non-test build doesn't flag them as dead.
    #[cfg(test)]
    pub async fn live_session_count(&self) -> usize {
        self.session_gauges().await.live
    }

    #[cfg(test)]
    pub async fn active_session_count(&self) -> usize {
        self.session_gauges().await.active
    }

    /// Evict every session that no longer serves anyone ([`prune_stale`]) and
    /// return how many went:
    ///
    ///   * grant EXPIRED — the same criterion as the live gauge, emitting a
    ///     "session closed" log per eviction so the journal has a
    ///     grant-lifecycle close event to pair with "session opened". A merely
    ///     idle (but still valid) session is KEPT: its token is still good, the
    ///     client may return and reuse it, and it still counts as live meanwhile.
    ///     A session whose grant II reported gone (`end_grant`) left the
    ///     live gauge and logged its close then; it is evicted here, silently,
    ///     once its recorded expiration passes (and its access token with it).
    ///   * connect ABANDONED — a session that never redeemed a grant, older than
    ///     [`PENDING_CONNECT_TTL_NS`]. `/oauth/authorize` mints one of these per
    ///     request without authentication, so leaving them forever made the map
    ///     grow without bound (CWE-770); by that age the connect can no longer be
    ///     redeemed anyway. A YOUNGER pending session is kept — it is a sign-in in
    ///     progress, and evicting it would strand the registration key `X` II may
    ///     already have certified.
    ///
    /// Together with the admission bounds in [`make_room`] (which cap the map
    /// between sweeps) this is what keeps the session map bounded. Called on a
    /// timer from `McpServer::spawn_session_reaper`.
    pub async fn reap_expired_sessions(&self) -> usize {
        let now = now_ns();
        // Scope the write lock to the mutation only: release it BEFORE logging so
        // a slow log sink can't block other readers/writers of the session map.
        let (closed, abandoned, removed) = {
            let mut sessions = self.sessions.write().await;
            let before = sessions.len();
            let (closed, abandoned) = prune_stale(&mut sessions, now);
            // Counted off the map itself: a session closed early (`end_grant`)
            // is removed here without being listed as closed.
            (closed, abandoned, before - sessions.len())
        };
        self.log_closed(&closed);
        // Abandoned connects never opened a session, so they get no paired
        // "closed" line — one aggregate count keeps the journal readable under a
        // flood while still showing the sweep did something.
        if !abandoned.is_empty() {
            tracing::info!(
                instance = self.instance.name,
                count = abandoned.len(),
                "abandoned connects reaped"
            );
        }
        removed
    }

    /// This session's known access level: `Some(true)` = read-only, `Some(false)`
    /// = full, `None` = not yet learned (the best-effort completion POST didn't
    /// arrive). Surfaced by `get_app_principal` so the agent can set expectations.
    pub async fn is_read_only(&self, session_id: &str) -> Option<bool> {
        let sessions = self.sessions.read().await;
        sessions.get(session_id).and_then(|s| s.read_only)
    }

    /// Guard a tool that needs update (write) access (H2): error early with an
    /// actionable "reconnect under Actions & questions" message if the session is
    /// KNOWN to be query-only. An unknown level (`None`) passes — we can't be sure the
    /// POST simply didn't arrive, so the call proceeds and the IC's ingress
    /// rejection (if any) surfaces as the fallback signal.
    pub async fn require_write(&self, session_id: &str) -> Result<(), String> {
        if self.is_read_only(session_id).await == Some(true) {
            return Err(READ_ONLY_MSG.to_string());
        }
        Ok(())
    }

    /// Build the plain session-key identity (`BasicIdentity`) the server signs
    /// II's `mcp_*` calls with. Errors early if the stored grant expiration has
    /// passed, or II already reported the grant gone ([`Self::end_grant`]) (a
    /// missing expiration is not treated as expired — the spec says to fall back
    /// to attempting the signed call, where an `Unauthorized` is the
    /// authoritative signal).
    async fn session_signer(&self, session_id: &str) -> Result<BasicIdentity, String> {
        self.ensure_session(session_id).await?;
        let sessions = self.sessions.read().await;
        let s = sessions.get(session_id).ok_or("no such session")?;
        if s.grant_gone {
            return Err(RECONNECT_MSG.to_string());
        }
        if let Some(exp) = s.grant_expiration_ns {
            if exp <= now_ns() {
                return Err(RECONNECT_MSG.to_string());
            }
        }
        Ok(BasicIdentity::from_raw_key(&s.key_seed))
    }

    /// An `ic-agent` pointed at mainnet II, signing as this connection's session
    /// key. This is the caller II recovers the anchor from for the `mcp_*` calls.
    async fn session_agent(&self, session_id: &str) -> Result<Agent, String> {
        let signer = self.session_signer(session_id).await?;
        Ok(self.agent_as(signer))
    }

    /// List the user's Internet Identity accounts at an app `domain`, via II's
    /// `mcp_get_accounts(target_origin)` signed as the session key. II recovers
    /// the anchor from the caller (the registered session-key principal), so no
    /// anchor number is needed. Every user has a default account (`account_number
    /// == None`, no name) at any origin — the anchor's current, user-controllable
    /// default there — plus any named accounts they created; each is a distinct
    /// per-origin principal.
    pub async fn list_accounts(
        &self,
        session_id: &str,
        domain: &str,
    ) -> Result<Vec<AccountInfo>, String> {
        let agent = self.session_agent(session_id).await?;
        let canister = self.instance.ii_canister;
        let origin = target_origin(domain);

        // mcp_get_accounts(target_origin) -> variant { Ok: vec AccountInfo; Err }
        // A signed query: II recovers the anchor from the caller (the session key)
        // and returns that anchor's accounts at `target_origin`.
        let arg =
            Encode!(&origin).map_err(|e| format!("could not encode mcp_get_accounts args: {e}"))?;
        let reply = agent
            .query(&canister, "mcp_get_accounts")
            .with_arg(arg)
            .call()
            .await
            .map_err(|e| format!("mcp_get_accounts failed: {e}"))?;
        // A query: its `Unauthorized` may come from a replica not yet caught up
        // with the registration, so it does not end the session (see `ii_reply`).
        let accounts = Decode!(&reply, McpGetAccountsReply)
            .map_err(|e| format!("could not decode mcp_get_accounts reply: {e}"))?
            .map_err(map_delegation_error)?;

        Ok(accounts
            .into_iter()
            .map(|a| AccountInfo { account_number: a.account_number, name: a.name })
            .collect())
    }

    /// **Redeem a registration delegation.** Given the TWO-hop chain
    /// `P_reg -> Y -> X` that II delivered to the pinned callback (decoded by
    /// `crate::auth` into `reg_user_key = der(P_reg)` and `chain`; `Y` is an
    /// ephemeral key held only by II's frontend — the canister-signed hop
    /// targets it so the piece that transits the IC is inert on its own, and
    /// the browser-signed `Y -> X` hop completes the chain only in the
    /// consenting browser), build a `DelegatedIdentity` from `priv(X)` + that
    /// chain and make ONE authenticated `mcp_register_v2(session_key)` update.
    /// **Consent is captured earlier, not echoed here** (merged II contract):
    /// the access level and lifetime were chosen at consent and passed to II's
    /// `prepare_mcp_registration_delegation`, which stores them server-side on an
    /// index entry keyed by `P_reg`. So `mcp_register_v2` takes ONLY `session_key`
    /// (= `pub(S)`): II recovers the anchor from `caller() == P_reg`, reads the
    /// consent it already stored under that key, and binds the session. The
    /// server can neither send nor alter the anchor, permissions, or TTL.
    /// Crucially, **we never send or see the anchor**: II recovers the user's
    /// identity number itself. On `Ok` II binds this session's long-lived key `S`
    /// to the anchor (replacing any previous grant for that identity) and
    /// returns `{expiration, permissions}`; we record both, so the grant-expiry
    /// check and the read-only guard have what they need. Within its 5-minute
    /// lifetime the delegation redeems repeatedly (a retry with the same `S` just
    /// re-binds it), so boundary timeouts are retry-safe.
    ///
    /// > **Verified against deployed beta II.** The `mcp_register_v2` argument
    /// > and return candid match the beta II canister's live `.did`
    /// > (`fgte5-ciaaa-aaaad-aaatq-cai`): one `session_key : blob` in, and
    /// > `variant { Ok : record { expiration; permissions }; Err : text }` out
    /// > (decoded as [`McpRegisterV2Reply`]; [`McpRegisterV2Ok`] is the `Ok`
    /// > payload). Re-verify the shapes if II's `.did` ever moves; the read-only
    /// > `opt text`/`variant` outage (#40) is the standing lesson against drift.
    ///
    /// The two halves are public on their own —
    /// [`Self::verify_registration_chain`] and [`Self::register_session_key`] —
    /// for a caller whose keys and session record live outside this store.
    pub async fn redeem_registration_delegation(
        &self,
        session_id: &str,
        reg_user_key: Vec<u8>,
        chain: Vec<SignedDelegation>,
    ) -> Result<RegistrationOutcome, String> {
        // priv(X) to sign the ingress as, and S, whose public half to register.
        // The connect's session must still be here: one reaped or evicted since
        // the connect began is not re-created, which would only mint a key II
        // never sees.
        let (reg_seed, session_seed) = {
            let sessions = self.sessions.read().await;
            let s = sessions.get(session_id).ok_or(SIGN_IN_DROPPED_MSG)?;
            let reg_seed =
                s.reg_key_seed.ok_or("no registration key was minted for this connect")?;
            (reg_seed, s.key_seed)
        };

        let verified = self.verify_registration_chain(&reg_seed, reg_user_key, chain)?;
        let outcome = self.register_session_key(verified, &session_seed).await?;

        // Record expiry + access level so the signer's expiry check and the
        // read-only guard have what they need — on the session II just
        // registered, or not at all (see `record_registration`).
        let session_der = ed25519_pubkey_der(&session_seed);
        self.record_registration(
            session_id,
            &session_der,
            outcome.expiration_ns,
            outcome.permissions,
        )
        .await?;
        Ok(outcome)
    }

    /// **Verify a delivered registration chain**, locally (no network): check
    /// that `chain` is non-empty and its final hop delegates to `X` — the key
    /// whose seed is `reg_seed`, so the one key whose private half we hold —
    /// and verify every hop from `reg_user_key = der(P_reg)` down, against the
    /// injected agent's root key. The result can sign `mcp_register_v2` as `X`
    /// ([`Self::register_session_key`]).
    ///
    /// The first half of [`Self::redeem_registration_delegation`], usable on
    /// its own so a caller can refuse a malformed or forged chain before it
    /// spends anything (an II call, a write elsewhere) on the request. It does
    /// not prove consent: it does not even check who signed the chain's root,
    /// and a chain II signed for an ordinary login elsewhere verifies too.
    /// Consent is `mcp_register_v2`'s to judge, at II. Touches no session.
    pub fn verify_registration_chain(
        &self,
        reg_seed: &[u8; 32],
        reg_user_key: Vec<u8>,
        chain: Vec<SignedDelegation>,
    ) -> Result<VerifiedRegistration, String> {
        // `reg_user_key` is `der(P_reg)`: the chain root II recovers `caller()
        // == P_reg` from. Verify against the injected agent's root key (the
        // network the `mcp_register_v2` call goes to), not a hard-coded mainnet
        // key — so a host pointed at a non-mainnet IC verifies and signs against
        // the same trust anchor. In production the agent is mainnet, so this is
        // the mainnet root.
        let identity = registration_identity(
            reg_user_key,
            *reg_seed,
            &ed25519_pubkey_der(reg_seed),
            chain,
            &self.agent.read_root_key(),
        )?;
        Ok(VerifiedRegistration { identity })
    }

    /// **Register a session key with II**: ONE `mcp_register_v2(pub(S))` update,
    /// signed as `X` over the chain `verified` holds, where `S` is the key whose
    /// seed is `session_seed`. Returns what II replied; records nothing — the
    /// second half of [`Self::redeem_registration_delegation`], which is what
    /// stores the outcome on the session. See there for the contract, and why
    /// a retry with the same `S` within the delegation's lifetime is safe.
    pub async fn register_session_key(
        &self,
        verified: VerifiedRegistration,
        session_seed: &[u8; 32],
    ) -> Result<RegistrationOutcome, String> {
        let agent = self.agent_as(verified.identity);

        // mcp_register_v2(session_key) -> variant { Ok : McpRegisterV2Ok; Err : text }
        // The ONLY argument is `session_key` (= `pub(S)`). Consent (permissions,
        // max_ttl) and the anchor are NOT sent: II stored the consent at
        // `prepare_mcp_registration_delegation` keyed by `P_reg`, and recovers
        // both it and the anchor from `caller() == P_reg`, so the server never
        // handles the user's identity number or their chosen access level.
        let arg = Encode!(&ed25519_pubkey_der(session_seed))
            .map_err(|e| format!("could not encode mcp_register_v2 args: {e}"))?;
        let reply = agent
            .update(&self.instance.ii_canister, "mcp_register_v2")
            .with_arg(arg)
            .call_and_wait()
            .await
            .map_err(|e| format!("mcp_register_v2 failed: {e}"))?;
        let outcome = Decode!(&reply, McpRegisterV2Reply)
            .map_err(|e| format!("could not decode mcp_register_v2 reply: {e}"))?
            .map_err(|e| format!("Internet Identity rejected registration: {e}"))?;
        Ok(RegistrationOutcome {
            expiration_ns: outcome.expiration,
            permissions: outcome.permissions.as_text(),
        })
    }

    /// **Put a granted session into this store's cache**, keyed by
    /// `session_id`, so the tools can act as it. For a deployment whose
    /// sessions live elsewhere (see the module docs): call it right before the
    /// session is used.
    ///
    /// Whatever happens, the session ends up stamped as seen *now*, inside the
    /// same lock acquisition that inserts or refreshes it, which pins it: the
    /// eviction below spares sessions seen within [`ACTIVE_SESSION_WINDOW_NS`],
    /// so a session adopted for a request cannot be evicted by a concurrent
    /// adoption before that request runs.
    ///
    ///   * **Same key as the cached session** (compared in constant time): the
    ///     grant expiration and access level are refreshed if they differ, and
    ///     the cached app delegations are kept. When nothing differs — the
    ///     common case, every request — only the read lock is taken.
    ///   * **Different key**: the cached session is replaced outright (its app
    ///     delegations were derived under the old key's grant, so they go too),
    ///     with a warning.
    ///   * **Absent**: inserted with `origin`. At the cap
    ///     ([`Self::with_session_cap`]), stale entries go first
    ///     ([`prune_stale`]), then granted sessions not seen within
    ///     [`ACTIVE_SESSION_WINDOW_NS`], least recently seen first. A pending
    ///     legacy connect is never evicted here (that is [`make_room`]'s job),
    ///     nor is a session seen within the window: if that leaves no room,
    ///     nothing is evicted and the result is [`AtCapacity`].
    ///
    /// The origin is recorded only when the session is inserted or replaced;
    /// it sets the level of the session's "session opened"/"session closed"
    /// logs (see [`SessionOrigin`]), so a refresh never changes it and the two
    /// lines of a pair always go out at the same level.
    pub async fn adopt_session(
        &self,
        session_id: &str,
        granted: &GrantedSession,
        origin: SessionOrigin,
    ) -> Result<(), AtCapacity> {
        // Read the clock BEFORE taking a lock, as `touch_session` does: this
        // runs per request, and even a read lock blocks the writers.
        let now = now_ns();
        {
            let sessions = self.sessions.read().await;
            if let Some(s) = sessions.get(session_id) {
                if seeds_equal(&s.key_seed, &granted.key_seed)
                    && s.grant_expiration_ns == Some(granted.grant_expiration_ns)
                    && s.read_only == granted.read_only
                {
                    // Nothing to refresh. Evictions take the write lock, so
                    // none can run between this check and the stamp.
                    s.last_seen_ns.store(now, Ordering::Relaxed);
                    return Ok(());
                }
            }
        }

        // Built before the write lock, so the key derivation stays off it.
        let fresh = Session::granted(granted, origin, now);
        let (outcome, closed) = {
            let mut sessions = self.sessions.write().await;
            adopt_locked(&mut sessions, session_id, fresh, now, self.cap)
        };
        // Log after releasing the lock, so a slow log sink stalls no one.
        self.log_closed(&closed);
        match outcome {
            Adopted::Refreshed => {}
            Adopted::Replaced(old_origin) => {
                tracing::warn!(
                    instance = self.instance.name,
                    session_id = %session_id,
                    ?old_origin,
                    ?origin,
                    "the cached session held a different session key; replaced it"
                );
                self.log_opened_if_live(session_id, granted, origin, now);
            }
            Adopted::Inserted => self.log_opened_if_live(session_id, granted, origin, now),
            Adopted::AtCapacity => return Err(AtCapacity),
        }
        Ok(())
    }

    /// "session opened" for a session `adopt_session` just put in the map —
    /// only if its grant is live, as [`Self::set_grant_expiration`] does, so an
    /// already-expired grant (which the next sweep closes) logs no open.
    fn log_opened_if_live(
        &self,
        session_id: &str,
        granted: &GrantedSession,
        origin: SessionOrigin,
        now: u64,
    ) {
        if granted.grant_expiration_ns > now {
            self.log_opened(session_id, granted.grant_expiration_ns, Some(origin));
        }
    }

    /// **Drop a session from this store**, reporting whether it was there. For
    /// a deployment whose sessions live elsewhere, once the shared store says
    /// the session is gone. Logs "session closed" at the level its origin calls
    /// for (see [`SessionOrigin`]) — only for a session that held a grant, as
    /// when [`Self::adopt_session`] replaces one: a connect still pending never
    /// logged "session opened", so a close for it would have no pair. Nor does
    /// one whose grant II reported gone, which logged its close then.
    pub async fn remove_session(&self, session_id: &str) -> bool {
        let removed = self.sessions.write().await.remove(session_id);
        match removed {
            Some(s) => {
                if s.closes_on_removal() {
                    self.log_closed(&[(session_id.to_string(), s.origin)]);
                }
                true
            }
            None => false,
        }
    }

    /// Record a successful `mcp_register_v2` — the grant's expiration and access
    /// level — on the session it registered, in one step under the lock.
    ///
    /// Refused, with nothing recorded, when that session is gone or no longer
    /// holds the key `session_der` that II just registered: it was reaped (15
    /// minutes after its connect began, see [`PENDING_CONNECT_TTL_NS`]) or
    /// evicted at capacity while the call was in flight. Re-creating it, as
    /// [`Self::set_grant_expiration`] would, mints a fresh key II never
    /// registered, so the client would get a session that cannot sign anything.
    async fn record_registration(
        &self,
        session_id: &str,
        session_der: &[u8],
        expiration_ns: u64,
        permissions: &str,
    ) -> Result<(), String> {
        let level = access_level(permissions);
        let now = now_ns();
        let recorded = {
            let mut sessions = self.sessions.write().await;
            match sessions.get_mut(session_id) {
                Some(s) if s.pubkey_der == session_der => {
                    if level.is_some() {
                        s.read_only = level;
                    }
                    Ok(record_grant(s, expiration_ns, now).then_some(s.origin))
                }
                Some(_) => Err("re-created with another key"),
                None => Err("gone"),
            }
        };
        match recorded {
            Ok(opened) => {
                if let Some(origin) = opened {
                    self.log_opened(session_id, expiration_ns, origin);
                }
                Ok(())
            }
            // Worth an operator's attention: II has already registered this key,
            // replacing the user's previous MCP session, so the user is left with
            // neither until they sign in again. Logged after the lock is released.
            Err(session) => {
                tracing::warn!(
                    instance = self.instance.name,
                    session_id = %session_id,
                    session,
                    "sign-in dropped after Internet Identity registered it: its session was \
                     reaped or evicted while mcp_register_v2 ran"
                );
                Err(SIGN_IN_DROPPED_MSG.to_owned())
            }
        }
    }

    /// Resolve an optional account `name` at `domain` to its account number
    /// (`None` = the default account, used when `name` is `None`). Looks the name
    /// up via [`Self::list_accounts`]; errors if no account (or more than one) at
    /// the origin carries that name.
    async fn resolve_account(
        &self,
        session_id: &str,
        domain: &str,
        name: Option<&str>,
    ) -> Result<Option<u64>, String> {
        let Some(name) = name else {
            return Ok(None); // the anchor's current (user-controllable) default account
        };
        let accounts = self.list_accounts(session_id, domain).await?;
        let mut matching = accounts.iter().filter(|a| a.name.as_deref() == Some(name));
        match (matching.next(), matching.next()) {
            (None, _) => Err(format!(
                "no account named \"{name}\" at {domain} — call `list_app_accounts` (with this app's \
                 `derivation_origin` or `app_url`) to see your accounts there, or omit `account` to \
                 use the default one"
            )),
            (Some(a), None) => Ok(a.account_number),
            (Some(_), Some(_)) => Err(format!(
                "more than one account named \"{name}\" at {domain}; cannot disambiguate"
            )),
        }
    }

    /// Build the `ic-agent` identity for the account named `account` at `domain`
    /// (omit `account` for the default account). The account name is resolved to
    /// its II account number, then the per-app delegation is derived/cached.
    pub async fn delegated_identity_for(
        &self,
        session_id: &str,
        domain: &str,
        account: Option<&str>,
    ) -> Result<DelegatedIdentity, String> {
        let account_number = self.resolve_account(session_id, domain, account).await?;
        self.delegated_identity(session_id, domain, account_number).await
    }

    /// [`Self::delegated_identity_for`] for a caller that must agree with a
    /// deploy about who it is. With no `account` named the default is resolved
    /// against Internet Identity as it stands now
    /// ([`Self::delegated_identity_default_now`]) rather than served from the
    /// cache, so the principal this reports is the one a deploy starting now
    /// would sign as — the guide has the user enrol what it reports, and
    /// enrolling one account while the deploy signs as another leaves the
    /// deploy unauthorised with nothing to see wrong. A named account is
    /// already pinned by number and goes through the cache as before.
    pub async fn delegated_identity_for_now(
        &self,
        session_id: &str,
        domain: &str,
        account: Option<&str>,
    ) -> Result<DelegatedIdentity, String> {
        if account.is_none() {
            return Ok(self.delegated_identity_default_now(session_id, domain).await?.0);
        }
        self.delegated_identity_for(session_id, domain, account).await
    }

    /// Build the `ic-agent` identity for a domain + account number, deriving the
    /// per-app account delegation on demand (and caching it) if there is no fresh
    /// cached one. `account_number == None` is the origin's default account.
    pub async fn delegated_identity(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
    ) -> Result<DelegatedIdentity, String> {
        Ok(self.delegated_identity_resolved(session_id, domain, account_number).await?.0)
    }

    /// [`Self::delegated_identity`], also returning the account the delegation
    /// was resolved to. Asked for the default account (`None`), II resolves it
    /// to whichever account is the default at that moment — a choice the user
    /// can change — and this is that account: `Some(n)` for a named one, `None`
    /// for the unnamed one. A caller that must keep signing as the same
    /// principal across re-derivations (a long deploy) asks for this account
    /// explicitly from then on, rather than for "the default" again.
    /// [`Self::delegated_identity_resolved`] for the default account, without
    /// consulting the cache: the default is resolved against Internet Identity
    /// as it stands now, and the result is cached as usual.
    ///
    /// The default account at an origin is the user's to change (see
    /// [`AccountInfo`]), so a cached entry under `None` names whichever account
    /// was the default when it was derived — up to a delegation's lifetime
    /// earlier. A caller that will pin the resolved account for a long run (a
    /// deploy) takes that pin from the current default rather than a recent
    /// one, since everything it creates is controlled by the account it signs
    /// as. The cost is one derivation at the start of such a run.
    pub async fn delegated_identity_default_now(
        &self,
        session_id: &str,
        domain: &str,
    ) -> Result<(DelegatedIdentity, Option<u64>), String> {
        self.ensure_session(session_id).await?;
        let app = self.derive_app_delegation(session_id, domain, None).await?;
        self.accept_derived(session_id, domain, None, app).await
    }

    pub async fn delegated_identity_resolved(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
    ) -> Result<(DelegatedIdentity, Option<u64>), String> {
        self.ensure_session(session_id).await?;

        // Reuse a cached, still-fresh delegation if present.
        if let Some(app) = self.cached_fresh(session_id, domain, account_number).await {
            return Ok((build_identity(&app)?, app.account_number));
        }

        // Otherwise derive a fresh one on demand against the II canister.
        let app = self.derive_app_delegation(session_id, domain, account_number).await?;
        self.accept_derived(session_id, domain, account_number, app).await
    }

    /// Cache a freshly derived delegation and hand back the identity it signs
    /// as, with the account it resolved to — unless the session was closed
    /// while it was being derived ([`Self::store`]): then the caller gets
    /// [`RECONNECT_MSG`], not a signer for a grant II has already ended.
    async fn accept_derived(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
        app: AppDelegation,
    ) -> Result<(DelegatedIdentity, Option<u64>), String> {
        let identity = build_identity(&app)?;
        let resolved = app.account_number;
        self.store(session_id, domain, account_number, app).await?;
        Ok((identity, resolved))
    }

    async fn cached_fresh(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
    ) -> Option<AppDelegation> {
        let sessions = self.sessions.read().await;
        let s = sessions.get(session_id)?;
        // A closed session serves nothing it may still hold (`end_grant`).
        if s.grant_gone {
            return None;
        }
        let app = s.app_delegations.get(&(domain.to_string(), account_number))?;
        if !app.fresh() {
            return None;
        }
        Some(AppDelegation {
            account_number: app.account_number,
            user_key: app.user_key.clone(),
            chain: app.chain.clone(),
            expiration_ns: app.expiration_ns,
            app_key_seed: app.app_key_seed,
        })
    }

    /// Cache a derived delegation for `(domain, account_number)`. Refused with
    /// [`RECONNECT_MSG`], caching nothing, when the session was closed
    /// ([`Self::end_grant`]) while the delegation was being derived: the
    /// derivation began before II reported the grant gone and finished after,
    /// and its result must not be used — the caller returns the error instead.
    /// A session no longer in the map is no error, as before.
    async fn store(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
        app: AppDelegation,
    ) -> Result<(), String> {
        let mut sessions = self.sessions.write().await;
        if let Some(s) = sessions.get_mut(session_id) {
            if s.grant_gone {
                return Err(RECONNECT_MSG.to_string());
            }
            let key = (domain.to_string(), account_number);
            // Bound the per-session cache before growing it. Only a NEW key can
            // grow the map — refreshing an existing origin/account just replaces
            // its entry, so it needs no room made.
            if !s.app_delegations.contains_key(&key) {
                bound_app_delegations(&mut s.app_delegations);
            }
            s.app_delegations.insert(key, app);
        }
        Ok(())
    }

    /// Derive a fresh per-app account delegation by calling II's
    /// `mcp_prepare_delegation` then `mcp_get_delegation`, SIGNED AS the session
    /// key, passing a fresh **per-app key** as the `session_key` argument.
    /// `account_number == None` selects the origin's default account.
    async fn derive_app_delegation(
        &self,
        session_id: &str,
        domain: &str,
        account_number: Option<u64>,
    ) -> Result<AppDelegation, String> {
        let origin = target_origin(domain);
        let canister = self.instance.ii_canister;

        // The per-app key B the delegation is issued to — distinct from the
        // session key. Its DER pubkey is the `session_key` argument to
        // prepare/get; the returned chain ends at B, so the server signs canister
        // calls at the app as B via a DelegatedIdentity over [user_key -> B].
        let (app_key_seed, app_key_der) = fresh_ed25519();

        // Call II SIGNED AS the session key (the registered grant principal) —
        // that's the caller II recovers the anchor from.
        let agent = self.session_agent(session_id).await?;

        // mcp_prepare_delegation(target_origin, opt account_number, session_key, opt max_ttl)
        //   -> variant { Ok: McpPrepareDelegation; Err: AccountDelegationError }
        // `session_key` is the PER-APP key's DER pubkey. `max_ttl = null` leaves
        // the lifetime to II, which caps every MCP delegation at 5 minutes
        // (`MCP_MAX_EXPIRATION_PERIOD_NS`) and never past the grant — so this
        // runs again every few minutes for an app in use (`REDERIVE_MARGIN_NS`).
        // `account_number = null` selects the anchor's default account at
        // `target_origin`; `Some(n)` selects a specific named account. The
        // default is mutable, so II resolves the request to a concrete account at
        // prepare time and returns it; we thread that resolved account into
        // `mcp_get_delegation` so `get` reads the same account `prepare` signed
        // for.
        let prepare_arg = Encode!(&origin, &account_number, &app_key_der, &None::<u64>)
            .map_err(|e| format!("could not encode prepare args: {e}"))?;
        let prepared = agent
            .update(&canister, "mcp_prepare_delegation")
            .with_arg(prepare_arg)
            .call_and_wait()
            .await
            .map_err(|e| format!("mcp_prepare_delegation failed: {e}"))?;
        let prepared = Decode!(&prepared, PrepareReply)
            .map_err(|e| format!("could not decode prepare reply: {e}"))?;
        let prepared = self.prepare_reply(session_id, account_number, prepared).await?;

        // mcp_get_delegation(target_origin, opt account_number, session_key, expiration)
        //   -> variant { Ok: SignedDelegation; Err: AccountDelegationError } query
        // Thread the account + expiration `prepare` returned VERBATIM, or II
        // returns NoSuchDelegation (the default account is mutable between calls).
        // A query can ALSO answer NoSuchDelegation when the replica serving it
        // has not caught up with the `prepare` update yet, so this same request
        // — same per-app key, same prepared account and expiration — is re-sent
        // over `GET_DELEGATION_BACKOFF` before the failure is reported.
        let get_arg =
            Encode!(&origin, &prepared.account_number, &app_key_der, &prepared.expiration)
                .map_err(|e| format!("could not encode get args: {e}"))?;
        let agent = &agent;
        let signed = get_delegation_with_retry(session_id, || {
            let get_arg = get_arg.clone();
            async move {
                agent
                    .query(&canister, "mcp_get_delegation")
                    .with_arg(get_arg)
                    .call()
                    .await
                    .map_err(|e| format!("mcp_get_delegation failed: {e}"))
            }
        })
        .await?;

        let chain = vec![signed.into_agent(&app_key_der)?];
        Ok(AppDelegation {
            account_number: prepared.account_number,
            user_key: prepared.user_key,
            chain,
            expiration_ns: prepared.expiration,
            app_key_seed,
        })
    }

    /// Test-only (the `e2e` cargo feature, which no release build enables):
    /// establish a session holding a per-app delegation for `domain`, so an
    /// end-to-end test can act as an app identity without an Internet Identity
    /// canister to mint one.
    ///
    /// The delegation is GENUINE, not a stub: an Ed25519 anchor key signs a real
    /// [`Delegation`] to a fresh per-app key, and the pair is stored in the same
    /// cache a live `mcp_prepare_delegation` fills, so every layer above —
    /// [`Self::delegated_identity_for`], [`build_identity`], the agent's request
    /// signing, and the replica's own chain verification at ingress — runs
    /// exactly as it does in production. The one thing it is not is
    /// II-certified: the chain roots in a plain self-authenticating principal
    /// rather than a canister signature, which the replica accepts on the same
    /// terms.
    ///
    /// Returns the principal the session now signs as at `domain`.
    #[cfg(all(test, feature = "e2e"))]
    pub(crate) async fn seed_app_identity(
        &self,
        session_id: &str,
        domain: &str,
    ) -> Result<Principal, String> {
        let (anchor_seed, anchor_der) = fresh_ed25519();
        let (app_seed, app_der) = fresh_ed25519();
        // Well past the re-derive margin, so the cached entry is `fresh()` for
        // the whole test and nothing tries to re-derive it against an II that
        // isn't there.
        let expiration = now_ns() + 3_600_000_000_000;
        let delegation = Delegation {
            pubkey: app_der,
            expiration,
            targets: None,
            // Unrestricted: `queries` is the read-only scope, and these tests
            // exercise update calls too.
            permissions: None,
        };
        let signature = BasicIdentity::from_raw_key(&anchor_seed)
            .sign_delegation(&delegation)
            .map_err(|e| format!("could not sign the test delegation: {e}"))?
            .signature
            .ok_or("the test delegation carried no signature")?;
        let app = AppDelegation {
            account_number: None,
            user_key: anchor_der,
            chain: vec![SignedDelegation { delegation, signature }],
            expiration_ns: expiration,
            app_key_seed: app_seed,
        };
        let principal = build_identity(&app)?
            .sender()
            .map_err(|e| format!("the test delegation has no sender: {e}"))?;
        self.ensure_session(session_id).await?;
        self.set_grant_expiration(session_id, expiration).await;
        // Keyed the way every reader keys it: the canonical origin.
        self.store(session_id, &target_origin(domain), None, app).await?;
        Ok(principal)
    }
}

/// Record a grant expiring at `expiration_ns` on `s`, returning whether this
/// opened the session: a genuine not-live -> live transition, so a re-bind of an
/// already-live grant (a redeem retry within the delegation's lifetime) is not a
/// new open. Redeeming a grant is itself activity, so a freshly-opened session
/// counts as active at once (before its first tool call) on the
/// `active_sessions` gauge. II has just bound this key, so a grant earlier
/// reported gone ([`Session::grant_gone`]) is live again.
fn record_grant(s: &mut Session, expiration_ns: u64, now: u64) -> bool {
    let was_live = s.holds_live_grant(now);
    s.grant_expiration_ns = Some(expiration_ns);
    s.grant_gone = false;
    s.last_seen_ns.store(now, Ordering::Relaxed);
    !was_live && expiration_ns > now
}

/// [`read_only_from_permissions`], with a warning for an UNRECOGNIZED value,
/// so the level stays unknown rather than assumed to be full access.
fn access_level(permissions: &str) -> Option<bool> {
    let level = read_only_from_permissions(permissions);
    if level.is_none() {
        // Names the value as it was matched (trimmed, lowercased), as this
        // warning always has.
        let other = permissions.trim().to_ascii_lowercase();
        tracing::warn!(
            "mcp_register_v2 reply had unrecognized permissions {other:?}; access level left unknown"
        );
    }
    level
}

/// Drop every session that no longer serves anyone, returning the ids of each
/// kind so the caller can log them: sessions whose grant has EXPIRED (paired
/// with the "session opened" log by a "session closed" one — except a session
/// already closed when II reported its grant gone ([`Session::grant_gone`]),
/// which is dropped at its recorded expiry without being listed), and ABANDONED
/// connects — sessions that never redeemed a grant and are older than
/// [`PENDING_CONNECT_TTL_NS`], long past the point where their connect could
/// still be redeemed. A pending connect younger than that is kept: it is a
/// sign-in in progress, and evicting it would strand the registration key `X`
/// that II may already have certified.
///
/// Each closed id comes with the session's origin, which sets the level its
/// "session closed" is logged at (see [`SessionOrigin`]).
fn prune_stale(sessions: &mut HashMap<String, Session>, now: u64) -> (Vec<Closed>, Vec<String>) {
    let (mut closed, mut abandoned) = (Vec::new(), Vec::new());
    sessions.retain(|sid, s| match s.grant_expiration_ns {
        Some(exp) if exp <= now => {
            // A grant II reported gone was closed, and logged, back then.
            if s.closes_on_removal() {
                closed.push((sid.clone(), s.origin));
            }
            false
        }
        None if now.saturating_sub(s.created_ns) >= PENDING_CONNECT_TTL_NS => {
            abandoned.push(sid.clone());
            false
        }
        _ => true,
    });
    (closed, abandoned)
}

/// A session that left the map, with its origin (see [`SessionOrigin`]), so
/// the caller can log its "session closed" at the right level once the lock
/// is released.
type Closed = (String, Option<SessionOrigin>);

/// Make room for one more session, bounding the map (CWE-770) without stalling
/// the common case: below [`MAX_PENDING_CONNECTS`] entries nothing is scanned at
/// all. Above it, stale entries go first ([`prune_stale`]), then — since
/// `/oauth/authorize` is unauthenticated and mints one session per request — the
/// oldest PENDING connects are evicted down to the cap. A live grant is never
/// evicted: if that leaves the map at `cap` ([`MAX_SESSIONS`] unless
/// [`Identities::with_session_cap`] set it), the new session is refused
/// ([`AT_CAPACITY_MSG`]) rather than logging an authenticated user out.
///
/// A `cap` below [`MAX_PENDING_CONNECTS`] is the pending bound too: otherwise
/// the scan-free fast path would admit entries past the cap, and a map full of
/// pending connects would refuse a new one instead of churning the oldest out.
///
/// Returns the ids of any EXPIRED-grant sessions it closed on the way, so the
/// caller can emit the same "session closed" log the reaper does — otherwise a
/// session closed here would leave its "session opened" without a pair. Pending
/// connects evicted to make room get no log line: they never opened a session.
fn make_room(
    sessions: &mut HashMap<String, Session>,
    now: u64,
    cap: usize,
) -> Result<Vec<Closed>, String> {
    let pending_cap = MAX_PENDING_CONNECTS.min(cap);
    if sessions.len() < pending_cap {
        return Ok(Vec::new());
    }
    let (closed, _abandoned) = prune_stale(sessions, now);
    let mut pending: Vec<(u64, String)> = sessions
        .iter()
        .filter(|(_, s)| s.grant_expiration_ns.is_none())
        .map(|(sid, s)| (s.created_ns, sid.clone()))
        .collect();
    // Leave room for the caller's own entry: evict down to cap - 1.
    if pending.len() >= pending_cap {
        pending.sort_unstable(); // oldest first
        let excess = pending.len() + 1 - pending_cap;
        for (_, sid) in pending.into_iter().take(excess) {
            sessions.remove(&sid);
        }
    }
    if sessions.len() >= cap {
        return Err(AT_CAPACITY_MSG.to_string());
    }
    Ok(closed)
}

/// What [`adopt_locked`] did, for [`Identities::adopt_session`] to log once
/// the lock is released.
enum Adopted {
    /// The cached session had the same key; its grant fields were refreshed.
    Refreshed,
    /// The cached session had a different key and was replaced; carries the
    /// replaced session's origin.
    Replaced(Option<SessionOrigin>),
    /// There was no cached session; the new one was inserted.
    Inserted,
    /// There was no cached session, and no room could be made for it.
    AtCapacity,
}

/// The write-locked half of [`Identities::adopt_session`] (see there for the
/// rules), over the locked map. `fresh` is the session to insert, built from
/// the granted values and stamped with `now` before the lock was taken, so no
/// key derivation runs under the lock; on a refresh only its key and grant
/// fields are read.
///
/// Returns what was done, with every session that left the map on the way
/// (for their "session closed" lines).
fn adopt_locked(
    sessions: &mut HashMap<String, Session>,
    session_id: &str,
    fresh: Session,
    now: u64,
    cap: usize,
) -> (Adopted, Vec<Closed>) {
    if let Some(s) = sessions.get_mut(session_id) {
        if seeds_equal(&s.key_seed, &fresh.key_seed) {
            // A grant II reported gone stays gone: the shared record still
            // names it, and only a new key (a new sign-in) replaces it.
            s.grant_expiration_ns = fresh.grant_expiration_ns;
            s.read_only = fresh.read_only;
            s.last_seen_ns.store(now, Ordering::Relaxed);
            return (Adopted::Refreshed, Vec::new());
        }
        let old = std::mem::replace(s, fresh);
        // The replaced session's "session opened" (if it ever held a grant)
        // gets its pair, as if it had been removed and the new one inserted,
        // unless it was closed already when II reported its grant gone.
        let closed = if old.closes_on_removal() {
            vec![(session_id.to_string(), old.origin)]
        } else {
            Vec::new()
        };
        return (Adopted::Replaced(old.origin), closed);
    }

    let mut closed = Vec::new();
    if sessions.len() >= cap {
        let (stale, _abandoned) = prune_stale(sessions, now);
        closed = stale;
        if sessions.len() >= cap {
            // Evictable: holds a grant (a pending connect is `make_room`'s to
            // manage) and was not seen within the activity window — the window
            // `adopt_session` and `touch_session` stamp on every use, so this
            // never takes a session someone is using right now.
            let mut idle: Vec<(u64, &String)> = sessions
                .iter()
                .filter_map(|(sid, s)| {
                    let seen = s.last_seen_ns.load(Ordering::Relaxed);
                    (s.grant_expiration_ns.is_some()
                        && now.saturating_sub(seen) > ACTIVE_SESSION_WINDOW_NS)
                        .then_some((seen, sid))
                })
                .collect();
            let excess = sessions.len() + 1 - cap;
            if idle.len() < excess {
                // Evict nothing rather than log idle users out for no room.
                return (Adopted::AtCapacity, closed);
            }
            // The `excess` least recently seen, without sorting the whole lot:
            // this runs on every adoption while the cache sits at its cap.
            idle.select_nth_unstable(excess - 1);
            let victims: Vec<String> =
                idle[..excess].iter().map(|(_, sid)| (*sid).clone()).collect();
            for sid in victims {
                if let Some(s) = sessions.remove(&sid).filter(Session::closes_on_removal) {
                    closed.push((sid, s.origin));
                }
            }
        }
    }
    sessions.insert(session_id.to_string(), fresh);
    (Adopted::Inserted, closed)
}

/// Compare two key seeds in constant time, so how long a comparison takes
/// says nothing about where the seeds first differ.
fn seeds_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    // Keep the compiler from turning the fold into an early-exit comparison.
    std::hint::black_box(diff) == 0
}

/// The access level an `mcp_register_v2` reply's `permissions` names:
/// `Some(true)` = read-only (`"queries"`), `Some(false)` = full (`"all"`),
/// matched case-insensitively and ignoring surrounding whitespace. `None` for
/// anything else — an unrecognized level, which callers must treat as
/// unknown rather than as full access.
pub fn read_only_from_permissions(permissions: &str) -> Option<bool> {
    match permissions.trim().to_ascii_lowercase().as_str() {
        "queries" => Some(true),
        "all" => Some(false),
        _ => None,
    }
}

/// The public key of the Ed25519 key with this seed, encoded exactly as
/// [`Identities::registration_pubkey_b64`] reports a registration key: the DER
/// SubjectPublicKeyInfo, base64url without padding. Lets a caller that derives
/// its own `X` put `pub(X)` on the connect link.
pub fn ed25519_pubkey_b64(seed: &[u8; 32]) -> String {
    pubkey_b64(&ed25519_pubkey_der(seed))
}

/// A DER public key in the connect link's encoding: base64url, no padding.
fn pubkey_b64(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(der)
}

/// The DER SubjectPublicKeyInfo of the Ed25519 key with this seed.
fn ed25519_pubkey_der(seed: &[u8; 32]) -> Vec<u8> {
    // Every 32-byte string is a valid Ed25519 seed, and a `BasicIdentity`
    // computes its public key at construction, so this cannot fail.
    BasicIdentity::from_raw_key(seed).public_key().expect("ed25519 public key")
}

/// Make room for one more cached per-app delegation, bounding a single session's
/// cache at [`MAX_APP_DELEGATIONS`] (a session picks its own `(origin, account)`
/// keys, so the map is caller-driven). Entries too close to expiry to be reused
/// go first — they would be re-derived anyway ([`AppDelegation::fresh`]) — then,
/// if the cache is still full, the entry nearest expiry.
fn bound_app_delegations(cache: &mut HashMap<(String, Option<u64>), AppDelegation>) {
    if cache.len() < MAX_APP_DELEGATIONS {
        return;
    }
    cache.retain(|_, a| a.fresh());
    while cache.len() >= MAX_APP_DELEGATIONS {
        let Some(victim) =
            cache.iter().min_by_key(|(_, a)| a.expiration_ns).map(|(k, _)| k.clone())
        else {
            break;
        };
        cache.remove(&victim);
    }
}

/// Generate a fresh Ed25519 keypair; return its seed and DER SubjectPublicKeyInfo.
fn fresh_ed25519() -> ([u8; 32], Vec<u8>) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("getrandom");
    let pubkey_der = ed25519_pubkey_der(&seed);
    (seed, pubkey_der)
}

/// Build a `DelegatedIdentity` for a derived app delegation: the chain ends at
/// the per-app key, so a `BasicIdentity` over that key's seed signs.
fn build_identity(app: &AppDelegation) -> Result<DelegatedIdentity, String> {
    let key = BasicIdentity::from_raw_key(&app.app_key_seed);
    DelegatedIdentity::new(app.user_key.clone(), Box::new(key), app.chain.clone())
        .map_err(|e| format!("invalid delegation chain: {e}"))
}

/// Build the identity that redeems a registration delegation: `priv(X)` signing
/// at the end of the delivered `P_reg -> Y -> X` chain, with `der(P_reg)` as
/// the chain root. Guards locally that the chain is non-empty and its FINAL hop
/// delegates to this connect's `X` — the only key we hold the private half of,
/// so a chain toward any other key is rejected before signing anything. Length
/// is otherwise not constrained here.
///
/// The chain is verified at construction by
/// [`DelegatedIdentity::new_with_root_key`] against `root_key` — the **injected
/// agent's** root key (`Agent::read_root_key`), which is the IC mainnet key in
/// production and whatever the agent targets otherwise (e.g. a local replica's
/// key after `fetch_root_key`). Using the agent's own trust anchor — rather than
/// hard-coding mainnet via [`DelegatedIdentity::new`] — keeps chain verification
/// consistent with the network the `mcp_register_v2` call itself goes to: the
/// canister signature on `P_reg -> Y` is BLS-verified against that root, and the
/// `Y -> X` hop against `Y`. The replica re-verifies every hop at redemption.
fn registration_identity(
    reg_user_key: Vec<u8>,
    reg_seed: [u8; 32],
    reg_der: &[u8],
    chain: Vec<SignedDelegation>,
    root_key: &[u8],
) -> Result<DelegatedIdentity, String> {
    match chain.last() {
        Some(last) if last.delegation.pubkey == reg_der => {}
        Some(_) => {
            return Err("registration delegation does not delegate to this connect's \
                        registration key"
                .to_string())
        }
        None => return Err("registration delegation chain is empty".to_string()),
    }
    DelegatedIdentity::new_with_root_key(
        reg_user_key,
        Box::new(BasicIdentity::from_raw_key(&reg_seed)),
        chain,
        root_key,
    )
    .map_err(|e| format!("invalid registration delegation chain: {e}"))
}

/// Fetch the delegation `mcp_prepare_delegation` just minted, re-sending the
/// same `mcp_get_delegation` while II answers `NoSuchDelegation`, with the
/// waits in [`GET_DELEGATION_BACKOFF`] between attempts (see there for why a
/// freshly prepared delegation can be missing from a query reply). `query`
/// sends ONE `mcp_get_delegation` — the identical request every time, so the
/// per-app key and the prepared account/expiration are kept across attempts —
/// and yields the raw reply bytes; this decodes them and decides. Anything but
/// `NoSuchDelegation` ends the loop at once: a transport or decode failure is
/// returned as is, and every other II error (above all `Unauthorized`, which
/// means the grant is gone) goes through [`map_delegation_error`] unretried.
async fn get_delegation_with_retry<F, Fut>(
    session_id: &str,
    mut query: F,
) -> Result<IiSignedDelegation, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let mut waits = GET_DELEGATION_BACKOFF.into_iter();
    loop {
        let reply = query().await?;
        let decoded =
            Decode!(&reply, GetReply).map_err(|e| format!("could not decode get reply: {e}"))?;
        match decoded {
            Ok(signed) => return Ok(signed),
            Err(AccountDelegationError::NoSuchDelegation) => match waits.next() {
                Some(wait) => {
                    tracing::info!(
                        session_id = %session_id,
                        wait_ms = wait.as_millis() as u64,
                        "mcp_get_delegation: the answering replica has not caught up with the \
                         prepared delegation yet; retrying"
                    );
                    tokio::time::sleep(wait).await;
                }
                None => {
                    tracing::warn!(
                        session_id = %session_id,
                        attempts = GET_DELEGATION_BACKOFF.len() + 1,
                        "mcp_get_delegation: the prepared delegation never became visible"
                    );
                    return Err(map_delegation_error(AccountDelegationError::NoSuchDelegation));
                }
            },
            Err(e) => return Err(map_delegation_error(e)),
        }
    }
}

/// Render an `AccountDelegationError` as an actionable message. Any `Unauthorized`
/// means the grant is gone → reconnect (do not retry). `NoSuchDelegation` is
/// only ever answered by `mcp_get_delegation`, and reaches here only once
/// [`get_delegation_with_retry`] has used up its whole schedule, so the message
/// describes a delegation that stayed invisible through all of those attempts.
fn map_delegation_error(e: AccountDelegationError) -> String {
    match e {
        AccountDelegationError::Unauthorized(_) => RECONNECT_MSG.to_string(),
        AccountDelegationError::NoSuchDelegation => {
            let waited: Duration = GET_DELEGATION_BACKOFF.iter().sum();
            format!(
                "Internet Identity answered NoSuchDelegation for the delegation this server prepared \
                 a moment ago: the lookup is a query, answered by a single replica, and that replica \
                 had not yet caught up with the update that created the delegation. The server \
                 already retried the lookup {} more times over {} seconds and it never appeared. \
                 Retry the request once — that prepares a fresh delegation. If it fails the same \
                 way again, Internet Identity is not serving freshly prepared delegations right \
                 now: tell the user and stop retrying.",
                GET_DELEGATION_BACKOFF.len(),
                waited.as_secs()
            )
        }
        AccountDelegationError::InternalCanisterError(t) => {
            format!("Internet Identity internal error: {t}")
        }
    }
}

/// Outcome of a successful [`Identities::redeem_registration_delegation`] —
/// what II returned from `mcp_register_v2`. Surfaced to the connect handler so
/// it can log the access level; the values are also recorded on the session.
#[derive(Debug)]
pub struct RegistrationOutcome {
    /// Grant expiration (ns since the Unix epoch).
    pub expiration_ns: u64,
    /// The recorded access level, in the delegation vocabulary: `"queries"` =
    /// read-only, `"all"` = full (always present — `McpRegistrationV2`'s
    /// `permissions` is non-optional).
    pub permissions: &'static str,
}

// ---- II candid contract for the mcp_* delegation methods --------------------

/// `Ok` payload of `mcp_prepare_delegation` (II `McpPrepareDelegation`).
#[derive(CandidType, Deserialize)]
struct PreparedDelegation {
    user_key: Vec<u8>,
    /// The account II resolved the request to (`opt AccountNumber`, `null` =
    /// the default account at `target_origin`). Threaded back into
    /// `mcp_get_delegation` so both calls sign for the same account.
    account_number: Option<u64>,
    expiration: u64,
}

/// II's `AccountDelegationError` — the `Err` arm of the delegation methods. We
/// only need to decode and act on it.
#[derive(CandidType, Deserialize, Debug)]
enum AccountDelegationError {
    InternalCanisterError(String),
    Unauthorized(Principal),
    NoSuchDelegation,
}

// The methods return `variant { Ok; Err }`, i.e. a Rust `Result`. Aliased so the
// `Decode!` macro doesn't choke on the comma inside the generic.
type PrepareReply = std::result::Result<PreparedDelegation, AccountDelegationError>;
type GetReply = std::result::Result<IiSignedDelegation, AccountDelegationError>;
type McpGetAccountsReply = std::result::Result<Vec<IiAccountInfo>, AccountDelegationError>;

/// II's named `Permissions` type: `variant { queries; all }`. Distinct from the
/// `Delegation` RECORD's `permissions : opt text` field (see
/// [`IiDelegation::permissions`] and the #40 outage): the named type is a real
/// candid variant, carried by `mcp_register_v2`'s reply (`McpRegistrationV2`) to
/// report the access level the user chose at consent. Decoded as a variant here;
/// this is NOT the opt-text case, because the field it appears in is not
/// `opt text`. The server no longer sends this value: consent is captured by
/// II's frontend at `prepare_mcp_registration_delegation` and recovered
/// server-side, so `mcp_register_v2` takes only `session_key`.
#[derive(CandidType, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IiPermissions {
    #[serde(rename = "queries")]
    Queries,
    #[serde(rename = "all")]
    All,
}

impl IiPermissions {
    /// The delegation-vocabulary text for this level ("queries"/"all"), as
    /// consumed by [`Identities::set_permissions`].
    fn as_text(&self) -> &'static str {
        match self {
            IiPermissions::Queries => "queries",
            IiPermissions::All => "all",
        }
    }
}

/// `Ok` payload of `mcp_register_v2` (Phase 2), `McpRegistrationV2`, matching
/// the beta II canister's live `.did` (`fgte5-ciaaa-aaaad-aaatq-cai`):
/// `record { expiration : Timestamp; permissions : Permissions }`. Re-verify
/// against II's published `.did` if the shape ever moves. See
/// [`Identities::redeem_registration_delegation`].
#[derive(CandidType, Deserialize)]
struct McpRegisterV2Ok {
    /// Grant expiration (ns since the Unix epoch).
    expiration: u64,
    /// The access level II confirms for the grant (the level chosen at consent,
    /// which II recovered from the consent it stored under `P_reg`): a
    /// NON-optional named variant, unlike the delegation record's `opt text`.
    permissions: IiPermissions,
}
/// `mcp_register_v2`'s reply — a `variant { Ok; Err : text }`, aliased so the
/// `Decode!` macro doesn't choke on the comma inside the generic.
type McpRegisterV2Reply = std::result::Result<McpRegisterV2Ok, String>;

/// How one `mcp_filter_live_sessions` call goes out: as a query, answered by a
/// single replica, or as an update call, answered from the state the subnet
/// agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IiCallMode {
    Query,
    Update,
}

/// II `McpFilterLiveSessionsRequest`: the session principals to look up.
#[derive(CandidType)]
struct FilterLiveSessionsRequest {
    session_principals: Vec<Principal>,
}

/// II `McpLiveSession`, decoded by name: the grant `expiration` the wire record
/// also carries is skipped, as nothing here reads it.
#[derive(CandidType, Deserialize)]
struct IiLiveSession {
    session_principal: Principal,
}

/// II `McpFilterLiveSessionsResponse`: the requested principals II holds a live
/// session for.
#[derive(CandidType, Deserialize)]
struct FilterLiveSessionsResponse {
    live_sessions: Vec<IiLiveSession>,
}

/// II `McpFilterLiveSessionsError`.
#[derive(CandidType, Deserialize)]
enum FilterLiveSessionsError {
    TooManySessions { limit: u64 },
}

/// `mcp_filter_live_sessions`'s reply, aliased so the `Decode!` macro doesn't
/// choke on the comma inside the generic.
type FilterLiveSessionsReply =
    std::result::Result<FilterLiveSessionsResponse, FilterLiveSessionsError>;

/// `call`'s result, or an error once it has taken longer than
/// [`FILTER_LIVE_SESSIONS_CALL_DEADLINE`].
async fn within_call_deadline<T>(
    call: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(FILTER_LIVE_SESSIONS_CALL_DEADLINE, call).await.unwrap_or_else(|_| {
        Err(format!(
            "mcp_filter_live_sessions did not answer within {} s",
            FILTER_LIVE_SESSIONS_CALL_DEADLINE.as_secs()
        ))
    })
}

/// One II `mcp_filter_live_sessions` call to `canister` through `agent`, for
/// `session_principals` (at most [`FILTER_LIVE_SESSIONS_MAX_PRINCIPALS`]), sent
/// per `call_mode`. Yields the principals II reports live.
async fn filter_live_sessions(
    agent: &Agent,
    canister: Principal,
    session_principals: Vec<Principal>,
    call_mode: IiCallMode,
) -> Result<Vec<Principal>, String> {
    let arg = Encode!(&FilterLiveSessionsRequest { session_principals })
        .map_err(|e| format!("could not encode mcp_filter_live_sessions args: {e}"))?;
    let reply = match call_mode {
        IiCallMode::Query => {
            agent.query(&canister, "mcp_filter_live_sessions").with_arg(arg).call().await
        }
        IiCallMode::Update => {
            agent.update(&canister, "mcp_filter_live_sessions").with_arg(arg).call_and_wait().await
        }
    }
    .map_err(|e| format!("mcp_filter_live_sessions failed: {e}"))?;
    let reply = Decode!(&reply, FilterLiveSessionsReply)
        .map_err(|e| format!("could not decode mcp_filter_live_sessions reply: {e}"))?;
    match reply {
        Ok(response) => {
            Ok(response.live_sessions.into_iter().map(|s| s.session_principal).collect())
        }
        Err(FilterLiveSessionsError::TooManySessions { limit }) => Err(format!(
            "mcp_filter_live_sessions refused a batch over its limit of {limit} session principals"
        )),
    }
}

/// One of an anchor's accounts at an origin (II `AccountInfo`). Decoded by name,
/// so field order is irrelevant and the wire record's `origin` and `last_used`
/// fields are skipped — the origin because we already know the one we queried,
/// the last-used timestamp so it is dropped at the decode boundary and never
/// carried into a tool reply (data minimization: the listing doesn't need it).
#[derive(CandidType, Deserialize)]
struct IiAccountInfo {
    account_number: Option<u64>,
    name: Option<String>,
}

/// One delegation as returned by II's `mcp_get_delegation`.
#[derive(CandidType, Deserialize, Debug)]
struct IiDelegation {
    pubkey: Vec<u8>,
    expiration: u64,
    targets: Option<Vec<Principal>>,
    /// Which request kinds this delegation authorizes — II's per-MCP-session
    /// access. On the wire this is **`opt text`** ("queries" = read-only,
    /// "all"/absent = unrestricted), NOT the `variant { queries; all }` named type
    /// that also appears in II's `.did`. It MUST be decoded as `text`: because the
    /// field is `opt`, decoding it as any other type triggers Candid's
    /// opt-mismatch rule and silently drops it to `None`. That would then omit it
    /// from the delegation we present, and the canister signature — which covers
    /// this field — would no longer verify ("sig not found in the signature
    /// tree"), breaking every read-only session. It is part of what II signs, so
    /// it must be carried verbatim.
    permissions: Option<String>,
}

/// Map II's on-the-wire permission (`opt text`) into `ic-agent`'s
/// `DelegationPermissions`, which re-serializes to the same `"queries"`/`"all"`
/// text so the reconstructed delegation hashes to exactly what II signed.
///
/// - **Absent** (`None`) → `None` (unrestricted; hashes like a pre-permissions
///   delegation).
/// - **`"queries"` / `"all"`** → the matching variant.
/// - **Present but unrecognized** → a hard error. The closed `DelegationPermissions`
///   enum can't represent a new value, and since the canister signature COVERS
///   this field, neither dropping nor guessing it could ever verify — it would
///   resurface the same opaque "sig not found in the signature tree" replica
///   error. Failing fast surfaces the real cause and forces a server update
///   instead of silently regressing.
pub(crate) fn permissions_from_text(
    permissions: Option<&str>,
) -> Result<Option<DelegationPermissions>, String> {
    match permissions {
        None => Ok(None),
        Some("queries") => Ok(Some(DelegationPermissions::Queries)),
        Some("all") => Ok(Some(DelegationPermissions::All)),
        Some(other) => Err(format!(
            "Internet Identity issued a delegation with an unrecognized permission {other:?}; \
             this server can't represent it faithfully, so the delegation's signature would not \
             verify. The server needs updating to handle this permission."
        )),
    }
}

/// `SignedDelegation` as returned by II's `mcp_get_delegation`.
#[derive(CandidType, Deserialize, Debug)]
struct IiSignedDelegation {
    delegation: IiDelegation,
    signature: Vec<u8>,
}

impl IiSignedDelegation {
    /// Convert into `ic-agent`'s `SignedDelegation`, checking that the delegation
    /// actually targets the per-app key (so the chain ends where we can sign).
    fn into_agent(self, app_key_der: &[u8]) -> Result<SignedDelegation, String> {
        if self.delegation.pubkey != app_key_der {
            return Err("II delegation does not delegate to this app's per-app key".to_string());
        }
        Ok(SignedDelegation {
            delegation: Delegation {
                pubkey: self.delegation.pubkey,
                expiration: self.delegation.expiration,
                targets: self.delegation.targets,
                // Forward II's per-MCP-session permission verbatim so the
                // reconstructed delegation hashes to exactly what II signed.
                // II sends this as `opt text`; an absent permission (`None`)
                // hashes identically to a pre-permissions delegation, so
                // unrestricted sessions are unaffected. A present-but-unknown
                // value is a hard error (see `permissions_from_text`).
                permissions: permissions_from_text(self.delegation.permissions.as_deref())?,
            },
            signature: self.signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex};

    use tokio::time::Instant;

    use super::*;

    /// Both built-in instance constructors must succeed: the fallible part is
    /// parsing the canister id (a compile-time default string, or its env
    /// override) into a `Principal`, so this guards those defaults against a
    /// typo. It deliberately does NOT assert the two instances differ — both
    /// read `II_URL*` / `II_CANISTER_ID*` from the environment, and a
    /// legitimate setup (e.g. local testing) may point both at the same II.
    #[test]
    fn instance_defaults_are_valid() {
        IiInstance::beta().expect("beta defaults");
        IiInstance::prod().expect("prod defaults");
    }

    #[test]
    fn remaps_gateway_domains_to_ic0_app() {
        assert_eq!(
            target_origin("rdmx6-jaaaa-aaaaa-aaadq-cai.icp0.io"),
            "https://rdmx6-jaaaa-aaaaa-aaadq-cai.ic0.app"
        );
        assert_eq!(target_origin("foo.icp.net"), "https://foo.ic0.app");
    }

    #[test]
    fn passes_through_custom_domains() {
        assert_eq!(target_origin("oisy.com"), "https://oisy.com");
        assert_eq!(target_origin("https://oisy.com/app"), "https://oisy.com");
        assert_eq!(target_origin("http://oisy.com"), "https://oisy.com");
    }

    /// H1a: a `target_origin` carrying `:443`, a path, a trailing slash, a query,
    /// or a fragment must normalize to the bare `https://<host>` origin — else II
    /// derives a DIFFERENT principal. The gateway remap still applies afterwards.
    #[test]
    fn target_origin_normalizes_port_path_and_slash() {
        assert_eq!(target_origin("https://oisy.com:443"), "https://oisy.com");
        // A scheme is a scheme whatever its case; one left in place would be
        // taken for the host.
        assert_eq!(target_origin("HTTPS://oisy.com"), "https://oisy.com");
        assert_eq!(target_origin("Http://oisy.com/app"), "https://oisy.com");
        // A bare internationalized domain long enough to reach into a
        // scheme's worth of bytes, but whose eighth byte is inside a
        // character: comparing that many bytes must not cut it there.
        assert_eq!(target_origin("abcdefgé.com"), "https://abcdefgé.com");
        assert_eq!(target_origin("HTTPS://abcdefgé.com/x"), "https://abcdefgé.com");
        assert_eq!(target_origin("https://oisy.com/"), "https://oisy.com");
        assert_eq!(target_origin("https://oisy.com/app/x"), "https://oisy.com");
        assert_eq!(target_origin("https://oisy.com?a=1"), "https://oisy.com");
        assert_eq!(target_origin("https://oisy.com#frag"), "https://oisy.com");
        assert_eq!(target_origin("https://oisy.com:443/app/x"), "https://oisy.com");
        // The gateway remap still fires once :443 / path is stripped.
        assert_eq!(target_origin("foo.icp0.io:443"), "https://foo.ic0.app");
        assert_eq!(target_origin("https://foo.icp0.io/app"), "https://foo.ic0.app");
        // A non-default port is part of the origin and is kept.
        assert_eq!(target_origin("https://localhost:8080"), "https://localhost:8080");
    }

    /// H2: `permissions` from the completion POST sets the read-only level, which
    /// `require_write` gates on. Unknown (POST not yet arrived) permits the write
    /// (we fall back to the IC's ingress rejection); `"queries"` refuses it.
    #[tokio::test]
    async fn permissions_set_read_only_and_gate_writes() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        assert_eq!(ids.is_read_only("sess").await, None);
        assert!(ids.require_write("sess").await.is_ok());
        ids.set_permissions("sess", "queries").await;
        assert_eq!(ids.is_read_only("sess").await, Some(true));
        assert!(ids.require_write("sess").await.is_err());
        // Case-insensitive, and "all" restores full access.
        ids.set_permissions("sess", "ALL").await;
        assert_eq!(ids.is_read_only("sess").await, Some(false));
        assert!(ids.require_write("sess").await.is_ok());
        // An UNRECOGNIZED value must NOT assume full access: it leaves the level
        // unknown (None) so the call falls through to the ingress-rejection path,
        // rather than the server wrongly reporting the session as writable.
        ids.ensure_session("sess2").await.expect("room for a session");
        ids.set_permissions("sess2", "something-new").await;
        assert_eq!(ids.is_read_only("sess2").await, None);
        assert!(ids.require_write("sess2").await.is_ok());
    }

    // The session key a pending connect's session holds, as `authorize` minted it.
    async fn session_der(ids: &Identities, session_id: &str) -> Vec<u8> {
        ids.sessions.read().await[session_id].pubkey_der.clone()
    }

    // A successful registration is recorded on the session it registered: the
    // grant's expiration and the access level, in one step.
    #[tokio::test]
    async fn record_registration_records_on_the_session_it_registered() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        let der = session_der(&ids, "sess").await;
        let future = now_ns() + 3_600_000_000_000;

        ids.record_registration("sess", &der, future, "queries").await.expect("recorded");

        assert_eq!(ids.grant_expiration_ns("sess").await, Some(future));
        assert_eq!(ids.is_read_only("sess").await, Some(true));
    }

    // A registration whose session was reaped or evicted while `mcp_register_v2`
    // ran is refused, and the session is NOT re-created: a re-created session's
    // fresh key is not the one II registered, so it could never sign anything.
    #[tokio::test]
    async fn record_registration_refuses_a_session_gone_mid_call() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        let der = session_der(&ids, "sess").await;
        ids.discard_session("sess").await; // reaped while the call ran

        let future = now_ns() + 3_600_000_000_000;
        let refused = ids.record_registration("sess", &der, future, "all").await;

        assert_eq!(refused, Err(SIGN_IN_DROPPED_MSG.to_owned()));
        assert!(ids.sessions.read().await.is_empty(), "the session is not re-created");
    }

    // Nor is a registration recorded on a session that has since been re-created
    // under the same id with another key: the key II registered is gone with the
    // old one.
    #[tokio::test]
    async fn record_registration_refuses_a_session_re_created_with_another_key() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        let registered = session_der(&ids, "sess").await;
        ids.discard_session("sess").await;
        ids.ensure_session("sess").await.expect("room for a session");
        assert_ne!(session_der(&ids, "sess").await, registered);

        let future = now_ns() + 3_600_000_000_000;
        let refused = ids.record_registration("sess", &registered, future, "all").await;

        assert_eq!(refused, Err(SIGN_IN_DROPPED_MSG.to_owned()));
        assert_eq!(ids.grant_expiration_ns("sess").await, None, "no grant on the new key");
    }

    // A redemption whose connect's session is already gone is refused up front,
    // before any network call, and does not re-create the session.
    #[tokio::test]
    async fn redeem_refuses_a_connect_whose_session_is_gone() {
        let ids = test_ids();

        let refused = ids.redeem_registration_delegation("gone", vec![], vec![]).await;

        assert_eq!(refused.map(|_| ()), Err(SIGN_IN_DROPPED_MSG.to_owned()));
        assert!(ids.sessions.read().await.is_empty(), "the session is not re-created");
    }

    // `discard_session` drops a session whatever it holds, a live grant included,
    // which the reaper and the admission bound would otherwise keep until the
    // grant expires; an unknown id is a no-op.
    #[tokio::test]
    async fn discard_session_drops_even_a_granted_session() {
        let ids = test_ids();
        seed_live(&ids, "granted").await;
        ids.ensure_session("pending").await.expect("room for a session");

        ids.discard_session("granted").await;
        ids.discard_session("pending").await;
        ids.discard_session("unknown").await;

        assert_eq!(ids.grant_expiration_ns("granted").await, None);
        assert!(ids.sessions.read().await.is_empty(), "both sessions are gone");
    }

    // A caller cut off while the discard waits for the lock (a dropped request)
    // still gets the session discarded: the removal runs in a task of its own.
    #[tokio::test]
    async fn discard_session_completes_even_when_its_caller_is_cut_off() {
        let ids = test_ids();
        seed_live(&ids, "granted").await;

        let held = ids.sessions.write().await;
        let cut_off = tokio::time::timeout(
            std::time::Duration::from_millis(10),
            ids.discard_session("granted"),
        )
        .await;
        assert!(cut_off.is_err(), "the caller is dropped mid-discard");
        drop(held);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ids.sessions.read().await.contains_key("granted") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("discarded once the lock is free");
    }

    /// The message of every event logged on this thread while the returned
    /// guard lives, for tests that pin what a path logs.
    fn capture_logs() -> (Arc<Mutex<Vec<String>>>, tracing::subscriber::DefaultGuard) {
        struct Capture(Arc<Mutex<Vec<String>>>);
        struct Message<'a>(&'a mut String);
        impl tracing::field::Visit for Message<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                if field.name() == "message" {
                    *self.0 = format!("{value:?}");
                }
            }
        }
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut message = String::new();
                event.record(&mut Message(&mut message));
                self.0.lock().unwrap().push(message);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(Capture(lines.clone()));
        (lines, guard)
    }

    // The warning for an unrecognized access level names the value as it was
    // matched (trimmed, lowercased), word for word as before `set_permissions`
    // shared its matching with `read_only_from_permissions`.
    #[tokio::test]
    async fn an_unrecognized_permission_is_logged_as_matched() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        let (lines, guard) = capture_logs();
        ids.set_permissions("sess", "  Something-New ").await;
        drop(guard);
        assert_eq!(
            *lines.lock().unwrap(),
            ["mcp_register_v2 reply had unrecognized permissions \"something-new\"; access level \
              left unknown"]
        );
    }

    // An Identities store over a dummy II instance (tests never hit the network).
    fn test_ids() -> Identities {
        let agent = Agent::builder().with_url("https://ii.test").build().expect("test agent");
        Identities::new(
            IiInstance {
                name: "test",
                ii_url: "https://ii.test".into(),
                ii_canister: Principal::anonymous(),
            },
            agent,
        )
    }

    // Seed a session with a live grant, bypassing the network connect flow.
    async fn seed_live(ids: &Identities, session_id: &str) {
        ids.ensure_session(session_id).await.expect("room for a session");
        let mut sessions = ids.sessions.write().await;
        let s = sessions.get_mut(session_id).expect("ensured session");
        s.grant_expiration_ns = Some(u64::MAX);
    }

    // Insert a cached app delegation for (domain, account_number) directly.
    async fn seed_app(
        ids: &Identities,
        session_id: &str,
        domain: &str,
        account: Option<u64>,
        exp: u64,
    ) {
        let mut sessions = ids.sessions.write().await;
        let s = sessions.get_mut(session_id).expect("session");
        s.app_delegations.insert(
            (domain.to_string(), account),
            AppDelegation {
                account_number: None,
                user_key: vec![account.unwrap_or(0) as u8],
                chain: vec![],
                expiration_ns: exp,
                app_key_seed: [account.unwrap_or(0) as u8; 32],
            },
        );
    }

    #[tokio::test]
    async fn resolve_account_defaults_to_none_without_network() {
        let ids = test_ids();
        seed_live(&ids, "sess").await;
        // No account name -> the default account, resolved with no network call.
        assert_eq!(ids.resolve_account("sess", "oisy.com", None).await.unwrap(), None);
    }

    #[tokio::test]
    async fn cached_delegations_are_keyed_by_account_number() {
        let ids = test_ids();
        seed_live(&ids, "sess").await;
        let future = now_ns() + REDERIVE_MARGIN_NS + 60 * 1_000_000_000;
        seed_app(&ids, "sess", "oisy.com", None, future).await;
        seed_app(&ids, "sess", "oisy.com", Some(7), future).await;

        // Each (domain, account) is cached independently.
        assert!(ids.cached_fresh("sess", "oisy.com", None).await.is_some());
        assert!(ids.cached_fresh("sess", "oisy.com", Some(7)).await.is_some());
        // An account we never derived is a cache miss.
        assert!(ids.cached_fresh("sess", "oisy.com", Some(9)).await.is_none());
        // A different domain is a cache miss.
        assert!(ids.cached_fresh("sess", "nns.ic0.app", None).await.is_none());
    }

    #[tokio::test]
    async fn cached_delegation_near_expiry_is_a_miss() {
        let ids = test_ids();
        seed_live(&ids, "sess").await;
        // Expiry within the re-derive margin -> treated as stale.
        seed_app(&ids, "sess", "oisy.com", None, now_ns() + 1).await;
        assert!(ids.cached_fresh("sess", "oisy.com", None).await.is_none());
    }

    #[tokio::test]
    async fn expired_grant_blocks_signing() {
        let ids = test_ids();
        ids.ensure_session("sess").await.expect("room for a session");
        ids.set_grant_expiration("sess", now_ns().saturating_sub(1)).await;
        // A past grant expiration short-circuits to the reconnect message.
        assert!(ids.session_signer("sess").await.is_err());
    }

    // The /version live-session gauge counts only sessions with a still-valid
    // grant: a future expiry counts, a past expiry does not, and a session that
    // never recorded an expiry (mid-connect / no completion POST) does not.
    #[tokio::test]
    async fn live_session_count_counts_only_valid_grants() {
        let ids = test_ids();
        assert_eq!(ids.live_session_count().await, 0);

        // Two live grants (well into the future).
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("live1", future).await;
        ids.set_grant_expiration("live2", future).await;
        // An expired grant.
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        // A session with no recorded expiry.
        ids.ensure_session("pending").await.expect("room for a session");

        assert_eq!(ids.live_session_count().await, 2);
    }

    // The reaper drops expired-grant sessions (returning how many), and leaves
    // valid grants and no-expiry sessions in place.
    #[tokio::test]
    async fn reap_expired_sessions_evicts_expired_only() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("live", future).await;
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        ids.ensure_session("pending").await.expect("room for a session");

        assert_eq!(ids.reap_expired_sessions().await, 1);
        // The expired one is gone; the live and no-expiry ones remain.
        let sessions = ids.sessions.read().await;
        assert!(sessions.contains_key("live"));
        assert!(sessions.contains_key("pending"));
        assert!(!sessions.contains_key("expired"));
        drop(sessions);
        // Idempotent: a second sweep finds nothing new to reap.
        assert_eq!(ids.reap_expired_sessions().await, 0);
        assert_eq!(ids.live_session_count().await, 1);
    }

    // ---- Bounded state (CWE-770) --------------------------------------------

    // A bare `Session` with the given age/grant, for the bound tests — no key
    // material needed, since the bounds only read the timestamps and the grant.
    fn session_at(created_ns: u64, grant_expiration_ns: Option<u64>) -> Session {
        Session {
            key_seed: [0u8; 32],
            pubkey_der: Vec::new(),
            grant_expiration_ns,
            grant_gone: false,
            created_ns,
            last_seen_ns: AtomicU64::new(created_ns),
            reg_key_seed: None,
            reg_pubkey_der: None,
            read_only: None,
            origin: None,
            app_delegations: HashMap::new(),
        }
    }

    fn app_delegation(expiration_ns: u64) -> AppDelegation {
        AppDelegation {
            account_number: None,
            user_key: Vec::new(),
            chain: Vec::new(),
            expiration_ns,
            app_key_seed: [0u8; 32],
        }
    }

    // `/oauth/authorize` is unauthenticated, so the connects in flight are
    // capped: making room evicts the OLDEST pending connect (a flood churns its
    // own entries out) and never touches a session holding a live grant.
    #[test]
    fn make_room_bounds_pending_connects_and_spares_grants() {
        let now = 1_700_000_000 * 1_000_000_000;
        let mut sessions = HashMap::new();
        sessions.insert("live".to_string(), session_at(now, Some(now + 3_600_000_000_000)));
        // `pending-i` is i milliseconds old, so `pending-{cap-1}` is the oldest.
        for i in 0..MAX_PENDING_CONNECTS as u64 {
            sessions.insert(format!("pending-{i}"), session_at(now - i * 1_000_000, None));
        }

        make_room(&mut sessions, now, MAX_SESSIONS)
            .expect("pending pressure must not refuse a connect");

        assert!(sessions.contains_key("live"), "a live grant is never evicted");
        let pending = sessions.values().filter(|s| s.grant_expiration_ns.is_none()).count();
        assert_eq!(pending, MAX_PENDING_CONNECTS - 1, "room made for exactly one more connect");
        assert!(
            !sessions.contains_key(&format!("pending-{}", MAX_PENDING_CONNECTS - 1)),
            "the oldest pending connect goes first"
        );
        assert!(sessions.contains_key("pending-0"), "recent connects in flight are kept");
    }

    // Stale entries are reclaimed before anything live is considered: an expired
    // grant and an abandoned connect free the room a new connect needs.
    #[test]
    fn make_room_reclaims_stale_entries_first() {
        let now = 1_700_000_000 * 1_000_000_000;
        let mut sessions = HashMap::new();
        sessions.insert("expired".to_string(), session_at(now, Some(now - 1)));
        sessions.insert(
            "abandoned".to_string(),
            session_at(now.saturating_sub(PENDING_CONNECT_TTL_NS + 1), None),
        );
        for i in 0..(MAX_PENDING_CONNECTS as u64 - 2) {
            sessions.insert(format!("pending-{i}"), session_at(now - i * 1_000_000, None));
        }

        let closed = make_room(&mut sessions, now, MAX_SESSIONS).expect("room is available");

        assert_eq!(
            closed,
            vec![("expired".to_string(), None)],
            "an expired grant is reported for logging"
        );
        assert!(!sessions.contains_key("expired"));
        assert!(!sessions.contains_key("abandoned"));
        // Reclaiming those two was enough, so no live-ish connect was evicted.
        assert!(sessions.contains_key("pending-0"));
        assert_eq!(sessions.len(), MAX_PENDING_CONNECTS - 2);
    }

    // The hard ceiling refuses a new connect rather than evicting an
    // authenticated user's live grant to make room.
    #[test]
    fn make_room_refuses_rather_than_evicting_live_grants() {
        let now = 1_700_000_000 * 1_000_000_000;
        let mut sessions: HashMap<String, Session> = (0..MAX_SESSIONS)
            .map(|i| (format!("live-{i}"), session_at(now, Some(now + 3_600_000_000_000))))
            .collect();

        let err = make_room(&mut sessions, now, MAX_SESSIONS)
            .expect_err("a full map must refuse the connect");
        assert!(err.contains("at capacity"), "got: {err}");
        assert_eq!(sessions.len(), MAX_SESSIONS, "no live grant was evicted to make room");
    }

    // A connect that never redeems is reaped once it is past the point of being
    // redeemable; a connect still in flight is kept (evicting it would strand the
    // registration key `X` II may already have certified).
    #[tokio::test]
    async fn reap_drops_abandoned_connects_and_keeps_fresh_ones() {
        let ids = test_ids();
        ids.ensure_session("in-flight").await.expect("room for a session");
        ids.ensure_session("abandoned").await.expect("room for a session");
        {
            let mut sessions = ids.sessions.write().await;
            sessions.get_mut("abandoned").expect("session").created_ns =
                now_ns().saturating_sub(PENDING_CONNECT_TTL_NS + 1);
        }

        assert_eq!(ids.reap_expired_sessions().await, 1);
        let sessions = ids.sessions.read().await;
        assert!(sessions.contains_key("in-flight"), "a connect in flight survives the sweep");
        assert!(!sessions.contains_key("abandoned"), "an abandoned connect is reaped");
    }

    // A single session can't grow its delegation cache without bound by asking
    // for delegations at many origins: the cache is capped, and the entry nearest
    // expiry (the one that would be re-derived soonest anyway) is evicted.
    #[tokio::test]
    async fn app_delegation_cache_is_capped_per_session() {
        let ids = test_ids();
        seed_live(&ids, "sess").await;
        let base = now_ns() + REDERIVE_MARGIN_NS + 60 * 1_000_000_000;
        for i in 0..MAX_APP_DELEGATIONS as u64 {
            // Later `i` expires later, so `app0` is always the nearest expiry.
            ids.store(
                "sess",
                &format!("app{i}.example"),
                None,
                app_delegation(base + i * 1_000_000_000),
            )
            .await
            .expect("a live session caches");
        }
        assert_eq!(
            ids.sessions.read().await.get("sess").expect("session").app_delegations.len(),
            MAX_APP_DELEGATIONS
        );

        ids.store("sess", "one-more.example", None, app_delegation(base + 9_999_000_000_000))
            .await
            .expect("a live session caches");

        {
            let sessions = ids.sessions.read().await;
            let cache = &sessions.get("sess").expect("session").app_delegations;
            assert_eq!(cache.len(), MAX_APP_DELEGATIONS, "the cache stays at its cap");
            assert!(
                !cache.contains_key(&("app0.example".to_string(), None)),
                "the entry nearest expiry is evicted"
            );
            assert!(
                cache.contains_key(&("one-more.example".to_string(), None)),
                "the new entry is cached"
            );
        }

        // Refreshing an EXISTING origin/account replaces its entry, evicting nothing.
        ids.store("sess", "app1.example", None, app_delegation(base + 9_999_000_000_000))
            .await
            .expect("a live session caches");
        assert_eq!(
            ids.sessions.read().await.get("sess").expect("session").app_delegations.len(),
            MAX_APP_DELEGATIONS
        );
    }

    // The live gauge tracks the grant lifecycle, NOT request activity: a session
    // that goes quiet keeps counting for as long as its grant is valid (an
    // ongoing MCP session is often idle between tool calls), and it leaves the
    // gauge exactly when its grant expires — before the reaper has swept it out.
    // Deterministic (no wall-clock sleep): the already-past grant stands in for
    // "after expiry", so the test can't flake under load or a clock shift.
    #[tokio::test]
    async fn live_session_count_keeps_idle_sessions_until_grant_expiry() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("idle", future).await;
        // Backdate "idle" far past the activity window — it has not made a request
        // in ages. This is the regression guard: live_session_count must STILL
        // count it (the old activity-windowed gauge would have dropped it here).
        {
            let stale = now_ns().saturating_sub(ACTIVE_SESSION_WINDOW_NS + 3_600_000_000_000);
            let sessions = ids.sessions.read().await;
            sessions.get("idle").unwrap().last_seen_ns.store(stale, Ordering::Relaxed);
        }
        // Live keys only on the grant, so the long-idle session counts; active
        // keys on the window, so it does not — the whole point of the split.
        assert_eq!(ids.live_session_count().await, 1);
        assert_eq!(ids.active_session_count().await, 0);

        // A grant in the past has already left the gauge (dropped at its expiry
        // instant), even though it stays in the map until the reaper sweeps it.
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        assert_eq!(ids.live_session_count().await, 1);
        assert!(ids.sessions.read().await.contains_key("expired"));
        assert_eq!(ids.reap_expired_sessions().await, 1);
        assert_eq!(ids.live_session_count().await, 1);
    }

    // II holds one grant per identity: a newer connection replaces this one, and
    // revoking at id.ai deletes it, both without telling the server. The first
    // signed call to answer `Unauthorized` is how it learns, and from then on
    // the session is closed: off both gauges, refusing to sign without asking II
    // again, its cached per-app delegations dropped. Before this, such a
    // session kept counting as live until its recorded expiry, up to 30 days.
    #[tokio::test]
    async fn unauthorized_from_ii_ends_the_session() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("replaced", future).await;
        ids.set_grant_expiration("other", future).await;
        let fresh = now_ns() + REDERIVE_MARGIN_NS + 60_000_000_000;
        seed_app(&ids, "replaced", "https://app.example", None, fresh).await;
        assert_eq!((ids.live_session_count().await, ids.active_session_count().await), (2, 2));

        let unauthorized =
            Err::<(), _>(AccountDelegationError::Unauthorized(Principal::anonymous()));
        let err = ids.ii_reply("replaced", unauthorized).await.expect_err("II said no");
        assert_eq!(err, RECONNECT_MSG);

        assert_eq!((ids.live_session_count().await, ids.active_session_count().await), (1, 1));
        // Signing refuses at once, without asking II again.
        let err = ids.session_signer("replaced").await.err();
        assert_eq!(err.as_deref(), Some(RECONNECT_MSG));
        assert!(ids.cached_fresh("replaced", "https://app.example", None).await.is_none());
        // The other session is untouched.
        assert!(ids.session_signer("other").await.is_ok());

        // The entry stays until its recorded expiry, when the client's access
        // token lapses too: dropped earlier, the next request on that token
        // would re-create the session with a fresh, unregistered key.
        assert_eq!(ids.reap_expired_sessions().await, 0);
        assert!(ids.sessions.read().await.contains_key("replaced"));

        // Every other answer leaves the session as it was: a transient
        // NoSuchDelegation, an internal error, and of course a success.
        for e in [
            AccountDelegationError::NoSuchDelegation,
            AccountDelegationError::InternalCanisterError("boom".into()),
        ] {
            ids.ii_reply::<()>("other", Err(e)).await.expect_err("an error all the same");
        }
        assert_eq!(ids.ii_reply("other", Ok(7)).await, Ok(7));
        assert_eq!(ids.live_session_count().await, 1);
        assert!(ids.session_signer("other").await.is_ok());

        // A re-registration of the same key (a redeem retry inside the
        // delegation's lifetime) means II holds the grant again: live once more.
        ids.set_grant_expiration("replaced", future).await;
        assert_eq!(ids.live_session_count().await, 2);
        assert!(ids.session_signer("replaced").await.is_ok());
    }

    // II also refuses a named account that no longer exists with `Unauthorized`
    // (a stale number, e.g. one a long deploy pinned before the user removed
    // the account). That says nothing about the grant, so only a refused
    // prepare for the default account — which II always resolves — closes the
    // session; a named account's refusal is reported and the session kept.
    #[tokio::test]
    async fn only_a_default_account_refusal_ends_the_session() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("sess", future).await;
        let unauthorized = || {
            Err::<PreparedDelegation, _>(AccountDelegationError::Unauthorized(
                Principal::anonymous(),
            ))
        };

        let err = ids.prepare_reply("sess", Some(3), unauthorized()).await.err();
        assert_eq!(err.as_deref(), Some(RECONNECT_MSG), "reported as before");
        assert_eq!(ids.live_session_count().await, 1, "but the session stays open");
        assert!(ids.session_signer("sess").await.is_ok());

        let err = ids.prepare_reply("sess", None, unauthorized()).await.err();
        assert_eq!(err.as_deref(), Some(RECONNECT_MSG));
        assert_eq!(ids.live_session_count().await, 0, "the default account's ends it");
    }

    // A derivation holds no lock across its II round trips, so one that began
    // before II reported the grant gone can finish after `end_grant` emptied
    // the cache. Its late result must be neither cached nor handed to the
    // caller — the tool gets the reconnect message, not a signer for a grant
    // II has ended — and a closed session must not serve a cached delegation
    // in any case.
    #[tokio::test]
    async fn a_closed_session_neither_accepts_nor_serves_a_delegation() {
        // A delegation that builds into a signer: an empty chain from the
        // per-app key to itself, so the check is not hidden behind a build error.
        let derived = |exp| {
            let (app_key_seed, user_key) = fresh_ed25519();
            AppDelegation {
                account_number: None,
                user_key,
                chain: vec![],
                expiration_ns: exp,
                app_key_seed,
            }
        };
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        let fresh = now_ns() + REDERIVE_MARGIN_NS + 60_000_000_000;
        let app = "https://app.example";
        ids.set_grant_expiration("sess", future).await;
        ids.set_grant_expiration("live", future).await;
        let unauthorized =
            Err::<(), _>(AccountDelegationError::Unauthorized(Principal::anonymous()));
        ids.ii_reply("sess", unauthorized).await.expect_err("II said no");

        // The in-flight derivation lands now: refused, and nothing cached.
        let late = ids.accept_derived("sess", app, None, derived(fresh)).await;
        assert_eq!(late.err().as_deref(), Some(RECONNECT_MSG));
        assert!(ids.sessions.read().await["sess"].app_delegations.is_empty(), "not cached");
        assert!(ids.cached_fresh("sess", app, None).await.is_none());

        // Even a fresh entry already in the cache is not served.
        seed_app(&ids, "sess", app, None, fresh).await;
        assert!(ids.cached_fresh("sess", app, None).await.is_none());

        // A live session accepts, caches and serves as before.
        let (_, resolved) =
            ids.accept_derived("live", app, None, derived(fresh)).await.expect("accepted");
        assert_eq!(resolved, None);
        assert!(ids.cached_fresh("live", app, None).await.is_some());
    }

    // Stand in for II's `mcp_filter_live_sessions`: `answer` decides each
    // reply from the call's principals and mode, and every call is recorded
    // (its principals sorted, and its mode) so a test can check what was asked.
    type FilterCalls = Arc<Mutex<Vec<(Vec<Principal>, IiCallMode)>>>;
    type FilterReply = std::future::Ready<Result<Vec<Principal>, String>>;

    fn recorded_filter<A>(
        mut answer: A,
    ) -> (impl FnMut(Vec<Principal>, IiCallMode) -> FilterReply, FilterCalls)
    where
        A: FnMut(&[Principal], IiCallMode) -> Result<Vec<Principal>, String>,
    {
        let calls: FilterCalls = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&calls);
        let filter = move |principals: Vec<Principal>, call_mode: IiCallMode| {
            let reply = answer(&principals, call_mode);
            let mut sorted_principals = principals;
            sorted_principals.sort();
            log.lock().expect("call log").push((sorted_principals, call_mode));
            std::future::ready(reply)
        };
        (filter, calls)
    }

    async fn principal_of(ids: &Identities, session_id: &str) -> Principal {
        let text = ids.session_principal(session_id).await.expect("session exists");
        Principal::from_text(text).expect("a principal")
    }

    // The sweep asks II about every session holding a live grant (not an
    // expired one, not a connect in progress), then asks again in an update
    // call about the ones the query left out, and closes only those the update
    // call leaves out too. A query answered by a lagging or faulty replica can
    // therefore never close a session II still holds.
    #[tokio::test]
    async fn sweep_closes_only_the_sessions_ii_confirms_ended() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        for session_id in ["replaced", "lagging", "live"] {
            ids.set_grant_expiration(session_id, future).await;
        }
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        ids.ensure_session("pending").await.expect("room for a session");
        let replaced = principal_of(&ids, "replaced").await;
        let lagging = principal_of(&ids, "lagging").await;
        let live = principal_of(&ids, "live").await;

        // The query wrongly leaves out "lagging"; the update call has it.
        let (filter, calls) = recorded_filter(|_, call_mode| match call_mode {
            IiCallMode::Query => Ok(vec![live]),
            IiCallMode::Update => Ok(vec![lagging]),
        });
        assert_eq!(ids.sweep_ended_sessions_with(filter).await, Ok(1));

        let mut asked = vec![replaced, lagging, live];
        asked.sort();
        let mut confirmed = vec![replaced, lagging];
        confirmed.sort();
        assert_eq!(
            *calls.lock().expect("call log"),
            vec![(asked, IiCallMode::Query), (confirmed, IiCallMode::Update)]
        );
        assert_eq!(ids.live_session_count().await, 2);
        assert_eq!(ids.session_signer("replaced").await.err().as_deref(), Some(RECONNECT_MSG));
        assert!(ids.session_signer("lagging").await.is_ok());
        assert!(ids.session_signer("live").await.is_ok());
    }

    // A connect whose redemption was cut off after II registered its key may
    // retry, registering the same key again. If that lands after II's answers
    // but before the sweep acts on them, the session holds a new grant those
    // answers say nothing about: the sweep leaves it open, and still closes a
    // session whose grant is the one it asked about.
    #[tokio::test]
    async fn sweep_leaves_a_grant_registered_after_ii_answered() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("retried", future).await;
        ids.set_grant_expiration("ended", future).await;
        let redeeming = ids.clone();
        // II holds neither grant when it answers; the retried redemption of
        // "retried" lands right after its update-call answer.
        let filter = move |_: Vec<Principal>, call_mode: IiCallMode| {
            let redeeming = redeeming.clone();
            async move {
                if call_mode == IiCallMode::Update {
                    redeeming.set_grant_expiration("retried", future + 1).await;
                }
                Ok::<Vec<Principal>, String>(vec![])
            }
        };

        assert_eq!(ids.sweep_ended_sessions_with(filter).await, Ok(1));
        assert!(ids.session_signer("retried").await.is_ok(), "its new grant stays open");
        assert_eq!(ids.session_signer("ended").await.err().as_deref(), Some(RECONNECT_MSG));
        assert_eq!(ids.live_session_count().await, 1);
    }

    // A failed call - II unreachable, or an II that does not serve the method
    // yet - closes nothing, whichever of the two calls fails; the next sweep
    // tries again.
    #[tokio::test]
    async fn sweep_closes_nothing_when_ii_cannot_answer() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("a", future).await;
        ids.set_grant_expiration("b", future).await;

        let (filter, _) = recorded_filter(|_, _| Err("no such method".to_string()));
        assert_eq!(ids.sweep_ended_sessions_with(filter).await, Err("no such method".to_string()));
        assert_eq!(ids.live_session_count().await, 2);

        let (filter, calls) = recorded_filter(|_, call_mode| match call_mode {
            IiCallMode::Query => Ok(vec![]),
            IiCallMode::Update => Err("connection reset".to_string()),
        });
        assert_eq!(
            ids.sweep_ended_sessions_with(filter).await,
            Err("connection reset".to_string())
        );
        assert_eq!(calls.lock().expect("call log").len(), 2, "the update call was the one to fail");
        assert_eq!(ids.live_session_count().await, 2);
    }

    // A call II never answers - a silent connection through an HTTP client
    // with no timeout of its own - fails the round after the call deadline,
    // closing nothing, rather than leaving the sweep (and every later round)
    // parked on it. Paused time: the deadline passes without being waited out.
    #[tokio::test(start_paused = true)]
    async fn sweep_gives_up_on_a_call_ii_never_answers() {
        let ids = test_ids();
        ids.set_grant_expiration("sess", now_ns() + 3_600_000_000_000).await;
        let never_answers = |_: Vec<Principal>, _: IiCallMode| {
            std::future::pending::<Result<Vec<Principal>, String>>()
        };

        let swept = tokio::time::timeout(
            Duration::from_secs(60 * 60),
            ids.sweep_ended_sessions_with(never_answers),
        )
        .await
        .expect("the sweep gives up long before an hour");
        assert_eq!(swept, Err("mcp_filter_live_sessions did not answer within 120 s".to_string()));
        assert_eq!(ids.live_session_count().await, 1);
    }

    // II looks up at most 1000 principals per call, so 1001 live sessions are
    // asked about in two calls of 1000 and 1.
    #[tokio::test]
    async fn sweep_asks_ii_in_batches_of_1000() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        for index in 0..1001 {
            ids.set_grant_expiration(&format!("session {index}"), future).await;
        }

        let (filter, calls) = recorded_filter(|principals, _| Ok(principals.to_vec()));
        assert_eq!(ids.sweep_ended_sessions_with(filter).await, Ok(0));

        let batch_sizes: Vec<usize> = calls
            .lock()
            .expect("call log")
            .iter()
            .map(|(principals, _)| principals.len())
            .collect();
        assert_eq!(batch_sizes, vec![1000, 1]);
        assert_eq!(ids.live_session_count().await, 1001);
    }

    // Lock the `mcp_filter_live_sessions` wire shapes to II's candid: the
    // argument's field name, and a reply carrying each live session's
    // `expiration` (skipped here) or the `TooManySessions` refusal. A drift
    // would fail every sweep, closing nothing, until noticed.
    #[test]
    fn filter_live_sessions_wire_shapes_match_ii() {
        use candid::types::value::IDLArgs;

        let literal = |text: &str| {
            candid_parser::parse_idl_args(text).expect("parse literal").to_bytes().expect("encode")
        };
        let principal = Principal::from_text("aaaaa-aa").expect("principal");

        let request = Encode!(&FilterLiveSessionsRequest { session_principals: vec![principal] })
            .expect("encode request");
        let expected = literal(r#"(record { session_principals = vec { principal "aaaaa-aa" } })"#);
        assert_eq!(
            IDLArgs::from_bytes(&request).expect("decode request").to_string(),
            IDLArgs::from_bytes(&expected).expect("decode literal").to_string()
        );

        let live = literal(
            r#"(variant { Ok = record { live_sessions = vec { record {
                session_principal = principal "aaaaa-aa"; expiration = 5 : nat64 } } } })"#,
        );
        match Decode!(&live, FilterLiveSessionsReply).expect("decode live reply") {
            Ok(response) => {
                let principals: Vec<Principal> =
                    response.live_sessions.into_iter().map(|s| s.session_principal).collect();
                assert_eq!(principals, vec![principal]);
            }
            Err(FilterLiveSessionsError::TooManySessions { limit }) => {
                panic!("expected the live sessions, got TooManySessions {{ limit: {limit} }}")
            }
        }

        let refused = literal(
            "(variant { Err = variant { TooManySessions = record { limit = 1000 : nat64 } } })",
        );
        match Decode!(&refused, FilterLiveSessionsReply).expect("decode refusal") {
            Err(FilterLiveSessionsError::TooManySessions { limit }) => assert_eq!(limit, 1000),
            Ok(_) => panic!("expected TooManySessions, got Ok"),
        }
    }

    // With no session holding a live grant there is nothing to ask II about.
    #[tokio::test]
    async fn sweep_asks_ii_nothing_without_a_live_session() {
        let ids = test_ids();
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        ids.ensure_session("pending").await.expect("room for a session");

        let (filter, calls) = recorded_filter(|_, _| Err("must not be called".to_string()));
        assert_eq!(ids.sweep_ended_sessions_with(filter).await, Ok(0));
        assert!(calls.lock().expect("call log").is_empty());
    }

    // "session opened" and "session closed" pair one to one, and a session
    // ended early logs its close when it ends. So once its recorded expiry
    // passes, the sweep drops it WITHOUT listing it as closed (no second line),
    // while an ordinary expired grant is listed as always. A grant that expired
    // before the `Unauthorized` arrived is not "ended" at all: it was no longer
    // live, so its close is left to the sweep.
    #[tokio::test]
    async fn a_session_ended_early_is_swept_without_a_second_close() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        let past = now_ns().saturating_sub(1);
        let unauthorized =
            || Err::<(), _>(AccountDelegationError::Unauthorized(Principal::anonymous()));
        ids.set_grant_expiration("ended", future).await;
        ids.ii_reply("ended", unauthorized()).await.expect_err("II said no");
        ids.set_grant_expiration("expired", past).await;
        ids.set_grant_expiration("expired-then-refused", past).await;
        ids.ii_reply("expired-then-refused", unauthorized()).await.expect_err("II said no");

        let mut sessions = ids.sessions.write().await;
        // Fast-forward "ended" past its recorded expiry.
        sessions.get_mut("ended").expect("kept until expiry").grant_expiration_ns = Some(past);
        let (closed, abandoned) = prune_stale(&mut sessions, now_ns());
        let mut closed: Vec<String> = closed.into_iter().map(|(sid, _)| sid).collect();
        closed.sort();
        assert_eq!(closed, ["expired", "expired-then-refused"]);
        assert!(abandoned.is_empty());
        assert!(sessions.is_empty(), "all three are dropped");
        drop(sessions);

        // The reaper's count is of the sessions it removed, the silent one too.
        ids.set_grant_expiration("ended-too", future).await;
        ids.ii_reply("ended-too", unauthorized()).await.expect_err("II said no");
        ids.sessions.write().await.get_mut("ended-too").expect("kept").grant_expiration_ns =
            Some(past);
        assert_eq!(ids.reap_expired_sessions().await, 1);
        assert!(ids.sessions.read().await.is_empty());
    }

    // The active gauge is a SUBSET of the live gauge: it counts sessions with a
    // valid grant that were also seen requesting within the activity window. A
    // session gone quiet past the window drops off `active` but stays on `live`
    // (its grant is untouched); a fresh request (touch) brings it back. An
    // expired grant counts on neither, even with recent activity (grant gate).
    #[tokio::test]
    async fn active_session_count_tracks_the_activity_window() {
        let ids = test_ids();
        let future = now_ns() + 3_600_000_000_000;
        ids.set_grant_expiration("active", future).await;
        ids.set_grant_expiration("quiet", future).await;
        // Both just connected (set_grant_expiration stamps last_seen), so both are
        // active and live.
        assert_eq!(ids.active_session_count().await, 2);
        assert_eq!(ids.live_session_count().await, 2);

        // Backdate "quiet" past the activity window, leaving its grant untouched.
        {
            let stale = now_ns().saturating_sub(ACTIVE_SESSION_WINDOW_NS + 1_000_000_000);
            let sessions = ids.sessions.read().await;
            sessions.get("quiet").unwrap().last_seen_ns.store(stale, Ordering::Relaxed);
        }
        // Dropped from active, still on live (active ⊆ live).
        assert_eq!(ids.active_session_count().await, 1);
        assert_eq!(ids.live_session_count().await, 2);
        // session_gauges reports the same pair from one snapshot (what /version uses).
        let g = ids.session_gauges().await;
        assert_eq!((g.live, g.active), (2, 1));

        // A fresh authenticated request brings it back onto the active gauge.
        ids.touch_session("quiet").await;
        assert_eq!(ids.active_session_count().await, 2);

        // A recently-active session whose grant has expired counts on neither
        // gauge: the grant gate excludes it despite the fresh last_seen.
        ids.set_grant_expiration("expired", now_ns().saturating_sub(1)).await;
        ids.touch_session("expired").await;
        assert_eq!(ids.active_session_count().await, 2);
        assert_eq!(ids.live_session_count().await, 2);
    }

    // Lock in the mcp_get_accounts Candid contract: a `vec AccountInfo` (with the
    // full record incl. `origin` and `last_used`) decodes into our subset
    // `IiAccountInfo` (origin and last_used skipped — the timestamp is dropped at
    // the decode boundary by design), and the Ok/Err variant maps to a Rust
    // Result over the error type.
    #[test]
    fn mcp_get_accounts_reply_decodes_account_records() {
        #[derive(CandidType)]
        struct WireAccount {
            account_number: Option<u64>,
            origin: String,
            last_used: Option<u64>,
            name: Option<String>,
        }
        let wire: std::result::Result<Vec<WireAccount>, AccountDelegationError> = Ok(vec![
            WireAccount {
                account_number: None,
                origin: "https://oisy.com".into(),
                last_used: None,
                name: None,
            },
            WireAccount {
                account_number: Some(7),
                origin: "https://oisy.com".into(),
                last_used: Some(123),
                name: Some("savings".into()),
            },
        ]);
        let bytes = Encode!(&wire).expect("encode");
        let decoded = Decode!(&bytes, McpGetAccountsReply).expect("decode").expect("Ok arm");
        assert_eq!(decoded.len(), 2);
        // Default account (the anchor's current default): no number, no name.
        assert_eq!(decoded[0].account_number, None);
        assert_eq!(decoded[0].name, None);
        // Named account: number and name recovered (origin and last_used ignored —
        // `IiAccountInfo` deliberately declares neither, so the wire's timestamp
        // never leaves the decoder).
        assert_eq!(decoded[1].account_number, Some(7));
        assert_eq!(decoded[1].name.as_deref(), Some("savings"));
    }

    // II's `SignedDelegation` / `Delegation` Candid contract, mirrored so tests can
    // encode a reply exactly as II sends it and drive the real `Decode!` ->
    // `into_agent` path over it. II's `Delegation.permissions` is **`opt text`**
    // ("queries" / "all"), NOT the `variant { queries; all }` named type that also
    // appears in the `.did` — see `IiDelegation`. (An earlier version of this
    // mirror used a variant, which encoded the wrong wire shape and hid the
    // read-only decode bug.)
    #[derive(CandidType)]
    struct WireDelegation {
        pubkey: Vec<u8>,
        expiration: u64,
        targets: Option<Vec<Principal>>,
        permissions: Option<String>,
    }
    #[derive(CandidType)]
    struct WireSignedDelegation {
        delegation: WireDelegation,
        signature: Vec<u8>,
    }

    // A pre-0.48 II reply whose `Delegation` record has NO `permissions` field at
    // all — the older wire type, distinct from an `opt`-null field. Used to prove
    // Candid decodes the absent optional as `None`, so old replies keep working.
    #[derive(CandidType)]
    struct WireLegacyDelegation {
        pubkey: Vec<u8>,
        expiration: u64,
        targets: Option<Vec<Principal>>,
    }
    #[derive(CandidType)]
    struct WireLegacySignedDelegation {
        delegation: WireLegacyDelegation,
        signature: Vec<u8>,
    }

    // Lock in the mcp_get_delegation permission contract: II's `Delegation`
    // carries `permissions: opt text` ("queries"/"all"), and it must round-trip
    // through `into_agent` onto the `ic-agent` delegation so the reconstructed
    // hash matches what II signed. An absent permission stays `None`.
    #[test]
    fn signed_delegation_forwards_ii_permissions() {
        let app_key = vec![1u8, 2, 3, 4];
        // Decode a `queries`-scoped delegation and confirm it maps to Queries.
        let make = |permissions| WireSignedDelegation {
            delegation: WireDelegation {
                pubkey: app_key.clone(),
                expiration: 42,
                targets: None,
                permissions,
            },
            signature: vec![9, 9, 9],
        };

        let bytes = Encode!(&make(Some("queries".to_string()))).expect("encode");
        let agent = Decode!(&bytes, IiSignedDelegation)
            .expect("decode")
            .into_agent(&app_key)
            .expect("into_agent");
        assert_eq!(agent.delegation.permissions, Some(DelegationPermissions::Queries));

        let bytes = Encode!(&make(Some("all".to_string()))).expect("encode");
        let agent = Decode!(&bytes, IiSignedDelegation)
            .expect("decode")
            .into_agent(&app_key)
            .expect("into_agent");
        assert_eq!(agent.delegation.permissions, Some(DelegationPermissions::All));

        // An unrestricted (present-but-null) permission decodes and forwards as
        // None, hashing identically to a pre-0.48 delegation.
        let bytes = Encode!(&make(None)).expect("encode");
        let agent = Decode!(&bytes, IiSignedDelegation)
            .expect("decode")
            .into_agent(&app_key)
            .expect("into_agent");
        assert_eq!(agent.delegation.permissions, None);

        // Backward compatibility: a pre-0.48 reply omits the `permissions` field
        // from the record entirely (not `opt`-null as above). Candid's subtyping
        // decodes the absent optional as None, so old II replies keep working.
        let legacy = WireLegacySignedDelegation {
            delegation: WireLegacyDelegation {
                pubkey: app_key.clone(),
                expiration: 42,
                targets: None,
            },
            signature: vec![9, 9, 9],
        };
        let bytes = Encode!(&legacy).expect("encode legacy reply");
        let agent = Decode!(&bytes, IiSignedDelegation)
            .expect("decode legacy reply")
            .into_agent(&app_key)
            .expect("into_agent");
        assert_eq!(agent.delegation.permissions, None);
    }

    // Regression guard for the read-only outage: II sends `permissions` as
    // `opt text`, so decoding it into an `opt variant { queries; all }` (which we
    // mistakenly did) hits Candid's `opt`-mismatch rule and SILENTLY drops it to
    // `None`. That omitted it from the presented delegation, so II's canister
    // signature (which covers `permissions`) no longer verified and every
    // read-only session failed with "sig not found in the signature tree". Prove
    // both halves: the variant decode loses II's text, and our `text` decode keeps
    // it — so nobody reintroduces the variant type.
    #[test]
    fn ii_opt_text_permissions_is_dropped_by_variant_decode_but_kept_by_text() {
        // A binding that (wrongly) models II's `opt text` field as an `opt variant`.
        #[derive(CandidType, Deserialize)]
        enum VariantPermissions {
            #[serde(rename = "queries")]
            Queries,
            #[serde(rename = "all")]
            All,
        }
        #[derive(CandidType, Deserialize)]
        struct VariantDelegation {
            pubkey: Vec<u8>,
            expiration: u64,
            targets: Option<Vec<Principal>>,
            permissions: Option<VariantPermissions>,
        }
        #[derive(CandidType, Deserialize)]
        struct VariantSigned {
            delegation: VariantDelegation,
            signature: Vec<u8>,
        }

        let app_key = vec![1u8, 2, 3, 4];
        // Encode II's ACTUAL wire shape: `permissions` as `opt text = "queries"`.
        let bytes = Encode!(&WireSignedDelegation {
            delegation: WireDelegation {
                pubkey: app_key.clone(),
                expiration: 42,
                targets: None,
                permissions: Some("queries".to_string()),
            },
            signature: vec![9, 9, 9],
        })
        .expect("encode II opt-text reply");

        // Decoded as an `opt variant`, the text is silently dropped → None (the bug).
        let dropped = Decode!(&bytes, VariantSigned).expect("decode as variant");
        assert!(
            dropped.delegation.permissions.is_none(),
            "opt text must NOT survive an opt-variant decode — it silently drops to None"
        );

        // Decoded as `opt text` (our fix) and mapped, it is preserved end to end.
        let kept = Decode!(&bytes, IiSignedDelegation)
            .expect("decode as text")
            .into_agent(&app_key)
            .expect("into_agent");
        assert_eq!(kept.delegation.permissions, Some(DelegationPermissions::Queries));
    }

    // A present-but-unrecognized permission must FAIL FAST rather than silently
    // drop to None — otherwise a future II permission string would produce a
    // delegation whose signature can't verify, resurfacing the same opaque
    // "sig not found" replica error the text decode was meant to end.
    #[test]
    fn unknown_permission_fails_fast_rather_than_silently_dropping() {
        let app_key = vec![1u8, 2, 3, 4];
        let bytes = Encode!(&WireSignedDelegation {
            delegation: WireDelegation {
                pubkey: app_key.clone(),
                expiration: 42,
                targets: None,
                permissions: Some("write-only".to_string()), // not "queries"/"all"
            },
            signature: vec![9, 9, 9],
        })
        .expect("encode");
        let err = Decode!(&bytes, IiSignedDelegation)
            .expect("decode")
            .into_agent(&app_key)
            .expect_err("an unrecognized permission must error, not silently drop");
        assert!(err.contains("unrecognized permission"), "got: {err}");
    }

    // ---- mcp_get_delegation retry (replica lag) -----------------------------

    // `mcp_get_delegation`'s reply as II encodes it, over the wire mirror above.
    type WireGetReply = std::result::Result<WireSignedDelegation, AccountDelegationError>;

    // When (in tokio's clock) each scripted attempt was made.
    type Attempts = Arc<Mutex<Vec<Instant>>>;

    // Stand in for the network: a `query` closure for `get_delegation_with_retry`
    // that answers from a script of raw `mcp_get_delegation` replies, one per
    // attempt, and records when each attempt was made. The closure is the only
    // thing the loop calls, so the record is exactly the request sequence II
    // would have seen.
    fn scripted_get(
        replies: Vec<Result<Vec<u8>, String>>,
    ) -> (impl FnMut() -> std::future::Ready<Result<Vec<u8>, String>>, Attempts) {
        let attempts: Attempts = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&attempts);
        let mut replies = VecDeque::from(replies);
        let query = move || {
            log.lock().expect("attempt log").push(Instant::now());
            std::future::ready(replies.pop_front().expect("more attempts than scripted replies"))
        };
        (query, attempts)
    }

    fn no_such_delegation() -> Vec<u8> {
        Encode!(&WireGetReply::Err(AccountDelegationError::NoSuchDelegation)).expect("encode")
    }

    fn delegation_reply(app_key: &[u8]) -> Vec<u8> {
        Encode!(&WireGetReply::Ok(WireSignedDelegation {
            delegation: WireDelegation {
                pubkey: app_key.to_vec(),
                expiration: 42,
                targets: None,
                permissions: None,
            },
            signature: vec![9, 9, 9],
        }))
        .expect("encode")
    }

    // A replica that has not caught up with the `prepare` update answers
    // NoSuchDelegation for a delegation the subnet has already certified. The
    // loop re-sends the SAME request after each scheduled wait and hands back
    // the delegation as soon as a reply carries it, so the tool caller never
    // sees the transient. Paused tokio time: the waits are the real `sleep`s,
    // read off the clock rather than endured.
    #[tokio::test(start_paused = true)]
    async fn get_delegation_retries_until_a_lagging_replica_catches_up() {
        let app_key = vec![1u8, 2, 3, 4];
        let (query, attempts) = scripted_get(vec![
            Ok(no_such_delegation()),
            Ok(no_such_delegation()),
            Ok(delegation_reply(&app_key)),
        ]);
        let start = Instant::now();
        let signed = get_delegation_with_retry("sess", query)
            .await
            .expect("the third reply carries the delegation");
        assert_eq!(signed.delegation.pubkey, app_key);

        let attempts = attempts.lock().expect("attempt log");
        assert_eq!(attempts.len(), 3, "stops at the first reply that carries it");
        // No wait before the first attempt, then the scheduled waits, in order.
        assert_eq!(attempts[0], start);
        assert!(attempts[1] - attempts[0] >= GET_DELEGATION_BACKOFF[0]);
        assert!(attempts[2] - attempts[1] >= GET_DELEGATION_BACKOFF[1]);
    }

    // When the delegation never shows up, the loop stops after the whole
    // schedule — one try plus one per wait — and the error says what actually
    // happened: a delegation the answering replica could not see yet, already
    // retried by the server. (The earlier text blamed un-threaded parameters,
    // which the code had long since threaded.)
    #[tokio::test(start_paused = true)]
    async fn get_delegation_gives_up_after_the_schedule_with_an_accurate_message() {
        let tries = GET_DELEGATION_BACKOFF.len() + 1;
        let (query, attempts) = scripted_get(vec![Ok(no_such_delegation()); tries]);
        let start = Instant::now();
        let err = get_delegation_with_retry("sess", query)
            .await
            .expect_err("a delegation that never appears is an error");
        assert_eq!(
            attempts.lock().expect("attempt log").len(),
            tries,
            "one try per slot, then stop"
        );
        let waited: Duration = GET_DELEGATION_BACKOFF.iter().sum();
        assert!(start.elapsed() >= waited, "every scheduled wait was taken");
        assert!(err.contains("not yet caught up"), "got: {err}");
        assert!(err.contains("already retried"), "got: {err}");
        assert!(!err.contains("threaded"), "the stale diagnosis must be gone: {err}");
    }

    // Only NoSuchDelegation is retried. `Unauthorized` means the grant is gone:
    // one attempt, no wait, the reconnect message. A transport failure and an
    // InternalCanisterError end the loop just as promptly — even with a good
    // reply scripted behind them, which is never requested.
    #[tokio::test(start_paused = true)]
    async fn get_delegation_does_not_retry_anything_but_no_such_delegation() {
        let unauthorized = Encode!(&WireGetReply::Err(AccountDelegationError::Unauthorized(
            Principal::anonymous()
        )))
        .expect("encode");
        let (query, attempts) = scripted_get(vec![Ok(unauthorized), Ok(delegation_reply(&[1]))]);
        let start = Instant::now();
        let err = get_delegation_with_retry("sess", query).await.expect_err("grant gone => error");
        assert_eq!(err, RECONNECT_MSG);
        assert_eq!(attempts.lock().expect("attempt log").len(), 1, "no retry after Unauthorized");
        assert_eq!(start.elapsed(), Duration::ZERO, "and no wait either");

        let (query, attempts) = scripted_get(vec![
            Err("mcp_get_delegation failed: connection reset".into()),
            Ok(delegation_reply(&[1])),
        ]);
        let err = get_delegation_with_retry("sess", query).await.expect_err("transport => error");
        assert!(err.contains("connection reset"), "got: {err}");
        assert_eq!(
            attempts.lock().expect("attempt log").len(),
            1,
            "no retry after a transport failure"
        );

        let internal = Encode!(&WireGetReply::Err(AccountDelegationError::InternalCanisterError(
            "boom".into()
        )))
        .expect("encode");
        let (query, attempts) = scripted_get(vec![Ok(internal), Ok(delegation_reply(&[1]))]);
        let err = get_delegation_with_retry("sess", query).await.expect_err("internal => error");
        assert!(err.contains("boom"), "got: {err}");
        assert_eq!(
            attempts.lock().expect("attempt log").len(),
            1,
            "no retry after an internal error"
        );
        assert_eq!(start.elapsed(), Duration::ZERO, "none of these waited");
    }

    // End-to-end: a read-only (`queries`) delegation from II must survive our full
    // decode -> DelegatedIdentity path and scope EVERY request the resulting
    // identity signs, so the replica allows reads but refuses update calls. This
    // drives the real path — `IiSignedDelegation::into_agent` -> `build_identity`
    // -> `Identity::sign` — with a genuinely anchor-signed chain, no network: the
    // replica enforces the scope because it is bound into the delegation signature
    // (proven by the tamper check at the end).
    #[test]
    fn read_only_delegation_scopes_signed_requests_end_to_end() {
        use ic_agent::agent::EnvelopeContent;

        // The anchor (II user) key that signs the delegation, and the per-app key
        // it is issued to (what the server ultimately signs canister calls as).
        let (user_seed, user_der) = fresh_ed25519();
        let (app_seed, app_der) = fresh_ed25519();
        let anchor = BasicIdentity::from_raw_key(&user_seed);
        let expiration = now_ns() + 3_600_000_000_000;

        // The exact `queries`-scoped delegation II would sign, signed as the
        // anchor. `signable()` covers `permissions`, so this signature is valid
        // ONLY for the read-only delegation.
        let delegation = Delegation {
            pubkey: app_der.clone(),
            expiration,
            targets: None,
            permissions: Some(DelegationPermissions::Queries),
        };
        let signature = anchor
            .sign_delegation(&delegation)
            .expect("anchor signs delegation")
            .signature
            .expect("ed25519 signature present");

        // Feed it back through the real II-reply -> decode -> into_agent path.
        let wire = WireSignedDelegation {
            delegation: WireDelegation {
                pubkey: app_der.clone(),
                expiration,
                targets: None,
                permissions: Some("queries".to_string()),
            },
            signature,
        };
        let bytes = Encode!(&wire).expect("encode II reply");
        let signed = Decode!(&bytes, IiSignedDelegation)
            .expect("decode")
            .into_agent(&app_der)
            .expect("into_agent");
        assert_eq!(
            signed.delegation.permissions,
            Some(DelegationPermissions::Queries),
            "read-only scope survives decoding"
        );

        // Build the delegated identity exactly as the server does; the chain
        // validates because the anchor's signature covers this read-only delegation.
        let app = AppDelegation {
            account_number: None,
            user_key: user_der.clone(),
            chain: vec![signed.clone()],
            expiration_ns: expiration,
            app_key_seed: app_seed,
        };
        let identity = build_identity(&app).expect("valid read-only chain builds an identity");
        let sender = identity.sender().expect("sender");

        // Every request this identity signs — an update AND a read — carries the
        // read-only delegation, so the replica scopes both to queries/read_state.
        let update = EnvelopeContent::Call {
            nonce: None,
            ingress_expiry: expiration,
            sender,
            canister_id: Principal::management_canister(),
            method_name: "some_update".to_string(),
            arg: vec![],
            sender_info: None,
        };
        let read = EnvelopeContent::Query {
            ingress_expiry: expiration,
            sender,
            canister_id: Principal::management_canister(),
            method_name: "some_query".to_string(),
            arg: vec![],
            nonce: None,
            sender_info: None,
        };
        for content in [&update, &read] {
            let chain = identity
                .sign(content)
                .expect("sign request")
                .delegations
                .expect("delegation chain attached to the request");
            assert_eq!(chain.len(), 1);
            assert_eq!(
                chain[0].delegation.permissions,
                Some(DelegationPermissions::Queries),
                "the signed request carries the read-only scope the replica enforces"
            );
        }

        // The restriction is bound into the signature, not cosmetic: widening it to
        // an unrestricted delegation changes the signed bytes, so the anchor's
        // signature no longer verifies and the identity refuses to build. A client
        // cannot silently promote a read-only delegation to full access.
        let unrestricted = Delegation { permissions: None, ..delegation.clone() };
        assert_ne!(
            delegation.signable(),
            unrestricted.signable(),
            "the permission must change what is signed"
        );
        let mut tampered = signed;
        tampered.delegation.permissions = None;
        let tampered_app = AppDelegation {
            account_number: None,
            user_key: user_der,
            chain: vec![tampered],
            expiration_ns: expiration,
            app_key_seed: app_seed,
        };
        assert!(
            build_identity(&tampered_app).is_err(),
            "stripping the read-only scope must invalidate the delegation signature"
        );
    }

    // ---- Phase 2: registration delegation (flag-gated) ----------------------

    // The registration key `X` is minted once per connect (idempotent) and is a
    // DISTINCT keypair from the long-lived session key `S`: v2 signs the
    // `mcp_register_v2` ingress AS `X` while registering `S`. Only `pub(X)` is
    // ever exposed; `priv(X)` stays in the session.
    #[tokio::test]
    async fn registration_key_is_minted_once_and_distinct_from_session_key() {
        let ids = test_ids();
        let x1 = ids.registration_pubkey_b64("sess").await.expect("mint X");
        let x2 = ids.registration_pubkey_b64("sess").await.expect("mint X");
        assert_eq!(x1, x2, "the registration key is stable across a connect");
        // X's key material must differ from the session key S.
        let (s_der, x_der) = {
            let sessions = ids.sessions.read().await;
            let s = sessions.get("sess").expect("session");
            (s.pubkey_der.clone(), s.reg_pubkey_der.clone().expect("reg key minted"))
        };
        assert_ne!(x_der, s_der, "X (registration key) must differ from S (session key)");
    }

    // Lock the merged mcp_register_v2 arg shape: EXACTLY ONE argument,
    // `session_key : blob`. The server no longer echoes consent (permissions/
    // max_ttl): II captured it at `prepare_mcp_registration_delegation` and
    // recovers it from `caller() == P_reg`, so a regression to the old 3-arg
    // echo would desync from II's live 1-arg `.did`.
    #[test]
    fn mcp_register_v2_arg_encodes_session_key_only() {
        use candid::types::value::IDLArgs;

        let session_der = vec![1u8, 2, 3];
        let bytes = Encode!(&session_der).expect("encode");

        // Typed round-trip: the single blob comes back out.
        let k = Decode!(&bytes, Vec<u8>).expect("decode");
        assert_eq!(k, session_der);

        // Typeless: exactly one argument on the wire, guarding against silently
        // returning to the multi-arg echo.
        let args = IDLArgs::from_bytes(&bytes).expect("typeless-decode args").args;
        assert_eq!(args.len(), 1, "mcp_register_v2 takes exactly one arg (session_key)");
    }

    // Lock the on-wire `Permissions` variant labels our reply decode depends on
    // (`McpRegistrationV2.permissions`). Candid hashes variant labels one-way, so
    // a typed round-trip can't see a `queries`/`all` -> `Queries`/`All` rename;
    // yet II sends the lowercase labels and our `Decode!` of the reply would then
    // fail (the #40 read-only outage was exactly a shape drift). Compare a
    // TYPELESS decode of each encoded `IiPermissions` against the same round-trip
    // of a literal `variant { … }` parsed from text; the typeless form carries
    // only the hashed label, so it matches only when the labels agree.
    #[test]
    fn ii_permissions_variant_labels_match_ii() {
        use candid::types::value::IDLArgs;

        let literal = |v: &str| {
            let b = candid_parser::parse_idl_args(&format!("(variant {{ {v} }})"))
                .expect("parse literal")
                .to_bytes()
                .expect("encode literal");
            IDLArgs::from_bytes(&b).expect("typeless-decode literal").args[0].to_string()
        };
        let wire = |p: IiPermissions| {
            let b = Encode!(&p).expect("encode perm");
            IDLArgs::from_bytes(&b).expect("typeless-decode perm").args[0].to_string()
        };
        assert_eq!(
            wire(IiPermissions::Queries),
            literal("queries"),
            "on-wire label must be `queries`"
        );
        assert_eq!(wire(IiPermissions::All), literal("all"), "on-wire label must be `all`");
        // Sanity: the two labels hash differently, so the checks above genuinely
        // pin each one and aren't matching everything.
        assert_ne!(wire(IiPermissions::Queries), literal("all"));
    }

    // Redemption refuses a delegation that does NOT terminate at this connect's
    // registration key `X`: we hold `priv(X)` and can only sign the ingress that
    // delegation authorizes, so a mismatch is rejected locally, BEFORE any
    // network call to II.
    #[tokio::test]
    async fn redeem_rejects_delegation_not_targeting_registration_key() {
        let ids = test_ids();
        // Mint X so the missing-key guard passes and we reach the target check.
        ids.registration_pubkey_b64("sess").await.expect("mint X");
        let wrong_target = SignedDelegation {
            delegation: Delegation {
                pubkey: vec![0xaa; 32], // not der(X)
                expiration: now_ns() + 60 * 1_000_000_000,
                targets: None,
                permissions: None,
            },
            signature: vec![],
        };
        let err = ids
            .redeem_registration_delegation("sess", vec![1, 2, 3], vec![wrong_target])
            .await
            .expect_err("a delegation to the wrong key must be rejected");
        assert!(err.contains("does not delegate"), "got: {err}");
    }

    // The rev3 chain is TWO hops — canister-signed `P_reg -> Y` (Y held only by
    // II's frontend) extended browser-side with `Y -> X`. Build the exact shape
    // with Ed25519 stand-ins (the replica, not the client, verifies the real
    // canister signature) and prove it yields a working signing identity whose
    // requests carry BOTH hops in order.
    #[test]
    fn two_hop_registration_chain_builds_a_signing_identity() {
        use ic_agent::agent::EnvelopeContent;

        let (preg_seed, preg_der) = fresh_ed25519(); // stands in for P_reg
        let (y_seed, y_der) = fresh_ed25519(); // II's ephemeral browser-held Y
        let (x_seed, x_der) = fresh_ed25519(); // our registration key X
        let exp = now_ns() + 300 * 1_000_000_000;

        let hop = |signer_seed: &[u8; 32], to_der: &[u8]| {
            let delegation = Delegation {
                pubkey: to_der.to_vec(),
                expiration: exp,
                targets: None,
                permissions: None,
            };
            let signature = BasicIdentity::from_raw_key(signer_seed)
                .sign_delegation(&delegation)
                .expect("sign delegation")
                .signature
                .expect("signature present");
            SignedDelegation { delegation, signature }
        };
        let chain = vec![hop(&preg_seed, &y_der), hop(&y_seed, &x_der)];

        // Verified against the agent's root key (mainnet default here); the
        // Ed25519 stand-in hops don't consult it — only a real canister-signed
        // hop would — so any root key builds this all-Ed25519 chain.
        let root = crate::Agent::builder()
            .with_url("https://ii.test")
            .build()
            .expect("agent")
            .read_root_key();
        let identity = registration_identity(preg_der.clone(), x_seed, &x_der, chain, &root)
            .expect("a two-hop chain ending at X must build");
        let sender = identity.sender().expect("sender");
        let content = EnvelopeContent::Call {
            nonce: None,
            ingress_expiry: exp,
            sender,
            canister_id: Principal::management_canister(),
            method_name: "mcp_register_v2".to_string(),
            arg: vec![],
            sender_info: None,
        };
        let signed = identity.sign(&content).expect("sign");
        let attached = signed.delegations.expect("chain attached to the request");
        assert_eq!(attached.len(), 2, "both hops must ride the request");
        assert_eq!(attached[0].delegation.pubkey, y_der, "hop 1 targets Y");
        assert_eq!(attached[1].delegation.pubkey, x_der, "hop 2 targets X");

        // A chain whose FINAL hop targets some other key is rejected before any
        // signing — we don't hold that key's private half.
        let (_, other_der) = fresh_ed25519();
        let bad = vec![hop(&preg_seed, &y_der), hop(&y_seed, &other_der)];
        assert!(registration_identity(preg_der, x_seed, &x_der, bad, &root).is_err());
    }

    // Redemption with no registration key minted, or an empty chain, fails
    // locally with an actionable message rather than reaching II.
    #[tokio::test]
    async fn redeem_guards_missing_key_and_empty_chain() {
        let ids = test_ids();
        // A session with no X minted yet: even a plausible user_key can't be
        // redeemed. (No session at all is `redeem_refuses_a_connect_whose_session_is_gone`.)
        ids.ensure_session("sess").await.expect("room for a session");
        let err = ids
            .redeem_registration_delegation("sess", vec![1], vec![])
            .await
            .expect_err("no registration key => error");
        assert!(err.contains("no registration key"), "got: {err}");

        // With X minted, an EMPTY chain is rejected (nothing to present to II).
        ids.registration_pubkey_b64("sess").await.expect("mint X");
        let err = ids
            .redeem_registration_delegation("sess", vec![1], vec![])
            .await
            .expect_err("empty chain => error");
        assert!(err.contains("chain is empty"), "got: {err}");
    }

    // ---- Shared-mode seams ----------------------------------------------------

    /// Comfortably past the activity window, so a session last seen this long
    /// ago is evictable by `adopt_session`.
    const STALE_NS: u64 = ACTIVE_SESSION_WINDOW_NS + 60 * 1_000_000_000;

    fn granted(seed: u8, grant_expiration_ns: u64, read_only: Option<bool>) -> GrantedSession {
        GrantedSession { key_seed: [seed; 32], grant_expiration_ns, read_only }
    }

    fn an_hour_from_now() -> u64 {
        now_ns() + 3_600_000_000_000
    }

    // Pretend `session_id` was last seen `ago_ns` ago.
    async fn backdate_seen(ids: &Identities, session_id: &str, ago_ns: u64) {
        let sessions = ids.sessions.read().await;
        let s = sessions.get(session_id).expect("session");
        s.last_seen_ns.store(now_ns().saturating_sub(ago_ns), Ordering::Relaxed);
    }

    async fn holds(ids: &Identities, session_id: &str) -> bool {
        ids.sessions.read().await.contains_key(session_id)
    }

    // One Ed25519-signed hop of a delegation chain (a stand-in for II's
    // canister-signed one, which only the replica can verify).
    fn hop(signer_seed: &[u8; 32], to_der: &[u8]) -> SignedDelegation {
        let delegation = Delegation {
            pubkey: to_der.to_vec(),
            expiration: now_ns() + 300 * 1_000_000_000,
            targets: None,
            permissions: None,
        };
        let signature = BasicIdentity::from_raw_key(signer_seed)
            .sign_delegation(&delegation)
            .expect("sign delegation")
            .signature
            .expect("signature present");
        SignedDelegation { delegation, signature }
    }

    // Under `Refuse`, no caller that would otherwise mint a session for an
    // unknown id does so: each fails with the reconnect message (or, for the
    // best-effort recorders, records nothing), and the map stays empty — so no
    // tool call can end up signing as an `S` II never bound. Starting a
    // connect still mints, and once a session exists it is served as usual.
    #[tokio::test]
    async fn refuse_fails_every_minting_caller_without_inserting() {
        let ids = test_ids().with_missing_session(MissingSession::Refuse);

        assert_eq!(ids.session_signer("x").await.err().as_deref(), Some(RECONNECT_MSG));
        assert_eq!(
            ids.delegated_identity("x", "oisy.com", None).await.err().as_deref(),
            Some(RECONNECT_MSG)
        );
        assert_eq!(ids.list_accounts("x", "oisy.com").await.err().as_deref(), Some(RECONNECT_MSG));
        // A redemption never re-creates its connect's session, under any policy.
        assert_eq!(
            ids.redeem_registration_delegation("x", vec![1], vec![]).await.err().as_deref(),
            Some(SIGN_IN_DROPPED_MSG)
        );
        ids.set_grant_expiration("x", an_hour_from_now()).await;
        ids.set_permissions("x", "all").await;
        assert!(ids.sessions.read().await.is_empty(), "no caller inserted a session");

        ids.registration_pubkey_b64("x").await.expect("starting a connect mints regardless");
        assert!(holds(&ids, "x").await);
        assert!(ids.session_signer("x").await.is_ok(), "an existing session is served");

        // The default policy is unchanged: an unknown id is minted on the spot.
        let minting = test_ids();
        assert!(minting.session_signer("y").await.is_ok());
        assert!(holds(&minting, "y").await);
    }

    // An adopted session is a working session: it signs as its own key, and
    // its grant and access level apply, with no connect ever run here.
    #[tokio::test]
    async fn an_adopted_session_signs_as_its_key_under_refuse() {
        let ids = test_ids().with_missing_session(MissingSession::Refuse);
        let g = granted(7, an_hour_from_now(), Some(true));
        ids.adopt_session("s", &g, SessionOrigin::Opened).await.expect("room");

        let principal = Principal::self_authenticating(ed25519_pubkey_der(&g.key_seed));
        let signer = ids.session_signer("s").await.expect("an adopted session is served");
        assert_eq!(signer.sender(), Ok(principal));
        assert_eq!(ids.session_principal("s").await, Some(principal.to_text()));
        assert_eq!(ids.grant_expiration_ns("s").await, Some(g.grant_expiration_ns));
        assert!(ids.require_write("s").await.is_err(), "the recorded access level applies");
        assert_eq!(ids.live_session_count().await, 1);
        assert_eq!(ids.active_session_count().await, 1);
    }

    // Re-adopting with the same key is the per-request path: it only stamps
    // the session as seen, keeping the session itself (its creation time, its
    // app delegations, its origin). New grant values under the same key are
    // refreshed in place.
    #[tokio::test]
    async fn adopt_with_the_same_key_stamps_and_keeps_the_session() {
        let ids = test_ids();
        let exp = an_hour_from_now();
        ids.adopt_session("s", &granted(1, exp, Some(true)), SessionOrigin::Adopted)
            .await
            .expect("room");
        seed_app(&ids, "s", "oisy.com", None, exp).await;
        let created = ids.sessions.read().await["s"].created_ns;
        backdate_seen(&ids, "s", STALE_NS).await;
        assert_eq!(ids.active_session_count().await, 0);

        let before = now_ns();
        {
            // Holding a read guard across the call proves the per-request
            // path never waits for the write lock (it would block here).
            let sessions = ids.sessions.read().await;
            tokio::time::timeout(
                Duration::from_secs(5),
                ids.adopt_session("s", &granted(1, exp, Some(true)), SessionOrigin::Opened),
            )
            .await
            .expect("the same-key path takes only the read lock")
            .expect("same key");
            let s = &sessions["s"];
            assert!(s.last_seen_ns.load(Ordering::Relaxed) >= before, "stamped as seen now");
            assert_eq!(s.created_ns, created, "the same session, not a new one");
            assert_eq!(s.app_delegations.len(), 1, "its app delegations are kept");
            assert_eq!(s.origin, Some(SessionOrigin::Adopted), "a refresh keeps the origin");
        }
        assert_eq!(ids.active_session_count().await, 1);

        ids.adopt_session("s", &granted(1, exp + 1, Some(false)), SessionOrigin::Adopted)
            .await
            .expect("same key");
        assert_eq!(ids.grant_expiration_ns("s").await, Some(exp + 1));
        assert_eq!(ids.is_read_only("s").await, Some(false));
        assert_eq!(ids.sessions.read().await["s"].app_delegations.len(), 1);
    }

    // A different key under the same id replaces the session outright: the
    // app delegations derived under the old key's grant must not survive into
    // the new one.
    #[tokio::test]
    async fn adopt_with_a_different_key_replaces_the_session() {
        let ids = test_ids();
        let exp = an_hour_from_now();
        ids.adopt_session("s", &granted(1, exp, None), SessionOrigin::Opened).await.expect("room");
        seed_app(&ids, "s", "oisy.com", None, exp).await;

        ids.adopt_session("s", &granted(2, exp, Some(true)), SessionOrigin::Adopted)
            .await
            .expect("replaced");

        let sessions = ids.sessions.read().await;
        assert_eq!(sessions.len(), 1);
        let s = &sessions["s"];
        assert_eq!(s.key_seed, [2; 32]);
        assert_eq!(s.pubkey_der, ed25519_pubkey_der(&[2; 32]), "the public key follows the seed");
        assert!(s.app_delegations.is_empty(), "the old key's delegations are dropped");
        assert_eq!(s.read_only, Some(true));
        assert_eq!(s.origin, Some(SessionOrigin::Adopted));
    }

    // At the cap, only sessions idle past the activity window are evicted,
    // least recently seen first; when every session was seen within it, the
    // adoption is refused and nothing is evicted.
    #[tokio::test]
    async fn adopt_at_the_cap_evicts_only_idle_sessions_oldest_first() {
        let ids = test_ids().with_missing_session(MissingSession::Refuse).with_session_cap(3);
        let exp = an_hour_from_now();
        for (seed, sid) in [(1, "a"), (2, "b"), (3, "c")] {
            ids.adopt_session(sid, &granted(seed, exp, None), SessionOrigin::Adopted)
                .await
                .expect("below the cap");
        }
        backdate_seen(&ids, "a", STALE_NS).await;
        backdate_seen(&ids, "b", STALE_NS + 60 * 1_000_000_000).await;

        ids.adopt_session("d", &granted(4, exp, None), SessionOrigin::Adopted)
            .await
            .expect("an idle session makes room");
        assert!(!holds(&ids, "b").await, "the least recently seen goes first");
        assert!(holds(&ids, "a").await, "one eviction is enough for one adoption");

        ids.adopt_session("e", &granted(5, exp, None), SessionOrigin::Opened)
            .await
            .expect("the other idle session makes room");
        assert!(!holds(&ids, "a").await);

        assert_eq!(
            ids.adopt_session("f", &granted(6, exp, None), SessionOrigin::Adopted).await,
            Err(AtCapacity),
            "every session left was seen within the window"
        );
        let sessions = ids.sessions.read().await;
        assert_eq!(sessions.len(), 3, "nothing was evicted for the refused adoption");
        assert!(["c", "d", "e"].iter().all(|sid| sessions.contains_key(*sid)));
    }

    // At the cap, expired grants are pruned before anything is evicted; an
    // idle legacy session holding a grant is evictable like an adopted one,
    // but a connect still in flight (no grant yet) never is — it is
    // `make_room`'s to manage, and evicting it would strand its `X`.
    #[tokio::test]
    async fn adopt_at_the_cap_prunes_first_and_spares_pending_connects() {
        let ids = test_ids().with_session_cap(3);
        let exp = an_hour_from_now();
        ids.registration_pubkey_b64("pending").await.expect("room");
        backdate_seen(&ids, "pending", STALE_NS).await;
        ids.set_grant_expiration("legacy", exp).await;
        backdate_seen(&ids, "legacy", STALE_NS).await;
        ids.adopt_session("expired", &granted(1, now_ns() - 1, None), SessionOrigin::Adopted)
            .await
            .expect("room");

        ids.adopt_session("new1", &granted(2, exp, None), SessionOrigin::Adopted)
            .await
            .expect("the expired grant makes room");
        assert!(!holds(&ids, "expired").await);
        assert!(holds(&ids, "legacy").await, "pruning was enough, so nothing idle was evicted");

        ids.adopt_session("new2", &granted(3, exp, None), SessionOrigin::Adopted)
            .await
            .expect("the idle legacy session makes room");
        assert!(!holds(&ids, "legacy").await);

        assert_eq!(
            ids.adopt_session("new3", &granted(4, exp, None), SessionOrigin::Adopted).await,
            Err(AtCapacity)
        );
        assert!(holds(&ids, "pending").await, "a connect in flight is never evicted by adoption");
    }

    // Adoption stamps the session in the same lock acquisition that inserts
    // it, so two adoptions racing at the cap each take an idle slot and never
    // each other's fresh entry; and re-adopting an idle session (the
    // per-request path) pins it again ahead of the next eviction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_just_adopted_session_cannot_be_evicted_by_a_concurrent_adoption() {
        let ids = test_ids().with_missing_session(MissingSession::Refuse).with_session_cap(2);
        let exp = an_hour_from_now();
        for (seed, sid) in [(1, "old1"), (2, "old2")] {
            ids.adopt_session(sid, &granted(seed, exp, None), SessionOrigin::Adopted)
                .await
                .expect("below the cap");
            backdate_seen(&ids, sid, STALE_NS).await;
        }

        let racers: Vec<_> = [(3, "c"), (4, "d")]
            .into_iter()
            .map(|(seed, sid)| {
                let ids = ids.clone();
                tokio::spawn(async move {
                    ids.adopt_session(sid, &granted(seed, exp, None), SessionOrigin::Adopted).await
                })
            })
            .collect();
        for racer in racers {
            assert_eq!(racer.await.expect("adoption task"), Ok(()));
        }
        assert!(holds(&ids, "c").await && holds(&ids, "d").await, "both racers kept their slot");
        assert!(!holds(&ids, "old1").await && !holds(&ids, "old2").await);
        assert_eq!(
            ids.adopt_session("e", &granted(5, exp, None), SessionOrigin::Adopted).await,
            Err(AtCapacity),
            "both remaining sessions were stamped by their own adoption"
        );

        backdate_seen(&ids, "c", STALE_NS).await;
        backdate_seen(&ids, "d", STALE_NS).await;
        ids.adopt_session("c", &granted(3, exp, None), SessionOrigin::Adopted)
            .await
            .expect("same key");
        ids.adopt_session("e", &granted(5, exp, None), SessionOrigin::Adopted)
            .await
            .expect("d is idle");
        assert!(holds(&ids, "c").await, "re-adopting pinned it");
        assert!(!holds(&ids, "d").await);
    }

    // `remove_session` drops a session of either kind and reports whether it
    // was there; under `Refuse` a removed session stays gone rather than
    // being minted afresh by its next use.
    #[tokio::test]
    async fn remove_session_drops_the_session_and_reports_it() {
        let ids = test_ids().with_missing_session(MissingSession::Refuse);
        ids.adopt_session("s", &granted(1, an_hour_from_now(), None), SessionOrigin::Opened)
            .await
            .expect("room");
        assert!(ids.remove_session("s").await);
        assert!(!ids.remove_session("s").await, "already gone");
        assert_eq!(ids.session_signer("s").await.err().as_deref(), Some(RECONNECT_MSG));

        ids.registration_pubkey_b64("legacy").await.expect("room");
        assert!(ids.remove_session("legacy").await);
        assert!(ids.sessions.read().await.is_empty());
    }

    // A caller deriving its own registration key puts `pub(X)` on the connect
    // link with `ed25519_pubkey_b64`, so it must encode exactly what
    // `registration_pubkey_b64` reports for the same key.
    #[tokio::test]
    async fn ed25519_pubkey_b64_matches_registration_pubkey_b64() {
        let ids = test_ids();
        let reported = ids.registration_pubkey_b64("sess").await.expect("mint X");
        let seed = ids.sessions.read().await["sess"].reg_key_seed.expect("X minted");
        assert_eq!(ed25519_pubkey_b64(&seed), reported);
    }

    #[test]
    fn read_only_from_permissions_maps_known_levels_only() {
        for (permissions, expected) in [
            ("queries", Some(true)),
            ("QUERIES", Some(true)),
            (" queries\n", Some(true)),
            ("all", Some(false)),
            ("All", Some(false)),
            ("", None),
            ("none", None),
            ("queries-only", None),
            ("write-only", None),
        ] {
            assert_eq!(read_only_from_permissions(permissions), expected, "for {permissions:?}");
        }
    }

    // The cap set by `with_session_cap` is the one `make_room` enforces on a
    // legacy connect: past it a new connect is refused rather than evicting a
    // live grant. Below `MAX_PENDING_CONNECTS` it bounds pending connects too,
    // which churn the oldest out instead of blocking sign-in.
    #[tokio::test]
    async fn with_session_cap_is_honoured_by_make_room() {
        let ids = test_ids().with_session_cap(2);
        ids.set_grant_expiration("live1", an_hour_from_now()).await;
        ids.set_grant_expiration("live2", an_hour_from_now()).await;
        let err = ids.registration_pubkey_b64("third").await.expect_err("at the cap");
        assert_eq!(err, AT_CAPACITY_MSG);
        assert_eq!(ids.sessions.read().await.len(), 2, "no live grant was evicted");

        let ids = test_ids().with_session_cap(2);
        ids.registration_pubkey_b64("p1").await.expect("room");
        ids.sessions.write().await.get_mut("p1").expect("session").created_ns -= 1_000_000_000;
        ids.registration_pubkey_b64("p2").await.expect("room");
        ids.registration_pubkey_b64("p3").await.expect("the oldest pending connect makes room");
        assert!(!holds(&ids, "p1").await, "the oldest pending connect went");
        assert!(holds(&ids, "p2").await && holds(&ids, "p3").await);
    }

    // The policy and cap are plain values copied into each clone, so they must
    // be set before the store is cloned out: a clone taken afterwards carries
    // them, one taken before keeps the defaults — over the same session map.
    #[tokio::test]
    async fn clones_carry_the_policy_set_before_them() {
        let base = test_ids();
        let early = base.clone();
        let configured = base.with_missing_session(MissingSession::Refuse).with_session_cap(1);
        let late = configured.clone();
        assert_eq!((late.missing, late.cap), (MissingSession::Refuse, 1));
        assert_eq!((early.missing, early.cap), (MissingSession::Mint, MAX_SESSIONS));

        assert_eq!(late.session_signer("x").await.err().as_deref(), Some(RECONNECT_MSG));
        late.adopt_session("a", &granted(1, an_hour_from_now(), None), SessionOrigin::Adopted)
            .await
            .expect("room");
        assert_eq!(
            late.adopt_session("b", &granted(2, an_hour_from_now(), None), SessionOrigin::Adopted)
                .await,
            Err(AtCapacity)
        );
        assert!(holds(&configured, "a").await && holds(&early, "a").await, "one shared map");
        assert!(early.session_signer("y").await.is_ok(), "the early clone still mints");
    }

    // A cap of 0 is taken as 1, so the store still holds a session: adoption
    // works, and a new connect churns the previous pending one out rather
    // than wiping every pending connect and then refusing anyway.
    #[tokio::test]
    async fn a_zero_session_cap_is_taken_as_one() {
        let ids = test_ids().with_session_cap(0);
        assert_eq!(ids.cap, 1);
        ids.adopt_session("a", &granted(1, an_hour_from_now(), None), SessionOrigin::Adopted)
            .await
            .expect("room for one");
        assert!(ids.remove_session("a").await);

        ids.registration_pubkey_b64("p1").await.expect("room for one");
        ids.registration_pubkey_b64("p2").await.expect("the pending connect makes room");
        assert!(!holds(&ids, "p1").await && holds(&ids, "p2").await);
    }

    // The registration chain is checked locally, against `X` derived from the
    // seed the caller passes, and the result is map-free: nothing is read from
    // or written to the session map.
    #[test]
    fn verify_registration_chain_checks_against_x_without_touching_sessions() {
        let ids = test_ids();
        let (preg_seed, preg_der) = fresh_ed25519();
        let (y_seed, y_der) = fresh_ed25519();
        let (x_seed, x_der) = fresh_ed25519();

        let verified = ids
            .verify_registration_chain(
                &x_seed,
                preg_der.clone(),
                vec![hop(&preg_seed, &y_der), hop(&y_seed, &x_der)],
            )
            .expect("a chain ending at X verifies");
        assert_eq!(verified.identity.sender(), Ok(Principal::self_authenticating(&preg_der)));
        assert_eq!(format!("{verified:?}"), "VerifiedRegistration { .. }");

        let (_, other_der) = fresh_ed25519();
        let err = ids
            .verify_registration_chain(
                &x_seed,
                preg_der.clone(),
                vec![hop(&preg_seed, &y_der), hop(&y_seed, &other_der)],
            )
            .expect_err("a chain ending elsewhere is refused");
        assert!(err.contains("does not delegate"), "got: {err}");
        // Every hop's signature is checked, not just where the chain ends: a
        // first hop signed by `Y` rather than `P_reg` breaks the chain.
        let err = ids
            .verify_registration_chain(
                &x_seed,
                preg_der.clone(),
                vec![hop(&y_seed, &y_der), hop(&y_seed, &x_der)],
            )
            .expect_err("a hop not signed by its delegator is refused");
        assert!(err.contains("invalid registration delegation chain"), "got: {err}");
        let err = ids
            .verify_registration_chain(&x_seed, preg_der, vec![])
            .expect_err("an empty chain is refused");
        assert!(err.contains("chain is empty"), "got: {err}");

        assert!(ids.sessions.try_read().expect("unlocked").is_empty(), "no session was touched");
    }

    #[test]
    fn shared_mode_values_keep_secrets_out_of_their_output() {
        let g = GrantedSession { key_seed: [0xab; 32], grant_expiration_ns: 42, read_only: None };
        let shown = format!("{g:?}");
        assert!(shown.contains("<redacted>") && shown.contains("42"), "got: {shown}");
        assert!(!shown.contains("171"), "no seed byte (0xab = 171) is printed: {shown}");
        assert_eq!(AtCapacity.to_string(), "the session cache is full of active sessions");
    }
}
