//! OAuth 2.1 authorization server for the MCP endpoint, with **Internet Identity**
//! as the login mechanism, using II's **registration-delegation** connect handshake.
//!
//! We drive one flow — **authorization code + PKCE** — so any OAuth 2.1 client works:
//!
//!   * `/oauth/authorize` sets a browser-binding cookie (the `sid` cookie) and
//!     redirects the browser to this instance's II `/mcp` handshake, carrying this
//!     connect's registration public key `pub(X)` in the link fragment.
//!   * II certifies a short-lived, two-hop delegation chain and navigates the
//!     browser back to our **pinned callback page** (`/oauth/connect/callback`,
//!     GET) with the chain in the URL fragment.
//!   * That page — the sole reader of the fragment — POSTs the chain (with the
//!     binding cookie) to `/oauth/connect/redeem`, which redeems it, mints a
//!     PKCE-bound code, and returns the client `redirect_uri` the page navigates to.
//!
//! The RFC 8628 device grant was dropped (no listed client uses it, and it adds a
//! device-code phishing surface with none of the PKCE binding the rest of the flow
//! relies on).
//!
//! Implemented: dynamic client registration, PKCE (S256) enforced, short-lived
//! codes, access tokens whose lifetime tracks the II grant, session-key-bound
//! principal.
//!
//! ## The registration delegation handshake
//!
//! Instead of II binding a session key it was merely SHOWN, the connect delivers a
//! short-lived (≈5 min), TWO-hop delegation chain `P_reg -> Y -> X` to the pinned
//! callback page as a URL fragment: II's canister signs `P_reg -> Y` toward an
//! ephemeral key `Y` held only by II's frontend (so the piece that transits the IC
//! — replicas, boundary nodes, the public state tree — is inert on its own), and
//! the frontend extends it browser-side with a `Y`-signed hop to our registration
//! key `X`, assembling the redeemable chain only in the consenting browser. The
//! backend redeems it by signing ONE `mcp_register_v2` call as `X` (see
//! [`Identities::redeem_registration_delegation`]), binding the long-lived session
//! key `S` to the anchor. II never binds a bare key it was shown.
//!
//! `/oauth/connect/redeem` mints a code only when the requesting browser proves it
//! is BOTH the **initiator** and the **consenter**:
//!   1. *initiator* — the `sid` cookie ([`CONNECT_COOKIE`]) set at `/oauth/authorize`;
//!   2. *consenter* — the delegation chain itself, fragment-delivered only to the
//!      consenting browser and required to redeem, so only the browser that drove
//!      the II consent holds it;
//!   3. plus a *proven* registration — redemption is a signed `mcp_register_v2`
//!      that succeeds synchronously, so no separate liveness probe is needed.
//!
//! In the confused-deputy path the delegation lands in the honest page in the
//! VICTIM's browser, whose cookie does not match the one `X` was bound to, so the
//! redeem aborts. This closes the split-browser injection for all transports incl.
//! loopback (a loopback redirect resolves on the consenter's own machine). The
//! *same-browser* variant (a victim socially engineered into running the whole
//! flow toward an attacker-registered **hosted** `redirect_uri`) is closed by a
//! **hosted-redirect allow-list** ([`redirect_uri_permitted`]): open DCR may
//! register only loopback, or a hosted redirect on an allow-listed domain UNDER
//! that vendor's pinned OAuth-callback path, so an attacker cannot register a
//! hosted destination it controls, not even a user-content path (`/page/…`,
//! `/g/…`) on an allow-listed origin (loopback is safe either way).
//! A client turned away by the allow-list is pointed at [`CONTACT`] to
//! request approval: `/oauth/register` says so in its JSON `error_description`,
//! and a browser that reaches `/oauth/authorize` gets the on-brand
//! [`not_allowlisted_page`] instead of a raw error.
//!
//! ## Browser-facing error screens
//!
//! `/oauth/authorize` and the pinned connect callback are FRONT-CHANNEL endpoints
//! the user reaches in a browser, so any error they stumble upon must render as a
//! friendly on-brand screen — a headline, a best-effort diagnostic, and always a
//! "contact [`CONTACT`] to report it" line — rather than a raw JSON blob. The
//! shared shell lives in `assets/connect-error.html` + `assets/connect.css` and is
//! rendered by [`error_screen`]. Authorize errors content-negotiate ([`accepts_html`]):
//! a browser gets the screen ([`signin_error`]), a programmatic OAuth caller keeps
//! the RFC-style JSON. Handshake/redeem failures surface on the pinned callback
//! page, which reveals the same contact line once it enters its error state. The
//! back-channel endpoints (`/oauth/token`, `/oauth/register`, the `/mcp` bearer
//! gate) stay JSON — no browser ever lands on them.
//!
//! The wire shapes match the merged II contract (verified against the beta II
//! canister's live `.did`, `fgte5-ciaaa-aaaad-aaatq-cai`): the connect link
//! carries `registration_key` = base64url(DER(`pub(X)`)); II navigates back to
//! the callback (validated against our [`AUTH_CALLBACKS_WELL_KNOWN`] allow-list)
//! with `#delegation=<DelegationChain JSON>&state=…` (the chain plus the
//! connect state, parsed by [`parse_registration_delegation`]); and the backend
//! redeems via `mcp_register_v2(session_key) -> variant { Ok : record {
//! expiration; permissions }; Err : text }` (the `Ok` payload carries the grant
//! expiry and access level). Consent (permissions, max_ttl) is NOT echoed: the user chose
//! it earlier at `prepare_mcp_registration_delegation`, which stored it keyed by
//! `P_reg`, so II recovers it (and the user's identity number) from
//! `caller() == P_reg`, and the server sends and sees neither.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    extract::{Query, State},
    http::{Request, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Json, Response},
    Form,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, Semaphore};
use uuid::Uuid;

use imcp2_core::identities::Identities;
pub use imcp2_core::iiconnect::AUTH_CALLBACKS_WELL_KNOWN;
use imcp2_core::iiconnect::{self, RedeemBody};

// What the handlers below do instead when the server shares its sessions with
// other processes (`McpServer::with_shared_sessions`). A child module, so it
// reads this file's private helpers and error screens rather than widening them.
mod shared_flow;
pub(crate) use shared_flow::SharedHandle;

/// The verified session id of an authenticated MCP session: [`require_token`]
/// validates the bearer token and stashes this on the request; the
/// [`bearer_session_resolver`] hands it to the tool layer. The whole
/// authentication step lives HERE, in the hosted binary — `imcp2-core` only
/// asks its injected [`imcp2_core::SessionResolver`] for the outcome.
#[derive(Clone, Debug)]
pub struct AuthedSession {
    pub session_id: String,
}

/// The hosted binary's [`imcp2_core::SessionResolver`]: read back the
/// [`AuthedSession`] that [`require_token`] injected into the request
/// extensions (rmcp surfaces the HTTP request's `Parts` in the tool context).
pub fn bearer_session_resolver() -> imcp2_core::SessionResolver {
    std::sync::Arc::new(|ctx| {
        ctx.extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthedSession>())
            .map(|session| session.session_id.clone())
    })
}

/// How long an authorization request and its pending II handshake stay valid
/// before the user must restart.
const CONNECT_TTL: Duration = Duration::from_secs(600);
/// How long an EXPIRED pending connect is still remembered, so that a sign-in
/// finished after [`CONNECT_TTL`] is told its connect expired. Dropped at expiry,
/// it could only be reported as unknown or already used: the same words as a
/// restart or a reloaded callback page, which hid a slow sign-in behind them.
/// Retention costs no live connect its slot: at the cap, admission evicts the
/// oldest entry, and an expired entry is always older than a live one. The map
/// stays under its cap either way.
const EXPIRED_CONNECT_RETENTION: Duration = Duration::from_secs(3600);
/// Lifetime of a minted authorization code.
const CODE_TTL: Duration = Duration::from_secs(120);
/// Fallback access-token lifetime, used only when the II grant's expiration is
/// unknown at issue time. In the normal flow the token's lifetime tracks the grant
/// instead (see [`token_ttl`]), so the session duration the user picked on II's
/// consent screen is honoured.
const TOKEN_TTL: Duration = Duration::from_secs(3600);
/// `ttl` (seconds) requested for the II grant. Clamped by II to [600, 2592000].
const GRANT_TTL_SECS: u64 = 3600;

/// Ceiling on the dynamic-client-registration store. `POST /oauth/register` is
/// UNAUTHENTICATED (open DCR, as MCP clients require), so without a cap a bare
/// POST loop grows the map — and the file it is persisted to — without limit
/// (CWE-770). Eviction is least-recently-used ([`make_room_for_client`]): far
/// above any plausible legitimate population (a handful of vendors plus one
/// registration per desktop install), and a client evicted anyway just
/// re-registers, since DCR is automatic.
const MAX_CLIENTS: usize = 10_000;

/// Bounds on a SINGLE dynamic-client-registration request's `redirect_uris`.
/// `POST /oauth/register` is unauthenticated, and [`MAX_CLIENTS`] bounds only the
/// NUMBER of registrations, not the size of any one: without these a lone POST
/// could store a huge array of long strings, and MAX_CLIENTS of them would bloat
/// both memory and the persisted file (CWE-770). With the caps the store is
/// bounded at roughly `MAX_CLIENTS × MAX_REDIRECT_URIS × MAX_REDIRECT_URI_LEN`.
/// A real client registers a few short redirect URLs, so the ceilings are
/// generous: 16 URIs, each within the 2 KB URL length most stacks already impose.
/// The self-describing `imcp2_dcr1.` client ids (`crate::shared::dcr`) are held
/// to the same bounds.
pub(crate) const MAX_REDIRECT_URIS: usize = 16;
pub(crate) const MAX_REDIRECT_URI_LEN: usize = 2_048;

/// Bounds on what a SINGLE `/oauth/authorize` request stores in its pending
/// connect ([`AuthzPending`]). The endpoint is unauthenticated, and
/// [`MAX_PENDING_CONNECTS`](imcp2_core::identities::MAX_PENDING_CONNECTS) bounds
/// only the NUMBER of connects in flight, not the size of any one: without these
/// the client's `state`, its `code_challenge` and a loopback `redirect_uri` were
/// limited only by hyper's 64 KiB request URI, so a bare request loop could pin
/// about 64 MiB per instance (CWE-770). A loopback redirect needs its own cap
/// because it is matched on its PARSED form ([`loopback_match`]) but stored as
/// given, so padding the parser discards (tabs, dot segments, a zero-padded
/// port) would otherwise ride along. With the caps an entry's strings total at
/// most `CIMD_MAX_CLIENT_ID_LEN + MAX_AUTHORIZE_REDIRECT_URI_LEN +
/// MAX_CLIENT_STATE_LEN + PKCE_S256_CHALLENGE_LEN`, about 6 KiB, so a full map
/// holds about 6 MiB.
///
/// - `state` is opaque to the server and RFC 6749 sets no maximum; real clients
///   send 22 to about 170 bytes, so the redirect-URI cap of 2 KiB is generous.
/// - An S256 challenge is the unpadded base64url of a SHA-256 digest: exactly 43
///   characters ([`is_s256_challenge`]). `/oauth/token` compares
///   `pkce_s256(verifier)` with it byte for byte, so a value of any other shape
///   could never be exchanged, and refusing it turns away no working client.
/// - A requested redirect is a registered one (at most [`MAX_REDIRECT_URI_LEN`])
///   or a registered loopback URI on another port, which adds at most `:65535`.
const MAX_CLIENT_STATE_LEN: usize = 2_048;
const PKCE_S256_CHALLENGE_LEN: usize = 43;
const MAX_AUTHORIZE_REDIRECT_URI_LEN: usize = MAX_REDIRECT_URI_LEN + ":65535".len();

/// Floor on the interval between write-throughs of the registration store. The
/// store is re-serialized in full on every write, so writing once per
/// registration made N unauthenticated registrations cost O(N²) disk I/O; a
/// burst now coalesces into one write per interval (see
/// [`ClientStore::persist_soon`]). Short enough that a registration is on disk
/// long before the client comes back to use it.
const PERSIST_MIN_INTERVAL: Duration = Duration::from_secs(2);

/// Ceiling on minted-but-unexchanged authorization codes. Inserting one requires
/// a COMPLETED II consent, so this is a backstop rather than an attacker-reachable
/// limit; expired codes are dropped first ([`make_room`]).
const MAX_CODES: usize = 4_096;

/// Ceiling on live access tokens. Like [`MAX_CODES`], only a completed connect
/// can add one; expired tokens are dropped first, and only then the oldest.
const MAX_TOKENS: usize = 20_000;

/// Name of the browser-session cookie that binds `/oauth/authorize` to
/// `/oauth/connect/redeem`: only the browser that started the flow can complete it.
/// Over HTTPS the cookie is named by [`connect_cookie_name`] instead.
pub(crate) const CONNECT_COOKIE: &str = "mcp_connect";

/// A registered OAuth client (RFC 7591): the redirect URIs it declared. The
/// auth-code flow only redirects a code to one of these (exact match), so the
/// server is not an open redirector and needs no hardcoded host allowlist.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClientReg {
    #[serde(default)]
    redirect_uris: Vec<String>,
    /// Unix seconds this registration was last USED — set at registration and
    /// refreshed whenever `/oauth/authorize` names it
    /// ([`ClientStore::redirect_allowed_for`]). Read only by the LRU eviction
    /// that bounds the store at [`MAX_CLIENTS`], so that a flood of never-used
    /// registrations churns itself out before touching clients in active use.
    /// Not persisted on every use (only registrations write through), so after a
    /// restart the order is as of the last registration — good enough for an
    /// eviction heuristic. An entry from a store written before this field
    /// existed defaults to the load time, i.e. as if just used.
    #[serde(default = "now_secs")]
    last_used: u64,
}

impl ClientReg {
    /// A registration for `redirect_uris`, used as of now.
    fn new(redirect_uris: Vec<String>) -> Self {
        Self { redirect_uris, last_used: now_secs() }
    }
}

/// Wall-clock seconds since the Unix epoch (0 if the clock is before it).
fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Basename of the dynamic-client-registration store within the operational
/// directory ([`McpConfig::state_dir`](crate::McpConfig)). RFC 7591 clients are
/// long-lived (they cache their `client_id`), so registrations must survive a
/// restart — unlike codes/tokens/connects, which are short-lived and stay in
/// memory. The directory is injected via config, not read from the environment,
/// so the embedding application owns where operational files live. A server
/// that shares its sessions adds nothing to it (its client ids describe
/// themselves), but still honours the `client-*` registrations it holds, on this
/// node only.
const CLIENTS_FILENAME: &str = "oauth-clients.json";

/// The temp path a client-store write stages to before the atomic rename: the
/// target with a `.tmp` suffix, in the same directory (so the rename stays on one
/// filesystem). Built on `OsString` so a non-UTF-8 path is preserved.
fn clients_tmp_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn load_clients_from(path: &Path) -> HashMap<String, ClientReg> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!("could not parse {}: {e}; starting with no clients", path.display());
            HashMap::new()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
        Err(e) => {
            tracing::warn!("could not read {}: {e}; starting with no clients", path.display());
            HashMap::new()
        }
    }
}

/// Best-effort write-through of the registration store to `path`. A failure (e.g.
/// a read-only filesystem) only means registrations don't survive a restart —
/// the client re-registers — so log and carry on.
///
/// Atomic replace: `std::fs::write` truncates the target in place, so a crash or
/// a concurrent [`load_clients_from`] mid-write could observe a half-written,
/// unparseable file and drop EVERY registration on the next load. Instead
/// serialize to a sibling temp file and `rename` it over the target — atomic on
/// POSIX, so a reader always sees either the old file or the complete new one.
/// Only one writer runs at a time ([`ClientStore::persist_soon`]), so the fixed
/// `.tmp` name cannot be raced.
fn persist_clients_to(path: &Path, clients: &HashMap<String, ClientReg>) {
    let bytes = match serde_json::to_vec_pretty(clients) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!("could not serialize client registrations: {e}");
            return;
        }
    };
    let tmp = clients_tmp_path(path);
    if let Err(e) = std::fs::write(&tmp, &bytes) {
        tracing::warn!("could not write {}: {e}", tmp.display());
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        tracing::warn!("could not replace {}: {e}", path.display());
        let _ = std::fs::remove_file(&tmp);
    }
}

/// The dynamic-client-registration store: the registrations plus the state that
/// keeps writing them to disk cheap. Two bounds live here, both because
/// `POST /oauth/register` is unauthenticated:
///
///   * **size** — capped at [`MAX_CLIENTS`], evicting the least-recently-used
///     registration ([`make_room_for_client`]);
///   * **disk I/O** — write-throughs are coalesced to at most one per
///     [`PERSIST_MIN_INTERVAL`] ([`Self::persist_soon`]), since each one
///     re-serializes the whole store.
struct ClientStore {
    registrations: RwLock<HashMap<String, ClientReg>>,
    /// The operational directory this store lives in — the SINGLE source of truth
    /// for where registrations persist (its file is `state_dir/{CLIENTS_FILENAME}`,
    /// derived in [`Self::file`]). Owned by the store so the coalesced writer
    /// ([`Self::persist_soon`]) needs no global/env lookup, and surfaced upward via
    /// [`SharedClients::state_dir`] so `McpServer` reports the true location rather
    /// than a possibly-diverging second copy.
    state_dir: PathBuf,
    /// Set when the store holds registrations not yet written to disk. Cleared
    /// by the persist task before it snapshots, so a registration landing
    /// mid-write sets it again and gets its own pass (no lost updates).
    dirty: AtomicBool,
    /// Set while a persist task is running, so concurrent registrations only
    /// mark the store dirty instead of each spawning their own writer.
    writing: AtomicBool,
    /// The lock on the state directory's deploy directory, held for as long
    /// as this store is — and so by its writer ([`Self::persist_soon`]),
    /// which outlives every server handle while a write is pending: a second
    /// server finding the lock free could otherwise load the file, only to
    /// have this store's last pass overwrite what it registered, or race it
    /// on the `.tmp` file. `None` for a store tests make ([`Self::with`]).
    _owned: Option<Arc<std::fs::File>>,
}

impl ClientStore {
    /// Load the persisted registrations from `state_dir/{CLIENTS_FILENAME}`,
    /// binding the store to `state_dir` for later write-throughs, and
    /// holding `owned` — the state directory's lock — for as long as the
    /// store lives.
    fn load(state_dir: PathBuf, owned: Arc<std::fs::File>) -> Arc<Self> {
        let registrations = load_clients_from(&state_dir.join(CLIENTS_FILENAME));
        Self::new(registrations, state_dir, Some(owned))
    }

    /// A store over `registrations` as given, bound to `state_dir` for
    /// write-throughs (the seam tests use to start from a known set without
    /// reading the deployment's file — pass a throwaway dir when persistence is
    /// irrelevant).
    #[cfg(test)]
    fn with(registrations: HashMap<String, ClientReg>, state_dir: PathBuf) -> Arc<Self> {
        Self::new(registrations, state_dir, None)
    }

    fn new(
        registrations: HashMap<String, ClientReg>,
        state_dir: PathBuf,
        owned: Option<Arc<std::fs::File>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            registrations: RwLock::new(registrations),
            state_dir,
            dirty: AtomicBool::new(false),
            writing: AtomicBool::new(false),
            _owned: owned,
        })
    }

    /// The file registrations persist to: `state_dir/{CLIENTS_FILENAME}`.
    fn file(&self) -> PathBuf {
        self.state_dir.join(CLIENTS_FILENAME)
    }

    /// Whether `redirect_uri` is acceptable for `client_id` ([`redirect_allowed`]),
    /// marking the registration as used when it is so the LRU eviction keeps
    /// clients that are actually signing users in.
    async fn redirect_allowed_for(&self, client_id: &str, redirect_uri: &str) -> bool {
        let mut clients = self.registrations.write().await;
        if !redirect_allowed(clients.get(client_id), redirect_uri) {
            return false;
        }
        if let Some(reg) = clients.get_mut(client_id) {
            reg.last_used = now_secs();
        }
        true
    }

    /// Register `redirect_uris` under `client_id` directly, with no bound check
    /// and no write-through — the seam tests use to set up a known client
    /// without touching the disk.
    #[cfg(test)]
    async fn seed(&self, client_id: &str, redirect_uris: Vec<&str>) {
        let reg = ClientReg::new(redirect_uris.into_iter().map(str::to_string).collect());
        self.registrations.write().await.insert(client_id.to_string(), reg);
    }

    /// Store a registration, bounding the store first, then scheduling a
    /// (coalesced) write-through.
    async fn register(self: &Arc<Self>, client_id: String, reg: ClientReg) {
        {
            let mut clients = self.registrations.write().await;
            make_room_for_client(&mut clients);
            clients.insert(client_id, reg);
        }
        self.persist_soon();
    }

    /// Schedule a write-through of the registration store, **coalesced**: the
    /// first caller spawns the writer, later callers only mark the store dirty
    /// and the running writer picks their changes up on its next pass, at most
    /// one write per [`PERSIST_MIN_INTERVAL`]. Without this each
    /// `POST /oauth/register` re-serialized and rewrote the entire store, so N
    /// unauthenticated registrations cost O(N²) disk writes (CWE-770
    /// amplification). The trade is that up to one interval of registrations can
    /// be lost to a hard restart; persistence was already best-effort (a client
    /// whose registration didn't survive simply re-registers).
    fn persist_soon(self: &Arc<Self>) {
        self.dirty.store(true, Ordering::SeqCst);
        if self.writing.swap(true, Ordering::SeqCst) {
            return; // a writer is already running and will see `dirty`
        }
        let store = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // Clear `dirty` BEFORE snapshotting, so a registration landing
                // during the write is guaranteed another pass.
                while store.dirty.swap(false, Ordering::SeqCst) {
                    let snapshot = store.registrations.read().await.clone();
                    let file = store.file();
                    // The write holds the directory's lock itself: on a
                    // runtime shutting down, this task — and with it the
                    // store's hold — can be dropped while the blocking
                    // write goes on, and a second server must not take the
                    // directory under it.
                    let owned = store._owned.clone();
                    tokio::task::spawn_blocking(move || {
                        let _owned = owned;
                        persist_clients_to(&file, &snapshot)
                    })
                    .await
                    .ok();
                    tokio::time::sleep(PERSIST_MIN_INTERVAL).await;
                }
                store.writing.store(false, Ordering::SeqCst);
                // A registration may have landed between that last check and
                // releasing the writer slot: re-take it if so (unless another
                // caller already did), else this writer is done.
                if !store.dirty.load(Ordering::SeqCst) || store.writing.swap(true, Ordering::SeqCst)
                {
                    break;
                }
            }
        });
    }
}

/// Evict registrations until there is room for one more, bounding the store at
/// [`MAX_CLIENTS`] (CWE-770: open DCR means anyone can add entries). The
/// least-recently-used entry goes first — every `/oauth/authorize` marks its
/// client used, so an unauthenticated registration flood evicts its own unused
/// entries well before it reaches a client that is actively signing users in, and
/// an evicted client re-registers automatically.
fn make_room_for_client(clients: &mut HashMap<String, ClientReg>) {
    while clients.len() >= MAX_CLIENTS {
        let Some(victim) =
            clients.iter().min_by_key(|(_, c)| c.last_used).map(|(id, _)| id.clone())
        else {
            break;
        };
        clients.remove(&victim);
    }
}

/// Make room for one more entry in a bounded, self-expiring map, ordering
/// everything by each entry's REMAINING lifetime (zero = already expired, see the
/// `remaining` methods on [`AuthzPending`], [`CodeGrant`], and [`TokenInfo`]):
/// expired entries go first, then whatever expires soonest, down to `cap - 1`.
/// Never refuses the caller's insert, so a full map degrades by dropping its
/// closest-to-dead entries instead of by turning users away. Shared by the
/// pending connects, the authorization codes, and the access tokens; only pending
/// connects are reachable without authentication, but all three are capped.
fn make_room<K, V>(map: &mut HashMap<K, V>, cap: usize, remaining: impl Fn(&V) -> Duration)
where
    K: Clone + Eq + std::hash::Hash,
{
    if map.len() < cap {
        return;
    }
    map.retain(|_, v| !remaining(v).is_zero());
    while map.len() >= cap {
        let Some(victim) = map.iter().min_by_key(|(_, v)| remaining(v)).map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&victim);
    }
}

/// How an allow-list entry's pinned path is matched against a `redirect_uri` path.
/// A vendor whose callback path carries a per-connection id needs `Prefix`; one whose
/// callback is a single fixed endpoint gets `Exact`, so no descendant of it is
/// registrable either.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PathPin {
    /// Only this exact path.
    Exact,
    /// This path, or a descendant of it at a segment boundary ([`path_within_prefix`]).
    Prefix,
}

/// (registrable domain, redirect path, how to match that path) triples whose hosts
/// (and subdomains) may register a **hosted** (non-loopback) OAuth `redirect_uri`. Open dynamic
/// client registration means that without this an attacker could register a hosted
/// redirect it controls and phish an authorization code to it (the same-browser
/// variant Consent-Bound Completion does not close, CWE-601).
///
/// Matching the DOMAIN alone is NOT enough: several allow-listed origins also
/// serve third-party, potentially script-executing content on the SAME origin
/// (e.g. `perplexity.ai/page/…`, `chatgpt.com/g/…` and `/share/…`). A domain-only
/// rule would let an attacker register a `redirect_uri` on such a path; via the
/// same-browser flow the victim's browser lands there with `?code=…` and on-origin
/// JS exfiltrates it. So each entry also pins the PATH to the vendor's dedicated
/// OAuth-callback endpoint (see [`path_within_prefix`]): a registered redirect
/// always lands on a vendor-controlled, non-user-content path. (`claude.ai` runs
/// artifacts on a separate sandboxed `claudeusercontent.com` origin, off this list.)
///
/// Loopback redirects are exempt (a loopback code resolves on the consenter's own
/// machine). Seeded from the connector vendors' real callback paths; widen at
/// deploy time with `OAUTH_ALLOWED_REDIRECT_PREFIXES` (comma/space-separated full
/// `https://host/path` URL prefixes, each pinning a host + path prefix), additive, no
/// rebuild; a bare-domain (root-path) entry is refused so ops can't reopen the
/// domain-wide hole (env entries are prefixes, [`PathPin::Prefix`]).
///
/// Each entry says HOW its path is matched ([`PathPin`]). `Prefix` admits the path
/// and any segment-boundary descendant, which a vendor whose callback carries an id
/// (`/connector/oauth/{callback_id}`) needs; `Exact` admits only the path itself.
/// The vendors seeded as `Prefix` are left that way deliberately: tightening one to
/// `Exact` would reject an already-registered client of that vendor that appends a
/// segment, so it wants checking vendor by vendor rather than in bulk here.
const DEFAULT_ALLOWED_REDIRECTS: &[(&str, &str, PathPin)] = &[
    ("antigravity.google", "/oauth-callback", PathPin::Prefix), // Google Antigravity
    ("chatgpt.com", "/connector/oauth/", PathPin::Prefix),      // OpenAI ChatGPT connectors
    // OpenAI ChatGPT connectors, issuer-identification form. ChatGPT sends this
    // stable path — not the `{callback_id}` one above — to an authorization server
    // whose metadata advertises `authorization_response_iss_parameter_supported`,
    // which ours does, so this is the path a ChatGPT connection actually registers.
    // One fixed endpoint with nothing appended, so it is pinned as `Exact`: unlike a
    // `Prefix` entry, no descendant of it is registrable either.
    ("chatgpt.com", "/connector_platform_oauth_redirect", PathPin::Exact),
    ("claude.ai", "/api/mcp/auth_callback", PathPin::Prefix), // Anthropic Claude
    // Cursor (registered as www.cursor.com)
    ("cursor.com", "/agents/mcp/oauth/callback", PathPin::Prefix),
    ("grok.com", "/connector/oauth/", PathPin::Prefix), // xAI Grok
    ("grok.com", "/connectors-oauth-exchange-code/", PathPin::Prefix),
    ("grok.com", "/mcp/callback", PathPin::Prefix),
    // Perplexity (any subdomain)
    ("perplexity.ai", "/rest/connections/oauth_callback", PathPin::Prefix),
    ("perplexity.com", "/rest/connections/oauth_callback", PathPin::Prefix),
];

/// The compiled-in allow-list's vendor domains, for the branding parity test.
#[cfg(test)]
pub(crate) fn default_redirect_domains() -> std::collections::BTreeSet<&'static str> {
    DEFAULT_ALLOWED_REDIRECTS.iter().map(|(domain, _, _)| *domain).collect()
}

/// The effective hosted-redirect allow-list: the compiled-in defaults plus any
/// entries in `OAUTH_ALLOWED_REDIRECT_PREFIXES`. Each env entry is a bare
/// `https://host/path` value pinning a host + path prefix; an entry that is not
/// https, has no host, carries only the root path (`/`), or specifies a non-default
/// port (explicit `:443` is fine, being the same origin), query, fragment, or
/// userinfo is dropped with a warning (a domain-wide entry is exactly the hole this
/// closes; the others would be silently ignored since only `(host, path)` is
/// stored). Additive: the
/// shipped binary is safe by default and ops can only widen the set. Computed ONCE
/// (the env is process-static) via `OnceLock`, so `/oauth/register` and
/// `/oauth/authorize` neither re-parse the env nor re-log its warnings per call.
fn allowed_redirects() -> &'static [(String, String, PathPin)] {
    static CACHE: std::sync::OnceLock<Vec<(String, String, PathPin)>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let mut out: Vec<(String, String, PathPin)> = DEFAULT_ALLOWED_REDIRECTS
            .iter()
            .map(|(d, p, pin)| (d.to_string(), p.to_string(), *pin))
            .collect();
        if let Ok(extra) = std::env::var("OAUTH_ALLOWED_REDIRECT_PREFIXES") {
            for raw in extra.split([',', ' ', '\t', '\n']).map(str::trim).filter(|s| !s.is_empty())
            {
                match parse_redirect_prefix(raw) {
                    // `…_PREFIXES`, so an ops entry matches as a prefix.
                    Some((host, path)) => out.push((host, path, PathPin::Prefix)),
                    None => tracing::warn!(
                        "ignoring OAUTH_ALLOWED_REDIRECT_PREFIXES entry `{raw}`: must be a bare \
                         `https://host/path` with a non-root path prefix and no non-default port \
                         (`:443` is fine), query, fragment, or userinfo (domain-wide entries are \
                         refused)"
                    ),
                }
            }
        }
        out
    })
}

/// Parse one `OAUTH_ALLOWED_REDIRECT_PREFIXES` entry into the `(host, path)` pair
/// the matcher stores. Returns `None` (drop + warn) unless the entry is a bare
/// `https://host/path` with a non-root path and no non-default port (explicit
/// `:443` is accepted as the same origin), query, fragment, or userinfo: only
/// `(host, path)` is matched, so anything else would be silently ignored and give
/// the operator a false sense of what they pinned.
fn parse_redirect_prefix(raw: &str) -> Option<(String, String)> {
    let u = url::Url::parse(raw).ok().filter(|u| u.scheme() == "https")?;
    if u.port().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    let host = host_key(u.host_str()?);
    let path = u.path().to_string();
    (!host.is_empty() && path != "/" && !path.is_empty()).then_some((host, path))
}

/// Whether `path` equals `prefix` or is a descendant of it at a SEGMENT boundary,
/// so a pinned `/api/mcp/auth_callback` admits `/api/mcp/auth_callback` and
/// `/api/mcp/auth_callback/…` but NOT `/api/mcp/auth_callbackEVIL`.
fn path_within_prefix(path: &str, prefix: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || prefix.ends_with('/') || rest.starts_with('/'),
        None => false,
    }
}

/// Whether `path` contains ANY percent-encoding (a literal `%`). A legitimate hosted
/// vendor callback path is plain ASCII with no percent-encoding, so rather than
/// enumerate the dangerous sequences we reject percent-encoding wholesale: it is the
/// only way an encoded path separator or dot-segment can hide from the pinned-prefix
/// check, and refusing all of it means never having to reason about which sequences a
/// given downstream server/CDN happens to decode.
///
/// The concrete break it closes (CWE-601): url::Url does not decode `%2f` on parse, so
/// `/connector/oauth/%2e%2e%2f%2e%2e%2fg%2fx` rides through [`path_within_prefix`] as
/// one opaque segment under the pinned prefix, yet a vendor that later decodes `%2f`
/// (and resolves the `..`) routes the appended `?code=…` to `/g/x` on the trusted
/// origin, an attacker-controlled, script-capable path. A single byte scan, so no
/// allocation on the unauthenticated front-channel (`/oauth/register`,
/// `/oauth/authorize`).
fn path_has_percent_encoding(path: &str) -> bool {
    path.contains('%')
}

/// Whether `host` (already [`host_key`]-normalized) is `domain` or a
/// dot-boundary subdomain of it, so a look-alike apex (`evilchatgpt.com`) never
/// matches `chatgpt.com`. The one host rule for redirect validation, the CIMD
/// trust policy, and [`crate::branding`], so none can disagree about a vendor.
pub(crate) fn host_is_or_under(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}

/// Whether a `redirect_uri` may be registered or receive an authorization code.
/// No redirect (loopback or hosted) may carry a query or fragment component: the
/// authorization endpoint appends `?code=…&state=…`, so a pre-existing query would
/// risk `code=…&code=…` parameter pollution (MCP05), and a fragment is meaningless
/// on a redirect target. Loopback (`http://localhost` / `127.0.0.1` / `[::1]`, any
/// port) is otherwise always allowed. A hosted redirect must be `https`, carry no
/// userinfo, name no
/// off-origin port (only the implicit/`:443` default is allowed), its host must
/// equal (or be a subdomain of) an allow-listed registrable domain, AND its path
/// must match that entry's pinned callback path — exactly or as a prefix, per the
/// entry's [`PathPin`] (see
/// [`DEFAULT_ALLOWED_REDIRECTS`]), so a user-content path on an allow-listed
/// origin (`perplexity.ai/page/…`, `chatgpt.com/g/…`) is refused even though the
/// host matches. The host is read from the PARSED URL, not the raw string, so
/// authority tricks such as `https://claude.ai@evil.com` or
/// `https://claude.ai.evil.com` resolve to their real host and are refused; a bare
/// `https://user@claude.ai` is refused too (userinfo serves no purpose in a
/// redirect target, only muddies which host is addressed, and loopback rejects it).
pub(crate) fn redirect_uri_permitted(redirect_uri: &str) -> bool {
    let Ok(url) = url::Url::parse(redirect_uri) else {
        return false;
    };
    // Reject any query or fragment component (MCP05), on loopback and hosted alike.
    // `/oauth/authorize` appends `?code=…&state=…` to the redirect, so a redirect
    // that already carries a query invites `code=123&code=456` parameter pollution
    // a lax downstream parser could resolve to an attacker-seeded value; a fragment
    // serves no purpose in a redirect target. Every seeded vendor callback and every
    // registered loopback URI is already query/fragment-free, so this rejects nothing
    // legitimate while keeping the code-appending redirect unambiguous.
    if url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    // Loopback is checked on the already-parsed `url` (not a re-parse of the raw
    // string), since this runs on the `/oauth/register` and `/oauth/authorize` path.
    if is_loopback_url(&url) {
        return true;
    }
    hosted_redirect_admitted(
        &url,
        allowed_redirects()
            .iter()
            .map(|(domain, path, pin)| (domain.as_str(), path.as_str(), *pin)),
    )
}

/// Whether `redirect_uri` is a hosted redirect admitted by a **compiled-in**
/// [`DEFAULT_ALLOWED_REDIRECTS`] entry, under the same rules as
/// [`redirect_uri_permitted`] (no query or fragment, canonical `https` shape, no
/// percent-encoding, pinned path). Operator entries from
/// `OAUTH_ALLOWED_REDIRECT_PREFIXES` do not count, and neither does loopback.
/// Connector branding ([`crate::branding`]) rests on this, so a vendor's name is
/// only ever shown for the reviewed callback paths in this repo, never for a path
/// a deployment added on the vendor's domain.
pub(crate) fn redirect_uri_on_default_allow_list(redirect_uri: &str) -> bool {
    let Ok(url) = url::Url::parse(redirect_uri) else {
        return false;
    };
    if url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    hosted_redirect_admitted(&url, DEFAULT_ALLOWED_REDIRECTS.iter().copied())
}

/// The hosted half of [`redirect_uri_permitted`], over an explicit set of
/// `(domain, path, pin)` entries: `url` (already free of query and fragment) must
/// have the canonical `https://<host><path>` shape, a path with no
/// percent-encoding, and a host and path that some entry admits.
fn hosted_redirect_admitted<'a>(
    url: &url::Url,
    entries: impl IntoIterator<Item = (&'a str, &'a str, PathPin)>,
) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    // Allowlist the redirect's SHAPE rather than denylisting each disallowed part: a
    // permitted hosted redirect serialises to exactly `https://<host><path>` (https,
    // no userinfo, no port, no query, no fragment). Rebuild that canonical form from
    // the parts we allow and require an exact match, so any unexpected component is
    // refused in one comparison. url::Url drops the https-default `:443` (so it still
    // matches), while an off-origin `:444`, a userinfo prefix, or an `http` scheme
    // makes the two differ; query and fragment were already refused above.
    let Ok(canonical) = url::Url::parse(&format!("https://{host}{}", url.path())) else {
        return false;
    };
    if url != &canonical {
        return false;
    }
    let host = host_key(host);
    let path = url.path();
    // url::Url collapses only LITERAL `.`/`..` segments (raw or `%2e`-encoded whole
    // segments), so a real-slash traversal `/connector/oauth/../../g/evil` arrives
    // here already normalized to `/g/evil` and fails the prefix check. It does NOT
    // decode `%2f`, though, so an ENCODED-slash traversal
    // (`/connector/oauth/%2e%2e%2f%2e%2e%2fg%2fx`) would otherwise ride through as one
    // opaque segment under the prefix and later decode to `/g/x` on the vendor origin.
    // A vendor callback path is plain ASCII, so reject ANY percent-encoding in the
    // path first (CWE-601), which holds the pin under every encoding without having to
    // enumerate the dangerous sequences (see [`path_has_percent_encoding`]).
    if path_has_percent_encoding(path) {
        return false;
    }
    // host == domain (or a dot-boundary subdomain) AND the path matches the vendor's
    // pinned callback path the way that entry says to ([`PathPin`]: its own path only,
    // or descendants too). The path pin is what keeps a registration off
    // third-party/user-content paths (e.g. `/page/…`, `/g/…`) on the same origin;
    // without it, domain-only matching would let those capture the code.
    entries.into_iter().any(|(domain, prefix, pin)| {
        host_is_or_under(&host, domain)
            && match pin {
                PathPin::Exact => path == prefix,
                PathPin::Prefix => path_within_prefix(path, prefix),
            }
    })
}

/// Whether `redirect_uri` is a **well-formed hosted** redirect: it parses, is
/// `https`, carries no userinfo, has a host, and has no query or fragment. This is the shape that could
/// legitimately be allow-listed and that [`redirect_uri_permitted`] rejects only
/// because its host isn't on the list. It lets `/oauth/authorize` tell "a real
/// client whose redirect just isn't approved yet" (→ the [`not_allowlisted_page`])
/// apart from a genuinely **malformed or ineligible** `redirect_uri`
/// (unparseable, non-`https`, userinfo-bearing, or query/fragment-carrying), which
/// is a client-side request error, not an approval gap. Loopback is intentionally NOT counted here: a
/// loopback redirect is always permitted, so it never reaches the not-permitted
/// branch this distinction guards.
fn is_wellformed_hosted_redirect(redirect_uri: &str) -> bool {
    match url::Url::parse(redirect_uri) {
        Ok(url) => {
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.host_str().is_some_and(|h| !h.is_empty())
                // A query or fragment makes it ineligible (MCP05), not merely
                // unapproved, so it is classified `invalid_request` rather than
                // routed to the "request access" page.
                && url.query().is_none()
                && url.fragment().is_none()
                // Percent-encoding in the path is likewise ineligible (CWE-601 pin
                // bypass), not a real client awaiting approval, so it is classified
                // `invalid_request` rather than offered "request access".
                && !path_has_percent_encoding(url.path())
        }
        Err(_) => false,
    }
}

/// Acceptance rule for a redirect (OAuth 2.1): the client must be REGISTERED,
/// the redirect must pass the hosted-redirect allow-list
/// ([`redirect_uri_permitted`]), and it must either exactly match a registered
/// URI or be a loopback URI matching a registered loopback URI on everything but
/// the port. RFC 8252 §7.3 requires the any-port latitude, since native clients
/// bind an ephemeral loopback port at runtime, so the exact port can't be
/// registered. The allow-list is re-checked here (not only at registration) so a
/// pre-existing registration whose domain is no longer allowed can't be used.
fn redirect_allowed(reg: Option<&ClientReg>, redirect_uri: &str) -> bool {
    let Some(reg) = reg else { return false };
    if !redirect_uri_permitted(redirect_uri) {
        return false;
    }
    reg.redirect_uris.iter().any(|u| u == redirect_uri || loopback_match(u, redirect_uri))
}

/// Whether `requested` is a loopback redirect matching the registered loopback
/// URI `registered` on scheme, host, path, and query — any port (RFC 8252 §7.3).
/// Both sides must independently pass [`is_loopback_redirect`], so a registered
/// hosted URI grants no loopback latitude and look-alike hosts are rejected.
fn loopback_match(registered: &str, requested: &str) -> bool {
    if !is_loopback_redirect(registered) || !is_loopback_redirect(requested) {
        return false;
    }
    let (Ok(a), Ok(b)) = (url::Url::parse(registered), url::Url::parse(requested)) else {
        return false;
    };
    a.host_str() == b.host_str() && a.path() == b.path() && a.query() == b.query()
}

// ---- Client ID Metadata Documents (CIMD) ------------------------------------
//
// The MCP authorization spec's preferred registration (draft-ietf-oauth-client-
// id-metadata-document): the client's `client_id` IS an https URL, and the
// RFC 7591-shaped JSON at that URL is its registration — `redirect_uris`,
// `client_name`, how it authenticates. Nothing is stored per client, so a
// directory client that connects thousands of times (Claude, ChatGPT) no longer
// mints a DCR registration each time.
//
// Adopted the way the scoping in PR #143 lays it out — TRUST-POLICY-GATED and
// additive. Only a `client_id` on a vetted vendor origin is fetched at all: its
// host must be on (or under) a domain of the hosted-redirect allow-list, on the
// default port ([`cimd_origin_trusted`]), so the one source of truth for who is
// a vetted vendor also decides whose document this server will GET. Any other
// URL `client_id` is refused before any request goes out and pointed at the
// allow-listing contact, exactly like a hosted redirect off the list; DCR stays
// for everyone else. That collapses the new outbound-fetch surface — an
// UNAUTHENTICATED `/oauth/authorize` naming a URL — from "any URL" to a finite
// set of vetted hosts. Even those are fetched under the SSRF guard
// ([`imcp2_core::public_fetch`]: every resolved address public and pinned, no
// redirect followed, a strict byte cap), because a vetted vendor's DNS is not
// this server's to trust.
//
// A fetched document is validated as the draft requires (its own `client_id`
// must equal the URL, byte for byte) and then given EXACTLY the checks a DCR
// registration gets: the requested `redirect_uri` must be one the document
// lists (loopback port-agnostically) AND pass the hosted-redirect allow-list
// ([`redirect_uri_permitted`]). A document cannot talk its way past the
// allow-list, so accepting one admits no redirect a DCR client could not already
// register. On top of that, a hosted redirect the document lists must be
// SAME-ORIGIN with the document URL (loopback excepted, for native clients): the
// document is self-asserted, so this is what ties the code's destination to the
// party that published the document, as Anthropic's reference authorization
// server also requires. Only public clients (`none`) are supported, as
// `token_endpoint_auth_methods_supported` says.
//
// Nothing in a document is trusted for DISPLAY. This server has no consent
// screen of its own (`/oauth/authorize` hands the browser to Internet Identity),
// so the relying party is not shown for CIMD clients any more than for DCR
// ones; were one added, the only attested fact is the HOST of the `client_id`
// URL — never the self-asserted `client_name` or `logo_uri`.
//
// Per deployment ([`crate::McpConfig::cimd_enabled`]): on, the metadata
// advertises the mechanism and URL `client_id`s are accepted; off, a URL
// `client_id` is an unknown client. Claude and ChatGPT both select CIMD the
// moment an AS advertises it, so it is normally on: an embedding host sets the
// field, and the `imcp2` binary has it on unless `OAUTH_CIMD_ENABLED`, a
// roll-out kill switch slated for removal, says off. The rollback, should a
// vendor's document turn out to be shaped in a way this implementation refuses,
// is to switch it off and restart; the clients re-read the metadata within
// minutes and fall back to DCR.

/// Byte cap on a `client_id` URL before it is treated as CIMD at all: the URL
/// becomes a key of the process-wide cache and single-flight map (and part of a
/// negative entry's reason), so an unauthenticated caller must not get to size
/// those entries at will — [`CIMD_CACHE_MAX`] entries of at most this many bytes
/// of key is the memory bound. The same cap a redirect URI gets; the real
/// identifiers are under 100 bytes. A longer value is an ordinary, unknown
/// client id: refused, not fetched, not remembered.
const CIMD_MAX_CLIENT_ID_LEN: usize = MAX_REDIRECT_URI_LEN;
/// Byte cap on a metadata document. The draft recommends documents stay under
/// 5 KB; the real ones are well under 1 KB, so this is generous yet bounded.
const CIMD_MAX_BYTES: usize = 8 * 1024;
/// Fetch timeout. Claude waits at most 10 s for OUR authorize endpoint, so the
/// fetch it triggers must finish well inside that.
const CIMD_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Fetches allowed in flight at once, process-wide (every mounted instance shares
/// [`CimdState`]). An excess request is told to retry, never queued; concurrent
/// requests for ONE document share a single fetch and never compete for these.
/// Deliberately no rate cap: a slot frees within the fetch deadline, so this is
/// not a budget a flood of made-up URLs can spend to lock real clients out
/// (rate limiting, if wanted, goes in front of the server — see the README).
const CIMD_MAX_INFLIGHT: usize = 16;
/// Fetches allowed in flight per `client_id` HOST, so one slow host cannot take
/// every permit above.
const CIMD_MAX_INFLIGHT_PER_HOST: usize = 4;
/// Distinct `client_id` URLs cached. A handful of directory clients is the
/// expected population; the bound is against abuse, not for capacity.
const CIMD_CACHE_MAX: usize = 512;
/// How long a document is reused when its origin sends no `max-age`.
const CIMD_CACHE_DEFAULT_TTL: Duration = Duration::from_secs(10 * 60);
/// Ceiling on the origin's `max-age`: bounds how long a since-changed document is
/// still honoured. There is deliberately no floor — an origin's `no-store`,
/// `no-cache` or `max-age=0` means the document is not reused at all, so a
/// redirect the client withdraws is gone with the next request. The cost is a
/// fetch per request for a VALID document whose origin forbids reuse, which is
/// the origin's own choice and is contained like every other fetch: by the
/// in-flight bounds. (An invalid document is a different case — it is
/// remembered for [`CIMD_NEGATIVE_TTL`], so a repeat costs nothing.)
const CIMD_CACHE_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a URL whose document failed a DOCUMENT-INTRINSIC check — nothing
/// there (404), not JSON, about another URL, too large — is remembered as
/// invalid, so a repeat of the same bogus path costs no fetch (PR #143 §3.5).
/// Short, so a vendor fixing its document is not locked out for long. Only what
/// is about the URL itself is remembered: a per-request failure (a redirect the
/// document does not list) never is, or a probe with a bad redirect could lock
/// out a real client; nor is a transient (a deadline, a 5xx), which is retried.
const CIMD_NEGATIVE_TTL: Duration = Duration::from_secs(60);

/// A validated Client ID Metadata Document: what this server needs from it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ClientMetadata {
    /// The document URL, which is also the `client_id` (verified equal).
    client_id: String,
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

/// A cache entry: the validated document, or — a negative entry, held for
/// [`CIMD_NEGATIVE_TTL`] — why the URL yields none; either until `expires`.
#[derive(Clone, Debug)]
struct CachedClientMetadata {
    outcome: Result<Arc<ClientMetadata>, String>,
    expires: Instant,
}

/// Why a CIMD client's document did not yield a [`ClientMetadata`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum CimdError {
    /// A failure of the MOMENT ([`classify_fetch_error`]): the host did not
    /// resolve, the deadline passed, the connection failed, the origin answered
    /// 5xx or one of the 4xx the client may retry (408, 421, 425, 429), or this
    /// server's own in-flight bounds were full. The same request may succeed next
    /// time, so the user is told to retry and nothing is remembered.
    Unavailable(String),
    /// A failure of the URL or its document: the SSRF guard refuses the URL, the
    /// origin has no document there (404, a redirect, any other 4xx), the body
    /// is over the cap or not UTF-8, or it was fetched but is not a valid
    /// document for that URL. The client is misconfigured or hostile: an unknown
    /// client, not a retry, and remembered for [`CIMD_NEGATIVE_TTL`].
    Invalid(String),
}

/// The verdict of [`AuthStore::validate_client`].
#[derive(Debug, PartialEq, Eq)]
enum ClientCheck {
    /// Known client, and `redirect_uri` is one it registered.
    Allowed,
    /// Unknown client, or a redirect it did not register or that is not permitted.
    Refused,
    /// A CIMD client whose document could not be fetched right now — retryable,
    /// so the user is not told to re-add the connector. The reason is logged and
    /// carried for the caller's own logging; it is not shown to the browser.
    MetadataUnavailable(String),
    /// A URL `client_id` whose origin is not on the vendor trust policy
    /// ([`cimd_origin_trusted`]): refused before any fetch and — like a hosted
    /// redirect off the allow-list — told where to request access.
    UntrustedClientOrigin,
}

/// One in-flight fetch of a document, shared by every request that missed the
/// cache while it ran: the slot holds the outcome once the fetch is done, and
/// whoever finds it empty on locking is the one to fetch.
type Flight = Arc<tokio::sync::Mutex<Option<Result<Arc<ClientMetadata>, CimdError>>>>;

/// Whether `client_id` is a Client ID Metadata Document URL — returned parsed —
/// or `None` for an ordinary (DCR) identifier: https, a host, a path beyond `/`,
/// no fragment or userinfo (the draft's MUSTs; a query is tolerated), within
/// [`CIMD_MAX_CLIENT_ID_LEN`]. Taken AS GIVEN — it is the cache key and what the
/// document must repeat byte for byte — so the parsed URL must serialise back to
/// it ([`parsed_as_given`]); the host is normalised only for the trust policy
/// and the per-host bound ([`host_key`]).
fn cimd_client_id(client_id: &str) -> Option<url::Url> {
    if client_id.len() > CIMD_MAX_CLIENT_ID_LEN {
        return None;
    }
    // Parsed, not prefix-matched: a scheme is case-insensitive, and a DCR id is
    // no URL at all.
    let url = url::Url::parse(client_id).ok()?;
    // The WHATWG parser silently rewrites a great deal — strips tab/newline/CR,
    // trims edge controls, reads `\` as `/`, erases an empty userinfo,
    // percent-encodes spaces, controls and more, decodes the host, resolves dot
    // segments — and one rule refuses all of it: the URL must serialise back to
    // the identifier given.
    if !parsed_as_given(client_id, &url) {
        return None;
    }
    let well_formed = url.scheme() == "https"
        && url.host_str().is_some_and(|h| !h.is_empty())
        && url.path().len() > 1
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    well_formed.then_some(url)
}

/// Whether `url` serialises back to `raw`, allowing only what a URL may spell
/// either way: the scheme's and host's ASCII case, and an explicit `:443`. The
/// authority is the slice between `://` and the first `/`, `?` or `#`.
fn parsed_as_given(raw: &str, url: &url::Url) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let authority = authority.to_ascii_lowercase();
    let authority = authority.strip_suffix(":443").unwrap_or(&authority);
    format!("{}://{authority}{tail}", scheme.to_ascii_lowercase()) == url.as_str()
}

/// The trust policy of PR #143: whether a CIMD `client_id` URL (already shaped by
/// [`cimd_client_id`]) is on an origin this server will fetch from — its host on,
/// or a dot-boundary subdomain of, a domain of the hosted-redirect allow-list
/// ([`allowed_redirects`], the one source of truth for who is a vetted vendor),
/// on the default https port. The port matters: the SSRF guard connects to the
/// port the URL names, so a host-only check would let `https://claude.ai:8443/…`
/// past a `claude.ai` gate and on to a service nobody vetted.
fn cimd_origin_trusted(client_id: &url::Url) -> bool {
    client_id.scheme() == "https"
        && client_id.port().is_none()
        && client_id.host_str().is_some_and(allow_listed_domain)
}

/// Whether `host` equals, or is a dot-boundary subdomain of, an allow-listed
/// registrable domain — the host rule of [`redirect_uri_permitted`], on its own.
fn allow_listed_domain(host: &str) -> bool {
    vetted_domain(host).is_some()
}

/// The allow-listed registrable domain `host` equals or is a dot-boundary
/// subdomain of, if any: the trust policy's match.
fn vetted_domain(host: &str) -> Option<&'static str> {
    let host = host_key(host);
    allowed_redirects()
        .iter()
        .map(|(domain, _, _)| domain.as_str())
        .find(|domain| host_is_or_under(&host, domain))
}

/// One spelling per host — lower-case, no trailing dot — so that whatever is
/// keyed or matched by host (redirect validation, the trust policy's match, the
/// per-host in-flight slots, [`crate::branding`]) treats `claude.ai`,
/// `Claude.AI` and `claude.ai.` as the one host they resolve to.
pub(crate) fn host_key(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The RFC 7591 client metadata this server reads from a Client ID Metadata
/// Document; any other member is ignored. A member of the wrong type — an
/// explicit `null` included ([`present`]) — fails to deserialise, which makes
/// the document invalid; only an absent member is an omission.
#[derive(Deserialize)]
struct ClientMetadataDocument {
    client_id: String,
    #[serde(default, deserialize_with = "present")]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    client_secret: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    client_secret_expires_at: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    token_endpoint_auth_method: Option<String>,
    #[serde(default, deserialize_with = "present")]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    grant_types: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    response_types: Option<Vec<String>>,
}

/// Deserialise a member that is present as `T` itself, so `null` is the type
/// error it is rather than `None`; `#[serde(default)]` supplies the `None` for
/// an absent member.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Parse and validate the document fetched from `client_id` (RFC 7591 client
/// metadata, per the CIMD draft): its `client_id` must be the URL; it must carry
/// no client secret; it must be able to authenticate as a PUBLIC client — a
/// `token_endpoint_auth_method` of `none` (absent means `none`: a document may
/// not use a secret-based method, so RFC 7591's default cannot apply) or `none`
/// among its `token_endpoint_auth_methods_supported`, ChatGPT's case — and to
/// run this server's one flow (`grant_types` / `response_types`, if given, must
/// include `authorization_code` / `code`). Of its `redirect_uris` — at most
/// [`MAX_REDIRECT_URIS`] of [`MAX_REDIRECT_URI_LEN`] bytes, as DCR allows — only
/// those a DCR registration could have registered ([`redirect_uri_permitted`])
/// that are loopback or on the document's own origin are kept; none left is a
/// refusal.
fn parse_client_metadata(client_id: &str, body: &str) -> Result<ClientMetadata, String> {
    let doc: ClientMetadataDocument =
        serde_json::from_str(body).map_err(|e| format!("not a client metadata document: {e}"))?;
    if doc.client_id != client_id {
        return Err(format!("its client_id is {:?}, not the document URL", doc.client_id));
    }
    if doc.client_secret.is_some() || doc.client_secret_expires_at.is_some() {
        return Err("carries a client secret, which a metadata document must not".into());
    }
    let method = doc.token_endpoint_auth_method.as_deref().unwrap_or("none");
    let lists_none = doc
        .token_endpoint_auth_methods_supported
        .as_deref()
        .is_some_and(|methods| methods.iter().any(|m| m == "none"));
    if method != "none" && !lists_none {
        return Err(format!(
            "authenticates only as {method:?}; this server supports public clients (none) only"
        ));
    }
    for (field, given, needed) in [
        ("grant_types", &doc.grant_types, "authorization_code"),
        ("response_types", &doc.response_types, "code"),
    ] {
        if given.as_deref().is_some_and(|list| !list.iter().any(|v| v == needed)) {
            return Err(format!("{field} does not include {needed:?}, the only flow here"));
        }
    }
    if doc.redirect_uris.is_empty() {
        return Err("redirect_uris is empty".into());
    }
    if doc.redirect_uris.len() > MAX_REDIRECT_URIS {
        let n = doc.redirect_uris.len();
        return Err(format!("too many redirect_uris ({n}, max {MAX_REDIRECT_URIS})"));
    }
    if doc.redirect_uris.iter().any(|u| u.len() > MAX_REDIRECT_URI_LEN) {
        return Err(format!("a redirect_uri is too long (max {MAX_REDIRECT_URI_LEN} bytes)"));
    }
    let own_origin = url::Url::parse(client_id).map_err(|e| format!("client_id: {e}"))?.origin();
    let redirect_uris: Vec<String> = doc
        .redirect_uris
        .into_iter()
        .filter(|u| {
            redirect_uri_permitted(u)
                && (is_loopback_redirect(u)
                    || url::Url::parse(u).is_ok_and(|r| r.origin() == own_origin))
        })
        .collect();
    if redirect_uris.is_empty() {
        return Err("lists no redirect_uri this server could honour: one on its own origin that \
                    the hosted-redirect allow-list admits, or a loopback one, neither with a \
                    query or fragment"
            .into());
    }
    Ok(ClientMetadata { client_id: doc.client_id, client_name: doc.client_name, redirect_uris })
}

/// Whether a `Content-Type` is `application/json` — the media type a Client ID
/// Metadata Document must be served as — by its essence, so parameters such as
/// `charset=utf-8` are fine and case does not matter. A document served as
/// anything else (or as nothing) is refused before it is parsed: bytes that
/// happen to parse as JSON on a page the origin did not mean as its OAuth
/// statement are not that statement.
fn is_json_media_type(content_type: Option<&str>) -> bool {
    content_type
        .map(|ct| ct.split(';').next().unwrap_or("").trim())
        .is_some_and(|essence| essence.eq_ignore_ascii_case("application/json"))
}

/// What this process knows about the web of metadata documents, and how much of
/// it is being asked at once: the cache, the single-flight map, and the in-flight
/// bounds. ONE per process, shared by every [`AuthStore`] — the bundled binary
/// mounts a store per II instance (`/mcp`, `/mcp-beta`) — so the bounds hold per
/// process, as their docs say, rather than multiplying with the mounts, and a
/// document fetched for one mount serves the other.
struct CimdState {
    /// Documents fetched and validated — or found invalid — keyed by the
    /// `client_id` URL, each with the instant it goes stale. Bounded at
    /// [`CIMD_CACHE_MAX`]; see [`AuthStore::remember_client_metadata`].
    cache: RwLock<HashMap<String, CachedClientMetadata>>,
    /// Bounds concurrent metadata-document fetches at [`CIMD_MAX_INFLIGHT`]: each
    /// is an outbound request an UNAUTHENTICATED `/oauth/authorize` can trigger.
    inflight: Semaphore,
    /// Single-flight: the fetch in flight for one `client_id`, whose outcome —
    /// document, invalid, or unavailable — every request that missed while it
    /// ran shares, instead of each fetching and each spending a permit. An entry
    /// lives only while a fetch is in flight ([`Flight`]).
    fetching: std::sync::Mutex<HashMap<String, Flight>>,
    /// Fetches in flight per `client_id` host ([`HostSlot`]).
    hosts: std::sync::Mutex<HashMap<String, usize>>,
    /// When each vetted domain was last warned about ([`Self::warn_permitted`]).
    warned: std::sync::Mutex<HashMap<&'static str, Instant>>,
}

impl CimdState {
    fn new() -> Self {
        Self {
            cache: RwLock::default(),
            inflight: Semaphore::new(CIMD_MAX_INFLIGHT),
            fetching: std::sync::Mutex::default(),
            hosts: std::sync::Mutex::default(),
            warned: std::sync::Mutex::default(),
        }
    }

    /// Whether a fetch failure at `domain` is logged at warn: once a minute per
    /// vetted domain, the rest at debug, so a caller rotating made-up paths on a
    /// vetted host cannot flood the log. The domain set is finite.
    fn warn_permitted(&self, domain: &'static str) -> bool {
        let mut warned = self.warned.lock().expect("cimd warn sampling");
        let now = Instant::now();
        match warned.get_mut(domain) {
            Some(last) if now.duration_since(*last) < Duration::from_secs(60) => false,
            Some(last) => {
                *last = now;
                true
            }
            None => {
                warned.insert(domain, now);
                true
            }
        }
    }

    /// The one instance every store in the process shares.
    fn shared() -> Arc<Self> {
        static SHARED: std::sync::OnceLock<Arc<CimdState>> = std::sync::OnceLock::new();
        Arc::clone(SHARED.get_or_init(|| Arc::new(Self::new())))
    }

    /// Take `flight`'s entry for `key` out of the single-flight map — if it is
    /// still the one there; a newer flight for the same key is left alone.
    fn retire_flight(&self, key: &str, flight: &Flight) {
        let mut fetching = self.fetching.lock().expect("cimd fetch locks");
        if fetching.get(key).is_some_and(|current| Arc::ptr_eq(current, flight)) {
            fetching.remove(key);
        }
    }
}

/// Fetches in flight per `client_id` host, held as a guard so a slot is given
/// back however the fetch ends ([`CIMD_MAX_INFLIGHT_PER_HOST`]).
struct HostSlot {
    state: Arc<CimdState>,
    host: String,
}

impl HostSlot {
    /// Take a slot for `host`, or `None` when it already holds the maximum.
    fn take(state: &Arc<CimdState>, host: &str) -> Option<Self> {
        let mut map = state.hosts.lock().expect("cimd host slots");
        let held = map.get(host).copied().unwrap_or(0);
        if held >= CIMD_MAX_INFLIGHT_PER_HOST {
            return None;
        }
        map.insert(host.to_owned(), held + 1);
        Some(Self { state: Arc::clone(state), host: host.to_owned() })
    }
}

impl Drop for HostSlot {
    fn drop(&mut self) {
        let mut map = self.state.hosts.lock().expect("cimd host slots");
        match map.get_mut(&self.host) {
            Some(held) if *held > 1 => *held -= 1,
            _ => {
                map.remove(&self.host);
            }
        }
    }
}

/// A request's hold on a flight, from joining it to leaving — by returning, or
/// by being DROPPED, since an authorize future can be dropped at any await (the
/// client resets the stream). A flight that publishes its outcome is retired by
/// its fetcher at once ([`AuthStore::client_metadata_for`]); this guard is for
/// the flight that never gets that far because every request in it was
/// cancelled: the LAST holder out retires it, so no entry is left behind (on a
/// vetted host with unique URLs, that would be unbounded growth). While another
/// request still holds such a flight it stays where newcomers find it, so a
/// fetcher cancelled mid-way hands over to a waiter — which, finding no outcome
/// once the lock is its, fetches — instead of leaving the waiters on one flight
/// and newcomers on a second, fetching the same document twice. Only this
/// flight's own entry is ever removed, never a newer one.
struct FlightGuard<'a> {
    state: &'a CimdState,
    key: &'a str,
    flight: &'a Flight,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        // Two handles are the map's and this request's; more means other requests
        // still hold the flight, and the last of them retires it. The count is
        // read under the map lock, where a newcomer would take its handle, so the
        // two cannot cross.
        let mut fetching = self.state.fetching.lock().expect("cimd fetch locks");
        let Some(current) = fetching.get(self.key) else { return };
        if !Arc::ptr_eq(current, self.flight) || Arc::strong_count(self.flight) > 2 {
            return;
        }
        fetching.remove(self.key);
    }
}

/// How long to reuse a document: the remaining freshness the origin granted
/// (already less the response's age) capped at [`CIMD_CACHE_MAX_TTL`]; ZERO — do
/// not cache — when it forbade reuse or that freshness is spent; and, when it
/// sent no freshness information at all, the default LESS the age the response
/// already has, so an answer some cache along the way held for a day is not
/// given ten fresh minutes here.
fn cimd_ttl(remaining: Option<Duration>, current_age: Duration) -> Duration {
    remaining
        .unwrap_or_else(|| CIMD_CACHE_DEFAULT_TTL.saturating_sub(current_age))
        .min(CIMD_CACHE_MAX_TTL)
}

/// GET a metadata document: the process-global test fixture when one is
/// registered for `url`, else the real SSRF-guarded fetch.
async fn fetch_client_metadata_document(
    url: &str,
) -> Result<imcp2_core::public_fetch::PublicDocument, imcp2_core::public_fetch::FetchError> {
    #[cfg(test)]
    if let Some(served) = cimd_fixture::get(url) {
        return match served {
            cimd_fixture::Served::Now(answer) => {
                // A real fetch suspends here; so does the stand-in, so tests see
                // what concurrent requests do while one is in flight.
                tokio::task::yield_now().await;
                answer
            }
            cimd_fixture::Served::Never => std::future::pending().await,
        };
    }
    imcp2_core::public_fetch::fetch_public_document(url, CIMD_MAX_BYTES, CIMD_FETCH_TIMEOUT).await
}

/// GET the document at `key` and validate it: the document plus how long its
/// origin lets it be reused ([`cimd_ttl`]), or why it is not one.
async fn fetch_and_validate_client_metadata(
    key: &str,
) -> Result<(Arc<ClientMetadata>, Duration), CimdError> {
    let doc = fetch_client_metadata_document(key).await.map_err(classify_fetch_error)?;
    if !is_json_media_type(doc.content_type.as_deref()) {
        return Err(CimdError::Invalid(format!(
            "{key}: served as {}, not application/json",
            doc.content_type.as_deref().unwrap_or("no media type")
        )));
    }
    let meta = parse_client_metadata(key, &doc.body)
        .map(Arc::new)
        .map_err(|why| CimdError::Invalid(format!("{key}: {why}")))?;
    Ok((meta, cimd_ttl(doc.cache_max_age, doc.current_age)))
}

/// Sort a fetch failure by what it is ABOUT (PR #143 §3.4). The URL itself — the
/// guard refuses it, the origin has no document there or answers with a redirect
/// or another 4xx, the body is over the cap or not UTF-8 — is `Invalid`, which is
/// remembered for [`CIMD_NEGATIVE_TTL`]. The moment — a resolver that did not
/// answer, the deadline, a connection that failed, a 5xx, or one of the 4xx
/// that are about the moment too, which their definitions say the client may
/// retry (408 Request Timeout, 421 Misdirected Request, 425 Too Early, 429 Too
/// Many Requests) — is `Unavailable`, which is never remembered.
fn classify_fetch_error(err: imcp2_core::public_fetch::FetchError) -> CimdError {
    use imcp2_core::public_fetch::FetchError;
    match err {
        FetchError::Unreachable(why) => CimdError::Unavailable(why),
        FetchError::Answered { status, detail }
            if status >= 500 || matches!(status, 408 | 421 | 425 | 429) =>
        {
            CimdError::Unavailable(detail)
        }
        FetchError::Answered { detail, .. } => CimdError::Invalid(detail),
        FetchError::Refused(why) | FetchError::TooLarge(why) | FetchError::NotUtf8(why) => {
            CimdError::Invalid(why)
        }
    }
}

/// The tests' stand-in for the web: what each `client_id` URL serves. Process-
/// global, like the web it stands in for, so concurrent tests use distinct URLs.
#[cfg(test)]
mod cimd_fixture {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };

    use imcp2_core::public_fetch::{FetchError, PublicDocument};

    /// What the fixture does for a fetch of a URL.
    #[derive(Clone)]
    pub(super) enum Served {
        /// Answer this, after the one suspension a real fetch would take.
        Now(Result<PublicDocument, FetchError>),
        /// Never answer: an origin that hangs. The request's only way out is to
        /// be dropped, as a client resetting the stream would drop it.
        Never,
    }

    type Registry = Mutex<HashMap<String, Served>>;
    static DOCS: OnceLock<Registry> = OnceLock::new();
    static HITS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();

    fn docs() -> &'static Registry {
        DOCS.get_or_init(Default::default)
    }

    /// Serve `body` (JSON) at `url`, with no cache hint.
    pub(super) fn serve(url: &str, body: &str) {
        serve_as(url, body, "application/json");
    }

    /// Serve `body` at `url` with the given `Content-Type`, no cache hint.
    pub(super) fn serve_as(url: &str, body: &str, content_type: &str) {
        let doc = PublicDocument {
            body: body.into(),
            content_type: Some(content_type.into()),
            cache_max_age: None,
            current_age: std::time::Duration::ZERO,
        };
        docs().lock().expect("fixture registry").insert(url.into(), Served::Now(Ok(doc)));
    }

    /// Serve `body` (JSON) at `url` with no cache hint, as an answer some cache
    /// along the way has already held for `age`.
    pub(super) fn serve_aged(url: &str, body: &str, age: std::time::Duration) {
        let doc = PublicDocument {
            body: body.into(),
            content_type: Some("application/json".into()),
            cache_max_age: None,
            current_age: age,
        };
        docs().lock().expect("fixture registry").insert(url.into(), Served::Now(Ok(doc)));
    }

    /// Make a fetch of `url` hang until the request is dropped.
    pub(super) fn hang(url: &str) {
        docs().lock().expect("fixture registry").insert(url.into(), Served::Never);
    }

    /// How many times `url` has been fetched.
    pub(super) fn hits(url: &str) -> usize {
        HITS.get_or_init(Default::default)
            .lock()
            .expect("fixture hits")
            .get(url)
            .copied()
            .unwrap_or(0)
    }

    /// Serve `body` at `url` with `Cache-Control: no-store` (a zero max-age).
    pub(super) fn serve_uncacheable(url: &str, body: &str) {
        let doc = PublicDocument {
            body: body.into(),
            content_type: Some("application/json".into()),
            cache_max_age: Some(std::time::Duration::ZERO),
            current_age: std::time::Duration::ZERO,
        };
        docs().lock().expect("fixture registry").insert(url.into(), Served::Now(Ok(doc)));
    }

    /// Make fetching `url` fail TRANSIENTLY — an origin that cannot be reached —
    /// with `why`.
    pub(super) fn fail(url: &str, why: &str) {
        let err = FetchError::Unreachable(why.into());
        docs().lock().expect("fixture registry").insert(url.into(), Served::Now(Err(err)));
    }

    /// Make `url` answer 404: no document there, a failure about the URL itself.
    pub(super) fn not_found(url: &str) {
        answer(url, 404);
    }

    /// Make `url` answer with `status` (anything but the `200 OK` a document is).
    pub(super) fn answer(url: &str, status: u16) {
        let err = FetchError::Answered { status, detail: format!("{url} answered {status}") };
        docs().lock().expect("fixture registry").insert(url.into(), Served::Now(Err(err)));
    }

    pub(super) fn get(url: &str) -> Option<Served> {
        let served = docs().lock().expect("fixture registry").get(url).cloned();
        if served.is_some() {
            *HITS
                .get_or_init(Default::default)
                .lock()
                .expect("fixture hits")
                .entry(url.into())
                .or_insert(0) += 1;
        }
        served
    }
}

#[derive(Clone)]
pub struct AuthStore {
    clients: Arc<ClientStore>,
    tokens: Arc<RwLock<HashMap<String, TokenInfo>>>,
    /// Auth-code connects in flight, keyed by `session_id` (= the II connect
    /// `state`). Bounded at [`imcp2_core::identities::MAX_PENDING_CONNECTS`] (one
    /// entry per pending connect, same as the session map), each entry's size by
    /// the per-request caps at [`MAX_CLIENT_STATE_LEN`], and swept by
    /// [`AuthStore::reap_expired`] once an entry has been expired for
    /// [`EXPIRED_CONNECT_RETENTION`].
    authz: Arc<RwLock<HashMap<String, AuthzPending>>>,
    /// Minted authorization codes awaiting exchange at `/oauth/token`.
    codes: Arc<RwLock<HashMap<String, CodeGrant>>>,
    /// Shared with the MCP tools: the session's backend key / grant expiration
    /// live here (keyed by `session_id`) for the tools to sign with.
    identities: Identities,
    /// Public base URL (origin, no trailing slash) clients use to reach this
    /// server — injected by the embedding application, never read from the
    /// environment here.
    public_url: String,
    /// The path this instance's mcp router is nested at ("" for the root, else
    /// `/mcp`-like: leading slash, no trailing slash). Everything an absolute
    /// URL is built from — the AS issuer `{public_url}{mcp_path}`, the OAuth
    /// endpoints `{issuer}/oauth/*`, the II callback URL, and the
    /// path-inserted discovery documents — derives from this one value.
    mcp_path: String,
    /// Strict RFC 8707: when set, both OAuth legs REQUIRE a `resource` naming
    /// this instance — a request that omits it is refused (`invalid_request`),
    /// not just one that names a foreign server. Closes the confused-deputy path
    /// for clients that never send `resource` at all, at the cost of turning away
    /// any client predating RFC 8707. Injected by the embedding application (see
    /// [`crate::McpConfig::require_resource`]); when clear, a missing `resource`
    /// is tolerated.
    require_resource: bool,
    /// Client ID Metadata Documents: the cache, single-flight map and in-flight
    /// bounds — the PROCESS's ([`CimdState::shared`]), so every mounted instance
    /// draws on the same bounds; a test may give a store its own.
    cimd: Arc<CimdState>,
    /// Whether URL `client_id`s are accepted and CIMD advertised
    /// ([`crate::McpConfig::cimd_enabled`]).
    cimd_enabled: bool,
    /// Set when this server shares its sessions with other processes
    /// (`McpServer::with_shared_sessions`): the handlers then mint and accept
    /// the self-contained shared values (`imcp2_dcr1.` client ids, sealed
    /// cookies, codes and tokens) through [`shared_flow`]. `None` is the
    /// per-process flow, exactly as before sharing existed; such a store
    /// answers a shared code or token as it answers any unknown one.
    shared: Option<SharedHandle>,
}

/// An auth-code connect awaiting the user's II handshake.
#[derive(Clone, Debug)]
struct AuthzPending {
    client_id: String,
    redirect_uri: String,
    /// The OAuth client's own `state`, echoed back on the final redirect.
    client_state: String,
    code_challenge: Option<String>,
    /// *Initiator* proof: unguessable value set as the `sid` browser cookie at
    /// `/oauth/authorize` and matched at `/oauth/connect/redeem` — only the browser
    /// that STARTED this flow presents it. Combined with the fragment-delivered
    /// delegation (the *consenter* proof) it closes the split-browser injection
    /// (see the module docs).
    cookie: String,
    /// When `/oauth/authorize` recorded this connect. Read on tokio's clock, which
    /// is the system's monotonic clock except in a test that pauses it, so tests
    /// can walk a connect past its TTL and retention without waiting them out.
    created: tokio::time::Instant,
    /// The authorization code minted once the grant is confirmed (idempotent
    /// redeem), with the [`delegation_digest`] of the delegation that minted it.
    code: Option<(String, [u8; 32])>,
    /// Phase 2 single-flight marker: `true` while a redemption attempt (the
    /// `mcp_register_v2` network call) is mid-flight for this connect, so a
    /// concurrent double-submit can't fire a second one. Set atomically by
    /// [`claim_redemption`], cleared when its [`RedemptionClaim`] is dropped —
    /// after a failure, or if the request is cut off mid-flight — so a genuine
    /// retry can proceed (a completed attempt leaves `code` set instead, the
    /// idempotent path).
    /// Redemption is ALSO idempotent-on-`S` at II by design, so this is about
    /// determinism and not double-spending update calls, not correctness.
    redeeming: bool,
}

impl AuthzPending {
    /// How long this connect may still be redeemed for — zero once it is past
    /// [`CONNECT_TTL`]. The single definition of "expired" for a pending connect,
    /// which the redeem gate reads.
    fn remaining(&self) -> Duration {
        CONNECT_TTL.saturating_sub(self.created.elapsed())
    }

    /// How long this connect is still remembered for — zero once it has been
    /// expired for [`EXPIRED_CONNECT_RETENTION`]. Until then the redeem gate can
    /// still tell a late sign-in that the connect expired. The reaper drops what
    /// it has run out of ([`Self::forgotten`]), and the bound ([`make_room`])
    /// evicts by it, so at the cap the oldest connect goes first — never every
    /// retained one at once.
    fn retained_for(&self) -> Duration {
        (CONNECT_TTL + EXPIRED_CONNECT_RETENTION).saturating_sub(self.created.elapsed())
    }

    /// Whether the reaper may drop this connect (see [`Self::retained_for`]).
    fn forgotten(&self) -> bool {
        self.retained_for().is_zero()
    }
}

/// A minted authorization code awaiting exchange.
#[derive(Clone, Debug)]
struct CodeGrant {
    client_id: String,
    code_challenge: Option<String>,
    session_id: String,
    created: Instant,
}

impl CodeGrant {
    /// How long this code may still be exchanged for — zero once it is past
    /// [`CODE_TTL`].
    fn remaining(&self) -> Duration {
        CODE_TTL.saturating_sub(self.created.elapsed())
    }
}

#[derive(Clone, Debug)]
struct TokenInfo {
    principal: String,
    session_id: String,
    created: Instant,
    ttl: Duration,
}

impl TokenInfo {
    /// How long this access token is still valid for — zero once it has expired.
    /// Its `ttl` tracks the II grant (see [`token_ttl`]), so an expiring token and
    /// an expiring session go together.
    fn remaining(&self) -> Duration {
        self.ttl.saturating_sub(self.created.elapsed())
    }
}

/// The dynamic-client-registration store, shared by every instance's
/// `AuthStore`. Client registration is II-agnostic (it only pins redirect
/// URIs to a `client_id`), so a client registered against either instance's AS
/// is known to both — and, since both stores share one map, the persisted
/// snapshot never loses the other instance's entries.
#[derive(Clone)]
pub struct SharedClients(Arc<ClientStore>);

impl SharedClients {
    /// Load the persisted client registrations from `state_dir` once, to be shared
    /// by every instance on the origin (the store lives at
    /// `{state_dir}/oauth-clients.json`). `state_dir` is the operational-files
    /// directory the embedder configures as [`McpConfig::state_dir`](crate::McpConfig).
    /// [`McpServer::new`](crate::McpServer::new) loads it and each
    /// [`sibling`](crate::McpServer::sibling) shares it, so a registration made
    /// against either instance's AS is known to both and the persisted snapshot
    /// never loses the other's entries.
    ///
    /// `owned` is the lock on `state_dir` the server holds
    /// ([`crate::deploy::Deploys`]): the store keeps it until it and the
    /// writer of its last pending registrations are gone, so no second
    /// server takes the directory while this one can still write to it.
    pub fn load(state_dir: impl AsRef<Path>, owned: Arc<std::fs::File>) -> Self {
        Self(ClientStore::load(state_dir.as_ref().to_path_buf(), owned))
    }
}

impl AuthStore {
    pub fn new(
        identities: Identities,
        clients: SharedClients,
        public_url: String,
        mcp_path: String,
        require_resource: bool,
        cimd_enabled: bool,
    ) -> Self {
        Self {
            clients: clients.0,
            tokens: Arc::default(),
            authz: Arc::default(),
            codes: Arc::default(),
            identities,
            public_url,
            mcp_path,
            require_resource,
            cimd: CimdState::shared(),
            cimd_enabled,
            shared: None,
        }
    }

    /// A store for another instance of the same server (see
    /// [`crate::McpServer::sibling`]): its own tokens and pending logins, over
    /// the same client registrations and settings.
    pub fn for_instance(&self, identities: Identities, mcp_path: String) -> Self {
        Self::new(
            identities,
            SharedClients(self.clients.clone()),
            self.public_url.clone(),
            mcp_path,
            self.require_resource,
            self.cimd_enabled,
        )
    }

    /// This store sharing its sessions through `handle`. Crate-internal: the
    /// only way in is `McpServer::with_shared_sessions`, which also builds the
    /// store's `Identities` for it (refusing unknown sessions, capped) before
    /// anything clones them.
    pub(crate) fn with_shared(mut self, handle: SharedHandle) -> Self {
        self.shared = Some(handle);
        self
    }

    /// This store with CIMD switched on or off, and with CIMD state of its own,
    /// so tests do not see each other's flights.
    #[cfg(test)]
    fn with_cimd(mut self, enabled: bool) -> Self {
        self.cimd_enabled = enabled;
        self.cimd = Arc::new(CimdState::new());
        self
    }

    /// The II instance this store serves.
    fn instance(&self) -> &imcp2_core::identities::IiInstance {
        self.identities.instance()
    }

    /// The operational directory the client store persists to — the location
    /// `McpServer::state_dir` reports (single source of truth).
    pub(crate) fn state_dir(&self) -> &Path {
        &self.clients.state_dir
    }

    /// This instance's AS issuer: `{public_url}{mcp_path}` (an RFC 8414 *path
    /// issuer* whenever the router is nested below the root). Every OAuth
    /// endpoint lives under it, at `{issuer}/oauth/*`; the branding endpoints at
    /// `{issuer}/branding*` ([`crate::branding`]) root here too. Also what a
    /// shared server's namespace is derived from, so codes and tokens never
    /// cross instances.
    pub(crate) fn issuer(&self) -> String {
        format!("{}{}", self.public_url, self.mcp_path)
    }

    /// This instance's protected-resource metadata URL (RFC 9728 §3.1),
    /// advertised in the 401 challenge: the path-inserted form for the
    /// resource `{public_url}{mcp_path}`.
    fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource{}", self.public_url, self.mcp_path)
    }

    /// Whether `redirect_uri` is acceptable for `client_id`. A CIMD client (its
    /// `client_id` is an https URL, [`cimd_client_id`], and CIMD is on) must be
    /// on a vetted vendor origin ([`cimd_origin_trusted`]) and is then checked
    /// against its fetched, validated document. A self-describing `imcp2_dcr1.`
    /// id (minted by a node in shared mode, `crate::shared::dcr`) is checked
    /// against the redirect URIs it carries; any other client must hold a
    /// registration in the DCR store. Either way the redirect must match one the
    /// client registered (exactly, or port-agnostically for loopback per RFC 8252
    /// §7.3) AND pass the hosted-redirect allow-list. A DCR match also marks the
    /// registration as recently used (it is about to sign a user in), which is
    /// what keeps it ahead of the store's LRU eviction.
    async fn validate_client(&self, client_id: &str, redirect_uri: &str) -> ClientCheck {
        let Some(cimd_url) = cimd_client_id(client_id).filter(|_| self.cimd_enabled) else {
            // Decoded whether or not this node shares sessions, so a client
            // registered while sharing was on keeps working after it is turned
            // off, or a rollback to a release that decodes these ids (not one
            // from before shared sessions: see `crate::shared::dcr`). It admits
            // nothing open DCR would not: the id only says what the client would
            // have registered, and `redirect_allowed` re-applies the
            // hosted-redirect allow-list. Nothing is stored, so there is no
            // registration to mark as used. An id that does not decode falls
            // through to the store, which does not hold it.
            if let Some(redirect_uris) = crate::shared::dcr::decode_client_id(client_id) {
                return if redirect_allowed(Some(&ClientReg::new(redirect_uris)), redirect_uri) {
                    ClientCheck::Allowed
                } else {
                    ClientCheck::Refused
                };
            }
            return if self.clients.redirect_allowed_for(client_id, redirect_uri).await {
                ClientCheck::Allowed
            } else {
                ClientCheck::Refused
            };
        };
        // The trust policy, BEFORE anything else: a document is fetched from a
        // vetted vendor origin or not at all, so an unauthenticated request naming
        // a stranger's URL costs this server nothing and admits nothing.
        if !cimd_origin_trusted(&cimd_url) {
            // Debug, not info: this runs for every unauthenticated request and
            // carries a caller-chosen URL, so a flood must not be a flood of log lines.
            tracing::debug!(client_id, "refusing a client_id URL off the vendor trust policy");
            return ClientCheck::UntrustedClientOrigin;
        }
        // Allow-list BEFORE any fetch too: a redirect this server would refuse
        // anyway must not cost an outbound request, so even a vetted host is not
        // asked for a document on behalf of a redirect that could never be used.
        if !redirect_uri_permitted(redirect_uri) {
            return ClientCheck::Refused;
        }
        match self.client_metadata_for(client_id, &cimd_url).await {
            Ok(meta) => {
                // The same check a DCR registration gets, over the document's redirects.
                let reg = ClientReg::new(meta.redirect_uris.clone());
                if redirect_allowed(Some(&reg), redirect_uri) {
                    ClientCheck::Allowed
                } else {
                    ClientCheck::Refused
                }
            }
            // Both are logged where the fetch happens (at warn once a minute per
            // vendor); here, per request, only at debug, or a flood of requests
            // for one bad URL would be a flood of log lines.
            Err(CimdError::Invalid(why)) => {
                tracing::debug!(client_id, %why, "client metadata document is invalid");
                ClientCheck::Refused
            }
            Err(CimdError::Unavailable(why)) => {
                tracing::debug!(client_id, %why, "client metadata document unavailable");
                ClientCheck::MetadataUnavailable(why)
            }
        }
    }

    /// The validated metadata document behind a CIMD `client_id`, from the cache
    /// while fresh, else fetched — once, however many requests miss at the same
    /// time, all of which share that one fetch's outcome — under the in-flight
    /// bounds. What is then cached, and for how long, is
    /// [`AuthStore::fetch_and_cache_client_metadata`]'s call.
    async fn client_metadata_for(
        &self,
        key: &str,
        client_id: &url::Url,
    ) -> Result<Arc<ClientMetadata>, CimdError> {
        // `key` is the identifier AS GIVEN — the string the document must repeat,
        // and what the cache and single-flight map are keyed by; `client_id` is
        // it parsed, for the host.
        if let Some(cached) = self.cached_client_metadata(key).await {
            return cached;
        }
        // Single-flight: the first miss for a document fetches it; the others wait
        // for that fetch and take its outcome — a failure or an uncacheable
        // document included, so nobody re-fetches serially behind a slow origin.
        // Without this a popular client's cold start (or a document's expiry)
        // would have every concurrent authorize fetch the same bytes and spend a
        // permit each.
        let flight: Flight = Arc::clone(
            self.cimd.fetching.lock().expect("cimd fetch locks").entry(key.to_owned()).or_default(),
        );
        // Held for as long as this request is in the flight, however it leaves;
        // the last holder out retires the flight ([`FlightGuard`]).
        let _hold = FlightGuard { state: &self.cimd, key, flight: &flight };
        let mut slot = flight.lock().await;
        if let Some(outcome) = slot.as_ref() {
            return outcome.clone();
        }
        // First through the lock: this request fetches — unless a flight that
        // finished between the miss above and here has filled the cache meanwhile
        // — and publishes, for the waiters to read from the handle they hold.
        let outcome = match self.cached_client_metadata(key).await {
            Some(cached) => cached,
            None => self.fetch_and_cache_client_metadata(key, client_id).await,
        };
        // Retire the flight BEFORE publishing, still under its lock, so no request
        // can join it once the outcome is there: a request arriving from here on
        // goes to the cache, or, for an outcome the cache does not hold (a
        // `no-store` document, a transient failure), fetches afresh — never joins
        // this flight to reuse an outcome the origin said not to reuse, or a
        // failure that may be over. Everyone who joined before this reads the
        // outcome from the handle they already hold.
        self.cimd.retire_flight(key, &flight);
        *slot = Some(outcome.clone());
        outcome
    }

    /// The cached outcome for `key`, if one is held and still fresh: the
    /// document, or — a negative entry — why the URL yields none.
    async fn cached_client_metadata(
        &self,
        key: &str,
    ) -> Option<Result<Arc<ClientMetadata>, CimdError>> {
        let cache = self.cimd.cache.read().await;
        let hit = cache.get(key).filter(|hit| hit.expires > Instant::now())?;
        Some(hit.outcome.clone().map_err(CimdError::Invalid))
    }

    /// Fetch, validate and cache the document at `client_id`, under the in-flight
    /// bounds (per host, then overall; an excess request is told to retry, never
    /// queued). A document is cached for as long as [`cimd_ttl`] says — not at all
    /// when its origin forbids reuse; a failure about the URL itself is cached
    /// negatively for [`CIMD_NEGATIVE_TTL`]; a transient failure is not cached.
    async fn fetch_and_cache_client_metadata(
        &self,
        key: &str,
        client_id: &url::Url,
    ) -> Result<Arc<ClientMetadata>, CimdError> {
        let host = host_key(client_id.host_str().unwrap_or_default());
        let Some(_slot) = HostSlot::take(&self.cimd, &host) else {
            return Err(CimdError::Unavailable(format!(
                "too many client metadata fetches in flight for {host}; retry shortly"
            )));
        };
        let Ok(_permit) = self.cimd.inflight.try_acquire() else {
            return Err(CimdError::Unavailable(
                "too many client metadata fetches in flight; retry shortly".into(),
            ));
        };
        let fetched = Instant::now();
        // The one place these are logged at warn — once a minute per vendor, at
        // debug otherwise: with no rate cap, only sampling bounds the log.
        let domain = vetted_domain(&host).unwrap_or_default();
        let (outcome, ttl) = match fetch_and_validate_client_metadata(key).await {
            Ok((meta, ttl)) => (Ok(meta), ttl),
            Err(CimdError::Invalid(why)) => {
                const MSG: &str =
                    "client metadata document is invalid; refusing its client for a minute";
                if self.cimd.warn_permitted(domain) {
                    tracing::warn!(client_id = key, %why, "{MSG}");
                } else {
                    tracing::debug!(client_id = key, %why, "{MSG}");
                }
                (Err(why), CIMD_NEGATIVE_TTL)
            }
            Err(CimdError::Unavailable(why)) => {
                const MSG: &str = "client metadata document unavailable";
                if self.cimd.warn_permitted(domain) {
                    tracing::warn!(client_id = key, %why, "{MSG}");
                } else {
                    tracing::debug!(client_id = key, %why, "{MSG}");
                }
                return Err(CimdError::Unavailable(why));
            }
        };
        if !ttl.is_zero() {
            self.remember_client_metadata(key, outcome.clone(), fetched + ttl).await;
        }
        outcome.map_err(CimdError::Invalid)
    }

    /// Hold `outcome` for `key` until `expires`, making room under
    /// [`CIMD_CACHE_MAX`] first.
    async fn remember_client_metadata(
        &self,
        key: &str,
        outcome: Result<Arc<ClientMetadata>, String>,
        expires: Instant,
    ) {
        let now = Instant::now();
        let mut cache = self.cimd.cache.write().await;
        if cache.len() >= CIMD_CACHE_MAX && !cache.contains_key(key) {
            // Make room: drop what has expired; if that frees nothing, the entry
            // closest to expiry (an LRU stand-in that needs no write per hit).
            cache.retain(|_, c| c.expires > now);
            if cache.len() >= CIMD_CACHE_MAX {
                let victim = cache.iter().min_by_key(|(_, c)| c.expires).map(|(k, _)| k.clone());
                if let Some(victim) = victim {
                    cache.remove(&victim);
                }
            }
        }
        cache.insert(key.to_owned(), CachedClientMetadata { outcome, expires });
    }

    /// The verified principal + session id behind a bearer token, if valid.
    pub async fn session_for_token(&self, token: &str) -> Option<(String, String)> {
        let tokens = self.tokens.read().await;
        let info = tokens.get(token)?;
        (!info.remaining().is_zero()).then(|| (info.principal.clone(), info.session_id.clone()))
    }

    /// Record a connect awaiting its II handshake, bounding the map first
    /// ([`make_room`]): `/oauth/authorize` is unauthenticated, so forgotten
    /// entries go and — if the map is still at the cap — the oldest pending
    /// connect is evicted (a retained expired one before any live one), which
    /// makes an authorize flood churn its own entries out instead of growing the
    /// map (CWE-770). The cap is shared with the session map, whose entries pair
    /// 1:1 with these.
    async fn insert_pending(&self, session_id: String, pending: AuthzPending) {
        let mut authz = self.authz.write().await;
        make_room(
            &mut authz,
            imcp2_core::identities::MAX_PENDING_CONNECTS,
            AuthzPending::retained_for,
        );
        authz.insert(session_id, pending);
    }

    /// The validated `redirect_uri` of the pending, unexpired connect
    /// `session_id`, if there is one. Read-only — it neither consumes nor touches
    /// the entry — so a lookup cannot interfere with the handshake. Branding
    /// ([`crate::branding`]) derives the connector from THIS, the server's record
    /// of what `authorize` validated, and never from anything the (craftable)
    /// connect-link fragment asserts.
    pub(crate) async fn pending_redirect_uri(&self, session_id: &str) -> Option<String> {
        let authz = self.authz.read().await;
        authz
            .get(session_id)
            .filter(|pending| !pending.remaining().is_zero())
            .map(|pending| pending.redirect_uri.clone())
    }

    /// Drop every expired entry from the short-lived OAuth maps, returning how
    /// many went from each. The admission bounds ([`make_room`]) cap these maps at
    /// all times; this is what returns the memory once a burst has passed, so an
    /// abandoned connect, an unexchanged code, or an expired token doesn't linger
    /// for the process's lifetime (CWE-770). Run on the same 60s timer as the
    /// session reaper (`McpServer::spawn_session_reaper`). An expired pending
    /// connect is the one exception that is kept for a while: it goes only once
    /// it has been expired for [`EXPIRED_CONNECT_RETENTION`] (see there for why).
    pub(crate) async fn reap_expired(&self) -> ReapedOauthState {
        let mut reaped = ReapedOauthState::default();
        {
            let mut authz = self.authz.write().await;
            let before = authz.len();
            authz.retain(|_, a| !a.forgotten());
            reaped.pending = before - authz.len();
        }
        {
            let mut codes = self.codes.write().await;
            let before = codes.len();
            codes.retain(|_, c| !c.remaining().is_zero());
            reaped.codes = before - codes.len();
        }
        {
            let mut tokens = self.tokens.write().await;
            let before = tokens.len();
            // A token's lifetime tracks its II grant, so this expires in step
            // with the session the grant belongs to.
            tokens.retain(|_, t| !t.remaining().is_zero());
            reaped.tokens = before - tokens.len();
        }
        if let Some(handle) = &self.shared {
            handle.reap_expired();
        }
        if reaped.any() {
            tracing::debug!(
                pending_connects = reaped.pending,
                codes = reaped.codes,
                tokens = reaped.tokens,
                "reaped expired OAuth state"
            );
        }
        reaped
    }
}

/// What one [`AuthStore::reap_expired`] sweep dropped, per map.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ReapedOauthState {
    /// Pending connects expired for [`EXPIRED_CONNECT_RETENTION`] (an abandoned
    /// `/oauth/authorize`).
    pending: usize,
    /// Authorization codes past [`CODE_TTL`], never exchanged.
    codes: usize,
    /// Access tokens past their grant-tracking TTL.
    tokens: usize,
}

impl ReapedOauthState {
    /// Whether the sweep dropped anything at all (worth a log line).
    fn any(&self) -> bool {
        self.pending + self.codes + self.tokens > 0
    }
}

// ---- Authorization code (poll bridge) ----------------------------------

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    #[serde(default)]
    response_type: Option<String>,
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    scope: Option<String>,
    /// RFC 8707 Resource Indicator: the MCP resource the client is requesting a
    /// token for. Enforced against this instance's issuer (see
    /// [`resource_matches_issuer`] and the check in [`authorize`]) per the MCP
    /// authorization spec, so a token is only ever issued for this resource.
    #[serde(default)]
    resource: Option<String>,
}

/// Whether a client-supplied RFC 8707 `resource` indicator names THIS instance's
/// own MCP resource — its AS issuer, `{public_url}{mcp_path}` (e.g.
/// `https://mcp.internetcomputer.org/mcp`), which is exactly the value published
/// as `resource` in the protected-resource metadata.
///
/// Compared by identifying URL components, so trivial variance still matches
/// (scheme/host case — already lowercased by `url::Url` — an explicit `:443`,
/// one trailing slash), while anything that is not the advertised identifier is
/// refused: a different host, a different instance path (`/mcp` vs `/mcp-beta`),
/// a non-default port, a doubled trailing slash, or a differing query. RFC 8707
/// permits a query, so it is part of the identifier and must match (the issuer
/// carries none); per RFC 8707 §2 a resource indicator is an absolute URI with
/// no fragment and no userinfo, so a fragment-bearing, userinfo-bearing, or
/// unparseable value is refused.
/// Whether `raw`'s authority carries a userinfo component — `user[:pass]@`, or
/// even a bare/empty `@`. `url` normalizes an empty userinfo away before parsing,
/// so [`resource_matches_issuer`] scans the raw string: the authority is the
/// slice between `://` and the first `/`, `?`, or `#`, and a `@` in it is
/// userinfo (a `@` in the path or query is not).
fn raw_authority_has_userinfo(raw: &str) -> bool {
    raw.split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(rest))
        .is_some_and(|authority| authority.contains('@'))
}

fn resource_matches_issuer(resource: &str, issuer: &str) -> bool {
    let (Ok(got), Ok(want)) = (url::Url::parse(resource), url::Url::parse(issuer)) else {
        return false;
    };
    // The advertised resource is a plain absolute URI: no fragment, no userinfo,
    // and none of the ASCII tab/newline/CR that `url` silently strips from
    // ANYWHERE in the input (WHATWG URL). Reject that whitespace first, so
    // stripping can't desync the raw scan from what `url` parsed — e.g.
    // `https:\t//user@host` parses WITH userinfo yet hides the `://` from a
    // literal scan. Then reject userinfo via BOTH the parsed username/password
    // (authoritative for any non-empty userinfo) AND the raw-authority scan (for
    // an EMPTY userinfo `url` erases: `https://@host` → `https://host`).
    if got.fragment().is_some()
        || resource.contains(['\t', '\n', '\r'])
        || !got.username().is_empty()
        || got.password().is_some()
        || raw_authority_has_userinfo(resource)
    {
        return false;
    }
    // Identifying components. Tolerate exactly one trailing slash (`/mcp` vs
    // `/mcp/`) so a doubled slash is still a distinct path; the query is part of
    // the RFC 8707 identifier, so it must match too.
    let norm = |u: &url::Url| {
        (
            u.scheme().to_owned(),
            u.host_str().map(str::to_owned),
            u.port_or_known_default(),
            u.path().strip_suffix('/').unwrap_or(u.path()).to_owned(),
            u.query().map(str::to_owned),
        )
    };
    norm(&got) == norm(&want)
}

/// A single best-effort diagnostic for the "client sent a request we can't
/// process" family of [`authorize`] errors (wrong response_type, missing or
/// unsupported PKCE, an over-long input): the cause is almost always a client
/// that is out of date or misconfigured.
const MALFORMED_DIAGNOSTIC: &str = "Your MCP client sent a request this server can't process. \
    The client may be out of date. Try updating it. If that doesn't help, remove the connector \
    and add it again. Then sign in.";
/// The headline of every [`authorize`] error screen but the "not approved" one.
const SIGNIN_HEADLINE: &str = "We couldn't start your sign-in.";

/// GET /oauth/authorize — the redirect-based entry point. Validates the client
/// and PKCE, records a pending connect, and redirects the browser to II's `/mcp`
/// handshake; II navigates back to our pinned callback page with the delegation.
///
/// This is a FRONT-CHANNEL endpoint: the MCP client opens the user's browser
/// here to start sign-in, and any failure reached before a validated
/// `redirect_uri` cannot be redirected back to the client (OAuth 2.1 forbids
/// sending an error to an unvalidated redirect), so it surfaces to the user
/// directly. Rather than show a raw JSON blob, each such failure goes through
/// [`signin_error`], which serves the on-brand [`error_screen`] to a browser and
/// keeps the RFC-style JSON for a programmatic caller (see [`accepts_html`]). The
/// `headers` are read only for that content negotiation.
pub async fn authorize(
    State(store): State<AuthStore>,
    headers: axum::http::HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    // Only the authorization-code response type is supported.
    match q.response_type.as_deref() {
        Some("code") => {}
        Some(_) => {
            return signin_error(
                &headers,
                StatusCode::BAD_REQUEST,
                "unsupported_response_type",
                "only response_type=code",
                SIGNIN_HEADLINE,
                MALFORMED_DIAGNOSTIC,
            )
        }
        None => {
            return signin_error(
                &headers,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "response_type=code required",
                SIGNIN_HEADLINE,
                MALFORMED_DIAGNOSTIC,
            )
        }
    }
    let client_check = store.validate_client(&q.client_id, &q.redirect_uri).await;
    if let ClientCheck::MetadataUnavailable(_) = &client_check {
        // A CIMD client this server could not verify RIGHT NOW (the cause is
        // logged by `validate_client`): neither a malformed request nor a client
        // to re-add, so say retry. Nothing about the failure is reflected here —
        // the cause quotes the caller-supplied `client_id` URL.
        return signin_error(
            &headers,
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "the client's metadata document could not be fetched",
            SIGNIN_HEADLINE,
            "We couldn't fetch your MCP client's identity document just now. Try again in a \
             moment.",
        );
    }
    if client_check == ClientCheck::UntrustedClientOrigin {
        // A URL `client_id` on an origin that is not a vetted vendor (the trust
        // policy of PR #143), refused before any fetch. Like a hosted redirect
        // off the allow-list, this is an approval gap with a concrete next step,
        // not a malformed request — so the same "not approved" page, or its JSON.
        return if accepts_html(&headers) {
            not_allowlisted_page()
        } else {
            oauth_err(
                StatusCode::FORBIDDEN,
                "invalid_client",
                &format!(
                    "client_id URL is not on a vetted vendor origin; contact {CONTACT} to request \
                     access"
                ),
            )
        };
    }
    if client_check != ClientCheck::Allowed {
        if !redirect_uri_permitted(&q.redirect_uri) {
            // Two distinct failures reach here. A WELL-FORMED hosted `redirect_uri`
            // that simply isn't on the allow-list is an approval gap, not a
            // malformed request: show the browser the dedicated "not approved" page
            // naming the cause and the concrete next step (request access). This
            // covers clients that skip DCR or use a stored-but-disallowed
            // registration (the standard flow is blocked earlier, at
            // `/oauth/register`). The page is static and reflects nothing, so naming
            // the cause leaks nothing. A programmatic caller (no `text/html`) gets
            // the machine-readable JSON.
            if is_wellformed_hosted_redirect(&q.redirect_uri) {
                return if accepts_html(&headers) {
                    not_allowlisted_page()
                } else {
                    oauth_err(StatusCode::FORBIDDEN, "invalid_client",
                        &format!("redirect_uri is not on the hosted-redirect allow-list; contact {CONTACT} to request access"))
                };
            }
            // Otherwise the `redirect_uri` is malformed or ineligible (unparseable,
            // non-https, or userinfo-bearing). That's a client-side request error,
            // not an approval gap, so classify it `invalid_request` and show the
            // generic sign-in error rather than a misleading "request access" page.
            return signin_error(
                &headers,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "redirect_uri must be a valid https or loopback URL",
                SIGNIN_HEADLINE,
                MALFORMED_DIAGNOSTIC,
            );
        }
        // `invalid_client` (not `invalid_request`): the request is well-formed,
        // it's the CLIENT identification that failed — the AS error code the
        // MCP server guide (and RFC 6749's taxonomy) expects here. No redirect:
        // an unvalidated redirect_uri must never receive an error response.
        return signin_error(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "unknown client_id / redirect_uri",
            SIGNIN_HEADLINE,
            "This server doesn't recognize your MCP client. Its registration may have expired. \
             Remove the connector and add it again. Then sign in.",
        );
    }
    // OAuth 2.1: PKCE is required for public clients.
    let Some(code_challenge) = q.code_challenge.clone() else {
        return signin_error(&headers, StatusCode::BAD_REQUEST, "invalid_request",
            "code_challenge (PKCE S256) required", SIGNIN_HEADLINE,
            "Your MCP client's request was missing a required security check (PKCE). The client may \
             be out of date. Try updating it. If that doesn't help, remove the connector and add it again.");
    };
    // `token` only ever verifies S256, so require the method to say so
    // EXPLICITLY. Per RFC 7636 an *omitted* method defaults to `plain` —
    // accepting the omission and then verifying as S256 would hand a
    // spec-strict `plain` client a code it can never exchange.
    if q.code_challenge_method.as_deref() != Some("S256") {
        return signin_error(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_challenge_method=S256 is required",
            SIGNIN_HEADLINE,
            "Your MCP client's request used an unsupported PKCE method (only S256 is supported). \
             The client may be out of date. Try updating it. If that doesn't help, remove the \
             connector and add it again.",
        );
    }
    // Bound what the pending connect will hold (see [`MAX_CLIENT_STATE_LEN`]),
    // here, before the session is minted and the connect recorded, so a refusal
    // leaves neither behind. A challenge of any other shape could never pass
    // `/oauth/token`, so refusing it now only spares the user an II sign-in that
    // was bound to fail.
    if !is_s256_challenge(&code_challenge) {
        return malformed_challenge(&headers);
    }
    if let Some(state) = q.state.as_deref().filter(|s| s.len() > MAX_CLIENT_STATE_LEN) {
        return signin_error(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("state is too long ({} bytes, max {MAX_CLIENT_STATE_LEN})", state.len()),
            SIGNIN_HEADLINE,
            MALFORMED_DIAGNOSTIC,
        );
    }
    if q.redirect_uri.len() > MAX_AUTHORIZE_REDIRECT_URI_LEN {
        return signin_error(
            &headers,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!(
                "redirect_uri is too long ({} bytes, max {MAX_AUTHORIZE_REDIRECT_URI_LEN})",
                q.redirect_uri.len()
            ),
            SIGNIN_HEADLINE,
            MALFORMED_DIAGNOSTIC,
        );
    }
    // RFC 8707 Resource Indicators (MCP authorization): a token must only be
    // issued for THIS instance, so refuse a `resource` that names any other
    // server — the MCP spec requires the authorization server to bind tokens to
    // the requested resource. Each leg (here and /oauth/token) validates
    // independently against this instance's own issuer; with exactly one valid
    // resource per instance, that is equivalent to binding it into the code and
    // re-checking, without the extra state. Whether a MISSING `resource` is
    // tolerated is the `require_resource` policy: strict refuses it (closing the
    // confused-deputy for clients that never send one), lenient accepts it for
    // clients predating RFC 8707.
    match q.resource.as_deref() {
        Some(resource) if resource_matches_issuer(resource, &store.issuer()) => {}
        Some(_) => {
            return signin_error(&headers, StatusCode::BAD_REQUEST, "invalid_target",
                "the `resource` does not identify this MCP server (RFC 8707)", SIGNIN_HEADLINE,
                "Your MCP client requested sign-in for a different server than this one. Update your \
                 client or reconnect; if you were connecting a third-party tool, check that it's the \
                 one you intended.");
        }
        None if store.require_resource => {
            tracing::warn!("refusing an authorize with no RFC 8707 `resource` (strict mode)");
            return signin_error(&headers, StatusCode::BAD_REQUEST, "invalid_request",
                "the `resource` parameter is required (RFC 8707)", SIGNIN_HEADLINE,
                "Your MCP client didn't say which server it's signing in to (the RFC 8707 `resource` \
                 parameter). The client may be out of date. Try updating it, then reconnect.");
        }
        None => {}
    }

    // Shared mode: the whole pending connect rides in the sealed cookie
    // instead of this node's memory, so redeem may land on any node.
    if let Some(handle) = &store.shared {
        return shared_flow::start_connect(&store, handle, &headers, &q, &code_challenge);
    }

    let session_id = format!("sess-{}", Uuid::new_v4());
    // Mint this connect's registration key `X` FIRST (before recording anything):
    // it is the step that can be refused when the session map is at capacity, and
    // doing it first means a refusal leaves no pending connect behind. `pub(X)`
    // then rides the II link, toward which II builds the registration chain
    // (`P_reg -> Y -> X`, the last hop browser-signed to `X`).
    let reg_pubkey = match store.identities.registration_pubkey_b64(&session_id).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!("refusing a connect: {e}");
            return signin_error(
                &headers,
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "the server is at capacity for sessions; retry shortly",
                SIGNIN_HEADLINE,
                "This server is busy right now, so it couldn't start a new sign-in. Wait a moment \
                 and try again.",
            );
        }
    };
    // Bind this browser to the flow (the `sid` cookie, set now and required at
    // `/oauth/connect/redeem`). The `state` alone can't prove the redeeming
    // browser is the initiator (it's echoed to the client). The cookie proves
    // *initiator*; the fragment-delivered delegation proves *consenter*; requiring
    // both closes the split-browser injection.
    let cookie = format!("bind-{}", Uuid::new_v4());
    store
        .insert_pending(
            session_id.clone(),
            AuthzPending {
                client_id: q.client_id.clone(),
                redirect_uri: q.redirect_uri.clone(),
                client_state: q.state.clone().unwrap_or_default(),
                code_challenge: Some(code_challenge),
                cookie: cookie.clone(),
                created: tokio::time::Instant::now(),
                code: None,
                redeeming: false,
            },
        )
        .await;

    // Redirect the browser to this instance's II handshake, setting the binding
    // cookie (see [`connect_set_cookie`] for its attributes).
    let set_cookie = connect_set_cookie(&store, &cookie, CONNECT_TTL).expect("valid cookie");
    let ii_url = ii_mcp_url(&store, &session_id, &reg_pubkey);
    // Redirect the consenting browser to the II connect link with a real HTTP
    // 302 (`Location`). The link's params ride in the URL fragment
    // (`#callback=…&state=…&registration_key=…`); modern browsers preserve a
    // fragment present in a `Location` header (RFC 9110 §10.2.2), and the fragment
    // never goes on the wire, so II's frontend reads it from `location.hash`, with
    // one fewer interposition point than a script-driven hop, and this outbound 302
    // hop to II needs no JS (the pinned callback page that later reads the fragment
    // does). `redirect_302` also sets `Referrer-Policy: no-referrer` (the
    // authorize query carries only non-secret OAuth params, so that is tidiness,
    // not a leak fix).
    let mut resp = redirect_302(&ii_url);
    resp.headers_mut().insert(axum::http::header::SET_COOKIE, set_cookie);
    resp
}

/// The refusal of a `code_challenge` that is not an S256 digest: it could never
/// pass `/oauth/token`, so refusing it at authorize only spares the user an II
/// sign-in that was bound to fail.
fn malformed_challenge(headers: &axum::http::HeaderMap) -> Response {
    signin_error(
        headers,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "code_challenge must be an unpadded base64url SHA-256 digest (RFC 7636 S256)",
        SIGNIN_HEADLINE,
        "Your MCP client's request carried a malformed security check (PKCE). The client may \
         be out of date. Try updating it. If that doesn't help, remove the connector and add \
         it again.",
    )
}

/// The `Set-Cookie` value that sets our binding cookie to `value` for
/// `max_age` (zero clears it). II navigates back to our pinned callback page
/// once it certifies the delegation; SameSite=Lax lets the cookie ride that
/// top-level cross-site GET back to us. Scoped to this instance: by name over
/// HTTPS, by its OAuth subtree (`{mcp_path}/oauth`) over plain HTTP. `Secure`
/// only when served over HTTPS (production always
/// is): a `Secure` cookie is dropped by browsers over plain HTTP, which would
/// break the initiator check for local `http://localhost` development.
/// `McpServer::new` normalizes `public_url` to a lowercase-scheme origin, but
/// compare case-insensitively so this stays correct for a directly-built store
/// too. `None` only if the configured mount path holds bytes no header may.
///
/// Over HTTPS the cookie is a `__Host-` cookie ([`connect_cookie_name`]): the
/// browser accepts that name only host-only (no `Domain`), `Secure`, `Path=/`
/// and set by this HTTPS origin, so a same-named cookie planted by a sibling
/// subdomain or a plaintext response cannot exist, and nothing else is read.
fn connect_set_cookie(
    store: &AuthStore,
    value: &str,
    max_age: Duration,
) -> Option<axum::http::HeaderValue> {
    let name = connect_cookie_name(store);
    let (path, secure) = if is_https(store) {
        ("/".to_string(), "; Secure")
    } else {
        (format!("{}/oauth", store.mcp_path), "")
    };
    let set_cookie = format!(
        "{name}={value}; Path={path}; Max-Age={}; HttpOnly{secure}; SameSite=Lax",
        max_age.as_secs(),
    );
    axum::http::HeaderValue::from_str(&set_cookie).ok()
}

/// Whether this instance is served over HTTPS (its `public_url` scheme).
fn is_https(store: &AuthStore) -> bool {
    store
        .public_url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
}

/// This instance's binding cookie name. Over plain HTTP (local development),
/// [`CONNECT_COOKIE`], kept apart from a sibling instance by its `Path`. Over
/// HTTPS, `__Host-` + [`CONNECT_COOKIE`] + the mount path, `/` as `.` and any
/// other byte outside `[A-Za-z0-9_-]` as `%XX` (an injective, token-safe
/// spelling): a `__Host-` cookie must have `Path=/`, so the instances sharing
/// an origin (`/mcp`, `/mcp-beta`) are kept apart by name instead.
pub(crate) fn connect_cookie_name(store: &AuthStore) -> String {
    if !is_https(store) {
        return CONNECT_COOKIE.to_string();
    }
    let mut name = format!("__Host-{CONNECT_COOKIE}");
    for b in store.mcp_path.bytes() {
        match b {
            b'/' => name.push('.'),
            b if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' => name.push(b as char),
            b => name.push_str(&format!("%{b:02X}")),
        }
    }
    name
}

/// Extract this instance's binding cookie value from a request's `Cookie`
/// header (only the exact name [`connect_cookie_name`] gives).
fn connect_cookie(store: &AuthStore, headers: &axum::http::HeaderMap) -> Option<String> {
    let name = connect_cookie_name(store);
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// The digest a minted code is bound to: of the delegation whose redemption
/// minted it. A replay of the redeem gets that code again only by presenting
/// the same delegation, so the `state` and cookie (both known to whoever
/// started the connect) are not enough to collect a code someone else's
/// consent produced.
fn delegation_digest(delegation: &str) -> [u8; 32] {
    Sha256::digest(delegation.as_bytes()).into()
}

/// A 302 to the II connect link — the outbound top-level hop from `authorize`. A
/// `Location` fragment (the link's `#callback=…`) is preserved by modern browsers
/// (RFC 9110 §10.2.2) and never sent on the wire, so II reads it from
/// `location.hash`. Sets `Referrer-Policy: no-referrer` (tidiness — the authorize
/// query carries only non-secret OAuth params).
fn redirect_302(url: &str) -> Response {
    let mut resp =
        (StatusCode::FOUND, [(axum::http::header::LOCATION, url.to_string())]).into_response();
    resp.headers_mut().insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn build_redirect(redirect_uri: &str, code: &str, client_state: &str, iss: &str) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut r = format!("{redirect_uri}{sep}code={}", urlencoding::encode(code));
    if !client_state.is_empty() {
        r.push_str(&format!("&state={}", urlencoding::encode(client_state)));
    }
    // RFC 9207: name the issuer on the authorization response so the client can
    // detect an authorization-server mix-up before redeeming the code. Emitted on
    // every success redirect and advertised via
    // `authorization_response_iss_parameter_supported` in the AS metadata; the value
    // is byte-for-byte the metadata `issuer` (clients compare it by exact string).
    r.push_str(&format!("&iss={}", urlencoding::encode(iss)));
    r
}

/// Build an instance's II `/mcp` connect link for a connection. Everything is in
/// the URL fragment (never sent to II's servers): this instance's callback on our
/// origin, the single-use `state` (= session id), the requested grant `ttl` in
/// SECONDS, and `registration_key` — this connect's registration public key
/// `pub(X)` (DER, base64url), toward which II builds the registration chain
/// `P_reg -> Y -> X` (param name per dfinity/internet-identity#4093; its presence
/// selects the connect flow). II navigates the tab back to `callback` — validated
/// against our [`AUTH_CALLBACKS_WELL_KNOWN`] allow-list (#4091) — with the
/// delegation in the fragment; that callback page is our sole fragment reader
/// ([`connect_callback_page`]). No `priv(X)` is ever put in the link — only its
/// public half.
fn ii_mcp_url(store: &AuthStore, session_id: &str, reg_pubkey_b64: &str) -> String {
    iiconnect::ii_mcp_url(
        &store.instance().ii_url,
        &connect_callback_url(store),
        session_id,
        GRANT_TTL_SECS,
        reg_pubkey_b64,
    )
}
// ---- Callback allow-list (II #4091) ---------------------------------------

/// An instance's connect-callback URL — the single source of truth used BOTH in
/// the II link fragment and in the [`auth_callbacks`] allow-list, so the two
/// can never drift: II matches them by exact string equality (no
/// normalization, no case/slash slack).
fn connect_callback_url(store: &AuthStore) -> String {
    format!("{}/oauth/connect/callback", store.issuer())
}

/// GET /.well-known/ii-auth-callbacks — declare every instance's connect
/// callback (II #4091 validates every connect against this list; the path is
/// origin-global, so one document covers both instances).
/// Served with CORS (II's frontend fetches it cross-origin) and well under
/// II's 8 KB cap.
pub async fn auth_callbacks(State(stores): State<Vec<AuthStore>>) -> Response {
    let callbacks: Vec<String> = stores.iter().map(connect_callback_url).collect();
    let mut resp = Json(json!({ "callbacks": callbacks })).into_response();
    // Fail-closed, exact-match infrastructure must never be served stale: II's
    // fetch is `cache: no-store` on ITS side, but an intermediary (CDN/proxy)
    // could still cache our response — after a callback-path change that would
    // break every connect until the cache expired. Forbid caching explicitly.
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

// ---- Connect callback page + redeem -------------------------------------

/// GET /oauth/connect/callback — the **pinned callback page**. II navigates the
/// consenting browser here with the canister-signed delegation in the URL
/// fragment. This page is the SOLE reader of that fragment: it reads
/// `location.hash` entirely client-side, POSTs it (with the connect cookie) to
/// [`connect_redeem`], strips it from the address bar, then navigates to the
/// redirect the backend returns. It never writes any fragment/query value into
/// the DOM (no reflection), and ships a strict CSP.
pub async fn connect_callback_page(State(store): State<AuthStore>) -> Response {
    pinned_callback_page(&store.mcp_path)
}

/// The strict-CSP pinned callback page (rendered by
/// [`iiconnect::pinned_callback_page`], which binds a fresh nonce into the CSP
/// and both inline blocks), wrapped into a Response with this deployment's
/// redeem URL and the non-CSP hardening headers.
fn pinned_callback_page(prefix: &str) -> Response {
    let page = iiconnect::pinned_callback_page(&format!("{prefix}/oauth/connect/redeem"), CONTACT);
    let mut resp = Html(page.html).into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_str(&page.csp).expect("valid CSP"),
    );
    h.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(axum::http::header::X_FRAME_OPTIONS, axum::http::HeaderValue::from_static("DENY"));
    resp
}

/// Where users are pointed for a sign-in problem: rejected MCP clients are told
/// here to request allow-listing (`/oauth/register` JSON `error_description` and
/// the [`not_allowlisted_page`]), and every other browser-facing sign-in/handshake
/// error asks the user to report it here (via [`error_screen`] and the pinned
/// callback page's contact line). One address, so a user always has a clear next
/// step rather than an opaque failure.
const CONTACT: &str = "mcp@dfinity.org";

/// HTML shell for the browser-facing error screens, a real `.html` asset (compiled
/// in via `include_str!`, no runtime file I/O). It reuses the pinned callback
/// page's self-contained shell (`assets/connect.css`, the inlined logo) but
/// carries no script. Rendered by [`error_screen`], which splices in
/// `__NONCE__`/`__CSS__`/`__LOGO__` plus the `__TITLE__`/`__HEADLINE__`/`__DETAIL__`/
/// `__HINT__` text; every text value is a compiled-in constant at the call site
/// (never a request value), so no request input is ever reflected into the markup.
const CONNECT_ERROR_HTML: &str = include_str!("assets/connect-error.html");

/// The tab title used by every generic `/oauth/authorize` error screen.
const SIGNIN_ERROR_TITLE: &str = "Sign-in error";

/// Whether the request explicitly accepts an HTML response — i.e. it comes from a
/// browser. This is a coarse browser-vs-machine split, NOT a full preference
/// ranking: it does not weigh `text/html`'s q-value against JSON's, only whether
/// `text/html` is an acceptable type at all. That is deliberate — a browser always
/// lists `text/html` as acceptable, so treating any acceptable `text/html` as "serve
/// the screen" is enough. `/oauth/authorize` is a front-channel endpoint reached by
/// top-level navigation, so a browser gets the friendly [`error_screen`], while a
/// programmatic OAuth caller (`Accept: application/json`, `*/*`, or no `Accept` at
/// all) keeps the machine-readable JSON: the machine default is JSON.
///
/// The `Accept` header is parsed as media ranges rather than substring-matched:
/// media types are case-insensitive (RFC 9110 §12.5.1), and a `;q=0` parameter
/// marks a type as *not* acceptable (§12.4.2), so `text/html;q=0, application/json`
/// correctly stays on JSON and `TEXT/HTML` is still recognized. A wildcard
/// (`text/*`, `*/*`) does NOT opt into HTML — only an explicit `text/html` does,
/// keeping the JSON default for anything that isn't unambiguously a browser.
fn accepts_html(headers: &axum::http::HeaderMap) -> bool {
    let Some(accept) = headers.get(axum::http::header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    accept.split(',').any(|range| {
        let mut parts = range.split(';').map(str::trim);
        if !parts.next().is_some_and(|media| media.eq_ignore_ascii_case("text/html")) {
            return false;
        }
        // Acceptable unless an explicit `q=0` (any spelling: `0`, `0.0`, `0.000`).
        // A malformed or absent q-value leaves the range acceptable.
        !parts.any(|param| {
            param.split_once('=').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("q")
                    && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
            })
        })
    })
}

/// The always-present "report it" line for a sign-in/handshake error screen. The
/// contact renders as a `mailto:` link (a top-level navigation, unaffected by the
/// page's strict resource CSP). The address is the compiled-in [`CONTACT`], never
/// a request value.
fn contact_report_hint() -> String {
    format!("If this error is unexpected, please contact <a href=\"mailto:{CONTACT}\">{CONTACT}</a> to report it.")
}

/// Render one of the shared browser-facing error screens
/// (`assets/connect-error.html`). Every text slot — the tab `title`, the
/// `headline`, the `detail` (a best-effort diagnostic), and the `hint` (typically
/// the [`contact_report_hint`]) — is a compiled-in constant at the call site, so
/// the page reflects nothing and can't be turned into a content-injection surface;
/// `detail`/`hint` may carry trusted inline markup (e.g. the `mailto:` link). No
/// script on the page, so no `script-src`; the only inline is the nonce'd
/// `<style>`, everything else is denied (`default-src 'none'`), and framing is
/// refused so the page can't be embedded for UI redress.
fn error_screen(
    status: StatusCode,
    title: &str,
    headline: &str,
    detail: &str,
    hint: &str,
) -> Response {
    let nonce = iiconnect::csp_nonce();
    let html = CONNECT_ERROR_HTML
        .replace("__NONCE__", &nonce)
        .replace("__CSS__", iiconnect::CONNECT_PAGE_CSS)
        .replace("__LOGO__", iiconnect::CONNECT_LOGO_SVG)
        .replace("__TITLE__", title)
        .replace("__HEADLINE__", headline)
        .replace("__DETAIL__", detail)
        .replace("__HINT__", hint);
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; img-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'"
    );
    let mut resp = (status, Html(html)).into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_str(&csp).expect("valid CSP"),
    );
    h.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(axum::http::header::X_FRAME_OPTIONS, axum::http::HeaderValue::from_static("DENY"));
    resp
}

/// A browser-facing `/oauth/authorize` failure: serve the on-brand [`error_screen`]
/// (headline + best-effort `diagnostic` + the [`contact_report_hint`]) to a browser,
/// or the RFC-style JSON (`error`/`desc`) to a programmatic caller (see
/// [`accepts_html`]). Used for every authorize error that can't be redirected back
/// to the client.
fn signin_error(
    headers: &axum::http::HeaderMap,
    status: StatusCode,
    error: &str,
    desc: &str,
    headline: &str,
    diagnostic: &str,
) -> Response {
    if accepts_html(headers) {
        error_screen(status, SIGNIN_ERROR_TITLE, headline, diagnostic, &contact_report_hint())
    } else {
        oauth_err(status, error, desc)
    }
}

/// The friendly, browser-facing rejection for a client whose `redirect_uri` is
/// not on the hosted-redirect allow-list ([`redirect_uri_permitted`]). A real
/// browser reaches `/oauth/authorize` by top-level navigation, so a terse JSON
/// `invalid_client` renders as a raw error blob; this serves an on-brand page
/// that names the cause and points the vendor at [`CONTACT`]. Static and
/// non-reflecting: no query or redirect value is interpolated, so it can't be
/// turned into a content-injection or open-redirect surface. `403 Forbidden`: the
/// request is understood but refused by policy. Unlike the generic sign-in error,
/// this is an EXPECTED, actionable rejection, so its hint gives the concrete next
/// step (request access) rather than the "report it" line.
fn not_allowlisted_page() -> Response {
    error_screen(
        StatusCode::FORBIDDEN,
        "MCP client not approved",
        "This MCP client isn't approved yet.",
        "This server only accepts approved MCP clients. Yours isn't on the allow-list yet.",
        &format!(
            "To request access, email <a href=\"mailto:{CONTACT}\">{CONTACT}</a>. Tell us the name \
             of your MCP client or AI chatbot."
        ),
    )
}

// What the pinned page shows when a redeem is refused, one line each, shared by
// the per-process and the shared redeem so the two read the same.
const REDEEM_UNKNOWN: &str =
    "This connect request is unknown or already used. Restart from your client.";
const REDEEM_EXPIRED: &str = "This connect request has expired. Restart from your client.";
const REDEEM_OTHER_BROWSER: &str =
    "This sign-in started in a different browser. Restart from your client.";
const REDEEM_UNREADABLE: &str = "We couldn't read the sign-in response. Restart from your client.";
const REDEEM_IN_PROGRESS: &str = "This connect request is already being processed. Wait a moment. \
                                  If nothing happens, restart from your client.";
const REDEEM_GONE: &str = "This connect request is no longer available. Restart from your client.";

/// Reserve the authorization code for `state` once its redemption succeeded,
/// under the `authz` lock: the code an earlier attempt already minted, else
/// `fresh` (`true` = newly minted, still to be recorded in `codes`). Leaves the
/// connect's `redeeming` mark to the [`RedemptionClaim`] that set it: once a code
/// is recorded, that code is what a later claim gets.
///
/// Not refused for being past [`CONNECT_TTL`]: the TTL bounds when a redemption
/// may START (the gate, and [`claim_redemption`] under the lock), and one that
/// started in time has done its work by now. It consented in time, and II has
/// just registered its session key, replacing the user's previous MCP session.
/// Refusing the code here would leave the user with neither. Nor can it bind
/// the code to a dead session: `imcp2-core` records the registration only on
/// the session holding the key II registered, and fails the redemption, before
/// it gets here, when that session was reaped or evicted mid-call.
///
/// Refused only when the connect itself is gone: evicted at the cap, or swept
/// once it has been expired for [`EXPIRED_CONNECT_RETENTION`]. That refusal
/// also discards the session the registration just granted
/// ([`Identities::discard_session`]): no code will ever reach it, and with a
/// grant recorded nothing else would drop it before the grant expired.
async fn reserve_code(
    store: &AuthStore,
    state: &str,
    fresh: String,
    delegation: [u8; 32],
) -> Result<(String, bool), &'static str> {
    if let Some(a) = store.authz.write().await.get_mut(state) {
        return Ok(match &a.code {
            Some((existing, _)) => (existing.clone(), false),
            None => {
                a.code = Some((fresh.clone(), delegation));
                (fresh, true)
            }
        });
    }
    // Outside the `authz` lock: the session map has its own.
    store.identities.discard_session(state).await;
    Err(REDEEM_GONE)
}

/// A JSON error the pinned page reads and displays.
fn redeem_err(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

/// Outcome of the atomic single-flight claim on a connect's redemption.
enum RedeemClaim {
    /// Won the claim: this request runs the (only) in-flight redemption attempt.
    /// The claim is held for as long as the returned [`RedemptionClaim`] lives.
    Claimed(RedemptionClaim),
    /// A previous attempt already finished — its code (returned again, idempotent)
    /// and the [`delegation_digest`] it was minted for.
    Existing(String, [u8; 32]),
    /// Another attempt is mid-flight right now (a double-submit lost the race).
    InProgress,
    /// The connect is past [`CONNECT_TTL`]: no new attempt may start on it.
    Expired,
    /// The pending connect vanished (expiry sweep / restart).
    Vanished,
}

/// Atomically claim the right to run this connect's redemption: under one write
/// lock, return any already-minted code, refuse if an attempt is mid-flight, else
/// mark the entry as redeeming. This serializes the `mcp_register_v2` call per
/// connect — a page double-submit can't fire two concurrent redemptions. (II
/// would tolerate the race — within its 5-minute lifetime the delegation
/// redeems repeatedly, and a retry with the same `S` just re-binds it — but one
/// deterministic attempt is strictly better than racing two.) A won claim comes
/// back as a [`RedemptionClaim`], which gives it back when dropped.
async fn claim_redemption(store: &AuthStore, state: &str) -> RedeemClaim {
    let mut authz = store.authz.write().await;
    let Some(a) = authz.get_mut(state) else {
        return RedeemClaim::Vanished;
    };
    if let Some((code, minted_for)) = &a.code {
        return RedeemClaim::Existing(code.clone(), *minted_for);
    }
    if a.redeeming {
        return RedeemClaim::InProgress;
    }
    // Rechecked under the lock: the gate's snapshot can predate the TTL, and the
    // TTL is what bounds when a redemption may start. One that starts here runs
    // to completion, code included (see `reserve_code`).
    if a.remaining().is_zero() {
        return RedeemClaim::Expired;
    }
    a.redeeming = true;
    RedeemClaim::Claimed(RedemptionClaim {
        authz: Arc::clone(&store.authz),
        state: state.to_owned(),
        held: true,
    })
}

/// A won redemption claim, given back so a genuine retry can proceed — by
/// [`Self::release`] on a path that answers, and otherwise when dropped. The
/// drop covers every way out of [`connect_redeem`], including the one no code
/// after an `.await` can see: the request future being dropped while
/// `mcp_register_v2` is in flight, which is what happens when the browser
/// disconnects or a fronting proxy times the request out. Releasing only on the
/// error path missed that case, and the connect then stayed marked `redeeming`
/// until it expired, so every retry was turned away as "already being
/// processed". Releasing after a success is harmless: the minted `code` is what
/// [`claim_redemption`] returns first.
struct RedemptionClaim {
    authz: Arc<RwLock<HashMap<String, AuthzPending>>>,
    state: String,
    /// Whether the claim still needs giving back; [`Self::release`] clears it.
    held: bool,
}

impl RedemptionClaim {
    /// Give the claim back now, waiting for the lock, so that by the time the
    /// caller answers, a retry the answer prompts finds the connect free. (A
    /// drop can't wait, and may leave the release to the runtime for a moment.)
    async fn release(mut self) {
        clear_redeeming(&mut *self.authz.write().await, &self.state);
        self.held = false;
    }
}

impl Drop for RedemptionClaim {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        // `Drop` cannot await the tokio lock. Take it if it is free, which it
        // normally is (nothing holds it across an `.await`); otherwise hand the
        // release to the runtime, which runs it once the holder lets go. A claim
        // can't be won in between: the entry still reads `redeeming` until then.
        if let Ok(mut authz) = self.authz.try_write() {
            clear_redeeming(&mut authz, &self.state);
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (authz, state) = (Arc::clone(&self.authz), std::mem::take(&mut self.state));
            runtime.spawn(async move { clear_redeeming(&mut *authz.write().await, &state) });
        }
    }
}

/// Mark the pending connect `state` as no longer mid-redemption.
fn clear_redeeming(authz: &mut HashMap<String, AuthzPending>, state: &str) {
    if let Some(a) = authz.get_mut(state) {
        a.redeeming = false;
    }
}

/// POST /oauth/connect/redeem — the pinned page POSTs the fragment here. Verifies
/// the browser is the connect INITIATOR (the `sid` cookie), then redeems the
/// delegation via [`Identities::redeem_registration_delegation`] — which is BOTH
/// the consenter proof (fragment-delivered only to the consenting browser) and
/// proof of registration (synchronous, so no separate liveness probe is needed) —
/// and mints the PKCE-bound authorization code, returning the client redirect for
/// the page to navigate to.
pub async fn connect_redeem(
    State(store): State<AuthStore>,
    headers: axum::http::HeaderMap,
    Json(body): Json<RedeemBody>,
) -> Response {
    // Shared mode: the connect is in the sealed cookie, not in `authz`.
    if let Some(handle) = &store.shared {
        return shared_flow::redeem(&store, handle, &headers, body).await;
    }
    // Snapshot the pending connect without holding the lock across the network.
    let snap = {
        let authz = store.authz.read().await;
        authz.get(&body.state).map(|a| {
            (
                a.remaining().is_zero(),
                a.cookie.clone(),
                a.client_id.clone(),
                a.redirect_uri.clone(),
                a.client_state.clone(),
                a.code_challenge.clone(),
            )
        })
    };
    let Some((expired, cookie, client_id, redirect_uri, client_state, code_challenge)) = snap
    else {
        return redeem_err(REDEEM_UNKNOWN);
    };
    if expired {
        return redeem_err(REDEEM_EXPIRED);
    }
    // Initiator proof: only the browser that STARTED this connect (holding the
    // `sid` cookie) may redeem. In the confused-deputy path the delegation lands
    // in the honest page in the VICTIM's browser, whose cookie does not match the
    // one `X` was bound to, so this aborts (see the design's security argument).
    if connect_cookie(&store, &headers).as_deref() != Some(cookie.as_str()) {
        return redeem_err(REDEEM_OTHER_BROWSER);
    }
    // Issuer for the RFC 9207 `iss` on every redirect below (byte-identical to the
    // AS metadata `issuer`).
    let iss = store.issuer();
    let delegation = delegation_digest(&body.delegation);
    // Decode the fragment delegation (agent-js DelegationChain JSON, II #4093)
    // before claiming, so a malformed delivery never occupies the single-flight
    // slot. No consent values are parsed: they're not in the fragment (II
    // captured them at prepare and recovers them from caller() == P_reg).
    let (user_key, chain) = match iiconnect::parse_registration_delegation(&body.delegation) {
        Ok(v) => v,
        Err(e) => return redeem_err(&format!("{REDEEM_UNREADABLE} ({e})")),
    };
    // Single-flight: atomically claim this connect's redemption so a double-submit
    // can't fire two concurrent mcp_register_v2 calls (and a request racing a
    // just-finished attempt gets that attempt's code instead of redeeming again).
    // Held until this handler gives it back or ends, or is dropped mid-redemption;
    // dropping it gives the claim back too.
    let claim = match claim_redemption(&store, &body.state).await {
        RedeemClaim::Claimed(claim) => claim,
        // Idempotent, but only for the delegation that minted the code: the
        // `state` and cookie alone are known to whoever started the connect.
        RedeemClaim::Existing(code, minted_for) => {
            if minted_for != delegation {
                return redeem_err(REDEEM_GONE);
            }
            let redirect = build_redirect(&redirect_uri, &code, &client_state, &iss);
            return Json(json!({ "redirect": redirect })).into_response();
        }
        RedeemClaim::InProgress => return redeem_err(REDEEM_IN_PROGRESS),
        RedeemClaim::Expired => return redeem_err(REDEEM_EXPIRED),
        RedeemClaim::Vanished => return redeem_err(REDEEM_GONE),
    };
    // Redeem: build a DelegatedIdentity from priv(X) + the chain and make one
    // authenticated mcp_register_v2 call. Success proves consent AND registration.
    match store.identities.redeem_registration_delegation(&body.state, user_key, chain).await {
        Ok(outcome) => {
            tracing::info!(
                state = %body.state,
                expiration_ns = outcome.expiration_ns,
                permissions = ?outcome.permissions,
                "registration delegation redeemed"
            );
        }
        Err(e) => {
            // Free the claim before answering, so a genuine retry can attempt
            // redemption again.
            claim.release().await;
            return redeem_err(&e);
        }
    }
    // Mint the PKCE-bound code (idempotent): reserve under the `authz` lock,
    // insert into `codes` only after releasing it (consistent lock order with
    // `token_authorization_code`).
    let fresh = format!("mcp-code-{}", Uuid::new_v4());
    let (code, newly_minted) = match reserve_code(&store, &body.state, fresh, delegation).await {
        Ok(reserved) => reserved,
        Err(msg) => return redeem_err(msg),
    };
    if newly_minted {
        let mut codes = store.codes.write().await;
        make_room(&mut codes, MAX_CODES, CodeGrant::remaining);
        codes.insert(
            code.clone(),
            CodeGrant {
                client_id,
                code_challenge,
                session_id: body.state.clone(),
                created: Instant::now(),
            },
        );
    }
    tracing::info!(session_id = %body.state, "grant confirmed via registration delegation; issued authorization code");
    Json(json!({ "redirect": build_redirect(&redirect_uri, &code, &client_state, &iss) }))
        .into_response()
}

// ---- Token: exchange an authorization code ------------------------------

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code_verifier: Option<String>,
    /// RFC 8707 Resource Indicator, repeated from the authorization request and
    /// enforced in [`token_authorization_code`] against this instance's issuer,
    /// so the issued token is bound to this resource.
    #[serde(default)]
    resource: Option<String>,
}

/// POST /oauth/token — the `authorization_code` grant (the only grant we support;
/// the RFC 8628 device grant was dropped).
pub async fn token(State(store): State<AuthStore>, Form(req): Form<TokenForm>) -> Response {
    match req.grant_type.as_str() {
        "authorization_code" => token_authorization_code(store, req).await,
        _ => oauth_err(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only authorization_code is supported",
        ),
    }
}

async fn token_authorization_code(store: AuthStore, req: TokenForm) -> Response {
    // RFC 8707: refuse a token request whose `resource` names a different MCP
    // server than this one (mirrors the check in `authorize`). Done before the
    // code is consumed below, so a spurious/foreign request can't burn a valid
    // pending code. A missing `resource` is refused under the strict
    // `require_resource` policy, else accepted (clients predating RFC 8707).
    match req.resource.as_deref() {
        Some(resource) if resource_matches_issuer(resource, &store.issuer()) => {}
        Some(_) => {
            return oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "the `resource` does not identify this MCP server (RFC 8707)",
            );
        }
        None if store.require_resource => {
            tracing::warn!("refusing a token request with no RFC 8707 `resource` (strict mode)");
            return oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the `resource` parameter is required (RFC 8707)",
            );
        }
        None => {}
    }
    // A shared-mode code (`imcp2_ac1.…`) on a server that shares its sessions;
    // anywhere else it is just a code `codes` does not hold.
    if let Some(handle) = store.shared.as_ref().filter(|_| shared_flow::is_shared_code(&req.code)) {
        return shared_flow::token(&store, handle, &req).await;
    }
    let grant = match store.codes.write().await.remove(&req.code) {
        Some(g) if !g.remaining().is_zero() => g,
        Some(_) => return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "code expired"),
        None => return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code"),
    };
    if !req.client_id.is_empty() && req.client_id != grant.client_id {
        return oauth_err(StatusCode::BAD_REQUEST, "invalid_client", "client_id mismatch");
    }
    // Enforce PKCE (a challenge is always stored by `authorize`).
    if let Some(challenge) = &grant.code_challenge {
        let verifier = match &req.code_verifier {
            Some(v) => v,
            None => {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code_verifier required",
                )
            }
        };
        if &pkce_s256(verifier) != challenge {
            return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "PKCE verification failed");
        }
    }
    store.authz.write().await.remove(&grant.session_id);
    issue_token(&store, &grant.session_id).await
}

/// The access-token lifetime, matched to the II grant ("never issue a token that
/// outlives the grant"): the token expires exactly when the grant does, so the
/// session duration the user picks on II's consent screen (10 minutes up to 30
/// days) is how long the client's token stays valid — there is no separate fixed
/// cap. Keeping the client's view aligned with the grant means it re-auths right
/// when the grant lapses (a 401 `invalid_token` + inline re-auth) instead of
/// hitting opaque tool errors on a live-looking token, and an already-expired
/// grant yields a zero TTL (the token is born invalid). When the expiration is
/// unknown at issue time (e.g. the connect completion POST didn't land) we fall
/// back to `default`; the grant is still the hard ceiling at II either way.
fn token_ttl(default: Duration, grant_expiration_ns: Option<u64>, now_ns: u64) -> Duration {
    match grant_expiration_ns {
        Some(exp_ns) => Duration::from_nanos(exp_ns.saturating_sub(now_ns)),
        None => default,
    }
}

#[cfg(test)]
impl AuthStore {
    /// A live bearer token for a made-up session, so a test in the crate root
    /// can get past [`require_token`] without an Internet Identity handshake.
    pub(crate) async fn test_bearer(&self) -> String {
        let token = format!("mcp-token-test-{}", Uuid::new_v4());
        self.tokens.write().await.insert(
            token.clone(),
            TokenInfo {
                principal: "test-principal".into(),
                session_id: "test-session".into(),
                created: Instant::now(),
                ttl: Duration::from_secs(600),
            },
        );
        token
    }
}

/// Mint + store an access token bound to the session key's principal, its
/// lifetime matched to the II grant's expiration (see [`token_ttl`]).
async fn issue_token(store: &AuthStore, session_id: &str) -> Response {
    let principal = store
        .identities
        .session_principal(session_id)
        .await
        .unwrap_or_else(|| "unknown".to_string());
    let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
    let ttl = token_ttl(TOKEN_TTL, store.identities.grant_expiration_ns(session_id).await, now_ns);

    let access_token = format!("mcp-token-{}", Uuid::new_v4());
    {
        let mut tokens = store.tokens.write().await;
        make_room(&mut tokens, MAX_TOKENS, TokenInfo::remaining);
        tokens.insert(
            access_token.clone(),
            TokenInfo {
                principal: principal.clone(),
                session_id: session_id.to_string(),
                created: Instant::now(),
                ttl,
            },
        );
    }
    tracing::info!(%principal, ttl_secs = ttl.as_secs(), "issued MCP access token");

    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ttl.as_secs(),
    }))
    .into_response()
}

fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Whether `challenge` has the shape of an S256 code challenge (RFC 7636 §4.2):
/// exactly [`PKCE_S256_CHALLENGE_LEN`] characters of the unpadded base64url
/// alphabet `[A-Za-z0-9_-]`. Every value [`pkce_s256`] can produce has this
/// shape, so nothing refused here could ever have been exchanged at
/// `/oauth/token`.
fn is_s256_challenge(challenge: &str) -> bool {
    challenge.len() == PKCE_S256_CHALLENGE_LEN
        && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ---- Dynamic client registration ---------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
}

/// The grant types to register for a DCR request: the intersection of the
/// requested types with what we implement, with an empty request defaulting to
/// the full supported set (RFC 7591 makes the RESPONSE authoritative — a
/// client that asked for `refresh_token` sees it wasn't granted). `None` means
/// the intersection lost `authorization_code` — the only flow we run — so the
/// registration must be refused with `invalid_client_metadata` rather than
/// minting a client that could never complete any flow.
fn granted_grant_types(requested: &[String]) -> Option<Vec<String>> {
    const SUPPORTED: [&str; 1] = ["authorization_code"];
    let granted: Vec<String> = if requested.is_empty() {
        SUPPORTED.iter().map(|s| s.to_string()).collect()
    } else {
        let mut g: Vec<String> =
            requested.iter().filter(|g| SUPPORTED.contains(&g.as_str())).cloned().collect();
        g.dedup();
        g
    };
    granted.iter().any(|g| g == "authorization_code").then_some(granted)
}

/// POST /oauth/register (RFC 7591). `redirect_uris` are stored for the auth-code
/// flow — the only grant we support. Requested `grant_types` are intersected
/// with the supported set ([`granted_grant_types`]); a request whose
/// intersection loses `authorization_code` is refused with
/// `invalid_client_metadata` BEFORE anything is stored. A server that shares
/// its sessions stores nothing at all: after the same checks it answers with a
/// self-describing `imcp2_dcr1.` id that carries the redirect URIs, which any
/// node checks from the id alone (`shared_flow::client_id_for`).
pub async fn register(
    State(store): State<AuthStore>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    // Bound the redirect_uris array (count + per-URI length) FIRST — before grant
    // validation and before anything is stored. Open DCR is unauthenticated, so a
    // single request must not be able to pin unbounded memory or bloat the
    // persisted store (CWE-770). Running this ahead of the grant-type check also
    // makes the error deterministic: an oversized array is always reported as
    // `invalid_redirect_uri`, never masked by an `invalid_client_metadata` from a
    // request that happens to also carry unsupported grant types.
    if req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!(
                "too many redirect_uris ({}, max {MAX_REDIRECT_URIS})",
                req.redirect_uris.len()
            ),
        );
    }
    if let Some(bad) = req.redirect_uris.iter().find(|u| u.len() > MAX_REDIRECT_URI_LEN) {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!(
                "a redirect_uri is too long ({} bytes, max {MAX_REDIRECT_URI_LEN})",
                bad.len()
            ),
        );
    }

    let Some(granted) = granted_grant_types(&req.grant_types) else {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "this server only supports the authorization_code grant; request it (or omit grant_types)",
        );
    };

    // Hosted-redirect allow-list (auth-code phishing, same-browser variant):
    // open DCR must not let a caller register a hosted redirect it controls.
    // Loopback is exempt. Reject BEFORE anything is stored.
    if let Some(bad) = req.redirect_uris.iter().find(|u| !redirect_uri_permitted(u.as_str())) {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!(
                "redirect_uri {bad} is not permitted: a hosted redirect must be https on an \
                 allow-listed domain AND under that vendor's registered OAuth-callback path \
                 (loopback redirects are always allowed). To have this MCP client added to the \
                 allow-list, contact {CONTACT}."
            ),
        );
    }

    let client_id = if store.shared.is_some() {
        // Shared mode: the id carries the registration itself, so any node
        // can check it and nothing is stored.
        match shared_flow::client_id_for(&req.redirect_uris) {
            Ok(client_id) => client_id,
            Err(refused) => return *refused,
        }
    } else {
        let client_id = format!("client-{}", Uuid::new_v4());
        // Bounded + coalesced-persistence insert (see [`ClientStore`]): the store is
        // capped at MAX_CLIENTS by LRU, and the write-through is scheduled rather
        // than done inline, so an unauthenticated registration flood can neither grow
        // the map without limit nor amplify into a full re-serialization per request.
        store.clients.register(client_id.clone(), ClientReg::new(req.redirect_uris.clone())).await;
        client_id
    };

    // Public client (PKCE, no secret): OMIT client_secret entirely (returning
    // null breaks clients that validate it as a string).
    let mut resp = json!({
        "client_id": client_id,
        "redirect_uris": req.redirect_uris,
        "token_endpoint_auth_method": "none",
        "grant_types": granted,
        "response_types": ["code"],
    });
    if let Some(name) = req.client_name {
        resp["client_name"] = json!(name);
    }
    (StatusCode::CREATED, Json(resp)).into_response()
}

// ---- Discovery metadata -------------------------------------------------

/// GET `/.well-known/oauth-authorization-server{mcp_path}` — RFC 8414 metadata
/// for this instance's AS. The issuer is `{public_url}{mcp_path}` (a *path
/// issuer* when the instance is nested below the root), and every endpoint
/// lives under it. Also served at the OIDC-style alternate location inside the
/// mount (`{issuer}/.well-known/oauth-authorization-server`) and, for the
/// origin's default instance, at the plain root as a courtesy for clients that
/// probe there without doing RFC 8414 path insertion.
pub async fn authorization_server_metadata(State(store): State<AuthStore>) -> Response {
    let issuer = store.issuer();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        // The MCP authorization spec's preferred registration: a client may
        // identify itself with the https URL of its Client ID Metadata Document
        // instead of registering (see `cimd_client_id`). Claude and ChatGPT both
        // select CIMD over DCR when this is advertised alongside `none` above —
        // which is why it is advertised only where the deployment opts in
        // (`McpConfig::cimd_enabled`), and switching that off withdraws it.
        "client_id_metadata_document_supported": store.cimd_enabled,
        // RFC 9207: we emit `iss` on every authorization response, so we MUST
        // advertise it here (a client that sees this flag rejects any response
        // missing `iss`). See `build_redirect`.
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

/// GET `/.well-known/oauth-protected-resource{mcp_path}` (RFC 9728 §3.1; also
/// the root variant for the default instance): this instance's MCP resource
/// and the AS that protects it — both `{public_url}{mcp_path}`.
pub async fn protected_resource_metadata(State(store): State<AuthStore>) -> Response {
    let issuer = store.issuer();
    Json(json!({
        "resource": issuer,
        "authorization_servers": [issuer],
    }))
    .into_response()
}

// ---- Bearer-token gate for /mcp -----------------------------------------

/// The bearer-token gate in front of the MCP endpoint: a valid token puts its
/// [`AuthedSession`] on the request; anything else is a 401 whose challenge
/// sends the client to re-authorize. On a server that shares its sessions, a
/// shared token (`imcp2_at1.…`) is resolved against the shared store instead
/// (`shared_flow::authenticate`), which may also answer 503 (retry, no
/// challenge) when it cannot decide now; `mcp-token-*` tokens keep this
/// node's map in both modes.
pub async fn require_token(
    State(store): State<AuthStore>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    // The `Bearer` auth-scheme is case-insensitive (RFC 7235 §2.1), so match it
    // that way — an `Authorization: bearer <token>` must be recognized too.
    let token =
        request.headers().get("Authorization").and_then(|h| h.to_str().ok()).and_then(|h| {
            let (scheme, rest) = h.split_once(' ')?;
            scheme.eq_ignore_ascii_case("Bearer").then(|| rest.trim().to_owned())
        });

    let had_token = token.is_some();
    // A shared-mode token (`imcp2_at1.…`) on a server that shares its sessions;
    // anywhere else it is just a token `tokens` does not hold (today's 401).
    if let (Some(t), Some(handle)) = (token.as_deref(), store.shared.as_ref()) {
        if shared_flow::is_shared_token(t) {
            return match shared_flow::authenticate(handle, &store.identities, t).await {
                shared_flow::Bearer::Session(session_id) => {
                    request.extensions_mut().insert(AuthedSession { session_id });
                    next.run(request).await
                }
                shared_flow::Bearer::Refused => invalid_token(had_token, &store),
                shared_flow::Bearer::Unavailable => shared_flow::mcp_unavailable(),
            };
        }
    }
    let session = match token {
        Some(t) => store.session_for_token(&t).await,
        None => None,
    };

    match session {
        Some((principal, session_id)) => {
            tracing::debug!(%principal, %session_id, "authenticated MCP request");
            // Refresh the session's activity window so it counts on /version's
            // `active_sessions` gauge; a client that stops sending requests drops
            // off after the activity window (the only proxy for a disconnect in
            // stateless mode). This does NOT affect `live_sessions`, which tracks
            // the grant lifecycle independently of activity.
            store.identities.touch_session(&session_id).await;
            request.extensions_mut().insert(AuthedSession { session_id });
            next.run(request).await
        }
        None => invalid_token(had_token, &store),
    }
}

/// The `/mcp` gate's 401: no token, or one that is not (or no longer) valid,
/// with the challenge that sends the client to re-authorize.
fn invalid_token(had_token: bool, store: &AuthStore) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            bearer_challenge(had_token, &store.resource_metadata_url()),
        )],
        Json(json!({ "error": "invalid_token" })),
    )
        .into_response()
}

/// Build the `WWW-Authenticate` challenge for a 401 on an MCP resource. Always
/// points clients at that resource's metadata (RFC 9728); when a token WAS
/// presented but is invalid/expired (`had_token`), also carries
/// `error="invalid_token"` (RFC 6750 §3) so the client can tell "expired →
/// re-authorize" from "no token" and prompt an inline reconnect. A missing token
/// gets a bare challenge (RFC 6750: omit the error code when no credentials were
/// sent).
fn bearer_challenge(had_token: bool, resource_metadata_url: &str) -> String {
    let meta = format!("resource_metadata=\"{resource_metadata_url}\"");
    if had_token {
        format!("Bearer error=\"invalid_token\", error_description=\"The access token is invalid or expired\", {meta}")
    } else {
        format!("Bearer {meta}")
    }
}

/// An `http://` loopback redirect (any port), matched on the parsed **host** so
/// look-alikes can't slip through. Parsing (not `strip_prefix`) is what defends
/// against authority tricks: `http://localhost.evil.com`, `http://localhost@evil.com`,
/// and the userinfo-with-port form `http://localhost:1234@evil.com` all parse to
/// host `evil.com` (or carry userinfo) and are rejected.
fn is_loopback_redirect(redirect_uri: &str) -> bool {
    url::Url::parse(redirect_uri).map(|u| is_loopback_url(&u)).unwrap_or(false)
}

/// Loopback test on an already-parsed URL, so a caller that has parsed the
/// `redirect_uri` (e.g. [`redirect_uri_permitted`]) need not parse it again.
fn is_loopback_url(url: &url::Url) -> bool {
    url.scheme() == "http"
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

fn oauth_err(status: StatusCode, error: &str, desc: &str) -> Response {
    (status, Json(json!({ "error": error, "error_description": desc }))).into_response()
}

/// Re-export for additional JSON fields.
pub type _JsonValue = Value;

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use super::{
        build_redirect, is_loopback_redirect, pkce_s256, redirect_allowed, redirect_uri_permitted,
        ClientReg,
    };

    /// RFC 7636 Appendix B test vector.
    #[test]
    fn pkce_s256_matches_rfc_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256(verifier), expected);
    }

    /// The registration store persists via a temp-file + atomic rename, so a
    /// concurrent reader (or a crash) never observes a half-written file. The
    /// production case is REPLACING an existing snapshot — the behavior this
    /// change introduces — so the test pre-writes an old snapshot, persists a new
    /// one over it, and checks that the swap is total (only the new entries load,
    /// the target is always a complete json document, and no `.tmp` is left).
    #[test]
    fn client_store_persists_atomically() {
        use super::{clients_tmp_path, load_clients_from, persist_clients_to};

        let path = std::env::temp_dir().join(format!("imcp2-clients-{}.json", std::process::id()));
        let tmp = clients_tmp_path(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&tmp);

        // Pre-existing snapshot at the target: persisting must REPLACE this, which
        // is the real-world path (the file already holds prior registrations).
        let mut old = HashMap::new();
        old.insert(
            "client-old".to_string(),
            ClientReg::new(vec!["http://127.0.0.1:1111/old".to_string()]),
        );
        persist_clients_to(&path, &old);
        assert!(path.exists(), "old snapshot must exist first");

        // Persist a DIFFERENT set over the existing file.
        let mut clients = HashMap::new();
        clients.insert(
            "client-abc".to_string(),
            ClientReg::new(vec!["http://127.0.0.1:4321/cb".to_string()]),
        );
        persist_clients_to(&path, &clients);

        // The replace is total: only the new entry loads (the rename swapped the
        // whole file — it did not merge or append to the old snapshot), and the
        // rename consumed the sibling temp file.
        let loaded = load_clients_from(&path);
        assert_eq!(loaded.len(), 1, "replace swaps the whole snapshot");
        assert!(loaded.contains_key("client-abc"), "new entry present");
        assert!(!loaded.contains_key("client-old"), "old entry replaced, not kept");
        assert_eq!(
            loaded["client-abc"].redirect_uris,
            vec!["http://127.0.0.1:4321/cb".to_string()]
        );
        assert!(!tmp.exists(), "no leftover .tmp file");

        // The persisted target is always a COMPLETE json document.
        let raw = std::fs::read(&path).unwrap();
        assert!(serde_json::from_slice::<HashMap<String, ClientReg>>(&raw).is_ok());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redirect_requires_registration() {
        let reg = ClientReg::new(vec!["https://claude.ai/api/mcp/auth_callback".to_string()]);
        // Hosted redirects: exact registered match only.
        assert!(redirect_allowed(Some(&reg), "https://claude.ai/api/mcp/auth_callback"));
        assert!(!redirect_allowed(Some(&reg), "https://claude.ai/api/mcp/auth_callback/x"));
        // Unregistered clients get nothing — not even loopback.
        assert!(!redirect_allowed(None, "https://claude.ai/api/mcp/auth_callback"));
        assert!(!redirect_allowed(None, "http://127.0.0.1:51000/callback"));
        assert!(!redirect_allowed(None, "http://[::1]:8080/cb"));
    }

    /// Branding's vetting ignores operator entries: a path a deployment adds on a
    /// vendor's domain is a valid redirect but never earns that vendor's name.
    #[test]
    fn default_allow_list_vetting_ignores_operator_entries() {
        use super::{
            hosted_redirect_admitted, redirect_uri_on_default_allow_list, PathPin,
            DEFAULT_ALLOWED_REDIRECTS,
        };
        let ops_added = "https://claude.ai/ops/added/cb";
        let with_operator_entry = DEFAULT_ALLOWED_REDIRECTS.iter().copied().chain([(
            "claude.ai",
            "/ops/added",
            PathPin::Prefix,
        )]);
        let url = url::Url::parse(ops_added).unwrap();
        assert!(
            hosted_redirect_admitted(&url, with_operator_entry),
            "the operator entry admits it"
        );
        assert!(!redirect_uri_on_default_allow_list(ops_added), "but it is not a vetted callback");
        // The compiled-in callbacks are vetted, with validation's own rules.
        assert!(redirect_uri_on_default_allow_list("https://claude.ai/api/mcp/auth_callback"));
        assert!(redirect_uri_on_default_allow_list("https://claude.ai./api/mcp/auth_callback"));
        assert!(!redirect_uri_on_default_allow_list("https://claude.ai/api/mcp/auth_callback?x=1"));
        assert!(!redirect_uri_on_default_allow_list("http://127.0.0.1:5173/cb"));
        // An Exact-pinned entry (the callback ChatGPT actually registers) is vetted
        // as itself, never for a descendant.
        assert!(redirect_uri_on_default_allow_list(
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        assert!(!redirect_uri_on_default_allow_list(
            "https://chatgpt.com/connector_platform_oauth_redirect/x"
        ));
    }

    /// Hosted-redirect allow-list (auth-code phishing, same-browser variant): an
    /// allow-listed vendor domain (or subdomain) passes ONLY under that vendor's
    /// pinned callback path; loopback always passes; everything else (a
    /// user-content path on an allow-listed origin, a wrong path, an unlisted
    /// domain, or an authority-trick look-alike) is refused.
    #[test]
    fn hosted_redirect_allow_list() {
        // Allow-listed vendor domains/subdomains UNDER their pinned callback path.
        assert!(redirect_uri_permitted("https://claude.ai/api/mcp/auth_callback"));
        assert!(redirect_uri_permitted("https://chatgpt.com/connector/oauth/abc"));
        // ChatGPT's issuer-identification callback: one stable path, no `{callback_id}`
        // segment. This is the form it sends us, since our AS metadata advertises
        // `authorization_response_iss_parameter_supported`.
        assert!(redirect_uri_permitted("https://chatgpt.com/connector_platform_oauth_redirect"));
        // …and being `PathPin::Exact`, ONLY that path: a descendant is refused, unlike
        // under a `PathPin::Prefix` entry (the `{callback_id}` one above).
        assert!(!redirect_uri_permitted(
            "https://chatgpt.com/connector_platform_oauth_redirect/anything"
        ));
        assert!(redirect_uri_permitted("https://grok.com/mcp/callback"));
        assert!(redirect_uri_permitted("https://grok.com/connectors-oauth-exchange-code/x"));
        assert!(redirect_uri_permitted(
            "https://www.perplexity.ai/rest/connections/oauth_callback"
        ));
        // Subdomain + the pinned path (Perplexity uses www/staging/enterprise/n).
        assert!(redirect_uri_permitted(
            "https://staging.perplexity.com/rest/connections/oauth_callback"
        ));
        assert!(redirect_uri_permitted("https://antigravity.google/oauth-callback"));
        // Loopback is always allowed (any port), no allow-list entry needed.
        assert!(redirect_uri_permitted("http://127.0.0.1:6112/cb"));
        assert!(redirect_uri_permitted("http://localhost/callback"));
        assert!(redirect_uri_permitted("http://[::1]:8080/cb"));
        // PATH PIN (the core of the CWE-601 finding): an allow-listed origin on a
        // third-party/user-content path is refused, even though the host matches.
        assert!(!redirect_uri_permitted("https://perplexity.ai/page/attacker"));
        assert!(!redirect_uri_permitted("https://www.perplexity.ai/page/attacker"));
        assert!(!redirect_uri_permitted("https://chatgpt.com/g/evil-gpt"));
        assert!(!redirect_uri_permitted("https://chatgpt.com/share/abcd"));
        // Right domain, wrong path, plus a non-segment-boundary near-miss of the pin.
        assert!(!redirect_uri_permitted("https://claude.ai/foo"));
        assert!(!redirect_uri_permitted("https://claude.ai/api/mcp/auth_callbackEVIL"));
        assert!(!redirect_uri_permitted(
            "https://chatgpt.com/connector_platform_oauth_redirectEVIL"
        ));
        // Dot-segment traversal (raw and percent-encoded): url::Url normalizes these
        // to `/g/evil` on parse (WHATWG), which then fails the pinned-prefix check.
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/../../g/evil"));
        assert!(!redirect_uri_permitted(
            "https://chatgpt.com/connector/oauth/%2e%2e/%2e%2e/g/evil"
        ));
        assert!(!redirect_uri_permitted(
            "https://chatgpt.com/connector/oauth/%2E%2E/%2E%2E/g/evil"
        ));
        // A dot-segment that normalizes to WITHIN the vendor's pinned prefix is fine
        // (it lands in the vendor's own callback space, not an escape).
        assert!(redirect_uri_permitted("https://chatgpt.com/connector/oauth/x/../y"));
        // ENCODED-slash traversal (CWE-601): url::Url does NOT decode `%2f`, so
        // `%2e%2e%2f%2e%2e%2fg%2f…` stays one opaque segment under the pinned prefix
        // and slips past the prefix check, yet a vendor CDN that later decodes `%2f`
        // routes the appended `?code=…` to `/g/…` on the trusted origin. A vendor
        // callback path is plain ASCII, so ANY percent-encoding in the path is refused
        // outright (upper/lower, separators AND otherwise-harmless escapes alike).
        assert!(!redirect_uri_permitted(
            "https://chatgpt.com/connector/oauth/%2e%2e%2f%2e%2e%2fg%2fattacker"
        ));
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/%2E%2E%2Fg%2Fevil"));
        // Even an encoded slash that would decode to WITHIN the prefix is refused (we
        // reject percent-encoding outright rather than decode-and-renormalize).
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/x%2fy"));
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/x%5cy"));
        assert!(!redirect_uri_permitted("https://claude.ai/api/mcp/auth_callback%2f%2e%2e"));
        // A non-separator escape (e.g. `%20`, `%41`) is refused too: the whole point is
        // to avoid reasoning about which encodings a given downstream decodes.
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/a%20b"));
        assert!(!redirect_uri_permitted("https://chatgpt.com/connector/oauth/%41"));
        // Such a payload is ineligible (invalid_request), not a client awaiting approval.
        assert!(!super::is_wellformed_hosted_redirect(
            "https://chatgpt.com/connector/oauth/%2e%2e%2f%2e%2e%2fg%2fattacker"
        ));
        // Cursor: allowed at its real hosted callback path (registered as
        // www.cursor.com), refused on any other path.
        assert!(redirect_uri_permitted("https://www.cursor.com/agents/mcp/oauth/callback"));
        assert!(!redirect_uri_permitted("https://cursor.com/oauth/callback")); // wrong path
                                                                               // vscode.dev is deliberately NOT allow-listed: its only registered path is
                                                                               // `/redirect`, a web-to-desktop forwarding endpoint (see the PR discussion).
        assert!(!redirect_uri_permitted("https://vscode.dev/redirect"));
        assert!(!redirect_uri_permitted("https://insiders.vscode.dev/redirect"));
        // Attacker-controlled hosted redirects: refused (the finding's payloads).
        assert!(!redirect_uri_permitted("https://example.com/cb"));
        assert!(!redirect_uri_permitted("https://attacker.example/cb"));
        // Look-alikes and authority tricks resolve to the real (non-allowed) host,
        // tested with an OTHERWISE-valid path so only the host/userinfo is at fault.
        assert!(!redirect_uri_permitted("https://claude.ai.evil.com/api/mcp/auth_callback"));
        assert!(!redirect_uri_permitted("https://evilclaude.ai/api/mcp/auth_callback"));
        assert!(!redirect_uri_permitted("https://claude.ai@evil.com/api/mcp/auth_callback"));
        // Userinfo is refused even when host + path are otherwise valid.
        assert!(!redirect_uri_permitted("https://user@claude.ai/api/mcp/auth_callback"));
        assert!(!redirect_uri_permitted("https://user:pass@claude.ai/api/mcp/auth_callback"));
        // An off-origin port is refused (different origin than the pinned host), but
        // the implicit / explicit default `:443` is the same origin and stays allowed.
        assert!(!redirect_uri_permitted("https://claude.ai:444/api/mcp/auth_callback"));
        assert!(redirect_uri_permitted("https://claude.ai:443/api/mcp/auth_callback"));
        // A hosted redirect must be https even to an allowed domain + path.
        assert!(!redirect_uri_permitted("http://claude.ai/api/mcp/auth_callback"));
        // A query or fragment is refused (MCP05: `?code=…` appended by the AS would
        // pollute a redirect that already carries one), on hosted AND loopback, even
        // when the host + path are otherwise valid. The same URI with no query passes.
        assert!(!redirect_uri_permitted("https://claude.ai/api/mcp/auth_callback?code=123"));
        assert!(!redirect_uri_permitted("https://claude.ai/api/mcp/auth_callback?x=1"));
        assert!(!redirect_uri_permitted("https://claude.ai/api/mcp/auth_callback#frag"));
        assert!(!redirect_uri_permitted("http://127.0.0.1:6112/cb?code=123"));
        assert!(!redirect_uri_permitted("http://localhost/callback#frag"));
        // Defense in depth: a client registered before the allow-list (or via a
        // now-removed domain) still can't receive a code at /oauth/authorize.
        let junk = ClientReg::new(vec!["https://example.com/cb".to_string()]);
        assert!(!redirect_allowed(Some(&junk), "https://example.com/cb"));
    }

    /// The two path-matching modes an allow-list entry can carry ([`PathPin`]): a
    /// `Prefix` entry admits segment-boundary descendants (a vendor callback that
    /// carries a per-connection id needs that), an `Exact` entry admits only its own
    /// path. Pinned here as well as through [`redirect_uri_permitted`] so a change to
    /// either mode fails loudly rather than quietly widening what DCR accepts.
    #[test]
    fn path_pin_modes() {
        use super::{path_within_prefix, PathPin};
        // `Prefix`: the path itself, and descendants at a segment boundary only.
        assert!(path_within_prefix("/connector/oauth/", "/connector/oauth/"));
        assert!(path_within_prefix("/connector/oauth/abc", "/connector/oauth/"));
        assert!(path_within_prefix("/mcp/callback", "/mcp/callback"));
        assert!(path_within_prefix("/mcp/callback/x", "/mcp/callback"));
        assert!(!path_within_prefix("/mcp/callbackEVIL", "/mcp/callback"));
        assert!(!path_within_prefix("/mcp", "/mcp/callback"));
        // ChatGPT's stable callback is pinned `Exact`, which is what stops
        // `/connector_platform_oauth_redirect/…` from being registrable.
        assert!(super::DEFAULT_ALLOWED_REDIRECTS.contains(&(
            "chatgpt.com",
            "/connector_platform_oauth_redirect",
            PathPin::Exact
        )));
        // A trailing slash means descendants are expected, so such an entry must be
        // `Prefix` — `Exact` there could match only a path ending in `/`, which no
        // vendor callback is, silently pinning nothing.
        for (domain, path, pin) in super::DEFAULT_ALLOWED_REDIRECTS {
            assert!(
                !path.ends_with('/') || *pin == PathPin::Prefix,
                "{domain}{path} ends in `/` but is not PathPin::Prefix"
            );
        }
    }

    /// A Client ID Metadata Document `client_id` is an https URL naming a host
    /// and a path beyond `/`, with no fragment or userinfo, within the length cap
    /// — taken as given, in whatever spelling its document repeats (a query is
    /// tolerated, as the draft only discourages one), provided the parser sends
    /// it as given: anything the parser would rewrite on the way is refused.
    /// Anything else is an ordinary (DCR) identifier.
    #[test]
    fn cimd_client_id_shape() {
        use super::cimd_client_id;
        // The two directory clients' real identifiers.
        assert!(cimd_client_id("https://chatgpt.com/oauth/client.json").is_some());
        assert!(cimd_client_id("https://claude.ai/oauth/claude-code-client-metadata").is_some());
        // A DCR identifier, and other non-URLs, are not CIMD.
        assert!(cimd_client_id("client-3f6a9b2c-1d4e-4f5a-8b6c-7d8e9f0a1b2c").is_none());
        assert!(cimd_client_id("").is_none());
        // The draft's MUSTs.
        assert!(cimd_client_id("http://chatgpt.com/oauth/client.json").is_none());
        assert!(cimd_client_id("https://chatgpt.com").is_none());
        assert!(cimd_client_id("https://chatgpt.com/").is_none());
        assert!(cimd_client_id("https://chatgpt.com/oauth/client.json#x").is_none());
        // A query is only discouraged by the draft, so it is tolerated — canonically.
        assert!(cimd_client_id("https://chatgpt.com/oauth/client.json?v=2").is_some());
        assert!(cimd_client_id("https://user@chatgpt.com/oauth/client.json").is_none());
        // …including what the parser would silently alter: an EMPTY userinfo it
        // erases, and the tab/newline/CR it strips from anywhere.
        assert!(cimd_client_id("https://@chatgpt.com/oauth/client.json").is_none());
        assert!(cimd_client_id("https://chat\tgpt.com/oauth/client.json").is_none());
        assert!(cimd_client_id("https://chatgpt.com/oauth/client.json\n").is_none());
        assert!(cimd_client_id("https:\r//chatgpt.com/oauth/client.json").is_none());
        // …the backslashes it reads as slashes, wherever they are…
        assert!(cimd_client_id("https:\\\\chatgpt.com\\oauth\\client.json").is_none());
        assert!(cimd_client_id("https://chatgpt.com\\@evil.example/oauth/client.json").is_none());
        assert!(cimd_client_id("https://chatgpt.com/oauth\\client.json").is_none());
        // …the leading/trailing C0 controls and spaces it trims…
        assert!(cimd_client_id(" https://chatgpt.com/oauth/client.json").is_none());
        assert!(cimd_client_id("https://chatgpt.com/oauth/client.json ").is_none());
        assert!(cimd_client_id("\u{1}https://chatgpt.com/oauth/client.json").is_none());
        // …everything it percent-encodes on the way: an INTERNAL space or control,
        // DEL, a quote, an angle bracket, a brace, a backtick or a non-ASCII
        // character in the path, a `'` in the query…
        for rewritten in [
            "https://chatgpt.com/oauth/cl ient.json",
            "https://chatgpt.com/oauth/cl\u{1}ient.json",
            "https://chatgpt.com/oauth/cl\u{7f}ient.json",
            "https://chatgpt.com/oauth/cl\"ient.json",
            "https://chatgpt.com/oauth/<client>.json",
            "https://chatgpt.com/oauth/{client}.json",
            "https://chatgpt.com/oauth/`client`.json",
            "https://chatgpt.com/oauth/clïent.json",
            "https://chatgpt.com/oauth/client.json?v='2'",
            // …the host it percent-decodes, IDNA-encodes or renumbers, the
            // default port it drops however spelt, and the dot segments it
            // resolves: in each the URL fetched is not the identifier given.
            "https://%63hatgpt.com/oauth/client.json",
            "https://chatgpt.c\u{43e}m/oauth/client.json",
            "https://[0:0:0:0:0:0:0:1]/oauth/client.json",
            "https://chatgpt.com:0443/oauth/client.json",
            "https://chatgpt.com/oauth/./client.json",
            "https://chatgpt.com/oauth/../oauth/client.json",
        ] {
            assert!(cimd_client_id(rewritten).is_none(), "{rewritten:?}");
        }
        // The draft asks for an https URL the document repeats byte for byte, not
        // for one spelling of it: these are accepted as given (they are the
        // identity and the cache key), the parser sending each as given bar the
        // scheme's and host's case and the default port, and only the host is
        // normalised, for the trust policy and the per-host quota (`host_key`).
        for spelling in [
            "HTTPS://chatgpt.com/oauth/client.json",
            "https://ChatGPT.com/oauth/client.json",
            "https://chatgpt.com:443/oauth/client.json",
            "https://chatgpt.com./oauth/client.json",
            "https://chatgpt.com/oauth/client%2Ejson",
            "https://chatgpt.com/oauth/cl%C3%AFent.json",
            "https://chatgpt.com//oauth/client.json",
        ] {
            assert!(cimd_client_id(spelling).is_some(), "{spelling}");
        }
        // Bounded, since it is about to become a cache key: the cap exactly, not
        // one byte more.
        let at_cap =
            format!("https://chatgpt.com/{}", "x".repeat(super::CIMD_MAX_CLIENT_ID_LEN - 20));
        assert_eq!(at_cap.len(), super::CIMD_MAX_CLIENT_ID_LEN);
        assert!(cimd_client_id(&at_cap).is_some());
        assert!(cimd_client_id(&format!("{at_cap}x")).is_none());
    }

    /// Whatever is keyed by host sees one spelling per host, so a trailing dot or
    /// upper case cannot buy a second per-host quota.
    #[test]
    fn cimd_host_key_is_one_spelling_per_host() {
        use super::host_key;
        for spelling in ["claude.ai", "Claude.AI", "claude.ai.", "CLAUDE.AI."] {
            assert_eq!(host_key(spelling), "claude.ai", "{spelling}");
        }
    }

    /// A document is accepted only as the draft and this public-client-only AS
    /// require. The bodies are the two directory clients' real documents (as
    /// served on 2026-09-03), so a change in how either identifies itself lands
    /// here first.
    #[test]
    fn client_metadata_parsing() {
        use super::parse_client_metadata;
        use serde_json::json;
        const CHATGPT: &str = "https://chatgpt.com/oauth/client.json";
        const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
        let chatgpt_doc = json!({
            "client_id": CHATGPT,
            "client_uri": "https://chatgpt.com/",
            "redirect_uris": [CHATGPT_REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "ChatGPT",
            "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
            "token_endpoint_auth_signing_alg": "RS256",
            "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
        })
        .to_string();
        const CLAUDE_CODE: &str = "https://claude.ai/oauth/claude-code-client-metadata";
        let claude_code_doc = json!({
            "client_id": CLAUDE_CODE,
            "client_name": "Claude Code",
            "client_uri": "https://claude.ai",
            "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
        .to_string();
        // ChatGPT PREFERS private_key_jwt but lists `none`, which is what it uses here.
        let chatgpt = parse_client_metadata(CHATGPT, &chatgpt_doc).expect("ChatGPT's document");
        assert_eq!(chatgpt.client_name.as_deref(), Some("ChatGPT"));
        assert_eq!(chatgpt.redirect_uris, [CHATGPT_REDIRECT]);
        let claude = parse_client_metadata(CLAUDE_CODE, &claude_code_doc).expect("Claude Code's");
        assert_eq!(
            claude.redirect_uris,
            ["http://localhost/callback", "http://127.0.0.1/callback"]
        );
        // The document must be about the URL it was fetched from.
        let err = parse_client_metadata(CLAUDE_CODE, &chatgpt_doc).unwrap_err();
        assert!(err.contains("not the document URL"), "{err}");
        // Required shape.
        assert!(parse_client_metadata(CHATGPT, "not json").is_err());
        assert!(parse_client_metadata(CHATGPT, "[]").is_err());
        let no_id = json!({ "redirect_uris": [CHATGPT_REDIRECT] }).to_string();
        assert!(parse_client_metadata(CHATGPT, &no_id).unwrap_err().contains("client_id"));
        let refused_for =
            |doc: serde_json::Value| parse_client_metadata(CHATGPT, &doc.to_string()).unwrap_err();
        assert!(refused_for(json!({ "client_id": CHATGPT })).contains("redirect_uris"));
        let no_uris = json!({ "client_id": CHATGPT, "redirect_uris": [] });
        assert!(refused_for(no_uris).contains("redirect_uris"));
        // A member of the wrong type is a malformed document (serde names the type).
        refused_for(json!({ "client_id": CHATGPT, "redirect_uris": [1] }));
        // No secret in a public document, and no secret-only or JWT-only client.
        let secret = json!({
            "client_id": CHATGPT,
            "redirect_uris": [CHATGPT_REDIRECT],
            "client_secret": "s",
        });
        assert!(refused_for(secret).contains("secret"));
        let jwt_only = json!({
            "client_id": CHATGPT,
            "redirect_uris": [CHATGPT_REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
        });
        assert!(refused_for(jwt_only).contains("public clients"));
        // An absent method is `none`: a document may not use a secret-based one.
        let no_method = json!({ "client_id": CHATGPT, "redirect_uris": [CHATGPT_REDIRECT] });
        assert!(parse_client_metadata(CHATGPT, &no_method.to_string()).is_ok());
        // A PRESENT method of the wrong type is malformed, not absent.
        let odd_method = json!({
            "client_id": CHATGPT,
            "redirect_uris": [CHATGPT_REDIRECT],
            "token_endpoint_auth_method": 1,
        });
        assert!(refused_for(odd_method).contains("string"));
        // The flow: absent is the RFC default (accepted above); present, it must
        // include the one flow this server runs, and be a string array to say so.
        let with = |field: &str, value: serde_json::Value| json!({ "client_id": CHATGPT, "redirect_uris": [CHATGPT_REDIRECT], field: value });
        let ok = |doc: serde_json::Value| parse_client_metadata(CHATGPT, &doc.to_string()).is_ok();
        assert!(ok(with("grant_types", json!(["authorization_code", "refresh_token"]))));
        assert!(ok(with("response_types", json!(["code"]))));
        let err = refused_for(with("grant_types", json!(["client_credentials"])));
        assert!(err.contains("grant_types") && err.contains("authorization_code"), "{err}");
        let err = refused_for(with("response_types", json!(["token"])));
        assert!(err.contains("response_types") && err.contains("\"code\""), "{err}");
        assert!(refused_for(with("grant_types", json!([]))).contains("authorization_code"));
        refused_for(with("grant_types", json!("authorization_code")));
        refused_for(with("response_types", json!([1])));
        // An explicit null is not an omission: it is a member of the wrong type.
        for field in [
            "token_endpoint_auth_method",
            "token_endpoint_auth_methods_supported",
            "grant_types",
            "response_types",
            "client_secret",
        ] {
            refused_for(with(field, json!(null)));
        }
        // Hosted redirects must be same-origin with the document; loopback is exempt.
        const OTHER: &str = "https://cimd-other.claude.ai/client.json";
        const OWN: &str = "https://cimd-other.claude.ai/api/mcp/auth_callback";
        let borrowed = json!({ "client_id": OTHER, "redirect_uris": [CHATGPT_REDIRECT] });
        let err = parse_client_metadata(OTHER, &borrowed.to_string()).unwrap_err();
        assert!(err.contains("own origin"), "{err}");
        let mixed = json!({
            "client_id": OTHER,
            "redirect_uris": [
                CHATGPT_REDIRECT, OWN, "http://127.0.0.1/cb"
            ],
        });
        let kept = parse_client_metadata(OTHER, &mixed.to_string()).expect("own + loopback kept");
        assert_eq!(kept.redirect_uris, [OWN, "http://127.0.0.1/cb"]);
        // Same host on another port is another origin.
        let off_origin = json!({
            "client_id": OTHER,
            "redirect_uris": ["https://cimd-other.claude.ai:8443/api/mcp/auth_callback"],
        });
        assert!(parse_client_metadata(OTHER, &off_origin.to_string()).is_err());
        // Only what a DCR registration could have registered is kept: a loopback
        // redirect with a fragment (which the port-agnostic match would ignore,
        // admitting a redirect DCR refuses), or an own-origin path the allow-list
        // does not pin, leaves the document with nothing.
        let fragment = json!({ "client_id": OTHER, "redirect_uris": ["http://127.0.0.1/cb#x"] });
        assert!(parse_client_metadata(OTHER, &fragment.to_string()).is_err());
        let unpinned =
            json!({ "client_id": OTHER, "redirect_uris": ["https://cimd-other.claude.ai/cb"] });
        assert!(parse_client_metadata(OTHER, &unpinned.to_string()).is_err());
        // No more redirect_uris than a DCR registration may send.
        let many: Vec<String> = (0..=super::MAX_REDIRECT_URIS)
            .map(|i| format!("https://cimd-other.test/cb/{i}"))
            .collect();
        let too_many = json!({ "client_id": OTHER, "redirect_uris": many }).to_string();
        let err = parse_client_metadata(OTHER, &too_many).unwrap_err();
        assert!(err.contains("too many redirect_uris"), "{err}");
        // …nor a longer one: a same-origin redirect DCR would refuse is refused here.
        let long = format!("https://cimd-other.test/{}", "x".repeat(super::MAX_REDIRECT_URI_LEN));
        let too_long = json!({ "client_id": OTHER, "redirect_uris": [long] }).to_string();
        let err = parse_client_metadata(OTHER, &too_long).unwrap_err();
        assert!(err.contains("too long"), "{err}");
    }

    /// What a fetch failure is ABOUT decides whether it is remembered: the URL
    /// (refused, nothing there, a redirect, another 4xx, too large, not UTF-8) is
    /// invalid and cached; the moment (unreachable, 5xx, 408, 429) is unavailable
    /// and retried.
    #[test]
    fn cimd_fetch_error_classification() {
        use super::{classify_fetch_error, CimdError};
        use imcp2_core::public_fetch::FetchError;
        let answered = |status: u16| FetchError::Answered { status, detail: format!("{status}") };
        let unavailable =
            |e: FetchError| matches!(classify_fetch_error(e), CimdError::Unavailable(_));
        let invalid = |e: FetchError| matches!(classify_fetch_error(e), CimdError::Invalid(_));
        assert!(unavailable(FetchError::Unreachable("dns".into())));
        for status in [500u16, 502, 503, 504, 408, 421, 425, 429] {
            assert!(unavailable(answered(status)), "{status} is about the moment");
        }
        for status in [301u16, 302, 400, 401, 403, 404, 410, 451] {
            assert!(invalid(answered(status)), "{status} is about the URL");
        }
        assert!(invalid(FetchError::Refused("private address".into())));
        assert!(invalid(FetchError::TooLarge("cap".into())));
        assert!(invalid(FetchError::NotUtf8("bytes".into())));
    }

    /// PR #143's trust policy: a document is fetched only from a vetted vendor
    /// origin — a host on or under an allow-listed domain, on the default port.
    /// Any other URL `client_id` is refused before any fetch and told where to
    /// request access; with CIMD off, it is simply an unknown client.
    #[tokio::test]
    async fn cimd_origin_trust_policy() {
        use super::{cimd_client_id, cimd_fixture, cimd_origin_trusted, ClientCheck};
        let trusted =
            |id: &str| cimd_origin_trusted(&cimd_client_id(id).expect("a CIMD client_id"));
        // The directory clients' real identifiers, and subdomains of vetted domains.
        assert!(trusted("https://chatgpt.com/oauth/client.json"));
        assert!(trusted("https://claude.ai/oauth/claude-code-client-metadata"));
        assert!(trusted("https://www.cursor.com/mcp/client.json"));
        assert!(trusted("https://www.perplexity.ai/client.json"));
        // Not vetted: a stranger; a look-alike that is no dot-boundary subdomain; a
        // vetted name as a SUBDOMAIN of a stranger; a non-default port on a vetted
        // host (the SSRF guard would connect to it, and nobody vetted that service).
        assert!(!trusted("https://cimd-stranger.test/client.json"));
        assert!(!trusted("https://evilclaude.ai/client.json"));
        assert!(!trusted("https://claude.ai.evil.test/client.json"));
        assert!(!trusted("https://claude.ai:8443/oauth/client.json"));

        // Refused BEFORE any fetch: were one made, these fixtures would turn the
        // verdict into MetadataUnavailable, and the hit counts would say so.
        let store = test_store();
        const STRANGER: &str = "https://cimd-stranger.test/client.json";
        const PORT: &str = "https://claude.ai:8443/oauth/client.json";
        for id in [STRANGER, PORT] {
            cimd_fixture::fail(id, "must not be fetched");
            let verdict = store.validate_client(id, "http://127.0.0.1:1/cb").await;
            assert_eq!(verdict, ClientCheck::UntrustedClientOrigin, "{id}");
            assert_eq!(cimd_fixture::hits(id), 0, "{id} must not be fetched");
        }

        // With CIMD off, a URL client_id — vetted or not — is an unknown client:
        // nothing is fetched, and no page points at the contact for a mechanism
        // this deployment does not offer.
        let off = test_store().with_cimd(false);
        const VETTED: &str = "https://cimd-off.claude.ai/client.json";
        cimd_fixture::fail(VETTED, "must not be fetched");
        assert_eq!(
            off.validate_client(VETTED, "http://127.0.0.1:1/cb").await,
            ClientCheck::Refused
        );
        assert_eq!(
            off.validate_client(STRANGER, "http://127.0.0.1:1/cb").await,
            ClientCheck::Refused
        );
        assert_eq!(cimd_fixture::hits(VETTED), 0);
    }

    #[test]
    fn cimd_cache_ttl_is_bounded() {
        use super::{cimd_ttl, CIMD_CACHE_DEFAULT_TTL, CIMD_CACHE_MAX_TTL};
        let fresh = Duration::ZERO;
        assert_eq!(cimd_ttl(None, fresh), CIMD_CACHE_DEFAULT_TTL);
        // The origin's value is honoured as given, however small, up to the ceiling.
        assert_eq!(cimd_ttl(Some(Duration::from_secs(300)), fresh), Duration::from_secs(300));
        assert_eq!(cimd_ttl(Some(Duration::from_secs(5)), fresh), Duration::from_secs(5));
        assert_eq!(cimd_ttl(Some(Duration::from_secs(10 * 24 * 3600)), fresh), CIMD_CACHE_MAX_TTL);
        // `no-store` / `no-cache` / `max-age=0` is zero: not cached at all.
        assert_eq!(cimd_ttl(Some(Duration::ZERO), fresh), Duration::ZERO);
        // No freshness information: the default LESS the age the answer already
        // has — an origin's own value is already net of it.
        let aged = Duration::from_secs(4 * 60);
        assert_eq!(cimd_ttl(None, aged), CIMD_CACHE_DEFAULT_TTL - aged);
        assert_eq!(cimd_ttl(None, Duration::from_secs(86400)), Duration::ZERO);
        assert_eq!(
            cimd_ttl(Some(Duration::from_secs(300)), Duration::from_secs(86400)),
            Duration::from_secs(300)
        );
    }

    /// The media type a document must be served as, by essence: parameters and
    /// case are fine, anything else — or nothing — is not.
    #[test]
    fn cimd_media_type() {
        use super::is_json_media_type;
        assert!(is_json_media_type(Some("application/json")));
        assert!(is_json_media_type(Some("application/json; charset=utf-8")));
        assert!(is_json_media_type(Some("Application/JSON")));
        assert!(!is_json_media_type(Some("text/html; charset=utf-8")));
        assert!(!is_json_media_type(Some("text/plain")));
        assert!(!is_json_media_type(Some("application/jose+json")));
        assert!(!is_json_media_type(None));
    }

    /// Concurrent requests for one cold document share a single fetch, and one
    /// host cannot take every permit: it gets [`CIMD_MAX_INFLIGHT_PER_HOST`] and
    /// the excess is told to retry — with every slot given back afterwards.
    #[tokio::test]
    async fn cimd_fetches_are_coalesced_and_bounded_per_host() {
        use super::{cimd_fixture, ClientCheck};
        use serde_json::json;
        let store = test_store();
        let check = |id: &'static str, redirect: &'static str| store.validate_client(id, redirect);
        let native = |id: &str| {
            json!({ "client_id": id, "redirect_uris": ["http://127.0.0.1/cb"] }).to_string()
        };
        const REDIRECT: &str = "http://127.0.0.1:4242/cb";

        // Three misses at once for one document: one fetch, three admissions.
        const HERD: &str = "https://cimd-herd.claude.ai/client.json";
        cimd_fixture::serve(HERD, &native(HERD));
        let (a, b, c) =
            tokio::join!(check(HERD, REDIRECT), check(HERD, REDIRECT), check(HERD, REDIRECT));
        assert_eq!((a, b, c), (ClientCheck::Allowed, ClientCheck::Allowed, ClientCheck::Allowed));
        assert_eq!(cimd_fixture::hits(HERD), 1, "concurrent misses must share one fetch");

        // A failure is shared the same way: three misses for a document whose
        // origin is down make ONE attempt, and all three are told to retry — none
        // queues behind the others for a fetch of its own.
        const DOWN: &str = "https://cimd-herd-down.claude.ai/client.json";
        cimd_fixture::fail(DOWN, "origin down");
        let (a, b, c) =
            tokio::join!(check(DOWN, REDIRECT), check(DOWN, REDIRECT), check(DOWN, REDIRECT));
        for verdict in [a, b, c] {
            assert!(matches!(verdict, ClientCheck::MetadataUnavailable(_)), "{verdict:?}");
        }
        assert_eq!(cimd_fixture::hits(DOWN), 1, "concurrent misses must share one failure");

        // Five distinct documents on ONE host at once: four fetch, the fifth is
        // told to retry rather than taking a fifth slot for that host.
        const DOCS: [&str; 5] = [
            "https://cimd-busy.claude.ai/one.json",
            "https://cimd-busy.claude.ai/two.json",
            "https://cimd-busy.claude.ai/three.json",
            "https://cimd-busy.claude.ai/four.json",
            "https://cimd-busy.claude.ai/five.json",
        ];
        assert_eq!(DOCS.len(), super::CIMD_MAX_INFLIGHT_PER_HOST + 1);
        for id in DOCS {
            cimd_fixture::serve(id, &native(id));
        }
        let (one, two, three, four, five) = tokio::join!(
            check(DOCS[0], REDIRECT),
            check(DOCS[1], REDIRECT),
            check(DOCS[2], REDIRECT),
            check(DOCS[3], REDIRECT),
            check(DOCS[4], REDIRECT)
        );
        for verdict in [one, two, three, four] {
            assert_eq!(verdict, ClientCheck::Allowed);
        }
        match five {
            ClientCheck::MetadataUnavailable(why) => {
                assert!(why.contains("cimd-busy.claude.ai"), "{why}")
            }
            other => panic!("the fifth fetch for one host must be refused, got {other:?}"),
        }
        // Slots and single-flight entries are released, not leaked.
        assert!(store.cimd.hosts.lock().unwrap().is_empty());
        assert!(store.cimd.fetching.lock().unwrap().is_empty());
        // The refused one succeeds on retry (its document was never fetched).
        assert_eq!(check(DOCS[4], REDIRECT).await, ClientCheck::Allowed);
    }

    /// A fetcher dropped mid-fetch while a waiter is in the flight hands over:
    /// the flight stays where the waiter and any newcomer find it, the waiter
    /// takes over the one fetch, and nobody fetches the document twice at once.
    #[tokio::test]
    async fn cimd_cancelled_fetcher_hands_over_to_a_waiter() {
        use super::{cimd_fixture, ClientCheck};
        use serde_json::json;
        let store = test_store();
        const HANDOVER: &str = "https://cimd-handover.claude.ai/client.json";
        let request = |store: super::AuthStore| async move {
            store.validate_client(HANDOVER, "http://127.0.0.1:1/cb").await
        };
        // The fetcher's fetch hangs (an origin that has not answered)…
        cimd_fixture::hang(HANDOVER);
        let fetcher = tokio::spawn(request(store.clone()));
        tokio::task::yield_now().await;
        // …a waiter joins the flight and waits for that fetch…
        let waiter = tokio::spawn(request(store.clone()));
        tokio::task::yield_now().await;
        assert_eq!(cimd_fixture::hits(HANDOVER), 1, "the waiter must not fetch for itself");
        // …and the fetcher is dropped. The flight survives for its waiter, which
        // takes over the fetch (the origin answers now); a newcomer arriving then
        // finds the one flight, or the document it cached, and fetches nothing.
        let doc = json!({ "client_id": HANDOVER, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve(HANDOVER, &doc.to_string());
        fetcher.abort();
        assert!(fetcher.await.unwrap_err().is_cancelled());
        assert!(store.cimd.fetching.lock().unwrap().contains_key(HANDOVER), "flight must survive");
        let newcomer = tokio::spawn(request(store.clone()));
        assert_eq!(waiter.await.unwrap(), ClientCheck::Allowed);
        assert_eq!(newcomer.await.unwrap(), ClientCheck::Allowed);
        assert_eq!(
            cimd_fixture::hits(HANDOVER),
            2,
            "one attempt each by fetcher and waiter, none more"
        );
        assert!(
            store.cimd.fetching.lock().unwrap().is_empty(),
            "the last one out retires the flight"
        );
        assert!(store.cimd.hosts.lock().unwrap().is_empty());
    }

    /// A `client_id` spelt otherwise than canonically is the same vetted host to
    /// the trust policy, and fetched — from the URL as given, which its document
    /// must repeat.
    #[tokio::test]
    async fn cimd_client_id_is_taken_as_given() {
        use super::{cimd_fixture, ClientCheck};
        use serde_json::json;
        let store = test_store();
        const SPELT: &str = "https://Cimd-Spelling.claude.ai:443/client.json";
        let doc = json!({ "client_id": SPELT, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve(SPELT, &doc.to_string());
        assert_eq!(
            store.validate_client(SPELT, "http://127.0.0.1:1/cb").await,
            ClientCheck::Allowed
        );
        assert_eq!(cimd_fixture::hits(SPELT), 1, "fetched from the URL as given");
        // The same document under a differently spelt id is a different client,
        // and its document, saying otherwise, does not vouch for it.
        const OTHERWISE: &str = "https://cimd-spelling.claude.ai/client.json";
        cimd_fixture::serve(OTHERWISE, &doc.to_string());
        assert_eq!(
            store.validate_client(OTHERWISE, "http://127.0.0.1:1/cb").await,
            ClientCheck::Refused
        );
    }

    /// The two rules a flight lives by. Publishing retires it at once, however
    /// many requests still hold it — they read the outcome from their own handle,
    /// and a newcomer must not join a published flight to reuse an outcome the
    /// origin said not to reuse (`no-store`) or a failure that may be over. An
    /// UNPUBLISHED flight, its fetcher cancelled, stays for its holders and is
    /// retired by the last of them, so a waiter can take over the fetch and no
    /// entry is left behind. Neither ever touches a newer flight for the key.
    #[test]
    fn cimd_flight_retirement_rules() {
        use super::{CimdState, Flight, FlightGuard};
        let state = CimdState::new();
        let key = "https://cimd-rules.claude.ai/client.json";
        let join = || -> Flight {
            std::sync::Arc::clone(state.fetching.lock().unwrap().entry(key.to_owned()).or_default())
        };
        let held = || state.fetching.lock().unwrap().contains_key(key);

        // Published while a waiter still holds it: retired at once.
        let (fetcher, waiter) = (join(), join());
        let (fetcher_guard, waiter_guard) = (
            FlightGuard { state: &state, key, flight: &fetcher },
            FlightGuard { state: &state, key, flight: &waiter },
        );
        state.retire_flight(key, &fetcher);
        assert!(!held(), "a published flight is retired however many hold it");
        // A newer flight for the key is not touched by the old one's holders leaving.
        let newer = join();
        drop(fetcher_guard);
        drop(waiter_guard);
        assert!(held(), "an old flight's holders must not retire a newer flight");
        state.retire_flight(key, &fetcher);
        assert!(held(), "nor does retiring the old flight");
        state.retire_flight(key, &newer);
        assert!(!held());

        // Unpublished — the fetcher is cancelled — with a waiter: stays for the
        // waiter; the last holder out retires it.
        let (fetcher, waiter) = (join(), join());
        let waiter_guard = FlightGuard { state: &state, key, flight: &waiter };
        drop(FlightGuard { state: &state, key, flight: &fetcher });
        drop(fetcher);
        assert!(held(), "a cancelled fetcher leaves the flight for its waiter");
        drop(waiter_guard);
        assert!(!held(), "the last holder out retires an unpublished flight");
    }

    /// A request dropped mid-fetch — the client reset the stream, so the
    /// authorize future was dropped — leaves nothing behind: not its single-flight
    /// entry, not its host slot, not its permit. The next request for the same
    /// document starts afresh and succeeds.
    #[tokio::test]
    async fn cimd_cancelled_fetch_leaves_nothing_behind() {
        use super::{cimd_fixture, ClientCheck, CIMD_MAX_INFLIGHT};
        use serde_json::json;
        let store = test_store();
        const GONE: &str = "https://cimd-gone.claude.ai/client.json";
        let doc = json!({ "client_id": GONE, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve(GONE, &doc.to_string());
        // The leader runs until its fetch suspends (the fixture yields there, as a
        // real fetch would), then is aborted — as a dropped connection drops the
        // authorize future.
        let leader = tokio::spawn({
            let store = store.clone();
            async move { store.validate_client(GONE, "http://127.0.0.1:1/cb").await }
        });
        tokio::task::yield_now().await;
        assert!(store.cimd.fetching.lock().unwrap().contains_key(GONE), "leader must be mid-fetch");
        assert_eq!(cimd_fixture::hits(GONE), 1);
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        assert!(
            store.cimd.fetching.lock().unwrap().is_empty(),
            "a dropped fetch retires its flight"
        );
        assert!(store.cimd.hosts.lock().unwrap().is_empty(), "…and gives its host slot back");
        assert_eq!(store.cimd.inflight.available_permits(), CIMD_MAX_INFLIGHT, "…and its permit");
        // Nothing was cached (the fetch never completed), so the next request
        // fetches afresh — and succeeds.
        assert_eq!(
            store.validate_client(GONE, "http://127.0.0.1:1/cb").await,
            ClientCheck::Allowed
        );
        assert_eq!(cimd_fixture::hits(GONE), 2);
    }

    /// `/oauth/authorize` with a CIMD client: the document's redirects get the
    /// checks a DCR registration gets — hosted-redirect allow-list included, and
    /// checked BEFORE any fetch — the document is cached, an invalid document is
    /// an unknown client (remembered as one, briefly), and an unfetchable one is
    /// a retry, not an unknown client (and not remembered).
    #[tokio::test]
    async fn cimd_client_authorization() {
        use super::{cimd_fixture, ClientCheck};
        use serde_json::json;
        let store = test_store();
        const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
        let check = |id: &'static str, redirect: &'static str| store.validate_client(id, redirect);

        // ChatGPT, exactly as it identifies itself: its real client_id and document,
        // served by the fixture. Its redirect is same-origin AND allow-listed.
        const HOSTED: &str = "https://chatgpt.com/oauth/client.json";
        let hosted_doc = json!({
            "client_id": HOSTED,
            "client_name": "ChatGPT",
            "redirect_uris": [CHATGPT_REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        });
        cimd_fixture::serve(HOSTED, &hosted_doc.to_string());
        assert_eq!(check(HOSTED, CHATGPT_REDIRECT).await, ClientCheck::Allowed);
        // A redirect the document does NOT list is refused, allow-listed or not.
        let other_vendor = "https://claude.ai/api/mcp/auth_callback";
        assert_eq!(check(HOSTED, other_vendor).await, ClientCheck::Refused);
        // Cached: with its URL now failing, the client still passes.
        cimd_fixture::fail(HOSTED, "origin down");
        assert_eq!(check(HOSTED, CHATGPT_REDIRECT).await, ClientCheck::Allowed);

        // Another origin's document borrowing ChatGPT's (allow-listed) redirect is
        // refused: a self-asserted document may not point the code at another party.
        const CROSS: &str = "https://cimd-cross.claude.ai/client.json";
        let cross_doc = json!({ "client_id": CROSS, "redirect_uris": [CHATGPT_REDIRECT] });
        cimd_fixture::serve(CROSS, &cross_doc.to_string());
        assert_eq!(check(CROSS, CHATGPT_REDIRECT).await, ClientCheck::Refused);

        // A document listing a redirect that is NOT allow-listed gains nothing: the
        // allow-list is checked before the fetch, so the document is never asked
        // for (were it, this fixture would turn the verdict into Unavailable).
        const ROGUE: &str = "https://cimd-rogue.claude.ai/client.json";
        cimd_fixture::fail(ROGUE, "must not be fetched");
        let rogue_redirect = "https://cimd-rogue.claude.ai/callback";
        assert_eq!(check(ROGUE, rogue_redirect).await, ClientCheck::Refused);
        assert_eq!(cimd_fixture::hits(ROGUE), 0);

        // Claude-Code-shaped: loopback redirects match port-agnostically.
        const LOOPBACK: &str = "https://cimd-loopback.claude.ai/client-metadata";
        let loopback_doc = json!({
            "client_id": LOOPBACK,
            "client_name": "Native",
            "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
        });
        cimd_fixture::serve(LOOPBACK, &loopback_doc.to_string());
        assert_eq!(check(LOOPBACK, "http://localhost:3118/callback").await, ClientCheck::Allowed);
        assert_eq!(check(LOOPBACK, "http://127.0.0.1:51234/callback").await, ClientCheck::Allowed);
        assert_eq!(check(LOOPBACK, "http://127.0.0.1:51234/other").await, ClientCheck::Refused);

        // Unfetchable: a retry, not an unknown client — and not remembered, so
        // once the origin is back the next request fetches the document.
        const DOWN: &str = "https://cimd-down.claude.ai/client.json";
        cimd_fixture::fail(DOWN, "connection refused");
        let verdict = check(DOWN, "http://127.0.0.1:9/cb").await;
        assert!(matches!(verdict, ClientCheck::MetadataUnavailable(_)), "{verdict:?}");
        let down_doc = json!({ "client_id": DOWN, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve(DOWN, &down_doc.to_string());
        assert_eq!(check(DOWN, "http://127.0.0.1:9/cb").await, ClientCheck::Allowed);
        assert_eq!(cimd_fixture::hits(DOWN), 2, "a transient failure is retried");

        // A document about ANOTHER URL is an unknown client (misconfigured or
        // hostile) — remembered as one, so the repeat costs no fetch.
        const LIAR: &str = "https://cimd-liar.claude.ai/client.json";
        let liar_doc = json!({ "client_id": HOSTED, "redirect_uris": [CHATGPT_REDIRECT] });
        cimd_fixture::serve(LIAR, &liar_doc.to_string());
        assert_eq!(check(LIAR, CHATGPT_REDIRECT).await, ClientCheck::Refused);
        assert_eq!(check(LIAR, CHATGPT_REDIRECT).await, ClientCheck::Refused);
        assert_eq!(cimd_fixture::hits(LIAR), 1, "an invalid document is remembered");

        // Nothing at the URL (404) is likewise about the URL: remembered, so even a
        // document appearing there is not seen until the negative entry lapses.
        const MISSING: &str = "https://cimd-missing.claude.ai/client.json";
        cimd_fixture::not_found(MISSING);
        assert_eq!(check(MISSING, "http://127.0.0.1:7/cb").await, ClientCheck::Refused);
        let late_doc = json!({ "client_id": MISSING, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve(MISSING, &late_doc.to_string());
        assert_eq!(check(MISSING, "http://127.0.0.1:7/cb").await, ClientCheck::Refused);
        assert_eq!(cimd_fixture::hits(MISSING), 1, "a missing document is remembered");

        // A document with no cache hint that some cache along the way held for a
        // day is not given ten fresh minutes here: the default lifetime is spent,
        // so the next request fetches again.
        const AGED: &str = "https://cimd-aged.claude.ai/client.json";
        let aged_doc = json!({ "client_id": AGED, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve_aged(AGED, &aged_doc.to_string(), Duration::from_secs(86400));
        assert_eq!(check(AGED, "http://127.0.0.1:3/cb").await, ClientCheck::Allowed);
        assert_eq!(check(AGED, "http://127.0.0.1:3/cb").await, ClientCheck::Allowed);
        assert_eq!(cimd_fixture::hits(AGED), 2, "a spent default lifetime is not cached");

        // Whereas a PER-REQUEST failure never poisons a real client: HOSTED was
        // probed above with a redirect its document does not list, and its
        // legitimate redirect still passes from the (positive) cache.
        assert_eq!(check(HOSTED, other_vendor).await, ClientCheck::Refused);
        assert_eq!(check(HOSTED, CHATGPT_REDIRECT).await, ClientCheck::Allowed);

        // A document served `no-store` is honoured, then NOT reused: once its URL
        // fails, so does the next authorize (contrast HOSTED above, which was cached).
        const VOLATILE: &str = "https://claude.ai/oauth/claude-code-client-metadata";
        let volatile_doc = json!({
            "client_id": VOLATILE,
            "client_name": "Claude Code",
            "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
        });
        cimd_fixture::serve_uncacheable(VOLATILE, &volatile_doc.to_string());
        assert_eq!(check(VOLATILE, "http://localhost:3118/callback").await, ClientCheck::Allowed);
        cimd_fixture::fail(VOLATILE, "origin down");
        let verdict = check(VOLATILE, "http://localhost:3118/callback").await;
        assert!(matches!(verdict, ClientCheck::MetadataUnavailable(_)), "{verdict:?}");

        // A document served as anything but application/json is not a document.
        const HTML: &str = "https://cimd-html.claude.ai/client.json";
        let html_doc = json!({ "client_id": HTML, "redirect_uris": ["http://127.0.0.1/cb"] });
        cimd_fixture::serve_as(HTML, &html_doc.to_string(), "text/html; charset=utf-8");
        assert_eq!(check(HTML, "http://127.0.0.1:7/cb").await, ClientCheck::Refused);

        // DCR clients are untouched: an unregistered ordinary id is refused.
        assert_eq!(check("client-unknown", "http://127.0.0.1:1/cb").await, ClientCheck::Refused);
    }

    /// The AS advertises CIMD — which is what makes Claude and ChatGPT select it
    /// over DCR, and would be an outage without the implementation behind it —
    /// alongside the `none` that both require to go with it, and only where the
    /// deployment opted in.
    #[tokio::test]
    async fn as_metadata_advertises_cimd_only_where_enabled() {
        let metadata = |store: super::AuthStore| async {
            let resp = super::authorization_server_metadata(axum::extract::State(store)).await;
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
            serde_json::from_slice::<serde_json::Value>(&body).expect("JSON")
        };
        let on = metadata(test_store()).await;
        assert_eq!(on["client_id_metadata_document_supported"], serde_json::json!(true));
        assert_eq!(on["token_endpoint_auth_methods_supported"], serde_json::json!(["none"]));
        let off = metadata(test_store().with_cimd(false)).await;
        assert_eq!(off["client_id_metadata_document_supported"], serde_json::json!(false));
        assert_eq!(off["token_endpoint_auth_methods_supported"], serde_json::json!(["none"]));
    }

    /// `/oauth/authorize` with a URL `client_id` off the vendor trust policy: the
    /// same "not approved" page (or JSON) a hosted redirect off the allow-list
    /// gets — 403, naming the contact — and no fetch.
    #[tokio::test]
    async fn authorize_points_an_unvetted_cimd_origin_at_the_contact() {
        use axum::extract::{Query, State};
        let store = test_store();
        const STRANGER: &str = "https://cimd-authorize-stranger.test/client.json";
        super::cimd_fixture::fail(STRANGER, "must not be fetched");
        let query = || super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: STRANGER.into(),
            redirect_uri: "http://127.0.0.1:1/cb".into(),
            state: Some("xyz".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: None,
        };
        let body_of = |resp: axum::response::Response| async {
            let content_type =
                resp.headers()[axum::http::header::CONTENT_TYPE].to_str().unwrap().to_owned();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (content_type, String::from_utf8(bytes.to_vec()).unwrap())
        };
        let resp = super::authorize(State(store.clone()), html_headers(), Query(query())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        let (content_type, html) = body_of(resp).await;
        assert!(content_type.starts_with("text/html"), "{content_type}");
        assert!(html.contains(super::CONTACT), "the page must name the contact");
        assert!(!html.contains(STRANGER), "the page reflects nothing");
        let resp = super::authorize(State(store.clone()), json_headers(), Query(query())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        let (content_type, json) = body_of(resp).await;
        assert!(content_type.contains("json"), "{content_type}");
        assert!(json.contains("invalid_client") && json.contains(super::CONTACT), "{json}");
        assert_eq!(super::cimd_fixture::hits(STRANGER), 0, "nothing is fetched off-policy");
    }

    /// The transient verdict at the endpoint. A vetted CIMD client whose document
    /// could not be fetched RIGHT NOW — the origin unreachable, or answering with
    /// a status the client may retry (425 Too Early here) — is told to retry:
    /// `503 temporarily_unavailable` to a programmatic caller, the sign-in error
    /// page to a browser. Not `invalid_client`, which would have the user re-add
    /// the connector. Neither body reflects the `client_id` URL or the cause, and
    /// nothing is remembered: the next request fetches again.
    #[tokio::test]
    async fn authorize_tells_a_cimd_client_to_retry_when_its_document_is_unavailable() {
        use axum::extract::{Query, State};
        let store = test_store();
        const DOWN: &str = "https://cimd-authorize-down.claude.ai/client.json";
        const EARLY: &str = "https://cimd-authorize-early.claude.ai/client.json";
        super::cimd_fixture::fail(DOWN, "connection reset by peer");
        super::cimd_fixture::answer(EARLY, 425);
        let query = |client_id: &str| super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: client_id.into(),
            redirect_uri: "http://127.0.0.1:1/cb".into(),
            state: Some("xyz".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: None,
        };
        let body_of = |resp: axum::response::Response| async {
            let content_type =
                resp.headers()[axum::http::header::CONTENT_TYPE].to_str().unwrap().to_owned();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (content_type, String::from_utf8(bytes.to_vec()).unwrap())
        };
        for (id, cause) in [(DOWN, "reset"), (EARLY, "425")] {
            let resp =
                super::authorize(State(store.clone()), json_headers(), Query(query(id))).await;
            assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE, "{id}");
            let (content_type, json) = body_of(resp).await;
            assert!(content_type.contains("json"), "{content_type}");
            assert!(json.contains("temporarily_unavailable"), "{json}");
            assert!(!json.contains("invalid_client"), "a retry, not a client to re-add: {json}");
            assert!(
                !json.contains(id) && !json.contains(cause),
                "the body reflects nothing: {json}"
            );
            let resp =
                super::authorize(State(store.clone()), html_headers(), Query(query(id))).await;
            assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE, "{id}");
            let (content_type, html) = body_of(resp).await;
            assert!(content_type.starts_with("text/html"), "{content_type}");
            assert!(html.contains("Try again in a moment"), "{html}");
            assert!(!html.contains(id) && !html.contains(cause), "the page reflects nothing");
            assert_eq!(super::cimd_fixture::hits(id), 2, "{id}: not remembered, so fetched again");
        }
    }

    /// `OAUTH_ALLOWED_REDIRECT_PREFIXES` entries parse to `(host, path)` only for a
    /// bare `https://host/path`; a port, query, fragment, or userinfo is refused
    /// (dropped) rather than silently discarded, and so is a non-https or root-path
    /// entry that would reopen the domain-wide hole.
    #[test]
    fn redirect_prefix_entry_parsing() {
        use super::parse_redirect_prefix;
        assert_eq!(
            parse_redirect_prefix("https://vendor.example/mcp/callback"),
            Some(("vendor.example".to_string(), "/mcp/callback".to_string()))
        );
        assert_eq!(
            parse_redirect_prefix("https://VENDOR.example/mcp/callback"),
            Some(("vendor.example".to_string(), "/mcp/callback".to_string()))
        );
        // The default `:443` is the same origin, so it is accepted and the port drops.
        assert_eq!(
            parse_redirect_prefix("https://vendor.example:443/mcp/callback"),
            Some(("vendor.example".to_string(), "/mcp/callback".to_string()))
        );
        // Silently-ignored components are refused rather than dropped.
        assert_eq!(parse_redirect_prefix("https://vendor.example:8443/mcp/callback"), None);
        assert_eq!(parse_redirect_prefix("https://vendor.example/mcp/callback?x=1"), None);
        assert_eq!(parse_redirect_prefix("https://vendor.example/mcp/callback#frag"), None);
        assert_eq!(parse_redirect_prefix("https://user@vendor.example/mcp/callback"), None);
        // Non-https and domain-wide (root or empty path) entries are refused.
        assert_eq!(parse_redirect_prefix("http://vendor.example/mcp/callback"), None);
        assert_eq!(parse_redirect_prefix("https://vendor.example/"), None);
        assert_eq!(parse_redirect_prefix("https://vendor.example"), None);
        assert_eq!(parse_redirect_prefix("not a url"), None);
    }

    /// A registered loopback redirect matches at ANY port (RFC 8252 §7.3 — the
    /// client binds an ephemeral port each run), but host and path must match,
    /// and a registered hosted URI grants no loopback latitude.
    #[test]
    fn registered_loopback_matches_any_port() {
        let reg = ClientReg::new(vec!["http://localhost:54321/callback".to_string()]);
        assert!(redirect_allowed(Some(&reg), "http://localhost:54321/callback"));
        assert!(redirect_allowed(Some(&reg), "http://localhost:61832/callback"));
        assert!(redirect_allowed(Some(&reg), "http://localhost/callback"));
        // Different path or host (even another loopback host): rejected.
        assert!(!redirect_allowed(Some(&reg), "http://localhost:61832/other"));
        assert!(!redirect_allowed(Some(&reg), "http://127.0.0.1:61832/callback"));
        // Look-alike hosts fail is_loopback_redirect on the requested side.
        assert!(!redirect_allowed(Some(&reg), "http://localhost.evil.com:54321/callback"));
        // A registered HOSTED uri gives no loopback latitude.
        let hosted = ClientReg::new(vec!["https://claude.ai/cb".to_string()]);
        assert!(!redirect_allowed(Some(&hosted), "http://localhost:1234/cb"));
    }

    #[test]
    fn loopback_rejects_lookalikes() {
        assert!(is_loopback_redirect("http://127.0.0.1:51000/callback"));
        assert!(is_loopback_redirect("http://[::1]:8080/cb"));
        assert!(!is_loopback_redirect("http://localhost.evil.com/cb"));
        assert!(!is_loopback_redirect("http://localhost@evil.com/cb"));
        assert!(!is_loopback_redirect("http://localhost:1234@evil.com/cb"));
        assert!(!is_loopback_redirect("https://evil.com/cb"));
    }

    /// RFC 6750 §3 / 9728: the `error` code appears only when a token was
    /// presented; the resource_metadata pointer is always present and carries the
    /// per-instance metadata URL verbatim.
    #[test]
    fn bearer_challenge_carries_error_only_for_presented_tokens() {
        let meta = "https://x.test/.well-known/oauth-protected-resource/mcp-beta";
        let with_token = super::bearer_challenge(true, meta);
        assert!(with_token.starts_with("Bearer "));
        assert!(with_token.contains("error=\"invalid_token\""));
        assert!(with_token.contains("error_description="));
        assert!(with_token.contains(&format!("resource_metadata=\"{meta}\"")));

        let no_token = super::bearer_challenge(false, meta);
        assert!(no_token.starts_with("Bearer "));
        assert!(
            !no_token.contains("error="),
            "a bare challenge must omit the error code: {no_token}"
        );
        assert!(no_token.contains(&format!("resource_metadata=\"{meta}\"")));
    }

    /// H3: the binding cookie is extracted by name from the `Cookie` header
    /// (among other cookies), and its absence yields `None` — `finish` then
    /// refuses to complete a flow the browser didn't start.
    #[test]
    fn connect_cookie_extracts_named_value() {
        use axum::http::{header::COOKIE, HeaderMap, HeaderValue};
        let mut store = test_store();
        store.public_url = "http://localhost:8000".into();
        let mut h = HeaderMap::new();
        assert_eq!(super::connect_cookie(&store, &h), None);
        h.insert(COOKIE, HeaderValue::from_static("other=1; mcp_connect=bind-xyz; last=2"));
        assert_eq!(super::connect_cookie(&store, &h).as_deref(), Some("bind-xyz"));
        // A different cookie name present but not ours -> None.
        let mut h2 = HeaderMap::new();
        h2.insert(COOKIE, HeaderValue::from_static("session=abc"));
        assert_eq!(super::connect_cookie(&store, &h2), None);
    }

    /// Over HTTPS the binding cookie is a `__Host-` cookie, one name per
    /// instance (a `__Host-` cookie must have `Path=/`), set `Secure` with no
    /// `Domain`; only that exact name is read, so a plain `mcp_connect` (one a
    /// sibling subdomain or a plaintext response could plant, listed first by
    /// a longer `Path`) is ignored. Plain HTTP keeps the plain, path-scoped
    /// cookie for local development.
    #[test]
    fn connect_cookie_is_host_only_over_https() {
        use axum::http::{header::COOKIE, HeaderMap, HeaderValue};
        let store = test_store();
        assert_eq!(super::connect_cookie_name(&store), "__Host-mcp_connect.mcp");
        let set = super::connect_set_cookie(&store, "bind-1", super::CONNECT_TTL).unwrap();
        assert_eq!(
            set.to_str().unwrap(),
            "__Host-mcp_connect.mcp=bind-1; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
        );
        let mut beta = store.clone();
        beta.mcp_path = "/mcp-beta".into();
        assert_eq!(super::connect_cookie_name(&beta), "__Host-mcp_connect.mcp-beta");
        beta.mcp_path = "/a.b".into();
        assert_eq!(super::connect_cookie_name(&beta), "__Host-mcp_connect.a%2Eb");

        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("mcp_connect=bind-planted"));
        assert_eq!(super::connect_cookie(&store, &h), None, "an unprefixed cookie is ignored");
        h.insert(
            COOKIE,
            HeaderValue::from_static(
                "mcp_connect=bind-planted; __Host-mcp_connect.mcp-beta=bind-beta; \
                 __Host-mcp_connect.mcp=bind-1",
            ),
        );
        assert_eq!(super::connect_cookie(&store, &h).as_deref(), Some("bind-1"));

        let mut http = store.clone();
        http.public_url = "http://localhost:8000".into();
        let set = super::connect_set_cookie(&http, "bind-2", super::CONNECT_TTL).unwrap();
        assert_eq!(
            set.to_str().unwrap(),
            "mcp_connect=bind-2; Path=/mcp/oauth; Max-Age=600; HttpOnly; SameSite=Lax"
        );
    }

    /// Guide: "never issue a token that outlives the grant." The token TTL is
    /// the grant's remaining lifetime when known — so a long session (e.g. the
    /// user picked a week) mints a correspondingly long token, with no fixed 1h
    /// cap — falling back to the default only when the expiration is unknown; an
    /// already-expired grant yields a zero TTL (the token is born invalid,
    /// steering the client to re-auth).
    #[test]
    fn token_ttl_tracks_grant_expiration() {
        use std::time::Duration;
        let default = Duration::from_secs(3600);
        let now_ns: u64 = 1_000_000_000_000_000_000;
        // No known expiration → the fallback default.
        assert_eq!(super::token_ttl(default, None, now_ns), default);
        // Grant known and longer than the default → the FULL remaining grant
        // (the old fixed 1h cap is gone: a 1-day grant mints a 1-day token).
        let far = now_ns + 86_400 * 1_000_000_000;
        assert_eq!(super::token_ttl(default, Some(far), now_ns), Duration::from_secs(86_400));
        // Grant known and shorter than the default (user picked 10 min) → that.
        let soon = now_ns + 600 * 1_000_000_000;
        assert_eq!(super::token_ttl(default, Some(soon), now_ns), Duration::from_secs(600));
        // Grant already expired → zero (never a negative-wrap).
        assert_eq!(super::token_ttl(default, Some(now_ns - 1), now_ns), Duration::ZERO);
    }

    /// RFC 7591 / guide: requested grant types are INTERSECTED with the
    /// supported set and the result returned (authoritative response); an empty
    /// request defaults to authorization_code; an intersection that loses
    /// authorization_code refuses the registration (None → the handler answers
    /// invalid_client_metadata) instead of minting a client that can't run any
    /// flow.
    #[test]
    fn granted_grant_types_intersects_and_refuses_codeless() {
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Empty request → the supported default.
        assert_eq!(super::granted_grant_types(&[]), Some(g(&["authorization_code"])));
        // Optimistic request → intersected, refresh_token visibly not granted.
        assert_eq!(
            super::granted_grant_types(&g(&["authorization_code", "refresh_token"])),
            Some(g(&["authorization_code"]))
        );
        // Requests whose intersection loses authorization_code are refused.
        assert_eq!(super::granted_grant_types(&g(&["refresh_token"])), None);
        assert_eq!(super::granted_grant_types(&g(&["client_credentials"])), None);
    }

    #[test]
    fn build_redirect_encodes_code_state_and_iss() {
        let iss = "https://mcp.example/mcp";
        let r = build_redirect("https://claude.ai/cb", "mcp-code-1", "abc/def", iss);
        // code, then state (when present), then the RFC 9207 iss, all percent-encoded.
        assert_eq!(
            r,
            "https://claude.ai/cb?code=mcp-code-1&state=abc%2Fdef&iss=https%3A%2F%2Fmcp.example%2Fmcp"
        );
        // Appends with & when the redirect already has a query; iss is present even
        // when the client sent no state.
        let r2 = build_redirect("https://x.test/cb?foo=1", "c", "", iss);
        assert_eq!(r2, "https://x.test/cb?foo=1&code=c&iss=https%3A%2F%2Fmcp.example%2Fmcp");
    }

    // Build an AuthStore over a dummy II instance (these tests never hit the
    // network — the connect paths are pure-local crypto/state).
    // Build an AuthStore over a dummy II instance, as if its mcp router were
    // nested at `/mcp` on `https://mcp.test`.
    /// Lenient store (tolerates a missing `resource`) — the default the bulk of
    /// the OAuth tests exercise. Strict RFC 8707 is covered by [`test_store_cfg`].
    fn test_store() -> super::AuthStore {
        test_store_cfg(false)
    }

    fn test_store_cfg(require_resource: bool) -> super::AuthStore {
        // As a deployment with CIMD on, and with CIMD state of its own so tests do
        // not see each other's flights; the off case sets this itself.
        new_store(require_resource).with_cimd(true)
    }

    /// A store exactly as [`super::AuthStore::new`] builds it with CIMD off, CIMD
    /// state shared process-wide.
    fn new_store(require_resource: bool) -> super::AuthStore {
        use candid::Principal;
        use imcp2_core::identities::{Identities, IiInstance};
        let agent =
            crate::Agent::builder().with_url("https://ii.test").build().expect("test agent");
        let ids = Identities::new(
            IiInstance {
                name: "test",
                ii_url: "https://ii.test".into(),
                ii_canister: Principal::anonymous(),
            },
            agent,
        );
        super::AuthStore::new(
            ids,
            super::SharedClients(super::ClientStore::with(
                std::collections::HashMap::new(),
                std::env::temp_dir(),
            )),
            "https://mcp.test".into(),
            "/mcp".into(),
            require_resource,
            false,
        )
    }

    /// A vendor's fetch failures are warned about at most once a minute — a caller
    /// rotating paths on a vetted host cannot flood the log — and each vendor
    /// has its own minute.
    #[test]
    fn cimd_warnings_are_sampled_per_vendor() {
        let state = super::CimdState::new();
        assert!(state.warn_permitted("claude.ai"));
        assert!(!state.warn_permitted("claude.ai"));
        assert!(state.warn_permitted("chatgpt.com"));
        *state.warned.lock().unwrap().get_mut("claude.ai").unwrap() -=
            std::time::Duration::from_secs(61);
        assert!(state.warn_permitted("claude.ai"));
    }

    /// Every store in the process shares one CIMD state: the bundled binary
    /// mounts a store per II instance, and the in-flight bounds must hold across
    /// them — two mounts must not mean twice the fetches — as must the cache.
    #[test]
    fn cimd_state_is_shared_by_every_store() {
        use std::sync::Arc;
        let (a, b) = (new_store(false), new_store(false));
        assert!(Arc::ptr_eq(&a.cimd, &b.cimd), "stores must share the process's CIMD state");
        // The test stores keep their own, so tests do not see each other's flights.
        let (c, d) = (test_store(), test_store());
        assert!(!Arc::ptr_eq(&c.cimd, &d.cimd) && !Arc::ptr_eq(&c.cimd, &a.cimd));
    }

    /// A request header map that accepts HTML — i.e. a browser hitting the
    /// front-channel `/oauth/authorize`.
    fn html_headers() -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("text/html,application/xhtml+xml,*/*"),
        );
        h
    }

    /// A request header map for a programmatic OAuth caller (no HTML).
    fn json_headers() -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("application/json"),
        );
        h
    }

    async fn seed_pending(store: &super::AuthStore, id: &str, cookie: &str) {
        // Record a pending authorization the way `authorize` does — through the
        // bounded insert — just without the browser redirect around it.
        store
            .insert_pending(
                id.to_string(),
                super::AuthzPending {
                    client_id: "c".into(),
                    redirect_uri: "https://app.test/cb".into(),
                    client_state: String::new(),
                    code_challenge: Some("cc".into()),
                    cookie: cookie.into(),
                    created: tokio::time::Instant::now(),
                    code: None,
                    redeeming: false,
                },
            )
            .await;
    }

    // ---- Bounded state (CWE-770) --------------------------------------------

    // `make_room` frees a slot by dropping what has already EXPIRED (zero
    // remaining lifetime) and only then whatever expires soonest, so a bounded
    // map degrades by losing its deadest entries instead of refusing the caller.
    #[test]
    fn make_room_drops_expired_before_the_soonest_to_expire() {
        let mut map: HashMap<&str, Duration> = HashMap::new();
        map.insert("expired", Duration::ZERO);
        map.insert("expires-soon", Duration::from_secs(1));
        map.insert("expires-later", Duration::from_secs(60));

        super::make_room(&mut map, 3, |remaining| *remaining);
        assert_eq!(map.len(), 2, "one slot freed");
        assert!(!map.contains_key("expired"), "the expired entry goes first");

        // Nothing expired left: the one closest to expiry makes the room.
        super::make_room(&mut map, 2, |remaining| *remaining);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("expires-later") && !map.contains_key("expires-soon"));
    }

    // Pending connects are capped: `/oauth/authorize` is unauthenticated, so a
    // flood must churn its own entries out instead of growing the map. (WHICH
    // entry a full map gives up is the eviction policy, pinned by the two
    // `make_room` tests; here the invariant is that the map never grows past its
    // cap and that the connect just started is the one kept.)
    #[tokio::test]
    async fn pending_connects_are_capped() {
        let cap = imcp2_core::identities::MAX_PENDING_CONNECTS;
        let store = test_store();
        for i in 0..cap + 16 {
            seed_pending(&store, &format!("sess-{i}"), "bind").await;
        }

        let authz = store.authz.read().await;
        assert_eq!(authz.len(), cap, "the map never grows past its cap");
        assert!(
            authz.contains_key(&format!("sess-{}", cap + 15)),
            "the connect just started is never the one evicted"
        );
    }

    // At the cap, admitting a connect evicts only the OLDEST entry, so the other
    // expired connects inside their retention still answer "expired". Evicting
    // by redeemable time instead would purge every retained one in one go.
    #[tokio::test(start_paused = true)]
    async fn a_full_map_evicts_only_its_oldest_retained_connect() {
        let cap = imcp2_core::identities::MAX_PENDING_CONNECTS;
        let store = test_store();
        seed_pending(&store, "old-1", "bind").await;
        tokio::time::advance(Duration::from_secs(1)).await;
        seed_pending(&store, "old-2", "bind").await;
        tokio::time::advance(super::CONNECT_TTL).await;
        for i in 2..cap {
            seed_pending(&store, &format!("live-{i}"), "bind").await;
        }

        seed_pending(&store, "newest", "bind").await;

        let authz = store.authz.read().await;
        assert_eq!(authz.len(), cap);
        assert!(!authz.contains_key("old-1"), "the oldest connect makes the room");
        assert!(authz.contains_key("old-2"), "the other expired connect is still retained");
        assert!(authz.contains_key("live-2") && authz.contains_key("newest"));
    }

    /// RFC 7636 Appendix B's challenge: what a spec-conformant S256 client sends.
    const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// An authorize request from `client-x` that passes every check, for a test
    /// to break in exactly one place.
    fn valid_authorize_query(redirect_uri: &str) -> super::AuthorizeQuery {
        super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: "client-x".into(),
            redirect_uri: redirect_uri.into(),
            state: Some("xyz".into()),
            code_challenge: Some(RFC7636_CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: None,
        }
    }

    /// Fill `store`'s session map with exactly
    /// [`MAX_PENDING_CONNECTS`](imcp2_core::identities::MAX_PENDING_CONNECTS)
    /// pending connects and return their ids. Minting one more session then
    /// evicts one of them (the session map's admission bound), so whether they
    /// all survive a request tells whether it minted a session: the map is
    /// private to `imcp2-core`, and `authorize` mints under a random id.
    async fn fill_session_map(store: &super::AuthStore) -> Vec<String> {
        let ids: Vec<String> = (0..imcp2_core::identities::MAX_PENDING_CONNECTS)
            .map(|i| format!("sess-probe-{i}"))
            .collect();
        for id in &ids {
            store.identities.registration_pubkey_b64(id).await.expect("room for the probe");
        }
        ids
    }

    /// How many of `ids` still have a session.
    async fn sessions_left(store: &super::AuthStore, ids: &[String]) -> usize {
        let mut left = 0;
        for id in ids {
            left += usize::from(store.identities.session_principal(id).await.is_some());
        }
        left
    }

    /// Run `query` through `authorize` as a programmatic caller and assert that it
    /// is refused as `invalid_request` without a trace: no pending connect is
    /// recorded and no session is minted (`probe` is from [`fill_session_map`]).
    async fn assert_refused_without_trace(
        store: &super::AuthStore,
        probe: &[String],
        query: super::AuthorizeQuery,
        what: &str,
    ) {
        use axum::extract::{Query, State};
        let resp = super::authorize(State(store.clone()), json_headers(), Query(query)).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "{what} must be refused");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "invalid_request", "{what}: {body}");
        assert!(store.authz.read().await.is_empty(), "{what} must record no pending connect");
        assert_eq!(sessions_left(store, probe).await, probe.len(), "{what} must mint no session");
    }

    // The S256 shape check accepts everything `pkce_s256` can produce and
    // nothing else: no padding, no standard-base64 `+` or `/`, no other length.
    #[test]
    fn is_s256_challenge_accepts_exactly_the_s256_shape() {
        assert!(super::is_s256_challenge(RFC7636_CHALLENGE));
        for verifier in ["verifier", "", "~.-_", "v".repeat(128).as_str()] {
            let challenge = pkce_s256(verifier);
            assert!(super::is_s256_challenge(&challenge), "must accept {challenge}");
        }

        for bad in [
            String::new(),
            RFC7636_CHALLENGE[..42].to_string(),
            format!("{RFC7636_CHALLENGE}A"),
            // `=`-padded (44 characters), and 43 characters ending in `=`.
            format!("{RFC7636_CHALLENGE}="),
            format!("{}=", &RFC7636_CHALLENGE[..42]),
            // Standard base64's `+` and `/` in place of `-` and `_`.
            RFC7636_CHALLENGE.replace('-', "+"),
            format!("{}/", &RFC7636_CHALLENGE[..42]),
            // 43 bytes, but not of the alphabet.
            format!("{}é", &RFC7636_CHALLENGE[..41]),
            "A".repeat(300 * 1024),
        ] {
            assert!(!super::is_s256_challenge(&bad), "must refuse {bad:.60}");
        }
    }

    // A malformed challenge is refused at `/oauth/authorize`, before anything is
    // minted or recorded, rather than after a sign-in whose code could never be
    // exchanged. The RFC 7636 challenge still goes through, and minting its
    // session is visible to the probe, so the probe can tell.
    #[tokio::test]
    async fn authorize_refuses_a_malformed_challenge_before_minting_anything() {
        use axum::extract::{Query, State};
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        let store = test_store();
        store.clients.seed("client-x", vec![redirect]).await;
        let probe = fill_session_map(&store).await;
        let with_challenge = |challenge: &str| super::AuthorizeQuery {
            code_challenge: Some(challenge.into()),
            ..valid_authorize_query(redirect)
        };

        for (bad, what) in [
            (RFC7636_CHALLENGE[..42].to_string(), "a 42-character challenge"),
            (format!("{RFC7636_CHALLENGE}A"), "a 44-character challenge"),
            (format!("{RFC7636_CHALLENGE}="), "an `=`-padded challenge"),
            (RFC7636_CHALLENGE.replace('-', "+"), "a challenge with `+`"),
            (format!("{}/", &RFC7636_CHALLENGE[..42]), "a challenge with `/`"),
            ("A".repeat(300 * 1024), "a 300 KiB challenge"),
        ] {
            assert_refused_without_trace(&store, &probe, with_challenge(&bad), what).await;
        }

        // A browser gets the friendly screen naming the cause.
        let resp = super::authorize(
            State(store.clone()),
            html_headers(),
            Query(with_challenge(&"A".repeat(300 * 1024))),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains("PKCE") && html.contains("report it"), "{html}");

        let resp = super::authorize(
            State(store.clone()),
            axum::http::HeaderMap::new(),
            Query(with_challenge(RFC7636_CHALLENGE)),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::FOUND, "a valid challenge is accepted");
        let authz = store.authz.read().await;
        assert_eq!(authz.len(), 1);
        let pending = authz.values().next().unwrap();
        assert_eq!(pending.code_challenge.as_deref(), Some(RFC7636_CHALLENGE));
        assert_eq!(sessions_left(&store, &probe).await, probe.len() - 1, "the probe sees a mint");
    }

    /// The self-describing id a shared-mode node mints for a client that
    /// registered the Claude callback and a loopback callback.
    fn dcr_client_id() -> String {
        crate::shared::dcr::encode_client_id(&[
            "https://claude.ai/api/mcp/auth_callback".to_string(),
            "http://127.0.0.1:33418/callback".to_string(),
        ])
        .expect("a valid registration")
    }

    // A server that does not share sessions (as every test store here) still
    // honours an `imcp2_dcr1.` id, so clients survive sharing being turned off:
    // the redirects it carries pass exactly as registered ones would (loopback
    // on any port), others do not, nothing is stored, and authorize goes on to II.
    #[tokio::test]
    async fn a_dcr_id_authorizes_without_a_stored_registration() {
        use super::ClientCheck;
        use axum::extract::{Query, State};
        let store = test_store();
        let id = dcr_client_id();
        let check = |redirect: &'static str| store.validate_client(&id, redirect);
        assert_eq!(check("https://claude.ai/api/mcp/auth_callback").await, ClientCheck::Allowed);
        assert_eq!(check("http://127.0.0.1:33418/callback").await, ClientCheck::Allowed);
        assert_eq!(check("http://127.0.0.1:51234/callback").await, ClientCheck::Allowed);
        assert_eq!(check("http://127.0.0.1:51234/other").await, ClientCheck::Refused);
        assert_eq!(check("https://claude.ai/api/mcp/auth_callback/x").await, ClientCheck::Refused);
        assert_eq!(
            check("https://chatgpt.com/connector_platform_oauth_redirect").await,
            ClientCheck::Refused
        );
        assert!(store.clients.registrations.read().await.is_empty(), "nothing is stored");

        let resp = super::authorize(
            State(store.clone()),
            axum::http::HeaderMap::new(),
            Query(super::AuthorizeQuery {
                client_id: id,
                ..valid_authorize_query("https://claude.ai/api/mcp/auth_callback")
            }),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::FOUND);
        assert_eq!(store.authz.read().await.len(), 1);
    }

    // The id only says what the client would have registered; the hosted-redirect
    // allow-list still decides. A redirect the allow-list refuses is refused even
    // though the id lists it, exactly as it would be for a stored registration.
    #[tokio::test]
    async fn a_dcr_id_cannot_list_its_way_past_the_allow_list() {
        use super::ClientCheck;
        let store = test_store();
        for refused in [
            "https://evil.example/callback",
            "http://claude.ai/api/mcp/auth_callback",
            "https://claude.ai/page/somebody",
            "http://127.0.0.1:33418/callback?code=injected",
            "https://user@claude.ai/api/mcp/auth_callback",
        ] {
            assert!(!redirect_uri_permitted(refused), "{refused}");
            let id = crate::shared::dcr::encode_client_id(&[refused.to_string()]).unwrap();
            assert_eq!(
                store.validate_client(&id, refused).await,
                ClientCheck::Refused,
                "{refused}"
            );
        }
    }

    // An id that does not decode is not a self-describing id at all: it takes the
    // ordinary path, which refuses it as an unknown client, or (were such a string
    // ever registered) honours the registration. Legacy `client-*` ids are untouched.
    #[tokio::test]
    async fn malformed_dcr_ids_and_legacy_ids_take_the_registration_path() {
        use super::ClientCheck;
        use axum::extract::{Query, State};
        let store = test_store();
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        let id = dcr_client_id();
        let malformed = [
            format!("{id}="),
            id.replacen("imcp2_dcr1.", "imcp2_dcr1.!", 1),
            id.replacen("imcp2_dcr1.", "imcp2_dcr2.", 1),
            format!("{id}AA"),
            "imcp2_dcr1.".to_string(),
        ];
        for bad in &malformed {
            assert_eq!(store.validate_client(bad, redirect).await, ClientCheck::Refused, "{bad}");
            // End to end, exactly the refusal an unknown `client-*` id gets: no
            // redirect, `invalid_client`, and no pending connect recorded.
            let resp = super::authorize(
                State(store.clone()),
                axum::http::HeaderMap::new(),
                Query(super::AuthorizeQuery {
                    client_id: bad.clone(),
                    ..valid_authorize_query(redirect)
                }),
            )
            .await;
            assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "{bad}");
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains("\"invalid_client\""), "{bad}: {body}");
            assert!(store.authz.read().await.is_empty(), "{bad}");
        }
        store.clients.seed(&malformed[0], vec![redirect]).await;
        assert_eq!(store.validate_client(&malformed[0], redirect).await, ClientCheck::Allowed);

        store.clients.seed("client-legacy", vec![redirect]).await;
        assert_eq!(store.validate_client("client-legacy", redirect).await, ClientCheck::Allowed);
        assert_eq!(
            store.validate_client("client-legacy", "http://127.0.0.1:33418/callback").await,
            ClientCheck::Refused
        );
        assert_eq!(store.validate_client("client-unknown", redirect).await, ClientCheck::Refused);
    }

    // The client's `state` is capped: over the cap is refused before anything is
    // minted or recorded, and a `state` exactly at the cap is stored whole.
    #[tokio::test]
    async fn authorize_bounds_the_client_state() {
        use axum::extract::{Query, State};
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        let store = test_store();
        store.clients.seed("client-x", vec![redirect]).await;
        let probe = fill_session_map(&store).await;
        let with_state = |len: usize| super::AuthorizeQuery {
            state: Some("s".repeat(len)),
            ..valid_authorize_query(redirect)
        };

        for (len, what) in [
            (300 * 1024, "a 300 KiB state"),
            (super::MAX_CLIENT_STATE_LEN + 1, "a state one byte over the cap"),
        ] {
            assert_refused_without_trace(&store, &probe, with_state(len), what).await;
        }

        let resp = super::authorize(
            State(store.clone()),
            axum::http::HeaderMap::new(),
            Query(with_state(super::MAX_CLIENT_STATE_LEN)),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::FOUND, "a state at the cap is accepted");
        let authz = store.authz.read().await;
        assert_eq!(authz.len(), 1);
        let pending = authz.values().next().unwrap();
        assert_eq!(pending.client_state, "s".repeat(super::MAX_CLIENT_STATE_LEN));
        assert_eq!(sessions_left(&store, &probe).await, probe.len() - 1);
    }

    // A loopback redirect is matched on its parsed form but stored as given, so
    // padding the parser discards passes the match; the length cap is what stops
    // it. A registered loopback URI at the registration cap, asked for on the
    // longest port, still fits.
    #[tokio::test]
    async fn authorize_bounds_a_padded_loopback_redirect() {
        use axum::extract::{Query, State};
        let store = test_store();
        let path = "p".repeat(super::MAX_REDIRECT_URI_LEN - "http://127.0.0.1/".len());
        let longest = format!("http://127.0.0.1/{path}");
        assert_eq!(longest.len(), super::MAX_REDIRECT_URI_LEN);
        store.clients.seed("client-x", vec!["http://127.0.0.1/cb", longest.as_str()]).await;
        let probe = fill_session_map(&store).await;

        for (padded, what) in [
            (format!("http://127.0.0.1:{}4321/cb", "0".repeat(60_000)), "a zero-padded port"),
            (format!("http://127.0.0.1:4321/c{}b", "\t".repeat(60_000)), "tabs in the path"),
            (format!("http://127.0.0.1:4321{}/cb", "/.".repeat(30_000)), "dot segments"),
        ] {
            assert_eq!(
                store.validate_client("client-x", &padded).await,
                super::ClientCheck::Allowed,
                "{what} passes the loopback match, so only the cap stops it"
            );
            assert_refused_without_trace(&store, &probe, valid_authorize_query(&padded), what)
                .await;
        }

        let on_longest_port = format!("http://127.0.0.1:65535/{path}");
        assert_eq!(on_longest_port.len(), super::MAX_AUTHORIZE_REDIRECT_URI_LEN);
        let resp = super::authorize(
            State(store.clone()),
            axum::http::HeaderMap::new(),
            Query(valid_authorize_query(&on_longest_port)),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::FOUND, "the longest real redirect fits");
        let authz = store.authz.read().await;
        assert_eq!(authz.values().next().unwrap().redirect_uri, on_longest_port);
    }

    // The registration store is LRU-bounded: open (unauthenticated) DCR means the
    // map must be capped, and the entry unused for longest goes — every
    // `/oauth/authorize` refreshes its client's stamp, so registrations that are
    // actually signing users in outlive a flood of never-used ones.
    #[test]
    fn make_room_for_client_evicts_least_recently_used() {
        let mut clients: HashMap<String, ClientReg> = (0..super::MAX_CLIENTS)
            .map(|i| {
                let mut reg = ClientReg::new(vec!["http://localhost/cb".to_string()]);
                reg.last_used = 1_000 + i as u64; // client-0 is the least recently used
                (format!("client-{i}"), reg)
            })
            .collect();

        super::make_room_for_client(&mut clients);

        assert_eq!(clients.len(), super::MAX_CLIENTS - 1, "room for exactly one more client");
        assert!(!clients.contains_key("client-0"), "the least-recently-used registration goes");
        assert!(clients.contains_key(&format!("client-{}", super::MAX_CLIENTS - 1)));
    }

    // Using a client (an authorize that accepts its redirect) refreshes its LRU
    // stamp; a rejected redirect does not, so a probe can't keep a stale
    // registration alive.
    #[tokio::test]
    async fn a_used_client_is_marked_recently_used() {
        let store = test_store();
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        store.clients.seed("client-x", vec![redirect]).await;
        let backdate = || async {
            store
                .clients
                .registrations
                .write()
                .await
                .get_mut("client-x")
                .expect("client")
                .last_used = 0;
        };
        let stamp = || async { store.clients.registrations.read().await["client-x"].last_used };

        backdate().await;
        assert_eq!(store.validate_client("client-x", redirect).await, super::ClientCheck::Allowed);
        assert!(stamp().await > 0, "an accepted redirect refreshes the LRU stamp");

        backdate().await;
        assert_eq!(
            store.validate_client("client-x", "https://claude.ai/api/mcp/auth_callback/nope").await,
            super::ClientCheck::Refused
        );
        assert_eq!(stamp().await, 0, "a rejected redirect must not refresh the stamp");
    }

    // The periodic sweep returns the memory expired entries hold, and leaves live
    // state alone. A zero-TTL token is exactly what `token_ttl` mints for an
    // already-expired grant, so it stands in for "token whose grant has lapsed".
    #[tokio::test]
    async fn reap_expired_drops_dead_state_and_keeps_live_state() {
        let store = test_store();
        seed_pending(&store, "sess-live", "bind-live").await;
        let token = |ttl: Duration| super::TokenInfo {
            principal: "p".into(),
            session_id: "sess-live".into(),
            created: std::time::Instant::now(),
            ttl,
        };
        {
            let mut tokens = store.tokens.write().await;
            tokens.insert("dead".into(), token(Duration::ZERO));
            tokens.insert("live".into(), token(Duration::from_secs(3600)));
        }

        let reaped = store.reap_expired().await;

        assert_eq!(reaped.tokens, 1, "the lapsed token is dropped");
        assert_eq!(reaped.pending, 0, "a connect still inside its TTL is kept");
        assert_eq!(reaped.codes, 0);
        let tokens = store.tokens.read().await;
        assert!(tokens.contains_key("live") && !tokens.contains_key("dead"));
        assert!(store.authz.read().await.contains_key("sess-live"));
    }

    // A sign-in finished after its connect's TTL is told the connect EXPIRED.
    // The sweep used to drop the entry within a minute of expiry, after which
    // the redeem could only answer "unknown or already used", the same words as
    // a restart or a reloaded callback page. The entry now outlives its TTL by
    // EXPIRED_CONNECT_RETENTION, sweeps included, and only then is forgotten.
    #[tokio::test(start_paused = true)]
    async fn a_connect_redeemed_after_its_ttl_is_reported_expired() {
        async fn redeem_error(store: &super::AuthStore, state: &str) -> String {
            let resp = super::connect_redeem(
                axum::extract::State(store.clone()),
                axum::http::HeaderMap::new(),
                axum::Json(super::RedeemBody { state: state.into(), delegation: String::new() }),
            )
            .await;
            assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            json["error"].as_str().expect("an error message").to_owned()
        }
        let store = test_store();
        seed_pending(&store, "sess-slow", "bind-slow").await;

        // Well past the TTL, with the sweep having run: still known, as expired.
        tokio::time::advance(super::CONNECT_TTL + Duration::from_secs(5 * 60)).await;
        assert_eq!(store.reap_expired().await.pending, 0, "an expired connect is kept");
        let error = redeem_error(&store, "sess-slow").await;
        assert!(error.contains("has expired"), "{error}");

        // Once the retention runs out, the sweep forgets it.
        tokio::time::advance(super::EXPIRED_CONNECT_RETENTION).await;
        assert_eq!(store.reap_expired().await.pending, 1, "then it is dropped");
        let error = redeem_error(&store, "sess-slow").await;
        assert!(error.contains("unknown or already used"), "{error}");
    }

    // A redemption that started in time gets its code even if it finishes past
    // the TTL: the TTL bounds when a redemption may start, and by now II has
    // registered the session (replacing the user's previous one), so refusing
    // would leave them with neither. A session reaped mid-call never gets this
    // far: `imcp2-core` fails the redemption instead of re-creating it. Within
    // the TTL the code is minted, idempotently.
    #[tokio::test(start_paused = true)]
    async fn a_redemption_started_in_time_gets_its_code_even_past_the_ttl() {
        let store = test_store();
        seed_pending(&store, "sess-in-time", "bind").await;
        seed_pending(&store, "sess-slow", "bind").await;

        let minted = super::reserve_code(&store, "sess-in-time", "code-1".into(), [0; 32]).await;
        assert_eq!(minted, Ok(("code-1".to_owned(), true)));
        let again = super::reserve_code(&store, "sess-in-time", "code-2".into(), [0; 32]).await;
        assert_eq!(again, Ok(("code-1".to_owned(), false)), "the first code, idempotently");

        // A slow attempt: claimed in time, its registration granted, done past the TTL.
        let claim = super::claim_redemption(&store, "sess-slow").await;
        assert!(matches!(claim, super::RedeemClaim::Claimed(_)));
        store.identities.set_grant_expiration("sess-slow", u64::MAX).await;
        tokio::time::advance(super::CONNECT_TTL).await;

        let slow = super::reserve_code(&store, "sess-slow", "code-3".into(), [0; 32]).await;
        assert_eq!(slow, Ok(("code-3".to_owned(), true)));
        assert_eq!(
            store.identities.grant_expiration_ns("sess-slow").await,
            Some(u64::MAX),
            "its session keeps the grant the code will reach"
        );
        drop(claim);
    }

    // A redemption whose connect vanished while it ran (evicted at the cap, or
    // forgotten past its retention) gets no code, and the session its
    // registration granted is discarded: no code will reach it, and with a grant
    // recorded nothing else would drop it before the grant expired.
    #[tokio::test]
    async fn a_redemption_whose_connect_is_gone_gets_no_code() {
        let store = test_store();
        seed_pending(&store, "sess-gone", "bind").await;
        let claim = super::claim_redemption(&store, "sess-gone").await;
        assert!(matches!(claim, super::RedeemClaim::Claimed(_)));
        store.identities.set_grant_expiration("sess-gone", u64::MAX).await;
        store.authz.write().await.remove("sess-gone");

        let refused = super::reserve_code(&store, "sess-gone", "code-1".into(), [0; 32]).await;

        assert_eq!(
            refused,
            Err("This connect request is no longer available. Restart from your client.")
        );
        assert_eq!(
            store.identities.grant_expiration_ns("sess-gone").await,
            None,
            "the granted session no code will reach is discarded"
        );
        drop(claim);
    }

    // No attempt starts on a connect past its TTL, even for a request that passed
    // the gate just before it: the claim rechecks the TTL under the lock, so such
    // a request answers "expired" instead of starting a registration past it.
    #[tokio::test(start_paused = true)]
    async fn no_attempt_is_claimed_on_a_connect_past_its_ttl() {
        let store = test_store();
        seed_pending(&store, "sess-x", "bind").await;
        tokio::time::advance(super::CONNECT_TTL).await;

        let claim = super::claim_redemption(&store, "sess-x").await;
        assert!(matches!(claim, super::RedeemClaim::Expired));
        assert!(!store.authz.read().await["sess-x"].redeeming, "nothing was claimed");
    }

    // ---- Connect: link + redeem ---------------------------------------------

    // The II link carries `registration_key` = base64url(DER(pub(X))) (the
    // param II's #4093 frontend parses; its presence selects the flow) in
    // addition to the callback/state/ttl fragment, all in the URL fragment.
    #[test]
    fn v2_link_carries_registration_key() {
        let store = test_store();
        let url = super::ii_mcp_url(&store, "sess-1", "PUBX");
        assert!(url.starts_with("https://ii.test/mcp#"), "everything rides the fragment: {url}");
        assert!(url.contains("state=sess-1"));
        assert!(url.contains("registration_key=PUBX"));
        // The fragment is attacker-craftable, so it must never ASSERT branding:
        // II asks the server (`/branding?state=…`), which answers from the
        // session's validated redirect (see `branding_is_bound_to_the_session`).
        assert!(!url.contains("connector"), "no branding hint in the fragment: {url}");
        // The callback lives under the instance's mount ({public_url}{mcp_path}).
        let encoded =
            urlencoding::encode("https://mcp.test/mcp/oauth/connect/callback").into_owned();
        assert!(url.contains(&format!("callback={encoded}")), "callback under the mount: {url}");
    }

    /// Record a pending connect for `redirect` the way `authorize` does (through
    /// the bounded insert), created now on tokio's clock.
    async fn seed_pending_redirect(store: &super::AuthStore, id: &str, redirect: &str) {
        store
            .insert_pending(
                id.to_string(),
                super::AuthzPending {
                    client_id: "c".into(),
                    redirect_uri: redirect.into(),
                    client_state: String::new(),
                    code_challenge: Some("cc".into()),
                    cookie: "k".into(),
                    created: tokio::time::Instant::now(),
                    code: None,
                    redeeming: false,
                },
            )
            .await;
    }

    /// GET `/branding?state=` for `state`: the status and (on 200) the JSON body.
    async fn branding_for(
        store: &super::AuthStore,
        state: Option<&str>,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        use axum::extract::{Query, State};
        let resp = crate::branding::branding_metadata(
            State(store.clone()),
            Ok(Query(crate::branding::BrandingQuery { state: state.map(str::to_string) })),
        )
        .await;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    // Branding is BOUND to the authorization session: II asks by `state`, and the
    // server answers from that pending connect's VALIDATED redirect — never from
    // anything the craftable fragment asserts. So a loopback/native client that
    // drives navigation cannot make its own (valid) session read as a vetted
    // connector: there is no slug to add or swap, and its session's redirect is
    // loopback. Unknown, missing, and expired states all get the same 404.
    #[tokio::test(start_paused = true)]
    async fn branding_is_bound_to_the_session() {
        use axum::http::StatusCode;
        let store = test_store();
        let seeded = tokio::time::Instant::now();
        seed_pending_redirect(&store, "sess-claude", "https://claude.ai/api/mcp/auth_callback")
            .await;
        seed_pending_redirect(&store, "sess-native", "http://127.0.0.1:5173/cb").await;
        // Validation trims a trailing root dot, so branding must too.
        seed_pending_redirect(&store, "sess-dot", "https://claude.ai./api/mcp/auth_callback").await;
        // Every lookup below runs one second before the connects expire, so the
        // answers hold right up to the boundary (checked from the other side last).
        tokio::time::advance(super::CONNECT_TTL - std::time::Duration::from_secs(1)).await;

        // A vetted session reads as its connector, with the logo under the issuer.
        let (status, doc) = branding_for(&store, Some("sess-claude")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(doc["name"], "Claude");
        assert_eq!(doc["verified"], true);
        assert_eq!(doc["logo"], "https://mcp.test/mcp/branding/claude/logo");

        // The core of the finding: a valid NATIVE session gets no branding.
        assert_eq!(branding_for(&store, Some("sess-native")).await.0, StatusCode::NOT_FOUND);

        // The trailing-dot form of a vetted redirect keeps its branding.
        let (status, doc) = branding_for(&store, Some("sess-dot")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(doc["name"], "Claude");

        // Unknown and missing states are indistinguishable from "no branding".
        assert_eq!(branding_for(&store, Some("sess-unknown")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(branding_for(&store, None).await.0, StatusCode::NOT_FOUND);

        // Read-only: the lookups neither consumed nor advanced the pending
        // connect, so the handshake proceeds exactly as if II never asked.
        {
            let authz = store.authz.read().await;
            let pending = authz.get("sess-claude").expect("still pending");
            assert_eq!(pending.redirect_uri, "https://claude.ai/api/mcp/auth_callback");
            assert_eq!(pending.created, seeded, "a lookup must not re-stamp the connect");
            assert_eq!(pending.remaining(), std::time::Duration::from_secs(1));
            assert!(pending.code.is_none() && !pending.redeeming);
        }

        // An EXPIRED connect is gone for branding, by the handshake's own
        // definition of expired (`AuthzPending::remaining`) — even while the map
        // still RETAINS it so the redeem gate can tell a late sign-in it expired.
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(store.authz.read().await.contains_key("sess-claude"), "retained after expiry");
        assert_eq!(branding_for(&store, Some("sess-claude")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(branding_for(&store, Some("sess-dot")).await.0, StatusCode::NOT_FOUND);
    }

    // The allow-list invariant (II #4091 matches by EXACT string equality): the
    // /.well-known/ii-auth-callbacks document must declare, verbatim, the same
    // callback URLs the II links embed — for every instance. Built from one
    // helper (`connect_callback_url`) so they cannot drift; this test locks
    // that in end to end.
    #[tokio::test]
    async fn auth_callbacks_declares_link_callbacks_verbatim() {
        use axum::extract::State;
        use candid::Principal;
        use imcp2_core::identities::{Identities, IiInstance};
        let make = |mcp_path: &'static str| {
            let agent =
                crate::Agent::builder().with_url("https://ii.test").build().expect("test agent");
            super::AuthStore::new(
                Identities::new(
                    IiInstance {
                        name: "t",
                        ii_url: "https://ii.test".into(),
                        ii_canister: Principal::anonymous(),
                    },
                    agent,
                ),
                super::SharedClients(super::ClientStore::with(
                    std::collections::HashMap::new(),
                    std::env::temp_dir(),
                )),
                "https://mcp.test".into(),
                mcp_path.into(),
                false,
                false,
            )
        };
        // Both instances, so the allow-list covers each mount.
        let prod = make("/mcp");
        let beta = make("/mcp-beta");

        let r = super::auth_callbacks(State(vec![prod.clone(), beta.clone()])).await;
        assert_eq!(r.status(), axum::http::StatusCode::OK);
        assert!(
            r.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("application/json")),
            "II requires an application/json content type"
        );
        // Fail-closed infrastructure must not be servable stale by an
        // intermediary cache: the response itself forbids storing.
        assert_eq!(
            r.headers().get(axum::http::header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "the allow-list must be non-cacheable"
        );
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let declared: Vec<String> = v["callbacks"]
            .as_array()
            .expect("callbacks array")
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        assert_eq!(declared.len(), 2, "one entry per instance");

        // Each declared entry must equal the callback embedded in that
        // instance's II link, byte for byte.
        for (store, link) in [
            (&prod, super::ii_mcp_url(&prod, "s", "K")),
            (&beta, super::ii_mcp_url(&beta, "s", "K")),
        ] {
            let expected = super::connect_callback_url(store);
            assert!(declared.contains(&expected), "{expected} must be declared: {declared:?}");
            let encoded = format!("callback={}", urlencoding::encode(&expected));
            assert!(link.contains(&encoded), "the II link must embed the declared URL: {link}");
        }
        // Both entries share the origin II fetches the document from, and no
        // entry carries a fragment (II rejects both).
        for d in &declared {
            assert!(d.starts_with("https://mcp.test"), "same-origin entries only: {d}");
            assert!(!d.contains('#'), "no fragments in declared callbacks: {d}");
        }
    }

    // /oauth/authorize hands the browser to II with a real HTTP 302 (not a 200 +
    // JS page): lock in the status, the `Location` (the II link with its fragment
    // params intact), `Referrer-Policy: no-referrer`, and the binding cookie, so a
    // regression to a script-driven hop or a dropped header is caught.
    #[tokio::test]
    async fn authorize_redirects_302_with_fragment_cookie_and_no_referrer() {
        use axum::extract::{Query, State};
        let store = test_store();
        // Register a client so `validate_client` passes and we reach the redirect.
        store.clients.seed("client-x", vec!["https://claude.ai/api/mcp/auth_callback"]).await;
        let resp = super::authorize(
            State(store.clone()),
            // The success path is Accept-agnostic; an empty header map is fine.
            axum::http::HeaderMap::new(),
            Query(super::AuthorizeQuery {
                response_type: Some("code".into()),
                client_id: "client-x".into(),
                redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
                state: Some("xyz".into()),
                code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
                code_challenge_method: Some("S256".into()),
                scope: None,
                resource: None,
            }),
        )
        .await;

        assert_eq!(
            resp.status(),
            axum::http::StatusCode::FOUND,
            "authorize must 302, not render a page"
        );
        let h = resp.headers();
        let location = h.get(axum::http::header::LOCATION).unwrap().to_str().unwrap();
        // The II link, with the connect params carried in the URL FRAGMENT.
        assert!(
            location.starts_with("https://ii.test/mcp#"),
            "redirects to the II /mcp link: {location}"
        );
        for needle in ["callback=", "state=", "registration_key="] {
            assert!(location.contains(needle), "fragment must carry `{needle}`: {location}");
        }
        assert_eq!(
            h.get(axum::http::header::REFERRER_POLICY).unwrap().to_str().unwrap(),
            "no-referrer",
            "the redirect must set Referrer-Policy: no-referrer"
        );
        let cookie = h.get(axum::http::header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(
            cookie.starts_with(&format!("{}=", super::connect_cookie_name(&store))),
            "the binding cookie must be set: {cookie}"
        );
    }

    #[test]
    fn resource_matches_issuer_accepts_only_this_instance() {
        let issuer = "https://mcp.test/mcp";
        // Canonical, plus security-irrelevant variance that must still match.
        for ok in [
            "https://mcp.test/mcp",
            "https://mcp.test/mcp/",    // one trailing slash
            "https://MCP.test/mcp",     // host case
            "HTTPS://mcp.test/mcp",     // scheme case
            "https://mcp.test:443/mcp", // explicit default port
        ] {
            assert!(super::resource_matches_issuer(ok, issuer), "must accept {ok}");
        }
        // Anything that is not the advertised identifier is refused: foreign
        // host, sibling instance path, non-default port, fragment, userinfo,
        // a differing query, a doubled trailing slash, scheme downgrade, and
        // unparseable input.
        for bad in [
            "https://other.example/mcp",
            "https://mcp.test/mcp-beta",
            "https://mcp.test:8443/mcp",
            "https://mcp.test/mcp#x",
            "https://user@mcp.test/mcp", // userinfo is not part of the identifier
            "https://@mcp.test/mcp",     // empty userinfo (url erases it) — still refused
            "https://:@mcp.test/mcp",    // empty user:pass userinfo — still refused
            "https:\t//user@mcp.test/mcp", // tab hides `://`; url strips it, parsing userinfo
            "https://mcp.test\n/mcp",    // stripped newline must not smuggle content past the scan
            "https://mcp.test/mcp?tenant=other", // a query differs from the issuer's (none)
            "https://mcp.test/mcp//",    // doubled trailing slash is a distinct path
            "http://mcp.test/mcp",       // scheme downgrade
            "not-a-url",
        ] {
            assert!(!super::resource_matches_issuer(bad, issuer), "must refuse {bad}");
        }
    }

    // RFC 8707: `/oauth/authorize` refuses a `resource` that names a different
    // MCP server, while a matching or absent resource still reaches the II
    // redirect.
    #[tokio::test]
    async fn authorize_rejects_foreign_resource_indicator() {
        use axum::extract::{Query, State};
        let store = test_store();
        store.clients.seed("client-x", vec!["https://claude.ai/api/mcp/auth_callback"]).await;
        let mk = |resource: Option<&str>| super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: "client-x".into(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
            state: Some("xyz".into()),
            code_challenge: Some(super::pkce_s256("verifier")),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: resource.map(str::to_owned),
        };

        // A foreign resource is refused with `invalid_target` and never reaches II.
        let foreign = super::authorize(
            State(store.clone()),
            json_headers(),
            Query(mk(Some("https://other.example/mcp"))),
        )
        .await;
        assert_eq!(
            foreign.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "a foreign resource must be refused"
        );
        let body = axum::body::to_bytes(foreign.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_target"
        );

        // A sibling instance's resource (same host, other path) is also foreign.
        let sibling = super::authorize(
            State(store.clone()),
            json_headers(),
            Query(mk(Some("https://mcp.test/mcp-beta"))),
        )
        .await;
        assert_eq!(
            sibling.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "a sibling instance's resource must be refused"
        );

        // This instance's own resource (and a trailing-slash variant) → 302 to II.
        for ok in ["https://mcp.test/mcp", "https://mcp.test/mcp/"] {
            let resp = super::authorize(
                State(store.clone()),
                axum::http::HeaderMap::new(),
                Query(mk(Some(ok))),
            )
            .await;
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::FOUND,
                "the canonical resource must be accepted: {ok}"
            );
        }

        // A missing resource stays accepted (pre-RFC-8707 clients).
        let none =
            super::authorize(State(store.clone()), axum::http::HeaderMap::new(), Query(mk(None)))
                .await;
        assert_eq!(
            none.status(),
            axum::http::StatusCode::FOUND,
            "a missing resource must remain accepted"
        );
    }

    // RFC 8707 end-to-end: a token request carrying a FOREIGN `resource` is
    // refused with `invalid_target`, so a token is only ever issued for this
    // instance. The canonical resource (or none) still mints a token the
    // protected /mcp accepts.
    #[tokio::test]
    async fn token_endpoint_enforces_resource_indicator() {
        use axum::{
            body::Body,
            http::{header, Request, StatusCode},
            middleware,
            routing::post,
            Router,
        };
        use tower::ServiceExt;

        let store = test_store();
        let make_app = |store: super::AuthStore| {
            let protected = Router::new()
                .route("/mcp", post(|| async { "authenticated" }))
                .route_layer(middleware::from_fn_with_state(store.clone(), super::require_token));
            Router::new()
                .route("/oauth/token", post(super::token))
                .merge(protected)
                .with_state(store)
        };
        // A pending code stands in for the successful II consent/redeem boundary.
        let seed_code = || super::CodeGrant {
            client_id: "mcp-client".into(),
            code_challenge: Some(super::pkce_s256("verifier")),
            session_id: "mcp-session".into(),
            created: std::time::Instant::now(),
        };
        let body_for = |code: &str, resource: Option<&str>| {
            let mut b = format!("grant_type=authorization_code&code={code}&client_id=mcp-client&code_verifier=verifier");
            if let Some(r) = resource {
                b.push_str(&format!("&resource={}", urlencoding::encode(r)));
            }
            b
        };

        // 1) Foreign resource → refused with `invalid_target`, and the code is NOT
        //    consumed (the check runs before the code is taken).
        store.codes.write().await.insert("proof-code".into(), seed_code());
        let refused = make_app(store.clone())
            .oneshot(
                Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body_for("proof-code", Some("https://other.example/mcp"))))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::BAD_REQUEST,
            "a foreign resource must be refused at /oauth/token"
        );
        let body = axum::body::to_bytes(refused.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_target"
        );
        assert!(
            store.codes.read().await.contains_key("proof-code"),
            "a refused request must not consume the code"
        );

        // 2) Canonical resource → token minted and accepted by the protected /mcp.
        let exchange = make_app(store.clone())
            .oneshot(
                Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body_for("proof-code", Some("https://mcp.test/mcp"))))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exchange.status(), StatusCode::OK, "the canonical resource must be accepted");
        let body = axum::body::to_bytes(exchange.into_body(), usize::MAX).await.unwrap();
        let token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let authed = make_app(store.clone())
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            authed.status(),
            StatusCode::OK,
            "a token for this resource must be accepted at /mcp"
        );

        // 3) Missing resource → still accepted (pre-RFC-8707 clients).
        store.codes.write().await.insert("proof-code-2".into(), seed_code());
        let legacy = make_app(store.clone())
            .oneshot(
                Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body_for("proof-code-2", None)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::OK, "a missing resource must remain accepted");
    }

    // Strict RFC 8707 (`require_resource`): `/oauth/authorize` now REQUIRES a
    // `resource`. A missing one is refused with `invalid_request`; a foreign one
    // is still `invalid_target`; the canonical one still reaches II.
    #[tokio::test]
    async fn authorize_strict_requires_resource() {
        use axum::extract::{Query, State};
        let store = test_store_cfg(true);
        store.clients.seed("client-x", vec!["https://claude.ai/api/mcp/auth_callback"]).await;
        let mk = |resource: Option<&str>| super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: "client-x".into(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
            state: Some("xyz".into()),
            code_challenge: Some(super::pkce_s256("verifier")),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: resource.map(str::to_owned),
        };

        // Missing resource → refused with `invalid_request` (the strict delta).
        let missing = super::authorize(State(store.clone()), json_headers(), Query(mk(None))).await;
        assert_eq!(
            missing.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "strict mode must refuse a missing resource"
        );
        let body = axum::body::to_bytes(missing.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_request"
        );

        // Foreign resource → still `invalid_target`.
        let foreign = super::authorize(
            State(store.clone()),
            json_headers(),
            Query(mk(Some("https://other.example/mcp"))),
        )
        .await;
        assert_eq!(foreign.status(), axum::http::StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(foreign.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_target"
        );

        // Canonical resource → still reaches II.
        let ok = super::authorize(
            State(store.clone()),
            axum::http::HeaderMap::new(),
            Query(mk(Some("https://mcp.test/mcp"))),
        )
        .await;
        assert_eq!(
            ok.status(),
            axum::http::StatusCode::FOUND,
            "the canonical resource must still be accepted in strict mode"
        );
    }

    // Strict RFC 8707 at `/oauth/token`: a missing `resource` is refused with
    // `invalid_request` and does NOT consume the code; the canonical resource
    // still mints a token.
    #[tokio::test]
    async fn token_strict_requires_resource() {
        use axum::{
            body::Body,
            http::{header, Request, StatusCode},
            routing::post,
            Router,
        };
        use tower::ServiceExt;

        let store = test_store_cfg(true);
        let app =
            || Router::new().route("/oauth/token", post(super::token)).with_state(store.clone());
        let seed = || super::CodeGrant {
            client_id: "mcp-client".into(),
            code_challenge: Some(super::pkce_s256("verifier")),
            session_id: "mcp-session".into(),
            created: std::time::Instant::now(),
        };
        let body_for = |code: &str, resource: Option<&str>| {
            let mut b = format!("grant_type=authorization_code&code={code}&client_id=mcp-client&code_verifier=verifier");
            if let Some(r) = resource {
                b.push_str(&format!("&resource={}", urlencoding::encode(r)));
            }
            b
        };

        // Missing resource → refused with `invalid_request`, code untouched.
        store.codes.write().await.insert("proof-code".into(), seed());
        let refused = app()
            .oneshot(
                Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body_for("proof-code", None)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::BAD_REQUEST,
            "strict mode must refuse a missing resource at /oauth/token"
        );
        let body = axum::body::to_bytes(refused.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "invalid_request"
        );
        assert!(
            store.codes.read().await.contains_key("proof-code"),
            "a refused request must not consume the code"
        );

        // Canonical resource → token minted.
        let ok = app()
            .oneshot(
                Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body_for("proof-code", Some("https://mcp.test/mcp"))))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            ok.status(),
            StatusCode::OK,
            "the canonical resource must mint a token in strict mode"
        );
    }

    // A client turned away by the allow-list gets the on-brand HTML page, not a
    // raw JSON blob: 403, names the contact, ships a strict nonce'd CSP, carries
    // no script, and (taking no input) reflects nothing.
    #[tokio::test]
    async fn not_allowlisted_page_names_contact_and_reflects_nothing() {
        let resp = super::not_allowlisted_page();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        let csp = resp
            .headers()
            .get(axum::http::header::CONTENT_SECURITY_POLICY)
            .expect("CSP header present")
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(csp.contains("img-src 'self'"), "{csp}");
        // No script on this page: the CSP must not open a script-src.
        assert!(!csp.contains("script-src"), "the error page needs no script-src: {csp}");
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .and_then(|s| s.split('\'').next())
            .expect("nonce in CSP")
            .to_string();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains(super::CONTACT), "the page must name the contact");
        // The contact renders as a mailto link, and no placeholder token leaks.
        assert!(
            html.contains(&format!("mailto:{}", super::CONTACT)),
            "the contact must be a mailto link"
        );
        assert!(!html.contains("__"), "every template placeholder must be substituted: {html}");
        assert!(!html.contains("<script"), "the error page carries no script");
        assert!(html.contains("rel=icon href=/favicon.svg"), "{html}");
        assert!(
            html.contains(&format!("<style nonce=\"{nonce}\">")),
            "the inline style nonce must match the CSP nonce"
        );
    }

    // `/oauth/authorize` content-negotiates every non-redirectable failure: a
    // browser (Accept: text/html) gets an on-brand error screen naming the
    // contact, while a programmatic OAuth caller keeps the RFC-style JSON. This
    // covers both the allow-list rejection (403) and an unknown client (400).
    #[tokio::test]
    async fn authorize_errors_are_friendly_for_browsers_and_json_for_machines() {
        use axum::extract::{Query, State};
        let store = test_store();
        // A stored-but-disallowed registration (a hosted redirect on a
        // non-allow-listed domain) plus a permitted-but-unregistered client.
        store.clients.seed("client-legacy", vec!["https://example.com/cb"]).await;
        let mk = |client_id: &str, redirect_uri: &str| super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            state: Some("xyz".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: None,
        };
        let content_type = |resp: &axum::response::Response| {
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };

        // -- Browser (Accept: text/html): friendly on-brand HTML in both cases. --
        // Disallowed hosted redirect -> 403 HTML naming the contact.
        let resp = super::authorize(
            State(store.clone()),
            html_headers(),
            Query(mk("client-legacy", "https://example.com/cb")),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(
            content_type(&resp).starts_with("text/html"),
            "an allow-list rejection renders HTML for a browser"
        );
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains(super::CONTACT));

        // Unknown client but an allow-listed redirect -> 400 friendly HTML that
        // names the contact via the "report it" line.
        let resp = super::authorize(
            State(store.clone()),
            html_headers(),
            Query(mk("client-nope", "https://claude.ai/api/mcp/auth_callback")),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        assert!(
            content_type(&resp).starts_with("text/html"),
            "an unknown client renders HTML for a browser"
        );
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains(super::CONTACT), "the screen must name the contact");
        assert!(html.contains("report it"), "the screen must carry the report-it line");

        // -- Machine (Accept: application/json): RFC-style JSON in both cases. --
        for (client_id, redirect_uri, want_status) in [
            ("client-legacy", "https://example.com/cb", axum::http::StatusCode::FORBIDDEN),
            (
                "client-nope",
                "https://claude.ai/api/mcp/auth_callback",
                axum::http::StatusCode::BAD_REQUEST,
            ),
        ] {
            let resp = super::authorize(
                State(store.clone()),
                json_headers(),
                Query(mk(client_id, redirect_uri)),
            )
            .await;
            assert_eq!(resp.status(), want_status);
            assert!(
                content_type(&resp).contains("json"),
                "a machine caller keeps JSON for {client_id}"
            );
        }
    }

    // A malformed or ineligible redirect_uri (here: non-loopback http) is a
    // client request error, NOT an approval gap: it is classified invalid_request
    // and shows the generic sign-in error, never the "request access" allow-list
    // page. (`redirect_uri_permitted` rejects it, but it isn't a well-formed
    // hosted redirect, so it must not be funneled to the not-approved screen.)
    #[tokio::test]
    async fn authorize_malformed_redirect_is_invalid_request_not_allowlist() {
        use axum::extract::{Query, State};
        let store = test_store();
        // Registered directly (bypassing DCR, which would reject it) so the failure
        // is the redirect eligibility check, not an unknown client.
        store.clients.seed("client-x", vec!["http://other.example/cb"]).await;
        let mk = || super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: "client-x".into(),
            redirect_uri: "http://other.example/cb".into(), // non-loopback http: ineligible AND not well-formed hosted
            state: Some("xyz".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: None,
        };

        // Browser: the generic sign-in error, NOT the allow-list "request access" page.
        let resp = super::authorize(State(store.clone()), html_headers(), Query(mk())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains("report it"), "shows the generic sign-in error with the report line");
        assert!(!html.contains("allow-list"), "must NOT be the allow-list rejection page: {html}");

        // Machine: invalid_request JSON, not invalid_client / 403.
        let resp = super::authorize(State(store.clone()), json_headers(), Query(mk())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let body = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(body.contains("invalid_request"), "machine gets invalid_request: {body}");
    }

    // A malformed sign-in request (here: PKCE missing) reached in a browser gets
    // the friendly screen with a best-effort diagnostic AND the report-it line,
    // while a machine keeps the RFC `invalid_request` JSON. The screen is the
    // strict, non-scripted, unframeable error shell.
    #[tokio::test]
    async fn authorize_missing_pkce_is_friendly_for_browsers() {
        use axum::extract::{Query, State};
        let store = test_store();
        store.clients.seed("client-x", vec!["https://claude.ai/api/mcp/auth_callback"]).await;
        let mk = || super::AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: "client-x".into(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".into(),
            state: Some("xyz".into()),
            code_challenge: None, // the failure under test
            code_challenge_method: None,
            scope: None,
            resource: None,
        };

        // Browser: a friendly 400 screen naming the cause and the contact.
        let resp = super::authorize(State(store.clone()), html_headers(), Query(mk())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let csp = resp
            .headers()
            .get(axum::http::header::CONTENT_SECURITY_POLICY)
            .expect("CSP header present")
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
            "{csp}"
        );
        assert!(!csp.contains("script-src"), "the error screen needs no script-src: {csp}");
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains("PKCE"), "the diagnostic should name the missing security parameter");
        assert!(
            html.contains(&format!("mailto:{}", super::CONTACT)),
            "the screen names the contact"
        );
        assert!(!html.contains("__"), "every placeholder must be substituted: {html}");

        // Machine: the RFC-style JSON error is preserved.
        let resp = super::authorize(State(store.clone()), json_headers(), Query(mk())).await;
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        let ctype = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(ctype.contains("json"), "a machine caller keeps JSON: {ctype}");
    }

    // `accepts_html` keys on an explicit `text/html`, so browsers (which always
    // send it) get screens and machines default to JSON.
    #[test]
    fn accepts_html_detects_browsers_only() {
        use axum::http::{header::ACCEPT, HeaderMap, HeaderValue};
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(ACCEPT, HeaderValue::from_static(v));
            h
        };
        assert!(super::accepts_html(&with("text/html,application/xhtml+xml,*/*")));
        assert!(super::accepts_html(&with("text/html")));
        assert!(super::accepts_html(&with("text/html;q=0.9,application/json")));
        // Media types are case-insensitive (RFC 9110 §12.5.1).
        assert!(super::accepts_html(&with("TEXT/HTML")));
        assert!(!super::accepts_html(&with("application/json")));
        assert!(!super::accepts_html(&with("*/*")));
        // A wildcard does not opt into HTML; only an explicit `text/html` does.
        assert!(!super::accepts_html(&with("text/*")));
        // `;q=0` explicitly marks text/html as NOT acceptable (§12.4.2), so a
        // caller that says so stays on JSON despite naming the type.
        assert!(!super::accepts_html(&with("text/html;q=0, application/json")));
        assert!(!super::accepts_html(&with("text/html;q=0.0")));
        // No Accept header at all → treated as a machine (JSON).
        assert!(!super::accepts_html(&HeaderMap::new()));
    }

    // The pinned page ships a strict CSP whose script nonce MATCHES the inline
    // script (so no `'unsafe-inline'`), limits network reach to same-origin, and
    // reflects NO attacker input (it reads the fragment client-side via
    // `location.hash` and never writes it into the HTML).
    #[tokio::test]
    async fn pinned_page_has_strict_csp_matching_nonce_and_no_reflection() {
        let resp = super::pinned_callback_page("/mcp-beta");
        let csp = resp
            .headers()
            .get(axum::http::header::CONTENT_SECURITY_POLICY)
            .expect("CSP header present")
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(csp.contains("connect-src 'self'"), "{csp}");
        assert!(csp.contains("img-src 'self'"), "{csp}");
        // Never legitimately framed (II top-level-navigates here): deny UI redress.
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        // Pull the nonce out of the CSP and confirm the inline <script> uses it.
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .and_then(|s| s.split('\'').next())
            .expect("nonce in CSP")
            .to_string();
        assert!(!nonce.is_empty());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains(&format!("<script nonce=\"{nonce}\">")),
            "the inline script nonce must match the CSP nonce"
        );
        // The stylesheet is nonce'd too, and the CSP admits it via style-src;
        // without it the strict `default-src 'none'` would drop the styles and
        // the page would render unstyled (the bug that motivated this work).
        assert!(
            csp.contains(&format!("style-src 'nonce-{nonce}'")),
            "style-src must carry the same nonce: {csp}"
        );
        assert!(
            html.contains(&format!("<style nonce=\"{nonce}\">")),
            "the inline style nonce must match the CSP nonce"
        );
        assert!(html.contains("rel=icon href=/favicon.svg"), "{html}");
        assert!(html.contains("location.hash"), "the page reads the fragment client-side");
        assert!(
            html.contains("/mcp-beta/oauth/connect/redeem"),
            "posts to the instance's redeem path"
        );
        assert!(!html.contains("__REDEEM_URL__"), "the redeem-URL placeholder must be substituted");
        // Every handshake/redeem failure lands on this page, so it carries the
        // "contact us to report it" line (hidden until the script adds `.error`),
        // and the contact placeholder must be substituted for a real mailto link.
        assert!(
            html.contains(&format!("mailto:{}", super::CONTACT)),
            "the callback page must carry the contact mailto link"
        );
        assert!(html.contains("contact-hint"), "the contact line uses the .contact-hint hook");
        assert!(!html.contains("__CONTACT__"), "the contact placeholder must be substituted");
        // Merged contract: the page forwards ONLY the chain and the connect
        // state. It reads neither the consent values (captured earlier at
        // prepare, recovered by II from caller() == P_reg) nor an anchor.
        for param in ["state", "delegation"] {
            assert!(
                html.contains(&format!("params.get('{param}')")),
                "the page must forward `{param}`"
            );
        }
        for param in ["permissions", "ttl", "anchor"] {
            assert!(
                !html.contains(&format!("params.get('{param}')")),
                "the page must NOT read `{param}` from the fragment (merged contract)"
            );
        }
    }

    // Redemption is SINGLE-FLIGHT per connect: the first claim wins, a concurrent
    // claim is refused while mid-flight, a released (failed) claim can be retried,
    // and once a code exists every later claim returns it (idempotent) instead of
    // redeeming again.
    #[tokio::test]
    async fn redemption_claim_is_single_flight() {
        let store = test_store();
        seed_pending(&store, "sess-r", "bind-r").await;

        // First claim wins; a concurrent second claim is refused while it is held.
        let first = super::claim_redemption(&store, "sess-r").await;
        assert!(matches!(first, super::RedeemClaim::Claimed(_)));
        assert!(matches!(
            super::claim_redemption(&store, "sess-r").await,
            super::RedeemClaim::InProgress
        ));

        // A failed attempt drops its claim, so a genuine retry proceeds.
        drop(first);
        let retry = super::claim_redemption(&store, "sess-r").await;
        assert!(matches!(retry, super::RedeemClaim::Claimed(_)));

        // Once the code is minted, later claims return it rather than redeeming.
        store.authz.write().await.get_mut("sess-r").unwrap().code =
            Some(("mcp-code-x".into(), [7; 32]));
        match super::claim_redemption(&store, "sess-r").await {
            super::RedeemClaim::Existing(code, minted_for) => {
                assert_eq!(code, "mcp-code-x");
                assert_eq!(minted_for, [7; 32]);
            }
            _ => panic!("an existing code must be returned idempotently"),
        }

        // An unknown state is Vanished.
        assert!(matches!(
            super::claim_redemption(&store, "nope").await,
            super::RedeemClaim::Vanished
        ));
    }

    // A minted code goes again only to a replay of the delegation that minted
    // it, from the browser holding the `__Host-` cookie: the `state` and cookie
    // value alone (both known to whoever started the connect) collect nothing,
    // and a planted unprefixed cookie is not the initiator's.
    #[tokio::test]
    async fn a_replayed_redeem_needs_the_minting_delegation() {
        use axum::http::{header::COOKIE, HeaderMap, HeaderValue};
        const CHAIN: &str = r#"{"delegations":[{"delegation":{"pubkey":"0102","expiration":"ffff"},"signature":"03"}],"publicKey":"010203"}"#;
        const OTHER: &str = r#"{"delegations":[{"delegation":{"pubkey":"0102","expiration":"ffff"},"signature":"04"}],"publicKey":"010203"}"#;
        async fn redeem(
            store: &super::AuthStore,
            cookie: &'static str,
            delegation: &str,
        ) -> (axum::http::StatusCode, serde_json::Value) {
            let mut headers = HeaderMap::new();
            headers.insert(COOKIE, HeaderValue::from_static(cookie));
            let resp = super::connect_redeem(
                axum::extract::State(store.clone()),
                headers,
                axum::Json(super::RedeemBody {
                    state: "sess-m".into(),
                    delegation: delegation.into(),
                }),
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&body).unwrap())
        }
        let store = test_store();
        seed_pending(&store, "sess-m", "bind-m").await;
        store.authz.write().await.get_mut("sess-m").unwrap().code =
            Some(("mcp-code-m".into(), super::delegation_digest(CHAIN)));

        let genuine = "__Host-mcp_connect.mcp=bind-m";
        let (status, json) = redeem(&store, genuine, CHAIN).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(json["redirect"].as_str().unwrap().contains("code=mcp-code-m"), "{json}");

        for delegation in ["", OTHER] {
            let (status, json) = redeem(&store, genuine, delegation).await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{json}");
            assert!(json.get("redirect").is_none(), "{json}");
        }
        let (status, json) = redeem(&store, "mcp_connect=bind-m", CHAIN).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(json["error"], super::REDEEM_OTHER_BROWSER);
    }

    // A redemption cut off mid-flight gives its claim back. hyper drops a
    // handler's future when the browser disconnects or a fronting proxy times
    // the request out, so the code after the `mcp_register_v2` await never runs;
    // the claim must not depend on it, or every retry for the connect would be
    // refused as "already being processed" until the connect expired.
    #[tokio::test]
    async fn a_redemption_cut_off_mid_flight_gives_its_claim_back() {
        let store = test_store();
        seed_pending(&store, "sess-c", "bind-c").await;

        let attempt = async {
            let _claim = match super::claim_redemption(&store, "sess-c").await {
                super::RedeemClaim::Claimed(claim) => claim,
                _ => panic!("the first attempt wins the claim"),
            };
            // Stands in for the `mcp_register_v2` call, which never answers.
            std::future::pending::<()>().await;
        };
        let cut_off = tokio::time::timeout(Duration::from_millis(10), attempt).await;
        assert!(cut_off.is_err(), "the attempt is dropped mid-flight");

        assert!(
            matches!(
                super::claim_redemption(&store, "sess-c").await,
                super::RedeemClaim::Claimed(_)
            ),
            "a retry can claim the redemption again"
        );
    }

    // `Drop` can't wait for the lock, so a claim dropped while something else
    // holds it is released as soon as that holder lets go — and until then the
    // connect still reads as in progress, so no second attempt slips in.
    #[tokio::test]
    async fn a_claim_dropped_under_a_held_lock_is_released_once_the_lock_frees() {
        let store = test_store();
        seed_pending(&store, "sess-l", "bind-l").await;
        let claim = super::claim_redemption(&store, "sess-l").await;
        assert!(matches!(claim, super::RedeemClaim::Claimed(_)));

        let held = store.authz.read().await;
        drop(claim);
        assert!(held["sess-l"].redeeming, "not released while the lock is held");
        drop(held);

        tokio::time::timeout(Duration::from_secs(5), async {
            while store.authz.read().await["sess-l"].redeeming {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("released once the lock is free");
    }

    // A failed redemption gives its claim back BEFORE the handler answers, even
    // while the lock is busy: `release` waits for the lock rather than leaving
    // the release to the runtime as a drop must, so a retry prompted by the
    // error can never find the connect still "already being processed".
    #[tokio::test]
    async fn a_released_claim_is_free_by_the_time_release_returns() {
        let store = test_store();
        seed_pending(&store, "sess-f", "bind-f").await;
        let super::RedeemClaim::Claimed(claim) = super::claim_redemption(&store, "sess-f").await
        else {
            panic!("the first attempt wins the claim");
        };

        let held = store.authz.read().await;
        let unblock = async move {
            tokio::task::yield_now().await;
            drop(held);
        };
        tokio::join!(claim.release(), unblock);

        let authz = store.authz.try_read().expect("no release is left pending");
        assert!(!authz["sess-f"].redeeming, "released before `release` returned");
    }

    // The pinned callback page is served (with its strict CSP) and the redeem
    // endpoint is live.
    #[tokio::test]
    async fn connect_routes_are_served() {
        use axum::extract::State;

        let store = test_store();
        let page = super::connect_callback_page(State(store.clone())).await;
        assert_eq!(page.status(), axum::http::StatusCode::OK);
        assert!(page.headers().contains_key(axum::http::header::CONTENT_SECURITY_POLICY));
        // The redeem endpoint is live: an unknown state is a 400, not a 404.
        let redeem = super::connect_redeem(
            State(store),
            axum::http::HeaderMap::new(),
            axum::Json(super::RedeemBody { state: "sess-x".into(), delegation: String::new() }),
        )
        .await;
        assert_eq!(redeem.status(), axum::http::StatusCode::BAD_REQUEST);
    }
}

/// The client store as a server holds it: shared by its siblings, and
/// writing under the state directory's lock.
#[cfg(test)]
mod server_tests {
    use std::time::Duration;

    use axum::{
        body::Body,
        http::{Request, StatusCode},
        Router,
    };
    use tower::ServiceExt;

    use super::ClientReg;
    use crate::{Agent, IiInstance, McpConfig, McpServer, IC_URL};

    fn config(state_dir: &std::path::Path) -> McpConfig {
        McpConfig {
            agent: Agent::builder().with_url(IC_URL).build().expect("agent"),
            instance: IiInstance::prod().expect("prod instance"),
            public_url: "https://mcp.example.com".into(),
            mcp_path: "/mcp".into(),
            state_dir: state_dir.to_path_buf(),
            require_resource: true,
            cimd_enabled: false,
            deploy: Default::default(),
        }
    }

    /// A registration's write outlives the server it was made at — the
    /// writer waits out its interval before it ends — and the directory
    /// stays that server's until it has: a second server built over it in
    /// the meantime is refused, rather than loading the file only for the
    /// first one's last pass to overwrite what it registers.
    #[tokio::test]
    async fn a_pending_registration_write_keeps_the_directory_owned() {
        let dir = tempfile::tempdir().unwrap();
        let old = McpServer::new(config(dir.path())).unwrap();
        let reg = ClientReg::new(vec!["http://127.0.0.1:1/cb".into()]);
        old.store.clients.register("old-client".into(), reg).await;
        drop(old);

        let Err(refused) = McpServer::new(config(dir.path())) else {
            panic!("a second server took the directory while the first could still write to it");
        };
        assert_eq!(refused.kind(), std::io::ErrorKind::ResourceBusy, "{refused}");

        // Once the writer has finished, the directory is free, and the
        // registration it wrote is there for the next server.
        let deadline = tokio::time::Instant::now() + 4 * super::PERSIST_MIN_INTERVAL;
        let new = loop {
            match McpServer::new(config(dir.path())) {
                Ok(server) => break server,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    assert_eq!(e.kind(), std::io::ErrorKind::ResourceBusy, "{e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("the directory is still held after the write: {e}"),
            }
        };
        assert!(new.store.clients.registrations.read().await.contains_key("old-client"));
    }

    /// Register a client at `router` (an instance's MCP router), with a
    /// loopback redirect, and return its `client_id`.
    async fn register_at(router: Router) -> String {
        let resp = router
            .oneshot(
                Request::post("/oauth/register")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"redirect_uris":["http://127.0.0.1:4321/cb"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        doc["client_id"].as_str().expect("a client_id").to_string()
    }

    /// The status of a `ping` sent to `router` with `token`.
    async fn ping(router: Router, token: &str) -> StatusCode {
        let resp = router
            .oneshot(
                Request::post("/")
                    .header("host", "mcp.example.com")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        resp.status()
    }

    /// Siblings share client registrations and nothing else of the OAuth
    /// state: a client registered through either is known to both, and a
    /// token one issued is good there alone.
    #[tokio::test]
    async fn siblings_share_registrations_but_not_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let prod = McpServer::new(config(dir.path())).unwrap();
        let beta = prod.sibling(IiInstance::beta().expect("beta instance"), "/mcp-beta");

        let at_prod = register_at(prod.mcp_router()).await;
        let at_beta = register_at(beta.mcp_router()).await;
        for (server, name) in [(&prod, "prod"), (&beta, "beta")] {
            let known = server.store.clients.registrations.read().await;
            assert!(known.contains_key(&at_prod), "{name} does not know prod's client");
            assert!(known.contains_key(&at_beta), "{name} does not know beta's client");
        }

        let (prod_token, beta_token) =
            (prod.store.test_bearer().await, beta.store.test_bearer().await);
        assert_eq!(ping(prod.mcp_router(), &prod_token).await, StatusCode::OK);
        assert_eq!(ping(beta.mcp_router(), &beta_token).await, StatusCode::OK);
        assert_eq!(ping(prod.mcp_router(), &beta_token).await, StatusCode::UNAUTHORIZED);
        assert_eq!(ping(beta.mcp_router(), &prod_token).await, StatusCode::UNAUTHORIZED);
    }
}
