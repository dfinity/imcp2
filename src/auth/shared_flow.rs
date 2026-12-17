//! The OAuth flow of a server that shares its sessions with other processes
//! through the session canister ([`crate::shared`]; design record §7). Each handler in
//! `auth.rs` runs its usual validation first and then, only on a store with a
//! [`SharedHandle`], branches here.
//!
//! Behind a non-sticky load balancer every hop of a sign-in may land on another
//! node, so no hop here depends on what this node remembers of the one before:
//!
//! - **register** mints a self-describing `imcp2_dcr1.` client id
//!   ([`client_id_for`]) and stores nothing.
//! - **authorize** seals the whole pending connect into the `mcp_connect`
//!   cookie (`imcp2_cx1.`, bound to the connect's `state`) and derives the
//!   registration key X from the connect secret inside it ([`start_connect`]).
//!   No canister call, no session minted, nothing recorded.
//! - **redeem** opens the cookie, proves the II consent locally, registers S
//!   with II, stores the sealed session record in the canister and waits for
//!   it (no code without a durable record), opens the *canister's* record into
//!   the session cache and returns a sealed code (`imcp2_ac1.`) bound to S
//!   ([`redeem`]).
//! - **token** checks the code's age, client and PKCE locally, then consumes it
//!   in the canister (single use through consensus) through the node's
//!   exchange cache, and returns a sealed access token (`imcp2_at1.`) bound to
//!   S ([`token`]).
//! - **`/mcp`** opens the token and resolves its session against the mirror
//!   ([`authenticate`]); no canister call on the hot path.
//!
//! The legacy values (`client-*`, `mcp-code-*`, `mcp-token-*`) keep their
//! per-node paths in `auth.rs` in both modes. A store without a handle never
//! comes here, so it answers a shared code or token as it answers any unknown
//! one.
//!
//! **Failures follow design record D5.** Only an authoritative fact refuses (400 at the
//! OAuth endpoints, 401 at `/mcp`). What this node cannot decide now (an
//! outage, key drift, a newer format, a full session cache) asks the caller to
//! come back: 503 with `Retry-After`, and at `/mcp` without `WWW-Authenticate`,
//! so an MCP client retries instead of running a full re-authorization. Each
//! such answer is counted in `imcp2_shared_unavailable_total{endpoint,reason}`.
//!
//! **Secrets** (the connect secret, S and what derives from it, the cookie,
//! codes, tokens, sealed records) never reach a log line, a metric label or an
//! error message: logs carry the session id, which the legacy flow logs too.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde_json::json;
use zeroize::Zeroizing;

use imcp2_core::identities::{
    ed25519_pubkey_b64, read_only_from_permissions, Identities, SessionOrigin,
};
use imcp2_core::iiconnect::{self, RedeemBody};
use imcp2_session_api::{
    ConsumeCodeArg, ConsumeCodeError, ConsumeCodeErrorCase, PutSessionArg, SessionRecord,
    CLOCK_SKEW, CODE_TTL as SHARED_CODE_TTL_S,
};

use super::{
    build_redirect, connect_cookie, connect_set_cookie, delegation_digest, ii_mcp_url,
    malformed_challenge, oauth_err, redeem_err, redirect_302, signin_error, AuthStore,
    AuthorizeQuery, TokenForm, CONNECT_TTL, MALFORMED_DIAGNOSTIC, REDEEM_EXPIRED, REDEEM_GONE,
    REDEEM_IN_PROGRESS, REDEEM_OTHER_BROWSER, REDEEM_UNKNOWN, REDEEM_UNREADABLE, SIGNIN_HEADLINE,
};
use crate::shared::codec::{
    self, CodePayload, ConnectPayload, RecordPayload, MAX_CONNECT_STRINGS_LEN,
};
use crate::shared::dcr;
use crate::shared::exchange::{Attempt, ExchangeOutcome, Refusal};
use crate::shared::keys;
use crate::shared::mirror::UpsertRefused;
use crate::shared::registrar::{Registrar, Verified};
use crate::shared::resolve::Resolution;
use crate::shared::seal::{self, Nonce, OpenError, Purpose};
use crate::shared::sessions::{
    connect_ctx, AdoptFailure, Attachment, OwnRecord, PutFailure, SharedSessions,
};

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The `Retry-After` (seconds) of every "temporarily unavailable" answer: long
/// enough for a canister hiccup or a resync to pass, short enough that a
/// client's retry lands well within its own patience.
const RETRY_AFTER_S: &str = "5";

/// The most a browser must keep of one cookie, its name, value and attributes
/// together (RFC 6265 §6.1); a longer one may be dropped whole.
const MAX_SET_COOKIE_LEN: usize = 4096;

/// The most redeems this node tracks at once (see [`Redemptions`]), as many as
/// connects the per-process flow keeps pending.
const MAX_REDEMPTIONS: usize = imcp2_core::identities::MAX_PENDING_CONNECTS;

/// What the pinned page shows when the shared store cannot be used right now,
/// before anything was spent on the sign-in. The fragment the page redeemed has
/// been scrubbed from its address bar, so the page cannot simply be reloaded:
/// the way back in is a fresh sign-in from the client.
const REDEEM_BRIEFLY_UNAVAILABLE: &str =
    "Sign-in is briefly unavailable. Wait a moment, then restart from your client.";

/// What the pinned page shows when the session could not be stored durably (or
/// its code not issued): no code goes out without a durable record.
const REDEEM_NOT_SAVED: &str =
    "We couldn't save your sign-in just now. Wait a moment, then restart from your client.";

/// What a server needs to share its sessions: the process's engine, this
/// server's namespace (its II canister and issuer), how a redeem registers
/// with II, and the redeems running on this node.
#[derive(Clone)]
pub(crate) struct SharedHandle {
    shared: SharedSessions,
    ns: [u8; 16],
    registrar: Registrar,
    redemptions: Arc<Mutex<Redemptions>>,
    /// The server's hold on the engine ([`Self::holding`]), held for its drop
    /// only. It lives here, in the store every router and the reaper of the
    /// server hold, so the server stays attached (and the engine's sync loop
    /// keeps its mirror current) for as long as anything can still serve the
    /// server's requests, not merely as long as the `McpServer` handle: an
    /// embedder may drop that once it has built its routers, as it may for a
    /// server that does not share. `McpServer::shutdown` releases it
    /// explicitly.
    _attachment: Option<Attachment>,
}

impl SharedHandle {
    /// The handle of a server of namespace `ns` sharing through `shared`.
    pub(crate) fn new(shared: SharedSessions, ns: [u8; 16], registrar: Registrar) -> Self {
        Self { shared, ns, registrar, redemptions: Arc::default(), _attachment: None }
    }

    /// This handle keeping `attachment` (the server's, from
    /// [`SharedSessions::attach`]) for as long as any clone of it lives.
    pub(crate) fn holding(mut self, attachment: Attachment) -> Self {
        self._attachment = Some(attachment);
        self
    }

    /// Forget the redeems older than a connect may live; run with the store's
    /// sweep, so a burst's codes do not linger until the next redeem.
    pub(super) fn reap_expired(&self) {
        lock(&self.redemptions).expire(self.shared.clock().now_s());
    }

    /// Claim the right to run the redeem of the connect `sid_uuid` on this
    /// node, as the per-process flow's `claim_redemption` does for its pending
    /// connect: a double-submit cannot fire a second II registration and put,
    /// and a request racing a just-finished redeem gets its redirect. The
    /// claim is released whenever the [`ClaimGuard`] goes without minting,
    /// however the request ends (an error, or the client hanging up), so a
    /// genuine retry may proceed.
    ///
    /// Bounded at [`MAX_REDEMPTIONS`] entries of [`CONNECT_TTL`] each; at the
    /// cap the oldest entry goes. Only a request holding a genuine connect
    /// cookie gets here, and losing an entry costs at most a repeat of the
    /// redeem, which is idempotent at II and in the canister.
    fn claim(&self, sid_uuid: [u8; 16], now_s: u64) -> Claim<'_> {
        let mut redemptions = lock(&self.redemptions);
        redemptions.expire(now_s);
        match redemptions.by_sid.get(&sid_uuid) {
            Some(Redemption { state: RedemptionState::Minted(redirect, minted_for), .. }) => {
                return Claim::Minted(redirect.clone(), *minted_for)
            }
            Some(Redemption { state: RedemptionState::InProgress, .. }) => {
                return Claim::InProgress
            }
            None => {}
        }
        let id = redemptions.insert(sid_uuid, now_s);
        Claim::Claimed(ClaimGuard { handle: self, sid_uuid, id, minted: false })
    }

    /// Count a 503 of `endpoint` for `reason`. Logged at debug only: during an
    /// outage every request would log, and the counter (with the engine's own
    /// logs of what failed) is the signal.
    fn unavailable(&self, endpoint: &'static str, reason: &'static str) {
        self.shared.metrics().unavailable(endpoint, reason);
        tracing::debug!(endpoint, reason, "shared sessions temporarily unavailable");
    }
}

/// The redeems this node ran or runs, by connect: the shared flow's
/// counterpart of the per-process `AuthzPending::{code, redeeming}`.
#[derive(Default)]
struct Redemptions {
    next_id: u64,
    by_sid: HashMap<[u8; 16], Redemption>,
}

struct Redemption {
    /// Which claim made the entry, so a guard releases only its own.
    id: u64,
    created_s: u64,
    state: RedemptionState,
}

enum RedemptionState {
    /// A redeem is running.
    InProgress,
    /// The redeem succeeded with this redirect (the code in it), for the
    /// delegation of this [`delegation_digest`].
    Minted(String, [u8; 32]),
}

impl Redemptions {
    /// Drop every entry older than a connect may live.
    fn expire(&mut self, now_s: u64) {
        let ttl = CONNECT_TTL.as_secs();
        self.by_sid.retain(|_, r| now_s.saturating_sub(r.created_s) < ttl);
    }

    /// A new in-progress entry for `sid_uuid`, making room at the cap; its id.
    fn insert(&mut self, sid_uuid: [u8; 16], now_s: u64) -> u64 {
        while self.by_sid.len() >= MAX_REDEMPTIONS {
            let Some(oldest) = self.by_sid.iter().min_by_key(|(_, r)| r.created_s).map(|(k, _)| *k)
            else {
                break;
            };
            self.by_sid.remove(&oldest);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.by_sid.insert(
            sid_uuid,
            Redemption { id, created_s: now_s, state: RedemptionState::InProgress },
        );
        id
    }
}

/// The outcome of [`SharedHandle::claim`].
enum Claim<'a> {
    /// This request runs the redeem.
    Claimed(ClaimGuard<'a>),
    /// A redeem of this connect finished on this node: its redirect, and the
    /// [`delegation_digest`] it was minted for.
    Minted(String, [u8; 32]),
    /// A redeem of this connect is running on this node.
    InProgress,
}

/// A claim on a redeem: released when dropped, unless [`ClaimGuard::mint`]
/// recorded its redirect.
struct ClaimGuard<'a> {
    handle: &'a SharedHandle,
    sid_uuid: [u8; 16],
    id: u64,
    minted: bool,
}

impl ClaimGuard<'_> {
    /// Record the redeem's redirect, minted for the delegation of digest
    /// `delegation`, for a replay of that delegation on this node to return.
    fn mint(mut self, redirect: &str, delegation: [u8; 32]) {
        let mut redemptions = lock(&self.handle.redemptions);
        match redemptions.by_sid.get_mut(&self.sid_uuid) {
            Some(entry) if entry.id == self.id => {
                entry.state = RedemptionState::Minted(redirect.to_string(), delegation);
            }
            // Evicted at the cap meanwhile: nothing to record against; a replay
            // takes the full path, which is idempotent.
            _ => {}
        }
        self.minted = true;
    }
}

impl Drop for ClaimGuard<'_> {
    fn drop(&mut self) {
        if self.minted {
            return;
        }
        let mut redemptions = lock(&self.handle.redemptions);
        if redemptions.by_sid.get(&self.sid_uuid).is_some_and(|entry| entry.id == self.id) {
            redemptions.by_sid.remove(&self.sid_uuid);
        }
    }
}

/// Lock `mutex`, recovering the state if a thread panicked while holding it:
/// the claim map is left usable by every method, so one panicked request must
/// not turn every later redeem into a panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a value stamped at `at_s` by some node's clock is still within
/// `ttl_s` at `now_s` by this node's, allowing [`CLOCK_SKEW`] between the two
/// either way. A value stamped further in the future than the skew is refused
/// too: only a node with a wrong clock could have stamped it, and honouring it
/// would extend its life by however wrong that clock is.
fn fresh(at_s: u64, now_s: u64, ttl_s: u64) -> bool {
    at_s <= now_s.saturating_add(CLOCK_SKEW)
        && now_s <= at_s.saturating_add(ttl_s).saturating_add(CLOCK_SKEW)
}

/// `resp` with `Retry-After`, as every "temporarily unavailable" answer has.
fn with_retry_after(mut resp: Response) -> Response {
    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_S));
    resp
}

// ---- register --------------------------------------------------------------

/// The self-describing client id of a registration of `redirect_uris`, already
/// validated by `register` (count, lengths, allow-list). Refused as
/// `invalid_redirect_uri` when the id cannot carry them: none at all (a client
/// with no redirect could never complete the flow), or more than a client id
/// may hold together.
pub(super) fn client_id_for(redirect_uris: &[String]) -> Result<String, Box<Response>> {
    if redirect_uris.is_empty() {
        return Err(Box::new(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "at least one redirect_uri is required",
        )));
    }
    dcr::encode_client_id(redirect_uris).ok_or_else(|| {
        let total: usize = redirect_uris.iter().map(String::len).sum();
        Box::new(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!(
                "the redirect_uris are too long together ({total} bytes); register fewer or \
                 shorter ones"
            ),
        ))
    })
}

// ---- authorize -------------------------------------------------------------

/// `/oauth/authorize` in shared mode, after every check of the per-process
/// flow passed: start a connect whose whole state rides in the sealed cookie.
///
/// A random connect secret is the root of everything the connect derives (X,
/// whose public half goes to II now; S and the put's `op_id`, at redeem), so a
/// redeem on any node, or retried on another, proves the same X and binds the
/// same S. The cookie is sealed under `ns ‖ sid_uuid`, so it opens only for
/// this connect's `state`. Nothing is recorded and no `Identities` session is
/// minted: an authorize flood costs this node nothing it keeps.
///
/// Refusals: a `state` and `redirect_uri` too long together to fit a cookie
/// are refused like any over-long input; with no sealing kid (the key checks
/// not fetched yet, no kid verified, or this node refused by the canister),
/// the client is sent back to its validated `redirect_uri` with
/// `error=temporarily_unavailable` (RFC 6749 §4.1.2.1), since retrying later
/// is all it can do.
pub(super) fn start_connect(
    store: &AuthStore,
    handle: &SharedHandle,
    headers: &HeaderMap,
    q: &AuthorizeQuery,
    code_challenge: &str,
) -> Response {
    let shared = &handle.shared;
    let client_state = q.state.clone().unwrap_or_default();
    // The digest the cookie and the code carry. `authorize` checked the shape;
    // a 43-character challenge may still be non-canonical base64url, which no
    // verifier's S256 digest can ever match.
    let Some(challenge) =
        codec::s256_challenge_digest(q.code_challenge_method.as_deref(), code_challenge)
    else {
        return malformed_challenge(headers);
    };
    let mut connect_secret = Zeroizing::new([0u8; 32]);
    let mut sid_bytes = [0u8; 16];
    if getrandom::fill(&mut connect_secret[..]).is_err() || getrandom::fill(&mut sid_bytes).is_err()
    {
        return refuse_to_client(store, handle, headers, q, "random");
    }
    let sid_uuid = *uuid::Builder::from_random_bytes(sid_bytes).into_uuid().as_bytes();
    let connect = ConnectPayload {
        created_at_s: shared.clock().now_s(),
        connect_secret,
        client_hash: keys::client_hash(&q.client_id),
        challenge: Some(challenge),
        redirect_uri: q.redirect_uri.clone(),
        client_state,
    };
    let Some(plaintext) = connect.encode() else {
        let total = connect.redirect_uri.len() + connect.client_state.len();
        return signin_error(
            headers,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!(
                "redirect_uri and state are too long together ({total} bytes, max \
                 {MAX_CONNECT_STRINGS_LEN})"
            ),
            SIGNIN_HEADLINE,
            MALFORMED_DIAGNOSTIC,
        );
    };
    let ctx = connect_ctx(&handle.ns, &sid_uuid);
    let cookie = match shared.seal_text(Purpose::Connect, &ctx, &plaintext, Nonce::Random) {
        Ok(cookie) => cookie,
        Err(failure) => return refuse_to_client(store, handle, headers, q, failure.label()),
    };
    let Some(set_cookie) = connect_set_cookie(store, &cookie, CONNECT_TTL) else {
        return refuse_to_client(store, handle, headers, q, "cookie");
    };
    // The strings' cap leaves room for a short mount path in the cookie's
    // `Path`; a long one leaves less. A cookie the browser drops would let the
    // sign-in run to II and fail only at redeem, so it is refused here.
    if set_cookie.len() > MAX_SET_COOKIE_LEN {
        let total = connect.redirect_uri.len() + connect.client_state.len();
        return signin_error(
            headers,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!(
                "redirect_uri and state are too long together ({total} bytes) for this \
                 server's sign-in cookie ({} bytes, max {MAX_SET_COOKIE_LEN})",
                set_cookie.len()
            ),
            SIGNIN_HEADLINE,
            MALFORMED_DIAGNOSTIC,
        );
    }
    let reg_pubkey = ed25519_pubkey_b64(&keys::x_seed(&connect.connect_secret));
    let mut resp = redirect_302(&ii_mcp_url(store, &keys::format_sid(&sid_uuid), &reg_pubkey));
    resp.headers_mut().insert(header::SET_COOKIE, set_cookie);
    resp
}

/// Send the client back to its validated `redirect_uri` with
/// `error=temporarily_unavailable` (RFC 6749 §4.1.2.1), its `state`, and the
/// RFC 9207 `iss` it checks on every authorization response; count it.
///
/// Validation judges the redirect by its parsed URL, and URL parsing drops a
/// trailing CR or LF (and tabs), so an accepted `redirect_uri` can still hold
/// bytes no header may carry. Such a redirect cannot be sent back to; it gets
/// the same answer as a screen (or JSON), 503, rather than a `Location`
/// that fails to build.
fn refuse_to_client(
    store: &AuthStore,
    handle: &SharedHandle,
    headers: &HeaderMap,
    q: &AuthorizeQuery,
    reason: &'static str,
) -> Response {
    const DESCRIPTION: &str = "the server cannot start a sign-in right now; retry shortly";
    handle.unavailable("authorize", reason);
    let sep = if q.redirect_uri.contains('?') { '&' } else { '?' };
    let mut location = format!(
        "{}{sep}error=temporarily_unavailable&error_description={}",
        q.redirect_uri,
        urlencoding::encode(DESCRIPTION),
    );
    if let Some(state) = q.state.as_deref().filter(|s| !s.is_empty()) {
        location.push_str(&format!("&state={}", urlencoding::encode(state)));
    }
    location.push_str(&format!("&iss={}", urlencoding::encode(&store.issuer())));
    if HeaderValue::from_str(&location).is_err() {
        return with_retry_after(signin_error(
            headers,
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            DESCRIPTION,
            SIGNIN_HEADLINE,
            "Sign-in is briefly unavailable on this server. Wait a moment, then try again from \
             your client.",
        ));
    }
    redirect_302(&location)
}

// ---- redeem ----------------------------------------------------------------

/// `/oauth/connect/redeem` in shared mode (design record §7, "redeem").
///
/// 1. The initiator proof, as in the per-process flow: the request carries the
///    connect cookie, it opens for the connect the `state` names, and the
///    connect is not older than [`CONNECT_TTL`] (± [`CLOCK_SKEW`]). A cookie
///    this node cannot open *now* (a kid it does not hold, a newer format) is
///    503 rather than a refusal.
/// 2. The claim on this node ([`SharedHandle::claim`]), released on every
///    failure.
/// 3. The consenter proof's local filter: the chain must be rooted at a
///    canister signature of the server's II canister (X is public, so a hop
///    to it proves nothing by itself), verify, and end at the connect's X
///    before any II or canister call is spent on the request
///    ([`Registrar::verify`]). That root shows only that some II anchor
///    signed the chain: an ordinary II login delegation for any dapp passes
///    too, and costs at most one free `get_sessions` query and the II call
///    below, which refuses it. II's `mcp_register_v2` is the consent judge,
///    and no record is stored without its yes.
/// 4. A replay of a redeem that already stored its record (here or on another
///    node) is recognised by the record's `op_id`, and skips II and the put.
///    Otherwise S is registered with II and the sealed record stored with
///    `put_session` (retried for 15 s with the same `op_id`): any failure there
///    is "restart sign-in", since no code is issued without a durable record.
/// 5. The session is opened from the **canister's** record, never from the
///    local II reply: a second redeem's II call returns a later expiry than the
///    record holds, and every node must agree with the record. A full session
///    cache does not fail the redeem; the token step adopts it again.
/// 6. The code, sealed, bound to S (`code_proof`) and stamped with the
///    record's `created_at` (so every code for the record expires together,
///    inside the canister's consume window), goes back in the redirect, and
///    the cookie, which holds the connect secret, is cleared.
pub(super) async fn redeem(
    store: &AuthStore,
    handle: &SharedHandle,
    headers: &HeaderMap,
    body: RedeemBody,
) -> Response {
    let shared = &handle.shared;
    let Some(sid_uuid) = keys::parse_sid(&body.state) else {
        return redeem_err(REDEEM_UNKNOWN);
    };
    // No cookie, or one that does not open for this connect, is the
    // per-process flow's cookie mismatch: the browser redeeming did not start
    // this connect (or has started another since).
    let Some(cookie) = connect_cookie(store, headers) else {
        return redeem_err(REDEEM_OTHER_BROWSER);
    };
    let connect = match shared.open_connect(&handle.ns, &sid_uuid, &cookie) {
        Ok(connect) => connect,
        Err(OpenError::Invalid(_)) => return redeem_err(REDEEM_OTHER_BROWSER),
        Err(OpenError::Unavailable(reason)) => {
            return redeem_unavailable(handle, reason, REDEEM_BRIEFLY_UNAVAILABLE)
        }
    };
    let now_s = shared.clock().now_s();
    if !fresh(connect.created_at_s, now_s, CONNECT_TTL.as_secs()) {
        return redeem_err(REDEEM_EXPIRED);
    }
    // Parsed before claiming, so a malformed delivery never occupies the claim.
    let (user_key, chain) = match iiconnect::parse_registration_delegation(&body.delegation) {
        Ok(parsed) => parsed,
        Err(e) => return redeem_err(&format!("{REDEEM_UNREADABLE} ({e})")),
    };
    let delegation = delegation_digest(&body.delegation);
    let claim = match handle.claim(sid_uuid, now_s) {
        Claim::Claimed(claim) => claim,
        // A replay gets the redirect again only with the delegation that minted
        // it: the `state` and cookie alone are known to whoever started the
        // connect.
        Claim::Minted(redirect, minted_for) if minted_for == delegation => {
            return redeemed(store, &redirect)
        }
        Claim::Minted(..) => return redeem_err(REDEEM_GONE),
        Claim::InProgress => return redeem_err(REDEEM_IN_PROGRESS),
    };
    // From here on, every return without a code drops `claim`, releasing it.
    let x_seed = keys::x_seed(&connect.connect_secret);
    let verified = match handle.registrar.verify(&store.identities, &x_seed, user_key, chain) {
        Ok(verified) => verified,
        Err(e) => return redeem_err(&e),
    };
    // Whatever follows ends in sealing a code: with nothing to seal it under,
    // spend neither the II call nor the put.
    if let Err(failure) = shared.sealable_kid() {
        return redeem_unavailable(handle, failure.label(), REDEEM_BRIEFLY_UNAVAILABLE);
    }

    let key = keys::record_key(&handle.ns, &sid_uuid);
    let s_seed = keys::s_seed(&connect.connect_secret);
    let (created_at, opened) = match shared
        .find_own_record(&key, &keys::put_op_for(&connect.connect_secret, &delegation))
        .await
    {
        OwnRecord::Own(record, opened) => {
            tracing::info!(state = %body.state, "replayed redeem: the session record is stored already");
            (record.created_at, opened)
        }
        // Another delegation's redeem of this connect stored the record: no
        // code for this one, and no II call that could re-grant S under it.
        OwnRecord::Other => return redeem_err(REDEEM_GONE),
        OwnRecord::NoBudget => {
            return redeem_unavailable(handle, "read_budget", REDEEM_BRIEFLY_UNAVAILABLE);
        }
        OwnRecord::Missing => {
            let record = match register_and_put(
                store,
                handle,
                &body.state,
                sid_uuid,
                &connect,
                verified,
                &delegation,
            )
            .await
            {
                Ok(record) => record,
                Err(refused) => return *refused,
            };
            match shared.open_record(&key, &record.sealed) {
                Ok(opened) => (record.created_at, opened),
                Err(OpenError::Invalid(reason) | OpenError::Unavailable(reason)) => {
                    return redeem_unavailable(handle, reason, REDEEM_NOT_SAVED)
                }
            }
        }
    };
    // The record was stored under this connect's `op_id`, so it holds this
    // connect's S; anything else is a fault, and its code could never be used.
    if !keys::ct_eq(&opened.s_seed[..], &s_seed[..]) {
        return redeem_unavailable(handle, "record_mismatch", REDEEM_NOT_SAVED);
    }
    match shared.adopt(&store.identities, &handle.ns, &opened, SessionOrigin::Opened).await {
        Ok(_) => {}
        // The session is stored; the token step or the first `/mcp` request
        // opens it once the cache has room.
        Err(AdoptFailure::AtCapacity | AdoptFailure::Resynced) => {
            tracing::info!(state = %body.state, "session cache full; the session opens on first use")
        }
        Err(AdoptFailure::Gone) => return redeem_err(REDEEM_GONE),
    }

    // The code lives from its record's creation, not from now: a redeem
    // replayed on another node issues a code of its own, and none may outlive
    // the canister's consume window. One that could no longer be exchanged
    // is not issued at all.
    if !fresh(created_at, shared.clock().now_s(), SHARED_CODE_TTL_S) {
        return redeem_err(REDEEM_EXPIRED);
    }
    let mut code_id = [0u8; 16];
    if getrandom::fill(&mut code_id).is_err() {
        return redeem_unavailable(handle, "random", REDEEM_NOT_SAVED);
    }
    let code = CodePayload {
        sid_uuid,
        issued_at_s: created_at,
        client_hash: connect.client_hash,
        challenge: connect.challenge,
        code_id,
        code_proof: keys::code_proof(&opened.s_seed),
    };
    let code = match shared.seal_text(Purpose::Code, &handle.ns, &code.encode(), Nonce::Random) {
        Ok(code) => code,
        Err(failure) => return redeem_unavailable(handle, failure.label(), REDEEM_NOT_SAVED),
    };
    let redirect =
        build_redirect(&connect.redirect_uri, &code, &connect.client_state, &store.issuer());
    claim.mint(&redirect, delegation);
    tracing::info!(session_id = %body.state, "grant confirmed via registration delegation; issued authorization code");
    redeemed(store, &redirect)
}

/// Register the S of `connect` (the connect `sid_uuid`, whose `state` is
/// `state`) with II as the verified X, then store the sealed record in the
/// canister: the redeem's two calls, in that order (no record for a grant II
/// did not make). `Err` is the answer to give.
async fn register_and_put(
    store: &AuthStore,
    handle: &SharedHandle,
    state: &str,
    sid_uuid: [u8; 16],
    connect: &ConnectPayload,
    verified: Verified,
    delegation: &[u8; 32],
) -> Result<SessionRecord, Box<Response>> {
    let shared = &handle.shared;
    let key = keys::record_key(&handle.ns, &sid_uuid);
    let s_seed = keys::s_seed(&connect.connect_secret);
    let outcome = handle
        .registrar
        .register(&store.identities, verified, &s_seed)
        .await
        .map_err(|e| Box::new(redeem_err(&e)))?;
    tracing::info!(
        state = %state,
        expiration_ns = outcome.expiration_ns,
        permissions = ?outcome.permissions,
        "registration delegation redeemed"
    );
    let payload = RecordPayload {
        sid_uuid,
        s_seed: s_seed.clone(),
        grant_exp_ns: outcome.expiration_ns,
        read_only: read_only_from_permissions(outcome.permissions),
        created_ns: shared.clock().now_ns(),
    };
    let sealed = shared.seal(Purpose::Record, &key, &payload.encode(), Nonce::Random).map_err(
        |failure| Box::new(redeem_unavailable(handle, failure.label(), REDEEM_NOT_SAVED)),
    )?;
    let arg = PutSessionArg {
        key: key.to_vec(),
        op_id: keys::put_op_for(&connect.connect_secret, delegation).to_vec(),
        grant_expires_at: outcome.expiration_ns / NANOS_PER_SEC,
        sealed,
        code_lock: keys::code_lock(&keys::code_proof(&s_seed)).to_vec(),
    };
    shared.put_session(arg).await.map_err(|failure| {
        // Another delegation's redeem of this connect stored the record first
        // (a race the lookup above could not see): a refusal, not an outage.
        if failure == PutFailure::AlreadyExists {
            return Box::new(redeem_err(REDEEM_GONE));
        }
        tracing::warn!(state = %state, reason = failure.label(), "storing the session record failed");
        Box::new(redeem_unavailable(handle, failure.label(), REDEEM_NOT_SAVED))
    })
}

/// The redeem's success: the redirect for the pinned page to navigate to, and
/// the connect cookie cleared (it holds the connect secret, and has served).
fn redeemed(store: &AuthStore, redirect: &str) -> Response {
    let mut resp = Json(json!({ "redirect": redirect })).into_response();
    if let Some(clear) = connect_set_cookie(store, "", std::time::Duration::ZERO) {
        resp.headers_mut().insert(header::SET_COOKIE, clear);
    }
    resp
}

/// A 503 the pinned page shows as `msg`, counted for `reason`.
fn redeem_unavailable(handle: &SharedHandle, reason: &'static str, msg: &str) -> Response {
    handle.unavailable("redeem", reason);
    with_retry_after(
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": msg }))).into_response(),
    )
}

// ---- token -----------------------------------------------------------------

/// Whether `code` is a shared-mode authorization code (`imcp2_ac…`, any
/// version), to route it here; whether it is valid is for [`token`] to say.
pub(super) fn is_shared_code(code: &str) -> bool {
    seal::text_family(code) == Some(Purpose::Code)
}

/// `/oauth/token` for a shared-mode code (design record §7, "token"), after the
/// resource check.
///
/// Everything the code says is checked before any canister call, with the
/// per-process flow's answers: it must open (else "unknown or used code"), be
/// within [`SHARED_CODE_TTL_S`] (± [`CLOCK_SKEW`]), name the requesting client
/// when one is given (compared by hash, in constant time), and match the PKCE
/// verifier (in constant time). Then the node's exchange cache consumes it in
/// the canister, once per code however many requests race or replay
/// ([`exchange_attempt`]). Nothing is burned by a refused request: the code is
/// spent only by its consume.
pub(super) async fn token(store: &AuthStore, handle: &SharedHandle, req: &TokenForm) -> Response {
    let shared = &handle.shared;
    let code = match shared.open_code(&handle.ns, &req.code) {
        Ok(code) => code,
        Err(OpenError::Invalid(_)) => {
            return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
        }
        Err(OpenError::Unavailable(reason)) => return token_unavailable(handle, reason),
    };
    if !fresh(code.issued_at_s, shared.clock().now_s(), SHARED_CODE_TTL_S) {
        return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "code expired");
    }
    if !req.client_id.is_empty()
        && !keys::ct_eq(&keys::client_hash(&req.client_id), &code.client_hash)
    {
        return oauth_err(StatusCode::BAD_REQUEST, "invalid_client", "client_id mismatch");
    }
    let verifier = req.code_verifier.as_deref();
    if let Some(challenge) = &code.challenge {
        let Some(verifier) = verifier else {
            return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "code_verifier required");
        };
        if !codec::pkce_verifies(challenge, verifier) {
            return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "PKCE verification failed");
        }
    }
    let key = keys::record_key(&handle.ns, &code.sid_uuid);
    let arg = ConsumeCodeArg {
        key: key.to_vec(),
        exchange_id: keys::exchange_id(&code.code_id, verifier.unwrap_or_default()).to_vec(),
        code_proof: code.code_proof.to_vec(),
    };
    let attempt = || exchange_attempt(store, handle, key, arg.clone());
    match shared.exchange().exchange(code.code_id, attempt).await {
        Ok(ExchangeOutcome::Token { access_token, expires_in }) => {
            let mut resp = Json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
            }))
            .into_response();
            // RFC 6749 §5.1: a response carrying a token is not to be cached.
            let h = resp.headers_mut();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Ok(ExchangeOutcome::Refused(refusal)) => {
            oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", refusal.description())
        }
        Err(unavailable) => token_unavailable(handle, unavailable.reason),
    }
}

/// One attempt of the exchange (design record §7, "token" step 4): consume the code,
/// open the record the canister returned, mirror it, open it into the session
/// cache and seal the access token from it. The token carries the grant expiry
/// sealed in the record and the canister's `consumed_at`, and is sealed with the
/// synthetic nonce, so a retry of the same exchange yields the identical token
/// on any node.
///
/// Definite: the canister's refusals of the code, and a session found deleted
/// (or a record that does not open as this session's). Transient (503, never
/// cached): no answer, a canister error that says nothing about the code, a
/// record this node cannot open now, a full session cache, nothing to seal
/// under.
async fn exchange_attempt(
    store: &AuthStore,
    handle: &SharedHandle,
    key: [u8; 32],
    arg: ConsumeCodeArg,
) -> Attempt {
    let shared = &handle.shared;
    let ended = || Attempt::Definite(ExchangeOutcome::Refused(Refusal::SessionEnded));
    // Taken before the call: a resync during it keeps its record out of the
    // rebuilt mirror.
    let since = shared.mirror_generation();
    let record = match shared.consume_code(arg).await {
        Err(err) => return Attempt::Transient(err.label()),
        Ok(Err(err)) => {
            return match Refusal::from_consume_error(&err) {
                Some(refusal) => Attempt::Definite(ExchangeOutcome::Refused(refusal)),
                None => Attempt::Transient(consume_error_label(&err)),
            }
        }
        Ok(Ok(record)) => record,
    };
    let Some(consumed_at) = record.consumed_at.filter(|_| record.key.as_slice() == key.as_slice())
    else {
        return Attempt::Transient("malformed_reply");
    };
    let opened = match shared.open_record(&key, &record.sealed) {
        Ok(opened) => opened,
        Err(OpenError::Invalid(_)) => return ended(),
        Err(OpenError::Unavailable(reason)) => return Attempt::Transient(reason),
    };
    // Resynced, Stale or Malformed only leave the mirror as it is, costing the
    // token's first use here a read-through: the token is issued all the same.
    if shared.mirror_consumed(since, &record, &opened) == Err(UpsertRefused::Deleted) {
        return ended();
    }
    let sid =
        match shared.adopt(&store.identities, &handle.ns, &opened, SessionOrigin::Opened).await {
            Ok(sid) => sid,
            Err(AdoptFailure::Gone) => return ended(),
            Err(AdoptFailure::AtCapacity) => return Attempt::Transient("at_capacity"),
            Err(AdoptFailure::Resynced) => return Attempt::Transient("resync"),
        };
    match shared.seal_access_token(&handle.ns, &opened, consumed_at) {
        Ok(access_token) => {
            let expires_in =
                (opened.grant_exp_ns / NANOS_PER_SEC).saturating_sub(shared.clock().now_s());
            let principal = store.identities.session_principal(&sid).await.unwrap_or_default();
            tracing::info!(%principal, session_id = %sid, ttl_secs = expires_in, "issued MCP access token");
            Attempt::Definite(ExchangeOutcome::Token { access_token, expires_in })
        }
        Err(failure) => Attempt::Transient(failure.label()),
    }
}

/// The metric label of a `consume_code` error that says nothing definite about
/// the code.
fn consume_error_label(err: &ConsumeCodeError) -> &'static str {
    match err.err_case {
        Some(ConsumeCodeErrorCase::Unauthorized) => "unauthorized",
        Some(ConsumeCodeErrorCase::InvalidArgument) => "invalid_argument",
        _ => "canister_error",
    }
}

/// `/oauth/token`'s 503: the code may well be good, so never `invalid_grant`.
fn token_unavailable(handle: &SharedHandle, reason: &'static str) -> Response {
    handle.unavailable("token", reason);
    with_retry_after(oauth_err(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the session store is briefly unavailable; retry shortly",
    ))
}

// ---- /mcp ------------------------------------------------------------------

/// Whether `bearer` is a shared-mode access token (`imcp2_at…`, any version),
/// to route it here; whether it is valid is for [`authenticate`] to say.
pub(super) fn is_shared_token(bearer: &str) -> bool {
    seal::text_family(bearer) == Some(Purpose::AccessToken)
}

/// What the `/mcp` gate makes of a shared-mode access token.
pub(super) enum Bearer {
    /// Valid: the session id, opened in the server's session cache.
    Session(String),
    /// Not valid, or its session no longer exists: today's 401.
    Refused,
    /// Not decidable here and now: [`mcp_unavailable`].
    Unavailable,
}

/// The `/mcp` gate for a shared-mode access token: open it (it must be one of
/// this server's), then `resolve` its session against the mirror, adopting it
/// into `identities` if needed. Only `resolve`'s authoritative answers refuse.
pub(super) async fn authenticate(
    handle: &SharedHandle,
    identities: &Identities,
    bearer: &str,
) -> Bearer {
    let shared = &handle.shared;
    let token = match shared.open_token(&handle.ns, bearer) {
        Ok(token) => token,
        Err(OpenError::Invalid(_)) => return Bearer::Refused,
        Err(OpenError::Unavailable(reason)) => {
            handle.unavailable("mcp", reason);
            return Bearer::Unavailable;
        }
    };
    match shared.resolve(&handle.ns, &token, identities).await {
        // `resolve` stamped the session as seen; the activity report (sent
        // only when the canister's idle timeout makes it matter) is noted here.
        Resolution::Ready(session) => {
            shared.note_activity(&handle.ns, &token);
            tracing::debug!(session_id = %session.sid, "authenticated MCP request");
            Bearer::Session(session.sid)
        }
        Resolution::Invalid(_) | Resolution::Gone(_) => Bearer::Refused,
        Resolution::Unavailable(reason) => {
            handle.unavailable("mcp", reason);
            Bearer::Unavailable
        }
    }
}

/// The `/mcp` gate's 503: try again shortly. Deliberately no
/// `WWW-Authenticate`: with one, an MCP client would run a full
/// re-authorization for what is only a pause.
pub(super) fn mcp_unavailable() -> Response {
    with_retry_after(
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "temporarily_unavailable" })))
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::{Query, State};
    use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
    use axum::response::Response;
    use axum::routing::post;
    use axum::{middleware, Extension, Form, Json, Router};
    use imcp2_session_api::PurgeFilter;
    use tower::ServiceExt;

    use super::super::{
        self as auth, AuthStore, AuthedSession, AuthorizeQuery, RegisterRequest, TokenForm,
    };
    use super::*;
    use crate::shared::backend::method;
    use crate::shared::clock::Clock;
    use crate::shared::codec::TokenPayload;
    use crate::shared::metrics::CallMode;
    use crate::shared::mirror::REPLICATED_READ_INTERVAL_S;
    use crate::shared::registrar::StubRegistrar;
    use crate::shared::test_support::{
        gather, grant, metric_value, test_agent, test_identities, test_ns, ClusterSpec, Pacing,
        TestCluster, TestNode, ISSUER,
    };
    use crate::shared::{SealingKeys, SharedSessionsConfig};

    /// The redirect every test client registers (allow-listed).
    const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
    /// The test client's PKCE verifier.
    const VERIFIER: &str = "the-pkce-verifier-of-the-test-client-0123456789";
    /// A delivery the stub registrar accepts: a well-formed chain signed by
    /// nobody (only the real registrar checks signatures).
    const CHAIN: &str = r#"{"delegations":[{"delegation":{"pubkey":"0102","expiration":"ffff"},"signature":"03"}],"publicKey":"010203"}"#;

    /// A store of the issuer the test nodes serve, sharing through `shared`
    /// under namespace `ns`, with `ids` as its session cache.
    fn store_with(
        ids: Identities,
        shared: SharedSessions,
        ns: [u8; 16],
        registrar: Registrar,
    ) -> AuthStore {
        store_at("/mcp", ids, shared, ns, registrar)
    }

    /// [`store_with`], mounted at `path`.
    fn store_at(
        path: &str,
        ids: Identities,
        shared: SharedSessions,
        ns: [u8; 16],
        registrar: Registrar,
    ) -> AuthStore {
        AuthStore::new(
            ids,
            auth::SharedClients(auth::ClientStore::with(HashMap::new(), std::env::temp_dir())),
            "https://mcp.shared.test".into(),
            path.into(),
            false,
            false,
        )
        .with_shared(SharedHandle::new(shared, ns, registrar))
    }

    /// A store on `node`, registering through `stub`.
    fn store_on(node: &TestNode, stub: &Arc<StubRegistrar>) -> AuthStore {
        store_with(node.ids.clone(), node.shared.clone(), node.ns, Registrar::Stub(stub.clone()))
    }

    /// A store over an engine that never reached a canister (no key checks,
    /// so nothing can be sealed), for the steps that make no call.
    fn unstarted_store() -> AuthStore {
        let keys = SealingKeys::parse(&format!("1:{}", base64_32(7))).unwrap();
        let cfg = SharedSessionsConfig::new(test_agent(), candid::Principal::anonymous(), keys);
        store_with(test_identities(10), SharedSessions::new(cfg), test_ns(), Registrar::Ii)
    }

    fn base64_32(byte: u8) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    /// A started one-node cluster, its stub registrar, and a store on it.
    struct Flow {
        cluster: TestCluster,
        stub: Arc<StubRegistrar>,
        store: AuthStore,
    }

    impl Flow {
        async fn start(pacing: Pacing) -> Self {
            let cluster = TestCluster::with_spec(ClusterSpec { pacing, ..ClusterSpec::default() });
            cluster.start().await;
            let stub = Arc::new(StubRegistrar::new(Arc::new(cluster.clock.clone())));
            let store = store_on(cluster.node(0), &stub);
            Self { cluster, stub, store }
        }

        fn node(&self) -> &TestNode {
            self.cluster.node(0)
        }

        /// The canister's calls of `method` as `mode`.
        fn calls(&self, method: &str, mode: CallMode) -> u64 {
            self.cluster.canister.calls(method, mode)
        }
    }

    fn client_id() -> String {
        dcr::encode_client_id(&[REDIRECT.to_string()]).unwrap()
    }

    fn authorize_query(client_id: &str, redirect_uri: &str, state: &str) -> AuthorizeQuery {
        AuthorizeQuery {
            response_type: Some("code".into()),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            state: Some(state.into()),
            code_challenge: Some(auth::pkce_s256(VERIFIER)),
            code_challenge_method: Some("S256".into()),
            scope: None,
            resource: Some(ISSUER.into()),
        }
    }

    fn json_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers
    }

    fn header_str(resp: &Response, name: header::HeaderName) -> Option<String> {
        resp.headers().get(name).map(|v| v.to_str().unwrap().to_string())
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    /// The query (or fragment) parameter `name` of `url`.
    fn param(url: &str, name: &str) -> Option<String> {
        let (_, params) = url.split_once(['?', '#'])?;
        url::form_urlencoded::parse(params.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    /// A connect as authorize started it: the cookie's value and the `state`
    /// and registration key the II link carries.
    struct Started {
        cookie: String,
        state: String,
        registration_key: String,
        set_cookie: String,
    }

    async fn authorize(store: &AuthStore, query: AuthorizeQuery) -> Response {
        auth::authorize(State(store.clone()), json_headers(), Query(query)).await
    }

    async fn start(store: &AuthStore) -> Started {
        let resp = authorize(store, authorize_query(&client_id(), REDIRECT, "xyz")).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        let location = header_str(&resp, header::LOCATION).unwrap();
        assert!(location.starts_with("https://ii.test/mcp#"), "{location}");
        let set_cookie = header_str(&resp, header::SET_COOKIE).unwrap();
        let cookie = set_cookie.split(';').next().unwrap();
        Started {
            cookie: cookie
                .strip_prefix(&format!("{}=", auth::connect_cookie_name(store)))
                .unwrap()
                .to_string(),
            state: param(&location, "state").unwrap(),
            registration_key: param(&location, "registration_key").unwrap(),
            set_cookie,
        }
    }

    async fn redeem(store: &AuthStore, cookie: Option<&str>, state: &str, chain: &str) -> Response {
        let mut headers = HeaderMap::new();
        if let Some(cookie) = cookie {
            let value = format!("other=1; {}={cookie}", auth::connect_cookie_name(store));
            headers.insert(header::COOKIE, HeaderValue::from_str(&value).unwrap());
        }
        let body = RedeemBody { state: state.into(), delegation: chain.into() };
        auth::connect_redeem(State(store.clone()), headers, Json(body)).await
    }

    /// The error the pinned page would show for `resp`, with its status.
    async fn redeem_error(resp: Response) -> (StatusCode, String) {
        let status = resp.status();
        let body = body_json(resp).await;
        (status, body["error"].as_str().unwrap_or_default().to_string())
    }

    /// Authorize then redeem: the redirect, with the code in it.
    async fn sign_in(store: &AuthStore) -> (Started, String) {
        let started = start(store).await;
        let resp = redeem(store, Some(&started.cookie), &started.state, CHAIN).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let redirect = body_json(resp).await["redirect"].as_str().unwrap().to_string();
        (started, redirect)
    }

    async fn exchange(
        store: &AuthStore,
        code: &str,
        client_id: &str,
        verifier: Option<&str>,
    ) -> Response {
        let form = TokenForm {
            grant_type: "authorization_code".into(),
            code: code.into(),
            client_id: client_id.into(),
            code_verifier: verifier.map(Into::into),
            resource: Some(ISSUER.into()),
        };
        auth::token(State(store.clone()), Form(form)).await
    }

    /// The `(status, error, error_description)` of an OAuth error answer.
    async fn oauth_error(resp: Response) -> (StatusCode, String, String) {
        let status = resp.status();
        let body = body_json(resp).await;
        let field = |name: &str| body[name].as_str().unwrap_or_default().to_string();
        (status, field("error"), field("error_description"))
    }

    /// `/mcp` behind the bearer gate, answering with the session id the gate
    /// authenticated.
    async fn mcp(store: &AuthStore, bearer: &str) -> Response {
        let app = Router::new()
            .route(
                "/mcp",
                post(|Extension(s): Extension<AuthedSession>| async move { s.session_id }),
            )
            .route_layer(middleware::from_fn_with_state(store.clone(), auth::require_token));
        let request = Request::post("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        app.oneshot(request).await.unwrap()
    }

    async fn text(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// Today's 401: `invalid_token`, with the challenge sending the client to
    /// re-authorize.
    async fn assert_401(resp: Response, what: &str) {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{what}");
        let challenge = header_str(&resp, header::WWW_AUTHENTICATE).unwrap();
        assert!(challenge.contains("error=\"invalid_token\""), "{what}: {challenge}");
        assert!(
            challenge.contains("resource_metadata=\"https://mcp.shared.test/.well-known/oauth-protected-resource/mcp\""),
            "{what}: {challenge}"
        );
        assert_eq!(body_json(resp).await["error"], "invalid_token", "{what}");
    }

    /// A 503 that asks the client to retry: `Retry-After`, and no
    /// `WWW-Authenticate` (which would make an MCP client re-authorize).
    fn assert_retry(resp: &Response, what: &str) {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}");
        assert_eq!(header_str(resp, header::RETRY_AFTER).as_deref(), Some("5"), "{what}");
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none(), "{what}");
    }

    fn unavailable_count(registry: &prometheus::Registry, endpoint: &str, reason: &str) -> f64 {
        let series = format!(
            "imcp2_shared_unavailable_total{{endpoint=\"{endpoint}\",reason=\"{reason}\"}}"
        );
        metric_value(&gather(registry), &series).unwrap_or(0.0)
    }

    // ---- register ----------------------------------------------------------

    // Shared registration mints the id that carries the registration, after
    // the usual checks, and stores nothing; what an id cannot carry is refused
    // as a redirect problem.
    #[tokio::test]
    async fn register_mints_a_self_describing_id_and_stores_nothing() {
        let store = unstarted_store();
        let register = |redirect_uris: Vec<String>| {
            let req = RegisterRequest {
                client_name: Some("Test".into()),
                redirect_uris,
                grant_types: Vec::new(),
            };
            auth::register(State(store.clone()), Json(req))
        };
        let uris = vec![REDIRECT.to_string(), "http://127.0.0.1:33418/callback".to_string()];
        let resp = register(uris.clone()).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = body_json(resp).await;
        let id = body["client_id"].as_str().unwrap();
        assert_eq!(dcr::decode_client_id(id), Some(uris.clone()));
        assert_eq!(body["redirect_uris"], serde_json::json!(uris));
        assert_eq!(body["client_name"], "Test");
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert!(store.clients.registrations.read().await.is_empty(), "nothing is stored");
        // Deterministic: the same registration gets the same id.
        let again = body_json(register(uris).await).await;
        assert_eq!(again["client_id"], id);

        // The usual checks still come first.
        let off_list = register(vec!["https://evil.example/cb".into()]).await;
        let (status, error, _) = oauth_error(off_list).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        // Within every per-URI bound, but more than one id may carry.
        let long: Vec<String> =
            (0..16).map(|i| format!("http://127.0.0.1:{}/{}", 1000 + i, "p".repeat(200))).collect();
        let (status, error, desc) = oauth_error(register(long).await).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        assert!(desc.contains("too long together"), "{desc}");
        // No redirect at all: such a client could never complete a sign-in.
        let (status, error, _) = oauth_error(register(Vec::new()).await).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        assert!(store.clients.registrations.read().await.is_empty());
    }

    // ---- authorize ---------------------------------------------------------

    // With nothing to seal under, authorize sends the client back to its
    // (validated) redirect with `temporarily_unavailable`, its state and the
    // issuer, sets no cookie, records nothing, and counts it.
    #[tokio::test]
    async fn authorize_without_a_sealing_kid_sends_the_client_back() {
        let store = unstarted_store();
        let registry = prometheus::Registry::new();
        let handle = store.shared.clone().unwrap();
        handle.shared.register_metrics(&registry).unwrap();
        let resp = authorize(&store, authorize_query(&client_id(), REDIRECT, "st/1")).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        let location = header_str(&resp, header::LOCATION).unwrap();
        assert!(location.starts_with(&format!("{REDIRECT}?error=temporarily_unavailable&")));
        assert_eq!(param(&location, "state").as_deref(), Some("st/1"));
        assert_eq!(param(&location, "iss").as_deref(), Some(ISSUER));
        assert!(param(&location, "error_description").is_some());
        assert!(store.authz.read().await.is_empty());
        assert_eq!(unavailable_count(&registry, "authorize", "no_sealing_kid"), 1.0);
    }

    // A redirect validation accepts can still hold bytes no header may carry
    // (URL parsing drops a trailing CR/LF, so the loopback rule matches it):
    // such a client is not sent back with `temporarily_unavailable`, which
    // would be a 500, but shown the same answer as a screen (or JSON), still
    // 503 and counted. Nothing is recorded or set either way.
    #[tokio::test]
    async fn authorize_without_a_sealing_kid_never_fails_on_the_redirect() {
        let store = unstarted_store();
        let registry = prometheus::Registry::new();
        store.shared.as_ref().unwrap().shared.register_metrics(&registry).unwrap();
        let loopback = "http://127.0.0.1:33418/callback";
        let id = dcr::encode_client_id(&[loopback.to_string()]).unwrap();
        for redirect in ["http://127.0.0.1:51234/callback\r\n", "http://127.0.0.1:51234/callback\n"]
        {
            assert_eq!(store.validate_client(&id, redirect).await, auth::ClientCheck::Allowed);
            let resp = authorize(&store, authorize_query(&id, redirect, "st")).await;
            assert_retry(&resp, redirect);
            assert!(resp.headers().get(header::LOCATION).is_none());
            assert!(resp.headers().get(header::SET_COOKIE).is_none());
            let (_, error, _) = oauth_error(resp).await;
            assert_eq!(error, "temporarily_unavailable");
        }
        assert_eq!(unavailable_count(&registry, "authorize", "no_sealing_kid"), 2.0);
        assert!(store.authz.read().await.is_empty());
    }

    // The whole cookie, its `Path` included, must fit what a browser keeps:
    // under a long mount path, strings within their own cap can still make a
    // cookie too long, and the sign-in is refused before it goes to II.
    #[tokio::test]
    async fn authorize_refuses_a_cookie_too_long_for_its_mount_path() {
        let flow = Flow::start(Pacing::Manual).await;
        let node = flow.node();
        let long_redirect = format!("http://127.0.0.1:33418/{}", "r".repeat(1_350));
        let id = dcr::encode_client_id(std::slice::from_ref(&long_redirect)).unwrap();
        let state = "s".repeat(MAX_CONNECT_STRINGS_LEN - long_redirect.len());
        for (path, fits) in [("/mcp".to_string(), true), (format!("/{}", "m".repeat(500)), false)] {
            let stub = Registrar::Stub(flow.stub.clone());
            let store = store_at(&path, node.ids.clone(), node.shared.clone(), node.ns, stub);
            let mut query = authorize_query(&id, &long_redirect, &state);
            query.resource = Some(store.issuer());
            let resp = authorize(&store, query).await;
            if fits {
                assert_eq!(resp.status(), StatusCode::FOUND, "under {path}");
                let set_cookie = header_str(&resp, header::SET_COOKIE).unwrap();
                assert!(set_cookie.len() <= MAX_SET_COOKIE_LEN, "{}", set_cookie.len());
            } else {
                let (status, error, desc) = oauth_error(resp).await;
                assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_request"));
                assert!(desc.contains("sign-in cookie"), "{desc}");
            }
        }
    }

    // Shared authorize runs after every usual check, and refuses what its
    // cookie could not hold or its code could never redeem, without a trace.
    #[tokio::test]
    async fn authorize_refuses_before_anything_is_sealed() {
        let store = unstarted_store();
        // An unknown client is refused as always, without a redirect.
        let resp = authorize(&store, authorize_query("client-unknown", REDIRECT, "s")).await;
        let (status, error, _) = oauth_error(resp).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_client"));

        // A redirect and state too long together for a cookie (each within
        // its own bound): refused like any over-long input.
        let long_redirect = format!("http://127.0.0.1:33418/{}", "r".repeat(1_500));
        let id = dcr::encode_client_id(std::slice::from_ref(&long_redirect)).unwrap();
        let resp =
            authorize(&store, authorize_query(&id, &long_redirect, &"s".repeat(1_200))).await;
        let (status, error, desc) = oauth_error(resp).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_request"));
        assert!(desc.contains("too long together") && desc.contains("2600"), "{desc}");

        // A challenge of the S256 shape that is not canonical base64url: no
        // verifier can ever match it.
        // (43 characters carry 258 bits; the last one's two low bits must be
        // zero. Its successor in the alphabet sets one.)
        const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut query = authorize_query(&client_id(), REDIRECT, "s");
        let mut challenge = auth::pkce_s256(VERIFIER);
        let last = challenge.pop().unwrap();
        let next = ALPHABET.find(last).unwrap() + 1;
        challenge.push_str(&ALPHABET[next..=next]);
        assert!(auth::is_s256_challenge(&challenge));
        assert!(codec::s256_challenge_digest(Some("S256"), &challenge).is_none());
        query.code_challenge = Some(challenge);
        let (status, error, desc) = oauth_error(authorize(&store, query).await).await;
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_request"));
        assert!(desc.contains("code_challenge"), "{desc}");
        assert!(store.authz.read().await.is_empty());
    }

    // ---- the whole flow ----------------------------------------------------

    // One sign-in, every hop on sealed values: register mints the id,
    // authorize records nothing and seals the connect into the cookie (X on
    // the II link derives from it), redeem registers with II once, puts the
    // record, opens it from the canister and returns a code bound to S, the
    // token step consumes it once (a replay costs nothing and gets the same
    // token), and `/mcp` accepts the token with no canister call.
    #[tokio::test]
    async fn a_sign_in_runs_end_to_end_on_sealed_values() {
        let flow = Flow::start(Pacing::Manual).await;
        let (store, node) = (&flow.store, flow.node());

        let req = RegisterRequest {
            client_name: None,
            redirect_uris: vec![REDIRECT.into()],
            grant_types: vec!["authorization_code".into()],
        };
        let registered = body_json(auth::register(State(store.clone()), Json(req)).await).await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();
        assert_eq!(client_id, self::client_id());

        // authorize
        flow.cluster.canister.reset_counters();
        let started = start(store).await;
        assert_eq!(flow.cluster.canister.total_calls(), 0, "authorize makes no canister call");
        assert!(store.authz.read().await.is_empty(), "nothing is recorded");
        assert!(node.ids.grant_expiration_ns(&started.state).await.is_none(), "nothing minted");
        assert_eq!(
            started.set_cookie,
            format!(
                "__Host-mcp_connect.mcp={}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax",
                started.cookie
            )
        );
        assert!(started.cookie.starts_with("imcp2_cx1."));
        let sid_uuid = keys::parse_sid(&started.state).expect("the state is a session id");
        let connect = node.shared.open_connect(&node.ns, &sid_uuid, &started.cookie).unwrap();
        assert_eq!(
            started.registration_key,
            ed25519_pubkey_b64(&keys::x_seed(&connect.connect_secret))
        );
        assert_eq!(connect.client_hash, keys::client_hash(&client_id));
        assert_eq!(
            (connect.redirect_uri.as_str(), connect.client_state.as_str()),
            (REDIRECT, "xyz")
        );
        assert_eq!(
            connect.challenge,
            codec::s256_challenge_digest(Some("S256"), &auth::pkce_s256(VERIFIER))
        );

        // redeem
        let resp = redeem(store, Some(&started.cookie), &started.state, CHAIN).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            header_str(&resp, header::SET_COOKIE).as_deref(),
            Some("__Host-mcp_connect.mcp=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"),
            "the cookie, which holds the connect secret, is cleared"
        );
        let redirect = body_json(resp).await["redirect"].as_str().unwrap().to_string();
        assert!(redirect.starts_with(&format!("{REDIRECT}?code=imcp2_ac1.")), "{redirect}");
        assert_eq!(param(&redirect, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&redirect, "iss").as_deref(), Some(ISSUER));
        assert_eq!((flow.stub.verify_calls(), flow.stub.register_calls()), (1, 1));
        assert_eq!(flow.calls(method::PUT_SESSION, CallMode::Update), 1);
        let grant_exp = flow.cluster.clock.now_ns() + 3_600 * NANOS_PER_SEC;
        assert_eq!(node.ids.grant_expiration_ns(&started.state).await, Some(grant_exp), "opened");

        // token
        let code = param(&redirect, "code").unwrap();
        let resp = exchange(store, &code, &client_id, Some(VERIFIER)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header_str(&resp, header::CACHE_CONTROL).as_deref(), Some("no-store"));
        let body = body_json(resp).await;
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["expires_in"], 3_600);
        let token = body["access_token"].as_str().unwrap().to_string();
        assert!(token.starts_with("imcp2_at1."));
        assert_eq!(flow.calls(method::CONSUME_CODE, CallMode::Update), 1);
        // A replay gets the identical token, and costs no call.
        flow.cluster.canister.reset_counters();
        let replay = body_json(exchange(store, &code, &client_id, Some(VERIFIER)).await).await;
        assert_eq!(replay["access_token"], token.as_str());
        assert_eq!(flow.cluster.canister.total_calls(), 0);

        // /mcp: the session is mirrored and opened already.
        let resp = mcp(store, &token).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(text(resp).await, started.state);
        assert_eq!(flow.cluster.canister.total_calls(), 0, "no call on the hot path");
    }

    // Another delegation's redeem that the record lookup cannot see (here its
    // read is lost) reaches the put, which the canister refuses for the record
    // the first redeem stored: a 400 refusal with no code, not an outage.
    #[tokio::test]
    async fn a_put_refused_for_another_delegation_is_a_refusal_not_an_outage() {
        let flow = Flow::start(Pacing::Manual).await;
        let registry = prometheus::Registry::new();
        flow.node().shared.register_metrics(&registry).unwrap();
        let (started, _) = sign_in(&flow.store).await;

        let fresh = store_on(flow.node(), &flow.stub);
        flow.cluster.canister.drop_next_response(method::GET_SESSIONS, 1);
        flow.cluster.canister.drop_next_response(method::GET_SESSIONS_NON_REPLICATED, 1);
        let forged = CHAIN.replace("\"03\"", "\"04\"");
        let resp = redeem(&fresh, Some(&started.cookie), &started.state, &forged).await;
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
        assert_eq!(
            redeem_error(resp).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_GONE.to_string())
        );
        assert_eq!(flow.calls(method::PUT_SESSION, CallMode::Update), 2, "the put was refused");
        assert_eq!(unavailable_count(&registry, "redeem", "already_exists"), 0.0);
    }

    // A redeem replayed on the node that ran it returns its redirect again; a
    // replay this node does not remember (another node, a restart) finds the
    // record its connect stored and skips II and the put, minting a second
    // code for the session. Only the first exchange of either code succeeds.
    #[tokio::test]
    async fn a_replayed_redeem_registers_and_stores_nothing_twice() {
        let flow = Flow::start(Pacing::Manual).await;
        let (started, redirect) = sign_in(&flow.store).await;
        flow.cluster.canister.reset_counters();

        // The `state` and cookie without the delegation that minted the code
        // collect nothing; the same delegation gets the same redirect.
        for chain in ["", &CHAIN.replace("\"03\"", "\"04\"")] {
            let replay = redeem(&flow.store, Some(&started.cookie), &started.state, chain).await;
            assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
            assert!(body_json(replay).await.get("redirect").is_none());
        }
        let again = redeem(&flow.store, Some(&started.cookie), &started.state, CHAIN).await;
        assert_eq!(body_json(again).await["redirect"], redirect.as_str());
        assert_eq!(flow.cluster.canister.total_calls(), 0);

        // A store with no memory of the redeem, on the same canister.
        let elsewhere = store_on(flow.node(), &flow.stub);
        let other = redeem(&elsewhere, Some(&started.cookie), &started.state, CHAIN).await;
        assert_eq!(other.status(), StatusCode::OK);
        let other = body_json(other).await["redirect"].as_str().unwrap().to_string();
        assert_ne!(other, redirect, "a new code for the same session");
        assert_eq!(flow.stub.register_calls(), 1, "II is not asked again");
        assert_eq!(flow.calls(method::PUT_SESSION, CallMode::Update), 0, "nor is the record put");
        assert_eq!(flow.calls(method::GET_SESSIONS, CallMode::Replicated), 1, "one paid read");
        // On a node with no memory of either redeem, another delegation finds
        // the record stored for the first: refused, before II hears of it,
        // once a replicated read confirms it; within the key's spent read
        // budget, a 503 with nothing paid.
        let fresh = store_on(flow.node(), &flow.stub);
        let forged = CHAIN.replace("\"03\"", "\"04\"");
        let resp = redeem(&fresh, Some(&started.cookie), &started.state, &forged).await;
        assert!(resp.headers().get(header::RETRY_AFTER).is_some());
        assert_eq!(
            redeem_error(resp).await,
            (StatusCode::SERVICE_UNAVAILABLE, REDEEM_BRIEFLY_UNAVAILABLE.to_string())
        );
        assert_eq!(flow.calls(method::GET_SESSIONS, CallMode::Replicated), 1, "nothing paid");
        flow.cluster.clock.advance(Duration::from_secs(REPLICATED_READ_INTERVAL_S + 1));
        let replay = redeem(&fresh, Some(&started.cookie), &started.state, &forged).await;
        assert_eq!(
            redeem_error(replay).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_GONE.to_string())
        );
        assert_eq!(flow.calls(method::GET_SESSIONS, CallMode::Replicated), 2);
        assert_eq!(flow.stub.register_calls(), 1, "II is not asked for it");
        assert_eq!(flow.calls(method::PUT_SESSION, CallMode::Update), 0, "nor is anything put");

        let second = param(&other, "code").unwrap();
        let resp = exchange(&elsewhere, &second, &client_id(), Some(VERIFIER)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let first = param(&redirect, "code").unwrap();
        let (status, error, desc) =
            oauth_error(exchange(&flow.store, &first, &client_id(), Some(VERIFIER)).await).await;
        assert_eq!(
            (status, error.as_str(), desc.as_str()),
            (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
        );
    }

    // Every code for a record is stamped with the record's creation: a redeem
    // replayed on another node late in the first code's life gets a code that
    // expires with it, inside the canister's consume window, and once no code
    // could still be exchanged the replay is refused as expired.
    #[tokio::test]
    async fn a_late_replayed_redeem_issues_no_code_outliving_the_first() {
        let flow = Flow::start(Pacing::Manual).await;
        let (started, redirect) = sign_in(&flow.store).await;
        let handle = flow.store.shared.as_ref().unwrap();
        let stamp = |redirect: &str| {
            let code = param(redirect, "code").unwrap();
            handle.shared.open_code(&handle.ns, &code).ok().unwrap().issued_at_s
        };
        let first = stamp(&redirect);
        assert!(first <= flow.cluster.clock.now_s());

        flow.cluster.clock.advance(Duration::from_secs(SHARED_CODE_TTL_S - 10));
        let elsewhere = store_on(flow.node(), &flow.stub);
        let other = redeem(&elsewhere, Some(&started.cookie), &started.state, CHAIN).await;
        let other = body_json(other).await["redirect"].as_str().unwrap().to_string();
        assert_ne!(other, redirect, "a new code");
        assert_eq!(stamp(&other), first, "stamped with the record's creation, not now");

        flow.cluster.clock.advance(Duration::from_secs(10 + CLOCK_SKEW + 1));
        let late = store_on(flow.node(), &flow.stub);
        assert_eq!(
            redeem_error(redeem(&late, Some(&started.cookie), &started.state, CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_EXPIRED.to_string())
        );
        assert_eq!(flow.stub.register_calls(), 1, "II is never asked again");
    }

    // ---- redeem refusals ---------------------------------------------------

    // Each refusal of the per-process flow, with its message; a forged chain
    // or an II refusal spends no canister call; a canister that cannot store
    // the record fails the redeem closed (503, no code); every failure
    // releases the claim, so the genuine redeem still goes through after them.
    #[tokio::test]
    async fn redeem_refusals_spend_nothing_and_release_the_claim() {
        let flow = Flow::start(Pacing::Auto).await;
        let store = &flow.store;
        let registry = prometheus::Registry::new();
        flow.node().shared.register_metrics(&registry).unwrap();
        let started = start(store).await;
        let cookie = Some(started.cookie.as_str());
        let state = started.state.as_str();
        flow.cluster.canister.reset_counters();

        let refused = |resp| async { redeem_error(resp).await };
        assert_eq!(
            refused(redeem(store, cookie, "sess-not-a-uuid", CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_UNKNOWN.to_string())
        );
        assert_eq!(
            refused(redeem(store, None, state, CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_OTHER_BROWSER.to_string())
        );
        let other = start(store).await;
        assert_eq!(
            refused(redeem(store, Some(&other.cookie), state, CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_OTHER_BROWSER.to_string()),
            "another connect's cookie"
        );
        let (status, msg) = refused(redeem(store, cookie, state, "{not json").await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.starts_with(auth::REDEEM_UNREADABLE), "{msg}");

        flow.stub.reject_verification(true);
        let (status, msg) = refused(redeem(store, cookie, state, CHAIN).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("does not verify"), "{msg}");
        flow.stub.reject_verification(false);
        flow.stub.reject_registration(true);
        let (status, msg) = refused(redeem(store, cookie, state, CHAIN).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("rejected registration"), "{msg}");
        flow.stub.reject_registration(false);
        assert_eq!(flow.calls(method::PUT_SESSION, CallMode::Update), 0, "nothing stored");

        // A redeem running on this node holds the claim.
        let handle = store.shared.as_ref().unwrap();
        let sid_uuid = keys::parse_sid(state).unwrap();
        let held = match handle.claim(sid_uuid, flow.cluster.clock.now_s()) {
            Claim::Claimed(guard) => guard,
            _ => panic!("the claim is free"),
        };
        assert_eq!(
            refused(redeem(store, cookie, state, CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_IN_PROGRESS.to_string())
        );
        drop(held);

        // The canister cannot store the record: no code, 503, and the cookie
        // stays for the retry.
        flow.cluster.canister.set_down(true);
        let resp = redeem(store, cookie, state, CHAIN).await;
        assert_retry(&resp, "put_session down");
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(redeem_error(resp).await.1, REDEEM_NOT_SAVED);
        assert_eq!(unavailable_count(&registry, "redeem", "transport"), 1.0);
        flow.cluster.canister.set_down(false);

        let resp = redeem(store, cookie, state, CHAIN).await;
        assert_eq!(resp.status(), StatusCode::OK, "the claim was released every time");

        // A connect past its life is refused as expired.
        let late = start(store).await;
        flow.cluster.clock.advance(CONNECT_TTL + Duration::from_secs(CLOCK_SKEW + 1));
        assert_eq!(
            refused(redeem(store, Some(&late.cookie), &late.state, CHAIN).await).await,
            (StatusCode::BAD_REQUEST, auth::REDEEM_EXPIRED.to_string())
        );
    }

    /// A registration chain to the connect key `x_der` (DER) that `signer`
    /// signed itself, as anyone can: the X of a connect rides its II link,
    /// which `/oauth/authorize` hands to whoever asks. Well-formed and
    /// correctly signed, but no consent of Internet Identity's.
    fn self_signed_chain(x_der: &[u8], signer: [u8; 32]) -> String {
        use ic_agent::identity::{BasicIdentity, Delegation, Identity as _};
        let signer = BasicIdentity::from_raw_key(&signer);
        let expiration = u64::MAX;
        let delegation =
            Delegation { pubkey: x_der.to_vec(), expiration, targets: None, permissions: None };
        let signature = signer.sign_delegation(&delegation).unwrap().signature.unwrap();
        serde_json::json!({
            "publicKey": hex::encode(signer.public_key().unwrap()),
            "delegations": [{
                "delegation": { "pubkey": hex::encode(x_der), "expiration": format!("{expiration:x}") },
                "signature": hex::encode(signature),
            }],
        })
        .to_string()
    }

    // The consenter proof starts with Internet Identity's signature: a chain
    // rooted anywhere else proves no consent, however well it verifies. Such
    // a chain is refused before the redeem spends anything on the request (no
    // canister read, no II call), even though the caller holds a genuine
    // connect cookie and a chain that ends, correctly signed, at its X. The
    // converse does not hold: an II-rooted chain (an ordinary II login for any
    // dapp, say) passes this filter and is judged by II's `mcp_register_v2`,
    // which this test does not reach (design record §7, redeem step 4).
    #[tokio::test]
    async fn a_chain_internet_identity_did_not_sign_spends_nothing() {
        use base64::Engine as _;
        let cluster = TestCluster::with_spec(ClusterSpec {
            pacing: Pacing::Manual,
            ..ClusterSpec::default()
        });
        cluster.start().await;
        let node = cluster.node(0);
        let store = store_with(node.ids.clone(), node.shared.clone(), node.ns, Registrar::Ii);
        let started = start(&store).await;
        let x_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&started.registration_key)
            .unwrap();
        cluster.canister.reset_counters();

        let chain = self_signed_chain(&x_der, [0x42; 32]);
        let resp = redeem(&store, Some(&started.cookie), &started.state, &chain).await;
        let (status, msg) = redeem_error(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("not issued by Internet Identity"), "{msg}");
        assert_eq!(cluster.canister.total_calls(), 0, "no canister read before a genuine consent");
        // The claim was released: the connect may still be redeemed.
        let handle = store.shared.as_ref().unwrap();
        let sid_uuid = keys::parse_sid(&started.state).unwrap();
        assert!(matches!(handle.claim(sid_uuid, cluster.clock.now_s()), Claim::Claimed(_)));
    }

    // A session cache full of active sessions does not fail the redeem: the
    // record is stored, the code issued, and the session opens on first use.
    #[tokio::test]
    async fn a_full_session_cache_does_not_fail_the_redeem() {
        let cluster =
            TestCluster::with_spec(ClusterSpec { adopted_cap: 1, ..ClusterSpec::default() });
        cluster.start().await;
        let stub = Arc::new(StubRegistrar::new(Arc::new(cluster.clock.clone())));
        let node = cluster.node(0);
        let store = store_on(node, &stub);
        // The one slot, taken by a session in use right now.
        let busy = grant(node, Duration::from_secs(3_600)).await;
        let opened = node.shared.open_record(&busy.key, &busy.record.sealed).unwrap();
        let token = node.shared.seal_access_token(&node.ns, &opened, busy.token.consumed_at_s);
        assert_eq!(mcp(&store, &token.unwrap()).await.status(), StatusCode::OK);

        cluster.canister.reset_counters();
        let (started, redirect) = sign_in(&store).await;
        assert!(param(&redirect, "code").unwrap().starts_with("imcp2_ac1."));
        assert_eq!(cluster.canister.calls(method::PUT_SESSION, CallMode::Update), 1);
        assert!(node.ids.grant_expiration_ns(&started.state).await.is_none(), "not opened yet");
        assert!(node.ids.grant_expiration_ns(&busy.sid).await.is_some(), "nobody evicted");
    }

    // ---- token -------------------------------------------------------------

    // What the code says is checked before any canister call, with the
    // per-process flow's answers; a request without `client_id` is fine.
    #[tokio::test]
    async fn token_refusals_come_before_any_canister_call() {
        let flow = Flow::start(Pacing::Manual).await;
        let store = &flow.store;
        let (_, redirect) = sign_in(store).await;
        let code = param(&redirect, "code").unwrap();
        flow.cluster.canister.reset_counters();

        let refusal = |resp| async { oauth_error(resp).await };
        let bad = StatusCode::BAD_REQUEST;
        let forged = format!("imcp2_ac1.{}", "A".repeat(200));
        assert_eq!(
            refusal(exchange(store, &forged, "", Some(VERIFIER)).await).await,
            (bad, "invalid_grant".into(), "unknown or used code".into())
        );
        assert_eq!(
            refusal(exchange(store, &code, "client-other", Some(VERIFIER)).await).await,
            (bad, "invalid_client".into(), "client_id mismatch".into())
        );
        assert_eq!(
            refusal(exchange(store, &code, &client_id(), None).await).await,
            (bad, "invalid_grant".into(), "code_verifier required".into())
        );
        assert_eq!(
            refusal(exchange(store, &code, &client_id(), Some("another-verifier")).await).await,
            (bad, "invalid_grant".into(), "PKCE verification failed".into())
        );
        assert_eq!(flow.cluster.canister.total_calls(), 0);

        let resp = exchange(store, &code, "", Some(VERIFIER)).await;
        assert_eq!(resp.status(), StatusCode::OK, "client_id is optional");

        let (_, redirect) = sign_in(store).await;
        let late = param(&redirect, "code").unwrap();
        let ttl = Duration::from_secs(SHARED_CODE_TTL_S + CLOCK_SKEW + 1);
        flow.cluster.clock.advance(ttl);
        flow.cluster.canister.reset_counters();
        assert_eq!(
            refusal(exchange(store, &late, &client_id(), Some(VERIFIER)).await).await,
            (bad, "invalid_grant".into(), "code expired".into())
        );
        assert_eq!(flow.cluster.canister.total_calls(), 0);

        // The canister's own refusal: the session was deleted before its code
        // was exchanged (an operator's purge).
        let (_, redirect) = sign_in(store).await;
        let purged = param(&redirect, "code").unwrap();
        flow.cluster.canister.admin_purge_sessions(PurgeFilter::default()).unwrap();
        flow.cluster.canister.tick();
        assert_eq!(
            refusal(exchange(store, &purged, &client_id(), Some(VERIFIER)).await).await,
            (bad, "invalid_grant".into(), "session ended".into())
        );
    }

    // A canister that does not answer turns the exchange into 503 with
    // `Retry-After`, never `invalid_grant`: the code may well be good.
    #[tokio::test]
    async fn the_token_step_answers_503_while_the_canister_is_away() {
        let flow = Flow::start(Pacing::Auto).await;
        let registry = prometheus::Registry::new();
        flow.node().shared.register_metrics(&registry).unwrap();
        let (_, redirect) = sign_in(&flow.store).await;
        let code = param(&redirect, "code").unwrap();
        flow.cluster.canister.set_down(true);
        let resp = exchange(&flow.store, &code, &client_id(), Some(VERIFIER)).await;
        assert_retry(&resp, "token");
        let (_, error, _) = oauth_error(resp).await;
        assert_eq!(error, "temporarily_unavailable");
        assert_eq!(unavailable_count(&registry, "token", "transport"), 1.0);
    }

    // ---- /mcp --------------------------------------------------------------

    // The gate refuses (401, today's challenge) only what is definitively not
    // a valid token for a live session; what it cannot decide now is 503
    // without `WWW-Authenticate`.
    #[tokio::test]
    async fn the_mcp_gate_refuses_only_on_authority() {
        let flow = Flow::start(Pacing::Auto).await;
        let (store, node) = (&flow.store, flow.node());
        let registry = prometheus::Registry::new();
        node.shared.register_metrics(&registry).unwrap();
        let token_of = |granted: &crate::shared::test_support::Granted| {
            let opened = node.shared.open_record(&granted.key, &granted.record.sealed).unwrap();
            node.shared.seal_access_token(&node.ns, &opened, granted.token.consumed_at_s).unwrap()
        };
        let seal_token = |ns: &[u8; 16], payload: &TokenPayload| {
            node.shared
                .seal_text(Purpose::AccessToken, ns, &payload.encode(), Nonce::Synthetic)
                .unwrap()
        };

        // Granted elsewhere, not mirrored here: read through, opened, served.
        let granted = grant(node, Duration::from_secs(3_600)).await;
        let resp = mcp(store, &token_of(&granted)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(text(resp).await, granted.sid);

        assert_401(mcp(store, "imcp2_at1.AAAA").await, "garbage").await;
        let forged = TokenPayload { at_bind: [0; 16], ..granted.token.clone() };
        assert_401(mcp(store, &seal_token(&node.ns, &forged)).await, "a forged binding").await;
        assert_401(mcp(store, &seal_token(&[0xEE; 16], &granted.token)).await, "another namespace")
            .await;
        // Sealed under this node's keys, but naming a session the canister
        // says does not exist (after a replicated read): gone.
        let ghost = TokenPayload { sid_uuid: [9; 16], ..granted.token.clone() };
        assert_401(mcp(store, &seal_token(&node.ns, &ghost)).await, "no such session").await;

        // A newer format, and a session this node cannot read now.
        let resp = mcp(store, "imcp2_at2.AAAA").await;
        assert_retry(&resp, "newer format");
        assert_eq!(
            body_json(resp).await,
            serde_json::json!({ "error": "temporarily_unavailable" })
        );
        assert_eq!(unavailable_count(&registry, "mcp", "newer_format"), 1.0);
        let unmirrored = grant(node, Duration::from_secs(3_600)).await;
        flow.cluster.canister.set_down(true);
        assert_retry(&mcp(store, &token_of(&unmirrored)).await, "canister down");
        assert_eq!(unavailable_count(&registry, "mcp", "transport"), 1.0);
        // The session already served stays served.
        assert_eq!(mcp(store, &token_of(&granted)).await.status(), StatusCode::OK);
    }

    // A server that does not share its sessions answers a genuine shared
    // token with today's 401 and a genuine shared code with today's
    // `invalid_grant`, as it answers any value it does not hold.
    #[tokio::test]
    async fn a_store_that_does_not_share_answers_shared_values_as_today() {
        let flow = Flow::start(Pacing::Auto).await;
        let (_, redirect) = sign_in(&flow.store).await;
        let code = param(&redirect, "code").unwrap();
        let node = flow.node();
        let granted = grant(node, Duration::from_secs(3_600)).await;
        let opened = node.shared.open_record(&granted.key, &granted.record.sealed).unwrap();
        let token =
            node.shared.seal_access_token(&node.ns, &opened, granted.token.consumed_at_s).unwrap();
        // Both are genuine on the sharing store.
        assert_eq!(mcp(&flow.store, &token).await.status(), StatusCode::OK);

        let mut legacy = flow.store.clone();
        legacy.shared = None;
        flow.cluster.canister.reset_counters();
        assert_401(mcp(&legacy, &token).await, "a shared token").await;
        let (status, error, desc) =
            oauth_error(exchange(&legacy, &code, &client_id(), Some(VERIFIER)).await).await;
        assert_eq!(
            (status, error.as_str(), desc.as_str()),
            (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
        );
        assert_eq!(flow.cluster.canister.total_calls(), 0);
    }
}
