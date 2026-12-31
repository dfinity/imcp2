//! [`SharedSessions`]: the shared-session engine of one process.
//!
//! One per process, whatever number of MCP servers it runs: it owns the
//! canister client, the mirror of the canister's records (all namespaces), the
//! touch map, the token-exchange cache, the health of the canister link, and
//! the one sync loop (`sync.rs`) that keeps the mirror current. Each server
//! **attaches** to it ([`SharedSessions::attach`]) with its namespace, its
//! `Identities` (the cache of sessions opened on this node, from which a
//! deleted session must be removed) and its instance label (for the
//! per-instance canister gauges), and holds the [`Attachment`] until it shuts
//! down. The loop starts on the first [`SharedSessions::ensure_started`] and
//! stops when the last attachment is released, or when the engine is dropped.
//!
//! Besides the public surface (configuration, metrics, status, readiness, the
//! shutdown flush), this file holds the crate-internal capabilities the shared
//! branches of the OAuth flow build on: the keyring and the current key
//! checks, sealing and opening under them (with the openers that decode the
//! cookie, the code and the token, and the sealing of an access token), the
//! redeem shortcut, the retried `put_session`, one `consume_code`, the
//! exchange cache, mirroring and adopting an opened record, `resolve`
//! (`resolve.rs`), and noting activity. Nothing is sealed while the canister
//! refuses this node's identity, and nothing is served.
//!
//! Every expiry and cache age this engine judges by is read from its [`Clock`]
//! (the system clock in production, a shared mock clock in tests), and every
//! pause in flight, the sync loop's schedule and the health of the canister
//! link (`up`, the status's ages) from its monotonic [`Pacer`] (which a step
//! of the system clock cannot stretch; the tests' pacers read their mock
//! clock), so tests drive it without waiting.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use candid::Principal;
use imcp2_core::identities::{GrantedSession, Identities, SessionOrigin};
use imcp2_session_api::{
    touches_effective, ConsumeCodeArg, ConsumeCodeErrorCase, ConsumeCodeResult, Lookup,
    PutSessionArg, PutSessionErrorCase, SessionRecord, DEFAULT_IDLE_TIMEOUT, ID_LEN,
};
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use super::backend::{Backend, CallError, ReadMode, DEFAULT_CALL_TIMEOUT};
use super::clock::{Clock, SystemClock};
use super::codec::{CodePayload, CodecError, ConnectPayload, RecordPayload, TokenPayload};
use super::exchange::{ExchangeCache, Pacer, TokioPacer, CACHE_CAP, EXCHANGE_DEADLINE};
use super::keys::{at_bind, format_sid, record_key, KeyCheckList, SealingKeys};
use super::metrics::{kid_state_label, CallMode, SharedMetrics};
use super::mirror::{lock, Generation, Mirror, SingleFlight, UpsertRefused, VerifiedClaims};
use super::peer_tls::{PeerKeys, PeerTlsError};
use super::resolve::{QueryLookup, ReplicatedLookup, Resolution};
use super::seal::{self, Nonce, OpenError, Opened, Purpose, SealError};
use super::sync::{self as feed, Health, Heard, SyncState};
use super::touch::TouchMap;
use crate::Agent;

/// Default [`SharedSessionsConfig::poll_interval`].
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Default [`SharedSessionsConfig::replicated_debounce`].
const DEFAULT_REPLICATED_DEBOUNCE: Duration = Duration::from_secs(30);
/// Default [`SharedSessionsConfig::replicated_interval`].
const DEFAULT_REPLICATED_INTERVAL: Duration = Duration::from_secs(300);
/// Default [`SharedSessionsConfig::touch_flush_interval`]: the
/// `TOUCH_FLUSH_INTERVAL` the canister's eviction rule assumes.
const DEFAULT_TOUCH_FLUSH_INTERVAL: Duration =
    Duration::from_secs(imcp2_session_api::TOUCH_FLUSH_INTERVAL);
/// Default [`SharedSessionsConfig::status_interval`].
const DEFAULT_STATUS_INTERVAL: Duration = Duration::from_secs(900);
/// Default [`SharedSessionsConfig::mirror_cap`].
const DEFAULT_MIRROR_CAP: usize = 500_000;
/// Default [`SharedSessionsConfig::adopted_cap`].
const DEFAULT_ADOPTED_CAP: usize = 50_000;

/// The shortest poll interval honoured: a zero interval would spin the loop.
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How long a redeem's `put_session` is retried, with the same `op_id`,
/// before the redeem gives up: no code is issued without a durable record.
pub(crate) const PUT_RETRY_WINDOW: Duration = Duration::from_secs(15);
/// The pause before the first retry of a `put_session`, doubling after each
/// failure up to [`PUT_RETRY_MAX_PAUSE`].
const PUT_RETRY_FIRST_PAUSE: Duration = Duration::from_secs(1);
/// The longest pause between two `put_session` attempts.
const PUT_RETRY_MAX_PAUSE: Duration = Duration::from_secs(4);

/// How a process shares its sessions: the canister, the node's identity (in
/// the agent), the keyring, and the engine's timings and caps.
///
/// Build it with [`SharedSessionsConfig::new`], which sets every timing and
/// cap to its default, then adjust fields as needed. New fields may be added
/// in later releases (the struct is `#[non_exhaustive]`), always with a
/// default.
#[derive(Clone)]
#[non_exhaustive]
pub struct SharedSessionsConfig {
    /// The agent the canister is called with, signed with **this node's own
    /// identity**: the canister's allow-list and its per-caller statistics
    /// tell nodes apart by it, so a compromised node can be removed alone. Keep
    /// query signature verification on (ic-agent's default); fetch the root
    /// key only on a non-mainnet network.
    pub agent: Agent,
    /// The session canister.
    pub canister_id: Principal,
    /// The deployment keyring, the same on every node.
    pub keys: SealingKeys,
    /// How often the change feed is polled (a free query). 1 s by default;
    /// at least 10 ms.
    pub poll_interval: Duration,
    /// The least time between two replicated (paid) fetches of the change feed
    /// that a poll asked for. 30 s by default.
    pub replicated_debounce: Duration,
    /// How often the change feed is fetched replicated even when no poll asked
    /// for it. 300 s by default.
    pub replicated_interval: Duration,
    /// How often pending activity reports are sent, when the canister's idle
    /// timeout makes them matter at all (never at its 30-day default). 60 s by
    /// default.
    pub touch_flush_interval: Duration,
    /// How often the canister's status is read for the canister gauges (a
    /// replicated call). 900 s by default.
    pub status_interval: Duration,
    /// The bound on each canister call. 10 s by default.
    pub call_timeout: Duration,
    /// The most a token request waits for its code exchange with the canister,
    /// retries included. 8 s by default.
    pub token_call_deadline: Duration,
    /// The most session records the mirror holds (all namespaces; about
    /// 300 B each). 500 000 by default; past it the records expiring soonest
    /// are dropped, costing them a read-through on their next use.
    pub mirror_cap: usize,
    /// The most sessions each attached server keeps opened in its session
    /// cache. 50 000 by default. Applied by each server when it builds its
    /// session cache; at the cap, a session idle for 15 minutes makes room,
    /// and a cache full of active ones answers 503.
    pub adopted_cap: usize,
}

impl SharedSessionsConfig {
    /// A configuration with every timing and cap at its default.
    pub fn new(agent: Agent, canister_id: Principal, keys: SealingKeys) -> Self {
        Self {
            agent,
            canister_id,
            keys,
            poll_interval: DEFAULT_POLL_INTERVAL,
            replicated_debounce: DEFAULT_REPLICATED_DEBOUNCE,
            replicated_interval: DEFAULT_REPLICATED_INTERVAL,
            touch_flush_interval: DEFAULT_TOUCH_FLUSH_INTERVAL,
            status_interval: DEFAULT_STATUS_INTERVAL,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            token_call_deadline: EXCHANGE_DEADLINE,
            mirror_cap: DEFAULT_MIRROR_CAP,
            adopted_cap: DEFAULT_ADOPTED_CAP,
        }
    }
}

impl fmt::Debug for SharedSessionsConfig {
    /// Everything but the agent; the keyring shows only its public
    /// fingerprints.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSessionsConfig")
            .field("canister_id", &self.canister_id.to_text())
            .field("keys", &self.keys)
            .field("poll_interval", &self.poll_interval)
            .field("replicated_debounce", &self.replicated_debounce)
            .field("replicated_interval", &self.replicated_interval)
            .field("touch_flush_interval", &self.touch_flush_interval)
            .field("status_interval", &self.status_interval)
            .field("call_timeout", &self.call_timeout)
            .field("token_call_deadline", &self.token_call_deadline)
            .field("mirror_cap", &self.mirror_cap)
            .field("adopted_cap", &self.adopted_cap)
            .finish_non_exhaustive()
    }
}

/// The sessions of this process, shared with the other nodes of the
/// deployment through the session canister.
///
/// It keeps a mirror of the canister's (sealed) session records current with
/// one background loop, serves the MCP servers attached to it from that
/// mirror, and reports its link to the canister in its metrics,
/// [`Self::status`] and [`Self::ready`].
///
/// One per process, however many servers it runs; cheap to clone (clones
/// share everything).
#[derive(Clone)]
pub struct SharedSessions(Arc<Inner>);

impl fmt::Debug for SharedSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSessions")
            .field("canister_id", &self.0.canister_id.to_text())
            .field("backend", &self.0.backend)
            .finish_non_exhaustive()
    }
}

/// The timings of the loop, from the configuration.
#[derive(Debug, Clone, Copy)]
pub(super) struct Timing {
    pub(super) poll_interval: Duration,
    pub(super) replicated_debounce: Duration,
    pub(super) replicated_interval: Duration,
    pub(super) touch_flush_interval: Duration,
    pub(super) status_interval: Duration,
}

/// Everything the engine holds. The sync loop (`sync.rs`) and `resolve`
/// (`resolve.rs`) are implemented on it as well.
pub(super) struct Inner {
    pub(super) canister_id: Principal,
    pub(super) keys: SealingKeys,
    pub(super) timing: Timing,
    adopted_cap: usize,
    pub(super) backend: Backend,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) pacer: Arc<dyn Pacer>,
    pub(super) metrics: SharedMetrics,
    pub(super) mirror: Mirror,
    pub(super) touches: TouchMap,
    /// Set when a request needs its session's activity reported at once
    /// ([`TouchMap::note`]); the sync loop's next round then flushes, spaced
    /// by `PROMPT_FLUSH_SPACING`, and clears it.
    pub(super) prompt_flush: AtomicBool,
    pub(super) exchange: ExchangeCache,
    /// The canister's key checks as last fetched replicated; `None` until the
    /// first fetch. Shared by `Arc` so an open does not copy the list.
    key_checks: Mutex<Option<Arc<KeyCheckList>>>,
    /// The feed position and the loop's schedule.
    pub(super) sync: Mutex<SyncState>,
    /// What the canister last answered this node.
    pub(super) health: Mutex<Health>,
    /// Concurrent query read-throughs of one key share one flight.
    pub(super) query_flights: SingleFlight<[u8; 32], QueryLookup>,
    /// Concurrent replicated reads of one key share one flight.
    pub(super) replicated_flights: SingleFlight<[u8; 32], ReplicatedLookup>,
    /// Serializes the feed's readers (poll and replicated fetch), so their
    /// pages apply in order.
    pub(super) feed_lock: tokio::sync::Mutex<()>,
    /// Serializes touch flushes (the loop's and [`SharedSessions::flush`]).
    pub(super) flush_lock: tokio::sync::Mutex<()>,
    attachments: Mutex<Attachments>,
    /// Called at each new epoch the canister shows (a snapshot load), after
    /// the mirror has been told to rebuild ([`SharedSessions::on_new_epoch`]).
    pub(super) epoch_watchers: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    /// Whether this node shares its deploys through the canister
    /// ([`SharedSessions::deploy_share`]): what the status read checks the
    /// canister's interface for.
    pub(super) deploys_shared: AtomicBool,
    /// Cancelled when the engine is dropped; each loop runs under a child.
    root: CancellationToken,
    running: Mutex<Option<Running>>,
    /// Test seam: run once by `detach` between deciding that the loop must
    /// stop and stopping it, to stage a server attaching right then.
    #[cfg(test)]
    detach_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Test seam: run once by [`Inner::after_cache_await`].
    #[cfg(test)]
    pub(super) cache_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// The servers attached to the engine.
#[derive(Default)]
struct Attachments {
    next_id: u64,
    slots: Vec<Slot>,
}

struct Slot {
    id: u64,
    ns: [u8; 16],
    identities: Identities,
    label: String,
}

/// The loop, while it runs.
struct Running {
    token: CancellationToken,
    handle: JoinHandle<()>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.root.cancel();
    }
}

impl SharedSessions {
    /// The engine for `cfg`, talking to the canister through `cfg.agent`.
    /// Synchronous and infallible: no network call and no task until the
    /// first attached server starts its session reaper.
    pub fn new(cfg: SharedSessionsConfig) -> Self {
        let backend = Backend::canister(cfg.agent.clone(), cfg.canister_id, cfg.call_timeout);
        Self::build(cfg, backend, Arc::new(SystemClock), Arc::new(TokioPacer::new()))
    }

    /// The engine for `cfg` over another backend (an in-process canister), clock
    /// and pacer. The agent in `cfg` is not used.
    #[cfg(test)]
    pub(crate) fn with_backend(
        cfg: SharedSessionsConfig,
        backend: Backend,
        clock: Arc<dyn Clock>,
        pacer: Arc<dyn Pacer>,
    ) -> Self {
        Self::build(cfg, backend, clock, pacer)
    }

    fn build(
        cfg: SharedSessionsConfig,
        backend: Backend,
        clock: Arc<dyn Clock>,
        pacer: Arc<dyn Pacer>,
    ) -> Self {
        let metrics = SharedMetrics::new();
        metrics.set_key_info(&cfg.keys, None);
        let exchange = ExchangeCache::with_parts(clock.clone(), pacer.clone(), CACHE_CAP)
            .with_deadline(cfg.token_call_deadline);
        let timing = Timing {
            poll_interval: cfg.poll_interval.max(MIN_POLL_INTERVAL),
            replicated_debounce: cfg.replicated_debounce,
            replicated_interval: cfg.replicated_interval,
            touch_flush_interval: cfg.touch_flush_interval,
            status_interval: cfg.status_interval,
        };
        Self(Arc::new(Inner {
            canister_id: cfg.canister_id,
            keys: cfg.keys,
            timing,
            adopted_cap: cfg.adopted_cap,
            backend,
            clock,
            pacer,
            metrics,
            mirror: Mirror::new(cfg.mirror_cap),
            touches: TouchMap::new(),
            prompt_flush: AtomicBool::new(false),
            exchange,
            key_checks: Mutex::new(None),
            sync: Mutex::new(SyncState::default()),
            health: Mutex::new(Health::default()),
            query_flights: SingleFlight::new(),
            replicated_flights: SingleFlight::new(),
            feed_lock: tokio::sync::Mutex::new(()),
            flush_lock: tokio::sync::Mutex::new(()),
            attachments: Mutex::new(Attachments::default()),
            epoch_watchers: Mutex::new(Vec::new()),
            deploys_shared: AtomicBool::new(false),
            root: CancellationToken::new(),
            running: Mutex::new(None),
            #[cfg(test)]
            detach_hook: Mutex::new(None),
            #[cfg(test)]
            cache_hook: Mutex::new(None),
        }))
    }

    /// Call `watcher` each time the canister shows a new epoch: its state was
    /// rewound to a snapshot, and whatever this process stored there since
    /// is to be stored again.
    pub fn on_new_epoch(&self, watcher: impl Fn() + Send + Sync + 'static) {
        lock(&self.0.epoch_watchers).push(Arc::new(watcher));
    }

    /// Register the `imcp2_shared_*` collectors into `registry`. All or
    /// nothing; fails if they are registered there already. Recording works
    /// without it.
    pub fn register_metrics(&self, registry: &prometheus::Registry) -> prometheus::Result<()> {
        self.0.metrics.register(registry)?;
        self.0.refresh_gauges();
        Ok(())
    }

    /// Where this node stands with the canister, for `/version` and logs.
    /// Holds nothing secret.
    pub fn status(&self) -> SharedStatus {
        self.0.refresh_gauges();
        self.0.status()
    }

    /// Whether this node can serve shared sessions: its initial sync completed
    /// since start, a Verified sealing kid exists, and the canister does not
    /// refuse this node's identity (a refusal counts once the update path
    /// confirms what a query said, so one lying replica cannot drain a node).
    ///
    /// Node-local by design: once ready, a node stays ready through
    /// canister-wide outages and resyncs (it still serves every mirrored
    /// session), so a load balancer selecting MCP upstreams by it never drains
    /// every node at once. The exception is a resync onto a key list with no
    /// Verified kid for this node, as after a snapshot load older than a key
    /// rotation: then no node can seal until the key checks are published
    /// again (design record §6.9). Never feed it into a gateway's global
    /// health.
    pub fn ready(&self) -> bool {
        self.0.ready()
    }

    /// Send the pending activity reports now (at shutdown, after the drain).
    /// Failures are logged; nothing is retried.
    pub async fn flush(&self) {
        if let Err(err) = self.0.flush_touches().await {
            tracing::warn!(error = %err, "flushing the shared-session activity reports failed");
        }
    }

    /// Attach a server: its namespace, its session cache, and the label of its
    /// per-instance canister gauges. The engine removes a deleted session from
    /// `identities` once the canister confirms the deletion, and prunes its
    /// index of adopted sessions against it. Hold the returned [`Attachment`]
    /// for the server's life and release it at shutdown.
    pub(crate) fn attach(
        &self,
        ns: [u8; 16],
        identities: Identities,
        instance_label: &str,
    ) -> Attachment {
        let id = {
            let mut attachments = lock(&self.0.attachments);
            let id = attachments.next_id;
            attachments.next_id += 1;
            attachments.slots.push(Slot { id, ns, identities, label: instance_label.to_string() });
            id
        };
        Attachment(Arc::new(AttachState {
            inner: self.0.clone(),
            id,
            released: AtomicBool::new(false),
        }))
    }

    /// Start the sync loop, unless it runs already. Idempotent. Must be called
    /// within a tokio runtime; outside one it logs an error and starts
    /// nothing. A loop stopped by the release of every attachment is started
    /// afresh.
    pub(crate) fn ensure_started(&self) {
        let mut running = lock(&self.0.running);
        if running.as_ref().is_some_and(|r| !r.token.is_cancelled() && !r.handle.is_finished()) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!("the shared-session sync loop needs a tokio runtime; not started");
            return;
        };
        let token = self.0.root.child_token();
        let handle = runtime.spawn(feed::run(Arc::downgrade(&self.0), token.clone()));
        *running = Some(Running { token, handle });
    }

    /// Whether the sync loop is running.
    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        self.0.loop_running()
    }

    /// The clock every expiry and age check of shared mode reads.
    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.0.clock
    }

    /// The deployment keyring.
    #[cfg(test)]
    pub(crate) fn keys(&self) -> &SealingKeys {
        &self.0.keys
    }

    /// The keys of the deploy peer channel for node `own` of the fleet whose
    /// nodes are `names`: derived from the keyring, and judged against the key
    /// checks as this engine fetches them. None while the canister refuses
    /// this node's identity: it no longer learns retirements, so its view of
    /// the kids may be stale (a leaked kid retired since would still be
    /// accepted), and it takes no part in the fleet, as it seals nothing.
    pub(crate) fn peer_keys(&self, own: &str, names: &[String]) -> Result<PeerKeys, PeerTlsError> {
        let inner = self.0.clone();
        let list = move || if inner.identity_refused() { None } else { inner.key_list() };
        PeerKeys::new(&self.0.keys, own, names, Arc::new(list))
    }

    /// The canister's key checks as last fetched, `None` until the first
    /// fetch. A snapshot: the loop replaces the list when the canister's
    /// version moves.
    #[cfg(test)]
    pub(crate) fn key_checks(&self) -> Option<Arc<KeyCheckList>> {
        self.0.key_list()
    }

    /// The kid new values are sealed under: the first Verified kid in keyring
    /// order. `None` while the key checks were never fetched, no kid is
    /// Verified, or the canister refuses this node's identity, and then
    /// nothing may be sealed (authorize redirects with
    /// `temporarily_unavailable`, redeem and token answer 503).
    #[cfg(test)]
    pub(crate) fn sealing_kid(&self) -> Option<u8> {
        self.sealable_kid().ok()
    }

    /// The kid to seal under now, or why nothing may be sealed. The shared
    /// redeem asks before it spends an II call and a `put_session` on a
    /// sign-in whose code it could then not seal.
    pub(crate) fn sealable_kid(&self) -> Result<u8, SealFailure> {
        // A refused node no longer learns retirements: its view of the kids
        // may be stale, and nothing it seals could be redeemed through it.
        if self.0.identity_refused() {
            return Err(SealFailure::IdentityRefused);
        }
        self.0.sealing_kid().ok_or(SealFailure::NoSealingKid)
    }

    /// Seal `plaintext` for `purpose`, bound to `ctx`, under the sealing kid.
    pub(crate) fn seal(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        plaintext: &[u8],
        nonce: Nonce,
    ) -> Result<Vec<u8>, SealFailure> {
        let kid = self.sealable_kid()?;
        seal::seal(&self.0.keys, kid, purpose, ctx, plaintext, nonce).map_err(SealFailure::Seal)
    }

    /// [`Self::seal`], in the text form of `purpose` (`imcp2_cx1.…`,
    /// `imcp2_ac1.…`, `imcp2_at1.…`).
    pub(crate) fn seal_text(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        plaintext: &[u8],
        nonce: Nonce,
    ) -> Result<String, SealFailure> {
        let kid = self.sealable_kid()?;
        seal::seal_text(&self.0.keys, kid, purpose, ctx, plaintext, nonce)
            .map_err(SealFailure::Seal)
    }

    /// The access token of the session `opened` (a record payload this node
    /// opened from the record `consume_code` returned), for the server of
    /// namespace `ns`: the session's uuid, the grant expiry **sealed in the
    /// record** (never the local II reply's), the canister's `consumed_at`
    /// (`consumed_at_s`), and `at_bind(S)`, sealed under `ns` with the
    /// synthetic nonce, so a retried exchange yields the identical token on
    /// any node.
    pub(crate) fn seal_access_token(
        &self,
        ns: &[u8; 16],
        opened: &RecordPayload,
        consumed_at_s: u64,
    ) -> Result<String, SealFailure> {
        let token = TokenPayload {
            sid_uuid: opened.sid_uuid,
            grant_exp_ns: opened.grant_exp_ns,
            consumed_at_s,
            at_bind: at_bind(&opened.s_seed),
        };
        self.seal_text(Purpose::AccessToken, ns, &token.encode(), Nonce::Synthetic)
    }

    /// Open and decode the access token `text` of the server of namespace
    /// `ns` (`imcp2_at1.…`), for `resolve`. `Invalid` (401) for a value that is
    /// not one of this namespace's tokens; `Unavailable` (503) for one this
    /// node cannot read now (kid drift, a newer format or payload).
    pub(crate) fn open_token(&self, ns: &[u8; 16], text: &str) -> Result<TokenPayload, OpenError> {
        self.open_payload(Purpose::AccessToken, ns, text, TokenPayload::decode)
    }

    /// Open and decode the authorization code `text` of namespace `ns`
    /// (`imcp2_ac1.…`), as [`Self::open_token`] does for tokens. The caller
    /// checks its age, client and PKCE.
    pub(crate) fn open_code(&self, ns: &[u8; 16], text: &str) -> Result<CodePayload, OpenError> {
        self.open_payload(Purpose::Code, ns, text, CodePayload::decode)
    }

    /// Open and decode the connect cookie `text` (`imcp2_cx1.…`) of the
    /// connect `sid_uuid` (from the `state` II hands back) of namespace `ns`,
    /// as [`Self::open_token`] does for tokens. The caller checks its age.
    pub(crate) fn open_connect(
        &self,
        ns: &[u8; 16],
        sid_uuid: &[u8; 16],
        text: &str,
    ) -> Result<ConnectPayload, OpenError> {
        self.open_payload(
            Purpose::Connect,
            &connect_ctx(ns, sid_uuid),
            text,
            ConnectPayload::decode,
        )
    }

    /// Open the text form of a `purpose` value bound to `ctx` and decode its
    /// payload with `decode`. A payload that does not decode is `Invalid`
    /// (`malformed_payload`), or `Unavailable` (`newer_payload`) when written
    /// for a newer reader: never a refusal for what a newer release may mint.
    /// Every failure is counted in `sealed_rejected`.
    fn open_payload<T>(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        text: &str,
        decode: fn(&[u8]) -> Result<T, CodecError>,
    ) -> Result<T, OpenError> {
        let opened = self.open_text(purpose, ctx, text)?;
        decode(&opened.plaintext).map_err(|err| {
            let err = match err {
                CodecError::Malformed => OpenError::Invalid("malformed_payload"),
                CodecError::Newer => OpenError::Unavailable("newer_payload"),
            };
            self.0.metrics.sealed_rejected(purpose, err);
            err
        })
    }

    /// Open a `purpose` envelope bound to `ctx` under the current key checks
    /// (the opening table of `seal::open`), counting a failure in
    /// `sealed_rejected`.
    #[cfg(test)]
    pub(crate) fn open(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        envelope: &[u8],
    ) -> Result<Opened, OpenError> {
        self.0.open(purpose, ctx, envelope)
    }

    /// Open the text form of a `purpose` value bound to `ctx` under the
    /// current key checks (the opening table of `seal::open_text`), counting a
    /// failure in `sealed_rejected`.
    pub(crate) fn open_text(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        text: &str,
    ) -> Result<Opened, OpenError> {
        let list = self.0.key_list();
        seal::open_text(&self.0.keys, list.as_deref(), purpose, ctx, text)
            .inspect_err(|err| self.0.metrics.sealed_rejected(purpose, *err))
    }

    /// Open the record envelope `sealed` stored under `key` and decode it,
    /// checking that the session it names is the one `key` belongs to.
    /// Failures are counted in `sealed_rejected` (kind `record`): a payload
    /// that does not decode is `Invalid` (`malformed_payload`), or
    /// `Unavailable` (`newer_payload`) when written for a newer reader; a
    /// payload naming another session is `Invalid` (`sid_mismatch`).
    pub(crate) fn open_record(
        &self,
        key: &[u8; 32],
        sealed: &[u8],
    ) -> Result<RecordPayload, OpenError> {
        self.0.open_record(key, sealed)
    }

    /// Redeem's shortcut: the record under `key`, from the mirror, or else
    /// from one query `get_sessions`, if either shows it live (consumed or
    /// not). `None` when neither does, a final tombstone covers the key, the
    /// query fails, or its answer cannot be placed: from an older epoch than
    /// the mirror's (a replica still serving the state before a snapshot
    /// load, whose record may be gone), or from any epoch before this node
    /// learned the current one. Nothing is checked beyond the key: see
    /// [`Self::find_own_record`].
    ///
    /// `None` is never a refusal: the redeem then registers with II and puts,
    /// both idempotent for the connect, and the put returns the canister's
    /// record either way.
    pub(crate) async fn find_record(&self, key: &[u8; 32]) -> Option<LiveRecord> {
        if let Some(entry) = self.0.mirror.get(key) {
            return Some(LiveRecord {
                key: *key,
                op_id: entry.op_id,
                seq: entry.seq,
                created_at: entry.created_at,
                grant_expires_at: entry.grant_expires_at,
                consumed_at: entry.consumed_at,
                sealed: entry.sealed,
            });
        }
        if self.0.mirror.is_final_tombstone(key) || lock(&self.0.sync).epoch.is_none() {
            return None;
        }
        match self.0.get_one(key, ReadMode::Query).await {
            Ok((Lookup::Live(record), epoch)) => {
                let known = lock(&self.0.sync).epoch;
                if known.is_none_or(|known| epoch < known) {
                    return None;
                }
                LiveRecord::from_record(key, record)
            }
            _ => None,
        }
    }

    /// Redeem's shortcut, checked: the record under `key` if it was put under
    /// `op_id` (the connect's `put_op_for`, so a replayed redeem recognises
    /// its own put), with its opened payload, whose session is the key's.
    /// [`OwnRecord::Other`] for a record put under another `op_id` (another
    /// delegation's redeem of the connect stored it), which the redeem
    /// refuses before asking II. The `op_id` is not sealed, and the mirror or
    /// one replica's query ([`Self::find_record`]) is only a hint (D4), so a
    /// record it shows, once its envelope opens under `key`, is decided by a
    /// replicated read, within the key's replicated-read budget:
    /// [`OwnRecord::NoBudget`] when that is spent.
    /// [`OwnRecord::Missing`] for anything else, including a record that does
    /// not open here now: the redeem then takes the full path (II, then the
    /// put, whose answer is the canister's) rather than deciding on a hint.
    pub(crate) async fn find_own_record(&self, key: &[u8; 32], op_id: &[u8; ID_LEN]) -> OwnRecord {
        // A hint whose envelope does not open under `key` spends nothing: a
        // replica cannot forge one, only invent an `op_id`.
        match self.find_record(key).await {
            Some(hint) if self.open_record(key, &hint.sealed).is_ok() => {}
            _ => return OwnRecord::Missing,
        }
        if !self.0.mirror.replicated_allowed(key, self.0.clock.now_s()) {
            return OwnRecord::NoBudget;
        }
        let record = match self.0.get_one(key, ReadMode::Replicated).await {
            Ok((Lookup::Live(found), _)) => match LiveRecord::from_record(key, found) {
                Some(found) if found.op_id != *op_id => return OwnRecord::Other,
                Some(found) => found,
                None => return OwnRecord::Missing,
            },
            _ => return OwnRecord::Missing,
        };
        match self.open_record(key, &record.sealed) {
            Ok(opened) => OwnRecord::Own(record, opened),
            Err(_) => OwnRecord::Missing,
        }
    }

    /// `put_session`, retried with the same `op_id` (the put is idempotent)
    /// for up to [`PUT_RETRY_WINDOW`] while the canister gives no definite
    /// answer, the pauses paced by the [`Pacer`]. Returns the canister's
    /// record (the stored one, if an earlier attempt of this `op_id` already
    /// stored it): adopt from it, never from the local II reply.
    pub(crate) async fn put_session(
        &self,
        arg: PutSessionArg,
    ) -> Result<SessionRecord, PutFailure> {
        self.0.put_session_retrying(arg).await
    }

    /// One `consume_code` call. The exchange cache ([`Self::exchange`]) does
    /// the retrying: pass it an attempt that calls this.
    pub(crate) async fn consume_code(
        &self,
        arg: ConsumeCodeArg,
    ) -> Result<ConsumeCodeResult, CallError> {
        let result = self.0.backend.consume_code(&self.0.metrics, arg).await;
        self.0.heard(
            CallMode::Update,
            Heard::of(&result, |err| err.is(ConsumeCodeErrorCase::Unauthorized)),
        );
        result
    }

    /// This node's token-exchange cache, bounded by the configured
    /// `token_call_deadline`.
    pub(crate) fn exchange(&self) -> &ExchangeCache {
        &self.0.exchange
    }

    /// The mirror's generation, to take **before** the `consume_code` call
    /// whose record is then passed to [`Self::mirror_consumed`]. See
    /// [`Generation`].
    pub(crate) fn mirror_generation(&self) -> Generation {
        self.0.mirror.generation()
    }

    /// Mirror `record`, which `consume_code` just returned, given its opened
    /// payload (from [`Self::open_record`] on `record.sealed`), with the
    /// payload's claims cached, so this node resolves the session's tokens from
    /// the mirror at once instead of waiting for the feed. `since` is
    /// [`Self::mirror_generation`] from before the call.
    ///
    /// [`UpsertRefused::Resynced`] when an epoch resync ran during the call
    /// (the consume may predate a snapshot load), or the sync loop's reset at
    /// its first page: nothing is mirrored, which only costs the token's first
    /// use on this node a read-through, so the token may be issued all the
    /// same. [`UpsertRefused::Deleted`] means the session ended meanwhile.
    ///
    /// A record mirrored before this node's first replicated page carries no
    /// epoch to be judged by: that first page drops it again (with everything
    /// else mirrored before it), so a session a snapshot load lost meanwhile
    /// is not served from it (`Inner::replicated_fetch`).
    pub(crate) fn mirror_consumed(
        &self,
        since: Generation,
        record: &SessionRecord,
        opened: &RecordPayload,
    ) -> Result<(), UpsertRefused> {
        let key =
            <[u8; 32]>::try_from(record.key.as_slice()).map_err(|_| UpsertRefused::Malformed)?;
        self.0.mirror.upsert_since(since, record, &ns_of(&key), &opened.sid_uuid)?;
        self.0.mirror.set_verified(&key, claims_of(opened));
        Ok(())
    }

    /// Open the session `opened` (a record payload this node opened) into
    /// `identities`, the session cache of the server of namespace `ns`, and
    /// record it in the mirror's adopted index so a later deletion reaches it.
    /// Returns the session id.
    ///
    /// [`AdoptFailure::AtCapacity`] when the cache is full of active sessions
    /// (answer 503); [`AdoptFailure::Gone`] when a final tombstone for the
    /// session arrived while it was being adopted, in which case it has been
    /// removed again (answer as for a deleted session). Never
    /// [`AdoptFailure::Resynced`]: the redeem and token steps adopt from the
    /// canister's own answer to their update, which stands even if a resync
    /// runs meanwhile (a session that load lost is found gone on its next use).
    pub(crate) async fn adopt(
        &self,
        identities: &Identities,
        ns: &[u8; 16],
        opened: &RecordPayload,
        origin: SessionOrigin,
    ) -> Result<String, AdoptFailure> {
        self.0.adopt_payload(identities, ns, opened, origin, None).await
    }

    /// Whether the token `token` of namespace `ns` names a session this node
    /// may serve, adopting it into `identities` if needed. See `resolve.rs`.
    pub(crate) async fn resolve(
        &self,
        ns: &[u8; 16],
        token: &TokenPayload,
        identities: &Identities,
    ) -> Resolution {
        self.0.resolve(ns, token, identities).await
    }

    /// Note an authenticated request of the session `token` names, so its
    /// activity is reported to the canister when that can matter (only when
    /// the idle timeout is lowered well below the 30-day default). A session
    /// coming back after a long idle period is reported on the sync loop's
    /// next round instead of at its next periodic flush, so that a put at a
    /// capacity cap is unlikely to evict it in between (see
    /// [`imcp2_session_api::should_report_session_activity_promptly`]).
    pub(crate) fn note_activity(&self, ns: &[u8; 16], token: &TokenPayload) {
        let key = record_key(ns, &token.sid_uuid);
        let grant_expires_at = token.grant_exp_ns / 1_000_000_000;
        let idle = self.0.idle_timeout_secs();
        let prompt = self.0.touches.note(
            &key,
            self.0.clock.now_s(),
            grant_expires_at,
            token.consumed_at_s,
            idle,
        );
        if prompt {
            self.0.prompt_flush.store(true, Ordering::Release);
        }
    }

    /// The shared-mode metrics, for the flow's own counters (such as
    /// `unavailable(endpoint, reason)`).
    pub(crate) fn metrics(&self) -> &SharedMetrics {
        &self.0.metrics
    }

    /// The cap each attached server sets on its session cache
    /// (`Identities::with_session_cap`).
    pub(crate) fn adopted_cap(&self) -> usize {
        self.0.adopted_cap
    }

    /// The engine itself: for the loop's tests, and for what else of this
    /// module calls the canister (`deploy_records.rs`).
    pub(super) fn inner(&self) -> &Arc<Inner> {
        &self.0
    }

    /// Wait (real time, at most `within`) for the sync loop to stop; whether
    /// it did.
    #[cfg(test)]
    pub(crate) async fn stopped_within(&self, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while self.is_running() {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }
}

/// A server's hold on the engine, from [`SharedSessions::attach`]. Cheap to
/// clone; released once, by [`Attachment::release`] on any clone or when the
/// last clone is dropped. The release of the last attachment stops the sync
/// loop.
#[derive(Clone)]
pub(crate) struct Attachment(Arc<AttachState>);

struct AttachState {
    inner: Arc<Inner>,
    id: u64,
    released: AtomicBool,
}

impl Attachment {
    /// Detach the server (idempotent across clones). Once no server is
    /// attached, the sync loop stops.
    pub(crate) fn release(&self) {
        self.0.release();
    }

    /// Whether this attachment was released.
    pub(crate) fn is_released(&self) -> bool {
        self.0.released.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("id", &self.0.id)
            .field("released", &self.is_released())
            .finish()
    }
}

impl AttachState {
    fn release(&self) {
        if !self.released.swap(true, Ordering::SeqCst) {
            self.inner.detach(self.id);
        }
    }
}

impl Drop for AttachState {
    fn drop(&mut self) {
        self.release();
    }
}

/// Why [`SharedSessions::seal`] sealed nothing. Answered 503.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealFailure {
    /// No kid is Verified (or the key checks were never fetched).
    NoSealingKid,
    /// The canister refuses this node's identity.
    IdentityRefused,
    /// The envelope could not be built.
    Seal(SealError),
}

impl SealFailure {
    /// A metric label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NoSealingKid => "no_sealing_kid",
            Self::IdentityRefused => "identity_refused",
            Self::Seal(_) => "seal_failed",
        }
    }
}

/// What [`SharedSessions::find_own_record`] found under a key.
pub(crate) enum OwnRecord {
    /// No record seen, or one that does not open here now.
    Missing,
    /// A record put under another `op_id`.
    Other,
    /// A record is shown, but the key's replicated-read budget is spent.
    NoBudget,
    /// The record put under this `op_id`, opened.
    Own(LiveRecord, RecordPayload),
}

/// Why [`SharedSessions::put_session`] stored nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PutFailure {
    /// A record with this key exists under another `op_id`.
    AlreadyExists,
    /// The key is tombstoned.
    Deleted,
    /// The grant has already expired.
    GrantExpired,
    /// The store (or the namespace) is full of sessions it may not evict.
    CapacityExceeded,
    /// A running admin purge would remove the session. Not retried: a purge
    /// can take minutes; the sign-in can succeed once it is done.
    PurgeInProgress,
    /// The canister refused this node's identity.
    Unauthorized,
    /// The argument breaks a documented bound (a bug on this side); the
    /// canister's description.
    InvalidArgument(String),
    /// No definite answer within [`PUT_RETRY_WINDOW`]; the reason of the last
    /// attempt, as a metric label.
    Unavailable(&'static str),
}

impl PutFailure {
    /// A metric label.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::AlreadyExists => "already_exists",
            Self::Deleted => "deleted",
            Self::GrantExpired => "grant_expired",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::PurgeInProgress => "purge_in_progress",
            Self::Unauthorized => "unauthorized",
            Self::InvalidArgument(_) => "invalid_argument",
            Self::Unavailable(reason) => reason,
        }
    }
}

/// Why [`SharedSessions::adopt`] left the session out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdoptFailure {
    /// The session cache is full of active sessions.
    AtCapacity,
    /// The session was deleted meanwhile (and was removed again).
    Gone,
    /// The record was read before an epoch resync that ran while it was
    /// being adopted (and the session was removed again): it may be one the
    /// snapshot load lost. Only `resolve`'s read-throughs ask for this check.
    Resynced,
}

/// A live record as the redeem shortcut ([`SharedSessions::find_record`])
/// found it, in the mirror or by query.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LiveRecord {
    pub(crate) key: [u8; 32],
    pub(crate) op_id: [u8; ID_LEN],
    /// The feed position; 0 while unconsumed.
    pub(crate) seq: u64,
    /// When the canister stored it (seconds, canister clock); the redeem
    /// stamps its authorization code with this.
    pub(crate) created_at: u64,
    pub(crate) grant_expires_at: u64,
    pub(crate) consumed_at: Option<u64>,
    /// The sealed record (`Purpose::Record`, context = the key).
    pub(crate) sealed: Vec<u8>,
}

impl LiveRecord {
    /// `record`, if it is the record of `key` with a well-formed `op_id`.
    fn from_record(key: &[u8; 32], record: SessionRecord) -> Option<Self> {
        if record.key.as_slice() != key.as_slice() {
            return None;
        }
        Some(Self {
            key: *key,
            op_id: record.op_id.as_slice().try_into().ok()?,
            seq: record.seq,
            created_at: record.created_at,
            grant_expires_at: record.grant_expires_at,
            consumed_at: record.consumed_at,
            sealed: record.sealed,
        })
    }
}

impl fmt::Debug for LiveRecord {
    /// The envelope is S under the deployment key: its length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveRecord")
            .field("key", &hex::encode(self.key))
            .field("op_id", &hex::encode(self.op_id))
            .field("seq", &self.seq)
            .field("grant_expires_at", &self.grant_expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("sealed", &format_args!("<{} bytes>", self.sealed.len()))
            .finish()
    }
}

/// Where this node stands with the session canister, for `/version` and
/// operators. Nothing in it is secret.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct SharedStatus {
    /// The session canister.
    pub canister_id: String,
    /// This node's identity: the principal the canister must authorize.
    pub node_principal: String,
    /// The canister answers this node: an update succeeded within 360 s (or
    /// `replicated_interval` + 60 s, if longer), a query within 30 s (or two
    /// `poll_interval`s, if longer), and a sealing kid exists.
    pub up: bool,
    /// [`SharedSessions::ready`].
    pub ready: bool,
    /// The mirror is complete for the current epoch (false from start, and
    /// from a resync, until the full replicated fetch completes).
    pub synced: bool,
    /// The canister refuses this node's identity (its queries are answered
    /// `Unauthorized` and its updates rejected): add [`Self::node_principal`]
    /// to the canister's allow-list. Meanwhile the node serves and seals
    /// nothing.
    pub identity_refused: bool,
    /// The canister's epoch, as last read replicated.
    pub epoch: Option<u64>,
    /// The change-feed position applied from replicated reads.
    pub cursor: u64,
    /// The change-feed position polls have reached (a hint).
    pub hint: u64,
    /// The canister's latest feed position, as last read replicated.
    pub head: u64,
    /// The version of the key checks this node holds.
    pub key_checks_version: Option<u64>,
    /// The kid new values are sealed under.
    pub sealing_kid: Option<u8>,
    /// Every kid of this node's keyring, in sealing-preference order.
    pub kids: Vec<KidStatus>,
    /// The canister's idle timeout, as last read replicated.
    pub idle_timeout_secs: Option<u64>,
    /// The canister's idle floor, as last read replicated.
    pub idle_floor_at: Option<u64>,
    /// Whether activity reports are sent under that idle timeout.
    pub touches_effective: bool,
    /// This node's clock minus the canister's, at the last replicated read.
    pub clock_skew_s: Option<f64>,
    /// Records in the mirror (all namespaces).
    pub mirrored_records: usize,
    /// Deletions this node holds as final.
    pub final_tombstones: usize,
    /// Sessions opened into the attached servers' caches.
    pub adopted_sessions: usize,
    /// Times the mirror was rebuilt for a new epoch since start.
    pub resyncs: u64,
    /// Seconds since the canister last answered an update-path call. This
    /// and the other `_ago` ages are measured on a monotonic clock, so a
    /// step of the system clock does not change them.
    pub last_update_ok_s_ago: Option<u64>,
    /// Seconds since the canister last answered a query.
    pub last_query_ok_s_ago: Option<u64>,
    /// Seconds since the last replicated fetch of the feed completed.
    pub last_replicated_fetch_s_ago: Option<u64>,
    /// The instance labels of the attached servers.
    pub instances: Vec<String>,
    /// Whether the sync loop runs.
    pub loop_running: bool,
}

/// One kid of this node's keyring in [`SharedStatus`].
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct KidStatus {
    pub kid: u8,
    /// The key's public fingerprint (the first 8 bytes of its key check).
    pub fingerprint: String,
    /// `verified`, `mismatch`, `unpublished`, `retired` or `unknown`.
    pub state: &'static str,
    /// Whether new values are sealed under it.
    pub sealing: bool,
}

/// The context a connect cookie is sealed under: `ns ‖ sid_uuid`, so a cookie
/// opens only for the connect (and the instance) it was issued for.
pub(crate) fn connect_ctx(ns: &[u8; 16], sid_uuid: &[u8; 16]) -> [u8; 32] {
    let mut ctx = [0u8; 32];
    ctx[..16].copy_from_slice(ns);
    ctx[16..].copy_from_slice(sid_uuid);
    ctx
}

/// The namespace of a record key: its first 16 bytes.
pub(super) fn ns_of(key: &[u8; 32]) -> [u8; 16] {
    let mut ns = [0u8; 16];
    ns.copy_from_slice(&key[..16]);
    ns
}

/// The claims a record payload establishes, as the mirror caches them.
pub(super) fn claims_of(payload: &RecordPayload) -> VerifiedClaims {
    VerifiedClaims {
        at_bind: at_bind(&payload.s_seed),
        grant_exp_ns: payload.grant_exp_ns,
        read_only: payload.read_only,
    }
}

impl Inner {
    /// The key checks as last fetched.
    pub(super) fn key_list(&self) -> Option<Arc<KeyCheckList>> {
        lock(&self.key_checks).clone()
    }

    /// Replace the key checks, publishing the kid states.
    pub(super) fn set_key_list(&self, list: KeyCheckList) {
        let before = self.sealing_kid();
        let list = Arc::new(list);
        *lock(&self.key_checks) = Some(list.clone());
        self.metrics.set_key_info(&self.keys, Some(&list));
        let after = self.keys.sealing_kid(Some(&list));
        if before != after {
            match after {
                Some(kid) => {
                    tracing::info!(kid, version = list.version, "shared sessions seal under kid")
                }
                None => tracing::warn!(
                    version = list.version,
                    "no kid of this node's keyring is verified by the session canister: \
                     nothing can be sealed (check the key checks against `imcp2 shared-key-check`)"
                ),
            }
        }
    }

    /// The sealing kid under the current key checks.
    pub(super) fn sealing_kid(&self) -> Option<u8> {
        self.keys.sealing_kid(self.key_list().as_deref())
    }

    /// The canister's idle timeout, as last read replicated (the 30-day
    /// default until then, under which nothing is reported).
    pub(super) fn idle_timeout_secs(&self) -> u64 {
        lock(&self.sync).params.map_or(DEFAULT_IDLE_TIMEOUT, |p| p.idle_timeout_secs)
    }

    /// Open a `purpose` envelope bound to `ctx` under the current key checks
    /// (the opening table of `seal::open`), counting a failure in
    /// `sealed_rejected`.
    pub(super) fn open(
        &self,
        purpose: Purpose,
        ctx: &[u8],
        envelope: &[u8],
    ) -> Result<Opened, OpenError> {
        let list = self.key_list();
        seal::open(&self.keys, list.as_deref(), purpose, ctx, envelope)
            .inspect_err(|err| self.metrics.sealed_rejected(purpose, *err))
    }

    /// See [`SharedSessions::open_record`].
    pub(super) fn open_record(
        &self,
        key: &[u8; 32],
        sealed: &[u8],
    ) -> Result<RecordPayload, OpenError> {
        let opened = self.open(Purpose::Record, key, sealed)?;
        let refuse = |err: OpenError| {
            self.metrics.sealed_rejected(Purpose::Record, err);
            err
        };
        let payload = RecordPayload::decode(&opened.plaintext).map_err(|err| {
            refuse(match err {
                CodecError::Malformed => OpenError::Invalid("malformed_payload"),
                CodecError::Newer => OpenError::Unavailable("newer_payload"),
            })
        })?;
        if record_key(&ns_of(key), &payload.sid_uuid) != *key {
            return Err(refuse(OpenError::Invalid("sid_mismatch")));
        }
        Ok(payload)
    }

    /// See [`SharedSessions::adopt`]. `since`, for a record a read-through
    /// read, is the mirror's generation when it was read: if a resync ran
    /// while the session was being adopted, it is removed again
    /// ([`AdoptFailure::Resynced`]).
    pub(super) async fn adopt_payload(
        &self,
        identities: &Identities,
        ns: &[u8; 16],
        payload: &RecordPayload,
        origin: SessionOrigin,
        since: Option<Generation>,
    ) -> Result<String, AdoptFailure> {
        let key = record_key(ns, &payload.sid_uuid);
        let sid = format_sid(&payload.sid_uuid);
        let mut granted = GrantedSession {
            key_seed: *payload.s_seed,
            grant_expiration_ns: payload.grant_exp_ns,
            read_only: payload.read_only,
        };
        let adopted = identities.adopt_session(&sid, &granted, origin).await;
        // The cache holds its own copy; this one goes.
        granted.key_seed.zeroize();
        if adopted.is_err() {
            return Err(AdoptFailure::AtCapacity);
        }
        self.after_cache_await();
        if let Err(refused) = self.mirror.note_adopted(since, &key, ns, sid.clone()) {
            identities.remove_session(&sid).await;
            return Err(match refused {
                UpsertRefused::Resynced => AdoptFailure::Resynced,
                _ => AdoptFailure::Gone,
            });
        }
        Ok(sid)
    }

    /// Test seam: runs once, right after a step that awaited a server's
    /// session cache and before its outcome is recorded (adoption, the
    /// mirrored fast path), to stage what the sync loop may do meanwhile.
    pub(super) fn after_cache_await(&self) {
        #[cfg(test)]
        {
            let hook = lock(&self.cache_hook).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// `put_session`, retried. See [`SharedSessions::put_session`].
    async fn put_session_retrying(&self, arg: PutSessionArg) -> Result<SessionRecord, PutFailure> {
        use PutSessionErrorCase as Case;

        let deadline = self.pacer.elapsed().saturating_add(PUT_RETRY_WINDOW);
        let mut pause = PUT_RETRY_FIRST_PAUSE;
        loop {
            let remaining = deadline.saturating_sub(self.pacer.elapsed());
            // The backend bounds each call by its own timeout; this bounds the
            // last one by what is left of the window.
            let result = tokio::time::timeout(
                remaining,
                self.backend.put_session(&self.metrics, arg.clone()),
            )
            .await
            .unwrap_or(Err(CallError::Timeout));
            self.heard(
                CallMode::Update,
                Heard::of(&result, |err| err.is(PutSessionErrorCase::Unauthorized)),
            );
            let reason = match result {
                Ok(Ok(record)) => return Ok(record),
                Ok(Err(err)) => match err.err_case {
                    Some(Case::AlreadyExists) => return Err(PutFailure::AlreadyExists),
                    Some(Case::Deleted) => return Err(PutFailure::Deleted),
                    Some(Case::GrantExpired) => return Err(PutFailure::GrantExpired),
                    Some(Case::CapacityExceeded) => return Err(PutFailure::CapacityExceeded),
                    Some(Case::PurgeInProgress) => return Err(PutFailure::PurgeInProgress),
                    Some(Case::Unauthorized) => return Err(PutFailure::Unauthorized),
                    Some(Case::InvalidArgument) => {
                        return Err(PutFailure::InvalidArgument(err.err_str))
                    }
                    // A case a newer canister added, which this release does
                    // not know: no definite answer.
                    None => {
                        tracing::warn!(
                            code = err.err_code,
                            error = %err.err_str,
                            "put_session: unexpected canister error"
                        );
                        "canister_error"
                    }
                },
                Err(err) => {
                    tracing::debug!(error = %err, "put_session failed; retrying the same op_id");
                    err.label()
                }
            };
            let next = self.pacer.elapsed().saturating_add(pause);
            if next >= deadline {
                return Err(PutFailure::Unavailable(reason));
            }
            self.pacer.sleep_until(next).await;
            pause = pause.saturating_mul(2).min(PUT_RETRY_MAX_PAUSE);
        }
    }

    /// The Identities of the attached servers of namespace `ns`.
    pub(super) fn identities_for(&self, ns: &[u8; 16]) -> Vec<Identities> {
        lock(&self.attachments)
            .slots
            .iter()
            .filter(|slot| slot.ns == *ns)
            .map(|slot| slot.identities.clone())
            .collect()
    }

    /// `(namespace, instance label)` of every attached server.
    pub(super) fn instances(&self) -> Vec<([u8; 16], String)> {
        lock(&self.attachments).slots.iter().map(|slot| (slot.ns, slot.label.clone())).collect()
    }

    /// Detach the server `id`; stop the loop once none is left.
    ///
    /// The loop is stopped while the attachments are still locked, so that
    /// "none is left" still holds when it stops: a server attaching meanwhile
    /// waits, then finds the loop stopped and starts it again with its
    /// [`SharedSessions::ensure_started`]. Deciding first and stopping after
    /// the lock is released would let a server attach and find the loop still
    /// running in between, and then stop that server's loop under it for good.
    /// (Lock order: attachments, then running; nothing takes them the other
    /// way round.)
    fn detach(&self, id: u64) {
        let mut attachments = lock(&self.attachments);
        attachments.slots.retain(|slot| slot.id != id);
        if attachments.slots.is_empty() {
            #[cfg(test)]
            {
                let hook = lock(&self.detach_hook).take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            if let Some(running) = lock(&self.running).as_ref() {
                running.token.cancel();
            }
        }
    }

    /// Whether the loop runs.
    pub(super) fn loop_running(&self) -> bool {
        lock(&self.running)
            .as_ref()
            .is_some_and(|r| !r.token.is_cancelled() && !r.handle.is_finished())
    }

    /// The status. See [`SharedSessions::status`].
    fn status(&self) -> SharedStatus {
        // The ages and `up` read the pacer, as the stamps they judge do: a
        // wall-clock step must not freeze an age at 0 (sync.rs, "Two time
        // sources").
        let now_ns = self.pacer_ns();
        let list = self.key_list();
        let sealing = self.keys.sealing_kid(list.as_deref());
        let kids = self
            .keys
            .kids()
            .map(|kid| KidStatus {
                kid,
                fingerprint: self.keys.fingerprint(kid).unwrap_or_default(),
                state: kid_state_label(self.keys.kid_state(kid, list.as_deref())),
                sealing: sealing == Some(kid),
            })
            .collect();
        let ago = |at: Option<u64>| at.map(|at| now_ns.saturating_sub(at) / 1_000_000_000);
        let (last_update, last_query, refused) = {
            let health = lock(&self.health);
            (health.last_update_ok_ns, health.last_query_ok_ns, health.refused())
        };
        let counts = self.mirror.counts();
        let (up, ready) = (self.up(now_ns), self.ready());
        let instances = self.instances().into_iter().map(|(_, label)| label).collect();
        let loop_running = self.loop_running();
        // Taken last, and alone: `ready` and the others lock it too.
        let sync = lock(&self.sync);
        SharedStatus {
            canister_id: self.canister_id.to_text(),
            node_principal: self.backend.caller().to_text(),
            up,
            ready,
            synced: sync.synced,
            identity_refused: refused,
            epoch: sync.epoch,
            cursor: sync.cursor,
            hint: sync.hint,
            head: sync.head,
            key_checks_version: list.as_ref().map(|l| l.version),
            sealing_kid: sealing,
            kids,
            idle_timeout_secs: sync.params.map(|p| p.idle_timeout_secs),
            idle_floor_at: sync.params.map(|p| p.idle_floor_at),
            touches_effective: touches_effective(
                sync.params.map_or(DEFAULT_IDLE_TIMEOUT, |p| p.idle_timeout_secs),
            ),
            clock_skew_s: sync.clock_skew_ns.map(|ns| ns as f64 / 1e9),
            mirrored_records: counts.records,
            final_tombstones: counts.tombstones,
            adopted_sessions: counts.adopted,
            resyncs: sync.resyncs,
            last_update_ok_s_ago: ago(last_update),
            last_query_ok_s_ago: ago(last_query),
            last_replicated_fetch_s_ago: ago(sync.replicated.last_success_ns),
            instances,
            loop_running,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use imcp2_session_api::{Match, PurgeFilter};
    use prometheus::Registry;
    use zeroize::Zeroizing;

    use super::super::backend::{method, CallError};
    use super::super::codec::RecordPayload;
    use super::super::keys::{code_lock, code_proof, put_op, record_key, s_seed};
    use super::super::memory_canister::QueryReply;
    use super::super::metrics::CallMode;
    use super::super::seal::{Nonce, OpenError, Purpose};
    use super::super::test_support::{
        gather, grant, metric_value, put, test_agent, test_identities, ClusterSpec, TestCluster,
    };
    use super::super::test_vectors;
    use super::*;

    #[test]
    fn the_configuration_starts_at_the_documented_defaults() {
        let cfg = SharedSessionsConfig::new(
            test_agent(),
            Principal::from_slice(&[9; 10]),
            test_vectors::keys(),
        );
        assert_eq!(cfg.poll_interval, Duration::from_secs(1));
        assert_eq!(cfg.replicated_debounce, Duration::from_secs(30));
        assert_eq!(cfg.replicated_interval, Duration::from_secs(300));
        assert_eq!(cfg.touch_flush_interval, Duration::from_secs(60));
        assert_eq!(cfg.status_interval, Duration::from_secs(900));
        assert_eq!(cfg.call_timeout, Duration::from_secs(10));
        assert_eq!(cfg.token_call_deadline, Duration::from_secs(8));
        assert_eq!((cfg.mirror_cap, cfg.adopted_cap), (500_000, 50_000));
        // The Debug form names the keyring by its fingerprints only.
        let debug = format!("{cfg:?}");
        assert!(debug.contains("canister_id") && !debug.contains(test_vectors::K1_STD_B64));
    }

    // `new` makes no call and spawns nothing: it works without a runtime, and
    // the configured deadlines reach the exchange cache and the backend.
    #[test]
    fn building_the_engine_is_synchronous_and_wires_the_configuration() {
        let mut cfg = SharedSessionsConfig::new(
            test_agent(),
            Principal::from_slice(&[9; 10]),
            test_vectors::keys(),
        );
        cfg.token_call_deadline = Duration::from_secs(5);
        cfg.call_timeout = Duration::from_secs(3);
        cfg.poll_interval = Duration::ZERO;
        cfg.adopted_cap = 7;
        let shared = SharedSessions::new(cfg);
        assert_eq!(shared.exchange().deadline(), Duration::from_secs(5));
        assert_eq!(shared.0.backend.call_timeout(), Duration::from_secs(3));
        assert_eq!(shared.0.timing.poll_interval, MIN_POLL_INTERVAL);
        assert_eq!(shared.adopted_cap(), 7);
        assert!(!shared.is_running() && !shared.ready());
        // Outside a runtime the loop cannot start, and says so instead of
        // panicking.
        shared.ensure_started();
        assert!(!shared.is_running());
        let status = shared.status();
        assert_eq!(status.sealing_kid, None);
        assert!(status.kids.iter().all(|k| k.state == "unknown" && !k.sealing));
    }

    // Nothing is sealed before the key checks are known; afterwards values
    // round-trip under the sealing kid, and a value that does not open is
    // counted.
    #[tokio::test]
    async fn sealing_waits_for_a_verified_kid_and_opening_counts_rejections() {
        let cluster = TestCluster::new(1);
        let node = cluster.node(0);
        assert_eq!(
            node.shared.seal(Purpose::Code, b"ctx", b"hello", Nonce::Random),
            Err(SealFailure::NoSealingKid)
        );
        assert_eq!(SealFailure::NoSealingKid.label(), "no_sealing_kid");
        cluster.start().await;
        assert_eq!(node.shared.sealing_kid(), Some(1));
        assert_eq!(node.shared.key_checks().map(|l| l.checks.len()), Some(2));

        let text = node.shared.seal_text(Purpose::Code, b"ctx", b"hello", Nonce::Random).unwrap();
        let opened = node.shared.open_text(Purpose::Code, b"ctx", &text).unwrap();
        assert_eq!((opened.kid, opened.plaintext.as_slice()), (1, &b"hello"[..]));
        let raw = node.shared.seal(Purpose::Record, b"ctx", b"x", Nonce::Synthetic).unwrap();
        assert!(node.shared.open(Purpose::Record, b"ctx", &raw).is_ok());

        let registry = Registry::new();
        node.shared.register_metrics(&registry).unwrap();
        assert!(node.shared.register_metrics(&registry).is_err(), "registered twice");
        assert_eq!(
            node.shared.open(Purpose::Record, b"other", &raw).unwrap_err(),
            OpenError::Invalid("bad_seal")
        );
        let rejected = metric_value(
            &gather(&registry),
            "imcp2_shared_sealed_rejected_total{kind=\"record\",reason=\"bad_seal\"}",
        );
        assert_eq!(rejected, Some(1.0));
    }

    // A record payload that names another session than its key is refused.
    #[tokio::test]
    async fn opening_a_record_checks_the_session_it_names() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let node = cluster.node(0);
        let payload = RecordPayload {
            sid_uuid: [3; 16],
            s_seed: Zeroizing::new([4; 32]),
            grant_exp_ns: 1,
            read_only: None,
            created_ns: 0,
        };
        let key = record_key(&node.ns, &[3; 16]);
        let sealed =
            node.shared.seal(Purpose::Record, &key, &payload.encode(), Nonce::Random).unwrap();
        assert_eq!(node.shared.open_record(&key, &sealed).unwrap().sid_uuid, [3; 16]);
        // The same payload sealed under another key's context.
        let other = record_key(&node.ns, &[5; 16]);
        let moved =
            node.shared.seal(Purpose::Record, &other, &payload.encode(), Nonce::Random).unwrap();
        assert_eq!(
            node.shared.open_record(&other, &moved).unwrap_err(),
            OpenError::Invalid("sid_mismatch")
        );
        let garbage = node.shared.seal(Purpose::Record, &key, &[1, 9], Nonce::Random).unwrap();
        assert_eq!(
            node.shared.open_record(&key, &garbage).unwrap_err(),
            OpenError::Unavailable("newer_payload")
        );
    }

    // The flow's openers decode what they open, refuse what is not this
    // namespace's (or this connect's), and answer a payload written for a
    // newer reader as unavailable, never as a refusal; every failure counts.
    // The access token comes out identical for the same consumed record.
    #[tokio::test]
    async fn the_flow_helpers_seal_open_and_decode() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let node = cluster.node(0);
        let registry = Registry::new();
        node.shared.register_metrics(&registry).unwrap();
        let granted = grant(node, Duration::from_secs(3_600)).await;
        let opened = node.shared.open_record(&granted.key, &granted.record.sealed).unwrap();
        let consumed_at = granted.record.consumed_at.unwrap();

        let token = node.shared.seal_access_token(&node.ns, &opened, consumed_at).unwrap();
        assert!(token.starts_with("imcp2_at1."));
        assert_eq!(
            node.shared.seal_access_token(&node.ns, &opened, consumed_at).unwrap(),
            token,
            "a retried exchange gets the identical token"
        );
        assert_eq!(node.shared.open_token(&node.ns, &token).unwrap(), granted.token);
        let elsewhere = [0xEE; 16];
        assert_eq!(
            node.shared.open_token(&elsewhere, &token).unwrap_err(),
            OpenError::Invalid("bad_seal")
        );

        let code = test_vectors::code();
        let sealed =
            node.shared.seal_text(Purpose::Code, &node.ns, &code.encode(), Nonce::Random).unwrap();
        assert_eq!(node.shared.open_code(&node.ns, &sealed).unwrap(), code);
        assert_eq!(
            node.shared.open_token(&node.ns, &sealed).unwrap_err(),
            OpenError::Invalid("wrong_family")
        );

        let connect = test_vectors::connect();
        let sid = [0x51; 16];
        let ctx = connect_ctx(&node.ns, &sid);
        let encoded = connect.encode().unwrap();
        let cookie =
            node.shared.seal_text(Purpose::Connect, &ctx, &encoded, Nonce::Random).unwrap();
        assert_eq!(node.shared.open_connect(&node.ns, &sid, &cookie).unwrap(), connect);
        assert_eq!(
            node.shared.open_connect(&node.ns, &[0x52; 16], &cookie).unwrap_err(),
            OpenError::Invalid("bad_seal"),
            "another connect's cookie"
        );

        // Payloads: one too short to be a token, one demanding a newer reader.
        let short = node
            .shared
            .seal_text(Purpose::AccessToken, &node.ns, &[1, 1, 7], Nonce::Random)
            .unwrap();
        assert_eq!(
            node.shared.open_token(&node.ns, &short).unwrap_err(),
            OpenError::Invalid("malformed_payload")
        );
        let newer =
            node.shared.seal_text(Purpose::AccessToken, &node.ns, &[9, 9], Nonce::Random).unwrap();
        assert_eq!(
            node.shared.open_token(&node.ns, &newer).unwrap_err(),
            OpenError::Unavailable("newer_payload")
        );
        let text = gather(&registry);
        for reason in ["bad_seal", "wrong_family", "malformed_payload", "newer_payload"] {
            let series = format!(
                "imcp2_shared_sealed_rejected_total{{kind=\"access_token\",reason=\"{reason}\"}}"
            );
            assert!(metric_value(&text, &series).is_some(), "{series}\n{text}");
        }
    }

    // The checked shortcut answers only for the connect's own put, with the
    // record opened, as a replicated read shows it (one per key per budget
    // interval): what the mirror or one replica says of the `op_id`, which is
    // not sealed, decides nothing.
    #[tokio::test]
    async fn the_checked_redeem_shortcut_wants_its_own_put() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let pending = put(a, Duration::from_secs(3_600)).await;
        let op_id = put_op(&pending.connect_secret);
        let next_interval = || {
            cluster
                .clock
                .advance(Duration::from_secs(super::super::mirror::REPLICATED_READ_INTERVAL_S + 1))
        };
        let OwnRecord::Own(found, opened) = b.shared.find_own_record(&pending.key, &op_id).await
        else {
            panic!("the connect's own put is found");
        };
        assert_eq!((found.consumed_at, opened.sid_uuid), (None, pending.sid_uuid));
        assert_eq!(opened.grant_exp_ns, pending.token.grant_exp_ns);
        // The key's budget is spent: no second paid read within the interval.
        let paid = cluster.canister.paid_calls();
        assert!(matches!(
            b.shared.find_own_record(&pending.key, &op_id).await,
            OwnRecord::NoBudget
        ));
        assert_eq!(cluster.canister.paid_calls(), paid);
        next_interval();
        assert!(matches!(b.shared.find_own_record(&pending.key, &[0; 16]).await, OwnRecord::Other));

        // A replica rewriting the record's op_id is not believed, whichever
        // way it lies: to another op_id, or to the asker's.
        let liar = b.principal;
        let lie = |op: [u8; 16]| {
            cluster.canister.set_query_hook(move |caller, reply| {
                if let (true, QueryReply::GetSessions { reply: Ok(found), .. }) =
                    (*caller == liar, reply)
                {
                    for item in &mut found.items {
                        if let Lookup::Live(record) = item {
                            record.op_id = op.to_vec();
                        }
                    }
                }
            });
        };
        lie([9; 16]);
        next_interval();
        assert!(matches!(b.shared.find_own_record(&pending.key, &op_id).await, OwnRecord::Own(..)));
        lie([0; 16]);
        next_interval();
        assert!(matches!(b.shared.find_own_record(&pending.key, &[0; 16]).await, OwnRecord::Other));
        cluster.canister.clear_query_hook();

        // A replica serving an envelope that does not open under the key
        // (here, another session's) is no shortcut, and costs no paid read.
        let other = put(a, Duration::from_secs(3_600)).await;
        let (liar, swapped) = (b.principal, other.record.sealed.clone());
        cluster.canister.set_query_hook(move |caller, reply| {
            if let (true, QueryReply::GetSessions { reply: Ok(found), .. }) =
                (*caller == liar, reply)
            {
                for item in &mut found.items {
                    if let Lookup::Live(record) = item {
                        record.sealed = swapped.clone();
                    }
                }
            }
        });
        next_interval();
        let paid = cluster.canister.paid_calls();
        assert!(matches!(b.shared.find_own_record(&pending.key, &op_id).await, OwnRecord::Missing));
        assert_eq!(cluster.canister.paid_calls(), paid);
    }

    // Before a node has learned the canister's epoch (its first replicated
    // page), the shortcut asks no replica: one still serving the state from
    // before a snapshot load could not be told apart.
    #[tokio::test]
    async fn the_redeem_shortcut_asks_no_replica_before_the_epoch_is_known() {
        let cluster = TestCluster::new(2);
        cluster.start_node(0).await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let pending = put(a, Duration::from_secs(3_600)).await;
        b.shared.inner().fetch_key_checks().await.unwrap();
        cluster.canister.reset_counters();
        assert!(b.shared.find_record(&pending.key).await.is_none());
        assert_eq!(cluster.canister.total_calls(), 0);
        b.shared.inner().replicated_fetch().await.unwrap();
        assert!(b.shared.find_record(&pending.key).await.is_some());
    }

    // A put is retried with the same op_id until a definite answer, paced by
    // the pacer, and gives up after the window; definite refusals are not
    // retried.
    #[tokio::test]
    async fn put_session_retries_with_the_same_op_id() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let node = cluster.node(0);
        let now_s = cluster.clock.now_s();
        let secret = [7u8; 32];
        let s = s_seed(&secret);
        let key = record_key(&node.ns, &[8; 16]);
        let payload = RecordPayload {
            sid_uuid: [8; 16],
            s_seed: s.clone(),
            grant_exp_ns: (now_s + 3_600) * 1_000_000_000,
            read_only: Some(false),
            created_ns: cluster.clock.now_ns(),
        };
        let arg = PutSessionArg {
            key: key.to_vec(),
            op_id: put_op(&secret).to_vec(),
            grant_expires_at: now_s + 3_600,
            sealed: node
                .shared
                .seal(Purpose::Record, &key, &payload.encode(), Nonce::Random)
                .unwrap(),
            code_lock: code_lock(&code_proof(&s)).to_vec(),
        };

        // Two lost attempts (one executed, its answer lost), then the answer.
        cluster.canister.fail_next(method::PUT_SESSION, None, 1, CallError::Timeout);
        cluster.canister.drop_next_response(method::PUT_SESSION, 1);
        let start = cluster.clock.now_ns();
        let record = node.shared.put_session(arg.clone()).await.unwrap();
        assert_eq!(record.key, key.to_vec());
        assert_eq!(cluster.canister.calls(method::PUT_SESSION, CallMode::Update), 3);
        // Paused 1 s, then 2 s, on the pacer.
        assert_eq!(cluster.clock.now_ns() - start, 3_000_000_000);

        // The same op_id again is the same record; another is refused at once.
        assert_eq!(node.shared.put_session(arg.clone()).await.unwrap(), record);
        let other = PutSessionArg { op_id: vec![1; 16], ..arg.clone() };
        assert_eq!(node.shared.put_session(other).await, Err(PutFailure::AlreadyExists));
        let expired = PutSessionArg {
            key: record_key(&node.ns, &[9; 16]).to_vec(),
            grant_expires_at: now_s,
            ..arg.clone()
        };
        assert_eq!(node.shared.put_session(expired).await, Err(PutFailure::GrantExpired));

        // A running purge that would remove the session: refused at once, not
        // retried, since a purge can take minutes.
        cluster.canister.reset_counters();
        let ns = Match::Is(node.ns.to_vec());
        cluster
            .canister
            .admin_purge_sessions(PurgeFilter { namespace: ns, ..Default::default() })
            .expect("a purge");
        let purged = PutSessionArg { key: record_key(&node.ns, &[11; 16]).to_vec(), ..arg.clone() };
        assert_eq!(node.shared.put_session(purged).await, Err(PutFailure::PurgeInProgress));
        assert_eq!(cluster.canister.calls(method::PUT_SESSION, CallMode::Update), 1);
        cluster.canister.tick();
        assert!(cluster.canister.status().purge_job.is_some_and(|job| job.done));

        // Down for good: attempts at 0, 1, 3, 7 and 11 s, then the window is
        // spent.
        cluster.canister.reset_counters();
        cluster.canister.set_down(true);
        let start = cluster.clock.now_ns();
        let fresh = PutSessionArg { key: record_key(&node.ns, &[10; 16]).to_vec(), ..arg };
        assert_eq!(node.shared.put_session(fresh).await, Err(PutFailure::Unavailable("transport")));
        assert_eq!(cluster.canister.calls(method::PUT_SESSION, CallMode::Update), 5);
        assert!(cluster.clock.now_ns() - start < PUT_RETRY_WINDOW.as_nanos() as u64);
    }

    // The redeem shortcut finds a record in the mirror or by query, and
    // nothing under a final tombstone or when the query fails.
    #[tokio::test]
    async fn the_redeem_shortcut_reads_the_mirror_then_a_query() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let granted = grant(a, Duration::from_secs(3_600)).await;
        // Not mirrored on B yet: found by query.
        let found = b.shared.find_record(&granted.key).await.unwrap();
        assert_eq!(found.op_id.to_vec(), granted.record.op_id);
        assert_eq!(found.consumed_at, granted.record.consumed_at);
        assert!(format!("{found:?}").contains("bytes>"));
        // Mirrored on B: found with no call.
        b.shared.inner().poll_once().await.unwrap();
        cluster.canister.reset_counters();
        assert_eq!(b.shared.find_record(&granted.key).await.unwrap().sealed, granted.record.sealed);
        assert_eq!(cluster.canister.total_calls(), 0);
        // Deleted for good: nothing, and no call.
        let now_s = cluster.clock.now_s();
        let record = &granted.record;
        b.shared.inner().mirror.apply_final_tombstone(
            &granted.key,
            record.seq,
            record.grant_expires_at,
            now_s,
        );
        assert!(b.shared.find_record(&granted.key).await.is_none());
        assert_eq!(cluster.canister.total_calls(), 0);
        // Unknown key, failed query: nothing.
        assert!(b.shared.find_record(&[0; 32]).await.is_none());
        cluster.canister.set_down(true);
        assert!(b.shared.find_record(&record_key(&b.ns, &[1; 16])).await.is_none());
    }

    // Attachments: released once across clones (or by dropping the last
    // clone); the status lists the attached instances.
    #[tokio::test]
    async fn attachments_are_released_once() {
        let cluster = TestCluster::new(1);
        let node = cluster.node(0);
        let extra = node.shared.attach([9; 16], test_identities(10), "beta");
        assert_eq!(node.shared.status().instances, vec!["node-0".to_string(), "beta".into()]);
        let clone = extra.clone();
        clone.release();
        assert!(extra.is_released());
        extra.release();
        assert_eq!(node.shared.status().instances, vec!["node-0".to_string()]);
        // Dropping the last clone of an attachment releases it.
        let dropped = node.shared.attach([9; 16], test_identities(10), "gamma");
        drop(dropped);
        assert_eq!(node.shared.status().instances, vec!["node-0".to_string()]);
        assert!(format!("{:?}", node.attachment).contains("released: false"));
    }

    // A server that attaches while the last other one detaches is never left
    // without a loop. The seam runs the newcomer's attach and start between
    // the detach's decision to stop the loop and the stop: the newcomer must
    // wait for the detach to finish (it still holds the attachments) and then
    // start the loop afresh, rather than find the old loop still running and
    // lose it a moment later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_attach_racing_the_last_detach_keeps_its_loop() {
        let spec = ClusterSpec {
            configure: |cfg| cfg.poll_interval = Duration::from_secs(3_600),
            ..ClusterSpec::default()
        };
        let cluster = TestCluster::with_spec(spec);
        let node = cluster.node(0);
        node.shared.ensure_started();
        assert!(node.shared.is_running());

        let newcomer = Arc::new(Mutex::new(None));
        let slot = newcomer.clone();
        let (shared, ids, ns) = (node.shared.clone(), node.ids.clone(), node.ns);
        let runtime = tokio::runtime::Handle::current();
        *lock(&node.shared.0.detach_hook) = Some(Box::new(move || {
            let attaching = std::thread::spawn(move || {
                let _runtime = runtime.enter();
                let attachment = shared.attach(ns, ids, "newcomer");
                shared.ensure_started();
                attachment
            });
            // Long enough for it to finish, unless something holds it back.
            let deadline = std::time::Instant::now() + Duration::from_millis(200);
            while !attaching.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            *lock(&slot) = Some(attaching);
        }));
        node.attachment.release();
        let attaching = lock(&newcomer).take().expect("the seam ran");
        let attachment = attaching.join().expect("the newcomer attached");
        assert!(!attachment.is_released());
        assert!(node.shared.is_running(), "a server is attached: its loop must run");
        attachment.release();
        assert!(node.shared.stopped_within(Duration::from_secs(10)).await);
    }

    // The status says what an operator needs, and nothing secret.
    #[tokio::test]
    async fn the_status_reports_the_feed_the_kids_and_the_health() {
        let cluster = TestCluster::new(1);
        let node = cluster.node(0);
        let before = node.shared.status();
        assert!(!before.up && !before.ready && !before.synced && before.epoch.is_none());
        assert_eq!(before.node_principal, node.principal.to_text());
        cluster.start().await;
        let granted = grant(node, Duration::from_secs(3_600)).await;
        node.shared.inner().poll_once().await.unwrap();
        node.shared.inner().replicated_fetch().await.unwrap();

        let status = node.shared.status();
        assert!(status.up && status.ready && status.synced && !status.identity_refused);
        assert_eq!(status.epoch, Some(0));
        assert_eq!(status.cursor, granted.record.seq);
        assert_eq!((status.head, status.hint), (granted.record.seq, granted.record.seq));
        assert_eq!(status.sealing_kid, Some(1));
        assert_eq!(status.kids.len(), 2);
        assert_eq!(
            (status.kids[0].state, status.kids[0].sealing, status.kids[1].sealing),
            ("verified", true, false)
        );
        assert_eq!(status.kids[0].fingerprint, node.shared.keys().fingerprint(1).unwrap());
        assert_eq!(status.idle_timeout_secs, Some(DEFAULT_IDLE_TIMEOUT));
        assert!(!status.touches_effective);
        assert_eq!(status.mirrored_records, 1);
        assert_eq!(status.last_update_ok_s_ago, Some(0));
        assert_eq!(status.clock_skew_s, Some(0.0));
        assert!(!status.loop_running);

        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"sealing_kid\":1") && json.contains("\"state\":\"verified\""));
        for secret in [test_vectors::K1_STD_B64, test_vectors::K2_URL_B64] {
            assert!(!json.contains(secret));
        }
        assert!(!json.contains(&hex::encode(granted.s_seed.as_slice())));
    }

    // `flush` sends what is pending, here nothing at the default idle timeout.
    #[tokio::test]
    async fn flush_sends_nothing_at_the_default_idle_timeout() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let node = cluster.node(0);
        let granted = grant(node, Duration::from_secs(3_600)).await;
        node.shared.note_activity(&node.ns, &granted.token);
        cluster.clock.advance(Duration::from_secs(3_000));
        cluster.canister.reset_counters();
        node.shared.flush().await;
        assert_eq!(cluster.canister.calls(method::TOUCH_SESSIONS, CallMode::Update), 0);
    }
}
