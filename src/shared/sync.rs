//! The sync loop: the one task per process that keeps the mirror current, and
//! the steps it is made of.
//!
//! **Startup.** `get_key_checks` as a replicated read, retried at 1, 2, 4 …
//! 30 s until it answers (until then there is no sealing kid, so `up` is 0 and
//! nothing is sealed); then a full replicated fetch of the change feed from 0;
//! then polling. Nothing is persisted: a restarted node starts from scratch,
//! so S never touches its disk.
//!
//! **Poll** ([`Inner::poll_once`], every `poll_interval`, a free query):
//! `list_changes(after = max(cursor, hint))`. A query is one replica's word
//! (design record D4), so it may only **add** to the mirror: a consumed `Live` record
//! that opens under the keyring, has not expired and is not under a final
//! tombstone is mirrored; a `Deleted` entry removes nothing. The poll advances
//! the `hint` and asks for a replicated fetch when anything moved: a change,
//! `head > cursor` or `head < hint`, or new feed parameters (epoch, key-check
//! version, idle timeout or floor). A page of another epoch than the mirror's
//! adds nothing and moves no hint: it only asks for the replicated fetch. So
//! does a poll the canister refused (`Unauthorized`): only the update path may
//! confirm that this node's identity is refused ([`Health::refused`]).
//!
//! **Replicated fetch** ([`Inner::replicated_fetch`], when a poll asked for one
//! but at most once per `replicated_debounce`, and every `replicated_interval`
//! regardless): pages from the `cursor` as update calls, whose answers went
//! through consensus. Only these move the cursor, make a deletion **final**
//! (the session is then removed from the server that adopted it), and notice
//! a new epoch: a snapshot load, after which the mirror is rebuilt from 0
//! (sessions adopted meanwhile stay, and `resolve` re-validates each on use).
//! They also carry the idle timeout, its floor, the canister's clock (for the
//! skew gauge) and the key-check version: when it moved (or a resync just ran),
//! the key checks are read again before the page is applied, so a record under
//! a kid retired meanwhile is not mirrored. A resync moves the mirror's
//! generation on, so that answers requests read before it (`resolve`'s
//! read-throughs, the token exchange) cannot land in the rebuilt mirror.
//!
//! **The first page.** Until it, the node does not know the canister's epoch,
//! so nothing guards what a read-through or a token exchange writes into the
//! mirror meanwhile: it may describe the state before a snapshot load that
//! the first page already follows, and no later page would remove it. So when
//! the mirror holds anything then, the first page starts it over as a resync
//! does ([`Inner::replicated_fetch`]).
//!
//! **Errors** back off from 1 s, doubling to 60 s (30 s for the startup key
//! checks), each step on its own, and keep all state: the mirror keeps
//! serving what it holds through an outage.
//!
//! Around these: the touch flush (only while the idle timeout makes touches
//! matter, so never at the 30-day default), the status read for the canister
//! gauges, and housekeeping each minute (prunes, the adopted index against the
//! servers' caches, the token-exchange cache, gauges).
//!
//! **Two time sources.** The schedule (when each step is due, every backoff)
//! and the health stamps that `up` and the status ages read are times of the
//! engine's monotonic [`Pacer`], which a wall-clock step cannot stretch: on
//! the wall [`Clock`], a clock stepped back by an hour (NTP, an operator
//! fixing it) would have put every stamp an hour in the future, and every
//! period counted from one would have lasted the hour (no replicated fetch,
//! so no deletion applied, and `up` held at 1 through an outage). The wall
//! clock judges what is compared with wall-clock values from elsewhere:
//! expiries, the feed's timestamps, the skew gauge (design record §6.3,
//! "Time").
//!
//! **Testing.** The loop ([`run`]) only schedules: it calls [`Inner::round`]
//! every `poll_interval`, and `round` decides from the engine's [`Pacer`]
//! which steps are due. Each step is an `async fn` of its own, so tests drive
//! the engine step by step on a mock clock (the test pacers read it, so moving
//! the clock moves them), without the loop and without waiting.
//!
//! [`Clock`]: super::clock::Clock
//! [`Pacer`]: super::exchange::Pacer

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::Weak;
use std::time::Duration;

use imcp2_session_api::{
    Change, ChangesPage, CommonError, CommonErrorCase, GetSessionsOk, ListChangesArg, Lookup,
    SessionRecord, Status, Tombstone, MAX_PAGE_LIMIT,
};
use tokio_util::sync::CancellationToken;

use super::backend::{key_check_list, CallError, ReadMode};
use super::metrics::CallMode;
use super::mirror::{lock, Generation};
use super::sessions::{claims_of, ns_of, Inner};

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// `up` needs an update-path call (an update or a replicated read) answered
/// within this long, or within the configured `replicated_interval` plus
/// [`UP_UPDATE_MARGIN`] if that is longer. The replicated fetch runs every
/// 300 s at the latest by default, so a healthy node always has one; a canister
/// whose update path alone fails (queries still answer) drops `up` within this.
/// A frozen one rejects queries too, and drops it within [`UP_QUERY_WINDOW`].
pub(super) const UP_UPDATE_WINDOW: Duration = Duration::from_secs(360);
/// What `up` allows the periodic replicated fetch beyond its interval (its
/// own duration, a retry): with a longer `replicated_interval` than the
/// default, a fixed window would drop `up` between every two healthy fetches.
const UP_UPDATE_MARGIN: Duration = Duration::from_secs(60);
/// `up` needs a query answered within this long (polls run every second by
/// default), or within two `poll_interval`s if that is longer, for the same
/// reason.
pub(super) const UP_QUERY_WINDOW: Duration = Duration::from_secs(30);

/// The first pause after a failed step; it doubles with each further failure.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// The longest pause after failed polls and replicated fetches.
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// The longest pause between the startup key-check attempts.
const KEY_CHECKS_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// How often housekeeping runs.
pub(super) const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(60);
/// The shortest pause between two touch flushes when a request asked for a
/// prompt one (`Inner::prompt_flush`): bounds the extra update calls to one per
/// this interval per node, and the time a resumed session's report may wait
/// for its round.
pub(super) const PROMPT_FLUSH_SPACING: Duration = Duration::from_secs(5);
/// How soon a failed status read is retried (sooner than `status_interval`,
/// so the canister gauges do not stay empty for long after a start in an
/// outage).
const STATUS_RETRY: Duration = Duration::from_secs(60);
/// The most epoch changes one replicated fetch follows before giving up (and
/// retrying later): each restarts it from 0.
const MAX_RESYNCS_PER_FETCH: u32 = 3;

/// The `imcp2_shared_resyncs_total` reason of an epoch change (a snapshot
/// load): [`Inner::resync`].
pub(super) const RESYNC_EPOCH: &str = "epoch";
/// The `imcp2_shared_resyncs_total` reason of the reset at the first
/// replicated page of what was mirrored before the epoch was known
/// ([`Inner::replicated_fetch`]).
pub(super) const RESYNC_FIRST_PAGE: &str = "first_page";

/// The feed's state on this node, and the loop's schedule. Every `_ns` stamp
/// of the schedule (here, in [`ReplicatedSchedule`] and in each [`Backoff`])
/// is a time of the engine's monotonic pacer ([`Inner::pacer_ns`]), never of
/// the wall clock: see the [module docs](self).
#[derive(Default)]
pub(super) struct SyncState {
    /// The feed position applied from replicated reads.
    pub(super) cursor: u64,
    /// The feed position polls have read up to; only a hint (a replica may
    /// lie), reset to `cursor` by every replicated page.
    pub(super) hint: u64,
    /// The epoch of the mirror's contents, from the last replicated page.
    pub(super) epoch: Option<u64>,
    /// The canister's head, from the last replicated page.
    pub(super) head: u64,
    /// The feed parameters of the last replicated page.
    pub(super) params: Option<FeedParams>,
    /// The mirror is complete for the current epoch.
    pub(super) synced: bool,
    /// A full replicated fetch completed since start. Never cleared: it is
    /// what `ready` keeps through resyncs.
    pub(super) initial_synced: bool,
    /// This node's clock minus the canister's, at the last replicated page.
    pub(super) clock_skew_ns: Option<i128>,
    /// Epoch resyncs since start.
    pub(super) resyncs: u64,
    /// The key checks held were read before the last resync: read them again
    /// before the next page is applied, whatever its key-check version.
    key_checks_stale: bool,
    pub(super) replicated: ReplicatedSchedule,
    key_checks_retry: Backoff,
    poll_retry: Backoff,
    last_flush_ns: Option<u64>,
    /// When the status is read next (0: as soon as the initial sync is done).
    status_next_ns: u64,
    last_housekeeping_ns: Option<u64>,
    /// The last sweep of the token-exchange cache made before the initial
    /// sync (housekeeping sweeps it after): see [`Inner::round`].
    last_presync_sweep_ns: Option<u64>,
}

/// The parameters a page of the feed carries besides its changes; a poll
/// that sees them differ from the last replicated page asks for a replicated
/// fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FeedParams {
    pub(super) epoch: u64,
    pub(super) key_checks_version: u64,
    pub(super) idle_timeout_secs: u64,
    pub(super) idle_floor_at: u64,
}

impl FeedParams {
    fn of(page: &ChangesPage) -> Self {
        Self {
            epoch: page.epoch,
            key_checks_version: page.key_checks_version,
            idle_timeout_secs: page.idle_timeout_secs,
            idle_floor_at: page.idle_floor_at,
        }
    }
}

/// When the replicated fetch runs.
#[derive(Default)]
pub(super) struct ReplicatedSchedule {
    /// A poll (or a read-through that saw a new epoch) asked for one.
    pub(super) requested: bool,
    /// When the last one started.
    pub(super) last_attempt_ns: Option<u64>,
    /// When the last one completed.
    pub(super) last_success_ns: Option<u64>,
    retry: Backoff,
}

/// A step's failures so far, and when it may run again.
#[derive(Debug, Default, Clone, Copy)]
struct Backoff {
    failures: u32,
    retry_at_ns: u64,
}

impl Backoff {
    fn open(&self, now_ns: u64) -> bool {
        now_ns >= self.retry_at_ns
    }

    /// Record a failure at `now_ns`: the step waits 1 s, then 2, 4 … up to
    /// `max`. Returns the pause.
    fn failed(&mut self, now_ns: u64, max: Duration) -> Duration {
        let pause = BACKOFF_MIN.saturating_mul(1u32 << self.failures.min(16)).min(max);
        self.failures = self.failures.saturating_add(1);
        self.retry_at_ns = now_ns.saturating_add(nanos(pause));
        pause
    }

    fn succeeded(&mut self) {
        *self = Self::default();
    }
}

/// What the canister last said to this node, for `up` and `ready`. The stamps
/// are times of the engine's monotonic pacer ([`Inner::pacer_ns`]), so a
/// wall-clock step can neither hold `up` at 1 through an outage nor make an
/// old answer look new.
#[derive(Debug, Default)]
pub(super) struct Health {
    /// The last update-path call (update or replicated read) it answered.
    pub(super) last_update_ok_ns: Option<u64>,
    /// The last query it answered.
    pub(super) last_query_ok_ns: Option<u64>,
    /// The last query answer (or update-path answer) refused this node's
    /// identity (`Unauthorized`).
    query_refused: bool,
    /// The last update-path call was rejected by the system, as
    /// `inspect_message` rejects a caller missing from the allow-list.
    update_rejected: bool,
}

impl Health {
    /// Whether the canister refuses this node's identity, as far as this node
    /// can tell with authority: a query answered `Unauthorized` **and** the
    /// update path agrees (its last call was rejected, as `inspect_message`
    /// rejects an unlisted caller), or an update-path call itself answered
    /// `Unauthorized`.
    ///
    /// Neither half alone will do. A query is one replica's word (design record D4): a
    /// lying replica answering `Unauthorized` must not take a node out of the
    /// load balancer, nor make it refuse every session. And a reject alone may
    /// be a stopped or frozen canister, a canister-wide condition that must not
    /// read as this node's refusal (every node would drain at once). Together
    /// they are what an unlisted node sees: its queries reach the method and
    /// are refused, its updates are rejected before the method runs.
    pub(super) fn refused(&self) -> bool {
        self.query_refused && self.update_rejected
    }
}

/// What one call told about the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Heard {
    /// The canister answered (any typed answer but a refusal of the caller).
    Answered,
    /// The canister refused this node's identity.
    Refused,
    /// The system rejected the call (`inspect_message`, a stopped or frozen
    /// canister, a trap).
    Rejected,
    /// No answer.
    Nothing,
}

impl Heard {
    /// What `result` says, `refuses` telling the method's refusal of the
    /// caller from its other errors.
    ///
    /// A reject is told apart from the other failures: on the update path it
    /// is half of what a refused identity looks like (see
    /// [`Health::refused`]).
    pub(super) fn of<T, E>(
        result: &Result<Result<T, E>, CallError>,
        refuses: impl Fn(&E) -> bool,
    ) -> Self {
        match result {
            Ok(Err(err)) if refuses(err) => Self::Refused,
            Ok(_) => Self::Answered,
            Err(CallError::Reject(_)) => Self::Rejected,
            Err(_) => Self::Nothing,
        }
    }
}

fn is_unauthorized(err: &CommonError) -> bool {
    err.is(CommonErrorCase::Unauthorized)
}

/// Why a step of the loop failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StepError {
    /// No answer.
    Call(CallError),
    /// The canister refused this node's identity.
    Unauthorized,
    /// Another typed error.
    Canister(String),
    /// The epoch kept changing during one replicated fetch.
    TooManyResyncs,
}

impl StepError {
    fn from_common(err: CommonError) -> Self {
        if is_unauthorized(&err) {
            Self::Unauthorized
        } else {
            Self::Canister(err.to_string())
        }
    }
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(err) => err.fmt(f),
            Self::Unauthorized => f.write_str(
                "the session canister refused this node's identity (add it to `authorized`)",
            ),
            Self::Canister(detail) => write!(f, "the session canister answered: {detail}"),
            Self::TooManyResyncs => f.write_str("the canister's epoch kept changing"),
        }
    }
}

/// What a poll did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct PollReport {
    /// Records added to (or refreshed in) the mirror.
    pub(super) mirrored: usize,
    /// Whether it asked for a replicated fetch.
    pub(super) requested: bool,
}

/// What a replicated fetch did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct FetchReport {
    /// Pages applied.
    pub(super) pages: usize,
    /// Live records mirrored.
    pub(super) live: usize,
    /// Deletions applied as final.
    pub(super) deleted: usize,
    /// Epoch changes followed.
    pub(super) resyncs: u32,
}

/// The loop: one [`Inner::round`] every `poll_interval` until `cancel` fires
/// or the engine is dropped (it holds the engine only during a round).
pub(super) async fn run(engine: Weak<Inner>, cancel: CancellationToken) {
    tracing::info!("shared-session sync loop started");
    loop {
        let pause = {
            let Some(inner) = engine.upgrade() else { break };
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = inner.round() => {}
            }
            inner.timing.poll_interval
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(pause) => {}
        }
    }
    tracing::info!("shared-session sync loop stopped");
}

impl Inner {
    /// One round of the loop: run every step that is due by the pacer, in
    /// order (startup key checks; the poll; the replicated fetch; then, once
    /// synced, the touch flush, the status read and housekeeping), each under
    /// its own backoff.
    pub(super) async fn round(&self) {
        if self.key_list().is_none() {
            let due = lock(&self.sync).key_checks_retry.open(self.pacer_ns());
            if due {
                let result = self.fetch_key_checks().await;
                let now = self.pacer_ns();
                let mut sync = lock(&self.sync);
                match result {
                    Ok(()) => sync.key_checks_retry.succeeded(),
                    Err(err) => {
                        let pause = sync.key_checks_retry.failed(now, KEY_CHECKS_BACKOFF_MAX);
                        tracing::warn!(
                            error = %err,
                            retry_in = ?pause,
                            "cannot read the session canister's key checks; nothing is sealed \
                             until then"
                        );
                    }
                }
            }
            self.refresh_gauges();
            return;
        }

        let poll_due = {
            let sync = lock(&self.sync);
            sync.initial_synced && sync.poll_retry.open(self.pacer_ns())
        };
        if poll_due {
            let result = self.poll_once().await;
            let now = self.pacer_ns();
            let mut sync = lock(&self.sync);
            match result {
                Ok(_) => sync.poll_retry.succeeded(),
                Err(err) => {
                    let pause = sync.poll_retry.failed(now, BACKOFF_MAX);
                    tracing::debug!(error = %err, retry_in = ?pause, "polling the feed failed");
                }
            }
        }

        if self.replicated_due(self.pacer_ns()) {
            if let Err(err) = self.replicated_fetch().await {
                let now = self.pacer_ns();
                let pause = lock(&self.sync).replicated.retry.failed(now, BACKOFF_MAX);
                tracing::warn!(error = %err, retry_in = ?pause, "fetching the session feed failed");
            }
        }

        let (synced, flush_due, status_due, housekeeping_due, presync_sweep_due) = {
            let now = self.pacer_ns();
            let sync = lock(&self.sync);
            // The periodic flush, or a prompt one a request asked for
            // (`TouchMap::note`), at most `PROMPT_FLUSH_SPACING` apart.
            let prompt = self.prompt_flush.load(Ordering::Acquire)
                && elapsed(sync.last_flush_ns, now, PROMPT_FLUSH_SPACING);
            (
                sync.initial_synced,
                prompt || elapsed(sync.last_flush_ns, now, self.timing.touch_flush_interval),
                now >= sync.status_next_ns,
                elapsed(sync.last_housekeeping_ns, now, HOUSEKEEPING_INTERVAL),
                elapsed(sync.last_presync_sweep_ns, now, HOUSEKEEPING_INTERVAL),
            )
        };
        if !synced && presync_sweep_due {
            // Housekeeping waits for the initial sync, but a node can answer
            // `/oauth/token` before it (readiness only steers the load
            // balancer), and each exchange may leave an access token in the
            // cache. Sweep it on the same cadence meanwhile, so the bound
            // `housekeeping` documents holds from the start.
            let swept = self.exchange.sweep();
            if swept > 0 {
                tracing::debug!(swept, "forgot token exchanges past their cache time");
            }
            lock(&self.sync).last_presync_sweep_ns = Some(self.pacer_ns());
        }
        if synced {
            if flush_due {
                // The period counts from the start of a flush, however long it
                // takes (up to MAX_FLUSH_BATCHES calls), so that a report noted
                // now is sent within one interval, as
                // `should_report_session_activity_promptly` assumes. The flag
                // is cleared before the flush, so a request noted while it
                // runs asks again. A failed flush is retried by the next one,
                // periodic or prompt; the batches go stalest first, so a
                // resumed session leads.
                lock(&self.sync).last_flush_ns = Some(self.pacer_ns());
                self.prompt_flush.store(false, Ordering::Release);
                if let Err(err) = self.flush_touches().await {
                    tracing::warn!(error = %err, "reporting session activity failed");
                }
            }
            if status_due {
                let next = match self.fetch_status().await {
                    Ok(()) => self.timing.status_interval,
                    Err(err) => {
                        tracing::debug!(error = %err, "reading the canister status failed");
                        self.timing.status_interval.min(STATUS_RETRY)
                    }
                };
                let now = self.pacer_ns();
                lock(&self.sync).status_next_ns = now.saturating_add(nanos(next));
            }
            if housekeeping_due {
                self.housekeeping().await;
                lock(&self.sync).last_housekeeping_ns = Some(self.pacer_ns());
            }
        }
        self.refresh_gauges();
    }

    /// Whether the replicated fetch is due at `now_ns` (a pacer time,
    /// [`Self::pacer_ns`]): never during its failure backoff; then at once
    /// after a failure or before the first complete one; else every
    /// `replicated_interval`, and when asked for, at most once per
    /// `replicated_debounce` (both from the last start).
    pub(super) fn replicated_due(&self, now_ns: u64) -> bool {
        let sync = lock(&self.sync);
        let schedule = &sync.replicated;
        if !schedule.retry.open(now_ns) {
            return false;
        }
        if schedule.retry.failures > 0 || !sync.initial_synced {
            return true;
        }
        elapsed(schedule.last_attempt_ns, now_ns, self.timing.replicated_interval)
            || (schedule.requested
                && elapsed(schedule.last_attempt_ns, now_ns, self.timing.replicated_debounce))
    }

    /// Ask for a replicated fetch (debounced).
    pub(super) fn request_replicated(&self) {
        lock(&self.sync).replicated.requested = true;
    }

    /// Read the key checks (a replicated read) and recompute the kid states.
    ///
    /// On a reject, a free query (an empty `get_sessions_non_replicated`
    /// lookup) tells whether the canister refuses this node's identity (an
    /// update from an unlisted node is rejected by `inspect_message`, which
    /// reads like any other reject), so the status can say so from the first
    /// attempt.
    pub(super) async fn fetch_key_checks(&self) -> Result<(), StepError> {
        let result = self.backend.get_key_checks(&self.metrics).await;
        self.heard(CallMode::Replicated, Heard::of(&result, is_unauthorized));
        match result {
            Ok(Ok(checks)) => {
                self.set_key_list(key_check_list(&checks));
                lock(&self.sync).key_checks_stale = false;
                Ok(())
            }
            Ok(Err(err)) => Err(StepError::from_common(err)),
            Err(err) => {
                if matches!(err, CallError::Reject(_)) {
                    let probe =
                        self.backend.get_sessions(&self.metrics, Vec::new(), ReadMode::Query).await;
                    self.heard(CallMode::Query, Heard::of(&probe, is_unauthorized));
                }
                Err(StepError::Call(err))
            }
        }
    }

    /// One poll: a query page of the feed after `max(cursor, hint)`. Mirrors
    /// what it may (never removes anything), advances the hint, and asks for a
    /// replicated fetch when the page shows anything new.
    ///
    /// A page of another epoch than the mirror's is only a reason to fetch
    /// replicated: its feed positions number another history, and its records
    /// may be ones a snapshot load lost (a replica still serving the state
    /// before the load, after this node resynced), which no later replicated
    /// page would ever remove again.
    pub(super) async fn poll_once(&self) -> Result<PollReport, StepError> {
        let _feed = self.feed_lock.lock().await;
        // The epoch only changes under the feed lock, which this poll holds.
        let (after, epoch) = {
            let sync = lock(&self.sync);
            (sync.cursor.max(sync.hint), sync.epoch)
        };
        let page = match self.list_changes(after, ReadMode::Query).await {
            Ok(page) => page,
            Err(err) => {
                // One replica's refusal of this identity: the replicated fetch
                // (debounced) confirms or clears it (see `Health::refused`).
                if err == StepError::Unauthorized {
                    self.request_replicated();
                }
                return Err(err);
            }
        };
        let now_s = self.clock.now_s();
        let same_epoch = epoch == Some(page.epoch);
        let mut report = PollReport::default();
        for change in page.changes.iter().filter(|_| same_epoch) {
            // A query's `Deleted` is one replica's word: it removes nothing.
            if let Change::Live(record) = change {
                if self.mirror_live(record, now_s) {
                    report.mirrored += 1;
                }
            }
        }
        let mut sync = lock(&self.sync);
        report.requested = !page.changes.is_empty()
            || page.head > sync.cursor
            || page.head < sync.hint
            || sync.params != Some(FeedParams::of(&page));
        if same_epoch {
            sync.hint = sync.hint.max(page.next_after);
        }
        if report.requested {
            sync.replicated.requested = true;
        }
        Ok(report)
    }

    /// The replicated fetch: pages from the cursor until the feed is complete,
    /// applying every change with authority. See the [module docs](self).
    ///
    /// **The first page this node ever reads** sets the epoch, with no
    /// resync. What the mirror holds before it was written while the epoch
    /// was unknown, by requests rather than by this loop: `resolve`'s
    /// replicated read-throughs (the query step waits for the epoch, the
    /// replicated one cannot) and the token exchange's `consume_code`. Those
    /// answers carry no generation a resync could have moved, so if a
    /// snapshot load happened between them and this page (the canister
    /// restored while this node started), a session the load lost would stay
    /// mirrored and served here until its grant expires: the restored feed
    /// never deletes a key it does not hold. So when the mirror holds
    /// anything then (entries, final tombstones, negative answers), it is
    /// started over as a resync does ([`Self::reset_before_first_page`])
    /// before the page is applied; a fetch from 0 brings back whatever still
    /// lives.
    pub(super) async fn replicated_fetch(&self) -> Result<FetchReport, StepError> {
        let _feed = self.feed_lock.lock().await;
        {
            let mut sync = lock(&self.sync);
            sync.replicated.last_attempt_ns = Some(self.pacer_ns());
            // A request arriving from now on is for a later fetch.
            sync.replicated.requested = false;
        }
        let mut report = FetchReport::default();
        loop {
            let after = lock(&self.sync).cursor;
            let page = self.list_changes(after, ReadMode::Replicated).await?;
            let local_now_ns = self.clock.now_ns();
            let known = lock(&self.sync).epoch;
            if let Some(known) = known.filter(|known| *known != page.epoch) {
                if report.resyncs >= MAX_RESYNCS_PER_FETCH {
                    return Err(StepError::TooManyResyncs);
                }
                report.resyncs += 1;
                self.resync(known, page.epoch);
                continue;
            }
            if !progresses(after, &page) {
                return Err(StepError::Canister(format!(
                    "an incomplete feed page after {after} made no progress"
                )));
            }
            if known.is_none() && self.mirror.holds_canister_state() {
                self.reset_before_first_page(page.epoch);
            }
            report.pages += 1;
            // New key checks first, so that no record under a kid retired
            // meanwhile is mirrored by this page. After a resync they are read
            // again whatever their version says: a snapshot load rewinds the
            // version too, and the admin changes after it can bring it back to
            // the number this node holds, with other checks behind it.
            let stale = lock(&self.sync).key_checks_stale;
            if stale || self.key_list().map(|list| list.version) != Some(page.key_checks_version) {
                self.fetch_key_checks().await?;
            }
            let now_s = local_now_ns / NANOS_PER_SEC;
            for change in &page.changes {
                match change {
                    Change::Live(record) => {
                        if self.mirror_live(record, now_s) {
                            report.live += 1;
                        }
                    }
                    Change::Deleted(tombstone) => {
                        self.apply_tombstone(tombstone, now_s, None).await;
                        report.deleted += 1;
                    }
                }
            }
            {
                let mut sync = lock(&self.sync);
                sync.epoch = Some(page.epoch);
                sync.cursor = sync.cursor.max(page.next_after);
                sync.hint = sync.cursor;
                sync.head = page.head;
                sync.params = Some(FeedParams::of(&page));
                sync.clock_skew_ns = Some(i128::from(local_now_ns) - i128::from(page.now_ns));
            }
            self.metrics.set_clock_skew(local_now_ns, page.now_ns);
            if page.complete {
                break;
            }
        }
        self.mirror.prune(self.clock.now_s());
        let first = {
            let mut sync = lock(&self.sync);
            sync.synced = true;
            sync.replicated.last_success_ns = Some(self.pacer_ns());
            sync.replicated.retry.succeeded();
            !std::mem::replace(&mut sync.initial_synced, true)
        };
        if first {
            tracing::info!(
                records = self.mirror.counts().records,
                "shared sessions: initial sync complete"
            );
        }
        self.refresh_gauges();
        Ok(report)
    }

    /// Start over for epoch `to` (a snapshot load): forget everything the
    /// mirror learned of the previous state, and fetch the feed again from 0.
    /// Adopted sessions stay; `resolve` re-validates each on its next use.
    fn resync(&self, from: u64, to: u64) {
        self.forget_canister_state();
        {
            let mut sync = lock(&self.sync);
            sync.cursor = 0;
            sync.hint = 0;
            sync.synced = false;
            sync.epoch = Some(to);
            sync.resyncs += 1;
        }
        self.metrics.resynced(RESYNC_EPOCH);
        tracing::warn!(
            from,
            to,
            "the session canister's epoch changed (a snapshot load); rebuilding the mirror"
        );
        // Outside every lock of the engine: a watcher is another part of the
        // process, with locks of its own.
        let watchers = lock(&self.epoch_watchers).clone();
        for watcher in watchers {
            watcher();
        }
    }

    /// Before the first replicated page is applied (`epoch` is its epoch, the
    /// first this node learns): forget what requests mirrored while the epoch
    /// was unknown, as [`Self::resync`] forgets the previous epoch's state.
    /// See [`Self::replicated_fetch`] for why.
    ///
    /// The fetch is at 0 already (cursor and hint never moved, and polling
    /// waits for the initial sync), so only the mirror and the key checks
    /// start over. What follows is what follows a resync:
    ///
    /// - a request whose read (or `consume_code`) began before this moves the
    ///   generation lands nothing in the mirror: `resolve` answers it 503
    ///   (`resync`) and the client retries; the token exchange issues its
    ///   token all the same, unmirrored;
    /// - sessions adopted meanwhile stay open in their servers' caches, and in
    ///   the adopted index, but their mirror entries are gone: each is read
    ///   through on its next use, and one the restored canister does not hold
    ///   is refused and leaves the cache then;
    /// - the touch map holds nothing to forget (notes are no-ops until a page
    ///   brings an idle timeout that makes reports matter, and nothing is
    ///   flushed before the initial sync), but is reset as a resync resets it;
    /// - the key checks are read again before the page is applied: those
    ///   held were read before the epoch was known, too.
    ///
    /// Counted in `imcp2_shared_resyncs_total` as [`RESYNC_FIRST_PAGE`], not
    /// as an epoch change: it is not one (no epoch was known to change), and
    /// the runbook's restore alert watches `epoch` resyncs. Nor does it count
    /// in the status's `resyncs`.
    fn reset_before_first_page(&self, epoch: u64) {
        let dropped = self.mirror.counts();
        self.forget_canister_state();
        self.metrics.resynced(RESYNC_FIRST_PAGE);
        tracing::info!(
            epoch,
            records = dropped.records,
            tombstones = dropped.tombstones,
            negative = dropped.negative,
            "shared sessions: the first page of the feed; dropping what was mirrored before the \
             epoch was known"
        );
    }

    /// What [`Self::resync`] and [`Self::reset_before_first_page`] share:
    /// [`Mirror::reset_for_resync`](super::mirror::Mirror::reset_for_resync)
    /// (which moves the generation), `TouchMap::reset_reported`, and the key
    /// checks marked to be read again before the next page is applied.
    fn forget_canister_state(&self) {
        self.mirror.reset_for_resync();
        self.touches.reset_reported();
        lock(&self.sync).key_checks_stale = true;
    }

    /// Mirror a `Live` change: only a consumed record that opens under the
    /// keyring, has not expired (by the sealed expiry) and is not under a
    /// final tombstone; its claims are cached at once. Whether it was
    /// mirrored.
    fn mirror_live(&self, record: &SessionRecord, now_s: u64) -> bool {
        if record.consumed_at.is_none() || record.grant_expires_at <= now_s {
            return false;
        }
        let Ok(key) = <[u8; 32]>::try_from(record.key.as_slice()) else { return false };
        if self.mirror.is_final_tombstone(&key) {
            return false;
        }
        let Ok(payload) = self.open_record(&key, &record.sealed) else { return false };
        if payload.grant_exp_ns <= now_s.saturating_mul(NANOS_PER_SEC) {
            return false;
        }
        if self.mirror.upsert(record, &ns_of(&key), &payload.sid_uuid).is_err() {
            return false;
        }
        self.mirror.set_verified(&key, claims_of(&payload));
        true
    }

    /// Apply a deletion a **replicated** read reported: final in the mirror,
    /// no more touches, and the session removed from every attached server of
    /// its namespace that adopted it.
    ///
    /// `since` is `None` for the loop's own pages, and the mirror's generation
    /// before the read for a read made elsewhere (a request's read-through):
    /// then `false`, applying nothing, if an epoch resync ran meanwhile (the
    /// deletion may be one the snapshot load undid). `true` otherwise.
    pub(super) async fn apply_tombstone(
        &self,
        tombstone: &Tombstone,
        now_s: u64,
        since: Option<Generation>,
    ) -> bool {
        let Ok(key) = <[u8; 32]>::try_from(tombstone.key.as_slice()) else { return true };
        let (seq, grant_expires_at) = (tombstone.seq, tombstone.grant_expires_at);
        let adopted = match since {
            None => self.mirror.apply_final_tombstone(&key, seq, grant_expires_at, now_s),
            Some(since) => {
                match self.mirror.apply_final_tombstone_since(
                    since,
                    &key,
                    seq,
                    grant_expires_at,
                    now_s,
                ) {
                    Ok(adopted) => adopted,
                    Err(_) => return false,
                }
            }
        };
        self.touches.drop_unknown(std::slice::from_ref(&tombstone.key));
        if let Some((ns, sid)) = adopted {
            for identities in self.identities_for(&ns) {
                identities.remove_session(&sid).await;
            }
            tracing::debug!(reason = %tombstone.reason, "a shared session was deleted");
        }
        true
    }

    /// Send the due activity reports, in batches (update calls). Nothing is
    /// sent unless the canister's idle timeout makes reports matter.
    pub(super) async fn flush_touches(&self) -> Result<usize, StepError> {
        let _flush = self.flush_lock.lock().await;
        let idle = self.idle_timeout_secs();
        let batches = self.touches.next_flush(self.clock.now_s(), idle);
        let mut sent = 0;
        let mut outcome = Ok(());
        for batch in batches {
            let result = self.backend.touch_sessions(&self.metrics, batch.clone()).await;
            self.heard(CallMode::Update, Heard::of(&result, is_unauthorized));
            match result {
                Ok(Ok(touched)) => {
                    self.touches.mark_reported(&batch);
                    self.touches.drop_unknown(&touched.unknown);
                    sent += batch.len();
                }
                Ok(Err(err)) => {
                    outcome = Err(StepError::from_common(err));
                    break;
                }
                Err(err) => {
                    outcome = Err(StepError::Call(err));
                    break;
                }
            }
        }
        self.metrics.set_touch_backlog(self.touches.backlog(idle));
        outcome.map(|()| sent)
    }

    /// Read the canister's status (a replicated read) into the canister
    /// gauges, the session counts under the attached instances' labels.
    pub(super) async fn fetch_status(&self) -> Result<(), StepError> {
        let result = self.backend.get_status(&self.metrics).await;
        self.heard(CallMode::Replicated, Heard::of(&result, is_unauthorized));
        let status = match result {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => return Err(StepError::from_common(err)),
            Err(err) => return Err(StepError::Call(err)),
        };
        let instances = self.instances();
        let named: Vec<([u8; 16], &str)> =
            instances.iter().map(|(ns, label)| (*ns, label.as_str())).collect();
        self.metrics.set_canister_status(&status, &named);
        if self.lacks_deploy_records(&status) {
            // Said at every read, the first of which follows the first sync:
            // until the canister is upgraded no deploy begins here.
            tracing::error!(
                canister_version = %status.version,
                "this node shares its deploys through the session canister \
                 (IMCP2_DEPLOY_SHARED_RECORDS), and the canister has no deploy-record methods: \
                 every deploy is refused until the canister is upgraded, or the setting is \
                 turned off on every node"
            );
        }
        Ok(())
    }

    /// Whether this node shares its deploys through a canister that cannot
    /// hold them: one from before the deploy-record methods, whose `status`
    /// counts no deploy records. Every claim is rejected there, so every
    /// deploy is refused.
    pub(super) fn lacks_deploy_records(&self, status: &Status) -> bool {
        self.deploys_shared.load(Ordering::Relaxed) && status.deploy_records.is_none()
    }

    /// Drop what time made useless, prune the adopted index against the
    /// attached servers' caches (which drop sessions on their own: expiry,
    /// reaping, eviction at their cap), and refresh the gauges.
    ///
    /// What time made useless includes the token-exchange cache's entries
    /// ([`ExchangeCache::sweep`]): each may hold an access token this node
    /// issued, which the cache would otherwise drop only when another token
    /// request reaches this node. Swept here, every [`HOUSEKEEPING_INTERVAL`],
    /// an issued token stays in memory at most about `CACHE_TTL` plus that
    /// interval (7 minutes); see the sweep for the exact bound.
    ///
    /// [`ExchangeCache::sweep`]: super::exchange::ExchangeCache::sweep
    pub(super) async fn housekeeping(&self) {
        let now_s = self.clock.now_s();
        self.mirror.prune(now_s);
        self.touches.prune(now_s);
        let swept = self.exchange.sweep();
        if swept > 0 {
            tracing::debug!(swept, "forgot token exchanges past their cache time");
        }

        // The caches are behind async locks, which the index's prune cannot
        // await: list the index, ask the caches, then prune what they lost.
        let mut adopted = Vec::new();
        self.mirror.prune_adopted(|ns, sid| {
            adopted.push((*ns, sid.to_string()));
            true
        });
        let mut caches: HashMap<[u8; 16], Vec<_>> = HashMap::new();
        let mut lost: HashMap<[u8; 16], HashSet<String>> = HashMap::new();
        for (ns, sid) in adopted {
            let identities = caches.entry(ns).or_insert_with(|| self.identities_for(&ns));
            let mut present = false;
            for cache in identities.iter() {
                if cache.grant_expiration_ns(&sid).await.is_some() {
                    present = true;
                    break;
                }
            }
            if !present {
                lost.entry(ns).or_default().insert(sid);
            }
        }
        // A session re-adopted between the two passes may lose its index
        // entry here. That only means a later deletion does not reach its
        // cache through the index: `resolve` still answers from the mirror's
        // final tombstone (and removes it then), and the cache's own reaper
        // drops it at its grant expiry.
        if !lost.is_empty() {
            self.mirror
                .prune_adopted(|ns, sid| !lost.get(ns).is_some_and(|gone| gone.contains(sid)));
        }
        self.metrics.set_touch_backlog(self.touches.backlog(self.idle_timeout_secs()));
        self.refresh_gauges();
    }

    /// Refresh the gauges that are cheap to compute: `up`, `ready`, the feed
    /// position and the mirror's size.
    pub(super) fn refresh_gauges(&self) {
        let now_ns = self.pacer_ns();
        self.metrics.set_up(self.up(now_ns));
        self.metrics.set_ready(self.ready());
        let (cursor, head, epoch) = {
            let sync = lock(&self.sync);
            (sync.cursor, sync.head, sync.epoch.unwrap_or(0))
        };
        self.metrics.set_feed(cursor, head, epoch);
        let counts = self.mirror.counts();
        self.metrics.set_mirror(counts.records, counts.adopted);
    }

    /// `up`: an update-path call answered within [`UP_UPDATE_WINDOW`], a
    /// query within [`UP_QUERY_WINDOW`] (each widened for longer configured
    /// intervals), and a sealing kid exists. `now_ns` is a pacer time
    /// ([`Self::pacer_ns`]), as the health stamps are.
    pub(super) fn up(&self, now_ns: u64) -> bool {
        let (update, query) = {
            let health = lock(&self.health);
            (health.last_update_ok_ns, health.last_query_ok_ns)
        };
        let recent = |at: Option<u64>, window: Duration| {
            at.is_some_and(|at| now_ns.saturating_sub(at) <= nanos(window))
        };
        let update_window =
            UP_UPDATE_WINDOW.max(self.timing.replicated_interval.saturating_add(UP_UPDATE_MARGIN));
        let query_window = UP_QUERY_WINDOW.max(self.timing.poll_interval.saturating_mul(2));
        recent(update, update_window) && recent(query, query_window) && self.sealing_kid().is_some()
    }

    /// `ready`: see `SharedSessions::ready`.
    pub(super) fn ready(&self) -> bool {
        let synced = lock(&self.sync).initial_synced;
        synced && !self.identity_refused() && self.sealing_kid().is_some()
    }

    /// Whether the canister refuses this node's identity ([`Health::refused`]).
    /// While it does, this node no longer learns deletions, retirements or
    /// restores, so it serves nothing and seals nothing.
    pub(super) fn identity_refused(&self) -> bool {
        lock(&self.health).refused()
    }

    /// Now on the engine's monotonic pacer, in nanoseconds since its origin:
    /// the time base of the loop's schedule and of the health stamps (see the
    /// [module docs](self)). Not a wall-clock time: compare it only with other
    /// pacer times.
    pub(super) fn pacer_ns(&self) -> u64 {
        nanos(self.pacer.elapsed())
    }

    /// Record what a call told about the link.
    pub(super) fn heard(&self, mode: CallMode, heard: Heard) {
        let now_ns = self.pacer_ns();
        let update_path = mode != CallMode::Query;
        let mut health = lock(&self.health);
        let before = health.refused();
        match heard {
            Heard::Answered => {
                if update_path {
                    // Agreed by consensus: this identity is authorized.
                    health.last_update_ok_ns = Some(now_ns);
                    health.update_rejected = false;
                } else {
                    health.last_query_ok_ns = Some(now_ns);
                }
                health.query_refused = false;
            }
            Heard::Refused => {
                health.query_refused = true;
                if update_path {
                    health.update_rejected = true;
                }
            }
            // A stopped canister rejects queries too: only the update path's
            // rejects are half of a refusal.
            Heard::Rejected if update_path => health.update_rejected = true,
            Heard::Rejected | Heard::Nothing => {}
        }
        if health.refused() && !before {
            tracing::warn!(
                node = %self.backend.caller(),
                "the session canister refuses this node's identity; add it to the canister's \
                 `authorized` list (until then this node serves and seals nothing)"
            );
        }
    }

    /// One page of the feed after `after`.
    async fn list_changes(&self, after: u64, mode: ReadMode) -> Result<ChangesPage, StepError> {
        let arg = ListChangesArg { after, limit: Some(MAX_PAGE_LIMIT) };
        let result = self.backend.list_changes(&self.metrics, arg, mode).await;
        self.heard(mode.into(), Heard::of(&result, is_unauthorized));
        match result {
            Ok(Ok(page)) => Ok(page),
            Ok(Err(err)) => Err(StepError::from_common(err)),
            Err(err) => Err(StepError::Call(err)),
        }
    }

    /// Look one key up, with the epoch of the answer; `Err` is a metric label
    /// (`unauthorized`, `canister_error`, `malformed_reply`, or the call
    /// error's).
    pub(super) async fn get_one(
        &self,
        key: &[u8; 32],
        mode: ReadMode,
    ) -> Result<(Lookup, u64), &'static str> {
        let result = self.backend.get_sessions(&self.metrics, vec![key.to_vec()], mode).await;
        self.heard(mode.into(), Heard::of(&result, is_unauthorized));
        match result {
            Ok(Ok(GetSessionsOk { mut items, epoch, .. })) => match (items.pop(), items.is_empty())
            {
                (Some(lookup), true) => Ok((lookup, epoch)),
                _ => Err("malformed_reply"),
            },
            Ok(Err(err)) if is_unauthorized(&err) => Err("unauthorized"),
            Ok(Err(_)) => Err("canister_error"),
            Err(err) => Err(err.label()),
        }
    }
}

/// Whether `page`, the page of the feed after `after`, lets the replicated
/// fetch move on: it is complete, or it ends past `after` (at its last
/// change, as an incomplete page always does). A page that does neither would
/// be asked for again forever, a paid call each time; only a broken canister
/// answers so, and the fetch then gives up until its next attempt.
fn progresses(after: u64, page: &ChangesPage) -> bool {
    page.complete || page.next_after > after
}

/// Whether `period` has passed since `since` (or there was no `since`).
fn elapsed(since: Option<u64>, now_ns: u64, period: Duration) -> bool {
    since.is_none_or(|since| now_ns >= since.saturating_add(nanos(period)))
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use imcp2_session_api::{
        touch_granularity, Change, ConfigPatch, KeyCheck, Lookup, Match, PurgeFilter, Tombstone,
        CLOCK_SKEW, MIN_EVICT_IDLE,
    };
    use prometheus::Registry;

    use super::super::backend::{method, Backend};
    use super::super::clock::{Clock, MockClock};
    use super::super::codec::TokenPayload;
    use super::super::exchange::{ExchangeOutcome, CACHE_TTL};
    use super::super::memory_canister::{test_principal, QueryReply};
    use super::super::metrics::CallMode;
    use super::super::resolve::Resolution;
    use super::super::seal::{Nonce, Purpose};
    use super::super::sessions::PutFailure;
    use super::super::sessions::{SharedSessions, SharedSessionsConfig};
    use super::super::test_support::{
        connect, consume, exchange_token, gather, grant, metric_value, put, test_agent,
        test_identities, test_ns, AutoPacer, ClusterSpec, Pacing, TestCluster, TestNode,
    };
    use super::*;

    const HOUR: Duration = Duration::from_secs(3_600);
    const SEC: Duration = Duration::from_secs(1);

    async fn resolve(node: &TestNode, token: &TokenPayload) -> Resolution {
        node.shared.resolve(&node.ns, token, &node.ids).await
    }

    fn unauthorized() -> CommonError {
        CommonError::of(CommonErrorCase::Unauthorized)
    }

    /// The cluster's clock minus a step the test sets: the system clock of a
    /// node that NTP (or an operator fixing it) stepped back. The canister's
    /// time does not step, and neither does the node's monotonic pacer.
    struct SteppedClock {
        base: MockClock,
        back_ns: Arc<AtomicU64>,
    }

    impl Clock for SteppedClock {
        fn now_ns(&self) -> u64 {
            self.base.now_ns().saturating_sub(self.back_ns.load(Ordering::SeqCst))
        }
    }

    /// A node of `cluster` whose wall clock steps back when the returned
    /// handle is set (to the step, in ns), its pacer the cluster's clock,
    /// which never steps. It calls as node 0, whose own engine the test must
    /// leave alone.
    fn stepped_node(cluster: &TestCluster) -> (TestNode, Arc<AtomicU64>) {
        let back_ns = Arc::new(AtomicU64::new(0));
        let clock = SteppedClock { base: cluster.clock.clone(), back_ns: back_ns.clone() };
        let principal = cluster.node(0).principal;
        let cfg =
            SharedSessionsConfig::new(test_agent(), test_principal(0xCA), cluster.keys.clone());
        let shared = SharedSessions::with_backend(
            cfg,
            Backend::memory(&cluster.canister, principal),
            Arc::new(clock),
            Arc::new(AutoPacer::new(cluster.clock.clone())),
        );
        let (ids, ns) = (test_identities(1_000), test_ns());
        let attachment = shared.attach(ns, ids.clone(), "stepped");
        (TestNode { principal, shared, ids, ns, attachment }, back_ns)
    }

    // A node's clock stepped back an hour holds back nothing it schedules for
    // the hour: 31 s after the step, a round has fetched (replicated) the
    // purge its poll saw, so the purged session is refused there as on every
    // node; housekeeping runs within its minute, the status read 900 s after
    // the last one; and the status's ages count on through the step.
    #[tokio::test]
    async fn a_backward_clock_step_holds_the_loop_back_no_longer_than_its_periods() {
        let cluster = TestCluster::new(2);
        cluster.start_node(1).await;
        let b = cluster.node(1);
        let (a, back) = stepped_node(&cluster);
        let inner = a.shared.inner();
        let replicated = || cluster.canister.calls(method::LIST_CHANGES, CallMode::Replicated);
        let status_reads = || cluster.canister.calls(method::GET_STATUS, CallMode::Replicated);
        inner.round().await;
        inner.round().await;
        assert!(a.shared.ready());
        assert_eq!(status_reads(), 1, "read with the initial fetch");
        let kept = grant(b, 3 * HOUR).await;
        cluster.clock.advance(SEC);
        let purged = grant(b, 3 * HOUR).await;
        inner.round().await;
        cluster.clock.advance(Duration::from_secs(29));
        inner.round().await;
        let fetches = replicated();
        assert_ready(&resolve(&a, &kept.token).await);
        assert_ready(&resolve(&a, &purged.token).await);
        assert_eq!(a.shared.status().adopted_sessions, 2);

        // The step; then `purged` is purged, and `kept` leaves A's session
        // cache on its own (reaped, say), which housekeeping is to notice.
        back.store(u64::try_from(HOUR.as_nanos()).unwrap(), Ordering::SeqCst);
        let newer = PurgeFilter {
            created_from: Match::Is(purged.record.created_at),
            ..PurgeFilter::default()
        };
        cluster.canister.admin_purge_sessions(newer).unwrap();
        cluster.canister.tick();
        a.ids.remove_session(&kept.sid).await;
        cluster.clock.advance(Duration::from_secs(31));
        assert_eq!(a.shared.status().last_replicated_fetch_s_ago, Some(31), "an age, not 0");

        inner.round().await;
        assert_eq!(replicated(), fetches + 1, "fetched 31 s after the last fetch");
        assert_eq!(resolve(&a, &purged.token).await, Resolution::Gone("deleted"));
        assert_eq!(a.shared.status().adopted_sessions, 0, "housekeeping ran");
        assert_eq!(a.shared.status().last_replicated_fetch_s_ago, Some(0));

        // The status read: 900 s after the last one, not 900 s plus the step.
        cluster.clock.advance(Duration::from_secs(838));
        inner.round().await;
        assert_eq!(status_reads(), 1, "899 s after it");
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(status_reads(), 2, "900 s after it");
    }

    // An hour's backward step at the moment the canister's update path fails
    // (queries still answer, every update is rejected) does not hold `up` at
    // 1 for the hour: it drops 360 s after the last update answered, as
    // without the step, while the node stays ready.
    #[tokio::test]
    async fn a_backward_clock_step_does_not_hide_a_failing_update_path() {
        let cluster = TestCluster::new(1);
        let (a, back) = stepped_node(&cluster);
        let inner = a.shared.inner();
        for _ in 0..3 {
            inner.round().await;
        }
        assert!(a.shared.status().up);

        back.store(u64::try_from(HOUR.as_nanos()).unwrap(), Ordering::SeqCst);
        cluster.canister.set_updates_rejected(true);
        cluster.clock.advance(Duration::from_secs(300));
        inner.round().await;
        let status = a.shared.status();
        assert!(status.up, "the last update answered 300 s ago");
        assert_eq!(status.last_update_ok_s_ago, Some(300));
        cluster.clock.advance(Duration::from_secs(61));
        inner.round().await;
        let status = a.shared.status();
        assert!(!status.up && status.ready, "{status:?}");
        assert_eq!((status.last_update_ok_s_ago, status.last_query_ok_s_ago), (Some(361), Some(0)));
    }

    // Polls failing through an outage back off to 60 s. An hour's backward
    // step then does not stretch that pause to an hour: once the canister is
    // back, the poll 60 s after the last failure finds it, and the node is up.
    #[tokio::test]
    async fn a_backward_clock_step_does_not_stretch_a_backoff() {
        let cluster = TestCluster::new(1);
        let (a, back) = stepped_node(&cluster);
        let inner = a.shared.inner();
        for _ in 0..3 {
            inner.round().await;
        }
        let polls = || cluster.canister.calls(method::LIST_CHANGES_NON_REPLICATED, CallMode::Query);
        cluster.canister.set_down(true);
        inner.round().await;
        for pause in [1, 2, 4, 8, 16, 32] {
            cluster.clock.advance(Duration::from_secs(pause));
            inner.round().await;
        }
        assert!(!a.shared.status().up);

        // The last failure paused the poll for 60 s.
        back.store(u64::try_from(HOUR.as_nanos()).unwrap(), Ordering::SeqCst);
        cluster.canister.set_down(false);
        let before = polls();
        cluster.clock.advance(Duration::from_secs(59));
        inner.round().await;
        assert_eq!(polls(), before, "still pausing");
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(polls(), before + 1, "60 s after the failure, not an hour");
        assert!(a.shared.status().up);
    }

    // The loop's housekeeping sweeps the token-exchange cache: an access token
    // this node issued leaves its memory within CACHE_TTL plus one
    // housekeeping interval, though no further token request reaches it.
    #[tokio::test]
    async fn housekeeping_forgets_the_tokens_this_node_issued() {
        let spec = ClusterSpec { pacing: Pacing::Manual, ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        let a = cluster.node(0);
        let inner = a.shared.inner();
        inner.round().await;
        inner.round().await;
        assert!(a.shared.ready(), "housekeeping ran with the initial fetch");
        let pending = put(a, HOUR).await;
        let issued = exchange_token(a, &pending).await;
        assert!(matches!(issued, Ok(ExchangeOutcome::Token { .. })), "{issued:?}");
        assert_eq!(a.shared.exchange().len(), 1);

        cluster.clock.advance(CACHE_TTL - SEC);
        inner.round().await;
        assert_eq!(a.shared.exchange().len(), 1, "swept 1 s before its time");
        cluster.clock.advance(HOUSEKEEPING_INTERVAL - SEC);
        inner.round().await;
        assert_eq!(a.shared.exchange().len(), 1, "no housekeeping yet");
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(a.shared.exchange().len(), 0, "CACHE_TTL + 59 s after it was issued");
    }

    // Before its initial sync a node runs no housekeeping, yet it can already
    // answer `/oauth/token` (readiness only steers the load balancer): the
    // loop sweeps the exchange cache on the housekeeping cadence meanwhile,
    // so a token issued then leaves memory within the same bound.
    #[tokio::test]
    async fn a_node_not_yet_synced_still_forgets_the_tokens_it_issued() {
        let spec = ClusterSpec { pacing: Pacing::Manual, ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        let a = cluster.node(0);
        let inner = a.shared.inner();
        // The key checks, so the node may seal; its feed reads all fail, so
        // the initial sync never completes.
        inner.fetch_key_checks().await.expect("the key checks");
        for name in [method::LIST_CHANGES, method::LIST_CHANGES_NON_REPLICATED] {
            cluster.canister.fail_next(name, None, u32::MAX, CallError::Reject("stopped".into()));
        }
        inner.round().await;
        assert!(!a.shared.status().synced, "the feed is unreadable");
        let pending = put(a, HOUR).await;
        let issued = exchange_token(a, &pending).await;
        assert!(matches!(issued, Ok(ExchangeOutcome::Token { .. })), "{issued:?}");
        assert_eq!(a.shared.exchange().len(), 1);

        cluster.clock.advance(CACHE_TTL + HOUSEKEEPING_INTERVAL);
        inner.round().await;
        assert!(!a.shared.status().synced, "still not synced");
        assert_eq!(a.shared.exchange().len(), 0, "swept before the initial sync");
    }

    // A node that has read its key checks, not yet its first replicated page,
    // reads a session through for a request: with authority, but with no
    // epoch to place the answer in, and mirrors it. The canister is then
    // restored from a snapshot older than the session. The node's first page,
    // at the restored epoch, drops what it mirrored before it knew the epoch
    // (counted as a `first_page` reset, not an epoch resync), so the session
    // the load lost is refused there as on every other node, and leaves the
    // cache; the one from before the snapshot is served. A node whose mirror
    // was empty at its first page resets nothing.
    #[tokio::test]
    async fn a_read_through_before_the_first_page_does_not_outlive_a_snapshot_load() {
        let cluster = TestCluster::new(2);
        cluster.start_node(1).await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (on_a, on_b) = (Registry::new(), Registry::new());
        a.shared.register_metrics(&on_a).unwrap();
        b.shared.register_metrics(&on_b).unwrap();
        let first_page = "imcp2_shared_resyncs_total{reason=\"first_page\"}";
        assert_eq!(metric_value(&gather(&on_b), first_page), None, "B's mirror was empty");
        let kept = grant(b, HOUR).await;
        let snapshot = cluster.canister.snapshot();
        let lost = grant(b, HOUR).await;

        let inner = a.shared.inner();
        inner.fetch_key_checks().await.unwrap();
        assert_eq!(a.shared.status().epoch, None);
        assert_ready(&resolve(a, &lost.token).await);
        assert!(inner.mirror.get(&lost.key).is_some(), "mirrored with no epoch to place it");
        let before = inner.mirror.generation();

        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let fetched = inner.replicated_fetch().await.unwrap();
        assert_eq!((fetched.resyncs, fetched.live), (0, 1), "no epoch changed; `kept` mirrored");
        assert_ne!(inner.mirror.generation(), before, "what was read before cannot land");
        assert!(inner.mirror.get(&lost.key).is_none());
        assert!(inner.mirror.get(&kept.key).is_some());
        assert!(a.ids.grant_expiration_ns(&lost.sid).await.is_some(), "kept until used");
        let status = a.shared.status();
        assert_eq!((status.epoch, status.resyncs), (Some(cluster.canister.status().epoch), 0));
        assert_eq!(metric_value(&gather(&on_a), first_page), Some(1.0));

        // The key's replicated read was spent on the read-through.
        cluster.clock.advance(Duration::from_secs(30));
        assert_eq!(resolve(a, &lost.token).await, Resolution::Gone("absent"));
        assert!(a.ids.grant_expiration_ns(&lost.sid).await.is_none());
        assert_ready(&resolve(a, &kept.token).await);
        b.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        // A later fetch resets nothing more.
        inner.replicated_fetch().await.unwrap();
        assert_eq!(metric_value(&gather(&on_a), first_page), Some(1.0));
    }

    fn assert_ready(resolution: &Resolution) {
        assert!(matches!(resolution, Resolution::Ready(_)), "{resolution:?}");
    }

    // Startup: the key checks are retried at 1, 2, 4 ... 30 s while the
    // canister is unreachable, with no sealing kid meanwhile; then a full
    // replicated fetch (which brings what other nodes created before), after
    // which the node is ready, and up once a poll answered too.
    #[tokio::test]
    async fn startup_retries_the_key_checks_then_syncs_everything() {
        let cluster = TestCluster::new(2);
        cluster.start_node(1).await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let early = grant(b, HOUR).await;
        cluster.canister.reset_counters();
        let inner = a.shared.inner();
        let key_checks = || cluster.canister.calls(method::GET_KEY_CHECKS, CallMode::Replicated);

        cluster.canister.set_down(true);
        inner.round().await;
        assert_eq!(key_checks(), 1);
        for pause in [1, 2, 4, 8, 16, 30, 30] {
            let before = key_checks();
            inner.round().await;
            cluster.clock.advance(Duration::from_secs(pause) - SEC);
            inner.round().await;
            assert_eq!(key_checks(), before, "not retried before {pause} s");
            cluster.clock.advance(SEC);
            inner.round().await;
            assert_eq!(key_checks(), before + 1, "retried after {pause} s");
            assert!(a.shared.sealing_kid().is_none());
            let status = a.shared.status();
            assert!(!status.up && !status.ready && !status.synced);
            assert!(status.kids.iter().all(|kid| kid.state == "unknown"));
        }

        cluster.canister.set_down(false);
        cluster.clock.advance(Duration::from_secs(30));
        inner.round().await;
        assert_eq!(a.shared.sealing_kid(), Some(1));
        assert!(!a.shared.ready(), "not before the initial sync");
        assert_eq!(cluster.canister.calls(method::LIST_CHANGES, CallMode::Replicated), 0);

        inner.round().await;
        let status = a.shared.status();
        assert!(status.ready && status.synced);
        assert!(!status.up, "no query answered yet");
        assert_eq!((status.mirrored_records, status.cursor), (1, early.record.seq));
        // The same round read the status and did the housekeeping.
        assert_eq!(cluster.canister.calls(method::GET_STATUS, CallMode::Replicated), 1);

        inner.round().await;
        assert!(a.shared.status().up, "a poll answered");
        assert_eq!(cluster.canister.calls(method::LIST_CHANGES_NON_REPLICATED, CallMode::Query), 1);
    }

    // A query is a hint: it may add a record, never remove one, whatever it
    // claims, and it never revives a session a replicated read deleted.
    #[tokio::test]
    async fn queries_add_records_but_never_remove_or_revive_them() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let granted = grant(a, HOUR).await;

        let report = b.shared.inner().poll_once().await.unwrap();
        assert_eq!(report, PollReport { mirrored: 1, requested: true });
        assert_ready(&resolve(b, &granted.token).await);

        // A replica lies to B that the session was deleted.
        let (liar, record) = (b.principal, granted.record.clone());
        cluster.canister.set_query_hook(move |caller, reply| {
            if *caller != liar {
                return;
            }
            if let QueryReply::ListChanges { reply: Ok(page), .. } = reply {
                page.changes = vec![Change::Deleted(Tombstone {
                    key: record.key.clone(),
                    seq: record.seq + 1,
                    deleted_at: 0,
                    grant_expires_at: record.grant_expires_at,
                    reason: "idle".into(),
                })];
            }
        });
        b.shared.inner().poll_once().await.unwrap();
        assert!(b.shared.inner().mirror.get(&granted.key).is_some());
        assert!(b.ids.grant_expiration_ns(&granted.sid).await.is_some());
        assert_ready(&resolve(b, &granted.token).await);
        cluster.canister.clear_query_hook();

        // The session is really deleted; the replicated fetch makes it final
        // and takes it out of B's cache.
        cluster.canister.admin_purge_sessions(PurgeFilter::default()).unwrap();
        cluster.canister.tick();
        let fetched = b.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(fetched.deleted, 1);
        assert!(b.ids.grant_expiration_ns(&granted.sid).await.is_none());
        let counts = b.shared.inner().mirror.counts();
        assert_eq!((counts.records, counts.tombstones, counts.adopted), (0, 1, 0));

        // A replica now serves the old live record: it is not mirrored again,
        // and the token is refused without a call.
        let (liar, record) = (b.principal, granted.record.clone());
        cluster.canister.set_query_hook(move |caller, reply| {
            if *caller != liar {
                return;
            }
            match reply {
                QueryReply::ListChanges { reply: Ok(page), .. } => {
                    page.changes = vec![Change::Live(record.clone())];
                }
                QueryReply::GetSessions { reply: Ok(found), .. } => {
                    found.items = vec![Lookup::Live(record.clone())];
                }
                _ => {}
            }
        });
        assert_eq!(b.shared.inner().poll_once().await.unwrap().mirrored, 0);
        cluster.canister.reset_counters();
        assert_eq!(resolve(b, &granted.token).await, Resolution::Gone("deleted"));
        assert_eq!(cluster.canister.total_calls(), 0);
        assert!(b.shared.inner().mirror.get(&granted.key).is_none());
    }

    // The loop's schedule: a poll that sees a change asks for a replicated
    // fetch, which runs at most once per debounce; without changes one runs
    // every replicated interval anyway.
    #[tokio::test]
    async fn replicated_fetches_are_debounced_and_periodic() {
        let cluster = TestCluster::new(2);
        cluster.start_node(1).await;
        cluster.canister.reset_counters();
        let (a, b) = (cluster.node(0), cluster.node(1));
        let inner = a.shared.inner();
        let replicated = || cluster.canister.calls(method::LIST_CHANGES, CallMode::Replicated);
        inner.round().await;
        inner.round().await;
        assert!(a.shared.ready());
        assert_eq!(replicated(), 1, "the initial fetch");

        inner.round().await;
        assert_eq!(replicated(), 1, "nothing new, nothing fetched");
        let granted = grant(b, HOUR).await;
        inner.round().await;
        assert!(inner.mirror.get(&granted.key).is_some(), "the poll mirrored it");
        assert_eq!(replicated(), 1, "debounced");
        cluster.clock.advance(Duration::from_secs(29));
        inner.round().await;
        assert_eq!(replicated(), 1, "debounced");
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(replicated(), 2);
        assert_eq!(a.shared.status().cursor, granted.record.seq);

        cluster.clock.advance(Duration::from_secs(30));
        inner.round().await;
        assert_eq!(replicated(), 2, "nothing new");
        cluster.clock.advance(Duration::from_secs(269));
        inner.round().await;
        assert_eq!(replicated(), 2);
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(replicated(), 3, "every replicated interval");
        assert_eq!(
            cluster.canister.calls(method::GET_KEY_CHECKS, CallMode::Replicated),
            1,
            "the key checks did not move"
        );
    }

    // A snapshot load: the new epoch shows on a poll, and the replicated
    // fetch rebuilds the mirror from 0. Sessions created after the snapshot
    // are gone (their cached copies too, once used); older ones are ready.
    #[tokio::test]
    async fn a_new_epoch_rebuilds_the_mirror() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let registry = Registry::new();
        b.shared.register_metrics(&registry).unwrap();
        let survivor = grant(a, HOUR).await;
        let snapshot = cluster.canister.snapshot();
        let lost = grant(a, HOUR).await;
        b.shared.inner().replicated_fetch().await.unwrap();
        assert_ready(&resolve(b, &survivor.token).await);
        assert_ready(&resolve(b, &lost.token).await);

        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let epoch = cluster.canister.status().epoch;
        assert_ne!(epoch, 0);
        assert!(b.shared.inner().poll_once().await.unwrap().requested);
        let fetched = b.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!((fetched.resyncs, fetched.live), (1, 1));

        let status = b.shared.status();
        assert_eq!((status.epoch, status.resyncs), (Some(epoch), 1));
        assert!(status.synced && status.ready);
        assert_eq!(status.cursor, survivor.record.seq);
        assert!(b.shared.inner().mirror.get(&survivor.key).is_some());
        assert!(b.shared.inner().mirror.get(&lost.key).is_none());
        assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_some(), "kept until used");

        assert_ready(&resolve(b, &survivor.token).await);
        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_none());
        assert_eq!(
            metric_value(&gather(&registry), "imcp2_shared_resyncs_total{reason=\"epoch\"}"),
            Some(1.0)
        );
    }

    // A replica still serving the state from before a snapshot load (here the
    // query view, frozen before it) cannot bring back, once this node has
    // resynced, a session the load lost: not through a poll (nothing would
    // ever remove it again), not through a read-through, not for the redeem
    // shortcut. The replicated read decides.
    #[tokio::test]
    async fn a_lagging_replica_cannot_bring_back_a_session_a_load_lost() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let survivor = grant(a, HOUR).await;
        let snapshot = cluster.canister.snapshot();
        let lost = grant(a, HOUR).await;
        cluster.canister.freeze_query_view();
        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let inner = b.shared.inner();
        assert_eq!(inner.replicated_fetch().await.unwrap().resyncs, 1);
        let status = b.shared.status();
        assert_eq!((status.cursor, status.hint), (survivor.record.seq, survivor.record.seq));

        // The lagging replica's feed still holds `lost`, after the cursor.
        let report = inner.poll_once().await.unwrap();
        assert_eq!(report, PollReport { mirrored: 0, requested: true });
        assert!(inner.mirror.get(&lost.key).is_none());
        assert_eq!(b.shared.status().hint, survivor.record.seq, "another epoch's positions");

        assert!(b.shared.find_record(&lost.key).await.is_none());
        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        assert!(inner.mirror.get(&lost.key).is_none());
        assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_none());
        assert_ready(&resolve(b, &survivor.token).await);
        cluster.canister.thaw_query_view();
    }

    // After a snapshot load the key checks are read again, even when their
    // version comes back to the number this node holds: the admin changes
    // made after the load need not be the ones it undid.
    #[tokio::test]
    async fn a_resync_reads_the_key_checks_again() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let snapshot = cluster.canister.snapshot();
        let version = cluster.canister.status().key_checks.version;
        cluster.canister.admin_retire_kid(2).unwrap();
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(a.shared.status().kids[1].state, "retired");
        assert_eq!(a.shared.status().key_checks_version, Some(version + 1));

        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let mismatch = KeyCheck { kid: 2, check: vec![0xAB; 16] };
        cluster.canister.admin_set_key_check(mismatch, true).unwrap();
        assert_eq!(cluster.canister.status().key_checks.version, version + 1);
        cluster.canister.reset_counters();
        assert_eq!(a.shared.inner().replicated_fetch().await.unwrap().resyncs, 1);
        assert_eq!(cluster.canister.calls(method::GET_KEY_CHECKS, CallMode::Replicated), 1);
        assert_eq!(a.shared.status().kids[1].state, "mismatch");
        // Read once: the next fetch, without a resync, does not read them again.
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(cluster.canister.calls(method::GET_KEY_CHECKS, CallMode::Replicated), 1);
    }

    // A feed page that neither completes nor moves past the position asked
    // for would be fetched again forever: the fetch gives up on it.
    #[test]
    fn a_feed_page_must_make_progress() {
        let page = |complete, next_after| ChangesPage {
            changes: Vec::new(),
            complete,
            next_after,
            head: 9,
            epoch: 0,
            now_ns: 0,
            idle_timeout_secs: 0,
            idle_floor_at: 0,
            key_checks_version: 0,
        };
        assert!(progresses(5, &page(true, 5)), "complete, the cursor stays");
        assert!(progresses(5, &page(false, 6)));
        assert!(!progresses(5, &page(false, 5)));
        assert!(!progresses(5, &page(false, 4)));
    }

    // `up` allows the configured intervals: a node polling every 40 s and
    // fetching replicated every 900 s is up between two healthy calls.
    #[tokio::test]
    async fn up_follows_the_configured_intervals() {
        let spec = ClusterSpec {
            configure: |cfg| {
                cfg.poll_interval = Duration::from_secs(40);
                cfg.replicated_interval = Duration::from_secs(900);
            },
            ..ClusterSpec::default()
        };
        let cluster = TestCluster::with_spec(spec);
        let a = cluster.node(0);
        let inner = a.shared.inner();
        for _ in 0..3 {
            inner.round().await;
        }
        assert!(a.shared.status().up);
        cluster.clock.advance(Duration::from_secs(80));
        assert!(a.shared.status().up, "the last poll answered two intervals ago");
        cluster.clock.advance(SEC);
        assert!(!a.shared.status().up);

        // Polls answer; the last replicated call is 400 s old, then 960 s.
        cluster.clock.advance(Duration::from_secs(319));
        inner.poll_once().await.unwrap();
        assert!(a.shared.status().up, "within 900 + 60 s of the last replicated call");
        cluster.clock.advance(Duration::from_secs(560));
        inner.poll_once().await.unwrap();
        assert!(a.shared.status().up);
        cluster.clock.advance(SEC);
        inner.poll_once().await.unwrap();
        assert!(!a.shared.status().up);
    }

    // A new key-check version makes the next replicated fetch refetch the key
    // checks: a retired kid stops sealing (and its records stop resolving), a
    // mismatching check leaves no sealing kid (not ready), a fixed one
    // restores it.
    #[tokio::test]
    async fn a_key_check_change_is_refetched_and_moves_the_sealing_kid() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let registry = Registry::new();
        a.shared.register_metrics(&registry).unwrap();
        let granted = grant(a, HOUR).await;
        assert_eq!(granted.record.sealed[2], 1, "sealed under kid 1");
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_ready(&resolve(a, &granted.token).await);

        cluster.canister.admin_retire_kid(1).unwrap();
        assert!(a.shared.inner().poll_once().await.unwrap().requested);
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(a.shared.sealing_kid(), Some(2));
        let kids = a.shared.status().kids;
        assert_eq!((kids[0].state, kids[1].state, kids[1].sealing), ("retired", "verified", true));
        assert_eq!(resolve(a, &granted.token).await, Resolution::Invalid("retired_kid"));
        let text = gather(&registry);
        assert!(
            text.lines().any(|l| l.starts_with("imcp2_shared_key_info{")
                && l.contains("kid=\"1\"")
                && l.contains("state=\"retired\"")),
            "{text}"
        );

        let wrong = KeyCheck { kid: 2, check: vec![0xAB; 16] };
        cluster.canister.admin_set_key_check(wrong, true).unwrap();
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(a.shared.sealing_kid(), None);
        assert!(!a.shared.ready() && !a.shared.status().up);
        assert_eq!(a.shared.status().kids[1].state, "mismatch");

        let right = KeyCheck { kid: 2, check: cluster.keys.key_check(2).unwrap().to_vec() };
        cluster.canister.admin_set_key_check(right, true).unwrap();
        a.shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(a.shared.sealing_kid(), Some(2));
        assert!(a.shared.ready());
    }

    // Failing polls back off 1, 2, 4 ... 60 s and keep every bit of state: the
    // mirror keeps serving, the node stays ready, and only `up` drops.
    #[tokio::test]
    async fn failures_back_off_and_keep_the_state() {
        let cluster = TestCluster::new(1);
        let a = cluster.node(0);
        let inner = a.shared.inner();
        inner.round().await;
        inner.round().await;
        let granted = grant(a, HOUR).await;
        inner.round().await;
        assert_ready(&resolve(a, &granted.token).await);
        let before = a.shared.status();
        assert!(before.up && before.ready);

        cluster.canister.set_down(true);
        let polls = || cluster.canister.calls(method::LIST_CHANGES_NON_REPLICATED, CallMode::Query);
        inner.round().await;
        assert_eq!(polls(), 2, "the first failure");
        for pause in [1, 2, 4, 8, 16, 32, 60, 60] {
            let before = polls();
            cluster.clock.advance(Duration::from_secs(pause) - SEC);
            inner.round().await;
            assert_eq!(polls(), before, "still backing off ({pause} s)");
            cluster.clock.advance(SEC);
            inner.round().await;
            assert_eq!(polls(), before + 1, "retried after {pause} s");
        }
        let status = a.shared.status();
        assert!(!status.up && status.ready);
        assert_eq!(
            (status.cursor, status.hint, status.epoch),
            (before.cursor, before.hint, before.epoch)
        );
        assert_eq!(status.mirrored_records, 1);
        cluster.canister.reset_counters();
        assert_ready(&resolve(a, &granted.token).await);
        assert_eq!(cluster.canister.total_calls(), 0);

        cluster.canister.set_down(false);
        cluster.clock.advance(Duration::from_secs(60));
        inner.round().await;
        let status = a.shared.status();
        assert!(status.up && status.ready, "{status:?}");
    }

    // At the default idle timeout nothing is reported. Lowered to 7 days, the
    // replicated fetch learns it, activity a granularity old is flushed in
    // one batch, and a key the canister does not know is dropped.
    #[tokio::test]
    async fn touches_wait_for_an_idle_timeout_that_makes_them_matter() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let inner = a.shared.inner();
        let touches = || cluster.canister.calls(method::TOUCH_SESSIONS, CallMode::Update);
        let granted = grant(a, Duration::from_secs(20 * 86_400)).await;
        a.shared.note_activity(&a.ns, &granted.token);
        cluster.clock.advance(HOUR);
        a.shared.note_activity(&a.ns, &granted.token);
        assert_eq!(inner.flush_touches().await.unwrap(), 0);
        assert_eq!(touches(), 0);

        let idle = 7 * 86_400;
        let patch = ConfigPatch { idle_timeout_secs: Some(idle), ..ConfigPatch::default() };
        cluster.canister.admin_update_config(patch).unwrap();
        assert!(inner.poll_once().await.unwrap().requested);
        inner.replicated_fetch().await.unwrap();
        assert!(a.shared.status().touches_effective);

        let ghost = TokenPayload { sid_uuid: [0x77; 16], ..granted.token.clone() };
        a.shared.note_activity(&a.ns, &granted.token);
        cluster.clock.advance(Duration::from_secs(touch_granularity(idle)));
        a.shared.note_activity(&a.ns, &granted.token);
        a.shared.note_activity(&a.ns, &ghost);
        assert_eq!(inner.flush_touches().await.unwrap(), 2);
        assert_eq!(touches(), 1, "one batch");
        let now_s = cluster.clock.now_s();
        match inner.get_one(&granted.key, ReadMode::Replicated).await.unwrap().0 {
            Lookup::Live(record) => assert_eq!(record.last_active_at, now_s),
            other => panic!("{other:?}"),
        }

        // Nothing new to report. The ghost was dropped: noted again as just
        // consumed, it is not due (were it still tracked, its old report
        // would make it due).
        cluster.clock.advance(Duration::from_secs(touch_granularity(idle)));
        let fresh = TokenPayload { consumed_at_s: cluster.clock.now_s(), ..ghost };
        a.shared.note_activity(&a.ns, &fresh);
        assert_eq!(inner.flush_touches().await.unwrap(), 0);
        assert_eq!(touches(), 1);
    }

    /// A cluster of `nodes` on the manual pacer whose canister runs a 7-day
    /// idle timeout (touches on) and caps a namespace at `cap` sessions, every
    /// node synced.
    async fn touching_cluster(nodes: usize, cap: u64) -> TestCluster {
        let spec = ClusterSpec { nodes, pacing: Pacing::Manual, ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        let patch = ConfigPatch {
            idle_timeout_secs: Some(7 * 86_400),
            max_sessions_per_namespace: Some(cap),
            ..ConfigPatch::default()
        };
        cluster.canister.admin_update_config(patch).unwrap();
        for i in 0..nodes {
            let inner = cluster.node(i).shared.inner();
            inner.round().await;
            inner.round().await;
            assert!(cluster.node(i).shared.status().touches_effective);
        }
        cluster
    }

    // A session whose reported activity is old enough to be evicted before
    // the next periodic flush lands is reported on the loop's next round
    // (`should_report_session_activity_promptly`), not up to a minute later;
    // prompt flushes stay PROMPT_FLUSH_SPACING apart, and a recent session
    // asks for none.
    #[tokio::test]
    async fn a_session_back_after_a_long_idle_is_reported_on_the_next_round() {
        let cluster = touching_cluster(1, 1_000).await;
        let a = cluster.node(0);
        let inner = a.shared.inner();
        let touches = || cluster.canister.calls(method::TOUCH_SESSIONS, CallMode::Update);
        let first = grant(a, Duration::from_secs(20 * 86_400)).await;
        let second = grant(a, Duration::from_secs(20 * 86_400)).await;
        cluster.clock.advance(5 * HOUR);
        inner.round().await; // the periodic flush: nothing noted, nothing sent
        let before = touches();

        cluster.clock.advance(PROMPT_FLUSH_SPACING);
        a.shared.note_activity(&a.ns, &first.token);
        let noted_at = cluster.clock.now_s();
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(touches(), before + 1, "reported on the next round, not a minute later");
        match inner.get_one(&first.key, ReadMode::Replicated).await.unwrap().0 {
            Lookup::Live(record) => assert_eq!(record.last_active_at, noted_at),
            other => panic!("{other:?}"),
        }

        // The next one waits for the spacing, not for the periodic flush.
        a.shared.note_activity(&a.ns, &second.token);
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(touches(), before + 1, "within PROMPT_FLUSH_SPACING of the last flush");
        cluster.clock.advance(PROMPT_FLUSH_SPACING - SEC);
        inner.round().await;
        assert_eq!(touches(), before + 2);

        // A session due for a report, but not old enough to need a prompt
        // one (4 h: past the 3.5 h granularity, short of the 16 140 s
        // threshold), waits for the periodic flush: the flag was cleared and
        // nothing raised it again.
        let due = grant(a, Duration::from_secs(20 * 86_400)).await;
        cluster.clock.advance(4 * HOUR);
        inner.round().await; // the periodic flush, nothing due yet
        let before = touches();
        cluster.clock.advance(PROMPT_FLUSH_SPACING);
        a.shared.note_activity(&a.ns, &due.token);
        cluster.clock.advance(SEC);
        inner.round().await;
        assert_eq!(touches(), before, "no prompt flush for a session in no danger");
        cluster.clock.advance(Duration::from_secs(60));
        inner.round().await;
        assert_eq!(touches(), before + 1, "the periodic flush sends it");
    }

    // A session not reported since its sign-in is judged by its consumption
    // time, which the canister records as its first activity
    // (`consume_code`). So a code exchanged 290 s after its put does not make
    // the session look younger to the node than to the canister: just below
    // the prompt threshold by the node's count, it is not yet evictable by
    // the canister's, and the periodic flush reports it before it is.
    #[tokio::test]
    async fn a_late_exchange_does_not_make_a_session_look_younger_than_the_canister_judges_it() {
        let cluster = touching_cluster(2, 2).await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let pending = put(a, Duration::from_secs(20 * 86_400)).await;
        cluster.clock.advance(Duration::from_secs(290));
        let resumed = consume(a, pending).await;
        assert_eq!(resumed.record.last_active_at, resumed.token.consumed_at_s);
        cluster.clock.advance(SEC);
        let idle = grant(a, Duration::from_secs(20 * 86_400)).await;
        let threshold = touch_granularity(7 * 86_400) + MIN_EVICT_IDLE - 2 * CLOCK_SKEW;
        // The node's age for `resumed` reaches threshold - 1: no prompt report.
        cluster.clock.advance(Duration::from_secs(threshold - 2));
        a.shared.inner().round().await; // the periodic flush, nothing noted yet
        assert_eq!(cluster.clock.now_s() - resumed.token.consumed_at_s, threshold - 1);
        a.shared.note_activity(&a.ns, &resumed.token);
        assert!(!a.shared.inner().prompt_flush.load(Ordering::Acquire));
        let try_put = || async {
            let (_, arg) = connect(b, Duration::from_secs(20 * 86_400)).unwrap();
            b.shared.put_session(arg).await
        };
        // A timer run, whose history probe lets puts at the cap evict (the
        // canister evicts only within two purge intervals of one).
        cluster.canister.tick();
        assert!(matches!(try_put().await, Err(PutFailure::CapacityExceeded)), "not yet evictable");
        // The periodic flush lands within the interval...
        cluster.clock.advance(Duration::from_secs(60));
        a.shared.inner().round().await;
        // ...so once age alone would allow eviction, it takes the idle session.
        cluster.clock.advance(Duration::from_secs(190));
        cluster.canister.tick();
        try_put().await.expect("evicts the idle session");
        let inner = b.shared.inner();
        assert!(matches!(
            inner.get_one(&resumed.key, ReadMode::Replicated).await.unwrap().0,
            Lookup::Live(_)
        ));
        assert!(matches!(
            inner.get_one(&idle.key, ReadMode::Replicated).await.unwrap().0,
            Lookup::Deleted(_)
        ));
    }

    // At a full namespace (or store) a put evicts the session reported least
    // recently.
    // Without its prompt report, a session whose user came back after 5 hours
    // would be that one while its new activity waited for the flush; with
    // it, the put evicts the session that really is idle.
    #[tokio::test]
    async fn a_resumed_session_is_reported_before_a_put_at_the_cap_can_evict_it() {
        // Which of the two sessions a put at the cap evicts, with or without
        // node A's round after the resumed session's request.
        async fn evicted_after_resume(report_round: bool) -> (bool, bool) {
            let cluster = touching_cluster(2, 2).await;
            let (a, b) = (cluster.node(0), cluster.node(1));
            let resumed = grant(a, Duration::from_secs(20 * 86_400)).await;
            cluster.clock.advance(SEC);
            let idle = grant(a, Duration::from_secs(20 * 86_400)).await;
            cluster.clock.advance(5 * HOUR);
            a.shared.inner().round().await;
            cluster.clock.advance(PROMPT_FLUSH_SPACING);
            a.shared.note_activity(&a.ns, &resumed.token);
            if report_round {
                a.shared.inner().round().await;
            }
            cluster.canister.tick(); // a timer run's probe: the canister may evict
            put(b, Duration::from_secs(20 * 86_400)).await;
            let gone = |lookup: Lookup| match lookup {
                Lookup::Deleted(t) => {
                    assert_eq!(t.reason, imcp2_session_api::REASON_EVICTED);
                    true
                }
                Lookup::Live(_) => false,
                Lookup::Absent => panic!("absent"),
            };
            let inner = b.shared.inner();
            let resumed_gone =
                gone(inner.get_one(&resumed.key, ReadMode::Replicated).await.unwrap().0);
            let idle_gone = gone(inner.get_one(&idle.key, ReadMode::Replicated).await.unwrap().0);
            (resumed_gone, idle_gone)
        }
        assert_eq!(evicted_after_resume(false).await, (true, false), "the race, without it");
        assert_eq!(evicted_after_resume(true).await, (false, true), "the idle one goes instead");
    }

    // The status read fills the canister gauges under the attached
    // instances' labels.
    #[tokio::test]
    async fn the_status_read_fills_the_canister_gauges() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let registry = Registry::new();
        a.shared.register_metrics(&registry).unwrap();
        grant(a, HOUR).await;
        a.shared.inner().fetch_status().await.unwrap();
        let text = gather(&registry);
        assert_eq!(
            metric_value(&text, "imcp2_shared_canister_sessions{ii_instance=\"node-0\"}"),
            Some(1.0)
        );
        assert_eq!(
            metric_value(&text, "imcp2_shared_canister_events_total{event=\"consumed\"}"),
            Some(1.0)
        );
        cluster.canister.set_down(true);
        assert!(matches!(
            a.shared.inner().fetch_status().await,
            Err(StepError::Call(CallError::Transport(_)))
        ));
    }

    // A node that shares its deploys through the canister says so when the
    // canister is one from before the deploy records, which counts none: a
    // node that shares none has nothing to say of it, nor has one whose
    // canister holds them.
    #[tokio::test]
    async fn a_canister_without_deploy_records_is_told_from_one_with() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (sharing, alone) = (cluster.node(0), cluster.node(1));
        let _share = sharing.shared.deploy_share("node-0");
        let current = cluster.canister.status();
        assert_eq!(current.deploy_records, Some(0), "this canister holds them");
        let older = Status { deploy_records: None, deploy_bytes: None, ..current.clone() };
        assert!(sharing.shared.inner().lacks_deploy_records(&older));
        assert!(!sharing.shared.inner().lacks_deploy_records(&current));
        assert!(!alone.shared.inner().lacks_deploy_records(&older));
        // And the gauges follow what the canister holds.
        let registry = Registry::new();
        sharing.shared.register_metrics(&registry).unwrap();
        sharing.shared.inner().fetch_status().await.unwrap();
        let text = gather(&registry);
        assert_eq!(metric_value(&text, "imcp2_shared_canister_deploy_records"), Some(0.0));
        assert_eq!(
            metric_value(&text, "imcp2_shared_canister_events_total{event=\"deploy_stored\"}"),
            Some(0.0)
        );
    }

    // Housekeeping drops from the adopted index the sessions the server's
    // cache lost on its own, and keeps the others.
    #[tokio::test]
    async fn housekeeping_prunes_the_adopted_index() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let (kept, evicted) = (grant(a, HOUR).await, grant(a, HOUR).await);
        assert_ready(&resolve(a, &kept.token).await);
        assert_ready(&resolve(a, &evicted.token).await);
        assert_eq!(a.shared.status().adopted_sessions, 2);
        a.ids.remove_session(&evicted.sid).await;
        a.shared.inner().housekeeping().await;
        assert_eq!(a.shared.status().adopted_sessions, 1);
        assert!(a.shared.inner().mirror.is_adopted(&kept.key));
        // Its token still works: it is adopted again.
        assert_ready(&resolve(a, &evicted.token).await);
        assert_eq!(a.shared.status().adopted_sessions, 2);
    }

    // A node the canister does not authorize says so from its first attempt
    // (its replicated calls are rejected, a free query tells why) and is
    // never ready. A ready node removed from the allow-list goes unready once
    // the update path confirms what its next poll said (the poll asks for the
    // replicated fetch), and comes back once listed again.
    #[tokio::test]
    async fn a_refused_identity_is_not_ready() {
        let spec = ClusterSpec { nodes: 2, unauthorized: vec![1], ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        let stranger = cluster.node(1);
        stranger.shared.inner().round().await;
        let status = stranger.shared.status();
        assert!(status.identity_refused && !status.ready && status.sealing_kid.is_none());
        let probes = cluster.canister.calls(method::GET_SESSIONS_NON_REPLICATED, CallMode::Query);
        assert_eq!(probes, 1);

        let a = cluster.node(0);
        let inner = a.shared.inner();
        inner.round().await;
        inner.round().await;
        assert!(a.shared.ready());
        let nobody = ConfigPatch { authorized: Some(vec![]), ..ConfigPatch::default() };
        cluster.canister.admin_update_config(nobody).unwrap();
        assert_eq!(inner.poll_once().await, Err(StepError::Unauthorized));
        assert!(a.shared.ready(), "one replica's word");
        cluster.canister.reset_counters();
        cluster.clock.advance(Duration::from_secs(30));
        inner.round().await;
        assert_eq!(cluster.canister.calls(method::LIST_CHANGES, CallMode::Replicated), 1);
        let status = a.shared.status();
        assert!(status.identity_refused && !status.ready);

        let back = ConfigPatch { authorized: Some(vec![a.principal]), ..ConfigPatch::default() };
        cluster.canister.admin_update_config(back).unwrap();
        inner.poll_once().await.unwrap();
        assert!(a.shared.ready());
    }

    // A replica answering `Unauthorized` to this node's queries (a lie: the
    // update path keeps answering) neither drains the node nor stops it from
    // serving and sealing; its polls only ask for the replicated fetch, which
    // succeeds.
    #[tokio::test]
    async fn a_lying_replica_cannot_refuse_a_nodes_identity() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let granted = grant(a, HOUR).await;
        b.shared.inner().poll_once().await.unwrap();
        let liar = b.principal;
        cluster.canister.set_query_hook(move |caller, reply| {
            if *caller != liar {
                return;
            }
            match reply {
                QueryReply::ListChanges { reply, .. } => *reply = Err(unauthorized()),
                QueryReply::GetSessions { reply, .. } => *reply = Err(unauthorized()),
                QueryReply::GetDeployRecords { reply, .. } => *reply = Err(unauthorized()),
            }
        });
        let inner = b.shared.inner();
        assert_eq!(inner.poll_once().await, Err(StepError::Unauthorized));
        let status = b.shared.status();
        assert!(status.ready && !status.identity_refused);
        assert_ready(&resolve(b, &granted.token).await);
        let other = grant(a, HOUR).await;
        assert_ready(&resolve(b, &other.token).await);
        assert!(b.shared.seal(Purpose::Code, b"ctx", b"x", Nonce::Random).is_ok());

        cluster.canister.reset_counters();
        cluster.clock.advance(Duration::from_secs(30));
        inner.round().await;
        assert_eq!(cluster.canister.calls(method::LIST_CHANGES, CallMode::Replicated), 1);
        assert!(b.shared.ready() && !b.shared.status().identity_refused);
    }

    // With a lowered idle timeout, a session whose grant expires before its
    // idle deadline could ever pass is not reported: no touch can move
    // anything for it.
    #[tokio::test]
    async fn no_touch_is_sent_for_a_session_its_grant_ends_first() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let inner = a.shared.inner();
        let idle = 7 * 86_400;
        let patch = ConfigPatch { idle_timeout_secs: Some(idle), ..ConfigPatch::default() };
        cluster.canister.admin_update_config(patch).unwrap();
        inner.replicated_fetch().await.unwrap();
        assert!(a.shared.status().touches_effective);

        let short = grant(a, Duration::from_secs(2 * 86_400)).await;
        let long = grant(a, Duration::from_secs(20 * 86_400)).await;
        a.shared.note_activity(&a.ns, &short.token);
        a.shared.note_activity(&a.ns, &long.token);
        cluster.clock.advance(Duration::from_secs(touch_granularity(idle)));
        a.shared.note_activity(&a.ns, &short.token);
        a.shared.note_activity(&a.ns, &long.token);
        cluster.canister.reset_counters();
        assert_eq!(inner.flush_touches().await.unwrap(), 1, "only the long session");
        assert_eq!(cluster.canister.calls(method::TOUCH_SESSIONS, CallMode::Update), 1);
    }

    // A frozen canister rejects every call, queries included: `up` drops once
    // no query has answered for `UP_QUERY_WINDOW`, while the node stays ready.
    // (An update path that fails while queries answer drops `up` after 360 s:
    // see `a_backward_clock_step_does_not_hide_a_failing_update_path`.)
    #[tokio::test]
    async fn a_frozen_canister_is_not_up_but_the_node_stays_ready() {
        let cluster = TestCluster::new(1);
        let a = cluster.node(0);
        let inner = a.shared.inner();
        inner.round().await;
        inner.round().await;
        inner.round().await;
        assert!(a.shared.status().up);

        cluster.canister.set_frozen(true);
        cluster.clock.advance(Duration::from_secs(20));
        inner.round().await;
        assert!(a.shared.status().up, "the last query answered 20 s ago");
        cluster.clock.advance(UP_QUERY_WINDOW);
        inner.round().await;
        let status = a.shared.status();
        assert!(!status.up && status.ready, "{status:?}");
        assert_eq!(status.last_query_ok_s_ago, Some(20 + UP_QUERY_WINDOW.as_secs()));

        cluster.canister.set_frozen(false);
        cluster.clock.advance(Duration::from_secs(60));
        inner.round().await;
        assert!(a.shared.status().up);

        cluster.canister.set_frozen(false);
        cluster.clock.advance(Duration::from_secs(60));
        inner.round().await;
        assert!(a.shared.status().up);
    }

    // The loop itself: started once however often asked, it brings the node
    // up on its own, and stops when the last attachment is released (and can
    // be started again for a new one).
    #[tokio::test]
    async fn the_loop_runs_until_the_last_attachment_is_released() {
        let spec = ClusterSpec {
            configure: |cfg| cfg.poll_interval = Duration::from_millis(5),
            ..ClusterSpec::default()
        };
        let cluster = TestCluster::with_spec(spec);
        let a = cluster.node(0);
        a.shared.ensure_started();
        a.shared.ensure_started();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !a.shared.ready() {
            assert!(tokio::time::Instant::now() < deadline, "the loop did not sync");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(a.shared.status().loop_running);

        let extra = a.shared.attach(a.ns, a.ids.clone(), "extra");
        a.attachment.release();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(a.shared.is_running(), "one attachment is left");
        extra.clone().release();
        extra.release();
        assert!(a.shared.stopped_within(Duration::from_secs(10)).await);
        assert!(!a.shared.status().loop_running);

        let again = a.shared.attach(a.ns, a.ids.clone(), "again");
        a.shared.ensure_started();
        assert!(a.shared.is_running());
        drop(again);
        assert!(a.shared.stopped_within(Duration::from_secs(10)).await);
    }
}
