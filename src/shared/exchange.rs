//! The per-node cache and budget of the token exchange: what stands between
//! `/oauth/token` and the canister's `consume_code` (design record §7, `token` step 3, and §6.7).
//!
//! A code's exchange is the one canister call a client can make this node pay
//! for again and again (a token request is unauthenticated beyond the code and
//! its PKCE verifier, and clients do retry), so it is bounded per code:
//!
//! - **Single flight.** Concurrent requests for one code share one *logical
//!   exchange* and its result ([`SingleFlight`]).
//! - **Definite outcomes are cached** for [`CACHE_TTL`]: a token, or a refusal
//!   (`invalid_grant`). A replay is answered with no call at all, the same
//!   token included: it was sealed with a synthetic nonce, and the canister's
//!   consume is idempotent per exchange id anyway.
//! - **One logical exchange** is up to three attempts, starting at
//!   [`ATTEMPT_OFFSETS`] (0, 1 and 2 s), all within [`EXCHANGE_DEADLINE`]
//!   (8 s, or the configured `token_call_deadline`): a token request then
//!   answers within the time clients wait, and a short canister hiccup is
//!   ridden out inside one request.
//! - **Transient failures are not cached.** After a logical exchange that got
//!   no definite outcome, another may start only [`EXCHANGE_SPACING`] (2 s)
//!   later, and at most [`MAX_LOGICAL_EXCHANGES`] (3) per code per node;
//!   otherwise the request is told the exchange is unavailable (503).
//!
//! The caller checks the code's expiry, its client and PKCE before coming
//! here, so only a code this node would honour reaches the cache, and the
//! [`CACHE_TTL`] outlives every such code ([`CODE_TTL`] plus clock skew).
//!
//! **Bounded in time, too.** An entry may hold an access token this node
//! issued, a bearer credential. The request path drops entries past
//! [`CACHE_TTL`] whenever a token request reaches the node, and the sync
//! loop's housekeeping drops them on a quiet node as well
//! ([`ExchangeCache::sweep`]), so while the loop runs an issued token leaves
//! this node's memory within about seven minutes, whatever the traffic.
//!
//! Two time sources, for two jobs. The cache's ages (expiry, spacing) read the
//! shared-mode [`Clock`], so tests that move one mock clock for several nodes
//! move them too; an age stamped in the future (the clock stepped back since)
//! is taken as stamped now, so a step keeps neither an entry nor a spacing
//! for its size. The pacing of one exchange in flight (when to retry, when to
//! give up) reads a monotonic [`Pacer`], which a wall-clock step cannot
//! stretch, and which tests replace to run the schedule without waiting.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use imcp2_session_api::{ConsumeCodeError, ConsumeCodeErrorCase, CLOCK_SKEW, CODE_TTL};

use super::clock::Clock;
use super::mirror::{lock, SingleFlight};

/// When each attempt of one logical exchange may start, from the exchange's
/// start: an attempt starts at its offset, or at once if the one before it
/// failed later than that.
pub(crate) const ATTEMPT_OFFSETS: [Duration; 3] =
    [Duration::ZERO, Duration::from_secs(1), Duration::from_secs(2)];

/// The most one logical exchange takes, attempts and waits included, unless
/// [`ExchangeCache::with_deadline`] sets another (`SharedSessionsConfig`'s
/// `token_call_deadline`, whose default this is). An attempt still running
/// then is abandoned (the canister may still consume: the next exchange, with
/// the same exchange id, gets the same record).
pub(crate) const EXCHANGE_DEADLINE: Duration = Duration::from_secs(8);

/// The least time between the end of a logical exchange that failed and the
/// start of the next one for the same code.
pub(crate) const EXCHANGE_SPACING: Duration = Duration::from_secs(2);

/// The most logical exchanges this node starts for one code.
pub(crate) const MAX_LOGICAL_EXCHANGES: u32 = 3;

/// How long an entry is kept after it is created. Past it no request may still
/// carry the code: a code is honoured until `issued_at + CODE_TTL +
/// CLOCK_SKEW` by the clock of a node that may be up to `CLOCK_SKEW` behind the
/// issuer, and this outlasts both. Equal to the canister's `ABANDON_AFTER`.
pub(crate) const CACHE_TTL: Duration = Duration::from_secs(360);

/// The most codes the cache tracks; at the cap the oldest entry is forgotten
/// (a forgotten code only costs a repeat of its idempotent exchange).
pub(crate) const CACHE_CAP: usize = 10_000;

/// [`ExchangeUnavailable::reason`] when the deadline cut the exchange short.
pub(crate) const REASON_DEADLINE: &str = "deadline";
/// [`ExchangeUnavailable::reason`] when a logical exchange just failed and the
/// next may not start yet.
pub(crate) const REASON_SPACING: &str = "spacing";
/// [`ExchangeUnavailable::reason`] when every logical exchange of the code has
/// been spent.
pub(crate) const REASON_BUDGET: &str = "budget";

const _: () = {
    // Every attempt can start before the deadline.
    assert!(ATTEMPT_OFFSETS[2].as_nanos() < EXCHANGE_DEADLINE.as_nanos());
    // An entry outlives every code a node still honours.
    assert!(CODE_TTL + 2 * CLOCK_SKEW <= CACHE_TTL.as_secs());
};

/// What one attempt at the exchange (one `consume_code` call and what follows
/// from its reply) came to.
pub(crate) enum Attempt {
    /// An answer that holds for good: cached and replayed.
    Definite(ExchangeOutcome),
    /// No answer (a transport error, a timeout, an unexpected canister error):
    /// worth another attempt, never cached. The reason is a metric label.
    Transient(&'static str),
}

/// The definite result of exchanging a code.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ExchangeOutcome {
    /// The access token, and its `expires_in` as computed at the exchange (a
    /// replay within [`CACHE_TTL`] repeats it; the value is advisory, the
    /// token itself dies with its grant).
    Token { access_token: String, expires_in: u64 },
    /// The code will never yield a token: `invalid_grant`.
    Refused(Refusal),
}

impl fmt::Debug for ExchangeOutcome {
    /// The access token is a bearer credential: never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token { expires_in, .. } => f
                .debug_struct("Token")
                .field("access_token", &"<redacted>")
                .field("expires_in", expires_in)
                .finish(),
            Self::Refused(refusal) => f.debug_tuple("Refused").field(refusal).finish(),
        }
    }
}

/// Why a code will never yield a token (each an `invalid_grant`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Already exchanged under another verifier, not stored, or the proof does
    /// not match: from the client's side, a code that is unknown or used.
    UnknownOrUsed,
    /// The canister's consume window is over.
    CodeExpired,
    /// The session was deleted before its code was exchanged.
    SessionEnded,
}

impl Refusal {
    /// The refusal a `consume_code` error stands for, or `None` for an error
    /// that says nothing definite about the code (unauthorized, invalid
    /// argument, or a case this release does not know), which is answered 503
    /// and may be retried.
    pub(crate) fn from_consume_error(err: &ConsumeCodeError) -> Option<Self> {
        use ConsumeCodeErrorCase as Case;
        match err.err_case? {
            Case::AlreadyConsumed | Case::NotFound | Case::BadProof => Some(Self::UnknownOrUsed),
            Case::CodeExpired => Some(Self::CodeExpired),
            Case::Deleted => Some(Self::SessionEnded),
            Case::Unauthorized | Case::InvalidArgument => None,
        }
    }

    /// The `error_description` of the `invalid_grant` answer.
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::UnknownOrUsed => "unknown or used code",
            Self::CodeExpired => "code expired",
            Self::SessionEnded => "session ended",
        }
    }
}

/// The exchange could not be done now: answered 503 with `Retry-After`, never
/// `invalid_grant`, since the code may well be good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExchangeUnavailable {
    /// Why, as a metric label: the last attempt's transient reason,
    /// [`REASON_DEADLINE`], [`REASON_SPACING`] or [`REASON_BUDGET`].
    pub(crate) reason: &'static str,
}

/// Monotonic time for pacing work in flight: when to retry, when to give up.
pub(crate) trait Pacer: Send + Sync + 'static {
    /// Time since a fixed, arbitrary origin.
    fn elapsed(&self) -> Duration;

    /// Completes once [`Self::elapsed`] reaches `at`.
    fn sleep_until(&self, at: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// The production [`Pacer`]: tokio's timer.
pub(crate) struct TokioPacer {
    origin: tokio::time::Instant,
}

impl TokioPacer {
    /// A pacer whose origin is now.
    pub(crate) fn new() -> Self {
        Self { origin: tokio::time::Instant::now() }
    }
}

impl Pacer for TokioPacer {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }

    fn sleep_until(&self, at: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        match self.origin.checked_add(at) {
            Some(deadline) => Box::pin(tokio::time::sleep_until(deadline)),
            // Beyond the representable future: never.
            None => Box::pin(std::future::pending()),
        }
    }
}

/// The per-node token-exchange cache. See the [module docs](self).
pub(crate) struct ExchangeCache {
    clock: Arc<dyn Clock>,
    pacer: Arc<dyn Pacer>,
    /// The bound on one logical exchange ([`EXCHANGE_DEADLINE`] by default).
    deadline: Duration,
    entries: Mutex<Entries>,
    flights: SingleFlight<[u8; 16], Result<ExchangeOutcome, ExchangeUnavailable>>,
}

impl ExchangeCache {
    /// An empty cache whose ages read `clock`, paced by tokio's timer.
    #[cfg(test)]
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_parts(clock, Arc::new(TokioPacer::new()), CACHE_CAP)
    }

    /// An empty cache with the given pacer and cap: tests run the schedule on a
    /// manual pacer, and fill a small cache.
    pub(crate) fn with_parts(clock: Arc<dyn Clock>, pacer: Arc<dyn Pacer>, cap: usize) -> Self {
        Self {
            clock,
            pacer,
            deadline: EXCHANGE_DEADLINE,
            entries: Mutex::new(Entries {
                cap: cap.max(1),
                by_code: HashMap::new(),
                order: BTreeSet::new(),
            }),
            flights: SingleFlight::new(),
        }
    }

    /// This cache with logical exchanges bounded by `deadline` instead of
    /// [`EXCHANGE_DEADLINE`]: the embedder's `token_call_deadline`, which is
    /// how long a token request may wait for the canister. Below the last
    /// [`ATTEMPT_OFFSETS`] entry, the later attempts never start.
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// The bound on one logical exchange.
    #[cfg(test)]
    pub(crate) fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Exchange the code `code_id`: answer from the cache, or join the logical
    /// exchange in flight for it, or run one with `attempt`, as the
    /// [module docs](self) lay out.
    ///
    /// `attempt` makes one attempt (the `consume_code` call and the sealing of
    /// a token from its record) and says whether its result is definite. It
    /// runs only in the request that leads the exchange; a request that joins
    /// one in flight never calls its own, unless the leader is cancelled, in
    /// which case it takes over.
    pub(crate) async fn exchange<F, Fut>(
        &self,
        code_id: [u8; 16],
        attempt: F,
    ) -> Result<ExchangeOutcome, ExchangeUnavailable>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Attempt>,
    {
        // Only a cached outcome answers outside the flight. The budget and the
        // spacing are judged by the leader, inside it: an exchange in flight has
        // already been counted, and a request arriving while the code's last
        // allowed exchange runs must share that exchange, not be refused for
        // the budget it is spending.
        let cached = lock(&self.entries).cached(&code_id, self.clock.now_ns());
        if let Some(outcome) = cached {
            return Ok(outcome);
        }
        self.flights.run(code_id, || self.lead(code_id, attempt)).await
    }

    /// The leader's part: check again (a flight that landed between the check
    /// above and this one has updated the entry), spend one logical exchange of
    /// the budget unless it is spent or too soon after a failure, run it, and
    /// record what it came to.
    async fn lead<F, Fut>(
        &self,
        code_id: [u8; 16],
        mut attempt: F,
    ) -> Result<ExchangeOutcome, ExchangeUnavailable>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Attempt>,
    {
        let answered = lock(&self.entries).admit(&code_id, self.clock.now_ns());
        if let Some(answer) = answered {
            return answer;
        }
        // A leader cancelled from here on has spent its exchange but recorded no
        // failure, so a waiter that takes over may start the next at once.
        let result = self.logical_exchange(&mut attempt).await;
        lock(&self.entries).record(code_id, self.clock.now_ns(), &result);
        result.map_err(|reason| ExchangeUnavailable { reason })
    }

    /// One logical exchange: attempts at [`ATTEMPT_OFFSETS`] until one is
    /// definite, all within the cache's deadline ([`EXCHANGE_DEADLINE`] by
    /// default). `Err` carries why it failed.
    async fn logical_exchange<F, Fut>(
        &self,
        attempt: &mut F,
    ) -> Result<ExchangeOutcome, &'static str>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Attempt>,
    {
        let start = self.pacer.elapsed();
        let deadline = start.saturating_add(self.deadline);
        let mut failure = REASON_DEADLINE;
        for offset in ATTEMPT_OFFSETS {
            let at = start.saturating_add(offset);
            if self.pacer.elapsed() < at {
                self.pacer.sleep_until(at).await;
            }
            // An attempt that failed right at the deadline leaves no time for
            // another: starting one would put a canister call on the wire (the
            // biased select below polls it first) that nobody waits for.
            if self.pacer.elapsed() >= deadline {
                return Err(failure);
            }
            let outcome = tokio::select! {
                biased;
                outcome = attempt() => outcome,
                () = self.pacer.sleep_until(deadline) => return Err(REASON_DEADLINE),
            };
            match outcome {
                Attempt::Definite(outcome) => return Ok(outcome),
                Attempt::Transient(reason) => failure = reason,
            }
        }
        Err(failure)
    }

    /// Drop every entry at least [`CACHE_TTL`] old, as the request path does
    /// on each token request, but whether or not one comes: the sync loop's
    /// housekeeping calls this every `HOUSEKEEPING_INTERVAL` (60 s), so that
    /// an access token this node issued does not stay in its memory, on a
    /// node no further token request reaches, until the process ends. Returns
    /// how many entries went.
    ///
    /// **The bound.** An entry is created when its code's first logical
    /// exchange starts (its token is stored when that exchange lands, within
    /// the exchange deadline) and goes at the first sweep at which it is at
    /// least `CACHE_TTL` old. Housekeeping runs at the first round at least
    /// `HOUSEKEEPING_INTERVAL` after the previous one ended, so sweeps are
    /// that far apart plus the loop's delays (one `poll_interval`, the
    /// round's canister calls before housekeeping, each bounded by the call
    /// timeout, and the previous housekeeping's own run). An issued token
    /// therefore stays in memory at most `CACHE_TTL + HOUSEKEEPING_INTERVAL`
    /// (420 s) after its entry was created, plus those delays: about seven
    /// minutes. This holds while the sync loop runs: housekeeping sweeps once
    /// the initial sync is done, and the loop sweeps on the same cadence
    /// before it (`Inner::round`, from the first round that holds the key
    /// checks). One delay is longer: a whole-feed replicated fetch (a start's
    /// initial sync, or a resync after a snapshot load) runs in the round
    /// before the sweep, about 2 s per page of 1000 stored sessions. The
    /// request path's own expiry applies regardless. After a backward clock
    /// step, `CACHE_TTL` counts from the first sweep or request that notices
    /// it (`Entries::reanchor`).
    ///
    /// **Exchanges in flight.** The sweep touches only the entries, never the
    /// single flights: a request in flight keeps its flight, later requests
    /// for the code still join it, and every one of them gets its outcome. If
    /// the flight's entry is swept meanwhile (which takes a code exchanged
    /// for `CACHE_TTL`, longer than any node honours one), the flight's
    /// leader records its outcome into a new entry, as the request path's
    /// expiry already allows (`Entries::record`).
    pub(crate) fn sweep(&self) -> usize {
        lock(&self.entries).expire(self.clock.now_ns())
    }

    /// How many codes the cache tracks.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        lock(&self.entries).by_code.len()
    }
}

/// The cache's entries, oldest first in `order`.
struct Entries {
    cap: usize,
    by_code: HashMap<[u8; 16], Entry>,
    /// `(created_ns, code_id)` of every entry.
    order: BTreeSet<(u64, [u8; 16])>,
}

/// What this node knows of one code's exchange.
struct Entry {
    created_ns: u64,
    /// The definite outcome, once there is one.
    outcome: Option<ExchangeOutcome>,
    /// Logical exchanges started.
    exchanges: u32,
    /// When the last logical exchange ended without a definite outcome.
    failed_ns: Option<u64>,
}

impl Entries {
    /// The cached definite outcome for `code_id`, if any.
    fn cached(&mut self, code_id: &[u8; 16], now_ns: u64) -> Option<ExchangeOutcome> {
        self.expire(now_ns);
        self.by_code.get(code_id).and_then(|entry| entry.outcome.clone())
    }

    /// What to answer for `code_id` without an exchange, if anything: its
    /// cached outcome, or why no logical exchange may start now. `None` means
    /// one may, and it is then counted as started.
    fn admit(
        &mut self,
        code_id: &[u8; 16],
        now_ns: u64,
    ) -> Option<Result<ExchangeOutcome, ExchangeUnavailable>> {
        self.expire(now_ns);
        let Some(entry) = self.by_code.get_mut(code_id) else {
            self.insert(*code_id, now_ns, None, None);
            return None;
        };
        if let Some(outcome) = &entry.outcome {
            return Some(Ok(outcome.clone()));
        }
        if entry.exchanges >= MAX_LOGICAL_EXCHANGES {
            return Some(Err(ExchangeUnavailable { reason: REASON_BUDGET }));
        }
        // A failure stamped in the future (the clock stepped back since) is
        // taken as failed now: the spacing then lasts its 2 s, not the step.
        if let Some(failed) = entry.failed_ns.as_mut() {
            *failed = (*failed).min(now_ns);
        }
        if entry.failed_ns.is_some_and(|failed| since(failed, now_ns) < EXCHANGE_SPACING) {
            return Some(Err(ExchangeUnavailable { reason: REASON_SPACING }));
        }
        entry.exchanges += 1;
        None
    }

    /// Record what a logical exchange of `code_id` came to. An entry forgotten
    /// meanwhile (aged out or evicted) is created again, so the outcome is
    /// still cached and the failure still spaced.
    fn record(
        &mut self,
        code_id: [u8; 16],
        now_ns: u64,
        result: &Result<ExchangeOutcome, &'static str>,
    ) {
        let (outcome, failed_ns) = match result {
            Ok(outcome) => (Some(outcome.clone()), None),
            Err(_) => (None, Some(now_ns)),
        };
        match self.by_code.get_mut(&code_id) {
            Some(entry) => {
                if outcome.is_some() {
                    entry.outcome = outcome;
                } else {
                    entry.failed_ns = failed_ns;
                }
            }
            None => {
                self.expire(now_ns);
                self.insert(code_id, now_ns, outcome, failed_ns);
            }
        }
    }

    /// Add a new entry with one logical exchange counted, forgetting the
    /// oldest entries at the cap.
    fn insert(
        &mut self,
        code_id: [u8; 16],
        now_ns: u64,
        outcome: Option<ExchangeOutcome>,
        failed_ns: Option<u64>,
    ) {
        while self.by_code.len() >= self.cap {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            self.by_code.remove(&oldest);
        }
        self.order.insert((now_ns, code_id));
        self.by_code
            .insert(code_id, Entry { created_ns: now_ns, outcome, exchanges: 1, failed_ns });
    }

    /// Forget every entry at least [`CACHE_TTL`] old; how many went. An entry
    /// created in the future (the clock stepped back since) is first taken as
    /// created now ([`Self::reanchor`]).
    fn expire(&mut self, now_ns: u64) -> usize {
        self.reanchor(now_ns);
        let mut forgotten = 0;
        while let Some(&(created_ns, code_id)) = self.order.first() {
            if since(created_ns, now_ns) < CACHE_TTL {
                break;
            }
            self.order.pop_first();
            if self.by_code.get(&code_id).is_some_and(|entry| entry.created_ns == created_ns) {
                self.by_code.remove(&code_id);
                forgotten += 1;
            }
        }
        forgotten
    }

    /// Move every entry created in the future (the clock stepped back since)
    /// to now, so it lives [`CACHE_TTL`] from now: left in the future, its age
    /// would read 0 until the clock caught up, keeping it (and the token it
    /// may hold) for as long as the step. The newest entries are the future
    /// ones, so this costs one look at the newest when there are none.
    ///
    /// The entry may then go before this node stops honouring its code (the
    /// stepped clock reads the code as younger than it is), which the
    /// [`CACHE_TTL`] otherwise rules out. That costs only a repeat of the
    /// exchange: the canister answers a consumed code by its exchange id, with
    /// the same record, so the replay gets the same token.
    fn reanchor(&mut self, now_ns: u64) {
        while let Some(&(created_ns, code_id)) = self.order.last() {
            if created_ns <= now_ns {
                break;
            }
            self.order.pop_last();
            if let Some(entry) = self.by_code.get_mut(&code_id) {
                if entry.created_ns == created_ns {
                    entry.created_ns = now_ns;
                    self.order.insert((now_ns, code_id));
                }
            }
        }
    }
}

/// The time from `then_ns` to `now_ns`, zero if the clock stepped back.
fn since(then_ns: u64, now_ns: u64) -> Duration {
    Duration::from_nanos(now_ns.saturating_sub(then_ns))
}

/// A [`Pacer`] that moves only when told, in step with a [`MockClock`]: one
/// [`ManualPacer::advance`] moves both, so a test drives the exchange schedule
/// and the cache's ages together. Time must be moved through the pacer, not the
/// clock alone, or sleepers are not woken.
///
/// [`MockClock`]: super::clock::MockClock
#[cfg(test)]
pub(crate) struct ManualPacer {
    clock: super::clock::MockClock,
    origin_ns: u64,
    sleepers: Mutex<Vec<std::task::Waker>>,
}

#[cfg(test)]
impl ManualPacer {
    /// A pacer whose origin is `clock`'s current time.
    pub(crate) fn new(clock: super::clock::MockClock) -> Self {
        let origin_ns = clock.now_ns();
        Self { clock, origin_ns, sleepers: Mutex::new(Vec::new()) }
    }

    /// Move the clock forward by `by` and wake every sleeper to check its time.
    pub(crate) fn advance(&self, by: Duration) {
        self.clock.advance(by);
        let sleepers = std::mem::take(&mut *lock(&self.sleepers));
        for sleeper in sleepers {
            sleeper.wake();
        }
    }
}

#[cfg(test)]
impl Pacer for ManualPacer {
    fn elapsed(&self) -> Duration {
        since(self.origin_ns, self.clock.now_ns())
    }

    fn sleep_until(&self, at: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::poll_fn(move |cx| {
            // Checked under the sleepers' lock, which `advance` takes after
            // moving the clock: a sleeper either sees the new time or is woken.
            let mut sleepers = lock(&self.sleepers);
            if self.elapsed() >= at {
                std::task::Poll::Ready(())
            } else {
                sleepers.push(cx.waker().clone());
                std::task::Poll::Pending
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;
    use tokio::task::JoinHandle;

    use super::super::clock::MockClock;
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const SEC: Duration = Duration::from_secs(1);

    fn token(n: u8) -> ExchangeOutcome {
        ExchangeOutcome::Token { access_token: format!("imcp2_at1.{n}"), expires_in: 3_600 }
    }

    type Outcome = Result<ExchangeOutcome, ExchangeUnavailable>;

    /// A cache on a manual pacer and mock clock, counting attempts.
    struct Rig {
        pacer: Arc<ManualPacer>,
        cache: Arc<ExchangeCache>,
        attempts: Arc<AtomicUsize>,
    }

    impl Rig {
        fn new() -> Self {
            Self::with_cap(CACHE_CAP)
        }

        fn with_cap(cap: usize) -> Self {
            Self::build(cap, EXCHANGE_DEADLINE)
        }

        /// A rig whose logical exchanges may run for `deadline`, so a test can
        /// move time a long way while one is in flight.
        fn with_deadline(deadline: Duration) -> Self {
            Self::build(CACHE_CAP, deadline)
        }

        fn build(cap: usize, deadline: Duration) -> Self {
            let clock = MockClock::new();
            let pacer = Arc::new(ManualPacer::new(clock.clone()));
            let cache = ExchangeCache::with_parts(Arc::new(clock), pacer.clone(), cap)
                .with_deadline(deadline);
            Self { pacer, cache: Arc::new(cache), attempts: Arc::new(AtomicUsize::new(0)) }
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }

        /// Exchange `code` with attempts that each answer `answer(n)` (n = the
        /// attempt's number in this rig, from 1), counted.
        async fn exchange<A>(&self, code: u8, answer: A) -> Outcome
        where
            A: Fn(usize) -> Attempt,
        {
            let attempts = self.attempts.clone();
            self.cache
                .exchange([code; 16], move || {
                    let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(answer(n))
                })
                .await
        }

        /// As [`Self::exchange`], in a task of its own, with attempts that run
        /// `attempt(n)` to completion.
        fn spawn<A, Fut>(&self, code: u8, attempt: A) -> JoinHandle<Outcome>
        where
            A: Fn(usize) -> Fut + Send + 'static,
            Fut: Future<Output = Attempt> + Send + 'static,
        {
            let (cache, attempts) = (self.cache.clone(), self.attempts.clone());
            tokio::spawn(async move {
                cache
                    .exchange([code; 16], move || {
                        attempt(attempts.fetch_add(1, Ordering::SeqCst) + 1)
                    })
                    .await
            })
        }

        /// Fail one whole logical exchange of `code` (three transient
        /// attempts), leaving the clock at its end.
        async fn fail_once(&self, code: u8) {
            let task = self.spawn(code, |_| async { Attempt::Transient("transport") });
            settle().await;
            self.pacer.advance(2 * SEC);
            settle().await;
            assert_eq!(task.await.unwrap(), Err(ExchangeUnavailable { reason: "transport" }));
        }
    }

    /// Let every spawned task run until it waits on something.
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_cached_outcome_is_replayed_without_an_attempt() {
        let rig = Rig::new();
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 1);
        for _ in 0..3 {
            let replay = rig.exchange(1, |_| Attempt::Definite(token(9))).await;
            assert_eq!(replay, Ok(token(1)), "the first token, every time");
        }
        assert_eq!(rig.attempts(), 1);

        // A refusal is just as definite.
        let refused = ExchangeOutcome::Refused(Refusal::UnknownOrUsed);
        assert_eq!(
            rig.exchange(2, |_| Attempt::Definite(refused.clone())).await,
            Ok(refused.clone())
        );
        assert_eq!(rig.exchange(2, |_| Attempt::Definite(token(2))).await, Ok(refused));
        assert_eq!(rig.attempts(), 2);
    }

    #[tokio::test]
    async fn concurrent_requests_make_one_logical_exchange() {
        let rig = Rig::new();
        let gate = Arc::new(Notify::new());
        let requests: Vec<_> = (0..10)
            .map(|_| {
                let gate = gate.clone();
                rig.spawn(1, move |_| {
                    let gate = gate.clone();
                    async move {
                        gate.notified().await;
                        Attempt::Definite(token(1))
                    }
                })
            })
            .collect();
        settle().await;
        assert_eq!(rig.attempts(), 1, "one attempt in flight for all ten");
        gate.notify_one();
        for request in requests {
            assert_eq!(request.await.unwrap(), Ok(token(1)));
        }
        assert_eq!(rig.attempts(), 1);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(2))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 1);
    }

    // Requests that overlap a failing exchange share its failure too: one
    // logical exchange (three attempts) for all of them, and one budget slot.
    #[tokio::test]
    async fn concurrent_requests_share_a_failed_exchange() {
        let rig = Rig::new();
        let requests: Vec<_> =
            (0..5).map(|_| rig.spawn(1, |_| async { Attempt::Transient("transport") })).collect();
        settle().await;
        rig.pacer.advance(2 * SEC);
        settle().await;
        for request in requests {
            assert_eq!(request.await.unwrap(), Err(ExchangeUnavailable { reason: "transport" }));
        }
        assert_eq!(rig.attempts(), 3);

        // Two more logical exchanges remain for the code: the five requests
        // spent one between them.
        for _ in 1..MAX_LOGICAL_EXCHANGES {
            rig.pacer.advance(EXCHANGE_SPACING);
            rig.fail_once(1).await;
        }
        rig.pacer.advance(EXCHANGE_SPACING);
        let spent = rig.exchange(1, |_| Attempt::Definite(token(1))).await;
        assert_eq!(spent, Err(ExchangeUnavailable { reason: REASON_BUDGET }));
        assert_eq!(rig.attempts(), 9);
    }

    // The code's last allowed exchange is shared like any other: a request that
    // arrives while it runs waits for it instead of being refused for the very
    // budget that exchange is spending.
    #[tokio::test]
    async fn requests_join_the_last_allowed_exchange() {
        let rig = Rig::new();
        for _ in 1..MAX_LOGICAL_EXCHANGES {
            rig.fail_once(1).await;
            rig.pacer.advance(EXCHANGE_SPACING);
        }
        assert_eq!(rig.attempts(), 6);
        let gate = Arc::new(Notify::new());
        let leader = {
            let gate = gate.clone();
            rig.spawn(1, move |_| {
                let gate = gate.clone();
                async move {
                    gate.notified().await;
                    Attempt::Definite(token(1))
                }
            })
        };
        settle().await;
        let joiners: Vec<_> =
            (0..3).map(|_| rig.spawn(1, |_| async { Attempt::Definite(token(9)) })).collect();
        settle().await;
        assert!(joiners.iter().all(|joiner| !joiner.is_finished()), "they wait for it");
        gate.notify_one();
        assert_eq!(leader.await.unwrap(), Ok(token(1)));
        for joiner in joiners {
            assert_eq!(joiner.await.unwrap(), Ok(token(1)));
        }
        assert_eq!(rig.attempts(), 7);
    }

    // An attempt that fails exactly at the deadline is the last: no attempt is
    // started (no call is put on the wire) once the deadline has passed.
    #[tokio::test]
    async fn no_attempt_starts_at_the_deadline() {
        let rig = Rig::new();
        let pacer = rig.pacer.clone();
        let task = rig.spawn(1, move |_| {
            let pacer = pacer.clone();
            async move {
                pacer.sleep_until(EXCHANGE_DEADLINE).await;
                Attempt::Transient("timeout")
            }
        });
        settle().await;
        rig.pacer.advance(EXCHANGE_DEADLINE);
        settle().await;
        assert_eq!(task.await.unwrap(), Err(ExchangeUnavailable { reason: "timeout" }));
        assert_eq!(rig.attempts(), 1);
    }

    // Attempts start at 0, 1 and 2 s; the exchange fails with the last
    // attempt's reason, and the failure is not cached as an outcome.
    #[tokio::test]
    async fn attempts_follow_the_schedule_and_transient_failures_are_not_cached() {
        let rig = Rig::new();
        let started = Arc::new(Mutex::new(Vec::new()));
        let task = {
            let (pacer, started) = (rig.pacer.clone(), started.clone());
            rig.spawn(1, move |n| {
                lock(&started).push(pacer.elapsed());
                async move { Attempt::Transient(if n < 3 { "timeout" } else { "transport" }) }
            })
        };
        settle().await;
        assert_eq!(rig.attempts(), 1);
        rig.pacer.advance(SEC - MS);
        settle().await;
        assert_eq!(rig.attempts(), 1, "not before its offset");
        rig.pacer.advance(MS);
        settle().await;
        assert_eq!(rig.attempts(), 2);
        rig.pacer.advance(SEC);
        settle().await;
        assert_eq!(task.await.unwrap(), Err(ExchangeUnavailable { reason: "transport" }));
        assert_eq!(*lock(&started), vec![Duration::ZERO, SEC, 2 * SEC]);

        rig.pacer.advance(EXCHANGE_SPACING);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 4);
    }

    #[tokio::test]
    async fn a_definite_answer_on_a_retry_ends_the_exchange() {
        let rig = Rig::new();
        let task = rig.spawn(1, |n| async move {
            if n == 1 {
                Attempt::Transient("timeout")
            } else {
                Attempt::Definite(token(1))
            }
        });
        settle().await;
        rig.pacer.advance(SEC);
        settle().await;
        assert_eq!(task.await.unwrap(), Ok(token(1)));
        assert_eq!(rig.attempts(), 2);
        rig.pacer.advance(10 * SEC);
        assert_eq!(rig.exchange(1, |_| Attempt::Transient("unused")).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 2);
    }

    #[tokio::test]
    async fn a_new_logical_exchange_waits_two_seconds_after_a_failure() {
        let rig = Rig::new();
        rig.fail_once(1).await;
        assert_eq!(rig.attempts(), 3);

        rig.pacer.advance(EXCHANGE_SPACING - MS);
        let early = rig.exchange(1, |_| Attempt::Definite(token(1))).await;
        assert_eq!(early, Err(ExchangeUnavailable { reason: REASON_SPACING }));
        assert_eq!(rig.attempts(), 3, "no attempt for a refused start");

        rig.pacer.advance(MS);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 4);
    }

    #[tokio::test]
    async fn a_code_gets_at_most_three_logical_exchanges_per_node() {
        let rig = Rig::new();
        for round in 1..=MAX_LOGICAL_EXCHANGES as usize {
            rig.fail_once(1).await;
            assert_eq!(rig.attempts(), 3 * round);
            rig.pacer.advance(EXCHANGE_SPACING);
        }
        let spent = rig.exchange(1, |_| Attempt::Definite(token(1))).await;
        assert_eq!(spent, Err(ExchangeUnavailable { reason: REASON_BUDGET }));
        assert_eq!(rig.attempts(), 9);

        // Another code has a budget of its own.
        assert_eq!(rig.exchange(2, |_| Attempt::Definite(token(2))).await, Ok(token(2)));
        assert_eq!(rig.attempts(), 10);
    }

    #[tokio::test]
    async fn the_deadline_cuts_a_hanging_attempt() {
        let rig = Rig::new();
        let task = rig.spawn(1, |_| std::future::pending::<Attempt>());
        settle().await;
        rig.pacer.advance(EXCHANGE_DEADLINE - MS);
        settle().await;
        assert!(!task.is_finished());
        rig.pacer.advance(MS);
        settle().await;
        assert_eq!(task.await.unwrap(), Err(ExchangeUnavailable { reason: REASON_DEADLINE }));
        assert_eq!(rig.attempts(), 1, "a hanging first attempt is the only one");
    }

    // An attempt that fails late starts the next one at once (its offset has
    // passed), and the deadline still holds for that one.
    #[tokio::test]
    async fn a_late_failure_leaves_the_next_attempt_only_until_the_deadline() {
        let rig = Rig::new();
        let pacer = rig.pacer.clone();
        let started = Arc::new(Mutex::new(Vec::new()));
        let task = {
            let started = started.clone();
            rig.spawn(1, move |n| {
                let pacer = pacer.clone();
                lock(&started).push(pacer.elapsed());
                async move {
                    if n == 1 {
                        pacer.sleep_until(Duration::from_millis(7_500)).await;
                        Attempt::Transient("timeout")
                    } else {
                        std::future::pending().await
                    }
                }
            })
        };
        settle().await;
        rig.pacer.advance(Duration::from_millis(7_500));
        settle().await;
        assert_eq!(rig.attempts(), 2);
        rig.pacer.advance(Duration::from_millis(499));
        settle().await;
        assert!(!task.is_finished());
        rig.pacer.advance(MS);
        settle().await;
        assert_eq!(task.await.unwrap(), Err(ExchangeUnavailable { reason: REASON_DEADLINE }));
        assert_eq!(*lock(&started), vec![Duration::ZERO, Duration::from_millis(7_500)]);
    }

    #[tokio::test]
    async fn entries_are_forgotten_after_the_ttl() {
        let rig = Rig::new();
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        rig.pacer.advance(CACHE_TTL - MS);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(2))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 1);
        rig.pacer.advance(MS);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(2))).await, Ok(token(2)));
        assert_eq!(rig.attempts(), 2);

        // A spent budget is forgotten with its entry, too.
        for _ in 0..MAX_LOGICAL_EXCHANGES {
            rig.fail_once(3).await;
            rig.pacer.advance(EXCHANGE_SPACING);
        }
        rig.pacer.advance(CACHE_TTL);
        assert_eq!(rig.exchange(3, |_| Attempt::Definite(token(3))).await, Ok(token(3)));
    }

    // A quiet node forgets what it exchanged: once CACHE_TTL has passed with
    // no further token request, the sweep the sync loop's housekeeping runs
    // leaves the cache empty (issued tokens, refusals and spent budgets
    // alike), without an attempt.
    #[tokio::test]
    async fn a_sweep_empties_the_cache_once_the_ttl_has_passed() {
        let rig = Rig::new();
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        let refused = ExchangeOutcome::Refused(Refusal::CodeExpired);
        assert_eq!(rig.exchange(2, |_| Attempt::Definite(refused.clone())).await, Ok(refused));
        rig.fail_once(3).await;
        assert_eq!(rig.cache.len(), 3);
        assert_eq!(rig.cache.sweep(), 0);

        // Every entry was created at 0; the failed exchange left the clock at 2 s.
        rig.pacer.advance(CACHE_TTL - 2 * SEC - MS);
        assert_eq!(rig.cache.sweep(), 0, "not before the ttl");
        assert_eq!(rig.cache.len(), 3);
        rig.pacer.advance(MS);
        assert_eq!(rig.cache.sweep(), 3);
        assert_eq!(rig.cache.len(), 0);
        assert_eq!(rig.attempts(), 5, "the sweep makes no attempt");
    }

    // The sweep leaves an exchange in flight alone. Its entry may go (it is
    // CACHE_TTL old), but its flight stays: a request arriving meanwhile
    // joins it instead of starting another, both get its token, and the
    // token is cached afresh for replays.
    #[tokio::test]
    async fn a_sweep_leaves_an_exchange_in_flight_to_land() {
        let rig = Rig::with_deadline(2 * CACHE_TTL);
        let gate = Arc::new(Notify::new());
        let leader = {
            let gate = gate.clone();
            rig.spawn(1, move |_| {
                let gate = gate.clone();
                async move {
                    gate.notified().await;
                    Attempt::Definite(token(1))
                }
            })
        };
        settle().await;
        rig.pacer.advance(CACHE_TTL);
        settle().await;
        assert_eq!(rig.cache.sweep(), 1);
        assert_eq!(rig.cache.len(), 0);

        let joiner = rig.spawn(1, |_| async { Attempt::Definite(token(9)) });
        settle().await;
        assert!(!leader.is_finished() && !joiner.is_finished(), "both wait for the flight");
        gate.notify_one();
        assert_eq!(leader.await.unwrap(), Ok(token(1)));
        assert_eq!(joiner.await.unwrap(), Ok(token(1)));
        assert_eq!(rig.attempts(), 1);
        assert_eq!(rig.cache.len(), 1);
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(9))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 1);
    }

    // The clock steps back an hour after two exchanges, one with a token, one
    // that failed. The entries live CACHE_TTL from when the step is noticed,
    // not that plus the hour (they would read 0 s old until the clock caught
    // up), and the failure's spacing lasts its 2 s from then.
    #[test]
    fn a_backward_clock_step_holds_an_entry_no_longer_than_its_ttl() {
        let ns = |duration: Duration| u64::try_from(duration.as_nanos()).unwrap();
        let mut entries = Entries { cap: 10, by_code: HashMap::new(), order: BTreeSet::new() };
        let before = ns(Duration::from_secs(10_000));
        assert_eq!(entries.admit(&[1; 16], before), None);
        entries.record([1; 16], before, &Ok(token(1)));
        assert_eq!(entries.admit(&[2; 16], before), None);
        entries.record([2; 16], before, &Err("transport"));

        let after = before - ns(Duration::from_secs(3_600));
        let spacing = Some(Err(ExchangeUnavailable { reason: REASON_SPACING }));
        assert_eq!(entries.admit(&[2; 16], after), spacing);
        assert_eq!(entries.admit(&[2; 16], after + ns(EXCHANGE_SPACING) - 1), spacing);
        assert_eq!(entries.admit(&[2; 16], after + ns(EXCHANGE_SPACING)), None);

        assert_eq!(entries.cached(&[1; 16], after + ns(CACHE_TTL) - 1), Some(token(1)));
        assert_eq!(entries.expire(after + ns(CACHE_TTL)), 2);
        assert!(entries.by_code.is_empty() && entries.order.is_empty());
    }

    #[tokio::test]
    async fn the_cache_forgets_its_oldest_code_at_the_cap() {
        let rig = Rig::with_cap(3);
        for code in 1..=3 {
            rig.exchange(code, |_| Attempt::Definite(token(code))).await.unwrap();
            rig.pacer.advance(SEC);
        }
        rig.exchange(4, |_| Attempt::Definite(token(4))).await.unwrap();
        assert_eq!(rig.cache.len(), 3);
        assert_eq!(rig.attempts(), 4);
        for code in 2..=4 {
            assert_eq!(rig.exchange(code, |_| Attempt::Definite(token(0))).await, Ok(token(code)));
        }
        assert_eq!(rig.attempts(), 4);
        // The oldest was forgotten: its exchange runs again.
        assert_eq!(rig.exchange(1, |_| Attempt::Definite(token(1))).await, Ok(token(1)));
        assert_eq!(rig.attempts(), 5);
    }

    // A request cancelled while leading the exchange (the client hung up) hands
    // it over to a request still waiting, which runs its own attempt at once.
    #[tokio::test]
    async fn a_waiting_request_takes_over_from_a_cancelled_leader() {
        let rig = Rig::new();
        let leader = rig.spawn(1, |_| std::future::pending::<Attempt>());
        settle().await;
        let waiter = rig.spawn(1, |_| async { Attempt::Definite(token(1)) });
        settle().await;
        assert!(!waiter.is_finished());
        assert_eq!(rig.attempts(), 1);
        leader.abort();
        settle().await;
        assert_eq!(waiter.await.unwrap(), Ok(token(1)));
        assert_eq!(rig.attempts(), 2);
    }

    #[test]
    fn consume_errors_map_to_refusals_or_to_nothing_definite() {
        use ConsumeCodeErrorCase as C;
        let refusal = |case| Refusal::from_consume_error(&ConsumeCodeError::of(case));
        for case in [C::AlreadyConsumed, C::NotFound, C::BadProof] {
            assert_eq!(refusal(case), Some(Refusal::UnknownOrUsed));
        }
        assert_eq!(refusal(C::CodeExpired), Some(Refusal::CodeExpired));
        assert_eq!(refusal(C::Deleted), Some(Refusal::SessionEnded));
        for case in [C::Unauthorized, C::InvalidArgument] {
            assert_eq!(refusal(case), None, "{case:?}");
        }
        // A case a newer canister added, which this release decodes as `None`.
        let unknown = ConsumeCodeError { err_code: 99, err_case: None, err_str: "new".into() };
        assert_eq!(Refusal::from_consume_error(&unknown), None);
        assert_eq!(Refusal::UnknownOrUsed.description(), "unknown or used code");
        assert_eq!(Refusal::CodeExpired.description(), "code expired");
        assert_eq!(Refusal::SessionEnded.description(), "session ended");
    }

    #[test]
    fn debug_never_shows_the_token() {
        let shown = format!("{:?}", token(7));
        assert!(!shown.contains("imcp2_at1"), "{shown}");
        assert!(shown.contains("<redacted>") && shown.contains("3600"), "{shown}");
        let refused = format!("{:?}", ExchangeOutcome::Refused(Refusal::CodeExpired));
        assert_eq!(refused, "Refused(CodeExpired)");
    }

    // Request handlers run on a multi-threaded runtime: the exchange (and the
    // single flight inside it) must stay `Send` across its awaits.
    #[test]
    fn an_exchange_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let cache = ExchangeCache::new(Arc::new(MockClock::new()));
        let exchange = cache.exchange([0; 16], || async { Attempt::Transient("unused") });
        assert_send(&exchange);
    }

    // The production cache: the first attempt starts at once, with no timer.
    #[tokio::test]
    async fn the_production_cache_exchanges_on_the_runtime_timer() {
        let cache = ExchangeCache::new(Arc::new(MockClock::new()));
        let first = cache.exchange([1; 16], || async { Attempt::Definite(token(1)) }).await;
        assert_eq!(first, Ok(token(1)));
        let replay = cache.exchange([1; 16], || async { Attempt::Definite(token(2)) }).await;
        assert_eq!(replay, Ok(token(1)));
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn the_tokio_pacer_measures_and_sleeps_on_the_runtime_clock() {
        let pacer = TokioPacer::new();
        let before = pacer.elapsed();
        pacer.sleep_until(before + MS).await;
        assert!(pacer.elapsed() >= before + MS);
        // Already past: completes at once.
        tokio::time::timeout(SEC, pacer.sleep_until(Duration::ZERO)).await.unwrap();
    }
}
