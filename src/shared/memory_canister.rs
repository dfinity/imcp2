//! `MemoryCanister`: the session canister in process, for tests (test builds
//! only).
//!
//! It runs the canister's real state machine
//! ([`imcp2_session_canister::State`]) over a `VectorMemory`, so every rule
//! of the canister (access control, idempotent puts and consumes, the change
//! feed, purges, restore detection) holds here exactly as in the wasm, and
//! [`Backend::memory`](super::backend::Backend::memory) reaches it through the
//! same Candid bytes as the real client. Around it sit what a test needs to
//! stage the network and the operator: fault injection, lagging and lying
//! queries, snapshots, upgrades, the purge timer, and call counters.
//!
//! # How to use it in a test
//!
//! ```text
//! let clock = MockClock::new(); // shared by the canister and every node
//! let (a, b) = (test_principal(1), test_principal(2));
//! // Authorizes the two nodes and publishes the key checks of the keyring.
//! let canister = MemoryCanister::for_nodes(&clock, &[a, b], &keys);
//! let node_a = Backend::memory(&canister, a); // calls as `a`, over Candid
//! let metrics = SharedMetrics::new();
//!
//! // Stage the network: the next consume (by anyone) gets no answer.
//! canister.fail_next(method::CONSUME_CODE, None, 1, CallError::Transport("cut".into()));
//! let lost = node_a.consume_code(&metrics, arg.clone()).await; // Err(Transport), unexecuted
//! let record = node_a.consume_code(&metrics, arg).await??; // the canister's answer
//! assert_eq!(canister.calls(method::CONSUME_CODE, CallMode::Update), 2);
//!
//! // Stage replicas: queries now lie to node A (replicated reads never do).
//! canister.set_query_hook(move |caller, reply| {
//!     if let (true, QueryReply::GetSessions { reply: Ok(ok), .. }) = (*caller == a, reply) {
//!         ok.items.iter_mut().for_each(|item| *item = Lookup::Absent);
//!     }
//! });
//!
//! // Stage the operator and the timer.
//! let snapshot = canister.snapshot();
//! clock.advance(Duration::from_secs(400));
//! canister.tick(); // one run of the purge timer
//! canister.load_snapshot(snapshot);
//! canister.tick(); // detects the load: a new epoch
//! assert_ne!(canister.status().epoch, 0);
//! ```
//!
//! # Threads and memory
//!
//! `VectorMemory` is not `Send`, so the state lives on a dedicated OS thread,
//! and every handle talks to it over a channel. [`MemoryCanister::call`] gets
//! its reply over a tokio oneshot, so no tokio worker blocks while a message
//! executes; the test controls (`tick`, `status`, `admin_*`, ...) are plain
//! blocking functions, which is harmless (the thread never waits on tokio) and
//! keeps tests free of `.await` noise. Clones are handles to the same
//! canister; the thread ends when the last handle is dropped.
//!
//! **Each canister costs about 128 MiB**: `State` gives each of its 16 stable
//! structures its own 8 MiB bucket, zero-filled. A snapshot and a frozen query
//! view are deep copies of the same size. Tests run in parallel, so keep
//! canisters and copies few per test.
//!
//! # Time
//!
//! Each message executes at the shared [`MockClock`]'s time when it reaches
//! the thread, so the tests' clock is the canister's clock.
//!
//! # Restores
//!
//! The double follows the wasm's restore convention (see
//! `Env::canister_version` and `State::check_restore` in the canister crate):
//! every message carries the restore counter the double last installed or
//! checked, which equals the state's own watermark, so no message ever
//! detects anything. [`MemoryCanister::load_snapshot`] rewinds the memory (and
//! with it the watermark) and marks a load as pending; the next
//! [`MemoryCanister::tick`] plays the wasm timer's history probe and applies it
//! with a counter that only ever grows, so the epoch moves to a value never
//! used before and the idle floor rises to now.
//!
//! # Faults
//!
//! Set at runtime, shared by every handle, deterministic, and never applied to
//! the test controls:
//!
//! - [`set_down`](MemoryCanister::set_down): every call fails with a transport
//!   error, unexecuted (an outage; a stopped canister really answers with a
//!   reject, which `fail_next` can stage);
//! - [`set_frozen`](MemoryCanister::set_frozen): every call is rejected
//!   unexecuted, queries included, as the IC rejects calls to a canister out
//!   of cycles (IC0207, `CanisterOutOfCycles`);
//! - [`set_updates_rejected`](MemoryCanister::set_updates_rejected): updates
//!   and replicated reads are rejected unexecuted; queries still answer;
//! - [`fail_next`](MemoryCanister::fail_next): the next `n` matching calls fail
//!   with the given error, unexecuted;
//! - [`drop_next_response`](MemoryCanister::drop_next_response): the call
//!   executes, then its caller gets a transport error;
//! - [`hold_next_response`](MemoryCanister::hold_next_response): the call
//!   executes, then its reply waits until the test releases it (stage what
//!   happens in between, deterministically);
//! - [`set_delay`](MemoryCanister::set_delay): every reply (failures included)
//!   reaches its caller this much real time later; the message itself
//!   executes at once, so a call that times out meanwhile still took effect;
//! - lagging queries ([`freeze_query_view`](MemoryCanister::freeze_query_view)):
//!   queries are answered from a copy of the state taken then;
//! - lying queries ([`set_query_hook`](MemoryCanister::set_query_hook)): a hook
//!   may rewrite any query's decoded reply before it is encoded.
//!
//! Replicated reads and updates always execute on the live state and are never
//! shown to the hook, as consensus would guarantee.
//!
//! As on the IC, an update (or replicated read) from a caller the method would
//! refuse is rejected by the canister's `inspect_message` before it runs (see
//! the backend's module docs), and an update method cannot be called as a
//! query.
//!
//! # Counters
//!
//! Every call attempted through [`MemoryCanister::call`] is counted, per method
//! and mode and per caller, **including those a fault failed**: what a node
//! tried to spend is what tests bound ("zero canister calls", "at most one
//! logical exchange"). The test controls are not counted.

use std::cell::RefCell;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use candid::{CandidType, Principal};
use imcp2_session_api::{
    ConfigPatch, ConfigResult, DeployKey, GetDeployRecordsArg, GetDeployRecordsResult,
    GetKeyChecksArg, GetSessionsArg, GetSessionsResult, GetStatusArg, InstallArg, Key, KeyCheck,
    KeyChecksResult, ListChangesArg, ListChangesResult, PurgeFilter, PurgeJobResult, Status,
    TouchSessionsArg,
};
use imcp2_session_canister::{Env, State, VectorMemory};
use serde::de::DeserializeOwned;
use tokio::sync::oneshot;

use super::backend::{method, CallError};
use super::clock::{Clock, MockClock};
use super::keys::SealingKeys;
use super::metrics::CallMode;
use super::mirror::lock;

/// The restore counter the double installs with (any value works: it only
/// has to match what the following messages carry).
const FIRST_WATERMARK: u64 = 1;

/// The `n` of [`test_principal`] the default controller is.
const DEFAULT_CONTROLLER: u8 = 0xC0;

/// The cycle balance `get_status` reports.
const CYCLE_BALANCE: u128 = 10_000_000_000_000;

/// A bound on the purge steps of one [`MemoryCanister::tick`]: each step that
/// reports more work has spent its whole budget, so only a state machine bug
/// could reach it.
const MAX_TICK_STEPS: usize = 100_000;

/// A distinct, non-anonymous principal per `n`: node and operator identities
/// for tests.
pub(crate) fn test_principal(n: u8) -> Principal {
    Principal::from_slice(&[n; 10])
}

/// A query's reply, decoded, as [`MemoryCanister::set_query_hook`] may rewrite
/// it before it is encoded and sent: forge tombstones or absences, drop or
/// invent changes, move the epoch or the head. The queries are the hint
/// twins, `get_sessions_non_replicated`, `list_changes_non_replicated` and
/// `get_deploy_records_non_replicated`.
pub(crate) enum QueryReply<'a> {
    GetSessions {
        keys: &'a [Key],
        reply: &'a mut GetSessionsResult,
    },
    ListChanges {
        arg: &'a ListChangesArg,
        reply: &'a mut ListChangesResult,
    },
    GetDeployRecords {
        #[allow(dead_code)] // For a hook that lies about some keys only.
        keys: &'a [DeployKey],
        reply: &'a mut GetDeployRecordsResult,
    },
}

/// A lying-query hook: called with the caller and the reply of each query.
type QueryHook = Arc<dyn Fn(&Principal, QueryReply<'_>) + Send + Sync>;

/// A snapshot taken by [`MemoryCanister::snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotId(usize);

/// The session canister in process. See the [module docs](self).
#[derive(Clone)]
pub(crate) struct MemoryCanister {
    shared: Arc<Shared>,
}

/// What every handle shares.
struct Shared {
    /// Work for the canister's thread.
    jobs: mpsc::Sender<Job>,
    controller: Principal,
    faults: Mutex<Faults>,
    counters: Mutex<Counters>,
}

/// Something to run on the canister's thread.
type Job = Box<dyn FnOnce(&mut Actor) + Send>;

impl MemoryCanister {
    /// A canister installed with `install` (`InstallArg::Init`), whose only
    /// controller is `controller`, executing at `clock`'s time. Panics if the
    /// install is refused (an invalid patch).
    pub(crate) fn new(clock: &MockClock, install: ConfigPatch, controller: Principal) -> Self {
        let (jobs, inbox) = mpsc::channel::<Job>();
        let (installed_tx, installed) = mpsc::channel();
        let clock = clock.clone();
        let spawned = std::thread::Builder::new().name("memory-canister".into()).spawn(move || {
            match Actor::install(clock, install, controller) {
                Ok(mut actor) => {
                    let _ = installed_tx.send(Ok(()));
                    while let Ok(job) = inbox.recv() {
                        job(&mut actor);
                    }
                }
                Err(err) => {
                    let _ = installed_tx.send(Err(err));
                }
            }
        });
        if let Err(err) = spawned {
            panic!("MemoryCanister: cannot spawn its thread: {err}");
        }
        match installed.recv() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("MemoryCanister: the install was refused: {err}"),
            Err(_) => panic!("MemoryCanister: its thread died during the install"),
        }
        let shared =
            Shared { jobs, controller, faults: Mutex::default(), counters: Mutex::default() };
        Self { shared: Arc::new(shared) }
    }

    /// What almost every test needs: a canister authorizing exactly `nodes`,
    /// with the key checks of every kid of `keys` published, so each of them
    /// is `Verified` on a node holding that keyring. The controller is
    /// [`MemoryCanister::controller`].
    pub(crate) fn for_nodes(clock: &MockClock, nodes: &[Principal], keys: &SealingKeys) -> Self {
        let install = ConfigPatch { authorized: Some(nodes.to_vec()), ..ConfigPatch::default() };
        let canister = Self::new(clock, install, test_principal(DEFAULT_CONTROLLER));
        canister.publish_key_checks(keys);
        canister
    }

    /// The canister's controller: the caller the `admin_*` controls use, and
    /// the one that may read `get_status` and `get_key_checks` unauthorized.
    pub(crate) fn controller(&self) -> Principal {
        self.shared.controller
    }

    // ---- The wire -------------------------------------------------------------------------

    /// One call as `caller`: `arg` is the Candid argument, the reply is the
    /// Candid result. Counted, then subject to the faults, then executed on
    /// the canister's thread (see the [module docs](self)). Serves the seven
    /// methods a node calls; the `admin_*` methods are the controls below.
    pub(crate) async fn call(
        &self,
        caller: Principal,
        method: &'static str,
        mode: CallMode,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, CallError> {
        lock(&self.shared.counters).count(caller, method, mode);
        let admission = lock(&self.shared.faults).admit(method, mode);
        let result = match admission.verdict {
            Err(err) => Err(err),
            Ok(lose_response) => {
                let executed = self.execute(caller, method, mode, arg, admission.hook).await;
                if let Some(gate) = admission.held {
                    gate.executed.notify_one();
                    gate.released.notified().await;
                }
                if lose_response {
                    Err(CallError::Transport("injected: the response was lost".into()))
                } else {
                    executed
                }
            }
        };
        if !admission.delay.is_zero() {
            tokio::time::sleep(admission.delay).await;
        }
        result
    }

    async fn execute(
        &self,
        caller: Principal,
        method: &'static str,
        mode: CallMode,
        arg: Vec<u8>,
        hook: Option<QueryHook>,
    ) -> Result<Vec<u8>, CallError> {
        let (reply, answer) = oneshot::channel();
        let job: Job = Box::new(move |actor| {
            let _ = reply.send(actor.execute(caller, method, mode, &arg, hook.as_ref()));
        });
        if self.shared.jobs.send(job).is_err() {
            return Err(stopped());
        }
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }

    // ---- Faults ---------------------------------------------------------------------------

    /// While `down`, every call fails with a transport error, unexecuted.
    pub(crate) fn set_down(&self, down: bool) {
        lock(&self.shared.faults).down = down;
    }

    /// While `frozen` (out of cycles), every call is rejected, unexecuted,
    /// queries included: the IC answers a frozen canister's queries with
    /// `CanisterOutOfCycles` too.
    pub(crate) fn set_frozen(&self, frozen: bool) {
        lock(&self.shared.faults).frozen = frozen;
    }

    /// While `rejected`, updates and replicated reads are rejected,
    /// unexecuted; queries still answer: an update path that fails while
    /// queries work.
    pub(crate) fn set_updates_rejected(&self, rejected: bool) {
        lock(&self.shared.faults).updates_rejected = rejected;
    }

    /// The next `n` calls to `method` (any, if `None`) in `mode` (any, if
    /// `None`) fail with `error`, unexecuted. Rules queue up: a call is failed
    /// by the oldest rule that matches it. A call the outage or the freeze
    /// already fails uses up no rule.
    pub(crate) fn fail_next(
        &self,
        method: impl Into<Option<&'static str>>,
        mode: impl Into<Option<CallMode>>,
        n: u32,
        error: CallError,
    ) {
        if n > 0 {
            let rule = FailRule { method: method.into(), mode: mode.into(), remaining: n, error };
            lock(&self.shared.faults).fail_next.push(rule);
        }
    }

    /// The next `n` calls to `method` (in any mode) execute, then their caller
    /// gets a transport error, as if the response was lost on the way.
    pub(crate) fn drop_next_response(&self, method: &'static str, n: u32) {
        if n > 0 {
            lock(&self.shared.faults).lost_responses.push((method, n));
        }
    }

    /// The next call to `method` in `mode` executes at once, then its reply is
    /// held until the returned [`HeldResponse`] is released (or dropped): a
    /// test can stage what happens between a message's execution and its
    /// caller's reading of the answer (a snapshot load, a resync). Rules queue
    /// up like [`MemoryCanister::fail_next`]'s; a call that a fault fails
    /// unexecuted uses up none.
    pub(crate) fn hold_next_response(&self, method: &'static str, mode: CallMode) -> HeldResponse {
        let gate = Arc::new(Gate::default());
        lock(&self.shared.faults).held.push((method, mode, gate.clone()));
        HeldResponse(gate)
    }

    /// Every reply reaches its caller `delay` (real time) late; zero turns
    /// this off.
    pub(crate) fn set_delay(&self, delay: Duration) {
        lock(&self.shared.faults).delay = delay;
    }

    /// Lie in queries: `hook` sees the caller and the decoded reply of every
    /// query (never of a replicated read or an update) and may rewrite it.
    /// Replaces any previous hook. It runs on the canister's thread, so it
    /// must not call the canister's controls (they would wait for that
    /// thread).
    pub(crate) fn set_query_hook(
        &self,
        hook: impl Fn(&Principal, QueryReply<'_>) + Send + Sync + 'static,
    ) {
        lock(&self.shared.faults).query_hook = Some(Arc::new(hook));
    }

    /// Stop lying in queries.
    pub(crate) fn clear_query_hook(&self) {
        lock(&self.shared.faults).query_hook = None;
    }

    /// Clear every fault set through the handles (the query view, which lives
    /// with the state, is thawed by [`MemoryCanister::thaw_query_view`]).
    pub(crate) fn clear_faults(&self) {
        *lock(&self.shared.faults) = Faults::default();
    }

    /// From now until [`MemoryCanister::thaw_query_view`], queries are
    /// answered from a copy of the state as it is now: a replica that lags.
    /// Replicated reads and updates keep seeing the live state. Costs a deep
    /// copy of the memory.
    pub(crate) fn freeze_query_view(&self) {
        self.run(|actor| actor.query_view = Some(Replica::copy_of(&actor.live.memory)));
    }

    /// Queries see the live state again.
    pub(crate) fn thaw_query_view(&self) {
        self.run(|actor| actor.query_view = None);
    }

    // ---- Counters -------------------------------------------------------------------------

    /// Calls attempted to `method` in `mode`.
    pub(crate) fn calls(&self, method: &str, mode: CallMode) -> u64 {
        lock(&self.shared.counters).by_method.get(method).map_or(0, |modes| modes[slot(mode)])
    }

    /// Calls attempted by `caller`.
    pub(crate) fn calls_by(&self, caller: Principal) -> u64 {
        lock(&self.shared.counters).by_caller.get(&caller).copied().unwrap_or(0)
    }

    /// Every call attempted.
    pub(crate) fn total_calls(&self) -> u64 {
        lock(&self.shared.counters).total
    }

    /// Calls attempted through consensus (updates and replicated reads): the
    /// ones the canister pays cycles for.
    pub(crate) fn paid_calls(&self) -> u64 {
        lock(&self.shared.counters)
            .by_method
            .values()
            .map(|modes| modes[slot(CallMode::Replicated)] + modes[slot(CallMode::Update)])
            .sum()
    }

    /// Forget every count.
    pub(crate) fn reset_counters(&self) {
        *lock(&self.shared.counters) = Counters::default();
    }

    // ---- Test controls --------------------------------------------------------------------
    //
    // The operator's and the timer's side: run on the state directly, as the
    // controller, never counted and never faulted.

    /// `admin_update_config` as the controller. Unlike the wasm it schedules
    /// no timer run: call [`MemoryCanister::tick`] for that.
    pub(crate) fn admin_update_config(&self, patch: ConfigPatch) -> ConfigResult {
        self.run(move |actor| {
            let env = actor.admin_env();
            actor.live.state.admin_update_config(&env, patch)
        })
    }

    /// `admin_set_key_check` as the controller.
    pub(crate) fn admin_set_key_check(&self, check: KeyCheck, replace: bool) -> KeyChecksResult {
        self.run(move |actor| {
            let env = actor.admin_env();
            actor.live.state.admin_set_key_check(&env, check, replace)
        })
    }

    /// Publish the key check of every kid of `keys`, replacing a different
    /// one already published for the kid. Panics if the canister refuses one
    /// (a retired kid).
    pub(crate) fn publish_key_checks(&self, keys: &SealingKeys) {
        for kid in keys.kids() {
            let Some(check) = keys.key_check(kid) else { continue };
            let published = self.admin_set_key_check(KeyCheck { kid, check: check.to_vec() }, true);
            if let Err(err) = published {
                panic!("MemoryCanister: publishing the key check of kid {kid}: {err}");
            }
        }
    }

    /// `admin_retire_kid` as the controller.
    pub(crate) fn admin_retire_kid(&self, kid: u8) -> KeyChecksResult {
        self.run(move |actor| {
            let env = actor.admin_env();
            actor.live.state.admin_retire_kid(&env, kid)
        })
    }

    /// `admin_purge_sessions` as the controller. The purge itself runs in
    /// [`MemoryCanister::tick`].
    pub(crate) fn admin_purge_sessions(&self, filter: PurgeFilter) -> PurgeJobResult {
        self.run(move |actor| {
            let env = actor.admin_env();
            actor.live.state.admin_purge_sessions(&env, filter)
        })
    }

    /// The live state's `get_status`, as the controller.
    pub(crate) fn status(&self) -> Status {
        let status = self.run(|actor| {
            let env = actor.admin_env();
            actor.live.state.get_status(&env)
        });
        status.unwrap_or_else(|err| panic!("MemoryCanister: get_status as the controller: {err}"))
    }

    /// An upgrade: `post_upgrade(Upgrade(patch))` over the same memory, as the
    /// wasm does after an install in upgrade mode. On `Err` (an invalid patch)
    /// the previous state stays, as a trap in `post_upgrade` keeps the previous
    /// module.
    pub(crate) fn upgrade(&self, patch: Option<ConfigPatch>) -> Result<(), String> {
        self.run(move |actor| actor.upgrade(patch))
    }

    /// One run of the purge timer: first the history probe (which applies a
    /// pending snapshot load), then `purge_step` until it reports no more due
    /// work. Returns the budget units the steps spent.
    pub(crate) fn tick(&self) -> u64 {
        self.run(Actor::tick).unwrap_or_else(|err| panic!("MemoryCanister: tick: {err}"))
    }

    /// A deep copy of the stable memory, to load later. Costs as much memory
    /// as the canister.
    pub(crate) fn snapshot(&self) -> SnapshotId {
        self.run(Actor::snapshot)
    }

    /// `icp canister snapshot restore`: the state becomes the snapshot's (a deep
    /// copy of it, so it can be loaded again), and the next
    /// [`MemoryCanister::tick`] detects the load. Panics on an id this
    /// canister did not hand out.
    pub(crate) fn load_snapshot(&self, id: SnapshotId) {
        self.run(move |actor| actor.load_snapshot(id))
            .unwrap_or_else(|err| panic!("MemoryCanister: load_snapshot: {err}"));
    }

    /// Run `job` on the canister's thread and wait for its result.
    fn run<R: Send + 'static>(&self, job: impl FnOnce(&mut Actor) -> R + Send + 'static) -> R {
        let (reply, answer) = mpsc::channel();
        let sent = self.shared.jobs.send(Box::new(move |actor: &mut Actor| {
            let _ = reply.send(job(actor));
        }));
        match sent.ok().and_then(|()| answer.recv().ok()) {
            Some(result) => result,
            None => panic!("MemoryCanister: its thread has stopped (a panic in the state?)"),
        }
    }
}

/// The error of a call the canister's thread could not take.
fn stopped() -> CallError {
    CallError::Transport("the memory canister's thread has stopped".into())
}

// ---- Faults ----------------------------------------------------------------------------------

#[derive(Default)]
struct Faults {
    down: bool,
    frozen: bool,
    updates_rejected: bool,
    fail_next: Vec<FailRule>,
    /// `(method, remaining)`.
    lost_responses: Vec<(&'static str, u32)>,
    /// Calls whose reply waits for a test, oldest rule first.
    held: Vec<(&'static str, CallMode, Arc<Gate>)>,
    delay: Duration,
    query_hook: Option<QueryHook>,
}

/// Where a held reply waits ([`MemoryCanister::hold_next_response`]). Both are
/// `Notify`s used with `notify_one`, which keeps the signal for a waiter that
/// comes later, so neither side can miss the other.
#[derive(Default)]
struct Gate {
    /// Signalled once the call has executed.
    executed: tokio::sync::Notify,
    /// Signalled to let the reply go.
    released: tokio::sync::Notify,
}

/// A call's reply held back by [`MemoryCanister::hold_next_response`].
/// Dropping it releases the reply too, so a failing test cannot leave a call
/// hanging.
pub(crate) struct HeldResponse(Arc<Gate>);

impl HeldResponse {
    /// Wait until the held call has executed on the canister.
    pub(crate) async fn executed(&self) {
        self.0.executed.notified().await;
    }

    /// Let the reply go to its caller.
    pub(crate) fn release(&self) {
        self.0.released.notify_one();
    }
}

impl Drop for HeldResponse {
    fn drop(&mut self) {
        self.release();
    }
}

struct FailRule {
    method: Option<&'static str>,
    mode: Option<CallMode>,
    remaining: u32,
    error: CallError,
}

/// What the faults decided for one call.
struct Admission {
    /// `Err`: fail at once, unexecuted. `Ok(lose_response)`: execute, then
    /// lose the response if set.
    verdict: Result<bool, CallError>,
    delay: Duration,
    /// The lying hook, for a query.
    hook: Option<QueryHook>,
    /// The gate an executed call's reply waits at.
    held: Option<Arc<Gate>>,
}

impl Faults {
    fn admit(&mut self, method: &'static str, mode: CallMode) -> Admission {
        let verdict = if self.down {
            Err(CallError::Transport("injected: the canister is unreachable".into()))
        } else if self.frozen {
            Err(CallError::Reject("injected: CanisterOutOfCycles: the canister is frozen".into()))
        } else if self.updates_rejected && mode != CallMode::Query {
            Err(CallError::Reject("injected: updates are rejected; queries answer".into()))
        } else if let Some(err) = self.take_failure(method, mode) {
            Err(err)
        } else {
            Ok(self.take_lost_response(method))
        };
        let held = if verdict.is_ok() { self.take_hold(method, mode) } else { None };
        let hook = if mode == CallMode::Query { self.query_hook.clone() } else { None };
        Admission { verdict, delay: self.delay, hook, held }
    }

    fn take_hold(&mut self, method: &str, mode: CallMode) -> Option<Arc<Gate>> {
        let index = self.held.iter().position(|(m, md, _)| *m == method && *md == mode)?;
        Some(self.held.remove(index).2)
    }

    fn take_failure(&mut self, method: &str, mode: CallMode) -> Option<CallError> {
        let rule = self
            .fail_next
            .iter_mut()
            .find(|r| r.method.is_none_or(|m| m == method) && r.mode.is_none_or(|m| m == mode))?;
        rule.remaining -= 1;
        let error = rule.error.clone();
        self.fail_next.retain(|r| r.remaining > 0);
        Some(error)
    }

    fn take_lost_response(&mut self, method: &str) -> bool {
        let Some(entry) = self.lost_responses.iter_mut().find(|(m, _)| *m == method) else {
            return false;
        };
        entry.1 -= 1;
        self.lost_responses.retain(|(_, remaining)| *remaining > 0);
        true
    }
}

// ---- Counters --------------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    /// Per method, per mode (indexed by [`slot`]).
    by_method: HashMap<&'static str, [u64; 3]>,
    by_caller: HashMap<Principal, u64>,
    total: u64,
}

impl Counters {
    fn count(&mut self, caller: Principal, method: &'static str, mode: CallMode) {
        self.by_method.entry(method).or_default()[slot(mode)] += 1;
        *self.by_caller.entry(caller).or_default() += 1;
        self.total += 1;
    }
}

fn slot(mode: CallMode) -> usize {
    match mode {
        CallMode::Query => 0,
        CallMode::Replicated => 1,
        CallMode::Update => 2,
    }
}

// ---- The canister's thread -------------------------------------------------------------------

/// The canister, owned by its thread.
struct Actor {
    clock: MockClock,
    controller: Principal,
    live: Replica,
    /// Where queries are answered from while frozen ("lagging").
    query_view: Option<Replica>,
    /// The restore counter every message carries: the state's own watermark.
    watermark: u64,
    /// The history's change count: grows with every load and upgrade, never
    /// rewinds, so a detected load gets an epoch never used before.
    history: u64,
    /// A snapshot was loaded and the timer has not probed since.
    restore_pending: bool,
    snapshots: Vec<Snapshot>,
}

struct Replica {
    memory: VectorMemory,
    state: State<VectorMemory>,
}

impl Replica {
    /// A state over a deep copy of `memory`.
    fn copy_of(memory: &VectorMemory) -> Self {
        let memory: VectorMemory = Rc::new(RefCell::new(memory.borrow().clone()));
        Replica { state: State::load(memory.clone()), memory }
    }
}

struct Snapshot {
    bytes: Vec<u8>,
    /// The watermark the snapshot's state holds.
    watermark: u64,
}

impl Actor {
    fn install(
        clock: MockClock,
        install: ConfigPatch,
        controller: Principal,
    ) -> Result<Self, String> {
        let memory = VectorMemory::default();
        let env = Env {
            now_ns: clock.now_ns(),
            caller: controller,
            is_controller: true,
            canister_version: FIRST_WATERMARK,
            cycle_balance: CYCLE_BALANCE,
            stable_memory_bytes: 0,
        };
        let state = State::init(memory.clone(), InstallArg::Init(install), &env)?;
        Ok(Actor {
            clock,
            controller,
            live: Replica { memory, state },
            query_view: None,
            watermark: FIRST_WATERMARK,
            history: FIRST_WATERMARK,
            restore_pending: false,
            snapshots: Vec::new(),
        })
    }

    /// The environment of a message from `caller` now, on the state over
    /// `memory`.
    fn env(&self, caller: Principal, memory: &VectorMemory) -> Env {
        Env {
            now_ns: self.clock.now_ns(),
            caller,
            is_controller: caller == self.controller,
            canister_version: self.watermark,
            cycle_balance: CYCLE_BALANCE,
            stable_memory_bytes: memory.borrow().len() as u64,
        }
    }

    fn admin_env(&self) -> Env {
        self.env(self.controller, &self.live.memory)
    }

    /// One call, Candid in and out. Update calls run on the live state, behind
    /// `inspect_message`; queries go to [`Actor::query`]. As on the IC, a query
    /// method may also be called as an update (which nodes never do).
    fn execute(
        &mut self,
        caller: Principal,
        name: &str,
        mode: CallMode,
        arg: &[u8],
        hook: Option<&QueryHook>,
    ) -> Result<Vec<u8>, CallError> {
        if mode == CallMode::Query {
            return self.query(caller, name, arg, hook);
        }
        self.inspect_message(caller, name)?;
        let env = self.env(caller, &self.live.memory);
        let state = &mut self.live.state;
        match name {
            method::PUT_SESSION => reply(&state.put_session(&env, argument(arg)?)),
            method::CONSUME_CODE => reply(&state.consume_code(&env, argument(arg)?)),
            method::TOUCH_SESSIONS => {
                let arg: TouchSessionsArg = argument(arg)?;
                reply(&state.touch_sessions(&env, arg.touches))
            }
            method::GET_SESSIONS | method::GET_SESSIONS_NON_REPLICATED => {
                let arg: GetSessionsArg = argument(arg)?;
                reply(&state.get_sessions(&env, arg.keys))
            }
            method::LIST_CHANGES | method::LIST_CHANGES_NON_REPLICATED => {
                reply(&state.list_changes(&env, argument(arg)?))
            }
            method::PUT_DEPLOY_RECORDS => reply(&state.put_deploy_records(&env, argument(arg)?)),
            method::GET_DEPLOY_RECORDS | method::GET_DEPLOY_RECORDS_NON_REPLICATED => {
                let arg: GetDeployRecordsArg = argument(arg)?;
                reply(&state.get_deploy_records(&env, arg.keys))
            }
            method::GET_KEY_CHECKS => {
                let GetKeyChecksArg {} = argument(arg)?;
                reply(&state.get_key_checks(&env))
            }
            method::GET_STATUS => {
                let GetStatusArg {} = argument(arg)?;
                reply(&state.get_status(&env))
            }
            _ => Err(no_such_method(name)),
        }
    }

    /// The canister's `inspect_message` in front of an ingress update call:
    /// a caller the method would refuse is rejected before the method runs.
    /// Decided by the state's own access checks (an empty lookup, a key-check
    /// read: free and without effect), so the rule cannot drift from the
    /// canister's.
    fn inspect_message(&self, caller: Principal, name: &str) -> Result<(), CallError> {
        let env = self.env(caller, &self.live.memory);
        let state = &self.live.state;
        let admitted = match name {
            method::PUT_SESSION
            | method::CONSUME_CODE
            | method::TOUCH_SESSIONS
            | method::GET_SESSIONS
            | method::GET_SESSIONS_NON_REPLICATED
            | method::LIST_CHANGES
            | method::LIST_CHANGES_NON_REPLICATED
            | method::PUT_DEPLOY_RECORDS
            | method::GET_DEPLOY_RECORDS
            | method::GET_DEPLOY_RECORDS_NON_REPLICATED => {
                state.get_sessions(&env, Vec::new()).is_ok()
            }
            method::GET_KEY_CHECKS | method::GET_STATUS => state.get_key_checks(&env).is_ok(),
            _ => return Err(no_such_method(name)),
        };
        if admitted {
            Ok(())
        } else {
            Err(CallError::Reject(format!(
                "CanisterReject: inspect_message: {caller} may not call {name}"
            )))
        }
    }

    /// A query: answered from the lagging view if one is frozen, and shown to
    /// the lying hook before it is encoded.
    fn query(
        &self,
        caller: Principal,
        name: &str,
        arg: &[u8],
        hook: Option<&QueryHook>,
    ) -> Result<Vec<u8>, CallError> {
        let replica = self.query_view.as_ref().unwrap_or(&self.live);
        let env = self.env(caller, &replica.memory);
        let state = &replica.state;
        match name {
            method::GET_SESSIONS_NON_REPLICATED => {
                let GetSessionsArg { keys } = argument(arg)?;
                let mut result = state.get_sessions(&env, keys.clone());
                lie(hook, &caller, QueryReply::GetSessions { keys: &keys, reply: &mut result })?;
                reply(&result)
            }
            method::LIST_CHANGES_NON_REPLICATED => {
                let page: ListChangesArg = argument(arg)?;
                let mut result = state.list_changes(&env, page.clone());
                lie(hook, &caller, QueryReply::ListChanges { arg: &page, reply: &mut result })?;
                reply(&result)
            }
            method::GET_DEPLOY_RECORDS_NON_REPLICATED => {
                let GetDeployRecordsArg { keys } = argument(arg)?;
                let mut result = state.get_deploy_records(&env, keys.clone());
                let shown = QueryReply::GetDeployRecords { keys: &keys, reply: &mut result };
                lie(hook, &caller, shown)?;
                reply(&result)
            }
            method::PUT_SESSION
            | method::CONSUME_CODE
            | method::TOUCH_SESSIONS
            | method::GET_SESSIONS
            | method::LIST_CHANGES
            | method::PUT_DEPLOY_RECORDS
            | method::GET_DEPLOY_RECORDS
            | method::GET_KEY_CHECKS
            | method::GET_STATUS => {
                Err(CallError::Reject(format!("CanisterMethodNotFound: {name} is not a query")))
            }
            _ => Err(no_such_method(name)),
        }
    }

    fn upgrade(&mut self, patch: Option<ConfigPatch>) -> Result<(), String> {
        let mut state = State::load(self.live.memory.clone());
        // The watermark stays, as in the wasm: a load before the upgrade is
        // still detected by the next tick.
        let env = self.admin_env();
        state.post_upgrade(InstallArg::Upgrade(patch), &env)?;
        self.live.state = state;
        self.history += 1;
        Ok(())
    }

    fn tick(&mut self) -> Result<u64, String> {
        if self.restore_pending {
            // The history probe sees the load: the restore check runs with the
            // history's count, past every watermark ever used.
            let env = Env { canister_version: self.history, ..self.admin_env() };
            self.live.state.check_restore(&env);
            self.watermark = self.history;
            self.restore_pending = false;
        }
        let mut processed = 0;
        for _ in 0..MAX_TICK_STEPS {
            let env = self.admin_env();
            // The double's history probe above never fails, so every step
            // runs its idle phase.
            let step = self.live.state.purge_step(&env, true);
            processed += u64::from(step.processed);
            if !step.more {
                return Ok(processed);
            }
        }
        Err(format!("the purge timer still had work after {MAX_TICK_STEPS} steps"))
    }

    fn snapshot(&mut self) -> SnapshotId {
        let bytes = self.live.memory.borrow().clone();
        self.snapshots.push(Snapshot { bytes, watermark: self.watermark });
        SnapshotId(self.snapshots.len() - 1)
    }

    fn load_snapshot(&mut self, id: SnapshotId) -> Result<(), String> {
        let snapshot =
            self.snapshots.get(id.0).ok_or_else(|| format!("no snapshot {id:?} was taken"))?;
        let memory: VectorMemory = Rc::new(RefCell::new(snapshot.bytes.clone()));
        self.live = Replica { state: State::load(memory.clone()), memory };
        // The messages carry the rewound watermark, so none of them notices;
        // the history records the load, which the next tick finds.
        self.watermark = snapshot.watermark;
        self.history += 1;
        self.restore_pending = true;
        Ok(())
    }
}

/// Show `reply` to the lying hook, if any. A hook that panics (an assertion
/// in a test's hook) fails this query with a reject instead of stopping the
/// canister's thread; the panic message is printed as usual.
fn lie(
    hook: Option<&QueryHook>,
    caller: &Principal,
    reply: QueryReply<'_>,
) -> Result<(), CallError> {
    let Some(hook) = hook else { return Ok(()) };
    std::panic::catch_unwind(AssertUnwindSafe(|| hook(caller, reply)))
        .map_err(|_| CallError::Reject("CanisterError: the query hook panicked".into()))
}

/// The method's argument; a failure is the reject the canister's trap gives
/// (without candid's message, which may embed the bytes).
fn argument<T: CandidType + DeserializeOwned>(bytes: &[u8]) -> Result<T, CallError> {
    candid::decode_one(bytes)
        .map_err(|_| CallError::Reject("CanisterError: the argument does not decode".into()))
}

fn reply<T: CandidType>(value: &T) -> Result<Vec<u8>, CallError> {
    candid::encode_one(value)
        .map_err(|_| CallError::Reject("CanisterError: the reply does not encode".into()))
}

fn no_such_method(name: &str) -> CallError {
    CallError::Reject(format!("CanisterMethodNotFound: the canister has no method {name}"))
}

#[cfg(test)]
mod tests {
    use imcp2_session_api::{
        Change, ConsumeCodeArg, Lookup, PutSessionArg, SessionRecord, Tombstone, Touch, TouchOk,
        ABANDON_AFTER, DEFAULT_IDLE_TIMEOUT, MAX_GRANT, REASON_ADMIN_PURGE,
    };

    use super::super::backend::{Backend, ReadMode};
    use super::super::keys::{code_lock, code_proof};
    use super::super::metrics::SharedMetrics;
    use super::super::test_vectors;
    use super::*;

    const NS: [u8; 16] = [3; 16];
    const SECOND: Duration = Duration::from_secs(1);

    fn key(n: u8) -> Key {
        let mut key = NS.to_vec();
        key.extend([n; 16]);
        key
    }

    /// A canister authorizing nodes 1 and 2, and a backend for each.
    fn setup() -> (MockClock, MemoryCanister, Backend, Backend) {
        let clock = MockClock::new();
        let (a, b) = (test_principal(1), test_principal(2));
        let canister = MemoryCanister::for_nodes(&clock, &[a, b], &test_vectors::keys());
        let (node_a, node_b) = (Backend::memory(&canister, a), Backend::memory(&canister, b));
        (clock, canister, node_a, node_b)
    }

    async fn put(node: &Backend, clock: &MockClock, n: u8) -> Result<SessionRecord, CallError> {
        let arg = PutSessionArg {
            key: key(n),
            op_id: vec![n; 16],
            grant_expires_at: clock.now_s() + MAX_GRANT,
            sealed: vec![0x01, 0x01, 1, n],
            code_lock: code_lock(&code_proof(&[n; 32])).to_vec(),
        };
        node.put_session(&SharedMetrics::new(), arg).await.map(|r| r.expect("put_session"))
    }

    async fn consume(node: &Backend, n: u8) -> Result<SessionRecord, CallError> {
        let arg = ConsumeCodeArg {
            key: key(n),
            exchange_id: vec![n; 16],
            code_proof: code_proof(&[n; 32]).to_vec(),
        };
        node.consume_code(&SharedMetrics::new(), arg).await.map(|r| r.expect("consume_code"))
    }

    /// Put and consume: a session in the feed.
    async fn open(node: &Backend, clock: &MockClock, n: u8) -> SessionRecord {
        put(node, clock, n).await.unwrap();
        consume(node, n).await.unwrap()
    }

    async fn lookup(node: &Backend, n: u8, mode: ReadMode) -> Result<Lookup, CallError> {
        let got = node.get_sessions(&SharedMetrics::new(), vec![key(n)], mode).await?;
        Ok(got.expect("get_sessions").items.remove(0))
    }

    async fn feed(node: &Backend, mode: ReadMode) -> Result<Vec<Change>, CallError> {
        let arg = ListChangesArg { after: 0, limit: None };
        let page = node.list_changes(&SharedMetrics::new(), arg, mode).await?;
        Ok(page.expect("list_changes").changes)
    }

    #[tokio::test]
    async fn faults_fail_calls_without_executing_them() {
        let (clock, canister, a, _) = setup();
        let transport = |e: &CallError| matches!(e, CallError::Transport(_));
        let reject = |e: &CallError| matches!(e, CallError::Reject(_));

        canister.set_down(true);
        assert!(transport(&put(&a, &clock, 1).await.unwrap_err()));
        assert!(transport(&lookup(&a, 1, ReadMode::Query).await.unwrap_err()));
        canister.set_down(false);
        assert_eq!(canister.status().sessions, 0, "nothing executed");

        canister.set_frozen(true);
        assert!(reject(&put(&a, &clock, 1).await.unwrap_err()));
        assert!(reject(&lookup(&a, 1, ReadMode::Replicated).await.unwrap_err()));
        assert!(reject(&lookup(&a, 1, ReadMode::Query).await.unwrap_err()), "queries too");
        canister.set_frozen(false);
        canister.set_updates_rejected(true);
        assert!(reject(&put(&a, &clock, 1).await.unwrap_err()));
        assert!(reject(&lookup(&a, 1, ReadMode::Replicated).await.unwrap_err()));
        assert_eq!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Absent), "queries answer");
        canister.set_updates_rejected(false);
        assert_eq!(canister.status().sessions, 0);

        // Rules match by method and mode, count down, and queue up.
        canister.fail_next(method::PUT_SESSION, CallMode::Update, 2, CallError::Decode);
        canister.fail_next(None, CallMode::Query, 1, CallError::Timeout);
        canister.fail_next(method::LIST_CHANGES_NON_REPLICATED, None, 0, CallError::Timeout);
        assert_eq!(lookup(&a, 1, ReadMode::Query).await, Err(CallError::Timeout));
        assert_eq!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Absent));
        assert_eq!(put(&a, &clock, 1).await.unwrap_err(), CallError::Decode);
        assert_eq!(feed(&a, ReadMode::Query).await, Ok(vec![]), "a zero count adds no rule");
        assert_eq!(put(&a, &clock, 1).await.unwrap_err(), CallError::Decode);
        assert_eq!(canister.status().sessions, 0);
        // An outage fails calls before any rule is used up.
        canister.fail_next(method::PUT_SESSION, None, 1, CallError::Decode);
        canister.set_down(true);
        assert!(transport(&put(&a, &clock, 1).await.unwrap_err()));
        canister.set_down(false);
        assert_eq!(put(&a, &clock, 1).await.unwrap_err(), CallError::Decode);
        let first = put(&a, &clock, 1).await.unwrap();

        // A lost response: the put took effect, and its retry (same op_id)
        // gets the same record.
        canister.drop_next_response(method::PUT_SESSION, 1);
        canister.drop_next_response(method::CONSUME_CODE, 0);
        assert!(transport(&put(&a, &clock, 2).await.unwrap_err()));
        assert_eq!(canister.status().sessions, 2);
        let second = put(&a, &clock, 2).await.unwrap();
        assert!(
            matches!(lookup(&a, 2, ReadMode::Replicated).await, Ok(Lookup::Live(r)) if r == second)
        );
        assert_eq!(consume(&a, 1).await.unwrap().key, first.key);

        // Clearing restores normal service at once.
        canister.set_down(true);
        canister.set_frozen(true);
        canister.fail_next(None, None, 5, CallError::Decode);
        canister.drop_next_response(method::GET_SESSIONS, 5);
        canister.set_delay(Duration::from_secs(60));
        canister.set_query_hook(|_, _| {});
        canister.clear_faults();
        assert!(matches!(lookup(&a, 1, ReadMode::Replicated).await, Ok(Lookup::Live(_))));
        assert!(matches!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Live(_))));
    }

    // A held reply: the call has executed (its effect is visible to others)
    // while its caller still waits; released, the caller gets the answer of
    // the state it executed on. Only the matching method and mode is held.
    #[tokio::test]
    async fn a_held_reply_waits_for_its_release() {
        let (clock, canister, a, b) = setup();
        open(&a, &clock, 1).await;
        let held = canister.hold_next_response(method::GET_SESSIONS, CallMode::Replicated);
        let waiting = tokio::spawn(async move { lookup(&a, 1, ReadMode::Replicated).await });
        held.executed().await;
        // Not the held method and mode: answered at once.
        assert!(matches!(lookup(&b, 1, ReadMode::Query).await, Ok(Lookup::Live(_))));
        canister.admin_purge_sessions(PurgeFilter::default()).unwrap();
        canister.tick();
        assert!(matches!(lookup(&b, 1, ReadMode::Replicated).await, Ok(Lookup::Deleted(_))));
        assert!(!waiting.is_finished());
        held.release();
        assert!(matches!(waiting.await.unwrap(), Ok(Lookup::Live(_))), "read before the purge");

        // Dropping the handle releases the reply too.
        let held = canister.hold_next_response(method::GET_STATUS, CallMode::Replicated);
        let status =
            tokio::spawn(
                async move { b.get_status(&SharedMetrics::new()).await.map(|s| s.is_ok()) },
            );
        held.executed().await;
        drop(held);
        assert_eq!(status.await.unwrap(), Ok(true));
    }

    #[tokio::test]
    async fn lagging_queries_answer_from_a_frozen_copy() {
        let (clock, canister, a, _) = setup();
        let before = open(&a, &clock, 1).await;
        canister.freeze_query_view();
        let after = open(&a, &clock, 2).await;

        assert_eq!(lookup(&a, 2, ReadMode::Query).await, Ok(Lookup::Absent));
        assert_eq!(feed(&a, ReadMode::Query).await, Ok(vec![Change::Live(before.clone())]));
        // Replicated reads and updates see the live state.
        assert_eq!(lookup(&a, 2, ReadMode::Replicated).await, Ok(Lookup::Live(after.clone())));
        let replicated = feed(&a, ReadMode::Replicated).await.unwrap();
        assert_eq!(replicated, vec![Change::Live(before.clone()), Change::Live(after.clone())]);
        let touches = vec![Touch { key: key(2), last_active_at: clock.now_s() }];
        let touched = a.touch_sessions(&SharedMetrics::new(), touches).await.unwrap();
        assert_eq!(touched, Ok(TouchOk { updated: 0, unknown: vec![] }));

        canister.thaw_query_view();
        assert_eq!(lookup(&a, 2, ReadMode::Query).await, Ok(Lookup::Live(after)));
    }

    #[tokio::test]
    async fn lying_queries_never_reach_replicated_reads_or_updates() {
        let (clock, canister, a, b) = setup();
        let one = open(&a, &clock, 1).await;
        let two = open(&a, &clock, 2).await;
        let liar = test_principal(1);
        let forged = Tombstone {
            key: key(1),
            seq: u64::MAX,
            deleted_at: clock.now_s(),
            grant_expires_at: one.grant_expires_at,
            reason: "idle".into(),
        };
        let tombstone = forged.clone();
        // Lie to node 1 only: key 1 is deleted and everything else absent;
        // the feed from 0 is empty, under another epoch and a higher head.
        canister.set_query_hook(move |caller, reply| {
            if *caller != liar {
                return;
            }
            match reply {
                QueryReply::GetSessions { keys, reply: Ok(ok) } => {
                    for (item, key) in ok.items.iter_mut().zip(keys) {
                        *item = if key[16] == 1 {
                            Lookup::Deleted(tombstone.clone())
                        } else {
                            Lookup::Absent
                        };
                    }
                }
                QueryReply::ListChanges { arg, reply: Ok(page) } if arg.after == 0 => {
                    page.changes.clear();
                    page.epoch += 1;
                    page.head += 5;
                }
                _ => {}
            }
        });
        let m = SharedMetrics::new();

        assert_eq!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Deleted(forged)));
        assert_eq!(lookup(&a, 2, ReadMode::Query).await, Ok(Lookup::Absent));
        let lied = a.list_changes(&m, ListChangesArg { after: 0, limit: None }, ReadMode::Query);
        let lied = lied.await.unwrap().unwrap();
        assert_eq!((lied.changes.len(), lied.epoch, lied.head), (0, 1, two.seq + 5));
        let later =
            a.list_changes(&m, ListChangesArg { after: one.seq, limit: None }, ReadMode::Query);
        assert_eq!(later.await.unwrap().unwrap().changes, vec![Change::Live(two.clone())]);

        // Another node, replicated reads and updates see the truth.
        assert_eq!(lookup(&b, 1, ReadMode::Query).await, Ok(Lookup::Live(one.clone())));
        assert_eq!(lookup(&a, 1, ReadMode::Replicated).await, Ok(Lookup::Live(one.clone())));
        assert_eq!(feed(&a, ReadMode::Replicated).await.unwrap().len(), 2);
        assert_eq!(a.get_key_checks(&m).await.unwrap().unwrap().checks.len(), 2);
        assert_eq!(a.get_status(&m).await.unwrap().unwrap().sessions, 2);
        clock.advance(SECOND);
        let touches = vec![
            Touch { key: key(1), last_active_at: clock.now_s() },
            Touch { key: key(2), last_active_at: clock.now_s() },
        ];
        let touched = a.touch_sessions(&m, touches).await.unwrap().unwrap();
        assert_eq!(touched, TouchOk { updated: 2, unknown: vec![] });

        canister.clear_query_hook();
        assert!(matches!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Live(_))));

        // A hook that panics (a failed assertion in it) fails that query only.
        canister.set_query_hook(|_, reply| {
            if let QueryReply::ListChanges { .. } = reply {
                panic!("an assertion in a query hook failed");
            }
        });
        let failed = feed(&a, ReadMode::Query).await;
        assert!(matches!(failed, Err(CallError::Reject(d)) if d.contains("hook panicked")));
        assert!(matches!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Live(_))));
    }

    #[tokio::test]
    async fn a_snapshot_load_is_detected_by_the_next_tick() {
        let (clock, canister, a, _) = setup();
        let kept = open(&a, &clock, 1).await;
        let snapshot = canister.snapshot();
        clock.advance(Duration::from_secs(3_600));
        let lost = open(&a, &clock, 2).await;
        let floor_before = canister.status().idle_floor_at;

        canister.load_snapshot(snapshot);
        // The memory is rewound at once, but no message can tell.
        assert_eq!(lookup(&a, 1, ReadMode::Replicated).await, Ok(Lookup::Live(kept.clone())));
        assert_eq!(lookup(&a, 2, ReadMode::Replicated).await, Ok(Lookup::Absent));
        let touches = vec![Touch { key: key(1), last_active_at: clock.now_s() }];
        a.touch_sessions(&SharedMetrics::new(), touches).await.unwrap().unwrap();
        let status = canister.status();
        assert_eq!((status.epoch, status.idle_floor_at), (0, floor_before));

        canister.tick();
        let status = canister.status();
        let first_epoch = status.epoch;
        assert_ne!(first_epoch, 0);
        assert_eq!(status.idle_floor_at, clock.now_s());
        assert_eq!(status.counters.restores_detected, 1);
        assert!(feed(&a, ReadMode::Replicated).await.unwrap().iter().all(|c| match c {
            Change::Live(r) => r.key != lost.key,
            Change::Deleted(t) => t.key != lost.key,
        }));

        // Later messages and ticks detect nothing more.
        open(&a, &clock, 3).await;
        canister.tick();
        assert_eq!(canister.status().epoch, first_epoch);

        // The same snapshot again: an epoch of its own.
        canister.load_snapshot(snapshot);
        canister.tick();
        let epoch = canister.status().epoch;
        assert!(epoch != first_epoch && epoch != 0, "{epoch}");
        assert_eq!(lookup(&a, 3, ReadMode::Replicated).await, Ok(Lookup::Absent));
    }

    #[tokio::test]
    async fn an_upgrade_keeps_the_state() {
        let (clock, canister, a, _) = setup();
        let one = open(&a, &clock, 1).await;
        canister.upgrade(None).unwrap();
        assert_eq!(lookup(&a, 1, ReadMode::Replicated).await, Ok(Lookup::Live(one.clone())));

        // A patch applies (lowering the idle timeout raises the floor); an
        // invalid one is refused and changes nothing.
        clock.advance(Duration::from_secs(60));
        let week = 7 * 86_400;
        canister
            .upgrade(Some(ConfigPatch { idle_timeout_secs: Some(week), ..ConfigPatch::default() }))
            .unwrap();
        let status = canister.status();
        assert_eq!((status.config.idle_timeout_secs, status.idle_floor_at), (week, clock.now_s()));
        let invalid = ConfigPatch { idle_timeout_secs: Some(1), ..ConfigPatch::default() };
        assert!(canister.upgrade(Some(invalid)).is_err());
        assert_eq!(canister.status().config.idle_timeout_secs, week);

        // Not mistaken for a restore.
        canister.tick();
        assert_eq!(canister.status().epoch, 0);
        assert_eq!(lookup(&a, 1, ReadMode::Query).await, Ok(Lookup::Live(one)));
        open(&a, &clock, 2).await;
    }

    #[tokio::test]
    async fn the_controls_drive_the_timer_and_the_admin_methods() {
        let (clock, canister, a, _) = setup();
        assert_eq!(canister.tick(), 0, "nothing due");

        // An abandoned sign-in is removed by the timer, silently.
        put(&a, &clock, 1).await.unwrap();
        clock.advance(Duration::from_secs(ABANDON_AFTER));
        assert_eq!(canister.tick(), 1);
        assert_eq!(canister.status().counters.abandoned, 1);
        assert_eq!(lookup(&a, 1, ReadMode::Replicated).await, Ok(Lookup::Absent));

        // An admin purge runs in the timer and leaves a tombstone.
        open(&a, &clock, 2).await;
        let job = canister.admin_purge_sessions(PurgeFilter::default()).unwrap();
        assert!(!job.done);
        assert!(canister.tick() >= 1);
        let purged = lookup(&a, 2, ReadMode::Replicated).await.unwrap();
        assert!(matches!(purged, Lookup::Deleted(t) if t.reason == REASON_ADMIN_PURGE));

        // Key checks and configuration.
        let retired = canister.admin_retire_kid(2).unwrap();
        assert_eq!((retired.retired, retired.checks.len()), (vec![2], 1));
        let bad = KeyCheck { kid: 3, check: vec![0; 3] };
        assert!(canister.admin_set_key_check(bad, false).is_err());
        let config = canister.admin_update_config(ConfigPatch::default()).unwrap();
        assert_eq!(config.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT);
        let status = canister.status();
        assert_eq!(status.config.authorized, vec![test_principal(1), test_principal(2)]);
        // The cost the module docs warn about: a header page and one 8 MiB
        // bucket for each of the 16 stable structures.
        assert_eq!(status.stable_memory_bytes, (1 + 16 * 128) * 65_536);
        // Publishing a keyring again replaces nothing it already matches.
        canister.publish_key_checks(
            &SealingKeys::parse(&format!("1:{}", test_vectors::K1_STD_B64)).unwrap(),
        );
        assert_eq!(canister.status().key_checks.version, status.key_checks.version);
    }

    #[tokio::test]
    async fn counters_count_every_attempt() {
        let (clock, canister, a, b) = setup();
        let other = canister.clone();
        let m = SharedMetrics::new();

        put(&a, &clock, 1).await.unwrap();
        consume(&a, 1).await.unwrap();
        lookup(&a, 1, ReadMode::Query).await.unwrap();
        lookup(&b, 1, ReadMode::Replicated).await.unwrap();
        other.fail_next(method::GET_STATUS, None, 1, CallError::Timeout);
        assert!(b.get_status(&m).await.is_err());
        // An update method as a query is refused, and still counted.
        let as_query =
            canister.call(test_principal(1), method::PUT_SESSION, CallMode::Query, vec![]);
        assert!(matches!(as_query.await, Err(CallError::Reject(_))));
        // Controls are not calls.
        canister.status();
        canister.tick();

        assert_eq!(canister.calls(method::PUT_SESSION, CallMode::Update), 1);
        assert_eq!(canister.calls(method::PUT_SESSION, CallMode::Query), 1);
        assert_eq!(canister.calls(method::GET_SESSIONS_NON_REPLICATED, CallMode::Query), 1);
        assert_eq!(other.calls(method::GET_SESSIONS, CallMode::Replicated), 1);
        assert_eq!(canister.calls(method::GET_STATUS, CallMode::Replicated), 1);
        assert_eq!(canister.calls(method::LIST_CHANGES_NON_REPLICATED, CallMode::Query), 0);
        assert_eq!(canister.calls_by(test_principal(1)), 4);
        assert_eq!(canister.calls_by(test_principal(2)), 2);
        assert_eq!(canister.calls_by(test_principal(3)), 0);
        assert_eq!(canister.total_calls(), 6);
        assert_eq!(canister.paid_calls(), 4);

        other.reset_counters();
        assert_eq!((canister.total_calls(), canister.paid_calls()), (0, 0));
        assert_eq!(canister.calls_by(test_principal(1)), 0);

        // A clone is a handle to the same canister.
        assert_eq!(other.status().sessions, 1);
        assert_eq!(other.controller(), canister.controller());
        let unknown = canister.call(test_principal(1), "no_such_method", CallMode::Update, vec![]);
        assert!(matches!(unknown.await, Err(CallError::Reject(d)) if d.contains("no method")));
    }
}
