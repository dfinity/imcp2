//! The imcp2 session canister: the store through which interchangeable imcp2
//! backends share their granted OAuth / Internet Identity sessions.
//!
//! Its contract (the Candid interface, the constants, the shared rules) is the
//! `imcp2-session-api` crate; this crate is the implementation, shipped as a
//! reproducibly built wasm (`scripts/build-session-canister.sh`), never through
//! crates.io.
//!
//! # What it stores
//!
//! One record per granted session, keyed by `namespace ‖ hash(sid)` and holding
//! the session sealed under the backends' shared keyring: the canister never
//! sees inside it. A record is created unconsumed at redeem (`put_session`),
//! enters the **change feed** when its authorization code is exchanged
//! (`consume_code`), and leaves as a **tombstone** in the feed when it is purged
//! as idle, evicted or admin-purged, or silently at grant expiry. Backends
//! mirror the feed (`list_changes`) and read through on a miss
//! (`get_sessions`).
//!
//! # Layout
//!
//! * [`state`] — [`State`], every method as a pure function of the stable
//!   state and an [`Env`]. imcp2's tests run it in process.
//! * `storage` — the stable-memory layout and encodings.
//! * `history` — the restore probe's reading of the canister history.
//! * this file — the canister entry points: `Env` from the system API, the
//!   purge timer, `inspect_message`, and the Candid export.
//!
//! # Access
//!
//! Every method checks its caller itself and answers a typed `Unauthorized`:
//! the data methods (queries included) admit only `Config.authorized` (one
//! identity per backend node, never anonymous); `get_key_checks` and
//! `get_status` also admit controllers; the `admin_*` methods admit controllers
//! only. The checks live in [`State`], not in `#[update(guard = ..)]` guards,
//! so that callers get the typed error rather than a reject, and so that the
//! in-process double enforces the same rules. `inspect_message` is only a
//! cost filter in front of them.
//!
//! # Purge timer
//!
//! Every `purge_interval_secs` the timer starts a run: a restore probe (below),
//! then [`State::purge_step`], bounded by `purge_batch` removals, without its
//! idle phase when the probe read nothing. When a step runs out of budget with
//! removals still due, one zero-delay run follows right away, so a backlog
//! drains in back-to-back messages instead of one per interval. The timer is
//! (re-)armed, with one immediate run, by `init`, `post_upgrade` and every
//! successful `admin_update_config` (timers do not survive upgrades).
//!
//! # Restores
//!
//! There is no `pre_upgrade`: all state is in stable structures. A snapshot
//! load rewinds both memories, and `ic0.canister_version` cannot reveal it (the
//! IC increments it on every executed message), so every timer run first reads
//! the canister's own history from the management canister (`canister_info`)
//! and hands it to `State::observe_history`: a snapshot load among the
//! changes it has not examined yet moves the epoch on (backends resync),
//! raises the idle floor and refuses the codes of sign-ins begun before it
//! (`State::consume_code`), and so does a history of another canister than
//! the one the state counted (a snapshot taken there, loaded here). A load is
//! noticed by the next timer run, and an upgrade in between does not hide it.
//! But a load restores the heap, where
//! the timer library keeps its schedule, without the system timer it set, and
//! runs no hook: the next run comes when the system timer set before the load
//! fires, which can be a pre-load purge interval away (up to an hour). So the
//! runbook re-arms right after a load: an in-place upgrade before the start
//! (`post_upgrade` arms the timer and schedules a run at once), or
//! `admin_update_config(record {})`.
//! The per-message [`State::check_restore`] is handed the state's own
//! watermark and finds nothing (see [`Env::canister_version`]).
//!
//! Until a probe has read the history, a load cannot be ruled out, and the
//! restored `last_active_at` values and idle floor may be stale. A run whose
//! probe fails therefore skips the idle purge (the next run probes again), and
//! a put at a capacity cap evicts only within two purge intervals of a probe
//! that read the history (`State::eviction_trusted`).

mod history;
pub mod state;
mod storage;

use std::cell::{Cell, RefCell};
use std::time::Duration;

use candid::Principal;
use ic_cdk::api::{
    accept_message, canister_cycle_balance, canister_self, instruction_counter, is_controller,
    msg_caller, msg_method_name, time,
};
use ic_cdk::call::Call;
use ic_cdk::{init, inspect_message, post_upgrade, query, trap, update};
use ic_cdk_timers::{clear_timer, set_timer, set_timer_interval_serial, TimerId};
use imcp2_session_api::{
    ConfigPatch, ConfigResult, ConsumeCodeArg, ConsumeCodeResult, GetDeployRecordsArg,
    GetDeployRecordsResult, GetKeyChecksArg, GetSessionsArg, GetSessionsResult, GetStatusArg,
    InstallArg, KeyCheck, KeyChecksResult, ListChangesArg, ListChangesResult, PurgeFilter,
    PurgeJobResult, PutDeployRecordsArg, PutDeployRecordsResult, PutSessionArg, PutSessionResult,
    RetireKidArg, SetKeyCheckArg, StatusResult, TouchResult, TouchSessionsArg,
};

/// The memory types a [`State`] runs on: [`DefaultMemoryImpl`] is the
/// canister's stable memory in the wasm and a [`VectorMemory`] natively, which
/// is what in-process tests build a [`State`] over.
pub use ic_stable_structures::{DefaultMemoryImpl, Memory, VectorMemory};
pub use state::{Env, PurgeStep, State};

/// Bytes per stable memory page.
const WASM_PAGE_SIZE: u64 = 65_536;

thread_local! {
    /// `None` only before `init` / `post_upgrade` has run.
    static STATE: RefCell<Option<State<DefaultMemoryImpl>>> = const { RefCell::new(None) };
    /// The purge interval timer, replaced whenever it is re-armed.
    static PURGE_TIMER: Cell<Option<TimerId>> = const { Cell::new(None) };
    /// The pending zero-delay run, if any. Scheduling another replaces it, so
    /// at most one is ever pending. A timer id rather than a "pending" flag: a
    /// run that traps rolls back its own writes, and a flag it should have
    /// cleared would then block every later continuation; a stale id is just
    /// cleared again for nothing.
    static IMMEDIATE_RUN: Cell<Option<TimerId>> = const { Cell::new(None) };
}

/// The [`Env`] of the current message, its restore counter set to `watermark`
/// (see [`Env::canister_version`]).
fn env_with(watermark: u64) -> Env {
    let caller = msg_caller();
    Env {
        now_ns: time(),
        caller,
        is_controller: is_controller(&caller),
        canister_version: watermark,
        cycle_balance: canister_cycle_balance(),
        stable_memory_bytes: ic_cdk::stable::stable_size().saturating_mul(WASM_PAGE_SIZE),
    }
}

/// The [`Env`] of the current message on the installed state.
fn env() -> Env {
    env_with(with_state(State::restore_watermark))
}

fn with_state<R>(f: impl FnOnce(&State<DefaultMemoryImpl>) -> R) -> R {
    STATE.with_borrow(|state| match state {
        Some(state) => f(state),
        None => trap("the session canister state is not initialized"),
    })
}

/// Runs a write on the state, logging a restore it detected.
fn with_state_mut<R>(f: impl FnOnce(&mut State<DefaultMemoryImpl>) -> R) -> R {
    STATE.with_borrow_mut(|state| match state {
        Some(state) => {
            let epoch = state.epoch();
            let result = f(state);
            if state.epoch() != epoch {
                ic_cdk::println!(
                    "restore check: the canister history shows a snapshot load; epoch {epoch} \
                     -> {}, idle floor raised to now",
                    state.epoch()
                );
            }
            result
        }
        None => trap("the session canister state is not initialized"),
    })
}

#[init]
fn init(arg: InstallArg) {
    // The history cannot be read synchronously; the first probe adopts it.
    let env = env_with(state::HISTORY_UNSEEN);
    match State::init(DefaultMemoryImpl::default(), arg, &env) {
        Ok(fresh) => STATE.set(Some(fresh)),
        Err(e) => trap(format!("init refused: {e}")),
    }
    ic_cdk::println!("imcp2-session-canister {} ({}) installed", state::VERSION, state::GIT_COMMIT);
    arm_purge_timer();
}

#[post_upgrade]
fn post_upgrade(arg: InstallArg) {
    let mut loaded = State::load(DefaultMemoryImpl::default());
    // The watermark stays: the next probe examines the changes since it,
    // this upgrade and any snapshot load before it included.
    let env = env_with(loaded.restore_watermark());
    if let Err(e) = loaded.post_upgrade(arg, &env) {
        trap(format!("upgrade refused: {e}"));
    }
    STATE.set(Some(loaded));
    ic_cdk::println!("imcp2-session-canister {} ({}) upgraded", state::VERSION, state::GIT_COMMIT);
    arm_purge_timer();
}

/// A cost filter for ingress messages (see [`state::ingress_allowed`]): unknown
/// methods and callers the method would refuse are rejected before the
/// canister pays for executing them.
#[inspect_message]
fn inspect_message() {
    let name = msg_method_name();
    let caller = msg_caller();
    if with_state(|s| s.accepts_ingress(&name, &caller, is_controller(&caller))) {
        accept_message();
    } else {
        trap(format!("inspect_message: {caller} may not call {name}"));
    }
}

// --- Authorized backends ------------------------------------------------------------

#[update]
fn put_session(arg: PutSessionArg) -> PutSessionResult {
    let env = env();
    with_state_mut(|s| s.put_session(&env, arg))
}

#[update]
fn consume_code(arg: ConsumeCodeArg) -> ConsumeCodeResult {
    let env = env();
    with_state_mut(|s| s.consume_code(&env, arg))
}

#[update]
fn touch_sessions(arg: TouchSessionsArg) -> TouchResult {
    let env = env();
    with_state_mut(|s| s.touch_sessions(&env, arg.touches))
}

/// Agreed by consensus: an answer a backend may act on, including to drop a
/// session.
#[update]
fn get_sessions(arg: GetSessionsArg) -> GetSessionsResult {
    let env = env();
    with_state(|s| s.get_sessions(&env, arg.keys))
}

/// The same answer from one replica: a hint (see the interface's docs).
#[query]
fn get_sessions_non_replicated(arg: GetSessionsArg) -> GetSessionsResult {
    let env = env();
    with_state(|s| s.get_sessions(&env, arg.keys))
}

/// Agreed by consensus: the feed a backend applies.
#[update]
fn list_changes(arg: ListChangesArg) -> ListChangesResult {
    let env = env();
    with_state(|s| s.list_changes(&env, arg))
}

/// The same page from one replica: a hint (see the interface's docs).
#[query]
fn list_changes_non_replicated(arg: ListChangesArg) -> ListChangesResult {
    let env = env();
    with_state(|s| s.list_changes(&env, arg))
}

/// Store, replace or release deploy records, all of the puts or none: what
/// begins a deploy once and gives a session one deploy at a time.
#[update]
fn put_deploy_records(arg: PutDeployRecordsArg) -> PutDeployRecordsResult {
    let env = env();
    with_state_mut(|s| s.put_deploy_records(&env, arg))
}

/// Agreed by consensus.
#[update]
fn get_deploy_records(arg: GetDeployRecordsArg) -> GetDeployRecordsResult {
    let env = env();
    with_state(|s| s.get_deploy_records(&env, arg.keys))
}

/// The same answer from one replica: a hint (see the interface's docs).
#[query]
fn get_deploy_records_non_replicated(arg: GetDeployRecordsArg) -> GetDeployRecordsResult {
    let env = env();
    with_state(|s| s.get_deploy_records(&env, arg.keys))
}

// --- Authorized backends and controllers --------------------------------------------

#[update]
fn get_key_checks(_arg: GetKeyChecksArg) -> KeyChecksResult {
    let env = env();
    with_state(|s| s.get_key_checks(&env))
}

#[update]
fn get_status(_arg: GetStatusArg) -> StatusResult {
    let env = env();
    with_state(|s| s.get_status(&env))
}

// --- Controllers ----------------------------------------------------------------------

/// Also re-arms the purge timer on success, even for an empty patch: the
/// runbook's `admin_update_config(record {})` after a snapshot load restarts
/// the timer, whose immediate run probes the history and so detects the load.
/// Not on failure, so a refused call cannot keep pushing the next purge back.
#[update]
fn admin_update_config(patch: ConfigPatch) -> ConfigResult {
    let env = env();
    let result = with_state_mut(|s| s.admin_update_config(&env, patch));
    if result.is_ok() {
        arm_purge_timer();
    }
    result
}

#[update]
fn admin_set_key_check(arg: SetKeyCheckArg) -> KeyChecksResult {
    let env = env();
    let check = KeyCheck { kid: arg.kid, check: arg.check };
    with_state_mut(|s| s.admin_set_key_check(&env, check, arg.replace.unwrap_or(false)))
}

#[update]
fn admin_retire_kid(arg: RetireKidArg) -> KeyChecksResult {
    let env = env();
    with_state_mut(|s| s.admin_retire_kid(&env, arg.kid))
}

/// Also starts working on the job right away rather than at the next interval:
/// a purge is usually an emergency (a leaked key, a stolen node identity).
#[update]
fn admin_purge_sessions(filter: PurgeFilter) -> PurgeJobResult {
    let env = env();
    let result = with_state_mut(|s| s.admin_purge_sessions(&env, filter));
    if result.is_ok() {
        run_soon();
    }
    result
}

// --- Purge timer ------------------------------------------------------------------------

/// (Re-)starts the purge interval timer at the configured interval, plus one
/// run right away.
///
/// Each tick only schedules a [`purge_run`] and returns: the run awaits the
/// history probe, and ic-cdk-timers panics when a serial interval task that is
/// still awaiting has been cleared meanwhile, which re-arming here would do.
/// A one-shot task is detached from the timer table before it runs, so
/// clearing it then is harmless.
fn arm_purge_timer() {
    let interval = with_state(|s| s.purge_interval());
    if let Some(previous) = PURGE_TIMER.take() {
        clear_timer(previous);
    }
    let timer = set_timer_interval_serial(interval, async || run_soon());
    PURGE_TIMER.set(Some(timer));
    run_soon();
}

/// Schedules one zero-delay [`purge_run`], replacing a pending one, so that
/// at most one is ever waiting (one already running is not affected).
fn run_soon() {
    if let Some(pending) = IMMEDIATE_RUN.take() {
        clear_timer(pending);
    }
    IMMEDIATE_RUN.set(Some(set_timer(Duration::ZERO, purge_run())));
}

/// One run of the purge timer: the restore probe, then one purge step (after
/// the probe, so a detected restore raises the idle floor before anything is
/// judged idle), logging what the step did, and another run right away if it
/// ran out of budget with work left. Both apply in the probe's reply callback,
/// one message: a step that traps rolls the probe's result back too, and the
/// next run tries both again.
///
/// A probe that read nothing cannot rule out a snapshot load it would have
/// detected, so its step skips the idle phase (see [`State::purge_step`]);
/// the next run probes again.
async fn purge_run() {
    let history_observed = probe_history().await;
    let env = env();
    let step = with_state_mut(|s| s.purge_step(&env, history_observed));
    if step.processed > 0 {
        ic_cdk::println!(
            "purge: {} processed, more due: {}, {} instructions",
            step.processed,
            step.more,
            instruction_counter()
        );
    }
    if step.more {
        run_soon();
    }
}

/// Reads this canister's history from the management canister and applies it
/// to the restore check (`State::observe_history`).
///
/// Returns whether it did: `true` once a reply was decoded and applied,
/// `false` when the call failed (a bounded-wait call can be shed or time
/// out) or the reply did not decode. A failed probe changes no state and
/// logs one line; the caller then skips the idle purge for this run, and the
/// next run probes again.
async fn probe_history() -> bool {
    // The id cannot change while the call is out: a renaming needs the
    // canister stopped, and a stopping canister first waits for its calls.
    let me = canister_self();
    let args = history::CanisterInfoArgs::probe(me);
    let reply = match Call::bounded_wait(Principal::management_canister(), history::CANISTER_INFO)
        .with_arg(args)
        .await
    {
        Ok(reply) => reply,
        Err(e) => {
            ic_cdk::println!("restore probe: canister_info failed: {e}");
            return false;
        }
    };
    match history::History::from_candid(&reply.into_bytes()) {
        Ok(history) => {
            let env = env();
            with_state_mut(|s| s.observe_history(&env, me, &history));
            true
        }
        Err(e) => {
            ic_cdk::println!("restore probe: unreadable canister_info reply: {e}");
            false
        }
    }
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use candid_parser::utils::{service_equal, CandidSource};

    /// The interface the entry points export is exactly the hand-written
    /// contract in the API crate: same methods, argument and result types,
    /// query annotations, and install argument.
    #[test]
    fn exported_interface_equals_the_did() {
        let exported = super::__export_service();
        if let Err(e) = service_equal(
            CandidSource::Text(&exported),
            CandidSource::Text(imcp2_session_api::CANDID),
        ) {
            panic!("the exported interface differs from imcp2_session.did: {e:#}\n\n{exported}");
        }
    }
}
