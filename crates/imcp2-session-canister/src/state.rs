//! The canister's state machine: every method of the interface as a function
//! of the stable state and an [`Env`].
//!
//! Nothing here calls the IC system API. Time, the caller, controller status,
//! the restore counter, the cycle balance and the stable memory size all come
//! in through [`Env`], so the same code runs in the wasm (with `Env` built from
//! `ic_cdk` in `lib.rs`) and natively in tests and in imcp2's in-process
//! `MemoryCanister` double, which therefore enforces exactly the same rules,
//! access control included.
//!
//! **Atomicity.** No method awaits, so each runs to completion within one
//! message. A method that returns `Err` after writing would keep the writes
//! (only a trap rolls back), so every method validates and decides before it
//! changes any session or configuration. The only writes that may precede a
//! refusal are meant for every admitted call: the restore check, and the
//! caller's last-seen time. A refused caller writes nothing at all.
//!
//! **Indexes.** Each record key is in [`State`]'s maps as follows; every
//! mutation keeps all of them in step, and the tests check the invariants after
//! every operation of a randomized model run:
//!
//! | Record | `by_seq` | `by_grant_exp` | `by_last_active` | `unconsumed` | `tomb_gc` |
//! |---|---|---|---|---|---|
//! | live, unconsumed | — | yes | — | yes | — |
//! | live, consumed | yes | yes | yes | — | — |
//! | tombstone | yes | — | — | — | yes |
//!
//! Only consumed records and tombstones are in the change feed: a sign-in that
//! never reaches its token exchange never reaches any backend's mirror.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::time::Duration;

use candid::{Nat, Principal};
use ic_stable_structures::memory_manager::{MemoryManager, VirtualMemory};
use ic_stable_structures::{BTreeMap, Cell, Memory};
use imcp2_session_api::{
    evictable, idle_deadline, idle_purge_cutoff, idle_purge_enabled, CallerStats, Change,
    ChangesPage, CommonError, CommonErrorCase, Config, ConfigPatch, ConfigResult, ConsumeCodeArg,
    ConsumeCodeError, ConsumeCodeErrorCase, ConsumeCodeResult, Counters, DeployKey, DeployPutMode,
    DeployPutOutcome, GetDeployRecordsOk, GetDeployRecordsResult, GetSessionsOk, GetSessionsResult,
    InstallArg, Key, KeyCheck, KeyChecks, KeyChecksResult, ListChangesArg, ListChangesResult,
    Lookup, NamespaceCount, PurgeFilter, PurgeJob, PurgeJobResult, PutDeployRecordsArg,
    PutDeployRecordsError, PutDeployRecordsErrorCase, PutDeployRecordsOk, PutDeployRecordsResult,
    PutSessionArg, PutSessionError, PutSessionErrorCase, PutSessionResult, Status, StatusResult,
    Touch, TouchOk, TouchResult, ABANDON_AFTER, CODE_LOCK_LEN, CODE_PROOF_LEN, CONSUME_WINDOW,
    DEFAULT_PAGE_LIMIT, EVICTION_SCAN, ID_LEN, KEY_CHECK_LEN, KEY_LEN, MAX_DEPLOY_GET_KEYS,
    MAX_DEPLOY_PUTS, MAX_DEPLOY_SEALED_LEN, MAX_DEPLOY_TTL, MAX_GET_KEYS, MAX_GRANT_ACCEPTED,
    MAX_NAMESPACES, MAX_PAGE_LIMIT, MAX_SEALED_LEN, MAX_TOUCH_BATCH, MIN_SEALED_LEN, NAMESPACE_LEN,
    REASON_ADMIN_PURGE, REASON_EVICTED, REASON_IDLE, SEALED_KID_OFFSET, TOMBSTONE_GRACE,
};
use sha2::{Digest, Sha256};

use crate::history::History;
use crate::storage::{
    namespace, ActiveKey, CallerRec, CheckValue, Consumed, DeployRec, DeployRecKey, DeployStats,
    Header, Live, Namespace, NsCount, PurgeState, Rec, RecKey, StoredConfig, StoredPurgeJob,
    TimeKey, Tomb, BY_GRANT_EXP_MEMORY, BY_LAST_ACTIVE_MEMORY, BY_SEQ_MEMORY, CALLERS_MEMORY,
    CONFIG_MEMORY, DEPLOY_BY_EXPIRY_MEMORY, DEPLOY_RECORDS_MEMORY, DEPLOY_STATS_MEMORY,
    HEADER_MEMORY, KEY_CHECKS_MEMORY, NS_COUNTS_MEMORY, PURGE_JOB_MEMORY, RECORDS_MEMORY,
    RETIRED_KIDS_MEMORY, SCHEMA, TOMB_GC_MEMORY, UNCONSUMED_MEMORY,
};

/// The crate version, reported by `get_status`.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The commit the wasm was built from (`GIT_SHA` at build time, set by
/// `scripts/build-session-canister.sh`), reported by `get_status`.
pub(crate) const GIT_COMMIT: &str = match option_env!("GIT_SHA") {
    Some(sha) => sha,
    None => "unknown",
};

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// The restore watermark the wasm installs with: the canister history has not
/// been examined yet. A real change count is never 0 (creation and the install
/// itself are changes), so the first probe recognizes it.
pub(crate) const HISTORY_UNSEEN: u64 = 0;

/// How many distinct callers the callers table records. Only principals that
/// passed the `authorized` check are recorded and the allow-list holds at most
/// 32 at a time, so reaching this takes a thousand node identities rotated
/// through the allow-list over the canister's life; the bound keeps the table
/// (and `get_status`) small regardless.
const MAX_CALLERS: u64 = 1_024;

/// The `opened_by` of a record stored by a caller the full callers table could
/// not record. `admin_purge_sessions{opened_by}` for a principal missing from a
/// full table matches these, so a purge of a compromised identity errs towards
/// purging too much rather than missing its records.
const UNRECORDED_CALLER: u32 = u32::MAX;

/// What the canister's environment says about the current message: everything
/// the state machine would otherwise ask the system API for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Env {
    /// IC time, nanoseconds since the Unix epoch.
    pub now_ns: u64,
    /// The caller of the current message.
    pub caller: Principal,
    /// Whether the caller is a controller of the canister.
    pub is_controller: bool,
    /// The restore counter: a value that changes, outside `init` and
    /// `post_upgrade`, only when the stable state may have been rewound (see
    /// [`State::check_restore`]). An in-process double bumps it when it loads
    /// an older memory copy.
    ///
    /// The wasm does **not** pass `ic0.canister_version` here: the IC
    /// increments that on every executed message, which would read as a
    /// restore on every call. It passes the state's own watermark, so the
    /// per-message check finds nothing, and detects snapshot loads from the
    /// canister history instead (`history.rs`, `State::observe_history`).
    pub canister_version: u64,
    /// For `get_status`.
    pub cycle_balance: u128,
    /// For `get_status`.
    pub stable_memory_bytes: u64,
}

impl Env {
    fn now(&self) -> u64 {
        self.now_ns / NANOS_PER_SEC
    }
}

/// The outcome of one purge timer step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeStep {
    /// The batch budget ran out (all of it, or the routine phases' share while
    /// an admin purge runs) while removals were still due: the caller should
    /// run another step right away instead of waiting for the interval.
    pub more: bool,
    /// Budget units spent: records removed, tombstoned, collected, or scanned
    /// by an admin purge.
    pub processed: u32,
}

/// Who may call a method. One table serves both the methods' own checks and
/// `inspect_message`, so the ingress filter cannot drift from the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Backends in `Config.authorized` (never the anonymous principal).
    Authorized,
    /// Backends, and the controllers (operators reading state).
    AuthorizedOrController,
    /// Controllers only.
    Controller,
}

impl Access {
    /// The access class of method `name`, or `None` for a name the interface
    /// does not have.
    pub(crate) fn of(name: &str) -> Option<Access> {
        match name {
            "put_session"
            | "consume_code"
            | "touch_sessions"
            | "get_sessions"
            | "get_sessions_non_replicated"
            | "list_changes"
            | "list_changes_non_replicated"
            | "put_deploy_records"
            | "get_deploy_records"
            | "get_deploy_records_non_replicated" => Some(Access::Authorized),
            "get_key_checks" | "get_status" => Some(Access::AuthorizedOrController),
            "admin_update_config"
            | "admin_set_key_check"
            | "admin_retire_kid"
            | "admin_purge_sessions" => Some(Access::Controller),
            _ => None,
        }
    }

    fn admits(self, authorized: bool, controller: bool) -> bool {
        match self {
            Access::Authorized => authorized,
            Access::AuthorizedOrController => authorized || controller,
            Access::Controller => controller,
        }
    }
}

/// Whether `inspect_message` accepts an ingress message to method `name` from
/// a caller of the given class.
///
/// It is a cost filter only (each method checks access itself; inter-canister
/// calls never pass through it): it refuses unknown methods and callers the
/// method would refuse anyway, before the canister pays for the message. The
/// two query methods (`*_non_replicated`) are in the table too: a query call
/// never passes through `inspect_message`, but an ingress update call to a
/// query method does.
pub(crate) fn ingress_allowed(name: &str, authorized: bool, controller: bool) -> bool {
    Access::of(name).is_some_and(|a| a.admits(authorized, controller))
}

type Mem<M> = VirtualMemory<M>;

/// The canister's whole persistent state, in stable structures over one
/// `MemoryManager` (layout in `storage.rs`).
pub struct State<M: Memory> {
    config: Cell<StoredConfig, Mem<M>>,
    header: Cell<Header, Mem<M>>,
    records: BTreeMap<RecKey, Rec, Mem<M>>,
    by_seq: BTreeMap<u64, RecKey, Mem<M>>,
    by_grant_exp: BTreeMap<TimeKey, (), Mem<M>>,
    by_last_active: BTreeMap<ActiveKey, (), Mem<M>>,
    unconsumed: BTreeMap<TimeKey, (), Mem<M>>,
    tomb_gc: BTreeMap<TimeKey, (), Mem<M>>,
    ns_counts: BTreeMap<Namespace, NsCount, Mem<M>>,
    key_checks: BTreeMap<u8, CheckValue, Mem<M>>,
    retired_kids: BTreeMap<u8, (), Mem<M>>,
    callers: BTreeMap<Principal, CallerRec, Mem<M>>,
    purge_job: Cell<StoredPurgeJob, Mem<M>>,
    deploy_records: BTreeMap<DeployRecKey, DeployRec, Mem<M>>,
    /// `expires ‖ key` of every deploy record, one entry each.
    deploy_by_expiry: BTreeMap<TimeKey, (), Mem<M>>,
    deploy_stats: Cell<DeployStats, Mem<M>>,
    /// When a timer run last read the canister history (IC seconds), kept in
    /// the heap only: see [`Self::eviction_trusted`].
    probed_at: Option<u64>,
}

/// How long past two purge intervals a history probe keeps eviction trusted
/// ([`State::eviction_trusted`]): room for one run's probe to fail, or to land
/// a little late, before puts at a cap stop evicting.
pub(crate) const EVICTION_PROBE_SLACK: u64 = 60;

impl<M: Memory + Clone> State<M> {
    /// A fresh install (`canister_init`): the default configuration with the
    /// `Init` patch applied, and the restore watermark at the current canister
    /// version.
    ///
    /// Refuses an `Upgrade` argument, and memory that is not empty: on the IC
    /// an install always starts from empty stable memory, so data here means
    /// `load` was meant, and initializing would reset the feed head and epoch
    /// under existing records.
    pub fn init(memory: M, arg: InstallArg, env: &Env) -> Result<Self, String> {
        let InstallArg::Init(patch) = arg else {
            return Err("install argument: a fresh install takes `Init`, not `Upgrade`".into());
        };
        if memory.size() != 0 {
            return Err("stable memory is not empty: an install starts from nothing".into());
        }
        let mut config = Config::default();
        config.apply(&patch)?;
        let mut state = Self::load(memory);
        state.config.set(StoredConfig(config));
        state.header.set(Header { version_watermark: env.canister_version, ..Header::default() });
        Ok(state)
    }

    /// Reopens existing memory: `canister_post_upgrade` (followed by
    /// [`State::post_upgrade`]) and test restores. Structures missing from the
    /// memory (added by a newer layout) start empty.
    pub fn load(memory: M) -> Self {
        let mm = MemoryManager::init(memory);
        State {
            config: Cell::init(mm.get(CONFIG_MEMORY), StoredConfig(Config::default())),
            header: Cell::init(mm.get(HEADER_MEMORY), Header::default()),
            records: BTreeMap::init(mm.get(RECORDS_MEMORY)),
            by_seq: BTreeMap::init(mm.get(BY_SEQ_MEMORY)),
            by_grant_exp: BTreeMap::init(mm.get(BY_GRANT_EXP_MEMORY)),
            by_last_active: BTreeMap::init(mm.get(BY_LAST_ACTIVE_MEMORY)),
            unconsumed: BTreeMap::init(mm.get(UNCONSUMED_MEMORY)),
            tomb_gc: BTreeMap::init(mm.get(TOMB_GC_MEMORY)),
            ns_counts: BTreeMap::init(mm.get(NS_COUNTS_MEMORY)),
            key_checks: BTreeMap::init(mm.get(KEY_CHECKS_MEMORY)),
            retired_kids: BTreeMap::init(mm.get(RETIRED_KIDS_MEMORY)),
            callers: BTreeMap::init(mm.get(CALLERS_MEMORY)),
            purge_job: Cell::init(mm.get(PURGE_JOB_MEMORY), StoredPurgeJob(None)),
            deploy_records: BTreeMap::init(mm.get(DEPLOY_RECORDS_MEMORY)),
            deploy_by_expiry: BTreeMap::init(mm.get(DEPLOY_BY_EXPIRY_MEMORY)),
            deploy_stats: Cell::init(mm.get(DEPLOY_STATS_MEMORY), DeployStats::default()),
            probed_at: None,
        }
    }

    /// Completes an upgrade on [`State::load`]ed memory: validates and applies
    /// the `Upgrade` patch, if any (lowering the idle timeout raises the idle
    /// floor), and sets the restore watermark to the new canister version.
    ///
    /// Refuses an `Init` argument, which would silently discard the running
    /// configuration, and memory of an unknown schema (a rollback across a
    /// migration). The caller traps on `Err`, which fails the upgrade and keeps
    /// the previous module.
    ///
    /// It does not run the restore check itself. In the wasm it is passed the
    /// stored watermark, which it keeps, so the first history probe after the
    /// upgrade examines every change since the last probe, a snapshot load
    /// directly before the upgrade included (`State::observe_history`).
    pub fn post_upgrade(&mut self, arg: InstallArg, env: &Env) -> Result<(), String> {
        let InstallArg::Upgrade(patch) = arg else {
            return Err("install argument: an upgrade takes `Upgrade`, not `Init`".into());
        };
        let schema = self.header.get().schema;
        if schema != SCHEMA {
            return Err(format!(
                "stable memory has schema {schema}, this module reads schema {SCHEMA}"
            ));
        }
        if let Some(patch) = patch {
            self.apply_config(env, &patch)?;
        }
        self.update_header(|h| h.version_watermark = env.canister_version);
        Ok(())
    }

    /// Stores a new session record at redeem, unconsumed and outside the feed.
    ///
    /// Create-only and idempotent per `op_id`: the same key with the same
    /// `op_id` returns the stored record (whatever the retry's other fields),
    /// so a redeem retried on any node adopts the one record; another `op_id`
    /// is `AlreadyExists`, a tombstoned key `Deleted`. A session the running
    /// admin purge's filter matches is `PurgeInProgress` (see
    /// [`Self::purge_job_matches`]). At a capacity cap it evicts at most one
    /// record, and only one whose idleness can be trusted (see [`evictable`]).
    pub fn put_session(&mut self, env: &Env, arg: PutSessionArg) -> PutSessionResult {
        if !self.admits(Access::Authorized, env) {
            return Err(PutSessionError::of(PutSessionErrorCase::Unauthorized));
        }
        self.check_restore(env);
        self.note_caller(env, |_| {});
        let now = env.now();
        let invalid = |detail: String| PutSessionError::invalid_argument(detail);
        let key: RecKey = fixed("key", &arg.key).map_err(invalid)?;
        let op_id = fixed::<ID_LEN>("op_id", &arg.op_id).map_err(invalid)?;
        let code_lock = fixed::<CODE_LOCK_LEN>("code_lock", &arg.code_lock).map_err(invalid)?;
        // At least the envelope's header, so that a purge by key id can
        // classify every record (`SEALED_KID_OFFSET`).
        if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&arg.sealed.len()) {
            return Err(invalid(format!(
                "sealed: expected {MIN_SEALED_LEN}..={MAX_SEALED_LEN} bytes, got {}",
                arg.sealed.len()
            )));
        }
        match self.records.get(&key) {
            Some(Rec::Live(live)) if live.op_id == op_id => return Ok(live.to_record(&key)),
            Some(Rec::Live(_)) => {
                return Err(PutSessionError::of(PutSessionErrorCase::AlreadyExists))
            }
            Some(Rec::Tomb(_)) => return Err(PutSessionError::of(PutSessionErrorCase::Deleted)),
            None => {}
        }
        if arg.grant_expires_at <= now {
            return Err(PutSessionError::of(PutSessionErrorCase::GrantExpired));
        }
        if arg.grant_expires_at > now.saturating_add(MAX_GRANT_ACCEPTED) {
            return Err(invalid(format!(
                "grant_expires_at: at most now + {MAX_GRANT_ACCEPTED} s ({}), got {}",
                now.saturating_add(MAX_GRANT_ACCEPTED),
                arg.grant_expires_at
            )));
        }
        if self.purge_job_matches(&key, &arg.sealed, &env.caller, now) {
            return Err(PutSessionError::of(PutSessionErrorCase::PurgeInProgress));
        }
        self.make_room(env, &namespace(&key))?;

        let opened_by = self.note_caller(env, |c| c.opened += 1);
        let live = Live {
            seq: 0,
            op_id,
            code_lock,
            consumed: None,
            created: now,
            grant_exp: arg.grant_expires_at,
            last_active: now,
            opened_by,
            sealed: arg.sealed,
        };
        let record = live.to_record(&key);
        self.unconsumed.insert(TimeKey { at: now, key }, ());
        self.by_grant_exp.insert(TimeKey { at: live.grant_exp, key }, ());
        self.records.insert(key, Rec::Live(live));
        self.count_ns(&namespace(&key), |c| c.sessions += 1);
        self.update_header(|h| h.counters.opened += 1);
        Ok(record)
    }

    /// Exchanges an authorization code: checks the code proof against the
    /// record's lock, marks the record consumed (its `last_active_at` becomes
    /// the consumption time), gives it a feed position and returns it.
    ///
    /// The order of the checks is deliberate. The proof comes first, so nothing
    /// about the record's state is revealed without it, and a wrong proof
    /// leaves the record untouched. A consumed record then answers by
    /// `exchange_id` alone, without the window: the outcome of an exchange is
    /// fixed once it happened, so a slow retry from any node gets the same
    /// record (and so the same token), and another exchange is told the code
    /// was used rather than that it expired.
    ///
    /// An unconsumed record created before the last detected restore, in an
    /// earlier second, is refused as `CodeExpired` whatever its window says
    /// (`Header::consume_fence_at`). A snapshot taken before its exchange and
    /// loaded after it brings the record back unconsumed, and consuming it
    /// again would record a second consumption time, and so mint a second
    /// token, for an exchange the client already completed (the node's cache
    /// of that answer can be gone, or on another node). The canister cannot
    /// tell such a record from one never exchanged, so neither is consumed
    /// any more: the sign-in starts again, as one the load lost does. That
    /// takes the detection: between the load and the probe that sees it, the
    /// record is consumed as any other (see [`State::check_restore`]).
    pub fn consume_code(&mut self, env: &Env, arg: ConsumeCodeArg) -> ConsumeCodeResult {
        if !self.admits(Access::Authorized, env) {
            return Err(ConsumeCodeError::of(ConsumeCodeErrorCase::Unauthorized));
        }
        self.check_restore(env);
        self.note_caller(env, |_| {});
        let now = env.now();
        let invalid = |detail: String| ConsumeCodeError::invalid_argument(detail);
        let key: RecKey = fixed("key", &arg.key).map_err(invalid)?;
        let exchange_id = fixed::<ID_LEN>("exchange_id", &arg.exchange_id).map_err(invalid)?;
        let proof = fixed::<CODE_PROOF_LEN>("code_proof", &arg.code_proof).map_err(invalid)?;
        let mut live = match self.records.get(&key) {
            None => return Err(ConsumeCodeError::of(ConsumeCodeErrorCase::NotFound)),
            Some(Rec::Tomb(_)) => return Err(ConsumeCodeError::of(ConsumeCodeErrorCase::Deleted)),
            Some(Rec::Live(live)) => live,
        };
        if !proof_matches(&proof, &live.code_lock) {
            return Err(ConsumeCodeError::of(ConsumeCodeErrorCase::BadProof));
        }
        if let Some(consumed) = live.consumed {
            return if consumed.by == exchange_id {
                Ok(live.to_record(&key))
            } else {
                Err(ConsumeCodeError::of(ConsumeCodeErrorCase::AlreadyConsumed))
            };
        }
        if now > live.created.saturating_add(CONSUME_WINDOW)
            || live.created < self.header.get().consume_fence_at
        {
            return Err(ConsumeCodeError::of(ConsumeCodeErrorCase::CodeExpired));
        }

        let seq = self.next_seq(env);
        self.unconsumed.remove(&TimeKey { at: live.created, key });
        live.seq = seq;
        live.consumed = Some(Consumed { by: exchange_id, at: now });
        // The exchange is the session's first use, and the consumption time is
        // what every access token for it carries: a backend that has not
        // reported the session yet judges its age from that time
        // (`should_report_session_activity_promptly`), so the canister must
        // not hold an older one.
        live.last_active = now;
        self.by_seq.insert(seq, key);
        self.by_last_active.insert(ActiveKey::new(&key, live.last_active), ());
        let record = live.to_record(&key);
        self.records.insert(key, Rec::Live(live));
        self.note_caller(env, |c| c.consumed += 1);
        self.update_header(|h| h.counters.consumed += 1);
        Ok(record)
    }

    /// Reports activity: raises each consumed record's `last_active_at` to
    /// `min(touch, now)` (never lowers it, and never trusts a backend clock
    /// ahead of the canister's). Keys without a consumed live record (absent,
    /// deleted, or still unconsumed, which no token can exist for) come back
    /// in `unknown`; a touch never creates or resurrects anything.
    pub fn touch_sessions(&mut self, env: &Env, touches: Vec<Touch>) -> TouchResult {
        if !self.admits(Access::Authorized, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        self.check_restore(env);
        self.note_caller(env, |_| {});
        if touches.len() > MAX_TOUCH_BATCH {
            return Err(CommonError::invalid_argument(format!(
                "at most {MAX_TOUCH_BATCH} touches per call, got {}",
                touches.len()
            )));
        }
        // Every key is validated before the first write, so a malformed batch
        // changes nothing.
        let touches = touches
            .into_iter()
            .enumerate()
            .map(|(i, t)| Ok((fixed_named::<KEY_LEN>(&t.key, || format!("touches[{i}].key"))?, t)))
            .collect::<Result<Vec<_>, String>>()
            .map_err(CommonError::invalid_argument)?;
        let now = env.now();
        let mut updated = 0;
        let mut unknown = Vec::new();
        for (key, touch) in touches {
            match self.records.get(&key) {
                Some(Rec::Live(mut live)) if live.consumed.is_some() => {
                    let at = touch.last_active_at.min(now);
                    if at > live.last_active {
                        self.by_last_active.remove(&ActiveKey::new(&key, live.last_active));
                        self.by_last_active.insert(ActiveKey::new(&key, at), ());
                        live.last_active = at;
                        self.records.insert(key, Rec::Live(live));
                        updated += 1;
                    }
                }
                _ => unknown.push(touch.key),
            }
        }
        Ok(TouchOk { updated, unknown })
    }

    /// Looks keys up, in request order. Unconsumed records are returned too: a
    /// redeem replayed on another node recognizes its own put by `op_id`.
    pub fn get_sessions(&self, env: &Env, keys: Vec<Key>) -> GetSessionsResult {
        if !self.admits(Access::Authorized, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        if keys.len() > MAX_GET_KEYS {
            return Err(CommonError::invalid_argument(format!(
                "at most {MAX_GET_KEYS} keys per call, got {}",
                keys.len()
            )));
        }
        let items = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let key = fixed_named::<KEY_LEN>(key, || format!("keys[{i}]"))?;
                Ok(match self.records.get(&key) {
                    Some(Rec::Live(live)) => Lookup::Live(live.to_record(&key)),
                    Some(Rec::Tomb(tomb)) => Lookup::Deleted(tomb.to_tombstone(&key)),
                    None => Lookup::Absent,
                })
            })
            .collect::<Result<_, String>>()
            .map_err(CommonError::invalid_argument)?;
        Ok(GetSessionsOk { items, epoch: self.header.get().epoch, now_ns: env.now_ns })
    }

    /// Stores, replaces or releases deploy records, all of the puts or none
    /// (see [`DeployPutMode`]). What each record is the canister cannot tell
    /// and need not: it keeps a sealed blob under a key with who stored it, a
    /// revision and an expiry, and consensus orders the calls. So of two
    /// backends that `Create` under one key, one stores, and the other is
    /// answered with what the first stored.
    ///
    /// A record past its expiry counts as absent here, purged or not: a put
    /// that finds one stores over it. A put in conflict leaves the whole call
    /// unapplied and is answered `Ok`, with the record in its way: that is an
    /// answer a backend acts on, not a failure. A release is never in
    /// conflict: it removes the caller's own record at the revision it names,
    /// and leaves anything else as it is. At a cap a call that would
    /// add is refused, and nothing is evicted to make room: a record given up
    /// before its time would let the deploy it stands for run again. Records
    /// past their expiry are removed first, within one purge batch.
    pub fn put_deploy_records(
        &mut self,
        env: &Env,
        arg: PutDeployRecordsArg,
    ) -> PutDeployRecordsResult {
        if !self.admits(Access::Authorized, env) {
            return Err(PutDeployRecordsError::of(PutDeployRecordsErrorCase::Unauthorized));
        }
        self.check_restore(env);
        self.note_caller(env, |_| {});
        let now = env.now();
        let invalid = PutDeployRecordsError::invalid_argument;
        if arg.puts.is_empty() || arg.puts.len() > MAX_DEPLOY_PUTS {
            return Err(invalid(format!(
                "puts: 1 to {MAX_DEPLOY_PUTS} per call, got {}",
                arg.puts.len()
            )));
        }
        let mut keys: Vec<DeployRecKey> = Vec::with_capacity(arg.puts.len());
        let mut incoming = 0u64;
        for (i, put) in arg.puts.iter().enumerate() {
            let key = fixed_named(&put.key, || format!("puts[{i}].key")).map_err(invalid)?;
            if keys.contains(&key) {
                return Err(invalid(format!("puts[{i}].key: the same key twice in one call")));
            }
            keys.push(key);
            // Neither stores anything: their `ttl_secs` and `sealed` are not
            // read.
            if matches!(put.mode, DeployPutMode::Release | DeployPutMode::Absent) {
                continue;
            }
            // At least the envelope's header, as for a session: the key id
            // is readable in every record (`SEALED_KID_OFFSET`).
            if !(MIN_SEALED_LEN..=MAX_DEPLOY_SEALED_LEN).contains(&put.sealed.len()) {
                return Err(invalid(format!(
                    "puts[{i}].sealed: expected {MIN_SEALED_LEN}..={MAX_DEPLOY_SEALED_LEN} \
                     bytes, got {}",
                    put.sealed.len()
                )));
            }
            if !(1..=MAX_DEPLOY_TTL).contains(&put.ttl_secs) {
                return Err(invalid(format!(
                    "puts[{i}].ttl_secs: must be in 1..={MAX_DEPLOY_TTL}, got {}",
                    put.ttl_secs
                )));
            }
            incoming += put.sealed.len() as u64;
        }
        // Room is made of what has lapsed before anything is decided, so
        // that what is read below is what is written over.
        let (records_cap, bytes_cap) =
            (self.config().deploy_records_cap(), self.config().deploy_bytes_cap());
        let stats = self.deploy_stats.get().clone();
        if stats.records + arg.puts.len() as u64 > records_cap || stats.bytes + incoming > bytes_cap
        {
            let mut budget = self.config().purge_batch;
            self.purge_deploy_records(now, &mut budget);
        }

        // What each put does, decided for all of them before any is applied.
        let mut steps = Vec::with_capacity(keys.len());
        let mut outcomes = Vec::with_capacity(keys.len());
        for (put, key) in arg.puts.iter().zip(&keys) {
            let stored = self.deploy_records.get(key);
            let live = stored.as_ref().filter(|rec| rec.expires > now);
            let own = live.is_some_and(|rec| rec.owner == env.caller);
            // The caller's own record, as this put would store it: a retry.
            let same =
                live.is_some_and(|rec| own && rec.rev == put.rev && rec.sealed == put.sealed);
            let step = match (put.mode, live) {
                (DeployPutMode::Release | DeployPutMode::Absent, None) => Some(DeployStep::Leave),
                (_, None) => Some(DeployStep::Store),
                // A put that only checks: any record under its key, whoever
                // stored it and at whatever revision, keeps the call from
                // being applied. It has no retry to tell apart, since it
                // stores nothing.
                (DeployPutMode::Absent, Some(_)) => None,
                (DeployPutMode::Keep, Some(_)) => Some(DeployStep::Leave),
                (DeployPutMode::Create, Some(_)) => same.then_some(DeployStep::Leave),
                // The same revision again stores the record again: that is
                // how a lease is renewed under the revision it was taken
                // with, which is what its release names.
                (DeployPutMode::Update, Some(rec)) => {
                    (own && put.rev >= rec.rev).then_some(DeployStep::Replace)
                }
                // Only the very state the caller names: a release that comes
                // late, after its owner stored the record anew for something
                // else, removes nothing. Nor does one of another backend's
                // record, and neither is a conflict: what a release asks for,
                // that its caller hold the record no more, is so either way.
                (DeployPutMode::Release, Some(rec)) => Some(match own && rec.rev == put.rev {
                    true => DeployStep::Remove,
                    false => DeployStep::Leave,
                }),
            };
            outcomes.push(DeployPutOutcome {
                conflict: step.is_none(),
                existing: live.map(|rec| rec.to_record(key)),
            });
            steps.push((step, stored));
        }
        if outcomes.iter().any(|outcome| outcome.conflict) {
            return Ok(PutDeployRecordsOk { applied: false, outcomes, now_ns: env.now_ns });
        }

        // What the call leaves stored, against the caps: a call is held to
        // a cap only in what it adds to on balance, all of its puts taken
        // together. One that leaves the store no fuller goes through on a
        // store that a lowered cap left over it, though one of its puts
        // stores a record: it releases as much as it stores.
        let before = self.deploy_stats.get().clone();
        let mut after = before.clone();
        for ((step, stored), put) in steps.iter().zip(&arg.puts) {
            let held = stored.as_ref().map_or(0, |rec| rec.sealed.len() as u64);
            match step {
                Some(DeployStep::Store | DeployStep::Replace) => {
                    let new = put.sealed.len() as u64;
                    match stored {
                        // Stored over one past its expiry: that one is gone.
                        Some(_) if matches!(step, Some(DeployStep::Store)) => after.removed += 1,
                        Some(_) => {}
                        None => after.records += 1,
                    }
                    after.bytes = after.bytes.saturating_sub(held) + new;
                    after.stored += 1;
                }
                Some(DeployStep::Remove) => {
                    after.records = after.records.saturating_sub(1);
                    after.bytes = after.bytes.saturating_sub(held);
                    after.removed += 1;
                }
                Some(DeployStep::Leave) | None => {}
            }
        }
        let over = |after: u64, before: u64, cap: u64| after > cap && after > before;
        if over(after.records, before.records, records_cap)
            || over(after.bytes, before.bytes, bytes_cap)
        {
            self.update_deploy_stats(|stats| stats.refused += 1);
            return Err(PutDeployRecordsError::new(
                PutDeployRecordsErrorCase::CapacityExceeded,
                format!(
                    "the deploy records are at capacity ({} of {records_cap} records, {} of \
                     {bytes_cap} bytes)",
                    after.records, after.bytes
                ),
            ));
        }

        for (((step, stored), put), key) in steps.into_iter().zip(arg.puts).zip(&keys) {
            match step {
                Some(DeployStep::Store | DeployStep::Replace) => {
                    if let Some(old) = &stored {
                        self.deploy_by_expiry.remove(&TimeKey { at: old.expires, key: *key });
                    }
                    let created = match (&step, &stored) {
                        (Some(DeployStep::Replace), Some(old)) => old.created,
                        _ => now,
                    };
                    let expires = now.saturating_add(put.ttl_secs);
                    self.deploy_by_expiry.insert(TimeKey { at: expires, key: *key }, ());
                    self.deploy_records.insert(
                        *key,
                        DeployRec {
                            owner: env.caller,
                            rev: put.rev,
                            created,
                            updated: now,
                            expires,
                            sealed: put.sealed,
                        },
                    );
                }
                Some(DeployStep::Remove) => {
                    if let Some(old) = &stored {
                        self.deploy_by_expiry.remove(&TimeKey { at: old.expires, key: *key });
                    }
                    self.deploy_records.remove(key);
                }
                Some(DeployStep::Leave) | None => {}
            }
        }
        self.deploy_stats.set(after);
        Ok(PutDeployRecordsOk { applied: true, outcomes, now_ns: env.now_ns })
    }

    /// Looks deploy records up by key: each one within its time, or `None`.
    pub fn get_deploy_records(&self, env: &Env, keys: Vec<DeployKey>) -> GetDeployRecordsResult {
        if !self.admits(Access::Authorized, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        if keys.len() > MAX_DEPLOY_GET_KEYS {
            return Err(CommonError::invalid_argument(format!(
                "at most {MAX_DEPLOY_GET_KEYS} keys per call, got {}",
                keys.len()
            )));
        }
        let now = env.now();
        let items = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let key: DeployRecKey = fixed_named(key, || format!("keys[{i}]"))?;
                let live = self.deploy_records.get(&key).filter(|rec| rec.expires > now);
                Ok(live.map(|rec| rec.to_record(&key)))
            })
            .collect::<Result<_, String>>()
            .map_err(CommonError::invalid_argument)?;
        Ok(GetDeployRecordsOk { items, epoch: self.header.get().epoch, now_ns: env.now_ns })
    }

    /// A page of the compacted change feed: the current state of each key with
    /// a feed position after `after`, in position order.
    ///
    /// `limit` defaults to [`DEFAULT_PAGE_LIMIT`] and is clamped to
    /// `1..=`[`MAX_PAGE_LIMIT`] (a zero limit would page forever). `complete`
    /// says nothing exists after `next_after`, which is then `max(after, head)`
    /// rather than the last change, so a cursor also moves past positions that
    /// compaction removed.
    pub fn list_changes(&self, env: &Env, arg: ListChangesArg) -> ListChangesResult {
        if !self.admits(Access::Authorized, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        let limit = arg.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, MAX_PAGE_LIMIT) as usize;
        let mut changes = Vec::new();
        let mut last_seq = arg.after;
        let mut complete = true;
        for entry in self.by_seq.range((Excluded(arg.after), Unbounded)) {
            if changes.len() == limit {
                complete = false;
                break;
            }
            let key = entry.value();
            last_seq = *entry.key();
            // Every feed position names a consumed record or a tombstone (the
            // index invariants); a dangling one is skipped, not served.
            match self.records.get(&key) {
                Some(Rec::Live(live)) => changes.push(Change::Live(live.to_record(&key))),
                Some(Rec::Tomb(tomb)) => changes.push(Change::Deleted(tomb.to_tombstone(&key))),
                None => {}
            }
        }
        let h = self.header.get();
        let next_after = if complete { arg.after.max(h.head) } else { last_seq };
        Ok(ChangesPage {
            changes,
            complete,
            next_after,
            head: h.head,
            epoch: h.epoch,
            now_ns: env.now_ns,
            idle_timeout_secs: self.config().idle_timeout_secs,
            idle_floor_at: h.idle_floor_at,
            key_checks_version: h.key_checks_version,
        })
    }

    /// The published key checks and retired kids.
    pub fn get_key_checks(&self, env: &Env) -> KeyChecksResult {
        if !self.admits(Access::AuthorizedOrController, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        Ok(self.key_checks_view(env))
    }

    /// Everything an operator (or a backend's gauges) needs to see.
    pub fn get_status(&self, env: &Env) -> StatusResult {
        if !self.admits(Access::AuthorizedOrController, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        let config = self.config().clone();
        let h = self.header.get();
        let deploys = self.deploy_stats.get().clone();
        let per_namespace: Vec<NamespaceCount> = self
            .ns_counts
            .iter()
            .map(|e| {
                let c = e.value();
                NamespaceCount {
                    namespace: e.key().to_vec(),
                    sessions: c.sessions,
                    tombstones: c.tombstones,
                }
            })
            .collect();
        let callers = self
            .callers
            .iter()
            .map(|e| {
                let (caller, c) = (*e.key(), e.value());
                CallerStats {
                    caller,
                    authorized: self.is_authorized(&caller),
                    opened: c.opened,
                    consumed: c.consumed,
                    last_seen_at: c.last_seen_at,
                }
            })
            .collect();
        Ok(Status {
            version: VERSION.to_string(),
            git_commit: GIT_COMMIT.to_string(),
            sessions: per_namespace.iter().map(|n| n.sessions).sum(),
            tombstones: per_namespace.iter().map(|n| n.tombstones).sum(),
            per_namespace,
            head: h.head,
            epoch: h.epoch,
            idle_floor_at: h.idle_floor_at,
            key_checks: self.key_checks_view(env),
            callers,
            purge_job: self.purge_job.get().0.as_ref().map(|s| s.job.clone()),
            counters: Counters {
                deploy_stored: Some(deploys.stored),
                deploy_removed: Some(deploys.removed),
                deploy_refused: Some(deploys.refused),
                ..h.counters.clone()
            },
            last_purge_at: h.last_purge_at,
            purge_backlog_secs: self.purge_backlog(env.now(), &config),
            cycle_balance: Nat::from(env.cycle_balance),
            stable_memory_bytes: env.stable_memory_bytes,
            now_ns: env.now_ns,
            deploy_records: Some(deploys.records),
            deploy_bytes: Some(deploys.bytes),
            config,
        })
    }

    /// Validates and applies a configuration patch. Lowering the idle timeout
    /// raises the idle floor to now: sessions were not touched under the
    /// longer timeout (touches are only sent while they can matter), so their
    /// `last_active_at` is stale, and the floor gives every one a full new
    /// timeout. Raising it needs no floor. An empty patch changes nothing; the
    /// caller still re-arms the purge timer and this still runs the restore
    /// check, which is what the runbook uses it for after a snapshot load.
    pub fn admin_update_config(&mut self, env: &Env, patch: ConfigPatch) -> ConfigResult {
        if !self.admits(Access::Controller, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        self.check_restore(env);
        self.apply_config(env, &patch).map_err(CommonError::invalid_argument)
    }

    /// Publishes the key check of a kid. Kid 0 is not a keyring kid (they are
    /// 1–255) and a retired kid stays retired. The same value again changes
    /// nothing (an admin-journal replay is a no-op); a different value needs
    /// `replace`, so a typo cannot silently invalidate a key every backend is
    /// sealing with. Each change bumps the key checks version, which tells the
    /// backends to refetch.
    pub fn admin_set_key_check(
        &mut self,
        env: &Env,
        check: KeyCheck,
        replace: bool,
    ) -> KeyChecksResult {
        if !self.admits(Access::Controller, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        self.check_restore(env);
        let kid = check.kid;
        if kid == 0 {
            return Err(CommonError::invalid_argument("kid: 0 is not a key id (1..=255)"));
        }
        if self.retired_kids.contains_key(&kid) {
            return Err(CommonError::invalid_argument(format!(
                "kid: {kid} is retired and cannot be published again"
            )));
        }
        let value =
            fixed::<KEY_CHECK_LEN>("check", &check.check).map_err(CommonError::invalid_argument)?;
        match self.key_checks.get(&kid) {
            Some(existing) if existing == value => {}
            Some(_) if !replace => {
                return Err(CommonError::invalid_argument(format!(
                    "kid {kid} already has a different check; pass replace = true to replace it"
                )));
            }
            _ => {
                self.key_checks.insert(kid, value);
                self.update_header(|h| h.key_checks_version += 1);
            }
        }
        Ok(self.key_checks_view(env))
    }

    /// Retires a kid for good: its check is removed and every value sealed
    /// under it becomes invalid on every backend. Retiring a retired kid is a
    /// no-op (journal replays); retiring an unpublished one is allowed, to
    /// refuse a kid before anyone uses it.
    pub fn admin_retire_kid(&mut self, env: &Env, kid: u8) -> KeyChecksResult {
        if !self.admits(Access::Controller, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        self.check_restore(env);
        if kid == 0 {
            return Err(CommonError::invalid_argument("kid: 0 is not a key id (1..=255)"));
        }
        if !self.retired_kids.contains_key(&kid) {
            self.key_checks.remove(&kid);
            self.retired_kids.insert(kid, ());
            self.update_header(|h| h.key_checks_version += 1);
        }
        Ok(self.key_checks_view(env))
    }

    /// Starts an admin purge: the purge timer then turns every live record
    /// matching all set fields of `filter` into a tombstone (reason
    /// `admin_purge`), resuming across steps. One job runs at a time; starting
    /// another while one runs is refused (`CommonErrorCase::PurgeInProgress`)
    /// rather than abandoning it half done.
    pub fn admin_purge_sessions(&mut self, env: &Env, filter: PurgeFilter) -> PurgeJobResult {
        if !self.admits(Access::Controller, env) {
            return Err(CommonError::of(CommonErrorCase::Unauthorized));
        }
        self.check_restore(env);
        if let Some(ns) = filter.namespace.as_option() {
            if ns.len() != NAMESPACE_LEN {
                return Err(CommonError::invalid_argument(format!(
                    "namespace: expected {NAMESPACE_LEN} bytes, got {}",
                    ns.len()
                )));
            }
        }
        if let (Some(&from), Some(&to)) =
            (filter.created_from.as_option(), filter.created_to.as_option())
        {
            if from > to {
                return Err(CommonError::invalid_argument(format!(
                    "created_from ({from}) is after created_to ({to})"
                )));
            }
        }
        if let Some(running) = self.purge_job.get().0.as_ref().filter(|s| !s.job.done) {
            return Err(CommonError::new(
                CommonErrorCase::PurgeInProgress,
                format!(
                    "the purge started at {} has scanned {} records; wait for it to finish",
                    running.job.started_at, running.job.scanned
                ),
            ));
        }
        let opened_by_index =
            filter.opened_by.as_option().and_then(|p| match self.callers.get(p) {
                Some(c) => Some(c.index),
                None => (self.callers.len() >= MAX_CALLERS).then_some(UNRECORDED_CALLER),
            });
        let job = PurgeJob { filter, started_at: env.now(), scanned: 0, purged: 0, done: false };
        self.purge_job.set(StoredPurgeJob(Some(PurgeState {
            job: job.clone(),
            opened_by_index,
            cursor: None,
        })));
        Ok(job)
    }

    /// One purge timer step, spending at most `purge_batch` budget units, in
    /// this order:
    ///
    /// 1. **Abandoned** unconsumed records (`created + ABANDON_AFTER <= now`),
    ///    removed silently: they never entered the feed and no token exists.
    /// 2. **Expired** records (`grant_exp <= now`), removed silently: every
    ///    backend drops a session at its grant expiry on its own.
    /// 3. **Idle** consumed records, per namespace, once [`idle_purge_enabled`]:
    ///    tombstoned (reason `idle`) so the backends end them. Only when
    ///    `history_observed` (below).
    /// 4. **Tombstones** past `grant_exp + TOMBSTONE_GRACE`, collected with
    ///    their feed position.
    /// 5. **Deploy records** past their expiry, removed silently: each counts
    ///    as absent from its expiry on, so this only frees the room.
    /// 6. The **admin purge** job, if one runs: a resumable scan. While it
    ///    runs, half the budget is held back for it, and it also gets what
    ///    phases 1 to 5 leave: otherwise a backlog of routine removals could
    ///    take every unit, run after run, and keep an emergency purge waiting.
    ///
    /// `history_observed` says whether this run's restore probe read the
    /// canister history and handed it to `State::observe_history`. When it
    /// did not (the `canister_info` call failed, or its reply did not decode),
    /// the step skips phase 3. The idle phase is the only one that judges
    /// `last_active` and `idle_floor_at`, and a snapshot load leaves both
    /// stale until a probe detects the load: activity reported after the
    /// snapshot is lost, and the floor the detection raises is not raised
    /// yet. Running it then would tombstone users who were active minutes
    /// before the load, and a tombstone is final on every backend, so a later
    /// successful probe could not undo it. In the wasm the per-message
    /// [`State::check_restore`] cannot see a load either (see
    /// [`Env::canister_version`]), so the probe is the only evidence. The
    /// other phases depend only on IC time and record fields, which a load
    /// does not falsify, and still run. [`PurgeStep::more`] still counts
    /// overdue idle records, so a step that spent its budget on the other
    /// phases is followed by another run at once, whose probe tries again;
    /// otherwise the next interval does. In-process doubles, whose probe
    /// cannot fail, pass `true`.
    ///
    /// Not an endpoint: only the timer calls it, so there is no caller to
    /// check. It runs the restore check like every update.
    pub fn purge_step(&mut self, env: &Env, history_observed: bool) -> PurgeStep {
        self.check_restore(env);
        let now = env.now();
        if history_observed {
            self.note_probe(now);
        }
        let budget = self.config().purge_batch;
        let reserved = if self.purge_job_running() { budget / 2 } else { 0 };
        let mut left = budget - reserved;
        self.purge_abandoned(now, &mut left);
        self.purge_expired(now, &mut left);
        if history_observed {
            self.purge_idle(env, &mut left);
        }
        self.collect_tombstones(now, &mut left);
        self.purge_deploy_records(now, &mut left);
        // The routine phases may have run out of their share with removals
        // still due while the admin purge then finishes on fewer units than it
        // was given: the units left over do not mean nothing is due.
        let routine_exhausted = left == 0;
        left += reserved;
        self.advance_purge_job(env, &mut left);
        self.update_header(|h| h.last_purge_at = now);
        let more = (routine_exhausted || left == 0) && self.has_due_work(now);
        PurgeStep { more, processed: budget - left }
    }

    /// Detects a snapshot load. The watermark is the restore counter
    /// ([`Env::canister_version`]) that `init`, `post_upgrade` or the last
    /// detection saw; any other value means the stable state was rewound.
    /// Then:
    ///
    /// * the epoch moves to `max(epoch + 1, now_ns + counter)`, which backends
    ///   take as "discard your mirror and resync". The epoch is part of the
    ///   snapshot, so a load rewinds it: counted from it alone, loading one
    ///   snapshot twice would hand out the epoch of the first load again, and
    ///   a backend that already synced it would never notice the second. IC
    ///   time is not part of a snapshot and only grows on a canister. The
    ///   interface spec leaves different canisters' times unrelated, but the IC
    ///   keeps every subnet's close to real time, and moving a state to
    ///   another canister (loading a snapshot taken on one of its subnet, or
    ///   one downloaded and uploaded across subnets) takes longer than the
    ///   skew between them. So IC time puts the new epoch above every one
    ///   handed out before, on this canister or the one the state came from.
    ///   The counter, which grows with every load under one canister id, keeps
    ///   two loads detected at the same time apart (an in-process double's
    ///   clock can stand still). Backends need the order, not just a
    ///   difference: they also take an answer of a lower epoch for a replica
    ///   still serving the state before a load;
    /// * the idle floor rises to now, since activity recorded after the
    ///   snapshot was lost and the restored `last_active_at` values are stale;
    /// * the consume fence rises to now: no unconsumed record created in an
    ///   earlier second is consumed any more ([`State::consume_code`]), since
    ///   the load may have undone its exchange. Every record the load brought
    ///   back is among them: it was created before the snapshot, and the
    ///   snapshot, the exchange the load undid, the load and the probe's round
    ///   trip do not fit in one second. A sign-in begun in the second of the
    ///   detection is not; one begun between the load and its detection is,
    ///   and starts again. A renaming, or anything else taken for a load (see
    ///   [`State::observe_history`]), costs the sign-ins in flight the same.
    ///
    /// In the wasm the counter passed here is always the watermark itself, so
    /// this finds nothing; the timer's history probe applies a load it finds
    /// with the history's change count as the counter
    /// (`State::observe_history`).
    pub fn check_restore(&mut self, env: &Env) {
        if self.header.get().version_watermark != env.canister_version {
            self.restored(env);
        }
    }

    /// Applies a detected restore (see [`State::check_restore`]); the
    /// watermark becomes `env.canister_version`.
    fn restored(&mut self, env: &Env) {
        let now = env.now();
        let fresh = env.now_ns.saturating_add(env.canister_version);
        self.update_header(|h| {
            h.epoch = h.epoch.saturating_add(1).max(fresh);
            h.idle_floor_at = h.idle_floor_at.max(now);
            h.consume_fence_at = h.consume_fence_at.max(now);
            h.counters.restores_detected += 1;
            h.version_watermark = env.canister_version;
        });
    }

    /// How often the purge timer fires.
    pub fn purge_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.config().purge_interval_secs))
    }

    /// The current epoch, for `lib.rs` to log detected restores.
    pub(crate) fn epoch(&self) -> u64 {
        self.header.get().epoch
    }

    /// The restore watermark: what the wasm passes as
    /// [`Env::canister_version`] (see there), and in the wasm the number of
    /// canister history changes already examined.
    pub(crate) fn restore_watermark(&self) -> u64 {
        self.header.get().version_watermark
    }

    /// Applies a probe of the history of `canister` (`canister_self`, read by
    /// `history.rs`), the wasm's restore signal. Changes past the watermark
    /// are examined once: if one of them loaded a snapshot (or some are out
    /// of view), the restore is applied with the history's change count as
    /// the counter ([`State::check_restore`]); otherwise the watermark just
    /// moves past them (upgrades, controller changes).
    ///
    /// A watermark of [`HISTORY_UNSEEN`] means the history was never examined:
    /// a fresh install, which cannot query it synchronously, or the state of a
    /// snapshot taken before the first probe succeeded, loaded since. For it a
    /// load counts only after the code's latest install
    /// ([`History::loaded_since_install`]); earlier changes belong to previous
    /// installs.
    ///
    /// The watermark counts the changes of one canister's history, the one
    /// the header names (`history_canister`). A probe of another canister's
    /// history means a snapshot load brought this state from there (a load
    /// restores the header with the rest; nothing else moves a state between
    /// canisters), and its count says nothing about that load: it may even
    /// equal the watermark. So it counts as a load, whatever the counts, and
    /// the watermark restarts at this history's count, under this canister. A
    /// renaming of the canister (the last step of a canister migration)
    /// changes the id the probe reads as well, and is taken for a load the
    /// same way: one resync for a migration. A header that names no canister
    /// (written before it recorded one) is taken to be this canister's, and
    /// the counts decide, as they did then; the probe then names it. Under the
    /// same canister a probe that shows exactly the watermark finds nothing.
    ///
    /// One that shows fewer changes than the watermark is not the history the
    /// watermark counts either: under one canister id the count never falls
    /// (a renaming hands the renamed canister the count of the id it takes).
    /// That counts as a load too ([`History::loaded_since`]). A reply
    /// overtaken by a later probe's, with a change of the history between
    /// them, would count as well (two probes in flight, their replies
    /// reordered): the price is one resync.
    pub(crate) fn observe_history(&mut self, env: &Env, canister: Principal, history: &History) {
        let header = self.header.get();
        let seen = header.version_watermark;
        let own = header.history_canister.is_none_or(|counted| counted == canister);
        let loaded = if own && history.total_changes == seen {
            false
        } else if seen == HISTORY_UNSEEN {
            history.loaded_since_install()
        } else {
            !own || history.loaded_since(seen)
        };
        if loaded {
            self.restored(&Env { canister_version: history.total_changes, ..env.clone() });
        }
        self.update_header(|h| {
            h.version_watermark = history.total_changes;
            h.history_canister = Some(canister);
        });
    }

    /// Whether `inspect_message` should accept an ingress message to `name`
    /// from `caller`.
    pub(crate) fn accepts_ingress(&self, name: &str, caller: &Principal, controller: bool) -> bool {
        ingress_allowed(name, self.is_authorized(caller), controller)
    }

    // --- Access and callers --------------------------------------------------------

    fn config(&self) -> &Config {
        &self.config.get().0
    }

    fn is_authorized(&self, caller: &Principal) -> bool {
        *caller != Principal::anonymous() && self.config().authorized.contains(caller)
    }

    fn admits(&self, access: Access, env: &Env) -> bool {
        access.admits(self.is_authorized(&env.caller), env.is_controller)
    }

    /// Records a call by the (authorized) caller, applying `update` to its
    /// statistics, and returns its index for `opened_by`. Assigns the next index
    /// on first sight while the table has room; past that the caller is served
    /// but not recorded.
    fn note_caller(&mut self, env: &Env, update: impl FnOnce(&mut CallerRec)) -> u32 {
        let mut rec = match self.callers.get(&env.caller) {
            Some(rec) => rec,
            None if self.callers.len() < MAX_CALLERS => CallerRec {
                // Entries are never removed, so the count is the next index.
                index: u32::try_from(self.callers.len()).unwrap_or(UNRECORDED_CALLER),
                opened: 0,
                consumed: 0,
                last_seen_at: 0,
            },
            None => return UNRECORDED_CALLER,
        };
        rec.last_seen_at = env.now();
        update(&mut rec);
        self.callers.insert(env.caller, rec);
        rec.index
    }

    // --- Configuration and bookkeeping -------------------------------------------------

    fn apply_config(&mut self, env: &Env, patch: &ConfigPatch) -> Result<Config, String> {
        let mut config = self.config().clone();
        let previous_idle = config.idle_timeout_secs;
        config.apply(patch)?;
        if config.idle_timeout_secs < previous_idle {
            let now = env.now();
            self.update_header(|h| h.idle_floor_at = h.idle_floor_at.max(now));
        }
        self.config.set(StoredConfig(config.clone()));
        Ok(config)
    }

    fn update_header(&mut self, update: impl FnOnce(&mut Header)) {
        let mut header = self.header.get().clone();
        update(&mut header);
        self.header.set(header);
    }

    /// The next feed position: `max(head + 1, now_ns)`. The clock term keeps
    /// positions growing past everything a backend has seen even after a
    /// snapshot load rewound `head`.
    fn next_seq(&mut self, env: &Env) -> u64 {
        let seq = self.header.get().head.saturating_add(1).max(env.now_ns);
        self.update_header(|h| h.head = seq);
        seq
    }

    /// Updates a namespace's counts, dropping the entry once both are zero so
    /// the namespace limit counts namespaces in use. Saturating: a count can
    /// only underflow through a bug, and a wrong count must not trap every
    /// later call.
    fn count_ns(&mut self, ns: &Namespace, update: impl FnOnce(&mut NsCount)) {
        let mut count = self.ns_counts.get(ns).unwrap_or_default();
        update(&mut count);
        if count == NsCount::default() {
            self.ns_counts.remove(ns);
        } else {
            self.ns_counts.insert(*ns, count);
        }
    }

    fn total_sessions(&self) -> u64 {
        self.ns_counts.values().map(|c| c.sessions).sum()
    }

    fn key_checks_view(&self, env: &Env) -> KeyChecks {
        KeyChecks {
            version: self.header.get().key_checks_version,
            checks: self
                .key_checks
                .iter()
                .map(|e| KeyCheck { kid: *e.key(), check: e.value().to_vec() })
                .collect(),
            retired: self.retired_kids.keys().collect(),
            now_ns: env.now_ns,
        }
    }

    // --- Capacity ----------------------------------------------------------------------

    /// Makes room for one more record in namespace `ns`, evicting at most one
    /// record, or refuses with `CapacityExceeded`.
    ///
    /// A put needs one free slot under both caps. Evicting a record of `ns`
    /// frees one under both, so a full namespace evicts from itself; a full
    /// store with room in the namespace evicts the least recently active
    /// record of any namespace. A store more than one over a cap (the caps were
    /// lowered below the current counts) is refused: one put never evicts more
    /// than one session. Everything is decided before the eviction, so a
    /// refusal changes nothing.
    ///
    /// Eviction judges `last_active` and `idle_floor_at` as stored, which a
    /// snapshot load rewinds until a history probe detects it, and a put never
    /// probes. So a put evicts only while [`State::eviction_trusted`]: within
    /// two purge intervals and a minute of a probe that read the history, as
    /// the heap records it. An upgrade clears that mark, so after the
    /// runbook's restore, which upgrades the restored canister in place before
    /// starting it, puts at a cap refuse until the first probe after the start.
    ///
    /// What is left: a load of a snapshot taken within that window, without
    /// the upgrade. Its heap brings back a mark recent enough to trust, so
    /// until the first probe (which `admin_update_config(record {})` runs at
    /// once) a put at a cap can evict a session whose activity since the
    /// snapshot the load lost. Nothing the canister reads synchronously
    /// tells such a heap apart: a load restores both memories and runs no
    /// hook; `ic0.canister_version` grows with every executed message
    /// (ic-cdk-timers' own included) and may grow at any time, so a gap in
    /// it is no evidence; and the one value a load leaves alone that the
    /// canister writes itself, the global timer, belongs to ic-cdk-timers.
    /// Fresh evidence would take a history probe inside the put, an await.
    fn make_room(&mut self, env: &Env, ns: &Namespace) -> Result<(), PutSessionError> {
        let in_ns = match self.ns_counts.get(ns) {
            Some(count) => count.sessions,
            None if self.ns_counts.len() >= MAX_NAMESPACES as u64 => {
                return Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded))
            }
            None => 0,
        };
        let config = self.config();
        let ns_over = (in_ns + 1).saturating_sub(config.max_sessions_per_namespace);
        let total_over = (self.total_sessions() + 1).saturating_sub(config.max_sessions);
        let candidates = match (ns_over, total_over) {
            (0, 0) => return Ok(()),
            (1, 0 | 1) => self.least_active_in(ns),
            (0, 1) => self.least_active_overall(),
            _ => return Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded)),
        };
        if !self.eviction_trusted(env.now()) {
            return Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded));
        }
        let (key, live) = self
            .first_evictable(env, candidates)
            .ok_or_else(|| PutSessionError::of(PutSessionErrorCase::CapacityExceeded))?;
        self.tombstone(env, key, live, REASON_EVICTED);
        self.update_header(|h| h.counters.evicted += 1);
        Ok(())
    }

    /// The [`EVICTION_SCAN`] least recently active consumed records of `ns`.
    fn least_active_in(&self, ns: &Namespace) -> Vec<ActiveKey> {
        self.by_last_active
            .keys_range(ActiveKey::first_of(ns)..=ActiveKey::last_of(ns, u64::MAX))
            .take(EVICTION_SCAN)
            .collect()
    }

    /// The [`EVICTION_SCAN`] least recently active consumed records of all
    /// namespaces: a merge of the namespaces' heads (at most
    /// [`MAX_NAMESPACES`]), so the cost does not depend on the store's size.
    fn least_active_overall(&self) -> Vec<ActiveKey> {
        let mut heads: Vec<_> = self
            .ns_counts
            .keys()
            .map(|ns| {
                self.by_last_active
                    .keys_range(ActiveKey::first_of(&ns)..=ActiveKey::last_of(&ns, u64::MAX))
            })
            .collect();
        let mut queue = BinaryHeap::new();
        for (i, head) in heads.iter_mut().enumerate() {
            if let Some(k) = head.next() {
                queue.push(Reverse((k.last_active, k, i)));
            }
        }
        let mut oldest = Vec::with_capacity(EVICTION_SCAN);
        while oldest.len() < EVICTION_SCAN {
            let Some(Reverse((_, k, i))) = queue.pop() else { break };
            oldest.push(k);
            if let Some(next) = heads[i].next() {
                queue.push(Reverse((next.last_active, next, i)));
            }
        }
        oldest
    }

    /// The first candidate whose idleness can be trusted ([`evictable`]).
    fn first_evictable(&self, env: &Env, candidates: Vec<ActiveKey>) -> Option<(RecKey, Live)> {
        let now = env.now();
        let floor = self.header.get().idle_floor_at;
        let idle = self.config().idle_timeout_secs;
        candidates.into_iter().find_map(|candidate| {
            let key = candidate.key();
            match self.records.get(&key) {
                Some(Rec::Live(live))
                    if evictable(
                        now,
                        live.last_active,
                        live.grant_exp,
                        live.consumed.is_some(),
                        floor,
                        idle,
                    ) =>
                {
                    Some((key, live))
                }
                _ => None,
            }
        })
    }

    // --- Record lifecycle ----------------------------------------------------------------

    /// Removes a live record's index entries (not the record itself).
    fn unindex_live(&mut self, key: &RecKey, live: &Live) {
        if live.consumed.is_some() {
            self.by_seq.remove(&live.seq);
            self.by_last_active.remove(&ActiveKey::new(key, live.last_active));
        } else {
            self.unconsumed.remove(&TimeKey { at: live.created, key: *key });
        }
        self.by_grant_exp.remove(&TimeKey { at: live.grant_exp, key: *key });
    }

    /// Removes a live record without a trace in the feed.
    fn remove_silently(&mut self, key: &RecKey, live: &Live) {
        self.unindex_live(key, live);
        self.records.remove(key);
        self.count_ns(&namespace(key), |c| c.sessions = c.sessions.saturating_sub(1));
    }

    /// Replaces a live record with a tombstone at a new feed position, which
    /// every backend applies as final, ending the session there.
    fn tombstone(&mut self, env: &Env, key: RecKey, live: Live, reason: &str) {
        self.unindex_live(&key, &live);
        let seq = self.next_seq(env);
        self.by_seq.insert(seq, key);
        self.tomb_gc
            .insert(TimeKey { at: live.grant_exp.saturating_add(TOMBSTONE_GRACE), key }, ());
        self.records.insert(
            key,
            Rec::Tomb(Tomb {
                seq,
                deleted_at: env.now(),
                grant_exp: live.grant_exp,
                reason: reason.to_string(),
            }),
        );
        self.count_ns(&namespace(&key), |c| {
            c.sessions = c.sessions.saturating_sub(1);
            c.tombstones += 1;
        });
    }

    // --- Purge steps -----------------------------------------------------------------------
    //
    // Each step pops the due head of its index one entry at a time, removing
    // the index entry before acting on the record. An index entry whose record
    // does not match (impossible while the invariants hold) is thereby dropped
    // instead of stalling the timer on it forever.

    fn purge_abandoned(&mut self, now: u64, left: &mut u32) {
        while *left > 0 {
            let Some(head) = self.unconsumed.keys().next() else { return };
            if head.at.saturating_add(ABANDON_AFTER) > now {
                return;
            }
            self.unconsumed.remove(&head);
            *left -= 1;
            if let Some(Rec::Live(live)) = self.records.get(&head.key) {
                if live.consumed.is_none() {
                    self.remove_silently(&head.key, &live);
                    self.update_header(|h| h.counters.abandoned += 1);
                }
            }
        }
    }

    fn purge_expired(&mut self, now: u64, left: &mut u32) {
        while *left > 0 {
            let Some(head) = self.by_grant_exp.keys().next() else { return };
            if head.at > now {
                return;
            }
            self.by_grant_exp.remove(&head);
            *left -= 1;
            if let Some(Rec::Live(live)) = self.records.get(&head.key) {
                self.remove_silently(&head.key, &live);
                self.update_header(|h| h.counters.expired += 1);
            }
        }
    }

    /// Removes the deploy records past their expiry, the longest past first.
    fn purge_deploy_records(&mut self, now: u64, left: &mut u32) {
        let (mut removed, mut bytes) = (0u64, 0u64);
        while *left > 0 {
            let Some(head) = self.deploy_by_expiry.keys().next() else { break };
            if head.at > now {
                break;
            }
            self.deploy_by_expiry.remove(&head);
            *left -= 1;
            // Each record has one entry, at its own expiry: a put that
            // stores over a record takes that record's entry out.
            if let Some(rec) = self.deploy_records.remove(&head.key) {
                removed += 1;
                bytes += rec.sealed.len() as u64;
            }
        }
        if removed > 0 {
            self.update_deploy_stats(|stats| {
                stats.records = stats.records.saturating_sub(removed);
                stats.bytes = stats.bytes.saturating_sub(bytes);
                stats.removed += removed;
            });
        }
    }

    fn update_deploy_stats(&mut self, update: impl FnOnce(&mut DeployStats)) {
        let mut stats = self.deploy_stats.get().clone();
        update(&mut stats);
        self.deploy_stats.set(stats);
    }

    fn purge_idle(&mut self, env: &Env, left: &mut u32) {
        let now = env.now();
        let idle = self.config().idle_timeout_secs;
        if !idle_purge_enabled(now, self.header.get().idle_floor_at, idle) {
            return;
        }
        let cutoff = idle_purge_cutoff(now, idle);
        let namespaces: Vec<Namespace> = self.ns_counts.keys().collect();
        for ns in namespaces {
            while *left > 0 {
                let range = ActiveKey::first_of(&ns)..=ActiveKey::last_of(&ns, cutoff);
                let Some(head) = self.by_last_active.keys_range(range).next() else { break };
                self.by_last_active.remove(&head);
                *left -= 1;
                let key = head.key();
                if let Some(Rec::Live(live)) = self.records.get(&key) {
                    self.tombstone(env, key, live, REASON_IDLE);
                    self.update_header(|h| h.counters.idle_purged += 1);
                }
            }
        }
    }

    fn collect_tombstones(&mut self, now: u64, left: &mut u32) {
        while *left > 0 {
            let Some(head) = self.tomb_gc.keys().next() else { return };
            if head.at > now {
                return;
            }
            self.tomb_gc.remove(&head);
            *left -= 1;
            if let Some(Rec::Tomb(tomb)) = self.records.get(&head.key) {
                self.by_seq.remove(&tomb.seq);
                self.records.remove(&head.key);
                self.count_ns(&namespace(&head.key), |c| {
                    c.tombstones = c.tombstones.saturating_sub(1)
                });
                self.update_header(|h| h.counters.tombstones_collected += 1);
            }
        }
    }

    /// Scans on from the job's cursor (within its namespace, when the filter
    /// names one), one budget unit per record scanned, and tombstones every
    /// matching live record.
    fn advance_purge_job(&mut self, env: &Env, left: &mut u32) {
        let Some(mut state) = self.purge_job.get().0.clone() else { return };
        if state.job.done || *left == 0 {
            return;
        }
        // A namespace filter scans only that namespace's key range (the
        // namespace is the key's prefix); without one, the whole map.
        let ns = state
            .job
            .filter
            .namespace
            .as_option()
            .map(|ns| <[u8; NAMESPACE_LEN]>::try_from(ns.as_slice()));
        let (start, end) = match ns {
            Some(Ok(ns)) => {
                let (mut lo, mut hi) = ([0; KEY_LEN], [0xFF; KEY_LEN]);
                lo[..NAMESPACE_LEN].copy_from_slice(&ns);
                hi[..NAMESPACE_LEN].copy_from_slice(&ns);
                (Included(lo), Included(hi))
            }
            // The length was validated when the job started; were it not, the
            // filter would match nothing and the full scan would just finish.
            Some(Err(_)) | None => (Unbounded, Unbounded),
        };
        while *left > 0 {
            let from = state.cursor.map_or(start, Excluded);
            let next = self.records.range((from, end)).next().map(|e| (*e.key(), e.value()));
            let Some((key, rec)) = next else {
                state.job.done = true;
                break;
            };
            state.cursor = Some(key);
            state.job.scanned += 1;
            *left -= 1;
            if let Rec::Live(live) = rec {
                if matches_filter(&state, &key, &live) {
                    self.tombstone(env, key, live, REASON_ADMIN_PURGE);
                    self.update_header(|h| h.counters.admin_purged += 1);
                    state.job.purged += 1;
                }
            }
        }
        self.purge_job.set(StoredPurgeJob(Some(state)));
    }

    /// Records that a timer run read the canister history at `now` (and handed
    /// it to [`Self::observe_history`], or, in-process, could not miss a load).
    pub(crate) fn note_probe(&mut self, now: u64) {
        self.probed_at = Some(now);
    }

    /// Whether a put at a cap may evict at `now`: a history probe succeeded
    /// within the last two purge intervals plus [`EVICTION_PROBE_SLACK`].
    ///
    /// Eviction judges `last_active_at` and `idle_floor_at`, which a snapshot
    /// load rewinds, and only a probe detects the load (then raising the
    /// floor). Puts never probe, so without this a put at a cap between the
    /// start after a load and the first probe could evict a session whose
    /// activity since the snapshot the load lost, and a tombstone is final.
    /// The mark lives in the heap, which a load restores with the stable
    /// memory: after a load it is the snapshot's own, older than the window
    /// unless the snapshot was taken within it, so puts at a cap refuse
    /// (`CapacityExceeded`) until the next probe. An upgrade or install
    /// clears it until the first run, which follows at once. The same rule
    /// as the idle purge, which waits for a probe that read the history.
    fn eviction_trusted(&self, now: u64) -> bool {
        let window = 2 * u64::from(self.config().purge_interval_secs) + EVICTION_PROBE_SLACK;
        self.probed_at.is_some_and(|at| now <= at.saturating_add(window))
    }

    /// Whether an admin purge job is running (started, not done).
    fn purge_job_running(&self) -> bool {
        self.purge_job.get().0.as_ref().is_some_and(|s| !s.job.done)
    }

    /// Whether the running admin purge's filter matches a session `caller`
    /// would store now under `key`, sealed as `sealed`. `put_session` refuses
    /// such a session: the job scans the store once, and a key that lands behind
    /// its cursor would never be visited, so the job could report `done` with a
    /// matching session stored (one ahead of the cursor it would remove later
    /// anyway). The caller is compared by principal, so a principal that had
    /// stored nothing when the job started is matched too. When the purged
    /// principal did not fit the callers table, the job matches every
    /// unrecorded opener ([`UNRECORDED_CALLER`], `matches_filter`), and so does
    /// this: any caller the table has no room for.
    fn purge_job_matches(&self, key: &RecKey, sealed: &[u8], caller: &Principal, now: u64) -> bool {
        let job = self.purge_job.get();
        let Some(state) = job.0.as_ref().filter(|s| !s.job.done) else {
            return false;
        };
        let f = &state.job.filter;
        f.namespace.as_option().is_none_or(|ns| key[..NAMESPACE_LEN] == ns[..])
            && f.kid.as_option().is_none_or(|kid| sealed.get(SEALED_KID_OFFSET) == Some(kid))
            && f.opened_by.as_option().is_none_or(|p| {
                p == caller
                    || (state.opened_by_index == Some(UNRECORDED_CALLER)
                        && self.callers.get(caller).is_none())
            })
            && f.created_from.as_option().is_none_or(|&from| now >= from)
            && f.created_to.as_option().is_none_or(|&to| now <= to)
    }

    /// Whether any removal is due now: what decides [`PurgeStep::more`].
    fn has_due_work(&self, now: u64) -> bool {
        let idle = self.config().idle_timeout_secs;
        let floor = self.header.get().idle_floor_at;
        let due = |index: &BTreeMap<TimeKey, (), Mem<M>>, delay: u64| {
            index.keys().next().is_some_and(|k| k.at.saturating_add(delay) <= now)
        };
        due(&self.unconsumed, ABANDON_AFTER)
            || due(&self.by_grant_exp, 0)
            || due(&self.tomb_gc, 0)
            || due(&self.deploy_by_expiry, 0)
            || (idle_purge_enabled(now, floor, idle) && {
                let cutoff = idle_purge_cutoff(now, idle);
                self.ns_counts.keys().any(|ns| {
                    self.by_last_active
                        .keys_range(ActiveKey::first_of(&ns)..=ActiveKey::last_of(&ns, cutoff))
                        .next()
                        .is_some()
                })
            })
            || self.purge_job_running()
    }

    /// How long the most overdue removal has been due, from the index heads
    /// only (O(namespaces)): growth means the timer is falling behind.
    fn purge_backlog(&self, now: u64, config: &Config) -> u64 {
        let floor = self.header.get().idle_floor_at;
        let head = |index: &BTreeMap<TimeKey, (), Mem<M>>| index.keys().next().map(|k| k.at);
        let idle_dues = self.ns_counts.keys().filter_map(|ns| {
            self.by_last_active
                .keys_range(ActiveKey::first_of(&ns)..=ActiveKey::last_of(&ns, u64::MAX))
                .next()
                .map(|k| idle_deadline(k.last_active, floor, config.idle_timeout_secs))
        });
        let running_job = self.purge_job.get().0.as_ref().filter(|s| !s.job.done);
        [
            head(&self.unconsumed).map(|at| at.saturating_add(ABANDON_AFTER)),
            head(&self.by_grant_exp),
            head(&self.tomb_gc),
            head(&self.deploy_by_expiry),
            running_job.map(|s| s.job.started_at),
        ]
        .into_iter()
        .flatten()
        .chain(idle_dues)
        .filter(|due| *due <= now)
        .map(|due| now - due)
        .max()
        .unwrap_or(0)
    }
}

/// What a put of a deploy record does, once it is known to meet no conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeployStep {
    /// Store it: none is there, or only one past its expiry.
    Store,
    /// Replace the caller's own, which keeps when it was created.
    Replace,
    /// Remove the caller's own.
    Remove,
    /// Change nothing.
    Leave,
}

/// Whether a live record matches every condition of a purge job's filter
/// (`Match::Any` matches everything).
fn matches_filter(state: &PurgeState, key: &RecKey, live: &Live) -> bool {
    let f = &state.job.filter;
    f.namespace.as_option().is_none_or(|ns| key[..NAMESPACE_LEN] == ns[..])
        && f.kid.as_option().is_none_or(|kid| live.sealed.get(SEALED_KID_OFFSET) == Some(kid))
        && match (f.opened_by.as_option(), state.opened_by_index) {
            (None, _) => true,
            (Some(_), Some(index)) => live.opened_by == index,
            // The principal never stored anything.
            (Some(_), None) => false,
        }
        && f.created_from.as_option().is_none_or(|&from| live.created >= from)
        && f.created_to.as_option().is_none_or(|&to| live.created <= to)
}

/// `bytes` as an array of exactly `N` bytes, or the `InvalidArgument` message
/// naming `field`.
fn fixed<const N: usize>(field: &str, bytes: &[u8]) -> Result<[u8; N], String> {
    fixed_named(bytes, || field.to_string())
}

/// [`fixed`] for an element of a list: the field name (`keys[7]`) is only
/// formatted for the error, not for each of up to thousands of valid elements.
fn fixed_named<const N: usize>(
    bytes: &[u8],
    field: impl FnOnce() -> String,
) -> Result<[u8; N], String> {
    bytes.try_into().map_err(|_| format!("{}: expected {N} bytes, got {}", field(), bytes.len()))
}

/// Whether `SHA-256(proof)[..16]` equals the record's code lock, in time
/// independent of how many leading bytes match.
fn proof_matches(proof: &[u8; CODE_PROOF_LEN], lock: &[u8; CODE_LOCK_LEN]) -> bool {
    let digest = Sha256::digest(proof);
    let diff = digest[..CODE_LOCK_LEN].iter().zip(lock).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    // Keeps the optimizer from turning the fold back into an early-exit compare.
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests;
