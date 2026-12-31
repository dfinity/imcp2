//! The state machine, natively over a `VectorMemory`: every method's rules,
//! the purge timer, the restore check, access control, and a seeded model
//! check of the change feed.

use std::cell::RefCell;
use std::collections::{BTreeMap as StdMap, BTreeSet};
use std::rc::Rc;

use ic_stable_structures::VectorMemory;
use imcp2_session_api::{
    touch_granularity, Counters, DeployPut, DeployRecord, Match, SessionRecord, Tombstone,
    DEFAULT_IDLE_TIMEOUT, DEPLOY_KEY_LEN, IDLE_SLACK, MAX_GRANT, MIN_IDLE_TIMEOUT, MIN_PURGE_BATCH,
};

use super::*;
use crate::history::ChangeKind;

const T0: u64 = 1_700_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
/// `MIN_IDLE_TIMEOUT + touch_granularity(MIN_IDLE_TIMEOUT) + IDLE_SLACK`.
const MIN_IDLE_SPAN: u64 = 3_600 + 300 + 300;

fn node(n: u8) -> Principal {
    Principal::from_slice(&[n; 29])
}

fn admin() -> Principal {
    Principal::from_slice(&[0xAD; 10])
}

fn ns(n: u8) -> Vec<u8> {
    vec![n; NAMESPACE_LEN]
}

/// Key `n` of namespace `ns_byte`.
fn key(ns_byte: u8, n: u32) -> Vec<u8> {
    let mut key = ns(ns_byte);
    key.extend_from_slice(&[0; KEY_LEN - NAMESPACE_LEN - 4]);
    key.extend_from_slice(&n.to_be_bytes());
    key
}

/// The code proof of a key's sign-in (any 16 bytes the test can recompute).
fn proof_for(key: &[u8]) -> Vec<u8> {
    key[NAMESPACE_LEN..].to_vec()
}

fn lock_for(key: &[u8]) -> Vec<u8> {
    Sha256::digest(proof_for(key))[..CODE_LOCK_LEN].to_vec()
}

fn op_for(key: &[u8]) -> Vec<u8> {
    let mut op = proof_for(key);
    op[0] ^= 0xFF;
    op
}

fn exchange(n: u8) -> Vec<u8> {
    vec![n; ID_LEN]
}

/// An envelope header (`fmt ‖ purpose ‖ kid`) and some ciphertext.
fn sealed(kid: u8) -> Vec<u8> {
    let mut s = vec![0x01, 0x01, kid];
    s.extend_from_slice(&[0x5A; 57]);
    s
}

fn put_arg(key: &[u8], grant_expires_at: u64, kid: u8) -> PutSessionArg {
    PutSessionArg {
        key: key.to_vec(),
        op_id: op_for(key),
        grant_expires_at,
        sealed: sealed(kid),
        code_lock: lock_for(key),
    }
}

fn consume_arg(key: &[u8], exchange_id: Vec<u8>) -> ConsumeCodeArg {
    ConsumeCodeArg { key: key.to_vec(), exchange_id, code_proof: proof_for(key) }
}

fn patch() -> ConfigPatch {
    ConfigPatch::default()
}

/// A deploy record's key, distinguished by `n`.
fn dkey(n: u8) -> Vec<u8> {
    vec![n; DEPLOY_KEY_LEN]
}

/// A deploy record's sealed blob: an envelope header and `fill`, `len` bytes
/// in all.
fn dsealed(fill: u8, len: usize) -> Vec<u8> {
    let mut s = vec![0x01, 0x05, 0x01];
    s.resize(len, fill);
    s
}

/// A put of `mode` under key `n`, at `rev`, for a day, a short blob of `rev`.
fn dput(mode: DeployPutMode, n: u8, rev: u64) -> DeployPut {
    DeployPut { key: dkey(n), mode, rev, ttl_secs: DAY, sealed: dsealed(rev as u8, 40) }
}

/// A canister over a `VectorMemory` with its own clock and canister version.
struct Fx {
    memory: VectorMemory,
    state: State<VectorMemory>,
    now: u64,
    version: u64,
}

impl Fx {
    fn new() -> Self {
        Self::with(patch())
    }

    /// Installs with `patch`; `node(1)` and `node(2)` are authorized unless the
    /// patch sets the allow-list itself.
    fn with(patch: ConfigPatch) -> Self {
        let patch = ConfigPatch {
            authorized: patch.authorized.clone().or(Some(vec![node(1), node(2)])),
            ..patch
        };
        let memory = VectorMemory::default();
        Fx {
            state: State::init(memory.clone(), InstallArg::Init(patch.clone()), &Self::env0())
                .unwrap_or_else(|e| panic!("init({patch:?}): {e}")),
            memory,
            now: T0,
            version: 1,
        }
    }

    fn env0() -> Env {
        Env {
            now_ns: T0 * NANOS_PER_SEC,
            caller: admin(),
            is_controller: true,
            canister_version: 1,
            cycle_balance: 0,
            stable_memory_bytes: 0,
        }
    }

    fn env_as(&self, caller: Principal, is_controller: bool) -> Env {
        Env {
            now_ns: self.now * NANOS_PER_SEC,
            caller,
            is_controller,
            canister_version: self.version,
            cycle_balance: 7_000_000_000_000,
            stable_memory_bytes: self.memory.borrow().len() as u64,
        }
    }

    fn node_env(&self) -> Env {
        self.env_as(node(1), false)
    }

    fn admin_env(&self) -> Env {
        self.env_as(admin(), true)
    }

    fn advance(&mut self, secs: u64) {
        self.now += secs;
    }

    fn try_put(&mut self, arg: PutSessionArg) -> PutSessionResult {
        let env = self.node_env();
        self.state.put_session(&env, arg)
    }

    fn put_as(&mut self, caller: Principal, key: &[u8], grant: u64, kid: u8) -> SessionRecord {
        let env = self.env_as(caller, false);
        self.state.put_session(&env, put_arg(key, grant, kid)).expect("put_session")
    }

    /// A timer run's successful history probe, now: puts at a cap may evict
    /// until two purge intervals and a minute later.
    fn probed(&mut self) {
        let now = self.now;
        self.state.note_probe(now);
    }

    fn put(&mut self, key: &[u8]) -> SessionRecord {
        self.put_as(node(1), key, self.now + MAX_GRANT, 1)
    }

    fn try_consume(&mut self, arg: ConsumeCodeArg) -> ConsumeCodeResult {
        let env = self.node_env();
        self.state.consume_code(&env, arg)
    }

    fn consume(&mut self, key: &[u8]) -> SessionRecord {
        self.try_consume(consume_arg(key, exchange(1))).expect("consume_code")
    }

    /// Put and consume: a granted session in the feed.
    fn open(&mut self, key: &[u8]) -> SessionRecord {
        self.put(key);
        self.consume(key)
    }

    fn touch(&mut self, touches: Vec<Touch>) -> TouchResult {
        let env = self.node_env();
        self.state.touch_sessions(&env, touches)
    }

    /// A purge timer step after a restore probe that read the history: the
    /// usual run.
    fn purge(&mut self) -> PurgeStep {
        self.step(true)
    }

    /// A purge timer step, `history_observed` as in [`State::purge_step`]:
    /// `false` plays a run whose probe failed.
    fn step(&mut self, history_observed: bool) -> PurgeStep {
        let env = self.node_env();
        let step = self.state.purge_step(&env, history_observed);
        self.check_invariants();
        step
    }

    fn lookup(&self, key: &[u8]) -> Lookup {
        let mut ok = self.state.get_sessions(&self.node_env(), vec![key.to_vec()]).unwrap();
        ok.items.remove(0)
    }

    fn feed(&self, after: u64, limit: Option<u32>) -> ChangesPage {
        self.state.list_changes(&self.node_env(), ListChangesArg { after, limit }).unwrap()
    }

    fn feed_all(&self) -> Vec<Change> {
        self.feed(0, Some(MAX_PAGE_LIMIT)).changes
    }

    fn status(&self) -> Status {
        self.state.get_status(&self.admin_env()).unwrap()
    }

    /// `put_deploy_records` as `caller`, the invariants checked after.
    fn dputs(&mut self, caller: Principal, puts: Vec<DeployPut>) -> PutDeployRecordsResult {
        let env = self.env_as(caller, false);
        let reply = self.state.put_deploy_records(&env, PutDeployRecordsArg { puts });
        self.check_invariants();
        reply
    }

    /// One put as `caller`: whether it was applied, and the record that was
    /// under its key.
    fn dput(&mut self, caller: Principal, put: DeployPut) -> (bool, Option<DeployRecord>) {
        let mut ok = self.dputs(caller, vec![put]).expect("a valid put");
        assert_eq!(ok.outcomes.len(), 1);
        let outcome = ok.outcomes.remove(0);
        assert_eq!(outcome.conflict, !ok.applied, "one put: in conflict or applied");
        (ok.applied, outcome.existing)
    }

    /// The deploy record under key `n` within its time.
    fn deploy(&self, n: u8) -> Option<DeployRecord> {
        let mut ok = self.state.get_deploy_records(&self.node_env(), vec![dkey(n)]).unwrap();
        ok.items.remove(0)
    }

    fn update_config(&mut self, patch: ConfigPatch) -> ConfigResult {
        let env = self.admin_env();
        self.state.admin_update_config(&env, patch)
    }

    fn start_purge(&mut self, filter: PurgeFilter) -> PurgeJobResult {
        let env = self.admin_env();
        self.state.admin_purge_sessions(&env, filter)
    }

    /// Runs purge steps until no more is due (bounded).
    fn purge_all(&mut self) {
        for _ in 0..1_000 {
            if !self.purge().more {
                return;
            }
        }
        panic!("purge never finished");
    }

    fn snapshot(&self) -> Vec<u8> {
        self.memory.borrow().clone()
    }

    /// Loads `snapshot`, as `icp canister snapshot restore` would: the memory
    /// rewinds, the canister version moves on.
    fn restore(&mut self, snapshot: &[u8]) {
        let memory = Rc::new(RefCell::new(snapshot.to_vec()));
        self.state = State::load(memory.clone());
        self.memory = memory;
        self.version += 1;
    }

    fn header(&self) -> Header {
        self.state.header.get().clone()
    }

    fn live(&self, key: &[u8]) -> Live {
        match self.state.records.get(&fixed::<KEY_LEN>("key", key).unwrap()) {
            Some(Rec::Live(live)) => live,
            other => panic!("expected a live record, got {other:?}"),
        }
    }

    /// Every index holds exactly what the records say it should (see the
    /// table in the module docs), and the counts and head agree.
    fn check_invariants(&self) {
        let s = &self.state;
        let mut by_seq = StdMap::new();
        let mut by_grant_exp = BTreeSet::new();
        let mut by_last_active = BTreeSet::new();
        let mut unconsumed = BTreeSet::new();
        let mut tomb_gc = BTreeSet::new();
        let mut counts: StdMap<Namespace, NsCount> = StdMap::new();
        for e in s.records.iter() {
            let key = *e.key();
            let count = counts.entry(namespace(&key)).or_default();
            match e.value() {
                Rec::Live(l) => {
                    count.sessions += 1;
                    by_grant_exp.insert(TimeKey { at: l.grant_exp, key });
                    if l.consumed.is_some() {
                        assert!(by_seq.insert(l.seq, key).is_none(), "duplicate seq {}", l.seq);
                        by_last_active.insert(ActiveKey::new(&key, l.last_active));
                    } else {
                        assert_eq!(l.seq, 0, "an unconsumed record has a feed position");
                        unconsumed.insert(TimeKey { at: l.created, key });
                    }
                }
                Rec::Tomb(t) => {
                    count.tombstones += 1;
                    assert!(by_seq.insert(t.seq, key).is_none(), "duplicate seq {}", t.seq);
                    tomb_gc.insert(TimeKey { at: t.grant_exp + TOMBSTONE_GRACE, key });
                }
            }
        }
        let set = |m: &BTreeMap<TimeKey, (), Mem<VectorMemory>>| m.keys().collect::<BTreeSet<_>>();
        assert_eq!(
            s.by_seq.iter().map(|e| (*e.key(), e.value())).collect::<StdMap<_, _>>(),
            by_seq
        );
        assert_eq!(set(&s.by_grant_exp), by_grant_exp, "by_grant_exp");
        assert_eq!(set(&s.unconsumed), unconsumed, "unconsumed");
        assert_eq!(set(&s.tomb_gc), tomb_gc, "tomb_gc");
        assert_eq!(s.by_last_active.keys().collect::<BTreeSet<_>>(), by_last_active);
        assert_eq!(
            s.ns_counts.iter().map(|e| (*e.key(), e.value())).collect::<StdMap<_, _>>(),
            counts
        );
        let max_seq = by_seq.keys().next_back().copied().unwrap_or(0);
        assert!(self.header().head >= max_seq, "head below a feed position");

        // Each deploy record has one entry in the expiry index, its own, and
        // the counts are what is stored.
        let mut by_expiry = BTreeSet::new();
        let (mut records, mut bytes) = (0u64, 0u64);
        for e in s.deploy_records.iter() {
            let rec = e.value();
            by_expiry.insert(TimeKey { at: rec.expires, key: *e.key() });
            records += 1;
            bytes += rec.sealed.len() as u64;
        }
        assert_eq!(set(&s.deploy_by_expiry), by_expiry, "deploy_by_expiry");
        let stats = s.deploy_stats.get();
        assert_eq!((stats.records, stats.bytes), (records, bytes), "the deploy counts");
    }
}

fn live_seq(change: &Change) -> (Vec<u8>, u64) {
    match change {
        Change::Live(r) => (r.key.clone(), r.seq),
        Change::Deleted(t) => panic!("expected a live change, got {t:?}"),
    }
}

fn deleted(change: &Change) -> &Tombstone {
    match change {
        Change::Deleted(t) => t,
        Change::Live(r) => panic!("expected a tombstone, got {r:?}"),
    }
}

// --- Install and upgrade -----------------------------------------------------------------

#[test]
fn init_takes_only_a_valid_init_argument_on_empty_memory() {
    let env = Fx::env0();
    let upgrade = State::init(VectorMemory::default(), InstallArg::Upgrade(None), &env);
    assert!(upgrade.err().is_some_and(|e| e.contains("Init")));
    let bad = ConfigPatch { purge_batch: Some(0), ..patch() };
    let invalid = State::init(VectorMemory::default(), InstallArg::Init(bad), &env);
    assert!(invalid.err().is_some_and(|e| e.starts_with("purge_batch")));

    let fx = Fx::new();
    let again = State::init(fx.memory.clone(), InstallArg::Init(patch()), &env);
    assert!(again.err().is_some_and(|e| e.contains("not empty")));

    // A fresh install: defaults plus the patch, watermark at the current version.
    let h = fx.header();
    assert_eq!((h.schema, h.head, h.epoch, h.version_watermark), (SCHEMA, 0, 0, 1));
    let status = fx.status();
    assert_eq!(status.config, Config { authorized: vec![node(1), node(2)], ..Config::default() });
    assert_eq!(fx.state.purge_interval(), Duration::from_secs(60));
}

#[test]
fn upgrades_keep_the_state_and_apply_the_patch() {
    let mut fx = Fx::new();
    let a = fx.open(&key(1, 1));
    fx.advance(DAY);

    // Upgrade: reopen the same memory at a new canister version.
    fx.state = State::load(fx.memory.clone());
    fx.version += 1;
    let env = fx.admin_env();
    let refused = fx.state.post_upgrade(InstallArg::Init(patch()), &env);
    assert!(refused.err().is_some_and(|e| e.contains("Upgrade")));
    let invalid = InstallArg::Upgrade(Some(ConfigPatch { idle_timeout_secs: Some(1), ..patch() }));
    assert!(fx.state.post_upgrade(invalid, &env).is_err());
    assert_eq!(fx.status().config.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT);

    let lower = ConfigPatch { idle_timeout_secs: Some(WEEK), ..patch() };
    fx.state.post_upgrade(InstallArg::Upgrade(Some(lower)), &env).unwrap();
    let h = fx.header();
    assert_eq!(h.version_watermark, fx.version);
    assert_eq!(h.idle_floor_at, fx.now, "lowering the idle timeout raises the floor");
    assert_eq!(fx.status().config.idle_timeout_secs, WEEK);
    // The data survived, and the upgrade is not mistaken for a restore.
    assert_eq!(fx.lookup(&a.key), Lookup::Live(a));
    fx.put(&key(1, 2));
    assert_eq!(fx.header().epoch, 0);

    // Upgrade(null) keeps the configuration.
    fx.state = State::load(fx.memory.clone());
    fx.version += 1;
    let env = fx.admin_env();
    fx.state.post_upgrade(InstallArg::Upgrade(None), &env).unwrap();
    assert_eq!(fx.status().config.idle_timeout_secs, WEEK);
}

#[test]
fn upgrades_refuse_memory_of_an_unknown_schema() {
    let mut fx = Fx::new();
    fx.state.update_header(|h| h.schema = SCHEMA + 1);
    fx.state = State::load(fx.memory.clone());
    let env = fx.admin_env();
    let refused = fx.state.post_upgrade(InstallArg::Upgrade(None), &env);
    assert!(refused.err().is_some_and(|e| e.contains("schema")));
}

// --- Access ---------------------------------------------------------------------------

/// The methods `imcp2_session.did` declares (sorted): what the tables below
/// must cover.
fn did_methods() -> std::collections::BTreeSet<&'static str> {
    let (env, actor) = candid_parser::utils::CandidSource::Text(imcp2_session_api::CANDID)
        .load()
        .expect("the .did loads");
    let actor = actor.expect("the .did declares a service");
    env.as_service(&actor)
        .expect("a service")
        .iter()
        .map(|(name, _)| &*String::leak(name.clone()))
        .collect()
}

type Call = Box<dyn Fn(&mut State<VectorMemory>, &Env) -> bool>;

/// Every method, called with a valid argument; `true` if it answered
/// `Unauthorized`.
fn every_method() -> Vec<(&'static str, Call)> {
    vec![
        (
            "put_session",
            Box::new(|s, e| {
                let arg = put_arg(&key(1, 99), e.now_ns / NANOS_PER_SEC + DAY, 1);
                matches!(s.put_session(e, arg), Err(err) if err.is(PutSessionErrorCase::Unauthorized))
            }),
        ),
        (
            "consume_code",
            Box::new(|s, e| {
                let arg = consume_arg(&key(1, 99), exchange(1));
                matches!(s.consume_code(e, arg), Err(err) if err.is(ConsumeCodeErrorCase::Unauthorized))
            }),
        ),
        (
            "touch_sessions",
            Box::new(
                |s, e| matches!(s.touch_sessions(e, vec![]), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "get_sessions",
            Box::new(
                |s, e| matches!(s.get_sessions(e, vec![]), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "get_sessions_non_replicated",
            Box::new(
                |s, e| matches!(s.get_sessions(e, vec![]), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "list_changes",
            Box::new(|s, e| {
                let arg = ListChangesArg { after: 0, limit: None };
                matches!(s.list_changes(e, arg), Err(err) if err.is(CommonErrorCase::Unauthorized))
            }),
        ),
        (
            "list_changes_non_replicated",
            Box::new(|s, e| {
                let arg = ListChangesArg { after: 0, limit: None };
                matches!(s.list_changes(e, arg), Err(err) if err.is(CommonErrorCase::Unauthorized))
            }),
        ),
        (
            "put_deploy_records",
            Box::new(|s, e| {
                let arg = PutDeployRecordsArg { puts: vec![dput(DeployPutMode::Keep, 99, 1)] };
                matches!(
                    s.put_deploy_records(e, arg),
                    Err(err) if err.is(PutDeployRecordsErrorCase::Unauthorized)
                )
            }),
        ),
        (
            "get_deploy_records",
            Box::new(|s, e| {
                matches!(
                    s.get_deploy_records(e, vec![]),
                    Err(err) if err.is(CommonErrorCase::Unauthorized)
                )
            }),
        ),
        (
            "get_deploy_records_non_replicated",
            Box::new(|s, e| {
                matches!(
                    s.get_deploy_records(e, vec![]),
                    Err(err) if err.is(CommonErrorCase::Unauthorized)
                )
            }),
        ),
        (
            "get_key_checks",
            Box::new(
                |s, e| matches!(s.get_key_checks(e), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "get_status",
            Box::new(
                |s, e| matches!(s.get_status(e), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "admin_update_config",
            Box::new(|s, e| {
                matches!(
                    s.admin_update_config(e, patch()),
                    Err(err) if err.is(CommonErrorCase::Unauthorized)
                )
            }),
        ),
        (
            "admin_set_key_check",
            Box::new(|s, e| {
                let check = KeyCheck { kid: 1, check: vec![1; KEY_CHECK_LEN] };
                matches!(s.admin_set_key_check(e, check, false), Err(err) if err.is(CommonErrorCase::Unauthorized))
            }),
        ),
        (
            "admin_retire_kid",
            Box::new(
                |s, e| matches!(s.admin_retire_kid(e, 9), Err(err) if err.is(CommonErrorCase::Unauthorized)),
            ),
        ),
        (
            "admin_purge_sessions",
            Box::new(|s, e| {
                let filter = PurgeFilter { kid: Match::Is(200), ..PurgeFilter::default() };
                matches!(s.admin_purge_sessions(e, filter), Err(err) if err.is(CommonErrorCase::Unauthorized))
            }),
        ),
    ]
}

/// The caller classes: (principal, is_controller, authorized?, controller?).
fn caller_classes() -> [(&'static str, Principal, bool, bool, bool); 5] {
    [
        ("stranger", node(9), false, false, false),
        ("anonymous", Principal::anonymous(), false, false, false),
        ("controller", admin(), true, false, true),
        ("backend", node(1), false, true, false),
        ("backend and controller", node(2), true, true, true),
    ]
}

#[test]
fn every_method_checks_its_caller() {
    let methods = every_method();
    assert_eq!(
        methods.iter().map(|(name, _)| *name).collect::<std::collections::BTreeSet<_>>(),
        did_methods(),
        "every method of the interface is covered"
    );
    // One canister for all calls: an admitted call may change state, but only
    // an `Unauthorized` answer matters here.
    let mut fx = Fx::new();
    for (name, call) in &methods {
        let access = Access::of(name).expect("every method has an access class");
        for (who, principal, is_controller, authorized, controller) in caller_classes() {
            let env = fx.env_as(principal, is_controller);
            let refused = call(&mut fx.state, &env);
            assert_eq!(refused, !access.admits(authorized, controller), "{name} called by a {who}");
        }
    }
}

#[test]
fn refused_callers_change_nothing() {
    let mut fx = Fx::new();
    let before = fx.snapshot();
    fx.version += 1; // a pending restore check must not be triggered either
    for (_, call) in every_method() {
        for (principal, is_controller) in [(node(9), false), (Principal::anonymous(), false)] {
            let env = fx.env_as(principal, is_controller);
            assert!(call(&mut fx.state, &env));
        }
    }
    assert!(fx.snapshot() == before, "an unauthorized call wrote to stable memory");
}

#[test]
fn the_ingress_filter_follows_the_access_table() {
    // (method, backend accepted, controller accepted)
    let table = [
        ("put_session", true, false),
        ("consume_code", true, false),
        ("touch_sessions", true, false),
        ("get_sessions", true, false),
        ("get_sessions_non_replicated", true, false),
        ("list_changes", true, false),
        ("list_changes_non_replicated", true, false),
        ("put_deploy_records", true, false),
        ("get_deploy_records", true, false),
        ("get_deploy_records_non_replicated", true, false),
        ("get_key_checks", true, true),
        ("get_status", true, true),
        ("admin_update_config", false, true),
        ("admin_set_key_check", false, true),
        ("admin_retire_kid", false, true),
        ("admin_purge_sessions", false, true),
    ];
    assert_eq!(
        table.iter().map(|(name, _, _)| *name).collect::<std::collections::BTreeSet<_>>(),
        did_methods()
    );
    for (name, backend, controller) in table {
        assert!(!ingress_allowed(name, false, false), "{name}: nobody");
        assert_eq!(ingress_allowed(name, true, false), backend, "{name}: backend");
        assert_eq!(ingress_allowed(name, false, true), controller, "{name}: controller");
        assert!(ingress_allowed(name, true, true), "{name}: backend and controller");
    }
    for unknown in [
        "",
        "http_request",
        "PUT_SESSION",
        "put_session ",
        "canister_update put_session",
        "<ic-cdk internal> timer_executor",
        "__get_candid_interface_tmp_hack",
    ] {
        for (authorized, controller) in [(false, false), (true, false), (false, true), (true, true)]
        {
            assert!(!ingress_allowed(unknown, authorized, controller), "{unknown:?}");
        }
    }
    // The state-level entry point consults the allow-list, never authorizing
    // the anonymous principal.
    let fx = Fx::new();
    assert!(fx.state.accepts_ingress("put_session", &node(1), false));
    assert!(!fx.state.accepts_ingress("put_session", &node(9), false));
    assert!(!fx.state.accepts_ingress("put_session", &Principal::anonymous(), false));
    assert!(fx.state.accepts_ingress("admin_retire_kid", &admin(), true));
}

// --- put_session --------------------------------------------------------------------------

#[test]
fn put_stores_an_unconsumed_record_outside_the_feed() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    let record = fx.put(&k);
    assert_eq!(
        record,
        SessionRecord {
            key: k.clone(),
            seq: 0,
            op_id: op_for(&k),
            created_at: T0,
            grant_expires_at: T0 + MAX_GRANT,
            last_active_at: T0,
            consumed_at: None,
            sealed: sealed(1),
        }
    );
    assert_eq!(fx.lookup(&k), Lookup::Live(record));
    let page = fx.feed(0, None);
    assert!(page.changes.is_empty() && page.complete);
    assert_eq!((page.head, page.next_after), (0, 0));
    let status = fx.status();
    assert_eq!((status.sessions, status.counters.opened), (1, 1));
    assert_eq!(status.callers.len(), 1);
    assert_eq!((status.callers[0].caller, status.callers[0].opened), (node(1), 1));
    fx.check_invariants();
}

#[test]
fn put_is_idempotent_per_op_id_and_create_only() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    let first = fx.put(&k);
    fx.advance(5);
    // A retry with the same op_id gets the stored record, not its own blob.
    let retry = PutSessionArg { sealed: sealed(7), ..put_arg(&k, fx.now + DAY, 1) };
    assert_eq!(fx.try_put(retry), Ok(first.clone()));
    assert_eq!(fx.status().counters.opened, 1);
    let other = PutSessionArg { op_id: exchange(0xEE), ..put_arg(&k, fx.now + DAY, 1) };
    assert_eq!(
        fx.try_put(other.clone()),
        Err(PutSessionError::of(PutSessionErrorCase::AlreadyExists))
    );
    // Still idempotent once consumed.
    let consumed = fx.consume(&k);
    assert_eq!(fx.try_put(put_arg(&k, fx.now + DAY, 1)), Ok(consumed));
    // A tombstoned key is never stored again.
    fx.start_purge(PurgeFilter::default()).unwrap();
    fx.purge_all();
    assert!(matches!(fx.lookup(&k), Lookup::Deleted(_)));
    assert_eq!(
        fx.try_put(put_arg(&k, fx.now + DAY, 1)),
        Err(PutSessionError::of(PutSessionErrorCase::Deleted))
    );
    assert_eq!(fx.try_put(other), Err(PutSessionError::of(PutSessionErrorCase::Deleted)));
}

#[test]
fn put_validates_lengths_and_grant_bounds() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    let ok = put_arg(&k, fx.now + DAY, 1);
    let invalid = |arg: PutSessionArg, field: &str| {
        let mut fx = Fx::new();
        match fx.try_put(arg) {
            Err(e) if e.is(PutSessionErrorCase::InvalidArgument) => {
                let detail = e.err_str.trim_start_matches("invalid argument: ");
                assert!(detail.starts_with(field), "{detail}")
            }
            other => panic!("{field}: {other:?}"),
        }
        assert_eq!(fx.status().sessions, 0);
    };
    invalid(PutSessionArg { key: k[..31].to_vec(), ..ok.clone() }, "key");
    invalid(PutSessionArg { key: [k.clone(), vec![0]].concat(), ..ok.clone() }, "key");
    invalid(PutSessionArg { op_id: vec![1; 15], ..ok.clone() }, "op_id");
    invalid(PutSessionArg { code_lock: vec![1; 17], ..ok.clone() }, "code_lock");
    invalid(PutSessionArg { sealed: vec![], ..ok.clone() }, "sealed");
    // Shorter than the header: no key id a purge could match.
    invalid(PutSessionArg { sealed: vec![1; MIN_SEALED_LEN - 1], ..ok.clone() }, "sealed");
    invalid(PutSessionArg { sealed: vec![1; MAX_SEALED_LEN + 1], ..ok.clone() }, "sealed");
    invalid(PutSessionArg { grant_expires_at: T0 + MAX_GRANT_ACCEPTED + 1, ..ok.clone() }, "grant");

    assert_eq!(
        fx.try_put(PutSessionArg { grant_expires_at: T0, ..ok.clone() }),
        Err(PutSessionError::of(PutSessionErrorCase::GrantExpired))
    );
    assert_eq!(
        fx.try_put(PutSessionArg { grant_expires_at: T0 - 1, ..ok.clone() }),
        Err(PutSessionError::of(PutSessionErrorCase::GrantExpired))
    );
    // The bounds themselves are accepted, and so are the shortest and the
    // largest blob.
    fx.try_put(PutSessionArg { grant_expires_at: T0 + 1, ..ok.clone() }).unwrap();
    let longest = PutSessionArg {
        sealed: vec![1; MAX_SEALED_LEN],
        ..put_arg(&key(1, 2), T0 + MAX_GRANT_ACCEPTED, 1)
    };
    fx.try_put(longest).unwrap();
    let shortest =
        PutSessionArg { sealed: vec![1, 1, 7], ..put_arg(&key(1, 3), T0 + MAX_GRANT_ACCEPTED, 7) };
    assert_eq!(shortest.sealed.len(), MIN_SEALED_LEN);
    fx.try_put(shortest).unwrap();
    fx.check_invariants();
}

// The exchange is the session's first activity: a code consumed well after
// its put leaves the record's `last_active_at` at the consumption time, which
// is what the session's tokens carry and what a backend that has not reported
// the session yet judges its age by (`should_report_session_activity_promptly`).
// Eviction and the idle deadline count from it too.
#[test]
fn consuming_a_code_records_the_session_s_first_activity() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions_per_namespace: Some(2),
        ..patch()
    });
    let k = key(1, 1);
    fx.put(&k);
    fx.advance(290);
    let record = fx.consume(&k);
    assert_eq!(record.consumed_at, Some(T0 + 290));
    assert_eq!(record.last_active_at, T0 + 290);
    assert_eq!(fx.live(&k).last_active, T0 + 290);
    // Not evictable until `eviction_idle` after the exchange, not the put.
    let other = key(1, 2);
    fx.open(&other);
    fx.advance(imcp2_session_api::eviction_idle(WEEK) - 1);
    fx.probed();
    let third = put_arg(&key(1, 3), fx.now + DAY, 1);
    assert_eq!(
        fx.try_put(third.clone()),
        Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded))
    );
    fx.advance(1);
    fx.try_put(third).unwrap();
    assert!(matches!(fx.lookup(&k), Lookup::Deleted(_)), "evictable from the exchange on");
    fx.check_invariants();
}

// --- Capacity ---------------------------------------------------------------------------------

#[test]
fn at_the_default_idle_timeout_a_full_store_evicts_nothing() {
    let mut fx = Fx::with(ConfigPatch { max_sessions_per_namespace: Some(2), ..patch() });
    fx.open(&key(1, 1));
    fx.open(&key(1, 2));
    fx.advance(29 * DAY);
    let before = fx.feed_all();
    assert_eq!(
        fx.try_put(put_arg(&key(1, 3), fx.now + DAY, 1)),
        Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded))
    );
    assert_eq!(fx.feed_all(), before, "nothing was evicted");
    let status = fx.status();
    assert_eq!((status.sessions, status.tombstones, status.counters.evicted), (2, 0, 0));
    // Another namespace still has room.
    fx.put(&key(2, 1));
}

#[test]
fn a_full_namespace_evicts_its_least_active_trustworthy_record() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions_per_namespace: Some(3),
        ..patch()
    });
    // x is the least active, but its grant ends too soon for its activity to
    // be reported reliably; c is next; b was active just now.
    let x = key(1, 1);
    fx.put_as(node(1), &x, T0 + 2 * DAY, 1);
    fx.consume(&x);
    fx.advance(10);
    fx.open(&key(1, 2));
    fx.advance(10);
    let c = fx.open(&key(1, 3));
    fx.advance(DAY);
    let now = fx.now;
    fx.touch(vec![Touch { key: key(1, 2), last_active_at: now }]).unwrap();
    let head_before = fx.header().head;

    fx.probed();
    fx.put(&key(1, 4));
    let changes = fx.feed(head_before, None).changes;
    assert_eq!(changes.len(), 1);
    let tomb = deleted(&changes[0]);
    assert_eq!((&tomb.key, tomb.reason.as_str(), tomb.deleted_at), (&c.key, REASON_EVICTED, now));
    assert_eq!(tomb.grant_expires_at, c.grant_expires_at);
    assert!(matches!(fx.lookup(&x), Lookup::Live(_)));
    assert!(matches!(fx.lookup(&key(1, 2)), Lookup::Live(_)));
    let status = fx.status();
    assert_eq!((status.sessions, status.tombstones, status.counters.evicted), (3, 1, 1));
    fx.check_invariants();
}

/// Eviction judges activity a snapshot load rewinds, and only a history probe
/// detects the load: a put at a cap evicts only within two purge intervals and
/// a minute of a probe that read the history, and a load brings back the
/// snapshot's mark, too old to trust.
#[test]
fn a_put_at_a_cap_evicts_only_after_a_recent_history_probe() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions_per_namespace: Some(1),
        ..patch()
    });
    let refused =
        |r: PutSessionResult| matches!(r, Err(e) if e.is(PutSessionErrorCase::CapacityExceeded));
    let idle = fx.open(&key(1, 1));
    fx.advance(2 * DAY);
    let grant = fx.now + DAY;
    assert!(refused(fx.try_put(put_arg(&key(1, 2), grant, 1))), "no probe yet");
    fx.probed();
    let window = 2 * 60 + EVICTION_PROBE_SLACK;
    fx.advance(window + 1);
    assert!(refused(fx.try_put(put_arg(&key(1, 2), grant, 1))), "the probe is too old");
    fx.purge(); // a timer run whose probe read the history
    fx.advance(window);
    fx.try_put(put_arg(&key(1, 2), grant, 1)).unwrap();
    assert!(matches!(fx.lookup(&idle.key), Lookup::Deleted(t) if t.reason == REASON_EVICTED));
}

#[test]
fn in_the_wasm_a_put_at_a_cap_after_a_load_waits_for_the_probe() {
    let mut w = Wasm::install();
    w.probe(2, "ci");
    let env = w.env();
    let patch = ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions_per_namespace: Some(1),
        ..patch()
    };
    w.0.state.admin_update_config(&Env { is_controller: true, ..env }, patch).unwrap();
    let a = w.0.open(&key(1, 1));
    w.0.state.note_probe(w.0.now);
    let snapshot = w.0.snapshot();
    // Days later a touch shows `a` active, then the canister is restored.
    w.0.advance(2 * DAY);
    let now = w.0.now;
    w.0.touch(vec![Touch { key: a.key.clone(), last_active_at: now }]).unwrap();
    w.load(&snapshot);
    w.0.state.note_probe(T0); // what the snapshot's heap held
    let env = w.env();
    let put = w.0.state.put_session(&env, put_arg(&key(1, 2), now + DAY, 1));
    assert!(matches!(put, Err(e) if e.is(PutSessionErrorCase::CapacityExceeded)));
    assert!(matches!(w.0.lookup(&a.key), Lookup::Live(_)), "not evicted on rewound activity");
    // The next run's probe sees the load and raises the floor: still not evictable.
    w.probe(3, "cil");
    let env = w.env();
    w.0.state.purge_step(&env, true);
    let put = w.0.state.put_session(&env, put_arg(&key(1, 2), now + DAY, 1));
    assert!(matches!(put, Err(e) if e.is(PutSessionErrorCase::CapacityExceeded)));
    assert!(matches!(w.0.lookup(&a.key), Lookup::Live(_)));
}

/// A snapshot taken a minute before the load holds a probe mark recent enough
/// to trust. The runbook's restore upgrades the restored canister in place
/// before starting it, and the upgrade's fresh heap has no mark, so a put at a
/// cap still waits for the first probe, which raises the floor.
#[test]
fn in_the_wasm_the_runbook_restore_of_a_recent_snapshot_waits_for_the_probe() {
    let mut w = Wasm::install();
    w.probe(2, "ci");
    let env = w.env();
    let patch = ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions_per_namespace: Some(1),
        ..patch()
    };
    w.0.state.admin_update_config(&Env { is_controller: true, ..env }, patch).unwrap();
    let a = w.0.open(&key(1, 1));
    w.0.advance(2 * DAY);
    w.0.state.note_probe(w.0.now);
    let snapshot = w.0.snapshot();
    // A minute later a touch shows `a` active, then the snapshot is loaded
    // and the canister upgraded in place.
    w.0.advance(60);
    let now = w.0.now;
    w.0.touch(vec![Touch { key: a.key.clone(), last_active_at: now }]).unwrap();
    w.load(&snapshot);
    let env = w.env();
    w.0.state.post_upgrade(InstallArg::Upgrade(None), &env).unwrap();
    let env = w.env();
    let put = w.0.state.put_session(&env, put_arg(&key(1, 2), now + DAY, 1));
    assert!(matches!(put, Err(e) if e.is(PutSessionErrorCase::CapacityExceeded)));
    assert!(matches!(w.0.lookup(&a.key), Lookup::Live(_)), "not evicted on rewound activity");
    // The first run's probe sees the load and raises the floor: still not evictable.
    w.probe(4, "cilu");
    let env = w.env();
    w.0.state.purge_step(&env, true);
    let put = w.0.state.put_session(&env, put_arg(&key(1, 2), now + DAY, 1));
    assert!(matches!(put, Err(e) if e.is(PutSessionErrorCase::CapacityExceeded)));
    assert!(matches!(w.0.lookup(&a.key), Lookup::Live(_)));
}

#[test]
fn unconsumed_records_count_towards_the_cap_and_are_never_evicted() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(MIN_IDLE_TIMEOUT),
        max_sessions_per_namespace: Some(1),
        ..patch()
    });
    fx.put(&key(1, 1));
    fx.advance(ABANDON_AFTER - 1);
    let next = put_arg(&key(1, 2), fx.now + DAY, 1);
    assert_eq!(
        fx.try_put(next.clone()),
        Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded))
    );
    fx.advance(1);
    fx.purge();
    fx.try_put(next).unwrap();
}

#[test]
fn a_full_store_evicts_the_least_active_record_of_any_namespace() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(WEEK),
        max_sessions: Some(3),
        max_sessions_per_namespace: Some(3),
        ..patch()
    });
    // The oldest is in the namespace that sorts last.
    let oldest = fx.open(&key(3, 1));
    fx.advance(HOUR);
    fx.open(&key(1, 1));
    fx.advance(HOUR);
    fx.open(&key(2, 1));
    fx.advance(2 * DAY);
    fx.probed();
    fx.put(&key(4, 1));
    assert!(matches!(fx.lookup(&oldest.key), Lookup::Deleted(t) if t.reason == REASON_EVICTED));
    let status = fx.status();
    assert_eq!((status.sessions, status.counters.evicted), (3, 1));
    assert_eq!(status.per_namespace.len(), 4, "the evicted namespace keeps its tombstone");
    fx.check_invariants();
}

#[test]
fn a_put_never_evicts_more_than_one_record() {
    let mut fx = Fx::with(ConfigPatch { idle_timeout_secs: Some(WEEK), ..patch() });
    for n in 1..=3 {
        fx.open(&key(1, n));
    }
    fx.advance(2 * DAY);
    fx.update_config(ConfigPatch { max_sessions_per_namespace: Some(1), ..patch() }).unwrap();
    fx.probed();
    let arg = put_arg(&key(1, 4), fx.now + DAY, 1);
    assert_eq!(fx.try_put(arg), Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded)));
    assert_eq!(fx.status().counters.evicted, 0);
    // Exactly one over: one eviction makes room.
    fx.update_config(ConfigPatch { max_sessions_per_namespace: Some(3), ..patch() }).unwrap();
    fx.put(&key(1, 4));
    assert_eq!(fx.status().counters.evicted, 1);
}

#[test]
fn the_namespace_count_is_bounded() {
    let mut fx = Fx::new();
    for n in 0..MAX_NAMESPACES as u8 {
        fx.put(&key(n, 1));
    }
    let extra = put_arg(&key(200, 1), fx.now + DAY, 1);
    assert_eq!(
        fx.try_put(extra.clone()),
        Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded))
    );
    fx.put(&key(0, 2));
    // Once a namespace empties, it no longer counts.
    fx.advance(ABANDON_AFTER);
    fx.purge();
    assert!(fx.status().per_namespace.is_empty());
    fx.try_put(PutSessionArg { grant_expires_at: fx.now + DAY, ..extra }).unwrap();
}

// --- consume_code -----------------------------------------------------------------------------

#[test]
fn a_wrong_proof_leaves_the_record_unconsumed() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    fx.put(&k);
    let wrong =
        ConsumeCodeArg { code_proof: vec![0; CODE_PROOF_LEN], ..consume_arg(&k, exchange(1)) };
    assert_eq!(fx.try_consume(wrong), Err(ConsumeCodeError::of(ConsumeCodeErrorCase::BadProof)));
    let live = fx.live(&k);
    assert_eq!((live.seq, live.consumed), (0, None));
    assert!(fx.feed_all().is_empty());
    fx.check_invariants();
    let record = fx.consume(&k);
    assert_eq!(record.consumed_at, Some(T0));
    // A wrong proof never learns whether the code was used.
    let wrong =
        ConsumeCodeArg { code_proof: vec![0; CODE_PROOF_LEN], ..consume_arg(&k, exchange(2)) };
    assert_eq!(fx.try_consume(wrong), Err(ConsumeCodeError::of(ConsumeCodeErrorCase::BadProof)));
}

#[test]
fn a_code_is_consumed_once_and_retries_are_idempotent() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    fx.put(&k);
    fx.advance(30);
    let first = fx.try_consume(consume_arg(&k, exchange(1))).unwrap();
    assert_eq!(first.consumed_at, Some(T0 + 30));
    assert_eq!(first.seq, (T0 + 30) * NANOS_PER_SEC);
    assert_eq!(fx.try_consume(consume_arg(&k, exchange(1))), Ok(first.clone()));
    assert_eq!(
        fx.try_consume(consume_arg(&k, exchange(2))),
        Err(ConsumeCodeError::of(ConsumeCodeErrorCase::AlreadyConsumed))
    );
    // The outcome is fixed: a slow retry past the window still gets the record.
    fx.advance(CONSUME_WINDOW * 2);
    assert_eq!(fx.try_consume(consume_arg(&k, exchange(1))), Ok(first));
    let status = fx.status();
    assert_eq!((status.counters.consumed, status.callers[0].consumed), (1, 1));
}

#[test]
fn a_code_is_consumable_only_within_its_window() {
    let mut fx = Fx::new();
    fx.put(&key(1, 1));
    fx.put(&key(1, 2));
    fx.advance(CONSUME_WINDOW);
    fx.consume(&key(1, 1));
    fx.advance(1);
    assert_eq!(
        fx.try_consume(consume_arg(&key(1, 2), exchange(1))),
        Err(ConsumeCodeError::of(ConsumeCodeErrorCase::CodeExpired))
    );
    assert_eq!(fx.live(&key(1, 2)).consumed, None);
}

#[test]
fn consume_reports_missing_deleted_and_malformed() {
    let mut fx = Fx::new();
    assert_eq!(
        fx.try_consume(consume_arg(&key(1, 1), exchange(1))),
        Err(ConsumeCodeError::of(ConsumeCodeErrorCase::NotFound))
    );
    let k = key(1, 2);
    fx.open(&k);
    fx.start_purge(PurgeFilter::default()).unwrap();
    fx.purge_all();
    assert_eq!(
        fx.try_consume(consume_arg(&k, exchange(1))),
        Err(ConsumeCodeError::of(ConsumeCodeErrorCase::Deleted))
    );
    for (arg, field) in [
        (ConsumeCodeArg { key: vec![1; 5], ..consume_arg(&k, exchange(1)) }, "key"),
        (consume_arg(&k, vec![1; 17]), "exchange_id"),
        (ConsumeCodeArg { code_proof: vec![], ..consume_arg(&k, exchange(1)) }, "code_proof"),
    ] {
        match fx.try_consume(arg) {
            Err(e) if e.is(ConsumeCodeErrorCase::InvalidArgument) => {
                let detail = e.err_str.trim_start_matches("invalid argument: ");
                assert!(detail.starts_with(field), "{detail}")
            }
            other => panic!("{field}: {other:?}"),
        }
    }
}

#[test]
fn consumed_records_enter_the_feed_in_increasing_positions() {
    let mut fx = Fx::new();
    for n in 1..=3 {
        fx.put(&key(1, n));
    }
    // Two consumes in the same nanosecond still get distinct positions.
    let a = fx.consume(&key(1, 1));
    let b = fx.consume(&key(1, 2));
    assert_eq!((a.seq, b.seq), (T0 * NANOS_PER_SEC, T0 * NANOS_PER_SEC + 1));
    fx.advance(1);
    let c = fx.consume(&key(1, 3));
    assert_eq!(c.seq, (T0 + 1) * NANOS_PER_SEC);
    let feed: Vec<_> = fx.feed_all().iter().map(live_seq).collect();
    assert_eq!(feed, vec![(a.key, a.seq), (b.key, b.seq), (c.key.clone(), c.seq)]);
    assert_eq!(fx.feed(0, None).head, c.seq);
    fx.check_invariants();
}

// --- touch_sessions --------------------------------------------------------------------------

#[test]
fn touches_only_raise_activity_up_to_now() {
    let mut fx = Fx::with(ConfigPatch { idle_timeout_secs: Some(WEEK), ..patch() });
    let k = key(1, 1);
    fx.open(&k);
    fx.put(&key(1, 2)); // stays unconsumed
    fx.put_as(node(1), &key(1, 3), T0 + MAX_GRANT, 2);
    fx.consume(&key(1, 3)); // purged below
    fx.advance(100);
    let now = fx.now;
    let touch = |at| Touch { key: k.clone(), last_active_at: at };

    let ok = fx.touch(vec![touch(now - 50)]).unwrap();
    assert_eq!((ok.updated, ok.unknown.len()), (1, 0));
    assert_eq!(fx.live(&k).last_active, now - 50);
    // Never lowered.
    assert_eq!(fx.touch(vec![touch(now - 80)]).unwrap().updated, 0);
    assert_eq!(fx.live(&k).last_active, now - 50);
    // Never past the canister's clock.
    assert_eq!(fx.touch(vec![touch(now + 10_000)]).unwrap().updated, 1);
    assert_eq!(fx.live(&k).last_active, now);
    fx.check_invariants();

    // Unknown: never stored, still unconsumed, and deleted.
    fx.start_purge(PurgeFilter { kid: Match::Is(2), ..PurgeFilter::default() }).unwrap();
    fx.purge_all();
    let unknowns = vec![key(9, 9), key(1, 2), key(1, 3)];
    let batch = [unknowns.clone(), vec![k.clone()]].concat();
    let ok = fx
        .touch(batch.into_iter().map(|key| Touch { key, last_active_at: now }).collect())
        .unwrap();
    assert_eq!((ok.updated, ok.unknown), (0, unknowns));
    assert!(matches!(fx.lookup(&key(1, 2)), Lookup::Live(r) if r.consumed_at.is_none()));
    fx.check_invariants();
}

#[test]
fn touch_batches_are_validated_before_any_write() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    fx.open(&k);
    fx.advance(100);
    let good = Touch { key: k.clone(), last_active_at: fx.now };
    let bad = Touch { key: vec![1; 3], last_active_at: fx.now };
    match fx.touch(vec![good.clone(), bad]) {
        Err(e) if e.is(CommonErrorCase::InvalidArgument) => {
            let detail = e.err_str.trim_start_matches("invalid argument: ");
            assert!(detail.starts_with("touches[1].key"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fx.live(&k).last_active, T0);
    let too_many = vec![good; MAX_TOUCH_BATCH + 1];
    assert!(matches!(fx.touch(too_many), Err(e) if e.is(CommonErrorCase::InvalidArgument)));
    assert!(fx.touch(vec![]).is_ok());
}

// --- get_sessions ------------------------------------------------------------------------------

#[test]
fn lookups_answer_in_request_order() {
    let mut fx = Fx::new();
    let live = fx.open(&key(1, 1));
    let unconsumed = fx.put(&key(1, 2));
    let gone = key(1, 3);
    fx.put_as(node(1), &gone, fx.now + MAX_GRANT, 2);
    fx.consume(&gone);
    fx.start_purge(PurgeFilter { kid: Match::Is(2), ..PurgeFilter::default() }).unwrap();
    fx.purge_all();

    let env = fx.node_env();
    let keys = vec![key(1, 1), key(9, 9), gone.clone(), key(1, 2), key(1, 1)];
    let ok = fx.state.get_sessions(&env, keys).unwrap();
    assert_eq!(ok.items[0], Lookup::Live(live.clone()));
    assert_eq!(ok.items[1], Lookup::Absent);
    assert!(matches!(&ok.items[2], Lookup::Deleted(t) if t.key == gone));
    assert_eq!(ok.items[3], Lookup::Live(unconsumed), "unconsumed records are visible");
    assert_eq!(ok.items[4], Lookup::Live(live));
    assert_eq!((ok.epoch, ok.now_ns), (0, fx.now * NANOS_PER_SEC));

    let too_many = vec![key(1, 1); MAX_GET_KEYS + 1];
    assert!(
        matches!(fx.state.get_sessions(&env, too_many), Err(e) if e.is(CommonErrorCase::InvalidArgument))
    );
    match fx.state.get_sessions(&env, vec![key(1, 1), vec![0; 31]]) {
        Err(e) if e.is(CommonErrorCase::InvalidArgument) => {
            let detail = e.err_str.trim_start_matches("invalid argument: ");
            assert!(detail.starts_with("keys[1]"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
    fx.state.get_sessions(&env, vec![key(1, 1); MAX_GET_KEYS]).unwrap();
}

// --- list_changes ------------------------------------------------------------------------------

#[test]
fn the_feed_pages_in_position_order() {
    let mut fx = Fx::new();
    let seqs: Vec<u64> = (1..=5).map(|n| fx.open(&key(1, n)).seq).collect();
    let head = seqs[4];

    let p1 = fx.feed(0, Some(2));
    assert_eq!(p1.changes.iter().map(|c| live_seq(c).1).collect::<Vec<_>>(), seqs[..2]);
    assert!(!p1.complete);
    assert_eq!((p1.next_after, p1.head), (seqs[1], head));
    let p2 = fx.feed(p1.next_after, Some(2));
    assert_eq!(p2.changes.iter().map(|c| live_seq(c).1).collect::<Vec<_>>(), seqs[2..4]);
    assert!(!p2.complete);
    let p3 = fx.feed(p2.next_after, Some(2));
    assert_eq!(p3.changes.iter().map(|c| live_seq(c).1).collect::<Vec<_>>(), seqs[4..]);
    assert!(p3.complete);
    assert_eq!(p3.next_after, head);
    // An exact fit is complete too.
    let fit = fx.feed(p1.next_after, Some(3));
    assert_eq!((fit.changes.len(), fit.complete, fit.next_after), (3, true, head));
    // Limits: default, clamped to at least one, clamped to the maximum.
    assert_eq!(fx.feed(0, None).changes.len(), 5);
    let one = fx.feed(0, Some(0));
    assert_eq!((one.changes.len(), one.complete, one.next_after), (1, false, seqs[0]));
    assert!(fx.feed(0, Some(u32::MAX)).complete);
    // A cursor past the head stays where it is.
    let ahead = fx.feed(head + 1_000, None);
    assert_eq!((ahead.changes.len(), ahead.complete, ahead.next_after), (0, true, head + 1_000));

    let page = fx.feed(0, None);
    assert_eq!(page.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT);
    assert_eq!((page.epoch, page.idle_floor_at, page.key_checks_version), (0, 0, 0));
    assert_eq!(page.now_ns, fx.now * NANOS_PER_SEC);
}

#[test]
fn compaction_moves_cursors_past_removed_positions_and_never_lowers_the_head() {
    let mut fx = Fx::new();
    let a = fx.open(&key(1, 1));
    // b expires a day later, silently: its position disappears from the feed.
    let b_key = key(1, 2);
    fx.put_as(node(1), &b_key, T0 + DAY, 1);
    let b = fx.consume(&b_key);
    // c (the only kid-2 session) is tombstoned at the newest position, then
    // collected after its grace.
    let c_key = key(1, 3);
    fx.put_as(node(1), &c_key, T0 + 2 * DAY, 2);
    fx.consume(&c_key);
    fx.start_purge(PurgeFilter { kid: Match::Is(2), ..PurgeFilter::default() }).unwrap();
    fx.purge_all();
    let head = fx.feed(0, None).head;
    assert!(matches!(fx.lookup(&c_key), Lookup::Deleted(t) if t.seq == head));

    fx.advance(2 * DAY + TOMBSTONE_GRACE);
    fx.purge();
    assert_eq!(fx.lookup(&b.key), Lookup::Absent);
    assert_eq!(fx.lookup(&c_key), Lookup::Absent);
    let status = fx.status();
    assert_eq!((status.counters.expired, status.counters.tombstones_collected), (1, 1));
    // a's grant (30 d) is still running; everything after it compacted away.
    let page = fx.feed(a.seq, None);
    assert!(page.changes.is_empty() && page.complete);
    assert_eq!((page.next_after, page.head), (head, head), "the cursor jumps to the head");
    let from_zero = fx.feed(0, None);
    assert_eq!(from_zero.changes.iter().map(live_seq).collect::<Vec<_>>(), vec![(a.key, a.seq)]);
    assert_eq!(from_zero.next_after, head);
}

// --- Purges ------------------------------------------------------------------------------------

#[test]
fn abandoned_sign_ins_vanish_silently() {
    let mut fx = Fx::new();
    let k = key(1, 1);
    fx.put(&k);
    fx.advance(ABANDON_AFTER - 1);
    assert_eq!(fx.purge(), PurgeStep { more: false, processed: 0 });
    assert!(matches!(fx.lookup(&k), Lookup::Live(_)));
    fx.advance(1);
    assert_eq!(fx.purge(), PurgeStep { more: false, processed: 1 });
    assert_eq!(fx.lookup(&k), Lookup::Absent);
    assert!(fx.feed_all().is_empty());
    assert_eq!(
        fx.try_consume(consume_arg(&k, exchange(1))),
        Err(ConsumeCodeError::of(ConsumeCodeErrorCase::NotFound))
    );
    let status = fx.status();
    assert_eq!((status.counters.abandoned, status.sessions), (1, 0));
    assert!(status.per_namespace.is_empty());
    assert_eq!(status.last_purge_at, fx.now);
}

#[test]
fn expired_grants_vanish_silently() {
    let mut fx = Fx::new();
    // An unconsumed record whose grant ends before it would be abandoned.
    let short = key(1, 1);
    fx.put_as(node(1), &short, T0 + 100, 1);
    let k = key(1, 2);
    fx.put_as(node(1), &k, T0 + 1_000, 1);
    let record = fx.consume(&k);
    fx.advance(100);
    fx.purge();
    assert_eq!(fx.lookup(&short), Lookup::Absent);
    fx.advance(899);
    fx.purge();
    assert!(matches!(fx.lookup(&k), Lookup::Live(_)));
    fx.advance(1);
    fx.purge();
    assert_eq!(fx.lookup(&k), Lookup::Absent);
    let page = fx.feed(0, None);
    assert!(page.changes.is_empty(), "no tombstone: backends expire it themselves");
    assert_eq!(page.next_after, record.seq);
    let c = fx.status().counters;
    assert_eq!((c.expired, c.abandoned), (2, 0));
}

#[test]
fn the_idle_purge_waits_for_the_floor_granularity_and_slack() {
    let mut fx = Fx::new();
    let quiet = fx.open(&key(1, 1));
    let busy = fx.open(&key(1, 2));
    fx.advance(DAY);
    // Lowering the timeout: nobody was touching under 30 d, so the floor
    // gives every session a full hour from now.
    fx.update_config(ConfigPatch { idle_timeout_secs: Some(MIN_IDLE_TIMEOUT), ..patch() }).unwrap();
    let floor = fx.now;
    assert_eq!(fx.header().idle_floor_at, floor);
    assert_eq!(MIN_IDLE_SPAN, MIN_IDLE_TIMEOUT + touch_granularity(MIN_IDLE_TIMEOUT) + IDLE_SLACK);
    fx.advance(1_000);
    let now = fx.now;
    fx.touch(vec![Touch { key: busy.key.clone(), last_active_at: now }]).unwrap();

    fx.now = floor + MIN_IDLE_SPAN - 1;
    fx.purge();
    assert!(matches!(fx.lookup(&quiet.key), Lookup::Live(_)));
    fx.now = floor + MIN_IDLE_SPAN;
    let head = fx.feed(0, None).head;
    fx.purge();
    let changes = fx.feed(head, None).changes;
    assert_eq!(changes.len(), 1);
    let tomb = deleted(&changes[0]);
    assert_eq!((&tomb.key, tomb.reason.as_str()), (&quiet.key, REASON_IDLE));
    assert!(matches!(fx.lookup(&busy.key), Lookup::Live(_)));
    fx.now = now + MIN_IDLE_SPAN - 1;
    fx.purge();
    assert!(matches!(fx.lookup(&busy.key), Lookup::Live(_)));
    fx.now = now + MIN_IDLE_SPAN;
    fx.purge();
    assert!(matches!(fx.lookup(&busy.key), Lookup::Deleted(t) if t.reason == REASON_IDLE));
    assert_eq!(fx.status().counters.idle_purged, 2);
}

#[test]
fn only_lowering_the_idle_timeout_raises_the_floor() {
    let mut fx = Fx::with(ConfigPatch { idle_timeout_secs: Some(WEEK), ..patch() });
    fx.advance(HOUR);
    fx.update_config(ConfigPatch { idle_timeout_secs: Some(2 * WEEK), ..patch() }).unwrap();
    assert_eq!(fx.header().idle_floor_at, 0);
    fx.update_config(ConfigPatch { idle_timeout_secs: Some(2 * WEEK), ..patch() }).unwrap();
    assert_eq!(fx.header().idle_floor_at, 0);
    fx.advance(HOUR);
    fx.update_config(ConfigPatch { idle_timeout_secs: Some(DAY), ..patch() }).unwrap();
    assert_eq!(fx.header().idle_floor_at, fx.now);
    assert_eq!(fx.feed(0, None).idle_floor_at, fx.now);
    // An invalid patch changes nothing.
    let bad = fx.update_config(ConfigPatch { idle_timeout_secs: Some(1), ..patch() });
    assert!(
        matches!(bad, Err(e) if e.is(CommonErrorCase::InvalidArgument) && e.err_str.contains("idle_timeout_secs"))
    );
    assert_eq!(fx.status().config.idle_timeout_secs, DAY);
    assert_eq!(fx.state.purge_interval(), Duration::from_secs(60));
    let ok = fx.update_config(ConfigPatch { purge_interval_secs: Some(15), ..patch() }).unwrap();
    assert_eq!(ok.purge_interval_secs, 15);
    assert_eq!(fx.state.purge_interval(), Duration::from_secs(15));
}

#[test]
fn a_step_spends_at_most_its_batch_and_asks_for_more() {
    let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
    for n in 0..150 {
        fx.put(&key(1, n));
    }
    fx.advance(ABANDON_AFTER);
    assert_eq!(fx.purge(), PurgeStep { more: true, processed: 100 });
    assert_eq!(fx.purge(), PurgeStep { more: false, processed: 50 });
    assert_eq!(fx.status().counters.abandoned, 150);
}

#[test]
fn the_backlog_is_the_age_of_the_most_overdue_removal() {
    let mut fx = Fx::new();
    fx.put(&key(1, 1));
    fx.advance(ABANDON_AFTER + 50);
    assert_eq!(fx.status().purge_backlog_secs, 50);
    fx.purge();
    assert_eq!(fx.status().purge_backlog_secs, 0);
    let k = key(1, 2);
    fx.put_as(node(1), &k, fx.now + 100, 1);
    fx.consume(&k);
    fx.advance(130);
    assert_eq!(fx.status().purge_backlog_secs, 30);
    fx.purge();
    // A running admin purge counts from its start.
    fx.open(&key(1, 3));
    fx.start_purge(PurgeFilter { kid: Match::Is(42), ..PurgeFilter::default() }).unwrap();
    fx.advance(7);
    assert_eq!(fx.status().purge_backlog_secs, 7);
    fx.purge();
    assert_eq!(fx.status().purge_backlog_secs, 0);
}

// --- Restores ----------------------------------------------------------------------------------

#[test]
fn a_snapshot_load_moves_the_epoch_and_raises_the_floor() {
    let mut fx = Fx::new();
    let a = fx.open(&key(1, 1));
    let snapshot = fx.snapshot();
    fx.advance(HOUR);
    let b = fx.open(&key(1, 2));
    fx.advance(HOUR);

    fx.restore(&snapshot);
    // Queries cannot run the check; they report the stored epoch.
    assert_eq!(fx.feed(0, None).epoch, 0);
    assert_eq!(fx.lookup(&b.key), Lookup::Absent);
    assert_eq!(fx.lookup(&a.key), Lookup::Live(a.clone()));
    // The first update detects it.
    fx.touch(vec![]).unwrap();
    let h = fx.header();
    assert_eq!(h.epoch, epoch_at(fx.now, 2), "max(0 + 1, now_ns + canister version 2)");
    assert_eq!((h.idle_floor_at, h.version_watermark), (fx.now, 2));
    assert_eq!(h.counters.restores_detected, 1);
    let first = h.epoch;
    fx.touch(vec![]).unwrap();
    assert_eq!(fx.header().epoch, first, "detected once");
    // Positions keep growing past what backends saw before the load.
    let c = fx.open(&key(1, 3));
    assert!(c.seq > b.seq);

    // The same snapshot loaded again gets an epoch of its own, above the
    // first, and so does a third load at the same moment.
    fx.advance(HOUR);
    fx.version += 5;
    fx.restore(&snapshot);
    fx.purge();
    let second = fx.header().epoch;
    assert_eq!(second, epoch_at(fx.now, 8));
    assert_eq!(fx.header().counters.restores_detected, 1, "the snapshot's counters, plus one");
    fx.restore(&snapshot);
    fx.purge();
    assert!(first < second && second < fx.header().epoch, "{first} < {second} < {:?}", fx.header());
}

/// An update run against a fixture, ignoring its answer.
type Update = Box<dyn Fn(&mut Fx)>;

#[test]
fn every_update_and_timer_step_runs_the_restore_check() {
    let updates: Vec<(&str, Update)> = vec![
        (
            "put_session",
            Box::new(|fx| {
                let _ = fx.try_put(put_arg(&key(1, 50), fx.now + DAY, 1));
            }),
        ),
        (
            "consume_code",
            Box::new(|fx| {
                let _ = fx.try_consume(consume_arg(&key(1, 50), exchange(1)));
            }),
        ),
        (
            "touch_sessions",
            Box::new(|fx| {
                let _ = fx.touch(vec![]);
            }),
        ),
        (
            "admin_update_config",
            Box::new(|fx| {
                let _ = fx.update_config(patch());
            }),
        ),
        (
            "admin_set_key_check",
            Box::new(|fx| {
                let env = fx.admin_env();
                let check = KeyCheck { kid: 1, check: vec![1; KEY_CHECK_LEN] };
                let _ = fx.state.admin_set_key_check(&env, check, false);
            }),
        ),
        (
            "admin_retire_kid",
            Box::new(|fx| {
                let env = fx.admin_env();
                let _ = fx.state.admin_retire_kid(&env, 9);
            }),
        ),
        (
            "admin_purge_sessions",
            Box::new(|fx| {
                let _ = fx.start_purge(PurgeFilter::default());
            }),
        ),
        (
            "purge_step",
            Box::new(|fx| {
                fx.purge();
            }),
        ),
    ];
    for (name, update) in updates {
        let mut fx = Fx::new();
        fx.version += 1;
        update(&mut fx);
        assert_eq!(fx.header().epoch, epoch_at(fx.now, 2), "{name}");
    }
}

#[test]
fn after_a_restore_nothing_is_idle_until_a_full_span_past_the_new_floor() {
    let mut fx = Fx::new();
    let a = fx.open(&key(1, 1));
    fx.advance(DAY);
    fx.update_config(ConfigPatch { idle_timeout_secs: Some(MIN_IDLE_TIMEOUT), ..patch() }).unwrap();
    let snapshot = fx.snapshot();
    fx.advance(HOUR);
    fx.restore(&snapshot);
    fx.purge(); // detects the restore: the floor is now
    let floor = fx.now;
    assert_eq!(fx.header().idle_floor_at, floor);
    // Without the restore, a would have been idle at floor_before + span.
    fx.now = floor + MIN_IDLE_SPAN - 1;
    fx.purge();
    assert!(matches!(fx.lookup(&a.key), Lookup::Live(_)));
    fx.now = floor + MIN_IDLE_SPAN;
    fx.purge();
    assert!(matches!(fx.lookup(&a.key), Lookup::Deleted(t) if t.reason == REASON_IDLE));
}

/// Canister `n`'s id: whose history a [`Wasm::probe_on`] reads.
fn canister(n: u8) -> Principal {
    Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, n, 1, 1])
}

/// The epoch a restore detected at IC time `now` (seconds) with restore
/// counter `counter` moves to, when the epoch before it is lower.
fn epoch_at(now: u64, counter: u64) -> u64 {
    now * NANOS_PER_SEC + counter
}

/// The wasm's convention: every message's restore counter is the state's own
/// watermark (the fixture's helpers pass `version`, kept equal to it), and the
/// timer's history probe is the only restore signal.
struct Wasm(Fx);

impl Wasm {
    /// A fresh install: the watermark starts at "history unseen".
    fn install() -> Self {
        let mut fx = Fx::new();
        fx.state.update_header(|h| h.version_watermark = HISTORY_UNSEEN);
        let mut w = Wasm(fx);
        w.sync();
        w
    }

    fn sync(&mut self) {
        self.0.version = self.0.state.restore_watermark();
    }

    fn env(&self) -> Env {
        Env { canister_version: self.0.state.restore_watermark(), ..self.0.node_env() }
    }

    /// A probe reply on canister 1 (see [`Wasm::probe_on`]).
    fn probe(&mut self, total: u64, recent: &str) {
        self.probe_on(canister(1), total, recent);
    }

    /// A probe reply on `canister`: `total` changes, the last `recent.len()`
    /// of them in view, oldest first: `l` a snapshot load, `i` an install (or
    /// reinstall), any other letter another change (`c` creation or
    /// controllers, `u` upgrade).
    fn probe_on(&mut self, canister: Principal, total: u64, recent: &str) {
        let env = self.env();
        let kind = |c| match c {
            'l' => ChangeKind::Load,
            'i' => ChangeKind::Install,
            _ => ChangeKind::Other,
        };
        let history = History { total_changes: total, recent: recent.chars().map(kind).collect() };
        self.0.state.observe_history(&env, canister, &history);
        self.sync();
    }

    /// A snapshot load: the memory rewinds, and so does the watermark the
    /// messages carry.
    fn load(&mut self, snapshot: &[u8]) {
        self.0.restore(snapshot);
        self.sync();
    }

    fn epoch(&self) -> u64 {
        self.0.header().epoch
    }
}

#[test]
fn in_the_wasm_only_a_snapshot_load_in_the_history_is_a_restore() {
    let mut w = Wasm::install();
    // Ordinary messages never detect anything, whatever the IC's own canister
    // version did meanwhile.
    let k = key(1, 1);
    let env = w.env();
    w.0.state.put_session(&env, put_arg(&k, T0 + DAY, 1)).unwrap();
    let env = w.env();
    w.0.state.purge_step(&env, true);
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (0, HISTORY_UNSEEN));

    // The first probe adopts the history as it finds it: creation, a load
    // under an earlier install, and this install.
    w.probe(3, "cli");
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (0, 3));
    // Upgrades and controller changes are examined and passed over.
    w.probe(5, "cliuc");
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (0, 5));
    // A probe that finds nothing new changes nothing.
    w.probe(5, "cliuc");
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (0, 5));

    // A load followed by an upgrade, both after the last probe: detected.
    w.0.advance(HOUR);
    w.probe(7, "cliuclu");
    let h = w.0.header();
    assert_eq!((h.epoch, h.version_watermark, h.idle_floor_at), (epoch_at(w.0.now, 7), 7, w.0.now));
    assert_eq!(h.counters.restores_detected, 1);
    // Seen once only.
    w.probe(7, "cliuclu");
    assert_eq!(w.epoch(), epoch_at(w.0.now, 7));
    // More unexamined changes than the probe can see count as a load.
    w.probe(30, &"u".repeat(20));
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (epoch_at(w.0.now, 30), 30));
}

#[test]
fn in_the_wasm_a_snapshot_load_is_detected_by_the_next_probe() {
    let mut w = Wasm::install();
    w.probe(2, "ci");
    let a = w.0.open(&key(1, 1));
    let snapshot = w.0.snapshot(); // the watermark in it is 2
    w.0.advance(HOUR);
    w.probe(3, "cic"); // a controller change
    let b = w.0.open(&key(1, 2));

    // The load rewinds the memory; the history keeps counting.
    w.load(&snapshot);
    assert_eq!(w.0.state.restore_watermark(), 2);
    let env = w.env();
    w.0.state.touch_sessions(&env, vec![]).unwrap();
    assert_eq!(w.epoch(), 0, "a message alone cannot tell");
    w.probe(4, "cicl");
    assert_eq!((w.epoch(), w.0.header().idle_floor_at), (epoch_at(w.0.now, 4), w.0.now));
    assert_eq!(w.0.lookup(&a.key), Lookup::Live(a));
    assert_eq!(w.0.lookup(&b.key), Lookup::Absent);

    // The same snapshot again, even at the same moment: a new epoch, as the
    // history moved on.
    w.load(&snapshot);
    w.probe(5, "cicll");
    assert_eq!(w.epoch(), epoch_at(w.0.now, 5));
}

/// A snapshot taken before a code's exchange and loaded after it brings the
/// record back unconsumed: exchanged again, it would get a second consumption
/// time, and so a second token, for an exchange the client already completed.
/// Once a probe has detected the load, a record created in an earlier second is
/// refused as expired whatever its window, under the first exchange's id or
/// any other, and stays unconsumed; a sign-in begun in the second of the
/// detection, or later, is not affected. Between the load and its detection
/// nothing can tell, and an exchange goes through as before.
#[test]
fn in_the_wasm_a_code_from_before_a_detected_load_is_not_consumed_again() {
    let mut w = Wasm::install();
    w.probe(2, "ci");
    let (early, late) = (key(1, 1), key(1, 2));
    w.0.put(&early);
    w.0.put(&late);
    let snapshot = w.0.snapshot();
    w.0.advance(10);
    assert_eq!(w.0.consume(&early).consumed_at, Some(T0 + 10));
    assert_eq!(w.0.consume(&late).consumed_at, Some(T0 + 10));
    w.0.advance(20);

    w.load(&snapshot);
    assert_eq!((w.0.live(&early).consumed, w.0.live(&late).consumed), (None, None));
    // Before the probe: consumed again, at a new time.
    let again = w.0.consume(&early);
    assert_eq!(again.consumed_at, Some(T0 + 30));

    w.probe(3, "cil");
    assert_eq!(w.0.header().consume_fence_at, T0 + 30);
    for id in [exchange(1), exchange(2)] {
        assert_eq!(
            w.0.try_consume(consume_arg(&late, id)),
            Err(ConsumeCodeError::of(ConsumeCodeErrorCase::CodeExpired))
        );
    }
    assert_eq!(w.0.live(&late).consumed, None);
    // What was consumed since the load keeps its answer.
    assert_eq!(w.0.try_consume(consume_arg(&early, exchange(1))), Ok(again));
    // Sign-ins begun at the detection or after it.
    assert_eq!(w.0.open(&key(1, 3)).consumed_at, Some(T0 + 30));
    w.0.advance(1);
    assert_eq!(w.0.open(&key(1, 4)).consumed_at, Some(T0 + 31));
    w.0.check_invariants();
}

/// A header written before the canister recorded whose history it counts
/// names no canister, and the counts decide. A canister's change count never
/// falls, so a probe showing fewer changes than the watermark reads another
/// canister's history: the state was moved there by a snapshot load. That
/// counts as a load, and the watermark restarts at that history's count,
/// under that canister, so its own later loads are detected too.
#[test]
fn in_the_wasm_a_history_behind_the_watermark_counts_as_a_load() {
    let mut w = Wasm::install();
    w.probe(12, &format!("ci{}", "u".repeat(10)));
    w.0.state.update_header(|h| h.history_canister = None);
    // Nothing new on the same history: the probe only names the canister.
    w.probe(12, &format!("ci{}", "u".repeat(10)));
    let h = w.0.header();
    assert_eq!((h.epoch, h.version_watermark, h.history_canister), (0, 12, Some(canister(1))));
    w.0.state.update_header(|h| h.history_canister = None);

    // Loaded onto a new canister: its creation, then the load.
    w.0.advance(HOUR);
    w.probe_on(canister(2), 2, "cl");
    let h = w.0.header();
    let first = epoch_at(w.0.now, 2);
    assert_eq!((h.epoch, h.version_watermark, h.idle_floor_at), (first, 2, w.0.now));
    assert_eq!((h.counters.restores_detected, h.history_canister), (1, Some(canister(2))));

    // Counted on from there: an upgrade is passed over, a later load is seen.
    w.probe_on(canister(2), 3, "clu");
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (first, 3));
    w.0.advance(HOUR);
    w.probe_on(canister(2), 4, "clul");
    let h = w.0.header();
    assert_eq!(
        (h.epoch, h.idle_floor_at, h.counters.restores_detected),
        (epoch_at(w.0.now, 4), w.0.now, 2)
    );
}

/// The watermark counts the changes of the history the header names. A
/// snapshot loaded onto another canister brings that header along, and the
/// other canister's history may have as many changes once it holds the load:
/// counts alone would find nothing new, and the run's step would then judge
/// idleness on rewound activity with the snapshot's floor. The probe sees the
/// history is another canister's, which only a load brings about, and counts
/// it as one whatever the counts.
#[test]
fn in_the_wasm_a_snapshot_loaded_onto_another_canister_counts_whatever_the_counts() {
    let mut w = Wasm::install();
    w.probe(12, &format!("ci{}", "u".repeat(10)));
    w.0.update_config(ConfigPatch { idle_timeout_secs: Some(DAY), ..patch() }).unwrap();
    let active = w.0.open(&key(1, 1));
    let snapshot = w.0.snapshot(); // 12 changes of canister 1's history
    for _ in 0..5 {
        w.0.advance(DAY - HOUR);
        let now = w.0.now;
        w.0.touch(vec![Touch { key: active.key.clone(), last_active_at: now }]).unwrap();
    }
    w.0.advance(HOUR);

    // Loaded onto canister 2, whose history reaches 12 changes with the load.
    w.load(&snapshot);
    w.probe_on(canister(2), 12, &format!("c{}l", "u".repeat(10)));
    let h = w.0.header();
    assert_eq!((h.epoch, h.idle_floor_at), (epoch_at(w.0.now, 12), w.0.now));
    assert_eq!((h.counters.restores_detected, h.history_canister), (1, Some(canister(2))));
    assert_eq!(w.0.step(true).processed, 0);
    assert!(matches!(w.0.lookup(&active.key), Lookup::Live(_)), "not purged on rewound activity");

    // Counted on from there: nothing new is nothing, a later load is seen.
    let first = w.epoch();
    w.probe_on(canister(2), 12, &format!("c{}l", "u".repeat(10)));
    assert_eq!(w.epoch(), first);
    w.0.advance(HOUR);
    w.probe_on(canister(2), 13, &format!("c{}ll", "u".repeat(10)));
    assert_eq!((w.epoch(), w.0.header().counters.restores_detected), (epoch_at(w.0.now, 13), 2));
}

/// Backends resync when the epoch differs from the one they hold, and take an
/// answer of a lower epoch for a replica still behind a load, so every detected
/// load needs an epoch above every earlier one. The snapshot carries the epoch,
/// so loading one snapshot twice must not hand out its successor twice, and
/// the history's count cannot make up for it: another canister's count can be
/// far below the epoch the snapshot's canister reached, and so can a count on
/// the canister such a snapshot moved to. Here a canister's epoch is ahead of
/// its count (100 against 12); its snapshot goes to canister 2 twice, then a
/// snapshot of canister 2 is loaded there twice at the same moment.
#[test]
fn in_the_wasm_every_load_of_one_snapshot_gets_a_higher_epoch_on_any_canister() {
    let mut w = Wasm::install();
    w.probe(12, &format!("ci{}", "u".repeat(10)));
    w.0.state.update_header(|h| h.epoch = 100);
    let snapshot = w.0.snapshot();
    let mut epochs = vec![w.epoch()];

    for count in [2, 3] {
        w.0.advance(HOUR);
        w.load(&snapshot);
        w.probe_on(canister(2), count, &format!("c{}", "l".repeat(count as usize - 1)));
        epochs.push(w.epoch());
    }
    let on_two = w.0.snapshot();
    for count in [4, 5] {
        w.load(&on_two);
        w.probe_on(canister(2), count, &format!("c{}", "l".repeat(count as usize - 1)));
        epochs.push(w.epoch());
    }
    assert!(epochs.windows(2).all(|pair| pair[0] < pair[1]), "{epochs:?}");
    assert_eq!(w.0.header().counters.restores_detected, 2, "on_two's counters, plus one");
}

/// A snapshot taken before the first probe succeeded holds no watermark (it is
/// still "history unseen"), so loading it later leaves nothing to count from.
/// The probe then counts a load after the code's latest install.
#[test]
fn in_the_wasm_a_snapshot_from_before_the_first_probe_is_detected_when_loaded() {
    let mut w = Wasm::install();
    let a = w.0.open(&key(1, 1));
    let snapshot = w.0.snapshot(); // no probe yet: the watermark in it is unseen
    w.probe(2, "ci");
    assert_eq!((w.epoch(), w.0.state.restore_watermark()), (0, 2));
    w.0.advance(HOUR);
    let b = w.0.open(&key(1, 2));

    w.load(&snapshot);
    assert_eq!(w.0.state.restore_watermark(), HISTORY_UNSEEN);
    w.probe(3, "cil");
    let h = w.0.header();
    assert_eq!((h.epoch, h.version_watermark, h.idle_floor_at), (epoch_at(w.0.now, 3), 3, w.0.now));
    assert_eq!(h.counters.restores_detected, 1);
    assert_eq!(w.0.lookup(&a.key), Lookup::Live(a));
    assert_eq!(w.0.lookup(&b.key), Lookup::Absent);

    // With the install out of view, a load among the hidden changes is assumed.
    let mut w = Wasm::install();
    w.probe(30, &"u".repeat(20));
    assert_eq!(w.epoch(), epoch_at(w.0.now, 30));
}

/// A snapshot load rewinds `last_active` and the idle floor, and in the wasm
/// only a probe of the canister history reveals it. A timer run whose probe
/// failed (a shed or timed-out `canister_info`, or an unreadable reply) must
/// not judge idleness on that state: its step skips the idle phase, so a user
/// active an hour before the load stays signed in, while abandoned sign-ins
/// and expired grants, which depend only on IC time and the records, are
/// still removed. The next probe that reads the history detects the load and
/// raises the floor, so the session also survives that run's idle phase.
#[test]
fn in_the_wasm_a_failed_probe_skips_the_idle_purge_until_a_probe_sees_the_load() {
    let mut w = Wasm::install();
    w.probe(2, "ci");
    // Short enough for touches to count (`touches_effective`).
    w.0.update_config(ConfigPatch { idle_timeout_secs: Some(DAY), ..patch() }).unwrap();
    let active = w.0.open(&key(1, 1));
    // Due for removal on any run after the load: a sign-in never exchanged,
    // and a grant that ends a day after the snapshot.
    let abandoned = key(1, 2);
    w.0.put(&abandoned);
    let expiring = key(1, 3);
    w.0.put_as(node(1), &expiring, w.0.now + DAY, 1);
    w.0.consume(&expiring);
    let snapshot = w.0.snapshot();
    // The user works every day for five days. Every touch reaches the
    // canister, and the load rewinds them all.
    for _ in 0..5 {
        w.0.advance(DAY - HOUR);
        let now = w.0.now;
        w.0.touch(vec![Touch { key: active.key.clone(), last_active_at: now }]).unwrap();
    }
    w.0.advance(HOUR);
    w.load(&snapshot);
    assert_eq!(w.0.live(&active.key).last_active, T0, "the touches were rewound");

    // Control: a step that judged idleness on this state would end the
    // session, for good (the tombstone is final on every backend).
    let mut unguarded = Wasm::install();
    unguarded.load(&snapshot);
    unguarded.0.now = w.0.now;
    unguarded.0.purge();
    let ended = unguarded.0.lookup(&active.key);
    assert!(matches!(ended, Lookup::Deleted(ref t) if t.reason == REASON_IDLE), "{ended:?}");

    // The first run after the start: canister_info fails, and the step skips
    // its idle phase only.
    assert_eq!(w.0.step(false), PurgeStep { more: false, processed: 2 });
    assert!(matches!(w.0.lookup(&active.key), Lookup::Live(_)));
    assert_eq!(w.0.lookup(&abandoned), Lookup::Absent);
    assert_eq!(w.0.lookup(&expiring), Lookup::Absent);
    let c = w.0.header().counters;
    assert_eq!((c.abandoned, c.expired, c.idle_purged, c.restores_detected), (1, 1, 0, 0));

    // The next run's probe reads the history: it detects the load and raises
    // the floor to now, and its step finds nobody idle.
    w.0.advance(60);
    w.probe(3, "cil");
    let h = w.0.header();
    assert_eq!(
        (h.epoch, h.idle_floor_at, h.counters.restores_detected),
        (epoch_at(w.0.now, 3), w.0.now, 1)
    );
    assert_eq!(w.0.step(true), PurgeStep { more: false, processed: 0 });
    assert!(matches!(w.0.lookup(&active.key), Lookup::Live(_)));
    assert_eq!(w.0.header().counters.idle_purged, 0);
}

/// The idle work a failed probe skipped stays due rather than hidden: a step
/// that spent its budget on the other phases still asks for another run at
/// once (whose probe tries again), one that did not leaves it to the next
/// interval, the backlog shows it, and the first step whose probe read the
/// history purges it.
#[test]
fn idle_work_a_failed_probe_skipped_stays_due_for_the_next_run() {
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(MIN_IDLE_TIMEOUT),
        purge_batch: Some(MIN_PURGE_BATCH),
        ..patch()
    });
    let quiet = fx.open(&key(1, 1));
    for n in 0..MIN_PURGE_BATCH {
        fx.put(&key(2, n));
    }
    fx.advance(MIN_IDLE_SPAN);
    assert_eq!(fx.step(false), PurgeStep { more: true, processed: MIN_PURGE_BATCH });
    assert_eq!(fx.step(false), PurgeStep { more: false, processed: 0 });
    fx.advance(30);
    assert_eq!(fx.step(false), PurgeStep { more: false, processed: 0 });
    assert!(matches!(fx.lookup(&quiet.key), Lookup::Live(_)));
    let status = fx.status();
    assert_eq!((status.counters.idle_purged, status.purge_backlog_secs), (0, 30));
    assert_eq!(fx.step(true), PurgeStep { more: false, processed: 1 });
    assert!(matches!(fx.lookup(&quiet.key), Lookup::Deleted(t) if t.reason == REASON_IDLE));
}

// --- Key checks ------------------------------------------------------------------------------

#[test]
fn key_check_administration() {
    let mut fx = Fx::new();
    let env = fx.admin_env();
    let check = |kid, b: u8| KeyCheck { kid, check: vec![b; KEY_CHECK_LEN] };
    let invalid =
        |r: KeyChecksResult| matches!(r, Err(e) if e.is(CommonErrorCase::InvalidArgument));
    let s = &mut fx.state;

    assert!(invalid(s.admin_set_key_check(&env, check(0, 1), false)));
    assert!(invalid(s.admin_set_key_check(&env, KeyCheck { kid: 2, check: vec![1; 15] }, false)));
    let v = s.admin_set_key_check(&env, check(2, 1), false).unwrap();
    assert_eq!((v.version, v.checks.clone()), (1, vec![check(2, 1)]));
    // The same value again is a no-op; a different one needs `replace`.
    assert_eq!(s.admin_set_key_check(&env, check(2, 1), false).unwrap().version, 1);
    assert!(invalid(s.admin_set_key_check(&env, check(2, 7), false)));
    assert_eq!(s.admin_set_key_check(&env, check(2, 7), true).unwrap().version, 2);
    let v = s.admin_set_key_check(&env, check(1, 3), false).unwrap();
    assert_eq!((v.version, v.checks), (3, vec![check(1, 3), check(2, 7)]));

    let v = s.admin_retire_kid(&env, 2).unwrap();
    assert_eq!((v.version, v.checks, v.retired.clone()), (4, vec![check(1, 3)], vec![2]));
    assert_eq!(s.admin_retire_kid(&env, 2).unwrap().version, 4, "retiring twice is a no-op");
    assert!(invalid(s.admin_set_key_check(&env, check(2, 7), true)), "retired for good");
    let v = s.admin_retire_kid(&env, 200).unwrap();
    assert_eq!((v.version, v.retired), (5, vec![2, 200]));
    let v = s.admin_retire_kid(&env, 1).unwrap();
    assert_eq!((v.version, v.checks, v.retired), (6, vec![], vec![1, 2, 200]));
    assert!(invalid(s.admin_retire_kid(&env, 0)));

    // Backends and controllers read the same view; the feed carries the version.
    let from_node = fx.state.get_key_checks(&fx.node_env()).unwrap();
    let from_admin = fx.state.get_key_checks(&fx.admin_env()).unwrap();
    assert_eq!(from_node, from_admin);
    assert_eq!(from_node.now_ns, fx.now * NANOS_PER_SEC);
    assert_eq!(fx.feed(0, None).key_checks_version, 6);
    assert_eq!(fx.status().key_checks, from_node);
}

// --- Admin purge -------------------------------------------------------------------------------

/// Five sessions differing in namespace, kid, opener and creation time; the
/// last one unconsumed. Returns which of them (1-based) the filter purged.
fn purged_by(filter: PurgeFilter) -> (BTreeSet<u32>, PurgeJob) {
    let mut fx = Fx::new();
    let sessions = [
        (0xA, 1, node(1)),
        (0xA, 2, node(2)),
        (0xB, 1, node(2)),
        (0xB, 2, node(1)),
        (0xA, 1, node(1)),
    ];
    for (i, (ns_byte, kid, opener)) in sessions.into_iter().enumerate() {
        let n = i as u32 + 1;
        let k = key(ns_byte, n);
        fx.put_as(opener, &k, fx.now + MAX_GRANT, kid);
        if n < 5 {
            fx.consume(&k);
        }
        fx.advance(10);
    }
    let job = fx.start_purge(filter).unwrap();
    assert_eq!((job.started_at, job.scanned, job.purged, job.done), (fx.now, 0, 0, false));
    fx.purge_all();
    let job = fx.status().purge_job.expect("the job is reported");
    let purged = sessions
        .iter()
        .enumerate()
        .filter_map(|(i, (ns_byte, ..))| {
            let n = i as u32 + 1;
            match fx.lookup(&key(*ns_byte, n)) {
                Lookup::Deleted(t) => {
                    assert_eq!(t.reason, REASON_ADMIN_PURGE);
                    Some(n)
                }
                _ => None,
            }
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(job.purged, purged.len() as u64);
    assert_eq!(fx.status().counters.admin_purged, purged.len() as u64);
    assert!(job.done);
    (purged, job)
}

#[test]
fn an_admin_purge_matches_every_set_field() {
    let set = |v: &[u32]| v.iter().copied().collect::<BTreeSet<_>>();
    let all = PurgeFilter::default();
    let (purged, job) = purged_by(all);
    assert_eq!((purged, job.scanned), (set(&[1, 2, 3, 4, 5]), 5));
    let (purged, job) =
        purged_by(PurgeFilter { namespace: Match::Is(ns(0xA)), ..PurgeFilter::default() });
    assert_eq!(purged, set(&[1, 2, 5]));
    assert_eq!(job.scanned, 3, "a namespace purge scans only its key range");
    let (purged, _) = purged_by(PurgeFilter { kid: Match::Is(2), ..PurgeFilter::default() });
    assert_eq!(purged, set(&[2, 4]));
    let (purged, _) =
        purged_by(PurgeFilter { opened_by: Match::Is(node(2)), ..PurgeFilter::default() });
    assert_eq!(purged, set(&[2, 3]));
    let (purged, _) =
        purged_by(PurgeFilter { opened_by: Match::Is(node(7)), ..PurgeFilter::default() });
    assert_eq!(purged, set(&[]), "a principal that stored nothing matches nothing");
    let range = PurgeFilter {
        created_from: Match::Is(T0 + 10),
        created_to: Match::Is(T0 + 30),
        ..PurgeFilter::default()
    };
    assert_eq!(purged_by(range).0, set(&[2, 3, 4]));
    assert_eq!(
        purged_by(PurgeFilter { created_from: Match::Is(T0 + 30), ..PurgeFilter::default() }).0,
        set(&[4, 5])
    );
    assert_eq!(
        purged_by(PurgeFilter { created_to: Match::Is(T0 + 10), ..PurgeFilter::default() }).0,
        set(&[1, 2])
    );
    let combined = PurgeFilter {
        namespace: Match::Is(ns(0xA)),
        kid: Match::Is(1),
        opened_by: Match::Is(node(1)),
        ..PurgeFilter::default()
    };
    assert_eq!(purged_by(combined).0, set(&[1, 5]));
}

#[test]
fn an_admin_purge_validates_its_filter_and_runs_one_at_a_time() {
    let mut fx = Fx::new();
    let bad_ns = PurgeFilter { namespace: Match::Is(vec![1; 15]), ..PurgeFilter::default() };
    assert!(matches!(fx.start_purge(bad_ns), Err(e) if e.is(CommonErrorCase::InvalidArgument)));
    let backwards = PurgeFilter {
        created_from: Match::Is(2),
        created_to: Match::Is(1),
        ..PurgeFilter::default()
    };
    assert!(matches!(fx.start_purge(backwards), Err(e) if e.is(CommonErrorCase::InvalidArgument)));
    assert_eq!(fx.status().purge_job, None);

    fx.start_purge(PurgeFilter::default()).unwrap();
    match fx.start_purge(PurgeFilter::default()) {
        Err(e) if e.is(CommonErrorCase::PurgeInProgress) => {
            assert_eq!(e.err_code, imcp2_session_api::error_code::PURGE_IN_PROGRESS)
        }
        other => panic!("{other:?}"),
    }
    fx.purge();
    fx.start_purge(PurgeFilter { kid: Match::Is(3), ..PurgeFilter::default() }).unwrap();
}

#[test]
fn an_admin_purge_resumes_across_steps() {
    let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
    for n in 0..250 {
        fx.put(&key(1, n));
    }
    fx.start_purge(PurgeFilter::default()).unwrap();
    let progress = |fx: &Fx| {
        let job = fx.status().purge_job.unwrap();
        (job.scanned, job.purged, job.done)
    };
    assert_eq!(fx.purge(), PurgeStep { more: true, processed: 100 });
    assert_eq!(progress(&fx), (100, 100, false));
    assert_eq!(fx.purge(), PurgeStep { more: true, processed: 100 });
    assert_eq!(progress(&fx), (200, 200, false));
    assert_eq!(fx.purge(), PurgeStep { more: false, processed: 50 });
    assert_eq!(progress(&fx), (250, 250, true));
    assert_eq!(fx.status().tombstones, 250);
}

/// The scan visits the store once, and a new key lands anywhere in it: one
/// behind the cursor would never be visited. So while a job runs, a session
/// its filter matches is refused, wherever it would land, and a job that is
/// done leaves none behind.
#[test]
fn a_running_purge_refuses_the_sessions_it_would_remove() {
    let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
    for n in 0..250 {
        fx.put(&key(1, 2 * n));
    }
    fx.start_purge(PurgeFilter { namespace: Match::Is(ns(1)), ..PurgeFilter::default() }).unwrap();
    fx.purge();
    assert_eq!(fx.status().purge_job.unwrap().scanned, 100);
    let refused =
        |r: PutSessionResult| matches!(r, Err(e) if e.is(PutSessionErrorCase::PurgeInProgress));
    let grant = fx.now + MAX_GRANT;
    // Behind the cursor and ahead of it alike.
    assert!(refused(fx.try_put(put_arg(&key(1, 1), grant, 1))));
    assert!(refused(fx.try_put(put_arg(&key(1, 999), grant, 1))));
    // Another namespace is not the job's.
    let other = fx.put(&key(2, 1));
    fx.purge_all();
    let job = fx.status().purge_job.unwrap();
    assert_eq!((job.scanned, job.purged, job.done), (250, 250, true));
    assert!(matches!(fx.lookup(&key(2, 1)), Lookup::Live(r) if r == other));
    // A finished job refuses nothing.
    fx.put(&key(1, 1));

    // By opener: compared by principal, so one that had stored nothing when
    // the job started is refused too.
    fx.start_purge(PurgeFilter { opened_by: Match::Is(node(2)), ..PurgeFilter::default() })
        .unwrap();
    let env = fx.env_as(node(2), false);
    let put = fx.state.put_session(&env, put_arg(&key(3, 1), grant, 1));
    assert!(refused(put));
    fx.put(&key(3, 2)); // node(1)'s
}

/// While an admin purge runs, the routine phases get half the budget. When
/// they spend it with removals still due and the job then finishes on fewer
/// units than it was given, the step still asks for another run at once: the
/// units left over were the job's, not a sign that nothing is due.
#[test]
fn routine_removals_left_when_an_admin_purge_finishes_ask_for_another_run() {
    let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
    for n in 0..150 {
        fx.put(&key(1, n)); // never consumed: abandoned below
    }
    for n in 0..10 {
        fx.open(&key(2, n));
    }
    fx.advance(ABANDON_AFTER);
    fx.start_purge(PurgeFilter { namespace: Match::Is(ns(2)), ..PurgeFilter::default() }).unwrap();
    // 50 abandoned (the routine share), then the job scans its 10 and is done.
    assert_eq!(fx.purge(), PurgeStep { more: true, processed: 60 });
    assert!(fx.status().purge_job.unwrap().done);
    assert_eq!(fx.purge(), PurgeStep { more: false, processed: 100 });
    assert_eq!(fx.status().counters.abandoned, 150);
}

/// Routine removals cannot take the whole budget while an admin purge runs:
/// half of it is held back for the job.
#[test]
fn a_routine_backlog_does_not_starve_an_admin_purge() {
    let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
    for n in 0..300 {
        fx.put(&key(1, n)); // never consumed: abandoned below
    }
    for n in 0..80 {
        fx.open(&key(2, n));
    }
    fx.advance(ABANDON_AFTER);
    fx.start_purge(PurgeFilter { namespace: Match::Is(ns(2)), ..PurgeFilter::default() }).unwrap();
    assert_eq!(fx.purge(), PurgeStep { more: true, processed: 100 });
    let job = fx.status().purge_job.unwrap();
    assert_eq!((job.scanned, job.purged), (50, 50));
    assert_eq!(fx.status().sessions, 380 - 50 - 50, "50 abandoned, 50 purged");
    // Without a job, routine removals get the whole budget again.
    fx.purge_all();
    assert!(fx.status().purge_job.unwrap().done);
}

#[test]
fn once_the_callers_table_is_full_a_purge_by_opener_errs_towards_purging() {
    let mut fx = Fx::new();
    // Rotate MAX_CALLERS distinct identities through the allow-list.
    let identity = |i: u64| Principal::from_slice(&(i as u32 + 1_000).to_be_bytes());
    for batch in 0..MAX_CALLERS / 32 {
        let ids: Vec<_> = (batch * 32..(batch + 1) * 32).map(identity).collect();
        fx.update_config(ConfigPatch { authorized: Some(ids.clone()), ..patch() }).unwrap();
        for (i, p) in ids.iter().enumerate() {
            fx.put_as(*p, &key(1, (batch * 32) as u32 + i as u32), fx.now + DAY, 1);
        }
    }
    let late = identity(MAX_CALLERS);
    let later = identity(MAX_CALLERS + 1);
    fx.update_config(ConfigPatch { authorized: Some(vec![late, later]), ..patch() }).unwrap();
    let k = key(2, 1);
    fx.put_as(late, &k, fx.now + DAY, 1);
    assert_eq!(fx.live(&k).opened_by, UNRECORDED_CALLER);
    let status = fx.status();
    assert_eq!(status.callers.len() as u64, MAX_CALLERS);
    assert!(status.callers.iter().all(|c| !c.authorized && c.opened == 1));

    fx.start_purge(PurgeFilter { opened_by: Match::Is(late), ..PurgeFilter::default() }).unwrap();
    // The job matches every unrecorded opener, so it refuses another one's put
    // too: stored behind the cursor, it would outlive the job.
    let env = fx.env_as(later, false);
    let put = fx.state.put_session(&env, put_arg(&key(2, 0), fx.now + DAY, 1));
    assert!(matches!(put, Err(e) if e.is(PutSessionErrorCase::PurgeInProgress)));
    fx.purge_all();
    let lookup = fx.state.get_sessions(&fx.env_as(late, false), vec![k]).unwrap();
    assert!(matches!(lookup.items[0], Lookup::Deleted(_)));
    assert_eq!(fx.status().counters.admin_purged, 1, "recorded openers are not matched");
    fx.put_as(later, &key(2, 0), fx.now + DAY, 1);
}

// --- Status ----------------------------------------------------------------------------------

#[test]
fn the_status_reports_everything() {
    let mut fx = Fx::new();
    fx.open(&key(1, 1));
    fx.open(&key(1, 2));
    fx.put_as(node(2), &key(2, 1), fx.now + DAY, 1);
    fx.start_purge(PurgeFilter { namespace: Match::Is(ns(2)), ..PurgeFilter::default() }).unwrap();
    fx.purge_all();
    fx.advance(5);
    fx.touch(vec![]).unwrap();
    fx.update_config(ConfigPatch { authorized: Some(vec![node(1)]), ..patch() }).unwrap();

    let status = fx.status();
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.git_commit, GIT_COMMIT);
    assert_eq!((status.sessions, status.tombstones), (2, 1));
    assert_eq!(
        status.per_namespace,
        vec![
            NamespaceCount { namespace: ns(1), sessions: 2, tombstones: 0 },
            NamespaceCount { namespace: ns(2), sessions: 0, tombstones: 1 },
        ]
    );
    assert_eq!(status.callers.len(), 2);
    let by_caller: StdMap<_, _> = status.callers.iter().map(|c| (c.caller, c.clone())).collect();
    assert_eq!(
        by_caller[&node(1)],
        CallerStats {
            caller: node(1),
            authorized: true,
            opened: 2,
            consumed: 2,
            last_seen_at: T0 + 5
        }
    );
    assert_eq!(
        by_caller[&node(2)],
        CallerStats {
            caller: node(2),
            authorized: false,
            opened: 1,
            consumed: 0,
            last_seen_at: T0
        }
    );
    let c = &status.counters;
    assert_eq!((c.opened, c.consumed, c.admin_purged), (3, 2, 1));
    assert_eq!(status.cycle_balance, Nat::from(7_000_000_000_000u64));
    assert_eq!(status.stable_memory_bytes, fx.memory.borrow().len() as u64);
    assert_eq!(status.now_ns, fx.now * NANOS_PER_SEC);
    assert_eq!((status.epoch, status.head, status.idle_floor_at), (0, fx.feed(0, None).head, 0));
    assert!(status.purge_job.is_some_and(|j| j.done));
    // Backends may read it too; strangers may not.
    assert!(fx.state.get_status(&fx.node_env()).is_ok());
    assert!(fx.state.get_status(&fx.env_as(node(2), false)).is_err());
}

// --- Model check -------------------------------------------------------------------------------

/// SplitMix64: a small, seedable generator for the model check.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// A backend's mirror that learns only from feed pages, applying them as a
/// replicated fetch does: `Live` adds, `Deleted` removes, a new epoch discards
/// everything and starts over from position 0.
#[derive(Default)]
struct Mirror {
    epoch: Option<u64>,
    cursor: u64,
    live: StdMap<Key, (u64, u64)>,
}

impl Mirror {
    /// Applies one page; returns whether the feed is complete.
    fn page(&mut self, fx: &Fx, limit: u32) -> bool {
        let page = fx.feed(self.cursor, Some(limit));
        if self.epoch != Some(page.epoch) {
            *self = Mirror { epoch: Some(page.epoch), ..Mirror::default() };
            return false;
        }
        for change in page.changes {
            match change {
                Change::Live(r) => {
                    assert!(r.consumed_at.is_some(), "an unconsumed record in the feed");
                    self.live.insert(r.key, (r.seq, r.grant_expires_at));
                }
                Change::Deleted(t) => {
                    self.live.remove(&t.key);
                }
            }
        }
        assert!(page.next_after >= self.cursor, "the cursor went backwards");
        self.cursor = page.next_after;
        page.complete
    }

    fn drain(&mut self, fx: &Fx, limit: u32) {
        for _ in 0..10_000 {
            if self.page(fx, limit) {
                return;
            }
        }
        panic!("the feed never completed");
    }

    /// What the mirror holds that has not expired (a backend expires its
    /// copies at `grant_exp` without waiting for the canister).
    fn current(&self, now: u64) -> StdMap<Key, (u64, u64)> {
        self.live.iter().filter(|(_, (_, exp))| *exp > now).map(|(k, v)| (k.clone(), *v)).collect()
    }
}

/// The canister's consumed, unexpired live records: what a synced mirror must
/// hold exactly.
fn canister_live(fx: &Fx) -> StdMap<Key, (u64, u64)> {
    fx.state
        .records
        .iter()
        .filter_map(|e| match e.value() {
            Rec::Live(l) if l.consumed.is_some() && l.grant_exp > fx.now => {
                Some((e.key().to_vec(), (l.seq, l.grant_exp)))
            }
            _ => None,
        })
        .collect()
}

/// How often each kind of event happened in a model run, read off the
/// canister's counters one operation at a time (a snapshot load rewinds them,
/// so that operation's change is not counted; detected restores are counted
/// separately, from the epoch).
#[derive(Default)]
struct Coverage(StdMap<&'static str, u64>);

impl Coverage {
    fn record(&mut self, before: &Counters, after: &Counters) {
        let pairs = [
            ("consumed", before.consumed, after.consumed),
            ("abandoned", before.abandoned, after.abandoned),
            ("expired", before.expired, after.expired),
            ("idle_purged", before.idle_purged, after.idle_purged),
            ("evicted", before.evicted, after.evicted),
            ("admin_purged", before.admin_purged, after.admin_purged),
            ("tombstones_collected", before.tombstones_collected, after.tombstones_collected),
        ];
        for (name, b, a) in pairs {
            *self.0.entry(name).or_default() += a.saturating_sub(b);
        }
    }

    fn add(&mut self, other: Coverage) {
        for (name, n) in other.0 {
            *self.0.entry(name).or_default() += n;
        }
    }
}

/// Random puts (most consumed right away, some later or never), consumes
/// (right and wrong proofs, repeated exchanges), touches, clock jumps, purge
/// steps, admin purges, idle changes, snapshot loads, and partial page reads
/// interleaved with all of it. At checkpoints an update runs (detecting any
/// restore), the mirror drains, and it must hold exactly the canister's live
/// set; the index invariants hold after every operation. Returns which events
/// the run produced, so the test can insist that every kind of removal, and
/// restores, were exercised.
fn run_model(seed: u64, ops: usize) -> Coverage {
    let mut rng = Rng(seed);
    let mut fx = Fx::with(ConfigPatch {
        idle_timeout_secs: Some(DAY),
        max_sessions: Some(40),
        max_sessions_per_namespace: Some(25),
        purge_batch: Some(MIN_PURGE_BATCH),
        ..patch()
    });
    let mut coverage = Coverage::default();
    let mut mirror = Mirror::default();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut snapshot: Option<Vec<u8>> = None;
    let mut next_key = 0u32;
    let mut max_epoch = 0;
    let pick =
        |rng: &mut Rng, keys: &[Vec<u8>]| keys[rng.below(keys.len() as u64) as usize].clone();
    for op in 0..ops {
        let before = fx.header().counters;
        let mut loaded = false;
        match rng.below(100) {
            0..=24 => {
                next_key += 1;
                let k = key(1 + rng.below(3) as u8, next_key);
                let grant = fx.now + HOUR + rng.below(MAX_GRANT - HOUR);
                let kid = 1 + rng.below(2) as u8;
                let opener = node(1 + rng.below(2) as u8);
                let env = fx.env_as(opener, false);
                if fx.state.put_session(&env, put_arg(&k, grant, kid)).is_ok() {
                    if rng.chance(70) {
                        let _ = fx.try_consume(consume_arg(&k, exchange(1)));
                    }
                    keys.push(k);
                }
            }
            // Mostly the latest sign-ins, whose codes may still be consumable.
            25..=34 if !keys.is_empty() => {
                let recent = &keys[keys.len().saturating_sub(6)..];
                let k = if rng.chance(80) { pick(&mut rng, recent) } else { pick(&mut rng, &keys) };
                let mut arg = consume_arg(&k, exchange(1 + rng.below(2) as u8));
                if rng.chance(15) {
                    arg.code_proof = vec![0; CODE_PROOF_LEN];
                }
                let _ = fx.try_consume(arg);
            }
            35..=46 if !keys.is_empty() => {
                let touches = (0..1 + rng.below(4))
                    .map(|_| Touch {
                        key: pick(&mut rng, &keys),
                        last_active_at: fx.now + 300 - rng.below(900),
                    })
                    .collect();
                fx.touch(touches).unwrap();
            }
            47..=61 => fx.advance(1 + rng.below(600)),
            62..=65 => fx.advance(HOUR + rng.below(2 * DAY)),
            66..=75 => {
                fx.purge();
            }
            76 => {
                let filter = match rng.below(3) {
                    0 => PurgeFilter {
                        kid: Match::Is(1 + rng.below(2) as u8),
                        ..PurgeFilter::default()
                    },
                    1 => PurgeFilter {
                        namespace: Match::Is(ns(1 + rng.below(3) as u8)),
                        ..PurgeFilter::default()
                    },
                    _ => PurgeFilter {
                        opened_by: Match::Is(node(1 + rng.below(2) as u8)),
                        created_from: Match::Is(fx.now.saturating_sub(DAY)),
                        ..PurgeFilter::default()
                    },
                };
                let _ = fx.start_purge(filter);
            }
            77..=78 => {
                let idle = [MIN_IDLE_TIMEOUT, 2 * HOUR, DAY, WEEK][rng.below(4) as usize];
                fx.update_config(ConfigPatch { idle_timeout_secs: Some(idle), ..patch() }).unwrap();
            }
            79..=96 => {
                mirror.page(&fx, 1 + rng.below(4) as u32);
            }
            97 => snapshot = Some(fx.snapshot()),
            98 => {
                if let Some(s) = &snapshot {
                    fx.restore(s);
                    loaded = true;
                }
            }
            _ => {}
        }
        fx.check_invariants();
        if op % 25 == 24 || op + 1 == ops {
            fx.purge(); // any update would do: it runs the restore check
            mirror.drain(&fx, 1 + rng.below(5) as u32);
            assert_eq!(
                mirror.current(fx.now),
                canister_live(&fx),
                "seed {seed}, op {op}: the mirror diverged from the canister"
            );
        }
        let after = fx.header();
        if !loaded {
            coverage.record(&before, &after.counters);
        }
        // A detected restore moves the epoch past every earlier one.
        if after.epoch > max_epoch {
            max_epoch = after.epoch;
            *coverage.0.entry("restores_detected").or_default() += 1;
        }
    }
    coverage
}

#[test]
fn mirrors_fed_only_by_pages_converge() {
    let mut total = Coverage::default();
    for seed in 1..=8 {
        total.add(run_model(seed, 800));
    }
    // The runs must have exercised what they claim to check.
    for (name, n) in &total.0 {
        assert!(*n > 0, "no {name} in any run: {:?}", total.0);
    }
    assert_eq!(total.0.len(), 8);
    assert!(total.0["consumed"] >= 500, "{:?}", total.0);
}

// --- Deploy records -------------------------------------------------------------------

mod deploy_records {
    use super::*;
    use DeployPutMode::{Absent, Create, Keep, Release, Update};

    // Of two backends that create under one key, the first stores and the second
    // is answered with what the first stored. The first's own put, sent again as
    // it was, is a retry; with anything changed it is a conflict too.
    #[test]
    fn a_deploy_record_is_created_once() {
        let mut fx = Fx::new();
        assert_eq!(fx.dput(node(1), dput(Create, 1, 7)), (true, None));
        let stored = fx.deploy(1).expect("stored");
        assert_eq!((stored.owner, stored.rev), (node(1), 7));
        assert_eq!((stored.created_at, stored.updated_at, stored.expires_at), (T0, T0, T0 + DAY));
        assert_eq!(stored.sealed, dsealed(7, 40));

        fx.advance(5);
        assert_eq!(fx.dput(node(2), dput(Create, 1, 9)), (false, Some(stored.clone())));
        assert_eq!(fx.dput(node(1), dput(Create, 1, 7)), (true, Some(stored.clone())), "a retry");
        assert_eq!(fx.dput(node(1), dput(Create, 1, 8)), (false, Some(stored.clone())));
        let other_bytes = DeployPut { sealed: dsealed(0xEE, 40), ..dput(Create, 1, 7) };
        assert_eq!(fx.dput(node(1), other_bytes), (false, Some(stored.clone())));
        assert_eq!(fx.deploy(1), Some(stored), "nothing changed it, the retry included");
    }

    #[test]
    fn keep_stores_only_where_nothing_is() {
        let mut fx = Fx::new();
        assert_eq!(fx.dput(node(1), dput(Keep, 1, 1)), (true, None));
        let first = fx.deploy(1).unwrap();
        assert_eq!(fx.dput(node(2), dput(Keep, 1, 2)), (true, Some(first.clone())), "no conflict");
        assert_eq!(fx.dput(node(1), dput(Keep, 1, 3)), (true, Some(first.clone())));
        assert_eq!(fx.deploy(1), Some(first));
    }

    // A put that only checks stores nothing, and is applied only where there
    // is no record under its key: the caller's own is in its way as another
    // backend's is. In a call with others it is what they depend on. None of
    // them is applied over a record it finds, and all of them are where it
    // finds none, one past its expiry counting as none.
    #[test]
    fn a_put_that_only_checks_stores_nothing_and_keeps_its_call_from_a_record() {
        let mut fx = Fx::new();
        // Neither its time nor its bytes are read.
        let absent = |n| DeployPut { ttl_secs: 0, sealed: Vec::new(), ..dput(Absent, n, 0) };
        assert_eq!(fx.dput(node(1), absent(1)), (true, None));
        assert_eq!(fx.deploy(1), None, "it stores nothing");
        let status = fx.status();
        assert_eq!((status.deploy_records, status.counters.deploy_stored), (Some(0), Some(0)));

        fx.dput(node(2), DeployPut { ttl_secs: 60, ..dput(Keep, 1, 4) });
        let found = fx.deploy(1).unwrap();
        assert_eq!(fx.dput(node(1), absent(1)), (false, Some(found.clone())));
        assert_eq!(fx.dput(node(2), absent(1)), (false, Some(found.clone())), "its own too");
        // With others in one call: none of it is applied.
        let batch = vec![dput(Create, 2, 1), dput(Create, 3, 1), absent(1)];
        let ok = fx.dputs(node(1), batch.clone()).unwrap();
        assert!(!ok.applied);
        assert_eq!(
            ok.outcomes,
            vec![
                DeployPutOutcome { conflict: false, existing: None },
                DeployPutOutcome { conflict: false, existing: None },
                DeployPutOutcome { conflict: true, existing: Some(found.clone()) },
            ]
        );
        assert_eq!((fx.deploy(2), fx.deploy(3)), (None, None));
        assert_eq!(fx.deploy(1), Some(found), "and what it found is as it was");
        // Past its expiry that record is none, purged or not.
        fx.advance(60);
        assert!(fx.dputs(node(1), batch).unwrap().applied);
        assert!(fx.deploy(2).is_some() && fx.deploy(3).is_some());
        assert_eq!(fx.deploy(1), None);
    }

    // A record is its owner's to replace, and never backward: a revision that is
    // not lower replaces it and moves its expiry, the same one included (a lease
    // is renewed under the revision it was taken with); a lower one and another
    // backend's are conflicts.
    #[test]
    fn only_its_owner_updates_a_deploy_record_and_never_backward() {
        let mut fx = Fx::new();
        assert_eq!(fx.dput(node(1), dput(Update, 1, 5)), (true, None), "none there: stored");
        let first = fx.deploy(1).unwrap();

        fx.advance(100);
        assert_eq!(fx.dput(node(1), dput(Update, 1, 6)), (true, Some(first.clone())));
        let second = fx.deploy(1).unwrap();
        assert_eq!((second.rev, second.sealed.clone()), (6, dsealed(6, 40)));
        assert_eq!((second.created_at, second.updated_at), (T0, T0 + 100), "created when first");
        assert_eq!(second.expires_at, T0 + 100 + DAY);

        // The same revision again: stored again, with whatever it brings,
        // and good for its time from now.
        fx.advance(100);
        let other_bytes = DeployPut { sealed: dsealed(0xEE, 40), ..dput(Update, 1, 6) };
        assert_eq!(fx.dput(node(1), other_bytes), (true, Some(second.clone())));
        let third = fx.deploy(1).unwrap();
        assert_eq!((third.rev, third.sealed.clone()), (6, dsealed(0xEE, 40)));
        assert_eq!((third.created_at, third.updated_at), (T0, T0 + 200));
        assert_eq!(third.expires_at, T0 + 200 + DAY);

        assert_eq!(fx.dput(node(1), dput(Update, 1, 5)), (false, Some(third.clone())), "lower");
        assert_eq!(fx.dput(node(2), dput(Update, 1, 99)), (false, Some(third.clone())));
        assert_eq!(fx.deploy(1), Some(third));
    }

    // A release removes the very state it names and nothing else: its caller's
    // own record, at that revision. Anything else under the key is left, and
    // that is no conflict, so a release never holds back the puts it comes with.
    #[test]
    fn release_removes_the_owners_record_at_the_revision_it_names_and_no_other() {
        let mut fx = Fx::new();
        assert_eq!(fx.dput(node(1), dput(Release, 1, 4)), (true, None), "none there: no conflict");
        fx.dput(node(1), dput(Create, 1, 4));
        let stored = fx.deploy(1).unwrap();
        // Another backend's record is not its to remove.
        assert_eq!(fx.dput(node(2), dput(Release, 1, 4)), (true, Some(stored.clone())));
        assert_eq!(fx.deploy(1), Some(stored.clone()));
        // Nor its own under another revision: stored anew since, for a claim
        // that came after the one this release is of.
        fx.dput(node(1), dput(Update, 1, 9));
        let anew = fx.deploy(1).unwrap();
        for late in [4, 8, 10] {
            assert_eq!(fx.dput(node(1), dput(Release, 1, late)), (true, Some(anew.clone())));
        }
        assert_eq!(fx.deploy(1), Some(anew.clone()), "a late release removed nothing");
        // A release in a batch holds nothing back, whether or not it removes.
        let batch = vec![dput(Create, 2, 1), dput(Release, 1, 4)];
        assert!(fx.dputs(node(1), batch).unwrap().applied);
        assert!(fx.deploy(2).is_some() && fx.deploy(1).is_some());

        // Of a release nothing is read but its key and its revision.
        let bare = DeployPut { key: dkey(1), mode: Release, rev: 9, ttl_secs: 0, sealed: vec![] };
        assert_eq!(fx.dput(node(1), bare), (true, Some(anew)));
        assert_eq!(fx.deploy(1), None);
        assert_eq!(fx.dput(node(2), dput(Create, 1, 1)), (true, None), "the key is free again");
    }

    // A deploy's record, the pointer to it and its session's lease go in one
    // call: a conflict on any leaves all of them unstored.
    #[test]
    fn a_batch_of_deploy_puts_is_applied_whole_or_not_at_all() {
        let mut fx = Fx::new();
        fx.dput(node(2), dput(Create, 3, 1));
        let lease = fx.deploy(3).unwrap();
        let batch = vec![dput(Create, 1, 1), dput(Keep, 2, 1), dput(Create, 3, 1)];
        let ok = fx.dputs(node(1), batch.clone()).unwrap();
        assert!(!ok.applied);
        assert_eq!(
            ok.outcomes,
            vec![
                DeployPutOutcome { conflict: false, existing: None },
                DeployPutOutcome { conflict: false, existing: None },
                DeployPutOutcome { conflict: true, existing: Some(lease) },
            ]
        );
        assert_eq!((fx.deploy(1), fx.deploy(2)), (None, None), "none of the batch was stored");
        assert_eq!(fx.status().deploy_records, Some(1));

        // Once the lease is released, the same batch goes through whole.
        fx.dput(node(2), dput(Release, 3, 1));
        assert!(fx.dputs(node(1), batch).unwrap().applied);
        assert!(fx.deploy(1).is_some() && fx.deploy(2).is_some() && fx.deploy(3).is_some());
    }

    // What makes a lease: a record past its expiry is absent to every read and
    // every put from that second on, whether or not the purge has removed it, so
    // another backend's create stores over it. And the purge then leaves the new
    // record alone, the old one's index entry being gone with it.
    #[test]
    fn a_deploy_record_past_its_expiry_is_absent_before_it_is_purged() {
        let mut fx = Fx::new();
        let lease = |mode, rev| DeployPut { ttl_secs: 120, ..dput(mode, 1, rev) };
        fx.dput(node(1), lease(Create, 1));
        fx.advance(119);
        assert!(fx.deploy(1).is_some(), "within its time");
        assert!(!fx.dput(node(2), lease(Create, 2)).0, "held");
        // Renewed by its owner: another 120 s from now.
        assert!(fx.dput(node(1), lease(Update, 2)).0);
        fx.advance(119);
        assert!(!fx.dput(node(2), lease(Create, 3)).0, "still held, by the renewal");

        fx.advance(1);
        assert_eq!(fx.deploy(1), None, "lapsed");
        assert_eq!(fx.status().deploy_records, Some(1), "though not purged yet");
        assert_eq!(
            fx.dput(node(2), lease(Create, 3)),
            (true, None),
            "taken over, nothing in the way"
        );
        let taken = fx.deploy(1).unwrap();
        assert_eq!((taken.owner, taken.created_at), (node(2), fx.now));
        assert!(!fx.dput(node(1), lease(Update, 9)).0, "its first owner has lost it");

        fx.purge_all();
        assert_eq!(fx.deploy(1), Some(taken), "the purge left the new record");
        let status = fx.status();
        assert_eq!((status.deploy_records, status.counters.deploy_removed), (Some(1), Some(1)));
    }

    #[test]
    fn the_purge_removes_deploy_records_past_their_expiry_within_its_budget() {
        let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
        // Ten more due at once than one step removes, and ten not due.
        let (short, long) = (MIN_PURGE_BATCH as u8 + 10, 10);
        for n in 0..short + long {
            let ttl_secs = if n < short { 60 } else { DAY };
            fx.dput(node(1), DeployPut { ttl_secs, ..dput(Create, n, 1) });
        }
        fx.advance(59);
        assert!(!fx.purge().more, "none due yet");
        fx.advance(61);
        assert_eq!(fx.status().purge_backlog_secs, 60);
        let step = fx.purge();
        assert_eq!((step.processed, step.more), (MIN_PURGE_BATCH, true), "more are due");
        let step = fx.purge();
        assert_eq!((step.processed, step.more), (10, false));
        let status = fx.status();
        assert_eq!(status.deploy_records, Some(u64::from(long)));
        assert_eq!(status.deploy_bytes, Some(u64::from(long) * 40));
        assert_eq!(status.counters.deploy_removed, Some(u64::from(short)));
        assert_eq!(status.counters.deploy_stored, Some(u64::from(short + long)));
        assert!(fx.deploy(short).is_some() && fx.deploy(0).is_none());
    }

    #[test]
    fn deploy_puts_and_lookups_are_validated() {
        let mut fx = Fx::new();
        let refused = |fx: &mut Fx, puts: Vec<DeployPut>, what: &str| {
            let err = fx.dputs(node(1), puts).expect_err(what);
            assert!(err.is(PutDeployRecordsErrorCase::InvalidArgument), "{what}: {err:?}");
            assert!(err.err_str.contains(what), "{what}: {}", err.err_str);
        };
        refused(&mut fx, vec![], "puts: 1 to");
        refused(
            &mut fx,
            (0..=MAX_DEPLOY_PUTS as u8).map(|n| dput(Keep, n, 1)).collect(),
            "puts: 1 to",
        );
        refused(&mut fx, vec![DeployPut { key: vec![1; 31], ..dput(Create, 1, 1) }], "puts[0].key");
        refused(&mut fx, vec![dput(Create, 1, 1), dput(Release, 1, 1)], "the same key twice");
        for len in [0, MIN_SEALED_LEN - 1, MAX_DEPLOY_SEALED_LEN + 1] {
            let put = DeployPut { sealed: vec![1; len], ..dput(Create, 1, 1) };
            refused(&mut fx, vec![dput(Keep, 2, 1), put], "puts[1].sealed");
        }
        for ttl_secs in [0, MAX_DEPLOY_TTL + 1] {
            refused(
                &mut fx,
                vec![DeployPut { ttl_secs, ..dput(Create, 1, 1) }],
                "puts[0].ttl_secs",
            );
        }
        assert_eq!(fx.status().deploy_records, Some(0), "nothing of a refused call is stored");

        // The bounds themselves are accepted.
        let largest = DeployPut {
            ttl_secs: MAX_DEPLOY_TTL,
            sealed: dsealed(1, MAX_DEPLOY_SEALED_LEN),
            ..dput(Create, 1, 1)
        };
        let smallest =
            DeployPut { ttl_secs: 1, sealed: dsealed(1, MIN_SEALED_LEN), ..dput(Create, 2, 1) };
        assert!(fx.dputs(node(1), vec![largest, smallest]).unwrap().applied);
        assert_eq!(fx.deploy(1).unwrap().sealed.len(), MAX_DEPLOY_SEALED_LEN);

        let env = fx.node_env();
        let keys = vec![dkey(1); MAX_DEPLOY_GET_KEYS + 1];
        assert!(fx.state.get_deploy_records(&env, keys).is_err());
        assert!(fx.state.get_deploy_records(&env, vec![vec![1; 33]]).is_err());
        let found = fx.state.get_deploy_records(&env, vec![dkey(1), dkey(9), dkey(2)]).unwrap();
        assert_eq!(
            found.items.iter().map(Option::is_some).collect::<Vec<_>>(),
            [true, false, true]
        );
    }

    // At a cap a call that would add is refused, and nothing is given up before
    // its time to make room. What has lapsed is removed first; a call that
    // releases, or replaces with no more than was there, goes through.
    #[test]
    fn at_a_cap_a_deploy_put_that_adds_is_refused_and_nothing_is_evicted() {
        let mut fx = Fx::with(ConfigPatch { max_deploy_records: Some(2), ..patch() });
        fx.dput(node(1), DeployPut { ttl_secs: 60, ..dput(Create, 1, 1) });
        fx.dput(node(1), dput(Create, 2, 1));
        let full = fx.dputs(node(1), vec![dput(Create, 3, 1)]).expect_err("at the cap");
        assert!(full.is(PutDeployRecordsErrorCase::CapacityExceeded), "{full:?}");
        assert!(fx.deploy(1).is_some() && fx.deploy(2).is_some() && fx.deploy(3).is_none());
        assert_eq!(fx.status().counters.deploy_refused, Some(1));
        // Its own records it still replaces, and releases.
        assert!(fx.dput(node(1), dput(Update, 2, 2)).0);
        // And a put that only checks adds nothing to be held to the cap.
        assert!(fx.dput(node(1), dput(Absent, 9, 0)).0);
        // The first has lapsed: the put that needs the room removes it.
        fx.advance(60);
        assert!(fx.dput(node(1), dput(Create, 3, 1)).0);
        assert_eq!(fx.status().deploy_records, Some(2));

        // The cap on bytes: one record's worth and a little.
        let cap = MAX_DEPLOY_SEALED_LEN as u64 + 60;
        let mut fx = Fx::with(ConfigPatch { max_deploy_bytes: Some(cap), ..patch() });
        let big = |mode, n, rev| DeployPut {
            sealed: dsealed(rev as u8, MAX_DEPLOY_SEALED_LEN),
            ..dput(mode, n, rev)
        };
        assert!(fx.dputs(node(1), vec![big(Create, 1, 1)]).unwrap().applied);
        assert!(fx.dput(node(1), dput(Create, 2, 1)).0, "40 bytes more fit");
        let full = fx.dputs(node(1), vec![dput(Create, 3, 1)]).expect_err("over the bytes");
        assert!(full.is(PutDeployRecordsErrorCase::CapacityExceeded), "{full:?}");
        assert!(fx.dputs(node(1), vec![big(Update, 1, 2)]).unwrap().applied, "no larger: replaced");
        let grown = DeployPut { sealed: dsealed(2, 200), ..dput(Update, 2, 2) };
        assert!(fx.dputs(node(1), vec![grown]).is_err(), "larger: refused");
        assert_eq!(fx.deploy(2).unwrap().rev, 1);
    }

    // A call is held to a cap in what it adds to on balance, all of its puts
    // taken together. On a store a lowered cap left over it, a call that
    // stores a record and releases as many, or more, leaves it no fuller and
    // is taken; one that leaves it fuller is refused, whatever it releases.
    #[test]
    fn a_call_that_leaves_an_over_full_store_no_fuller_is_taken() {
        let mut fx = Fx::new();
        for n in 1..=10 {
            assert!(fx.dput(node(1), dput(Create, n, 1)).0);
        }
        fx.update_config(ConfigPatch { max_deploy_records: Some(8), ..patch() }).unwrap();
        // Two released and one stored: nine are left, over the cap still,
        // and fewer than there were.
        let fewer = vec![dput(Release, 1, 1), dput(Release, 2, 1), dput(Create, 11, 1)];
        assert!(fx.dputs(node(1), fewer).expect("no fuller").applied);
        assert_eq!(fx.status().deploy_records, Some(9));
        // One released and one stored: as many as there were.
        let as_many = vec![dput(Release, 3, 1), dput(Create, 12, 1)];
        assert!(fx.dputs(node(1), as_many).expect("no fuller").applied);
        // One released and two stored: fuller, and refused whole.
        let more = vec![dput(Release, 4, 1), dput(Create, 13, 1), dput(Create, 14, 1)];
        let full = fx.dputs(node(1), more).expect_err("fuller");
        assert!(full.is(PutDeployRecordsErrorCase::CapacityExceeded), "{full:?}");
        assert!(fx.deploy(4).is_some() && fx.deploy(13).is_none(), "none of it was applied");
        assert_eq!(fx.status().deploy_records, Some(9));

        // The same of bytes: a record grown as another is released by as
        // much is no more bytes, on a store over its cap of them.
        let big =
            |mode, n, rev| DeployPut { sealed: dsealed(rev as u8, 1_000), ..dput(mode, n, rev) };
        let mut fx = Fx::new();
        assert!(fx.dputs(node(1), vec![big(Create, 1, 1), big(Create, 2, 1)]).unwrap().applied);
        fx.update_config(ConfigPatch {
            max_deploy_bytes: Some(MAX_DEPLOY_SEALED_LEN as u64),
            ..patch()
        })
        .unwrap();
        let bytes = fx.status().deploy_bytes;
        let swapped = vec![dput(Release, 1, 1), big(Create, 3, 1)];
        assert!(fx.dputs(node(1), swapped).expect("no more bytes").applied);
        assert_eq!(fx.status().deploy_bytes, bytes);
    }

    // The records are in stable memory like the rest: an upgrade keeps them with
    // their counts, and a snapshot load brings them back as they were, under a
    // new epoch, which is how a backend knows to store its own again.
    #[test]
    fn deploy_records_outlive_an_upgrade_and_rewind_with_a_snapshot() {
        let mut fx = Fx::new();
        fx.dput(node(1), dput(Create, 1, 1));
        let first = fx.deploy(1).unwrap();
        let snapshot = fx.snapshot();
        let epoch = fx.header().epoch;

        fx.state = State::load(fx.memory.clone());
        fx.version += 1;
        let env = fx.admin_env();
        fx.state.post_upgrade(InstallArg::Upgrade(None), &env).unwrap();
        assert_eq!(fx.deploy(1), Some(first.clone()));
        assert_eq!(fx.status().deploy_records, Some(1));

        fx.advance(10);
        fx.dput(node(1), dput(Update, 1, 2));
        fx.dput(node(2), dput(Create, 2, 1));
        fx.restore(&snapshot);
        // The first update after the load detects it: here, a put.
        assert_eq!(fx.dput(node(2), dput(Keep, 3, 1)), (true, None));
        assert_eq!(fx.deploy(1), Some(first), "as the snapshot had it");
        assert_eq!(fx.deploy(2), None, "stored after the snapshot: gone");
        let env = fx.node_env();
        let read = fx.state.get_deploy_records(&env, vec![dkey(1)]).unwrap();
        assert!(read.epoch > epoch, "a new epoch");
        // Its owner stores its own again over what came back.
        assert!(fx.dput(node(1), dput(Update, 1, 2)).0);
        assert!(fx.dput(node(2), dput(Create, 2, 1)).0);
    }

    /// Random puts of every mode by two backends over a few keys, with short and
    /// long lives, clock jumps, purge steps and snapshot loads, against a model
    /// that knows only the rules of [`DeployPutMode`]. After every operation the
    /// canister holds what the model holds, and the index invariants hold.
    fn run_deploy_model(seed: u64, ops: usize) -> StdMap<&'static str, u64> {
        #[derive(Clone, PartialEq, Debug)]
        struct Held {
            owner: Principal,
            rev: u64,
            expires: u64,
            sealed: Vec<u8>,
        }
        let mut rng = Rng(seed);
        let mut fx = Fx::with(ConfigPatch { purge_batch: Some(MIN_PURGE_BATCH), ..patch() });
        let mut model: StdMap<u8, Held> = StdMap::new();
        let mut snapshot: Option<(Vec<u8>, StdMap<u8, Held>)> = None;
        let mut seen: StdMap<&'static str, u64> = StdMap::new();
        for op in 0..ops {
            match rng.below(100) {
                0..=59 => {
                    let caller = node(1 + rng.below(2) as u8);
                    let puts: Vec<DeployPut> = (0..1 + rng.below(3))
                        .map(|i| {
                            let mode =
                                [Create, Keep, Update, Release, Absent][rng.below(5) as usize];
                            let ttl_secs = if rng.chance(50) { 30 + rng.below(90) } else { DAY };
                            let rev = rng.below(6);
                            // Distinct keys within a call.
                            let n = (rng.below(4) * 3 + i) as u8;
                            DeployPut { ttl_secs, ..dput(mode, n, rev) }
                        })
                        .collect();
                    // What the rules say of each put, against the model.
                    let now = fx.now;
                    let live = |model: &StdMap<u8, Held>, n: u8| {
                        model.get(&n).filter(|held| held.expires > now).cloned()
                    };
                    let verdicts: Vec<bool> = puts
                        .iter()
                        .map(|put| {
                            let held = live(&model, put.key[0]);
                            let own = held.as_ref().is_some_and(|h| h.owner == caller);
                            let same = held
                                .as_ref()
                                .is_some_and(|h| own && h.rev == put.rev && h.sealed == put.sealed);
                            match (put.mode, &held) {
                                (_, None) | (Keep, Some(_)) | (Release, Some(_)) => true,
                                (Create, Some(_)) => same,
                                (Update, Some(h)) => own && put.rev >= h.rev,
                                (Absent, Some(_)) => false,
                            }
                        })
                        .collect();
                    let ok = fx.dputs(caller, puts.clone()).expect("valid puts");
                    let all = verdicts.iter().all(|v| *v);
                    assert_eq!(ok.applied, all, "seed {seed}, op {op}: {puts:?}");
                    for ((put, outcome), verdict) in puts.iter().zip(&ok.outcomes).zip(&verdicts) {
                        assert_eq!(outcome.conflict, !verdict, "seed {seed}, op {op}: {put:?}");
                        let n = put.key[0];
                        let held = live(&model, n);
                        assert_eq!(
                            outcome.existing.as_ref().map(|r| (r.owner, r.rev, r.expires_at)),
                            held.as_ref().map(|h| (h.owner, h.rev, h.expires)),
                            "seed {seed}, op {op}: what was under {n}"
                        );
                        if !all {
                            *seen.entry("conflicts").or_default() += u64::from(!verdict);
                            if put.mode == Absent && !verdict {
                                *seen.entry("kept_out_by_a_check").or_default() += 1;
                            }
                            continue;
                        }
                        let own = held.as_ref().is_some_and(|h| h.owner == caller);
                        let stores = match (put.mode, &held) {
                            (Release | Absent, _) => false,
                            (_, None) => true,
                            (Update, Some(h)) => own && put.rev >= h.rev,
                            _ => false,
                        };
                        // A release removes its caller's own record at the
                        // revision it names, and leaves any other.
                        let releases = put.mode == Release
                            && held.as_ref().is_some_and(|h| own && h.rev == put.rev);
                        if stores {
                            let (rev, expires) = (put.rev, now + put.ttl_secs);
                            *seen
                                .entry(if held.is_some() { "replaced" } else { "stored" })
                                .or_default() += 1;
                            if model.get(&n).is_some_and(|h| h.expires <= now) {
                                *seen.entry("taken_over").or_default() += 1;
                            }
                            model.insert(
                                n,
                                Held { owner: caller, rev, expires, sealed: put.sealed.clone() },
                            );
                        } else if releases {
                            model.remove(&n);
                            *seen.entry("released").or_default() += 1;
                        } else if put.mode == Release && held.is_some() {
                            *seen.entry("left_by_a_release").or_default() += 1;
                        }
                    }
                }
                60..=79 => fx.advance(1 + rng.below(60)),
                80..=83 => fx.advance(DAY),
                84..=93 => {
                    let before = fx.status().counters.deploy_removed.unwrap_or(0);
                    fx.purge();
                    let removed = fx.status().counters.deploy_removed.unwrap_or(0) - before;
                    *seen.entry("purged").or_default() += removed;
                    let now = fx.now;
                    model.retain(|_, held| held.expires > now);
                }
                94..=95 => snapshot = Some((fx.snapshot(), model.clone())),
                96..=97 => {
                    if let Some((memory, held)) = &snapshot {
                        fx.restore(memory);
                        model = held.clone();
                        *seen.entry("restored").or_default() += 1;
                    }
                }
                _ => {}
            }
            fx.check_invariants();
            let now = fx.now;
            for n in 0..12u8 {
                let held = model.get(&n).filter(|held| held.expires > now);
                let stored = fx.deploy(n);
                assert_eq!(
                    stored.as_ref().map(|r| (r.owner, r.rev, r.expires_at, r.sealed.clone())),
                    held.map(|h| (h.owner, h.rev, h.expires, h.sealed.clone())),
                    "seed {seed}, op {op}: key {n}"
                );
            }
        }
        seen
    }

    #[test]
    fn deploy_records_follow_the_put_rules_through_a_seeded_run() {
        let mut total: StdMap<&'static str, u64> = StdMap::new();
        for seed in 1..=6 {
            for (name, n) in run_deploy_model(seed, 600) {
                *total.entry(name).or_default() += n;
            }
        }
        // The runs must have exercised what they claim to check.
        for name in [
            "stored",
            "replaced",
            "released",
            "left_by_a_release",
            "conflicts",
            "kept_out_by_a_check",
            "taken_over",
            "purged",
            "restored",
        ] {
            assert!(total.get(name).is_some_and(|n| *n > 0), "no {name} in any run: {total:?}");
        }
    }
}
