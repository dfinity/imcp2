//! The shared-sessions suite against the **real** session canister in
//! PocketIC (design record §11, "PocketIC"): the reproducibly built wasm with its entry
//! points, `inspect_message`, purge timer, upgrade and snapshot paths, and
//! imcp2 nodes talking to it through real `ic-agent` agents, each signing with
//! its own identity, over PocketIC's HTTP gateway.
//!
//! The in-process suites (`src/shared/multi_instance_tests.rs` and the
//! engine's own tests) run the canister's state machine natively on a mock
//! clock. What only the wasm on a replica can show is checked here:
//!
//! - the module's entry points and `inspect_message` enforce the access rules;
//! - an upgrade keeps the state, re-arms the purge timer and is not taken for
//!   a restore; `admin_update_config(record {})` re-arms the timer too;
//! - two nodes converge through the canister (agents, Candid, certified and
//!   signature-checked answers), and the key checks an operator publishes make
//!   their sealing kid Verified;
//! - a sign-in through **real Internet Identity** hops from one server to
//!   another: II's registration chain passes the shared redeem's root check
//!   (its root is a canister signature of the II canister), II registers the
//!   session key, the canister stores the session, and the other server
//!   exchanges the code and serves the token;
//! - an **ordinary** Internet Identity login to another dapp, extended by one
//!   hop to the link's X, passes that same root check (its root is a canister
//!   signature of the II canister too): only II's `mcp_register_v2` refuses
//!   it, no `put_session` reaches the canister, and the redeem's claim is
//!   released;
//! - the idle purge fires from the canister's own timer, and a node applies
//!   the tombstone;
//! - a backlog of 10 000 sessions drains over several timer runs, each well
//!   within the instruction limit (read from the canister's own log lines);
//! - a stopped canister makes a node answer "unavailable", never panic or
//!   refuse, and a started one serves again;
//! - a snapshot load is noticed through the canister history: the epoch moves,
//!   and a node resyncs to the loaded state.
//!
//! ## Running it
//!
//! ```text
//! POCKET_IC_BIN=/abs/pocket-ic \                               # pocket-ic server 15
//! SESSION_CANISTER_WASM=/abs/imcp2-session-canister.wasm.gz \  # scripts/build-session-canister.sh
//! II_WASM=/abs/internet_identity_backend.wasm.gz \             # the II release asset
//!   cargo test --features e2e --lib e2e_shared_sessions -- --nocapture
//! ```
//!
//! Behind the `e2e` feature, like `e2e_handshake`, and each test skips itself
//! (saying so on stderr) unless POCKET_IC_BIN and SESSION_CANISTER_WASM are
//! set; the two Internet Identity tests also need II_WASM. Every test runs its
//! own PocketIC instance, so the tests are independent of each other.
//!
//! ## Two clocks
//!
//! A node's agent stamps each request with an ingress expiry two to three
//! minutes past the wall clock, and a replica accepts only expiries from its
//! own time to about five minutes later: a node can talk only to an instance
//! whose clock is within about two minutes of the wall clock. Nodes therefore
//! talk only to an instance in live mode, whose time follows the wall clock.
//! The idle-purge test needs more than an hour of canister time to pass, so it
//! runs its instance that much in the past at first, moves its clock on with
//! ticks to just short of the wall clock, and only then lets a node connect.
//!
//! ## What is not a secret here
//!
//! The keyring and every node identity are generated (or fixed) for the test
//! and never printed; neither are cookies, codes or tokens. The progress lines
//! name principals, session ids, counts and public keys only.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::Engine as _;
use candid::{CandidType, Decode, Encode, Principal};
use ic_agent::identity::BasicIdentity;
use ic_agent::Identity as _;
use imcp2_core::identities::IiInstance;
use imcp2_session_api::{
    idle_deadline, CommonError, CommonErrorCase, Config, ConfigPatch, ConfigResult, ConsumeCodeArg,
    ConsumeCodeResult, GetKeyChecksArg, GetSessionsArg, GetSessionsResult, GetStatusArg,
    InstallArg, Key, KeyChecks, KeyChecksResult, ListChangesArg, ListChangesResult, Lookup,
    PutSessionArg, PutSessionResult, SessionRecord, SetKeyCheckArg, Status, StatusResult,
    ABANDON_AFTER, MIN_IDLE_TIMEOUT, REASON_IDLE,
};
use pocket_ic::nonblocking::{query_candid_as, update_candid_as, PocketIc};
use pocket_ic::{ErrorCode, PocketIcBuilder, RejectResponse};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tower::ServiceExt;
use zeroize::Zeroizing;

use crate::shared::backend::method;
use crate::shared::codec::{RecordPayload, TokenPayload};
use crate::shared::keys::{self, at_bind, code_lock, code_proof, put_op, record_key, s_seed};
use crate::shared::resolve::Resolution;
use crate::shared::seal::{self, Nonce, Purpose};
use crate::shared::test_support::{self, test_identities, test_ns, Granted, TestNode};
use crate::{Agent, McpConfig, McpServer, SealingKeys, SharedSessions};
use crate::{SharedSessionsConfig, SharedStatus};

// ---- Fixed inputs ------------------------------------------------------------------

/// The seeds of the two node identities (Ed25519). Fixed so a failure names
/// the same principals on every run; they authorize nothing outside the
/// test's own PocketIC instance.
const SEED_A: u8 = 0xA1;
const SEED_B: u8 = 0xB2;

/// The canister's controller in every test (PocketIC does not check
/// signatures, so any principal can act as one).
fn controller() -> Principal {
    Principal::self_authenticating(b"imcp2 e2e controller")
}

/// A principal that is neither a node nor a controller.
fn stranger() -> Principal {
    Principal::self_authenticating(b"imcp2 e2e stranger")
}

/// The principal of the node identity with `seed`.
fn node_principal(seed: u8) -> Principal {
    BasicIdentity::from_raw_key(&[seed; 32]).sender().expect("an Ed25519 identity has a principal")
}

const DAY: Duration = Duration::from_secs(86_400);

/// How often the test nodes run their steps: much faster than the defaults
/// (1 s polls, a replicated fetch every 30 to 300 s), so a test sees in
/// seconds what production sees within a few minutes.
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const REPLICATED_DEBOUNCE: Duration = Duration::from_millis(500);
const REPLICATED_INTERVAL: Duration = Duration::from_secs(2);
const STATUS_INTERVAL: Duration = Duration::from_secs(5);

/// How long a test waits for a node or the canister to reach a state before
/// it fails: generous, since a debug build polls a replica.
const WAIT: Duration = Duration::from_secs(60);

// ---- Artifacts ---------------------------------------------------------------------

/// What the suite runs against: the files cargo does not fetch.
struct Artifacts {
    /// The session canister's module, gzipped as released (PocketIC gunzips).
    session_wasm: Vec<u8>,
    /// Internet Identity's release module, for the Internet Identity tests
    /// only.
    ii_wasm: Option<Vec<u8>>,
}

impl Artifacts {
    /// The artifacts `test` needs, or `None` (and a line on stderr) when they
    /// are not provided, so a default `cargo test --features e2e` skips.
    fn load(test: &str, with_ii: bool) -> Option<Self> {
        let pocket_ic = std::env::var_os("POCKET_IC_BIN");
        let session_wasm = std::env::var_os("SESSION_CANISTER_WASM");
        let ii_wasm = std::env::var_os("II_WASM");
        if pocket_ic.is_none() || session_wasm.is_none() || (with_ii && ii_wasm.is_none()) {
            eprintln!(
                "skipping {test}: set POCKET_IC_BIN (pocket-ic server 15) and \
                 SESSION_CANISTER_WASM (scripts/build-session-canister.sh's \
                 imcp2-session-canister.wasm.gz){} to run it",
                if with_ii { ", and II_WASM (internet_identity_backend.wasm.gz)" } else { "" }
            );
            return None;
        }
        let read = |var: &str, path: std::ffi::OsString| {
            std::fs::read(&path).unwrap_or_else(|e| panic!("read {var} ({path:?}): {e}"))
        };
        Some(Self {
            session_wasm: read("SESSION_CANISTER_WASM", session_wasm?),
            ii_wasm: if with_ii { Some(read("II_WASM", ii_wasm?)) } else { None },
        })
    }
}

// ---- PocketIC instances ------------------------------------------------------------

/// An instance for tests that only call the canister through PocketIC (no
/// agent): one application subnet, its clock moved only by the test.
async fn canister_only_instance() -> PocketIc {
    PocketIcBuilder::new().with_application_subnet().build_async().await
}

/// An instance nodes can reach once it is made live: an NNS subnet (the root
/// key the agents fetch) and an application subnet, its clock at `time`.
async fn node_instance(time: SystemTime) -> PocketIc {
    PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .with_initial_time(time.into())
        .build_async()
        .await
}

/// The canister's current time, in seconds.
async fn ic_now_s(pic: &PocketIc) -> u64 {
    pic.get_time().await.as_nanos_since_unix_epoch() / 1_000_000_000
}

/// The canister's current time, in nanoseconds.
async fn ic_now_ns(pic: &PocketIc) -> u64 {
    pic.get_time().await.as_nanos_since_unix_epoch()
}

// ---- The session canister ----------------------------------------------------------

/// One installed session canister and its controller.
#[derive(Clone, Copy)]
struct SessionCanister {
    id: Principal,
    controller: Principal,
}

impl SessionCanister {
    /// Create the canister (controlled by [`controller`]) and install `wasm`
    /// with `Init(init)`.
    async fn install(pic: &PocketIc, wasm: &[u8], init: ConfigPatch) -> Self {
        let controller = controller();
        let id = pic.create_canister_with_settings(Some(controller), None).await;
        let arg = Encode!(&InstallArg::Init(init)).expect("encode the install argument");
        pic.install_canister(id, wasm.to_vec(), arg, Some(controller)).await;
        Self { id, controller }
    }

    /// `get_status` as the controller.
    async fn status(&self, pic: &PocketIc) -> Status {
        self.status_as(pic, self.controller).await.expect("get_status as the controller")
    }

    /// `get_status` (an update) as `caller`, whom `inspect_message` admits.
    async fn status_as(&self, pic: &PocketIc, caller: Principal) -> StatusResult {
        let (result,): (StatusResult,) =
            update_candid_as(pic, self.id, caller, method::GET_STATUS, (GetStatusArg {},))
                .await
                .expect("get_status call");
        result
    }

    /// `get_key_checks` (an update) as `caller`, whom `inspect_message` admits.
    async fn key_checks_as(&self, pic: &PocketIc, caller: Principal) -> KeyChecksResult {
        let (result,): (KeyChecksResult,) =
            update_candid_as(pic, self.id, caller, method::GET_KEY_CHECKS, (GetKeyChecksArg {},))
                .await
                .expect("get_key_checks call");
        result
    }

    /// `admin_update_config(patch)` as the controller; panics if refused.
    async fn configure(&self, pic: &PocketIc, patch: ConfigPatch) -> Config {
        let (result,): (ConfigResult,) =
            update_candid_as(pic, self.id, self.controller, method::ADMIN_UPDATE_CONFIG, (patch,))
                .await
                .expect("admin_update_config call");
        result.expect("admin_update_config accepted")
    }

    /// Publish the key check of `kid` of `keys`, as an operator does with
    /// `imcp2 shared-key-check` and `admin_set_key_check`.
    async fn publish_key_check(&self, pic: &PocketIc, keys: &SealingKeys, kid: u8) -> KeyChecks {
        let check = keys.key_check(kid).expect("a keyring kid").to_vec();
        let arg = SetKeyCheckArg { kid, check, replace: None };
        let (result,): (KeyChecksResult,) =
            update_candid_as(pic, self.id, self.controller, method::ADMIN_SET_KEY_CHECK, (arg,))
                .await
                .expect("admin_set_key_check call");
        result.expect("admin_set_key_check accepted")
    }

    /// `put_session` as `caller`.
    async fn put(&self, pic: &PocketIc, caller: Principal, arg: PutSessionArg) -> SessionRecord {
        let (result,): (PutSessionResult,) =
            update_candid_as(pic, self.id, caller, method::PUT_SESSION, (arg,))
                .await
                .expect("put_session call");
        result.expect("put_session accepted")
    }

    /// `consume_code` as `caller`.
    async fn consume(
        &self,
        pic: &PocketIc,
        caller: Principal,
        arg: ConsumeCodeArg,
    ) -> SessionRecord {
        let (result,): (ConsumeCodeResult,) =
            update_candid_as(pic, self.id, caller, method::CONSUME_CODE, (arg,))
                .await
                .expect("consume_code call");
        result.expect("consume_code accepted")
    }

    /// `get_sessions(keys)` (the update, agreed by consensus) as the
    /// authorized `caller`.
    async fn lookup(&self, pic: &PocketIc, caller: Principal, keys: &[&[u8]]) -> Vec<Lookup> {
        let keys: Vec<Key> = keys.iter().map(|key| key.to_vec()).collect();
        let (result,): (GetSessionsResult,) = update_candid_as(
            pic,
            self.id,
            caller,
            method::GET_SESSIONS,
            (GetSessionsArg { keys },),
        )
        .await
        .expect("get_sessions call");
        result.expect("get_sessions as an authorized node").items
    }

    /// The canister's log lines from index `from` on, and the next index.
    async fn log_lines(&self, pic: &PocketIc, from: u64) -> (Vec<String>, u64) {
        let records = pic
            .fetch_canister_logs(self.id, self.controller)
            .await
            .expect("fetch_canister_logs as the controller");
        let mut next = from;
        let mut lines = Vec::new();
        for record in records.into_iter().filter(|record| record.idx >= from) {
            next = next.max(record.idx + 1);
            lines.push(String::from_utf8_lossy(&record.content).into_owned());
        }
        (lines, next)
    }
}

/// Tick `pic` (not live) until the canister's status satisfies `done`, at
/// most `max_ticks` times; the status that did.
async fn tick_until(
    pic: &PocketIc,
    canister: &SessionCanister,
    what: &str,
    max_ticks: usize,
    done: impl Fn(&Status) -> bool,
) -> Status {
    for _ in 0..max_ticks {
        let status = canister.status(pic).await;
        if done(&status) {
            return status;
        }
        pic.tick().await;
    }
    let status = canister.status(pic).await;
    assert!(done(&status), "{what}: not reached in {max_ticks} ticks; status: {status:?}");
    status
}

/// Wait (live: the instance makes progress on its own) until the canister's
/// status satisfies `done`; the status that did.
async fn wait_status(
    pic: &PocketIc,
    canister: &SessionCanister,
    what: &str,
    within: Duration,
    done: impl Fn(&Status) -> bool,
) -> Status {
    let deadline = Instant::now() + within;
    loop {
        let status = canister.status(pic).await;
        if done(&status) {
            return status;
        }
        assert!(Instant::now() < deadline, "{what}: not reached in {within:?}; status: {status:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Wait until `done` holds, checking every 100 ms; fail after `within`.
async fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "timed out after {within:?} waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---- Sessions the tests store directly ----------------------------------------------

/// `N` random bytes (keys, ids, opaque records).
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("randomness");
    bytes
}

/// A fresh keyring with one random key under kid 1, as an operator generates
/// it (`openssl rand -base64 32`). Never printed.
fn keyring() -> SealingKeys {
    let key = Zeroizing::new(random::<32>());
    let spec =
        Zeroizing::new(format!("1:{}", base64::engine::general_purpose::STANDARD.encode(&key[..])));
    SealingKeys::parse(&spec).expect("a keyring")
}

/// A session as a node would store it, for tests that drive the canister
/// without a node: its record opaque (the canister never looks inside a
/// sealed record), its code proof known so it can be consumed.
struct OpaqueSession {
    put: PutSessionArg,
    consume: ConsumeCodeArg,
}

impl OpaqueSession {
    /// A session of namespace `ns` whose grant expires at `grant_expires_at`
    /// (canister seconds).
    fn new(ns: [u8; 16], grant_expires_at: u64) -> Self {
        let key: Vec<u8> = ns.iter().chain(random::<16>().iter()).copied().collect();
        let proof = random::<16>();
        let put = PutSessionArg {
            key: key.clone(),
            op_id: random::<16>().to_vec(),
            grant_expires_at,
            sealed: random::<200>().to_vec(),
            code_lock: code_lock(&proof).to_vec(),
        };
        let consume = ConsumeCodeArg {
            key,
            exchange_id: random::<16>().to_vec(),
            code_proof: proof.to_vec(),
        };
        Self { put, consume }
    }
}

/// A session sealed under `keys` exactly as a node's redeem seals it, for a
/// test that stores it before any node can reach the canister (the
/// idle-purge test's instance runs in the past then): the record a node will
/// open, and the token claims its client would present.
struct SealedSession {
    key: [u8; 32],
    put: PutSessionArg,
    consume: ConsumeCodeArg,
    token: TokenPayload,
}

impl SealedSession {
    fn new(keys: &SealingKeys, ns: &[u8; 16], now_ns: u64, grant: Duration) -> Self {
        let sid_uuid = *uuid::Uuid::new_v4().as_bytes();
        let connect_secret = Zeroizing::new(random::<32>());
        let s = s_seed(&connect_secret);
        let grant_exp_ns = now_ns + u64::try_from(grant.as_nanos()).expect("a short grant");
        let payload = RecordPayload {
            sid_uuid,
            s_seed: s.clone(),
            grant_exp_ns,
            read_only: Some(false),
            created_ns: now_ns,
        };
        let key = record_key(ns, &sid_uuid);
        let sealed = seal::seal(keys, 1, Purpose::Record, &key, &payload.encode(), Nonce::Random)
            .expect("seal the record");
        let put = PutSessionArg {
            key: key.to_vec(),
            op_id: put_op(&connect_secret).to_vec(),
            grant_expires_at: grant_exp_ns / 1_000_000_000,
            sealed,
            code_lock: code_lock(&code_proof(&s)).to_vec(),
        };
        let consume = ConsumeCodeArg {
            key: key.to_vec(),
            exchange_id: keys::exchange_id(&sid_uuid, "e2e-verifier").to_vec(),
            code_proof: code_proof(&s).to_vec(),
        };
        let token = TokenPayload { sid_uuid, grant_exp_ns, consumed_at_s: 0, at_bind: at_bind(&s) };
        Self { key, put, consume, token }
    }
}

/// The claims of a token for a session that was never stored: well formed,
/// unexpired, for the test namespace.
fn unknown_token() -> TokenPayload {
    let now_ns = u64::try_from(
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).expect("after 1970").as_nanos(),
    )
    .expect("before 2554");
    TokenPayload {
        sid_uuid: random::<16>(),
        grant_exp_ns: now_ns + 86_400_000_000_000,
        consumed_at_s: now_ns / 1_000_000_000,
        at_bind: random::<16>(),
    }
}

// ---- Nodes -------------------------------------------------------------------------

/// An agent on PocketIC's gateway, signing as `identity` (anonymous for
/// `None`), trusting the instance's root key as a non-mainnet node does
/// (`IMCP2_SHARED_FETCH_ROOT_KEY`). Query signature verification stays on.
async fn gateway_agent(gateway: &url::Url, identity: Option<BasicIdentity>) -> Agent {
    let mut builder = Agent::builder().with_url(gateway.as_str());
    if let Some(identity) = identity {
        builder = builder.with_identity(identity);
    }
    let agent = builder.build().expect("build an agent");
    agent.fetch_root_key().await.expect("fetch PocketIC's root key");
    agent
}

/// A node's engine for `canister`: its own identity (seed `seed`), the
/// fleet's keyring, and the suite's fast timings. Nothing runs yet.
async fn engine(
    gateway: &url::Url,
    canister: Principal,
    keys: &SealingKeys,
    seed: u8,
) -> SharedSessions {
    let agent = gateway_agent(gateway, Some(BasicIdentity::from_raw_key(&[seed; 32]))).await;
    let mut cfg = SharedSessionsConfig::new(agent, canister, keys.clone());
    cfg.poll_interval = POLL_INTERVAL;
    cfg.replicated_debounce = REPLICATED_DEBOUNCE;
    cfg.replicated_interval = REPLICATED_INTERVAL;
    cfg.status_interval = STATUS_INTERVAL;
    SharedSessions::new(cfg)
}

/// A node whose engine runs its sync loop, with one attached server of the
/// test namespace (an engine-level node: no HTTP).
async fn node(
    gateway: &url::Url,
    canister: Principal,
    keys: &SealingKeys,
    seed: u8,
    label: &str,
) -> TestNode {
    let shared = engine(gateway, canister, keys, seed).await;
    let ids = test_identities(1_000);
    let ns = test_ns();
    let attachment = shared.attach(ns, ids.clone(), label);
    shared.ensure_started();
    TestNode { principal: node_principal(seed), shared, ids, ns, attachment }
}

/// Whether `status` says the node can serve: ready, synced, sealing under
/// kid 1.
fn serving(status: &SharedStatus) -> bool {
    status.ready && status.synced && status.sealing_kid == Some(1)
}

/// The kid 1 state a node reports.
fn kid_state(status: &SharedStatus) -> &'static str {
    status.kids.iter().find(|kid| kid.kid == 1).map_or("missing", |kid| kid.state)
}

/// `resolve` of `token` on `node`.
async fn resolve(node: &TestNode, token: &TokenPayload) -> Resolution {
    node.shared.resolve(&node.ns, token, &node.ids).await
}

// ---- 1. Access control -------------------------------------------------------------

/// `reject` is `inspect_message` turning the ingress away: the message never
/// reached the method (the IC reports the filter's trap as the reject).
fn assert_refused_at_ingress(reject: &RejectResponse, what: &str) {
    assert_eq!(reject.error_code, ErrorCode::CanisterCalledTrap, "{what}: {reject}");
    assert!(reject.reject_message.contains("inspect_message: "), "{what}: {reject}");
    assert!(reject.reject_message.contains(" may not call "), "{what}: {reject}");
}

/// The module enforces the plan's access rules: data methods for the
/// authorized nodes only (the query twins included, with a typed
/// `Unauthorized`), status and key checks also for controllers, admin methods
/// for controllers only, and anonymous never; `inspect_message` turns away the
/// ingress a method would refuse before the canister pays for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_canister_admits_only_its_nodes_and_controllers() {
    let Some(artifacts) =
        Artifacts::load("the_canister_admits_only_its_nodes_and_controllers", false)
    else {
        return;
    };
    let pic = canister_only_instance().await;
    let (a, b) = (node_principal(SEED_A), node_principal(SEED_B));
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a, b]), ..ConfigPatch::default() },
    )
    .await;

    // The controller reads the status and the key checks.
    let status = canister.status(&pic).await;
    assert_eq!(status.config, Config { authorized: vec![a, b], ..Config::default() });
    assert_eq!((status.sessions, status.head, status.counters.restores_detected), (0, 0, 0));
    let checks = canister.key_checks_as(&pic, controller()).await.expect("key checks");
    assert!(checks.checks.is_empty(), "nothing published yet: {checks:?}");
    eprintln!(
        "installed {} (version {}, epoch {}) authorizing {a} and {b}",
        canister.id, status.version, status.epoch
    );

    // A node stores and consumes a session, and reads status, key checks and
    // the feed.
    let ns = random::<16>();
    let now = ic_now_s(&pic).await;
    let session = OpaqueSession::new(ns, now + 3_600);
    let stored = canister.put(&pic, a, session.put.clone()).await;
    assert_eq!((stored.seq, stored.consumed_at), (0, None));
    let consumed = canister.consume(&pic, b, session.consume.clone()).await;
    assert!(consumed.seq > 0 && consumed.consumed_at.is_some(), "{consumed:?}");
    assert!(canister.status_as(&pic, a).await.is_ok());
    assert!(canister.key_checks_as(&pic, b).await.is_ok());
    let first_page = ListChangesArg { after: 0, limit: None };
    let (page,): (ListChangesResult,) =
        update_candid_as(&pic, canister.id, a, method::LIST_CHANGES, (first_page.clone(),))
            .await
            .expect("list_changes call");
    assert_eq!(page.expect("the feed").changes.len(), 1);
    // The query twins give the same answers (one replica here).
    let (hint,): (ListChangesResult,) =
        query_candid_as(&pic, canister.id, a, method::LIST_CHANGES_NON_REPLICATED, (first_page,))
            .await
            .expect("list_changes_non_replicated query");
    assert_eq!(hint.expect("the feed").changes.len(), 1);
    let keys: Vec<Key> = vec![session.put.key.clone()];
    let (hint,): (GetSessionsResult,) = query_candid_as(
        &pic,
        canister.id,
        b,
        method::GET_SESSIONS_NON_REPLICATED,
        (GetSessionsArg { keys: keys.clone() },),
    )
    .await
    .expect("get_sessions_non_replicated query");
    assert_eq!(hint.expect("a lookup").items, canister.lookup(&pic, b, &[&keys[0]]).await);

    // Everyone else's ingress to a data, status or admin method is turned
    // away by inspect_message, and their queries are answered `Unauthorized`.
    let put = Encode!(&OpaqueSession::new(ns, now + 3_600).put).expect("encode");
    let empty_patch = Encode!(&ConfigPatch::default()).expect("encode");
    let no_status = Encode!(&GetStatusArg {}).expect("encode");
    let no_checks = Encode!(&GetKeyChecksArg {}).expect("encode");
    let refusals = [
        (stranger(), method::PUT_SESSION, &put, "a stranger's put"),
        (Principal::anonymous(), method::PUT_SESSION, &put, "an anonymous put"),
        (controller(), method::PUT_SESSION, &put, "a controller's put (controllers hold no data)"),
        (stranger(), method::GET_STATUS, &no_status, "a stranger's status read"),
        (Principal::anonymous(), method::GET_STATUS, &no_status, "an anonymous status read"),
        (stranger(), method::GET_KEY_CHECKS, &no_checks, "a stranger's key-check read"),
        (Principal::anonymous(), method::GET_KEY_CHECKS, &no_checks, "an anonymous key-check read"),
        (stranger(), method::ADMIN_UPDATE_CONFIG, &empty_patch, "a stranger's admin call"),
        (a, method::ADMIN_UPDATE_CONFIG, &empty_patch, "a node's admin call"),
        (
            Principal::anonymous(),
            method::ADMIN_UPDATE_CONFIG,
            &empty_patch,
            "an anonymous admin call",
        ),
    ];
    for (caller, name, arg, what) in refusals {
        let reject = pic
            .update_call(canister.id, caller, name, arg.clone())
            .await
            .expect_err(&format!("{what} must be refused"));
        assert_refused_at_ingress(&reject, what);
    }
    let unauthorized = CommonError::of(CommonErrorCase::Unauthorized);
    for (caller, what) in [
        (stranger(), "a stranger"),
        (Principal::anonymous(), "anonymous"),
        (controller(), "the controller"),
    ] {
        let (lookup,): (GetSessionsResult,) = query_candid_as(
            &pic,
            canister.id,
            caller,
            method::GET_SESSIONS_NON_REPLICATED,
            (GetSessionsArg { keys: keys.clone() },),
        )
        .await
        .expect("get_sessions_non_replicated query");
        assert_eq!(lookup, Err(unauthorized.clone()), "{what} reads no session");
        let (page,): (ListChangesResult,) = query_candid_as(
            &pic,
            canister.id,
            caller,
            method::LIST_CHANGES_NON_REPLICATED,
            (ListChangesArg { after: 0, limit: None },),
        )
        .await
        .expect("list_changes_non_replicated query");
        assert_eq!(page, Err(unauthorized.clone()), "{what} reads no feed");
    }

    // Anonymous can never be authorized, and a refused patch changes nothing.
    let (refused,): (ConfigResult,) = update_candid_as(
        &pic,
        canister.id,
        controller(),
        method::ADMIN_UPDATE_CONFIG,
        (ConfigPatch {
            authorized: Some(vec![a, Principal::anonymous()]),
            ..ConfigPatch::default()
        },),
    )
    .await
    .expect("admin_update_config call");
    let invalid = |err: &CommonError| {
        err.is(CommonErrorCase::InvalidArgument) && err.err_str.contains("anonymous")
    };
    assert!(matches!(refused, Err(ref err) if invalid(err)), "{refused:?}");
    assert_eq!(canister.status(&pic).await.config.authorized, vec![a, b]);

    // A node taken off the allow-list is refused from then on.
    canister
        .configure(&pic, ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() })
        .await;
    let reject = pic
        .update_call(canister.id, b, method::PUT_SESSION, put.clone())
        .await
        .expect_err("a node removed from the allow-list");
    assert_refused_at_ingress(&reject, "a node removed from the allow-list");
    let reject = pic
        .update_call(canister.id, b, method::GET_STATUS, no_status.clone())
        .await
        .expect_err("a status read by a node removed from the allow-list");
    assert_refused_at_ingress(&reject, "a status read by a node removed from the allow-list");
    pic.drop().await;
}

// ---- 2. Upgrades -------------------------------------------------------------------

/// `Upgrade = null` keeps every record and re-arms the purge timer (timers do
/// not survive an upgrade), and is not taken for a snapshot load; `Init` on an
/// upgrade is refused and changes nothing; `admin_update_config(record {})`
/// re-arms the timer with a run right away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgrade_keeps_the_sessions_and_the_purge_timer() {
    let Some(artifacts) =
        Artifacts::load("an_upgrade_keeps_the_sessions_and_the_purge_timer", false)
    else {
        return;
    };
    let pic = canister_only_instance().await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    // Let the install's own timer run (and its history probe adopt the
    // install) before anything is judged.
    let installed =
        tick_until(&pic, &canister, "the first timer run", 20, |s| s.last_purge_at > 0).await;

    let ns = random::<16>();
    let now = ic_now_s(&pic).await;
    let kept = OpaqueSession::new(ns, now + 86_400);
    canister.put(&pic, a, kept.put.clone()).await;
    let kept_record = canister.consume(&pic, a, kept.consume.clone()).await;
    let abandoned = OpaqueSession::new(ns, now + 86_400);
    canister.put(&pic, a, abandoned.put.clone()).await;

    // The upgrade, a few seconds on (well within the interval), so its own
    // timer run is told apart from the install's.
    pic.advance_time(Duration::from_secs(5)).await;
    let upgrade = Encode!(&InstallArg::Upgrade(None)).expect("encode");
    pic.upgrade_canister(canister.id, artifacts.session_wasm.clone(), upgrade, Some(controller()))
        .await
        .expect("upgrade with Upgrade = null");
    let upgraded_at = ic_now_s(&pic).await;
    assert!(upgraded_at > installed.last_purge_at);
    let after = tick_until(&pic, &canister, "the post-upgrade timer run", 20, |s| {
        s.last_purge_at >= upgraded_at
    })
    .await;
    // Let its history probe's reply land before the clock jumps.
    for _ in 0..5 {
        pic.tick().await;
    }
    assert_eq!(after.sessions, 2, "both records survive the upgrade");
    assert_eq!(
        (after.epoch, after.counters.restores_detected),
        (installed.epoch, 0),
        "an upgrade is no restore"
    );
    assert_eq!(after.head, kept_record.seq);
    let lookups = canister.lookup(&pic, a, &[&kept.put.key, &abandoned.put.key]).await;
    assert_eq!(lookups[0], Lookup::Live(kept_record.clone()), "the consumed record, unchanged");
    assert!(matches!(&lookups[1], Lookup::Live(r) if r.consumed_at.is_none()), "{:?}", lookups[1]);

    // `Init` on an upgrade traps, and the canister keeps its state.
    let init = Encode!(&InstallArg::Init(ConfigPatch::default())).expect("encode");
    let refused = pic
        .upgrade_canister(canister.id, artifacts.session_wasm.clone(), init, Some(controller()))
        .await
        .expect_err("Init on an upgrade must be refused");
    eprintln!("Init on an upgrade: {refused}");
    assert_eq!(canister.status(&pic).await.sessions, 2);

    // The re-armed timer runs: past ABANDON_AFTER, the unconsumed record goes.
    pic.advance_time(Duration::from_secs(ABANDON_AFTER + 40)).await;
    let purged =
        tick_until(&pic, &canister, "the abandoned purge", 30, |s| s.counters.abandoned == 1).await;
    assert_eq!(purged.sessions, 1);
    let lookups = canister.lookup(&pic, a, &[&kept.put.key, &abandoned.put.key]).await;
    assert_eq!(lookups, vec![Lookup::Live(kept_record), Lookup::Absent]);
    // Let the timer settle: the interval's next run is a full interval away.
    for _ in 0..10 {
        pic.tick().await;
    }
    let settled = canister.status(&pic).await;

    // `admin_update_config(record {})` re-arms the timer and runs it at once,
    // well before the interval's next run.
    pic.advance_time(Duration::from_secs(15)).await;
    for _ in 0..5 {
        pic.tick().await;
    }
    assert_eq!(
        canister.status(&pic).await.last_purge_at,
        settled.last_purge_at,
        "no interval run within 15 s of the last"
    );
    let config = canister.configure(&pic, ConfigPatch::default()).await;
    assert_eq!(config, settled.config, "an empty patch changes nothing");
    let now = ic_now_s(&pic).await;
    let rerun = tick_until(&pic, &canister, "the run admin_update_config schedules", 10, |s| {
        s.last_purge_at >= now
    })
    .await;
    assert!(rerun.last_purge_at > settled.last_purge_at);

    // And the re-armed interval keeps running.
    for _ in 0..5 {
        pic.tick().await;
    }
    let again = OpaqueSession::new(ns, now + 86_400);
    canister.put(&pic, a, again.put.clone()).await;
    pic.advance_time(Duration::from_secs(ABANDON_AFTER + 40)).await;
    let last =
        tick_until(&pic, &canister, "the next abandoned purge", 30, |s| s.counters.abandoned == 2)
            .await;
    assert_eq!((last.epoch, last.counters.restores_detected), (installed.epoch, 0));

    // Every history probe got its answer and read it (a failed probe logs).
    let (lines, _) = canister.log_lines(&pic, 0).await;
    let probes: Vec<&String> = lines.iter().filter(|l| l.starts_with("restore probe")).collect();
    assert!(probes.is_empty(), "the history probe failed: {probes:?}");
    pic.drop().await;
}

// ---- 3. Two nodes converge ---------------------------------------------------------

/// Two nodes, each a `SharedSessions` with its own identity and a real agent
/// on the gateway: neither seals anything until the operator publishes the key
/// check, after which both turn Verified and ready; a session stored and
/// consumed through one node's engine reaches the other's mirror through its
/// sync loop, and the other node opens it with the shared keyring.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_converge_through_the_canister() {
    let Some(artifacts) = Artifacts::load("two_nodes_converge_through_the_canister", false) else {
        return;
    };
    let mut pic = node_instance(SystemTime::now()).await;
    let (a, b) = (node_principal(SEED_A), node_principal(SEED_B));
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a, b]), ..ConfigPatch::default() },
    )
    .await;
    let gateway = pic.make_live(None).await;
    let keys = keyring();
    let node_a = node(&gateway, canister.id, &keys, SEED_A, "node-a").await;
    let node_b = node(&gateway, canister.id, &keys, SEED_B, "node-b").await;

    // Synced, but nothing published: no kid may seal, so neither is ready.
    wait_for("both nodes' initial sync", WAIT, || {
        [&node_a, &node_b].iter().all(|n| n.shared.status().synced)
    })
    .await;
    for node in [&node_a, &node_b] {
        let status = node.shared.status();
        assert!(!status.ready, "{status:?}");
        assert_eq!((status.sealing_kid, kid_state(&status)), (None, "unpublished"), "{status:?}");
        assert!(!status.identity_refused, "{status:?}");
    }
    assert_eq!(node_a.shared.status().node_principal, a.to_text());

    // The operator publishes the key check: both nodes refetch and turn
    // Verified.
    let published = canister.publish_key_check(&pic, &keys, 1).await;
    assert_eq!(published.version, 1);
    wait_for("both nodes Verified and ready", WAIT, || {
        node_a.shared.ready() && node_b.shared.ready()
    })
    .await;
    for node in [&node_a, &node_b] {
        let status = node.shared.status();
        assert!(serving(&status), "{status:?}");
        assert_eq!((kid_state(&status), status.key_checks_version), ("verified", Some(1)));
    }

    // A session stored and consumed through A's engine ...
    let granted = test_support::grant(&node_a, DAY).await;
    assert!(granted.record.seq > 0);
    eprintln!("node A stored and consumed session {} (seq {})", granted.sid, granted.record.seq);
    // ... reaches B's mirror through its loop (a poll may add it; a replicated
    // fetch moves the cursor past it) ...
    wait_for("node B to mirror the session", WAIT, || {
        let status = node_b.shared.status();
        status.mirrored_records == 1 && status.cursor >= granted.record.seq
    })
    .await;
    // ... and B opens it with the shared keyring and serves its token.
    match resolve(&node_b, &granted.token).await {
        Resolution::Ready(session) => assert_eq!(session.sid, granted.sid),
        other => panic!("node B must serve A's session: {other:?}"),
    }
    let principal_b = node_b.ids.session_principal(&granted.sid).await.expect("adopted on B");
    let principal_s = BasicIdentity::from_raw_key(&granted.s_seed).sender().expect("S's principal");
    assert_eq!(principal_b, principal_s.to_text(), "B holds the session key A stored");

    // And the other way round.
    let from_b = test_support::grant(&node_b, DAY).await;
    wait_for("node A to mirror B's session", WAIT, || node_a.shared.status().mirrored_records == 2)
        .await;
    assert!(matches!(resolve(&node_a, &from_b.token).await, Resolution::Ready(_)));
    for node in [&node_a, &node_b] {
        let status = node.shared.status();
        assert!(serving(&status) && status.up && status.loop_running, "{status:?}");
        assert_eq!(status.epoch, Some(canister.status(&pic).await.epoch));
    }
    let status = canister.status(&pic).await;
    assert_eq!((status.counters.opened, status.counters.consumed), (2, 2));
    pic.drop().await;
}

// ---- 4. A real Internet Identity sign-in across two servers ------------------------

// The subset of Internet Identity's Candid interface the ceremony needs, from
// `internet_identity.did` at `release-2026-07-17` (as in `e2e_handshake`).
// Argument types declare only what is sent: an `opt` field left out decodes as
// `null`, and a variant with fewer cases is a subtype. Reply types declare only
// what is read: Candid skips the rest. (The variants derive `Deserialize` only
// for its `serde(rename)` attribute, which names their Candid cases.)

/// `type Permissions = variant { queries; all }`: only `all` is sent.
#[derive(CandidType, serde::Deserialize)]
enum Permissions {
    #[serde(rename = "all")]
    All,
}

/// `type McpConfig = record { enabled : bool; url : opt text }`.
#[derive(CandidType)]
struct IiMcpConfig {
    enabled: bool,
    url: Option<String>,
}

/// The delegation record, as read: `permissions` is skipped.
#[derive(CandidType, serde::Deserialize)]
struct IiDelegation {
    pubkey: Vec<u8>,
    expiration: u64,
    targets: Option<Vec<Principal>>,
}

#[derive(CandidType, serde::Deserialize)]
struct IiSignedDelegation {
    delegation: IiDelegation,
    signature: Vec<u8>,
}

/// `type GetDelegationResponse`: the reply of the ordinary `get_delegation`.
#[derive(CandidType, serde::Deserialize)]
enum GetDelegationResponse {
    #[serde(rename = "signed_delegation")]
    SignedDelegation(IiSignedDelegation),
    #[serde(rename = "no_such_delegation")]
    NoSuchDelegation,
}

/// The `Ok` payload of `prepare_mcp_registration_delegation`: `user_key` is
/// the chain's root, `P_reg`.
#[derive(CandidType, serde::Deserialize)]
struct PreparedRegistration {
    user_key: Vec<u8>,
    expiration: u64,
}

/// `type Challenge`, as read.
#[derive(CandidType, serde::Deserialize)]
struct Challenge {
    challenge_key: String,
}

#[derive(CandidType)]
struct ChallengeResult {
    key: String,
    chars: String,
}

#[derive(CandidType, serde::Deserialize)]
enum DevicePurpose {
    #[serde(rename = "authentication")]
    Authentication,
}

#[derive(CandidType, serde::Deserialize)]
enum KeyType {
    #[serde(rename = "cross_platform")]
    CrossPlatform,
}

#[derive(CandidType, serde::Deserialize)]
enum DeviceProtection {
    #[serde(rename = "unprotected")]
    Unprotected,
}

/// `type DeviceData`, as sent (its `opt` fields left out).
#[derive(CandidType)]
struct DeviceData {
    pubkey: Vec<u8>,
    alias: String,
    purpose: DevicePurpose,
    key_type: KeyType,
    protection: DeviceProtection,
}

#[derive(CandidType, serde::Deserialize)]
enum RegisterResponse {
    #[serde(rename = "registered")]
    Registered { user_number: u64 },
    #[serde(rename = "canister_full")]
    CanisterFull,
    #[serde(rename = "bad_challenge")]
    BadChallenge,
}

#[derive(CandidType)]
enum StaticCaptchaTrigger {
    CaptchaDisabled,
}

#[derive(CandidType)]
enum CaptchaTrigger {
    Static(StaticCaptchaTrigger),
}

#[derive(CandidType)]
struct CaptchaConfig {
    max_unsolved_captchas: u64,
    captcha_trigger: CaptchaTrigger,
}

/// II's install argument: every field is `opt`, so the captcha setting alone
/// is a valid one.
#[derive(CandidType)]
struct InternetIdentityInit {
    captcha_config: Option<CaptchaConfig>,
}

/// The production Internet Identity canister (imcp2-core's default
/// `II_CANISTER_ID_PROD`). The test installs II under this id, on PocketIC's
/// II subnet as on mainnet, so the chains it signs carry the id a production
/// server's root check expects.
const II_PROD_CANISTER: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";

/// The device key II's own test helpers register (accepted with the captcha
/// disabled); its self-authenticating principal acts for the anchor.
const DEVICE_PUBKEY: &[u8] = b"test";

fn device_principal() -> Principal {
    Principal::self_authenticating(DEVICE_PUBKEY)
}

/// Install `wasm` as II under [`II_PROD_CANISTER`], captcha disabled.
async fn install_ii(pic: &PocketIc, wasm: Vec<u8>) -> Principal {
    let id = Principal::from_text(II_PROD_CANISTER).expect("II's canister id");
    let ii = pic.create_canister_with_id(None, None, id).await.expect("create II at its id");
    let init = InternetIdentityInit {
        captcha_config: Some(CaptchaConfig {
            max_unsolved_captchas: 500,
            captcha_trigger: CaptchaTrigger::Static(StaticCaptchaTrigger::CaptchaDisabled),
        }),
    };
    pic.install_canister(ii, wasm, Encode!(&Some(init)).expect("encode"), None).await;
    ii
}

/// A fresh II anchor (the captcha is disabled, so the answer "a" passes).
async fn register_anchor(pic: &PocketIc, ii: Principal) -> u64 {
    let bytes = pic
        .update_call(ii, Principal::anonymous(), "create_challenge", Encode!().expect("encode"))
        .await
        .expect("create_challenge");
    let challenge = Decode!(&bytes, Challenge).expect("a challenge");
    let device = DeviceData {
        pubkey: DEVICE_PUBKEY.to_vec(),
        alias: "e2e device".into(),
        purpose: DevicePurpose::Authentication,
        key_type: KeyType::CrossPlatform,
        protection: DeviceProtection::Unprotected,
    };
    let attempt = ChallengeResult { key: challenge.challenge_key, chars: "a".into() };
    let bytes = pic
        .update_call(
            ii,
            device_principal(),
            "register",
            Encode!(&device, &attempt, &Option::<Principal>::None).expect("encode"),
        )
        .await
        .expect("register");
    match Decode!(&bytes, RegisterResponse).expect("a register response") {
        RegisterResponse::Registered { user_number } => user_number,
        RegisterResponse::CanisterFull => panic!("register: canister full"),
        RegisterResponse::BadChallenge => panic!("register: bad challenge (captcha enabled?)"),
    }
}

/// The user's consent in II's frontend: trust the MCP server at `mcp_url`
/// for `anchor`, then the registration-delegation ceremony for the link's
/// registration key X. Returns the chain's root (`P_reg`, DER) and the chain
/// as the pinned callback page posts it (agent-js `DelegationChain` JSON).
async fn consent(
    pic: &PocketIc,
    ii: Principal,
    anchor: u64,
    mcp_url: &str,
    registration_key: &[u8],
    ttl: Duration,
) -> (Vec<u8>, String) {
    let config = IiMcpConfig { enabled: true, url: Some(mcp_url.into()) };
    let bytes = pic
        .update_call(
            ii,
            device_principal(),
            "mcp_set_config",
            Encode!(&anchor, &config).expect("encode"),
        )
        .await
        .expect("mcp_set_config");
    Decode!(&bytes, Result<(), String>).expect("a reply").expect("mcp_set_config accepted");

    let ttl_ns = u64::try_from(ttl.as_nanos()).expect("a short ttl");
    let bytes = pic
        .update_call(
            ii,
            device_principal(),
            "prepare_mcp_registration_delegation",
            Encode!(&anchor, &registration_key, &Some(Permissions::All), &Some(ttl_ns))
                .expect("encode"),
        )
        .await
        .expect("prepare_mcp_registration_delegation");
    let prepared = Decode!(&bytes, Result<PreparedRegistration, String>)
        .expect("a reply")
        .expect("prepare accepted");
    let bytes = pic
        .query_call(
            ii,
            device_principal(),
            "get_mcp_registration_delegation",
            Encode!(&anchor, &registration_key, &prepared.user_key, &prepared.expiration)
                .expect("encode"),
        )
        .await
        .expect("get_mcp_registration_delegation");
    let signed = Decode!(&bytes, Result<IiSignedDelegation, String>)
        .expect("a reply")
        .expect("get accepted");
    assert_eq!(signed.delegation.pubkey, registration_key, "II delegates to the link's X");
    let chain = chain_json(&prepared.user_key, &[&signed]);
    (prepared.user_key, chain)
}

/// A delegation chain from `root` (DER) through `hops`, in order, as agent-js
/// `DelegationChain.toJSON()` writes it and the pinned callback page posts it:
/// hex byte fields, each expiration a hex string, targets as principal text.
fn chain_json(root: &[u8], hops: &[&IiSignedDelegation]) -> String {
    let delegations: Vec<Value> = hops
        .iter()
        .map(|hop| {
            let mut delegation = json!({
                "pubkey": hex::encode(&hop.delegation.pubkey),
                "expiration": format!("{:x}", hop.delegation.expiration),
            });
            if let Some(targets) = &hop.delegation.targets {
                delegation["targets"] =
                    targets.iter().map(Principal::to_text).collect::<Vec<_>>().into();
            }
            json!({ "delegation": delegation, "signature": hex::encode(&hop.signature) })
        })
        .collect();
    json!({ "publicKey": hex::encode(root), "delegations": delegations }).to_string()
}

/// The origin of a dapp that has nothing to do with MCP, where the anchor
/// signs in the ordinary way.
const OTHER_DAPP: &str = "https://other-dapp.example";

/// An ordinary sign-in through Internet Identity to the dapp at `origin`, as
/// any dapp's auth client runs it for `anchor`: `prepare_delegation`, then
/// `get_delegation`, delegating to the session key the dapp generated and
/// holds (`session_key`, DER). No MCP consent is involved. Returns the
/// delegation's root (`P_user`, DER: the key behind the anchor's principal at
/// `origin`, a canister-signature key of the II canister like every II root)
/// and II's signed `P_user -> session_key`.
///
/// The two methods, as `internet_identity.did` declares them at
/// `release-2026-07-17`: `prepare_delegation : (UserNumber, FrontendHostname,
/// SessionKey, opt nat64) -> (UserKey, Timestamp)` (`null`: II's default
/// lifetime) and `get_delegation : (UserNumber, FrontendHostname, SessionKey,
/// Timestamp) -> (GetDelegationResponse) query`.
async fn ordinary_sign_in(
    pic: &PocketIc,
    ii: Principal,
    anchor: u64,
    origin: &str,
    session_key: &[u8],
) -> (Vec<u8>, IiSignedDelegation) {
    let bytes = pic
        .update_call(
            ii,
            device_principal(),
            "prepare_delegation",
            Encode!(&anchor, &origin, &session_key, &Option::<u64>::None).expect("encode"),
        )
        .await
        .expect("prepare_delegation");
    let (user_key, expiration) = Decode!(&bytes, Vec<u8>, u64).expect("a prepare_delegation reply");
    let bytes = pic
        .query_call(
            ii,
            device_principal(),
            "get_delegation",
            Encode!(&anchor, &origin, &session_key, &expiration).expect("encode"),
        )
        .await
        .expect("get_delegation");
    match Decode!(&bytes, GetDelegationResponse).expect("a get_delegation reply") {
        GetDelegationResponse::SignedDelegation(signed) => {
            assert_eq!(signed.delegation.pubkey, session_key, "II delegates to the dapp's key");
            (user_key, signed)
        }
        GetDelegationResponse::NoSuchDelegation => panic!("get_delegation: no such delegation"),
    }
}

/// The hop `Y -> to`, valid until `expiration`, signed by whoever holds `y`:
/// the hop II's frontend signs in the browser from its ephemeral key to the
/// link's X, which anyone holding a session key can sign as well.
fn self_signed_hop(y: &BasicIdentity, to: &[u8], expiration: u64) -> IiSignedDelegation {
    let delegation = ic_agent::identity::Delegation {
        pubkey: to.to_vec(),
        expiration,
        targets: None,
        permissions: None,
    };
    let signature = y
        .sign_delegation(&delegation)
        .expect("sign the hop")
        .signature
        .expect("an Ed25519 signature");
    IiSignedDelegation {
        delegation: IiDelegation { pubkey: to.to_vec(), expiration, targets: None },
        signature,
    }
}

/// The deployment's public origin; `http`, so cookies are not `Secure`.
const PUBLIC_URL: &str = "http://localhost:8000";
/// The `Host` the MCP transport's DNS-rebinding check admits.
const HOST: &str = "localhost:8000";
/// The MCP client's loopback redirect (always permitted).
const REDIRECT: &str = "http://127.0.0.1:6112/cb";

/// Removes the servers' state directory on drop, even on a panic.
struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("imcp2-e2e-shared-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the state directory");
        Self(dir)
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One imcp2 process of the deployment: its sharing server and the routers it
/// serves.
struct Server {
    server: McpServer,
    shared: SharedSessions,
    app: Router,
    /// Its own state directory, as each process has (a server locks the one
    /// it runs over); removed with it.
    _state: StateDir,
}

impl Server {
    /// A server for II canister `ii`, sharing through `shared`, its own
    /// (anonymous) agent on the gateway for II, its engine and reaper started.
    async fn start(gateway: &url::Url, ii: Principal, shared: SharedSessions) -> Self {
        let state = StateDir::new();
        let server = McpServer::with_shared_sessions(
            McpConfig {
                agent: gateway_agent(gateway, None).await,
                instance: IiInstance { name: "e2e", ii_url: gateway.to_string(), ii_canister: ii },
                public_url: PUBLIC_URL.into(),
                mcp_path: "/mcp".into(),
                state_dir: state.0.clone(),
                require_resource: false,
                cimd_enabled: false,
                deploy: Default::default(),
            },
            &shared,
        )
        .expect("the server builds");
        server.spawn_session_reaper();
        let app = Router::new()
            .nest_service(server.mcp_path(), server.mcp_router())
            .merge(server.well_known_router())
            .merge(crate::auth_callbacks_router(&[&server]));
        Self { server, shared, app, _state: state }
    }

    async fn send(&self, request: Request<Body>) -> Response {
        match self.app.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }
}

async fn body_json(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.expect("a body");
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// The query or fragment parameter `name` of `url`.
fn param(url: &str, name: &str) -> Option<String> {
    let (_, params) = url.split_once(['?', '#'])?;
    url::form_urlencoded::parse(params.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// `tools/list` on `/mcp` with `bearer`, as a streamable-HTTP client sends it.
fn tools_list(bearer: &str) -> Request<Body> {
    Request::post("/mcp")
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#))
        .expect("an MCP request")
}

/// Internet Identity's beta canister (imcp2-core's default `II_CANISTER_ID`),
/// which this test does not run: a server trusting it must refuse the chains
/// of the II that runs.
fn beta_ii() -> Principal {
    Principal::from_text("fgte5-ciaaa-aaaad-aaatq-cai").expect("II's beta canister id")
}

/// An MCP client's sign-in up to Internet Identity: its registration, its
/// PKCE verifier and `state`, and what authorize gave its browser (the
/// connect's `state`, the link's registration key X, the connect cookie).
struct SignIn {
    client_id: String,
    verifier: String,
    client_state: String,
    /// The connect's `state` (`sess-{uuid}`): the session's id.
    sid: String,
    registration_key: Vec<u8>,
    /// `mcp_connect=…`, as the browser sends it back. Never printed.
    cookie: String,
}

impl SignIn {
    /// Dynamic registration, then authorize, on `server`.
    async fn start(server: &Server) -> Self {
        let resp = server
            .send(
                Request::post("/mcp/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "redirect_uris": [REDIRECT] }).to_string()))
                    .expect("a registration request"),
            )
            .await;
        assert!(resp.status().is_success(), "register: {}", resp.status());
        let client_id =
            body_json(resp).await["client_id"].as_str().expect("a client_id").to_string();
        assert!(client_id.starts_with("imcp2_dcr1."), "{client_id}");

        let verifier =
            format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let challenge = {
            use sha2::Digest as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()))
        };
        let client_state = uuid::Uuid::new_v4().simple().to_string();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", REDIRECT)
            .append_pair("state", &client_state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let resp = server
            .send(
                Request::get(format!("/mcp/oauth/authorize?{query}"))
                    .header(header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .expect("an authorization request"),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::FOUND, "authorize redirects to II");
        let location = resp
            .headers()
            .get(header::LOCATION)
            .expect("a Location")
            .to_str()
            .expect("ASCII")
            .to_string();
        let cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| {
                let pair = value.split(';').next()?.trim();
                pair.starts_with(&format!("{}=", crate::auth::CONNECT_COOKIE))
                    .then(|| pair.to_string())
            })
            .expect("the connect cookie");
        let sid = param(&location, "state").expect("the link's state");
        let registration_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(param(&location, "registration_key").expect("the link's registration_key"))
            .expect("a base64url registration key");
        Self { client_id, verifier, client_state, sid, registration_key, cookie }
    }

    /// The pinned callback page's POST of II's `chain` to redeem.
    fn redeem(&self, chain: &str) -> Request<Body> {
        Request::post("/mcp/oauth/connect/redeem")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(json!({ "state": self.sid, "delegation": chain }).to_string()))
            .expect("a redeem request")
    }
}

/// The whole shared-mode sign-in against **real Internet Identity** and the
/// real session canister, its hops on two servers (two processes of one
/// deployment, each with its own engine and node identity): register and
/// authorize on A, II's registration-delegation ceremony for the link's key,
/// redeem on A (the II-root check, `mcp_register_v2` at II, `put_session`),
/// the token on B (`consume_code` through B's identity), then `/mcp` on both.
///
/// This is the end-to-end proof that II's real chains pass the shared
/// redeem's root check: the chain's root must be a canister-signature key of
/// the server's II canister, here II's production id. A server trusting
/// another II refuses the same kind of chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_real_internet_identity_sign_in_hops_across_two_servers() {
    let Some(artifacts) =
        Artifacts::load("a_real_internet_identity_sign_in_hops_across_two_servers", true)
    else {
        return;
    };
    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_ii_subnet()
        .with_application_subnet()
        .with_initial_time(SystemTime::now().into())
        .build_async()
        .await;
    let ii = install_ii(&pic, artifacts.ii_wasm.expect("II_WASM")).await;
    let (a, b) = (node_principal(SEED_A), node_principal(SEED_B));
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a, b]), ..ConfigPatch::default() },
    )
    .await;
    let keys = keyring();
    canister.publish_key_check(&pic, &keys, 1).await;
    let gateway = pic.make_live(None).await;
    eprintln!("II at {ii}, session canister {}, gateway {gateway}", canister.id);

    let server_a =
        Server::start(&gateway, ii, engine(&gateway, canister.id, &keys, SEED_A).await).await;
    let server_b =
        Server::start(&gateway, ii, engine(&gateway, canister.id, &keys, SEED_B).await).await;
    wait_for("both servers' engines ready", WAIT, || {
        server_a.shared.ready() && server_b.shared.ready()
    })
    .await;

    // 1-2. Registration and authorize on A: a self-describing client id, the
    // II connect link and the sealed connect cookie; nothing stored.
    let sign_in = SignIn::start(&server_a).await;
    let (sid, registration_key) = (&sign_in.sid, &sign_in.registration_key);

    // 3. The user consents in II, which signs the registration chain to X.
    let anchor = register_anchor(&pic, ii).await;
    let (root, chain) =
        consent(&pic, ii, anchor, &format!("{PUBLIC_URL}/mcp"), registration_key, DAY).await;
    eprintln!("II's registration chain is rooted at {}", hex::encode(&root));

    // 4. Redeem on A: the root check, mcp_register_v2 at II, put_session.
    let resp = server_a.send(sign_in.redeem(&chain)).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "redeem against live II must pass the root check (chain root {}): {body}",
        hex::encode(&root)
    );
    let redirect = body["redirect"].as_str().expect("a redirect").to_string();
    assert!(redirect.starts_with(&format!("{REDIRECT}?")), "the client's redirect");
    assert_eq!(param(&redirect, "state").as_deref(), Some(sign_in.client_state.as_str()));
    assert_eq!(param(&redirect, "iss").as_deref(), Some(format!("{PUBLIC_URL}/mcp").as_str()));
    let code = param(&redirect, "code").expect("a code");
    assert!(code.starts_with("imcp2_ac1."), "a sealed code");
    let stored = canister.status(&pic).await;
    assert_eq!((stored.counters.opened, stored.counters.consumed), (1, 0), "A stored the session");

    // 5. The token on B: B consumes the code as its own identity.
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("client_id", &sign_in.client_id)
        .append_pair("code_verifier", &sign_in.verifier)
        .append_pair("redirect_uri", REDIRECT)
        .finish();
    let resp = server_b
        .send(
            Request::post("/mcp/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("a token request"),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "token on B");
    let token = body_json(resp).await;
    assert_eq!(token["token_type"], "Bearer");
    let expires_in = token["expires_in"].as_u64().expect("expires_in");
    assert!(expires_in > 0 && expires_in <= DAY.as_secs(), "the grant's lifetime: {expires_in}");
    let access_token = token["access_token"].as_str().expect("an access token").to_string();
    assert!(access_token.starts_with("imcp2_at1."), "a sealed token");

    // 6. The token serves /mcp on B, and on A.
    for (server, name) in [(&server_b, "B"), (&server_a, "A")] {
        let resp = server.send(tools_list(&access_token)).await;
        assert_eq!(resp.status(), StatusCode::OK, "tools/list on {name}");
        let body = body_json(resp).await;
        assert!(
            body["result"]["tools"].as_array().is_some_and(|tools| !tools.is_empty()),
            "tools/list on {name}: {body}"
        );
    }
    assert!(server_b.shared.status().mirrored_records >= 1, "B mirrored what it consumed");
    // Both hold the one session key II registered.
    let on_a = server_a.server.identities.session_principal(sid).await.expect("open on A");
    let on_b = server_b.server.identities.session_principal(sid).await.expect("open on B");
    assert_eq!(on_a, on_b, "one session key S");

    // The canister saw A open the session and B consume it.
    let status = canister.status(&pic).await;
    assert_eq!((status.counters.opened, status.counters.consumed, status.sessions), (1, 1, 1));
    let caller = |p: Principal| status.callers.iter().find(|c| c.caller == p).expect("a caller");
    assert_eq!((caller(a).opened, caller(a).consumed), (1, 0));
    assert_eq!((caller(b).opened, caller(b).consumed), (0, 1));

    // The check discriminates: a server of the same deployment that trusts
    // another II (the beta canister, on A's engine as the binary serves prod
    // and beta) refuses a genuine chain from this one, before any II or
    // canister call.
    let beta = Server::start(&gateway, beta_ii(), server_a.shared.clone()).await;
    let elsewhere = SignIn::start(&beta).await;
    let (_, chain) =
        consent(&pic, ii, anchor, &format!("{PUBLIC_URL}/mcp"), &elsewhere.registration_key, DAY)
            .await;
    let resp = beta.send(elsewhere.redeem(&chain)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "a chain of another II");
    let refusal = body_json(resp).await;
    assert!(
        refusal["error"].as_str().is_some_and(|e| e.contains("not issued by Internet Identity")),
        "{refusal}"
    );
    assert_eq!(canister.status(&pic).await.counters.opened, 1, "nothing more stored");

    beta.server.shutdown();
    server_a.server.shutdown();
    server_b.server.shutdown();
    pic.drop().await;
}

/// What the shared redeem's root check proves, and what it does not: that a
/// chain comes from this server's Internet Identity, not that the user
/// consented to this connect. An **ordinary** II login to another dapp, no MCP
/// consent anywhere, yields `P_user -> Y` rooted at a canister-signature key of
/// the same II canister, and whoever holds Y can sign `Y -> X` for the X of
/// any connect link `/oauth/authorize` hands out. Such a chain passes the root
/// check and every signature check, so it costs the node a `get_sessions`
/// query (is the record stored already?) and the `mcp_register_v2` call;
/// **II** is the consent judge: it stores no consent under `P_user` and
/// refuses (design record §7, step 4, and §9.2, first row).
///
/// What the test pins is that II's refusal is the whole outcome: a 400 with
/// II's reason and no code; no `put_session` reaching the canister (a put
/// records its caller before it even validates its argument, so the node
/// never appears among the callers); and the redeem's claim released, so the
/// same request is judged by II again rather than refused as "already being
/// processed". The same connect then completes once the user really consents,
/// with a root `P_reg` that names the same II canister as `P_user` and differs
/// from it only in the seed II derived it from, which no local check can read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_internet_identity_login_passes_the_root_check_and_ii_refuses_it() {
    let Some(artifacts) = Artifacts::load(
        "an_ordinary_internet_identity_login_passes_the_root_check_and_ii_refuses_it",
        true,
    ) else {
        return;
    };
    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_ii_subnet()
        .with_application_subnet()
        .with_initial_time(SystemTime::now().into())
        .build_async()
        .await;
    let ii = install_ii(&pic, artifacts.ii_wasm.expect("II_WASM")).await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    let keys = keyring();
    canister.publish_key_check(&pic, &keys, 1).await;
    let gateway = pic.make_live(None).await;
    eprintln!("II at {ii}, session canister {}, gateway {gateway}", canister.id);

    let server =
        Server::start(&gateway, ii, engine(&gateway, canister.id, &keys, SEED_A).await).await;
    wait_for("the server's engine ready", WAIT, || server.shared.ready()).await;

    // 1. Someone signs in to another dapp through II, the ordinary way, with a
    // session key Y of their own: II delegates P_user -> Y.
    let anchor = register_anchor(&pic, ii).await;
    let y = BasicIdentity::from_raw_key(&random::<32>());
    let y_der = y.public_key().expect("an Ed25519 key");
    let (p_user, login) = ordinary_sign_in(&pic, ii, anchor, OTHER_DAPP, &y_der).await;
    eprintln!("the ordinary login's delegation is rooted at {}", hex::encode(&p_user));

    // 2. A free authorize on the server gives a genuine connect cookie and the
    // link's X; Y signs the hop to X.
    let sign_in = SignIn::start(&server).await;
    let hop = self_signed_hop(&y, &sign_in.registration_key, login.delegation.expiration);
    let chain = chain_json(&p_user, &[&login, &hop]);

    // 3. Redeem P_user -> Y -> X, twice with the same cookie: the root check
    // passes it, II refuses it, and nothing is stored either time. (II's own
    // reason, at release-2026-07-17: "MCP registration failed: not authorized
    // by a registration delegation".) The second attempt reaches II again only
    // if the first released its claim; a claim still held would answer
    // "already being processed" instead.
    for attempt in ["the first redeem", "the same redeem retried"] {
        let resp = server.send(sign_in.redeem(&chain)).await;
        let status = resp.status();
        let cookie_kept = resp.headers().get(header::SET_COOKIE).is_none();
        let body = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{attempt}: {body}");
        let error = body["error"].as_str().unwrap_or_default();
        assert!(
            error.starts_with("Internet Identity rejected registration"),
            "{attempt}: past the root check, II judges the chain (and the claim is free): {body}"
        );
        eprintln!("{attempt}: {error}");
        assert!(body.get("redirect").is_none(), "{attempt}: no code is issued: {body}");
        assert!(cookie_kept, "{attempt}: the connect cookie stays for another try");
        let stored = canister.status(&pic).await;
        assert_eq!((stored.counters.opened, stored.sessions), (0, 0), "{attempt}: nothing stored");
        assert!(
            stored.callers.iter().all(|caller| caller.caller != a),
            "{attempt}: no put_session reached the canister: {:?}",
            stored.callers
        );
    }

    // 4. The user really consents on the same connect: the chain's root is
    // P_reg, which has the same shape as P_user (the canister-signature OID
    // and rdmx6's id) and differs only in the 32-byte seed II derived it from.
    let (p_reg, chain) =
        consent(&pic, ii, anchor, &format!("{PUBLIC_URL}/mcp"), &sign_in.registration_key, DAY)
            .await;
    assert_eq!(p_reg.len(), p_user.len(), "both roots are II canister-signature keys");
    let seed_at = p_reg.len() - 32;
    assert!(p_user[..seed_at].ends_with(ii.as_slice()), "II's id comes right before the seed");
    assert_eq!(p_reg[..seed_at], p_user[..seed_at], "the roots differ only in their seed");
    assert_ne!(p_reg, p_user, "a consent and a login have different roots");
    let resp = server.send(sign_in.redeem(&chain)).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "the consented redeem of the same connect: {body}");
    let redirect = body["redirect"].as_str().expect("a redirect");
    assert!(
        param(redirect, "code").is_some_and(|code| code.starts_with("imcp2_ac1.")),
        "a sealed code"
    );
    let stored = canister.status(&pic).await;
    assert_eq!((stored.counters.opened, stored.sessions), (1, 1), "the consent stored one session");
    let opened_by_a = stored.callers.iter().find(|caller| caller.caller == a).map(|c| c.opened);
    assert_eq!(opened_by_a, Some(1), "A's one put_session is the consented one");

    server.server.shutdown();
    pic.drop().await;
}

// ---- 5. Idle purge -----------------------------------------------------------------

/// The lead the idle-purge test leaves itself: how long before the idle
/// deadline its instance catches up with the wall clock (less the few seconds
/// its own steps take), for the node to connect and mirror the session while
/// it is still live. The clock then jumps past the deadline, so it runs at
/// most this far ahead of the wall clock, well within what the node's agent
/// tolerates (see "Two clocks").
const IDLE_LEAD: Duration = Duration::from_secs(45);

/// Lowering the idle timeout to its minimum (one hour) purges a session idle
/// since, from the canister's own timer, once `floor + idle + granularity +
/// 300 s` has passed and not before; and a node that mirrored the session
/// applies the tombstone from a replicated fetch and stops serving it.
///
/// The instance runs that hour and more in the past at first (see "Two
/// clocks" in the module docs): the session is stored and the idle timeout
/// lowered then, the clock is moved on with ticks to just short of the wall
/// clock (the timer runs and keeps the session), and the instance goes live,
/// where the node connects and mirrors the session; then the clock moves past
/// the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_session_is_purged_and_a_node_applies_the_tombstone() {
    let Some(artifacts) =
        Artifacts::load("an_idle_session_is_purged_and_a_node_applies_the_tombstone", false)
    else {
        return;
    };
    let idle = MIN_IDLE_TIMEOUT;
    let span = Duration::from_secs(idle_deadline(0, 0, idle));
    // Built and installed well in the past, so its setup, however slow, is
    // not taken out of the lead.
    let mut pic = node_instance(SystemTime::now() - span - Duration::from_secs(3_600)).await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    let keys = keyring();
    canister.publish_key_check(&pic, &keys, 1).await;
    // The install's timer run completes before the clock jumps.
    tick_until(&pic, &canister, "the first timer run", 20, |s| s.last_purge_at > 0).await;
    for _ in 0..5 {
        pic.tick().await;
    }

    // The session is stored, and the idle timeout lowered, one span (less the
    // lead) before the wall clock's now.
    pic.set_time((SystemTime::now() - span + IDLE_LEAD).into()).await;
    pic.tick().await;
    let mut session = SealedSession::new(&keys, &test_ns(), ic_now_ns(&pic).await, DAY);
    canister.put(&pic, a, session.put.clone()).await;
    let record = canister.consume(&pic, a, session.consume.clone()).await;
    session.token.consumed_at_s = record.consumed_at.expect("consumed");

    // Lowering the idle timeout raises the floor to now: the session's idle
    // deadline is a full timeout (plus granularity and slack) away. A short
    // purge interval, so the timer notices the deadline within seconds.
    let config = canister
        .configure(
            &pic,
            ConfigPatch {
                idle_timeout_secs: Some(idle),
                purge_interval_secs: Some(10),
                ..ConfigPatch::default()
            },
        )
        .await;
    assert_eq!((config.idle_timeout_secs, config.purge_interval_secs), (idle, 10));
    let floor = canister.status(&pic).await.idle_floor_at;
    assert!(floor >= record.last_active_at, "the floor is now");
    let deadline = idle_deadline(record.last_active_at, floor, idle);
    eprintln!("idle floor {floor}, deadline {deadline} (+{} s)", deadline - floor);
    // The run the update scheduled completes before the clock jumps.
    for _ in 0..5 {
        pic.tick().await;
    }

    // Move the canister's clock on to just short of the wall clock, with
    // ticks: the timer runs and finds nothing idle yet.
    let wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).expect("after 1970");
    let behind = wall.as_secs().saturating_sub(ic_now_s(&pic).await + 2);
    pic.advance_time(Duration::from_secs(behind)).await;
    let now = ic_now_s(&pic).await;
    assert!(now < deadline, "the instance caught up past the deadline: lead too short");
    let ran = tick_until(&pic, &canister, "a timer run near the deadline", 20, |s| {
        s.last_purge_at >= now
    })
    .await;
    assert_eq!(
        (ran.counters.idle_purged, ran.sessions),
        (0, 1),
        "nothing is idle before the deadline"
    );

    // Live: node A connects and mirrors the session while it is still live.
    let gateway = pic.make_live(None).await;
    let node_a = node(&gateway, canister.id, &keys, SEED_A, "node-a").await;
    wait_for("node A serving with the session mirrored", WAIT, || {
        let status = node_a.shared.status();
        serving(&status) && status.mirrored_records == 1
    })
    .await;
    let mirrored_at = ic_now_s(&pic).await;
    assert!(mirrored_at < deadline, "node A mirrored the session only after its deadline");
    let status = node_a.shared.status();
    assert_eq!((status.idle_timeout_secs, status.idle_floor_at), (Some(idle), Some(floor)));
    assert!(status.touches_effective, "an hour's idle timeout makes activity reports matter");
    eprintln!("node A mirrored the session {} s before its deadline", deadline - mirrored_at);

    // The canister's clock moves past the deadline (a little ahead of the
    // wall clock, which the node's agent tolerates); the timer turns the
    // session into a tombstone.
    pic.advance_time(Duration::from_secs((deadline + 1).saturating_sub(ic_now_s(&pic).await)))
        .await;
    let purged =
        wait_status(&pic, &canister, "the idle purge", WAIT, |s| s.counters.idle_purged == 1).await;
    assert_eq!((purged.sessions, purged.tombstones), (0, 1));
    match canister.lookup(&pic, a, &[&session.key]).await.as_slice() {
        [Lookup::Deleted(tombstone)] => {
            assert_eq!(tombstone.reason, REASON_IDLE);
            assert!(tombstone.deleted_at >= deadline, "purged early: {tombstone:?}");
            assert!(tombstone.seq > record.seq);
        }
        other => panic!("an idle tombstone: {other:?}"),
    }

    // Node A's replicated fetch applies it: the session is gone for good.
    wait_for("node A to apply the tombstone", WAIT, || {
        let status = node_a.shared.status();
        status.mirrored_records == 0 && status.final_tombstones == 1
    })
    .await;
    assert!(
        matches!(resolve(&node_a, &session.token).await, Resolution::Gone(_)),
        "a purged session is refused (401)"
    );
    pic.drop().await;
}

// ---- 6. Purge at scale -------------------------------------------------------------

/// How many sessions the scale test stores, and how many of them it consumes.
const SCALE_SESSIONS: usize = 10_000;
const SCALE_CONSUMED: usize = 1_000;
/// Ingress messages submitted before they are awaited: PocketIC executes a
/// whole batch in a few rounds.
const SUBMIT_BATCH: usize = 500;
/// The ceiling the test holds each purge message to: an eighth of the 40
/// billion instructions an update (or timer) message may run.
const PURGE_INSTRUCTION_CEILING: u64 = 5_000_000_000;

/// Call `name` once per argument as `caller`; the decoded replies. Submitted
/// in batches and then awaited, so PocketIC executes each batch in a few
/// rounds. Sequentially: PocketIC serializes the operations of an instance,
/// and concurrent requests only make its client back off and retry.
async fn call_many<A, R>(
    pic: &PocketIc,
    canister: &SessionCanister,
    caller: Principal,
    name: &str,
    args: &[A],
) -> Vec<R>
where
    A: CandidType,
    R: CandidType + DeserializeOwned,
{
    let mut replies = Vec::with_capacity(args.len());
    for batch in args.chunks(SUBMIT_BATCH) {
        let mut submitted = Vec::with_capacity(batch.len());
        for arg in batch {
            let payload = Encode!(arg).expect("encode");
            submitted
                .push(pic.submit_call(canister.id, caller, name, payload).await.expect("submit"));
        }
        for message in submitted {
            let bytes = pic.await_call(message).await.expect("executed");
            replies.push(Decode!(&bytes, R).expect("decode the reply"));
        }
    }
    replies
}

/// One purge run's log line: `purge: N processed, more due: B, I instructions`.
fn parse_purge_line(line: &str) -> Option<(u64, bool, u64)> {
    let rest = line.strip_prefix("purge: ")?;
    let mut parts = rest.split(", ");
    let processed = parts.next()?.strip_suffix(" processed")?.parse().ok()?;
    let more = parts.next()?.strip_prefix("more due: ")?.parse().ok()?;
    let instructions = parts.next()?.strip_suffix(" instructions")?.parse().ok()?;
    Some((processed, more, instructions))
}

/// A backlog of 10 000 sessions (abandoned sign-ins and expired grants)
/// drains over several timer runs of at most `purge_batch` removals each,
/// every one of them far below the instruction limit, as the canister's own
/// log lines show; then the status reports no backlog.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_thousand_sessions_are_purged_in_bounded_runs() {
    let Some(artifacts) =
        Artifacts::load("ten_thousand_sessions_are_purged_in_bounded_runs", false)
    else {
        return;
    };
    let pic = canister_only_instance().await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    let installed =
        tick_until(&pic, &canister, "the first timer run", 20, |s| s.last_purge_at > 0).await;
    let batch = u64::from(installed.config.purge_batch);
    let (_, mut log_from) = canister.log_lines(&pic, 0).await;

    // Store them: most never consumed (abandoned sign-ins), some consumed
    // with grants that run out first. Several namespaces, as several servers
    // would.
    let started = Instant::now();
    let now = ic_now_s(&pic).await;
    let sessions: Vec<OpaqueSession> = (0..SCALE_SESSIONS)
        .map(|i| {
            let ns = [u8::try_from(i % 4).expect("a small index"); 16];
            let grant = if i < SCALE_CONSUMED { now + 300 } else { now + 86_400 };
            OpaqueSession::new(ns, grant)
        })
        .collect();
    let puts: Vec<PutSessionArg> = sessions.iter().map(|s| s.put.clone()).collect();
    let stored: Vec<PutSessionResult> =
        call_many(&pic, &canister, a, method::PUT_SESSION, &puts).await;
    assert!(stored.iter().all(Result::is_ok), "every put accepted");
    let consumes: Vec<ConsumeCodeArg> =
        sessions[..SCALE_CONSUMED].iter().map(|s| s.consume.clone()).collect();
    let consumed: Vec<ConsumeCodeResult> =
        call_many(&pic, &canister, a, method::CONSUME_CODE, &consumes).await;
    assert!(consumed.iter().all(Result::is_ok), "every consume accepted");
    let full = canister.status(&pic).await;
    assert_eq!(full.sessions, SCALE_SESSIONS as u64);
    eprintln!("stored {SCALE_SESSIONS} sessions in {:?}", started.elapsed());

    // Past both the abandon window and the short grants, the timer drains
    // the backlog in back-to-back runs.
    pic.advance_time(Duration::from_secs(ABANDON_AFTER + 60)).await;
    // One round, so queries see the new time; the timer's run takes several.
    pic.tick().await;
    let overdue = canister.status(&pic).await;
    assert!(overdue.purge_backlog_secs > 0, "a backlog is due: {overdue:?}");
    let started = Instant::now();
    let mut runs = Vec::new();
    for _ in 0..400 {
        pic.tick().await;
        let (lines, next) = canister.log_lines(&pic, log_from).await;
        log_from = next;
        runs.extend(lines.iter().filter_map(|line| parse_purge_line(line)));
        if canister.status(&pic).await.sessions == 0 {
            break;
        }
    }
    let drained = canister.status(&pic).await;
    eprintln!("drained in {:?}: {runs:?}", started.elapsed());
    assert_eq!((drained.sessions, drained.tombstones, drained.purge_backlog_secs), (0, 0, 0));
    assert_eq!(drained.counters.abandoned, (SCALE_SESSIONS - SCALE_CONSUMED) as u64);
    assert_eq!(drained.counters.expired, SCALE_CONSUMED as u64);

    let processed: u64 = runs.iter().map(|(processed, _, _)| processed).sum();
    assert_eq!(processed, SCALE_SESSIONS as u64, "every removal logged: {runs:?}");
    assert!(
        runs.len() as u64 >= (SCALE_SESSIONS as u64).div_ceil(batch),
        "at most purge_batch ({batch}) per run: {runs:?}"
    );
    assert!(runs.iter().all(|(processed, _, _)| *processed <= batch), "{runs:?}");
    assert!(runs[..runs.len() - 1].iter().all(|(_, more, _)| *more), "{runs:?}");
    assert!(!runs[runs.len() - 1].1, "the last run leaves nothing due: {runs:?}");
    let most = runs.iter().map(|(_, _, instructions)| *instructions).max().unwrap_or(0);
    assert!(
        most < PURGE_INSTRUCTION_CEILING,
        "a purge run used {most} instructions (ceiling {PURGE_INSTRUCTION_CEILING})"
    );
    eprintln!("{} runs, at most {most} instructions per run", runs.len());
    pic.drop().await;
}

// ---- 7. Stop and start -------------------------------------------------------------

/// A stopped canister (an upgrade window, an operator's stop): a node's calls
/// fail as "unavailable", its mirrored sessions still serve, a session it
/// cannot check is 503 (never 401), and it stays ready; once the canister is
/// started, its calls work again and an unknown session is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_canister_leaves_a_node_unavailable_not_broken() {
    let Some(artifacts) =
        Artifacts::load("a_stopped_canister_leaves_a_node_unavailable_not_broken", false)
    else {
        return;
    };
    let mut pic = node_instance(SystemTime::now()).await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    let keys = keyring();
    canister.publish_key_check(&pic, &keys, 1).await;
    let gateway = pic.make_live(None).await;
    let node_a = node(&gateway, canister.id, &keys, SEED_A, "node-a").await;
    wait_for("node A serving", WAIT, || serving(&node_a.shared.status())).await;
    let mirrored = test_support::grant(&node_a, DAY).await;
    wait_for("node A to mirror its session", WAIT, || node_a.shared.status().mirrored_records == 1)
        .await;

    pic.stop_canister(canister.id, Some(controller())).await.expect("stop the canister");
    eprintln!("stopped {}", canister.id);

    // Calls fail as unavailable, without a panic. (The code is for no stored
    // session: the call fails before the canister could say so.)
    let pending = OpaqueSession::new(node_a.ns, 0);
    match node_a.shared.consume_code(pending.consume.clone()).await {
        Err(err) => assert_eq!(err.label(), "reject", "the system's reject: {err:?}"),
        Ok(reply) => panic!("a stopped canister answered: {reply:?}"),
    }
    assert!(node_a.shared.find_record(&random::<32>()).await.is_none());
    // A mirrored session still serves; one this node cannot check is 503.
    assert!(matches!(resolve(&node_a, &mirrored.token).await, Resolution::Ready(_)));
    assert_eq!(
        resolve(&node_a, &unknown_token()).await,
        Resolution::Unavailable("reject"),
        "an unmirrored session is unavailable (503), not decided"
    );
    // The node stays ready (a load balancer must not drain every node at once)
    // while its loop keeps failing.
    for _ in 0..20 {
        let status = node_a.shared.status();
        assert!(status.ready && status.loop_running, "{status:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pic.start_canister(canister.id, Some(controller())).await.expect("start the canister");
    eprintln!("started {}", canister.id);

    // Calls work again: a new session is stored and consumed, an unknown
    // session is now an authoritative absence (401), and the loop catches up.
    let restarted = test_support::grant(&node_a, DAY).await;
    assert!(restarted.record.seq > mirrored.record.seq);
    assert!(matches!(resolve(&node_a, &unknown_token()).await, Resolution::Gone(_)));
    wait_for("node A to mirror the new session", WAIT, || {
        let status = node_a.shared.status();
        status.mirrored_records == 2 && status.up && status.ready
    })
    .await;
    pic.drop().await;
}

// ---- 8. Snapshot load --------------------------------------------------------------

/// A snapshot load, disaster recovery: the runbook's
/// `admin_update_config(record {})` runs the timer, whose canister-history
/// probe sees the load and moves the epoch; the loaded state has the session
/// stored before the snapshot and not the one after; a node's replicated fetch
/// sees the new epoch and resyncs its mirror to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_load_moves_the_epoch_and_a_node_resyncs() {
    let Some(artifacts) =
        Artifacts::load("a_snapshot_load_moves_the_epoch_and_a_node_resyncs", false)
    else {
        return;
    };
    let mut pic = node_instance(SystemTime::now()).await;
    let a = node_principal(SEED_A);
    let canister = SessionCanister::install(
        &pic,
        &artifacts.session_wasm,
        ConfigPatch { authorized: Some(vec![a]), ..ConfigPatch::default() },
    )
    .await;
    let keys = keyring();
    canister.publish_key_check(&pic, &keys, 1).await;
    let gateway = pic.make_live(None).await;
    let node_a = node(&gateway, canister.id, &keys, SEED_A, "node-a").await;
    wait_for("node A serving", WAIT, || serving(&node_a.shared.status())).await;

    // X, then the snapshot, then Y.
    let x: Granted = test_support::grant(&node_a, DAY).await;
    let snapshot = pic
        .take_canister_snapshot(canister.id, Some(controller()), None)
        .await
        .expect("take a canister snapshot");
    let y: Granted = test_support::grant(&node_a, DAY).await;
    wait_for("node A to mirror X and Y", WAIT, || node_a.shared.status().mirrored_records == 2)
        .await;
    let before = canister.status(&pic).await;
    let epoch_before = node_a.shared.status().epoch.expect("an epoch");
    assert_eq!(epoch_before, before.epoch);

    // Stop, load, start, then the runbook's empty config update.
    pic.stop_canister(canister.id, Some(controller())).await.expect("stop");
    pic.load_canister_snapshot(canister.id, Some(controller()), snapshot.id.clone())
        .await
        .expect("load the snapshot");
    pic.start_canister(canister.id, Some(controller())).await.expect("start");
    let loaded_at = ic_now_s(&pic).await;
    canister.configure(&pic, ConfigPatch::default()).await;
    let restored = wait_status(&pic, &canister, "the restore check", WAIT, |s| {
        s.counters.restores_detected == 1
    })
    .await;
    assert!(
        restored.epoch > epoch_before,
        "the epoch moves: {} -> {}",
        epoch_before,
        restored.epoch
    );
    assert!(restored.idle_floor_at >= loaded_at, "the idle floor rises to the load");
    eprintln!("snapshot load detected: epoch {epoch_before} -> {}", restored.epoch);
    let lookups = canister.lookup(&pic, a, &[&x.key, &y.key]).await;
    assert!(matches!(&lookups[0], Lookup::Live(r) if r.key == x.key.to_vec()), "{:?}", lookups[0]);
    assert_eq!(lookups[1], Lookup::Absent, "the session stored after the snapshot is gone");

    // The node's replicated fetch sees the new epoch and rebuilds its mirror.
    wait_for("node A to resync", WAIT, || {
        let status = node_a.shared.status();
        status.resyncs == 1
            && status.epoch == Some(restored.epoch)
            && status.synced
            && status.mirrored_records == 1
    })
    .await;
    assert!(matches!(resolve(&node_a, &x.token).await, Resolution::Ready(_)), "X survives");
    assert!(matches!(resolve(&node_a, &y.token).await, Resolution::Gone(_)), "Y re-authorizes");
    assert!(node_a.shared.ready());
    pic.drop().await;
}
