//! Fixtures for the tests of the shared-session engine and of the flows built
//! on it (test builds only).
//!
//! - [`TestCluster`]: one [`MemoryCanister`], one [`MockClock`] and
//!   [`SealingKeys`] shared by `n` nodes, each a [`TestNode`]: a
//!   [`SharedSessions`] over the canister, calling as its own principal, with
//!   one attached server (namespace [`ISSUER`]'s, an `Identities` in `Refuse`
//!   mode). Nothing runs on its own: tests call the engine's steps
//!   (`fetch_key_checks`, `poll_once`, `replicated_fetch`, ...) or
//!   [`TestCluster::start`], which does a node's startup.
//! - [`grant`] (and its halves [`put`] and [`consume`]): a session granted end
//!   to end as redeem and token would (the record sealed under the sealing
//!   kid, `put_session`, `consume_code`), returning its key, sid, S, the
//!   canister's record and the token claims a client would present.
//!   [`connect`] stops before the put, for tests where the put may fail.
//! - [`exchange_token`]: design record §7's token step through the node's exchange
//!   cache (consume, open, mirror, adopt, seal the token), as the engine
//!   expects the OAuth flow to run it.
//! - [`AutoPacer`]: a pacer whose sleeps complete at once, moving the shared
//!   clock to their end.
//!
//! **Choosing a pacer.** [`Pacing::Auto`] makes every paced retry (put
//! retries, read-through pauses) run instantly. It must not drive the token
//! exchange's deadline: `ExchangeCache` races each attempt against a pacer
//! sleep until the deadline, which an auto pacer completes at once. Use
//! [`Pacing::Manual`] for tests that exchange codes through the cache whose
//! attempts can fail, and advance [`TestCluster::manual`] by hand.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use candid::Principal;
use imcp2_core::identities::{Identities, IiInstance, MissingSession, SessionOrigin};
use imcp2_session_api::{ConfigPatch, ConsumeCodeArg, PutSessionArg, SessionRecord};
use zeroize::Zeroizing;

use super::backend::Backend;
use super::clock::{Clock, MockClock};
use super::codec::{RecordPayload, TokenPayload};
use super::exchange::{Attempt, ExchangeOutcome, ExchangeUnavailable, ManualPacer, Pacer, Refusal};
use super::keys::{
    self, at_bind, code_lock, code_proof, exchange_id, format_sid, put_op, record_key, s_seed,
    SealingKeys,
};
use super::memory_canister::{test_principal, MemoryCanister};
use super::mirror::UpsertRefused;
use super::seal::{Nonce, OpenError, Purpose};
use super::sessions::{
    AdoptFailure, Attachment, SealFailure, SharedSessions, SharedSessionsConfig,
};
use super::test_vectors;

/// The issuer every test node serves: one namespace, shared by all nodes, as
/// interchangeable backends of one deployment are.
pub(crate) const ISSUER: &str = "https://mcp.shared.test/mcp";

/// An agent that points nowhere: building it makes no call, and the engine's
/// tests never use it (they call a `MemoryCanister`).
pub(crate) fn test_agent() -> crate::Agent {
    crate::Agent::builder().with_url("http://127.0.0.1:1").build().expect("test agent")
}

/// The namespace of [`ISSUER`] under the test II canister.
pub(crate) fn test_ns() -> [u8; 16] {
    keys::ns(&test_vectors::II_CANISTER, ISSUER)
}

/// A server's session cache as shared mode builds it: `Refuse` on a miss,
/// capped at `cap`.
pub(crate) fn test_identities(cap: usize) -> Identities {
    let instance = IiInstance {
        name: "test",
        ii_url: "https://ii.test".into(),
        ii_canister: Principal::from_slice(&test_vectors::II_CANISTER),
    };
    Identities::new(instance, "https://mcp.shared.test".into(), test_agent())
        .with_missing_session(MissingSession::Refuse)
        .with_session_cap(cap)
}

/// A [`Pacer`] whose sleeps end at once, moving `clock` (and every clone) to
/// their end. See the [module docs](self) for when not to use it.
pub(crate) struct AutoPacer {
    clock: MockClock,
    origin_ns: u64,
}

impl AutoPacer {
    /// A pacer whose origin is `clock`'s current time.
    pub(crate) fn new(clock: MockClock) -> Self {
        let origin_ns = clock.now_ns();
        Self { clock, origin_ns }
    }
}

impl Pacer for AutoPacer {
    fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.clock.now_ns().saturating_sub(self.origin_ns))
    }

    fn sleep_until(&self, at: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let now = self.elapsed();
        if at > now {
            self.clock.advance(at - now);
        }
        Box::pin(std::future::ready(()))
    }
}

/// How a cluster's nodes pace their retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pacing {
    /// [`AutoPacer`]: retries run instantly.
    Auto,
    /// One [`ManualPacer`] for every node, advanced by the test.
    Manual,
}

/// How to build a [`TestCluster`].
pub(crate) struct ClusterSpec {
    /// How many nodes (principals `test_principal(1..=n)`).
    pub(crate) nodes: usize,
    pub(crate) pacing: Pacing,
    /// The cap of each node's session cache.
    pub(crate) adopted_cap: usize,
    /// Nodes (by index) the canister does not authorize.
    pub(crate) unauthorized: Vec<usize>,
    /// A keyring per node index, instead of the cluster's (whose key checks
    /// the canister publishes).
    pub(crate) node_keys: Vec<(usize, SealingKeys)>,
    /// Applied to each node's configuration.
    pub(crate) configure: fn(&mut SharedSessionsConfig),
}

impl Default for ClusterSpec {
    fn default() -> Self {
        Self {
            nodes: 1,
            pacing: Pacing::Auto,
            adopted_cap: 1_000,
            unauthorized: Vec::new(),
            node_keys: Vec::new(),
            configure: |_| {},
        }
    }
}

/// One node of a [`TestCluster`].
pub(crate) struct TestNode {
    /// The identity it calls the canister as.
    pub(crate) principal: Principal,
    pub(crate) shared: SharedSessions,
    /// The session cache of its one attached server.
    pub(crate) ids: Identities,
    /// That server's namespace ([`test_ns`]).
    pub(crate) ns: [u8; 16],
    /// That server's attachment (label `node-{index}`).
    pub(crate) attachment: Attachment,
}

/// Nodes sharing one in-process canister and one mock clock. See the
/// [module docs](self).
pub(crate) struct TestCluster {
    pub(crate) clock: MockClock,
    /// The keyring whose key checks the canister publishes (`1:K1,2:K2`).
    pub(crate) keys: SealingKeys,
    pub(crate) canister: MemoryCanister,
    /// The nodes' pacer under [`Pacing::Manual`].
    pub(crate) manual: Option<Arc<ManualPacer>>,
    pub(crate) nodes: Vec<TestNode>,
}

impl TestCluster {
    /// `n` authorized nodes with the default spec.
    pub(crate) fn new(n: usize) -> Self {
        Self::with_spec(ClusterSpec { nodes: n, ..ClusterSpec::default() })
    }

    /// A cluster built as `spec` says.
    pub(crate) fn with_spec(spec: ClusterSpec) -> Self {
        let clock = MockClock::new();
        let keys = test_vectors::keys();
        let principals: Vec<Principal> =
            (0..spec.nodes).map(|i| test_principal(node_byte(i))).collect();
        let authorized: Vec<Principal> = principals
            .iter()
            .enumerate()
            .filter(|(i, _)| !spec.unauthorized.contains(i))
            .map(|(_, p)| *p)
            .collect();
        let canister = MemoryCanister::new(
            &clock,
            ConfigPatch { authorized: Some(authorized), ..ConfigPatch::default() },
            test_principal(0xC0),
        );
        canister.publish_key_checks(&keys);
        let manual =
            (spec.pacing == Pacing::Manual).then(|| Arc::new(ManualPacer::new(clock.clone())));
        let nodes = principals
            .iter()
            .enumerate()
            .map(|(i, principal)| {
                let node_keys = spec
                    .node_keys
                    .iter()
                    .find(|(index, _)| *index == i)
                    .map_or_else(|| keys.clone(), |(_, k)| k.clone());
                let mut cfg =
                    SharedSessionsConfig::new(test_agent(), test_principal(0xCA), node_keys);
                cfg.adopted_cap = spec.adopted_cap;
                (spec.configure)(&mut cfg);
                let pacer: Arc<dyn Pacer> = match &manual {
                    Some(manual) => manual.clone(),
                    None => Arc::new(AutoPacer::new(clock.clone())),
                };
                let shared = SharedSessions::with_backend(
                    cfg,
                    Backend::memory(&canister, *principal),
                    Arc::new(clock.clone()),
                    pacer,
                );
                let ids = test_identities(spec.adopted_cap);
                let ns = test_ns();
                let attachment = shared.attach(ns, ids.clone(), &format!("node-{i}"));
                TestNode { principal: *principal, shared, ids, ns, attachment }
            })
            .collect();
        Self { clock, keys, canister, manual, nodes }
    }

    /// Node `i`.
    pub(crate) fn node(&self, i: usize) -> &TestNode {
        &self.nodes[i]
    }

    /// Every node's startup, done by hand: the key checks, then the full
    /// replicated fetch. Panics if a node cannot start.
    pub(crate) async fn start(&self) {
        for i in 0..self.nodes.len() {
            self.start_node(i).await;
        }
    }

    /// Node `i`'s startup. Panics if it cannot start.
    pub(crate) async fn start_node(&self, i: usize) {
        let inner = self.nodes[i].shared.inner();
        inner.fetch_key_checks().await.expect("startup: key checks");
        inner.replicated_fetch().await.expect("startup: replicated fetch");
    }
}

/// The principal byte of node `i` (1-based, so no node is the controller).
fn node_byte(i: usize) -> u8 {
    u8::try_from(i + 1).expect("at most 255 nodes")
}

/// A session granted end to end, with what each side of the protocol holds.
pub(crate) struct Granted {
    /// The record key.
    pub(crate) key: [u8; 32],
    pub(crate) ns: [u8; 16],
    /// `sess-{uuid}`.
    pub(crate) sid: String,
    pub(crate) sid_uuid: [u8; 16],
    /// The session key seed S.
    pub(crate) s_seed: Zeroizing<[u8; 32]>,
    /// The connect secret S was derived from.
    pub(crate) connect_secret: Zeroizing<[u8; 32]>,
    /// The claims of the access token the exchange would issue (`consumed_at_s`
    /// is 0 until [`consume`]).
    pub(crate) token: TokenPayload,
    /// The canister's record, as the last call returned it.
    pub(crate) record: SessionRecord,
}

/// [`put`] then [`consume`], on `node`: a session granted for `grant` from
/// now, as a token exchange leaves it (consumed, in the change feed). The node
/// must have fetched the key checks.
pub(crate) async fn grant(node: &TestNode, grant: Duration) -> Granted {
    let granted = put(node, grant).await;
    consume(node, granted).await
}

/// A redeem's half of [`grant`]: a fresh connect's record, sealed under the
/// node's sealing kid and stored with `put_session` (unconsumed, so not yet in
/// the feed). The grant expiry is sealed in nanoseconds and stored in whole
/// seconds, as redeem does.
pub(crate) async fn put(node: &TestNode, grant: Duration) -> Granted {
    let (connect, arg) = connect(node, grant).expect("a sealing kid (start the node first)");
    let record = node.shared.put_session(arg).await.expect("put_session");
    Granted { record, ..connect }
}

/// A fresh connect on `node` up to its `put_session`: what [`put`] stores,
/// and the argument to store it with. `Err` when the node may seal nothing.
/// The returned [`Granted`]'s `record` is a placeholder until the put.
pub(crate) fn connect(
    node: &TestNode,
    grant: Duration,
) -> Result<(Granted, PutSessionArg), SealFailure> {
    let sid_uuid = *uuid::Uuid::new_v4().as_bytes();
    let mut connect_secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut connect_secret[..]).expect("randomness");
    let s = s_seed(&connect_secret);
    let now_ns = node.shared.clock().now_ns();
    let grant_exp_ns = now_ns.saturating_add(u64::try_from(grant.as_nanos()).unwrap_or(u64::MAX));
    let payload = RecordPayload {
        sid_uuid,
        s_seed: s.clone(),
        grant_exp_ns,
        read_only: Some(false),
        created_ns: now_ns,
    };
    let key = record_key(&node.ns, &sid_uuid);
    let sealed = node.shared.seal(Purpose::Record, &key, &payload.encode(), Nonce::Random)?;
    let arg = PutSessionArg {
        key: key.to_vec(),
        op_id: put_op(&connect_secret).to_vec(),
        grant_expires_at: grant_exp_ns / 1_000_000_000,
        sealed,
        code_lock: code_lock(&code_proof(&s)).to_vec(),
    };
    let token = TokenPayload { sid_uuid, grant_exp_ns, consumed_at_s: 0, at_bind: at_bind(&s) };
    let connect = Granted {
        key,
        ns: node.ns,
        sid: format_sid(&sid_uuid),
        sid_uuid,
        s_seed: s,
        connect_secret,
        token,
        record: SessionRecord {
            key: key.to_vec(),
            seq: 0,
            op_id: arg.op_id.clone(),
            created_at: now_ns / 1_000_000_000,
            grant_expires_at: arg.grant_expires_at,
            last_active_at: now_ns / 1_000_000_000,
            consumed_at: None,
            sealed: arg.sealed.clone(),
        },
    };
    Ok((connect, arg))
}

/// The token step (design record §7) on `node`, for `pending`'s code (one code per
/// session: its `code_id` is the session's uuid), through the node's exchange
/// cache: each attempt takes the mirror's generation, calls `consume_code`,
/// then opens the canister's record, mirrors it, adopts it as opened and
/// seals the access token. A canister refusal is a definite `invalid_grant`;
/// no answer, an unexpected error, a full session cache or a record this node
/// cannot open now is transient (503). The flow's own implementation may
/// differ in detail; this is the engine's contract for it.
///
/// Under [`Pacing::Auto`] use it only where every attempt fails before
/// reaching the canister (an outage staged with `set_down`, `set_frozen` or
/// `fail_next`): an attempt that waits for the canister's thread would lose
/// the race against the deadline, which an auto pacer ends at once.
pub(crate) async fn exchange_token(
    node: &TestNode,
    pending: &Granted,
) -> Result<ExchangeOutcome, ExchangeUnavailable> {
    let arg = ConsumeCodeArg {
        key: pending.key.to_vec(),
        exchange_id: exchange_id(&pending.sid_uuid, "test-verifier").to_vec(),
        code_proof: code_proof(&pending.s_seed).to_vec(),
    };
    let shared = &node.shared;
    let attempt = || {
        let arg = arg.clone();
        async move {
            let since = shared.mirror_generation();
            let record = match shared.consume_code(arg).await {
                Err(err) => return Attempt::Transient(err.label()),
                Ok(Err(err)) => {
                    return match Refusal::from_consume_error(&err) {
                        Some(refusal) => Attempt::Definite(ExchangeOutcome::Refused(refusal)),
                        None => Attempt::Transient("canister_error"),
                    }
                }
                Ok(Ok(record)) => record,
            };
            let Some(consumed_at) = record.consumed_at else {
                return Attempt::Transient("malformed_reply");
            };
            let opened = match shared.open_record(&pending.key, &record.sealed) {
                Ok(opened) => opened,
                Err(OpenError::Invalid(_)) => {
                    return Attempt::Definite(ExchangeOutcome::Refused(Refusal::SessionEnded))
                }
                Err(OpenError::Unavailable(reason)) => return Attempt::Transient(reason),
            };
            if shared.mirror_consumed(since, &record, &opened) == Err(UpsertRefused::Deleted) {
                return Attempt::Definite(ExchangeOutcome::Refused(Refusal::SessionEnded));
            }
            match shared.adopt(&node.ids, &node.ns, &opened, SessionOrigin::Opened).await {
                Ok(_) => {}
                Err(AdoptFailure::Gone) => {
                    return Attempt::Definite(ExchangeOutcome::Refused(Refusal::SessionEnded))
                }
                Err(AdoptFailure::AtCapacity) => return Attempt::Transient("at_capacity"),
                Err(AdoptFailure::Resynced) => return Attempt::Transient("resync"),
            }
            match shared.seal_access_token(&node.ns, &opened, consumed_at) {
                Ok(access_token) => {
                    let expires_in = (opened.grant_exp_ns / 1_000_000_000)
                        .saturating_sub(shared.clock().now_s());
                    Attempt::Definite(ExchangeOutcome::Token { access_token, expires_in })
                }
                Err(failure) => Attempt::Transient(failure.label()),
            }
        }
    };
    shared.exchange().exchange(pending.sid_uuid, attempt).await
}

/// A token exchange's half of [`grant`]: `consume_code` with the code proof
/// of S, on `node`.
pub(crate) async fn consume(node: &TestNode, granted: Granted) -> Granted {
    let arg = ConsumeCodeArg {
        key: granted.key.to_vec(),
        exchange_id: exchange_id(&granted.sid_uuid, "test-verifier").to_vec(),
        code_proof: code_proof(&granted.s_seed).to_vec(),
    };
    let record = node
        .shared
        .consume_code(arg)
        .await
        .expect("consume_code: a call error")
        .expect("consume_code: a canister error");
    let consumed_at_s = record.consumed_at.expect("a consumed record");
    Granted { token: TokenPayload { consumed_at_s, ..granted.token }, record, ..granted }
}

/// The text exposition of `registry`.
pub(crate) fn gather(registry: &prometheus::Registry) -> String {
    let mut text = String::new();
    prometheus::TextEncoder::new()
        .encode_utf8(&registry.gather(), &mut text)
        .expect("text encoding");
    text
}

/// The value of the sample `series` (its name and labels, exactly as
/// exposed) in `text`.
pub(crate) fn metric_value(text: &str, series: &str) -> Option<f64> {
    text.lines().find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}
