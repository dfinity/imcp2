//! The plan's failure matrix (§5, "Failure matrix"), row by row, at the
//! engine level (test builds only).
//!
//! Each test stages one row's condition on a [`TestCluster`] and checks what
//! the engine gives each column's step of the OAuth flow:
//!
//! - **register / authorize**: whether anything may be sealed (a connect
//!   cookie under the sealing kid);
//! - **redeem**: `put_session`, retried for its window;
//! - **token**: design record §7's token step through the exchange cache
//!   ([`exchange_token`]), or its parts;
//! - **`/mcp`, mirrored / not mirrored**: `resolve` of a session this node
//!   holds in its mirror, and of one it must read through.
//!
//! Plus readiness and `up`. The rule under every row (design record D5): only an
//! authoritative fact yields Invalid or Gone (401); everything else is
//! Unavailable (503), after which a client retries rather than re-authorizing.

use std::time::Duration;

use imcp2_core::identities::SessionOrigin;
use imcp2_session_api::{ConfigPatch, ConsumeCodeArg, Lookup, Match, PurgeFilter, Tombstone};

use super::backend::{method, CallError};
use super::clock::Clock;
use super::codec::TokenPayload;
use super::exchange::{ExchangeUnavailable, Refusal};
use super::keys::{code_proof, exchange_id, SealingKeys};
use super::memory_canister::QueryReply;
use super::metrics::CallMode;
use super::resolve::Resolution;
use super::seal::{Nonce, OpenError, Purpose};
use super::sessions::{AdoptFailure, PutFailure, SealFailure};
use super::test_support::{
    connect, consume, exchange_token, grant, put, ClusterSpec, Granted, TestCluster, TestNode,
};
use super::test_vectors;

const HOUR: Duration = Duration::from_secs(3_600);

async fn mcp(node: &TestNode, token: &TokenPayload) -> Resolution {
    node.shared.resolve(&node.ns, token, &node.ids).await
}

fn is_ready(resolution: &Resolution) -> bool {
    matches!(resolution, Resolution::Ready(_))
}

/// Authorize's sealing step: a connect cookie.
fn authorize(node: &TestNode) -> Result<String, SealFailure> {
    node.shared.seal_text(Purpose::Connect, &[7; 32], b"cookie", Nonce::Random)
}

/// Redeem's durable step: a fresh connect's `put_session`.
async fn redeem(node: &TestNode) -> Result<(), PutFailure> {
    let (_, arg) = connect(node, HOUR).map_err(|_| PutFailure::Unavailable("no_seal"))?;
    node.shared.put_session(arg).await.map(drop)
}

// Canister down (unreachable), stopped (every call rejected, an upgrade
// window), or frozen (out of cycles: every call rejected, queries included):
// authorize seals, redeem and token are 503 after their retries (the token
// step within its 8 s), a mirrored session is served, one that is not is
// 503, and the node stays ready (only `up` drops, within 31 s).
#[tokio::test]
async fn canister_down_stopped_or_frozen() {
    for (stopped, frozen) in [(false, false), (true, false), (true, true)] {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let mirrored = grant(a, HOUR).await;
        b.shared.inner().poll_once().await.unwrap();
        let unmirrored = grant(a, HOUR).await;
        let pending = put(a, HOUR).await;
        if frozen {
            cluster.canister.set_frozen(true);
        } else if stopped {
            let stop = CallError::Reject("CanisterReject: canister is stopped".into());
            cluster.canister.fail_next(None, None, u32::MAX, stop);
        } else {
            cluster.canister.set_down(true);
        }
        let reason = if stopped { "reject" } else { "transport" };

        assert!(authorize(b).is_ok());
        assert_eq!(redeem(b).await, Err(PutFailure::Unavailable(reason)));
        let start = cluster.clock.now_ns();
        assert_eq!(exchange_token(b, &pending).await, Err(ExchangeUnavailable { reason }));
        assert!(cluster.clock.now_ns() - start <= 8_000_000_000, "within the deadline");
        assert!(is_ready(&mcp(b, &mirrored.token).await));
        assert_eq!(mcp(b, &unmirrored.token).await, Resolution::Unavailable(reason));
        assert!(b.shared.ready());
        cluster.clock.advance(Duration::from_secs(31));
        let status = b.shared.status();
        assert!(!status.up && status.ready && !status.identity_refused, "{stopped}");

        // Back: the session reads through.
        cluster.canister.clear_faults();
        assert!(is_ready(&mcp(b, &unmirrored.token).await));
    }
}

// A node the canister does not authorize, from the start: it never has a
// sealing kid, is never ready, and refuses every step with 503 (no call for
// `/mcp`). A ready node removed from the allow-list: once the update path
// confirms what its poll said, it is not ready, seals nothing, and serves
// not even its mirrored sessions (it no longer learns deletions); listed
// again, it serves again.
#[tokio::test]
async fn node_not_allow_listed() {
    let spec = ClusterSpec { nodes: 3, unauthorized: vec![2], ..ClusterSpec::default() };
    let cluster = TestCluster::with_spec(spec);
    cluster.start_node(0).await;
    cluster.start_node(1).await;
    let (a, b, stranger) = (cluster.node(0), cluster.node(1), cluster.node(2));
    let session = grant(a, HOUR).await;
    let pending = put(a, HOUR).await;

    stranger.shared.inner().round().await;
    assert!(stranger.shared.status().identity_refused && !stranger.shared.ready());
    assert_eq!(authorize(stranger), Err(SealFailure::IdentityRefused));
    assert!(stranger.shared.sealing_kid().is_none());
    cluster.canister.reset_counters();
    assert_eq!(mcp(stranger, &session.token).await, Resolution::Unavailable("identity_refused"));
    assert_eq!(cluster.canister.total_calls(), 0);
    let (_, arg) = connect(a, HOUR).unwrap();
    assert_eq!(stranger.shared.put_session(arg).await, Err(PutFailure::Unavailable("reject")));
    // 503 (the reject comes from the canister's thread, so under the auto
    // pacer the exchange's deadline may end it first: either way, no token).
    assert!(exchange_token(stranger, &pending).await.is_err());

    // B serves the session from its mirror, then is removed from the list.
    b.shared.inner().poll_once().await.unwrap();
    assert!(is_ready(&mcp(b, &session.token).await));
    let (_, prepared) = connect(b, HOUR).unwrap();
    let only_a = ConfigPatch { authorized: Some(vec![a.principal]), ..ConfigPatch::default() };
    cluster.canister.admin_update_config(only_a).unwrap();
    let inner = b.shared.inner();
    assert!(inner.poll_once().await.is_err());
    assert!(b.shared.ready(), "one replica's word, until the update path agrees");
    cluster.clock.advance(Duration::from_secs(30));
    inner.round().await;
    let status = b.shared.status();
    assert!(status.identity_refused && !status.ready);
    // Nor does it take part in a deploy fleet: it no longer learns
    // retirements, so its peer keys present and accept nothing.
    let names = ["node-a".to_string(), "node-b".to_string()];
    let peer = b.shared.peer_keys("node-b", &names).unwrap();
    assert_eq!(peer.presented_kid(), None);
    assert!((0..=u8::MAX).all(|kid| !peer.still_accepted(kid)));
    let peer = a.shared.peer_keys("node-a", &names).unwrap();
    assert!(peer.presented_kid().is_some(), "a node still allowed takes part");
    assert_eq!(authorize(b), Err(SealFailure::IdentityRefused));
    assert!(connect(b, HOUR).is_err());
    assert_eq!(b.shared.put_session(prepared).await, Err(PutFailure::Unavailable("reject")));
    assert_eq!(mcp(b, &session.token).await, Resolution::Unavailable("identity_refused"));

    let both =
        ConfigPatch { authorized: Some(vec![a.principal, b.principal]), ..ConfigPatch::default() };
    cluster.canister.admin_update_config(both).unwrap();
    inner.poll_once().await.unwrap();
    assert!(b.shared.ready());
    assert!(is_ready(&mcp(b, &session.token).await));
}

// A fresh start while the canister is unreachable: no key checks, so no
// sealing kid (authorize answers `temporarily_unavailable`), redeem and
// token 503, `/mcp` 503 (nothing mirrored, nothing readable), not ready and
// not up. Once the canister answers, the node starts and serves.
#[tokio::test]
async fn fresh_start_while_the_canister_is_down() {
    let cluster = TestCluster::new(2);
    cluster.start_node(0).await;
    let (a, b) = (cluster.node(0), cluster.node(1));
    let session = grant(a, HOUR).await;
    let pending = put(a, HOUR).await;
    cluster.canister.set_down(true);

    let inner = b.shared.inner();
    inner.round().await;
    let status = b.shared.status();
    assert!(!status.ready && !status.up && status.sealing_kid.is_none());
    assert_eq!(authorize(b), Err(SealFailure::NoSealingKid));
    assert!(connect(b, HOUR).is_err());
    assert_eq!(exchange_token(b, &pending).await, Err(ExchangeUnavailable { reason: "transport" }));
    assert_eq!(mcp(b, &session.token).await, Resolution::Unavailable("transport"));

    cluster.canister.set_down(false);
    cluster.clock.advance(Duration::from_secs(1));
    inner.round().await;
    inner.round().await;
    assert!(b.shared.ready());
    assert!(is_ready(&mcp(b, &session.token).await));
}

// A node whose key differs from the fleet's (Mismatch). With another kid
// Verified, it seals under that one and other nodes open what it seals;
// what the fleet sealed under the drifted kid is 503 on it, never 401
// (tokens, codes and sessions alike). With no kid Verified, it seals
// nothing and is not ready.
#[tokio::test]
async fn wrong_key_on_this_node() {
    let key = |spec: &str| SealingKeys::parse(spec).unwrap();
    let half = key(&format!("1:{},2:{}", test_vectors::K_OTHER_B64, test_vectors::K2_URL_B64));
    let none = key(&format!("1:{},2:{}", test_vectors::K_OTHER_B64, test_vectors::K1_STD_B64));
    let spec =
        ClusterSpec { nodes: 3, node_keys: vec![(1, half), (2, none)], ..ClusterSpec::default() };
    let cluster = TestCluster::with_spec(spec);
    cluster.start().await;
    let (a, b, c) = (cluster.node(0), cluster.node(1), cluster.node(2));
    let session = grant(a, HOUR).await;
    assert_eq!(session.record.sealed[2], 1);
    let opened = a.shared.open_record(&session.key, &session.record.sealed).unwrap();
    let consumed_at = session.record.consumed_at.unwrap();
    let token = a.shared.seal_access_token(&a.ns, &opened, consumed_at).unwrap();
    let code = a
        .shared
        .seal_text(Purpose::Code, &a.ns, &test_vectors::code().encode(), Nonce::Random)
        .unwrap();

    // B: another Verified kid.
    assert_eq!(b.shared.sealing_kid(), Some(2));
    assert!(b.shared.ready());
    let cookie = authorize(b).unwrap();
    assert!(a.shared.open_text(Purpose::Connect, &[7; 32], &cookie).is_ok());
    assert_eq!(
        b.shared.open_token(&b.ns, &token).unwrap_err(),
        OpenError::Unavailable("kid_drift")
    );
    assert_eq!(b.shared.open_code(&b.ns, &code).unwrap_err(), OpenError::Unavailable("kid_drift"));
    assert_eq!(mcp(b, &session.token).await, Resolution::Unavailable("kid_drift"));
    // B's own sessions work everywhere.
    let own = grant(b, HOUR).await;
    assert_eq!(own.record.sealed[2], 2);
    assert!(is_ready(&mcp(a, &own.token).await));

    // C: nothing Verified.
    assert_eq!(c.shared.sealing_kid(), None);
    assert!(!c.shared.ready() && !c.shared.status().up);
    assert_eq!(authorize(c), Err(SealFailure::NoSealingKid));
    assert!(connect(c, HOUR).is_err(), "a bad-key node never mints");
    assert!(matches!(c.shared.open_token(&c.ns, &token), Err(OpenError::Unavailable(_))));
    assert!(matches!(mcp(c, &session.token).await, Resolution::Unavailable(_)));
    assert!(matches!(mcp(c, &own.token).await, Resolution::Unavailable(_)));
}

// A lying query replica. A deletion it hides from the polls (they look
// quiet: nothing new, nothing to fetch) still lands with the periodic
// replicated fetch: removals are delayed by at most its 300 s interval, and
// the session is served until then. Its forged deletions remove and refuse
// nothing (the replicated read decides), its claims of a new epoch start no
// resync, and what its lies make this node pay is bounded: one replicated
// read per key per 30 s, one replicated fetch per 30 s.
#[tokio::test]
async fn lying_query_replica() {
    let cluster = TestCluster::new(2);
    cluster.start().await;
    let (a, b) = (cluster.node(0), cluster.node(1));
    let purged = grant(a, HOUR).await;
    cluster.clock.advance(Duration::from_secs(10));
    let kept = grant(a, HOUR).await;
    let inner = b.shared.inner();
    inner.poll_once().await.unwrap();
    inner.replicated_fetch().await.unwrap();
    assert!(is_ready(&mcp(b, &purged.token).await) && is_ready(&mcp(b, &kept.token).await));
    let liar = b.principal;

    // Quiet lies: the polls hide the deletion.
    cluster.canister.set_query_hook(move |caller, reply| {
        if let (true, QueryReply::ListChanges { arg, reply: Ok(page) }) = (*caller == liar, reply) {
            page.changes.clear();
            page.complete = true;
            page.next_after = arg.after;
            page.head = arg.after;
        }
    });
    let older =
        PurgeFilter { created_to: Match::Is(purged.record.created_at), ..PurgeFilter::default() };
    cluster.canister.admin_purge_sessions(older).unwrap();
    cluster.canister.tick();
    let mut removed_after = None;
    for second in 1..=300u64 {
        cluster.clock.advance(Duration::from_secs(1));
        inner.round().await;
        if !is_ready(&mcp(b, &purged.token).await) {
            removed_after = Some(second);
            break;
        }
    }
    let removed_after = removed_after.expect("removed within the 300 s interval");
    assert!(removed_after > 250, "by the periodic fetch, not a request ({removed_after} s)");
    assert_eq!(mcp(b, &purged.token).await, Resolution::Gone("deleted"));
    assert!(b.ids.grant_expiration_ns(&purged.sid).await.is_none());
    assert!(is_ready(&mcp(b, &kept.token).await));

    // Loud lies: every key deleted, the feed in a new epoch, far ahead.
    cluster.canister.set_query_hook(move |caller, reply| {
        if *caller != liar {
            return;
        }
        match reply {
            QueryReply::ListChanges { arg, reply: Ok(page) } => {
                page.changes.clear();
                page.complete = true;
                page.next_after = arg.after;
                page.head = u64::MAX;
                page.epoch += 1;
            }
            QueryReply::GetSessions { keys, reply: Ok(found) } => {
                found.items = keys
                    .iter()
                    .map(|key| {
                        Lookup::Deleted(Tombstone {
                            key: key.clone(),
                            seq: u64::MAX,
                            deleted_at: 0,
                            grant_expires_at: u64::MAX,
                            reason: "idle".into(),
                        })
                    })
                    .collect();
            }
            _ => {}
        }
    });
    let fresh = grant(a, HOUR).await;
    cluster.canister.reset_counters();
    let replicated = |method| cluster.canister.calls(method, CallMode::Replicated);
    for _ in 0..5 {
        assert!(is_ready(&mcp(b, &fresh.token).await));
    }
    assert_eq!(replicated(method::GET_SESSIONS), 1, "one read for the unmirrored key");
    for _ in 0..120 {
        cluster.clock.advance(Duration::from_secs(1));
        inner.round().await;
        assert!(is_ready(&mcp(b, &kept.token).await));
    }
    let fetches = replicated(method::LIST_CHANGES);
    assert!((4..=5).contains(&fetches), "{fetches} replicated fetches in 120 s");
    assert_eq!(b.shared.status().resyncs, 0, "a query's epoch starts nothing");
    assert!(b.shared.ready());
}

// The session cache of a server full of active sessions: authorize and
// redeem work; the token step's adoption is refused (503: the code may be
// exchanged again once there is room); a session not yet adopted is 503 on
// `/mcp`, while the adopted ones are served.
#[tokio::test]
async fn adopted_cache_full_of_active_sessions() {
    let spec = ClusterSpec { nodes: 2, adopted_cap: 1, ..ClusterSpec::default() };
    let cluster = TestCluster::with_spec(spec);
    cluster.start().await;
    let (a, b) = (cluster.node(0), cluster.node(1));
    let first = grant(a, HOUR).await;
    assert!(is_ready(&mcp(b, &first.token).await));

    assert!(authorize(b).is_ok());
    assert_eq!(redeem(b).await, Ok(()));
    let pending = put(b, HOUR).await;
    let since = b.shared.mirror_generation();
    let granted = consume(b, pending).await;
    let opened = b.shared.open_record(&granted.key, &granted.record.sealed).unwrap();
    assert_eq!(b.shared.mirror_consumed(since, &granted.record, &opened), Ok(()));
    assert_eq!(
        b.shared.adopt(&b.ids, &b.ns, &opened, SessionOrigin::Opened).await,
        Err(AdoptFailure::AtCapacity)
    );
    assert_eq!(mcp(b, &granted.token).await, Resolution::Unavailable("at_capacity"));
    let second = grant(a, HOUR).await;
    assert_eq!(mcp(b, &second.token).await, Resolution::Unavailable("at_capacity"));
    assert!(is_ready(&mcp(b, &first.token).await));
    assert!(b.ids.grant_expiration_ns(&second.sid).await.is_none());
}

/// What the canister answers the token exchange of `granted`'s code, asked
/// from `node`: `None` for a consumed record, else the refusal (a definite
/// `400 invalid_grant`).
async fn exchange_refusal(node: &TestNode, granted: &Granted) -> Option<Refusal> {
    let arg = ConsumeCodeArg {
        key: granted.key.to_vec(),
        exchange_id: exchange_id(&granted.sid_uuid, "test-verifier").to_vec(),
        code_proof: code_proof(&granted.s_seed).to_vec(),
    };
    match node.shared.consume_code(arg).await.expect("consume_code: a call error") {
        Ok(_) => None,
        Err(err) => Some(Refusal::from_consume_error(&err).expect("a refusal")),
    }
}

// A snapshot load (disaster recovery): every step works after it; a node
// stays ready through its resync (the restored key list still verifies its
// sealing kid here; design record §6.9 has the exception); sessions the
// load kept are served, and
// one it lost is gone (401, the client re-authorizes) and leaves the cache.
// A session exchanged after the snapshot comes back unconsumed, so its token
// is refused too (401), and a code from before the detected load is not
// exchanged any more (`CodeExpired`, 400 `invalid_grant`): its sign-in starts
// again.
#[tokio::test]
async fn snapshot_load() {
    let cluster = TestCluster::new(2);
    cluster.start().await;
    let (a, b) = (cluster.node(0), cluster.node(1));
    let kept = grant(a, HOUR).await;
    let pending = put(a, HOUR).await;
    let rewound = put(a, HOUR).await;
    let snapshot = cluster.canister.snapshot();
    let rewound = consume(a, rewound).await;
    let lost = grant(a, HOUR).await;
    b.shared.inner().poll_once().await.unwrap();
    for granted in [&kept, &rewound, &lost] {
        assert!(is_ready(&mcp(b, &granted.token).await));
    }

    // The fence counts whole seconds: the detection comes in a later one.
    cluster.clock.advance(Duration::from_secs(1));
    cluster.canister.load_snapshot(snapshot);
    cluster.canister.tick();
    for node in [a, b] {
        let inner = node.shared.inner();
        assert!(inner.poll_once().await.unwrap().requested);
        assert_eq!(inner.replicated_fetch().await.unwrap().resyncs, 1);
        assert!(node.shared.ready());
    }
    assert!(is_ready(&mcp(b, &kept.token).await));
    assert_eq!(mcp(b, &lost.token).await, Resolution::Gone("absent"));
    assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_none());
    assert_eq!(mcp(b, &rewound.token).await, Resolution::Invalid("unconsumed"));
    for granted in [&pending, &rewound] {
        assert_eq!(exchange_refusal(b, granted).await, Some(Refusal::CodeExpired));
    }

    assert!(authorize(b).is_ok());
    assert_eq!(redeem(b).await, Ok(()));
    let again = grant(b, HOUR).await;
    assert!(is_ready(&mcp(a, &again.token).await));
}
