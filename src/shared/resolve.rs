//! `resolve`: whether an access token names a session this node may serve.
//!
//! The **mirror is the existence authority**; a server's `Identities` is only
//! a cache of the sessions this node has opened. In order:
//!
//! 0. Before anything the node knows or asks: a token whose own grant expiry
//!    has passed is **Invalid**. The expiry is sealed in the token and equals
//!    its record's for any token that could pass step 2, and records are never
//!    rewritten, so nothing could make the token valid again. Asking would cost
//!    as much as it decides nothing: the mirror drops a record at its expiry,
//!    and the read-through would then make three queries (paced 750 ms) and a
//!    replicated read on every node the client reaches, or answer 503 during
//!    an outage, which the client retries instead of re-authorizing. Then: the
//!    canister refuses this node's identity (`Health::refused`):
//!    **Unavailable**. Such a node no longer learns deletions, retirements
//!    or restores, so its mirror is not to be trusted.
//! 1. A final tombstone: **Gone**.
//! 2. A mirror hit: check the token's claims against the record (the claims
//!    are cached once the record has been opened): the record opens under the
//!    keyring, names the token's session, its `at_bind(S)` equals the
//!    token's (in constant time), its sealed grant expiry equals the token's
//!    and lies in the future, and it is consumed. A mismatch is **Invalid**; a
//!    match adopts the session into the server's cache if it is not there yet
//!    (a full cache is **Unavailable**) and is **Ready**.
//! 3. A fresh authoritative absence (the negative cache): **Gone**.
//! 4. A query `get_sessions` (one flight per key): a consumed `Live` that
//!    passes the same checks is mirrored, adopted, **Ready**. `Absent` (or a
//!    not yet consumed `Live`, from a replica that lags) is asked again after
//!    250 ms and then 500 ms, paced. `Deleted`, a failure, an envelope that
//!    does not open as Invalid, or a record from an older epoch than the
//!    mirror's go to step 5: a query is one replica's word, and may neither
//!    delete nor refuse anything on its own. (A genuine record, one that
//!    opens under AEAD, refuses a token whose binding or expiry does not
//!    match it, whatever its source: records are never rewritten.) Before the
//!    node knows the canister's epoch (its first replicated page), this step
//!    is skipped.
//! 5. A replicated `get_sessions`, at most one per key per 30 s
//!    (`Mirror::replicated_allowed`; past it, whatever a concurrent read of
//!    the key left in the mirror decides as in steps 1 to 3, else
//!    **Unavailable**): a consumed `Live` is checked as in step 2; `Deleted`
//!    or `Absent` is **Gone**, recorded as a final tombstone or a negative
//!    answer, and the session leaves the cache; an unconsumed `Live` means no
//!    genuine token can exist (**Invalid**); no answer, a refusal of this
//!    node, or an envelope this node cannot open now is **Unavailable**.
//!
//! **Ready** means the session is in the server's cache and stamped as seen
//! now, so the cache's eviction at its cap spares it while the request runs.
//!
//! **Nothing is mirrored or adopted before the claims check passes**, so a
//! forged token (one without the session's `at_bind`) leaves no trace in the
//! server's cache. **Nothing read before an epoch resync lands in the rebuilt
//! mirror**: a query from an older epoch than the mirror's goes to step 5, and
//! an answer read (from the canister or the mirror) while the loop rebuilt the
//! mirror (the mirror's generation moved) changes nothing, adopts nothing (a
//! session adopted meanwhile is removed again) and is **Unavailable**
//! (`resync`); it may describe the state a snapshot load discarded.
//! **Invalid** and **Gone** may answer 401 (only facts this node holds with
//! authority lead there); **Unavailable** answers 503, after which the client
//! retries rather than re-authorizing.

use std::time::Duration;

use imcp2_core::identities::{Identities, SessionOrigin};
use imcp2_session_api::{Lookup, SessionRecord, Tombstone};

use super::backend::ReadMode;
use super::codec::{RecordPayload, TokenPayload};
use super::keys::{format_sid, record_key, KidState};
use super::mirror::{lock, Generation, MirrorEntry, UpsertRefused};
use super::seal::{OpenError, Purpose};
use super::sessions::{claims_of, AdoptFailure, Inner};

/// The pauses before the second and third query of a key a replica showed
/// absent (or not yet consumed): a record consumed elsewhere is usually seen
/// by every replica within a second.
pub(crate) const QUERY_RETRY_PAUSES: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_millis(500)];

/// What `resolve` found. The `&'static str`s are metric and log labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The session is valid and opened in the server's cache.
    Ready(ResolvedSession),
    /// The token is definitively not valid for its session: 401.
    Invalid(&'static str),
    /// The session no longer exists: 401.
    Gone(&'static str),
    /// Not decidable here and now (outage, key drift, full cache, read
    /// budget): 503, never 401.
    Unavailable(&'static str),
}

impl Resolution {
    /// The `result` label of `imcp2_shared_resolve_total`.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Ready(_) => "ready",
            Self::Invalid(_) => "invalid",
            Self::Gone(_) => "gone",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

/// A session `resolve` found valid. The session key itself stays in the
/// server's cache (`Identities`), which now holds the session: nothing here is
/// secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedSession {
    /// The session id (`sess-{uuid}`), the key into `Identities`.
    pub(crate) sid: String,
    /// The grant's expiry (ns since the Unix epoch), as sealed in the record.
    pub(crate) grant_expiration_ns: u64,
    /// The access level sealed in the record.
    pub(crate) read_only: Option<bool>,
}

/// What a query read-through found, shared by the requests that joined its
/// flight.
#[derive(Clone)]
pub(crate) enum QueryLookup {
    /// A consumed record, still to be checked against each request's token,
    /// and the mirror's generation when it was read.
    Live(SessionRecord, Generation),
    /// Nothing usable: ask the replicated path.
    Escalate,
}

/// What a replicated read found, shared by the requests that joined its
/// flight. Each answer comes with the mirror's generation when it was read:
/// it may change the mirror only if no resync ran since.
#[derive(Clone)]
pub(crate) enum ReplicatedLookup {
    Live(SessionRecord, Generation),
    Deleted(Tombstone, Generation),
    Absent(Generation),
    /// No answer; the label.
    Failed(&'static str),
    /// The key's replicated-read budget is spent.
    NoBudget,
}

/// The answer to a request whose read-through overlapped an epoch resync: what
/// it read may be the canister state a snapshot load discarded, and the
/// rebuilt mirror has not decided the key yet. The client retries.
const RESYNCED: Resolution = Resolution::Unavailable("resync");

/// A record checked against a token.
enum Checked {
    /// It matches; the opened record.
    Pass(RecordPayload),
    /// The token is not valid for this record.
    Refuse(&'static str),
    /// The record cannot be opened here now.
    Unavailable(&'static str),
    /// The record does not hold up, and its source (a query) is not to be
    /// trusted to say so: ask with authority.
    Doubtful,
}

impl Inner {
    /// Resolve the token `token` of namespace `ns` for the server whose cache
    /// is `identities`. See the [module docs](self).
    pub(super) async fn resolve(
        &self,
        ns: &[u8; 16],
        token: &TokenPayload,
        identities: &Identities,
    ) -> Resolution {
        let resolution = self.resolve_steps(ns, token, identities).await;
        self.metrics.resolve(resolution.label());
        match &resolution {
            Resolution::Ready(_) => {}
            Resolution::Invalid(reason) | Resolution::Gone(reason) => {
                tracing::debug!(result = resolution.label(), reason, "shared session refused");
            }
            Resolution::Unavailable(reason) => {
                tracing::info!(reason, "shared session temporarily unavailable");
            }
        }
        resolution
    }

    async fn resolve_steps(
        &self,
        ns: &[u8; 16],
        token: &TokenPayload,
        identities: &Identities,
    ) -> Resolution {
        // Expired by its own sealed claim: decided without the mirror (which
        // drops the record at its expiry) or a call (see the module docs).
        if token.grant_exp_ns <= self.clock.now_ns() {
            return Resolution::Invalid("expired");
        }
        // A node the canister refuses no longer learns deletions, retirements
        // or restores: its mirror may be stale, so it serves nothing.
        if self.identity_refused() {
            return Resolution::Unavailable("identity_refused");
        }
        let key = record_key(ns, &token.sid_uuid);
        let sid = format_sid(&token.sid_uuid);

        // 1-3. What this node knows.
        if let Some(known) = self.resolve_known(ns, &key, &sid, token, identities).await {
            return known;
        }
        // 4. Ask a replica.
        if let QueryLookup::Live(record, since) = self.query_lookup(key).await {
            match self.check(&key, &record, token, false) {
                Checked::Pass(payload) => {
                    return self.accept(ns, &key, &record, &payload, since, identities).await
                }
                Checked::Refuse(reason) => return Resolution::Invalid(reason),
                Checked::Unavailable(reason) => return Resolution::Unavailable(reason),
                Checked::Doubtful => {}
            }
        }
        // 5. Ask with authority.
        match self.replicated_lookup(key).await {
            // The key's read was spent by a request that did not share this
            // one's flight; what it found is in the mirror by now, if anything.
            ReplicatedLookup::NoBudget => self
                .resolve_known(ns, &key, &sid, token, identities)
                .await
                .unwrap_or(Resolution::Unavailable("read_budget")),
            ReplicatedLookup::Failed(reason) => Resolution::Unavailable(reason),
            ReplicatedLookup::Live(record, since) => match self.check(&key, &record, token, true) {
                Checked::Pass(payload) => {
                    self.accept(ns, &key, &record, &payload, since, identities).await
                }
                Checked::Refuse(reason) => Resolution::Invalid(reason),
                Checked::Unavailable(reason) => Resolution::Unavailable(reason),
                Checked::Doubtful => Resolution::Unavailable("malformed_reply"),
            },
            ReplicatedLookup::Deleted(tombstone, since) => {
                if tombstone.key.as_slice() != key.as_slice() {
                    return Resolution::Unavailable("malformed_reply");
                }
                if !self.apply_tombstone(&tombstone, self.clock.now_s(), Some(since)).await {
                    return RESYNCED;
                }
                self.gone(&key, &sid, identities, "deleted").await
            }
            ReplicatedLookup::Absent(since) => {
                if !self.mirror.negative_insert_since(since, &key, self.clock.now_s()) {
                    return RESYNCED;
                }
                self.gone(&key, &sid, identities, "absent").await
            }
        }
    }

    /// Steps 1 to 3: an answer from what this node knows, without a call, or
    /// `None` when it knows nothing about the key.
    async fn resolve_known(
        &self,
        ns: &[u8; 16],
        key: &[u8; 32],
        sid: &str,
        token: &TokenPayload,
        identities: &Identities,
    ) -> Option<Resolution> {
        // 1. Deleted for good.
        if self.mirror.is_final_tombstone(key) {
            return Some(self.gone(key, sid, identities, "deleted").await);
        }
        // 2. Mirrored. (An unconsumed entry cannot back a token yet, but the
        //    canister may have consumed it since: read through.)
        let (entry, since) = self.mirror.get_with_generation(key);
        if let Some(entry) = entry.filter(|e| e.consumed_at.is_some()) {
            return Some(
                self.resolve_mirrored(ns, key, sid, entry, since, token, identities).await,
            );
        }
        // 3. Known absent.
        if self.mirror.negative_contains(key, self.clock.now_s()) {
            return Some(self.gone(key, sid, identities, "absent").await);
        }
        None
    }

    /// Step 2: the token against a mirrored, consumed record, read from the
    /// mirror at generation `since`.
    #[allow(clippy::too_many_arguments)]
    async fn resolve_mirrored(
        &self,
        ns: &[u8; 16],
        key: &[u8; 32],
        sid: &str,
        entry: MirrorEntry,
        since: Generation,
        token: &TokenPayload,
        identities: &Identities,
    ) -> Resolution {
        // Retirement invalidates a record even when its claims are cached
        // (the opening table: a retired kid opens nothing any more).
        if let Some(&kid) = entry.sealed.get(2) {
            if self.keys.kid_state(kid, self.key_list().as_deref()) == KidState::Retired {
                self.metrics.sealed_rejected(Purpose::Record, OpenError::Invalid("retired_kid"));
                return Resolution::Invalid("retired_kid");
            }
        }
        let now_ns = self.clock.now_ns();
        if let Some(claims) = entry.verified {
            if !claims.binds(&token.at_bind) || claims.grant_exp_ns != token.grant_exp_ns {
                return Resolution::Invalid("claims");
            }
            if claims.grant_exp_ns <= now_ns {
                return Resolution::Invalid("expired");
            }
            // Already open in this server's cache: nothing to decrypt. Stamped
            // as seen first, then looked up: once stamped, the cache's
            // eviction at its cap spares the session (it evicts only sessions
            // idle for 15 minutes), so it is still there when the request
            // uses it. Looked up first, a concurrent adoption could evict it
            // between the lookup and the request, which would then fail as
            // if the session had never been granted.
            if self.mirror.is_adopted(key) {
                identities.touch_session(sid).await;
                if identities.grant_expiration_ns(sid).await == Some(claims.grant_exp_ns) {
                    self.after_cache_await();
                    // The answer was read from the mirror before a resync
                    // that ran meanwhile: the rebuilt mirror decides.
                    if self.mirror.generation() != since {
                        return RESYNCED;
                    }
                    return Resolution::Ready(ResolvedSession {
                        sid: sid.to_string(),
                        grant_expiration_ns: claims.grant_exp_ns,
                        read_only: claims.read_only,
                    });
                }
            }
        }
        let payload = match self.open_record(key, &entry.sealed) {
            Ok(payload) => payload,
            Err(OpenError::Invalid(reason)) => return Resolution::Invalid(reason),
            Err(OpenError::Unavailable(reason)) => return Resolution::Unavailable(reason),
        };
        if let Err(reason) = check_claims(&payload, token, now_ns) {
            return Resolution::Invalid(reason);
        }
        self.mirror.set_verified(key, claims_of(&payload));
        self.adopt_ready(ns, &payload, since, identities).await
    }

    /// Check a record a read returned against the token. `authoritative` for
    /// a replicated read: only then may a record that does not hold up refuse
    /// the token; a query's is [`Checked::Doubtful`].
    fn check(
        &self,
        key: &[u8; 32],
        record: &SessionRecord,
        token: &TokenPayload,
        authoritative: bool,
    ) -> Checked {
        let doubtful =
            |reason| if authoritative { Checked::Refuse(reason) } else { Checked::Doubtful };
        // A consumed record has a feed position, and the canister returns the
        // record of the key asked for; anything else is a broken answer.
        if record.key.as_slice() != key.as_slice()
            || (record.consumed_at.is_some() && record.seq == 0)
        {
            return if authoritative {
                Checked::Unavailable("malformed_reply")
            } else {
                Checked::Doubtful
            };
        }
        if record.consumed_at.is_none() {
            // No token can exist for an unconsumed record.
            return doubtful("unconsumed");
        }
        let payload = match self.open_record(key, &record.sealed) {
            Ok(payload) => payload,
            Err(OpenError::Unavailable(reason)) => return Checked::Unavailable(reason),
            Err(OpenError::Invalid(reason)) => return doubtful(reason),
        };
        match check_claims(&payload, token, self.clock.now_ns()) {
            Ok(()) => Checked::Pass(payload),
            // The envelope opened, so the record is genuine whatever its
            // source: a token that does not match it is not valid.
            Err(reason) => Checked::Refuse(reason),
        }
    }

    /// A record passed the check: mirror it (with its claims), then adopt.
    /// `since` is the mirror's generation when the record was read.
    async fn accept(
        &self,
        ns: &[u8; 16],
        key: &[u8; 32],
        record: &SessionRecord,
        payload: &RecordPayload,
        since: Generation,
        identities: &Identities,
    ) -> Resolution {
        match self.mirror.upsert_since(since, record, ns, &payload.sid_uuid) {
            // A later state already held is just as good.
            Ok(()) | Err(UpsertRefused::Stale) => {
                self.mirror.set_verified(key, claims_of(payload));
            }
            // Deleted meanwhile, with authority.
            Err(UpsertRefused::Deleted) => {
                let sid = format_sid(&payload.sid_uuid);
                return self.gone(key, &sid, identities, "deleted").await;
            }
            // Read before a resync: neither mirrored nor adopted.
            Err(UpsertRefused::Resynced) => return RESYNCED,
            // `check` refuses such records before this point.
            Err(UpsertRefused::Malformed) => return Resolution::Unavailable("malformed_reply"),
        }
        self.adopt_ready(ns, payload, since, identities).await
    }

    /// Adopt the checked session, read at the mirror's generation `since`,
    /// and answer `Ready` (the adoption stamps it as seen now, which keeps the
    /// cache from evicting it under the request).
    async fn adopt_ready(
        &self,
        ns: &[u8; 16],
        payload: &RecordPayload,
        since: Generation,
        identities: &Identities,
    ) -> Resolution {
        let adopted =
            self.adopt_payload(identities, ns, payload, SessionOrigin::Adopted, Some(since)).await;
        match adopted {
            Ok(sid) => Resolution::Ready(ResolvedSession {
                sid,
                grant_expiration_ns: payload.grant_exp_ns,
                read_only: payload.read_only,
            }),
            Err(AdoptFailure::AtCapacity) => Resolution::Unavailable("at_capacity"),
            Err(AdoptFailure::Gone) => Resolution::Gone("deleted"),
            Err(AdoptFailure::Resynced) => RESYNCED,
        }
    }

    /// The session is gone: take it out of the caches that hold it (the
    /// requesting server's, and every attached one of its namespace), and
    /// answer `Gone`.
    async fn gone(
        &self,
        key: &[u8; 32],
        sid: &str,
        identities: &Identities,
        reason: &'static str,
    ) -> Resolution {
        self.mirror.forget_adopted(key);
        let mut caches = self.identities_for(&super::sessions::ns_of(key));
        caches.push(identities.clone());
        for cache in caches {
            // Only a cache that holds it pays for the write lock.
            if cache.grant_expiration_ns(sid).await.is_some() {
                cache.remove_session(sid).await;
            }
        }
        Resolution::Gone(reason)
    }

    /// Step 4, one flight per key: query until a consumed record shows, at most
    /// three times.
    ///
    /// A record from an older epoch than the mirror's is not used: it comes
    /// from a replica still serving the state before a snapshot load this node
    /// has already followed, and may be a session the load lost. Before this
    /// node has learned the epoch at all (its first replicated page), no query
    /// is made: nothing would tell such a replica's answer apart, and this
    /// node would serve what it added until the first page (which drops
    /// everything mirrored before it, `Inner::replicated_fetch`). The
    /// replicated read that runs instead answers with authority, and what it
    /// mirrors is dropped by that first page as well.
    async fn query_lookup(&self, key: [u8; 32]) -> QueryLookup {
        if lock(&self.sync).epoch.is_none() {
            return QueryLookup::Escalate;
        }
        self.query_flights
            .run(key, || async move {
                let mut pauses = QUERY_RETRY_PAUSES.iter();
                loop {
                    let since = self.mirror.generation();
                    match self.get_one(&key, ReadMode::Query).await {
                        Ok((Lookup::Live(record), epoch)) if record.consumed_at.is_some() => {
                            let known = lock(&self.sync).epoch;
                            if known.is_none_or(|known| epoch < known) {
                                return QueryLookup::Escalate;
                            }
                            return QueryLookup::Live(record, since);
                        }
                        // Maybe a replica that has not seen the put or the
                        // consume yet: ask again shortly.
                        Ok((Lookup::Live(_) | Lookup::Absent, _)) => {}
                        Ok((Lookup::Deleted(_), _)) | Err(_) => return QueryLookup::Escalate,
                    }
                    let Some(pause) = pauses.next() else { return QueryLookup::Escalate };
                    let at = self.pacer.elapsed().saturating_add(*pause);
                    self.pacer.sleep_until(at).await;
                }
            })
            .await
    }

    /// Step 5, one flight per key, within the key's replicated-read budget.
    async fn replicated_lookup(&self, key: [u8; 32]) -> ReplicatedLookup {
        self.replicated_flights
            .run(key, || async move {
                if !self.mirror.replicated_allowed(&key, self.clock.now_s()) {
                    return ReplicatedLookup::NoBudget;
                }
                let since = self.mirror.generation();
                match self.get_one(&key, ReadMode::Replicated).await {
                    Ok((lookup, epoch)) => {
                        // The canister was restored since the mirror was built:
                        // the loop must resync. The answer itself stands (the
                        // resync will drop what it adds to the mirror), unless
                        // that resync runs before it is applied. Before the
                        // first page no epoch is known to compare with: the
                        // first page drops what this adds instead.
                        let stale = lock(&self.sync).epoch.is_some_and(|known| known != epoch);
                        if stale {
                            self.request_replicated();
                        }
                        match lookup {
                            Lookup::Live(record) => ReplicatedLookup::Live(record, since),
                            Lookup::Deleted(tombstone) => {
                                ReplicatedLookup::Deleted(tombstone, since)
                            }
                            Lookup::Absent => ReplicatedLookup::Absent(since),
                        }
                    }
                    Err(reason) => ReplicatedLookup::Failed(reason),
                }
            })
            .await
    }
}

/// The token's claims against an opened record: the binding (constant time),
/// then the grant expiry, equal and in the future. The session id needs no
/// check: the record was opened under the key derived from the token's.
fn check_claims(
    payload: &RecordPayload,
    token: &TokenPayload,
    now_ns: u64,
) -> Result<(), &'static str> {
    if !claims_of(payload).binds(&token.at_bind) || payload.grant_exp_ns != token.grant_exp_ns {
        return Err("claims");
    }
    if payload.grant_exp_ns <= now_ns {
        return Err("expired");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use imcp2_core::identities::SessionOrigin;
    use imcp2_session_api::{Lookup, Match, PurgeFilter, Tombstone};
    use prometheus::Registry;

    use super::super::backend::{method, CallError};
    use super::super::clock::Clock;
    use super::super::codec::TokenPayload;
    use super::super::keys::{put_op, SealingKeys};
    use super::super::memory_canister::QueryReply;
    use super::super::metrics::CallMode;
    use super::super::sessions::AdoptFailure;
    use super::super::test_support::{
        consume, gather, grant, metric_value, put, ClusterSpec, Pacing, TestCluster, TestNode,
    };
    use super::super::test_vectors;
    use super::*;

    const HOUR: Duration = Duration::from_secs(3_600);

    async fn resolve(node: &TestNode, token: &TokenPayload) -> Resolution {
        node.shared.resolve(&node.ns, token, &node.ids).await
    }

    fn query_reads(cluster: &TestCluster) -> u64 {
        cluster.canister.calls(method::GET_SESSIONS_NON_REPLICATED, CallMode::Query)
    }

    fn replicated_reads(cluster: &TestCluster) -> u64 {
        cluster.canister.calls(method::GET_SESSIONS, CallMode::Replicated)
    }

    // A mirrored session resolves without a call, is adopted once (from its
    // record), and is then served from the cached claims.
    #[tokio::test]
    async fn a_mirrored_session_is_ready_without_a_call() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let registry = Registry::new();
        b.shared.register_metrics(&registry).unwrap();
        let granted = grant(a, HOUR).await;
        b.shared.inner().poll_once().await.unwrap();
        cluster.canister.reset_counters();

        let expected = ResolvedSession {
            sid: granted.sid.clone(),
            grant_expiration_ns: granted.token.grant_exp_ns,
            read_only: Some(false),
        };
        assert_eq!(resolve(b, &granted.token).await, Resolution::Ready(expected.clone()));
        assert_eq!(b.ids.grant_expiration_ns(&granted.sid).await, Some(granted.token.grant_exp_ns));
        assert_eq!(b.ids.is_read_only(&granted.sid).await, Some(false));
        assert!(b.shared.inner().mirror.is_adopted(&granted.key));
        assert_eq!(resolve(b, &granted.token).await, Resolution::Ready(expected));
        assert_eq!(cluster.canister.total_calls(), 0);
        assert_eq!(b.shared.status().adopted_sessions, 1);
        assert_eq!(
            metric_value(&gather(&registry), "imcp2_shared_resolve_total{result=\"ready\"}"),
            Some(2.0)
        );
    }

    // A token without the session's binding, or with another grant expiry,
    // is invalid, whether the record is mirrored or read through, and
    // nothing is adopted (nor mirrored, when read through).
    #[tokio::test]
    async fn a_forged_token_adopts_nothing() {
        let cluster = TestCluster::new(3);
        cluster.start().await;
        let (a, b, c) = (cluster.node(0), cluster.node(1), cluster.node(2));
        let granted = grant(a, HOUR).await;
        let forged = TokenPayload { at_bind: [0; 16], ..granted.token.clone() };
        let stretched =
            TokenPayload { grant_exp_ns: granted.token.grant_exp_ns + 1, ..granted.token.clone() };

        // Mirrored on B.
        b.shared.inner().poll_once().await.unwrap();
        assert_eq!(resolve(b, &forged).await, Resolution::Invalid("claims"));
        assert_eq!(resolve(b, &stretched).await, Resolution::Invalid("claims"));
        assert_eq!(b.shared.status().adopted_sessions, 0);
        assert!(b.ids.grant_expiration_ns(&granted.sid).await.is_none());

        // Not mirrored on C: one query, refused on the genuine record.
        assert_eq!(resolve(c, &forged).await, Resolution::Invalid("claims"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (1, 0));
        assert!(c.shared.inner().mirror.get(&granted.key).is_none());
        assert_eq!(c.shared.status().adopted_sessions, 0);
        assert!(c.ids.grant_expiration_ns(&granted.sid).await.is_none());

        // The genuine token still works on both, and dies with its grant.
        assert!(matches!(resolve(b, &granted.token).await, Resolution::Ready(_)));
        assert!(matches!(resolve(c, &granted.token).await, Resolution::Ready(_)));
        cluster.clock.advance(HOUR);
        assert_eq!(resolve(b, &granted.token).await, Resolution::Invalid("expired"));
    }

    // A record whose code was never exchanged backs no token: a replica
    // showing it unconsumed is asked twice more (after 250 and 500 ms), then
    // the replicated read refuses the token.
    #[tokio::test]
    async fn an_unconsumed_record_backs_no_token() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let pending = put(a, HOUR).await;
        let token = TokenPayload { consumed_at_s: cluster.clock.now_s(), ..pending.token.clone() };
        let start = cluster.clock.now_ns();
        assert_eq!(resolve(b, &token).await, Resolution::Invalid("unconsumed"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (3, 1));
        assert_eq!(cluster.clock.now_ns() - start, 750_000_000, "paced 250 + 500 ms");
        assert!(b.shared.inner().mirror.get(&pending.key).is_none());
        assert_eq!(b.shared.status().adopted_sessions, 0);
    }

    // A record under a retired kid is invalid, mirrored (cached claims or
    // not) or read through.
    #[tokio::test]
    async fn a_record_under_a_retired_kid_is_invalid() {
        let cluster = TestCluster::new(3);
        cluster.start().await;
        let (a, b, c) = (cluster.node(0), cluster.node(1), cluster.node(2));
        let granted = grant(a, HOUR).await;
        b.shared.inner().poll_once().await.unwrap();
        assert!(matches!(resolve(b, &granted.token).await, Resolution::Ready(_)));

        cluster.canister.admin_retire_kid(1).unwrap();
        for node in [b, c] {
            node.shared.inner().replicated_fetch().await.unwrap();
            assert_eq!(node.shared.sealing_kid(), Some(2));
            assert_eq!(resolve(node, &granted.token).await, Resolution::Invalid("retired_kid"));
        }
        // C asked a replica, then with authority (a query cannot refuse).
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (1, 1));
    }

    // A node whose key under the record's kid differs from the fleet's
    // (Mismatch) cannot open it: unavailable, never invalid, and not
    // mirrored by its polls either.
    #[tokio::test]
    async fn a_record_under_a_mismatched_kid_is_unavailable() {
        let drifted = SealingKeys::parse(&format!(
            "1:{},2:{}",
            test_vectors::K_OTHER_B64,
            test_vectors::K2_URL_B64
        ))
        .unwrap();
        let spec =
            ClusterSpec { nodes: 2, node_keys: vec![(1, drifted)], ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        assert_eq!(b.shared.status().kids[0].state, "mismatch");
        assert_eq!(b.shared.sealing_kid(), Some(2));
        let granted = grant(a, HOUR).await;
        assert_eq!(granted.record.sealed[2], 1);

        assert_eq!(resolve(b, &granted.token).await, Resolution::Unavailable("kid_drift"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (1, 0));
        assert_eq!(b.shared.inner().poll_once().await.unwrap().mirrored, 0);
        assert_eq!(resolve(b, &granted.token).await, Resolution::Unavailable("kid_drift"));
    }

    // A replica claiming the session was deleted removes nothing and refuses
    // nothing: the replicated read has the last word. When that read cannot
    // be made (no answer, or the key's budget is spent), the answer is
    // unavailable, never gone.
    #[tokio::test]
    async fn a_lying_replica_cannot_end_a_session() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (first, second) = (grant(a, HOUR).await, grant(a, HOUR).await);
        let liar = b.principal;
        cluster.canister.set_query_hook(move |caller, reply| {
            if *caller != liar {
                return;
            }
            if let QueryReply::GetSessions { keys, reply: Ok(found) } = reply {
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
        });
        assert!(matches!(resolve(b, &first.token).await, Resolution::Ready(_)));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (1, 1));
        assert!(!b.shared.inner().mirror.is_final_tombstone(&first.key));

        cluster.canister.fail_next(
            method::GET_SESSIONS,
            CallMode::Replicated,
            1,
            CallError::Timeout,
        );
        assert_eq!(resolve(b, &second.token).await, Resolution::Unavailable("timeout"));
        assert_eq!(resolve(b, &second.token).await, Resolution::Unavailable("read_budget"));
        assert_eq!(replicated_reads(&cluster), 2, "one per key per 30 s");
        cluster.clock.advance(Duration::from_secs(30));
        assert!(matches!(resolve(b, &second.token).await, Resolution::Ready(_)));
    }

    // A replica that lags (has not seen the session yet) is asked again after
    // 250 and 500 ms, paced; then the replicated read finds it. Concurrent
    // requests for the key share those reads.
    #[tokio::test]
    async fn a_lagging_replica_is_asked_again_then_read_through() {
        let spec = ClusterSpec { nodes: 2, pacing: Pacing::Manual, ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let pacer = cluster.manual.clone().unwrap();
        let registry = Registry::new();
        b.shared.register_metrics(&registry).unwrap();
        cluster.canister.freeze_query_view();
        let granted = grant(a, HOUR).await;

        // Query replies finished so far (the call counters count attempts,
        // these count answers, recorded before the resolve parks again).
        let series = concat!(
            "imcp2_shared_canister_calls_total",
            "{method=\"get_sessions_non_replicated\",mode=\"query\",outcome=\"ok\"}"
        );
        let answered = || metric_value(&gather(&registry), series).unwrap_or(0.0);
        let until = |target: f64| async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while answered() < target {
                assert!(tokio::time::Instant::now() < deadline, "no answer {target}");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let tasks: Vec<_> = (0..3)
            .map(|_| {
                let (shared, ids, ns, token) =
                    (b.shared.clone(), b.ids.clone(), b.ns, granted.token.clone());
                tokio::spawn(async move { shared.resolve(&ns, &token, &ids).await })
            })
            .collect();
        until(1.0).await;
        pacer.advance(Duration::from_millis(249));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(answered(), 1.0, "not before 250 ms");
        pacer.advance(Duration::from_millis(1));
        until(2.0).await;
        pacer.advance(Duration::from_millis(500));
        for task in tasks {
            assert!(matches!(task.await.unwrap(), Resolution::Ready(_)));
        }
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (3, 1));
        cluster.canister.thaw_query_view();
    }

    // Replicated reads that executed before a snapshot load and are answered
    // after this node resynced for it change nothing, and are unavailable: one
    // shows a session the load lost (it would stay mirrored for good), the
    // other a deletion the load undid (a final tombstone would 401 a session
    // the restored canister holds). Asked again, the restored canister decides.
    #[tokio::test]
    async fn reads_overlapping_a_resync_land_nowhere() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let revived = grant(a, HOUR).await;
        let snapshot = cluster.canister.snapshot();
        cluster.clock.advance(Duration::from_secs(10));
        let lost = grant(a, HOUR).await;
        // Purge `revived` only (created before `lost`).
        let older = PurgeFilter {
            created_to: Match::Is(revived.record.created_at),
            ..PurgeFilter::default()
        };
        cluster.canister.admin_purge_sessions(older).unwrap();
        cluster.canister.tick();
        // B's replicas send it to the replicated path at once.
        let liar = b.principal;
        cluster.canister.set_query_hook(move |caller, reply| {
            if let (true, QueryReply::GetSessions { keys, reply: Ok(found) }) =
                (*caller == liar, reply)
            {
                found.items = keys
                    .iter()
                    .map(|key| {
                        Lookup::Deleted(Tombstone {
                            key: key.clone(),
                            seq: 1,
                            deleted_at: 0,
                            grant_expires_at: u64::MAX,
                            reason: "idle".into(),
                        })
                    })
                    .collect();
            }
        });

        let held = [
            cluster.canister.hold_next_response(method::GET_SESSIONS, CallMode::Replicated),
            cluster.canister.hold_next_response(method::GET_SESSIONS, CallMode::Replicated),
        ];
        let tasks: Vec<_> = [lost.token.clone(), revived.token.clone()]
            .into_iter()
            .map(|token| {
                let (shared, ids, ns) = (b.shared.clone(), b.ids.clone(), b.ns);
                tokio::spawn(async move { shared.resolve(&ns, &token, &ids).await })
            })
            .collect();
        for gate in &held {
            gate.executed().await;
        }
        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let inner = b.shared.inner();
        assert_eq!(inner.replicated_fetch().await.unwrap().resyncs, 1);
        assert!(inner.mirror.get(&revived.key).is_some(), "the load revived it");
        for gate in &held {
            gate.release();
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), Resolution::Unavailable("resync"));
        }
        assert!(inner.mirror.get(&lost.key).is_none());
        assert!(!inner.mirror.is_final_tombstone(&revived.key));
        assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_none(), "not adopted");

        cluster.canister.clear_query_hook();
        cluster.clock.advance(Duration::from_secs(30));
        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        assert!(matches!(resolve(b, &revived.token).await, Resolution::Ready(_)));
    }

    // A node that has not yet learned the canister's epoch (no replicated page
    // yet) asks no replica: one still serving the state from before a
    // snapshot load (here the frozen query view) would bring back a session
    // the load lost, and the first page, which sets the epoch without a
    // resync, would never take it out again. The replicated read decides.
    #[tokio::test]
    async fn a_node_that_has_not_learned_the_epoch_reads_with_authority() {
        let cluster = TestCluster::new(2);
        cluster.start_node(0).await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let survivor = grant(a, HOUR).await;
        let snapshot = cluster.canister.snapshot();
        let lost = grant(a, HOUR).await;
        cluster.canister.freeze_query_view();
        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        let inner = b.shared.inner();
        inner.fetch_key_checks().await.unwrap();
        cluster.canister.reset_counters();

        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (0, 1));
        assert!(matches!(resolve(b, &survivor.token).await, Resolution::Ready(_)));
        assert!(inner.mirror.get(&lost.key).is_none());
        assert!(b.ids.grant_expiration_ns(&lost.sid).await.is_none());

        inner.replicated_fetch().await.unwrap();
        cluster.clock.advance(Duration::from_secs(60));
        assert_eq!(resolve(b, &lost.token).await, Resolution::Gone("absent"));
        assert!(inner.mirror.get(&lost.key).is_none(), "nothing to correct");
        cluster.canister.thaw_query_view();
    }

    // A session adopted while the loop resynced (the adoption awaits the
    // server's cache) is taken out again: the record was read before the
    // rebuild and may be one the snapshot load lost. Whether it came from a
    // read-through, the mirror, or the mirror's fast path for a session
    // already open, the request is unavailable; asked again, the rebuilt
    // mirror decides.
    #[tokio::test]
    async fn adoptions_overlapping_a_resync_are_undone() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (read_through, mirrored) = (grant(a, HOUR).await, grant(a, HOUR).await);
        let inner = b.shared.inner();
        let resync_meanwhile = || {
            let shared = b.shared.clone();
            *lock(&inner.cache_hook) =
                Some(Box::new(move || shared.inner().mirror.reset_for_resync()));
        };

        // Read through (not mirrored on B yet).
        resync_meanwhile();
        assert_eq!(resolve(b, &read_through.token).await, RESYNCED);
        assert!(b.ids.grant_expiration_ns(&read_through.sid).await.is_none());
        assert!(!inner.mirror.is_adopted(&read_through.key));

        // From the mirror, not adopted yet.
        inner.poll_once().await.unwrap();
        assert!(inner.mirror.get(&mirrored.key).is_some());
        resync_meanwhile();
        assert_eq!(resolve(b, &mirrored.token).await, RESYNCED);
        assert!(b.ids.grant_expiration_ns(&mirrored.sid).await.is_none());
        assert!(!inner.mirror.is_adopted(&mirrored.key));

        // The fast path of a session already open.
        assert!(matches!(resolve(b, &mirrored.token).await, Resolution::Ready(_)));
        assert!(inner.mirror.is_adopted(&mirrored.key));
        assert!(inner.mirror.get(&mirrored.key).is_some_and(|e| e.verified.is_some()));
        resync_meanwhile();
        assert_eq!(resolve(b, &mirrored.token).await, RESYNCED);

        // Nothing staged: both resolve again.
        assert!(matches!(resolve(b, &read_through.token).await, Resolution::Ready(_)));
        assert!(matches!(resolve(b, &mirrored.token).await, Resolution::Ready(_)));
    }

    // A replica serving, under the key asked for, an envelope that is not
    // that key's (another session's genuine record) refuses nothing and adopts
    // nothing: it does not open, and the replicated read decides.
    #[tokio::test]
    async fn a_replica_swapping_envelopes_adopts_nothing() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (target, decoy) = (grant(a, HOUR).await, grant(a, HOUR).await);
        let (liar, swapped) = (b.principal, decoy.record.sealed.clone());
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
        // The decoy's own token, against the target's key: claims of a
        // session that is not the key's.
        let crossed = TokenPayload { sid_uuid: target.sid_uuid, ..decoy.token.clone() };
        assert_eq!(resolve(b, &crossed).await, Resolution::Invalid("claims"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (1, 1));
        assert_eq!(b.shared.status().adopted_sessions, 0);
        assert!(b.ids.grant_expiration_ns(&decoy.sid).await.is_none());
        assert!(b.ids.grant_expiration_ns(&target.sid).await.is_none());
        // The genuine token: the replicated read finds the genuine record.
        cluster.clock.advance(Duration::from_secs(30));
        assert!(matches!(resolve(b, &target.token).await, Resolution::Ready(_)));
    }

    // While the canister is unreachable, a session this node never saw is
    // unavailable (never gone), and the ones it serves keep working.
    #[tokio::test]
    async fn an_outage_is_unavailable_never_gone() {
        let cluster = TestCluster::new(2);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (seen, unseen) = (grant(a, HOUR).await, grant(a, HOUR).await);
        assert!(matches!(resolve(b, &seen.token).await, Resolution::Ready(_)));
        cluster.canister.set_down(true);
        assert_eq!(resolve(b, &unseen.token).await, Resolution::Unavailable("transport"));
        assert!(matches!(resolve(b, &seen.token).await, Resolution::Ready(_)));
        assert!(!b.shared.inner().mirror.negative_contains(&unseen.key, cluster.clock.now_s()));
    }

    // A server whose session cache is full of active sessions cannot take
    // another: unavailable, and the session is not in its cache.
    #[tokio::test]
    async fn a_full_session_cache_is_unavailable() {
        let spec = ClusterSpec { nodes: 2, adopted_cap: 1, ..ClusterSpec::default() };
        let cluster = TestCluster::with_spec(spec);
        cluster.start().await;
        let (a, b) = (cluster.node(0), cluster.node(1));
        let (first, second) = (grant(a, HOUR).await, grant(a, HOUR).await);
        assert!(matches!(resolve(b, &first.token).await, Resolution::Ready(_)));
        assert_eq!(resolve(b, &second.token).await, Resolution::Unavailable("at_capacity"));
        assert!(b.ids.grant_expiration_ns(&second.sid).await.is_none());
        assert!(!b.shared.inner().mirror.is_adopted(&second.key));
        assert_eq!(b.shared.adopted_cap(), 1);
    }

    // Authoritative absences and deletions are gone: remembered (a repeat
    // costs no call), and the session leaves the cache that held it.
    #[tokio::test]
    async fn authoritative_absences_and_deletions_are_gone() {
        let cluster = TestCluster::new(3);
        cluster.start().await;
        let (a, b, c) = (cluster.node(0), cluster.node(1), cluster.node(2));
        let unknown = TokenPayload {
            sid_uuid: [0x55; 16],
            grant_exp_ns: cluster.clock.now_ns() + 3_600_000_000_000,
            consumed_at_s: cluster.clock.now_s(),
            at_bind: [1; 16],
        };
        assert_eq!(resolve(b, &unknown).await, Resolution::Gone("absent"));
        assert_eq!((query_reads(&cluster), replicated_reads(&cluster)), (3, 1));
        cluster.canister.reset_counters();
        assert_eq!(resolve(b, &unknown).await, Resolution::Gone("absent"));
        assert_eq!(cluster.canister.total_calls(), 0);

        let granted = grant(a, HOUR).await;
        assert!(matches!(resolve(b, &granted.token).await, Resolution::Ready(_)));
        cluster.canister.admin_purge_sessions(PurgeFilter::default()).unwrap();
        cluster.canister.tick();
        // C never saw it: asked, the canister says deleted.
        assert_eq!(resolve(c, &granted.token).await, Resolution::Gone("deleted"));
        assert!(c.shared.inner().mirror.is_final_tombstone(&granted.key));
        // B still serves it from its mirror until its replicated fetch ...
        assert!(matches!(resolve(b, &granted.token).await, Resolution::Ready(_)));
        b.shared.inner().replicated_fetch().await.unwrap();
        // ... which removed it from B's cache; the token is gone, no call.
        assert!(b.ids.grant_expiration_ns(&granted.sid).await.is_none());
        cluster.canister.reset_counters();
        assert_eq!(resolve(b, &granted.token).await, Resolution::Gone("deleted"));
        assert_eq!(cluster.canister.total_calls(), 0);
    }

    // The token step's helpers: the consumed record mirrored with its claims
    // and the session adopted as opened, after which the node resolves its
    // token with no call. A deletion that lands first wins over both.
    #[tokio::test]
    async fn the_token_step_mirrors_and_adopts_before_the_feed() {
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let a = cluster.node(0);
        let pending = put(a, HOUR).await;
        // Redeem's shortcut recognizes its own put by op_id.
        let found = a.shared.find_record(&pending.key).await.unwrap();
        assert_eq!(found.op_id, put_op(&pending.connect_secret));
        assert_eq!(found.consumed_at, None);

        let since = a.shared.mirror_generation();
        let granted = consume(a, pending).await;
        let opened = a.shared.open_record(&granted.key, &granted.record.sealed).unwrap();
        a.shared.mirror_consumed(since, &granted.record, &opened).unwrap();
        let sid = a.shared.adopt(&a.ids, &granted.ns, &opened, SessionOrigin::Opened).await;
        assert_eq!(sid.as_deref(), Ok(granted.sid.as_str()));
        cluster.canister.reset_counters();
        assert!(matches!(resolve(a, &granted.token).await, Resolution::Ready(_)));
        assert_eq!(cluster.canister.total_calls(), 0);

        // A final tombstone that lands while a session is being adopted.
        let late = grant(a, HOUR).await;
        let opened = a.shared.open_record(&late.key, &late.record.sealed).unwrap();
        let now_s = cluster.clock.now_s();
        let inner = a.shared.inner();
        inner.mirror.apply_final_tombstone(
            &late.key,
            late.record.seq,
            late.record.grant_expires_at,
            now_s,
        );
        let since = a.shared.mirror_generation();
        assert_eq!(
            a.shared.mirror_consumed(since, &late.record, &opened),
            Err(UpsertRefused::Deleted)
        );
        assert_eq!(
            a.shared.adopt(&a.ids, &late.ns, &opened, SessionOrigin::Opened).await,
            Err(AdoptFailure::Gone)
        );
        assert!(a.ids.grant_expiration_ns(&late.sid).await.is_none());
        a.shared.metrics().unavailable("token", "test");

        // A consume whose call overlapped an epoch resync is not mirrored: it
        // may predate the snapshot load the resync followed.
        let pending = put(a, HOUR).await;
        let since = a.shared.mirror_generation();
        let raced = consume(a, pending).await;
        inner.mirror.reset_for_resync();
        let opened = a.shared.open_record(&raced.key, &raced.record.sealed).unwrap();
        assert_eq!(
            a.shared.mirror_consumed(since, &raced.record, &opened),
            Err(UpsertRefused::Resynced)
        );
        assert!(inner.mirror.get(&raced.key).is_none());
    }
}
