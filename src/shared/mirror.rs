//! The mirror: this node's copy of the canister's session records, and the
//! bookkeeping that decides what this node may still honour.
//!
//! There is **one per process**, covering every namespace: the sync loop feeds
//! it from the change feed whatever server a record belongs to, so a server
//! attached late misses nothing. It is the **existence authority** for shared
//! sessions: a token is honoured only while its record is here (or a
//! read-through finds it), and the `Identities` of each server is merely a cache
//! of the sessions this node has opened ("adopted").
//!
//! What it holds, and why each part is bounded:
//!
//! - **Entries**, `key → MirrorEntry`: the record as the canister holds it,
//!   **still sealed**. The session key S is opened only when a session is used,
//!   so a process dump of a node that never served a session yields nothing
//!   without the keyring. Capped (`mirror_cap`), evicting the soonest grant
//!   expiry first: an evicted entry costs only a later read-through.
//! - **Final tombstones**, `key → (seq, grant_expires_at)`, learned from a
//!   replicated read. A deleted session never comes back: no query answer (one
//!   replica, unverified) may re-add it. Kept until `grant_expires_at +
//!   TOMBSTONE_GRACE`, past which every token of the session has expired on
//!   every node anyway. Deliberately **not** capped: forgetting one early would
//!   let a lying replica resurrect a purged session for the rest of its grant,
//!   and their number is bounded by the canister's own tombstones.
//! - **A negative cache** of keys an authoritative read found absent, so a
//!   burst of requests carrying a token for a vanished session costs one
//!   replicated read, not one each. Short-lived and capped: losing an entry only
//!   costs a read.
//! - **The adopted index**, `key → (ns, sid)`, of sessions opened into an
//!   attached `Identities`, so a final tombstone can evict the decrypted session
//!   too. It survives a resync: those sessions stay adopted and are re-validated
//!   on use.
//! - **A replicated-read budget** per key, so one token cannot make this node
//!   pay for more than one replicated `get_sessions` per
//!   [`REPLICATED_READ_INTERVAL_S`]. A slot spent before the clock stepped
//!   back counts as spent when the step is noticed, so it lasts one interval,
//!   not the step.
//! - **A generation**, moved on by every epoch resync (and by the sync loop's
//!   reset at its first page), so an answer read before a resync (by a
//!   request, while the loop rebuilt the mirror) cannot land in the rebuilt
//!   mirror ([`Generation`]).
//!
//! Every method takes the time it judges by (`now_s`, the [`Clock`] in
//! seconds) instead of reading a clock, so the rules are plain functions of
//! their inputs. The state sits behind one `std::sync::Mutex`, never held
//! across an `.await`: every method is synchronous.
//!
//! The file also holds [`SingleFlight`], which the read-through path and the
//! token exchange use so that concurrent requests for one key share one call.
//!
//! [`Clock`]: super::clock::Clock

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use imcp2_session_api::{SessionRecord, ID_LEN, TOMBSTONE_GRACE};

use super::keys::{ct_eq, record_key};

/// How long an authoritative absence is remembered (seconds). Long enough to
/// absorb a client's burst of retries with one read, short enough that a
/// record which appears later (a session created right after the read, seen
/// through a lagging replica) is not refused for long.
pub(crate) const NEGATIVE_TTL_S: u64 = 60;

/// The most keys the negative cache remembers; the oldest is forgotten first.
pub(crate) const NEGATIVE_CAP: usize = 10_000;

/// The least time between two replicated `get_sessions` reads of one key
/// (seconds). A replicated read is an update call, paid in cycles and about 2 s
/// of latency, and only a token that opened under the keyring can trigger one.
pub(crate) const REPLICATED_READ_INTERVAL_S: u64 = 30;

/// The most keys the replicated-read budget tracks at once. When every slot is
/// younger than [`REPLICATED_READ_INTERVAL_S`], further keys are refused a
/// replicated read (their requests answer 503, never a wrong 401) rather than
/// letting distinct keys buy an unbounded rate of update calls.
pub(crate) const REPLICATED_BUDGET_CAP: usize = 10_000;

/// Lock `mutex`, recovering the state if a thread panicked while holding it.
///
/// Shared by the sibling modules (`touch`, `exchange`, and `registrar`'s test
/// stub). Every structure behind
/// these locks is a cache or a budget that each method leaves usable even when
/// interrupted (a dangling index entry is skipped, a missing one only delays a
/// prune), so one panicked request must not turn every later one into a panic.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One mirrored record. No plaintext secret: `sealed` is the envelope as the
/// canister stores it, and `verified` holds only what the first successful
/// check of it established.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MirrorEntry {
    /// The namespace (server) the record belongs to: the key's first 16 bytes.
    pub(crate) ns: [u8; 16],
    /// The session id's uuid, from the opened record; with `ns` it derives the key.
    pub(crate) sid_uuid: [u8; 16],
    /// The `op_id` the record was put under, so a replayed redeem can recognise
    /// its own record here and skip both II and the put.
    pub(crate) op_id: [u8; ID_LEN],
    /// The record's change-feed position (0 until consumed). A lower one never
    /// replaces a higher one.
    pub(crate) seq: u64,
    /// When the record was stored (seconds, canister clock): authorization
    /// codes for it are stamped with this time.
    pub(crate) created_at: u64,
    /// The grant expiry (seconds, canister clock); the entry is pruned then.
    pub(crate) grant_expires_at: u64,
    /// When the authorization code was consumed; a token is honoured only for a
    /// consumed record.
    pub(crate) consumed_at: Option<u64>,
    /// The sealed record (`Purpose::Record`, context = the key).
    pub(crate) sealed: Vec<u8>,
    /// The claims the record was found to carry the first time it was opened
    /// and checked, so later requests compare against them without opening it
    /// again. `None` until then.
    pub(crate) verified: Option<VerifiedClaims>,
}

impl fmt::Debug for MirrorEntry {
    /// The envelope is S under the deployment key: its length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MirrorEntry")
            .field("ns", &hex::encode(self.ns))
            .field("seq", &self.seq)
            .field("grant_expires_at", &self.grant_expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("sealed", &format_args!("<{} bytes>", self.sealed.len()))
            .field("verified", &self.verified)
            .finish_non_exhaustive()
    }
}

/// What a record was found to say once it was opened: the token binding derived
/// from its S, its grant expiry, and its access level. Cached on the entry so
/// the decryption and the HKDF happen once per record, not once per request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedClaims {
    /// `at_bind(S)`: every access token for the session must carry it.
    pub(crate) at_bind: [u8; 16],
    /// The grant expiry sealed in the record (ns); a token's must equal it.
    pub(crate) grant_exp_ns: u64,
    /// The access level sealed in the record: `Some(true)` read-only,
    /// `Some(false)` full, `None` unknown.
    pub(crate) read_only: Option<bool>,
}

impl VerifiedClaims {
    /// Whether a token's binding is this record's, compared in constant time:
    /// the binding is what turns the deployment key into a usable token, so how
    /// many leading bytes a guess got right must not show in the timing.
    pub(crate) fn binds(&self, at_bind: &[u8; 16]) -> bool {
        ct_eq(&self.at_bind, at_bind)
    }
}

impl fmt::Debug for VerifiedClaims {
    /// The binding is a credential half: never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedClaims")
            .field("at_bind", &"<redacted>")
            .field("grant_exp_ns", &self.grant_exp_ns)
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Why [`Mirror::upsert`] left a record out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpsertRefused {
    /// The record's key is not `record_key(ns, sid_uuid)`, its `op_id` is not
    /// [`ID_LEN`] bytes, or it claims a state no canister produces (a feed
    /// position without a consumption, or the reverse): it does not describe
    /// the session it was offered as.
    Malformed,
    /// A final tombstone covers the key: the session was deleted, and only an
    /// epoch resync may forget that.
    Deleted,
    /// The mirror already holds a later state of the key (a higher `seq`).
    Stale,
    /// The mirror was rebuilt for a new epoch after the record was read
    /// ([`Mirror::upsert_since`]): the record may describe the canister state
    /// the rebuild discarded, so it is left out (a later read decides).
    Resynced,
}

/// The mirror's generation: how many times it was rebuilt for a new epoch, or
/// at the sync loop's first page ([`Mirror::reset_for_resync`]).
///
/// A read whose answer may change the mirror, made outside the sync loop (a
/// request's read-through, the token exchange's `consume_code`), takes the
/// generation **before** its call and hands it back with the answer
/// ([`Mirror::upsert_since`], [`Mirror::apply_final_tombstone_since`],
/// [`Mirror::negative_insert_since`]). If a resync ran meanwhile, the answer
/// may describe the canister state before a snapshot load (a session the load
/// lost, a deletion it undid), which the rebuilt mirror must not take in: no
/// later replicated page would ever correct it. The check and the write happen
/// under the mirror's one lock, so no resync can slip between them. (The sync
/// loop's own pages need no generation: the loop itself runs the resync, in
/// between its pages.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Generation(u64);

/// A deleted session, as a replicated read reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinalTombstone {
    seq: u64,
    grant_expires_at: u64,
}

impl FinalTombstone {
    /// When the tombstone may be forgotten: every token of the session has
    /// expired on every node by then.
    fn gc_at(&self) -> u64 {
        self.grant_expires_at.saturating_add(TOMBSTONE_GRACE)
    }
}

/// What [`Mirror::prune`] dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Pruned {
    /// Entries past their grant expiry.
    pub(crate) entries: usize,
    /// Final tombstones past their grace.
    pub(crate) tombstones: usize,
}

/// The mirror's sizes, for the `mirrored_records` / `adopted_sessions` gauges
/// and for logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MirrorCounts {
    /// Mirrored records.
    pub(crate) records: usize,
    /// Final tombstones held.
    pub(crate) tombstones: usize,
    /// Keys in the negative cache.
    pub(crate) negative: usize,
    /// Sessions in the adopted index.
    pub(crate) adopted: usize,
}

/// The process-wide mirror of the canister's session records. See the
/// [module docs](self).
pub(crate) struct Mirror {
    /// The most entries held; at least 1.
    cap: usize,
    state: Mutex<State>,
}

struct State {
    entries: HashMap<[u8; 32], MirrorEntry>,
    /// `(grant_expires_at, key)` of every entry: the prune order and the
    /// eviction order.
    by_expiry: BTreeSet<(u64, [u8; 32])>,
    tombstones: HashMap<[u8; 32], FinalTombstone>,
    /// `(gc_at, key)` of every tombstone.
    tombstones_by_gc: BTreeSet<(u64, [u8; 32])>,
    negative: Stamps,
    replicated: Stamps,
    adopted: HashMap<[u8; 32], ([u8; 16], String)>,
    /// Bumped by every [`Mirror::reset_for_resync`].
    generation: u64,
}

impl Mirror {
    /// An empty mirror holding at most `cap` records (`mirror_cap`; a cap of 0
    /// is taken as 1, so the record in use can always be held).
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            state: Mutex::new(State {
                entries: HashMap::new(),
                by_expiry: BTreeSet::new(),
                tombstones: HashMap::new(),
                tombstones_by_gc: BTreeSet::new(),
                negative: Stamps::new(NEGATIVE_TTL_S),
                replicated: Stamps::new(REPLICATED_READ_INTERVAL_S),
                adopted: HashMap::new(),
                generation: 0,
            }),
        }
    }

    /// The current [`Generation`]: take it before a call whose answer is to be
    /// applied with one of the `_since` methods.
    pub(crate) fn generation(&self) -> Generation {
        Generation(lock(&self.state).generation)
    }

    /// The entry under `key`, if mirrored.
    pub(crate) fn get(&self, key: &[u8; 32]) -> Option<MirrorEntry> {
        lock(&self.state).entries.get(key).cloned()
    }

    /// [`Self::get`], with the [`Generation`] the answer belongs to (read
    /// under the same lock), for a decision that awaits before it is
    /// recorded.
    pub(crate) fn get_with_generation(&self, key: &[u8; 32]) -> (Option<MirrorEntry>, Generation) {
        let state = lock(&self.state);
        (state.entries.get(key).cloned(), Generation(state.generation))
    }

    /// Mirror `record`, the session `sid_uuid` of namespace `ns`, which the
    /// caller has opened under AEAD (that is how it knows the sid) and found
    /// unexpired. The mirror does not judge time here: a record already past
    /// its grant would only take a slot until the next [`Self::prune`].
    ///
    /// Refused when the key is not that session's, when a final tombstone
    /// covers it (a deleted session never comes back; this is what makes a
    /// query `Live` harmless after a replicated `Deleted`), or when the entry
    /// held has a higher `seq` (a stale page or replica must not roll it back).
    /// An equal `seq` re-applies the record. The cached claims survive only if
    /// the envelope is unchanged, since they were read from it.
    ///
    /// Also refused: a record whose `seq` and `consumed_at` disagree. The
    /// canister assigns a record its feed position when, and only when, its
    /// code is consumed, so `seq == 0` exactly while `consumed_at` is `None`.
    /// Only the AEAD envelope is authenticated, not these fields, and a lying
    /// replica could otherwise pin an unconsumed state above every later one
    /// (an unconsumed record under a huge `seq`), so that the consumed record
    /// the token exchange then mirrors is refused as stale and every token of
    /// the session is judged against "not consumed". With the invariant
    /// enforced, any consumed state replaces an unconsumed one, and none rolls
    /// back to it.
    ///
    /// A new key at the cap evicts the entry whose grant expires soonest; an
    /// evicted session is read through again on its next use. Mirroring a key
    /// clears it from the negative cache: the record exists after all.
    ///
    /// For the sync loop's own pages. A record read elsewhere goes through
    /// [`Self::upsert_since`].
    pub(crate) fn upsert(
        &self,
        record: &SessionRecord,
        ns: &[u8; 16],
        sid_uuid: &[u8; 16],
    ) -> Result<(), UpsertRefused> {
        self.upsert_in(None, record, ns, sid_uuid)
    }

    /// [`Self::upsert`] of a record read while the mirror was at generation
    /// `since`: [`UpsertRefused::Resynced`] if it was rebuilt since.
    pub(crate) fn upsert_since(
        &self,
        since: Generation,
        record: &SessionRecord,
        ns: &[u8; 16],
        sid_uuid: &[u8; 16],
    ) -> Result<(), UpsertRefused> {
        self.upsert_in(Some(since), record, ns, sid_uuid)
    }

    fn upsert_in(
        &self,
        since: Option<Generation>,
        record: &SessionRecord,
        ns: &[u8; 16],
        sid_uuid: &[u8; 16],
    ) -> Result<(), UpsertRefused> {
        let key = record_key(ns, sid_uuid);
        if record.key.as_slice() != key.as_slice()
            || (record.seq == 0) != record.consumed_at.is_none()
        {
            return Err(UpsertRefused::Malformed);
        }
        let op_id: [u8; ID_LEN] =
            record.op_id.as_slice().try_into().map_err(|_| UpsertRefused::Malformed)?;

        let mut state = lock(&self.state);
        if since.is_some_and(|since| since != Generation(state.generation)) {
            return Err(UpsertRefused::Resynced);
        }
        if state.tombstones.contains_key(&key) {
            return Err(UpsertRefused::Deleted);
        }
        let previous = state.entries.get(&key);
        if previous.is_some_and(|held| held.seq > record.seq) {
            return Err(UpsertRefused::Stale);
        }
        let verified =
            previous.filter(|held| held.sealed == record.sealed).and_then(|held| held.verified);
        let entry = MirrorEntry {
            ns: *ns,
            sid_uuid: *sid_uuid,
            op_id,
            seq: record.seq,
            created_at: record.created_at,
            grant_expires_at: record.grant_expires_at,
            consumed_at: record.consumed_at,
            sealed: record.sealed.clone(),
            verified,
        };
        match state.entries.get(&key).map(|held| held.grant_expires_at) {
            Some(expiry) => {
                state.by_expiry.remove(&(expiry, key));
            }
            None => {
                while state.entries.len() >= self.cap {
                    let Some(oldest) = state.by_expiry.pop_first() else { break };
                    state.entries.remove(&oldest.1);
                }
            }
        }
        state.by_expiry.insert((entry.grant_expires_at, key));
        state.entries.insert(key, entry);
        state.negative.remove(&key);
        Ok(())
    }

    /// Cache the claims the entry under `key` was found to carry. `false` when
    /// the key is no longer mirrored (evicted or deleted meanwhile): nothing is
    /// cached, and the next request checks again.
    ///
    /// The claims need no tie to the envelope they were read from: a record is
    /// created once and never rewritten, so every envelope a key can carry
    /// opens to the same claims.
    pub(crate) fn set_verified(&self, key: &[u8; 32], claims: VerifiedClaims) -> bool {
        match lock(&self.state).entries.get_mut(key) {
            Some(entry) => {
                entry.verified = Some(claims);
                true
            }
            None => false,
        }
    }

    /// Forget the entry under `key` (for example one whose envelope turned out
    /// not to open). Not a tombstone: a later record for the key is accepted.
    #[cfg(test)]
    pub(crate) fn remove(&self, key: &[u8; 32]) {
        let mut state = lock(&self.state);
        if let Some(entry) = state.entries.remove(key) {
            state.by_expiry.remove(&(entry.grant_expires_at, *key));
        }
    }

    /// Apply a deletion a **replicated** read reported: record the final
    /// tombstone (kept until `grant_expires_at + TOMBSTONE_GRACE`), drop the
    /// entry, and remember the key as absent.
    ///
    /// Returns the `(ns, sid)` under which the session was adopted, and takes it
    /// out of the adopted index, so the caller can remove the decrypted session
    /// from that server's `Identities`. A repeated tombstone keeps the later of
    /// the two `seq`s and expiries.
    ///
    /// Never call this for a query answer: one replica's word may not delete
    /// anything.
    pub(crate) fn apply_final_tombstone(
        &self,
        key: &[u8; 32],
        seq: u64,
        grant_expires_at: u64,
        now_s: u64,
    ) -> Option<([u8; 16], String)> {
        Self::final_tombstone_locked(&mut lock(&self.state), key, seq, grant_expires_at, now_s)
    }

    /// [`Self::apply_final_tombstone`] of a deletion read while the mirror was
    /// at generation `since`; `Err(Resynced)`, applying nothing, if it was
    /// rebuilt since (the deletion may be one the snapshot load undid).
    pub(crate) fn apply_final_tombstone_since(
        &self,
        since: Generation,
        key: &[u8; 32],
        seq: u64,
        grant_expires_at: u64,
        now_s: u64,
    ) -> Result<Option<([u8; 16], String)>, UpsertRefused> {
        let mut state = lock(&self.state);
        if since != Generation(state.generation) {
            return Err(UpsertRefused::Resynced);
        }
        Ok(Self::final_tombstone_locked(&mut state, key, seq, grant_expires_at, now_s))
    }

    fn final_tombstone_locked(
        state: &mut State,
        key: &[u8; 32],
        seq: u64,
        grant_expires_at: u64,
        now_s: u64,
    ) -> Option<([u8; 16], String)> {
        let mut tombstone = FinalTombstone { seq, grant_expires_at };
        if let Some(held) = state.tombstones.get(key).copied() {
            state.tombstones_by_gc.remove(&(held.gc_at(), *key));
            tombstone.seq = tombstone.seq.max(held.seq);
            tombstone.grant_expires_at = tombstone.grant_expires_at.max(held.grant_expires_at);
        }
        state.tombstones_by_gc.insert((tombstone.gc_at(), *key));
        state.tombstones.insert(*key, tombstone);
        if let Some(entry) = state.entries.remove(key) {
            state.by_expiry.remove(&(entry.grant_expires_at, *key));
        }
        state.negative.insert_evicting(*key, now_s, NEGATIVE_CAP);
        state.adopted.remove(key)
    }

    /// Whether a final tombstone covers `key`: the session is gone for good.
    pub(crate) fn is_final_tombstone(&self, key: &[u8; 32]) -> bool {
        lock(&self.state).tombstones.contains_key(key)
    }

    /// Remember that an authoritative read found no record under `key`, for
    /// [`NEGATIVE_TTL_S`]. At [`NEGATIVE_CAP`] the oldest key is forgotten.
    #[cfg(test)]
    pub(crate) fn negative_insert(&self, key: &[u8; 32], now_s: u64) {
        lock(&self.state).negative.insert_evicting(*key, now_s, NEGATIVE_CAP);
    }

    /// Remember that an authoritative read made while the mirror was at
    /// generation `since` found no record under `key`, for [`NEGATIVE_TTL_S`]
    /// (at [`NEGATIVE_CAP`] the oldest key is forgotten); `false`, remembering
    /// nothing, if the mirror was rebuilt since.
    pub(crate) fn negative_insert_since(
        &self,
        since: Generation,
        key: &[u8; 32],
        now_s: u64,
    ) -> bool {
        let mut state = lock(&self.state);
        if since != Generation(state.generation) {
            return false;
        }
        state.negative.insert_evicting(*key, now_s, NEGATIVE_CAP);
        true
    }

    /// Whether an authoritative read found no record under `key` less than
    /// [`NEGATIVE_TTL_S`] ago.
    pub(crate) fn negative_contains(&self, key: &[u8; 32], now_s: u64) -> bool {
        lock(&self.state).negative.is_fresh(key, now_s)
    }

    /// Record that the session under `key` was adopted into the `Identities`
    /// of namespace `ns` as `sid`.
    ///
    /// [`UpsertRefused::Deleted`], recording nothing, when a final tombstone
    /// covers `key`: the session was deleted while it was being adopted (the
    /// adoption awaits, and the sync loop may apply a replicated `Deleted`
    /// meanwhile, finding nothing in this index to hand back). The caller must
    /// then remove the session it just adopted, or its decrypted S would stay
    /// in `Identities` with no tombstone left to evict it. Checking and
    /// recording under one lock is what closes that window.
    ///
    /// With `since` (the generation the adopted record was read at, for a
    /// read-through), [`UpsertRefused::Resynced`] when the mirror was rebuilt
    /// meanwhile: the record may be one the snapshot load lost, and the caller
    /// removes the session again just as well.
    pub(crate) fn note_adopted(
        &self,
        since: Option<Generation>,
        key: &[u8; 32],
        ns: &[u8; 16],
        sid: String,
    ) -> Result<(), UpsertRefused> {
        let mut state = lock(&self.state);
        if since.is_some_and(|since| since != Generation(state.generation)) {
            return Err(UpsertRefused::Resynced);
        }
        if state.tombstones.contains_key(key) {
            return Err(UpsertRefused::Deleted);
        }
        state.adopted.insert(*key, (*ns, sid));
        Ok(())
    }

    /// Whether the session under `key` is in the adopted index.
    pub(crate) fn is_adopted(&self, key: &[u8; 32]) -> bool {
        lock(&self.state).adopted.contains_key(key)
    }

    /// Take `key` out of the adopted index (its session left `Identities`).
    pub(crate) fn forget_adopted(&self, key: &[u8; 32]) {
        lock(&self.state).adopted.remove(key);
    }

    /// Keep only the adopted sessions for which `still_present(ns, sid)` holds,
    /// on every reaper tick: `Identities` drops sessions on its own (expiry,
    /// idle reaping, capacity), and this index must not outlive them.
    pub(crate) fn prune_adopted(&self, mut still_present: impl FnMut(&[u8; 16], &str) -> bool) {
        lock(&self.state).adopted.retain(|_, (ns, sid)| still_present(ns, sid));
    }

    /// Whether this node may make a replicated `get_sessions` read of `key` now,
    /// and if so, spend the key's budget: `true` at most once per
    /// [`REPLICATED_READ_INTERVAL_S`] per key, and never while
    /// [`REPLICATED_BUDGET_CAP`] other keys have spent theirs within it.
    ///
    /// A slot spent in the future (the clock stepped back since) is first
    /// taken as spent now ([`Stamps::reanchor`]): the key, and a budget full
    /// of such slots, wait one interval from now, not the size of the step,
    /// which would answer their requests 503 (`read_budget`) all that time.
    pub(crate) fn replicated_allowed(&self, key: &[u8; 32], now_s: u64) -> bool {
        let mut state = lock(&self.state);
        let budget = &mut state.replicated;
        budget.reanchor(now_s);
        budget.expire(now_s);
        if budget.is_fresh(key, now_s) || budget.len() >= REPLICATED_BUDGET_CAP {
            return false;
        }
        budget.insert(*key, now_s);
        true
    }

    /// Start over for an epoch resync: forget every entry, final tombstone and
    /// negative answer, all of which describe the canister state before the
    /// snapshot load. The sync loop's first page does the same with what
    /// requests wrote before the epoch was known, which may describe it too.
    ///
    /// The adopted index stays (those sessions are still open in `Identities`
    /// and are re-validated on use against the rebuilt mirror or a read-through),
    /// and so does the replicated-read budget, which bounds cost rather than
    /// describing the canister.
    ///
    /// Moves the [`Generation`] on, so that answers read before the rebuild are
    /// refused by the `_since` methods.
    pub(crate) fn reset_for_resync(&self) {
        let mut state = lock(&self.state);
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
        state.by_expiry.clear();
        state.tombstones.clear();
        state.tombstones_by_gc.clear();
        state.negative.clear();
    }

    /// Drop what time has made useless: entries whose grant expired (at
    /// `grant_expires_at <= now_s`, as the canister removes them), tombstones
    /// past their grace, and expired negative answers and budget slots.
    pub(crate) fn prune(&self, now_s: u64) -> Pruned {
        let mut state = lock(&self.state);
        let mut pruned = Pruned::default();
        while let Some(&(expiry, key)) = state.by_expiry.first() {
            if expiry > now_s {
                break;
            }
            state.by_expiry.pop_first();
            if state.entries.remove(&key).is_some() {
                pruned.entries += 1;
            }
        }
        while let Some(&(gc_at, key)) = state.tombstones_by_gc.first() {
            if gc_at > now_s {
                break;
            }
            state.tombstones_by_gc.pop_first();
            if state.tombstones.remove(&key).is_some() {
                pruned.tombstones += 1;
            }
        }
        state.negative.expire(now_s);
        state.replicated.expire(now_s);
        pruned
    }

    /// Whether the mirror holds anything that describes the canister: an
    /// entry, a final tombstone or a negative answer. (The adopted index and
    /// the budget describe this node.) The sync loop asks before its first
    /// replicated page, to drop what requests wrote while the epoch was
    /// unknown (`Inner::replicated_fetch`).
    pub(crate) fn holds_canister_state(&self) -> bool {
        let state = lock(&self.state);
        !state.entries.is_empty() || !state.tombstones.is_empty() || state.negative.len() > 0
    }

    /// The current sizes.
    pub(crate) fn counts(&self) -> MirrorCounts {
        let state = lock(&self.state);
        MirrorCounts {
            records: state.entries.len(),
            tombstones: state.tombstones.len(),
            negative: state.negative.len(),
            adopted: state.adopted.len(),
        }
    }
}

/// Keys stamped with the second they were last stamped, fresh for `ttl`
/// seconds: the negative cache and the replicated-read budget.
struct Stamps {
    ttl: u64,
    at: HashMap<[u8; 32], u64>,
    /// `(stamped_at, key)` of every key, oldest first.
    order: BTreeSet<(u64, [u8; 32])>,
}

impl Stamps {
    fn new(ttl: u64) -> Self {
        Self { ttl, at: HashMap::new(), order: BTreeSet::new() }
    }

    fn len(&self) -> usize {
        self.at.len()
    }

    /// Whether `key` was stamped less than `ttl` ago. A stamp from the future
    /// (the clock stepped back) counts as fresh.
    ///
    /// That is the safe reading for the negative cache, and it is kept there:
    /// an authoritative absence held for longer refuses longer a key that has
    /// no record to come back to (a genuine token exists only once its record
    /// does, so its record is gone; only a snapshot load restores one, and the
    /// resync that follows clears the cache). For the replicated-read budget
    /// it would refuse the key's reads (503 `read_budget`) for the size of the
    /// step: [`Mirror::replicated_allowed`] first moves such stamps to now
    /// ([`Self::reanchor`]).
    fn is_fresh(&self, key: &[u8; 32], now_s: u64) -> bool {
        self.at.get(key).is_some_and(|&at| at.saturating_add(self.ttl) > now_s)
    }

    /// Move every stamp from the future (the clock stepped back since it was
    /// taken) to `now_s`, so it is fresh for `ttl` from now and no longer.
    /// The future stamps are the newest, so this costs one look at the
    /// newest stamp when there are none.
    fn reanchor(&mut self, now_s: u64) {
        while let Some(&(at, key)) = self.order.last() {
            if at <= now_s {
                break;
            }
            self.order.pop_last();
            self.order.insert((now_s, key));
            self.at.insert(key, now_s);
        }
    }

    /// Stamp `key` at `now_s`, replacing an earlier stamp.
    fn insert(&mut self, key: [u8; 32], now_s: u64) {
        if let Some(previous) = self.at.insert(key, now_s) {
            self.order.remove(&(previous, key));
        }
        self.order.insert((now_s, key));
    }

    /// Stamp `key`, first forgetting expired stamps and then, at `cap`, the
    /// oldest ones.
    fn insert_evicting(&mut self, key: [u8; 32], now_s: u64, cap: usize) {
        self.expire(now_s);
        if !self.at.contains_key(&key) {
            while self.at.len() >= cap {
                let Some((_, oldest)) = self.order.pop_first() else { break };
                self.at.remove(&oldest);
            }
        }
        self.insert(key, now_s);
    }

    fn remove(&mut self, key: &[u8; 32]) {
        if let Some(at) = self.at.remove(key) {
            self.order.remove(&(at, *key));
        }
    }

    /// Forget every stamp at least `ttl` old.
    fn expire(&mut self, now_s: u64) {
        while let Some(&(at, key)) = self.order.first() {
            if at.saturating_add(self.ttl) > now_s {
                break;
            }
            self.order.pop_first();
            self.at.remove(&key);
        }
    }

    fn clear(&mut self) {
        self.at.clear();
        self.order.clear();
    }
}

/// One in-flight computation per key, whose result every caller that asked
/// while it ran shares: concurrent read-throughs of one record make one
/// canister call, and concurrent token requests for one code one exchange.
///
/// Results are shared only between callers that overlap; nothing is cached once
/// the flight lands (a caller arriving later starts a new one), so a failure is
/// never served to a request that did not wait for it. Keep whatever should
/// outlive the flight (an outcome, a budget) in the caller's own structure, and
/// re-check it inside the work: a flight that landed just before a new one
/// started has updated it.
///
/// Cancellation-safe: callers are request futures, and a client may drop one at
/// any `.await`. When the caller running the work is dropped, a waiting caller
/// finds no result and runs its own work in its place; when every caller is
/// dropped, the last one out removes the flight, so nothing is left behind.
pub(crate) struct SingleFlight<K, V> {
    flights: Mutex<HashMap<K, Flight<V>>>,
}

/// A flight's result slot. Its async lock is held by the caller running the
/// work; waiters queue on it and read the result once it is released.
type Slot<V> = Arc<tokio::sync::Mutex<Option<V>>>;

/// A flight in the map: its slot, and how many callers are in it.
struct Flight<V> {
    slot: Slot<V>,
    /// Callers that joined and have not left yet. Counted explicitly, under the
    /// map's lock, both on joining and on leaving, so the last caller out knows
    /// it is the last. (The slot's `Arc` count would not do: a caller drops its
    /// handle after giving up the map's lock, so two callers cancelled at once
    /// could each still see the other's handle, both leave the flight in place,
    /// and strand it in the map forever.)
    holders: usize,
}

impl<K: Eq + Hash + Clone, V: Clone> SingleFlight<K, V> {
    /// No flights.
    pub(crate) fn new() -> Self {
        Self { flights: Mutex::new(HashMap::new()) }
    }

    /// Run `work` for `key`, or share the result of the run already in flight
    /// for it.
    pub(crate) async fn run<F, Fut>(&self, key: K, work: F) -> V
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V>,
    {
        let slot = {
            let mut flights = lock(&self.flights);
            let flight = flights
                .entry(key.clone())
                .or_insert_with(|| Flight { slot: Slot::default(), holders: 0 });
            flight.holders += 1;
            Arc::clone(&flight.slot)
        };
        // Held for as long as this caller is in the flight, however it leaves.
        let _hold = Hold { owner: self, key: &key, slot: &slot };
        let mut result_slot = slot.lock().await;
        if let Some(shared) = result_slot.as_ref() {
            return shared.clone();
        }
        let result = work().await;
        // Retire the flight before publishing, still under its lock, so no
        // caller can join a flight that has already landed; those already in it
        // read the result from the handle they hold.
        self.retire(&key, &slot);
        *result_slot = Some(result.clone());
        result
    }

    /// Take the flight of `slot` out of the map, if it is still the one there
    /// for `key`.
    fn retire(&self, key: &K, slot: &Slot<V>) {
        let mut flights = lock(&self.flights);
        if flights.get(key).is_some_and(|current| Arc::ptr_eq(&current.slot, slot)) {
            flights.remove(key);
        }
    }

    /// How many flights are in the map.
    #[cfg(test)]
    fn in_flight(&self) -> usize {
        lock(&self.flights).len()
    }
}

/// A caller's hold on a flight. When the last holder of a flight that never
/// published leaves (every caller was cancelled), it removes the flight.
struct Hold<'a, K: Eq + Hash, V> {
    owner: &'a SingleFlight<K, V>,
    key: &'a K,
    slot: &'a Slot<V>,
}

impl<K: Eq + Hash, V> Drop for Hold<'_, K, V> {
    fn drop(&mut self) {
        // A flight that published was retired by its runner, and the key may
        // now hold a newer flight, which this caller never joined: leave both
        // alone. Otherwise this caller leaves; if it was the last, nobody is
        // left to take the work over, and the flight goes.
        let mut flights = lock(&self.owner.flights);
        let Some(flight) = flights.get_mut(self.key) else { return };
        if !Arc::ptr_eq(&flight.slot, self.slot) {
            return;
        }
        flight.holders = flight.holders.saturating_sub(1);
        if flight.holders == 0 {
            flights.remove(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::Notify;
    use tokio::task::JoinSet;

    use super::*;

    const NS: [u8; 16] = [7; 16];
    const T0: u64 = 1_800_000_000;

    fn sid(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn key(n: u8) -> [u8; 32] {
        record_key(&NS, &sid(n))
    }

    /// A consumed record of session `n` at `seq`, expiring at `grant`.
    fn record(n: u8, seq: u64, grant: u64) -> SessionRecord {
        SessionRecord {
            key: key(n).to_vec(),
            seq,
            op_id: vec![n; ID_LEN],
            created_at: T0,
            grant_expires_at: grant,
            last_active_at: T0,
            consumed_at: Some(T0 + 1),
            sealed: vec![0xA0, n, 1, 2, 3],
        }
    }

    fn claims() -> VerifiedClaims {
        VerifiedClaims { at_bind: [9; 16], grant_exp_ns: 42, read_only: Some(false) }
    }

    /// Let every spawned task run until it waits on something.
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn an_upserted_record_is_mirrored_sealed_and_redacted_in_debug() {
        let mirror = Mirror::new(10);
        assert_eq!(mirror.get(&key(1)), None);
        assert_eq!(mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)), Ok(()));
        let entry = mirror.get(&key(1)).unwrap();
        assert_eq!(entry.ns, NS);
        assert_eq!(entry.sid_uuid, sid(1));
        assert_eq!(entry.op_id, [1; ID_LEN]);
        assert_eq!(entry.seq, 5);
        assert_eq!(entry.grant_expires_at, T0 + 3_600);
        assert_eq!(entry.consumed_at, Some(T0 + 1));
        assert_eq!(entry.sealed, vec![0xA0, 1, 1, 2, 3]);
        assert_eq!(entry.verified, None);

        assert!(mirror.set_verified(&key(1), claims()));
        let shown = format!("{:?}", mirror.get(&key(1)).unwrap());
        assert!(shown.contains("<5 bytes>"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(!shown.contains("160"), "no envelope byte may show: {shown}");
        assert!(!shown.contains("9, 9"), "the binding may not show: {shown}");
    }

    // A record must describe the session it is offered as: the key derives from
    // (ns, sid), and the op_id has its fixed length.
    #[test]
    fn a_record_that_is_not_the_named_sessions_is_refused() {
        let mirror = Mirror::new(10);
        let rec = record(1, 5, T0 + 3_600);
        assert_eq!(mirror.upsert(&rec, &NS, &sid(2)), Err(UpsertRefused::Malformed));
        assert_eq!(mirror.upsert(&rec, &[8; 16], &sid(1)), Err(UpsertRefused::Malformed));
        let short_key = SessionRecord { key: key(1)[..31].to_vec(), ..rec.clone() };
        assert_eq!(mirror.upsert(&short_key, &NS, &sid(1)), Err(UpsertRefused::Malformed));
        let short_op = SessionRecord { op_id: vec![1; ID_LEN - 1], ..rec };
        assert_eq!(mirror.upsert(&short_op, &NS, &sid(1)), Err(UpsertRefused::Malformed));
        assert_eq!(mirror.counts().records, 0);
    }

    #[test]
    fn a_lower_seq_never_replaces_a_higher_one() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)).unwrap();
        assert!(mirror.set_verified(&key(1), claims()));

        assert_eq!(
            mirror.upsert(&record(1, 4, T0 + 3_600), &NS, &sid(1)),
            Err(UpsertRefused::Stale)
        );
        assert_eq!(mirror.get(&key(1)).unwrap().seq, 5);

        // The same seq re-applies; a later one replaces. The cached claims stay
        // while the envelope is the one they were read from.
        assert_eq!(mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)), Ok(()));
        assert_eq!(mirror.upsert(&record(1, 9, T0 + 7_200), &NS, &sid(1)), Ok(()));
        let entry = mirror.get(&key(1)).unwrap();
        assert_eq!((entry.seq, entry.grant_expires_at), (9, T0 + 7_200));
        assert_eq!(entry.verified, Some(claims()));

        let resealed = SessionRecord { sealed: vec![1, 2], ..record(1, 10, T0 + 7_200) };
        mirror.upsert(&resealed, &NS, &sid(1)).unwrap();
        assert_eq!(mirror.get(&key(1)).unwrap().verified, None, "claims of another envelope");

        // The expiry index followed the replacement: pruned at the new expiry.
        assert_eq!(mirror.prune(T0 + 3_600), Pruned::default());
        assert_eq!(mirror.prune(T0 + 7_200).entries, 1);
    }

    #[test]
    fn claims_are_cached_only_for_a_mirrored_key_and_compared_in_full() {
        let mirror = Mirror::new(10);
        assert!(!mirror.set_verified(&key(1), claims()));
        mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)).unwrap();
        assert!(mirror.set_verified(&key(1), claims()));
        let cached = mirror.get(&key(1)).unwrap().verified.unwrap();
        assert!(cached.binds(&[9; 16]));
        let mut off_by_one = [9; 16];
        off_by_one[15] = 8;
        assert!(!cached.binds(&off_by_one));

        mirror.remove(&key(1));
        assert_eq!(mirror.get(&key(1)), None);
        assert!(!mirror.set_verified(&key(1), claims()));
        // Removal is not a deletion: the record may come back.
        assert_eq!(mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)), Ok(()));
    }

    // A replicated deletion is final: the entry goes, the key is remembered as
    // absent, the adopted session is handed back for removal, and no later
    // record (a lying replica's, a stale page's) brings it back.
    #[test]
    fn a_final_tombstone_removes_and_blocks_the_session() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)).unwrap();
        assert_eq!(mirror.note_adopted(None, &key(1), &NS, "sess-1".into()), Ok(()));
        assert!(mirror.is_adopted(&key(1)));

        let adopted = mirror.apply_final_tombstone(&key(1), 6, T0 + 3_600, T0);
        assert_eq!(adopted, Some((NS, "sess-1".to_string())));
        assert!(!mirror.is_adopted(&key(1)), "handed back once");
        assert!(mirror.is_final_tombstone(&key(1)));
        assert_eq!(mirror.get(&key(1)), None);
        assert!(mirror.negative_contains(&key(1), T0));
        assert_eq!(
            mirror.upsert(&record(1, 99, T0 + 3_600), &NS, &sid(1)),
            Err(UpsertRefused::Deleted)
        );

        // Nothing adopted: nothing handed back. A key never mirrored still gets
        // its tombstone.
        assert_eq!(mirror.apply_final_tombstone(&key(2), 7, T0 + 60, T0), None);
        assert!(mirror.is_final_tombstone(&key(2)));
        assert!(!mirror.is_final_tombstone(&key(3)));
        assert_eq!(mirror.counts().tombstones, 2);
    }

    // A deletion applied while the session was being adopted (after resolve
    // checked for a tombstone, before it noted the adoption) is not lost: the
    // adoption is refused, so the caller removes the session it just opened.
    #[test]
    fn an_adoption_under_a_final_tombstone_is_refused() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)).unwrap();
        assert_eq!(mirror.apply_final_tombstone(&key(1), 6, T0 + 3_600, T0), None);
        assert_eq!(
            mirror.note_adopted(None, &key(1), &NS, "sess-1".into()),
            Err(UpsertRefused::Deleted)
        );
        assert!(!mirror.is_adopted(&key(1)));
        assert_eq!(mirror.counts().adopted, 0);
        // Once the tombstone is gone (a resync), adoption is recorded again.
        mirror.reset_for_resync();
        assert_eq!(mirror.note_adopted(None, &key(1), &NS, "sess-1".into()), Ok(()));
    }

    // Only the envelope is authenticated: `seq` and `consumed_at` must agree as
    // the canister keeps them, so an unconsumed state can neither be pinned
    // above the consumed one nor replace it.
    #[test]
    fn a_record_whose_feed_position_and_consumption_disagree_is_refused() {
        let mirror = Mirror::new(10);
        let unconsumed = SessionRecord { seq: 0, consumed_at: None, ..record(1, 0, T0 + 3_600) };
        let pinned = SessionRecord { seq: u64::MAX, ..unconsumed.clone() };
        assert_eq!(mirror.upsert(&pinned, &NS, &sid(1)), Err(UpsertRefused::Malformed));
        let fed_unconsumed = SessionRecord { seq: 0, ..record(1, 0, T0 + 3_600) };
        assert_eq!(mirror.upsert(&fed_unconsumed, &NS, &sid(1)), Err(UpsertRefused::Malformed));
        assert_eq!(mirror.counts().records, 0);

        // The honest progression: unconsumed (the redeem shortcut's view), then
        // consumed; never back.
        assert_eq!(mirror.upsert(&unconsumed, &NS, &sid(1)), Ok(()));
        assert_eq!(mirror.get(&key(1)).unwrap().consumed_at, None);
        assert_eq!(mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)), Ok(()));
        assert_eq!(mirror.get(&key(1)).unwrap().consumed_at, Some(T0 + 1));
        assert_eq!(mirror.upsert(&unconsumed, &NS, &sid(1)), Err(UpsertRefused::Stale));
        assert_eq!(mirror.get(&key(1)).unwrap().seq, 5);
    }

    #[test]
    fn tombstones_outlive_the_grant_by_the_grace_and_no_longer() {
        let mirror = Mirror::new(10);
        mirror.apply_final_tombstone(&key(1), 6, T0 + 100, T0);
        // A repeat with an earlier expiry keeps the later one.
        mirror.apply_final_tombstone(&key(1), 3, T0 + 50, T0);
        assert_eq!(mirror.prune(T0 + 100 + TOMBSTONE_GRACE - 1).tombstones, 0);
        assert!(mirror.is_final_tombstone(&key(1)));
        assert_eq!(mirror.prune(T0 + 100 + TOMBSTONE_GRACE).tombstones, 1);
        assert!(!mirror.is_final_tombstone(&key(1)));
        assert_eq!(mirror.counts().tombstones, 0);
    }

    #[test]
    fn entries_are_pruned_at_their_grant_expiry() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 1, T0 + 10), &NS, &sid(1)).unwrap();
        mirror.upsert(&record(2, 2, T0 + 20), &NS, &sid(2)).unwrap();
        assert_eq!(mirror.prune(T0 + 9), Pruned::default());
        assert_eq!(mirror.prune(T0 + 10), Pruned { entries: 1, tombstones: 0 });
        assert_eq!(mirror.get(&key(1)), None);
        assert!(mirror.get(&key(2)).is_some());
        assert_eq!(mirror.prune(T0 + 1_000).entries, 1);
        assert_eq!(mirror.counts(), MirrorCounts::default());
    }

    // At the cap a new key evicts the soonest grant expiry; re-applying a held
    // key evicts nothing.
    #[test]
    fn the_cap_evicts_the_soonest_grant_expiry() {
        let mirror = Mirror::new(3);
        mirror.upsert(&record(1, 1, T0 + 300), &NS, &sid(1)).unwrap();
        mirror.upsert(&record(2, 2, T0 + 100), &NS, &sid(2)).unwrap();
        mirror.upsert(&record(3, 3, T0 + 200), &NS, &sid(3)).unwrap();
        mirror.upsert(&record(1, 4, T0 + 300), &NS, &sid(1)).unwrap();
        assert_eq!(mirror.counts().records, 3);

        mirror.upsert(&record(4, 5, T0 + 400), &NS, &sid(4)).unwrap();
        assert_eq!(mirror.counts().records, 3);
        assert_eq!(mirror.get(&key(2)), None, "the soonest expiry goes first");
        mirror.upsert(&record(5, 6, T0 + 50), &NS, &sid(5)).unwrap();
        assert_eq!(mirror.get(&key(3)), None);
        assert!(mirror.get(&key(5)).is_some(), "the record in use is always held");
        for n in [1, 4] {
            assert!(mirror.get(&key(n)).is_some());
        }

        // A cap of zero still holds the record in use.
        let tiny = Mirror::new(0);
        tiny.upsert(&record(1, 1, T0 + 300), &NS, &sid(1)).unwrap();
        tiny.upsert(&record(2, 2, T0 + 400), &NS, &sid(2)).unwrap();
        assert_eq!(tiny.counts().records, 1);
        assert!(tiny.get(&key(2)).is_some());
    }

    #[test]
    fn negative_answers_last_sixty_seconds_and_yield_to_a_record() {
        let mirror = Mirror::new(10);
        mirror.negative_insert(&key(1), T0);
        assert!(mirror.negative_contains(&key(1), T0 + NEGATIVE_TTL_S - 1));
        assert!(!mirror.negative_contains(&key(1), T0 + NEGATIVE_TTL_S));
        assert!(!mirror.negative_contains(&key(2), T0));

        // A record that turns up after all clears its negative answer.
        mirror.negative_insert(&key(2), T0);
        mirror.upsert(&record(2, 1, T0 + 3_600), &NS, &sid(2)).unwrap();
        assert!(!mirror.negative_contains(&key(2), T0));

        mirror.prune(T0 + NEGATIVE_TTL_S);
        assert_eq!(mirror.counts().negative, 0);
    }

    #[test]
    fn the_negative_cache_forgets_its_oldest_answer_when_full() {
        let mirror = Mirror::new(10);
        let keys: Vec<[u8; 32]> = (0..=NEGATIVE_CAP as u32)
            .map(|n| {
                let mut k = [0; 32];
                k[..4].copy_from_slice(&n.to_be_bytes());
                k
            })
            .collect();
        // The first key a second before the others, so the oldest is unique.
        mirror.negative_insert(&keys[0], T0);
        for k in &keys[1..NEGATIVE_CAP] {
            mirror.negative_insert(k, T0 + 1);
        }
        assert_eq!(mirror.counts().negative, NEGATIVE_CAP);
        mirror.negative_insert(&keys[NEGATIVE_CAP], T0 + 1);
        assert_eq!(mirror.counts().negative, NEGATIVE_CAP);
        assert!(!mirror.negative_contains(&keys[0], T0 + 1), "the oldest is forgotten");
        assert!(mirror.negative_contains(&keys[1], T0 + 1));
        assert!(mirror.negative_contains(&keys[NEGATIVE_CAP], T0 + 1));
    }

    #[test]
    fn the_adopted_index_follows_identities() {
        let mirror = Mirror::new(10);
        for n in 1..=3 {
            assert_eq!(mirror.note_adopted(None, &key(n), &NS, format!("sess-{n}")), Ok(()));
        }
        mirror.forget_adopted(&key(1));
        assert!(!mirror.is_adopted(&key(1)));
        mirror.prune_adopted(|ns, sid| {
            assert_eq!(ns, &NS);
            sid != "sess-2"
        });
        assert!(!mirror.is_adopted(&key(2)));
        assert!(mirror.is_adopted(&key(3)));
        assert_eq!(mirror.counts().adopted, 1);
    }

    // A resync forgets every statement about the old canister state, and keeps
    // what this node itself holds (adopted sessions) or spends (the budget).
    #[test]
    fn a_resync_forgets_the_canister_state_but_not_the_adopted_sessions() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 1, T0 + 3_600), &NS, &sid(1)).unwrap();
        mirror.apply_final_tombstone(&key(2), 2, T0 + 3_600, T0);
        mirror.negative_insert(&key(3), T0);
        assert_eq!(mirror.note_adopted(None, &key(4), &NS, "sess-4".into()), Ok(()));
        assert!(mirror.replicated_allowed(&key(5), T0));

        mirror.reset_for_resync();
        assert_eq!(
            mirror.counts(),
            MirrorCounts { records: 0, tombstones: 0, negative: 0, adopted: 1 }
        );
        assert!(!mirror.is_final_tombstone(&key(2)));
        assert!(!mirror.negative_contains(&key(3), T0));
        assert!(mirror.is_adopted(&key(4)));
        assert!(!mirror.replicated_allowed(&key(5), T0), "the budget is not reset");
        // A record deleted before the snapshot load may come back after it.
        assert_eq!(mirror.upsert(&record(2, 3, T0 + 3_600), &NS, &sid(2)), Ok(()));
    }

    // An answer read before a resync must not land in the rebuilt mirror: not a
    // record (the load may have lost the session), not a deletion (the load may
    // have undone it), not an absence. Taken after the resync, it does.
    #[test]
    fn answers_read_before_a_resync_are_refused_after_it() {
        let mirror = Mirror::new(10);
        let before = mirror.generation();
        assert_eq!(mirror.upsert_since(before, &record(1, 5, T0 + 3_600), &NS, &sid(1)), Ok(()));
        mirror.reset_for_resync();
        assert_ne!(mirror.generation(), before);

        assert_eq!(
            mirror.upsert_since(before, &record(2, 6, T0 + 3_600), &NS, &sid(2)),
            Err(UpsertRefused::Resynced)
        );
        assert_eq!(
            mirror.apply_final_tombstone_since(before, &key(3), 7, T0 + 3_600, T0),
            Err(UpsertRefused::Resynced)
        );
        assert!(!mirror.negative_insert_since(before, &key(4), T0));
        assert_eq!(mirror.counts(), MirrorCounts::default());

        let after = mirror.generation();
        assert_eq!(mirror.upsert_since(after, &record(2, 6, T0 + 3_600), &NS, &sid(2)), Ok(()));
        assert_eq!(mirror.apply_final_tombstone_since(after, &key(3), 7, T0 + 3_600, T0), Ok(None));
        assert!(mirror.negative_insert_since(after, &key(4), T0));
        assert!(mirror.get(&key(2)).is_some() && mirror.is_final_tombstone(&key(3)));
        assert!(mirror.negative_contains(&key(4), T0));
        // The loop's own writes are not generation-bound.
        mirror.reset_for_resync();
        assert_eq!(mirror.upsert(&record(5, 8, T0 + 3_600), &NS, &sid(5)), Ok(()));
    }

    // An adoption of a record read before a resync is refused after it (the
    // caller removes the session again), and an entry is read with the
    // generation it belongs to.
    #[test]
    fn an_adoption_read_before_a_resync_is_refused_after_it() {
        let mirror = Mirror::new(10);
        mirror.upsert(&record(1, 5, T0 + 3_600), &NS, &sid(1)).unwrap();
        let (entry, before) = mirror.get_with_generation(&key(1));
        assert!(entry.is_some());
        assert_eq!(before, mirror.generation());
        mirror.reset_for_resync();
        assert_eq!(
            mirror.note_adopted(Some(before), &key(1), &NS, "sess-1".into()),
            Err(UpsertRefused::Resynced)
        );
        assert!(!mirror.is_adopted(&key(1)));
        let (entry, after) = mirror.get_with_generation(&key(1));
        assert!(entry.is_none());
        assert_eq!(mirror.note_adopted(Some(after), &key(1), &NS, "sess-1".into()), Ok(()));
        assert!(mirror.is_adopted(&key(1)));
    }

    #[test]
    fn a_key_gets_one_replicated_read_per_thirty_seconds() {
        let mirror = Mirror::new(10);
        assert!(mirror.replicated_allowed(&key(1), T0));
        assert!(!mirror.replicated_allowed(&key(1), T0));
        assert!(!mirror.replicated_allowed(&key(1), T0 + REPLICATED_READ_INTERVAL_S - 1));
        assert!(mirror.replicated_allowed(&key(2), T0 + 1), "keys have separate budgets");
        assert!(mirror.replicated_allowed(&key(1), T0 + REPLICATED_READ_INTERVAL_S));
        assert!(!mirror.replicated_allowed(&key(1), T0 + REPLICATED_READ_INTERVAL_S + 1));
    }

    // The clock steps back an hour after a key spent its replicated read: the
    // key waits the interval from when the step is noticed, not the hour, and
    // so does a budget full of slots spent before the step. An absence
    // recorded before the step stays fresh until the clock catches up, which
    // only refuses a gone session for longer.
    #[test]
    fn a_backward_clock_step_holds_the_replicated_budget_for_one_interval() {
        let mirror = Mirror::new(10);
        let later = T0 + 3_600;
        assert!(mirror.replicated_allowed(&key(1), later));
        mirror.negative_insert(&key(2), later);

        assert!(!mirror.replicated_allowed(&key(1), T0), "spent: now, as the step is noticed");
        assert!(!mirror.replicated_allowed(&key(1), T0 + REPLICATED_READ_INTERVAL_S - 1));
        assert!(mirror.replicated_allowed(&key(1), T0 + REPLICATED_READ_INTERVAL_S));
        assert!(mirror.negative_contains(&key(2), T0 + 3_000), "the absence holds");

        let full = Mirror::new(10);
        let budget_key = |n: u32| {
            let mut k = [0xEE; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            k
        };
        for n in 0..REPLICATED_BUDGET_CAP as u32 {
            assert!(full.replicated_allowed(&budget_key(n), later));
        }
        let extra = budget_key(REPLICATED_BUDGET_CAP as u32);
        assert!(!full.replicated_allowed(&extra, T0));
        assert!(full.replicated_allowed(&extra, T0 + REPLICATED_READ_INTERVAL_S));
        // Every slot spent before the step is free again by then.
        assert!(full.replicated_allowed(&budget_key(0), T0 + REPLICATED_READ_INTERVAL_S));
    }

    // When every slot was spent within the interval, a new key is refused (503
    // upstream) rather than let distinct keys buy unbounded update calls; as
    // slots age out, keys are admitted again.
    #[test]
    fn the_replicated_budget_is_bounded() {
        let mirror = Mirror::new(10);
        let budget_key = |n: u32| {
            let mut k = [0xEE; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            k
        };
        for n in 0..REPLICATED_BUDGET_CAP as u32 {
            assert!(mirror.replicated_allowed(&budget_key(n), T0));
        }
        let extra = budget_key(REPLICATED_BUDGET_CAP as u32);
        assert!(!mirror.replicated_allowed(&extra, T0 + REPLICATED_READ_INTERVAL_S - 1));
        assert!(mirror.replicated_allowed(&extra, T0 + REPLICATED_READ_INTERVAL_S));
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_run() {
        let flights = Arc::new(SingleFlight::<u8, u32>::new());
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let mut callers = JoinSet::new();
        for _ in 0..8 {
            let (flights, runs, gate) = (flights.clone(), runs.clone(), gate.clone());
            callers.spawn(async move {
                flights
                    .run(1, || async move {
                        runs.fetch_add(1, Ordering::SeqCst);
                        gate.notified().await;
                        42
                    })
                    .await
            });
        }
        settle().await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(flights.in_flight(), 1);

        // Another key does not wait for this one.
        assert_eq!(flights.run(2, || async { 7 }).await, 7);

        gate.notify_one();
        while let Some(result) = callers.join_next().await {
            assert_eq!(result.unwrap(), 42);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(flights.in_flight(), 0, "a landed flight is retired");

        // Nothing is cached: a later caller runs again.
        assert_eq!(flights.run(1, || async { 43 }).await, 43);
    }

    // A cancelled runner hands the work to a waiter instead of stranding it; and
    // when every caller is cancelled, the flight does not linger.
    #[tokio::test]
    async fn a_cancelled_runner_hands_over_and_leaves_nothing_behind() {
        let flights = Arc::new(SingleFlight::<u8, u32>::new());
        let leader = {
            let flights = flights.clone();
            tokio::spawn(async move { flights.run(1, std::future::pending::<u32>).await })
        };
        settle().await;
        let waiter = {
            let flights = flights.clone();
            tokio::spawn(async move { flights.run(1, || async { 2 }).await })
        };
        settle().await;
        assert!(!waiter.is_finished(), "waits for the runner");
        leader.abort();
        assert_eq!(waiter.await.unwrap(), 2, "the waiter ran its own work");
        assert_eq!(flights.in_flight(), 0);

        let lone = {
            let flights = flights.clone();
            tokio::spawn(async move { flights.run(1, std::future::pending::<u32>).await })
        };
        settle().await;
        assert_eq!(flights.in_flight(), 1);
        lone.abort();
        let _ = lone.await;
        assert_eq!(flights.in_flight(), 0, "the last caller out removes the flight");

        // A slow flight does not block forever a caller that gives up on it.
        let slow = {
            let flights = flights.clone();
            tokio::spawn(async move { flights.run(3, std::future::pending::<u32>).await })
        };
        settle().await;
        let gave_up =
            tokio::time::timeout(Duration::from_millis(1), flights.run(3, || async { 3 })).await;
        assert!(gave_up.is_err());
        assert_eq!(flights.in_flight(), 1, "the runner still holds it");
        slow.abort();
        let _ = slow.await;
        assert_eq!(flights.in_flight(), 0);
    }

    // Callers of one flight cancelled at the same moment, on different worker
    // threads, still leave nothing behind: whichever leaves last removes the
    // flight, however their departures interleave.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn callers_cancelled_together_leave_nothing_behind() {
        let flights = Arc::new(SingleFlight::<u32, u32>::new());
        for round in 0..200 {
            let callers: Vec<_> = (0..4)
                .map(|_| {
                    let flights = flights.clone();
                    tokio::spawn(
                        async move { flights.run(round, std::future::pending::<u32>).await },
                    )
                })
                .collect();
            while flights.in_flight() == 0 {
                tokio::task::yield_now().await;
            }
            for caller in &callers {
                caller.abort();
            }
            for caller in callers {
                let _ = caller.await;
            }
            assert_eq!(flights.in_flight(), 0, "round {round}");
        }
    }
}
