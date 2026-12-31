//! The stable-memory layout: which [`MemoryId`] holds what, and how every key
//! and value is encoded.
//!
//! Everything persistent lives in stable structures over one `MemoryManager`
//! (built in `state.rs`). An upgrade therefore needs no `pre_upgrade` and no
//! serialization pass: the new module reopens the same maps where they are, so
//! upgrade cost does not grow with the number of sessions.
//!
//! ## Memories
//!
//! | Id | Structure | Contents |
//! |---|---|---|
//! | 0 | cell | [`StoredConfig`] |
//! | 1 | cell | [`Header`]: schema, feed head, epoch, restore watermark, idle floor, counters, the history's canister, the consume fence |
//! | 2 | map | record key → [`Rec`] (a live session or its tombstone) |
//! | 3 | map | `seq` → record key: the change feed, consumed records and tombstones only |
//! | 4 | map | [`TimeKey`] `grant_exp ‖ key` of every live record |
//! | 5 | map | [`ActiveKey`] `ns ‖ last_active ‖ key[16..]` of every consumed live record |
//! | 6 | map | [`TimeKey`] `created ‖ key` of every unconsumed live record |
//! | 7 | map | [`TimeKey`] `grant_exp + TOMBSTONE_GRACE ‖ key` of every tombstone |
//! | 8 | map | namespace → [`NsCount`] |
//! | 9 | map | kid → published key check |
//! | 10 | map | retired kid → `()` |
//! | 11 | map | caller principal → [`CallerRec`] |
//! | 12 | cell | [`StoredPurgeJob`] |
//! | 13 | map | deploy record key → [`DeployRec`] |
//! | 14 | map | [`TimeKey`] `expires ‖ key` of every deploy record |
//! | 15 | cell | [`DeployStats`]: how many deploy records, their bytes, counters |
//! | 16–31 | — | reserved |
//!
//! **Ids are never reused.** A structure that is dropped keeps its id retired,
//! and a new one takes the next free id: an older module rolled back onto newer
//! memory (stable layouts are append-only, see the operations runbook) must
//! never find a structure of another type under an id it knows.
//!
//! ## Encodings
//!
//! * **Keys** are fixed-size and big-endian, so their byte order is their `Ord`
//!   order (the field order of each key type), and are declared
//!   `Bound::Bounded { is_fixed_size: true }`. A key layout never changes; a new
//!   one would be a new structure under a new id.
//! * **Values** start with a layout version byte. Fields are append-only and a
//!   reader ignores trailing bytes, so a module can read what a newer module of
//!   the same layout version wrote. The version byte changes only for an
//!   incompatible layout, which an older reader refuses (by trapping) instead of
//!   misreading.
//!
//! `Storable::from_bytes` cannot return an error, so a value that does not
//! decode — corrupt memory, or a layout from a newer module after a rollback
//! across an incompatible change — panics, which traps the canister call. That
//! is the only safe answer: the call (or the upgrade) rolls back, and nothing
//! acts on misread state.

use std::borrow::Cow;
use std::fmt;

use candid::Principal;
use ic_stable_structures::memory_manager::MemoryId;
use ic_stable_structures::storable::{Bound, Storable};
use imcp2_session_api::{
    Config, Counters, DeployRecord, PurgeFilter, PurgeJob, SessionRecord, Tombstone, CODE_LOCK_LEN,
    DEPLOY_KEY_LEN, ID_LEN, KEY_CHECK_LEN, KEY_LEN, NAMESPACE_LEN,
};

// --- Memory ids -----------------------------------------------------------------

pub(crate) const CONFIG_MEMORY: MemoryId = MemoryId::new(0);
pub(crate) const HEADER_MEMORY: MemoryId = MemoryId::new(1);
pub(crate) const RECORDS_MEMORY: MemoryId = MemoryId::new(2);
pub(crate) const BY_SEQ_MEMORY: MemoryId = MemoryId::new(3);
pub(crate) const BY_GRANT_EXP_MEMORY: MemoryId = MemoryId::new(4);
pub(crate) const BY_LAST_ACTIVE_MEMORY: MemoryId = MemoryId::new(5);
pub(crate) const UNCONSUMED_MEMORY: MemoryId = MemoryId::new(6);
pub(crate) const TOMB_GC_MEMORY: MemoryId = MemoryId::new(7);
pub(crate) const NS_COUNTS_MEMORY: MemoryId = MemoryId::new(8);
pub(crate) const KEY_CHECKS_MEMORY: MemoryId = MemoryId::new(9);
pub(crate) const RETIRED_KIDS_MEMORY: MemoryId = MemoryId::new(10);
pub(crate) const CALLERS_MEMORY: MemoryId = MemoryId::new(11);
pub(crate) const PURGE_JOB_MEMORY: MemoryId = MemoryId::new(12);
pub(crate) const DEPLOY_RECORDS_MEMORY: MemoryId = MemoryId::new(13);
pub(crate) const DEPLOY_BY_EXPIRY_MEMORY: MemoryId = MemoryId::new(14);
pub(crate) const DEPLOY_STATS_MEMORY: MemoryId = MemoryId::new(15);

/// The schema this module reads and writes, stored in [`Header::schema`].
///
/// Bumped only together with a migration (bounded, or run in timer batches)
/// that the new module performs on older memory. A module refuses memory with
/// a schema it does not know, so rolling back across a migration fails the
/// upgrade instead of running old code on reinterpreted data.
pub(crate) const SCHEMA: u32 = 1;

/// The layout version byte every value written by this module starts with.
const LAYOUT_V1: u8 = 1;

/// A record key: `namespace ‖ SHA-256(..)[..16]`.
pub(crate) type RecKey = [u8; KEY_LEN];
/// A deploy record's key. As long as a session's, so the two share
/// [`TimeKey`] for their timed removals.
pub(crate) type DeployRecKey = [u8; DEPLOY_KEY_LEN];
const _: () = assert!(DEPLOY_KEY_LEN == KEY_LEN);
/// A namespace, the first [`NAMESPACE_LEN`] bytes of a record key.
pub(crate) type Namespace = [u8; NAMESPACE_LEN];
/// A published key check.
pub(crate) type CheckValue = [u8; KEY_CHECK_LEN];

const TAIL_LEN: usize = KEY_LEN - NAMESPACE_LEN;

/// The namespace of a record key.
pub(crate) fn namespace(key: &RecKey) -> Namespace {
    let mut ns = [0; NAMESPACE_LEN];
    ns.copy_from_slice(&key[..NAMESPACE_LEN]);
    ns
}

// --- Index keys -------------------------------------------------------------------

/// `at ‖ key`, ordered by time and then key: the index of every timed removal
/// (`by_grant_exp`, `unconsumed`, `tomb_gc`), whose first entry is always the
/// next one due.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TimeKey {
    pub at: u64,
    pub key: RecKey,
}

const TIME_KEY_LEN: usize = 8 + KEY_LEN;

impl TimeKey {
    fn encode(&self) -> [u8; TIME_KEY_LEN] {
        let mut b = [0; TIME_KEY_LEN];
        b[..8].copy_from_slice(&self.at.to_be_bytes());
        b[8..].copy_from_slice(&self.key);
        b
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::raw(bytes);
        let key = TimeKey { at: r.u64()?, key: r.array()? };
        r.end()?;
        Ok(key)
    }
}

impl Storable for TimeKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode().to_vec()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("TimeKey", Self::decode(&bytes))
    }

    const BOUND: Bound = Bound::Bounded { max_size: TIME_KEY_LEN as u32, is_fixed_size: true };
}

/// `ns ‖ last_active ‖ key[16..]`: the activity index of consumed live records,
/// ordered by namespace and then by `last_active_at`, so each namespace's
/// least recently active records (the idle purge's and eviction's candidates)
/// are the first entries of its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ActiveKey {
    pub ns: Namespace,
    pub last_active: u64,
    pub tail: [u8; TAIL_LEN],
}

const ACTIVE_KEY_LEN: usize = NAMESPACE_LEN + 8 + TAIL_LEN;

impl ActiveKey {
    pub(crate) fn new(key: &RecKey, last_active: u64) -> Self {
        let mut tail = [0; TAIL_LEN];
        tail.copy_from_slice(&key[NAMESPACE_LEN..]);
        ActiveKey { ns: namespace(key), last_active, tail }
    }

    /// The record key this entry indexes.
    pub(crate) fn key(&self) -> RecKey {
        let mut key = [0; KEY_LEN];
        key[..NAMESPACE_LEN].copy_from_slice(&self.ns);
        key[NAMESPACE_LEN..].copy_from_slice(&self.tail);
        key
    }

    /// The smallest entry of namespace `ns`.
    pub(crate) fn first_of(ns: &Namespace) -> Self {
        ActiveKey { ns: *ns, last_active: 0, tail: [0; TAIL_LEN] }
    }

    /// The largest entry of namespace `ns` with `last_active <= upto`.
    pub(crate) fn last_of(ns: &Namespace, upto: u64) -> Self {
        ActiveKey { ns: *ns, last_active: upto, tail: [0xFF; TAIL_LEN] }
    }

    fn encode(&self) -> [u8; ACTIVE_KEY_LEN] {
        let mut b = [0; ACTIVE_KEY_LEN];
        b[..NAMESPACE_LEN].copy_from_slice(&self.ns);
        b[NAMESPACE_LEN..NAMESPACE_LEN + 8].copy_from_slice(&self.last_active.to_be_bytes());
        b[NAMESPACE_LEN + 8..].copy_from_slice(&self.tail);
        b
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::raw(bytes);
        let key = ActiveKey { ns: r.array()?, last_active: r.u64()?, tail: r.array()? };
        r.end()?;
        Ok(key)
    }
}

impl Storable for ActiveKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode().to_vec()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("ActiveKey", Self::decode(&bytes))
    }

    const BOUND: Bound = Bound::Bounded { max_size: ACTIVE_KEY_LEN as u32, is_fixed_size: true };
}

// --- Records ----------------------------------------------------------------------

/// What the canister holds under a record key: a live session, or the
/// tombstone that tells the backends it was deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rec {
    Live(Live),
    Tomb(Tomb),
}

/// A live session record.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Live {
    /// Its change-feed position; 0 until consumed (it is in `by_seq` exactly
    /// when consumed).
    pub seq: u64,
    pub op_id: [u8; ID_LEN],
    /// `SHA-256(code_proof)[..16]`, checked by `consume_code`.
    pub code_lock: [u8; CODE_LOCK_LEN],
    pub consumed: Option<Consumed>,
    pub created: u64,
    pub grant_exp: u64,
    pub last_active: u64,
    /// Index of the storing caller in the callers table (see `state.rs`).
    pub opened_by: u32,
    /// The sealed envelope, at most `MAX_SEALED_LEN` bytes (validated at put).
    pub sealed: Vec<u8>,
}

/// `Debug` leaves `sealed` out: it is the session key `S` under the deployment
/// key, and must not reach a log line or a test failure message.
impl fmt::Debug for Live {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Live")
            .field("seq", &self.seq)
            .field("op_id", &self.op_id)
            .field("code_lock", &self.code_lock)
            .field("consumed", &self.consumed)
            .field("created", &self.created)
            .field("grant_exp", &self.grant_exp)
            .field("last_active", &self.last_active)
            .field("opened_by", &self.opened_by)
            .field("sealed", &format_args!("<{} bytes redacted>", self.sealed.len()))
            .finish()
    }
}

/// How a live record's authorization code was consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Consumed {
    /// The `exchange_id` that consumed it; the same one consuming again is an
    /// idempotent retry.
    pub by: [u8; ID_LEN],
    pub at: u64,
}

/// What remains of a deleted session until `grant_exp + TOMBSTONE_GRACE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tomb {
    pub seq: u64,
    pub deleted_at: u64,
    pub grant_exp: u64,
    /// Stored as text, not a code, so a reason added by a newer module still
    /// reads back after a rollback.
    pub reason: String,
}

impl Live {
    pub(crate) fn to_record(&self, key: &RecKey) -> SessionRecord {
        SessionRecord {
            key: key.to_vec(),
            seq: self.seq,
            op_id: self.op_id.to_vec(),
            created_at: self.created,
            grant_expires_at: self.grant_exp,
            last_active_at: self.last_active,
            consumed_at: self.consumed.map(|c| c.at),
            sealed: self.sealed.clone(),
        }
    }
}

impl Tomb {
    pub(crate) fn to_tombstone(&self, key: &RecKey) -> Tombstone {
        Tombstone {
            key: key.to_vec(),
            seq: self.seq,
            deleted_at: self.deleted_at,
            grant_expires_at: self.grant_exp,
            reason: self.reason.clone(),
        }
    }
}

const REC_LIVE: u8 = 0;
const REC_TOMB: u8 = 1;

impl Rec {
    /// `v1 ‖ kind ‖ fields`. Live: `seq ‖ op_id ‖ code_lock ‖ consumed? (by ‖
    /// at) ‖ created ‖ grant_exp ‖ last_active ‖ opened_by ‖ sealed`. Tomb:
    /// `seq ‖ deleted_at ‖ grant_exp ‖ reason`.
    fn encode(&self) -> Vec<u8> {
        match self {
            Rec::Live(l) => {
                let mut w =
                    Writer::new(2 + 8 + 2 * ID_LEN + 1 + ID_LEN + 8 * 5 + 4 + 2 + l.sealed.len());
                w.u8(REC_LIVE);
                w.u64(l.seq);
                w.raw(&l.op_id);
                w.raw(&l.code_lock);
                w.opt(l.consumed.as_ref(), |w, c| {
                    w.raw(&c.by);
                    w.u64(c.at);
                });
                w.u64(l.created);
                w.u64(l.grant_exp);
                w.u64(l.last_active);
                w.u32(l.opened_by);
                w.bytes(&l.sealed);
                w.finish()
            }
            Rec::Tomb(t) => {
                let mut w = Writer::new(2 + 8 * 3 + 2 + t.reason.len());
                w.u8(REC_TOMB);
                w.u64(t.seq);
                w.u64(t.deleted_at);
                w.u64(t.grant_exp);
                w.bytes(t.reason.as_bytes());
                w.finish()
            }
        }
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        match r.u8()? {
            REC_LIVE => Ok(Rec::Live(Live {
                seq: r.u64()?,
                op_id: r.array()?,
                code_lock: r.array()?,
                consumed: r.opt(|r| Ok(Consumed { by: r.array()?, at: r.u64()? }))?,
                created: r.u64()?,
                grant_exp: r.u64()?,
                last_active: r.u64()?,
                opened_by: r.u32()?,
                sealed: r.bytes()?.to_vec(),
            })),
            REC_TOMB => Ok(Rec::Tomb(Tomb {
                seq: r.u64()?,
                deleted_at: r.u64()?,
                grant_exp: r.u64()?,
                reason: String::from_utf8(r.bytes()?.to_vec())
                    .map_err(|_| "tombstone reason is not UTF-8")?,
            })),
            _ => Err("unknown record kind"),
        }
    }
}

impl Storable for Rec {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("Rec", Self::decode(&bytes))
    }

    /// Unbounded on purpose, although the encoding is bounded (about 1.1 KB
    /// with the largest sealed blob, pinned by a test). A `Bounded` value makes
    /// the map size every node page for eleven maximum-size entries (about
    /// 10 KB), while a typical record is a fifth of the maximum: at the
    /// million-record scale the store is sized for, that would cost several
    /// times the memory of the default 1 KiB pages, where the occasional large
    /// record spills into overflow pages instead.
    const BOUND: Bound = Bound::Unbounded;
}

// --- Small values -------------------------------------------------------------------

/// Live records and tombstones of one namespace. The live count is what the
/// per-namespace cap is checked against; an entry with both counts at zero is
/// removed, so the namespace limit counts namespaces actually in use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NsCount {
    pub sessions: u64,
    pub tombstones: u64,
}

impl NsCount {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(16);
        w.u64(self.sessions);
        w.u64(self.tombstones);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        Ok(NsCount { sessions: r.u64()?, tombstones: r.u64()? })
    }
}

impl Storable for NsCount {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("NsCount", Self::decode(&bytes))
    }

    /// Room for appended fields; values are stored with their length in the
    /// map's v2 node layout, so the bound only caps them.
    const BOUND: Bound = Bound::Bounded { max_size: 64, is_fixed_size: false };
}

/// What the canister remembers of an authorized caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CallerRec {
    /// Assigned in order of first appearance and never reused: records store
    /// it as `opened_by` (4 bytes instead of a principal's 30).
    pub index: u32,
    pub opened: u64,
    pub consumed: u64,
    pub last_seen_at: u64,
}

impl CallerRec {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(4 + 3 * 8);
        w.u32(self.index);
        w.u64(self.opened);
        w.u64(self.consumed);
        w.u64(self.last_seen_at);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        Ok(CallerRec {
            index: r.u32()?,
            opened: r.u64()?,
            consumed: r.u64()?,
            last_seen_at: r.u64()?,
        })
    }
}

impl Storable for CallerRec {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("CallerRec", Self::decode(&bytes))
    }

    /// Room for appended fields, as for [`NsCount`].
    const BOUND: Bound = Bound::Bounded { max_size: 64, is_fixed_size: false };
}

// --- Cells --------------------------------------------------------------------------

/// The canister-wide bookkeeping (memory 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    /// See [`SCHEMA`].
    pub schema: u32,
    /// The highest `seq` ever assigned; never lowered (a snapshot load rewinds
    /// it, which is why new positions also take the clock into account).
    pub head: u64,
    /// Bumped by each detected restore; backends resync on a new value.
    pub epoch: u64,
    /// The restore counter this state last knew (`Env::canister_version`); a
    /// different one means the state was rewound. In the wasm: how many
    /// changes of `history_canister`'s history the restore probe has examined
    /// (`history.rs`).
    pub version_watermark: u64,
    /// The floor under every `last_active_at` (see
    /// `imcp2_session_api::idle_deadline`).
    pub idle_floor_at: u64,
    pub key_checks_version: u64,
    pub last_purge_at: u64,
    pub counters: Counters,
    /// In the wasm: the canister whose history `version_watermark` counts,
    /// the one the last applied probe read (`State::observe_history`). A
    /// snapshot loaded onto another canister brings it along, which is how
    /// the probe there tells that the history is not the one counted. `None`
    /// before the first probe, and in a header written before this field was
    /// appended (an older module ignores it, and drops it when it writes).
    pub history_canister: Option<Principal>,
    /// IC time (seconds) of the last detected restore: an unconsumed record
    /// created in an earlier second is never consumed (`State::consume_code`).
    /// 0 when none was detected, and in a header written before this field was
    /// appended.
    pub consume_fence_at: u64,
}

impl Default for Header {
    /// Never what a running canister holds (`init` writes the real one); only
    /// what the cell starts as before that.
    fn default() -> Self {
        Header {
            schema: SCHEMA,
            head: 0,
            epoch: 0,
            version_watermark: 0,
            idle_floor_at: 0,
            key_checks_version: 0,
            last_purge_at: 0,
            counters: Counters::default(),
            history_canister: None,
            consume_fence_at: 0,
        }
    }
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let c = &self.counters;
        let mut w = Writer::new(4 + 6 * 8 + 9 * 8 + 1 + 2 + 29 + 8);
        w.u32(self.schema);
        w.u64(self.head);
        w.u64(self.epoch);
        w.u64(self.version_watermark);
        w.u64(self.idle_floor_at);
        w.u64(self.key_checks_version);
        w.u64(self.last_purge_at);
        for v in [
            c.opened,
            c.consumed,
            c.abandoned,
            c.expired,
            c.idle_purged,
            c.evicted,
            c.admin_purged,
            c.tombstones_collected,
            c.restores_detected,
        ] {
            w.u64(v);
        }
        w.opt(self.history_canister.as_ref(), |w, p| w.bytes(p.as_slice()));
        w.u64(self.consume_fence_at);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        Ok(Header {
            schema: r.u32()?,
            head: r.u64()?,
            epoch: r.u64()?,
            version_watermark: r.u64()?,
            idle_floor_at: r.u64()?,
            key_checks_version: r.u64()?,
            last_purge_at: r.u64()?,
            counters: Counters {
                opened: r.u64()?,
                consumed: r.u64()?,
                abandoned: r.u64()?,
                expired: r.u64()?,
                idle_purged: r.u64()?,
                evicted: r.u64()?,
                admin_purged: r.u64()?,
                tombstones_collected: r.u64()?,
                restores_detected: r.u64()?,
                // Counted beside the deploy records, not here (`State::status`).
                deploy_stored: None,
                deploy_removed: None,
                deploy_refused: None,
            },
            history_canister: r.appended(|r| r.opt(|r| r.principal()))?.flatten(),
            consume_fence_at: r.appended(|r| r.u64())?.unwrap_or(0),
        })
    }
}

impl Storable for Header {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("Header", Self::decode(&bytes))
    }

    /// Only ever stored in a cell, which has no use for a bound.
    const BOUND: Bound = Bound::Unbounded;
}

/// The configuration (memory 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredConfig(pub Config);

impl StoredConfig {
    /// `v1 ‖ idle ‖ max_sessions ‖ max_per_ns ‖ purge_interval ‖ purge_batch ‖
    /// authorized (u16 count, then each principal length-prefixed) ‖
    /// max_deploy_records? ‖ max_deploy_bytes?`. The last two were appended:
    /// a value written before them reads as both unset, and a module from
    /// before them drops them when it writes the configuration.
    fn encode(&self) -> Vec<u8> {
        let c = &self.0;
        let mut w = Writer::new(3 * 8 + 2 * 4 + 2 + c.authorized.len() * 31 + 2 * 9);
        w.u64(c.idle_timeout_secs);
        w.u64(c.max_sessions);
        w.u64(c.max_sessions_per_namespace);
        w.u32(c.purge_interval_secs);
        w.u32(c.purge_batch);
        w.count(c.authorized.len());
        for p in &c.authorized {
            w.bytes(p.as_slice());
        }
        w.opt(c.max_deploy_records.as_ref(), |w, v| w.u64(*v));
        w.opt(c.max_deploy_bytes.as_ref(), |w, v| w.u64(*v));
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        let idle_timeout_secs = r.u64()?;
        let max_sessions = r.u64()?;
        let max_sessions_per_namespace = r.u64()?;
        let purge_interval_secs = r.u32()?;
        let purge_batch = r.u32()?;
        let n = r.u16()?;
        let authorized = (0..n).map(|_| r.principal()).collect::<Decoded<Vec<_>>>()?;
        let max_deploy_records = r.appended(|r| r.opt(|r| r.u64()))?.flatten();
        let max_deploy_bytes = r.appended(|r| r.opt(|r| r.u64()))?.flatten();
        Ok(StoredConfig(Config {
            authorized,
            idle_timeout_secs,
            max_sessions,
            max_sessions_per_namespace,
            purge_interval_secs,
            purge_batch,
            max_deploy_records,
            max_deploy_bytes,
        }))
    }
}

impl Storable for StoredConfig {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("Config", Self::decode(&bytes))
    }

    /// Only ever stored in a cell, which has no use for a bound.
    const BOUND: Bound = Bound::Unbounded;
}

/// A deploy record (memory 13): a sealed blob with who stored it, its
/// revision and its times. What it is (a deploy's result, a pointer to one, a
/// session's lease) the canister cannot tell.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeployRec {
    pub owner: Principal,
    pub rev: u64,
    pub created: u64,
    pub updated: u64,
    /// From then on absent to every put and read; also its index entry
    /// (memory 14).
    pub expires: u64,
    pub sealed: Vec<u8>,
}

impl fmt::Debug for DeployRec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployRec")
            .field("owner", &self.owner)
            .field("rev", &self.rev)
            .field("created", &self.created)
            .field("updated", &self.updated)
            .field("expires", &self.expires)
            .field("sealed", &format_args!("<{} bytes>", self.sealed.len()))
            .finish()
    }
}

impl DeployRec {
    /// `v1 ‖ owner (length-prefixed) ‖ rev ‖ created ‖ updated ‖ expires ‖
    /// sealed (u32 length, then the bytes)`.
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(2 + 29 + 4 * 8 + 4 + self.sealed.len());
        w.bytes(self.owner.as_slice());
        w.u64(self.rev);
        w.u64(self.created);
        w.u64(self.updated);
        w.u64(self.expires);
        w.long_bytes(&self.sealed);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        Ok(DeployRec {
            owner: r.principal()?,
            rev: r.u64()?,
            created: r.u64()?,
            updated: r.u64()?,
            expires: r.u64()?,
            sealed: r.long_bytes()?.to_vec(),
        })
    }

    /// The record as the interface returns it.
    pub(crate) fn to_record(&self, key: &DeployRecKey) -> DeployRecord {
        DeployRecord {
            key: key.to_vec(),
            owner: self.owner,
            rev: self.rev,
            created_at: self.created,
            updated_at: self.updated,
            expires_at: self.expires,
            sealed: self.sealed.clone(),
        }
    }
}

impl Storable for DeployRec {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("DeployRec", Self::decode(&bytes))
    }

    const BOUND: Bound = Bound::Unbounded;
}

/// What the deploy records come to (memory 15). A cell of its own, not
/// fields appended to [`Header`]: a module from before the deploy records,
/// rolled back onto this memory, rewrites the header without what it does not
/// know, and would leave the counts at zero under the records it left alone.
/// This cell it never touches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeployStats {
    /// Records stored, those past their expiry and not yet purged included.
    pub records: u64,
    /// What their sealed blobs come to together.
    pub bytes: u64,
    /// Lifetime counters: records created or replaced, records removed (at
    /// their expiry or released), and calls refused at a cap.
    pub stored: u64,
    pub removed: u64,
    pub refused: u64,
}

impl DeployStats {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(5 * 8);
        for v in [self.records, self.bytes, self.stored, self.removed, self.refused] {
            w.u64(v);
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        Ok(DeployStats {
            records: r.u64()?,
            bytes: r.u64()?,
            stored: r.u64()?,
            removed: r.u64()?,
            refused: r.u64()?,
        })
    }
}

impl Storable for DeployStats {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("DeployStats", Self::decode(&bytes))
    }

    /// Only ever stored in a cell, which has no use for a bound.
    const BOUND: Bound = Bound::Unbounded;
}

/// An admin purge in progress (or the last one, finished), with what it needs
/// to resume in the next timer step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PurgeState {
    pub job: PurgeJob,
    /// `filter.opened_by` resolved against the callers table when the job
    /// started; `None` with `opened_by` set means the principal stored nothing.
    pub opened_by_index: Option<u32>,
    /// The last record key scanned; the next step resumes after it.
    pub cursor: Option<RecKey>,
}

/// The admin purge job (memory 12).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoredPurgeJob(pub Option<PurgeState>);

impl StoredPurgeJob {
    /// `v1 ‖ present? (namespace? ‖ kid? ‖ opened_by? ‖ created_from? ‖
    /// created_to? ‖ started_at ‖ scanned ‖ purged ‖ done ‖ opened_by_index? ‖
    /// cursor?)`.
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(128);
        w.opt(self.0.as_ref(), |w, s| {
            let f = &s.job.filter;
            // `Any` is stored as absent and `Is` as present: the layout an
            // optional filter had.
            w.opt(f.namespace.as_option(), |w, ns| w.bytes(ns));
            w.opt(f.kid.as_option(), |w, kid| w.u8(*kid));
            w.opt(f.opened_by.as_option(), |w, p| w.bytes(p.as_slice()));
            w.opt(f.created_from.as_option(), |w, t| w.u64(*t));
            w.opt(f.created_to.as_option(), |w, t| w.u64(*t));
            w.u64(s.job.started_at);
            w.u64(s.job.scanned);
            w.u64(s.job.purged);
            w.u8(u8::from(s.job.done));
            w.opt(s.opened_by_index.as_ref(), |w, i| w.u32(*i));
            w.opt(s.cursor.as_ref(), |w, k| w.raw(k));
        });
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Decoded<Self> {
        let mut r = Reader::versioned(bytes)?;
        let state = r.opt(|r| {
            let filter = PurgeFilter {
                namespace: r.opt(|r| Ok(r.bytes()?.to_vec()))?.into(),
                kid: r.opt(|r| r.u8())?.into(),
                opened_by: r.opt(|r| r.principal())?.into(),
                created_from: r.opt(|r| r.u64())?.into(),
                created_to: r.opt(|r| r.u64())?.into(),
            };
            Ok(PurgeState {
                job: PurgeJob {
                    filter,
                    started_at: r.u64()?,
                    scanned: r.u64()?,
                    purged: r.u64()?,
                    done: r.flag()?,
                },
                opened_by_index: r.opt(|r| r.u32())?,
                cursor: r.opt(|r| r.array())?,
            })
        })?;
        Ok(StoredPurgeJob(state))
    }
}

impl Storable for StoredPurgeJob {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.encode())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.encode()
    }

    fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
        decoded("PurgeJob", Self::decode(&bytes))
    }

    /// Only ever stored in a cell, which has no use for a bound.
    const BOUND: Bound = Bound::Unbounded;
}

// --- Encoding helpers -----------------------------------------------------------------

/// The result of decoding a stored value; the error names what was wrong.
type Decoded<T> = Result<T, &'static str>;

/// Unwraps a decoded value, trapping on corrupt or incompatible memory (see the
/// module docs for why that is the only safe outcome).
fn decoded<T>(what: &str, value: Decoded<T>) -> T {
    match value {
        Ok(v) => v,
        Err(e) => panic!("stable memory holds an undecodable {what}: {e}"),
    }
}

/// Builds a value: the layout version byte, then big-endian fields.
struct Writer(Vec<u8>);

impl Writer {
    /// A value with room for `len` bytes of fields after the version byte.
    fn new(len: usize) -> Self {
        let mut buf = Vec::with_capacity(1 + len);
        buf.push(LAYOUT_V1);
        Writer(buf)
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }

    /// A `u16` count or length prefix. Every value passed here is bounded far
    /// below 64 Ki by validation before it is stored (a sealed blob of at most
    /// 1024 bytes, a principal of at most 29, at most 32 authorized principals,
    /// a reason string), so a larger one is a bug; trapping rolls the call back
    /// instead of storing a value that would not decode.
    fn count(&mut self, n: usize) {
        match u16::try_from(n) {
            Ok(n) => self.0.extend_from_slice(&n.to_be_bytes()),
            Err(_) => panic!("stable encoding: {n} does not fit a u16 length prefix"),
        }
    }

    /// `u16 length ‖ bytes`.
    fn bytes(&mut self, b: &[u8]) {
        self.count(b.len());
        self.raw(b);
    }

    /// `u32 length ‖ bytes`: for a deploy record's sealed blob, which a `u16`
    /// does not count. Bounded by validation before it is stored, as the
    /// rest is.
    fn long_bytes(&mut self, b: &[u8]) {
        match u32::try_from(b.len()) {
            Ok(n) => self.u32(n),
            Err(_) => panic!("stable encoding: {} does not fit a u32 length prefix", b.len()),
        }
        self.raw(b);
    }

    /// `0`, or `1 ‖ value`.
    fn opt<T>(&mut self, v: Option<&T>, write: impl FnOnce(&mut Self, &T)) {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                write(self, v);
            }
        }
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a value back, failing (never panicking) on short or malformed input.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A value with a layout version byte, which must be one this module reads.
    /// Trailing bytes after the fields a caller reads are ignored (fields are
    /// append-only).
    fn versioned(bytes: &'a [u8]) -> Decoded<Self> {
        let mut r = Reader { rest: bytes };
        match r.u8()? {
            LAYOUT_V1 => Ok(r),
            _ => Err("unknown layout version (written by a newer module?)"),
        }
    }

    /// A fixed-layout key without a version byte.
    fn raw(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }

    /// Requires that nothing is left: keys have no trailing fields.
    fn end(&self) -> Decoded<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes after a fixed-size key")
        }
    }

    fn take(&mut self, n: usize) -> Decoded<&'a [u8]> {
        if self.rest.len() < n {
            return Err("truncated value");
        }
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Decoded<[u8; N]> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Decoded<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Decoded<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Decoded<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Decoded<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn flag(&mut self) -> Decoded<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("invalid flag byte"),
        }
    }

    fn bytes(&mut self) -> Decoded<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    fn long_bytes(&mut self) -> Decoded<&'a [u8]> {
        let n = self.u32()?;
        self.take(usize::try_from(n).map_err(|_| "length does not fit this platform")?)
    }

    fn principal(&mut self) -> Decoded<Principal> {
        Principal::try_from_slice(self.bytes()?).map_err(|_| "invalid principal")
    }

    fn opt<T>(&mut self, read: impl FnOnce(&mut Self) -> Decoded<T>) -> Decoded<Option<T>> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A field appended to a layout after values were written without it:
    /// `None` when nothing is left to read.
    fn appended<T>(&mut self, read: impl FnOnce(&mut Self) -> Decoded<T>) -> Decoded<Option<T>> {
        if self.rest.is_empty() {
            Ok(None)
        } else {
            read(self).map(Some)
        }
    }
}

#[cfg(test)]
mod tests {
    use imcp2_session_api::{Match, MAX_SEALED_LEN, REASON_ADMIN_PURGE};

    use super::*;

    fn round_trip<T: Storable + PartialEq + fmt::Debug + Clone>(value: T) {
        let bytes = value.to_bytes().into_owned();
        assert_eq!(value.clone().into_bytes(), bytes);
        if let Bound::Bounded { max_size, is_fixed_size } = T::BOUND {
            assert!(bytes.len() <= max_size as usize, "{value:?} exceeds its bound");
            if is_fixed_size {
                assert_eq!(bytes.len(), max_size as usize);
            }
        }
        assert_eq!(T::from_bytes(Cow::Owned(bytes)), value);
    }

    fn key(b: u8) -> RecKey {
        let mut k = [b; KEY_LEN];
        k[KEY_LEN - 1] = b.wrapping_add(1);
        k
    }

    fn live(sealed_len: usize, consumed: bool) -> Live {
        Live {
            seq: 1_700_000_000_123_456_789,
            op_id: [0x11; ID_LEN],
            code_lock: [0x22; CODE_LOCK_LEN],
            consumed: consumed.then_some(Consumed { by: [0x33; ID_LEN], at: 1_700_000_100 }),
            created: 1_700_000_000,
            grant_exp: 1_702_592_000,
            last_active: 1_700_000_500,
            opened_by: 7,
            sealed: vec![0xAB; sealed_len],
        }
    }

    #[test]
    fn values_round_trip() {
        round_trip(TimeKey { at: 42, key: key(1) });
        round_trip(ActiveKey::new(&key(2), 1_700_000_000));
        round_trip(Rec::Live(live(1, false)));
        round_trip(Rec::Live(live(MAX_SEALED_LEN, true)));
        round_trip(Rec::Tomb(Tomb {
            seq: 9,
            deleted_at: 10,
            grant_exp: 11,
            reason: REASON_ADMIN_PURGE.to_string(),
        }));
        round_trip(NsCount { sessions: 3, tombstones: u64::MAX });
        round_trip(CallerRec { index: 5, opened: 6, consumed: 7, last_seen_at: 8 });
        round_trip(Header {
            schema: SCHEMA,
            head: 1,
            epoch: 2,
            version_watermark: 3,
            idle_floor_at: 4,
            key_checks_version: 5,
            last_purge_at: 6,
            counters: Counters {
                opened: 7,
                consumed: 8,
                abandoned: 9,
                expired: 10,
                idle_purged: 11,
                evicted: 12,
                admin_purged: 13,
                tombstones_collected: 14,
                restores_detected: 15,
                ..Counters::default()
            },
            history_canister: Some(Principal::from_slice(&[16; 10])),
            consume_fence_at: 17,
        });
        round_trip(Header::default());
        round_trip(StoredConfig(Config::default()));
        round_trip(StoredConfig(Config {
            max_deploy_records: Some(7),
            max_deploy_bytes: Some(u64::MAX),
            ..Config::default()
        }));
        round_trip(StoredConfig(Config {
            authorized: vec![Principal::from_slice(&[1; 29]), Principal::from_slice(&[2])],
            ..Config::default()
        }));
        round_trip(StoredPurgeJob(None));
        round_trip(StoredPurgeJob(Some(PurgeState {
            job: PurgeJob {
                filter: PurgeFilter {
                    namespace: Match::Is(vec![0xA0; NAMESPACE_LEN]),
                    kid: Match::Is(3),
                    opened_by: Match::Is(Principal::from_slice(&[9; 10])),
                    created_from: Match::Is(100),
                    created_to: Match::Is(200),
                },
                started_at: 50,
                scanned: 60,
                purged: 70,
                done: true,
            },
            opened_by_index: Some(4),
            cursor: Some(key(3)),
        })));
        round_trip(StoredPurgeJob(Some(PurgeState {
            job: PurgeJob {
                filter: PurgeFilter::default(),
                started_at: 1,
                scanned: 0,
                purged: 0,
                done: false,
            },
            opened_by_index: None,
            cursor: None,
        })));
    }

    /// The largest record stays near the size the module docs (and the map's
    /// page sizing argument) assume.
    #[test]
    fn largest_record_is_bounded() {
        let bytes = Rec::Live(live(MAX_SEALED_LEN, true)).into_bytes();
        assert_eq!(bytes.len(), 1121);
    }

    /// Byte order is `Ord` order, so the maps' iteration order is the order the
    /// purge timer and the feed rely on, however the map compares keys.
    #[test]
    fn key_byte_order_is_ord_order() {
        let times = [
            TimeKey { at: 1, key: key(9) },
            TimeKey { at: 2, key: key(1) },
            TimeKey { at: 2, key: key(2) },
            TimeKey { at: 256, key: key(0) },
        ];
        for pair in times.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].to_bytes() < pair[1].to_bytes());
        }
        let ns_a = [0xA0; NAMESPACE_LEN];
        let mut k = [0; KEY_LEN];
        k[..NAMESPACE_LEN].copy_from_slice(&ns_a);
        let actives = [
            ActiveKey::first_of(&ns_a),
            ActiveKey::new(&k, 5),
            ActiveKey::new(&k, 256),
            ActiveKey::last_of(&ns_a, 256),
            ActiveKey::first_of(&[0xA1; NAMESPACE_LEN]),
        ];
        for pair in actives.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].to_bytes() < pair[1].to_bytes());
        }
        assert_eq!(ActiveKey::new(&k, 5).key(), k);
    }

    #[test]
    fn readers_ignore_appended_fields() {
        let mut bytes = NsCount { sessions: 1, tombstones: 2 }.into_bytes();
        bytes.extend_from_slice(b"a field from a newer module");
        assert_eq!(NsCount::decode(&bytes), Ok(NsCount { sessions: 1, tombstones: 2 }));
        let mut bytes = Rec::Live(live(10, true)).into_bytes();
        bytes.push(0xFF);
        assert_eq!(Rec::decode(&bytes), Ok(Rec::Live(live(10, true))));
    }

    /// A header written before `history_canister` was appended (or by an
    /// older module after a rollback) ends at the counters: it reads as `None`,
    /// and with no consume fence. One written before `consume_fence_at` was
    /// appended reads with none.
    #[test]
    fn a_header_from_before_the_appended_fields_reads_without_them() {
        let header = Header {
            history_canister: Some(Principal::from_slice(&[7; 10])),
            consume_fence_at: 8,
            ..Header::default()
        };
        let bytes = header.clone().into_bytes();
        let fence = 8;
        let without_fence = &bytes[..bytes.len() - fence];
        assert_eq!(
            Header::decode(without_fence),
            Ok(Header { consume_fence_at: 0, ..header.clone() })
        );
        let older = &bytes[..bytes.len() - fence - (1 + 2 + 10)];
        assert_eq!(
            Header::decode(older),
            Ok(Header { history_canister: None, consume_fence_at: 0, ..header })
        );
    }

    /// A configuration written before the deploy caps were appended (or by
    /// an older module after a rollback) ends at the allow-list: it reads
    /// with both unset, so the defaults are in effect. One written with a
    /// single cap reads with that one.
    #[test]
    fn a_config_from_before_the_deploy_caps_reads_without_them() {
        let config = Config {
            authorized: vec![Principal::from_slice(&[1; 29])],
            max_deploy_records: Some(7),
            max_deploy_bytes: Some(1 << 20),
            ..Config::default()
        };
        let bytes = StoredConfig(config.clone()).into_bytes();
        let cap = 1 + 8;
        let one_cap = &bytes[..bytes.len() - cap];
        assert_eq!(
            StoredConfig::decode(one_cap),
            Ok(StoredConfig(Config { max_deploy_bytes: None, ..config.clone() }))
        );
        let older = &bytes[..bytes.len() - 2 * cap];
        let read = StoredConfig::decode(older).expect("an older configuration decodes").0;
        assert_eq!(read, Config { max_deploy_records: None, max_deploy_bytes: None, ..config });
        assert_eq!(read.deploy_records_cap(), imcp2_session_api::DEFAULT_MAX_DEPLOY_RECORDS);
    }

    #[test]
    fn malformed_values_are_refused() {
        let good = Rec::Live(live(10, false)).into_bytes();
        // An incompatible layout version is never misread.
        let mut newer = good.clone();
        newer[0] = 2;
        assert!(Rec::decode(&newer).is_err());
        // Truncation anywhere is refused.
        for n in 0..good.len() {
            assert!(Rec::decode(&good[..n]).is_err(), "decoded {n} bytes");
        }
        let mut bad_kind = good.clone();
        bad_kind[1] = 9;
        assert!(Rec::decode(&bad_kind).is_err());
        assert!(TimeKey::decode(&[0; TIME_KEY_LEN + 1]).is_err());
        assert!(ActiveKey::decode(&[0; ACTIVE_KEY_LEN - 1]).is_err());
    }

    #[test]
    #[should_panic(expected = "undecodable Rec")]
    fn undecodable_memory_traps() {
        Rec::from_bytes(Cow::Borrowed(&[LAYOUT_V1 + 1]));
    }

    #[test]
    fn debug_redacts_the_sealed_blob() {
        let text = format!("{:?}", Rec::Live(live(4, false)));
        assert!(text.contains("<4 bytes redacted>"), "{text}");
        assert!(!text.contains("171"), "{text}"); // 0xAB
    }
}
