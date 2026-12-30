//! The records and variants of the canister's interface, and a `Result` alias
//! per `*Result` variant.
//!
//! `blob` fields are `Vec<u8>` with `#[serde(with = "serde_bytes")]`, which both
//! Candid and serde encode as one byte string instead of element by element.
//! (`vec Key` and `opt Namespace` are plain `Vec<Vec<u8>>` / `Option<Vec<u8>>`:
//! the attribute does not reach inside a container, and the wire bytes are the
//! same either way.) Lengths are not enforced by the types; the canister checks
//! them against [`KEY_LEN`](crate::KEY_LEN) and friends and answers
//! `InvalidArgument`.

use std::fmt;

use candid::{CandidType, Nat, Principal};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::errors::{CommonError, ConsumeCodeError, PutDeployRecordsError, PutSessionError};

/// A record key (`Key`), [`KEY_LEN`](crate::KEY_LEN) bytes:
/// `namespace ‖ SHA-256("imcp2/rk/v1\0" ‖ namespace ‖ sid_uuid)[..16]`. See
/// [`namespace_of`](crate::namespace_of).
pub type Key = Vec<u8>;
/// A namespace (`Namespace`), [`NAMESPACE_LEN`](crate::NAMESPACE_LEN) bytes.
pub type Namespace = Vec<u8>;
/// An operation id (`OpId`), [`ID_LEN`](crate::ID_LEN) bytes.
pub type OpId = Vec<u8>;
/// Unix seconds of IC time (`Seconds`).
pub type Seconds = u64;
/// A change-feed position (`Seq`): strictly increasing, assigned as
/// `max(head + 1, IC time in ns)`, so new positions keep increasing even after a
/// snapshot load rewinds `head`.
pub type Seq = u64;

/// `Debug` stand-in for a byte string that must not reach logs: only its length
/// is printed.
struct Redacted(usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes redacted>", self.0)
    }
}

/// A granted session (`SessionRecord`).
///
/// `Debug` leaves `sealed` out: it is the session key `S` under the deployment
/// key, and a log line holding it would turn "key plus logs" into every logged
/// session.
#[derive(CandidType, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    #[serde(with = "serde_bytes")]
    pub key: Key,
    /// The record's change-feed position; 0 until its authorization code is
    /// consumed, which is when it enters the feed (abandoned sign-ins never do).
    pub seq: Seq,
    /// The `op_id` it was stored under; a repeated put with the same one is
    /// idempotent.
    #[serde(with = "serde_bytes")]
    pub op_id: OpId,
    pub created_at: Seconds,
    pub grant_expires_at: Seconds,
    /// The latest reported activity (see [`idle_deadline`](crate::idle_deadline)):
    /// `created_at` while unconsumed, `consumed_at` from the exchange on (the
    /// session's first use, which every access token for it carries), then
    /// raised by touches. A backend that has not reported the session yet can
    /// therefore take the token's consumption time as what the canister holds.
    pub last_active_at: Seconds,
    /// When the authorization code was consumed; `None` until then.
    pub consumed_at: Option<Seconds>,
    /// The XChaCha20-Poly1305 envelope the backends seal under their shared
    /// keyring, [`MIN_SEALED_LEN`](crate::MIN_SEALED_LEN) to
    /// [`MAX_SEALED_LEN`](crate::MAX_SEALED_LEN) bytes. The canister never sees
    /// inside it, except the key id at
    /// [`SEALED_KID_OFFSET`](crate::SEALED_KID_OFFSET).
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("key", &self.key)
            .field("seq", &self.seq)
            .field("op_id", &self.op_id)
            .field("created_at", &self.created_at)
            .field("grant_expires_at", &self.grant_expires_at)
            .field("last_active_at", &self.last_active_at)
            .field("consumed_at", &self.consumed_at)
            .field("sealed", &Redacted(self.sealed.len()))
            .finish()
    }
}

/// What remains of a deleted session until `grant_expires_at +
/// TOMBSTONE_GRACE` (`Tombstone`). Records removed at grant expiry or abandoned
/// unconsumed leave none: no backend can still be using them.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Tombstone {
    #[serde(with = "serde_bytes")]
    pub key: Key,
    pub seq: Seq,
    pub deleted_at: Seconds,
    pub grant_expires_at: Seconds,
    /// [`REASON_IDLE`](crate::REASON_IDLE),
    /// [`REASON_EVICTED`](crate::REASON_EVICTED) or
    /// [`REASON_ADMIN_PURGE`](crate::REASON_ADMIN_PURGE). Text rather than a
    /// variant so a new reason never breaks an older reader.
    pub reason: String,
}

/// One entry of the change feed (`Change`): the current state of a key.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Live(SessionRecord),
    Deleted(Tombstone),
}

/// The state of one key in a `get_sessions` reply (`Lookup`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Live(SessionRecord),
    Deleted(Tombstone),
    /// No record and no tombstone. Authoritative only from a replicated call.
    Absent,
}

/// The argument of `put_session` (`PutSessionArg`).
///
/// `Debug` leaves `sealed` out, as for [`SessionRecord`].
#[derive(CandidType, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct PutSessionArg {
    #[serde(with = "serde_bytes")]
    pub key: Key,
    /// Derived from the connect, so a redeem retried on any node puts the same
    /// record idempotently.
    #[serde(with = "serde_bytes")]
    pub op_id: OpId,
    /// In `(now, now + MAX_GRANT_ACCEPTED]`.
    pub grant_expires_at: Seconds,
    /// [`MIN_SEALED_LEN`](crate::MIN_SEALED_LEN) ..=
    /// [`MAX_SEALED_LEN`](crate::MAX_SEALED_LEN) bytes, the key id at
    /// [`SEALED_KID_OFFSET`](crate::SEALED_KID_OFFSET); any other length is
    /// refused with `InvalidArgument`.
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
    /// [`CODE_LOCK_LEN`](crate::CODE_LOCK_LEN) bytes, `SHA-256(code_proof)[..16]`.
    #[serde(with = "serde_bytes")]
    pub code_lock: Vec<u8>,
}

impl fmt::Debug for PutSessionArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutSessionArg")
            .field("key", &self.key)
            .field("op_id", &self.op_id)
            .field("grant_expires_at", &self.grant_expires_at)
            .field("sealed", &Redacted(self.sealed.len()))
            .field("code_lock", &self.code_lock)
            .finish()
    }
}

/// The argument of `consume_code` (`ConsumeCodeArg`).
///
/// `Debug` leaves `code_proof` out: it is what lets a caller consume the code.
#[derive(CandidType, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ConsumeCodeArg {
    #[serde(with = "serde_bytes")]
    pub key: Key,
    /// Derived from the code and its PKCE verifier, so a token request retried on
    /// any backend is the same exchange and gets the same answer: the same
    /// record, from which the backend derives the identical access token, so a
    /// retry never mints a second credential. Only the client holding the
    /// verifier can repeat an exchange, and only while backends still accept
    /// the code ([`CODE_TTL`](crate::CODE_TTL) from its record's `created_at`,
    /// within [`CLOCK_SKEW`](crate::CLOCK_SKEW)); any other exchange of a
    /// consumed code is refused with `AlreadyConsumed`.
    #[serde(with = "serde_bytes")]
    pub exchange_id: OpId,
    /// [`CODE_PROOF_LEN`](crate::CODE_PROOF_LEN) bytes, checked against the
    /// record's code lock.
    #[serde(with = "serde_bytes")]
    pub code_proof: Vec<u8>,
}

impl fmt::Debug for ConsumeCodeArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumeCodeArg")
            .field("key", &self.key)
            .field("exchange_id", &self.exchange_id)
            .field("code_proof", &Redacted(self.code_proof.len()))
            .finish()
    }
}

/// An activity report (`Touch`): a backend serving a session's requests tells
/// the canister, through `touch_sessions`, that the session was in use at
/// `last_active_at`. The canister clamps `last_active_at` to its own `now` and
/// only ever raises a record's value; the idle purge and eviction judge it (see
/// the [rules](crate::idle_deadline)).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Touch {
    #[serde(with = "serde_bytes")]
    pub key: Key,
    pub last_active_at: Seconds,
}

/// The argument of `touch_sessions` (`TouchSessionsArg`): at most
/// [`MAX_TOUCH_BATCH`](crate::MAX_TOUCH_BATCH) activity reports.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct TouchSessionsArg {
    pub touches: Vec<Touch>,
}

/// The argument of `get_sessions` and `get_sessions_non_replicated`
/// (`GetSessionsArg`): at most [`MAX_GET_KEYS`](crate::MAX_GET_KEYS) keys.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct GetSessionsArg {
    pub keys: Vec<Key>,
}

/// The argument of `get_key_checks` (`GetKeyChecksArg`): none yet. A record, so
/// that it can gain `opt` fields.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct GetKeyChecksArg {}

/// The argument of `get_status` (`GetStatusArg`): none yet. A record, so that
/// it can gain `opt` fields.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct GetStatusArg {}

/// The argument of `admin_set_key_check` (`SetKeyCheckArg`): publish the check
/// of key id `kid`.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct SetKeyCheckArg {
    pub kid: u8,
    /// [`KEY_CHECK_LEN`](crate::KEY_CHECK_LEN) bytes, as `imcp2
    /// shared-key-check` prints them.
    #[serde(with = "serde_bytes")]
    pub check: Vec<u8>,
    /// Whether an existing, different check for `kid` may be replaced; `None`
    /// is `false`, so a mistyped check cannot silently overwrite a published
    /// one.
    pub replace: Option<bool>,
}

/// The argument of `admin_retire_kid` (`RetireKidArg`): retire key id `kid`,
/// whose sealed values are then invalid everywhere.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RetireKidArg {
    pub kid: u8,
}

/// The `Ok` of `touch_sessions`.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct TouchOk {
    /// How many records were updated.
    pub updated: u32,
    /// Keys with no live record to update (deleted, expired or never stored);
    /// the backend stops touching them.
    pub unknown: Vec<Key>,
}

/// The `Ok` of `get_sessions`.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct GetSessionsOk {
    /// One entry per requested key, in request order.
    pub items: Vec<Lookup>,
    pub epoch: u64,
    pub now_ns: u64,
}

/// The argument of `list_changes` (`ListChangesArg`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ListChangesArg {
    /// Return changes with `seq > after`.
    pub after: Seq,
    /// Page size; [`DEFAULT_PAGE_LIMIT`](crate::DEFAULT_PAGE_LIMIT) when `None`,
    /// clamped to `1 ..=` [`MAX_PAGE_LIMIT`](crate::MAX_PAGE_LIMIT). A limit of
    /// 0 counts as 1, so that a page with changes left always ends at a change
    /// and its `next_after` makes progress.
    pub limit: Option<u32>,
}

/// A page of the compacted change feed (`ChangesPage`): the current state of
/// each key that changed after `after`, in `seq` order.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangesPage {
    /// `seq > after`, ascending.
    pub changes: Vec<Change>,
    /// Nothing exists after `next_after`.
    pub complete: bool,
    /// Where to continue: `complete ? max(after, head) : seq of the last change`.
    ///
    /// From `list_changes_non_replicated` it is one replica's word, like the
    /// page: it must never advance the position the backend's replicated
    /// `list_changes` reads continue from. A query page's tombstone removes
    /// nothing, so moving that position past it would leave the deletion
    /// unread with authority, and the revoked session served.
    pub next_after: Seq,
    /// The highest `seq` assigned. The canister never lowers it, but a snapshot
    /// load restores the snapshot's value: until the canister notices the load
    /// (at its next timer run, which then moves `epoch`), `head` may lie below a
    /// position a backend already holds. Compare feed positions only within one
    /// `epoch`; on a new one, discard them and resync from 0. New positions
    /// stay above every earlier one even so (see [`Seq`]).
    pub head: Seq,
    /// Bumped when the canister history shows a snapshot load; a backend
    /// seeing a new epoch discards its mirror and resyncs. A load restores the
    /// snapshot's state wholesale: sessions deleted after the snapshot (purged
    /// ones included) are live again, and sessions created after it are gone.
    /// Operators replay the revocations made since (key retirements, purges of
    /// a stolen identity's or a leaked key's sessions) from their admin journal
    /// right after the load.
    pub epoch: u64,
    pub now_ns: u64,
    pub idle_timeout_secs: u64,
    /// The floor under every `last_active_at` (see
    /// [`idle_deadline`](crate::idle_deadline)).
    pub idle_floor_at: Seconds,
    /// Bumped whenever the key checks change; a backend then refetches them.
    /// A snapshot load rewinds it with the rest of the state, and the admin
    /// changes made after the load can bring it back to the number a backend
    /// holds, with other checks behind it: so on every new `epoch` a backend
    /// refetches the key checks whatever the version says.
    pub key_checks_version: u64,
}

/// A published key check (`KeyCheck`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct KeyCheck {
    pub kid: u8,
    /// [`KEY_CHECK_LEN`](crate::KEY_CHECK_LEN) bytes, `HKDF(K[kid], info =
    /// KEY_CHECK_INFO)[..16]`. A PRF output, safe to publish.
    #[serde(with = "serde_bytes")]
    pub check: Vec<u8>,
}

/// The key checks and retired key ids (`KeyChecks`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct KeyChecks {
    pub version: u64,
    pub checks: Vec<KeyCheck>,
    /// Retired key ids, one byte each, ascending. Values sealed under them are
    /// invalid everywhere.
    #[serde(with = "serde_bytes")]
    pub retired: Vec<u8>,
    pub now_ns: u64,
}

/// One condition of a [`PurgeFilter`] (`variant { Any; Is : T }`): `Any`
/// places no constraint, `Is(value)` places the field's condition with
/// `value`: equality for most fields, an inclusive bound for
/// [`PurgeFilter::created_from`] and [`PurgeFilter::created_to`].
///
/// A variant rather than an `opt`, so that the condition must be written out:
/// see [`PurgeFilter`].
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub enum Match<T> {
    #[default]
    Any,
    Is(T),
}

impl<T> Match<T> {
    /// Whether this condition places no constraint.
    pub fn is_any(&self) -> bool {
        matches!(self, Match::Any)
    }

    /// The required value, if any.
    pub fn as_option(&self) -> Option<&T> {
        match self {
            Match::Any => None,
            Match::Is(value) => Some(value),
        }
    }
}

impl<T> From<Option<T>> for Match<T> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Match::Any, Match::Is)
    }
}

/// Which sessions `admin_purge_sessions` removes (`PurgeFilter`): those matching
/// every condition. A filter whose conditions are all [`Match::Any`] matches
/// every session in every namespace.
///
/// **Every field is required.** Candid drops record fields a type does not
/// declare, and the icp CLI encodes a textual argument with the canister's
/// published interface before sending it. With optional fields, a misspelled one
/// (`namspace = …`) would silently become "no constraint": a targeted purge
/// would widen to a namespace, or to everything. As required variants, a
/// misspelled tag, or a field missing because it was misspelled, is refused
/// before the call is made (by icp) and when it is decoded, so purging
/// everything has to be written out as every field `variant { Any }`.
///
/// That catches a misspelling only where it leaves a field missing: a
/// misspelled field written *beside* all five correct ones is dropped like any
/// extra field. The deploy workflow therefore refuses an argument with a field
/// name the interface does not declare (`scripts/deploy-session-canister.sh`).
/// A field added later must be `opt` under the interface's evolution rules,
/// and would have only that check. [`PurgeFilter::default`] is the all-`Any`
/// filter.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgeFilter {
    pub namespace: Match<Namespace>,
    /// Matched against the sealed envelope's key id (its byte at
    /// [`SEALED_KID_OFFSET`](crate::SEALED_KID_OFFSET)), to purge everything
    /// sealed under a leaked key.
    pub kid: Match<u8>,
    /// The node identity that stored the session, to purge what a compromised
    /// node created.
    ///
    /// The canister records a session's opener by its index in the callers
    /// table, which holds the first 1,024 distinct callers it has seen
    /// ([`Status::callers`]). A session stored by a caller the full table had
    /// no room for is marked unrecorded, so `Is(p)` for a principal missing from
    /// a full table matches every unrecorded opener's sessions, not only
    /// `p`'s, and the job refuses their puts while it runs: the purge errs
    /// towards removing too much rather than missing the compromised node's
    /// sessions. Check that `p` is in `get_status`'s `callers` first; while it
    /// is, `Is(p)` matches `p`'s sessions alone.
    pub opened_by: Match<Principal>,
    /// `Is(t)` matches sessions created at `t` or later (`created_at >= t`).
    pub created_from: Match<Seconds>,
    /// `Is(t)` matches sessions created at `t` or earlier (`created_at <= t`).
    /// Not before `created_from`.
    pub created_to: Match<Seconds>,
}

/// The progress of an admin purge (`PurgeJob`).
///
/// The job scans the store once. While it runs, `put_session` refuses a new
/// session its filter matches (`PurgeInProgress`), wherever its key falls
/// relative to the scan, so a job that is `done` leaves no session the filter
/// matches. Sessions created after it finished are not its concern: revoke
/// what created them first (the identity, the key id), then purge.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct PurgeJob {
    pub filter: PurgeFilter,
    pub started_at: Seconds,
    pub scanned: u64,
    pub purged: u64,
    pub done: bool,
}

/// Per-namespace counts in [`Status`] (`NamespaceCount`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct NamespaceCount {
    #[serde(with = "serde_bytes")]
    pub namespace: Namespace,
    pub sessions: u64,
    pub tombstones: u64,
}

/// Per-caller statistics in [`Status`] (`CallerStats`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct CallerStats {
    pub caller: Principal,
    /// Whether the caller is currently in `Config.authorized`.
    pub authorized: bool,
    pub opened: u64,
    pub consumed: u64,
    pub last_seen_at: Seconds,
}

/// Lifetime event counters in [`Status`] (`Counters`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub opened: u64,
    pub consumed: u64,
    pub abandoned: u64,
    pub expired: u64,
    pub idle_purged: u64,
    pub evicted: u64,
    pub admin_purged: u64,
    pub tombstones_collected: u64,
    pub restores_detected: u64,
    /// Deploy records stored: created, or replaced by their owner. `None`
    /// from a canister that predates them, as with the two below.
    pub deploy_stored: Option<u64>,
    /// Deploy records removed at their expiry, or released by their owner.
    pub deploy_removed: Option<u64>,
    /// `put_deploy_records` calls refused at a cap.
    pub deploy_refused: Option<u64>,
}

/// The canister's state for operators and the backends' gauges (`Status`).
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub git_commit: String,
    pub config: Config,
    pub sessions: u64,
    pub tombstones: u64,
    pub per_namespace: Vec<NamespaceCount>,
    pub head: Seq,
    /// See [`ChangesPage::epoch`].
    pub epoch: u64,
    pub idle_floor_at: Seconds,
    pub key_checks: KeyChecks,
    pub callers: Vec<CallerStats>,
    pub purge_job: Option<PurgeJob>,
    pub counters: Counters,
    pub last_purge_at: Seconds,
    /// Age of the oldest record overdue for removal; growth means the purge
    /// timer is falling behind.
    pub purge_backlog_secs: u64,
    pub cycle_balance: Nat,
    pub stable_memory_bytes: u64,
    pub now_ns: u64,
    /// How many deploy records are stored, those past their expiry and not
    /// yet purged included. `None` from a canister that predates them.
    pub deploy_records: Option<u64>,
    /// What their sealed blobs come to together.
    pub deploy_bytes: Option<u64>,
}

/// A deploy record's key (`DeployKey`),
/// [`DEPLOY_KEY_LEN`](crate::DEPLOY_KEY_LEN) bytes.
pub type DeployKey = Vec<u8>;

/// A record the backends keep for their deploys (`DeployRecord`): what a
/// deploy has come to, a pointer to one, or a session's lease. Which, only the
/// backends can tell: the canister holds each as a sealed blob under a key,
/// with who stored it, a revision and an expiry.
///
/// `Debug` leaves `sealed` out, as for a session.
#[derive(CandidType, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct DeployRecord {
    #[serde(with = "serde_bytes")]
    pub key: DeployKey,
    /// The backend that stored it. Only it may replace or release it.
    pub owner: Principal,
    /// What its owner numbered this state: a replacement carries a greater
    /// one.
    pub rev: u64,
    pub created_at: Seconds,
    pub updated_at: Seconds,
    /// From then on the record counts as absent, for every put and every
    /// read, whether or not the purge has removed it.
    pub expires_at: Seconds,
    /// [`MIN_SEALED_LEN`](crate::MIN_SEALED_LEN) to
    /// [`MAX_DEPLOY_SEALED_LEN`](crate::MAX_DEPLOY_SEALED_LEN) bytes; the key
    /// id is at [`SEALED_KID_OFFSET`](crate::SEALED_KID_OFFSET).
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

impl fmt::Debug for DeployRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { key, owner, rev, created_at, updated_at, expires_at, sealed } = self;
        f.debug_struct("DeployRecord")
            .field("key", key)
            .field("owner", owner)
            .field("rev", rev)
            .field("created_at", created_at)
            .field("updated_at", updated_at)
            .field("expires_at", expires_at)
            .field("sealed", &Redacted(sealed.len()))
            .finish()
    }
}

/// What a [`DeployPut`] does with the record under its key
/// (`DeployPutMode`). A record past its expiry counts as absent in each.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployPutMode {
    /// Store it if there is none. The same owner sending the same `rev` and
    /// bytes again is a retry and succeeds; any other record in the way is a
    /// conflict.
    Create,
    /// Store it if there is none, and leave the one there is as it is. Never
    /// a conflict.
    Keep,
    /// Replace the caller's own record whose `rev` is not greater than this
    /// one, or store it if there is none. The same `rev` again stores the
    /// record again and moves its expiry: how a lease is renewed under the
    /// revision it was taken with. Another owner's record, or a lower `rev`,
    /// is a conflict.
    Update,
    /// Remove the caller's own record if its `rev` is exactly this one;
    /// `ttl_secs` and `sealed` are not read. Never a conflict: a record with
    /// another `rev` (its owner stored it anew since), another owner's, or
    /// none, is left as it is, and the answer shows what stood there.
    Release,
    /// Store nothing: the call is applied only if there is no record under
    /// this key. One there, the caller's own or another's, is a conflict,
    /// and the answer shows it. `rev`, `ttl_secs` and `sealed` are not read.
    /// It is how a call is made to depend on something not having happened:
    /// a deploy is claimed only while no deploy has used its upload up.
    Absent,
}

/// One put of a `put_deploy_records` call (`DeployPut`).
#[derive(CandidType, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct DeployPut {
    #[serde(with = "serde_bytes")]
    pub key: DeployKey,
    pub mode: DeployPutMode,
    pub rev: u64,
    /// How long the record lives from this put, by the canister's clock:
    /// 1 to [`MAX_DEPLOY_TTL`](crate::MAX_DEPLOY_TTL).
    pub ttl_secs: u64,
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

impl fmt::Debug for DeployPut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { key, mode, rev, ttl_secs, sealed } = self;
        f.debug_struct("DeployPut")
            .field("key", key)
            .field("mode", mode)
            .field("rev", rev)
            .field("ttl_secs", ttl_secs)
            .field("sealed", &Redacted(sealed.len()))
            .finish()
    }
}

/// The argument of `put_deploy_records` (`PutDeployRecordsArg`): at most
/// [`MAX_DEPLOY_PUTS`](crate::MAX_DEPLOY_PUTS) puts, each under another key,
/// applied together or not at all.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct PutDeployRecordsArg {
    pub puts: Vec<DeployPut>,
}

/// What became of one put (`DeployPutOutcome`). A record, not a variant, so
/// that it can grow.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployPutOutcome {
    /// The record under the key stood in this put's way, which is why no put
    /// of the call was applied.
    pub conflict: bool,
    /// The record that was under the key before the call, if there was one
    /// within its time: the one in the way of a conflict, the one a `Keep`
    /// left, the one an `Update` replaced, the one a `Release` removed or,
    /// its `rev` or owner being another, left.
    pub existing: Option<DeployRecord>,
}

/// The `Ok` payload of `put_deploy_records`.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct PutDeployRecordsOk {
    /// Whether the puts were applied: all of them, or, when any met a
    /// conflict, none.
    pub applied: bool,
    /// One per put, in the order given.
    pub outcomes: Vec<DeployPutOutcome>,
    pub now_ns: u64,
}

/// The argument of `get_deploy_records` (`GetDeployRecordsArg`): at most
/// [`MAX_DEPLOY_GET_KEYS`](crate::MAX_DEPLOY_GET_KEYS) keys.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct GetDeployRecordsArg {
    pub keys: Vec<DeployKey>,
}

/// The `Ok` payload of `get_deploy_records`.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct GetDeployRecordsOk {
    /// One per key, in the order given: the record within its time, or
    /// `None`.
    pub items: Vec<Option<DeployRecord>>,
    /// See [`ChangesPage::epoch`]: a snapshot load brings back the records as
    /// they were, so backends store their own again on a new epoch.
    pub epoch: u64,
    pub now_ns: u64,
}

/// The reply of `put_session` (`PutSessionResult`).
pub type PutSessionResult = Result<SessionRecord, PutSessionError>;
/// The reply of `consume_code` (`ConsumeCodeResult`).
pub type ConsumeCodeResult = Result<SessionRecord, ConsumeCodeError>;
/// The reply of `touch_sessions` (`TouchResult`).
pub type TouchResult = Result<TouchOk, CommonError>;
/// The reply of `get_sessions` (`GetSessionsResult`).
pub type GetSessionsResult = Result<GetSessionsOk, CommonError>;
/// The reply of `list_changes` (`ListChangesResult`).
pub type ListChangesResult = Result<ChangesPage, CommonError>;
/// The reply of `get_key_checks`, `admin_set_key_check` and `admin_retire_kid`
/// (`KeyChecksResult`).
pub type KeyChecksResult = Result<KeyChecks, CommonError>;
/// The reply of `admin_purge_sessions` (`PurgeJobResult`).
pub type PurgeJobResult = Result<PurgeJob, CommonError>;
/// The reply of `put_deploy_records` (`PutDeployRecordsResult`).
pub type PutDeployRecordsResult = Result<PutDeployRecordsOk, PutDeployRecordsError>;
/// The reply of `get_deploy_records` and its query twin
/// (`GetDeployRecordsResult`).
pub type GetDeployRecordsResult = Result<GetDeployRecordsOk, CommonError>;
/// The reply of `get_status` (`StatusResult`).
pub type StatusResult = Result<Status, CommonError>;
/// The reply of `admin_update_config` (`ConfigResult`).
pub type ConfigResult = Result<Config, CommonError>;
