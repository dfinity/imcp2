//! Lengths, timings, limits and defaults the canister and the backends share.
//!
//! Times are seconds. The relations between them (a code is always consumable
//! while a backend still honours it, a session cannot be purged as idle while
//! its activity may still be in flight, ...) are asserted at compile time in
//! `rules.rs`, next to the functions that depend on them.

// --- Lengths (bytes) --------------------------------------------------------

/// Length of a record [`Key`](crate::Key):
/// `namespace ‖ SHA-256("imcp2/rk/v1\0" ‖ namespace ‖ sid_uuid)[..16]`.
///
/// `‖` is byte concatenation, `"…"` an ASCII label (`\0` a single zero byte),
/// `namespace` the 16 bytes below, and `sid_uuid` the 16 raw bytes of the
/// session id's UUID: not its text, nor the `sess-…` form a backend prints.
/// `[..16]` keeps the first 16 bytes of the digest.
///
/// The key is derived without any secret, so a record keeps its key across a
/// rotation of the deployment keyring; the session id it hides travels sealed.
/// The canister treats the key as opaque, apart from its namespace prefix.
///
/// For example, under the namespace of [`NAMESPACE_LEN`]'s example, the session
/// id UUID `6f1c9a3e-2b4d-4c8e-9f00-112233445566` gives the key
/// `cb75dffbe4cd0801748278c0d15cb9c320fd36c9a961a60d1a694523396cef42`.
pub const KEY_LEN: usize = 32;

/// Length of a namespace, the leading bytes of every key:
/// `SHA-256("imcp2/ns/v1\0" ‖ ii_canister ‖ "\0" ‖ issuer)[..16]`.
///
/// `ii_canister` is the Internet Identity canister's principal as raw bytes
/// (`Principal::as_slice`: 10 bytes for a canister id), not its text form.
/// `issuer` is the UTF-8 bytes of the backend's OAuth issuer,
/// `{public_url}{mcp_path}`, exactly as its authorization-server metadata
/// advertises it, with no normalisation (scheme and host case, a trailing
/// slash and the port all count). Every backend serving one deployment must
/// agree on both, or each sees only its own sessions.
///
/// One namespace per (II instance, MCP issuer) pair, so a prod and a beta server
/// sharing one canister never see each other's sessions. Capacity caps and
/// eviction are per namespace.
///
/// For example, production II (`rdmx6-jaaaa-aaaaa-aaadq-cai`, bytes
/// `00000000000000070101`) with the issuer `https://mcp.example.com/mcp` gives
/// the namespace `cb75dffbe4cd0801748278c0d15cb9c3`. imcp2's tests pin its
/// derivations to these same vectors.
pub const NAMESPACE_LEN: usize = 16;

/// Length of an operation id: `op_id` (makes a redeem idempotent across nodes)
/// and `exchange_id` (makes a code exchange idempotent across nodes).
pub const ID_LEN: usize = 16;

/// Length of a published key check, `HKDF(K[kid], info = KEY_CHECK_INFO)[..16]`.
pub const KEY_CHECK_LEN: usize = 16;

/// Length of a code proof, the secret a backend presents to `consume_code`. It
/// is derived from the session key `S`, so the deployment key alone cannot
/// produce it.
pub const CODE_PROOF_LEN: usize = 16;

/// Length of a code lock, `SHA-256(code_proof)[..16]`, stored at `put_session`
/// so the canister can check a proof it never saw.
pub const CODE_LOCK_LEN: usize = 16;

/// Upper bound on a sealed session envelope. Bounds a record's encoded size, and
/// with it [`MAX_PAGE_LIMIT`] and [`MAX_GET_KEYS`] under the 2 MiB reply limit.
pub const MAX_SEALED_LEN: usize = 1024;

/// Where a sealed envelope carries the id of the key it is sealed under. The
/// envelope begins with a format byte, a purpose byte and this key-id byte;
/// the rest is opaque to the canister. `admin_purge_sessions` matches
/// [`PurgeFilter::kid`](crate::PurgeFilter::kid) against it.
pub const SEALED_KID_OFFSET: usize = 2;

/// Lower bound on a sealed session envelope: the format, purpose and key-id
/// header, so every stored session can be classified by the key that sealed
/// it. A real envelope is much longer (the header, a 24-byte nonce and a
/// 16-byte tag around its ciphertext).
pub const MIN_SEALED_LEN: usize = SEALED_KID_OFFSET + 1;

// --- Sign-in timings (seconds) ------------------------------------------------

/// How long a backend accepts an authorization code (OAuth recommends at most 10
/// minutes; a client exchanges it within seconds), counted from its record's
/// `created_at`: a backend stamps every code with that time, not its own clock,
/// so a code issued again for the same record (a replayed redeem) lives no
/// longer than the first.
pub const CODE_TTL: u64 = 120;

/// Tolerated difference between a backend's clock and IC time, applied wherever
/// one side checks a time the other side set.
pub const CLOCK_SKEW: u64 = 60;

/// `consume_code` is refused after `created_at + CONSUME_WINDOW` (canister
/// clock), and for a record stored before the last snapshot load the canister
/// detected. The window must outlast any code a backend still accepts. A backend accepts
/// a code until [`CODE_TTL`] past its record's `created_at` by its own clock,
/// with [`CLOCK_SKEW`] of tolerance, and that clock may itself lag IC time by
/// [`CLOCK_SKEW`]: the last consume starts by `created_at + CODE_TTL + 2 ×
/// CLOCK_SKEW` (240 s), whichever backend issued or checks the code. The rest
/// of the window is room for that call to land.
pub const CONSUME_WINDOW: u64 = 300;

/// An unconsumed record is removed (silently: it never entered the change feed,
/// and no token can exist for it) at `created_at + ABANDON_AFTER`. Past
/// [`CONSUME_WINDOW`], so a consume still inside its window always finds its
/// record and gets a precise answer instead of `NotFound`.
pub const ABANDON_AFTER: u64 = 360;

// --- Grants (seconds) ---------------------------------------------------------

/// Internet Identity's cap on a session grant (30 days). No grant, and so no
/// record, lives longer, which is why the default idle timeout never fires (see
/// [`touches_effective`](crate::touches_effective)).
pub const MAX_GRANT: u64 = 2_592_000;

/// The longest grant `put_session` accepts, `now < grant_expires_at <= now +
/// MAX_GRANT_ACCEPTED` (31 days): a day above [`MAX_GRANT`], so a grant II issued
/// is never refused over clock skew, while a garbage expiry still is.
pub const MAX_GRANT_ACCEPTED: u64 = 2_678_400;

/// A tombstone is kept until `grant_expires_at + TOMBSTONE_GRACE`. A token dies
/// on every backend at its grant expiry (± [`CLOCK_SKEW`]), so past that point
/// nothing can still be honouring the deleted session and the tombstone has
/// nothing left to tell anyone.
pub const TOMBSTONE_GRACE: u64 = 600;

// --- Idle purge and touches (seconds) ------------------------------------------

/// Slack added to every idle deadline on top of the touch granularity: room for
/// a touch batch to be flushed, retried and land, and for clock skew.
pub const IDLE_SLACK: u64 = 300;

/// How often a backend flushes its pending touches (`touch_sessions`).
pub const TOUCH_FLUSH_INTERVAL: u64 = 60;

/// The minimum idleness, beyond everything that may still be in flight, before a
/// session can be evicted to make room (see [`evictable`](crate::evictable)).
pub const MIN_EVICT_IDLE: u64 = 3_600;

/// The default idle timeout: 30 days, which equals [`MAX_GRANT`], so by default
/// grant expiry always comes first and backends send no touches at all.
pub const DEFAULT_IDLE_TIMEOUT: u64 = 2_592_000;

/// The shortest configurable idle timeout (1 hour). Above every sign-in timing,
/// so a sign-in's record is consumed or abandoned long before anything could
/// call it idle, and above the granularity and slack it implies, so the
/// configured timeout and not the bookkeeping margins dominates the deadline.
pub const MIN_IDLE_TIMEOUT: u64 = 3_600;

/// The longest configurable idle timeout (365 days).
pub const MAX_IDLE_TIMEOUT: u64 = 31_536_000;

/// The finest [`touch_granularity`](crate::touch_granularity) (5 minutes).
pub const MIN_TOUCH_GRANULARITY: u64 = 300;

/// The coarsest [`touch_granularity`](crate::touch_granularity) (6 hours).
pub const MAX_TOUCH_GRANULARITY: u64 = 21_600;

// --- Per-call limits ----------------------------------------------------------

/// The most keys one `get_sessions` call may look up.
pub const MAX_GET_KEYS: usize = 100;

/// The page size `list_changes` uses when `limit` is null.
pub const DEFAULT_PAGE_LIMIT: u32 = 500;

/// The largest page `list_changes` returns; a larger `limit` is clamped. Sized so
/// a page of maximum-size records stays under the 2 MiB reply limit.
pub const MAX_PAGE_LIMIT: u32 = 1_000;

/// The most touches one `touch_sessions` call may carry.
pub const MAX_TOUCH_BATCH: usize = 2_000;

// --- Purge timer ----------------------------------------------------------------

/// Default seconds between purge timer firings.
pub const DEFAULT_PURGE_INTERVAL_SECS: u32 = 60;
/// Shortest configurable purge interval.
pub const MIN_PURGE_INTERVAL_SECS: u32 = 10;
/// Longest configurable purge interval. Removals run only when the timer fires,
/// so one can lag its deadline ([`ABANDON_AFTER`], an idle deadline, a grant
/// expiry) by up to an interval, and longer while the purge has a backlog
/// (`get_status`'s `purge_backlog_secs`). An idle session stays usable for that
/// lag, until its removal reaches the backends through the change feed. The
/// others do not: a consume past [`CONSUME_WINDOW`] is refused whether or not
/// its record is still there, and a token dies on every backend at its grant
/// expiry.
pub const MAX_PURGE_INTERVAL_SECS: u32 = 3_600;

/// Default number of removals per purge firing (bounds its instruction count).
pub const DEFAULT_PURGE_BATCH: u32 = 2_000;
/// Smallest configurable purge batch.
pub const MIN_PURGE_BATCH: u32 = 100;
/// Largest configurable purge batch, bounding the instructions one firing may
/// spend.
pub const MAX_PURGE_BATCH: u32 = 20_000;

// --- Capacity -------------------------------------------------------------------

/// The most principals `Config.authorized` may hold: one identity per backend
/// node, so a compromised node can be removed (and its sessions purged by
/// `opened_by`) on its own.
pub const MAX_AUTHORIZED: usize = 32;

/// Default cap on live records across all namespaces. A memory tripwire (about
/// 450 B per record with its indexes), not a planned operating point.
pub const DEFAULT_MAX_SESSIONS: u64 = 2_000_000;

/// Default cap on live records in one namespace, so one server cannot take the
/// whole store.
pub const DEFAULT_MAX_SESSIONS_PER_NAMESPACE: u64 = 1_000_000;

/// The most namespaces the canister holds; `put_session` refuses a new one past
/// this. Bounds the per-namespace work of the purge timer and of `get_status`.
pub const MAX_NAMESPACES: usize = 64;

/// How many of a namespace's least recently active records `put_session`
/// examines for an [`evictable`](crate::evictable) one when the namespace is at
/// its cap, bounding the cost of a put.
pub const EVICTION_SCAN: usize = 16;

// --- Deploy records ---------------------------------------------------------------

/// Length of a deploy record's key ([`DeployKey`](crate::DeployKey)):
/// `SHA-256("imcp2/deploy-record/v1\0" ‖ kind ‖ "\0" ‖ value)`, where `kind`
/// says what the record is (a deploy's result, a pointer to one, a session's
/// lease) and `value` is what names it. The canister tells none of them apart.
pub const DEPLOY_KEY_LEN: usize = 32;

/// Longest `sealed` blob of a deploy record: room for a deploy's canister-id
/// mapping and the end of its log, and small enough that
/// [`MAX_DEPLOY_PUTS`] of them fit one message and [`MAX_DEPLOY_GET_KEYS`]
/// one reply, under the 2 MiB limit. The shortest is [`MIN_SEALED_LEN`], as
/// for a session record: the key id sits at [`SEALED_KID_OFFSET`] here too.
pub const MAX_DEPLOY_SEALED_LEN: usize = 128 * 1024;

/// The most puts one `put_deploy_records` call may carry. They are applied
/// together or not at all: a deploy's record, the pointer to it and its
/// session's lease are stored in one step.
pub const MAX_DEPLOY_PUTS: usize = 4;

/// The most keys one `get_deploy_records` call may look up.
pub const MAX_DEPLOY_GET_KEYS: usize = 8;

/// The longest a deploy record may be asked to live from a put (26 hours): a
/// result is kept a day past its deploy's end, and a running deploy's record
/// for the time a deploy is given besides. A longer `ttl_secs` is refused.
pub const MAX_DEPLOY_TTL: u64 = 26 * 60 * 60;

/// Default cap on deploy records. A memory tripwire, as
/// [`DEFAULT_MAX_SESSIONS`] is: a deploy leaves two records for a day, and a
/// running one a third.
pub const DEFAULT_MAX_DEPLOY_RECORDS: u64 = 50_000;

/// Default cap on what the deploy records' `sealed` blobs come to together
/// (1 GiB). Past either cap a put that would add is refused and nothing is
/// evicted: a result given up before its time would let the same call deploy
/// again.
pub const DEFAULT_MAX_DEPLOY_BYTES: u64 = 1 << 30;

// --- Key checks -------------------------------------------------------------------

/// HKDF `info` of a key check: `check = HKDF-SHA256(ikm = K[kid], info =
/// KEY_CHECK_INFO)[..KEY_CHECK_LEN]`. Published per kid so every backend can tell
/// whether its key for a kid is the fleet's before sealing anything with it.
pub const KEY_CHECK_INFO: &[u8] = b"imcp2/keycheck/v1";

// --- Tombstone reasons --------------------------------------------------------------

/// `Tombstone.reason` of a session purged by the idle timeout.
pub const REASON_IDLE: &str = "idle";
/// `Tombstone.reason` of a session evicted to make room for a new one.
pub const REASON_EVICTED: &str = "evicted";
/// `Tombstone.reason` of a session removed by `admin_purge_sessions`.
pub const REASON_ADMIN_PURGE: &str = "admin_purge";
