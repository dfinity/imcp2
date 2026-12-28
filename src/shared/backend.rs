//! The canister client: the nine calls a node makes to the session canister
//! (twelve methods, counting the query twins of the three hinted reads), each
//! with a call timeout, Candid on the wire, and one metric sample per call.
//!
//! [`Backend::Canister`] talks to the real canister through an `ic_agent`
//! [`Agent`] the embedder builds with the node's identity (one identity per
//! node, so the canister's allow-list and per-caller statistics tell nodes
//! apart). In test builds `Backend::Memory` talks to an in-process
//! `MemoryCanister` instead, over the same Candid bytes, so the wire types are
//! exercised exactly as in production.
//!
//! # Read modes
//!
//! `get_sessions` and `list_changes` can be read two ways ([`ReadMode`]):
//!
//! - **Query**: the method's query twin (`get_sessions_non_replicated`,
//!   `list_changes_non_replicated`). One replica answers, in a few hundred
//!   milliseconds and for free. Not agreed by consensus, so the answer is a
//!   **hint** (design record D4): a sealed record it returns is still checked
//!   under AEAD, but a tombstone, an absence or a feed position from it is
//!   never acted on.
//! - **Replicated**: the update method itself. Slower (about 2 s) and paid in
//!   cycles, but the answer went through consensus: the only kind that may
//!   move the cursor, make a tombstone final or justify a 401.
//!
//! `get_key_checks` and `get_status` are updates only: a node acts on both
//! answers, so it never asks for a hint.
//!
//! Query signature verification is on by default in ic-agent 0.50
//! (`AgentConfig::default` sets `verify_query_signatures: true`, and
//! `QueryBuilder::call` follows the agent's setting): a query reply is then
//! signed by the replica that answered. That still is one replica, which is why
//! a query stays a hint whatever the embedder chose; nothing here relies on the
//! signature.
//!
//! # Errors
//!
//! A method returns the canister's own result type (`PutSessionResult`,
//! `ListChangesResult`, ...) inside `Ok`: a typed refusal such as a
//! `PutSessionError` of case `AlreadyExists` is an answer, decided by the
//! canister. A refusal whose case this node does not know (`err_case` is
//! `None`: a newer canister added it) is still an answer, handled like any
//! other refusal the caller has no special handling for. A
//! [`CallError`] means there was no answer: a timeout, a transport failure, a
//! reject by the system, or a reply this node cannot decode.
//!
//! **Unauthorized callers.** The canister answers a caller missing from its
//! allow-list with a typed `Unauthorized`, but only queries reach the method
//! itself: an update call (every call but the two query twins) first passes
//! the canister's `inspect_message`, which refuses such a caller before the
//! method runs. ic-agent 0.50 (which sends updates to the synchronous `v4`
//! call endpoint) reports that refusal as a non-replicated reject, so a node
//! that is not allow-listed sees `Unauthorized` from its queries and
//! [`CallError::Reject`] from everything else. The test double reproduces
//! this.
//!
//! **Updates that time out** may still execute: the canister can commit after
//! the caller stopped waiting. Every update a node sends is idempotent (a put
//! by its `op_id`, a consume by its `exchange_id`, a touch by max-merge), so the
//! answer to an unknown outcome is to send the same call again.
//!
//! # Metrics
//!
//! Every call records exactly one `SharedMetrics::call_finished(method, mode,
//! outcome, duration)`, under the name of the method actually called (so a
//! hint is counted under `*_non_replicated`, mode `query`). The
//! [`SharedMetrics`] is passed to each call rather than held: `SharedSessions`
//! owns the one instance of the process, and a backend handed to it (as tests
//! do with `Backend::Memory`) then needs no wiring of its own. The `outcome`
//! label is one of `ok`, `unauthorized` (the canister's typed refusal of the
//! caller), `canister_error` (any other typed error) or the
//! [`CallError::label`] of the failure (`timeout`, `transport`, `reject`,
//! `decode`).

use std::fmt;
use std::time::{Duration, Instant};

use candid::utils::ArgumentEncoder;
use candid::{CandidType, DecoderConfig, Principal};
use ic_agent::{Agent, AgentError};
use imcp2_session_api::{
    CommonError, CommonErrorCase, ConsumeCodeArg, ConsumeCodeErrorCase, ConsumeCodeResult,
    DeployKey, DeployPut, GetDeployRecordsArg, GetDeployRecordsResult, GetKeyChecksArg,
    GetSessionsArg, GetSessionsResult, GetStatusArg, Key, KeyChecks, KeyChecksResult,
    ListChangesArg, ListChangesResult, PutDeployRecordsArg, PutDeployRecordsErrorCase,
    PutDeployRecordsResult, PutSessionArg, PutSessionErrorCase, PutSessionResult, StatusResult,
    Touch, TouchResult, TouchSessionsArg, KEY_CHECK_LEN,
};
use serde::de::DeserializeOwned;

use super::keys::KeyCheckList;
#[cfg(test)]
use super::memory_canister::MemoryCanister;
use super::metrics::{CallMode, SharedMetrics};

/// The canister's method names. Only this crate needs them as strings; a test
/// below checks each against the `.did`'s service, its query-ness included.
pub(crate) mod method {
    /// Update: store a new, unconsumed record.
    pub(crate) const PUT_SESSION: &str = "put_session";
    /// Update: exchange an authorization code for its record, once.
    pub(crate) const CONSUME_CODE: &str = "consume_code";
    /// Update: activity reports.
    pub(crate) const TOUCH_SESSIONS: &str = "touch_sessions";
    /// Update: a lookup agreed by consensus.
    pub(crate) const GET_SESSIONS: &str = "get_sessions";
    /// Query: a lookup from one replica, a hint.
    pub(crate) const GET_SESSIONS_NON_REPLICATED: &str = "get_sessions_non_replicated";
    /// Update: a page of the feed agreed by consensus.
    pub(crate) const LIST_CHANGES: &str = "list_changes";
    /// Query: a page of the feed from one replica, a hint.
    pub(crate) const LIST_CHANGES_NON_REPLICATED: &str = "list_changes_non_replicated";
    /// Update: store, replace or release deploy records.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const PUT_DEPLOY_RECORDS: &str = "put_deploy_records";
    /// Update: a lookup of deploy records agreed by consensus.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const GET_DEPLOY_RECORDS: &str = "get_deploy_records";
    /// Query: a lookup of deploy records from one replica, a hint.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const GET_DEPLOY_RECORDS_NON_REPLICATED: &str = "get_deploy_records_non_replicated";
    /// Update: the published key checks and retired kids.
    pub(crate) const GET_KEY_CHECKS: &str = "get_key_checks";
    /// Update: the canister's state.
    pub(crate) const GET_STATUS: &str = "get_status";
    /// Update, controllers only; called by tests and the e2e suite.
    #[cfg(test)]
    pub(crate) const ADMIN_UPDATE_CONFIG: &str = "admin_update_config";
    /// Update, controllers only; called by tests and the e2e suite.
    #[cfg(test)]
    pub(crate) const ADMIN_SET_KEY_CHECK: &str = "admin_set_key_check";
    /// Update, controllers only; called by tests and the e2e suite.
    #[cfg(test)]
    pub(crate) const ADMIN_RETIRE_KID: &str = "admin_retire_kid";
    /// Update, controllers only; called by tests and the e2e suite.
    #[cfg(test)]
    pub(crate) const ADMIN_PURGE_SESSIONS: &str = "admin_purge_sessions";
}

/// How long a call may take before it counts as failed ([`CallError::Timeout`]):
/// the plan's `call_timeout`. An update answers in about 2 s, so this leaves
/// room for a slow round without letting a hung connection hold a request.
pub(crate) const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// `outcome` label: the canister answered `Ok`.
const OUTCOME_OK: &str = "ok";
/// `outcome` label: the canister refused the caller (`Unauthorized`).
const OUTCOME_UNAUTHORIZED: &str = "unauthorized";
/// `outcome` label: the canister answered with any other typed error.
const OUTCOME_CANISTER_ERROR: &str = "canister_error";

/// The most decoding work one reply may cost, in candid's units (about one per
/// byte, plus a per-element and per-field overhead, and 50 per byte of a value
/// skipped as unknown). The largest legitimate reply, a full page of the feed
/// (about 1.1 MB), costs about 1.3 million, a tenth of this at most (a unit test
/// pins it); the cap keeps a hostile replica's query reply from turning a small
/// payload into unbounded work.
const DECODING_QUOTA: usize = 20_000_000;

/// The most work spent skipping values this node's types do not have (fields
/// a newer canister added, extra arguments), which also counts fifty-fold
/// against [`DECODING_QUOTA`]: room for a hundred new bytes on every record of
/// a full page, and a bound on a payload built to be skipped forever.
const SKIPPING_QUOTA: usize = 1_000_000;

/// The longest error detail kept from the agent, in characters: enough for a
/// reject message or an HTTP status line, short enough for a log line.
const MAX_DETAIL: usize = 300;

/// How `get_sessions` or `list_changes` is read. See the [module docs](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadMode {
    /// The query twin: one replica's answer, a hint.
    Query,
    /// The update method: an answer agreed by consensus.
    Replicated,
}

impl ReadMode {
    /// The method to call in this mode: `replicated` (the update method) or
    /// `query` (its query twin).
    fn pick(self, replicated: &'static str, query: &'static str) -> &'static str {
        match self {
            Self::Query => query,
            Self::Replicated => replicated,
        }
    }
}

impl From<ReadMode> for CallMode {
    fn from(mode: ReadMode) -> Self {
        match mode {
            ReadMode::Query => CallMode::Query,
            ReadMode::Replicated => CallMode::Replicated,
        }
    }
}

/// Why a call brought no answer from the canister. The canister's own typed
/// errors are not `CallError`s: they arrive inside `Ok`.
///
/// The details are short and hold no secret (no argument or reply bytes), so
/// the error may be logged as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallError {
    /// No answer within the call timeout (or the agent gave up polling). An
    /// update may still have executed.
    Timeout,
    /// The call did not get through, or its answer could not be trusted: a
    /// connection or HTTP error, and every other agent-level failure (signing,
    /// certificate or query signature verification, a malformed response).
    /// An update may still have executed when its response was lost.
    Transport(String),
    /// The system rejected the call: the canister is stopped, frozen or out of
    /// cycles, it trapped, or it refused the message (`inspect_message`, see
    /// the [module docs](self)). The detail is the reject code and message.
    Reject(String),
    /// The reply is not valid Candid for the type this node expects (in
    /// practice a canister speaking an incompatible interface). Carries no
    /// detail: candid's messages can embed the payload, sealed records
    /// included. (Encoding an argument cannot fail for these types; if it
    /// ever did, it would be reported here too.)
    Decode,
}

impl CallError {
    /// The `outcome` metric label of this failure.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Transport(_) => "transport",
            Self::Reject(_) => "reject",
            Self::Decode => "decode",
        }
    }

    /// Map an agent failure. Only the reject and timeout variants have a
    /// meaning of their own; everything else (HTTP and connection errors,
    /// verification failures, malformed responses, and variants a later
    /// ic-agent adds) means the call brought no usable answer.
    fn from_agent(err: AgentError) -> Self {
        match err {
            AgentError::TimeoutWaitingForResponse() => Self::Timeout,
            AgentError::CertifiedReject { reject, .. }
            | AgentError::UncertifiedReject { reject, .. } => Self::Reject(bounded(&format!(
                "{:?} ({}): {}",
                reject.reject_code,
                reject.error_code.as_deref().unwrap_or("no error code"),
                reject.reject_message
            ))),
            AgentError::InvalidRejectCode(err) => Self::Reject(bounded(&err.to_string())),
            // Only the agent's own Candid helpers raise it, never the raw calls
            // made here; its message may embed bytes, so none is kept.
            AgentError::CandidError(_) => Self::Decode,
            other => Self::Transport(bounded(&other.to_string())),
        }
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("no answer from the session canister within the timeout"),
            Self::Transport(detail) => {
                write!(f, "no usable answer from the session canister: {detail}")
            }
            Self::Reject(detail) => write!(f, "the session canister rejected the call: {detail}"),
            Self::Decode => f.write_str("the session canister's reply does not decode"),
        }
    }
}

impl std::error::Error for CallError {}

/// The first [`MAX_DETAIL`] characters of `text`.
fn bounded(text: &str) -> String {
    match text.char_indices().nth(MAX_DETAIL) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

/// The session canister, as one node calls it. Cheap to clone: clones share
/// the agent (or the in-process canister).
#[derive(Clone)]
pub(crate) enum Backend {
    /// The real canister, through an agent signed with the node's identity.
    Canister { agent: Agent, canister_id: Principal, call_timeout: Duration },
    /// An in-process canister double, called as `caller`.
    #[cfg(test)]
    Memory { canister: MemoryCanister, caller: Principal, call_timeout: Duration },
}

impl fmt::Debug for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canister { canister_id, call_timeout, .. } => f
                .debug_struct("Canister")
                .field("canister_id", &canister_id.to_text())
                .field("call_timeout", call_timeout)
                .finish_non_exhaustive(),
            #[cfg(test)]
            Self::Memory { caller, call_timeout, .. } => f
                .debug_struct("Memory")
                .field("caller", &caller.to_text())
                .field("call_timeout", call_timeout)
                .finish_non_exhaustive(),
        }
    }
}

impl Backend {
    /// The canister `canister_id`, called through `agent`, each call bounded by
    /// `call_timeout`. The agent's identity is the node's: the principal the
    /// operator puts in the canister's allow-list ([`Backend::caller`]).
    pub(crate) fn canister(agent: Agent, canister_id: Principal, call_timeout: Duration) -> Self {
        Self::Canister { agent, canister_id, call_timeout }
    }

    /// The in-process `canister`, called as `caller`, with the default call
    /// timeout.
    #[cfg(test)]
    pub(crate) fn memory(canister: &MemoryCanister, caller: Principal) -> Self {
        Self::Memory { canister: canister.clone(), caller, call_timeout: DEFAULT_CALL_TIMEOUT }
    }

    /// This backend with another call timeout: tests make it tiny to exercise
    /// [`CallError::Timeout`].
    #[cfg(test)]
    pub(crate) fn with_call_timeout(mut self, timeout: Duration) -> Self {
        match &mut self {
            Self::Canister { call_timeout, .. } | Self::Memory { call_timeout, .. } => {
                *call_timeout = timeout;
            }
        }
        self
    }

    /// The principal the canister sees as the caller: what the operator must
    /// authorize. Anonymous should the agent's identity fail to name one (an
    /// identity that cannot sign would fail every call anyway).
    pub(crate) fn caller(&self) -> Principal {
        match self {
            Self::Canister { agent, .. } => {
                agent.get_principal().unwrap_or_else(|_| Principal::anonymous())
            }
            #[cfg(test)]
            Self::Memory { caller, .. } => *caller,
        }
    }

    /// The bound on each call.
    pub(crate) fn call_timeout(&self) -> Duration {
        match self {
            Self::Canister { call_timeout, .. } => *call_timeout,
            #[cfg(test)]
            Self::Memory { call_timeout, .. } => *call_timeout,
        }
    }

    /// `put_session` (update): store a new, unconsumed record at redeem.
    pub(crate) async fn put_session(
        &self,
        metrics: &SharedMetrics,
        arg: PutSessionArg,
    ) -> Result<PutSessionResult, CallError> {
        self.call(metrics, method::PUT_SESSION, CallMode::Update, encode((arg,))).await
    }

    /// `consume_code` (update): exchange an authorization code for its record.
    pub(crate) async fn consume_code(
        &self,
        metrics: &SharedMetrics,
        arg: ConsumeCodeArg,
    ) -> Result<ConsumeCodeResult, CallError> {
        self.call(metrics, method::CONSUME_CODE, CallMode::Update, encode((arg,))).await
    }

    /// `touch_sessions` (update): activity reports.
    pub(crate) async fn touch_sessions(
        &self,
        metrics: &SharedMetrics,
        touches: Vec<Touch>,
    ) -> Result<TouchResult, CallError> {
        let arg = TouchSessionsArg { touches };
        self.call(metrics, method::TOUCH_SESSIONS, CallMode::Update, encode((arg,))).await
    }

    /// Look keys up: `get_sessions` (replicated) or its query twin.
    pub(crate) async fn get_sessions(
        &self,
        metrics: &SharedMetrics,
        keys: Vec<Key>,
        mode: ReadMode,
    ) -> Result<GetSessionsResult, CallError> {
        let name = mode.pick(method::GET_SESSIONS, method::GET_SESSIONS_NON_REPLICATED);
        self.call(metrics, name, mode.into(), encode((GetSessionsArg { keys },))).await
    }

    /// A page of the change feed: `list_changes` (replicated) or its query
    /// twin.
    pub(crate) async fn list_changes(
        &self,
        metrics: &SharedMetrics,
        arg: ListChangesArg,
        mode: ReadMode,
    ) -> Result<ListChangesResult, CallError> {
        let name = mode.pick(method::LIST_CHANGES, method::LIST_CHANGES_NON_REPLICATED);
        self.call(metrics, name, mode.into(), encode((arg,))).await
    }

    /// `put_deploy_records` (update): store, replace or release deploy
    /// records, all of `puts` or none. A put in conflict is an `Ok` answer
    /// with `applied` false and the record in its way.
    #[cfg_attr(not(test), allow(dead_code))] // Called once deploys share their records.
    pub(crate) async fn put_deploy_records(
        &self,
        metrics: &SharedMetrics,
        puts: Vec<DeployPut>,
    ) -> Result<PutDeployRecordsResult, CallError> {
        let arg = encode((PutDeployRecordsArg { puts },));
        self.call(metrics, method::PUT_DEPLOY_RECORDS, CallMode::Update, arg).await
    }

    /// Look deploy records up: `get_deploy_records` (replicated) or its query
    /// twin.
    #[cfg_attr(not(test), allow(dead_code))] // Called once deploys share their records.
    pub(crate) async fn get_deploy_records(
        &self,
        metrics: &SharedMetrics,
        keys: Vec<DeployKey>,
        mode: ReadMode,
    ) -> Result<GetDeployRecordsResult, CallError> {
        let name = mode.pick(method::GET_DEPLOY_RECORDS, method::GET_DEPLOY_RECORDS_NON_REPLICATED);
        self.call(metrics, name, mode.into(), encode((GetDeployRecordsArg { keys },))).await
    }

    /// `get_key_checks` (update): the published key checks and retired kids
    /// (convert them with [`key_check_list`]).
    pub(crate) async fn get_key_checks(
        &self,
        metrics: &SharedMetrics,
    ) -> Result<KeyChecksResult, CallError> {
        let arg = encode((GetKeyChecksArg {},));
        self.call(metrics, method::GET_KEY_CHECKS, CallMode::Replicated, arg).await
    }

    /// `get_status` (update): the canister's state, for the canister gauges.
    pub(crate) async fn get_status(
        &self,
        metrics: &SharedMetrics,
    ) -> Result<StatusResult, CallError> {
        let arg = encode((GetStatusArg {},));
        self.call(metrics, method::GET_STATUS, CallMode::Replicated, arg).await
    }

    /// One call: send `arg` (already encoded), bounded by the call timeout,
    /// decode the reply, and record the one metric sample.
    async fn call<R: Reply>(
        &self,
        metrics: &SharedMetrics,
        method: &'static str,
        mode: CallMode,
        arg: Result<Vec<u8>, CallError>,
    ) -> Result<R, CallError> {
        let started = Instant::now();
        let reply = match arg {
            Ok(arg) => tokio::time::timeout(self.call_timeout(), self.send(method, mode, arg))
                .await
                .unwrap_or(Err(CallError::Timeout)),
            Err(err) => Err(err),
        };
        let result = reply.and_then(|bytes| decode_reply::<R>(&bytes));
        let outcome = match &result {
            Ok(reply) => reply.outcome(),
            Err(err) => {
                tracing::debug!(method, ?mode, error = %err, "session canister call failed");
                err.label()
            }
        };
        metrics.call_finished(method, mode, outcome, started.elapsed());
        result
    }

    /// The raw call: bytes in, bytes out.
    async fn send(
        &self,
        method: &'static str,
        mode: CallMode,
        arg: Vec<u8>,
    ) -> Result<Vec<u8>, CallError> {
        match self {
            Self::Canister { agent, canister_id, .. } => {
                let reply = match mode {
                    CallMode::Query => agent.query(canister_id, method).with_arg(arg).call().await,
                    CallMode::Replicated | CallMode::Update => {
                        agent.update(canister_id, method).with_arg(arg).call_and_wait().await
                    }
                };
                reply.map_err(CallError::from_agent)
            }
            #[cfg(test)]
            Self::Memory { canister, caller, .. } => {
                canister.call(*caller, method, mode, arg).await
            }
        }
    }
}

/// A reply type of the interface, and how its value reads as a metric
/// outcome.
trait Reply: CandidType + DeserializeOwned {
    fn outcome(&self) -> &'static str;
}

impl Reply for PutSessionResult {
    fn outcome(&self) -> &'static str {
        match self {
            Ok(_) => OUTCOME_OK,
            Err(err) if err.is(PutSessionErrorCase::Unauthorized) => OUTCOME_UNAUTHORIZED,
            Err(_) => OUTCOME_CANISTER_ERROR,
        }
    }
}

impl Reply for ConsumeCodeResult {
    fn outcome(&self) -> &'static str {
        match self {
            Ok(_) => OUTCOME_OK,
            Err(err) if err.is(ConsumeCodeErrorCase::Unauthorized) => OUTCOME_UNAUTHORIZED,
            Err(_) => OUTCOME_CANISTER_ERROR,
        }
    }
}

impl Reply for PutDeployRecordsResult {
    fn outcome(&self) -> &'static str {
        match self {
            Ok(_) => OUTCOME_OK,
            Err(err) if err.is(PutDeployRecordsErrorCase::Unauthorized) => OUTCOME_UNAUTHORIZED,
            Err(_) => OUTCOME_CANISTER_ERROR,
        }
    }
}

/// Every other method answers `Result<_, CommonError>`.
impl<T: CandidType + DeserializeOwned> Reply for Result<T, CommonError> {
    fn outcome(&self) -> &'static str {
        match self {
            Ok(_) => OUTCOME_OK,
            Err(err) if err.is(CommonErrorCase::Unauthorized) => OUTCOME_UNAUTHORIZED,
            Err(_) => OUTCOME_CANISTER_ERROR,
        }
    }
}

/// The Candid encoding of a method's arguments.
fn encode(args: impl ArgumentEncoder) -> Result<Vec<u8>, CallError> {
    candid::encode_args(args).map_err(|_| CallError::Decode)
}

/// Decode a reply under the quotas above, keeping none of candid's message
/// (natively it embeds the whole payload in hex).
fn decode_reply<R: CandidType + DeserializeOwned>(bytes: &[u8]) -> Result<R, CallError> {
    candid::decode_one_with_config(bytes, &decoder_config()).map_err(|_| CallError::Decode)
}

fn decoder_config() -> DecoderConfig {
    let mut config = DecoderConfig::new();
    config
        .set_decoding_quota(DECODING_QUOTA)
        .set_skipping_quota(SKIPPING_QUOTA)
        .set_full_error_message(false);
    config
}

/// The canister's key checks as [`KeyCheckList`], the form the kid states are
/// computed from.
///
/// A check the canister should never publish (kid 0, or not
/// [`KEY_CHECK_LEN`] bytes) is dropped with a warning: no local kid can match
/// it, and dropping it leaves that kid unpublished rather than failing the
/// whole list. A kid listed twice (the canister never does) keeps its first
/// check.
pub(crate) fn key_check_list(published: &KeyChecks) -> KeyCheckList {
    let mut list = KeyCheckList {
        version: published.version,
        retired: published.retired.iter().copied().collect(),
        ..KeyCheckList::default()
    };
    for check in &published.checks {
        let value = <[u8; KEY_CHECK_LEN]>::try_from(check.check.as_slice());
        match value {
            Ok(value) if check.kid != 0 => {
                list.checks.entry(check.kid).or_insert(value);
            }
            _ => tracing::warn!(
                kid = check.kid,
                len = check.check.len(),
                "ignoring a malformed key check published by the session canister"
            ),
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use ic_agent::agent::{RejectCode, RejectResponse};
    use imcp2_session_api::{
        Change, ChangesPage, ConsumeCodeError, DeployPutMode, KeyCheck, Lookup, PutSessionError,
        SessionRecord, TouchOk, MAX_GRANT, MAX_PAGE_LIMIT, MAX_SEALED_LEN,
    };
    use prometheus::{Registry, TextEncoder};

    use super::super::clock::{Clock, MockClock};
    use super::super::keys::{code_lock, code_proof};
    use super::super::memory_canister::{test_principal, MemoryCanister};
    use super::super::test_vectors;
    use super::*;

    const NS: [u8; 16] = [7; 16];

    fn key(n: u8) -> Key {
        let mut key = NS.to_vec();
        key.extend([n; 16]);
        key
    }

    fn proof(n: u8) -> [u8; 16] {
        code_proof(&[n; 32])
    }

    /// A put of session `n`, sealed under kid 1 (byte 2 of the envelope).
    fn put_arg(n: u8, now_s: u64) -> PutSessionArg {
        PutSessionArg {
            key: key(n),
            op_id: vec![n; 16],
            grant_expires_at: now_s + MAX_GRANT,
            sealed: vec![0x01, 0x01, 1, n],
            code_lock: code_lock(&proof(n)).to_vec(),
        }
    }

    fn consume_arg(n: u8) -> ConsumeCodeArg {
        ConsumeCodeArg { key: key(n), exchange_id: vec![n; 16], code_proof: proof(n).to_vec() }
    }

    fn metrics() -> (SharedMetrics, Registry) {
        let registry = Registry::new();
        let metrics = SharedMetrics::new();
        metrics.register(&registry).unwrap();
        (metrics, registry)
    }

    /// The `canister_calls_total` samples, as `method/mode/outcome -> count`.
    fn calls(registry: &Registry) -> BTreeMap<String, u64> {
        let mut text = String::new();
        TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
        text.lines()
            .filter_map(|line| line.strip_prefix("imcp2_shared_canister_calls_total{"))
            .map(|rest| {
                let (labels, value) = rest.split_once("} ").unwrap();
                let labels: Vec<&str> = labels
                    .split(',')
                    .map(|kv| kv.split_once('=').unwrap().1.trim_matches('"'))
                    .collect();
                (labels.join("/"), value.parse().unwrap())
            })
            .collect()
    }

    fn expect_calls(registry: &Registry, expected: &[(&str, u64)]) {
        let expected: BTreeMap<String, u64> =
            expected.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        assert_eq!(calls(registry), expected);
    }

    /// The method table names exactly the `.did`'s methods, and a method is
    /// called as a query exactly when the `.did` declares it one: a typo or a
    /// method a canister upgrade added, renamed or turned into a query fails
    /// here rather than as a reject in production.
    #[test]
    fn the_method_table_is_the_did_service() {
        use candid::types::{FuncMode, TypeInner};

        let table = [
            (method::PUT_SESSION, false),
            (method::CONSUME_CODE, false),
            (method::TOUCH_SESSIONS, false),
            (method::GET_SESSIONS, false),
            (method::GET_SESSIONS_NON_REPLICATED, true),
            (method::LIST_CHANGES, false),
            (method::LIST_CHANGES_NON_REPLICATED, true),
            (method::PUT_DEPLOY_RECORDS, false),
            (method::GET_DEPLOY_RECORDS, false),
            (method::GET_DEPLOY_RECORDS_NON_REPLICATED, true),
            (method::GET_KEY_CHECKS, false),
            (method::GET_STATUS, false),
            (method::ADMIN_UPDATE_CONFIG, false),
            (method::ADMIN_SET_KEY_CHECK, false),
            (method::ADMIN_RETIRE_KID, false),
            (method::ADMIN_PURGE_SESSIONS, false),
        ];
        let table: BTreeMap<String, bool> =
            table.iter().map(|(name, query)| (name.to_string(), *query)).collect();
        assert_eq!(table.len(), 16, "a name is listed twice");

        let (env, actor) = candid_parser::utils::CandidSource::Text(imcp2_session_api::CANDID)
            .load()
            .expect("the .did loads");
        let actor = actor.expect("the .did declares a service");
        let did: BTreeMap<String, bool> = env
            .as_service(&actor)
            .expect("a service")
            .iter()
            .map(|(name, func)| {
                let TypeInner::Func(func) = func.as_ref() else { panic!("{name} is a method") };
                (name.clone(), func.modes.contains(&FuncMode::Query))
            })
            .collect();
        assert_eq!(table, did);

        // How each mode reaches the wire: a hint is the query twin, a
        // replicated read the update method.
        let names = |mode: ReadMode| {
            (
                mode.pick(method::GET_SESSIONS, method::GET_SESSIONS_NON_REPLICATED),
                mode.pick(method::LIST_CHANGES, method::LIST_CHANGES_NON_REPLICATED),
                CallMode::from(mode),
            )
        };
        let deploys = |mode: ReadMode| {
            mode.pick(method::GET_DEPLOY_RECORDS, method::GET_DEPLOY_RECORDS_NON_REPLICATED)
        };
        assert_eq!(deploys(ReadMode::Query), "get_deploy_records_non_replicated");
        assert_eq!(deploys(ReadMode::Replicated), "get_deploy_records");
        assert_eq!(
            names(ReadMode::Query),
            ("get_sessions_non_replicated", "list_changes_non_replicated", CallMode::Query)
        );
        assert_eq!(
            names(ReadMode::Replicated),
            ("get_sessions", "list_changes", CallMode::Replicated)
        );
    }

    #[tokio::test]
    async fn every_method_round_trips_through_candid() {
        let clock = MockClock::new();
        let node = test_principal(1);
        let canister = MemoryCanister::for_nodes(&clock, &[node], &test_vectors::keys());
        let backend = Backend::memory(&canister, node);
        assert_eq!(backend.caller(), node);
        assert_eq!(backend.call_timeout(), DEFAULT_CALL_TIMEOUT);
        assert!(format!("{backend:?}").contains(&node.to_text()));
        let (m, registry) = metrics();
        let now = clock.now_s();

        let put = backend.put_session(&m, put_arg(1, now)).await.unwrap().unwrap();
        assert_eq!((put.key.clone(), put.seq, put.consumed_at), (key(1), 0, None));
        assert_eq!(put.sealed, vec![0x01, 0x01, 1, 1]);
        // Idempotent per op_id; another op_id is the canister's typed refusal.
        assert_eq!(backend.put_session(&m, put_arg(1, now)).await.unwrap(), Ok(put.clone()));
        let other = PutSessionArg { op_id: vec![9; 16], ..put_arg(1, now) };
        let refused = backend.put_session(&m, other).await.unwrap();
        assert_eq!(refused, Err(PutSessionError::of(PutSessionErrorCase::AlreadyExists)));

        clock.advance(Duration::from_secs(5));
        let consumed = backend.consume_code(&m, consume_arg(1)).await.unwrap().unwrap();
        assert!(consumed.seq > 0);
        assert_eq!(consumed.consumed_at, Some(now + 5));
        let bad = ConsumeCodeArg { code_proof: vec![0; 16], ..consume_arg(1) };
        let refused = backend.consume_code(&m, bad).await.unwrap();
        assert_eq!(refused, Err(ConsumeCodeError::of(ConsumeCodeErrorCase::BadProof)));

        clock.advance(Duration::from_secs(5));
        let touches = vec![
            Touch { key: key(1), last_active_at: now + 10 },
            Touch { key: key(2), last_active_at: now + 10 },
        ];
        let touched = backend.touch_sessions(&m, touches).await.unwrap().unwrap();
        assert_eq!(touched, TouchOk { updated: 1, unknown: vec![key(2)] });

        let live = SessionRecord { last_active_at: now + 10, ..consumed.clone() };
        for mode in [ReadMode::Query, ReadMode::Replicated] {
            let got = backend.get_sessions(&m, vec![key(1), key(2)], mode).await.unwrap().unwrap();
            assert_eq!(got.items, vec![Lookup::Live(live.clone()), Lookup::Absent]);
            assert_eq!((got.epoch, got.now_ns), (0, clock.now_ns()));

            let arg = ListChangesArg { after: 0, limit: None };
            let page = backend.list_changes(&m, arg, mode).await.unwrap().unwrap();
            assert_eq!(page.changes, vec![Change::Live(live.clone())]);
            assert!(page.complete);
            assert_eq!((page.next_after, page.head), (consumed.seq, consumed.seq));
        }
        let checks = backend.get_key_checks(&m).await.unwrap().unwrap();
        assert_eq!(checks.checks.len(), 2, "both test kids are published");

        let status = backend.get_status(&m).await.unwrap().unwrap();
        assert_eq!((status.sessions, status.head, status.epoch), (1, consumed.seq, 0));
        assert_eq!(status.config.authorized, vec![node]);

        // Deploy records: stored once, read both ways, and a second create
        // answered with the first.
        let sealed = vec![0x01, 0x05, 1, 7];
        let create = |rev| DeployPut {
            key: vec![0xD1; 32],
            mode: DeployPutMode::Create,
            rev,
            ttl_secs: 60,
            sealed: sealed.clone(),
        };
        let stored = backend.put_deploy_records(&m, vec![create(1)]).await.unwrap().unwrap();
        assert!(stored.applied && stored.outcomes[0].existing.is_none());
        let again = backend.put_deploy_records(&m, vec![create(2)]).await.unwrap().unwrap();
        let existing = again.outcomes[0].existing.clone().expect("the record in the way");
        assert!(!again.applied && again.outcomes[0].conflict);
        assert_eq!((existing.owner, existing.rev, existing.sealed.clone()), (node, 1, sealed));
        for mode in [ReadMode::Query, ReadMode::Replicated] {
            let keys = vec![vec![0xD1; 32], vec![0xD2; 32]];
            let got = backend.get_deploy_records(&m, keys, mode).await.unwrap().unwrap();
            assert_eq!(got.items, vec![Some(existing.clone()), None]);
        }
        let none = backend.put_deploy_records(&m, vec![]).await.unwrap();
        assert!(matches!(none, Err(err) if err.is(PutDeployRecordsErrorCase::InvalidArgument)));

        // An invalid argument is the canister's typed answer too.
        let too_many = vec![key(1); 101];
        let invalid = backend.get_sessions(&m, too_many, ReadMode::Query).await.unwrap();
        assert!(matches!(invalid, Err(err) if err.is(CommonErrorCase::InvalidArgument)));

        expect_calls(
            &registry,
            &[
                ("put_session/update/ok", 2),
                ("put_session/update/canister_error", 1),
                ("consume_code/update/ok", 1),
                ("consume_code/update/canister_error", 1),
                ("touch_sessions/update/ok", 1),
                ("get_sessions_non_replicated/query/ok", 1),
                ("get_sessions_non_replicated/query/canister_error", 1),
                ("get_sessions/replicated/ok", 1),
                ("list_changes_non_replicated/query/ok", 1),
                ("list_changes/replicated/ok", 1),
                ("get_key_checks/replicated/ok", 1),
                ("get_status/replicated/ok", 1),
                ("put_deploy_records/update/ok", 2),
                ("put_deploy_records/update/canister_error", 1),
                ("get_deploy_records_non_replicated/query/ok", 1),
                ("get_deploy_records/replicated/ok", 1),
            ],
        );
    }

    /// Queries (the two hint twins) reach the method, which answers the typed
    /// `Unauthorized`; update calls are refused before it, by the canister's
    /// `inspect_message`, which reaches the node as a reject.
    #[tokio::test]
    async fn an_unauthorized_caller_is_refused() {
        let clock = MockClock::new();
        let canister =
            MemoryCanister::for_nodes(&clock, &[test_principal(1)], &test_vectors::keys());
        let stranger = Backend::memory(&canister, test_principal(2));
        let (m, registry) = metrics();
        let now = clock.now_s();

        let unauthorized = CommonError::of(CommonErrorCase::Unauthorized);
        let got = stranger.get_sessions(&m, vec![key(1)], ReadMode::Query).await.unwrap();
        assert_eq!(got, Err(unauthorized.clone()));
        let page =
            stranger.list_changes(&m, ListChangesArg { after: 0, limit: None }, ReadMode::Query);
        assert_eq!(page.await.unwrap(), Err(unauthorized.clone()));

        for result in [
            stranger.put_session(&m, put_arg(1, now)).await.map(|_| ()),
            stranger.consume_code(&m, consume_arg(1)).await.map(|_| ()),
            stranger.touch_sessions(&m, vec![]).await.map(|_| ()),
            stranger.get_sessions(&m, vec![], ReadMode::Replicated).await.map(|_| ()),
            stranger
                .list_changes(&m, ListChangesArg { after: 0, limit: None }, ReadMode::Replicated)
                .await
                .map(|_| ()),
            stranger.get_key_checks(&m).await.map(|_| ()),
            stranger.get_status(&m).await.map(|_| ()),
        ] {
            assert!(matches!(&result, Err(CallError::Reject(d)) if d.contains("inspect_message")));
        }
        assert_eq!(canister.status().sessions, 0, "nothing was stored");

        // The controller may read the status and the key checks, not sessions.
        let operator = Backend::memory(&canister, canister.controller());
        assert!(operator.get_status(&m).await.unwrap().is_ok());
        assert!(operator.get_key_checks(&m).await.unwrap().is_ok());
        let got = operator.get_sessions(&m, vec![], ReadMode::Query).await.unwrap();
        assert_eq!(got, Err(unauthorized));

        expect_calls(
            &registry,
            &[
                ("get_sessions_non_replicated/query/unauthorized", 2),
                ("list_changes_non_replicated/query/unauthorized", 1),
                ("put_session/update/reject", 1),
                ("consume_code/update/reject", 1),
                ("touch_sessions/update/reject", 1),
                ("get_sessions/replicated/reject", 1),
                ("list_changes/replicated/reject", 1),
                ("get_key_checks/replicated/reject", 1),
                ("get_status/replicated/reject", 1),
                ("get_status/replicated/ok", 1),
                ("get_key_checks/replicated/ok", 1),
            ],
        );
    }

    #[tokio::test]
    async fn a_reply_slower_than_the_call_timeout_is_a_timeout() {
        let clock = MockClock::new();
        let node = test_principal(1);
        let canister = MemoryCanister::for_nodes(&clock, &[node], &test_vectors::keys());
        let (m, registry) = metrics();

        canister.set_delay(Duration::from_millis(20));
        let patient = Backend::memory(&canister, node).with_call_timeout(Duration::from_secs(5));
        assert!(patient.get_status(&m).await.unwrap().is_ok());

        canister.set_delay(Duration::from_secs(5));
        let hasty = Backend::memory(&canister, node).with_call_timeout(Duration::from_millis(20));
        assert_eq!(hasty.call_timeout(), Duration::from_millis(20));
        let started = Instant::now();
        let err = hasty.put_session(&m, put_arg(1, clock.now_s())).await.unwrap_err();
        assert_eq!(err, CallError::Timeout);
        assert!(started.elapsed() < Duration::from_secs(2), "the timeout cut the wait short");
        // A timed-out update may still have executed: here it did.
        canister.set_delay(Duration::ZERO);
        let got = patient.get_sessions(&m, vec![key(1)], ReadMode::Replicated).await.unwrap();
        assert!(matches!(got.unwrap().items[..], [Lookup::Live(_)]));

        expect_calls(
            &registry,
            &[
                ("get_status/replicated/ok", 1),
                ("put_session/update/timeout", 1),
                ("get_sessions/replicated/ok", 1),
            ],
        );
    }

    #[tokio::test]
    async fn injected_failures_are_counted_under_their_labels() {
        let clock = MockClock::new();
        let node = test_principal(1);
        let canister = MemoryCanister::for_nodes(&clock, &[node], &test_vectors::keys());
        let backend = Backend::memory(&canister, node);
        let (m, registry) = metrics();
        let arg = || ListChangesArg { after: 0, limit: None };

        let twin = method::LIST_CHANGES_NON_REPLICATED;
        canister.fail_next(twin, None, 1, CallError::Decode);
        canister.fail_next(twin, None, 1, CallError::Timeout);
        canister.fail_next(twin, None, 1, CallError::Transport("cut".into()));
        canister.fail_next(twin, None, 1, CallError::Reject("stopped".into()));
        for expected in [
            CallError::Decode,
            CallError::Timeout,
            CallError::Transport("cut".into()),
            CallError::Reject("stopped".into()),
        ] {
            let got = backend.list_changes(&m, arg(), ReadMode::Query).await;
            assert_eq!(got.unwrap_err(), expected);
        }
        assert!(backend.list_changes(&m, arg(), ReadMode::Query).await.unwrap().is_ok());
        expect_calls(
            &registry,
            &[
                ("list_changes_non_replicated/query/decode", 1),
                ("list_changes_non_replicated/query/timeout", 1),
                ("list_changes_non_replicated/query/transport", 1),
                ("list_changes_non_replicated/query/reject", 1),
                ("list_changes_non_replicated/query/ok", 1),
            ],
        );
    }

    /// Nothing listens on port 1: the call fails at once with a transport
    /// error, offline (the root key is never fetched, and nothing else is
    /// contacted).
    #[tokio::test]
    async fn an_unreachable_replica_is_a_transport_error() {
        let agent = Agent::builder().with_url("http://127.0.0.1:1").build().unwrap();
        let canister_id = Principal::from_text("aaaaa-aa").unwrap();
        let backend = Backend::canister(agent, canister_id, Duration::from_secs(5));
        assert_eq!(backend.caller(), Principal::anonymous(), "the agent's default identity");
        assert!(format!("{backend:?}").contains("aaaaa-aa"));
        let (m, registry) = metrics();

        let started = Instant::now();
        let query = backend.get_sessions(&m, vec![], ReadMode::Query).await;
        assert!(matches!(query, Err(CallError::Transport(_))), "{query:?}");
        let update = backend.touch_sessions(&m, vec![]).await;
        assert!(matches!(update, Err(CallError::Transport(_))), "{update:?}");
        assert!(started.elapsed() < Duration::from_secs(5), "refused, not timed out");
        expect_calls(
            &registry,
            &[
                ("get_sessions_non_replicated/query/transport", 1),
                ("touch_sessions/update/transport", 1),
            ],
        );
    }

    #[test]
    fn agent_errors_map_onto_call_errors() {
        let reject = |code| RejectResponse {
            reject_code: code,
            reject_message: "IC0508: Canister is stopped".into(),
            error_code: Some("IC0508".into()),
        };
        let mapped = CallError::from_agent(AgentError::CertifiedReject {
            reject: reject(RejectCode::CanisterError),
            operation: None,
        });
        assert_eq!(
            mapped,
            CallError::Reject("CanisterError (IC0508): IC0508: Canister is stopped".into())
        );
        let uncertified = AgentError::UncertifiedReject {
            reject: RejectResponse { error_code: None, ..reject(RejectCode::CanisterReject) },
            operation: None,
        };
        assert!(matches!(
            CallError::from_agent(uncertified),
            CallError::Reject(d) if d.starts_with("CanisterReject (no error code)")
        ));
        assert_eq!(
            CallError::from_agent(AgentError::TimeoutWaitingForResponse()),
            CallError::Timeout
        );
        assert_eq!(
            CallError::from_agent(AgentError::CandidError("DIDL 0123".into())),
            CallError::Decode,
            "candid's text is not kept"
        );
        for other in [
            AgentError::QuerySignatureVerificationFailed,
            AgentError::CertificateVerificationFailed(),
            AgentError::MessageError("boom".into()),
            AgentError::HttpError(ic_agent::agent_error::HttpErrorPayload {
                status: 503,
                content_type: None,
                content: b"x".repeat(2_000),
            }),
        ] {
            match CallError::from_agent(other) {
                CallError::Transport(detail) => {
                    assert!(detail.chars().count() <= MAX_DETAIL + 3, "bounded: {detail}");
                }
                mapped => panic!("expected a transport error, got {mapped:?}"),
            }
        }
    }

    #[test]
    fn call_errors_have_labels_and_messages() {
        let all = [
            (CallError::Timeout, "timeout"),
            (CallError::Transport("refused".into()), "transport"),
            (CallError::Reject("frozen".into()), "reject"),
            (CallError::Decode, "decode"),
        ];
        for (err, label) in all {
            assert_eq!(err.label(), label);
            assert!(!err.to_string().is_empty());
        }
        assert!(CallError::Reject("frozen".into()).to_string().ends_with("frozen"));
        assert_eq!(bounded("short"), "short");
        assert_eq!(bounded(&"é".repeat(400)), format!("{}...", "é".repeat(MAX_DETAIL)));
    }

    /// The largest legitimate reply (a full page of live records at the
    /// largest sealed size) decodes within the quotas; a reply of another type
    /// does not decode, and says nothing about its bytes.
    #[test]
    fn replies_decode_within_the_quotas() {
        let record = |n: u32| SessionRecord {
            key: vec![0xAB; 32],
            seq: u64::MAX - u64::from(n),
            op_id: vec![0xCD; 16],
            created_at: u64::MAX,
            grant_expires_at: u64::MAX,
            last_active_at: u64::MAX,
            consumed_at: Some(u64::MAX),
            sealed: vec![0xEF; MAX_SEALED_LEN],
        };
        let page: ListChangesResult = Ok(ChangesPage {
            changes: (0..MAX_PAGE_LIMIT).map(|n| Change::Live(record(n))).collect(),
            complete: false,
            next_after: u64::MAX,
            head: u64::MAX,
            epoch: u64::MAX,
            now_ns: u64::MAX,
            idle_timeout_secs: u64::MAX,
            idle_floor_at: u64::MAX,
            key_checks_version: u64::MAX,
        });
        let bytes = candid::encode_one(&page).unwrap();
        assert_eq!(decode_reply::<ListChangesResult>(&bytes), Ok(page));
        // With room to spare for fields a newer canister adds (skipped at 50
        // units per byte).
        let config = decoder_config();
        let (_, left) =
            candid::utils::decode_args_with_config_debug::<(ListChangesResult,)>(&bytes, &config)
                .unwrap();
        let spent = left.decoding_quota.unwrap();
        assert!(spent * 10 < DECODING_QUOTA, "a full page costs {spent}");

        // A newer canister's full page, a hundred bytes of a field this node
        // does not know on every record, still decodes.
        #[derive(CandidType)]
        struct NewerRecord {
            key: Vec<u8>,
            seq: u64,
            op_id: Vec<u8>,
            created_at: u64,
            grant_expires_at: u64,
            last_active_at: u64,
            consumed_at: Option<u64>,
            sealed: Vec<u8>,
            note: Option<String>,
        }
        #[derive(CandidType)]
        enum NewerChange {
            Live(NewerRecord),
        }
        #[derive(CandidType)]
        struct NewerPage {
            changes: Vec<NewerChange>,
            complete: bool,
            next_after: u64,
            head: u64,
            epoch: u64,
            now_ns: u64,
            idle_timeout_secs: u64,
            idle_floor_at: u64,
            key_checks_version: u64,
        }
        let newer = |n: u32| {
            let r = record(n);
            NewerChange::Live(NewerRecord {
                key: r.key,
                seq: r.seq,
                op_id: r.op_id,
                created_at: r.created_at,
                grant_expires_at: r.grant_expires_at,
                last_active_at: r.last_active_at,
                consumed_at: r.consumed_at,
                sealed: r.sealed,
                note: Some("n".repeat(100)),
            })
        };
        let page: Result<NewerPage, CommonError> = Ok(NewerPage {
            changes: (0..MAX_PAGE_LIMIT).map(newer).collect(),
            complete: true,
            next_after: 1,
            head: 1,
            epoch: 1,
            now_ns: 1,
            idle_timeout_secs: 1,
            idle_floor_at: 1,
            key_checks_version: 1,
        });
        let bytes = candid::encode_one(&page).unwrap();
        let decoded = decode_reply::<ListChangesResult>(&bytes).unwrap().unwrap();
        assert_eq!(decoded.changes.len(), MAX_PAGE_LIMIT as usize);
        assert_eq!(decoded.changes[0], Change::Live(record(0)));

        let touched: TouchResult = Ok(TouchOk { updated: 1, unknown: vec![key(1)] });
        let bytes = candid::encode_one(&touched).unwrap();
        assert_eq!(decode_reply::<GetSessionsResult>(&bytes), Err(CallError::Decode));
        assert_eq!(decode_reply::<KeyChecksResult>(b"DIDL"), Err(CallError::Decode));
    }

    #[test]
    fn key_checks_convert_into_a_check_list() {
        let published = KeyChecks {
            version: 7,
            checks: vec![
                KeyCheck { kid: 0, check: vec![1; 16] },
                KeyCheck { kid: 1, check: vec![2; 16] },
                KeyCheck { kid: 2, check: vec![3; 15] },
                KeyCheck { kid: 3, check: vec![4; 17] },
                KeyCheck { kid: 4, check: vec![5; 16] },
                KeyCheck { kid: 4, check: vec![6; 16] },
            ],
            retired: vec![9, 200],
            now_ns: 1,
        };
        let list = key_check_list(&published);
        assert_eq!(list.version, 7);
        assert_eq!(list.checks, BTreeMap::from([(1, [2; 16]), (4, [5; 16])]));
        assert_eq!(list.retired, BTreeSet::from([9, 200]));
        assert_eq!(
            key_check_list(&KeyChecks { version: 0, checks: vec![], retired: vec![], now_ns: 0 }),
            KeyCheckList::default()
        );

        // What the double publishes for the test keyring makes both kids Verified.
        let keys = test_vectors::keys();
        let clock = MockClock::new();
        let canister = MemoryCanister::for_nodes(&clock, &[test_principal(1)], &keys);
        let list = key_check_list(&canister.status().key_checks);
        assert_eq!(keys.sealing_kid(Some(&list)), Some(1));
        assert_eq!(list.checks.len(), 2);
    }

    /// The sync loop runs these futures on spawned tasks.
    #[test]
    fn backend_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let agent = Agent::builder().with_url("http://127.0.0.1:1").build().unwrap();
        let backend = Backend::canister(agent, Principal::anonymous(), DEFAULT_CALL_TIMEOUT);
        let m = SharedMetrics::new();
        assert_send(&backend.get_sessions(&m, vec![], ReadMode::Query));
        assert_send(&backend.list_changes(
            &m,
            ListChangesArg { after: 0, limit: None },
            ReadMode::Replicated,
        ));
        assert_send(&backend.touch_sessions(&m, vec![]));
    }
}
