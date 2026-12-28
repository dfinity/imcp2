//! The metrics of shared mode: the per-node series (is the canister reachable,
//! is this node ready, how its calls, reads and sealed values fare) and the
//! canister's own state as `get_status` reports it.
//!
//! The collectors are created **unregistered**, so recording works from the
//! moment `SharedSessions` exists, before (or without) an embedder registering
//! them; [`SharedMetrics::register`] puts them in the embedder's registry, as
//! [`crate::metrics::Metrics::new`] does for the rest of the crate. Names share
//! the crate's `imcp2_` prefix, extended to `imcp2_shared_`.
//!
//! Every label value is bounded, for the reason the crate's metrics module
//! gives (an outsider-chosen label is a memory-exhaustion primitive): methods,
//! modes, outcomes, results and reasons are `&'static str` or enums chosen by
//! this code; kids and fingerprints come from the operator's keyring, and
//! instance names from the attached servers.
//!
//! Every node reports the same canister gauges; aggregate them with `max()`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use imcp2_session_api::Status;
use prometheus::core::Collector;
use prometheus::{
    Gauge, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
};

use super::keys::{KeyCheckList, KidState, SealingKeys};
use super::seal::{OpenError, Purpose};

/// The prefix of every shared-mode series. A macro so the names stay
/// `&'static str` and greppable in full.
macro_rules! shared_metric {
    ($suffix:literal) => {
        concat!("imcp2_shared_", $suffix)
    };
}

/// The per-instance label, as in the crate's metrics module: not `instance`,
/// which Prometheus attaches to every sample itself.
const INSTANCE_LABEL: &str = "ii_instance";

/// Canister call latency buckets (seconds): queries answer in a few hundred
/// milliseconds, updates in about two seconds, and the slowest end at the call
/// timeout (10 s).
const CALL_BUCKETS: &[f64] = &[0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 15.0];

/// How a canister method was called: the `mode` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallMode {
    /// A query (a `*_non_replicated` method): one replica's answer, a hint
    /// only.
    Query,
    /// A read sent as an update call, for an answer agreed by consensus.
    Replicated,
    /// A write.
    Update,
}

impl CallMode {
    fn label(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Replicated => "replicated",
            Self::Update => "update",
        }
    }
}

/// Shared mode's collectors. See the [module docs](self).
pub(crate) struct SharedMetrics(Result<Collectors, String>);

struct Collectors {
    up: IntGauge,
    ready: IntGauge,
    calls: IntCounterVec,
    call_duration: HistogramVec,
    cursor: IntGauge,
    head: IntGauge,
    epoch: IntGauge,
    mirrored_records: IntGauge,
    adopted_sessions: IntGauge,
    resolve: IntCounterVec,
    sealed_rejected: IntCounterVec,
    unavailable: IntCounterVec,
    key_info: IntGaugeVec,
    clock_skew: Gauge,
    touch_backlog: IntGauge,
    resyncs: IntCounterVec,
    canister_sessions: IntGaugeVec,
    canister_tombstones: IntGauge,
    canister_events: IntGaugeVec,
    canister_cycles: Gauge,
    canister_stable_memory: IntGauge,
    canister_purge_backlog: IntGauge,
    canister_deploy_records: IntGauge,
    canister_deploy_bytes: IntGauge,
}

impl SharedMetrics {
    /// The collectors, unregistered.
    ///
    /// Infallible, so that building `SharedSessions` is: should the static
    /// definitions ever fail to build (a unit test pins that they do not),
    /// recording is a no-op and [`Self::register`] reports why.
    pub(crate) fn new() -> Self {
        Self(Collectors::new().map_err(|err| err.to_string()))
    }

    /// Register every collector into `registry`.
    ///
    /// All or nothing: on an error (a name already taken, for example when
    /// called twice against one registry) the collectors this call registered
    /// are unregistered again, and the error is returned.
    pub(crate) fn register(&self, registry: &Registry) -> prometheus::Result<()> {
        let collectors = match &self.0 {
            Ok(collectors) => collectors,
            Err(err) => return Err(prometheus::Error::Msg(err.clone())),
        };
        // A second set of handles on the same collectors, to unregister by:
        // the registry matches a collector by its descriptors.
        let mut handles = collectors.all().into_iter();
        let mut registered = Vec::new();
        for collector in collectors.all() {
            if let Err(err) = registry.register(collector) {
                for done in registered {
                    // Each was registered just above, so this cannot miss; and
                    // the error being reported is the one that matters.
                    let _ = registry.unregister(done);
                }
                return Err(err);
            }
            registered.extend(handles.next());
        }
        Ok(())
    }

    fn on(&self) -> Option<&Collectors> {
        self.0.as_ref().ok()
    }

    /// `up`: an update-path call answered within 360 s, a query within 30 s
    /// (each window widened when the configured intervals are longer), and a
    /// sealing kid exists.
    pub(crate) fn set_up(&self, up: bool) {
        if let Some(c) = self.on() {
            c.up.set(i64::from(up));
        }
    }

    /// `ready`: the node-local readiness `SharedSessions::ready` reports.
    pub(crate) fn set_ready(&self, ready: bool) {
        if let Some(c) = self.on() {
            c.ready.set(i64::from(ready));
        }
    }

    /// One canister call ended: `method` (a
    /// [`backend::method`](super::backend::method) name), how it was called,
    /// its `outcome` (`"ok"`, or a short failure class), and how long it took.
    pub(crate) fn call_finished(
        &self,
        method: &'static str,
        mode: CallMode,
        outcome: &'static str,
        elapsed: Duration,
    ) {
        if let Some(c) = self.on() {
            c.calls.with_label_values(&[method, mode.label(), outcome]).inc();
            c.call_duration
                .with_label_values(&[method, mode.label()])
                .observe(elapsed.as_secs_f64());
        }
    }

    /// Where the change feed stands: this node's replicated `cursor`, the
    /// canister's `head`, and its `epoch`.
    pub(crate) fn set_feed(&self, cursor: u64, head: u64, epoch: u64) {
        if let Some(c) = self.on() {
            c.cursor.set(gauge_value(cursor));
            c.head.set(gauge_value(head));
            c.epoch.set(gauge_value(epoch));
        }
    }

    /// The mirror's size and the sessions adopted on this node.
    pub(crate) fn set_mirror(&self, records: usize, adopted: usize) {
        if let Some(c) = self.on() {
            c.mirrored_records.set(gauge_value(records as u64));
            c.adopted_sessions.set(gauge_value(adopted as u64));
        }
    }

    /// One token resolution ended with `result` (`"ready"`, `"invalid"`,
    /// `"gone"` or `"unavailable"`).
    pub(crate) fn resolve(&self, result: &'static str) {
        if let Some(c) = self.on() {
            c.resolve.with_label_values(&[result]).inc();
        }
    }

    /// A sealed value of `purpose` did not open, for the reason `err` gives.
    pub(crate) fn sealed_rejected(&self, purpose: Purpose, err: OpenError) {
        if let Some(c) = self.on() {
            let reason = match err {
                OpenError::Invalid(reason) | OpenError::Unavailable(reason) => reason,
            };
            c.sealed_rejected.with_label_values(&[purpose_label(purpose), reason]).inc();
        }
    }

    /// `endpoint` answered 503 (temporarily unavailable) because of `reason`.
    pub(crate) fn unavailable(&self, endpoint: &'static str, reason: &'static str) {
        if let Some(c) = self.on() {
            c.unavailable.with_label_values(&[endpoint, reason]).inc();
        }
    }

    /// Publish one `key_info` series per kid of `keys`: its fingerprint, its
    /// state against `checks` (the canister's key checks, `None` while never
    /// fetched), and whether it is the sealing kid. The series are replaced as
    /// a whole, so a kid's old state does not linger beside its new one.
    pub(crate) fn set_key_info(&self, keys: &SealingKeys, checks: Option<&KeyCheckList>) {
        let Some(c) = self.on() else { return };
        c.key_info.reset();
        let sealing = keys.sealing_kid(checks);
        for kid in keys.kids() {
            let fingerprint = keys.fingerprint(kid).unwrap_or_default();
            let state = kid_state_label(keys.kid_state(kid, checks));
            let is_sealing = if sealing == Some(kid) { "true" } else { "false" };
            c.key_info
                .with_label_values(&[kid.to_string().as_str(), &fingerprint, state, is_sealing])
                .set(1);
        }
    }

    /// The difference between this node's clock and the canister's, both read
    /// at the same reply (positive: this node is ahead). Alert well before
    /// `CLOCK_SKEW` (60 s), which the connect cookie and code checks tolerate.
    /// A grant's expiry has no such margin: a node judges it by its own clock,
    /// so one that runs ahead ends sessions early by its lead.
    pub(crate) fn set_clock_skew(&self, local_now_ns: u64, canister_now_ns: u64) {
        if let Some(c) = self.on() {
            let skew_ns = i128::from(local_now_ns) - i128::from(canister_now_ns);
            c.clock_skew.set(skew_ns as f64 / 1e9);
        }
    }

    /// Sessions whose activity is due to be reported.
    pub(crate) fn set_touch_backlog(&self, backlog: usize) {
        if let Some(c) = self.on() {
            c.touch_backlog.set(gauge_value(backlog as u64));
        }
    }

    /// The mirror was rebuilt from scratch because of `reason`: `"epoch"`, the
    /// canister's epoch changed (a snapshot load); `"first_page"`, the node's
    /// first replicated page found the mirror holding what requests had
    /// written before the epoch was known, and dropped it (a start under
    /// traffic, not a restore). The reasons are `sync`'s `RESYNC_*`.
    pub(crate) fn resynced(&self, reason: &'static str) {
        if let Some(c) = self.on() {
            c.resyncs.with_label_values(&[reason]).inc();
        }
    }

    /// Publish the canister's `status` (from `get_status`, called as an
    /// update). `instances` names the namespaces of the servers attached here;
    /// each instance name gets the session count of its namespaces (0 when the
    /// canister holds none). Servers on one Internet Identity instance under
    /// different issuer paths have one name and several namespaces: their
    /// counts add up, each namespace once. The per-instance series are
    /// replaced as a whole.
    pub(crate) fn set_canister_status(&self, status: &Status, instances: &[([u8; 16], &str)]) {
        let Some(c) = self.on() else { return };
        let mut namespaces: BTreeMap<&str, BTreeSet<&[u8; 16]>> = BTreeMap::new();
        for (ns, name) in instances {
            namespaces.entry(name).or_default().insert(ns);
        }
        c.canister_sessions.reset();
        for (name, of_name) in namespaces {
            let sessions = status
                .per_namespace
                .iter()
                .filter(|count| {
                    of_name.iter().any(|ns| count.namespace.as_slice() == ns.as_slice())
                })
                .fold(0u64, |sum, count| sum.saturating_add(count.sessions));
            c.canister_sessions.with_label_values(&[name]).set(gauge_value(sessions));
        }
        c.canister_tombstones.set(gauge_value(status.tombstones));
        let counters = &status.counters;
        for (event, value) in [
            ("opened", counters.opened),
            ("consumed", counters.consumed),
            ("abandoned", counters.abandoned),
            ("expired", counters.expired),
            ("idle_purged", counters.idle_purged),
            ("evicted", counters.evicted),
            ("admin_purged", counters.admin_purged),
            ("tombstones_collected", counters.tombstones_collected),
            ("restores_detected", counters.restores_detected),
        ] {
            c.canister_events.with_label_values(&[event]).set(gauge_value(value));
        }
        let cycles =
            u128::try_from(&status.cycle_balance.0).map_or(f64::MAX, |cycles| cycles as f64);
        c.canister_cycles.set(cycles);
        c.canister_stable_memory.set(gauge_value(status.stable_memory_bytes));
        c.canister_purge_backlog.set(gauge_value(status.purge_backlog_secs));
        // A canister from before the deploy records reports none of these:
        // the gauges stay 0 and the events are left out.
        c.canister_deploy_records.set(gauge_value(status.deploy_records.unwrap_or(0)));
        c.canister_deploy_bytes.set(gauge_value(status.deploy_bytes.unwrap_or(0)));
        for (event, value) in [
            ("deploy_stored", counters.deploy_stored),
            ("deploy_removed", counters.deploy_removed),
            ("deploy_refused", counters.deploy_refused),
        ] {
            if let Some(value) = value {
                c.canister_events.with_label_values(&[event]).set(gauge_value(value));
            }
        }
    }
}

impl Collectors {
    fn new() -> prometheus::Result<Self> {
        let call_labels = ["method", "mode"];
        Ok(Self {
            up: IntGauge::new(
                shared_metric!("up"),
                "1 while the session canister answers this node: an update-path call answered \
                 within 360 s, a query within 30 s (both widened for longer configured \
                 intervals), and a verified sealing key exists.",
            )?,
            ready: IntGauge::new(
                shared_metric!("ready"),
                "1 once this node can serve shared sessions: its initial sync completed, a \
                 verified sealing key exists, and the canister does not refuse its identity. \
                 Stays 1 through canister-wide outages.",
            )?,
            calls: IntCounterVec::new(
                Opts::new(
                    shared_metric!("canister_calls_total"),
                    "Calls to the session canister, by method, mode (query, replicated, update) \
                     and outcome.",
                ),
                &["method", "mode", "outcome"],
            )?,
            call_duration: HistogramVec::new(
                HistogramOpts::new(
                    shared_metric!("canister_call_duration_seconds"),
                    "Session canister call latency in seconds, by method and mode.",
                )
                .buckets(CALL_BUCKETS.to_vec()),
                &call_labels,
            )?,
            cursor: IntGauge::new(
                shared_metric!("cursor"),
                "The change-feed position this node has applied from replicated reads.",
            )?,
            head: IntGauge::new(
                shared_metric!("head"),
                "The canister's latest change-feed position, as last seen.",
            )?,
            epoch: IntGauge::new(
                shared_metric!("epoch"),
                "The canister's epoch, bumped when it detects a snapshot load.",
            )?,
            mirrored_records: IntGauge::new(
                shared_metric!("mirrored_records"),
                "Session records in this node's mirror (all namespaces).",
            )?,
            adopted_sessions: IntGauge::new(
                shared_metric!("adopted_sessions"),
                "Shared sessions opened into this node's session caches.",
            )?,
            resolve: IntCounterVec::new(
                Opts::new(
                    shared_metric!("resolve_total"),
                    "Access-token resolutions against the shared sessions, by result.",
                ),
                &["result"],
            )?,
            sealed_rejected: IntCounterVec::new(
                Opts::new(
                    shared_metric!("sealed_rejected_total"),
                    "Sealed values that did not open, by kind (record, connect, code, \
                     access_token) and reason.",
                ),
                &["kind", "reason"],
            )?,
            unavailable: IntCounterVec::new(
                Opts::new(
                    shared_metric!("unavailable_total"),
                    "Requests answered 503 (temporarily unavailable) by shared mode, by endpoint \
                     and reason.",
                ),
                &["endpoint", "reason"],
            )?,
            key_info: IntGaugeVec::new(
                Opts::new(
                    shared_metric!("key_info"),
                    "Always 1, one series per kid of this node's keyring: its public fingerprint, \
                     its state against the canister's key checks, and whether it seals.",
                ),
                &["kid", "fingerprint", "state", "sealing"],
            )?,
            clock_skew: Gauge::new(
                shared_metric!("clock_skew_seconds"),
                "This node's clock minus the canister's, at the last replicated read \
                 (positive: this node is ahead).",
            )?,
            touch_backlog: IntGauge::new(
                shared_metric!("touch_backlog"),
                "Sessions whose activity is due to be reported to the canister.",
            )?,
            resyncs: IntCounterVec::new(
                Opts::new(
                    shared_metric!("resyncs_total"),
                    "Times this node rebuilt its mirror from scratch, by reason (epoch: a \
                     snapshot load; first_page: what requests mirrored before the first \
                     replicated page).",
                ),
                &["reason"],
            )?,
            canister_sessions: IntGaugeVec::new(
                Opts::new(
                    shared_metric!("canister_sessions"),
                    "Live session records in the canister, per instance served here. Every node \
                     reports it: aggregate with max().",
                ),
                &[INSTANCE_LABEL],
            )?,
            canister_tombstones: IntGauge::new(
                shared_metric!("canister_tombstones"),
                "Tombstones in the canister.",
            )?,
            canister_events: IntGaugeVec::new(
                Opts::new(
                    shared_metric!("canister_events_total"),
                    "The canister's lifetime event counters (opened, consumed, abandoned, \
                     expired, idle_purged, evicted, admin_purged, ...), as last read.",
                ),
                &["event"],
            )?,
            canister_cycles: Gauge::new(
                shared_metric!("canister_cycles"),
                "The canister's cycle balance, as last read.",
            )?,
            canister_stable_memory: IntGauge::new(
                shared_metric!("canister_stable_memory_bytes"),
                "The canister's stable memory size in bytes, as last read.",
            )?,
            canister_purge_backlog: IntGauge::new(
                shared_metric!("canister_purge_backlog_seconds"),
                "Age of the canister's oldest record overdue for removal; growth means its \
                 purge timer is falling behind.",
            )?,
            canister_deploy_records: IntGauge::new(
                shared_metric!("canister_deploy_records"),
                "Deploy records in the canister (jobs, pointers and leases, those past their \
                 time and not yet removed included), as last read; 0 from a canister without \
                 them.",
            )?,
            canister_deploy_bytes: IntGauge::new(
                shared_metric!("canister_deploy_bytes"),
                "Bytes of sealed deploy records in the canister, as last read.",
            )?,
        })
    }

    /// Every collector, as registry handles (clones share their series).
    fn all(&self) -> Vec<Box<dyn Collector>> {
        vec![
            Box::new(self.up.clone()),
            Box::new(self.ready.clone()),
            Box::new(self.calls.clone()),
            Box::new(self.call_duration.clone()),
            Box::new(self.cursor.clone()),
            Box::new(self.head.clone()),
            Box::new(self.epoch.clone()),
            Box::new(self.mirrored_records.clone()),
            Box::new(self.adopted_sessions.clone()),
            Box::new(self.resolve.clone()),
            Box::new(self.sealed_rejected.clone()),
            Box::new(self.unavailable.clone()),
            Box::new(self.key_info.clone()),
            Box::new(self.clock_skew.clone()),
            Box::new(self.touch_backlog.clone()),
            Box::new(self.resyncs.clone()),
            Box::new(self.canister_sessions.clone()),
            Box::new(self.canister_tombstones.clone()),
            Box::new(self.canister_events.clone()),
            Box::new(self.canister_cycles.clone()),
            Box::new(self.canister_stable_memory.clone()),
            Box::new(self.canister_purge_backlog.clone()),
            Box::new(self.canister_deploy_records.clone()),
            Box::new(self.canister_deploy_bytes.clone()),
        ]
    }
}

/// An unsigned value as an integer gauge, saturating at `i64::MAX`.
fn gauge_value(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The `kind` label of a sealed value.
fn purpose_label(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Record => "record",
        Purpose::Connect => "connect",
        Purpose::Code => "code",
        Purpose::AccessToken => "access_token",
        Purpose::DeployRecord => "deploy_record",
    }
}

/// The `state` label of a kid (also the state `SharedStatus` reports).
pub(super) fn kid_state_label(state: KidState) -> &'static str {
    match state {
        KidState::Verified => "verified",
        KidState::Mismatch => "mismatch",
        KidState::Unpublished => "unpublished",
        KidState::Retired => "retired",
        KidState::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use candid::Nat;
    use imcp2_session_api::{Config, Counters, KeyChecks, NamespaceCount};

    use crate::shared::backend::method;
    use prometheus::{Encoder, TextEncoder};

    use super::super::test_vectors;
    use super::*;

    /// Every series name this module defines.
    const NAMES: [&str; 24] = [
        shared_metric!("up"),
        shared_metric!("ready"),
        shared_metric!("canister_calls_total"),
        shared_metric!("canister_call_duration_seconds"),
        shared_metric!("cursor"),
        shared_metric!("head"),
        shared_metric!("epoch"),
        shared_metric!("mirrored_records"),
        shared_metric!("adopted_sessions"),
        shared_metric!("resolve_total"),
        shared_metric!("sealed_rejected_total"),
        shared_metric!("unavailable_total"),
        shared_metric!("key_info"),
        shared_metric!("clock_skew_seconds"),
        shared_metric!("touch_backlog"),
        shared_metric!("resyncs_total"),
        shared_metric!("canister_sessions"),
        shared_metric!("canister_tombstones"),
        shared_metric!("canister_events_total"),
        shared_metric!("canister_cycles"),
        shared_metric!("canister_stable_memory_bytes"),
        shared_metric!("canister_purge_backlog_seconds"),
        shared_metric!("canister_deploy_records"),
        shared_metric!("canister_deploy_bytes"),
    ];

    const PROD_NS: [u8; 16] = [1; 16];
    const BETA_NS: [u8; 16] = [2; 16];

    fn encode(registry: &Registry) -> String {
        let mut buf = Vec::new();
        TextEncoder::new().encode(&registry.gather(), &mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn status() -> Status {
        Status {
            version: "0.7.0".into(),
            git_commit: "abc".into(),
            config: Config::default(),
            sessions: 12,
            tombstones: 3,
            per_namespace: vec![NamespaceCount {
                namespace: PROD_NS.to_vec(),
                sessions: 12,
                tombstones: 3,
            }],
            head: 99,
            epoch: 2,
            idle_floor_at: 0,
            key_checks: KeyChecks { version: 1, checks: vec![], retired: vec![], now_ns: 0 },
            callers: vec![],
            purge_job: None,
            counters: Counters { opened: 20, consumed: 15, evicted: 1, ..Counters::default() },
            last_purge_at: 0,
            purge_backlog_secs: 7,
            cycle_balance: Nat::from(20_000_000_000_000u64),
            stable_memory_bytes: 4_096,
            now_ns: 0,
            deploy_records: None,
            deploy_bytes: None,
        }
    }

    /// Record one sample on every series, so each appears in a gather (a
    /// labelled family with no series yet is left out).
    fn touch_every_series(m: &SharedMetrics) {
        m.set_up(true);
        m.set_ready(true);
        m.call_finished(
            method::LIST_CHANGES_NON_REPLICATED,
            CallMode::Query,
            "ok",
            Duration::from_millis(120),
        );
        m.set_feed(10, 12, 2);
        m.set_mirror(5, 3);
        m.resolve("ready");
        m.sealed_rejected(Purpose::AccessToken, OpenError::Invalid("aead"));
        m.unavailable("token", "deadline");
        m.set_key_info(&test_vectors::keys(), None);
        m.set_clock_skew(1_000_000_000, 0);
        m.set_touch_backlog(4);
        m.resynced("epoch");
        m.set_canister_status(&status(), &[(PROD_NS, "prod")]);
    }

    #[test]
    fn a_fresh_registry_exposes_every_series() {
        let registry = Registry::new();
        let metrics = SharedMetrics::new();
        assert!(metrics.on().is_some(), "the static definitions build");
        metrics.register(&registry).unwrap();
        touch_every_series(&metrics);
        let names: BTreeSet<String> =
            registry.gather().iter().map(|family| family.name().to_string()).collect();
        let expected: BTreeSet<String> = NAMES.iter().map(|n| n.to_string()).collect();
        assert_eq!(names, expected);
    }

    // A second registration fails cleanly, and leaves the registry exactly as
    // the first one left it; a registration that collides midway rolls back.
    #[test]
    fn registration_errors_cleanly_and_leaves_nothing_behind() {
        let registry = Registry::new();
        let metrics = SharedMetrics::new();
        metrics.register(&registry).unwrap();
        match SharedMetrics::new().register(&registry) {
            Err(prometheus::Error::AlreadyReg) => {}
            other => panic!("expected AlreadyReg, got {other:?}"),
        }
        match metrics.register(&registry) {
            Err(prometheus::Error::AlreadyReg) => {}
            other => panic!("expected AlreadyReg, got {other:?}"),
        }
        touch_every_series(&metrics);
        assert_eq!(registry.gather().len(), NAMES.len(), "the first registration is intact");

        // A name taken late in the list: everything registered before the
        // collision must be rolled back, or the retry below would collide on it.
        let crowded = Registry::new();
        let squatter = || {
            IntGauge::new(shared_metric!("canister_tombstones"), "Tombstones in the canister.")
                .expect("gauge")
        };
        crowded.register(Box::new(squatter())).unwrap();
        match SharedMetrics::new().register(&crowded) {
            Err(prometheus::Error::AlreadyReg) => {}
            other => panic!("expected AlreadyReg, got {other:?}"),
        }
        assert_eq!(crowded.gather().len(), 1, "only the squatter's series");
        crowded.unregister(Box::new(squatter())).unwrap();
        let retry = SharedMetrics::new();
        retry.register(&crowded).expect("nothing of the failed attempt was left registered");
    }

    #[test]
    fn the_helpers_record_what_they_say() {
        let registry = Registry::new();
        let metrics = SharedMetrics::new();
        metrics.register(&registry).unwrap();
        touch_every_series(&metrics);
        metrics.call_finished(method::CONSUME_CODE, CallMode::Update, "rejected", Duration::ZERO);
        metrics.call_finished(method::GET_SESSIONS, CallMode::Replicated, "ok", Duration::ZERO);
        let out = encode(&registry);
        for line in [
            r#"imcp2_shared_up 1"#,
            r#"imcp2_shared_canister_calls_total{method="list_changes_non_replicated",mode="query",outcome="ok"} 1"#,
            r#"imcp2_shared_canister_calls_total{method="consume_code",mode="update",outcome="rejected"} 1"#,
            r#"imcp2_shared_canister_calls_total{method="get_sessions",mode="replicated",outcome="ok"} 1"#,
            r#"imcp2_shared_canister_call_duration_seconds_count{method="list_changes_non_replicated",mode="query"} 1"#,
            r#"imcp2_shared_cursor 10"#,
            r#"imcp2_shared_head 12"#,
            r#"imcp2_shared_mirrored_records 5"#,
            r#"imcp2_shared_adopted_sessions 3"#,
            r#"imcp2_shared_resolve_total{result="ready"} 1"#,
            r#"imcp2_shared_sealed_rejected_total{kind="access_token",reason="aead"} 1"#,
            r#"imcp2_shared_unavailable_total{endpoint="token",reason="deadline"} 1"#,
            r#"imcp2_shared_clock_skew_seconds 1"#,
            r#"imcp2_shared_touch_backlog 4"#,
            r#"imcp2_shared_resyncs_total{reason="epoch"} 1"#,
            r#"imcp2_shared_canister_sessions{ii_instance="prod"} 12"#,
            r#"imcp2_shared_canister_tombstones 3"#,
            r#"imcp2_shared_canister_events_total{event="opened"} 20"#,
            r#"imcp2_shared_canister_events_total{event="evicted"} 1"#,
            r#"imcp2_shared_canister_events_total{event="restores_detected"} 0"#,
            r#"imcp2_shared_canister_cycles 20000000000000"#,
            r#"imcp2_shared_canister_stable_memory_bytes 4096"#,
            r#"imcp2_shared_canister_purge_backlog_seconds 7"#,
        ] {
            assert!(out.lines().any(|l| l == line), "missing {line}\n{out}");
        }

        // A canister from before the deploy records counts none: the gauges
        // read 0, and its events have no deploy series.
        for line in
            [r#"imcp2_shared_canister_deploy_records 0"#, r#"imcp2_shared_canister_deploy_bytes 0"#]
        {
            assert!(out.lines().any(|l| l == line), "missing {line}\n{out}");
        }
        assert!(!out.contains("deploy_stored"), "{out}");
        let mut holding = status();
        holding.deploy_records = Some(4);
        holding.deploy_bytes = Some(900);
        holding.counters.deploy_stored = Some(6);
        holding.counters.deploy_removed = Some(2);
        holding.counters.deploy_refused = Some(1);
        metrics.set_canister_status(&holding, &[(PROD_NS, "prod")]);
        let out = encode(&registry);
        for line in [
            r#"imcp2_shared_canister_deploy_records 4"#,
            r#"imcp2_shared_canister_deploy_bytes 900"#,
            r#"imcp2_shared_canister_events_total{event="deploy_stored"} 6"#,
            r#"imcp2_shared_canister_events_total{event="deploy_removed"} 2"#,
            r#"imcp2_shared_canister_events_total{event="deploy_refused"} 1"#,
        ] {
            assert!(out.lines().any(|l| l == line), "missing {line}\n{out}");
        }

        // A node behind the canister reads negative.
        metrics.set_clock_skew(0, 2_500_000_000);
        assert!(encode(&registry).contains("imcp2_shared_clock_skew_seconds -2.5"));
    }

    // Replacing per-kid and per-instance series drops the old ones, so a kid's
    // earlier state or a detached instance does not linger.
    #[test]
    fn key_info_and_instance_series_are_replaced_as_a_whole() {
        let registry = Registry::new();
        let metrics = SharedMetrics::new();
        metrics.register(&registry).unwrap();
        let keys = test_vectors::keys();
        let fp1 = keys.fingerprint(1).unwrap();
        let fp2 = keys.fingerprint(2).unwrap();

        metrics.set_key_info(&keys, None);
        let out = encode(&registry);
        let unknown = format!(
            r#"imcp2_shared_key_info{{fingerprint="{fp1}",kid="1",sealing="false",state="unknown"}} 1"#
        );
        assert!(out.lines().any(|l| l == unknown), "{out}");

        // Kid 2 verified, kid 1 published with another key.
        let checks = KeyCheckList {
            version: 3,
            checks: BTreeMap::from([(1, [0; 16]), (2, keys.key_check(2).unwrap())]),
            retired: BTreeSet::new(),
        };
        metrics.set_key_info(&keys, Some(&checks));
        let out = encode(&registry);
        let series: BTreeSet<&str> =
            out.lines().filter(|l| l.starts_with("imcp2_shared_key_info{")).collect();
        assert_eq!(
            series,
            BTreeSet::from([
                format!(
                    r#"imcp2_shared_key_info{{fingerprint="{fp1}",kid="1",sealing="false",state="mismatch"}} 1"#
                )
                .as_str(),
                format!(
                    r#"imcp2_shared_key_info{{fingerprint="{fp2}",kid="2",sealing="true",state="verified"}} 1"#
                )
                .as_str(),
            ])
        );

        metrics.set_canister_status(&status(), &[(PROD_NS, "prod"), (BETA_NS, "beta")]);
        assert!(
            encode(&registry).contains(r#"imcp2_shared_canister_sessions{ii_instance="beta"} 0"#)
        );
        metrics.set_canister_status(&status(), &[(PROD_NS, "prod")]);
        assert!(!encode(&registry).contains(r#"ii_instance="beta""#));

        // Two servers on one II instance under different issuer paths: one
        // name, two namespaces, whose counts add up. A namespace attached
        // twice counts once.
        let mut two = status();
        two.per_namespace.push(NamespaceCount {
            namespace: BETA_NS.to_vec(),
            sessions: 5,
            tombstones: 0,
        });
        metrics
            .set_canister_status(&two, &[(PROD_NS, "prod"), (BETA_NS, "prod"), (PROD_NS, "prod")]);
        let out = encode(&registry);
        let series: Vec<&str> =
            out.lines().filter(|l| l.starts_with("imcp2_shared_canister_sessions{")).collect();
        assert_eq!(series, [r#"imcp2_shared_canister_sessions{ii_instance="prod"} 17"#]);
    }

    #[test]
    fn the_label_tables_are_complete() {
        assert_eq!(CallMode::Query.label(), "query");
        assert_eq!(CallMode::Replicated.label(), "replicated");
        assert_eq!(CallMode::Update.label(), "update");
        assert_eq!(purpose_label(Purpose::Record), "record");
        assert_eq!(purpose_label(Purpose::Connect), "connect");
        assert_eq!(purpose_label(Purpose::Code), "code");
        assert_eq!(purpose_label(Purpose::AccessToken), "access_token");
        assert_eq!(purpose_label(Purpose::DeployRecord), "deploy_record");
        for (state, label) in [
            (KidState::Verified, "verified"),
            (KidState::Mismatch, "mismatch"),
            (KidState::Unpublished, "unpublished"),
            (KidState::Retired, "retired"),
            (KidState::Unknown, "unknown"),
        ] {
            assert_eq!(kid_state_label(state), label);
        }
        assert_eq!(gauge_value(u64::MAX), i64::MAX);
        assert_eq!(gauge_value(7), 7);
    }
}
