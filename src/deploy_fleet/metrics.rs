//! The fleet's series: forwards by hop and outcome, failures to reach a peer
//! by reason, and the peers up. Every label value is one of a fixed few named
//! in code; peer names, which come from configuration, are not labels.

use prometheus::{Histogram, HistogramOpts, IntCounterVec, IntGauge, Opts, Registry};

use super::{Fleet, Route};

/// The hops a forward carries.
const ROUTES: [Route; 4] = [Route::Mint, Route::Upload, Route::Deploy, Route::Cancel];
/// How a forward went: the peer answered, refused it as not its to serve
/// (421, tried on the next holder), or could not be reached.
const OUTCOMES: [&str; 3] = ["answered", "refused", "unreachable"];
/// Why a peer could not be reached: [`super::PeerError::reason`], and a
/// handshake refused on the peer listener.
const REASONS: [&str; 4] = ["connect", "handshake", "connection", "handshake_in"];
/// What became of a copy a home tried to make: committed; refused by the
/// node offered it; cut off for falling behind the client; arrived
/// different from the home's; or failed (unreachable, or no answer in time).
const REPLICA_OUTCOMES: [&str; 5] = ["committed", "refused", "cut_off", "mismatched", "failed"];
/// What a holder decided when asked to deploy an upload with copies: a copy
/// served (the holders above it gone); refused while the fence waits on an
/// unreachable holder above; refused as a holder above holds or runs it;
/// refused as it was deployed already; refused as this node is stopping;
/// refused as another node runs a deploy of the session; refused as a node
/// asked gave an answer this one cannot read.
const FAILOVER_OUTCOMES: [&str; 7] =
    ["served", "waiting", "held_above", "used_up", "stopping", "session_elsewhere", "unusable"];
/// How many nodes an upload ended up held by, the home included.
const HOLDERS: &[f64] = &[1.0, 2.0, 3.0, 4.0, 5.0];

/// The fleet collectors. Cheap to clone: clones share the series.
#[derive(Clone)]
pub(crate) struct FleetMetrics {
    forwarded: IntCounterVec,
    failures: IntCounterVec,
    peers_up: IntGauge,
    copies: Histogram,
    replicas: IntCounterVec,
    failovers: IntCounterVec,
}

impl FleetMetrics {
    /// Register the collectors into `registry`, every series at zero.
    pub(crate) fn register(registry: &Registry) -> prometheus::Result<Self> {
        let forwarded = IntCounterVec::new(
            Opts::new(
                "imcp2_deploy_forwarded_total",
                "Deploy hops forwarded to another node of the fleet, by hop (mint, upload, \
                 deploy, cancel) and outcome (answered; refused, as not that node's to serve; \
                 unreachable).",
            ),
            &["route", "outcome"],
        )?;
        registry.register(Box::new(forwarded.clone()))?;
        let failures = IntCounterVec::new(
            Opts::new(
                "imcp2_deploy_peer_failures_total",
                "Failures to reach a peer, by reason: connect, handshake (outgoing), \
                 connection, handshake_in (refused on this node's peer listener: another \
                 keyring, an unknown name, a retired kid).",
            ),
            &["reason"],
        )?;
        registry.register(Box::new(failures.clone()))?;
        let peers_up = IntGauge::new(
            "imcp2_deploy_peers_up",
            "The other nodes of the deploy fleet this node does not have marked down.",
        )?;
        registry.register(Box::new(peers_up.clone()))?;
        let copies = Histogram::with_opts(
            HistogramOpts::new(
                "imcp2_deploy_upload_copies",
                "How many nodes each upload received here (its home) ended up held by, the \
                 home included: below the copies configured when peers were down, full or slow.",
            )
            .buckets(HOLDERS.to_vec()),
        )?;
        registry.register(Box::new(copies.clone()))?;
        let replicas = IntCounterVec::new(
            Opts::new(
                "imcp2_deploy_replica_total",
                "Copies this node, as an upload's home, tried to make, by outcome: committed, \
                 refused, cut_off, mismatched, failed.",
            ),
            &["outcome"],
        )?;
        registry.register(Box::new(replicas.clone()))?;
        let failovers = IntCounterVec::new(
            Opts::new(
                "imcp2_deploy_failover_total",
                "Decisions on deploying an upload with copies here, by outcome: served (a copy, \
                 the holders above gone), waiting (a holder above, or the node running a deploy \
                 of the session, unreachable for less than the fence), held_above, used_up, \
                 stopping, session_elsewhere (another node runs a deploy of the session), \
                 unusable (a node asked gave an answer this one cannot read).",
            ),
            &["outcome"],
        )?;
        registry.register(Box::new(failovers.clone()))?;
        for outcome in REPLICA_OUTCOMES {
            replicas.with_label_values(&[outcome]).inc_by(0);
        }
        for outcome in FAILOVER_OUTCOMES {
            failovers.with_label_values(&[outcome]).inc_by(0);
        }
        for route in ROUTES {
            for outcome in OUTCOMES {
                forwarded.with_label_values(&[route.label(), outcome]).inc_by(0);
            }
        }
        for reason in REASONS {
            failures.with_label_values(&[reason]).inc_by(0);
        }
        Ok(Self { forwarded, failures, peers_up, copies, replicas, failovers })
    }

    pub(crate) fn forwarded(&self, route: Route, outcome: &str) {
        self.forwarded.with_label_values(&[route.label(), outcome]).inc();
    }

    pub(crate) fn peer_failure(&self, reason: &str) {
        self.failures.with_label_values(&[reason]).inc();
    }

    pub(crate) fn copies(&self, holders: usize) {
        self.copies.observe(holders as f64);
    }

    pub(crate) fn replica(&self, outcome: &str) {
        self.replicas.with_label_values(&[outcome]).inc();
    }

    pub(crate) fn failover(&self, outcome: &str) {
        self.failovers.with_label_values(&[outcome]).inc();
    }

    /// Re-read the gauges, at scrape time.
    pub(crate) fn refresh(&self, fleet: &Fleet) {
        self.peers_up.set(fleet.peers_up() as i64);
    }
}
