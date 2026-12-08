//! The fleet's series: forwards by hop and outcome, failures to reach a peer
//! by reason, and the peers up. Every label value is one of a fixed few named
//! in code; peer names, which come from configuration, are not labels.

use prometheus::{IntCounterVec, IntGauge, Opts, Registry};

use super::{Fleet, Route};

/// The hops a forward carries.
const ROUTES: [Route; 4] = [Route::Mint, Route::Upload, Route::Deploy, Route::Cancel];
/// How a forward went: the peer answered, refused it as not its to serve
/// (421, tried on the next holder), or could not be reached.
const OUTCOMES: [&str; 3] = ["answered", "refused", "unreachable"];
/// Why a peer could not be reached: [`super::PeerError::reason`], and a
/// handshake refused on the peer listener.
const REASONS: [&str; 4] = ["connect", "handshake", "connection", "handshake_in"];

/// The fleet collectors. Cheap to clone: clones share the series.
#[derive(Clone)]
pub(crate) struct FleetMetrics {
    forwarded: IntCounterVec,
    failures: IntCounterVec,
    peers_up: IntGauge,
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
        for route in ROUTES {
            for outcome in OUTCOMES {
                forwarded.with_label_values(&[route.label(), outcome]).inc_by(0);
            }
        }
        for reason in REASONS {
            failures.with_label_values(&[reason]).inc_by(0);
        }
        Ok(Self { forwarded, failures, peers_up })
    }

    pub(crate) fn forwarded(&self, route: Route, outcome: &str) {
        self.forwarded.with_label_values(&[route.label(), outcome]).inc();
    }

    pub(crate) fn peer_failure(&self, reason: &str) {
        self.failures.with_label_values(&[reason]).inc();
    }

    /// Re-read the gauges, at scrape time.
    pub(crate) fn refresh(&self, fleet: &Fleet) {
        self.peers_up.set(fleet.peers_up() as i64);
    }
}
