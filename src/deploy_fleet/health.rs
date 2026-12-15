//! What a node knows of its peers' health: which it could not reach lately,
//! and since when it has failed to.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// One peer's record.
#[derive(Clone, Copy, Debug, Default)]
struct PeerState {
    /// Until when the peer is passed over: set by a failure.
    down_until: Option<Instant>,
    /// When the failures that have not been followed by a success began.
    failing_since: Option<Instant>,
}

/// The health of every peer, as this node has seen it.
#[derive(Debug)]
pub(crate) struct Health {
    peers: Mutex<HashMap<String, PeerState>>,
    /// How long a failure marks a peer down.
    down_for: Duration,
}

impl Health {
    pub(crate) fn new(down_for: Duration) -> Self {
        Self { peers: Mutex::default(), down_for }
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, HashMap<String, PeerState>> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `name` failed lately enough to be passed over now.
    pub(crate) fn is_down(&self, name: &str) -> bool {
        let now = Instant::now();
        self.peers().get(name).and_then(|p| p.down_until).is_some_and(|until| now < until)
    }

    /// `name` could not be reached, or failed the handshake.
    pub(crate) fn failed(&self, name: &str) {
        let now = Instant::now();
        let mut peers = self.peers();
        let peer = peers.entry(name.to_string()).or_default();
        peer.down_until = Some(now + self.down_for);
        peer.failing_since.get_or_insert(now);
    }

    /// `name` answered.
    pub(crate) fn succeeded(&self, name: &str) {
        self.peers().remove(name);
    }

    /// `name` reached this node over the peer channel (an authenticated
    /// request): it was alive and connected then, so the time it has been
    /// failing counts from now, never from before that contact, which the
    /// fence reads. Whether it is passed over stays as it was: that this
    /// node can be reached says nothing of whether it can reach the peer.
    pub(crate) fn heard_from(&self, name: &str) {
        if let Some(peer) = self.peers().get_mut(name) {
            if peer.failing_since.is_some() {
                peer.failing_since = Some(Instant::now());
            }
        }
    }

    /// For how long `name` has failed without a success between, if it is
    /// failing.
    pub(crate) fn failing_for(&self, name: &str) -> Option<Duration> {
        let since = self.peers().get(name)?.failing_since?;
        Some(since.elapsed())
    }

    /// The peers failing now, by name.
    pub(crate) fn failing(&self) -> Vec<String> {
        self.peers()
            .iter()
            .filter(|(_, p)| p.failing_since.is_some())
            .map(|(n, _)| n.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A request from a failing peer restarts the time it has been failing,
    // which the fence reads, and leaves it passed over as it was.
    #[test]
    fn hearing_from_a_failing_peer_restarts_its_failing_time() {
        let health = Health::new(Duration::from_secs(30));
        health.heard_from("b");
        assert_eq!(health.failing_for("b"), None, "a peer not failing stays so");
        health.failed("b");
        std::thread::sleep(Duration::from_millis(60));
        assert!(health.failing_for("b").unwrap() >= Duration::from_millis(60));
        health.heard_from("b");
        assert!(health.failing_for("b").unwrap() < Duration::from_millis(60), "counts from now");
        assert!(health.is_down("b"), "still passed over");
    }

    #[test]
    fn a_failure_marks_a_peer_down_for_a_while_and_a_success_clears_it() {
        let health = Health::new(Duration::from_millis(50));
        assert!(!health.is_down("b"));
        assert_eq!(health.failing_for("b"), None);
        health.failed("b");
        assert!(health.is_down("b"));
        let first = health.failing_for("b").expect("failing");
        std::thread::sleep(Duration::from_millis(60));
        assert!(!health.is_down("b"), "tried again once the mark lapses");
        health.failed("b");
        assert!(health.failing_for("b").expect("failing") > first, "failing since the first");
        assert_eq!(health.failing(), ["b"]);
        health.succeeded("b");
        assert!(!health.is_down("b"));
        assert_eq!(health.failing_for("b"), None);
        assert!(health.failing().is_empty());
    }
}
