//! A fleet of imcp2 nodes deploying together (`docs/scoping-shared-deploys.md`):
//! with shared sessions behind a load balancer that is not sticky, each
//! session's deploy hops are routed to one node over an authenticated peer
//! channel, and each upload is copied to more nodes so that its deploy
//! outlives the node that received it.

mod config;

pub use config::{FleetConfig, FleetConfigError, Peer, DEFAULT_COPIES};
