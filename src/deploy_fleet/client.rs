//! The client side of the peer channel: one HTTP/2 connection per peer, over
//! TLS keyed by the keyring ([`crate::shared::PeerKeys`]), opened when first
//! needed and again whenever it has closed or either side's key is no longer
//! accepted.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::config::Peer;
use super::Timing;
use crate::shared::peer_tls::ALPN_H2;
use crate::shared::PeerKeys;

/// Why a request did not reach a peer, or got no answer from it. Any of these
/// marks the peer down for a while.
#[derive(Debug)]
pub(crate) enum PeerError {
    /// No TCP connection within the connect timeout, or refused.
    Connect(String),
    /// The TLS handshake failed or timed out: another keyring, an unknown
    /// name, a retired kid, or no key checks yet on either side.
    Handshake(String),
    /// The connection broke, or no response head came in time.
    Connection(String),
}

impl PeerError {
    /// A short, fixed name, for metrics.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Connect(_) => "connect",
            Self::Handshake(_) => "handshake",
            Self::Connection(_) => "connection",
        }
    }
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(why) => write!(f, "could not connect: {why}"),
            Self::Handshake(why) => write!(f, "the TLS handshake failed: {why}"),
            Self::Connection(why) => write!(f, "the connection failed: {why}"),
        }
    }
}

/// An open connection to a peer, the kid its key was accepted under, and
/// the kid of the key this node presented on it: the peer refuses every
/// request on the connection once that one is retired.
struct Open {
    sender: SendRequest<Body>,
    /// The key the peer proved itself with, judged again on each reuse by its
    /// bytes, under any kid that holds them and is still accepted.
    peer_spki: Vec<u8>,
    own_kid: u8,
}

/// The client of one peer.
pub(crate) struct PeerClient {
    peer: Peer,
    server_name: ServerName<'static>,
    open: tokio::sync::Mutex<Option<Open>>,
}

impl PeerClient {
    pub(crate) fn new(peer: Peer, keys: &PeerKeys) -> Result<Self, rustls::Error> {
        // Each connection gets a configuration of its own (see `connect`);
        // one is made here so that a configuration error shows at once.
        keys.client_config(&peer.name)?;
        // The name only goes in the SNI: the server is checked by its key.
        let server_name = ServerName::try_from(peer.host.clone())
            .unwrap_or_else(|_| ServerName::try_from("peer.invalid").expect("a DNS name"));
        Ok(Self { peer, server_name, open: tokio::sync::Mutex::new(None) })
    }

    /// The `https://host:port` this peer is reached at, for request URIs.
    pub(crate) fn origin(&self) -> String {
        match self.peer.host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("https://[{ip}]:{}", self.peer.port),
            Err(_) => format!("https://{}:{}", self.peer.host, self.peer.port),
        }
    }

    /// Send `request` (its URI carrying this peer's origin) and wait for the
    /// response head, at most `head` when given: the wait for the
    /// connection (and for another request opening it) included, so that
    /// hops queued behind a peer that does not answer fail over in time.
    pub(crate) async fn send(
        &self,
        keys: &PeerKeys,
        timing: &Timing,
        request: axum::http::Request<Body>,
        head: Option<Duration>,
    ) -> Result<axum::http::Response<Incoming>, PeerError> {
        let attempt = async {
            let mut sender = self.sender(keys, timing).await?;
            sender.send_request(request).await.map_err(|e| PeerError::Connection(e.to_string()))
        };
        match head {
            Some(head) => tokio::time::timeout(head, attempt).await.map_err(|_| {
                PeerError::Connection(format!("no response within {}s", head.as_secs()))
            })?,
            None => attempt.await,
        }
    }

    /// A sender on an open connection: the one there is, if it is still
    /// open and both keys it was made with still accepted, or a new one.
    async fn sender(
        &self,
        keys: &PeerKeys,
        timing: &Timing,
    ) -> Result<SendRequest<Body>, PeerError> {
        let mut open = self.open.lock().await;
        if let Some(Open { sender, peer_spki, own_kid }) = open.as_mut() {
            let accepted = keys.identify(peer_spki).is_some() && keys.still_accepted(*own_kid);
            if !sender.is_closed() && accepted && sender.ready().await.is_ok() {
                return Ok(sender.clone());
            }
        }
        *open = None;
        let connected = self.connect(keys, timing).await?;
        let sender = connected.sender.clone();
        *open = Some(connected);
        Ok(sender)
    }

    async fn connect(&self, keys: &PeerKeys, timing: &Timing) -> Result<Open, PeerError> {
        // The key this node presents, chosen once and held to for the
        // handshake, however long the connect takes and whatever the key
        // checks become meanwhile: the connection is dropped once that kid
        // is retired, so it must be the kid the peer saw.
        let own_kid = keys
            .presented_kid()
            .ok_or_else(|| PeerError::Handshake("no key to present: no key checks yet".into()))?;
        let config = keys
            .client_config_presenting(&self.peer.name, own_kid)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;
        let address = (self.peer.host.as_str(), self.peer.port);
        let tcp = tokio::time::timeout(timing.connect, TcpStream::connect(address))
            .await
            .map_err(|_| PeerError::Connect("timed out".into()))?
            .map_err(|e| PeerError::Connect(e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(
            timing.connect,
            TlsConnector::from(config).connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| PeerError::Handshake("timed out".into()))?
        .map_err(|e| PeerError::Handshake(e.to_string()))?;
        let (_, connection) = tls.get_ref();
        if connection.alpn_protocol() != Some(ALPN_H2) {
            return Err(PeerError::Handshake("the peer did not agree to HTTP/2".into()));
        }
        let peer_spki = connection
            .peer_certificates()
            .and_then(|keys_seen| keys_seen.first())
            .filter(|spki| keys.identify(spki.as_ref()).is_some())
            .map(|spki| spki.as_ref().to_vec())
            .ok_or_else(|| PeerError::Handshake("the peer's key is not accepted".into()))?;
        let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            // As the listener's: fixed windows would throttle a stream on a
            // high-latency link below what the link carries.
            .adaptive_window(true)
            .keep_alive_interval(timing.keepalive)
            .keep_alive_timeout(timing.keepalive_timeout)
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| PeerError::Handshake(e.to_string()))?;
        let name = self.peer.name.clone();
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(peer = %name, error = %e, "peer connection closed");
            }
        });
        Ok(Open { sender, peer_spki, own_kid })
    }
}

/// Every peer's client, by name.
pub(crate) type Clients = std::collections::HashMap<String, Arc<PeerClient>>;
