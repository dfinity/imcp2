//! A fleet of imcp2 nodes deploying together (`docs/scoping-shared-deploys.md`).
//!
//! With shared sessions behind a load balancer that is not sticky, any
//! request can reach any node, but a hosted deploy is three requests that
//! need state one process holds: the ticket `icp_deploy_upload` mints, the
//! bundle the `PUT` brings, and the deploy `icp_deploy` runs. A fleet routes
//! them to one node:
//!
//!   * each session has a **home**, the node with the highest rendezvous score
//!     for its id among those not marked down ([`Fleet::ranked`]); the mint goes
//!     there;
//!   * tickets and upload ids **name their node** (`<name>.<hex>`), and the
//!     later hops are routed by the name they carry, so they reach the state
//!     even if the home moved in between;
//!   * a cancellation that finds no deploy here goes to every node.
//!
//! The hops travel over the **peer channel**: mutual TLS keyed by the
//! deployment keyring ([`crate::shared::PeerKeys`]) and HTTP/2 with keep-alive
//! pings, served by a listener of its own ([`Fleet::serve`]). A hop that
//! arrives there is served where it lands, never forwarded again; the node it
//! reaches still checks the bearer or the ticket itself, since the channel
//! authenticates nodes, not users.

mod client;
mod config;
pub(crate) mod copies;
mod health;
mod listener;
pub(crate) mod metrics;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, request, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use sha2_010::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub use config::{FleetConfig, FleetConfigError, Peer, DEFAULT_COPIES};

pub(crate) use client::PeerError;
use client::{Clients, PeerClient};
use health::Health;
use metrics::FleetMetrics;

use crate::shared::{PeerKeys, PeerTlsError, SharedSessions};

/// Where the fleet's own routes live on the peer listener.
pub(crate) const PEER_PATH_PREFIX: &str = "/peer/v1/";

/// The label the rendezvous scores start with.
const HOME_LABEL: &[u8] = b"imcp2/deploy-home/v1\0";

/// The most of an upload's answer a relay reads: a short JSON body (the id,
/// the copies) or a short refusal.
const ANSWER_LIMIT: usize = 64 * 1024;

/// The headers a forward carries: what the transport, the bearer gate and the
/// upload route read. Everything else, hop-by-hop headers and `Host` among
/// them, stays behind.
const FORWARDED_HEADERS: [HeaderName; 10] = [
    header::AUTHORIZATION,
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
    header::ACCEPT,
    header::USER_AGENT,
    HeaderName::from_static("mcp-protocol-version"),
    HeaderName::from_static("mcp-session-id"),
    HeaderName::from_static("last-event-id"),
    HeaderName::from_static("x-deploy-upload-ticket"),
    ANSWER_IN,
];

/// How long the call a hop carries still has to be answered in, in
/// milliseconds, as the node that forwards it counts: the call's time began
/// when it reached that node, and what it spent there finding where the call
/// goes is not given to it again here. Read from a peer alone; a client's own
/// is written over before the hop goes out.
pub(crate) const ANSWER_IN: HeaderName = HeaderName::from_static("imcp2-answer-in-ms");

/// The response headers a forward does not pass back: the hop-by-hop ones.
const HOP_BY_HOP: [HeaderName; 5] = [
    header::CONNECTION,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
];

/// The node a request came from, as the peer listener's handshake proved it,
/// and the key it proved it with: each request judges that key afresh
/// against the key checks of the moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerIdentity {
    pub(crate) name: String,
    pub(crate) spki: Arc<[u8]>,
}

/// The durations a fleet works by. Tests shorten them.
#[derive(Clone, Debug)]
pub(crate) struct Timing {
    /// The TCP connect, and then the TLS handshake, each.
    pub(crate) connect: Duration,
    /// How long a failure marks a peer down.
    pub(crate) down_for: Duration,
    /// The HTTP/2 ping interval on peer connections.
    pub(crate) keepalive: Duration,
    /// How long a ping may go unanswered before the connection is closed.
    pub(crate) keepalive_timeout: Duration,
    /// How long a forwarded mint, deploy or cancellation may wait for its
    /// response head. (An upload's comes only once the body has arrived.)
    pub(crate) head: Duration,
    /// How long a holder above must have been unreachable before a copy below
    /// it is deployed (`docs/scoping-shared-deploys.md` §7.4): the keepalive,
    /// the deploy stop grace, and a margin.
    pub(crate) fence: Duration,
    /// How often a failing peer is probed.
    pub(crate) probe: Duration,
    /// How long a home waits, past its own extraction, for its copies.
    pub(crate) commit_wait: Duration,
    /// How long an upload's body may go without a byte arriving, and how long
    /// it may take in all, before it is given up on: the store's own limits
    /// ([`imcp2_core::deploy::UPLOAD_IDLE`], [`imcp2_core::deploy::UPLOAD_TIME`]),
    /// which a relay holds a forwarded upload to as well.
    pub(crate) upload_idle: Duration,
    pub(crate) upload_time: Duration,
    /// How far a copy may fall behind the client, in bytes, before it is
    /// cut off: a copy never slows the upload.
    pub(crate) copy_buffer: usize,
    /// How long, once this node is stopping, a deploy it relays may still
    /// take to answer and to stream its answer back: as long as a deploy
    /// stopped here takes to end (the stop grace), and a margin.
    pub(crate) drain: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(2),
            down_for: Duration::from_secs(30),
            keepalive: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(10),
            head: Duration::from_secs(15),
            fence: Duration::from_secs(60),
            probe: Duration::from_secs(10),
            commit_wait: Duration::from_secs(10),
            upload_idle: imcp2_core::deploy::UPLOAD_IDLE,
            upload_time: imcp2_core::deploy::UPLOAD_TIME,
            copy_buffer: 8 * 1024 * 1024,
            drain: imcp2_core::deploy::STOP_GRACE + Duration::from_secs(5),
        }
    }
}

impl Timing {
    /// The longest a running deploy lets pass, counted from the last reply,
    /// before it says `taken` to the other holders again: a third of the
    /// fence (20 s by default). It says so sooner ([`Self::taken_every`]);
    /// this is the bound the fence's own count rests on. Each
    /// `taken` that reaches a holder restarts its count for this node
    /// (`Health::heard_from`), so a holder that this node can reach, but that
    /// cannot reach it, never sees it unreachable for the fence while the
    /// deploy runs: by default two `taken` arrive at most 35 s apart, the
    /// refresh and a reply as slow as `head`.
    pub(crate) fn refresh(&self) -> Duration {
        self.fence / 3
    }

    /// How long a node that runs a deploy may go without any other holder of
    /// the upload taking its `taken` before it ends the deploy itself: half
    /// the fence, which leaves the deploy's stop grace, and a margin, before
    /// a copy may deploy (`docs/scoping-shared-deploys.md` §7.4).
    pub(crate) fn lost_after(&self) -> Duration {
        self.fence / 2
    }

    /// How long a `taken` waits for its reply: a sixth of
    /// [`Self::lost_after`] (5 s by default), far less than other requests
    /// get (`head`). A node counts itself heard from when it *sent* the last
    /// `taken` that was taken, not from when the reply came, since the
    /// holder counts from when the request reached it; so a reply as slow as
    /// `head` would by itself use up half of what the node has. A `taken`
    /// that is not answered in this time is sent again.
    pub(crate) fn taken_reply(&self) -> Duration {
        if self.fence.is_zero() {
            return self.head;
        }
        (self.lost_after() / 6).max(Duration::from_millis(250))
    }

    /// How long after a `taken` was taken the next one is sent: a quarter of
    /// [`Self::lost_after`] (7.5 s by default). With a reply as slow as
    /// [`Self::taken_reply`] allows before and after it, and even with one
    /// `taken` lost between, the next that is taken was sent well inside
    /// [`Self::lost_after`] of the one before: 17.5 s of the 30, or 23.5 s.
    /// Never more than [`Self::refresh`], which the fence itself counts on.
    pub(crate) fn taken_every(&self) -> Duration {
        (self.lost_after() / 4).min(self.refresh()).max(Duration::from_millis(250))
    }
}

/// Which deploy hop a forward carries, for metrics and timeouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Mint,
    Upload,
    Deploy,
    Cancel,
}

impl Route {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Upload => "upload",
            Self::Deploy => "deploy",
            Self::Cancel => "cancel",
        }
    }
}

/// Why a fleet could not be made.
#[derive(Debug)]
pub enum FleetError {
    /// The channel's keys.
    Keys(PeerTlsError),
    /// A TLS configuration was refused.
    Tls(rustls::Error),
    /// The public URL names no host.
    PublicUrl(String),
}

impl std::fmt::Display for FleetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keys(e) => write!(f, "{e}"),
            Self::Tls(e) => write!(f, "the peer channel's TLS configuration: {e}"),
            Self::PublicUrl(url) => write!(f, "the public URL `{url}` names no host"),
        }
    }
}

impl std::error::Error for FleetError {}

/// A node's part in its fleet: the peers, the channel to them, and what it
/// knows of their health. Shared by every endpoint of the process.
pub struct Fleet {
    config: FleetConfig,
    pub(crate) keys: PeerKeys,
    clients: Clients,
    health: Health,
    /// The public host (and port), as the transport checks `Host` against.
    pub(crate) public_host: String,
    pub(crate) timing: Timing,
    metrics: OnceLock<FleetMetrics>,
    /// The process's upload store, once the fleet is joined: its copies are
    /// received there, and what its uploads' holders say is noted there.
    uploads: OnceLock<imcp2_core::deploy::Uploads>,
    /// The process's deploys and their results, once the fleet is joined:
    /// the results of an upload's deploys go with it when it is handed back,
    /// and the ones another node hands over are taken in there.
    jobs: OnceLock<imcp2_core::deploy::Jobs>,
    /// The `taken` repeated for each deploy with copies running here, by key.
    refreshing: std::sync::Mutex<HashMap<String, CancellationToken>>,
    /// For each of those deploys, the holders that could still deploy the
    /// upload themselves: the ones this node must be able to tell that its
    /// deploy runs, or end it ([`Self::unwatch`] takes one out).
    watched: std::sync::Mutex<HashMap<String, Arc<std::sync::Mutex<copies::Watched>>>>,
    /// The deploys other nodes run, by session, as their `taken` said: each
    /// node's run of each upload on its own, so that a late `taken` from one
    /// cannot hide another's.
    runners: std::sync::Mutex<HashMap<String, Vec<copies::Runner>>>,
    /// The messages to other holders still being sent, for [`Self::flush`].
    sending: copies::Sending,
    /// Whether the waiting uploads have been handed back (at the stop).
    handed_back: std::sync::atomic::AtomicBool,
    /// Stops a deploy call kept on this node, by session and request id, for
    /// the node relaying it (see [`Self::stop_call`]); set when the process's
    /// deploy state joins the fleet.
    call_stopper: OnceLock<CallStopper>,
    /// Tests only: every request this node sends fails, as from a node cut
    /// off from the peer channel both ways (see [`Self::isolate`]).
    #[cfg(test)]
    isolated: std::sync::atomic::AtomicBool,
}

/// Stops a deploy call by session and request id (its JSON text), for its
/// client or not (see [`StopCall`]), and says whether one was kept.
pub(crate) type CallStopper = Arc<dyn Fn(&str, &str, bool) -> bool + Send + Sync>;

/// A peer's stop of a deploy call it relays: `POST /peer/v1/calls/stop`.
#[derive(serde::Serialize, serde::Deserialize)]
struct StopCall {
    session: String,
    request: String,
    /// The client cancelled the call. Otherwise the relaying node is
    /// stopping, and the upload is handed back to its copies when the
    /// deploy ends, rather than used up.
    #[serde(default)]
    by_client: bool,
}

impl std::fmt::Debug for Fleet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fleet").field("own", &self.config.own).finish_non_exhaustive()
    }
}

impl Fleet {
    /// This node's part in the fleet `config` describes, with the channel's
    /// keys derived from `shared`'s keyring and judged against its key checks.
    /// `public_url` is the servers' public URL, whose host the peer listener
    /// gives forwarded requests.
    pub fn new(
        config: FleetConfig,
        shared: &SharedSessions,
        public_url: &str,
    ) -> Result<Arc<Self>, FleetError> {
        let keys = shared.peer_keys(&config.own, &config.names()).map_err(FleetError::Keys)?;
        Self::with_keys(config, keys, public_url, Timing::default())
    }

    pub(crate) fn with_keys(
        config: FleetConfig,
        keys: PeerKeys,
        public_url: &str,
        timing: Timing,
    ) -> Result<Arc<Self>, FleetError> {
        // The same origin the servers serve under: they accept a bare host,
        // an uppercase scheme or a stray path, and so does the fleet.
        let url = url::Url::parse(&crate::normalize_public_url(public_url))
            .map_err(|_| FleetError::PublicUrl(public_url.to_string()))?;
        let host = url.host_str().ok_or_else(|| FleetError::PublicUrl(public_url.to_string()))?;
        let public_host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let mut clients = HashMap::new();
        for peer in config.peers.iter().filter(|p| p.name != config.own) {
            let client = PeerClient::new(peer.clone(), &keys).map_err(FleetError::Tls)?;
            clients.insert(peer.name.clone(), Arc::new(client));
        }
        Ok(Arc::new(Self {
            health: Health::new(timing.down_for),
            config,
            keys,
            clients,
            public_host,
            timing,
            metrics: OnceLock::new(),
            uploads: OnceLock::new(),
            jobs: OnceLock::new(),
            refreshing: std::sync::Mutex::default(),
            watched: std::sync::Mutex::default(),
            runners: std::sync::Mutex::default(),
            sending: copies::Sending::default(),
            handed_back: std::sync::atomic::AtomicBool::new(false),
            call_stopper: OnceLock::new(),
            #[cfg(test)]
            isolated: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Tests only: fail every request this node sends from now on, as a node
    /// whose outbound peer connections are cut fails them.
    #[cfg(test)]
    pub(crate) fn isolate(&self) {
        self.isolated.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// This node's name.
    pub fn own(&self) -> &str {
        &self.config.own
    }

    /// The fleet's settings.
    pub fn config(&self) -> &FleetConfig {
        &self.config
    }

    /// Whether `name` is a node of the fleet.
    pub(crate) fn is_node(&self, name: &str) -> bool {
        self.config.peers.iter().any(|p| p.name == name)
    }

    /// Every node, by its rendezvous score for session `sid`, highest first:
    /// `SHA-256("imcp2/deploy-home/v1\0" ‖ sid ‖ "\0" ‖ name)`. Every node
    /// computes the same order from the same list, and adding or removing a
    /// node moves only the sessions whose first it is or was.
    pub(crate) fn ranked(&self, sid: &str) -> Vec<String> {
        let mut scored: Vec<([u8; 32], &str)> = self
            .config
            .peers
            .iter()
            .map(|p| {
                let score = Sha256::new()
                    .chain_update(HOME_LABEL)
                    .chain_update(sid.as_bytes())
                    .chain_update(b"\0")
                    .chain_update(p.name.as_bytes())
                    .finalize();
                (score.into(), p.name.as_str())
            })
            .collect();
        scored.sort_by(|a, b| b.cmp(a));
        scored.into_iter().map(|(_, name)| name.to_string()).collect()
    }

    /// The nodes to mint a ticket for `sid` on, in order: the ranking, less
    /// the peers marked down. This node is never down to itself, so it is in
    /// the list.
    pub(crate) fn mint_candidates(&self, sid: &str) -> Vec<String> {
        self.ranked(sid).into_iter().filter(|name| !self.is_down(name)).collect()
    }

    /// Whether `name` is marked down now. This node never is.
    pub(crate) fn is_down(&self, name: &str) -> bool {
        name != self.own() && self.health.is_down(name)
    }

    /// The nodes of `names` in their order, those marked down last, unknown
    /// names and repeats left out: each node is tried once, however many
    /// times a client-sent id names it.
    pub(crate) fn in_order(&self, names: &[&str]) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let known = names.iter().filter(|name| self.is_node(name) && seen.insert(**name));
        let (up, down): (Vec<&&str>, Vec<&&str>) = known.partition(|name| !self.is_down(name));
        up.into_iter().chain(down).map(|name| name.to_string()).collect()
    }

    /// Forward a request to node `to`: the method, the mount and path, the
    /// headers that matter, and `body` as it comes; the response streams
    /// back as it comes, and dropping it drops the stream to the peer.
    pub(crate) async fn forward(
        &self,
        to: &str,
        route: Route,
        parts: &request::Parts,
        mount: &str,
        body: Body,
    ) -> Result<Response, PeerError> {
        self.forward_with(to, route, parts, mount, body, || true).await
    }

    /// [`Self::forward`], with a failure held against the peer only if
    /// `blame` says so when it comes (see [`Self::send_judged`]): the
    /// client's own body failing is not.
    pub(crate) async fn forward_with(
        &self,
        to: &str,
        route: Route,
        parts: &request::Parts,
        mount: &str,
        body: Body,
        blame: impl FnOnce() -> bool,
    ) -> Result<Response, PeerError> {
        // An upload keeps its path; every MCP hop goes to the endpoint
        // itself, which the router here takes at any sub-path but the peer
        // listener at the mount alone.
        let path = match (route, parts.uri.query()) {
            (Route::Upload, _) => {
                parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string()
            }
            (_, Some(query)) => format!("/?{query}"),
            (_, None) => "/".to_string(),
        };
        let uri = format!("{mount}{path}");
        let mut request = axum::http::Request::builder().method(parts.method.clone()).uri(uri);
        let headers = request.headers_mut().expect("a request under construction");
        copy_headers(&parts.headers, headers, &FORWARDED_HEADERS);
        if route == Route::Upload {
            return self.forward_upload(to, request, body, blame).await;
        }
        let request = request.body(body).map_err(|e| PeerError::Connection(e.to_string()))?;
        let mut held = true;
        let head = Some(self.timing.head);
        let sent = self
            .send_judged(to, request, head, || {
                held = blame();
                held
            })
            .await;
        self.answered(to, route, sent, held)
    }

    /// Forward an upload: its answer comes once its body has arrived, so the
    /// wait for its head starts when the body ends here. A home answers once
    /// it has extracted the last bytes and its copies have committed, within
    /// [`Timing::commit_wait`]; it is given that and a head timeout more. A
    /// node that takes the body and never answers fails the forward then,
    /// held against it, as any request it does not answer is.
    ///
    /// Before the body ends, the node is held to the store's own limits: a
    /// node that stops taking the body (HTTP/2 flow control then stops
    /// reading it here) fails the forward once no byte has gone to it for
    /// [`Timing::upload_idle`] and a head timeout more, and the whole forward
    /// may take [`Timing::upload_time`] and the answer's wait. A client that
    /// stops sending is the node's to give up on, at its own idle limit, and
    /// it answers within the margin.
    async fn forward_upload(
        &self,
        to: &str,
        request: axum::http::request::Builder,
        body: Body,
        blame: impl FnOnce() -> bool,
    ) -> Result<Response, PeerError> {
        let ended = CancellationToken::new();
        let ending = ended.clone();
        let (progress, mut progressed) = tokio::sync::watch::channel(());
        let body = Body::from_stream(futures_util::StreamExt::chain(
            futures_util::StreamExt::inspect(body.into_data_stream(), move |_| {
                let _ = progress.send(());
            }),
            futures_util::stream::iter(std::iter::from_fn(move || {
                ending.cancel();
                None::<Result<axum::body::Bytes, axum::Error>>
            })),
        ));
        let request = request.body(body).map_err(|e| PeerError::Connection(e.to_string()))?;
        let wait = self.timing.commit_wait + self.timing.head;
        let answer_by = async {
            ended.cancelled().await;
            tokio::time::sleep(wait).await;
        };
        let idle = self.timing.upload_idle + self.timing.head;
        let stalled = async {
            loop {
                tokio::select! {
                    () = ended.cancelled() => std::future::pending::<()>().await,
                    moved = tokio::time::timeout(idle, progressed.changed()) => match moved {
                        Ok(Ok(())) => {}
                        // The body was dropped: the send has ended, or is ending.
                        Ok(Err(_)) => std::future::pending::<()>().await,
                        Err(_) => return,
                    },
                }
            }
        };
        let total = self.timing.upload_time + wait;
        let mut held = true;
        // The answer is a small JSON body, read whole within these deadlines:
        // a node that sends its head and stalls the rest is given up on as
        // one that sends nothing is, and the relay's own stop covers it too.
        let answered = async {
            let response = self.send_judged(to, request, None, || {
                held = blame();
                held
            });
            let (parts, body) = response.await?.into_parts();
            match axum::body::to_bytes(body, ANSWER_LIMIT).await {
                Ok(bytes) => Ok(Response::from_parts(parts, Body::from(bytes))),
                Err(e) => Err(self.unanswered(to, format!("its answer broke off: {e}"))),
            }
        };
        let sent = tokio::select! {
            sent = answered => sent,
            () = answer_by => Err(self.unanswered(to, format!(
                "no answer within {}s of the body's end",
                wait.as_secs()
            ))),
            () = stalled => Err(self.unanswered(to, format!(
                "it took no byte of the body for {}s",
                idle.as_secs()
            ))),
            () = tokio::time::sleep(total) => Err(self.unanswered(to, format!(
                "no answer within {}s",
                total.as_secs()
            ))),
        };
        self.answered(to, Route::Upload, sent, held)
    }

    /// Hold a forward that `to` did not answer in time against it.
    fn unanswered(&self, to: &str, why: String) -> PeerError {
        self.health.failed(to);
        self.count_failure("connection");
        PeerError::Connection(why)
    }

    /// Count a forward's outcome, and log one that failed. A failure not
    /// `held` against the peer (the client's own body failed) is neither
    /// counted nor warned of: it says nothing about the fleet.
    fn answered(
        &self,
        to: &str,
        route: Route,
        sent: Result<Response, PeerError>,
        held: bool,
    ) -> Result<Response, PeerError> {
        match sent {
            Ok(response) => {
                let refused = response.status() == StatusCode::MISDIRECTED_REQUEST;
                self.count_forward(route, if refused { "refused" } else { "answered" });
                Ok(response)
            }
            Err(e) if held => {
                tracing::warn!(peer = to, route = route.label(), error = %e, "forward failed");
                self.count_forward(route, "unreachable");
                Err(e)
            }
            Err(e) => {
                tracing::debug!(
                    peer = to,
                    route = route.label(),
                    error = %e,
                    "forward ended by the client's body"
                );
                Err(e)
            }
        }
    }

    /// Send `request` (its URI a path alone) to node `to`, waiting at most
    /// `head` for the response head when given; the peer's health follows.
    pub(crate) async fn send(
        &self,
        to: &str,
        request: axum::http::Request<Body>,
        head: Option<Duration>,
    ) -> Result<Response, PeerError> {
        self.send_judged(to, request, head, || true).await
    }

    /// [`Self::send`], with a failure held against the peer only if `blame`
    /// says so when it comes: a request whose body this node cut off itself
    /// fails through no fault of the peer's.
    pub(crate) async fn send_judged(
        &self,
        to: &str,
        request: axum::http::Request<Body>,
        head: Option<Duration>,
        blame: impl FnOnce() -> bool,
    ) -> Result<Response, PeerError> {
        let Some(client) = self.clients.get(to) else {
            return Err(PeerError::Connect(format!("`{to}` is not a peer")));
        };
        #[cfg(test)]
        if self.isolated.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PeerError::Connect(format!("cut off from `{to}`")));
        }
        let (mut parts, body) = request.into_parts();
        if parts.uri.authority().is_none() {
            let path = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            parts.uri = format!("{}{path}", client.origin())
                .parse()
                .map_err(|e: axum::http::uri::InvalidUri| PeerError::Connection(e.to_string()))?;
        }
        let request = axum::http::Request::from_parts(parts, body);
        match client.send(&self.keys, &self.timing, request, head).await {
            Ok(response) => {
                self.health.succeeded(to);
                let (mut parts, body) = response.into_parts();
                for name in &HOP_BY_HOP {
                    parts.headers.remove(name);
                }
                Ok(Response::from_parts(parts, Body::new(body)))
            }
            Err(e) if blame() => {
                self.health.failed(to);
                self.count_failure(e.reason());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Send a cancellation to every other node, and forget it: each stops
    /// the call it names if it runs it there. A node marked down is sent it
    /// too: the mark says only that a request to it failed lately, not that
    /// it has stopped the deploys it runs for its own clients, and each send
    /// is bounded on its own.
    pub(crate) fn broadcast_cancel(
        self: &Arc<Self>,
        parts: &request::Parts,
        mount: &str,
        bytes: axum::body::Bytes,
    ) {
        for name in self.clients.keys() {
            let (fleet, name, mount, bytes) =
                (self.clone(), name.clone(), mount.to_string(), bytes.clone());
            let copy = copy_head(parts);
            tokio::spawn(async move {
                let _ = fleet.forward(&name, Route::Cancel, &copy, &mount, Body::from(bytes)).await;
            });
        }
    }

    /// The fleet's own routes on the peer listener: `GET /peer/v1/health`,
    /// `POST /peer/v1/calls/stop`, and the copies' (`/peer/v1/replicas/…`,
    /// see [`copies`]).
    pub fn routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route(&format!("{PEER_PATH_PREFIX}health"), get(|| async { StatusCode::OK }))
            .route(&format!("{PEER_PATH_PREFIX}calls/stop"), post(stopped_call))
            .with_state(self.clone())
            .merge(copies::routes(self.clone()))
    }

    /// Stop deploy calls kept on this node with `stopper`, for the peers
    /// that relay them ([`Self::stop_call`]).
    pub(crate) fn stop_calls_with(&self, stopper: CallStopper) {
        let _ = self.call_stopper.set(stopper);
    }

    /// Stop the deploy call of `session` under `request` (the JSON text of
    /// its id) that `to` runs, as this node relays it: over the peer channel,
    /// which authenticates both nodes, so no bearer is needed (the client's
    /// may have been retired since). For the client's cancellation when
    /// `by_client`; otherwise this node is stopping, and `to` hands the
    /// upload back to its copies when the deploy ends. Says whether `to`
    /// confirmed it: it keeps the call only once it has checked its bearer.
    pub(crate) async fn stop_call(
        &self,
        to: &str,
        session: &str,
        request: &str,
        by_client: bool,
    ) -> bool {
        let body =
            StopCall { session: session.to_string(), request: request.to_string(), by_client };
        let request = axum::http::Request::post(format!("{PEER_PATH_PREFIX}calls/stop"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).expect("JSON")))
            .expect("a request");
        matches!(
            self.send(to, request, Some(self.timing.head)).await,
            Ok(response) if response.status().is_success()
        )
    }

    /// Serve `app` to the fleet's nodes on `listener` until `stop`: the peer
    /// listener. `mounts` are the MCP mounts `app` serves (`/mcp`, …), whose
    /// deploy hops pass the listener's guard along with [`Self::routes`].
    /// Returns once `stop` has come and the connections open then have
    /// finished their streams: await it (bounded) before the MCP services
    /// behind `app` are shut down, for the answers in those streams to go.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        app: Router,
        mounts: Vec<String>,
        stop: CancellationToken,
    ) {
        self.spawn_prober(stop.clone());
        listener::serve(self, listener, app, mounts, stop).await;
    }

    /// Probe the peers that are failing, every [`Timing::probe`], until
    /// `stop`: one that answers is up again, and one that does not has its
    /// failure kept current, which the fence reads.
    fn spawn_prober(self: &Arc<Self>, stop: CancellationToken) {
        let fleet = Arc::downgrade(self);
        let every = self.timing.probe;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(every) => {}
                }
                let Some(fleet) = fleet.upgrade() else { return };
                // All at once: one after another, a pass over many peers that
                // do not answer would take a connect timeout each, and could
                // outlast their down mark, so that they were tried again by
                // requests before the next pass.
                let probes = fleet.health.failing().into_iter().map(|name| {
                    let fleet = fleet.clone();
                    async move {
                        let probe = axum::http::Request::get(format!("{PEER_PATH_PREFIX}health"))
                            .body(Body::empty())
                            .expect("a probe");
                        let _ = fleet.send(&name, probe, Some(fleet.timing.connect)).await;
                    }
                });
                futures_util::future::join_all(probes).await;
            }
        });
    }

    /// Count forwards and peer failures in `metrics` from now on.
    pub(crate) fn report_to(&self, metrics: FleetMetrics) {
        let _ = self.metrics.set(metrics);
    }

    fn count_forward(&self, route: Route, outcome: &str) {
        if let Some(metrics) = self.metrics.get() {
            metrics.forwarded(route, outcome);
        }
    }

    pub(crate) fn count_failure(&self, reason: &str) {
        if let Some(metrics) = self.metrics.get() {
            metrics.peer_failure(reason);
        }
    }

    /// The other nodes not marked down now.
    pub(crate) fn peers_up(&self) -> usize {
        self.clients.keys().filter(|name| !self.is_down(name)).count()
    }
}

/// `POST /peer/v1/calls/stop`: a relaying peer stops a deploy call kept here.
async fn stopped_call(
    axum::extract::State(fleet): axum::extract::State<Arc<Fleet>>,
    axum::Json(stop): axum::Json<StopCall>,
) -> Response {
    let stopper = fleet.call_stopper.get();
    let found =
        stopper.is_some_and(|stop_call| stop_call(&stop.session, &stop.request, stop.by_client));
    if found { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }.into_response()
}

/// A copy of the head of a request: its method, URI and headers.
pub(crate) fn copy_head(parts: &request::Parts) -> request::Parts {
    let mut copy = axum::http::Request::builder()
        .method(parts.method.clone())
        .uri(parts.uri.clone())
        .body(())
        .expect("a copy of a request head")
        .into_parts()
        .0;
    copy.headers = parts.headers.clone();
    copy
}

/// Copy the headers named in `names` from `from` to `to`.
fn copy_headers(from: &HeaderMap, to: &mut HeaderMap, names: &[HeaderName]) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

/// The answer to a hop that names a node the fleet cannot reach now.
pub(crate) fn unavailable(what: &str) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, what.to_string()).into_response()
}

#[cfg(test)]
mod tests;
