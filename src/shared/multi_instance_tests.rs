//! The multi-instance suite (design record §11, "Multi-instance"; test builds only): one
//! deployment of four interchangeable nodes behind a non-sticky load
//! balancer, driven through their real routers.
//!
//! Each node is an [`McpServer`] built with
//! `McpServer::with_shared_sessions_and_registrar` over its own
//! [`SharedSessions`], which calls one in-process [`MemoryCanister`] as the
//! node's own principal. Every node builds its server from the same
//! [`McpConfig`] (one II, one public URL, one mount path), so all of them
//! serve one namespace, as the nodes of one deployment do; a deployment may
//! also run a second instance on every node (another II and mount, so another
//! namespace) from the same engine, as the staging binary serves prod and
//! beta. The nodes share:
//!
//! - one [`MockClock`], which starts at wall time and only moves forward (the
//!   canister executes at its time too);
//! - one stand-in for Internet Identity, a [`StubRegistrar`]: II-signed chains
//!   cannot be produced in a test, so the stub accepts the chains it is told to,
//!   grants relative to the mock clock, and counts and remembers what it
//!   registers;
//! - one pacer, [`SuitePacer`].
//!
//! The tests play every other party:
//!
//! - **the MCP client**: discovery, dynamic registration, PKCE, `state`, the
//!   checks of the authorization response, the token request, and
//!   `tools/list` on `/mcp`;
//! - **its browser**: a cookie jar per sign-in ([`Browser`]);
//! - **Internet Identity**: the callback allow-list check, and the consent,
//!   delivered through the pinned callback page as a registration delegation
//!   to the link's key ([`Deployment::consent`]);
//! - **the load balancer**: each request names the node it lands on;
//! - **the operator and the canister's timer**: admin methods, `tick`,
//!   snapshots;
//! - **the network**: outages, lost replies, lying replicas.
//!
//! No node runs its sync loop. A test calls the engine's steps (`poll_once`,
//! `replicated_fetch`, `flush_touches`, `round`) where the scenario says the
//! loop would have run them, so every test is deterministic.
//!
//! Each [`MemoryCanister`] costs about 100 MiB, and so does each snapshot or
//! frozen query view, so each test builds one canister and takes at most one
//! copy of it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::Engine as _;
use candid::Principal;
use imcp2_core::identities::IiInstance;
use imcp2_session_api::{
    idle_deadline, touch_granularity, Change, ConfigPatch, Lookup, Match, PurgeFilter, Tombstone,
};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use tower::ServiceExt;

use super::backend::{method, Backend, ReadMode};
use super::clock::{Clock, MockClock};
use super::codec::{CodePayload, TokenPayload};
use super::exchange::{ManualPacer, Pacer};
use super::keys::{self, SealingKeys};
use super::memory_canister::{test_principal, MemoryCanister, QueryReply};
use super::metrics::CallMode;
use super::registrar::{Registrar, StubRegistrar};
use super::resolve::Resolution;
use super::seal::{Nonce, Purpose};
use super::sessions::{SharedSessions, SharedSessionsConfig};
use super::sync::FetchReport;
use super::test_support::{gather, metric_value, test_agent, test_ns, ISSUER};
use super::test_vectors;
use crate::{McpConfig, McpServer};

/// The deployment's public origin.
pub(crate) const PUBLIC_URL: &str = "https://mcp.shared.test";
/// The `Host` the load balancer forwards: the MCP transport's DNS-rebinding
/// check admits only it (and loopback).
pub(crate) const HOST: &str = "mcp.shared.test";
/// The redirect every test client registers (on the hosted allow-list).
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";

/// One MCP server instance of the deployment: its II and its mount path.
/// Every node runs [`PROD`], and with [`Spec::beta`] also [`BETA`], both from
/// the node's one engine, as the staging binary serves them.
pub(crate) struct Mount {
    /// The instance label.
    name: &'static str,
    /// Where the server's MCP router is nested.
    pub(crate) path: &'static str,
    /// Where its II's connect links point.
    ii_url: &'static str,
    /// Its II canister.
    ii_canister: [u8; 10],
}

/// The instance most tests use. With [`PUBLIC_URL`] its issuer is
/// [`ISSUER`], so its namespace is [`test_ns`].
pub(crate) const PROD: Mount = Mount {
    name: "test",
    path: "/mcp",
    ii_url: "https://ii.test",
    ii_canister: test_vectors::II_CANISTER,
};

/// A second instance: another II and another mount, so another namespace.
const BETA: Mount = Mount {
    name: "beta-test",
    path: "/mcp-beta",
    ii_url: "https://beta.ii.test",
    ii_canister: [0, 0, 0, 0, 0, 0, 0, 8, 1, 1],
};

impl Mount {
    /// The authorization server's issuer, which is also the resource.
    fn issuer(&self) -> String {
        format!("{PUBLIC_URL}{}", self.path)
    }

    /// The namespace its sessions live in.
    fn ns(&self) -> [u8; 16] {
        keys::ns(&self.ii_canister, &self.issuer())
    }

    /// Its Internet Identity.
    fn instance(&self) -> IiInstance {
        IiInstance {
            name: self.name,
            ii_url: self.ii_url.into(),
            ii_canister: Principal::from_slice(&self.ii_canister),
        }
    }

    /// The configuration a node builds this instance's server from, over the
    /// node's state directory `dir`: one II, one public URL, one mount path,
    /// so one namespace.
    fn config(&self, dir: &std::path::Path) -> McpConfig {
        self.config_at(dir, None)
    }

    /// [`Self::config`], its agent calling the IC at `ic_url` when given.
    fn config_at(&self, dir: &std::path::Path, ic_url: Option<&str>) -> McpConfig {
        let agent = match ic_url {
            Some(url) => crate::Agent::builder().with_url(url).build().expect("an agent"),
            None => test_agent(),
        };
        McpConfig {
            agent,
            instance: self.instance(),
            public_url: PUBLIC_URL.into(),
            mcp_path: self.path.into(),
            state_dir: dir.to_path_buf(),
            require_resource: true,
            cimd_enabled: false,
            deploy: Default::default(),
        }
    }
}

/// The nodes, by index.
pub(crate) const NODES: usize = 4;
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;

const SEC: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3_600);
/// What every "temporarily unavailable" answer asks the client to wait.
const RETRY_AFTER: Duration = Duration::from_secs(5);

// ---- The pacer ---------------------------------------------------------------

/// The longest pause [`SuitePacer`] ends by itself: the longest pause between
/// two `put_session` attempts. The token exchange's deadline (8 s after the
/// exchange starts, so at least 6 s ahead when its last attempt starts) stays
/// beyond it.
const AUTO_PAUSE: Duration = Duration::from_secs(4);

/// The pacer every node shares (tokio's paused time is not available here).
///
/// A pause of at most [`AUTO_PAUSE`] ends at once and moves the shared clock
/// to its end, as time passes while a client waits for its answer: put
/// retries, read-through pauses and the exchange's retry offsets run without
/// the test's help. A longer sleep, which is only ever the token exchange's
/// deadline raced against each attempt, ends only when the test moves time
/// with [`Deployment::advance`]: a pacer that ended it at once would cut every
/// exchange short before the canister's thread had answered (see
/// `test_support`'s module docs).
///
/// Every node shares the one clock, so pauses ended for one request move time
/// for the others too: a test that runs a token exchange concurrently with
/// requests that pause (put retries, read-through pauses) must keep their
/// pauses well short of the exchange's deadline, or the exchange may find its
/// deadline within reach and end it.
struct SuitePacer(ManualPacer);

impl Pacer for SuitePacer {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    fn sleep_until(&self, at: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let ahead = at.saturating_sub(self.0.elapsed());
        if !ahead.is_zero() && ahead <= AUTO_PAUSE {
            self.0.advance(ahead);
        }
        self.0.sleep_until(at)
    }
}

// ---- The deployment ----------------------------------------------------------

/// How to build a [`Deployment`].
pub(crate) struct Spec {
    /// The cap of every server's session cache.
    pub(crate) adopted_cap: usize,
    /// A keyring for some nodes (by index) instead of the fleet's.
    pub(crate) node_keys: Vec<(usize, SealingKeys)>,
    /// Whether every node also serves [`BETA`].
    pub(crate) beta: bool,
    /// Where the servers call the IC (Internet Identity, and a deploy's
    /// calls), when not at the default address nothing listens on.
    pub(crate) ic_url: Option<String>,
    /// What every server is told of its deploy tools.
    pub(crate) deploy: crate::deploy::DeployConfig,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            adopted_cap: 1_000,
            node_keys: Vec::new(),
            beta: false,
            ic_url: None,
            deploy: Default::default(),
        }
    }
}

/// One node: a process with its engine and its servers.
pub(crate) struct Node {
    /// The identity it calls the canister as.
    principal: Principal,
    keys: SealingKeys,
    pub(crate) shared: SharedSessions,
    /// The [`PROD`] server.
    pub(crate) server: McpServer,
    /// The [`BETA`] server, with [`Spec::beta`].
    beta: Option<McpServer>,
    /// The servers' routers, composed as the binary serves them.
    pub(crate) app: Router,
    /// The process's state directory, of its own as on every host (a server
    /// locks the one it runs over). A restart gets a fresh one: shared mode
    /// keeps nothing there that a restart would need. Or the one it had
    /// ([`Deployment::restart_keeping`]), for what a node that shares its
    /// deploys does keep there: its uploads, and its deploys' records.
    _state: tempfile::TempDir,
}

impl Node {
    /// The startup the sync loop does first: the key checks, then the full
    /// replicated fetch of the change feed.
    pub(crate) async fn start(&self) {
        let engine = self.shared.inner();
        engine.fetch_key_checks().await.expect("startup: the key checks");
        engine.replicated_fetch().await.expect("startup: the replicated fetch");
    }

    /// One poll of the feed (a free query), as the loop runs every second.
    async fn poll(&self) {
        self.shared.inner().poll_once().await.expect("a poll");
    }

    /// One replicated fetch of the feed.
    async fn fetch(&self) -> FetchReport {
        self.shared.inner().replicated_fetch().await.expect("a replicated fetch")
    }

    /// The server of `mount`.
    fn server(&self, mount: &Mount) -> &McpServer {
        if mount.path == BETA.path {
            self.beta.as_ref().expect("a node serving beta")
        } else {
            &self.server
        }
    }

    /// Whether the [`PROD`] server holds the session `sid` opened in its
    /// cache.
    async fn holds(&self, sid: &str) -> bool {
        self.holds_on(&PROD, sid).await
    }

    /// Whether the server of `mount` holds the session `sid` opened.
    async fn holds_on(&self, mount: &Mount, sid: &str) -> bool {
        self.server(mount).identities.grant_expiration_ns(sid).await.is_some()
    }

    /// The sessions this node opened into its server's cache, as the engine's
    /// adopted index and the cache's own gauge count them.
    async fn opened(&self) -> (usize, usize) {
        (self.shared.status().adopted_sessions, self.server.session_gauges().await.live)
    }
}

/// Four nodes over one canister, one clock, one II and one pacer. See the
/// [module docs](self).
pub(crate) struct Deployment {
    clock: MockClock,
    canister: MemoryCanister,
    pacer: Arc<SuitePacer>,
    /// Internet Identity (both instances'; the stub cannot tell them apart).
    ii: Arc<StubRegistrar>,
    adopted_cap: usize,
    beta: bool,
    ic_url: Option<String>,
    deploy: crate::deploy::DeployConfig,
    pub(crate) nodes: Vec<Node>,
}

impl Deployment {
    /// The deployment `spec` describes, its nodes not started: the canister
    /// authorizes every node and publishes the key checks of the fleet's
    /// keyring (`1:K1,2:K2`).
    fn new(spec: Spec) -> Self {
        assert_eq!((PROD.issuer(), PROD.ns()), (ISSUER.to_string(), test_ns()));
        let clock = MockClock::new();
        let fleet_keys = test_vectors::keys();
        let principals: Vec<Principal> = (0..NODES).map(principal_of).collect();
        let canister = MemoryCanister::for_nodes(&clock, &principals, &fleet_keys);
        let pacer = Arc::new(SuitePacer(ManualPacer::new(clock.clone())));
        let ii = Arc::new(StubRegistrar::new(Arc::new(clock.clone())));
        let mut deployment = Self {
            clock,
            canister,
            pacer,
            ii,
            adopted_cap: spec.adopted_cap,
            beta: spec.beta,
            ic_url: spec.ic_url,
            deploy: spec.deploy,
            nodes: Vec::new(),
        };
        for i in 0..NODES {
            let keys = spec
                .node_keys
                .iter()
                .find(|(node, _)| *node == i)
                .map_or_else(|| fleet_keys.clone(), |(_, keys)| keys.clone());
            let node = deployment.build_node(i, keys);
            deployment.nodes.push(node);
        }
        deployment
    }

    /// [`Self::new`], every node started.
    pub(crate) async fn started(spec: Spec) -> Self {
        let deployment = Self::new(spec);
        for node in &deployment.nodes {
            node.start().await;
        }
        deployment
    }

    /// Node `i` as its process starts: an engine with nothing in memory, and
    /// its servers attached to it.
    fn build_node(&self, i: usize, keys: SealingKeys) -> Node {
        let state = tempfile::tempdir().expect("a state directory");
        self.build_node_over(i, keys, state)
            .unwrap_or_else(|(_, e)| panic!("the server builds: {e}"))
    }

    /// [`Self::build_node`], over the state directory `state`: handed back
    /// with the error if the server does not build, which is how a directory
    /// another process still holds shows.
    fn build_node_over(
        &self,
        i: usize,
        keys: SealingKeys,
        state: tempfile::TempDir,
    ) -> Result<Node, (tempfile::TempDir, std::io::Error)> {
        let principal = principal_of(i);
        let mut cfg = SharedSessionsConfig::new(test_agent(), test_principal(0xCA), keys.clone());
        cfg.adopted_cap = self.adopted_cap;
        let pacer: Arc<dyn Pacer> = self.pacer.clone();
        let shared = SharedSessions::with_backend(
            cfg,
            Backend::memory(&self.canister, principal),
            Arc::new(self.clock.clone()),
            pacer,
        );
        // Built as the binary builds them: production on the engine, and
        // beta, when served, as its sibling.
        let mut config = PROD.config_at(state.path(), self.ic_url.as_deref());
        config.deploy = self.deploy.clone();
        let built = McpServer::with_shared_sessions_and_registrar(
            config,
            &shared,
            Registrar::Stub(self.ii.clone()),
        );
        let server = match built {
            Ok(server) => server,
            Err(e) => return Err((state, e)),
        };
        let beta = self.beta.then(|| server.sibling(BETA.instance(), BETA.path));
        let app = match &beta {
            Some(beta) => app(&[&server, beta]),
            None => app(&[&server]),
        };
        Ok(Node { principal, keys, shared, server, beta, app, _state: state })
    }

    /// Restart node `i` over the state directory it had: its server shuts
    /// down, its process goes with everything it held in memory, and a new
    /// one starts on the same identity and keyring over what the old one
    /// left on disk (not started either). A directory is one process's at a
    /// time, so this waits for whatever of the old one still holds it to
    /// let go, as the old process's exit would: its caller drops what it
    /// holds of the node first.
    pub(crate) async fn restart_keeping(&mut self, i: usize) {
        self.nodes[i].server.shutdown();
        if let Some(beta) = &self.nodes[i].beta {
            beta.shutdown();
        }
        let Node { keys, _state: mut state, .. } = self.nodes.remove(i);
        let started = std::time::Instant::now();
        let fresh = loop {
            match self.build_node_over(i, keys.clone(), state) {
                Ok(node) => break node,
                Err((kept, e)) => {
                    assert!(
                        started.elapsed() < Duration::from_secs(20),
                        "the state directory of node {i} is still another process's: {e}"
                    );
                    state = kept;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        self.nodes.insert(i, fresh);
    }

    /// Restart node `i`: its server shuts down, its process goes with
    /// everything it held in memory, and a new one starts on the same
    /// identity and keyring, with nothing (not started either).
    pub(crate) fn restart(&mut self, i: usize) {
        self.restart_with(i, self.nodes[i].keys.clone());
    }

    /// [`Self::restart`], deploying the keyring `keys` to the node.
    fn restart_with(&mut self, i: usize, keys: SealingKeys) {
        self.nodes[i].server.shutdown();
        if let Some(beta) = &self.nodes[i].beta {
            beta.shutdown();
        }
        let fresh = self.build_node(i, keys);
        self.nodes[i] = fresh;
    }

    fn node(&self, i: usize) -> &Node {
        &self.nodes[i]
    }

    /// The session canister, for a test to stage what it answers.
    pub(crate) fn canister(&self) -> &MemoryCanister {
        &self.canister
    }

    /// Let `by` pass, waking whatever waits on the pacer.
    pub(crate) fn advance(&self, by: Duration) {
        self.pacer.0.advance(by);
    }

    /// `request`, as the load balancer forwards it to `node`.
    pub(crate) fn send(
        &self,
        node: usize,
        request: Request<Body>,
    ) -> impl Future<Output = Response> + Send + 'static {
        let app = self.nodes[node].app.clone();
        async move {
            match app.oneshot(request).await {
                Ok(resp) => resp,
                Err(never) => match never {},
            }
        }
    }

    async fn get_json(&self, node: usize, path: &str) -> (StatusCode, Value) {
        let resp = self.send(node, get(path)).await;
        (resp.status(), json(resp).await)
    }

    // ---- The MCP client's side ----

    /// [`Self::register_on`] [`PROD`].
    async fn register(&self, node: usize) -> Client {
        self.register_on(&PROD, node).await
    }

    /// What an MCP client of `mount` does first, on `node`: discovery (RFC
    /// 9728, then RFC 8414) and dynamic registration (RFC 7591), which in
    /// shared mode mints a self-describing client id and stores nothing.
    async fn register_on(&self, mount: &'static Mount, node: usize) -> Client {
        let issuer = mount.issuer();
        let (status, resource) = self
            .get_json(node, &format!("/.well-known/oauth-protected-resource{}", mount.path))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resource["resource"], issuer);
        assert_eq!(resource["authorization_servers"][0], issuer);
        let (status, metadata) = self
            .get_json(node, &format!("/.well-known/oauth-authorization-server{}", mount.path))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(metadata["issuer"], issuer);
        let endpoint = |name: &str| path_of(metadata[name].as_str().expect(name)).to_string();
        let body = json!({
            "client_name": "Multi-instance test client",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        });
        let request = Request::post(endpoint("registration_endpoint"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("a registration request");
        let resp = self.send(node, request).await;
        assert_eq!(resp.status(), StatusCode::CREATED, "registration on node {node}");
        let client_id = json(resp).await["client_id"].as_str().expect("a client_id").to_string();
        assert!(client_id.starts_with("imcp2_dcr1."), "{client_id}");
        Client::new(
            mount,
            client_id,
            endpoint("authorization_endpoint"),
            endpoint("token_endpoint"),
        )
    }

    /// `/oauth/authorize` on `node`, as `client`'s browser navigates to it:
    /// the II link it is sent on to, its connect cookie stored in `browser`.
    async fn authorize(&self, node: usize, client: &Client, browser: &mut Browser) -> IiLink {
        let resp = self.send(node, client.authorize_request()).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "authorize on node {node}");
        browser.store(&resp);
        IiLink::parse(client.mount, &header_of(&resp, header::LOCATION).expect("a Location"))
    }

    /// Internet Identity's side of the connect once the user consents: a
    /// two-hop registration delegation from the user's identity, through an
    /// intermediate key, to the link's registration key X, expiring with the
    /// requested ttl. II delivers it by sending the browser to the link's
    /// callback with the chain in the fragment, which the pinned page then
    /// posts to redeem ([`redeem_request`]). The signatures are placeholders:
    /// the stub registrar accepts any well-formed chain.
    fn consent(&self, link: &IiLink) -> String {
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&link.registration_key)
            .expect("the link's registration key");
        let expiration = self.clock.now_ns() + link.ttl_secs * 1_000_000_000;
        let hop = |pubkey: &[u8]| {
            json!({
                "delegation": { "pubkey": hex::encode(pubkey), "expiration": format!("{expiration:x}") },
                "signature": hex::encode([0x5a; 64]),
            })
        };
        json!({
            "delegations": [hop(&[0x44; 44]), hop(&x)],
            "publicKey": hex::encode([0x30; 62]),
        })
        .to_string()
    }

    /// The pinned callback page's POST to redeem on `node`, carrying the
    /// browser's cookies; what the answer sets is stored back.
    async fn redeem(
        &self,
        node: usize,
        browser: &mut Browser,
        link: &IiLink,
        delegation: &str,
    ) -> Response {
        let resp = self.send(node, redeem_request(browser, link, delegation)).await;
        browser.store(&resp);
        resp
    }

    /// `/oauth/token` on `node` for `code`, as `client` asks for it.
    async fn token(&self, node: usize, client: &Client, code: &str) -> Response {
        self.send(node, client.token_request(code, true)).await
    }

    /// `tools/list` on [`PROD`]'s `/mcp` at `node`, with `bearer`.
    async fn mcp(&self, node: usize, bearer: &str) -> Response {
        self.mcp_on(&PROD, node, bearer).await
    }

    /// `tools/list` on the MCP endpoint of `mount` at `node`, with `bearer`.
    async fn mcp_on(&self, mount: &Mount, node: usize, bearer: &str) -> Response {
        self.send(node, mcp_request(mount, bearer)).await
    }

    /// [`Self::pending_on`] [`PROD`].
    async fn pending(&self, authorize: usize, redeem: usize) -> Pending {
        self.pending_on(&PROD, authorize, redeem).await
    }

    /// A sign-in to `mount` up to its code: discovery, registration and
    /// authorize on `authorize`, II's consent, redeem on `redeem`.
    async fn pending_on(&self, mount: &'static Mount, authorize: usize, redeem: usize) -> Pending {
        let client = self.register_on(mount, authorize).await;
        let mut browser = Browser::default();
        let link = self.authorize(authorize, &client, &mut browser).await;
        let resp = self.redeem(redeem, &mut browser, &link, &self.consent(&link)).await;
        let code = code_from(&client, resp).await;
        Pending { client, code, sid: link.state }
    }

    /// [`Self::sign_in_on`] [`PROD`].
    pub(crate) async fn sign_in(&self, authorize: usize, redeem: usize, token: usize) -> Session {
        self.sign_in_on(&PROD, authorize, redeem, token).await
    }

    /// A whole sign-in to `mount`, each hop on the node named:
    /// [`Self::pending_on`], then the token request on `token`.
    async fn sign_in_on(
        &self,
        mount: &'static Mount,
        authorize: usize,
        redeem: usize,
        token: usize,
    ) -> Session {
        let pending = self.pending_on(mount, authorize, redeem).await;
        let token = access_token(self.token(token, &pending.client, &pending.code).await).await;
        Session { sid: pending.sid, token }
    }

    /// `tools/list` with `token` works on [`PROD`] on every node.
    async fn assert_served_everywhere(&self, token: &str, what: &str) {
        self.assert_served_everywhere_on(&PROD, token, what).await;
    }

    /// `tools/list` with `token` works on `mount` on every node.
    async fn assert_served_everywhere_on(&self, mount: &Mount, token: &str, what: &str) {
        for node in 0..NODES {
            let resp = self.mcp_on(mount, node, token).await;
            assert_served(resp, &format!("{what}, on node {node}")).await;
        }
    }

    /// `token` is refused with today's 401 on [`PROD`] on every node.
    async fn assert_refused_everywhere(&self, token: &str, what: &str) {
        self.assert_refused_everywhere_on(&PROD, token, what).await;
    }

    /// `token` is refused with today's 401 on `mount` on every node.
    async fn assert_refused_everywhere_on(&self, mount: &Mount, token: &str, what: &str) {
        for node in 0..NODES {
            let resp = self.mcp_on(mount, node, token).await;
            assert_reauthorize_on(mount, resp, &format!("{what}, on node {node}")).await;
        }
    }

    /// What every node has opened, in node order.
    async fn opened(&self) -> Vec<(usize, usize)> {
        let mut opened = Vec::new();
        for node in &self.nodes {
            opened.push(node.opened().await);
        }
        opened
    }
}

/// The principal of node `i` (1-based, so no node is the controller).
fn principal_of(i: usize) -> Principal {
    test_principal(u8::try_from(i + 1).expect("few nodes"))
}

/// A node's servers' routers, composed as the binary serves them: each
/// server's MCP router at its mount and its discovery documents, the first
/// (the default instance) also at the root, and the origin-global documents.
pub(crate) fn app(servers: &[&McpServer]) -> Router {
    let mut router = Router::new();
    for server in servers {
        router = router
            .nest_service(server.mcp_path(), server.mcp_router())
            .merge(server.well_known_router());
    }
    router
        .merge(servers[0].root_well_known_router())
        .merge(crate::auth_callbacks_router(servers))
        .merge(crate::ii_app_metadata_router())
}

// ---- The other parties -------------------------------------------------------

/// The cookie jar of the browser a sign-in runs in: `Set-Cookie` stores a
/// cookie by name with its path (`Max-Age=0` deletes it), and a request under
/// a cookie's path carries it back.
#[derive(Clone, Default)]
struct Browser {
    jar: HashMap<String, (String, String)>,
}

impl Browser {
    fn store(&mut self, resp: &Response) {
        for set_cookie in resp.headers().get_all(header::SET_COOKIE) {
            let text = set_cookie.to_str().expect("an ASCII Set-Cookie");
            let mut attributes = text.split(';').map(str::trim);
            let (name, value) =
                attributes.next().and_then(|pair| pair.split_once('=')).expect("name=value");
            let mut path = "/".to_string();
            let mut expired = false;
            for (key, val) in attributes.filter_map(|attribute| attribute.split_once('=')) {
                if key.eq_ignore_ascii_case("path") {
                    path = val.to_string();
                } else if key.eq_ignore_ascii_case("max-age") && val == "0" {
                    expired = true;
                }
            }
            if expired {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_string(), (value.to_string(), path));
            }
        }
    }

    /// The `Cookie` header of a request to `path`.
    fn cookies_for(&self, path: &str) -> Option<String> {
        let pairs: Vec<String> = self
            .jar
            .iter()
            .filter(|(_, (_, cookie_path))| path.starts_with(cookie_path.as_str()))
            .map(|(name, (value, _))| format!("{name}={value}"))
            .collect();
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.jar.get(name).map(|(value, _)| value.as_str())
    }
}

/// An MCP client's sign-in: the instance it connects to, its registration
/// (and the endpoints discovery gave it), and the PKCE verifier and `state`
/// of its authorization request.
#[derive(Clone)]
struct Client {
    mount: &'static Mount,
    client_id: String,
    authorization_endpoint: String,
    token_endpoint: String,
    verifier: String,
    state: String,
}

impl Client {
    fn new(
        mount: &'static Mount,
        client_id: String,
        authorization_endpoint: String,
        token_endpoint: String,
    ) -> Self {
        let verifier =
            format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let state = uuid::Uuid::new_v4().simple().to_string();
        Self { mount, client_id, authorization_endpoint, token_endpoint, verifier, state }
    }

    /// The S256 challenge of the verifier.
    fn challenge(&self) -> String {
        use sha2::Digest as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(self.verifier.as_bytes()))
    }

    /// The authorization request (RFC 6749 §4.1.1, with PKCE and RFC 8707's
    /// `resource`), as a browser navigates to it.
    fn authorize_request(&self) -> Request<Body> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", REDIRECT)
            .append_pair("state", &self.state)
            .append_pair("code_challenge", &self.challenge())
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &self.mount.issuer())
            .finish();
        Request::get(format!("{}?{query}", self.authorization_endpoint))
            .header(header::ACCEPT, "text/html")
            .body(Body::empty())
            .expect("an authorization request")
    }

    /// The token request for `code` (RFC 6749 §4.1.3), naming the client
    /// unless `with_client_id` is false.
    fn token_request(&self, code: &str, with_client_id: bool) -> Request<Body> {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code").append_pair("code", code);
        if with_client_id {
            form.append_pair("client_id", &self.client_id);
        }
        form.append_pair("code_verifier", &self.verifier)
            .append_pair("redirect_uri", REDIRECT)
            .append_pair("resource", &self.mount.issuer());
        Request::post(self.token_endpoint.as_str())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.finish()))
            .expect("a token request")
    }
}

/// The Internet Identity connect link authorize sends the browser to.
struct IiLink {
    callback: String,
    /// The connect's state (`sess-{uuid}`, the session's id).
    state: String,
    ttl_secs: u64,
    /// X's public key.
    registration_key: String,
}

impl IiLink {
    /// The link in `location`, which must point at the II of `mount`.
    fn parse(mount: &Mount, location: &str) -> Self {
        let fragment = location
            .strip_prefix(&format!("{}/mcp#", mount.ii_url))
            .unwrap_or_else(|| panic!("not an II connect link: {location}"));
        let params: HashMap<String, String> =
            url::form_urlencoded::parse(fragment.as_bytes()).into_owned().collect();
        let param = |name: &str| params.get(name).cloned().unwrap_or_else(|| panic!("{name}"));
        Self {
            callback: param("callback"),
            state: param("state"),
            ttl_secs: param("ttl").parse().expect("a ttl"),
            registration_key: param("registration_key"),
        }
    }
}

/// A sign-in that got its code.
struct Pending {
    client: Client,
    code: String,
    sid: String,
}

/// A signed-in client: its session and access token.
pub(crate) struct Session {
    pub(crate) sid: String,
    pub(crate) token: String,
}

/// The pinned callback page's POST of II's delivery to the redeem endpoint
/// beside it, with the cookies `browser` holds for that endpoint.
fn redeem_request(browser: &Browser, link: &IiLink, delegation: &str) -> Request<Body> {
    let page = path_of(&link.callback);
    let path = format!("{}/redeem", page.strip_suffix("/callback").expect("the pinned page"));
    let mut request = Request::post(path.as_str()).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookies) = browser.cookies_for(&path) {
        request = request.header(header::COOKIE, cookies);
    }
    request
        .body(Body::from(json!({ "state": link.state, "delegation": delegation }).to_string()))
        .expect("a redeem request")
}

/// A `tools/list` call on the MCP endpoint of `mount` with `bearer`, as a
/// streamable-HTTP client sends it.
fn mcp_request(mount: &Mount, bearer: &str) -> Request<Body> {
    Request::post(mount.path)
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#))
        .expect("an MCP request")
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).expect("a GET")
}

// ---- Reading answers ---------------------------------------------------------

pub(crate) async fn json(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.expect("a body");
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

pub(crate) async fn text(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.expect("a body");
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

fn header_of(resp: &Response, name: header::HeaderName) -> Option<String> {
    resp.headers().get(name).map(|value| value.to_str().expect("ASCII").to_string())
}

/// The query (or fragment) parameter `name` of `url`.
fn param(url: &str, name: &str) -> Option<String> {
    let (_, params) = url.split_once(['?', '#'])?;
    url::form_urlencoded::parse(params.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// The path of one of the deployment's absolute URLs.
fn path_of(url: &str) -> &str {
    url.strip_prefix(PUBLIC_URL).unwrap_or_else(|| panic!("not on the deployment: {url}"))
}

/// The redeem's answer, as the pinned page navigates to its redirect and the
/// client then checks the authorization response: its own `state`, and this
/// issuer (RFC 9207). The code.
async fn code_from(client: &Client, resp: Response) -> String {
    assert_eq!(resp.status(), StatusCode::OK, "redeem");
    let redirect = json(resp).await["redirect"].as_str().expect("a redirect").to_string();
    assert!(redirect.starts_with(&format!("{REDIRECT}?")), "{redirect}");
    assert_eq!(param(&redirect, "state").as_deref(), Some(client.state.as_str()));
    assert_eq!(param(&redirect, "iss"), Some(client.mount.issuer()));
    let code = param(&redirect, "code").expect("a code");
    assert!(code.starts_with("imcp2_ac1."), "{code}");
    code
}

/// The access token of a successful token response.
async fn access_token(resp: Response) -> String {
    assert_eq!(resp.status(), StatusCode::OK, "token");
    assert_eq!(header_of(&resp, header::CACHE_CONTROL).as_deref(), Some("no-store"));
    let body = json(resp).await;
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["expires_in"].as_u64().is_some_and(|ttl| ttl > 0), "{body}");
    let token = body["access_token"].as_str().expect("an access token").to_string();
    assert!(token.starts_with("imcp2_at1."), "{token}");
    token
}

/// The `(status, error, error_description)` of an OAuth error answer.
async fn oauth_error(resp: Response) -> (StatusCode, String, String) {
    let status = resp.status();
    let body = json(resp).await;
    let field = |name: &str| body[name].as_str().unwrap_or_default().to_string();
    (status, field("error"), field("error_description"))
}

/// The bearer gate let the request through, and the MCP endpoint listed its
/// tools.
async fn assert_served(resp: Response, what: &str) {
    assert_eq!(resp.status(), StatusCode::OK, "{what}");
    let body = json(resp).await;
    assert!(body["result"]["tools"].as_array().is_some_and(|tools| !tools.is_empty()), "{what}");
}

/// Today's 401: `invalid_token`, with the challenge that sends the client to
/// re-authorize.
async fn assert_reauthorize(resp: Response, what: &str) {
    assert_reauthorize_on(&PROD, resp, what).await;
}

/// [`assert_reauthorize`] for the server of `mount`, whose challenge points
/// at its own resource metadata.
async fn assert_reauthorize_on(mount: &Mount, resp: Response, what: &str) {
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{what}");
    assert!(resp.headers().get(header::RETRY_AFTER).is_none(), "{what}");
    let challenge = header_of(&resp, header::WWW_AUTHENTICATE).expect("a challenge");
    assert!(challenge.contains(r#"error="invalid_token""#), "{what}: {challenge}");
    let metadata = format!("{PUBLIC_URL}/.well-known/oauth-protected-resource{}", mount.path);
    assert!(
        challenge.contains(&format!(r#"resource_metadata="{metadata}""#)),
        "{what}: {challenge}"
    );
    assert_eq!(json(resp).await["error"], "invalid_token", "{what}");
}

/// A 503 asking the client to come back: `Retry-After`, and no
/// `WWW-Authenticate` (which would make an MCP client re-authorize).
fn assert_retry_later(resp: &Response, what: &str) {
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}");
    assert_eq!(header_of(resp, header::RETRY_AFTER).as_deref(), Some("5"), "{what}");
    assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none(), "{what}");
}

/// 16 random bytes.
fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("randomness");
    bytes
}

/// The principal of the session key whose public key II registered, in the
/// connect link's encoding.
fn principal_of_key(pubkey_b64: &str) -> String {
    let der = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(pubkey_b64)
        .expect("a registered key");
    Principal::self_authenticating(der).to_text()
}

// ---- The suite ---------------------------------------------------------------

// Plan §6 (i): register and authorize on A, II, redeem on B, token on C,
// `/mcp` on D. Register and authorize make no canister call; redeem registers
// S with II once and stores one record; the token step consumes it once; D,
// which has not seen the session yet, reads it through with one free query.
// After one poll, every node serves the token from its mirror with no call at
// all, and every node opened the very S II registered.
#[tokio::test]
async fn a_sign_in_hops_across_the_nodes_and_every_node_serves_it() {
    let d = Deployment::started(Spec::default()).await;
    let client = d.register(A).await;
    d.canister.reset_counters();

    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    assert_eq!(d.canister.total_calls(), 0, "register and authorize make no canister call");
    assert!(browser.cookie("__Host-mcp_connect.mcp").is_some_and(|c| c.starts_with("imcp2_cx1.")));
    assert!(!d.node(A).holds(&link.state).await, "authorize opens no session");
    assert_eq!(link.callback, format!("{ISSUER}/oauth/connect/callback"));

    // II checks the callback against the allow-list the origin serves (any
    // node answers), then sends the browser to the pinned page (any node),
    // which posts the delivery to redeem: on B.
    let (status, allowed) = d.get_json(D, "/.well-known/ii-auth-callbacks").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(allowed["callbacks"], json!([link.callback]));
    let page = d.send(C, get(path_of(&link.callback))).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(text(page).await.contains("/mcp/oauth/connect/redeem"));
    let resp = d.redeem(B, &mut browser, &link, &d.consent(&link)).await;
    let code = code_from(&client, resp).await;
    assert!(
        browser.cookie("__Host-mcp_connect.mcp").is_none(),
        "the cookie holding the secret is cleared"
    );
    assert_eq!(d.ii.register_calls(), 1);
    assert_eq!(d.canister.calls(method::PUT_SESSION, CallMode::Update), 1);
    assert!(d.node(B).holds(&link.state).await, "opened from the canister's record");

    let token = access_token(d.token(C, &client, &code).await).await;
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 1);

    // D has not seen the session: one free query reads it through.
    d.canister.reset_counters();
    assert_served(d.mcp(D, &token).await, "on D, read through").await;
    assert_eq!(d.canister.calls(method::GET_SESSIONS_NON_REPLICATED, CallMode::Query), 1);
    assert_eq!(d.canister.paid_calls(), 0);

    // After one poll, A and B hold it in their mirrors too (C has since the
    // token step, D since its read-through): no call on the hot path.
    d.node(A).poll().await;
    d.node(B).poll().await;
    d.canister.reset_counters();
    d.assert_served_everywhere(&token, "after one poll").await;
    assert_eq!(d.canister.total_calls(), 0, "no canister call to serve a mirrored session");

    // Every node opened the session key II registered, and nothing else.
    let registered = d.ii.registered();
    assert_eq!(registered.len(), 1);
    let principal = principal_of_key(&registered[0]);
    for node in &d.nodes {
        let opened = node.server.identities.session_principal(&link.state).await;
        assert_eq!(opened.as_deref(), Some(principal.as_str()));
    }
}

// The pinned page's POST reaches B, whose put is slow to answer; the browser
// (or a proxy) sends it again and it lands on C meanwhile. C finds the record
// B's put stored for this connect and skips II and the put: one II
// registration of S, one put. Both answer with a code; the page goes on with
// C's, the first back. The token on a third node is one logical exchange, and
// B, the redeem that lost, serves the session; its own code is refused, since
// the session's code was consumed under another exchange.
#[tokio::test]
async fn racing_redeems_on_two_nodes_register_and_store_the_session_once() {
    let d = Deployment::started(Spec::default()).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    let delegation = d.consent(&link);
    d.canister.reset_counters();

    let held = d.canister.hold_next_response(method::PUT_SESSION, CallMode::Update);
    let on_b = d.send(B, redeem_request(&browser, &link, &delegation));
    let on_c = async {
        held.executed().await;
        let resp = d.send(C, redeem_request(&browser, &link, &delegation)).await;
        held.release();
        resp
    };
    let (on_b, on_c) = tokio::join!(on_b, on_c);
    let lost = code_from(&client, on_b).await;
    let won = code_from(&client, on_c).await;
    assert_ne!(lost, won, "each node issued its own code");
    assert_eq!(d.ii.register_calls(), 1, "II registered S once");
    assert_eq!(d.canister.calls(method::PUT_SESSION, CallMode::Update), 1, "one put");
    let status = d.canister.status();
    assert_eq!((status.counters.opened, status.sessions), (1, 1));

    let token = access_token(d.token(D, &client, &won).await).await;
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 1, "one exchange");
    assert_served(d.mcp(B, &token).await, "on the redeem that lost").await;
    let (status, error, description) = oauth_error(d.token(A, &client, &lost).await).await;
    assert_eq!(
        (status, error.as_str(), description.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
    );
    d.assert_served_everywhere(&token, "the session").await;
}

// The same POST on two nodes at the same instant: neither sees the other's
// put, so each may register with II, but S derives from the connect, so II
// registers one key, the canister's puts (same `op_id`) store one record, and
// every node opens that session. One code is exchanged, once; the other is
// refused.
#[tokio::test]
async fn simultaneous_redeems_on_two_nodes_bind_one_session_key() {
    let d = Deployment::started(Spec::default()).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    let delegation = d.consent(&link);
    d.canister.reset_counters();

    let (on_b, on_c) = tokio::join!(
        d.send(B, redeem_request(&browser, &link, &delegation)),
        d.send(C, redeem_request(&browser, &link, &delegation)),
    );
    let first = code_from(&client, on_b).await;
    let second = code_from(&client, on_c).await;
    let registered = d.ii.registered();
    assert!((1..=2).contains(&registered.len()), "{registered:?}");
    assert!(registered.iter().all(|key| *key == registered[0]), "one session key at II");
    assert!(d.canister.calls(method::PUT_SESSION, CallMode::Update) <= 2);
    let status = d.canister.status();
    assert_eq!((status.counters.opened, status.sessions), (1, 1), "one record");

    let token = access_token(d.token(D, &client, &first).await).await;
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 1);
    let (status, error, _) = oauth_error(d.token(A, &client, &second).await).await;
    assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_grant"));
    d.assert_served_everywhere(&token, "the session").await;
    let principal = principal_of_key(&registered[0]);
    for node in &d.nodes {
        let opened = node.server.identities.session_principal(&link.state).await;
        assert_eq!(opened.as_deref(), Some(principal.as_str()));
    }
}

// A replayed redeem (the same consent and cookie): the node that ran it
// returns its redirect again with no call; another node finds the record the
// connect stored (one query, confirmed by one replicated read) and issues a
// second code without II or a put. Only one of the codes is ever exchanged. A forged chain is refused
// locally on every node, before any canister or II call, and leaves the
// genuine consent redeemable.
#[tokio::test]
async fn a_replayed_redeem_skips_ii_and_the_put_and_a_forged_chain_costs_nothing() {
    let d = Deployment::started(Spec::default()).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    let delegation = d.consent(&link);
    let replayer = browser.clone();
    let code = code_from(&client, d.redeem(B, &mut browser, &link, &delegation).await).await;
    assert_eq!(d.ii.register_calls(), 1);
    d.canister.reset_counters();

    let again = d.send(B, redeem_request(&replayer, &link, &delegation)).await;
    assert_eq!(code_from(&client, again).await, code, "the same redirect");
    assert_eq!(d.canister.total_calls(), 0);

    let elsewhere = d.send(C, redeem_request(&replayer, &link, &delegation)).await;
    let other = code_from(&client, elsewhere).await;
    assert_ne!(other, code, "a new code for the same session");
    assert_eq!(d.ii.register_calls(), 1, "II is not asked again");
    assert_eq!(d.canister.calls(method::PUT_SESSION, CallMode::Update), 0, "nor is the put");
    assert_eq!(d.canister.calls(method::GET_SESSIONS_NON_REPLICATED, CallMode::Query), 1);
    assert_eq!(d.canister.calls(method::GET_SESSIONS, CallMode::Replicated), 1);
    assert_eq!(d.canister.paid_calls(), 1);

    let token = access_token(d.token(D, &client, &other).await).await;
    let (status, error, _) = oauth_error(d.token(A, &client, &code).await).await;
    assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_grant"));
    assert_served(d.mcp(C, &token).await, "the replayed redeem's session").await;

    // A forged delivery for another connect.
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    d.ii.reject_verification(true);
    d.canister.reset_counters();
    for node in [B, C, D] {
        let resp = d.redeem(node, &mut browser, &link, &d.consent(&link)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "on node {node}");
        let error = json(resp).await["error"].as_str().unwrap_or_default().to_string();
        assert!(error.contains("does not verify"), "{error}");
    }
    assert_eq!(d.canister.total_calls(), 0, "a forged chain makes no canister call");
    assert_eq!(d.ii.register_calls(), 1, "nor an II call");
    d.ii.reject_verification(false);
    let resp = d.redeem(B, &mut browser, &link, &d.consent(&link)).await;
    code_from(&client, resp).await;
}

// The canister is unreachable while the client exchanges its code: 503 with
// `Retry-After`, never `invalid_grant`. The client waits as told and retries;
// another node exchanges the code, and a retry on the first gets the
// identical token. Then a consume whose replies are all lost on C (the code
// was consumed by the first attempt): C answers 503, the retry on D gets the
// token, and C, asked again, the very same token: the canister returns the
// same record for the same exchange, sealed with a synthetic nonce.
#[tokio::test]
async fn a_token_request_retried_after_a_503_or_a_lost_reply_gets_the_same_token() {
    let d = Deployment::started(Spec::default()).await;

    let pending = d.pending(A, B).await;
    d.canister.set_down(true);
    let resp = d.token(C, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "token while the canister is down");
    assert_eq!(oauth_error(resp).await.1, "temporarily_unavailable");
    d.canister.set_down(false);
    d.advance(RETRY_AFTER);
    let token = access_token(d.token(D, &pending.client, &pending.code).await).await;
    let again = access_token(d.token(C, &pending.client, &pending.code).await).await;
    assert_eq!(again, token);
    assert_eq!(d.canister.status().counters.consumed, 1);
    d.assert_served_everywhere(&token, "the session").await;

    let pending = d.pending(B, C).await;
    d.canister.reset_counters();
    d.canister.drop_next_response(method::CONSUME_CODE, 3);
    let resp = d.token(C, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "token whose replies were lost");
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 3, "three attempts");
    assert_eq!(d.canister.status().counters.consumed, 2, "the first attempt consumed it");
    d.advance(RETRY_AFTER);
    let on_d = access_token(d.token(D, &pending.client, &pending.code).await).await;
    let on_c = access_token(d.token(C, &pending.client, &pending.code).await).await;
    assert_eq!(on_c, on_d, "the same exchange yields the identical token on any node");
    assert_eq!(d.canister.status().counters.consumed, 2);
    d.assert_served_everywhere(&on_d, "the second session").await;
}

// Sixteen token requests with one code, four on each node, all at once: each
// node runs one logical exchange (one call), the canister consumes the code
// once, and every answer carries the identical token. Another wave is
// answered from each node's cache.
#[tokio::test]
async fn a_replay_storm_of_one_code_costs_one_exchange_per_node() {
    let d = Deployment::started(Spec::default()).await;
    let pending = d.pending(A, B).await;
    d.canister.reset_counters();

    let storm = |waves: usize| {
        let mut set = JoinSet::new();
        for _ in 0..waves {
            for node in 0..NODES {
                set.spawn(d.send(node, pending.client.token_request(&pending.code, true)));
            }
        }
        set
    };
    let mut answers = storm(4);
    let mut tokens = Vec::new();
    while let Some(resp) = answers.join_next().await {
        tokens.push(access_token(resp.expect("a token request")).await);
    }
    assert_eq!(tokens.len(), 16);
    assert!(tokens.iter().all(|token| *token == tokens[0]), "the identical token");
    for node in &d.nodes {
        assert_eq!(d.canister.calls_by(node.principal), 1, "one logical exchange per node");
    }
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 4);
    assert_eq!(d.canister.status().counters.consumed, 1, "consumed once");

    d.canister.reset_counters();
    let mut answers = storm(2);
    while let Some(resp) = answers.join_next().await {
        assert_eq!(access_token(resp.expect("a token request")).await, tokens[0]);
    }
    assert_eq!(d.canister.total_calls(), 0, "a replay is answered from the cache");
    d.assert_served_everywhere(&tokens[0], "the session").await;
}

// What the deployment key alone can forge gets nowhere: a garbage bearer, a
// token sealed with the key but without the session's binding (for a live
// session, or for none), and a code re-sealed without the proof only S
// yields. Each is refused (401 at `/mcp`, `invalid_grant` at the token
// endpoint), nothing is opened on any node, and the forged code leaves the
// genuine one exchangeable.
#[tokio::test]
async fn forged_tokens_and_codes_are_refused_and_open_nothing() {
    let d = Deployment::started(Spec::default()).await;
    let session = d.sign_in(A, B, C).await;
    let ns = test_ns();
    let forger = &d.node(C).shared;
    let genuine = forger.open_token(&ns, &session.token).expect("the deployment's token");
    let opened = d.opened().await;
    d.canister.reset_counters();

    for garbage in ["not-a-token", "imcp2_at1.AAAA", "imcp2_at1.!!!!", "mcp-token-0"] {
        d.assert_refused_everywhere(garbage, garbage).await;
    }
    let unbound = TokenPayload { at_bind: random16(), ..genuine.clone() };
    let unbound = forger
        .seal_text(Purpose::AccessToken, &ns, &unbound.encode(), Nonce::Synthetic)
        .expect("sealed with the deployment key");
    d.assert_refused_everywhere(&unbound, "a token without the session's binding").await;
    let ghost = TokenPayload { sid_uuid: random16(), at_bind: random16(), ..genuine };
    let ghost = forger
        .seal_text(Purpose::AccessToken, &ns, &ghost.encode(), Nonce::Synthetic)
        .expect("sealed with the deployment key");
    d.assert_refused_everywhere(&ghost, "a token for no session").await;
    assert!(!d.node(A).holds(&session.sid).await && !d.node(D).holds(&session.sid).await);
    assert_eq!(d.opened().await, opened, "nothing opened anywhere");
    assert_eq!(d.canister.calls(method::CONSUME_CODE, CallMode::Update), 0);
    assert_eq!(d.canister.calls(method::PUT_SESSION, CallMode::Update), 0);

    let pending = d.pending(A, B).await;
    let code = forger.open_code(&ns, &pending.code).expect("the deployment's code");
    let unproven = CodePayload { code_id: random16(), code_proof: random16(), ..code };
    let unproven = forger
        .seal_text(Purpose::Code, &ns, &unproven.encode(), Nonce::Random)
        .expect("sealed with the deployment key");
    let consumed = d.canister.status().counters.consumed;
    let opened = d.opened().await;
    let (status, error, description) =
        oauth_error(d.token(C, &pending.client, &unproven).await).await;
    assert_eq!(
        (status, error.as_str(), description.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
    );
    assert_eq!(d.canister.status().counters.consumed, consumed, "the record is not consumed");
    assert_eq!(d.opened().await, opened, "nothing opened");
    let token = access_token(d.token(C, &pending.client, &pending.code).await).await;
    d.assert_served_everywhere(&token, "the genuine code's session").await;
}

// A node whose key for the published kid differs from the fleet's (and has no
// other kid verified): other nodes' tokens are 503 with `Retry-After` and no
// challenge there, never 401; it seals nothing (authorize sends the client
// back with `temporarily_unavailable` and sets no cookie), redeems and
// exchanges nothing (503), and spends no canister call on any of it. The
// same requests on good nodes go through.
#[tokio::test]
async fn a_node_with_a_drifted_key_answers_503_and_never_mints() {
    let drifted = SealingKeys::parse(&format!(
        "1:{},2:{}",
        test_vectors::K_OTHER_B64,
        test_vectors::K1_STD_B64
    ))
    .expect("a keyring");
    let d = Deployment::started(Spec { node_keys: vec![(D, drifted)], ..Spec::default() }).await;
    let session = d.sign_in(A, B, C).await;
    let pending = d.pending(A, B).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    let status = d.node(D).server.shared_status().expect("a sharing server");
    assert!(!status.ready && status.sealing_kid.is_none(), "{status:?}");
    assert!(status.kids.iter().all(|kid| kid.state == "mismatch"), "{status:?}");
    d.canister.reset_counters();

    let resp = d.mcp(D, &session.token).await;
    assert_retry_later(&resp, "another node's token");
    assert_eq!(json(resp).await, json!({ "error": "temporarily_unavailable" }));

    // Client ids are not sealed: registration works, authorize does not.
    let stranded = d.register(D).await;
    let resp = d.send(D, stranded.authorize_request()).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(resp.headers().get(header::SET_COOKIE).is_none(), "no connect cookie");
    let location = header_of(&resp, header::LOCATION).expect("a Location");
    assert!(location.starts_with(&format!("{REDIRECT}?")), "{location}");
    assert_eq!(param(&location, "error").as_deref(), Some("temporarily_unavailable"));
    assert_eq!(param(&location, "state").as_deref(), Some(stranded.state.as_str()));
    assert_eq!(param(&location, "iss").as_deref(), Some(ISSUER));

    let resp = d.redeem(D, &mut browser, &link, &d.consent(&link)).await;
    assert_retry_later(&resp, "a connect sealed elsewhere");
    let error = json(resp).await["error"].as_str().unwrap_or_default().to_string();
    assert!(error.contains("briefly unavailable"), "{error}");
    let resp = d.token(D, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "a code sealed elsewhere");
    assert_eq!(oauth_error(resp).await.1, "temporarily_unavailable");
    assert_eq!(d.canister.calls_by(d.node(D).principal), 0, "the drifted node spent nothing");
    assert_eq!(d.ii.register_calls(), 2, "nor did II hear of it");

    code_from(&client, d.redeem(B, &mut browser, &link, &d.consent(&link)).await).await;
    access_token(d.token(C, &pending.client, &pending.code).await).await;
    for node in [A, B, C] {
        assert_served(d.mcp(node, &session.token).await, &format!("on good node {node}")).await;
    }
}

// The operator lowers the idle timeout while users are signed in. The nodes
// learn it, and activity reports start flowing for the session in use, so
// it is never refused; the one left idle is purged exactly at the floor plus
// the idle span (`floor + idle + granularity + 300`), and once each node's
// replicated fetch applies the deletion, it is refused (401) everywhere.
#[tokio::test]
async fn lowering_the_idle_timeout_purges_only_the_idle_session() {
    let d = Deployment::started(Spec::default()).await;
    d.ii.set_grant(Duration::from_secs(7 * 86_400));
    let active = d.sign_in(A, B, C).await;
    let idle = d.sign_in(B, C, D).await;
    d.assert_served_everywhere(&active.token, "the active session").await;
    d.assert_served_everywhere(&idle.token, "the idle session").await;

    // At the 30-day default no report is ever sent.
    d.advance(2 * HOUR);
    assert_served(d.mcp(A, &active.token).await, "the active session").await;
    for node in &d.nodes {
        assert_eq!(node.shared.inner().flush_touches().await, Ok(0));
    }
    assert_eq!(d.canister.calls(method::TOUCH_SESSIONS, CallMode::Update), 0);

    let idle_timeout = 3_600;
    let patch = ConfigPatch { idle_timeout_secs: Some(idle_timeout), ..ConfigPatch::default() };
    d.canister.admin_update_config(patch).expect("a valid idle timeout");
    let floor = d.canister.status().idle_floor_at;
    for node in &d.nodes {
        node.poll().await;
        node.fetch().await;
        let status = node.shared.status();
        assert!(status.touches_effective && status.idle_timeout_secs == Some(idle_timeout));
    }
    let consumed_at = |token: &str| {
        d.node(A).shared.open_token(&test_ns(), token).expect("a token").consumed_at_s
    };
    let deadline = idle_deadline(consumed_at(&idle.token), floor, idle_timeout);
    assert_eq!(deadline, floor + idle_timeout + touch_granularity(idle_timeout) + 300);

    // The user keeps working, through whichever node; the loop flushes the
    // reports every minute and the canister's timer runs.
    let step = Duration::from_secs(300);
    let mut serving = 0;
    while d.clock.now_s() < deadline {
        d.advance(step);
        serving = (serving + 1) % NODES;
        assert_served(d.mcp(serving, &active.token).await, "the active session, in use").await;
        for node in &d.nodes {
            node.shared.inner().flush_touches().await.expect("a flush");
        }
        d.canister.tick();
        let purged = d.canister.status().counters.idle_purged;
        let expected = u64::from(d.clock.now_s() >= deadline);
        assert_eq!(purged, expected, "idle purges {}s after the floor", d.clock.now_s() - floor);
    }
    assert!(d.canister.calls(method::TOUCH_SESSIONS, CallMode::Update) > 0, "reports flowed");
    let key = keys::record_key(&test_ns(), &keys::parse_sid(&active.sid).expect("a sid"));
    let (lookup, _) =
        d.node(A).shared.inner().get_one(&key, ReadMode::Replicated).await.expect("a lookup");
    match lookup {
        Lookup::Live(record) => assert!(record.last_active_at > floor, "{record:?}"),
        other => panic!("the active session: {other:?}"),
    }

    for node in &d.nodes {
        assert_eq!(node.fetch().await.deleted, 1);
        assert!(!node.holds(&idle.sid).await, "the idle session left every cache");
    }
    d.assert_refused_everywhere(&idle.token, "the idle session").await;
    d.assert_served_everywhere(&active.token, "the active session").await;
}

// A replica that lies to node D: its feed pages carry forged deletions of
// every session, and its lookups say every session is absent. D evicts
// nothing and refuses nothing: mirrored sessions are served from the mirror,
// and one it has not mirrored is read once with authority. What the lies make
// it pay stays bounded: one replicated read for that session, and a
// debounced replicated fetch at most every 30 s.
#[tokio::test]
async fn a_lying_replica_evicts_nothing_and_costs_little() {
    let d = Deployment::started(Spec::default()).await;
    let first = d.sign_in(A, B, C).await;
    let second = d.sign_in(B, C, A).await;
    for node in &d.nodes {
        node.poll().await;
    }
    let keys_of = |sessions: &[&Session]| -> Vec<Vec<u8>> {
        sessions
            .iter()
            .map(|s| {
                keys::record_key(&test_ns(), &keys::parse_sid(&s.sid).expect("a sid")).to_vec()
            })
            .collect()
    };
    let forged_keys = keys_of(&[&first, &second]);
    let liar = d.node(D).principal;
    let deadline = d.clock.now_s() + 86_400;
    // How many pages and lookups the replica forged, so the test knows its
    // lies were told.
    let (pages, lookups) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (forged_pages, forged_lookups) = (pages.clone(), lookups.clone());
    d.canister.set_query_hook(move |caller, reply| {
        if *caller != liar {
            return;
        }
        match reply {
            QueryReply::ListChanges { reply: Ok(page), .. } => {
                forged_pages.fetch_add(1, Ordering::SeqCst);
                page.changes = forged_keys
                    .iter()
                    .map(|key| {
                        Change::Deleted(Tombstone {
                            key: key.clone(),
                            seq: u64::MAX,
                            deleted_at: 0,
                            grant_expires_at: deadline,
                            reason: "idle".into(),
                        })
                    })
                    .collect();
            }
            QueryReply::GetSessions { reply: Ok(found), .. } => {
                forged_lookups.fetch_add(1, Ordering::SeqCst);
                found.items.iter_mut().for_each(|item| *item = Lookup::Absent);
            }
            _ => {}
        }
    });
    d.canister.reset_counters();
    let paid = |method| d.canister.calls(method, CallMode::Replicated);

    d.node(D).poll().await;
    assert_eq!(pages.load(Ordering::SeqCst), 1, "a page of forged deletions");
    for session in [&first, &second] {
        assert_served(d.mcp(D, &session.token).await, "a mirrored session").await;
    }
    assert_eq!(d.canister.paid_calls(), 0, "served from the mirror");

    // A session D has not mirrored (its polls hide it): the lie that it is
    // absent costs one replicated read, then it is served from the mirror.
    let third = d.sign_in(A, B, C).await;
    d.canister.reset_counters();
    for _ in 0..3 {
        assert_served(d.mcp(D, &third.token).await, "an unmirrored session").await;
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 3, "absent, three times over");
    assert_eq!(paid(method::GET_SESSIONS), 1);

    // Two minutes of the loop under the lies, the user working throughout.
    let engine = d.node(D).shared.inner();
    for elapsed in 1..=120 {
        d.advance(SEC);
        engine.round().await;
        if elapsed % 10 == 0 {
            for session in [&first, &second, &third] {
                assert_served(d.mcp(D, &session.token).await, "under the lies").await;
            }
        }
    }
    assert!(pages.load(Ordering::SeqCst) >= 120, "a lie in every poll");
    let fetches = paid(method::LIST_CHANGES);
    assert!((3..=5).contains(&fetches), "{fetches} replicated fetches in 120 s");
    assert_eq!(paid(method::GET_SESSIONS), 1, "no further read");
    let status = d.node(D).shared.status();
    assert!(status.ready && status.resyncs == 0, "{status:?}");
    for session in [&first, &second, &third] {
        assert!(d.node(D).holds(&session.sid).await);
    }
}

// The canister goes away. Mirrored sessions keep working on every node;
// one a node has not mirrored is 503 there (never 401); redeem and token
// are 503 (after their retries), while register and authorize still work.
// A node restarted meanwhile has nothing: it is not ready and answers 503
// (authorize: `temporarily_unavailable`). Once the canister is back, it
// starts, and every session works again, the interrupted sign-ins included.
#[tokio::test]
async fn an_outage_keeps_mirrored_sessions_and_a_restarted_node_waits_for_the_canister() {
    let mut d = Deployment::started(Spec::default()).await;
    let mirrored = d.sign_in(A, B, C).await;
    for node in &d.nodes {
        node.poll().await;
    }
    let unmirrored = d.sign_in(A, B, C).await;
    let pending = d.pending(A, B).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;

    d.canister.set_down(true);
    d.assert_served_everywhere(&mirrored.token, "a mirrored session").await;
    // B opened it at redeem but never mirrored it (it was not consumed yet);
    // C mirrored it at the token step and serves it.
    for node in [A, B, D] {
        let resp = d.mcp(node, &unmirrored.token).await;
        assert_retry_later(&resp, &format!("an unmirrored session on node {node}"));
    }
    assert_served(d.mcp(C, &unmirrored.token).await, "mirrored at the token step").await;
    let resp = d.redeem(B, &mut browser, &link, &d.consent(&link)).await;
    assert_retry_later(&resp, "redeem");
    assert!(browser.cookie("__Host-mcp_connect.mcp").is_some(), "the cookie stays for the retry");
    let resp = d.token(C, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "token");
    let other = d.register(C).await;
    let resp = d.send(C, other.authorize_request()).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(header_of(&resp, header::LOCATION).is_some_and(|l| l.starts_with(PROD.ii_url)));

    d.restart(D);
    d.node(D).shared.inner().round().await;
    let status = d.node(D).server.shared_status().expect("a sharing server");
    assert!(!status.ready && !status.up && status.sealing_kid.is_none(), "{status:?}");
    for token in [&mirrored.token, &unmirrored.token] {
        assert_retry_later(&d.mcp(D, token).await, "on the restarted node");
    }
    let resp = d.send(D, other.authorize_request()).await;
    let location = header_of(&resp, header::LOCATION).expect("a Location");
    assert_eq!(param(&location, "error").as_deref(), Some("temporarily_unavailable"));
    assert_retry_later(&d.token(D, &pending.client, &pending.code).await, "token");

    d.canister.set_down(false);
    d.node(D).start().await;
    assert!(d.node(D).shared.ready());
    d.assert_served_everywhere(&mirrored.token, "the mirrored session").await;
    d.assert_served_everywhere(&unmirrored.token, "the unmirrored session").await;
    let code = code_from(&client, d.redeem(B, &mut browser, &link, &d.consent(&link)).await).await;
    d.advance(RETRY_AFTER);
    let token = access_token(d.token(D, &client, &code).await).await;
    d.assert_served_everywhere(&token, "the interrupted sign-in").await;
    let token = access_token(d.token(D, &pending.client, &pending.code).await).await;
    d.assert_served_everywhere(&token, "the interrupted exchange").await;
}

// Disaster recovery: the canister is restored from a snapshot. Every node
// notices the new epoch on its next replicated fetch and rebuilds its
// mirror, staying ready. Sessions created before the snapshot keep working;
// those created after it are gone (401, and they leave every cache), and
// their client signs in again.
#[tokio::test]
async fn a_snapshot_load_sends_only_the_sessions_it_lost_back_to_sign_in() {
    let d = Deployment::started(Spec::default()).await;
    let kept = d.sign_in(A, B, C).await;
    d.assert_served_everywhere(&kept.token, "a session").await;
    let snapshot = d.canister.snapshot();
    let lost = d.sign_in(B, C, D).await;
    for node in &d.nodes {
        node.poll().await;
    }
    d.assert_served_everywhere(&lost.token, "a session").await;
    let epoch = d.canister.status().epoch;

    d.canister.load_snapshot(snapshot);
    d.canister.tick();
    assert_ne!(d.canister.status().epoch, epoch, "the load is detected");
    for node in &d.nodes {
        node.poll().await;
        assert_eq!(node.fetch().await.resyncs, 1);
        assert!(node.shared.ready());
    }
    d.assert_served_everywhere(&kept.token, "a session from before the snapshot").await;
    d.assert_refused_everywhere(&lost.token, "a session the load lost").await;
    for node in &d.nodes {
        assert!(!node.holds(&lost.sid).await, "the lost session left every cache");
    }
    let again = d.sign_in(D, A, B).await;
    d.assert_served_everywhere(&again.token, "the session signed in again").await;
}

// D restarts just before the canister is restored from a snapshot: it has
// read its key checks, not yet its first replicated page, when a client's
// token request lands on it. It consumes the code, and mirrors and opens the
// session, with no epoch to place the record in. The load loses the session.
// D's first page, at the restored epoch, drops what D mirrored before it knew
// the epoch (a `first_page` reset, not an epoch resync): the lost session is
// refused on D too (401, and it leaves D's cache) and on every other node,
// and the session from before the snapshot is served everywhere.
#[tokio::test]
async fn a_token_exchanged_before_a_nodes_first_page_does_not_outlive_a_snapshot_load() {
    let mut d = Deployment::started(Spec::default()).await;
    let kept = d.sign_in(A, B, C).await;
    let snapshot = d.canister.snapshot();
    d.restart(D);
    let registry = prometheus::Registry::new();
    d.node(D).shared.register_metrics(&registry).expect("fresh metrics");
    d.node(D).shared.inner().fetch_key_checks().await.expect("the key checks");
    let lost = d.sign_in(A, B, D).await;
    let engine = d.node(D).shared.inner();
    assert_eq!(d.node(D).shared.status().epoch, None);
    assert_eq!(engine.mirror.counts().records, 1, "mirrored at the token step");
    assert_served(d.mcp(D, &lost.token).await, "on D, before the load").await;

    d.canister.load_snapshot(snapshot);
    d.canister.tick();
    let fetched = d.node(D).fetch().await;
    assert_eq!((fetched.resyncs, fetched.live), (0, 1), "no epoch changed; `kept` mirrored");
    let first_page = "imcp2_shared_resyncs_total{reason=\"first_page\"}";
    assert_eq!(metric_value(&gather(&registry), first_page), Some(1.0));
    assert!(d.node(D).holds(&lost.sid).await, "kept in the cache until used");

    let token = d.node(D).shared.open_token(&PROD.ns(), &lost.token).expect("a token of D's");
    let resolved = d.node(D).shared.resolve(&PROD.ns(), &token, &d.node(D).server.identities).await;
    assert_eq!(resolved, Resolution::Gone("absent"));
    assert!(!d.node(D).holds(&lost.sid).await, "the lost session left D's cache");
    for node in [A, B, C] {
        assert_eq!(d.node(node).fetch().await.resyncs, 1);
    }
    d.assert_refused_everywhere(&lost.token, "a session the load lost").await;
    d.assert_served_everywhere(&kept.token, "a session from before the snapshot").await;
}

// A token request that names no client: accepted, as today (the code's
// client is checked only when the request names one), and the token works.
#[tokio::test]
async fn a_token_request_without_client_id_works() {
    let d = Deployment::started(Spec::default()).await;
    let pending = d.pending(A, B).await;
    let request = pending.client.token_request(&pending.code, false);
    let token = access_token(d.send(C, request).await).await;
    d.assert_served_everywhere(&token, "the session").await;
}

// A server built without sharing, in the same fleet (a node rolled back, or
// not switched on yet), behaves as today: a shared token is today's 401 with
// today's CORS exposure, a shared code today's `invalid_grant`. The one
// approved exception: it accepts a client id a sharing node minted, so a
// rollback does not strand registered clients. It never calls the canister.
#[tokio::test]
async fn a_server_without_sharing_behaves_as_today_beside_the_fleet() {
    let d = Deployment::started(Spec::default()).await;
    let session = d.sign_in(A, B, C).await;
    let pending = d.pending(A, B).await;
    let state = tempfile::tempdir().unwrap();
    let legacy = McpServer::new(PROD.config(state.path())).unwrap();
    assert!(legacy.shared_status().is_none());
    let send = |request| {
        let app = app(&[&legacy]);
        async move {
            match app.oneshot(request).await {
                Ok(resp) => resp,
                Err(never) => match never {},
            }
        }
    };
    d.canister.reset_counters();

    let mut request = mcp_request(&PROD, &session.token);
    request.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("https://chatgpt.com"));
    let resp = send(request).await;
    assert_eq!(
        header_of(&resp, header::ACCESS_CONTROL_EXPOSE_HEADERS).as_deref(),
        Some("www-authenticate,mcp-session-id")
    );
    assert_reauthorize(resp, "a shared token").await;
    let (status, error, description) =
        oauth_error(send(pending.client.token_request(&pending.code, true)).await).await;
    assert_eq!(
        (status, error.as_str(), description.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
    );
    let client = d.register(A).await;
    let resp = send(client.authorize_request()).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert!(header_of(&resp, header::LOCATION).is_some_and(|l| l.starts_with(PROD.ii_url)));
    let cookie = header_of(&resp, header::SET_COOKIE).expect("today's connect cookie");
    assert!(
        cookie.starts_with("__Host-mcp_connect.mcp=") && !cookie.contains("imcp2_cx1."),
        "{cookie}"
    );
    assert_eq!(d.canister.total_calls(), 0);
}

// Every server's session cache holds one session (`adopted_cap`). B, C and D
// are full of one in use; A has room. A redeem on a full node still works
// (the session is stored, and opens on first use); the token step on a full
// node is 503, and the client's retry on A gets its token. On the full
// nodes, `/mcp` with that session is 503, never 401, while the session each
// holds is still served.
#[tokio::test]
async fn a_full_session_cache_answers_503_and_still_redeems() {
    let d = Deployment::started(Spec { adopted_cap: 1, ..Spec::default() }).await;
    let registry = prometheus::Registry::new();
    d.node(C).shared.register_metrics(&registry).expect("fresh metrics");
    let busy = d.sign_in(A, B, C).await;
    assert_served(d.mcp(D, &busy.token).await, "the busy session").await;
    for node in [B, C, D] {
        assert!(d.node(node).holds(&busy.sid).await, "node {node} is full");
    }

    let pending = d.pending(A, B).await;
    assert!(!d.node(B).holds(&pending.sid).await, "redeemed on B, not opened there");
    let resp = d.token(C, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "a token on a full node");
    assert_eq!(oauth_error(resp).await.1, "temporarily_unavailable");
    d.advance(RETRY_AFTER);
    let token = access_token(d.token(A, &pending.client, &pending.code).await).await;
    assert_served(d.mcp(A, &token).await, "on the node that opened it").await;

    for node in [B, C, D] {
        let resp = d.mcp(node, &token).await;
        assert_retry_later(&resp, &format!("an unopened session on full node {node}"));
        assert!(!d.node(node).holds(&pending.sid).await);
        assert_served(d.mcp(node, &busy.token).await, &format!("the session node {node} holds"))
            .await;
    }
    let text = gather(&registry);
    for endpoint in ["token", "mcp"] {
        let series = format!(
            r#"imcp2_shared_unavailable_total{{endpoint="{endpoint}",reason="at_capacity"}}"#
        );
        assert!(metric_value(&text, &series).is_some_and(|n| n >= 1.0), "{series}");
    }
}

// A grant runs out. Every node refuses its token with today's 401 (the
// client signs in again) on the token's own sealed expiry: at once, with no
// canister call, once the canister and every mirror have dropped the record,
// and during an outage too, never a 503 the client would only retry.
// Regression: once the mirror had pruned the record, each node read the
// token through (three queries paced 750 ms, then a paid replicated read)
// before its 401, and answered 503 while the canister was away.
#[tokio::test]
async fn an_expired_grant_is_refused_everywhere_at_once() {
    let d = Deployment::started(Spec::default()).await;
    let session = d.sign_in(A, B, C).await;
    for node in &d.nodes {
        node.poll().await;
    }
    d.assert_served_everywhere(&session.token, "the session").await;

    // The stub's grants last an hour. The canister's timer drops the record
    // silently, and every node's housekeeping drops it from the mirror.
    d.advance(HOUR + Duration::from_secs(61));
    d.canister.tick();
    assert_eq!(d.canister.status().sessions, 0);
    for node in &d.nodes {
        node.shared.inner().housekeeping().await;
        assert_eq!(node.shared.status().mirrored_records, 0);
    }
    d.canister.reset_counters();
    let start = d.clock.now_ns();
    d.assert_refused_everywhere(&session.token, "an expired grant").await;
    d.canister.set_down(true);
    d.assert_refused_everywhere(&session.token, "an expired grant, in an outage").await;
    assert_eq!(d.canister.total_calls(), 0, "decided without the canister");
    assert_eq!(d.clock.now_ns(), start, "and without a pause");
}

// The pinned page's POST is redeemed on B, then replayed on C while C's
// replica still lags behind B's put. C cannot see the record, so it asks II
// again, which grants S a later expiry, and puts again (same `op_id`): the
// canister keeps the first record, and C opens the session from that record,
// not from II's answer. Every node then agrees on the grant, and the token
// carries it.
#[tokio::test]
async fn a_redeem_replayed_past_a_lagging_replica_opens_the_canisters_record() {
    let d = Deployment::started(Spec::default()).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;
    let delegation = d.consent(&link);
    let replayer = browser.clone();
    d.canister.freeze_query_view();

    code_from(&client, d.redeem(B, &mut browser, &link, &delegation).await).await;
    let granted = d.node(B).server.identities.grant_expiration_ns(&link.state).await;
    d.advance(Duration::from_secs(10));
    let replay = d.send(C, redeem_request(&replayer, &link, &delegation)).await;
    let code = code_from(&client, replay).await;
    // A replay that misses the record (the query's replica lags) registers S
    // with II again. For the same S that only re-binds it; but II keeps one
    // grant per identity, so had the same identity completed another connect
    // in between, this would replace that newer grant. It takes a lost redeem
    // response (a delivered one clears the connect cookie, so nothing can
    // replay it), a second connect within seconds, and a lagging replica:
    // accepted, rather than a paid replicated read before every redeem's II
    // call (design record 7, redeem step 6).
    assert_eq!(d.ii.register_calls(), 2, "C could not see the record: II was asked again");
    assert_eq!(d.ii.registered()[0], d.ii.registered()[1], "for the same S");
    let status = d.canister.status();
    assert_eq!((status.counters.opened, status.sessions), (1, 1));
    assert_eq!(
        d.node(C).server.identities.grant_expiration_ns(&link.state).await,
        granted,
        "opened from the record, not from II's later answer"
    );

    d.canister.thaw_query_view();
    let token = access_token(d.token(D, &client, &code).await).await;
    let claims = d.node(D).shared.open_token(&test_ns(), &token).expect("a token");
    assert_eq!(Some(claims.grant_exp_ns), granted);
    d.assert_served_everywhere(&token, "the session").await;
    for node in &d.nodes {
        assert_eq!(node.server.identities.grant_expiration_ns(&link.state).await, granted);
    }
}

// Plan §6 (iii): the fleet rotates from kid 1 to kid 2 by a rolling deploy.
// While A and B already seal under kid 2 and C and D still under kid 1, every
// node holds both keys, so sign-ins hop freely between them and every
// session works everywhere. Then kid 1 is retired (the emergency path): each
// node learns it on its next replicated fetch, refuses whatever kid 1 sealed
// (401: those clients sign in again), keeps serving what kid 2 sealed, and
// seals under kid 2 from then on.
#[tokio::test]
async fn a_key_rotation_rolls_across_the_fleet_and_retiring_the_old_kid_ends_its_sessions() {
    let mut d = Deployment::started(Spec::default()).await;
    let old = d.sign_in(A, B, C).await;
    let rotated = SealingKeys::parse(&format!(
        "2:{},1:{}",
        test_vectors::K2_URL_B64,
        test_vectors::K1_STD_B64
    ))
    .expect("a keyring");
    for node in [A, B] {
        d.restart_with(node, rotated.clone());
        d.node(node).start().await;
        assert_eq!(d.node(node).server.shared_status().and_then(|s| s.sealing_kid), Some(2));
    }
    assert_eq!(d.node(C).server.shared_status().and_then(|s| s.sealing_kid), Some(1));
    let kid_of = |token: &str| {
        let text = token.strip_prefix("imcp2_at1.").expect("a token");
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).expect("base64")[2]
    };
    // A's cookie (kid 2) redeemed on C, whose record and code are kid 1; the
    // token, sealed on B, is kid 2.
    let mixed = d.sign_in(A, C, B).await;
    let new = d.sign_in(B, A, A).await;
    assert_eq!((kid_of(&old.token), kid_of(&mixed.token), kid_of(&new.token)), (1, 2, 2));
    for session in [&old, &mixed, &new] {
        d.assert_served_everywhere(&session.token, "during the rolling deploy").await;
    }

    d.canister.admin_retire_kid(1).expect("kid 1 retired");
    for node in &d.nodes {
        node.poll().await;
        node.fetch().await;
        let status = node.shared.status();
        assert_eq!(status.sealing_kid, Some(2), "{status:?}");
        assert!(status.kids.iter().any(|kid| kid.kid == 1 && kid.state == "retired"));
    }
    d.assert_refused_everywhere(&old.token, "a kid-1 session").await;
    d.assert_refused_everywhere(&mixed.token, "a session whose record kid 1 sealed").await;
    d.assert_served_everywhere(&new.token, "a kid-2 session").await;
    let after = d.sign_in(C, D, C).await;
    assert_eq!(kid_of(&after.token), 2);
    d.assert_served_everywhere(&after.token, "a session signed in after the retirement").await;
}

// The staging shape: every node serves prod at `/mcp` and beta at
// `/mcp-beta` (another II, so another namespace) from its one engine and
// mirror. A sign-in to each hops across the nodes, and each instance serves
// its own sessions and refuses the other's tokens (401) and codes
// (`invalid_grant`). A deletion reaches only the instance whose session it
// was: purging beta's namespace ends the beta session on every node and
// leaves the prod session served.
#[tokio::test]
async fn two_instances_on_one_engine_keep_their_sessions_apart() {
    let d = Deployment::started(Spec { beta: true, ..Spec::default() }).await;
    let prod = d.sign_in(A, B, C).await;
    let beta = d.sign_in_on(&BETA, B, C, D).await;
    for node in &d.nodes {
        node.poll().await;
    }
    d.assert_served_everywhere_on(&PROD, &prod.token, "prod's session").await;
    d.assert_served_everywhere_on(&BETA, &beta.token, "beta's session").await;
    d.assert_refused_everywhere_on(&BETA, &prod.token, "prod's token on beta").await;
    d.assert_refused_everywhere_on(&PROD, &beta.token, "beta's token on prod").await;
    for node in &d.nodes {
        assert!(node.holds_on(&PROD, &prod.sid).await && !node.holds_on(&BETA, &prod.sid).await);
        assert!(node.holds_on(&BETA, &beta.sid).await && !node.holds_on(&PROD, &beta.sid).await);
    }

    // A beta code presented to prod (with prod's resource, which prod checks
    // first) is not one of prod's codes; at beta it is exchanged.
    let pending = d.pending_on(&BETA, A, B).await;
    let mut crossed = pending.client.clone();
    crossed.mount = &PROD;
    crossed.token_endpoint = format!("{}/oauth/token", PROD.path);
    let (status, error, description) = oauth_error(d.token(C, &crossed, &pending.code).await).await;
    assert_eq!(
        (status, error.as_str(), description.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_grant", "unknown or used code")
    );
    let other = access_token(d.token(C, &pending.client, &pending.code).await).await;
    d.assert_served_everywhere_on(&BETA, &other, "beta's second session").await;

    let beta_only =
        PurgeFilter { namespace: Match::Is(BETA.ns().to_vec()), ..PurgeFilter::default() };
    d.canister.admin_purge_sessions(beta_only).expect("a purge job");
    d.canister.tick();
    for node in &d.nodes {
        assert_eq!(node.fetch().await.deleted, 2, "beta's two sessions");
        assert!(!node.holds_on(&BETA, &beta.sid).await, "left beta's cache");
        assert!(node.holds_on(&PROD, &prod.sid).await, "prod's cache untouched");
    }
    d.assert_refused_everywhere_on(&BETA, &beta.token, "the purged beta session").await;
    d.assert_refused_everywhere_on(&BETA, &other, "the other purged beta session").await;
    d.assert_served_everywhere_on(&PROD, &prod.token, "prod's session, untouched").await;
}

// The access level the user chose on II's consent screen is sealed in the
// session's record, so every node that opens the session (at redeem, at the
// token step, or on first use) holds it at that level: a "Questions only"
// grant is read-only everywhere, and a full one nowhere.
#[tokio::test]
async fn a_questions_only_grant_is_read_only_on_every_node() {
    let d = Deployment::started(Spec::default()).await;
    d.ii.set_permissions("queries");
    let questions = d.sign_in(A, B, C).await;
    d.ii.set_permissions("all");
    let actions = d.sign_in(D, C, B).await;
    for session in [&questions, &actions] {
        d.assert_served_everywhere(&session.token, "a session").await;
    }
    for node in &d.nodes {
        let identities = &node.server.identities;
        assert_eq!(identities.is_read_only(&questions.sid).await, Some(true));
        assert!(identities.require_write(&questions.sid).await.is_err());
        assert_eq!(identities.is_read_only(&actions.sid).await, Some(false));
        assert!(identities.require_write(&actions.sid).await.is_ok());
    }
}

// A frozen canister (out of cycles) rejects every call, queries included.
// Sign-ins in flight get 503 at redeem and at the token step (the cookie
// stays for the retry); a mirrored session is still served everywhere, from
// the mirror, and one a node has never seen is 503 there, with no call that
// could answer. Unfrozen, the interrupted sign-ins complete and every session
// is served again.
#[tokio::test]
async fn a_frozen_canister_serves_the_mirrored_sessions_alone() {
    let d = Deployment::started(Spec::default()).await;
    let mirrored = d.sign_in(A, B, C).await;
    for node in &d.nodes {
        node.poll().await;
    }
    let unmirrored = d.sign_in(A, B, C).await;
    let pending = d.pending(A, B).await;
    let client = d.register(A).await;
    let mut browser = Browser::default();
    let link = d.authorize(A, &client, &mut browser).await;

    d.canister.set_frozen(true);
    d.assert_served_everywhere(&mirrored.token, "a mirrored session").await;
    assert_retry_later(&d.mcp_on(&PROD, D, &unmirrored.token).await, "a session D never saw");
    let resp = d.redeem(B, &mut browser, &link, &d.consent(&link)).await;
    assert_retry_later(&resp, "redeem");
    assert!(browser.cookie("__Host-mcp_connect.mcp").is_some());
    let resp = d.token(C, &pending.client, &pending.code).await;
    assert_retry_later(&resp, "token");
    for node in &d.nodes {
        assert!(node.shared.ready(), "a frozen canister drains no node");
    }

    d.canister.set_frozen(false);
    d.assert_served_everywhere(&unmirrored.token, "the session D never saw").await;
    let code = code_from(&client, d.redeem(C, &mut browser, &link, &d.consent(&link)).await).await;
    let token = access_token(d.token(D, &client, &code).await).await;
    d.assert_served_everywhere(&token, "the interrupted sign-in").await;
    let token = access_token(d.token(D, &pending.client, &pending.code).await).await;
    d.assert_served_everywhere(&token, "the interrupted exchange").await;
}
