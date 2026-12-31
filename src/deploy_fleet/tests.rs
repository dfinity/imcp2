//! A fleet over real peer listeners: the nodes of the shared-sessions
//! harness ([`crate::shared::multi_instance_tests`]), each with its fleet
//! joined and its peer listener on `127.0.0.1:0`. A client's requests still
//! reach a node in process, as the load balancer sends them; the hops the
//! node forwards cross real TLS to the others.

use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use imcp2_core::deploy::{upload_key, HolderState};

use super::*;
use crate::shared::multi_instance_tests::{
    app, json, text, Deployment, Session, Spec, HOST, NODES, PROD, PUBLIC_URL,
};

/// Bind `address` again, which a listener told to stop held a moment ago: as
/// soon as its accept loop has let go of it, however long that takes on a
/// machine that is busy.
async fn bound_again(address: std::net::SocketAddr) -> TcpListener {
    let started = std::time::Instant::now();
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => return listener,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                assert!(started.elapsed() < Duration::from_secs(20), "{address} stays taken");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{address} could not be bound again: {e}"),
        }
    }
}

/// The name of node `i`.
fn name(i: usize) -> String {
    format!("node-{i}")
}

/// Short enough for tests, long enough not to flake.
fn timing() -> Timing {
    Timing {
        connect: Duration::from_secs(2),
        down_for: Duration::from_secs(30),
        keepalive: Duration::from_secs(1),
        keepalive_timeout: Duration::from_secs(1),
        head: Duration::from_secs(10),
        fence: Duration::from_secs(60),
        probe: Duration::from_millis(200),
        commit_wait: Duration::from_secs(10),
        upload_idle: imcp2_core::deploy::UPLOAD_IDLE,
        upload_time: imcp2_core::deploy::UPLOAD_TIME,
        copy_buffer: 8 * 1024 * 1024,
        drain: imcp2_core::deploy::STOP_GRACE + Duration::from_secs(5),
    }
}

/// How the nodes share their deploys in these tests: as in production, but a
/// call following a deploy that runs elsewhere looks again five times a
/// second.
fn share_timing() -> imcp2_core::deploy::ShareTiming {
    imcp2_core::deploy::ShareTiming {
        wait: Duration::from_secs(2),
        poll: Duration::from_millis(200),
        ..Default::default()
    }
}

/// The harness's nodes, every one a node of one fleet.
struct Fleets {
    d: Deployment,
    fleets: Vec<Arc<Fleet>>,
    /// Each node's peer listener stops with its token.
    stops: Vec<CancellationToken>,
    /// The fleet's settings, for a node that joins again.
    peers: String,
    timing: Timing,
    copies: String,
    /// Whether the nodes share their deploys through the session canister.
    sharing: bool,
}

impl Fleets {
    /// Every node started, in a fleet holding `copies` of each upload.
    async fn new(copies: &str) -> Self {
        Self::calling(copies, None).await
    }

    /// [`Self::new`], the servers calling the IC at `ic_url` when given.
    async fn calling(copies: &str, ic_url: Option<String>) -> Self {
        Self::with(copies, ic_url, timing()).await
    }

    /// [`Self::calling`], every fleet working by `timing`.
    async fn with(copies: &str, ic_url: Option<String>, timing: Timing) -> Self {
        Self::of(Spec { ic_url, ..Spec::default() }, copies, timing, false).await
    }

    /// Every node started and sharing its deploys through the session
    /// canister, in a fleet holding `copies` of each upload; a call follows
    /// its deploy for two seconds.
    async fn sharing(copies: &str) -> Self {
        Self::sharing_and_calling(copies, None).await
    }

    /// [`Self::sharing`], the servers calling the IC at `ic_url` when given.
    /// A node that shares its deploys keeps its uploads across a restart,
    /// as the binary has it.
    async fn sharing_and_calling(copies: &str, ic_url: Option<String>) -> Self {
        let deploy = crate::deploy::DeployConfig {
            answer_within: Duration::from_secs(2),
            keep_uploads: true,
            ..Default::default()
        };
        Self::of(Spec { deploy, ic_url, ..Spec::default() }, copies, timing(), true).await
    }

    /// The deployment `spec` describes, its nodes in one fleet.
    async fn of(spec: Spec, copies: &str, timing: Timing, sharing: bool) -> Self {
        let d = Deployment::started(spec).await;
        let mut listeners = Vec::new();
        for _ in 0..NODES {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.expect("a port"));
        }
        let peers = listeners
            .iter()
            .enumerate()
            .map(|(i, l)| {
                format!("{}=https://127.0.0.1:{}", name(i), l.local_addr().unwrap().port())
            })
            .collect::<Vec<_>>()
            .join(",");
        let (fleets, stops, copies) = (Vec::new(), Vec::new(), copies.to_string());
        let mut f = Self { d, fleets, stops, peers, timing, copies, sharing };
        for (i, listener) in listeners.into_iter().enumerate() {
            let (fleet, stop) = f.join(i, listener);
            f.fleets.push(fleet);
            f.stops.push(stop);
        }
        f
    }

    /// Node `i` joins the fleet and serves its peers on `listener`.
    fn join(&mut self, i: usize, listener: TcpListener) -> (Arc<Fleet>, CancellationToken) {
        let listen = listener.local_addr().unwrap().to_string();
        let config =
            FleetConfig::parse(&self.peers, &name(i), &listen, Some(&self.copies)).unwrap();
        let node = &mut self.d.nodes[i];
        let keys = node.shared.peer_keys(&config.own, &config.names()).unwrap();
        let fleet = Fleet::with_keys(config, keys, PUBLIC_URL, self.timing.clone()).unwrap();
        node.server.deploys().join_fleet(fleet.clone());
        if self.sharing {
            node.server.deploys().share_through_timed(&node.shared, &name(i), share_timing());
        }
        // The routers read the fleet as they are made.
        node.app = app(&[&node.server]);
        let peer_app =
            Router::new().nest_service(PROD.path, node.server.mcp_router()).merge(fleet.routes());
        let stop = CancellationToken::new();
        tokio::spawn(fleet.clone().serve(
            listener,
            peer_app,
            vec![PROD.path.to_string()],
            stop.clone(),
        ));
        (fleet, stop)
    }

    /// Restart node `i`: its process goes, with everything it held, and a
    /// new one starts at the same address and joins the fleet.
    async fn restart(&mut self, i: usize) {
        let address = self.fleets[i].config().listen;
        self.cut_off(i).await;
        self.d.restart(i);
        self.d.nodes[i].start().await;
        let listener = bound_again(address).await;
        let (fleet, stop) = self.join(i, listener);
        self.fleets[i] = fleet;
        self.stops[i] = stop;
    }

    /// Restart node `i` over the state directory it had: its process goes,
    /// with everything it held in memory, and a new one starts on what the
    /// old one left on disk, at the same address, and joins the fleet. As a
    /// node is upgraded where its data outlives the process.
    async fn restart_keeping(&mut self, i: usize) {
        let address = self.fleets[i].config().listen;
        self.cut_off(i).await;
        // The old process's hold on its directory goes with it: what this
        // harness holds of it is let go of first.
        drop(self.fleets.remove(i));
        self.d.restart_keeping(i).await;
        self.d.nodes[i].start().await;
        let listener = bound_again(address).await;
        let (fleet, stop) = self.join(i, listener);
        self.fleets.insert(i, fleet);
        self.stops[i] = stop;
    }

    /// `icp_deploy` of `upload_id` on `node`, as the attempt `attempt`: the
    /// text of its result.
    async fn deploy_attempt(
        &self,
        node: usize,
        session: &Session,
        upload_id: &str,
        attempt: u32,
    ) -> String {
        let call = json!({
            "name": "icp_deploy",
            "arguments": { "bundle_upload": upload_id, "environment": "ic", "attempt": attempt },
        });
        let message = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": call });
        let answer = text(self.rpc(node, session, message).await).await;
        result_of(&answer)
    }

    /// The index of the node named `node`.
    fn index(&self, node: &str) -> usize {
        (0..NODES).find(|&i| name(i) == node).expect("a node")
    }

    /// The index of `session`'s home, and the other nodes.
    fn home_of(&self, session: &Session) -> (usize, Vec<usize>) {
        let ranked = self.fleets[0].ranked(&session.sid);
        let home = self.index(&ranked[0]);
        (home, (0..NODES).filter(|&i| i != home).collect())
    }

    /// A JSON-RPC call to the MCP endpoint, as a client sends it to `node`.
    async fn rpc(&self, node: usize, session: &Session, message: Value) -> Response {
        let request = Request::post(PROD.path)
            .header(header::HOST, HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(message.to_string()))
            .unwrap();
        self.d.send(node, request).await
    }

    /// `icp_deploy_upload` on `node`: the ticket.
    async fn mint(&self, node: usize, session: &Session) -> String {
        let call = json!({ "name": "icp_deploy_upload", "arguments": {} });
        let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call });
        let answer = json(self.rpc(node, session, message).await).await;
        answer["result"]["structuredContent"]["ticket"].as_str().expect("a ticket").to_string()
    }

    /// The `PUT` of `body` on `ticket`, to `node`.
    async fn put(&self, node: usize, ticket: &str, body: Vec<u8>) -> Response {
        self.d.send(node, self.put_request(ticket, body)).await
    }

    /// The `PUT` of `body` on `ticket`, as a request.
    fn put_request(&self, ticket: &str, body: Vec<u8>) -> Request<Body> {
        Request::put(format!("{}{}", PROD.path, crate::deploy::UPLOAD_PATH))
            .header(imcp2_core::deploy::TICKET_HEADER, ticket)
            .body(Body::from(body))
            .unwrap()
    }

    /// `icp_deploy` of `upload_id` on `node`: the text of its result.
    async fn deploy(&self, node: usize, session: &Session, upload_id: &str) -> String {
        let call = json!({
            "name": "icp_deploy",
            "arguments": { "bundle_upload": upload_id, "environment": "ic" },
        });
        let message = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": call });
        let answer = text(self.rpc(node, session, message).await).await;
        result_of(&answer)
    }

    /// The uploads each node holds, in node order.
    fn held(&self) -> Vec<usize> {
        self.d.nodes.iter().map(|n| n.server.deploys().gauges().2.uploads).collect()
    }

    /// The deploys running on each node, in node order.
    fn running(&self) -> Vec<usize> {
        self.d.nodes.iter().map(|n| n.server.deploys().gauges().0).collect()
    }

    /// Wait until `node` runs `count` deploys.
    async fn until_running(&self, node: usize, count: usize, what: &str) {
        let started = std::time::Instant::now();
        while self.running()[node] != count {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}: {:?}", self.running());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Stop node `i`'s peer listener: the other nodes can no longer reach it,
    /// though it can still reach them.
    async fn cut_off(&self, i: usize) {
        self.stops[i].cancel();
        // Until the accept loop has seen it and dropped the listener.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// Cut node `i` off both ways: [`Self::cut_off`], and every request it
    /// sends fails too.
    async fn isolate(&self, i: usize) {
        self.fleets[i].isolate();
        self.cut_off(i).await;
    }

    /// A deploy of `upload_id` sent to `node`, as a request: its answer
    /// streams.
    fn deploy_request(&self, session: &Session, upload_id: &str) -> Request<Body> {
        let call = json!({
            "name": "icp_deploy",
            "arguments": { "bundle_upload": upload_id, "environment": "ic" },
        });
        let message = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": call });
        Request::post(PROD.path)
            .header(header::HOST, HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(message.to_string()))
            .unwrap()
    }

    /// A bundle uploaded for `session` through `via`: its id.
    async fn uploaded(&self, via: usize, session: &Session) -> String {
        self.upload(via, session).await["upload_id"].as_str().expect("an upload id").to_string()
    }

    /// A bundle uploaded for `session` through `via`: the answer.
    async fn upload(&self, via: usize, session: &Session) -> Value {
        let ticket = self.mint(via, session).await;
        let resp = self.put(via, &ticket, bundle()).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        json(resp).await
    }

    /// `session`'s nodes by rank, as indices.
    fn ranking(&self, session: &Session) -> Vec<usize> {
        self.fleets[0].ranked(&session.sid).iter().map(|n| self.index(n)).collect()
    }

    /// Wait until each node holds what `held` says.
    async fn until_held(&self, held: &[usize], what: &str) {
        let started = std::time::Instant::now();
        while self.held() != held {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}: {:?}", self.held());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// An IC endpoint that takes connections and never answers: a deploy waits
/// there, at the first thing it asks of the network, until it is stopped.
fn silent_ic() -> (std::net::TcpListener, String) {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", silent.local_addr().unwrap());
    (silent, url)
}

/// The result of a tool call answered as JSON or as an event stream.
fn result_of(answer: &str) -> String {
    let data = answer
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .find(|data| data.contains("\"result\""))
        .unwrap_or(answer);
    let message: Value = serde_json::from_str(data).unwrap_or(Value::Null);
    message["result"].to_string()
}

/// Whether the call `answer` answers is still following its deploy a second
/// on: a call that began or follows a deploy stays open until the deploy
/// ends or its own time is up, where one that was refused answers at once.
async fn still_following(answer: Response) -> bool {
    assert_eq!(answer.status(), StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(1), text(answer)).await.is_err()
}

/// The smallest bundle: a manifest with no canisters.
fn bundle() -> Vec<u8> {
    let manifest = b"canisters: []\n";
    let mut archive =
        tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    archive.append_data(&mut header, "icp.yaml", &manifest[..]).unwrap();
    archive.into_inner().unwrap().finish().unwrap()
}

// Adding a node moves only the sessions it now ranks first for; the others
// keep their home.
#[test]
fn a_new_node_takes_only_the_sessions_it_ranks_first() {
    let fleet_of = |n: usize| {
        let peers = (0..n).map(|i| format!("{}=https://h{i}:1", name(i))).collect::<Vec<_>>();
        FleetConfig::parse(&peers.join(","), &name(0), "127.0.0.1:1", None).unwrap()
    };
    let rank = |config: &FleetConfig, sid: &str| {
        let keys = crate::shared::PeerKeys::new(
            &crate::shared::test_vectors::keys(),
            &config.own,
            &config.names(),
            Arc::new(|| None),
        )
        .unwrap();
        Fleet::with_keys(config.clone(), keys, PUBLIC_URL, timing()).unwrap().ranked(sid)
    };
    let (three, four) = (fleet_of(3), fleet_of(4));
    let mut moved = 0;
    for i in 0..200 {
        let sid = format!("sess-{i}");
        let (before, after) = (rank(&three, &sid)[0].clone(), rank(&four, &sid)[0].clone());
        if before != after {
            assert_eq!(after, name(3), "{sid} moved, to the new node only");
            moved += 1;
        }
    }
    assert!((25..=80).contains(&moved), "about a quarter moved: {moved}");
}

// A deploy's three hops, each sent to a node other than the session's home,
// all end on the home: the ticket and the upload id name it, the bundle is
// stored there alone, and the deploy takes it there.
#[tokio::test(flavor = "multi_thread")]
async fn every_hop_of_a_deploy_lands_on_the_sessions_home() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let (x, y, z) = (others[0], others[1], others[2]);

    let ticket = f.mint(x, &session).await;
    assert!(ticket.starts_with(&format!("{}.", name(home))), "{ticket}");

    let resp = f.put(y, &ticket, bundle()).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let upload_id = json(resp).await["upload_id"].as_str().expect("an upload id").to_string();
    assert!(upload_id.starts_with(&format!("{}.", name(home))), "{upload_id}");
    let mut held = vec![0; NODES];
    held[home] = 1;
    assert_eq!(f.held(), held, "the bundle is stored at the home alone");

    let result = f.deploy(z, &session, &upload_id).await;
    assert!(!result.contains("no upload"), "the deploy found the upload: {result}");
    assert_eq!(f.held(), vec![0; NODES], "the deploy took it at the home");
    eprintln!("deploy result: {result}");
}

// A cancellation sent to a node that does not run the deploy goes to every
// node, and ends the call at the home, which runs the deploy for a client of
// another: the call answers at once with how far the deploy has got, and the
// deploy, which is not the call's, runs on.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancellation_reaches_the_node_running_the_deploy() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("1", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;

    let running = f.d.send(others[0], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(home, 1, "the deploy runs at the home").await;

    let cancel = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": 7, "reason": "the user changed their mind" },
    });
    let resp = f.rpc(others[1], &session, cancel).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    // Well within the time a call follows its deploy for: the cancellation
    // is what ended it.
    let answer = tokio::time::timeout(Duration::from_secs(20), running)
        .await
        .expect("the call answered")
        .unwrap();
    assert!(result_of(&answer).contains("in_progress"), "{answer}");
    assert_eq!(f.running()[home], 1, "the deploy runs on");
}

// A client that leaves a forwarded deploy leaves the deploy running:
// dropping the answer at the node it reached drops the stream to the home,
// which ends that call and nothing else. The same call, through any node,
// finds the deploy at the home and follows it, and begins no second one.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_leaving_a_forwarded_deploy_leaves_it_running_at_the_home() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("1", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;

    let answer = f.d.send(others[1], f.deploy_request(&session, &upload_id)).await;
    assert_eq!(answer.status(), StatusCode::OK);
    f.until_running(home, 1, "the deploy runs at the home").await;
    drop(answer);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(f.running()[home], 1, "the deploy runs on without its client");
    for via in [others[0], home] {
        let again = f.d.send(via, f.deploy_request(&session, &upload_id)).await;
        assert!(still_following(again).await, "the same call follows the deploy, via {via}");
    }
    let running = f.running();
    assert_eq!((running[home], running.iter().sum::<usize>()), (1, 1), "one deploy: {running:?}");
}

// With the home cut off, a mint goes to the next node in the session's
// ranking; a PUT on a ticket of the home is refused with "upload again", and
// a deploy of an upload it holds says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_that_is_down_is_passed_over() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    let upload_id = f.uploaded(others[0], &session).await;
    let next = f.fleets[0].ranked(&session.sid)[1].clone();

    f.cut_off(home).await;
    let resp = f.put(others[0], &ticket, bundle()).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(text(resp).await.contains("call icp_deploy_upload for a new ticket"));

    let result = f.deploy(others[0], &session, &upload_id).await;
    assert!(
        result.contains("is unavailable") && result.contains("upload the bundle again"),
        "{result}"
    );

    let ticket = f.mint(others[0], &session).await;
    assert!(ticket.starts_with(&format!("{next}.")), "the next home mints: {ticket}");
}

// A request that came over the peer channel is served where it lands, and
// only the deploy hops are: anything else is refused there.
#[tokio::test(flavor = "multi_thread")]
async fn the_peer_listener_serves_the_deploy_hops_alone() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    let request = Request::post("/")
        .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(())
        .unwrap();
    let (parts, ()) = request.into_parts();
    let resp = f.fleets[0]
        .forward(&name(1), Route::Mint, &parts, PROD.path, Body::from(list.to_string()))
        .await
        .expect("node-1 answers");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let (parts, ()) =
        Request::get("/.well-known/oauth-authorization-server").body(()).unwrap().into_parts();
    let resp = f.fleets[0].forward(&name(1), Route::Mint, &parts, "", Body::empty()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "nothing else is served to peers");
}

// ---- Copies ----------------------------------------------------------------

/// What each node holds, by node index, given the indices holding one.
fn holding(nodes: &[usize]) -> Vec<usize> {
    (0..NODES).map(|i| usize::from(nodes.contains(&i))).collect()
}

// An upload is copied, as it arrives, to the next nodes in its session's
// ranking: the id names the holders in rank order, and each holds it.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_is_copied_to_the_next_nodes_in_its_ranking() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let answer = f.upload(rank[3], &session).await;
    let upload_id = answer["upload_id"].as_str().unwrap();
    let named = rank[..3].iter().map(|&i| name(i)).collect::<Vec<_>>().join(".");
    assert!(upload_id.starts_with(&format!("{named}.")), "{upload_id}");
    assert_eq!(answer["copies"], 3);
    assert_eq!(f.held(), holding(&rank[..3]));
}

// With nodes down, the copies go to the next that are up, as many as there
// are: never refused for want of them.
#[tokio::test(flavor = "multi_thread")]
async fn fewer_nodes_up_make_fewer_copies() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.cut_off(rank[1]).await;
    f.cut_off(rank[2]).await;
    let answer = f.upload(rank[0], &session).await;
    assert_eq!(answer["copies"], 2, "{answer}");
    let upload_id = answer["upload_id"].as_str().unwrap();
    assert!(upload_id.starts_with(&format!("{}.{}.", name(rank[0]), name(rank[3]))), "{upload_id}");
    assert_eq!(f.held(), holding(&[rank[0], rank[3]]));
}

// A copy that falls behind the client is cut off rather than slowing the
// upload: here every copy, with no room to fall behind in.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_falls_behind_is_cut_off() {
    let f = Fleets::with("3", None, Timing { copy_buffer: 1, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let answer = f.upload(rank[1], &session).await;
    assert_eq!(answer["copies"], 1, "{answer}");
    assert_eq!(f.held(), holding(&rank[..1]), "the home alone holds it");
    for &i in &rank[1..3] {
        assert!(!f.fleets[rank[0]].is_down(&name(i)), "a copy cut off is not its node's fault");
    }
    // The cut-off copies were never committed.
    for &i in &rank[1..3] {
        let key = upload_key(answer["upload_id"].as_str().unwrap()).to_string();
        let state = f.d.nodes[i].server.deploys().fleet().unwrap().store().unwrap().state_of(&key);
        assert!(matches!(state, HolderState::Unknown), "{state:?}");
    }
}

// A deploy at the home uses the upload up everywhere: the home tells the
// others `done`, they drop their copies, and the id deploys nowhere again.
#[tokio::test(flavor = "multi_thread")]
async fn a_deploy_at_the_home_removes_the_copies() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let result = f.deploy(rank[3], &session, &upload_id).await;
    assert!(result.contains("mcp_prepare_delegation"), "it ran: {result}");
    f.until_held(&[0; NODES], "the copies are dropped").await;
    let again = f.deploy(rank[3], &session, &upload_id).await;
    assert!(again.contains("no longer held anywhere"), "{again}");
}

// A home that stops hands back the uploads waiting there: the next deploy
// runs from the first copy at once, whose `done` then drops the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_home_hands_back_and_a_copy_deploys() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;

    f.d.nodes[rank[0]].server.deploys().stop();
    f.fleets[rank[0]].flush(Duration::from_secs(5)).await;
    let result = f.deploy(rank[3], &session, &upload_id).await;
    assert!(result.contains("mcp_prepare_delegation"), "it ran: {result}");
    f.until_held(&[0; NODES], "the first copy deployed, and the rest dropped").await;
}

// A home cut off from the fleet is waited out: until it has been
// unreachable for the fence, the copies refuse (the client is told when to
// retry); after, the first copy deploys.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_waits_out_the_fence_for_a_home_cut_off() {
    let fence = Duration::from_secs(2);
    let f = Fleets::with("3", None, Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;

    f.cut_off(rank[0]).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("retry in"), "{refused}");
    assert_eq!(f.held(), holding(&rank[..3]), "nothing deployed");

    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let result = f.deploy(rank[3], &session, &upload_id).await;
    assert!(result.contains("mcp_prepare_delegation"), "the first copy ran: {result}");
    f.until_held(&holding(&rank[..1]), "the second copy dropped").await;
}

// A home that restarted knows nothing of the upload: the first copy deploys
// at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_home_lets_the_first_copy_deploy() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;

    f.restart(rank[0]).await;
    assert_eq!(f.held(), holding(&rank[1..3]), "the home's upload went with its process");
    let result = f.deploy(rank[3], &session, &upload_id).await;
    assert!(result.contains("mcp_prepare_delegation"), "the first copy ran: {result}");
    f.until_held(&[0; NODES], "the second copy dropped").await;
}

// The order of an id is the client's to edit, but a copy keeps the order its
// home gave it: with the home up, the deploy runs there, whatever the id says.
#[tokio::test(flavor = "multi_thread")]
async fn a_reordered_id_still_deploys_at_the_home() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id);
    let reordered = format!("{}.{}.{}.{key}", name(rank[2]), name(rank[1]), name(rank[0]));
    let result = f.deploy(rank[3], &session, &reordered).await;
    assert!(result.contains("mcp_prepare_delegation"), "it ran: {result}");
    let home = f.d.nodes[rank[0]].server.deploys().fleet().unwrap().store().unwrap().state_of(key);
    assert_eq!(home, HolderState::Done, "at the home");
    f.until_held(&[0; NODES], "the copies dropped").await;
}

// A home stopping in the middle of a deploy hands it back once the deploy
// has ended: a retry with the same id runs from a copy, with no new upload.
#[tokio::test(flavor = "multi_thread")]
async fn a_deploy_cut_short_by_its_home_stopping_is_retried_from_a_copy() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("3", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();

    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;
    f.d.nodes[rank[0]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(30), running).await.unwrap().unwrap();
    assert!(result_of(&answer).contains("interrupted"), "{answer}");
    f.until_state(rank[0], &key, HolderState::HandedBack, "the home hands it back").await;
    f.fleets[rank[0]].flush(Duration::from_secs(5)).await;

    let retry = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let retry = tokio::spawn(async move { text(retry.await).await });
    f.until_running(rank[1], 1, "the retry runs at the first copy").await;
    retry.abort();
}

// An upload handed back takes the results of its deploys with it. A deploy
// that ran at the home and did not finish leaves the upload for another
// deploy; when the home then stops, the copy that deploys the upload next is
// asked for that first deploy again by a client that never read how it
// ended. It answers with the home's result, and runs nothing: run again from
// the same mapping, the deploy would create a second set of the canisters
// the first one created.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_back_upload_brings_the_results_of_its_deploys() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;

    // A deploy of it that ran at the home, was interrupted after it created
    // a canister, and left the upload waiting there: as the home recorded it.
    let arguments = json!({ "bundle_upload": upload_id, "environment": "ic" });
    let home = &f.d.nodes[rank[0]].server;
    let named = home.deploy_tools(home.deploys()).names(&session.sid, &arguments).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let output = json!({
        "status": "interrupted", "environment": "ic", "network": "ic",
        "canisters": ["backend"],
        "created": [{ "name": "backend", "canister_id": "aaaaa-aa" }],
        "canister_ids": { "backend": "aaaaa-aa" },
        "error": "the deploy was interrupted", "log": ["  create backend: ok"],
        "attempt": 1, "elapsed_secs": 3,
    });
    let record = json!({
        "key": named, "bundle": key, "environment": "ic", "attempt": 1,
        "began_at": now - 3, "ended_at": now,
        "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": ["  create backend: ok"],
        "end": { "Ran": { "output": output, "is_error": true } },
    });
    assert_eq!(home.deploys().jobs().adopt(vec![record]).await, 1);

    // The home stops, and is gone.
    home.deploys().stop();
    f.fleets[rank[0]].flush(Duration::from_secs(5)).await;
    f.cut_off(rank[0]).await;
    for copy in &rank[1..3] {
        let results = f.d.nodes[*copy].server.deploys().jobs().results_of(&key);
        assert_eq!(results.len(), 1, "the copy on node {copy} has the result");
    }

    // The same call, through a node that holds nothing: answered by the
    // first copy with the home's result, and nothing runs anywhere.
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    assert!(answer.contains("interrupted") && answer.contains("aaaaa-aa"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
    assert_eq!(f.state_on(rank[1], &key), HolderState::Held, "its copy is left to deploy");
}

// How many deploys took an upload goes to its copies with how many of them
// never began: a copy counts only the ones that ran against the five the
// upload gets. Here its home was asked for it five times and began none
// (each claim was refused), and the copies are left able to deploy it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_is_told_how_many_deploys_never_began() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;

    let most = imcp2_core::deploy::MAX_DEPLOYS_PER_UPLOAD;
    let home = f.store_on(rank[0]);
    for _ in 0..most {
        let mut taken = home.take(&upload_id, &session.sid).await.expect("still there");
        taken.not_begun();
    }
    assert_eq!(home.counts_of(&key), (most, most));
    for copy in &rank[1..3] {
        let store = f.store_on(*copy);
        let started = std::time::Instant::now();
        while store.counts_of(&key) != (most, most) {
            let counts = store.counts_of(&key);
            assert!(started.elapsed() < Duration::from_secs(20), "node {copy} has {counts:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    // And one of them deploys it, were the home to go.
    let taken = f.store_on(rank[1]).take(&upload_id, &session.sid).await;
    assert!(taken.is_ok_and(|taken| !taken.is_last()), "never deployed, and still deployable");
}

// A node that runs a deploy and can tell none of the upload's other holders
// so ends the deploy itself: to them it is a node that is gone, and once the
// fence has run out one of them deploys its copy. The deploy has ended by
// then. While it can tell them, the deploy runs for as long as it takes.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_can_tell_no_holder_its_deploy_runs_ends_it() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(4);
    let f = Fleets::with("3", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[0], &session).await;
    let key = upload_key(&upload_id).to_string();

    let call = f.d.send(rank[0], f.deploy_request(&session, &upload_id)).await;
    f.until_running(rank[0], 1, "the deploy runs at the home").await;
    // Told every third of the fence, the holders hear of it: it runs on.
    tokio::time::sleep(fence).await;
    assert_eq!(f.running()[rank[0]], 1, "it runs while its holders can be told");

    f.isolate(rank[0]).await;
    f.until_running(rank[0], 0, "cut off from every holder, the home ends its deploy").await;
    // The upload is the other holders' from here: one of them deploys it
    // once the fence lets it, and kept here too it could be deployed on both
    // sides, by a call that reaches this node meanwhile.
    assert_eq!(f.state_on(rank[0], &key), HolderState::HandedBack);
    let answer = result_of(&text(call).await);
    assert!(answer.contains("interrupted the deploy before it began"), "{answer}");
}

// A holder that asks a node what became of an upload is told, with a `handed
// back`, the results of the upload's deploys there: it may act on that answer
// before the node's own word of the hand-back has reached it, and would
// otherwise deploy its copy without the result it needs to know of. Here the
// node's word never goes out at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_asks_is_told_the_results_with_the_hand_back() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;
    let home = &f.d.nodes[rank[0]].server;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let output = json!({
        "status": "interrupted", "environment": "ic", "network": "ic", "canisters": [],
        "created": [], "canister_ids": { "backend": "aaaaa-aa" }, "log": [],
        "attempt": 1, "elapsed_secs": 3,
    });
    let record = json!({
        "key": "0".repeat(64), "bundle": key, "environment": "ic", "attempt": 1,
        "began_at": now - 3, "ended_at": now, "given": {}, "ids": {}, "log": [],
        "end": { "Ran": { "output": output, "is_error": true } },
    });
    assert_eq!(home.deploys().jobs().adopt(vec![record]).await, 1);
    // Nothing the home sends arrives; what it is asked, it answers.
    f.fleets[rank[0]].isolate();
    home.deploys().stop();
    let copy = &f.d.nodes[rank[1]].server;
    assert!(copy.deploys().jobs().results_of(&key).is_empty(), "the push did not arrive");
    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    assert_eq!(verdict, copies::Verdict::Serve, "the home handed it back");
    assert_eq!(copy.deploys().jobs().results_of(&key).len(), 1, "told with the answer");
}

// A copy that deploys an upload its home handed back does not end the deploy
// for being unable to tell that home: the home deploys it no more, so there
// is nobody to lose. With two holders, a deploy taken over while the home is
// down would otherwise be ended again and again.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_deploying_a_handed_back_upload_does_not_wait_on_its_home() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(4);
    let f = Fleets::with("2", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.d.nodes[rank[0]].server.deploys().stop();
    f.fleets[rank[0]].flush(Duration::from_secs(5)).await;
    f.isolate(rank[0]).await;

    let call = f.d.send(rank[3], f.deploy_request(&session, &upload_id)).await;
    f.until_running(rank[1], 1, "the copy deploys it").await;
    // Past the time a node that had lost its holders would give itself.
    tokio::time::sleep(fence).await;
    assert_eq!(f.running()[rank[1]], 1, "it runs on, its home being gone for good");
    drop(call);
}

// A holder that hands its copy back while the deploy runs elsewhere (it is
// restarting) is no longer one the runner can lose: the runner does not end
// a healthy deploy for being unable to tell a node that deploys the upload
// no more. Here it is the only other holder, and it stays away.
#[tokio::test(flavor = "multi_thread")]
async fn a_runner_does_not_wait_on_a_holder_that_handed_back_meanwhile() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(4);
    let f = Fleets::with("2", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[0], &session).await;
    let call = f.d.send(rank[0], f.deploy_request(&session, &upload_id)).await;
    f.until_running(rank[0], 1, "the deploy runs at the home").await;

    f.d.nodes[rank[1]].server.deploys().stop();
    f.fleets[rank[1]].flush(Duration::from_secs(5)).await;
    f.isolate(rank[1]).await;
    tokio::time::sleep(fence).await;
    assert_eq!(f.running()[rank[0]], 1, "it runs on: nobody is left to deploy the upload");
    drop(call);
}

/// What each node holds when the nodes `holders` hold one upload each.
fn held_by(holders: &[usize]) -> [usize; NODES] {
    let mut held = [0; NODES];
    for holder in holders {
        held[*holder] = 1;
    }
    held
}

// ---- Review follow-ups -----------------------------------------------------

impl Fleets {
    /// Serve node `i`'s peer listener again at its address, after
    /// [`Self::cut_off`]: the same process, reachable again.
    async fn reconnect(&mut self, i: usize) {
        let listener = bound_again(self.fleets[i].config().listen).await;
        let fleet = self.fleets[i].clone();
        let peer_app = Router::new()
            .nest_service(PROD.path, self.d.nodes[i].server.mcp_router())
            .merge(fleet.routes());
        let stop = CancellationToken::new();
        tokio::spawn(fleet.serve(listener, peer_app, vec![PROD.path.to_string()], stop.clone()));
        self.stops[i] = stop;
    }

    /// Cut node `i` off, and leave its address taking connections that never
    /// complete a handshake: a node that hangs rather than refuses.
    async fn hang(&self, i: usize) {
        let address = self.fleets[i].config().listen;
        self.cut_off(i).await;
        let silent = bound_again(address).await;
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((connection, _)) = silent.accept().await {
                held.push(connection);
            }
        });
    }

    /// What node `i` says of the upload `key`.
    fn state_on(&self, i: usize, key: &str) -> HolderState {
        self.d.nodes[i].server.deploys().fleet().unwrap().store().unwrap().state_of(key)
    }

    /// Wait until node `i` says `state` of the upload `key`. A deploy's
    /// answer goes out before its run lets the upload go, which is what
    /// hands it back or uses it up: a test that acts on that must wait for
    /// it, not for the answer.
    async fn until_state(&self, i: usize, key: &str, state: HolderState, what: &str) {
        let started = std::time::Instant::now();
        while self.state_on(i, key) != state {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "{what}: {:?}",
                self.state_on(i, key)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// The id is read as the tool reads it: padded with spaces, it still deploys
// at the home. Stripped of every node name, it is judged where it lands like
// any other, so a copy there waits on its home and is not deployed past it.
#[tokio::test(flavor = "multi_thread")]
async fn an_id_is_read_as_the_tool_reads_it_and_judged_where_it_lands() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();

    let bare = f.deploy(rank[1], &session, &key).await;
    assert!(bare.contains("holds it") && bare.contains("retry in"), "{bare}");
    assert_eq!(f.held(), holding(&rank[..3]), "nothing deployed past the home");

    let padded = f.deploy(rank[3], &session, &format!("  {upload_id} ")).await;
    assert!(padded.contains("mcp_prepare_delegation"), "it ran: {padded}");
    assert_eq!(f.state_on(rank[0], &key), HolderState::Done, "at the home");
}

// A holder that refuses for now is what the client hears, not a holder past
// it that could not be reached, so it retries rather than uploading again.
// An id naming a node over and over tries it once.
#[tokio::test(flavor = "multi_thread")]
async fn a_holders_refusal_is_said_over_a_later_holder_unreachable() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id);

    f.cut_off(rank[2]).await;
    let (first, second) = (name(rank[1]), name(rank[2]));
    let skipped = format!("{first}.{first}.{second}.{second}.{key}");
    assert_eq!(f.fleets[0].in_order(&super::copies::holders_of(&skipped)), [first, second]);
    let result = f.deploy(rank[3], &session, &skipped).await;
    assert!(result.contains("holds it") && result.contains("retry in"), "{result}");
    assert!(!result.contains("unavailable"), "{result}");
}

// A node that is stopping mints no ticket for its peers: it would refuse
// the upload. The mint goes to the next node in the session's ranking.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_node_mints_no_ticket_for_its_peers() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.d.nodes[rank[0]].server.deploys().stop();
    let ticket = f.mint(rank[2], &session).await;
    assert!(ticket.starts_with(&format!("{}.", name(rank[1]))), "{ticket}");
    let ticket = f.mint(rank[0], &session).await;
    assert!(ticket.starts_with(&format!("{}.", name(rank[1]))), "nor for itself: {ticket}");
}

// An upload its home refuses (here, on a ticket already spent) asks no node
// for a copy: the session's copies of its last upload stay where they are.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_the_home_refuses_disturbs_no_copy() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let ticket = f.mint(rank[3], &session).await;
    let resp = f.put(rank[3], &ticket, bundle()).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let key = upload_key(json(resp).await["upload_id"].as_str().unwrap()).to_string();

    let home = &f.fleets[rank[0]];
    let spent = home.receive_with_copies(&ticket, &session.sid, None, Body::from(bundle())).await;
    assert!(matches!(spent, Err(imcp2_core::deploy::ReceiveError::UnknownTicket)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(f.held(), holding(&rank[..3]));
    for &i in &rank[1..3] {
        assert_eq!(f.state_on(i, &key), HolderState::Held, "node {i} keeps its copy");
    }
}

// A copy pinned to a deploy by its `taken` asks the node running it, rather
// than waiting out the upload. A runner cut off both ways, which never says
// what became of its deploy and sends no more `taken`, is waited out for the
// fence, and the copy does not deploy then either: a deploy began, and what
// it created is not known. Once the runner can be asked, it says (here: it
// ended its own deploy when it was cut off, before anything was created, and
// handed the upload back), and the copy deploys.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_pinned_to_a_runner_cut_off_waits_out_the_fence_alone() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(2);
    let mut f = Fleets::with("3", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();

    let running = f.d.send(rank[0], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;
    let started = std::time::Instant::now();
    while f.state_on(rank[1], &key) != HolderState::RunningElsewhere {
        assert!(started.elapsed() < Duration::from_secs(10), "the copy hears `taken`");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    f.isolate(rank[0]).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("unreachable") && refused.contains("retry in"), "{refused}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    let began = format!("was begun on {}", name(rank[0]));
    assert!(refused.contains(&began) && refused.contains("may have created"), "{refused}");
    assert_eq!(f.running()[rank[1]], 0, "the copy deploys nothing it cannot account for");

    f.until_running(rank[0], 0, "cut off from every holder, the home ended its deploy").await;
    f.reconnect(rank[0]).await;
    let retry = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let retry = tokio::spawn(async move { text(retry.await).await });
    f.until_running(rank[1], 1, "the retry runs at the first copy").await;
    retry.abort();
    running.abort();
}

// A node relaying a deploy call ends that call as it stops: the node running
// the deploy is told, answers with how far the deploy has got, and the answer
// reaches the client through the relaying node. The deploy is the home's, and
// runs on there.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_node_ends_the_calls_it_relays_and_not_their_deploys() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("1", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;

    let running = f.d.send(others[1], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(home, 1, "the deploy runs at the home").await;
    f.d.nodes[others[1]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(20), running)
        .await
        .expect("the call answered")
        .unwrap();
    assert!(result_of(&answer).contains("in_progress"), "{answer}");
    assert_eq!(f.running()[home], 1, "the deploy runs on at the home");
}

// A public URL is read as the servers read it: a bare host will do.
#[test]
fn the_fleet_reads_the_public_url_as_the_servers_do() {
    let config = FleetConfig::parse("node-0=https://h0:1", "node-0", "127.0.0.1:1", None).unwrap();
    let keys = crate::shared::PeerKeys::new(
        &crate::shared::test_vectors::keys(),
        &config.own,
        &config.names(),
        Arc::new(|| None),
    )
    .unwrap();
    let fleet = Fleet::with_keys(config, keys, "MCP.example.com:8443/mcp", timing()).unwrap();
    assert_eq!(fleet.public_host, "mcp.example.com:8443");
}

// A relaying node that stops ends the call it relays and leaves the deploy
// where it runs: nothing is handed back, no copy deploys, and the same call
// through another node follows the deploy at the home.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_stopping_leaves_the_deploy_for_the_same_call_to_follow() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("3", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();

    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;
    f.d.nodes[rank[3]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(20), running)
        .await
        .expect("the call answered")
        .unwrap();
    assert!(result_of(&answer).contains("in_progress"), "{answer}");
    assert_eq!(f.state_on(rank[0], &key), HolderState::Running, "not handed back");

    let again = f.d.send(rank[2], f.deploy_request(&session, &upload_id)).await;
    assert!(still_following(again).await, "the same call follows the deploy at the home");
    let running = f.running();
    assert_eq!((running[rank[0]], running[rank[1]]), (1, 0), "no copy deploys: {running:?}");
}

// An upload whose client body fails on its way to the node holding the
// ticket is not held against that node: it is not marked down, nor counted
// as a forward that could not reach it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_body_failing_on_a_forwarded_upload_marks_no_peer_down() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    let registry = prometheus::Registry::new();
    f.fleets[others[0]].report_to(FleetMetrics::register(&registry).unwrap());
    let chunks: Vec<Result<axum::body::Bytes, std::io::Error>> = vec![
        Ok(axum::body::Bytes::from(bundle()[..8].to_vec())),
        Err(std::io::Error::other("the client went away")),
    ];
    let request = Request::put(format!("{}{}", PROD.path, crate::deploy::UPLOAD_PATH))
        .header(imcp2_core::deploy::TICKET_HEADER, &ticket)
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap();
    let resp = f.d.send(others[0], request).await;
    assert_ne!(resp.status(), StatusCode::CREATED);
    assert!(!f.fleets[others[0]].is_down(&name(home)), "the home is not at fault");
    let mut text = String::new();
    prometheus::TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
    let line = r#"imcp2_deploy_forwarded_total{outcome="unreachable",route="upload"} 0"#;
    assert!(text.contains(line), "not counted as unreachable:\n{text}");
}

// A deploy is kept among the calls from the moment it is routed: a
// cancellation that comes while a holder is still being tried stops it
// before it begins, though the fence would then have let a copy run it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancellation_while_a_deploy_is_routed_stops_it_before_it_begins() {
    let f = Fleets::with("3", None, Timing { fence: Duration::ZERO, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.hang(rank[0]).await;

    let routed = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let routed = tokio::spawn(async move { text(routed.await).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let cancel = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": 7, "reason": "the user changed their mind" },
    });
    assert_eq!(f.rpc(rank[3], &session, cancel).await.status(), StatusCode::ACCEPTED);
    let answer = tokio::time::timeout(Duration::from_secs(20), routed).await.unwrap().unwrap();
    assert!(answer.contains("cancelled before a deploy began"), "{answer}");
    assert_eq!(f.held(), holding(&rank[..3]), "no holder took the upload");
}

// A node that stops gives up an upload it is forwarding, as it gives up one
// it receives: a client trickling its body cannot hold the drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_node_gives_up_an_upload_it_forwards() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (_, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    let first: Result<axum::body::Bytes, std::io::Error> =
        Ok(axum::body::Bytes::from(bundle()[..8].to_vec()));
    let body = futures_util::StreamExt::chain(
        futures_util::stream::iter([first]),
        futures_util::stream::pending(),
    );
    let request = Request::put(format!("{}{}", PROD.path, crate::deploy::UPLOAD_PATH))
        .header(imcp2_core::deploy::TICKET_HEADER, &ticket)
        .body(Body::from_stream(body))
        .unwrap();
    let put = f.d.send(others[0], request);
    let put = tokio::spawn(put);
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.d.nodes[others[0]].server.deploys().stop();
    let resp = tokio::time::timeout(Duration::from_secs(5), put).await.expect("answered").unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// A copy that takes over from a home cut off tells it `taken` again within
// seconds, not at the next refresh: once the home is back, its upload is
// pinned to that run, and it does not deploy it too.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_back_from_a_cut_hears_the_copys_run_within_seconds() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(2);
    let mut f = Fleets::with("3", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();

    f.cut_off(rank[0]).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("retry in"), "{refused}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[1], 1, "the first copy runs it").await;
    assert_eq!(f.state_on(rank[0], &key), HolderState::Held, "the home has not heard");

    f.reconnect(rank[0]).await;
    let started = std::time::Instant::now();
    while f.state_on(rank[0], &key) != HolderState::RunningElsewhere {
        assert!(started.elapsed() < Duration::from_secs(15), "the home hears `taken`");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    running.abort();
}

// ---- Fourth review ---------------------------------------------------------

impl Fleets {
    /// Serve node `i`'s peer listener again at its address, each request
    /// passing `through` first: a node that delays, holds or refuses some of
    /// what its peers send it.
    async fn serve_through<F, Fut>(&mut self, i: usize, through: F)
    where
        F: Fn(axum::extract::Request, axum::middleware::Next) -> Fut
            + Clone
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = Response> + Send + 'static,
    {
        self.cut_off(i).await;
        let listener = bound_again(self.fleets[i].config().listen).await;
        let fleet = self.fleets[i].clone();
        let peer_app = Router::new()
            .nest_service(PROD.path, self.d.nodes[i].server.mcp_router())
            .merge(fleet.routes())
            .layer(axum::middleware::from_fn(through));
        let stop = CancellationToken::new();
        tokio::spawn(fleet.serve(listener, peer_app, vec![PROD.path.to_string()], stop.clone()));
        self.stops[i] = stop;
    }
}

/// Whether `request` is a deploy hop forwarded to a node's MCP endpoint.
fn is_forwarded_hop(request: &axum::extract::Request) -> bool {
    request.method() == axum::http::Method::POST
        && request.uri().path().trim_end_matches('/') == PROD.path
}

/// Whether `request` is a copy's `PUT` from its home.
fn is_copy_put(request: &axum::extract::Request) -> bool {
    request.method() == axum::http::Method::PUT
        && request.uri().path().starts_with("/peer/v1/replicas/")
}

// A node that is stopping starts no holder's attempt at a deploy it would
// relay: it says so, and every holder keeps the upload for the retry.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_relay_starts_no_holders_attempt() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.d.nodes[rank[3]].server.deploys().stop();
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    assert!(answer.contains("this server is stopping"), "{answer}");
    assert_eq!(f.held(), holding(&rank[..3]), "every holder keeps the upload");
}

// A holder that takes a relayed deploy and never answers cannot hold the
// relay's drain: once the relay stops, the call answers within the drain,
// though the holder's head timeout is longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_never_answers_cannot_hold_a_stopping_relay() {
    let drain = Duration::from_secs(1);
    let mut f = Fleets::with("1", None, Timing { drain, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            std::future::pending::<()>().await;
        }
        next.run(request).await
    })
    .await;

    let routed = f.d.send(others[1], f.deploy_request(&session, &upload_id));
    let routed = tokio::spawn(async move { text(routed.await).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stopped = std::time::Instant::now();
    f.d.nodes[others[1]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(5), routed)
        .await
        .expect("answered within the drain")
        .unwrap();
    assert!(answer.contains("stopped before the node holding this upload"), "{answer}");
    assert!(stopped.elapsed() < timing().head, "not held to the head timeout");
}

// A relay's stop that reaches the holder before the holder keeps the call
// (it is still being admitted) is sent again until the holder confirms it:
// the call ends there, before its deploy began or as soon as it follows one,
// and no upload is used up for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_relays_stop_that_comes_before_the_holder_keeps_the_call_is_sent_again() {
    let (_silent, ic_url) = silent_ic();
    let mut f = Fleets::calling("3", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.serve_through(rank[0], |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        next.run(request).await
    })
    .await;

    let routed = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let routed = tokio::spawn(async move { text(routed.await).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.d.nodes[rank[3]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(10), routed)
        .await
        .expect("the deploy answered")
        .unwrap();
    let result = result_of(&answer);
    let (running, state) = (f.running()[rank[0]], f.state_on(rank[0], &key));
    if result.contains("cancelled before a deploy began") {
        assert_eq!((running, state), (0, HolderState::Held), "nothing began");
    } else {
        assert!(result.contains("in_progress"), "{answer}");
        assert_eq!((running, state), (1, HolderState::Running), "the deploy it began runs on");
    }
}

/// Counts the requests a node holds open: one more while each lives.
struct Open(Arc<std::sync::atomic::AtomicUsize>);

impl Open {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

// A copy whose node takes the whole body and never answers is let go once
// its home stops waiting for it: its request does not live on.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_never_answers_is_let_go_with_its_request() {
    let commit_wait = Duration::from_secs(1);
    let mut f = Fleets::with("2", None, Timing { commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = open.clone();
    f.serve_through(rank[1], move |request, next: axum::middleware::Next| {
        let count = count.clone();
        async move {
            if !is_copy_put(&request) {
                return next.run(request).await;
            }
            let _open = Open::new(&count);
            let _ = axum::body::to_bytes(request.into_body(), usize::MAX).await;
            std::future::pending::<Response>().await
        }
    })
    .await;

    let answer = f.upload(rank[2], &session).await;
    assert_eq!(answer["copies"], 1, "the copy is left out: {answer}");
    let started = std::time::Instant::now();
    while open.load(std::sync::atomic::Ordering::SeqCst) != 0 {
        assert!(started.elapsed() < Duration::from_secs(5), "the copy's request lives on");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// An upload that a newer one of its session replaces while its copies are
// committed is over: a copy the newer upload passed over is withdrawn, and
// the id names the home alone, so no copy deploys the superseded bundle.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_replaced_while_its_copies_commit_leaves_no_copy() {
    let commit_wait = Duration::from_secs(3);
    let mut f = Fleets::with("2", None, Timing { commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    // The first copy's receipt comes late, and the second offer is refused:
    // the newer upload is copied elsewhere.
    let offers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    f.serve_through(rank[1], move |request, next: axum::middleware::Next| {
        let offers = offers.clone();
        async move {
            if request.uri().path().ends_with("/offer")
                && offers.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0
            {
                return StatusCode::CONFLICT.into_response();
            }
            let copy = is_copy_put(&request);
            let response = next.run(request).await;
            if copy {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            response
        }
    })
    .await;

    // A session holds one ticket at a time: the second is minted once the
    // first upload has arrived, while its copies are awaited.
    let first = f.mint(rank[2], &session).await;
    let replaced = f.d.send(rank[2], f.put_request(&first, bundle()));
    let replaced = tokio::spawn(async move { json(replaced.await).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = f.mint(rank[2], &session).await;
    let newer = json(f.put(rank[2], &second, bundle()).await).await;
    assert_eq!(newer["copies"], 2, "{newer}");
    let replaced = replaced.await.unwrap();
    assert_eq!(replaced["copies"], 1, "{replaced}");
    let key = upload_key(replaced["upload_id"].as_str().unwrap()).to_string();
    assert_eq!(replaced["upload_id"], format!("{}.{key}", name(rank[0])), "the home alone");
    f.until_held(&holding(&[rank[0], rank[2]]), "the newer upload, and no copy of the first").await;
    assert_ne!(f.state_on(rank[1], &key), HolderState::Held);
}

// ---- Fifth review ----------------------------------------------------------

impl Fleets {
    /// `icp_deploy_upload` for `session`, as a request.
    fn mint_request(&self, session: &Session) -> Request<Body> {
        let call = json!({ "name": "icp_deploy_upload", "arguments": {} });
        let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call });
        Request::post(PROD.path)
            .header(header::HOST, HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(message.to_string()))
            .unwrap()
    }
}

// A holder that sends the head of a refusal and never its body cannot hold
// the routing: the next holders are asked once the refusal has had its time.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_stalls_its_refusal_cannot_hold_the_routing() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.serve_through(rank[0], |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            let stalled =
                futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
            return (StatusCode::MISDIRECTED_REQUEST, Body::from_stream(stalled)).into_response();
        }
        next.run(request).await
    })
    .await;

    let answer =
        tokio::time::timeout(Duration::from_secs(20), f.deploy(rank[3], &session, &upload_id))
            .await
            .expect("the routing moved past the stalled refusal");
    assert!(answer.contains("retry"), "the holders below refused: {answer}");
}

// Once a node is stopping, the nodes it asks to mint share one deadline:
// nodes that take the mint and never answer cannot hold its drain, each to
// its own head timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_node_gives_its_mint_attempts_one_deadline() {
    let drain = Duration::from_secs(1);
    let mut f = Fleets::with("1", None, Timing { drain, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    for &node in &rank[..3] {
        f.serve_through(node, |request, next: axum::middleware::Next| async move {
            if is_forwarded_hop(&request) {
                std::future::pending::<()>().await;
            }
            next.run(request).await
        })
        .await;
    }

    let minting = f.d.send(rank[3], f.mint_request(&session));
    let minting = tokio::spawn(async move { text(minting.await).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stopped = std::time::Instant::now();
    f.d.nodes[rank[3]].server.deploys().stop();
    let answer = tokio::time::timeout(Duration::from_secs(5), minting)
        .await
        .expect("answered within the drain")
        .unwrap();
    assert!(answer.contains("no server can take an upload now"), "{answer}");
    assert!(stopped.elapsed() < timing().head, "not held to a head timeout");
}

// A cancellation goes to a node marked down as well: the mark says only that
// a request to it failed lately, and that node may still hold a deploy call
// of a client connected straight to it, which no other node relays.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancellation_reaches_a_node_marked_down() {
    let (_silent, ic_url) = silent_ic();
    let probe = Duration::from_secs(600);
    let f = Fleets::with("1", Some(ic_url), Timing { probe, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(home, &session).await;

    let running = f.d.send(home, f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(home, 1, "the deploy runs at the home").await;

    f.fleets[others[1]].health.failed(&name(home));
    assert!(f.fleets[others[1]].is_down(&name(home)));
    let cancel = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": 7, "reason": "the user changed their mind" },
    });
    let resp = f.rpc(others[1], &session, cancel).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let answer = tokio::time::timeout(Duration::from_secs(20), running)
        .await
        .expect("the call answered")
        .unwrap();
    assert!(result_of(&answer).contains("in_progress"), "{answer}");
}

// A home that begins to stop while the copies of an upload are committed
// hands it back as it names them, though the hand-back of the uploads
// waiting there has passed: a copy deploys it at once, not after the fence.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_named_as_its_home_stops_is_handed_back() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        let copy = is_copy_put(&request);
        let response = next.run(request).await;
        if copy {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        response
    })
    .await;

    let ticket = f.mint(rank[3], &session).await;
    let uploading = f.d.send(rank[3], f.put_request(&ticket, bundle()));
    let uploading = tokio::spawn(async move { json(uploading.await).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.d.nodes[rank[0]].server.deploys().stop();
    let answer = uploading.await.unwrap();
    assert_eq!(answer["copies"], 3, "{answer}");
    let upload_id = answer["upload_id"].as_str().unwrap().to_string();
    let key = upload_key(&upload_id).to_string();
    assert_eq!(f.state_on(rank[0], &key), HolderState::HandedBack);
    f.fleets[rank[0]].flush(Duration::from_secs(5)).await;
    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    assert_eq!(verdict, copies::Verdict::Serve, "the first copy deploys it now");
}

// A node that is stopping commits no copy: its home leaves it out, rather
// than have the holders below wait on a node that has stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_node_commits_no_copy() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        let copy = is_copy_put(&request);
        let response = next.run(request).await;
        if copy {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        response
    })
    .await;

    let ticket = f.mint(rank[3], &session).await;
    let uploading = f.d.send(rank[3], f.put_request(&ticket, bundle()));
    let uploading = tokio::spawn(async move { json(uploading.await).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.d.nodes[rank[1]].server.deploys().stop();
    let answer = uploading.await.unwrap();
    assert_eq!(answer["copies"], 2, "{answer}");
    let upload_id = answer["upload_id"].as_str().unwrap();
    assert!(!upload_id.contains(&name(rank[1])), "the stopping node is left out: {upload_id}");
}

// A home that restarted while a copy runs a deploy of the session runs no
// other deploy of that session until the copy's ends: the copy's `taken`
// names the session, and the home asks the copy before it deploys.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_home_runs_no_second_deploy_of_a_session_a_copy_runs() {
    let (_silent, ic_url) = silent_ic();
    let mut f = Fleets::calling("3", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let first = f.uploaded(rank[3], &session).await;
    f.restart(rank[0]).await;

    let running = f.d.send(rank[3], f.deploy_request(&session, &first));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[1], 1, "the first copy runs the deploy").await;

    let second = f.uploaded(rank[3], &session).await;
    assert!(second.starts_with(&format!("{}.", name(rank[0]))), "at the home: {second}");
    let verdict = f.fleets[rank[0]].verdict(&second, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[1]))), "{why}");
    let answer = f.deploy(rank[3], &session, &second).await;
    assert!(answer.contains("retry"), "{answer}");
    assert_eq!(f.running()[rank[0]], 0, "no second deploy at the home");

    // The copy's deploy outlives its call, and ends with its node.
    running.abort();
    f.d.nodes[rank[1]].server.deploys().stop();
    f.until_running(rank[1], 0, "the copy's deploy stopped with its node").await;
    let first_key = upload_key(&first).to_string();
    let handed_back = HolderState::HandedBack;
    f.until_state(rank[1], &first_key, handed_back, "the copy's node hands it back").await;
    f.fleets[rank[1]].flush(Duration::from_secs(5)).await;
    let verdict = f.fleets[rank[0]].verdict(&second, &session.sid).await;
    assert_eq!(verdict, copies::Verdict::Serve, "free once the copy's deploy ended");
}

// ---- Sixth review ----------------------------------------------------------

impl Fleets {
    /// A JSON-RPC call for `session` to `path`, with `Host: host`.
    fn call_at(&self, path: &str, host: &str, session: &Session, message: Value) -> Request<Body> {
        Request::post(path)
            .header(header::HOST, host)
            .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(message.to_string()))
            .unwrap()
    }
}

/// `tools/call` of `name` with `arguments`, as JSON-RPC.
fn tool_call(name: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": name, "arguments": arguments } })
}

// A hop whose `Host` the transport refuses is refused where it lands, as the
// transport refuses it, and goes nowhere: a forward carries no `Host`, and
// the peer listener puts the public one back. A cancellation under such a
// `Host` stops nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_hop_under_a_host_the_transport_refuses_goes_nowhere() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("1", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    let evil = "attacker.example";

    let mint = tool_call("icp_deploy_upload", json!({}));
    let resp = f.d.send(others[0], f.call_at(PROD.path, evil, &session, mint)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "the mint is refused");
    let deploy =
        tool_call("icp_deploy", json!({ "bundle_upload": upload_id, "environment": "ic" }));
    let resp = f.d.send(others[0], f.call_at(PROD.path, evil, &session, deploy)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "the deploy is refused");
    assert_eq!(f.running()[home], 0, "and never reached the home");

    let running = f.d.send(home, f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(home, 1, "the deploy runs at the home").await;
    let cancel = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": 7, "reason": "not from here" },
    });
    for node in [home, others[1]] {
        let resp = f.d.send(node, f.call_at(PROD.path, evil, &session, cancel.clone())).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(f.running()[home], 1, "the deploy goes on");
    running.abort();
}

// A hop sent to a sub-path of the endpoint, which the router serves as the
// endpoint, is forwarded to the endpoint itself: it is served at the home,
// as it would be here.
#[tokio::test(flavor = "multi_thread")]
async fn a_hop_sent_to_a_sub_path_reaches_the_home() {
    let f = Fleets::new("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let sub = format!("{}/rpc", PROD.path);

    let mint = tool_call("icp_deploy_upload", json!({}));
    let answer = json(f.d.send(others[0], f.call_at(&sub, HOST, &session, mint)).await).await;
    let ticket = answer["result"]["structuredContent"]["ticket"].as_str().expect("a ticket");
    assert!(ticket.starts_with(&format!("{}.", name(home))), "minted at the home: {ticket}");
    let resp = f.put(others[1], ticket, bundle()).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let upload_id = json(resp).await["upload_id"].as_str().unwrap().to_string();

    let deploy =
        tool_call("icp_deploy", json!({ "bundle_upload": upload_id, "environment": "ic" }));
    let answer = text(f.d.send(others[1], f.call_at(&sub, HOST, &session, deploy)).await).await;
    let result = result_of(&answer);
    assert!(result.contains("mcp_prepare_delegation"), "it ran at the home: {answer}");
    assert_eq!(f.held(), vec![0; NODES], "the deploy took the upload");
}

// A home that takes a forwarded upload's body and never answers fails the
// forward once its time after the body's end has passed: the client is told
// to upload again, not left waiting.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_that_takes_an_upload_and_never_answers_fails_the_forward() {
    let (commit_wait, head) = (Duration::from_secs(1), Duration::from_secs(2));
    let mut f = Fleets::with("1", None, Timing { commit_wait, head, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        let upload = request.method() == axum::http::Method::PUT
            && request.uri().path().ends_with(crate::deploy::UPLOAD_PATH);
        if !upload {
            return next.run(request).await;
        }
        let _ = axum::body::to_bytes(request.into_body(), usize::MAX).await;
        std::future::pending::<Response>().await
    })
    .await;

    let resp = tokio::time::timeout(Duration::from_secs(15), f.put(others[0], &ticket, bundle()))
        .await
        .expect("the forward gave up");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = text(resp).await;
    assert!(body.contains("upload again"), "{body}");
}

// A second fleet is turned away whole: the process's store and calls stay
// the first fleet's.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_fleet_is_turned_away_whole() {
    let mut f = Fleets::new("3").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let listen = listener.local_addr().unwrap().to_string();
    let config = FleetConfig::parse(&f.peers, &name(0), &listen, Some(&f.copies)).unwrap();
    let node = &mut f.d.nodes[0];
    let keys = node.shared.peer_keys(&config.own, &config.names()).unwrap();
    let second = Fleet::with_keys(config, keys, PUBLIC_URL, f.timing.clone()).unwrap();
    node.server.deploys().join_fleet(second.clone());
    let kept = node.server.deploys().fleet().expect("a fleet");
    assert!(Arc::ptr_eq(kept, &f.fleets[0]), "the first fleet is kept");
    assert!(second.store().is_none(), "the second is given no store");
    assert!(second.call_stopper.get().is_none(), "nor the calls");
}

// ---- Seventh review --------------------------------------------------------

// A node that keeps a forwarded upload open but stops taking its body (flow
// control then stops the relay reading it, so the body never ends) is given
// up on once no byte has gone to it for the idle limit: the relay answers,
// and holds it against the node.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_stops_taking_a_forwarded_upload_is_given_up_on() {
    let (upload_idle, head) = (Duration::from_millis(500), Duration::from_secs(1));
    let mut f = Fleets::with("1", None, Timing { upload_idle, head, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        let upload = request.method() == axum::http::Method::PUT
            && request.uri().path().ends_with(crate::deploy::UPLOAD_PATH);
        if !upload {
            return next.run(request).await;
        }
        let _kept = request;
        std::future::pending::<Response>().await
    })
    .await;

    // Far more than the flow-control windows and the send buffer hold, and
    // never ending while the node does not take it. (Were it all taken, the
    // answer's own wait, commit_wait and a head timeout, would outlast the
    // timeout below.)
    let chunk = axum::body::Bytes::from(vec![0u8; 64 * 1024]);
    let chunks =
        futures_util::stream::iter(std::iter::repeat_n(chunk, 256).map(Ok::<_, std::io::Error>));
    let request = Request::put(format!("{}{}", PROD.path, crate::deploy::UPLOAD_PATH))
        .header(imcp2_core::deploy::TICKET_HEADER, &ticket)
        .body(Body::from_stream(chunks))
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(8), f.d.send(others[0], request))
        .await
        .expect("the forward gave up");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(f.fleets[others[0]].is_down(&name(home)), "the node is held to it");
}

// A `taken` that comes late, after its node's deploy ended, hides no other
// node's run of the session: the home keeps each run on its own and asks
// each before it deploys, so it still sees the copy's run and refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_taken_hides_no_other_run_of_the_session() {
    let (_silent, ic_url) = silent_ic();
    let mut f = Fleets::calling("3", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let first = f.uploaded(rank[3], &session).await;
    f.restart(rank[0]).await;

    let running = f.d.send(rank[3], f.deploy_request(&session, &first));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[1], 1, "the first copy runs the deploy").await;
    let started = std::time::Instant::now();
    while f.fleets[rank[0]].runners_of(&session.sid).is_empty() {
        assert!(started.elapsed() < Duration::from_secs(10), "the home hears the copy's `taken`");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Another node's `taken` for a deploy of the session that has ended,
    // delivered late.
    f.fleets[rank[0]].runs(&session.sid, &name(rank[2]), &imcp2_core::deploy::Uploads::new_key());

    let second = f.uploaded(rank[3], &session).await;
    let verdict = f.fleets[rank[0]].verdict(&second, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[1]))), "{why}");
    running.abort();
}

// A copy whose commit goes unanswered (it took it, but its answer never
// came) may hold the upload, so it stays a holder: named in the id and in
// the kept copies' lists, waited on like any holder. Counted as failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_whose_commit_goes_unanswered_stays_a_holder() {
    let commit_wait = Duration::from_secs(2);
    let mut f = Fleets::with("3", None, Timing { commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        let commit = request.method() == axum::http::Method::POST
            && request.uri().path().ends_with("/commit");
        if !commit {
            return next.run(request).await;
        }
        let _ = next.run(request).await;
        std::future::pending::<Response>().await
    })
    .await;
    let registry = prometheus::Registry::new();
    f.fleets[rank[0]].report_to(FleetMetrics::register(&registry).unwrap());

    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    let named = vec![name(rank[0]), name(rank[1]), name(rank[2])];
    assert_eq!(upload_id, format!("{}.{key}", named.join(".")));
    let view = f.fleets[rank[2]].store().unwrap().copy_view(&key, &session.sid);
    assert_eq!(view.expect("the copy kept").holders, named, "the copy waits on it");
    let mut text = String::new();
    prometheus::TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
    for line in [
        r#"imcp2_deploy_replica_total{outcome="committed"} 1"#,
        r#"imcp2_deploy_replica_total{outcome="failed"} 1"#,
    ] {
        assert!(text.contains(line), "{line}:\n{text}");
    }
}

// A copy whose commit is refused holds nothing: it is left out of the id,
// and the kept copies are told to stop waiting on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_whose_commit_is_refused_is_left_out() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        if request.method() == axum::http::Method::POST && request.uri().path().ends_with("/commit")
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        next.run(request).await
    })
    .await;

    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    let named = vec![name(rank[0]), name(rank[2])];
    assert_eq!(upload_id, format!("{}.{key}", named.join(".")));
    let view = f.fleets[rank[2]].store().unwrap().copy_view(&key, &session.sid);
    assert_eq!(view.expect("the copy kept").holders, named, "the copy no longer waits on it");
}

// ---- Eighth review ---------------------------------------------------------

// A holder asks every node that said it runs the upload, not only the one its
// pin names: a `taken` that comes late, from a node whose hand-back it never
// heard, takes the pin over, and must not hide the run that goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_taken_for_the_same_upload_hides_no_run_of_it() {
    let (_silent, ic_url) = silent_ic();
    let fence = Duration::from_secs(1);
    let mut f = Fleets::with("3", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    // The home and the first copy are cut off (neither hands anything back):
    // once the fence has passed, the second copy runs the deploy.
    f.cut_off(rank[0]).await;
    f.cut_off(rank[1]).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("retry in"), "{refused}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[2], 1, "the second copy runs the deploy").await;

    // The first copy comes back, still holding its copy, and hears the run.
    f.reconnect(rank[1]).await;
    let store = f.fleets[rank[1]].store().unwrap().clone();
    let started = std::time::Instant::now();
    while store.copy_view(&key, &session.sid).and_then(|v| v.pinned_by) != Some(name(rank[2])) {
        assert!(started.elapsed() < Duration::from_secs(10), "the first copy hears `taken`");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A `taken` from the home, from before it was cut off, delivered late.
    let home = name(rank[0]);
    store.note(&key, &home, imcp2_core::deploy::HolderMessage::Taken);
    f.fleets[rank[1]].runs(&session.sid, &home, &key);
    assert_eq!(store.copy_view(&key, &session.sid).unwrap().pinned_by, Some(home));

    // The home is waited out for the fence; past it, it counts as gone, and
    // the run on the second copy is what keeps the first from deploying.
    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    assert!(matches!(verdict, copies::Verdict::Refuse(_)), "{verdict:?}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[2]))), "{why}");
    running.abort();
}

// A holder above that answers, but not with a state (another status, here a
// 403), is neither taken for gone nor waited out as unreachable: the copy
// refuses with what it got, and no fence count that never counts down.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_gives_no_usable_answer_is_said_so() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.serve_through(rank[0], |request, next: axum::middleware::Next| async move {
        let asked = request.method() == axum::http::Method::GET
            && request.uri().path().starts_with("/peer/v1/replicas/");
        if asked {
            return StatusCode::FORBIDDEN.into_response();
        }
        next.run(request).await
    })
    .await;
    let registry = prometheus::Registry::new();
    f.fleets[rank[1]].report_to(FleetMetrics::register(&registry).unwrap());

    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains("no usable answer") && why.contains("HTTP 403"), "{why}");
    assert!(!why.contains("unreachable"), "{why}");
    let mut text = String::new();
    prometheus::TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
    let line = r#"imcp2_deploy_failover_total{outcome="unusable"} 1"#;
    assert!(text.contains(line), "{line}:\n{text}");
}

// ---- Ninth review ----------------------------------------------------------

/// `response` with its body replaced by one that never ends.
fn stalled_body(response: Response) -> Response {
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    let stalled = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
    Response::from_parts(parts, Body::from_stream(stalled))
}

// A node that sends an upload's answer head and then stalls its body is
// given up on within the answer's wait, as one that sends nothing is: the
// relay answers, and holds it against the node.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_stalls_an_uploads_answer_body_is_given_up_on() {
    let (commit_wait, head) = (Duration::from_secs(1), Duration::from_secs(1));
    let mut f = Fleets::with("1", None, Timing { commit_wait, head, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let ticket = f.mint(others[0], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        let upload = request.method() == axum::http::Method::PUT
            && request.uri().path().ends_with(crate::deploy::UPLOAD_PATH);
        let response = next.run(request).await;
        if upload {
            stalled_body(response)
        } else {
            response
        }
    })
    .await;

    let answered = async {
        let resp = f.put(others[0], &ticket, bundle()).await;
        (resp.status(), text(resp).await)
    };
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(8), answered).await.expect("the relay answered");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(f.fleets[others[0]].is_down(&name(home)), "the node is held to it");
}

// A mint whose answer head came but whose body stalls is cut off at the
// relay's drain deadline once the relay is stopping, as a relayed deploy's
// answer is: it cannot hold the drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_mint_answer_cannot_hold_a_stopping_relay() {
    let drain = Duration::from_secs(1);
    let mut f = Fleets::with("1", None, Timing { drain, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        let hop = is_forwarded_hop(&request);
        let response = next.run(request).await;
        if hop {
            stalled_body(response)
        } else {
            response
        }
    })
    .await;

    let resp = f.d.send(others[0], f.mint_request(&session)).await;
    let reading = tokio::spawn(text(resp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.d.nodes[others[0]].server.deploys().stop();
    tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the answer ends within the drain")
        .unwrap();
}

// A copy not committed yet is refused, not passed over as absent: a deploy
// that reaches it as the last holder is not handed to the deploy tool, which
// would take the copy without the fence should the commit land meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_copy_is_refused_not_passed_over() {
    let commit_wait = Duration::from_secs(3);
    let mut f = Fleets::with("2", None, Timing { commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    // The copy's key is noted as it arrives, and its commit held back, so
    // the copy stays pending a while.
    let seen = Arc::new(std::sync::Mutex::new(None::<String>));
    let noting = seen.clone();
    f.serve_through(rank[1], move |request, next: axum::middleware::Next| {
        let noting = noting.clone();
        async move {
            let path = request.uri().path().to_string();
            if is_copy_put(&request) {
                let key = path.trim_start_matches("/peer/v1/replicas/").to_string();
                *noting.lock().unwrap() = Some(key);
            } else if request.method() == axum::http::Method::POST && path.ends_with("/commit") {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            next.run(request).await
        }
    })
    .await;
    let ticket = f.mint(rank[3], &session).await;
    let uploading = f.d.send(rank[3], f.put_request(&ticket, bundle()));
    let uploading = tokio::spawn(async move { uploading.await.status() });

    let store = f.fleets[rank[1]].store().unwrap().clone();
    let started = std::time::Instant::now();
    let key = loop {
        let key = seen.lock().unwrap().clone();
        if let Some(key) = key.filter(|key| store.state_of(key) == HolderState::Pending) {
            break key;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "the copy arrives, pending");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let verdict = f.fleets[rank[1]].verdict(&key, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("{verdict:?}") };
    assert!(why.contains("not committed yet"), "{why}");
    assert_eq!(uploading.await.unwrap(), StatusCode::CREATED);
}

// ---- Tenth review ----------------------------------------------------------

// A stopping relay's drain deadline runs from the stop itself: a mint it
// routes long after the stop gets no fresh deadline of its own, so the calls
// together cannot hold the process past it.
#[tokio::test(flavor = "multi_thread")]
async fn a_relays_drain_deadline_runs_from_its_stop() {
    let drain = Duration::from_secs(2);
    let mut f = Fleets::with("1", None, Timing { drain, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    for &node in &rank[..3] {
        f.serve_through(node, |request, next: axum::middleware::Next| async move {
            if is_forwarded_hop(&request) {
                std::future::pending::<()>().await;
            }
            next.run(request).await
        })
        .await;
    }
    f.d.nodes[rank[3]].server.deploys().stop();
    tokio::time::sleep(drain + Duration::from_millis(500)).await;

    let started = std::time::Instant::now();
    let minting = f.d.send(rank[3], f.mint_request(&session));
    let answer = tokio::time::timeout(Duration::from_secs(5), async { text(minting.await).await })
        .await
        .expect("answered");
    assert!(answer.contains("no server can take an upload now"), "{answer}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "a fresh deadline: {:?}",
        started.elapsed()
    );
}

// ---- Eleventh review -------------------------------------------------------

// A copy whose commit went unanswered (it took it, but the answer was lost)
// stays a holder below its home: while the home deploys the upload, the copy
// sees its run and refuses rather than deploy it too.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_whose_commit_went_unanswered_waits_on_the_homes_run() {
    let (_silent, ic_url) = silent_ic();
    let commit_wait = Duration::from_secs(2);
    let mut f = Fleets::with("2", Some(ic_url), Timing { commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        let path = request.uri().path().to_string();
        let method = request.method().clone();
        if method == axum::http::Method::POST && path.ends_with("/commit") {
            let _ = next.run(request).await;
            return std::future::pending::<Response>().await;
        }
        if method == axum::http::Method::DELETE && path.starts_with("/peer/v1/replicas/") {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        next.run(request).await
    })
    .await;

    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    assert_eq!(upload_id, format!("{}.{}.{key}", name(rank[0]), name(rank[1])), "still named");
    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;

    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[0]))), "{why}");
    running.abort();
}

// A home whose only copy's commit went unanswered still hears that copy's
// run: once the copy ran it (the home cut off past the fence), the home,
// back, refuses its own deploy of the upload rather than run it too.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_back_hears_the_run_of_a_copy_whose_commit_went_unanswered() {
    let (_silent, ic_url) = silent_ic();
    let (fence, commit_wait) = (Duration::from_secs(1), Duration::from_secs(2));
    let mut f = Fleets::with("2", Some(ic_url), Timing { fence, commit_wait, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        let path = request.uri().path().to_string();
        let method = request.method().clone();
        if method == axum::http::Method::POST && path.ends_with("/commit") {
            let _ = next.run(request).await;
            return std::future::pending::<Response>().await;
        }
        if method == axum::http::Method::DELETE && path.starts_with("/peer/v1/replicas/") {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        next.run(request).await
    })
    .await;
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    assert_eq!(upload_id, format!("{}.{}.{key}", name(rank[0]), name(rank[1])), "still named");

    f.cut_off(rank[0]).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("retry in"), "{refused}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let running = f.d.send(rank[3], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[1], 1, "the copy runs the deploy").await;

    f.reconnect(rank[0]).await;
    let started = std::time::Instant::now();
    while f.fleets[rank[0]].runners_of(&session.sid).is_empty() {
        assert!(started.elapsed() < Duration::from_secs(10), "the home hears the copy's `taken`");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let verdict = f.fleets[rank[0]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[1]))), "{why}");
    running.abort();
}

// ---- Twelfth review --------------------------------------------------------

// A holder above that sends a 200 head and then stalls its body answered,
// though not usably: the copy refuses with that, not as for an unreachable
// node whose fence would restart at every try.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_stalls_its_answer_body_is_said_so() {
    let head = Duration::from_secs(2);
    let mut f = Fleets::with("3", None, Timing { head, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.serve_through(rank[0], |request, next: axum::middleware::Next| async move {
        let asked = request.method() == axum::http::Method::GET
            && request.uri().path().starts_with("/peer/v1/replicas/");
        let response = next.run(request).await;
        if asked {
            stalled_body(response)
        } else {
            response
        }
    })
    .await;

    let verdict = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains("no usable answer") && why.contains("stalled"), "{why}");
    assert!(!why.contains("unreachable"), "{why}");
}

// ---- Thirteenth review -----------------------------------------------------

// A stopping peer listener closes its socket before it waits for the
// connections it has to finish: a peer connecting meanwhile is refused at
// once, rather than left to time out on a handshake that never comes.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopping_listener_refuses_new_connections_while_others_drain() {
    let f = Fleets::new("1").await;
    let address = f.fleets[0].config().listen;
    // A connection that never starts its handshake, which the listener waits
    // out (the connect timeout) before it returns.
    let _held = tokio::net::TcpStream::connect(address).await.expect("accepted");
    tokio::time::sleep(Duration::from_millis(200)).await;
    f.stops[0].cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(tokio::net::TcpStream::connect(address).await.is_err(), "the socket is closed");
}

// ---- Fourteenth review -----------------------------------------------------

// The listener judges each request's key by its bytes, under any kid still
// accepted that holds them: with the same key under kids 1 and 2 (a peer may
// have been named under kid 1 at the handshake while it presented kid 2),
// retiring kid 1 keeps the connection serving. A key no longer accepted at
// all gets 421, so the node that sent the request tries another.
#[tokio::test]
async fn the_listener_judges_each_request_by_the_peer_keys_bytes() {
    use crate::shared::keys::KeyCheckList;
    // TEST-ONLY bytes 0x00..=0x1f, under both kids.
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let keyring = crate::shared::SealingKeys::parse(&format!("1:{key},2:{key}")).expect("keyring");
    let checks = |retired: &[u8]| KeyCheckList {
        version: 1,
        checks: [1u8, 2].iter().map(|&kid| (kid, keyring.key_check(kid).expect("held"))).collect(),
        retired: retired.iter().copied().collect(),
    };
    let names = ["node-a".to_string(), "node-b".to_string()];
    let list = Arc::new(std::sync::Mutex::new(Some(Arc::new(checks(&[])))));
    let source = list.clone();
    let keys = crate::shared::PeerKeys::new(
        &keyring,
        "node-a",
        &names,
        Arc::new(move || source.lock().expect("lock").clone()),
    )
    .expect("keys");
    let b = crate::shared::PeerKeys::new(&keyring, "node-b", &names, Arc::new(|| None)).unwrap();
    let spki: Arc<[u8]> = Arc::from(b.own_spki(1).expect("b's key under kid 1"));
    let peers = "node-a=https://127.0.0.1:1,node-b=https://127.0.0.1:2";
    let config = FleetConfig::parse(peers, "node-a", "127.0.0.1:0", Some("1")).expect("config");
    let fleet = Fleet::with_keys(config, keys, PUBLIC_URL, timing()).expect("fleet");
    // node-b has been failing to answer this node a while.
    fleet.health.failed("node-b");
    std::thread::sleep(Duration::from_millis(60));
    let guard = Arc::new(listener::Guard {
        fleet: fleet.clone(),
        mounts: vec![PROD.path.to_string()],
        host: axum::http::HeaderValue::from_static("mcp.test"),
    });
    let app = Router::new()
        .route("/peer/v1/health", axum::routing::get(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn_with_state(guard, listener::guard));
    let call = |spki: Arc<[u8]>| {
        let app = app.clone();
        async move {
            let mut request = Request::get("/peer/v1/health").body(Body::empty()).unwrap();
            request.extensions_mut().insert(PeerIdentity { name: "node-b".into(), spki });
            tower::ServiceExt::oneshot(app, request).await.unwrap().status()
        }
    };
    assert_eq!(call(spki.clone()).await, StatusCode::OK);
    // Its request restarts the time it has been failing, which the fence reads.
    let failing = fleet.health.failing_for("node-b").expect("still failing");
    assert!(failing < Duration::from_millis(60), "counted from its request: {failing:?}");
    *list.lock().unwrap() = Some(Arc::new(checks(&[1])));
    assert_eq!(call(spki.clone()).await, StatusCode::OK, "still accepted under kid 2");
    *list.lock().unwrap() = Some(Arc::new(checks(&[1, 2])));
    assert_eq!(call(spki).await, StatusCode::MISDIRECTED_REQUEST, "refused: try another node");
}

// ---- Fifteenth review ------------------------------------------------------

// A copy whose receipt differs from the home's (its hash, its extracted size
// or its archive size, each on its own) is never committed: the upload goes
// on without it, the id and the kept copy's list leave it out, it is
// withdrawn, and it is counted as mismatched.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_arrives_different_is_left_out() {
    for field in ["sha256", "bytes", "archive_bytes"] {
        let mut f = Fleets::new("3").await;
        let session = f.d.sign_in(0, 0, 0).await;
        let rank = f.ranking(&session);
        f.serve_through(rank[1], move |request, next: axum::middleware::Next| async move {
            if !is_copy_put(&request) {
                return next.run(request).await;
            }
            let (parts, body) = next.run(request).await.into_parts();
            let bytes = axum::body::to_bytes(body, 64 * 1024).await.expect("a receipt");
            let mut receipt: Value = serde_json::from_slice(&bytes).expect("JSON");
            receipt[field] = match field {
                "sha256" => json!("0".repeat(64)),
                _ => json!(receipt[field].as_u64().expect("a size") + 1),
            };
            let mut response = Response::from_parts(parts, Body::from(receipt.to_string()));
            response.headers_mut().remove(header::CONTENT_LENGTH);
            response
        })
        .await;
        let registry = prometheus::Registry::new();
        f.fleets[rank[0]].report_to(FleetMetrics::register(&registry).unwrap());

        let answer = f.upload(rank[3], &session).await;
        let upload_id = answer["upload_id"].as_str().expect("the upload goes on").to_string();
        let key = upload_key(&upload_id).to_string();
        let kept = vec![name(rank[0]), name(rank[2])];
        assert_eq!(upload_id, format!("{}.{key}", kept.join(".")), "{field}");
        assert_eq!(answer["copies"], 2, "{field}: {answer}");
        let view = f.fleets[rank[2]].store().unwrap().copy_view(&key, &session.sid);
        assert_eq!(view.expect("the copy kept").holders, kept, "{field}");
        f.until_state(rank[1], &key, HolderState::Unknown, "the copy is withdrawn").await;
        let mut text = String::new();
        prometheus::TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
        for line in [
            r#"imcp2_deploy_replica_total{outcome="mismatched"} 1"#,
            r#"imcp2_deploy_replica_total{outcome="committed"} 1"#,
        ] {
            assert!(text.contains(line), "{field}: {line}:\n{text}");
        }
    }
}

// A runner keeps telling the other holders `taken` well within the fence, and
// each one that reaches a holder restarts its count for the runner. So a copy
// that cannot reach the runner (its peer port alone cut, while it can still
// send, and its client connected straight to it) never waits it out and
// deploys the upload a second time, however long the run lasts.
#[tokio::test(flavor = "multi_thread")]
async fn a_runner_its_copies_cannot_reach_keeps_them_waiting_while_it_runs() {
    let fence = Duration::from_secs(2);
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::with("3", Some(ic_url), Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;

    // Straight to the home, so cutting its peer port does not end the call.
    let running = f.d.send(rank[0], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;
    f.cut_off(rank[0]).await;

    // Retried for three fences, the copies keep refusing: a copy that took
    // it would run against the silent IC, and its answer would never come.
    let until = std::time::Instant::now() + 3 * fence;
    while std::time::Instant::now() < until {
        let refused =
            tokio::time::timeout(Duration::from_secs(5), f.deploy(rank[3], &session, &upload_id))
                .await
                .expect("a copy deployed the upload while the home still runs it");
        assert!(refused.contains("retry in"), "{refused}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let mut want = vec![0; NODES];
    want[rank[0]] = 1;
    assert_eq!(f.running(), want, "only the home runs it");
    running.abort();
}

// With the default figures, two `taken` reach a holder well within the fence,
// even when the first one's reply takes as long as a response head may.
#[test]
fn the_default_taken_refresh_stays_within_the_fence() {
    let t = Timing::default();
    assert!(t.refresh() + t.head < t.fence, "{t:?}");
}

// With the default figures, a node that runs a deploy does not take one slow
// reply for having lost its holders: the pause after a `taken`, and a reply
// as slow as a response head may be, stay inside the time it gives itself.
// And a deploy it does end has ended, within its stop grace, before the fence
// lets a copy deploy.
#[test]
fn the_default_taken_stays_within_what_a_runner_waits_for_its_holders() {
    let t = Timing::default();
    // A node counts itself heard from when it sent the last `taken` that was
    // taken. Between two of those: the reply to the first, the pause, and
    // the reply to the second; and with one lost between, its wait and the
    // first retry besides.
    let between = t.taken_reply() + t.taken_every() + t.taken_reply();
    assert!(between < t.lost_after(), "{t:?}");
    let one_lost = between + t.taken_reply() + Duration::from_secs(1);
    assert!(one_lost < t.lost_after(), "{t:?}");
    assert!(t.taken_every() <= t.refresh(), "{t:?}");
    // The whole fence: a holder counts from when the request reached it, no
    // earlier than it was sent; the runner gives itself `lost_after` from
    // that sending, and its deploy the stop grace.
    assert!(t.lost_after() + imcp2_core::deploy::STOP_GRACE < t.fence, "{t:?}");
}

// An upload's life runs from when its home stored it, before its copies
// commit: the time the answer gives is what is left of it by then, not the
// whole of it. Here a copy takes two seconds to confirm its commit.
#[tokio::test(flavor = "multi_thread")]
async fn an_uploads_answer_counts_the_commit_against_its_life() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    f.serve_through(rank[1], move |request, next: axum::middleware::Next| async move {
        let commit = request.method() == axum::http::Method::POST
            && request.uri().path().ends_with("/commit");
        if commit {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        next.run(request).await
    })
    .await;

    let answer = f.upload(rank[3], &session).await;
    assert_eq!(answer["copies"], 3, "{answer}");
    let left = answer["expires_in_secs"].as_u64().expect("a lifetime");
    let whole = imcp2_core::deploy::UPLOAD_TTL.as_secs();
    assert!(left <= whole - 2, "{left} of {whole} s left after a 2 s commit");
}

// The peers marked down are probed all at once: a pass over several that
// never answer takes one connect timeout, not one each, so each failure is
// kept current within the down mark however many there are.
#[tokio::test(flavor = "multi_thread")]
async fn the_peers_down_are_probed_at_once() {
    let f = Fleets::with("1", None, timing()).await;
    let registry = prometheus::Registry::new();
    f.fleets[0].report_to(FleetMetrics::register(&registry).unwrap());
    for i in 1..NODES {
        f.hang(i).await;
    }
    for i in 1..NODES {
        f.fleets[0].health.failed(&name(i));
    }
    // A pass under way when they were marked may hold only some of them; the
    // next holds all, and ends a connect timeout after it starts. Probed one
    // after another, at most two of the probes would have failed by then.
    tokio::time::sleep(timing().probe + 2 * timing().connect + Duration::from_millis(600)).await;
    let mut text = String::new();
    prometheus::TextEncoder::new().encode_utf8(&registry.gather(), &mut text).unwrap();
    let failed: u64 = text
        .lines()
        .filter(|l| l.starts_with("imcp2_deploy_peer_failures_total"))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .sum();
    assert!(failed >= (NODES - 1) as u64, "{failed} probes failed:\n{text}");
}

// ---- A person's review ------------------------------------------------------

impl Fleets {
    /// A deploy of `upload_id` that ran at `session`'s home, created a
    /// canister, failed, and left the upload waiting there for another: its
    /// result as the home recorded it, and the upload taken and kept, which
    /// is what tells the other holders.
    async fn failed_at_home(&self, session: &Session, upload_id: &str) {
        let home = &self.d.nodes[self.ranking(session)[0]].server;
        let arguments = json!({ "bundle_upload": upload_id, "environment": "ic" });
        let named = home.deploy_tools(home.deploys()).names(&session.sid, &arguments).unwrap();
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let output = json!({
            "status": "failed", "environment": "ic", "network": "ic",
            "canisters": ["backend", "frontend"],
            "created": [{ "name": "backend", "canister_id": "aaaaa-aa" }],
            "canister_ids": { "backend": "aaaaa-aa" },
            "error": "installing the frontend failed", "log": ["  create backend: ok"],
            "attempt": 1, "elapsed_secs": 3,
        });
        let record = json!({
            "key": named, "bundle": upload_key(upload_id), "environment": "ic", "attempt": 1,
            "began_at": now - 3, "ended_at": now,
            "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": ["  create backend: ok"],
            "end": { "Ran": { "output": output, "is_error": true } },
        });
        assert_eq!(home.deploys().jobs().adopt(vec![record]).await, 1);
        let store = home.deploys().fleet().unwrap().store().unwrap();
        let hand_back = imcp2_core::deploy::HandBack::default();
        let mut taken = store.take_for(upload_id, &session.sid, hand_back).await.unwrap();
        taken.keep();
        drop(taken);
    }

    /// The results of the deploys of the upload `key` that node `i` knows.
    fn results_on(&self, i: usize, key: &str) -> usize {
        self.d.nodes[i].server.deploys().jobs().results_of(key).len()
    }

    /// Wait until node `i` knows `count` results of the upload `key`.
    async fn until_results(&self, i: usize, key: &str, count: usize, what: &str) {
        let started = std::time::Instant::now();
        while self.results_on(i, key) != count {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// A deploy that ended and left its upload waiting at the home says so to the
// copies, with its result and how many deploys the upload has had: the home
// may be unreachable by the time the same call is made again, and a copy
// that knew nothing of the deploy would run it once the fence let it, from a
// mapping that names nothing the first run created.
#[tokio::test(flavor = "multi_thread")]
async fn a_deploy_that_leaves_its_upload_tells_the_copies_what_it_came_to() {
    let f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;

    // As a copy that has heard the home's `taken` knows it: the home runs it.
    for copy in &rank[1..3] {
        f.fleets[*copy].runs(&session.sid, &name(rank[0]), &key);
    }
    f.failed_at_home(&session, &upload_id).await;
    assert_eq!(f.state_on(rank[0], &key), HolderState::Held, "it waits at the home again");
    for copy in &rank[1..3] {
        f.until_results(*copy, &key, 1, "the copy has the result").await;
        let store = f.d.nodes[*copy].server.deploys().fleet().unwrap().store().unwrap();
        assert_eq!(store.deploys_of(&key), 1, "and how many deploys the upload has had");
        // What the copy knows of who runs the upload is left as it was: a
        // `kept` can come after the `taken` of the next deploy of it, and
        // would otherwise hide a deploy that runs.
        let runs = f.fleets[*copy].runners_of(&session.sid);
        assert_eq!(runs.len(), 1, "the `taken` before it still stands");
    }

    // The home is gone, with nothing more said. The same call, through a
    // node that holds nothing, is answered by the first copy with the home's
    // result, fence or no fence, and nothing runs anywhere.
    f.cut_off(rank[0]).await;
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    assert!(answer.contains("FAILED") || answer.contains("failed"), "{answer}");
    assert!(answer.contains("aaaaa-aa"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
}

/// A node from before results were handed on, as its peers find it: it
/// refuses what it is told of an upload in a word it does not know (400),
/// and anything that comes with results, as it would one too large for the
/// smaller body it takes (413).
async fn as_an_older_node(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let told = request.method() == axum::http::Method::POST
        && request.uri().path().starts_with("/peer/v1/replicas/")
        && request.uri().path().ends_with("/state");
    if !told {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, 16 * 1024 * 1024).await.unwrap();
    let said: Value = serde_json::from_slice(&bytes).unwrap();
    if !["taken", "done", "handed_back"].contains(&said["state"].as_str().unwrap_or_default()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if said["results"].as_array().is_some_and(|results| !results.is_empty()) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    next.run(axum::extract::Request::from_parts(parts, Body::from(bytes))).await
}

// A node from before results were handed on would take a hand-back, drop the
// results that came with it, and deploy its copy again. It is not asked to:
// the hand-back goes under a word it does not know, and when it refuses that
// it is told `done`, which has it drop its copy. A node of this version
// takes the hand-back and the results.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_take_results_is_told_to_drop_its_copy() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;
    f.serve_through(rank[1], as_an_older_node).await;

    // A deploy that left the upload: the older node's copy goes, the other's
    // stays, with the result.
    f.failed_at_home(&session, &upload_id).await;
    f.until_results(rank[2], &key, 1, "the copy of this version has the result").await;
    f.until_held(&held_by(&[rank[0], rank[2]]), "the older node dropped its copy").await;

    // And a hand-back: the same, for an upload that waited, of a session
    // that has the older node as a copy.
    let older = rank[1];
    let mut found = None;
    for _ in 0..64 {
        let session = f.d.sign_in(1, 1, 1).await;
        let ranked = f.ranking(&session);
        if ranked[1..3].contains(&older) {
            found = Some((session, ranked));
            break;
        }
    }
    let (second, ranked) = found.expect("a session with the older node as a copy");
    let waiting = f.uploaded(ranked[3], &second).await;
    let waiting_key = upload_key(&waiting).to_string();
    let other = ranked[1..3].iter().copied().find(|i| *i != older).unwrap();
    f.until_state(older, &waiting_key, HolderState::Held, "the older node holds a copy").await;
    f.until_state(other, &waiting_key, HolderState::Held, "and so does the other").await;
    f.d.nodes[ranked[0]].server.deploys().stop();
    f.fleets[ranked[0]].flush(Duration::from_secs(5)).await;
    f.until_state(older, &waiting_key, HolderState::Done, "the older node dropped its copy").await;
    assert_eq!(f.state_on(other, &waiting_key), HolderState::Held, "this version keeps its copy");
}

// The word for a hand-back is not the one a node from before results were
// handed on knows, and that node's word is still read.
#[test]
fn a_hand_back_is_said_in_a_word_older_nodes_do_not_know() {
    use imcp2_core::deploy::{HANDED_BACK, HANDED_BACK_BARE};
    assert_eq!(HolderState::HandedBack.label(), HANDED_BACK);
    assert_ne!(HANDED_BACK, HANDED_BACK_BARE);
    assert_eq!(HolderState::from_label(HANDED_BACK), Some(HolderState::HandedBack));
    assert_eq!(HolderState::from_label(HANDED_BACK_BARE), Some(HolderState::HandedBack));
    assert_eq!(HANDED_BACK_BARE, "handed_back", "what the version before this one says");
}

// ---- A person's second review -----------------------------------------------

impl Fleets {
    /// The result of a deploy of `upload_id` that created a canister and
    /// failed, put on record at `session`'s home as that deploy would have.
    async fn result_at_home(&self, session: &Session, upload_id: &str) {
        let home = &self.d.nodes[self.ranking(session)[0]].server;
        let arguments = json!({ "bundle_upload": upload_id, "environment": "ic" });
        let named = home.deploy_tools(home.deploys()).names(&session.sid, &arguments).unwrap();
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let output = json!({
            "status": "failed", "environment": "ic", "network": "ic",
            "canisters": ["backend", "frontend"],
            "created": [{ "name": "backend", "canister_id": "aaaaa-aa" }],
            "canister_ids": { "backend": "aaaaa-aa" },
            "error": "installing the frontend failed", "log": ["  create backend: ok"],
            "attempt": 1, "elapsed_secs": 3,
        });
        let record = json!({
            "key": named, "bundle": upload_key(upload_id), "environment": "ic", "attempt": 1,
            "began_at": now - 3, "ended_at": now,
            "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": ["  create backend: ok"],
            "end": { "Ran": { "output": output, "is_error": true } },
        });
        assert_eq!(home.deploys().jobs().adopt(vec![record]).await, 1);
    }

    /// Node `i`'s upload store.
    fn store_on(&self, i: usize) -> imcp2_core::deploy::Uploads {
        self.d.nodes[i].server.deploys().fleet().unwrap().store().unwrap().clone()
    }

    /// Wait until node `i` has heard that a deploy of `key` began elsewhere
    /// and has not heard how it ended.
    async fn until_unsettled(&self, i: usize, key: &str, session: &Session, what: &str) {
        let started = std::time::Instant::now();
        while !self.store_on(i).copy_view(key, &session.sid).is_some_and(|view| view.unsettled) {
            assert!(started.elapsed() < Duration::from_secs(10), "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// A copy that heard a deploy begin and never heard how it ended does not
// deploy the upload, fence or no fence: the deploy may have created
// canisters the call's mapping does not name. No node has to crash for that:
// the home here only loses its way to the others before it can say `kept`.
// The same call is answered with the result once the home can be asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_heard_a_deploy_begin_does_not_run_it_again_unheard() {
    let fence = Duration::from_secs(1);
    let mut f = Fleets::with("3", None, Timing { fence, ..timing() }).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;

    // The home takes the upload for a deploy, and the copies hear of it.
    let hand_back = imcp2_core::deploy::HandBack::default();
    let mut taken =
        f.store_on(rank[0]).take_for(&upload_id, &session.sid, hand_back).await.unwrap();
    for copy in &rank[1..3] {
        f.until_unsettled(*copy, &key, &session, "the copy hears the deploy begin").await;
    }
    // It loses its way to them, creates a canister, fails, and keeps the
    // upload: the `kept` that says so reaches nobody.
    f.isolate(rank[0]).await;
    f.result_at_home(&session, &upload_id).await;
    taken.keep();
    drop(taken);
    assert_eq!(f.state_on(rank[0], &key), HolderState::Held);

    // Before the fence and after it, the same call through another node
    // begins nothing.
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    assert!(refused.contains("retry in"), "{refused}");
    tokio::time::sleep(fence + Duration::from_millis(500)).await;
    let refused = f.deploy(rank[3], &session, &upload_id).await;
    let began = format!("was begun on {}", name(rank[0]));
    assert!(refused.contains(&began) && refused.contains("may have created"), "{refused}");
    assert!(refused.contains("tell the user"), "{refused}");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
    for copy in &rank[1..3] {
        assert_eq!(f.results_on(*copy, &key), 0, "the copy never had the result");
    }

    // The home can be asked again: the same call is answered with what its
    // deploy came to, and still nothing runs.
    f.reconnect(rank[0]).await;
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    assert!(answer.contains("aaaaa-aa"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
}

// A copy that deployed the upload while its home was away, and holds it
// again, does not keep the home from deploying it, nor the other way round
// for good: the home yields to a holder below it only while that holder
// runs, and ranks above it again once it says it holds the upload.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_ranks_above_a_copy_again_once_the_copys_deploy_has_ended() {
    let mut f = Fleets::new("3").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.until_held(&held_by(&rank[..3]), "the home and two copies hold it").await;

    // The home is away; the first copy takes the upload for a deploy, as it
    // does once the fence lets it. The home comes back and hears of it.
    f.cut_off(rank[0]).await;
    let hand_back = imcp2_core::deploy::HandBack::default();
    let mut taken =
        f.store_on(rank[1]).take_for(&upload_id, &session.sid, hand_back).await.unwrap();
    f.reconnect(rank[0]).await;
    f.until_state(rank[0], &key, HolderState::RunningElsewhere, "the home hears the copy's run")
        .await;

    // While the copy runs, the home yields to it.
    let verdict = f.fleets[rank[0]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = verdict else { panic!("deployed: {verdict:?}") };
    assert!(why.contains(&format!("running on {}", name(rank[1]))), "{why}");

    // The copy's deploy fails and leaves the upload; the home hears that too.
    taken.keep();
    drop(taken);
    assert_eq!(f.state_on(rank[1], &key), HolderState::Held);
    let started = std::time::Instant::now();
    while f.store_on(rank[0]).copy_view(&key, &session.sid).is_some_and(|view| view.unsettled) {
        assert!(started.elapsed() < Duration::from_secs(10), "the home hears `kept`");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The next deploy is the home's, not nobody's: the copy still waits on
    // the home, which ranks above it, and the home no longer waits on the copy.
    let at_home = f.fleets[rank[0]].verdict(&upload_id, &session.sid).await;
    assert_eq!(at_home, copies::Verdict::Serve, "the home deploys it");
    let at_copy = f.fleets[rank[1]].verdict(&upload_id, &session.sid).await;
    let copies::Verdict::Refuse(why) = at_copy else { panic!("deployed twice: {at_copy:?}") };
    assert!(why.contains(&format!("{} holds it", name(rank[0]))), "{why}");
}

// A call for another deploy of an upload whose deploy runs, relayed to the
// one node that holds it, is told of the deploy that runs and to follow it,
// not that the upload is held nowhere and to upload again.
#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_call_for_another_deploy_is_told_of_the_one_that_runs() {
    let (_silent, ic_url) = silent_ic();
    let f = Fleets::calling("1", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    assert_eq!(copies::holders_of(&upload_id), [name(rank[0])], "one holder");

    let running = f.d.send(rank[0], f.deploy_request(&session, &upload_id));
    let running = tokio::spawn(async move { text(running.await).await });
    f.until_running(rank[0], 1, "the deploy runs at the home").await;

    let call = json!({
        "name": "icp_deploy",
        "arguments": { "bundle_upload": upload_id, "environment": "ic", "attempt": 2 },
    });
    let message = json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": call });
    let answer = result_of(&text(f.rpc(rank[3], &session, message).await).await);
    let runs = format!("a deploy of it is running on {}", name(rank[0]));
    assert!(answer.contains(&runs), "{answer}");
    assert!(answer.contains("exact arguments to follow it"), "{answer}");
    assert!(!answer.contains("no longer held anywhere"), "{answer}");
    assert!(!answer.contains("upload the bundle again"), "{answer}");
    assert_eq!(f.running()[rank[0]], 1, "the first deploy runs on");
    running.abort();
}

// ---- Deploys shared through the session canister ---------------------------

impl Fleets {
    /// What node `i` shares its deploys through.
    fn share(&self, i: usize) -> Arc<dyn imcp2_core::deploy::Shared> {
        self.d.nodes[i].shared.deploy_share_timed(&name(i), share_timing())
    }

    /// The record of the deploy of `upload_id` that `session` asks for, as
    /// node `i` shares it: begun three seconds ago by an earlier process,
    /// with one canister created, and ended as `status` says or still
    /// running.
    fn shared_record(
        &self,
        i: usize,
        session: &Session,
        upload_id: &str,
        status: Option<&str>,
        rev: u64,
    ) -> imcp2_core::deploy::SharedRecord {
        self.shared_record_as(i, &name(i), session, upload_id, status, rev)
    }

    /// [`Self::shared_record`], as node `i` shared it while it was named
    /// `node`.
    fn shared_record_as(
        &self,
        i: usize,
        node: &str,
        session: &Session,
        upload_id: &str,
        status: Option<&str>,
        rev: u64,
    ) -> imcp2_core::deploy::SharedRecord {
        let arguments = json!({ "bundle_upload": upload_id, "environment": "ic" });
        let server = &self.d.nodes[i].server;
        let key = server.deploy_tools(server.deploys()).names(&session.sid, &arguments).unwrap();
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let end = status.map(|status| {
            let output = json!({
                "status": status, "environment": "ic", "network": "ic",
                "canisters": ["backend"],
                "created": [{ "name": "backend", "canister_id": "aaaaa-aa" }],
                "canister_ids": { "backend": "aaaaa-aa" },
                "log": ["  create backend: ok"], "attempt": 1, "elapsed_secs": 3,
            });
            json!({ "Ran": { "output": output, "is_error": status != "deployed" } })
        });
        // The lease its claim takes, as a claim names it in its record.
        let lease = json!([self.share(i).lease_ref(&session.sid), 1]);
        let record = json!({
            "key": key, "asked": "what was asked", "bundle": upload_key(upload_id),
            "environment": "ic", "attempt": 1,
            "began_at": now - 3, "ended_at": status.map(|_| now),
            "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": ["  create backend: ok"],
            "end": end, "node": node, "boot": "an earlier process", "rev": rev,
            "lease": status.is_none().then_some(lease),
        });
        imcp2_core::deploy::SharedRecord {
            key,
            asked: "what was asked".into(),
            rev,
            ttl: Duration::from_secs(3_600),
            bytes: serde_json::to_vec(&record).unwrap(),
            upload: Some(upload_key(upload_id).to_string()),
            used_up: status == Some("deployed"),
        }
    }

    /// Node `i` claims the deploy of `upload_id` for `session`, as its run
    /// would before it created anything: the record it shares from then on.
    async fn claimed(
        &self,
        i: usize,
        session: &Session,
        upload_id: &str,
    ) -> imcp2_core::deploy::SharedRecord {
        self.claimed_as(i, &name(i), session, upload_id).await
    }

    /// [`Self::claimed`], by node `i` while it was named `node`.
    async fn claimed_as(
        &self,
        i: usize,
        node: &str,
        session: &Session,
        upload_id: &str,
    ) -> imcp2_core::deploy::SharedRecord {
        use imcp2_core::deploy::{Claimed, Lease, Takeover};
        let record = self.shared_record_as(i, node, session, upload_id, None, 1);
        let lease = Lease {
            session: session.sid.clone(),
            job: record.key.clone(),
            rev: 1,
            ttl: Duration::from_secs(120),
        };
        let claimed = self.share(i).claim(&record, &lease, Takeover::default()).await;
        assert!(matches!(claimed, Claimed::Ours), "{claimed:?}");
        record
    }
}

// A node's name can change: turning a fleet on gives every node one. A deploy
// its earlier process left running on record under the name it had then is
// still its own, by the identity that stored the record, and it ends that
// deploy as it ends any it was cut off in: the call is answered with what
// had been shared, and the record says so from then on, under the name the
// node has now. Taken for another node's by its name, the deploy would be
// followed on a node that does not exist, and never ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_ends_its_own_deploy_left_running_under_an_earlier_name() {
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(home, &session).await;
    let record = f.claimed_as(home, "an-earlier-name", &session, &upload_id).await;

    let answer = f.deploy(home, &session, &upload_id).await;
    assert!(answer.contains("interrupted") && answer.contains("aaaaa-aa"), "{answer}");
    assert!(answer.contains("this server was stopped while the deploy ran"), "{answer}");
    assert!(!answer.contains("in_progress"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
    // Shared as ended, and as this node's by the name it has.
    let started = std::time::Instant::now();
    loop {
        let found = f.share(others[0]).find(&record.key, None, None).await.job;
        let shared: Value =
            found.map(|found| serde_json::from_slice(&found.bytes).unwrap()).unwrap();
        if shared["end"]["Ran"]["output"]["status"] == "interrupted" {
            assert_eq!(shared["node"], name(home), "{shared}");
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "{shared}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// A result reaches every node through the canister, not only the holders of
// the upload's copies. Here the upload has no copy at all and the node that
// ran its deploy is gone: the same call, through any other node, is answered
// with that deploy's result, where it could only be told to call again.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_the_nodes_share_is_answered_where_no_copy_went() {
    use imcp2_core::deploy::LeaseOp;
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    let key = upload_key(&upload_id).to_string();

    // Its deploy ran at the home and was interrupted, as the home shared it.
    f.claimed(home, &session, &upload_id).await;
    let ended = f.shared_record(home, &session, &upload_id, Some("interrupted"), 2);
    f.share(home)
        .publish(&ended, LeaseOp::Release { session: session.sid.clone(), rev: 1 })
        .await
        .unwrap();
    f.cut_off(home).await;

    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("interrupted") && answer.contains("aaaaa-aa"), "{answer}");
    assert_eq!(f.results_on(others[1], &key), 1, "taken in: it answers for it from now on");
    assert_eq!(f.results_on(others[2], &key), 0, "a node nobody asked has not looked");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
    // The same from a node that has it by now, with no look at the canister.
    let again = f.deploy(others[1], &session, &upload_id).await;
    assert!(again.contains("interrupted") && again.contains("aaaaa-aa"), "{again}");
}

// A node keeps a result the canister holds only while it has room for it,
// within the bounds it begins a deploy within. Past them the call is
// answered all the same, from the record, and nothing of it is kept: the
// same call reads the record again.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_a_node_has_no_room_for_is_answered_from_the_record() {
    use imcp2_core::deploy::LeaseOp;
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    let key = upload_key(&upload_id).to_string();
    f.claimed(home, &session, &upload_id).await;
    let ended = f.shared_record(home, &session, &upload_id, Some("deployed"), 2);
    f.share(home)
        .publish(&ended, LeaseOp::Release { session: session.sid.clone(), rev: 1 })
        .await
        .unwrap();
    f.cut_off(home).await;

    // The node asked holds as many results of that owner as one owner gets
    // (the record names none, and neither do these).
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let kept: Vec<Value> = (0..imcp2_core::deploy::MAX_JOBS_PER_OWNER)
        .map(|n| {
            let output = json!({ "status": "failed" });
            json!({
                "key": format!("{n:064x}"), "asked": format!("asked {n}"), "bundle": "another",
                "environment": "ic", "attempt": 1, "began_at": now - 3, "ended_at": now,
                "given": {}, "ids": {}, "log": [],
                "end": { "Ran": { "output": output, "is_error": true } },
            })
        })
        .collect();
    let jobs = f.d.nodes[others[1]].server.deploys().jobs();
    assert_eq!(jobs.adopt(kept).await, imcp2_core::deploy::MAX_JOBS_PER_OWNER);

    for _ in 0..2 {
        let answer = f.deploy(others[1], &session, &upload_id).await;
        assert!(answer.contains("deployed") && answer.contains("aaaaa-aa"), "{answer}");
        assert_eq!(f.results_on(others[1], &key), 0, "nothing of it is kept");
    }
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");
    // A node with room keeps it, as before.
    let answer = f.deploy(others[2], &session, &upload_id).await;
    assert!(answer.contains("deployed"), "{answer}");
    assert_eq!(f.results_on(others[2], &key), 1);
}

// A deploy that runs on a node the call cannot be sent to is followed from
// what that node last shared of it: how far it has got, for as long as the
// call has, and its result once the node has shared that.
#[tokio::test(flavor = "multi_thread")]
async fn a_deploy_whose_node_cannot_be_reached_is_followed_from_its_record() {
    use imcp2_core::deploy::LeaseOp;
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.claimed(home, &session, &upload_id).await;
    f.cut_off(home).await;

    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("in_progress") && answer.contains("aaaaa-aa"), "{answer}");
    assert!(answer.contains("EXACTLY the same arguments"), "told to follow it: {answer}");
    assert!(asked.elapsed() >= Duration::from_secs(1), "followed for the call's time");
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");

    // Its node shares the end while a call follows: answered with it at once.
    let ended = f.shared_record(home, &session, &upload_id, Some("deployed"), 2);
    let share = f.share(home);
    let sid = session.sid.clone();
    let ending = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        share.publish(&ended, LeaseOp::Release { session: sid, rev: 1 }).await.unwrap();
    });
    let asked = std::time::Instant::now();
    let answer = f.deploy(others[2], &session, &upload_id).await;
    ending.await.unwrap();
    assert!(answer.contains("deployed") && !answer.contains("in_progress"), "{answer}");
    assert!(asked.elapsed() < Duration::from_millis(1_900), "before the call's time was up");
}

// A call following a deploy from its record is held by its own time, not by
// the canister's: a look at the record that the canister is slow to answer
// is given up when the call's time is up, and the call answers with what it
// read last.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_canister_holds_a_followed_call_no_longer_than_its_time() {
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.claimed(home, &session, &upload_id).await;
    f.cut_off(home).await;

    let asked = std::time::Instant::now();
    // The first looks are answered at once; from here on each takes far
    // longer than the call has (two seconds in this harness).
    let slow = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        f.d.canister().set_delay(Duration::from_secs(8));
    };
    let (answer, ()) = tokio::join!(f.deploy(others[1], &session, &upload_id), slow);
    f.d.canister().set_delay(Duration::ZERO);
    assert!(answer.contains("in_progress") && answer.contains("aaaaa-aa"), "{answer}");
    assert!(asked.elapsed() < Duration::from_secs(5), "held for {:?}", asked.elapsed());
}

// A node asked to deploy an upload that is held nowhere says so only once
// all of the canister agrees that no deploy of it was begun. Here one was,
// on a node that is not among the upload's holders by now, the home is back
// without the upload or a record, and the replicas the nodes ask show
// nothing: the call is told that the deploy runs, not to upload again. And
// with the canister out of reach nothing is said of the upload at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_the_upload_asks_the_canister_before_saying_so() {
    use crate::shared::memory_canister::QueryReply;
    let mut f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.claimed(others[2], &session, &upload_id).await;
    f.restart(home).await;
    f.d.canister().set_query_hook(|_, reply| {
        if let QueryReply::GetDeployRecords { reply: Ok(ok), .. } = reply {
            ok.items.iter_mut().for_each(|item| *item = None);
        }
    });

    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("running on another server"), "{answer}");
    assert!(answer.contains("do not upload again"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");

    // Nothing is known: neither that it runs, nor that it never began.
    f.d.canister().set_down(true);
    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("could not find out"), "{answer}");
    assert!(answer.contains("do not upload again"), "{answer}");
    f.d.canister().set_down(false);

    // An upload no deploy was begun of is said to be gone, as before.
    f.d.canister().clear_query_hook();
    let never = f.uploaded(others[0], &session).await;
    f.restart(home).await;
    let answer = f.deploy(others[1], &session, &never).await;
    assert!(answer.contains("upload the archive again"), "{answer}");
}

// The first look at what the nodes share is under the call's own time, as
// everything a call waits on is. A call whose time runs out before the
// canister has answered begins nothing and says so: it is not held for the
// look's own, longer bound, to begin a deploy for a caller that has been
// told nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_time_is_up_before_the_first_look_begins_nothing() {
    let deploy = crate::deploy::DeployConfig {
        answer_within: Duration::from_millis(600),
        ..Default::default()
    };
    let f = Fleets::of(Spec { deploy, ..Spec::default() }, "1", timing(), true).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.d.canister().set_delay(Duration::from_secs(8));
    let asked = std::time::Instant::now();
    let answer = f.deploy(home, &session, &upload_id).await;
    let took = asked.elapsed();
    f.d.canister().set_delay(Duration::ZERO);
    assert!(answer.contains("could not be established in time"), "{answer}");
    assert!(answer.contains("Nothing was begun"), "{answer}");
    // Its time is one, from when it reached the node: what finding where it
    // goes spends on the canister is under it, and is not given to it again
    // where it is served.
    assert!(took < Duration::from_millis(1_500), "answered after {took:?}");
    assert_eq!(f.running(), [0; NODES]);
    assert_eq!(f.held()[home], 1, "and the upload waits for the call that follows");
}

// A call's time is one across the nodes it passes through. The node it came
// to says, with the hop, how much of that is left, and the node it is
// forwarded to gives it no more: here the canister is slow to answer either,
// the call comes to a node that holds no copy, and it is answered in its own
// time, not in one for each node.
#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_call_is_given_what_is_left_of_its_time() {
    let deploy =
        crate::deploy::DeployConfig { answer_within: Duration::from_secs(2), ..Default::default() };
    let f = Fleets::of(Spec { deploy, ..Spec::default() }, "1", timing(), true).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    // Through the node the deploy is then asked of, which knows the session
    // by that and does not ask the canister whose it is.
    let upload_id = f.uploaded(others[1], &session).await;
    f.d.canister().set_delay(Duration::from_secs(8));
    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    let took = asked.elapsed();
    f.d.canister().set_delay(Duration::ZERO);
    assert!(answer.contains("could not be established in time"), "{answer}");
    assert!(answer.contains("Nothing was begun"), "{answer}");
    assert!(took < Duration::from_millis(3_200), "answered after {took:?}");
    assert_eq!(f.running(), [0; NODES]);
    assert_eq!(f.held()[home], 1, "and the upload waits for the call that follows");
}

// A holder that takes a relayed deploy and says nothing holds the call for
// the call's own time, not for the fleet's wait for a hop's answer, which is
// how a node is found down and is longer. The call is told that the holder
// did not answer, and that the deploy may have begun there.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_that_never_answers_holds_a_call_for_its_own_time() {
    let deploy =
        crate::deploy::DeployConfig { answer_within: Duration::from_secs(3), ..Default::default() };
    let mut f = Fleets::of(Spec { deploy, ..Spec::default() }, "1", timing(), false).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[1], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            std::future::pending::<()>().await;
        }
        next.run(request).await
    })
    .await;

    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    let took = asked.elapsed();
    assert!(answer.contains(&format!("({}) did not answer in the time this call has", name(home))));
    assert!(answer.contains("If the deploy began there it is running"), "{answer}");
    assert!(answer.contains("do not upload again"), "{answer}");
    assert!(took >= Duration::from_millis(2_500), "its own time, whole: {took:?}");
    assert!(took < Duration::from_secs(6), "not the wait for a hop's answer: {took:?}");
    assert!(took < timing().head);
}

// A holder that did not answer in the call's time is what the call is told
// of, whatever a holder asked before it refused the call for: a refusal says
// that nothing was begun, which is not known of the one that took the call
// and said nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_out_of_time_is_said_over_an_earlier_holders_refusal() {
    let deploy =
        crate::deploy::DeployConfig { answer_within: Duration::from_secs(3), ..Default::default() };
    let mut f = Fleets::of(Spec { deploy, ..Spec::default() }, "2", timing(), false).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.until_held(&holding(&rank[..2]), "the upload and its copy").await;
    // The home refuses the call, and the copy takes it and says nothing.
    f.serve_through(rank[0], |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            let why = "it holds the upload, but may not deploy it now; retry later";
            return (StatusCode::MISDIRECTED_REQUEST, why).into_response();
        }
        next.run(request).await
    })
    .await;
    f.serve_through(rank[1], |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            std::future::pending::<()>().await;
        }
        next.run(request).await
    })
    .await;

    let asked = std::time::Instant::now();
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    let took = asked.elapsed();
    let silent = format!("({}) did not answer in the time this call has", name(rank[1]));
    assert!(answer.contains(&silent), "{answer}");
    assert!(answer.contains("If the deploy began there it is running"), "{answer}");
    assert!(!answer.contains("Nothing was begun"), "{answer}");
    assert!(took < Duration::from_secs(6), "{took:?}");
}

// A node that begins its answer to a relayed deploy and then stalls it holds
// the call no longer than the call's time and the margin a node is given to
// answer in: the relay ends the stream, where it would otherwise stay open
// for as long as the client waits. Nothing is stopped by that: the deploy is
// not the call's.
#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_answer_that_stalls_is_ended_in_the_calls_time() {
    let deploy =
        crate::deploy::DeployConfig { answer_within: Duration::from_secs(1), ..Default::default() };
    let head = Duration::from_secs(2);
    let spec = Spec { deploy, ..Spec::default() };
    let mut f = Fleets::of(spec, "1", Timing { head, ..timing() }, false).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[1], &session).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        let hop = is_forwarded_hop(&request);
        let response = next.run(request).await;
        match hop {
            true => stalled_body(response),
            false => response,
        }
    })
    .await;

    let asked = std::time::Instant::now();
    let answer = f.d.send(others[1], f.deploy_request(&session, &upload_id)).await;
    assert_eq!(answer.status(), StatusCode::OK, "the answer had begun");
    let body = tokio::time::timeout(Duration::from_secs(10), text(answer))
        .await
        .expect("ended by the relay, though the node never ends it");
    let took = asked.elapsed();
    assert!(took >= Duration::from_millis(2_500), "not before the margin was up: {took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    assert!(!body.contains("\"result\""), "{body}");
}

// So does the node that runs a deploy, by the record the nodes share, when a
// call that follows the deploy is sent to it: the call is told that the
// deploy runs there and to make the same call again, in its own time.
#[tokio::test(flavor = "multi_thread")]
async fn a_runner_that_never_answers_holds_a_call_for_its_own_time() {
    let deploy =
        crate::deploy::DeployConfig { answer_within: Duration::from_secs(3), ..Default::default() };
    let mut f = Fleets::of(Spec { deploy, ..Spec::default() }, "1", timing(), true).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[1], &session).await;
    f.claimed(home, &session, &upload_id).await;
    f.serve_through(home, |request, next: axum::middleware::Next| async move {
        if is_forwarded_hop(&request) {
            std::future::pending::<()>().await;
        }
        next.run(request).await
    })
    .await;

    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    let took = asked.elapsed();
    assert!(answer.contains("runs on another server of this deployment"), "{answer}");
    assert!(answer.contains(&format!("({})", name(home))), "{answer}");
    assert!(answer.contains("did not answer in the time this call has"), "{answer}");
    assert!(answer.contains("EXACTLY the same arguments"), "{answer}");
    assert!(took >= Duration::from_millis(2_500), "its own time, whole: {took:?}");
    assert!(took < Duration::from_secs(6), "not the wait for a hop's answer: {took:?}");
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");
}

// A deploy that has ended on a record too small to carry what it came to is
// its node's alone to answer for. While that node cannot be asked, the call
// is told so at once: looking at the record again brings nothing more, so
// the call is not held for its whole time to be told the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_only_its_node_holds_is_said_so_at_once() {
    use imcp2_core::deploy::LeaseOp;
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.claimed(home, &session, &upload_id).await;
    let mut ended = f.shared_record(home, &session, &upload_id, Some("deployed"), 2);
    let mut record: Value = serde_json::from_slice(&ended.bytes).unwrap();
    record["partial"] = json!(true);
    ended.bytes = serde_json::to_vec(&record).unwrap();
    f.share(home)
        .publish(&ended, LeaseOp::Release { session: session.sid.clone(), rev: 1 })
        .await
        .unwrap();
    f.cut_off(home).await;

    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    let took = asked.elapsed();
    assert!(answer.contains("which holds its result and cannot be asked for it"), "{answer}");
    assert!(answer.contains("nothing new was begun"), "{answer}");
    assert!(took < Duration::from_millis(1_500), "held for {took:?}");
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");
}

// A deploy whose node went down while it ran, and stays down, is not followed
// for ever. Once its record has not been written for as long as a lease
// stands, the same call through any node is answered at once: interrupted,
// with what that node had shared, and told what that may be missing. Nothing
// is kept of the answer, so when the node is back and shares what the deploy
// came to, that is the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_deploy_whose_node_stays_down_is_answered_as_interrupted_from_its_record() {
    use imcp2_core::deploy::LeaseOp;
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    f.claimed(home, &session, &upload_id).await;
    f.cut_off(home).await;
    // A lease's time passes, by the canister's clock, with no sign of it.
    f.d.advance(Duration::from_secs(121));

    let asked = std::time::Instant::now();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("interrupted") && answer.contains("aaaaa-aa"), "{answer}");
    assert!(answer.contains("has given no sign of it"), "{answer}");
    assert!(!answer.contains("in_progress"), "{answer}");
    assert!(asked.elapsed() < Duration::from_millis(1_900), "at once, not followed");
    assert_eq!(f.running(), [0; NODES], "and nothing was begun for it");
    let key = upload_key(&upload_id).to_string();
    assert_eq!(f.results_on(others[1], &key), 0, "nothing of it is kept");

    // Back, the node shares what the deploy came to.
    let ended = f.shared_record(home, &session, &upload_id, Some("failed"), 2);
    f.share(home)
        .publish(&ended, LeaseOp::Release { session: session.sid.clone(), rev: 1 })
        .await
        .unwrap();
    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("failed") && !answer.contains("no sign of it"), "{answer}");
    assert_eq!(f.results_on(others[1], &key), 1, "taken in, as any result");
}

// A call for a deploy that runs elsewhere goes to the node that runs it,
// past the holders and the fence. Here that node is back from a restart
// with none of its records: the deploy is its own by the record, begun by a
// process that is gone, so it answers as for any deploy cut off, with what
// had been shared, and shares that end. Nothing runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_back_without_its_records_answers_its_deploy_as_cut_off() {
    let f = Fleets::sharing("1").await;
    let session = f.d.sign_in(0, 0, 0).await;
    let (home, others) = f.home_of(&session);
    let upload_id = f.uploaded(others[0], &session).await;
    let record = f.claimed(home, &session, &upload_id).await;
    let key = upload_key(&upload_id).to_string();
    assert_eq!(f.results_on(home, &key), 0, "the home knows nothing of it");

    let answer = f.deploy(others[1], &session, &upload_id).await;
    assert!(answer.contains("interrupted") && answer.contains("aaaaa-aa"), "{answer}");
    assert!(answer.contains("this server was stopped while the deploy ran"), "{answer}");
    assert_eq!(f.results_on(home, &key), 1, "the home answers for it from now on");
    assert_eq!(f.running(), [0; NODES], "nothing ran");
    // The lease the process that went had left is given up with that end:
    // the session's next deploy is any node's to claim at once, where it
    // would be refused for as long as a lease stands.
    {
        use imcp2_core::deploy::{Claimed, Lease, Takeover};
        let next = f.shared_record(others[2], &session, "the-next-upload", None, 7);
        let lease = Lease {
            session: session.sid.clone(),
            job: next.key.clone(),
            rev: 7,
            ttl: Duration::from_secs(120),
        };
        let started = std::time::Instant::now();
        loop {
            let claimed = f.share(others[2]).claim(&next, &lease, Takeover::default()).await;
            if matches!(claimed, Claimed::Ours) {
                break;
            }
            assert!(matches!(claimed, Claimed::SessionBusy { .. }), "{claimed:?}");
            assert!(started.elapsed() < Duration::from_secs(5), "the lease still stands");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    // Shared as ended, for every node to read.
    let started = std::time::Instant::now();
    loop {
        let found = f.share(others[2]).find(&record.key, None, None).await.job;
        let shared: Value =
            found.map(|found| serde_json::from_slice(&found.bytes).unwrap()).unwrap();
        if shared["end"]["Ran"]["output"]["status"] == "interrupted" {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "{shared}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// An upload outlives a restart of every node that holds it, where a node's
// data outlives its process: each holder, back over its own disk, holds the
// bundle again, and the next deploy of the upload runs with nothing uploaded
// again. Here the home and its copy are restarted in turn, and the deploy
// begins on the home.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_outlives_a_restart_of_every_node_that_holds_it() {
    let (_silent, ic_url) = silent_ic();
    let mut f = Fleets::sharing_and_calling("2", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let upload_id = f.uploaded(rank[3], &session).await;
    let held = held_by(&rank[..2]);
    f.until_held(&held, "the home and its copy hold the upload").await;
    for holder in [rank[0], rank[1]] {
        f.restart_keeping(holder).await;
        assert_eq!(f.held(), held, "held again by {} from its start", name(holder));
    }
    // Deployed from where it is held again: by the home, which ranks first.
    let calling = tokio::spawn(f.d.send(rank[3], f.deploy_request(&session, &upload_id)));
    f.until_running(rank[0], 1, "the home deploys the upload it holds again").await;
    assert_eq!(f.running(), held_by(&rank[..1]), "and no other node does");
    let deploys = f.d.nodes[rank[0]].server.deploys().clone();
    deploys.stop();
    assert!(deploys.stopped().await);
    let _ = calling.await;
}

// A node that kept its bundle across a restart does not deploy an upload
// another node has deployed. The copy's deploy of the upload succeeded, and
// is on record; the home never heard of it (the node that ran a deploy tells
// the other holders, and a node that is down, or back with nothing in
// memory, misses it). Back over its own disk, the home holds its bundle
// again, and is asked for another deploy of the upload, the next attempt:
// another job, with no record of its own, for an upload this node holds. It
// is refused as any call for an upload that is gone is, before anything
// begins, and the bundle goes from every node that still held it.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_back_with_its_bundle_deploys_no_upload_its_copy_used_up() {
    use imcp2_core::deploy::LeaseOp;
    // A deploy that did begin would wait here, and show as running.
    let (_silent, ic_url) = silent_ic();
    let mut f = Fleets::sharing_and_calling("2", Some(ic_url)).await;
    let session = f.d.sign_in(0, 0, 0).await;
    let rank = f.ranking(&session);
    let (home, copy) = (rank[0], rank[1]);
    let upload_id = f.uploaded(rank[3], &session).await;
    f.until_held(&held_by(&rank[..2]), "the home and its copy hold the upload").await;

    // The copy's deploy, as its run leaves the record: claimed, and ended in
    // success, with the session's lease given up.
    f.claimed(copy, &session, &upload_id).await;
    let succeeded = f.shared_record(copy, &session, &upload_id, Some("deployed"), 2);
    f.share(copy)
        .publish(&succeeded, LeaseOp::Release { session: session.sid.clone(), rev: 1 })
        .await
        .unwrap();
    f.restart_keeping(home).await;
    assert_eq!(f.held()[home], 1, "the home holds its bundle again");
    let key = upload_key(&upload_id).to_string();
    assert_eq!(f.results_on(home, &key), 0, "and knows nothing of that deploy");

    let answer = f.deploy_attempt(rank[3], &session, &upload_id, 2).await;
    assert!(answer.contains("no upload") && answer.contains("used up"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing began");
    assert_eq!(f.held()[home], 0, "and the home let its bundle go");
    // Nor from the copy this test left on the other holder, which a deploy
    // that had really run there would have used up: asked for, it is refused
    // and goes too.
    let answer = f.deploy_attempt(rank[3], &session, &upload_id, 3).await;
    assert!(answer.contains("no upload") && answer.contains("used up"), "{answer}");
    assert_eq!(f.running(), [0; NODES], "nothing began");
    f.until_held(&[0; NODES], "the upload is held nowhere").await;
    // The call that succeeded is still answered with what it came to.
    let answer = f.deploy(rank[3], &session, &upload_id).await;
    assert!(answer.contains("deployed") && answer.contains("aaaaa-aa"), "{answer}");
}
