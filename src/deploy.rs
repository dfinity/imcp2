//! The deploy tools on the hosted server, which every [`McpServer`] serves
//! (configured at [`McpConfig::deploy`](crate::McpConfig::deploy)): the
//! core surface served with [`imcp2_core::deploy`]'s tools beside it, a bundle
//! upload route, and a transport that streams a deploy's progress and tells
//! it when the client has gone.
//!
//! Three things differ from the rest of the MCP endpoint:
//!
//!   * **The response framing of a deploy call.** The endpoint answers a POST
//!     with plain JSON, the one message the handler returns. A deploy reports
//!     each phase as a notification *before* its result, which plain JSON
//!     cannot carry — in rmcp's JSON mode the first message out would be
//!     taken for the result. So a `tools/call` of `icp_deploy` is
//!     handed to a second rmcp service configured for Server-Sent-Events
//!     responses, still stateless, whose stream carries every notification
//!     and then the result; every other request keeps the JSON service. The
//!     dispatch reads the JSON-RPC method and tool name off the buffered body.
//!   * **The client going away.** The SSE response body is wrapped so that
//!     its drop — the client disconnecting, or the stream ending — cancels a
//!     token the deploy tool watches ([`ClientGone`]): a deploy nobody will
//!     read the answer of stops at its next step. The same token is how a
//!     client's `notifications/cancelled` reaches the deploy it names, which
//!     the stateless transport would otherwise drop unread: the dispatch
//!     keeps each running deploy call's token by its session and JSON-RPC
//!     id, and cancels the one a cancellation from that session names.
//!   * **How the bundle arrives.** The agent's machine cannot hand this server
//!     a file, and a tool call carries only what the model writes, so an
//!     archive is `PUT` to `{mcp_path}/deploy/upload` on a one-time ticket that
//!     `icp_deploy_upload` mints inside an authenticated call (see
//!     [`imcp2_core::deploy::Uploads`] for the ticket's properties). The route is
//!     outside the bearer gate — the ticket is its authentication — and
//!     the body is extracted as it arrives, never kept, and stopped at the
//!     byte that takes the archive, or what it extracts to, past its limit.
//!     The upload is the only way in: the deploy tool here lists
//!     `bundle_upload` and refuses a `bundle_path`, so the server opens no
//!     file a caller names.
//!
//! The working directories and uploads live under the state directory
//! (`{state_dir}/deploys`), each readable by the server's user alone.
//!
//! What a process shares across the endpoints it serves the tools at — the
//! deploy slots, the upload store, the word that the server is stopping — is
//! one [`Deploys`], made by [`McpServer::new`] and shared with every
//! [`McpServer::sibling`]: the caps are on the process, whose memory and disk
//! they protect. It also bounds what the directory holds over time (cleared
//! as the server is made, and swept while it runs).
//!
//! An embedder configures the tools with its server: everything
//! it sets is a field of [`DeployConfig`], at
//! [`McpConfig::deploy`](crate::McpConfig::deploy) (no environment variable
//! is read here), and the sweeper starts with
//! [`McpServer::spawn_session_reaper`].
//!
//! Stopping is the one thing to get in the right order. An embedder that
//! drains in-flight requests calls [`Deploys::stop`] *before* the drain: a
//! deploy lasts minutes, so a drain that began first would wait on deploys
//! nothing had told to stop, and whatever cuts the drain short would cut
//! them off with their answers unsent. [`McpServer::shutdown`] stops them
//! too, which covers an embedder that does not drain and is the backstop
//! for one that does. And before shutting down or exiting, it waits for the
//! deploys to have ended ([`Deploys::stopped`], a bounded wait): one that is
//! waiting on a canister call in flight, its client gone, holds no
//! connection open for a drain to wait on.
//!
//! ```rust,no_run
//! # async fn serve(
//! #     config: imcp2::McpConfig,
//! #     signal: impl std::future::Future<Output = ()>,
//! # ) -> std::io::Result<()> {
//! use imcp2::deploy::DeployConfig;
//!
//! // An error is a state directory another running server owns.
//! let server = imcp2::McpServer::new(imcp2::McpConfig {
//!     deploy: DeployConfig { concurrent: 1, ..Default::default() },
//!     ..config
//! })?;
//! let deploys = server.deploys().clone();
//! server.spawn_session_reaper(); // the deploy sweeper with it
//! // ... serve `server.mcp_router()` ...
//! signal.await;
//! deploys.stop(); // before draining in-flight requests
//! // ... drain ...
//! deploys.stopped().await; // each deploy has ended, or been given its time
//! server.shutdown();
//! # Ok(()) }
//! ```

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::put,
    Json, Router,
};
use futures_util::{StreamExt, TryStreamExt};
use imcp2_core::deploy::{
    ClientGone, DeploySlots, IcDeployTools, ReceiveError, Uploads, WithDeploy, TICKET_HEADER,
};
use rmcp::transport::{
    streamable_http_server::{session::local::LocalSessionManager, tower::StreamableHttpService},
    StreamableHttpServerConfig,
};
use tokio_util::sync::CancellationToken;

/// What a sync plugin run is held to; see [`DeployConfig::plugin_limits`].
pub use imcp2_core::deploy::PluginLimits;

use crate::{
    auth,
    metrics::deploy::{DeployMetrics, Upload},
    tools::IcTools,
    McpServer,
};

/// What a hosted deployment configures of the deploy tools.
#[derive(Clone, Debug)]
pub struct DeployConfig {
    /// How many deploys run at once across every session (one per session
    /// either way); past it a deploy is refused, not queued. At least one: a
    /// zero is read as one.
    pub concurrent: usize,
    /// The cap on an uploaded archive, compressed, in bytes. No more than
    /// [`Self::max_extracted_bytes`]: more is read as that.
    pub max_upload_bytes: usize,
    /// The cap on what one bundle comes to on this server, in bytes: what
    /// its archive extracts to, and with that the copy of each canister's
    /// module its deploy keeps beside it. Counted as what the files and
    /// directories occupy ([`imcp2_core::deploy::occupies`]) — whole blocks, and
    /// an entry each — which is what they cost where the state directory is
    /// a RAM filesystem. An upload is extracted as it arrives and stopped at
    /// the byte that passes this.
    ///
    /// Not counted: the scratch copy of each module a deploy's build phase
    /// holds until that module's build returns, one for each canister. A
    /// running deploy can so pass this cap for a moment, by what its
    /// counted copies come to — less than the cap again (see
    /// [`imcp2_core::deploy::BundleLimits`]).
    pub max_extracted_bytes: usize,
    /// The cap on every bundle the server has at once, extracted, in bytes:
    /// one that is arriving or being deployed counts as
    /// [`Self::max_extracted_bytes`], one that is waiting as what it came
    /// to. Past it an upload is refused, and a deploy that has no room to
    /// run in. `None` is one bundle for each deploy that runs at once and
    /// one more, arriving or waiting; less than one bundle is read as one.
    ///
    /// Together with [`Self::concurrent`] this is what the deploy tools
    /// keep under the state directory, and so — on a RAM filesystem — what
    /// they hold of the process's memory besides its heap. Size the
    /// directory with headroom over it: [`Self::max_extracted_bytes`]
    /// again for each deploy that runs at once, for
    /// the scratch copies a build phase holds uncounted.
    pub max_stored_bytes: Option<usize>,
    /// Sync plugins this server runs besides the ones it knows
    /// ([`imcp2_core::deploy::KNOWN_PLUGINS`]), each by the sha256 of its module,
    /// in hex: for a plugin release newer than this build. A sync plugin is
    /// a program the bundle brings and the server runs, inside its own
    /// process, so a bundle that carries one not listed is refused — on the
    /// upload, and again by the deploy. Adding a hash here is vouching for
    /// that program.
    pub allowed_plugins: Vec<String>,
    /// What each run of a sync plugin is held to — its linear memory, its
    /// CPU time and how long it may take from start to finish — where the
    /// default leaves each at the icp CLI's own: 4 GiB, 60 seconds of
    /// compute, and no limit on the run as a whole. A plugin runs inside
    /// the server's process, one for each deploy at once
    /// ([`Self::concurrent`]), so the memory limit times that is the linear
    /// memory plugins of this server and its siblings can take together.
    /// The runtime's own allocations for a run (compiling the plugin, its
    /// tables, host buffers) come on top of it: leave headroom.
    pub plugin_limits: PluginLimits,
}

impl Default for DeployConfig {
    /// Two deploys at once, archives of 128 MiB, bundles of 512 MiB, three
    /// of those in all, and sync plugins held to the icp CLI's own limits.
    fn default() -> Self {
        Self {
            concurrent: 2,
            max_upload_bytes: imcp2_core::deploy::DEFAULT_MAX_UPLOAD_BYTES,
            max_extracted_bytes: imcp2_core::deploy::DEFAULT_MAX_EXTRACTED_BYTES,
            max_stored_bytes: None,
            allowed_plugins: Vec::new(),
            plugin_limits: PluginLimits::default(),
        }
    }
}

impl DeployConfig {
    /// How large a bundle this takes.
    pub fn limits(&self) -> imcp2_core::deploy::BundleLimits {
        imcp2_core::deploy::BundleLimits::new(
            self.max_upload_bytes as u64,
            self.max_extracted_bytes as u64,
        )
    }

    /// What the server holds of bundles in all, extracted:
    /// [`Self::max_stored_bytes`], or its default.
    pub fn stored_bytes(&self) -> u64 {
        let bundle = self.max_extracted_bytes as u64;
        match self.max_stored_bytes {
            Some(bytes) => (bytes as u64).max(bundle),
            None => bundle.saturating_mul(self.concurrent.max(1) as u64 + 1),
        }
    }
}

/// How long the record of a deploy (the ids it had created) is kept for
/// someone to come for: one that was interrupted, or that created canisters
/// and may not have got its answer to its client.
pub const DEPLOY_RECORD_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How often the sweeper looks for what has lapsed.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// What a server's deploy endpoints share: the slots deploys run in, the
/// store uploads are received into, and the word that the server is
/// stopping. Cheap to clone; made once per state directory, by
/// [`McpServer::new`] from [`crate::McpConfig::deploy`], and shared with the
/// server's siblings, so its caps hold across them — but not across servers
/// built by separate `new` calls, each of which has its own. An embedder
/// reaches it at [`McpServer::deploys`].
#[derive(Clone)]
pub struct Deploys {
    slots: DeploySlots,
    uploads: Uploads,
    /// What each sync plugin run is held to.
    plugin_limits: PluginLimits,
    /// `{state_dir}/deploys`: each deploy's working directory, and `uploads`.
    dir: std::path::PathBuf,
    stopping: CancellationToken,
    /// The lock on `dir` that makes this process its one owner; released
    /// when the last clone goes.
    _owned: Arc<std::fs::File>,
    /// Whether the sweeper has been started: one per process, however many
    /// instances ask for it.
    sweeping: Arc<AtomicBool>,
    /// Where deploys and uploads are counted, once a [`crate::metrics::Metrics`]
    /// has been made over a server with this state; until then, nowhere.
    metrics: Reporting,
}

/// The collectors a process's deploy state reports to, set once (see
/// [`crate::metrics::Metrics::new`]). It is the deploy tools' observer
/// itself, so the tools are built before the collectors exist and report to
/// them from the moment they do.
#[derive(Clone, Default)]
struct Reporting(Arc<OnceLock<DeployMetrics>>);

impl imcp2_core::deploy::DeployObserver for Reporting {
    fn refused(&self, why: imcp2_core::deploy::Refused) {
        if let Some(metrics) = self.0.get() {
            metrics.refused(why);
        }
    }

    fn ended(&self, how: imcp2_core::deploy::Ended, lasted: Duration) {
        if let Some(metrics) = self.0.get() {
            metrics.ended(how, lasted);
        }
    }
}

/// The file in the deploy directory whose lock says a process owns it.
const LOCK_FILE: &str = ".lock";

/// How long past [`imcp2_core::deploy::STOP_GRACE`] a stopping server waits for
/// its deploys to have ended: the grace is each deploy's own, and what comes
/// after it — reading the ids back, cutting the directory down, answering —
/// takes a moment more.
const STOP_MARGIN: Duration = Duration::from_secs(5);

impl Deploys {
    /// The deploy state under `state_dir` — the state directory of the
    /// [`McpServer`] it is made for — as `config` bounds it.
    ///
    /// Made as the process starts, before a deploy runs, it clears what an
    /// earlier process left: uploads nothing can deploy any more are removed,
    /// and the directory of each deploy that was cut off — still holding its
    /// whole bundle — is cut down to the ids it recorded.
    ///
    /// That clearing is why the directory is locked first, for as long as
    /// this (or a clone) lives: to a second process started over the same
    /// state directory, the uploads and deploys of the first — alive, and
    /// in the middle of them — would look like what a dead one left. It is
    /// refused here instead, having touched nothing.
    ///
    /// Also an error: an entry of [`DeployConfig::allowed_plugins`] that is
    /// not a sha256 (a list read wrong is not run with), and a state
    /// directory whose path is not UTF-8, which the deploy tools could not
    /// work in.
    pub(crate) fn new(config: &DeployConfig, state_dir: &Path) -> std::io::Result<Self> {
        let plugins = imcp2_core::deploy::AllowedPlugins::known_and(&config.allowed_plugins)
            .map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidInput, why))?;
        let dir = state_dir.join("deploys");
        let owned = Arc::new(own_directory(&dir)?);
        // Named as every deploy will name it, and refused here — before
        // anything in it is cleared — if a deploy could not: the deploy
        // tools work with UTF-8 paths alone.
        let dir = dir.canonicalize()?;
        if dir.to_str().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("the deploy directory '{}' is not a UTF-8 path", dir.display()),
            ));
        }
        // The store holds the lock too, for as long as it or a thread
        // extracting a bundle into it lives: an upload outlives the request
        // that started it, and so may outlive every handle on this.
        let uploads =
            Uploads::with_budget(dir.join("uploads"), config.limits(), config.stored_bytes())
                .allowing(plugins)
                .held_with(owned.clone());
        let cut_off = imcp2_core::deploy::prune_abandoned_deploys(&dir);
        if cut_off > 0 {
            tracing::info!(
                dir = %dir.display(),
                cut_off,
                "kept the ids of deploys an earlier run was stopped in"
            );
        }
        Ok(Self {
            slots: DeploySlots::new(config.concurrent),
            uploads,
            plugin_limits: config.plugin_limits,
            dir,
            stopping: CancellationToken::new(),
            _owned: owned,
            sweeping: Arc::default(),
            metrics: Reporting::default(),
        })
    }

    /// The lock on the state directory this owns, for what else keeps
    /// files there (the client registrations) to hold it as long as it
    /// writes them.
    pub(crate) fn owner(&self) -> Arc<std::fs::File> {
        self._owned.clone()
    }

    /// Wait for the deploys that were running at [`Self::stop`] to have
    /// ended, and say whether they all did. Call it after the stop — and
    /// after draining in-flight requests, where a server does — and before
    /// [`McpServer::shutdown`] or exiting.
    ///
    /// A drain does not cover this. A stopped deploy with a canister call
    /// in flight waits for the answer (up to [`imcp2_core::deploy::STOP_GRACE`]),
    /// because the answer is what names a canister the call created; and
    /// one whose client has already gone has no connection for a drain to
    /// wait on. A process that exited then would lose that canister after
    /// all. The wait is bounded — the grace and a margin — so a deploy that
    /// will not end cannot hold the process: `false` says one was left.
    pub async fn stopped(&self) -> bool {
        let within = imcp2_core::deploy::STOP_GRACE + STOP_MARGIN;
        tokio::time::timeout(within, self.slots.idle()).await.is_ok()
    }

    /// Count this state's deploys and uploads in `metrics` from now on. The
    /// first call decides: a second set of collectors is left unfed rather
    /// than each event being split between two.
    pub(crate) fn report_to(&self, metrics: DeployMetrics) {
        let _ = self.metrics.0.set(metrics);
    }

    /// What is read rather than counted: the deploys running, the slots
    /// there are, and what the upload store holds.
    pub(crate) fn gauges(&self) -> (usize, usize, imcp2_core::deploy::Held) {
        (self.slots.running(), self.slots.total(), self.uploads.held())
    }

    /// Say that the server is stopping: every running deploy is interrupted
    /// at its next step and answers with the canisters it had created, and
    /// no new one begins. Call it when the shutdown signal arrives, *before*
    /// draining in-flight requests: a deploy lasts minutes, and a drain that
    /// waited one out would be cut short by whatever stops the process, the
    /// deploy with it and its answer unsent. Also ends the sweeper.
    ///
    /// Uploads are stopped with them: one asked for from now on is refused,
    /// and one still arriving is given up on, so that a slow body cannot
    /// hold the drain past what the process is given to stop.
    ///
    /// This only says so: it returns at once, and a deploy with a canister
    /// call in flight goes on until that call is answered. Await
    /// [`Self::stopped`] for the deploys to have ended, before exiting.
    ///
    /// [`McpServer::shutdown`] calls it as well, so no server is shut down
    /// with its deploys untold, whether or not its embedder drains; one
    /// that does drain calls this first, for the answers to be sent.
    pub fn stop(&self) {
        self.stopping.cancel();
        self.uploads.stop();
    }

    /// Start the periodic sweep that keeps the deploy directory bounded on
    /// an idle server: uploads past their time are removed (the store sweeps
    /// only when it is used), and so are the deploy records older than
    /// [`DEPLOY_RECORD_TTL`]. Ends with [`Self::stop`]. Must be
    /// called from within a tokio runtime.
    ///
    /// [`McpServer::spawn_session_reaper`] calls it, so an embedder has no
    /// second task to remember; the first call starts the one sweeper and
    /// later ones (another instance on the same state) do nothing.
    pub fn spawn_sweeper(&self) {
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = this.stopping.cancelled() => break,
                    _ = tick.tick() => {
                        let this = this.clone();
                        let _ = tokio::task::spawn_blocking(move || this.sweep()).await;
                    }
                }
            }
        });
    }

    /// One sweep; see [`Self::spawn_sweeper`].
    fn sweep(&self) {
        self.uploads.sweep();
        let removed = imcp2_core::deploy::remove_old_deploy_records(&self.dir, DEPLOY_RECORD_TTL);
        if removed > 0 {
            tracing::info!(removed, "removed the records of old deploys");
        }
    }
}

/// Make `dir` and take the lock that says this process owns it, or say why
/// not: another process holds it.
fn own_directory(dir: &Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(std::io::Error::new(
            std::io::ErrorKind::ResourceBusy,
            format!(
                "the deploy directory '{}' belongs to another running server (it holds the \
                 lock '{}'): two servers cannot share a state directory, since each would \
                 clear the other's uploads and deploys as leftovers",
                dir.display(),
                path.display()
            ),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// The path, under the MCP mount, an archive is `PUT` to.
pub const UPLOAD_PATH: &str = "/deploy/upload";

type McpService = StreamableHttpService<WithDeploy<IcTools>, LocalSessionManager>;

/// The two transports and the upload store behind the deploy-aware endpoint.
pub(crate) struct DeployMcp {
    json: McpService,
    sse: McpService,
    uploads: Uploads,
    /// The lock on the deploy directory, held for as long as a router made
    /// from this is: a router outlives the [`Deploys`] it was made from if
    /// its embedder lets it, and goes on receiving uploads and running
    /// deploys in the directory — which a second server, finding the lock
    /// free, would clear as leftovers.
    _owned: Arc<std::fs::File>,
    metrics: Reporting,
    /// The deploy calls running: see [`InFlight`].
    in_flight: InFlight,
    /// The most of a request body the dispatch buffers to read the method
    /// and tool name: the endpoint's own cap
    /// ([`McpServer::with_max_request_body`]), which the layer in front of
    /// the dispatch has already held the body to. A cap of its own here
    /// would be a second, lower limit on every call, deploy or not.
    max_request_body: usize,
}

/// The deploy calls whose response is still being sent, each by the session
/// that made it and the JSON-RPC id it was made under, as rmcp reads it (see
/// [`id_key`]) — what a `notifications/cancelled` names — with the token that
/// stops it.
/// Each entry carries the number its call was given, so that a call gives up
/// its own place and not one a later call under the same id took.
type InFlight = Arc<Mutex<HashMap<(String, String), (u64, CancellationToken)>>>;

/// Numbers the deploy calls [`InFlight`] keeps.
static NEXT_CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl McpServer {
    /// The MCP endpoint with the deploy tools, as two routers: the dispatch
    /// between the JSON and SSE transports, for the caller to put behind the
    /// bearer gate, and the upload route, which goes outside it (the ticket
    /// is its authentication). `transport` is the endpoint's configuration
    /// as the plain endpoint would use it.
    /// The deploy tools this endpoint serves, over `deploys`.
    fn deploy_tools(&self, deploys: &Deploys) -> IcDeployTools {
        let upload_url = format!("{}{}{UPLOAD_PATH}", self.public_url, self.mcp_path);
        // The slots, the store and the stop are this state directory's,
        // shared with every other endpoint and every router built from this
        // server.
        IcDeployTools::new(self.identities.clone(), auth::bearer_session_resolver())
            .with_slots(deploys.slots.clone())
            .stopped_by(deploys.stopping.clone())
            .deploys_in(&deploys.dir)
            // `Deploys::new` made the directory and refused a path that is
            // not UTF-8, which is all this can fail on.
            .unwrap_or_else(|e| panic!("the deploy directory, checked as it was made: {e}"))
            .with_uploads(deploys.uploads.clone(), upload_url)
            .with_plugin_limits(deploys.plugin_limits)
            .observed_by(Arc::new(deploys.metrics.clone()))
    }

    pub(crate) fn deploy_mcp_routers(
        &self,
        deploys: &Deploys,
        transport: StreamableHttpServerConfig,
    ) -> (Router, Router) {
        let uploads = deploys.uploads.clone();
        let deploy = self.deploy_tools(deploys);
        let service = |transport: StreamableHttpServerConfig| {
            let (agent, identities, deploy) =
                (self.agent.clone(), self.identities.clone(), deploy.clone());
            StreamableHttpService::new(
                move || {
                    Ok(WithDeploy::new(
                        IcTools::new(
                            agent.clone(),
                            identities.clone(),
                            auth::bearer_session_resolver(),
                        ),
                        deploy.clone(),
                    ))
                },
                LocalSessionManager::default().into(),
                transport,
            )
        };
        let mcp = Arc::new(DeployMcp {
            json: service(transport.clone().with_json_response(true)),
            sse: service(transport.with_json_response(false)),
            uploads,
            _owned: deploys._owned.clone(),
            metrics: deploys.metrics.clone(),
            in_flight: InFlight::default(),
            max_request_body: self.max_request_body,
        });
        (
            Router::new().fallback(dispatch).with_state(mcp.clone()),
            Router::new().route(UPLOAD_PATH, put(upload)).with_state(mcp),
        )
    }
}

/// Hand a deploy call to the SSE transport, with its response body watched
/// for the client going away, and everything else to the JSON transport.
async fn dispatch(State(mcp): State<Arc<DeployMcp>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, mcp.max_request_body).await {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response(),
    };
    let post = parts.method == Method::POST;
    let deploy_call = post && is_deploy_call(&bytes);
    // Who is asking, as the bearer gate in front of this established: a
    // cancellation reaches only the calls of the session that sends it.
    let session = parts.extensions.get::<auth::AuthedSession>().map(|s| s.session_id.clone());
    if post {
        // The transport acknowledges a notification and drops it, so the
        // deploy a cancellation names is stopped here, before it goes on.
        if let Some(session) = &session {
            cancel_named(&mcp.in_flight, session, &bytes);
        }
    }
    let mut request = Request::from_parts(parts, Body::from(bytes.clone()));
    if !deploy_call {
        return mcp.json.handle(request).await.into_response();
    }
    let gone = CancellationToken::new();
    request.extensions_mut().insert(ClientGone(gone.clone()));
    // Kept by session and request id while the call runs, for a
    // cancellation to find; a call without either can be stopped only by
    // its client going away.
    let registered = session.and_then(|session| register(&mcp.in_flight, session, &bytes, &gone));
    let response = mcp.sse.handle(request).await;
    cancel_on_drop(response.into_response(), gone, registered)
}

/// Keep the deploy call in `body`, made by `session`, in `in_flight` with
/// `stop`, for a cancellation to find; `None` for a call with no id.
fn register(
    in_flight: &InFlight,
    session: String,
    body: &[u8],
    stop: &CancellationToken,
) -> Option<Registered> {
    let key = (session, request_id(body)?);
    // A second call under an id still running is the client's mistake: a
    // cancellation naming the id then stops the later one.
    let call = NEXT_CALL.fetch_add(1, Ordering::Relaxed);
    in_flight.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), (call, stop.clone()));
    Some(Registered { in_flight: in_flight.clone(), key, call })
}

/// If `body` is a `notifications/cancelled` from `session`, stop the deploy
/// call of that session's it names, if one is running.
fn cancel_named(in_flight: &InFlight, session: &str, body: &[u8]) {
    let Some(id) = cancelled_request(body) else { return };
    let key = (session.to_string(), id);
    let stop =
        in_flight.lock().unwrap_or_else(|e| e.into_inner()).get(&key).map(|(_, stop)| stop.clone());
    if let Some(stop) = stop {
        tracing::info!(session, request = %key.1, "deploy cancelled by the client");
        stop.cancel();
    }
}

/// A deploy call's place in [`InFlight`], given up when its response body
/// goes — the call has answered, or its client is gone.
struct Registered {
    in_flight: InFlight,
    key: (String, String),
    /// The number this call was registered under: an entry a later call
    /// under the same id put in its place is that call's, and stays.
    call: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if in_flight.get(&self.key).is_some_and(|(call, _)| *call == self.call) {
            in_flight.remove(&self.key);
        }
    }
}

/// The JSON-RPC id of the request in `body`, as its [`id_key`], if it has one.
fn request_id(body: &[u8]) -> Option<String> {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    id_key(message.get("id")?)
}

/// The id of the request `body` cancels, as its [`id_key`], when `body` is a
/// `notifications/cancelled`.
fn cancelled_request(body: &[u8]) -> Option<String> {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if message["method"] != "notifications/cancelled" {
        return None;
    }
    id_key(&message["params"]["requestId"])
}

/// The JSON-RPC id `id` as rmcp reads it, written back as JSON: one key for
/// the one id rmcp answers a call under, however its client wrote it (`7`,
/// `7.0` and `7e0` are all 7), with the number 7 kept apart from the string
/// `"7"`. `None` for what rmcp does not take for an id: anything but a string
/// or an integer, an integer past `i64`, or one in float form from 2^53 up in
/// magnitude, which cannot say which integer it stands for.
fn id_key(id: &serde_json::Value) -> Option<String> {
    let id = <rmcp::model::RequestId as serde::Deserialize>::deserialize(id).ok()?;
    serde_json::to_string(&id).ok()
}

/// Whether `body` is a JSON-RPC `tools/call` of `icp_deploy`.
fn is_deploy_call(body: &[u8]) -> bool {
    let Ok(message) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    message["method"] == "tools/call" && message["params"]["name"] == "icp_deploy"
}

/// `response` with its body wrapped so that dropping the body — the client
/// disconnecting, or the stream ending — cancels `gone`, and gives up the
/// call's place in [`InFlight`] if it has one.
fn cancel_on_drop(
    response: Response,
    gone: CancellationToken,
    registered: Option<Registered>,
) -> Response {
    let (parts, body) = response.into_parts();
    // Dropped in order: the token is cancelled, then the place given up.
    let guard = (gone.drop_guard(), registered);
    let stream = futures_util::stream::unfold(
        (body.into_data_stream(), guard),
        |(mut data, guard)| async move { data.next().await.map(|item| (item, (data, guard))) },
    );
    Response::from_parts(parts, Body::from_stream(stream))
}

/// What a successful `PUT` answers with: the id to deploy, what the bundle
/// extracted to and what its archive was, in bytes, and how long it is held.
#[derive(serde::Serialize)]
struct Uploaded {
    upload_id: String,
    bytes: u64,
    archive_bytes: u64,
    expires_in_secs: u64,
}

/// Counts an upload as a body that never arrived if it is dropped before
/// the receive has answered; see [`upload`].
struct Abandoned(Option<Reporting>);

impl Abandoned {
    /// The receive answered: its own outcome is the one to count.
    fn answered(mut self) {
        self.0 = None;
    }
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if let Some(metrics) = self.0.take().as_ref().and_then(|m| m.0.get()) {
            metrics.upload(Upload::BodyError);
        }
    }
}

/// Receive a bundle on the ticket in [`TICKET_HEADER`]: the body is
/// extracted as it arrives, and the answer may come before the body has
/// ended — at the byte that passes a limit, or the entry a bundle never
/// carries — with the rest unread.
async fn upload(State(mcp): State<Arc<DeployMcp>>, request: Request) -> Response {
    let count = |outcome: Upload| {
        if let Some(metrics) = mcp.metrics.0.get() {
            metrics.upload(outcome);
        }
    };
    let Some(ticket) = request.headers().get(TICKET_HEADER).and_then(|v| v.to_str().ok()) else {
        count(Upload::BadTicket);
        return (
            StatusCode::UNAUTHORIZED,
            format!("send the upload ticket in the {TICKET_HEADER} header"),
        )
            .into_response();
    };
    let ticket = ticket.trim().to_string();
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let reader = tokio_util::io::StreamReader::new(
        request.into_body().into_data_stream().map_err(std::io::Error::other),
    );
    // A request abandoned mid-body never returns from the receive: its
    // future is dropped where it waits. That is a body that did not arrive,
    // and is counted as one, by the guard, unless the receive answers.
    let abandoned = Abandoned(Some(mcp.metrics.clone()));
    let received = mcp.uploads.receive(&ticket, declared, reader).await;
    abandoned.answered();
    count(match &received {
        Ok(received) => {
            Upload::Accepted { archive_bytes: received.archive_bytes, bytes: received.bytes }
        }
        Err(ReceiveError::UnknownTicket) => Upload::BadTicket,
        Err(ReceiveError::TooLarge(_)) => Upload::TooLarge,
        Err(ReceiveError::ExtractsTooLarge(_)) => Upload::ExtractsTooLarge,
        Err(ReceiveError::Busy) => Upload::SessionBusy,
        Err(ReceiveError::Full) => Upload::StoreFull,
        Err(ReceiveError::Body(_)) => Upload::BodyError,
        Err(ReceiveError::NotABundle(_)) => Upload::NotABundle,
        Err(ReceiveError::PluginNotAllowed(_)) => Upload::PluginNotAllowed,
        Err(ReceiveError::Storage(_)) => Upload::StorageError,
        Err(ReceiveError::Stopping) => Upload::Stopping,
    });
    match received {
        Ok(received) => (
            StatusCode::CREATED,
            Json(Uploaded {
                upload_id: received.upload_id,
                bytes: received.bytes,
                archive_bytes: received.archive_bytes,
                expires_in_secs: received.expires_in.as_secs(),
            }),
        )
            .into_response(),
        Err(e @ ReceiveError::UnknownTicket) => {
            (StatusCode::FORBIDDEN, e.to_string()).into_response()
        }
        // Either size: the archive's own, or what it extracts to. The body
        // says which, and the count keeps them apart.
        Err(e @ (ReceiveError::TooLarge(_) | ReceiveError::ExtractsTooLarge(_))) => {
            (StatusCode::PAYLOAD_TOO_LARGE, e.to_string()).into_response()
        }
        // Read, and not a bundle, or one with a sync plugin this server
        // does not run: nothing a retry of the same file changes.
        Err(e @ (ReceiveError::NotABundle(_) | ReceiveError::PluginNotAllowed(_))) => {
            (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response()
        }
        Err(e @ ReceiveError::Busy) => (StatusCode::CONFLICT, e.to_string()).into_response(),
        Err(e @ ReceiveError::Full) => {
            (StatusCode::INSUFFICIENT_STORAGE, e.to_string()).into_response()
        }
        Err(e @ ReceiveError::Body(_)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        // The server's fault, and said so: a full disk or an unwritable
        // directory is not a request the client can correct.
        Err(e @ ReceiveError::Storage(_)) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
        // Not the request's fault, and over once the server is back.
        Err(e @ ReceiveError::Stopping) => {
            (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Agent, IiInstance, McpConfig, IC_URL};
    use axum::http::Request;
    use tower::ServiceExt;

    fn config() -> DeployConfig {
        DeployConfig {
            concurrent: 2,
            max_upload_bytes: 2048,
            max_extracted_bytes: 64 * 1024,
            max_stored_bytes: None,
            allowed_plugins: Vec::new(),
            plugin_limits: PluginLimits::default(),
        }
    }

    /// The smallest bundle there is: an archive of a manifest. It extracts
    /// to [`BUNDLE_BYTES`].
    fn bundle() -> Vec<u8> {
        let manifest = b"canisters: []\n";
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive.append_data(&mut header, "icp.yaml", &manifest[..]).unwrap();
        archive.into_inner().unwrap().finish().unwrap()
    }

    /// A bundle of one canister synced by a plugin nobody vouched for.
    fn bundle_with_plugin() -> Vec<u8> {
        // The loader does not check the module against its checksum (the
        // deploy does): any sha256 will do here.
        let canister = format!(
            "name: frontend\nbuild:\n  steps:\n    - type: pre-built\n      path: frontend.wasm\n      \
             sha256: {}\nsync:\n  steps:\n    - type: plugin\n      path: sync.wasm\n",
            "0".repeat(64)
        );
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, data) in [
            ("icp.yaml", &b"canisters:\n  - canisters/frontend\n"[..]),
            ("canisters/frontend/canister.yaml", canister.as_bytes()),
            ("canisters/frontend/frontend.wasm", &b"\0asm\x01\0\0\0"[..]),
            ("canisters/frontend/sync.wasm", &b"\0asm a plugin nobody vouched for"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, data).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap()
    }

    /// What [`bundle`] extracts to: one file, a block and an entry.
    const BUNDLE_BYTES: u64 = imcp2_core::deploy::BLOCK_BYTES + imcp2_core::deploy::ENTRY_BYTES;

    fn server() -> (tempfile::TempDir, McpServer) {
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        (dir, server)
    }

    /// A server at `/mcp` over `state_dir`, which must be free.
    fn server_in(state_dir: &Path) -> McpServer {
        server_at(state_dir, IC_URL).unwrap()
    }

    /// A server at `/mcp` over `state_dir` that calls the IC at `ic_url`, or
    /// why there is none: the directory is another server's.
    fn server_at(state_dir: &Path, ic_url: &str) -> std::io::Result<McpServer> {
        McpServer::new(McpConfig {
            agent: Agent::builder().with_url(ic_url).build().expect("agent"),
            instance: IiInstance::prod().expect("prod instance"),
            public_url: "https://mcp.example.com".into(),
            mcp_path: "/mcp".into(),
            state_dir: state_dir.to_path_buf(),
            require_resource: true,
            cimd_enabled: false,
            deploy: config(),
        })
    }

    /// The sync-plugin limits a server is configured with are what the
    /// deploy tools of each of its endpoints hold a plugin to, not the icp
    /// CLI's defaults.
    #[test]
    fn the_configured_plugin_limits_reach_the_deploy_tools() {
        let limits = PluginLimits {
            memory_bytes: Some(256 << 20),
            compute_secs: Some(7),
            wall_clock: Some(Duration::from_secs(90)),
        };
        assert_ne!(limits, PluginLimits::default());
        let dir = tempfile::tempdir().unwrap();
        let server = McpServer::new(McpConfig {
            agent: Agent::builder().with_url(IC_URL).build().expect("agent"),
            instance: IiInstance::prod().expect("prod instance"),
            public_url: "https://mcp.example.com".into(),
            mcp_path: "/mcp".into(),
            state_dir: dir.path().to_path_buf(),
            require_resource: true,
            cimd_enabled: false,
            deploy: DeployConfig { plugin_limits: limits, ..config() },
        })
        .unwrap();
        let beta = beside(&server);
        for endpoint in [&server, &beta] {
            assert_eq!(endpoint.deploy_tools(endpoint.deploys()).plugin_limits(), limits);
        }
    }

    /// A second endpoint of `server`'s process, at `/mcp-beta`: the same
    /// Internet Identity, so that only the path differs.
    fn beside(server: &McpServer) -> McpServer {
        server.sibling(IiInstance::prod().expect("prod instance"), "/mcp-beta")
    }

    fn rpc(method: &str, params: serde_json::Value) -> String {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
            .to_string()
    }

    async fn post(app: &Router, bearer: &str, body: String) -> Response {
        app.clone()
            .oneshot(
                Request::post("/")
                    .header("host", "mcp.example.com")
                    .header("authorization", bearer)
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn text(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn content_type(resp: &Response) -> String {
        resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap().to_string()
    }

    /// The whole loop over the composed router: the deploy tools are listed,
    /// a ticket is minted inside an authenticated call, the archive is PUT on
    /// it, and the deploy call — and only it — is answered as an event stream
    /// that carries the result.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_hosted_endpoint_serves_the_deploy_loop() {
        let (_dir, server) = server();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        // The made-up session's grant has lapsed, so the identity a deploy
        // signs with is refused here, before anything is asked of Internet
        // Identity: the test stays on this machine.
        server.identities.set_grant_expiration("test-session", 1).await;
        let app = server.mcp_router();

        // tools/list stays plain JSON, and lists the deploy tools.
        let resp = post(&app, &bearer, rpc("tools/list", serde_json::json!({}))).await;
        let status = resp.status();
        let kind = content_type(&resp);
        if status != StatusCode::OK {
            panic!("tools/list: {status}: {}", text(resp).await);
        }
        assert!(kind.starts_with("application/json"), "{kind}");
        let listed: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for tool in ["open_app", "icp_deploy", "icp_deploy_upload"] {
            assert!(names.contains(&tool), "{tool} must be listed: {names:?}");
        }
        assert!(!names.contains(&"authenticate"), "no login tool on the hosted server");
        // The bundle is an upload here, and the deploy tool lists it so.
        let deploy = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "icp_deploy")
            .unwrap();
        let properties = &deploy["inputSchema"]["properties"];
        assert!(properties["bundle_upload"].is_object(), "{properties}");
        assert!(properties["bundle_path"].is_null(), "{properties}");

        // A ticket, minted inside the authenticated call.
        let resp = post(
            &app,
            &bearer,
            rpc("tools/call", serde_json::json!({ "name": "icp_deploy_upload", "arguments": {} })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let answer: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        let result = &answer["result"];
        assert_ne!(result["isError"], true, "{result}");
        let ticket = result["structuredContent"]["ticket"].as_str().unwrap().to_string();
        assert_eq!(
            result["structuredContent"]["upload_url"],
            "https://mcp.example.com/mcp/deploy/upload"
        );
        assert!(result["structuredContent"]["curl"].as_str().unwrap().contains(&ticket));

        // The PUT: refused without a ticket, with a wrong one, over the cap,
        // and for what is not a bundle; accepted on the ticket, once.
        let put = |ticket: Option<&str>, body: Vec<u8>| {
            let mut req = Request::put(UPLOAD_PATH);
            if let Some(t) = ticket {
                req = req.header(TICKET_HEADER, t);
            }
            app.clone().oneshot(req.body(Body::from(body)).unwrap())
        };
        assert_eq!(put(None, vec![1]).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(put(Some("bogus"), vec![1]).await.unwrap().status(), StatusCode::FORBIDDEN);
        let resp = put(Some(&ticket), vec![0; 2049]).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // The over-cap attempt spent the ticket: mint another.
        let resp = post(
            &app,
            &bearer,
            rpc("tools/call", serde_json::json!({ "name": "icp_deploy_upload", "arguments": {} })),
        )
        .await;
        let answer: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        let ticket = answer["result"]["structuredContent"]["ticket"].as_str().unwrap().to_string();
        // The body is extracted as it arrives, so what is not a bundle is
        // refused here, on the upload, and that ticket is spent too.
        let resp = put(Some(&ticket), b"not a bundle".to_vec()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(text(resp).await.contains(".tar.gz"));
        let resp = post(
            &app,
            &bearer,
            rpc("tools/call", serde_json::json!({ "name": "icp_deploy_upload", "arguments": {} })),
        )
        .await;
        let answer: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        let ticket = answer["result"]["structuredContent"]["ticket"].as_str().unwrap().to_string();
        let archive = bundle();
        let resp = put(Some(&ticket), archive.clone()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let uploaded: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        let upload_id = uploaded["upload_id"].as_str().unwrap().to_string();
        // What it extracted to, which is what the server keeps of it, and
        // what arrived.
        assert_eq!(uploaded["bytes"], BUNDLE_BYTES);
        assert_eq!(uploaded["archive_bytes"], archive.len());
        assert_eq!(put(Some(&ticket), vec![1]).await.unwrap().status(), StatusCode::FORBIDDEN);

        // A path is no way in: this server opens no file a caller names,
        // whether or not an upload comes with it, and the upload is not spent.
        for arguments in [
            serde_json::json!({ "bundle_path": "/etc/hostname", "environment": "ic" }),
            serde_json::json!({
                "bundle_path": "/etc/hostname", "bundle_upload": upload_id, "environment": "ic"
            }),
        ] {
            let call = serde_json::json!({ "name": "icp_deploy", "arguments": arguments });
            let stream = text(post(&app, &bearer, rpc("tools/call", call)).await).await;
            assert!(stream.contains("reads no bundle_path"), "{stream}");
        }

        // The deploy call is answered as an event stream carrying the result:
        // with a session whose grant has lapsed, the error that says to
        // reconnect — raised after the upload was found for this session,
        // which is what the next call shows.
        let resp = post(
            &app,
            &bearer,
            rpc(
                "tools/call",
                serde_json::json!({
                    "name": "icp_deploy",
                    "arguments": { "bundle_upload": upload_id, "environment": "ic" }
                }),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(content_type(&resp).starts_with("text/event-stream"), "{}", content_type(&resp));
        let stream = text(resp).await;
        let data = stream
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| d.contains("\"result\""))
            .expect("the stream carries the result");
        let answer: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!said.contains("no upload"), "the upload must be found: {said}");
        assert!(!said.contains("mcp_prepare_delegation"), "nothing is asked of II: {said}");
        // Spent with the deploy: a second deploy of the same upload finds none.
        let resp = post(
            &app,
            &bearer,
            rpc(
                "tools/call",
                serde_json::json!({
                    "name": "icp_deploy",
                    "arguments": { "bundle_upload": upload_id, "environment": "ic" }
                }),
            ),
        )
        .await;
        let stream = text(resp).await;
        assert!(stream.contains("no upload"), "{stream}");

        // Unauthenticated: the gate answers first, for the deploy call too.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/")
                    .header("host", "mcp.example.com")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc(
                        "tools/call",
                        serde_json::json!({ "name": "icp_deploy", "arguments": {} }),
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn call(app: &Router, bearer: &str, tool: &str, arguments: serde_json::Value) -> String {
        let call = serde_json::json!({ "name": tool, "arguments": arguments });
        text(post(app, bearer, rpc("tools/call", call)).await).await
    }

    /// Two endpoints of one process, as the binary serves production and
    /// beta, and a router built twice from one of them: one upload store and
    /// one set of slots between them all, so the caps are the process's.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_endpoints_of_a_process_share_its_deploy_state() {
        let dir = tempfile::tempdir().unwrap();
        let prod = server_in(dir.path());
        let deploys = prod.deploys().clone();
        let beta = beside(&prod);
        let bearer = format!("Bearer {}", prod.store.test_bearer().await);
        let (app, again) = (prod.mcp_router(), prod.mcp_router());

        // A ticket minted through one router is honoured by the other's
        // upload route: the store is not the router's own.
        let minted = call(&app, &bearer, "icp_deploy_upload", serde_json::json!({})).await;
        let minted: serde_json::Value = serde_json::from_str(&minted).unwrap();
        let ticket = minted["result"]["structuredContent"]["ticket"].as_str().unwrap();
        let put = Request::put(UPLOAD_PATH).header(TICKET_HEADER, ticket);
        let resp = again.oneshot(put.body(Body::from(bundle())).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        // Both slots held — by whichever endpoint — and neither has one left.
        let held = [deploys.slots.clone(), deploys.slots.clone()].map(|slots| {
            IcDeployTools::new(prod.identities.clone(), Arc::new(|_: &_| None))
                .with_slots(slots)
                .claim()
                .expect("a slot")
        });
        for (server, path) in [(&prod, "prod"), (&beta, "beta")] {
            let bearer = format!("Bearer {}", server.store.test_bearer().await);
            let said = call(
                &server.mcp_router(),
                &bearer,
                "icp_deploy",
                serde_json::json!({ "bundle_upload": "x", "environment": "ic" }),
            )
            .await;
            assert!(said.contains("as many deploys as it can"), "{path}: {said}");
        }
        drop(held);
    }

    /// The deploy series, fed by the real thing: uploads and deploy calls
    /// through the router, each landing in the one series that names what
    /// happened, with the gauges read off the state at a refresh. A handle
    /// made the way an embedder makes it — over the server, nothing more.
    #[tokio::test(flavor = "multi_thread")]
    async fn deploys_and_uploads_are_counted() {
        use prometheus::{Encoder, Registry, TextEncoder};
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        let deploys = server.deploys().clone();
        let registry = Registry::new();
        let metrics = crate::metrics::Metrics::new(&registry, "0", "0", 0, &[&server]).unwrap();
        let scrape = || {
            let mut out = Vec::new();
            TextEncoder::new().encode(&registry.gather(), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        let has = |out: &str, series: &str| {
            assert!(out.lines().any(|line| line == series), "no {series} in:\n{out}");
        };

        // Before anything happens every series is there, at zero, and the
        // cap is already known.
        let out = scrape();
        for series in [
            r#"imcp2_deploys_total{outcome="succeeded"} 0"#,
            r#"imcp2_deploys_total{outcome="interrupted"} 0"#,
            r#"imcp2_deploy_refusals_total{reason="busy"} 0"#,
            r#"imcp2_deploy_uploads_total{outcome="store_full"} 0"#,
            "imcp2_deploys_running 0",
            "imcp2_deploy_slots 2",
            // A bundle for each deploy at once, and one more.
            "imcp2_deploy_upload_store_capacity_bytes 196608",
        ] {
            has(&out, series);
        }

        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        // An upload with no ticket, and one with a ticket nobody minted.
        let put = |ticket: Option<&str>, body: Vec<u8>| {
            let mut put = Request::put(UPLOAD_PATH);
            if let Some(ticket) = ticket {
                put = put.header(TICKET_HEADER, ticket);
            }
            app.clone().oneshot(put.body(Body::from(body)).unwrap())
        };
        assert_eq!(put(None, vec![1]).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(put(Some("nope"), vec![1]).await.unwrap().status(), StatusCode::FORBIDDEN);
        // One that is received: extracted as it arrived, and held.
        let mint = || async {
            let minted = call(&app, &bearer, "icp_deploy_upload", serde_json::json!({})).await;
            let minted: serde_json::Value = serde_json::from_str(&minted).unwrap();
            minted["result"]["structuredContent"]["ticket"].as_str().unwrap().to_string()
        };
        let archive = bundle();
        let resp = put(Some(&mint().await), archive.clone()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        metrics.refresh().await;
        let out = scrape();
        for series in [
            "imcp2_deploy_uploads_held 1".to_string(),
            // What the server keeps of it is what it extracted to.
            format!("imcp2_deploy_upload_store_bytes {BUNDLE_BYTES}"),
            "imcp2_deploy_upload_bytes_count 1".to_string(),
            format!("imcp2_deploy_upload_bytes_sum {}", archive.len()),
            "imcp2_deploy_bundle_extracted_bytes_count 1".to_string(),
            format!("imcp2_deploy_bundle_extracted_bytes_sum {BUNDLE_BYTES}"),
        ] {
            has(&out, &series);
        }

        // One that is read and is not a bundle, and one that extracts to
        // more than a bundle may: both refused on the upload, each counted
        // as what it was. (A megabyte of zeros is an archive of a kilobyte.)
        let resp = put(Some(&mint().await), b"not a bundle".to_vec()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let mut bomb = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::best(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(1 << 20);
        header.set_mode(0o644);
        header.set_cksum();
        bomb.append_data(&mut header, "icp.yaml", &vec![0u8; 1 << 20][..]).unwrap();
        let bomb = bomb.into_inner().unwrap().finish().unwrap();
        assert!(bomb.len() <= 1024 * 2, "{}", bomb.len());
        let resp = put(Some(&mint().await), bomb).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(text(resp).await.contains("extracts to more than"));

        // And a bundle with a sync plugin this server does not run: read,
        // a bundle, and refused for what it would have the server run.
        let resp = put(Some(&mint().await), bundle_with_plugin()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let said = text(resp).await;
        assert!(said.contains("is not one this server runs"), "{said}");
        assert!(said.contains("the static-site sync plugin, v1.0.0"), "{said}");

        // And one abandoned mid-body: the request is dropped while the
        // server waits for more, and no answer is ever made.
        let never_ends = futures_util::stream::once(async {
            Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"half"))
        })
        .chain(futures_util::stream::pending());
        let abandoned = Request::put(UPLOAD_PATH)
            .header(TICKET_HEADER, mint().await)
            .body(Body::from_stream(never_ends))
            .unwrap();
        let waited = Duration::from_millis(50);
        assert!(tokio::time::timeout(waited, app.clone().oneshot(abandoned)).await.is_err());

        // A deploy of an upload that does not exist holds a slot for as long
        // as it takes to say so: rejected, and timed.
        let deploy = serde_json::json!({ "bundle_upload": "x", "environment": "ic" });
        call(&app, &bearer, "icp_deploy", deploy.clone()).await;
        // With every slot held, the next is refused as busy; and once the
        // server is stopping, as that.
        let held = [(); 2].map(|()| {
            IcDeployTools::new(server.identities.clone(), Arc::new(|_: &_| None))
                .with_slots(deploys.slots.clone())
                .claim()
                .unwrap()
        });
        call(&app, &bearer, "icp_deploy", deploy.clone()).await;
        metrics.refresh().await;
        has(&scrape(), "imcp2_deploys_running 2");
        drop(held);
        deploys.stop();
        call(&app, &bearer, "icp_deploy", deploy).await;

        metrics.refresh().await;
        let out = scrape();
        for series in [
            r#"imcp2_deploy_uploads_total{outcome="bad_ticket"} 2"#,
            r#"imcp2_deploy_uploads_total{outcome="accepted"} 1"#,
            r#"imcp2_deploy_uploads_total{outcome="not_a_bundle"} 1"#,
            r#"imcp2_deploy_uploads_total{outcome="extracts_too_large"} 1"#,
            r#"imcp2_deploy_uploads_total{outcome="plugin_not_allowed"} 1"#,
            r#"imcp2_deploy_uploads_total{outcome="body_error"} 1"#,
            "imcp2_deploy_upload_bytes_count 1",
            r#"imcp2_deploys_total{outcome="rejected"} 1"#,
            "imcp2_deploy_duration_seconds_count 1",
            r#"imcp2_deploy_refusals_total{reason="busy"} 1"#,
            r#"imcp2_deploy_refusals_total{reason="stopping"} 1"#,
            r#"imcp2_deploy_refusals_total{reason="session_busy"} 0"#,
            "imcp2_deploys_running 0",
        ] {
            has(&out, series);
        }
    }

    /// A ticket for the made-up session, minted the way an agent gets one.
    async fn ticket(app: &Router, bearer: &str) -> String {
        let minted = call(app, bearer, "icp_deploy_upload", serde_json::json!({})).await;
        let answer: serde_json::Value = serde_json::from_str(&minted).unwrap();
        answer["result"]["structuredContent"]["ticket"].as_str().expect("a ticket").to_string()
    }

    /// `PUT` `body` on `ticket`.
    async fn put(app: &Router, ticket: &str, body: Vec<u8>) -> Response {
        let request = Request::put(UPLOAD_PATH).header(TICKET_HEADER, ticket);
        app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap()
    }

    /// How long a test waits for what a deploy call is sent at once: far
    /// longer than that takes on a loaded machine, and far shorter than the
    /// silent IC endpoint of [`HeldDeploy`] holds a deploy, which is until
    /// the agent gives up on its request, after 360 seconds.
    const PROMPTLY: Duration = Duration::from_secs(10);

    /// Where a test's deploy call names the protocol version it is made in.
    #[derive(Clone, Copy)]
    enum Version {
        /// Nowhere: a client that opened with `initialize` and sends no
        /// `MCP-Protocol-Version` header.
        Unnamed,
        /// In the `MCP-Protocol-Version` header alone, as a client that
        /// opened with `initialize` names the version it settled on.
        InHeader(&'static str),
        /// In the request's `_meta` too, with the headers rmcp then requires:
        /// a client of 2026-07-28 names its version so in every request, and
        /// rmcp's own client names so any version `server/discover` settled.
        InMeta(&'static str),
        /// As [`Self::InMeta`], the `_meta` also naming the level from which
        /// the call takes log messages (`io.modelcontextprotocol/logLevel`),
        /// which is how a 2026-07-28 call asks for them.
        InMetaWithLogLevel(&'static str, &'static str),
    }

    /// The deploy call of `arguments` under the JSON-RPC id `id`, from the
    /// session of `bearer`, naming its protocol version (and log level)
    /// where `version` says and carrying `progress_token`, if any.
    fn deploy_call(
        bearer: &str,
        id: serde_json::Value,
        arguments: serde_json::Value,
        version: Version,
        progress_token: Option<serde_json::Value>,
    ) -> Request<Body> {
        let mut params = serde_json::json!({ "name": "icp_deploy", "arguments": arguments });
        let mut request = Request::post("/")
            .header("host", "mcp.example.com")
            .header("authorization", bearer)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        let mut meta = serde_json::Map::new();
        match version {
            Version::Unnamed => {}
            Version::InHeader(version) => {
                request = request.header("mcp-protocol-version", version);
            }
            Version::InMeta(version) | Version::InMetaWithLogLevel(version, _) => {
                request = request.header("mcp-protocol-version", version);
                // From 2026-07-28 a request names its method, and a tool call
                // its tool, in headers as well.
                if version == "2026-07-28" {
                    request =
                        request.header("mcp-method", "tools/call").header("mcp-name", "icp_deploy");
                }
                meta.insert("io.modelcontextprotocol/protocolVersion".into(), version.into());
                meta.insert(
                    "io.modelcontextprotocol/clientCapabilities".into(),
                    serde_json::json!({}),
                );
                meta.insert(
                    "io.modelcontextprotocol/clientInfo".into(),
                    serde_json::json!({ "name": "test", "version": "0" }),
                );
            }
        }
        if let Version::InMetaWithLogLevel(_, level) = version {
            meta.insert("io.modelcontextprotocol/logLevel".into(), level.into());
        }
        if let Some(token) = progress_token {
            meta.insert("progressToken".into(), token);
        }
        if !meta.is_empty() {
            params["_meta"] = meta.into();
        }
        let call = serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params
        });
        request.body(Body::from(call.to_string())).unwrap()
    }

    /// A deploy call in flight, made over the composed router — the bearer
    /// gate, the body cap, the dispatch and both transports — with nothing
    /// stubbed but the network: the server's IC endpoint is a listener that
    /// takes a connection and never answers, so the deploy is held at the
    /// first thing it asks of the network, the identity it would sign with
    /// (Internet Identity). The call names no subnet and maps no canister,
    /// so the deploy makes no registry lookup before that: one goes to the
    /// Internet Computer's mainnet endpoint itself, which this listener
    /// cannot stand in for.
    struct HeldDeploy {
        app: Router,
        bearer: String,
        deploys: Deploys,
        /// The status and content type of the call's response, once they
        /// have come.
        head: Option<tokio::sync::oneshot::Receiver<(StatusCode, String)>>,
        /// The data of each event on the call's stream, as it arrives.
        events: tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
        /// The call's event stream, read to its end.
        stream: tokio::task::JoinHandle<String>,
        _silent: std::net::TcpListener,
        _dir: tempfile::TempDir,
    }

    impl HeldDeploy {
        /// The deploy call, under the JSON-RPC id `id`, once it holds its
        /// slot: made with no protocol version named and no progress token.
        async fn start(id: serde_json::Value) -> Self {
            Self::start_as(id, Version::Unnamed, None).await
        }

        /// The deploy call, under the JSON-RPC id `id`, naming its protocol
        /// version where `version` says and carrying `progress_token`, once
        /// it holds its slot.
        async fn start_as(
            id: serde_json::Value,
            version: Version,
            progress_token: Option<serde_json::Value>,
        ) -> Self {
            let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let ic_url = format!("http://{}", silent.local_addr().unwrap());
            let dir = tempfile::tempdir().unwrap();
            let server = server_at(dir.path(), &ic_url).unwrap();
            let deploys = server.deploys().clone();
            let bearer = format!("Bearer {}", server.store.test_bearer().await);
            let app = server.mcp_router();

            let uploaded = put(&app, &ticket(&app, &bearer).await, bundle()).await;
            assert_eq!(uploaded.status(), StatusCode::CREATED);
            let uploaded: serde_json::Value = serde_json::from_str(&text(uploaded).await).unwrap();
            let arguments =
                serde_json::json!({ "bundle_upload": uploaded["upload_id"], "environment": "ic" });
            let request = deploy_call(&bearer, id, arguments, version, progress_token);

            // The response is read as it comes: its head, then each event as
            // it ends, then the whole of it once it has ended.
            let (head_sent, head) = tokio::sync::oneshot::channel();
            let (event_sent, events) = tokio::sync::mpsc::unbounded_channel();
            let stream = tokio::spawn({
                let app = app.clone();
                async move {
                    let resp = app.oneshot(request).await.unwrap();
                    let kind =
                        resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
                    let _ = head_sent.send((resp.status(), kind.unwrap_or_default().to_string()));
                    let mut body = resp.into_body().into_data_stream();
                    let (mut read, mut ended) = (Vec::new(), 0);
                    while let Some(chunk) = body.next().await {
                        read.extend_from_slice(&chunk.unwrap());
                        while let Some(end) = read[ended..].windows(2).position(|w| w == b"\n\n") {
                            let event = std::str::from_utf8(&read[ended..ended + end]).unwrap();
                            let data: String = event
                                .lines()
                                .filter_map(|l| l.strip_prefix("data:"))
                                .map(str::trim)
                                .collect();
                            if !data.is_empty() {
                                let _ = event_sent.send(serde_json::from_str(&data).unwrap());
                            }
                            ended += end + 2;
                        }
                    }
                    String::from_utf8(read).unwrap()
                }
            });
            let began = std::time::Instant::now();
            while deploys.slots.running() == 0 {
                assert!(began.elapsed() < Duration::from_secs(30), "the deploy never began");
                assert!(!stream.is_finished(), "the deploy ended before it could be cancelled");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let head = Some(head);
            Self { app, bearer, deploys, head, events, stream, _silent: silent, _dir: dir }
        }

        /// The call's response has come, within [`PROMPTLY`], while the
        /// deploy is held: its head, an event stream's.
        async fn opens_at_once(&mut self) {
            let head = self.head.take().expect("one look at the head");
            let (status, kind) = tokio::time::timeout(PROMPTLY, head)
                .await
                .unwrap_or_else(|_| panic!("no response in {PROMPTLY:?} while the deploy is held"))
                .expect("the call was made");
            assert_eq!(status, StatusCode::OK);
            assert!(kind.starts_with("text/event-stream"), "{kind}");
            assert_eq!(self.deploys.slots.running(), 1, "the deploy is held, not over");
        }

        /// The next event on the call's stream, which comes within
        /// [`PROMPTLY`].
        async fn next_event(&mut self) -> serde_json::Value {
            tokio::time::timeout(PROMPTLY, self.events.recv())
                .await
                .unwrap_or_else(|_| panic!("no event on the stream in {PROMPTLY:?}"))
                .expect("the stream ended")
        }

        /// Send the `notifications/cancelled` naming the request `id`, on a
        /// request of its own, while the call's event stream stays open.
        async fn cancel(&self, id: serde_json::Value) {
            let cancel = serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": { "requestId": id, "reason": "the user stopped it" }
            });
            let sent = post(&self.app, &self.bearer, cancel.to_string()).await;
            assert_eq!(sent.status(), StatusCode::ACCEPTED);
        }

        /// The call goes on: 300 ms on, it has not ended, and the deploy
        /// holds its slot (after a cancellation that did not name it, say).
        async fn goes_on(&mut self) {
            let still = tokio::time::timeout(Duration::from_millis(300), &mut self.stream).await;
            assert!(still.is_err(), "the call goes on, as only the call named is cancelled");
            assert_eq!(self.deploys.slots.running(), 1);
        }

        /// The result the call answers with on the stream it was given, once
        /// it has stopped, its slot given back.
        async fn answer(self) -> serde_json::Value {
            let stream = tokio::time::timeout(Duration::from_secs(30), self.stream)
                .await
                .expect("the cancelled deploy answers")
                .unwrap();
            let data = stream
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim)
                .find(|d| d.contains("\"result\""))
                .unwrap_or_else(|| panic!("the stream carries the result: {stream}"));
            assert_eq!(self.deploys.slots.running(), 0, "the cancelled deploy gives its slot back");
            serde_json::from_str(data).unwrap()
        }
    }

    /// A deploy call in flight is cancelled by its client the way MCP has
    /// it: a `notifications/cancelled` naming the call's id, sent on its own
    /// request while the call's event stream stays open (see [`HeldDeploy`]).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancellation_notification_stops_the_deploy_call_in_flight() {
        let mut deploy = HeldDeploy::start(serde_json::json!(7)).await;
        // A cancellation of some other call leaves this one running.
        deploy.cancel(serde_json::json!(8)).await;
        deploy.goes_on().await;
        // Its own stops it: the call answers, on the stream it was given,
        // that it was interrupted, and its slot is free.
        deploy.cancel(serde_json::json!(7)).await;
        let answer = deploy.answer().await;
        assert_eq!(answer["id"], 7, "{answer}");
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("interrupted before it began"), "{said}");
    }

    /// The call a cancellation names is the call rmcp answered under that
    /// id, however the client wrote it: rmcp answers a call made under
    /// `7.0` as call 7, so a cancellation naming 7 stops it, while one
    /// naming `"7"`, a string and so another id, does not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancellation_names_a_deploy_call_by_its_id_however_written() {
        let mut deploy = HeldDeploy::start(serde_json::json!(7.0)).await;
        deploy.cancel(serde_json::json!("7")).await;
        deploy.goes_on().await;
        deploy.cancel(serde_json::json!(7)).await;
        let answer = deploy.answer().await;
        assert_eq!(answer["id"], 7, "{answer}");
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("interrupted before it began"), "{said}");
    }

    /// The first thing a deploy call naming its protocol version in `_meta`
    /// (`version`), with `progress_token`, is sent while the deploy is held
    /// at the network. rmcp's transport sends no response to such a call,
    /// not even its head, until the handler's first message, so the stream
    /// opens with that message, at once; and it is the one message before
    /// the answer, the deploy running on until it is cancelled.
    async fn first_word_of_a_held_deploy(
        version: Version,
        progress_token: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut deploy = HeldDeploy::start_as(serde_json::json!(7), version, progress_token).await;
        deploy.opens_at_once().await;
        let first = deploy.next_event().await;
        deploy.goes_on().await;
        deploy.cancel(serde_json::json!(7)).await;
        let next = deploy.next_event().await;
        assert_eq!(next["id"], 7, "the answer, and nothing else, comes next: {next}");
        let answer = deploy.answer().await;
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("interrupted before it began"), "{said}");
        first
    }

    /// A 2026-07-28 deploy call is told at once that the deploy has begun,
    /// as progress 0 under its progress token: the deploy's own lines count
    /// from 1.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_2026_07_28_deploy_call_is_told_at_once_that_the_deploy_began() {
        let token = serde_json::json!("deploy-7");
        let first =
            first_word_of_a_held_deploy(Version::InMeta("2026-07-28"), Some(token.clone())).await;
        assert_eq!(first["method"], "notifications/progress", "{first}");
        assert_eq!(first["params"]["progressToken"], token, "{first}");
        assert_eq!(first["params"]["progress"].as_f64(), Some(0.0), "{first}");
        let said = first["params"]["message"].as_str().expect("a message");
        assert!(said.starts_with("Deploy started"), "{said}");
    }

    /// So is a deploy call that names an earlier version in its `_meta`, as
    /// rmcp's client does once `server/discover` has settled on it: the
    /// transport holds the response to it all the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_call_naming_2025_11_25_in_its_meta_is_told_at_once_too() {
        let token = serde_json::json!(3);
        let first =
            first_word_of_a_held_deploy(Version::InMeta("2025-11-25"), Some(token.clone())).await;
        assert_eq!(first["method"], "notifications/progress", "{first}");
        assert_eq!(first["params"]["progressToken"], token, "{first}");
        assert_eq!(first["params"]["progress"].as_f64(), Some(0.0), "{first}");
        let said = first["params"]["message"].as_str().expect("a message");
        assert!(said.starts_with("Deploy started"), "{said}");
    }

    /// Without a progress token, the call is told as its lines would be: as
    /// a log message at `info`, from the deploy tool, if it takes those. A
    /// 2026-07-28 call takes them if its `_meta` asks for `info` or below; a
    /// call of an earlier revision, unless its client asked otherwise.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_call_without_a_progress_token_is_told_by_a_log_message() {
        for version in [
            Version::InMetaWithLogLevel("2026-07-28", "info"),
            Version::InMetaWithLogLevel("2026-07-28", "debug"),
            Version::InMeta("2025-11-25"),
        ] {
            let first = first_word_of_a_held_deploy(version, None).await;
            assert_eq!(first["method"], "notifications/message", "{first}");
            assert_eq!(first["params"]["level"], "info", "{first}");
            assert_eq!(first["params"]["logger"], "icp_deploy", "{first}");
            let said = first["params"]["data"].as_str().expect("a message");
            assert!(said.starts_with("Deploy started"), "{said}");
        }
    }

    /// A 2026-07-28 deploy call that carries no progress token and does not
    /// ask for log messages at `info` — it names no level, or one above it —
    /// is sent none: a server may send such a request log messages only from
    /// the level it names. So it is told nothing while the deploy is held,
    /// and its answer is the first event on its stream. Told nothing, its
    /// response is held by the transport until the deploy answers, as the
    /// README says.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_2026_07_28_deploy_call_asking_for_no_log_messages_is_sent_none() {
        for version in
            [Version::InMeta("2026-07-28"), Version::InMetaWithLogLevel("2026-07-28", "notice")]
        {
            let mut deploy = HeldDeploy::start_as(serde_json::json!(7), version, None).await;
            deploy.goes_on().await;
            let head = deploy.head.as_mut().expect("not looked at yet");
            assert!(head.try_recv().is_err(), "no response while the deploy is held and silent");
            deploy.cancel(serde_json::json!(7)).await;
            let first = deploy.next_event().await;
            assert_eq!(first["id"], 7, "the answer is the first thing on the stream: {first}");
            let answer = deploy.answer().await;
            let said = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(said.contains("interrupted before it began"), "{said}");
        }
    }

    /// A held deploy call whose client goes away stops, and gives its slot
    /// back: closing the response stream is how a client cancels a request
    /// over 2026-07-28's streamable HTTP, and how any client that goes away
    /// leaves. Whether its stream had opened — with the notification, or at
    /// once for a call that names no version in its `_meta` — or not, for a
    /// call told nothing, whose response the transport holds, the deploy
    /// stops once the client drops the response, or its wait for one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_deploy_call_whose_client_goes_away_stops() {
        // What each call names and carries, whether its stream opens while
        // the deploy is held, and whether the notification opens it.
        for (version, progress_token, opens, told) in [
            (Version::InMeta("2026-07-28"), Some(serde_json::json!("t")), true, true),
            (Version::InMetaWithLogLevel("2026-07-28", "info"), None, true, true),
            (Version::InMeta("2025-11-25"), Some(serde_json::json!(3)), true, true),
            (Version::Unnamed, None, true, false),
            (Version::InMeta("2026-07-28"), None, false, false),
        ] {
            let mut deploy =
                HeldDeploy::start_as(serde_json::json!(7), version, progress_token).await;
            if opens {
                deploy.opens_at_once().await;
            }
            if told {
                let first = deploy.next_event().await;
                assert!(first["method"].is_string() && first.get("id").is_none(), "{first}");
            }
            // Held while its client is there...
            deploy.goes_on().await;
            // ...and not once the client goes away: the task reading the
            // response is dropped, and the response, or the wait for it,
            // with it.
            deploy.stream.abort();
            let gone = std::time::Instant::now();
            while deploy.deploys.slots.running() != 0 {
                assert!(gone.elapsed() < PROMPTLY, "the deploy runs on after its client went away");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    /// A deploy call that names no version in its `_meta` — none at all, or
    /// one in the header alone, as a client that opened with `initialize`
    /// does — has its event stream at once from the transport, as it always
    /// had, and is sent nothing it was not before: held, the deploy says
    /// nothing until its answer, progress token or none.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_call_naming_no_version_in_its_meta_is_answered_as_before() {
        for (version, progress_token) in [
            (Version::Unnamed, None),
            (Version::InHeader("2025-11-25"), Some(serde_json::json!(5))),
        ] {
            let mut deploy =
                HeldDeploy::start_as(serde_json::json!(7), version, progress_token).await;
            deploy.opens_at_once().await;
            deploy.goes_on().await;
            assert!(deploy.events.try_recv().is_err(), "nothing is said while the deploy is held");
            deploy.cancel(serde_json::json!(7)).await;
            let first = deploy.next_event().await;
            assert_eq!(first["id"], 7, "the answer is the first thing on the stream: {first}");
            let answer = deploy.answer().await;
            let said = answer["result"]["content"][0]["text"].as_str().unwrap();
            assert!(said.contains("interrupted before it began"), "{said}");
        }
    }

    /// A deploy call refused before the deploy waits on the network — for
    /// what it names or for who is asking — is answered with the refusal
    /// alone, a 2026-07-28 call too: nothing is said first of a deploy that
    /// was never begun.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_call_refused_before_it_begins_is_told_nothing_first() {
        /// The refusal a 2026-07-28 deploy call of `arguments` from the
        /// session of `bearer` is answered with: the one event on its stream.
        async fn refusal(app: &Router, bearer: &str, arguments: serde_json::Value) -> String {
            let call = deploy_call(
                bearer,
                serde_json::json!(7),
                arguments,
                Version::InMeta("2026-07-28"),
                Some(serde_json::json!(1)),
            );
            let resp = tokio::time::timeout(PROMPTLY, app.clone().oneshot(call))
                .await
                .expect("answered at once")
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let stream =
                tokio::time::timeout(PROMPTLY, text(resp)).await.expect("the refusal ends it");
            let events: Vec<serde_json::Value> = stream
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|data| serde_json::from_str(data.trim()).unwrap())
                .collect();
            let [answer] = &events[..] else { panic!("the refusal alone: {stream}") };
            assert_eq!(answer["result"]["isError"], true, "{answer}");
            answer["result"]["content"][0]["text"].as_str().unwrap().to_string()
        }
        let no_upload = serde_json::json!({ "bundle_upload": "nope", "environment": "ic" });

        // For what it names: no upload at all, or one that is not there.
        let (_dir, server) = server();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        let said = refusal(&app, &bearer, serde_json::json!({ "environment": "ic" })).await;
        assert!(said.contains("as bundle_upload"), "{said}");
        let said = refusal(&app, &bearer, no_upload.clone()).await;
        assert!(said.contains("no upload 'nope'"), "{said}");

        // For who is asking: a session already running a deploy, and one
        // that may only read.
        let running = HeldDeploy::start(serde_json::json!(8)).await;
        let said = refusal(&running.app, &running.bearer, no_upload.clone()).await;
        assert!(said.contains("already running for this session"), "{said}");
        running.cancel(serde_json::json!(8)).await;
        running.answer().await;
        server.identities.set_permissions("test-session", "queries").await;
        let said = refusal(&app, &bearer, no_upload).await;
        assert!(said.contains("Questions only"), "{said}");
    }

    /// The dispatch buffers a request to read its method, and reads as much
    /// as the endpoint is set to take — not a lower cap of its own, which
    /// would hold every call to it whatever the server was configured with.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_dispatch_reads_what_the_endpoints_cap_allows() {
        const MIB: usize = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path()).with_max_request_body(6 * MIB);
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        let padded = |bytes: usize| {
            let arguments = serde_json::json!({ "padding": "x".repeat(bytes) });
            rpc(
                "tools/call",
                serde_json::json!({ "name": "icp_deploy_upload", "arguments": arguments }),
            )
        };
        // Past the default cap, within this server's.
        let taken = post(&app, &bearer, padded(5 * MIB)).await;
        assert_eq!(taken.status(), StatusCode::OK);
        assert!(text(taken).await.contains("\"result\""));
        // Past this server's.
        let refused = post(&app, &bearer, padded(7 * MIB)).await;
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// The endpoint declares logging, so `logging/setLevel` is a request it
    /// answers, not one it has no method for. It keeps nothing of it: the
    /// transport is stateless, each request served by a handler of its own,
    /// so the level reaches no later call, which reports its progress as it
    /// would have.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_hosted_endpoint_answers_a_log_level_request() {
        let (_dir, server) = server();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        let resp =
            post(&app, &bearer, rpc("logging/setLevel", serde_json::json!({ "level": "warning" })))
                .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let answer: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
        assert!(answer["result"].is_object(), "{answer}");
        assert!(answer["error"].is_null(), "{answer}");
    }

    /// What a client of a protocol version before 2026-07-28 is answered,
    /// where the MCP SDK rather than this crate decides it: the version an
    /// `initialize` settles on and what it declares, no session handed out
    /// (the transport is stateless), and the envelope of each reply, which
    /// carries nothing a later version added, whether or not the request
    /// names its version in the header a client sends after the handshake.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_hosted_endpoint_answers_in_the_shapes_a_client_knows() {
        use serde_json::json;
        async fn ask(
            app: &Router,
            bearer: &str,
            version: Option<&str>,
            body: String,
        ) -> (StatusCode, serde_json::Value) {
            let mut request = Request::post("/")
                .header("host", "mcp.example.com")
                .header("authorization", bearer)
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream");
            if let Some(version) = version {
                request = request.header("mcp-protocol-version", version);
            }
            let resp = app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
            let status = resp.status();
            let body = text(resp).await;
            (status, serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body)))
        }
        fn keys(value: &serde_json::Value) -> Vec<&str> {
            let mut keys: Vec<&str> =
                value.as_object().unwrap().keys().map(|k| k.as_str()).collect();
            keys.sort_unstable();
            keys
        }
        let (_dir, server) = server();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();

        // A version the server knows is echoed; any other is answered with
        // the latest of them.
        for (asked, settled) in [
            ("2024-11-05", "2024-11-05"),
            ("2025-03-26", "2025-03-26"),
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("2099-01-01", "2025-11-25"),
        ] {
            let params = json!({
                "protocolVersion": asked,
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" },
            });
            let resp = post(&app, &bearer, rpc("initialize", params)).await;
            assert_eq!(resp.status(), StatusCode::OK, "{asked}");
            assert!(content_type(&resp).starts_with("application/json"), "{asked}");
            assert!(resp.headers().get("mcp-session-id").is_none(), "{asked}: no session");
            let answer: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
            assert_eq!(keys(&answer), ["id", "jsonrpc", "result"], "{answer}");
            let result = &answer["result"];
            assert_eq!(result["protocolVersion"], settled, "{asked}");
            assert_eq!(
                result["capabilities"],
                json!({ "logging": {}, "resources": {}, "tools": {} }),
                "{asked}"
            );
            assert_eq!(
                keys(result),
                ["capabilities", "instructions", "protocolVersion", "serverInfo"],
                "{asked}"
            );
        }

        for version in [None, Some("2025-06-18"), Some("2025-11-25")] {
            let result = |(status, answer): (StatusCode, serde_json::Value)| {
                assert_eq!(status, StatusCode::OK, "{version:?}: {answer}");
                assert_eq!(keys(&answer), ["id", "jsonrpc", "result"], "{version:?}: {answer}");
                answer["result"].clone()
            };
            let error = |(status, answer): (StatusCode, serde_json::Value)| {
                assert_eq!(status, StatusCode::OK, "{version:?}: {answer}");
                assert_eq!(keys(&answer), ["error", "id", "jsonrpc"], "{version:?}: {answer}");
                answer["error"].clone()
            };
            let call = |name: &str, arguments: serde_json::Value| {
                rpc("tools/call", json!({ "name": name, "arguments": arguments }))
            };
            let read = |uri: &str| rpc("resources/read", json!({ "uri": uri }));

            let listed = result(ask(&app, &bearer, version, rpc("tools/list", json!({}))).await);
            assert_eq!(keys(&listed), ["tools"], "{version:?}");
            // Each entry too: what the SDK writes for a tool or a resource.
            for tool in listed["tools"].as_array().unwrap() {
                assert_eq!(
                    keys(tool),
                    ["annotations", "description", "inputSchema", "name", "outputSchema"],
                    "{version:?}: {}",
                    tool["name"]
                );
            }
            let resources =
                result(ask(&app, &bearer, version, rpc("resources/list", json!({}))).await);
            assert_eq!(keys(&resources), ["resources"], "{version:?}");
            for resource in resources["resources"].as_array().unwrap() {
                assert_eq!(keys(resource), ["name", "uri"], "{version:?}: {resource}");
            }
            let templates = result(
                ask(&app, &bearer, version, rpc("resources/templates/list", json!({}))).await,
            );
            assert_eq!(templates, json!({ "resourceTemplates": [] }), "{version:?}");
            let read_back = result(ask(&app, &bearer, version, read("oql://usage")).await);
            assert_eq!(keys(&read_back), ["contents"], "{version:?}");
            assert_eq!(keys(&read_back["contents"][0]), ["mimeType", "text", "uri"], "{version:?}");
            let pong = result(ask(&app, &bearer, version, rpc("ping", json!({}))).await);
            assert_eq!(pong, json!({}), "{version:?}");

            // A tool's reply, an error it reports, and the protocol errors
            // for what is not there.
            let guide =
                result(ask(&app, &bearer, version, call("candid_syntax_guide", json!({}))).await);
            assert_eq!(keys(&guide), ["content", "isError", "structuredContent"], "{version:?}");
            assert_eq!(guide["isError"], false, "{version:?}");
            let refused =
                result(ask(&app, &bearer, version, call("get_canister_candid", json!({}))).await);
            assert_eq!(
                refused,
                json!({
                    "content": [{
                        "type": "text",
                        "text": "failed to deserialize parameters: missing field `canister_id`",
                    }],
                    "isError": true,
                }),
                "{version:?}"
            );
            let unknown = error(ask(&app, &bearer, version, call("no_such_tool", json!({}))).await);
            assert_eq!(unknown, json!({ "code": -32602, "message": "tool not found" }));
            let missing = error(ask(&app, &bearer, version, read("nope://x")).await);
            assert_eq!(
                missing,
                json!({
                    "code": -32002,
                    "message": "resource_not_found",
                    "data": { "uri": "nope://x" },
                })
            );

            // A notification is accepted, with nothing to say.
            let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
            let (status, said) = ask(&app, &bearer, version, initialized.to_string()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{version:?}: {said}");
            assert_eq!(said, json!(""), "{version:?}");
        }

        // A version the server does not know, named in the header, is refused.
        let (status, said) =
            ask(&app, &bearer, Some("1999-01-01"), rpc("tools/list", json!({}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    }

    /// A stopping server takes no upload: the `PUT` is refused as the
    /// server's doing, something to try again, and nothing of it is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopping_server_takes_no_upload() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        let deploys = server.deploys().clone();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        let ticket = ticket(&app, &bearer).await;
        deploys.stop();
        let refused = put(&app, &ticket, bundle()).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(text(refused).await.contains("restarting"));
        let (_, _, held) = deploys.gauges();
        assert_eq!((held.uploads, held.receiving, held.bytes), (0, 0, 0));
    }

    /// Once the server has said it is stopping, a deploy does not begin, and
    /// the upload it named is not spent on the refusal.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopping_server_begins_no_deploy() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        let deploys = server.deploys().clone();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        deploys.stop();
        let said = call(
            &app,
            &bearer,
            "icp_deploy",
            serde_json::json!({ "bundle_upload": "x", "environment": "ic" }),
        )
        .await;
        assert!(said.contains("restarting"), "{said}");
    }

    /// An embedder that only does what it did before the tools existed —
    /// start the reaper, shut the server down — has the sweeper running,
    /// once for the process, and its deploys stopped.
    #[tokio::test]
    async fn the_servers_own_lifecycle_runs_the_deploy_state() {
        let dir = tempfile::tempdir().unwrap();
        let prod = server_in(dir.path());
        let deploys = prod.deploys().clone();
        let beta = beside(&prod);
        // Counted in tasks: nothing here yields, so on this one-thread
        // runtime every task spawned is still alive when it is counted.
        let tasks = || tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let before = tasks();
        prod.spawn_session_reaper();
        assert_eq!(
            tasks() - before,
            3,
            "the session reaper and the live-session sweep, and the deploy sweeper with them"
        );
        // A second instance on the same state starts no second deploy sweeper.
        beta.spawn_session_reaper();
        assert_eq!(tasks() - before, 5, "its session reaper and live-session sweep alone");
        assert!(!deploys.stopping.is_cancelled());
        prod.shutdown();
        assert!(deploys.stopping.is_cancelled(), "a shutdown stops the deploys");
    }

    /// What a start finds from the run before it: uploads nothing can deploy
    /// are gone, and a deploy that was cut off keeps its ids and nothing else.
    #[test]
    fn a_start_clears_what_the_run_before_left() {
        let dir = tempfile::tempdir().unwrap();
        let deploys_dir = dir.path().join("deploys");
        let upload = deploys_dir.join("uploads").join(format!("{}.tar.gz", "a".repeat(64)));
        let cut_off = deploys_dir.join("imcp2-deploy-abc123");
        let ids = cut_off.join(".icp/data/mappings/ic.ids.json");
        for (path, contents) in
            [(&upload, "archive"), (&cut_off.join("canisters/app.wasm"), "wasm"), (&ids, "{}")]
        {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let deploys = Deploys::new(&config(), dir.path()).unwrap();
        assert!(!upload.exists(), "an upload from the run before is removed");
        assert!(!cut_off.join("canisters").exists(), "the bundle's files are removed");
        assert!(ids.is_file(), "the ids are kept");
        // A sweep leaves a recent record where it is.
        deploys.sweep();
        assert!(ids.is_file());
    }

    /// A second server over a state directory in use is refused before it
    /// clears anything: what is there belongs to the first, which is alive.
    #[test]
    fn a_state_directory_has_one_server_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let first = server_in(dir.path());
        let upload = dir.path().join("deploys/uploads").join(format!("{}.tar.gz", "a".repeat(64)));
        std::fs::write(&upload, "the first server's upload").unwrap();

        let Err(refused) = server_at(dir.path(), IC_URL) else {
            panic!("a second server took a directory in use");
        };
        assert!(refused.to_string().contains("another running server"), "{refused}");
        assert!(upload.exists(), "the first server's upload is untouched");

        // A clone is the same server, and so are a sibling and a router made
        // from it, which go on serving after the handles they were made from
        // have gone: the directory is free once the last of them has.
        let (clone, sibling) = (first.clone(), beside(&first));
        let router = first.mcp_router();
        drop(first);
        assert!(server_at(dir.path(), IC_URL).is_err());
        drop(clone);
        assert!(server_at(dir.path(), IC_URL).is_err(), "a sibling is still serving");
        drop(sibling);
        assert!(server_at(dir.path(), IC_URL).is_err(), "a router is still serving");
        drop(router);
        server_at(dir.path(), IC_URL).unwrap();
    }

    /// A stopping server waits for the deploy that is still ending.
    #[tokio::test(start_paused = true)]
    async fn a_stopping_server_waits_for_its_deploys_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        let deploys = server.deploys().clone();
        let tools = IcDeployTools::new(server.identities.clone(), Arc::new(|_: &_| None))
            .with_slots(deploys.slots.clone());
        assert!(deploys.stopped().await, "nothing is running");

        let running = tools.claim().unwrap();
        let ending = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(running);
        });
        deploys.stop();
        assert!(deploys.stopped().await, "the deploy ended within the grace");
        ending.await.unwrap();

        // One that never ends is given the grace and a margin, no more.
        let _stuck = tools.claim().unwrap();
        let started = tokio::time::Instant::now();
        assert!(!deploys.stopped().await);
        assert_eq!(started.elapsed(), imcp2_core::deploy::STOP_GRACE + STOP_MARGIN);
    }

    /// Dropping the response body — what a disconnect does — fires the token.
    #[tokio::test]
    async fn dropping_the_response_body_says_the_client_has_gone() {
        let gone = CancellationToken::new();
        let pending = futures_util::stream::pending::<Result<axum::body::Bytes, axum::Error>>();
        let response = Response::new(Body::from_stream(pending));
        let watched = cancel_on_drop(response, gone.clone(), None);
        assert!(!gone.is_cancelled());
        drop(watched);
        assert!(gone.is_cancelled(), "the body's drop must cancel the token");
    }

    // A cancellation reaches the running deploy call it names — by its own
    // session and the call's JSON-RPC id, never another session's — and a
    // call gives up its place when its response goes.
    #[test]
    fn a_cancellation_stops_the_deploy_call_it_names() {
        let call = |id: serde_json::Value| {
            serde_json::json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": "icp_deploy" }
            })
            .to_string()
        };
        let cancel = |id: serde_json::Value| {
            serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": { "requestId": id, "reason": "user stopped it" }
            })
            .to_string()
        };
        let in_flight = InFlight::default();
        let stop = CancellationToken::new();
        let registered =
            register(&in_flight, "alice".into(), call(serde_json::json!(7)).as_bytes(), &stop);
        assert!(registered.is_some());

        cancel_named(&in_flight, "mallory", cancel(serde_json::json!(7)).as_bytes());
        assert!(!stop.is_cancelled(), "another session's cancellation is ignored");
        cancel_named(&in_flight, "alice", cancel(serde_json::json!(8)).as_bytes());
        cancel_named(&in_flight, "alice", cancel(serde_json::json!("7")).as_bytes());
        assert!(!stop.is_cancelled(), "another id, a string id is not a number");
        cancel_named(&in_flight, "alice", call(serde_json::json!(7)).as_bytes());
        assert!(!stop.is_cancelled(), "only a cancellation cancels");
        cancel_named(&in_flight, "alice", cancel(serde_json::json!(7)).as_bytes());
        assert!(stop.is_cancelled());

        drop(registered);
        assert!(in_flight.lock().unwrap().is_empty(), "the place is given up");

        // A later call under the same id keeps its place when the earlier
        // one's goes, and is the one a cancellation stops.
        let (first, second) = (CancellationToken::new(), CancellationToken::new());
        let body = call(serde_json::json!("a"));
        let earlier = register(&in_flight, "alice".into(), body.as_bytes(), &first);
        let later = register(&in_flight, "alice".into(), body.as_bytes(), &second);
        drop(earlier);
        cancel_named(&in_flight, "alice", cancel(serde_json::json!("a")).as_bytes());
        assert!(second.is_cancelled() && !first.is_cancelled());
        drop(later);
        assert!(in_flight.lock().unwrap().is_empty());

        assert!(register(&in_flight, "alice".into(), b"{\"method\":\"x\"}", &first).is_none());
    }

    // An id is read as rmcp reads it, so that the call a cancellation names
    // is the call rmcp answered under that id: a string as its text, an
    // integer however it is written, and nothing rmcp would refuse as an id.
    // The key keeps the number 7 and the string "7" apart.
    #[test]
    fn a_request_id_is_read_as_rmcp_reads_it() {
        for (id, key) in [
            ("7", Some("7")),
            ("7.0", Some("7")),
            ("7e0", Some("7")),
            ("1e1", Some("10")),
            ("-3", Some("-3")),
            ("\"7\"", Some("\"7\"")),
            ("\"7.0\"", Some("\"7.0\"")),
            ("9223372036854775807", Some("9223372036854775807")),
            ("-9223372036854775808", Some("-9223372036854775808")),
            ("9007199254740991e0", Some("9007199254740991")),
            // Past i64, and the first float that cannot say which integer it is.
            ("9223372036854775808", None),
            ("9007199254740992e0", None),
            ("7.5", None),
            ("true", None),
            ("null", None),
            ("{}", None),
            ("[7]", None),
        ] {
            let call = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"icp_deploy"}}}}"#
            );
            // The key is the id rmcp answers the call under.
            let answered = match serde_json::from_str::<rmcp::model::ClientJsonRpcMessage>(&call) {
                Ok(rmcp::model::JsonRpcMessage::Request(call)) => {
                    Some(serde_json::to_string(&call.id).unwrap())
                }
                _ => None,
            };
            assert_eq!(answered.as_deref(), key, "rmcp reads id {id}");
            assert_eq!(request_id(call.as_bytes()).as_deref(), key, "id {id}");
            let cancel = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
            );
            assert_eq!(cancelled_request(cancel.as_bytes()).as_deref(), key, "requestId {id}");
        }
        assert_eq!(request_id(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#), None);
        assert_eq!(request_id(b"not json"), None);
        let unnamed = br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#;
        assert_eq!(cancelled_request(unnamed), None);
        let not_a_cancellation =
            br#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"requestId":7}}"#;
        assert_eq!(cancelled_request(not_a_cancellation), None);
    }

    // However the call and the cancellation write the id, a cancellation
    // finds the call rmcp answers under it, and only that call.
    #[test]
    fn a_cancellation_finds_the_call_however_either_writes_its_id() {
        let call = |id: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"icp_deploy"}}}}"#
            )
        };
        let cancel = |id: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
            )
        };
        for (made, named) in [("7.0", "7"), ("7", "7.0"), ("7e0", "7.0"), ("10", "1e1")] {
            let in_flight = InFlight::default();
            let stop = CancellationToken::new();
            let registered = register(&in_flight, "alice".into(), call(made).as_bytes(), &stop);
            assert!(registered.is_some(), "{made} is an id");
            cancel_named(&in_flight, "alice", cancel(&format!("\"{made}\"")).as_bytes());
            assert!(!stop.is_cancelled(), "the string \"{made}\" is not the number {made}");
            cancel_named(&in_flight, "alice", cancel(named).as_bytes());
            assert!(stop.is_cancelled(), "call {made} is cancelled by {named}");
        }
    }

    // The deploy tools work in UTF-8 paths alone: a state directory whose
    // path is not one is refused as the state is made, with an error the
    // embedder can handle, and nothing in it is cleared.
    #[cfg(unix)]
    #[test]
    fn a_state_directory_that_is_not_utf8_is_refused_up_front() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(std::ffi::OsStr::from_bytes(b"state-\xff"));
        let leftover = state.join("deploys").join("uploads").join("a".repeat(64));
        if std::fs::create_dir_all(&leftover).is_err() {
            // A filesystem that takes UTF-8 names alone cannot hold one.
            return;
        }
        let err = Deploys::new(&config(), &state).err().expect("refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(leftover.exists(), "nothing cleared");
    }

    #[test]
    fn only_a_deploy_call_is_dispatched_to_the_event_stream() {
        assert!(is_deploy_call(
            rpc("tools/call", serde_json::json!({ "name": "icp_deploy" })).as_bytes()
        ));
        assert!(!is_deploy_call(
            rpc("tools/call", serde_json::json!({ "name": "icp_deploy_upload" })).as_bytes()
        ));
        assert!(!is_deploy_call(rpc("tools/list", serde_json::json!({})).as_bytes()));
        assert!(!is_deploy_call(b"not json"));
    }
}
