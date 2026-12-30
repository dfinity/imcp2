//! The deploy tools on the hosted server, which every [`McpServer`] serves
//! (configured at [`McpConfig::deploy`](crate::McpConfig::deploy)): the
//! core surface served with [`imcp2_core::deploy`]'s tools beside it, a bundle
//! upload route, and a transport that streams a deploy's progress to the
//! call following it and tells that call when its client has gone.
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
//!     token the deploy tool watches ([`ClientGone`]): a call nobody will
//!     read the answer of stops following its deploy. The deploy itself is
//!     the server's, not the call's, and runs on (see
//!     [`imcp2_core::deploy`]): the same call made again follows it, or
//!     reads its result. The same token is how a client's
//!     `notifications/cancelled` reaches the call it names, which the
//!     stateless transport would otherwise drop unread: the dispatch keeps
//!     each deploy call's token by its session and JSON-RPC id, and cancels
//!     the one a cancellation from that session names, which then answers
//!     at once with how far the deploy has got.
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
//! The working directories, the uploads and the record of each deploy begun
//! (`jobs`: what it was asked for, as a digest, and what it came to, for a
//! restarted server to answer from) live under the state directory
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
//! deploys to have ended ([`Deploys::stopped`], a bounded wait): a deploy is
//! held by no connection, so a drain does not wait for one that is waiting
//! on a canister call in flight.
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
    ClientGone, DeploySlots, HandBack, IcDeployTools, ReceiveError, Received, RunsOn, Uploads,
    WithDeploy, DEPLOY_TOOL, TICKET_HEADER, UPLOAD_TOOL,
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
    deploy_fleet::{self, Fleet, PeerIdentity, Route},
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
    /// How long an `icp_deploy` call follows its deploy before it answers
    /// with how far the deploy has got. The deploy is not the call's: it
    /// runs on, and the same call made again follows it. Under the time the
    /// clients in use give a tool call (a minute, for the hosted AI
    /// products), with room for the answer to travel.
    pub answer_within: Duration,
    /// How long a deploy may last before the server interrupts it. No call
    /// holds a deploy, so nothing else ends one that hangs, and it would
    /// hold one of [`Self::concurrent`] for ever.
    pub max_duration: Duration,
    /// Whether uploaded bundles outlive the process: a start then holds
    /// again what the run before left whole and within its time, where it
    /// otherwise removes it all
    /// (`imcp2_core::deploy::Uploads::kept_across_restarts`). Only for a
    /// server whose sessions outlive it too and whose deploys are shared
    /// with its other nodes ([`Deploys::share_through`]): a bundle is its
    /// session's alone, and a bundle held again beside its copies is
    /// deployed once at a time only because of the session's lease.
    pub keep_uploads: bool,
}

impl Default for DeployConfig {
    /// Two deploys at once, archives of 128 MiB, bundles of 512 MiB, three
    /// of those in all, sync plugins held to the icp CLI's own limits, a
    /// call answered within 25 seconds and a deploy given half an hour.
    fn default() -> Self {
        Self {
            concurrent: 2,
            max_upload_bytes: imcp2_core::deploy::DEFAULT_MAX_UPLOAD_BYTES,
            max_extracted_bytes: imcp2_core::deploy::DEFAULT_MAX_EXTRACTED_BYTES,
            max_stored_bytes: None,
            allowed_plugins: Vec::new(),
            plugin_limits: PluginLimits::default(),
            answer_within: imcp2_core::deploy::DEFAULT_ANSWER_WITHIN,
            max_duration: imcp2_core::deploy::DEFAULT_MAX_DURATION,
            keep_uploads: false,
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

/// How long a deploy's working directory, cut down to the ids it had
/// created, is kept for an operator to read: one that was interrupted, or
/// that created canisters. (What a client reads is the deploy's result,
/// which the same call returns for [`imcp2_core::deploy::JOB_RECORD_TTL`].)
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
    /// The deploys begun, each by what was asked, and their results: what a
    /// repeated call is answered from, kept in `jobs` under [`Self::dir`]
    /// for the process that follows this one.
    jobs: imcp2_core::deploy::Jobs,
    /// How long a call follows its deploy, and how long a deploy may last.
    answer_within: Duration,
    max_duration: Duration,
    /// `{state_dir}/deploys`: each deploy's working directory, `uploads`,
    /// and `jobs`.
    dir: std::path::PathBuf,
    stopping: CancellationToken,
    /// When [`Self::stop`] was first called: the drain deadline of the calls
    /// a stopping node routes runs from then, not from when each notices.
    stopped_at: Arc<std::sync::OnceLock<tokio::time::Instant>>,
    /// The lock on `dir` that makes this process its one owner; released
    /// when the last clone goes.
    _owned: Arc<std::fs::File>,
    /// Whether the sweeper has been started: one per process, however many
    /// instances ask for it.
    sweeping: Arc<AtomicBool>,
    /// Where deploys and uploads are counted, once a [`crate::metrics::Metrics`]
    /// has been made over a server with this state; until then, nowhere.
    metrics: Reporting,
    /// The deploy calls running in this process, whichever endpoint or
    /// listener they came through: a cancellation is looked for here.
    in_flight: InFlight,
    /// The fleet this process deploys in, once [`Self::join_fleet`] says so.
    fleet: Arc<OnceLock<Arc<Fleet>>>,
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

    fn claimed(&self, how: imcp2_core::deploy::Claiming) {
        if let Some(metrics) = self.0.get() {
            metrics.claimed(how);
        }
    }

    fn lease_lost(&self) {
        if let Some(metrics) = self.0.get() {
            metrics.lease_lost();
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
        let open = match config.keep_uploads {
            true => Uploads::kept_across_restarts,
            false => Uploads::with_budget,
        };
        let uploads = open(dir.join("uploads"), config.limits(), config.stored_bytes())
            .allowing(plugins)
            .held_with(owned.clone());
        // Read before anything runs: the deploys an earlier process had
        // begun, each with its result, and each one it was stopped in ended
        // now, with the canisters it had recorded.
        let jobs = imcp2_core::deploy::Jobs::kept_in(&dir.join("jobs"))?;
        // What its deploys name are uploads, said before anything of them
        // is shared: a start publishes the results it kept as soon as it is
        // given where to (`Self::share_through`), which can be before the
        // first router is built, and a success published then must carry
        // the word that its upload is used up.
        jobs.of_uploads();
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
            jobs,
            answer_within: config.answer_within,
            max_duration: config.max_duration,
            dir,
            stopping: CancellationToken::new(),
            stopped_at: Arc::default(),
            _owned: owned,
            sweeping: Arc::default(),
            metrics: Reporting::default(),
            in_flight: InFlight::default(),
            fleet: Arc::default(),
        })
    }

    /// Deploy as a node of `fleet` (`docs/scoping-shared-deploys.md`): each
    /// session's deploy hops go to its home over the peer channel, tickets
    /// and upload ids name their node, and a cancellation not found here goes
    /// to every node. Call it before the routers are made (they read it
    /// then), once; a second fleet is ignored. Every endpoint of the process
    /// shares it, as it shares this state.
    pub fn join_fleet(&self, fleet: Arc<Fleet>) {
        // Claimed first: a second fleet is turned away before it is given
        // the store or the calls, which stay the first one's.
        if self.fleet.set(fleet.clone()).is_err() {
            tracing::warn!("this process deploys in a fleet already: a second one is ignored");
            return;
        }
        self.uploads.name_node(fleet.own());
        fleet.attach(self.uploads.clone());
        fleet.attach_jobs(self.jobs.clone());
        // A peer relaying a call served here ends it over the peer channel:
        // for its client, or as it stops itself. Either way the call answers
        // with how far its deploy has got, and the deploy runs on.
        let in_flight = self.in_flight.clone();
        fleet.stop_calls_with(Arc::new(move |session: &str, request: &str, by_client: bool| {
            stop_named(&in_flight, session, request, !by_client)
        }));
    }

    /// Share this process's deploys with the other nodes of the deployment
    /// through `shared`'s session canister, as the node `node`
    /// (`docs/scoping-shared-deploys.md` §7.10): each deploy is claimed there
    /// before it begins, with its session's lease, and published as it goes,
    /// so every node answers for it and none begins it twice. What the
    /// process already holds of its own is published now, and again whenever
    /// the canister is rewound to a snapshot. Call it once, before the
    /// process serves; with a fleet, `node` is this node's name in it.
    pub fn share_through(&self, shared: &crate::shared::SharedSessions, node: &str) {
        self.share_through_timed(shared, node, imcp2_core::deploy::ShareTiming::default());
    }

    /// [`Self::share_through`], working by `timing`: tests shorten it.
    pub(crate) fn share_through_timed(
        &self,
        shared: &crate::shared::SharedSessions,
        node: &str,
        timing: imcp2_core::deploy::ShareTiming,
    ) {
        self.jobs.shared_through(shared.deploy_share_timed(node, timing));
        // A weak hold: the engine keeps this callback, and the registry
        // keeps the engine (through what it shares by), so a strong one
        // would keep both for ever, with the lock on the jobs' directory.
        let jobs = self.jobs.downgrade();
        shared.on_new_epoch(move || {
            if let Some(jobs) = jobs.upgrade() {
                jobs.republish();
            }
        });
    }

    /// The deploys this process has begun, each by what was asked, with
    /// their results.
    #[cfg(test)]
    pub(crate) fn jobs(&self) -> &imcp2_core::deploy::Jobs {
        &self.jobs
    }

    /// The fleet this process deploys in, if it is in one.
    pub fn fleet(&self) -> Option<&Arc<Fleet>> {
        self.fleet.get()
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
    /// a deploy is held by no connection for a drain to wait on. A process
    /// that exited then would lose that canister after all. The wait is bounded — the grace and a margin — so a deploy that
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
    /// at its next step and ends with the canisters it had created (its
    /// result written down, and given to the calls following it), and no new
    /// one begins. Call it when the shutdown signal arrives, *before*
    /// draining in-flight requests, so that those calls answer with the
    /// result within the drain. Also ends the sweeper.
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
        let _ = self.stopped_at.set(tokio::time::Instant::now());
        // The store first: a deploy the cancellation below ends must find it
        // stopping, or it records its upload used up rather than handed back,
        // and its copies would refuse the retry.
        self.uploads.stop();
        self.stopping.cancel();
        // In a fleet, the uploads waiting here are the other holders' now.
        if let Some(fleet) = self.fleet() {
            fleet.hand_back();
        }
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
        self.jobs.sweep();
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
    /// The deploy tools the two transports serve, asked whether a deploy
    /// call is for a deploy this process has begun ([`IcDeployTools::follows`]).
    deploy: IcDeployTools,
    /// The lock on the deploy directory, held for as long as a router made
    /// from this is: a router outlives the [`Deploys`] it was made from if
    /// its embedder lets it, and goes on receiving uploads and running
    /// deploys in the directory — which a second server, finding the lock
    /// free, would clear as leftovers.
    _owned: Arc<std::fs::File>,
    metrics: Reporting,
    /// The deploy calls running in the process: see [`InFlight`].
    in_flight: InFlight,
    /// Cancelled when the server is stopping ([`Deploys::stop`]).
    stopping: CancellationToken,
    /// When it began to stop ([`Deploys::stop`]).
    stopped_at: Arc<std::sync::OnceLock<tokio::time::Instant>>,
    /// The fleet the process deploys in, if any.
    fleet: Option<Arc<Fleet>>,
    /// The MCP mount this endpoint is served at (`/mcp`), which a forward
    /// puts back before the path the router sees.
    mcp_path: String,
    /// The most of a request body the dispatch buffers to read the method
    /// and tool name: the endpoint's own cap
    /// ([`McpServer::with_max_request_body`]), which the layer in front of
    /// the dispatch has already held the body to. A cap of its own here
    /// would be a second, lower limit on every call, deploy or not.
    max_request_body: usize,
    /// The `Host` and `Origin` allow-lists of the endpoint's transport, which
    /// the dispatch applies before it routes a hop anywhere: a forward
    /// carries neither header to the node it goes to.
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
}

/// The deploy calls whose response is still being sent, each by the session
/// that made it and the JSON-RPC id it was made under — what a
/// `notifications/cancelled` names — with the token that stops it.
/// Each entry carries the number its call was given, so that a call gives up
/// its own place and not one a later call under the same id took, and the
/// call's [`HandBack`], for a relaying node's stop.
type InFlight = Arc<Mutex<HashMap<(String, String), (u64, CancellationToken, HandBack)>>>;

/// Numbers the deploy calls [`InFlight`] keeps.
static NEXT_CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl McpServer {
    /// The MCP endpoint with the deploy tools, as two routers: the dispatch
    /// between the JSON and SSE transports, for the caller to put behind the
    /// bearer gate, and the upload route, which goes outside it (the ticket
    /// is its authentication). `transport` is the endpoint's configuration
    /// as the plain endpoint would use it.
    /// The deploy tools this endpoint serves, over `deploys`.
    pub(crate) fn deploy_tools(&self, deploys: &Deploys) -> IcDeployTools {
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
            .with_jobs(deploys.jobs.clone())
            .answering_within(deploys.answer_within)
            .lasting_at_most(deploys.max_duration)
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
        let (allowed_hosts, allowed_origins) =
            (transport.allowed_hosts.clone(), transport.allowed_origins.clone());
        let mcp = Arc::new(DeployMcp {
            json: service(transport.clone().with_json_response(true)),
            sse: service(transport.with_json_response(false)),
            uploads,
            deploy: deploy.clone(),
            _owned: deploys._owned.clone(),
            metrics: deploys.metrics.clone(),
            in_flight: deploys.in_flight.clone(),
            stopping: deploys.stopping.clone(),
            stopped_at: deploys.stopped_at.clone(),
            fleet: deploys.fleet().cloned(),
            mcp_path: self.mcp_path.clone(),
            max_request_body: self.max_request_body,
            allowed_hosts,
            allowed_origins,
        });
        (
            Router::new().fallback(dispatch).with_state(mcp.clone()),
            Router::new().route(UPLOAD_PATH, put(upload)).with_state(mcp),
        )
    }
}

/// What a JSON-RPC message is, as far as a fleet's routing goes.
#[derive(Debug, PartialEq, Eq)]
enum Hop {
    /// A `tools/call` of `icp_deploy_upload`, which mints a ticket.
    Mint,
    /// A `tools/call` of `icp_deploy`, with the `bundle_upload` it names.
    Deploy(Option<String>),
    /// A `notifications/cancelled`.
    Cancel,
    /// Anything else.
    Other,
}

/// What the JSON-RPC message in `body` is.
fn hop_of(body: &[u8]) -> Hop {
    let Ok(message) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Hop::Other;
    };
    match message["method"].as_str() {
        Some("tools/call") => match message["params"]["name"].as_str() {
            // Trimmed as the tool trims it, so routing, the fence and the
            // deploy all read the same id.
            Some(DEPLOY_TOOL) => Hop::Deploy(
                message["params"]["arguments"]["bundle_upload"]
                    .as_str()
                    .map(|id| id.trim().to_string()),
            ),
            Some(UPLOAD_TOOL) => Hop::Mint,
            _ => Hop::Other,
        },
        Some("notifications/cancelled") => Hop::Cancel,
        _ => Hop::Other,
    }
}

/// Route a request to the MCP endpoint. In a fleet, a deploy hop that
/// arrived from a client goes where its state is (`docs/scoping-shared-deploys.md`
/// §4.4): a mint to the session's home, a deploy to the node its upload id
/// names, and a cancellation not found here to every node. A hop that arrived
/// from a peer is served here, and nothing else is taken from a peer.
async fn dispatch(State(mcp): State<Arc<DeployMcp>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, mcp.max_request_body).await {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response(),
    };
    let post = parts.method == Method::POST;
    let hop = if post { hop_of(&bytes) } else { Hop::Other };
    let from_peer = parts.extensions.get::<PeerIdentity>().is_some();
    // A request the transport would turn away for its `Host` or `Origin` is
    // handed to it here, and goes no further: neither header reaches the
    // node a hop is forwarded to (whose listener puts the public host
    // back), and a cancellation would otherwise act before the transport
    // looked.
    if !from_peer && !rebinding::admits(&parts, &mcp.allowed_hosts, &mcp.allowed_origins) {
        let session = parts.extensions.get::<auth::AuthedSession>().map(|s| s.session_id.clone());
        return serve_here(&mcp, parts, bytes, false, session).await;
    }
    if from_peer && hop == Hop::Other {
        return (StatusCode::FORBIDDEN, "the peer listener serves the deploy hops alone")
            .into_response();
    }
    // A stopping node would refuse the upload its ticket names: the peer
    // mints at the next node instead.
    if from_peer && hop == Hop::Mint && mcp.uploads.is_stopping() {
        return (StatusCode::MISDIRECTED_REQUEST, "this node is stopping").into_response();
    }
    // Who is asking, as the bearer gate in front of this established: a
    // cancellation reaches only the calls of the session that sends it.
    let session = parts.extensions.get::<auth::AuthedSession>().map(|s| s.session_id.clone());
    if post {
        // The transport acknowledges a notification and drops it, so the
        // deploy call a cancellation names is ended here, before it goes on.
        if let Some(session) = &session {
            let found = cancel_named(&mcp.in_flight, session, &bytes);
            if let (false, false, Hop::Cancel, Some(fleet)) = (found, from_peer, &hop, &mcp.fleet) {
                fleet.broadcast_cancel(&parts, &mcp.mcp_path, bytes.clone());
            }
        }
    }
    if let (false, Some(fleet), Some(sid)) = (from_peer, &mcp.fleet, &session) {
        match &hop {
            Hop::Mint => return mint_at_home(&mcp, fleet, sid, parts, bytes).await,
            Hop::Deploy(Some(id)) => {
                return deploy_at_holder(&mcp, fleet, sid, id, parts, bytes).await;
            }
            _ => {}
        }
    }
    // A deploy a peer sends here is this node's to run only if the fence
    // says so; otherwise it answers 421, and the peer tries the next holder.
    if let (true, Some(fleet), Some(sid), Hop::Deploy(Some(id))) =
        (from_peer, &mcp.fleet, &session, &hop)
    {
        // Kept among the calls while the fence is asked, so a cancellation
        // that comes meanwhile stops it before it begins.
        let call = Call::track(&mcp, Some(sid.clone()), &bytes).forwarded(&parts);
        // A call for a deploy this node has begun is this node's to answer,
        // whatever the fence says of the upload by now.
        if follows(&mcp, sid, &bytes) {
            return serve_call(&mcp, parts, bytes, call).await;
        }
        let verdict = tokio::select! {
            verdict = fleet.verdict(id, sid) => verdict,
            _ = call.stop.cancelled() => return cancelled_before_it_began(&bytes),
        };
        match verdict {
            deploy_fleet::copies::Verdict::Serve => {
                return serve_call(&mcp, parts, bytes, call).await;
            }
            deploy_fleet::copies::Verdict::NotHere => {
                let why = format!("{} does not hold this upload", fleet.own());
                return (StatusCode::GONE, why).into_response();
            }
            deploy_fleet::copies::Verdict::Refuse(why) => {
                return (StatusCode::MISDIRECTED_REQUEST, why).into_response();
            }
        }
    }
    if from_peer && hop == Hop::Mint {
        return mint_for_peer(&mcp, parts, bytes, session).await;
    }
    serve_here(&mcp, parts, bytes, matches!(hop, Hop::Deploy(_)), session).await
}

/// A mint a peer forwards here, answered whole (a ticket, a few hundred
/// bytes): a ticket minted as this node began to stop names an upload it
/// would refuse, so a node stopping by the time the answer is complete
/// answers 421 instead, and the peer mints at the next node, as it does for a
/// node stopping when the mint came. So does an answer that does not
/// complete within a head timeout.
async fn mint_for_peer(
    mcp: &DeployMcp,
    parts: axum::http::request::Parts,
    bytes: axum::body::Bytes,
    session: Option<String>,
) -> Response {
    let response = serve_here(mcp, parts, bytes, false, session).await;
    let (head, body) = response.into_parts();
    let within = mcp.fleet.as_ref().map_or(Duration::from_secs(15), |fleet| fleet.timing.head);
    let read = tokio::time::timeout(within, axum::body::to_bytes(body, 64 * 1024)).await;
    match read {
        _ if mcp.uploads.is_stopping() => {
            (StatusCode::MISDIRECTED_REQUEST, "this node is stopping").into_response()
        }
        Ok(Ok(bytes)) => Response::from_parts(head, Body::from(bytes)),
        Ok(Err(_)) | Err(_) => {
            (StatusCode::MISDIRECTED_REQUEST, "this node could not mint a ticket").into_response()
        }
    }
}

/// Mint a ticket at the session's home: the first node in its ranking that
/// answers and is not stopping. This one is never down to itself, so it
/// mints when every node above it is down, unless it is stopping too.
///
/// Once this server is stopping, the nodes still to ask share one deadline,
/// the one a relayed deploy has: one that answers in time still mints, but
/// nodes that never answer cannot hold the drain past it.
async fn mint_at_home(
    mcp: &DeployMcp,
    fleet: &Arc<Fleet>,
    sid: &str,
    parts: axum::http::request::Parts,
    bytes: axum::body::Bytes,
) -> Response {
    let mut cut = drain_deadline(mcp, fleet.timing.drain);
    for name in fleet.mint_candidates(sid) {
        if name == fleet.own() {
            // Stopping here (a mint already under way when the stop came):
            // the upload its ticket names would be refused, so the next node
            // mints.
            if mcp.uploads.is_stopping() {
                continue;
            }
            return serve_here(mcp, parts, bytes, false, Some(sid.to_string())).await;
        }
        let body = Body::from(bytes.clone());
        let forwarded = tokio::select! {
            forwarded = fleet.forward(&name, Route::Mint, &parts, &mcp.mcp_path, body) => forwarded,
            () = &mut cut => break,
        };
        match forwarded {
            // Stopping there: the next node mints.
            Ok(response) if response.status() == StatusCode::MISDIRECTED_REQUEST => {}
            Ok(response) => return until_cut(response, cut),
            Err(_) => {}
        }
    }
    tool_error(
        &bytes,
        &format!(
            "no server can take an upload now: they are stopping or unavailable. Call \
             {UPLOAD_TOOL} again shortly."
        ),
    )
}

/// Run a deploy where its upload is: at the nodes the id names, in order, up
/// ones first, each once. A node that cannot be reached, does not hold the
/// upload (410), or holds it but may not deploy it now (421, with why)
/// passes it to the next; when none takes it, the call answers why, a
/// holder's refusal ("retry later") before any node that could not be
/// reached or no longer has it. An id that names no node of the fleet is
/// looked for here, and judged here like any other: a copy deploys only as
/// the fence allows, whatever the id names.
async fn deploy_at_holder(
    mcp: &DeployMcp,
    fleet: &Arc<Fleet>,
    sid: &str,
    upload_id: &str,
    mut parts: axum::http::request::Parts,
    bytes: axum::body::Bytes,
) -> Response {
    let mut holders = fleet.in_order(&deploy_fleet::copies::holders_of(upload_id));
    if holders.is_empty() {
        holders.push(fleet.own().to_string());
    }
    // Kept among the calls from now on, while the holders are asked and the
    // deploy is relayed: a cancellation that comes meanwhile finds it.
    let call = Call::track(mcp, Some(sid.to_string()), &bytes);
    // A call for a deploy this node has begun is answered here, from what
    // the node knows of it: stopping or not, and wherever the upload is by
    // now (used up, handed back, or waiting here again).
    if follows(mcp, sid, &bytes) {
        return serve_call(mcp, parts, bytes, call).await;
    }
    // A deploy this node does not know may be one another node began. Where
    // the nodes share their deploys, their records say (a look that takes a
    // result in, which this node then answers with like any it knows), and
    // say where a deploy that has not ended runs.
    // Under the call's own end and its own time, as everything it waits on
    // is: a canister slow to answer holds neither a cancelled call nor one
    // whose time is up. The call's time began when it reached this node, and
    // what is spent here is not given to it again where it is served.
    //
    // A look that ran out of time says nothing, and the call goes on to the
    // holders as it does where nothing is shared: the look is a hint, and a
    // canister slow to answer must not cost the call the node that runs its
    // deploy, which answers at once. A holder asked with no time left is
    // given a moment to do so, and no more ([`Call::hop_by`]).
    let runner = tokio::select! {
        runner = shared_runner(mcp, sid, &bytes) => runner,
        _ = call.stop.cancelled() => return cancelled_before_it_began(&bytes),
        () = tokio::time::sleep_until(call.answer_by) => None,
    };
    if follows(mcp, sid, &bytes) {
        return serve_call(mcp, parts, bytes, call).await;
    }
    // Once this server is stopping, it starts no holder's attempt, and the
    // one under way has until a deploy stopped here would have ended to
    // answer and to stream its answer back: one deadline, for the routing
    // and the relaying, so that holders which never answer cannot hold the
    // drain past it.
    let mut cut = drain_deadline(mcp, fleet.timing.drain);
    // The node that runs the deploy is asked first, past the holders and the
    // fence: the call begins nothing, and only that node can follow the
    // deploy as it goes. A node that cannot be reached, or no longer knows
    // the deploy, leaves the call to be answered here, from the record. So
    // does a record that names no node to ask (none at all, none of this
    // fleet, or one that has gone silent): the holders are not asked for a
    // deploy that began, since one of them would take the call for a new
    // one and answer for its upload, not for the deploy.
    let name = match runner {
        Some(RunsOn::Node(name)) if name != fleet.own() && fleet.is_node(&name) => Some(name),
        Some(RunsOn::Node(_) | RunsOn::Record) => {
            return serve_call(mcp, parts, bytes, call).await;
        }
        None => None,
    };
    if let Some(name) = name {
        let watch = watch_relayed(mcp, fleet, &name, &bytes, sid, &call.stop);
        let body = Body::from(bytes.clone());
        call.stamp(&mut parts);
        let by = call.hop_by(fleet.timing.connect);
        let forwarded = tokio::select! {
            forwarded = fleet.forward(&name, Route::Deploy, &parts, &mcp.mcp_path, body) => {
                forwarded
            }
            () = &mut cut => return stopping_before_it_answered(&bytes, &name),
            // The call's time, not the fleet's wait for a head: a node that
            // took the hop and says nothing holds the call no longer.
            () = tokio::time::sleep_until(by) => return runner_out_of_time(&bytes, &name),
        };
        return match forwarded {
            Ok(response)
                if response.status() != StatusCode::MISDIRECTED_REQUEST
                    && response.status() != StatusCode::GONE =>
            {
                let ends_by = call.ends_by(fleet.timing.head);
                relayed(response, watch, call.registered, cut, ends_by)
            }
            _ => {
                drop(watch);
                serve_call(mcp, parts, bytes, call).await
            }
        };
    }
    let mut refusal: Option<String> = None;
    let mut unreachable: Option<String> = None;
    for (i, name) in holders.iter().enumerate() {
        if call.stop.is_cancelled() {
            return cancelled_before_it_began(&bytes);
        }
        if mcp.stopping.is_cancelled() {
            return stopping_before_it_began(&bytes);
        }
        if name == fleet.own() {
            let last = i + 1 == holders.len();
            let verdict = tokio::select! {
                verdict = fleet.verdict(upload_id, sid) => verdict,
                _ = call.stop.cancelled() => return cancelled_before_it_began(&bytes),
                () = &mut cut => return stopping_before_it_began(&bytes),
            };
            match verdict {
                deploy_fleet::copies::Verdict::Serve => {
                    return serve_call(mcp, parts, bytes, call).await;
                }
                // The deploy itself says there is no such upload, unless
                // another holder may still have it.
                deploy_fleet::copies::Verdict::NotHere
                    if last && refusal.is_none() && unreachable.is_none() =>
                {
                    return serve_call(mcp, parts, bytes, call).await;
                }
                deploy_fleet::copies::Verdict::NotHere => continue,
                deploy_fleet::copies::Verdict::Refuse(reason) => {
                    refusal = Some(reason);
                    continue;
                }
            }
        }
        let body = Body::from(bytes.clone());
        // A stop of the call while this node waits for `name`, or relays its
        // answer, goes on to `name`.
        let watch = watch_relayed(mcp, fleet, name, &bytes, sid, &call.stop);
        call.stamp(&mut parts);
        let by = call.hop_by(fleet.timing.connect);
        let forwarded = tokio::select! {
            forwarded = fleet.forward(name, Route::Deploy, &parts, &mcp.mcp_path, body) => {
                Some(forwarded)
            }
            // `name` was told to stop the call, if it has begun it there.
            () = &mut cut => return stopping_before_it_answered(&bytes, name),
            () = tokio::time::sleep_until(by) => None,
        };
        let Some(forwarded) = forwarded else {
            // The call's time is up, and `name` has not begun its answer.
            // No other holder is asked: the call has no time to hear one,
            // and this one may have begun the deploy. That is what the call
            // is told, whatever a holder asked before it refused the call
            // for: a refusal says nothing was begun, which is not known of
            // this one.
            return holder_out_of_time(&bytes, name);
        };
        match forwarded {
            // Held there, and not that node's to deploy now: why, read as
            // the call may still be stopped and the drain still runs out.
            Ok(response) if response.status() == StatusCode::MISDIRECTED_REQUEST => {
                let why = tokio::select! {
                    why = refusal_of(response, name) => why,
                    _ = call.stop.cancelled() => return cancelled_before_it_began(&bytes),
                    () = &mut cut => return stopping_before_it_began(&bytes),
                    () = tokio::time::sleep_until(by) => {
                        format!("{name} holds it, but may not deploy it now; retry later")
                    }
                };
                refusal = Some(why);
            }
            // Not held there.
            Ok(response) if response.status() == StatusCode::GONE => {}
            Ok(response) => {
                let ends_by = call.ends_by(fleet.timing.head);
                return relayed(response, watch, call.registered, cut, ends_by);
            }
            Err(_) => {
                unreachable
                    .get_or_insert(format!("the node holding this upload ({name}) is unavailable"));
            }
        }
    }
    // Held nowhere, by every holder's own word. Where the nodes share their
    // deploys that is the deploy tool's to say, not this routing's: the look
    // above went by a hint, which may have shown nothing of a deploy that a
    // node ran before it came back without its upload or its records. The
    // tool reads what all of the canister holds first (it holds no such
    // upload either, so it deploys nothing), and answers from that.
    if refusal.is_none() && unreachable.is_none() && mcp.deploy.shares_deploys() {
        let verdict = tokio::select! {
            verdict = fleet.verdict(upload_id, sid) => verdict,
            _ = call.stop.cancelled() => return cancelled_before_it_began(&bytes),
            () = &mut cut => return stopping_before_it_began(&bytes),
        };
        if let deploy_fleet::copies::Verdict::NotHere = verdict {
            return serve_call(mcp, parts, bytes, call).await;
        }
    }
    // What to do differs with what stood in the way, and the wrong advice
    // costs a second set of canisters: a deploy this call began, or follows,
    // may be running on a node that could not be reached just now.
    let text = match (refusal, unreachable) {
        // The call may be the one a running deploy was begun with, or one
        // with other arguments that came while that deploy runs. Told only to
        // call again, the second would later deploy from the mapping it
        // carries, which names nothing the running deploy created.
        (Some(why), _) => format!(
            "{why}. Nothing was begun by this call. If a deploy of this session is running \
             that was asked for with other arguments than these (another upload, mapping or \
             attempt), do not make this call again: call icp_deploy with that deploy's exact \
             arguments to follow it to its end, write the mapping it returns into the \
             project, and deploy again from that. Otherwise call icp_deploy again with the \
             same arguments when it says to. Do not upload again meanwhile."
        ),
        (None, Some(why)) => format!(
            "{why}. If a deploy was begun with these arguments (this call follows one, or an \
             earlier call of it timed out), it may be running there or have ended: call \
             icp_deploy again with the same arguments in a minute, and do not upload again. \
             Only if this upload was never deployed, call {UPLOAD_TOOL} and upload the bundle \
             again."
        ),
        (None, None) => format!(
            "this upload is no longer held anywhere: its deploys used it up, or it expired. \
             Call {UPLOAD_TOOL} and upload the bundle again."
        ),
    };
    tool_error(&bytes, &text)
}

/// Where the `icp_deploy` call in `body` is answered when the session `sid`
/// makes it, by the records the nodes share ([`IcDeployTools::runs_on`]):
/// `None` where deploys are not shared, the node knows the deploy itself, or
/// the records show none that has not ended. A result found there is taken
/// in by the look.
async fn shared_runner(mcp: &DeployMcp, sid: &str, body: &[u8]) -> Option<RunsOn> {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    mcp.deploy.runs_on(sid, &message["params"]["arguments"]).await
}

/// Whether the `icp_deploy` call in `body`, made by the session `sid`, asks
/// for a deploy this process has begun, running or ended
/// ([`IcDeployTools::follows`]): the same call made again, which is how a
/// client follows a deploy and reads its result. Such a call starts nothing,
/// so no fence stands in its way; and only the node that ran the deploy can
/// answer it.
fn follows(mcp: &DeployMcp, sid: &str, body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|message| mcp.deploy.follows(sid, &message["params"]["arguments"]))
}

/// A deploy call kept among the process's calls from the moment it is routed
/// (see [`InFlight`]): a cancellation that lands here finds it while its
/// holders are asked, while it is relayed, and while it runs.
struct Call {
    /// Ends the call, which then answers with how far its deploy has got: as
    /// its client going away does when it is served here, and passed on to
    /// the node it is relayed to. The deploy is not the call's, and runs on.
    stop: CancellationToken,
    /// Whether its deploy, if it runs here, hands its upload back when it
    /// ends: a relaying node's stop of the call says so.
    hand_back: HandBack,
    registered: Option<Registered>,
    /// By when it is to be answered: its time runs from when it reached this
    /// node, or the node that forwarded it here, through whatever routing
    /// spends finding where it goes.
    answer_by: tokio::time::Instant,
}

impl Call {
    fn track(mcp: &DeployMcp, session: Option<String>, bytes: &[u8]) -> Self {
        let (stop, hand_back) = (CancellationToken::new(), HandBack::default());
        let registered =
            session.and_then(|session| register(&mcp.in_flight, session, bytes, &stop, &hand_back));
        let answer_by = tokio::time::Instant::now() + mcp.deploy.answers_within();
        Self { stop, hand_back, registered, answer_by }
    }

    /// As a call a peer forwarded here, which says how much of its time is
    /// left (`parts` are a peer's: nothing a client sends is read for this).
    /// Never more than a call gets here.
    fn forwarded(mut self, parts: &axum::http::request::Parts) -> Self {
        let left = parts
            .headers
            .get(deploy_fleet::ANSWER_IN)
            .and_then(|value| value.to_str().ok())
            .and_then(|millis| millis.parse::<u64>().ok())
            .map(Duration::from_millis);
        if let Some(left) = left {
            self.answer_by = self.answer_by.min(tokio::time::Instant::now() + left);
        }
        self
    }

    /// By when a node this call is forwarded to is to have begun its
    /// answer: the call's own time, and `floor` from now at the least. The
    /// fleet's own wait for a hop's answer is longer, and is how a node is
    /// found down; it is not the call's to wait out. A node asked with no
    /// time left answers at once if it is there (the hop says how much is
    /// left, [`Self::stamp`]), so it is given a moment to: without one, a
    /// call whose time went on finding where it goes would never hear the
    /// node that has its answer.
    fn hop_by(&self, floor: Duration) -> tokio::time::Instant {
        self.answer_by.max(tokio::time::Instant::now() + floor)
    }

    /// By when the answer a node relays for this call is to be over: the
    /// call's own time, and `past` more. The node that answers was told the
    /// call's time and answers by it, so a relay that ended the stream at
    /// that very moment would cut off every answer that comes just then:
    /// the margin is what the fleet gives a node to begin an answer.
    fn ends_by(&self, past: Duration) -> tokio::time::Instant {
        self.answer_by + past
    }

    /// Say in `parts`, about to be forwarded to a peer, how much of the
    /// call's time is left.
    fn stamp(&self, parts: &mut axum::http::request::Parts) {
        let left = self.answer_by.saturating_duration_since(tokio::time::Instant::now());
        parts.headers.insert(deploy_fleet::ANSWER_IN, (left.as_millis() as u64).into());
    }
}

/// The answer to a deploy call cancelled before it reached a node that
/// serves it: nothing was begun for it.
fn cancelled_before_it_began(body: &[u8]) -> Response {
    tool_error(
        body,
        "the call was cancelled before a deploy began for it: nothing was deployed. Call \
         icp_deploy again with the same arguments to deploy",
    )
}

/// The answer to a deploy call this server will not route, as it stops.
fn stopping_before_it_began(body: &[u8]) -> Response {
    tool_error(
        body,
        "this server is stopping, and began nothing for this call: call icp_deploy again with \
         the same arguments, and another server will take it",
    )
}

/// The answer to a deploy call whose holder `name` had not answered when
/// this server's time to stop ran out.
fn stopping_before_it_answered(body: &[u8], name: &str) -> Response {
    tool_error(
        body,
        &format!(
            "this server stopped before the node holding this upload ({name}) answered. If the \
             deploy began there it is running: call icp_deploy again with the same arguments \
             shortly, to follow it or to begin it"
        ),
    )
}

/// The answer to a deploy call whose time ran out while the node that runs
/// its deploy (`name`, by the record the nodes share) had not begun to
/// answer: the deploy is that node's, and nothing was begun for the call.
fn runner_out_of_time(body: &[u8], name: &str) -> Response {
    tool_error(
        body,
        &format!(
            "this deploy was begun by an earlier call and runs on another server of this \
             deployment ({name}), which did not answer in the time this call has; nothing new \
             was begun. Call icp_deploy again with EXACTLY the same arguments to follow it, and \
             do not upload or deploy again before it has answered"
        ),
    )
}

/// The answer to a deploy call whose time ran out while the holder `name`
/// had not begun to answer: it took the call, and may have begun the deploy.
fn holder_out_of_time(body: &[u8], name: &str) -> Response {
    tool_error(
        body,
        &format!(
            "the node holding this upload ({name}) did not answer in the time this call has. \
             If the deploy began there it is running: call icp_deploy again with the same \
             arguments shortly, to follow it or to begin it, and do not upload again meanwhile"
        ),
    )
}

/// Resolves `drain` after the server began to stop: by when a deploy or a
/// mint this server relays must have answered, and streamed its answer back.
/// Measured from the stop itself ([`Deploys::stop`]), not from when this
/// call notices it: a call that notices late gets no fresh `drain` of its
/// own, so the calls together cannot hold the process past it.
fn drain_deadline(
    mcp: &DeployMcp,
    drain: Duration,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    let (stopping, stopped_at) = (mcp.stopping.clone(), mcp.stopped_at.clone());
    Box::pin(async move {
        stopping.cancelled().await;
        let from = stopped_at.get().copied().unwrap_or_else(tokio::time::Instant::now);
        tokio::time::sleep_until(from + drain).await;
    })
}

/// How long a relaying node waits before it stops a call again that the
/// node it relays to has not confirmed stopping.
const STOP_CALL_RETRY: Duration = Duration::from_millis(250);

/// Watch the call that is being forwarded to `peer`, until the returned
/// guard drops: a stop of the call (its client's cancellation), or this
/// server's stop, is passed on as a stop of that call over the peer channel
/// ([`Fleet::stop_call`]), which needs no bearer (the client's may have been
/// retired since). Either ends the call at `peer`, which answers with how
/// far its deploy has got; the deploy is `peer`'s, and runs on there.
/// The stop is sent again until `peer` confirms it, as long as the call is
/// forwarded: `peer` keeps the call only once it has checked the bearer, so
/// a stop that comes before then finds nothing there.
fn watch_relayed(
    mcp: &DeployMcp,
    fleet: &Arc<Fleet>,
    peer: &str,
    bytes: &[u8],
    sid: &str,
    stop: &CancellationToken,
) -> tokio_util::sync::DropGuard {
    let done = CancellationToken::new();
    let guard = done.clone().drop_guard();
    let Some(request) = request_id(bytes) else { return guard };
    let (fleet, peer, sid) = (fleet.clone(), peer.to_string(), sid.to_string());
    let (stop, stopping) = (stop.clone(), mcp.stopping.clone());
    tokio::spawn(async move {
        let by_client = tokio::select! {
            _ = done.cancelled() => return,
            _ = stop.cancelled() => true,
            _ = stopping.cancelled() => false,
        };
        let confirmed = async {
            while !fleet.stop_call(&peer, &sid, &request, by_client).await {
                tokio::time::sleep(STOP_CALL_RETRY).await;
            }
        };
        tokio::select! {
            () = confirmed => {
                tracing::info!(peer, by_client, "the node serving a relayed deploy call ended it");
            }
            _ = done.cancelled() => {
                tracing::info!(peer, by_client, "a relayed deploy call ended before its stop was confirmed");
            }
        }
    });
    guard
}

/// A deploy that a peer runs, its answer streamed back through `response`,
/// watched by `watch` and kept among the calls by `registered` until the
/// stream goes, or `cut` resolves: once this server is stopping, the stream
/// ends at the latest when a deploy stopped here would have ended, so a peer
/// that never confirms its stop cannot hold the drain.
///
/// Nor past `ends_by`, stopping or not: the peer was told how much time the
/// call has, and answers by then. One that began its answer and stalls it
/// would otherwise hold the call for as long as the client waits. The
/// stream is ended, as at a stop: an answer that has begun cannot be taken
/// back for another, and the deploy is not the call's to stop. The same
/// call made again follows it.
fn relayed(
    response: Response,
    watch: tokio_util::sync::DropGuard,
    registered: Option<Registered>,
    cut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ends_by: tokio::time::Instant,
) -> Response {
    let (parts, body) = response.into_parts();
    let guard = (watch, registered);
    let over = Box::pin(async move {
        tokio::select! {
            () = cut => {}
            () = tokio::time::sleep_until(ends_by) => {
                tracing::warn!("a relayed deploy's answer was not over in the call's time: ended");
            }
        }
    });
    let stream = futures_util::stream::unfold(
        (body.into_data_stream().take_until(over), guard),
        |(mut data, guard)| async move { data.next().await.map(|item| (item, (data, guard))) },
    );
    Response::from_parts(parts, Body::from_stream(stream))
}

/// `response`, its body ended once `cut` (the drain deadline) fires: a peer
/// that sends the head and then stalls the body cannot hold the drain past
/// it, as [`relayed`] does for a deploy's answer.
fn until_cut(
    response: Response,
    cut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Response {
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, Body::from_stream(body.into_data_stream().take_until(cut)))
}

/// The reason the 421 of holder `name` gives, as its text: the whole of it
/// within [`REFUSAL_READ`], or a reason of this node's.
async fn refusal_of(response: Response, name: &str) -> String {
    let read = axum::body::to_bytes(response.into_body(), 64 * 1024);
    match tokio::time::timeout(REFUSAL_READ, read).await {
        Ok(Ok(bytes)) => String::from_utf8_lossy(&bytes).trim().to_string(),
        Ok(Err(_)) | Err(_) => format!("{name} holds it, but may not deploy it now; retry later"),
    }
}

/// How long a holder's refusal (421) has to arrive whole once its head has:
/// a few hundred bytes, which a holder that stalls them must not make the
/// routing wait on.
const REFUSAL_READ: Duration = Duration::from_secs(5);

/// The answer to the tool call in `body` that it failed, saying `text`: what
/// the tool itself answers with when it refuses.
fn tool_error(body: &[u8], text: &str) -> Response {
    let id = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .map(|message| message["id"].clone())
        .unwrap_or(serde_json::Value::Null);
    Json(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": true },
    }))
    .into_response()
}

/// Hand a deploy call to the SSE transport, with its response body watched
/// for the client going away (which ends the call, not its deploy), and
/// everything else to the JSON transport.
async fn serve_here(
    mcp: &DeployMcp,
    parts: axum::http::request::Parts,
    bytes: axum::body::Bytes,
    deploy_call: bool,
    session: Option<String>,
) -> Response {
    if !deploy_call {
        let request = Request::from_parts(parts, Body::from(bytes));
        return mcp.json.handle(request).await.into_response();
    }
    // Kept by session and request id while the call is served, for a
    // cancellation to find; a call without either is ended early only by
    // its client going away.
    let call = Call::track(mcp, session, &bytes);
    serve_call(mcp, parts, bytes, call).await
}

/// Serve the deploy call `call` here: it begins its deploy, or follows the
/// one the same call began, until that ends, the call's own time is up, or
/// its stop fires (its client going away, or a cancellation).
async fn serve_call(
    mcp: &DeployMcp,
    parts: axum::http::request::Parts,
    bytes: axum::body::Bytes,
    call: Call,
) -> Response {
    let mut request = Request::from_parts(parts, Body::from(bytes));
    request.extensions_mut().insert(ClientGone(call.stop.clone()));
    request.extensions_mut().insert(call.hand_back.clone());
    request.extensions_mut().insert(imcp2_core::deploy::AnswerBy(call.answer_by));
    let response = mcp.sse.handle(request).await;
    cancel_on_drop(response.into_response(), call.stop, call.registered)
}

/// Keep the deploy call in `body`, made by `session`, in `in_flight` with
/// `stop` and `hand_back`, for a stop to find; `None` for a call with no id.
fn register(
    in_flight: &InFlight,
    session: String,
    body: &[u8],
    stop: &CancellationToken,
    hand_back: &HandBack,
) -> Option<Registered> {
    let key = (session, request_id(body)?);
    // A second call under an id still running is the client's mistake: a
    // cancellation naming the id then stops the later one.
    let call = NEXT_CALL.fetch_add(1, Ordering::Relaxed);
    in_flight
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.clone(), (call, stop.clone(), hand_back.clone()));
    Some(Registered { in_flight: in_flight.clone(), key, call })
}

/// If `body` is a `notifications/cancelled` from `session`, end the deploy
/// call of that session's it names, if one is being served, and say whether
/// one was. The call answers with how far its deploy has got; the deploy
/// runs on.
fn cancel_named(in_flight: &InFlight, session: &str, body: &[u8]) -> bool {
    let Some(request) = cancelled_request(body) else { return false };
    stop_named(in_flight, session, &request, false)
}

/// End the deploy call of `session` under the request id `request` (its
/// JSON text), if one is kept, and say whether one was. With `hand_back`,
/// the stop is a relaying node's stop, not the client's, and the call's
/// [`HandBack`] is set. Nothing reads it any more: the deploy tool hands an
/// upload back only as its own server stops, since ending a call no longer
/// ends its deploy.
fn stop_named(in_flight: &InFlight, session: &str, request: &str, hand_back: bool) -> bool {
    let key = (session.to_string(), request.to_string());
    let found = in_flight
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .map(|(_, stop, call_hand_back)| (stop.clone(), call_hand_back.clone()));
    let Some((stop, call_hand_back)) = found else { return false };
    if hand_back {
        call_hand_back.ask();
        tracing::info!(session, request, "deploy call ended: its relay is stopping");
    } else {
        tracing::info!(session, request, "deploy call cancelled by the client");
    }
    stop.cancel();
    true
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
        if in_flight.get(&self.key).is_some_and(|(call, _, _)| *call == self.call) {
            in_flight.remove(&self.key);
        }
    }
}

/// The JSON-RPC id of the request in `body`, as its JSON text (the form a
/// `notifications/cancelled` repeats it in), if it has one.
fn request_id(body: &[u8]) -> Option<String> {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let id = message.get("id").filter(|id| id.is_string() || id.is_number())?;
    Some(id.to_string())
}

/// The id of the request `body` cancels, as its JSON text, when `body` is a
/// `notifications/cancelled`.
fn cancelled_request(body: &[u8]) -> Option<String> {
    let message = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if message["method"] != "notifications/cancelled" {
        return None;
    }
    let id = &message["params"]["requestId"];
    (id.is_string() || id.is_number()).then(|| id.to_string())
}

/// Whether `body` is a JSON-RPC `tools/call` of `icp_deploy`.
#[cfg(test)]
fn is_deploy_call(body: &[u8]) -> bool {
    matches!(hop_of(body), Hop::Deploy(_))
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
    /// In a fleet holding copies: how many nodes hold the upload, this one
    /// included.
    #[serde(skip_serializing_if = "Option::is_none")]
    copies: Option<usize>,
}

/// How an upload's body is received: here alone, or here and copied to the
/// next nodes as it arrives.
enum Arrival<R> {
    Here(R),
    Copied(Arc<Fleet>, String, Body),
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
    // In a fleet the ticket names the node that minted it, which is where
    // the bundle goes; one that came from a peer is served here.
    if let (Some(fleet), false) = (&mcp.fleet, request.extensions().get::<PeerIdentity>().is_some())
    {
        let node = request
            .headers()
            .get(TICKET_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|ticket| ticket.trim().split_once('.'))
            .map(|(node, _)| node.to_string())
            .filter(|node| node != fleet.own() && fleet.is_node(node));
        if let Some(node) = node {
            let (parts, body) = request.into_parts();
            // The client's body failing fails the forward too, through no
            // fault of the node it goes to: that is not held against it.
            let failed = Arc::new(AtomicBool::new(false));
            let seen = failed.clone();
            let body = Body::from_stream(body.into_data_stream().map(move |item| {
                if item.is_err() {
                    seen.store(true, Ordering::SeqCst);
                }
                item
            }));
            let blame = move || !failed.load(Ordering::SeqCst);
            let mount = &mcp.mcp_path;
            // Given up on as the server stops, as an upload received here
            // is: a client trickling its body cannot hold the drain.
            let forwarded = tokio::select! {
                forwarded = fleet.forward_with(&node, Route::Upload, &parts, mount, body, blame) => {
                    forwarded
                }
                _ = mcp.stopping.cancelled() => {
                    return (StatusCode::SERVICE_UNAVAILABLE, ReceiveError::Stopping.to_string())
                        .into_response();
                }
            };
            // A node that refuses this one's key (421) cannot take the upload
            // either, and no other holds its ticket.
            return match forwarded {
                Ok(response) if response.status() != StatusCode::MISDIRECTED_REQUEST => response,
                Ok(_) | Err(_) => deploy_fleet::unavailable(&format!(
                    "the node holding this upload ticket ({node}) is unavailable; call \
                     {UPLOAD_TOOL} for a new ticket and upload again"
                )),
            };
        }
    }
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
    // In a fleet holding copies, a bundle whose ticket is good is copied to
    // the next nodes as it arrives.
    let copying = mcp
        .fleet
        .as_ref()
        .filter(|fleet| fleet.copies() > 1)
        .and_then(|fleet| Some((fleet.clone(), mcp.uploads.ticket_session(&ticket)?)));
    let reader = match copying {
        Some((fleet, sid)) => Arrival::Copied(fleet, sid, request.into_body()),
        None => Arrival::Here(tokio_util::io::StreamReader::new(
            request.into_body().into_data_stream().map_err(std::io::Error::other),
        )),
    };
    // A request abandoned mid-body never returns from the receive: its
    // future is dropped where it waits. That is a body that did not arrive,
    // and is counted as one, by the guard, unless the receive answers.
    let abandoned = Abandoned(Some(mcp.metrics.clone()));
    let received = match reader {
        Arrival::Copied(fleet, sid, body) => {
            fleet.receive_with_copies(&ticket, &sid, declared, body).await.map(|copied| {
                let id = copied.upload_id;
                (Received { upload_id: id, ..copied.received }, Some(copied.copies))
            })
        }
        Arrival::Here(reader) => mcp.uploads.receive(&ticket, declared, reader).await.map(|r| {
            let id = match &mcp.fleet {
                Some(fleet) => format!("{}.{}", fleet.own(), r.upload_id),
                None => r.upload_id,
            };
            (Received { upload_id: id, ..r }, None)
        }),
    };
    abandoned.answered();
    count(match &received {
        Ok((received, _)) => {
            Upload::Accepted { archive_bytes: received.archive_bytes, bytes: received.bytes }
        }
        Err(ReceiveError::UnknownTicket) => Upload::BadTicket,
        Err(ReceiveError::TooLarge(_)) => Upload::TooLarge,
        Err(ReceiveError::ExtractsTooLarge(_)) => Upload::ExtractsTooLarge,
        Err(ReceiveError::Busy | ReceiveError::Superseded) => Upload::SessionBusy,
        Err(ReceiveError::Full) => Upload::StoreFull,
        Err(ReceiveError::Body(_)) => Upload::BodyError,
        Err(ReceiveError::NotABundle(_)) => Upload::NotABundle,
        Err(ReceiveError::PluginNotAllowed(_)) => Upload::PluginNotAllowed,
        Err(ReceiveError::Storage(_)) => Upload::StorageError,
        Err(ReceiveError::Stopping) => Upload::Stopping,
    });
    match received {
        Ok((received, copies)) => (
            StatusCode::CREATED,
            Json(Uploaded {
                upload_id: received.upload_id,
                bytes: received.bytes,
                archive_bytes: received.archive_bytes,
                expires_in_secs: received.expires_in.as_secs(),
                copies,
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
        Err(e @ (ReceiveError::Busy | ReceiveError::Superseded)) => {
            (StatusCode::CONFLICT, e.to_string()).into_response()
        }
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

/// The transport's DNS-rebinding check (rmcp's `validate_dns_rebinding_headers`,
/// `streamable_http_server/tower.rs`), applied by the dispatch before a hop
/// leaves this node. It follows the transport's rules exactly, so that it
/// admits nothing the transport would refuse; what it refuses, the transport
/// is handed, and answers as it always does.
mod rebinding {
    use axum::http::{header, request::Parts, uri::Authority, Uri};

    /// A host and port, as the transport compares them.
    #[derive(PartialEq)]
    struct Authorized {
        host: String,
        port: Option<u16>,
    }

    fn normalized(host: &str, port: Option<u16>) -> Authorized {
        Authorized { host: host.trim_matches('[').trim_matches(']').to_ascii_lowercase(), port }
    }

    /// The request's `Host` (or the URI's authority), as the transport reads
    /// it; `None` when it would refuse it as malformed or missing.
    fn host_of(uri: &Uri, parts: &Parts) -> Option<Authorized> {
        if let Some(host) = parts.headers.get(header::HOST) {
            let authority = Authority::try_from(host.to_str().ok()?).ok()?;
            return Some(normalized(authority.host(), authority.port_u16()));
        }
        let authority = uri.authority()?;
        Some(normalized(authority.host(), authority.port_u16()))
    }

    fn host_allowed(host: &Authorized, allowed: &[String]) -> bool {
        if allowed.is_empty() {
            return true;
        }
        allowed.iter().filter_map(|entry| parse_allowed(entry)).any(|entry| {
            entry.host == host.host && entry.port.is_none_or(|port| host.port == Some(port))
        })
    }

    fn parse_allowed(entry: &str) -> Option<Authorized> {
        let entry = entry.trim();
        if entry.is_empty() {
            return None;
        }
        match Authority::try_from(entry) {
            Ok(authority) => Some(normalized(authority.host(), authority.port_u16())),
            Err(_) => Some(normalized(entry, None)),
        }
    }

    /// An `Origin` as the transport compares it: `null`, or scheme, host
    /// and port.
    #[derive(PartialEq)]
    enum Origin {
        Null,
        Tuple(String, String, Option<u16>),
    }

    fn parse_origin(value: &str) -> Option<Origin> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        if value.eq_ignore_ascii_case("null") {
            return Some(Origin::Null);
        }
        let uri = Uri::try_from(value).ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let authority = uri.authority()?;
        let host = normalized(authority.host(), None).host;
        Some(Origin::Tuple(scheme, host, authority.port_u16()))
    }

    fn origin_allowed(parts: &Parts, allowed: &[String]) -> bool {
        if allowed.is_empty() {
            return true;
        }
        let Some(origin) = parts.headers.get(header::ORIGIN) else { return true };
        let Some(origin) = origin.to_str().ok().and_then(parse_origin) else { return false };
        allowed.iter().filter_map(|entry| parse_origin(entry)).any(|entry| {
            match (&entry, &origin) {
                (Origin::Null, Origin::Null) => true,
                (Origin::Tuple(s, h, p), Origin::Tuple(os, oh, op)) => {
                    s == os && h == oh && (p.is_none() || p == op)
                }
                _ => false,
            }
        })
    }

    /// Whether the transport would admit `parts` by its `Host` and `Origin`.
    pub(super) fn admits(parts: &Parts, hosts: &[String], origins: &[String]) -> bool {
        host_of(&parts.uri, parts).is_some_and(|host| host_allowed(&host, hosts))
            && origin_allowed(parts, origins)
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
            ..Default::default()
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
        McpServer::new(mcp_config(state_dir, ic_url))
    }

    fn mcp_config(state_dir: &Path, ic_url: &str) -> McpConfig {
        McpConfig {
            agent: Agent::builder().with_url(ic_url).build().expect("agent"),
            instance: IiInstance::prod().expect("prod instance"),
            public_url: "https://mcp.example.com".into(),
            mcp_path: "/mcp".into(),
            state_dir: state_dir.to_path_buf(),
            require_resource: true,
            cimd_enabled: false,
            deploy: config(),
        }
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

    /// A server that began to stop mints no ticket: the upload it would name
    /// is refused anyway.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopping_server_mints_no_ticket() {
        let dir = tempfile::tempdir().unwrap();
        let server = server_in(dir.path());
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();
        server.deploys().stop();
        let minted = call(&app, &bearer, "icp_deploy_upload", serde_json::json!({})).await;
        let minted: serde_json::Value = serde_json::from_str(&minted).unwrap();
        assert_eq!(minted["result"]["isError"], true, "{minted}");
        let text = minted["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("stopping"), "{text}");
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

    /// The result of a deploy call answered as an event stream.
    fn stream_result(stream: &str) -> serde_json::Value {
        let data = stream
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| d.contains("\"result\""))
            .unwrap_or_else(|| panic!("the stream carries the result: {stream}"));
        serde_json::from_str(data).unwrap()
    }

    /// A deploy is the server's, not its call's. A call in flight that its
    /// client cancels the way MCP has it (a `notifications/cancelled` naming
    /// the call's id, sent on its own request while the call's event stream
    /// stays open) answers at once with how far the deploy has got, and the
    /// deploy runs on; the same call made again follows it, and answers
    /// within the time a call is given; and the server stopping is what ends
    /// the deploy, after which the same call says so. Over the composed
    /// router — the bearer gate, the body cap, the dispatch and both
    /// transports — with nothing stubbed but the network: the server's IC
    /// endpoint is a listener that takes a connection and never answers, so
    /// the deploy is held at the first thing it asks of the network, the
    /// identity it would sign with.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_outlives_its_call_and_the_same_call_follows_it() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ic_url = format!("http://{}", silent.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let server = McpServer::new(McpConfig {
            deploy: DeployConfig { answer_within: Duration::from_secs(2), ..config() },
            ..mcp_config(dir.path(), &ic_url)
        })
        .unwrap();
        let deploys = server.deploys().clone();
        let bearer = format!("Bearer {}", server.store.test_bearer().await);
        let app = server.mcp_router();

        let uploaded = put(&app, &ticket(&app, &bearer).await, bundle()).await;
        assert_eq!(uploaded.status(), StatusCode::CREATED);
        let uploaded: serde_json::Value = serde_json::from_str(&text(uploaded).await).unwrap();

        // The deploy call, under an id of its own.
        let deploy = |id: u32| {
            serde_json::json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {
                    "name": "icp_deploy",
                    "arguments": { "bundle_upload": uploaded["upload_id"], "environment": "ic" }
                }
            })
            .to_string()
        };
        let calling = |id: u32| {
            let (app, bearer, deploy) = (app.clone(), bearer.clone(), deploy(id));
            tokio::spawn(async move { text(post(&app, &bearer, deploy).await).await })
        };
        let mut first = calling(7);
        let began = std::time::Instant::now();
        while deploys.slots.running() == 0 {
            assert!(began.elapsed() < Duration::from_secs(30), "the deploy never began");
            assert!(!first.is_finished(), "the call ended before its deploy began");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let cancel = |id: u32| {
            serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": { "requestId": id, "reason": "the user stopped it" }
            })
            .to_string()
        };
        // A cancellation of some other call leaves this one following.
        let other = post(&app, &bearer, cancel(8)).await;
        assert_eq!(other.status(), StatusCode::ACCEPTED);
        let still = tokio::time::timeout(Duration::from_millis(300), &mut first).await;
        assert!(still.is_err(), "only the call named is cancelled");

        // Its own ends the call, on the stream it was given, and not the
        // deploy: the answer is how far that has got, and is no error.
        let own = post(&app, &bearer, cancel(7)).await;
        assert_eq!(own.status(), StatusCode::ACCEPTED);
        let cancelled = Duration::from_millis(1500);
        let stream = tokio::time::timeout(cancelled, first)
            .await
            .expect("the cancelled call answers at once")
            .unwrap();
        let answer = stream_result(&stream);
        assert_eq!(answer["id"], 7, "{answer}");
        assert_eq!(answer["result"]["isError"], false, "{answer}");
        assert_eq!(answer["result"]["structuredContent"]["status"], "in_progress", "{answer}");
        assert_eq!(deploys.slots.running(), 1, "the deploy runs on");

        // The same call again, under another id, begins nothing: it follows
        // the deploy for the time a call is given, and answers the same.
        let asked = std::time::Instant::now();
        let stream = calling(9).await.unwrap();
        let answer = stream_result(&stream);
        assert!(asked.elapsed() >= Duration::from_secs(2), "it followed the deploy");
        assert!(asked.elapsed() < Duration::from_secs(10), "and no longer than a call is given");
        assert_eq!(answer["result"]["structuredContent"]["status"], "in_progress", "{answer}");
        assert_eq!(deploys.slots.running(), 1, "one deploy, however often it is asked for");

        // Another deploy of the session is refused while this one runs, and
        // says how to follow the one that does.
        let mut another: serde_json::Value = serde_json::from_str(&deploy(10)).unwrap();
        another["params"]["arguments"]["attempt"] = 2.into();
        let stream = text(post(&app, &bearer, another.to_string()).await).await;
        let answer = stream_result(&stream);
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("another deploy is already running for this session"), "{said}");

        // The server stopping ends the deploy; the same call then says so,
        // and that nothing was deployed.
        let following = calling(11);
        tokio::time::sleep(Duration::from_millis(200)).await;
        deploys.stop();
        assert!(deploys.stopped().await, "the stopped deploy ends");
        let answer = stream_result(&following.await.unwrap());
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("interrupted the deploy before it began"), "{said}");
        assert_eq!(deploys.slots.running(), 0, "its slot is given back");
        drop(silent);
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

    /// A server told to keep its uploads holds them again when it starts
    /// over the same directory, for the session that uploaded them; one that
    /// is not removes them, as a start always did.
    #[tokio::test]
    async fn a_server_told_to_keep_its_uploads_holds_them_again_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let keeping = DeployConfig { keep_uploads: true, ..config() };
        let upload_id = {
            let deploys = Deploys::new(&keeping, dir.path()).unwrap();
            let ticket = deploys.uploads.mint("the session").await.ticket;
            let body = std::io::Cursor::new(bundle());
            deploys.uploads.receive(&ticket, None, body).await.unwrap().upload_id
        };
        let deploys = Deploys::new(&keeping, dir.path()).unwrap();
        assert_eq!(deploys.gauges().2.uploads, 1, "held again");
        assert!(deploys.uploads.take(&upload_id, "another session").await.is_err());
        drop(deploys);

        // Told otherwise, the next start removes it.
        let deploys = Deploys::new(&config(), dir.path()).unwrap();
        assert_eq!(deploys.gauges().2.uploads, 0);
        assert!(deploys.uploads.take(&upload_id, "the session").await.is_err());
        let left: Vec<_> =
            std::fs::read_dir(dir.path().join("deploys/uploads")).unwrap().flatten().collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// What the deploy tools tell their observer of a claim, and of a lease
    /// lost, reaches the collectors: the tools report through this state,
    /// which passes on every event and not only the two it began with.
    #[test]
    fn a_deploys_claim_and_a_lost_lease_are_counted() {
        use imcp2_core::deploy::{Claiming, DeployObserver};
        use prometheus::{Encoder, Registry, TextEncoder};
        let dir = tempfile::tempdir().unwrap();
        let deploys = Deploys::new(&config(), dir.path()).unwrap();
        let registry = Registry::new();
        deploys.report_to(DeployMetrics::register(&registry).unwrap());
        deploys.metrics.claimed(Claiming::Claimed);
        deploys.metrics.claimed(Claiming::Claimed);
        deploys.metrics.claimed(Claiming::Unavailable);
        deploys.metrics.lease_lost();
        let mut out = Vec::new();
        TextEncoder::new().encode(&registry.gather(), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        for series in [
            r#"imcp2_deploy_claims_total{outcome="claimed"} 2"#,
            r#"imcp2_deploy_claims_total{outcome="unavailable"} 1"#,
            r#"imcp2_deploy_claims_total{outcome="begun"} 0"#,
            "imcp2_deploy_lease_lost_total 1",
        ] {
            assert!(out.lines().any(|line| line == series), "no {series} in:\n{out}");
        }
    }

    /// A deploy state that shares its deploys through an engine goes when
    /// its last handle does, and its directory is free for the next: what
    /// the engine holds of it (to be told of a snapshot load) does not keep
    /// it, though it keeps the engine in turn.
    #[tokio::test]
    async fn a_state_that_shares_its_deploys_lets_go_of_its_directory() {
        use crate::shared::test_support::TestCluster;
        let dir = tempfile::tempdir().unwrap();
        let cluster = TestCluster::new(1);
        cluster.start().await;
        let deploys = Deploys::new(&config(), dir.path()).unwrap();
        deploys.share_through(&cluster.node(0).shared, "node-0");
        assert!(Deploys::new(&config(), dir.path()).is_err(), "in use");
        drop(deploys);
        let started = std::time::Instant::now();
        while Deploys::new(&config(), dir.path()).is_err() {
            assert!(started.elapsed() < Duration::from_secs(5), "the directory was never let go");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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
        let hand_back = HandBack::default();
        let stop = CancellationToken::new();
        let registered = register(
            &in_flight,
            "alice".into(),
            call(serde_json::json!(7)).as_bytes(),
            &stop,
            &hand_back,
        );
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
        assert!(!hand_back.asked(), "the client's cancellation uses the upload up");

        drop(registered);
        assert!(in_flight.lock().unwrap().is_empty(), "the place is given up");

        // A later call under the same id keeps its place when the earlier
        // one's goes, and is the one a cancellation stops.
        let (first, second) = (CancellationToken::new(), CancellationToken::new());
        let body = call(serde_json::json!("a"));
        let earlier =
            register(&in_flight, "alice".into(), body.as_bytes(), &first, &HandBack::default());
        let later =
            register(&in_flight, "alice".into(), body.as_bytes(), &second, &HandBack::default());
        drop(earlier);
        cancel_named(&in_flight, "alice", cancel(serde_json::json!("a")).as_bytes());
        assert!(second.is_cancelled() && !first.is_cancelled());
        drop(later);
        assert!(in_flight.lock().unwrap().is_empty());

        assert!(register(
            &in_flight,
            "alice".into(),
            b"{\"method\":\"x\"}",
            &first,
            &HandBack::default()
        )
        .is_none());

        // A relaying node's stop asks the call it names for a hand-back, and
        // the word stays with that call: another call's place going (a retry
        // of the same upload, refused) or its own (its response gone first)
        // does not take it back from the deploy that holds it.
        let (running, retry) = (HandBack::default(), HandBack::default());
        let (a, b) = (call(serde_json::json!(1)), call(serde_json::json!(2)));
        let first_call =
            register(&in_flight, "alice".into(), a.as_bytes(), &CancellationToken::new(), &running);
        let retried =
            register(&in_flight, "alice".into(), b.as_bytes(), &CancellationToken::new(), &retry);
        assert!(stop_named(&in_flight, "alice", "1", true));
        drop(retried);
        drop(first_call);
        assert!(running.asked() && !retry.asked());
        assert!(!stop_named(&in_flight, "alice", "1", true), "its place is given up");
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
