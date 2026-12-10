//! The deploy tools — the `icp_deploy` MCP tool: deploy an icp project
//! bundle to the Internet Computer as the user, through the icp CLI's own
//! project library (`icp-project`, the code behind `icp deploy`).
//!
//! The tool takes a bundle (the `.tar.gz` that `icp project bundle` writes),
//! the name of an environment the bundle declares, and optionally the canister
//! ids an earlier deploy produced; it answers with the deploy's status and the
//! resulting canister-id mapping. Canisters the mapping does not name are
//! created (funded from the user's cycles-ledger balance), the rest are
//! upgraded in place; every phase of `icp deploy` runs — including the sync
//! steps that upload a frontend canister's assets.
//!
//! Calls are signed as the user's default Internet Identity account at the
//! origin the deploy's target calls for, which `icp identity link web`
//! links an `icp` identity to as well: [`CONSOLE_ORIGIN`] for a deploy
//! creating on a Cloud Engine's subnet (`--auth https://opencloud.org`),
//! and [`CLI_ORIGIN`] for every other deploy (no `--auth`). When the CLI's
//! selected identity is such a link to the same account at the same origin,
//! the two deploy as the same principal: the canisters are the ones `icp`
//! lists and controls, and the cycles are the same balance. The CLI can
//! also use a local key (`icp identity new`), a link to another account, or
//! a link at the other origin, and those are other principals sharing
//! neither.
//!
//! One deploy runs at a time per session: two at once for the same project,
//! each with the mapping as it was before either, would create two sets of
//! canisters. The second call is refused, not queued, since its mapping would
//! be stale by the time it ran. A server also caps how many deploys run at
//! once across every session ([`IcDeployTools::concurrent`]; one, unless it
//! says otherwise), and refuses rather than queues past the cap; a process
//! serving the tools at more than one endpoint gives them one set of slots
//! ([`DeploySlots`]), so the cap is the process's. A deploy's
//! working directory is kept under the directory the embedder names until the
//! outcome is assembled, so a call cut off mid-deploy leaves the ids it
//! created on disk.
//!
//! A deploy lasts as long as it lasts: the call reports each phase to the
//! client as it completes and is interrupted by the client cancelling the
//! request, by the server saying it is stopping
//! ([`IcDeployTools::stopped_by`]) or, on the hosted server, by the client
//! going away ([`ClientGone`]). Interrupted, it still answers, with every
//! canister it had created.
//!
//! A server takes the bundle one way. One on the project's machine — the
//! local server — reads it at the path the agent names (`bundle_path`). One
//! the agent cannot hand a file to — the hosted server — receives it through
//! an upload ticket ([`Uploads`], `icp_deploy_upload`) and deploys the upload
//! the agent names (`bundle_upload`); it reads no path a caller gives it.
//! Each lists the one argument it takes ([`IcDeployTools::tools`]).
//!
//! The module is composed into the local server, and into the hosted one
//! where its embedder turns the tools on ([`WithDeploy`] is the handler both
//! mount). It runs on the icp CLI's own crates (`icp-project` and its
//! siblings), from crates.io, which is where the wasmtime runtime in this
//! crate's dependencies comes from: a sync plugin runs on it.
//!
//! The bundle is untrusted input, and the rule it is held to is the
//! library's own: `icp_project::untrusted`, the one `icp --untrusted`
//! applies (dfinity/icp-cli#873, on #868 for what `icp project bundle`
//! writes; issue #865). This crate depends on the release that has them, composes
//! the rule as the CLI does, and adds the bounds on the archive itself and the
//! checks on the bundle's shape (see [`host`]).

use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
    time::Instant,
};

use crate::{identities::Identities, SessionResolver};
use camino::{Utf8Path, Utf8PathBuf};
use candid::Principal;
#[allow(deprecated)]
use rmcp::model::{LoggingLevel, LoggingMessageNotificationParam};
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, ProgressNotificationParam, ProgressToken, Tool},
    schemars,
    service::{Peer, RequestContext},
    tool, tool_router, ErrorData as McpError, RoleServer,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

mod calls;
mod host;
mod identity;
mod observe;
mod run;
mod server;
mod uploads;

pub use host::{
    occupies, AllowedPlugins, BundleLimits, PluginLimits, BLOCK_BYTES, ENTRY_BYTES, KNOWN_PLUGINS,
};
use identity::RefreshingIdentity;
pub use observe::{DeployObserver, Ended, Refused};
pub use run::{
    deploy_bundle, prune_abandoned_deploys, remove_old_deploy_records, BundleSource, DeployOutcome,
    DeployRequest, RequestError, Status, Watch, STOP_GRACE,
};
pub use server::WithDeploy;
pub use uploads::{
    Held, ReceiveError, Received, TakeError, Uploads, DEFAULT_MAX_EXTRACTED_BYTES,
    DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_STORED_BUNDLES, TICKET_HEADER, TICKET_TTL, UPLOAD_IDLE,
    UPLOAD_TIME, UPLOAD_TTL,
};

/// The name of the deploy tool.
pub const DEPLOY_TOOL: &str = "icp_deploy";
/// The name of the upload-ticket tool, listed only by a server with an
/// upload store (see [`IcDeployTools::with_uploads`]).
pub const UPLOAD_TOOL: &str = "icp_deploy_upload";
/// The deploy tool's step on handing the bundle over, as its description
/// says it: by the upload tool, which only a server with an upload store
/// lists. A server without one says [`PATH_STEP`] in its place (see
/// [`IcDeployTools::tools`]).
const UPLOAD_STEP: &str = "(2) upload that bundle via icp_deploy_upload;";
/// That step on a server without an upload store, which takes the bundle
/// by path.
const PATH_STEP: &str = "(2) pass that bundle's absolute path as `bundle_path`;";

/// A transport's word that the client of a request has gone: a token it
/// cancels when the connection carrying the request's response is dropped,
/// left in the HTTP request's extensions (which rmcp hands the tool as the
/// request parts). A deploy stops when it fires, since nobody would read
/// the answer.
#[derive(Clone, Debug)]
pub struct ClientGone(pub CancellationToken);

/// Whether a deploy that was sent no progress token reports its phases as
/// log messages: the word of the handler serving the tools ([`WithDeploy`]),
/// from the level its client last asked for with `logging/setLevel`, left in
/// the request's extensions. Absent, it does.
///
/// It is the handler's own flag, shared, not what the flag read as the call
/// began: a deploy lasts minutes, and a level the client sets while one runs
/// holds for the lines that deploy has yet to send.
#[derive(Clone, Debug)]
pub struct LogMessages(pub Arc<std::sync::atomic::AtomicBool>);

impl LogMessages {
    /// Whether log messages at `info` are wanted now.
    fn wanted(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Whether a client that asked for log messages from `level` up is sent the
/// ones a deploy's progress goes out as, which are `info`.
#[allow(deprecated)]
pub(crate) fn wants_info(level: LoggingLevel) -> bool {
    matches!(level, LoggingLevel::Debug | LoggingLevel::Info)
}

/// The icp CLI's default funding for a canister it creates (`icp deploy
/// --cycles`): 2 trillion cycles.
pub const DEFAULT_CYCLES: u64 = 2_000_000_000_000;

/// The skill that teaches an agent the deploy loop around this tool — bundle
/// the project, call `icp_deploy` with the environment's canister-id
/// mapping, write the returned mapping back — served as the MCP resource
/// `skill://deploy-with-mcp` by the server that mounts the tool, next to
/// core's bundled IC skills. Compiled in, like those: what a client reads is what was reviewed at
/// build time.
pub const DEPLOY_SKILL_NAME: &str = "deploy-with-mcp";
/// Its title, for the resource listing.
pub const DEPLOY_SKILL_TITLE: &str = "Deploy with this MCP server";
/// The document itself (frontmatter + body), in the registry's SKILL.md shape.
pub const DEPLOY_SKILL_MD: &str = include_str!("../../static/skills/deploy-with-mcp.md");

/// The skill document behind `skill://<path>`, when `path` names this crate's
/// skill — matched like core's bundled skills (trimmed, ASCII
/// case-insensitive), so the two lookups compose into one `skill://` space.
pub fn skill_document(path: &str) -> Option<&'static str> {
    path.trim().eq_ignore_ascii_case(DEPLOY_SKILL_NAME).then_some(DEPLOY_SKILL_MD)
}

/// Arguments of `icp_deploy`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DeployBundleArgs {
    /// Absolute path, on this machine, of the bundle archive — the `.tar.gz`
    /// that `icp project bundle --output <file>` writes.
    // Listed by a server without an upload store, which takes this alone.
    #[serde(default)]
    pub bundle_path: Option<String>,
    /// The upload id the curl command from `icp_deploy_upload` printed: the
    /// bundle archive — the `.tar.gz` that `icp project bundle --output
    /// <file>` writes — as this server received it.
    // Listed by a server with an upload store, which takes this alone.
    #[serde(default)]
    pub bundle_upload: Option<String>,
    /// The environment to deploy, by name, among those the bundle's manifest
    /// declares — `ic` for a bundle built with the default settings. It must
    /// be on the `ic` network: this tool deploys to the Internet Computer only.
    pub environment: String,
    /// Canister ids to start from: canister name → canister id, the contents of
    /// the `<environment>.ids.json` file the icp CLI keeps (or the
    /// `canister_ids` a previous call of this tool returned). A canister named
    /// here is upgraded in place; one that is not is created. Omit it on the
    /// first deploy of a project.
    #[serde(default)]
    pub canister_ids: Option<BTreeMap<String, String>>,
    /// Install mode: "auto" (default — install on an empty canister, upgrade
    /// otherwise), "install", "reinstall" (wipes the canister's state) or
    /// "upgrade".
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Cycles to fund each canister this deploy creates, taken from the user's
    /// cycles-ledger balance. Default 2 trillion. It is sent on a Cloud Engine
    /// deploy too, but the engine funds the canisters itself, so raising or
    /// lowering it does not change what the user pays there. Where the user
    /// does pay, raising it costs them more for each canister created, while
    /// the top-up a NOT ENOUGH CYCLES error asks for stays a flat $4 a
    /// canister ($5 at the least) and follows neither this nor the balance
    /// already there. After raising this, that top-up MAY NOT COVER the
    /// retry — it may still, if the balance was only a little short — so
    /// relay it as an estimate that may fall short, not as the amount that
    /// settles the deploy.
    #[serde(default)]
    pub cycles: Option<u64>,
    /// Subnet to create canisters on, as a subnet principal (not an
    /// `engine-...` id). **This is how you deploy to a Cloud Engine**: pass the
    /// engine's subnet id and the engine creates the canisters, free and
    /// holding 0 cycles, instead of buying them from the user's cycles balance.
    /// Pass it on every deploy of that app; it is required on the first.
    /// Omitted, the subnet of a canister already in `canister_ids` is used (the
    /// one whose name sorts first); when that is empty too, a subnet the
    /// protocol picks AT RANDOM from its default list, buying each canister
    /// from the user's balance — which the tool prices at roughly $4 a canister
    /// when it has to ask them to top it up. Naming a public subnet instead is
    /// billed exactly like omitting it and reports `deployed`; a principal that
    /// names no subnet fails the deploy, and another engine's subnet reaches
    /// that engine's operator, which refuses an identity it has no enrolment
    /// for. It also bears on WHO WILL CONTROL the app, since the engine makes
    /// whoever created a canister its only controller: a deploy landing wholly
    /// on engine subnets signs as the user's Open Cloud console identity, the
    /// one they own the engine with, and one landing wholly off them as their
    /// `cli.id.ai` identity. That is judged on this subnet AND on where each
    /// canister in `canister_ids` already sits, so a mapped engine app keeps
    /// the console identity with no `subnet` passed. A bundle belongs to ONE
    /// engine or to the public Internet Computer: a deploy spanning both, or
    /// spanning two engines, is refused before anything is created, and so
    /// is a `subnet` contradicting the mapping on a call that would never
    /// have used it.
    /// It governs only the canisters a deploy CREATES: one already
    /// in `canister_ids` is upgraded where it stands, so passing this later
    /// does not move a misplaced app. `skill://deploy-with-mcp` has the Cloud
    /// Engine procedure.
    #[serde(default)]
    pub subnet: Option<String>,
    /// Fail instead of creating any canister that does not exist yet.
    #[serde(default)]
    pub no_create: bool,
    /// Skip the Candid interface compatibility check that an upgrade otherwise
    /// runs, and fails on, when the new interface breaks the old one.
    #[serde(default)]
    pub skip_candid_check: bool,
}

fn default_mode() -> String {
    "auto".into()
}

/// A canister created by the deploy.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CreatedCanister {
    pub name: String,
    pub canister_id: String,
}

/// Structured result of `icp_deploy`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct DeployBundleOutput {
    /// `deployed`, `failed` (see `error`; `created` and `canister_ids` hold
    /// what landed before the failure), `interrupted` (the call was cancelled
    /// or the client went away; likewise), or `nothing_to_deploy` (the
    /// environment lists no canisters).
    pub status: String,
    /// The environment deployed.
    pub environment: String,
    /// The network that environment targets.
    pub network: String,
    /// The canisters the deploy targeted, in manifest order.
    pub canisters: Vec<String>,
    /// Canisters this deploy created, in creation order.
    pub created: Vec<CreatedCanister>,
    /// The resulting mapping, canister name → canister id: the ids passed in
    /// plus the ids created. Pass it back as `canister_ids` to upgrade these
    /// canisters next time.
    pub canister_ids: BTreeMap<String, String>,
    /// Why the deploy failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The deploy's phases and per-canister steps with their outcomes.
    pub log: Vec<String>,
}

impl DeployBundleOutput {
    fn from_outcome(outcome: &DeployOutcome) -> Self {
        Self {
            status: outcome.status.as_str().into(),
            environment: outcome.environment.clone(),
            network: outcome.network.clone(),
            canisters: outcome.canisters.clone(),
            created: outcome
                .created
                .iter()
                .map(|(name, id)| CreatedCanister { name: name.clone(), canister_id: id.to_text() })
                .collect(),
            canister_ids: outcome
                .canister_ids
                .iter()
                .map(|(n, id)| (n.clone(), id.to_text()))
                .collect(),
            error: outcome.error.clone(),
            log: outcome.log.clone(),
        }
    }

    /// The human-readable rendering: one summary line, the mapping, the log.
    fn human(&self) -> String {
        let mut text = match self.status.as_str() {
            "deployed" => format!(
                "Deployed environment '{}' to network '{}': {} canister(s), {} created.",
                self.environment,
                self.network,
                self.canisters.len(),
                self.created.len()
            ),
            "nothing_to_deploy" => format!(
                "Environment '{}' declares no canisters, so there was nothing to deploy.",
                self.environment
            ),
            "interrupted" => format!(
                "Deploying environment '{}' to network '{}' was INTERRUPTED: {}",
                self.environment,
                self.network,
                self.error.as_deref().unwrap_or("stopped before it finished")
            ),
            _ => format!(
                "Deploying environment '{}' to network '{}' FAILED: {}",
                self.environment,
                self.network,
                self.error.as_deref().unwrap_or("unknown error")
            ),
        };
        if !self.canister_ids.is_empty() {
            text.push_str("\n\nCanister ids (pass these back as `canister_ids` to upgrade):");
            for (name, id) in &self.canister_ids {
                text.push_str(&format!("\n- {name}: {id}"));
            }
        }
        if !self.log.is_empty() {
            text.push_str("\n\nLog:");
            for line in &self.log {
                text.push('\n');
                text.push_str(line);
            }
        }
        text
    }
}

/// Turn the tool's arguments into a request, rejecting what cannot be deployed
/// before anything is read or written. A server takes the bundle one way: as
/// an upload id where it has an upload store (`uploads`), as a path where it
/// does not, and the other argument is refused, so a server reached over the
/// network reads no path a caller names. What comes back is that argument's
/// value and what makes the request of the bundle it stands for, so that an
/// upload is taken only once everything else has passed.
pub fn request_from_args(
    args: DeployBundleArgs,
    uploads: bool,
) -> Result<(String, impl FnOnce(BundleSource) -> DeployRequest), String> {
    let bundle = match (args.bundle_path, args.bundle_upload, uploads) {
        (Some(_), _, true) => {
            return Err(format!(
                "this server runs elsewhere than the project and reads no bundle_path; call \
                 {UPLOAD_TOOL}, upload the archive, and pass the upload id as bundle_upload"
            ))
        }
        (_, Some(_), false) => {
            return Err("this server takes no uploads; pass the bundle as bundle_path".into())
        }
        (None, None, true) => {
            return Err(format!(
                "pass the bundle as bundle_upload: the upload id from {UPLOAD_TOOL}"
            ))
        }
        (None, None, false) => {
            return Err("pass the bundle as bundle_path: the absolute path of the archive".into())
        }
        (None, Some(id), true) => {
            let id = id.trim();
            if id.is_empty() {
                return Err("bundle_upload is empty; pass the upload id the upload printed".into());
            }
            id.to_string()
        }
        (Some(path), None, false) => {
            let path = path.trim();
            if path.is_empty() {
                return Err("bundle_path is empty; pass the absolute path of the bundle".into());
            }
            if !Utf8Path::new(path).is_absolute() {
                return Err(format!(
                    "bundle_path must be an absolute path on this machine, got '{path}'"
                ));
            }
            path.to_string()
        }
    };
    let environment = args.environment.trim().to_string();
    if environment.is_empty() {
        return Err("environment must name an environment of the bundle, e.g. \"ic\"".into());
    }
    let mode = args.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "auto" | "install" | "reinstall" | "upgrade") {
        return Err(format!(
            "mode must be \"auto\", \"install\", \"reinstall\" or \"upgrade\", got \"{}\"",
            args.mode
        ));
    }
    let mut canister_ids = BTreeMap::new();
    for (name, id) in args.canister_ids.unwrap_or_default() {
        let principal = Principal::from_text(id.trim())
            .map_err(|e| format!("canister_ids[\"{name}\"] is not a valid principal: {e}"))?;
        canister_ids.insert(name, principal);
    }
    let subnet = match args.subnet {
        Some(s) => Some(
            Principal::from_text(s.trim())
                .map_err(|e| format!("subnet is not a principal: {e}"))?,
        ),
        None => None,
    };
    let cycles = u128::from(args.cycles.unwrap_or(DEFAULT_CYCLES));
    let (no_create, skip_candid_check) = (args.no_create, args.skip_candid_check);
    Ok((bundle, move |bundle| DeployRequest {
        bundle,
        limits: BundleLimits::LOCAL,
        plugins: AllowedPlugins::Any,
        plugin_limits: PluginLimits::default(),
        environment,
        canister_ids,
        mode,
        cycles,
        subnet,
        no_create,
        skip_candid_check,
        workdir: None,
    }))
}

/// The deploy tool group, served alongside the core surface by the binary
/// that composes it: `icp_deploy`, and `icp_deploy_upload` on a server
/// that takes bundles by upload.
#[derive(Clone)]
pub struct IcDeployTools {
    identities: Identities,
    /// The authentication seam (see [`SessionResolver`]): asks the embedding
    /// binary which already-validated session this call acts as.
    session: SessionResolver,
    /// The deploys running: one slot per deploy the server allows at once,
    /// and the sessions holding one.
    slots: DeploySlots,
    /// Cancelled when the server begins to stop; see [`Self::stopped_by`].
    stopping: Option<CancellationToken>,
    /// Where each deploy's working directory is made; see
    /// [`DeployRequest::workdir`].
    deploys_dir: Option<Utf8PathBuf>,
    /// Where uploaded bundles are received, and the URL a `PUT` goes to,
    /// on a server the agent cannot hand a file to. With it the bundle is
    /// an upload; without it, a path.
    uploads: Option<(Uploads, String)>,
    /// Told how each deploy call went; see [`Self::observed_by`].
    observer: Option<Arc<dyn DeployObserver>>,
    /// What each sync plugin run is held to; see [`Self::with_plugin_limits`].
    plugin_limits: PluginLimits,
}

/// How many deploys a server runs at once, and for whom. A clone is the same
/// slots: a process that serves the deploy tools at more than one endpoint
/// makes one of these and hands it to each ([`IcDeployTools::with_slots`]),
/// so the cap is on the process, which is what the memory behind it is.
#[derive(Clone)]
pub struct DeploySlots {
    /// One permit per deploy the server runs at once.
    free: Arc<tokio::sync::Semaphore>,
    /// How many there are in all, for the wording of the refusal.
    total: usize,
    /// The sessions with a deploy running: one each.
    sessions: Arc<Mutex<HashSet<String>>>,
    /// The deploys holding a slot, counted on their own: what is free of the
    /// permits says how many could begin, which is not the same thing to
    /// someone watching them end.
    running: Arc<Running>,
}

/// How many deploys hold a slot, and the word to whoever waits for none to.
#[derive(Default)]
struct Running {
    count: std::sync::atomic::AtomicUsize,
    ended: tokio::sync::Notify,
}

impl DeploySlots {
    /// Slots for `n` deploys at once (at least one), one per session.
    pub fn new(n: usize) -> Self {
        let n = n.max(1);
        Self {
            free: Arc::new(tokio::sync::Semaphore::new(n)),
            total: n,
            sessions: Arc::default(),
            running: Arc::default(),
        }
    }

    /// Wait until no deploy holds a slot. For a server that has told its
    /// deploys to stop: each one ends within [`STOP_GRACE`], and a process
    /// that exited before then would cut off the very answer the deploy is
    /// waiting to record.
    pub async fn idle(&self) {
        loop {
            // Listening before looking: a deploy that ends between the two
            // is not missed.
            let ended = self.running.ended.notified();
            if self.running() == 0 {
                return;
            }
            ended.await;
        }
    }

    /// How many deploys there may be at once.
    pub fn total(&self) -> usize {
        self.total
    }

    /// How many deploys hold a slot now.
    pub fn running(&self) -> usize {
        self.running.count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A running deploy's claim on the server: a slot, and the session's one
/// deploy. Both are released when it drops, that is, when the deploy returns.
pub struct DeployClaim {
    _permit: tokio::sync::OwnedSemaphorePermit,
    session: Option<String>,
    sessions: Arc<Mutex<HashSet<String>>>,
    running: Arc<Running>,
}

impl DeployClaim {
    /// Make the claim the session's: refused if the session already has a
    /// deploy running.
    fn for_session(&mut self, sid: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if !sessions.insert(sid.to_string()) {
            return Err("a deploy is already running for this session; wait for it to finish, \
                        write the mapping it returns into the project, and deploy again from \
                        that"
                .into());
        }
        self.session = Some(sid.to_string());
        Ok(())
    }
}

impl Drop for DeployClaim {
    fn drop(&mut self) {
        if let Some(sid) = self.session.take() {
            self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
        self.running.count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.running.ended.notify_waiters();
    }
}

/// The derivation origin of the identity the deploy tools act as: the one the
/// icp CLI's `icp identity link web` (with no `--app`) signs in at. Internet
/// Identity derives one principal per anchor per origin, so a delegation at
/// this origin for the user's default account is the principal that link
/// gives the CLI.
pub const CLI_ORIGIN: &str = "https://cli.id.ai";

/// The derivation origin a Cloud Engine deploy acts as: the console the user
/// administers their engine at.
///
/// An engine's canisters are controlled by whoever created them, and only by
/// them. Signing here makes that the principal the user owns the engine with
/// in the console — the same one `icp identity link web --auth
/// <console-origin>` gives the CLI — so the owner controls what they deploy
/// to their own engine, the CLI picks the app up with no origin override,
/// and owning the engine is itself the enrolment. A second developer
/// deploying to the same engine signs as *their* console principal, so each
/// still controls only what they deployed.
pub const CONSOLE_ORIGIN: &str = "https://opencloud.org";

/// Environment variable that overrides [`CONSOLE_ORIGIN`], for a console
/// that is not the main one (a staging deployment). Mirrors the
/// `ENGINE_CANISTER_ID` override, and must be set to match it: a staging
/// registry and the production console would derive a principal the engine
/// has never heard of.
pub const CONSOLE_ORIGIN_ENV: &str = "OPENCLOUD_CONSOLE_ORIGIN";

/// [`CONSOLE_ORIGIN`], or the [`CONSOLE_ORIGIN_ENV`] override when it is set
/// to something other than whitespace.
pub fn console_origin() -> String {
    resolve_console_origin(std::env::var(CONSOLE_ORIGIN_ENV))
}

/// [`console_origin`] with the environment read out, so the precedence can
/// be tested without touching the process environment.
fn resolve_console_origin(env: Result<String, std::env::VarError>) -> String {
    match env {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => CONSOLE_ORIGIN.to_string(),
    }
}

/// Where a deploy's identity has to work, named for a refusal: the subnet
/// it will create on, and each canister it will upgrade where that canister
/// already is. `engine` is the Cloud Engine's subnet when that place is on
/// one, and `None` for the public Internet Computer.
#[derive(Debug)]
struct Target {
    what: String,
    engine: Option<Principal>,
}

/// The origin the deploy derives its identity at.
///
/// One identity does the whole deploy, and it has to do two things: create
/// on the subnet the deploy creates on, and `install_code` on every canister
/// already in the mapping. On a Cloud Engine both need the console identity
/// — the engine enrols it, and makes whoever created a canister its only
/// controller — and off one they need the `cli.id.ai` identity. So the
/// question is not what `subnet` says but where the whole deploy lands:
///
/// - Nothing to create on and nothing mapped: an ordinary first deploy to
///   the Internet Computer, [`CLI_ORIGIN`], asking the network nothing.
/// - Every target on ONE engine's subnet: [`CONSOLE_ORIGIN`]. A mapped app
///   on an engine stays on the console identity even when the call passes
///   no `subnet`, which it need not once the app exists.
/// - No target on an engine subnet: [`CLI_ORIGIN`].
/// - Some of each: refused, before anything is created. No one identity can
///   upgrade canisters the `cli.id.ai` principal controls and also create on
///   an engine that knows the console one.
/// - Targets on two engines: refused likewise. The console principal is the
///   same at every engine, so this one would go through unnoticed, leaving
///   one app half on each — two enrolments, two owners, neither in charge.
///
/// So a bundle belongs to one Cloud Engine or to the public Internet
/// Computer. That is the whole rule, and it holds whether or not this
/// particular call would create anything: a `subnet` that contradicts the
/// mapping is a mistake worth stopping even when it would go unused.
///
/// A subnet is an engine's by the subnet type the Internet Computer itself
/// reports, which is what the deploy keys on when it routes creation to an
/// engine's operator ([`calls::AgentCalls::subnet_uses_engine_operator`]):
/// the identity and the routing cannot disagree about what an engine is.
///
/// The lookups are anonymous, since there is no identity yet to make them
/// with, and a lookup that fails **fails the deploy**. Guessing would be
/// worse than stopping: the `cli.id.ai` principal is enrolled on the engines
/// of everyone who deployed to one before this, so a guess at it would
/// create canisters under a principal the user's next deploy cannot upgrade.
async fn deploy_origin(
    subnet: Option<Principal>,
    canister_ids: &BTreeMap<String, Principal>,
) -> Result<String, String> {
    if subnet.is_none() && canister_ids.is_empty() {
        return Ok(CLI_ORIGIN.to_string());
    }
    let agent = run::mainnet_agent(Arc::new(ic_agent::identity::AnonymousIdentity))?;
    let mut targets = Vec::new();
    if let Some(subnet) = subnet {
        targets.push(creation_target(subnet, is_engine_subnet(&agent, subnet).await?)?);
    }
    for (name, canister) in canister_ids {
        let on = agent
            .get_subnet_by_canister(canister)
            .await
            .map_err(|e| format!("cannot tell which subnet '{name}' ({canister}) is on: {e}"))?;
        // An unreported type is read as public for a canister that ALREADY
        // EXISTS. Being wrong there costs an `install_code` refused for want
        // of controller rights: the deploy stops, having changed nothing, and
        // the user can run it again once the subnet certifies its type. That
        // is not worth failing every mapped deploy over while a certification
        // version is still rolling out.
        let engine = is_engine_subnet(&agent, on.id()).await?.unwrap_or(false);
        targets.push(Target {
            what: format!("'{name}' ({canister})"),
            engine: engine.then(|| on.id()),
        });
    }
    origin_for(&targets)
}

/// The subnet a deploy would create on as a [`Target`], or the refusal when
/// the Internet Computer did not say what kind of subnet it is.
///
/// Creating is the one step of a deploy that cannot be taken back. Read an
/// engine's subnet as public here and the deploy creates canisters as the
/// `cli.id.ai` identity on an engine that gives whoever created a canister
/// its only controller — canisters the console identity, which every later
/// deploy there signs as, can never upgrade. So where the type is unknown
/// this stops rather than guesses, which is the same rule the lookups
/// themselves follow when they fail.
fn creation_target(subnet: Principal, engine: Option<bool>) -> Result<Target, String> {
    match engine {
        Some(engine) => Ok(Target {
            what: format!("the subnet {subnet} to create on"),
            engine: engine.then_some(subnet),
        }),
        None => Err(format!(
            "cannot tell whether subnet {subnet} belongs to a Cloud Engine: the Internet \
             Computer certified no type for it, which a subnet below certification version 25 \
             does not. Nothing was created. Creating on a guess would put the canisters under \
             an identity that cannot upgrade them afterwards, which no later deploy can undo, \
             so this stops instead. Deploy again once that subnet reports its type."
        )),
    }
}

/// The origin [`deploy_origin`]'s targets call for, or the refusal when they
/// do not agree.
///
/// A bundle belongs to one Cloud Engine, or to the public Internet Computer,
/// and to nothing else: an identity that can do one cannot do the other, and
/// two engines are two enrolments and two owners' worth of control over one
/// app. Anything else is refused whole, before a canister is created.
fn origin_for(targets: &[Target]) -> Result<String, String> {
    let named = |pick: &dyn Fn(&Target) -> bool| {
        targets.iter().filter(|t| pick(t)).map(|t| t.what.as_str()).collect::<Vec<_>>().join(", ")
    };
    let mut engines: Vec<Principal> = targets.iter().filter_map(|t| t.engine).collect();
    engines.sort();
    engines.dedup();
    let public = targets.iter().any(|t| t.engine.is_none());
    match (engines.as_slice(), public) {
        // Nothing on an engine, the no-target case included: the Internet
        // Computer, as before any of this.
        ([], _) => Ok(CLI_ORIGIN.to_string()),
        ([_], false) => Ok(console_origin()),
        ([engine], true) => Err(format!(
            "this deploy spans the Cloud Engine on subnet {engine} and the public Internet \
             Computer, and one identity cannot do both: {} on the engine, {} not. An engine's \
             canisters are controlled by the identity that owns the engine in the Open Cloud \
             console, and the rest by the cli.id.ai identity, so nothing was created. A bundle \
             goes to one engine or to the public Internet Computer — split it in two and deploy \
             each on its own.",
            named(&|t: &Target| t.engine.is_some()),
            named(&|t: &Target| t.engine.is_none())
        )),
        (several, _) => Err(format!(
            "this deploy spans {} Cloud Engines, on subnets {}, and a bundle belongs to one \
             engine: {}. Each engine enrols its own developers and controls what it creates, so \
             one app spread over two is owned by neither; nothing was created. Deploy each \
             engine's canisters from its own bundle.",
            several.len(),
            several.iter().map(|s| s.to_text()).collect::<Vec<_>>().join(" and "),
            named(&|t: &Target| t.engine.is_some())
        )),
    }
}

/// Whether `subnet` is a Cloud Engine's, by the subnet type the Internet
/// Computer reports for it — and `None` where it reports no type at all,
/// which a subnet certifying below version 25 does not. Absent is not the
/// same answer as public, and the two callers above treat it differently.
async fn is_engine_subnet(
    agent: &ic_agent::Agent,
    subnet: Principal,
) -> Result<Option<bool>, String> {
    let info = agent
        .get_subnet_by_id(&subnet)
        .await
        .map_err(|e| format!("cannot read the type of subnet {subnet}: {e}"))?;
    Ok(info.subnet_type().map(|t| matches!(t, ic_agent::agent::SubnetType::CloudEngine)))
}

#[tool_router(vis = "pub")]
impl IcDeployTools {
    pub fn new(identities: Identities, session: SessionResolver) -> Self {
        Self {
            identities,
            session,
            slots: DeploySlots::new(1),
            stopping: None,
            deploys_dir: None,
            uploads: None,
            observer: None,
            plugin_limits: PluginLimits::default(),
        }
    }

    /// Hold each sync plugin a deploy runs to `limits` — its memory, its CPU
    /// time and how long it may take — instead of the icp CLI's defaults. A
    /// plugin runs inside this process, so a server that deploys for others
    /// sets what it can spare; see [`PluginLimits`].
    pub fn with_plugin_limits(mut self, limits: PluginLimits) -> Self {
        self.plugin_limits = limits;
        self
    }

    /// What each sync plugin a deploy runs is held to
    /// ([`Self::with_plugin_limits`]).
    pub fn plugin_limits(&self) -> PluginLimits {
        self.plugin_limits
    }

    /// Set on `request` what the server decides for every deploy, whatever
    /// the call asked: what each sync plugin is held to, and where the
    /// deploy's working directory is made.
    fn apply_settings(&self, request: &mut DeployRequest) {
        request.plugin_limits = self.plugin_limits;
        request.workdir = self.deploys_dir.clone();
    }

    /// Tell `observer` how each deploy call goes — refused, or how it ended
    /// and how long it held its slot — for a server to count (see
    /// [`DeployObserver`]).
    pub fn observed_by(mut self, observer: Arc<dyn DeployObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Run up to `n` deploys at once across sessions (one per session either
    /// way); the default is one. Past the cap a deploy is refused, not
    /// queued. `n` is at least one.
    pub fn concurrent(self, n: usize) -> Self {
        self.with_slots(DeploySlots::new(n))
    }

    /// Run deploys in `slots`, which other servers of the process may hold
    /// too: the cap, and the one deploy per session, are then across all of
    /// them.
    pub fn with_slots(mut self, slots: DeploySlots) -> Self {
        self.slots = slots;
        self
    }

    /// Interrupt the deploys running when `stopping` is cancelled, and refuse
    /// to begin one after: for a server to cancel as it starts shutting
    /// down, before it waits for its requests to finish. A deploy lasts
    /// minutes, longer than a server is given to stop, and one killed
    /// mid-run answers nothing; interrupted, it stops at its next step and
    /// returns the canisters it had created, as any interrupted deploy does.
    pub fn stopped_by(mut self, stopping: CancellationToken) -> Self {
        self.stopping = Some(stopping);
        self
    }

    /// How many deploys this server runs at once.
    pub fn concurrency(&self) -> usize {
        self.slots.total
    }

    /// Serve `icp_deploy_upload` on `uploads`, with `upload_url` the absolute
    /// URL the agent `PUT`s an archive to (the server mounts the route; see
    /// [`Uploads`]), and take the bundle as `bundle_upload` alone: the server
    /// is one the agent cannot hand a file to, so `bundle_path` is refused.
    /// Without this, it is the other way round and the tool is not listed.
    pub fn with_uploads(mut self, uploads: Uploads, upload_url: String) -> Self {
        self.uploads = Some((uploads, upload_url));
        self
    }

    /// Whether this server receives its bundles by upload, not by path.
    pub fn has_uploads(&self) -> bool {
        self.uploads.is_some()
    }

    /// The tools this server lists, which follow from how the bundle reaches
    /// it: `icp_deploy_upload` only where an upload store exists for it to
    /// mint tickets on, of the deploy tool's two bundle arguments the one
    /// this server takes, and in its description the sentence on how to hand
    /// the bundle over — by the upload tool, or by path — which names
    /// nothing a server of the other kind has.
    pub fn tools(&self) -> Vec<Tool> {
        let refused = if self.has_uploads() { "bundle_path" } else { "bundle_upload" };
        Self::tool_router()
            .list_all()
            .into_iter()
            .filter(|t| self.has_uploads() || &*t.name != UPLOAD_TOOL)
            .map(|mut tool| {
                if &*tool.name == DEPLOY_TOOL {
                    let mut schema = (*tool.input_schema).clone();
                    if let Some(properties) =
                        schema.get_mut("properties").and_then(|p| p.as_object_mut())
                    {
                        properties.remove(refused);
                    }
                    tool.input_schema = Arc::new(schema);
                    if !self.has_uploads() {
                        if let Some(description) = tool.description.take() {
                            tool.description =
                                Some(description.replacen(UPLOAD_STEP, PATH_STEP, 1).into());
                        }
                    }
                }
                tool
            })
            .collect()
    }

    /// Make each deploy's working directory under `dir` (made now) rather
    /// than the system temporary directory, so one a cut-off deploy leaves
    /// behind is somewhere the user is told to look. The directory is
    /// canonicalized: a relative `dir` is resolved against the working
    /// directory here, not when a deploy runs, so every path a deploy works
    /// with is absolute, and one reached through a link is named as it is.
    pub fn deploys_in(mut self, dir: &std::path::Path) -> Result<Self, String> {
        let dir = std::fs::create_dir_all(dir)
            .and_then(|()| dir.canonicalize())
            .map_err(|e| format!("cannot make the deploy directory '{}': {e}", dir.display()))?;
        let dir = Utf8PathBuf::from_path_buf(dir)
            .map_err(|p| format!("the deploy directory '{}' is not UTF-8", p.display()))?;
        self.deploys_dir = Some(dir);
        Ok(self)
    }

    /// Claim a slot for a deploy, or `None` while every slot is held.
    pub fn claim(&self) -> Option<DeployClaim> {
        let permit = self.slots.free.clone().try_acquire_owned().ok()?;
        self.slots.running.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(DeployClaim {
            _permit: permit,
            session: None,
            sessions: self.slots.sessions.clone(),
            running: self.slots.running.clone(),
        })
    }

    #[tool(
        description = "Deploy an ICP app to the Internet Computer. The steps: (1) bundle the project in the user's environment with `icp project bundle --output <file>.tar.gz`; (2) upload that bundle via icp_deploy_upload; (3) save the `canister_ids` this tool returns, unchanged, into `.icp/data/mappings/<environment>.ids.json` file of the project. Skipping step 3 makes the next deploy create a new set of canisters instead of upgrading these. The call lasts as long as the deploy and reports each phase as it completes, as a progress notification (send a progressToken) and a log message; cancelling the call interrupts the deploy at its next step. Returns the status, the resulting canister-id mapping, and a log of each phase; on failure or interruption the mapping still holds every canister that was created, so write it back then too. This tool deploys either to a Cloud Engine or to the Internet Computer mainnet. To deploy to a Cloud Engine, pass the engine's subnet id as `subnet`. To deploy to the mainnet, either omit `subnet` (with an empty mapping the protocol picks an application subnet; with a mapping, new canisters join the subnet of the mapped canister whose name sorts first, which is why omitting it does not move an app off an engine it is wholly on) or specify an ID of the subnet the user wants. If a mainnet deploy fails with NOT ENOUGH CYCLES, the error says what the funds needed are estimated at ($4 per canister still to be created, $5 at the least) and gives a CyclePay link, for the principal to fund and for that amount — above $100 the link preselects $100, the most CyclePay takes by card without a sign-in, and the error says so — where the user can buy cycles by card: relay both to the user as given and do not retry until they say they have paid. On a deploy that reached a Cloud Engine's operator that error should not appear, because the engine funds the canisters rather than the user: seeing it on a deploy meant for one almost always means `subnet` was missing or wrong and the deploy is about to create billed canisters on a public subnet, so check `subnet` before relaying the link. The resource `skill://deploy-with-mcp` has the full guide.",
        annotations(title = "Deploy a project bundle", read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = true),
        output_schema = schema_for_output::<DeployBundleOutput>(),
    )]
    async fn icp_deploy(
        &self,
        Parameters(args): Parameters<DeployBundleArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        // A server on its way out begins nothing it would have to interrupt.
        if self.stopping.as_ref().is_some_and(|s| s.is_cancelled()) {
            self.told(Told::Refused(Refused::Stopping), Instant::now());
            return Ok(err("this server is restarting; nothing was deployed. Try again in a \
                           minute, with the same bundle and mapping"
                .into()));
        }
        // So many deploys at a time, and the refusal reads nothing: it comes
        // even before who is asking.
        let Some(claim) = self.claim() else {
            self.told(Told::Refused(Refused::Busy), Instant::now());
            return Ok(err(if self.concurrency() == 1 {
                "a deploy is already running on this server; wait for it to finish, write \
                 the mapping it returns into the project, and deploy again from that"
                    .into()
            } else {
                "this server is running as many deploys as it can right now; try again in a \
                 few minutes"
                    .into()
            }));
        };
        // From here the call holds a slot until it returns, and what became
        // of it is told once, as it does — or as it is dropped, should the
        // transport give the call up while it runs: the slot goes back
        // either way, and a deploy that vanished from the count would make
        // the others look like all there were.
        let mut telling = Telling {
            tools: self,
            held_since: Instant::now(),
            told: Told::Ended(Ended::Interrupted),
        };
        let (result, told) = self.deploy_in_slot(claim, args, ctx).await;
        telling.told = told;
        Ok(result)
    }

    /// Tell the observer, if there is one, what became of a deploy call.
    fn told(&self, told: Told, held_since: Instant) {
        let Some(observer) = &self.observer else { return };
        match told {
            Told::Refused(why) => observer.refused(why),
            Told::Ended(how) => observer.ended(how, held_since.elapsed()),
        }
    }

    /// The deploy call once it holds a slot (`claim`, given back as this
    /// returns): the answer, and what to tell the observer of it.
    async fn deploy_in_slot(
        &self,
        mut claim: DeployClaim,
        args: DeployBundleArgs,
        ctx: RequestContext<RoleServer>,
    ) -> (CallToolResult, Told) {
        let rejected = |why: String| (err(why), Told::Ended(Ended::Rejected));
        // Who is asking comes before what they sent: a bundle is read only
        // for a session allowed to deploy, and one deploy per session.
        let Some(sid) = (self.session)(&ctx) else {
            return rejected("deploying a bundle needs an authenticated session".into());
        };
        if let Err(e) = self.identities.require_write(&sid).await {
            return rejected(e);
        }
        if let Err(e) = claim.for_session(&sid) {
            return (err(e), Told::Refused(Refused::SessionBusy));
        }
        let (bundle, into_request) = match request_from_args(args, self.has_uploads()) {
            Ok(r) => r,
            Err(e) => return rejected(e),
        };
        // An uploaded bundle is the session's own, extracted as it arrived:
        // the deploy takes its directory, and holds the room the store keeps
        // for a running deploy until it has returned. A bundle named by path
        // is the user's own file on the user's own machine, and is held to
        // what such a server takes — any sync plugin it brings among it,
        // where an upload's are the ones its server knows.
        let (source, (limits, plugins), _upload) = match &self.uploads {
            None => (
                BundleSource::Path(Utf8PathBuf::from(bundle)),
                (BundleLimits::LOCAL, AllowedPlugins::Any),
                None,
            ),
            Some((uploads, _)) => {
                let taken = match uploads.take(&bundle, &sid).await {
                    Ok(taken) => taken,
                    Err(TakeError::NoSuchUpload) => {
                        return rejected(format!(
                            "no upload '{bundle}' for this session: it may have expired ({} \
                             minutes after the upload) or been deployed already; call \
                             {UPLOAD_TOOL} and upload the archive again",
                            UPLOAD_TTL.as_secs() / 60
                        ))
                    }
                    Err(TakeError::NoRoom) => {
                        let why = format!(
                            "this server has no room to run another deploy right now; nothing \
                             was deployed and the upload is kept. Try again in a few minutes \
                             with the same `bundle_upload`; if it has expired by then ({} \
                             minutes after the upload), call {UPLOAD_TOOL} and upload again",
                            UPLOAD_TTL.as_secs() / 60
                        );
                        return (err(why), Told::Refused(Refused::NoRoom));
                    }
                };
                match Utf8PathBuf::from_path_buf(taken.dir().to_path_buf()) {
                    Ok(dir) => {
                        let source = BundleSource::Extracted { dir, bytes: taken.bytes() };
                        (source, (uploads.limits(), uploads.plugins()), Some(taken))
                    }
                    Err(p) => {
                        return rejected(format!("upload path is not UTF-8: {}", p.display()))
                    }
                }
            }
        };
        let mut request = into_request(source);
        request.limits = limits;
        request.plugins = plugins;
        self.apply_settings(&mut request);
        // A per-app delegation lives five minutes and a deploy can outlast
        // it (an asset sync, several installs), so the identity the agent
        // signs with is kept fresh for as long as the deploy runs.
        // Every line the deploy logs carries the session it runs for.
        let span = tracing::info_span!("deploy", session = %sid);
        // The stop: the client cancelling the request, or (on a server that
        // says so) going away, or the server itself stopping. In place
        // before the first wait on the network, which is the identity's:
        // a request that held its slot and its upload through that wait,
        // deaf to a stop, would hold a stopping server with it.
        let stop = ctx.ct.child_token();
        let _link = link_stops(client_gone(&ctx).into_iter().chain(self.stopping.clone()), &stop);
        // Which origin the identity is derived at turns on whether the
        // deploy is creating on a Cloud Engine's subnet, so the registry is
        // asked before the identity is minted. Both waits are the network's
        // and both sit under the stop above.
        let subnet = request.subnet;
        let canister_ids = request.canister_ids.clone();
        let identities = self.identities.clone();
        let starting = async move {
            let origin = deploy_origin(subnet, &canister_ids).await?;
            RefreshingIdentity::start(identities, sid, origin).await
        };
        let identity = match until(&stop, starting).await {
            Some(Ok(id)) => id,
            Some(Err(e)) => return rejected(e),
            None => {
                tracing::info!(parent: &span, "deploy stopped before it began");
                let RequestError(why) = RequestError::interrupted();
                return (err(why), Told::Ended(Ended::Interrupted));
            }
        };
        // Each phase reaches the client as it completes, and the client's
        // cancellation of the request stops the deploy.
        let (lines, receiver) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = tokio::spawn(forward_lines(
            ctx.peer.clone(),
            ctx.meta.get_progress_token(),
            ctx.extensions.get::<LogMessages>().cloned(),
            receiver,
        ));
        let stopped = stop.clone();
        let watch = Watch { stop, lines: Some(lines) };
        let result = deploy_bundle(identity, request, watch).instrument(span.clone()).await;
        // The sender went with the run; the forwarder ends once it has
        // delivered what is left, or is given up on (see [`delivered`]). The
        // outcome's log has every line a notification would have carried.
        if !delivered(forwarder, &stopped).await {
            tracing::info!(parent: &span, "the deploy's last progress lines were not delivered");
        }
        match result {
            Err(refused) => {
                tracing::warn!(parent: &span, "deploy refused: {refused}");
                let how = how_it_ended(Err(&refused));
                (err(refused.0), Told::Ended(how))
            }
            Ok(outcome) => {
                let output = DeployBundleOutput::from_outcome(&outcome);
                let text = output.human();
                let how = Told::Ended(how_it_ended(Ok(outcome.status)));
                match outcome.status {
                    Status::Failed | Status::Interrupted => (err_structured(text, &output), how),
                    Status::Deployed | Status::NothingToDeploy => {
                        (ok_structured(text, &output), how)
                    }
                }
            }
        }
    }

    #[tool(
        name = "icp_deploy_upload",
        description = "Get a one-time ticket to upload a bundle archive to this server, for icp_deploy to deploy: this server runs elsewhere than the project, so the archive `icp project bundle` wrote cannot be read by path. Returns the upload URL, the ticket, and the exact curl command to run; the command prints a JSON answer whose `upload_id` is what to pass to icp_deploy as `bundle_upload`. The server extracts the archive as it arrives and stops the upload if the archive, or what it extracts to, passes the limits returned here (`max_bytes`, `max_extracted_bytes`); curl may report that as a failed transfer (broken pipe, connection reset) rather than as the server's answer, so read an upload that fails that way as a bundle that is too large. The ticket is good for a few minutes and one upload, and the upload for five minutes; ask for a new ticket after either lapses.",
        annotations(title = "Get a bundle upload ticket", read_only_hint = false, destructive_hint = false, idempotent_hint = false, open_world_hint = false),
        output_schema = schema_for_output::<UploadTicketOutput>(),
    )]
    async fn icp_deploy_upload(
        &self,
        Parameters(_args): Parameters<NoArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some((uploads, url)) = &self.uploads else {
            return Ok(err("this server takes no uploads; pass the bundle as bundle_path".into()));
        };
        // A ticket is for a session that could deploy what it uploads.
        let Some(sid) = (self.session)(&ctx) else {
            return Ok(err("uploading a bundle needs an authenticated session".into()));
        };
        if let Err(e) = self.identities.require_write(&sid).await {
            return Ok(err(e));
        }
        let minted = uploads.mint(&sid).await;
        let output = UploadTicketOutput {
            curl: format!(
                "curl -sS --fail-with-body -T <bundle.tar.gz> -H '{TICKET_HEADER}: {}' '{url}'",
                minted.ticket
            ),
            upload_url: url.clone(),
            ticket: minted.ticket,
            header: TICKET_HEADER.into(),
            expires_in_secs: minted.expires_in.as_secs(),
            max_bytes: uploads.limits().archive_bytes,
            max_extracted_bytes: uploads.limits().extracted_bytes,
        };
        let text = format!(
            "Upload the bundle within {} minutes by running, with the archive's path in place of \
             <bundle.tar.gz>:\n\n{}\n\nThe command prints a JSON answer; pass its `upload_id` to \
             icp_deploy as `bundle_upload` within {} minutes. The archive may be at most \
             {} bytes and extract to at most {} bytes; the server extracts it as it arrives and \
             stops the upload at either limit, which curl may report as a failed or reset \
             connection rather than as the server's answer. The ticket is good for one upload.",
            output.expires_in_secs / 60,
            output.curl,
            UPLOAD_TTL.as_secs() / 60,
            output.max_bytes,
            output.max_extracted_bytes
        );
        Ok(ok_structured(text, &output))
    }
}

/// The transport's [`ClientGone`] token, when the request carries one.
fn client_gone(ctx: &RequestContext<RoleServer>) -> Option<CancellationToken> {
    ctx.extensions
        .get::<http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<ClientGone>())
        .map(|gone| gone.0.clone())
}

/// How a deploy that ran, or was refused before it could, is counted:
/// `Ok` its outcome's status, `Err` the refusal. A stop is an interruption
/// whenever it comes — while the bundle is still being read as much as
/// mid-run — and never a bundle that was rejected; and a refusal that is the
/// server's own failure is not one of the request.
fn how_it_ended(result: Result<Status, &RequestError>) -> Ended {
    match result {
        Ok(Status::Deployed | Status::NothingToDeploy) => Ended::Succeeded,
        Ok(Status::Failed) => Ended::Failed,
        Ok(Status::Interrupted) => Ended::Interrupted,
        Err(refused) if refused.was_interrupted() => Ended::Interrupted,
        Err(refused) if refused.is_server_fault() => Ended::SetupFailed,
        Err(_) => Ended::Rejected,
    }
}

/// What a deploy call tells the observer as it returns.
#[derive(Clone, Copy)]
enum Told {
    Refused(Refused),
    Ended(Ended),
}

/// Tells the observer what became of a deploy that holds a slot, when it is
/// dropped: what the call set it to as it returned, or — never set, the
/// call's future having been dropped mid-run — that it was interrupted.
struct Telling<'a> {
    tools: &'a IcDeployTools,
    held_since: Instant,
    told: Told,
}

impl Drop for Telling<'_> {
    fn drop(&mut self) {
        self.tools.told(self.told, self.held_since);
    }
}

/// `work`'s output, or `None` if `stop` is cancelled first — or already is:
/// the stop is looked at before the work is.
async fn until<T>(
    stop: &CancellationToken,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        out = work => Some(out),
    }
}

/// Tie `stop` to each of `sources` for as long as the returned guard lives:
/// the deploy stops when any of them is cancelled, and the ties are undone
/// when the deploy returns.
fn link_stops(
    sources: impl Iterator<Item = CancellationToken>,
    stop: &CancellationToken,
) -> tokio_util::sync::DropGuard {
    let done = CancellationToken::new();
    for source in sources {
        let (stop, done) = (stop.clone(), done.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = source.cancelled() => stop.cancel(),
                _ = done.cancelled() => {}
            }
        });
    }
    done.drop_guard()
}

/// What `icp_deploy_upload` returns.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct UploadTicketOutput {
    /// The absolute URL to `PUT` the archive to.
    pub upload_url: String,
    /// The one-time ticket, sent in the request header named by `header`.
    pub ticket: String,
    /// The request header the ticket goes in.
    pub header: String,
    /// Seconds the ticket is good for.
    pub expires_in_secs: u64,
    /// The most bytes the archive may have.
    pub max_bytes: u64,
    /// The most bytes the archive may extract to: the server extracts it as
    /// it arrives, and stops the upload when it passes this.
    pub max_extracted_bytes: u64,
    /// The command to run, with the archive's path in place of `<bundle.tar.gz>`.
    pub curl: String,
}

/// How long a deploy that has ended waits for its last progress lines to be
/// delivered before it answers without them.
const FORWARD_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Wait for `forwarder` to have delivered a finished deploy's last lines,
/// and say whether it did. Not past a stop, nor for longer than
/// [`FORWARD_GRACE`]: each notification waits on the transport's bounded
/// queue, so a client that keeps the stream open without reading it would
/// otherwise hold the call — and its slot — for ever. A forwarder given up
/// on is aborted.
async fn delivered(
    mut forwarder: tokio::task::JoinHandle<()>,
    stopped: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        _ = &mut forwarder => return true,
        _ = stopped.cancelled() => {}
        _ = tokio::time::sleep(FORWARD_GRACE) => {}
    }
    forwarder.abort();
    false
}

/// How one of a running deploy's lines reaches its client as it is made.
#[derive(Debug, PartialEq)]
enum Channel<'a> {
    /// As a progress notification under the token the request carried, which
    /// is also what keeps a client's per-call timeout from running out
    /// during a long deploy.
    Progress(&'a ProgressToken),
    /// As a log message at `info`, the one other thing a server may say
    /// mid-call: the fallback for a client that sent no progress token.
    Log,
    /// Not at all: no token, and the client asks for log messages from a
    /// level above `info` only. The outcome still carries every line.
    Nowhere,
}

impl<'a> Channel<'a> {
    /// The channel for a line of a request with this progress token, from a
    /// client that does or does not take log messages at `info` as the line
    /// is made ([`LogMessages`]). Progress was asked for by the request
    /// itself, whatever the log level.
    fn of(progress_token: Option<&'a ProgressToken>, log_messages: Option<&LogMessages>) -> Self {
        match progress_token {
            Some(token) => Self::Progress(token),
            None if log_messages.is_none_or(LogMessages::wanted) => Self::Log,
            None => Self::Nowhere,
        }
    }
}

/// Deliver each log line of a running deploy to the client as it is made,
/// over the channel that is the line's as it is made ([`Channel::of`]). A
/// client that cannot be reached is not an error here; the outcome carries
/// every line regardless.
// MCP logging is deprecated (SEP-2577) but still delivered; it is the
// fallback for a client that sends no progress token, nothing more.
#[allow(deprecated)]
async fn forward_lines(
    peer: Peer<RoleServer>,
    progress_token: Option<ProgressToken>,
    log_messages: Option<LogMessages>,
    mut lines: tokio::sync::mpsc::UnboundedReceiver<String>,
) {
    let mut progress = 0.0;
    while let Some(line) = lines.recv().await {
        progress += 1.0;
        let _ = match Channel::of(progress_token.as_ref(), log_messages.as_ref()) {
            Channel::Progress(token) => {
                let param =
                    ProgressNotificationParam::new(token.clone(), progress).with_message(line);
                peer.notify_progress(param).await
            }
            Channel::Log => {
                let param = LoggingMessageNotificationParam::new(
                    LoggingLevel::Info,
                    serde_json::Value::String(line),
                )
                .with_logger(DEPLOY_TOOL);
                peer.notify_logging_message(param).await
            }
            // Read and dropped, so the run's sender never fills.
            Channel::Nowhere => continue,
        };
    }
}

/// `icp_deploy_upload` takes no arguments.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct NoArgs {}

/// Same contract as the core surface's result builder: the human-readable
/// text plus `structuredContent` conforming to the declared `outputSchema`.
fn ok_structured<T: Serialize>(text: String, value: &T) -> CallToolResult {
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = structured(value);
    result
}

/// An error result that still carries the structured output: a failed deploy
/// has created canisters the caller must learn about, and `isError` alone
/// would hide them from a client that reads structured content.
fn err_structured<T: Serialize>(text: String, value: &T) -> CallToolResult {
    let mut result = CallToolResult::error(vec![ContentBlock::text(text)]);
    result.structured_content = structured(value);
    result
}

fn structured<T: Serialize>(value: &T) -> Option<serde_json::Value> {
    match serde_json::to_value(value) {
        Ok(v @ serde_json::Value::Object(_)) => Some(v),
        _ => None,
    }
}

fn err(text: String) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(text)])
}

/// Same panic-at-router-construction posture as the core surface: a
/// non-object output schema is a programming error.
fn schema_for_output<T: schemars::JsonSchema + std::any::Any>() -> Arc<rmcp::model::JsonObject> {
    rmcp::handler::server::tool::schema_for_output::<T>().unwrap_or_else(|e| {
        panic!("output schema for `{}` must be object-rooted: {e}", std::any::type_name::<T>())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A subnet id to stand for one engine or another in the tests below.
    /// Which real subnet it is does not matter — only that two are distinct.
    fn subnet(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    fn on_engine(what: &str, engine: Principal) -> Target {
        Target { what: what.to_string(), engine: Some(engine) }
    }

    fn on_public(what: &str) -> Target {
        Target { what: what.to_string(), engine: None }
    }

    // A deploy with nothing to create on and nothing mapped is an ordinary
    // first deploy to the Internet Computer: it signs where it always has,
    // and asks the network nothing to find that out.
    #[tokio::test]
    async fn a_deploy_with_no_subnet_and_no_mapping_signs_at_the_cli_origin() {
        assert_eq!(deploy_origin(None, &BTreeMap::new()).await.unwrap(), CLI_ORIGIN);
    }

    // Everything on an engine — whether that is a subnet to create on, an
    // app already mapped there, or both — signs as the console identity, so
    // the engine's owner controls what they deploy to it.
    #[test]
    fn targets_all_on_an_engine_sign_at_the_console() {
        let e = subnet(1);
        for targets in [
            vec![on_engine("the subnet to create on", e)],
            vec![on_engine("'backend'", e)],
            vec![on_engine("the subnet to create on", e), on_engine("'backend'", e)],
        ] {
            assert_eq!(origin_for(&targets).unwrap(), console_origin());
        }
    }

    // A public subnet id is as legal in `subnet` as an engine's, and a
    // mainnet app's controller does not change because the subnet was named
    // rather than left out.
    #[test]
    fn targets_off_an_engine_sign_at_the_cli_origin() {
        let targets = vec![on_public("the subnet to create on"), on_public("'backend'")];
        assert_eq!(origin_for(&targets).unwrap(), CLI_ORIGIN);
    }

    // The case Copilot caught: an engine subnet to create on and a mapped
    // canister on a public subnet (or the reverse) cannot both be served by
    // one identity. Refuse, naming both sides, before anything is created
    // rather than halfway through.
    #[test]
    fn a_deploy_spanning_an_engine_and_the_public_ic_is_refused_naming_both() {
        let e = subnet(1);
        let targets = vec![on_engine("the subnet S to create on", e), on_public("'legacy'")];
        let why = origin_for(&targets).unwrap_err();
        assert!(why.contains("the subnet S to create on"), "{why}");
        assert!(why.contains("'legacy'"), "{why}");
        assert!(why.contains(&e.to_text()), "the engine is named: {why}");
        assert!(why.contains("nothing was created"), "{why}");
        assert!(why.contains("split it in two"), "{why}");
    }

    // A subnet whose type the Internet Computer does not certify is not a
    // public subnet — it is an unknown one, and creating under a guessed
    // identity leaves canisters no later deploy can upgrade.
    #[test]
    fn a_creation_subnet_of_unknown_type_fails_the_deploy() {
        let s = subnet(1);
        let why = creation_target(s, None).unwrap_err();
        assert!(why.contains(&s.to_text()), "{why}");
        assert!(why.contains("certification version 25"), "{why}");
        assert!(why.contains("Nothing was created"), "{why}");
        // A type that IS certified decides as it always did.
        assert_eq!(creation_target(s, Some(true)).unwrap().engine, Some(s));
        assert_eq!(creation_target(s, Some(false)).unwrap().engine, None);
    }

    // Two engines are two enrolments and two owners' worth of control over
    // one app, and the console principal is the same at both, so nothing
    // downstream would catch it. A bundle belongs to ONE engine.
    #[test]
    fn a_deploy_spanning_two_engines_is_refused_naming_both_subnets() {
        let (a, b) = (subnet(1), subnet(2));
        let targets = vec![on_engine("'backend'", a), on_engine("'frontend'", b)];
        let why = origin_for(&targets).unwrap_err();
        assert!(why.contains("spans 2 Cloud Engines"), "{why}");
        assert!(why.contains(&a.to_text()) && why.contains(&b.to_text()), "{why}");
        assert!(why.contains("'backend'") && why.contains("'frontend'"), "{why}");
        assert!(why.contains("nothing was created"), "{why}");
    }

    // The same engine named twice is one engine, not two.
    #[test]
    fn two_targets_on_one_engine_are_not_two_engines() {
        let e = subnet(1);
        let targets = vec![on_engine("'backend'", e), on_engine("'frontend'", e)];
        assert_eq!(origin_for(&targets).unwrap(), console_origin());
    }

    // The override exists for a staging console, and an unset or blank
    // variable is not an override.
    #[test]
    fn the_console_origin_takes_an_override_and_ignores_a_blank_one() {
        assert_eq!(
            resolve_console_origin(Ok("https://staging.example".into())),
            "https://staging.example"
        );
        assert_eq!(
            resolve_console_origin(Ok("  https://trimmed.example  ".into())),
            "https://trimmed.example"
        );
        assert_eq!(resolve_console_origin(Ok("   ".into())), CONSOLE_ORIGIN);
        assert_eq!(resolve_console_origin(Err(std::env::VarError::NotPresent)), CONSOLE_ORIGIN);
    }

    fn args(json: serde_json::Value) -> DeployBundleArgs {
        serde_json::from_value(json).expect("valid args")
    }

    /// The request a server without an upload store makes of `json`, and
    /// the one a server with a store makes of it (of the upload id, which
    /// stands in for the path of the file received).
    fn by_path(json: serde_json::Value) -> Result<DeployRequest, String> {
        request_from_args(args(json), false).map(|(b, into)| into(BundleSource::Path(b.into())))
    }
    fn tools() -> IcDeployTools {
        let agent = crate::Agent::builder().with_url(crate::IC_URL).build().expect("agent");
        let identities = Identities::new(crate::IiInstance::prod().expect("prod II"), agent);
        IcDeployTools::new(identities, Arc::new(|_: &_| None))
    }
    fn by_upload(json: serde_json::Value) -> Result<DeployRequest, String> {
        request_from_args(args(json), true).map(|(b, into)| into(BundleSource::Path(b.into())))
    }

    /// The plugin limits a server sets are what every deploy it runs is
    /// held to, not the icp CLI's defaults the request starts from.
    #[test]
    fn a_deploy_is_held_to_the_servers_plugin_limits() {
        let limits = PluginLimits {
            memory_bytes: Some(256 << 20),
            compute_secs: Some(7),
            wall_clock: Some(std::time::Duration::from_secs(90)),
        };
        let tools = tools().with_plugin_limits(limits);
        assert_eq!(tools.plugin_limits(), limits);
        let mut request = by_path(serde_json::json!({
            "bundle_path": "/tmp/app.tar.gz",
            "environment": "ic",
        }))
        .unwrap();
        assert_eq!(request.plugin_limits, PluginLimits::default());
        tools.apply_settings(&mut request);
        assert_eq!(request.plugin_limits, limits);
    }

    // The skill is in the registry's SKILL.md shape (frontmatter naming it as
    // the URI does, a description for the agent's trigger decision), teaches
    // the three steps around the tool by name, and resolves under the same
    // lookup rules as core's bundled skills.
    #[test]
    fn the_deploy_skill_is_a_well_formed_skill_document() {
        let md = DEPLOY_SKILL_MD;
        assert!(md.starts_with("---\n"), "frontmatter first");
        let (front, body) = md[4..].split_once("\n---\n").expect("closed frontmatter");
        assert!(front.lines().any(|l| l == format!("name: {DEPLOY_SKILL_NAME}")), "{front}");
        assert!(front.lines().any(|l| l.starts_with("description: ")), "{front}");
        assert!(front.contains(&format!("title: {DEPLOY_SKILL_TITLE}")), "{front}");
        for needle in [
            "icp project bundle",
            "icp_deploy",
            "canister_ids",
            ".icp/data/mappings/<environment>.ids.json",
            "bundle_path",
            "bundle_upload",
            "authenticate",
            // `subnet`'s own description sends the agent here for the
            // Cloud Engine procedure, so the procedure has to be here.
            "## Deploying to a Cloud Engine",
            "subnet principal",
            // The registry's own guide sends agents here for BOTH deploy
            // paths, and names `getEngineViews` as the public read that an
            // enrolled developer — not in the registry's owner set — can use.
            "getEngineViews",
            "operator-origin",
            "proxy",
            "picks at random",
            // The proxy is the last resort, not the answer to any upload
            // trouble: a server on the build's own machine takes the bundle
            // by path however the network is locked down.
            "check the path route before giving up",
            // And having the deploy principal is not holding a role on the
            // engine: one works throughout provisioning, the other is
            // refused until the operator exists.
            "`enrollEngineDeveloper` is refused while",
            "engine_operator_id",
            "cli.id.ai",
            // How to obtain that principal: the obvious wrong answer is a
            // session principal, which is a different one and enrols silently.
            "get_app_principal",
            // The $100 ceiling caps what the LINK names, not what a payment
            // can carry: signing in lifts it, and the estimate ignores the
            // balance, so one payment may well settle the deploy. Said as
            // "one payment is then not the whole bill", the guide has the
            // agent tell the user to split a payment that would have done.
            "not what a payment can carry",
            // A Cloud Engine deploy signs as the console identity, so the
            // owner has nothing to enrol and the CLI needs no override.
            CONSOLE_ORIGIN,
            "nothing to enrol",
            // And what the engine creates is controlled by that identity
            // alone, which is why the origin decides who can upgrade later —
            // said *at creation*, since a manifest may name more and an
            // older canister's creator was a different identity.
            "exactly one controller",
            "Read that as *at creation*",
            // The rule that makes the rest of it statable: a bundle goes to
            // one engine or to the public IC, never both and never two.
            "One bundle, one engine",
        ] {
            assert!(body.contains(needle), "the skill must mention `{needle}`");
        }
        assert!(!body.contains("one payment is then not"), "the skill overstates the cap");
        // The two ways a misrouted engine deploy still reports success are
        // the costly ones, so the skill names both.
        assert!(body.contains("without `subnet`"), "the pitfall of omitting it");
        assert!(body.contains("A FIRST deploy to a Cloud Engine"), "scoped to the first deploy");
        assert!(body.contains("stays on the engine"), "a later deploy inherits it");
        assert!(body.contains("does not move an app"), "the pitfall of adding it too late");
        // The steps are named in the order an agent performs them.
        let step = |n: &str| body.find(n).unwrap_or_else(|| panic!("missing heading {n}"));
        assert!(
            step("## Step 1: Bundle") < step("## Step 2: Request")
                && step("## Step 2: Request") < step("## Step 3: Update"),
            "steps out of order"
        );

        assert_eq!(skill_document("deploy-with-mcp"), Some(md));
        assert_eq!(skill_document(" Deploy-With-MCP "), Some(md));
        assert_eq!(skill_document("deploy-with-mcp/references/x.md"), None);
        assert_eq!(skill_document("icp-cli"), None);
    }

    // The group carries the deploy tool, with honest annotations (it creates
    // canisters and can wipe state) and an object-rooted outputSchema like
    // every tool on the core surface, and the upload-ticket tool beside it.
    #[test]
    fn the_router_carries_the_deploy_and_upload_tools() {
        let tools = IcDeployTools::tool_router().list_all();
        assert_eq!(tools.len(), 2);
        let upload = tools.iter().find(|t| &*t.name == UPLOAD_TOOL).expect("upload ticket tool");
        assert_eq!(upload.annotations.clone().expect("annotations").destructive_hint, Some(false));

        let tool = tools.iter().find(|t| &*t.name == DEPLOY_TOOL).expect("deploy");
        let ann = tool.annotations.clone().expect("annotations");
        assert_eq!(ann.read_only_hint, Some(false));
        assert_eq!(ann.destructive_hint, Some(true));
        let schema = serde_json::to_value(&tool.input_schema).unwrap();
        for field in ["bundle_path", "bundle_upload", "environment", "canister_ids", "mode"] {
            assert!(schema["properties"][field].is_object(), "missing {field}: {schema}");
        }
        assert_eq!(schema["required"], serde_json::json!(["environment"]));
        let output =
            serde_json::to_value(tool.output_schema.as_ref().expect("outputSchema")).unwrap();
        assert_eq!(output["type"], "object");
        for field in ["status", "canister_ids", "created", "log"] {
            assert!(output["properties"][field].is_object(), "missing {field}: {output}");
        }
    }

    // Deploying to a Cloud Engine differs from deploying to the public IC in
    // one argument and in what it costs, and nothing but these strings tells
    // an agent so: the surface has no engine-shaped tool, no engine field and
    // no error that fires before the money is spent. All three say it, and a
    // deploy that omits `subnet` lands on a random public subnet at the
    // user's expense, so none of them may quietly go back to naming only the
    // public IC.
    #[test]
    fn the_deploy_tool_teaches_the_cloud_engine_route() {
        let tool = IcDeployTools::tool_router()
            .list_all()
            .into_iter()
            .find(|t| &*t.name == DEPLOY_TOOL)
            .expect("deploy");
        let schema = serde_json::to_value(&tool.input_schema).unwrap();

        // `subnet` is the whole mechanism: what to pass, what happens when it
        // is left out, and that it moves nothing already created.
        let subnet = schema["properties"]["subnet"]["description"].as_str().expect("described");
        for needle in ["Cloud Engine", "AT RANDOM", "$4", "canister_ids", "deploy-with-mcp"] {
            assert!(subnet.contains(needle), "`subnet` must say `{needle}`: {subnet}");
        }

        // `cycles` is the argument an agent reaches for when it reads "from
        // the user's cycles balance"; on an engine it buys nothing.
        let cycles = schema["properties"]["cycles"]["description"].as_str().expect("described");
        assert!(cycles.contains("Cloud Engine"), "{cycles}");
        // It is sent there all the same — the operator takes the same request
        // the cycles ledger does — so the doc says what it does not do, not
        // that it goes unsent.
        assert!(cycles.contains("does not change what the user pays"), "{cycles}");
        // Where the user DOES pay, this argument scales what each canister
        // costs while the top-up estimate stays flat, so an agent that raised
        // it and then relays "$4 a canister" can under-fund the retry. CAN,
        // not does: the estimate ignores the balance as well as the cycles,
        // so a balance only a little short is still covered. Said as a
        // certainty it would have the agent talk a user out of a payment
        // that would have worked.
        assert!(cycles.contains("$4"), "{cycles}");
        assert!(cycles.contains("MAY NOT COVER"), "{cycles}");
        assert!(!cycles.contains("estimate is LOW"), "{cycles}");

        // NOT ENOUGH CYCLES on a deploy meant for an engine is the one signal
        // that arrives before the canisters are bought, so the description
        // must not have the agent relay a payment link and retry instead.
        let description = tool.description.as_deref().expect("described");
        // Both destinations are named before the first mention of money, so an
        // agent knows there is a choice to make before it reads about paying.
        let (before, after) =
            description.split_once("NOT ENOUGH CYCLES").expect("the cycles error");
        assert!(
            before.contains("either to a Cloud Engine or to the Internet Computer"),
            "{before}"
        );
        assert!(before.contains("pass the engine's subnet id as `subnet`"), "{before}");
        assert!(before.contains("omit `subnet`"), "{before}");
        // Omitting it is only a mistake on a FIRST deploy: with a mapping the
        // subnet is inherited, so the warning must not read as unconditional
        // or an agent will retarget an app that is already where it belongs.
        assert!(before.contains("with an empty mapping"), "{before}");
        assert!(before.contains("does not move an app off an engine"), "{before}");
        // And the payment instruction is scoped to the destination that bills.
        assert!(before.trim_end().ends_with("If a mainnet deploy fails with"), "{before}");
        assert!(after.contains("should not appear"), "{after}");
        assert!(after.contains("`subnet`"), "{after}");
        // An engine's own operator answers the same request type the cycles
        // ledger does, refusal included, so this error is unlikely on an
        // engine, not impossible. Said as impossible, an agent that meets one
        // concludes the subnet is wrong and retargets an app that was right.
        assert!(!after.contains("cannot happen"), "{after}");
        // The link is capped where the estimate is not: above $100 it funds
        // $100, and an agent told it is "for that amount" would tell the user
        // one payment settles a bill it does not settle. The cap belongs to
        // CyclePay's signed-out checkout, not to payments in general, so the
        // description names that condition: unqualified, it would have the
        // agent tell a signed-in user to split a payment needlessly.
        assert!(after.contains("the link preselects $100"), "{after}");
        assert!(after.contains("without a sign-in"), "{after}");
        assert!(!after.contains("the most one payment takes"), "{after}");
        // Rule 2 follows ONE mapped canister, the first by name. A mapping
        // that straddles subnets can therefore bill the user even though it
        // holds engine canisters, so the no-move promise is scoped.
        assert!(before.contains("whose name sorts first"), "{before}");
        assert!(before.contains("off an engine it is wholly on"), "{before}");
    }

    // A server takes the bundle one way and lists it that way: a path where
    // it has no upload store, an upload id where it has one. The other
    // argument is refused, whatever comes with it, so a server reached over
    // the network opens no path a caller names. An inline bundle is not an
    // argument at all.
    #[test]
    fn a_server_takes_the_bundle_one_way() {
        let path = serde_json::json!({ "bundle_path": "/tmp/b.tar.gz", "environment": "ic" });
        let upload = serde_json::json!({ "bundle_upload": " abc ", "environment": "ic" });
        let both = serde_json::json!({
            "bundle_path": "/tmp/b.tar.gz", "bundle_upload": "abc", "environment": "ic"
        });
        let neither = serde_json::json!({ "environment": "ic" });
        let inline = serde_json::json!({ "bundle_base64": "AAAA", "environment": "ic" });

        let request = by_path(path.clone()).unwrap();
        assert!(matches!(request.bundle, BundleSource::Path(ref p) if p == "/tmp/b.tar.gz"));
        for refused in [upload.clone(), both.clone()] {
            assert!(by_path(refused).unwrap_err().contains("takes no uploads"));
        }
        for missing in [neither.clone(), inline.clone()] {
            assert!(by_path(missing).unwrap_err().contains("as bundle_path"));
        }

        let request = by_upload(upload).unwrap();
        assert!(matches!(request.bundle, BundleSource::Path(ref id) if id == "abc"));
        for refused in [path, both] {
            let e = by_upload(refused).unwrap_err();
            assert!(e.contains("reads no bundle_path") && e.contains(UPLOAD_TOOL), "{e}");
        }
        for missing in [neither, inline] {
            assert!(by_upload(missing).unwrap_err().contains("as bundle_upload"));
        }
        let empty = serde_json::json!({ "bundle_upload": " ", "environment": "ic" });
        assert!(by_upload(empty).unwrap_err().contains("empty"));
    }

    // And lists the one argument it takes, with the upload tool beside it
    // only where there is a store to upload to.
    #[test]
    fn a_server_lists_the_bundle_argument_it_takes() {
        let dir = tempfile::tempdir().unwrap();
        let local = tools();
        let hosted = tools().with_uploads(
            Uploads::new(dir.path().join("uploads"), BundleLimits::new(1024, 4096)),
            "https://mcp.example/deploy/upload".into(),
        );
        for (tools, listed, unlisted) in
            [(local, "bundle_path", "bundle_upload"), (hosted, "bundle_upload", "bundle_path")]
        {
            let tools = tools.tools();
            let uploads = listed == "bundle_upload";
            assert_eq!(tools.iter().any(|t| &*t.name == UPLOAD_TOOL), uploads);
            let deploy = tools.iter().find(|t| &*t.name == DEPLOY_TOOL).expect("deploy");
            let schema = serde_json::to_value(&deploy.input_schema).unwrap();
            assert!(schema["properties"][listed].is_object(), "{schema}");
            assert!(schema["properties"][unlisted].is_null(), "{schema}");
            assert!(schema["properties"]["environment"].is_object(), "{schema}");
            // And says, in the tool's description, how to hand the bundle
            // over here, naming nothing a server of the other kind has.
            let said = deploy.description.as_deref().expect("a description");
            let how = match uploads {
                true => "(2) upload that bundle via icp_deploy_upload;",
                false => "(2) pass that bundle's absolute path as `bundle_path`;",
            };
            let whole = format!("`icp project bundle --output <file>.tar.gz`; {how} (3) save the");
            assert!(said.contains(&whole), "{said}");
            assert!(!said.contains(unlisted), "{said}");
            assert_eq!(said.contains(UPLOAD_TOOL), uploads, "{said}");
        }
    }

    // Two servers of one process — the hosted binary's two endpoints — on
    // one set of slots: the cap is across both, and so is the one deploy a
    // session runs.
    #[test]
    fn servers_sharing_slots_share_the_cap_and_the_sessions() {
        let slots = DeploySlots::new(2);
        let (one, other) = (tools().with_slots(slots.clone()), tools().with_slots(slots));
        assert_eq!((one.concurrency(), other.concurrency()), (2, 2));
        let mut first = one.claim().expect("a slot");
        let mut second = other.claim().expect("the other slot");
        assert!(one.claim().is_none() && other.claim().is_none(), "two in all, not two each");
        first.for_session("s").unwrap();
        assert!(second.for_session("s").is_err(), "one deploy per session, on either server");
        drop(first);
        assert!(other.claim().is_some(), "a slot freed on one is free on the other");
        second.for_session("s").unwrap();
    }

    // The deploy's stop follows whichever of its sources goes first, and
    // stops following once the deploy has returned.
    // What a deploy waits on before it runs — its identity, fetched over the
    // network — gives way to a stop, and to one already asked for at once.
    #[tokio::test]
    async fn a_wait_before_the_deploy_gives_way_to_a_stop() {
        let stop = CancellationToken::new();
        assert_eq!(until(&stop, async { 1 }).await, Some(1));
        let (stopper, waiting) = (stop.clone(), until(&stop, std::future::pending::<u8>()));
        let (out, ()) = tokio::join!(waiting, async move { stopper.cancel() });
        assert_eq!(out, None);
        assert_eq!(until(&stop, async { 1 }).await, None, "a stop already asked for comes first");
    }

    // A deploy stopped while its bundle was still being read is counted as
    // interrupted, like one stopped mid-run: only a request or bundle that
    // was itself refused is a rejection.
    #[test]
    fn a_stop_is_counted_as_an_interruption_whenever_it_comes() {
        let stopped_early = RequestError::interrupted();
        assert_eq!(how_it_ended(Err(&stopped_early)), Ended::Interrupted);
        let bad_bundle = RequestError("the archive carries no icp.yaml".into());
        assert_eq!(how_it_ended(Err(&bad_bundle)), Ended::Rejected);
        // What the server could not do is not held against the request.
        let no_room = RequestError::server_fault("cannot create a scratch directory: no space");
        assert_eq!(how_it_ended(Err(&no_room)), Ended::SetupFailed);
        assert_eq!(how_it_ended(Ok(Status::Interrupted)), Ended::Interrupted);
        assert_eq!(how_it_ended(Ok(Status::Failed)), Ended::Failed);
        assert_eq!(how_it_ended(Ok(Status::Deployed)), Ended::Succeeded);
        assert_eq!(how_it_ended(Ok(Status::NothingToDeploy)), Ended::Succeeded);
    }

    /// Counts what it is told.
    #[derive(Default)]
    struct Tally(Mutex<Vec<String>>);

    impl DeployObserver for Tally {
        fn refused(&self, why: Refused) {
            self.0.lock().unwrap().push(format!("refused:{}", why.as_str()));
        }
        fn ended(&self, how: Ended, _lasted: std::time::Duration) {
            self.0.lock().unwrap().push(format!("ended:{}", how.as_str()));
        }
    }

    // A deploy call that is dropped while it holds a slot — the transport
    // giving it up mid-run — is still counted, as interrupted: its slot goes
    // back, and it must not go missing from what the server ran. One that
    // returns is counted as what it returned, once.
    #[test]
    fn a_deploy_dropped_mid_run_is_counted_as_interrupted() {
        let tally = Arc::new(Tally::default());
        let tools = tools().observed_by(tally.clone());
        let telling =
            |told| Telling { tools: &tools, held_since: Instant::now(), told: Told::Ended(told) };
        // Dropped as it was made: the call never set what became of it.
        drop(telling(Ended::Interrupted));
        // Returned: set, then dropped.
        let mut returned = telling(Ended::Interrupted);
        returned.told = Told::Ended(Ended::Succeeded);
        drop(returned);
        let mut refused = telling(Ended::Interrupted);
        refused.told = Told::Refused(Refused::SessionBusy);
        drop(refused);
        let seen = tally.0.lock().unwrap().clone();
        assert_eq!(seen, ["ended:interrupted", "ended:succeeded", "refused:session_busy"]);
    }

    #[tokio::test]
    async fn a_server_can_wait_for_its_deploys_to_end() {
        let slots = DeploySlots::new(2);
        let tools = tools().with_slots(slots.clone());
        slots.idle().await;
        let running = tools.claim().unwrap();
        let other = tools.claim().unwrap();
        assert_eq!(slots.running(), 2);
        let waiting = slots.idle();
        tokio::pin!(waiting);
        let timed = tokio::time::timeout(std::time::Duration::from_millis(20), &mut waiting);
        assert!(timed.await.is_err(), "deploys are still running");
        // The count follows the deploys as they end, wait or no wait: one
        // gone is one fewer running, not a server that looks full.
        drop(other);
        assert_eq!(slots.running(), 1);
        let timed = tokio::time::timeout(std::time::Duration::from_millis(20), &mut waiting);
        assert!(timed.await.is_err(), "one is still running");
        assert_eq!(slots.running(), 1, "the wait holds no slot of its own");
        assert!(tools.claim().is_some(), "nor keeps one from being taken");
        drop(running);
        waiting.await;
        assert_eq!(slots.running(), 0);
    }

    // A deploy's progress goes under the progress token its request carried,
    // whatever log level the client asked for; without a token it falls back
    // on log messages at `info`, which a client that asks for a higher
    // level only is not sent. The level is read for each line: one set while
    // the deploy runs holds for the lines it has yet to send.
    #[test]
    #[allow(deprecated)]
    fn progress_falls_back_on_log_messages_the_client_takes() {
        use rmcp::model::NumberOrString;
        use std::sync::atomic::{AtomicBool, Ordering};
        let token = ProgressToken(NumberOrString::Number(7));
        let wanted = LogMessages(Arc::new(AtomicBool::new(true)));
        // A handler that says nothing of the level: the messages are sent.
        assert_eq!(Channel::of(None, None), Channel::Log);
        assert_eq!(Channel::of(Some(&token), None), Channel::Progress(&token));

        assert_eq!(Channel::of(None, Some(&wanted)), Channel::Log);
        assert_eq!(Channel::of(Some(&token), Some(&wanted)), Channel::Progress(&token));
        // The level is raised mid-deploy, on the handler's own flag...
        let handlers = wanted.clone();
        handlers.0.store(false, Ordering::Relaxed);
        assert_eq!(Channel::of(None, Some(&wanted)), Channel::Nowhere);
        assert_eq!(Channel::of(Some(&token), Some(&wanted)), Channel::Progress(&token));
        // ...and lowered again.
        handlers.0.store(true, Ordering::Relaxed);
        assert_eq!(Channel::of(None, Some(&wanted)), Channel::Log);

        // `info` messages are wanted from `debug` or `info` up, and from no
        // level above.
        use LoggingLevel::*;
        for (level, wanted) in [
            (Debug, true),
            (Info, true),
            (Notice, false),
            (Warning, false),
            (Error, false),
            (Critical, false),
            (Alert, false),
            (Emergency, false),
        ] {
            assert_eq!(wants_info(level), wanted, "{level:?}");
        }
    }

    // A deploy that has ended answers, and gives its slot back, whether or
    // not its client reads the progress it is sent: the lines left are
    // waited for only until a stop, and only so long without one.
    #[tokio::test(start_paused = true)]
    async fn a_finished_deploy_does_not_wait_on_progress_nobody_reads() {
        let unread = || tokio::spawn(std::future::pending::<()>());
        let running = CancellationToken::new();
        assert!(delivered(tokio::spawn(async {}), &running).await, "read, it is delivered");

        // Never read, and the deploy stopped: not waited for at all.
        let stopped = CancellationToken::new();
        stopped.cancel();
        let forwarder = unread();
        let aborted = forwarder.abort_handle();
        let started = tokio::time::Instant::now();
        assert!(!delivered(forwarder, &stopped).await);
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
        tokio::task::yield_now().await;
        assert!(aborted.is_finished(), "a forwarder given up on is aborted");

        // Never read, and nothing stopping the deploy: so long, and no more.
        let started = tokio::time::Instant::now();
        assert!(!delivered(unread(), &running).await);
        assert_eq!(started.elapsed(), FORWARD_GRACE);
    }

    #[tokio::test]
    async fn a_deploy_is_stopped_by_any_of_its_sources_until_it_returns() {
        let (gone, stopping) = (CancellationToken::new(), CancellationToken::new());
        let stop = CancellationToken::new();
        let link = link_stops([gone.clone(), stopping.clone()].into_iter(), &stop);
        tokio::task::yield_now().await;
        assert!(!stop.is_cancelled());
        stopping.cancel();
        stop.cancelled().await;
        drop(link);

        let (gone, stop) = (CancellationToken::new(), CancellationToken::new());
        let link = link_stops(std::iter::once(gone.clone()), &stop);
        drop(link);
        tokio::task::yield_now().await;
        gone.cancel();
        tokio::task::yield_now().await;
        assert!(!stop.is_cancelled(), "a returned deploy's stop is left alone");
    }

    // A relative deploy directory (a server started with a relative state
    // directory) is resolved when it is given, so a deploy's working
    // directory, and the paths it hands the library, are absolute.
    #[cfg(unix)]
    #[test]
    fn a_relative_deploy_directory_is_made_absolute() {
        // A directory of this test's own, made in the working directory and
        // removed with the guard: nothing that was already there is touched.
        let own = tempfile::Builder::new().prefix("relative-deploys-").tempdir_in(".").unwrap();
        let relative = std::path::Path::new(own.path().file_name().unwrap()).join("deploys");
        assert!(relative.is_relative(), "{}", relative.display());
        let tools = tools().deploys_in(&relative).unwrap();
        let dir = tools.deploys_dir.clone().unwrap();
        assert!(dir.is_absolute(), "{dir}");
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(dir.as_std_path(), cwd.join(&relative));
        assert!(dir.is_dir(), "made now, not on first use");
    }

    #[test]
    fn the_request_takes_the_defaults_and_parses_the_ids() {
        let request = by_path(serde_json::json!({
            "bundle_path": "/tmp/b.tar.gz",
            "environment": " ic ",
            "canister_ids": { "backend": "aaaaa-aa" },
            "mode": "Upgrade"
        }))
        .unwrap();
        assert_eq!(request.environment, "ic");
        assert_eq!(request.mode, "upgrade");
        assert_eq!(request.cycles, u128::from(DEFAULT_CYCLES));
        assert_eq!(request.canister_ids["backend"], Principal::management_canister());
        assert!(request.subnet.is_none());
        assert!(!request.no_create && !request.skip_candid_check);
        assert!(matches!(request.bundle, BundleSource::Path(ref p) if p == "/tmp/b.tar.gz"));
    }

    // The path is what the tool reads, so it is held to what the skill
    // teaches before any I/O: trimmed, present, absolute.
    #[test]
    fn a_bundle_path_is_trimmed_and_must_be_absolute() {
        let request =
            by_path(serde_json::json!({ "bundle_path": "  /b.tar.gz ", "environment": "ic" }))
                .unwrap();
        assert!(matches!(request.bundle, BundleSource::Path(ref p) if p == "/b.tar.gz"));
        for (path, needle) in [("relative/b.tar.gz", "absolute"), ("  ", "empty")] {
            let e = by_path(serde_json::json!({ "bundle_path": path, "environment": "ic" }))
                .unwrap_err();
            assert!(e.contains(needle), "{path:?}: {e}");
        }
    }

    #[test]
    fn bad_modes_ids_and_subnets_are_named_in_the_rejection() {
        let e = by_path(serde_json::json!({
            "bundle_path": "/b", "environment": "ic", "mode": "yolo"
        }))
        .unwrap_err();
        assert!(e.contains("mode") && e.contains("yolo"), "{e}");
        let e = by_path(serde_json::json!({
            "bundle_path": "/b", "environment": "ic", "canister_ids": { "backend": "nope" }
        }))
        .unwrap_err();
        assert!(e.contains("canister_ids[\"backend\"] is not a valid principal"), "{e}");
        let e = by_path(serde_json::json!({
            "bundle_path": "/b", "environment": "ic", "subnet": "nope"
        }))
        .unwrap_err();
        assert!(e.contains("subnet"), "{e}");
        let e =
            by_path(serde_json::json!({ "bundle_path": "/b", "environment": " " })).unwrap_err();
        assert!(e.contains("environment"), "{e}");
        // An upload's deploy is held to the same, before the upload is taken.
        let e = by_upload(serde_json::json!({
            "bundle_upload": "abc", "environment": "ic", "mode": "yolo"
        }))
        .unwrap_err();
        assert!(e.contains("mode") && e.contains("yolo"), "{e}");
    }

    // The text a client without structured-output support reads carries the
    // same facts: the status, the mapping to pass back, and the log.
    #[test]
    fn the_human_text_carries_the_mapping_and_the_log() {
        let outcome = DeployOutcome {
            status: Status::Failed,
            environment: "ic".into(),
            network: "ic".into(),
            canisters: vec!["backend".into(), "frontend".into()],
            created: vec![("backend".into(), Principal::management_canister())],
            canister_ids: [("backend".to_string(), Principal::management_canister())].into(),
            error: Some("install failed".into()),
            log: vec!["Creating canisters: ok".into()],
        };
        let output = DeployBundleOutput::from_outcome(&outcome);
        assert_eq!(output.status, "failed");
        assert_eq!(output.created[0].canister_id, "aaaaa-aa");
        let text = output.human();
        assert!(text.contains("FAILED: install failed"), "{text}");
        assert!(text.contains("- backend: aaaaa-aa"), "{text}");
        assert!(text.contains("Creating canisters: ok"), "{text}");
        let result = err_structured(text, &output);
        assert_eq!(result.is_error, Some(true));
        assert_eq!(result.structured_content.unwrap()["canister_ids"]["backend"], "aaaaa-aa");
    }
}
