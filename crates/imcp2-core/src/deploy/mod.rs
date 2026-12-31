//! The deploy tools — the `icp_deploy` MCP tool: deploy an icp project
//! bundle to the Internet Computer as the user, through the icp CLI's own
//! project library (`icp-project`, the code behind `icp deploy`).
//!
//! The tool takes a bundle (the `.tar.gz` that `icp project bundle` writes),
//! the name of an environment the bundle declares, and optionally the canister
//! ids an earlier deploy produced; it answers with the deploy's status and the
//! resulting canister-id mapping, or, while the deploy still runs, with how
//! far it has got. Canisters the mapping does not name are
//! created (funded from the user's cycles-ledger balance), the rest are
//! upgraded in place; every phase of `icp deploy` runs — including the sync
//! steps that upload a frontend canister's assets.
//!
//! Calls are signed as the user's default Internet Identity account at the
//! origin the deploy's target calls for, which `icp identity link web`
//! links an `icp` identity to as well: [`CONSOLE_ORIGIN`] for a deploy
//! landing on a Cloud Engine (`--auth https://opencloud.org`), and
//! [`CLI_ORIGIN`] for one landing on the public Internet Computer (no
//! `--auth`). A deploy lands wholly in one or the other, or is refused:
//! [`destination`] has that rule. When the CLI's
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
//! outcome is assembled, so a deploy cut off with its process leaves the ids
//! it created on disk.
//!
//! **A deploy is not its call's.** The clients this is served to give a tool
//! call a minute or so, and a deploy of any size lasts longer; a deploy that
//! died with its call could not be finished, and one whose call timed out
//! told its caller nothing of what it had created. So the call that asks for
//! a deploy begins a job ([`jobs`]), which runs on the server's own time to
//! the deploy's end, and *follows* it: for a bounded while
//! ([`IcDeployTools::answering_within`]) it passes on each phase as it
//! completes, then answers with the result if the deploy has ended and with
//! `in_progress` and the canisters created so far if not. A job is named by
//! the session and every argument of the call, so the same call made again
//! follows the same deploy, or reads its result again once it has ended, and
//! begins nothing: the call can be repeated as often as a client likes.
//! Another deploy of the same bundle with nothing changed is told from the
//! first by its `attempt`.
//!
//! What interrupts a deploy is the server: it is stopping
//! ([`IcDeployTools::stopped_by`]), or the deploy has passed the time one is
//! given ([`IcDeployTools::lasting_at_most`]). Interrupted, it ends with
//! every canister it had created. A call being cancelled, or its client
//! going away ([`ClientGone`]), ends that call's following and nothing else.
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
mod destination;
mod host;
mod identity;
mod jobs;
mod observe;
mod run;
mod server;
mod uploads;

use destination::{Destination, Target};
pub use host::{
    occupies, AllowedPlugins, BundleLimits, PluginLimits, BLOCK_BYTES, ENTRY_BYTES, KNOWN_PLUGINS,
};
use identity::RefreshingIdentity;
use jobs::{Began, Claim, Confirmed};
pub use jobs::{
    Claimed, FoundRecord, FoundRecords, Jobs, Lease, LeaseOp, NotPublished, ShareTiming, Shared,
    SharedRecord, StoredRecord, Takeover, WeakJobs, CUT_OFF, DEFAULT_ANSWER_WITHIN,
    DEFAULT_MAX_DURATION, JOB_RECORD_TTL, MAX_ATTEMPTS, MAX_JOBS_PER_OWNER, SHARED_RECORD_BYTES,
    USED_UP_FOR,
};
use jobs::{Found, Job, JobEnd, JobKey, JobView};
pub use observe::{Claiming, DeployObserver, Ended, Refused};
pub use run::{
    deploy_bundle, may_have_created_unlisted, prune_abandoned_deploys, remove_old_deploy_records,
    BundleSource, DeployOutcome, DeployRequest, RequestError, Status, Watch, STOP_GRACE,
};
pub use server::WithDeploy;
pub use uploads::{
    upload_key, Admitted, CopyView, HandBack, Held, HolderMessage, HolderState, NamedHolders,
    ReceiveError, Received, TakeError, TakenUpload, UploadEvents, Uploads,
    DEFAULT_MAX_EXTRACTED_BYTES, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_STORED_BUNDLES, HANDED_BACK,
    HANDED_BACK_BARE, MAX_DEPLOYS_PER_UPLOAD, PENDING_COPY_TTL, TICKET_HEADER, TICKET_TTL,
    UPLOAD_IDLE, UPLOAD_TIME, UPLOAD_TTL,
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
/// request parts). A call stops following its deploy when it fires, since
/// nobody would read the answer; the deploy, which is not the call's, runs
/// on.
#[derive(Clone, Debug)]
pub struct ClientGone(pub CancellationToken);

/// A transport's word of when a call is to be answered by, where the call's
/// time began before it reached the tool: a server that routes calls between
/// its nodes spends some of it finding where the call goes, and that is the
/// call's time too. Left in the HTTP request's extensions, as [`ClientGone`]
/// is. Without it, and never later than it, a call has
/// [`IcDeployTools::answers_within`] from when the tool takes it.
#[derive(Clone, Copy, Debug)]
pub struct AnswerBy(pub tokio::time::Instant);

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
    /// on engine subnets signs as the user's UNNAMED account at the Open Cloud
    /// console — normally the one they own the engine with, and where they own
    /// it with a named account there instead, that unnamed principal has to be
    /// enrolled as a developer; a console default naming an account is refused
    /// rather than signed as. One landing wholly off every engine signs as
    /// their `cli.id.ai` identity. That is judged on this subnet AND on where each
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
    /// Which attempt at this deploy the call is: 1 (the default) to 5. A call
    /// repeated with the same arguments is the SAME deploy: it follows the
    /// one already begun, or returns its result again, and starts nothing
    /// new. To deploy again with nothing else changed (a failure that created
    /// no canister, once its cause is fixed), pass the next number. A changed
    /// argument, such as the `canister_ids` a failed deploy returned, already
    /// makes a new deploy and needs no new number.
    #[serde(default)]
    pub attempt: Option<u32>,
}

fn default_mode() -> String {
    "auto".into()
}

/// A canister created by the deploy.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreatedCanister {
    pub name: String,
    pub canister_id: String,
}

/// Structured result of `icp_deploy`.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeployBundleOutput {
    /// `in_progress` (the deploy is still running: `created`, `canister_ids`
    /// and `log` hold what there is so far, and the same call made again
    /// follows it), `deployed`, `failed` (see `error`; `created` and
    /// `canister_ids` hold what landed before the failure), `interrupted`
    /// (the server stopped the deploy; likewise), or `nothing_to_deploy` (the
    /// environment lists no canisters). Every status but `in_progress` is
    /// final: the same call made again returns the same result.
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
    /// Which attempt this deploy is (the `attempt` argument; 1 unless given).
    #[serde(default = "first_attempt")]
    pub attempt: u32,
    /// How long the deploy has run, or ran, in seconds.
    #[serde(default)]
    pub elapsed_secs: u64,
    /// What to do next, when there is something to do: how to follow a
    /// deploy in progress, or how to deploy again after one that did not
    /// finish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

fn first_attempt() -> u32 {
    1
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
            attempt: 1,
            elapsed_secs: 0,
            next: None,
        }
    }

    /// A deploy still running, as `view` has it.
    fn in_progress(view: &JobView) -> Self {
        Self {
            status: IN_PROGRESS.into(),
            environment: view.environment.clone(),
            // Known once the deploy has ended: the bundle is still being read.
            network: String::new(),
            canisters: Vec::new(),
            created: created_since(&view.given, &view.ids),
            canister_ids: view.ids.clone(),
            error: None,
            log: view.log.clone(),
            attempt: view.attempt,
            elapsed_secs: view.elapsed.as_secs(),
            next: Some(FOLLOW.into()),
        }
    }

    /// The human-readable rendering: one summary line, the mapping, the log.
    fn human(&self) -> String {
        let mut text = match self.status.as_str() {
            IN_PROGRESS => format!(
                "Deploying environment '{}' is IN PROGRESS ({} s so far, {} canister(s) created \
                 so far). Nothing has failed.",
                self.environment,
                self.elapsed_secs,
                self.created.len()
            ),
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
        if let Some(next) = &self.next {
            text.push_str("\n\nNext: ");
            text.push_str(next);
        }
        if !self.canister_ids.is_empty() {
            text.push_str(if self.status == IN_PROGRESS {
                "\n\nCanister ids so far (not final: more may be created):"
            } else {
                "\n\nCanister ids (pass these back as `canister_ids` to upgrade):"
            });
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

/// The status of a deploy that is still running.
pub const IN_PROGRESS: &str = "in_progress";

/// What a caller does about a deploy in progress.
const FOLLOW: &str = "call icp_deploy again with EXACTLY the same arguments to follow this \
    deploy; it returns the final result once the deploy has ended. Do not upload the bundle \
    again, change `canister_ids` or pass another `attempt` meanwhile: any of those asks for a \
    second deploy, which is refused while this one runs. Do not write `canister_ids` to the \
    project yet.";

/// The canisters in `ids` that `given` did not name with that id: what a
/// deploy has created so far.
fn created_since(
    given: &BTreeMap<String, String>,
    ids: &BTreeMap<String, String>,
) -> Vec<CreatedCanister> {
    ids.iter()
        .filter(|(name, id)| given.get(*name) != Some(*id))
        .map(|(name, id)| CreatedCanister { name: name.clone(), canister_id: id.clone() })
        .collect()
}

/// A principal as its text, however the caller spelled it; what is not one
/// stays as given (and is refused when the deploy reads it).
fn normal_principal(text: &str) -> String {
    let text = text.trim();
    Principal::from_text(text).map(|p| p.to_text()).unwrap_or_else(|_| text.to_string())
}

/// The `attempt` the call names: 1 unless given, and at most [`MAX_ATTEMPTS`].
fn attempt_of(args: &DeployBundleArgs) -> Result<u32, String> {
    match args.attempt {
        None => Ok(1),
        Some(n) if (1..=MAX_ATTEMPTS).contains(&n) => Ok(n),
        Some(n) => Err(format!(
            "attempt must be between 1 and {MAX_ATTEMPTS}, got {n}: the same deploy is tried \
             {MAX_ATTEMPTS} times at the most. Find what keeps failing in the results so far \
             before going on; a bundle built again (`icp project bundle`) starts from attempt 1"
        )),
    }
}

/// The ids the call passes in, each as its text.
fn given_ids(args: &DeployBundleArgs) -> BTreeMap<String, String> {
    args.canister_ids
        .iter()
        .flatten()
        .map(|(name, id)| (name.clone(), normal_principal(id)))
        .collect()
}

/// The bundle `args` name, as this server names it: an upload by its key
/// (what its id comes to, whichever nodes the id says hold it), or a path.
/// What a call is told that names an upload this server does not hold for
/// its session, or one a deploy has used up.
fn no_such_upload(bundle: &str) -> String {
    format!(
        "no upload '{bundle}' for this session: it may have expired ({} minutes after the upload, \
         or after the last deploy of it), been used up (by a deploy that succeeded, or by its \
         {MAX_DEPLOYS_PER_UPLOAD}th deploy) or been replaced by a newer upload; call {UPLOAD_TOOL} \
         and upload the archive again",
        UPLOAD_TTL.as_secs() / 60
    )
}

fn bundle_of(args: &DeployBundleArgs, uploads: bool) -> String {
    if uploads {
        upload_key(args.bundle_upload.as_deref().unwrap_or_default().trim()).to_string()
    } else {
        args.bundle_path.as_deref().unwrap_or_default().trim().to_string()
    }
}

/// What `args` ask for, whoever asks ([`jobs::asked`]): every argument, as
/// the deploy would read it, so that two spellings of one call are one
/// deploy. A bundle named by path is also told by its file's size and time
/// of writing: built again, it is another deploy.
fn asked(args: &DeployBundleArgs, attempt: u32, uploads: bool) -> String {
    let bundle = bundle_of(args, uploads);
    let written = if uploads {
        String::new()
    } else {
        std::fs::metadata(&bundle)
            .map(|meta| {
                let at = meta
                    .modified()
                    .ok()
                    .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|at| at.as_nanos())
                    .unwrap_or_default();
                format!("{}:{at}", meta.len())
            })
            .unwrap_or_default()
    };
    let ids = serde_json::to_string(&given_ids(args)).unwrap_or_default();
    jobs::asked(&[
        ("bundle", &bundle),
        ("written", &written),
        ("environment", args.environment.trim()),
        ("canister_ids", &ids),
        ("mode", &args.mode.trim().to_ascii_lowercase()),
        ("cycles", &args.cycles.unwrap_or(DEFAULT_CYCLES).to_string()),
        ("subnet", &args.subnet.as_deref().map(normal_principal).unwrap_or_default()),
        ("no_create", &args.no_create.to_string()),
        ("skip_candid_check", &args.skip_candid_check.to_string()),
        ("attempt", &attempt.to_string()),
    ])
}

/// What names the deploy asked for with `asked` by whoever deploys as
/// `principal`, under whatever session.
fn alias_of(principal: &Principal, asked: &str) -> JobKey {
    JobKey::new(&format!("principal:{}", principal.to_text()), asked)
}

/// What a call is told whose time ran out, or that ended, before the
/// servers that share their deploys said whether this one was begun.
const WHERE_IT_RUNS: &str = "whether this deploy was already begun on another server of this \
    deployment could not be established in time. Nothing was begun. Call icp_deploy again with \
    the same arguments; do not upload again";

/// What a call is told when this server holds no such upload and could not
/// find out whether the deploy was begun elsewhere.
const NOT_KNOWN_ELSEWHERE: &str = "this server does not hold the upload, and could not find out \
    from the servers it shares deploys with whether this deploy was already begun on one of \
    them. Nothing was deployed. Call icp_deploy again with the same arguments in a minute, and \
    do not upload again before it has answered";

/// What a call is told when who is asking could not be established in the
/// time a call has, for a deploy that may be theirs.
const WHO_IS_ASKING: &str = "a deploy asked for with these arguments is known to this server, \
    and whether it is yours could not be established in time. Nothing was begun. Call \
    icp_deploy again with the same arguments; do not upload again";

/// Where a call's deploy lands, as far as its arguments say: what
/// [`deploy_destination`] asks the Internet Computer about, and so what the
/// identity the deploy signs with follows from.
struct Lands {
    no_create: bool,
    subnet: Option<Principal>,
    canister_ids: BTreeMap<String, Principal>,
}

impl Lands {
    /// Read out of `args`, refusing a canister id or a subnet that is no
    /// principal.
    fn of(args: &DeployBundleArgs) -> Result<Self, String> {
        let mut canister_ids = BTreeMap::new();
        for (name, id) in args.canister_ids.iter().flatten() {
            let principal = Principal::from_text(id.trim())
                .map_err(|e| format!("canister_ids[\"{name}\"] is not a valid principal: {e}"))?;
            canister_ids.insert(name.clone(), principal);
        }
        let subnet = match &args.subnet {
            Some(s) => Some(
                Principal::from_text(s.trim())
                    .map_err(|e| format!("subnet is not a principal: {e}"))?,
            ),
            None => None,
        };
        Ok(Self { no_create: args.no_create, subnet, canister_ids })
    }
}

/// What names the deploy `session` asks for with `asked`.
fn job_key(session: &str, asked: &str) -> JobKey {
    JobKey::new(&format!("session:{session}"), asked)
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
    // Read before the arguments are taken apart, said in its turn below.
    let lands = Lands::of(&args);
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
    let Lands { no_create, subnet, canister_ids } = lands?;
    let cycles = u128::from(args.cycles.unwrap_or(DEFAULT_CYCLES));
    let skip_candid_check = args.skip_candid_check;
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
    /// The deploys begun, each by what was asked; see [`Self::with_jobs`].
    jobs: Jobs,
    /// How long a call follows its deploy; see [`Self::answering_within`].
    answer_within: std::time::Duration,
    /// How long a deploy may last; see [`Self::lasting_at_most`].
    max_duration: std::time::Duration,
    /// The identity every deploy signs as, in place of the session's own:
    /// for a test that runs a deploy with no Internet Identity to ask.
    #[cfg(test)]
    signing_as: Option<Arc<dyn ic_agent::Identity>>,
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

    /// Whether the session `sid` has a deploy running.
    fn has_session(&self, sid: &str) -> bool {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).contains(sid)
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
    #[cfg(test)]
    fn for_session(&mut self, sid: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if !sessions.insert(sid.to_string()) {
            return Err(SESSION_BUSY.into());
        }
        self.session = Some(sid.to_string());
        Ok(())
    }

    /// Give the session back its one deploy, keeping the slot: for a deploy
    /// that has ended and has only its own tidying left.
    fn release_session(&mut self) {
        if let Some(sid) = self.session.take() {
            self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
    }
}

/// What a session is told when it asks for a deploy while another of its
/// own runs.
/// What a call is told whose deploy another node of this server began and
/// still runs: nothing was begun, and the same call follows it.
const RUNS_ELSEWHERE: &str = "this deploy was begun by an earlier call and is running on another \
    server of this deployment; nothing new was begun. Call icp_deploy again with EXACTLY the same \
    arguments to follow it, and do not upload again";

/// What a call is told whose deploy another node began and no longer gives a
/// sign of, when it is the claim that finds this: nothing was begun, and the
/// same call reads what that deploy had come to.
const STALLED_ELSEWHERE: &str = "this deploy was begun by an earlier call on another server of \
    this deployment, which has given no sign of it since; nothing new was begun. Call icp_deploy \
    again with EXACTLY the same arguments to read what that deploy had come to, and do not \
    upload or deploy again before it has answered";

/// What a job comes to here that stands for a deploy begun before, on
/// another node or by an earlier process of this one: that deploy's result
/// where it has one, and otherwise the word to make the same call again.
fn began_elsewhere(began: Began) -> JobEnd {
    match began {
        Began::Ended(end) | Began::CutOff(end) => end,
        Began::Running { .. } => JobEnd::Refused(RUNS_ELSEWHERE.into()),
        Began::Stalled { .. } => JobEnd::Refused(STALLED_ELSEWHERE.into()),
        Began::Elsewhere { .. } => JobEnd::Refused(RESULT_ELSEWHERE.into()),
    }
}

/// Where a call for a deploy that another node began is answered
/// ([`IcDeployTools::runs_on`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunsOn {
    /// On that node: it follows the deploy as it goes, or holds a result too
    /// large to share. Should it not be reachable, the call is answered from
    /// the record.
    Node(String),
    /// From the record, by the node the call came to: no node is named for
    /// the deploy, or the one that is has gone silent.
    Record,
}

/// What a call is told whose deploy another node began, where the record the
/// nodes share is too small for its result: that node has it.
const RESULT_ELSEWHERE: &str = "this deploy was begun by an earlier call on another server of \
    this deployment, which holds its result and cannot be asked for it just now; nothing new was \
    begun. Call icp_deploy again with EXACTLY the same arguments in a minute, and do not upload \
    or deploy again until it has answered";

/// What a deploy is said to have ended in that its server stopped because it
/// could not renew the session's lease.
const LEASE_LOST: &str = "this server could no longer confirm, with the servers it shares \
    deploys with, that this deploy was the session's only one, and stopped it.";

const SESSION_BUSY: &str = "another deploy is already running for this session, asked for with \
    other arguments (another bundle, mapping or attempt); nothing new was begun. Call icp_deploy \
    with that deploy's exact arguments to follow it to its end, write the mapping it returns \
    into the project, and deploy again from that";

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
/// this origin is the principal that link gives the CLI — for the anchor's
/// UNNAMED account, which is the one the CLI asks for and the one a
/// delegation here resolves to unless the user has configured a different
/// default account for this origin. A deploy off an engine is not held to
/// it the way [`destination::Destination::accepts_account`] holds an engine
/// deploy: it creates nothing whose only controller it becomes, and the
/// user pays cycles for what it does create.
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
        // Through the same canonicalization a principal lookup applies to a
        // caller-supplied origin (`identities::target_origin`), so that a
        // staging console configured as `staging.example`, with a trailing
        // slash or with an upper-case scheme derives the principal the user
        // enrolled rather than a neighbouring one.
        Ok(value) if !value.trim().is_empty() => crate::identities::target_origin(value.trim()),
        _ => CONSOLE_ORIGIN.to_string(),
    }
}

/// Where the deploy lands, which is what its identity follows from.
///
/// One identity does the whole deploy, and it has to do two things: create
/// on the subnet the deploy creates on, and `install_code` on every canister
/// already in the mapping. This asks the Internet Computer where each of
/// those places is and hands the answers to [`destination`], which holds
/// the rules — a bundle belongs to one Cloud Engine or to the public
/// Internet Computer — and the refusals when they are not met. The rules
/// live there and only there, so that this cannot drift from them.
///
/// What is decided here is which questions to ask. An ordinary first deploy
/// to the Internet Computer, with no subnet and nothing mapped, asks none.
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
async fn deploy_destination(
    no_create: bool,
    subnet: Option<Principal>,
    canister_ids: &BTreeMap<String, Principal>,
) -> Result<Destination, String> {
    if subnet.is_none() && canister_ids.is_empty() {
        return Ok(Destination::PublicIc);
    }
    let agent = run::mainnet_agent(Arc::new(ic_agent::identity::AnonymousIdentity))?;
    let mut targets = Vec::new();
    if let Some(subnet) = subnet {
        targets.push(Target::creating(subnet, is_engine_subnet(&agent, subnet).await?)?);
    }
    for (name, canister) in canister_ids {
        let on = agent
            .get_subnet_by_canister(canister)
            .await
            .map_err(|e| format!("cannot tell which subnet '{name}' ({canister}) is on: {e}"))?;
        // An unreported type is tolerable here only when nothing can be
        // created: `Target::existing` has why, and `no_create` is the only
        // thing that rules creation out before the bundle is unpacked.
        let engine = is_engine_subnet(&agent, on.id()).await?;
        targets.push(Target::existing(name, *canister, on.id(), engine, !no_create)?);
    }
    let destination = Destination::of(&targets)?;
    tracing::info!(%destination, "deploy destination");
    Ok(destination)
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
            jobs: Jobs::new(),
            answer_within: DEFAULT_ANSWER_WITHIN,
            max_duration: DEFAULT_MAX_DURATION,
            #[cfg(test)]
            signing_as: None,
        }
    }

    /// Keep the deploys this server begins in `jobs`, which other servers of
    /// the process may hold too (a call is then answered for its deploy
    /// whichever of them it comes to), and which may write them to disk
    /// ([`Jobs::kept_in`]) for a restarted server to answer from. Without
    /// this the server remembers its deploys for as long as it lives.
    pub fn with_jobs(mut self, jobs: Jobs) -> Self {
        self.jobs = jobs;
        if self.uploads.is_some() {
            self.jobs.of_uploads();
        }
        self
    }

    /// The deploys this server has begun.
    pub fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    /// Answer each deploy call within `within` of its arrival, with the
    /// deploy's result if it has ended by then and with how far it has got
    /// if not ([`DEFAULT_ANSWER_WITHIN`] unless set). The deploy itself is
    /// not held to this: it goes on, and the call made again follows it.
    pub fn answering_within(mut self, within: std::time::Duration) -> Self {
        self.answer_within = within;
        self
    }

    /// Interrupt a deploy that has lasted `most` ([`DEFAULT_MAX_DURATION`]
    /// unless set): it stops at its next step and ends as `interrupted`, with
    /// every canister it had created. No call holds a deploy, so nothing else
    /// ends one that hangs, and it would hold its slot for ever.
    pub fn lasting_at_most(mut self, most: std::time::Duration) -> Self {
        self.max_duration = most;
        self
    }

    /// Whether `session` has begun the deploy `arguments` (an `icp_deploy`
    /// call's) ask for, running or ended: the call is then answered here,
    /// from what this server knows of that deploy, wherever the bundle is
    /// now. For a server that routes deploy calls between nodes.
    ///
    /// Also when a deploy asked for with these very arguments is known under
    /// another session: it may be the same user's, come back under a new
    /// session, which only the tool can tell, once it has the caller's
    /// identity ([`Jobs::claim_alias`]). Answered here, such a call is told
    /// the result if it is theirs, and that there is no such upload if it is
    /// not: it begins nothing either way, an upload being its session's
    /// alone.
    pub fn follows(&self, session: &str, arguments: &serde_json::Value) -> bool {
        let Ok(args) = serde_json::from_value::<DeployBundleArgs>(arguments.clone()) else {
            return false;
        };
        let Ok(attempt) = attempt_of(&args) else { return false };
        let asked = asked(&args, attempt, self.has_uploads());
        self.jobs.get(&job_key(session, &asked)).is_some() || self.jobs.knows_asked(&asked)
    }

    /// What names the deploy `arguments` (an `icp_deploy` call's) ask for
    /// when `session` makes the call: a digest of both, the same on every
    /// server that is asked, and from which neither can be read back. `None`
    /// for arguments that are no deploy call's.
    pub fn names(&self, session: &str, arguments: &serde_json::Value) -> Option<String> {
        let args = serde_json::from_value::<DeployBundleArgs>(arguments.clone()).ok()?;
        let attempt = attempt_of(&args).ok()?;
        let asked = asked(&args, attempt, self.has_uploads());
        Some(job_key(session, &asked).as_str().to_string())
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
        // What the deploys kept name are uploads from here on, each used up
        // by a deploy of it that succeeds.
        self.jobs.of_uploads();
        self
    }

    /// How long a call has to be answered in ([`Self::answering_within`]):
    /// for a server that spends some of that before the tool is reached, to
    /// say by when ([`AnswerBy`]).
    pub fn answers_within(&self) -> std::time::Duration {
        self.answer_within
    }

    /// Whether this server shares its deploys with other nodes
    /// ([`Jobs::shared_through`]): what a deploy came to may then be on
    /// record where this server knows nothing of it.
    pub fn shares_deploys(&self) -> bool {
        self.jobs.is_shared()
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

    /// Claim a slot for a deploy that is the session `sid`'s one deploy: in
    /// one step, so that of two calls of a session that come at once the
    /// second is refused for the first ([`Refused::SessionBusy`]) and never
    /// for the slot the first took ([`Refused::Busy`]). Told that the server
    /// is busy, it would make its call again later, from a mapping the first
    /// deploy has outdated by then.
    fn claim_for(&self, sid: &str) -> Result<DeployClaim, Refused> {
        let mut sessions = self.slots.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if sessions.contains(sid) {
            return Err(Refused::SessionBusy);
        }
        let mut claim = self.claim().ok_or(Refused::Busy)?;
        sessions.insert(sid.to_string());
        claim.session = Some(sid.to_string());
        Ok(claim)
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
        description = "Deploy an ICP app to the Internet Computer. The steps: (1) bundle the project in the user's environment with `icp project bundle --output <file>.tar.gz`; (2) upload that bundle via icp_deploy_upload; (3) call this tool, and while it answers `in_progress` call it again with EXACTLY the same arguments; (4) save the `canister_ids` the final answer returns, unchanged, into `.icp/data/mappings/<environment>.ids.json` file of the project. Skipping step 4 makes the next deploy create a new set of canisters instead of upgrading these. The deploy runs on the server, not inside the call: each call answers within about half a minute, with the final result if the deploy has ended and otherwise with status `in_progress` and what has been created so far. A deploy is identified by its arguments: the same call made again follows the same deploy or returns its result again, for as long as the server knows of that deploy (a day), and begins no second one. A call that timed out, was cancelled, lost its connection or errored without an answer did not stop the deploy and says nothing of how it went: make the same call again before anything else, and do not upload again or start over. This is not a guarantee against every failure: a server that crashed while it deployed may no longer answer for that deploy, and the same call may then run it again. Keep the `canister_ids` of every answer, `in_progress` ones included: if a later answer to the same call lists fewer of them, or a smaller `elapsed_secs`, the first run created canisters this answer does not list, so tell the user before deploying again. The final statuses are `deployed`, `failed`, `interrupted` and `nothing_to_deploy`, each with the resulting canister-id mapping and a log of each phase; on failure or interruption the mapping still holds every canister that was created, so write it back then too. To deploy again after a failure, fix its cause and call again: the updated `canister_ids` make it a new deploy, and if no argument changes pass `attempt` one higher (5 at the most). An upload stays usable for five minutes after a deploy that did not succeed, for 5 deploys in all, so deploying again needs no new upload; a deploy that succeeds uses it up. This tool deploys either to a Cloud Engine or to the Internet Computer mainnet. To deploy to a Cloud Engine, pass the engine's subnet id as `subnet`. To deploy to the mainnet, either omit `subnet` (with an empty mapping the protocol picks an application subnet; with a mapping, new canisters join the subnet of the mapped canister whose name sorts first, which is why omitting it does not move an app off an engine it is wholly on) or specify an ID of the subnet the user wants. If a mainnet deploy fails with NOT ENOUGH CYCLES, the error says what the funds needed are estimated at ($4 per canister still to be created, $5 at the least) and gives a CyclePay link, for the principal to fund and for that amount — above $100 the link preselects $100, the most CyclePay takes by card without a sign-in, and the error says so — where the user can buy cycles by card: relay both to the user as given and do not deploy again until they say they have paid. On a deploy that reached a Cloud Engine's operator that error should not appear, because the engine funds the canisters rather than the user: seeing it on a deploy meant for one almost always means `subnet` was missing or wrong and the deploy is about to create billed canisters on a public subnet, so check `subnet` before relaying the link. This server's canister tools reach only canisters an app declares at `/.well-known/ic-architecture`: a bundle that publishes no such manifest deploys, but its canisters cannot be read or called here afterwards unless another app of the user's declares them, so if they should be, follow `skill://service-discoverability` before bundling. Publishing that manifest accepts the ICP MCP App Operator Terms (https://internetcomputer.org/icp-mcp/app-operator-terms/) for the app. The resource `skill://deploy-with-mcp` has the full guide, including how to generate that manifest in a bundle and for a backend-only project.",
        annotations(title = "Deploy a project bundle", read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = true),
        output_schema = schema_for_output::<DeployBundleOutput>(),
    )]
    async fn icp_deploy(
        &self,
        Parameters(args): Parameters<DeployBundleArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        // Who is asking, and for what, names the deploy: it comes before
        // everything else, since a call for a deploy already begun is
        // answered whatever state the server is in.
        let rejected = |why: String| {
            self.told(Told::Ended(Ended::Rejected), Instant::now());
            Ok(err(why))
        };
        // One time for the whole call, whatever it spends it on: finding
        // whose deploy this is, and following it.
        let deadline = {
            let whole = tokio::time::Instant::now() + self.answer_within;
            let told = ctx
                .extensions
                .get::<http::request::Parts>()
                .and_then(|parts| parts.extensions.get::<AnswerBy>());
            told.map_or(whole, |by| by.0.min(whole))
        };
        // What has lapsed is forgotten before anything is looked up: a
        // result past its time answers no call, under whatever session.
        self.jobs.sweep();
        let Some(sid) = (self.session)(&ctx) else {
            return rejected("deploying a bundle needs an authenticated session".into());
        };
        let attempt = match attempt_of(&args) {
            Ok(attempt) => attempt,
            Err(why) => return rejected(why),
        };
        let asked = asked(&args, attempt, self.has_uploads());
        // A deploy asked for with these very arguments under another session
        // may be this user's own, come back after a new sign-in or a restart
        // of the server. It is looked for by the principal they deploy as
        // before anything is begun for the call: found, the call follows it
        // as any call of the first session would, and takes no slot, no
        // place in the registry and no upload, so a server that is full or
        // stopping still answers for it.
        //
        // Arguments that name no place a deploy could land (a canister id
        // that is no principal) are no deploy anybody ran: the call goes on
        // to be refused for them, as its first was.
        //
        // Established once for a session: its next calls for the deploy are
        // served from what was found, and wait on no identity.
        let own = job_key(&sid, &asked);
        let theirs = match self.jobs.get(&own) {
            Some(_) => None,
            None => self.jobs.found_before(&own),
        };
        if let Some(job) = theirs {
            return Ok(self.follow(&job, &ctx, deadline).await);
        }
        // A deploy this server does not know may be one another node of it
        // began, or one this node began before it lost its records. What the
        // nodes share says: a result is taken in, and found below like any
        // other; a deploy that runs elsewhere is followed from its record.
        // It is one replica's word, which can answer a call and begins
        // nothing: no record there means only that the call goes on, and the
        // claim settles whether a deploy begins.
        let mut unkept = None;
        if self.jobs.is_shared() && self.jobs.get(&own).is_none() {
            let wait = self.jobs.share_timing().wait;
            // And whether a deploy has used the upload up, which this node
            // may never have heard (it was down as another node deployed a
            // copy): kept by the look, so that the deploy below finds the
            // upload gone before it takes it.
            let upload = self.has_uploads().then(|| bundle_of(&args, true));
            let looking = self.jobs.find_shared_of(&own, Some(&asked), upload.as_deref());
            // Under the call's own time and its end too, as everything a
            // call waits on is. A look given up for its own bound (`wait`)
            // lets the call go on, and the claim says whether a deploy
            // begins. One the call's time or its end cut short begins
            // nothing: the caller is told to ask again. So is a call that
            // came with no time left, though its look was answered at once.
            let looking = tokio::time::timeout(wait, looking);
            let Some(found) = while_called(call_over(&ctx), deadline, looking).await else {
                return Ok(err(WHERE_IT_RUNS.into()));
            };
            let found = found.unwrap_or_default();
            unkept = found.unkept;
            match found.own {
                Some(
                    began @ (Began::Running { .. }
                    | Began::Stalled { .. }
                    | Began::Elsewhere { .. }),
                ) => return Ok(self.follow_elsewhere(&own, began, &ctx, deadline).await),
                // A result this server had no room to take in is answered
                // from the record, and nothing of it is kept here: the
                // same call reads the record again.
                Some(began @ (Began::Ended(_) | Began::CutOff(_)))
                    if self.jobs.get(&own).is_none() =>
                {
                    return Ok(self.follow_elsewhere(&own, began, &ctx, deadline).await);
                }
                _ => {}
            }
        }
        let lands = Lands::of(&args).ok();
        // The result of this very call under another session, which this
        // server had no room to keep: the caller's own if the alias its
        // record gives is the one their principal gives. It is answered
        // from the record then, and kept nowhere here. Anybody else's is
        // nothing of theirs, and the call goes on.
        if let (Some((alias, end)), Some(lands)) = (unkept, lands.as_ref()) {
            let asking = self.is_the_alias_of(&sid, &asked, lands, alias.as_deref());
            let theirs = while_called(call_over(&ctx), deadline, asking).await;
            match theirs {
                Some(Ok(true)) => return Ok(answer_with(end)),
                Some(Ok(false)) => {}
                Some(Err(why)) => return rejected(why),
                None => return Ok(err(WHO_IS_ASKING.into())),
            }
        }
        if let Some(lands) =
            lands.filter(|_| self.jobs.get(&own).is_none() && self.jobs.knows_asked(&asked))
        {
            // Ended with the call, however the transport says the call is
            // over: the waits here are on the network.
            let asking = self.begun_by_the_user_of(&sid, &asked, &lands);
            let theirs = while_called(call_over(&ctx), deadline, asking).await;
            match theirs {
                Some(Ok(Some(job))) => {
                    self.jobs.found_as(own, &job);
                    return Ok(self.follow(&job, &ctx, deadline).await);
                }
                Some(Ok(None)) => {}
                // Not told that there is no such deploy, which nobody has
                // established: a caller told so would upload and deploy
                // again, over what the first run created.
                Some(Err(why)) => return rejected(why),
                // The call's own end, or its time running out: said the same
                // way, and counted as no deploy's end, since none was
                // refused and the one asked after may well be running.
                None => return Ok(err(WHO_IS_ASKING.into())),
            }
        }
        let bundle = bundle_of(&args, self.has_uploads());
        let (environment, given) = (args.environment.trim(), given_ids(&args));
        let found = self.jobs.find_or_begin(
            job_key(&sid, &asked),
            &sid,
            &asked,
            &bundle,
            environment,
            attempt,
            given,
        );
        let job = match found {
            Found::Known(job) => job,
            Found::Full | Found::OwnerFull => {
                let (why, told) = self.no_room_for(&sid, matches!(found, Found::OwnerFull));
                self.told(Told::Refused(told), Instant::now());
                return Ok(err(why));
            }
            Found::Begun(job) => {
                // The deploy is the server's from here, not this call's: it
                // runs to its end whatever becomes of the call.
                // Every line it logs carries the session it runs for.
                let span = tracing::info_span!("deploy", session = %sid, attempt);
                tokio::spawn(self.clone().run(job.clone(), args, sid).instrument(span));
                job
            }
        };
        Ok(self.follow(&job, &ctx, deadline).await)
    }

    /// What a call is told that no deploy could be begun for, the registry
    /// (or, with `owner`, its session's share of it) being full.
    fn no_room_for(&self, sid: &str, owner: bool) -> (String, Refused) {
        // A session whose own deploy runs is told of that deploy first, as
        // it is where there is room: told only to call again later, a call
        // with another mapping or attempt would deploy from what it carries
        // once there is room, over what the running deploy created.
        if self.slots.has_session(sid) {
            return (SESSION_BUSY.into(), Refused::SessionBusy);
        }
        let hours = JOB_RECORD_TTL.as_secs() / 3600;
        if owner {
            let why = format!(
                "this session has as many deploy results kept on this server as one session \
                 gets ({MAX_JOBS_PER_OWNER}, each for {hours} hours); nothing was begun. That \
                 many deploys that did not succeed call for finding out why, not for another: \
                 tell the user what the results say"
            );
            return (why, Refused::SessionBusy);
        }
        let why = format!(
            "this server is keeping as many deploy results as it keeps at once (each for \
             {hours} hours, so that the call that asked for it can read it again); nothing was \
             begun. Call icp_deploy again with the same arguments later"
        );
        (why, Refused::Busy)
    }

    /// Tell the observer, if there is one, what became of a deploy.
    fn told(&self, told: Told, held_since: Instant) {
        let Some(observer) = &self.observer else { return };
        match told {
            Told::Refused(why) => observer.refused(why),
            Told::Ended(how) => observer.ended(how, held_since.elapsed()),
            Told::Nothing => {}
        }
    }

    /// Follow `job` for this call: pass on each line it logs meanwhile, and
    /// answer with its result once it has ended, or with how far it has got
    /// once the call's time is up (`deadline`: [`Self::answering_within`]
    /// from when the call came). The call
    /// being cancelled, or its client going away, ends the following a little
    /// sooner and nothing else: the deploy is not this call's to stop.
    async fn follow(
        &self,
        job: &Arc<Job>,
        ctx: &RequestContext<RoleServer>,
        deadline: tokio::time::Instant,
    ) -> CallToolResult {
        let mut changes = job.changes();
        // What was logged before this call came is in its answer, and is not
        // sent to it again as news.
        let mut sent = job.lines_from(0).len();
        let token = ctx.meta.get_progress_token();
        let log_messages = ctx.extensions.get::<LogMessages>().cloned();
        let following = async {
            loop {
                for line in job.lines_from(sent) {
                    sent += 1;
                    send_line(&ctx.peer, token.as_ref(), log_messages.as_ref(), sent, line).await;
                }
                // Looked at after the lines: the end comes after the last.
                if job.has_ended() || changes.changed().await.is_err() {
                    return;
                }
            }
        };
        let gone = client_gone(ctx);
        let client_gone = async {
            match &gone {
                Some(gone) => gone.cancelled().await,
                None => std::future::pending().await,
            }
        };
        // Each notification waits on the transport's bounded queue, so a
        // client that keeps the stream open without reading it holds the
        // following, never past the call's time.
        tokio::select! {
            biased;
            () = following => {}
            _ = ctx.ct.cancelled() => {}
            () = client_gone => {}
            () = tokio::time::sleep_until(deadline) => {}
        }
        answer(&job.view())
    }

    /// Follow a deploy that runs on another node, by its shared record: look
    /// at it again every so often until the call's time is up, and answer
    /// with the result if it has ended by then (taken in, as any result
    /// another node hands on), and otherwise with how far its record says it
    /// has got. The record follows the deploy by a write or two, so the
    /// answer can be a little behind what the node running it would say.
    ///
    /// A deploy whose node has gone silent is answered at once, as
    /// interrupted with what that node had published ([`Began::Stalled`]):
    /// nothing is kept of that answer here, so the same call made once the
    /// node is back reads what it publishes then.
    async fn follow_elsewhere(
        &self,
        key: &JobKey,
        mut began: Began,
        ctx: &RequestContext<RoleServer>,
        deadline: tokio::time::Instant,
    ) -> CallToolResult {
        let poll = self.jobs.share_timing().poll;
        let gone = client_gone(ctx);
        let over = async {
            let client_gone = async {
                match &gone {
                    Some(gone) => gone.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ctx.ct.cancelled() => {}
                () = client_gone => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        };
        tokio::pin!(over);
        loop {
            // Nothing more comes of looking again: a result, a deploy whose
            // node has gone silent, or one that has ended on a record too
            // small to carry what it came to.
            if let Began::Ended(_)
            | Began::CutOff(_)
            | Began::Stalled { .. }
            | Began::Elsewhere { ended: true, .. } = &began
            {
                break;
            }
            tokio::select! {
                biased;
                () = &mut over => break,
                () = tokio::time::sleep(poll) => {}
            }
            // The look is under the call's time and its cancellation too: a
            // store slow to answer holds neither a call whose time is up nor
            // one whose client has gone.
            let found = tokio::select! {
                biased;
                () = &mut over => break,
                found = self.jobs.find_shared(key, None) => found,
            };
            match found.own {
                Some(next) => began = next,
                // Gone from the record, or not read this time: what was read
                // last is what there is to say.
                None => break,
            }
        }
        match began {
            Began::Running { view, .. } => answer(&view),
            Began::Stalled { node, view, silent } => {
                let end = jobs::shared::stalled_end(&view, node.as_deref(), silent);
                answer(&JobView { end: Some(end), ..view })
            }
            Began::Elsewhere { .. } => err(RESULT_ELSEWHERE.into()),
            Began::Ended(end) | Began::CutOff(end) => match self.jobs.get(key) {
                Some(job) => answer(&job.view()),
                None => answer_with(end),
            },
        }
    }

    /// Where the call is answered that asks, as `session`, for the deploy
    /// `arguments` (an `icp_deploy` call's) name, by what the nodes share,
    /// where this server does not know that deploy itself and it has not
    /// ended on record: for a server that routes calls, to send this one to
    /// the node that can follow the deploy as it goes, and to keep it from
    /// the nodes that would take it for a new deploy. `None` where nothing
    /// is shared, the deploy is known here (a result found is taken in by
    /// the look), or no record of it is read. A result this server had no
    /// room to take in is on the record still, and is answered from it
    /// here. A hint, like everything read there.
    pub async fn runs_on(&self, session: &str, arguments: &serde_json::Value) -> Option<RunsOn> {
        if !self.jobs.is_shared() {
            return None;
        }
        let args = serde_json::from_value::<DeployBundleArgs>(arguments.clone()).ok()?;
        let attempt = attempt_of(&args).ok()?;
        let asked = asked(&args, attempt, self.has_uploads());
        let own = job_key(session, &asked);
        if self.jobs.get(&own).is_some() {
            return None;
        }
        let wait = self.jobs.share_timing().wait;
        // By what was asked too: the same user under a later session has
        // another key, and finds the result by the pointer. It is taken in
        // by the look, and the caller then finds this server knows what was
        // asked ([`Self::follows`]), with no holder of the upload to ask.
        let looking = self.jobs.find_shared(&own, Some(&asked));
        let found = tokio::time::timeout(wait, looking).await.ok()?;
        // A result under another session that this server had no room to
        // take in is on the record still, and the caller's if the alias it
        // gives is theirs: that is this server's to establish and to answer
        // ([`Self::deploy`]), not a holder's. The upload is the earlier
        // session's, so a holder has nothing to deploy for this call, and
        // one that cannot be reached would have the call told so, with the
        // result found.
        if found.own.is_none() && found.unkept.is_some() {
            return Some(RunsOn::Record);
        }
        match found.own? {
            Began::Running { node: Some(node), .. } | Began::Elsewhere { node: Some(node), .. } => {
                Some(RunsOn::Node(node))
            }
            Began::Running { .. } | Began::Elsewhere { .. } | Began::Stalled { .. } => {
                Some(RunsOn::Record)
            }
            // Taken in by the look, and this server's to answer with: or,
            // where it had no room for it, answered from the record, which
            // is here too and no holder's to say.
            Began::Ended(_) | Began::CutOff(_) => match self.jobs.get(&own) {
                Some(_) => None,
                None => Some(RunsOn::Record),
            },
        }
    }

    /// Run the deploy of `job`, begun by a call with `args` from the session
    /// `sid`, to its end, and end the job with what came of it. On a task of
    /// the server's own: no call holds it.
    async fn run(self, job: Arc<Job>, args: DeployBundleArgs, sid: String) {
        let began = Instant::now();
        // On a task of its own, so that a deploy that panics still ends its
        // job: a job that never ended would be followed for ever.
        let running = tokio::spawn(
            self.clone().run_to_end(job.clone(), args, sid).instrument(tracing::Span::current()),
        );
        let (end, told) = match running.await {
            Ok(ended) => ended,
            Err(e) => {
                tracing::error!(%e, "a deploy's task failed");
                (Some(ran(&gave_way(&job), true)), Told::Ended(Ended::SetupFailed))
            }
        };
        self.told(told, began);
        if let Some(end) = end {
            self.jobs.end(&job, end).await;
        }
    }

    /// The identity a deploy of the session `sid` that lands where `lands`
    /// says signs as. Which origin it is derived at turns on whether the
    /// deploy lands on a Cloud Engine or on the public Internet Computer, so
    /// the Internet Computer is asked where that is before the identity is
    /// minted: two waits on the network, for the caller to put under its
    /// stop. A per-app delegation lives five minutes and a deploy can
    /// outlast it (an asset sync, several installs), so the identity is kept
    /// fresh for as long as it is held.
    async fn signing_as(
        &self,
        sid: String,
        lands: &Lands,
    ) -> Result<Arc<dyn ic_agent::Identity>, String> {
        #[cfg(test)]
        if let Some(identity) = self.signing_as.clone() {
            return Ok(identity);
        }
        let destination =
            deploy_destination(lands.no_create, lands.subnet, &lands.canister_ids).await?;
        RefreshingIdentity::start(self.identities.clone(), sid, destination)
            .await
            .map(|identity| identity as Arc<dyn ic_agent::Identity>)
    }

    /// The deploy asked for with `asked` that the user of the session `sid`
    /// began under another session, if they did: found by the principal
    /// they deploy as, which is the one a deploy landing where `lands` says
    /// signs with. An error is that principal not being had, which is not
    /// the same as there being no such deploy.
    async fn begun_by_the_user_of(
        &self,
        sid: &str,
        asked: &str,
        lands: &Lands,
    ) -> Result<Option<Arc<Job>>, String> {
        let identity = self.signing_as(sid.to_string(), lands).await?;
        let principal = identity.sender()?;
        Ok(self.jobs.by_alias(&alias_of(&principal, asked)))
    }

    /// Whether `alias`, which the record of a deploy asked for with `asked`
    /// gives, is the one the user of the session `sid` gives: the deploy is
    /// theirs then, begun under another session. No alias is nobody's, and
    /// asks for no identity. An error is their principal not being had.
    async fn is_the_alias_of(
        &self,
        sid: &str,
        asked: &str,
        lands: &Lands,
        alias: Option<&str>,
    ) -> Result<bool, String> {
        let Some(alias) = alias else { return Ok(false) };
        let identity = self.signing_as(sid.to_string(), lands).await?;
        Ok(alias_of(&identity.sender()?, asked).as_str() == alias)
    }

    /// The job that is the same deploy as `job` under an earlier session of
    /// the user who signs as `identity`, if there is one
    /// ([`Jobs::claim_alias`]); otherwise `job` is from now on found by that
    /// user's later sessions.
    fn begun_before(&self, job: &Arc<Job>, identity: &dyn ic_agent::Identity) -> Option<Arc<Job>> {
        let principal = identity.sender().ok()?;
        self.jobs.claim_alias(job, alias_of(&principal, job.asked()))
    }

    /// The deploy of `job`: what it came to, unless it has ended the job with
    /// that itself (a deploy that ran does), and what to tell the observer of
    /// it. The slot, the session's claim and the upload it holds are all
    /// given back by the time this returns.
    async fn run_to_end(
        self,
        job: Arc<Job>,
        args: DeployBundleArgs,
        sid: String,
    ) -> (Option<JobEnd>, Told) {
        let refused = |why: String, told: Told| (Some(JobEnd::Refused(why)), told);
        let rejected = |why: String| (Some(JobEnd::Refused(why)), Told::Ended(Ended::Rejected));
        // Whose lease the deploy takes, where deploys are shared between
        // nodes.
        let session = sid.clone();
        // A server on its way out begins nothing it would have to interrupt.
        if self.stopping.as_ref().is_some_and(|s| s.is_cancelled()) {
            return refused(
                "this server is restarting; nothing was deployed. Call icp_deploy again in a \
                 minute, with the same arguments"
                    .into(),
                Told::Refused(Refused::Stopping),
            );
        }
        // One deploy per session, said before how full the server is: a
        // session whose own deploy holds the last slot is to follow that
        // deploy, not to make this call again later, from a mapping that
        // deploy will have outdated.
        // And so many deploys at a time. The session's one deploy and the
        // slot are taken together, before any wait: no second call of the
        // session can come between the two.
        let mut claim = match self.claim_for(&sid) {
            Ok(claim) => claim,
            Err(Refused::SessionBusy) => {
                return refused(SESSION_BUSY.into(), Told::Refused(Refused::SessionBusy));
            }
            Err(told) => {
                let why = if self.concurrency() == 1 {
                    "another deploy is running on this server, and it runs one at a time; \
                     nothing was begun. Call icp_deploy again with the same arguments in a \
                     minute or two"
                } else {
                    "this server is running as many deploys as it can right now; nothing was \
                     begun. Call icp_deploy again with the same arguments in a few minutes"
                };
                return refused(why.into(), Told::Refused(told));
            }
        };
        // A bundle is read only for a session allowed to deploy.
        if let Err(e) = self.identities.require_write(&sid).await {
            return rejected(e);
        }
        let lands = Lands::of(&args);
        let (bundle, into_request) = match request_from_args(args, self.has_uploads()) {
            Ok(r) => r,
            Err(e) => return rejected(e),
        };
        // Read as the request reads it, so refused above where it is wrong.
        let lands = match lands {
            Ok(lands) => lands,
            Err(e) => return rejected(e),
        };
        // The stop: the server itself stopping, or the deploy passing the
        // time it is given. In place before the first wait on the network,
        // which is the identity's: a deploy that held its slot and its
        // upload through that wait, deaf to a stop, would hold a stopping
        // server with it.
        let stop = job.stop().clone();
        let _link = link_stops(self.stopping.clone().into_iter(), &stop);
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _deadline = {
            let (stop, timed_out, most) = (stop.clone(), timed_out.clone(), self.max_duration);
            let done = CancellationToken::new();
            let guard = done.clone().drop_guard();
            tokio::spawn(async move {
                tokio::select! {
                    () = tokio::time::sleep(most) => {
                        timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                        stop.cancel();
                    }
                    _ = done.cancelled() => {}
                }
            });
            guard
        };
        let interrupted_before_it_began = || {
            tracing::info!("deploy stopped before it began");
            let RequestError(why) = RequestError::interrupted();
            (Some(JobEnd::Refused(why)), Told::Ended(Ended::Interrupted))
        };
        // An uploaded bundle is the session's own, extracted as it arrived:
        // the deploy works on a copy of it, and holds the room the store
        // keeps for a running deploy until it has ended. A bundle named by
        // path is the user's own file on the user's own machine, and is held
        // to what such a server takes — any sync plugin it brings among it,
        // where an upload's are the ones its server knows.
        let hand_back = HandBack::default();
        let (source, (limits, plugins), mut upload) = match &self.uploads {
            None => (
                BundleSource::Path(Utf8PathBuf::from(bundle.clone())),
                (BundleLimits::LOCAL, AllowedPlugins::Any),
                None,
            ),
            Some((uploads, _)) => {
                // Handed back to its other holders by this server's own stop,
                // or (below) by its losing contact with them: no call's stop
                // is the deploy's.
                // An upload a deploy has used up is gone, whatever the store
                // holds under its name: the record beside a bundle can
                // outlast the deploy that used it up (a disk that took no
                // write as it succeeded), and the next start then holds the
                // bundle again. What that deploy came to says so, known
                // here or taken in from the other nodes, and the bundle
                // goes now: the call is told what a call for any upload
                // used up is. By the upload's own part of the id, which is
                // what a job keeps: in a fleet the id names the nodes that
                // hold the upload before it.
                //
                // A deploy of it that this server took for cut off at its
                // start may be that one: until the record the nodes share
                // has been asked what it came to, nothing takes the upload.
                if self.jobs.unsettled(upload_key(&bundle)) {
                    let why = RequestError::server_fault(
                        "this server has restarted, and is still finding out what an earlier \
                         deploy of this upload came to; nothing was deployed and the upload is \
                         kept. Call icp_deploy again with the same arguments in a few seconds",
                    );
                    return (Some(JobEnd::Refused(why.0)), Told::Ended(Ended::SetupFailed));
                }
                if self.jobs.used_up(upload_key(&bundle)) {
                    uploads.discard(&bundle);
                }
                let taken = match uploads.take_for(&bundle, &sid, hand_back.clone()).await {
                    Ok(taken) => taken,
                    Err(TakeError::NoSuchUpload) => {
                        // The upload of a session that is over is no upload
                        // of this one: a server restarted, or a user signed
                        // in again, since this deploy was begun. The same
                        // user's same call is answered with what it came to.
                        //
                        // Whether it is theirs has to be established before
                        // they are told there is no such upload: told so on
                        // an identity that could not be had, they would
                        // upload and deploy again, over what the first run
                        // created.
                        // That is asked only where a deploy asked for with
                        // these arguments is known at all: where none is,
                        // there is nothing of theirs to find.
                        // Nor are they told so on a hint that showed no
                        // record of this deploy: another node may run it, or
                        // hold what it came to, and a replica can lag or
                        // withhold. What all of the store holds says, under
                        // this session's key and, by what was asked, under
                        // an earlier one's: a result found that way is taken
                        // in, and is theirs or not by the check below.
                        let elsewhere = match until(&stop, self.jobs.confirm(&job)).await {
                            Some(Confirmed::Absent) => None,
                            Some(Confirmed::Asked { alias, end }) => Some((alias, end)),
                            Some(Confirmed::Began(began)) => {
                                drop(claim);
                                return (Some(began_elsewhere(began)), Told::Nothing);
                            }
                            Some(Confirmed::Unknown(e)) => {
                                tracing::warn!(%e, "whether a deploy began elsewhere is not known");
                                let why = RequestError::server_fault(NOT_KNOWN_ELSEWHERE);
                                return (Some(JobEnd::Refused(why.0)), Told::Nothing);
                            }
                            None => return interrupted_before_it_began(),
                        };
                        if self.jobs.asked_besides(&job) || elsewhere.is_some() {
                            match until(&stop, self.signing_as(sid, &lands)).await {
                                Some(Ok(identity)) => {
                                    let mine = identity
                                        .sender()
                                        .ok()
                                        .map(|principal| alias_of(&principal, job.asked()));
                                    let first = self.begun_before(&job, identity.as_ref());
                                    if let Some(first) = first {
                                        drop(claim);
                                        return same_as(&first, &stop).await;
                                    }
                                    // A deploy of theirs that has not ended,
                                    // by another node's record: told to make
                                    // the same call again, which the node
                                    // that runs it follows. One whose record
                                    // names nobody is not taken for no
                                    // deploy at all.
                                    let theirs = |alias: &String| {
                                        mine.as_ref().is_some_and(|mine| mine.as_str() == alias)
                                    };
                                    // One of theirs that has ended, which
                                    // this server had no room to keep: what
                                    // it came to is what this call comes to,
                                    // as for one found here ([`same_as`]).
                                    let end = match elsewhere {
                                        Some((Some(alias), Some(end))) if theirs(&alias) => {
                                            Some(end)
                                        }
                                        Some((Some(alias), None)) if theirs(&alias) => {
                                            Some(JobEnd::Refused(RUNS_ELSEWHERE.into()))
                                        }
                                        Some((None, _)) => {
                                            Some(JobEnd::Refused(WHO_IS_ASKING.into()))
                                        }
                                        _ => None,
                                    };
                                    if let Some(end) = end {
                                        drop(claim);
                                        return (Some(end), Told::Nothing);
                                    }
                                }
                                Some(Err(e)) => return rejected(e),
                                None => return interrupted_before_it_began(),
                            }
                        }
                        return rejected(no_such_upload(&bundle));
                    }
                    Err(TakeError::NoRoom) => {
                        let why = format!(
                            "this server has no room to run another deploy right now; nothing \
                             was deployed and the upload is kept. Call icp_deploy again in a \
                             few minutes with the same arguments; if the upload has expired by \
                             then ({} minutes after the upload), call {UPLOAD_TOOL} and upload \
                             again",
                            UPLOAD_TTL.as_secs() / 60
                        );
                        return refused(why, Told::Refused(Refused::NoRoom));
                    }
                    Err(TakeError::NotRecorded) => {
                        let why = RequestError::server_fault(
                            "it could not record that this deploy takes the upload, so nothing \
                             was deployed and the upload is kept. Call icp_deploy again with the \
                             same arguments in a few minutes",
                        );
                        return (Some(JobEnd::Refused(why.0)), Told::Ended(Ended::SetupFailed));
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
        // A deploy that runs and does not succeed leaves the upload for the
        // next one, and says so; one refused before it ran has used it up,
        // as it always did, and says that. What the server itself stood in
        // the way of leaves it too.
        let about_upload = upload.as_ref().map(about_upload);
        let has_upload = upload.is_some();
        let refused_with_upload = |why: String| match has_upload {
            true => format!(
                "{why}\n\nNothing was deployed, and this call used the upload up: call \
                 {UPLOAD_TOOL} and upload the bundle again before deploying again."
            ),
            false => why,
        };
        // Unless the deploy was ended because this server could no longer
        // tell the other holders of the upload that it ran: to them it is a
        // server that is gone, and one of them deploys the upload once the
        // fence lets it. Kept here too, the upload could be deployed on both
        // sides, by a call that reaches this server meanwhile. So it is
        // handed back, as by a server that stops: theirs alone.
        let keep = |upload: &mut Option<TakenUpload>| {
            if job.lost_contact() {
                hand_back.ask();
            }
            if let Some(upload) = upload {
                upload.keep();
            }
        };
        let mut request = into_request(source);
        request.limits = limits;
        request.plugins = plugins;
        self.apply_settings(&mut request);
        let identity = match until(&stop, self.signing_as(sid, &lands)).await {
            Some(Ok(id)) => id,
            Some(Err(e)) => return rejected(refused_with_upload(e)),
            None => {
                keep(&mut upload);
                return interrupted_before_it_began();
            }
        };
        // The same deploy, begun under an earlier session of this user and
        // found by the principal it signs as: answered with that one's
        // result, and nothing runs.
        if let Some(first) = self.begun_before(&job, identity.as_ref()) {
            keep(&mut upload);
            drop((upload, claim));
            return same_as(&first, &stop).await;
        }
        // Written before the deploy creates anything: a server stopped from
        // here on answers for this deploy when it is back. A server that
        // cannot write it does not begin: what it created would be known to
        // nobody after a restart, and the same call would create it again.
        if let Err(e) = self.jobs.save(&job).await {
            tracing::error!(%e, "deploy not begun");
            keep(&mut upload);
            let why = RequestError::server_fault(
                "it could not record the deploy before beginning it, so nothing was deployed. \
                 Call icp_deploy again with the same arguments in a few minutes",
            );
            return (Some(JobEnd::Refused(why.0)), Told::Ended(Ended::SetupFailed));
        }
        // And claimed with the other nodes of this server, where there are
        // any, before it creates anything: the record that says this deploy
        // began, and the session's lease, are stored in one step or not at
        // all. A deploy that another node has begun is not begun here, and
        // neither is a second one of the session, whichever node the call
        // came to and whatever the nodes have managed to tell each other. A
        // claim that cannot be made begins nothing: what was created would
        // be known to this node alone.
        let claimed = self.jobs.claim(&job, &session).await;
        if let (true, Some(observer)) = (self.jobs.is_shared(), &self.observer) {
            observer.claimed(match &claimed {
                Claim::Ours => Claiming::Claimed,
                Claim::Began(_) => Claiming::Begun,
                Claim::UsedUp => Claiming::UsedUp,
                Claim::SessionBusy => Claiming::SessionBusy,
                Claim::Unavailable(_) => Claiming::Unavailable,
            });
        }
        // A claim that keeps the deploy from beginning leaves the upload as it
        // was: this was no deploy of it, and is not counted as one of those
        // it gets. Asking again, as each of these answers says to, would
        // otherwise use it up.
        let spare = |upload: &mut Option<TakenUpload>| {
            keep(upload);
            if let Some(upload) = upload {
                upload.not_begun();
            }
        };
        match claimed {
            Claim::Ours => {}
            Claim::Began(began) => {
                spare(&mut upload);
                drop((upload, claim));
                return (Some(began_elsewhere(began)), Told::Nothing);
            }
            // A deploy of this upload succeeded on a node this one never
            // heard it from (it was down as that node deployed a copy, and
            // holds its own bundle again since). The upload is used up: the
            // bundle held here goes, with the word of it to the other
            // holders, and the call is told what a call for any upload that
            // is gone is.
            Claim::UsedUp => {
                if let Some(upload) = &upload {
                    let _ = upload.used_up();
                }
                drop((upload, claim));
                return rejected(no_such_upload(&bundle));
            }
            Claim::SessionBusy => {
                spare(&mut upload);
                return refused(SESSION_BUSY.into(), Told::Refused(Refused::SessionBusy));
            }
            Claim::Unavailable(e) => {
                tracing::error!(%e, "deploy not begun: it could not be claimed");
                spare(&mut upload);
                let why = RequestError::server_fault(
                    "it could not record the deploy with the servers it shares deploys with \
                     before beginning it, so nothing was deployed. Call icp_deploy again with \
                     the same arguments in a few minutes",
                );
                return (Some(JobEnd::Refused(why.0)), Told::Ended(Ended::SetupFailed));
            }
        }
        // The lease is renewed for as long as the deploy runs. A node that
        // cannot renew it stops the deploy, so that the lease lapses on a
        // deploy that has ended.
        let lease = self.jobs.hold_lease(&job);
        // Each line and each new id goes to the job as it comes, for the
        // calls following it; the ids, and where the deploy works, to the
        // record too.
        let (lines, mut logged) = tokio::sync::mpsc::unbounded_channel::<String>();
        let logging = {
            let job = job.clone();
            tokio::spawn(async move {
                while let Some(line) = logged.recv().await {
                    job.line(line);
                }
            })
        };
        let checkpoint = |job: Arc<Job>, jobs: Jobs| async move {
            // The deploy goes on: what is lost is how much of it a restart
            // would know of, not anything it has done.
            if let Err(e) = jobs.save(&job).await {
                tracing::error!(%e, "a running deploy's record on disk is behind");
            }
            // And to the other nodes, on a task of its own: the deploy does
            // not wait for it.
            jobs.publish_soon(&job);
        };
        let (ids, mut mapped) = tokio::sync::watch::channel(BTreeMap::new());
        let mapping = {
            let (job, jobs) = (job.clone(), self.jobs.clone());
            tokio::spawn(async move {
                while mapped.changed().await.is_ok() {
                    let ids: BTreeMap<String, String> = mapped
                        .borrow_and_update()
                        .iter()
                        .map(|(name, id): (&String, &Principal)| (name.clone(), id.to_text()))
                        .collect();
                    if job.set_ids(ids) {
                        checkpoint(job.clone(), jobs.clone()).await;
                    }
                }
            })
        };
        let (dir, mut placed) = tokio::sync::watch::channel(None::<Utf8PathBuf>);
        let (noted, dir_noted) = tokio::sync::watch::channel(None);
        let placing = {
            let (job, jobs) = (job.clone(), self.jobs.clone());
            tokio::spawn(async move {
                while placed.changed().await.is_ok() {
                    let dir = placed.borrow_and_update().clone();
                    if let Some(dir) = dir {
                        job.set_workdir(dir.as_str());
                        // The run waits for this before its first step, and
                        // takes none if the record was not written: a
                        // canister created then would be recorded under a
                        // directory a restart does not know of.
                        noted.send_replace(Some(jobs.save(&job).await));
                    }
                }
            })
        };
        let watch = Watch {
            stop: stop.clone(),
            lines: Some(lines),
            ids: Some(ids),
            dir: Some(dir),
            dir_noted: Some(dir_noted),
        };
        // On a task of its own, so that a run that panics is ended here, by
        // what still holds the upload and the slot: the result is written
        // before either is let go, as at any other end. Let go by the panic
        // itself, the upload would go to the other nodes that hold it, and
        // the slot to a server waiting to stop, with no result yet to go
        // with them.
        let run = tokio::spawn(
            deploy_bundle(identity, request, watch).instrument(tracing::Span::current()),
        );
        let result = match run.await {
            Ok(result) => result.map(|outcome| {
                let mut output = DeployBundleOutput::from_outcome(&outcome);
                output.attempt = job.attempt();
                (output, outcome.status)
            }),
            Err(e) => {
                tracing::error!(%e, "a deploy's run failed");
                Ok((gave_way(&job), Status::Interrupted))
            }
        };
        // The senders went with the run: the tasks end once they have taken
        // what is left.
        let _ = tokio::join!(logging, mapping, placing);
        match result {
            Err(refused) => {
                tracing::warn!("deploy refused: {refused}");
                let how = how_it_ended(Err(&refused));
                // A stop is the server's doing, not the call's, and so is a
                // step of its own that failed: the refusal says to call
                // again, and the upload is left for that call (or handed on,
                // by a store that stops).
                let why = match refused.was_interrupted() || refused.is_server_fault() {
                    true => {
                        keep(&mut upload);
                        refused.0
                    }
                    false => refused_with_upload(refused.0),
                };
                (Some(JobEnd::Refused(why)), Told::Ended(how))
            }
            Ok((mut output, status)) => {
                output.elapsed_secs = job.view().elapsed.as_secs();
                let how = Told::Ended(how_it_ended(Ok(status)));
                let unfinished = matches!(status, Status::Failed | Status::Interrupted);
                // A run that failed under the deploy says so itself, and
                // says to deploy nothing more before the user has checked.
                let gave_way = output.error.as_deref() == Some(GAVE_WAY);
                if unfinished {
                    keep(&mut upload);
                    let passed = timed_out.load(std::sync::atomic::Ordering::SeqCst)
                        && status == Status::Interrupted
                        && !gave_way;
                    if passed {
                        output.error = Some(format!(
                            "the deploy passed the {} minutes a deploy is given on this server \
                             and was stopped. {}",
                            self.max_duration.as_secs() / 60,
                            output.error.unwrap_or_default()
                        ));
                    }
                    if job.lost_lease() && status == Status::Interrupted && !gave_way {
                        output.error =
                            Some(format!("{LEASE_LOST} {}", output.error.unwrap_or_default()));
                        if let Some(observer) = &self.observer {
                            observer.lease_lost();
                        }
                    }
                    // A server that is stopping does not keep the upload: it
                    // hands it to the nodes that hold copies, or, alone, it
                    // goes with the server.
                    let stopping = self.stopping.as_ref().is_some_and(|s| s.is_cancelled());
                    let about = match (stopping || job.lost_contact(), &about_upload) {
                        (true, Some(_)) => Some(UPLOAD_NOT_KEPT_HERE.to_string()),
                        (_, about) => about.clone(),
                    };
                    // No word of deploying again where a canister may exist
                    // that the mapping does not list: the next move is the
                    // user's, not another deploy.
                    let unlisted = output.error.as_deref().is_some_and(may_have_created_unlisted);
                    output.next = Some(match unlisted {
                        true => CHECK_FIRST.to_string(),
                        false => deploy_again(job.attempt(), about.as_deref()),
                    });
                }
                // In this order. The result is written, and can be read. Then
                // the upload goes back to its store (or on to another node,
                // from a store that is stopping, with the results of its
                // deploys, this one's among them) and the session is free.
                // Only then is the end told: whoever hears it can deploy
                // again, and finds the upload. The slot goes last: a server
                // that is stopping waits for its slots to be free, and then
                // for its store's hand-backs to go out.
                let end = ran(&output, unfinished);
                // An upload this deploy used up is off the store's record
                // before the result is on the registry's: a process that
                // went between the two would otherwise find the bundle
                // again, with a result that says it is used up.
                if let (false, Some(upload)) = (unfinished, &upload) {
                    // Should its record stand all the same, the result says
                    // the upload is used up, and no deploy takes it again.
                    let _ = upload.used_up();
                }
                // No renewal from here on: the end gives the lease up.
                drop(lease);
                let tidy = || {
                    drop(upload);
                    claim.release_session();
                };
                self.jobs.end_with(&job, end, tidy).await;
                drop(claim);
                (None, how)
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
        // Checked where the ticket is minted, after the wait above: a server
        // that began to stop meanwhile would refuse the upload it names.
        if uploads.is_stopping() {
            return Ok(err("this server is stopping; ask for a ticket again in a moment".into()));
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

/// What a deploy whose run failed under it is said to have ended in. A call
/// may have been in flight: what it did was recorded nowhere, so the result
/// says what a cut-off deploy's says ([`jobs::CUT_OFF`]), in the words the
/// skill tells an agent to stop at ("went unanswered").
const GAVE_WAY: &str = "this server failed while it ran the deploy, which went no further; \
    `canister_ids` holds every canister the deploy had recorded as created by then. A call that \
    was in flight as it failed went unanswered, and may have created one more canister that \
    nothing lists: tell the user so, and have them check before deploying again";

/// The result of a deploy of `job` whose run failed under it (a panic):
/// interrupted, with what it had recorded, its own id store read once more
/// for what the last second added.
fn gave_way(job: &Job) -> DeployBundleOutput {
    job.read_stored_ids();
    let mut output = DeployBundleOutput::in_progress(&job.view());
    output.status = Status::Interrupted.as_str().into();
    output.error = Some(GAVE_WAY.into());
    output.next = None;
    output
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
    /// Nothing: no deploy was begun or refused, the call being answered with
    /// one already counted.
    Nothing,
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

/// Done when the call `ctx` is of is over, however the transport says so:
/// cancelled, or its client gone.
async fn call_over(ctx: &RequestContext<RoleServer>) {
    match client_gone(ctx) {
        Some(gone) => tokio::select! {
            _ = ctx.ct.cancelled() => {}
            () = gone.cancelled() => {}
        },
        None => ctx.ct.cancelled().await,
    }
}

/// What `work` comes to for a call, unless the call is over first: it has
/// `ended`, or `deadline`, the time it was given, has passed. `None` then,
/// whatever the work had come to: the call's end is looked at first, in
/// this order, so a call that is over is not served by a wait that happened
/// to be answered in the same moment. Chosen between at random, a call that
/// came with no time left could go on to begin a deploy it has no time to
/// answer for.
async fn while_called<T>(
    ended: impl std::future::Future<Output = ()>,
    deadline: tokio::time::Instant,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    // Asked of the clock, not of a timer alone: one set for a moment that
    // has only just passed is not done until its next tick.
    let out_of_time = async {
        if tokio::time::Instant::now() < deadline {
            tokio::time::sleep_until(deadline).await;
        }
    };
    tokio::select! {
        biased;
        () = ended => None,
        () = out_of_time => None,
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

/// Deliver one log line of a running deploy to the client of a call that
/// follows it, over the channel that is the line's as it is made
/// ([`Channel::of`]): `count` is how many lines the deploy has logged, this
/// one included. A client that cannot be reached is not an error here; the
/// answer carries every line regardless.
// MCP logging is deprecated (SEP-2577) but still delivered; it is the
// fallback for a client that sends no progress token, nothing more.
#[allow(deprecated)]
async fn send_line(
    peer: &Peer<RoleServer>,
    progress_token: Option<&ProgressToken>,
    log_messages: Option<&LogMessages>,
    count: usize,
    line: String,
) {
    let _ = match Channel::of(progress_token, log_messages) {
        Channel::Progress(token) => {
            let param =
                ProgressNotificationParam::new(token.clone(), count as f64).with_message(line);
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
        Channel::Nowhere => Ok(()),
    };
}

/// What a job comes to that is the same deploy as `first`, begun under an
/// earlier session of the same user: what `first` came to, once it has (it
/// may be running still, in this process), with nothing to tell the
/// observer, which was told of `first`. Interrupted while it waits, it
/// says so, and the same call asks again.
async fn same_as(first: &Arc<Job>, stop: &CancellationToken) -> (Option<JobEnd>, Told) {
    let mut changes = first.changes();
    loop {
        if let Some(end) = first.view().end {
            return (Some(end), Told::Nothing);
        }
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = stop.cancelled() => break,
        }
    }
    let RequestError(why) = RequestError::interrupted();
    (Some(JobEnd::Refused(why)), Told::Nothing)
}

/// A deploy that ran, as its job ends with it.
fn ran(output: &DeployBundleOutput, is_error: bool) -> JobEnd {
    JobEnd::Ran { output: serde_json::to_value(output).unwrap_or_default(), is_error }
}

/// The answer to a call for a deploy that came to `end` and that this server
/// keeps nothing of: read from the record the nodes share, for this call.
fn answer_with(end: JobEnd) -> CallToolResult {
    answer(&JobView {
        environment: String::new(),
        attempt: 1,
        elapsed: std::time::Duration::ZERO,
        log: Vec::new(),
        given: BTreeMap::new(),
        ids: BTreeMap::new(),
        end: Some(end),
    })
}

/// The answer to a call following a job seen as `view`: the deploy's result
/// once it has ended, the refusal of one that never began, and otherwise how
/// far it has got, which is no error.
fn answer(view: &JobView) -> CallToolResult {
    match &view.end {
        Some(JobEnd::Refused(why)) => err(why.clone()),
        Some(JobEnd::Ran { output, is_error }) => {
            let text = serde_json::from_value::<DeployBundleOutput>(output.clone())
                .map(|output| output.human())
                .unwrap_or_else(|_| output.to_string());
            let content = vec![ContentBlock::text(text)];
            let mut result = if *is_error {
                CallToolResult::error(content)
            } else {
                CallToolResult::success(content)
            };
            result.structured_content = output.is_object().then(|| output.clone());
            result
        }
        None => {
            let output = DeployBundleOutput::in_progress(view);
            ok_structured(output.human(), &output)
        }
    }
}

/// What a deploy that did not finish says of its upload when its server
/// does not keep it: it was stopping as the deploy ended, or had lost
/// contact with the servers it shares the upload with.
const UPLOAD_NOT_KEPT_HERE: &str = "This server did not keep the upload (it was stopping, or \
    had lost contact with the servers it shares uploads with), so the upload may not have \
    outlasted the deploy: deploy again with the same `bundle_upload`, and if that answers that \
    there is no such upload, call icp_deploy_upload and upload the bundle again.";

/// What a deploy that did not succeed says of its upload, taken as `upload`,
/// to whoever deploys again: whether it is still there.
fn about_upload(upload: &TakenUpload) -> String {
    if upload.is_last() {
        format!(
            "This was the last deploy this upload gets ({MAX_DEPLOYS_PER_UPLOAD} that run, at \
             the most): the server has removed the bundle. To deploy again, call {UPLOAD_TOOL} \
             and upload it again."
        )
    } else {
        format!(
            "The upload is kept for {} more minutes (unless a newer upload replaces it), so \
             deploying again needs no new upload: use the same `bundle_upload`.",
            UPLOAD_TTL.as_secs() / 60
        )
    }
}

/// What comes next after a deploy that may have created a canister its
/// result does not list ([`may_have_created_unlisted`]).
const CHECK_FIRST: &str = "This result is final, and the same call returns it again. Write \
    `canister_ids` above to the project, and do not deploy again yet: a canister may exist that \
    this result does not list, and a deploy from this mapping would create and fund it a second \
    time. Tell the user what happened, and have them check which canisters exist before \
    anything is deployed again.";

/// How to deploy again after `attempt` of a deploy did not finish, on a
/// server whose word on the upload is `upload` (one that takes a path has
/// none).
fn deploy_again(attempt: u32, upload: Option<&str>) -> String {
    let again = if attempt < MAX_ATTEMPTS {
        format!(
            "This result is final, and the same call returns it again. To deploy again, first \
             write `canister_ids` above to the project, fix what the error names, and call \
             icp_deploy with that mapping: a changed mapping is a new deploy. If no argument \
             would differ from this call's, pass `attempt: {}` as well.",
            attempt + 1
        )
    } else {
        format!(
            "This result is final, and the same call returns it again. This was attempt \
             {MAX_ATTEMPTS} of {MAX_ATTEMPTS}: write `canister_ids` above to the project, and do \
             not deploy this bundle again as it is. Tell the user what keeps failing; a bundle \
             built again (`icp project bundle`) starts from attempt 1."
        )
    };
    match upload {
        Some(upload) => format!("{again} {upload}"),
        None => again,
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
        // Canonicalized the way a principal lookup canonicalizes a
        // caller's origin, so a staging console is the same origin on both
        // sides and the enrolled principal is the one that signs.
        assert_eq!(resolve_console_origin(Ok("staging.example".into())), "https://staging.example");
        assert_eq!(
            resolve_console_origin(Ok("HTTPS://staging.example/".into())),
            "https://staging.example"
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
            // And which console account it signs as: the unnamed one, the
            // only one at an origin that no setting can move.
            "**unnamed**",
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
        // A deploy does not make its canisters reachable by this server's
        // canister tools: only an app's /.well-known/ic-architecture does.
        // The guide says so BEFORE the bundle is built, where an agent can
        // still act on it, and covers the two cases the service-
        // discoverability skill does not: a bundle cannot carry the
        // `presync` hook that skill writes the manifest in (it is a script
        // sync step), and a backend-only project has no frontend to serve it.
        assert!(
            step("## Before you bundle: make the app reachable here") < step("## Step 1: Bundle"),
            "the discoverability step comes before bundling"
        );
        // Matched with the line breaks folded, so rewrapping is no change.
        let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let folded = flat(body);
        for needle in [
            "/.well-known/ic-architecture",
            "skill://service-discoverability",
            "candid:service",
            "getApiDoc",
            "neither you nor the user can read or call its canisters",
            "### Generate the manifest at build time, not in `presync`",
            "**a first deploy takes two passes**",
            "### A backend-only project",
            "`[declared]`",
            // The deploy principal is the controller, and no canister tool
            // signs as it: the thing an agent that just deployed expects.
            "The canister tools cannot sign as it.",
            // Publishing the manifest is what accepts the operator terms,
            // so the guide makes the agent say so: it goes ahead and tells
            // the user when the app is clearly within them, and asks,
            // defaulting to no, when it is not.
            "### The ICP MCP App Operator Terms",
            "https://internetcomputer.org/icp-mcp/app-operator-terms/",
            "**The app is clearly within the terms.**",
            "**Otherwise, ask, and default to no.**",
            "Do you still want to accept the terms",
            "deploy this app without accepting them (N)?",
            // A "yes" from someone who is not the operator accepts nothing:
            // only the operator can accept the terms.
            "a plain \"yes\" to the terms is not enough",
            // The conditions are the terms' own, each by its section, and
            // the agent judges by them alone.
            "add no others of your own",
            "**Operator (§1):**",
            "**Canisters (§5):**",
            "**Published interface (§6):**",
            "**Privacy policy (§8):**",
            "**Participation rules (§9):**",
            "beyond what their own requests carry",
        ] {
            assert!(folded.contains(needle), "the skill must say `{needle}`");
        }
        // The terms do not bar any kind of app, so neither does the guide:
        // what the connector refuses to call is its own policy, not a
        // condition for accepting the terms.
        let terms = &body[step("### The ICP MCP App Operator Terms")
            ..step("### Generate the manifest at build time")];
        assert!(!terms.to_lowercase().contains("financial"), "{terms}");
        // And the answer step has the agent tell the user when the bundle
        // published no manifest, rather than leave them to find out.
        let read = &body[step("### Read the answer")..step("### Deploy again after a failure")];
        assert!(flat(read).contains("this connector cannot read or call them"), "{read}");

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

    // An agent that deploys through this tool expects to call what it
    // deployed, and the canister tools refuse every canister no app declares
    // at /.well-known/ic-architecture. The description says so in one
    // sentence and sends the agent to the two skills, both of which this
    // server serves; the how belongs in the skill, not here.
    #[test]
    fn the_deploy_tool_says_deployed_canisters_need_a_declaring_manifest() {
        let tools = IcDeployTools::tool_router().list_all();
        let tool = tools.iter().find(|t| &*t.name == DEPLOY_TOOL).expect("deploy");
        let said = tool.description.as_deref().expect("described");
        assert!(said.contains("only canisters an app declares at `/.well-known/ic-architecture`"));
        assert!(said.contains("cannot be read or called here afterwards"), "{said}");
        assert!(
            said.contains("accepts the ICP MCP App Operator Terms (https://internetcomputer.org/icp-mcp/app-operator-terms/)"),
            "{said}"
        );
        for skill in ["service-discoverability", DEPLOY_SKILL_NAME] {
            assert!(said.contains(&format!("`skill://{skill}`")), "{said}");
        }
        assert!(crate::skills::bundled_skill("service-discoverability").is_some());
        assert!(skill_document(DEPLOY_SKILL_NAME).is_some());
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
            let whole =
                format!("`icp project bundle --output <file>.tar.gz`; {how} (3) call this tool");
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
        fn claimed(&self, how: Claiming) {
            self.0.lock().unwrap().push(format!("claim:{}", how.as_str()));
        }
        fn lease_lost(&self) {
            self.0.lock().unwrap().push("lease_lost".into());
        }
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
        // Ended, its job answers with it: an error that still carries the
        // structured output, since a failed deploy has created canisters the
        // caller must learn about, and `isError` alone would hide them from
        // a client that reads structured content.
        let result = answer(&view(Some(ran(&output, true))));
        assert_eq!(result.is_error, Some(true));
        assert_eq!(result.structured_content.unwrap()["canister_ids"]["backend"], "aaaaa-aa");
    }

    /// A job as a call following it sees it: forty seconds in, a backend
    /// created beside the frontend it was given, and ended in `end` if at all.
    fn view(end: Option<JobEnd>) -> JobView {
        let ids = |ids: &[(&str, &str)]| {
            ids.iter().map(|(name, id)| (name.to_string(), id.to_string())).collect()
        };
        JobView {
            environment: "ic".into(),
            attempt: 1,
            elapsed: std::time::Duration::from_secs(40),
            log: vec!["  create backend: ok".into()],
            given: ids(&[("frontend", "aaaaa-aa")]),
            ids: ids(&[("frontend", "aaaaa-aa"), ("backend", "2vxsx-fae")]),
            end,
        }
    }

    // A call that comes back before its deploy has ended is no error: it
    // says how far the deploy has got, which canisters exist already, and
    // that the same call made again follows it.
    #[test]
    fn a_deploy_still_running_answers_with_how_far_it_has_got() {
        let result = answer(&view(None));
        assert_ne!(result.is_error, Some(true), "a deploy in progress has not failed");
        let text = format!("{:?}", result.content);
        assert!(text.contains("IN PROGRESS"), "{text}");
        assert!(text.contains("EXACTLY the same arguments"), "{text}");
        assert!(text.contains("Canister ids so far"), "{text}");
        let output = result.structured_content.unwrap();
        assert_eq!(output["status"], IN_PROGRESS);
        assert_eq!(
            output["created"],
            serde_json::json!([{ "name": "backend", "canister_id": "2vxsx-fae" }]),
            "what it was given is not what it created"
        );
        assert_eq!(output["canister_ids"]["frontend"], "aaaaa-aa");
        assert_eq!(output["canister_ids"]["backend"], "2vxsx-fae");
        assert_eq!(output["elapsed_secs"], 40);
        assert_eq!(output["attempt"], 1);
        assert_eq!(output["log"], serde_json::json!(["  create backend: ok"]));
        assert!(output["next"].as_str().unwrap().contains("Do not upload the bundle again"));

        // One refused before it began has only its reason.
        let refused = answer(&view(Some(JobEnd::Refused("no such upload".into()))));
        assert_eq!(refused.is_error, Some(true));
        assert!(refused.structured_content.is_none());
    }

    fn key_of(session: &str, json: serde_json::Value) -> JobKey {
        let args = args(json);
        job_key(session, &asked(&args, attempt_of(&args).unwrap(), args.bundle_upload.is_some()))
    }

    // What makes a repeated call the same deploy: every argument as the
    // deploy reads it, however it was spelled, and the session. Anything
    // else is another deploy.
    #[test]
    fn the_same_call_names_the_same_deploy() {
        let call = || {
            serde_json::json!({
                "bundle_upload": "abc",
                "environment": "ic",
                "canister_ids": { "backend": "aaaaa-aa" },
            })
        };
        let with = |name: &str, value: serde_json::Value| {
            let mut call = call();
            call[name] = value;
            call
        };
        let key = key_of("s", call());
        assert_eq!(key, key_of("s", call()));
        // The same call, spelled another way.
        for (name, value) in [
            ("bundle_upload", serde_json::json!("  abc ")),
            // As a fleet's node names it: the nodes that hold it, then the id.
            ("bundle_upload", serde_json::json!("a.b.abc")),
            ("environment", serde_json::json!(" ic ")),
            ("mode", serde_json::json!("AUTO")),
            ("attempt", serde_json::json!(1)),
            ("cycles", serde_json::json!(DEFAULT_CYCLES)),
            ("canister_ids", serde_json::json!({ "backend": " aaaaa-aa " })),
            ("no_create", serde_json::json!(false)),
        ] {
            assert_eq!(key, key_of("s", with(name, value.clone())), "{name}: {value}");
        }
        // Another deploy.
        for (name, value) in [
            ("bundle_upload", serde_json::json!("abd")),
            ("environment", serde_json::json!("staging")),
            ("mode", serde_json::json!("reinstall")),
            ("attempt", serde_json::json!(2)),
            ("cycles", serde_json::json!(1)),
            ("canister_ids", serde_json::json!({})),
            ("canister_ids", serde_json::json!({ "backend": "aaaaa-aa", "frontend": "2vxsx-fae" })),
            ("subnet", serde_json::json!("2vxsx-fae")),
            ("no_create", serde_json::json!(true)),
            ("skip_candid_check", serde_json::json!(true)),
        ] {
            assert_ne!(key, key_of("s", with(name, value.clone())), "{name}: {value}");
        }
        assert_ne!(key, key_of("another-session", call()));
    }

    // A bundle named by path is the file as it was written: built again, it
    // is another deploy, whose attempts start over.
    #[test]
    fn a_bundle_built_again_is_another_deploy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.tar.gz");
        let call = serde_json::json!({ "bundle_path": path, "environment": "ic" });
        // Not there yet: named all the same (the deploy is what refuses it).
        let missing = key_of("s", call.clone());
        std::fs::write(&path, b"one").unwrap();
        let first = key_of("s", call.clone());
        assert_eq!(first, key_of("s", call.clone()));
        assert_ne!(first, missing);
        std::fs::write(&path, b"another").unwrap();
        assert_ne!(first, key_of("s", call));
    }

    #[test]
    fn an_attempt_is_one_to_five() {
        let attempt = |json| attempt_of(&args(json));
        let call = |n: i64| serde_json::json!({ "bundle_upload": "abc", "environment": "ic", "attempt": n });
        assert_eq!(
            attempt(serde_json::json!({ "bundle_upload": "abc", "environment": "ic" })),
            Ok(1)
        );
        assert_eq!(attempt(call(1)), Ok(1));
        assert_eq!(attempt(call(i64::from(MAX_ATTEMPTS))), Ok(MAX_ATTEMPTS));
        for n in [0, i64::from(MAX_ATTEMPTS) + 1] {
            let e = attempt(call(n)).unwrap_err();
            assert!(e.contains("between 1 and 5"), "{e}");
        }
    }

    /// A bundle as `icp project bundle` writes one: a manifest naming one
    /// canister, `backend`, as a pre-built module by its checksum, and the
    /// module.
    fn app_bundle() -> Vec<u8> {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        let wasm = wat::parse_str("(module)").unwrap();
        let manifest = format!(
            "canisters:\n  - name: backend\n    build:\n      steps:\n        - type: pre-built\n          \
             path: canisters/backend.wasm\n          sha256: {}\n",
            hex::encode(Sha256::digest(&wasm))
        );
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, data) in [("icp.yaml", manifest.as_bytes()), ("canisters/backend.wasm", &wasm)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, data).unwrap();
        }
        let mut encoder = archive.into_inner().unwrap();
        encoder.flush().unwrap();
        encoder.finish().unwrap()
    }

    /// Deploy tools that work under `dir` and sign as nobody, so that a
    /// deploy runs with no Internet Identity to ask, and what they tell
    /// their observer. With `no_create` such a deploy stays off the network:
    /// it verifies the bundle's module and fails where it would create.
    fn deploying(dir: &std::path::Path) -> (IcDeployTools, Arc<Tally>) {
        let tally = Arc::new(Tally::default());
        let mut tools =
            tools().deploys_in(&dir.join("deploys")).unwrap().observed_by(tally.clone());
        tools.signing_as = Some(Arc::new(ic_agent::identity::AnonymousIdentity));
        (tools, tally)
    }

    /// What a call with the arguments `json` from `session` comes to once
    /// its deploy has ended: begun here, as the call would begin it, if
    /// there is no such deploy yet, and the user's own deploy under another
    /// session if there is one, as the call would find it.
    async fn deployed(tools: &IcDeployTools, session: &str, json: serde_json::Value) -> JobView {
        let (asked, lands) = {
            let args = args(json.clone());
            let asked = asked(&args, attempt_of(&args).unwrap(), tools.has_uploads());
            (asked, Lands::of(&args).unwrap())
        };
        let own = job_key(session, &asked);
        if tools.jobs.get(&own).is_none() {
            if let Some(theirs) = tools.jobs.found_before(&own) {
                return theirs.view();
            }
            if tools.jobs.knows_asked(&asked) {
                let theirs = tools.begun_by_the_user_of(session, &asked, &lands).await.unwrap();
                if let Some(theirs) = theirs {
                    tools.jobs.found_as(own, &theirs);
                    return theirs.view();
                }
            }
        }
        begun_and_run(tools, session, json).await
    }

    /// [`deployed`], without the look a call takes first for the user's own
    /// deploy under another session: what the deploy's own run makes of it.
    async fn begun_and_run(
        tools: &IcDeployTools,
        session: &str,
        json: serde_json::Value,
    ) -> JobView {
        let args = args(json);
        let attempt = attempt_of(&args).unwrap();
        let asked = asked(&args, attempt, tools.has_uploads());
        let key = job_key(session, &asked);
        let (bundle, given) = (bundle_of(&args, tools.has_uploads()), given_ids(&args));
        let environment = args.environment.trim();
        let found =
            tools.jobs.find_or_begin(key, session, &asked, &bundle, environment, attempt, given);
        match found {
            Found::Full | Found::OwnerFull => panic!("the registry is full"),
            Found::Known(job) => job.view(),
            Found::Begun(job) => {
                tools.clone().run(job.clone(), args, session.into()).await;
                job.view()
            }
        }
    }

    fn ended(view: &JobView) -> (&serde_json::Value, bool) {
        match &view.end {
            Some(JobEnd::Ran { output, is_error }) => (output, *is_error),
            other => panic!("the deploy did not run: {other:?}"),
        }
    }

    /// Two servers that share their deploys through one store, each with a
    /// directory of its own, and what each tells its observer.
    fn sharing(
        dir: &std::path::Path,
    ) -> (Arc<jobs::shared::testing::Store>, [(IcDeployTools, Arc<Tally>); 2]) {
        let store = Arc::new(jobs::shared::testing::Store::default());
        let node = |name: &str| {
            let (tools, tally) = deploying(&dir.join(name));
            tools.jobs.shared_through(store.node(name, jobs::shared::testing::quick()));
            (tools, tally)
        };
        let nodes = [node("a"), node("b")];
        (store, nodes)
    }

    // Where deploys are shared, a deploy is claimed before it runs and
    // published when it ends, with its session's lease given up. The same
    // call reaching another server then runs nothing there: it is answered
    // with the first server's result, which that server now holds too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_another_server_ran_is_answered_and_not_run_again() {
        let dir = tempfile::tempdir().unwrap();
        let (store, [(a, tally_a), (b, tally_b)]) = sharing(dir.path());
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call = |attempt: u32| {
            serde_json::json!({
                "bundle_path": path, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        let first = begun_and_run(&a, "s", call(1)).await;
        let (output, _) = ended(&first);
        assert_eq!(output["status"], "failed");
        let key = key_of("s", call(1));
        let shared = store.job(&key).expect("its result is shared");
        assert_eq!(shared["node"], "a");
        assert_eq!(shared["end"]["Ran"]["output"]["status"], "failed");
        assert_eq!(store.lease_of("s"), None, "the lease is given up with the end");

        // The same call on the other server: begun there, claimed, and found
        // to have run already.
        let again = begun_and_run(&b, "s", call(1)).await;
        assert_eq!(ended(&again).0, output, "the first server's result");
        assert_eq!(*tally_b.0.lock().unwrap(), ["claim:begun"], "nothing ran on the second");
        assert_eq!(*tally_a.0.lock().unwrap(), ["claim:claimed", "ended:failed"]);
        assert!(b.follows("s", &call(1)), "and it answers for it from now on");
        assert_eq!(b.jobs.get(&key).unwrap().node().as_deref(), Some("a"));
        assert_eq!(store.job(&key).unwrap()["node"], "a", "which stays the first server's");

        // Another attempt is another deploy, and the second server's to run.
        let next = begun_and_run(&b, "s", call(2)).await;
        assert_eq!(ended(&next).0["attempt"], 2);
        assert_eq!(*tally_b.0.lock().unwrap(), ["claim:begun", "claim:claimed", "ended:failed"]);
        assert_eq!(store.job(&key_of("s", call(2))).unwrap()["node"], "b");
    }

    // A call for a deploy another server began goes where it can be
    // answered: to that server while it gives signs of the deploy, and to
    // the record once it has gone silent, where the call is answered by
    // whichever server it came to. Nothing begins for it, though the claim
    // be what finds it, and nothing of it is kept: the same call reads the
    // record afresh.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_whose_server_went_silent_is_answered_from_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let (store, [(a, _), (b, tally_b)]) = sharing(dir.path());
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call = serde_json::json!({
            "bundle_path": path, "environment": "ic", "no_create": true, "attempt": 1,
        });
        let key = key_of("s", call.clone());
        let found =
            a.jobs.find_or_begin(key.clone(), "s", "asked", "bundle", "ic", 1, BTreeMap::new());
        let Found::Begun(running) = found else { panic!("known") };
        assert!(matches!(a.jobs.claim(&running, "s").await, Claim::Ours));
        assert_eq!(b.runs_on("s", &call).await, Some(RunsOn::Node("a".into())));
        assert_eq!(a.runs_on("s", &call).await, None, "its own server knows it");

        let lease_ttl = jobs::shared::testing::quick().lease_ttl;
        tokio::time::sleep(lease_ttl + std::time::Duration::from_millis(100)).await;
        assert_eq!(b.runs_on("s", &call).await, Some(RunsOn::Record));
        let refused = begun_and_run(&b, "s", call.clone()).await;
        match &refused.end {
            Some(JobEnd::Refused(why)) => assert_eq!(why, STALLED_ELSEWHERE),
            other => panic!("a deploy another server began ran again: {other:?}"),
        }
        assert_eq!(*tally_b.0.lock().unwrap(), ["claim:begun"], "nothing ran");
        assert!(b.jobs.get(&key).is_none(), "forgotten");
        assert_eq!(store.job(&key).unwrap()["node"], "a", "the first server's record stands");
    }

    // The same user under a later session has another key for the deploy,
    // and finds its result by what was asked. A server that routes calls
    // looks there too: the result is taken in by the look, so the server
    // answers the call itself, with no holder of the upload to ask.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_result_under_another_session_is_found_by_what_was_asked_when_routing() {
        let dir = tempfile::tempdir().unwrap();
        let (_store, [(a, _), (b, _)]) = sharing(dir.path());
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call = serde_json::json!({
            "bundle_path": path, "environment": "ic", "no_create": true, "attempt": 1,
        });
        let first = begun_and_run(&a, "s", call.clone()).await;
        assert_eq!(ended(&first).0["status"], "failed");

        assert!(!b.follows("a later session", &call), "nothing of it is known here");
        assert_eq!(b.runs_on("a later session", &call).await, None, "it runs nowhere");
        assert!(b.follows("a later session", &call), "taken in by the look");
        assert!(b.jobs.get(&key_of("s", call.clone())).is_some_and(|job| job.has_ended()));
    }

    // A deploy that its claim keeps from beginning is none of the deploys
    // its upload gets. The caller is told to ask again, and does, more times
    // than an upload has deploys: the upload is still there for the deploy
    // that begins.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_that_refuses_a_deploy_does_not_use_its_upload_up() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(jobs::shared::testing::Store::default());
        let limits = BundleLimits::new(1 << 20, 1 << 20);
        let uploads = Uploads::new(dir.path().join("uploads"), limits);
        let (tools, tally) = deploying(&dir.path().join("a"));
        let tools = tools.with_uploads(uploads.clone(), "https://example.com/upload".into());
        tools.jobs.shared_through(store.node("a", jobs::shared::testing::quick()));
        let ticket = uploads.mint("s").await.ticket;
        let body = std::io::Cursor::new(app_bundle());
        let upload_id = uploads.receive(&ticket, None, body).await.unwrap().upload_id;
        let call = serde_json::json!({
            "bundle_upload": upload_id, "environment": "ic", "no_create": true,
        });

        store.down.store(true, SeqCst);
        for asked in 0..=MAX_DEPLOYS_PER_UPLOAD {
            let refused = begun_and_run(&tools, "s", call.clone()).await;
            match &refused.end {
                Some(JobEnd::Refused(why)) => {
                    assert!(why.contains("could not record the deploy"), "{asked}: {why}")
                }
                other => panic!("{asked}: a deploy that could not be claimed ran: {other:?}"),
            }
            assert_eq!(uploads.held().uploads, 1, "{asked}: the upload waits as it was");
        }
        store.down.store(false, SeqCst);
        let ran = begun_and_run(&tools, "s", call).await;
        assert_eq!(ended(&ran).0["status"], "failed", "it ran, from the same upload");
        assert!(tally.0.lock().unwrap().iter().any(|event| event == "claim:claimed"));
    }

    // A user who signed in again makes the same call at a server that holds
    // neither the upload nor a record, while the deploy their earlier
    // session began runs on another: the replicas show nothing of it. They
    // are not told there is no such upload. What all of the store holds is
    // read by what was asked, and the deploy found there is theirs by the
    // principal they deploy as: they are told that it runs. Somebody else's,
    // found the same way, is nothing of theirs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_users_running_deploy_under_an_earlier_session_is_not_taken_for_no_upload() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(jobs::shared::testing::Store::default());
        let node = |name: &str| {
            let limits = BundleLimits::new(1 << 20, 1 << 20);
            let uploads = Uploads::new(dir.path().join(name).join("uploads"), limits);
            let (tools, _) = deploying(&dir.path().join(name));
            let tools = tools.with_uploads(uploads, "https://example.com/upload".into());
            tools.jobs.shared_through(store.node(name, jobs::shared::testing::quick()));
            tools
        };
        let (a, b) = (node("a"), node("b"));
        // The deploy runs on the first server, begun under the session "s"
        // by the user the tests sign as, or by somebody else.
        let running_for = |upload: &str, principal: Principal| {
            let call = serde_json::json!({ "bundle_upload": upload, "environment": "ic" });
            let args = args(call.clone());
            let asked = asked(&args, attempt_of(&args).unwrap(), true);
            let key = job_key("s", &asked);
            let (bundle, given) = (bundle_of(&args, true), given_ids(&args));
            let found = a.jobs.find_or_begin(key, "s", &asked, &bundle, "ic", 1, given);
            let Found::Begun(job) = found else { panic!("known") };
            assert!(a.jobs.claim_alias(&job, alias_of(&principal, &asked)).is_none());
            (call, job)
        };
        let (theirs, job) = running_for(&"a".repeat(64), Principal::anonymous());
        assert!(matches!(a.jobs.claim(&job, "s").await, Claim::Ours));
        let (anothers, job) = running_for(&"b".repeat(64), Principal::management_canister());
        assert!(matches!(a.jobs.claim(&job, "u").await, Claim::Ours));
        store.withheld.store(true, SeqCst);

        let told = begun_and_run(&b, "a later session", theirs).await;
        match &told.end {
            Some(JobEnd::Refused(why)) => assert_eq!(why, RUNS_ELSEWHERE),
            other => panic!("{other:?}"),
        }
        let told = begun_and_run(&b, "a later session", anothers).await;
        match &told.end {
            Some(JobEnd::Refused(why)) => {
                assert!(why.contains("upload the archive again"), "{why}")
            }
            other => panic!("{other:?}"),
        }
    }

    // The same for a deploy of theirs that has ended, at a server that has
    // no room to keep its result: they are answered with what it came to,
    // not told to upload again. Somebody else's is nothing of theirs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_users_result_under_an_earlier_session_is_answered_where_it_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(jobs::shared::testing::Store::default());
        let node = |name: &str| {
            let limits = BundleLimits::new(1 << 20, 1 << 20);
            let uploads = Uploads::new(dir.path().join(name).join("uploads"), limits);
            let (tools, _) = deploying(&dir.path().join(name));
            let tools = tools.with_uploads(uploads, "https://example.com/upload".into());
            tools.jobs.shared_through(store.node(name, jobs::shared::testing::quick()));
            tools
        };
        let (a, b) = (node("a"), node("b"));
        // A deploy the first server ran and ended, begun under `session` by
        // the user the tests sign as, or by somebody else.
        let ended_for = |upload: &str, session: &'static str, principal: Principal| {
            let call = serde_json::json!({ "bundle_upload": upload, "environment": "ic" });
            let args = args(call.clone());
            let asked = asked(&args, attempt_of(&args).unwrap(), true);
            let key = job_key(session, &asked);
            let (bundle, given) = (bundle_of(&args, true), given_ids(&args));
            let found = a.jobs.find_or_begin(key, session, &asked, &bundle, "ic", 1, given);
            let Found::Begun(job) = found else { panic!("known") };
            assert!(a.jobs.claim_alias(&job, alias_of(&principal, &asked)).is_none());
            (call, job)
        };
        let result = || JobEnd::Ran {
            output: serde_json::json!({ "status": "deployed", "canister_ids": { "app": "aaaaa-aa" } }),
            is_error: false,
        };
        let (theirs, job) = ended_for(&"a".repeat(64), "s", Principal::anonymous());
        assert!(matches!(a.jobs.claim(&job, "s").await, Claim::Ours));
        a.jobs.end(&job, result()).await;
        let (anothers, job) = ended_for(&"b".repeat(64), "u", Principal::management_canister());
        assert!(matches!(a.jobs.claim(&job, "u").await, Claim::Ours));
        a.jobs.end(&job, result()).await;
        // The second server keeps as many jobs of each of those sessions as
        // one session gets.
        for session in ["s", "u"] {
            for n in 0..MAX_JOBS_PER_OWNER {
                let (key, asked) = (job_key(session, &format!("other {n}")), format!("other {n}"));
                let found =
                    b.jobs.find_or_begin(key, session, &asked, "b", "ic", 1, BTreeMap::new());
                assert!(matches!(found, Found::Begun(_)));
            }
        }

        // A server that routes the call answers it itself, from the record:
        // no holder of the upload is asked for a result that was found.
        assert_eq!(b.runs_on("a later session", &theirs).await, Some(RunsOn::Record));
        let told = begun_and_run(&b, "a later session", theirs.clone()).await;
        let (output, is_error) = ended(&told);
        assert_eq!((output["status"].as_str(), is_error), (Some("deployed"), false), "{output}");
        assert_eq!(output["canister_ids"]["app"], "aaaaa-aa");
        // One with room takes the result in by that look, and answers from
        // what it then knows.
        let c = node("c");
        assert_eq!(c.runs_on("a later session", &theirs).await, None);
        assert!(c.jobs.knows_asked(&asked(&args(theirs.clone()), 1, true)));
        let told = begun_and_run(&b, "a later session", anothers).await;
        match &told.end {
            Some(JobEnd::Refused(why)) => {
                assert!(why.contains("upload the archive again"), "{why}")
            }
            other => panic!("{other:?}"),
        }
        // Whose a deploy is, by the alias its record gives: no alias is
        // nobody's.
        let args = args(theirs);
        let asked = asked(&args, attempt_of(&args).unwrap(), true);
        let lands = Lands::of(&args).unwrap();
        let mine = alias_of(&Principal::anonymous(), &asked);
        let anothers = alias_of(&Principal::management_canister(), &asked);
        let is_mine =
            |alias: Option<&'static str>| b.is_the_alias_of("later", &asked, &lands, alias);
        let mine: &'static str = Box::leak(mine.as_str().to_string().into_boxed_str());
        let anothers: &'static str = Box::leak(anothers.as_str().to_string().into_boxed_str());
        assert_eq!(is_mine(Some(mine)).await, Ok(true));
        assert_eq!(is_mine(Some(anothers)).await, Ok(false));
        assert_eq!(is_mine(None).await, Ok(false));
    }

    // A second deploy of a session is refused while the lease of its first
    // stands, on whichever server it is asked of; and a deploy that cannot
    // be claimed is not begun. Neither leaves a job behind: the same call
    // asks afresh.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_that_cannot_be_claimed_is_refused_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let (store, [(a, _), (b, tally_b)]) = sharing(dir.path());
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call = |attempt: u32| {
            serde_json::json!({
                "bundle_path": path, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        // A deploy of the session runs on the first server: claimed there,
        // as its run would claim it.
        let running = match a.jobs.find_or_begin(
            key_of("s", call(1)),
            "s",
            "asked",
            "bundle",
            "ic",
            1,
            BTreeMap::new(),
        ) {
            Found::Begun(job) => job,
            _ => panic!("known"),
        };
        assert!(matches!(a.jobs.claim(&running, "s").await, Claim::Ours));

        let refused = begun_and_run(&b, "s", call(2)).await;
        match &refused.end {
            Some(JobEnd::Refused(why)) => assert_eq!(why, SESSION_BUSY),
            other => panic!("a second deploy of the session ran: {other:?}"),
        }
        assert_eq!(*tally_b.0.lock().unwrap(), ["claim:session_busy", "refused:session_busy"]);
        assert!(b.jobs.get(&key_of("s", call(2))).is_none(), "forgotten");
        assert!(store.job(&key_of("s", call(2))).is_none(), "and nowhere on record");

        // The store out of reach: nothing is begun, and the call says so.
        store.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = begun_and_run(&b, "t", call(1)).await;
        match &refused.end {
            Some(JobEnd::Refused(why)) => {
                assert!(why.contains("could not record the deploy"), "{why}");
                assert!(why.contains("nothing was deployed"), "{why}");
            }
            other => panic!("a deploy ran unclaimed: {other:?}"),
        }
        assert!(tally_b.0.lock().unwrap().contains(&"claim:unavailable".to_string()));
        assert!(b.jobs.get(&key_of("t", call(1))).is_none());
        store.down.store(false, std::sync::atomic::Ordering::SeqCst);
        // Back in reach, the same call runs.
        let ran = begun_and_run(&b, "t", call(1)).await;
        assert_eq!(ended(&ran).0["status"], "failed");
    }

    // The deploy is the server's, not a call's: begun, it runs to its end
    // with nobody following it, and the same call made again reads the same
    // result without anything running. Another attempt is another deploy.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_runs_to_its_end_and_the_same_call_reads_it_again() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, tally) = deploying(dir.path());
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call = |attempt: u32| {
            serde_json::json!({
                "bundle_path": path, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        let first = deployed(&tools, "s", call(1)).await;
        let (output, is_error) = ended(&first);
        assert!(is_error);
        assert_eq!(output["status"], "failed");
        assert_eq!(output["attempt"], 1);
        assert_eq!(output["canisters"], serde_json::json!(["backend"]));
        assert!(output["error"].as_str().unwrap().contains("--no-create"), "{output}");
        let next = output["next"].as_str().unwrap();
        assert!(next.contains("the same call returns it again"), "{next}");
        assert!(next.contains("`attempt: 2`"), "{next}");
        assert!(!next.contains("upload"), "a server that takes a path has no upload: {next}");
        assert_eq!(*tally.0.lock().unwrap(), ["ended:failed"]);
        assert!(tools.claim().is_some(), "its slot is given back");
        // A server that routes calls is told this one is to be answered
        // here: for the session that asked, and for any other, which may be
        // the same user's (the tool tells, once it has their identity).
        assert!(tools.follows("s", &call(1)) && tools.follows("a-later-session", &call(1)));
        assert!(!tools.follows("s", &call(3)), "a deploy nobody asked for is not");

        // The same call: the same result, and nothing ran.
        let again = deployed(&tools, "s", call(1)).await;
        assert_eq!(ended(&again).0, output);
        assert_eq!(tally.0.lock().unwrap().len(), 1, "nothing ran");
        let answered = answer(&again);
        assert_eq!(answered.is_error, Some(true));
        assert_eq!(answered.structured_content.as_ref(), Some(output));

        // Another attempt runs, and the last one says it is the last.
        let second = deployed(&tools, "s", call(2)).await;
        assert_eq!(ended(&second).0["attempt"], 2);
        assert_eq!(tally.0.lock().unwrap().len(), 2);
        let last = deployed(&tools, "s", call(MAX_ATTEMPTS)).await;
        let next = ended(&last).0["next"].as_str().unwrap().to_string();
        assert!(next.contains("attempt 5 of 5") && next.contains("built again"), "{next}");
        // The same user under another session is answered with the deploy
        // they began: the principal they deploy as names it too.
        let theirs = deployed(&tools, "a-later-session", call(1)).await;
        assert_eq!(ended(&theirs).0, output);
        assert_eq!(tally.0.lock().unwrap().len(), 3, "nothing ran");
        // Established once for that session: its next call waits on no
        // identity, shown here by one that would no longer name the deploy.
        let mut unasked = tools.clone();
        unasked.signing_as =
            Some(Arc::new(ic_agent::identity::BasicIdentity::from_raw_key(&[9; 32])));
        let theirs = deployed(&unasked, "a-later-session", call(1)).await;
        assert_eq!(ended(&theirs).0, output);
        assert_eq!(tally.0.lock().unwrap().len(), 3, "nothing ran");
        // Found before anything is begun for the call: a server with no
        // slot free still answers, and nothing more is kept for it.
        let (kept, busy) = (tools.jobs.len(), tools.claim().expect("the one slot"));
        let theirs = deployed(&tools, "another-session-of-theirs", call(1)).await;
        assert_eq!(ended(&theirs).0, output);
        assert_eq!(tools.jobs.len(), kept, "no second copy of the result");
        drop(busy);
        // And by the deploy's own run, should a call get that far (two
        // calls of a new session at once): the first one's result.
        let run = begun_and_run(&tools, "yet-another-session", call(1)).await;
        assert_eq!(ended(&run).0, output);
        assert_eq!(tally.0.lock().unwrap().len(), 3, "nothing ran");
        // Another user's same call is their own deploy.
        let mut others = tools.clone();
        others.signing_as =
            Some(Arc::new(ic_agent::identity::BasicIdentity::from_raw_key(&[7; 32])));
        deployed(&others, "another-users-session", call(1)).await;
        assert_eq!(tally.0.lock().unwrap().len(), 4);
    }

    // What a deploy came to outlasts the server that ran it and the session
    // that asked for it: a restarted server keeps neither its sessions nor
    // its uploads, and the same user's same call, under the session they
    // sign in to next, is answered with the result, where it would
    // otherwise find no upload, upload again, and deploy from a mapping that
    // does not name what the first run created.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_server_answers_the_same_user_under_a_new_session() {
        let dir = tempfile::tempdir().unwrap();
        let serving = |uploads: &Uploads| {
            let (tools, tally) = deploying(dir.path());
            let jobs = Jobs::kept_in(&dir.path().join("deploys/jobs")).unwrap();
            let url = "https://mcp.example/deploy/upload".to_string();
            (tools.with_jobs(jobs).with_uploads(uploads.clone(), url), tally)
        };
        let store =
            || Uploads::new(dir.path().join("uploads"), BundleLimits::new(1 << 20, 1 << 20));
        let uploads = store();
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let call =
            serde_json::json!({ "bundle_upload": id, "environment": "ic", "no_create": true });
        let first = {
            let (tools, _tally) = serving(&uploads);
            let view = deployed(&tools, "s", call.clone()).await;
            ended(&view).0.clone()
        };
        assert_eq!(first["status"], "failed");
        // The server that comes back: a store with no uploads, and no
        // session it knew.
        drop(uploads);
        let (tools, tally) = serving(&store());
        let again = deployed(&tools, "the-session-after", call.clone()).await;
        assert_eq!(ended(&again).0, &first, "the first run's result");
        // Nor does a call that got as far as its own run find "no upload".
        let run = begun_and_run(&tools, "one-more-session", call.clone()).await;
        assert_eq!(ended(&run).0, &first);
        assert!(tally.0.lock().unwrap().is_empty(), "nothing ran, and nothing was refused");
        // Another user is told there is no such upload, as before.
        let mut others = tools.clone();
        others.signing_as =
            Some(Arc::new(ic_agent::identity::BasicIdentity::from_raw_key(&[7; 32])));
        let theirs = deployed(&others, "another-users-session", call).await;
        assert!(
            matches!(&theirs.end, Some(JobEnd::Refused(why)) if why.contains("no upload")),
            "{:?}",
            theirs.end
        );
    }

    // A session whose own deploy holds the server's last slot is told to
    // follow that deploy, not that the server is busy: told to make its new
    // call again later, it would deploy from a mapping the first deploy has
    // outdated by then.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sessions_second_deploy_is_told_of_its_first_on_a_full_server() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, tally) = deploying(dir.path());
        let mut running = tools.claim().expect("the one slot");
        running.for_session("s").unwrap();
        let path = dir.path().join("app.tar.gz");
        std::fs::write(&path, app_bundle()).unwrap();
        let call =
            serde_json::json!({ "bundle_path": path, "environment": "ic", "no_create": true });
        let own = deployed(&tools, "s", call.clone()).await;
        assert!(
            matches!(&own.end, Some(JobEnd::Refused(why)) if why.contains("for this session")),
            "{:?}",
            own.end
        );
        let others = deployed(&tools, "t", call).await;
        assert!(
            matches!(&others.end, Some(JobEnd::Refused(why)) if why.contains("one at a time")),
            "{:?}",
            others.end
        );
        assert_eq!(*tally.0.lock().unwrap(), ["refused:session_busy", "refused:busy"]);
    }

    // A deploy refused before it began came to nothing, and is forgotten:
    // the same call asks afresh rather than being told the same refusal for
    // a day.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_refused_before_it_began_is_asked_afresh() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, tally) = deploying(dir.path());
        let path = dir.path().join("app.tar.gz");
        let call =
            serde_json::json!({ "bundle_path": path, "environment": "ic", "no_create": true });
        // No such file yet.
        let refused = deployed(&tools, "s", call.clone()).await;
        assert!(matches!(&refused.end, Some(JobEnd::Refused(_))), "{:?}", refused.end);
        assert!(tools.jobs.is_empty(), "a refused deploy is not remembered");
        assert_eq!(answer(&refused).is_error, Some(true));
        // An environment the bundle does not declare.
        std::fs::write(&path, app_bundle()).unwrap();
        let mut wrong = call.clone();
        wrong["environment"] = "nope".into();
        let refused = deployed(&tools, "s", wrong).await;
        assert!(
            matches!(&refused.end, Some(JobEnd::Refused(why)) if why.contains("nope")),
            "{:?}",
            refused.end
        );
        assert!(tools.jobs.is_empty());
        assert!(tools.claim().is_some(), "its slot is given back");
        // A server running all the deploys it runs at once begins no other:
        // two could create two sets of canisters from one stale mapping.
        let busy = tools.claim().expect("no deploy is running");
        let full = deployed(&tools, "s", call.clone()).await;
        assert!(
            matches!(&full.end, Some(JobEnd::Refused(why)) if why.contains("one at a time")),
            "{:?}",
            full.end
        );
        drop(busy);
        // A server that is stopping begins nothing, and says to ask again.
        let stopping = CancellationToken::new();
        stopping.cancel();
        let stopped = deployed(&tools.clone().stopped_by(stopping), "s", call).await;
        assert!(
            matches!(&stopped.end, Some(JobEnd::Refused(why)) if why.contains("restarting")),
            "{:?}",
            stopped.end
        );
        let told = tally.0.lock().unwrap().clone();
        assert_eq!(told, ["ended:rejected", "ended:rejected", "refused:busy", "refused:stopping"]);
    }

    // A call that finds no room for a new deploy while its session's own
    // deploy runs is told of that deploy, not to call again later: its
    // arguments are another deploy's, and would be deployed from once there
    // is room.
    #[test]
    fn a_full_server_tells_a_session_of_its_running_deploy_first() {
        let tools = tools();
        let mut claim = tools.claim().expect("a slot");
        claim.for_session("s").unwrap();
        for owner in [false, true] {
            let (why, told) = tools.no_room_for("s", owner);
            assert_eq!(why, SESSION_BUSY);
            assert!(matches!(told, Refused::SessionBusy));
        }
        let (why, told) = tools.no_room_for("t", false);
        assert!(why.contains("with the same arguments later"), "{why}");
        assert!(matches!(told, Refused::Busy));
        let (why, _) = tools.no_room_for("t", true);
        assert!(why.contains("tell the user what the results say"), "{why}");
        drop(claim);
        let (why, _) = tools.no_room_for("s", false);
        assert!(why.contains("with the same arguments later"), "{why}");
    }

    // The session's one deploy and the slot are taken in one step: a second
    // call of the session is refused for the first deploy even when that
    // deploy took the last slot, and another session for the slot.
    #[test]
    fn a_session_and_a_slot_are_claimed_together() {
        let tools = tools();
        assert_eq!(tools.concurrency(), 1);
        let claim = tools.claim_for("s").ok().expect("the one slot");
        assert!(tools.slots.has_session("s"));
        assert!(matches!(tools.claim_for("s"), Err(Refused::SessionBusy)));
        assert!(matches!(tools.claim_for("t"), Err(Refused::Busy)));
        assert!(!tools.slots.has_session("t"), "a refused session holds nothing");
        drop(claim);
        assert!(!tools.slots.has_session("s"));
        assert!(tools.claim_for("t").is_ok());
    }

    // A deploy whose run failed under it ends as interrupted, with what its
    // own id store had written as well as what the server had read of it.
    #[tokio::test]
    async fn a_run_that_failed_ends_with_what_its_id_store_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let mappings = dir.path().join(".icp/data/mappings");
        std::fs::create_dir_all(&mappings).unwrap();
        std::fs::write(mappings.join("ic.ids.json"), r#"{"backend":"aaaaa-aa"}"#).unwrap();
        let jobs = Jobs::new();
        let Found::Begun(job) = jobs.find_or_begin(
            job_key("s", "asked"),
            "s",
            "asked",
            "bundle",
            "ic",
            1,
            BTreeMap::new(),
        ) else {
            panic!("begun")
        };
        job.set_workdir(dir.path().to_str().unwrap());
        let output = gave_way(&job);
        assert_eq!(output.status, "interrupted");
        assert_eq!(output.canister_ids.get("backend").map(String::as_str), Some("aaaaa-aa"));
        assert_eq!(output.error.as_deref(), Some(GAVE_WAY));
        // In the words the skill tells an agent to stop at, and with no word
        // of deploying again: a call in flight may have created a canister.
        assert!(GAVE_WAY.contains("went unanswered") && GAVE_WAY.contains("before deploying"));
        assert!(output.next.is_none());
        // Every result that warns of a canister it may not list is told
        // apart from one that does not, by what it says.
        assert!(may_have_created_unlisted(GAVE_WAY));
        assert!(!may_have_created_unlisted("installing the frontend failed"));
        assert!(CHECK_FIRST.contains("do not deploy again yet"));
    }

    // An upload is not used up by a deploy that did not succeed: the next
    // deploy of it, under the same id, needs no new upload. Five deploys at
    // the most, and the fifth uses it up however it ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upload_is_deployed_again_without_being_uploaded_again() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, _tally) = deploying(dir.path());
        let uploads = Uploads::new(dir.path().join("uploads"), BundleLimits::new(1 << 20, 1 << 20));
        let tools = tools.with_uploads(uploads.clone(), "https://mcp.example/deploy/upload".into());
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let call = |attempt: u8| {
            serde_json::json!({
                "bundle_upload": id, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        for attempt in 1..=MAX_DEPLOYS_PER_UPLOAD {
            let view = deployed(&tools, "s", call(attempt)).await;
            let (output, _) = ended(&view);
            assert_eq!(output["status"], "failed", "attempt {attempt}: {output}");
            let next = output["next"].as_str().unwrap();
            if attempt < MAX_DEPLOYS_PER_UPLOAD {
                assert!(next.contains("needs no new upload"), "attempt {attempt}: {next}");
                assert_eq!(uploads.held().uploads, 1, "attempt {attempt}: kept");
            } else {
                assert!(next.contains("has removed the bundle"), "{next}");
            }
        }
        assert_eq!(uploads.held().uploads, 0, "its fifth deploy uses an upload up");
        // Nothing is left to deploy, whatever is asked of it.
        let mut another = call(1);
        another["mode"] = "install".into();
        let refused = deployed(&tools, "s", another).await;
        assert!(
            matches!(&refused.end, Some(JobEnd::Refused(why)) if why.contains("no upload")),
            "{:?}",
            refused.end
        );
        // While each attempt's result is still read by the call that asked.
        assert_eq!(ended(&deployed(&tools, "s", call(1)).await).0["attempt"], 1);
    }

    // A deploy whose taking of its upload cannot be put on record (the store
    // keeps its bundles across restarts, and can write nothing beside this
    // one) is not begun, and says so as the server's doing: the upload is
    // kept, and the same call deploys it once the record can be written.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deploy_that_cannot_record_taking_its_upload_is_not_begun() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (tools, _tally) = deploying(dir.path());
        let root = dir.path().join("uploads");
        let limits = BundleLimits::new(1 << 20, 1 << 20);
        let uploads = Uploads::kept_across_restarts(root.clone(), limits, 8 << 20);
        let tools = tools.with_uploads(uploads.clone(), "https://mcp.example/deploy/upload".into());
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let call = serde_json::json!({
            "bundle_upload": id, "environment": "ic", "no_create": true,
        });
        let mode = |mode: u32| {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o500);
        // Whoever may write anywhere is not kept out by that, and has
        // nothing to see here.
        if std::fs::write(root.join("probe"), b"").is_ok() {
            mode(0o700);
            return;
        }
        let refused = deployed(&tools, "s", call.clone()).await;
        mode(0o700);
        match &refused.end {
            Some(JobEnd::Refused(why)) => {
                assert!(
                    why.contains("could not record that this deploy takes the upload"),
                    "{why}"
                );
                assert!(why.contains("the upload is kept"), "{why}");
                assert!(why.contains("same arguments"), "{why}");
            }
            other => panic!("a deploy that could not be recorded was begun: {other:?}"),
        }
        assert_eq!(uploads.held().uploads, 1, "kept for the call that follows");
        // Which deploys it, with no new upload and all five deploys to go.
        let view = deployed(&tools, "s", call).await;
        let (output, _) = ended(&view);
        assert_eq!(output["status"], "failed", "{output}");
        assert!(output["next"].as_str().unwrap().contains("needs no new upload"), "{output}");
    }

    // An upload a deploy has used up is not deployed again, though the
    // store holds it. The record beside a bundle can outlast the deploy that
    // used it up (a disk that took no write as it succeeded), and the next
    // start then holds the bundle again. What that deploy came to says the
    // upload is used up: the bundle goes, and the call is told so.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upload_a_deploy_used_up_is_not_deployed_again_though_it_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, tally) = deploying(dir.path());
        let uploads = Uploads::new(dir.path().join("uploads"), BundleLimits::new(1 << 20, 1 << 20));
        let tools = tools.with_uploads(uploads.clone(), "https://mcp.example/deploy/upload".into());
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let call = |attempt: u8| {
            serde_json::json!({
                "bundle_upload": id, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        // A deploy of it that did not succeed leaves it to be deployed again.
        let failed = deployed(&tools, "s", call(1)).await;
        assert_eq!(ended(&failed).0["status"], "failed");
        assert!(!tools.jobs.used_up(upload_key(&id)));
        assert_eq!(uploads.held().uploads, 1);

        // One that succeeded, as this server knows of it: its own result, or
        // one taken in from the node that ran it.
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let succeeded = serde_json::json!({
            "key": "a".repeat(64), "asked": "asked before", "bundle": upload_key(&id),
            "environment": "ic", "attempt": 2, "began_at": now - 3, "ended_at": now,
            "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": [],
            "end": { "Ran": { "output": { "status": "deployed" }, "is_error": false } },
        });
        assert_eq!(tools.jobs.adopt(vec![succeeded]).await, 1);
        assert!(tools.jobs.used_up(upload_key(&id)));
        assert_eq!(uploads.held().uploads, 1, "held still, as a start would hold it again");

        // Asked for by the id a fleet gives it, which names the nodes that
        // hold the upload before the part that is the upload's own.
        let before = tally.0.lock().unwrap().len();
        let mut by_fleet_id = call(3);
        by_fleet_id["bundle_upload"] = format!("node-0.node-1.{}", upload_key(&id)).into();
        let refused = deployed(&tools, "s", by_fleet_id).await;
        match &refused.end {
            Some(JobEnd::Refused(why)) => {
                assert!(why.contains("no upload") && why.contains("used up"), "{why}");
            }
            other => panic!("an upload that was used up was deployed again: {other:?}"),
        }
        assert_eq!(uploads.held().uploads, 0, "and the bundle is gone");
        let told = tally.0.lock().unwrap()[before..].to_vec();
        assert!(!told.iter().any(|told| told.starts_with("ended:failed")), "{told:?}");
    }

    // A server that restarted takes a deploy its disk says was running for
    // cut off, and asks the record the nodes share what it came to. Until it
    // has, no deploy takes that deploy's upload: it may have succeeded, and
    // used the upload up. The call is told to ask again, and the upload is
    // kept for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upload_is_not_taken_before_its_earlier_deploy_is_settled() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(jobs::shared::testing::Store::default());
        let uploads = Uploads::new(dir.path().join("uploads"), BundleLimits::new(1 << 20, 1 << 20));
        let serving = || {
            let (tools, _) = deploying(dir.path());
            let jobs = Jobs::kept_in(&dir.path().join("deploys/jobs")).unwrap();
            let url = "https://mcp.example/deploy/upload".to_string();
            tools.with_jobs(jobs).with_uploads(uploads.clone(), url)
        };
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let call = |attempt: u8| {
            serde_json::json!({
                "bundle_upload": id, "environment": "ic", "no_create": true, "attempt": attempt,
            })
        };
        // The process that began a deploy of it goes with the deploy running.
        {
            let tools = serving();
            let args = args(call(1));
            let asked = asked(&args, attempt_of(&args).unwrap(), true);
            let (bundle, given) = (bundle_of(&args, true), given_ids(&args));
            let key = job_key("s", &asked);
            let found = tools.jobs.find_or_begin(key, "s", &asked, &bundle, "ic", 1, given);
            let Found::Begun(job) = found else { panic!("known") };
            tools.jobs.save(&job).await.unwrap();
        }
        // The next one cannot ask the record yet.
        store.down.store(true, SeqCst);
        let tools = serving();
        tools.jobs.shared_through(store.node("a", jobs::shared::testing::quick()));
        let refused = deployed(&tools, "s", call(2)).await;
        match &refused.end {
            Some(JobEnd::Refused(why)) => {
                assert!(why.contains("still finding out what an earlier deploy"), "{why}");
                assert!(why.contains("the upload is kept"), "{why}");
            }
            other => panic!("the upload was taken before that deploy was settled: {other:?}"),
        }
        assert_eq!(uploads.held().uploads, 1);

        // Once it has asked, the upload is deployed: that deploy was cut
        // off, and left it.
        store.down.store(false, SeqCst);
        let asked = std::time::Instant::now();
        while tools.jobs.unsettled(upload_key(&id)) {
            assert!(asked.elapsed() < std::time::Duration::from_secs(10), "never settled");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let view = deployed(&tools, "s", call(2)).await;
        assert_eq!(ended(&view).0["status"], "failed", "it ran, from the same upload");
    }

    // A deploy refused before it ran uses its upload up, as it always did,
    // and says so; and another session's deploy of an upload is a refusal
    // that leaves it where it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_deploy_uses_its_upload_up_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (tools, _tally) = deploying(dir.path());
        let uploads = Uploads::new(dir.path().join("uploads"), BundleLimits::new(1 << 20, 1 << 20));
        let tools = tools.with_uploads(uploads.clone(), "https://mcp.example/deploy/upload".into());
        let bundle = app_bundle();
        let ticket = uploads.mint("s").await.ticket;
        let id = uploads
            .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
            .await
            .unwrap()
            .upload_id;
        let theirs = serde_json::json!({ "bundle_upload": id, "environment": "ic" });
        let refused = deployed(&tools, "another-session", theirs).await;
        assert!(
            matches!(&refused.end, Some(JobEnd::Refused(why)) if why.contains("no upload")),
            "{:?}",
            refused.end
        );
        assert_eq!(uploads.held().uploads, 1, "left for the session it is of");
        let wrong = serde_json::json!({ "bundle_upload": id, "environment": "nope" });
        let refused = deployed(&tools, "s", wrong).await;
        let Some(JobEnd::Refused(why)) = &refused.end else { panic!("{:?}", refused.end) };
        assert!(why.contains("nope") && why.contains("used the upload up"), "{why}");
        assert_eq!(uploads.held().uploads, 0);
    }

    // A node that kept its bundle across a restart does not deploy an upload
    // another node deployed while it was down. The node stopped holding the
    // upload; a copy of it was deployed elsewhere, and succeeded; the node is
    // back, holds its bundle again, and has heard nothing of that deploy.
    // Asked for another deploy of the upload (the next attempt), it is
    // refused as any call for an upload that is gone is, runs nothing, and
    // lets the bundle go. By the look a call takes first where the replica
    // shows the word, and by the claim where it does not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_back_with_its_bundle_deploys_no_upload_another_node_used_up() {
        use std::sync::atomic::Ordering::SeqCst;
        for by_the_look in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(jobs::shared::testing::Store::default());
            // One process of the node `name`, over its own directory, as a
            // server that shares its deploys starts: its uploads kept.
            let process = |name: &str| {
                let home = dir.path().join(name);
                let (tools, tally) = deploying(&home);
                let jobs = Jobs::kept_in(&home.join("deploys/jobs")).unwrap();
                jobs.shared_through(store.node(name, jobs::shared::testing::quick()));
                let uploads = Uploads::kept_across_restarts(
                    home.join("deploys/uploads"),
                    BundleLimits::new(1 << 20, 1 << 20),
                    1 << 26,
                );
                let url = "https://mcp.example/deploy/upload".to_string();
                // Given its registry and its uploads in either order.
                let tools = match name {
                    "a" => tools.with_jobs(jobs).with_uploads(uploads.clone(), url),
                    _ => tools.with_uploads(uploads.clone(), url).with_jobs(jobs),
                };
                (tools, uploads, tally)
            };
            let id = {
                let (_a, uploads, _) = process("a");
                let bundle = app_bundle();
                let ticket = uploads.mint("s").await.ticket;
                uploads
                    .receive(&ticket, Some(bundle.len() as u64), std::io::Cursor::new(bundle))
                    .await
                    .unwrap()
                    .upload_id
            };
            let call = |attempt: u8| {
                serde_json::json!({
                    "bundle_upload": id, "environment": "ic", "no_create": true, "attempt": attempt,
                })
            };
            // While the node is down, another deploys its copy of the upload,
            // and succeeds: on record as its run leaves it.
            {
                let (b, _, _) = process("b");
                let asked = asked(&args(call(1)), 1, true);
                let key = job_key("s", &asked);
                let found = b.jobs.find_or_begin(
                    key,
                    "s",
                    &asked,
                    upload_key(&id),
                    "ic",
                    1,
                    BTreeMap::new(),
                );
                let Found::Begun(job) = found else { panic!("known") };
                assert!(matches!(b.jobs.claim(&job, "s").await, Claim::Ours));
                let output = serde_json::json!({ "status": "deployed" });
                b.jobs.end(&job, JobEnd::Ran { output, is_error: false }).await;
            }
            assert!(store.used_up(upload_key(&id)), "the word is on record");

            // Back: the bundle is held again, and nothing here says that a
            // deploy used it up.
            let (a, uploads, tally) = process("a");
            assert_eq!(uploads.held().uploads, 1, "held again");
            assert!(!a.jobs.used_up(upload_key(&id)));
            store.withheld.store(!by_the_look, SeqCst);
            let asked = asked(&args(call(2)), 2, true);
            let found = a
                .jobs
                .find_shared_of(&job_key("s", &asked), Some(&asked), Some(upload_key(&id)))
                .await;
            assert_eq!(found.used_up, by_the_look);
            let refused = deployed(&a, "s", call(2)).await;
            match &refused.end {
                Some(JobEnd::Refused(why)) => {
                    assert!(why.contains("no upload") && why.contains("used up"), "{why}");
                }
                other => panic!("an upload another node used up was deployed again: {other:?}"),
            }
            assert_eq!(uploads.held().uploads, 0, "and the bundle is gone");
            assert!(a.jobs.used_up(upload_key(&id)), "known here from now on");
            let told = tally.0.lock().unwrap().clone();
            assert!(!told.iter().any(|told| told.starts_with("ended:failed")), "{told:?}");
            // Refused by the look before anything was claimed, or by the
            // claim itself.
            let claimed = told.iter().any(|told| told == "claim:used_up");
            assert_eq!(claimed, !by_the_look, "{told:?}");
        }
    }

    // A call that is over is not served by a wait that was answered in the
    // same moment: its time being up, or its having ended, is looked at
    // first. A call forwarded with no time left then begins nothing, though
    // the look it takes first is answered at once.
    #[tokio::test]
    async fn a_call_that_is_over_is_not_served_by_a_wait_answered_at_once() {
        let now = tokio::time::Instant::now();
        let later = now + std::time::Duration::from_secs(3_600);
        let (never, done) = (std::future::pending::<()>, std::future::ready::<()>);
        // Often enough that a choice made at random would show.
        for _ in 0..200 {
            assert_eq!(
                while_called(never(), now, std::future::ready(1)).await,
                None,
                "out of time"
            );
            assert_eq!(while_called(done(()), later, std::future::ready(1)).await, None, "ended");
        }
        assert_eq!(while_called(never(), later, std::future::ready(1)).await, Some(1));
    }
}
