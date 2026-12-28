//! Deployment binary for the [`imcp2`] library: serves the production Internet
//! Identity instance at `/mcp` and adds the deployment niceties (permanent
//! redirects to the landing site's home on internetcomputer.org, a `/version`
//! probe with live-session gauges, request logging, env-driven config, drained
//! graceful shutdown).
//!
//!   * `/mcp`: the MCP endpoint against **production** Internet Identity, with
//!     its OAuth AS at `/mcp/oauth/*` (issuer `<PUBLIC_URL>/mcp`). Always
//!     served, and the origin's default instance (it answers the plain-root
//!     probes).
//!   * `/mcp-beta`: the same against **beta** Internet Identity, served ONLY
//!     when `$MCP_SERVE_BETA` is set (the staging deployment). Off by default,
//!     so a production deployment serves `/mcp` alone.
//!   * `/.well-known/*`: the OAuth discovery documents (path-inserted per
//!     served instance, plus the plain-root fallbacks for the default `/mcp`
//!     instance) and the origin-global II auth-callback allow-list
//!
//! Honours `$PORT` (bind port, default 8000), `$PUBLIC_URL` (the public base
//! URL baked into the discovery documents and the II handshake),
//! `$MCP_SERVE_BETA` (opt in to the `/mcp-beta` staging instance),
//! `$MCP_SERVE_METRICS` (opt in to the Prometheus exposition at `/metrics`; off
//! by default because nothing here can know whether a proxy is hiding it),
//! `$MCP_MAX_REQUEST_BODY` (the cap on an MCP request body in bytes, default
//! 4 MiB), and
//! `$OPENAI_APPS_CHALLENGE_TOKEN` (serve the OpenAI Apps domain-verification
//! token at `/.well-known/openai-apps-challenge`; 404 while unset).
//!
//! Also serves `/robots.txt` (keeping crawlers off the machine surface) and
//! `/favicon.svg` (the tab icon the connect screens link).
//!
//! **Shared sessions.** With `$IMCP2_SHARED_CANISTER_ID` set, every served
//! instance shares its sign-ins with the other processes of the deployment
//! through that session canister (see the library's "Sharing sessions across
//! processes"), so a load balancer need not be sticky. The settings, the node
//! identity and the keyring are read in [`shared_setup`]; the process then also
//! serves `GET /ready/shared` (for the load balancer's choice of MCP upstreams
//! only) and reports the engine in `/version`'s `shared` block. Unset or empty,
//! the binary behaves exactly as without the feature: no `/ready/shared` (404)
//! and no `shared` key in `/version`.
//!
//! Commands: `imcp2` serves; `imcp2 shared-config-check` runs the checks a
//! start makes on the shared-sessions configuration and its files, then stops
//! (a deploy runs it before restarting onto them); `imcp2 shared-key-check`
//! prints the key checks an operator publishes in the canister; `imcp2 --help`
//! describes them and the environment.

mod shared_setup;

use axum::{routing::get, Json, Router};
use imcp2::{
    auth_callbacks_router, ii_app_metadata_router, Agent, IiInstance, McpConfig, McpServer,
    SharedSessions, IC_URL,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// What `imcp2 --help` prints.
const HELP: &str = concat!(
    "imcp2 ",
    env!("CARGO_PKG_VERSION"),
    ": the MCP server that bridges an LLM to the Internet Computer,
with sign-in through Internet Identity.

Usage:
  imcp2                       serve, configured by the environment below
  imcp2 shared-config-check   check the shared-sessions configuration as a start would, then stop
  imcp2 shared-key-check      print the key checks of the shared-sessions keyring
  imcp2 --help                print this help

Environment:
  PORT                         bind port (default 8000)
  PUBLIC_URL                   public base URL (default http://localhost:8000)
  IMCP2_STATE_DIR              directory of the operational files (default: the current one)
  MCP_SERVE_BETA               1/true/yes/on: also serve /mcp-beta (beta Internet Identity)
  MCP_SERVE_METRICS            1/true/yes/on: serve /metrics (never on the public internet)
  MCP_MAX_REQUEST_BODY         the most an MCP request body may hold, in bytes (default 4 MiB)
  OAUTH_REQUIRE_RESOURCE       0/false/no/off: tolerate a missing RFC 8707 resource
  OAUTH_CIMD_ENABLED           0/false/no/off: no Client ID Metadata Documents
  OAUTH_ALLOWED_REDIRECT_PREFIXES  more https://host/path redirect prefixes clients may register
  OPENAI_APPS_CHALLENGE_TOKEN  serve this token at /.well-known/openai-apps-challenge
  II_URL_PROD, II_CANISTER_ID_PROD  the Internet Identity of /mcp
                               (default https://id.ai, rdmx6-jaaaa-aaaaa-aaadq-cai)
  II_URL, II_CANISTER_ID       the Internet Identity of /mcp-beta
                               (default https://beta.id.ai, fgte5-ciaaa-aaaad-aaatq-cai)
  IC_DASHBOARD_API             the IC dashboard API that names canisters
                               (default https://ic-api.internetcomputer.org)
  RUST_LOG                     log filter (default info)

Deploy tools:
  MCP_DEPLOY_MAX_CONCURRENT              deploys at once, one per session (default 2)
  MCP_DEPLOY_MAX_UPLOAD_BYTES            the largest bundle archive (default 64 MiB)
  MCP_DEPLOY_MAX_EXTRACTED_BYTES         the most a bundle may extract to (default 128 MiB)
  MCP_DEPLOY_MAX_STORED_BYTES            extracted bundles held in all
                                         (default: one per deploy at once, and one more)
  MCP_DEPLOY_ALLOWED_PLUGINS             sync plugins to run besides the known ones
  MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES     each sync plugin run's memory (default 4 GiB)
  MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS     each sync plugin run's compute time (default 60)
  MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS  each sync plugin run's wall-clock time (default none)

Shared sessions (several imcp2 processes behind a load balancer that is not sticky):
  IMCP2_SHARED_CANISTER_ID        the session canister; unset or empty: no sharing
  IMCP2_SHARED_IDENTITY_PEM_FILE  this node's identity, an unencrypted PEM: secp256k1
                                  (EC PRIVATE KEY or PKCS#8) or Ed25519 (PKCS#8); required
  IMCP2_SHARED_KEYS_FILE          the keyring file, `kid:base64` entries (preferred)
  IMCP2_SHARED_KEYS               the keyring inline; set exactly one of the two
  IMCP2_SHARED_IC_URL             the IC API endpoint (default https://icp-api.io)
  IMCP2_SHARED_FETCH_ROOT_KEY     1/true/yes/on: trust the root key the endpoint reports;
                                  local and test networks only, refused for mainnet (default off)
  IMCP2_SHARED_MIRROR_CAP         records mirrored, all namespaces (default 500000; 1000..=5000000)
  IMCP2_SHARED_ADOPTED_CAP        sessions each server keeps opened (default 50000; 100..=500000)
  IMCP2_SHARED_POLL_MS            change-feed poll interval in ms (default 1000; 100..=30000)
  With sharing on, GET /ready/shared answers 200 or 503 (for choosing MCP upstreams only),
  and /version has a \"shared\" block.

Deploy fleet (with sharing on: routes each session's deploy to one node, and copies uploads):
  IMCP2_DEPLOY_PEERS              every node's peer listener, name=https://host:port,...,
                                  this node included; names [a-z0-9-], the same on every node
  IMCP2_DEPLOY_SELF               this node's name in that list
  IMCP2_DEPLOY_PEER_LISTEN        the address this node's peer listener binds (e.g. 0.0.0.0:8443)
  IMCP2_DEPLOY_UPLOAD_COPIES      nodes holding each upload, the home included (default 3; 1..=255)
  IMCP2_DEPLOY_SHARED_RECORDS     share each deploy's record, and a lease per session, through
                                  the session canister (default off; with a fleet or without)
  The first three are set together or not at all. The peer channel is mutual TLS keyed by
  the keyring: nothing more to provision.

shared-config-check runs exactly the checks a start runs on the IMCP2_SHARED_* and
IMCP2_DEPLOY_* variables before it binds, reading the keyring and the identity PEM, then
stops: no network call. It prints the canister id, this node's principal, the keyring's kids
and fingerprints, and the deploy fleet with this node's peer-key fingerprint per kid, and
exits 0; a configuration a start would refuse exits 1 with the same `Error:` line (it names
the variable, never a key). With sharing off it says so and exits 0. Run it after changing
the configuration or its files, and before restarting onto them.

shared-key-check reads only the keyring (IMCP2_SHARED_KEYS_FILE or IMCP2_SHARED_KEYS), makes
no network call, and prints one line per kid, in keyring order, that is admin_set_key_check's
whole Candid argument:
  (record { kid = 2 : nat8; check = blob \"\\79\\fb...\" }) /* fingerprint 79fb9575ed18e1c5 */
Publish it with: icp canister call <canister> admin_set_key_check '<line>' -n ic
To replace a kid's different check, add `; replace = opt true` inside the record.
"
);

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// No argument: serve.
    Serve,
    /// `shared-config-check`.
    SharedConfigCheck,
    /// `shared-key-check`.
    SharedKeyCheck,
    /// `--help`, `-h`, `help`, or either after a subcommand.
    Help,
}

/// The command `args` (without the program name) ask for, or why they are not
/// one. Anything unknown is refused rather than ignored: before the
/// subcommand, the binary took no argument at all, so nothing passes any.
fn parse_command<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().collect();
    let words: Vec<Option<&str>> = args.iter().map(|a| a.to_str()).collect();
    match words.as_slice() {
        [] => Ok(Command::Serve),
        [Some("shared-config-check")] => Ok(Command::SharedConfigCheck),
        [Some("shared-key-check")] => Ok(Command::SharedKeyCheck),
        [Some("-h" | "--help" | "help")]
        | [Some("shared-config-check" | "shared-key-check"), Some("-h" | "--help")] => {
            Ok(Command::Help)
        }
        // An argument could only be a path or a setting the check would then
        // read in place of the environment serving reads, and checking other
        // inputs than a start's is what the command exists to rule out.
        [Some("shared-config-check"), ..] => {
            Err("shared-config-check takes no argument: it reads the IMCP2_SHARED_* variables \
                 and the files they name, as serving does"
                .into())
        }
        [Some("shared-key-check"), ..] => {
            Err("shared-key-check takes no argument: it reads the keyring from \
                 IMCP2_SHARED_KEYS_FILE or IMCP2_SHARED_KEYS"
                .into())
        }
        [_, ..] => Err(format!(
            "unknown argument `{}`",
            args.first().map(|a| a.to_string_lossy()).unwrap_or_default()
        )),
    }
}

/// Bind address. Honours `$PORT` (set by most PaaS), defaulting to 8000.
fn bind_address() -> String {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8000".to_string());
    format!("0.0.0.0:{port}")
}

/// Public base URL clients use to reach this server. Override with PUBLIC_URL.
fn public_url() -> String {
    std::env::var("PUBLIC_URL").unwrap_or_else(|_| "http://localhost:8000".to_string())
}

/// Directory imcp2 creates its operational files in (the persisted
/// client-registration store, and the deploy tools' records and uploaded
/// bundles). Set with `IMCP2_STATE_DIR`; defaults to the process's
/// current working directory, so a bare local run keeps `oauth-clients.json`
/// under the directory it was launched from, as before. The native deployment
/// points it at the unit's `StateDirectory` (`/var/lib/imcp2`). A relative
/// path is resolved against the working directory here, once: every path
/// derived from it is absolute, which a deploy reading an uploaded bundle
/// requires. An empty value reads as unset (the working directory), as it did
/// before the path was resolved: an empty path is not one that resolves.
fn state_dir() -> std::path::PathBuf {
    resolve_state_dir(std::env::var_os("IMCP2_STATE_DIR"))
}

fn resolve_state_dir(configured: Option<std::ffi::OsString>) -> std::path::PathBuf {
    let dir = configured
        .filter(|dir| !dir.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    std::path::absolute(&dir)
        .unwrap_or_else(|e| panic!("cannot resolve IMCP2_STATE_DIR '{}': {e}", dir.display()))
}

/// Whether to enforce strict RFC 8707 resource indicators: require a `resource`
/// naming this instance on both OAuth legs, refusing a request that omits it.
/// **On by default** — the confused-deputy token-theft path is only fully closed
/// when a missing `resource` is refused. Set `OAUTH_REQUIRE_RESOURCE` to a falsey
/// value (`0`/`false`/`no`/`off`) to fall back to lenient (tolerate a missing
/// `resource` for clients predating RFC 8707); any other value, or unset, is
/// strict.
fn require_resource() -> bool {
    match std::env::var("OAUTH_REQUIRE_RESOURCE") {
        Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"),
        Err(_) => true,
    }
}

/// The deploy tools' knobs:
///
///   * `$MCP_DEPLOY_MAX_CONCURRENT` deploys at once across sessions and
///     endpoints (default 2);
///   * `$MCP_DEPLOY_MAX_UPLOAD_BYTES` per uploaded archive, compressed
///     (default 128 MiB);
///   * `$MCP_DEPLOY_MAX_EXTRACTED_BYTES` per bundle as extracted, which is
///     what the server keeps of it (default 512 MiB);
///   * `$MCP_DEPLOY_MAX_STORED_BYTES` for every bundle the server has at
///     once, extracted (default: one bundle for each deploy at once, and one
///     more). A cap that is not set is held to one that is: the archive's
///     default to the bundle's, and the bundle's to what leaves a store that
///     is set room for that many bundles;
///   * `$MCP_DEPLOY_ALLOWED_PLUGINS`, the sha256 of each sync plugin the
///     server runs besides the ones it knows, in hex, separated by commas or
///     spaces (default: none besides);
///   * `$MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES`, `$MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS`
///     and `$MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS`, what each run of a sync
///     plugin is held to: its memory, its CPU time, and how long it may take
///     in all (default: the icp CLI's own, which are 4 GiB, 60 seconds and
///     no limit). Zero is refused: it would run no plugin.
///
/// A blank value (`NAME=`) reads as unset, as [`max_request_body_from`]
/// reads its own. A value that is not Unicode refuses to start, naming the
/// variable, rather than being read as unset; so does one that is not a
/// whole number, and one that contradicts another rather than being
/// quietly bent to fit: a count of zero (the tools run at least one
/// deploy), an archive cap over what a bundle may extract to (an archive
/// is never larger than its contents), and a store too small for one
/// bundle.
fn deploy_config() -> anyhow::Result<imcp2::deploy::DeployConfig> {
    let var = |name: &str| deploy_var(name, std::env::var(name));
    let config = deploy_config_from([
        var("MCP_DEPLOY_MAX_CONCURRENT")?.as_deref(),
        var("MCP_DEPLOY_MAX_UPLOAD_BYTES")?.as_deref(),
        var("MCP_DEPLOY_MAX_EXTRACTED_BYTES")?.as_deref(),
        var("MCP_DEPLOY_MAX_STORED_BYTES")?.as_deref(),
    ])?;
    Ok(imcp2::deploy::DeployConfig {
        allowed_plugins: allowed_plugins(var("MCP_DEPLOY_ALLOWED_PLUGINS")?.as_deref()),
        plugin_limits: plugin_limits_from([
            var("MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES")?.as_deref(),
            var("MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS")?.as_deref(),
            var("MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS")?.as_deref(),
        ])?,
        ..config
    })
}

/// One `$MCP_DEPLOY_*` variable's value (`name`'s, as `std::env::var` read
/// it): `None` when it is unset or blank — the native deploy renders a
/// variable nobody set as `NAME=` (see [`max_request_body_from`]) — and an
/// error naming it when it is not Unicode, which is a value set wrong, not
/// one left unset.
fn deploy_var(
    name: &str,
    value: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<String>> {
    use std::env::VarError;
    match value {
        Ok(v) if v.trim().is_empty() => Ok(None),
        Ok(v) => Ok(Some(v)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(raw)) => {
            Err(anyhow::anyhow!("{name} is not valid UTF-8: {raw:?}"))
        }
    }
}

/// The three `$MCP_DEPLOY_PLUGIN_MAX_*` variables' values, in the order
/// memory, compute, wall clock, as the limits a sync plugin runs under. One
/// that is unset leaves the icp CLI's default.
fn plugin_limits_from(
    [memory_bytes, compute_secs, wall_clock_secs]: [Option<&str>; 3],
) -> anyhow::Result<imcp2::deploy::PluginLimits> {
    let positive = |name: &str, value: Option<&str>| -> anyhow::Result<Option<u64>> {
        let Some(value) = value else { return Ok(None) };
        let n: u64 = value
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("{name} must be a whole number: {e}"))?;
        anyhow::ensure!(n > 0, "{name} must be at least 1: at zero no sync plugin could run");
        Ok(Some(n))
    };
    Ok(imcp2::deploy::PluginLimits {
        memory_bytes: positive("MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES", memory_bytes)?,
        compute_secs: positive("MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS", compute_secs)?,
        wall_clock: positive("MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS", wall_clock_secs)?
            .map(std::time::Duration::from_secs),
    })
}

/// `$MCP_DEPLOY_ALLOWED_PLUGINS` as its entries. Whether each is a sha256 is
/// for [`McpServer::new`] to say, which refuses to start on one
/// that is not: a list misread is a plugin wrongly refused, or wrongly run.
fn allowed_plugins(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// [`deploy_config`], from the four variables' values in the order above.
fn deploy_config_from(
    [concurrent, max_upload_bytes, max_extracted_bytes, max_stored_bytes]: [Option<&str>; 4],
) -> anyhow::Result<imcp2::deploy::DeployConfig> {
    let bytes = |name: &str, value: &str| {
        value
            .trim()
            .parse::<usize>()
            .map_err(|e| anyhow::anyhow!("{name} must be a byte count: {e}"))
    };
    let mut config = imcp2::deploy::DeployConfig::default();
    if let Some(v) = concurrent {
        config.concurrent = deploy_concurrency(v)?;
    }
    let stored = max_stored_bytes.map(|v| bytes("MCP_DEPLOY_MAX_STORED_BYTES", v)).transpose()?;
    let upload = max_upload_bytes.map(|v| bytes("MCP_DEPLOY_MAX_UPLOAD_BYTES", v)).transpose()?;
    // A cap that is not set gives way to one that is, so setting one alone
    // never contradicts a default; only two values that were both set can be
    // refused. Under a store that is set, the bundle's default is what leaves
    // the store room for one bundle for each deploy at once and one more —
    // what the store's own default is of the bundle's, the other way round —
    // but no less than an archive cap that is set, and no more than the store.
    match max_extracted_bytes {
        Some(v) => config.max_extracted_bytes = bytes("MCP_DEPLOY_MAX_EXTRACTED_BYTES", v)?,
        None => {
            if let Some(stored) = stored {
                let share = (stored / (config.concurrent.max(1) + 1)).max(1);
                let wanted = share.max(upload.unwrap_or(0)).min(stored);
                config.max_extracted_bytes = config.max_extracted_bytes.min(wanted);
            }
        }
    }
    config.max_upload_bytes =
        upload.unwrap_or_else(|| config.max_upload_bytes.min(config.max_extracted_bytes));
    anyhow::ensure!(
        config.max_extracted_bytes > 0,
        "MCP_DEPLOY_MAX_EXTRACTED_BYTES and MCP_DEPLOY_MAX_STORED_BYTES must be more than 0: a \
         server that holds no bundle takes no upload"
    );
    anyhow::ensure!(
        config.max_upload_bytes <= config.max_extracted_bytes,
        "MCP_DEPLOY_MAX_UPLOAD_BYTES ({}) must be at most MCP_DEPLOY_MAX_EXTRACTED_BYTES ({}): \
         an archive is never larger than what it extracts to",
        config.max_upload_bytes,
        config.max_extracted_bytes
    );
    if let Some(stored) = stored {
        anyhow::ensure!(
            stored >= config.max_extracted_bytes,
            "MCP_DEPLOY_MAX_STORED_BYTES ({stored}) must be at least \
             MCP_DEPLOY_MAX_EXTRACTED_BYTES ({}): a store smaller than one bundle takes none",
            config.max_extracted_bytes
        );
        config.max_stored_bytes = Some(stored);
    }
    Ok(config)
}

/// `$MCP_DEPLOY_MAX_CONCURRENT` as a count of at least one.
fn deploy_concurrency(value: &str) -> anyhow::Result<usize> {
    let count: usize = value
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("MCP_DEPLOY_MAX_CONCURRENT must be a count: {e}"))?;
    anyhow::ensure!(
        count > 0,
        "MCP_DEPLOY_MAX_CONCURRENT must be at least 1: the deploy tools cannot be capped at \
         zero deploys"
    );
    Ok(count)
}

/// The largest MCP request body the server reads, in bytes: `$MCP_MAX_REQUEST_BODY`
/// when set, else the library default ([`imcp2::DEFAULT_MAX_REQUEST_BODY`]). A
/// blank value reads as unset. Any other value that is not a whole number is a
/// configuration error and refuses to start, rather than silently running with
/// the default.
fn max_request_body() -> anyhow::Result<usize> {
    max_request_body_from(std::env::var("MCP_MAX_REQUEST_BODY"))
}

/// [`max_request_body`]'s reading of the variable. Unset means the default, and
/// so does blank: the native deploy renders a variable nobody set as `NAME=`
/// (see `deploy/native/imcp2.service`), and every variable templated there reads
/// that as unset, so this one does too rather than stop the service the day it
/// is templated. A value that is not Unicode is neither blank nor a byte count,
/// so it is refused like any other value that is not one.
fn max_request_body_from(value: Result<String, std::env::VarError>) -> anyhow::Result<usize> {
    use std::env::VarError;
    match value.as_deref().map(str::trim) {
        Err(VarError::NotPresent) | Ok("") => Ok(imcp2::DEFAULT_MAX_REQUEST_BODY),
        Ok(v) => v.parse().map_err(|e| {
            anyhow::anyhow!("MCP_MAX_REQUEST_BODY must be a byte count, got {v:?}: {e}")
        }),
        Err(VarError::NotUnicode(raw)) => {
            Err(anyhow::anyhow!("MCP_MAX_REQUEST_BODY must be a byte count, got {raw:?}"))
        }
    }
}

/// Whether to also serve the beta Internet Identity instance at `/mcp-beta`.
/// Off unless `$MCP_SERVE_BETA` is truthy (`1`/`true`/`yes`/`on`), so a
/// production deployment serves only `/mcp` (production II) and the staging
/// deployment opts in to the extra beta endpoint.
fn serve_beta() -> bool {
    std::env::var("MCP_SERVE_BETA")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Whether to advertise and accept Client ID Metadata Documents, the
/// registration mode Claude and ChatGPT prefer over DCR. **On by default**; a
/// falsey `$OAUTH_CIMD_ENABLED` (`0`/`false`/`no`/`off`) switches it off. Read
/// once and handed to every instance, so switching means setting it and
/// redeploying.
///
/// TODO: remove the variable (pass `true` to every instance) once CIMD has run
/// in production for a while; it exists only as a kill switch for the roll-out.
fn cimd_enabled() -> bool {
    cimd_enabled_by(std::env::var("OAUTH_CIMD_ENABLED").ok().as_deref())
}

fn cimd_enabled_by(value: Option<&str>) -> bool {
    !value.is_some_and(|v| {
        matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
    })
}

/// Whether to serve the Prometheus exposition at `/metrics`. Off unless
/// `$MCP_SERVE_METRICS` is truthy (`1`/`true`/`yes`/`on`).
///
/// Off by default because the default deployment shape is the exposed one: the
/// bundled Dockerfile has no proxy in front, so every registered route is on the
/// public internet. The native host opts in — its Caddy answers `/metrics` with a
/// 404, so the endpoint exists only on the app's own port. Public exposition
/// would hand out request/session/process data and a whole-registry gather per
/// request.
fn serve_metrics() -> bool {
    std::env::var("MCP_SERVE_METRICS")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// The landing site's home. The human-facing pages this origin used to serve
/// itself — the landing page and its `/privacy-policy`, `/support` and
/// `/terms` subpages — are maintained in one place, dfinity/internetcomputer-org
/// (`public/icp-mcp/`), and served at internetcomputer.org under this prefix.
/// This origin answers their old paths with permanent redirects instead of
/// copies, so every published link keeps working — the directory listings'
/// policy URLs, old bookmarks, search results — while the content exists
/// exactly once. `/status/` is not among them and is not redirected here: the
/// status dashboard is published by the fronting proxy on staging only (see
/// `SERVE_STATUS` in deploy/native); production's origin does not publish it,
/// and the public status surface is status.internetcomputer.org.
const LANDING_SITE: &str = "https://internetcomputer.org/icp-mcp";

/// The page paths this origin used to serve, each answered with a permanent
/// redirect (308) to its home under [`LANDING_SITE`]. The targets carry the
/// trailing slash the static site canonicalizes to, so a client lands in one
/// hop.
fn landing_redirects_router() -> Router {
    const PAGES: &[(&str, &str)] = &[
        ("/", "/"),
        ("/privacy-policy", "/privacy-policy/"),
        ("/support", "/support/"),
        ("/terms", "/terms/"),
    ];
    let mut router = Router::new();
    for (path, target) in PAGES {
        router = router.route(
            path,
            get(move || async move {
                axum::response::Redirect::permanent(&format!("{LANDING_SITE}{target}"))
            }),
        );
    }
    router
}

/// `GET /metrics` — the Prometheus exposition for `registry`. Its own router so
/// the gate stays one line at the call site (see [`serve_metrics`]) and the
/// handler is testable alone. Unauthenticated, like `/version`: whatever fronts
/// this process is what keeps it off the public internet.
fn metrics_router(registry: prometheus::Registry, metrics: imcp2::metrics::Metrics) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            // Clone per request so the handler stays `Fn`; both are Arc-backed.
            let (registry, metrics) = (registry.clone(), metrics.clone());
            async move {
                // Timed from the top, refresh included — the refresh is the part
                // of a scrape that can get slow.
                let started = std::time::Instant::now();

                // Recompute the session gauges just before gathering, so they are
                // exact as of this scrape.
                metrics.refresh().await;

                let encoded = {
                    use prometheus::Encoder;
                    let mut buf = Vec::new();
                    prometheus::TextEncoder::new()
                        .encode(&registry.gather(), &mut buf)
                        .map_err(|e| e.to_string())
                        .and_then(|()| String::from_utf8(buf).map_err(|e| e.to_string()))
                };
                // After the gather, so this response reports the *previous* scrape's
                // cost. A scrape cannot time itself and also contain the timing.
                metrics.observe_scrape(started.elapsed().as_secs_f64());
                match encoded {
                    Ok(body) => (
                        axum::http::StatusCode::OK,
                        [(
                            axum::http::header::CONTENT_TYPE,
                            "text/plain; version=0.0.4; charset=utf-8",
                        )],
                        body,
                    ),
                    // A scrape failure must not be silent: Prometheus reads a
                    // non-200 as the target being down, which is the honest reading.
                    Err(e) => {
                        tracing::error!(error = %e, "failed to encode metrics");
                        (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                            String::from("failed to encode metrics\n"),
                        )
                    }
                }
            }
        }),
    )
}

/// The tab icon, from forumic.com: the ICP infinity mark on transparency, so it
/// reads against both the light and dark browser chrome.
const FAVICON_SVG: &str = include_str!("assets/favicon.svg");

/// `GET /robots.txt` — keeps crawlers off the machine surface. Nothing here is
/// a security control: the paths it names are already either authenticated or
/// harmless, and robots.txt is advisory. There is no sitemap any more — the
/// human-facing pages moved to [`LANDING_SITE`] and this origin answers their
/// paths with redirects a crawler may follow — so this exists purely so the
/// MCP and probe endpoints stay out of search results.
const ROBOTS_TXT: &str = "User-agent: *\n\
    Allow: /\n\
    Disallow: /mcp\n\
    Disallow: /mcp-beta\n\
    Disallow: /version\n\
    Disallow: /ready/\n\
    Disallow: /status/\n\
    Disallow: /.well-known/\n";

/// Serve `/robots.txt` and `/favicon.svg`, each with the content type its
/// consumers expect (`text/plain` and `image/svg+xml`). The favicon stays
/// served with the landing pages gone: the connect and error screens link
/// `/favicon.svg` for their tab icon.
fn site_metadata_router() -> Router {
    Router::new()
        .route(
            "/favicon.svg",
            get(|| async {
                (
                    [
                        (axum::http::header::CONTENT_TYPE, "image/svg+xml"),
                        (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
                    ],
                    FAVICON_SVG,
                )
            }),
        )
        .route(
            "/robots.txt",
            get(|| async {
                ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], ROBOTS_TXT)
            }),
        )
}

/// The OpenAI Apps domain-verification endpoint. During a ChatGPT-directory
/// submission the portal reveals a token that
/// `GET /.well-known/openai-apps-challenge` must return VERBATIM as the whole
/// body — plain text, exactly one token, no JSON ("do not return JSON, a list
/// of tokens, or multiple tokens from the same URL"). The token is public by
/// design (the endpoint is world-readable proof of domain control); it
/// arrives as the env var `$OPENAI_APPS_CHALLENGE_TOKEN`, substituted into
/// the unit by `deploy.sh` from the repository secret of the same name, and
/// the route serves 404 while the value is unset or blank, keeping the
/// endpoint inert until a submission is actually in flight. The value is
/// trimmed so unit-file whitespace can't corrupt the exact-match comparison
/// OpenAI performs.
fn openai_apps_challenge_router(token: Option<String>) -> Router {
    let token = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    Router::new().route(
        "/.well-known/openai-apps-challenge",
        get(move || {
            let token = token.clone();
            async move {
                use axum::response::IntoResponse;
                match token {
                    Some(t) => (axum::http::StatusCode::OK, t).into_response(),
                    None => axum::http::StatusCode::NOT_FOUND.into_response(),
                }
            }
        }),
    )
}

fn main() -> anyhow::Result<()> {
    // When this process started — i.e. when the deployment last (re)started.
    // Read as the very first statement of main so it means what `/version` and
    // `imcp2_process_start_time_seconds` say it means.
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    match parse_command(std::env::args_os().skip(1)) {
        Ok(Command::Serve) => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(serve(started_at)),
        // No runtime: the check reads the environment and two files, and stops.
        Ok(Command::SharedConfigCheck) => shared_setup::shared_config_check(
            &shared_setup::process_env,
            &mut std::io::stdout().lock(),
        ),
        Ok(Command::SharedKeyCheck) => shared_setup::shared_key_check(
            &shared_setup::process_env,
            &mut std::io::stdout().lock(),
        ),
        Ok(Command::Help) => {
            print!("{HELP}");
            Ok(())
        }
        Err(problem) => {
            eprintln!("imcp2: {problem}; see `imcp2 --help`");
            std::process::exit(2);
        }
    }
}

/// Serve until asked to stop, then drain. Every configuration error surfaces
/// here, before the listener binds.
async fn serve(started_at: u64) -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".to_string().into()),
        )
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();

    // Shared sessions: read and check every setting first, so a configuration
    // that cannot work stops the process before anything else is set up.
    // Nothing here calls the canister (an unreachable one leaves the node
    // running, not ready), but the keyring and the node identity are read now.
    // `imcp2 shared-config-check` runs this same `load_config` and stops, which
    // is how a deploy learns, before restarting, that this step will pass.
    let mut share_deploys = false;
    let (shared, fleet_config) = match shared_setup::load_config(&shared_setup::process_env)? {
        Some(config) => {
            let fleet = config.settings.fleet.clone();
            share_deploys = config.settings.share_deploys;
            (Some(shared_setup::build_engine(config).await?), fleet)
        }
        None => {
            let ignored = shared_setup::ignored_vars(&shared_setup::process_env);
            if !ignored.is_empty() {
                tracing::warn!(
                    ignored = ?ignored,
                    "IMCP2_SHARED_CANISTER_ID is unset, so shared sessions are off and these \
                     settings are ignored"
                );
            }
            (None, None)
        }
    };

    // The boundary-node agent is built HERE (the deployment owns this choice)
    // and injected; a host embedding the library would pass its own instead.
    let agent = Agent::builder().with_url(IC_URL).build()?;
    tracing::info!("built ic-agent against {IC_URL}");
    let public_url = public_url();

    // One request-body cap for every instance (see `max_request_body`).
    let max_request_body = max_request_body()?;

    // Client ID Metadata Documents: on for every instance unless the deploy says no.
    let cimd_on = cimd_enabled();
    if !cimd_on {
        tracing::warn!("OAUTH_CIMD_ENABLED is off: Client ID Metadata Documents are disabled");
    }

    // The production instance is built on the one shared-sessions engine when
    // sharing is on, alone otherwise; its sibling follows it onto the same
    // engine, in a namespace of its own (the engine's mirror spans both).
    let build = |config: McpConfig| match &shared {
        Some(shared) => McpServer::with_shared_sessions(config, shared),
        None => McpServer::new(config),
    };

    // Production Internet Identity at `/mcp`: always served, and the origin's
    // default instance (it answers the plain-root discovery probes). It is
    // built over the directory all operational files live in, with the
    // deploy tools on: making it clears what the run before left behind.
    let prod = build(McpConfig {
        agent,
        instance: IiInstance::prod().map_err(anyhow::Error::msg)?,
        public_url: public_url.clone(),
        mcp_path: "/mcp".into(),
        state_dir: state_dir(),
        require_resource: require_resource(),
        cimd_enabled: cimd_on,
        // With the deploys shared, an upload outlives a restart of its node:
        // its session does too, and the session's lease keeps it to one
        // deploy at a time beside its copies.
        deploy: imcp2::deploy::DeployConfig {
            keep_uploads: share_deploys && shared.is_some(),
            ..deploy_config()?
        },
    })?
    .with_max_request_body(max_request_body);
    prod.spawn_session_reaper();
    // The process's deploy state, for the shutdown below to stop.
    let deploys = prod.deploys().clone();

    // Beta Internet Identity at `/mcp-beta`: opt in via `$MCP_SERVE_BETA`, so
    // only the staging deployment exposes it; production serves `/mcp` alone.
    // A sibling of the production instance: sessions and tokens never cross
    // the two, while the client registrations (II-agnostic) and the deploy
    // tools' slots and upload store are the process's, shared by both.
    let beta = if serve_beta() {
        let beta = prod.sibling(IiInstance::beta().map_err(anyhow::Error::msg)?, "/mcp-beta");
        beta.spawn_session_reaper();
        Some(beta)
    } else {
        None
    };

    // The deploy fleet, when the node is in one: each session's deploy hops
    // go to its home over the peer channel (docs/scoping-shared-deploys.md).
    // Joined before any router is made, since the routers read it then.
    let fleet = match (&fleet_config, &shared) {
        (Some(config), Some(shared)) => {
            let fleet = imcp2::deploy_fleet::Fleet::new(config.clone(), shared, &public_url)?;
            deploys.join_fleet(fleet.clone());
            tracing::info!(
                node = fleet.own(),
                nodes = ?config.names(),
                peer_listener = %config.listen,
                upload_copies = config.copies_in_effect(),
                "deploy fleet on: deploy hops go to each session's home over the peer channel"
            );
            Some(fleet)
        }
        _ => None,
    };

    // The deploys' records and a lease per session, shared through the
    // session canister when the node is told to: every node then answers for
    // every deploy, one node begins each, and a session has one at a time,
    // with a fleet or without. Before the process serves, as the fleet is.
    if let (true, Some(shared)) = (share_deploys, &shared) {
        let node = match &fleet {
            Some(fleet) => fleet.own().to_string(),
            // Without a fleet the node has no name but its identity.
            None => shared.status().node_principal,
        };
        deploys.share_through(shared, &node);
        tracing::info!(
            node,
            "deploy records are shared through the session canister: a deploy is claimed \
             there before it begins, with its session's lease"
        );
    }

    // Every served instance, in one list — the metrics constructor and the
    // origin-global auth-callback allow-list both want it.
    let servers: Vec<&McpServer> = std::iter::once(&prod).chain(beta.as_ref()).collect();

    // Metrics. This binary is the standalone case, so it owns the registry; an
    // embedder passes its own instead (see imcp2::metrics). The process collector
    // is registered here rather than by the library because un-namespaced
    // `process_*` belongs to the application, and this binary is the application.
    let registry = prometheus::Registry::new();
    let metrics = imcp2::metrics::Metrics::new(
        &registry,
        env!("CARGO_PKG_VERSION"),
        option_env!("GIT_SHA").unwrap_or("unknown"),
        started_at,
        &servers,
    )?;
    imcp2::metrics::register_process_collector(&registry)?;
    // The engine's `imcp2_shared_*` series, once for the process (not per
    // instance: one engine serves them all).
    if let Some(shared) = &shared {
        shared.register_metrics(&registry)?;
    }

    let mut app = Router::new()
        // The old landing-site paths: permanent redirects to their one home.
        .merge(landing_redirects_router())
        // Unauthenticated build/version probe (see `version_router`).
        .merge(version_router(prod.clone(), beta.clone(), shared.clone(), started_at))
        // `GET /ready/shared`, only when sharing is on (404 otherwise).
        .merge(shared_setup::ready_router(shared.clone()))
        // `nest_service`, not `nest`: it also forwards the bare trailing-slash
        // form (`/mcp/`), which axum's `nest` never routes into the nested router.
        .nest_service(prod.mcp_path(), prod.mcp_router())
        .merge(prod.well_known_router())
        // `/mcp` (production II) is the default instance: it owns the plain-root
        // documents that clients probing the bare origin fall back to.
        .merge(prod.root_well_known_router())
        // OpenAI Apps domain verification: inert (404) until
        // $OPENAI_APPS_CHALLENGE_TOKEN is set for a directory submission.
        .merge(openai_apps_challenge_router(std::env::var("OPENAI_APPS_CHALLENGE_TOKEN").ok()))
        // /robots.txt + /favicon.svg (the icon the connect screens link).
        .merge(site_metadata_router());

    // Prometheus exposition, only when $MCP_SERVE_METRICS opts in — see
    // `serve_metrics()`. The recording middleware below stays on either way, so
    // every deployment runs the same request path; the cost is a few atomic
    // increments per request.
    if serve_metrics() {
        app = app.merge(metrics_router(registry, metrics.clone()));
    } else {
        // Say so once, or an absent endpoint looks like a broken one.
        tracing::info!(
            "/metrics not served; set MCP_SERVE_METRICS=1 to enable (do not expose it publicly)"
        );
    }

    // Staging additionally serves the beta II instance at `/mcp-beta`.
    if let Some(beta) = &beta {
        app = app.nest_service(beta.mcp_path(), beta.mcp_router()).merge(beta.well_known_router());
    }

    // The II auth-callback allow-list is origin-global: one document declares
    // every served instance's callbacks (prod always, beta only on staging).
    // So is the app-metadata document, which names this origin on II's screens.
    let app = app
        .merge(auth_callbacks_router(&servers))
        .merge(ii_app_metadata_router())
        // Request metrics and a per-request debug log line, as separate layers so
        // an embedder can take either alone. The log keeps the full path (never
        // the query string); the metrics bound every label — see imcp2::metrics.
        .layer(axum::middleware::from_fn_with_state(
            metrics.clone(),
            imcp2::metrics::write_request_metrics,
        ))
        .layer(axum::middleware::from_fn(imcp2::metrics::write_request_logs));

    // The peer listener: the deploy hops of the fleet's other nodes, and the
    // fleet's own routes, over TLS keyed by the keyring. It keeps serving
    // until the deploys have ended, for the answers of the ones forwarded
    // here to reach their clients.
    let peer_stop = tokio_util::sync::CancellationToken::new();
    let mut peer_listener = None;
    if let (Some(fleet), Some(config)) = (&fleet, &fleet_config) {
        let mut peer_app = Router::new().nest_service(prod.mcp_path(), prod.mcp_router());
        let mut mounts = vec![prod.mcp_path().to_string()];
        if let Some(beta) = &beta {
            peer_app = peer_app.nest_service(beta.mcp_path(), beta.mcp_router());
            mounts.push(beta.mcp_path().to_string());
        }
        let peer_app = peer_app.merge(fleet.routes());
        let listener = tokio::net::TcpListener::bind(config.listen)
            .await
            .map_err(|e| anyhow::anyhow!("binding the peer listener on {}: {e}", config.listen))?;
        tracing::info!("peer listener on {}", config.listen);
        peer_listener =
            Some(tokio::spawn(fleet.clone().serve(listener, peer_app, mounts, peer_stop.clone())));
    }

    let bind = bind_address();
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    match beta.as_ref() {
        Some(beta) => tracing::info!(
            "listening on http://{bind}  (MCP at {} and {}, OAuth under each mount)",
            prod.mcp_path(),
            beta.mcp_path(),
        ),
        None => tracing::info!(
            "listening on http://{bind}  (MCP at {}, OAuth under it)",
            prod.mcp_path(),
        ),
    }
    // Drain-then-cancel, on ALL exit paths. `with_graceful_shutdown` stops
    // accepting new connections and drains the in-flight ones first; only then
    // do we cancel the rmcp services' tokens (via McpServer::shutdown). Ordering
    // matters: cancelling asks rmcp to terminate active sessions, so cancelling
    // before the drain would cut the very in-flight MCP requests we want to
    // finish. Capturing the result rather than `?`-ing it means an unexpected
    // serve error (accept failure, etc.) still cancels the tokens before the
    // error propagates. (Stateless, no long-lived SSE, so there's nothing for
    // the tokens to cut post-drain.)
    //
    // The one request a drain cannot wait out is a deploy: it lasts minutes,
    // and the unit is given seconds to stop (`TimeoutStopSec`). So deploys
    // are told to stop when the signal arrives, before the drain: each ends
    // at its next step with the canisters it had created, which the calls
    // following it answer with, and the drain waits for those answers like
    // any other response.
    //
    // The drain is not the whole of the wait, though. A stopped deploy with
    // a canister call in flight waits for its answer, which is what names a
    // canister the call created — and a deploy is held by no connection, so
    // nothing holds the drain open for it. So once the drain is done the
    // deploys are waited for too, for a bounded time, before anything is
    // cancelled: each writes its result down as it ends, for the server that
    // starts next to answer with.
    //
    // With sharing on, the pending activity reports go to the canister at the
    // same time, bounded so a canister that does not answer cannot hold the
    // stop past systemd's TimeoutStopSec (they only keep sessions from an idle
    // purge). Side by side, the two waits fit inside it; one after the other
    // they might not.
    let stopping = {
        let deploys = deploys.clone();
        async move {
            shutdown_signal().await;
            deploys.stop();
        }
    };
    let serve_result = axum::serve(listener, app).with_graceful_shutdown(stopping).await;
    let flush = async {
        let Some(shared) = &shared else { return };
        if tokio::time::timeout(SHARED_FLUSH_TIMEOUT, shared.flush()).await.is_err() {
            tracing::warn!(
                "the shared-session activity reports were not sent within {SHARED_FLUSH_TIMEOUT:?}; \
                 dropped"
            );
        }
    };
    let (deploys_ended, ()) = tokio::join!(deploys.stopped(), flush);
    if !deploys_ended {
        tracing::warn!("a deploy had not ended when the server stopped waiting for it");
    }
    // The hand-backs and the other messages to the fleet's holders go out
    // before the peer listener closes.
    if let Some(fleet) = &fleet {
        fleet.flush(FLEET_FLUSH_TIMEOUT).await;
    }
    // The peer listener closes once the streams it carries have ended: the
    // answers of the deploys forwarded here go out before the services that
    // write them are shut down.
    peer_stop.cancel();
    if let Some(peer_listener) = peer_listener {
        if tokio::time::timeout(PEER_DRAIN_TIMEOUT, peer_listener).await.is_err() {
            tracing::warn!(
                "the peer listener's connections had not closed within {PEER_DRAIN_TIMEOUT:?}"
            );
        }
    }
    // Detaching the servers stops the engine's sync loop.
    prod.shutdown();
    if let Some(beta) = &beta {
        beta.shutdown();
    }
    serve_result?;
    Ok(())
}

/// How long the shutdown waits for the messages to the fleet's other holders.
const FLEET_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long the shutdown waits for the peer listener's connections to finish
/// the streams they carry, once the deploys have ended.
const PEER_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long the shutdown waits for the shared-session activity reports.
const SHARED_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// `GET /version`: an unauthenticated build/version probe so operators and the
/// status dashboard can confirm exactly which deployment is live: the running
/// commit (baked in at build time via GIT_SHA), the build time (BUILD_TIME),
/// and when this process started (= last redeployment). Timestamps are Unix
/// epoch seconds (or null when unknown).
///
/// With sharing on it also carries `shared`, the engine's
/// [`imcp2::SharedStatus`]: where this node stands with the session canister.
/// With sharing off the key is absent, so the document is exactly what it was
/// before the feature.
fn version_router(
    prod: McpServer,
    beta: Option<McpServer>,
    shared: Option<SharedSessions>,
    started_at: u64,
) -> Router {
    // Which II each served mount hands off to. Built once (fixed for the process)
    // and cloned per request. This is the only way an external monitor can learn
    // the pairing: neither the mount path nor the origin implies it —
    // `mcp.internetcomputer.org` pairs with `id.ai`, not with
    // `internetcomputer.org` — and `II_URL`/`II_URL_PROD` can move the origins at
    // runtime, so reporting the resolved value beats any list a monitor hardcodes.
    // Only served instances are listed, so `/mcp-beta` appears iff $MCP_SERVE_BETA
    // put it on the router.
    let instances = serde_json::Value::Array(
        std::iter::once(&prod)
            .chain(beta.as_ref())
            .map(|s| {
                let i = s.instance();
                serde_json::json!({
                    "name": i.name,
                    "mcp_path": s.mcp_path(),
                    "ii_origin": i.ii_url,
                    "ii_canister": i.ii_canister.to_text(),
                })
            })
            .collect(),
    );
    Router::new().route(
        "/version",
        get(move || {
            // Clone the Arc-backed handles per request so the handler stays
            // `Fn` (reusable across requests) while the async body owns them.
            let (prod, beta, shared) = (prod.clone(), beta.clone(), shared.clone());
            let instances = instances.clone();
            async move {
                // Per-instance session gauges, each from one lock + iteration
                // of the session map:
                // - live_sessions: authenticated sessions whose II grant has
                //   not yet expired. Tracks the grant lifecycle — an idle
                //   session still counts; only expiry removes it, or II
                //   reporting the grant gone (replaced by a newer
                //   connection, or revoked), checked every 10 minutes.
                // - active_sessions: the subset also seen requesting within the
                //   activity window (~15 min) — a ballpark of who is working
                //   right now, for timing a low-disruption redeploy.
                // Beta reports zero when the staging instance isn't served.
                // With sharing on, both count the sessions open on THIS node.
                let prod = prod.session_gauges().await;
                let beta = match &beta {
                    Some(b) => Some(b.session_gauges().await),
                    None => None,
                };
                let (beta_live, beta_active) = beta.map(|g| (g.live, g.active)).unwrap_or((0, 0));
                let mut body = serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "commit": option_env!("GIT_SHA").unwrap_or("unknown"),
                    "built_at": option_env!("BUILD_TIME").and_then(|s| s.parse::<u64>().ok()),
                    "started_at": started_at,
                    // The II instances this origin actually serves: mount path,
                    // the II origin that mount hands off to, and that II's
                    // canister id. A status monitor needs this to probe the
                    // right II — the pairing is not derivable from the origin.
                    "instances": instances,
                    // Per-instance count of live sessions: authenticated
                    // sessions with a non-expired II grant. A session counts
                    // from grant redemption until its grant expires, idle or
                    // not, or until II reports the grant gone.
                    "live_sessions": { "prod": prod.live, "beta": beta_live },
                    // Per-instance count of active sessions: the subset of live
                    // sessions that also made a request within the ~15-min
                    // activity window. Use this (not live_sessions) to time a
                    // redeploy for minimal disruption.
                    "active_sessions": { "prod": prod.active, "beta": beta_active },
                });
                if let (Some(shared), Some(fields)) = (&shared, body.as_object_mut()) {
                    // Nothing in the status is secret (ids, positions, kids
                    // with their public fingerprints, ages).
                    let status = serde_json::to_value(shared.status()).unwrap_or_else(|e| {
                        tracing::error!(error = %e, "failed to serialize the shared status");
                        serde_json::Value::Null
                    });
                    fields.insert("shared".into(), status);
                }
                Json(body)
            }
        }),
    )
}

/// Resolves when the process is asked to stop, so `axum` drains in-flight
/// requests before exit rather than being cut mid-response. The per-instance
/// cancellation tokens are cancelled by the caller *after* the drain completes,
/// not here (see the call site).
///
/// Handles BOTH signals: an interactive run is stopped with `SIGINT` (Ctrl-C),
/// but `systemctl stop`/`restart` sends **`SIGTERM`** — which this previously did
/// not catch, so a redeploy killed the process abruptly and severed in-flight
/// requests. We now wait on either.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // If the SIGTERM handler can't be installed, fall back to SIGINT only
        // rather than aborting startup.
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!("could not install SIGTERM handler ({e}); draining on SIGINT only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutdown signal received; draining in-flight requests");
}

#[cfg(test)]
mod tests {
    use super::{
        landing_redirects_router, metrics_router, openai_apps_challenge_router, parse_command,
        serve_metrics, site_metadata_router, version_router, Command, HELP,
    };
    use imcp2::{Agent, IiInstance, McpConfig, McpServer, SharedSessions, IC_URL};

    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// An empty `IMCP2_STATE_DIR` is the working directory, as an unset one
    /// is, and whatever is configured comes out absolute.
    #[test]
    fn an_empty_state_dir_reads_as_unset() {
        let cwd = std::path::absolute(".").unwrap();
        assert_eq!(super::resolve_state_dir(None), cwd);
        assert_eq!(super::resolve_state_dir(Some("".into())), cwd);
        let relative = super::resolve_state_dir(Some("state".into()));
        assert!(relative.is_absolute(), "{}", relative.display());
        assert!(relative.ends_with("state"), "{}", relative.display());
    }

    /// What the server holds follows from how many deploys it runs and how
    /// large a bundle may be, unless it is set; and values that contradict
    /// one another are refused, not bent to fit.
    #[test]
    fn the_deploy_limits_follow_one_another_unless_told_otherwise() {
        const MIB: usize = 1024 * 1024;
        let config = super::deploy_config_from([None; 4]).unwrap();
        assert_eq!(config.concurrent, 2);
        assert_eq!((config.max_upload_bytes, config.max_extracted_bytes), (128 * MIB, 512 * MIB));
        // Two running and one more.
        assert_eq!(config.stored_bytes(), 3 * 512 * MIB as u64);
        assert_eq!(config.limits().extracted_bytes, 512 * MIB as u64);

        let config =
            super::deploy_config_from([Some("3"), Some("1000"), Some(" 5000 "), None]).unwrap();
        assert_eq!((config.concurrent, config.max_upload_bytes), (3, 1000));
        assert_eq!(config.stored_bytes(), 4 * 5000);
        let config = super::deploy_config_from([None, None, None, Some("999999999")]).unwrap();
        assert_eq!(config.stored_bytes(), 999_999_999);

        // A cap set alone holds the defaults under it, where it is smaller
        // than they are: what started a server before the defaults grew
        // still does.
        let config = super::deploy_config_from([None, None, Some("67108864"), None]).unwrap();
        assert_eq!((config.max_upload_bytes, config.max_extracted_bytes), (64 * MIB, 64 * MIB));
        assert_eq!(config.stored_bytes(), 3 * 64 * MIB as u64);
        let config = super::deploy_config_from([None, None, None, Some("402653184")]).unwrap();
        // Two running and one more still fit in the store that was set.
        assert_eq!((config.max_upload_bytes, config.max_extracted_bytes), (128 * MIB, 128 * MIB));
        assert_eq!(config.stored_bytes(), 384 * MIB as u64);
        // An archive cap that is set holds the bundle's default up to it,
        // inside the store; one the store cannot hold is still refused.
        let config =
            super::deploy_config_from([None, Some("67108864"), None, Some("134217728")]).unwrap();
        assert_eq!((config.max_upload_bytes, config.max_extracted_bytes), (64 * MIB, 64 * MIB));
        assert_eq!(config.stored_bytes(), 128 * MIB as u64);
        // A cap of nothing is refused, not passed down to the caps under it.
        for zero in [[None, None, Some("0"), None], [None, None, None, Some("0")]] {
            let refused = super::deploy_config_from(zero).unwrap_err().to_string();
            assert!(refused.contains("more than 0"), "{refused}");
        }
        let over_store = super::deploy_config_from([None, Some("2000"), None, Some("1000")]);
        assert!(over_store.unwrap_err().to_string().contains("at most"));
        let config = super::deploy_config_from([Some("1"), None, None, Some("1000")]).unwrap();
        assert_eq!((config.max_upload_bytes, config.max_extracted_bytes), (500, 500));
        assert_eq!(config.stored_bytes(), 1000);

        let archive_over = super::deploy_config_from([None, Some("2000"), Some("1000"), None]);
        assert!(archive_over.unwrap_err().to_string().contains("at most"));
        let small = super::deploy_config_from([None, Some("10"), Some("1000"), Some("999")]);
        assert!(small.unwrap_err().to_string().contains("at least"));
        assert!(super::deploy_config_from([None, Some("lots"), None, None]).is_err());
        assert!(super::deploy_config_from([None, None, Some("-1"), None]).is_err());
    }

    /// What a sync plugin is held to is the icp CLI's own unless set, and a
    /// value that would run no plugin, or is no number, refuses to start.
    #[test]
    fn plugin_limits_are_read_from_the_environment() {
        use imcp2::deploy::PluginLimits;
        assert_eq!(super::plugin_limits_from([None; 3]).unwrap(), PluginLimits::default());
        let set = super::plugin_limits_from([Some("536870912"), Some(" 30 "), Some("600")]);
        assert_eq!(
            set.unwrap(),
            PluginLimits {
                memory_bytes: Some(512 << 20),
                compute_secs: Some(30),
                wall_clock: Some(std::time::Duration::from_secs(600)),
            }
        );
        assert!(super::plugin_limits_from([Some("0"), None, None]).is_err());
        assert!(super::plugin_limits_from([None, Some("soon"), None]).is_err());
        assert!(super::plugin_limits_from([None, None, Some("-1")]).is_err());
    }

    /// The plugins an operator adds are a list, however it is punctuated,
    /// and one that is not a hash stops the server from starting.
    #[test]
    fn the_plugins_an_operator_allows_are_read_as_a_list() {
        assert!(super::allowed_plugins(None).is_empty());
        assert!(super::allowed_plugins(Some("  , ")).is_empty());
        let (a, b) = ("a".repeat(64), "B".repeat(64));
        let listed = super::allowed_plugins(Some(&format!(" {a},{b}\n{a} ")));
        assert_eq!(listed, [a.clone(), b, a]);

        use super::{Agent, IiInstance, McpConfig, McpServer, IC_URL};
        let dir = tempfile::tempdir().unwrap();
        let server = |allowed_plugins| {
            McpServer::new(McpConfig {
                agent: Agent::builder().with_url(IC_URL).build().unwrap(),
                instance: IiInstance::prod().unwrap(),
                public_url: "https://mcp.example.com".into(),
                mcp_path: "/mcp".into(),
                state_dir: dir.path().to_path_buf(),
                require_resource: true,
                cimd_enabled: true,
                deploy: imcp2::deploy::DeployConfig { allowed_plugins, ..Default::default() },
            })
        };
        let Err(refused) = server(vec!["nope".into()]) else {
            panic!("a server started with a plugin list it could not read");
        };
        assert!(refused.to_string().contains("not the sha256 of a plugin"), "{refused}");
        server(listed).unwrap();
    }

    /// A `$MCP_DEPLOY_*` variable that is blank reads as unset, as one that
    /// is absent does; one that is not Unicode is refused, naming it, and
    /// not mistaken for one that is absent.
    #[test]
    fn a_deploy_variable_blank_is_unset_and_not_unicode_is_refused() {
        use super::deploy_var;
        use std::env::VarError;
        let name = "MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES";
        assert_eq!(deploy_var(name, Err(VarError::NotPresent)).unwrap(), None);
        for blank in ["", " ", "\t", " \n"] {
            assert_eq!(deploy_var(name, Ok(blank.into())).unwrap(), None, "{blank:?}");
        }
        assert_eq!(deploy_var(name, Ok(" 12 ".into())).unwrap().as_deref(), Some(" 12 "));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = std::ffi::OsString::from_vec(vec![b'1', b'2', 0xff]);
            let err = deploy_var(name, Err(VarError::NotUnicode(raw)))
                .expect_err("a value that is not Unicode is not an unset one");
            assert!(err.to_string().contains(name), "{err}");
        }
    }

    /// The deploy cap is a count of at least one: zero is refused at startup
    /// rather than quietly served as one.
    #[test]
    fn a_deploy_cap_of_zero_is_refused() {
        assert_eq!(super::deploy_concurrency(" 3 ").unwrap(), 3);
        let zero = super::deploy_concurrency("0").unwrap_err().to_string();
        assert!(zero.contains("at least 1"), "{zero}");
        assert!(super::deploy_concurrency("two").is_err());
    }

    /// `OAUTH_CIMD_ENABLED`'s reading: on unless it says off.
    #[test]
    fn cimd_opt_out_values() {
        use super::cimd_enabled_by;
        let on = [None, Some(""), Some(" "), Some("1"), Some("true"), Some("yes"), Some("on")];
        for value in on.into_iter().chain([Some("disabled"), Some("2")]) {
            assert!(cimd_enabled_by(value), "{value:?} should leave CIMD on");
        }
        for value in [Some("0"), Some("false"), Some("No"), Some("OFF"), Some(" 0 ")] {
            assert!(!cimd_enabled_by(value), "{value:?} should switch CIMD off");
        }
    }

    /// `MCP_MAX_REQUEST_BODY`'s reading: the default when it is unset or blank,
    /// and an error (which `main` refuses to start on) for anything else that is
    /// not a byte count. That includes a value that is not Unicode, which
    /// `std::env::var` reports as an error too and which must not be mistaken
    /// for the variable being absent.
    #[test]
    fn max_request_body_values() {
        use super::max_request_body_from;
        use std::env::VarError;

        let unset = max_request_body_from(Err(VarError::NotPresent));
        assert_eq!(unset.unwrap(), imcp2::DEFAULT_MAX_REQUEST_BODY);

        // Blank is how the deploy unit renders a variable nobody set.
        for blank in ["", " ", "\t", " \n"] {
            let read = max_request_body_from(Ok(blank.into()));
            assert_eq!(read.unwrap(), imcp2::DEFAULT_MAX_REQUEST_BODY, "{blank:?}");
        }

        for (value, bytes) in [("1048576", 1 << 20), (" 65536 ", 65536), ("1", 1)] {
            let read = max_request_body_from(Ok(value.into()));
            assert_eq!(read.unwrap(), bytes, "{value:?}");
        }

        for value in ["4MiB", "4 MiB", "-1", "1.5", "1e6", "0x400", "yes"] {
            let err = max_request_body_from(Ok(value.into())).expect_err(value);
            assert!(err.to_string().contains("MCP_MAX_REQUEST_BODY"), "{value:?}: {err}");
        }

        // Unix lets a variable hold any bytes; these are a number followed by
        // one that is not UTF-8.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw = std::ffi::OsString::from_vec(vec![b'6', b'4', 0xff]);
            let err = max_request_body_from(Err(VarError::NotUnicode(raw)))
                .expect_err("a value that is not Unicode is not a byte count");
            assert!(err.to_string().contains("MCP_MAX_REQUEST_BODY"), "{err}");
        }
    }

    /// The exposition must be **off** unless asked for, and the ask must be
    /// explicit. This is the security-relevant half of the gate: the native host
    /// has a proxy answering `/metrics` with a 404, but the bundled `Dockerfile` on
    /// a PaaS has no proxy at all, so a default-on endpoint would publish request
    /// volumes, session counts and process memory — and hand out a registry-wide
    /// gather per request — on a deployment path we ship.
    ///
    /// Truthiness only, matching `MCP_SERVE_BETA`: anything else, including the
    /// plausible-looking `MCP_SERVE_METRICS=please`, leaves it off. `$MCP_SERVE_BETA`
    /// is untouched here — the two gates are independent and this is the only test
    /// that writes this process-global variable.
    #[test]
    fn the_metrics_endpoint_is_off_unless_explicitly_enabled() {
        std::env::remove_var("MCP_SERVE_METRICS");
        assert!(!serve_metrics(), "unset must mean off");
        for on in ["1", "true", "yes", "on", "TRUE", " on "] {
            std::env::set_var("MCP_SERVE_METRICS", on);
            assert!(serve_metrics(), "{on:?} should enable the endpoint");
        }
        for off in ["", "0", "false", "no", "off", "please", "2", "-1"] {
            std::env::set_var("MCP_SERVE_METRICS", off);
            assert!(!serve_metrics(), "{off:?} must not enable the endpoint");
        }
        std::env::remove_var("MCP_SERVE_METRICS");
    }

    /// When it *is* served: the exposition renders the caller's registry, carries
    /// the text format's version in its content type (Prometheus negotiates on it),
    /// and records its own cost — a scrape that quietly got slow is how a target
    /// starts being dropped for timing out, and the resulting gap looks like an
    /// outage that never happened.
    #[tokio::test]
    async fn metrics_endpoint_renders_the_registry_and_times_the_previous_scrape() {
        let registry = prometheus::Registry::new();
        let metrics =
            imcp2::metrics::Metrics::new(&registry, "1.2.3", "abc1234", 1_700_000_000, &[])
                .unwrap();
        let app = metrics_router(registry, metrics);

        let scrape = |app: axum::Router| async move {
            let resp = app
                .oneshot(Request::get("/metrics").body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let content_type =
                resp.headers().get("content-type").map(|v| v.to_str().unwrap().to_string());
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap(), content_type)
        };

        let (status, body, content_type) = scrape(app.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("text/plain; version=0.0.4; charset=utf-8"));
        assert!(body.contains(r#"imcp2_build_info{commit="abc1234",version="1.2.3"} 1"#), "{body}");
        assert!(body.contains("imcp2_process_start_time_seconds 1700000000"), "{body}");
        // Its own timing cannot appear in the response that produced it.
        assert!(body.contains("imcp2_metrics_scrape_duration_seconds_count 0"), "{body}");

        // The next one reports the previous one's cost.
        let (_, body, _) = scrape(app).await;
        assert!(body.contains("imcp2_metrics_scrape_duration_seconds_count 1"), "{body}");
    }

    async fn fetch(path: &str) -> (StatusCode, String, Option<String>) {
        let resp = site_metadata_router()
            .oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let content_type =
            resp.headers().get("content-type").map(|v| v.to_str().unwrap().to_string());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap(), content_type)
    }

    // With the pages moved out, robots.txt only keeps crawlers off the machine
    // surface — and must no longer advertise a sitemap this origin doesn't
    // serve.
    #[tokio::test]
    async fn robots_excludes_the_machine_surface_and_names_no_sitemap() {
        let (status, body, content_type) = fetch("/robots.txt").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("text/plain; charset=utf-8"));
        for path in ["/mcp", "/mcp-beta", "/version", "/ready/", "/status/", "/.well-known/"] {
            assert!(body.contains(&format!("Disallow: {path}\n")), "{path} missing:\n{body}");
        }
        assert!(!body.contains("Sitemap:"), "no sitemap is served any more:\n{body}");
    }

    // Every page this origin used to serve itself answers with a permanent
    // redirect to its one home on the landing site — canonical trailing-slash
    // form, so a client lands in one hop. The absolute targets are pinned: a
    // typo'd LANDING_SITE would otherwise ship a working-looking 308 to
    // nowhere.
    #[tokio::test]
    async fn old_page_paths_redirect_permanently_to_the_landing_site() {
        for (path, target) in [
            ("/", "https://internetcomputer.org/icp-mcp/"),
            ("/privacy-policy", "https://internetcomputer.org/icp-mcp/privacy-policy/"),
            ("/support", "https://internetcomputer.org/icp-mcp/support/"),
            ("/terms", "https://internetcomputer.org/icp-mcp/terms/"),
        ] {
            let resp = landing_redirects_router()
                .oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT, "{path}");
            let location =
                resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
            assert_eq!(location, target, "{path}");
        }
    }

    #[tokio::test]
    async fn favicon_is_served_as_a_cacheable_svg() {
        let resp = site_metadata_router()
            .oneshot(Request::get("/favicon.svg").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let header = |n: &str| resp.headers().get(n).map(|v| v.to_str().unwrap().to_string());
        assert_eq!(header("content-type").as_deref(), Some("image/svg+xml"));
        assert_eq!(header("cache-control").as_deref(), Some("public, max-age=86400"));
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let svg = String::from_utf8(body.to_vec()).unwrap();
        assert!(svg.contains("<svg"), "{svg}");
        // Transparent, so the browser's own chrome shows through in either theme.
        assert!(!svg.contains("<rect"), "the mark must stay transparent: {svg}");
    }

    async fn challenge(token: Option<&str>) -> (StatusCode, String, Option<String>) {
        let app = openai_apps_challenge_router(token.map(str::to_string));
        let resp = app
            .oneshot(
                Request::get("/.well-known/openai-apps-challenge")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let content_type =
            resp.headers().get("content-type").map(|v| v.to_str().unwrap().to_string());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap(), content_type)
    }

    // The endpoint must return ONLY the token (plain text, no JSON wrapper):
    // OpenAI compares the whole body against the token it revealed in the
    // portal. Trimming guards against unit-file whitespace breaking that
    // exact match.
    #[tokio::test]
    async fn openai_challenge_serves_the_bare_token_when_configured() {
        let (status, body, content_type) = challenge(Some(" tok-123\n")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "tok-123");
        assert!(content_type.unwrap().starts_with("text/plain"));
    }

    // Unset or blank means no submission is in flight: the endpoint stays
    // inert rather than serving an empty body OpenAI would fail against.
    #[tokio::test]
    async fn openai_challenge_is_404_when_unset_or_blank() {
        for token in [None, Some(""), Some("   \n")] {
            let (status, body, _) = challenge(token).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "token {token:?}");
            assert_eq!(body, "", "token {token:?}");
        }
    }

    /// The command line: nothing serves, the subcommand and help are
    /// recognised, and anything else is refused (exit 2) rather than ignored.
    #[test]
    fn the_command_line_selects_one_command() {
        let parse = |args: &[&str]| parse_command(args.iter().map(std::ffi::OsString::from));
        assert_eq!(parse(&[]), Ok(Command::Serve));
        assert_eq!(parse(&["shared-config-check"]), Ok(Command::SharedConfigCheck));
        assert_eq!(parse(&["shared-key-check"]), Ok(Command::SharedKeyCheck));
        for help in [
            &["--help"][..],
            &["-h"],
            &["help"],
            &["shared-config-check", "--help"],
            &["shared-config-check", "-h"],
            &["shared-key-check", "--help"],
            &["shared-key-check", "-h"],
        ] {
            assert_eq!(parse(help), Ok(Command::Help), "{help:?}");
        }
        assert_eq!(parse(&["serve"]), Err("unknown argument `serve`".into()));
        assert_eq!(parse(&["--port", "8000"]), Err("unknown argument `--port`".into()));
        assert_eq!(parse(&["config-check"]), Err("unknown argument `config-check`".into()));
        let extra = parse(&["shared-key-check", "/etc/imcp2/keys"]).unwrap_err();
        assert!(extra.starts_with("shared-key-check takes no argument"), "{extra}");
        for extra in
            [&["shared-config-check", "/etc/imcp2/keys"][..], &["shared-config-check", "-v"]]
        {
            let refused = parse(extra).unwrap_err();
            assert!(refused.starts_with("shared-config-check takes no argument"), "{refused}");
        }
        // The help names every variable the binary reads, and both
        // subcommands.
        for name in [
            "PORT",
            "PUBLIC_URL",
            "IMCP2_STATE_DIR",
            "MCP_SERVE_BETA",
            "MCP_SERVE_METRICS",
            "MCP_MAX_REQUEST_BODY",
            "OAUTH_REQUIRE_RESOURCE",
            "OAUTH_CIMD_ENABLED",
            "OAUTH_ALLOWED_REDIRECT_PREFIXES",
            "OPENAI_APPS_CHALLENGE_TOKEN",
            "II_URL_PROD",
            "II_CANISTER_ID_PROD",
            "II_URL,",
            "II_CANISTER_ID ",
            "IC_DASHBOARD_API",
            "RUST_LOG",
            "MCP_DEPLOY_MAX_CONCURRENT",
            "MCP_DEPLOY_MAX_UPLOAD_BYTES",
            "MCP_DEPLOY_MAX_EXTRACTED_BYTES",
            "MCP_DEPLOY_MAX_STORED_BYTES",
            "MCP_DEPLOY_ALLOWED_PLUGINS",
            "MCP_DEPLOY_PLUGIN_MAX_MEMORY_BYTES",
            "MCP_DEPLOY_PLUGIN_MAX_COMPUTE_SECS",
            "MCP_DEPLOY_PLUGIN_MAX_WALL_CLOCK_SECS",
            "IMCP2_SHARED_CANISTER_ID",
            "IMCP2_SHARED_IDENTITY_PEM_FILE",
            "IMCP2_SHARED_KEYS_FILE",
            "IMCP2_SHARED_KEYS ",
            "IMCP2_SHARED_IC_URL",
            "IMCP2_SHARED_FETCH_ROOT_KEY",
            "IMCP2_SHARED_MIRROR_CAP",
            "IMCP2_SHARED_ADOPTED_CAP",
            "IMCP2_SHARED_POLL_MS",
            "IMCP2_DEPLOY_PEERS",
            "IMCP2_DEPLOY_SELF",
            "IMCP2_DEPLOY_PEER_LISTEN",
            "IMCP2_DEPLOY_UPLOAD_COPIES",
            "IMCP2_DEPLOY_SHARED_RECORDS",
            "shared-config-check",
            "shared-key-check",
            "/ready/shared",
            r#"record { kid = 2 : nat8; check = blob "\79\fb...""#,
        ] {
            assert!(HELP.contains(name), "the help lacks {name:?}");
        }
    }

    /// The binary's `/mcp` server, alone or on `shared`, over a throwaway
    /// operational directory, which lives as long as the returned guard.
    fn prod_server(shared: Option<&SharedSessions>) -> (tempfile::TempDir, McpServer) {
        let dir = tempfile::tempdir().unwrap();
        let config = McpConfig {
            agent: Agent::builder().with_url(IC_URL).build().unwrap(),
            instance: IiInstance::prod().unwrap(),
            public_url: "https://mcp.example.com".into(),
            mcp_path: "/mcp".into(),
            state_dir: dir.path().to_path_buf(),
            require_resource: true,
            cimd_enabled: true,
            deploy: Default::default(),
        };
        let server = match shared {
            Some(shared) => McpServer::with_shared_sessions(config, shared),
            None => McpServer::new(config),
        };
        (dir, server.unwrap())
    }

    async fn get_json(router: axum::Router, path: &str) -> (StatusCode, serde_json::Value) {
        let resp = router
            .oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// Sharing off: `/version` is what it always was, with no `shared` key.
    #[tokio::test]
    async fn version_has_no_shared_key_when_sharing_is_off() {
        let (_dir, prod) = prod_server(None);
        let (status, body) =
            get_json(version_router(prod, None, None, 1_700_000_000), "/version").await;
        assert_eq!(status, StatusCode::OK);
        let keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "active_sessions",
                "built_at",
                "commit",
                "instances",
                "live_sessions",
                "started_at",
                "version"
            ]
        );
        assert_eq!(body["started_at"], 1_700_000_000);
        assert_eq!(body["instances"][0]["mcp_path"], "/mcp");
    }

    /// Sharing on: `/version` carries the engine's status under `shared`. The
    /// canister is unreachable, so the node is up and ready on nothing yet,
    /// and every kid is `unknown` with its public fingerprint.
    #[tokio::test]
    async fn version_reports_the_shared_status_when_sharing_is_on() {
        let shared = crate::shared_setup::unreachable_engine();
        let (_dir, prod) = prod_server(Some(&shared));
        let (status, body) =
            get_json(version_router(prod, None, Some(shared), 1_700_000_000), "/version").await;
        assert_eq!(status, StatusCode::OK);
        let block = &body["shared"];
        let node = {
            use imcp2::ic_agent::Identity;
            imcp2::ic_agent::identity::BasicIdentity::from_raw_key(&[7u8; 32]).sender().unwrap()
        };
        assert_eq!(block["canister_id"], "rdmx6-jaaaa-aaaaa-aaadq-cai");
        assert_eq!(block["node_principal"], node.to_text());
        for flag in ["up", "ready", "synced", "identity_refused", "loop_running"] {
            assert_eq!(block[flag], false, "{flag}");
        }
        for unknown in ["epoch", "sealing_kid", "key_checks_version", "clock_skew_s"] {
            assert!(block[unknown].is_null(), "{unknown}: {}", block[unknown]);
        }
        assert_eq!(block["instances"], serde_json::json!(["prod"]));
        assert_eq!(
            block["kids"],
            serde_json::json!([
                { "kid": 2, "fingerprint": "79fb9575ed18e1c5", "state": "unknown", "sealing": false },
                { "kid": 1, "fingerprint": "eaf48e9dd7cc754f", "state": "unknown", "sealing": false },
            ])
        );
        // The rest of the document is unchanged.
        assert_eq!(body["live_sessions"], serde_json::json!({ "prod": 0, "beta": 0 }));
    }
}
