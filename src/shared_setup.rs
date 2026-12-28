//! Shared sessions in the `imcp2` binary (this file is the binary's, not the
//! library's): the `IMCP2_SHARED_*` settings, this node's identity and the
//! deployment keyring, the engine built from them, the `GET /ready/shared`
//! probe, and the `imcp2 shared-config-check` and `imcp2 shared-key-check`
//! subcommands.
//!
//! Every way the configuration can be wrong is found here, before the server
//! binds, and refused with a message that names the variable and never quotes
//! a key: a node that cannot share must not start serving as if it could. The
//! whole of that is one step, [`load_config`], which `imcp2
//! shared-config-check` runs alone, so a deploy can learn whether the new
//! binary would start on a host's files before it restarts onto them. The
//! canister itself is never needed to start: an unreachable canister leaves the
//! node running and not ready (`/ready/shared` 503) until it answers.
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `IMCP2_SHARED_CANISTER_ID` | The session canister; sharing is on exactly when it is set | unset: off |
//! | `IMCP2_SHARED_IDENTITY_PEM_FILE` | This node's identity (secp256k1 or Ed25519 PEM, unencrypted) | required |
//! | `IMCP2_SHARED_KEYS_FILE` | The keyring file (preferred) | one of the two |
//! | `IMCP2_SHARED_KEYS` | The keyring inline | one of the two |
//! | `IMCP2_SHARED_IC_URL` | The IC API endpoint the node calls the canister through | [`IC_URL`] |
//! | `IMCP2_SHARED_FETCH_ROOT_KEY` | Trust the root key that endpoint reports (local and test networks only) | off |
//! | `IMCP2_SHARED_MIRROR_CAP` | Records mirrored, all namespaces | 500 000 |
//! | `IMCP2_SHARED_ADOPTED_CAP` | Sessions each server keeps opened | 50 000 |
//! | `IMCP2_SHARED_POLL_MS` | Interval of the change-feed poll | 1000 |
//! | `IMCP2_DEPLOY_PEERS` | The deploy fleet's nodes, `name=https://host:port,…`, this one included | unset: no fleet |
//! | `IMCP2_DEPLOY_SELF` | This node's name in that list | with the peers |
//! | `IMCP2_DEPLOY_PEER_LISTEN` | The address this node's peer listener binds | with the peers |
//! | `IMCP2_DEPLOY_UPLOAD_COPIES` | How many nodes hold each upload, the home included | 3 |
//! | `IMCP2_DEPLOY_SHARED_RECORDS` | Share each deploy's record, and a lease per session, through the session canister | off |
//!
//! The `IMCP2_DEPLOY_*` settings make a deploy fleet
//! ([`imcp2::deploy_fleet`], `docs/scoping-shared-deploys.md`): given with
//! sharing on, the first three together. `IMCP2_DEPLOY_SHARED_RECORDS` needs
//! sharing on, with a fleet or without: with it every node answers for every
//! deploy, one node begins each, and a session has one at a time
//! (`docs/scoping-shared-deploys.md` §7.10). A blank value counts as unset
//! everywhere.

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _};
use axum::{routing::get, Router};
use base64::Engine as _;
use candid::Principal;
use imcp2::deploy_fleet::{FleetConfig, FleetConfigError};
use imcp2::ic_agent::identity::{BasicIdentity, PemError, Secp256k1Identity};
use imcp2::ic_agent::Identity;
use imcp2::shared::peer_key_fingerprint;
use imcp2::{Agent, SealingKeys, SharedSessions, SharedSessionsConfig, IC_URL};
use zeroize::Zeroizing;

/// Turns sharing on: the session canister's id.
pub(crate) const CANISTER_ID: &str = "IMCP2_SHARED_CANISTER_ID";
/// The PEM file of this node's identity.
pub(crate) const IDENTITY_PEM_FILE: &str = "IMCP2_SHARED_IDENTITY_PEM_FILE";
/// The keyring, as a file (preferred: an environment can be read by every
/// process of the same user, a root-only file or systemd credential cannot).
pub(crate) const KEYS_FILE: &str = "IMCP2_SHARED_KEYS_FILE";
/// The keyring, inline.
pub(crate) const KEYS: &str = "IMCP2_SHARED_KEYS";
/// The IC API endpoint of the node's canister calls.
pub(crate) const IC_URL_VAR: &str = "IMCP2_SHARED_IC_URL";
/// Whether to trust the root key that endpoint reports.
pub(crate) const FETCH_ROOT_KEY: &str = "IMCP2_SHARED_FETCH_ROOT_KEY";
/// [`SharedSessionsConfig::mirror_cap`].
pub(crate) const MIRROR_CAP: &str = "IMCP2_SHARED_MIRROR_CAP";
/// [`SharedSessionsConfig::adopted_cap`].
pub(crate) const ADOPTED_CAP: &str = "IMCP2_SHARED_ADOPTED_CAP";
/// [`SharedSessionsConfig::poll_interval`], in milliseconds.
pub(crate) const POLL_MS: &str = "IMCP2_SHARED_POLL_MS";

/// The deploy fleet's nodes, `name=https://host:port,…`, this one included.
pub(crate) const DEPLOY_PEERS: &str = "IMCP2_DEPLOY_PEERS";
/// This node's name in [`DEPLOY_PEERS`].
pub(crate) const DEPLOY_SELF: &str = "IMCP2_DEPLOY_SELF";
/// The address this node's peer listener binds.
pub(crate) const DEPLOY_PEER_LISTEN: &str = "IMCP2_DEPLOY_PEER_LISTEN";
/// How many nodes hold each upload, the home included.
pub(crate) const DEPLOY_UPLOAD_COPIES: &str = "IMCP2_DEPLOY_UPLOAD_COPIES";
/// Whether the node shares its deploys' records, and a lease per session,
/// through the session canister.
pub(crate) const DEPLOY_SHARED_RECORDS: &str = "IMCP2_DEPLOY_SHARED_RECORDS";

/// Every shared-sessions variable, to say which are ignored while sharing is
/// off (a canister id forgotten in a drop-in is easier to spot that way).
const ALL_VARS: [&str; 14] = [
    CANISTER_ID,
    IDENTITY_PEM_FILE,
    KEYS_FILE,
    KEYS,
    IC_URL_VAR,
    FETCH_ROOT_KEY,
    MIRROR_CAP,
    ADOPTED_CAP,
    POLL_MS,
    DEPLOY_PEERS,
    DEPLOY_SELF,
    DEPLOY_PEER_LISTEN,
    DEPLOY_UPLOAD_COPIES,
    DEPLOY_SHARED_RECORDS,
];

/// The accepted [`MIRROR_CAP`]: at about 300 B a record, 1000 records is a
/// mirror that evicts constantly and 5 000 000 is 1.5 GB, close to what the
/// native unit's `MemoryMax=2G` allows the whole process.
const MIRROR_CAP_RANGE: (usize, usize) = (1_000, 5_000_000);
/// The accepted [`ADOPTED_CAP`] (per server): below 100 a handful of active
/// users fills the cache and the rest get 503; above 500 000 opened sessions
/// (each holding its delegation material) outgrow the memory budget.
const ADOPTED_CAP_RANGE: (usize, usize) = (100, 500_000);
/// The accepted [`POLL_MS`]: polls are free queries but still load the
/// boundary nodes, so not faster than ten a second; and not slower than the
/// 30 s after which a silent query path counts as down.
const POLL_MS_RANGE: (u64, u64) = (100, 30_000);

/// The hosts of the mainnet API endpoints. With one of them, fetching the
/// root key would replace the key compiled into the agent with whatever the
/// endpoint (or anyone in between) reports, so it is refused.
const MAINNET_DOMAINS: [&str; 3] = ["icp-api.io", "ic0.app", "icp0.io"];

/// How long one root-key fetch may take. Startup waits this long for the
/// first, then carries on and retries in the background: a local replica
/// answers at once, and one that is not up yet must not hold the startup.
const ROOT_KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest pause between two background root-key fetches.
const ROOT_KEY_MAX_PAUSE: Duration = Duration::from_secs(30);

/// The DER content of the OIDs a node identity's key may name: the PKCS#8
/// algorithms, and the one curve of an EC key.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256K1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x0a];

/// The node identities the canister can be called with, for messages.
const SUPPORTED_KEYS: &str =
    "an unencrypted secp256k1 key (PKCS#8 `PRIVATE KEY`, as `icp identity export` writes it, or \
    `EC PRIVATE KEY`, as `openssl ecparam -name secp256k1 -genkey` writes it) or Ed25519 key \
    (PKCS#8 `PRIVATE KEY`, as `openssl genpkey -algorithm ed25519` writes it)";

/// Reads one environment variable: the process environment in production, a
/// map in tests (which must not race on the process-global environment).
pub(crate) type Env<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The process environment, as an [`Env`].
pub(crate) fn process_env(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// `name`'s value, trimmed; `None` when unset or blank.
fn text(env: Env, name: &str) -> anyhow::Result<Option<String>> {
    let Some(value) = env(name) else { return Ok(None) };
    let value = value.into_string().map_err(|_| anyhow!("{name} is not valid UTF-8"))?;
    let value = value.trim();
    Ok((!value.is_empty()).then(|| value.to_string()))
}

/// As [`text`], for a value that is a secret: it is zeroized when dropped, and
/// no error quotes it.
fn secret_text(env: Env, name: &str) -> anyhow::Result<Option<Zeroizing<String>>> {
    let Some(value) = env(name) else { return Ok(None) };
    let value =
        Zeroizing::new(value.into_string().map_err(|_| anyhow!("{name} is not valid UTF-8"))?);
    Ok((!value.trim().is_empty()).then_some(value))
}

/// A switch: `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off` (any case), unset
/// or blank being off. Strict, unlike the binary's other switches, because
/// this one weakens verification: a typo must not decide it.
fn switch(env: Env, name: &str) -> anyhow::Result<bool> {
    let Some(value) = text(env, name)? else { return Ok(false) };
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("{name} must be 1/true/yes/on or 0/false/no/off, got `{value}`"),
    }
}

/// A whole number in `lo..=hi`, or `None` when unset (the engine's default).
fn bounded<T>(env: Env, name: &str, (lo, hi): (T, T)) -> anyhow::Result<Option<T>>
where
    T: std::str::FromStr + PartialOrd + fmt::Display + Copy,
{
    let Some(value) = text(env, name)? else { return Ok(None) };
    let parsed = value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse::<T>().ok())
        .flatten()
        .filter(|n| (lo..=hi).contains(n));
    match parsed {
        Some(n) => Ok(Some(n)),
        None => bail!("{name} must be a whole number in {lo}..={hi}, got `{value}`"),
    }
}

/// Where the keyring comes from.
pub(crate) enum KeyringSource {
    /// [`KEYS_FILE`].
    File(PathBuf),
    /// [`KEYS`], zeroized when dropped.
    Inline(Zeroizing<String>),
}

impl fmt::Debug for KeyringSource {
    /// The file's path, or that the keyring is inline; never the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
            Self::Inline(_) => f.write_str("Inline(<redacted>)"),
        }
    }
}

impl KeyringSource {
    /// The keyring's source: exactly one of [`KEYS_FILE`] and [`KEYS`]. Both
    /// set is refused rather than one silently winning: a node holding another
    /// keyring than the operator thinks would seal under a key its peers lack.
    pub(crate) fn from_env(env: Env) -> anyhow::Result<Self> {
        match (text(env, KEYS_FILE)?, secret_text(env, KEYS)?) {
            (Some(_), Some(_)) => bail!(
                "both {KEYS_FILE} and {KEYS} are set: set only one (the file is preferred: \
                 any process of the same user can read an environment)"
            ),
            (Some(path), None) => Ok(Self::File(PathBuf::from(path))),
            (None, Some(spec)) => Ok(Self::Inline(spec)),
            (None, None) => bail!(
                "no shared-sessions keyring: set {KEYS_FILE} (preferred) or {KEYS} to the \
                 deployment keyring (`kid:base64` entries)"
            ),
        }
    }

    /// Read and parse the keyring. The errors name the entry or the file, never
    /// a key ([`imcp2::KeysError`]).
    pub(crate) fn load(&self) -> anyhow::Result<SealingKeys> {
        match self {
            Self::File(path) => {
                SealingKeys::from_file(path).map_err(|e| anyhow!("{KEYS_FILE}: {e}"))
            }
            Self::Inline(spec) => SealingKeys::parse(spec).map_err(|e| anyhow!("{KEYS}: {e}")),
        }
    }
}

/// The shared-sessions settings, read from the environment and checked, but
/// with no file read yet.
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) canister_id: Principal,
    pub(crate) identity_pem_file: PathBuf,
    pub(crate) keyring: KeyringSource,
    /// Already parsed, so the agent builder (which panics on a bad URL) never
    /// sees one it could refuse.
    pub(crate) ic_url: url::Url,
    pub(crate) fetch_root_key: bool,
    pub(crate) mirror_cap: Option<usize>,
    pub(crate) adopted_cap: Option<usize>,
    pub(crate) poll_interval: Option<Duration>,
    /// The deploy fleet this node is part of, `None` when it is not.
    pub(crate) fleet: Option<FleetConfig>,
    /// Whether deploys are shared through the session canister
    /// ([`DEPLOY_SHARED_RECORDS`]).
    pub(crate) share_deploys: bool,
}

impl Settings {
    /// The settings, or `None` when sharing is off ([`CANISTER_ID`] unset or
    /// blank, whatever else is set).
    pub(crate) fn from_env(env: Env) -> anyhow::Result<Option<Self>> {
        let Some(canister_id) = text(env, CANISTER_ID)? else { return Ok(None) };
        let canister_id = parse_canister_id(&canister_id)?;
        let Some(identity_pem_file) = text(env, IDENTITY_PEM_FILE)? else {
            bail!(
                "{IDENTITY_PEM_FILE} is required with {CANISTER_ID}: the PEM file of this node's \
                 identity, whose principal is on the canister's allow-list"
            );
        };
        let identity_pem_file = PathBuf::from(identity_pem_file);
        let keyring = KeyringSource::from_env(env)?;
        let ic_url = parse_ic_url(text(env, IC_URL_VAR)?.as_deref().unwrap_or(IC_URL))?;
        let fetch_root_key = switch(env, FETCH_ROOT_KEY)?;
        if fetch_root_key && is_mainnet(&ic_url) {
            bail!(
                "{FETCH_ROOT_KEY} is on with the mainnet endpoint {ic_url}: refused. Fetching the \
                 root key trusts whatever the endpoint reports instead of the key built into the \
                 agent; it is only for a local or test replica (set {IC_URL_VAR} to it)"
            );
        }
        Ok(Some(Self {
            canister_id,
            identity_pem_file,
            keyring,
            ic_url,
            fetch_root_key,
            mirror_cap: bounded(env, MIRROR_CAP, MIRROR_CAP_RANGE)?,
            adopted_cap: bounded(env, ADOPTED_CAP, ADOPTED_CAP_RANGE)?,
            poll_interval: bounded(env, POLL_MS, POLL_MS_RANGE)?.map(Duration::from_millis),
            fleet: fleet_from_env(env)?,
            share_deploys: switch(env, DEPLOY_SHARED_RECORDS)?,
        }))
    }
}

/// The deploy fleet `env` describes: [`DEPLOY_PEERS`], [`DEPLOY_SELF`] and
/// [`DEPLOY_PEER_LISTEN`] together, or none of them (no fleet), and
/// [`DEPLOY_UPLOAD_COPIES`] only with them. Each error names the variable.
fn fleet_from_env(env: Env) -> anyhow::Result<Option<FleetConfig>> {
    let peers = text(env, DEPLOY_PEERS)?;
    let own = text(env, DEPLOY_SELF)?;
    let listen = text(env, DEPLOY_PEER_LISTEN)?;
    let copies = text(env, DEPLOY_UPLOAD_COPIES)?;
    let (peers, own, listen) = match (peers, own, listen) {
        (Some(peers), Some(own), Some(listen)) => (peers, own, listen),
        (None, None, None) if copies.is_none() => return Ok(None),
        (None, None, None) => bail!(
            "{DEPLOY_UPLOAD_COPIES} is set without a deploy fleet: set {DEPLOY_PEERS}, \
             {DEPLOY_SELF} and {DEPLOY_PEER_LISTEN} as well, or unset it"
        ),
        (peers, own, listen) => {
            let unset: Vec<&str> =
                [(DEPLOY_PEERS, peers), (DEPLOY_SELF, own), (DEPLOY_PEER_LISTEN, listen)]
                    .into_iter()
                    .filter_map(|(name, value)| value.is_none().then_some(name))
                    .collect();
            bail!(
                "a deploy fleet needs {DEPLOY_PEERS}, {DEPLOY_SELF} and {DEPLOY_PEER_LISTEN} \
                 together: {} unset",
                unset.join(" and ")
            )
        }
    };
    FleetConfig::parse(&peers, &own, &listen, copies.as_deref()).map(Some).map_err(|e| {
        let name = match e {
            FleetConfigError::Peers(_) => DEPLOY_PEERS,
            FleetConfigError::Own(_) => DEPLOY_SELF,
            FleetConfigError::Listen(_) => DEPLOY_PEER_LISTEN,
            FleetConfigError::Copies(_) => DEPLOY_UPLOAD_COPIES,
        };
        anyhow!("{name}: {e}")
    })
}

/// The shared-sessions variables set while sharing is off, which are then
/// ignored. Names only.
pub(crate) fn ignored_vars(env: Env) -> Vec<&'static str> {
    ALL_VARS
        .into_iter()
        .filter(|name| env(name).is_some_and(|v| v.to_str().is_none_or(|v| !v.trim().is_empty())))
        .collect()
}

/// A canister id: a principal of the opaque class (its last byte 0x01), which
/// rules out the anonymous, management and self-authenticating principals an
/// operator might paste by mistake.
fn parse_canister_id(text: &str) -> anyhow::Result<Principal> {
    let principal = Principal::from_text(text)
        .map_err(|e| anyhow!("{CANISTER_ID}=`{text}` is not a principal ({e})"))?;
    if principal.as_slice().last() != Some(&0x01) {
        bail!("{CANISTER_ID}=`{text}` is a principal but not a canister id");
    }
    Ok(principal)
}

/// An `http(s)` URL with a host.
fn parse_ic_url(text: &str) -> anyhow::Result<url::Url> {
    let url =
        url::Url::parse(text).map_err(|e| anyhow!("{IC_URL_VAR}=`{text}` is not a URL ({e})"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("{IC_URL_VAR}=`{text}` must be an http:// or https:// URL with a host");
    }
    Ok(url)
}

/// Whether `url` is a mainnet API endpoint ([`MAINNET_DOMAINS`] or a
/// subdomain of one).
fn is_mainnet(url: &url::Url) -> bool {
    let Some(host) = url.host_str() else { return false };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    MAINNET_DOMAINS.iter().any(|domain| {
        host == *domain || host.strip_suffix(domain).is_some_and(|h| h.ends_with('.'))
    })
}

/// Whether `url`'s host is this machine.
fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// This node's identity for the canister.
pub(crate) struct NodeIdentity {
    pub(crate) identity: Box<dyn Identity>,
    /// `secp256k1` or `Ed25519`.
    pub(crate) key_type: &'static str,
    /// The principal the canister's allow-list must hold.
    pub(crate) principal: Principal,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("key_type", &self.key_type)
            .field("principal", &self.principal.to_text())
            .finish_non_exhaustive()
    }
}

/// Load this node's identity from its PEM file. The file's bytes are zeroized
/// once read, and no error quotes them.
pub(crate) fn load_identity(path: &Path) -> anyhow::Result<NodeIdentity> {
    let pem = Zeroizing::new(
        std::fs::read(path)
            .with_context(|| format!("{IDENTITY_PEM_FILE}: cannot read {}", path.display()))?,
    );
    identity_from_pem(&pem)
        .map_err(|problem| anyhow!("{IDENTITY_PEM_FILE} ({}) {problem}", path.display()))
}

/// One PEM block: its label, its base64 body (zeroized when dropped), and
/// whether it says it is encrypted.
struct PemBlock {
    label: String,
    base64: Zeroizing<String>,
    encrypted: bool,
}

/// The blocks of a PEM file. Text outside blocks is ignored, as OpenSSL does.
/// The problems it reports never quote the file.
fn pem_blocks(text: &str) -> Result<Vec<PemBlock>, String> {
    let mut blocks = Vec::new();
    let mut open: Option<PemBlock> = None;
    for line in text.lines().map(str::trim) {
        if let Some(label) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----"))
        {
            if open.is_some() {
                return Err("is not a valid PEM file (a block begins inside another)".into());
            }
            open = Some(PemBlock {
                label: label.to_string(),
                base64: Zeroizing::new(String::new()),
                encrypted: label.contains("ENCRYPTED"),
            });
        } else if let Some(label) =
            line.strip_prefix("-----END ").and_then(|l| l.strip_suffix("-----"))
        {
            match open.take() {
                Some(block) if block.label == label => blocks.push(block),
                _ => return Err("is not a valid PEM file (an END line matches no BEGIN)".into()),
            }
        } else if let Some(block) = open.as_mut() {
            if line.contains(':') {
                // An RFC 1421 header (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: …`),
                // which only an OpenSSL "traditional" encrypted key carries.
                block.encrypted |= line.contains("ENCRYPTED");
            } else {
                block.base64.push_str(line);
            }
        }
    }
    if open.is_some() {
        return Err("is not a valid PEM file (a block has no END line)".into());
    }
    if blocks.is_empty() {
        return Err("is not a PEM file (it has no -----BEGIN line)".into());
    }
    Ok(blocks)
}

/// The labels of `blocks`, for a message: the ones that look like labels, so
/// a mangled file never has a fragment of its body quoted.
fn describe_labels(blocks: &[PemBlock]) -> String {
    let labels: Vec<&str> = blocks
        .iter()
        .map(|b| {
            let plausible = b.label.len() <= 40
                && b.label
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b' ');
            if plausible {
                b.label.as_str()
            } else {
                "an unrecognized block"
            }
        })
        .collect();
    labels.join(", ")
}

/// This node's identity from the PEM text of its key (see [`SUPPORTED_KEYS`]).
/// The error completes a sentence that starts with the file's name.
fn identity_from_pem(pem: &[u8]) -> Result<NodeIdentity, String> {
    let text =
        std::str::from_utf8(pem).map_err(|_| "is not a PEM file (it is not text)".to_string())?;
    let blocks = pem_blocks(text)?;
    if blocks.iter().any(|b| b.encrypted) {
        return Err(format!(
            "holds an encrypted key, which imcp2 cannot open: give it {SUPPORTED_KEYS}, and \
             protect the file instead (root-only, passed as a systemd credential)"
        ));
    }
    let private: Vec<&PemBlock> =
        blocks.iter().filter(|b| b.label.ends_with("PRIVATE KEY")).collect();
    let block = match private.as_slice() {
        [block] => *block,
        [] => {
            return Err(format!(
                "holds no private key (found: {}); expected {SUPPORTED_KEYS}",
                describe_labels(&blocks)
            ))
        }
        _ => return Err("holds more than one private key: keep exactly this node's one".into()),
    };
    let (identity, key_type): (Box<dyn Identity>, &'static str) = match block.label.as_str() {
        "EC PRIVATE KEY" => {
            // ic-agent reads the scalar of a SEC1 key without looking at the
            // curve it names, so a P-256 key would load as a secp256k1 one
            // (another principal than the operator's tools show): refused here.
            match sec1_curve(&block_der(block)?) {
                Some(None | Some(OID_SECP256K1)) => {}
                Some(Some(_)) => {
                    return Err(format!(
                        "holds an EC key on another curve than secp256k1; expected {SUPPORTED_KEYS}"
                    ))
                }
                None => return Err("holds an EC PRIVATE KEY that is not a valid SEC1 key".into()),
            }
            (Box::new(secp256k1(pem)?) as Box<dyn Identity>, "secp256k1")
        }
        "PRIVATE KEY" => {
            let der = block_der(block)?;
            match pkcs8_algorithm(&der) {
                Some(OID_ED25519) => (Box::new(ed25519(&der)?) as Box<dyn Identity>, "Ed25519"),
                Some(OID_EC_PUBLIC_KEY) => {
                    (Box::new(secp256k1(pem)?) as Box<dyn Identity>, "secp256k1")
                }
                Some(_) => {
                    return Err(format!(
                        "holds a PKCS#8 key of an unsupported algorithm; expected {SUPPORTED_KEYS}"
                    ))
                }
                None => return Err("holds a PRIVATE KEY that is not a valid PKCS#8 key".into()),
            }
        }
        _ => {
            return Err(format!(
                "holds a key of an unsupported type ({}); expected {SUPPORTED_KEYS}",
                describe_labels(std::slice::from_ref(block))
            ))
        }
    };
    let principal = identity
        .sender()
        .map_err(|_| "holds a key no principal could be derived from".to_string())?;
    Ok(NodeIdentity { identity, key_type, principal })
}

/// The DER inside `block` (zeroized when dropped).
fn block_der(block: &PemBlock) -> Result<Zeroizing<Vec<u8>>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(block.base64.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| format!("is not a valid PEM file (its {} is not base64)", block.label))
}

/// The curve a SEC1 `ECPrivateKey` names (its OID's content), `Some(None)`
/// when it names none: `SEQUENCE { INTEGER 1, OCTET STRING privateKey, [0]
/// ECParameters OPTIONAL, [1] publicKey OPTIONAL }`. `None` when it is not one.
fn sec1_curve(der: &[u8]) -> Option<Option<&[u8]>> {
    let (key, _) = der_element(der, 0x30)?;
    let (_version, rest) = der_element(key, 0x02)?;
    let (_private_key, rest) = der_element(rest, 0x04)?;
    match der_element(rest, 0xa0) {
        Some((parameters, _)) => Some(Some(der_element(parameters, 0x06)?.0)),
        None => Some(None),
    }
}

/// A secp256k1 identity from the whole PEM file (ic-agent finds the key block
/// itself, SEC1 or PKCS#8, and checks a PKCS#8 key's curve). Its error is not
/// passed on: some of its variants quote bytes of the input.
fn secp256k1(pem: &[u8]) -> Result<Secp256k1Identity, String> {
    Secp256k1Identity::from_pem(pem).map_err(|e| match e {
        PemError::UnsupportedKeyCurve(..) => {
            format!("holds an EC key on another curve than secp256k1; expected {SUPPORTED_KEYS}")
        }
        _ => format!(
            "holds an EC key that is not a valid secp256k1 key (another curve, an invalid scalar \
             or a damaged file); expected {SUPPORTED_KEYS}"
        ),
    })
}

/// An Ed25519 identity from a PKCS#8 `PrivateKeyInfo` (v1, or v2 with the
/// public key after the private one, including a nonconforming v2 encoding
/// some older tools wrote): its `privateKey` is an OCTET STRING holding the
/// 32-byte seed as another OCTET STRING (RFC 8410).
fn ed25519(der: &[u8]) -> Result<BasicIdentity, String> {
    let malformed = || "holds an Ed25519 PRIVATE KEY that is not a valid PKCS#8 key".to_string();
    let (info, _) = der_element(der, 0x30).ok_or_else(malformed)?;
    let (_version, rest) = der_element(info, 0x02).ok_or_else(malformed)?;
    let (_algorithm, rest) = der_element(rest, 0x30).ok_or_else(malformed)?;
    let (private_key, _) = der_element(rest, 0x04).ok_or_else(malformed)?;
    let (seed, trailing) = der_element(private_key, 0x04).ok_or_else(malformed)?;
    if !trailing.is_empty() {
        return Err(malformed());
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    if seed.len() != raw.len() {
        return Err(malformed());
    }
    raw.copy_from_slice(seed);
    Ok(BasicIdentity::from_raw_key(&raw))
}

/// The algorithm OID (its content bytes) of a PKCS#8 `PrivateKeyInfo`:
/// `SEQUENCE { INTEGER version, SEQUENCE { OID algorithm, … }, … }`.
fn pkcs8_algorithm(der: &[u8]) -> Option<&[u8]> {
    let (info, _) = der_element(der, 0x30)?;
    let (_version, rest) = der_element(info, 0x02)?;
    let (algorithm, _) = der_element(rest, 0x30)?;
    let (oid, _) = der_element(algorithm, 0x06)?;
    Some(oid)
}

/// The DER element of `tag` at the start of `input`, as (content, the rest);
/// `None` when it is another tag or does not fit. Lengths up to two bytes,
/// which covers every key this reads.
fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=2).contains(&count) {
            return None;
        }
        let bytes = rest.get(..count)?;
        (bytes.iter().fold(0usize, |len, &b| (len << 8) | usize::from(b)), rest.get(count..)?)
    };
    let content = rest.get(..len)?;
    Some((content, rest.get(len..)?))
}

/// The shared-sessions configuration with the files it names read: the
/// [`Settings`], the keyring and this node's identity. Making one is the whole
/// of what serving checks of the shared-sessions configuration before it binds;
/// what follows ([`build_engine`]) builds an agent from values already checked
/// here, which reads nothing more and makes no call until it is used, and
/// fetches the root key over the network when asked. See [`load_config`].
#[derive(Debug)]
pub(crate) struct LoadedConfig {
    pub(crate) settings: Settings,
    pub(crate) keys: SealingKeys,
    pub(crate) node: NodeIdentity,
}

/// The shared-sessions configuration `env` describes, read and checked, or
/// `None` when sharing is off: [`Settings::from_env`] (every variable, the IC
/// URL and the root-key rules included), then the keyring, then the node
/// identity (every PEM rule, the SEC1 curve check included). Synchronous, and
/// no network call.
///
/// Serving and `imcp2 shared-config-check` both come through here and nowhere
/// else, so the check passes exactly when a start would get past its
/// configuration, and both report the same first problem: a check that only
/// resembled this step would let a deploy pass a host that then refuses to
/// start (design record §6.10).
pub(crate) fn load_config(env: Env) -> anyhow::Result<Option<LoadedConfig>> {
    let Some(settings) = Settings::from_env(env)? else { return Ok(None) };
    let keys = settings.keyring.load()?;
    let node = load_identity(&settings.identity_pem_file)?;
    Ok(Some(LoadedConfig { settings, keys, node }))
}

/// The engine for `config` ([`load_config`] has read the keyring and the node
/// identity, and startup has already failed on either): a dedicated agent
/// signed with that identity and verifying query signatures (separate from the
/// anonymous agent the servers call II with), the root key fetched when asked,
/// and the tuning applied. No canister call: the sync loop starts with the
/// first server's session reaper.
pub(crate) async fn build_engine(config: LoadedConfig) -> anyhow::Result<SharedSessions> {
    let LoadedConfig { settings, keys, node } = config;
    let (principal, key_type) = (node.principal, node.key_type);
    let agent = Agent::builder()
        .with_url(settings.ic_url.as_str())
        .with_boxed_identity(node.identity)
        // ic-agent's default, stated: the mirror decides which sessions this
        // node honours, so a query answer must be the subnet's, not one
        // replica's.
        .with_verify_query_signatures(true)
        .build()
        .context("building the shared-sessions agent")?;
    if settings.fetch_root_key {
        fetch_root_key(&agent, &settings.ic_url).await;
    }

    let keyring = describe_keyring(&keys);
    let mut cfg = SharedSessionsConfig::new(agent, settings.canister_id, keys);
    if let Some(cap) = settings.mirror_cap {
        cfg.mirror_cap = cap;
    }
    if let Some(cap) = settings.adopted_cap {
        cfg.adopted_cap = cap;
    }
    if let Some(interval) = settings.poll_interval {
        cfg.poll_interval = interval;
    }

    tracing::info!(
        canister_id = %settings.canister_id,
        node_principal = %principal,
        node_key = key_type,
        ic_url = %settings.ic_url,
        fetch_root_key = settings.fetch_root_key,
        mirror_cap = cfg.mirror_cap,
        adopted_cap = cfg.adopted_cap,
        poll_interval = ?cfg.poll_interval,
        "shared sessions on: the canister's allow-list must hold node_principal"
    );
    tracing::info!(
        %keyring,
        "shared-sessions keyring: new values are sealed under the first kid, in this order, \
         whose key check the canister publishes; until one matches, this node seals and serves \
         no shared session"
    );
    Ok(SharedSessions::new(cfg))
}

/// `kid 2 (fingerprint …), kid 1 (fingerprint …)`, in keyring order: public
/// names of the keys, for logs.
fn describe_keyring(keys: &SealingKeys) -> String {
    keys.kids()
        .map(|kid| format!("kid {kid} (fingerprint {})", keys.fingerprint(kid).unwrap_or_default()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Replace the agent's built-in mainnet root key with the one `url` reports.
/// Tried once at startup (bounded); if that fails the node starts anyway and a
/// background task keeps trying, since calls fail verification (so the node
/// stays not ready) until it succeeds. The agent's clones share its root key,
/// so the engine's copy sees the fetched one.
async fn fetch_root_key(agent: &Agent, url: &url::Url) {
    if is_loopback(url) {
        tracing::info!(
            %url,
            "{FETCH_ROOT_KEY} is on: trusting the root key this local replica reports"
        );
    } else {
        tracing::warn!(
            %url,
            "{FETCH_ROOT_KEY} is on for a remote endpoint: the canister's answers are verified \
             against whatever root key it reports. Only for a test network you control; never \
             for production"
        );
    }
    match tokio::time::timeout(ROOT_KEY_FETCH_TIMEOUT, agent.fetch_root_key()).await {
        Ok(Ok(())) => tracing::info!(%url, "fetched the root key"),
        first => {
            let error = match first {
                Ok(Err(e)) => e.to_string(),
                _ => format!("no answer within {ROOT_KEY_FETCH_TIMEOUT:?}"),
            };
            tracing::warn!(
                %url,
                %error,
                "could not fetch the root key; retrying in the background (this node is not \
                 ready until it succeeds)"
            );
            let (agent, url) = (agent.clone(), url.clone());
            tokio::spawn(async move {
                let mut pause = Duration::from_secs(1);
                loop {
                    tokio::time::sleep(pause).await;
                    match tokio::time::timeout(ROOT_KEY_FETCH_TIMEOUT, agent.fetch_root_key()).await
                    {
                        Ok(Ok(())) => {
                            tracing::info!(%url, "fetched the root key");
                            return;
                        }
                        Ok(Err(e)) => tracing::debug!(%url, error = %e, "root key fetch failed"),
                        Err(_) => tracing::debug!(%url, "root key fetch timed out"),
                    }
                    pause = (pause * 2).min(ROOT_KEY_MAX_PAUSE);
                }
            });
        }
    }
}

/// `GET /ready/shared`: 200 `ready` when this node can serve shared sessions
/// ([`SharedSessions::ready`]), else 503 `not ready`; not routed (so 404) when
/// sharing is off.
///
/// For a load balancer choosing upstreams **for the MCP routes only**. Never
/// feed it into a gateway's global health or a liveness check: a node stays
/// ready through a canister outage on purpose (it still serves every mirrored
/// session), and a check that drained nodes on canister trouble would drain
/// all of them at once. Unauthenticated, like `/version`; it reveals one bit.
pub(crate) fn ready_router(shared: Option<SharedSessions>) -> Router {
    let Some(shared) = shared else { return Router::new() };
    Router::new().route(
        "/ready/shared",
        get(move || {
            let ready = shared.ready();
            async move {
                let (status, body) = if ready {
                    (axum::http::StatusCode::OK, "ready\n")
                } else {
                    (axum::http::StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
                };
                (
                    status,
                    [
                        (axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (axum::http::header::CACHE_CONTROL, "no-store"),
                    ],
                    body,
                )
            }
        }),
    )
}

/// `imcp2 shared-config-check`: [`load_config`], the step serving runs on the
/// `IMCP2_SHARED_*` environment before it binds, and nothing after it: no
/// agent, no runtime, no network call. A deploy runs it with the NEW binary
/// against the host's files while the old process still serves, so a keyring
/// or identity that binary would refuse fails the deploy instead of restarting
/// the host into an exit loop (`Restart=always` retrying a process that exits
/// at once).
///
/// It prints what it read, all of it public: the canister id, this node's
/// principal (the one the canister's allow-list must hold) and key type, the
/// endpoint and the root-key switch, and the keyring's kids with their
/// fingerprints in sealing order, as the start logs them. A refusal is the
/// error a start returns, which `main` prints as its `Error:` line (naming the
/// variable, never quoting a key) before exiting 1; nothing is printed to `out`
/// then. With sharing off it says so, names the settings serving would ignore,
/// and succeeds.
pub(crate) fn shared_config_check(env: Env, out: &mut dyn Write) -> anyhow::Result<()> {
    let Some(LoadedConfig { settings, keys, node }) = load_config(env)? else {
        writeln!(out, "shared sessions: off ({CANISTER_ID} is unset or blank); nothing to check")?;
        let ignored = ignored_vars(env);
        if !ignored.is_empty() {
            writeln!(out, "ignored while sharing is off: {}", ignored.join(", "))?;
        }
        return Ok(());
    };
    writeln!(out, "shared sessions: on; the configuration passes every check a start makes")?;
    writeln!(out, "canister_id: {}", settings.canister_id)?;
    writeln!(
        out,
        "node_principal: {} ({}); the canister's allow-list must hold it",
        node.principal, node.key_type
    )?;
    writeln!(out, "ic_url: {}", settings.ic_url)?;
    writeln!(out, "fetch_root_key: {}", if settings.fetch_root_key { "on" } else { "off" })?;
    writeln!(out, "keyring: {}", describe_keyring(&keys))?;
    writeln!(out, "{}", describe_deploy_records(settings.share_deploys))?;
    let Some(fleet) = &settings.fleet else {
        writeln!(out, "deploy fleet: off ({DEPLOY_PEERS} is unset)")?;
        return Ok(());
    };
    for line in describe_fleet(fleet, &keys) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// What `imcp2 shared-config-check` says of the deploys' records.
fn describe_deploy_records(shared: bool) -> String {
    match shared {
        true => "deploy records: shared through the session canister, with a lease per session \
                 (every node must have this on, and the canister must have the deploy-record \
                 methods)"
            .into(),
        false => format!("deploy records: on this node alone ({DEPLOY_SHARED_RECORDS} is off)"),
    }
}

/// What `imcp2 shared-config-check` says of a fleet: its nodes, the listener,
/// the copies, and this node's peer-key fingerprint under each kid (the one a
/// peer would see, to compare across nodes).
fn describe_fleet(fleet: &FleetConfig, keys: &SealingKeys) -> Vec<String> {
    let nodes: Vec<String> = fleet
        .peers
        .iter()
        .map(|p| {
            let this = if p.name == fleet.own { ", this node" } else { "" };
            // An IPv6 host in brackets, as in a URL, so its port is not read
            // as one more group of the address.
            let host = match p.host.parse::<std::net::Ipv6Addr>() {
                Ok(ip) => format!("[{ip}]"),
                Err(_) => p.host.clone(),
            };
            format!("{} ({host}:{}{this})", p.name, p.port)
        })
        .collect();
    let copies = match fleet.copies_in_effect() {
        n if n < fleet.copies => {
            format!("{}, in effect {n}: there are only {n} nodes", fleet.copies)
        }
        n => format!("{n} (the home and {} more)", n - 1),
    };
    let fingerprints: Vec<String> = keys
        .kids()
        .map(|kid| {
            let fingerprint = peer_key_fingerprint(keys, kid, &fleet.own).unwrap_or_default();
            format!("kid {kid} (fingerprint {fingerprint})")
        })
        .collect();
    vec![
        format!("deploy fleet: {}", nodes.join(", ")),
        format!("peer listener: {}", fleet.listen),
        format!("upload copies: {copies}"),
        format!("peer key of {}: {}", fleet.own, fingerprints.join(", ")),
    ]
}

/// `imcp2 shared-key-check`: the keyring from [`KEYS_FILE`] or [`KEYS`] (the
/// server's rules), and for each kid in keyring order one line of
/// [`key_check_line`]. No network call, and nothing else is read.
pub(crate) fn shared_key_check(env: Env, out: &mut dyn Write) -> anyhow::Result<()> {
    let keys = KeyringSource::from_env(env)?.load()?;
    for line in key_check_lines(&keys) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// [`key_check_line`] for every kid of `keys`, in keyring order.
pub(crate) fn key_check_lines(keys: &SealingKeys) -> Vec<String> {
    keys.kids()
        .filter_map(|kid| {
            let check = keys.key_check(kid)?;
            let fingerprint = keys.fingerprint(kid)?;
            Some(key_check_line(kid, &check, &fingerprint))
        })
        .collect()
}

/// One kid's key check as Candid text: the whole argument of
/// `admin_set_key_check` (a `SetKeyCheckArg` without `replace`, so an existing
/// different check is not replaced) with its fingerprint in a comment, so the
/// line can be pasted as is:
///
/// ```text
/// (record { kid = 2 : nat8; check = blob "\79\fb…\77" }) /* fingerprint 79fb9575ed18e1c5 */
/// ```
///
/// Every byte of the blob is escaped, so the line's shape never depends on the
/// bytes. The check and the fingerprint are public (a PRF output of the key).
pub(crate) fn key_check_line(kid: u8, check: &[u8; 16], fingerprint: &str) -> String {
    let blob: String = check.iter().map(|b| format!("\\{b:02x}")).collect();
    format!(
        "(record {{ kid = {kid} : nat8; check = blob \"{blob}\" }}) /* fingerprint {fingerprint} */"
    )
}

/// An engine for tests whose canister cannot be reached (port 9 of this
/// machine): it never syncs, so it is never ready. TEST-ONLY node key and
/// keyring: fixed, public bytes (the keyring is the library's golden-vector
/// one, `2:K2,1:K1`).
#[cfg(test)]
pub(crate) fn unreachable_engine() -> SharedSessions {
    let agent = Agent::builder()
        .with_url("http://127.0.0.1:9")
        .with_identity(BasicIdentity::from_raw_key(&[7u8; 32]))
        .build()
        .expect("test agent");
    let keys = SealingKeys::parse(
        "2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8,1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    )
    .expect("test keyring");
    let canister = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").expect("test canister id");
    SharedSessions::new(SharedSessionsConfig::new(agent, canister, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    // TEST-ONLY keys, published in the library's golden vectors
    // (src/shared/test_vectors.rs): the bytes 0x00..=0x1f and 0x20..=0x3f.
    const K1: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const K2: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
    /// A canister id (production II's, as good as any for parsing).
    const CANISTER: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";

    // The check names each node with its host and port, an IPv6 host in
    // brackets, so the port is not read as a group of the address.
    #[test]
    fn the_fleet_check_brackets_ipv6_hosts() {
        let peers = "node-a=https://a.example:8443,node-c=https://[fd00::3]:443";
        let fleet = FleetConfig::parse(peers, "node-a", "0.0.0.0:8443", None).expect("valid");
        let keys = SealingKeys::parse(&format!("1:{K1}")).expect("keys");
        let nodes = describe_fleet(&fleet, &keys).join("\n");
        assert!(nodes.contains("node-c ([fd00::3]:443)"), "{nodes}");
        assert!(nodes.contains("node-a (a.example:8443, this node)"), "{nodes}");
    }

    /// An [`Env`] over `vars`.
    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> =
            vars.iter().map(|(k, v)| (k.to_string(), OsString::from(v))).collect();
        move |name| map.get(name).cloned()
    }

    /// The smallest configuration that turns sharing on, plus `extra`
    /// (later entries win).
    fn on_with<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut vars = vec![
            (CANISTER_ID, CANISTER),
            (IDENTITY_PEM_FILE, "/etc/imcp2/identity.pem"),
            (KEYS_FILE, "/etc/imcp2/keys"),
        ];
        for (name, value) in extra {
            vars.retain(|(n, _)| n != name);
            vars.push((name, value));
        }
        vars
    }

    fn read(vars: &[(&str, &str)]) -> anyhow::Result<Option<Settings>> {
        Settings::from_env(&env_of(vars))
    }

    fn error(vars: &[(&str, &str)]) -> String {
        format!("{:#}", read(vars).expect_err("should be refused"))
    }

    /// Unset or blank, the canister id leaves sharing off whatever else is
    /// set, and the binary can say which settings it ignores.
    #[test]
    fn sharing_is_off_without_a_canister_id() {
        assert!(read(&[]).unwrap().is_none());
        for blank in ["", "  ", "\n"] {
            let vars = on_with(&[(CANISTER_ID, blank)]);
            assert!(read(&vars).unwrap().is_none(), "{blank:?}");
            assert_eq!(ignored_vars(&env_of(&vars)), vec![IDENTITY_PEM_FILE, KEYS_FILE]);
        }
        // Not even a bad value elsewhere is looked at.
        assert!(read(&[(POLL_MS, "soon"), (KEYS, "1:x")]).unwrap().is_none());
        assert!(ignored_vars(&env_of(&[])).is_empty());
    }

    #[test]
    fn a_minimal_configuration_takes_the_defaults() {
        let settings = read(&on_with(&[])).unwrap().expect("sharing on");
        assert_eq!(settings.canister_id.to_text(), CANISTER);
        assert_eq!(settings.identity_pem_file, PathBuf::from("/etc/imcp2/identity.pem"));
        assert!(
            matches!(&settings.keyring, KeyringSource::File(p) if p == Path::new("/etc/imcp2/keys"))
        );
        assert_eq!(settings.ic_url.as_str(), "https://icp-api.io/");
        assert!(!settings.fetch_root_key);
        assert_eq!(
            (settings.mirror_cap, settings.adopted_cap, settings.poll_interval),
            (None, None, None)
        );
    }

    #[test]
    fn every_setting_is_read() {
        let settings = read(&on_with(&[
            (CANISTER_ID, " bkyz2-fmaaa-aaaaa-qaaaq-cai "),
            (KEYS_FILE, ""),
            (KEYS, &format!("2:{K2},1:{K1}")),
            (IC_URL_VAR, "http://127.0.0.1:4943"),
            (FETCH_ROOT_KEY, "TRUE"),
            (MIRROR_CAP, "1000"),
            (ADOPTED_CAP, "500000"),
            (POLL_MS, "250"),
        ]))
        .unwrap()
        .expect("sharing on");
        assert_eq!(settings.canister_id.to_text(), "bkyz2-fmaaa-aaaaa-qaaaq-cai");
        let keys = settings.keyring.load().unwrap();
        assert_eq!(keys.kids().collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(settings.ic_url.as_str(), "http://127.0.0.1:4943/");
        assert!(settings.fetch_root_key);
        assert_eq!(settings.mirror_cap, Some(1000));
        assert_eq!(settings.adopted_cap, Some(500_000));
        assert_eq!(settings.poll_interval, Some(Duration::from_millis(250)));
        // The inline keyring never shows in Debug.
        assert!(format!("{settings:?}").contains("Inline(<redacted>)"));
        assert!(!format!("{settings:?}").contains(K1));
    }

    /// Each bad setting fails startup with a message that names it.
    #[test]
    fn every_bad_setting_is_refused_by_name() {
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[(CANISTER_ID, "not a principal")], "IMCP2_SHARED_CANISTER_ID=`not a principal` is not a principal"),
            (&[(CANISTER_ID, "2vxsx-fae")], "IMCP2_SHARED_CANISTER_ID=`2vxsx-fae` is a principal but not a canister id"),
            (&[(CANISTER_ID, "aaaaa-aa")], "not a canister id"),
            (&[(IDENTITY_PEM_FILE, " ")], "IMCP2_SHARED_IDENTITY_PEM_FILE is required"),
            (&[(KEYS_FILE, "")], "no shared-sessions keyring: set IMCP2_SHARED_KEYS_FILE (preferred) or IMCP2_SHARED_KEYS"),
            (&[(KEYS, "1:abc")], "both IMCP2_SHARED_KEYS_FILE and IMCP2_SHARED_KEYS are set"),
            (&[(IC_URL_VAR, "icp-api.io")], "IMCP2_SHARED_IC_URL=`icp-api.io` is not a URL"),
            (&[(IC_URL_VAR, "ftp://example.com")], "IMCP2_SHARED_IC_URL=`ftp://example.com` must be an http:// or https:// URL"),
            (&[(FETCH_ROOT_KEY, "maybe")], "IMCP2_SHARED_FETCH_ROOT_KEY must be 1/true/yes/on or 0/false/no/off, got `maybe`"),
            (&[(FETCH_ROOT_KEY, "1")], "IMCP2_SHARED_FETCH_ROOT_KEY is on with the mainnet endpoint https://icp-api.io/: refused"),
            (&[(FETCH_ROOT_KEY, "on"), (IC_URL_VAR, "https://icp0.io")], "refused"),
            (&[(FETCH_ROOT_KEY, "yes"), (IC_URL_VAR, "https://ic0.app.")], "refused"),
            (&[(FETCH_ROOT_KEY, "true"), (IC_URL_VAR, "https://Boundary.IC0.app:443/api")], "refused"),
            (&[(MIRROR_CAP, "lots")], "IMCP2_SHARED_MIRROR_CAP must be a whole number in 1000..=5000000, got `lots`"),
            (&[(MIRROR_CAP, "999")], "IMCP2_SHARED_MIRROR_CAP must be a whole number in 1000..=5000000"),
            (&[(MIRROR_CAP, "5000001")], "IMCP2_SHARED_MIRROR_CAP"),
            (&[(MIRROR_CAP, "+5000")], "IMCP2_SHARED_MIRROR_CAP"),
            (&[(MIRROR_CAP, "-5000")], "IMCP2_SHARED_MIRROR_CAP"),
            (&[(MIRROR_CAP, "99999999999999999999999")], "IMCP2_SHARED_MIRROR_CAP"),
            (&[(ADOPTED_CAP, "99")], "IMCP2_SHARED_ADOPTED_CAP must be a whole number in 100..=500000, got `99`"),
            (&[(ADOPTED_CAP, "500001")], "IMCP2_SHARED_ADOPTED_CAP"),
            (&[(POLL_MS, "99")], "IMCP2_SHARED_POLL_MS must be a whole number in 100..=30000, got `99`"),
            (&[(POLL_MS, "30001")], "IMCP2_SHARED_POLL_MS"),
            (&[(POLL_MS, "1.5")], "IMCP2_SHARED_POLL_MS"),
            (&[(POLL_MS, "1_000")], "IMCP2_SHARED_POLL_MS"),
            (&[(DEPLOY_PEERS, "a=https://a:1")], "a deploy fleet needs IMCP2_DEPLOY_PEERS, IMCP2_DEPLOY_SELF and IMCP2_DEPLOY_PEER_LISTEN together: IMCP2_DEPLOY_SELF and IMCP2_DEPLOY_PEER_LISTEN unset"),
            (&[(DEPLOY_UPLOAD_COPIES, "2")], "IMCP2_DEPLOY_UPLOAD_COPIES is set without a deploy fleet"),
            (&[(DEPLOY_PEERS, "a=http://a:1"), (DEPLOY_SELF, "a"), (DEPLOY_PEER_LISTEN, "0.0.0.0:1")], "IMCP2_DEPLOY_PEERS: a: `http://a:1` must be https"),
            (&[(DEPLOY_PEERS, "a=https://a:1"), (DEPLOY_SELF, "b"), (DEPLOY_PEER_LISTEN, "0.0.0.0:1")], "IMCP2_DEPLOY_SELF: `b` is not in the peers list"),
            (&[(DEPLOY_PEERS, "a=https://a:1"), (DEPLOY_SELF, "a"), (DEPLOY_PEER_LISTEN, "1")], "IMCP2_DEPLOY_PEER_LISTEN: `1` is not a socket address"),
            (&[(DEPLOY_PEERS, "a=https://a:1"), (DEPLOY_SELF, "a"), (DEPLOY_PEER_LISTEN, "0.0.0.0:1"), (DEPLOY_UPLOAD_COPIES, "0")], "IMCP2_DEPLOY_UPLOAD_COPIES: `0` is not a whole number in 1..=255"),
        ];
        for (extra, expected) in cases {
            let message = error(&on_with(extra));
            assert!(message.contains(expected), "{extra:?}: {message:?} lacks {expected:?}");
        }
    }

    /// Mainnet hosts are told apart from look-alikes, and fetching the root
    /// key elsewhere is allowed (a local replica, a test network).
    #[test]
    fn the_root_key_may_be_fetched_off_mainnet_only() {
        for url in [
            "http://127.0.0.1:4943",
            "http://localhost:8080",
            "https://testnet.example.org",
            "https://notic0.app",
            "https://icp-api.io.example.com",
        ] {
            let settings = read(&on_with(&[(FETCH_ROOT_KEY, "1"), (IC_URL_VAR, url)])).unwrap();
            assert!(settings.expect("on").fetch_root_key, "{url}");
        }
        let loopback = |u: &str| is_loopback(&url::Url::parse(u).unwrap());
        assert!(
            loopback("http://127.0.0.1:4943")
                && loopback("http://[::1]:1")
                && loopback("http://LocalHost:1")
        );
        assert!(!loopback("https://icp-api.io") && !loopback("http://10.0.0.1"));
    }

    /// A non-UTF-8 value is refused by name; the inline keyring's never shows.
    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_utf8_is_refused_without_quoting_it() {
        use std::os::unix::ffi::OsStringExt;
        let env = |name: &str| match name {
            CANISTER_ID => Some(OsString::from(CANISTER)),
            IDENTITY_PEM_FILE => Some(OsString::from("/x.pem")),
            KEYS => Some(OsString::from_vec(b"1:\xffsecret".to_vec())),
            _ => None,
        };
        let message = format!("{:#}", Settings::from_env(&env).unwrap_err());
        assert_eq!(message, "IMCP2_SHARED_KEYS is not valid UTF-8");
    }

    /// Keyring errors name the entry and the variable, never a key.
    #[test]
    fn keyring_errors_never_quote_a_key() {
        let short = "c2hvcnQta2V5LW1hdGVyaWFs"; // base64 of 18 bytes, not 32
        let source =
            KeyringSource::from_env(&env_of(&[(KEYS, &format!("1:{K1},2:{short}"))])).unwrap();
        let message = format!("{:#}", source.load().unwrap_err());
        assert_eq!(
            message,
            "IMCP2_SHARED_KEYS: the key of kid 2 is not base64 of exactly 32 bytes"
        );
        assert!(!message.contains(short) && !message.contains(K1));

        let message =
            format!("{:#}", KeyringSource::File("/nonexistent/keys".into()).load().unwrap_err());
        assert!(
            message.starts_with(
                "IMCP2_SHARED_KEYS_FILE: cannot read the keyring file /nonexistent/keys"
            ),
            "{message}"
        );

        let source =
            KeyringSource::from_env(&env_of(&[(KEYS, &format!("1:{K1}  9:{K2}"))])).unwrap();
        let message = format!("{:#}", source.load().unwrap_err());
        assert!(!message.contains(K1) && !message.contains(K2), "{message}");
        assert!(format!("{source:?}") == "Inline(<redacted>)");
    }

    // ---- node identity PEMs ----
    //
    // Every key below is generated at runtime from fresh random bytes and
    // written to no file: the tests need the formats, not particular keys.

    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = [0u8; N];
        getrandom::fill(&mut bytes).expect("randomness");
        bytes
    }

    /// `der` as a PEM block labelled `label`, in 64-column lines.
    fn pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> =
            b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    /// The secp256k1 curve OID as `openssl ecparam` writes it before the key.
    const EC_PARAMETERS_SECP256K1: &str =
        "-----BEGIN EC PARAMETERS-----\nBgUrgQQACg==\n-----END EC PARAMETERS-----\n";

    /// SEC1 `ECPrivateKey` for secp256k1, without the optional public key.
    fn secp256k1_sec1(d: &[u8; 32]) -> Vec<u8> {
        let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x01, 0x04, 0x20];
        der.extend_from_slice(d);
        der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a]);
        der
    }

    /// SEC1 `ECPrivateKey` for P-256 (not supported).
    fn p256_sec1(d: &[u8; 32]) -> Vec<u8> {
        let mut der = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        der.extend_from_slice(d);
        der.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        der
    }

    /// PKCS#8 `PrivateKeyInfo` around a secp256k1 `ECPrivateKey`.
    fn secp256k1_pkcs8(d: &[u8; 32]) -> Vec<u8> {
        let mut der = vec![
            0x30, 0x3e, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a, 0x04, 0x27, 0x30, 0x25, 0x02,
            0x01, 0x01, 0x04, 0x20,
        ];
        der.extend_from_slice(d);
        der
    }

    /// PKCS#8 v1 for an RFC 8410 key (`oid_last`: 0x70 Ed25519, 0x6e X25519),
    /// as `openssl genpkey` writes it.
    fn rfc8410_pkcs8(oid_last: u8, seed: &[u8; 32]) -> Vec<u8> {
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, oid_last, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(seed);
        der
    }

    /// A nonconforming PKCS#8 v2 Ed25519 key, as some older tools wrote it:
    /// the public key follows in a constructed `[1]` (a BIT STRING inside).
    fn ed25519_nonconforming_v2(seed: &[u8; 32]) -> Vec<u8> {
        let public = BasicIdentity::from_raw_key(seed).public_key().expect("public key");
        let mut der = vec![
            0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(seed);
        der.extend_from_slice(&[0xa1, 0x23, 0x03, 0x21, 0x00]);
        der.extend_from_slice(&public[public.len() - 32..]);
        der
    }

    fn load(text: &str) -> Result<NodeIdentity, String> {
        identity_from_pem(text.as_bytes())
    }

    /// One secp256k1 key in each form icp and openssl write it: one principal.
    #[test]
    fn a_secp256k1_key_loads_in_every_form() {
        let d = random::<32>();
        let forms = [
            pem("EC PRIVATE KEY", &secp256k1_sec1(&d)),
            format!("{EC_PARAMETERS_SECP256K1}{}", pem("EC PRIVATE KEY", &secp256k1_sec1(&d))),
            pem("PRIVATE KEY", &secp256k1_pkcs8(&d)),
            format!(
                "some preamble\n\n{}\ntrailing text\n",
                pem("PRIVATE KEY", &secp256k1_pkcs8(&d))
            ),
        ];
        let principals: Vec<Principal> = forms
            .iter()
            .map(|form| {
                let node = load(form).unwrap_or_else(|e| panic!("{e}:\n{form}"));
                assert_eq!(node.key_type, "secp256k1");
                node.principal
            })
            .collect();
        assert!(principals.windows(2).all(|w| w[0] == w[1]), "{principals:?}");
        // A self-authenticating principal of a 88-byte DER public key.
        assert_eq!(principals[0].as_slice().last(), Some(&0x02));
    }

    /// An Ed25519 key, as openssl writes it and in the nonconforming v2 form:
    /// the principal of that seed.
    #[test]
    fn an_ed25519_key_loads_in_every_form() {
        let seed = random::<32>();
        let expected = BasicIdentity::from_raw_key(&seed).sender().unwrap();
        for form in [
            pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &seed)),
            pem("PRIVATE KEY", &ed25519_nonconforming_v2(&seed)),
        ] {
            let node = load(&form).unwrap_or_else(|e| panic!("{e}:\n{form}"));
            assert_eq!((node.key_type, node.principal), ("Ed25519", expected));
            assert!(format!("{node:?}").contains(&expected.to_text()));
        }
    }

    /// Every unusable file is refused with a message that says why and quotes
    /// nothing of the file but its block labels.
    #[test]
    fn an_unusable_pem_is_refused_without_quoting_it() {
        let d = random::<32>();
        let sec1 = pem("EC PRIVATE KEY", &secp256k1_sec1(&d));
        let cases: Vec<(String, &str)> = vec![
            (pem("PRIVATE KEY", &rfc8410_pkcs8(0x6e, &d)), "holds a PKCS#8 key of an unsupported algorithm"),
            (pem("EC PRIVATE KEY", &p256_sec1(&d)), "holds an EC key on another curve than secp256k1"),
            (pem("EC PRIVATE KEY", &[0x5a; 32]), "holds an EC PRIVATE KEY that is not a valid SEC1 key"),
            (pem("EC PRIVATE KEY", &secp256k1_sec1(&[0u8; 32])), "is not a valid secp256k1 key"),
            (
                format!("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{}", pem("EC PRIVATE KEY", &p256_sec1(&d))),
                "holds an EC key on another curve than secp256k1",
            ),
            (pem("ENCRYPTED PRIVATE KEY", &d), "holds an encrypted key"),
            (
                sec1.replacen("-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1),
                "holds an encrypted key",
            ),
            (pem("PUBLIC KEY", &d), "holds no private key (found: PUBLIC KEY)"),
            (pem("RSA PRIVATE KEY", &d), "holds a key of an unsupported type (RSA PRIVATE KEY)"),
            (pem("OPENSSH PRIVATE KEY", &d), "holds a key of an unsupported type (OPENSSH PRIVATE KEY)"),
            (format!("{sec1}{sec1}"), "holds more than one private key"),
            (pem("PRIVATE KEY", &[0x5a; 32]), "holds a PRIVATE KEY that is not a valid PKCS#8 key"),
            (pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &d)[..40]), "not a valid PKCS#8 key"),
            (sec1.replace("-----END EC PRIVATE KEY-----\n", ""), "a block has no END line"),
            (sec1.replace("END EC", "END RSA"), "an END line matches no BEGIN"),
            (sec1.replace("\n-----END", "!!\n-----END"), "its EC PRIVATE KEY is not base64"),
            (pem("PRIVATE KEY", &d).replace("\n-----END", "!!\n-----END"), "its PRIVATE KEY is not base64"),
            (base64::engine::general_purpose::STANDARD.encode(d), "is not a PEM file (it has no -----BEGIN line)"),
            ("".into(), "is not a PEM file"),
        ];
        let body_fragments: Vec<String> = {
            let b64 = base64::engine::general_purpose::STANDARD.encode(d);
            b64.as_bytes().chunks(6).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
        };
        for (text, expected) in cases {
            let message = load(&text).map(|n| format!("loaded {n:?}")).unwrap_or_else(|e| e);
            assert!(message.contains(expected), "{message:?} lacks {expected:?} for:\n{text}");
            for fragment in &body_fragments {
                assert!(!message.contains(fragment.as_str()), "{message:?} quotes the file");
            }
        }
        let not_text = identity_from_pem(&[0xff, 0xfe, 0x00]).unwrap_err();
        assert_eq!(not_text, "is not a PEM file (it is not text)");
    }

    /// The file's errors name the variable and the path.
    #[test]
    fn an_identity_file_error_names_the_variable() {
        let message =
            format!("{:#}", load_identity(Path::new("/nonexistent/identity.pem")).unwrap_err());
        assert!(
            message.starts_with(
                "IMCP2_SHARED_IDENTITY_PEM_FILE: cannot read /nonexistent/identity.pem"
            ),
            "{message}"
        );

        let dir = std::env::temp_dir().join(format!("imcp2-shared-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("public.pem");
        std::fs::write(&file, pem("PUBLIC KEY", &[1, 2, 3])).unwrap();
        let message = format!("{:#}", load_identity(&file).unwrap_err());
        assert!(
            message.starts_with(&format!(
                "IMCP2_SHARED_IDENTITY_PEM_FILE ({}) holds no private key",
                file.display()
            )),
            "{message}"
        );
        let seed = random::<32>();
        std::fs::write(&file, pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &seed))).unwrap();
        assert_eq!(
            load_identity(&file).unwrap().principal,
            BasicIdentity::from_raw_key(&seed).sender().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn der_elements_are_bounds_checked() {
        assert_eq!(
            der_element(&[0x04, 0x02, 0xaa, 0xbb, 0xcc], 0x04),
            Some((&[0xaa, 0xbb][..], &[0xcc][..]))
        );
        assert_eq!(der_element(&[0x04, 0x81, 0x01, 0xaa], 0x04), Some((&[0xaa][..], &[][..])));
        assert_eq!(
            der_element(&[0x04, 0x82, 0x00, 0x01, 0xaa], 0x04),
            Some((&[0xaa][..], &[][..]))
        );
        for bad in [
            &[][..],
            &[0x04],
            &[0x04, 0x03, 0xaa],
            &[0x04, 0x80],
            &[0x04, 0x83, 0, 0, 1, 0],
            &[0x04, 0x82, 0x01],
            &[0x05, 0x00],
        ] {
            assert_eq!(der_element(bad, 0x04), None, "{bad:?}");
        }
    }

    // ---- shared-key-check ----

    /// The golden output for the test keyring `2:K2,1:K1`, computed apart from
    /// this crate (HKDF-SHA256 in Python's standard library; the same checks
    /// as the library's golden vectors and the runbook's example).
    const GOLDEN: &str = "\
(record { kid = 2 : nat8; check = blob \"\\79\\fb\\95\\75\\ed\\18\\e1\\c5\\09\\c1\\bc\\27\\e1\\a7\\e2\\77\" }) /* fingerprint 79fb9575ed18e1c5 */
(record { kid = 1 : nat8; check = blob \"\\ea\\f4\\8e\\9d\\d7\\cc\\75\\4f\\02\\7f\\54\\93\\06\\d8\\6a\\2f\" }) /* fingerprint eaf48e9dd7cc754f */
";

    fn key_check_output(vars: &[(&str, &str)]) -> anyhow::Result<String> {
        let mut out = Vec::new();
        shared_key_check(&env_of(vars), &mut out)?;
        Ok(String::from_utf8(out).expect("utf-8"))
    }

    #[test]
    fn shared_key_check_prints_the_golden_lines() {
        let spec = format!("2:{K2}\n1:{K1}\n");
        assert_eq!(key_check_output(&[(KEYS, &spec)]).unwrap(), GOLDEN);

        let dir = std::env::temp_dir().join(format!("imcp2-key-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("keys");
        std::fs::write(&file, &spec).unwrap();
        let path = file.to_str().unwrap();
        // The file, as the server reads it; blanks count as unset.
        assert_eq!(key_check_output(&[(KEYS_FILE, path), (KEYS, " ")]).unwrap(), GOLDEN);
        // Neither the keys nor anything but checks and fingerprints is printed.
        assert!(!GOLDEN.contains(K1) && !GOLDEN.contains(K2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_key_check_follows_the_servers_keyring_rules() {
        let both = [(KEYS_FILE, "/etc/imcp2/keys"), (KEYS, "1:x")];
        for (vars, expected) in [
            (&[][..], "no shared-sessions keyring"),
            (&both[..], "both IMCP2_SHARED_KEYS_FILE and IMCP2_SHARED_KEYS are set"),
            (
                &[(KEYS, "1:short")][..],
                "IMCP2_SHARED_KEYS: the key of kid 1 is not base64 of exactly 32 bytes",
            ),
            (
                &[(KEYS_FILE, "/nonexistent/keys")][..],
                "IMCP2_SHARED_KEYS_FILE: cannot read the keyring file",
            ),
        ] {
            let message = format!("{:#}", key_check_output(vars).unwrap_err());
            assert!(message.contains(expected), "{message:?} lacks {expected:?}");
        }
        // It needs no canister id, nor anything else of the server's.
        assert!(key_check_output(&[(KEYS, &format!("1:{K1}")), (CANISTER_ID, "")]).is_ok());
    }

    /// Each printed line, pasted into `icp canister call <canister>
    /// admin_set_key_check '<line>'`, is the Candid icp sends: parsed and
    /// encoded with the canister's interface as icp does (which fills the
    /// missing `replace` with `null`), and decoded into the API crate's
    /// `SetKeyCheckArg`, it is exactly that kid's check, not replacing
    /// another. With `; replace = opt true` added inside the record, it
    /// replaces.
    #[test]
    fn each_line_is_the_argument_of_admin_set_key_check() {
        use imcp2_session_api::SetKeyCheckArg;

        let (env, actor) = candid_parser::utils::CandidSource::Text(imcp2_session_api::CANDID)
            .load()
            .expect("the .did loads");
        let actor = actor.expect("a service");
        let method = env.get_method(&actor, "admin_set_key_check").expect("method");
        let as_icp_sends = |text: &str| -> SetKeyCheckArg {
            let args =
                candid_parser::parse_idl_args(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            let bytes =
                args.to_bytes_with_types(&env, &method.args).expect("typed as the .did says");
            candid::decode_one(&bytes).expect("decodes")
        };

        let keys = SealingKeys::parse(&format!("2:{K2},1:{K1},255:{K1}")).unwrap();
        let lines = key_check_lines(&keys);
        assert_eq!(lines.len(), 3);
        for (line, kid) in lines.iter().zip([2u8, 1, 255]) {
            let arg = as_icp_sends(line);
            assert_eq!(arg.kid, kid);
            assert_eq!(arg.check, keys.key_check(kid).unwrap().to_vec());
            assert_eq!(arg.replace, None);
            assert!(
                line.ends_with(&format!("/* fingerprint {} */", keys.fingerprint(kid).unwrap()))
            );
            let replacing = as_icp_sends(&line.replacen(" })", "; replace = opt true })", 1));
            assert_eq!((replacing.kid, replacing.replace), (kid, Some(true)));
        }
    }

    // ---- shared-config-check ----
    //
    // The files are written to a directory of each test's own (the tests of
    // this binary run as threads of one process), and every key in them is
    // generated at runtime, as above, except the golden keyring's.

    /// A fresh directory for the test `name`; the test removes it at the end.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("imcp2-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// What `imcp2 shared-config-check` prints for `vars`, or its error as one
    /// line (`{:#}`: the message and its causes). A refusal prints nothing.
    fn config_check(vars: &[(&str, &str)]) -> Result<String, String> {
        let mut out = Vec::new();
        match shared_config_check(&env_of(vars), &mut out) {
            Ok(()) => Ok(String::from_utf8(out).expect("utf-8")),
            Err(e) => {
                assert!(
                    out.is_empty(),
                    "printed before refusing: {}",
                    String::from_utf8_lossy(&out)
                );
                Err(format!("{e:#}"))
            }
        }
    }

    /// The base64 body of a PEM text in 8-character pieces: none of them may
    /// appear in a message about the file.
    fn body_pieces(pem_text: &str) -> Vec<String> {
        let body: String = pem_text.lines().filter(|l| !l.starts_with("-----")).collect();
        body.as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
    }

    /// A configuration a start accepts prints the canister, the principal of
    /// the node's key (derived apart from the code under test) and the keyring's
    /// kids with their golden fingerprints, in keyring order; no key.
    #[test]
    fn shared_config_check_prints_the_principal_and_the_fingerprints() {
        let dir = scratch("config-check-ok");
        let (keys, identity) = (dir.join("keys"), dir.join("identity.pem"));
        let (keys_path, identity_path) = (keys.to_str().unwrap(), identity.to_str().unwrap());
        std::fs::write(&keys, format!("2:{K2}\n1:{K1}\n")).unwrap();
        let vars = on_with(&[(KEYS_FILE, keys_path), (IDENTITY_PEM_FILE, identity_path)]);
        let keyring = "keyring: kid 2 (fingerprint 79fb9575ed18e1c5), kid 1 (fingerprint \
                       eaf48e9dd7cc754f)\n";

        let seed = random::<32>();
        std::fs::write(&identity, pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &seed))).unwrap();
        let principal = BasicIdentity::from_raw_key(&seed).sender().unwrap();
        assert_eq!(
            config_check(&vars).unwrap(),
            format!(
                "shared sessions: on; the configuration passes every check a start makes\n\
                 canister_id: {CANISTER}\n\
                 node_principal: {principal} (Ed25519); the canister's allow-list must hold it\n\
                 ic_url: https://icp-api.io/\n\
                 fetch_root_key: off\n\
                 {keyring}\
                 deploy records: on this node alone (IMCP2_DEPLOY_SHARED_RECORDS is off)\n\
                 deploy fleet: off (IMCP2_DEPLOY_PEERS is unset)\n"
            )
        );

        // A secp256k1 key as openssl writes it (SEC1), and the settings that
        // are not the defaults, reported as read.
        let sec1 = pem("EC PRIVATE KEY", &secp256k1_sec1(&random::<32>()));
        std::fs::write(&identity, &sec1).unwrap();
        let principal = Secp256k1Identity::from_pem(sec1.as_bytes()).unwrap().sender().unwrap();
        let local = on_with(&[
            (KEYS_FILE, keys_path),
            (IDENTITY_PEM_FILE, identity_path),
            (IC_URL_VAR, "http://127.0.0.1:4943"),
            (FETCH_ROOT_KEY, "on"),
        ]);
        let output = config_check(&local).unwrap();
        for line in [
            &format!("node_principal: {principal} (secp256k1);")[..],
            "ic_url: http://127.0.0.1:4943/\n",
            "fetch_root_key: on\n",
            keyring,
        ] {
            assert!(output.contains(line), "{output:?} lacks {line:?}");
        }
        for printed in [&output, &config_check(&vars).unwrap()] {
            assert!(!printed.contains(K1) && !printed.contains(K2), "{printed}");
            for piece in body_pieces(&sec1) {
                assert!(!printed.contains(&piece), "{printed:?} quotes the identity");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The identities a metadata check cannot tell from a good one (a regular,
    /// non-empty file) are refused as a start refuses them: by the variable,
    /// with the file's path and the reason, and nothing of the key.
    #[test]
    fn shared_config_check_refuses_a_p256_or_an_encrypted_identity_by_name() {
        let dir = scratch("config-check-pem");
        let (keys, identity) = (dir.join("keys"), dir.join("identity.pem"));
        std::fs::write(&keys, format!("2:{K2},1:{K1}")).unwrap();
        let vars = on_with(&[
            (KEYS_FILE, keys.to_str().unwrap()),
            (IDENTITY_PEM_FILE, identity.to_str().unwrap()),
        ]);
        let d = random::<32>();
        for (text, why) in [
            (pem("EC PRIVATE KEY", &p256_sec1(&d)), "holds an EC key on another curve than secp256k1"),
            (
                format!(
                    "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{}",
                    pem("EC PRIVATE KEY", &p256_sec1(&d))
                ),
                "holds an EC key on another curve than secp256k1",
            ),
            (pem("ENCRYPTED PRIVATE KEY", &random::<96>()), "holds an encrypted key"),
        ] {
            std::fs::write(&identity, &text).unwrap();
            let message = config_check(&vars).unwrap_err();
            let expected = format!("IMCP2_SHARED_IDENTITY_PEM_FILE ({}) {why}", identity.display());
            assert!(message.starts_with(&expected), "{message:?} is not {expected:?}…");
            for piece in body_pieces(&text) {
                assert!(!message.contains(&piece), "{message:?} quotes the file");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A keyring entry one byte short (a truncated paste) is refused by the
    /// variable it came from and its kid, never quoting the entry, from a file
    /// and inline alike. The keyring is read before the identity, which is good
    /// here, so the check and a start name the same first problem.
    #[test]
    fn shared_config_check_refuses_a_31_byte_key_by_name() {
        let dir = scratch("config-check-keys");
        let (keys, identity) = (dir.join("keys"), dir.join("identity.pem"));
        let identity_path = identity.to_str().unwrap();
        std::fs::write(&identity, pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &random::<32>())))
            .unwrap();
        let short = base64::engine::general_purpose::STANDARD.encode(random::<31>());
        let spec = format!("2:{short}\n1:{K1}\n");
        std::fs::write(&keys, &spec).unwrap();

        let from_file = config_check(&on_with(&[
            (KEYS_FILE, keys.to_str().unwrap()),
            (IDENTITY_PEM_FILE, identity_path),
        ]))
        .unwrap_err();
        assert_eq!(
            from_file,
            "IMCP2_SHARED_KEYS_FILE: the key of kid 2 is not base64 of exactly 32 bytes"
        );
        let inline = config_check(&on_with(&[
            (KEYS_FILE, ""),
            (KEYS, &spec),
            (IDENTITY_PEM_FILE, identity_path),
        ]))
        .unwrap_err();
        assert_eq!(inline, "IMCP2_SHARED_KEYS: the key of kid 2 is not base64 of exactly 32 bytes");
        for message in [&from_file, &inline] {
            assert!(!message.contains(&short[..8]) && !message.contains(K1), "{message}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every setting a start refuses before it reads a file, the check refuses
    /// with the very same message: the IC URL and root-key rules among them.
    #[test]
    fn shared_config_check_refuses_every_setting_a_start_refuses() {
        for extra in [
            &[(CANISTER_ID, "aaaaa-aa")][..],
            &[(IDENTITY_PEM_FILE, "")],
            &[(KEYS, "1:abc")],
            &[(IC_URL_VAR, "icp-api.io")],
            &[(IC_URL_VAR, "ftp://example.com")],
            &[(FETCH_ROOT_KEY, "maybe")],
            &[(FETCH_ROOT_KEY, "1")],
            &[(FETCH_ROOT_KEY, "yes"), (IC_URL_VAR, "https://boundary.ic0.app")],
            &[(MIRROR_CAP, "999")],
            &[(POLL_MS, "99")],
        ] {
            let vars = on_with(extra);
            assert_eq!(config_check(&vars).unwrap_err(), error(&vars), "{extra:?}");
        }
    }

    /// A fleet is printed whole: its nodes, the listener, the copies (capped
    /// at the number of nodes), and this node's peer-key fingerprints under
    /// each kid, in keyring order (golden, see `src/shared/peer_tls.rs`).
    #[test]
    fn shared_config_check_prints_the_fleet_and_this_nodes_peer_key() {
        let dir = scratch("config-check-fleet");
        let (keys, identity) = (dir.join("keys"), dir.join("identity.pem"));
        std::fs::write(&keys, format!("1:{K1}\n2:{K2}\n")).unwrap();
        std::fs::write(&identity, pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &random::<32>())))
            .unwrap();
        let fleet = |copies: &'static str| {
            on_with(&[
                (KEYS_FILE, keys.to_str().unwrap()),
                (IDENTITY_PEM_FILE, identity.to_str().unwrap()),
                (DEPLOY_PEERS, "node-a=https://10.0.0.1:8443,node-b=https://b.example.com:8443"),
                (DEPLOY_SELF, "node-a"),
                (DEPLOY_PEER_LISTEN, "0.0.0.0:8443"),
                (DEPLOY_UPLOAD_COPIES, copies),
            ])
        };
        let output = config_check(&fleet("")).unwrap();
        let expected = "deploy fleet: node-a (10.0.0.1:8443, this node), node-b \
                        (b.example.com:8443)\n\
                        peer listener: 0.0.0.0:8443\n\
                        upload copies: 3, in effect 2: there are only 2 nodes\n\
                        peer key of node-a: kid 1 (fingerprint 228310f6c20a28a1), kid 2 \
                        (fingerprint 133c5565141cd223)\n";
        assert!(output.ends_with(expected), "{output}");
        let output = config_check(&fleet("1")).unwrap();
        assert!(output.contains("upload copies: 1 (the home and 0 more)\n"), "{output}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The deploys' records are on the node alone unless it is told to share
    /// them, with a fleet or without; the check says which, and a value that
    /// is no switch is refused by name.
    #[test]
    fn shared_config_check_says_whether_deploy_records_are_shared() {
        let dir = scratch("config-check-records");
        let (keys, identity) = (dir.join("keys"), dir.join("identity.pem"));
        std::fs::write(&keys, format!("1:{K1}\n")).unwrap();
        std::fs::write(&identity, pem("PRIVATE KEY", &rfc8410_pkcs8(0x70, &random::<32>())))
            .unwrap();
        let with = |value: &'static str| {
            on_with(&[
                (KEYS_FILE, keys.to_str().unwrap()),
                (IDENTITY_PEM_FILE, identity.to_str().unwrap()),
                (DEPLOY_SHARED_RECORDS, value),
            ])
        };
        let on = config_check(&with("on")).unwrap();
        assert!(on.contains("deploy records: shared through the session canister"), "{on}");
        assert!(on.ends_with("deploy fleet: off (IMCP2_DEPLOY_PEERS is unset)\n"), "{on}");
        assert!(load_config(&env_of(&with("1"))).unwrap().unwrap().settings.share_deploys);
        for off in ["", "0", "off"] {
            let output = config_check(&with(off)).unwrap();
            assert!(output.contains("deploy records: on this node alone"), "{off:?}: {output}");
            assert!(!load_config(&env_of(&with(off))).unwrap().unwrap().settings.share_deploys);
        }
        let refused = config_check(&with("maybe")).unwrap_err().to_string();
        assert!(refused.starts_with("IMCP2_DEPLOY_SHARED_RECORDS must be"), "{refused}");
        // With sharing off it is one more setting a start would ignore.
        let ignored = config_check(&[(DEPLOY_SHARED_RECORDS, "1")]).unwrap();
        assert!(ignored.contains("IMCP2_DEPLOY_SHARED_RECORDS"), "{ignored}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With sharing off there is nothing to check: it says so, names what a
    /// start would ignore (never a value), and reads no file.
    #[test]
    fn shared_config_check_with_sharing_off_says_so_and_reads_nothing() {
        let off = "shared sessions: off (IMCP2_SHARED_CANISTER_ID is unset or blank); nothing to \
                   check\n";
        assert_eq!(config_check(&[]).unwrap(), off);
        // The files named here do not exist, and the inline keyring is no key.
        let output = config_check(&on_with(&[
            (CANISTER_ID, " "),
            (KEYS_FILE, "/nonexistent/keys"),
            (KEYS, "1:not-a-key"),
        ]))
        .unwrap();
        assert_eq!(
            output,
            format!(
                "{off}ignored while sharing is off: IMCP2_SHARED_IDENTITY_PEM_FILE, \
                 IMCP2_SHARED_KEYS_FILE, IMCP2_SHARED_KEYS\n"
            )
        );
    }

    // ---- /ready/shared ----

    async fn probe(router: Router) -> (StatusCode, String, Option<String>) {
        let resp = router
            .oneshot(Request::get("/ready/shared").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let cache = resp.headers().get("cache-control").map(|v| v.to_str().unwrap().to_string());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap(), cache)
    }

    #[tokio::test]
    async fn ready_shared_is_503_until_ready_and_404_when_sharing_is_off() {
        let (status, body, cache) = probe(ready_router(Some(unreachable_engine()))).await;
        assert_eq!((status, body.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "not ready\n"));
        assert_eq!(cache.as_deref(), Some("no-store"));

        let (status, _, _) = probe(ready_router(None)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
