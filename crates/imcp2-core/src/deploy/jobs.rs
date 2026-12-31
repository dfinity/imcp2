//! The deploys a server has begun, each by what was asked: what makes
//! `icp_deploy` a call that can be repeated.
//!
//! A deploy is not its call's. The call that asks for one starts a *job*,
//! which runs in the server's own time and ends when the deploy does; that
//! call, and every later call with the same arguments from the same session,
//! *follows* the job: it waits a bounded while and answers with what the job
//! has come to by then. A call that times out at the client, or is cancelled,
//! or loses its connection, stops following and changes nothing: the same
//! call made again finds the same job.
//!
//! A job is named by its [`JobKey`]: a digest of the session and of every
//! argument. So the same call is the same job, and any other call (another
//! mapping, another `attempt`) is another one. A session does not outlast a
//! new sign-in, nor the restart of a server that keeps its sessions in
//! memory, so a job has a second name once its deploy knows who it signs as:
//! the same digest with that principal in the session's place
//! ([`Jobs::claim_alias`]). By it the same user's same call, under whatever
//! session they come back with, is the same job still.
//!
//! What a job has come to is kept after it ends, for [`JOB_RECORD_TTL`], and
//! written to a file as it goes when the registry has a directory
//! ([`Jobs::kept_in`]): a server that restarts answers for the deploys it had
//! begun, with the canisters each had created, instead of beginning them
//! again from a mapping that no longer names what exists. A result is
//! written before anyone is told it, a deploy does not begin if its record
//! cannot be written, and nothing is forgotten within its time to make room
//! (a registry that is full begins nothing new, [`MAX_JOBS`]). A job refused
//! before its deploy began (bad arguments, a bundle outside the rule, a
//! server that is full) is the exception: nothing came of it, it is forgotten
//! at once, and the same call asks afresh.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

pub(super) mod shared;

pub use shared::{
    Began, Claim, Claimed, Confirmed, FoundRecord, FoundRecords, Lease, LeaseOp, NotPublished,
    ShareTiming, Shared, SharedRecord, StoredRecord, Takeover, WeakJobs, SHARED_RECORD_BYTES,
};

/// How many attempts the same deploy gets: `attempt` is 1 to this. A deploy
/// asked for again with nothing changed is told from the first by its
/// `attempt`, and a bundle that has failed this many times is not tried
/// again as it is.
pub const MAX_ATTEMPTS: u32 = 5;

/// How long a call follows its deploy before it answers with what there is,
/// unless the server says otherwise: under the minute the hosted AI clients
/// give a tool call, with room for the answer to travel.
pub const DEFAULT_ANSWER_WITHIN: Duration = Duration::from_secs(25);

/// How long a deploy may last before the server interrupts it, unless the
/// server says otherwise. Nothing else ends a deploy that hangs: no call
/// holds it any more, and it holds a slot.
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

/// How long an ended job's result is kept, for a caller that has yet to read
/// it.
pub const JOB_RECORD_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The most jobs a registry remembers, running or ended. Past it no deploy
/// is begun until one lapses: a result is never given up before its time to
/// make room, since the same call would then run its deploy again.
pub const MAX_JOBS: usize = 4096;

/// The most of them one owner has at a time (a session, for the day each
/// result is kept): with the cap on all of them alone, one user's failed
/// deploys could fill the registry and keep every other user's from
/// beginning.
pub const MAX_JOBS_PER_OWNER: usize = 128;

/// The most the results a registry remembers come to together, as their
/// records are written. Past it no deploy is begun until one lapses, as past
/// [`MAX_JOBS`]: a count alone does not bound what large projects' results
/// hold of the server's memory for the day each is kept.
pub const MAX_RETAINED_BYTES: usize = 256 * 1024 * 1024;

/// The most lines of a deploy's log that go with its result to another node
/// ([`Jobs::results_of`]), the last ones, and the most characters of each: a
/// result handed on is bounded, whatever its deploy logged. The node that
/// ran the deploy keeps the whole log.
const HANDED_LOG_LINES: usize = 100;
const HANDED_LINE_CHARS: usize = 300;
/// The most the results of one upload's deploys come to together, handed
/// on: the newest first, and no more once this is passed. A mapping is
/// handed whole or not at all, so what bounds a result is the project's own
/// size, which nothing here cuts; a result past this is the one thing a
/// node handed the upload does not have, and it deploys as a node always
/// did that was handed none.
pub const HANDED_BYTES: usize = 6 * 1024 * 1024;

/// The extension a record that could not be read is set aside under.
const UNREADABLE: &str = "unreadable";

/// The file in a registry's directory whose lock says a process owns it.
const LOCK_FILE: &str = ".lock";

/// The file in a registry's directory that keeps the uploads known to be
/// used up ([`Jobs::use_up`]).
const USED_UP_FILE: &str = ".used-up";

/// How long the word that an upload is used up is kept: well past the time
/// a copy of an upload can outlive, on any node, the deploy that used it up
/// (a bundle a deploy had taken is held again by a start for about half an
/// hour at the most, and then waits minutes). Where deploys are shared, the
/// store keeps the same word for as long ([`SharedRecord::used_up`]).
pub const USED_UP_FOR: Duration = Duration::from_secs(2 * 60 * 60);

/// The most uploads known to be used up at once. Past it the one whose time
/// is up soonest gives way: what is kept of each is a key and a time, held
/// to this bound whatever the results a registry remembers come to.
const MAX_USED_UP: usize = 4096;

/// A digest (hex) of `fields`, each by name, in the order given.
fn digest(fields: &[(&str, &str)]) -> String {
    let mut hasher = Sha256::new();
    for (name, value) in fields {
        // Length-prefixed, so no value can be read as part of the next.
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name);
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value);
    }
    hex::encode(hasher.finalize())
}

/// What a deploy call asks for, as one digest (hex): each argument by name,
/// in a fixed order, as the caller normalised it. Who asks is not in it.
pub fn asked(parts: &[(&str, &str)]) -> String {
    digest(parts)
}

/// What names a job: who asked and what they asked for ([`asked`]), as one
/// digest (hex). Nothing of either can be read back from it, so it is what a
/// record on disk is named by.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobKey(String);

impl JobKey {
    /// The key of the deploy `owner` asks for with `asked`. An owner is a
    /// session, or the principal a session deploys as: spelled apart by the
    /// caller, so that neither can be taken for the other.
    pub fn new(owner: &str, asked: &str) -> Self {
        Self(digest(&[("imcp2/deploy-job/v2", owner), ("asked", asked)]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a job has come to. A deploy that ran has an answer whatever became of
/// it; one refused before it ran has only the reason.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JobEnd {
    /// Refused before the deploy began: the reason. Nothing was created, and
    /// the job is forgotten.
    Refused(String),
    /// The deploy ran: its answer (`crate::deploy::DeployBundleOutput`, as
    /// JSON), and whether it is an error to the caller.
    Ran { output: serde_json::Value, is_error: bool },
}

/// A job as a call following it sees it at one moment.
#[derive(Clone, Debug)]
pub struct JobView {
    pub environment: String,
    pub attempt: u32,
    /// How long ago it began.
    pub elapsed: Duration,
    /// The log so far.
    pub log: Vec<String>,
    /// The ids it was given.
    pub given: BTreeMap<String, String>,
    /// The mapping so far: the ids given, and each id created.
    pub ids: BTreeMap<String, String>,
    /// What it has come to, once it has ended.
    pub end: Option<JobEnd>,
}

/// A deploy the server has begun.
pub struct Job {
    key: JobKey,
    /// What was asked for, whoever asked ([`asked`]).
    asked: String,
    /// Who asked, as a digest: what one owner's jobs are counted by
    /// ([`MAX_JOBS_PER_OWNER`]).
    owner: String,
    /// Held while the job is written to disk, from the moment its state is
    /// read: two writes of one job would otherwise share one file, and the
    /// older state could land last.
    saving: tokio::sync::Mutex<()>,
    /// What its result comes to, once it has one: its share of
    /// [`MAX_RETAINED_BYTES`].
    bytes: std::sync::atomic::AtomicUsize,
    /// Its deploy was interrupted because its server could no longer tell
    /// the nodes it shares the upload with that the deploy ran
    /// ([`Jobs::interrupt`]).
    lost_contact: std::sync::atomic::AtomicBool,
    /// Its deploy was interrupted because its server could no longer renew
    /// the session's lease ([`Jobs::hold_lease`]).
    lost_lease: std::sync::atomic::AtomicBool,
    /// It is on record with the other nodes as this node's
    /// ([`Jobs::claim`]): its checkpoints and its end are published.
    claimed: std::sync::atomic::AtomicBool,
    /// A publish is waiting for its turn, and takes the job as it stands
    /// when the turn comes: no other need be queued behind it.
    share_pending: std::sync::atomic::AtomicBool,
    /// Held while the job is published: one at a time, each numbered after
    /// the one before.
    sharing: tokio::sync::Mutex<()>,
    /// The bundle it deploys, as its server names it: an upload's key, or a
    /// path. What a server that holds copies of uploads finds the deploys of
    /// one by ([`Jobs::results_of`]).
    bundle: String,
    environment: String,
    attempt: u32,
    given: BTreeMap<String, String>,
    began: Instant,
    began_at: u64,
    /// Interrupts the deploy: the server stopping, or the time a deploy is
    /// given running out.
    stop: CancellationToken,
    state: Mutex<JobState>,
    /// Bumped at every change to `state`.
    changed: tokio::sync::watch::Sender<u64>,
}

#[derive(Default)]
struct JobState {
    log: Vec<String>,
    ids: BTreeMap<String, String>,
    end: Option<JobEnd>,
    /// When it ended, for the registry to forget it by.
    ended_at: Option<u64>,
    /// The key the same deploy has for the principal it signs as, once that
    /// is known ([`Jobs::claim_alias`]).
    alias: Option<JobKey>,
    /// The deploy's working directory, once it has one: where the id store
    /// records each canister as it is created.
    workdir: Option<String>,
    /// The node that runs it, or ran it, where deploys are shared between
    /// nodes ([`Jobs::shared_through`]): this one's name for a job begun
    /// here, another's for a result taken in from it.
    node: Option<String>,
    /// The process that began it, where deploys are shared: by it a node
    /// tells a deploy of its own that an earlier process ran, and left
    /// running on record, from one it has itself just given up.
    boot: Option<String>,
    /// What the last publish of it was numbered ([`Jobs::claim`]).
    rev: u64,
    /// What the first publish of it by this process was numbered: with
    /// `rev`, the numbers its record can be stored under by this job's
    /// doing, which is what a withdrawal of it names.
    first_rev: u64,
    /// Its number stays what it is: the one its record was read at, for a
    /// deploy an earlier process left running and this one ends
    /// ([`Jobs::recovered`]).
    rev_pinned: bool,
    /// Its end is what a start made of a deploy an earlier process left
    /// running on this disk ([`Jobs::kept_in`]), and has not been set
    /// against what the nodes share yet: the result that process published
    /// may be there, where its write of it here failed. Not published
    /// before it has been ([`Jobs::republish`]).
    presumed: bool,
    /// Such an end has been set against the shared record by this process
    /// ([`Jobs::settle`]), whatever came of that. In memory alone: each
    /// process asks the record again, and until it has, what this job says
    /// of its deploy may be less than the record does.
    settled: bool,
    /// Until when something this job sent to be stored may yet be stored,
    /// unknown to this node: its claim, or a publish of it, that got no
    /// answer or was given up on, for as long as the call that carried it
    /// can still be taken ([`Jobs::withdraw`]).
    may_land_until: Option<Instant>,
    /// The session whose lease its deploy holds, from its claim to its end,
    /// and the number that claim gave the lease. In memory alone: nothing of
    /// a session is written.
    lease: Option<(String, u64)>,
    /// It was taken in from another node ([`Jobs::adopt`]), which ran its
    /// deploy: that node's to publish, not this one's. Whatever else is
    /// kept here is this node's own, under whatever name it ran: a node's
    /// name is where calls are sent, and can change.
    adopted: bool,
    /// When the claim that took that lease was sent: the store counts the
    /// lease from when the claim reached it, which is no earlier, and so
    /// does whatever watches over its renewal ([`Jobs::hold_lease`]).
    claimed_at: Option<Instant>,
    /// That lease as the store names it ([`Shared::lease_ref`]), and its
    /// number: written with the record and shared with it, from the claim
    /// until the lease has been given up. By it a later process of this node
    /// gives up the lease of a deploy the earlier one was cut off in, which
    /// would otherwise stand for as long as a lease does, with every other
    /// node refusing the session its next deploy.
    lease_ref: Option<(String, u64)>,
}

impl Job {
    fn state(&self) -> MutexGuard<'_, JobState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bump(&self) {
        self.changed.send_modify(|version| *version += 1);
    }

    pub fn key(&self) -> &JobKey {
        &self.key
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// What was asked for, whoever asked ([`asked`]).
    pub fn asked(&self) -> &str {
        &self.asked
    }

    /// Whether the deploy was interrupted for its server having lost contact
    /// with the nodes it shares the upload with ([`Jobs::interrupt`]).
    pub fn lost_contact(&self) -> bool {
        self.lost_contact.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the deploy was interrupted for its server being unable to
    /// renew the session's lease ([`Jobs::hold_lease`]).
    pub fn lost_lease(&self) -> bool {
        self.lost_lease.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The node that runs it, or ran it, where deploys are shared.
    pub fn node(&self) -> Option<String> {
        self.state().node.clone()
    }

    /// Note the deploy's working directory.
    pub fn set_workdir(&self, dir: &str) {
        self.state().workdir = Some(dir.to_string());
    }

    /// Add what the deploy's own id store has written under its working
    /// directory to the mapping so far: the mapping here follows the store
    /// by up to a second, and a canister created in that second is funded
    /// like any other. For a deploy whose run is over without an outcome.
    pub fn read_stored_ids(&self) {
        let (workdir, environment) = (self.state().workdir.clone(), self.environment.clone());
        let stored = workdir.and_then(|dir| stored_ids(&dir, &environment));
        if let Some(stored) = stored {
            self.state().ids.extend(stored);
        }
    }

    /// The token that interrupts this job's deploy.
    pub fn stop(&self) -> &CancellationToken {
        &self.stop
    }

    /// Notified at every change: a new line, a new id, the end.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Add a line to the log.
    pub fn line(&self, line: String) {
        self.state().log.push(line);
        self.bump();
    }

    /// Take `ids` as the mapping so far, and say whether it changed.
    pub fn set_ids(&self, ids: BTreeMap<String, String>) -> bool {
        let changed = {
            let mut state = self.state();
            let changed = state.ids != ids;
            state.ids = ids;
            changed
        };
        if changed {
            self.bump();
        }
        changed
    }

    pub fn has_ended(&self) -> bool {
        self.state().end.is_some()
    }

    /// The lines of the log from `from` on.
    pub fn lines_from(&self, from: usize) -> Vec<String> {
        self.state().log.get(from..).map(<[String]>::to_vec).unwrap_or_default()
    }

    pub fn view(&self) -> JobView {
        let state = self.state();
        JobView {
            environment: self.environment.clone(),
            attempt: self.attempt,
            elapsed: self.began.elapsed(),
            log: state.log.clone(),
            given: self.given.clone(),
            ids: state.ids.clone(),
            end: state.end.clone(),
        }
    }

    fn record(&self) -> Record {
        let state = self.state();
        Record {
            key: self.key.0.clone(),
            asked: self.asked.clone(),
            owner: self.owner.clone(),
            alias: state.alias.as_ref().map(|alias| alias.0.clone()),
            workdir: state.workdir.clone(),
            bundle: self.bundle.clone(),
            environment: self.environment.clone(),
            attempt: self.attempt,
            began_at: self.began_at,
            ended_at: state.ended_at,
            given: self.given.clone(),
            ids: state.ids.clone(),
            log: state.log.clone(),
            end: state.end.clone(),
            node: state.node.clone(),
            boot: state.boot.clone(),
            rev: state.rev,
            pinned: state.rev_pinned,
            presumed: state.presumed,
            partial: false,
            lease: state.lease_ref.clone(),
            adopted: state.adopted,
        }
    }

    fn from_record(record: Record) -> Self {
        let (changed, _) = tokio::sync::watch::channel(0);
        let ago = Duration::from_secs(now().saturating_sub(record.began_at));
        Self {
            key: JobKey(record.key),
            asked: record.asked,
            owner: record.owner,
            saving: tokio::sync::Mutex::new(()),
            bytes: Default::default(),
            lost_contact: Default::default(),
            lost_lease: Default::default(),
            claimed: Default::default(),
            share_pending: Default::default(),
            sharing: tokio::sync::Mutex::new(()),
            bundle: record.bundle,
            environment: record.environment,
            attempt: record.attempt,
            given: record.given,
            began: Instant::now().checked_sub(ago).unwrap_or_else(Instant::now),
            began_at: record.began_at,
            stop: CancellationToken::new(),
            state: Mutex::new(JobState {
                log: record.log,
                ids: record.ids,
                end: record.end,
                ended_at: record.ended_at,
                alias: record.alias.map(JobKey),
                workdir: record.workdir,
                node: record.node,
                boot: record.boot,
                rev: record.rev,
                first_rev: 0,
                rev_pinned: record.pinned,
                presumed: record.presumed,
                settled: false,
                may_land_until: None,
                lease: None,
                adopted: record.adopted,
                claimed_at: None,
                lease_ref: record.lease,
            }),
            changed,
        }
    }
}

/// A job as it is written to disk, and as one node hands it to another:
/// nothing of the session, or of the principal, but digests. Fields are
/// added with defaults and never renamed, since nodes of two versions read
/// each other's.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    key: String,
    #[serde(default)]
    asked: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    workdir: Option<String>,
    #[serde(default)]
    bundle: String,
    environment: String,
    attempt: u32,
    /// Unix seconds.
    began_at: u64,
    ended_at: Option<u64>,
    given: BTreeMap<String, String>,
    ids: BTreeMap<String, String>,
    log: Vec<String>,
    end: Option<JobEnd>,
    /// The node that runs the deploy, or ran it, where deploys are shared.
    #[serde(default)]
    node: Option<String>,
    /// The process that began it ([`JobState::boot`]).
    #[serde(default)]
    boot: Option<String>,
    /// What this state of it was numbered as it was last shared.
    #[serde(default)]
    rev: u64,
    /// Its number is to stay `rev`: this is the end a node gave a deploy its
    /// earlier process left running, stored at the revision the record was
    /// read at ([`Jobs::recovered`]). Written with the result, so that a
    /// process that starts over it publishes it under that number still,
    /// and never over a newer state of the record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pinned: bool,
    /// Its end is a start's reading of a deploy an earlier process left
    /// running here, not yet set against what the nodes share
    /// ([`JobState::presumed`]). Written with it, so that a process that
    /// starts before that was done does it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    presumed: bool,
    /// Cut down to fit what is shared: it says that the deploy began, where,
    /// and how it ended, and holds neither its mapping nor its log. Nothing
    /// is answered from it but that ([`SHARED_RECORD_BYTES`]).
    #[serde(default)]
    partial: bool,
    /// The lease its deploy holds, as the store names it, and the number it
    /// was claimed with ([`JobState::lease_ref`]): no session is named by
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lease: Option<(String, u64)>,
    /// Taken in from the node that ran its deploy ([`JobState::adopted`]):
    /// said of what is kept here, and never of what is handed on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    adopted: bool,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

/// The jobs of a server. Cheap to clone: a process that serves the deploy
/// tools at more than one endpoint shares one, as it shares its slots, so a
/// call is answered for the job whichever endpoint it comes to.
#[derive(Clone, Default)]
pub struct Jobs {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    jobs: Mutex<HashMap<JobKey, Arc<Job>>>,
    /// Each job's other key ([`Jobs::claim_alias`]), to the key it is kept
    /// under.
    aliases: Mutex<HashMap<JobKey, JobKey>>,
    /// The key a caller asks under, to the key of the job that caller was
    /// found to mean ([`Jobs::found_as`]). Taken after the two above, never
    /// before them.
    found: Mutex<HashMap<JobKey, JobKey>>,
    /// Where each job's record is written, when records are kept.
    dir: Option<PathBuf>,
    /// The lock on `dir` that makes this process its one owner, for as long
    /// as the registry lives.
    _owned: Option<std::fs::File>,
    /// What the results remembered come to together ([`MAX_RETAINED_BYTES`]).
    retained: std::sync::atomic::AtomicUsize,
    /// Held while results from another node are taken in, one hand-over at
    /// a time ([`Jobs::adopt`]).
    adopting: tokio::sync::Mutex<()>,
    /// Through what the deploys are shared with the other nodes, when they
    /// are ([`Jobs::shared_through`]).
    shared: std::sync::OnceLock<Arc<dyn Shared>>,
    /// What names this registry among those a node has had, one per process.
    boot: Boot,
    /// The last number given to a record or a lease that was shared
    /// ([`Jobs::next_rev`]).
    last_rev: std::sync::atomic::AtomicU64,
    /// The uploads known to be used up, each until when (Unix seconds),
    /// where nothing else kept here says so ([`Jobs::use_up`]).
    used_up: Mutex<HashMap<String, u64>>,
    /// Held while they are written to disk: one write at a time, each of
    /// the set as it stands when its turn comes.
    writing_used_up: tokio::sync::Mutex<()>,
    /// Whether the bundles the jobs name are uploads ([`Jobs::of_uploads`]).
    of_uploads: std::sync::atomic::AtomicBool,
    /// Run once, just before a result taken in takes its place: for a test
    /// to begin a deploy in that moment.
    #[cfg(test)]
    before_adopting: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// A name of its own for each registry: random, so that two processes of one
/// node never share it.
struct Boot(String);

impl Default for Boot {
    fn default() -> Self {
        let mut bytes = [0u8; 8];
        // Without randomness the time does: two starts of one node are never
        // in the same nanosecond.
        if getrandom::fill(&mut bytes).is_err() {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos());
            bytes = (nanos.unwrap_or_default() as u64).to_be_bytes();
        }
        Self(hex::encode(bytes))
    }
}

/// What [`Jobs::find_or_begin`] found.
pub enum Found {
    /// The job was begun by this call, which is to run its deploy.
    Begun(Arc<Job>),
    /// The job exists: running, or ended and remembered.
    Known(Arc<Job>),
    /// There is no such job, and no room to begin one ([`MAX_JOBS`]).
    Full,
    /// There is no such job, and its owner has as many as one owner gets
    /// ([`MAX_JOBS_PER_OWNER`]).
    OwnerFull,
}

impl Jobs {
    /// A registry that remembers its jobs for as long as the process lives.
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry that also writes each job to `dir` (made now, the owner's
    /// alone), and that begins by reading what an earlier process left
    /// there: the results of the deploys that had ended, and, for each one
    /// that process was stopped in, the result it comes to now — interrupted,
    /// with every canister it had recorded as created. Records past
    /// [`JOB_RECORD_TTL`] are removed.
    ///
    /// For one process at a time, which this holds the directory's lock to
    /// say: reading what is there rewrites the record of every deploy that
    /// has not ended, and to a second process started over the same
    /// directory the first one's running deploys would look like ones a dead
    /// process left. An error of kind [`std::io::ErrorKind::WouldBlock`] is
    /// another process holding it, and nothing was touched.
    pub fn kept_in(dir: &Path) -> std::io::Result<Self> {
        make_private_dir(dir)?;
        let owned = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        if let Err(e) = owned.try_lock() {
            return Err(match e {
                std::fs::TryLockError::WouldBlock => std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!("another process keeps its deploy records in '{}'", dir.display()),
                ),
                std::fs::TryLockError::Error(e) => e,
            });
        }
        let (mut jobs, mut aliases) = (HashMap::new(), HashMap::new());
        let mut retained = 0;
        let mut numbered = 0u64;
        for entry in std::fs::read_dir(dir)?.flatten() {
            let path = entry.path();
            if entry.file_name() == LOCK_FILE || entry.file_name() == USED_UP_FILE {
                continue;
            }
            if path.extension().is_some_and(|e| e == UNREADABLE) {
                // Set aside by an earlier start, for whoever looks into it.
                continue;
            }
            if path.extension().is_none_or(|e| e != "json") {
                // A write an earlier process was stopped in.
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let record = std::fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok());
            let Some(mut record) = record else {
                // Kept, under another name: it is the one trace of a deploy
                // that may have created canisters, and what it could not
                // tell this process an operator may still read. The deploy
                // it stood for is not known here any more, so the same call
                // would begin it again: said loudly.
                let aside = path.with_extension(UNREADABLE);
                let _ = std::fs::rename(&path, &aside);
                tracing::error!(
                    path = %aside.display(),
                    "a deploy record could not be read and was set aside: the deploy it records \
                     is not known to this server any more, and the same call would run it again"
                );
                continue;
            };
            if record.ended_at.is_none() {
                cut_off(&mut record);
                // This disk's last word of it, which may not be its last:
                // the nodes' shared record is asked before this end goes
                // there.
                record.presumed = true;
                if let Err(e) = write_record(dir, &record) {
                    tracing::warn!(%e, "the record of a deploy cut off could not be rewritten");
                }
            }
            let ended_at = record.ended_at.unwrap_or_default();
            if now().saturating_sub(ended_at) > JOB_RECORD_TTL.as_secs() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            // The highest number an earlier process gave a record or a
            // lease, as far as this disk has it: what this one shares is
            // numbered after it.
            let leased = record.lease.as_ref().map_or(0, |(_, rev)| *rev);
            numbered = numbered.max(record.rev).max(leased);
            let bytes = record_bytes(&record);
            let job = Job::from_record(record);
            job.bytes.store(bytes, std::sync::atomic::Ordering::SeqCst);
            retained += bytes;
            let alias = job.state().alias.clone();
            if let Some(alias) = alias {
                aliases.insert(alias, job.key.clone());
            }
            jobs.insert(job.key.clone(), Arc::new(job));
        }
        if !jobs.is_empty() {
            tracing::info!(dir = %dir.display(), jobs = jobs.len(), "read the deploy records");
        }
        Ok(Self {
            inner: Arc::new(Inner {
                jobs: Mutex::new(jobs),
                aliases: Mutex::new(aliases),
                found: Default::default(),
                dir: Some(dir.to_path_buf()),
                _owned: Some(owned),
                retained: retained.into(),
                adopting: Default::default(),
                shared: Default::default(),
                boot: Boot::default(),
                // Numbers follow the clock, and a clock can have been set
                // back since the process that wrote these records: begun at
                // zero, this one would number a record below the state the
                // store holds of it, and the store would refuse it.
                last_rev: numbered.into(),
                used_up: Mutex::new(read_used_up(dir)),
                writing_used_up: Default::default(),
                of_uploads: Default::default(),
                #[cfg(test)]
                before_adopting: Default::default(),
            }),
        })
    }

    /// Whether records are written to disk.
    pub fn is_kept(&self) -> bool {
        self.inner.dir.is_some()
    }

    fn aliases(&self) -> MutexGuard<'_, HashMap<JobKey, JobKey>> {
        self.inner.aliases.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn jobs(&self) -> MutexGuard<'_, HashMap<JobKey, Arc<Job>>> {
        self.inner.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn found(&self) -> MutexGuard<'_, HashMap<JobKey, JobKey>> {
        self.inner.found.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remember that what is asked for under `key` is `job`, a job kept
    /// under another key: for a caller established to be the one who began
    /// it (by [`Self::by_alias`]), so that their next call is not put
    /// through establishing it again. Nothing of the job is kept twice, and
    /// what is remembered goes when the job does. In memory alone: after a
    /// restart the caller is established once more.
    pub fn found_as(&self, key: JobKey, job: &Arc<Job>) {
        let jobs = self.jobs();
        // Only for a job still kept: one forgotten meanwhile has nothing
        // left that would take this back.
        if !jobs.get(&job.key).is_some_and(|held| Arc::ptr_eq(held, job)) {
            return;
        }
        let mut found = self.found();
        // Bounded as the jobs are. Past it nothing is lost but the shortcut.
        if found.len() < MAX_JOBS || found.contains_key(&key) {
            found.insert(key, job.key.clone());
        }
    }

    /// The job that what is asked for under `key` was found to be
    /// ([`Self::found_as`]), if it is still kept.
    pub fn found_before(&self, key: &JobKey) -> Option<Arc<Job>> {
        let of = self.found().get(key).cloned()?;
        self.get(&of)
    }

    /// The job `key` names, if there is one.
    pub fn get(&self, key: &JobKey) -> Option<Arc<Job>> {
        self.jobs().get(key).cloned()
    }

    /// The job `key` names, begun now if there is none: in one step, so of
    /// two calls asking for the same deploy at once, one begins it and the
    /// other follows.
    #[allow(clippy::too_many_arguments)]
    pub fn find_or_begin(
        &self,
        key: JobKey,
        owner: &str,
        asked: &str,
        bundle: &str,
        environment: &str,
        attempt: u32,
        given: BTreeMap<String, String>,
    ) -> Found {
        self.sweep();
        let mut jobs = self.jobs();
        if let Some(job) = jobs.get(&key) {
            return Found::Known(job.clone());
        }
        let retained = self.inner.retained.load(std::sync::atomic::Ordering::SeqCst);
        if jobs.len() >= MAX_JOBS || retained >= MAX_RETAINED_BYTES {
            return Found::Full;
        }
        // Nothing of the owner is kept but a digest, as with the key.
        let owner = digest(&[("imcp2/deploy-owner/v1", owner)]);
        if jobs.values().filter(|job| job.owner == owner).count() >= MAX_JOBS_PER_OWNER {
            return Found::OwnerFull;
        }
        let (changed, _) = tokio::sync::watch::channel(0);
        let job = Arc::new(Job {
            key: key.clone(),
            asked: asked.to_string(),
            owner,
            saving: tokio::sync::Mutex::new(()),
            bytes: Default::default(),
            lost_contact: Default::default(),
            lost_lease: Default::default(),
            claimed: Default::default(),
            share_pending: Default::default(),
            sharing: tokio::sync::Mutex::new(()),
            bundle: bundle.to_string(),
            environment: environment.to_string(),
            attempt,
            state: Mutex::new(JobState {
                ids: given.clone(),
                node: self.inner.shared.get().map(|shared| shared.node()),
                boot: Some(self.inner.boot.0.clone()),
                ..Default::default()
            }),
            given,
            began: Instant::now(),
            began_at: now(),
            stop: CancellationToken::new(),
            changed,
        });
        jobs.insert(key, job.clone());
        Found::Begun(job)
    }

    /// Say that `job` is also the deploy `alias` names (the same request,
    /// by the principal it signs as), unless another job is: then that job
    /// is returned, and `job` is left as it was. A session does not outlast a
    /// restart of a server that keeps its sessions in memory, nor a new
    /// sign-in; the principal a user deploys as does. So a call under a new
    /// session finds, by this, the deploy the same user began under an
    /// earlier one, and is answered with its result instead of running it
    /// again.
    pub fn claim_alias(&self, job: &Arc<Job>, alias: JobKey) -> Option<Arc<Job>> {
        let mut aliases = self.aliases();
        if let Some(other) = aliases.get(&alias).and_then(|key| self.get(key)) {
            if !Arc::ptr_eq(&other, job) {
                return Some(other);
            }
        }
        aliases.insert(alias.clone(), job.key.clone());
        job.state().alias = Some(alias);
        None
    }

    /// Say that the bundles the deploys kept here name are uploads, each
    /// used up by a deploy of it that succeeds. What the nodes share then
    /// says so too, under the upload's own key ([`SharedRecord::upload`]):
    /// a node that never heard of that deploy is refused its claim of
    /// another one of the upload.
    pub fn of_uploads(&self) {
        self.inner.of_uploads.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a deploy of `bundle` is known to have succeeded: an upload
    /// is used up by that, wherever it ran and whatever a store still holds
    /// under its name. By a result kept here, or by the word alone
    /// ([`Self::use_up`]).
    pub fn used_up(&self, bundle: &str) -> bool {
        let by_word = {
            let used_up = self.inner.used_up.lock().unwrap_or_else(|e| e.into_inner());
            used_up.get(bundle).is_some_and(|until| *until > now())
        };
        by_word
            || self.jobs().values().any(|job| {
                job.bundle == bundle
                    && matches!(job.state().end, Some(JobEnd::Ran { is_error: false, .. }))
            })
    }

    /// Keep the word that a deploy of `bundle` succeeded, which the record
    /// the nodes share says, where the result itself is not kept here: it
    /// is another node's and too large to share whole, or there was no room
    /// to take it in, or what this disk has of the deploy says less. The
    /// upload is used up all the same ([`Self::used_up`]), and a copy of it
    /// that outlived the deploy on this node is not deployed again, under
    /// whatever arguments.
    ///
    /// The word is the upload's, not a result's: a key and a time, kept for
    /// [`USED_UP_FOR`], [`MAX_USED_UP`] of them at the most, and counted
    /// against no deploy's place in the registry. On disk where records
    /// are, so that a start has it before it can ask anything.
    pub(super) async fn use_up(&self, bundle: &str) {
        let now = now();
        {
            let mut used_up = self.inner.used_up.lock().unwrap_or_else(|e| e.into_inner());
            used_up.retain(|_, until| *until > now);
            if used_up.contains_key(bundle) {
                return;
            }
            if used_up.len() >= MAX_USED_UP {
                let soonest = used_up.iter().min_by_key(|(_, until)| **until);
                if let Some(soonest) = soonest.map(|(bundle, _)| bundle.clone()) {
                    used_up.remove(&soonest);
                }
            }
            used_up.insert(bundle.to_string(), now.saturating_add(USED_UP_FOR.as_secs()));
        }
        let Some(dir) = self.inner.dir.clone() else { return };
        // On a task of its own: whoever keeps the word may be a call under
        // a deadline, or one its client gives up. Dropped while it waited
        // for its turn, it would leave the word in memory alone, where no
        // later call writes it (it is there already); dropped while the
        // write ran, it would let the next write begin beside that one.
        let jobs = self.clone();
        let writing = tokio::spawn(async move {
            // One write at a time, of the set as it stands when the write's
            // turn comes, not as it stood when this word was added: two
            // that come at once would otherwise share one file to write to,
            // and the one written last could be the older, without the
            // other's word.
            let _writing = jobs.inner.writing_used_up.lock().await;
            let kept = jobs.inner.used_up.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match tokio::task::spawn_blocking(move || write_used_up(&dir, &kept)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(%e, "that an upload is used up is kept in memory alone")
                }
                Err(e) => tracing::warn!(%e, "writing the used-up uploads panicked"),
            }
        });
        let _ = writing.await;
    }

    /// Whether what this registry says of a deploy of `bundle` may be less
    /// than the record the nodes share does: an end a start made of it has
    /// not been set against that record by this process yet
    /// ([`Self::republish`]). The deploy may have succeeded there, and used
    /// the upload up. Never where nothing is shared.
    pub fn unsettled(&self, bundle: &str) -> bool {
        self.is_shared()
            && self.jobs().values().any(|job| {
                let state = job.state();
                job.bundle == bundle && state.presumed && !state.settled
            })
    }

    /// Whether another job than `job` asks for the same deploy: one that may
    /// be the same user's, under another session.
    pub fn asked_besides(&self, job: &Arc<Job>) -> bool {
        self.jobs().values().any(|other| other.asked == job.asked && !Arc::ptr_eq(other, job))
    }

    /// Count `bytes` as what `job`'s result comes to.
    fn retain(&self, job: &Job, bytes: usize) {
        use std::sync::atomic::Ordering::SeqCst;
        let before = job.bytes.swap(bytes, SeqCst);
        self.inner.retained.fetch_add(bytes, SeqCst);
        self.inner.retained.fetch_sub(before, SeqCst);
    }

    /// The job `alias` names ([`Self::claim_alias`]), if there is one.
    pub fn by_alias(&self, alias: &JobKey) -> Option<Arc<Job>> {
        let key = self.aliases().get(alias).cloned()?;
        self.get(&key)
    }

    /// Write `job` as it stands, when records are kept: as its deploy begins
    /// and at each canister it creates, so that a process stopped mid-deploy
    /// leaves what the next one answers with. An error is a record that was
    /// not written.
    pub async fn save(&self, job: &Arc<Job>) -> Result<(), String> {
        // One write of a job at a time, its state read under the same hold:
        // the mapping and the working directory are each written as they
        // come, from tasks of their own.
        let _saving = job.saving.lock().await;
        self.write(job.record()).await
    }

    /// Whether a deploy asked for with `asked` is known, whoever asked: for
    /// a server that routes calls, to send one here on the chance that it is
    /// the same user's under a later session ([`Self::claim_alias`]), which
    /// only the deploy tool, with the caller's identity, can tell.
    pub fn knows_asked(&self, asked: &str) -> bool {
        self.jobs().values().any(|job| job.asked == asked)
    }

    async fn write(&self, record: Record) -> Result<(), String> {
        let Some(dir) = self.inner.dir.clone() else { return Ok(()) };
        match tokio::task::spawn_blocking(move || write_record(&dir, &record)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("a deploy record could not be written: {e}")),
            Err(e) => Err(format!("writing a deploy record panicked: {e}")),
        }
    }

    /// End `job` with `end`, and let everyone following it know. A job that
    /// ran is remembered, and its result is written before anyone can read
    /// it, so no answer is given that a restart would not give again; one
    /// refused is forgotten, so that the same call asks afresh.
    pub async fn end(&self, job: &Arc<Job>, end: JobEnd) {
        self.end_with(job, end, || {}).await
    }

    /// [`Self::end`], with `tidy` run once the result is written and can be
    /// read, and before those following the job are woken with it: for a
    /// deploy to give back what it holds (its upload, its session's one
    /// deploy), so that whoever hears the end finds both free, and so that
    /// what goes out as the upload is given back has the result to carry.
    pub async fn end_with(&self, job: &Arc<Job>, end: JobEnd, tidy: impl FnOnce()) {
        let ended_at = now();
        if matches!(end, JobEnd::Ran { .. }) {
            let _saving = job.saving.lock().await;
            let mut record = job.record();
            (record.end, record.ended_at) = (Some(end.clone()), Some(ended_at));
            self.retain(job, record_bytes(&record));
            if let Err(e) = self.write(record).await {
                // Said all the same: the deploy has ended, and its result is
                // the one thing its caller needs. What is lost is the answer
                // a restart would give.
                tracing::error!(%e, "a deploy's result is kept in memory alone");
            }
        } else {
            self.forget(job);
        }
        let ran = matches!(end, JobEnd::Ran { .. });
        {
            let mut state = job.state();
            state.end = Some(end);
            state.ended_at = Some(ended_at);
        }
        tidy();
        // Where deploys are shared, the other nodes are told before anyone
        // following is: the result, with the session's lease given up, or
        // that a deploy refused before it ran is off the record. Whoever
        // hears the end next can then deploy again through any node.
        match ran {
            true => self.share_end(job).await,
            false => self.withdraw(job).await,
        }
        job.bump();
    }

    fn remove_record(&self, key: &JobKey) {
        if let Some(dir) = &self.inner.dir {
            let _ = std::fs::remove_file(record_path(dir, &key.0));
        }
    }

    /// Interrupt the deploys of `bundle` that are running, as a stop of the
    /// server interrupts them, and say how many there were: each ends at its
    /// next step, with every canister it had created. For a server that
    /// shares an upload with other nodes and can no longer tell them that
    /// its deploy of it runs, after which one of them may begin its own.
    pub fn interrupt(&self, bundle: &str) -> usize {
        let jobs = self.jobs();
        let running = jobs.values().filter(|job| job.bundle == bundle && !job.has_ended());
        running
            .map(|job| {
                job.lost_contact.store(true, std::sync::atomic::Ordering::SeqCst);
                job.stop.cancel();
            })
            .count()
    }

    /// The results of the deploys of `bundle` that ran and have ended, each as
    /// its record: what [`Self::adopt`] takes in. For a server that hands an
    /// upload on to another node, which is then asked for the same deploys.
    ///
    /// Each goes with the end of its log alone ([`HANDED_LOG_LINES`]), so
    /// that what is handed on is bounded whatever a deploy logged.
    pub fn results_of(&self, bundle: &str) -> Vec<serde_json::Value> {
        let of_bundle: Vec<Arc<Job>> =
            self.jobs().values().filter(|job| job.bundle == bundle).cloned().collect();
        // Where deploys are shared, an end a start made of a deploy and has
        // not yet set against the shared record ([`Self::republish`]) is not
        // handed on: the record may hold what the deploy really came to, and
        // a node that took this end in would know the deploy by it, and
        // take in nothing after. Such a node finds the deploy on the shared
        // record meanwhile, where its claim finds it too.
        let unsettled = |record: &Record| self.is_shared() && record.presumed;
        let mut records: Vec<Record> = of_bundle
            .iter()
            .map(|job| job.record())
            .filter(|record| matches!(record.end, Some(JobEnd::Ran { .. })))
            .filter(|record| !unsettled(record))
            .map(handed)
            .collect();
        // The newest first: what is left out, if anything is, is the oldest.
        records.sort_by_key(|record| std::cmp::Reverse(record.ended_at));
        let (mut results, mut bytes) = (Vec::new(), 0);
        for record in records {
            let Ok(result) = serde_json::to_vec(&record) else { continue };
            bytes += result.len();
            if bytes > HANDED_BYTES {
                tracing::warn!(
                    bundle,
                    bytes,
                    "the results of an upload's deploys are too large to hand on whole: the \
                     older ones stay here"
                );
                break;
            }
            results.extend(serde_json::from_slice(&result).ok());
        }
        results
    }

    /// Take in the results of deploys another node of this server ran
    /// ([`Self::results_of`]), and say how many were new: from then on a call
    /// for one of them is answered here with its result, where it would
    /// otherwise begin the deploy again, from a mapping that does not name
    /// what the first run created. A deploy known here already is left as it
    /// is, and so is anything that is not the record of a deploy that ended.
    ///
    /// A result is written before it can be read here, as this node's own
    /// are: a call is answered with nothing a restart would not answer with.
    ///
    /// The taking-in is the server's own, on a task of its own: whoever asks
    /// for it may be a call, and a call that is cancelled between a result's
    /// place being taken and the result being shown would otherwise leave
    /// there a job that never ends, which every later call would follow.
    pub async fn adopt(&self, results: Vec<serde_json::Value>) -> usize {
        self.adopt_as(results, false).await
    }

    /// [`Self::adopt`], for results that the record the nodes share holds,
    /// which are kept here only to answer with: as far as there is room.
    /// Past the bounds a deploy is begun within ([`MAX_JOBS`],
    /// [`MAX_RETAINED_BYTES`], and for the result's owner
    /// [`MAX_JOBS_PER_OWNER`]) a result is not taken in, and whoever asked
    /// for it answers from the record itself. Nothing is given up by that:
    /// the record holds the result, and the claim of the same call finds it
    /// there. Taken in without bound, the results of every node's deploys
    /// would come to be kept on whichever node is asked for them, and leave
    /// it no room to begin a deploy of its own.
    ///
    /// What a node hands on with an upload ([`Self::adopt`]) is not held to
    /// this: where nothing is shared it is the one way the result gets here.
    pub(super) async fn adopt_if_room(&self, results: Vec<serde_json::Value>) -> usize {
        self.adopt_as(results, true).await
    }

    async fn adopt_as(&self, results: Vec<serde_json::Value>, within_bounds: bool) -> usize {
        let jobs = self.clone();
        let adopting = tokio::spawn(async move { jobs.adopt_all(results, within_bounds).await });
        adopting.await.unwrap_or_else(|e| {
            tracing::error!(%e, "taking in the results of another node's deploys failed");
            0
        })
    }

    /// Whether a result of `owner`'s may be taken in among `jobs`, within
    /// the bounds a deploy is begun within ([`Self::find_or_begin`]).
    fn has_room_for(&self, jobs: &HashMap<JobKey, Arc<Job>>, owner: &str) -> bool {
        let retained = self.inner.retained.load(std::sync::atomic::Ordering::SeqCst);
        jobs.len() < MAX_JOBS
            && retained < MAX_RETAINED_BYTES
            && jobs.values().filter(|job| job.owner == owner).count() < MAX_JOBS_PER_OWNER
    }

    async fn adopt_all(&self, results: Vec<serde_json::Value>, within_bounds: bool) -> usize {
        if within_bounds {
            // What has lapsed is room.
            self.sweep();
        }
        // One hand-over at a time: the same results come from more than one
        // node, and by more than one way, and two takings-in of one would
        // write one file.
        let _adopting = self.inner.adopting.lock().await;
        let mut adopted = 0;
        for result in results {
            let Ok(record) = serde_json::from_value::<Record>(result) else { continue };
            let ended = record.ended_at.is_some() && matches!(record.end, Some(JobEnd::Ran { .. }));
            // One past its time is not taken in: it would be forgotten at
            // the next look, and answers no call meanwhile.
            let lapsed = record
                .ended_at
                .is_some_and(|at| now().saturating_sub(at) > JOB_RECORD_TTL.as_secs());
            // A key is a digest in hex: nothing else is taken for one, since
            // it names the record's file.
            let named = record.key.len() == 64 && record.key.bytes().all(|b| b.is_ascii_hexdigit());
            let known = self.jobs().contains_key(&JobKey(record.key.clone()));
            if !ended || lapsed || !named || known {
                continue;
            }
            // Passed over early where there is no room, before anything is
            // made for it. Whether it is taken in is said again below, in
            // the step that takes its place.
            if within_bounds && !self.has_room_for(&self.jobs(), &record.owner) {
                continue;
            }
            // Another node's, by how it came here: said of it on this disk
            // too, so that a later process does not publish it as its own.
            let mut record = record;
            record.adopted = true;
            // Its place is taken first, with nothing yet to read in it: a
            // call for the same deploy that comes meanwhile follows this job
            // and begins no other, so nothing else writes under the key. The
            // result is written under the job's own write lock, as its own
            // checkpoints would be, and shown once it is.
            let bytes = record_bytes(&record);
            let (end, ended_at) = (record.end.clone(), record.ended_at);
            let mut hidden = record.clone();
            (hidden.end, hidden.ended_at) = (None, None);
            let job = Arc::new(Job::from_record(hidden));
            let saving = job.saving.lock().await;
            let alias = job.state().alias.clone();
            #[cfg(test)]
            if let Some(meanwhile) = self.inner.before_adopting.lock().unwrap().take() {
                meanwhile();
            }
            {
                let mut aliases = self.aliases();
                let mut jobs = self.jobs();
                // A deploy begun under the key meanwhile is the one that
                // stands.
                if jobs.contains_key(&job.key) {
                    continue;
                }
                // And one begun meanwhile may have taken the last place
                // there was, the registry's or its owner's: judged here,
                // with the place taken in the same step, since nothing
                // keeps a deploy from beginning while a result is taken in.
                // Left out, the result is answered from the record.
                if within_bounds && !self.has_room_for(&jobs, &job.owner) {
                    continue;
                }
                jobs.insert(job.key.clone(), job.clone());
                if let Some(alias) = alias {
                    aliases.entry(alias).or_insert_with(|| job.key.clone());
                }
            }
            if let Err(e) = self.write(record).await {
                tracing::warn!(%e, "a result taken in from another node is kept in memory alone");
            }
            drop(saving);
            // Counted before it shows as ended: from then on it can be
            // forgotten, which gives back what was counted for it, and what
            // was counted after that would be given back by nothing.
            self.retain(&job, bytes);
            {
                let mut state = job.state();
                (state.end, state.ended_at) = (end, ended_at);
            }
            job.bump();
            adopted += 1;
        }
        adopted
    }

    /// Forget the ended jobs past [`JOB_RECORD_TTL`], with their records.
    /// Nothing is forgotten sooner: a result given up within its time would
    /// have the same call run its deploy again.
    pub fn sweep(&self) {
        let now = now();
        let lapsed: Vec<Arc<Job>> = self
            .jobs()
            .values()
            .filter(|job| {
                let ended_at = job.state().ended_at;
                ended_at.is_some_and(|at| now.saturating_sub(at) > JOB_RECORD_TTL.as_secs())
            })
            .cloned()
            .collect();
        for job in &lapsed {
            self.forget(job);
        }
    }

    /// Forget `job`: its place under its key, its other key, and its record.
    /// In one step with respect to a job begun under the same key, so that
    /// what goes is never the place, the name or the record of that one: a
    /// call may ask for the same deploy again the moment this one is gone.
    fn forget(&self, job: &Arc<Job>) {
        // Read on its own: the job's state is let go before the registry's
        // locks are taken, which are taken aliases first, then jobs.
        let alias = job.state().alias.clone();
        let mut aliases = self.aliases();
        let mut jobs = self.jobs();
        // Its own place only: never one a later call under the key took.
        if !jobs.get(&job.key).is_some_and(|held| Arc::ptr_eq(held, job)) {
            return;
        }
        jobs.remove(&job.key);
        self.found().retain(|_, of| of != &job.key);
        let bytes = job.bytes.swap(0, std::sync::atomic::Ordering::SeqCst);
        self.inner.retained.fetch_sub(bytes, std::sync::atomic::Ordering::SeqCst);
        if let Some(alias) = alias {
            if aliases.get(&alias) == Some(&job.key) {
                aliases.remove(&alias);
            }
        }
        // Under the lock a job is begun under: its record is written only
        // after it is, so this is the old one's.
        self.remove_record(&job.key);
    }

    /// How many jobs are remembered, running or ended.
    pub fn len(&self) -> usize {
        self.jobs().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The end of `log` that goes with a result to another node, each line cut
/// to length, under a line that says so when lines were left out.
fn handed_log(log: Vec<String>) -> Vec<String> {
    let cut = |line: String| match line.char_indices().nth(HANDED_LINE_CHARS) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line,
    };
    let left_out = log.len().saturating_sub(HANDED_LOG_LINES);
    let mut handed = Vec::with_capacity(HANDED_LOG_LINES + 1);
    if left_out > 0 {
        handed.push(format!("({left_out} earlier lines are on the server that ran the deploy)"));
    }
    handed.extend(log.into_iter().skip(left_out).map(cut));
    handed
}

/// `record` as it is handed to another node: the end of its log, in the
/// record and in the result it carries.
fn handed(mut record: Record) -> Record {
    // What a start made of it is this node's to set against the shared
    // record: to another node it is a result like any other. Nor does it
    // go on as one taken in: whoever takes it in says so for itself.
    record.presumed = false;
    record.adopted = false;
    record.log = handed_log(std::mem::take(&mut record.log));
    if let Some(JobEnd::Ran { output, .. }) = &mut record.end {
        let log = output.get("log").cloned().and_then(|log| serde_json::from_value(log).ok());
        if let Some(log) = log {
            output["log"] = handed_log(log).into();
        }
    }
    record
}

/// What a deploy cut off with its process is said to have ended in.
pub const CUT_OFF: &str = "this server was stopped while the deploy ran, and the deploy with it; \
    `canister_ids` holds every canister the deploy had recorded as created by then. A call that \
    was in flight as the server stopped may have created one more canister that nothing lists, \
    and the log does not say whether one was: tell the user so, and have them check before \
    deploying again";

/// The most a deploy's own mapping file is read up to: far more than any
/// mapping a call can carry comes to (a call's whole body is a few
/// megabytes), so that no mapping a deploy was given is too large to
/// recover, and still not a file of any size.
const STORED_IDS_BYTES: u64 = 64 * 1024 * 1024;

/// The mapping a deploy's id store had written under its working directory
/// `workdir` for `environment`, if it can be read: every canister the deploy
/// had created, recorded there as each was. No link is followed to it, and a
/// file larger than any mapping is not read.
fn stored_ids(workdir: &str, environment: &str) -> Option<BTreeMap<String, String>> {
    let file = super::run::record_file(Path::new(workdir), environment)?;
    let meta = std::fs::symlink_metadata(&file).ok()?;
    if !meta.is_file() || meta.len() > STORED_IDS_BYTES {
        return None;
    }
    serde_json::from_slice(&std::fs::read(&file).ok()?).ok()
}

/// Make `record`, of a deploy its process was stopped in, the result that
/// deploy comes to: interrupted, with what it had recorded. The record
/// follows the id store by up to a second, so what the store itself wrote
/// under the deploy's working directory is added: a canister created in
/// that second is funded like any other.
fn cut_off(record: &mut Record) {
    let stored = record.workdir.as_deref().and_then(|dir| stored_ids(dir, &record.environment));
    record.ids.extend(stored.unwrap_or_default());
    let found_at = now();
    let created: Vec<serde_json::Value> = record
        .ids
        .iter()
        .filter(|(name, id)| record.given.get(*name) != Some(*id))
        .map(|(name, id)| serde_json::json!({ "name": name, "canister_id": id }))
        .collect();
    let output = serde_json::json!({
        "status": "interrupted",
        "environment": record.environment,
        "network": "",
        "canisters": [],
        "created": created,
        "canister_ids": record.ids,
        "error": CUT_OFF,
        "log": record.log,
        "attempt": record.attempt,
        // From when it began to when it was found cut off: never less than
        // an answer given while it ran said, which a caller would read as
        // another run of the deploy having begun.
        "elapsed_secs": found_at.saturating_sub(record.began_at),
    });
    record.end = Some(JobEnd::Ran { output, is_error: true });
    record.ended_at = Some(found_at);
}

/// What `record` comes to, written.
fn record_bytes(record: &Record) -> usize {
    serde_json::to_vec(record).map_or(0, |bytes| bytes.len())
}

fn record_path(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("{key}.json"))
}

/// The uploads an earlier process kept as used up ([`Jobs::use_up`]), less
/// the ones whose time is up. None where there is no such file, or it does
/// not read: the word is one more guard, and nothing is answered from it.
fn read_used_up(dir: &Path) -> HashMap<String, u64> {
    let read = std::fs::read(dir.join(USED_UP_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<HashMap<String, u64>>(&bytes).ok());
    let now = now();
    let mut used_up = read.unwrap_or_default();
    used_up.retain(|_, until| *until > now);
    used_up
}

/// Write the uploads kept as used up, whole or not at all.
fn write_used_up(dir: &Path, used_up: &HashMap<String, u64>) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(used_up).map_err(std::io::Error::other)?;
    let partial = dir.join(format!("{USED_UP_FILE}.partial"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        use std::io::Write;
        let mut file = options.open(&partial)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&partial, dir.join(USED_UP_FILE))
}

/// Write `record` whole or not at all: to a file of its own, then moved into
/// place.
fn write_record(dir: &Path, record: &Record) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    let path = record_path(dir, &record.key);
    let partial = dir.join(format!("{}.partial", record.key));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        use std::io::Write;
        let mut file = options.open(&partial)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&partial, &path)?;
    // The new name is the directory's to keep: until that is on disk too, a
    // host that goes down can come back with the record under its old name,
    // which the next start takes for a write that never finished.
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(session: &str, attempt: &str) -> JobKey {
        JobKey::new(session, &wanted(attempt))
    }

    fn wanted(attempt: &str) -> String {
        asked(&[("bundle", "abc"), ("environment", "ic"), ("attempt", attempt)])
    }

    fn ran(status: &str) -> JobEnd {
        JobEnd::Ran { output: serde_json::json!({ "status": status }), is_error: false }
    }

    fn begun(jobs: &Jobs, key: JobKey) -> Arc<Job> {
        begun_by(jobs, "owner", key)
    }

    fn begun_by(jobs: &Jobs, owner: &str, key: JobKey) -> Arc<Job> {
        match jobs.find_or_begin(key, owner, "asked", "abc", "ic", 1, BTreeMap::new()) {
            Found::Begun(job) => job,
            Found::Known(_) => panic!("the job was known already"),
            Found::Full | Found::OwnerFull => panic!("the registry is full"),
        }
    }

    #[test]
    fn a_key_is_the_session_and_every_argument() {
        assert_eq!(key("s", "1"), key("s", "1"));
        assert_ne!(key("s", "1"), key("s", "2"), "another attempt is another job");
        assert_ne!(key("s", "1"), key("t", "1"), "another session's is another job");
        // No value runs into the next field, nor the owner into what is asked.
        let a = asked(&[("bundle", "ab"), ("environment", "c")]);
        let b = asked(&[("bundle", "a"), ("environment", "bc")]);
        assert_ne!(a, b);
        assert_ne!(JobKey::new("sa", "b"), JobKey::new("s", "ab"));
        assert!(!key("s", "1").as_str().contains('s'), "a digest, not the session");
    }

    #[tokio::test]
    async fn the_same_call_finds_the_job_it_began() {
        let jobs = Jobs::new();
        let job = begun(&jobs, key("s", "1"));
        let Found::Known(found) =
            jobs.find_or_begin(key("s", "1"), "owner", "asked", "abc", "ic", 1, BTreeMap::new())
        else {
            panic!("the second call began a second job")
        };
        assert!(Arc::ptr_eq(&job, &found));
        // And after it has ended, with its result.
        jobs.end(&job, ran("deployed")).await;
        let Found::Known(found) =
            jobs.find_or_begin(key("s", "1"), "owner", "asked", "abc", "ic", 1, BTreeMap::new())
        else {
            panic!("an ended job was begun again")
        };
        assert!(matches!(found.view().end, Some(JobEnd::Ran { .. })));
        // Another attempt is another job.
        assert!(matches!(
            jobs.find_or_begin(key("s", "2"), "owner", "asked", "abc", "ic", 2, BTreeMap::new()),
            Found::Begun(_)
        ));
    }

    #[tokio::test]
    async fn a_refused_job_is_forgotten_and_its_followers_told() {
        let jobs = Jobs::new();
        let job = begun(&jobs, key("s", "1"));
        let mut changes = job.changes();
        jobs.end(&job, JobEnd::Refused("no such upload".into())).await;
        changes.changed().await.expect("the end is told");
        assert!(matches!(job.view().end, Some(JobEnd::Refused(why)) if why == "no such upload"));
        assert!(jobs.is_empty());
        assert!(matches!(
            jobs.find_or_begin(key("s", "1"), "owner", "asked", "abc", "ic", 1, BTreeMap::new()),
            Found::Begun(_)
        ));
    }

    #[tokio::test]
    async fn a_follower_sees_each_line_and_id_as_it_comes() {
        let jobs = Jobs::new();
        let job = begun(&jobs, key("s", "1"));
        let mut changes = job.changes();
        job.line("create backend".into());
        changes.changed().await.unwrap();
        assert_eq!(job.lines_from(0), ["create backend"]);
        assert!(job.set_ids(BTreeMap::from([("backend".into(), "aaaaa-aa".into())])));
        assert!(!job.set_ids(BTreeMap::from([("backend".into(), "aaaaa-aa".into())])));
        let view = job.view();
        assert_eq!(view.ids["backend"], "aaaaa-aa");
        assert!(view.end.is_none() && view.given.is_empty());
        assert!(job.lines_from(1).is_empty() && job.lines_from(9).is_empty());
    }

    #[tokio::test]
    async fn a_restart_answers_for_the_deploys_it_had_begun() {
        let dir = tempfile::tempdir().unwrap();
        let (ended, running, refused) = (key("s", "1"), key("s", "2"), key("s", "3"));
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let job = begun(&jobs, ended.clone());
            jobs.save(&job).await.unwrap();
            jobs.end(&job, ran("deployed")).await;
            // One the process is stopped in, a canister created.
            let given = BTreeMap::from([("frontend".to_string(), "bbbbb-bb".to_string())]);
            let Found::Begun(job) = jobs.find_or_begin(
                running.clone(),
                "owner",
                "asked",
                "abc",
                "ic",
                2,
                given.clone(),
            ) else {
                panic!()
            };
            job.line("create backend".into());
            let mut ids = given;
            ids.insert("backend".into(), "aaaaa-aa".into());
            job.set_ids(ids);
            jobs.save(&job).await.unwrap();
            // One refused leaves nothing.
            let job = begun(&jobs, refused.clone());
            jobs.save(&job).await.unwrap();
            jobs.end(&job, JobEnd::Refused("bad".into())).await;
        }
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        assert_eq!(jobs.len(), 2);
        assert!(jobs.get(&refused).is_none());
        let Some(JobEnd::Ran { output, is_error }) = jobs.get(&ended).unwrap().view().end else {
            panic!("the ended deploy's result was lost")
        };
        assert_eq!((output["status"].as_str(), is_error), (Some("deployed"), false));
        let cut = jobs.get(&running).unwrap().view();
        let Some(JobEnd::Ran { output, is_error }) = cut.end else {
            panic!("the deploy cut off has no result")
        };
        assert!(is_error);
        assert_eq!(output["status"], "interrupted");
        assert_eq!(output["canister_ids"]["backend"], "aaaaa-aa");
        assert_eq!(output["canister_ids"]["frontend"], "bbbbb-bb");
        assert_eq!(
            output["created"],
            serde_json::json!([{ "name": "backend", "canister_id": "aaaaa-aa" }]),
            "what it was given is not what it created"
        );
        assert_eq!(output["log"], serde_json::json!(["create backend"]));
        assert!(output["error"].as_str().unwrap().contains("was stopped while the deploy ran"));
        // And the same after another restart: the result was written.
        drop(jobs);
        let again = Jobs::kept_in(dir.path()).unwrap();
        assert!(again.get(&running).unwrap().has_ended());
    }

    // A node handed an upload is handed the results of the deploys of it
    // too: the same call is then answered there with what the first run
    // came to, and not run again.
    #[tokio::test]
    async fn another_nodes_results_are_answered_from() {
        let (dir, theirs) = (tempfile::tempdir().unwrap(), Jobs::new());
        let (ended, running, other) = (key("s", "1"), key("s", "2"), key("s", "3"));
        theirs.end(&begun(&theirs, ended.clone()), ran("interrupted")).await;
        begun(&theirs, running.clone());
        let Found::Begun(job) =
            theirs.find_or_begin(other.clone(), "owner", "asked", "xyz", "ic", 1, BTreeMap::new())
        else {
            panic!()
        };
        theirs.end(&job, ran("deployed")).await;
        let results = theirs.results_of("abc");
        assert_eq!(results.len(), 1, "the ended deploys of that bundle alone: {results:?}");

        let ours = Jobs::kept_in(dir.path()).unwrap();
        let known = begun(&ours, running.clone());
        let mut handed = results.clone();
        // What is not the record of an ended deploy is not taken in, nor is
        // one for a deploy known here, nor one whose key names no record.
        handed.push(serde_json::json!({ "key": "../../etc/passwd" }));
        handed.extend(theirs.results_of("xyz").into_iter().map(|mut record| {
            record["key"] = "../escape".into();
            record
        }));
        let mut ours_already = results[0].clone();
        ours_already["key"] = running.as_str().into();
        handed.push(ours_already);
        assert_eq!(ours.adopt(handed).await, 1);
        let Some(JobEnd::Ran { output, .. }) = ours.get(&ended).unwrap().view().end else {
            panic!("the result was not taken in")
        };
        assert_eq!(output["status"], "interrupted");
        assert!(!known.has_ended(), "a deploy known here is left as it is");
        assert_eq!(ours.adopt(results).await, 0, "taken in once");
        // And kept, as this node's own are.
        drop(ours);
        assert!(Jobs::kept_in(dir.path()).unwrap().get(&ended).is_some());
    }

    #[tokio::test]
    async fn the_running_deploys_of_a_bundle_can_be_interrupted() {
        let jobs = Jobs::new();
        let (running, ended) = (begun(&jobs, key("s", "1")), begun(&jobs, key("s", "2")));
        jobs.end(&ended, ran("deployed")).await;
        let Found::Begun(other) =
            jobs.find_or_begin(key("s", "3"), "owner", "asked", "xyz", "ic", 1, BTreeMap::new())
        else {
            panic!()
        };
        assert_eq!(jobs.interrupt("abc"), 1, "the one that runs");
        assert!(running.stop().is_cancelled());
        assert!(!other.stop().is_cancelled(), "another bundle's deploy runs on");
        assert!(!ended.stop().is_cancelled());
    }

    // A result is written before anyone can read it: a call answered with
    // it and a server restarted the moment after agree.
    #[tokio::test]
    async fn a_result_is_on_disk_before_it_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let job = begun(&jobs, key("s", "1"));
        jobs.save(&job).await.unwrap();
        let mut record = job.record();
        (record.end, record.ended_at) = (Some(ran("deployed")), Some(now()));
        // As `end` leaves it between its two steps: written, not yet told.
        jobs.write(record).await.unwrap();
        assert!(!job.has_ended(), "nobody is told a result that is not yet theirs to keep");
        drop(jobs);
        let again = Jobs::kept_in(dir.path()).unwrap();
        let Some(JobEnd::Ran { output, .. }) = again.get(job.key()).unwrap().view().end else {
            panic!()
        };
        assert_eq!(output["status"], "deployed", "and not cut off");
    }

    // A record that cannot be written is said, so that a deploy does not
    // begin without one.
    #[tokio::test]
    async fn a_record_that_cannot_be_written_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(&dir.path().join("jobs")).unwrap();
        let job = begun(&jobs, key("s", "1"));
        std::fs::remove_dir_all(dir.path().join("jobs")).unwrap();
        let e = jobs.save(&job).await.unwrap_err();
        assert!(e.contains("could not be written"), "{e}");
        assert!(Jobs::new().save(&job).await.is_ok(), "nothing to write is no failure");
    }

    // The registry gives up no result within its time to make room: full, it
    // begins nothing new, and still answers for what it has.
    #[tokio::test]
    async fn a_full_registry_begins_nothing_and_forgets_nothing() {
        let jobs = Jobs::new();
        let first = begun(&jobs, key("s", "first"));
        jobs.end(&first, ran("failed")).await;
        for n in 1..MAX_JOBS {
            let owner = format!("owner-{}", n / 100);
            let job = begun_by(&jobs, &owner, key("s", &n.to_string()));
            job.state().ended_at = Some(now());
        }
        assert_eq!(jobs.len(), MAX_JOBS);
        let another = key("s", "another");
        assert!(matches!(
            jobs.find_or_begin(another, "owner", "asked", "abc", "ic", 1, BTreeMap::new()),
            Found::Full
        ));
        assert!(matches!(
            jobs.find_or_begin(
                key("s", "first"),
                "owner",
                "asked",
                "abc",
                "ic",
                1,
                BTreeMap::new()
            ),
            Found::Known(_)
        ));
    }

    // One owner's deploys do not fill the registry for everyone: an owner
    // that has as many results kept as one gets begins no other, and still
    // reads each of its own, while another owner begins theirs. Counted over
    // a restart too, by a digest of the owner that the record carries.
    #[tokio::test]
    async fn one_owner_has_so_many_results_kept_and_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        for n in 0..MAX_JOBS_PER_OWNER {
            let job = begun_by(&jobs, "a-session", key("s", &n.to_string()));
            jobs.end(&job, ran("failed")).await;
        }
        let find = |jobs: &Jobs, owner: &str, k: &str| {
            jobs.find_or_begin(key("s", k), owner, "asked", "abc", "ic", 1, BTreeMap::new())
        };
        assert!(matches!(find(&jobs, "a-session", "one-more"), Found::OwnerFull));
        assert!(matches!(find(&jobs, "a-session", "0"), Found::Known(_)));
        assert!(matches!(find(&jobs, "another-session", "theirs"), Found::Begun(_)));
        drop(jobs);
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        assert!(matches!(find(&jobs, "a-session", "one-more"), Found::OwnerFull));
        let written = std::fs::read_to_string(record_path(dir.path(), key("s", "0").as_str()));
        assert!(!written.unwrap().contains("a-session"), "a digest, not the owner");
    }

    // Two writes of one job do not share a file: each takes the job's state
    // and writes it whole before the next does, so what is on disk is always
    // one of them, and the last to be asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_writes_of_a_job_take_turns() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let job = begun(&jobs, key("s", "1"));
        let writes = (0..64).map(|n| {
            let (jobs, job) = (jobs.clone(), job.clone());
            tokio::spawn(async move {
                job.line(format!("line {n} {}", "x".repeat(4096)));
                jobs.save(&job).await
            })
        });
        for written in futures_all(writes).await {
            written.unwrap().unwrap();
        }
        let file = record_path(dir.path(), job.key().as_str());
        let record: Record = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(record.log.len(), 64, "the last write has every line");
    }

    async fn futures_all<T>(
        handles: impl Iterator<Item = tokio::task::JoinHandle<T>>,
    ) -> Vec<Result<T, tokio::task::JoinError>> {
        let mut done = Vec::new();
        for handle in handles.collect::<Vec<_>>() {
            done.push(handle.await);
        }
        done
    }

    // A result handed to another node goes with the end of its log, each
    // line cut to length: bounded, whatever the deploy logged.
    #[tokio::test]
    async fn a_result_is_handed_on_with_the_end_of_its_log() {
        let jobs = Jobs::new();
        let job = begun(&jobs, key("s", "1"));
        let log: Vec<String> = (0..HANDED_LOG_LINES + 50).map(|n| format!("line {n}")).collect();
        for line in &log {
            job.line(line.clone());
        }
        job.line("é".repeat(HANDED_LINE_CHARS * 3));
        let output = serde_json::json!({ "status": "failed", "log": job.view().log });
        jobs.end(&job, JobEnd::Ran { output, is_error: true }).await;
        let handed = &jobs.results_of("abc")[0];
        for log in [&handed["log"], &handed["end"]["Ran"]["output"]["log"]] {
            let log = log.as_array().unwrap();
            assert_eq!(log.len(), HANDED_LOG_LINES + 1);
            assert!(log[0].as_str().unwrap().contains("51 earlier lines"), "{}", log[0]);
            assert_eq!(log[1], "line 51");
            let last = log.last().unwrap().as_str().unwrap();
            assert_eq!(last.chars().count(), HANDED_LINE_CHARS + 1, "cut on a character");
        }
        assert!(serde_json::to_vec(handed).unwrap().len() < 256 * 1024);
        // What this node keeps is whole.
        assert_eq!(job.view().log.len(), HANDED_LOG_LINES + 51);
        assert!(jobs.knows_asked("asked") && !jobs.knows_asked("something else"));
    }

    // Forgetting a job takes nothing of a job begun under the same key since:
    // a call may ask for the same deploy again the moment the first is gone,
    // and its record is the one that answers after a restart.
    #[tokio::test]
    async fn forgetting_a_job_leaves_the_one_begun_in_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let old = begun(&jobs, key("s", "1"));
        assert!(jobs.claim_alias(&old, JobKey::new("principal:alice", &wanted("1"))).is_none());
        jobs.end(&old, JobEnd::Refused("no".into())).await;
        let new = begun(&jobs, key("s", "1"));
        assert!(jobs.claim_alias(&new, JobKey::new("principal:alice", &wanted("1"))).is_none());
        jobs.save(&new).await.unwrap();
        // The old one, forgotten again, late.
        jobs.forget(&old);
        assert!(Arc::ptr_eq(&jobs.get(new.key()).unwrap(), &new));
        assert!(record_path(dir.path(), new.key().as_str()).exists());
        let by_alias = jobs.by_alias(&JobKey::new("principal:alice", &wanted("1")));
        assert!(by_alias.is_some_and(|job| Arc::ptr_eq(&job, &new)));
    }

    // What is handed on of one upload's deploys is bounded: the newest
    // results first, and none past the bound.
    #[tokio::test]
    async fn the_results_handed_on_of_one_upload_are_bounded() {
        let jobs = Jobs::new();
        let large = |status: &str| JobEnd::Ran {
            output: serde_json::json!({ "status": status, "pad": "x".repeat(HANDED_BYTES / 2 + 1) }),
            is_error: true,
        };
        let (older, newer) = (begun(&jobs, key("s", "1")), begun(&jobs, key("s", "2")));
        jobs.end(&older, large("older")).await;
        older.state().ended_at = Some(now() - 60);
        jobs.end(&newer, large("newer")).await;
        let handed = jobs.results_of("abc");
        assert_eq!(handed.len(), 1, "two do not fit");
        assert_eq!(handed[0]["end"]["Ran"]["output"]["status"], "newer");
    }

    // What the results remembered come to is bounded, as their number is:
    // past the bound nothing new begins, and what is there still answers.
    // A result forgotten gives its room back.
    #[tokio::test]
    async fn the_results_remembered_are_bounded_in_bytes() {
        let jobs = Jobs::new();
        let large = JobEnd::Ran {
            output: serde_json::json!({ "pad": "x".repeat(MAX_RETAINED_BYTES / 2) }),
            is_error: true,
        };
        let (first, second) = (begun(&jobs, key("s", "1")), begun(&jobs, key("s", "2")));
        jobs.end(&first, large.clone()).await;
        assert!(matches!(begun_or(&jobs, key("s", "3")), Found::Begun(_)));
        jobs.end(&second, large).await;
        assert!(matches!(begun_or(&jobs, key("s", "4")), Found::Full));
        assert!(matches!(begun_or(&jobs, key("s", "1")), Found::Known(_)));
        jobs.forget(&first);
        assert!(matches!(begun_or(&jobs, key("s", "4")), Found::Begun(_)));
    }

    fn begun_or(jobs: &Jobs, key: JobKey) -> Found {
        jobs.find_or_begin(key, "owner", "asked", "abc", "ic", 1, BTreeMap::new())
    }

    // A result taken in from another node is written before it can be read
    // here, and two takings-in of the same results at once leave one whole
    // record.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_result_taken_in_is_written_before_it_is_read() {
        let (dir, theirs) = (tempfile::tempdir().unwrap(), Jobs::new());
        let ended = begun(&theirs, key("s", "1"));
        theirs.end(&ended, ran("interrupted")).await;
        let results = theirs.results_of("abc");
        let ours = Jobs::kept_in(dir.path()).unwrap();
        let both = (0..8).map(|_| {
            let (ours, results) = (ours.clone(), results.clone());
            tokio::spawn(async move { ours.adopt(results).await })
        });
        let adopted: usize = futures_all(both).await.into_iter().map(|n| n.unwrap()).sum();
        assert_eq!(adopted, 1, "taken in once");
        let file = record_path(dir.path(), ended.key().as_str());
        let record: Record = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert!(matches!(record.end, Some(JobEnd::Ran { .. })));
        // An interrupted deploy of a bundle is marked as having lost contact.
        let running = begun(&ours, key("s", "2"));
        assert!(!running.lost_contact());
        ours.interrupt("abc");
        assert!(running.lost_contact() && running.stop().is_cancelled());
    }

    // A result past its time is not taken in, and what is counted for one
    // that is taken in is given back when it is forgotten.
    #[tokio::test]
    async fn a_result_taken_in_is_counted_once_and_given_back() {
        use std::sync::atomic::Ordering::SeqCst;
        let theirs = Jobs::new();
        let ended = begun(&theirs, key("s", "1"));
        theirs.end(&ended, ran("failed")).await;
        let results = theirs.results_of("abc");
        let ours = Jobs::new();
        let mut lapsed = results[0].clone();
        lapsed["ended_at"] = (now() - JOB_RECORD_TTL.as_secs() - 60).into();
        assert_eq!(ours.adopt(vec![lapsed]).await, 0, "past its time");
        assert_eq!(ours.inner.retained.load(SeqCst), 0);
        assert_eq!(ours.adopt(results).await, 1);
        assert!(ours.inner.retained.load(SeqCst) > 0);
        let job = ours.get(ended.key()).unwrap();
        ours.forget(&job);
        assert_eq!(ours.inner.retained.load(SeqCst), 0, "given back");
    }

    // A deploy found cut off says how long it had run by then, never less
    // than an answer given while it ran: a caller told to take a smaller
    // elapsed time for a second run of the deploy is not shown one by the
    // recovery of the first.
    #[tokio::test]
    async fn a_deploy_found_cut_off_says_how_long_it_had_run() {
        let dir = tempfile::tempdir().unwrap();
        let key = key("s", "1");
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let job = begun(&jobs, key.clone());
            jobs.save(&job).await.unwrap();
        }
        // As if it had begun forty seconds before the process went.
        let file = record_path(dir.path(), key.as_str());
        let mut record: Record = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        record.began_at -= 40;
        std::fs::write(&file, serde_json::to_vec(&record).unwrap()).unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let Some(JobEnd::Ran { output, .. }) = jobs.get(&key).unwrap().view().end else {
            panic!("the deploy was not read back as ended")
        };
        assert_eq!(output["status"], "interrupted");
        assert!(output["elapsed_secs"].as_u64().unwrap() >= 40, "{output}");
    }

    // A taking-in is the server's own: the call it was asked for in may be
    // cancelled at any wait, and a result whose place was taken and never
    // filled would be a deploy that every later call follows and that never
    // ends.
    #[tokio::test]
    async fn a_result_is_taken_in_whole_when_whoever_asked_is_gone() {
        let (dir, theirs) = (tempfile::tempdir().unwrap(), Jobs::new());
        let ended = begun(&theirs, key("s", "1"));
        theirs.end(&ended, ran("failed")).await;
        let ours = Jobs::kept_in(dir.path()).unwrap();
        // Asked for, polled once, and dropped: as by a call that is cancelled
        // while the record is being written.
        tokio::select! {
            biased;
            _ = ours.adopt(theirs.results_of("abc")) => panic!("not written at its first step"),
            () = std::future::ready(()) => {}
        }
        let taken_in = async {
            loop {
                if ours.get(ended.key()).is_some_and(|job| job.has_ended()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), taken_in)
            .await
            .expect("the result was left with no end");
        assert!(record_path(dir.path(), ended.key().as_str()).exists());
    }

    // A caller established once to be the one who began a deploy is served
    // from that for as long as the deploy is kept, and no longer: nothing of
    // it is kept under the caller's key, and a job that is gone is not found.
    #[tokio::test]
    async fn a_job_found_for_a_caller_is_found_again_until_it_is_forgotten() {
        let jobs = Jobs::new();
        let (first, later) = (key("s", "1"), key("t", "1"));
        let job = begun(&jobs, first.clone());
        assert!(jobs.found_before(&later).is_none());
        jobs.found_as(later.clone(), &job);
        assert!(jobs.found_before(&later).is_some_and(|found| Arc::ptr_eq(&found, &job)));
        assert!(jobs.get(&later).is_none(), "no second job, and no second result");
        assert_eq!(jobs.len(), 1);
        jobs.end(&job, ran("deployed")).await;
        assert!(jobs.found_before(&later).is_some_and(|found| found.has_ended()));
        jobs.forget(&job);
        assert!(jobs.found_before(&later).is_none());
        // Nor is a job that is gone remembered for anybody.
        jobs.found_as(key("u", "1"), &job);
        assert!(jobs.found_before(&key("u", "1")).is_none());
        // The job begun under the first key since is another deploy.
        let again = begun(&jobs, first);
        assert!(jobs.found_before(&later).is_none());
        assert!(!Arc::ptr_eq(&again, &job));
    }

    // A record that cannot be read is set aside, not removed: it is the one
    // trace of a deploy that may have created canisters. The rest are read,
    // and what was set aside is left alone by later starts.
    #[tokio::test]
    async fn a_record_that_cannot_be_read_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let good = key("s", "1");
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.end(&begun(&jobs, good.clone()), ran("deployed")).await;
        }
        let broken = dir.path().join(format!("{}.json", "f".repeat(64)));
        std::fs::write(&broken, b"{ not a record").unwrap();
        for _ in 0..2 {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            assert_eq!(jobs.len(), 1);
            assert!(jobs.get(&good).is_some());
            assert!(!broken.exists());
            let aside = std::fs::read(broken.with_extension(UNREADABLE)).unwrap();
            assert_eq!(aside, b"{ not a record", "kept as it was");
        }
    }

    // One process at a time owns a directory of records: a second would take
    // the first one's running deploys for ones a dead process left, and
    // rewrite each as interrupted.
    #[tokio::test]
    async fn a_directory_of_records_has_one_owner_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let running = begun(&jobs, key("s", "1"));
        jobs.save(&running).await.unwrap();
        let second = Jobs::kept_in(dir.path()).map(|_| ()).unwrap_err();
        assert_eq!(second.kind(), std::io::ErrorKind::WouldBlock, "{second}");
        // Nothing was touched: the running deploy's record is as it was.
        let written = std::fs::read_to_string(record_path(dir.path(), running.key().as_str()));
        assert!(written.unwrap().contains("\"ended_at\":null"));
        drop(jobs);
        assert!(Jobs::kept_in(dir.path()).unwrap().get(running.key()).unwrap().has_ended());
    }

    // A deploy is found again by the principal it signs as, which outlasts a
    // session: the same request under a new session is the deploy the same
    // user began under an earlier one, and another user's is not.
    #[tokio::test]
    async fn a_deploy_is_found_by_the_principal_it_signs_as() {
        let dir = tempfile::tempdir().unwrap();
        let alias = |principal: &str| JobKey::new(principal, &wanted("1"));
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let first = begun(&jobs, key("an-earlier-session", "1"));
            assert!(jobs.claim_alias(&first, alias("principal:alice")).is_none());
            assert!(jobs.claim_alias(&first, alias("principal:alice")).is_none(), "its own");
            jobs.end(&first, ran("deployed")).await;
            // One refused gives its name up.
            let refused = begun(&jobs, key("s", "2"));
            assert!(jobs.claim_alias(&refused, alias("principal:carol")).is_none());
            jobs.end(&refused, JobEnd::Refused("no".into())).await;
            let again = begun(&jobs, key("t", "2"));
            assert!(jobs.claim_alias(&again, alias("principal:carol")).is_none());
        }
        // After a restart, under a new session.
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let later = begun(&jobs, key("a-later-session", "1"));
        let first = jobs.claim_alias(&later, alias("principal:alice")).expect("found");
        assert!(matches!(first.view().end, Some(JobEnd::Ran { .. })));
        let theirs = begun(&jobs, key("bobs-session", "1"));
        assert!(jobs.claim_alias(&theirs, alias("principal:bob")).is_none());
    }

    // A deploy cut off with its process is answered with what its id store
    // had written, not only with what the record had caught up with: the
    // record follows the store by up to a second, and a canister created in
    // that second is funded like any other.
    #[tokio::test]
    async fn a_deploy_cut_off_is_answered_from_its_id_store_too() {
        let dir = tempfile::tempdir().unwrap();
        let (records, workdir) = (dir.path().join("jobs"), dir.path().join("imcp2-deploy-x"));
        let mappings = workdir.join(".icp/data/mappings");
        std::fs::create_dir_all(&mappings).unwrap();
        std::fs::write(
            mappings.join("ic.ids.json"),
            r#"{"backend":"aaaaa-aa","frontend":"2vxsx-fae"}"#,
        )
        .unwrap();
        let cut = key("s", "1");
        {
            let jobs = Jobs::kept_in(&records).unwrap();
            let job = begun(&jobs, cut.clone());
            // The record saw the first canister, and not the second.
            job.set_ids(BTreeMap::from([("backend".to_string(), "aaaaa-aa".to_string())]));
            job.set_workdir(workdir.to_str().unwrap());
            jobs.save(&job).await.unwrap();
        }
        let jobs = Jobs::kept_in(&records).unwrap();
        let Some(JobEnd::Ran { output, .. }) = jobs.get(&cut).unwrap().view().end else { panic!() };
        assert_eq!(output["canister_ids"]["backend"], "aaaaa-aa");
        assert_eq!(output["canister_ids"]["frontend"], "2vxsx-fae", "{output}");
        assert_eq!(output["created"].as_array().unwrap().len(), 2);
        // Nothing but a mapping of the deploy's own is read.
        assert!(stored_ids(workdir.to_str().unwrap(), "../ic").is_none());
        assert!(stored_ids(dir.path().join("nowhere").to_str().unwrap(), "ic").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn records_are_the_owners_alone_and_name_no_session() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("jobs");
        let jobs = Jobs::kept_in(&kept).unwrap();
        let job = begun(&jobs, key("the-session-id", "1"));
        jobs.end(&job, ran("deployed")).await;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&kept), 0o700);
        let file = record_path(&kept, job.key().as_str());
        assert_eq!(mode(&file), 0o600);
        let written = std::fs::read_to_string(&file).unwrap();
        assert!(!written.contains("the-session-id"), "{written}");
    }

    #[tokio::test]
    async fn old_results_are_forgotten_with_their_records() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let (old, recent) = (begun(&jobs, key("s", "1")), begun(&jobs, key("s", "2")));
        jobs.end(&old, ran("failed")).await;
        jobs.end(&recent, ran("failed")).await;
        old.state().ended_at = Some(now() - JOB_RECORD_TTL.as_secs() - 60);
        let running = begun(&jobs, key("s", "3"));
        jobs.sweep();
        assert!(jobs.get(old.key()).is_none());
        assert!(!record_path(dir.path(), old.key().as_str()).exists());
        assert!(jobs.get(recent.key()).is_some());
        assert!(record_path(dir.path(), recent.key().as_str()).exists());
        assert!(jobs.get(running.key()).is_some(), "a running job is never forgotten");
        // A record that old is not read back either.
        let mut record = recent.record();
        record.ended_at = Some(now() - JOB_RECORD_TTL.as_secs() - 60);
        write_record(dir.path(), &record).unwrap();
        drop(jobs);
        assert!(Jobs::kept_in(dir.path()).unwrap().get(recent.key()).is_none());
    }
}
