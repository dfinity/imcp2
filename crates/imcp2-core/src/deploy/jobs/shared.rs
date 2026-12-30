//! Deploys shared between the nodes of one server.
//!
//! A registry keeps its jobs to itself and its own disk. Where several nodes
//! serve the same sessions, that leaves each of them blind to what the others
//! have begun: the same call reaching another node finds no job, and whether
//! that node may run the deploy rests on what the nodes managed to tell each
//! other meanwhile. So a registry can be given a place every node reads and
//! writes ([`Jobs::shared_through`]), which the embedder provides as a
//! [`Shared`]: a store that orders its writes, so that of two nodes that
//! claim one key, one is told it has it and the other is given what the first
//! stored.
//!
//! Three things go there, each named by a digest:
//!
//! * **The job's record**, as it is handed between nodes ([`handed`]: the
//!   mapping whole, the end of the log), claimed before the deploy creates
//!   anything ([`Jobs::claim`]), published again at each canister created and
//!   at the end. A deploy is begun once: a node that finds the record there
//!   answers from it, or sends its caller to the node that runs it.
//! * **A pointer to it under what was asked**, whoever asked: by it the same
//!   user under a later session finds the deploy from any node.
//! * **The session's lease**: a short-lived claim that a deploy of the
//!   session runs, renewed while it does. Another deploy of the session,
//!   asked of any node, is refused while it stands. A node that cannot renew
//!   it interrupts its own deploy before the lease lapses, so that the node
//!   that takes it next is the only one deploying.
//!
//! The record of a deploy that runs is written again with every renewal of
//! its lease. So one that says a deploy runs, and has not been written for as
//! long as a lease stands, is of a deploy that has ended unsaid: its node
//! went down, or lost the store and stopped the deploy itself. The other
//! nodes answer for it then as interrupted, with what it had published
//! ([`Began::Stalled`]), until its node is back and publishes the rest.
//!
//! What is read back by a call is a hint: one replica's word, checked by the
//! embedder to be a record that was stored, though perhaps not the latest. A
//! hint may answer a call or send it elsewhere. It never begins a deploy:
//! that is the claim's alone.
//!
//! The node's own disk stays what it answers for its own deploys from. The
//! shared record follows it by a write, so after a crash it can miss the last
//! canister a deploy created until the node is back and publishes what its id
//! store holds.

use async_trait::async_trait;

use super::*;

/// The most a job's record comes to as it is shared, in bytes of JSON: what
/// the store takes in one value, with room for its envelope. A record past
/// it loses its log; one still past it (a mapping of thousands of canisters)
/// is shared as a stub that says only that the deploy began, where, and how
/// it ended ([`Record::partial`]).
pub const SHARED_RECORD_BYTES: usize = 96 * 1024;

/// The times sharing works by. An embedder gives its own in tests.
#[derive(Clone, Copy, Debug)]
pub struct ShareTiming {
    /// How long a lease stands from its last renewal.
    pub lease_ttl: Duration,
    /// How often a running deploy renews its lease, and publishes how far it
    /// has got with it.
    pub renew_every: Duration,
    /// How soon a renewal that failed is tried again.
    pub retry_every: Duration,
    /// How long after the last renewal that succeeded, counted from when it
    /// was sent, a node interrupts its own deploy: early enough for the
    /// deploy to have ended before the lease lapses.
    pub give_up_after: Duration,
    /// How long a deploy's end, or a refusal, waits for its publish before
    /// it is told: past it the publish goes on in the background.
    pub wait: Duration,
    /// How often a call following a deploy that runs on another node looks
    /// at its record again.
    pub poll: Duration,
    /// For how long a claim that got no answer may yet be stored: the life
    /// of the call that carried it, and a margin. The record of a deploy
    /// refused for want of that answer is taken off again and again until
    /// then.
    pub claim_lands_within: Duration,
}

impl Default for ShareTiming {
    fn default() -> Self {
        Self {
            lease_ttl: Duration::from_secs(120),
            renew_every: Duration::from_secs(30),
            retry_every: Duration::from_secs(5),
            give_up_after: Duration::from_secs(75),
            wait: Duration::from_secs(5),
            poll: Duration::from_secs(5),
            // An ingress message lives three minutes as the node's agent
            // sends it.
            claim_lands_within: Duration::from_secs(300),
        }
    }
}

/// A job's record as it goes to the store.
#[derive(Clone, Debug)]
pub struct SharedRecord {
    /// The job's key.
    pub key: String,
    /// What was asked, whoever asked: what the pointer is stored under.
    /// One pointer to a thing asked, the first job's to be claimed under
    /// it, which takes what was asked to be one user's: so it is where the
    /// arguments name an upload, an upload being one session's. Were two
    /// users to ask the same (a bundle named by path), the pointer would
    /// find the first one's deploy alone, and the other's by its own key.
    pub asked: String,
    /// Greater than every earlier publish of the job.
    pub rev: u64,
    /// How long the store is to keep it from now.
    pub ttl: Duration,
    /// The record, at most [`SHARED_RECORD_BYTES`]: opaque to the store.
    pub bytes: Vec<u8>,
    /// The upload the deploy takes, by its key, where it takes one
    /// ([`Jobs::of_uploads`]). A claim is refused once a deploy has used
    /// that upload up, under whatever job and on whichever node.
    pub upload: Option<String>,
    /// Whether this is the record of a deploy that used its upload up, by
    /// succeeding. The store then keeps the word of that under the upload's
    /// own key, for [`USED_UP_FOR`]: stored where there is none, and never
    /// replaced or removed, since it does not stop being so.
    pub used_up: bool,
}

/// A session's lease: that a deploy of it runs, and which.
#[derive(Clone, Debug)]
pub struct Lease {
    pub session: String,
    /// The key of the job whose deploy holds it.
    pub job: String,
    /// What the claim that took it numbered it. It keeps that number for as
    /// long as that deploy holds it, renewals included: a lease stored under
    /// another number is another claim's.
    pub rev: u64,
    pub ttl: Duration,
}

/// What a publish does with the session's lease.
#[derive(Clone, Debug)]
pub enum LeaseOp {
    /// Nothing.
    Keep,
    /// Renew it, in one step with the record.
    Renew(Lease),
    /// Give it up, in one step with the record: the deploy has ended. Only
    /// the lease numbered `rev`, the one this deploy claimed: one the
    /// session's next deploy has taken since is left.
    Release { session: String, rev: u64 },
    /// [`Self::Release`], of the lease the store names `lease`
    /// ([`Shared::lease_ref`]): by a process that knows the deploy from its
    /// record alone, and so not the session it was for.
    ReleaseRef { lease: String, rev: u64 },
}

/// What a claim found in the store.
#[derive(Debug)]
pub enum Claimed {
    /// Nothing in the way: the record, the pointer and the lease are stored,
    /// and the deploy is this node's to run.
    Ours,
    /// The job is on record: its record, whether this node stored it, how
    /// long ago it was last written by the store's clock, and what that
    /// state of it is numbered.
    Began { record: Vec<u8>, own: bool, age: Duration, rev: u64 },
    /// A deploy has used the upload up ([`SharedRecord::used_up`]): said
    /// after a record of the job itself, which answers the same call, and
    /// before the session's lease. Nothing was stored.
    UsedUp,
    /// The session's lease is held: by which job, if that can be read, and
    /// whether this node holds it.
    SessionBusy { job: Option<String>, own: bool },
    /// No answer, or a refusal: nothing says whether the claim was stored.
    /// A store that could not be reached may have taken it and lost the
    /// answer.
    Unavailable(String),
}

/// What a claim may store over: this node's own record or lease, found to
/// be left over from something it has given up.
#[derive(Clone, Copy, Debug, Default)]
pub struct Takeover {
    pub job: bool,
    pub lease: bool,
}

/// Where the nodes of a server share their deploys. Every write is ordered by
/// the store, and a record is replaced or removed by the node that stored it
/// alone.
#[async_trait]
pub trait Shared: Send + Sync + 'static {
    /// This node's name among those that share: what a record says ran its
    /// deploy.
    fn node(&self) -> String;

    /// The times to work by.
    fn timing(&self) -> ShareTiming {
        ShareTiming::default()
    }

    /// What the store names the lease of `session`, for a record to carry
    /// ([`LeaseOp::ReleaseRef`]): nothing the session can be told from.
    fn lease_ref(&self, session: &str) -> String;

    /// Give up the lease the store names `lease`, if it stands under `rev`
    /// and is this node's: nothing else is touched. For a result on record
    /// that still names the lease its deploy held, which nothing of this
    /// node's publishes again. `Err` is no answer.
    async fn release_lease(&self, lease: &str, rev: u64) -> Result<(), String>;

    /// Store `record` under its key, a pointer to it under what was asked,
    /// and `lease`, all three or none: the record and the lease only where
    /// there is none (or, with `takeover`, where this node's own stands), the
    /// pointer unless there is one. And none of them where a deploy has used
    /// the record's upload up ([`SharedRecord::upload`]): in the same step,
    /// so that no claim is stored beside that word.
    async fn claim(&self, record: &SharedRecord, lease: &Lease, takeover: Takeover) -> Claimed;

    /// Replace this node's record of the job with `record`, where the one
    /// stored is numbered no higher, and do to the lease what `lease` says,
    /// both or neither. A lease to give up that is not the one named (it
    /// lapsed and another node took it, or this node took it anew for a
    /// later deploy) is given up already: the record is stored all the same.
    /// With them, where the record says so ([`SharedRecord::used_up`]), the
    /// word that its upload is used up.
    async fn publish(&self, record: &SharedRecord, lease: LeaseOp) -> Result<(), NotPublished>;

    /// Remove this node's record of the job `key`, and its pointer under
    /// `asked`, each if it is numbered within `revs`; and the session's
    /// `lease` (its session, and the number it was claimed with) if that
    /// very one stands: the deploy was refused before it ran, and the same
    /// call is to ask afresh. Anything else under those keys is left, and
    /// that is no error: `Err` is no answer.
    async fn withdraw(
        &self,
        key: &str,
        asked: &str,
        revs: std::ops::RangeInclusive<u64>,
        lease: Option<(&str, u64)>,
    ) -> Result<(), String>;

    /// The record of the job `key` as one replica has it; and, where there
    /// is none and `asked` is given, the record of the job the pointer under
    /// `asked` names. And whether a deploy has used `upload` up, where one
    /// is given. A hint.
    async fn find(&self, key: &str, asked: Option<&str>, upload: Option<&str>) -> FoundRecords;

    /// What [`Self::find`] reads, as the store holds it, agreed by all of
    /// it: what a node acts on where a hint is not enough. A record that is
    /// there and cannot be read here (sealed under a key this node no longer
    /// has) is given with no bytes: it still says that a deploy began.
    /// `Err` is no answer, or a pointer that cannot be read: neither says
    /// that there is no record.
    async fn read(&self, key: &str, asked: Option<&str>) -> Result<FoundRecords, String>;
}

/// Why a publish stored nothing ([`Shared::publish`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotPublished {
    /// The store answered, and something stood in the way: the record or
    /// the lease is another node's by now. The same publish again would be
    /// answered the same.
    Refused(String),
    /// No answer, or one that says nothing of what the store holds (it
    /// could not be reached, or would not take the call): to try again.
    Unanswered(String),
}

impl std::fmt::Display for NotPublished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) | Self::Unanswered(why) => f.write_str(why),
        }
    }
}

/// A record as the store holds it.
#[derive(Clone, Debug)]
pub struct StoredRecord {
    /// What was stored.
    pub bytes: Vec<u8>,
    /// Whether this node stored it.
    pub own: bool,
    /// How long ago it was last written, by the store's clock.
    pub age: Duration,
    /// What this state of it is numbered.
    pub rev: u64,
}

/// A record as [`Shared::find`] read it, if there is one.
pub type FoundRecord = Option<StoredRecord>;

/// What [`Shared::find`] read.
#[derive(Debug, Default)]
pub struct FoundRecords {
    /// The record under the job's own key.
    pub job: FoundRecord,
    /// The record of the job that what was asked points to, where the job's
    /// own key holds none.
    pub asked: FoundRecord,
    /// Whether the word that a deploy used the upload up is there, for the
    /// upload asked about. Only ever a yes: the word is the store's own,
    /// sealed as every record is, and nothing takes it back.
    pub used_up: bool,
}

/// What [`Jobs::find_shared`] found of a deploy this registry did not know.
#[derive(Default)]
pub struct FoundShared {
    /// The deploy the caller's own session began.
    pub own: Option<Began>,
    /// A deploy asked for with the same arguments under another session has
    /// ended, and its result was taken in: whether it is the caller's is
    /// theirs to establish ([`Jobs::by_alias`]).
    pub asked: bool,
    /// Such a deploy has ended, and there was no room here to take its
    /// result in ([`Jobs::adopt_if_room`]): the alias its record gives, and
    /// what it came to. The caller's own if their principal gives that
    /// alias, and theirs to be answered with then; nothing of it is kept.
    pub unkept: Option<(Option<String>, JobEnd)>,
    /// A deploy has used the upload asked about up: this registry knows it
    /// from now on ([`Jobs::used_up`]).
    pub used_up: bool,
}

/// Whether a deploy was begun before, by what all of the store holds
/// ([`Jobs::confirm`]).
pub enum Confirmed {
    /// No record of it, or nothing shared.
    Absent,
    /// It was.
    Began(Began),
    /// A deploy asked for with the same arguments under another session is
    /// on record, and nothing of it is kept here: it has not ended there,
    /// cannot be read here, or has ended (`end`: what it came to) where
    /// this registry had no room to take that in. The caller's own if
    /// `alias` is the one their principal gives, and not to be taken for no
    /// deploy at all where the record names none.
    Asked { alias: Option<String>, end: Option<JobEnd> },
    /// The store gave no answer.
    Unknown(String),
}

/// What became of a claim ([`Jobs::claim`]).
pub enum Claim {
    /// The deploy is this node's to run. Also where nothing is shared.
    Ours,
    /// It was begun before: nothing runs.
    Began(Began),
    /// A deploy of the upload succeeded, on whichever node, and used it up:
    /// nothing runs, and this node knows it from now on
    /// ([`Jobs::used_up`]).
    UsedUp,
    /// Another deploy of the session runs, on this node or another.
    SessionBusy,
    /// The claim could not be made: nothing runs.
    Unavailable(String),
}

/// Whether a result's publish was refused for its number alone
/// ([`Jobs::fell_behind`]).
enum Behind {
    /// It was: the node numbers after what the store holds from here on, and
    /// the publish is to be made again.
    Advanced,
    /// It was refused for something else, which the same publish would meet
    /// again.
    No,
    /// The store gave no answer: to ask again.
    Unknown,
}

/// A deploy that was begun before, as its shared record shows it.
pub enum Began {
    /// It has ended: its result.
    Ended(JobEnd),
    /// It ran on this node under an earlier process, which left no record of
    /// it here: its result is what that process had published, interrupted.
    CutOff(JobEnd),
    /// It runs on another node: which, and how far it has got.
    Running { node: Option<String>, view: JobView },
    /// It ran on another node, which has not written its record for as long
    /// as a lease stands (`silent`): that node went down, or lost the store
    /// and stopped the deploy itself. The deploy has ended, and what it came
    /// to is on that node alone: this is what it had published. Nothing here
    /// keeps it, so that what the node publishes once it is back is read.
    Stalled { node: Option<String>, view: JobView, silent: Duration },
    /// Its record says only that it began, and where: the node that ran it
    /// has the rest.
    Elsewhere { node: Option<String>, ended: bool },
}

/// Holds a session's lease renewed for as long as it lives.
pub struct LeaseHold(#[allow(dead_code)] Option<tokio_util::sync::DropGuard>);

fn now_ns() -> u64 {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos());
    u64::try_from(nanos.unwrap_or_default()).unwrap_or(u64::MAX)
}

/// `record` as it is shared: as it is handed between nodes, and cut down
/// further if that does not fit.
fn shared_form(record: Record) -> Vec<u8> {
    let fits = |record: &Record| {
        serde_json::to_vec(record).ok().filter(|bytes| bytes.len() <= SHARED_RECORD_BYTES)
    };
    let mut record = handed(record);
    if let Some(bytes) = fits(&record) {
        return bytes;
    }
    // The log goes first: it is the server's to keep whole, and nothing is
    // decided by it.
    let elsewhere = "(the log is on the server that ran the deploy)";
    record.log = vec![elsewhere.to_string()];
    if let Some(JobEnd::Ran { output, .. }) = &mut record.end {
        if output.get("log").is_some() {
            output["log"] = serde_json::json!([elsewhere]);
        }
    }
    if let Some(bytes) = fits(&record) {
        return bytes;
    }
    // A mapping is whole or it is not one: what is left says that the deploy
    // began, where, and how it ended.
    record.partial = true;
    record.given.clear();
    record.ids.clear();
    if let Some(JobEnd::Ran { output, .. }) = &mut record.end {
        let kept = ["status", "environment", "attempt", "elapsed_secs"];
        if let Some(fields) = output.as_object_mut() {
            fields.retain(|name, _| kept.contains(&name.as_str()));
        }
    }
    serde_json::to_vec(&record).unwrap_or_default()
}

/// What a deploy that stalled on `node` is said to have ended in.
fn stalled_text(node: Option<&str>, silent: Duration) -> String {
    let node = node.map_or_else(|| "another server".to_string(), |node| format!("{node:?}"));
    format!(
        "the server running this deploy ({node}) has given no sign of it for {} s: it went \
         down or lost contact while the deploy ran, and the deploy ended with it. \
         `canister_ids` holds every canister it had reported as created; it may have created \
         more that nothing here lists. Call icp_deploy again with EXACTLY the same arguments \
         in a few minutes: once that server is back, the answer holds everything the deploy \
         recorded. If it still does not, tell the user that canisters may exist that this \
         mapping does not list, and have them check before deploying again",
        silent.as_secs()
    )
}

/// What a deploy that stalled comes to, by the last `view` of it that was
/// published: interrupted, with the mapping it had by then, as a deploy cut
/// off with its process is ([`cut_off`]), and said to be no more than what
/// was published.
pub(in crate::deploy) fn stalled_end(
    view: &JobView,
    node: Option<&str>,
    silent: Duration,
) -> JobEnd {
    let created: Vec<serde_json::Value> = view
        .ids
        .iter()
        .filter(|(name, id)| view.given.get(*name) != Some(*id))
        .map(|(name, id)| serde_json::json!({ "name": name, "canister_id": id }))
        .collect();
    let output = serde_json::json!({
        "status": "interrupted",
        "environment": view.environment,
        "network": "",
        "canisters": [],
        "created": created,
        "canister_ids": view.ids,
        "error": stalled_text(node, silent),
        "log": view.log,
        "attempt": view.attempt,
        // Never less than an answer given while it ran said.
        "elapsed_secs": view.elapsed.as_secs(),
    });
    JobEnd::Ran { output, is_error: true }
}

/// How a job stands by its `record`.
fn view_of(record: &Record) -> JobView {
    JobView {
        environment: record.environment.clone(),
        attempt: record.attempt,
        elapsed: Duration::from_secs(now().saturating_sub(record.began_at)),
        log: record.log.clone(),
        given: record.given.clone(),
        ids: record.ids.clone(),
        end: record.end.clone(),
    }
}

impl Jobs {
    /// Share the deploys through `shared` from now on, with the other nodes
    /// that are given the same: each deploy is claimed there before it
    /// begins, and published there as it goes. Once, before the registry is
    /// used: a second one is ignored.
    ///
    /// What the registry already holds (read from its directory) is
    /// published now, on a task of its own: a deploy an earlier process was
    /// stopped in shows as interrupted, with the mapping its id store had.
    pub fn shared_through(&self, shared: Arc<dyn Shared>) {
        if self.inner.shared.set(shared).is_ok() {
            self.republish();
        }
    }

    /// Whether deploys are shared with other nodes.
    pub fn is_shared(&self) -> bool {
        self.inner.shared.get().is_some()
    }

    fn shared(&self) -> Option<&Arc<dyn Shared>> {
        self.inner.shared.get()
    }

    /// A revision greater than every one this registry has given out, for a
    /// record or a lease: the time in nanoseconds where the clock allows, so
    /// that what a later process of this node gives out is greater still.
    /// One counter for every job, so that of two writes under one key (a
    /// session's lease, taken by one deploy after another) the later one is
    /// the greater, whichever jobs they are of.
    fn next_rev(&self) -> u64 {
        use std::sync::atomic::Ordering::SeqCst;
        let now = now_ns();
        let mut last = self.inner.last_rev.load(SeqCst);
        loop {
            let next = last.saturating_add(1).max(now);
            match self.inner.last_rev.compare_exchange_weak(last, next, SeqCst, SeqCst) {
                Ok(_) => return next,
                Err(seen) => last = seen,
            }
        }
    }

    /// Publish every result this registry holds of its own again: at the
    /// start, and when the store was rewound to an earlier state (a new
    /// epoch), which brings back what it held then and not what was stored
    /// since. A result taken in from another node is that node's to publish.
    ///
    /// Its own is whatever it did not take in from another node
    /// ([`JobState::adopted`]), under whatever name it ran: a node's name is
    /// where calls are sent, and can change (turning a fleet on gives every
    /// node one). Gone by the name alone, the results it ran under an
    /// earlier one would be stored again by nobody after a snapshot load,
    /// and sealed again by nobody after a key was retired; and an end a
    /// start gave a deploy this disk says was running
    /// ([`JobState::presumed`]) would never be set against the record, with
    /// its upload refused every later deploy ([`Jobs::unsettled`]). A result
    /// taken in that names this node is its own too: it ran the deploy, and
    /// was handed its result back. So is one it stored itself and read back
    /// from the record, its disk lost ([`Self::own_again`]).
    ///
    /// A result the store gave no answer for is tried again, with growing
    /// pauses, for as long as it is kept here: a start can come before the
    /// node can seal anything, and the store can be out of reach for longer
    /// than one try.
    pub fn republish(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared() else { return };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let own = shared.node();
        let ours: Vec<Arc<Job>> = self
            .jobs()
            .values()
            .filter(|job| {
                let state = job.state();
                let named = state.node.as_ref().is_none_or(|node| *node == own);
                state.end.is_some() && (state.presumed || !state.adopted || named)
            })
            .cloned()
            .collect();
        if ours.is_empty() {
            return;
        }
        // A weak hold: the task must not keep the registry, and with it the
        // store it shares through, past its last owner.
        let weak = self.downgrade();
        runtime.spawn(async move {
            let results = ours.len();
            let mut pending = ours;
            let mut pause = Duration::from_secs(1);
            loop {
                let mut unanswered = Vec::new();
                for job in pending {
                    // Held for this one record alone: a server dropped
                    // while the store is out of reach waits for the publish
                    // in flight, not for every one still to come.
                    let Some(jobs) = weak.upgrade() else { return };
                    if !jobs.keeps(&job) {
                        continue;
                    }
                    // An end this start made of a deploy an earlier process
                    // left running is set against the record first: what
                    // that process published may be newer than this disk.
                    let presumed = job.state().presumed;
                    // Nothing was on record of it when the record was asked:
                    // its end is this disk's reading still, until the store
                    // has taken it.
                    let mut unclaimed = false;
                    if let (true, Some(shared)) = (presumed, jobs.shared().cloned()) {
                        match jobs.settle(&shared, &job).await {
                            Settled::Publish => {}
                            Settled::Absent => unclaimed = true,
                            Settled::Kept => continue,
                            Settled::Unanswered => {
                                unanswered.push(job);
                                continue;
                            }
                        }
                    }
                    job.claimed.store(true, SeqCst);
                    // Its own, and so this node's under the name it has now.
                    {
                        let mut state = job.state();
                        if !state.adopted {
                            state.node = jobs.shared().map(|shared| shared.node());
                        }
                    }
                    match jobs.publish(&job, With::Nothing).await {
                        Ok(()) if unclaimed => {
                            {
                                let mut state = job.state();
                                (state.presumed, state.settled) = (false, true);
                            }
                            jobs.settled(&job).await;
                        }
                        Ok(()) => {}
                        // Another node claimed the deploy between the look
                        // that found nothing and this: what stands now is
                        // that node's, and this end is set against it like
                        // any other, at the next turn. Kept as it was, it
                        // would answer every later call here with a deploy
                        // cut off, beside the one that node ran.
                        Err(NotPublished::Refused(_)) if unclaimed => {
                            job.claimed.store(false, SeqCst);
                            unanswered.push(job);
                        }
                        // Refused for its number, where the store holds this
                        // very result under a later one: tried again, after
                        // that number. Anything else stands as it is.
                        Err(NotPublished::Refused(e)) => match jobs.fell_behind(&job).await {
                            Behind::Advanced | Behind::Unknown => unanswered.push(job),
                            Behind::No => {
                                tracing::warn!(%e, "a deploy result kept here was not taken again");
                            }
                        },
                        Err(NotPublished::Unanswered(_)) => unanswered.push(job),
                    }
                }
                let failed = unanswered.len();
                tracing::info!(results, failed, "published the deploy results kept here");
                pending = unanswered;
                if pending.is_empty() {
                    return;
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(60));
            }
        });
    }

    /// Give up the lease that `record`, a result of this node's own as the
    /// store holds it, still names. A result names no lease once its end
    /// has been published with the lease given up. One that does was
    /// stored by a publish that took the deploy's end before the end itself
    /// was said, by a process that went in between: nothing of this node's
    /// publishes that record again, so the lease would stand until it
    /// lapsed, and every other node would refuse the session its next
    /// deploy until then. By the very name and number the record gives:
    /// a lease the session's next deploy has taken since is left.
    async fn give_up_named(
        &self,
        shared: &Arc<dyn Shared>,
        own: bool,
        record: &Record,
    ) -> Result<(), String> {
        match (own && record.end.is_some(), &record.lease) {
            (true, Some((lease, rev))) => shared.release_lease(lease, *rev).await,
            _ => Ok(()),
        }
    }

    /// Whether a publish of `job`, a result of this node's own, was refused
    /// because the store holds the same deploy's record under a later number
    /// than this process gave it, and if so go on numbering after that one.
    ///
    /// A result is written to disk before its last publish is numbered, so
    /// the disk can be a number behind the store; and numbers follow the
    /// clock, which can have been set back since the process that stored
    /// the record. The start's own count ([`Jobs::kept_in`]) is then below
    /// what the store holds, and the store refuses the result as going
    /// back, though it is the same one. Left at that, a result sealed under
    /// a key retired since would stay unreadable to every other node: the
    /// publish a start makes is what seals it again.
    ///
    /// Only where what stands is this node's own, read by all of the store.
    /// And never for an end pinned to the number its record was read at
    /// ([`Self::recovered`]): that is the one result of this node's that
    /// the store can hold a later word of (the end the process that ran the
    /// deploy gave it), and it is refused so as to leave that word.
    async fn fell_behind(&self, job: &Arc<Job>) -> Behind {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared().cloned() else { return Behind::No };
        let (rev, pinned) = {
            let state = job.state();
            (state.rev, state.rev_pinned)
        };
        if pinned {
            return Behind::No;
        }
        let stored = match shared.read(job.key.as_str(), None).await {
            Ok(found) => found.job,
            Err(e) => {
                tracing::warn!(%e, "what stands in the way of a deploy result is not known yet");
                return Behind::Unknown;
            }
        };
        let Some(stored) = stored.filter(|stored| stored.own && stored.rev >= rev) else {
            return Behind::No;
        };
        self.inner.last_rev.fetch_max(stored.rev, SeqCst);
        Behind::Advanced
    }

    /// Set the end a start gave `job` (a deploy an earlier process left
    /// running on this disk, [`Jobs::kept_in`]) against what all of the
    /// store holds, before it is published. The disk can be behind the
    /// store: that process may have published what the deploy came to and
    /// failed to write it here, and an end made up from the checkpoint
    /// before it, numbered anew, would be stored over the real one.
    ///
    /// - A result on record is what the deploy came to: the job takes it,
    ///   and nothing is published. This node's own, or another node's: then
    ///   this node's earlier process recorded the call and went before it
    ///   claimed the deploy, which the other node claimed and ran.
    /// - A stub of this node's own says how the deploy ended and no more, so
    ///   the mapping this disk has is kept, with the word that the deploy
    ///   succeeded where the stub says so.
    /// - A record of this node's own that says the deploy runs is stored
    ///   over, at the number it was read at ([`Self::recovered`]): the
    ///   earlier process's own last word, should it still be on its way, is
    ///   then neither kept out nor written over.
    /// - With nothing on record, the end is published like any result, and
    ///   is this disk's reading until the store has taken it: another node
    ///   can claim the deploy between the look and the publish, and the end
    ///   is then set against that node's record at the next turn.
    /// - Anything else of another node's (its deploy runs, or the record is
    ///   a stub, or cannot be read) leaves this disk's reading a place kept
    ///   and nothing more: it is given up, so that calls are answered from
    ///   the record, as for any deploy another node runs. A stub that says
    ///   the deploy succeeded leaves the word that its upload is used up
    ///   ([`Jobs::use_up`]).
    ///
    /// What this disk has is kept, whatever another node's record says,
    /// where it records a canister as created: it is the one trace of that.
    /// An end that is kept as this disk's reading, beside a record that says
    /// otherwise, stays marked: it is set against the record again before
    /// any later publish, and never published unasked.
    ///
    /// That the record was asked ([`Jobs::unsettled`]) shows in the same
    /// step as what it said: nothing sees the one without the other.
    async fn settle(&self, shared: &Arc<dyn Shared>, job: &Arc<Job>) -> Settled {
        let stored = match shared.read(job.key.as_str(), None).await {
            Ok(found) => found.job,
            Err(e) => {
                tracing::warn!(%e, "what a deploy cut off came to on record is not known yet");
                return Settled::Unanswered;
            }
        };
        // Nothing there now, which is not to say nothing will be by the
        // time this end is published: another node can claim the deploy in
        // between. The end stays this disk's reading until the store has
        // taken it ([`Settled::Absent`]).
        let Some(stored) = stored else { return Settled::Absent };
        let on_record = serde_json::from_slice::<Record>(&stored.bytes).ok();
        // The lease the deploy held, by its record: this disk can be behind
        // that (the process went between its claim and its next write here).
        let leased = on_record.as_ref().and_then(|record| record.lease.clone());
        let result = on_record.filter(|record| matches!(record.end, Some(JobEnd::Ran { .. })));
        // A result of this node's own that still names its deploy's lease:
        // given up before the result is taken for what the deploy came to,
        // and asked again if that could not be done.
        if let Some(record) = &result {
            if let Err(e) = self.give_up_named(shared, stored.own, record).await {
                tracing::warn!(%e, "the lease a deploy's result names could not be given up yet");
                return Settled::Unanswered;
            }
        }
        let succeeded =
            matches!(&result, Some(Record { end: Some(JobEnd::Ran { is_error: false, .. }), .. }));
        let only_trace = !stored.own && !created_nothing(job);
        match result {
            // What the deploy came to, whole.
            Some(record) if !record.partial && !only_trace => {
                tracing::warn!(
                    job = job.key.as_str(),
                    own = stored.own,
                    "a deploy's result was on record and not on this disk: taken from the record"
                );
                {
                    let alias = record.alias.clone().map(JobKey);
                    let mut aliases = self.aliases();
                    let mut state = job.state();
                    state.ended_at = record.ended_at.or(state.ended_at);
                    (state.end, state.ids, state.log) = (record.end, record.ids, record.log);
                    // An end an earlier start gave the deploy, stored at the
                    // number its record was read at, keeps that number here
                    // too: published under a new one, it would be stored
                    // over a later word of the process that ran the deploy.
                    (state.rev, state.rev_pinned) = (stored.rev, record.pinned);
                    // Whose result it is: another node's is that node's to
                    // publish, and the user's it is theirs by.
                    if !stored.own {
                        state.node = record.node;
                        state.adopted = true;
                    }
                    if let (None, Some(alias)) = (&state.alias, alias) {
                        aliases.entry(alias.clone()).or_insert_with(|| job.key.clone());
                        state.alias = Some(alias);
                    }
                    (state.presumed, state.settled) = (false, true);
                }
                self.settled(job).await;
                Settled::Kept
            }
            // This disk's reading is kept beside it: the mapping a stub of
            // this node's own does not carry, or the one trace of a canister
            // beside another node's deploy. That the deploy on record
            // succeeded is kept with it: its upload is used up.
            Some(_) if stored.own || only_trace => {
                // Kept before the job is said to be settled: nothing sees
                // the one without the other.
                if succeeded {
                    self.use_up(&job.bundle).await;
                }
                job.state().settled = true;
                Settled::Kept
            }
            None if only_trace => {
                job.state().settled = true;
                Settled::Kept
            }
            // Another node's deploy, of which this disk has a place kept
            // and no more.
            _ if !stored.own => {
                tracing::warn!(
                    job = job.key.as_str(),
                    "a deploy recorded here and never run is another node's on record: its \
                     place here is given up"
                );
                // Where that deploy succeeded, by a stub that carries no
                // result to take: the upload is used up, and that word is
                // kept before the place is given up, so that at no moment is
                // the upload free to be taken. Not as this call's answer,
                // which the node that ran the deploy has.
                if succeeded {
                    self.use_up(&job.bundle).await;
                }
                self.forget(job);
                Settled::Kept
            }
            // This node's own, running by its record or not to be read.
            _ => {
                self.recovered(job, stored.rev);
                {
                    let mut state = job.state();
                    (state.presumed, state.settled) = (false, true);
                    // Given up with the end that is published next.
                    if state.lease_ref.is_none() {
                        state.lease_ref = leased;
                    }
                }
                self.settled(job).await;
                Settled::Publish
            }
        }
    }

    /// Write `job` as [`Self::settle`] left it, and let whoever follows it
    /// see it.
    async fn settled(&self, job: &Arc<Job>) {
        self.retain(job, record_bytes(&job.record()));
        if let Err(e) = self.save(job).await {
            tracing::warn!(%e, "a deploy cut off is settled in memory alone");
        }
        job.bump();
    }

    /// Whether `job` is the one this registry keeps under its key.
    fn keeps(&self, job: &Arc<Job>) -> bool {
        self.jobs().get(&job.key).is_some_and(|held| Arc::ptr_eq(held, job))
    }

    /// The record of `job` to share, numbered after everything this registry
    /// has shared: unless its number is pinned to the one it was read at
    /// ([`Self::recovered`]). `None` for a job that is no longer the one
    /// kept under its key: forgotten, its time up, while something still
    /// tried to say what it came to. Its number is drawn while it is seen
    /// to be kept, under the lock a job is put in its place by. So whatever
    /// a job that takes its key shares is numbered after it, and a publish
    /// of the old one that is still on its way is refused by the store, or
    /// stored over.
    fn shared_record(&self, job: &Arc<Job>) -> Option<SharedRecord> {
        let rev = {
            let kept = self.jobs();
            if !kept.get(&job.key).is_some_and(|held| Arc::ptr_eq(held, job)) {
                return None;
            }
            self.next_rev()
        };
        let record = {
            let mut state = job.state();
            if !state.rev_pinned {
                state.rev = rev;
            }
            if state.first_rev == 0 {
                state.first_rev = state.rev;
            }
            drop(state);
            job.record()
        };
        // A result is kept for the rest of its day; a deploy that runs, for
        // a day and the time it may still take.
        let ttl = match record.ended_at {
            Some(at) => {
                let left = JOB_RECORD_TTL.as_secs().saturating_sub(now().saturating_sub(at));
                Duration::from_secs(left.max(60))
            }
            None => JOB_RECORD_TTL + DEFAULT_MAX_DURATION,
        };
        // An upload is used up by a deploy of it that succeeded: said with
        // that deploy's result, every time it is published.
        let of_uploads = self.inner.of_uploads.load(std::sync::atomic::Ordering::SeqCst);
        let upload = of_uploads.then(|| record.bundle.clone());
        let used_up = of_uploads && matches!(record.end, Some(JobEnd::Ran { is_error: false, .. }));
        Some(SharedRecord {
            key: record.key.clone(),
            asked: record.asked.clone(),
            rev: record.rev,
            ttl,
            upload,
            used_up,
            bytes: shared_form(record),
        })
    }

    /// What a record found in the store says of a deploy begun before, to a
    /// node that `own`s the record or does not: one last written `age` ago.
    fn began(
        &self,
        shared: &Arc<dyn Shared>,
        record: Record,
        own: bool,
        age: Duration,
    ) -> Option<Began> {
        let ended = matches!(record.end, Some(JobEnd::Ran { .. }));
        if record.partial {
            return Some(Began::Elsewhere { node: record.node, ended });
        }
        if ended {
            return record.end.map(Began::Ended);
        }
        // Its own by who stored it, which is the node's identity and stays
        // what it is: the name a record gives is where calls for a deploy
        // that runs are sent, and a node's name can change. A record this
        // node stored under an earlier name is an earlier process's of its
        // own, as one under its name is.
        let here = own;
        if !here {
            let (node, view) = (record.node.clone(), view_of(&record));
            // A deploy that runs has its record written with each renewal of
            // its lease, and its node stops it long before the lease lapses
            // if it cannot renew ([`ShareTiming::give_up_after`]). So a
            // record not written for as long as a lease stands is of a
            // deploy that has ended, on a node that could not say so.
            return Some(match age >= shared.timing().lease_ttl {
                true => Began::Stalled { node, view, silent: age },
                false => Began::Running { node, view },
            });
        }
        // This node's own, running by its record, and not known here: a
        // deploy this process has itself just given up, whose record is on
        // its way out, is nothing in the way. One an earlier process began
        // went with that process.
        if record.boot.as_deref() == Some(self.inner.boot.0.as_str()) {
            return None;
        }
        let mut record = record;
        cut_off(&mut record);
        record.end.map(Began::CutOff)
    }

    /// Make `job` this node's on record at the revision its record was read
    /// at (`rev`): a deploy an earlier process of this node left running
    /// there, which this one ends. Its number stays that one from here on, so
    /// that the end this process gives it is stored only over the very state
    /// that was read, or over itself. Should the earlier process's own last
    /// word still be on its way, it is numbered after what was read, and is
    /// neither kept out by this end nor written over by it.
    ///
    /// And this node's under the name it has now, whatever name the process
    /// that began the deploy had: what it publishes from here on names it so,
    /// and it is published again with this node's other results.
    ///
    /// And what this node numbers from here on comes after `rev`. The
    /// process that stored the record may have numbered by a clock ahead of
    /// this one's, and its lease by a number no later. A lease this node
    /// claimed under a lower number could be stored over by a renewal of
    /// that process's still on its way, and the deploy holding it would be
    /// interrupted.
    fn recovered(&self, job: &Arc<Job>, rev: u64) {
        self.inner.last_rev.fetch_max(rev, std::sync::atomic::Ordering::SeqCst);
        let mut state = job.state();
        (state.rev, state.first_rev, state.rev_pinned) = (rev, rev, true);
        // Its own, however its record came to be kept here.
        state.adopted = false;
        if let Some(shared) = self.shared() {
            state.node = Some(shared.node());
        }
        drop(state);
        job.claimed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make `job` this node's own again: a result this node stored itself,
    /// read back from the record (numbered `rev` there, by what all of the
    /// store holds) by a process that no longer had it, its disk lost. It
    /// came here as any result on record
    /// does, and so as another node's ([`JobState::adopted`]); left as that
    /// under a name this node had before, it would be published again by
    /// nobody, after a snapshot load or a key retired
    /// ([`Self::republish`]). Under the name the node has now, as its other
    /// results are.
    ///
    /// And what this node numbers from here on comes after `rev`: published
    /// again under a lower number, by a clock behind the one it was stored
    /// by, the result would first be refused.
    fn own_again(&self, job: &Arc<Job>, rev: u64) {
        self.inner.last_rev.fetch_max(rev, std::sync::atomic::Ordering::SeqCst);
        let mut state = job.state();
        state.adopted = false;
        if let Some(shared) = self.shared() {
            state.node = Some(shared.node());
        }
    }

    /// What the record `stored` under the key of `job`, as all of the store
    /// holds it, says of the deploy: begun before, and `job` stands for that
    /// deploy from here on. `None` for a record this very process left
    /// behind, of a deploy it knows no more: nothing in the way.
    async fn stands_for(
        &self,
        shared: &Arc<dyn Shared>,
        job: &Arc<Job>,
        stored: StoredRecord,
    ) -> Option<Began> {
        let Ok(record) = serde_json::from_slice::<Record>(&stored.bytes) else {
            return Some(Began::Elsewhere { node: None, ended: false });
        };
        // A record that says its deploy succeeded says that the upload is
        // used up, whatever else of it is kept here: a stub carries no
        // result to stand for, and that word all the same.
        let succeeded = matches!(record.end, Some(JobEnd::Ran { is_error: false, .. }));
        let bundle = record.bundle.clone();
        // Whoever ran it is who its result is.
        let ran_by = record.node.clone();
        let began = self.began(shared, record.clone(), stored.own, stored.age)?;
        if let Err(e) = self.give_up_named(shared, stored.own, &record).await {
            tracing::warn!(%e, "the lease a deploy's result names could not be given up");
        }
        // And the user it is theirs by: the job stands for that deploy
        // before it has asked who its own caller is, and what it comes to
        // is saved, and for a deploy cut off published, under this alias or
        // under none. Under none, the same user would not find it again
        // after their next sign-in.
        if let Some(alias) = record.alias.clone().map(JobKey) {
            let mut aliases = self.aliases();
            let mut state = job.state();
            if state.alias.is_none() {
                aliases.entry(alias.clone()).or_insert_with(|| job.key.clone());
                state.alias = Some(alias);
            }
        }
        match &began {
            // This node's to answer for from now on, with what the record
            // held.
            Began::CutOff(_) => {
                self.recovered(job, stored.rev);
                let mut state = job.state();
                state.ids = record.ids;
                state.log = record.log;
                // And the lease that deploy held, to give up with its end.
                state.lease_ref = record.lease;
            }
            // A result it stands for keeps the number it stands at on
            // record, and the pin of one an earlier start gave the deploy:
            // should it be this node's to publish again, it is not stored
            // under a new number, over a later word of the process that ran
            // the deploy.
            Began::Ended(_) => {
                let mut state = job.state();
                (state.node, state.adopted) = (ran_by, !stored.own);
                (state.rev, state.rev_pinned) = (stored.rev, record.pinned);
            }
            _ => {
                let mut state = job.state();
                (state.node, state.adopted) = (ran_by, !stored.own);
            }
        }
        if succeeded {
            self.use_up(&bundle).await;
        }
        Some(began)
    }

    /// Whether the deploy of `job` was begun before, by what all of the
    /// store holds: for a deploy this node cannot run (it holds no such
    /// bundle), before it says so. A hint that showed no record is not
    /// enough for that: told there is no such upload, the caller uploads
    /// and deploys again, over what a deploy running elsewhere creates.
    ///
    /// By what was asked too: the same user under a later session has
    /// another key for the deploy. A result found by the pointer is taken
    /// in, for the caller to be shown if it is theirs
    /// ([`Self::claim_alias`]); a deploy found by it that has not ended is
    /// said to be on record, with the alias its record gives.
    pub async fn confirm(&self, job: &Arc<Job>) -> Confirmed {
        let Some(shared) = self.shared().cloned() else { return Confirmed::Absent };
        let found = match shared.read(job.key.as_str(), Some(&job.asked)).await {
            Ok(found) => found,
            Err(e) => return Confirmed::Unknown(e),
        };
        if let Some(stored) = found.job {
            return match self.stands_for(&shared, job, stored).await {
                Some(began) => Confirmed::Began(began),
                None => Confirmed::Absent,
            };
        }
        if found.asked.is_none() {
            return Confirmed::Absent;
        }
        let named = named_by(&found.asked);
        let alias = named.as_ref().and_then(|(_, alias)| alias.clone());
        match self.took_in_as(&shared, found.asked, None, true).await {
            Some(Began::Ended(end) | Began::CutOff(end)) => {
                match named.is_some_and(|(key, _)| self.get(&key).is_some()) {
                    // Taken in: found here from now on, by whoever it is
                    // theirs.
                    true => Confirmed::Absent,
                    // No room to: what it came to goes to the caller, to be
                    // answered with if it is theirs.
                    false => Confirmed::Asked { alias, end: Some(end) },
                }
            }
            // Running, stalled, or not to be read here.
            _ => Confirmed::Asked { alias, end: None },
        }
    }

    /// Claim `job` for this node before its deploy creates anything, with
    /// the lease of `session`: stored, the deploy is this node's alone to
    /// run, on whichever node the same call or another of the session lands.
    pub async fn claim(&self, job: &Arc<Job>, session: &str) -> Claim {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared().cloned() else { return Claim::Ours };
        let timing = shared.timing();
        let mut takeover = Takeover::default();
        // Twice more at the most: once for a record of its own that is in
        // the way, once for a lease.
        for _ in 0..3 {
            let _sharing = job.sharing.lock().await;
            let Some(mut record) = self.shared_record(job) else {
                return Claim::Unavailable("the job is no longer kept here".into());
            };
            // The lease is numbered once, here, and keeps that number for as
            // long as this deploy holds it: what its release names.
            let lease = Lease {
                session: session.to_string(),
                job: job.key.0.clone(),
                rev: record.rev,
                ttl: timing.lease_ttl,
            };
            // And the record names it from the claim on, as the store does:
            // a process that is gone before it says anything more leaves a
            // record by which the next one gives the lease up.
            job.state().lease_ref = Some((shared.lease_ref(session), lease.rev));
            record.bytes = shared_form(job.record());
            let holds = |job: &Job| {
                job.claimed.store(true, SeqCst);
                job.state().lease = Some((lease.session.clone(), lease.rev));
            };
            // A claim that stored nothing holds no lease to name.
            let holds_none = |job: &Job| job.state().lease_ref = None;
            // From when it is sent: the store counts the lease from when
            // the claim reached it, which is no earlier.
            job.state().claimed_at = Some(Instant::now());
            match shared.claim(&record, &lease, takeover).await {
                Claimed::Ours => {
                    holds(job);
                    return Claim::Ours;
                }
                Claimed::Unavailable(why) => {
                    // No answer is not a no: the claim may have been stored
                    // and its answer lost. The job is refused either way,
                    // and what it may have left is taken off the record as
                    // the refusal goes out ([`Self::withdraw`]): by the very
                    // revision of this claim, so that nothing else under
                    // those keys is touched if it was not.
                    holds(job);
                    job.state().may_land_until = Some(Instant::now() + timing.claim_lands_within);
                    return Claim::Unavailable(why);
                }
                Claimed::Began { record, own, age, rev } => {
                    holds_none(job);
                    let stored = StoredRecord { bytes: record, own, age, rev };
                    match self.stands_for(&shared, job, stored).await {
                        // Left by this process, which knows no such deploy:
                        // stored over.
                        None if !takeover.job => takeover.job = true,
                        None => {
                            return Claim::Unavailable("its own record stood in the way".into())
                        }
                        Some(began) => return Claim::Began(began),
                    }
                }
                // The word is kept here before the claim is answered: no
                // call sees the refusal and then finds the upload free on
                // this node.
                Claimed::UsedUp => {
                    holds_none(job);
                    self.use_up(&job.bundle).await;
                    return Claim::UsedUp;
                }
                Claimed::SessionBusy { job: holder, own } => {
                    holds_none(job);
                    // A lease of this node's own whose deploy is not running
                    // here is one it failed to give up.
                    let running = holder
                        .as_deref()
                        .and_then(|key| self.get(&JobKey(key.to_string())))
                        .is_some_and(|held| !held.has_ended() && !Arc::ptr_eq(&held, job));
                    if own && !running && !takeover.lease {
                        takeover.lease = true;
                    } else {
                        return Claim::SessionBusy;
                    }
                }
            }
        }
        Claim::Unavailable("the claim could not be settled".into())
    }

    /// Keep the lease `job` claimed renewed, and with it the record of how
    /// far its deploy has got, until what this returns is dropped. A node
    /// that cannot renew it interrupts the deploy ([`Job::lost_lease`]): the
    /// lease then lapses, and whichever node takes it next must be the only
    /// one deploying for the session. A node told that the lease is another
    /// node's already (this process stood still for longer than a lease
    /// stands, and found out on running again) interrupts the deploy at
    /// once: that node may be deploying for the session by now.
    pub fn hold_lease(&self, job: &Arc<Job>) -> LeaseHold {
        let Some(shared) = self.shared().cloned() else { return LeaseHold(None) };
        if job.state().lease.is_none() {
            return LeaseHold(None);
        }
        let timing = shared.timing();
        // The lease stands from when its claim was sent, not from when its
        // answer is acted on: the claim can have been long in the answering
        // (it is sent again while it gets none), and the process can have
        // stood still since. Counted from here, a lease already that old
        // would be given the whole time over again, and its deploy could
        // run on past the lease.
        let claimed = job.state().claimed_at.unwrap_or_else(Instant::now);
        if claimed.elapsed() >= timing.give_up_after {
            // Too old to begin under: the lease may lapse before a renewal
            // can be known to have been taken. The deploy is stopped before
            // it creates anything.
            tracing::error!(
                job = job.key.as_str(),
                "a deploy's claim was too long in the answering: the deploy is not begun"
            );
            job.lost_lease.store(true, std::sync::atomic::Ordering::SeqCst);
            job.stop.cancel();
            return LeaseHold(None);
        }
        let done = CancellationToken::new();
        let (jobs, job, over) = (self.clone(), job.clone(), done.clone());
        tokio::spawn(async move {
            let mut renewed = claimed;
            // The first renewal comes as long after the claim as any does
            // after the one before it.
            let mut pause = timing.renew_every.saturating_sub(renewed.elapsed());
            loop {
                tokio::select! {
                    _ = over.cancelled() => return,
                    () = tokio::time::sleep(pause) => {}
                }
                // Counted from when it is sent: the store counts the lease
                // from when the renewal reached it, which is no earlier.
                let sent = Instant::now();
                let left = timing.give_up_after.saturating_sub(renewed.elapsed());
                let renewing = jobs.publish(&job, With::Renewal);
                pause = match tokio::time::timeout(left, renewing).await {
                    Ok(Ok(())) => {
                        renewed = sent;
                        timing.renew_every
                    }
                    Ok(Err(NotPublished::Refused(e))) if !over.is_cancelled() => {
                        tracing::error!(
                            job = job.key.as_str(),
                            %e,
                            "a deploy's lease is no longer this node's: the deploy is interrupted"
                        );
                        job.lost_lease.store(true, std::sync::atomic::Ordering::SeqCst);
                        job.stop.cancel();
                        return;
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(%e, "a deploy's lease could not be renewed");
                        timing.retry_every
                    }
                    Err(_) => Duration::ZERO,
                };
                if over.is_cancelled() {
                    return;
                }
                if renewed.elapsed() >= timing.give_up_after {
                    tracing::error!(
                        job = job.key.as_str(),
                        "a deploy's lease could not be renewed in time: the deploy is interrupted"
                    );
                    job.lost_lease.store(true, std::sync::atomic::Ordering::SeqCst);
                    job.stop.cancel();
                    return;
                }
            }
        });
        LeaseHold(Some(done.drop_guard()))
    }

    /// Publish `job` as it stands, and do `with` its session's lease what
    /// that says: one publish of a job at a time, each numbered after the
    /// last. Nothing where nothing is shared, or for a job that is not this
    /// node's on record.
    async fn publish(&self, job: &Arc<Job>, with: With) -> Result<(), NotPublished> {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared().cloned() else { return Ok(()) };
        if !job.claimed.load(SeqCst) {
            return Ok(());
        }
        let _sharing = job.sharing.lock().await;
        // Whatever asked for a publish before this turn came is served by
        // it.
        job.share_pending.store(false, SeqCst);
        // Before the lease is touched: a job that is kept no more shares
        // nothing, and gives nothing up by this.
        let Some(mut record) = self.shared_record(job) else {
            return Err(NotPublished::Refused("the job is no longer kept here".into()));
        };
        // The lease of a deploy that has ended, where this process knows it
        // by the record alone: the deploy was an earlier process's, cut off
        // with it, and this one ends it ([`Self::recovered`]). Given up with
        // whatever is published of it, whenever that is, since nothing else
        // will: left standing, it keeps the session from its next deploy on
        // every other node for as long as a lease stands.
        let by_the_record = || {
            let state = job.state();
            let ended = state.end.is_some() && state.lease.is_none();
            state.lease_ref.clone().filter(|_| ended)
        };
        let given_up = |named: Option<(String, u64)>| match named {
            Some((lease, rev)) => LeaseOp::ReleaseRef { lease, rev },
            None => LeaseOp::Keep,
        };
        let lease = match with {
            With::Nothing => given_up(by_the_record()),
            // Only while the deploy holds it: one that has ended gave it up,
            // and a renewal after that would take it again. Under the number
            // it was claimed with, which is what its release will name.
            With::Renewal => match job.state().lease.clone() {
                None => return Ok(()),
                Some((session, rev)) => LeaseOp::Renew(Lease {
                    session,
                    job: job.key.0.clone(),
                    rev,
                    ttl: shared.timing().lease_ttl,
                }),
            },
            With::Release => {
                // Taken in a step of its own: the job's state is not held
                // while it is looked at again.
                let held = job.state().lease.take();
                match held {
                    Some((session, rev)) => LeaseOp::Release { session, rev },
                    None => given_up(by_the_record()),
                }
            }
        };
        // What is published says no more of a lease this very write gives
        // up: named until then, and again if the write is not taken.
        let gives_up = matches!(lease, LeaseOp::Release { .. } | LeaseOp::ReleaseRef { .. });
        let named = match gives_up {
            true => job.state().lease_ref.take(),
            false => None,
        };
        if named.is_some() {
            record.bytes = shared_form(job.record());
        }
        // On its way from here until it is answered: a send that is given up
        // on (its caller's time ran out) or gets no answer may be stored
        // all the same, for as long as the call that carries it lives. That
        // is remembered for the job, for a withdrawal of it to outlast
        // ([`Self::withdraw`]).
        let lands_within = shared.timing().claim_lands_within;
        let before = {
            let mut state = job.state();
            state.may_land_until.replace(Instant::now() + lands_within)
        };
        let sent = shared.publish(&record, lease).await;
        if !matches!(sent, Err(NotPublished::Unanswered(_))) {
            job.state().may_land_until = before;
        }
        if let (Err(_), Some(named)) = (&sent, named) {
            job.state().lease_ref.get_or_insert(named);
        }
        sent
    }

    /// Publish `job` as it stands, soon: at a checkpoint of its deploy. On a
    /// task of its own, which the deploy does not wait for, and one at a
    /// time: a publish that is waiting takes whatever the job has come to by
    /// its turn, so no second one is queued behind it.
    pub fn publish_soon(&self, job: &Arc<Job>) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.shared().is_none() || !job.claimed.load(SeqCst) {
            return;
        }
        if job.share_pending.swap(true, SeqCst) {
            return;
        }
        let (jobs, job) = (self.clone(), job.clone());
        tokio::spawn(async move {
            if let Err(e) = jobs.publish(&job, With::Nothing).await {
                // The next checkpoint, or the end, carries what this one
                // would have.
                tracing::warn!(%e, "a running deploy's shared record is behind");
            }
        });
    }

    /// Publish the end of `job` and give up its session's lease, waiting a
    /// bounded while for it ([`ShareTiming::wait`]): whoever is told the end
    /// next can then deploy again from any node. Past that the publish goes
    /// on by itself, with growing pauses, for as long as the job is kept.
    pub(super) async fn share_end(&self, job: &Arc<Job>) {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared().cloned() else { return };
        if !job.claimed.load(SeqCst) {
            return;
        }
        let wait = shared.timing().wait;
        // Left to go on when the wait runs out: a handle let go of does not
        // end its task.
        let _ = tokio::time::timeout(wait, self.publish_end(job)).await;
    }

    /// Publish the end of `job`, with its lease given up, until the store
    /// has taken it, refused it, or the job is kept no more: on a task of
    /// its own, tried again with growing pauses, none longer than a lease
    /// goes between renewals. The lease stands until this lands or it
    /// lapses, and with a result that used the upload up goes the word of
    /// that: tried that often, it is on record before the lease has lapsed
    /// unless the store stays out of reach for most of a lease's time.
    fn publish_end(&self, job: &Arc<Job>) -> tokio::task::JoinHandle<()> {
        // A weak hold: tried for as long as the result is kept, this must
        // not keep the registry, and the lock on its directory, past a
        // server that was dropped with a result still unsaid.
        let (weak, job) = (self.downgrade(), job.clone());
        let longest = self.share_timing().renew_every.max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut pause = Duration::from_secs(1);
            loop {
                let Some(jobs) = weak.upgrade() else { return };
                // The lease is taken from the job at each try, and given
                // back to it if the try fails: released once, by the number
                // it was claimed with, so that a try that lands late gives
                // up nothing a later deploy of the session holds.
                let held = job.state().lease.clone();
                match jobs.publish(&job, With::Release).await {
                    Ok(()) => return,
                    // Answered, and not taken: the same again would be too.
                    Err(NotPublished::Refused(e)) => {
                        tracing::warn!(%e, "a deploy's result was not taken by the other nodes");
                        return;
                    }
                    Err(e) => {
                        job.state().lease = held;
                        tracing::warn!(%e, "a deploy's result is not shared yet");
                    }
                }
                if !jobs.keeps(&job) {
                    return;
                }
                drop(jobs);
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(longest);
            }
        })
    }

    /// Take `job` off the record: it was refused before its deploy ran, and
    /// is forgotten here, so the same call asks afresh. Waited for a bounded
    /// while, then left to go on by itself with growing pauses, for a few
    /// minutes: the claim of a job refused for want of an answer may have
    /// been stored all the same, by a store that is out of reach just now.
    ///
    /// Only what this job stored goes: its record at a revision it gave out,
    /// and its session's lease at the one it claimed it with. So a
    /// withdrawal that lands late removes neither the record the same call
    /// has claimed anew since, nor the lease the session's next deploy
    /// holds, nor a record an earlier process left under the key.
    pub(super) async fn withdraw(&self, job: &Arc<Job>) {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(shared) = self.shared().cloned() else { return };
        if !job.claimed.swap(false, SeqCst) {
            return;
        }
        let timing = shared.timing();
        let job = job.clone();
        let withdrawing = tokio::spawn(async move {
            let _sharing = job.sharing.lock().await;
            let (revs, lease, lands_until) = {
                let mut state = job.state();
                (state.first_rev..=state.rev, state.lease.take(), state.may_land_until)
            };
            let lease = lease.as_ref().map(|(session, rev)| (session.as_str(), *rev));
            let started = Instant::now();
            // A claim, or a renewal, that got no answer can be stored yet,
            // after a withdrawal that found nothing to take: the call that
            // carried it lives on for a while, and what it stores where
            // nothing stands is the job, its pointer and its lease again.
            // So the job is withdrawn again, by the same numbers, until
            // nothing it sent can land any more.
            let mut pause = Duration::from_secs(1);
            loop {
                let withdrawn =
                    shared.withdraw(job.key.as_str(), &job.asked, revs.clone(), lease).await;
                match (withdrawn, lands_until) {
                    (Ok(()), Some(until)) if Instant::now() < until => {
                        tokio::time::sleep(timing.renew_every).await;
                        continue;
                    }
                    (Ok(()), _) => return,
                    (Err(e), _) => tracing::warn!(%e, "a refused deploy is still on record"),
                }
                if started.elapsed() >= WITHDRAW_FOR {
                    return;
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(60));
            }
        });
        let _ = tokio::time::timeout(timing.wait, withdrawing).await;
    }

    /// The times sharing works by ([`Shared::timing`]).
    pub fn share_timing(&self) -> ShareTiming {
        self.shared().map(|shared| shared.timing()).unwrap_or_default()
    }

    /// What the other nodes have on record of the deploy `key` names (a call
    /// that asks for `asked`), which this registry does not know: a hint,
    /// read from one replica. A result is taken in first ([`Self::adopt`]),
    /// so the caller finds the job here and answers from it as from any it
    /// knows; so is the result of a deploy the same arguments began under
    /// another session. Nothing where there is no record, none that can be
    /// read, or nothing shared: the call then goes on as it would have, and
    /// whether a deploy begins is the claim's to say.
    pub async fn find_shared(&self, key: &JobKey, asked: Option<&str>) -> FoundShared {
        self.find_shared_of(key, asked, None).await
    }

    /// [`Self::find_shared`], for a call that would deploy `upload`: whether
    /// a deploy has used that upload up is read with the rest, and kept
    /// ([`Self::use_up`]) where it has. The word can be acted on as it is
    /// read: it is the nodes' own, and nothing takes it back. Not finding it
    /// says nothing, and the claim is what holds a deploy to it.
    pub async fn find_shared_of(
        &self,
        key: &JobKey,
        asked: Option<&str>,
        upload: Option<&str>,
    ) -> FoundShared {
        let Some(shared) = self.shared().cloned() else { return FoundShared::default() };
        let found = shared.find(key.as_str(), asked, upload).await;
        let used_up = found.used_up && upload.is_some();
        if let (true, Some(upload)) = (used_up, upload) {
            self.use_up(upload).await;
        }
        FoundShared { used_up, ..self.found_shared(&shared, key, found).await }
    }

    /// What `found` says of the deploy `key` names ([`Self::find_shared`]).
    async fn found_shared(
        &self,
        shared: &Arc<dyn Shared>,
        key: &JobKey,
        found: FoundRecords,
    ) -> FoundShared {
        let own = self.took_in(shared, found.job, Some(key)).await;
        // Only a result can be another session's to read: a deploy that runs
        // is followed by the session that began it.
        let named = named_by(&found.asked);
        let theirs = match own {
            Some(_) => None,
            None => self.took_in(shared, found.asked, None).await,
        };
        let Some(Began::Ended(end) | Began::CutOff(end)) = theirs else {
            return FoundShared { own, ..Default::default() };
        };
        // Taken in, or left on the record for want of room: then what it
        // came to goes to whoever asked, with the alias to tell whose it is.
        match named {
            Some((key, _)) if self.get(&key).is_some() => {
                FoundShared { own, asked: true, ..Default::default() }
            }
            named => {
                let alias = named.and_then(|(_, alias)| alias);
                FoundShared { own, unkept: Some((alias, end)), ..Default::default() }
            }
        }
    }

    /// What `found` says of a deploy begun before, with a result taken in
    /// ([`Self::take_in`]). On a task of the registry's own: whoever asks
    /// may be a call under a deadline, and one given up between a result's
    /// taking-in and its being made this node's on record would leave it
    /// half done.
    async fn took_in(
        &self,
        shared: &Arc<dyn Shared>,
        found: FoundRecord,
        key: Option<&JobKey>,
    ) -> Option<Began> {
        self.took_in_as(shared, found, key, false).await
    }

    /// [`Self::took_in`], for a record that is one replica's word or, when
    /// `confirmed`, what all of the store holds.
    async fn took_in_as(
        &self,
        shared: &Arc<dyn Shared>,
        found: FoundRecord,
        key: Option<&JobKey>,
        confirmed: bool,
    ) -> Option<Began> {
        found.as_ref()?;
        let (jobs, shared, key) = (self.clone(), shared.clone(), key.cloned());
        let taking =
            tokio::spawn(
                async move { jobs.take_in(&shared, found, key.as_ref(), confirmed).await },
            );
        taking.await.ok().flatten()
    }

    async fn take_in(
        &self,
        shared: &Arc<dyn Shared>,
        found: FoundRecord,
        key: Option<&JobKey>,
        mut confirmed: bool,
    ) -> Option<Began> {
        let mut stored = found?;
        loop {
            let mut record = serde_json::from_slice::<Record>(&stored.bytes).ok()?;
            // Under the key asked for, and no other: a record is taken for
            // the deploy it names.
            if key.is_some_and(|key| key.0 != record.key) {
                return None;
            }
            let began = self.began(shared, record.clone(), stored.own, stored.age)?;
            // A record that says its deploy succeeded says that the upload
            // is used up, and that word is kept whatever becomes of the
            // result: a stub is none to keep, and a whole one is kept only
            // while there is room. A copy of the upload that outlived the
            // deploy here is then not deployed again, under whatever
            // arguments.
            if matches!(record.end, Some(JobEnd::Ran { is_error: false, .. })) {
                self.use_up(&record.bundle).await;
            }
            // And one of this node's own that still names its deploy's
            // lease has that lease given up: tried once here, by whoever
            // comes across the record.
            if let Err(e) = self.give_up_named(shared, stored.own, &record).await {
                tracing::warn!(%e, "the lease a deploy's result names could not be given up");
            }
            let cut_off_here = matches!(began, Began::CutOff(_));
            // A deploy to be ended here, for every node, on the word that an
            // earlier process of this one left it running: a replica may
            // show that long after the store took the deploy's real end, and
            // an end made up from it would then be this node's answer, and
            // written over the real one. So the record is read again, by
            // consensus, and judged by that.
            // So is an end an earlier start gave a deploy, before it is
            // kept here: what the process that ran the deploy said last may
            // have been stored since, and a replica that lags shows the
            // older end. Kept here, that end would answer every later call,
            // and the newer one would never be looked for.
            let recovery = record.pinned && matches!(began, Began::Ended(_));
            if (cut_off_here || recovery) && !confirmed {
                stored = shared.read(&record.key, None).await.ok()?.job?;
                confirmed = true;
                continue;
            }
            if let Began::Ended(end) | Began::CutOff(end) = &began {
                record.end = Some(end.clone());
                record.ended_at.get_or_insert_with(now);
                // An end made here is numbered as the record was read, and
                // says so where it is written: a process that starts over it
                // publishes it under that number still.
                if cut_off_here {
                    (record.rev, record.pinned) = (stored.rev, true);
                }
                let key = JobKey(record.key.clone());
                let value = serde_json::to_value(&record).ok()?;
                // A deploy this node ends is its own to keep, whatever room
                // there is. Any other result is the record's, kept here to
                // answer with while there is room, and answered from the
                // record by whoever asked where there is none.
                let taken_in = match cut_off_here {
                    true => self.adopt(vec![value]).await,
                    false => self.adopt_if_room(vec![value]).await,
                };
                // A deploy cut off with an earlier process of this node is
                // this node's to answer for, here and on record: where it
                // was taken in just now. A job the same call began here
                // meanwhile is not that result, and is left to its own
                // claim, which finds the same record.
                let kept = self.get(&key).filter(|_| taken_in == 1);
                match kept {
                    Some(job) if cut_off_here => {
                        self.recovered(&job, stored.rev);
                        // On this disk as this node's own, under the name
                        // it has now: what was written as it was taken in
                        // said neither.
                        if let Err(e) = self.save(&job).await {
                            tracing::warn!(%e, "a deploy ended here is on disk as another node's");
                        }
                        // An end, so tried until it is taken: no checkpoint
                        // or renewal comes after it to carry what one try
                        // lost.
                        drop(self.publish_end(&job));
                    }
                    // A result this node stored itself, and no longer had:
                    // its own still, as one it never lost is, and on this
                    // disk as that. Who stored a record, and what it is
                    // numbered, are the store's to say, and a hint gives one
                    // replica's word for both: nothing in what was sealed
                    // vouches for either. A replica could number the record
                    // past every other, and nothing this node numbered
                    // after it would then tell one claim from the next. So
                    // both are read by consensus first; with no answer, the
                    // result stays as it was taken in.
                    Some(job) if stored.own => {
                        let rev = match confirmed {
                            true => Some(stored.rev),
                            false => match shared.read(&record.key, None).await {
                                Ok(FoundRecords { job: Some(read), .. }) if read.own => {
                                    Some(read.rev)
                                }
                                _ => None,
                            },
                        };
                        if let Some(rev) = rev {
                            self.own_again(&job, rev);
                            if let Err(e) = self.save(&job).await {
                                tracing::warn!(%e, "a result of this node's is on disk as another's");
                            }
                        }
                    }
                    _ => {}
                }
            }
            return Some(began);
        }
    }

    /// A hold on this registry that does not keep it: for a task or a
    /// callback that outlives its use, and that whatever the registry itself
    /// holds may hold in turn.
    pub fn downgrade(&self) -> WeakJobs {
        WeakJobs(Arc::downgrade(&self.inner))
    }
}

/// A hold on a registry that does not keep it ([`Jobs::downgrade`]).
#[derive(Clone)]
pub struct WeakJobs(std::sync::Weak<Inner>);

impl WeakJobs {
    /// The registry, if anything still keeps it.
    pub fn upgrade(&self) -> Option<Jobs> {
        self.0.upgrade().map(|inner| Jobs { inner })
    }
}

/// The job a record found by what was asked is of, and the alias it gives:
/// by which the caller is told whose the deploy is, and whether its result
/// was taken in.
fn named_by(found: &FoundRecord) -> Option<(JobKey, Option<String>)> {
    let record = serde_json::from_slice::<Record>(&found.as_ref()?.bytes).ok()?;
    Some((JobKey(record.key), record.alias))
}

/// Whether `job` has recorded no canister as created: every id it holds is
/// one its call gave it.
fn created_nothing(job: &Job) -> bool {
    let state = job.state();
    state.ids.iter().all(|(name, id)| job.given.get(name) == Some(id))
}

/// What came of setting a start's reading of a deploy against the shared
/// record ([`Jobs::settle`]).
enum Settled {
    /// To be published: nothing on record is newer than it.
    Publish,
    /// Nothing was on record: to be published, and settled only once the
    /// store has taken it. Refused, it lost to a claim made since, and is
    /// set against the record again.
    Absent,
    /// Not published: what stands on record is kept.
    Kept,
    /// The store gave no answer: to be tried again.
    Unanswered,
}

/// What a publish does with the lease of the job it publishes.
#[derive(Clone, Copy)]
enum With {
    Nothing,
    /// Renew it, if the job holds it.
    Renewal,
    /// Give it up, if the job holds it.
    Release,
}

/// How long a withdrawal that gets no answer is tried for
/// ([`Jobs::withdraw`]).
const WITHDRAW_FOR: Duration = Duration::from_secs(600);

/// A store to share deploys through in tests: in memory, ordered by its
/// lock, with the rules the real one keeps (a record is its owner's to
/// replace or remove, and counts as absent past its expiry).
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    use super::*;

    struct Entry {
        owner: String,
        rev: u64,
        bytes: Vec<u8>,
        written: Instant,
        expires: Instant,
    }

    /// What every node of a test shares.
    #[derive(Default)]
    pub(crate) struct Store {
        entries: Mutex<HashMap<String, Entry>>,
        /// No call is answered while set.
        pub(crate) down: AtomicBool,
        /// How many writes were taken.
        pub(crate) writes: AtomicUsize,
        /// The next claim is stored, and its answer lost.
        pub(crate) lose_answer: AtomicBool,
        /// The next claim gets no answer, and is stored only when the test
        /// lets it land ([`Self::land_claim`]): a call still on its way.
        pub(crate) hold_claim: AtomicBool,
        held_claim: Mutex<Option<(String, SharedRecord, Lease)>>,
        /// How many reads by consensus were answered.
        pub(crate) reads: AtomicUsize,
        /// What a lagging replica shows under a job's key in place of what
        /// the store holds: for [`Shared::find`] alone, which is a hint.
        pub(crate) stale: Mutex<HashMap<String, StoredRecord>>,
        /// A replica that withholds every record: [`Shared::find`] shows
        /// none.
        pub(crate) withheld: AtomicBool,
        /// No write is taken, while reads are answered.
        pub(crate) writes_down: AtomicBool,
        /// No read by consensus is answered, while a hint is.
        pub(crate) reads_down: AtomicBool,
        /// The next publish gets no answer, and is stored only when the test
        /// lets it land ([`Self::land_publish`]): a call still on its way.
        pub(crate) hold_publish: AtomicBool,
        held_publish: Mutex<Option<(String, SharedRecord, LeaseOp)>>,
        /// Where every publish waits to be let through, while there is one
        /// ([`Self::gate_publishes`]): a store slow to answer.
        gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
        /// How many publishes wait there now.
        pub(crate) waiting: AtomicUsize,
    }

    impl Store {
        fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
            self.entries.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// The live entry under `key`: who stored it, and what.
        pub(crate) fn held(&self, key: &str) -> Option<(String, Vec<u8>)> {
            self.stored(key).map(|(owner, bytes, ..)| (owner, bytes))
        }

        /// The live entry under `key`: who stored it, what, how long ago,
        /// and under what number.
        fn stored(&self, key: &str) -> Option<(String, Vec<u8>, Duration, u64)> {
            let entries = self.entries();
            let entry = entries.get(key).filter(|entry| entry.expires > Instant::now())?;
            Some((entry.owner.clone(), entry.bytes.clone(), entry.written.elapsed(), entry.rev))
        }

        /// Whether the word that a deploy used `upload` up is stored.
        pub(crate) fn used_up(&self, upload: &str) -> bool {
            self.stored(&format!("used:{upload}")).is_some()
        }

        /// The number the live entry under `key` is stored with.
        pub(crate) fn rev_of(&self, key: &str) -> Option<u64> {
            self.stored(key).map(|(.., rev)| rev)
        }

        /// Let the claim held back ([`Self::hold_claim`]) be stored, as a
        /// call that was slow to arrive would.
        pub(crate) async fn land_claim(self: &Arc<Self>) {
            let held = self.held_claim.lock().unwrap().take();
            let (name, record, lease) = held.expect("a claim was held back");
            let claimed =
                self.node(&name, quick()).claim(&record, &lease, Takeover::default()).await;
            assert!(matches!(claimed, Claimed::Ours), "{claimed:?}");
        }

        /// Whether a publish was held back ([`Self::hold_publish`]) and has
        /// not landed yet.
        pub(crate) fn holds_publish(&self) -> bool {
            self.held_publish.lock().unwrap().is_some()
        }

        /// Let the publish held back ([`Self::hold_publish`]) be stored, as
        /// a call that was slow to arrive would.
        pub(crate) async fn land_publish(self: &Arc<Self>) {
            let held = self.held_publish.lock().unwrap().take();
            let (name, record, lease) = held.expect("a publish was held back");
            let published = self.node(&name, quick()).publish(&record, lease).await;
            assert_eq!(published, Ok(()));
        }

        /// Make every publish from now on wait until it is let through, one
        /// for each permit added to what this returns.
        pub(crate) fn gate_publishes(&self) -> Arc<tokio::sync::Semaphore> {
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            *self.gate.lock().unwrap() = Some(gate.clone());
            gate
        }

        /// The record of the job `key` as the node `name` reads it now.
        pub(crate) fn seen_by(&self, name: &str, key: &JobKey) -> FoundRecord {
            let (owner, bytes, age, rev) = self.stored(&format!("job:{}", key.as_str()))?;
            Some(StoredRecord { bytes, own: owner == name, age, rev })
        }

        /// Store `bytes` under `key` as `owner`'s, numbered `rev`, for an
        /// hour: what another process of that node would have left.
        pub(crate) fn put(&self, key: &str, owner: &str, rev: u64, bytes: &[u8]) {
            let (written, expires) = (Instant::now(), Instant::now() + Duration::from_secs(3_600));
            let entry =
                Entry { owner: owner.to_string(), rev, bytes: bytes.to_vec(), written, expires };
            self.entries().insert(key.to_string(), entry);
        }

        /// The record of the job `key`, as it was shared.
        pub(crate) fn job(&self, key: &JobKey) -> Option<serde_json::Value> {
            let (_, bytes) = self.held(&format!("job:{}", key.as_str()))?;
            serde_json::from_slice(&bytes).ok()
        }

        /// Who holds the lease of `session`.
        pub(crate) fn lease_of(&self, session: &str) -> Option<String> {
            self.held(&format!("lease:{session}")).map(|(owner, _)| owner)
        }

        /// Make the lease of `session` the node `owner`'s, as if it had
        /// lapsed and that node had taken it.
        pub(crate) fn hand_lease(&self, session: &str, owner: &str) {
            if let Some(lease) = self.entries().get_mut(&format!("lease:{session}")) {
                lease.owner = owner.to_string();
            }
        }

        pub(crate) fn node(self: &Arc<Self>, name: &str, timing: ShareTiming) -> Arc<dyn Shared> {
            self.node_as(name, name, timing)
        }

        /// The node `id`, under the name `name`: one renamed since it
        /// stored what it did.
        pub(crate) fn node_as(
            self: &Arc<Self>,
            name: &str,
            id: &str,
            timing: ShareTiming,
        ) -> Arc<dyn Shared> {
            Arc::new(Node {
                name: name.to_string(),
                id: id.to_string(),
                store: self.clone(),
                timing,
            })
        }
    }

    /// Times short enough for a test to wait out.
    pub(crate) fn quick() -> ShareTiming {
        ShareTiming {
            lease_ttl: Duration::from_millis(600),
            renew_every: Duration::from_millis(100),
            retry_every: Duration::from_millis(50),
            give_up_after: Duration::from_millis(300),
            wait: Duration::from_millis(500),
            poll: Duration::from_millis(50),
            claim_lands_within: Duration::from_millis(1_500),
        }
    }

    struct Node {
        /// Where calls for its deploys are sent.
        name: String,
        /// Who it is to the store: whose a record it stores is. Its name,
        /// unless it was renamed ([`Store::node_as`]).
        id: String,
        store: Arc<Store>,
        timing: ShareTiming,
    }

    impl Node {
        /// The record of the job `key` as the store holds it.
        fn record(&self, key: &str) -> FoundRecord {
            let (owner, bytes, age, rev) = self.store.stored(&format!("job:{key}"))?;
            Some(StoredRecord { bytes, own: owner == self.id, age, rev })
        }

        fn up(&self) -> Result<(), String> {
            match self.store.down.load(SeqCst) {
                true => Err("the store cannot be reached".into()),
                false => Ok(()),
            }
        }

        /// As [`Self::up`], for a write.
        fn takes_writes(&self) -> Result<(), String> {
            self.up()?;
            match self.store.writes_down.load(SeqCst) {
                true => Err("the store takes no write".into()),
                false => Ok(()),
            }
        }

        fn entry(&self, rev: u64, bytes: &[u8], ttl: Duration) -> Entry {
            Entry {
                owner: self.id.clone(),
                rev,
                bytes: bytes.to_vec(),
                written: Instant::now(),
                expires: Instant::now() + ttl,
            }
        }
    }

    #[async_trait]
    impl Shared for Node {
        fn node(&self) -> String {
            self.name.clone()
        }

        fn lease_ref(&self, session: &str) -> String {
            session.to_string()
        }

        fn timing(&self) -> ShareTiming {
            self.timing
        }

        async fn claim(&self, record: &SharedRecord, lease: &Lease, takeover: Takeover) -> Claimed {
            if let Err(why) = self.takes_writes() {
                return Claimed::Unavailable(why);
            }
            // Unanswered, and not stored yet: the call is still on its way.
            if self.store.hold_claim.swap(false, SeqCst) {
                let held = (self.id.clone(), record.clone(), lease.clone());
                *self.store.held_claim.lock().unwrap() = Some(held);
                return Claimed::Unavailable("no answer in time".into());
            }
            let now = Instant::now();
            let mut entries = self.store.entries();
            let (job, asked) = (format!("job:{}", record.key), format!("asked:{}", record.asked));
            let leased = format!("lease:{}", lease.session);
            let live = |entries: &HashMap<String, Entry>, key: &str| {
                entries
                    .get(key)
                    .filter(|e| e.expires > now)
                    .map(|e| (e.owner.clone(), e.bytes.clone(), e.written.elapsed(), e.rev))
            };
            if let Some((owner, bytes, age, rev)) = live(&entries, &job) {
                let own = owner == self.id;
                if !(own && takeover.job && record.rev >= rev) {
                    return Claimed::Began { record: bytes, own, age, rev };
                }
            }
            let used = record.upload.as_ref().map(|upload| format!("used:{upload}"));
            if used.is_some_and(|used| live(&entries, &used).is_some()) {
                return Claimed::UsedUp;
            }
            if let Some((owner, bytes, _, rev)) = live(&entries, &leased) {
                let own = owner == self.id;
                if !(own && takeover.lease && lease.rev >= rev) {
                    let job = String::from_utf8(bytes).ok();
                    return Claimed::SessionBusy { job, own };
                }
            }
            entries.insert(job, self.entry(record.rev, &record.bytes, record.ttl));
            if live(&entries, &asked).is_none() {
                entries.insert(asked, self.entry(record.rev, record.key.as_bytes(), record.ttl));
            }
            entries.insert(leased, self.entry(lease.rev, lease.job.as_bytes(), lease.ttl));
            self.store.writes.fetch_add(1, SeqCst);
            if self.store.lose_answer.swap(false, SeqCst) {
                return Claimed::Unavailable("the answer was lost".into());
            }
            Claimed::Ours
        }

        async fn publish(&self, record: &SharedRecord, lease: LeaseOp) -> Result<(), NotPublished> {
            self.takes_writes().map_err(NotPublished::Unanswered)?;
            // Unanswered, and not stored yet: the call is still on its way.
            if self.store.hold_publish.swap(false, SeqCst) {
                let held = (self.id.clone(), record.clone(), lease);
                *self.store.held_publish.lock().unwrap() = Some(held);
                return Err(NotPublished::Unanswered("no answer in time".into()));
            }
            let gate = self.store.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                self.store.waiting.fetch_add(1, SeqCst);
                let let_through = gate.acquire().await;
                self.store.waiting.fetch_sub(1, SeqCst);
                let_through.expect("the gate is never closed").forget();
            }
            let now = Instant::now();
            let mut entries = self.store.entries();
            let job = format!("job:{}", record.key);
            // Its own, numbered no higher: the same number again stores
            // the entry again, which is how a lease is renewed.
            let mine = |entries: &HashMap<String, Entry>, key: &str, rev: u64| match entries
                .get(key)
                .filter(|e| e.expires > now)
            {
                Some(e) => e.owner == self.id && rev >= e.rev,
                None => true,
            };
            if !mine(&entries, &job, record.rev) {
                return Err(NotPublished::Refused("the record is another node's, or newer".into()));
            }
            match &lease {
                LeaseOp::Renew(lease) => {
                    let key = format!("lease:{}", lease.session);
                    if !mine(&entries, &key, lease.rev) {
                        return Err(NotPublished::Refused("the lease is another node's".into()));
                    }
                    entries.insert(key, self.entry(lease.rev, lease.job.as_bytes(), lease.ttl));
                }
                LeaseOp::Release { session: lease, rev } | LeaseOp::ReleaseRef { lease, rev } => {
                    let key = format!("lease:{lease}");
                    let named = |e: &Entry| e.owner == self.id && e.rev == *rev;
                    if entries.get(&key).is_some_and(named) {
                        entries.remove(&key);
                    }
                }
                LeaseOp::Keep => {}
            }
            entries.insert(job, self.entry(record.rev, &record.bytes, record.ttl));
            // The word that the upload is used up: stored where there is
            // none, and left as it is where there is.
            if let (true, Some(upload)) = (record.used_up, &record.upload) {
                let used = format!("used:{upload}");
                if entries.get(&used).is_none_or(|e| e.expires <= now) {
                    let word = self.entry(record.rev, record.key.as_bytes(), USED_UP_FOR);
                    entries.insert(used, word);
                }
            }
            self.store.writes.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn withdraw(
            &self,
            key: &str,
            asked: &str,
            revs: std::ops::RangeInclusive<u64>,
            lease: Option<(&str, u64)>,
        ) -> Result<(), String> {
            self.takes_writes()?;
            // In one step here, which is what the store's own order of
            // calls comes to: no pointer of this claim's is left over a job
            // that is gone.
            let mut entries = self.store.entries();
            for stored in [format!("job:{key}"), format!("asked:{asked}")] {
                let ours = |e: &Entry| e.owner == self.id && revs.contains(&e.rev);
                if entries.get(&stored).is_some_and(ours) {
                    entries.remove(&stored);
                }
            }
            if let Some((session, rev)) = lease {
                let key = format!("lease:{session}");
                if entries.get(&key).is_some_and(|e| e.owner == self.id && e.rev == rev) {
                    entries.remove(&key);
                }
            }
            self.store.writes.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn release_lease(&self, lease: &str, rev: u64) -> Result<(), String> {
            self.takes_writes()?;
            let key = format!("lease:{lease}");
            let mut entries = self.store.entries();
            if entries.get(&key).is_some_and(|e| e.owner == self.id && e.rev == rev) {
                entries.remove(&key);
            }
            self.store.writes.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn find(&self, key: &str, asked: Option<&str>, upload: Option<&str>) -> FoundRecords {
            if self.up().is_err() || self.store.withheld.load(SeqCst) {
                return FoundRecords::default();
            }
            let used_up = upload.is_some_and(|upload| self.store.used_up(upload));
            // What a replica shows in place of the record, where a test has
            // one lag behind.
            let read = |key: &str| {
                let stale = self.store.stale.lock().unwrap().get(key).cloned();
                stale.or_else(|| self.record(key))
            };
            let job = read(key);
            let asked = match (&job, asked) {
                (None, Some(asked)) => self
                    .store
                    .held(&format!("asked:{asked}"))
                    .and_then(|(_, pointed)| String::from_utf8(pointed).ok())
                    .and_then(|pointed| read(&pointed)),
                _ => None,
            };
            FoundRecords { job, asked, used_up }
        }

        async fn read(&self, key: &str, asked: Option<&str>) -> Result<FoundRecords, String> {
            self.up()?;
            if self.store.reads_down.load(SeqCst) {
                return Err("no answer in time".into());
            }
            self.store.reads.fetch_add(1, SeqCst);
            let job = self.record(key);
            let asked = match (&job, asked) {
                (None, Some(asked)) => self
                    .store
                    .held(&format!("asked:{asked}"))
                    .and_then(|(_, pointed)| String::from_utf8(pointed).ok())
                    .filter(|pointed| pointed != key)
                    .and_then(|pointed| self.record(&pointed)),
                _ => None,
            };
            Ok(FoundRecords { job, asked, used_up: false })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::SeqCst;

    use super::testing::{quick, Store};
    use super::*;

    fn key(session: &str, attempt: &str) -> JobKey {
        JobKey::new(session, &wanted(attempt))
    }

    fn wanted(attempt: &str) -> String {
        asked(&[("bundle", "/b.tar.gz"), ("attempt", attempt)])
    }

    /// A registry of the node `name`, sharing through `store`.
    fn node(store: &Arc<Store>, name: &str) -> Jobs {
        let jobs = Jobs::new();
        jobs.shared_through(store.node(name, quick()));
        jobs
    }

    fn begun(jobs: &Jobs, session: &str, attempt: &str) -> Arc<Job> {
        let key = key(session, attempt);
        let given = BTreeMap::from([("given".to_string(), "aaaaa-aa".to_string())]);
        match jobs.find_or_begin(key, session, &wanted(attempt), "/b.tar.gz", "ic", 1, given) {
            Found::Begun(job) => job,
            _ => panic!("the job was known, or the registry full"),
        }
    }

    fn ran(status: &str) -> JobEnd {
        JobEnd::Ran {
            output: serde_json::json!({ "status": status, "log": ["a line"] }),
            is_error: false,
        }
    }

    fn status_of(end: &JobEnd) -> String {
        match end {
            JobEnd::Ran { output, .. } => output["status"].as_str().unwrap_or_default().to_string(),
            JobEnd::Refused(why) => format!("refused: {why}"),
        }
    }

    async fn settled(what: &str, mut is: impl FnMut() -> bool) {
        let started = Instant::now();
        while !is() {
            assert!(started.elapsed() < Duration::from_secs(5), "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Of two nodes asked for the same deploy, one claims it and runs it. The
    // other is told that it began, by whom, and how far it has got; once it
    // has ended, any node answers with its result, from a record it has
    // taken in like any handed to it.
    #[tokio::test]
    async fn a_deploy_is_claimed_by_one_node_and_answered_by_all() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let first = begun(&a, "s", "1");
        assert!(matches!(a.claim(&first, "s").await, Claim::Ours));
        assert_eq!(store.lease_of("s").as_deref(), Some("a"));
        assert_eq!(store.job(first.key()).unwrap()["node"], "a");

        let second = begun(&b, "s", "1");
        match b.claim(&second, "s").await {
            Claim::Began(Began::Running { node, view }) => {
                assert_eq!(node.as_deref(), Some("a"));
                assert_eq!((view.attempt, view.ids.len(), view.end.is_none()), (1, 1, true));
            }
            _ => panic!("the second node claimed a deploy the first one runs"),
        }
        assert_eq!(second.node().as_deref(), Some("a"), "it stands for a's deploy");
        // Nothing of b's is on record: refused, it leaves a's as it was.
        b.end(&second, JobEnd::Refused("it runs on a".into())).await;
        assert_eq!(store.job(first.key()).unwrap()["node"], "a");
        assert_eq!(store.lease_of("s").as_deref(), Some("a"));

        // A checkpoint: what a has created so far is what b reads.
        let ids = BTreeMap::from([
            ("given".to_string(), "aaaaa-aa".to_string()),
            ("created".to_string(), "2vxsx-fae".to_string()),
        ]);
        assert!(first.set_ids(ids));
        a.publish_soon(&first);
        settled("the checkpoint is shared", || {
            store.job(first.key()).is_some_and(|record| record["ids"]["created"] == "2vxsx-fae")
        })
        .await;
        match b.find_shared(first.key(), None).await.own {
            Some(Began::Running { view, .. }) => assert_eq!(view.ids.len(), 2),
            _ => panic!("b did not read a's running deploy"),
        }
        assert!(b.get(first.key()).is_none(), "a deploy that runs elsewhere is not taken in");

        // The end: shared with the lease given up before anyone is told.
        a.end(&first, ran("deployed")).await;
        assert_eq!(store.lease_of("s"), None);
        match b.find_shared(first.key(), None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("b did not read a's result"),
        }
        let taken_in = b.get(first.key()).expect("the result is b's to answer with now");
        assert_eq!(status_of(&taken_in.view().end.unwrap()), "deployed");
        assert_eq!(taken_in.view().ids.len(), 2);
        assert_eq!(taken_in.node().as_deref(), Some("a"));
        // And b claims the same deploy no more than before: it has ended.
        let writes = store.writes.load(SeqCst);
        b.republish();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(store.writes.load(SeqCst), writes, "a's result is not b's to publish");
    }

    // A deploy whose node goes silent is told from one that runs. Its record
    // is written with every renewal of its lease, so one that has not been
    // for as long as a lease stands is of a deploy that ended unsaid: the
    // other nodes say what it had published, as interrupted, and keep
    // nothing of that, so that what its node publishes once it is back is
    // what they answer with from then on.
    #[tokio::test]
    async fn a_deploy_whose_node_went_silent_is_said_to_have_stalled() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = begun(&a, "s", "1");
        assert!(matches!(a.claim(&job, "s").await, Claim::Ours));
        let ids = BTreeMap::from([
            ("given".to_string(), "aaaaa-aa".to_string()),
            ("created".to_string(), "2vxsx-fae".to_string()),
        ]);
        assert!(job.set_ids(ids));
        // While its lease is renewed it runs, for however long.
        let lease = a.hold_lease(&job);
        tokio::time::sleep(quick().lease_ttl * 2).await;
        assert!(matches!(b.find_shared(job.key(), None).await.own, Some(Began::Running { .. })));

        // Its node goes: nothing renews the lease, and nothing says the
        // deploy has ended.
        drop(lease);
        tokio::time::sleep(quick().lease_ttl + Duration::from_millis(100)).await;
        assert_eq!(store.lease_of("s"), None, "the lease has lapsed");
        let (node, view, silent) = match b.find_shared(job.key(), None).await.own {
            Some(Began::Stalled { node, view, silent }) => (node, view, silent),
            _ => panic!("b did not find a's deploy stalled"),
        };
        assert_eq!(node.as_deref(), Some("a"));
        assert!(silent >= quick().lease_ttl, "{silent:?}");
        assert_eq!(view.ids.len(), 2, "what a had published");
        assert!(b.get(job.key()).is_none(), "nothing of it is kept here");
        // What it comes to: interrupted, with the mapping that was published
        // and what the deploy itself created of it.
        let JobEnd::Ran { output, is_error } = stalled_end(&view, node.as_deref(), silent) else {
            panic!("a stalled deploy ran")
        };
        assert!(is_error);
        assert_eq!(output["status"], "interrupted");
        assert_eq!(output["canister_ids"], serde_json::json!(view.ids));
        assert_eq!(
            output["created"],
            serde_json::json!([{ "name": "created", "canister_id": "2vxsx-fae" }])
        );
        let said = output["error"].as_str().unwrap();
        assert!(said.contains("(\"a\")") && said.contains("may have created more"), "{said}");

        // The same call as far as its claim: nothing begins for it.
        let again = begun(&b, "s", "1");
        assert!(matches!(b.claim(&again, "s").await, Claim::Began(Began::Stalled { .. })));
        b.end(&again, JobEnd::Refused("it stalled on a".into())).await;
        assert_eq!(store.job(job.key()).unwrap()["node"], "a", "a's record stands");
        // Another deploy of the session may: the lease has lapsed.
        let next = begun(&b, "s", "2");
        assert!(matches!(b.claim(&next, "s").await, Claim::Ours));
        b.end(&next, ran("deployed")).await;

        // Back, a says what the deploy came to: that is the answer from then
        // on, taken in like any result.
        a.end(&job, ran("interrupted")).await;
        match b.find_shared(job.key(), None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "interrupted"),
            _ => panic!("b did not read a's result"),
        }
        assert!(b.get(job.key()).is_some());
    }

    // One deploy per session, on whichever nodes its calls land: the lease a
    // deploy holds refuses another of the session until it has ended.
    #[tokio::test]
    async fn a_sessions_second_deploy_is_refused_on_any_node_until_the_first_ends() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let first = begun(&a, "s", "1");
        assert!(matches!(a.claim(&first, "s").await, Claim::Ours));

        let other = begun(&b, "s", "2");
        assert!(matches!(b.claim(&other, "s").await, Claim::SessionBusy));
        assert!(store.job(other.key()).is_none(), "nothing of the refused claim is stored");
        // On its own node too.
        let same_node = begun(&a, "s", "3");
        assert!(matches!(a.claim(&same_node, "s").await, Claim::SessionBusy));
        // Another session is nobody's business.
        let theirs = begun(&b, "t", "1");
        assert!(matches!(b.claim(&theirs, "t").await, Claim::Ours));

        a.end(&first, ran("failed")).await;
        assert!(matches!(b.claim(&other, "s").await, Claim::Ours));
        assert_eq!(store.lease_of("s").as_deref(), Some("b"));
    }

    // A claim the store does not answer begins nothing.
    #[tokio::test]
    async fn a_claim_that_cannot_be_made_is_said_so() {
        let store = Arc::new(Store::default());
        let a = node(&store, "a");
        store.down.store(true, SeqCst);
        let job = begun(&a, "s", "1");
        assert!(matches!(a.claim(&job, "s").await, Claim::Unavailable(_)));
        store.down.store(false, SeqCst);
        assert!(store.job(job.key()).is_none() && store.lease_of("s").is_none());
    }

    // The lease is renewed for as long as its deploy runs, well past its
    // time. A node that cannot renew it interrupts the deploy before the
    // lease lapses, and only then can another node take it.
    #[tokio::test]
    async fn a_lease_is_renewed_while_its_deploy_runs_and_lost_with_the_store() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let first = begun(&a, "s", "1");
        assert!(matches!(a.claim(&first, "s").await, Claim::Ours));
        let hold = a.hold_lease(&first);
        tokio::time::sleep(quick().lease_ttl + Duration::from_millis(200)).await;
        let other = begun(&b, "s", "2");
        assert!(matches!(b.claim(&other, "s").await, Claim::SessionBusy), "still renewed");
        assert!(!first.stop().is_cancelled() && !first.lost_lease());

        let cut = Instant::now();
        store.down.store(true, SeqCst);
        settled("the deploy is interrupted", || first.stop().is_cancelled()).await;
        assert!(first.lost_lease());
        assert!(cut.elapsed() < quick().lease_ttl, "before the lease could lapse");
        store.down.store(false, SeqCst);
        // The lease stands until its time is up, then it is anyone's.
        settled("the lease lapses", || store.lease_of("s").is_none()).await;
        assert!(cut.elapsed() >= quick().give_up_after);
        assert!(matches!(b.claim(&other, "s").await, Claim::Ours));
        drop(hold);
    }

    // A node told that its lease is another node's interrupts its deploy at
    // once, not after the time it gives a store that does not answer: the
    // other node may be deploying for the session already. (That is a
    // process that stood still for longer than a lease stands, and renews
    // as it runs again.)
    #[tokio::test]
    async fn a_lease_another_node_took_ends_the_deploy_at_once() {
        let store = Arc::new(Store::default());
        let patient = ShareTiming {
            lease_ttl: Duration::from_secs(60),
            renew_every: Duration::from_millis(50),
            retry_every: Duration::from_millis(50),
            give_up_after: Duration::from_secs(30),
            ..quick()
        };
        let a = Jobs::new();
        a.shared_through(store.node("a", patient));
        let job = begun(&a, "s", "1");
        assert!(matches!(a.claim(&job, "s").await, Claim::Ours));
        let hold = a.hold_lease(&job);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!job.stop().is_cancelled(), "renewed, and running");

        let taken = Instant::now();
        store.hand_lease("s", "b");
        settled("the deploy is interrupted", || job.stop().is_cancelled()).await;
        assert!(job.lost_lease());
        assert!(taken.elapsed() < Duration::from_secs(4), "at its next renewal");
        assert_eq!(store.lease_of("s").as_deref(), Some("b"), "which stays the other node's");
        drop(hold);
    }

    // A deploy refused before it ran is forgotten, here and on record: the
    // same call asks afresh, on this node or another.
    #[tokio::test]
    async fn a_deploy_refused_after_its_claim_is_taken_off_the_record() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = begun(&a, "s", "1");
        assert!(matches!(a.claim(&job, "s").await, Claim::Ours));
        a.end(&job, JobEnd::Refused("the bundle is outside the rule".into())).await;
        assert!(store.job(job.key()).is_none() && store.lease_of("s").is_none());
        assert!(b.find_shared(job.key(), None).await.own.is_none());
        let again = begun(&b, "s", "1");
        assert!(matches!(b.claim(&again, "s").await, Claim::Ours));
    }

    // A record this process could not take off (the store was down) is its
    // own to store over: the same call is not told that a deploy runs which
    // this very node gave up.
    #[tokio::test]
    async fn a_record_this_process_left_behind_is_stored_over() {
        let store = Arc::new(Store::default());
        let a = node(&store, "a");
        let job = begun(&a, "s", "1");
        assert!(matches!(a.claim(&job, "s").await, Claim::Ours));
        store.down.store(true, SeqCst);
        a.end(&job, JobEnd::Refused("interrupted before it began".into())).await;
        store.down.store(false, SeqCst);
        assert!(store.job(job.key()).is_some(), "left on record, with its lease");
        assert_eq!(store.lease_of("s").as_deref(), Some("a"));

        assert!(a.find_shared(job.key(), None).await.own.is_none(), "nothing in the way");
        let again = begun(&a, "s", "1");
        assert!(matches!(a.claim(&again, "s").await, Claim::Ours));
        // Another deploy of the session takes the lease over likewise, once
        // that one is refused too.
        store.down.store(true, SeqCst);
        a.end(&again, JobEnd::Refused("interrupted before it began".into())).await;
        store.down.store(false, SeqCst);
        let other = begun(&a, "s", "2");
        assert!(matches!(a.claim(&other, "s").await, Claim::Ours));
    }

    // A node that comes back with none of its records (its directory lost)
    // finds its own deploy running on record, under a process that is gone:
    // it answers as for any deploy cut off, with what had been published,
    // and says so on record. Asked to begin it, it does not.
    #[tokio::test]
    async fn a_deploy_an_earlier_process_left_running_on_record_is_cut_off() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = begun(&before, "s", "1");
        assert!(matches!(before.claim(&job, "s").await, Claim::Ours));
        let ids = BTreeMap::from([("created".to_string(), "2vxsx-fae".to_string())]);
        job.set_ids(ids);
        before.publish_soon(&job);
        settled("the checkpoint is shared", || {
            store.job(job.key()).is_some_and(|record| record["ids"]["created"] == "2vxsx-fae")
        })
        .await;

        // By a call that asks to begin it.
        let after = node(&store, "a");
        let again = begun(&after, "s", "1");
        match after.claim(&again, "s").await {
            Claim::Began(Began::CutOff(end)) => {
                assert_eq!(status_of(&end), "interrupted");
                after.end(&again, end).await;
            }
            _ => panic!("a deploy cut off was begun again, or taken for another node's"),
        }
        let shared = store.job(job.key()).unwrap();
        assert_eq!(shared["end"]["Ran"]["output"]["status"], "interrupted");
        assert_eq!(shared["ids"]["created"], "2vxsx-fae");

        // And by a call that only looks, for a deploy of another session
        // that the first process also left running.
        let third = store_claimed(&before, begun(&before, "t", "3"), "t").await;
        let later = node(&store, "a");
        match later.find_shared(third.key(), None).await.own {
            Some(Began::CutOff(end)) => assert_eq!(status_of(&end), "interrupted"),
            _ => panic!("the deploy was not found cut off"),
        }
        assert!(later.get(third.key()).is_some_and(|job| job.has_ended()));
        settled("the cut-off deploy is said so on record", || {
            store.job(third.key()).is_some_and(|record| !record["end"].is_null())
        })
        .await;
        // Another node reads the same record as a result.
        let b = node(&store, "b");
        assert!(matches!(b.find_shared(third.key(), None).await.own, Some(Began::Ended(_))));
    }

    // A deploy is ended for every node on what all of the store holds, not
    // on one replica's word. A node back without its records, shown its own
    // deploy still running by a replica that lags, reads the record again by
    // consensus: the deploy has its result, which is what the node takes in,
    // and nothing is written over it.
    #[tokio::test]
    async fn a_stale_hint_does_not_end_a_deploy_that_has_its_result() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let running = store.seen_by("a", job.key()).expect("claimed");
        before.end(&job, ran("deployed")).await;
        let stored = format!("job:{}", job.key().as_str());
        let ended_at = store.rev_of(&stored).unwrap();
        store.stale.lock().unwrap().insert(job.key().as_str().to_string(), running);

        let after = node(&store, "a");
        match after.find_shared(job.key(), None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("a deploy with a result was ended as cut off on a replica's word"),
        }
        assert_eq!(store.reads.load(SeqCst), 1, "read by consensus before it was judged");
        let taken_in = after.get(job.key()).expect("taken in");
        assert_eq!(status_of(&taken_in.view().end.unwrap()), "deployed");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.rev_of(&stored), Some(ended_at), "and nothing was written over it");
        // Where the store cannot be read, nothing is ended at all.
        let third = node(&store, "a");
        store.down.store(true, SeqCst);
        assert!(third.find_shared(job.key(), None).await.own.is_none());
        assert!(third.get(job.key()).is_none());
    }

    // The end a node gives a deploy its earlier process left running is
    // stored under the number the record was read at, and stays there: over
    // the very state that was read, and over nothing newer. Should that
    // process's own last word still land, it is numbered after what was
    // read: it is taken, and what this node publishes later leaves it.
    #[tokio::test]
    async fn a_recovered_end_is_stored_at_the_number_it_was_read_at() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let stored = format!("job:{}", job.key().as_str());
        let read_at = store.rev_of(&stored).unwrap();

        let after = node(&store, "a");
        assert!(matches!(after.find_shared(job.key(), None).await.own, Some(Began::CutOff(_))));
        settled("the cut-off deploy is said so on record", || {
            store.job(job.key()).is_some_and(|record| !record["end"].is_null())
        })
        .await;
        assert_eq!(store.rev_of(&stored), Some(read_at), "under the number it was read at");

        // The earlier process's last word, late: what its deploy came to.
        let mut genuine = store.job(job.key()).unwrap();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());
        after.republish();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(store.rev_of(&stored), Some(read_at + 1));
        assert_eq!(store.job(job.key()).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
    }

    // A job the same call began here while the record was being read is not
    // the result that was read: it is neither made this node's on record
    // nor published, which would write a running deploy of this process
    // over the earlier one's, for its own claim then to take over and run.
    // Its claim finds the same record, and ends it as cut off.
    #[tokio::test]
    async fn a_job_begun_meanwhile_is_not_taken_for_the_recovered_result() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let stored = format!("job:{}", job.key().as_str());
        let stood_at = store.rev_of(&stored).unwrap();

        let after = node(&store, "a");
        let again = begun(&after, "s", "1");
        let writes = store.writes.load(SeqCst);
        assert!(matches!(after.find_shared(job.key(), None).await.own, Some(Began::CutOff(_))));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.writes.load(SeqCst), writes, "nothing is published for a job that runs");
        assert_eq!(store.rev_of(&stored), Some(stood_at));
        assert!(store.job(job.key()).unwrap()["end"].is_null());
        assert!(!again.has_ended());
        assert!(matches!(after.claim(&again, "s").await, Claim::Began(Began::CutOff(_))));
    }

    // The end of a deploy gives up the lease that deploy claimed, and no
    // other. One that lands late, after the session's next deploy has taken
    // the lease it left standing, removes nothing: that deploy keeps the
    // session to itself.
    #[tokio::test]
    async fn a_late_end_leaves_the_lease_the_sessions_next_deploy_took() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let first = begun(&a, "s", "1");
        assert!(matches!(a.claim(&first, "s").await, Claim::Ours));
        let claimed_at = store.rev_of("lease:s").unwrap();
        // The end cannot be said just now: it is tried again by itself.
        store.down.store(true, SeqCst);
        a.end(&first, ran("failed")).await;
        store.down.store(false, SeqCst);
        assert_eq!(store.rev_of("lease:s"), Some(claimed_at), "not given up yet");

        let next = begun(&a, "s", "2");
        assert!(matches!(a.claim(&next, "s").await, Claim::Ours), "its own to take");
        // Held from the claim on, as a deploy holds it.
        let hold = a.hold_lease(&next);
        let taken_at = store.rev_of("lease:s").unwrap();
        assert!(taken_at > claimed_at);
        settled("the first deploy's end is shared", || {
            store.job(first.key()).is_some_and(|record| !record["end"].is_null())
        })
        .await;
        assert_eq!(store.rev_of("lease:s"), Some(taken_at), "the second deploy's lease stands");
        let other = begun(&b, "s", "3");
        assert!(matches!(b.claim(&other, "s").await, Claim::SessionBusy));
        // And a renewal keeps it under that number.
        tokio::time::sleep(quick().renew_every * 3).await;
        assert_eq!(store.rev_of("lease:s"), Some(taken_at));
        assert!(!next.stop().is_cancelled());
        drop(hold);
    }

    // A claim that gets no answer may have been stored all the same. The
    // deploy is refused, and what its claim left is taken off the record
    // with the refusal, so that no node is told of a deploy that never
    // began. By that claim's own numbers: where it was not stored, what
    // stands under its keys is something else, and is left.
    #[tokio::test]
    async fn a_claim_whose_answer_was_lost_is_taken_off_the_record() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = begun(&a, "s", "1");
        store.lose_answer.store(true, SeqCst);
        assert!(matches!(a.claim(&job, "s").await, Claim::Unavailable(_)));
        assert!(store.job(job.key()).is_some() && store.lease_of("s").is_some(), "stored");
        a.end(&job, JobEnd::Refused("it could not be claimed".into())).await;
        assert!(store.job(job.key()).is_none(), "the record of a deploy that never began");
        assert_eq!(store.lease_of("s"), None, "and its session's lease");
        let pointer = format!("asked:{}", wanted("1"));
        assert!(store.held(&pointer).is_none(), "and the pointer to it");
        let again = begun(&b, "s", "1");
        assert!(matches!(b.claim(&again, "s").await, Claim::Ours), "asked afresh, anywhere");
        b.end(&again, ran("deployed")).await;

        // Not stored: an earlier process's record of the deploy stands under
        // the key, and is not this claim's to remove.
        let stored = format!("job:{}", key("t", "2").as_str());
        store.put(&stored, "a", 7, b"an earlier process's record");
        let job = begun(&a, "t", "2");
        store.down.store(true, SeqCst);
        assert!(matches!(a.claim(&job, "t").await, Claim::Unavailable(_)));
        store.down.store(false, SeqCst);
        a.end(&job, JobEnd::Refused("it could not be claimed".into())).await;
        assert_eq!(store.rev_of(&stored), Some(7), "left as it stood");
    }

    // A claim that got no answer may be stored yet, after a withdrawal that
    // found nothing to take: the call that carried it is still on its way.
    // So the withdrawal goes on, by the same numbers, for as long as that
    // call can land, and takes the claim off when it does.
    #[tokio::test]
    async fn a_claim_that_lands_after_its_withdrawal_is_taken_off_too() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = begun(&a, "s", "1");
        store.hold_claim.store(true, SeqCst);
        assert!(matches!(a.claim(&job, "s").await, Claim::Unavailable(_)));
        a.end(&job, JobEnd::Refused("it could not be claimed".into())).await;
        assert!(store.job(job.key()).is_none(), "nothing there yet for the withdrawal to take");

        store.land_claim().await;
        assert!(store.job(job.key()).is_some() && store.lease_of("s").is_some(), "it landed");
        settled("the late claim is taken off the record", || {
            store.job(job.key()).is_none() && store.lease_of("s").is_none()
        })
        .await;
        // The same call, anywhere, asks afresh.
        let again = begun(&b, "s", "1");
        assert!(matches!(b.claim(&again, "s").await, Claim::Ours));
    }

    // What a running deploy sends may be stored late too: a renewal of its
    // lease that got no answer carries the record and the lease, and stores
    // both again where it finds neither. A deploy refused after that (its
    // run turned the bundle down) is taken off the record, and stays off:
    // the withdrawal goes on for as long as that renewal can land.
    #[tokio::test]
    async fn a_renewal_that_lands_after_the_withdrawal_is_taken_off_too() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        store.hold_publish.store(true, SeqCst);
        let hold = a.hold_lease(&job);
        settled("a renewal is sent, and gets no answer", || store.holds_publish()).await;
        drop(hold);
        a.end(&job, JobEnd::Refused("the bundle is outside the rule".into())).await;
        assert!(store.job(job.key()).is_none() && store.lease_of("s").is_none(), "withdrawn");

        store.land_publish().await;
        assert!(store.job(job.key()).is_some() && store.lease_of("s").is_some(), "it landed");
        settled("the late renewal is taken off the record", || {
            store.job(job.key()).is_none() && store.lease_of("s").is_none()
        })
        .await;
        // The same call, anywhere, asks afresh.
        let again = begun(&b, "s", "1");
        assert!(matches!(b.claim(&again, "s").await, Claim::Ours));
    }

    // The end a node gave a deploy its earlier process left running keeps
    // its number where it is written. The process that starts over it
    // publishes it under that number still: where that earlier process's
    // own last word has landed since, what it says stands.
    #[tokio::test]
    async fn a_recovered_end_keeps_its_number_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let stored = format!("job:{}", job.key().as_str());
        let read_at = store.rev_of(&stored).unwrap();
        {
            let after = Jobs::kept_in(dir.path()).unwrap();
            after.shared_through(store.node("a", quick()));
            let found = after.find_shared(job.key(), None).await.own;
            assert!(matches!(found, Some(Began::CutOff(_))));
            settled("the cut-off deploy is said so on record", || {
                store.job(job.key()).is_some_and(|record| !record["end"].is_null())
            })
            .await;
        }
        // The earlier process's last word lands: what the deploy came to.
        let mut genuine = store.job(job.key()).unwrap();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());

        // The node starts again, over the end it made, and publishes what
        // it holds as every start does.
        let later = Jobs::kept_in(dir.path()).unwrap();
        assert!(later.get(job.key()).is_some_and(|job| job.has_ended()), "read from disk");
        let writes = store.writes.load(SeqCst);
        later.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(store.writes.load(SeqCst), writes, "nothing was written over it");
        assert_eq!(store.rev_of(&stored), Some(read_at + 1));
        assert_eq!(store.job(job.key()).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
    }

    // A result that cannot be said yet is tried again for as long as it is
    // kept, and that does not keep the registry: a server dropped with a
    // result unsaid lets go of its directory.
    #[tokio::test]
    async fn a_result_unsaid_does_not_keep_the_registry() {
        let store = Arc::new(Store::default());
        let jobs = node(&store, "a");
        let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
        store.down.store(true, SeqCst);
        jobs.end(&job, ran("deployed")).await;
        let weak = jobs.downgrade();
        drop((jobs, job));
        settled("the registry is not kept by its own retries", || weak.upgrade().is_none()).await;
    }

    // What a node holds is published one record after another, and the
    // registry is held for one at a time: a server dropped while the store
    // is slow to answer waits for the publish that is on its way, not for
    // every one behind it.
    #[tokio::test]
    async fn publishing_what_is_kept_holds_the_registry_for_one_record_at_a_time() {
        let store = Arc::new(Store::default());
        let jobs = node(&store, "a");
        for attempt in ["1", "2", "3"] {
            let job = store_claimed(&jobs, begun(&jobs, "s", attempt), "s").await;
            jobs.end(&job, ran("deployed")).await;
        }
        let gate = store.gate_publishes();
        let writes = store.writes.load(SeqCst);
        jobs.republish();
        settled("the first result is on its way", || store.waiting.load(SeqCst) == 1).await;
        let weak = jobs.downgrade();
        drop(jobs);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(weak.upgrade().is_some(), "held while that publish is on its way");

        gate.add_permits(1);
        settled("the registry is let go of once it has been answered", || weak.upgrade().is_none())
            .await;
        assert_eq!(store.writes.load(SeqCst), writes + 1, "and nothing more is published");
        assert_eq!(store.waiting.load(SeqCst), 0);
    }

    // A node that cannot run a deploy (it holds no such bundle) reads what
    // all of the store holds before it says so. A replica that shows no
    // record of the deploy does not make it one that never began: another
    // node runs it. And a store that gives no answer is not told from one
    // that holds nothing by guessing.
    #[tokio::test]
    async fn a_deploy_a_hint_shows_nothing_of_is_confirmed_by_consensus() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let running = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        store.withheld.store(true, SeqCst);
        assert!(b.find_shared(running.key(), None).await.own.is_none(), "the hint shows nothing");
        let here = begun(&b, "s", "1");
        match b.confirm(&here).await {
            Confirmed::Began(Began::Running { node, .. }) => assert_eq!(node.as_deref(), Some("a")),
            _ => panic!("a deploy that runs on another node was taken for one that never began"),
        }
        assert_eq!(here.node().as_deref(), Some("a"), "it stands for a's deploy");
        let none = begun(&b, "s", "2");
        assert!(matches!(b.confirm(&none).await, Confirmed::Absent));
        store.down.store(true, SeqCst);
        assert!(matches!(b.confirm(&none).await, Confirmed::Unknown(_)));
    }

    // A result that is kept no more shares nothing, though something still
    // tries to say it: its time ran out with its end unsaid, and the same
    // call has begun a job in its place. What that job stored is not
    // written over by the old one's last try.
    #[tokio::test]
    async fn a_retry_of_a_forgotten_job_writes_nothing_over_the_one_in_its_place() {
        let store = Arc::new(Store::default());
        let a = node(&store, "a");
        let old = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        store.down.store(true, SeqCst);
        a.end(&old, ran("failed")).await;
        store.down.store(false, SeqCst);
        // Its time is up, and the same call comes again.
        a.forget(&old);
        let new = begun(&a, "s", "1");
        assert!(matches!(a.claim(&new, "s").await, Claim::Ours), "its own leftover: stored over");
        let stored = format!("job:{}", new.key().as_str());
        let claimed_at = store.rev_of(&stored).unwrap();
        // Past the old job's next try.
        tokio::time::sleep(Duration::from_millis(1_400)).await;
        assert_eq!(store.rev_of(&stored), Some(claimed_at));
        assert!(store.job(new.key()).unwrap()["end"].is_null(), "the new deploy runs, on record");
    }

    // The end a node makes for a deploy its earlier process left running is
    // an end like any other: tried until the store has taken it, not once.
    #[tokio::test]
    async fn a_recovered_end_is_tried_until_it_is_taken() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let after = node(&store, "a");
        store.writes_down.store(true, SeqCst);
        assert!(matches!(after.find_shared(job.key(), None).await.own, Some(Began::CutOff(_))));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(store.job(job.key()).unwrap()["end"].is_null(), "not said yet");
        store.writes_down.store(false, SeqCst);
        settled("the cut-off deploy is said so on record", || {
            store.job(job.key()).is_some_and(|record| !record["end"].is_null())
        })
        .await;
    }

    // What all of the store holds is asked by what was asked too. The same
    // user under a later session has another key: a result under the
    // earlier one is taken in, for the tool to show them if it is theirs,
    // and a deploy that has not ended there is said to be on record, with
    // the alias its record gives, where a hint showed nothing of either.
    #[tokio::test]
    async fn a_deploy_under_an_earlier_session_is_confirmed_by_what_was_asked() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let ended = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        a.end(&ended, ran("deployed")).await;
        let running = begun(&a, "u", "2");
        let alias = JobKey::new("principal:aaaaa-aa", &wanted("2"));
        assert!(a.claim_alias(&running, alias.clone()).is_none());
        store_claimed(&a, running, "u").await;
        store.withheld.store(true, SeqCst);

        // A result: taken in, and from then on found here by what was asked.
        let later = begun(&b, "a later session", "1");
        assert!(!b.asked_besides(&later));
        assert!(matches!(b.confirm(&later).await, Confirmed::Absent));
        assert!(b.get(ended.key()).is_some_and(|job| job.has_ended()), "taken in");
        assert!(b.asked_besides(&later), "for the tool to match with the caller's principal");
        // One that runs: on record, under the alias its record gives.
        let later = begun(&b, "another later session", "2");
        match b.confirm(&later).await {
            Confirmed::Asked { alias: on_record, end: None } => {
                assert_eq!(on_record.as_deref(), Some(alias.as_str()))
            }
            _ => panic!("a deploy that runs under an earlier session was taken for none"),
        }
        // Nothing asked for is nothing found.
        let never = begun(&b, "a later session", "3");
        assert!(matches!(b.confirm(&never).await, Confirmed::Absent));
    }

    // A result that could not be published when the node came to share (the
    // store out of reach, or nothing to seal with yet) is tried again until
    // it is stored, and the task that tries does not keep the registry.
    #[tokio::test]
    async fn a_result_not_published_at_the_start_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let ended = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let ended = begun(&jobs, "s", "1");
            jobs.save(&ended).await.unwrap();
            jobs.end(&ended, ran("deployed")).await;
            ended.key().clone()
        };
        let store = Arc::new(Store::default());
        store.down.store(true, SeqCst);
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(store.job(&ended).is_none(), "nothing could be stored");
        store.down.store(false, SeqCst);
        settled("the result is published once the store answers", || {
            store.job(&ended).is_some_and(|record| !record["end"].is_null())
        })
        .await;

        // Let go of while results still wait: the registry goes.
        store.down.store(true, SeqCst);
        jobs.republish();
        let weak = jobs.downgrade();
        drop(jobs);
        settled("the registry is not kept by its own task", || weak.upgrade().is_none()).await;
    }

    /// `job`, claimed by `jobs` for `session`.
    async fn store_claimed(jobs: &Jobs, job: Arc<Job>, session: &str) -> Arc<Job> {
        assert!(matches!(jobs.claim(&job, session).await, Claim::Ours));
        job
    }

    // The same user under a later session, on a node that has never heard of
    // the deploy: found by what was asked, and theirs by the principal they
    // deploy as.
    #[tokio::test]
    async fn a_result_is_found_from_any_node_by_what_was_asked() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = begun(&a, "s1", "1");
        let alias = JobKey::new("principal:p", &wanted("1"));
        assert!(a.claim_alias(&job, alias.clone()).is_none());
        store_claimed(&a, job.clone(), "s1").await;

        // While it runs, it is its own session's to follow.
        let later = key("s2", "1");
        let found = b.find_shared(&later, Some(&wanted("1"))).await;
        assert!(found.own.is_none() && !found.asked);

        a.end(&job, ran("deployed")).await;
        let found = b.find_shared(&later, Some(&wanted("1"))).await;
        assert!(found.own.is_none() && found.asked);
        assert!(b.knows_asked(&wanted("1")));
        let theirs = b.by_alias(&alias).expect("found by the principal it signs as");
        assert_eq!(status_of(&theirs.view().end.unwrap()), "deployed");
        assert!(b.by_alias(&JobKey::new("principal:q", &wanted("1"))).is_none());
    }

    // A deploy a node ends for an earlier process of its own stays the
    // user's it was. The job that comes to stand for it does so before it
    // has asked who its caller is, so it takes the alias the record gives:
    // what it publishes as cut off names that user still, and they find it
    // after their next sign-in, on any node.
    #[tokio::test]
    async fn a_deploy_cut_off_stays_the_users_it_was() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = begun(&before, "s1", "1");
        let alias = JobKey::new("principal:p", &wanted("1"));
        assert!(before.claim_alias(&job, alias.clone()).is_none());
        store_claimed(&before, job.clone(), "s1").await;
        assert_eq!(store.job(job.key()).unwrap()["alias"], alias.as_str());

        // The node is back without its records, and asked to begin it.
        let after = node(&store, "a");
        let again = begun(&after, "s1", "1");
        match after.claim(&again, "s1").await {
            Claim::Began(Began::CutOff(end)) => after.end(&again, end).await,
            _ => panic!("a deploy cut off was begun again, or taken for another node's"),
        }
        let shared = store.job(job.key()).unwrap();
        assert_eq!(shared["end"]["Ran"]["output"]["status"], "interrupted");
        assert_eq!(shared["alias"], alias.as_str(), "published as that user's");
        assert!(after.by_alias(&alias).is_some_and(|theirs| Arc::ptr_eq(&theirs, &again)));

        // The same user under a later session, on a node that never heard
        // of the deploy.
        let b = node(&store, "b");
        let found = b.find_shared(&key("s2", "1"), Some(&wanted("1"))).await;
        assert!(found.own.is_none() && found.asked);
        let theirs = b.by_alias(&alias).expect("found by the principal it signs as");
        assert_eq!(status_of(&theirs.view().end.unwrap()), "interrupted");
    }

    // What a registry already holds is published when it comes to share: a
    // node back from a restart says what its deploys came to.
    #[tokio::test]
    async fn what_a_registry_kept_is_published_when_it_is_shared() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let (ended, cut) = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let ended = begun(&jobs, "s", "1");
            jobs.save(&ended).await.unwrap();
            jobs.end(&store_claimed(&jobs, ended.clone(), "s").await, ran("deployed")).await;
            let cut = begun(&jobs, "s", "2");
            jobs.save(&store_claimed(&jobs, cut.clone(), "s").await).await.unwrap();
            (ended.key().clone(), cut.key().clone())
        };
        assert!(store.job(&cut).unwrap()["end"].is_null(), "running, by its record");

        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node("a", quick()));
        settled("the deploy cut off is said so on record", || {
            store
                .job(&cut)
                .is_some_and(|record| record["end"]["Ran"]["output"]["status"] == "interrupted")
        })
        .await;
        assert_eq!(store.job(&ended).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
    }

    // A node's name changes when it joins a fleet. A deploy its earlier
    // process left running under the old name is still its own to settle.
    #[tokio::test]
    async fn a_deploy_cut_off_is_settled_after_its_node_is_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&store_claimed(&jobs, job, "s").await).await.unwrap();
        }
        let later = Jobs::kept_in(dir.path()).unwrap();
        later.shared_through(store.node("renamed", quick()));
        settled("it is settled under the new name", || !later.unsettled("/b.tar.gz")).await;
    }

    // This disk can be behind the record: a deploy's result is published
    // though its write here failed. The process that starts over the
    // checkpoint before it takes the deploy for cut off, and asks the record
    // before it says so there: the result on record is what the deploy came
    // to, the job takes it, and nothing is written over it.
    #[tokio::test]
    async fn a_start_asks_the_record_before_it_says_a_deploy_was_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&job).await.unwrap();
            let path = dir.path().join(format!("{}.json", job.key().as_str()));
            let checkpoint = std::fs::read(&path).unwrap();
            jobs.end(&store_claimed(&jobs, job.clone(), "s").await, ran("deployed")).await;
            // The result did not reach the disk: what is there is the
            // deploy as it ran.
            std::fs::write(&path, checkpoint).unwrap();
            job.key().clone()
        };
        let stored = format!("job:{}", key.as_str());
        let rev = store.rev_of(&stored).unwrap();
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "deployed");

        let status = |jobs: &Jobs| status_of(&jobs.get(&key).unwrap().view().end.unwrap());
        let later = Jobs::kept_in(dir.path()).unwrap();
        assert_eq!(status(&later), "interrupted", "by this disk alone");
        let writes = store.writes.load(SeqCst);
        later.shared_through(store.node("a", quick()));
        settled("the result on record is what the deploy came to", || status(&later) == "deployed")
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.writes.load(SeqCst), writes, "nothing was written over it");
        assert_eq!(store.rev_of(&stored), Some(rev));
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
        // And it is on this disk now: the next start reads it, and has
        // nothing to ask.
        drop(later);
        let reads = store.reads.load(SeqCst);
        let again = Jobs::kept_in(dir.path()).unwrap();
        assert_eq!(status(&again), "deployed");
        again.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.reads.load(SeqCst), reads);
    }

    // A deploy that was cut off with its process is said so on record at
    // the number its record was read at, not under a new one: what the
    // earlier process sent last, should it land after, is the newer word
    // and stands. And a start that cannot ask the record says nothing there
    // until it can.
    #[tokio::test]
    async fn a_deploy_cut_off_is_said_so_over_the_state_that_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&store_claimed(&jobs, job.clone(), "s").await).await.unwrap();
            job.key().clone()
        };
        let stored = format!("job:{}", key.as_str());
        let read_at = store.rev_of(&stored).unwrap();

        store.down.store(true, SeqCst);
        let later = Jobs::kept_in(dir.path()).unwrap();
        later.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        store.down.store(false, SeqCst);
        assert!(store.job(&key).unwrap()["end"].is_null(), "not said before it could be asked");
        settled("the deploy cut off is said so on record", || {
            store
                .job(&key)
                .is_some_and(|record| record["end"]["Ran"]["output"]["status"] == "interrupted")
        })
        .await;
        assert_eq!(store.rev_of(&stored), Some(read_at), "over the state read, under its number");

        // The earlier process's own last word lands: it is the newer one.
        let mut genuine = store.job(&key).unwrap();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());
        later.republish();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(store.rev_of(&stored), Some(read_at + 1));
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
    }

    // What a start makes of a deploy is not handed to another node with the
    // upload before it has been set against the shared record: the record
    // may hold what the deploy really came to, and a node that took the
    // start's reading in would know the deploy by it and take nothing in
    // after. A registry that shares nothing hands on what it has, as ever.
    #[tokio::test]
    async fn an_end_a_start_made_is_handed_on_only_once_it_is_settled() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&store_claimed(&jobs, job.clone(), "s").await).await.unwrap();
        }
        let later = Jobs::kept_in(dir.path()).unwrap();
        assert_eq!(later.results_of("/b.tar.gz").len(), 1, "where nothing is shared");
        assert!(!later.unsettled("/b.tar.gz"), "nor is anything to be settled there");
        store.down.store(true, SeqCst);
        later.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(later.results_of("/b.tar.gz").is_empty(), "not before the record was asked");
        // Nor does a deploy take the upload meanwhile: the one before it may
        // have used it up.
        assert!(later.unsettled("/b.tar.gz") && !later.unsettled("/another.tar.gz"));
        store.down.store(false, SeqCst);
        settled("it is handed on once it is settled", || !later.results_of("/b.tar.gz").is_empty())
            .await;
        assert!(!later.unsettled("/b.tar.gz"));
        let handed = later.results_of("/b.tar.gz");
        assert!(handed[0].get("presumed").is_none(), "as a result like any other: {handed:?}");
    }

    // An end an earlier start gave a deploy is on record at the number that
    // start read. A later start that finds it there, and not on its disk,
    // takes it with that number, and keeps to it: what it publishes from
    // then on is never stored over a later word of the process that ran
    // the deploy.
    #[tokio::test]
    async fn an_end_taken_from_the_record_keeps_the_number_it_is_pinned_to() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&store_claimed(&jobs, job.clone(), "s").await).await.unwrap();
            job.key().clone()
        };
        let stored = format!("job:{}", key.as_str());
        let read_at = store.rev_of(&stored).unwrap();
        // The end an earlier start made, stored at the number it read, and
        // not written here.
        let mut recovered = store.job(&key).unwrap();
        recovered["end"] = serde_json::json!({
            "Ran": { "output": { "status": "interrupted" }, "is_error": true }
        });
        recovered["ended_at"] = now().into();
        recovered["pinned"] = true.into();
        store.put(&stored, "a", read_at, &serde_json::to_vec(&recovered).unwrap());

        let later = Jobs::kept_in(dir.path()).unwrap();
        later.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(150)).await;
        // The last word of the process that ran the deploy lands.
        let mut genuine = recovered.clone();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());
        let stands = |when: &str| {
            assert_eq!(store.rev_of(&stored), Some(read_at + 1), "{when}");
            let status = store.job(&key).unwrap()["end"]["Ran"]["output"]["status"].clone();
            assert_eq!(status, "deployed", "{when}");
        };
        // The store is rewound, and the node publishes what it holds.
        later.republish();
        tokio::time::sleep(Duration::from_millis(150)).await;
        stands("after a republish");
        // And it starts again.
        drop(later);
        let again = Jobs::kept_in(dir.path()).unwrap();
        again.shared_through(store.node("a", quick()));
        tokio::time::sleep(Duration::from_millis(150)).await;
        stands("after a restart");
    }

    // The same holds for an end a claim finds: a node back without its
    // records, asked to begin a deploy an earlier start of it had ended on
    // record, stands for that end with the number it is pinned to.
    #[tokio::test]
    async fn an_end_a_claim_finds_keeps_the_number_it_is_pinned_to() {
        let store = Arc::new(Store::default());
        let before = node(&store, "a");
        let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
        let stored = format!("job:{}", job.key().as_str());
        let read_at = store.rev_of(&stored).unwrap();
        let mut recovered = store.job(job.key()).unwrap();
        recovered["end"] = serde_json::json!({
            "Ran": { "output": { "status": "interrupted" }, "is_error": true }
        });
        recovered["ended_at"] = now().into();
        recovered["pinned"] = true.into();
        store.put(&stored, "a", read_at, &serde_json::to_vec(&recovered).unwrap());

        let after = node(&store, "a");
        let again = begun(&after, "s", "1");
        match after.claim(&again, "s").await {
            Claim::Began(Began::Ended(end)) => after.end(&again, end).await,
            _ => panic!("the end on record was not what the claim found"),
        }
        // The last word of the process that ran the deploy lands, and the
        // node publishes what it holds.
        let mut genuine = recovered.clone();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());
        after.republish();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(store.rev_of(&stored), Some(read_at + 1));
        assert_eq!(store.job(job.key()).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
    }

    // An end an earlier start gave a deploy can be followed on record by
    // what the process that ran it said last. A replica that lags shows the
    // older one: it is read again by consensus before it is kept here, where
    // it would answer every later call. A result like any other is kept on
    // the replica's word, which costs no such read.
    #[tokio::test]
    async fn an_earlier_starts_end_is_confirmed_before_it_is_kept() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        let stored = format!("job:{}", job.key().as_str());
        let read_at = store.rev_of(&stored).unwrap();
        let mut recovered = store.job(job.key()).unwrap();
        recovered["end"] = serde_json::json!({
            "Ran": { "output": { "status": "interrupted" }, "is_error": true }
        });
        recovered["ended_at"] = now().into();
        recovered["pinned"] = true.into();
        // What the store holds by now, and what a replica still shows.
        let mut genuine = recovered.clone();
        genuine["end"]["Ran"]["output"]["status"] = "deployed".into();
        genuine["pinned"] = false.into();
        store.put(&stored, "a", read_at + 1, &serde_json::to_vec(&genuine).unwrap());
        let lagging = StoredRecord {
            bytes: serde_json::to_vec(&recovered).unwrap(),
            own: false,
            age: Duration::ZERO,
            rev: read_at,
        };
        store.stale.lock().unwrap().insert(job.key().as_str().to_string(), lagging);

        let reads = store.reads.load(SeqCst);
        match b.find_shared(job.key(), None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("the deploy's result was not read"),
        }
        assert_eq!(store.reads.load(SeqCst), reads + 1, "read again, by consensus");
        let kept = b.get(job.key()).expect("kept");
        assert_eq!(status_of(&kept.view().end.unwrap()), "deployed");

        // A result that is no such end is taken on the replica's word.
        let other = store_claimed(&a, begun(&a, "t", "2"), "t").await;
        a.end(&other, ran("deployed")).await;
        let reads = store.reads.load(SeqCst);
        assert!(matches!(b.find_shared(other.key(), None).await.own, Some(Began::Ended(_))));
        assert_eq!(store.reads.load(SeqCst), reads);
    }

    // A result the record holds is kept here to answer with while there is
    // room, within the bounds a deploy is begun within. Past them it is
    // answered from the record and not kept: the results of every node's
    // deploys do not come to fill the node that is asked for them.
    #[tokio::test]
    async fn a_result_on_record_is_kept_here_only_while_there_is_room() {
        let store = Arc::new(Store::default());
        let (a, b, c) = (node(&store, "a"), node(&store, "b"), node(&store, "c"));
        let job = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        a.end(&job, ran("deployed")).await;
        // b keeps as many jobs of this session as one session gets.
        for n in 0..MAX_JOBS_PER_OWNER {
            begun(&b, "s", &format!("other {n}"));
        }
        match b.find_shared(job.key(), None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("the result was not read"),
        }
        assert!(b.get(job.key()).is_none(), "answered from the record, and not kept");
        // That its upload is used up is kept all the same: by the word
        // alone, which takes no result's place.
        assert!(b.used_up("/b.tar.gz"));
        // Where there is room, it is kept.
        assert!(matches!(c.find_shared(job.key(), None).await.own, Some(Began::Ended(_))));
        assert!(c.get(job.key()).is_some());
    }

    // A user who signed in again asks for a deploy their earlier session
    // ran, of a node that has no room to keep its result. The result is not
    // lost to them for that: both looks hand on what the deploy came to and
    // the alias its record gives, for the caller to be answered with if the
    // alias is theirs. Nothing of it is kept.
    #[tokio::test]
    async fn a_result_under_an_earlier_session_with_no_room_here_goes_to_the_caller() {
        let store = Arc::new(Store::default());
        let (a, b, c) = (node(&store, "a"), node(&store, "b"), node(&store, "c"));
        let job = begun(&a, "s1", "1");
        let alias = JobKey::new("principal:p", &wanted("1"));
        assert!(a.claim_alias(&job, alias.clone()).is_none());
        a.end(&store_claimed(&a, job.clone(), "s1").await, ran("deployed")).await;
        // b keeps as many jobs of that earlier session as one session gets.
        for n in 0..MAX_JOBS_PER_OWNER {
            begun(&b, "s1", &format!("other {n}"));
        }

        // By the hint a call takes first.
        let found = b.find_shared(&key("s2", "1"), Some(&wanted("1"))).await;
        assert!(found.own.is_none() && !found.asked);
        match found.unkept {
            Some((Some(on_record), end)) => {
                assert_eq!(on_record, alias.as_str());
                assert_eq!(status_of(&end), "deployed");
            }
            _ => panic!("what the deploy came to was dropped"),
        }
        // And by what all of the store holds, for a deploy the node cannot
        // run.
        let later = begun(&b, "s2", "1");
        match b.confirm(&later).await {
            Confirmed::Asked { alias: Some(on_record), end: Some(end) } => {
                assert_eq!(on_record, alias.as_str());
                assert_eq!(status_of(&end), "deployed");
            }
            _ => panic!("the deploy was taken for none, or for one that runs"),
        }
        assert!(b.get(job.key()).is_none() && b.by_alias(&alias).is_none(), "kept nowhere here");

        // Where there is room it is taken in, and found by its alias.
        let found = c.find_shared(&key("s2", "1"), Some(&wanted("1"))).await;
        assert!(found.asked && found.unkept.is_none());
        let later = begun(&c, "s2", "1");
        assert!(matches!(c.confirm(&later).await, Confirmed::Absent));
        assert!(c.by_alias(&alias).is_some());
    }

    // A node that recorded a call and went before it claimed the deploy
    // comes back to a place kept on its disk, for a deploy another node
    // then claimed and ran. That place is nothing a call is answered from:
    // it is given up at the start, and the deploy is the other node's to
    // answer for, followed while it runs and taken in once it has ended.
    // What recorded a canister as created is the one trace of that, and
    // stays.
    #[tokio::test]
    async fn a_place_kept_for_a_deploy_another_node_ran_is_given_up_at_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let (never_ran, created) = {
            let a = Jobs::kept_in(dir.path()).unwrap();
            a.shared_through(store.node("a", quick()));
            let never_ran = begun(&a, "s", "1");
            a.save(&never_ran).await.unwrap();
            // And one that ran here unclaimed (the nodes shared nothing
            // yet), as far as a canister.
            let created = begun(&a, "t", "2");
            let ids = BTreeMap::from([
                ("given".to_string(), "aaaaa-aa".to_string()),
                ("created".to_string(), "2vxsx-fae".to_string()),
            ]);
            assert!(created.set_ids(ids));
            a.save(&created).await.unwrap();
            (never_ran.key().clone(), created.key().clone())
        };
        // The same calls reach b, which claims both.
        let b = node(&store, "b");
        let theirs = store_claimed(&b, begun(&b, "s", "1"), "s").await;
        store_claimed(&b, begun(&b, "t", "2"), "t").await;

        let a = Jobs::kept_in(dir.path()).unwrap();
        assert!(a.get(&never_ran).is_some_and(|job| job.has_ended()), "cut off, by this disk");
        let writes = store.writes.load(SeqCst);
        a.shared_through(store.node("a", quick()));
        settled("the place kept for it is given up", || a.get(&never_ran).is_none()).await;
        assert!(!dir.path().join(format!("{}.json", never_ran.as_str())).exists());
        assert!(matches!(a.find_shared(&never_ran, None).await.own, Some(Began::Running { .. })));
        b.end(&theirs, ran("deployed")).await;
        match a.find_shared(&never_ran, None).await.own {
            Some(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("b's result was not read"),
        }
        assert_eq!(a.get(&never_ran).unwrap().node().as_deref(), Some("b"));

        // What created a canister is kept, and written nowhere.
        let kept = a.get(&created).expect("the one trace of the canister");
        assert_eq!(status_of(&kept.view().end.unwrap()), "interrupted");
        assert_eq!(kept.view().ids.len(), 2);
        assert_eq!(store.job(&created).unwrap()["node"], "b");
        assert_eq!(store.writes.load(SeqCst), writes + 1, "b's end alone was written");
    }

    // Where the other node has run the deploy to its end by the time this
    // one is back, what it came to is taken in the place that was kept: the
    // same call is answered with it here, and an upload that deploy used up
    // is known here to be used up. What recorded a canister as created is
    // kept as it is, with the word that the deploy on record succeeded.
    #[tokio::test]
    async fn a_place_kept_takes_what_another_nodes_deploy_came_to() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let (never_ran, created) = {
            let a = Jobs::kept_in(dir.path()).unwrap();
            a.shared_through(store.node("a", quick()));
            let never_ran = begun(&a, "s", "1");
            a.save(&never_ran).await.unwrap();
            let created = begun(&a, "t", "2");
            let ids = BTreeMap::from([
                ("given".to_string(), "aaaaa-aa".to_string()),
                ("created".to_string(), "2vxsx-fae".to_string()),
            ]);
            assert!(created.set_ids(ids));
            a.save(&created).await.unwrap();
            (never_ran.key().clone(), created.key().clone())
        };
        let b = node(&store, "b");
        b.end(&store_claimed(&b, begun(&b, "s", "1"), "s").await, ran("deployed")).await;
        b.end(&store_claimed(&b, begun(&b, "t", "2"), "t").await, ran("deployed")).await;

        let status = |jobs: &Jobs, key: &JobKey| {
            jobs.get(key).and_then(|job| job.view().end).map(|end| status_of(&end))
        };
        let on_disk = |key: &JobKey| -> serde_json::Value {
            let path = dir.path().join(format!("{}.json", key.as_str()));
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let a = Jobs::kept_in(dir.path()).unwrap();
        assert!(!a.used_up("/b.tar.gz"), "by this disk alone");
        let writes = store.writes.load(SeqCst);
        a.shared_through(store.node("a", quick()));
        settled("b's result is taken in the place kept", || {
            status(&a, &never_ran).as_deref() == Some("deployed")
        })
        .await;
        assert_eq!(a.get(&never_ran).unwrap().node().as_deref(), Some("b"));
        assert!(a.used_up("/b.tar.gz"));
        // The one trace of a canister is kept as it is, and the word that
        // the deploy on record succeeded is kept beside the records: by it
        // alone, where no result here says so.
        let used_up = || -> serde_json::Value {
            std::fs::read(dir.path().join(USED_UP_FILE))
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default()
        };
        settled("the word that its upload is used up is kept", || used_up()["/b.tar.gz"].is_u64())
            .await;
        assert_eq!(status(&a, &created).as_deref(), Some("interrupted"));
        assert_eq!(a.get(&created).unwrap().view().ids.len(), 2);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(store.writes.load(SeqCst), writes, "nothing of a's is written over b's");
        // On this disk too: the next start has it before it asks anything.
        drop(a);
        let again = Jobs::kept_in(dir.path()).unwrap();
        assert_eq!(status(&again, &never_ran).as_deref(), Some("deployed"));
        assert!(again.used_up("/b.tar.gz"));
        assert_eq!(on_disk(&never_ran)["node"], "b");
    }

    // Where the other node's result was too large to share, its record is a
    // stub: nothing to answer the same call with, which that node has. The
    // place kept here is given up for that, and where the stub says the
    // deploy succeeded, the word that its upload is used up is kept first:
    // on disk, under a key no call has, so it answers nothing and keeps the
    // bundle from another deploy.
    #[tokio::test]
    async fn a_place_given_up_for_a_stub_leaves_word_that_the_upload_is_used_up() {
        for (status, is_error) in [("deployed", false), ("failed", true)] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::default());
            let key = {
                let a = Jobs::kept_in(dir.path()).unwrap();
                a.shared_through(store.node("a", quick()));
                let job = begun(&a, "s", "1");
                a.save(&job).await.unwrap();
                job.key().clone()
            };
            let b = node(&store, "b");
            store_claimed(&b, begun(&b, "s", "1"), "s").await;
            let stored = format!("job:{}", key.as_str());
            let rev = store.rev_of(&stored).unwrap() + 1;
            let mut stub = store.job(&key).unwrap();
            stub["partial"] = true.into();
            stub["ended_at"] = now().into();
            stub["end"] = serde_json::json!({
                "Ran": { "output": { "status": status }, "is_error": is_error }
            });
            store.put(&stored, "b", rev, &serde_json::to_vec(&stub).unwrap());

            let a = Jobs::kept_in(dir.path()).unwrap();
            assert!(!a.used_up("/b.tar.gz"), "{status}: by this disk alone");
            let writes = store.writes.load(SeqCst);
            a.shared_through(store.node("a", quick()));
            settled("the place kept is given up", || a.get(&key).is_none()).await;
            assert_eq!(a.used_up("/b.tar.gz"), !is_error, "{status}");
            // It is no answer to the call, which is the record's still, and
            // nothing asked finds it.
            assert!(!a.knows_asked(&wanted("1")), "{status}");
            let found = a.find_shared(&key, None).await.own;
            assert!(matches!(found, Some(Began::Elsewhere { ended: true, .. })), "{status}");
            assert!(a.get(&key).is_none(), "{status}");
            // Nor is it this node's to publish.
            a.republish();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(store.writes.load(SeqCst), writes, "{status}");
            // And it is on this disk: the next start has it.
            drop(a);
            let again = Jobs::kept_in(dir.path()).unwrap();
            assert_eq!(again.used_up("/b.tar.gz"), !is_error, "{status}");
            assert!(again.get(&key).is_none(), "{status}");
        }
    }

    // The word that an upload is used up is the upload's, not a result's: it
    // takes no deploy's place in the registry, there are only so many of
    // them, and a start has them from its disk before it can ask anything.
    #[tokio::test]
    async fn the_uploads_known_to_be_used_up_are_bounded_and_outlive_a_start() {
        let jobs = Jobs::new();
        for n in 0..MAX_USED_UP + 3 {
            jobs.use_up(&format!("bundle {n}")).await;
        }
        let known = (0..MAX_USED_UP + 3).filter(|n| jobs.used_up(&format!("bundle {n}"))).count();
        assert_eq!(known, MAX_USED_UP, "the oldest gave way");
        assert!(jobs.used_up(&format!("bundle {}", MAX_USED_UP + 2)), "not the newest");
        assert!(jobs.results_of("bundle 7").is_empty() && jobs.jobs().is_empty());

        let dir = tempfile::tempdir().unwrap();
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            assert!(!jobs.used_up("an upload"));
            jobs.use_up("an upload").await;
            assert!(jobs.used_up("an upload"));
        }
        let later = Jobs::kept_in(dir.path()).unwrap();
        assert!(later.used_up("an upload") && !later.used_up("another"));
        assert!(later.jobs().is_empty(), "and it was taken for no record");
        let left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != LOCK_FILE && name != USED_UP_FILE)
            .collect();
        assert!(left.is_empty(), "nothing was set aside or left over: {left:?}");
    }

    // Words that come at once are all on disk once each has been taken: they
    // are written one at a time, each write of the set as it stands then,
    // so none is written over by an older state of the set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn uploads_used_up_at_once_are_all_kept_across_a_start() {
        let dir = tempfile::tempdir().unwrap();
        let bundles: Vec<String> = (0..96).map(|n| format!("bundle {n}")).collect();
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let using: Vec<_> = bundles
                .iter()
                .cloned()
                .map(|bundle| {
                    let jobs = jobs.clone();
                    tokio::spawn(async move { jobs.use_up(&bundle).await })
                })
                .collect();
            for used in using {
                used.await.unwrap();
            }
        }
        let later = Jobs::kept_in(dir.path()).unwrap();
        let lost: Vec<&String> = bundles.iter().filter(|bundle| !later.used_up(bundle)).collect();
        assert!(lost.is_empty(), "not on disk: {lost:?}");
    }

    // A stub that says its deploy succeeded is no result to keep, and still
    // says that the upload is used up: however a node comes to read it, by
    // a look or by the claim of the same call, it keeps that word. A copy of
    // the upload that outlived the deploy there (the node missed the word
    // that it was done) is then not deployed again, under whatever
    // arguments. A stub of a deploy that failed says no such thing.
    #[tokio::test]
    async fn a_stub_that_says_a_deploy_succeeded_marks_its_upload_used_up() {
        for (status, is_error) in [("deployed", false), ("failed", true)] {
            let store = Arc::new(Store::default());
            let (a, b, c) = (node(&store, "a"), node(&store, "b"), node(&store, "c"));
            let job = store_claimed(&a, begun(&a, "s", "1"), "s").await;
            let stored = format!("job:{}", job.key().as_str());
            let rev = store.rev_of(&stored).unwrap() + 1;
            let mut stub = store.job(job.key()).unwrap();
            stub["partial"] = true.into();
            stub["ended_at"] = now().into();
            stub["end"] = serde_json::json!({
                "Ran": { "output": { "status": status }, "is_error": is_error }
            });
            store.put(&stored, "a", rev, &serde_json::to_vec(&stub).unwrap());

            // By a look.
            let found = b.find_shared(job.key(), None).await.own;
            assert!(matches!(found, Some(Began::Elsewhere { ended: true, .. })), "{status}");
            assert_eq!(b.used_up("/b.tar.gz"), !is_error, "{status}");
            assert!(b.get(job.key()).is_none(), "nothing of the result is kept: {status}");
            assert!(!b.knows_asked(&wanted("1")), "{status}");
            // By the claim of the same call.
            let again = begun(&c, "s", "1");
            let claimed = c.claim(&again, "s").await;
            assert!(
                matches!(claimed, Claim::Began(Began::Elsewhere { ended: true, .. })),
                "{status}"
            );
            assert_eq!(c.used_up("/b.tar.gz"), !is_error, "{status}");
        }
    }

    // A result too large to share is on record as a stub that says how the
    // deploy ended. A node that finds its own stub there, and on its disk
    // only the deploy as it ran, keeps the mapping its disk has and leaves
    // the stub: at this start, and at every one after it.
    #[tokio::test]
    async fn a_stub_of_a_result_is_written_over_by_no_start() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = begun(&jobs, "s", "1");
            jobs.save(&store_claimed(&jobs, job.clone(), "s").await).await.unwrap();
            job.key().clone()
        };
        // What the process that ran it published last, and did not write
        // here: the deploy's end, cut down to a stub.
        let stored = format!("job:{}", key.as_str());
        let rev = store.rev_of(&stored).unwrap() + 1;
        let mut stub = store.job(&key).unwrap();
        stub["partial"] = true.into();
        stub["ended_at"] = now().into();
        stub["end"] = serde_json::json!({
            "Ran": { "output": { "status": "deployed" }, "is_error": false }
        });
        store.put(&stored, "a", rev, &serde_json::to_vec(&stub).unwrap());

        for start in 1..=3 {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            // That the deploy succeeded is what the stub does say, and it is
            // kept with the end made here: the upload is used up. On disk
            // too, for a start that cannot ask.
            assert_eq!(jobs.used_up("/b.tar.gz"), start > 1, "start {start}");
            jobs.shared_through(store.node("a", quick()));
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(jobs.used_up("/b.tar.gz"), "start {start}");
            assert!(!jobs.unsettled("/b.tar.gz"), "asked, by this process: start {start}");
            // And where the store is rewound, which publishes again too.
            jobs.republish();
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(store.rev_of(&stored), Some(rev), "start {start}");
            let on_record = store.job(&key).unwrap();
            assert_eq!(on_record["end"]["Ran"]["output"]["status"], "deployed", "start {start}");
            let here = jobs.get(&key).expect("kept here");
            assert_eq!(status_of(&here.view().end.unwrap()), "interrupted");
            assert_eq!(here.view().ids.len(), 1, "with the mapping this disk has");
        }
    }

    // What is shared is bounded: a record too large loses its log, and one
    // whose mapping alone is too large says only that the deploy began,
    // where, and how it ended. Nothing is answered from that but that.
    #[tokio::test]
    async fn a_record_too_large_to_share_is_cut_down_and_said_so() {
        let store = Arc::new(Store::default());
        let (a, b) = (node(&store, "a"), node(&store, "b"));
        let job = store_claimed(&a, begun(&a, "s", "1"), "s").await;
        for _ in 0..HANDED_LOG_LINES {
            job.line("x".repeat(2 * HANDED_LINE_CHARS));
        }
        let mapping = |canisters: usize| -> BTreeMap<String, String> {
            (0..canisters).map(|i| (format!("canister-{i:06}"), "2vxsx-fae".into())).collect()
        };
        // A small mapping goes with the end of its log.
        job.set_ids(mapping(100));
        let shared: Record = serde_json::from_slice(&a.shared_record(&job).unwrap().bytes).unwrap();
        assert_eq!((shared.ids.len(), shared.log.len(), shared.partial), (100, 100, false));
        // With a mapping of thousands of canisters beside it, the log goes
        // and the mapping stays whole.
        job.set_ids(mapping(2_500));
        let record = a.shared_record(&job).unwrap();
        assert!(record.bytes.len() <= SHARED_RECORD_BYTES);
        let shared: Record = serde_json::from_slice(&record.bytes).unwrap();
        assert_eq!((shared.ids.len(), shared.log.len(), shared.partial), (2_500, 1, false));

        // A mapping that does not fit by itself is not shared in part.
        job.set_ids(mapping(4_000));
        let output = serde_json::json!({
            "status": "deployed", "environment": "ic", "attempt": 1, "elapsed_secs": 9,
            "canister_ids": mapping(4_000), "log": ["a line"],
        });
        a.end(&job, JobEnd::Ran { output, is_error: false }).await;
        let shared = store.job(job.key()).unwrap();
        assert_eq!(shared["partial"], true);
        assert!(shared["ids"].as_object().unwrap().is_empty());
        assert_eq!(shared["end"]["Ran"]["output"]["status"], "deployed");
        assert!(shared["end"]["Ran"]["output"].get("canister_ids").is_none());
        match b.find_shared(job.key(), None).await.own {
            Some(Began::Elsewhere { node, ended }) => {
                assert_eq!((node.as_deref(), ended), (Some("a"), true))
            }
            _ => panic!("a stub was answered from"),
        }
        assert!(b.get(job.key()).is_none(), "and is not taken in as a result");
        // The node that ran it has it whole.
        assert_eq!(a.get(job.key()).unwrap().view().ids.len(), 4_000);
    }

    // Where nothing is shared, nothing changes: every claim is the node's
    // own, and nothing is looked for.
    #[tokio::test]
    async fn a_registry_that_shares_nothing_claims_everything() {
        let jobs = Jobs::new();
        let job = begun(&jobs, "s", "1");
        assert!(matches!(jobs.claim(&job, "s").await, Claim::Ours));
        assert!(job.node().is_none() && !jobs.is_shared());
        let _hold = jobs.hold_lease(&job);
        jobs.publish_soon(&job);
        assert!(jobs.find_shared(job.key(), Some(&wanted("1"))).await.own.is_none());
        jobs.end(&job, ran("deployed")).await;
    }

    /// A registry whose jobs name uploads, sharing through `store` as `name`.
    fn of_uploads(store: &Arc<Store>, name: &str) -> Jobs {
        let jobs = Jobs::new();
        jobs.of_uploads();
        jobs.shared_through(store.node(name, quick()));
        jobs
    }

    // A deploy that succeeds uses its upload up, and says so on record with
    // its result. A node that never heard of that deploy (it was down as
    // another node deployed a copy) then claims no other deploy of the
    // upload, under whatever job: the claim is refused in the step that
    // would have stored it, and the node knows the upload is used up from
    // then on. A lookup says so before that, where the replica asked shows
    // the word. The same call as the one that succeeded is still answered
    // with its result, and a deploy that did not succeed says nothing.
    #[tokio::test]
    async fn a_deploy_of_an_upload_another_node_used_up_is_not_claimed() {
        let store = Arc::new(Store::default());
        let (a, b) = (of_uploads(&store, "a"), of_uploads(&store, "b"));
        let failed =
            JobEnd::Ran { output: serde_json::json!({ "status": "failed" }), is_error: true };
        let first = store_claimed(&b, begun(&b, "s", "1"), "s").await;
        b.end(&first, failed).await;
        settled("the first deploy's end is on record", || store.lease_of("s").is_none()).await;
        assert!(!store.used_up("/b.tar.gz"), "a deploy that did not succeed used nothing up");
        let second = store_claimed(&b, begun(&b, "s", "2"), "s").await;
        assert!(!store.used_up("/b.tar.gz"), "nor does one that runs");
        b.end(&second, ran("deployed")).await;
        settled("the word is on record with the result", || store.used_up("/b.tar.gz")).await;
        assert_eq!(store.lease_of("s"), None, "in the step that gave the lease up");

        // The node that never heard: told by the look, which keeps the word.
        assert!(!a.used_up("/b.tar.gz"));
        let third = key("s", "3");
        assert!(!a.find_shared(&third, None).await.used_up, "asked of no upload");
        assert!(!a.find_shared_of(&third, None, Some("/other.tar.gz")).await.used_up);
        assert!(!a.used_up("/b.tar.gz"));
        let found = a.find_shared_of(&third, Some(&wanted("3")), Some("/b.tar.gz")).await;
        assert!(found.used_up && found.own.is_none());
        assert!(a.used_up("/b.tar.gz"), "kept from then on");

        // A node whose look showed nothing is held to it by the claim.
        let c = of_uploads(&store, "c");
        store.withheld.store(true, SeqCst);
        assert!(!c.find_shared_of(&third, None, Some("/b.tar.gz")).await.used_up);
        assert!(!c.used_up("/b.tar.gz"));
        let job = begun(&c, "s", "3");
        assert!(matches!(c.claim(&job, "s").await, Claim::UsedUp));
        assert!(c.used_up("/b.tar.gz"), "and knows it from then on");
        assert!(store.job(job.key()).is_none(), "nothing of the claim was stored");
        assert_eq!(store.lease_of("s"), None);
        // The call that succeeded is answered with its result, as ever.
        let same = begun(&c, "s", "2");
        match c.claim(&same, "s").await {
            Claim::Began(Began::Ended(end)) => assert_eq!(status_of(&end), "deployed"),
            _ => panic!("the deploy that used the upload up was not found by its own call"),
        }
        // A registry whose bundles are no uploads says nothing of them, and
        // is held to nothing.
        let plain = Jobs::new();
        plain.shared_through(store.node("d", quick()));
        let job = begun(&plain, "s", "4");
        assert!(matches!(plain.claim(&job, "s").await, Claim::Ours));
    }

    // The end of a deploy is tried again at least as often as its lease is
    // renewed, for as long as the store does not take it: the lease stands
    // until the end lands or it lapses, and with a result that used the
    // upload up goes the word of that. Here the store takes nothing for
    // seventy seconds from the end, and has the result within one renewal
    // of taking writes again.
    #[tokio::test(start_paused = true)]
    async fn an_end_the_store_did_not_take_is_tried_again_within_a_renewal() {
        let store = Arc::new(Store::default());
        let jobs = Jobs::new();
        jobs.of_uploads();
        let timing = ShareTiming::default();
        jobs.shared_through(store.node("a", timing));
        let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
        store.writes_down.store(true, SeqCst);
        let ended = tokio::time::Instant::now();
        jobs.end(&job, ran("deployed")).await;
        let back = ended + Duration::from_secs(70);
        tokio::time::sleep_until(back).await;
        assert!(!store.used_up("/b.tar.gz"), "nothing was taken meanwhile");
        store.writes_down.store(false, SeqCst);
        tokio::time::sleep_until(back + timing.renew_every + Duration::from_secs(1)).await;
        assert!(store.used_up("/b.tar.gz"), "tried again within a renewal");
        assert_eq!(store.lease_of("s"), None, "and the lease given up with it");
    }

    /// Times as [`quick`], with a lease that does not lapse within a test.
    fn leased_long() -> ShareTiming {
        ShareTiming { lease_ttl: Duration::from_secs(60), ..quick() }
    }

    // A process that goes in a deploy leaves its session's lease standing,
    // and every other node refuses the session its next deploy for as long
    // as it does. The record names that lease, from the claim on, so the
    // node that ends the deploy (a later process of the one that ran it,
    // which knows it by the record alone) gives the lease up with the end.
    // Here by the look a call for the same deploy takes.
    #[tokio::test]
    async fn the_lease_of_a_deploy_cut_off_is_given_up_with_its_end() {
        let store = Arc::new(Store::default());
        let key = {
            let before = Jobs::new();
            before.shared_through(store.node("a", leased_long()));
            store_claimed(&before, begun(&before, "s", "1"), "s").await.key().clone()
        };
        assert_eq!(store.lease_of("s").as_deref(), Some("a"), "left by the process that went");
        assert!(store.job(&key).unwrap()["lease"].is_array(), "named by the record of its claim");
        let b = Jobs::new();
        b.shared_through(store.node("b", leased_long()));
        let next = begun(&b, "s", "2");
        assert!(matches!(b.claim(&next, "s").await, Claim::SessionBusy));

        // Back, with nothing on its disk, and asked for the same deploy.
        let after = Jobs::new();
        after.shared_through(store.node("a", leased_long()));
        assert!(matches!(after.find_shared(&key, None).await.own, Some(Began::CutOff(_))));
        settled("the lease is given up with the end", || store.lease_of("s").is_none()).await;
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "interrupted");
        assert!(store.job(&key).unwrap()["lease"].is_null(), "and no longer named");
        // The session's next deploy is another node's to claim at once.
        assert!(matches!(b.claim(&next, "s").await, Claim::Ours));
        assert_eq!(store.lease_of("s").as_deref(), Some("b"));
    }

    // An end the store does not take gives nothing up, and the next try
    // gives the lease up all the same: it is named until a write that gives
    // it up has been taken.
    #[tokio::test]
    async fn the_lease_of_a_deploy_cut_off_is_given_up_by_the_try_that_lands() {
        let store = Arc::new(Store::default());
        let key = {
            let before = Jobs::new();
            before.shared_through(store.node("a", leased_long()));
            store_claimed(&before, begun(&before, "s", "1"), "s").await.key().clone()
        };
        let after = Jobs::new();
        after.shared_through(store.node("a", leased_long()));
        store.writes_down.store(true, SeqCst);
        assert!(matches!(after.find_shared(&key, None).await.own, Some(Began::CutOff(_))));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(store.lease_of("s").as_deref(), Some("a"), "the end was not taken");
        store.writes_down.store(false, SeqCst);
        settled("the lease is given up by the try that lands", || store.lease_of("s").is_none())
            .await;
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "interrupted");
    }

    // The same where the claim of the same call is what finds the deploy,
    // the look having shown nothing: the job stands for the deploy that was
    // cut off, and its end gives that deploy's lease up.
    #[tokio::test]
    async fn the_lease_of_a_deploy_cut_off_is_given_up_where_its_claim_finds_it() {
        let store = Arc::new(Store::default());
        {
            let before = Jobs::new();
            before.shared_through(store.node("a", leased_long()));
            store_claimed(&before, begun(&before, "s", "1"), "s").await;
        }
        let after = Jobs::new();
        after.shared_through(store.node("a", leased_long()));
        let job = begun(&after, "s", "1");
        let Claim::Began(Began::CutOff(end)) = after.claim(&job, "s").await else {
            panic!("the deploy an earlier process left running was not found cut off");
        };
        assert_eq!(store.lease_of("s").as_deref(), Some("a"), "until the end is said");
        after.end(&job, end).await;
        settled("the lease is given up with the end", || store.lease_of("s").is_none()).await;
    }

    // And at a start over the disk the deploy was recorded on, with no call
    // asking: the end the start gives the deploy is set against the record,
    // published, and the lease given up with it. The disk can be behind the
    // record here (the process went between its claim and its next write),
    // and the lease is then the one the record names.
    #[tokio::test]
    async fn the_lease_of_a_deploy_cut_off_is_given_up_by_the_start_that_settles_it() {
        for written_after_the_claim in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::default());
            {
                let jobs = Jobs::kept_in(dir.path()).unwrap();
                jobs.shared_through(store.node("a", leased_long()));
                let job = begun(&jobs, "s", "1");
                jobs.save(&job).await.unwrap();
                let job = store_claimed(&jobs, job, "s").await;
                if written_after_the_claim {
                    jobs.save(&job).await.unwrap();
                }
            }
            assert_eq!(store.lease_of("s").as_deref(), Some("a"));
            let later = Jobs::kept_in(dir.path()).unwrap();
            later.shared_through(store.node("a", leased_long()));
            settled("the lease is given up by the start", || store.lease_of("s").is_none()).await;
        }
    }

    // Numbers follow the clock, and a clock can have been set back between
    // two processes of a node. The process that starts numbers what it
    // shares after every number its records carry, so a result it publishes
    // again is taken over the state the store holds of it. Begun from the
    // clock alone, it would number the result below that state, and the
    // store would refuse it for good.
    #[tokio::test]
    async fn a_start_numbers_what_it_shares_after_the_numbers_its_records_carry() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let job = begun(&jobs, "s", "1");
            jobs.save(&job).await.unwrap();
            jobs.end(&job, ran("deployed")).await;
            job.key().clone()
        };
        // As an earlier process whose clock was an hour ahead left things:
        // the result on this disk under a number that far ahead, and on the
        // store the state before it, the deploy running, under the same.
        let ahead = now_ns() + 3_600_000_000_000;
        let path = dir.path().join(format!("{}.json", key.as_str()));
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record["rev"] = ahead.into();
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        let (mut running, stored) = (record.clone(), format!("job:{}", key.as_str()));
        (running["end"], running["ended_at"]) = (serde_json::Value::Null, serde_json::Value::Null);
        store.put(&stored, "a", ahead, &serde_json::to_vec(&running).unwrap());

        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node("a", quick()));
        settled("the result is stored over the state before it", || {
            store.job(&key).is_some_and(|record| !record["end"].is_null())
        })
        .await;
        assert!(store.rev_of(&stored).is_some_and(|rev| rev > ahead), "numbered after it");
    }

    // The word that an upload is used up is written though whoever kept it
    // gave up waiting: a call under a deadline, or one its client let go
    // of. It is in memory by then, where no later call writes it (it is
    // there already), so left unwritten it would be gone with the process.
    #[tokio::test]
    async fn the_word_that_an_upload_is_used_up_is_written_though_its_caller_gave_up() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        let written = || {
            std::fs::read_to_string(dir.path().join(USED_UP_FILE))
                .is_ok_and(|words| words.contains("/b.tar.gz"))
        };
        // Another write has the turn.
        let turn = jobs.inner.writing_used_up.lock().await;
        let kept = tokio::time::timeout(Duration::from_millis(50), jobs.use_up("/b.tar.gz")).await;
        assert!(kept.is_err(), "its caller gave up while it waited for its turn");
        assert!(jobs.used_up("/b.tar.gz") && !written());
        drop(turn);
        settled("written all the same", written).await;
        // Kept a second time, there is nothing more to write: the first
        // one's write is what a start has.
        jobs.use_up("/b.tar.gz").await;
        drop(jobs);
        settled("the registry lets go of its directory", || Jobs::kept_in(dir.path()).is_ok())
            .await;
        assert!(Jobs::kept_in(dir.path()).unwrap().used_up("/b.tar.gz"));
    }

    // And after a number the store shows it of a record of its own, where
    // its disk has none: the clock of the process that stored the record was
    // ahead of this one's. Here that process went in a deploy, and left its
    // session's lease standing under such a number too. This one ends the
    // deploy, and takes that lease over for the session's next deploy: with
    // a number after the one it was shown, not one from its own clock, which
    // the store would refuse as going back.
    #[tokio::test]
    async fn a_node_numbers_what_it_stores_after_its_own_records_on_the_store() {
        let store = Arc::new(Store::default());
        let ahead = now_ns() + 3_600_000_000_000;
        {
            let before = Jobs::new();
            before.shared_through(store.node("a", leased_long()));
            let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
            // As a process whose clock was an hour ahead stored them, the
            // record naming no lease (a node from before records did).
            let stored = format!("job:{}", job.key().as_str());
            let mut record: serde_json::Value =
                serde_json::from_slice(&store.held(&stored).unwrap().1).unwrap();
            record.as_object_mut().unwrap().remove("lease");
            record["rev"] = ahead.into();
            store.put(&stored, "a", ahead, &serde_json::to_vec(&record).unwrap());
            let lease = store.held("lease:s").unwrap().1;
            store.put("lease:s", "a", ahead, &lease);
        }
        let after = Jobs::new();
        after.shared_through(store.node("a", leased_long()));
        let job = begun(&after, "s", "1");
        let Claim::Began(Began::CutOff(end)) = after.claim(&job, "s").await else {
            panic!("the deploy an earlier process left running was not found cut off");
        };
        after.end(&job, end).await;
        assert_eq!(store.lease_of("s").as_deref(), Some("a"), "the lease it names nowhere stands");
        let next = begun(&after, "s", "2");
        assert!(matches!(after.claim(&next, "s").await, Claim::Ours), "taken over, not refused");
        assert!(store.rev_of("lease:s").is_some_and(|rev| rev > ahead));
    }

    // The disk can be behind the store in number too. A result is written
    // before its last publish is numbered, and a clock set back since leaves
    // the start's own count below the store's. The store then refuses the
    // result as going back, though what it holds is the same one. The start
    // reads what stands, goes on after its number, and publishes again:
    // that publish is what seals a result again after a key was retired.
    // Not an end pinned to the number its record was read at: that one is
    // refused so as to leave a later word of the deploy standing.
    #[tokio::test]
    async fn a_result_numbered_behind_the_store_is_published_again_after_its_number() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let (same, other) = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let ended = |attempt: &'static str| {
                let jobs = jobs.clone();
                async move {
                    let job = begun(&jobs, "s", attempt);
                    jobs.save(&job).await.unwrap();
                    jobs.end(&job, ran("deployed")).await;
                    job.key().clone()
                }
            };
            (ended("1").await, ended("2").await)
        };
        // As an earlier process whose clock was an hour ahead published
        // them, each under a number this disk never had. The second is, on
        // this disk, an end a start gave a deploy cut off, pinned to the
        // number it read; on the store, the later word of the process that
        // ran the deploy.
        let ahead = now_ns() + 3_600_000_000_000;
        let on_disk = |key: &JobKey| -> serde_json::Value {
            let path = dir.path().join(format!("{}.json", key.as_str()));
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let stored = |key: &JobKey| format!("job:{}", key.as_str());
        let mut copy = on_disk(&same);
        copy["log"] = serde_json::json!(["as published before"]);
        store.put(&stored(&same), "a", ahead, &serde_json::to_vec(&copy).unwrap());
        let mut later = on_disk(&other);
        later["log"] = serde_json::json!(["a later word"]);
        store.put(&stored(&other), "a", ahead, &serde_json::to_vec(&later).unwrap());
        let mut pinned = on_disk(&other);
        (pinned["rev"], pinned["pinned"]) = (5.into(), true.into());
        let path = dir.path().join(format!("{}.json", other.as_str()));
        std::fs::write(path, serde_json::to_vec(&pinned).unwrap()).unwrap();

        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node("a", quick()));
        settled("published again, after the number that stood", || {
            store.rev_of(&stored(&same)).is_some_and(|rev| rev > ahead)
        })
        .await;
        assert_ne!(store.job(&same).unwrap()["log"], serde_json::json!(["as published before"]));
        // Time enough for the other to have been tried again, had it been.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(store.rev_of(&stored(&other)), Some(ahead), "a later word is left as it is");
        assert_eq!(store.job(&other).unwrap()["log"], serde_json::json!(["a later word"]));
    }

    // Nothing on record now is not nothing by the time an end is published:
    // another node can claim the deploy in between. The end a start gave a
    // deploy stays this disk's reading until the store has taken it. One
    // the store refuses, the deploy being another node's by then, is set
    // against that node's record like any other: here a place kept and no
    // more, which is given up. Taken for settled at the look, it would have
    // answered every later call here with a deploy cut off, beside the one
    // the other node ran.
    #[tokio::test]
    async fn an_end_published_where_nothing_stood_is_settled_once_it_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            let job = begun(&jobs, "s", "1");
            jobs.save(&job).await.unwrap();
            job.key().clone()
        };
        // Back: nothing is on record of the deploy, and its end is on its
        // way to the store, slow to answer.
        let gate = store.gate_publishes();
        let later = Jobs::kept_in(dir.path()).unwrap();
        later.shared_through(store.node("a", quick()));
        settled("the end is on its way", || store.waiting.load(SeqCst) == 1).await;
        assert!(later.unsettled("/b.tar.gz"), "this disk's reading still");
        // Meanwhile the same call reaches another node, which claims it.
        let b = node(&store, "b");
        assert!(matches!(b.claim(&begun(&b, "s", "1"), "s").await, Claim::Ours));
        gate.add_permits(8);
        settled("the place kept is given up", || later.get(&key).is_none()).await;
        assert!(!later.unsettled("/b.tar.gz"));
        assert_eq!(store.job(&key).unwrap()["node"], "b", "and the record is the other node's");

        // Where the store takes the end, it is settled then, and kept.
        let other = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let key = {
            let jobs = Jobs::kept_in(other.path()).unwrap();
            let job = begun(&jobs, "s", "1");
            jobs.save(&job).await.unwrap();
            job.key().clone()
        };
        let gate = store.gate_publishes();
        let later = Jobs::kept_in(other.path()).unwrap();
        later.shared_through(store.node("a", quick()));
        settled("the end is on its way", || store.waiting.load(SeqCst) == 1).await;
        assert!(later.unsettled("/b.tar.gz"));
        gate.add_permits(8);
        settled("settled once the store has it", || !later.unsettled("/b.tar.gz")).await;
        assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "interrupted");
        assert!(later.get(&key).is_some());
    }

    // The number read of a record of this node's own is one it goes on
    // after, by whichever way it comes to end that deploy: here by the look
    // a call takes, with nothing on its disk. The process that stored the
    // record numbered by a clock an hour ahead, and left its session's
    // lease under such a number. Taken over under a lower one, the lease
    // could be stored over by a renewal of that process still on its way.
    #[tokio::test]
    async fn a_node_goes_on_numbering_after_a_record_it_ends_by_a_look() {
        let store = Arc::new(Store::default());
        let ahead = now_ns() + 3_600_000_000_000;
        let key = {
            let before = Jobs::new();
            before.shared_through(store.node("a", leased_long()));
            let job = store_claimed(&before, begun(&before, "s", "1"), "s").await;
            let stored = format!("job:{}", job.key().as_str());
            let mut record: serde_json::Value =
                serde_json::from_slice(&store.held(&stored).unwrap().1).unwrap();
            record.as_object_mut().unwrap().remove("lease");
            record["rev"] = ahead.into();
            store.put(&stored, "a", ahead, &serde_json::to_vec(&record).unwrap());
            let lease = store.held("lease:s").unwrap().1;
            store.put("lease:s", "a", ahead, &lease);
            job.key().clone()
        };
        let after = Jobs::new();
        after.shared_through(store.node("a", leased_long()));
        assert!(matches!(after.find_shared(&key, None).await.own, Some(Began::CutOff(_))));
        let next = begun(&after, "s", "2");
        assert!(matches!(after.claim(&next, "s").await, Claim::Ours), "taken over, not refused");
        assert!(store.rev_of("lease:s").is_some_and(|rev| rev > ahead));
    }

    // A lease stands from when its claim was sent, and what watches over
    // its renewal counts from then: the claim can have been long in the
    // answering, and the process can have stood still since. Counted from
    // when the watch begins, a claim already that old would be given the
    // whole time over again, and its deploy could run on past the lease.
    #[tokio::test]
    async fn a_lease_is_watched_from_when_its_claim_was_sent() {
        let store = Arc::new(Store::default());
        let jobs = node(&store, "a");
        let timing = quick();
        let aged = |job: &Arc<Job>, by: Duration| {
            let sent = Instant::now().checked_sub(by).expect("a clock that old");
            job.state().claimed_at = Some(sent);
        };
        // Claimed most of that time ago, with no renewal taken since: the
        // deploy is stopped once the time is up from the claim.
        let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
        aged(&job, timing.give_up_after - Duration::from_millis(50));
        store.writes_down.store(true, SeqCst);
        let hold = jobs.hold_lease(&job);
        assert!(!job.lost_lease(), "not yet");
        // Well before the time would be up counted from here, whatever a
        // busy machine adds.
        let held = Instant::now();
        while !job.lost_lease() {
            assert!(held.elapsed() < timing.give_up_after * 5 / 6, "from the watch, not the claim");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(job.stop().is_cancelled());
        drop(hold);
        store.writes_down.store(false, SeqCst);
        // Claimed longer ago than that already: not begun at all.
        let job = store_claimed(&jobs, begun(&jobs, "t", "1"), "t").await;
        aged(&job, timing.give_up_after + Duration::from_millis(50));
        let hold = jobs.hold_lease(&job);
        assert!(job.lost_lease() && job.stop().is_cancelled(), "too old to begin under");
        drop(hold);
    }

    /// The record of `job` on `store`, said to have ended as `status` while
    /// it still names the lease its deploy holds: what a publish of the
    /// job's state leaves that took its end before the end itself was said
    /// (with the lease given up), by a process that went in between.
    fn ended_naming_its_lease(store: &Store, job: &JobKey, status: &str) {
        let stored = format!("job:{}", job.as_str());
        let rev = store.rev_of(&stored).unwrap();
        let mut record: serde_json::Value =
            serde_json::from_slice(&store.held(&stored).unwrap().1).unwrap();
        assert!(record["lease"].is_array(), "it names the lease: {record}");
        let end =
            serde_json::json!({ "Ran": { "output": { "status": status }, "is_error": false } });
        (record["end"], record["ended_at"], record["rev"]) = (end, now().into(), (rev + 1).into());
        store.put(&stored, "a", rev + 1, &serde_json::to_vec(&record).unwrap());
    }

    // A result on record that still names its deploy's lease has that lease
    // given up by the node whose result it is, when it comes across the
    // record: nothing of that node's publishes the result again, so the
    // lease would stand until it lapsed, and every other node would refuse
    // the session its next deploy until then. At a start, where its disk
    // has the deploy as running still (the result's write there failed);
    // and, where its disk has nothing, by the look a call takes or by the
    // claim of the same call.
    #[tokio::test]
    async fn the_lease_a_result_on_record_still_names_is_given_up() {
        for way in ["a start", "a look", "a claim"] {
            let at_a_start = way == "a start";
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::default());
            let key = {
                let before = Jobs::kept_in(dir.path()).unwrap();
                before.shared_through(store.node("a", leased_long()));
                let job = begun(&before, "s", "1");
                before.save(&job).await.unwrap();
                store_claimed(&before, job, "s").await.key().clone()
            };
            ended_naming_its_lease(&store, &key, "deployed");
            assert_eq!(store.lease_of("s").as_deref(), Some("a"));
            let b = node(&store, "b");
            let next = begun(&b, "s", "2");
            assert!(matches!(b.claim(&next, "s").await, Claim::SessionBusy));

            let after = match at_a_start {
                true => Jobs::kept_in(dir.path()).unwrap(),
                false => Jobs::new(),
            };
            after.shared_through(store.node("a", leased_long()));
            if way == "a look" {
                assert!(matches!(after.find_shared(&key, None).await.own, Some(Began::Ended(_))));
            }
            if way == "a claim" {
                let same = begun(&after, "s", "1");
                assert!(matches!(after.claim(&same, "s").await, Claim::Began(Began::Ended(_))));
                // Ended as the tool ends a job that stands for another.
                after.end(&same, ran("deployed")).await;
            }
            settled("the lease is given up", || store.lease_of("s").is_none()).await;
            // The result stands as it was stored, and is what this node
            // answers with.
            assert_eq!(store.job(&key).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
            settled("the result is this node's answer", || {
                after
                    .get(&key)
                    .and_then(|job| job.view().end)
                    .is_some_and(|end| status_of(&end) == "deployed")
            })
            .await;
            assert!(matches!(b.claim(&next, "s").await, Claim::Ours), "the session is free");
        }
    }

    // A node's own results are its own under whatever name it ran them: a
    // name is where calls are sent, and changes when a fleet is turned on.
    // What it publishes again at a start (after a snapshot load took the
    // store back, or to seal its results again after a key was retired) is
    // everything it did not take in from another node. Gone by the name
    // alone, the results it ran under an earlier one would be stored again
    // by nobody. A result it took in is the other node's to publish.
    #[tokio::test]
    async fn a_node_publishes_its_own_results_again_under_whatever_name_it_ran_them() {
        let dir = tempfile::tempdir().unwrap();
        let (own, taken_in) = {
            let store = Arc::new(Store::default());
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node("a", quick()));
            let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
            jobs.end(&job, ran("deployed")).await;
            // And a result another node ran, taken in from it.
            let c = node(&store, "c");
            let theirs = store_claimed(&c, begun(&c, "t", "1"), "t").await;
            c.end(&theirs, ran("failed")).await;
            settled("the other node's result is shared", || {
                store.job(theirs.key()).is_some_and(|record| !record["end"].is_null())
            })
            .await;
            assert_eq!(jobs.adopt(vec![store.job(theirs.key()).unwrap()]).await, 1);
            (job.key().clone(), theirs.key().clone())
        };
        // Back under another name, on a store that holds neither: as after
        // a snapshot load took it back to before they were stored.
        let store = Arc::new(Store::default());
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node("renamed", quick()));
        settled("its own result is stored again", || store.job(&own).is_some()).await;
        assert_eq!(store.job(&own).unwrap()["node"], "renamed", "under the name it has now");
        assert!(jobs.get(&taken_in).is_some(), "the other is kept here to answer with");
        // Time enough for the other to have gone too, had it been sent.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(store.job(&taken_in).is_none(), "and is the other node's to publish");
    }

    // A result this node stored itself is its own when it reads it back
    // from the record too, its disk lost: it came here as any result on
    // record does, and under the name the node had then. Left as another
    // node's by that, it would be stored again by nobody after a snapshot
    // load. A result another node stored is taken in as that node's, by
    // the same way.
    #[tokio::test]
    async fn a_result_a_node_reads_back_from_the_record_is_its_own_under_any_name() {
        let store = Arc::new(Store::default());
        let (own, theirs) = {
            let jobs = node(&store, "a");
            let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
            jobs.end(&job, ran("deployed")).await;
            let c = node(&store, "c");
            let theirs = store_claimed(&c, begun(&c, "t", "1"), "t").await;
            c.end(&theirs, ran("failed")).await;
            for key in [job.key(), theirs.key()] {
                settled("the result is shared", || {
                    store.job(key).is_some_and(|record| !record["end"].is_null())
                })
                .await;
            }
            (job.key().clone(), theirs.key().clone())
        };
        // Its own was numbered by a clock ahead of the one it has now.
        let stored = format!("job:{}", own.as_str());
        let (_, bytes) = store.held(&stored).unwrap();
        let ahead = store.rev_of(&stored).unwrap() + 1_000_000_000_000_000;
        store.put(&stored, "a", ahead, &bytes);
        // The node is back with nothing on its disk, and under another name:
        // who it is to the store is what it was.
        let dir = tempfile::tempdir().unwrap();
        {
            let jobs = Jobs::kept_in(dir.path()).unwrap();
            jobs.shared_through(store.node_as("renamed", "a", quick()));
            for key in [&own, &theirs] {
                assert!(matches!(jobs.find_shared(key, None).await.own, Some(Began::Ended(_))));
            }
            let record = jobs.get(&own).expect("taken in").record();
            assert!(!record.adopted, "its own");
            assert_eq!(record.node.as_deref(), Some("renamed"), "under the name it has now");
            assert!(jobs.next_rev() > ahead, "and numbered after what it stored before");
            let record = jobs.get(&theirs).expect("taken in").record();
            assert!(record.adopted, "the other node's");
            assert_eq!(record.node.as_deref(), Some("c"));
        }
        // A snapshot load took the store back to before either was stored.
        // The process that starts over that disk stores its own again.
        let store = Arc::new(Store::default());
        let jobs = Jobs::kept_in(dir.path()).unwrap();
        jobs.shared_through(store.node_as("renamed", "a", quick()));
        settled("its own result is stored again", || store.job(&own).is_some()).await;
        assert_eq!(store.job(&own).unwrap()["node"], "renamed");
        assert_eq!(store.job(&own).unwrap()["end"]["Ran"]["output"]["status"], "deployed");
        // Time enough for the other to have gone too, had it been sent.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(store.job(&theirs).is_none(), "the other is that node's to publish");
    }

    // Who stored a record, and what it is numbered, are read by consensus
    // before a result is made this node's own by them: a hint is one
    // replica's word, and nothing in what was sealed vouches for either. A
    // replica that gave a number past every other would have this node
    // number everything after it alike, and one claim would no longer be
    // told from the next. With no answer, the result stays as it was taken
    // in.
    #[tokio::test]
    async fn a_result_is_this_nodes_own_by_what_the_store_holds_and_not_by_a_hint() {
        let store = Arc::new(Store::default());
        let (own, theirs) = {
            let jobs = node(&store, "a");
            let job = store_claimed(&jobs, begun(&jobs, "s", "1"), "s").await;
            jobs.end(&job, ran("deployed")).await;
            let c = node(&store, "c");
            let theirs = store_claimed(&c, begun(&c, "t", "1"), "t").await;
            c.end(&theirs, ran("failed")).await;
            for key in [job.key(), theirs.key()] {
                settled("the result is shared", || {
                    store.job(key).is_some_and(|record| !record["end"].is_null())
                })
                .await;
            }
            (job.key().clone(), theirs.key().clone())
        };
        // A replica shows both as this node's, numbered past every other.
        let lying = |key: &JobKey| {
            let (_, bytes) = store.held(&format!("job:{}", key.as_str())).unwrap();
            let shown = StoredRecord { bytes, own: true, age: Duration::ZERO, rev: u64::MAX };
            store.stale.lock().unwrap().insert(key.as_str().to_string(), shown);
        };
        lying(&own);
        lying(&theirs);
        let stored = store.rev_of(&format!("job:{}", own.as_str())).unwrap();

        let jobs = Jobs::new();
        jobs.shared_through(store.node_as("renamed", "a", quick()));
        for key in [&own, &theirs] {
            assert!(matches!(jobs.find_shared(key, None).await.own, Some(Began::Ended(_))));
        }
        let record = jobs.get(&own).expect("taken in").record();
        assert!(!record.adopted, "its own, by what the store holds");
        let record = jobs.get(&theirs).expect("taken in").record();
        assert!(record.adopted, "another node's, whatever a replica says");
        assert_eq!(record.node.as_deref(), Some("c"));
        let next = jobs.next_rev();
        assert!(next > stored, "numbered after what the store holds");
        assert!(next < u64::MAX, "and not by a replica's word");

        // With no answer by consensus, a result stays as it was taken in.
        let jobs = Jobs::new();
        jobs.shared_through(store.node_as("renamed", "a", quick()));
        store.reads_down.store(true, SeqCst);
        assert!(matches!(jobs.find_shared(&own, None).await.own, Some(Began::Ended(_))));
        let record = jobs.get(&own).expect("taken in").record();
        assert!(record.adopted, "not its own on a replica's word");
        assert_eq!(record.node.as_deref(), Some("a"));
        assert!(jobs.next_rev() < u64::MAX);
    }

    // A result is taken in only within the bounds a deploy is begun within,
    // and that is judged in the step that takes its place: nothing keeps a
    // deploy from beginning while a result is taken in, and one begun in
    // that moment may have taken the last place its owner had. Judged
    // before, the result would be kept past the bound.
    #[tokio::test]
    async fn a_result_is_not_taken_in_over_a_deploy_begun_in_the_same_moment() {
        let jobs = Jobs::new();
        for n in 0..MAX_JOBS_PER_OWNER - 1 {
            begun(&jobs, "s", &n.to_string());
        }
        // A result of the same owner's, as the record the nodes share
        // holds it.
        let result = {
            let other = Jobs::new();
            let job = begun(&other, "s", "elsewhere");
            other.end(&job, ran("deployed")).await;
            serde_json::to_value(job.record()).unwrap()
        };
        // The owner's last place goes to a deploy begun as the result is
        // about to take it.
        let meanwhile = jobs.clone();
        *jobs.inner.before_adopting.lock().unwrap() = Some(Box::new(move || {
            begun(&meanwhile, "s", "the last place");
        }));
        assert_eq!(jobs.adopt_if_room(vec![result.clone()]).await, 0, "left on the record");
        assert_eq!(jobs.len(), MAX_JOBS_PER_OWNER);
        // What a node hands on with an upload is held to no such bound.
        assert_eq!(jobs.adopt(vec![result]).await, 1);
    }
}
