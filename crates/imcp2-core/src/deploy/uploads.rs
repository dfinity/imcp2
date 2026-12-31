//! Bundles uploaded ahead of a deploy, for a server the agent cannot hand a
//! file to.
//!
//! An MCP tool call carries JSON the model writes, and a model cannot write
//! an archive, so a server on another machine than the agent's needs the
//! bytes to arrive some other way. This is that way: `icp_deploy_upload`
//! mints a ticket inside an authenticated tool call, the agent presents it on
//! an ordinary `PUT` of the archive (the one thing the ticket is good for),
//! and the upload id that `PUT` answers with is what `icp_deploy`
//! takes as `bundle_upload`. The ticket derives its authority from the bearer
//! token presented on the tool call — the same chain of trust as any tool
//! call — scoped down to one `PUT`:
//!
//!   * 256 bits of randomness, single use (taken before a byte of the body
//!     is read), and gone after [`TICKET_TTL`];
//!   * one pending ticket per session — minting another drops the previous;
//!   * bound to the session that minted it: the upload it produces is
//!     deployable by that session alone, so an id leaking elsewhere is useless;
//!   * a declared length over the archive limit is refused unread, so a
//!     ticket flood costs a lookup each.
//!
//! **The archive is extracted as it arrives, and never kept.** The body is
//! fed to the bundle extractor ([`crate::deploy::host::extract_bundle_from`]) a
//! chunk at a time, on a thread of its own, and what the store holds for the
//! deploy is the extracted bundle: a directory of its own under the store's,
//! readable by the server's user alone. So the archive is nowhere whole —
//! not in memory, not on disk — and both of its sizes are held while it is
//! still arriving: the compressed bytes read, and what they have inflated to
//! ([`BundleLimits`]). The byte that passes either stops the read, and the
//! request is answered then, with whatever had been written removed. An
//! archive that is not a bundle is refused here too, before any deploy is
//! asked for, and so is a bundle that carries a sync plugin the server does
//! not run ([`AllowedPlugins`]): the project is loaded once it has arrived,
//! and each plugin it names held to the list by the hash of its module.
//!
//! An upload is held for [`UPLOAD_TTL`] for its deploy to begin, and one
//! never taken is swept at expiry. The deploy that takes it works on a copy
//! of the tree (its files linked, not copied) and leaves the store's as it
//! is: a deploy that succeeds uses the upload up, and one that ran and did
//! not leaves it ([`TakenUpload::keep`]) for the next deploy of it under the
//! same id, held for another [`UPLOAD_TTL`] from then. So a bundle is
//! uploaded once for all the deploys it takes to get it out, up to
//! [`MAX_DEPLOYS_PER_UPLOAD`].
//!
//! What the store may hold is bounded, whatever a session does with its
//! tickets. The bound is on extracted bytes, since those are what the
//! server keeps — in memory, where its state directory is a RAM filesystem:
//!
//!   * a session has one upload at a time: a `PUT` while another of the
//!     session's is still arriving is refused, and one that is let in
//!     replaces the bundle the session was holding;
//!   * every bundle counts against one budget for the whole store. One that
//!     is arriving is charged the most it may extract to
//!     ([`BundleLimits::extracted_bytes`]), reserved before a byte of the
//!     body is read: its size is not known until it has all arrived. One
//!     that is waiting is charged what it did extract to. And one with its
//!     deploy is charged the limit again, for as long as the deploy runs:
//!     the deploy's directory grows beyond the bundle (the copy of each
//!     canister's module the build keeps), and the limit is what
//!     [`crate::deploy::host::check_bundle`] holds that directory to. Past the
//!     budget a `PUT` is refused, and so is a deploy that would have to grow
//!     into room that is not there;
//!   * a body that stops arriving ([`UPLOAD_IDLE`]) or takes too long in all
//!     ([`UPLOAD_TIME`]) is given up on, and a `PUT` that fails or is
//!     abandoned leaves nothing: the partial bundle goes with it, and its
//!     reservation;
//!   * the directory is the store's own: what an earlier process left in it
//!     is removed when the store is made, since nothing could deploy it. One
//!     that was there already is made the server's user's alone like one the
//!     store makes, and refused if it cannot be: under a directory another
//!     user can write to, a bundle could be swapped for another tree between
//!     its upload and its deploy.
//!
//! **Copies.** In a fleet of nodes (the `imcp2` server's deploy fleet), the
//! node that receives an upload — its home — streams the archive to a few
//! others as it arrives, and each receives it here as a *copy*
//! ([`Uploads::receive_copy`]): extracted and held like any upload, but not
//! deployable until the home commits it ([`Uploads::commit`]), and then only
//! as the server decides from what the holders say of it
//! ([`Uploads::copy_view`], [`Uploads::state_of`], [`Uploads::note`]). A store
//! says when it hands an upload with copies to a deploy and when that deploy
//! ends ([`UploadEvents`]), and remembers what became of each upload it took
//! for as long as a copy of it may live elsewhere.
//!
//! A bundle that lapses or is replaced is removed off the lock the store's
//! state is under, on a thread that may block: removing a tree is as slow as
//! the tree is large, and every session's calls wait on that lock. Its bytes
//! stay charged until it is gone, so the budget is of what is on disk, not of
//! what is still meant to be. An arrival or a deploy that finds a lapsed
//! bundle counts it as room and sees it gone before it writes; one that
//! comes while another call's removal is still running may be refused for
//! the moment that takes.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use camino::Utf8PathBuf;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::sync::CancellationToken;

use crate::deploy::host::{self, AllowedPlugins, BundleLimits, ExtractError, VetError};

/// The default cap on an uploaded archive, compressed, in bytes: a real
/// bundle is a manifest, a few modules and a frontend's assets, well inside
/// this.
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
/// The default cap on what an uploaded bundle extracts to, and on what its
/// deploy's directory comes to, in bytes: room for a bundle that extracts to
/// 256 MB and the copy of each canister's module its deploy keeps beside it,
/// which for a bundle that is mostly modules is as much again.
pub const DEFAULT_MAX_EXTRACTED_BYTES: usize = 512 * 1024 * 1024;
/// The default budget for every bundle a store has at once, as a multiple of
/// what one may extract to: a server sets its own from how many deploys it
/// runs at once (one arriving or waiting besides).
pub const DEFAULT_STORED_BUNDLES: usize = 3;
/// How long a ticket is good for: minutes, enough to run one `curl`.
pub const TICKET_TTL: Duration = Duration::from_secs(5 * 60);
/// How long an upload waits for its deploy to begin. Minutes: the deploy is
/// the agent's next call, and a waiting bundle is held in full.
pub const UPLOAD_TTL: Duration = Duration::from_secs(5 * 60);
/// How many deploys one upload is taken for at the most: the first, and the
/// ones that follow a deploy that left it unused-up ([`TakenUpload::keep`]),
/// such as a failure the caller answers by deploying again. The last of them
/// uses the upload up however it ends, so a bundle is not held for ever by
/// deploys that keep failing.
pub const MAX_DEPLOYS_PER_UPLOAD: u8 = 5;
/// How many times one upload is handed to a deploy at the most, whether the
/// deploy then began or not ([`TakenUpload::not_begun`]): what its count can
/// hold, here, on record and between its holders. The last of them uses the
/// upload up however it ends. A count left to stand still there would stop
/// telling the deploys of an upload apart, and the ones that did not begin
/// from the ones that ran: an upload asked for often enough without a deploy
/// beginning would then be deployed without end.
pub const MAX_TAKES_PER_UPLOAD: u8 = u8::MAX;
/// How long a body may go without a byte arriving before it is given up on.
pub const UPLOAD_IDLE: Duration = Duration::from_secs(30);
/// How long a body may take to arrive in all: an upload holds its
/// reservation and a thread for as long as it lasts.
pub const UPLOAD_TIME: Duration = Duration::from_secs(10 * 60);
/// The request header a `PUT` presents its ticket in — a header rather than
/// the path, so the ticket stays out of a proxy's access log.
pub const TICKET_HEADER: &str = "x-deploy-upload-ticket";
/// How long a copy waits for its home to commit it before it is removed: the
/// home commits within seconds of the archive's end, or never.
pub const PENDING_COPY_TTL: Duration = Duration::from_secs(60);

/// The store: a directory of extracted bundles and the tickets and uploads
/// outstanding. Cheap to clone; one per directory, shared by every endpoint
/// of the process that receives into it.
#[derive(Clone)]
pub struct Uploads {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    limits: BundleLimits,
    /// The sync plugins a bundle may carry: the ones a server that deploys
    /// for others knows, unless [`Uploads::allowing`] says otherwise.
    plugins: std::sync::OnceLock<AllowedPlugins>,
    max_total_bytes: u64,
    /// [`UPLOAD_IDLE`] and [`UPLOAD_TIME`], which a test shortens.
    patience: (Duration, Duration),
    state: Mutex<State>,
    /// Whatever the server holds for as long as anything works in the
    /// directory (see [`Uploads::held_with`]): kept here, it lives as long as
    /// the store and every thread that extracts or removes a bundle for it.
    lease: std::sync::OnceLock<Arc<dyn std::any::Any + Send + Sync>>,
    /// Cancelled when the server begins to stop: see [`Uploads::stop`].
    stopping: CancellationToken,
    /// The name of this node in its fleet, when it is in one: tickets carry
    /// it (`<name>.<hex>`), for a node that gets the `PUT` to know where the
    /// ticket lives. See [`Uploads::name_node`].
    node: std::sync::OnceLock<String>,
    /// Told when an upload with copies is taken for a deploy, and when that
    /// deploy ends. See [`Uploads::observed_by`].
    events: std::sync::OnceLock<Arc<dyn UploadEvents>>,
    /// Whether the bundles outlive the process ([`Uploads::kept_across_restarts`]):
    /// each then has a record beside it ([`KeptUpload`]), written as its
    /// state changes.
    keep: bool,
    /// What flushes those records to disk, off the store's lock.
    flusher: Arc<Flusher>,
}

/// Flushes the records beside a store's bundles to disk, on a thread of its
/// own and one at a time. A record is written and given its name under the
/// store's lock, which is what orders it against every other change to the
/// upload, its removal among them; flushing it there would hold every other
/// upload, and the runtime's worker, for as long as the disk takes. What is
/// flushed is whatever stands under the name by then: the same record or a
/// later one.
#[derive(Default)]
struct Flusher {
    /// The records written and not flushed yet.
    unflushed: Mutex<BTreeSet<PathBuf>>,
    /// Whether a thread is at it.
    flushing: std::sync::atomic::AtomicBool,
    /// How many records it has flushed, for a test to see that it did.
    #[cfg(test)]
    flushed: std::sync::atomic::AtomicUsize,
    /// A disk that takes no flush, for a test.
    #[cfg(test)]
    failing: std::sync::atomic::AtomicBool,
    /// What the flush a take waits for waits on first, for a test to hold
    /// it back: until the other end is dropped.
    #[cfg(test)]
    held: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Flusher {
    /// Flush the record at `path`, and the directory `dir` that names it,
    /// soon. The thread writes nothing, so it holds nothing of the store's
    /// hold on its directory: a store dropped meanwhile lets go of it at
    /// once.
    fn soon(self: &Arc<Self>, dir: &Path, path: PathBuf) {
        use std::sync::atomic::Ordering::SeqCst;
        let unflushed = |this: &Self| {
            let mut unflushed = this.unflushed.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *unflushed)
        };
        self.unflushed.lock().unwrap_or_else(|e| e.into_inner()).insert(path);
        if self.flushing.swap(true, SeqCst) {
            return;
        }
        let (this, dir) = (self.clone(), dir.to_path_buf());
        let spawned = std::thread::Builder::new().name("upload-records".into()).spawn(move || {
            loop {
                let paths = unflushed(&this);
                if !paths.is_empty() {
                    if let Err(e) = flush(&dir, paths.iter()) {
                        tracing::warn!(%e, "an upload's record could not be flushed to disk");
                    }
                    #[cfg(test)]
                    this.flushed.fetch_add(paths.len(), SeqCst);
                    continue;
                }
                this.flushing.store(false, SeqCst);
                // One written since that look, by a writer that found this
                // thread at it: taken up here, unless another thread has
                // been started for it meanwhile.
                let more = !this.unflushed.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                if !more || this.flushing.swap(true, SeqCst) {
                    return;
                }
            }
        });
        if let Err(e) = spawned {
            self.flushing.store(false, SeqCst);
            tracing::warn!(%e, "no thread to flush an upload's record on");
        }
    }

    /// Whether everything written has been flushed.
    #[cfg(test)]
    fn idle(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        !self.flushing.load(SeqCst)
            && self.unflushed.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
}

/// Flush the records at `paths`, then the directory `dir` that names them.
/// One that is gone by now, its upload having left, has nothing to flush.
fn flush<'a>(dir: &Path, paths: impl Iterator<Item = &'a PathBuf>) -> std::io::Result<()> {
    let mut flushed = Ok(());
    for path in paths {
        match std::fs::File::open(path).and_then(|record| record.sync_all()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => flushed = Err(e),
        }
    }
    #[cfg(unix)]
    {
        flushed = flushed.and(std::fs::File::open(dir).and_then(|dir| dir.sync_all()));
    }
    #[cfg(not(unix))]
    let _ = dir;
    flushed
}

impl Inner {
    /// Write the record beside the upload `key` as it stands, where bundles
    /// are kept across restarts. A record that cannot be written takes the
    /// one before it away: left there, a start would hold the bundle as it
    /// was then, with a deploy fewer counted or more time than it has. With
    /// none, the next start removes a bundle it cannot place. `false` only
    /// where an older record still stands that could be neither written
    /// over nor removed: what the caller is about to do would not be on
    /// record.
    fn record(&self, key: &str, upload: &Upload, taken: bool) -> bool {
        if !self.keep || upload.pending {
            return true;
        }
        // One a deploy has taken waits on that deploy: for as long as a
        // deploy may last, and the time its end would leave the upload. Not
        // for ever: a start that comes later than that finds it lapsed.
        let left = match taken {
            true => TAKEN_FOR,
            false => upload.expires.saturating_duration_since(Instant::now()),
        };
        let kept = KeptUpload {
            owner: upload.session.clone(),
            bytes: upload.bytes,
            generation: upload.generation,
            holders: upload.holders.clone(),
            deploys: upload.deploys,
            spared: upload.spared,
            expires_at: unix_after(left),
            taken,
        };
        // Written and named here, under the store's lock, and flushed to
        // disk off it ([`Flusher`]).
        let stale = kept_path(&self.dir.join(key));
        let Err(e) = write_kept(&self.dir, key, &kept, false) else {
            self.flusher.soon(&self.dir, stale);
            return true;
        };
        let gone = match std::fs::remove_file(&stale) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        tracing::warn!(upload_id = key, %e, gone, "an upload's record could not be written");
        gone
    }

    /// The state, whatever a panic elsewhere left of the lock: every change
    /// to it is made whole before the lock is released.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Default)]
struct State {
    tickets: HashMap<String, Ticket>,
    uploads: HashMap<String, Upload>,
    /// The sessions with a `PUT` arriving: one each.
    receiving: HashSet<String>,
    /// What counts against the budget: see the module docs.
    bytes: u64,
    /// What became of the uploads with copies this store handed to a deploy,
    /// or heard were deployed: kept while a copy may live elsewhere, for a
    /// holder that asks ([`Uploads::state_of`]).
    taken: HashMap<String, Taken>,
    /// The greatest [`Upload::generation`] given or seen here: the next
    /// upload let in on a ticket has a greater one, whatever the clock says.
    generation: u64,
    /// The sessions with a deploy running from this store, and how many. A
    /// stopping store hands back a session's waiting upload only once these
    /// have ended ([`Uploads::hand_back_waiting`]).
    running: HashMap<String, usize>,
    /// The holders that handed an upload back while a deploy here had it
    /// taken, by key: counted gone when the upload is held again.
    left_meanwhile: HashMap<String, BTreeSet<String>>,
}

/// A word, given to the deploy that takes an upload ([`Uploads::take_for`]),
/// that the upload is to be handed back to its other holders when the deploy
/// ends, for a deploy there, rather than used up. Each taking has its own,
/// and the deploy holds it until it ends.
///
/// The deploy tool asks it of no deploy: since a deploy is the server's and
/// not its call's, a node relaying a call can stop that call without
/// stopping the deploy, and the only hand-back left is the one a stopping
/// store makes of everything it holds. The transport still makes one per
/// call and sets it when the node relaying the call stops; nothing reads
/// that one.
#[derive(Clone, Debug, Default)]
pub struct HandBack(Arc<AtomicBool>);

impl HandBack {
    /// Hand the upload back when the deploy ends.
    pub fn ask(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether [`Self::ask`] was called.
    pub fn asked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What became of an upload taken for a deploy here, or deployed elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// Its deploy runs here.
    Running,
    /// Its deploy ended, on a node that was not stopping: the upload is used
    /// up. Remembered until `until`.
    Done { until: Instant },
    /// Its deploy was cut short by this node stopping: its copies may deploy
    /// it. Remembered until `until`, with how many deploys had taken it.
    HandedBack { until: Instant, deploys: u8, spared: u8 },
}

struct Ticket {
    session: String,
    expires: Instant,
}

struct Upload {
    /// Whose it is: a digest of the session ([`owner_of`]), never the
    /// session, so that what is written beside a bundle names none.
    session: String,
    dir: PathBuf,
    bytes: u64,
    expires: Instant,
    /// The nodes that hold this upload, in rank order (its home first), when
    /// it has copies on other nodes; empty otherwise.
    holders: Vec<String>,
    /// A copy its home has not committed yet: nothing deploys it.
    pending: bool,
    /// The holder whose deploy of it runs, as its `taken` said.
    pinned_by: Option<String>,
    /// The holders that handed it back as they stopped.
    gone: BTreeSet<String>,
    /// This node handed it back, stopping.
    handed_back: bool,
    /// When its home let it in (Unix time, nanoseconds; see
    /// [`Admitted::generation`]): of two uploads of a session, the later one
    /// has the greater.
    generation: u64,
    /// How many deploys have taken it so far ([`MAX_DEPLOYS_PER_UPLOAD`]).
    /// Of a copy: as far as the holders that ran them have said, each as
    /// its deploy ended.
    deploys: u8,
    /// Of a copy: the number of the latest deploy of it another holder said
    /// it began ([`Uploads::note_begun`]). Greater than `deploys`, a deploy
    /// began whose end was not heard.
    begun: u8,
    /// The holder that said it began that deploy.
    begun_by: Option<String>,
    /// How many of the deploys counted in `deploys` took it and never began
    /// ([`TakenUpload::not_begun`]): numbered like the others, so that what
    /// the holders tell each other of a deploy's number stays in order, and
    /// not held against the upload's [`MAX_DEPLOYS_PER_UPLOAD`].
    spared: u8,
}

impl Upload {
    /// How many deploys have run from it: what it gets
    /// [`MAX_DEPLOYS_PER_UPLOAD`] of.
    fn ran(&self) -> u8 {
        self.deploys.saturating_sub(self.spared)
    }

    /// Whether a deploy may still take it: it has run fewer than it gets,
    /// and been handed out fewer times than its count holds.
    fn can_be_taken(&self) -> bool {
        self.ran() < MAX_DEPLOYS_PER_UPLOAD && self.deploys < MAX_TAKES_PER_UPLOAD
    }

    fn new(session: String, dir: PathBuf, bytes: u64, expires: Instant, generation: u64) -> Self {
        Self {
            session,
            dir,
            bytes,
            expires,
            generation,
            holders: Vec::new(),
            pending: false,
            pinned_by: None,
            gone: BTreeSet::new(),
            handed_back: false,
            deploys: 0,
            begun: 0,
            begun_by: None,
            spared: 0,
        }
    }
}

/// Whether `fewer` leaves holders out of `held` and nothing else: the same
/// home first, the rest in their order, and at least one copy besides it.
fn narrows(held: &[String], fewer: &[String]) -> bool {
    let mut rest = held.iter();
    fewer.len() >= 2
        && fewer.len() < held.len()
        && fewer.first() == held.first()
        && fewer.iter().all(|holder| rest.any(|h| h == holder))
}

/// What [`Uploads::set_holders`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum NamedHolders {
    /// The holders are named, and the upload waits here for its deploy.
    Waiting,
    /// The holders are named, and the upload is handed back at once: this
    /// store is stopping, and the hand-back it made, or is about to make, of
    /// the uploads waiting here may have passed this one by. The server tells
    /// the other holders.
    HandedBack,
    /// Not held here any more: a newer upload of its session replaced it, or
    /// it lapsed.
    Gone,
}

/// What a holder of an upload says of it, to the other holders: whether it
/// holds it, runs its deploy, or has seen it used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolderState {
    /// A copy received and not yet committed by its home.
    Pending,
    /// Held, waiting for a deploy.
    Held,
    /// Its deploy runs on this node.
    Running,
    /// Held, while another holder's deploy of it runs.
    RunningElsewhere,
    /// Deployed: used up.
    Done,
    /// This node handed it back as it stopped.
    HandedBack,
    /// Not known here: never held, or held by a process that has gone.
    Unknown,
}

/// What a hand-back is called between nodes that hand on, with an upload,
/// the results of its deploys and how many there were. Not the name a node
/// from before results were handed on knows ([`HANDED_BACK_BARE`]), on
/// purpose: such a node would take the hand-back, drop what came with it,
/// and deploy its copy again from a mapping that names nothing the first
/// run created. A name it does not know it refuses, and deploys nothing.
pub const HANDED_BACK: &str = "handed_back_with_results";

/// A hand-back as a node from before results were handed on says it: still
/// read, since that node has no results to send.
pub const HANDED_BACK_BARE: &str = "handed_back";

impl HolderState {
    /// The state's name on the wire.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Held => "held",
            Self::Running => "running",
            Self::RunningElsewhere => "running_elsewhere",
            Self::Done => "done",
            Self::HandedBack => HANDED_BACK,
            Self::Unknown => "unknown",
        }
    }

    /// The state a [`Self::label`] names.
    pub fn from_label(label: &str) -> Option<Self> {
        if label == HANDED_BACK_BARE {
            return Some(Self::HandedBack);
        }
        [
            Self::Pending,
            Self::Held,
            Self::Running,
            Self::RunningElsewhere,
            Self::Done,
            Self::HandedBack,
            Self::Unknown,
        ]
        .into_iter()
        .find(|state| state.label() == label)
    }
}

/// What a holder tells the others of an upload they all hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolderMessage {
    /// Its deploy runs at the sender (sent again while it runs).
    Taken,
    /// Its deploy ended at the sender: the upload is used up.
    Done,
    /// The sender stopped: the upload, or the deploy its stop cut short, is
    /// the other holders' to deploy.
    HandedBack,
}

/// A copy as its holder sees it, for the server to decide whether to deploy
/// it: [`Uploads::copy_view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyView {
    /// The holders, in rank order.
    pub holders: Vec<String>,
    /// Not committed yet.
    pub pending: bool,
    /// The holder running its deploy, as its `taken` said.
    pub pinned_by: Option<String>,
    /// The holders that handed it back.
    pub gone: BTreeSet<String>,
    /// A deploy of it began on another holder and nothing was heard of its
    /// end: what it came to, and what it created, is not known here.
    pub unsettled: bool,
}

/// What a store says of the uploads with copies it hands to a deploy: the
/// server tells the other holders. Called off the store's lock.
pub trait UploadEvents: Send + Sync {
    /// The upload `key` of `session`, held by `holders`, was taken for a
    /// deploy here, its deploy number `deploys`. `gone` are the holders
    /// that handed it back, as they stopped: they deploy it no more.
    fn taken(
        &self,
        key: &str,
        session: &str,
        holders: &[String],
        gone: &BTreeSet<String>,
        deploys: u8,
    );
    /// The deploy of `key` ended: cut short by this node stopping when
    /// `by_stop`, and otherwise in any way that uses the upload up.
    fn ended(&self, key: &str, holders: &[String], by_stop: bool);
    /// The deploy of `key` ended and left the upload as it was, waiting here
    /// again for the session's next deploy of it ([`TakenUpload::keep`]):
    /// the other holders are no longer told it runs, and are told what its
    /// deploys here came to.
    fn kept(&self, key: &str, holders: &[String]);
    /// The upload `key`, held by `holders` and waiting here, is handed back:
    /// this store is stopping, and the last deploy of its session that ran
    /// from here has ended ([`Uploads::hand_back_waiting`]).
    fn handed_back(&self, key: &str, holders: &[String]);
}

/// A ticket just minted, and how long it is good for.
#[derive(Debug)]
pub struct Minted {
    pub ticket: String,
    pub expires_in: Duration,
}

/// A bundle just received: the id its deploy names, what it extracted to and
/// what its archive was, in bytes, and how long the store holds it.
#[derive(Debug)]
pub struct Received {
    pub upload_id: String,
    pub bytes: u64,
    pub archive_bytes: u64,
    pub expires_in: Duration,
}

/// Why a `PUT` was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum ReceiveError {
    /// No such ticket, or one already used or expired.
    UnknownTicket,
    /// The archive is over the cap on one, compressed (the value).
    TooLarge(u64),
    /// The archive extracts to more than a bundle may (the value).
    ExtractsTooLarge(u64),
    /// Another upload of the session's is still arriving.
    Busy,
    /// The store is holding as much as it may, across every session.
    Full,
    /// The body could not be read: the client's side of the transfer.
    Body(String),
    /// What arrived is not a bundle.
    NotABundle(String),
    /// The bundle carries a sync plugin this server does not run.
    PluginNotAllowed(String),
    /// The bundle could not be stored (the directory not made, a file not
    /// written): the server's fault, not the request's.
    Storage(String),
    /// The server is stopping: the upload was refused, or given up on as it
    /// arrived.
    Stopping,
    /// A copy older than the session's upload held here: a newer one has
    /// taken its place, and an older one must not take it back.
    Superseded,
}

impl std::fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiveError::UnknownTicket => f.write_str(
                "unknown, used or expired upload ticket; call icp_deploy_upload for a new one",
            ),
            ReceiveError::TooLarge(max) => write!(
                f,
                "the bundle archive is over the {max}-byte limit this server takes; make the \
                 bundle smaller"
            ),
            ReceiveError::ExtractsTooLarge(max) => write!(
                f,
                "the bundle extracts to more than the {max} bytes this server takes; make the \
                 bundle smaller (fewer or smaller assets, gzip-compressed modules)"
            ),
            ReceiveError::Busy => f.write_str(
                "another upload for this session is still arriving; wait for it to finish, \
                 then call icp_deploy_upload for a new ticket",
            ),
            ReceiveError::Full => f.write_str(
                "this server is holding as many uploaded bundles as it can right now; call \
                 icp_deploy_upload for a new ticket and try again in a few minutes",
            ),
            ReceiveError::Body(e) => write!(f, "could not read the archive: {e}"),
            ReceiveError::NotABundle(e) | ReceiveError::PluginNotAllowed(e) => f.write_str(e),
            ReceiveError::Storage(e) => write!(f, "could not store the bundle: {e}"),
            ReceiveError::Stopping => f.write_str(
                "this server is restarting; nothing was kept. Wait a minute, call \
                 icp_deploy_upload for a new ticket and upload again",
            ),
            ReceiveError::Superseded => {
                f.write_str("a newer upload of this session is held here; this copy is not taken")
            }
        }
    }
}

impl From<ExtractError> for ReceiveError {
    fn from(e: ExtractError) -> Self {
        match e {
            ExtractError::ArchiveTooLarge(max) => Self::TooLarge(max),
            ExtractError::ExtractsTooLarge(max) => Self::ExtractsTooLarge(max),
            ExtractError::Source(why) => Self::Body(why),
            ExtractError::NotABundle(why) => Self::NotABundle(why),
            ExtractError::Storage(why) => Self::Storage(why),
        }
    }
}

/// Why an upload was not handed to a deploy.
#[derive(Debug, PartialEq, Eq)]
pub enum TakeError {
    /// The session has no such upload: never made, expired, replaced, or
    /// deployed already.
    NoSuchUpload,
    /// The upload is there, and stays, but the store has no room for its
    /// deploy to run in.
    NoRoom,
    /// The upload is there, and stays: the store keeps its bundles across
    /// restarts, and could not put on record that a deploy takes this one.
    NotRecorded,
}

/// An upload handed to its deploy: the bundle's directory, for the deploy to
/// take as its own, and its hold on the store's budget — the room a running
/// deploy is charged — released when this is dropped, whichever way the
/// deploy ends. A directory the deploy never took goes then too, removed
/// off the lock and off the runtime's workers like a bundle that lapsed,
/// and charged until it has gone.
pub struct TakenUpload {
    dir: PathBuf,
    bytes: u64,
    charged: u64,
    store: Arc<Inner>,
    /// The upload's key, and its holders when it has copies elsewhere.
    key: String,
    holders: Vec<String>,
    /// The session it was taken for, when counted in [`State::running`] until
    /// the deploy ends: in a fleet, where a stop hands uploads back.
    running_for: Option<String>,
    /// The call's word to hand the upload back when the deploy ends.
    hand_back: HandBack,
    /// The session that uploaded it, and what else the store knew of it: what
    /// it is held as again if the deploy leaves it ([`Self::keep`]).
    session: String,
    generation: u64,
    gone: BTreeSet<String>,
    /// How many deploys have taken it, this one included.
    deploys: u8,
    /// How many of those never began, this one included once it says so
    /// ([`Self::not_begun`]).
    spared: u8,
    /// Until when it was waiting when this deploy took it.
    waited_until: Instant,
    /// The deploy's word that it did not use the upload up.
    keep: bool,
    /// The deploy's word that it never began.
    never_began: bool,
}

impl TakenUpload {
    /// The directory the bundle was extracted into. It stays the store's: a
    /// deploy works on a copy of the tree, so that the upload can be deployed
    /// again ([`Self::keep`]).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Leave the upload in the store when this is dropped, for the session
    /// to deploy again under the same id, within [`UPLOAD_TTL`] of then: the
    /// deploy ended without using it up (it failed, was interrupted, or was
    /// refused before it began). Without this word the upload is used up.
    ///
    /// It is not kept all the same once this was the last of its
    /// [`MAX_DEPLOYS_PER_UPLOAD`] deploys ([`Self::is_last`]), once the
    /// session has uploaded another bundle meanwhile, or when the store is
    /// stopping, which hands it back to its other holders instead.
    pub fn keep(&mut self) {
        self.keep = true;
    }

    /// The deploy this was taken for never began: something of the server's
    /// stood in its way before it created anything (it could not be claimed
    /// with the other nodes, say). The upload is left as it was, as by
    /// [`Self::keep`], and more: this deploy is not one of the
    /// [`MAX_DEPLOYS_PER_UPLOAD`] it gets, and it waits no longer than it
    /// would have had the call never come. A caller told to ask again in a
    /// few minutes would otherwise find, the fifth time, that asking had
    /// used the upload up.
    pub fn not_begun(&mut self) {
        if !self.never_began {
            self.spared = self.spared.saturating_add(1);
        }
        (self.keep, self.never_began) = (true, true);
    }

    /// The deploy has used the upload up, and is about to say so: its record
    /// in a store that keeps bundles across restarts goes now, before the
    /// deploy's result is written anywhere. A process that went between the
    /// two would otherwise hold again a bundle its own records call used
    /// up. The bundle itself goes when this is dropped, as ever; found
    /// without a record by the next start, it is removed there.
    ///
    /// `false` where the record could not be removed (a disk that takes no
    /// write): the deploy has succeeded all the same, and a start may hold
    /// the bundle again. What keeps it from being deployed then is the
    /// deploy's own result, which says the upload is used up
    /// ([`super::Jobs::used_up`]).
    pub fn used_up(&self) -> bool {
        !self.store.keep || remove_kept(&self.dir)
    }

    /// Whether this is the last deploy the upload is taken for: it is used
    /// up when this drops, whatever [`Self::keep`] said. The last of the
    /// deploys it gets to run, or the last time its count lets it be handed
    /// out at all ([`MAX_TAKES_PER_UPLOAD`]).
    pub fn is_last(&self) -> bool {
        self.deploys.saturating_sub(self.spared) >= MAX_DEPLOYS_PER_UPLOAD
            || self.deploys == MAX_TAKES_PER_UPLOAD
    }

    /// What the bundle extracted to, in bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl std::fmt::Debug for TakenUpload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TakenUpload").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl Drop for TakenUpload {
    fn drop(&mut self) {
        // The session's waiting uploads that a stop held back while this
        // deploy ran, once it was the session's last here: handed back below.
        let mut waited = Vec::new();
        let in_fleet = self.holders.len() > 1 || self.store.node.get().is_some();
        let has_tree = self.dir.symlink_metadata().is_ok();
        // Whether the bundle stays in the store though a stop handed it back.
        let mut stays = false;
        // Only a drop with something to record takes the lock: a bundle that
        // simply goes is removed without it (below).
        let (kept, by_stop) = if !(self.keep || in_fleet) {
            (false, false)
        } else {
            let mut state = self.store.state();
            // Handed back by a stop, unless this was the last deploy it gets:
            // an upload that has had them all is used up wherever it ends.
            // And only one its deploy left for another: a deploy that
            // succeeded as the server stopped used the upload up like any
            // other, and so did one refused for what it asked. Handed on, it
            // would be there for a call with other arguments to deploy again.
            let by_stop = self.keep
                && (self.hand_back.asked() || self.store.stopping.is_cancelled())
                && !self.is_last();
            // Left for another deploy: asked for, not the last one it gets,
            // not a stop's to hand back, and still the session's bundle (a
            // newer upload of the session, arrived or arriving, replaces it
            // as it would have had it been waiting).
            let still_the_sessions = has_tree
                && !state.receiving.contains(&self.session)
                && !state.uploads.values().any(|u| u.session == self.session);
            let kept = self.keep && !by_stop && !self.is_last() && still_the_sessions;
            // Handed back by a stop, and held here all the same where the
            // bundles outlive the process: the next process holds it again,
            // so that a restart costs no new upload. Its copies may deploy
            // it meanwhile, as they are told; one deploy of the session at a
            // time is the lease's to keep.
            stays = by_stop && self.store.keep && still_the_sessions;
            if kept || stays {
                // A deploy that ran leaves it for its time from now; one
                // that never began, for what was left of its wait.
                let until = match self.never_began {
                    true => self.waited_until,
                    false => Instant::now() + UPLOAD_TTL,
                };
                let mut upload = Upload::new(
                    self.session.clone(),
                    self.dir.clone(),
                    self.bytes,
                    until,
                    self.generation,
                );
                upload.holders = self.holders.clone();
                upload.gone = std::mem::take(&mut self.gone);
                // And the holders that handed it back while it was taken.
                let left = state.left_meanwhile.remove(&self.key).unwrap_or_default();
                upload.gone.extend(left.into_iter().filter(|h| self.holders.contains(h)));
                upload.deploys = self.deploys;
                upload.spared = self.spared;
                upload.handed_back = stays && upload.holders.len() > 1;
                self.store.record(&self.key, &upload, false);
                state.uploads.insert(self.key.clone(), upload);
                // Charged as a waiting bundle again: what it extracted to.
                state.bytes = state.bytes.saturating_sub(self.charged - self.bytes);
                state.taken.remove(&self.key);
                tracing::info!(upload_id = %self.key, deploys = self.deploys, "upload kept for another deploy");
            } else if in_fleet {
                state.left_meanwhile.remove(&self.key);
                // What became of the upload is remembered for any holder that
                // asks, in a fleet (one whose commit went unconfirmed asks
                // too, though not named here).
                let until = Instant::now() + UPLOAD_TTL;
                let taken = match by_stop {
                    true => Taken::HandedBack { until, deploys: self.deploys, spared: self.spared },
                    false => Taken::Done { until },
                };
                state.taken.insert(self.key.clone(), taken);
            }
            if let Some(session) = &self.running_for {
                if let Some(count) = state.running.get_mut(session) {
                    *count -= 1;
                    if *count == 0 {
                        state.running.remove(session);
                    }
                }
                if self.store.stopping.is_cancelled() {
                    waited = hand_back_waiting_in(&mut state, Some(session));
                }
            }
            (kept, by_stop)
        };
        // The holders of one with copies are told: that it is over, or
        // nothing, and no longer that it runs.
        if let Some(events) = self.store.events.get() {
            if self.holders.len() > 1 {
                if kept {
                    events.kept(&self.key, &self.holders);
                } else {
                    events.ended(&self.key, &self.holders, by_stop);
                }
            }
            for (key, holders) in &waited {
                events.handed_back(key, holders);
            }
        }
        if kept || stays {
            return;
        }
        // Gone already: there is only the room to give back.
        if !has_tree {
            remove_kept(&self.dir);
            let mut state = self.store.state();
            state.bytes = state.bytes.saturating_sub(self.charged);
            return;
        }
        // The bundle goes the way a lapsed one does, its room held until it
        // has gone: this runs where a deploy ends, on one of the runtime's
        // workers, and a tree is not removed there. Its record goes here
        // and now, as that of any upload that leaves.
        remove_kept(&self.dir);
        clear(vec![Leaving {
            store: self.store.clone(),
            dir: std::mem::take(&mut self.dir),
            bytes: self.charged,
        }]);
    }
}

/// A bundle arriving: the session's one `PUT`, its directory and its
/// reservation. Dropped before [`Self::finish`] — the body failed, or was
/// given up on — it takes the partial bundle and the reservation with it.
/// It is owned by the thread that extracts, not by the request: a request
/// that is abandoned stops nothing by being dropped, and the extraction ends
/// when its body does.
struct Receiving {
    store: Arc<Inner>,
    /// The session, for what is logged of the upload.
    session: String,
    /// Whose the upload is, as the store keeps it ([`owner_of`]).
    owner: String,
    dir: PathBuf,
    reserved: u64,
    finished: bool,
    /// For a copy, its holders: it is held pending until committed.
    copy_of: Option<Vec<String>>,
    /// The upload's [`Upload::generation`].
    generation: u64,
}

impl Receiving {
    /// The bundle arrived whole, `bytes` of it extracted: hold it for its
    /// deploy.
    fn finish(mut self, upload_id: &str, bytes: u64) {
        let mut state = self.store.state();
        state.receiving.remove(&self.owner);
        state.bytes = state.bytes.saturating_sub(self.reserved) + bytes;
        let mut upload = Upload::new(
            self.owner.clone(),
            self.dir.clone(),
            bytes,
            Instant::now(),
            self.generation,
        );
        match self.copy_of.take() {
            Some(holders) => {
                upload.holders = holders;
                upload.pending = true;
                upload.expires += PENDING_COPY_TTL;
            }
            None => upload.expires += UPLOAD_TTL,
        }
        // A copy is recorded once its home commits it.
        self.store.record(upload_id, &upload, false);
        state.uploads.insert(upload_id.to_string(), upload);
        self.finished = true;
    }
}

impl Drop for Receiving {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        let mut state = self.store.state();
        state.receiving.remove(&self.owner);
        state.bytes = state.bytes.saturating_sub(self.reserved);
    }
}

/// A bundle the store has stopped holding — lapsed, or replaced — and has
/// yet to remove. Its bytes stay charged while its directory is there: the
/// drop removes the directory and then releases them. It takes the state's
/// lock to do so, and may take as long as the tree is large, so it is never
/// dropped under that lock, and where there is a choice, on a thread that
/// may block ([`clear`]).
struct Leaving {
    store: Arc<Inner>,
    dir: PathBuf,
    bytes: u64,
}

impl Drop for Leaving {
    fn drop(&mut self) {
        remove_kept(&self.dir);
        let _ = std::fs::remove_dir_all(&self.dir);
        let mut state = self.store.state();
        state.bytes = state.bytes.saturating_sub(self.bytes);
    }
}

/// Remove `leaving` on a thread that may block, when there is a runtime to
/// lend one, and here when there is not.
fn clear(leaving: Vec<Leaving>) {
    if leaving.is_empty() {
        return;
    }
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(move || drop(leaving))),
        Err(_) => drop(leaving),
    }
}

/// What an upload store holds at a moment; see [`Uploads::held`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The bytes counted against the budget: see the module docs.
    pub bytes: u64,
    /// The budget.
    pub max_bytes: u64,
    /// The bundles waiting for their deploy.
    pub uploads: usize,
    /// The bundles arriving.
    pub receiving: usize,
}

impl Uploads {
    /// A store extracting its bundles under `dir`, each within `limits`, and
    /// [`DEFAULT_STORED_BUNDLES`] of the largest in all; see
    /// [`Self::with_budget`].
    pub fn new(dir: PathBuf, limits: BundleLimits) -> Self {
        let budget = limits.extracted_bytes.saturating_mul(DEFAULT_STORED_BUNDLES as u64);
        Self::with_budget(dir, limits, budget)
    }

    /// A store extracting its bundles under `dir` (made now, readable by the
    /// server's user alone), each within `limits`, and holding at most
    /// `max_total_bytes` of them in all, extracted (at least one bundle's
    /// worth). The directory is canonicalized: a relative `dir` is resolved
    /// against the working directory here, so the path of a received bundle
    /// is absolute, as the deploy that takes it requires. Should the
    /// directory not be makable now, it is tried again at each upload, which
    /// reports the failure.
    ///
    /// The directory is this store's alone, one store per process: bundles
    /// already in it were received by a process that has gone, with the
    /// tickets and sessions they belonged to, so they are removed here.
    pub fn with_budget(dir: PathBuf, limits: BundleLimits, max_total_bytes: u64) -> Self {
        Self::open(dir, limits, max_total_bytes, false)
    }

    /// [`Self::with_budget`], for a server whose sessions outlive it (they
    /// are shared with other nodes, so a restart ends none): the bundles
    /// outlive it too. Each has a record beside it, written once the bundle
    /// has arrived whole and as its state changes, and a start holds again
    /// every bundle it finds with a record it can read and time left, for
    /// the session it belonged to, with the deploys it has had. One whose
    /// deploy was running when the process went is held as that deploy's end
    /// would have left it: waiting, that deploy counted, for [`UPLOAD_TTL`]
    /// from now. Everything else in the directory is removed, as
    /// [`Self::with_budget`] removes all of it: a bundle that never arrived
    /// whole, a copy its home had not committed, one past its time or its
    /// deploys.
    ///
    /// A record names no session: the store keeps a digest of each
    /// ([`owner_of`]), and that is what is written.
    pub fn kept_across_restarts(dir: PathBuf, limits: BundleLimits, max_total_bytes: u64) -> Self {
        Self::open(dir, limits, max_total_bytes, true)
    }

    fn open(dir: PathBuf, limits: BundleLimits, max_total_bytes: u64, keep: bool) -> Self {
        let dir = make_private_dir(&dir)
            .and_then(|()| dir.canonicalize())
            .or_else(|_| std::path::absolute(&dir))
            .unwrap_or(dir);
        let max_total_bytes = max_total_bytes.max(limits.extracted_bytes);
        let mut state = State::default();
        if keep {
            let (held, left) = restore_kept(&dir, max_total_bytes);
            if !held.is_empty() || left > 0 {
                let held = held.len();
                tracing::info!(dir = %dir.display(), held, left, "read the uploads an earlier run left");
            }
            for (key, upload) in held {
                state.bytes += upload.bytes;
                state.generation = state.generation.max(upload.generation);
                state.uploads.insert(key, upload);
            }
        } else {
            let left = remove_leftovers(&dir);
            if left > 0 {
                tracing::info!(dir = %dir.display(), left, "removed uploads an earlier run left");
            }
        }
        Self {
            inner: Arc::new(Inner {
                dir,
                limits,
                plugins: std::sync::OnceLock::new(),
                max_total_bytes,
                patience: (UPLOAD_IDLE, UPLOAD_TIME),
                state: Mutex::new(state),
                keep,
                flusher: Arc::default(),
                lease: std::sync::OnceLock::new(),
                stopping: CancellationToken::new(),
                node: std::sync::OnceLock::new(),
                events: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Whether [`Self::stop`] has been called: the server is stopping.
    pub fn is_stopping(&self) -> bool {
        self.inner.stopping.is_cancelled()
    }

    /// Tell `events` of the uploads with copies this store hands to a deploy
    /// and of their deploys ending. The first word stands.
    pub fn observed_by(&self, events: Arc<dyn UploadEvents>) {
        let _ = self.inner.events.set(events);
    }

    /// Name this node, in a fleet of nodes that route each other's deploy
    /// hops: every ticket minted from now on is `<name>.<hex>`, so that a
    /// node a `PUT` lands on knows which node holds its ticket. The first
    /// name stands. Upload ids are given their holders' names by the server
    /// that answers the `PUT`; [`Self::take`] and the lookups read only the
    /// random part ([`upload_key`]).
    pub fn name_node(&self, name: &str) {
        let _ = self.inner.node.set(name.to_string());
    }

    /// Take bundles that carry these sync plugins, in place of the ones a
    /// store takes unless told ([`AllowedPlugins::known`]): for a server to
    /// say as it makes the store, before a bundle arrives. The first word
    /// stands.
    pub fn allowing(self, plugins: AllowedPlugins) -> Self {
        let _ = self.inner.plugins.set(plugins);
        self
    }

    /// Hold `lease` for as long as anything works in this store's directory:
    /// the store and its clones, and every thread extracting or removing a
    /// bundle, which can outlive the request that started it. For a server
    /// whose lock on the directory says it is the directory's one owner: a
    /// second store made over it once the lock is free would clear a bundle
    /// an earlier one is still writing. The first word stands.
    pub fn held_with(self, lease: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        let _ = self.inner.lease.set(lease);
        self
    }

    /// Say that the server is stopping: an upload asked for from now on is
    /// refused, and one arriving is given up on at its next read, its bundle
    /// removed — rather than holding a stopping server for as long as a body
    /// may take to arrive. Returns at once.
    pub fn stop(&self) {
        self.inner.stopping.cancel();
    }

    /// The sync plugins a bundle may carry here: what an upload is held to
    /// as it arrives, and what its deploy is held to again.
    pub fn plugins(&self) -> AllowedPlugins {
        self.inner.plugins.get_or_init(AllowedPlugins::known).clone()
    }

    /// How large a bundle this store takes.
    pub fn limits(&self) -> BundleLimits {
        self.inner.limits
    }

    /// What the store holds now, against what it may.
    pub fn held(&self) -> Held {
        let state = self.inner.state();
        Held {
            bytes: state.bytes,
            max_bytes: self.inner.max_total_bytes,
            uploads: state.uploads.len(),
            receiving: state.receiving.len(),
        }
    }

    /// Drop expired tickets, and expired uploads with their bundles. Every
    /// operation does this first; a server calls it on a timer as well, so
    /// an idle store does not hold what has lapsed. The bundles are removed
    /// on a thread that may block when this is called on a runtime (they,
    /// and their bytes, may outlast the call by that removal), and before
    /// it returns when it is not.
    pub fn sweep(&self) {
        self.locked(|_, _| ());
    }

    /// Run `f` on the state, swept, under its lock. `f` is handed the
    /// bundles that sweep found lapsed, and may add to them, or take the
    /// ones it must see gone before it goes on; what it leaves is removed
    /// once the lock is released ([`clear`]), never under it.
    fn locked<T>(&self, f: impl FnOnce(&mut State, &mut Vec<Leaving>) -> T) -> T {
        // Declared before the guard, so dropped after it, however this ends.
        let mut leaving = Vec::new();
        let out = {
            let mut state = self.inner.state();
            sweep(&self.inner, &mut state, &mut leaving);
            f(&mut state, &mut leaving)
        };
        clear(leaving);
        out
    }

    /// Mint a ticket for `session`, dropping any it already holds.
    pub async fn mint(&self, session: &str) -> Minted {
        self.locked(|state, _| {
            state.tickets.retain(|_, t| t.session != session);
            let ticket = match self.inner.node.get() {
                Some(node) => format!("{node}.{}", random_token()),
                None => random_token(),
            };
            state.tickets.insert(
                ticket.clone(),
                Ticket { session: session.to_string(), expires: Instant::now() + TICKET_TTL },
            );
            tracing::info!(session, "upload ticket minted");
            Minted { ticket, expires_in: TICKET_TTL }
        })
    }

    /// Receive a bundle on `ticket`: the ticket is spent first, a declared
    /// length over the archive limit is refused unread, room is reserved
    /// (see the module docs), and the body is extracted as it is read, up
    /// to the limits and no further.
    ///
    /// The extraction runs on a thread of its own, which owns the body: it
    /// goes on to the body's end whether or not the caller is still waiting,
    /// and cleans up after itself either way. A caller that goes away loses
    /// only the answer.
    pub async fn receive(
        &self,
        ticket: &str,
        declared_len: Option<u64>,
        body: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<Received, ReceiveError> {
        self.receive_keyed(ticket, &random_token(), declared_len, body).await
    }

    /// A fresh upload key: what [`Self::receive`] names an upload by, for a
    /// server that must know it before the body arrives (to name the copies
    /// it makes of it, [`Self::receive_keyed`]).
    pub fn new_key() -> String {
        random_token()
    }

    /// The session `ticket` was minted for, if it is good: for a server to
    /// look at before it spends the ticket on a [`Self::receive_keyed`].
    pub fn ticket_session(&self, ticket: &str) -> Option<String> {
        let now = Instant::now();
        self.inner
            .state()
            .tickets
            .get(ticket)
            .filter(|t| t.expires > now)
            .map(|t| t.session.clone())
    }

    /// [`Self::receive`], the upload keyed `upload_key` ([`Self::new_key`]).
    pub async fn receive_keyed(
        &self,
        ticket: &str,
        upload_key: &str,
        declared_len: Option<u64>,
        body: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<Received, ReceiveError> {
        self.admit(ticket, upload_key, declared_len)?.receive(body).await
    }

    /// Let an upload in on `ticket`, keyed `upload_key` ([`Self::new_key`]),
    /// before its body arrives: the ticket is spent and the room the upload
    /// may need reserved, or the refusal [`Self::receive`] would give is
    /// given now. For a server that must know the upload is let in before
    /// it does anything with it (a fleet's home, before it starts the copies
    /// of it): [`Admitted::receive`] then takes the body. An admission
    /// dropped unreceived gives its room back; its ticket stays spent.
    pub fn admit(
        &self,
        ticket: &str,
        upload_key: &str,
        declared_len: Option<u64>,
    ) -> Result<Admitted, ReceiveError> {
        // A ticket the store never minted is refused before anything else is
        // looked at: the route is outside the bearer gate, and a sweep is
        // work over every ticket and upload under the lock every session's
        // calls wait on. A known ticket's expiry is looked at by the sweep.
        if !self.inner.state().tickets.contains_key(ticket) {
            tracing::info!("upload refused: no such ticket (spent, expired or unknown)");
            return Err(ReceiveError::UnknownTicket);
        }
        self.let_in(Arrival::Ticket(ticket), upload_key, declared_len)
    }

    /// Receive a copy of the upload `upload_key` of `session`, which its home
    /// is streaming to this node and the others of `holders` (in rank order,
    /// the home first) as it arrives: received as an upload is — the same
    /// limits, the same budget, the session's earlier bundle here giving way
    /// — but held *pending*, deployable by nothing, until the home commits it
    /// ([`Self::commit`]), and removed after [`PENDING_COPY_TTL`] if it does
    /// not. `generation` is the home's [`Admitted::generation`] of it: a copy
    /// older than the session's upload here is refused
    /// ([`ReceiveError::Superseded`]), so that one delayed on its way cannot
    /// replace, and end, the newer upload whose copy this node holds.
    pub async fn receive_copy(
        &self,
        upload_key: &str,
        session: &str,
        holders: Vec<String>,
        generation: u64,
        declared_len: Option<u64>,
        body: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<Received, ReceiveError> {
        if !is_key(upload_key) {
            return Err(ReceiveError::Body("not an upload key".into()));
        }
        let arrival = Arrival::Copy { session, holders, generation };
        self.let_in(arrival, upload_key, declared_len)?.receive(body).await
    }

    /// Whether a copy for `session` would be let in now, by what a
    /// [`Self::receive_copy`] checks before it reads a byte: for a home
    /// choosing the nodes to copy an upload to.
    pub fn would_take_copy(&self, session: &str) -> Result<(), ReceiveError> {
        self.locked(|state, lapsed| {
            if self.inner.stopping.is_cancelled() {
                return Err(ReceiveError::Stopping);
            }
            let session = &owner_of(session);
            if state.receiving.contains(session) {
                return Err(ReceiveError::Busy);
            }
            let giving_way: u64 =
                state.uploads.values().filter(|u| u.session == *session).map(|u| u.bytes).sum();
            let lapsing: u64 = lapsed.iter().map(|l| l.bytes).sum();
            let held = state.bytes.saturating_sub(giving_way).saturating_sub(lapsing);
            if held + self.inner.limits.extracted_bytes > self.inner.max_total_bytes {
                return Err(ReceiveError::Full);
            }
            Ok(())
        })
    }

    /// Let `arrival` in, keyed `upload_key`: the checks, the reservation,
    /// and the bundles it replaces taken out of the store (removed as its
    /// body begins to arrive).
    fn let_in(
        &self,
        arrival: Arrival<'_>,
        upload_key: &str,
        declared_len: Option<u64>,
    ) -> Result<Admitted, ReceiveError> {
        let limits = self.inner.limits;
        let upload_id = upload_key.to_string();
        let mut superseded = Vec::new();
        let (receiving, making_way) = self.locked(|state, lapsed| {
            if self.inner.stopping.is_cancelled() {
                tracing::info!("upload refused: the server is stopping");
                return Err(ReceiveError::Stopping);
            }
            let (session, copy_of, generation) = match &arrival {
                Arrival::Ticket(ticket) => {
                    let Some(Ticket { session, .. }) = state.tickets.remove(*ticket) else {
                        tracing::info!(
                            "upload refused: no such ticket (spent, expired or unknown)"
                        );
                        return Err(ReceiveError::UnknownTicket);
                    };
                    (session, None, now_ns().max(state.generation + 1))
                }
                Arrival::Copy { session, holders, generation } => {
                    if state.uploads.contains_key(&upload_id) {
                        tracing::warn!(session, upload_id, "copy refused: held already");
                        return Err(ReceiveError::Busy);
                    }
                    // Generations come from each home's clock, so they order
                    // only the uploads of one home: a copy replaces an upload
                    // of its session only when both come from the same home
                    // and it is the newer. One held from another home is of
                    // an order unknown, and the copy is refused (its home
                    // then has one copy fewer) rather than risk replacing a
                    // newer bundle with an older one.
                    let own = self.inner.node.get().map(String::as_str);
                    let home = holders.first().map(String::as_str);
                    let theirs = owner_of(session);
                    let newer = state.uploads.values().any(|u| {
                        let held_from = u.holders.first().map(String::as_str).or(own);
                        u.session == theirs && (held_from != home || u.generation > *generation)
                    });
                    if newer {
                        tracing::warn!(
                            session,
                            upload_id,
                            "copy refused: a newer one, or one from another home, is held"
                        );
                        return Err(ReceiveError::Superseded);
                    }
                    (session.to_string(), Some(holders.clone()), *generation)
                }
            };
            if declared_len.is_some_and(|len| len > limits.archive_bytes) {
                let max = limits.archive_bytes;
                tracing::warn!(session, ?declared_len, max, "upload refused: declared too large");
                return Err(ReceiveError::TooLarge(max));
            }
            // Whose it is, as the store keeps it.
            let owner = owner_of(&session);
            if state.receiving.contains(&owner) {
                tracing::warn!(session, "upload refused: another is arriving for the session");
                return Err(ReceiveError::Busy);
            }
            // The bundle the session was holding gives way to this one, so
            // its bytes are room this one may use — but it goes only once
            // this one is let in: a refusal leaves the session what it had.
            let (replaced, giving_way): (Vec<String>, u64) = state
                .uploads
                .iter()
                .filter(|(_, u)| u.session == owner)
                .fold((Vec::new(), 0), |(mut ids, bytes), (id, u)| {
                    ids.push(id.clone());
                    (ids, bytes + u.bytes)
                });
            // So are the bytes of the bundles that have lapsed: charged
            // still, since they are still there, and removed with the one
            // replaced before a byte of this one is written.
            let lapsing: u64 = lapsed.iter().map(|l| l.bytes).sum();
            // Its size is known only once it has arrived: the most it may
            // extract to is held for it until then.
            let reserved = limits.extracted_bytes;
            let held = state.bytes.saturating_sub(giving_way).saturating_sub(lapsing);
            if held + reserved > self.inner.max_total_bytes {
                tracing::warn!(session, held = state.bytes, "upload refused: the store is full");
                return Err(ReceiveError::Full);
            }
            let mut making_way = std::mem::take(lapsed);
            // A replaced upload with copies elsewhere is over, as a deployed
            // one is: remembered so, for its holders that ask, and they are
            // told, so that no copy of it deploys the superseded bundle.
            // In a fleet a replaced upload without copies is remembered too: a
            // copy whose commit went unconfirmed still names this node, and
            // asks it.
            for id in &replaced {
                let holders = state.uploads.get(id).map(|u| u.holders.clone()).unwrap_or_default();
                if holders.len() > 1 || self.inner.node.get().is_some() {
                    let until = Instant::now() + UPLOAD_TTL;
                    state.taken.insert(id.clone(), Taken::Done { until });
                }
                if holders.len() > 1 {
                    superseded.push((id.clone(), holders));
                }
            }
            making_way
                .extend(replaced.iter().filter_map(|id| remove_upload(&self.inner, state, id)));
            state.bytes += reserved;
            state.receiving.insert(owner.clone());
            state.generation = state.generation.max(generation);
            let receiving = Receiving {
                store: self.inner.clone(),
                session,
                owner,
                dir: self.inner.dir.join(&upload_id),
                reserved,
                finished: false,
                copy_of,
                generation,
            };
            Ok((receiving, MakingWay(making_way)))
        })?;
        if let Some(events) = self.inner.events.get() {
            for (key, holders) in &superseded {
                events.ended(key, holders, false);
            }
        }
        Ok(Admitted { uploads: self.clone(), upload_id, receiving, making_way })
    }
}

/// An upload let in ([`Uploads::admit`]), its body yet to arrive.
pub struct Admitted {
    uploads: Uploads,
    upload_id: String,
    receiving: Receiving,
    making_way: MakingWay,
}

/// The bundles an admitted upload replaces, removed once its body begins to
/// arrive, or, if it never does, when the admission is dropped: on a thread
/// that may block either way.
struct MakingWay(Vec<Leaving>);

impl MakingWay {
    fn into_vec(mut self) -> Vec<Leaving> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for MakingWay {
    fn drop(&mut self) {
        clear(std::mem::take(&mut self.0));
    }
}

impl Admitted {
    /// When the upload was let in here, as Unix time in nanoseconds, and
    /// greater than any let in here before it: what a home sends with each
    /// copy ([`Uploads::receive_copy`]), for the copies to tell an older
    /// upload of the session from a newer one.
    pub fn generation(&self) -> u64 {
        self.receiving.generation
    }

    /// Receive the body of the upload let in: extracted as it arrives, and
    /// answered as [`Uploads::receive`] answers.
    pub async fn receive(
        self,
        body: impl AsyncRead + Unpin + Send + 'static,
    ) -> Result<Received, ReceiveError> {
        let Self { uploads, upload_id, receiving, making_way } = self;
        let inner = &uploads.inner;
        let limits = inner.limits;
        let session = receiving.session.clone();
        let (root, (idle, time)) = (inner.dir.clone(), inner.patience);
        let stop = inner.stopping.clone();
        let stopping = inner.stopping.clone();
        let runtime = tokio::runtime::Handle::current();
        let plugins = uploads.plugins();
        let id = upload_id.clone();
        // The guard goes to the thread with the body: see `Receiving`.
        let extracting = tokio::task::spawn_blocking(move || {
            // The room this bundle was let in on is made first: what the
            // session was holding, and what had lapsed.
            drop(making_way.into_vec());
            make_private_dir(&root)
                .and_then(|()| make_new_private_dir(&receiving.dir))
                .map_err(|e| ReceiveError::Storage(e.to_string()))?;
            let dir = Utf8PathBuf::from_path_buf(receiving.dir.clone()).map_err(|p| {
                ReceiveError::Storage(format!("the upload path '{}' is not UTF-8", p.display()))
            })?;
            let vetting = runtime.clone();
            let body =
                Arriving { body, runtime, idle, deadline: Instant::now() + time, time, stop };
            let extracted = host::extract_bundle_from(body, &dir, &limits)?;
            // All of it has arrived and is a bundle's shape: now whether it
            // is one this server will deploy. Said here, on the upload, and
            // the bundle not kept, rather than at the deploy it would fail.
            vetting.block_on(host::vet_plugins(&extracted.fs, &limits, &plugins)).map_err(|e| {
                match e {
                    VetError::NotABundle(why) => ReceiveError::NotABundle(why),
                    VetError::PluginNotAllowed(why) => ReceiveError::PluginNotAllowed(why),
                }
            })?;
            receiving.finish(&id, extracted.bytes);
            Ok::<_, ReceiveError>((extracted.bytes, extracted.archive_bytes))
        });
        let outcome = extracting
            .await
            .unwrap_or_else(|e| {
                Err(ReceiveError::Storage(format!("the extraction did not finish: {e}")))
            })
            // A body cut off because the server is stopping is said as that,
            // not as a transfer that failed.
            .map_err(|e| match e {
                ReceiveError::Body(_) if stopping.is_cancelled() => ReceiveError::Stopping,
                e => e,
            });
        match outcome {
            Ok((bytes, archive_bytes)) => {
                tracing::info!(session, upload_id, bytes, archive_bytes, "bundle uploaded");
                Ok(Received { upload_id, bytes, archive_bytes, expires_in: UPLOAD_TTL })
            }
            Err(e) => {
                match &e {
                    ReceiveError::Storage(_) => tracing::error!(session, %e, "upload failed"),
                    _ => tracing::warn!(session, %e, "upload refused"),
                }
                Err(e)
            }
        }
    }
}

impl Uploads {
    /// Hand `upload_id` to its deploy, if `session` is the one that uploaded
    /// it and there is room for the deploy to run: the bundle's directory,
    /// and its hold on the budget until the returned handle drops. A deploy
    /// is charged the most its directory may come to, not what its bundle
    /// extracted to (see the module docs), so the hold grows here; an upload
    /// refused for want of that room is left as it was, to be asked for
    /// again.
    pub async fn take(&self, upload_id: &str, session: &str) -> Result<TakenUpload, TakeError> {
        self.take_for(upload_id, session, HandBack::default()).await
    }

    /// [`Self::take`], for a deploy call whose `hand_back` says, by the time
    /// the deploy ends, whether the upload is to be handed back to its other
    /// holders rather than used up (it has copies, and the call was stopped
    /// by the node relaying it, not by its client).
    pub async fn take_for(
        &self,
        upload_id: &str,
        session: &str,
        hand_back: HandBack,
    ) -> Result<TakenUpload, TakeError> {
        let upload_id = upload_key(upload_id);
        let owner = owner_of(session);
        let (taken, making_way) = self.locked(|state, lapsed| {
            let Some(bytes) = state
                .uploads
                .get(upload_id)
                .filter(|u| u.session == owner && !u.pending)
                .filter(|u| u.can_be_taken())
                .map(|u| u.bytes)
            else {
                tracing::info!(session, upload_id, "no such upload for the session");
                return Err(TakeError::NoSuchUpload);
            };
            let charged = self.inner.limits.extracted_bytes.max(bytes);
            // What has lapsed is room, as it is for an arrival: removed
            // before the deploy is handed its bundle.
            let lapsing: u64 = lapsed.iter().map(|l| l.bytes).sum();
            let held = state.bytes.saturating_sub(lapsing);
            if held + (charged - bytes) > self.inner.max_total_bytes {
                tracing::warn!(session, upload_id, held, "no room to deploy the upload");
                return Err(TakeError::NoRoom);
            }
            state.bytes += charged - bytes;
            tracing::info!(session, upload_id, "upload taken by a deploy");
            let mut upload =
                state.uploads.remove(upload_id).expect("looked up above, under the lock");
            let deploys = upload.deploys.saturating_add(1);
            // On record as taken, with this deploy counted: a process that
            // goes while it runs leaves the upload for the next one to hold
            // again, as the deploy's own end would.
            upload.deploys = deploys;
            if !self.inner.record(upload_id, &upload, true) {
                // Not on record, with an older record in its place: a
                // process that went mid-deploy would leave an upload that
                // counts a deploy fewer than it has had. The upload stays
                // as it was, and the deploy is not begun.
                upload.deploys = deploys - 1;
                state.bytes = state.bytes.saturating_sub(charged - bytes);
                state.uploads.insert(upload_id.to_string(), upload);
                return Err(TakeError::NotRecorded);
            }
            // Remembered for every upload of a node in a fleet, copies or not:
            // a copy whose commit went unconfirmed still holds a list naming
            // this node, and asks it what became of the upload.
            if upload.holders.len() > 1 || self.inner.node.get().is_some() {
                state.taken.insert(upload_id.to_string(), Taken::Running);
            }
            let holders = upload.holders.clone();
            let in_fleet = holders.len() > 1 || self.inner.node.get().is_some();
            if in_fleet {
                *state.running.entry(owner.clone()).or_default() += 1;
            }
            let taken = TakenUpload {
                dir: upload.dir,
                bytes,
                charged,
                store: self.inner.clone(),
                key: upload_id.to_string(),
                holders,
                running_for: in_fleet.then(|| owner.clone()),
                hand_back,
                session: upload.session,
                generation: upload.generation,
                gone: upload.gone,
                deploys,
                spared: upload.spared,
                waited_until: upload.expires,
                keep: false,
                never_began: false,
            };
            Ok((taken, std::mem::take(lapsed)))
        })?;
        let mut taken = taken;
        if self.inner.keep {
            // That the deploy has taken the upload is on disk before the
            // deploy is handed its bundle: flushed here, off the store's
            // lock, and waited for. A host that goes down with the deploy
            // running then comes back with this deploy counted. Should
            // this call be let go of meanwhile, the upload is left as it
            // was, as for a deploy that never began. So it is where the
            // record could not be flushed: the deploy is not begun on the
            // word of a record that may not outlast the host.
            let before = (taken.keep, taken.never_began, taken.spared);
            taken.not_begun();
            let (dir, record) =
                (self.inner.dir.clone(), kept_path(&self.inner.dir.join(&taken.key)));
            #[cfg(test)]
            let failing = self.inner.flusher.failing.load(std::sync::atomic::Ordering::SeqCst);
            #[cfg(not(test))]
            let failing = false;
            #[cfg(test)]
            let held = self.inner.flusher.held.lock().unwrap_or_else(|e| e.into_inner()).take();
            let flushing = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(held) = held {
                    let _ = held.recv();
                }
                match failing {
                    true => Err(std::io::Error::other("the disk takes no flush")),
                    false => flush(&dir, std::iter::once(&record)),
                }
            });
            let flushed = match flushing.await {
                Ok(flushed) => flushed,
                Err(e) => Err(std::io::Error::other(e)),
            };
            if let Err(e) = flushed {
                tracing::error!(
                    upload_id = taken.key,
                    %e,
                    "that a deploy takes an upload could not be flushed to disk: not begun"
                );
                // Handed back as it stands: kept, and none of its five.
                drop(taken);
                return Err(TakeError::NotRecorded);
            }
            (taken.keep, taken.never_began, taken.spared) = before;
        }
        if taken.holders.len() > 1 {
            if let Some(events) = self.inner.events.get() {
                events.taken(&taken.key, session, &taken.holders, &taken.gone, taken.deploys);
            }
        }
        if !making_way.is_empty() {
            // Dropped where it runs, or with the closure if it never does.
            let _ = tokio::task::spawn_blocking(move || drop(making_way)).await;
        }
        Ok(taken)
    }
}

impl Uploads {
    /// Commit the copy `key`: its home has seen it arrive whole, the same as
    /// its own, and names its final `holders`. From now on it is held like an
    /// upload, for [`UPLOAD_TTL`]. False when there is no such pending copy,
    /// and once this store is stopping: committed then, the copy would be held
    /// past the hand-back the stop makes, and the holders below this one would
    /// wait for it. Its home leaves it out instead.
    ///
    /// Once committed, the copy takes its commit again only with fewer holders
    /// (the home first still, the rest in their order, and at least one copy):
    /// its home leaves out a copy whose commit was refused, which holds
    /// nothing, so this copy need not wait on it.
    pub fn commit(&self, key: &str, holders: Vec<String>) -> bool {
        self.locked(|state, _| match state.uploads.get_mut(key) {
            _ if self.inner.stopping.is_cancelled() => false,
            Some(upload) if upload.pending => {
                upload.pending = false;
                upload.holders = holders;
                upload.expires = Instant::now() + UPLOAD_TTL;
                self.inner.record(key, upload, false);
                true
            }
            Some(upload) if narrows(&upload.holders, &holders) => {
                upload.holders = holders;
                self.inner.record(key, upload, false);
                true
            }
            _ => false,
        })
    }

    /// Name the holders of the upload `key` received here, in rank order
    /// (this node first): it has copies on the others. Once this store is
    /// stopping, an upload named with copies is handed back as it is named,
    /// as it would have been had it been waiting at the stop
    /// ([`Self::hand_back_waiting`]), which passes over what this hands back;
    /// or, while a deploy of its session still runs from here, once that
    /// deploy has ended, as a waiting one is.
    pub fn set_holders(&self, key: &str, holders: Vec<String>) -> NamedHolders {
        self.locked(|state, _| {
            let State { uploads, running, .. } = state;
            let Some(upload) = uploads.get_mut(upload_key(key)) else {
                return NamedHolders::Gone;
            };
            upload.holders = holders;
            self.inner.record(upload_key(key), upload, false);
            if self.inner.stopping.is_cancelled()
                && upload.holders.len() > 1
                && !running.contains_key(&upload.session)
            {
                upload.handed_back = true;
                return NamedHolders::HandedBack;
            }
            NamedHolders::Waiting
        })
    }

    /// The upload `key` of `session` as a holder sees it, if this store
    /// holds it and it has copies.
    pub fn copy_view(&self, key: &str, session: &str) -> Option<CopyView> {
        self.locked(|state, _| {
            let upload = state.uploads.get(upload_key(key))?;
            (upload.session == owner_of(session) && upload.holders.len() > 1).then(|| CopyView {
                holders: upload.holders.clone(),
                pending: upload.pending,
                pinned_by: upload.pinned_by.clone(),
                gone: upload.gone.clone(),
                // A `taken` that gave no number is one from a node that
                // tells of no end either.
                unsettled: upload.begun > upload.deploys
                    || (upload.begun == 0
                        && upload.pinned_by.as_ref().is_some_and(|by| !upload.gone.contains(by))),
            })
        })
    }

    /// Take in that the holder `from` has said what every deploy of the
    /// upload `key` it began came to, without saying how many there were (a
    /// node that restarted no longer knows): nothing of ITS deploys is left
    /// unheard ([`CopyView::unsettled`]). That settles the upload only if
    /// the latest deploy heard to begin was that holder's: another holder's
    /// deploy is not accounted for by what this one says of its own.
    pub fn note_settled(&self, key: &str, from: &str) {
        let key = upload_key(key);
        self.locked(|state, _| {
            if let Some(upload) = state.uploads.get_mut(key) {
                if upload.begun_by.as_deref() == Some(from) && upload.begun > upload.deploys {
                    upload.deploys = upload.begun;
                    // On record too: a start that holds the copy again
                    // counts what it had heard.
                    self.inner.record(key, upload, false);
                }
            }
        });
    }

    /// Take in that the holder `from` began deploy number `deploys` of the
    /// upload `key`, as its `taken` said, if this store holds a copy: until
    /// that holder says how many deploys the upload has had, and it is that
    /// many ([`Self::note_deploys`]), what that deploy came to is not known
    /// here ([`CopyView::unsettled`]).
    pub fn note_begun(&self, key: &str, from: &str, deploys: u8) {
        let key = upload_key(key);
        self.locked(|state, _| {
            if let Some(upload) = state.uploads.get_mut(key) {
                let holds = upload.holders.iter().any(|h| h == from);
                if holds && !upload.gone.contains(from) && deploys > upload.begun {
                    upload.begun = deploys;
                    upload.begun_by = Some(from.to_string());
                }
            }
        });
    }

    /// How many deploys have taken the upload `key`, as far as this store
    /// knows: of one waiting here, or of one it handed back. What goes with
    /// a hand-back, for the count to be the upload's and not each node's.
    pub fn deploys_of(&self, key: &str) -> u8 {
        self.counts_of(key).0
    }

    /// [`Self::deploys_of`], with how many of those deploys took the upload
    /// and never began ([`TakenUpload::not_begun`]): they are numbered among
    /// its deploys, and are none of the ones it gets
    /// ([`MAX_DEPLOYS_PER_UPLOAD`]). Both go with a hand-back, so that a
    /// node that deploys the upload next counts as this one does.
    pub fn counts_of(&self, key: &str) -> (u8, u8) {
        let key = upload_key(key);
        self.locked(|state, _| match (state.uploads.get(key), state.taken.get(key)) {
            (Some(upload), _) => (upload.deploys, upload.spared),
            (None, Some(Taken::HandedBack { deploys, spared, .. })) => (*deploys, *spared),
            (None, _) => (0, 0),
        })
    }

    /// Take in how many deploys the upload `key` has had on the node that
    /// hands it back, if this store holds a copy: the most deploys one
    /// upload gets ([`MAX_DEPLOYS_PER_UPLOAD`]) is counted across its
    /// holders.
    pub fn note_deploys(&self, key: &str, deploys: u8) {
        self.note_counts(key, deploys, 0);
    }

    /// [`Self::note_deploys`], with how many of those deploys never began
    /// on the node that says so ([`Self::counts_of`]). Without that a copy
    /// would count each of them as one of the five the upload gets, and
    /// refuse an upload that was asked for five times and never deployed.
    ///
    /// What is taken in is how many deploys were taken and how many of them
    /// ran, the most either side knows of each: neither goes down. How many
    /// were spared follows from the two. Two holders can each have taken
    /// the deploy of one number (neither had heard of the other's), of
    /// which one ran and the other was kept from beginning by the first's
    /// claim: the one that ran is counted, and is not taken back by the
    /// other's word that its own never began.
    pub fn note_counts(&self, key: &str, deploys: u8, spared: u8) {
        let key = upload_key(key);
        self.locked(|state, _| {
            if let Some(upload) = state.uploads.get_mut(key) {
                let before = (upload.deploys, upload.spared);
                let ran = upload.deploys.saturating_sub(upload.spared);
                let ran = ran.max(deploys.saturating_sub(spared));
                upload.deploys = upload.deploys.max(deploys);
                upload.spared = upload.deploys.saturating_sub(ran);
                if (upload.deploys, upload.spared) != before {
                    self.inner.record(key, upload, false);
                }
            }
        });
    }

    /// What this store says of the upload `key` to another of its holders.
    pub fn state_of(&self, key: &str) -> HolderState {
        let key = upload_key(key);
        self.locked(|state, _| {
            if let Some(upload) = state.uploads.get(key) {
                return if upload.pending {
                    HolderState::Pending
                } else if upload.handed_back {
                    HolderState::HandedBack
                } else if upload.pinned_by.as_ref().is_some_and(|by| !upload.gone.contains(by)) {
                    HolderState::RunningElsewhere
                } else {
                    HolderState::Held
                };
            }
            match state.taken.get(key) {
                Some(Taken::Running) => HolderState::Running,
                Some(Taken::Done { .. }) => HolderState::Done,
                Some(Taken::HandedBack { .. }) => HolderState::HandedBack,
                None => HolderState::Unknown,
            }
        })
    }

    /// Take in what the holder `from` says of the upload `key`, if this store
    /// holds it and `from` is one of its holders: a `taken` pins it (the copy
    /// waits on that deploy, and lapses [`UPLOAD_TTL`] after the last one), a
    /// `done` removes it, a `handed back` counts `from` gone (and keeps the
    /// copy [`UPLOAD_TTL`] more). A hand-back is final: a holder hands back
    /// only as it stops, and what it says after is a message sent before
    /// (each goes on its own), so a `taken` from a holder gone is ignored.
    ///
    /// A copy still pending takes them too, its holders being known from its
    /// arrival: a `done` that comes before a delayed commit must end the copy
    /// rather than be lost (the holder sending it would stop there), or the
    /// commit would make a used-up upload deployable again. A pending copy
    /// keeps its own lapse, which no message extends.
    pub fn note(&self, key: &str, from: &str, message: HolderMessage) {
        let key = upload_key(key);
        self.locked(|state, leaving| {
            let Some(upload) = state.uploads.get_mut(key) else {
                // Taken by a deploy here: a hand-back is kept for when the
                // upload is held again, should that deploy leave it.
                let running = matches!(state.taken.get(key), Some(Taken::Running));
                if running && matches!(message, HolderMessage::HandedBack) {
                    state.left_meanwhile.entry(key.to_string()).or_default().insert(from.into());
                }
                return;
            };
            if !upload.holders.iter().any(|h| h == from) {
                return;
            }
            let later = Instant::now() + UPLOAD_TTL;
            match message {
                HolderMessage::Taken => {
                    if upload.gone.contains(from) {
                        return;
                    }
                    upload.pinned_by = Some(from.to_string());
                    if !upload.pending {
                        upload.expires = later;
                        // The copy lives by what its holders say, so its
                        // record follows: a start that read the time the
                        // copy arrived with would remove one a deploy still
                        // pins, or one handed to this node.
                        self.inner.record(key, upload, false);
                    }
                }
                HolderMessage::HandedBack => {
                    upload.gone.insert(from.to_string());
                    if !upload.pending {
                        upload.expires = upload.expires.max(later);
                        self.inner.record(key, upload, false);
                    }
                }
                HolderMessage::Done => {
                    leaving.extend(remove_upload(&self.inner, state, key));
                    state.taken.insert(key.to_string(), Taken::Done { until: later });
                }
            }
        });
    }

    /// Drop the copy `key` that its home `from` (its first holder) left out
    /// of the upload: one whose commit it could not confirm, or that never
    /// arrived the same as its own. No trace is kept: asked of it, this node
    /// knows nothing of it, which is what a holder left out should say.
    /// False when there is no such copy of `from`'s.
    pub fn abandon(&self, key: &str, from: &str) -> bool {
        let key = upload_key(key);
        self.locked(|state, leaving| {
            let home = state.uploads.get(key).and_then(|u| u.holders.first());
            if home.is_none_or(|home| home != from) {
                return false;
            }
            leaving.extend(remove_upload(&self.inner, state, key));
            true
        })
    }

    /// Stop holding the upload `key`: a holder above this one says it was
    /// deployed.
    pub fn discard(&self, key: &str) {
        let key = upload_key(key);
        self.locked(|state, leaving| {
            leaving.extend(remove_upload(&self.inner, state, key));
            state.taken.insert(key.to_string(), Taken::Done { until: Instant::now() + UPLOAD_TTL });
        });
    }

    /// Hand back every upload with copies waiting here, as this node stops:
    /// each is marked so (what [`Self::state_of`] answers), and returned with
    /// its holders, for the server to tell them. One handed back already is
    /// not returned again: its holders have been told.
    ///
    /// Except the uploads of a session whose deploy still runs from here:
    /// handed back, its holders could deploy one at once, while that deploy
    /// is still ending, and a holder that never heard its `taken` (one the
    /// running upload had no copy on) would not wait for it. Each stays held
    /// (what a holder asking hears) until the last such deploy has ended, and
    /// is then handed back ([`UploadEvents::handed_back`]).
    pub fn hand_back_waiting(&self) -> Vec<(String, Vec<String>)> {
        self.locked(|state, _| hand_back_waiting_in(state, None))
    }
}

/// Mark handed back, and return with their holders, the uploads with copies
/// waiting in `state` (of `session` only, when given) whose session has no
/// deploy running from this store.
fn hand_back_waiting_in(state: &mut State, session: Option<&str>) -> Vec<(String, Vec<String>)> {
    let State { uploads, running, .. } = state;
    uploads
        .iter_mut()
        .filter(|(_, u)| {
            !u.pending
                && !u.handed_back
                && u.holders.len() > 1
                && session.is_none_or(|s| u.session == s)
                && !running.contains_key(&u.session)
        })
        .map(|(key, u)| {
            u.handed_back = true;
            (key.clone(), u.holders.clone())
        })
        .collect()
}

/// How an upload arrives: on a ticket, or as a copy from its home.
enum Arrival<'a> {
    Ticket(&'a str),
    Copy { session: &'a str, holders: Vec<String>, generation: u64 },
}

/// Now, as Unix time in nanoseconds (0 for a clock set before 1970).
fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| u64::try_from(since.as_nanos()).unwrap_or(u64::MAX))
}

/// Whether `key` is an upload's key: 256 bits in lowercase hex.
fn is_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A request body as the extractor reads it: a blocking reader over an
/// asynchronous one, on a thread that may block. Each read waits for the
/// next chunk, but not for ever: a body that stops arriving, or that has
/// taken too long in all, ends in an error, and the extraction with it.
struct Arriving<R> {
    body: R,
    runtime: tokio::runtime::Handle,
    idle: Duration,
    deadline: Instant,
    time: Duration,
    /// The store's [`Uploads::stop`]: a body still arriving then is given up
    /// on at its next read.
    stop: CancellationToken,
}

impl<R: AsyncRead + Unpin> std::io::Read for Arriving<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timed_out = |why: String| std::io::Error::new(std::io::ErrorKind::TimedOut, why);
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timed_out(format!(
                "the upload took longer than the {} seconds one may",
                self.time.as_secs()
            )));
        }
        let wait = self.idle.min(left);
        let (body, stop) = (&mut self.body, &self.stop);
        let read = self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = stop.cancelled() => None,
                read = tokio::time::timeout(wait, body.read(buf)) => Some(read),
            }
        });
        match read {
            // Not `Interrupted`, which readers take as "try again".
            None => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the server is stopping",
            )),
            Some(Ok(read)) => read,
            Some(Err(_)) => Err(timed_out(format!(
                "no data arrived for {} seconds, or the upload ran out of time",
                wait.as_secs()
            ))),
        }
    }
}

/// Drop expired tickets, and stop holding expired uploads: their bundles
/// are added to `leaving`, for the caller to remove once the lock is
/// released.
fn sweep(store: &Arc<Inner>, state: &mut State, leaving: &mut Vec<Leaving>) {
    let now = Instant::now();
    state.tickets.retain(|_, t| t.expires > now);
    state.taken.retain(|_, taken| match taken {
        Taken::Running => true,
        Taken::Done { until } | Taken::HandedBack { until, .. } => *until > now,
    });
    let expired: Vec<String> =
        state.uploads.iter().filter(|(_, u)| u.expires <= now).map(|(id, _)| id.clone()).collect();
    leaving.extend(expired.iter().filter_map(|id| remove_upload(store, state, id)));
}

/// Stop holding an upload. Its bundle, and its share of the budget, go when
/// what this returns is dropped, which is not to be under the lock.
fn remove_upload(store: &Arc<Inner>, state: &mut State, upload_id: &str) -> Option<Leaving> {
    let upload = state.uploads.remove(upload_id)?;
    // Off the record now, while the store still answers for it having gone:
    // the tree is removed later, on a thread of its own, and a process that
    // went in between would find a bundle on record that a holder was told
    // is done with, or that had lapsed.
    if store.keep {
        remove_kept(&upload.dir);
    }
    Some(Leaving { store: store.clone(), dir: upload.dir, bytes: upload.bytes })
}

/// Whose an upload is, as the store keeps it and writes it: a digest of the
/// session, from which the session cannot be read back.
fn owner_of(session: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"imcp2/upload-owner/v1\0");
    hasher.update(session.as_bytes());
    hex::encode(hasher.finalize())
}

/// Now, in Unix seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The second `left` from now falls in, by the wall clock: one sum, cut to a
/// second once. The same deadline is then written the same at every write of
/// a record; the seconds of now and of what is left, each cut by itself,
/// come to one fewer at some writes than at others.
fn unix_after(left: Duration) -> u64 {
    std::time::SystemTime::now()
        .checked_add(left)
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs())
}

/// How long the record of an upload a deploy has taken is good for: the time
/// a deploy may last before its server ends it, and what its end would then
/// leave the upload ([`UPLOAD_TTL`]). A process that starts within it holds
/// the bundle again; one that starts later finds it lapsed, as it would
/// have been by then.
const TAKEN_FOR: Duration =
    Duration::from_secs(super::DEFAULT_MAX_DURATION.as_secs() + UPLOAD_TTL.as_secs());

/// What is written beside a bundle that outlives its process
/// ([`Uploads::kept_across_restarts`]): enough to hold it again. Fields are
/// added with defaults, never renamed: a start reads what an older version
/// wrote.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeptUpload {
    /// A digest of the session it belongs to ([`owner_of`]).
    owner: String,
    /// What it extracted to.
    bytes: u64,
    generation: u64,
    /// Its holders, where it has copies.
    #[serde(default)]
    holders: Vec<String>,
    /// How many deploys have taken it.
    #[serde(default)]
    deploys: u8,
    /// How many of those never began ([`TakenUpload::not_begun`]).
    #[serde(default)]
    spared: u8,
    /// When it lapses, in Unix seconds: for one a deploy had taken, the
    /// latest it could still have been waiting had that deploy run its time
    /// ([`TAKEN_FOR`]).
    expires_at: u64,
    /// A deploy of it was running when this was written.
    #[serde(default)]
    taken: bool,
}

/// Where the record of the bundle in `dir` is: beside it, under its key.
fn kept_path(dir: &Path) -> PathBuf {
    dir.with_extension("json")
}

/// Remove the record of the bundle in `dir`, if it has one. Whether there
/// is none now: `false` is a record that stands though the bundle is done
/// with, which the next start would hold the bundle again by.
fn remove_kept(dir: &Path) -> bool {
    // A path with no name is no bundle's: nothing is beside it.
    if dir.file_name().is_none() {
        return true;
    }
    match std::fs::remove_file(kept_path(dir)) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            tracing::error!(
                record = %kept_path(dir).display(),
                %e,
                "the record of an upload that is done with could not be removed: a start that \
                 finds it holds the bundle again"
            );
            false
        }
    }
}

/// Write `kept` beside the bundle `key` under `dir`, whole or not at all.
/// `flushed`: on disk before it takes its name, and the name after, for a
/// caller that holds up nothing by it (a start). One that writes under the
/// store's lock leaves the flushing to the store's own thread ([`Flusher`]).
fn write_kept(dir: &Path, key: &str, kept: &KeptUpload, flushed: bool) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(kept).map_err(std::io::Error::other)?;
    let path = kept_path(&dir.join(key));
    let partial = dir.join(format!("{key}.partial"));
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
        // On disk before it takes the name: a host that goes down must not
        // come back with an empty record, or with the one before it, under
        // which a start would hold the bundle as it stood then.
        if flushed {
            file.sync_all()?;
        }
    }
    std::fs::rename(&partial, &path)?;
    // And the name is the directory's to keep, as a job's record is.
    #[cfg(unix)]
    if flushed {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Read what an earlier process left under `dir`: the bundles to hold again,
/// by key, and how many entries were removed. A bundle is held again when it
/// is a directory named by a key, with a record beside it that reads, time
/// left (or a deploy that was running, which had not used it up), and room
/// within `max_total_bytes`; the newest first, should they not all fit.
/// Whatever else is there is removed: links are never followed.
fn restore_kept(dir: &Path, max_total_bytes: u64) -> (Vec<(String, Upload)>, usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (Vec::new(), 0);
    };
    let now = unix_now();
    let mut found = Vec::new();
    let mut left = 0;
    let entries: Vec<_> = entries.flatten().collect();
    for entry in &entries {
        let name = entry.file_name();
        let Some(key) = name.to_str().filter(|name| is_key(name)) else { continue };
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let record = std::fs::read(kept_path(&entry.path()))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<KeptUpload>(&bytes).ok());
        let Some(kept) = record else { continue };
        found.push((key.to_string(), entry.path(), kept));
    }
    // The newest first: what does not fit, should the budget have shrunk, is
    // the oldest.
    found.sort_by_key(|(_, _, kept)| std::cmp::Reverse(kept.generation));
    // One bundle to a session, its newest: an upload replaces the one
    // before it, which a process that went mid-deploy had not yet removed.
    // Judged before time and room are, so that a newer upload that has
    // lapsed, or does not fit, does not bring back the one it replaced.
    let mut owners = HashSet::new();
    found.retain(|(_, _, kept)| owners.insert(kept.owner.clone()));
    // Within its time, and with a deploy left to it.
    found.retain(|(_, _, kept)| {
        let ran = kept.deploys.saturating_sub(kept.spared);
        let last = ran >= MAX_DEPLOYS_PER_UPLOAD || kept.deploys == MAX_TAKES_PER_UPLOAD;
        kept.expires_at > now && !(kept.taken && last)
    });
    let mut held: Vec<(String, Upload)> = Vec::new();
    let mut bytes = 0u64;
    for (key, path, kept) in found {
        if bytes.saturating_add(kept.bytes) > max_total_bytes {
            continue;
        }
        bytes += kept.bytes;
        // What is left of its time: for one a deploy had taken, no more than
        // that deploy's end would have left it.
        let life = Duration::from_secs(kept.expires_at - now).min(UPLOAD_TTL);
        let mut upload =
            Upload::new(kept.owner, path, kept.bytes, Instant::now() + life, kept.generation);
        upload.holders = kept.holders;
        (upload.deploys, upload.spared) = (kept.deploys, kept.spared);
        // No longer taken, on record too. A record that cannot be written
        // takes the one before it away, as wherever a bundle's record is
        // written: left there, it says the bundle is a deploy's still, with
        // the time that deploy had, and a start after this one would hold
        // the bundle again past the wait this one gives it. If that one
        // cannot be removed either, the bundle is not held at all.
        let rewritten = write_kept(
            dir,
            &key,
            &KeptUpload {
                owner: upload.session.clone(),
                bytes: upload.bytes,
                generation: upload.generation,
                holders: upload.holders.clone(),
                deploys: upload.deploys,
                spared: upload.spared,
                expires_at: now + life.as_secs(),
                taken: false,
            },
            true,
        );
        if let Err(e) = rewritten {
            tracing::warn!(%e, upload = key, "the record of a bundle held again was not rewritten");
            if !remove_kept(&dir.join(&key)) {
                bytes -= upload.bytes;
                continue;
            }
        }
        held.push((key, upload));
    }
    // The rest of what a store names goes, and nothing else: bundles not held
    // again, records with no bundle, writes cut short, and what an earlier
    // version left.
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let key = [".json", ".partial", ".tar.gz"]
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix))
            .unwrap_or(name);
        if !is_key(key) || held.iter().any(|(held, _)| held == key) {
            continue;
        }
        let path = entry.path();
        // A link is removed, never followed.
        let removed = match entry.file_type() {
            Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(&path),
            _ => std::fs::remove_file(&path),
        };
        left += usize::from(removed.is_ok());
    }
    (held, left)
}

/// Remove every upload directly under `dir` — what a store names its
/// bundles (and what an earlier version named its archives), and nothing
/// else — and say how many there were.
fn remove_leftovers(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let is_id = |id: &str| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { return false };
            // A link is removed, never followed.
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && is_id(name) {
                std::fs::remove_dir_all(entry.path()).is_ok()
            } else if !is_dir
                // An archive of an earlier version's, or the record of a
                // bundle a store that kept them across restarts left.
                && [".tar.gz", ".json", ".partial"]
                    .iter()
                    .any(|suffix| name.strip_suffix(suffix).is_some_and(is_id))
            {
                std::fs::remove_file(entry.path()).is_ok()
            } else {
                false
            }
        })
        .count()
}

/// `dir`, created if missing, and on Unix its owner's alone — one that was
/// there already too, which is made so, or refused if it cannot be (it is
/// another user's). Under a directory others can write to, a bundle's own
/// could be renamed away and another tree put in its place.
fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.is_dir() {
            // The mode is less the umask, which only takes bits away.
            return std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
        }
        if std::fs::metadata(dir)?.permissions().mode() & 0o777 == 0o700 {
            return Ok(());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "the upload directory '{}' is open to other users and could not be made                      private: {e}",
                    dir.display()
                ),
            )
        })
    }
    #[cfg(not(unix))]
    {
        if dir.is_dir() {
            return Ok(());
        }
        std::fs::create_dir_all(dir)
    }
}

/// `dir`, created now and not before, and on Unix readable by its owner
/// alone: a bundle's own directory, which nothing else has written into.
fn make_new_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

/// The part of an upload id the store keys it by: the last of its
/// dot-separated parts. In a fleet an id names the nodes that hold the upload
/// before its random part (`<node>.<node>.<hex>`), for routing; the random
/// part alone is the upload's, and its secret.
pub fn upload_key(upload_id: &str) -> &str {
    upload_id.rsplit('.').next().unwrap_or(upload_id)
}

/// 256 random bits, hex-encoded: a ticket or an upload id.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS random source to be available");
    hex::encode(bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// A bundle archive: a manifest, and `filler` bytes of something else.
    /// It extracts to the manifest's length and the filler's.
    pub(crate) fn bundle(filler: usize) -> Vec<u8> {
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, data) in [("icp.yaml", MANIFEST.to_vec()), ("assets/blob", vec![7u8; filler])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, &data[..]).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap()
    }

    const MANIFEST: &[u8] = b"canisters: []\n";

    /// What [`bundle`] extracts to, as it is counted: the manifest, the
    /// filler, and the directory the filler is in.
    fn extracted(filler: usize) -> u64 {
        host::occupies(MANIFEST.len() as u64) + host::occupies(filler as u64) + host::ENTRY_BYTES
    }

    /// What the smallest bundle extracts to: the unit the budget tests count in.
    const U: u64 = 2 * (host::BLOCK_BYTES + host::ENTRY_BYTES) + host::ENTRY_BYTES;

    /// Limits small enough to pass: `archive` bytes compressed, `extracted`
    /// extracted.
    fn limits(archive: u64, extracted: u64) -> BundleLimits {
        BundleLimits::new(archive, extracted)
    }

    fn store(limits: BundleLimits) -> (tempfile::TempDir, Uploads) {
        let dir = tempfile::tempdir().unwrap();
        let uploads = Uploads::new(dir.path().join("uploads"), limits);
        (dir, uploads)
    }

    async fn put(
        uploads: &Uploads,
        session: &str,
        body: Vec<u8>,
    ) -> Result<Received, ReceiveError> {
        let t = uploads.mint(session).await;
        uploads.receive(&t.ticket, Some(body.len() as u64), std::io::Cursor::new(body)).await
    }

    /// The events a store reports, in order.
    #[derive(Default)]
    struct Told(Mutex<Vec<String>>);

    impl UploadEvents for Told {
        fn taken(&self, key: &str, _: &str, holders: &[String], _gone: &BTreeSet<String>, _: u8) {
            self.0.lock().unwrap().push(format!("taken {} {}", &key[..4], holders.join(",")));
        }
        fn ended(&self, key: &str, holders: &[String], by_stop: bool) {
            let how = if by_stop { "handed back" } else { "done" };
            self.0.lock().unwrap().push(format!("{how} {} {}", &key[..4], holders.join(",")));
        }
        fn kept(&self, key: &str, holders: &[String]) {
            self.0.lock().unwrap().push(format!("kept {} {}", &key[..4], holders.join(",")));
        }
        fn handed_back(&self, key: &str, holders: &[String]) {
            self.0.lock().unwrap().push(format!(
                "waiting handed back {} {}",
                &key[..4],
                holders.join(",")
            ));
        }
    }

    fn holders() -> Vec<String> {
        ["a", "b", "c"].map(String::from).to_vec()
    }

    /// A copy of `key` for session `s`, received whole, let in at its home
    /// now.
    async fn copy(uploads: &Uploads, key: &str) -> Received {
        copy_of(uploads, key, "s", now_ns()).await.unwrap()
    }

    /// A copy of `key` for `session`, let in at its home as `generation`.
    async fn copy_of(
        uploads: &Uploads,
        key: &str,
        session: &str,
        generation: u64,
    ) -> Result<Received, ReceiveError> {
        let body = bundle(10);
        let len = Some(body.len() as u64);
        let body = std::io::Cursor::new(body);
        uploads.receive_copy(key, session, holders(), generation, len, body).await
    }

    // A holder's word reaches a copy still pending too: a `done` that comes
    // before a delayed commit ends the copy, and the commit then finds
    // nothing to make deployable.
    #[tokio::test]
    async fn a_done_before_the_commit_ends_a_pending_copy() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let key = Uploads::new_key();
        copy(&uploads, &key).await;
        assert_eq!(uploads.state_of(&key), HolderState::Pending);
        uploads.note(&key, "a", HolderMessage::Done);
        assert_eq!(uploads.state_of(&key), HolderState::Done);
        assert!(!uploads.commit(&key, holders()), "nothing left to commit");
        assert_eq!(uploads.state_of(&key), HolderState::Done);
    }

    // A committed copy takes its commit again only with fewer holders: the
    // home first still, the rest in their order, and itself among them.
    #[tokio::test]
    async fn a_committed_copy_takes_only_fewer_holders_again() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let key = Uploads::new_key();
        copy(&uploads, &key).await;
        assert!(uploads.commit(&key, holders()));
        let named = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        for refused in [&["b", "c"][..], &["a"], &["a", "c", "b"], &["c", "a"], &["a", "d"]] {
            assert!(!uploads.commit(&key, named(refused)), "{refused:?}");
        }
        assert!(uploads.commit(&key, named(&["a", "c"])));
        assert_eq!(uploads.copy_view(&key, "s").unwrap().holders, named(&["a", "c"]));
        assert!(!uploads.commit(&key, holders()), "never widened again");
        assert!(!uploads.commit(&key, named(&["a", "c"])), "nor taken twice");
        assert_eq!(uploads.state_of(&key), HolderState::Held);
    }

    // In a fleet, an upload a newer one replaces is remembered as over even
    // without copies: a copy whose commit went unconfirmed still names this
    // node, and asks it.
    #[tokio::test]
    async fn a_fleet_node_remembers_an_upload_replaced_without_copies() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        uploads.name_node("a");
        let first = put(&uploads, "s", bundle(10)).await.unwrap();
        put(&uploads, "s", bundle(10)).await.unwrap();
        assert_eq!(uploads.state_of(&first.upload_id), HolderState::Done);
    }

    // A copy is held pending, deployable by nothing, until its home commits
    // it; then it is held like any upload, with its holders.
    #[tokio::test]
    async fn a_copy_is_deployable_only_once_committed() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let key = Uploads::new_key();
        let received = copy(&uploads, &key).await;
        assert_eq!(received.upload_id, key);
        assert_eq!(uploads.state_of(&key), HolderState::Pending);
        assert!(matches!(uploads.take(&key, "s").await, Err(TakeError::NoSuchUpload)));
        assert!(!uploads.commit("f".repeat(64).as_str(), holders()), "no such copy");
        assert!(uploads.commit(&key, holders()));
        assert!(!uploads.commit(&key, holders()), "committed once");
        assert_eq!(uploads.state_of(&key), HolderState::Held);
        let view = uploads.copy_view(&format!("a.b.c.{key}"), "s").expect("a copy");
        assert_eq!((view.holders, view.pending, view.pinned_by), (holders(), false, None));
        assert!(uploads.copy_view(&key, "t").is_none(), "another session's");
        assert!(uploads.take(&format!("b.{key}"), "s").await.is_ok());

        let refused = uploads.receive_copy("not-a-key", "s", holders(), 1, None, &b""[..]).await;
        assert!(matches!(refused, Err(ReceiveError::Body(_))));
    }

    // What the other holders say of a copy: a `taken` pins it to that
    // deploy, a `handed back` counts its sender gone for good (a `taken` it
    // sent before, arriving late, changes nothing), a `done` removes it;
    // only a holder is listened to.
    // A copy knows a deploy of it began elsewhere from the number its
    // `taken` gives, and that it ended once its holder says the upload has
    // had that many: until then what the deploy came to is not known here.
    #[tokio::test]
    async fn a_copy_knows_a_deploy_began_until_it_hears_it_ended() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let key = Uploads::new_key();
        copy(&uploads, &key).await;
        uploads.commit(&key, holders());
        let unsettled = || uploads.copy_view(&key, "s").unwrap().unsettled;
        assert!(!unsettled(), "nothing began");

        uploads.note(&key, "a", HolderMessage::Taken);
        uploads.note_begun(&key, "a", 1);
        assert!(unsettled(), "the first deploy began");
        uploads.note_deploys(&key, 1);
        assert!(!unsettled(), "and ended");

        // The next one began; a word of the first one's end that comes late
        // says nothing of it.
        uploads.note_begun(&key, "a", 2);
        uploads.note_deploys(&key, 1);
        assert!(unsettled(), "the second deploy began, and only the first is heard to end");
        // Nor does one that gives no count, or a holder that is none.
        uploads.note_deploys(&key, 0);
        uploads.note_settled(&key, "z");
        assert!(unsettled());
        // A holder that restarted says all its deploys of it are over.
        uploads.note_settled(&key, "a");
        assert!(!unsettled());
        // Which says nothing of a deploy another holder began since.
        uploads.note_begun(&key, "c", 3);
        uploads.note_settled(&key, "a");
        assert!(unsettled(), "the third deploy is another holder's");
        uploads.note_settled(&key, "c");
        assert!(!unsettled());

        // A `taken` that gives no number (a node from before it did) leaves
        // it not known for as long as that node is the one deploying it.
        let other = Uploads::new_key();
        copy(&uploads, &other).await;
        uploads.commit(&other, holders());
        uploads.note(&other, "a", HolderMessage::Taken);
        assert!(uploads.copy_view(&other, "s").unwrap().unsettled);
        uploads.note(&other, "a", HolderMessage::HandedBack);
        assert!(!uploads.copy_view(&other, "s").unwrap().unsettled, "it handed the upload back");
    }

    #[tokio::test]
    async fn the_holders_messages_pin_free_and_remove_a_copy() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let key = Uploads::new_key();
        copy(&uploads, &key).await;
        // A pending copy hears its holders too: the pin holds once committed.
        uploads.note(&key, "a", HolderMessage::Taken);
        assert_eq!(uploads.state_of(&key), HolderState::Pending, "pending still");
        uploads.commit(&key, holders());
        assert_eq!(uploads.state_of(&key), HolderState::RunningElsewhere, "pinned while pending");

        uploads.note(&key, "z", HolderMessage::Taken);
        let pinned = uploads.copy_view(&key, "s").unwrap().pinned_by;
        assert_eq!(pinned.as_deref(), Some("a"), "z is no holder");
        uploads.note(&key, "a", HolderMessage::Taken);
        assert_eq!(uploads.state_of(&key), HolderState::RunningElsewhere);
        assert_eq!(uploads.copy_view(&key, "s").unwrap().pinned_by.as_deref(), Some("a"));
        uploads.note(&key, "a", HolderMessage::HandedBack);
        assert_eq!(uploads.state_of(&key), HolderState::Held, "its runner handed it back");
        assert!(uploads.copy_view(&key, "s").unwrap().gone.contains("a"));
        uploads.note(&key, "a", HolderMessage::Taken);
        assert_eq!(uploads.state_of(&key), HolderState::Held, "a taken sent before the hand-back");
        uploads.note(&key, "a", HolderMessage::Done);
        assert_eq!(uploads.state_of(&key), HolderState::Done);
        holds(&uploads, 0).await;

        let other = Uploads::new_key();
        copy(&uploads, &other).await;
        uploads.commit(&other, holders());
        uploads.discard(&other);
        assert_eq!(uploads.state_of(&other), HolderState::Done);
        assert_eq!(uploads.state_of(&Uploads::new_key()), HolderState::Unknown);
    }

    // A home withdraws a copy it left out of the upload, pending or
    // committed: only the home may, and the copy leaves no trace.
    #[tokio::test]
    async fn a_home_withdraws_a_copy_it_left_out() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let pending = Uploads::new_key();
        copy(&uploads, &pending).await;
        assert!(!uploads.abandon(&pending, "b"), "only its home");
        assert!(uploads.abandon(&pending, "a"));
        assert_eq!(uploads.state_of(&pending), HolderState::Unknown);
        let committed = Uploads::new_key();
        copy(&uploads, &committed).await;
        assert!(uploads.commit(&committed, holders()));
        assert!(uploads.abandon(&format!("a.b.{committed}"), "a"));
        assert_eq!(uploads.state_of(&committed), HolderState::Unknown);
        assert!(!uploads.abandon(&committed, "a"), "gone already");
        holds(&uploads, 0).await;
    }

    // An admission spends the ticket and reserves the room before a byte of
    // the body arrives: a second one on the same ticket is refused, and one
    // dropped unreceived gives its room back.
    #[tokio::test]
    async fn an_upload_is_admitted_before_its_body_arrives() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let t = uploads.mint("s").await;
        let admitted = uploads.admit(&t.ticket, &Uploads::new_key(), None).unwrap();
        let again = uploads.admit(&t.ticket, &Uploads::new_key(), None);
        assert!(matches!(again, Err(ReceiveError::UnknownTicket)), "the ticket is spent");
        assert_eq!(uploads.held().receiving, 1);
        let received = admitted.receive(std::io::Cursor::new(bundle(10))).await.unwrap();
        assert!(uploads.take(&received.upload_id, "s").await.is_ok());

        let t = uploads.mint("s").await;
        drop(uploads.admit(&t.ticket, &Uploads::new_key(), None).unwrap());
        let held = uploads.held();
        assert_eq!((held.receiving, held.uploads), (0, 0));
        let refused = uploads.receive(&t.ticket, None, &b""[..]).await;
        assert!(matches!(refused, Err(ReceiveError::UnknownTicket)));
    }

    // An upload with copies, taken for a deploy, is said to be and
    // remembered as running; its deploy ending is said too, as done or, the
    // node stopping, as handed back. Waiting uploads are handed back at a
    // stop. An upload without copies is nobody's business.
    #[tokio::test]
    async fn a_store_tells_of_the_deploys_of_uploads_with_copies() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());

        let alone = put(&uploads, "s", bundle(10)).await.unwrap();
        drop(uploads.take(&alone.upload_id, "s").await.unwrap());
        assert!(told.0.lock().unwrap().is_empty());
        assert_eq!(uploads.state_of(&alone.upload_id), HolderState::Unknown);

        let received = put(&uploads, "s", bundle(10)).await.unwrap();
        let key = received.upload_id;
        assert_eq!(uploads.set_holders(&key, holders()), NamedHolders::Waiting);
        let taken = uploads.take(&key, "s").await.unwrap();
        assert_eq!(uploads.state_of(&key), HolderState::Running);
        drop(taken);
        assert_eq!(uploads.state_of(&key), HolderState::Done);

        let waiting = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&waiting, holders()), NamedHolders::Waiting);
        let running = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&running, holders()), NamedHolders::Waiting);
        let mut taken = uploads.take(&running, "s").await.unwrap();
        uploads.stop();
        assert_eq!(uploads.hand_back_waiting(), vec![(waiting.clone(), holders())]);
        assert_eq!(uploads.state_of(&waiting), HolderState::HandedBack);
        // Its deploy was cut short by the stop, and left it for another.
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&running), HolderState::HandedBack);
        assert_eq!(
            *told.0.lock().unwrap(),
            [
                format!("taken {} a,b,c", &key[..4]),
                format!("done {} a,b,c", &key[..4]),
                format!("taken {} a,b,c", &running[..4]),
                format!("handed back {} a,b,c", &running[..4]),
            ]
        );
    }

    // An upload with copies that a newer one of its session replaces is
    // over, as a deployed one is: remembered as done, and its holders are
    // told, so that no copy of it deploys the superseded bundle. A deploy
    // whose call asks for a hand-back (its relay stopping) ends handed back,
    // asked before or after it takes the upload; another call's word for the
    // same upload does not count.
    #[tokio::test]
    async fn a_replaced_upload_is_over_and_a_relay_stop_hands_back() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());
        let first = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&first, holders()), NamedHolders::Waiting);
        let second = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.state_of(&first), HolderState::Done);
        assert_eq!(*told.0.lock().unwrap(), [format!("done {} a,b,c", &first[..4])]);
        assert_eq!(uploads.set_holders(&first, holders()), NamedHolders::Gone, "replaced");

        assert_eq!(uploads.set_holders(&second, holders()), NamedHolders::Waiting);
        let call = HandBack::default();
        let mut taken =
            uploads.take_for(&format!("a.b.c.{second}"), "s", call.clone()).await.unwrap();
        // A retry of the same upload, refused while this deploy runs, and
        // stopped by its relay: its word is its own.
        let retry = HandBack::default();
        assert!(uploads.take_for(&second, "s", retry.clone()).await.is_err());
        retry.ask();
        drop(retry);
        call.ask();
        drop(call);
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&second), HolderState::HandedBack);

        // Asked before its deploy takes the upload, the hand-back still holds.
        let third = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&third, holders()), NamedHolders::Waiting);
        let call = HandBack::default();
        call.ask();
        let mut taken = uploads.take_for(&third, "s", call).await.unwrap();
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&third), HolderState::HandedBack);

        // One its deploy did not leave is used up, asked or not: the deploy
        // succeeded, or was refused for what it asked.
        let used = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&used, holders()), NamedHolders::Waiting);
        let call = HandBack::default();
        call.ask();
        drop(uploads.take_for(&used, "s", call).await.unwrap());
        assert_eq!(uploads.state_of(&used), HolderState::Done);

        // A refused retry's word, asked while another deploy runs, leaves
        // that deploy's end as it is: used up.
        let fourth = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&fourth, holders()), NamedHolders::Waiting);
        let taken = uploads.take(&fourth, "s").await.unwrap();
        let retry = HandBack::default();
        assert!(uploads.take_for(&fourth, "s", retry.clone()).await.is_err());
        retry.ask();
        drop(taken);
        assert_eq!(uploads.state_of(&fourth), HolderState::Done);
        assert_eq!(
            told.0.lock().unwrap()[1..3],
            [
                format!("taken {} a,b,c", &second[..4]),
                format!("handed back {} a,b,c", &second[..4])
            ]
        );
    }

    // Generations come from each home's clock, so a copy from one home cannot
    // be ordered against an upload of another: however great its generation,
    // it is refused, and replaces nothing, here or at the holders told.
    #[tokio::test]
    async fn a_copy_from_another_home_replaces_nothing() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        uploads.name_node("b");
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());
        let own = put(&uploads, "s", bundle(10)).await.unwrap();
        // From home "a" (holders a, b, c), with a clock far ahead.
        let refused = copy_of(&uploads, &Uploads::new_key(), "s", u64::MAX).await.unwrap_err();
        assert_eq!(refused, ReceiveError::Superseded);
        assert_eq!(uploads.state_of(&own.upload_id), HolderState::Held, "the own upload stays");
        assert!(told.0.lock().unwrap().is_empty(), "and nothing ended");
    }

    // A copy older than the session's upload held here is refused, so that
    // one delayed on its way cannot replace the newer upload's copy, and end
    // it; a newer copy takes the older one's place, as ever. An upload let in
    // on a ticket is newer than any let in here before it.
    #[tokio::test]
    async fn an_older_copy_cannot_replace_a_newer_upload_of_its_session() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());
        let newer = Uploads::new_key();
        copy_of(&uploads, &newer, "s", 200).await.unwrap();
        assert!(uploads.commit(&newer, holders()));

        let older = Uploads::new_key();
        let refused = copy_of(&uploads, &older, "s", 100).await.unwrap_err();
        assert_eq!(refused, ReceiveError::Superseded);
        assert_eq!(uploads.state_of(&newer), HolderState::Held, "the newer copy stays");
        assert_eq!(uploads.state_of(&older), HolderState::Unknown);
        assert!(told.0.lock().unwrap().is_empty(), "and nothing ended");
        assert!(copy_of(&uploads, &Uploads::new_key(), "t", 100).await.is_ok(), "another's");

        let newest = Uploads::new_key();
        copy_of(&uploads, &newest, "s", 300).await.unwrap();
        assert_eq!(uploads.state_of(&newer), HolderState::Done, "replaced: over");

        let ticket = uploads.mint("u").await.ticket;
        let first = uploads.admit(&ticket, &Uploads::new_key(), None).unwrap().generation();
        assert!(first > 300, "after every copy here");
        let ticket = uploads.mint("u").await.ticket;
        let second = uploads.admit(&ticket, &Uploads::new_key(), None).unwrap().generation();
        assert!(second > first);
    }

    // A stopping store holds back the hand-back of a session's waiting
    // upload while a deploy of that session still runs from it, whether the
    // upload was named before the stop (`s`) or after it (`u`), and hands it
    // back once that deploy has ended. Handed back at once, a holder that
    // never heard that deploy's `taken` could start a second deploy of the
    // session while the first was still ending. Other sessions' go at once.
    #[tokio::test]
    async fn a_stopping_store_hands_back_a_sessions_upload_once_its_deploy_has_ended() {
        let dir = tempfile::tempdir().unwrap();
        let uploads =
            Uploads::with_budget(dir.path().join("uploads"), limits(1 << 20, 1 << 20), 8 << 20);
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());
        let mut taken = Vec::new();
        for session in ["s", "u"] {
            let running = put(&uploads, session, bundle(10)).await.unwrap().upload_id;
            assert_eq!(uploads.set_holders(&running, holders()), NamedHolders::Waiting);
            taken.push(uploads.take(&running, session).await.unwrap());
        }
        let before = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&before, holders()), NamedHolders::Waiting);
        let after = put(&uploads, "u", bundle(10)).await.unwrap().upload_id;
        let other = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&other, holders()), NamedHolders::Waiting);

        uploads.stop();
        assert_eq!(uploads.hand_back_waiting(), vec![(other.clone(), holders())]);
        assert_eq!(uploads.set_holders(&after, holders()), NamedHolders::Waiting);
        for key in [&before, &after] {
            assert_eq!(uploads.state_of(key), HolderState::Held, "held while its deploy runs");
        }
        told.0.lock().unwrap().clear();

        drop(taken.remove(0));
        assert_eq!(uploads.state_of(&before), HolderState::HandedBack);
        assert_eq!(uploads.state_of(&after), HolderState::Held, "`u`'s deploy still runs");
        drop(taken.remove(0));
        assert_eq!(uploads.state_of(&after), HolderState::HandedBack);
        let told = told.0.lock().unwrap().clone();
        assert!(told.contains(&format!("waiting handed back {} a,b,c", &before[..4])), "{told:?}");
        assert!(told.contains(&format!("waiting handed back {} a,b,c", &after[..4])), "{told:?}");
        assert!(uploads.hand_back_waiting().is_empty(), "told once");
    }

    // Once a store is stopping, an upload named with copies is handed back
    // as it is named, and the hand-back of the uploads waiting passes it
    // over, its holders told once; no copy is committed any more.
    #[tokio::test]
    async fn a_stopping_store_hands_back_what_it_names_and_commits_no_copy() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let before = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let after = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
        let pending = Uploads::new_key();
        copy_of(&uploads, &pending, "u", now_ns()).await.unwrap();
        assert_eq!(uploads.set_holders(&before, holders()), NamedHolders::Waiting);

        uploads.stop();
        assert_eq!(uploads.set_holders(&after, holders()), NamedHolders::HandedBack);
        assert_eq!(uploads.state_of(&after), HolderState::HandedBack);
        assert_eq!(uploads.hand_back_waiting(), vec![(before.clone(), holders())]);
        assert_eq!(uploads.state_of(&before), HolderState::HandedBack);
        assert!(uploads.hand_back_waiting().is_empty(), "told once");
        assert!(!uploads.commit(&pending, holders()), "no copy committed while stopping");
        assert_eq!(uploads.state_of(&pending), HolderState::Pending);
    }

    // A home asks before it copies: a store that is stopping, is receiving
    // for the session, or has no room says no.
    #[tokio::test]
    async fn a_store_says_whether_it_would_take_a_copy() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        assert_eq!(uploads.would_take_copy("s"), Ok(()));
        let full = Uploads::with_budget(_dir.path().join("full"), limits(1 << 20, 1 << 20), 1);
        put(&full, "t", bundle(10)).await.unwrap();
        assert_eq!(full.would_take_copy("s"), Err(ReceiveError::Full));
        assert_eq!(full.would_take_copy("t"), Ok(()), "its own bundle gives way");
        uploads.stop();
        assert_eq!(uploads.would_take_copy("s"), Err(ReceiveError::Stopping));
    }

    // In a fleet, tickets name the node that minted them, and an upload id
    // that names its holders before its random part takes the upload keyed
    // by that part.
    #[tokio::test]
    async fn a_named_node_names_its_tickets_and_reads_ids_by_their_random_part() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        uploads.name_node("node-a");
        uploads.name_node("node-z");
        let minted = uploads.mint("s").await;
        let random = minted.ticket.strip_prefix("node-a.").expect("the first name stands");
        assert_eq!(random.len(), 64, "{}", minted.ticket);
        let received = put(&uploads, "s", bundle(10)).await.unwrap();
        assert_eq!(received.upload_id.len(), 64, "the store answers with the random part");
        let named = format!("node-a.node-b.{}", received.upload_id);
        assert!(uploads.take(&named, "s").await.is_ok(), "a named id takes its upload");
        assert_eq!(upload_key("a.b.c"), "c");
        assert_eq!(upload_key("c"), "c");
    }

    /// Wait for the store to hold `bytes`. A bundle its deploy never took is
    /// removed on a thread of its own once the handle is dropped, and is
    /// charged until it has gone.
    async fn holds(uploads: &Uploads, bytes: u64) {
        for _ in 0..500 {
            if uploads.held().bytes == bytes {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(uploads.held().bytes, bytes, "the store never came to hold that");
    }

    // An upload its deploy leaves (the deploy ran and did not succeed) is
    // held again as it was, under the same id, for another [`UPLOAD_TTL`]:
    // the room a running deploy is charged goes back, the bundle stays, and
    // the other holders are told nothing but that it no longer runs. It is
    // taken for five deploys at the most, and the fifth uses it up whatever
    // its deploy says.
    #[tokio::test]
    async fn an_upload_its_deploy_leaves_is_held_again_five_deploys_at_the_most() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        uploads.name_node("a");
        let told = Arc::new(Told::default());
        uploads.observed_by(told.clone());
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&id, holders()), NamedHolders::Waiting);
        let waiting = uploads.held().bytes;
        for deploy in 1..=MAX_DEPLOYS_PER_UPLOAD {
            let mut taken = uploads.take(&id, "s").await.unwrap();
            assert_eq!(uploads.held().bytes, 1 << 20, "a running deploy holds the limit");
            assert_eq!(uploads.state_of(&id), HolderState::Running);
            assert_eq!(taken.is_last(), deploy == MAX_DEPLOYS_PER_UPLOAD);
            let dir = taken.dir().to_path_buf();
            taken.keep();
            drop(taken);
            if deploy < MAX_DEPLOYS_PER_UPLOAD {
                assert_eq!(uploads.state_of(&id), HolderState::Held, "deploy {deploy}");
                assert_eq!(uploads.held().bytes, waiting, "charged as a waiting bundle again");
                assert!(dir.join("icp.yaml").is_file(), "the bundle is left as it was");
            } else {
                assert_eq!(uploads.state_of(&id), HolderState::Done, "the last uses it up");
                holds(&uploads, 0).await;
                assert!(!dir.exists());
            }
        }
        assert!(uploads.take(&id, "s").await.is_err());
        let key = &upload_key(&id)[..4];
        let mut said = Vec::new();
        for deploy in 1..=MAX_DEPLOYS_PER_UPLOAD {
            said.push(format!("taken {key} a,b,c"));
            let ended = if deploy < MAX_DEPLOYS_PER_UPLOAD { "kept" } else { "done" };
            said.push(format!("{ended} {key} a,b,c"));
        }
        assert_eq!(*told.0.lock().unwrap(), said);
    }

    // An upload is left only as the bundle the session would otherwise be
    // holding: one its deploy did not ask to keep is used up, a newer upload
    // of the session replaces it as it would have had it been waiting, and a
    // store that is stopping hands it back to its other holders instead.
    #[tokio::test]
    async fn an_upload_is_left_only_while_it_is_the_sessions_bundle() {
        let (_dir, uploads) = store(limits(1 << 20, 4 << 20));
        uploads.name_node("a");
        // Not asked for: used up.
        let first = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        drop(uploads.take(&first, "s").await.unwrap());
        assert_eq!(uploads.state_of(&first), HolderState::Done);
        // Replaced meanwhile: the newer one is the session's bundle.
        let second = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let mut taken = uploads.take(&second, "s").await.unwrap();
        let newer = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&second), HolderState::Done);
        assert_eq!(uploads.state_of(&newer), HolderState::Held);
        assert_eq!(uploads.held().uploads, 1);
        // Another session's upload is no reason to give one up.
        let theirs = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
        let mut taken = uploads.take(&newer, "s").await.unwrap();
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&newer), HolderState::Held);
        assert_eq!(uploads.state_of(&theirs), HolderState::Held);
        // Stopping: handed back, not kept here.
        let mut taken = uploads.take(&newer, "s").await.unwrap();
        uploads.stop();
        taken.keep();
        drop(taken);
        assert_eq!(uploads.state_of(&newer), HolderState::HandedBack);
    }

    // The five deploys an upload gets are the upload's, not each node's: a
    // node handing it back says how many it has had, the node that deploys
    // it next counts on from there, and the fifth uses it up even when the
    // node is stopping as it ends.
    #[tokio::test]
    async fn the_deploys_of_an_upload_are_counted_across_its_holders() {
        let (_dir, home) = store(limits(1 << 20, 1 << 20));
        home.name_node("a");
        let id = put(&home, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(home.set_holders(&id, holders()), NamedHolders::Waiting);
        for _ in 0..3 {
            let mut taken = home.take(&id, "s").await.unwrap();
            taken.keep();
        }
        assert_eq!(home.deploys_of(&id), 3, "of one that waits");
        let mut taken = home.take(&id, "s").await.unwrap();
        home.stop();
        taken.keep();
        drop(taken);
        assert_eq!(home.state_of(&id), HolderState::HandedBack);
        assert_eq!(home.deploys_of(&id), 4, "of one handed back");

        // The node its copy is on: one deploy is left, and it uses the
        // upload up though that node is stopping too.
        let (_dir, copy) = store(limits(1 << 20, 1 << 20));
        copy.name_node("b");
        let theirs = put(&copy, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(copy.set_holders(&theirs, holders()), NamedHolders::Waiting);
        copy.note_deploys(&theirs, 4);
        copy.note_deploys(&theirs, 2);
        assert_eq!(copy.deploys_of(&theirs), 4, "never counted down");
        let mut last = copy.take(&theirs, "s").await.unwrap();
        assert!(last.is_last());
        copy.stop();
        last.keep();
        drop(last);
        assert_eq!(copy.state_of(&theirs), HolderState::Done, "used up, not handed on");
        // One that has had them all is not taken again, however it got there.
        let (_dir, other) = store(limits(1 << 20, 1 << 20));
        let spent = put(&other, "s", bundle(10)).await.unwrap().upload_id;
        other.note_deploys(&spent, MAX_DEPLOYS_PER_UPLOAD);
        assert!(other.take(&spent, "s").await.is_err());
    }

    // An upload is handed to a deploy as often as its count holds, and no
    // more: the last time uses it up, whether that deploy begins or not. A
    // count that stood still there would take every deploy after it for one
    // that never began, and the upload would be deployed without end.
    #[tokio::test]
    async fn an_upload_is_handed_out_no_more_often_than_its_count_holds() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        for _ in 1..MAX_TAKES_PER_UPLOAD {
            let mut taken = uploads.take(&id, "s").await.expect("still there");
            assert!(!taken.is_last());
            taken.not_begun();
        }
        assert_eq!(uploads.deploys_of(&id), MAX_TAKES_PER_UPLOAD - 1);
        let mut taken = uploads.take(&id, "s").await.expect("once more");
        assert!(taken.is_last(), "the last time it can be handed out");
        taken.not_begun();
        drop(taken);
        holds(&uploads, 0).await;
        assert!(matches!(uploads.take(&id, "s").await, Err(TakeError::NoSuchUpload)));

        // Nor is one handed out that a holder says has been that often,
        // though none of those deploys ran: by its count alone.
        let (_dir, copy) = store(limits(1 << 20, 1 << 20));
        let id = put(&copy, "s", bundle(10)).await.unwrap().upload_id;
        for _ in 1..MAX_TAKES_PER_UPLOAD {
            let mut taken = copy.take(&id, "s").await.unwrap();
            taken.not_begun();
        }
        copy.note_deploys(&id, MAX_TAKES_PER_UPLOAD);
        assert_eq!(copy.deploys_of(&id), MAX_TAKES_PER_UPLOAD);
        assert!(matches!(copy.take(&id, "s").await, Err(TakeError::NoSuchUpload)));
    }

    // A deploy that took the upload and never began is none of its five on
    // the node the upload goes to next either: how many never began goes
    // with how many took it. Told the one count alone, a copy would hold
    // every one of them against the upload, and refuse one that was asked
    // for five times and never deployed.
    #[tokio::test]
    async fn deploys_that_never_began_are_none_of_the_five_on_a_copy_either() {
        let (_dir, home) = store(limits(1 << 20, 1 << 20));
        home.name_node("a");
        let id = put(&home, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(home.set_holders(&id, holders()), NamedHolders::Waiting);
        for _ in 0..MAX_DEPLOYS_PER_UPLOAD {
            let mut taken = home.take(&id, "s").await.unwrap();
            taken.not_begun();
        }
        assert_eq!(home.counts_of(&id), (MAX_DEPLOYS_PER_UPLOAD, MAX_DEPLOYS_PER_UPLOAD));
        // One that ran, cut short by the node stopping: handed back with
        // both counts.
        let mut taken = home.take(&id, "s").await.unwrap();
        home.stop();
        taken.keep();
        drop(taken);
        assert_eq!(home.state_of(&id), HolderState::HandedBack);
        let counts = home.counts_of(&id);
        assert_eq!(counts, (MAX_DEPLOYS_PER_UPLOAD + 1, MAX_DEPLOYS_PER_UPLOAD));

        // The node its copy is on deploys it: one deploy has run of it.
        let (_dir, copy) = store(limits(1 << 20, 1 << 20));
        copy.name_node("b");
        let theirs = put(&copy, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(copy.set_holders(&theirs, holders()), NamedHolders::Waiting);
        copy.note_counts(&theirs, counts.0, counts.1);
        let taken = copy.take(&theirs, "s").await.expect("deployed once, and so far only");
        assert!(!taken.is_last());
        drop(taken);
        // How many were taken never goes down, nor how many of them ran,
        // and no more are spared than were taken.
        let (_dir, other) = store(limits(1 << 20, 1 << 20));
        let id = put(&other, "s", bundle(10)).await.unwrap().upload_id;
        other.note_counts(&id, 3, 9);
        assert_eq!(other.counts_of(&id), (3, 3));
        other.note_counts(&id, 2, 1);
        assert_eq!(other.counts_of(&id), (3, 2), "one of them ran");
        other.note_counts(&id, 3, 3);
        assert_eq!(other.counts_of(&id), (3, 2), "and that is not taken back");
        // Told the one count alone, as a node from before this says it, a
        // copy counts every one.
        other.note_deploys(&id, MAX_DEPLOYS_PER_UPLOAD + 3);
        assert!(other.take(&id, "s").await.is_err());
    }

    // Two holders can each take the deploy of one number, neither having
    // heard of the other's. One runs. The other is kept from beginning by
    // the first's claim, and never began. Whichever of them hears the
    // other's counts, the deploy that ran is one of the five the upload
    // gets: it is not taken back by the word that the other never began.
    #[tokio::test]
    async fn a_deploy_that_ran_is_counted_whatever_another_holder_was_spared() {
        // The holder whose deploy ran, told of the one that never began.
        let (_dir, ran) = store(limits(1 << 20, 1 << 20));
        let id = put(&ran, "s", bundle(10)).await.unwrap().upload_id;
        let mut taken = ran.take(&id, "s").await.unwrap();
        taken.keep();
        drop(taken);
        assert_eq!(ran.counts_of(&id), (1, 0));
        ran.note_counts(&id, 1, 1);
        assert_eq!(ran.counts_of(&id), (1, 0), "its own deploy ran");
        // The holder whose deploy never began, told of the one that ran.
        let (_dir, spared) = store(limits(1 << 20, 1 << 20));
        let id = put(&spared, "s", bundle(10)).await.unwrap().upload_id;
        let mut taken = spared.take(&id, "s").await.unwrap();
        taken.not_begun();
        drop(taken);
        assert_eq!(spared.counts_of(&id), (1, 1));
        spared.note_counts(&id, 1, 0);
        assert_eq!(spared.counts_of(&id), (1, 0), "one deploy of it ran, on the other holder");
    }

    // A holder that hands the upload back while a deploy here has it taken
    // is counted gone when the upload is held again: the next deploy of it
    // is told so, and does not wait on a node that deploys it no more.
    #[tokio::test]
    async fn a_hand_back_heard_while_an_upload_is_taken_is_kept() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        uploads.name_node("a");
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert_eq!(uploads.set_holders(&id, holders()), NamedHolders::Waiting);
        let mut taken = uploads.take(&id, "s").await.unwrap();
        uploads.note(&id, "b", HolderMessage::HandedBack);
        // Not one of its holders: not counted.
        uploads.note(&id, "z", HolderMessage::HandedBack);
        taken.keep();
        drop(taken);
        let view = uploads.copy_view(&id, "s").expect("held again");
        assert_eq!(view.gone.into_iter().collect::<Vec<_>>(), ["b"]);
        // One that was not kept leaves nothing behind for a later upload.
        let taken = uploads.take(&id, "s").await.unwrap();
        uploads.note(&id, "c", HolderMessage::HandedBack);
        drop(taken);
        assert!(uploads.inner.state().left_meanwhile.is_empty());
    }

    /// What is under the store's directory.
    fn kept(uploads: &Uploads) -> usize {
        std::fs::read_dir(&uploads.inner.dir).map(|entries| entries.count()).unwrap_or(0)
    }

    // The archive is extracted as it arrives: what the store holds, and
    // hands the deploy, is the bundle's directory, and the archive is
    // nowhere. A store given a relative directory (a server started with a
    // relative state directory) hands out absolute paths: the deploy that
    // takes an upload takes no other kind.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_bundle_is_extracted_as_it_arrives() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // The directory spelled relative to the working directory: up to the
        // root, then down to it.
        let cwd = std::env::current_dir().unwrap();
        let mut relative = PathBuf::new();
        relative.extend(cwd.components().skip(1).map(|_| ".."));
        relative.push(dir.path().strip_prefix("/").unwrap());
        assert!(relative.is_relative(), "{}", relative.display());
        let uploads = Uploads::new(relative.join("uploads"), limits(1 << 20, 1 << 20));

        let archive = bundle(100);
        let received = put(&uploads, "sess", archive.clone()).await.unwrap();
        assert_eq!(received.bytes, extracted(100));
        assert_eq!(received.archive_bytes, archive.len() as u64);
        assert_eq!(uploads.inner.state().bytes, extracted(100), "settled to what it extracted to");

        let taken = uploads.take(&received.upload_id, "sess").await.unwrap();
        assert!(taken.dir().is_absolute(), "{}", taken.dir().display());
        assert!(taken.dir().starts_with(dir.path().canonicalize().unwrap()));
        assert_eq!(taken.bytes(), extracted(100));
        assert_eq!(std::fs::read(taken.dir().join("icp.yaml")).unwrap(), MANIFEST);
        assert_eq!(std::fs::read(taken.dir().join("assets/blob")).unwrap(), vec![7u8; 100]);
        let mode = std::fs::metadata(taken.dir()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the bundle is the server's user's alone");
        // Nothing but the bundle's directory: no archive was kept.
        assert_eq!(kept(&uploads), 1);
        let bundle_dir = taken.dir().to_path_buf();
        drop(taken);
        // Removed off this thread, and charged until it has gone.
        holds(&uploads, 0).await;
        assert!(!bundle_dir.exists(), "a bundle its deploy never moved goes with the handle");
    }

    #[tokio::test]
    async fn a_ticket_receives_one_bundle_for_its_session_alone() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let minted = uploads.mint("sess-a").await;
        assert_eq!(minted.ticket.len(), 64, "256 bits, hex");
        let body = || std::io::Cursor::new(bundle(10));
        let received = uploads.receive(&minted.ticket, None, body()).await.unwrap();

        // Single use: the same ticket again is unknown.
        let again = uploads.receive(&minted.ticket, None, body()).await;
        assert_eq!(again.unwrap_err(), ReceiveError::UnknownTicket);

        // The upload is deployable by the session that made it alone, once.
        let other = uploads.take(&received.upload_id, "sess-b").await.unwrap_err();
        assert_eq!(other, TakeError::NoSuchUpload);
        let taken = uploads.take(&received.upload_id, "sess-a").await.unwrap();
        let twice = uploads.take(&received.upload_id, "sess-a").await.unwrap_err();
        assert_eq!(twice, TakeError::NoSuchUpload);
        drop(taken);
    }

    #[tokio::test]
    async fn minting_again_drops_the_previous_ticket_and_unknown_tickets_cost_nothing() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let first = uploads.mint("sess").await;
        let second = uploads.mint("sess").await;
        let body = || std::io::Cursor::new(bundle(1));
        let refused = uploads.receive(&first.ticket, None, body()).await;
        assert_eq!(refused.unwrap_err(), ReceiveError::UnknownTicket);
        assert!(uploads.receive(&second.ticket, None, body()).await.is_ok());
        let unknown = uploads.receive("0".repeat(64).as_str(), None, body()).await;
        assert_eq!(unknown.unwrap_err(), ReceiveError::UnknownTicket);
    }

    // The archive limit: a declared length over it is refused before a byte
    // is read, and an undeclared body is stopped at the byte that passes it.
    // Either way the ticket is spent and nothing is kept.
    #[tokio::test]
    async fn an_archive_over_the_limit_is_refused_and_nothing_kept() {
        let archive = bundle(2000);
        let (_dir, uploads) = store(limits(archive.len() as u64 - 1, 1 << 20));

        // A body that would fail if it were read: it is not.
        struct Unread;
        impl AsyncRead for Unread {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                panic!("a body declared too large is not read")
            }
        }
        let t = uploads.mint("s").await;
        let declared = uploads.receive(&t.ticket, Some(archive.len() as u64), Unread).await;
        assert_eq!(declared.unwrap_err(), ReceiveError::TooLarge(archive.len() as u64 - 1));
        let again = uploads.receive(&t.ticket, None, std::io::Cursor::new(Vec::new())).await;
        assert_eq!(again.unwrap_err(), ReceiveError::UnknownTicket, "the ticket was spent");

        let t = uploads.mint("s").await;
        let streamed =
            uploads.receive(&t.ticket, None, std::io::Cursor::new(archive.clone())).await;
        assert_eq!(streamed.unwrap_err(), ReceiveError::TooLarge(archive.len() as u64 - 1));
        assert_eq!(kept(&uploads), 0);
        assert_eq!(uploads.inner.state().bytes, 0);
        assert!(uploads.inner.state().receiving.is_empty());
    }

    // The limit that matters where the bundle is kept in memory: what the
    // archive inflates to. An archive far inside the archive limit that
    // extracts past it is stopped while it is still arriving — the rest of
    // the body is never read — and what had been written is removed.
    #[tokio::test]
    async fn a_bundle_that_extracts_past_the_limit_is_stopped_as_it_arrives() {
        // Compresses a thousandfold: a megabyte of one byte.
        let archive = bundle(1 << 20);
        assert!(archive.len() < 16 * 1024, "{}", archive.len());
        let (_dir, uploads) = store(limits(1 << 20, 64 * 1024));

        // The archive, then a tail that fails the test if it is reached.
        struct Tail {
            head: std::io::Cursor<Vec<u8>>,
        }
        impl AsyncRead for Tail {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let before = buf.filled().len();
                let read = std::pin::Pin::new(&mut self.head).poll_read(cx, buf);
                assert!(buf.filled().len() > before, "read past the bundle that was refused");
                read
            }
        }
        let t = uploads.mint("s").await;
        let body = Tail { head: std::io::Cursor::new(archive) };
        let refused = uploads.receive(&t.ticket, None, body).await.unwrap_err();
        assert_eq!(refused, ReceiveError::ExtractsTooLarge(64 * 1024));
        assert!(refused.to_string().contains("extracts to more than"), "{refused}");
        assert_eq!(kept(&uploads), 0, "what had been extracted is removed");
        assert_eq!(uploads.inner.state().bytes, 0);

        // One that fits, to the block, is taken; a byte into the next is not.
        let (_dir, uploads) = store(limits(1 << 20, extracted(4096)));
        assert_eq!(put(&uploads, "s", bundle(4096)).await.unwrap().bytes, extracted(4096));
        let over = put(&uploads, "t", bundle(4097)).await.unwrap_err();
        assert_eq!(over, ReceiveError::ExtractsTooLarge(extracted(4096)));
    }

    // What arrives is held to being a bundle while it arrives: the refusal
    // comes on the upload, not on the deploy it would have failed.
    #[tokio::test]
    async fn what_is_not_a_bundle_is_refused_on_arrival() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let refused = put(&uploads, "s", b"not an archive".to_vec()).await.unwrap_err();
        assert!(matches!(&refused, ReceiveError::NotABundle(why) if why.contains(".tar.gz")));

        // An archive, with no manifest in it.
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&[0u8; 1024]).unwrap();
        let refused = put(&uploads, "s", encoder.finish().unwrap()).await.unwrap_err();
        assert!(matches!(&refused, ReceiveError::NotABundle(why) if why.contains("icp.yaml")));
        assert_eq!(kept(&uploads), 0);
        assert_eq!(uploads.inner.state().bytes, 0);
    }

    // A bundle that carries a sync plugin the server does not run is
    // refused as it arrives, and not kept: the plugin is a program the
    // server would run for it. A store takes the plugins a server that
    // deploys for others knows unless it is told which; told this one's
    // hash, it takes the bundle.
    #[tokio::test]
    async fn a_bundle_with_a_plugin_the_server_does_not_run_is_refused_on_arrival() {
        use sha2::{Digest, Sha256};
        let plugin = b"\0asm a plugin nobody vouched for";
        let sha = hex::encode(Sha256::digest(plugin));
        let module = b"\0asm\x01\0\0\0";
        let canister = format!(
            "name: frontend\nbuild:\n  steps:\n    - type: pre-built\n      path: frontend.wasm\n      \
             sha256: {}\nsync:\n  steps:\n    - type: plugin\n      path: sync.wasm\n",
            hex::encode(Sha256::digest(module))
        );
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, data) in [
            ("icp.yaml", &b"canisters:\n  - canisters/frontend\n"[..]),
            ("canisters/frontend/canister.yaml", canister.as_bytes()),
            ("canisters/frontend/frontend.wasm", &module[..]),
            ("canisters/frontend/sync.wasm", &plugin[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, data).unwrap();
        }
        let archive = archive.into_inner().unwrap().finish().unwrap();

        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        assert_eq!(uploads.plugins(), AllowedPlugins::known());
        let refused = put(&uploads, "s", archive.clone()).await.unwrap_err();
        let ReceiveError::PluginNotAllowed(why) = &refused else { panic!("{refused:?}") };
        assert!(why.contains(&sha) && why.contains("is not one this server runs"), "{why}");
        assert_eq!(kept(&uploads), 0, "the bundle is not kept");
        assert_eq!(uploads.held(), Held { bytes: 0, max_bytes: 3 << 20, uploads: 0, receiving: 0 });

        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let uploads = uploads.allowing(AllowedPlugins::known_and([&sha]).unwrap());
        assert!(put(&uploads, "s", archive).await.is_ok());
        assert_eq!(kept(&uploads), 1);
    }

    // A body that fails is the client's side; a bundle that cannot be
    // written is the server's.
    #[tokio::test]
    async fn a_failed_read_and_a_failed_write_are_told_apart() {
        struct Broken;
        impl AsyncRead for Broken {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::other("connection reset")))
            }
        }
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let t = uploads.mint("s").await;
        let body = uploads.receive(&t.ticket, None, Broken).await.unwrap_err();
        assert!(matches!(&body, ReceiveError::Body(why) if why.contains("connection reset")));
        assert_eq!(kept(&uploads), 0);

        // The store's directory is a file: no bundle's directory can be made.
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("uploads");
        std::fs::write(&blocked, "in the way").unwrap();
        let uploads = Uploads::new(blocked, limits(1 << 20, 1 << 20));
        let storage = put(&uploads, "s", bundle(1)).await.unwrap_err();
        assert!(matches!(storage, ReceiveError::Storage(_)), "{storage:?}");
        assert_eq!(uploads.inner.state().bytes, 0);
    }

    // A session's new upload takes the place of the one it held.
    #[tokio::test]
    async fn a_new_upload_replaces_the_one_the_session_was_holding() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let first = put(&uploads, "s", bundle(10)).await.unwrap();
        let second = put(&uploads, "s", bundle(20)).await.unwrap();
        assert_eq!(kept(&uploads), 1, "one bundle for the session");
        assert_eq!(uploads.inner.state().bytes, extracted(20));
        let replaced = uploads.take(&first.upload_id, "s").await.unwrap_err();
        assert_eq!(replaced, TakeError::NoSuchUpload);
        assert!(uploads.take(&second.upload_id, "s").await.is_ok());
    }

    // The budget is the whole store's, in extracted bytes. A bundle that is
    // arriving is charged the most it may extract to, since its size is not
    // known yet; one that is waiting, what it did extract to; and one with
    // its deploy the limit again, for the room the deploy grows into.
    #[tokio::test]
    async fn the_budget_is_charged_by_what_a_bundle_may_come_to() {
        let dir = tempfile::tempdir().unwrap();
        // Every bundle here is the smallest there is, `U`; one may come to
        // ten times that, and the store holds two at the limit and one more.
        let (limit, budget) = (10 * U, 21 * U);
        assert_eq!(extracted(1), U);
        let uploads =
            Uploads::with_budget(dir.path().join("uploads"), limits(1 << 20, limit), budget);

        // Waiting: what they extracted to.
        let a = put(&uploads, "a", bundle(1)).await.unwrap();
        let b = put(&uploads, "b", bundle(1)).await.unwrap();
        assert_eq!(uploads.held().bytes, 2 * U);
        assert_eq!(uploads.held().uploads, 2);

        // With its deploy: the limit, until the deploy lets go.
        let running = uploads.take(&a.upload_id, "a").await.unwrap();
        assert_eq!(uploads.held().bytes, 11 * U);
        // An arrival reserves the limit before a byte is read: 11 held and
        // 10 more is the budget exactly, so one fits, and settles...
        let c = put(&uploads, "c", bundle(1)).await.unwrap();
        assert_eq!(uploads.held().bytes, 12 * U);
        // ...and the next has 12 held, which with its 10 is past it.
        assert_eq!(put(&uploads, "d", bundle(1)).await.unwrap_err(), ReceiveError::Full);

        // A second deploy needs the limit too: 12 held, 9 more is the
        // budget exactly.
        let second = uploads.take(&b.upload_id, "b").await.unwrap();
        assert_eq!(uploads.held().bytes, 21 * U);
        // A third has no room to grow into. Its upload stays, to be asked
        // for again once there is.
        assert_eq!(uploads.take(&c.upload_id, "c").await.unwrap_err(), TakeError::NoRoom);
        assert_eq!(uploads.held().uploads, 1);
        drop(running);
        holds(&uploads, 11 * U).await;
        let third = uploads.take(&c.upload_id, "c").await.unwrap();
        drop((second, third));
        holds(&uploads, 0).await;
        assert_eq!(uploads.held(), Held { bytes: 0, max_bytes: budget, uploads: 0, receiving: 0 });

        // A budget is at least one bundle's worth.
        let tiny = Uploads::with_budget(dir.path().join("tiny"), limits(1 << 20, limit), 1);
        assert_eq!(tiny.held().max_bytes, limit);
    }

    // A session's new upload takes the place of the one it held, so that
    // one's bytes count as room; and when there is still no room, the
    // refusal costs the session nothing: what it held is still deployable.
    #[tokio::test]
    async fn a_refused_replacement_leaves_the_session_its_upload() {
        let dir = tempfile::tempdir().unwrap();
        // One may come to ten of the smallest, `U`, and the store holds
        // eleven: an arrival beside one small bundle, and no more.
        let uploads =
            Uploads::with_budget(dir.path().join("uploads"), limits(1 << 20, 10 * U), 11 * U);
        let first = put(&uploads, "a", bundle(1)).await.unwrap();
        let other = put(&uploads, "b", bundle(2 * 4096)).await.unwrap();
        let both = U + extracted(2 * 4096);
        assert!(extracted(2 * 4096) > U);
        // `a`'s own `U` gives way, but `b`'s is more than the one `U` to
        // spare beside the ten an arrival reserves.
        assert_eq!(put(&uploads, "a", bundle(1)).await.unwrap_err(), ReceiveError::Full);
        assert_eq!(uploads.held().bytes, both);
        assert!(
            uploads.inner.state().uploads.contains_key(&first.upload_id),
            "refused, the session still holds its upload"
        );
        // With `b`'s gone there is room, `a`'s own giving way; then it does.
        drop(uploads.take(&other.upload_id, "b").await.unwrap());
        holds(&uploads, U).await;
        let second = put(&uploads, "a", bundle(4097)).await.unwrap();
        assert_eq!(uploads.held().bytes, extracted(4097));
        assert_eq!(uploads.take(&first.upload_id, "a").await.unwrap_err(), TakeError::NoSuchUpload);
        assert!(uploads.take(&second.upload_id, "a").await.is_ok());
    }

    /// A body that yields `head` and then nothing more, for ever: an upload
    /// whose sender has stalled.
    struct Stalled {
        head: std::io::Cursor<Vec<u8>>,
    }

    impl AsyncRead for Stalled {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let _ = std::pin::Pin::new(&mut self.head).poll_read(cx, buf);
            match buf.filled().len() > before {
                true => std::task::Poll::Ready(Ok(())),
                false => std::task::Poll::Pending,
            }
        }
    }

    /// `uploads`, with the patience of a test.
    fn impatient(uploads: Uploads, idle: Duration, time: Duration) -> Uploads {
        let inner = &uploads.inner;
        Uploads {
            inner: Arc::new(Inner {
                dir: inner.dir.clone(),
                limits: inner.limits,
                plugins: inner.plugins.clone(),
                max_total_bytes: inner.max_total_bytes,
                patience: (idle, time),
                state: Mutex::default(),
                lease: std::sync::OnceLock::new(),
                stopping: CancellationToken::new(),
                node: std::sync::OnceLock::new(),
                events: std::sync::OnceLock::new(),
                keep: inner.keep,
                flusher: Arc::default(),
            }),
        }
    }

    // The upload route is outside the bearer gate: a ticket the store never
    // minted is refused without the sweep, which is work over every ticket
    // and upload under the lock. What has lapsed waits for a call that has
    // a ticket, or for the sweeper.
    #[tokio::test]
    async fn an_unknown_ticket_is_refused_before_the_store_is_swept() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let received = put(&uploads, "s", bundle(1)).await.unwrap();
        let lapsed = lapse(&uploads, &received.upload_id);
        let refused = uploads.receive(&"0".repeat(64), None, std::io::Cursor::new(bundle(1))).await;
        assert_eq!(refused.unwrap_err(), ReceiveError::UnknownTicket);
        assert_eq!(uploads.held().uploads, 1, "not swept");
        assert!(lapsed.exists());
    }

    // A bundle its deploy never took — the deploy was refused or stopped
    // first — is not removed by the drop of its handle, which runs where a
    // deploy call returns, on a worker of the runtime: the drop hands it to
    // a thread that may block, and returns, and the bundle is charged until
    // it has gone. One the deploy did take leaves only its room to give
    // back, and that is given back at once.
    #[tokio::test]
    async fn a_bundle_its_deploy_never_took_is_removed_off_the_thread_that_drops_it() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let received = put(&uploads, "s", bundle(10)).await.unwrap();
        let taken = uploads.take(&received.upload_id, "s").await.unwrap();
        let bundle_dir = taken.dir().to_path_buf();
        // With the state locked nothing can be uncharged, so a drop that
        // removed the bundle itself would wait here for the lock, to give
        // the room back. The drop is made on a thread of its own, for one
        // that waits to fail this test and not hang it.
        let state = uploads.inner.state();
        let charged = state.bytes;
        let runtime = tokio::runtime::Handle::current();
        let dropping = std::thread::spawn(move || {
            let _on = runtime.enter();
            drop(taken);
        });
        let started = Instant::now();
        while !dropping.is_finished() {
            assert!(started.elapsed() < Duration::from_secs(10), "the drop did the removal");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(state.bytes, charged, "charged until it has gone");
        drop(state);
        holds(&uploads, 0).await;
        assert!(!bundle_dir.exists());

        let received = put(&uploads, "s", bundle(10)).await.unwrap();
        let taken = uploads.take(&received.upload_id, "s").await.unwrap();
        std::fs::remove_dir_all(taken.dir()).unwrap(); // moved in by its deploy
        drop(taken);
        assert_eq!(uploads.held().bytes, 0, "nothing to remove: its room is free at once");
    }

    // A stopping server takes no new upload and gives up on the one
    // arriving, at once rather than when its body ends: the partial bundle
    // and its reservation go with it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_store_refuses_uploads_and_gives_up_on_what_is_arriving() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let mut archive = bundle(50_000);
        archive.truncate(archive.len() / 2);
        let t = uploads.mint("s").await;
        let arriving = {
            let uploads = uploads.clone();
            let body = Stalled { head: std::io::Cursor::new(archive) };
            tokio::spawn(async move { uploads.receive(&t.ticket, None, body).await })
        };
        while uploads.held().receiving == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let started = Instant::now();
        uploads.stop();
        let given_up = arriving.await.unwrap().unwrap_err();
        assert_eq!(given_up, ReceiveError::Stopping);
        assert!(started.elapsed() < Duration::from_secs(5), "not left to its idle timeout");
        assert_eq!(kept(&uploads), 0, "the partial bundle is removed");
        assert_eq!(uploads.held().bytes, 0);

        let t = uploads.mint("s").await;
        let refused = uploads.receive(&t.ticket, None, std::io::Cursor::new(bundle(1))).await;
        assert_eq!(refused.unwrap_err(), ReceiveError::Stopping);
    }

    // What the server holds the directory by lives as long as anything
    // works in it: past the store's last handle, while a bundle is still
    // being extracted for a request that has gone.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_lease_outlives_the_store_while_a_bundle_is_arriving() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let uploads = impatient(uploads, Duration::from_millis(300), Duration::from_secs(60));
        let lease: Arc<dyn std::any::Any + Send + Sync> = Arc::new(());
        let held = Arc::downgrade(&lease);
        let uploads = uploads.held_with(lease);
        let mut archive = bundle(50_000);
        archive.truncate(archive.len() / 2);
        let t = uploads.mint("s").await;
        let arriving = {
            let uploads = uploads.clone();
            let body = Stalled { head: std::io::Cursor::new(archive) };
            tokio::spawn(async move { uploads.receive(&t.ticket, None, body).await })
        };
        while uploads.held().receiving == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The request goes, and the store's last handle with it.
        arriving.abort();
        drop(uploads);
        assert!(held.upgrade().is_some(), "the extraction still holds the lease");
        // Its body stalled, it ends at its idle timeout, and lets go.
        let deadline = Instant::now() + Duration::from_secs(10);
        while held.upgrade().is_some() {
            assert!(Instant::now() < deadline, "the extraction ended and let the lease go");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // A body that stops arriving is given up on, and so is one that takes
    // too long in all: the session's turn, the partial bundle and the
    // reservation go, and the session can upload again.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upload_that_stalls_is_given_up_on() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let half = || {
            let mut archive = bundle(50_000);
            archive.truncate(archive.len() / 2);
            Stalled { head: std::io::Cursor::new(archive) }
        };

        let idle = impatient(uploads.clone(), Duration::from_millis(50), Duration::from_secs(60));
        let t = idle.mint("s").await;
        let stalled = idle.receive(&t.ticket, None, half()).await.unwrap_err();
        assert!(matches!(&stalled, ReceiveError::Body(why) if why.contains("no data arrived")));
        assert_eq!(kept(&idle), 0, "the partial bundle is removed");
        assert_eq!(idle.held(), Held { bytes: 0, max_bytes: 3 << 20, uploads: 0, receiving: 0 });
        assert!(put(&idle, "s", bundle(1)).await.is_ok(), "the session can upload again");

        let slow = impatient(uploads, Duration::from_secs(60), Duration::from_millis(50));
        let t = slow.mint("s").await;
        let late = slow.receive(&t.ticket, None, half()).await.unwrap_err();
        assert!(matches!(&late, ReceiveError::Body(_)), "{late:?}");
        assert_eq!(slow.held().bytes, 0);
    }

    // A request that is abandoned — its future dropped while the body is
    // still arriving — stops nothing by going: the extraction is the
    // thread's, and ends when the body does, cleaning up after itself. The
    // file an earlier version could leave behind has nowhere to come from.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_abandoned_upload_leaves_nothing_behind() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let uploads = impatient(uploads, Duration::from_millis(200), Duration::from_secs(60));
        let mut archive = bundle(50_000);
        archive.truncate(archive.len() / 2);
        let t = uploads.mint("s").await;
        let body = Stalled { head: std::io::Cursor::new(archive) };
        {
            let receiving = uploads.receive(&t.ticket, None, body);
            tokio::pin!(receiving);
            let abandoned = tokio::time::timeout(Duration::from_millis(50), &mut receiving).await;
            assert!(abandoned.is_err(), "still arriving");
            assert_eq!(uploads.held().receiving, 1);
            assert_eq!(uploads.held().bytes, 1 << 20, "the most it may come to is held for it");
            // While it arrives, the session has no second upload.
            assert_eq!(put(&uploads, "s", bundle(1)).await.unwrap_err(), ReceiveError::Busy);
        }
        // The body ends (here, by stalling); the thread cleans up.
        for _ in 0..100 {
            if uploads.held().receiving == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(uploads.held(), Held { bytes: 0, max_bytes: 3 << 20, uploads: 0, receiving: 0 });
        assert_eq!(kept(&uploads), 0);
    }

    // Uploads from a process that has gone: no ticket or session of this one
    // can deploy them, so a new store starts from an empty directory — of
    // what a store names its own, and nothing else.
    #[tokio::test]
    async fn a_new_store_removes_the_bundles_an_earlier_one_left() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("uploads");
        let earlier = Uploads::new(at.clone(), limits(1 << 20, 1 << 20));
        put(&earlier, "s", bundle(10)).await.unwrap();
        // What an earlier version kept, and something that is not the store's.
        std::fs::write(at.join(format!("{}.tar.gz", "a".repeat(64))), "an archive").unwrap();
        std::fs::write(at.join("notes.txt"), "not an upload").unwrap();
        assert_eq!(kept(&earlier), 3);

        let later = Uploads::new(at.clone(), limits(1 << 20, 1 << 20));
        assert_eq!(kept(&later), 1);
        assert!(at.join("notes.txt").exists());
    }

    /// Make `upload_id` one that lapsed a second ago, and say where it is.
    fn lapse(uploads: &Uploads, upload_id: &str) -> PathBuf {
        let mut state = uploads.inner.state();
        let upload = state.uploads.get_mut(upload_id).unwrap();
        upload.expires = Instant::now() - Duration::from_secs(1);
        upload.dir.clone()
    }

    // A sweep stops holding what has lapsed at once, and removes it off the
    // lock, on a thread that may block: the bundle and its bytes go together,
    // when it has been removed.
    #[tokio::test]
    async fn a_sweep_removes_an_expired_upload_and_its_bytes() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let received = put(&uploads, "s", bundle(10)).await.unwrap();
        let bundle_dir = lapse(&uploads, &received.upload_id);
        assert!(bundle_dir.is_dir());
        uploads.sweep();
        assert_eq!(uploads.held().uploads, 0);
        let gone = uploads.take(&received.upload_id, "s").await.unwrap_err();
        assert_eq!(gone, TakeError::NoSuchUpload);
        for _ in 0..100 {
            if uploads.held().bytes == 0 {
                break;
            }
            // Charged for as long as it is there.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!bundle_dir.exists());
        assert_eq!(uploads.held(), Held { bytes: 0, max_bytes: 3 << 20, uploads: 0, receiving: 0 });
    }

    // With no runtime to lend a thread, the sweep removes what has lapsed
    // itself, before it returns.
    #[test]
    fn a_sweep_off_a_runtime_removes_what_lapsed_before_it_returns() {
        let (_dir, uploads) = store(limits(1 << 20, 1 << 20));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let received = runtime.block_on(put(&uploads, "s", bundle(10))).unwrap();
        let bundle_dir = lapse(&uploads, &received.upload_id);
        uploads.sweep();
        assert!(!bundle_dir.exists());
        assert_eq!(uploads.held().bytes, 0);
    }

    // A bundle that has lapsed is room for an arrival and for a deploy, as
    // it was when it was removed under the lock: it is gone before either
    // is let on, and its bytes with it.
    #[tokio::test]
    async fn what_has_lapsed_is_room_for_an_arrival_and_for_a_deploy() {
        let dir = tempfile::tempdir().unwrap();
        // One may come to ten of the smallest, `U`, and the store holds
        // eleven.
        let uploads =
            Uploads::with_budget(dir.path().join("uploads"), limits(1 << 20, 10 * U), 11 * U);
        let waiting = put(&uploads, "a", bundle(1)).await.unwrap();
        let large = put(&uploads, "b", bundle(2 * 4096)).await.unwrap();
        assert!(extracted(2 * 4096) > U);

        // A deploy of `a`'s grows to ten: with `b`'s held there is no room.
        let no_room = uploads.take(&waiting.upload_id, "a").await.unwrap_err();
        assert_eq!(no_room, TakeError::NoRoom);
        // Lapsed, `b`'s is room, and gone by the time the deploy has its
        // bundle.
        let lapsed = lapse(&uploads, &large.upload_id);
        let running = uploads.take(&waiting.upload_id, "a").await.unwrap();
        assert!(!lapsed.exists());
        assert_eq!(uploads.held().bytes, 10 * U);
        drop(running);
        holds(&uploads, 0).await;

        // The same for an arrival, which reserves ten: two waiting bundles
        // leave it no room, and one of them lapsed does.
        let first = put(&uploads, "c", bundle(1)).await.unwrap();
        put(&uploads, "d", bundle(1)).await.unwrap();
        assert_eq!(put(&uploads, "e", bundle(1)).await.unwrap_err(), ReceiveError::Full);
        // (The ticket first: minting sweeps too, and what a sweep finds
        // that is not making way for its own call stays charged until a
        // thread has removed it.)
        let t = uploads.mint("e").await;
        let lapsed = lapse(&uploads, &first.upload_id);
        uploads.receive(&t.ticket, None, std::io::Cursor::new(bundle(1))).await.unwrap();
        assert!(!lapsed.exists());
        assert_eq!(uploads.held().bytes, 2 * U);
    }

    // A store's directory that was there already, open to other users, is
    // made the server's user's alone, as one the store makes is — when the
    // store is made, and again at an upload should it have been opened
    // since. Under a directory others can write to, a bundle could be
    // swapped for another tree before its deploy.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_that_was_there_already_is_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("uploads");
        let open = || {
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o777)).unwrap();
        };
        let mode = || std::fs::metadata(&at).unwrap().permissions().mode() & 0o777;
        std::fs::create_dir(&at).unwrap();
        open();
        assert_eq!(mode(), 0o777);

        let uploads = Uploads::new(at.clone(), limits(1 << 20, 1 << 20));
        assert_eq!(mode(), 0o700);
        open();
        put(&uploads, "s", bundle(1)).await.unwrap();
        assert_eq!(mode(), 0o700);
    }

    // ---- Bundles that outlive the process -------------------------------

    /// A store over `dir` whose bundles outlive it: made again over the same
    /// directory, it is the next process of the same server.
    fn keeping(dir: &Path) -> Uploads {
        Uploads::kept_across_restarts(dir.join("uploads"), limits(1 << 20, 1 << 20), 8 << 20)
    }

    fn record_of(dir: &Path, id: &str) -> PathBuf {
        dir.join("uploads").join(format!("{}.json", upload_key(id)))
    }

    // A bundle whole when its process went is held again by the next one:
    // for its session alone, the tree as it was extracted, with the room it
    // takes counted. What is written beside it names no session.
    #[tokio::test]
    async fn a_kept_bundle_is_held_again_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let session = "the-session-that-uploaded-it";
        let (id, held) = {
            let uploads = keeping(dir.path());
            let id = put(&uploads, session, bundle(10)).await.unwrap().upload_id;
            (id, uploads.held())
        };
        let record = std::fs::read_to_string(record_of(dir.path(), &id)).unwrap();
        assert!(!record.contains(session), "the record names the session: {record}");
        assert!(record.contains(&owner_of(session)), "{record}");

        let uploads = keeping(dir.path());
        assert_eq!(uploads.held(), held, "held again, and counted as before");
        assert!(matches!(uploads.take(&id, "another").await, Err(TakeError::NoSuchUpload)));
        let taken = uploads.take(&id, session).await.unwrap();
        assert_eq!(std::fs::read(taken.dir().join("icp.yaml")).unwrap(), MANIFEST);
        // Used up by its deploy, it leaves no record behind.
        drop(taken);
        holds(&uploads, 0).await;
        assert!(!record_of(dir.path(), &id).exists());
        assert_eq!(keeping(dir.path()).held().uploads, 0);
    }

    // An upload that leaves the store (a holder says it was deployed, its
    // time runs out, a newer one takes its place) is off the record there
    // and then. Its tree is removed later, on a thread that may block, and a
    // process that went in between would leave a bundle on record for the
    // next one to hold again: one its holders were told is done with.
    #[test]
    fn an_upload_that_leaves_is_off_the_record_before_its_tree_is_removed() {
        // One thread to block on, and it is busy: what the store leaves to
        // such a thread waits.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let uploads = keeping(dir.path());
            let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            let used = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
            let tree = |id: &str| dir.path().join("uploads").join(upload_key(id));
            let record = |id: &str| record_of(dir.path(), id);
            let taken = uploads.take(&used, "t").await.unwrap();
            assert!(record(&id).exists() && record(&used).exists());
            let (release, held) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || {
                let _ = held.recv();
            });

            // A holder above this one says it was deployed.
            uploads.discard(&id);
            assert!(!record(&id).exists(), "off the record as it leaves");
            assert!(tree(&id).exists(), "with its tree yet to be removed");
            // And one its own deploy used up.
            drop(taken);
            assert!(!record(&used).exists(), "off the record as its deploy ends");
            assert!(tree(&used).exists());

            drop(release);
            busy.await.unwrap();
            holds(&uploads, 0).await;
            assert!(!tree(&id).exists() && !tree(&used).exists());
        });
    }

    // What is beside an upload says how it stands, or there is nothing
    // beside it: a record that cannot be written takes the one before it
    // away. Left there, the next process would hold the bundle as it stood
    // then, with a deploy fewer than it has had. With none, it removes a
    // bundle it cannot place.
    #[tokio::test]
    async fn a_record_that_cannot_be_written_takes_the_one_before_it_away() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uploads");
        let uploads = keeping(dir.path());
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let record = record_of(dir.path(), &id);
        assert!(record.exists());
        // In the way of where a record is written before it is moved into
        // place.
        let partial = root.join(format!("{}.partial", upload_key(&id)));
        std::fs::create_dir(&partial).unwrap();
        let taken = uploads.take(&id, "s").await.expect("the deploy goes on");
        assert!(!record.exists(), "what said it had had no deploy is gone");
        // The process goes with the deploy running.
        std::mem::forget(taken);
        std::fs::remove_dir(&partial).unwrap();
        assert_eq!(keeping(dir.path()).held().uploads, 0);
        assert!(!root.join(upload_key(&id)).exists(), "removed by the start");
    }

    // A bundle's record is written and named under the store's lock, and
    // flushed to disk off it, by a thread of the store's own that is gone
    // again once it has flushed what there was. The take of an upload waits
    // for its own record to be on disk before the deploy has its bundle.
    #[tokio::test]
    async fn a_bundles_record_is_flushed_off_the_stores_lock() {
        let dir = tempfile::tempdir().unwrap();
        let uploads = keeping(dir.path());
        let idle = |uploads: &Uploads| {
            let flusher = uploads.inner.flusher.clone();
            async move {
                let started = Instant::now();
                while !flusher.idle() {
                    assert!(started.elapsed() < Duration::from_secs(5), "never flushed");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        let flushed = |uploads: &Uploads| {
            uploads.inner.flusher.flushed.load(std::sync::atomic::Ordering::SeqCst)
        };
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert!(record_of(dir.path(), &id).exists(), "written by the time the upload is answered");
        idle(&uploads).await;
        let first = flushed(&uploads);
        assert!(first >= 1, "and flushed by the store's thread");
        // Taken, kept and taken again: each is on record at once, and the
        // thread takes up whatever was written while it was at it.
        for deploys in 1..=3 {
            let mut taken = uploads.take(&id, "s").await.unwrap();
            let on_record: serde_json::Value =
                serde_json::from_slice(&std::fs::read(record_of(dir.path(), &id)).unwrap())
                    .unwrap();
            assert_eq!(
                (&on_record["deploys"], &on_record["taken"]),
                (&deploys.into(), &true.into())
            );
            taken.keep();
            drop(taken);
        }
        idle(&uploads).await;
        assert!(flushed(&uploads) > first, "as each later record was");
        // A take that is let go of while its record is flushed leaves the
        // upload as it was, for the call that follows: as for a deploy that
        // never began, and not used up by a deploy that never had it.
        let (flush, held) = std::sync::mpsc::channel();
        *uploads.inner.flusher.held.lock().unwrap() = Some(held);
        let let_go = tokio::time::timeout(Duration::from_millis(50), uploads.take(&id, "s")).await;
        assert!(let_go.is_err(), "the take waits for its record to be on disk");
        drop(flush);
        assert_eq!(uploads.held().uploads, 1, "still held");
        let (deploys, spared) = uploads.counts_of(&id);
        assert_eq!(deploys - spared, 3, "and that one is none of its five");
        // Nor is a take one whose record the disk would not flush: the
        // deploy is not begun, and the upload is left for the call that
        // follows, with that one counted as none of its five either.
        let failing = &uploads.inner.flusher.failing;
        failing.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(uploads.take(&id, "s").await, Err(TakeError::NotRecorded)));
        failing.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(uploads.held().uploads, 1, "still held");
        let (deploys, spared) = uploads.counts_of(&id);
        assert_eq!(deploys - spared, 3);
        drop(uploads.take(&id, "s").await.expect("taken by the call that follows"));
        // A store that keeps nothing has nothing to flush.
        let (_other, plain) = store(limits(1 << 20, 1 << 20));
        put(&plain, "s", bundle(10)).await.unwrap();
        assert!(plain.inner.flusher.idle());
    }

    // A start that holds a bundle again says so beside it: no longer a
    // deploy's, and for the wait that start gives it. A record it cannot
    // write takes the one before it away here too. Left there, that one
    // says the bundle is a deploy's still, with the time that deploy had,
    // and a start after this one would hold the bundle again by it, past
    // the wait it was given.
    #[tokio::test]
    async fn a_start_that_cannot_rewrite_a_bundles_record_takes_it_away() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uploads");
        let id = {
            let uploads = keeping(dir.path());
            let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            // The process goes with a deploy running.
            std::mem::forget(uploads.take(&id, "s").await.unwrap());
            id
        };
        let record = record_of(dir.path(), &id);
        assert!(record.exists(), "it says a deploy has the bundle");
        // In the way of where a record is written before it is moved into
        // place.
        let partial = root.join(format!("{}.partial", upload_key(&id)));
        std::fs::create_dir(&partial).unwrap();
        let first = keeping(dir.path());
        assert_eq!(first.held().uploads, 1, "held again all the same");
        assert!(!record.exists(), "and what said a deploy had it is gone");
        drop(first);
        std::fs::remove_dir(&partial).unwrap();
        assert_eq!(keeping(dir.path()).held().uploads, 0, "a start after that holds it no more");
    }

    // A record that can be neither written nor taken away leaves the one
    // before it standing, and that one says a deploy fewer than the upload
    // is about to have. The deploy is not begun: the upload stays as it
    // was, for the call that follows.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_deploy_whose_taking_cannot_be_recorded_is_not_begun() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uploads");
        let uploads = keeping(dir.path());
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let on_record = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(record_of(dir.path(), &id)).unwrap()).unwrap()
        };
        let (before, held) = (on_record(), uploads.held());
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
        let refused = uploads.take(&id, "s").await;
        mode(0o700);
        assert!(matches!(refused, Err(TakeError::NotRecorded)));
        assert_eq!(uploads.held(), held, "as it was, with the room it had");
        assert_eq!(on_record(), before);

        let taken = uploads.take(&id, "s").await.expect("deployed once that can be recorded");
        assert_eq!(on_record()["deploys"], 1, "the deploy not begun was none of its five");
        assert_eq!(on_record()["taken"], true);
        drop(taken);
    }

    // A deploy that used its upload up says so on the store's record, and
    // is told when that could not be done: the record stands, a start would
    // hold the bundle again by it, and it is the deploy's result that then
    // keeps the upload from another deploy.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_used_up_upload_whose_record_cannot_be_removed_is_said_so() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uploads");
        let uploads = keeping(dir.path());
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let taken = uploads.take(&id, "s").await.unwrap();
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
        let gone = taken.used_up();
        mode(0o700);
        assert!(!gone, "the record could not be removed");
        assert!(record_of(dir.path(), &id).exists());
        // Once it can be, it is.
        assert!(taken.used_up());
        assert!(!record_of(dir.path(), &id).exists());
    }

    // A store that does not keep its bundles removes them at its start, with
    // what a keeping one wrote beside them: the setting turned off leaves
    // nothing behind.
    #[tokio::test]
    async fn a_store_that_keeps_nothing_clears_what_a_keeping_one_left() {
        let dir = tempfile::tempdir().unwrap();
        let id = put(&keeping(dir.path()), "s", bundle(10)).await.unwrap().upload_id;
        assert!(record_of(dir.path(), &id).exists());
        let uploads = Uploads::new(dir.path().join("uploads"), limits(1 << 20, 1 << 20));
        assert_eq!(uploads.held().uploads, 0);
        let left: Vec<_> =
            std::fs::read_dir(dir.path().join("uploads")).unwrap().flatten().collect();
        assert!(left.is_empty(), "{left:?}");
        // And writes nothing beside what it receives.
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        assert!(!record_of(dir.path(), &id).exists());
    }

    // Only a bundle that can be deployed is held again. One that never
    // arrived whole, one past its time, a copy its home had not committed,
    // and one whose record does not read are removed, with their records;
    // what the store did not name is left alone.
    #[tokio::test]
    async fn a_restart_holds_only_what_can_be_deployed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uploads");
        let (whole, lapsed, unread, pending, committed) = {
            let uploads = keeping(dir.path());
            let whole = put(&uploads, "a", bundle(10)).await.unwrap().upload_id;
            let lapsed = put(&uploads, "b", bundle(10)).await.unwrap().upload_id;
            let unread = put(&uploads, "c", bundle(10)).await.unwrap().upload_id;
            let (pending, committed) = (Uploads::new_key(), Uploads::new_key());
            copy_of(&uploads, &pending, "d", now_ns()).await.unwrap();
            copy_of(&uploads, &committed, "e", now_ns()).await.unwrap();
            assert!(uploads.commit(&committed, holders()));
            (whole, lapsed, unread, pending, committed)
        };
        // Past its time, as its record says.
        let path = record_of(dir.path(), &lapsed);
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record["expires_at"] = (unix_now() - 1).into();
        std::fs::write(&path, record.to_string()).unwrap();
        std::fs::write(record_of(dir.path(), &unread), b"not a record").unwrap();
        // A bundle cut short as it arrived, a record whose bundle is gone, a
        // write cut short, and a file that is none of the store's.
        let (partial, orphan) = ("a".repeat(64), "b".repeat(64));
        std::fs::create_dir_all(root.join(&partial).join("assets")).unwrap();
        std::fs::write(root.join(format!("{orphan}.json")), b"{}").unwrap();
        std::fs::write(root.join(format!("{orphan}.partial")), b"{").unwrap();
        std::fs::write(root.join("README"), b"not the store's").unwrap();

        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 2, "the upload and the committed copy");
        assert!(uploads.take(&whole, "a").await.is_ok());
        let copy = uploads.copy_view(&committed, "e").expect("the copy, with its holders");
        assert_eq!((copy.holders, copy.pending), (holders(), false));
        for gone in [upload_key(&lapsed), upload_key(&unread), &pending, &partial, &orphan] {
            assert!(!root.join(gone).exists(), "{gone} is still there");
            assert!(!root.join(format!("{gone}.json")).exists(), "the record of {gone}");
        }
        assert!(!root.join(format!("{orphan}.partial")).exists());
        assert!(root.join("README").exists(), "what the store did not name is left alone");
    }

    // The deploys an upload has had are its own, across processes: a deploy
    // that ran and left it, and one that was running when the process went,
    // both count. The fifth uses it up wherever it ends.
    #[tokio::test]
    async fn the_deploys_of_a_kept_bundle_are_counted_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let id = put(&keeping(dir.path()), "s", bundle(10)).await.unwrap().upload_id;
        // Four deploys, each in a process of its own: two that ended and
        // left it, two cut off with the process.
        for deploy in 1..MAX_DEPLOYS_PER_UPLOAD {
            let uploads = keeping(dir.path());
            let mut taken = uploads.take(&id, "s").await.expect("held again");
            assert!(!taken.is_last(), "deploy {deploy}");
            if deploy % 2 == 0 {
                taken.keep();
                drop(taken);
            } else {
                // The process goes with the deploy running: nothing of it
                // is undone.
                std::mem::forget(taken);
            }
        }
        // The fifth, cut off: the upload has had them all.
        let uploads = keeping(dir.path());
        let taken = uploads.take(&id, "s").await.expect("held for its last deploy");
        assert!(taken.is_last());
        std::mem::forget(taken);
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 0);
        assert!(matches!(uploads.take(&id, "s").await, Err(TakeError::NoSuchUpload)));
        assert!(
            !record_of(dir.path(), &id).exists()
                && !uploads.inner.dir.join(upload_key(&id)).exists()
        );
    }

    // A deploy a stop interrupts leaves its bundle in a store that keeps
    // them, where a store that does not removes it: the restart that
    // interrupted the deploy costs no new upload. A bundle only waiting at
    // the stop is held again likewise.
    #[tokio::test]
    async fn a_stop_leaves_the_bundles_of_a_keeping_store_for_the_next_process() {
        let dir = tempfile::tempdir().unwrap();
        let (deploying, waiting) = {
            let uploads = keeping(dir.path());
            let deploying = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            let waiting = put(&uploads, "t", bundle(10)).await.unwrap().upload_id;
            let mut taken = uploads.take(&deploying, "s").await.unwrap();
            uploads.stop();
            // Interrupted by the stop: its deploy says to keep it.
            taken.keep();
            drop(taken);
            assert_eq!(uploads.held().uploads, 2, "left in the store as it stops");
            (deploying, waiting)
        };
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 2);
        assert!(uploads.take(&waiting, "t").await.is_ok());
        let again =
            uploads.take(&deploying, "s").await.expect("deployed again, not uploaded again");
        assert!(again.dir().join("icp.yaml").exists());

        // Without it, the same stop takes the bundle with it.
        let (_dir, plain) = store(limits(1 << 20, 1 << 20));
        let id = put(&plain, "s", bundle(10)).await.unwrap().upload_id;
        let mut taken = plain.take(&id, "s").await.unwrap();
        plain.stop();
        taken.keep();
        drop(taken);
        holds(&plain, 0).await;
    }

    // A copy lives by what its holders say: a `taken` and a hand-back move
    // its time, and what a holder says its deploys came to moves its count.
    // Its record follows each, so the next process holds the copy again for
    // the time and with the count it had heard, not those it arrived with:
    // a start that read the older ones would remove a copy a deploy still
    // pins, and give an upload its five deploys over again.
    #[tokio::test]
    async fn what_a_copys_holders_say_is_on_its_record_for_the_next_process() {
        let dir = tempfile::tempdir().unwrap();
        let key = Uploads::new_key();
        let on_record = || {
            let bytes = std::fs::read(record_of(dir.path(), &key)).unwrap();
            let kept: KeptUpload = serde_json::from_slice(&bytes).unwrap();
            (kept.expires_at, kept.deploys)
        };
        {
            let uploads = keeping(dir.path());
            copy(&uploads, &key).await;
            uploads.commit(&key, holders());
            let (arrived_until, deploys) = on_record();
            assert_eq!(deploys, 0);

            // Its home deploys it: each `taken` pins the copy from then.
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            uploads.note(&key, "a", HolderMessage::Taken);
            let (pinned_until, _) = on_record();
            assert!(pinned_until > arrived_until, "{pinned_until} > {arrived_until}");
            // The deploy ends, and its holder says how many the upload has had.
            uploads.note_begun(&key, "a", 2);
            uploads.note_deploys(&key, 1);
            assert_eq!(on_record().1, 1);
            uploads.note_settled(&key, "a");
            assert_eq!(on_record().1, 2, "every deploy the holder began has ended");
            // Handed to this node: its time runs from the hand-back.
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            uploads.note(&key, "a", HolderMessage::HandedBack);
            assert!(on_record().0 > pinned_until);
        }
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 1);
        assert_eq!(uploads.deploys_of(&key), 2, "counted as it had heard");
    }

    // An upload a deploy had taken is held again only by a process that
    // starts while that deploy could still have been running, or the upload
    // waiting after it: its record says until when. One that starts later
    // finds it lapsed, as any upload is after an outage that long.
    #[tokio::test]
    async fn a_taken_upload_is_not_held_again_past_its_deploys_time() {
        let dir = tempfile::tempdir().unwrap();
        let id = {
            let uploads = keeping(dir.path());
            let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            std::mem::forget(uploads.take(&id, "s").await.unwrap());
            id
        };
        let record = record_of(dir.path(), &id);
        let mut kept: KeptUpload =
            serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
        assert!(kept.taken);
        let left = kept.expires_at.saturating_sub(unix_now());
        let whole = TAKEN_FOR.as_secs();
        assert!((whole - 5..=whole).contains(&left), "a deploy's time and the wait after: {left}");
        // The process is back an hour later.
        kept.expires_at = unix_now() - 1;
        std::fs::write(&record, serde_json::to_vec(&kept).unwrap()).unwrap();
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 0);
        assert!(matches!(uploads.take(&id, "s").await, Err(TakeError::NoSuchUpload)));
        assert!(!record.exists(), "and its record went with it");
    }

    // One bundle to a session: an upload that came while the one before it
    // was being deployed replaces it, though the process went before that
    // deploy's end removed the older one. And an upload its deploy used up
    // is off the record before the deploy says it succeeded: a process that
    // went right then does not hold the bundle again.
    #[tokio::test]
    async fn a_start_holds_neither_a_replaced_upload_nor_one_used_up() {
        let dir = tempfile::tempdir().unwrap();
        let (older, newer) = {
            let uploads = keeping(dir.path());
            let older = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            let deploying = uploads.take(&older, "s").await.unwrap();
            let newer = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
            std::mem::forget(deploying);
            (older, newer)
        };
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 1, "the session's newest alone");
        assert!(matches!(uploads.take(&older, "s").await, Err(TakeError::NoSuchUpload)));
        assert!(!record_of(dir.path(), &older).exists());

        // Its deploy succeeds: used up on record, then the process goes
        // before the bundle itself is removed.
        let deploying = uploads.take(&newer, "s").await.expect("held again");
        deploying.used_up();
        assert!(!record_of(dir.path(), &newer).exists());
        std::mem::forget(deploying);
        drop(uploads);
        let uploads = keeping(dir.path());
        assert_eq!(uploads.held().uploads, 0);
        assert!(matches!(uploads.take(&newer, "s").await, Err(TakeError::NoSuchUpload)));
    }

    // A deploy that took the upload and never began is none of the five it
    // gets, and gives it no more time either: the upload is left as it was.
    // Asked again as often as it takes, it is still there for five deploys
    // that run, here and after a restart.
    #[tokio::test]
    async fn a_deploy_that_never_began_is_none_of_the_uploads_five() {
        let dir = tempfile::tempdir().unwrap();
        let uploads = keeping(dir.path());
        let id = put(&uploads, "s", bundle(10)).await.unwrap().upload_id;
        let until = || {
            let bytes = std::fs::read(record_of(dir.path(), &id)).unwrap();
            serde_json::from_slice::<KeptUpload>(&bytes).unwrap().expires_at
        };
        let arrived_until = until();
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        for _ in 0..MAX_DEPLOYS_PER_UPLOAD + 2 {
            let mut taken = uploads.take(&id, "s").await.expect("still there");
            assert!(!taken.is_last());
            taken.not_begun();
            drop(taken);
        }
        assert!(until() <= arrived_until, "and waits no longer for having been asked for");
        // A deploy that ran and left it has it wait its time anew.
        let mut taken = uploads.take(&id, "s").await.unwrap();
        taken.keep();
        drop(taken);
        assert!(until() > arrived_until);
        drop(uploads);
        // Four more that run, after a restart: the fifth is its last.
        let uploads = keeping(dir.path());
        for deploy in 2..=MAX_DEPLOYS_PER_UPLOAD {
            let mut taken = uploads.take(&id, "s").await.expect("held for a deploy that runs");
            assert_eq!(taken.is_last(), deploy == MAX_DEPLOYS_PER_UPLOAD, "deploy {deploy}");
            taken.keep();
            drop(taken);
        }
        assert!(matches!(uploads.take(&id, "s").await, Err(TakeError::NoSuchUpload)));
    }

    // Should the budget be smaller than what was left, the newest bundles
    // are the ones held again.
    #[tokio::test]
    async fn a_restart_with_less_room_holds_the_newest_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let (older, newer) = {
            let uploads = keeping(dir.path());
            let older = put(&uploads, "a", bundle(10)).await.unwrap().upload_id;
            let newer = put(&uploads, "b", bundle(10)).await.unwrap().upload_id;
            (older, newer)
        };
        let one = extracted(10);
        let room = limits(1 << 20, one);
        let uploads = Uploads::kept_across_restarts(dir.path().join("uploads"), room, one);
        assert_eq!(uploads.held().uploads, 1);
        assert!(uploads.take(&newer, "b").await.is_ok());
        assert!(matches!(uploads.take(&older, "a").await, Err(TakeError::NoSuchUpload)));
    }
}
