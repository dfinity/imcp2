//! Copies of each upload (`docs/scoping-shared-deploys.md` §7): the home
//! streams the archive to the next nodes in the session's ranking as it
//! arrives, commits the copies that arrived the same as its own, and names
//! them in the upload id; a copy deploys only once every holder above it is
//! gone.
//!
//! The holders tell each other what becomes of the upload: `taken` while a
//! deploy of it runs (pinning the copies to that run), `done` when that run
//! ended other than by a stop (the upload is used up), `handed back` when it
//! is the others' to deploy: a node that stops hands back its waiting uploads
//! and the deploys its stop cut short, and a node not stopping hands back a
//! deploy that the node relaying it stopped (asking for the hand-back, see
//! [`imcp2_core::deploy::HandBack`]) once that deploy has ended. A holder
//! below deploys its copy only when each
//! holder above it has handed it back, answers that it knows nothing of it
//! (it restarted), or has been unreachable for [`super::Timing::fence`]: long
//! enough that a home cut off from the network while running the deploy has
//! seen its client go (keep-alive) and stopped it (the deploy stop grace).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Extension, Json, Router};
use futures_util::future::join_all;
use futures_util::{StreamExt, TryStreamExt};
use imcp2_core::deploy::{
    upload_key, HolderMessage, HolderState, NamedHolders, ReceiveError, Received, UploadEvents,
    Uploads, HANDED_BACK, HANDED_BACK_BARE, UPLOAD_TTL,
};
use serde::{Deserialize, Serialize};
use sha2_010::{Digest as _, Sha256};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use super::{Fleet, PeerIdentity, PEER_PATH_PREFIX};

/// The headers of a copy's `PUT`: the session it is bound to, and its
/// holders in rank order.
const SESSION_HEADER: &str = "x-imcp2-session";
const HOLDERS_HEADER: &str = "x-imcp2-holders";
/// The header of a copy that carries when its home let the upload in
/// ([`imcp2_core::deploy::Admitted::generation`]).
const GENERATION_HEADER: &str = "x-imcp2-generation";
/// The longest pause between two attempts at telling a holder.
const MAX_RETRY_PAUSE: Duration = Duration::from_secs(30);
/// The first and the longest pause before a `taken` that did not reach its
/// holder is sent again, while the deploy runs.
const TAKEN_RETRY_FIRST: Duration = Duration::from_secs(1);
const TAKEN_RETRY_MAX: Duration = Duration::from_secs(5);

/// What a copy answers the home with once its archive has arrived: what it
/// received, for the home to compare with its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Receipt {
    sha256: String,
    bytes: u64,
    archive_bytes: u64,
}

/// What a home asks a node before it copies an upload there.
#[derive(Serialize, Deserialize)]
struct Offer {
    session: String,
}

/// What a home commits a copy with: the final holders.
#[derive(Serialize, Deserialize)]
struct Commit {
    holders: Vec<String>,
}

/// The most a holder's word on an upload may come to, told or answered. It
/// carries the results of the upload's deploys, five at the most, each with
/// the end of its log alone ([`imcp2_core::deploy::Jobs::results_of`]): well
/// inside this, where the default limit on a JSON body (2 MiB) is not sure
/// to be, and a word refused for its size would never be taken.
const STATE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// What a holder says when a deploy of an upload ended there and left the
/// upload waiting there again: with the results of its deploys and how many
/// there were, as a hand-back has them. A word of its own, and not one a
/// node from before it knows: see [`Fleet::tell_as`].
const KEPT: &str = "kept";

/// What makes a request, each time it is sent.
type Requests = Box<dyn Fn() -> axum::http::Request<Body> + Send>;

/// What a holder tells, or answers, of an upload.
#[derive(Serialize, Deserialize)]
struct Said {
    state: String,
    /// The session of a `taken`'s deploy, for the other holders to run no
    /// other deploy of it meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    /// With a `done` or a `handed back`: the results of the deploys of the
    /// upload that ran on the node saying so
    /// ([`imcp2_core::deploy::Jobs::results_of`]). A holder is asked for
    /// the same deploys by a client that never read those results, while
    /// that node cannot be reached: it answers with them, and the holder
    /// that deploys a handed-back upload next does not run each again from
    /// a mapping that does not name what it created.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    results: Vec<serde_json::Value>,
    /// With a `handed back` or a [`KEPT`]: how many deploys have taken the
    /// upload so far. The most one upload gets is counted across its
    /// holders, not on each. With a `taken`: the number of the deploy that
    /// began, which the holder told holds against that count
    /// ([`imcp2_core::deploy::CopyView::unsettled`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    deploys: u8,
    /// With a `handed back` or a [`KEPT`]: how many of those deploys took
    /// the upload and never began (a claim that refused them). They are
    /// numbered among its deploys and are none of the five it gets: a
    /// holder told only `deploys` would count them, and refuse an upload
    /// that was never deployed. A node from before this says none, and is
    /// counted as before.
    #[serde(default, skip_serializing_if = "is_zero")]
    spared: u8,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

impl Said {
    fn state(state: &str) -> Self {
        let (session, results) = (None, Vec::new());
        Self { state: state.to_string(), session, results, deploys: 0, spared: 0 }
    }
}

/// What a node said when asked of an upload ([`Fleet::ask_state`]).
enum Asked {
    /// Its state of the upload.
    Said(HolderState),
    /// An answer, but not one this node can read (another status, or a body
    /// that names no state): never taken for an answer that lets a deploy
    /// past the node, nor for an unreachable node the fence can wait out.
    Unusable(String),
    /// No answer in time (held against its health, which the fence reads).
    Unreachable,
}

const NO_LONGER_HAS: &str = "which no longer has what it came to";
const CANNOT_BE_REACHED: &str = "which cannot be reached, so what it came to is not known here";

/// The refusal of an upload that `node` began a deploy of, when what that
/// deploy came to cannot be had, for the reason `lost` gives.
fn not_settled(node: &str, lost: &str) -> String {
    format!(
        "a deploy of this upload was begun on {node}, {lost}: it may have \
         created canisters, and this upload is not deployed again without knowing. Make the \
         call that began that deploy again in a minute, with its exact arguments: it is \
         answered with the result once {node} can give it. If it still is not after a few \
         minutes, tell the user that canisters may exist that nothing here lists, and have \
         them check before the project is deployed again, which then takes a new upload"
    )
}

/// The refusal when `node` gave no usable answer (`why`) about the upload.
fn unusable(node: &str, why: &str) -> String {
    format!("{node} gave no usable answer about it ({why}); retry once that is fixed")
}

/// A deploy another node runs, as its `taken` said: of which upload, and
/// until when that word holds unless it is said again.
#[derive(Clone, Debug)]
pub(crate) struct Runner {
    node: String,
    key: String,
    until: Instant,
}

/// Whether a node deploys an upload it is asked to, from what it holds and
/// what the holders above it say.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Deploy it here.
    Serve,
    /// Not held here: another holder may.
    NotHere,
    /// Held here, but not this node's to deploy now: why, for the client.
    Refuse(String),
}

/// Whom a node that runs a deploy has to be able to tell so, for one upload.
#[derive(Default)]
pub(crate) struct Watched {
    /// The holders that could deploy the upload themselves.
    others: std::collections::BTreeSet<String>,
    /// The holders that handed it back: they deploy it no more, and are not
    /// counted again however reachable they are.
    left: std::collections::BTreeSet<String>,
}

/// The messages to other holders still in flight, for [`Fleet::flush`].
#[derive(Default)]
pub(crate) struct Sending {
    count: AtomicUsize,
    idle: Notify,
}

/// What a home learns of an upload it copied: its id, the holders, and what
/// it received itself.
pub(crate) struct CopiedUpload {
    pub(crate) upload_id: String,
    pub(crate) copies: usize,
    pub(crate) received: Received,
}

/// The store's events, told to the other holders. Holds the fleet weakly:
/// the store lives in the fleet.
struct Events(Weak<Fleet>);

/// `received`, with the time since `stored_at` taken off what it says is
/// left of the upload's life: the home's copy lapses that long after it was
/// stored, whatever the copies took to commit.
fn spent_since(mut received: Received, stored_at: tokio::time::Instant) -> Received {
    received.expires_in = received.expires_in.saturating_sub(stored_at.elapsed());
    received
}

impl UploadEvents for Events {
    fn taken(
        &self,
        key: &str,
        session: &str,
        holders: &[String],
        gone: &std::collections::BTreeSet<String>,
        deploys: u8,
    ) {
        if let Some(fleet) = self.0.upgrade() {
            fleet.on_taken(key, session, holders, gone, deploys);
        }
    }

    fn ended(&self, key: &str, holders: &[String], by_stop: bool) {
        if let Some(fleet) = self.0.upgrade() {
            fleet.on_ended(key, holders, by_stop);
        }
    }

    fn kept(&self, key: &str, holders: &[String]) {
        if let Some(fleet) = self.0.upgrade() {
            fleet.on_kept(key, holders);
        }
    }

    fn handed_back(&self, key: &str, holders: &[String]) {
        if let Some(fleet) = self.0.upgrade() {
            fleet.tell(key, holders, HolderMessage::HandedBack);
        }
    }
}

impl Fleet {
    /// Receive copies into `uploads`, and tell the other holders of what
    /// becomes of the uploads it holds with copies.
    pub(crate) fn attach(self: &Arc<Self>, uploads: Uploads) {
        uploads.observed_by(Arc::new(Events(Arc::downgrade(self))));
        let _ = self.uploads.set(uploads);
    }

    pub(crate) fn store(&self) -> Option<&Uploads> {
        self.uploads.get()
    }

    /// Hand the results in `jobs` over with each upload this node hands
    /// back, and take in there the ones another node hands over.
    pub(crate) fn attach_jobs(&self, jobs: imcp2_core::deploy::Jobs) {
        let _ = self.jobs.set(jobs);
    }

    /// How many nodes hold each upload in effect: 1 when copies are off.
    pub(crate) fn copies(&self) -> usize {
        self.config.copies_in_effect()
    }

    // ---- The home's side ----

    /// The nodes to copy an upload of `sid` to: the next ones in its ranking,
    /// not marked down, that say they would take it, up to the copies wanted.
    /// The client's body waits unread meanwhile, so every candidate is asked
    /// at once, and all within one budget (two connect timeouts): a node
    /// that has not answered by then gets no copy.
    async fn place(&self, key: &str, sid: &str) -> Vec<String> {
        let wanted = self.copies().saturating_sub(1);
        if wanted == 0 {
            return Vec::new();
        }
        let candidates: Vec<String> = self
            .ranked(sid)
            .into_iter()
            .filter(|name| name != self.own() && !self.is_down(name))
            .collect();
        let budget = self.timing.connect * 2;
        let offers = candidates.iter().map(|name| async move {
            let offer = json_request(
                Method::POST,
                &replica_path(key, "/offer"),
                &Offer { session: sid.to_string() },
            );
            match tokio::time::timeout(budget, self.send(name, offer, Some(budget))).await {
                Ok(Ok(response)) if response.status() == StatusCode::OK => true,
                Ok(Ok(response)) => {
                    tracing::info!(peer = %name, status = %response.status(), "copy offer refused");
                    self.count_replica("refused");
                    false
                }
                Ok(Err(_)) => {
                    self.count_replica("failed");
                    false
                }
                Err(_) => {
                    self.health.failed(name);
                    self.count_replica("failed");
                    false
                }
            }
        });
        let accepted = join_all(offers).await;
        candidates
            .into_iter()
            .zip(accepted)
            .filter_map(|(name, accepted)| accepted.then_some(name))
            .take(wanted)
            .collect()
    }

    /// Receive an upload on `ticket` (of session `sid`) here, its home, and
    /// copy it to the next nodes as it arrives: those whose copy arrives the
    /// same as this node's are committed, and the id names them after this
    /// node. A copy that falls behind, fails or differs is left out, and
    /// withdrawn; the upload never waits on one past its own end and
    /// [`super::Timing::commit_wait`]. The upload is let in here, its ticket
    /// spent and its room reserved, before any node is asked for a copy: a
    /// copy takes the place of the session's copy a node held, which an
    /// upload refused here (spent or raced ticket, no room) must not cost.
    pub(crate) async fn receive_with_copies(
        self: &Arc<Self>,
        ticket: &str,
        sid: &str,
        declared: Option<u64>,
        body: Body,
    ) -> Result<CopiedUpload, ReceiveError> {
        let uploads = self.store().expect("a fleet with copies is attached").clone();
        let key = Uploads::new_key();
        let admitted = uploads.admit(ticket, &key, declared)?;
        let generation = admitted.generation();
        let targets = self.place(&key, sid).await;
        let mut holders = vec![self.own().to_string()];
        holders.extend(targets.iter().cloned());

        // Each copy's PUT, streaming what the tap below sends it. A copy this
        // node cuts off (it fell behind, or the client's body failed) fails
        // through no fault of its node's, whose health it then leaves be.
        let mut feeds = Vec::new();
        let mut answers = Vec::new();
        let mut aborts = Vec::new();
        for target in &targets {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Chunk>();
            let body = Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|chunk| (chunk.map(|(bytes, _permit)| bytes), rx))
            }));
            let mut request = axum::http::Request::put(replica_path(&key, ""))
                .header(SESSION_HEADER, sid)
                .header(HOLDERS_HEADER, holders.join(","))
                .header(GENERATION_HEADER, generation);
            if let Some(declared) = declared {
                request = request.header(header::CONTENT_LENGTH, declared);
            }
            let request = request.body(body).expect("a copy request");
            let aborted = Arc::new(AtomicBool::new(false));
            let (fleet, target, cut) = (self.clone(), target.clone(), aborted.clone());
            answers.push(Aborting(tokio::spawn(async move {
                let blame = move || !cut.load(Ordering::SeqCst);
                let response = fleet.send_judged(&target, request, None, blame).await.ok()?;
                if response.status() != StatusCode::OK {
                    tracing::info!(peer = %target, status = %response.status(), "copy refused");
                    return None;
                }
                let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.ok()?;
                serde_json::from_slice::<Receipt>(&bytes).ok()
            })));
            let room = Arc::new(Semaphore::new(self.timing.copy_buffer));
            feeds.push(Some(Feed { tx, room, aborted: aborted.clone() }));
            aborts.push(aborted);
        }

        // The body, tapped: hashed, and each chunk passed on to every copy
        // that keeps up. Whether it was read to its end is noted: a copy
        // whose body this node ends early fails through no fault of its own.
        let tap = Arc::new(Mutex::new(Tap { hash: Sha256::new(), feeds, cut: 0 }));
        let tapping = tap.clone();
        let read_whole = Arc::new(AtomicBool::new(false));
        let ending = read_whole.clone();
        let stream = body
            .into_data_stream()
            .map(move |item| {
                lock(&tapping).pass(&item);
                item.map_err(std::io::Error::other)
            })
            .chain(futures_util::stream::iter(std::iter::from_fn(move || {
                ending.store(true, Ordering::SeqCst);
                None::<Result<Bytes, std::io::Error>>
            })));
        let reader = tokio_util::io::StreamReader::new(stream);
        let received = admitted.receive(reader).await;
        // The upload's life runs from here, where it was stored: what the
        // copies take to commit is spent from the time the answer gives.
        let stored_at = tokio::time::Instant::now();
        // The copies' bodies end here, whatever the extraction left unread.
        let (hash, cut) = {
            let mut tap = lock(&tap);
            if !read_whole.load(Ordering::SeqCst) {
                for feed in tap.feeds.iter().flatten() {
                    feed.aborted.store(true, Ordering::SeqCst);
                }
            }
            tap.feeds.clear();
            (hex::encode(std::mem::take(&mut tap.hash).finalize()), tap.cut)
        };
        for _ in 0..cut {
            self.count_replica("cut_off");
        }
        let received = match received {
            Ok(received) => received,
            Err(e) => {
                self.withdraw(&key, &targets);
                return Err(e);
            }
        };

        // The copies that arrived as this node's did, within the wait.
        let mut matched = Vec::new();
        // A third of the wait is kept for the commits, so a receipt that
        // stalls to the end cannot leave a healthy copy no time to commit.
        let now = tokio::time::Instant::now();
        let deadline = now + self.timing.commit_wait;
        let receipts_by = now + self.timing.commit_wait * 2 / 3;
        for ((target, answer), aborted) in targets.iter().zip(answers).zip(&aborts) {
            let receipt =
                tokio::time::timeout_at(receipts_by, answer).await.ok().and_then(|r| r.ok());
            let expected = Receipt {
                sha256: hash.clone(),
                bytes: received.bytes,
                archive_bytes: received.archive_bytes,
            };
            match receipt.flatten() {
                Some(receipt) if receipt == expected => matched.push(target.clone()),
                Some(_) => {
                    tracing::warn!(peer = %target, "a copy arrived different: left out");
                    self.count_replica("mismatched");
                }
                // Counted as cut off already.
                None if aborted.load(Ordering::SeqCst) => {}
                None => self.count_replica("failed"),
            }
        }
        // Committed within the same deadline. A commit ends one of three ways:
        // confirmed; refused (any answer but 200: the copy is not committed,
        // its node stopping or the copy lapsed); or unanswered (no answer in
        // time, the connection lost). A copy whose commit went unanswered may
        // hold the upload as a holder does, so it stays one: named in the id
        // and in every copy's list, and waited on by the copies below it like
        // any holder (once a commit that never landed lapses, it answers
        // `unknown`). Leaving it out of the others' lists would let it, through
        // an edited id, and a copy below it each pass the fence and deploy the
        // upload twice. Only a refused copy, which holds nothing, is left out:
        // the copies kept are sent their commit again without it, best effort
        // and within half a head timeout of their own (a list that still names
        // it is safe: it answers `unknown`); a relay waits a head timeout past
        // the commits for this node's answer.
        let commit = Commit {
            holders: std::iter::once(self.own().to_string())
                .chain(matched.iter().cloned())
                .collect(),
        };
        let commits = matched.iter().map(|target| {
            let request = json_request(Method::POST, &replica_path(&key, "/commit"), &commit);
            let fleet = self.clone();
            async move {
                match tokio::time::timeout_at(deadline, fleet.send(target, request, None)).await {
                    Ok(Ok(response)) if response.status() == StatusCode::OK => Some(true),
                    Ok(Ok(_)) => Some(false),
                    Ok(Err(_)) | Err(_) => None,
                }
            }
        });
        let outcomes = futures_util::future::join_all(commits).await;
        let kept: Vec<String> = matched
            .iter()
            .zip(&outcomes)
            .filter(|(_, outcome)| **outcome != Some(false))
            .map(|(target, _)| target.clone())
            .collect();
        for outcome in &outcomes {
            self.count_replica(if *outcome == Some(true) { "committed" } else { "failed" });
        }
        if kept.len() < matched.len() && !kept.is_empty() {
            let narrowed = Commit {
                holders: std::iter::once(self.own().to_string())
                    .chain(kept.iter().cloned())
                    .collect(),
            };
            let by = deadline.max(tokio::time::Instant::now()) + self.timing.head / 2;
            let narrowing = kept.iter().map(|target| {
                let request = json_request(Method::POST, &replica_path(&key, "/commit"), &narrowed);
                let fleet = self.clone();
                async move {
                    let _ = tokio::time::timeout_at(by, fleet.send(target, request, None)).await;
                }
            });
            futures_util::future::join_all(narrowing).await;
        }
        let holders: Vec<String> =
            std::iter::once(self.own().to_string()).chain(kept.iter().cloned()).collect();
        let named = if holders.len() > 1 {
            uploads.set_holders(&key, holders.clone())
        } else {
            NamedHolders::Waiting
        };
        match named {
            NamedHolders::Waiting => {}
            // This node began to stop while the copies were committed, and
            // the hand-back of the uploads waiting here may have passed this
            // one by: it is handed back now, so the copies need not wait for
            // the fence to deploy it.
            NamedHolders::HandedBack => {
                tracing::info!(key, "named its holders while stopping: handed back");
                self.tell(&key, &holders, HolderMessage::HandedBack);
            }
            // A newer upload of the session replaced this one while its copies
            // were committed (or it lapsed): it is over, as a deployed one is,
            // and none of its copies may deploy it. Every one is withdrawn,
            // and the id names this node alone, which no longer holds it: as
            // if the newer upload had come once this one was answered.
            NamedHolders::Gone => {
                tracing::info!(key, "replaced while its copies were committed: withdrawn");
                self.withdraw(&key, &targets);
                self.count_copies(1);
                let upload_id = format!("{}.{key}", self.own());
                let received = spent_since(received, stored_at);
                return Ok(CopiedUpload { upload_id, copies: 1, received });
            }
        }
        // Every copy left out is withdrawn: one that arrived different, was
        // cut off or failed, or whose commit was refused. None of them holds
        // the upload; the withdrawal only frees the room a pending copy holds.
        let left_out: Vec<String> =
            targets.iter().filter(|t| !holders.contains(t)).cloned().collect();
        self.withdraw(&key, &left_out);
        self.count_copies(holders.len());
        let upload_id = format!("{}.{key}", holders.join("."));
        let received = spent_since(received, stored_at);
        Ok(CopiedUpload { upload_id, copies: holders.len(), received })
    }

    // ---- Deciding to deploy ----

    /// Whether this node deploys the upload `upload_id` of `sid` now. A node
    /// that is stopping deploys nothing (the next holder will); an upload
    /// without copies, or the home's own, is deployed unless another holder
    /// runs it; a copy only once every holder above it is gone. The holder a
    /// `taken` pinned the copy to is asked as well, wherever it ranks: the
    /// pin holds while it says it runs the deploy, not past its restart or
    /// the fence. So is a node that said it runs a deploy of another upload
    /// of the same session ([`Self::session_busy`]).
    pub(crate) async fn verdict(&self, upload_id: &str, sid: &str) -> Verdict {
        let Some(uploads) = self.store() else { return Verdict::Serve };
        let key = upload_key(upload_id);
        let state = uploads.state_of(key);
        // Its deploy runs here. A call that follows that deploy never comes
        // this far ([`imcp2_core::deploy::IcDeployTools::follows`]); this one
        // asks for another, and is told of the one that runs. Passed over as
        // absent, a call relayed here would be told the upload is held
        // nowhere, and to upload again.
        if state == HolderState::Running {
            return Verdict::Refuse(format!("a deploy of it is running on {}", self.own()));
        }
        // Not held here, or handed back to the other holders: theirs to run.
        let gone = [HolderState::Unknown, HolderState::Done, HolderState::HandedBack];
        if gone.contains(&state) {
            return Verdict::NotHere;
        }
        if uploads.is_stopping() {
            self.count_failover("stopping");
            return Verdict::Refuse(format!("{} is stopping", self.own()));
        }
        // Asked side by side, each for at most half of what a forward waits
        // for its answer: the verdict is back before the node that forwarded
        // the deploy here gives up on this one.
        let wait = self.timing.head / 2;
        let runs = self.runners_of(sid);
        let elsewhere: Vec<Runner> =
            runs.iter().filter(|runner| runner.key != key).cloned().collect();
        let Some(view) = uploads.copy_view(key, sid) else {
            // Held without copies (or another session's, which the deploy
            // itself refuses). Every run of the session is asked, this upload's
            // included: a copy whose commit went unconfirmed can still run it,
            // and say so, though no copy is named here.
            return match self.session_busy(runs.clone(), wait).await {
                Some((outcome, why)) => {
                    self.count_failover(outcome);
                    Verdict::Refuse(why)
                }
                None => Verdict::Serve,
            };
        };
        // Not committed yet: refused, not passed over as absent. Passed over,
        // a last holder would hand the call to the deploy tool, which takes
        // whatever it holds by then, without the fence, should the commit
        // land in between.
        if view.pending {
            return Verdict::Refuse(format!(
                "its copy on {} is not committed yet; retry in a few seconds",
                self.own()
            ));
        }
        let rank = view.holders.iter().position(|h| h == self.own()).unwrap_or(0);
        let mut asked: Vec<&str> = view.holders[..rank]
            .iter()
            .map(String::as_str)
            .filter(|h| !view.gone.contains(*h))
            .collect();
        // Every node that said it runs this upload is asked, not only the pin:
        // a `taken` that comes late (after its node handed the upload back,
        // which this node did not hear) takes the pin over, and must not hide
        // a run that goes on. A holder that handed it back is done with it.
        let running: Vec<&str> = view
            .pinned_by
            .as_deref()
            .into_iter()
            .chain(runs.iter().filter(|r| r.key == key).map(|r| r.node.as_str()))
            .filter(|r| *r != self.own() && !view.gone.contains(*r))
            .collect();
        for runner in &running {
            if !asked.contains(runner) {
                asked.push(runner);
            }
        }
        let (said, busy) = tokio::join!(
            join_all(asked.iter().map(|holder| self.ask_state(holder, key, wait))),
            self.session_busy(elsewhere, wait),
        );
        // Read again: what the holders answered may have said how the
        // deploys they ran ended.
        let unsettled = uploads.copy_view(key, sid).is_some_and(|view| view.unsettled);
        // A deploy that runs is said before anything else is: it is what the
        // caller can follow, whatever another holder cannot answer for.
        let runs = asked.iter().zip(&said).find_map(|(holder, said)| {
            matches!(said, Asked::Said(HolderState::Running)).then_some(*holder)
        });
        if let Some(holder) = runs {
            self.count_failover("held_above");
            return Verdict::Refuse(format!(
                "its deploy is running on {holder}; retry in {} seconds",
                self.timing.fence.as_secs()
            ));
        }
        for (holder, said) in asked.iter().zip(said) {
            // A holder asked only because it said it runs the upload, and
            // ranked below this node (or not named among the holders at all).
            let below = view.holders.iter().position(|h| h == holder).is_none_or(|at| at > rank);
            let began = running.contains(holder);
            match said {
                // It no longer holds the upload, and began a deploy of it
                // whose end was never heard (it restarted in it): what that
                // deploy created is not known here.
                Asked::Said(HolderState::Unknown) if began && unsettled => {
                    self.count_failover("unsettled");
                    return Verdict::Refuse(not_settled(holder, NO_LONGER_HAS));
                }
                Asked::Said(HolderState::Unknown | HolderState::HandedBack) => continue,
                Asked::Said(HolderState::Done) => {
                    uploads.discard(key);
                    self.count_failover("used_up");
                    return Verdict::Refuse("it was deployed already".into());
                }
                // A holder below that ran a deploy of it and holds it again
                // (or waits on another's run): it is not running, and this
                // node ranks above it. Left to refuse, the two would each
                // wait on the other for as long as the upload lives.
                Asked::Said(_) if below => continue,
                Asked::Said(_) => {
                    self.count_failover("held_above");
                    return Verdict::Refuse(format!(
                        "{holder} holds it; retry in {} seconds",
                        self.timing.fence.as_secs()
                    ));
                }
                Asked::Unusable(why) => {
                    self.count_failover("unusable");
                    return Verdict::Refuse(unusable(holder, &why));
                }
                Asked::Unreachable => {
                    let failing = self.health.failing_for(holder).unwrap_or_default();
                    if failing < self.timing.fence {
                        self.count_failover("waiting");
                        let wait = (self.timing.fence - failing).as_secs().max(1);
                        return Verdict::Refuse(format!(
                            "{holder}, which holds it, is unreachable; retry in {wait} seconds"
                        ));
                    }
                    // Past the fence. A holder that never took the upload is
                    // passed over: nothing of it was deployed. One that
                    // began a deploy of it whose end was never heard is not:
                    // the deploy may have created canisters that the mapping
                    // of the call does not name, and a copy deployed now
                    // would create and fund them again.
                    if began && unsettled {
                        self.count_failover("unsettled");
                        return Verdict::Refuse(not_settled(holder, CANNOT_BE_REACHED));
                    }
                }
            }
        }
        if let Some((outcome, why)) = busy {
            self.count_failover(outcome);
            return Verdict::Refuse(why);
        }
        if rank > 0 || !running.is_empty() {
            self.count_failover("served");
            tracing::info!(upload = key, rank, "deploying a copy: the holders above are gone");
        }
        Verdict::Serve
    }

    /// What `holder` says of the upload `key`, asked for at most `wait`.
    async fn ask_state(&self, holder: &str, key: &str, wait: Duration) -> Asked {
        let ask =
            axum::http::Request::get(replica_path(key, "")).body(Body::empty()).expect("a request");
        let started = tokio::time::Instant::now();
        // The head within `wait`. No head is no answer: the node is unreachable,
        // held against its health (by `send`, or here for the time running
        // out), which the fence reads.
        let response = match tokio::time::timeout(wait, self.send(holder, ask, Some(wait))).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => {
                self.health.failed(holder);
                return Asked::Unreachable;
            }
        };
        if response.status() != StatusCode::OK {
            return Asked::Unusable(format!("HTTP {}", response.status().as_u16()));
        }
        // The body within what is left. A node that sent its head answered
        // (which cleared its failures), so a body that then breaks off, runs
        // over or stalls is an answer this node cannot use, not an unreachable
        // node whose fence would run down, and restart at each try.
        let left = wait.saturating_sub(started.elapsed());
        let body = axum::body::to_bytes(response.into_body(), STATE_BODY_BYTES);
        match tokio::time::timeout(left, body).await {
            Ok(Ok(bytes)) => {
                let Ok(said) = serde_json::from_slice::<Said>(&bytes) else {
                    return Asked::Unusable("a state this node cannot read".into());
                };
                let Some(state) = HolderState::from_label(&said.state) else {
                    return Asked::Unusable("a state this node cannot read".into());
                };
                // What that node's deploys of the upload came to, and how
                // many there were, taken in before its state is acted on: its
                // own push of them may still be on its way.
                let recovered = !said.results.is_empty();
                if let Some(jobs) = self.jobs.get() {
                    jobs.adopt(said.results).await;
                }
                if let Some(store) = self.store() {
                    store.note_counts(key, said.deploys, said.spared);
                    // A node that no longer holds the upload (it restarted)
                    // and still answers with what its deploys of it came to
                    // has read its records back: each deploy writes one
                    // before it creates anything, so they are all there.
                    if state == HolderState::Unknown && recovered {
                        store.note_settled(key, holder);
                    }
                    // A hand-back learnt by asking is the hand-back its own
                    // word would have brought, had it arrived: the holder is
                    // counted gone here too.
                    if state == HolderState::HandedBack {
                        store.note(key, holder, HolderMessage::HandedBack);
                        self.ran(holder, upload_key(key));
                        self.unwatch(key, holder);
                    }
                }
                Asked::Said(state)
            }
            Ok(Err(_)) => Asked::Unusable("an answer that broke off or ran over".into()),
            Err(_) => Asked::Unusable("an answer that stalled".into()),
        }
    }

    /// Whether `runners`, the deploys of other uploads of the same session
    /// that other nodes said they run, keep this deploy from beginning: a
    /// session runs one deploy at a time across the fleet, as it does on one
    /// node, so that two deploys of one project cannot each create its
    /// canisters. Each is asked, side by side, as a pin is: it holds while
    /// its node says it runs the deploy, not past its restart or the fence.
    /// `Some` with the refusal's outcome (as counted) and reason: a deploy
    /// running anywhere first, then a node that gave no usable answer, then
    /// one that cannot be reached yet.
    async fn session_busy(
        &self,
        runners: Vec<Runner>,
        wait: Duration,
    ) -> Option<(&'static str, String)> {
        let said = join_all(runners.iter().map(|r| self.ask_state(&r.node, &r.key, wait))).await;
        let mut waiting = None;
        let mut unanswered = None;
        for (runner, said) in runners.iter().zip(said) {
            match said {
                Asked::Said(HolderState::Running) => {
                    return Some((
                        "session_elsewhere",
                        format!(
                            "a deploy of this session is running on {}; retry once it has ended",
                            runner.node
                        ),
                    ))
                }
                Asked::Said(_) => self.ran(&runner.node, &runner.key),
                Asked::Unusable(why) => {
                    unanswered.get_or_insert(("unusable", unusable(&runner.node, &why)));
                }
                Asked::Unreachable => {
                    let failing = self.health.failing_for(&runner.node).unwrap_or_default();
                    if failing < self.timing.fence && waiting.is_none() {
                        let wait = (self.timing.fence - failing).as_secs().max(1);
                        waiting = Some((
                            "waiting",
                            format!(
                                "{}, which runs a deploy of this session, is unreachable; retry \
                                 in {wait} seconds",
                                runner.node
                            ),
                        ));
                    }
                }
            }
        }
        unanswered.or(waiting)
    }

    /// Note that `node` runs the deploy of the upload `key` of `session`, as
    /// its `taken` says (again, while it runs). Kept beside any other node's
    /// run of the session: a `taken` that comes late, after its deploy ended,
    /// must not hide one that runs, and asking each sorts them out.
    pub(super) fn runs(&self, session: &str, node: &str, key: &str) {
        if node == self.own() {
            return;
        }
        let now = Instant::now();
        let mut runners = lock(&self.runners);
        runners.retain(|_, runs| {
            runs.retain(|runner| runner.until > now);
            !runs.is_empty()
        });
        let runs = runners.entry(session.to_string()).or_default();
        match runs.iter_mut().find(|runner| runner.node == node && runner.key == key) {
            Some(runner) => runner.until = now + UPLOAD_TTL,
            None => runs.push(Runner {
                node: node.to_string(),
                key: key.to_string(),
                until: now + UPLOAD_TTL,
            }),
        }
    }

    /// Forget that `node` runs the deploy of the upload `key`: it said that
    /// deploy ended, or answers that it does not run it.
    pub(super) fn ran(&self, node: &str, key: &str) {
        lock(&self.runners).retain(|_, runs| {
            runs.retain(|runner| runner.node != node || runner.key != key);
            !runs.is_empty()
        });
    }

    /// The deploys other nodes said they run for `session`, while each word
    /// holds.
    pub(super) fn runners_of(&self, session: &str) -> Vec<Runner> {
        let now = Instant::now();
        let runners = lock(&self.runners);
        let runs = runners.get(session).map(Vec::as_slice).unwrap_or_default();
        runs.iter().filter(|runner| runner.until > now).cloned().collect()
    }

    // ---- Telling the other holders ----

    fn on_taken(
        self: &Arc<Self>,
        key: &str,
        session: &str,
        holders: &[String],
        gone: &std::collections::BTreeSet<String>,
        deploys: u8,
    ) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let stop = CancellationToken::new();
        if let Some(old) = lock(&self.refreshing).insert(key.to_string(), stop.clone()) {
            old.cancel();
        }
        // When the last `taken` that any other holder took was sent: what
        // says this node can still tell them that its deploy runs. When it
        // was sent, not when its reply came: the holder counts this node
        // unreachable from when the request reached it, which is no earlier.
        let heard = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
        // The holders that could deploy the upload themselves. Not one that
        // handed it back as it stopped. Nor one ranked above this node that
        // it could not reach for the whole fence, which is how it came to
        // deploy a copy at all: a copy deploying while its home is down
        // would otherwise end every deploy it began. That one is counted
        // again the moment it takes a `taken` (below): it is back, and may
        // hold the upload still. A holder ranked below gets no such leave:
        // nothing let this node past it, and a node that cannot reach it is,
        // to it, a node that is gone.
        let rank = holders.iter().position(|h| h == self.own()).unwrap_or(0);
        let fenced_out = |at: usize, holder: &str| {
            let failing = self.health.failing_for(holder);
            at < rank && failing.is_some_and(|failing| failing >= self.timing.fence)
        };
        let others: std::collections::BTreeSet<String> = holders
            .iter()
            .enumerate()
            .filter(|(at, h)| *h != self.own() && !gone.contains(*h) && !fenced_out(*at, h))
            .map(|(_, h)| h.clone())
            .collect();
        // Kept where a hand-back that comes while the deploy runs takes its
        // holder out ([`Self::unwatch`]): a holder restarting hands its copy
        // back and is no longer one to lose, and a deploy whose last such
        // holder went that way has nobody to be cut off from.
        let watched = Arc::new(std::sync::Mutex::new(Watched { others, left: gone.clone() }));
        lock(&self.watched).insert(key.to_string(), watched.clone());
        // A node that can tell none of them is, to them, a node that is
        // gone: once it has been unreachable for the fence, a copy deploys
        // the upload. Its client leaving used to end the deploy here well
        // before that; a deploy is no longer its client's, so the node ends
        // it itself, in time for it to have ended (`STOP_GRACE`) before the
        // fence runs out. A fence of zero protects nothing, and is left be.
        let lost_after = self.timing.lost_after();
        if !lost_after.is_zero() {
            let (fleet, key, stop, heard, watched) =
                (self.clone(), key.to_string(), stop.clone(), heard.clone(), watched.clone());
            runtime.spawn(async move {
                loop {
                    // Nobody to lose, for now: the time runs from when
                    // somebody is.
                    let silent = match lock(&watched).others.is_empty() {
                        true => {
                            *lock(&heard) = tokio::time::Instant::now();
                            Duration::ZERO
                        }
                        false => lock(&heard).elapsed(),
                    };
                    if silent >= lost_after {
                        let interrupted =
                            fleet.jobs.get().map_or(0, |jobs| jobs.interrupt(upload_key(&key)));
                        tracing::warn!(
                            upload = %key,
                            silent_secs = silent.as_secs(),
                            interrupted,
                            "no other holder of the upload could be told its deploy runs here: \
                             the deploy is interrupted, before one of them begins its own"
                        );
                        return;
                    }
                    let wait = (lost_after - silent).min(fleet.timing.taken_every());
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            });
        }
        // Each holder is told on its own: one that missed it (unreachable as
        // the deploy began) is told again within seconds, not at the next
        // refresh, so that once it is back it does not deploy its copy too.
        for holder in holders.iter().filter(|h| *h != self.own()) {
            let (fleet, key, holder, stop, session) =
                (self.clone(), key.to_string(), holder.clone(), stop.clone(), session.to_string());
            let (heard, watched) = (heard.clone(), watched.clone());
            runtime.spawn(async move {
                let mut retry = TAKEN_RETRY_FIRST;
                loop {
                    // With the number of this deploy of the upload: a holder
                    // that hears it knows a deploy began, and holds the
                    // upload back until it has heard that many have ended.
                    let said = Said {
                        state: "taken".to_string(),
                        session: Some(session.clone()),
                        results: Vec::new(),
                        deploys,
                        spared: 0,
                    };
                    let request = json_request(Method::POST, &replica_path(&key, "/state"), &said);
                    let sent_at = tokio::time::Instant::now();
                    let reply = fleet.timing.taken_reply();
                    let told = tokio::select! {
                        _ = stop.cancelled() => return,
                        sent = tokio::time::timeout(reply, fleet.send(&holder, request, Some(reply))) => {
                            matches!(sent, Ok(Ok(response)) if response.status().is_success())
                        }
                    };
                    let pause = if told {
                        // A holder that takes it could deploy the upload,
                        // unless it handed it back: it is counted from here
                        // on, if it was not (it is back from beyond the
                        // fence), and counts as hearing.
                        let mut watched = lock(&watched);
                        if !watched.left.contains(&holder) {
                            watched.others.insert(holder.clone());
                            drop(watched);
                            *lock(&heard) = sent_at;
                        }
                        retry = TAKEN_RETRY_FIRST;
                        fleet.timing.taken_every()
                    } else {
                        let pause = retry.min(fleet.timing.taken_every());
                        retry = (retry * 2).min(TAKEN_RETRY_MAX);
                        pause
                    };
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(pause) => {}
                    }
                }
            });
        }
    }

    /// The deploy of `key` ended and left the upload waiting here again
    /// ([`imcp2_core::deploy::TakenUpload::keep`]): the other holders are no
    /// longer told it runs, and are told what its deploys here came to and
    /// how many there were ([`KEPT`]). Their copies stay pinned to this
    /// node, which answers `held` when they ask, and lapse [`UPLOAD_TTL`]
    /// after the last `taken`, about when the upload does here.
    ///
    /// The results go now, not only with a `done` or a hand-back that may
    /// never be said: a node that ends a deploy and then cannot be reached
    /// is, after the fence, a node whose copies are deployed. A holder with
    /// the result answers the same call with it; one without would run the
    /// deploy again, from a mapping that names nothing the first run
    /// created.
    fn on_kept(self: &Arc<Self>, key: &str, holders: &[String]) {
        if let Some(refreshing) = lock(&self.refreshing).remove(key) {
            refreshing.cancel();
        }
        lock(&self.watched).remove(key);
        self.tell_as(key, holders, KEPT);
    }

    /// `holder` handed the upload `key` back: it deploys it no more, so a
    /// deploy of it running here no longer has to be able to tell it so.
    pub(crate) fn unwatch(&self, key: &str, holder: &str) {
        if let Some(watched) = lock(&self.watched).get(upload_key(key)) {
            let mut watched = lock(watched);
            watched.others.remove(holder);
            watched.left.insert(holder.to_string());
        }
    }

    fn on_ended(self: &Arc<Self>, key: &str, holders: &[String], by_stop: bool) {
        if let Some(refreshing) = lock(&self.refreshing).remove(key) {
            refreshing.cancel();
        }
        lock(&self.watched).remove(key);
        let message = if by_stop { HolderMessage::HandedBack } else { HolderMessage::Done };
        self.tell(key, holders, message);
    }

    /// Hand back every upload with copies waiting here, as the node stops.
    /// Once: a second stop has nothing more to say. The uploads of a session
    /// whose deploy still runs here go once it has ended
    /// ([`Uploads::hand_back_waiting`], [`UploadEvents::handed_back`]).
    pub(crate) fn hand_back(self: &Arc<Self>) {
        if self.handed_back.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(uploads) = self.store() else { return };
        for (key, holders) in uploads.hand_back_waiting() {
            self.tell(&key, &holders, HolderMessage::HandedBack);
        }
    }

    /// Tell every other holder of `key` the `message`: a `taken` once (it is
    /// repeated while the deploy runs), the others again with growing pauses
    /// until each holder has taken it or [`UPLOAD_TTL`] has passed. A `done`
    /// and a `handed back` carry the results of the deploys of `key` that
    /// ran here, as they stand when the message is sent: a holder that has
    /// them answers a call for one of those deploys, where this node cannot
    /// be reached.
    fn tell(self: &Arc<Self>, key: &str, holders: &[String], message: HolderMessage) {
        let label = match message {
            HolderMessage::Taken => "taken",
            HolderMessage::Done => "done",
            HolderMessage::HandedBack => HANDED_BACK,
        };
        self.tell_as(key, holders, label);
    }

    /// [`Self::tell`], by the word that is said.
    ///
    /// A hand-back and a [`KEPT`] go under words a node from before results
    /// were handed on does not know, and refuses. Such a node is then told
    /// `done`, the word it does know that has it drop its copy: it could
    /// take neither the results nor the count, and a copy it kept it would
    /// deploy without them. The same for any word with results too large
    /// for the node (413: a node from before takes a smaller body), a `done`
    /// included. That `done` goes bare, so that it is taken.
    fn tell_as(self: &Arc<Self>, key: &str, holders: &[String], label: &'static str) {
        for holder in holders.iter().filter(|h| *h != self.own()) {
            let path = replica_path(key, "/state");
            let bare = path.clone();
            let (fleet, key) = (Arc::downgrade(self), upload_key(key).to_string());
            let say = move |label: &'static str| {
                let mut said = Said::state(label);
                if let (true, Some(fleet)) = (label != "taken", fleet.upgrade()) {
                    let jobs = fleet.jobs.get();
                    said.results = jobs.map(|jobs| jobs.results_of(&key)).unwrap_or_default();
                    if label == HANDED_BACK || label == KEPT {
                        (said.deploys, said.spared) =
                            fleet.store().map_or((0, 0), |store| store.counts_of(&key));
                    }
                }
                json_request(Method::POST, &path, &said)
            };
            let unknown: Option<Requests> = match label != "taken" {
                true => {
                    Some(Box::new(move || json_request(Method::POST, &bare, &Said::state("done"))))
                }
                false => None,
            };
            self.deliver(holder, label != "taken", move || say(label), unknown);
        }
    }

    /// Withdraw the copies of `key` on `targets`, which the upload leaves
    /// out: each is asked to drop its copy, again with growing pauses until
    /// it has or [`UPLOAD_TTL`] has passed (a pending one lapses on its own
    /// meanwhile).
    fn withdraw(self: &Arc<Self>, key: &str, targets: &[String]) {
        for target in targets {
            let path = replica_path(key, "");
            let withdrawal = move || {
                axum::http::Request::delete(path.as_str()).body(Body::empty()).expect("a request")
            };
            self.deliver(target, true, withdrawal, None);
        }
    }

    /// Send the request `request` makes to `holder`, in the background:
    /// once, or with `retry` again with growing pauses until it is taken or
    /// [`UPLOAD_TTL`] has passed. Counted for [`Self::flush`].
    ///
    /// A holder that answers that it cannot take the request (400: it is
    /// from before the word the request says; 413: the request is larger
    /// than it takes) is sent what `unknown` makes from then on, if anything.
    fn deliver(
        self: &Arc<Self>,
        holder: &str,
        retry: bool,
        request: impl Fn() -> axum::http::Request<Body> + Send + 'static,
        mut unknown: Option<Requests>,
    ) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let (fleet, holder) = (self.clone(), holder.to_string());
        fleet.sending.count.fetch_add(1, Ordering::SeqCst);
        let mut request: Requests = Box::new(request);
        runtime.spawn(async move {
            let until = Instant::now() + UPLOAD_TTL;
            let mut pause = Duration::from_secs(1);
            loop {
                let status = fleet
                    .send(&holder, request(), Some(fleet.timing.head))
                    .await
                    .ok()
                    .map(|response| response.status());
                let refused = [StatusCode::BAD_REQUEST, StatusCode::PAYLOAD_TOO_LARGE];
                if status.is_some_and(|status| refused.contains(&status)) {
                    if let Some(known) = unknown.take() {
                        tracing::warn!(
                            %holder,
                            ?status,
                            "a holder cannot take what it was told of an upload (it runs an \
                             older version): it is told to drop its copy instead"
                        );
                        request = known;
                        continue;
                    }
                }
                let delivered = status.is_some_and(|status| status.is_success());
                if delivered || !retry || Instant::now() + pause > until {
                    break;
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(MAX_RETRY_PAUSE);
            }
            if fleet.sending.count.fetch_sub(1, Ordering::SeqCst) == 1 {
                fleet.sending.idle.notify_waiters();
            }
        });
    }

    /// Wait, at most `within`, for the messages to other holders still being
    /// sent: as the node stops, so that its hand-backs go out.
    pub async fn flush(&self, within: Duration) {
        let idle = async {
            loop {
                let notified = self.sending.idle.notified();
                if self.sending.count.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        let _ = tokio::time::timeout(within, idle).await;
    }

    fn count_replica(&self, outcome: &str) {
        if let Some(metrics) = self.metrics.get() {
            metrics.replica(outcome);
        }
    }

    fn count_copies(&self, holders: usize) {
        if let Some(metrics) = self.metrics.get() {
            metrics.copies(holders);
        }
    }

    fn count_failover(&self, outcome: &str) {
        if let Some(metrics) = self.metrics.get() {
            metrics.failover(outcome);
        }
    }
}

/// A chunk on its way to a copy, holding its room in the copy's buffer.
type Chunk = Result<(Bytes, OwnedSemaphorePermit), std::io::Error>;

/// One copy's feed: its channel, the room left in its buffer, and whether
/// this node cut it off.
struct Feed {
    tx: tokio::sync::mpsc::UnboundedSender<Chunk>,
    room: Arc<Semaphore>,
    aborted: Arc<AtomicBool>,
}

/// The tap on a home's upload body.
struct Tap {
    hash: Sha256,
    feeds: Vec<Option<Feed>>,
    /// The copies cut off for falling behind.
    cut: usize,
}

impl Tap {
    /// Hash `item` and pass it on to every copy that keeps up. A copy whose
    /// buffer is full is cut off, its body ended in an error.
    fn pass(&mut self, item: &Result<Bytes, axum::Error>) {
        let bytes = match item {
            Ok(bytes) => bytes,
            Err(e) => {
                for feed in self.feeds.iter_mut().filter_map(Option::take) {
                    feed.aborted.store(true, Ordering::SeqCst);
                    let _ = feed.tx.send(Err(std::io::Error::other(e.to_string())));
                }
                return;
            }
        };
        self.hash.update(bytes);
        for slot in &mut self.feeds {
            let Some(feed) = slot else { continue };
            let room = u32::try_from(bytes.len()).ok();
            match room.and_then(|n| feed.room.clone().try_acquire_many_owned(n).ok()) {
                Some(permit) => {
                    if feed.tx.send(Ok((bytes.clone(), permit))).is_err() {
                        *slot = None;
                    }
                }
                None => {
                    feed.aborted.store(true, Ordering::SeqCst);
                    let _ = feed.tx.send(Err(std::io::Error::other("cut off: fell behind")));
                    *slot = None;
                    self.cut += 1;
                }
            }
        }
    }
}

/// A copy's task, aborted when this is dropped: when the home stops waiting
/// for the copy's answer (past the receipts' deadline, or as its own receipt
/// of the upload fails) or gives up the upload altogether, the copy's request
/// goes too, rather than live on with its stream and the fleet it holds.
struct Aborting<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Aborting<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> std::future::Future for Aborting<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// `/peer/v1/replicas/<key><rest>`.
fn replica_path(key: &str, rest: &str) -> String {
    format!("{PEER_PATH_PREFIX}replicas/{key}{rest}")
}

fn json_request<T: Serialize>(method: Method, path: &str, body: &T) -> axum::http::Request<Body> {
    axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).expect("JSON")))
        .expect("a request")
}

// ---- The copies' routes, on the peer listener ----

/// `/peer/v1/replicas/{key}`: receive a copy (`PUT`), say what this node
/// holds of it (`GET`), drop one its home left out (`DELETE`), take an
/// offer, a commit, and what a holder says.
pub(crate) fn routes(fleet: Arc<Fleet>) -> Router {
    let base = format!("{PEER_PATH_PREFIX}replicas/{{key}}");
    Router::new()
        .route(&base, put(receive_copy).get(state_of).delete(withdrawn))
        .route(&format!("{base}/offer"), post(offer))
        .route(&format!("{base}/commit"), post(commit))
        .route(&format!("{base}/state"), post(note).layer(DefaultBodyLimit::max(STATE_BODY_BYTES)))
        .with_state(fleet)
}

/// The status a refused copy answers with, as the upload route would.
fn refused(e: &ReceiveError) -> Response {
    let status = match e {
        ReceiveError::Full => StatusCode::INSUFFICIENT_STORAGE,
        ReceiveError::Stopping => StatusCode::SERVICE_UNAVAILABLE,
        ReceiveError::Busy | ReceiveError::Superseded => StatusCode::CONFLICT,
        ReceiveError::TooLarge(_) | ReceiveError::ExtractsTooLarge(_) => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        ReceiveError::NotABundle(_) | ReceiveError::PluginNotAllowed(_) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        ReceiveError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        ReceiveError::UnknownTicket | ReceiveError::Body(_) => StatusCode::BAD_REQUEST,
    };
    (status, e.to_string()).into_response()
}

async fn offer(State(fleet): State<Arc<Fleet>>, Json(offer): Json<Offer>) -> Response {
    let Some(uploads) = fleet.store() else { return StatusCode::NOT_FOUND.into_response() };
    match uploads.would_take_copy(&offer.session) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => refused(&e),
    }
}

async fn receive_copy(
    State(fleet): State<Arc<Fleet>>,
    Path(key): Path<String>,
    request: Request,
) -> Response {
    let Some(uploads) = fleet.store().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (session, holders, generation, declared) = {
        let text = |name: &str| {
            request.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
        };
        let number = |name: &str| text(name).and_then(|v| v.trim().parse::<u64>().ok());
        let declared = number(header::CONTENT_LENGTH.as_str());
        (text(SESSION_HEADER), text(HOLDERS_HEADER), number(GENERATION_HEADER), declared)
    };
    let (Some(session), Some(holders), Some(generation)) = (session, holders, generation) else {
        return (StatusCode::BAD_REQUEST, "a copy names its session, holders and generation")
            .into_response();
    };
    let holders: Vec<String> = holders.split(',').map(str::to_string).collect();
    if !holders.iter().all(|h| fleet.is_node(h)) || !holders.iter().any(|h| h == fleet.own()) {
        return (StatusCode::BAD_REQUEST, "the holders are not this fleet's").into_response();
    }
    let hash = Arc::new(Mutex::new(Sha256::new()));
    let hashing = hash.clone();
    let stream = request.into_body().into_data_stream().map(move |item| {
        if let Ok(bytes) = &item {
            lock(&hashing).update(bytes);
        }
        item.map_err(std::io::Error::other)
    });
    let reader = tokio_util::io::StreamReader::new(stream.into_stream());
    match uploads.receive_copy(&key, &session, holders, generation, declared, reader).await {
        Ok(received) => {
            let sha256 = hex::encode(std::mem::take(&mut *lock(&hash)).finalize());
            let receipt =
                Receipt { sha256, bytes: received.bytes, archive_bytes: received.archive_bytes };
            Json(receipt).into_response()
        }
        Err(e) => refused(&e),
    }
}

async fn commit(
    State(fleet): State<Arc<Fleet>>,
    Path(key): Path<String>,
    Json(commit): Json<Commit>,
) -> Response {
    let Some(uploads) = fleet.store() else { return StatusCode::NOT_FOUND.into_response() };
    if uploads.commit(&key, commit.holders) {
        StatusCode::OK.into_response()
    } else if uploads.is_stopping() {
        // Stopping: its home leaves this copy out.
        (StatusCode::SERVICE_UNAVAILABLE, "stopping").into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// What this node says of the upload `key`. Of one it is done with (`done`,
/// `handed back`) it says what it also pushes to the holders, the results of
/// the upload's deploys here and how many there were: a holder that asks may
/// act on the answer before the push has reached it, and would otherwise
/// deploy a handed-back copy without the result it needs to know of.
async fn state_of(State(fleet): State<Arc<Fleet>>, Path(key): Path<String>) -> Response {
    let state = fleet.store().map_or(HolderState::Unknown, |uploads| uploads.state_of(&key));
    let mut said = Said::state(state.label());
    // Of one that waits here too: a deploy of it may have ended and left it.
    // And of one this node no longer holds: a node that restarted in a
    // deploy has what the deploy came to in its records, and nothing else.
    let ended =
        [HolderState::Done, HolderState::HandedBack, HolderState::Held, HolderState::Unknown];
    if ended.contains(&state) {
        let jobs = fleet.jobs.get();
        said.results = jobs.map(|jobs| jobs.results_of(upload_key(&key))).unwrap_or_default();
        (said.deploys, said.spared) = fleet.store().map_or((0, 0), |store| store.counts_of(&key));
    }
    Json(said).into_response()
}

/// The home of the copy `key` left it out of the upload: it goes, if it is
/// that home's. Answered the same whether or not there was such a copy, so
/// a withdrawal sent again is not sent forever.
async fn withdrawn(
    State(fleet): State<Arc<Fleet>>,
    Path(key): Path<String>,
    Extension(from): Extension<PeerIdentity>,
) -> Response {
    let Some(uploads) = fleet.store() else { return StatusCode::NOT_FOUND.into_response() };
    if uploads.abandon(&key, &from.name) {
        tracing::info!(upload = %key, home = %from.name, "a copy left out of its upload dropped");
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn note(
    State(fleet): State<Arc<Fleet>>,
    Path(key): Path<String>,
    Extension(from): Extension<PeerIdentity>,
    Json(said): Json<Said>,
) -> Response {
    let Some(uploads) = fleet.store() else { return StatusCode::NOT_FOUND.into_response() };
    // `None` for a [`KEPT`]: the upload waits at the sender again, and the
    // copy here stays as it is.
    let message = match said.state.as_str() {
        "taken" => Some(HolderMessage::Taken),
        "done" => Some(HolderMessage::Done),
        HANDED_BACK | HANDED_BACK_BARE => Some(HolderMessage::HandedBack),
        KEPT => None,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    match (&message, said.session.as_deref()) {
        (Some(HolderMessage::Taken), Some(session)) => {
            fleet.runs(session, &from.name, upload_key(&key))
        }
        (Some(HolderMessage::Taken), None) => {}
        (Some(HolderMessage::Done | HolderMessage::HandedBack), _) => {
            fleet.ran(&from.name, upload_key(&key));
        }
        // A `kept` leaves what is known of who runs the upload as it is.
        // Each message is sent, and sent again, on its own, so one deploy's
        // `kept` can come after the `taken` of the next deploy of the same
        // upload, and would then hide a deploy that runs. A node that no
        // longer runs it says so when it is asked.
        (None, _) => {}
    }
    // What the deploys of the upload came to on the node that ran them,
    // taken in before a handed-back copy here may be deployed, and as soon
    // as a deploy has ended there: a call for one of those deploys is then
    // answered with its result, and begins nothing.
    let ended = !matches!(message, Some(HolderMessage::Taken));
    if let (true, Some(jobs)) = (ended, fleet.jobs.get()) {
        let adopted = jobs.adopt(said.results).await;
        if adopted > 0 {
            tracing::info!(
                upload = %key,
                from = %from.name,
                adopted,
                "took in the results of an upload's deploys on another node"
            );
        }
    }
    if !matches!(message, Some(HolderMessage::Taken | HolderMessage::Done)) {
        uploads.note_counts(&key, said.deploys, said.spared);
    }
    if matches!(message, Some(HolderMessage::HandedBack)) {
        // A deploy of it running here has one holder fewer to lose.
        fleet.unwatch(&key, &from.name);
    }
    if let Some(message) = message {
        uploads.note(&key, &from.name, message);
    }
    if matches!(message, Some(HolderMessage::Taken)) {
        uploads.note_begun(&key, &from.name, said.deploys);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The holders an upload id names before its random part.
pub(crate) fn holders_of(upload_id: &str) -> Vec<&str> {
    let mut names: Vec<&str> = upload_id.trim().split('.').collect();
    names.pop();
    names
}
