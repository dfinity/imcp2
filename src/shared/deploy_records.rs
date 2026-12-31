//! Deploys shared between the nodes through the session canister: the
//! canister as the store `imcp2_core::deploy::Jobs` shares its deploys
//! through (`docs/scoping-shared-deploys.md` §7.10).
//!
//! Four kinds of record go there, each a sealed blob under a key that is a
//! digest, so the canister learns nothing of a session, a principal or a
//! bundle from either:
//!
//! | Kind | Named by | Holds |
//! |---|---|---|
//! | job | the job's key | the job's record, as nodes hand it to each other |
//! | asked | what was asked, whoever asked | the job's key |
//! | lease | the session | the key of the job whose deploy holds it |
//! | used up | the upload | the key of the job whose deploy used it up, by succeeding |
//!
//! Each is sealed under the deployment keyring for [`Purpose::DeployRecord`]
//! and bound to its own canister key, so a record cannot be read back under
//! another key, and one that opens is one a node of this deployment stored.
//!
//! **What decides and what hints.** A claim is one `put_deploy_records` call,
//! agreed by consensus: the job's record and the session's lease are stored
//! where there is none, together or not at all, and a put in conflict is
//! answered with the record in its way. That alone begins a deploy. A lookup
//! is a query, one replica's word: a record it returns is checked under the
//! keyring, so it was stored once, though a replica may hold an older state
//! of it or withhold it. That is enough to answer a call with a result (a
//! result does not change) or to say where a deploy runs, and never to begin
//! one. Where a node would act on a lookup alone (end a deploy for every
//! node, say that an upload is gone, take a result as its own) it reads by
//! consensus first ([`Shared::read`]): the same lookup as an update call.
//!
//! **How old a record is** is the canister's to say, by its own clock: the
//! time of the answer less the time the record was last written. A deploy
//! that runs has its record written with each renewal of its lease, so one
//! that has not been for as long as a lease stands has ended unsaid
//! (`imcp2_core::deploy::Began::Stalled`). Neither time is under the seal, so
//! a replica can misstate them: a deploy then reads as stalled that runs, or
//! the reverse, in one answer to one call, and nothing begins by either.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use candid::Principal;
use imcp2_core::deploy::{
    Claimed, FoundRecord, FoundRecords, Lease, LeaseOp, NotPublished, ShareTiming, Shared,
    SharedRecord, StoredRecord, Takeover, SHARED_RECORD_BYTES, USED_UP_FOR,
};
use imcp2_session_api::{
    DeployPut, DeployPutMode, DeployRecord, PutDeployRecordsErrorCase, PutDeployRecordsOk,
    DEPLOY_KEY_LEN, MAX_DEPLOY_SEALED_LEN, MAX_DEPLOY_TTL,
};
use sha2::{Digest, Sha256};

use super::backend::{CallError, ReadMode};
use super::metrics::CallMode;
use super::seal::{Nonce, Purpose};
use super::sessions::SharedSessions;
use super::sync::Heard;

/// Domain separation of a deploy record's canister key.
const KEY_LABEL: &[u8] = b"imcp2/deploy-record/v1\0";

/// What an envelope adds to its plaintext: the header, the nonce and the tag.
const ENVELOPE_OVERHEAD: usize = 3 + 24 + 16;

// The largest record the deploy tools share fits one sealed blob.
const _: () = assert!(SHARED_RECORD_BYTES + ENVELOPE_OVERHEAD <= MAX_DEPLOY_SEALED_LEN);

/// How long a claim is tried for while the canister gives no definite answer,
/// before the deploy is refused: the call that asked has about half a minute
/// in all.
const CLAIM_WINDOW: Duration = Duration::from_secs(12);
const CLAIM_FIRST_PAUSE: Duration = Duration::from_secs(1);
const CLAIM_MAX_PAUSE: Duration = Duration::from_secs(4);

/// How much sooner than the record it names a pointer may lapse before it is
/// stored again. More than a deploy lasts unless it is given longer than the
/// default: the pointer of a deploy that ran its course is stored once, with
/// its claim, and costs no write after that.
const POINTER_SLACK: Duration = Duration::from_secs(45 * 60);

/// What a record is: part of its key, so that no two kinds share one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Job,
    Asked,
    Lease,
    /// The word that a deploy used an upload up, under the upload's key.
    UsedUp,
}

impl Kind {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Job => b"job",
            Self::Asked => b"asked",
            Self::Lease => b"lease",
            Self::UsedUp => b"used-up",
        }
    }
}

/// The canister key of the `kind` record that `name` names:
/// `SHA-256("imcp2/deploy-record/v1\0" ‖ kind ‖ "\0" ‖ name)`. Unkeyed, as a
/// session's record key is: what is hashed is a digest already (a job's key,
/// what was asked) or a session id, each of which nobody can guess.
pub(crate) fn record_key(kind: Kind, name: &str) -> [u8; DEPLOY_KEY_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(KEY_LABEL);
    hasher.update(kind.label());
    hasher.update(b"\0");
    hasher.update(name.as_bytes());
    hasher.finalize().into()
}

/// What came of releasing a job's record in a call that asked that no
/// pointer stand under what was asked ([`DeployShare::release_job`]).
enum Freed {
    /// The call was applied: the record is gone, where it was this claim's.
    Yes,
    /// A pointer stands, and nothing was released: this claim's `own`,
    /// stored again since it was released, or another claim's.
    PointerStands { own: bool },
}

/// The session canister as where a node shares its deploys.
pub(crate) struct DeployShare {
    shared: SharedSessions,
    /// This node's name among the others.
    node: String,
    timing: ShareTiming,
}

impl SharedSessions {
    /// Where the node `node` shares its deploys with the others of this
    /// deployment: this session canister. For
    /// `imcp2_core::deploy::Jobs::shared_through`.
    pub fn deploy_share(&self, node: &str) -> Arc<dyn Shared> {
        self.deploy_share_timed(node, ShareTiming::default())
    }

    /// [`Self::deploy_share`], working by `timing`: tests shorten it.
    pub(crate) fn deploy_share_timed(&self, node: &str, timing: ShareTiming) -> Arc<dyn Shared> {
        // From here on the status read says so if the canister has no such
        // methods (`Inner::lacks_deploy_records`).
        self.inner().deploys_shared.store(true, std::sync::atomic::Ordering::Relaxed);
        Arc::new(DeployShare { shared: self.clone(), node: node.to_string(), timing })
    }
}

/// A put that got no usable answer.
#[derive(Debug)]
enum PutFailed {
    /// The canister refused the call: at a cap, an argument it does not
    /// take, or this node's identity.
    Refused(String),
    /// No answer.
    Unanswered(&'static str),
    /// Nothing could be sealed: no verified key, or a refused identity.
    Unsealable,
}

impl std::fmt::Display for PutFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "the session canister refused the record: {why}"),
            Self::Unanswered(why) => write!(f, "the session canister did not answer ({why})"),
            Self::Unsealable => f.write_str("this node has no key to seal a record under now"),
        }
    }
}

impl DeployShare {
    fn own(&self, record: &DeployRecord) -> bool {
        record.owner == self.principal()
    }

    fn principal(&self) -> Principal {
        self.shared.inner().backend.caller()
    }

    /// `plaintext` sealed for the record under `key`.
    fn seal(&self, key: &[u8; DEPLOY_KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>, PutFailed> {
        self.shared
            .seal(Purpose::DeployRecord, key, plaintext, Nonce::Random)
            .map_err(|_| PutFailed::Unsealable)
    }

    /// What the record `stored` under `key` holds, if it opens here.
    fn open(&self, key: &[u8; DEPLOY_KEY_LEN], stored: &DeployRecord) -> Option<Vec<u8>> {
        let opened = self.shared.inner().open(Purpose::DeployRecord, key, &stored.sealed).ok()?;
        Some(opened.plaintext.to_vec())
    }

    /// One put: for `ttl`, clamped to what the canister keeps.
    fn put(
        &self,
        kind: Kind,
        name: &str,
        mode: DeployPutMode,
        rev: u64,
        ttl: Duration,
        plaintext: &[u8],
    ) -> Result<DeployPut, PutFailed> {
        let key = record_key(kind, name);
        Ok(DeployPut {
            key: key.to_vec(),
            mode,
            rev,
            ttl_secs: ttl.as_secs().clamp(1, MAX_DEPLOY_TTL),
            sealed: self.seal(&key, plaintext)?,
        })
    }

    /// A release of the record of `kind` that `name` names, as this node
    /// numbered it `rev`: the canister removes that very state of it, and
    /// leaves whatever else stands under the key.
    fn release(kind: Kind, name: &str, rev: u64) -> DeployPut {
        DeployPut {
            key: record_key(kind, name).to_vec(),
            mode: DeployPutMode::Release,
            rev,
            ttl_secs: 0,
            sealed: Vec::new(),
        }
    }

    /// A put that stores nothing, and keeps its call from being applied
    /// while there is a record of `kind` that `name` names.
    fn absent(kind: Kind, name: &str) -> DeployPut {
        DeployPut {
            key: record_key(kind, name).to_vec(),
            mode: DeployPutMode::Absent,
            rev: 0,
            ttl_secs: 0,
            sealed: Vec::new(),
        }
    }

    /// One `put_deploy_records` call.
    async fn send(&self, puts: Vec<DeployPut>) -> Result<PutDeployRecordsOk, PutFailed> {
        let inner = self.shared.inner();
        let result = inner.backend.put_deploy_records(&inner.metrics, puts).await;
        let refuses = |err: &imcp2_session_api::PutDeployRecordsError| {
            err.is(PutDeployRecordsErrorCase::Unauthorized)
        };
        inner.heard(CallMode::Update, Heard::of(&result, refuses));
        match result {
            Ok(Ok(ok)) => Ok(ok),
            Ok(Err(err)) => Err(PutFailed::Refused(err.err_str)),
            Err(CallError::Reject(_)) => Err(PutFailed::Unanswered("reject")),
            Err(err) => Err(PutFailed::Unanswered(err.label())),
        }
    }

    /// [`Self::send`], sent again while the canister gives no definite
    /// answer, for [`CLAIM_WINDOW`]: the same puts, which the canister takes
    /// for a retry if the first did land (the same owner, revision and
    /// bytes).
    async fn send_retrying(&self, puts: Vec<DeployPut>) -> Result<PutDeployRecordsOk, PutFailed> {
        let pacer = &self.shared.inner().pacer;
        let deadline = pacer.elapsed().saturating_add(CLAIM_WINDOW);
        let mut pause = CLAIM_FIRST_PAUSE;
        loop {
            let remaining = deadline.saturating_sub(pacer.elapsed());
            let sent = tokio::time::timeout(remaining, self.send(puts.clone())).await;
            let failed = match sent {
                Ok(Ok(ok)) => return Ok(ok),
                Ok(Err(refused @ (PutFailed::Refused(_) | PutFailed::Unsealable))) => {
                    return Err(refused)
                }
                Ok(Err(unanswered)) => unanswered,
                Err(_) => PutFailed::Unanswered("timeout"),
            };
            let next = pacer.elapsed().saturating_add(pause);
            if next >= deadline {
                return Err(failed);
            }
            pacer.sleep_until(next).await;
            pause = pause.saturating_mul(2).min(CLAIM_MAX_PAUSE);
        }
    }

    /// The records under `keys`, each as one replica has it, and that
    /// replica's time in nanoseconds.
    async fn read(&self, keys: Vec<[u8; DEPLOY_KEY_LEN]>) -> (Vec<Option<DeployRecord>>, u64) {
        let inner = self.shared.inner();
        let wanted = keys.iter().map(|key| key.to_vec()).collect();
        let read = inner.backend.get_deploy_records(&inner.metrics, wanted, ReadMode::Query).await;
        match read {
            // Each under the key it was asked for: a record a replica puts in
            // another's place does not open, bound as it is to its own key.
            Ok(Ok(ok)) if ok.items.len() == keys.len() => (ok.items, ok.now_ns),
            _ => (vec![None; keys.len()], 0),
        }
    }

    /// The job record under `key` as the canister held it at `now_ns`.
    fn found(
        &self,
        key: &[u8; DEPLOY_KEY_LEN],
        stored: Option<&DeployRecord>,
        now_ns: u64,
    ) -> FoundRecord {
        let stored = stored?;
        Some(StoredRecord {
            bytes: self.open(key, stored)?,
            own: self.own(stored),
            age: age_of(stored, now_ns),
            rev: stored.rev,
        })
    }
}

impl DeployShare {
    /// The records under `keys` as all of the canister holds them, and its
    /// time in nanoseconds.
    async fn read_agreed(
        &self,
        keys: &[[u8; DEPLOY_KEY_LEN]],
    ) -> Result<(Vec<Option<DeployRecord>>, u64), String> {
        let inner = self.shared.inner();
        let wanted = keys.iter().map(|key| key.to_vec()).collect();
        let read =
            inner.backend.get_deploy_records(&inner.metrics, wanted, ReadMode::Replicated).await;
        match read {
            Ok(Ok(ok)) if ok.items.len() == keys.len() => Ok((ok.items, ok.now_ns)),
            Ok(Ok(_)) => Err("the canister answered for another number of records".into()),
            Ok(Err(err)) => Err(err.err_str),
            Err(err) => Err(err.label().to_string()),
        }
    }

    /// The pointer `kept` under what `record` asked, which a `Keep` left as
    /// it stood, if it is this node's own and is to be stored again, to
    /// `record`'s job:
    /// - one that no node can read any more (sealed under a key retired
    ///   since) finds nothing by what was asked for as long as it stands;
    /// - one that names this job and would lapse long before the job's
    ///   record does (`lasts_until`): the record of a deploy recovered long
    ///   after it began is kept a day from then, the pointer from the claim;
    /// - one that names this job under a number earlier than the claim the
    ///   job holds now (`claimed_at`): a claim of the job that was given up
    ///   left it, and that claim's withdrawal, should it still land, takes
    ///   the pointer by that number.
    ///
    /// A pointer that reads and names another job is another deploy's, and
    /// another node's is not this node's to store.
    fn stale_pointer<'a>(
        &self,
        record: &SharedRecord,
        kept: Option<&'a DeployRecord>,
        lasts_until: u64,
        claimed_at: Option<u64>,
    ) -> Option<&'a DeployRecord> {
        let pointer_key = record_key(Kind::Asked, &record.asked);
        let stored = kept.filter(|stored| self.own(stored))?;
        let stale = match self.open(&pointer_key, stored) {
            None => true,
            Some(names) => {
                names == record.key.as_bytes()
                    && (stored.expires_at.saturating_add(POINTER_SLACK.as_secs()) < lasts_until
                        || claimed_at.is_some_and(|claimed_at| stored.rev < claimed_at))
            }
        };
        stale.then_some(stored)
    }

    /// Release this node's record under `kind` and `name` where it stands
    /// under one of `revs`, the numbers a job gave its record, with `also`
    /// in the same call. A release removes only the state it names, so one
    /// call cannot say "any of these": the last of them is named first,
    /// and where the record stands under an earlier one (the job's last
    /// publish did not land, or a pointer was stored by the claim and the
    /// record published since), the answer shows it, and a second call
    /// names that one.
    async fn release_within(
        &self,
        kind: Kind,
        name: &str,
        revs: &std::ops::RangeInclusive<u64>,
        also: Option<DeployPut>,
    ) -> Result<(), String> {
        let mut puts = vec![Self::release(kind, name, *revs.end())];
        puts.extend(also);
        let ok = self.send(puts).await.map_err(|e| e.to_string())?;
        let earlier = ok
            .outcomes
            .first()
            .and_then(|outcome| outcome.existing.as_ref())
            .filter(|stored| self.own(stored))
            .map(|stored| stored.rev)
            .filter(|rev| rev != revs.end() && revs.contains(rev));
        if let Some(rev) = earlier {
            self.send(vec![Self::release(kind, name, rev)]).await.map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Release this node's record of the job `key` where it stands under
    /// one of `revs`, and `lease` with it. With `unless_pointed`, in a call
    /// that is applied only while no pointer stands under `asked`: decided
    /// by the canister in the one step, so that no pointer of this claim's
    /// is left standing over a job that is gone.
    async fn release_job(
        &self,
        key: &str,
        asked: &str,
        revs: &std::ops::RangeInclusive<u64>,
        lease: Option<DeployPut>,
        unless_pointed: bool,
    ) -> Result<Freed, String> {
        // The last number first, then the one the answer shows, as for any
        // record ([`Self::release_within`]).
        let mut rev = *revs.end();
        for _ in 0..2 {
            let mut puts = vec![Self::release(Kind::Job, key, rev)];
            puts.extend(lease.clone());
            if unless_pointed {
                puts.push(Self::absent(Kind::Asked, asked));
            }
            let ok = self.send(puts).await.map_err(|e| e.to_string())?;
            if !ok.applied {
                // Only the check stands in a call's way: a release never
                // does. Whose pointer it found says what is to be done.
                let own = ok
                    .outcomes
                    .last()
                    .and_then(|outcome| outcome.existing.as_ref())
                    .is_some_and(|stored| self.own(stored) && revs.contains(&stored.rev));
                return Ok(Freed::PointerStands { own });
            }
            let earlier = ok
                .outcomes
                .first()
                .and_then(|outcome| outcome.existing.as_ref())
                .filter(|stored| self.own(stored))
                .map(|stored| stored.rev)
                .filter(|found| *found != rev && revs.contains(found));
            match earlier {
                Some(found) => rev = found,
                None => return Ok(Freed::Yes),
            }
        }
        Ok(Freed::Yes)
    }

    /// Store the pointer under what `record` asked again, to `record`'s job
    /// and for as long as its record: over `stored`, one of this node's own
    /// ([`Self::stale_pointer`]). Numbered no lower than it was: an update
    /// never goes back.
    async fn repoint(&self, record: &SharedRecord, stored: &DeployRecord) -> Result<(), PutFailed> {
        let rev = record.rev.max(stored.rev);
        let again = self.put(
            Kind::Asked,
            &record.asked,
            DeployPutMode::Update,
            rev,
            record.ttl,
            record.key.as_bytes(),
        )?;
        self.send(vec![again]).await.map(|_| ())
    }

    /// A record that all of the canister holds under `key`. One that cannot
    /// be read here (sealed under a key this node no longer has, or another
    /// keyring's) is given with no bytes: it is on record all the same, and
    /// says that a deploy began.
    fn agreed(
        &self,
        key: &[u8; DEPLOY_KEY_LEN],
        stored: &DeployRecord,
        now_ns: u64,
    ) -> StoredRecord {
        StoredRecord {
            bytes: self.open(key, stored).unwrap_or_default(),
            own: self.own(stored),
            age: age_of(stored, now_ns),
            rev: stored.rev,
        }
    }
}

/// How long ago `stored` was last written, by the canister's clock: its time
/// (`now_ns`) less the record's. Nothing for a record written after that
/// time (a replica behind the one that stored it).
fn age_of(stored: &DeployRecord, now_ns: u64) -> Duration {
    Duration::from_secs((now_ns / 1_000_000_000).saturating_sub(stored.updated_at))
}

#[async_trait]
impl Shared for DeployShare {
    fn node(&self) -> String {
        self.node.clone()
    }

    fn lease_ref(&self, session: &str) -> String {
        hex::encode(record_key(Kind::Lease, session))
    }

    fn timing(&self) -> ShareTiming {
        self.timing
    }

    async fn claim(&self, record: &SharedRecord, lease: &Lease, takeover: Takeover) -> Claimed {
        use DeployPutMode::{Create, Keep, Update};
        let mode = |own: bool| if own { Update } else { Create };
        let (job, leased) =
            (record_key(Kind::Job, &record.key), record_key(Kind::Lease, &lease.session));
        let puts = (|| {
            let mut puts = vec![
                self.put(
                    Kind::Job,
                    &record.key,
                    mode(takeover.job),
                    record.rev,
                    record.ttl,
                    &record.bytes,
                )?,
                self.put(
                    Kind::Asked,
                    &record.asked,
                    Keep,
                    record.rev,
                    record.ttl,
                    record.key.as_bytes(),
                )?,
                self.put(
                    Kind::Lease,
                    &lease.session,
                    mode(takeover.lease),
                    lease.rev,
                    lease.ttl,
                    lease.job.as_bytes(),
                )?,
            ];
            // None of the three is stored while a deploy has used the upload
            // up: decided by the canister in the one step, so that no claim
            // is taken beside that word, whichever node stored it and
            // whatever this one has heard.
            puts.extend(record.upload.as_deref().map(|upload| Self::absent(Kind::UsedUp, upload)));
            Ok::<_, PutFailed>(puts)
        })();
        let answered = match puts {
            Ok(puts) => self.send_retrying(puts).await,
            Err(failed) => Err(failed),
        };
        let ok = match answered {
            Ok(ok) => ok,
            Err(failed) => return Claimed::Unavailable(failed.to_string()),
        };
        if ok.applied {
            // The pointer was left as it stood (`Keep`). One of this node's
            // own that names this very job under an earlier number is what
            // a claim of the job that was given up left, and that claim's
            // withdrawal names it by that number: it would take the pointer
            // from under this claim's deploy, whenever it lands. So the
            // pointer is stored again, under this claim's number. Tried
            // once here: each renewal looks again.
            let kept = ok.outcomes.get(1).and_then(|outcome| outcome.existing.as_ref());
            let lasts_until = (ok.now_ns / 1_000_000_000).saturating_add(record.ttl.as_secs());
            if let Some(stored) = self.stale_pointer(record, kept, lasts_until, Some(record.rev)) {
                if let Err(e) = self.repoint(record, stored).await {
                    tracing::warn!(%e, "a deploy's pointer could not be stored again");
                }
            }
            return Claimed::Ours;
        }
        // The job's record first: a deploy that began is said before a
        // session that is busy, since it may be the very deploy that holds
        // the lease.
        let in_the_way = |at: usize| ok.outcomes.get(at).filter(|o| o.conflict)?.existing.as_ref();
        if let Some(stored) = in_the_way(0) {
            // One that does not open here (another keyring, a retired key)
            // still says that the deploy began.
            let record = self.open(&job, stored).unwrap_or_default();
            let (own, age) = (self.own(stored), age_of(stored, ok.now_ns));
            return Claimed::Began { record, own, age, rev: stored.rev };
        }
        // Then that the upload is used up, which is said of it whatever
        // the session's lease says: there is nothing left to wait for.
        if in_the_way(3).is_some() {
            return Claimed::UsedUp;
        }
        if let Some(stored) = in_the_way(2) {
            let job = self.open(&leased, stored).and_then(|key| String::from_utf8(key).ok());
            return Claimed::SessionBusy { job, own: self.own(stored) };
        }
        Claimed::Unavailable(
            "the session canister left the claim unapplied and named no record".into(),
        )
    }

    async fn publish(&self, record: &SharedRecord, lease: LeaseOp) -> Result<(), NotPublished> {
        // No answer, or the canister's refusal of the call itself (its cap,
        // this node's identity): neither says whose the records are.
        let unanswered = |failed: PutFailed| NotPublished::Unanswered(failed.to_string());
        use DeployPutMode::{Keep, Update};
        let mut puts = vec![
            self.put(Kind::Job, &record.key, Update, record.rev, record.ttl, &record.bytes),
            // Stored again where a snapshot load dropped it; left alone
            // otherwise.
            self.put(
                Kind::Asked,
                &record.asked,
                Keep,
                record.rev,
                record.ttl,
                record.key.as_bytes(),
            ),
        ];
        match &lease {
            LeaseOp::Keep => {}
            LeaseOp::Renew(lease) => puts.push(self.put(
                Kind::Lease,
                &lease.session,
                Update,
                lease.rev,
                lease.ttl,
                lease.job.as_bytes(),
            )),
            // Never a conflict: a lease that is not the one named (another
            // node's by now, or this node's for a later deploy) is left, and
            // the record is stored all the same.
            LeaseOp::Release { session, rev } => {
                puts.push(Ok(Self::release(Kind::Lease, session, *rev)))
            }
            // The same, of a lease named by its key ([`Self::lease_ref`]).
            // What names no key of this canister's is no lease of it.
            LeaseOp::ReleaseRef { lease, rev } => {
                let key = hex::decode(lease).ok().filter(|key| key.len() == DEPLOY_KEY_LEN);
                puts.extend(key.map(|key| {
                    Ok(DeployPut {
                        key,
                        mode: DeployPutMode::Release,
                        rev: *rev,
                        ttl_secs: 0,
                        sealed: Vec::new(),
                    })
                }));
            }
        }
        // The word that the upload is used up goes with the result that
        // says so, in the one step: stored where there is none, by whichever
        // node says it first, and left as it is from then on. It names the
        // job, for whoever reads the canister by hand.
        if let (true, Some(upload)) = (record.used_up, &record.upload) {
            puts.push(self.put(
                Kind::UsedUp,
                upload,
                Keep,
                record.rev,
                USED_UP_FOR,
                record.key.as_bytes(),
            ));
        }
        let puts = puts.into_iter().collect::<Result<Vec<_>, _>>().map_err(unanswered)?;
        let ok = self.send(puts).await.map_err(unanswered)?;
        if !ok.applied {
            // Answered, and not applied: the record is another node's, a
            // newer state of this node's stands, or a lease to renew is no
            // longer this claim's.
            return Err(NotPublished::Refused(
                "a record stood in the way: another node's, or a newer one".into(),
            ));
        }
        // The pointer was left as it stood (`Keep`). What that leaves wrong
        // for a pointer of this node's own is put right here
        // ([`Self::stale_pointer`]). A pointer that reads and names another
        // job is left, and so is another node's.
        let claimed_at = match &lease {
            LeaseOp::Renew(lease) => Some(lease.rev),
            LeaseOp::Release { rev, .. } | LeaseOp::ReleaseRef { rev, .. } => Some(*rev),
            LeaseOp::Keep => None,
        };
        let kept = ok.outcomes.get(1).and_then(|outcome| outcome.existing.as_ref());
        let lasts_until = (ok.now_ns / 1_000_000_000).saturating_add(record.ttl.as_secs());
        if let Some(stored) = self.stale_pointer(record, kept, lasts_until, claimed_at) {
            if let Err(e) = self.repoint(record, stored).await {
                tracing::warn!(%e, "a deploy's pointer could not be stored again");
                // A renewal has done what it is for, and the next one looks
                // again. Any other publish may be the job's last: said to
                // be unanswered, it is made again, and the pointer with it.
                if !matches!(lease, LeaseOp::Renew(_)) {
                    return Err(unanswered(e));
                }
            }
        }
        Ok(())
    }

    async fn release_lease(&self, lease: &str, rev: u64) -> Result<(), String> {
        // What names no key of this canister's is no lease of it.
        let Some(key) = hex::decode(lease).ok().filter(|key| key.len() == DEPLOY_KEY_LEN) else {
            return Ok(());
        };
        let put =
            DeployPut { key, mode: DeployPutMode::Release, rev, ttl_secs: 0, sealed: Vec::new() };
        self.send(vec![put]).await.map(|_| ()).map_err(|e| e.to_string())
    }

    async fn withdraw(
        &self,
        key: &str,
        asked: &str,
        revs: std::ops::RangeInclusive<u64>,
        lease: Option<(&str, u64)>,
    ) -> Result<(), String> {
        // The pointer first, and the job and its lease in a call that is
        // applied only while no pointer stands under what was asked. While
        // the job's record stands no other node can claim the job, so none
        // comes to run a deploy under a pointer of this claim's: a node
        // that did would find its deploy by a pointer it does not own, and
        // cannot store again, should this node take it later or its sealing
        // key be retired.
        //
        // The claim being withdrawn can land once more between the two
        // calls (it was sent again while it got no answer, and a call lives
        // for minutes), and store the pointer anew beside the job. The
        // second call then finds it, the job stays, and this goes round
        // again. A pointer another claim stored is none of this one's: the
        // job goes all the same, and nothing of this claim can come to
        // stand beside that pointer without its job.
        let lease = lease.map(|(session, rev)| Self::release(Kind::Lease, session, rev));
        for _ in 0..3 {
            self.release_within(Kind::Asked, asked, &revs, None).await?;
            match self.release_job(key, asked, &revs, lease.clone(), true).await? {
                Freed::Yes => return Ok(()),
                Freed::PointerStands { own: true } => continue,
                Freed::PointerStands { own: false } => {
                    self.release_job(key, asked, &revs, lease, false).await?;
                    return Ok(());
                }
            }
        }
        // Left to the next pass of the withdrawal.
        Ok(())
    }

    async fn read(&self, key: &str, asked: Option<&str>) -> Result<FoundRecords, String> {
        let job_key = record_key(Kind::Job, key);
        let mut keys = vec![job_key];
        keys.extend(asked.map(|asked| record_key(Kind::Asked, asked)));
        let (read, now_ns) = self.read_agreed(&keys).await?;
        let job = read
            .first()
            .and_then(Option::as_ref)
            .map(|stored| self.agreed(&job_key, stored, now_ns));
        if job.is_some() || asked.is_none() {
            return Ok(FoundRecords { job, ..Default::default() });
        }
        let Some(pointer) = read.get(1).and_then(Option::as_ref) else {
            return Ok(FoundRecords::default());
        };
        // A pointer that is there and cannot be read here names a job this
        // node cannot look up: that is not knowing, not there being none.
        let pointed = self
            .open(&keys[1], pointer)
            .and_then(|key| String::from_utf8(key).ok())
            .ok_or("a pointer to a deploy is on record and cannot be read here")?;
        if pointed == key {
            return Ok(FoundRecords::default());
        }
        let their_key = record_key(Kind::Job, &pointed);
        let (read, now_ns) = self.read_agreed(&[their_key]).await?;
        let theirs = read.first().and_then(Option::as_ref);
        Ok(FoundRecords {
            asked: theirs.map(|stored| self.agreed(&their_key, stored, now_ns)),
            ..Default::default()
        })
    }

    async fn find(&self, key: &str, asked: Option<&str>, upload: Option<&str>) -> FoundRecords {
        let job_key = record_key(Kind::Job, key);
        let mut keys = vec![job_key];
        keys.extend(asked.map(|asked| record_key(Kind::Asked, asked)));
        // The word that the upload is used up, in the same read: last, so
        // that the pointer keeps its place.
        let word = upload.map(|upload| record_key(Kind::UsedUp, upload));
        keys.extend(word);
        let (read, now_ns) = self.read(keys.clone()).await;
        // One that opens is the nodes' own: a replica can withhold it, and
        // cannot make one up.
        let used_up = word.is_some_and(|word| {
            read.last()
                .and_then(Option::as_ref)
                .is_some_and(|stored| self.open(&word, stored).is_some())
        });
        let job = self.found(&job_key, read.first().and_then(Option::as_ref), now_ns);
        if job.is_some() || asked.is_none() {
            return FoundRecords { job, asked: None, used_up };
        }
        // What was asked points to a job, under whatever session it began.
        let pointed = read
            .get(1)
            .and_then(Option::as_ref)
            .and_then(|stored| self.open(&keys[1], stored))
            .and_then(|key| String::from_utf8(key).ok());
        let Some(pointed) = pointed.filter(|pointed| pointed != key) else {
            return FoundRecords { used_up, ..Default::default() };
        };
        let their_key = record_key(Kind::Job, &pointed);
        let (read, now_ns) = self.read(vec![their_key]).await;
        FoundRecords {
            job: None,
            asked: self.found(&their_key, read.first().and_then(Option::as_ref), now_ns),
            used_up,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::backend::method;
    use super::super::keys::SealingKeys;
    use super::super::memory_canister::QueryReply;
    use super::super::test_support::{ClusterSpec, TestCluster};
    use super::*;

    const HOUR: Duration = Duration::from_secs(3_600);

    fn record(job: &str, rev: u64, bytes: &[u8]) -> SharedRecord {
        SharedRecord {
            key: job.to_string(),
            asked: format!("asked for {job}"),
            rev,
            ttl: HOUR,
            bytes: bytes.to_vec(),
            upload: None,
            used_up: false,
        }
    }

    fn lease(session: &str, job: &str, rev: u64) -> Lease {
        Lease {
            session: session.to_string(),
            job: job.to_string(),
            rev,
            ttl: Duration::from_secs(120),
        }
    }

    /// A started cluster of `n` nodes, and each one's share.
    async fn sharing(n: usize) -> (TestCluster, Vec<Arc<dyn Shared>>) {
        let cluster = TestCluster::new(n);
        cluster.start().await;
        let shares =
            (0..n).map(|i| cluster.node(i).shared.deploy_share(&format!("node-{i}"))).collect();
        (cluster, shares)
    }

    /// What `share` finds under the job key `job`: the bytes, and whether
    /// they are its own.
    async fn found(share: &Arc<dyn Shared>, job: &str) -> Option<(Vec<u8>, bool)> {
        held(share.find(job, None, None).await.job)
    }

    fn held(record: FoundRecord) -> Option<(Vec<u8>, bool)> {
        record.map(|record| (record.bytes, record.own))
    }

    /// [`held`], under a name a test can use beside a local `held`.
    fn held_record(record: FoundRecord) -> Option<(Vec<u8>, bool)> {
        held(record)
    }

    /// Giving up the lease of `session` that was claimed under `rev`.
    fn released(session: &str, rev: u64) -> LeaseOp {
        LeaseOp::Release { session: session.to_string(), rev }
    }

    /// [`claimed`], under a name the tests can use beside a local `claimed`.
    async fn claimed_as(share: &Arc<dyn Shared>, session: &str, job: &str, rev: u64) -> Claimed {
        claimed(share, session, job, rev).await
    }

    async fn claimed(share: &Arc<dyn Shared>, session: &str, job: &str, rev: u64) -> Claimed {
        share
            .claim(
                &record(job, rev, job.as_bytes()),
                &lease(session, job, rev),
                Takeover::default(),
            )
            .await
    }

    // The kinds do not share keys, and a key says nothing of what it names.
    #[test]
    fn a_record_key_is_a_digest_of_its_kind_and_name() {
        let job = record_key(Kind::Job, "abc");
        assert_eq!(
            hex::encode(job),
            hex::encode(Sha256::digest(b"imcp2/deploy-record/v1\0job\0abc"))
        );
        assert_ne!(job, record_key(Kind::Asked, "abc"));
        assert_ne!(job, record_key(Kind::Lease, "abc"));
        assert_ne!(job, record_key(Kind::Job, "abd"));
    }

    // A claim is one node's: the record, the pointer and the lease are
    // stored together, and whoever claims next is told what stands in the
    // way, in the words it was stored with. Every node reads the record, and
    // only the node that stored it replaces it.
    #[tokio::test]
    async fn a_claim_is_one_nodes_and_every_node_reads_it() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        assert_eq!(cluster.canister.status().deploy_records, Some(3), "record, pointer, lease");

        match claimed(b, "s", "j1", 2).await {
            Claimed::Began { record, own, .. } => {
                assert_eq!((record, own), (b"j1".to_vec(), false))
            }
            other => panic!("the second node claimed the same deploy: {other:?}"),
        }
        // Another deploy of the session: the lease stands in its way, and
        // says whose it is; nothing of the claim is stored.
        match claimed(b, "s", "j2", 2).await {
            Claimed::SessionBusy { job, own } => {
                assert_eq!((job.as_deref(), own), (Some("j1"), false))
            }
            other => panic!("a second deploy of the session was claimed: {other:?}"),
        }
        match claimed(a, "s", "j2", 2).await {
            Claimed::SessionBusy { own, .. } => assert!(own, "the node's own lease"),
            other => panic!("{other:?}"),
        }
        assert!(b.find("j2", None, None).await.job.is_none());
        assert!(matches!(claimed(b, "t", "j3", 1).await, Claimed::Ours), "another session's");

        // Read by both, each told whether it is its own.
        assert_eq!(found(a, "j1").await, Some((b"j1".to_vec(), true)));
        assert_eq!(found(b, "j1").await, Some((b"j1".to_vec(), false)));
        // And by what was asked, under any other key.
        let by_asked = b.find("another session's key", Some("asked for j1"), None).await;
        assert_eq!(
            (held(by_asked.job), held(by_asked.asked)),
            (None, Some((b"j1".to_vec(), false)))
        );
        assert!(b.find("unknown", Some("asked for nothing"), None).await.asked.is_none());

        // Published again by its node, with the lease given up: the newer
        // state is read, and the session is free for the other node.
        let ended = record("j1", 5, b"the result");
        b.publish(&ended, LeaseOp::Keep).await.expect_err("not the node that stored it");
        // The lease by the number it was claimed with.
        a.publish(&ended, released("s", 1)).await.unwrap();
        assert_eq!(found(b, "j1").await, Some((b"the result".to_vec(), false)));
        a.publish(&record("j1", 4, b"older"), LeaseOp::Keep).await.expect_err("an older state");
        assert!(matches!(claimed(b, "s", "j2", 6).await, Claimed::Ours));

        // Taken off the record by its node alone: another node's withdrawal
        // is answered, and removes nothing.
        a.withdraw("j2", "asked for j2", 6..=6, Some(("s", 6))).await.unwrap();
        assert_eq!(found(a, "j2").await, Some((b"j2".to_vec(), false)));
        assert!(matches!(claimed(a, "s", "j4", 7).await, Claimed::SessionBusy { .. }));
        b.withdraw("j2", "asked for j2", 6..=6, Some(("s", 6))).await.unwrap();
        assert!(a.find("j2", None, None).await.job.is_none());
        assert!(matches!(claimed(a, "s", "j4", 7).await, Claimed::Ours), "its lease went too");
    }

    // A release names the claim it is of. One that lands late, after the
    // same node has stored the record or the lease anew for a claim that
    // came after, removes neither: the session's next deploy keeps its
    // lease, and a deploy claimed again keeps its record. Other nodes are
    // kept out by both for as long as that claim stands.
    #[tokio::test]
    async fn a_late_release_removes_nothing_a_later_claim_stored() {
        let (_cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let over = Takeover { job: true, lease: true };
        let claim = |job: &'static str, rev, takeover| {
            let share = a.clone();
            async move {
                share
                    .claim(&record(job, rev, job.as_bytes()), &lease("s", job, rev), takeover)
                    .await
            }
        };
        // The first deploy of the session, whose end is still on its way
        // when the next one takes the lease it left.
        assert!(matches!(claim("j1", 1, Takeover::default()).await, Claimed::Ours));
        assert!(matches!(claim("j2", 5, over).await, Claimed::Ours));
        a.publish(&record("j1", 6, b"the end of j1"), released("s", 1)).await.unwrap();
        assert_eq!(found(b, "j1").await, Some((b"the end of j1".to_vec(), false)), "stored");
        assert!(
            matches!(claimed(b, "s", "j3", 7).await, Claimed::SessionBusy { own: false, .. }),
            "and the lease is the second deploy's still"
        );

        // A deploy refused and claimed again by the same call: the
        // withdrawal of the first claim comes after the second.
        assert!(matches!(claim("j2", 9, over).await, Claimed::Ours));
        a.withdraw("j2", "asked for j2", 5..=5, Some(("s", 5))).await.unwrap();
        assert_eq!(found(b, "j2").await, Some((b"j2".to_vec(), false)), "claimed anew, and kept");
        assert!(matches!(claimed(b, "s", "j3", 10).await, Claimed::SessionBusy { .. }));
        match claimed(b, "t", "j2", 10).await {
            Claimed::Began { rev, .. } => assert_eq!(rev, 9, "the second claim's"),
            other => panic!("the record of a deploy claimed again was withdrawn: {other:?}"),
        }
        // The withdrawal of that claim itself takes both.
        a.withdraw("j2", "asked for j2", 9..=9, Some(("s", 9))).await.unwrap();
        assert!(b.find("j2", None, None).await.job.is_none());
        assert!(matches!(claimed(b, "s", "j3", 11).await, Claimed::Ours));
    }

    // A withdrawal takes a job's record under any number that job gave it,
    // and under no other: the last publish may not have landed, and what
    // stands may be an earlier process's record under the same key, which
    // is not this job's to remove.
    #[tokio::test]
    async fn a_withdrawal_takes_the_record_under_the_numbers_its_job_gave_it() {
        let (_cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        // Claimed at 3, published at 5; a publish at 8 was sent and lost.
        assert!(matches!(claimed(a, "s", "j1", 3).await, Claimed::Ours));
        a.publish(&record("j1", 5, b"so far"), LeaseOp::Renew(lease("s", "j1", 3))).await.unwrap();
        a.withdraw("j1", "asked for j1", 3..=8, Some(("s", 3))).await.unwrap();
        assert!(b.find("j1", None, None).await.job.is_none(), "under the number it stood at");
        assert!(matches!(claimed(b, "s", "j9", 9).await, Claimed::Ours), "and its lease");

        // What an earlier process left under the key, numbered before this
        // job began: a claim that got no answer withdraws by its own number.
        assert!(matches!(claimed(a, "t", "j2", 2).await, Claimed::Ours));
        a.withdraw("j2", "asked for j2", 20..=20, Some(("t", 20))).await.unwrap();
        assert_eq!(found(b, "j2").await, Some((b"j2".to_vec(), false)), "not this claim's");
        assert!(matches!(claimed(b, "t", "j8", 21).await, Claimed::SessionBusy { .. }));
    }

    // A withdrawal takes the pointer the claim stored with its record: left
    // there, it would name a job that is gone, and the `Keep` of every later
    // claim under what was asked would leave it so, hiding that claim's
    // result from whoever looks by what was asked. A pointer another claim
    // stored is not this one's to take.
    #[tokio::test]
    async fn a_withdrawal_takes_the_pointer_its_claim_stored() {
        let (_cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let pointed = |share: &Arc<dyn Shared>, asked: &'static str| {
            let share = share.clone();
            async move { held(share.find("some other session's key", Some(asked), None).await.asked) }
        };
        assert!(matches!(claimed(a, "s", "j1", 3).await, Claimed::Ours));
        assert_eq!(pointed(b, "asked for j1").await, Some((b"j1".to_vec(), false)));
        a.withdraw("j1", "asked for j1", 3..=3, Some(("s", 3))).await.unwrap();
        assert!(pointed(b, "asked for j1").await.is_none());
        // What was asked is free for the next claim to point from, under
        // whatever key: its result is found by it.
        let again = SharedRecord { asked: "asked for j1".into(), ..record("j7", 4, b"j7") };
        let taken = b.claim(&again, &lease("t", "j7", 4), Takeover::default()).await;
        assert!(matches!(taken, Claimed::Ours), "{taken:?}");
        assert_eq!(pointed(a, "asked for j1").await, Some((b"j7".to_vec(), false)));

        // Another node's pointer, and its own from another claim, are left.
        a.withdraw("j1", "asked for j1", 3..=3, None).await.unwrap();
        assert_eq!(pointed(a, "asked for j1").await, Some((b"j7".to_vec(), false)));
        // And where a claim found such a pointer under what it asked, and
        // left it, its withdrawal gives up the job all the same: the
        // pointer is no part of that claim.
        assert!(matches!(claimed(a, "s", "j1", 5).await, Claimed::Ours));
        a.withdraw("j1", "asked for j1", 5..=5, Some(("s", 5))).await.unwrap();
        assert!(found(b, "j1").await.is_none(), "the job is given up");
        assert_eq!(pointed(a, "asked for j1").await, Some((b"j7".to_vec(), false)));
        assert!(matches!(claimed(b, "s", "j8", 6).await, Claimed::Ours), "and its lease");
        b.withdraw("j8", "asked for j8", 6..=6, Some(("s", 6))).await.unwrap();
        b.withdraw("j9", "asked for j1", 9..=9, None).await.unwrap();
        assert_eq!(pointed(a, "asked for j1").await, Some((b"j7".to_vec(), false)));
    }

    // A deploy refused once its lease had lapsed and another node had taken
    // it is taken off the record all the same: that lease is not its to give
    // up, and a release that removes nothing holds back none of the call.
    #[tokio::test]
    async fn a_withdrawal_goes_through_though_the_lease_is_anothers_by_now() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        cluster.clock.advance(Duration::from_secs(121));
        assert!(matches!(claimed(b, "s", "j2", 2).await, Claimed::Ours), "lapsed, and taken");
        a.withdraw("j1", "asked for j1", 1..=1, Some(("s", 1))).await.unwrap();
        assert!(b.find("j1", None, None).await.job.is_none(), "the unused job is off the record");
        assert!(
            matches!(claimed(a, "s", "j3", 3).await, Claimed::SessionBusy { own: false, .. }),
            "and the lease is the other node's still"
        );
    }

    // What a node acts on where a hint will not do is read by consensus: a
    // replica that shows an older state, or none, changes nothing of it.
    #[tokio::test]
    async fn a_read_by_consensus_is_not_a_replicas_word() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        a.publish(&record("j1", 4, b"the result"), released("s", 1)).await.unwrap();
        cluster.canister.set_query_hook(|_, reply| {
            if let QueryReply::GetDeployRecords { reply: Ok(ok), .. } = reply {
                ok.items.iter_mut().for_each(|item| *item = None);
            }
        });
        assert!(a.find("j1", None, None).await.job.is_none(), "the replica withholds it");
        let read = a.read("j1", None).await.unwrap().job.expect("stored");
        assert_eq!((read.bytes, read.own, read.rev), (b"the result".to_vec(), true, 4));
        let read = b.read("j1", None).await.unwrap();
        assert_eq!(read.job.map(|r| (r.own, r.rev)), Some((false, 4)));
        let none = b.read("unknown", Some("asked for nothing")).await.unwrap();
        assert!(none.job.is_none() && none.asked.is_none(), "none there is an answer too");
        // By what was asked too, under whatever key: the pointer and the
        // record it names are both read by consensus.
        let by_asked = b.read("a later session's key", Some("asked for j1")).await.unwrap();
        assert!(by_asked.job.is_none());
        assert_eq!(held(by_asked.asked), Some((b"the result".to_vec(), false)));
        assert!(b.find("a later session's key", Some("asked for j1"), None).await.asked.is_none());
        cluster.canister.clear_query_hook();
        cluster.canister.set_down(true);
        a.read("j1", None).await.expect_err("no answer is not `none there`");
    }

    /// A record stored under the key of `kind` and `name` by node `node`
    /// that no node can open: what one sealed under a key retired since is.
    async fn unreadable(cluster: &TestCluster, node: usize, kind: Kind, name: &str, rev: u64) {
        let inner = cluster.node(node).shared.inner();
        let put = DeployPut {
            key: record_key(kind, name).to_vec(),
            mode: DeployPutMode::Create,
            rev,
            ttl_secs: 3_600,
            sealed: vec![0xEE; 64],
        };
        let stored = inner.backend.put_deploy_records(&inner.metrics, vec![put]).await;
        assert!(stored.unwrap().unwrap().applied);
    }

    // A record that is there and cannot be read here is not a record that
    // is not there: read by consensus, it is given with nothing in it, which
    // still says that a deploy began. A pointer that cannot be read names a
    // deploy this node cannot look up, and that is no answer at all.
    #[tokio::test]
    async fn a_record_that_cannot_be_read_is_on_record_all_the_same() {
        let (cluster, shares) = sharing(2).await;
        let a = &shares[0];
        unreadable(&cluster, 1, Kind::Job, "j1", 3).await;
        assert!(
            a.find("j1", None, None).await.job.is_none(),
            "a hint that does not open is no hint"
        );
        let read = a.read("j1", None).await.unwrap().job.expect("on record");
        assert_eq!((read.bytes, read.own, read.rev), (Vec::new(), false, 3));
        unreadable(&cluster, 1, Kind::Asked, "asked for j5", 4).await;
        let unread = a.read("j5", Some("asked for j5")).await.expect_err("not `none there`");
        assert!(unread.contains("cannot be read"), "{unread}");
        // The claim says the same of it, as it always did.
        match claimed(a, "s", "j1", 5).await {
            Claimed::Began { record, own, .. } => assert_eq!((record, own), (Vec::new(), false)),
            other => panic!("a deploy on record was claimed again: {other:?}"),
        }
    }

    // A pointer of this node's own that no node can read any more (its key
    // was retired) finds nothing by what was asked for as long as it stands,
    // and `Keep` would leave it standing. The node's next publish of the job
    // seals it again. A pointer that reads is left, whichever job it names,
    // and so is another node's.
    #[tokio::test]
    async fn a_pointer_that_cannot_be_read_is_sealed_again_by_its_node() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let pointed = |share: &Arc<dyn Shared>, asked: &'static str| {
            let share = share.clone();
            async move { held(share.find("a later session's key", Some(asked), None).await.asked) }
        };
        unreadable(&cluster, 0, Kind::Asked, "asked for j1", 9).await;
        assert!(pointed(b, "asked for j1").await.is_none(), "nothing is found by it as it is");
        // Sealed again by the claim of the job asked for with it.
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        assert_eq!(pointed(b, "asked for j1").await, Some((b"j1".to_vec(), false)));
        a.publish(&record("j1", 2, b"the result"), released("s", 1)).await.unwrap();
        assert_eq!(pointed(b, "asked for j1").await, Some((b"the result".to_vec(), false)));
        // And by a publish alone: a result a node says again at its start.
        unreadable(&cluster, 0, Kind::Asked, "asked for j5", 9).await;
        a.publish(&record("j5", 2, b"j5"), LeaseOp::Keep).await.unwrap();
        assert_eq!(pointed(b, "asked for j5").await, Some((b"j5".to_vec(), false)));

        // One that reads names the job it names: another job's publish
        // leaves it.
        let other = SharedRecord { asked: "asked for j1".into(), ..record("j2", 3, b"j2") };
        let claimed = a.claim(&other, &lease("t", "j2", 3), Takeover::default()).await;
        assert!(matches!(claimed, Claimed::Ours), "{claimed:?}");
        a.publish(&SharedRecord { rev: 4, ..other }, LeaseOp::Keep).await.unwrap();
        assert_eq!(pointed(b, "asked for j1").await, Some((b"the result".to_vec(), false)));

        // Another node's is not this one's to seal again.
        unreadable(&cluster, 1, Kind::Asked, "asked for j7", 9).await;
        assert!(matches!(claimed_as(a, "u", "j7", 5).await, Claimed::Ours));
        a.publish(&record("j7", 6, b"j7"), LeaseOp::Keep).await.unwrap();
        assert!(pointed(b, "asked for j7").await.is_none());
    }

    // A pointer is stored with its job's claim, to last as long as the
    // record did then, and every publish after that leaves it as it stands.
    // Where the record comes to outlast it by much (the end a node gives,
    // hours later, to a deploy its earlier process left running is kept a
    // day from then), the node's publish stores its own pointer again, to
    // last as long: the same user under a later session finds the result
    // for as long as it is kept. A pointer that names another job is left,
    // and one that lasts about as long as its record costs no write.
    #[tokio::test]
    async fn a_pointer_that_would_lapse_long_before_its_record_is_stored_again() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let pointed = |share: &Arc<dyn Shared>, asked: &'static str| {
            let share = share.clone();
            async move { held(share.find("a later session's key", Some(asked), None).await.asked) }
        };
        let puts = || cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        // Both kept an hour from here, and the pointer with them: j1's.
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        let other = SharedRecord { asked: "asked for j1".into(), ..record("j2", 2, b"j2") };
        let claimed = a.claim(&other, &lease("t", "j2", 2), Takeover::default()).await;
        assert!(matches!(claimed, Claimed::Ours), "{claimed:?}");

        // Half an hour on, a publish of j1 keeps it an hour from then: the
        // pointer lapses half an hour before it, which is left to it.
        cluster.clock.advance(Duration::from_secs(30 * 60));
        let before = puts();
        a.publish(&record("j1", 3, b"so far"), LeaseOp::Keep).await.unwrap();
        assert_eq!(puts(), before + 1, "the record alone");

        // Fifty minutes after the claims, the record is to outlast the
        // pointer by as much. The other job's publish leaves the pointer:
        // it is j1's.
        cluster.clock.advance(Duration::from_secs(20 * 60));
        a.publish(&SharedRecord { rev: 4, ..other }, LeaseOp::Keep).await.unwrap();
        assert_eq!(pointed(b, "asked for j1").await, Some((b"so far".to_vec(), false)));
        // And j1's own stores it again.
        let before = puts();
        a.publish(&record("j1", 5, b"the end"), released("s", 1)).await.unwrap();
        assert_eq!(puts(), before + 2, "the record, then its pointer");
        // Past the hour the pointer was stored for at first.
        cluster.clock.advance(Duration::from_secs(15 * 60));
        assert_eq!(pointed(b, "asked for j1").await, Some((b"the end".to_vec(), false)));
    }

    // A claim that is given up may have stored its pointer, and its
    // withdrawal takes the pointer by that claim's number, whenever it
    // lands. The same call claims the job again meanwhile, and `Keep` would
    // leave the pointer under the old number: for the late withdrawal to
    // take from under a deploy that runs, or has ended. The new claim
    // stores it under its own number, and so does a renewal or an end of a
    // deploy that finds it under an older one.
    #[tokio::test]
    async fn a_pointer_an_abandoned_claim_left_is_taken_along_by_the_next() {
        let (_cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let pointed = |share: &Arc<dyn Shared>, asked: &'static str| {
            let share = share.clone();
            async move { held(share.find("a later session's key", Some(asked), None).await.asked) }
        };
        // The first claim, stored and given up; then the same call again,
        // over what it left.
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        let over = Takeover { job: true, lease: true };
        let again = a.claim(&record("j1", 5, b"again"), &lease("s", "j1", 5), over).await;
        assert!(matches!(again, Claimed::Ours), "{again:?}");
        // The first claim's withdrawal lands late, by its own numbers.
        a.withdraw("j1", "asked for j1", 1..=1, Some(("s", 1))).await.unwrap();
        assert_eq!(found(b, "j1").await, Some((b"again".to_vec(), false)));
        assert_eq!(pointed(b, "asked for j1").await, Some((b"again".to_vec(), false)));

        // A pointer still under an older number than the claim the job
        // holds, when the job is published with its lease: taken along too.
        assert!(matches!(claimed(a, "t", "j2", 1).await, Claimed::Ours));
        let renewal = LeaseOp::Renew(lease("t", "j2", 5));
        a.publish(&record("j2", 6, b"so far"), renewal).await.unwrap();
        a.withdraw("j2", "asked for j2", 1..=1, None).await.unwrap();
        assert_eq!(pointed(b, "asked for j2").await, Some((b"so far".to_vec(), false)));
    }

    // A withdrawal takes its pointer before it gives up the job, not with it
    // or after. A pointer that stands under an earlier number of the job's
    // than its record takes a second call to remove, and while that call is
    // on its way the job must not be another node's to claim: that node
    // would leave the pointer as it found it, since it names the same job,
    // and find its deploy from then on by a pointer it does not own.
    #[tokio::test]
    async fn a_withdrawal_takes_its_pointer_before_the_job_can_be_claimed_again() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let puts = || cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        // The record published since the claim: under a later number than
        // the pointer, which the claim stored.
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        a.publish(&record("j1", 2, b"so far"), LeaseOp::Keep).await.unwrap();

        // The withdrawal's first call is taken, and its answer is slow.
        let before = puts();
        let held =
            cluster.canister.hold_next_response(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        let withdrawing = {
            let a = a.clone();
            tokio::spawn(
                async move { a.withdraw("j1", "asked for j1", 1..=2, Some(("s", 1))).await },
            )
        };
        while puts() == before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Meanwhile the same deploy is asked of another node: not its to
        // claim while the first node's record stands.
        let meanwhile = claimed(b, "s", "j1", 5).await;
        assert!(matches!(meanwhile, Claimed::Began { own: false, .. }), "{meanwhile:?}");
        held.release();
        withdrawing.await.unwrap().unwrap();

        // Once the withdrawal is through, it is: and what its deploy comes
        // to is found by what was asked, by a pointer that is its own.
        assert!(matches!(claimed(b, "s", "j1", 6).await, Claimed::Ours));
        b.publish(&record("j1", 7, b"b's result"), released("s", 6)).await.unwrap();
        let by_asked = b.find("a later session's key", Some("asked for j1"), None).await.asked;
        assert_eq!(held_record(by_asked), Some((b"b's result".to_vec(), true)));
        assert_eq!(pointer_owner(&cluster, "asked for j1").await, Some(1), "the claiming node's");
    }

    /// Which node stored the pointer under `asked`, if there is one.
    async fn pointer_owner(cluster: &TestCluster, asked: &str) -> Option<usize> {
        let inner = cluster.node(0).shared.inner();
        let key = record_key(Kind::Asked, asked).to_vec();
        let read =
            inner.backend.get_deploy_records(&inner.metrics, vec![key], ReadMode::Replicated);
        let stored = read.await.unwrap().unwrap().items.remove(0)?;
        (0..2).find(|&node| cluster.node(node).shared.inner().backend.caller() == stored.owner)
    }

    // The claim that is being withdrawn can land once more, late: it was
    // sent again while it got no answer, and a call lives for minutes. One
    // that lands between the withdrawal's two calls stores the pointer
    // again, beside the job that still stands. The job is then not given
    // up over it: the withdrawal finds the pointer, takes it again, and
    // only then gives up the job. At no moment is there a pointer of this
    // claim's with no job of its own under it, for another node's deploy
    // to come to be found by.
    #[tokio::test]
    async fn a_claim_that_lands_again_amid_its_withdrawal_is_taken_off_whole() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let puts = || cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        let pointed = |share: &Arc<dyn Shared>| {
            let share = share.clone();
            async move {
                let found = share.find("a later session's key", Some("asked for j1"), None).await;
                held_record(found.asked)
            }
        };
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        // The claim as it was sent, to the byte: what lands when it lands
        // once more.
        let inner = cluster.node(0).shared.inner();
        let mut again = Vec::new();
        for (kind, name, mode) in [
            (Kind::Job, "j1", DeployPutMode::Create),
            (Kind::Asked, "asked for j1", DeployPutMode::Keep),
            (Kind::Lease, "s", DeployPutMode::Create),
        ] {
            let key = record_key(kind, name).to_vec();
            let read = inner.backend.get_deploy_records(
                &inner.metrics,
                vec![key.clone()],
                ReadMode::Replicated,
            );
            let stored = read.await.unwrap().unwrap().items.remove(0).expect("stored by the claim");
            again.push(DeployPut {
                key,
                mode,
                rev: stored.rev,
                ttl_secs: 3_600,
                sealed: stored.sealed,
            });
        }
        // The withdrawal's first call, which takes the pointer, is taken,
        // and its answer is slow.
        let before = puts();
        let held =
            cluster.canister.hold_next_response(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        let withdrawing = {
            let a = a.clone();
            tokio::spawn(
                async move { a.withdraw("j1", "asked for j1", 1..=1, Some(("s", 1))).await },
            )
        };
        while puts() == before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(pointed(b).await.is_none(), "the pointer is taken");
        // The same claim once more, as sent: the job and the lease stand as
        // they did, and the pointer is stored again.
        let landed = inner.backend.put_deploy_records(&inner.metrics, again).await;
        assert!(landed.unwrap().unwrap().applied, "taken as the claim it repeats");
        assert_eq!(pointed(b).await, Some((b"j1".to_vec(), false)));
        held.release();
        withdrawing.await.unwrap().unwrap();
        assert!(found(b, "j1").await.is_none() && pointed(b).await.is_none(), "taken off whole");
        // The next claim of the deploy is found by a pointer of its own.
        assert!(matches!(claimed(b, "s", "j1", 6).await, Claimed::Ours));
        assert_eq!(pointer_owner(&cluster, "asked for j1").await, Some(1));
    }

    // A server's results are published as soon as it is given where to,
    // which can be before its first router is built. A success published
    // then says that its upload is used up too: the server's bundles are
    // uploads from its start, not from when its tools are first made.
    #[tokio::test]
    async fn a_start_publishes_its_successes_with_the_word_that_their_uploads_are_used_up() {
        let (cluster, shares) = sharing(2).await;
        let dir = tempfile::tempdir().unwrap();
        let jobs = dir.path().join("deploys/jobs");
        std::fs::create_dir_all(&jobs).unwrap();
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        // What an earlier process left: a deploy of an upload that succeeded.
        let key = "c".repeat(64);
        let record = serde_json::json!({
            "key": key, "asked": "what was asked", "bundle": "the-upload",
            "environment": "ic", "attempt": 1, "began_at": now - 3, "ended_at": now,
            "given": {}, "ids": { "backend": "aaaaa-aa" }, "log": [],
            "end": { "Ran": { "output": { "status": "deployed" }, "is_error": false } },
        });
        std::fs::write(jobs.join(format!("{key}.json")), serde_json::to_vec(&record).unwrap())
            .unwrap();
        let deploys = crate::deploy::Deploys::new(&Default::default(), dir.path()).unwrap();
        deploys.share_through_timed(&cluster.node(0).shared, "node-0", ShareTiming::default());
        let started = std::time::Instant::now();
        while !shares[1].find(&key, None, Some("the-upload")).await.used_up {
            assert!(started.elapsed() < Duration::from_secs(5), "the word was not published");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(shares[1].find(&key, None, None).await.job.is_some(), "with the result");
    }

    // A pointer that could not be put right is not a publish that is done,
    // unless it is a renewal: a deploy's end, or a result published at a
    // start, may be the last publish of its job, and is made again until
    // the pointer is stored too. A renewal has done what it is for, and the
    // next one looks again.
    #[tokio::test]
    async fn a_pointer_that_could_not_be_put_right_has_the_publish_made_again() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let puts = || cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        // The publish itself is stored, and the call after it, which puts
        // the pointer right, is not answered.
        let published = |record: SharedRecord, lease: LeaseOp| {
            let (a, canister) = (a.clone(), cluster.canister.clone());
            async move {
                let before = canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
                let held =
                    canister.hold_next_response(method::PUT_DEPLOY_RECORDS, CallMode::Update);
                let publishing = tokio::spawn(async move { a.publish(&record, lease).await });
                while canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update) == before {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                canister.fail_next(method::PUT_DEPLOY_RECORDS, None, 1, CallError::Timeout);
                held.release();
                publishing.await.unwrap()
            }
        };
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        let ended = record("j1", 6, b"the end");
        let before = puts();
        let end = published(ended.clone(), released("s", 5)).await;
        assert!(matches!(end, Err(NotPublished::Unanswered(_))), "{end:?}");
        assert_eq!(puts(), before + 2, "the record, and the pointer after it");
        // Made again, it puts the pointer right: a late withdrawal of the
        // claim that stored it leaves it.
        a.publish(&ended, released("s", 5)).await.unwrap();
        a.withdraw("j1", "asked for j1", 1..=1, None).await.unwrap();
        let by_asked = b.find("a later session's key", Some("asked for j1"), None).await.asked;
        assert_eq!(held(by_asked), Some((b"the end".to_vec(), false)));

        // A renewal is done all the same.
        assert!(matches!(claimed(a, "t", "j2", 1).await, Claimed::Ours));
        let renewal = LeaseOp::Renew(lease("t", "j2", 5));
        assert_eq!(published(record("j2", 6, b"so far"), renewal).await, Ok(()));
    }

    // A lease stands for its time by the canister's clock, from its last
    // renewal, and is then anyone's, purged or not.
    #[tokio::test]
    async fn a_lease_lapses_unless_it_is_renewed() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        cluster.clock.advance(Duration::from_secs(100));
        // Renewed under the number it was claimed with, as often as it is.
        a.publish(&record("j1", 2, b"so far"), LeaseOp::Renew(lease("s", "j1", 1))).await.unwrap();
        cluster.clock.advance(Duration::from_secs(100));
        assert!(matches!(claimed(b, "s", "j2", 3).await, Claimed::SessionBusy { .. }), "renewed");
        a.publish(&record("j1", 3, b"so far"), LeaseOp::Renew(lease("s", "j1", 1))).await.unwrap();
        cluster.clock.advance(Duration::from_secs(100));
        assert!(matches!(claimed(b, "s", "j2", 3).await, Claimed::SessionBusy { .. }), "again");
        // Not renewed by another node's word.
        b.publish(&record("j9", 3, b"x"), LeaseOp::Renew(lease("s", "j9", 4))).await.unwrap_err();

        cluster.clock.advance(Duration::from_secs(21));
        assert!(matches!(claimed(b, "s", "j2", 5).await, Claimed::Ours), "lapsed, and taken");
        // The node that lost it cannot renew it back.
        let renewal = LeaseOp::Renew(lease("s", "j1", 1));
        let late = a.publish(&record("j1", 9, b"late"), renewal).await;
        assert!(matches!(late, Err(NotPublished::Refused(_))), "the lease is b's now: {late:?}");
        assert_eq!(found(b, "j1").await, Some((b"so far".to_vec(), false)), "nor half of it");

        // What its deploy came to it still says: a lease that is another
        // node's is not its to give up, and the record goes without it.
        let ended = record("j1", 10, b"the end");
        a.publish(&ended, released("s", 1)).await.expect("its own record");
        assert_eq!(found(b, "j1").await, Some((b"the end".to_vec(), false)));
        assert!(
            matches!(claimed(a, "s", "j3", 11).await, Claimed::SessionBusy { own: false, .. }),
            "and the lease is b's still"
        );
        // Not so a record that is another node's: nothing of that is stored.
        let theirs = record("j2", 12, b"not a's");
        a.publish(&theirs, released("s", 1)).await.expect_err("b's record");
        assert_eq!(found(a, "j2").await, Some((b"j2".to_vec(), false)));

        // No answer is no refusal: it says nothing of whose the records are,
        // and the node tries again.
        cluster.canister.set_down(true);
        let unheard = b.publish(&record("j2", 13, b"more"), LeaseOp::Keep).await;
        assert!(matches!(unheard, Err(NotPublished::Unanswered(_))), "{unheard:?}");
    }

    // How old a record is, is the canister's to say, by its own clock: from
    // its last write, whichever node asks and however it asks. A deploy that
    // runs is told by it from one whose node has gone silent.
    #[tokio::test]
    async fn a_records_age_runs_from_its_last_write_by_the_canisters_clock() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        let age = |share: &Arc<dyn Shared>| {
            let share = share.clone();
            async move { share.find("j1", None, None).await.job.expect("stored").age }
        };
        assert_eq!(age(b).await, Duration::ZERO);
        cluster.clock.advance(Duration::from_secs(90));
        assert_eq!(age(b).await, Duration::from_secs(90));
        assert_eq!(age(a).await, Duration::from_secs(90));
        match claimed(b, "s", "j1", 2).await {
            Claimed::Began { age, .. } => assert_eq!(age, Duration::from_secs(90)),
            other => panic!("the second node claimed the same deploy: {other:?}"),
        }
        // Written again with its lease, it is new again.
        a.publish(&record("j1", 2, b"so far"), LeaseOp::Renew(lease("s", "j1", 2))).await.unwrap();
        cluster.clock.advance(Duration::from_secs(5));
        assert_eq!(age(b).await, Duration::from_secs(5));
        // Found by what was asked, it is as old as the record itself.
        let by_asked = b.find("another session's key", Some("asked for j1"), None).await;
        assert_eq!(by_asked.asked.expect("pointed to").age, Duration::from_secs(5));
    }

    // A node stores over its own record or lease only when it says so: left
    // over from a deploy it gave up, they are its to replace, and never
    // another node's.
    #[tokio::test]
    async fn a_nodes_own_leftovers_are_stored_over_when_it_says_so() {
        let (_cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        let over = |job: bool, lease: bool| Takeover { job, lease };
        let again = |share: &Arc<dyn Shared>, job: &'static str, rev, takeover| {
            let share = share.clone();
            async move {
                share.claim(&record(job, rev, b"again"), &lease("s", job, rev), takeover).await
            }
        };
        assert!(matches!(
            again(a, "j1", 2, over(false, true)).await,
            Claimed::Began { own: true, .. }
        ));
        assert!(matches!(
            again(a, "j1", 2, over(true, false)).await,
            Claimed::SessionBusy { own: true, .. }
        ));
        assert!(matches!(again(a, "j1", 2, over(true, true)).await, Claimed::Ours));
        assert_eq!(found(b, "j1").await, Some((b"again".to_vec(), false)));
        // Another node's stand, whatever it says.
        assert!(matches!(
            again(b, "j1", 3, over(true, true)).await,
            Claimed::Began { own: false, .. }
        ));
        assert!(matches!(
            again(b, "j2", 3, over(true, true)).await,
            Claimed::SessionBusy { own: false, .. }
        ));
    }

    // A claim is sent again while the canister gives no answer, the same
    // puts, which it takes for a retry if the first did land; past the
    // window nothing is claimed, and the node says so. A refusal is not
    // retried.
    #[tokio::test]
    async fn a_claim_is_retried_within_its_window_and_then_given_up() {
        let (cluster, shares) = sharing(2).await;
        let a = &shares[0];
        // The reply lost twice: stored by the first try, confirmed by the third.
        cluster.canister.drop_next_response(method::PUT_DEPLOY_RECORDS, 2);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        assert_eq!(cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update), 3);

        cluster.canister.fail_next(method::PUT_DEPLOY_RECORDS, None, 100, CallError::Timeout);
        match claimed(a, "t", "j2", 1).await {
            Claimed::Unavailable(why) => assert!(why.contains("did not answer"), "{why}"),
            other => panic!("{other:?}"),
        }
        cluster.canister.clear_faults();
        assert!(a.find("j2", None, None).await.job.is_none(), "nothing was stored");

        // At a cap: the canister's own answer, at once.
        cluster
            .canister
            .admin_update_config(imcp2_session_api::ConfigPatch {
                max_deploy_records: Some(3),
                ..Default::default()
            })
            .unwrap();
        let before = cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update);
        match claimed(a, "t", "j2", 1).await {
            Claimed::Unavailable(why) => assert!(why.contains("capacity"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            cluster.canister.calls(method::PUT_DEPLOY_RECORDS, CallMode::Update),
            before + 1
        );
    }

    // What is read back is one replica's word. A record it makes up, moves
    // under another key, or cuts short does not open, and reads as none: a
    // node acts only on what a node of the deployment sealed for that key.
    #[tokio::test]
    async fn a_replica_cannot_forge_or_move_a_record() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        assert!(matches!(claimed(a, "s", "j1", 1).await, Claimed::Ours));
        assert!(matches!(claimed(a, "t", "j2", 1).await, Claimed::Ours));
        // The record of j2, served for j1.
        let inner = cluster.node(0).shared.inner();
        let key = record_key(Kind::Job, "j2").to_vec();
        let read =
            inner.backend.get_deploy_records(&inner.metrics, vec![key], ReadMode::Replicated);
        let other = read.await.unwrap().unwrap().items.remove(0).expect("stored");
        cluster.canister.set_query_hook(move |_, reply| {
            if let QueryReply::GetDeployRecords { reply: Ok(ok), .. } = reply {
                for item in ok.items.iter_mut().flatten() {
                    item.sealed = other.sealed.clone();
                }
            }
        });
        assert!(
            b.find("j1", None, None).await.job.is_none(),
            "another key's record does not open here"
        );
        cluster.canister.set_query_hook(|_, reply| {
            if let QueryReply::GetDeployRecords { reply: Ok(ok), .. } = reply {
                for item in ok.items.iter_mut().flatten() {
                    let last = item.sealed.len() - 1;
                    item.sealed[last] ^= 1;
                }
            }
        });
        assert!(b.find("j1", None, None).await.job.is_none(), "nor one changed");
        // A replica that withholds it says only that: nothing is decided.
        cluster.canister.set_query_hook(|_, reply| {
            if let QueryReply::GetDeployRecords { reply: Ok(ok), .. } = reply {
                ok.items.iter_mut().for_each(|item| *item = None);
            }
        });
        assert!(b.find("j1", None, None).await.job.is_none());
        match claimed(b, "u", "j1", 2).await {
            Claimed::Began { record, .. } => assert_eq!(record, b"j1", "the claim still finds it"),
            other => panic!("a withheld record let a deploy be claimed twice: {other:?}"),
        }
        cluster.canister.clear_query_hook();
        assert_eq!(found(b, "j1").await, Some((b"j1".to_vec(), false)));
    }

    // A node with another keyring reads none of the records and can seal
    // none: it claims nothing, rather than store what no other node opens.
    #[tokio::test]
    async fn a_node_on_another_keyring_shares_nothing() {
        let other = SealingKeys::parse(&format!("1:{}", "A".repeat(43))).unwrap();
        let cluster = TestCluster::with_spec(ClusterSpec {
            nodes: 2,
            node_keys: vec![(1, other)],
            ..ClusterSpec::default()
        });
        cluster.start_node(0).await;
        let _ = cluster.node(1).shared.inner().fetch_key_checks().await;
        let a = cluster.node(0).shared.deploy_share("a");
        let b = cluster.node(1).shared.deploy_share("b");
        assert!(matches!(claimed(&a, "s", "j1", 1).await, Claimed::Ours));
        assert!(b.find("j1", None, None).await.job.is_none());
        match claimed(&b, "t", "j2", 1).await {
            Claimed::Unavailable(why) => assert!(why.contains("no key to seal"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    // A snapshot load rewinds the deploy records with the rest. A node that
    // sees the new epoch tells whoever watches for it, which is how a node
    // comes to store its own records again; stored again, a record is there
    // for every node as before.
    #[tokio::test]
    async fn a_new_epoch_is_told_and_a_record_is_stored_again() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (cluster, shares) = sharing(2).await;
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        cluster.node(0).shared.on_new_epoch(move || {
            count.fetch_add(1, SeqCst);
        });
        let snapshot = cluster.canister.snapshot();
        assert!(matches!(claimed(&shares[0], "s", "j1", 1).await, Claimed::Ours));

        cluster.canister.load_snapshot(snapshot);
        cluster.canister.tick();
        assert!(shares[1].find("j1", None, None).await.job.is_none(), "gone with the load");
        cluster.node(0).shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(seen.load(SeqCst), 1, "told once, at the new epoch");
        cluster.node(0).shared.inner().replicated_fetch().await.unwrap();
        assert_eq!(seen.load(SeqCst), 1);

        shares[0].publish(&record("j1", 2, b"again"), LeaseOp::Keep).await.unwrap();
        assert_eq!(found(&shares[1], "j1").await, Some((b"again".to_vec(), false)));
        let by_asked = shares[1].find("another key", Some("asked for j1"), None).await;
        assert!(by_asked.asked.is_some(), "the pointer is stored again with it");
    }

    // A time to live past what the canister keeps is cut to it, not refused.
    #[tokio::test]
    async fn a_long_time_to_live_is_cut_to_what_the_canister_keeps() {
        let (cluster, shares) = sharing(1).await;
        let long =
            SharedRecord { ttl: Duration::from_secs(30 * 24 * 3_600), ..record("j1", 1, b"x") };
        let claimed = shares[0].claim(&long, &lease("s", "j1", 1), Takeover::default()).await;
        assert!(matches!(claimed, Claimed::Ours), "{claimed:?}");
        cluster.clock.advance(Duration::from_secs(MAX_DEPLOY_TTL - 1));
        assert!(shares[0].find("j1", None, None).await.job.is_some());
        cluster.clock.advance(Duration::from_secs(2));
        assert!(shares[0].find("j1", None, None).await.job.is_none());
    }

    // A deploy that succeeded used its upload up, and the word of that is
    // stored with its result. No node then claims another deploy of the
    // upload, under whatever job, though it never heard of the first: the
    // canister refuses the claim whole. The call that succeeded still finds
    // its deploy, another upload is claimed as ever, and once the word's
    // time is up it is no bar.
    #[tokio::test]
    async fn a_claim_of_an_upload_a_deploy_used_up_is_refused() {
        let (cluster, shares) = sharing(2).await;
        let (a, b) = (&shares[0], &shares[1]);
        let of = |job: &str, rev: u64, upload: &str| SharedRecord {
            upload: Some(upload.to_string()),
            ..record(job, rev, job.as_bytes())
        };
        let claim = |share: &Arc<dyn Shared>, record: SharedRecord| {
            let (share, lease) = (share.clone(), lease("s", &record.key, record.rev));
            async move { share.claim(&record, &lease, Takeover::default()).await }
        };
        let gives_up = |rev: u64| LeaseOp::Release { session: "s".to_string(), rev };
        // A deploy of the upload that runs, and one that ends without
        // succeeding, say nothing of it.
        assert!(matches!(claim(a, of("j1", 1, "u1")).await, Claimed::Ours));
        assert!(!b.find("j2", None, Some("u1")).await.used_up);
        a.publish(&of("j1", 2, "u1"), gives_up(1)).await.unwrap();
        assert!(!b.find("j2", None, Some("u1")).await.used_up);
        assert_eq!(cluster.canister.status().deploy_records, Some(2), "record and pointer");

        // The next one, on the other node, succeeds.
        assert!(matches!(claim(b, of("j2", 3, "u1")).await, Claimed::Ours));
        b.publish(&SharedRecord { used_up: true, ..of("j2", 4, "u1") }, gives_up(3)).await.unwrap();
        assert_eq!(cluster.canister.status().deploy_records, Some(5), "and the word");
        assert!(a.find("j3", None, Some("u1")).await.used_up);
        assert!(!a.find("j3", None, Some("u2")).await.used_up, "another upload's is not there");
        assert!(!a.find("j3", None, None).await.used_up, "and none is asked of no upload");

        // A third deploy of it, claimed by the node that never heard.
        let third = claim(a, of("j3", 5, "u1")).await;
        assert!(matches!(third, Claimed::UsedUp), "{third:?}");
        assert!(a.find("j3", None, None).await.job.is_none(), "nothing of the claim was stored");
        assert_eq!(cluster.canister.status().deploy_records, Some(5));
        // The call that succeeded is told of its deploy first.
        let same = claim(a, of("j2", 6, "u1")).await;
        assert!(matches!(same, Claimed::Began { own: false, .. }), "{same:?}");
        // The result published again leaves the word as it is.
        b.publish(&SharedRecord { used_up: true, ..of("j2", 7, "u1") }, LeaseOp::Keep)
            .await
            .unwrap();
        assert_eq!(cluster.canister.status().deploy_records, Some(5));
        // Another upload of the session is claimed as ever, and a deploy
        // that names none is held to none.
        assert!(matches!(claim(a, of("j4", 8, "u2")).await, Claimed::Ours));
        a.publish(&of("j4", 9, "u2"), gives_up(8)).await.unwrap();
        assert!(matches!(claim(a, record("j5", 10, b"j5")).await, Claimed::Ours));
        a.publish(&record("j5", 11, b"j5"), gives_up(10)).await.unwrap();

        // Kept for as long as a copy of the upload can outlive its deploy.
        cluster.clock.advance(USED_UP_FOR - Duration::from_secs(1));
        assert!(matches!(claim(a, of("j6", 12, "u1")).await, Claimed::UsedUp));
        cluster.clock.advance(Duration::from_secs(2));
        assert!(!a.find("j6", None, Some("u1")).await.used_up);
        assert!(matches!(claim(a, of("j6", 13, "u1")).await, Claimed::Ours));
    }
}
