//! Activity reports ("touches"): how this node tells the canister that a
//! session is still in use, so the idle purge does not remove it.
//!
//! Touches cost update calls, so they are sent only when they can matter:
//!
//! - **Not at all** unless [`touches_effective`] holds for the canister's idle
//!   timeout. At the 30-day default it does not (grant expiry always comes
//!   first), so by default this node makes no touch calls.
//! - **Not for a session that cannot go idle before its grant expires:** an
//!   entry is kept only while [`should_report_session_activity`] (`reported +
//!   idle + granularity + IDLE_SLACK < grant_expires_at + CLOCK_SKEW`), where
//!   `reported` is the last activity this node reported. Past that, even the
//!   earliest idle deadline the canister may hold (it caps reports at its own
//!   time, up to `CLOCK_SKEW` behind this node's) lies beyond the expiry.
//! - **Coarsely:** a session is reported again only once its activity has
//!   advanced by the [`touch_granularity`] since the last report, which the
//!   canister's idle deadline adds back, and in batches of at most
//!   [`MAX_TOUCH_BATCH`], at most [`MAX_FLUSH_BATCHES`] per flush.
//! - **Promptly when a session comes back after a long idle period:** once its
//!   reported activity is old enough that the canister could evict it (its
//!   namespace or the whole store being at its cap) before the next periodic
//!   flush lands ([`should_report_session_activity_promptly`]),
//!   [`TouchMap::note`] says so, and the sync loop flushes on its next round
//!   instead (but no sooner than `PROMPT_FLUSH_SPACING` after the previous
//!   flush).
//!   Such a session's report is among the stalest, so it goes in the first
//!   batch.
//!
//! A session stays tracked until its grant expires even once no report can
//! matter for it any more, so that what it last reported keeps suppressing new
//! reports: dropping it would let its next request seed it afresh from an older
//! value and send one needless touch per flush. Whether a report can matter is
//! re-judged on every call, under the idle timeout of that call, since a lowered
//! timeout can make it matter again.
//!
//! The map is bounded at [`TOUCH_CAP`] sessions, evicting the soonest-expiring
//! 1% when full. Losing an entry loses at most one report: the session's next
//! request records it again.
//!
//! As in the mirror, every method takes the time it judges by (seconds, the
//! shared-mode clock), and the state sits behind a `std::sync::Mutex` never held
//! across an `.await`.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use imcp2_session_api::{
    should_report_session_activity, should_report_session_activity_promptly, touch_granularity,
    touches_effective, Key, Touch, CLOCK_SKEW, MAX_TOUCH_BATCH,
};

use super::mirror::lock;

/// The most sessions tracked. About 100 B each, so the cap is about 20 MB.
pub(crate) const TOUCH_CAP: usize = 200_000;

/// The most batches one flush sends ([`MAX_FLUSH_BATCHES`] ×
/// [`MAX_TOUCH_BATCH`] = 50 000 touches): bounds the update calls of one flush.
/// What does not fit waits for the next, stalest first.
pub(crate) const MAX_FLUSH_BATCHES: usize = 25;

/// One session's activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TouchState {
    /// The latest request seen for the session (node clock, seconds).
    last_seen_s: u64,
    /// The latest activity the canister is known to hold.
    reported_s: u64,
    /// The session's grant expiry: the entry is useless past it.
    grant_expires_at: u64,
}

/// Pending activity reports, per session. See the [module docs](self).
pub(crate) struct TouchMap {
    /// The most entries held; at least 1.
    cap: usize,
    state: Mutex<State>,
}

struct State {
    entries: HashMap<[u8; 32], TouchState>,
    /// `(grant_expires_at, key)` of every entry: the prune and eviction order.
    by_expiry: BTreeSet<(u64, [u8; 32])>,
}

impl TouchMap {
    /// An empty map holding at most [`TOUCH_CAP`] sessions.
    pub(crate) fn new() -> Self {
        Self::with_cap(TOUCH_CAP)
    }

    /// An empty map holding at most `cap` sessions (at least 1).
    fn with_cap(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            state: Mutex::new(State { entries: HashMap::new(), by_expiry: BTreeSet::new() }),
        }
    }

    /// Note a request of the session under `key` at `now_s`.
    ///
    /// A no-op unless touches are effective under `idle_timeout_secs` and a
    /// report could still move the session's idle deadline before
    /// `grant_expires_at`. `seed_reported_s` is what the canister is known to
    /// hold for a session not tracked yet (its last activity, or its consumption
    /// time); a tracked session judges by its own reported value.
    ///
    /// Returns whether the activity should be reported at once rather than at
    /// the next periodic flush ([`should_report_session_activity_promptly`]):
    /// the session's reported activity is old enough that the canister could
    /// evict it at a full namespace before that flush lands. The caller then
    /// asks the sync loop for a prompt flush. A session seen here for the first time is judged by
    /// `seed_reported_s`, which may be older than what another node reported
    /// since; its report is then only sent sooner, not added.
    pub(crate) fn note(
        &self,
        key: &[u8; 32],
        now_s: u64,
        grant_expires_at: u64,
        seed_reported_s: u64,
        idle_timeout_secs: u64,
    ) -> bool {
        if !touches_effective(idle_timeout_secs) || now_s >= grant_expires_at {
            return false;
        }
        let mut state = lock(&self.state);
        let held = state.entries.get(key).map(|held| held.rebased(now_s));
        let reported_s = held.map_or(seed_reported_s, |held| held.reported_s);
        if !should_report_session_activity(reported_s, grant_expires_at, idle_timeout_secs) {
            return false;
        }
        let prompt = should_report_session_activity_promptly(now_s, reported_s, idle_timeout_secs);
        if let Some(held) = held {
            if held.grant_expires_at != grant_expires_at {
                state.by_expiry.remove(&(held.grant_expires_at, *key));
                state.by_expiry.insert((grant_expires_at, *key));
            }
            let entry = TouchState {
                last_seen_s: held.last_seen_s.max(now_s),
                reported_s,
                grant_expires_at,
            };
            state.entries.insert(*key, entry);
            return prompt;
        }
        if state.entries.len() >= self.cap {
            state.prune(now_s);
        }
        if state.entries.len() >= self.cap {
            // The soonest-expiring 1%: the entries with the least time left to
            // matter, and a batch at a time so a full map is not re-sorted per
            // request.
            for _ in 0..(self.cap / 100).max(1) {
                let Some((_, evicted)) = state.by_expiry.pop_first() else { break };
                state.entries.remove(&evicted);
            }
        }
        state.by_expiry.insert((grant_expires_at, *key));
        state.entries.insert(*key, TouchState { last_seen_s: now_s, reported_s, grant_expires_at });
        prompt
    }

    /// The touches to send now, in batches for `touch_sessions`: every session
    /// [due](TouchState::due) under `idle_timeout_secs`, stalest report first,
    /// at most [`MAX_FLUSH_BATCHES`] batches of [`MAX_TOUCH_BATCH`]. Nothing is
    /// marked: call [`Self::mark_reported`] with each batch the canister
    /// accepted.
    ///
    /// Drops expired sessions on the way and, when touches are not effective
    /// under `idle_timeout_secs`, everything: nothing will be sent, and a
    /// session's next request seeds it again should that change.
    pub(crate) fn next_flush(&self, now_s: u64, idle_timeout_secs: u64) -> Vec<Vec<Touch>> {
        let mut state = lock(&self.state);
        if !touches_effective(idle_timeout_secs) {
            state.entries.clear();
            state.by_expiry.clear();
            return Vec::new();
        }
        state.prune(now_s);
        let mut due: Vec<(u64, [u8; 32], u64)> = state
            .entries
            .iter()
            .filter(|(_, e)| e.due(idle_timeout_secs))
            .map(|(key, e)| (e.reported_s, *key, e.last_seen_s))
            .collect();
        due.sort_unstable();
        due.truncate(MAX_FLUSH_BATCHES * MAX_TOUCH_BATCH);
        due.chunks(MAX_TOUCH_BATCH)
            .map(|batch| {
                batch
                    .iter()
                    .map(|(_, key, last_seen_s)| Touch {
                        key: key.to_vec(),
                        last_active_at: *last_seen_s,
                    })
                    .collect()
            })
            .collect()
    }

    /// Record that the canister accepted `batch`: each session's reported
    /// activity becomes the value sent (never lower than before). Activity
    /// noted while the batch was in flight stays pending.
    pub(crate) fn mark_reported(&self, batch: &[Touch]) {
        let mut state = lock(&self.state);
        for touch in batch {
            let Ok(key) = <[u8; 32]>::try_from(touch.key.as_slice()) else { continue };
            if let Some(entry) = state.entries.get_mut(&key) {
                entry.reported_s = entry.reported_s.max(touch.last_active_at);
            }
        }
    }

    /// Stop tracking the sessions the canister reported `unknown`: deleted,
    /// expired or never stored, so touching them can never succeed.
    pub(crate) fn drop_unknown(&self, keys: &[Key]) {
        let mut state = lock(&self.state);
        for key in keys {
            let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else { continue };
            if let Some(entry) = state.entries.remove(&key) {
                state.by_expiry.remove(&(entry.grant_expires_at, key));
            }
        }
    }

    /// Forget what was reported, on an epoch change: the restored canister
    /// lost the reports made after its snapshot, so every tracked session's
    /// activity is sent again.
    pub(crate) fn reset_reported(&self) {
        for entry in lock(&self.state).entries.values_mut() {
            entry.reported_s = 0;
        }
    }

    /// Drop the sessions whose grant expired (`grant_expires_at <= now_s`).
    /// Returns how many.
    pub(crate) fn prune(&self, now_s: u64) -> usize {
        lock(&self.state).prune(now_s)
    }

    /// How many sessions are [due](TouchState::due) under `idle_timeout_secs`,
    /// for the `touch_backlog` gauge: it drains with every successful flush, so
    /// growth means flushes are failing (or outpaced).
    pub(crate) fn backlog(&self, idle_timeout_secs: u64) -> usize {
        if !touches_effective(idle_timeout_secs) {
            return 0;
        }
        lock(&self.state).entries.values().filter(|e| e.due(idle_timeout_secs)).count()
    }

    /// The state of the session under `key`.
    #[cfg(test)]
    fn get(&self, key: &[u8; 32]) -> Option<TouchState> {
        lock(&self.state).entries.get(key).copied()
    }

    /// How many sessions are tracked.
    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.state).entries.len()
    }
}

impl TouchState {
    /// This entry as seen from `now_s`, after the node's clock may have been
    /// stepped back: when a stamp lies more than [`CLOCK_SKEW`] in the future,
    /// both are brought back to at most `now_s`.
    ///
    /// Both stamps are wall-clock seconds, because they are what the canister
    /// is sent. Left in the future after a backward step of Δ, they would hold
    /// back every report of this session for Δ (a request no longer moves
    /// `last_seen_s`, and `due` waits for it to pass `reported_s` by the
    /// granularity), long enough under a short idle timeout for the canister
    /// to purge a session in use. Rebased, the session reports again one
    /// granularity after the step is noticed, as after any report. Nothing is
    /// lost: the canister capped what it was sent at its own time, so it holds
    /// no activity later than `now_s`.
    ///
    /// The tolerance keeps requests noted a moment out of order (concurrent
    /// requests read the clock before they take the lock) from moving the
    /// activity backwards; a step that small delays a report by at most as
    /// much. On a clock that never steps back this changes nothing.
    fn rebased(self, now_s: u64) -> Self {
        let horizon = now_s.saturating_add(CLOCK_SKEW);
        if self.last_seen_s <= horizon && self.reported_s <= horizon {
            return self;
        }
        Self {
            last_seen_s: self.last_seen_s.min(now_s),
            reported_s: self.reported_s.min(now_s),
            ..self
        }
    }

    /// Whether this session's activity should be reported under
    /// `idle_timeout_secs`: it advanced by at least the [`touch_granularity`]
    /// since the last report, and a report can still move the idle deadline
    /// before the grant expires.
    fn due(&self, idle_timeout_secs: u64) -> bool {
        self.last_seen_s >= self.reported_s.saturating_add(touch_granularity(idle_timeout_secs))
            && should_report_session_activity(
                self.reported_s,
                self.grant_expires_at,
                idle_timeout_secs,
            )
    }
}

impl State {
    fn prune(&mut self, now_s: u64) -> usize {
        let mut pruned = 0;
        while let Some(&(expiry, key)) = self.by_expiry.first() {
            if expiry > now_s {
                break;
            }
            self.by_expiry.pop_first();
            if self.entries.remove(&key).is_some() {
                pruned += 1;
            }
        }
        pruned
    }
}

#[cfg(test)]
mod tests {
    use imcp2_session_api::{DEFAULT_IDLE_TIMEOUT, IDLE_SLACK, MIN_IDLE_TIMEOUT};

    use super::*;

    const T0: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;
    /// An idle timeout under which touches are effective.
    const IDLE: u64 = 7 * DAY;
    /// `touch_granularity(IDLE)`: 3.5 h.
    const GRAN: u64 = IDLE / 48;
    /// `IDLE + GRAN + IDLE_SLACK`: how long after its last report a session is idle.
    const SPAN: u64 = IDLE + GRAN + IDLE_SLACK;
    /// A 30-day grant from `T0`.
    const GRANT: u64 = T0 + 30 * DAY;

    fn key(n: u32) -> [u8; 32] {
        let mut key = [0xAB; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        key
    }

    /// The keys of every touch, flattened.
    fn keys(batches: &[Vec<Touch>]) -> Vec<Vec<u8>> {
        batches.iter().flatten().map(|t| t.key.clone()).collect()
    }

    // The node's clock is stepped back by a day after a report: a request
    // must still lead to a report one granularity later, not a day later
    // (by then a short idle timeout could have purged the session in use).
    #[test]
    fn a_backward_clock_step_does_not_hold_back_the_next_report() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0, GRANT, T0, IDLE);
        touches.note(&key(1), T0 + GRAN, GRANT, T0, IDLE);
        let sent = touches.next_flush(T0 + GRAN, IDLE);
        assert_eq!(keys(&sent), vec![key(1).to_vec()]);
        touches.mark_reported(&sent[0]);

        let stepped = T0 + GRAN - DAY;
        touches.note(&key(1), stepped, GRANT, T0, IDLE);
        assert_eq!(
            touches.get(&key(1)),
            Some(TouchState { last_seen_s: stepped, reported_s: stepped, grant_expires_at: GRANT }),
            "rebased onto the stepped clock"
        );
        assert!(touches.next_flush(stepped, IDLE).is_empty(), "nothing new to report yet");
        touches.note(&key(1), stepped + GRAN, GRANT, T0, IDLE);
        let sent = touches.next_flush(stepped + GRAN, IDLE);
        assert_eq!(sent.len(), 1, "one granularity after the step, not a day");
        assert_eq!(sent[0][0].last_active_at, stepped + GRAN);
    }

    #[test]
    fn the_constants_match_the_rules() {
        assert_eq!(touch_granularity(IDLE), GRAN);
        assert!(touches_effective(IDLE));
    }

    #[test]
    fn nothing_is_noted_when_touches_cannot_matter() {
        let touches = TouchMap::new();
        // The default idle timeout never fires before grant expiry.
        touches.note(&key(1), T0, GRANT, T0, DEFAULT_IDLE_TIMEOUT);
        // An expired grant has nothing left to keep.
        touches.note(&key(2), GRANT, GRANT, T0, IDLE);
        assert_eq!(touches.len(), 0);
        assert!(touches.next_flush(T0 + DAY, DEFAULT_IDLE_TIMEOUT).is_empty());
    }

    // Noted only while `reported + idle + gran + slack < grant_expires_at +
    // CLOCK_SKEW` (`should_report_session_activity`).
    #[test]
    fn a_session_is_noted_only_while_a_report_can_move_its_deadline() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0, T0 + SPAN - CLOCK_SKEW, T0, IDLE);
        assert_eq!(touches.len(), 0, "even a deadline CLOCK_SKEW early falls at the expiry");
        // Within the skew: the canister may hold the report up to CLOCK_SKEW
        // earlier than this node's clock says, so it may still matter.
        touches.note(&key(2), T0, T0 + SPAN - CLOCK_SKEW + 1, T0, IDLE);
        assert_eq!(touches.len(), 1);
        touches.note(&key(1), T0, T0 + SPAN + 1, T0, IDLE);
        assert_eq!(
            touches.get(&key(1)),
            Some(TouchState { last_seen_s: T0, reported_s: T0, grant_expires_at: T0 + SPAN + 1 })
        );

        // A tracked session keeps its own reported value over the seed.
        touches.note(&key(1), T0 + 5, T0 + SPAN + 1, T0 + 100, IDLE);
        assert_eq!(touches.get(&key(1)).unwrap().reported_s, T0);
        assert_eq!(touches.get(&key(1)).unwrap().last_seen_s, T0 + 5);
        // Activity never moves backwards.
        touches.note(&key(1), T0 + 1, T0 + SPAN + 1, T0, IDLE);
        assert_eq!(touches.get(&key(1)).unwrap().last_seen_s, T0 + 5);
    }

    // A note asks for a prompt report exactly once the reported activity is
    // `granularity + MIN_EVICT_IDLE - 2 * CLOCK_SKEW` old
    // (`should_report_session_activity_promptly`), and stops asking once the
    // report is marked.
    #[test]
    fn a_note_asks_for_a_prompt_report_once_the_session_could_be_evicted_first() {
        use imcp2_session_api::MIN_EVICT_IDLE;
        let threshold = GRAN + MIN_EVICT_IDLE - 2 * CLOCK_SKEW;
        let touches = TouchMap::new();
        assert!(!touches.note(&key(1), T0 + threshold - 1, GRANT, T0, IDLE));
        assert!(touches.note(&key(2), T0 + threshold, GRANT, T0, IDLE));
        // Asked again until the report lands...
        assert!(touches.note(&key(2), T0 + threshold + 1, GRANT, T0, IDLE));
        let batches = touches.next_flush(T0 + threshold + 1, IDLE);
        assert_eq!(keys(&batches), vec![key(1).to_vec(), key(2).to_vec()]);
        touches.mark_reported(&batches[0]);
        // ...and not after it.
        assert!(!touches.note(&key(2), T0 + threshold + 2, GRANT, T0, IDLE));
        // Never while touches cannot matter.
        let defaults = TouchMap::new();
        assert!(!defaults.note(&key(3), T0 + 30 * DAY, GRANT, T0, DEFAULT_IDLE_TIMEOUT));
    }

    #[test]
    fn a_flush_reports_activity_that_advanced_by_the_granularity() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0 + GRAN - 1, GRANT, T0, IDLE);
        touches.note(&key(2), T0 + GRAN, GRANT, T0, IDLE);
        let batches = touches.next_flush(T0 + GRAN, IDLE);
        assert_eq!(batches, vec![vec![Touch { key: key(2).to_vec(), last_active_at: T0 + GRAN }]]);
        assert_eq!(touches.backlog(IDLE), 1, "nothing is marked before the canister accepts");

        touches.mark_reported(&batches[0]);
        assert_eq!(touches.get(&key(2)).unwrap().reported_s, T0 + GRAN);
        assert_eq!(touches.backlog(IDLE), 0);
        assert!(touches.next_flush(T0 + GRAN, IDLE).is_empty());

        // More activity, one granularity on: due again.
        touches.note(&key(2), T0 + 2 * GRAN, GRANT, T0, IDLE);
        assert_eq!(keys(&touches.next_flush(T0 + 2 * GRAN, IDLE)), vec![key(2).to_vec()]);
    }

    // A late or repeated acknowledgement never lowers what was reported, and
    // activity noted while a batch was in flight stays pending.
    #[test]
    fn marking_only_raises_the_reported_activity() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0 + GRAN, GRANT, T0, IDLE);
        let batch = touches.next_flush(T0 + GRAN, IDLE).remove(0);
        touches.note(&key(1), T0 + GRAN + 10, GRANT, T0, IDLE);
        touches.mark_reported(&batch);
        assert_eq!(
            touches.get(&key(1)),
            Some(TouchState {
                last_seen_s: T0 + GRAN + 10,
                reported_s: T0 + GRAN,
                grant_expires_at: GRANT
            })
        );
        touches.mark_reported(&[Touch { key: key(1).to_vec(), last_active_at: T0 }]);
        assert_eq!(touches.get(&key(1)).unwrap().reported_s, T0 + GRAN);
        // Malformed or unknown keys are ignored.
        touches.mark_reported(&[Touch { key: vec![1, 2, 3], last_active_at: T0 + DAY }]);
        touches.mark_reported(&[Touch { key: key(9).to_vec(), last_active_at: T0 + DAY }]);
        assert_eq!(touches.len(), 1);
    }

    // Once a report pushed the idle deadline past the expiry, nothing more is
    // sent for the session, and its stale seed cannot restart it; a lowered idle
    // timeout makes its reports matter again.
    #[test]
    fn a_session_whose_deadline_passed_its_expiry_sends_nothing_more() {
        let touches = TouchMap::new();
        let grant = T0 + 2 * GRAN + SPAN - CLOCK_SKEW;
        touches.note(&key(1), T0 + GRAN, grant, T0, IDLE);
        let batch = touches.next_flush(T0 + GRAN, IDLE).remove(0);
        touches.mark_reported(&batch);
        // reported + SPAN = grant + CLOCK_SKEW - GRAN: still worth reporting.
        touches.note(&key(1), T0 + 2 * GRAN, grant, T0, IDLE);
        let batch = touches.next_flush(T0 + 2 * GRAN, IDLE).remove(0);
        touches.mark_reported(&batch);
        // reported + SPAN = grant + CLOCK_SKEW: no report can matter any more.
        touches.note(&key(1), T0 + 3 * GRAN, grant, T0, IDLE);
        assert_eq!(touches.get(&key(1)).unwrap().last_seen_s, T0 + 2 * GRAN, "not even noted");
        assert!(touches.next_flush(T0 + 3 * GRAN, IDLE).is_empty());
        assert_eq!(touches.backlog(IDLE), 0);
        assert_eq!(touches.len(), 1, "kept, so its old seed cannot restart it");

        touches.note(&key(1), T0 + 3 * GRAN, grant, T0, MIN_IDLE_TIMEOUT);
        assert_eq!(touches.backlog(MIN_IDLE_TIMEOUT), 1);
        assert_eq!(
            touches.next_flush(T0 + 3 * GRAN, MIN_IDLE_TIMEOUT),
            vec![vec![Touch { key: key(1).to_vec(), last_active_at: T0 + 3 * GRAN }]]
        );
    }

    #[test]
    fn flushes_are_batched_bounded_and_stalest_first() {
        let touches = TouchMap::new();
        let total = (MAX_FLUSH_BATCHES * MAX_TOUCH_BATCH + 5) as u32;
        // Seeded reports one second apart, the stalest last.
        for n in 0..total {
            touches.note(&key(n), T0 + DAY, GRANT, T0 + u64::from(total - n), IDLE);
        }
        let batches = touches.next_flush(T0 + DAY, IDLE);
        assert_eq!(batches.len(), MAX_FLUSH_BATCHES);
        assert!(batches.iter().all(|b| b.len() == MAX_TOUCH_BATCH));
        let sent = keys(&batches);
        assert_eq!(sent.first(), Some(&key(total - 1).to_vec()), "the stalest first");
        for left_out in 0..5 {
            assert!(!sent.contains(&key(left_out).to_vec()), "the freshest wait");
        }
        for batch in &batches {
            touches.mark_reported(batch);
        }
        assert_eq!(keys(&touches.next_flush(T0 + DAY, IDLE)).len(), 5);
    }

    #[test]
    fn unknown_sessions_are_dropped() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0 + GRAN, GRANT, T0, IDLE);
        touches.note(&key(2), T0 + GRAN, GRANT, T0, IDLE);
        touches.drop_unknown(&[key(1).to_vec(), vec![0; 3], key(7).to_vec()]);
        assert_eq!(touches.get(&key(1)), None);
        assert_eq!(keys(&touches.next_flush(T0 + GRAN, IDLE)), vec![key(2).to_vec()]);
    }

    // After an epoch change every tracked session's activity goes out again,
    // even what was already reported to the canister before its restore.
    #[test]
    fn a_reset_resends_reported_activity() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0 + GRAN, GRANT, T0, IDLE);
        let batch = touches.next_flush(T0 + GRAN, IDLE).remove(0);
        touches.mark_reported(&batch);
        assert!(touches.next_flush(T0 + GRAN, IDLE).is_empty());
        assert_eq!(touches.backlog(IDLE), 0);

        touches.reset_reported();
        assert_eq!(touches.backlog(IDLE), 1);
        assert_eq!(keys(&touches.next_flush(T0 + GRAN, IDLE)), vec![key(1).to_vec()]);
    }

    #[test]
    fn expired_sessions_are_pruned() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0, T0 + SPAN + 10, T0, IDLE);
        touches.note(&key(2), T0, GRANT, T0, IDLE);
        assert_eq!(touches.prune(T0 + SPAN + 9), 0);
        assert_eq!(touches.prune(T0 + SPAN + 10), 1);
        assert_eq!(touches.get(&key(1)), None);
        assert!(touches.get(&key(2)).is_some());
        // A flush prunes too.
        assert!(touches.next_flush(GRANT, IDLE).is_empty());
        assert_eq!(touches.len(), 0);
    }

    // A full map first drops expired sessions, then the soonest-expiring 1%.
    #[test]
    fn a_full_map_evicts_the_soonest_expiring_percent() {
        let touches = TouchMap::with_cap(200);
        for n in 0..200 {
            touches.note(&key(n), T0, GRANT + u64::from(n), T0, IDLE);
        }
        touches.note(&key(1_000), T0, GRANT + 1_000, T0, IDLE);
        assert_eq!(touches.len(), 199);
        assert_eq!(touches.get(&key(0)), None);
        assert_eq!(touches.get(&key(1)), None);
        assert!(touches.get(&key(2)).is_some());
        assert!(touches.get(&key(1_000)).is_some());

        // A tracked session is updated in place, evicting nothing.
        touches.note(&key(1_001), T0, GRANT + 1_001, T0, IDLE);
        touches.note(&key(1_001), T0 + 1, GRANT + 1_001, T0, IDLE);
        assert_eq!(touches.len(), 200);

        // Expired sessions go before live ones.
        let small = TouchMap::with_cap(2);
        small.note(&key(1), T0, T0 + SPAN + 10, T0, IDLE);
        small.note(&key(2), T0, GRANT, T0, IDLE);
        small.note(&key(3), T0 + SPAN + 10, GRANT + 1, T0, IDLE);
        assert_eq!(small.get(&key(1)), None);
        assert!(small.get(&key(2)).is_some() && small.get(&key(3)).is_some());
    }

    #[test]
    fn touches_become_ineffective_and_the_map_empties() {
        let touches = TouchMap::new();
        touches.note(&key(1), T0 + GRAN, GRANT, T0, IDLE);
        assert_eq!(touches.backlog(DEFAULT_IDLE_TIMEOUT), 0);
        assert!(touches.next_flush(T0 + GRAN, DEFAULT_IDLE_TIMEOUT).is_empty());
        assert_eq!(touches.len(), 0);
        assert_eq!(touches.backlog(IDLE), 0);

        // The shortest idle timeout uses the finest granularity.
        let gran = touch_granularity(MIN_IDLE_TIMEOUT);
        touches.note(&key(2), T0 + gran, GRANT, T0, MIN_IDLE_TIMEOUT);
        assert_eq!(keys(&touches.next_flush(T0 + gran, MIN_IDLE_TIMEOUT)), vec![key(2).to_vec()]);
    }
}
