//! What the canister's own **canister history** says about snapshot loads:
//! the signal behind the restore check in the wasm.
//!
//! # Why not `ic0.canister_version`
//!
//! The interface spec guarantees the canister version is incremented on every
//! change of the canister's code, settings, running status, cycles balance or
//! memory, which includes every successful update, replicated query, response
//! callback and timer, and allows the system to increment it at any time. A
//! watermark compared against it would see a "change" on practically every
//! message: the epoch would move (and every backend resync) on every write, and
//! the idle floor would never stop rising, so nothing would ever be idle. And no
//! value of the version can tell a rewound state from a merely quiet one: a
//! snapshot load restores both memories byte for byte, and the version only
//! says that *something* happened since.
//!
//! The canister history can tell. The management canister's `canister_info`
//! lists the recent changes (creation, code deployment, **snapshot load**,
//! controllers change, renaming) and their total count, and none of it is part
//! of a snapshot. The state keeps, as its restore watermark, how many changes it
//! has already examined; the purge timer probes the history and, when a change
//! past the watermark is a snapshot load, runs the restore check
//! ([`State::observe_history`](crate::State)). An upgrade or a controllers
//! change is just examined and passed over, so neither costs the backends a
//! resync, and a snapshot load followed by an upgrade is still caught.
//!
//! The reply is decoded generically ([`IDLArgs`]), not into a fixed Rust enum
//! of change kinds: a kind the IC adds later must not make every probe fail.

use candid::{idl_hash, CandidType, IDLArgs, IDLValue, Principal};

/// The management canister method the probe calls.
pub(crate) const CANISTER_INFO: &str = "canister_info";

/// How many of the most recent changes a probe asks for: the most the IC
/// guarantees to keep. More unexamined changes than this (only possible after a
/// long outage of the purge timer) cannot be checked, and count as a load.
pub(crate) const HISTORY_WINDOW: u64 = 20;

/// The argument of `canister_info` (management canister interface).
#[derive(CandidType, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanisterInfoArgs {
    pub canister_id: Principal,
    pub num_requested_changes: Option<u64>,
}

impl CanisterInfoArgs {
    /// The probe's request for this canister's own recent history.
    pub(crate) fn probe(canister_id: Principal) -> Self {
        CanisterInfoArgs { canister_id, num_requested_changes: Some(HISTORY_WINDOW) }
    }
}

/// The part of a `canister_info` reply the restore check needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct History {
    /// `total_num_changes`: every change ever recorded. It only grows (a
    /// canister renaming aside), and a snapshot load cannot rewind it.
    pub total_changes: u64,
    /// For each of the most recent changes, oldest first (the last one is
    /// change number `total_changes - 1`): whether it loaded a snapshot.
    pub recent_loads: Vec<bool>,
}

impl History {
    /// Decodes a `canister_info` reply.
    pub(crate) fn from_candid(reply: &[u8]) -> Result<History, String> {
        let args = IDLArgs::from_bytes(reply).map_err(|e| format!("not Candid: {e}"))?;
        let [info] = args.args.as_slice() else {
            return Err(format!("expected one value, got {}", args.args.len()));
        };
        let total = field(info, "total_num_changes")?;
        let total_changes = match total {
            IDLValue::Nat64(n) => *n,
            IDLValue::Nat(n) => {
                u64::try_from(&n.0).map_err(|_| format!("total_num_changes: {n} is too large"))?
            }
            other => return Err(format!("total_num_changes: not a number: {other:?}")),
        };
        let IDLValue::Vec(changes) = field(info, "recent_changes")? else {
            return Err("recent_changes: not a vector".into());
        };
        let load = idl_hash("load_snapshot");
        let recent_loads = changes
            .iter()
            .map(|change| match field(change, "details")? {
                IDLValue::Variant(v) => Ok(v.0.id.get_id() == load),
                other => Err(format!("details: not a variant: {other:?}")),
            })
            .collect::<Result<_, String>>()?;
        Ok(History { total_changes, recent_loads })
    }

    /// Whether a snapshot may have been loaded after the first `seen` changes
    /// (`seen < total_changes`): one of the newer changes is a load, or some of
    /// them are no longer in view, which has to be assumed to hide one.
    pub(crate) fn loaded_since(&self, seen: u64) -> bool {
        let unseen = self.total_changes.saturating_sub(seen);
        match usize::try_from(unseen) {
            Ok(n) if n <= self.recent_loads.len() => {
                self.recent_loads[self.recent_loads.len() - n..].contains(&true)
            }
            _ => true,
        }
    }
}

/// The field `name` of record `value`.
fn field<'a>(value: &'a IDLValue, name: &str) -> Result<&'a IDLValue, String> {
    let IDLValue::Record(fields) = value else {
        return Err(format!("expected a record holding {name}"));
    };
    let id = idl_hash(name);
    fields
        .iter()
        .find(|f| f.id.get_id() == id)
        .map(|f| &f.val)
        .ok_or_else(|| format!("{name}: missing"))
}

#[cfg(test)]
mod tests {
    use candid::{encode_one, Nat};

    use super::*;

    // The reply type of the management canister's `canister_info`, as in its
    // `ic.did`, plus a change kind the IC might add later.

    #[derive(CandidType)]
    struct InfoReply {
        recent_changes: Vec<Change>,
        total_num_changes: u64,
        module_hash: Option<Vec<u8>>,
        controllers: Vec<Principal>,
    }

    #[derive(CandidType)]
    struct Change {
        timestamp_nanos: u64,
        canister_version: u64,
        origin: Origin,
        details: Details,
    }

    #[derive(CandidType)]
    #[allow(non_camel_case_types)]
    enum Origin {
        from_user { user_id: Principal },
    }

    #[derive(CandidType)]
    #[allow(non_camel_case_types)]
    enum Details {
        creation {
            controllers: Vec<Principal>,
            environment_variables_hash: Option<Vec<u8>>,
        },
        code_uninstall,
        code_deployment {
            mode: Mode,
            module_hash: Vec<u8>,
        },
        load_snapshot {
            from_canister_id: Option<Principal>,
            snapshot_id: Vec<u8>,
            canister_version: u64,
            taken_at_timestamp: u64,
            source: Source,
        },
        controllers_change {
            controllers: Vec<Principal>,
        },
        some_future_change {
            anything: String,
        },
    }

    #[derive(CandidType)]
    #[allow(non_camel_case_types)]
    enum Mode {
        upgrade,
    }

    #[derive(CandidType)]
    #[allow(non_camel_case_types)]
    enum Source {
        taken_from_canister(candid::Reserved),
    }

    fn change(details: Details) -> Change {
        Change {
            timestamp_nanos: 1,
            canister_version: 2,
            origin: Origin::from_user { user_id: Principal::anonymous() },
            details,
        }
    }

    fn reply(total: u64, details: Vec<Details>) -> Vec<u8> {
        encode_one(InfoReply {
            recent_changes: details.into_iter().map(change).collect(),
            total_num_changes: total,
            module_hash: Some(vec![7; 32]),
            controllers: vec![Principal::anonymous()],
        })
        .unwrap()
    }

    #[test]
    fn a_reply_decodes_to_the_load_flags_oldest_first() {
        let bytes = reply(
            9,
            vec![
                Details::creation { controllers: vec![], environment_variables_hash: None },
                Details::code_deployment { mode: Mode::upgrade, module_hash: vec![1; 32] },
                Details::load_snapshot {
                    from_canister_id: None,
                    snapshot_id: vec![3; 8],
                    canister_version: 4,
                    taken_at_timestamp: 5,
                    source: Source::taken_from_canister(candid::Reserved),
                },
                Details::code_uninstall,
                Details::controllers_change { controllers: vec![] },
                // A change kind this module does not know does not break it.
                Details::some_future_change { anything: "x".into() },
            ],
        );
        assert_eq!(
            History::from_candid(&bytes),
            Ok(History {
                total_changes: 9,
                recent_loads: vec![false, false, true, false, false, false],
            })
        );
        // `total_num_changes` as a `nat` decodes too.
        #[derive(CandidType)]
        struct Wide {
            total_num_changes: Nat,
            recent_changes: Vec<Change>,
        }
        let wide =
            encode_one(Wide { total_num_changes: Nat::from(3u8), recent_changes: vec![] }).unwrap();
        assert_eq!(History::from_candid(&wide).map(|h| h.total_changes), Ok(3));
    }

    #[test]
    fn malformed_replies_are_refused() {
        assert!(History::from_candid(b"garbage").is_err());
        assert!(History::from_candid(&encode_one(5u64).unwrap()).is_err());
        #[derive(CandidType)]
        struct NoChanges {
            total_num_changes: u64,
        }
        let err = History::from_candid(&encode_one(NoChanges { total_num_changes: 1 }).unwrap());
        assert_eq!(err, Err("recent_changes: missing".into()));
    }

    #[test]
    fn a_load_counts_only_among_the_unseen_changes() {
        // Changes 0..=5; change 3 is a load.
        let history = History {
            total_changes: 6,
            recent_loads: vec![false, false, false, true, false, false],
        };
        assert!(!history.loaded_since(5));
        assert!(!history.loaded_since(4));
        assert!(history.loaded_since(3));
        assert!(history.loaded_since(0));
        // Only the last four changes are in view: older unseen ones might hide a load.
        let partial = History { total_changes: 6, recent_loads: vec![false; 4] };
        assert!(!partial.loaded_since(2));
        assert!(partial.loaded_since(1));
    }

    #[test]
    fn the_probe_asks_for_the_guaranteed_window() {
        let me = Principal::from_slice(&[1; 10]);
        let args = CanisterInfoArgs::probe(me);
        assert_eq!(args, CanisterInfoArgs { canister_id: me, num_requested_changes: Some(20) });
    }
}
