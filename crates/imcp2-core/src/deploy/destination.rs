//! Where a deploy lands, and the preconditions that decide it.
//!
//! **One bundle, one engine.** An app belongs to a single Cloud Engine, or
//! to the public Internet Computer, and to nothing else. Two reasons, and
//! they are separate checks here because they fail for separate causes:
//!
//! - A deploy signs as ONE identity, and the identity an engine knows (the
//!   user's Open Cloud console principal) is not the one the public
//!   Internet Computer's canisters answer to (their `cli.id.ai` principal).
//!   A deploy spanning both could create on the engine and then fail,
//!   halfway, on an upgrade it was never going to be allowed to make.
//! - Two engines enrol separately, and a canister there answers to the
//!   identity that created it, so one app spread over two can never be
//!   deployed or upgraded as a whole. Nothing downstream would notice
//!   either: the console principal is the SAME at every engine, so a deploy
//!   spanning two would be signed acceptably at both and leave the app half
//!   on each.
//!
//! A deploy that can create anything must also KNOW where every target is:
//! see [`Target::existing`]. Only when nothing can be created is a subnet
//! whose type the Internet Computer does not certify safe to read as the
//! public Internet Computer.
//!
//! **One engine, one account.** A deploy on an engine must sign as the
//! anchor's UNNAMED Internet Identity account at the console origin, not
//! as whichever account the user has made their default there: see
//! [`Destination::accepts_account`].
//!
//! The second reason above is why [`OneEngine`] exists rather than a bare [`Principal`].
//! Its field is private to this module and [`Destination::of`] is the only
//! thing that builds one, so holding an `OneEngine` anywhere downstream is
//! itself the evidence that every target of that deploy was checked and
//! found to be on that engine and no other. A later change that forgets the
//! check cannot produce the value to go with it.

use candid::Principal;

use super::{console_origin, CLI_ORIGIN};

/// Somewhere a deploy's identity has to work, named for a refusal: the
/// subnet it will create on, and each canister it will upgrade where that
/// canister already is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Target {
    /// How a refusal names this target to the user.
    what: String,
    /// The Cloud Engine's subnet this target is on, or `None` for the
    /// public Internet Computer.
    engine: Option<Principal>,
}

impl Target {
    /// The subnet a deploy would create on, or the refusal when the
    /// Internet Computer did not say what kind of subnet it is.
    ///
    /// Creating is the one step of a deploy that cannot be taken back. Read
    /// an engine's subnet as public here and the deploy creates canisters as
    /// the `cli.id.ai` identity on an engine that gives whoever created a
    /// canister its only controller — canisters the console identity, which
    /// every later deploy there signs as, can never upgrade. So where the
    /// type is unknown this stops rather than guesses, which is the same
    /// rule the lookups themselves follow when they fail.
    pub(super) fn creating(subnet: Principal, engine: Option<bool>) -> Result<Self, String> {
        match engine {
            Some(engine) => Ok(Self {
                what: format!("the subnet {subnet} to create on"),
                engine: engine.then_some(subnet),
            }),
            None => Err(format!(
                "cannot tell whether subnet {subnet} belongs to a Cloud Engine: the Internet \
                 Computer certified no type for it, which a subnet below certification version \
                 25 does not. Nothing was created. Creating on a guess would put the canisters \
                 under an identity that cannot upgrade them afterwards, which no later deploy \
                 can undo, so this stops instead. Deploy again once that subnet reports its type."
            )),
        }
    }

    /// A canister the deploy will upgrade where it already stands, `on`
    /// the subnet it is on, or the refusal when a deploy that could create
    /// does not know what kind of subnet that is.
    ///
    /// An absent type is not fatal the way it is for [`Self::creating`] —
    /// when nothing can be created, the worst a wrong guess costs is an
    /// `install_code` refused for want of controller rights, which changes
    /// nothing and can be run again once the subnet certifies its type.
    ///
    /// But a deploy that CAN create may create *here*. Given no `subnet` of
    /// its own it creates where the canisters it already has are, taking
    /// the subnet of the first of them (`icp-project`'s
    /// `operations::create::get_subnet`). An engine read as public is then
    /// not a refused upgrade but canisters created on that engine as the
    /// `cli.id.ai` identity, which no later deploy there can upgrade. So a
    /// deploy that can create anything must know every target's type.
    pub(super) fn existing(
        name: &str,
        canister: Principal,
        on: Principal,
        engine: Option<bool>,
        can_create: bool,
    ) -> Result<Self, String> {
        let what = format!("'{name}' ({canister})");
        match engine {
            Some(engine) => Ok(Self { what, engine: engine.then_some(on) }),
            None if !can_create => Ok(Self { what, engine: None }),
            None => Err(format!(
                "cannot tell whether {what} is on a Cloud Engine: the Internet Computer \
                 certified no type for subnet {on}, which a subnet below certification version \
                 25 does not. Nothing was created. A deploy given no `subnet` of its own \
                 creates where the canisters it already has are, so carrying on could create on \
                 an engine as the identity that cannot upgrade what it made there. Set \
                 `no_create` to upgrade what exists without creating anything, or deploy again \
                 once that subnet reports its type."
            )),
        }
    }
}

/// One Cloud Engine, by its subnet.
///
/// The field is private and [`Destination::of`] is its only constructor, so
/// a value of this type is the proof that every target of the deploy it came
/// from is on THIS engine: both preconditions held, or it would not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OneEngine(Principal);

impl OneEngine {
    /// The engine's subnet.
    pub(super) fn subnet(self) -> Principal {
        self.0
    }
}

/// Where a whole deploy lands, once its targets have been checked to agree
/// on one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
    /// The public Internet Computer. No target is on a Cloud Engine.
    PublicIc,
    /// A single Cloud Engine. Every target is on it.
    Engine(OneEngine),
}

impl Destination {
    /// The destination `targets` agree on, or the refusal when they do not.
    ///
    /// Both preconditions, in the order a reader needs them: which engine
    /// this is (if any), and then whether anything is off it.
    pub(super) fn of(targets: &[Target]) -> Result<Self, String> {
        match at_most_one_engine(targets)? {
            None => Ok(Self::PublicIc),
            Some(engine) => {
                nothing_off_the_engine(targets, engine)?;
                Ok(Self::Engine(OneEngine(engine)))
            }
        }
    }

    /// **Precondition: a deploy on a Cloud Engine signs as the anchor's
    /// unnamed account.** `account` is the account Internet Identity
    /// resolved this deploy's delegation to, as
    /// `Identities::delegated_identity_default_now` reports it: `None` for
    /// the unnamed account, `Some(n)` for a named one.
    ///
    /// Internet Identity resolves an MCP delegation asking for no
    /// particular account to the anchor's *configured default* at that
    /// origin (`mcp_prepare_delegation`'s `account_number.or_else(..)`),
    /// which the user sets and can change. Two consequences, and the
    /// second is the one that bites:
    ///
    /// - The ICP CLI asks the same question a different way
    ///   (`prepare_account_delegation` with no account number, which is
    ///   the unnamed account's own key and is not resolved against that
    ///   config), so with a default configured the two sign as DIFFERENT
    ///   principals at one origin, and a CLI upgrade of what this created
    ///   fails.
    /// - The default is mutable. An engine gives a canister one controller
    ///   at creation — the identity that created it — so a canister created
    ///   under a named default stops being upgradeable by anyone the moment
    ///   the user points that default elsewhere, and nothing can undo it.
    ///   (A manifest's `controllers` can add others afterwards; that is the
    ///   user's own doing and not something to rely on here.)
    ///
    /// The unnamed account is the one account at an origin that no setting
    /// can move, so an engine deploy is held to it. There is no way to ASK
    /// for it — it is keyed by the absent account number that the config
    /// overrides — so this checks what II resolved and refuses rather than
    /// signs. Off an engine the deploy does not create anything whose only
    /// controller it becomes, so the rule does not apply.
    pub(super) fn accepts_account(self, account: Option<u64>) -> Result<(), String> {
        let (Self::Engine(engine), Some(account)) = (self, account) else {
            return Ok(());
        };
        Err(format!(
            "this deploy lands on the Cloud Engine on subnet {}, and Internet Identity \
             resolved it to account {account} at the Open Cloud console ({}) — a named \
             account you have made your default there, not the unnamed one. Nothing was \
             created. An engine gives a canister one controller at creation, the identity \
             that created it, so creating under a default would leave the app upgradeable by \
             nobody the moment you point that default at another account, and the ICP CLI, \
             which always signs as the unnamed account, could never upgrade it at all. Clear \
             the default account for that console at Internet Identity so it resolves to your \
             unnamed account again, then deploy once more.",
            engine.subnet(),
            console_origin()
        ))
    }

    /// The origin the deploy derives its Internet Identity at. A Cloud
    /// Engine knows the user by their Open Cloud console principal; the
    /// public Internet Computer, by their `cli.id.ai` one.
    pub(super) fn origin(self) -> String {
        match self {
            Self::PublicIc => CLI_ORIGIN.to_string(),
            Self::Engine(_) => console_origin(),
        }
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicIc => write!(f, "the public Internet Computer"),
            Self::Engine(engine) => write!(f, "the Cloud Engine on subnet {}", engine.subnet()),
        }
    }
}

/// **Precondition: a deploy touches at most one Cloud Engine.** Which one,
/// or `None` where no target is on an engine at all.
fn at_most_one_engine(targets: &[Target]) -> Result<Option<Principal>, String> {
    let mut engines: Vec<Principal> = targets.iter().filter_map(|t| t.engine).collect();
    engines.sort();
    engines.dedup();
    match engines.as_slice() {
        [] => Ok(None),
        [engine] => Ok(Some(*engine)),
        several => Err(format!(
            "this deploy spans {} Cloud Engines, on subnets {}, and a bundle belongs to one \
             engine: {}. Each engine enrols its own developers separately, and a canister \
             there answers to the identity that created it, so one app spread over two cannot \
             be deployed or upgraded as a whole; nothing was created. Deploy each engine's \
             canisters from its own bundle.",
            several.len(),
            several.iter().map(|s| s.to_text()).collect::<Vec<_>>().join(" and "),
            named(targets, |t| t.engine.is_some())
        )),
    }
}

/// **Precondition: a deploy on a Cloud Engine has nothing off it.** The
/// companion to [`at_most_one_engine`]: that one allows a lone engine
/// alongside public targets, and this is what rejects them.
fn nothing_off_the_engine(targets: &[Target], engine: Principal) -> Result<(), String> {
    if !targets.iter().any(|t| t.engine.is_none()) {
        return Ok(());
    }
    Err(format!(
        "this deploy spans the Cloud Engine on subnet {engine} and the public Internet \
         Computer, and one identity cannot do both. On the engine: {}. Not on it: {}. A deploy \
         landing on an engine signs at the Open Cloud console origin and one landing off every \
         engine at cli.id.ai, and upgrading a canister needs whichever identity already \
         controls it. Nothing was created. A bundle goes to one \
         engine or to the public Internet Computer: split it in two and deploy each on its own.",
        named(targets, |t| t.engine.is_some()),
        named(targets, |t| t.engine.is_none())
    ))
}

/// The targets a refusal is about, as the user named them.
fn named(targets: &[Target], pick: impl Fn(&Target) -> bool) -> String {
    targets.iter().filter(|t| pick(t)).map(|t| t.what.as_str()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A subnet id to stand for one engine or another. Which real subnet it
    /// is does not matter — only that two of them are distinct.
    fn subnet(n: u8) -> Principal {
        Principal::from_slice(&[n; 8])
    }

    fn on_engine(what: &str, engine: Principal) -> Target {
        Target { what: what.to_string(), engine: Some(engine) }
    }

    fn on_public(what: &str) -> Target {
        Target { what: what.to_string(), engine: None }
    }

    // THE INVARIANT, stated as itself rather than as the refusals below: a
    // target set is accepted only when it is uniform. Whatever a later
    // change does to the preconditions, an accepted deploy is one whose
    // targets are all public, or all on the engine the `Destination` names
    // — and a `Destination::Engine` cannot be built any other way.
    #[test]
    fn an_accepted_deploy_is_always_wholly_in_one_place() {
        let (a, b) = (subnet(1), subnet(2));
        let every_target_set = [
            vec![],
            vec![on_public("p")],
            vec![on_public("p"), on_public("q")],
            vec![on_engine("x", a)],
            vec![on_engine("x", a), on_engine("y", a)],
            vec![on_engine("x", a), on_public("p")],
            vec![on_engine("x", a), on_engine("y", b)],
            vec![on_engine("x", a), on_engine("y", b), on_public("p")],
        ];
        for targets in every_target_set {
            let Ok(destination) = Destination::of(&targets) else {
                continue; // refused: nothing is created, so nothing to hold to
            };
            match destination {
                // "A mainnet bundle contains no canisters within any CE."
                Destination::PublicIc => {
                    assert!(targets.iter().all(|t| t.engine.is_none()), "{targets:?}");
                }
                // "A CE bundle contains canisters within only one CE."
                Destination::Engine(engine) => {
                    assert!(
                        targets.iter().all(|t| t.engine == Some(engine.subnet())),
                        "{targets:?} is not wholly on {}",
                        engine.subnet()
                    );
                    assert!(!targets.is_empty(), "an engine needs a target to have been found on");
                }
            }
        }
    }

    // Nothing on an engine — the no-target case included — is the Internet
    // Computer, as it was before Cloud Engines existed.
    #[test]
    fn no_engine_target_is_the_public_internet_computer() {
        for targets in [vec![], vec![on_public("the subnet to create on"), on_public("'backend'")]]
        {
            let destination = Destination::of(&targets).unwrap();
            assert_eq!(destination, Destination::PublicIc);
            assert_eq!(destination.origin(), CLI_ORIGIN);
        }
    }

    // Everything on an engine — a subnet to create on, an app already
    // mapped there, or both — signs as the console identity, so the engine's
    // owner controls what they deploy to it.
    #[test]
    fn targets_all_on_one_engine_sign_at_the_console() {
        let e = subnet(1);
        for targets in [
            vec![on_engine("the subnet to create on", e)],
            vec![on_engine("'backend'", e)],
            vec![on_engine("the subnet to create on", e), on_engine("'backend'", e)],
        ] {
            let destination = Destination::of(&targets).unwrap();
            assert_eq!(destination, Destination::Engine(OneEngine(e)));
            assert_eq!(destination.origin(), console_origin());
        }
    }

    // Precondition 2 on its own: an engine subnet to create on and a mapped
    // canister on a public subnet (or the reverse) cannot both be served by
    // one identity.
    #[test]
    fn an_engine_and_the_public_ic_are_refused_naming_both_sides() {
        let e = subnet(1);
        let targets = vec![on_engine("the subnet S to create on", e), on_public("'legacy'")];
        let why = Destination::of(&targets).unwrap_err();
        assert!(why.contains("the subnet S to create on"), "{why}");
        assert!(why.contains("'legacy'"), "{why}");
        assert!(why.contains(&e.to_text()), "the engine is named: {why}");
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
        assert!(why.contains("split it in two"), "{why}");
    }

    // Precondition 1 on its own, and the reason it is not folded into the
    // one above: the console principal is the same at every engine, so
    // nothing downstream would catch this.
    #[test]
    fn two_engines_are_refused_naming_both_subnets() {
        let (a, b) = (subnet(1), subnet(2));
        let targets = vec![on_engine("'backend'", a), on_engine("'frontend'", b)];
        let why = Destination::of(&targets).unwrap_err();
        assert!(why.contains("spans 2 Cloud Engines"), "{why}");
        assert!(why.contains(&a.to_text()) && why.contains(&b.to_text()), "{why}");
        assert!(why.contains("'backend'") && why.contains("'frontend'"), "{why}");
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
    }

    // Two engines are refused for being two engines, before anything is
    // said about public targets: the fix is a different one, so the message
    // must not send the user after the wrong half.
    #[test]
    fn two_engines_are_refused_before_a_public_target_is_considered() {
        let (a, b) = (subnet(1), subnet(2));
        let targets =
            vec![on_engine("'backend'", a), on_engine("'frontend'", b), on_public("'legacy'")];
        let why = Destination::of(&targets).unwrap_err();
        assert!(why.contains("spans 2 Cloud Engines"), "{why}");
        assert!(!why.contains("and the public Internet Computer, and one identity"), "{why}");
    }

    // The same engine named twice is one engine, not two.
    #[test]
    fn one_engine_named_twice_is_not_two_engines() {
        let e = subnet(1);
        let targets = vec![on_engine("'backend'", e), on_engine("'frontend'", e)];
        assert_eq!(Destination::of(&targets).unwrap(), Destination::Engine(OneEngine(e)));
    }

    // A subnet whose type the Internet Computer does not certify is not a
    // public subnet — it is an unknown one, and creating under a guessed
    // identity leaves canisters no later deploy can upgrade.
    #[test]
    fn a_creation_subnet_of_unknown_type_fails_the_deploy() {
        let s = subnet(1);
        let why = Target::creating(s, None).unwrap_err();
        assert!(why.contains(&s.to_text()), "{why}");
        assert!(why.contains("certification version 25"), "{why}");
        assert!(why.contains("Nothing was created"), "{why}");
        // A type that IS certified decides as it always did.
        assert_eq!(Target::creating(s, Some(true)).unwrap().engine, Some(s));
        assert_eq!(Target::creating(s, Some(false)).unwrap().engine, None);
    }

    // A mapped canister whose subnet type is unknown is only safe to read
    // as public when nothing can be created: with no `subnet` of its own a
    // deploy creates where its existing canisters are, so an engine read as
    // public would be created on under an identity that cannot upgrade what
    // it made there.
    #[test]
    fn an_unknown_mapped_type_fails_a_deploy_that_could_create() {
        let (c, s) = (subnet(7), subnet(1));
        let why = Target::existing("backend", c, s, None, true).unwrap_err();
        assert!(why.contains("'backend'"), "{why}");
        assert!(why.contains(&s.to_text()), "the subnet is named: {why}");
        assert!(why.contains("certification version 25"), "{why}");
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
        assert!(why.contains("`no_create`"), "the way through is named: {why}");

        // Nothing can be created, so the worst a wrong guess costs is an
        // `install_code` refused for want of controller rights.
        assert_eq!(Target::existing("backend", c, s, None, false).unwrap().engine, None);
        // A certified type decides the same either way.
        for can_create in [true, false] {
            let t = Target::existing("backend", c, s, Some(true), can_create).unwrap();
            assert_eq!(t.engine, Some(s));
            let t = Target::existing("backend", c, s, Some(false), can_create).unwrap();
            assert_eq!(t.engine, None);
        }
    }

    // The scenario the two reviews landed on, as the targets
    // `deploy_destination` would build for it: a mapped backend whose
    // subnet type is absent, no explicit `subnet`, and a frontend still to
    // create. The frontend would inherit the backend's subnet, so reading
    // that subnet as public is what puts engine canisters under
    // `cli.id.ai`. It must refuse, and refuse before a `Destination`
    // exists — nothing is signed, so nothing is created.
    #[test]
    fn a_partly_mapped_deploy_refuses_rather_than_create_on_an_unknown_subnet() {
        let (backend, on) = (subnet(7), subnet(1));
        // No `Target` for the frontend: it does not exist yet, which is
        // the whole reason its subnet is inherited from the backend.
        let built: Result<Vec<Target>, String> =
            vec![Target::existing("backend", backend, on, None, true)].into_iter().collect();
        let why = built.unwrap_err();
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
        // And the inconsistency both reviews named is gone: an unknown type
        // refuses the same whether it arrives through `subnet` or through
        // the mapping.
        assert!(Target::creating(on, None).is_err());
    }

    // An engine takes the unnamed account and nothing else. Internet
    // Identity hands the MCP path whichever account the user configured as
    // their default, so this is the only place that difference can be
    // caught: there is no way to ask for the unnamed one instead.
    #[test]
    fn an_engine_refuses_a_named_default_account() {
        let engine = Destination::of(&[on_engine("'app'", subnet(4))]).unwrap();
        let why = engine.accepts_account(Some(3)).unwrap_err();
        assert!(why.contains("account 3"), "{why}");
        assert!(why.contains(&subnet(4).to_string()), "{why}");
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
        // The way through is the user's to take, so the refusal says it,
        // and names the console it means rather than assuming production.
        assert!(why.contains("Clear the default account"), "{why}");
        assert!(why.contains(&console_origin()), "{why}");
        // A refusal is read by a person. A wrapped Rust literal whose line
        // continuations were lost reads as one line with gaps in it, which
        // no other assertion here would notice.
        assert!(!why.contains("  "), "runs of spaces in a refusal: {why}");
    }

    // The configuration the rule exists for: the account that owns the
    // engine is the original UNNAMED one at the console, and the user has
    // since made a second, named account their default there.
    //
    // Internet Identity resolves an MCP delegation naming no account to
    // that configured default (`mcp_prepare_delegation`'s
    // `account_number.or_else(|| default_account_number(..))`), so what
    // comes back is the named account, `Some(n)`. The principal wanted is
    // the unnamed account's: `Account::calculate_seed` derives an account
    // with no number from the ANCHOR and the origin, which is the seed
    // `icp identity link web --app opencloud.org` signs at, while a named
    // account with no `seed_from_anchor` derives from its own number and
    // is a different principal.
    //
    // So the deploy must not sign here, and this pins that it does not.
    // What it cannot yet pin is the deploy signing as the unnamed account
    // regardless of the default: Internet Identity exposes no way to ask
    // for that account. `AccountInfo.account_number` is `opt
    // AccountNumber`, null for "unreserved default account", so null is
    // the unnamed account's only name in the API and null is exactly what
    // the default overrides. Requesting it needs an II change; until then
    // the reachable guarantee is that a wrong principal is never signed
    // with, which is this.
    #[test]
    fn an_unnamed_owner_with_a_named_default_does_not_sign_as_the_default() {
        let engine = Destination::of(&[on_engine("'app'", subnet(4))]).unwrap();
        // II resolved the delegation to the named account it has been told
        // is the default.
        let why = engine.accepts_account(Some(2)).unwrap_err();
        assert!(why.contains("account 2"), "{why}");
        assert!(why.to_lowercase().contains("nothing was created"), "{why}");
        // And the deploy is told how to get its own account back without
        // being left to guess.
        assert!(why.contains("Clear the default account"), "{why}");
    }

    #[test]
    fn an_engine_accepts_the_unnamed_account() {
        let engine = Destination::of(&[on_engine("'app'", subnet(4))]).unwrap();
        assert_eq!(engine.accepts_account(None), Ok(()));
    }

    // Off an engine the deploy creates nothing whose only controller it
    // becomes, and the user pays for what it does create, so which of their
    // accounts they deploy as is their business.
    #[test]
    fn the_public_internet_computer_takes_any_account() {
        let public = Destination::of(&[on_public("'app'")]).unwrap();
        assert_eq!(public.accepts_account(None), Ok(()));
        assert_eq!(public.accepts_account(Some(3)), Ok(()));
    }

    // The destination is what the deploy logs and what refusals name, so it
    // says which engine rather than just "an engine".
    #[test]
    fn a_destination_names_the_engine_it_is() {
        let e = subnet(1);
        assert_eq!(Destination::PublicIc.to_string(), "the public Internet Computer");
        assert_eq!(
            Destination::Engine(OneEngine(e)).to_string(),
            format!("the Cloud Engine on subnet {e}")
        );
    }
}
