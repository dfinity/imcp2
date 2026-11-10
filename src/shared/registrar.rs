//! The redeem seam: who checks a delivered registration chain and registers
//! the session key S with Internet Identity.
//!
//! In production that is [`Identities`] itself, through its two halves of a
//! redeem ([`Identities::verify_registration_chain`], local, and
//! [`Identities::register_session_key`], the `mcp_register_v2` call). Tests of
//! the shared flow cannot produce II-signed chains, so they swap in
//! `StubRegistrar` (test builds only), which accepts what it is told to,
//! answers relative to the shared mock clock, and counts its calls: "a replayed
//! redeem skips II" and "a forged chain costs nothing" are assertions on those
//! counts.
//!
//! Both halves stay separate in the seam for the same reason they are separate
//! in `Identities`: the shared redeem checks the chain locally first, so no
//! canister or II call is spent on a chain whose root Internet Identity did
//! not sign.
//!
//! A chain that verifies is not yet a consent: the connect's X rides its II
//! link, which `/oauth/authorize` hands to anyone who asks, so anyone can sign
//! a hop to X with a key of their own. What only Internet Identity can produce
//! is the chain's root, a canister signature of this server's II canister, so
//! [`Registrar::Ii`] requires that before it verifies anything
//! ([`canister_signature_signer`]). (`Identities::verify_registration_chain`
//! does not: the per-process redeem, whose behaviour sharing must not change,
//! sends any chain that verifies to II's `mcp_register_v2`, right after.)
//!
//! That root is a filter, not proof of consent to *this* connect: it shows
//! that some II anchor signed the chain, and an ordinary II login delegation
//! for any dapp is rooted the same way (only the signing canister is read, not
//! the seed). Its holder can sign a hop from the login's session key to the X
//! of a connect they started and pass the check. Only II knows whether that
//! anchor consented to MCP, so `mcp_register_v2` ([`Registrar::register`])
//! stays the consent judge: such a chain costs the redeem at most one free
//! `get_sessions` query and that one II update, which II refuses, and never a
//! `put_session` (design record §7, redeem step 4).

use candid::Principal;
use ic_agent::identity::SignedDelegation;
use imcp2_core::identities::{Identities, RegistrationOutcome, VerifiedRegistration};

/// The redeem's answer to a chain whose root is not a canister signature of
/// this server's II canister, worded as `Identities` words its chain errors.
const NOT_FROM_II: &str = "invalid registration delegation chain: not issued by Internet Identity";

/// The content of the DER `AlgorithmIdentifier` of a canister-signature
/// public key: the OID 1.3.6.1.4.1.56387.1.2 (IC interface specification,
/// "Canister signatures").
const CANISTER_SIG_ALGORITHM: [u8; 12] =
    [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB8, 0x43, 0x01, 0x02];
const DER_SEQUENCE: u8 = 0x30;
const DER_BIT_STRING: u8 = 0x03;

/// How a redeem verifies its chain and registers its session key.
#[derive(Clone)]
pub(crate) enum Registrar {
    /// Internet Identity, through the server's [`Identities`].
    Ii,
    /// A stand-in for tests (see the [module docs](self)).
    #[cfg(test)]
    Stub(std::sync::Arc<StubRegistrar>),
}

/// A chain [`Registrar::verify`] accepted, ready for [`Registrar::register`].
pub(crate) enum Verified {
    /// Checked against the agent's root key; holds `priv(X)` (its `Debug`
    /// prints nothing of it).
    Ii(VerifiedRegistration),
    /// Accepted by the stub.
    #[cfg(test)]
    Stub,
}

impl Registrar {
    /// Verify the registration chain II delivered for the connect whose
    /// registration identity X has seed `x_seed`. Local: no network.
    ///
    /// For [`Self::Ii`] the chain must be rooted at a canister signature of
    /// the II canister of `ids`, checked first, so a chain anyone could sign
    /// costs not even the signature checks; then every hop must verify, down
    /// to X. Passing proves that some II anchor signed the chain, not that it
    /// consented to this connect: [`Self::register`] is the consent judge (see
    /// the [module docs](self)).
    pub(crate) fn verify(
        &self,
        ids: &Identities,
        x_seed: &[u8; 32],
        reg_user_key: Vec<u8>,
        chain: Vec<SignedDelegation>,
    ) -> Result<Verified, String> {
        match self {
            Self::Ii => {
                if canister_signature_signer(&reg_user_key) != Some(ids.instance().ii_canister) {
                    return Err(NOT_FROM_II.into());
                }
                ids.verify_registration_chain(x_seed, reg_user_key, chain).map(Verified::Ii)
            }
            #[cfg(test)]
            Self::Stub(stub) => stub.verify().map(|()| Verified::Stub),
        }
    }

    /// Register the session key whose seed is `s_seed`, signing as the
    /// verified X: one `mcp_register_v2` call. Returns II's answer and records
    /// nothing.
    pub(crate) async fn register(
        &self,
        ids: &Identities,
        verified: Verified,
        s_seed: &[u8; 32],
    ) -> Result<RegistrationOutcome, String> {
        match (self, verified) {
            (Self::Ii, Verified::Ii(verified)) => ids.register_session_key(verified, s_seed).await,
            #[cfg(test)]
            (Self::Stub(stub), Verified::Stub) => stub.register(s_seed),
            // A verification is only ever passed back to the registrar that made
            // it; refuse rather than register a chain this one never checked.
            #[cfg(test)]
            _ => Err("the registration was verified by another registrar".into()),
        }
    }
}

/// The canister whose canister signature the DER public key `der` is, or
/// `None` for any other kind of key and for anything malformed. The layout
/// (IC interface specification, "Canister signatures"):
///
/// ```text
/// SEQUENCE { SEQUENCE { OID 1.3.6.1.4.1.56387.1.2 },
///            BIT STRING { 0 unused bits, len(id) u8 ‖ id ‖ seed } }
/// ```
///
/// Internet Identity's delegation roots (`P_reg` here) are such keys, of its
/// own canister. Only the signer is read; the signatures are for
/// `Identities::verify_registration_chain` to check.
fn canister_signature_signer(der: &[u8]) -> Option<Principal> {
    let (key, trailing) = der_element(der, DER_SEQUENCE)?;
    let (algorithm, key) = der_element(key, DER_SEQUENCE)?;
    let (bits, rest) = der_element(key, DER_BIT_STRING)?;
    if !trailing.is_empty() || !rest.is_empty() || algorithm != CANISTER_SIG_ALGORITHM {
        return None;
    }
    let [0, id_len, raw @ ..] = bits else { return None };
    Principal::try_from_slice(raw.get(..usize::from(*id_len))?).ok()
}

/// The content of the DER element of tag `tag` that `der` starts with, and
/// what follows it. Definite lengths only, short form or long form of up to
/// two bytes: no public key is longer.
fn der_element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let [found, first, rest @ ..] = der else { return None };
    if *found != tag {
        return None;
    }
    let (len, rest) = match *first {
        len @ 0..=0x7f => (usize::from(len), rest),
        0x81 => {
            let (len, rest) = rest.split_first()?;
            (usize::from(*len), rest)
        }
        0x82 => {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*len)), rest)
        }
        _ => return None,
    };
    (len <= rest.len()).then(|| rest.split_at(len))
}

/// A registrar for tests. Accepts every chain and registration unless told to
/// reject them, and answers like II: a grant of [`Self::set_grant`] from the
/// mock clock's now (1 h by default, so a second registration of the same S
/// gets a later expiry, as with II), with the permissions of
/// [`Self::set_permissions`] (`"all"` by default). It remembers the public
/// key of every session key it registered ([`Self::registered`]), which is
/// what II would hold: tests check that a sign-in bound exactly one S.
#[cfg(test)]
pub(crate) struct StubRegistrar {
    clock: std::sync::Arc<dyn super::clock::Clock>,
    config: std::sync::Mutex<StubConfig>,
    verify_calls: std::sync::atomic::AtomicUsize,
    register_calls: std::sync::atomic::AtomicUsize,
    /// The public keys (the connect link's encoding) of the session keys
    /// registered, in order.
    registered: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
struct StubConfig {
    grant: std::time::Duration,
    permissions: &'static str,
    reject_verify: bool,
    reject_register: bool,
}

#[cfg(test)]
impl StubRegistrar {
    /// A stub answering relative to `clock`.
    pub(crate) fn new(clock: std::sync::Arc<dyn super::clock::Clock>) -> Self {
        Self {
            clock,
            config: std::sync::Mutex::new(StubConfig {
                grant: std::time::Duration::from_secs(3_600),
                permissions: "all",
                reject_verify: false,
                reject_register: false,
            }),
            verify_calls: std::sync::atomic::AtomicUsize::new(0),
            register_calls: std::sync::atomic::AtomicUsize::new(0),
            registered: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The grant duration registrations get from now on.
    pub(crate) fn set_grant(&self, grant: std::time::Duration) {
        super::mirror::lock(&self.config).grant = grant;
    }

    /// The permissions registrations get from now on (`"all"` or `"queries"`).
    pub(crate) fn set_permissions(&self, permissions: &'static str) {
        super::mirror::lock(&self.config).permissions = permissions;
    }

    /// Whether verifications fail from now on, as for a forged chain.
    pub(crate) fn reject_verification(&self, reject: bool) {
        super::mirror::lock(&self.config).reject_verify = reject;
    }

    /// Whether registrations fail from now on, as when II refuses.
    pub(crate) fn reject_registration(&self, reject: bool) {
        super::mirror::lock(&self.config).reject_register = reject;
    }

    /// How many verifications were asked for, accepted or not.
    pub(crate) fn verify_calls(&self) -> usize {
        self.verify_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many registrations were asked for (each an II call in production),
    /// accepted or not.
    pub(crate) fn register_calls(&self) -> usize {
        self.register_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The public keys of the session keys registered (accepted only), in
    /// order, as `ed25519_pubkey_b64` encodes them.
    pub(crate) fn registered(&self) -> Vec<String> {
        super::mirror::lock(&self.registered).clone()
    }

    fn verify(&self) -> Result<(), String> {
        self.verify_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if super::mirror::lock(&self.config).reject_verify {
            return Err("the registration chain does not verify (stub)".into());
        }
        Ok(())
    }

    fn register(&self, s_seed: &[u8; 32]) -> Result<RegistrationOutcome, String> {
        self.register_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let config = super::mirror::lock(&self.config);
        if config.reject_register {
            return Err("Internet Identity rejected registration (stub)".into());
        }
        super::mirror::lock(&self.registered)
            .push(imcp2_core::identities::ed25519_pubkey_b64(s_seed));
        let grant_ns = u64::try_from(config.grant.as_nanos()).unwrap_or(u64::MAX);
        Ok(RegistrationOutcome {
            expiration_ns: self.clock.now_ns().saturating_add(grant_ns),
            permissions: config.permissions,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use candid::Principal;
    use imcp2_core::identities::IiInstance;

    use super::super::clock::{Clock, MockClock};
    use super::*;

    fn identities() -> Identities {
        let agent =
            crate::Agent::builder().with_url("https://ii.test").build().expect("test agent");
        let instance = IiInstance {
            name: "test",
            ii_url: "https://ii.test".into(),
            ii_canister: Principal::anonymous(),
        };
        Identities::new(instance, "https://mcp.test".into(), agent)
    }

    fn stub() -> (MockClock, Arc<StubRegistrar>, Registrar) {
        let clock = MockClock::new();
        let stub = Arc::new(StubRegistrar::new(Arc::new(clock.clone())));
        (clock, stub.clone(), Registrar::Stub(stub))
    }

    #[tokio::test]
    async fn the_stub_answers_like_ii_relative_to_the_mock_clock() {
        let ids = identities();
        let (clock, stub, registrar) = stub();
        let verified = registrar.verify(&ids, &[1; 32], vec![], vec![]).unwrap();
        let outcome = registrar.register(&ids, verified, &[2; 32]).await.unwrap();
        assert_eq!(outcome.expiration_ns, clock.now_ns() + 3_600_000_000_000);
        assert_eq!(outcome.permissions, "all");

        // A later registration of the same S gets a later expiry, as with II.
        clock.advance(Duration::from_secs(10));
        stub.set_grant(Duration::from_secs(60));
        stub.set_permissions("queries");
        let verified = registrar.verify(&ids, &[1; 32], vec![], vec![]).unwrap();
        let again = registrar.register(&ids, verified, &[2; 32]).await.unwrap();
        assert_eq!(again.expiration_ns, clock.now_ns() + 60_000_000_000);
        assert_eq!(again.permissions, "queries");
        assert_eq!((stub.verify_calls(), stub.register_calls()), (2, 2));
        // What II holds: the same session key, twice.
        let key = imcp2_core::identities::ed25519_pubkey_b64(&[2; 32]);
        assert_eq!(stub.registered(), vec![key.clone(), key]);
    }

    // A forged chain fails before anything is spent: the test asserts on the
    // stub's register count, which stands for II calls.
    #[tokio::test]
    async fn the_stub_rejects_on_demand_and_counts_every_call() {
        let ids = identities();
        let (_clock, stub, registrar) = stub();
        stub.reject_verification(true);
        assert!(registrar.verify(&ids, &[1; 32], vec![], vec![]).is_err());
        assert_eq!((stub.verify_calls(), stub.register_calls()), (1, 0));

        stub.reject_verification(false);
        stub.reject_registration(true);
        let verified = registrar.verify(&ids, &[1; 32], vec![], vec![]).unwrap();
        let refused = registrar.register(&ids, verified, &[2; 32]).await.unwrap_err();
        assert!(refused.contains("rejected"), "{refused}");
        assert_eq!((stub.verify_calls(), stub.register_calls()), (2, 1));
        assert!(stub.registered().is_empty(), "a refused registration registers nothing");
    }

    /// The DER of the canister-signature public key of `canister` with
    /// `seed`, laid out as Internet Identity's `CanisterSigPublicKey::to_der`
    /// (ic-canister-sig-creation) writes it.
    fn canister_sig_der(canister: &Principal, seed: &[u8]) -> Vec<u8> {
        let id = canister.as_slice();
        let raw = [&[id.len() as u8][..], id, seed].concat();
        let mut der = vec![0x30, 17 + raw.len() as u8];
        der.extend_from_slice(&[0x30, 0x0C]);
        der.extend_from_slice(&CANISTER_SIG_ALGORITHM);
        der.extend_from_slice(&[0x03, 1 + raw.len() as u8, 0x00]);
        der.extend_from_slice(&raw);
        der
    }

    fn verify_error(ids: &Identities, root: Vec<u8>) -> String {
        match Registrar::Ii.verify(ids, &[1; 32], root, vec![]) {
            Err(err) => err,
            Ok(_) => panic!("an empty chain verified"),
        }
    }

    // A delegation root as Internet Identity issues them (the production II
    // canister's, with a 32-byte seed) names its canister; no other key does.
    #[test]
    fn a_canister_signature_key_names_its_canister() {
        let ii = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let golden = hex::decode(
            "303c300c060a2b0601040183b8430102032c000a00000000000000070101\
             0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let seed: Vec<u8> = (0..16).rev().chain((0..16).rev().map(|n| n * 0x11)).collect();
        assert_eq!(canister_sig_der(&ii, &seed), golden);
        assert_eq!(canister_signature_signer(&golden), Some(ii));
        // The same key with its lengths in the long form.
        let long = [
            &[0x30, 0x81, 0x3d, 0x30, 0x0c][..],
            &golden[4..16],
            &[0x03, 0x81, 0x2c],
            &golden[18..],
        ]
        .concat();
        assert_eq!(canister_signature_signer(&long), Some(ii));

        // Anything else names no canister: an Ed25519 key (OID 1.3.101.112),
        // another algorithm, a truncated or padded key, bits not byte-aligned.
        let ed25519 = hex::decode(
            "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        assert_eq!(canister_signature_signer(&ed25519), None);
        let mut other_oid = golden.clone();
        other_oid[15] = 0x03;
        let mut unaligned = golden.clone();
        unaligned[18] = 0x01;
        let mut overlong_id = golden.clone();
        overlong_id[19] = 0x2b;
        for bad in [
            other_oid,
            unaligned,
            overlong_id,
            golden[..golden.len() - 1].to_vec(),
            [&golden[..], &[0]].concat(),
            Vec::new(),
            vec![0x30],
        ] {
            assert_eq!(canister_signature_signer(&bad), None, "{}", hex::encode(&bad));
        }
    }

    // The production registrar requires the chain's root to be a canister
    // signature of the server's II canister (anyone can sign a hop to a
    // connect's public X; the root shows II signed the chain, while consent to
    // this connect is mcp_register_v2's to judge), then defers to Identities'
    // own check: an empty chain is refused locally, with no network.
    #[tokio::test]
    async fn the_ii_registrar_verifies_through_identities() {
        let ids = identities();
        let ii = ids.instance().ii_canister;
        // Not a canister signature at all, or another canister's.
        assert_eq!(verify_error(&ids, vec![1, 2, 3]), NOT_FROM_II);
        let elsewhere = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        assert_eq!(verify_error(&ids, canister_sig_der(&elsewhere, &[7; 32])), NOT_FROM_II);
        // II's: on to the chain itself.
        let root = canister_sig_der(&ii, &[7; 32]);
        assert_eq!(
            verify_error(&ids, root.clone()),
            ids.verify_registration_chain(&[1; 32], root, vec![]).unwrap_err()
        );

        // A verification never crosses registrars.
        let crossed = Registrar::Ii.register(&ids, Verified::Stub, &[2; 32]).await.unwrap_err();
        assert!(crossed.contains("another registrar"), "{crossed}");
    }
}
