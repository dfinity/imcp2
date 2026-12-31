//! The sealed envelope: XChaCha20-Poly1305 under a per-purpose subkey of the
//! keyring, with the format, purpose and kid in a clear header the AEAD
//! authenticates.
//!
//! ```text
//! envelope = fmt (0x01) ‖ purpose ‖ kid ‖ nonce[24] ‖ ciphertext ‖ tag[16]
//! AAD      = "imcp2/sealed/v1\0" ‖ envelope[0..3] ‖ ctx
//! ```
//!
//! `ctx` is not stored: the opener supplies it from what it already knows (the
//! record key for a record, `ns ‖ sid_uuid` for a connect cookie, `ns` for a
//! code or a token), so a value sealed for one session or instance cannot be
//! replayed into another. Connect cookies, codes and tokens travel as text,
//! `imcp2_{cx|ac|at}1.` followed by the unpadded base64url envelope; records
//! are stored as raw bytes.
//!
//! [`open`] and [`open_text`] implement the opening table of the design: what
//! is a definitive refusal ([`OpenError::Invalid`], which may end in a 401) and
//! what only means "not here, not now" ([`OpenError::Unavailable`], a 503 that
//! never makes a client re-authorize).

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2_010::Sha256;
use zeroize::Zeroizing;

use super::keys::{KeyCheckList, KidState, SealingKeys};

/// The envelope format this release reads and writes. A higher byte is a
/// newer format: [`OpenError::Unavailable`], never a refusal.
const FMT_V1: u8 = 0x01;
const HEADER_LEN: usize = 3;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// The shortest envelope: a header, a nonce and the tag of an empty plaintext.
const MIN_ENVELOPE_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;
/// Domain separation of the AAD from any other use of the same keys.
const AAD_LABEL: &[u8] = b"imcp2/sealed/v1\0";

/// Common start of every text form; the two-letter family follows, then the
/// version digits and a dot.
const TEXT_PREFIX: &str = "imcp2_";
/// The text version this release reads and writes.
const TEXT_VERSION: &str = "1";
/// Longest text form accepted for opening. The longest value this release
/// mints is a connect cookie (its strings capped by the codec) of about 3.7 KB,
/// and a browser keeps no cookie over 4 KiB, so nothing longer can be ours; the
/// cap keeps an oversized header from costing a base64 decode.
const MAX_TEXT_LEN: usize = 4096;

/// What a sealed value is for. The byte is in the header, and the label picks
/// the subkey, so the purposes are cryptographically separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// A session record in the canister (raw bytes, no text form).
    Record,
    /// The `mcp_connect` cookie (`imcp2_cx1.`).
    Connect,
    /// An authorization code (`imcp2_ac1.`).
    Code,
    /// An access token (`imcp2_at1.`).
    AccessToken,
    /// A deploy record in the canister (raw bytes, no text form): what a
    /// deploy has come to, a pointer to one, or a session's lease.
    DeployRecord,
}

impl Purpose {
    /// The header byte.
    pub(crate) const fn byte(self) -> u8 {
        match self {
            Self::Record => 1,
            Self::Connect => 2,
            Self::Code => 3,
            Self::AccessToken => 4,
            Self::DeployRecord => 5,
        }
    }

    /// The HKDF label of this purpose's subkeys.
    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::Record => b"record",
            Self::Connect => b"connect",
            Self::Code => b"code",
            Self::AccessToken => b"access-token",
            Self::DeployRecord => b"deploy-record",
        }
    }

    /// The two-letter family of the text form; records have none.
    const fn family(self) -> Option<&'static str> {
        match self {
            Self::Record | Self::DeployRecord => None,
            Self::Connect => Some("cx"),
            Self::Code => Some("ac"),
            Self::AccessToken => Some("at"),
        }
    }
}

/// How the 24-byte nonce of a new envelope is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Nonce {
    /// From the OS random source: two seals of the same plaintext differ.
    Random,
    /// A synthetic IV, `HMAC-SHA256(nonce_subkey, header ‖ ctx ‖
    /// plaintext)[..24]`: the same plaintext seals to the same envelope, and
    /// different plaintexts never share a nonce. Used for access tokens, so a
    /// retried exchange yields the identical token on any node.
    Synthetic,
}

/// Why a value could not be sealed. Every case is a server-side fault, never
/// the caller's input, and answers 503.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealError {
    /// The keyring holds no key under this kid.
    UnknownKid(u8),
    /// The purpose has no text form (records are stored as bytes).
    NoTextForm,
    /// The OS random source failed.
    Random,
    /// The AEAD refused the plaintext (only possible far beyond any size used).
    Encrypt,
}

/// A successfully opened value: the kid it was sealed under and its plaintext.
pub(crate) struct Opened {
    pub(crate) kid: u8,
    pub(crate) plaintext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Opened {
    /// The plaintext holds secrets (S, the connect secret): its length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("kid", &self.kid)
            .field("plaintext", &format_args!("<{} bytes>", self.plaintext.len()))
            .finish()
    }
}

/// Why a value did not open. The reason is a short static label, for logs and
/// metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// Definitively not a valid value for this purpose and context: malformed,
    /// tampered, under a retired or unknown kid, or forged. An access token
    /// refused this way gets the usual 401.
    Invalid(&'static str),
    /// Possibly valid, but not openable here now: a newer format, or a key this
    /// node lacks or may hold a different version of. Answered with 503 and no
    /// `WWW-Authenticate`, so a client retries instead of re-authorizing.
    Unavailable(&'static str),
}

/// Seal `plaintext` for `purpose` under `kid`, bound to `ctx`.
pub(crate) fn seal(
    keys: &SealingKeys,
    kid: u8,
    purpose: Purpose,
    ctx: &[u8],
    plaintext: &[u8],
    nonce: Nonce,
) -> Result<Vec<u8>, SealError> {
    let header = [FMT_V1, purpose.byte(), kid];
    let key = keys.subkey(kid, purpose).ok_or(SealError::UnknownKid(kid))?;
    let nonce = match nonce {
        Nonce::Random => {
            let mut nonce = [0u8; NONCE_LEN];
            getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
            nonce
        }
        Nonce::Synthetic => {
            let nonce_key = keys.nonce_subkey(kid, purpose).ok_or(SealError::UnknownKid(kid))?;
            synthetic_nonce(&nonce_key, &header, ctx, plaintext)
        }
    };
    let aad = aad(&header, ctx);
    let sealed = cipher(&key)
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| SealError::Encrypt)?;
    let mut envelope = Vec::with_capacity(HEADER_LEN + NONCE_LEN + sealed.len());
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&sealed);
    Ok(envelope)
}

/// [`seal`], in the text form of `purpose` (`imcp2_cx1.…`, `imcp2_ac1.…` or
/// `imcp2_at1.…`).
pub(crate) fn seal_text(
    keys: &SealingKeys,
    kid: u8,
    purpose: Purpose,
    ctx: &[u8],
    plaintext: &[u8],
    nonce: Nonce,
) -> Result<String, SealError> {
    let family = purpose.family().ok_or(SealError::NoTextForm)?;
    let envelope = seal(keys, kid, purpose, ctx, plaintext, nonce)?;
    Ok(format!("{TEXT_PREFIX}{family}{TEXT_VERSION}.{}", URL_SAFE_NO_PAD.encode(envelope)))
}

/// The family a text value claims by its prefix (`imcp2_cx…`, `imcp2_ac…`,
/// `imcp2_at…`, any version), or `None` for anything else. This is routing
/// only, so the auth code can send a shared-mode value down the shared path and
/// a legacy `mcp-token-…` down the legacy one; whether the value is valid is
/// for [`open_text`] to say.
pub(crate) fn text_family(text: &str) -> Option<Purpose> {
    let rest = text.strip_prefix(TEXT_PREFIX)?;
    [Purpose::Connect, Purpose::Code, Purpose::AccessToken]
        .into_iter()
        .find(|p| p.family().is_some_and(|family| rest.starts_with(family)))
}

/// Open the text form of a `purpose` value bound to `ctx`. Beyond [`open`]:
///
/// - Another family, or no family: `Invalid`.
/// - The right family with a newer version (`imcp2_at2.`): `Unavailable`
///   (`newer_format`), whatever its length, since a newer release may be
///   issuing them and may make them longer.
/// - A version that is not a plain number above 1, a value of this version
///   too long to be ours, or bad base64: `Invalid`.
pub(crate) fn open_text(
    keys: &SealingKeys,
    list: Option<&KeyCheckList>,
    purpose: Purpose,
    ctx: &[u8],
    text: &str,
) -> Result<Opened, OpenError> {
    let rest = purpose
        .family()
        .and_then(|family| text.strip_prefix(TEXT_PREFIX)?.strip_prefix(family))
        .ok_or(OpenError::Invalid("wrong_family"))?;
    let (version, b64) = rest.split_once('.').ok_or(OpenError::Invalid("malformed"))?;
    if version != TEXT_VERSION {
        return Err(if is_newer_version(version) {
            OpenError::Unavailable("newer_format")
        } else {
            OpenError::Invalid("malformed")
        });
    }
    // The cap applies to this release's own version only: a newer format is
    // 503 above, never a refusal, so it cannot be refused here for its length.
    if text.len() > MAX_TEXT_LEN {
        return Err(OpenError::Invalid("too_long"));
    }
    let envelope = URL_SAFE_NO_PAD.decode(b64).map_err(|_| OpenError::Invalid("bad_base64"))?;
    open(keys, list, purpose, ctx, &envelope)
}

/// Open a `purpose` envelope bound to `ctx`, given the canister's key checks
/// (`None` while never fetched). The opening table, in order:
///
/// | Envelope | Result |
/// |---|---|
/// | Empty, too short, fmt 0, kid 0 | `Invalid` |
/// | fmt above 0x01 | `Unavailable` (`newer_format`) |
/// | Another purpose byte | `Invalid` (`wrong_purpose`) |
/// | Retired kid, held or not | `Invalid` (`retired_kid`) |
/// | Held kid, AEAD ok | opened, in every other state |
/// | Held `Verified` kid, AEAD failure | `Invalid` (`bad_seal`) |
/// | Held `Mismatch`/`Unpublished`/`Unknown` kid, AEAD failure | `Unavailable` (`kid_drift`) |
/// | Kid not held, published | `Unavailable` (`missing_key`) |
/// | Kid not held, checks known, not published | `Invalid` (`unknown_kid`) |
/// | Kid not held, checks unknown | `Unavailable` (`missing_key`) |
///
/// The rule behind it: a failure is `Invalid` only when the canister's checks
/// prove this node would have opened a genuine value, because only then may a
/// client be told to re-authorize. While this node's key may differ from the
/// fleet's (drift during a rollout), the same failure is `Unavailable`.
pub(crate) fn open(
    keys: &SealingKeys,
    list: Option<&KeyCheckList>,
    purpose: Purpose,
    ctx: &[u8],
    envelope: &[u8],
) -> Result<Opened, OpenError> {
    // The format byte first: a newer format may lay out the rest differently.
    match envelope.first() {
        None => return Err(OpenError::Invalid("too_short")),
        Some(&fmt) if fmt > FMT_V1 => return Err(OpenError::Unavailable("newer_format")),
        Some(&FMT_V1) => {}
        Some(_) => return Err(OpenError::Invalid("malformed")),
    }
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(OpenError::Invalid("too_short"));
    }
    let Some((header, rest)) = envelope.split_first_chunk::<HEADER_LEN>() else {
        return Err(OpenError::Invalid("too_short"));
    };
    let Some((nonce, sealed)) = rest.split_first_chunk::<NONCE_LEN>() else {
        return Err(OpenError::Invalid("too_short"));
    };
    if header[1] != purpose.byte() {
        return Err(OpenError::Invalid("wrong_purpose"));
    }
    let kid = header[2];
    if kid == 0 {
        return Err(OpenError::Invalid("malformed"));
    }
    let state = keys.kid_state(kid, list);
    if state == KidState::Retired {
        return Err(OpenError::Invalid("retired_kid"));
    }
    let Some(key) = keys.subkey(kid, purpose) else {
        return Err(match state {
            KidState::Unpublished => OpenError::Invalid("unknown_kid"),
            _ => OpenError::Unavailable("missing_key"),
        });
    };
    let aad = aad(header, ctx);
    match cipher(&key).decrypt(&XNonce::from(*nonce), Payload { msg: sealed, aad: &aad }) {
        Ok(plaintext) => Ok(Opened { kid, plaintext: Zeroizing::new(plaintext) }),
        Err(_) if state == KidState::Verified => Err(OpenError::Invalid("bad_seal")),
        Err(_) => Err(OpenError::Unavailable("kid_drift")),
    }
}

/// Whether a text version is a plain decimal number above the current one (no
/// sign, no leading zero, at most 9 digits so it cannot overflow).
fn is_newer_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 9
        && !version.starts_with('0')
        && version.bytes().all(|b| b.is_ascii_digit())
        && version != TEXT_VERSION
}

/// The cipher of a subkey, borrowing the key rather than copying it into an
/// unzeroized temporary (the cipher zeroizes its own copy on drop).
fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    let key: &Key = key[..].into();
    XChaCha20Poly1305::new(key)
}

fn aad(header: &[u8], ctx: &[u8]) -> Vec<u8> {
    [AAD_LABEL, header, ctx].concat()
}

/// `HMAC-SHA256(key, header ‖ ctx ‖ plaintext)[..24]`. `ctx` has a fixed length
/// per purpose (and the purpose is in the header), so the concatenation is
/// unambiguous.
fn synthetic_nonce(key: &[u8; 32], header: &[u8], ctx: &[u8], plaintext: &[u8]) -> [u8; NONCE_LEN] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(header);
    mac.update(ctx);
    mac.update(plaintext);
    let tag = mac.finalize().into_bytes();
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&tag[..NONCE_LEN]);
    nonce
}

#[cfg(test)]
mod tests {
    use super::super::keys::{record_key, KeyCheckList};
    use super::super::test_vectors::{self as tv, keys};
    use super::*;

    const ALL: [Purpose; 5] = [
        Purpose::Record,
        Purpose::Connect,
        Purpose::Code,
        Purpose::AccessToken,
        Purpose::DeployRecord,
    ];
    const TEXT: [Purpose; 3] = [Purpose::Connect, Purpose::Code, Purpose::AccessToken];

    /// The synthetic-IV token of `test_vectors::token()` under kid 1, ctx `ns`
    /// (independent vector, see `test_vectors`).
    const TOKEN_ENVELOPE_HEX: &str = "010401200a10cc0b6dccac9a34c678908a85666cfc4b5bd83bf33033b14106eecdbf\
        b03da8b3cdac7325b60ca90355510554dc3732462965a0259fbf797bd0586be4a3f7f6acb2efe9e2c8133ae1309eb8\
        dddf5500f134837c420e71d9";
    const TOKEN_TEXT: &str =
        "imcp2_at1.AQQBIAoQzAttzKyaNMZ4kIqFZmz8S1vYO_MwM7FBBu7Nv7A9qLPNrHMltgypA1V\
        RBVTcNzJGKWWgJZ-_eXvQWGvko_f2rLLv6eLIEzrhMJ643d9VAPE0g3xCDnHZ";
    /// The connect payload under kid 2, ctx `ns ‖ sid_uuid`, nonce 0x00..=0x17.
    const CONNECT_TEXT: &str = "imcp2_cx1.AQICAAECAwQFBgcICQoLDA0ODxAREhMUFRYXNtDBDT9Bst3AWF8GqnQVm4EK\
        tC802HhXeVsiKZ87S0UzPDRWyr4JL3GxbXpCTIRuxloYOr2REOaBuZh_0aP3tnxPueCBhHAhgtTufTRF42GYUAUcY6y1Xpjj\
        y6GFasAQYMd4D6GrsutQOQ7frD2TXFbydpph5IkK-7iqnQmLot30ssClorfA653Sw-1EPB8O8jtrCFcb9Ic0";
    /// The record payload under kid 1, ctx the record key, nonce 0x64..=0x7b.
    const RECORD_ENVELOPE_HEX: &str = "0101016465666768696a6b6c6d6e6f707172737475767778797a7b0b764645b9\
        82d4a6759d461345302ecd7b1177081c104caf23dd0f879949a4fe62519636cc8b43e4321d8e4cd78c490cbe278de5ba\
        ad9fc4f0de07ce95c4db2e5f6a58576090e5be4a3b26ba77ad49e3f0e962";
    /// The code payload under kid 1, ctx `ns`, nonce 0xc8..=0xdf.
    const CODE_TEXT: &str = "imcp2_ac1.AQMByMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7fLbYSnEr-yi9QmsPmGu8ROZwrzvFR\
        E_7I7kjdONy7ELVsBPbr9S9j68RNhdR7wEPpWmcJ2wsmVv_UIX9-ckkb9dAAkEFQlfw4sbnb9-qVK3v-fqhUfnx6w9LIxfpH\
        teuiFwF1nesNHSAPOsme9r9dX_15mK0eef7YmxPP";

    fn ns() -> [u8; 16] {
        super::super::keys::ns(&tv::II_CANISTER, tv::ISSUER)
    }

    /// The canister's checks: every kid of `keys` held as Verified.
    fn verified(keys: &SealingKeys) -> KeyCheckList {
        let checks = keys.kids().map(|kid| (kid, keys.key_check(kid).unwrap())).collect();
        KeyCheckList { version: 1, checks, retired: Default::default() }
    }

    fn sealed(keys: &SealingKeys, kid: u8, purpose: Purpose) -> Vec<u8> {
        seal(keys, kid, purpose, &ns(), b"payload", Nonce::Random).unwrap()
    }

    fn open_ns(
        keys: &SealingKeys,
        list: Option<&KeyCheckList>,
        envelope: &[u8],
    ) -> Result<Opened, OpenError> {
        open(keys, list, Purpose::Code, &ns(), envelope)
    }

    #[test]
    fn every_purpose_round_trips() {
        let keys = keys();
        let list = verified(&keys);
        for purpose in ALL {
            for nonce in [Nonce::Random, Nonce::Synthetic] {
                for kid in [1, 2] {
                    let envelope = seal(&keys, kid, purpose, b"ctx", b"secret", nonce).unwrap();
                    assert_eq!(&envelope[..3], &[0x01, purpose.byte(), kid]);
                    assert_eq!(envelope.len(), MIN_ENVELOPE_LEN + b"secret".len());
                    let opened = open(&keys, Some(&list), purpose, b"ctx", &envelope).unwrap();
                    assert_eq!((opened.kid, &opened.plaintext[..]), (kid, &b"secret"[..]));
                }
            }
        }
        for purpose in TEXT {
            let text = seal_text(&keys, 2, purpose, b"ctx", b"", Nonce::Random).unwrap();
            assert_eq!(text_family(&text), Some(purpose));
            let opened = open_text(&keys, Some(&list), purpose, b"ctx", &text).unwrap();
            assert!(opened.plaintext.is_empty());
        }
    }

    #[test]
    fn sealing_refuses_what_it_cannot_do() {
        let keys = keys();
        let err = seal(&keys, 3, Purpose::Code, b"", b"", Nonce::Random).unwrap_err();
        assert_eq!(err, SealError::UnknownKid(3));
        let err = seal(&keys, 3, Purpose::AccessToken, b"", b"", Nonce::Synthetic).unwrap_err();
        assert_eq!(err, SealError::UnknownKid(3));
        let err = seal_text(&keys, 1, Purpose::Record, b"", b"", Nonce::Random).unwrap_err();
        assert_eq!(err, SealError::NoTextForm);
    }

    // The envelopes match the independently computed vectors: the subkeys, the
    // AAD layout, the synthetic IV and the text form all follow the contract.
    #[test]
    fn envelopes_match_the_golden_vectors() {
        let keys = keys();
        let list = verified(&keys);
        let ns = ns();
        let token = tv::token().encode();
        let envelope = seal(&keys, 1, Purpose::AccessToken, &ns, &token, Nonce::Synthetic).unwrap();
        assert_eq!(hex::encode(&envelope), TOKEN_ENVELOPE_HEX);
        let text =
            seal_text(&keys, 1, Purpose::AccessToken, &ns, &token, Nonce::Synthetic).unwrap();
        assert_eq!(text, TOKEN_TEXT);

        let ctx = [&ns[..], &tv::SID_UUID[..]].concat();
        let opened = open_text(&keys, Some(&list), Purpose::Connect, &ctx, CONNECT_TEXT).unwrap();
        assert_eq!(opened.kid, 2);
        assert_eq!(opened.plaintext, tv::connect().encode().unwrap());

        let key = record_key(&ns, &tv::SID_UUID);
        let record = hex::decode(RECORD_ENVELOPE_HEX).unwrap();
        let opened = open(&keys, Some(&list), Purpose::Record, &key, &record).unwrap();
        assert_eq!(opened.plaintext, tv::record().encode());

        let opened = open_text(&keys, Some(&list), Purpose::Code, &ns, CODE_TEXT).unwrap();
        assert_eq!(opened.plaintext, tv::code().encode());
    }

    #[test]
    fn tampering_with_any_byte_is_invalid() {
        let keys = keys();
        let list = verified(&keys);
        let envelope = sealed(&keys, 1, Purpose::Code);
        for i in 0..envelope.len() {
            let mut tampered = envelope.clone();
            tampered[i] ^= 0x01;
            let err = open_ns(&keys, Some(&list), &tampered).unwrap_err();
            assert!(matches!(err, OpenError::Invalid(_)), "byte {i}: {err:?}");
        }
        for len in 0..envelope.len() {
            let err = open_ns(&keys, Some(&list), &envelope[..len]).unwrap_err();
            assert!(matches!(err, OpenError::Invalid(_)), "length {len}: {err:?}");
        }
        let mut longer = envelope.clone();
        longer.push(0);
        assert_eq!(
            open_ns(&keys, Some(&list), &longer).unwrap_err(),
            OpenError::Invalid("bad_seal")
        );
    }

    // A value sealed for one purpose does not open as another, even with its
    // purpose byte rewritten (the subkey and the AAD differ), nor as text of
    // another family.
    #[test]
    fn purposes_do_not_cross() {
        let keys = keys();
        let list = verified(&keys);
        for from in ALL {
            let envelope = seal(&keys, 1, from, &ns(), b"payload", Nonce::Random).unwrap();
            for to in ALL.into_iter().filter(|&p| p != from) {
                let err = open(&keys, Some(&list), to, &ns(), &envelope).unwrap_err();
                assert_eq!(err, OpenError::Invalid("wrong_purpose"), "{from:?} as {to:?}");
                let mut rewritten = envelope.clone();
                rewritten[1] = to.byte();
                let err = open(&keys, Some(&list), to, &ns(), &rewritten).unwrap_err();
                assert_eq!(err, OpenError::Invalid("bad_seal"), "{from:?} rewritten as {to:?}");
            }
        }
        for from in TEXT {
            let text = seal_text(&keys, 1, from, &ns(), b"payload", Nonce::Random).unwrap();
            for to in ALL.into_iter().filter(|&p| p != from) {
                let err = open_text(&keys, Some(&list), to, &ns(), &text).unwrap_err();
                assert_eq!(err, OpenError::Invalid("wrong_family"), "{from:?} as {to:?}");
            }
        }
    }

    // A value is bound to its context: another instance's namespace, another
    // session's id or record key, opens nothing.
    #[test]
    fn contexts_do_not_cross() {
        let keys = keys();
        let list = verified(&keys);
        let ns_a = ns();
        let ns_b = super::super::keys::ns(&tv::II_CANISTER, "https://mcp.example.com/mcp-beta");
        let other_sid = [0x77; 16];
        let cases: [(Purpose, Vec<u8>, Vec<u8>); 4] = [
            (Purpose::Code, ns_a.to_vec(), ns_b.to_vec()),
            (Purpose::AccessToken, ns_a.to_vec(), ns_b.to_vec()),
            (
                Purpose::Connect,
                [&ns_a[..], &tv::SID_UUID].concat(),
                [&ns_a[..], &other_sid].concat(),
            ),
            (
                Purpose::Connect,
                [&ns_a[..], &tv::SID_UUID].concat(),
                [&ns_b[..], &tv::SID_UUID].concat(),
            ),
        ];
        for (purpose, ctx, other) in cases {
            let envelope = seal(&keys, 1, purpose, &ctx, b"payload", Nonce::Synthetic).unwrap();
            let err = open(&keys, Some(&list), purpose, &other, &envelope).unwrap_err();
            assert_eq!(err, OpenError::Invalid("bad_seal"), "{purpose:?}");
        }
        let key = record_key(&ns_a, &tv::SID_UUID);
        let envelope = seal(&keys, 1, Purpose::Record, &key, b"payload", Nonce::Random).unwrap();
        for other in [record_key(&ns_a, &other_sid), record_key(&ns_b, &tv::SID_UUID)] {
            let err = open(&keys, Some(&list), Purpose::Record, &other, &envelope).unwrap_err();
            assert_eq!(err, OpenError::Invalid("bad_seal"));
        }
    }

    // A synthetic IV makes a seal a function of its inputs: the same plaintext
    // gives the identical token, and plaintexts that differ in one byte (here,
    // the payload's writer version) never share a nonce. Random nonces differ.
    #[test]
    fn synthetic_nonces_are_deterministic_and_distinct() {
        let keys = keys();
        let token = tv::token().encode();
        let seal_token = |plaintext: &[u8], ctx: &[u8]| {
            seal(&keys, 1, Purpose::AccessToken, ctx, plaintext, Nonce::Synthetic).unwrap()
        };
        let first = seal_token(&token[..], &ns());
        assert_eq!(first, seal_token(&token[..], &ns()));
        let mut next_writer = token.to_vec();
        next_writer[0] = 2;
        let second = seal_token(&next_writer, &ns());
        let nonce = |envelope: &[u8]| envelope[HEADER_LEN..HEADER_LEN + NONCE_LEN].to_vec();
        assert_ne!(nonce(&first), nonce(&second));
        assert_ne!(nonce(&first), nonce(&seal_token(&token[..], &[0; 16])));
        let other_kid =
            seal(&keys, 2, Purpose::AccessToken, &ns(), &token, Nonce::Synthetic).unwrap();
        assert_ne!(nonce(&first), nonce(&other_kid));

        let random =
            |_| seal(&keys, 1, Purpose::AccessToken, &ns(), &token, Nonce::Random).unwrap();
        let (a, b): (Vec<u8>, Vec<u8>) = (random(0), random(1));
        assert_ne!(nonce(&a), nonce(&b));
    }

    #[test]
    fn text_family_routes_by_prefix_only() {
        assert_eq!(text_family("imcp2_at1.xyz"), Some(Purpose::AccessToken));
        assert_eq!(text_family("imcp2_at2.xyz"), Some(Purpose::AccessToken));
        assert_eq!(text_family("imcp2_ac1.xyz"), Some(Purpose::Code));
        assert_eq!(text_family("imcp2_cx1.xyz"), Some(Purpose::Connect));
        for other in [
            "mcp-token-abc",
            "mcp-code-abc",
            "imcp2_dcr1.AQ",
            "imcp2_zz1.x",
            "imcp2_",
            "IMCP2_at1.x",
            "",
        ] {
            assert_eq!(text_family(other), None, "{other}");
        }
    }

    #[test]
    fn opened_debug_shows_no_plaintext() {
        let opened = Opened { kid: 3, plaintext: Zeroizing::new(b"top-secret".to_vec()) };
        let shown = format!("{opened:?}");
        assert!(shown.contains("kid: 3") && shown.contains("<10 bytes>"), "{shown}");
        assert!(!shown.contains("top-secret") && !shown.contains("116, 111"), "{shown}");
    }

    // ---- The opening table, one test per row --------------------------------

    #[test]
    fn row_malformed_is_invalid() {
        let keys = keys();
        let list = verified(&keys);
        let mut kid_zero = sealed(&keys, 1, Purpose::Code);
        kid_zero[2] = 0;
        let mut fmt_zero = sealed(&keys, 1, Purpose::Code);
        fmt_zero[0] = 0;
        for (envelope, why) in [
            (&[][..], "too_short"),
            (&[0x01, 3, 1][..], "too_short"),
            (&kid_zero[..], "malformed"),
            (&fmt_zero[..], "malformed"),
        ] {
            for list in [None, Some(&list)] {
                assert_eq!(open_ns(&keys, list, envelope).unwrap_err(), OpenError::Invalid(why));
            }
        }
        let good = seal_text(&keys, 1, Purpose::Code, &ns(), b"payload", Nonce::Random).unwrap();
        let text_cases = [
            ("imcp2_ac1".to_string(), "malformed"),
            ("imcp2_ac.AQ".to_string(), "malformed"),
            ("imcp2_ac0.AQ".to_string(), "malformed"),
            ("imcp2_ac01.AQ".to_string(), "malformed"),
            ("imcp2_ac-1.AQ".to_string(), "malformed"),
            ("imcp2_acx.AQ".to_string(), "malformed"),
            (format!("{good}="), "bad_base64"),
            (good.replace("imcp2_ac1.", "imcp2_ac1.!"), "bad_base64"),
            (format!("{good}{}", "A".repeat(MAX_TEXT_LEN)), "too_long"),
            ("imcp2_ac1.".to_string(), "too_short"),
        ];
        for (text, why) in text_cases {
            let err = open_text(&keys, Some(&list), Purpose::Code, &ns(), &text).unwrap_err();
            assert_eq!(err, OpenError::Invalid(why), "{text:.40}");
        }
    }

    #[test]
    fn row_unknown_family_is_invalid() {
        let keys = keys();
        for text in
            ["", "mcp-code-123", "imcp2_zz1.AQ", "imcp2_at1.AQ", "imcp2_dcr1.AQ", "IMCP2_ac1.AQ"]
        {
            let err = open_text(&keys, None, Purpose::Code, &ns(), text).unwrap_err();
            assert_eq!(err, OpenError::Invalid("wrong_family"), "{text}");
        }
        // Records have no text form at all.
        let err = open_text(&keys, None, Purpose::Record, &ns(), "imcp2_ac1.AQ").unwrap_err();
        assert_eq!(err, OpenError::Invalid("wrong_family"));
    }

    #[test]
    fn row_wrong_purpose_byte_is_invalid() {
        let keys = keys();
        let envelope = sealed(&keys, 1, Purpose::AccessToken);
        let err = open_ns(&keys, Some(&verified(&keys)), &envelope).unwrap_err();
        assert_eq!(err, OpenError::Invalid("wrong_purpose"));
        let mut unknown_purpose = envelope;
        unknown_purpose[1] = 0x7f;
        assert_eq!(
            open_ns(&keys, None, &unknown_purpose).unwrap_err(),
            OpenError::Invalid("wrong_purpose")
        );
    }

    // A newer version of a known family, or a newer format byte, may be valid
    // under a newer release: unavailable, never a refusal.
    #[test]
    fn row_newer_format_is_unavailable() {
        let keys = keys();
        let list = verified(&keys);
        let good = seal_text(&keys, 1, Purpose::Code, &ns(), b"payload", Nonce::Random).unwrap();
        for version in ["2", "9", "10", "123456789"] {
            let text = good.replace("imcp2_ac1.", &format!("imcp2_ac{version}."));
            let err = open_text(&keys, Some(&list), Purpose::Code, &ns(), &text).unwrap_err();
            assert_eq!(err, OpenError::Unavailable("newer_format"), "{version}");
        }
        let err = open_text(&keys, Some(&list), Purpose::Code, &ns(), "imcp2_ac2.not even base64!")
            .unwrap_err();
        assert_eq!(err, OpenError::Unavailable("newer_format"));
        // A newer release may mint longer values: the length cap is this
        // version's, so it must not turn a newer value into a refusal.
        let long_newer = format!("imcp2_ac2.{}", "A".repeat(MAX_TEXT_LEN));
        let err = open_text(&keys, Some(&list), Purpose::Code, &ns(), &long_newer).unwrap_err();
        assert_eq!(err, OpenError::Unavailable("newer_format"));
        let too_long_a_version = good.replace("imcp2_ac1.", "imcp2_ac1234567890.");
        let err =
            open_text(&keys, Some(&list), Purpose::Code, &ns(), &too_long_a_version).unwrap_err();
        assert_eq!(err, OpenError::Invalid("malformed"));
        for fmt in [0x02, 0xff] {
            let mut newer = sealed(&keys, 1, Purpose::Code);
            newer[0] = fmt;
            for list in [None, Some(&list)] {
                assert_eq!(
                    open_ns(&keys, list, &newer).unwrap_err(),
                    OpenError::Unavailable("newer_format")
                );
            }
            assert_eq!(
                open_ns(&keys, None, &[fmt]).unwrap_err(),
                OpenError::Unavailable("newer_format")
            );
        }
    }

    // A retired kid opens nothing, held or not, even with a genuine seal.
    #[test]
    fn row_retired_kid_is_invalid() {
        let keys = keys();
        let mut list = verified(&keys);
        list.retired.insert(1);
        list.retired.insert(9);
        let genuine = sealed(&keys, 1, Purpose::Code);
        assert_eq!(
            open_ns(&keys, Some(&list), &genuine).unwrap_err(),
            OpenError::Invalid("retired_kid")
        );
        let mut absent = genuine;
        absent[2] = 9;
        assert_eq!(
            open_ns(&keys, Some(&list), &absent).unwrap_err(),
            OpenError::Invalid("retired_kid")
        );
        // The other kid is unaffected.
        assert!(open_ns(&keys, Some(&list), &sealed(&keys, 2, Purpose::Code)).is_ok());
    }

    #[test]
    fn row_verified_kid_aead_failure_is_invalid() {
        let keys = keys();
        let forged = SealingKeys::parse(&format!("1:{}", tv::K_OTHER_B64)).unwrap();
        let envelope = sealed(&forged, 1, Purpose::Code);
        let err = open_ns(&keys, Some(&verified(&keys)), &envelope).unwrap_err();
        assert_eq!(err, OpenError::Invalid("bad_seal"));
    }

    // While this node's key may not be the fleet's, failing to open a value
    // proves nothing about it: unavailable, so no client is sent to re-auth.
    #[test]
    fn row_unconfirmed_kid_aead_failure_is_unavailable() {
        let keys = keys();
        let fleet = SealingKeys::parse(&format!("1:{}", tv::K_OTHER_B64)).unwrap();
        let envelope = sealed(&fleet, 1, Purpose::Code);
        let fleet_checks = verified(&fleet); // kid 1: Mismatch for this node
        let mut unpublished = verified(&keys);
        unpublished.checks.remove(&1);
        for (list, state) in [
            (Some(&fleet_checks), KidState::Mismatch),
            (Some(&unpublished), KidState::Unpublished),
            (None, KidState::Unknown),
        ] {
            assert_eq!(keys.kid_state(1, list), state);
            let err = open_ns(&keys, list, &envelope).unwrap_err();
            assert_eq!(err, OpenError::Unavailable("kid_drift"), "{state:?}");
        }
    }

    #[test]
    fn row_held_kid_aead_success_is_accepted_unless_retired() {
        let keys = keys();
        let envelope = sealed(&keys, 1, Purpose::Code);
        let mut mismatch = verified(&keys);
        mismatch.checks.insert(1, [0; 16]);
        let mut unpublished = verified(&keys);
        unpublished.checks.remove(&1);
        let verified = verified(&keys);
        for list in [Some(&verified), Some(&mismatch), Some(&unpublished), None] {
            let opened = open_ns(&keys, list, &envelope).unwrap();
            assert_eq!(&opened.plaintext[..], b"payload");
        }
    }

    #[test]
    fn row_absent_kid_published_is_unavailable() {
        let keys = keys();
        let fleet = SealingKeys::parse(&format!("5:{}", tv::K_OTHER_B64)).unwrap();
        let envelope = sealed(&fleet, 5, Purpose::Code);
        let mut list = verified(&keys);
        list.checks.insert(5, fleet.key_check(5).unwrap());
        assert_eq!(
            open_ns(&keys, Some(&list), &envelope).unwrap_err(),
            OpenError::Unavailable("missing_key")
        );
    }

    #[test]
    fn row_absent_kid_unpublished_with_known_checks_is_invalid() {
        let keys = keys();
        let fleet = SealingKeys::parse(&format!("5:{}", tv::K_OTHER_B64)).unwrap();
        let envelope = sealed(&fleet, 5, Purpose::Code);
        let list = verified(&keys);
        assert_eq!(
            open_ns(&keys, Some(&list), &envelope).unwrap_err(),
            OpenError::Invalid("unknown_kid")
        );
    }

    #[test]
    fn row_absent_kid_with_unknown_checks_is_unavailable() {
        let keys = keys();
        let fleet = SealingKeys::parse(&format!("5:{}", tv::K_OTHER_B64)).unwrap();
        let envelope = sealed(&fleet, 5, Purpose::Code);
        assert_eq!(
            open_ns(&keys, None, &envelope).unwrap_err(),
            OpenError::Unavailable("missing_key")
        );
    }
}
