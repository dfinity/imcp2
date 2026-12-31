//! The deployment keyring ([`SealingKeys`]), the states its kids are judged in
//! against the canister's published key checks ([`KidState`]), and the fixed
//! derivations of the shared-session protocol.
//!
//! Every label in this file is part of the wire contract (see the
//! [module docs](super)): changing one silently invalidates every sealed value,
//! record key and key check already issued, so a change is a new label.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine as _};
use hkdf::Hkdf;
use sha2_010::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::seal::Purpose;

/// Length of a sealing key: XChaCha20-Poly1305 takes 256-bit keys.
const KEY_LEN: usize = 32;

/// HKDF salt of every per-purpose subkey: binds the subkeys to this envelope
/// format, so a key reused by mistake for anything else derives unrelated keys.
const SEALED_SALT: &[u8] = b"imcp2/sealed/v1";
/// HKDF info prefix of the AEAD subkey, followed by the purpose label.
const SUBKEY_INFO: &[u8] = b"imcp2/sealed/v1/";
/// HKDF info prefix of the synthetic-nonce subkey, followed by the purpose
/// label. Kept apart from the AEAD subkey so the PRF that picks a nonce never
/// shares a key with the cipher that uses it.
const NONCE_SUBKEY_INFO: &[u8] = b"imcp2/sealed/v1/nonce/";
/// HKDF info of a key check, the value the canister publishes per kid.
const KEY_CHECK_INFO: &[u8] = b"imcp2/keycheck/v1";

const NS_LABEL: &[u8] = b"imcp2/ns/v1\0";
const RECORD_KEY_LABEL: &[u8] = b"imcp2/rk/v1\0";
const X_SEED_INFO: &[u8] = b"imcp2/connect/x/v1";
const S_SEED_INFO: &[u8] = b"imcp2/connect/s/v1";
#[cfg(test)]
const PUT_OP_LABEL: &[u8] = b"imcp2/put/v1";
const PUT_OP_V2_LABEL: &[u8] = b"imcp2/put/v2";
const CODE_PROOF_INFO: &[u8] = b"imcp2/code-proof/v1";
const AT_BIND_INFO: &[u8] = b"imcp2/at-bind/v1";
const EXCHANGE_LABEL: &[u8] = b"imcp2/exchange/v1";
/// HKDF info prefix of a node's key on the deploy peer channel, followed by the
/// node's name (`src/shared/peer_tls.rs`). The NUL ends the label: no name
/// holds one.
const PEER_TLS_INFO: &[u8] = b"imcp2/peer-tls/v1\0";

/// Prefix of a session id, as the legacy connect flow mints them
/// (`sess-{uuid}`), so a shared-mode connect `state` looks the same to II.
const SID_PREFIX: &str = "sess-";

/// Key decoding accepts the standard and the URL-safe alphabet, padded or not,
/// so a key pasted from `openssl rand -base64 32` or from a URL-safe generator
/// works as is. Trailing bits must still be zero: one key has one spelling.
const STANDARD_ANY_PAD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const URL_SAFE_ANY_PAD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The pre-shared keyring every node of a deployment holds: 32-byte keys, each
/// under a key id (kid, 1–255) that sealed values carry in the clear so a node
/// knows which key opens them, which is what makes rotation possible.
///
/// The order is the sealing preference: a node seals under the first kid the
/// canister's published key check confirms (see the operations runbook for the
/// rotation sequence). Keys are zeroized on drop, and `Debug` shows only each
/// kid's public fingerprint ([`SealingKeys::fingerprint`]).
#[derive(Clone)]
pub struct SealingKeys {
    /// In keyring order. Never empty; kids unique and non-zero.
    entries: Vec<Entry>,
}

/// One keyring entry, with its key check precomputed: it is compared on every
/// open (through [`SealingKeys::kid_state`]), and it is not secret.
#[derive(Clone)]
struct Entry {
    kid: u8,
    key: Zeroizing<[u8; KEY_LEN]>,
    check: [u8; 16],
}

/// Why a keyring spec was refused. No variant carries key material, so the
/// error can be logged or printed at startup as is.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeysError {
    /// The spec lists no key at all.
    Empty,
    /// Entry `entry` (1-based) is not of the form `kid:base64`.
    Malformed {
        /// 1-based position of the entry in the spec.
        entry: usize,
    },
    /// Entry `entry` (1-based) names a kid outside 1–255.
    InvalidKid {
        /// 1-based position of the entry in the spec.
        entry: usize,
    },
    /// A kid appears twice: which of the two keys seals would be ambiguous.
    DuplicateKid(u8),
    /// The key of this kid is not base64 of exactly 32 bytes.
    InvalidKey(u8),
    /// The keyring file could not be read.
    Io {
        /// The file that was named.
        path: PathBuf,
        /// What reading it reported.
        source: std::io::Error,
    },
}

impl fmt::Display for KeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the keyring lists no key (expected `kid:base64,...`)"),
            Self::Malformed { entry } => {
                write!(f, "keyring entry {entry} is not of the form `kid:base64`")
            }
            Self::InvalidKid { entry } => {
                write!(f, "keyring entry {entry} has a kid outside 1..=255")
            }
            Self::DuplicateKid(kid) => write!(f, "kid {kid} appears more than once in the keyring"),
            Self::InvalidKey(kid) => {
                write!(f, "the key of kid {kid} is not base64 of exactly {KEY_LEN} bytes")
            }
            Self::Io { path, source } => {
                write!(f, "cannot read the keyring file {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for KeysError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl SealingKeys {
    /// Parse a keyring spec: `kid:base64` entries in sealing-preference order,
    /// for example `2:<key>,1:<key>`.
    ///
    /// - A kid is a decimal number in 1–255; each appears once.
    /// - A key is 32 bytes in standard or URL-safe base64, padded or not.
    /// - Entries are separated by commas or line breaks, and whitespace around
    ///   entries and their parts is ignored, so the same text works inline in
    ///   an environment variable and as a file with one entry per line.
    ///
    /// Errors name entries by position, never by content: an entry may hold a
    /// key.
    pub fn parse(spec: &str) -> Result<Self, KeysError> {
        let mut entries: Vec<Entry> = Vec::new();
        let items = spec.split([',', '\n', '\r']).map(str::trim).filter(|e| !e.is_empty());
        for (index, item) in items.enumerate() {
            let position = index + 1;
            let (kid, key) =
                item.split_once(':').ok_or(KeysError::Malformed { entry: position })?;
            let kid = parse_kid(kid.trim()).ok_or(KeysError::InvalidKid { entry: position })?;
            if entries.iter().any(|e| e.kid == kid) {
                return Err(KeysError::DuplicateKid(kid));
            }
            let key = decode_key(key.trim()).ok_or(KeysError::InvalidKey(kid))?;
            let check = hkdf_16(&key[..], None, &[KEY_CHECK_INFO]);
            entries.push(Entry { kid, key, check });
        }
        if entries.is_empty() {
            return Err(KeysError::Empty);
        }
        Ok(Self { entries })
    }

    /// Read and [`parse`](Self::parse) a keyring file, such as a systemd
    /// credential. The file's text is zeroized once parsed.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, KeysError> {
        let path = path.as_ref();
        let spec = std::fs::read_to_string(path)
            .map_err(|source| KeysError::Io { path: path.to_path_buf(), source })?;
        Self::parse(&Zeroizing::new(spec))
    }

    /// The kids of this keyring, in sealing-preference order.
    pub fn kids(&self) -> impl Iterator<Item = u8> + '_ {
        self.entries.iter().map(|e| e.kid)
    }

    /// The key check of `kid`: `HKDF-SHA256(ikm = key, salt = empty, info =
    /// "imcp2/keycheck/v1")`, first 16 bytes. The operator publishes it in the
    /// canister (`admin_set_key_check`), and every node compares it with its own
    /// to learn whether it holds the same key under that kid. It reveals nothing
    /// about the key (a PRF output). `None` when the keyring has no such kid.
    pub fn key_check(&self, kid: u8) -> Option<[u8; 16]> {
        self.entry(kid).map(|e| e.check)
    }

    /// A short, public name for the key of `kid`, for logs and metrics: the hex
    /// of the first 8 bytes of its [key check](Self::key_check). Two nodes show
    /// the same fingerprint exactly when they hold the same key under that kid.
    pub fn fingerprint(&self, kid: u8) -> Option<String> {
        self.key_check(kid).map(|check| hex::encode(&check[..8]))
    }

    /// Whether this keyring holds a key under `kid`.
    #[cfg(test)]
    pub(crate) fn contains(&self, kid: u8) -> bool {
        self.entry(kid).is_some()
    }

    /// The state of `kid` given the canister's published key checks, `None`
    /// while they have never been fetched.
    ///
    /// Retirement wins over everything: a retired kid opens nothing even when
    /// its check matches. For a kid this keyring does not hold the state is the
    /// canister's side alone: `Mismatch` when a check is published (no local key
    /// can match it), otherwise as for a held kid.
    pub(crate) fn kid_state(&self, kid: u8, list: Option<&KeyCheckList>) -> KidState {
        let Some(list) = list else { return KidState::Unknown };
        if list.retired.contains(&kid) {
            return KidState::Retired;
        }
        match (list.checks.get(&kid), self.key_check(kid)) {
            (None, _) => KidState::Unpublished,
            (Some(published), Some(local)) if *published == local => KidState::Verified,
            (Some(_), _) => KidState::Mismatch,
        }
    }

    /// The kid to seal new values under: the first kid, in keyring order, whose
    /// state is [`KidState::Verified`]. `None` while the key checks are unknown
    /// or none matches, in which case nothing may be sealed: a value sealed
    /// under a key the other nodes may not hold would be unusable elsewhere.
    pub(crate) fn sealing_kid(&self, list: Option<&KeyCheckList>) -> Option<u8> {
        self.kids().find(|&kid| self.kid_state(kid, list) == KidState::Verified)
    }

    /// The AEAD key of `purpose` under `kid`: `HKDF-SHA256(ikm = key, salt =
    /// "imcp2/sealed/v1", info = "imcp2/sealed/v1/" ‖ label)`. One subkey per
    /// purpose, so a value sealed for one purpose cannot open as another even if
    /// its header were rewritten.
    pub(crate) fn subkey(&self, kid: u8, purpose: Purpose) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.entry(kid)?;
        Some(hkdf_32(&entry.key[..], Some(SEALED_SALT), &[SUBKEY_INFO, purpose.label()]))
    }

    /// The synthetic-nonce key of `purpose` under `kid`: as [`Self::subkey`],
    /// with the info prefix `"imcp2/sealed/v1/nonce/"`.
    pub(crate) fn nonce_subkey(&self, kid: u8, purpose: Purpose) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.entry(kid)?;
        Some(hkdf_32(&entry.key[..], Some(SEALED_SALT), &[NONCE_SUBKEY_INFO, purpose.label()]))
    }

    /// The Ed25519 seed of node `name`'s key on the deploy peer channel under
    /// `kid`: `HKDF-SHA256(ikm = key, salt = empty, info = "imcp2/peer-tls/v1\0"
    /// ‖ name)`. Every node holding the keyring derives every node's key, so a
    /// fleet's peers list needs no pinned keys; the label keeps these keys apart
    /// from every sealing subkey.
    pub(crate) fn peer_tls_seed(&self, kid: u8, name: &str) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.entry(kid)?;
        Some(hkdf_32(&entry.key[..], None, &[PEER_TLS_INFO, name.as_bytes()]))
    }

    fn entry(&self, kid: u8) -> Option<&Entry> {
        self.entries.iter().find(|e| e.kid == kid)
    }
}

impl fmt::Debug for SealingKeys {
    /// Kids and their public fingerprints only, never key bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealingKeys ")?;
        f.debug_map()
            .entries(self.entries.iter().map(|e| (e.kid, hex::encode(&e.check[..8]))))
            .finish()
    }
}

/// A decimal kid in 1–255. Kid 0 is refused so that a zeroed or truncated
/// header can never name a key.
fn parse_kid(kid: &str) -> Option<u8> {
    if kid.is_empty() || !kid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    kid.parse::<u8>().ok().filter(|&kid| kid != 0)
}

/// Decode a 32-byte key straight into zeroizing storage. Decoding into a
/// fixed buffer (rather than a `Vec`) leaves no unzeroized heap copy behind;
/// the buffer has room for the 33-byte estimate a 44-character key decodes to,
/// and anything longer fails to fit.
fn decode_key(b64: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    for engine in [&STANDARD_ANY_PAD, &URL_SAFE_ANY_PAD] {
        let mut buf = Zeroizing::new([0u8; KEY_LEN + 3]);
        if let Ok(len) = engine.decode_slice(b64, &mut buf[..]) {
            if len != KEY_LEN {
                return None;
            }
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&buf[..KEY_LEN]);
            return Some(key);
        }
    }
    None
}

/// The states a kid can be in against the canister's key checks, recomputed on
/// every key-check fetch. They decide what may be sealed
/// ([`SealingKeys::sealing_kid`]) and how a failure to open a sealed value is
/// answered (the opening table in [`super::seal::open`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KidState {
    /// The canister's check equals the local one.
    Verified,
    /// The canister publishes a different check.
    Mismatch,
    /// The checks are known and do not contain this kid.
    Unpublished,
    /// The kid has been retired.
    Retired,
    /// The checks have never been fetched.
    Unknown,
}

/// The canister's published key checks, as the last replicated fetch returned
/// them. Kept independent of the API crate's Candid types: the sync code
/// converts, and this module stays pure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KeyCheckList {
    /// The canister's `key_checks_version` this list was read at.
    pub(crate) version: u64,
    /// The published check of each kid.
    pub(crate) checks: BTreeMap<u8, [u8; 16]>,
    /// Kids retired for good: nothing sealed under them opens any more.
    pub(crate) retired: BTreeSet<u8>,
}

// ---- Derivations --------------------------------------------------------------

/// The namespace of one imcp2 instance: `SHA-256("imcp2/ns/v1\0" ‖ ii_canister
/// ‖ "\0" ‖ issuer)[..16]`, where `ii_canister` is the II canister's principal
/// bytes and `issuer` is `{public_url}{mcp_path}`. It prefixes every record key
/// and is the context of codes and tokens, so a session or credential of one
/// instance (another II, another path) is never usable on another.
pub(crate) fn ns(ii_canister: &[u8], issuer: &str) -> [u8; 16] {
    sha256_16(&[NS_LABEL, ii_canister, b"\0", issuer.as_bytes()])
}

/// The canister key of a session record: `ns ‖ SHA-256("imcp2/rk/v1\0" ‖ ns ‖
/// sid_uuid)[..16]`. Unkeyed on purpose: a key rotation does not move records,
/// and the sid is random, so the key reveals nothing about it. The `ns` prefix
/// lets the canister count and purge per namespace.
pub(crate) fn record_key(ns: &[u8; 16], sid_uuid: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ns);
    key[16..].copy_from_slice(&sha256_16(&[RECORD_KEY_LABEL, ns, sid_uuid]));
    key
}

/// The seed of the connect's registration identity X:
/// `HKDF-SHA256(ikm = connect_secret, salt = empty, info =
/// "imcp2/connect/x/v1")`. Deterministic per connect, so a redeem retried on
/// another node proves the same identity to II.
pub(crate) fn x_seed(connect_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf_32(connect_secret, None, &[X_SEED_INFO])
}

/// The session key seed S of the connect: `HKDF-SHA256(ikm = connect_secret,
/// salt = empty, info = "imcp2/connect/s/v1")`. Deterministic per connect, so a
/// redeem retried on another node binds the same S at II, which is idempotent.
pub(crate) fn s_seed(connect_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf_32(connect_secret, None, &[S_SEED_INFO])
}

/// The `op_id` of a connect's `put_session`: `SHA-256("imcp2/put/v1" ‖
/// connect_secret)[..16]`. Deterministic, so the canister answers a redeem
/// replayed on any node with the record the first one stored. Superseded by
/// [`put_op_for`]; kept for tests that store a record of their own.
#[cfg(test)]
pub(crate) fn put_op(connect_secret: &[u8; 32]) -> [u8; 16] {
    sha256_16(&[PUT_OP_LABEL, connect_secret])
}

/// The `op_id` the redeem puts a connect's record under:
/// `SHA-256("imcp2/put/v2" ‖ connect_secret ‖ delegation)[..16]`, where
/// `delegation` is the digest of the delegation redeemed. Only a replay of that
/// delegation finds the record (the redeem's shortcut, on any node) without
/// asking II; any other goes to II and then to a put the canister refuses
/// (create-only per `op_id`).
pub(crate) fn put_op_for(connect_secret: &[u8; 32], delegation: &[u8; 32]) -> [u8; 16] {
    sha256_16(&[PUT_OP_V2_LABEL, connect_secret, delegation])
}

/// The proof an authorization code carries for `consume_code`:
/// `HKDF-SHA256(ikm = S, salt = empty, info = "imcp2/code-proof/v1")[..16]`.
/// Derived from S, so the deployment key alone cannot forge a consumable code.
pub(crate) fn code_proof(s_seed: &[u8; 32]) -> [u8; 16] {
    hkdf_16(s_seed, None, &[CODE_PROOF_INFO])
}

/// The lock stored with the record at `put_session`: `SHA-256(code_proof)[..16]`.
/// The canister consumes the record only for a proof that hashes to it.
pub(crate) fn code_lock(code_proof: &[u8; 16]) -> [u8; 16] {
    sha256_16(&[code_proof])
}

/// The binding every access token carries to its session:
/// `HKDF-SHA256(ikm = S, salt = empty, info = "imcp2/at-bind/v1")[..16]`. A node
/// accepts a token only if this matches the S of the record it names, so the
/// deployment key alone cannot forge a usable token.
pub(crate) fn at_bind(s_seed: &[u8; 32]) -> [u8; 16] {
    hkdf_16(s_seed, None, &[AT_BIND_INFO])
}

/// The id of one code exchange: `SHA-256("imcp2/exchange/v1" ‖ code_id ‖
/// code_verifier)[..16]`. The canister accepts a repeated `consume_code` only
/// with the same id, so a retried exchange (same code, same verifier) succeeds
/// and a second, different one does not.
pub(crate) fn exchange_id(code_id: &[u8; 16], code_verifier: &str) -> [u8; 16] {
    sha256_16(&[EXCHANGE_LABEL, code_id, code_verifier.as_bytes()])
}

/// What a code remembers of its client: `SHA-256(client_id)[..16]`, compared at
/// `/oauth/token` without the code having to carry the (long) id itself.
pub(crate) fn client_hash(client_id: &str) -> [u8; 16] {
    sha256_16(&[client_id.as_bytes()])
}

/// The uuid of a session id `sess-{uuid}`, in exactly the form [`format_sid`]
/// writes (lowercase, hyphenated), so one sid has one spelling.
pub(crate) fn parse_sid(sid: &str) -> Option<[u8; 16]> {
    let uuid = Uuid::try_parse(sid.strip_prefix(SID_PREFIX)?).ok()?;
    let bytes = *uuid.as_bytes();
    (format_sid(&bytes) == sid).then_some(bytes)
}

/// The session id of a uuid, `sess-{uuid}`, as the legacy flow formats it.
pub(crate) fn format_sid(sid_uuid: &[u8; 16]) -> String {
    format!("{SID_PREFIX}{}", Uuid::from_bytes(*sid_uuid).hyphenated())
}

/// Equality of two byte strings in time independent of their contents (only of
/// their lengths, which are public): for comparing proofs and bindings, where an
/// early exit would tell an attacker how many leading bytes it got right.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    // Keeps the optimizer from turning the fold back into an early-exit compare.
    std::hint::black_box(diff) == 0
}

/// The first 16 bytes of the SHA-256 of `parts`, concatenated.
fn sha256_16(parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// HKDF-SHA256 with the info `info` (its parts concatenated), 32 bytes of
/// output. A `None` salt is RFC 5869's default (a hash length of zeros), which
/// HMAC treats exactly like an empty salt.
fn hkdf_32(ikm: &[u8], salt: Option<&[u8]>, info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand_multi_info(info, &mut okm[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

/// As [`hkdf_32`], 16 bytes of output: the first 16 bytes of the 32-byte
/// output, since HKDF-Expand output is a prefix-stable stream.
fn hkdf_16(ikm: &[u8], salt: Option<&[u8]>, info: &[&[u8]]) -> [u8; 16] {
    let mut okm = [0u8; 16];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand_multi_info(info, &mut okm)
        .expect("16 bytes is a valid HKDF-SHA256 output length");
    okm
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::seal::Purpose;
    use super::super::test_vectors::{self as tv, bytes, keys};
    use super::*;

    /// Key checks of the two test keys (independent vectors, see `test_vectors`).
    const CHECK_K1: &str = "eaf48e9dd7cc754f027f549306d86a2f";
    const CHECK_K2: &str = "79fb9575ed18e1c509c1bc27e1a7e277";

    fn list(checks: &[(u8, [u8; 16])], retired: &[u8]) -> KeyCheckList {
        KeyCheckList {
            version: 7,
            checks: checks.iter().copied().collect::<BTreeMap<_, _>>(),
            retired: retired.iter().copied().collect::<BTreeSet<_>>(),
        }
    }

    #[test]
    fn derivations_match_the_golden_vectors() {
        let ns = ns(&tv::II_CANISTER, tv::ISSUER);
        assert_eq!(hex::encode(ns), tv::NS_HEX);
        assert_eq!(hex::encode(record_key(&ns, &tv::SID_UUID)), tv::RECORD_KEY_HEX);
        assert_eq!(
            hex::encode(&x_seed(&tv::CONNECT_SECRET)[..]),
            "b0ed8273ce44912ecb76f1c392208690ca76c28605647e31b7926eaba68b3721"
        );
        let s = s_seed(&tv::CONNECT_SECRET);
        assert_eq!(hex::encode(&s[..]), tv::S_SEED_HEX);
        assert_eq!(hex::encode(put_op(&tv::CONNECT_SECRET)), "eb1f3f9be26e1133bc54eb29873c9602");
        assert_eq!(
            hex::encode(put_op_for(&tv::CONNECT_SECRET, &[0x24; 32])),
            "55581cedc421b93fa2e6ed8169eaff02"
        );
        let proof = code_proof(&s);
        assert_eq!(hex::encode(proof), tv::CODE_PROOF_HEX);
        assert_eq!(hex::encode(code_lock(&proof)), "c1572f47c8b791ed22e838505cf092e2");
        assert_eq!(hex::encode(at_bind(&s)), tv::AT_BIND_HEX);
        assert_eq!(
            hex::encode(exchange_id(&tv::CODE_ID, tv::VERIFIER)),
            "4329e3459f0cd841fbfd1cf22bb9e85f"
        );
        assert_eq!(hex::encode(client_hash(tv::CLIENT_ID)), tv::CLIENT_HASH_HEX);
    }

    // The derivations that must differ do: X and S are independent keys of one
    // connect, and every input of a namespace or exchange id matters.
    #[test]
    fn derivations_separate_their_inputs() {
        assert_ne!(x_seed(&tv::CONNECT_SECRET), s_seed(&tv::CONNECT_SECRET));
        let ns = ns(&tv::II_CANISTER, tv::ISSUER);
        assert_ne!(ns, super::ns(&tv::II_CANISTER, "https://mcp.example.com/mcp-beta"));
        assert_ne!(ns, super::ns(&[0, 0, 0, 0, 0, 0, 0, 8, 1, 1], tv::ISSUER));
        assert_ne!(record_key(&ns, &tv::SID_UUID), record_key(&ns, &[0; 16]));
        assert_ne!(exchange_id(&tv::CODE_ID, "a"), exchange_id(&tv::CODE_ID, "b"));
        assert_ne!(exchange_id(&tv::CODE_ID, "a"), exchange_id(&[0; 16], "a"));
    }

    #[test]
    fn key_checks_and_fingerprints_match_the_golden_vectors() {
        let keys = keys();
        assert_eq!(keys.key_check(1), Some(bytes(CHECK_K1)));
        assert_eq!(keys.key_check(2), Some(bytes(CHECK_K2)));
        assert_eq!(keys.key_check(3), None);
        assert_eq!(keys.fingerprint(1).as_deref(), Some(&CHECK_K1[..16]));
        assert_eq!(keys.fingerprint(2).as_deref(), Some(&CHECK_K2[..16]));
        assert_eq!(keys.fingerprint(3), None);
    }

    #[test]
    fn parse_accepts_both_alphabets_with_or_without_padding() {
        let k1_unpadded = tv::K1_STD_B64.trim_end_matches('=');
        let k1_url = k1_unpadded.replace('+', "-").replace('/', "_");
        let k2_padded = format!("{}=", tv::K2_URL_B64);
        for spec in [
            format!("1:{},2:{}", tv::K1_STD_B64, tv::K2_URL_B64),
            format!("1:{k1_unpadded},2:{k2_padded}"),
            format!("1:{k1_url},2:{k2_padded}"),
        ] {
            let parsed = SealingKeys::parse(&spec).expect(&spec);
            assert_eq!(parsed.kids().collect::<Vec<_>>(), [1, 2]);
            assert_eq!(parsed.key_check(1), Some(bytes(CHECK_K1)), "{spec}");
            assert_eq!(parsed.key_check(2), Some(bytes(CHECK_K2)), "{spec}");
        }
    }

    // Order is kept as given (it is the sealing preference), and the whitespace
    // and line breaks of a file are tolerated.
    #[test]
    fn parse_keeps_the_order_and_tolerates_a_file_layout() {
        let spec = format!("\n  2 : {} ,\r\n\n1:{}\n\n", tv::K2_URL_B64, tv::K1_STD_B64);
        let parsed = SealingKeys::parse(&spec).unwrap();
        assert_eq!(parsed.kids().collect::<Vec<_>>(), [2, 1]);
        let one_per_line = format!("255:{}\n7:{}\n", tv::K1_STD_B64, tv::K2_URL_B64);
        let parsed = SealingKeys::parse(&one_per_line).unwrap();
        assert_eq!(parsed.kids().collect::<Vec<_>>(), [255, 7]);
        assert_eq!(parsed.key_check(255), Some(bytes(CHECK_K1)));
    }

    #[test]
    fn parse_refuses_bad_specs() {
        let k1 = tv::K1_STD_B64;
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
        // The last character of K1 carries non-zero trailing bits: another
        // spelling of the same bytes, which one key must not have.
        let trailing_bits = k1.replace("Hh8=", "Hh9=");
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "Empty"),
            (" ,\n , \r\n".into(), "Empty"),
            (k1.into(), "Malformed { entry: 1 }"),
            (format!("1:{k1},{k1}"), "Malformed { entry: 2 }"),
            (format!("0:{k1}"), "InvalidKid { entry: 1 }"),
            (format!("256:{k1}"), "InvalidKid { entry: 1 }"),
            (format!("+1:{k1}"), "InvalidKid { entry: 1 }"),
            (format!("-1:{k1}"), "InvalidKid { entry: 1 }"),
            (format!("x:{k1}"), "InvalidKid { entry: 1 }"),
            (format!(":{k1}"), "InvalidKid { entry: 1 }"),
            (format!("1:{k1},1:{}", tv::K2_URL_B64), "DuplicateKid(1)"),
            (format!("1:{k1},01:{}", tv::K2_URL_B64), "DuplicateKid(1)"),
            (format!("3:{}", b64(31)), "InvalidKey(3)"),
            (format!("3:{}", b64(33)), "InvalidKey(3)"),
            (format!("3:{}", b64(64)), "InvalidKey(3)"),
            ("3:".into(), "InvalidKey(3)"),
            ("3:!!!!".into(), "InvalidKey(3)"),
            (format!("3:{trailing_bits}"), "InvalidKey(3)"),
            (format!("3:{k1}=="), "InvalidKey(3)"),
        ];
        for (spec, want) in cases {
            let err = SealingKeys::parse(&spec).expect_err(&spec);
            assert_eq!(format!("{err:?}"), want, "{spec:?}");
            // The message names positions and kids, never what an entry held.
            let message = err.to_string();
            assert!(!message.contains(k1) && !message.contains("AAEC"), "{message}");
        }
    }

    #[test]
    fn from_file_reads_a_keyring_file() {
        let path = std::env::temp_dir().join(format!(
            "imcp2-sealing-keys-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, format!("2:{}\n1:{}\n", tv::K2_URL_B64, tv::K1_STD_B64)).unwrap();
        let parsed = SealingKeys::from_file(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed.unwrap().kids().collect::<Vec<_>>(), [2, 1]);

        let missing = std::env::temp_dir().join("imcp2-sealing-keys-that-do-not-exist");
        let err = SealingKeys::from_file(&missing).unwrap_err();
        assert!(matches!(err, KeysError::Io { .. }), "{err:?}");
        assert!(err.to_string().contains("imcp2-sealing-keys-that-do-not-exist"), "{err}");
        assert!(std::error::Error::source(&err).is_some());
    }

    // `Debug` shows kids and fingerprints and nothing of the keys, in any of
    // the spellings a log line might carry them.
    #[test]
    fn debug_shows_fingerprints_and_no_key_bytes() {
        let shown = format!("{:?} {:#?}", keys(), keys());
        assert!(shown.contains(&CHECK_K1[..16]) && shown.contains(&CHECK_K2[..16]), "{shown}");
        for key in [(0u8..32).collect::<Vec<_>>(), (0x20u8..0x40).collect()] {
            assert!(!shown.contains(&hex::encode(&key)), "{shown}");
            assert!(!shown.contains(&format!("{key:?}")[1..20]), "{shown}");
        }
        for b64 in [tv::K1_STD_B64, tv::K2_URL_B64] {
            assert!(!shown.contains(&b64[..12]), "{shown}");
        }
    }

    #[test]
    fn kid_states() {
        let keys = keys();
        let check1 = keys.key_check(1).unwrap();
        let other = [0x55; 16];
        assert_eq!(keys.kid_state(1, None), KidState::Unknown);
        assert_eq!(keys.kid_state(1, Some(&list(&[(1, check1)], &[]))), KidState::Verified);
        assert_eq!(keys.kid_state(1, Some(&list(&[(1, other)], &[]))), KidState::Mismatch);
        assert_eq!(keys.kid_state(1, Some(&list(&[(2, check1)], &[]))), KidState::Unpublished);
        // Retirement wins, even over a matching check.
        assert_eq!(keys.kid_state(1, Some(&list(&[(1, check1)], &[1]))), KidState::Retired);
        // A kid this keyring does not hold: the canister's side alone.
        assert_eq!(keys.kid_state(9, None), KidState::Unknown);
        assert_eq!(keys.kid_state(9, Some(&list(&[(9, other)], &[]))), KidState::Mismatch);
        assert_eq!(keys.kid_state(9, Some(&list(&[], &[]))), KidState::Unpublished);
        assert_eq!(keys.kid_state(9, Some(&list(&[], &[9]))), KidState::Retired);
        assert!(keys.contains(1) && keys.contains(2) && !keys.contains(9) && !keys.contains(0));
    }

    // The sealing kid is the first Verified kid in keyring order; a kid in any
    // other state is skipped, and with the checks unknown there is none.
    #[test]
    fn sealing_kid_is_the_first_verified_kid() {
        let keys =
            SealingKeys::parse(&format!("2:{},1:{}", tv::K2_URL_B64, tv::K1_STD_B64)).unwrap();
        let (c1, c2) = (keys.key_check(1).unwrap(), keys.key_check(2).unwrap());
        assert_eq!(keys.sealing_kid(None), None, "no sealing while Unknown");
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, c1), (2, c2)], &[]))), Some(2));
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, c1), (2, [0; 16])], &[]))), Some(1));
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, c1)], &[]))), Some(1));
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, c1), (2, c2)], &[2]))), Some(1));
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, [0; 16]), (2, [0; 16])], &[]))), None);
        assert_eq!(keys.sealing_kid(Some(&list(&[], &[]))), None);
        assert_eq!(keys.sealing_kid(Some(&list(&[(1, c1), (2, c2)], &[1, 2]))), None);
    }

    // One subkey per kid and purpose, and the nonce subkeys apart from them.
    #[test]
    fn subkeys_are_separate_per_kid_and_purpose() {
        let keys = keys();
        let purposes = [
            Purpose::Record,
            Purpose::Connect,
            Purpose::Code,
            Purpose::AccessToken,
            Purpose::DeployRecord,
        ];
        let mut seen = BTreeSet::new();
        for kid in [1, 2] {
            for purpose in purposes {
                assert!(seen.insert(*keys.subkey(kid, purpose).unwrap()));
                assert!(seen.insert(*keys.nonce_subkey(kid, purpose).unwrap()));
            }
        }
        assert_eq!(seen.len(), 20);
        assert!(keys.subkey(3, Purpose::Record).is_none());
        assert!(keys.nonce_subkey(3, Purpose::Record).is_none());
    }

    #[test]
    fn sids_have_one_spelling() {
        assert_eq!(parse_sid(tv::SID), Some(tv::SID_UUID));
        assert_eq!(format_sid(&tv::SID_UUID), tv::SID);
        // The legacy flow's format round-trips.
        let legacy = format!("sess-{}", Uuid::new_v4());
        assert_eq!(format_sid(&parse_sid(&legacy).unwrap()), legacy);
        for other in [
            "6f1c9a3e-2b4d-4c8e-9f00-112233445566",
            "sess-6F1C9A3E-2B4D-4C8E-9F00-112233445566",
            "sess-6f1c9a3e2b4d4c8e9f00112233445566",
            "sess-{6f1c9a3e-2b4d-4c8e-9f00-112233445566}",
            "sess-urn:uuid:6f1c9a3e-2b4d-4c8e-9f00-112233445566",
            "sess-6f1c9a3e-2b4d-4c8e-9f00-112233445566 ",
            "sess-6f1c9a3e-2b4d-4c8e-9f00-11223344556",
            "sess-",
            "",
        ] {
            assert_eq!(parse_sid(other), None, "{other:?}");
        }
    }

    #[test]
    fn ct_eq_compares_contents_and_lengths() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!ct_eq(&[0, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2]));
    }
}
