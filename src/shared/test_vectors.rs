//! Fixed inputs of the golden-vector tests of `src/shared`, shared by the
//! tests of every file so the vectors chain: the payloads `codec` pins are the
//! plaintexts `seal` pins, sealed under the keys and contexts `keys` pins.
//!
//! The expected outputs in those tests were computed independently of this
//! crate, from the labels and layouts the design states: SHA-256, HMAC and HKDF
//! from Python's standard library, and XChaCha20-Poly1305 as HChaCha20 (checked
//! against the draft-irtf-cfrg-xchacha test vector) over the `cryptography`
//! package's ChaCha20-Poly1305. A passing vector therefore shows the
//! implementation follows the contract, not only that it is stable.

use zeroize::Zeroizing;

use super::codec::{CodePayload, ConnectPayload, RecordPayload, TokenPayload};
use super::keys::SealingKeys;

/// Key 1: the bytes 0x00..=0x1f, in standard padded base64.
pub(crate) const K1_STD_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
/// Key 2: the bytes 0x20..=0x3f, in URL-safe unpadded base64.
pub(crate) const K2_URL_B64: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
/// A third key, for a node holding a different key under a kid: 32 × 0x99.
pub(crate) const K_OTHER_B64: &str = "mZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZk=";

/// The principal bytes of `rdmx6-jaaaa-aaaaa-aaadq-cai` (production II).
pub(crate) const II_CANISTER: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 7, 1, 1];
pub(crate) const ISSUER: &str = "https://mcp.example.com/mcp";
pub(crate) const SID: &str = "sess-6f1c9a3e-2b4d-4c8e-9f00-112233445566";
pub(crate) const SID_UUID: [u8; 16] = [
    0x6f, 0x1c, 0x9a, 0x3e, 0x2b, 0x4d, 0x4c, 0x8e, 0x9f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
];
pub(crate) const CONNECT_SECRET: [u8; 32] = [0x42; 32];
pub(crate) const CODE_ID: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
/// RFC 7636 Appendix B's verifier and its S256 challenge.
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(crate) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub(crate) const CLIENT_ID: &str = "https://claude.ai/oauth/claude-code-client-metadata";
pub(crate) const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";

/// Expected derivations (see the module docs for how they were computed).
pub(crate) const NS_HEX: &str = "cb75dffbe4cd0801748278c0d15cb9c3";
pub(crate) const RECORD_KEY_HEX: &str =
    "cb75dffbe4cd0801748278c0d15cb9c320fd36c9a961a60d1a694523396cef42";
pub(crate) const S_SEED_HEX: &str =
    "742d25fb39182afcea03a318e4174f529328222dd15d46be8bc4556568b028c0";
pub(crate) const CODE_PROOF_HEX: &str = "ac3a8c2c799a13e44771de5df6f6c3b9";
pub(crate) const AT_BIND_HEX: &str = "6a7aa16530b44db2b41d39965926ca06";
pub(crate) const CLIENT_HASH_HEX: &str = "569ea71ec53b5b4e5b1bd92142355f9b";

/// The keyring `1:K1,2:K2`.
pub(crate) fn keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{K1_STD_B64},2:{K2_URL_B64}")).expect("test keyring")
}

/// `hex` as an array of `N` bytes.
pub(crate) fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    hex::decode(hex).expect("hex").try_into().expect("length")
}

/// The SHA-256 of [`VERIFIER`], i.e. [`CHALLENGE`] decoded.
pub(crate) fn challenge_digest() -> [u8; 32] {
    bytes("13d31e961a1ad8ec2f16b10c4c982e0876a878ad6df144566ee1894acb70f9c3")
}

pub(crate) fn record() -> RecordPayload {
    RecordPayload {
        sid_uuid: SID_UUID,
        s_seed: Zeroizing::new(bytes(S_SEED_HEX)),
        grant_exp_ns: 1_800_000_000_000_000_000,
        read_only: Some(true),
        created_ns: 1_790_000_000_000_000_000,
    }
}

pub(crate) fn connect() -> ConnectPayload {
    ConnectPayload {
        created_at_s: 1_790_000_000,
        connect_secret: Zeroizing::new(CONNECT_SECRET),
        client_hash: bytes(CLIENT_HASH_HEX),
        challenge: Some(challenge_digest()),
        redirect_uri: REDIRECT.into(),
        client_state: "xyz".into(),
    }
}

pub(crate) fn code() -> CodePayload {
    CodePayload {
        sid_uuid: SID_UUID,
        issued_at_s: 1_790_000_100,
        client_hash: bytes(CLIENT_HASH_HEX),
        challenge: Some(challenge_digest()),
        code_id: CODE_ID,
        code_proof: bytes(CODE_PROOF_HEX),
    }
}

pub(crate) fn token() -> TokenPayload {
    TokenPayload {
        sid_uuid: SID_UUID,
        grant_exp_ns: 1_800_000_000_000_000_000,
        consumed_at_s: 1_790_000_110,
        at_bind: bytes(AT_BIND_HEX),
    }
}
