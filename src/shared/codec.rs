//! The plaintext payloads sealed by [`super::seal`], and their byte encoding.
//!
//! ```text
//! payload = writer_ver u8 ‖ min_reader u8 ‖ fixed fields ‖ strings [‖ newer fields]
//! ```
//!
//! - Fixed fields are big-endian, in the order the structs below list them.
//!   `Option<bool>` is one byte (0 unknown, 1 false, 2 true); an optional
//!   32-byte value is a flag byte (0 absent, 1 present) and, when present, the
//!   32 bytes.
//! - Strings are UTF-8, each prefixed by its length as a big-endian `u16`.
//! - Evolution is append-only: a newer writer adds fields after everything a
//!   reader knows, and a reader ignores trailing bytes. Only an incompatible
//!   change raises `min_reader`, and a reader below it refuses the payload as
//!   [`CodecError::Newer`], which the caller answers with 503, never 401.
//! - Readers ship one release before writers: a release that starts writing a
//!   new field must follow one that already reads past it. The golden vectors in
//!   the tests pin today's bytes, including payloads of a hypothetical next
//!   version fed to this one.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2_010::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::keys::ct_eq;

/// The version this release writes.
const WRITER_VERSION: u8 = 1;
/// The oldest reader that can read what this release writes.
const MIN_READER: u8 = 1;
/// The version this release reads: payloads demanding a newer reader are
/// refused as [`CodecError::Newer`].
const READER_VERSION: u8 = 1;

/// Ceiling on a connect cookie's two strings together (`redirect_uri` and the
/// client's `state`). The sealed cookie must stay under the 4 KiB a browser
/// keeps per cookie: 2600 bytes of strings make a cookie of about 3.7 KB.
pub(crate) const MAX_CONNECT_STRINGS_LEN: usize = 2600;

const SID_LEN: usize = 16;
const HASH_LEN: usize = 16;
const SECRET_LEN: usize = 32;
const CHALLENGE_LEN: usize = 32;
/// Length of an S256 PKCE challenge: the unpadded base64url of 32 bytes.
const S256_CHALLENGE_TEXT_LEN: usize = 43;

/// Why a payload did not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodecError {
    /// Truncated, or a field holds a value no writer produces.
    Malformed,
    /// Written for a newer reader (`min_reader` above this release's): valid,
    /// but not readable here, so 503 rather than a refusal.
    Newer,
}

/// A session record, sealed into the canister blob.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct RecordPayload {
    /// The session's uuid (the sid is `sess-{uuid}`).
    pub(crate) sid_uuid: [u8; 16],
    /// The session key seed S the II grant is bound to.
    pub(crate) s_seed: Zeroizing<[u8; 32]>,
    /// When II's grant expires, in nanoseconds since the Unix epoch.
    pub(crate) grant_exp_ns: u64,
    /// Whether the grant is read-only, when II said.
    pub(crate) read_only: Option<bool>,
    /// When the record was created, in nanoseconds since the Unix epoch.
    pub(crate) created_ns: u64,
}

/// The `mcp_connect` cookie: everything `/oauth/connect/redeem` needs from the
/// authorize request that started the connect, on whichever node it lands.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct ConnectPayload {
    /// When the connect started, in seconds since the Unix epoch.
    pub(crate) created_at_s: u64,
    /// The connect's root secret: X, S and the put `op_id` derive from it.
    pub(crate) connect_secret: Zeroizing<[u8; 32]>,
    /// [`client_hash`](super::keys::client_hash) of the client.
    pub(crate) client_hash: [u8; 16],
    /// The raw SHA-256 digest of the PKCE S256 challenge
    /// ([`s256_challenge_digest`]).
    pub(crate) challenge: Option<[u8; 32]>,
    /// Where the code goes.
    pub(crate) redirect_uri: String,
    /// The client's `state`, returned with the code.
    pub(crate) client_state: String,
}

/// An authorization code.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct CodePayload {
    /// The session's uuid.
    pub(crate) sid_uuid: [u8; 16],
    /// The `created_at` of the session's record (canister clock, seconds since
    /// the Unix epoch): the code is accepted for `CODE_TTL` from then, whichever
    /// node issued it.
    pub(crate) issued_at_s: u64,
    /// [`client_hash`](super::keys::client_hash) of the client it was issued to.
    pub(crate) client_hash: [u8; 16],
    /// The raw SHA-256 digest of the PKCE S256 challenge.
    pub(crate) challenge: Option<[u8; 32]>,
    /// This code's id, unique per issued code.
    pub(crate) code_id: [u8; 16],
    /// [`code_proof`](super::keys::code_proof) of the session's S.
    pub(crate) code_proof: [u8; 16],
}

/// An access token.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct TokenPayload {
    /// The session's uuid.
    pub(crate) sid_uuid: [u8; 16],
    /// The record's grant expiry, in nanoseconds since the Unix epoch.
    pub(crate) grant_exp_ns: u64,
    /// When the canister consumed the code, in seconds since the Unix epoch.
    pub(crate) consumed_at_s: u64,
    /// [`at_bind`](super::keys::at_bind) of the session's S.
    pub(crate) at_bind: [u8; 16],
}

impl RecordPayload {
    const LEN: usize = SID_LEN + SECRET_LEN + 8 + 1 + 8;

    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new(Self::LEN);
        w.bytes(&self.sid_uuid);
        w.bytes(&self.s_seed[..]);
        w.u64(self.grant_exp_ns);
        w.read_only(self.read_only);
        w.u64(self.created_ns);
        w.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::open(bytes)?;
        let sid_uuid = r.array()?;
        let mut s_seed = Zeroizing::new([0u8; SECRET_LEN]);
        r.fill(&mut s_seed[..])?;
        Ok(Self {
            sid_uuid,
            s_seed,
            grant_exp_ns: r.u64()?,
            read_only: r.read_only()?,
            created_ns: r.u64()?,
        })
    }
}

impl ConnectPayload {
    /// `None` when the two strings together exceed [`MAX_CONNECT_STRINGS_LEN`]:
    /// such a cookie could not be stored by a browser, so the authorize request
    /// is refused instead.
    pub(crate) fn encode(&self) -> Option<Zeroizing<Vec<u8>>> {
        let strings = self.redirect_uri.len() + self.client_state.len();
        if strings > MAX_CONNECT_STRINGS_LEN {
            return None;
        }
        let len = 8 + SECRET_LEN + HASH_LEN + 1 + CHALLENGE_LEN + 2 + 2 + strings;
        let mut w = Writer::new(len);
        w.u64(self.created_at_s);
        w.bytes(&self.connect_secret[..]);
        w.bytes(&self.client_hash);
        w.challenge(self.challenge.as_ref());
        w.string(&self.redirect_uri)?;
        w.string(&self.client_state)?;
        Some(w.finish())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::open(bytes)?;
        let created_at_s = r.u64()?;
        let mut connect_secret = Zeroizing::new([0u8; SECRET_LEN]);
        r.fill(&mut connect_secret[..])?;
        Ok(Self {
            created_at_s,
            connect_secret,
            client_hash: r.array()?,
            challenge: r.challenge()?,
            redirect_uri: r.string()?,
            client_state: r.string()?,
        })
    }
}

impl CodePayload {
    const LEN: usize = SID_LEN + 8 + HASH_LEN + 1 + CHALLENGE_LEN + 16 + 16;

    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new(Self::LEN);
        w.bytes(&self.sid_uuid);
        w.u64(self.issued_at_s);
        w.bytes(&self.client_hash);
        w.challenge(self.challenge.as_ref());
        w.bytes(&self.code_id);
        w.bytes(&self.code_proof);
        w.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::open(bytes)?;
        Ok(Self {
            sid_uuid: r.array()?,
            issued_at_s: r.u64()?,
            client_hash: r.array()?,
            challenge: r.challenge()?,
            code_id: r.array()?,
            code_proof: r.array()?,
        })
    }
}

impl TokenPayload {
    const LEN: usize = SID_LEN + 8 + 8 + 16;

    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new(Self::LEN);
        w.bytes(&self.sid_uuid);
        w.u64(self.grant_exp_ns);
        w.u64(self.consumed_at_s);
        w.bytes(&self.at_bind);
        w.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::open(bytes)?;
        Ok(Self {
            sid_uuid: r.array()?,
            grant_exp_ns: r.u64()?,
            consumed_at_s: r.u64()?,
            at_bind: r.array()?,
        })
    }
}

// The payloads hold S, the connect secret and the proofs derived from S: their
// `Debug` names those fields without their values, so a payload in a log line
// (or a panic message) exposes nothing that grants a session.

impl fmt::Debug for RecordPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordPayload")
            .field("sid_uuid", &hex::encode(self.sid_uuid))
            .field("s_seed", &"<redacted>")
            .field("grant_exp_ns", &self.grant_exp_ns)
            .field("read_only", &self.read_only)
            .field("created_ns", &self.created_ns)
            .finish()
    }
}

impl fmt::Debug for ConnectPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectPayload")
            .field("created_at_s", &self.created_at_s)
            .field("connect_secret", &"<redacted>")
            .field("client_hash", &hex::encode(self.client_hash))
            .field("challenge", &self.challenge.map(hex::encode))
            .field("redirect_uri", &self.redirect_uri)
            .field("client_state", &format_args!("<{} bytes>", self.client_state.len()))
            .finish()
    }
}

impl fmt::Debug for CodePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodePayload")
            .field("sid_uuid", &hex::encode(self.sid_uuid))
            .field("issued_at_s", &self.issued_at_s)
            .field("client_hash", &hex::encode(self.client_hash))
            .field("challenge", &self.challenge.map(hex::encode))
            .field("code_id", &hex::encode(self.code_id))
            .field("code_proof", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for TokenPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPayload")
            .field("sid_uuid", &hex::encode(self.sid_uuid))
            .field("grant_exp_ns", &self.grant_exp_ns)
            .field("consumed_at_s", &self.consumed_at_s)
            .field("at_bind", &"<redacted>")
            .finish()
    }
}

// ---- PKCE ---------------------------------------------------------------------

/// The raw SHA-256 digest an S256 PKCE challenge encodes, which is what the
/// sealed connect cookie and code carry (32 bytes instead of 43 characters).
/// `None` unless `method` is `S256` and `challenge` is exactly the unpadded
/// base64url of 32 bytes, the only shape `/oauth/token` could ever match.
pub(crate) fn s256_challenge_digest(method: Option<&str>, challenge: &str) -> Option<[u8; 32]> {
    if method != Some("S256") || challenge.len() != S256_CHALLENGE_TEXT_LEN {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(challenge).ok()?;
    decoded.try_into().ok()
}

/// The S256 challenge text of a digest: the inverse of
/// [`s256_challenge_digest`].
#[cfg(test)]
pub(crate) fn s256_challenge_text(digest: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(digest)
}

/// Whether `code_verifier` answers the challenge `digest` (RFC 7636 S256:
/// `SHA-256(verifier) == digest`), compared in constant time.
pub(crate) fn pkce_verifies(digest: &[u8; 32], code_verifier: &str) -> bool {
    ct_eq(&Sha256::digest(code_verifier.as_bytes()), digest)
}

// ---- Encoding -----------------------------------------------------------------

/// Builds a payload into zeroizing storage sized up front: a `Vec` that grew
/// would leave its earlier buffers, with the secrets in them, unzeroized.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// A payload with room for `len` bytes of fields after the version header.
    fn new(len: usize) -> Self {
        let mut buf = Zeroizing::new(Vec::with_capacity(2 + len));
        buf.push(WRITER_VERSION);
        buf.push(MIN_READER);
        Self(buf)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_be_bytes());
    }

    fn read_only(&mut self, value: Option<bool>) {
        self.0.push(match value {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });
    }

    fn challenge(&mut self, value: Option<&[u8; 32]>) {
        match value {
            None => self.0.push(0),
            Some(digest) => {
                self.0.push(1);
                self.bytes(digest);
            }
        }
    }

    /// `None` for a string longer than a `u16` length can say.
    fn string(&mut self, value: &str) -> Option<()> {
        let len = u16::try_from(value.len()).ok()?;
        self.bytes(&len.to_be_bytes());
        self.bytes(value.as_bytes());
        Some(())
    }

    fn finish(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

/// Reads a payload's fields in order. Running out of bytes is
/// [`CodecError::Malformed`]; bytes left over are a newer writer's fields and
/// are ignored.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Check the version header and position after it.
    fn open(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let [_writer_ver, min_reader, rest @ ..] = bytes else {
            return Err(CodecError::Malformed);
        };
        if *min_reader > READER_VERSION {
            return Err(CodecError::Newer);
        }
        Ok(Self(rest))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        if self.0.len() < len {
            return Err(CodecError::Malformed);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    /// Copy the next `out.len()` bytes into `out`, for secrets that must land
    /// in zeroizing storage without an intermediate copy.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CodecError> {
        out.copy_from_slice(self.take(out.len())?);
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut out = [0u8; N];
        self.fill(&mut out)?;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn read_only(&mut self) -> Result<Option<bool>, CodecError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(false)),
            2 => Ok(Some(true)),
            _ => Err(CodecError::Malformed),
        }
    }

    fn challenge(&mut self) -> Result<Option<[u8; 32]>, CodecError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.array()?)),
            _ => Err(CodecError::Malformed),
        }
    }

    fn string(&mut self) -> Result<String, CodecError> {
        let len = u16::from_be_bytes(self.array()?);
        let bytes = self.take(usize::from(len))?;
        String::from_utf8(bytes.to_vec()).map_err(|_| CodecError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::seal::{seal_text, Nonce, Purpose};
    use super::super::test_vectors::{self as tv, keys};
    use super::*;

    /// The encodings of the `test_vectors` payloads (independent vectors, see
    /// `test_vectors`).
    const RECORD_HEX: &str = "01016f1c9a3e2b4d4c8e9f00112233445566742d25fb39182afcea03a318e4174f52\
        9328222dd15d46be8bc4556568b028c018fae27693b400000218d75b8423f30000";
    const CONNECT_HEX: &str = "0101000000006ab13b8042424242424242424242424242424242424242424242424242\
        42424242424242569ea71ec53b5b4e5b1bd92142355f9b0113d31e961a1ad8ec2f16b10c4c982e0876a878ad6df14456\
        6ee1894acb70f9c3002768747470733a2f2f636c617564652e61692f6170692f6d63702f617574685f63616c6c626163\
        6b000378797a";
    const CODE_HEX: &str = "01016f1c9a3e2b4d4c8e9f00112233445566000000006ab13be4569ea71ec53b5b4e5b1bd9\
        2142355f9b0113d31e961a1ad8ec2f16b10c4c982e0876a878ad6df144566ee1894acb70f9c3a0a1a2a3a4a5a6a7a8a9\
        aaabacadaeafac3a8c2c799a13e44771de5df6f6c3b9";
    const TOKEN_HEX: &str =
        "01016f1c9a3e2b4d4c8e9f0011223344556618fae27693b40000000000006ab13bee6a7a\
        a16530b44db2b41d39965926ca06";

    /// A payload's decoder, re-encoding what it decoded so checks compare bytes.
    type Decode = fn(&[u8]) -> Result<Vec<u8>, CodecError>;

    /// Each payload's golden encoding and its decoder, for the checks that apply
    /// to all four.
    fn all() -> [(&'static str, Vec<u8>, Decode); 4] {
        [
            ("record", hex::decode(RECORD_HEX).unwrap(), |b| {
                RecordPayload::decode(b).map(|p| p.encode().to_vec())
            }),
            ("connect", hex::decode(CONNECT_HEX).unwrap(), |b| {
                ConnectPayload::decode(b).map(|p| p.encode().unwrap().to_vec())
            }),
            ("code", hex::decode(CODE_HEX).unwrap(), |b| {
                CodePayload::decode(b).map(|p| p.encode().to_vec())
            }),
            ("token", hex::decode(TOKEN_HEX).unwrap(), |b| {
                TokenPayload::decode(b).map(|p| p.encode().to_vec())
            }),
        ]
    }

    #[test]
    fn payloads_match_the_golden_vectors() {
        assert_eq!(hex::encode(&tv::record().encode()[..]), RECORD_HEX);
        assert_eq!(hex::encode(&tv::connect().encode().unwrap()[..]), CONNECT_HEX);
        assert_eq!(hex::encode(&tv::code().encode()[..]), CODE_HEX);
        assert_eq!(hex::encode(&tv::token().encode()[..]), TOKEN_HEX);

        assert_eq!(RecordPayload::decode(&hex::decode(RECORD_HEX).unwrap()), Ok(tv::record()));
        assert_eq!(ConnectPayload::decode(&hex::decode(CONNECT_HEX).unwrap()), Ok(tv::connect()));
        assert_eq!(CodePayload::decode(&hex::decode(CODE_HEX).unwrap()), Ok(tv::code()));
        assert_eq!(TokenPayload::decode(&hex::decode(TOKEN_HEX).unwrap()), Ok(tv::token()));
    }

    // Every value of the enumerated fields round-trips, empty strings included.
    #[test]
    fn every_field_value_round_trips() {
        for read_only in [None, Some(false), Some(true)] {
            let record = RecordPayload { read_only, ..tv::record() };
            assert_eq!(RecordPayload::decode(&record.encode()), Ok(record));
        }
        let connect = ConnectPayload {
            challenge: None,
            redirect_uri: String::new(),
            client_state: "é ✓".into(),
            ..tv::connect()
        };
        assert_eq!(ConnectPayload::decode(&connect.encode().unwrap()), Ok(connect));
        let code = CodePayload { challenge: None, ..tv::code() };
        assert_eq!(CodePayload::decode(&code.encode()), Ok(code));
        let token = TokenPayload { grant_exp_ns: u64::MAX, consumed_at_s: 0, ..tv::token() };
        assert_eq!(TokenPayload::decode(&token.encode()), Ok(token));
    }

    // What a next release may write: a higher writer version with a field
    // appended still decodes here, to the same values; a payload that demands a
    // newer reader is refused as Newer (503), never as Malformed (401).
    #[test]
    fn a_next_version_payload_decodes_or_is_newer() {
        for (name, golden, decode) in all() {
            let mut next = golden.clone();
            next[0] = 2;
            next.extend_from_slice(&[0x01, 0xff, 0x00, 0x05, b'e', b'x', b't', b'r', b'a']);
            assert_eq!(decode(&next), decode(&golden), "{name}");
            assert!(decode(&next).is_ok(), "{name}");

            let mut incompatible = next.clone();
            incompatible[1] = 2;
            assert_eq!(decode(&incompatible), Err(CodecError::Newer), "{name}");
            // Even when this reader could not parse the rest.
            assert_eq!(decode(&[2, 2]), Err(CodecError::Newer), "{name}");
            assert_eq!(decode(&[9, 255, 0xde, 0xad]), Err(CodecError::Newer), "{name}");
        }
    }

    #[test]
    fn truncation_is_malformed() {
        for (name, golden, decode) in all() {
            for len in 0..golden.len() {
                assert_eq!(decode(&golden[..len]), Err(CodecError::Malformed), "{name} at {len}");
            }
        }
    }

    #[test]
    fn values_no_writer_produces_are_malformed() {
        let mut record = hex::decode(RECORD_HEX).unwrap();
        record[2 + 16 + 32 + 8] = 3; // read_only
        assert_eq!(RecordPayload::decode(&record).map(|_| ()), Err(CodecError::Malformed));

        let mut code = hex::decode(CODE_HEX).unwrap();
        code[2 + 16 + 8 + 16] = 2; // the challenge flag
        assert_eq!(CodePayload::decode(&code).map(|_| ()), Err(CodecError::Malformed));

        let mut connect = tv::connect().encode().unwrap().to_vec();
        let last = connect.len() - 1;
        connect[last] = 0xff; // the client state is no longer UTF-8
        assert_eq!(ConnectPayload::decode(&connect).map(|_| ()), Err(CodecError::Malformed));
    }

    // The cookie's strings are capped so the sealed cookie stays under the 4 KiB
    // a browser keeps, and a cookie at the cap still opens as text.
    #[test]
    fn connect_strings_are_capped_to_fit_a_cookie() {
        let at_cap = ConnectPayload {
            redirect_uri: "r".repeat(MAX_CONNECT_STRINGS_LEN - 2048),
            client_state: "s".repeat(2048),
            ..tv::connect()
        };
        let plaintext = at_cap.encode().unwrap();
        let cookie =
            seal_text(&keys(), 1, Purpose::Connect, &[0; 32], &plaintext, Nonce::Random).unwrap();
        let header = format!(
            "mcp_connect={cookie}; Path=/mcp/oauth; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
        );
        assert!(header.len() < 4096, "{}", header.len());

        let over = ConnectPayload { client_state: "s".repeat(2049), ..at_cap };
        assert!(over.encode().is_none());
    }

    #[test]
    fn debug_redacts_the_secrets() {
        let secrets = [
            hex::encode(tv::CONNECT_SECRET),
            tv::S_SEED_HEX.into(),
            tv::CODE_PROOF_HEX.into(),
            tv::AT_BIND_HEX.into(),
            "66, 66, 66".into(),
            "xyz".into(),
        ];
        let shown = format!(
            "{:?} {:?} {:?} {:?} {:#?}",
            tv::record(),
            tv::connect(),
            tv::code(),
            tv::token(),
            tv::connect()
        );
        for secret in &secrets {
            assert!(!shown.contains(secret.as_str()), "{secret} in {shown}");
        }
        assert!(shown.contains("<redacted>") && shown.contains(tv::REDIRECT), "{shown}");
        assert!(shown.contains(&hex::encode(tv::SID_UUID)), "{shown}");
    }

    #[test]
    fn s256_challenges_convert_to_and_from_their_digest() {
        let digest = s256_challenge_digest(Some("S256"), tv::CHALLENGE).unwrap();
        assert_eq!(digest, tv::challenge_digest());
        assert_eq!(s256_challenge_text(&digest), tv::CHALLENGE);
        assert!(pkce_verifies(&digest, tv::VERIFIER));
        assert!(!pkce_verifies(&digest, "another-verifier-another-verifier-another-v"));
        assert!(!pkce_verifies(&digest, ""));

        let c = tv::CHALLENGE;
        // The last character carries two bits past the digest; they must be zero.
        let trailing_bits = c.replace("-cM", "-cN");
        for (method, challenge) in [
            (None, c.to_string()),
            (Some("plain"), c.to_string()),
            (Some("s256"), c.to_string()),
            (Some("S256"), c[..42].to_string()),
            (Some("S256"), format!("{c}A")),
            (Some("S256"), format!("{}=", &c[..42])),
            (Some("S256"), c.replace('-', "+")),
            (Some("S256"), trailing_bits),
            (Some("S256"), "A".repeat(4096)),
        ] {
            assert_eq!(
                s256_challenge_digest(method, &challenge),
                None,
                "{method:?} {challenge:.50}"
            );
        }
    }
}
