//! Self-describing dynamic-client-registration ids: `imcp2_dcr1.` followed by
//! the unpadded base64url of
//!
//! ```text
//! v = 1 (u8) ‖ n (u8) ‖ n × (len u16 BE ‖ redirect_uri)
//! ```
//!
//! In shared mode `/oauth/register` mints one of these instead of storing a
//! registration, so any node can check a later `/oauth/authorize` from the id
//! alone, with no canister call and no replication lag. The id is not sealed
//! and does not depend on the keyring: it only carries what the client
//! registered, and it is honoured only after the same checks a stored
//! registration gets (`redirect_allowed`, which re-applies the hosted-redirect
//! allow-list), so it admits nothing open registration would not.
//!
//! Ids are decoded in BOTH modes, so clients keep working after sharing is
//! turned off, or after a rollback to another release that decodes them (any
//! from the one that added shared sessions on); that is the one way an
//! unconfigured server differs from one that predates shared sessions. A
//! rollback to a release from before them decodes no such id and holds no
//! registration for it: those clients are refused at `/oauth/authorize` until
//! they register again, which a client does when its id is refused, or a user
//! does by removing the connector and adding it again.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::auth::{MAX_REDIRECT_URIS, MAX_REDIRECT_URI_LEN};

/// The prefix of every self-describing client id; the digit is the format
/// version.
const PREFIX: &str = "imcp2_dcr1.";
/// The version byte of the encoded body.
const VERSION: u8 = 1;
/// Ceiling on a whole client id, prefix included: the bound a `client_id` URL
/// has too, so the id fits wherever a client id is passed or stored.
const MAX_CLIENT_ID_LEN: usize = 2048;

/// The self-describing client id of a registration with `redirect_uris`, or
/// `None` when it would break a limit a registration is held to: no URI, more
/// than [`MAX_REDIRECT_URIS`], one longer than [`MAX_REDIRECT_URI_LEN`] bytes,
/// or an id over 2048 characters. Deterministic: the same URIs give the same id.
pub(crate) fn encode_client_id(redirect_uris: &[String]) -> Option<String> {
    if redirect_uris.is_empty() || redirect_uris.len() > MAX_REDIRECT_URIS {
        return None;
    }
    let mut body = Vec::with_capacity(2 + redirect_uris.iter().map(|u| 2 + u.len()).sum::<usize>());
    body.push(VERSION);
    body.push(u8::try_from(redirect_uris.len()).ok()?);
    for uri in redirect_uris {
        if uri.len() > MAX_REDIRECT_URI_LEN {
            return None;
        }
        body.extend_from_slice(&u16::try_from(uri.len()).ok()?.to_be_bytes());
        body.extend_from_slice(uri.as_bytes());
    }
    let id = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(body));
    (id.len() <= MAX_CLIENT_ID_LEN).then_some(id)
}

/// The redirect URIs a self-describing client id carries, or `None` for
/// anything [`encode_client_id`] could not have produced: another prefix or
/// version, base64 that is not canonical unpadded base64url, a URI count or
/// length over the registration limits, non-UTF-8, or bytes past the last URI.
/// The limits are checked again here because the id comes from the client.
pub(crate) fn decode_client_id(client_id: &str) -> Option<Vec<String>> {
    if client_id.len() > MAX_CLIENT_ID_LEN {
        return None;
    }
    let body = URL_SAFE_NO_PAD.decode(client_id.strip_prefix(PREFIX)?).ok()?;
    let [VERSION, count, uris_bytes @ ..] = body.as_slice() else {
        return None;
    };
    let count = usize::from(*count);
    if count == 0 || count > MAX_REDIRECT_URIS {
        return None;
    }
    let mut rest = uris_bytes;
    let mut uris = Vec::with_capacity(count);
    for _ in 0..count {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        if len > MAX_REDIRECT_URI_LEN || len > tail.len() {
            return None;
        }
        let (uri, tail) = tail.split_at(len);
        uris.push(std::str::from_utf8(uri).ok()?.to_owned());
        rest = tail;
    }
    rest.is_empty().then_some(uris)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[REDIRECT, LOOPBACK]` as an id (independent vector, see `test_vectors`).
    const GOLDEN: &str =
        "imcp2_dcr1.AQIAJ2h0dHBzOi8vY2xhdWRlLmFpL2FwaS9tY3AvYXV0aF9jYWxsYmFjawAfaHR0cDo\
        vLzEyNy4wLjAuMTozMzQxOC9jYWxsYmFjaw";
    const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
    const LOOPBACK: &str = "http://127.0.0.1:33418/callback";

    fn uris(list: &[&str]) -> Vec<String> {
        list.iter().map(|u| u.to_string()).collect()
    }

    /// An id over a hand-built body, for the shapes the encoder never writes.
    fn id_of(body: &[u8]) -> String {
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(body))
    }

    /// The body of one URI entry: its `u16` length and bytes.
    fn entry(uri: &[u8]) -> Vec<u8> {
        [&u16::try_from(uri.len()).unwrap().to_be_bytes()[..], uri].concat()
    }

    #[test]
    fn ids_match_the_golden_vector_and_round_trip() {
        let registered = uris(&[REDIRECT, LOOPBACK]);
        assert_eq!(encode_client_id(&registered).as_deref(), Some(GOLDEN));
        assert_eq!(decode_client_id(GOLDEN), Some(registered));
        for list in [vec![LOOPBACK], vec!["x"; MAX_REDIRECT_URIS], vec![""]] {
            let registered = uris(&list);
            let id = encode_client_id(&registered).unwrap();
            assert_eq!(decode_client_id(&id), Some(registered));
        }
    }

    #[test]
    fn encoding_holds_the_registration_limits() {
        assert_eq!(encode_client_id(&[]), None);
        assert_eq!(encode_client_id(&uris(&vec!["x"; MAX_REDIRECT_URIS + 1])), None);
        assert_eq!(encode_client_id(&["x".repeat(MAX_REDIRECT_URI_LEN + 1)]), None);
        // Each URI is within its limit, but the id would not be.
        assert_eq!(encode_client_id(&["x".repeat(800), "y".repeat(800)]), None);
        // The longest single URI that fits, and one byte more.
        let room = (MAX_CLIENT_ID_LEN - PREFIX.len()) / 4 * 3 - 4;
        let longest = encode_client_id(&["z".repeat(room)]).unwrap();
        assert!(longest.len() <= MAX_CLIENT_ID_LEN && longest.len() > MAX_CLIENT_ID_LEN - 4);
        assert_eq!(decode_client_id(&longest), Some(vec!["z".repeat(room)]));
        assert_eq!(encode_client_id(&["z".repeat(room + 1)]), None);
    }

    #[test]
    fn decoding_refuses_what_the_encoder_cannot_produce() {
        let one = entry(LOOPBACK.as_bytes());
        let cases: Vec<(String, &str)> = vec![
            ("client-0123".into(), "a legacy id"),
            (GOLDEN.replacen("dcr1", "dcr2", 1), "another version prefix"),
            (format!("{GOLDEN}="), "padding"),
            (GOLDEN.replacen('A', "+", 1), "a standard-alphabet character"),
            (PREFIX.to_string(), "no body"),
            (id_of(&[[2, 1].as_slice(), &one].concat()), "body version 2"),
            (id_of(&[[1, 0].as_slice()].concat()), "no URI"),
            (id_of(&[[1, 2].as_slice(), &one].concat()), "fewer URIs than counted"),
            (id_of(&[[1, 1].as_slice(), &one, &[0]].concat()), "trailing bytes"),
            (id_of(&[[1, 1].as_slice(), &one[..one.len() - 1]].concat()), "a truncated URI"),
            (id_of(&[1, 1, 0]), "a truncated length"),
            (id_of(&[[1, 1].as_slice(), &entry(&[0x68, 0xff, 0xfe])].concat()), "non-UTF-8"),
            (
                id_of(&[[1, 17].as_slice(), &entry(b"x").repeat(17)].concat()),
                "more URIs than a registration may hold",
            ),
            (
                id_of(
                    &[
                        [1, 1].as_slice(),
                        &u16::try_from(MAX_REDIRECT_URI_LEN + 1).unwrap().to_be_bytes(),
                    ]
                    .concat(),
                ),
                "a URI length over the limit",
            ),
            (
                id_of(&[[1, 2].as_slice(), &entry(&[b'a'; 800]), &entry(&[b'b'; 800])].concat()),
                "an id over 2048 characters",
            ),
        ];
        for (id, what) in cases {
            assert_eq!(decode_client_id(&id), None, "{what}: {id:.60}");
        }
    }
}
