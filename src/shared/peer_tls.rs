//! The keys and TLS configurations of the deploy peer channel
//! (`docs/scoping-shared-deploys.md` §5): mutual TLS 1.3 between the nodes of
//! a fleet, each end authenticated by an Ed25519 raw public key (RFC 7250)
//! derived from the deployment keyring.
//!
//! Every node holds the keyring, so every node derives every node's key
//! ([`SealingKeys::peer_tls_seed`]) and the peers list carries no pinned keys.
//! A connection is accepted only when the other end's key is the one derived
//! for a configured name under a kid this node holds and the canister has not
//! retired:
//!
//!   * **the client** presents its own key under its sealing kid, and accepts
//!     the server only if its key is the one derived for the node it meant to
//!     reach, so it is bound to that name;
//!   * **the server** presents its own key under its sealing kid, and accepts a
//!     client whose key is any configured node's, which names the caller.
//!
//! During a rotation the two ends may seal under different kids; each accepts
//! every kid it holds that is not retired, so they still connect. Once a kid is
//! retired its keys are refused, on new connections by the verifiers and on
//! open ones by the peer listener, which checks the caller's kid on every
//! request ([`PeerKeys::still_accepted`]). Sessions are never resumed, so every
//! connection runs the verifiers. Until the key checks are first fetched, a
//! node has no sealing kid and knows no retirements: it neither presents a key
//! nor accepts one, exactly as it seals nothing then.
//!
//! What this proves is that both ends hold the deployment keyring and which
//! configured name each is. Anyone holding the keyring can act as any node,
//! the same trust root as the sealed sessions, which such a holder can read
//! anyway. The provider is named here (aws-lc-rs) rather than left to rustls,
//! which cannot pick one in a build that also compiles ring (`--features
//! e2e`).

use std::fmt;
use std::sync::{Arc, LazyLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use sha2_010::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::keys::{KeyCheckList, KidState, SealingKeys};

/// The one application protocol of the channel: HTTP/2, for its keep-alive
/// pings (a node cut off from the peer that forwarded it a deploy learns it
/// within the ping timeout) and its streams (one connection per peer).
pub(crate) const ALPN_H2: &[u8] = b"h2";

/// The DER of a PKCS#8 v1 Ed25519 private key up to its 32-byte seed
/// (RFC 8410 §7): the seed follows.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The crypto provider of the channel.
static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

/// Where a node reads the canister's key checks from, as they change.
pub(crate) type KeyListSource = Arc<dyn Fn() -> Option<Arc<KeyCheckList>> + Send + Sync>;

/// Why the channel's keys could not be made.
#[derive(Debug)]
pub enum PeerTlsError {
    /// The node's own name is not among the names.
    NotAPeer(String),
    /// A derived key was refused by the TLS library (not expected).
    Key(String),
}

impl fmt::Display for PeerTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPeer(name) => write!(f, "this node's name `{name}` is not in the peers list"),
            Self::Key(why) => write!(f, "a peer-channel key could not be made: {why}"),
        }
    }
}

impl std::error::Error for PeerTlsError {}

/// One node's key under one kid.
struct NodeKey {
    kid: u8,
    name: String,
    certified: Arc<CertifiedKey>,
    spki: Vec<u8>,
}

/// The keys of the channel for one node: every configured node's key under
/// every kid of the keyring, judged against the key checks as they change.
/// Cheap to clone.
#[derive(Clone)]
pub struct PeerKeys(Arc<Inner>);

struct Inner {
    keys: SealingKeys,
    own: String,
    nodes: Vec<NodeKey>,
    key_list: KeyListSource,
}

impl fmt::Debug for PeerKeys {
    /// The names and kids, never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerKeys")
            .field("own", &self.0.own)
            .field("kids", &self.0.keys.kids().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// The SPKI of the key derived for `name` under `kid`, and the key itself.
fn derive(keys: &SealingKeys, kid: u8, name: &str) -> Result<Option<NodeKey>, PeerTlsError> {
    let Some(seed) = keys.peer_tls_seed(kid, name) else { return Ok(None) };
    let mut pkcs8 = Zeroizing::new([0u8; 48]);
    pkcs8[..16].copy_from_slice(&PKCS8_ED25519_PREFIX);
    pkcs8[16..].copy_from_slice(&seed[..]);
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(&pkcs8[..]))
            .map_err(|e| PeerTlsError::Key(e.to_string()))?;
    let spki = signer
        .public_key()
        .ok_or_else(|| PeerTlsError::Key("no public key".into()))?
        .as_ref()
        .to_vec();
    let certified = Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki.clone())], signer));
    Ok(Some(NodeKey { kid, name: name.to_string(), certified, spki }))
}

/// A short public name of node `name`'s key under `kid`, for operators to
/// compare across nodes: the hex of the first 8 bytes of the SHA-256 of its
/// SubjectPublicKeyInfo. `None` when the keyring has no such kid.
pub fn peer_key_fingerprint(keys: &SealingKeys, kid: u8, name: &str) -> Option<String> {
    let node = derive(keys, kid, name).ok().flatten()?;
    Some(hex::encode(&Sha256::digest(&node.spki)[..8]))
}

impl PeerKeys {
    /// The keys of node `own` among `names` (its own included), with the key
    /// checks read from `key_list`.
    pub(crate) fn new(
        keys: &SealingKeys,
        own: &str,
        names: &[String],
        key_list: KeyListSource,
    ) -> Result<Self, PeerTlsError> {
        if !names.iter().any(|name| name == own) {
            return Err(PeerTlsError::NotAPeer(own.to_string()));
        }
        let mut nodes = Vec::new();
        for kid in keys.kids() {
            for name in names {
                nodes.extend(derive(keys, kid, name)?);
            }
        }
        Ok(Self(Arc::new(Inner { keys: keys.clone(), own: own.to_string(), nodes, key_list })))
    }

    /// The canister's key checks now.
    fn list(&self) -> Option<Arc<KeyCheckList>> {
        (self.0.key_list)()
    }

    /// The key this node presents: its own under its sealing kid. `None` until
    /// the key checks are known and one of its kids is verified.
    fn presented(&self) -> Option<Arc<CertifiedKey>> {
        self.own_key(self.presented_kid()?)
    }

    /// This node's key under `kid`.
    fn own_key(&self, kid: u8) -> Option<Arc<CertifiedKey>> {
        self.0
            .nodes
            .iter()
            .find(|n| n.kid == kid && n.name == self.0.own)
            .map(|n| n.certified.clone())
    }

    /// The kid of the key this node presents now ([`Self::presented`]).
    /// This node's own public key (SPKI) under `kid`, as a peer sees it.
    #[cfg(test)]
    pub(crate) fn own_spki(&self, kid: u8) -> Option<Vec<u8>> {
        Some(self.own_key(kid)?.cert.first()?.as_ref().to_vec())
    }

    pub(crate) fn presented_kid(&self) -> Option<u8> {
        self.0.keys.sealing_kid(self.list().as_deref())
    }

    /// Whether keys under `kid` are accepted now: the key checks are known and
    /// `kid` is not retired. (Every kid of a derived key is held.)
    pub(crate) fn still_accepted(&self, kid: u8) -> bool {
        let list = self.list();
        list.is_some() && self.0.keys.kid_state(kid, list.as_deref()) != KidState::Retired
    }

    /// The configured node and kid whose key `spki` is, if keys under that kid
    /// are accepted now. A keyring may hold the same key bytes under two kids,
    /// which derive the same peer keys: any of them still accepted will do,
    /// so that retiring one does not refuse the other.
    pub(crate) fn identify(&self, spki: &[u8]) -> Option<(String, u8)> {
        let node =
            self.0.nodes.iter().filter(|n| n.spki == spki).find(|n| self.still_accepted(n.kid))?;
        Some((node.name.clone(), node.kid))
    }

    /// The configuration of a connection to node `target`, presenting the
    /// key [`Self::presented`] names when the handshake asks.
    pub(crate) fn client_config(&self, target: &str) -> Result<Arc<ClientConfig>, Error> {
        self.client_config_with(target, Arc::new(Presents(self.clone())))
    }

    /// The configuration of one connection to node `target`, presenting this
    /// node's key under `kid` whatever the key checks say by the time the
    /// handshake asks: the client then knows which of its keys the
    /// connection stands on, and drops it once that kid is retired.
    pub(crate) fn client_config_presenting(
        &self,
        target: &str,
        kid: u8,
    ) -> Result<Arc<ClientConfig>, Error> {
        self.client_config_with(target, Arc::new(PresentsKid(self.clone(), kid)))
    }

    fn client_config_with(
        &self,
        target: &str,
        presents: Arc<dyn ResolvesClientCert>,
    ) -> Result<Arc<ClientConfig>, Error> {
        let mut config = ClientConfig::builder_with_provider(PROVIDER.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerIs {
                keys: self.clone(),
                target: target.to_string(),
            }))
            .with_client_cert_resolver(presents);
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        config.resumption = Resumption::disabled();
        Ok(Arc::new(config))
    }

    /// The configuration of the peer listener.
    pub(crate) fn server_config(&self) -> Result<Arc<ServerConfig>, Error> {
        let mut config = ServerConfig::builder_with_provider(PROVIDER.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(ClientIsAPeer(self.clone())))
            .with_cert_resolver(Arc::new(Presents(self.clone())));
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }
}

/// The handshake signature over `message` by the raw key `spki`.
fn signed_by(
    message: &[u8],
    spki: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(spki.as_ref()),
        dss,
        &PROVIDER.signature_verification_algorithms,
    )
}

/// TLS 1.2 is never offered (the configs are TLS 1.3 only, and raw public
/// keys are TLS 1.3 only in rustls).
fn no_tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::General("TLS 1.2 is not used on the peer channel".into()))
}

fn not_a_peer() -> Error {
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

/// Presents this node's key, on either side.
#[derive(Debug)]
struct Presents(PeerKeys);

impl ResolvesClientCert for Presents {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.presented()
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Presents this node's key under one kid, on the client side.
#[derive(Debug)]
struct PresentsKid(PeerKeys, u8);

impl ResolvesClientCert for PresentsKid {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.own_key(self.1)
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl ResolvesServerCert for Presents {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.presented()
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// The client's check: the server is node `target`.
#[derive(Debug)]
struct ServerIs {
    keys: PeerKeys,
    target: String,
}

impl ServerCertVerifier for ServerIs {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.keys.identify(end_entity.as_ref()) {
            Some((name, _)) if name == self.target => Ok(ServerCertVerified::assertion()),
            _ => Err(not_a_peer()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        signed_by(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The server's check: the client is a configured node.
#[derive(Debug)]
struct ClientIsAPeer(PeerKeys);

impl ClientCertVerifier for ClientIsAPeer {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        match self.0.identify(end_entity.as_ref()) {
            Some(_) => Ok(ClientCertVerified::assertion()),
            None => Err(not_a_peer()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        signed_by(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::super::seal::Purpose;
    use super::super::test_vectors::{self as tv, keys};
    use super::*;

    /// Independent vectors (Python's `hmac`/`hashlib` for the seed, the
    /// `cryptography` package for the Ed25519 public key) of the test keyring's
    /// keys for two names.
    const VECTORS: [(u8, &str, &str, &str, &str); 4] = [
        (
            1,
            "node-a",
            "e273be3b5ee1041d66f01206dde6fc995c08564316221ea549f6745d5c30bcbb",
            "302a300506032b657003210044b13f0e7bbd7a695ad1f0cfa5dd77e85a95aabb66a15fa3d0c43017550f3ebc",
            "228310f6c20a28a1",
        ),
        (
            1,
            "node-b",
            "154a6b59d3ecb277f6a6f42bf0a46329f77ed68b92faaab1793b76bd25d1eeca",
            "302a300506032b6570032100bdbf35e411fa01039aaaebf3385e5cc75217669433b3375abf3df3265693de33",
            "5e4737941c2b0390",
        ),
        (
            2,
            "node-a",
            "021c773e95bbc0892ecb31aae5af84fd6421e9f0b8d44621fc2d8b9782d62c53",
            "302a300506032b657003210029e36d0506baaac8d16cae1254350b24b11fb3834b5050c06686aa68739a37b2",
            "133c5565141cd223",
        ),
        (
            2,
            "node-b",
            "52e6aeef79098b3551bfb81b365d77d83a99341f74725d984598ecc7ada1f918",
            "302a300506032b65700321001c4a4d7dc894babeb8a4e9473404d99f8d760132f339c3ecc67f9853048ce334",
            "e9ebae0e6ce7272f",
        ),
    ];

    fn names() -> Vec<String> {
        ["node-a", "node-b", "node-c"].map(String::from).to_vec()
    }

    /// Key checks that verify `verified` of the test keyring and retire
    /// `retired`.
    fn checks(keys: &SealingKeys, verified: &[u8], retired: &[u8]) -> KeyCheckList {
        KeyCheckList {
            version: 1,
            checks: verified
                .iter()
                .map(|&kid| (kid, keys.key_check(kid).expect("held kid")))
                .collect::<BTreeMap<_, _>>(),
            retired: retired.iter().copied().collect::<BTreeSet<_>>(),
        }
    }

    /// A node's keys whose key checks a test can change.
    struct Node {
        keys: PeerKeys,
        list: Arc<Mutex<Option<Arc<KeyCheckList>>>>,
    }

    impl Node {
        fn new(keyring: &SealingKeys, own: &str, list: Option<KeyCheckList>) -> Self {
            let list = Arc::new(Mutex::new(list.map(Arc::new)));
            let source = list.clone();
            let keys = PeerKeys::new(
                keyring,
                own,
                &names(),
                Arc::new(move || source.lock().expect("lock").clone()),
            )
            .expect("keys");
            Self { keys, list }
        }

        fn set(&self, list: KeyCheckList) {
            *self.list.lock().expect("lock") = Some(Arc::new(list));
        }
    }

    // A keyring may hold the same key bytes under two kids, which derive the
    // same peer keys: with one of them retired, a key under the other is
    // still recognized, and the nodes still connect.
    #[tokio::test]
    async fn the_same_key_under_two_kids_survives_retiring_one() {
        // TEST-ONLY bytes 0x00..=0x1f, under both kids.
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let keyring = SealingKeys::parse(&format!("1:{key},2:{key}")).expect("keyring");
        let list = checks(&keyring, &[2], &[1]);
        let a = Node::new(&keyring, "node-a", Some(list.clone()));
        let b = Node::new(&keyring, "node-b", Some(list));
        let presented = a.keys.presented_kid().expect("a kid to present");
        assert_eq!(presented, 2);
        assert_eq!(handshake(&a, "node-b", &b).await, Ok("node-a".to_string()));
    }

    /// Run one handshake: `client` connecting to the node it believes is
    /// `target`, served by `server`. Ok carries the name the server learned.
    async fn handshake(client: &Node, target: &str, server: &Node) -> Result<String, String> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server.keys.server_config().expect("server config"));
        let connector = TlsConnector::from(client.keys.client_config(target).expect("config"));
        let serving = tokio::spawn(async move {
            let mut tls = acceptor.accept(far).await.map_err(|e| e.to_string())?;
            let spki = tls.get_ref().1.peer_certificates().expect("a client key")[0].to_vec();
            let mut byte = [0u8; 1];
            tls.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
            Ok::<_, String>(spki)
        });
        let name = ServerName::try_from("peer.test").expect("name");
        let connecting = async {
            let mut tls = connector.connect(name, near).await.map_err(|e| e.to_string())?;
            tls.write_all(b"x").await.map_err(|e| e.to_string())?;
            tls.flush().await.map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        };
        let connected = connecting.await;
        let served = serving.await.expect("the server task");
        connected?;
        let spki = served?;
        let (name, _) = server.keys.identify(&spki).ok_or("the server cannot name the client")?;
        Ok(name)
    }

    #[test]
    fn keys_match_the_golden_vectors() {
        let keyring = keys();
        for (kid, name, seed, spki, fingerprint) in VECTORS {
            let derived = keyring.peer_tls_seed(kid, name).expect("held kid");
            assert_eq!(hex::encode(&derived[..]), seed, "seed of {name} under kid {kid}");
            let node = derive(&keyring, kid, name).expect("derived").expect("held kid");
            assert_eq!(hex::encode(&node.spki), spki, "public key of {name} under kid {kid}");
            assert_eq!(peer_key_fingerprint(&keyring, kid, name).as_deref(), Some(fingerprint));
        }
        assert!(keyring.peer_tls_seed(9, "node-a").is_none(), "no key under a kid not held");
    }

    // Every name and kid derives its own key, apart from every sealing key.
    #[test]
    fn every_name_and_kid_has_its_own_key() {
        let keyring = keys();
        let mut seen = BTreeSet::new();
        for kid in [1, 2] {
            for name in names() {
                let seed = keyring.peer_tls_seed(kid, &name).expect("held kid");
                assert!(seen.insert(seed.to_vec()), "{name} under kid {kid} is distinct");
            }
            for purpose in [
                Purpose::Record,
                Purpose::Connect,
                Purpose::Code,
                Purpose::AccessToken,
                Purpose::DeployRecord,
            ] {
                let subkey = keyring.subkey(kid, purpose).expect("held kid");
                assert!(!seen.contains(&subkey.to_vec()), "apart from the sealing subkeys");
            }
        }
    }

    /// The node and kid of the key `client` presents to `server` under
    /// `config`.
    async fn presented_under(
        config: Arc<ClientConfig>,
        server: &Node,
    ) -> Result<(String, u8), String> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server.keys.server_config().expect("server config"));
        let serving = tokio::spawn(async move {
            let mut tls = acceptor.accept(far).await.map_err(|e| e.to_string())?;
            let spki = tls.get_ref().1.peer_certificates().expect("a client key")[0].to_vec();
            let mut byte = [0u8; 1];
            tls.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
            Ok::<_, String>(spki)
        });
        let name = ServerName::try_from("peer.test").expect("name");
        let mut tls =
            TlsConnector::from(config).connect(name, near).await.map_err(|e| e.to_string())?;
        tls.write_all(b"x").await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let spki = serving.await.expect("the server task")?;
        server.keys.identify(&spki).ok_or_else(|| "the server cannot name the client".into())
    }

    // A connection's configuration presents the kid it was made for, though
    // the key checks now name another: the client knows which of its keys
    // the connection stands on.
    #[tokio::test]
    async fn a_connection_presents_the_kid_it_was_made_for() {
        let keyring = keys();
        let both = || Some(checks(&keyring, &[1, 2], &[]));
        let a = Node::new(&keyring, "node-a", both());
        let b = Node::new(&keyring, "node-b", both());
        assert_eq!(a.keys.presented_kid(), Some(1), "the checks name kid 1 now");
        let frozen = a.keys.client_config_presenting("node-b", 2).expect("config");
        assert_eq!(presented_under(frozen, &b).await, Ok(("node-a".into(), 2)));
        let live = a.keys.client_config("node-b").expect("config");
        assert_eq!(presented_under(live, &b).await, Ok(("node-a".into(), 1)));
    }

    #[tokio::test]
    async fn two_peers_connect_and_learn_each_others_names() {
        let keyring = keys();
        let a = Node::new(&keyring, "node-a", Some(checks(&keyring, &[1, 2], &[])));
        let b = Node::new(&keyring, "node-b", Some(checks(&keyring, &[1, 2], &[])));
        assert_eq!(handshake(&a, "node-b", &b).await.as_deref(), Ok("node-a"));
        assert_eq!(handshake(&b, "node-a", &a).await.as_deref(), Ok("node-b"));
    }

    // The client is bound to the node it meant to reach: a server holding the
    // keyring but answering as another node is refused.
    #[tokio::test]
    async fn a_server_answering_as_another_node_is_refused() {
        let keyring = keys();
        let list = || Some(checks(&keyring, &[1], &[]));
        let a = Node::new(&keyring, "node-a", list());
        let c = Node::new(&keyring, "node-c", list());
        let refused = handshake(&a, "node-b", &c).await;
        assert!(refused.is_err(), "node-c cannot pass for node-b: {refused:?}");
    }

    // A key derived for a name outside the peers list, or from another
    // keyring, is refused on either side.
    #[tokio::test]
    async fn keys_from_outside_the_fleet_are_refused() {
        let keyring = keys();
        let list = || Some(checks(&keyring, &[1], &[]));
        let a = Node::new(&keyring, "node-a", list());

        let outsider_names = ["node-a", "node-x"].map(String::from).to_vec();
        let outsider_list = Arc::new(Some(Arc::new(checks(&keyring, &[1], &[]))));
        let outsider = Node {
            keys: PeerKeys::new(
                &keyring,
                "node-x",
                &outsider_names,
                Arc::new(move || (*outsider_list).clone()),
            )
            .expect("keys"),
            list: Arc::new(Mutex::new(None)),
        };
        assert!(handshake(&outsider, "node-a", &a).await.is_err(), "an unlisted client");

        let other = SealingKeys::parse(&format!("1:{}", tv::K_OTHER_B64)).expect("keyring");
        let stranger = Node::new(&other, "node-b", Some(checks(&other, &[1], &[])));
        assert!(handshake(&stranger, "node-a", &a).await.is_err(), "a client on another keyring");
        assert!(handshake(&a, "node-b", &stranger).await.is_err(), "a server on another keyring");
    }

    // Mid-rotation one node seals under kid 2 and the other still under kid 1:
    // each accepts every kid it holds that is not retired, so they connect.
    // Once kid 1 is retired, a node presenting it is refused.
    #[tokio::test]
    async fn a_rotation_keeps_the_nodes_connected_until_a_kid_is_retired() {
        let keyring = keys();
        let both = SealingKeys::parse(&format!("2:{},1:{}", tv::K2_URL_B64, tv::K1_STD_B64))
            .expect("keyring");
        let new = Node::new(&both, "node-a", Some(checks(&both, &[1, 2], &[])));
        let old = Node::new(&keyring, "node-b", Some(checks(&keyring, &[1], &[])));
        assert_eq!(handshake(&new, "node-b", &old).await.as_deref(), Ok("node-a"));
        assert_eq!(handshake(&old, "node-a", &new).await.as_deref(), Ok("node-b"));

        new.set(checks(&both, &[2], &[1]));
        assert!(handshake(&old, "node-a", &new).await.is_err(), "kid 1 is retired at node-a");
        assert!(!new.keys.still_accepted(1));
        assert!(new.keys.still_accepted(2));
    }

    // Before the key checks are first fetched a node has no sealing kid and
    // knows no retirements: it neither presents a key nor accepts one.
    #[tokio::test]
    async fn a_node_without_key_checks_takes_no_part() {
        let keyring = keys();
        let a = Node::new(&keyring, "node-a", Some(checks(&keyring, &[1], &[])));
        let b = Node::new(&keyring, "node-b", None);
        assert!(handshake(&a, "node-b", &b).await.is_err());
        assert!(handshake(&b, "node-a", &a).await.is_err());
        assert!(!b.keys.still_accepted(1));
    }

    #[test]
    fn a_node_must_be_in_its_peers_list() {
        let refused = PeerKeys::new(&keys(), "node-z", &names(), Arc::new(|| None));
        assert!(matches!(refused, Err(PeerTlsError::NotAPeer(name)) if name == "node-z"));
    }
}
