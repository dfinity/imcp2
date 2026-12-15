//! A fleet's settings: its nodes, this node's name, the peer listener's
//! address and how many nodes hold each upload. Parsed from the values of the
//! `IMCP2_DEPLOY_*` variables (the binary reads the environment and names the
//! variable in its errors), and checked whole before anything binds.

use std::fmt;
use std::net::SocketAddr;

/// The default number of nodes that hold each upload, the home included.
pub const DEFAULT_COPIES: usize = 3;
/// The most a node name may be long.
const MAX_NAME: usize = 32;

/// One node of a fleet: its name and where its peer listener is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Short and stable, `[a-z0-9-]{1,32}`, the same on every node.
    pub name: String,
    /// The host the peer listener is reached at: a DNS name or an IP address.
    pub host: String,
    /// Its port.
    pub port: u16,
}

/// A fleet's settings, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetConfig {
    /// Every node, this one included, in the order given.
    pub peers: Vec<Peer>,
    /// This node's name, one of the peers'.
    pub own: String,
    /// Where this node's peer listener binds.
    pub listen: SocketAddr,
    /// How many nodes hold each upload, the home included: at least 1, and at
    /// most the number of peers in effect ([`Self::copies_in_effect`]).
    pub copies: usize,
}

/// What is wrong with a fleet's settings. Each variant says which setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetConfigError {
    /// The peers list ([`FleetConfig::peers`]).
    Peers(String),
    /// This node's name.
    Own(String),
    /// The listen address.
    Listen(String),
    /// The number of copies.
    Copies(String),
}

impl fmt::Display for FleetConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Peers(why) | Self::Own(why) | Self::Listen(why) | Self::Copies(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for FleetConfigError {}

impl FleetConfig {
    /// The settings from their values: `peers` as `name=https://host[:port]`
    /// entries separated by commas, `own` this node's name, `listen` a socket
    /// address, `copies` a whole number or `None` for [`DEFAULT_COPIES`].
    pub fn parse(
        peers: &str,
        own: &str,
        listen: &str,
        copies: Option<&str>,
    ) -> Result<Self, FleetConfigError> {
        let peers = parse_peers(peers)?;
        let own = own.trim();
        if !valid_name(own) {
            return Err(FleetConfigError::Own(format!(
                "`{own}` is not a node name ([a-z0-9-], 1 to {MAX_NAME} characters)"
            )));
        }
        if !peers.iter().any(|p| p.name == own) {
            return Err(FleetConfigError::Own(format!(
                "`{own}` is not in the peers list: every node is listed, this one included"
            )));
        }
        let listen = listen.trim().parse::<SocketAddr>().map_err(|_| {
            FleetConfigError::Listen(format!(
                "`{}` is not a socket address (such as 0.0.0.0:8443)",
                listen.trim()
            ))
        })?;
        let copies = match copies.map(str::trim).filter(|c| !c.is_empty()) {
            None => DEFAULT_COPIES,
            Some(text) => text
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| text.parse::<usize>().ok())
                .flatten()
                .filter(|&n| (1..=255).contains(&n))
                .ok_or_else(|| {
                    FleetConfigError::Copies(format!(
                        "`{text}` is not a whole number in 1..=255 (1 keeps no copies)"
                    ))
                })?,
        };
        Ok(Self { peers, own: own.to_string(), listen, copies })
    }

    /// The names of the nodes, in the order given.
    pub fn names(&self) -> Vec<String> {
        self.peers.iter().map(|p| p.name.clone()).collect()
    }

    /// How many nodes hold each upload in effect: [`Self::copies`], but never
    /// more than there are nodes.
    pub fn copies_in_effect(&self) -> usize {
        self.copies.min(self.peers.len())
    }
}

/// `[a-z0-9-]{1,32}`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_peers(spec: &str) -> Result<Vec<Peer>, FleetConfigError> {
    let refuse = |why: String| Err(FleetConfigError::Peers(why));
    let mut peers: Vec<Peer> = Vec::new();
    for (index, entry) in spec.split(',').map(str::trim).filter(|e| !e.is_empty()).enumerate() {
        let position = index + 1;
        let Some((name, url)) = entry.split_once('=') else {
            return refuse(format!("entry {position} is not `name=https://host:port`"));
        };
        let (name, url) = (name.trim(), url.trim());
        if !valid_name(name) {
            return refuse(format!(
                "entry {position}: `{name}` is not a node name ([a-z0-9-], 1 to {MAX_NAME} \
                 characters)"
            ));
        }
        if peers.iter().any(|p| p.name == name) {
            return refuse(format!("`{name}` is listed twice"));
        }
        let (host, port) =
            parse_endpoint(url).map_err(|why| FleetConfigError::Peers(format!("{name}: {why}")))?;
        if peers.iter().any(|p| p.host == host && p.port == port) {
            return refuse(format!("{name}: {url} is another node's endpoint too"));
        }
        peers.push(Peer { name: name.to_string(), host, port });
    }
    if peers.is_empty() {
        return refuse("no nodes: list every node, this one included".into());
    }
    Ok(peers)
}

/// `https://host[:port]`, nothing more.
fn parse_endpoint(text: &str) -> Result<(String, u16), String> {
    let url = url::Url::parse(text).map_err(|e| format!("`{text}` is not a URL ({e})"))?;
    if url.scheme() != "https" {
        return Err(format!("`{text}` must be https: the peer channel is TLS"));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!("`{text}` must be https://host:port and nothing more"));
    }
    let host = match url.host() {
        Some(url::Host::Domain(domain)) => domain.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(format!("`{text}` names no host")),
    };
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEERS: &str = "node-a=https://10.0.0.1:8443, node-b=https://b.example.com:8443,\
                         node-c=https://[fd00::3]";

    #[test]
    fn a_fleet_is_read_whole() {
        let fleet = FleetConfig::parse(PEERS, " node-b ", "0.0.0.0:8443", None).expect("valid");
        assert_eq!(fleet.names(), ["node-a", "node-b", "node-c"]);
        assert_eq!(
            fleet.peers[2],
            Peer { name: "node-c".into(), host: "fd00::3".into(), port: 443 },
            "an IPv6 host, and the https port by default"
        );
        assert_eq!(fleet.own, "node-b");
        assert_eq!(fleet.listen, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(fleet.copies, DEFAULT_COPIES);
        assert_eq!(fleet.copies_in_effect(), 3);

        let two = FleetConfig::parse("a=https://a:1,b=https://b:1", "a", "[::]:1", Some("5"))
            .expect("valid");
        assert_eq!((two.copies, two.copies_in_effect()), (5, 2), "no more copies than nodes");
    }

    #[test]
    fn every_bad_setting_is_refused_and_named() {
        let refused = |peers: &str, own: &str, listen: &str, copies: Option<&str>| {
            FleetConfig::parse(peers, own, listen, copies).expect_err("refused")
        };
        let listen = "0.0.0.0:8443";
        for (peers, why) in [
            ("", "no nodes"),
            ("node-a", "not `name=https://host:port`"),
            ("Node-A=https://a:1", "not a node name"),
            ("a=https://a:1,a=https://b:1", "listed twice"),
            ("a=http://a:1", "must be https"),
            ("a=https://a:1/mcp", "nothing more"),
            ("a=https://u@a:1", "nothing more"),
            ("a=https://a:1?x=1", "nothing more"),
            ("a=https://a:1,b=https://a:1", "another node's endpoint"),
            ("a=not a url", "not a URL"),
        ] {
            let error = refused(peers, "a", listen, None);
            assert!(matches!(error, FleetConfigError::Peers(_)), "{peers}: {error:?}");
            assert!(error.to_string().contains(why), "{peers}: {error}");
        }
        assert!(matches!(refused(PEERS, "node-z", listen, None), FleetConfigError::Own(_)));
        assert!(matches!(refused(PEERS, "node_a", listen, None), FleetConfigError::Own(_)));
        assert!(matches!(refused(PEERS, "node-a", "8443", None), FleetConfigError::Listen(_)));
        for copies in ["0", "256", "-1", "two", "3.0"] {
            let error = refused(PEERS, "node-a", listen, Some(copies));
            assert!(matches!(error, FleetConfigError::Copies(_)), "{copies}: {error:?}");
        }
        assert_eq!(
            FleetConfig::parse(PEERS, "node-a", listen, Some(" ")).expect("blank").copies,
            DEFAULT_COPIES,
            "a blank count is unset"
        );
    }
}
