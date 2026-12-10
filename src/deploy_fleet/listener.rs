//! The peer listener: TLS keyed by the keyring, HTTP/2 with keep-alive pings,
//! and in front of the app a guard that names the calling node, refuses a
//! retired kid, sets the public `Host`, and lets through the deploy hops and
//! the fleet's own routes alone (`docs/scoping-shared-deploys.md` §5.6).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{Fleet, PeerIdentity, PEER_PATH_PREFIX};
use crate::deploy::UPLOAD_PATH;
use crate::shared::peer_tls::ALPN_H2;

/// What the guard checks requests against.
pub(super) struct Guard {
    pub(super) fleet: Arc<Fleet>,
    /// The MCP mounts served (`/mcp`, `/mcp-beta`, or `""` for the root).
    pub(super) mounts: Vec<String>,
    pub(super) host: HeaderValue,
}

impl Guard {
    fn allows(&self, method: &Method, path: &str) -> bool {
        if path.starts_with(PEER_PATH_PREFIX) {
            return true;
        }
        self.mounts.iter().any(|mount| {
            let endpoint = *method == Method::POST
                && (path == mount || path.strip_prefix(mount.as_str()) == Some("/"));
            let upload =
                *method == Method::PUT && path.strip_prefix(mount.as_str()) == Some(UPLOAD_PATH);
            endpoint || upload
        })
    }
}

pub(super) async fn guard(
    State(guard): State<Arc<Guard>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(caller) = request.extensions().get::<PeerIdentity>().cloned() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    // A connection outlives the key checks it was made under, so the key it
    // was made with is judged again, request by request, by its bytes: under
    // any kid that holds them and is still accepted (a keyring may hold the
    // same bytes under two kids, which each side may have named differently
    // at the handshake). A key no longer accepted here gets 421, so the node
    // that sent the request tries another rather than pass on a refusal.
    let accepted = guard.fleet.keys.identify(&caller.spki);
    if accepted.is_none_or(|(name, _)| name != caller.name) {
        tracing::warn!(peer = %caller.name, "peer request under a key no longer accepted");
        return (StatusCode::MISDIRECTED_REQUEST, "the peer's key is no longer accepted here")
            .into_response();
    }
    // The peer is alive and connected now: the time it has failed to answer
    // this node counts from here, so the fence never counts time before it.
    guard.fleet.health.heard_from(&caller.name);
    if !guard.allows(request.method(), request.uri().path()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The transport checks the Host against the public URL's: a forward is
    // addressed to the peer, and comes from a node of the fleet, so the
    // public host is put back.
    request.headers_mut().insert(header::HOST, guard.host.clone());
    next.run(request).await
}

/// Serve `app` to the fleet's nodes on `listener` until `stop`, then let
/// every open connection finish the streams it carries (hyper's graceful
/// shutdown: no new ones) and return once they all have. A deploy served
/// here keeps its client's answer in such a stream until its last event.
pub(super) async fn serve(
    fleet: Arc<Fleet>,
    listener: TcpListener,
    app: Router,
    mounts: Vec<String>,
    stop: CancellationToken,
) {
    let acceptor = match fleet.keys.server_config() {
        Ok(config) => TlsAcceptor::from(config),
        Err(e) => {
            tracing::error!(error = %e, "the peer listener's TLS configuration was refused");
            return;
        }
    };
    let host = HeaderValue::from_str(&fleet.public_host)
        .unwrap_or_else(|_| HeaderValue::from_static("localhost"));
    let guard = Arc::new(Guard { fleet: fleet.clone(), mounts, host });
    let app = app.layer(axum::middleware::from_fn_with_state(guard, self::guard));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let (tcp, from) = tokio::select! {
            _ = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "peer listener accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let (fleet, acceptor, app, stop) =
            (fleet.clone(), acceptor.clone(), app.clone(), stop.clone());
        connections.spawn(async move {
            let _ = tcp.set_nodelay(true);
            // Logged at debug: the port may be reachable from the internet,
            // and a warning per refused connection would let any scanner
            // flood the journal. The count is what to watch; a node of the
            // fleet that is refused logs its own side at warn.
            let tls = match tokio::time::timeout(fleet.timing.connect, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::debug!(%from, error = %e, "peer handshake refused");
                    fleet.count_failure("handshake_in");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%from, "peer handshake timed out");
                    fleet.count_failure("handshake_in");
                    return;
                }
            };
            let (_, connection) = tls.get_ref();
            if connection.alpn_protocol() != Some(ALPN_H2) {
                return;
            }
            let Some((spki, name)) = connection
                .peer_certificates()
                .and_then(|keys| keys.first())
                .and_then(|spki| Some((spki, fleet.keys.identify(spki.as_ref())?.0)))
            else {
                return;
            };
            let spki: Arc<[u8]> = Arc::from(spki.as_ref());
            let service =
                TowerToHyperService::new(app.layer(Extension(PeerIdentity { name, spki })));
            let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            // Adaptive flow-control windows: hyper's fixed defaults (1 MiB a
            // connection, shared by every upload and copy to this node) would
            // hold a healthy copy on a high-latency link more than 8 MiB
            // behind its upload, and have it cut off.
            builder
                .timer(TokioTimer::new())
                .adaptive_window(true)
                .keep_alive_interval(fleet.timing.keepalive)
                .keep_alive_timeout(fleet.timing.keepalive_timeout);
            let connection = builder.serve_connection(TokioIo::new(tls), service);
            tokio::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(e) = result {
                        tracing::debug!(%from, error = %e, "peer connection closed");
                    }
                }
                _ = stop.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
    // Closed before the streams drain: a peer that connects now is refused
    // at once, and tries the next node, rather than wait out a handshake
    // that never comes.
    drop(listener);
    while connections.join_next().await.is_some() {}
}
