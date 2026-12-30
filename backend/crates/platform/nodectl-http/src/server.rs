use crate::platform::PeerTransport;
use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnBuilder,
    service::TowerToHyperService,
};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct TlsPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: String,
    pub tls: Option<TlsPaths>,
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match &mut sigterm {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn drain_in_flight(shutdown: &ShutdownCoordinator) {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while shutdown.in_flight() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Serve an Axum router over HTTP or native `rustls` HTTPS (ALPN `h2`/`http/1.1`)
/// with bounded TLS handshake timeouts and graceful `SIGTERM`/`SIGINT` `ShutdownCoordinator` drain.
pub async fn serve(
    router: Router,
    shutdown: ShutdownCoordinator,
    config: ServerConfig,
) -> Result<(), DomainError> {
    serve_with_hooks(router, shutdown, config, || {}, || {}).await
}

/// Same as [`serve`] with explicit lifecycle hooks fired immediately after listener binding
/// (`on_ready`) and immediately upon receiving a shutdown signal (`on_stopping`).
pub async fn serve_with_hooks(
    router: Router,
    shutdown: ShutdownCoordinator,
    config: ServerConfig,
    on_ready: impl FnOnce() + Send + 'static,
    on_stopping: impl FnOnce() + Send + 'static,
) -> Result<(), DomainError> {
    let listener = TcpListener::bind(&config.listen)
        .await
        .map_err(|e| DomainError::io(format!("bind {}", config.listen), e))?;

    let Some(tls) = config.tls else {
        on_ready();
        let sd = shutdown.clone();
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            on_stopping();
            sd.begin_quiesce();
        })
        .await
        .map_err(|e| DomainError::io("serve HTTP", e))?;
        drain_in_flight(&shutdown).await;
        return Ok(());
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert)
        .map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "open TLS cert PEM").with_source(e)
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "parse TLS cert PEM").with_source(e)
        })?;
    let key = PrivateKeyDer::from_pem_file(&tls.key).map_err(|e| {
        DomainError::new(ErrorCode::ValidationFailed, "parse TLS private key PEM").with_source(e)
    })?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            DomainError::new(ErrorCode::Internal, "configure TLS versions").with_source(e)
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "invalid TLS cert/key pair")
                .with_source(e)
        })?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
    on_ready();

    let stop = shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => {
                on_stopping();
                shutdown.begin_quiesce();
                break;
            }
            accepted = listener.accept() => {
                let (tcp, peer_addr) = accepted.map_err(|e| DomainError::io("accept TCP", e))?;
                let acceptor = acceptor.clone();
                let router = router.clone().layer(Extension(PeerTransport::Tcp(peer_addr)));
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let Some(_guard) = sd.try_admit() else {
                        return;
                    };
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                    else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = TowerToHyperService::new(router);
                    // best-effort: client disconnect or HTTP/2 stream reset is expected on public edge.
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }
    drain_in_flight(&shutdown).await;
    Ok(())
}

/// Serve an Axum router over a Unix Domain Socket (used by `nodectl share serve`) with
/// automatic stale socket cleanup, `0660` permissions, quiescent drain, and socket removal on exit.
#[cfg(unix)]
pub async fn serve_unix(
    router: Router,
    shutdown: ShutdownCoordinator,
    socket_path: &std::path::Path,
) -> Result<(), DomainError> {
    serve_unix_with_hooks(router, shutdown, socket_path, || {}, || {}).await
}

/// Same as [`serve_unix`] with explicit lifecycle hooks fired after UDS bind (`on_ready`)
/// and upon shutdown signal (`on_stopping`).
#[cfg(unix)]
pub async fn serve_unix_with_hooks(
    router: Router,
    shutdown: ShutdownCoordinator,
    socket_path: &std::path::Path,
    on_ready: impl FnOnce() + Send + 'static,
    on_stopping: impl FnOnce() + Send + 'static,
) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| DomainError::io("create unix socket parent dir", e))?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .map_err(|e| DomainError::io("remove stale unix socket", e))?;
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| DomainError::io(format!("bind unix socket {}", socket_path.display()), e))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| DomainError::io("chmod unix socket 0660", e))?;
    on_ready();

    let stop = shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => {
                on_stopping();
                shutdown.begin_quiesce();
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|e| DomainError::io("accept UDS", e))?;
                let router = router.clone().layer(Extension(PeerTransport::Unix));
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let Some(_guard) = sd.try_admit() else {
                        return;
                    };
                    let io = TokioIo::new(stream);
                    let svc = TowerToHyperService::new(router);
                    // best-effort: upstream nginx proxy may close idle keep-alive socket.
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }
    drain_in_flight(&shutdown).await;
    if socket_path.exists() {
        // best-effort: remove runtime socket file on clean shutdown.
        let _ = std::fs::remove_file(socket_path);
    }
    Ok(())
}
