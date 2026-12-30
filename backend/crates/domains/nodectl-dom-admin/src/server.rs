use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnBuilder,
    service::TowerToHyperService,
};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{path::PathBuf, sync::Arc, time::Duration};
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

/// Serve the admin Axum router over HTTP or native `rustls` HTTPS (ALPN `h2`/`http/1.1`)
/// with bounded TLS handshake timeouts and graceful `SIGTERM`/`SIGINT` `ShutdownCoordinator` drain.
pub async fn serve(
    router: Router,
    shutdown: ShutdownCoordinator,
    config: ServerConfig,
) -> Result<(), DomainError> {
    let listener = TcpListener::bind(&config.listen)
        .await
        .map_err(|e| DomainError::io(format!("bind {}", config.listen), e))?;

    let Some(tls) = config.tls else {
        let sd = shutdown.clone();
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                sd.begin_quiesce();
            })
            .await
            .map_err(|e| DomainError::io("serve admin HTTP", e))?;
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

    let stop = shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => {
                shutdown.begin_quiesce();
                break;
            }
            accepted = listener.accept() => {
                let (tcp, _) = accepted.map_err(|e| DomainError::io("accept TCP", e))?;
                let acceptor = acceptor.clone();
                let router = router.clone();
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
