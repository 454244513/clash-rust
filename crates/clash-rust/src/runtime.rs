use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clash_rust_core::{Config, ConfigError, Host, RouteTarget, Router, Target};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::http::serve_http_connect;
use crate::outbound::{self, OutboundError};
use crate::socks5::serve_socks5;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const SOCKS5_PROTOCOL: &str = "socks5";
const HTTP_PROTOCOL: &str = "http-connect";

#[derive(Debug)]
pub enum RuntimeError {
    Config(ConfigError),
    InvalidConfig(String),
    Bind {
        protocol: &'static str,
        address: SocketAddr,
        source: std::io::Error,
    },
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeError::Config(error) => write!(f, "{error}"),
            RuntimeError::InvalidConfig(message) => {
                write!(f, "invalid runtime configuration: {message}")
            }
            RuntimeError::Bind {
                protocol,
                address,
                source,
            } => write!(
                f,
                "failed to bind {protocol} listener on {address}: {source}"
            ),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RuntimeError::Config(error) => Some(error),
            RuntimeError::Bind { source, .. } => Some(source),
            RuntimeError::InvalidConfig(_) => None,
        }
    }
}

impl From<ConfigError> for RuntimeError {
    fn from(error: ConfigError) -> Self {
        RuntimeError::Config(error)
    }
}

/// State shared by both listeners and every connection task.
pub(crate) struct Shared {
    pub(crate) config: Arc<Config>,
    pub(crate) router: Router,
    next_id: AtomicU64,
}

impl Shared {
    pub(crate) fn from_config(config: Config) -> Result<Arc<Self>, ConfigError> {
        let router = Router::from_config(&config)?;
        Ok(Arc::new(Self {
            config: Arc::new(config),
            router,
            next_id: AtomicU64::new(1),
        }))
    }

    pub(crate) fn next_connection_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Routes, resolves at most once when an IP rule requires it, and dials.
    pub(crate) async fn route_and_connect(
        &self,
        target: &Target,
    ) -> Result<Connected, ConnectFailure> {
        let mut resolved_ips = None;
        let route = loop {
            match self.router.evaluate(target, resolved_ips.as_deref()) {
                Ok(clash_rust_core::MatchOutcome::Matched(route)) => break route,
                Ok(clash_rust_core::MatchOutcome::NeedResolve) => {
                    let Host::Domain(domain) = &target.host else {
                        return Err(ConnectFailure::InvalidTarget);
                    };
                    match outbound::resolve_domain_ips(
                        domain,
                        target.port,
                        self.config.dial_timeout(),
                    )
                    .await
                    {
                        Ok(ips) => resolved_ips = Some(ips),
                        Err(error) => {
                            return Err(ConnectFailure::Outbound { route: None, error });
                        }
                    }
                }
                Err(_error) => return Err(ConnectFailure::InvalidTarget),
            }
        };

        match outbound::connect(target, &route, resolved_ips.as_deref(), &self.config).await {
            Ok(stream) => Ok(Connected { stream, route }),
            Err(error) => Err(ConnectFailure::Outbound {
                route: Some(route),
                error,
            }),
        }
    }
}

pub(crate) struct Connected {
    pub(crate) stream: TcpStream,
    pub(crate) route: RouteTarget,
}

pub(crate) enum ConnectFailure {
    InvalidTarget,
    Outbound {
        route: Option<RouteTarget>,
        error: OutboundError,
    },
}

impl ConnectFailure {
    pub(crate) fn socks5_reply(&self) -> u8 {
        match self {
            ConnectFailure::InvalidTarget => 0x01,
            ConnectFailure::Outbound { error, .. } => error.socks5_reply(),
        }
    }

    pub(crate) fn http_status(&self) -> u16 {
        match self {
            ConnectFailure::InvalidTarget => 400,
            ConnectFailure::Outbound { error, .. } => error.http_status(),
        }
    }

    pub(crate) fn category(&self) -> &'static str {
        match self {
            ConnectFailure::InvalidTarget => "invalid_target",
            ConnectFailure::Outbound { error, .. } => error.category(),
        }
    }
}

/// Emits the only per-connection log line. Callers pass only metadata.
pub(crate) fn log_connection(
    protocol: &'static str,
    id: u64,
    target: Option<&Target>,
    route: Option<&RouteTarget>,
    result: &'static str,
) {
    let target = target
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".to_owned());
    let (rule, outbound) = match route {
        Some(RouteTarget::Direct) => ("DIRECT", "direct"),
        Some(RouteTarget::Reject) => ("REJECT", "none"),
        Some(RouteTarget::Proxy(name)) => (name.as_str(), "http"),
        None => ("-", "none"),
    };
    tracing::debug!(
        connection_id = id,
        protocol,
        target = target.as_str(),
        rule = rule,
        outbound,
        result,
        "connection finished"
    );
}

fn requested_address(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    listener: TcpListener,
    semaphore: Arc<Semaphore>,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    protocol: &'static str,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            accepted = listener.accept() => accepted,
        };

        match accepted {
            Ok((stream, _peer)) => {
                // Acquiring after accept keeps idle listeners from reserving
                // slots, so max-connections is the number of active handlers.
                let permit = tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    permit = semaphore.clone().acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                let id = shared.next_connection_id();
                let connection_shared = Arc::clone(&shared);
                let handle = tokio::spawn(async move {
                    let _permit = permit;
                    match protocol {
                        SOCKS5_PROTOCOL => serve_socks5(stream, connection_shared, id).await,
                        _ => serve_http_connect(stream, connection_shared, id).await,
                    }
                });
                tasks.lock().await.push(handle);
            }
            Err(error) => {
                tracing::debug!(
                    protocol,
                    error_kind = ?error.kind(),
                    "listener accept failed; continuing"
                );
            }
        }
    }
}

async fn stop_connections(tasks: Arc<Mutex<Vec<JoinHandle<()>>>>) {
    let handles = {
        let mut guard = tasks.lock().await;
        std::mem::take(&mut *guard)
    };
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    let mut aborted = Vec::new();

    for mut handle in handles {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            handle.abort();
            aborted.push(handle);
            continue;
        }
        if tokio::time::timeout(remaining, &mut handle).await.is_err() {
            handle.abort();
            aborted.push(handle);
        }
    }
    for handle in aborted {
        let _ = handle.await;
    }
}

/// Runs both Phase 1 listeners until `shutdown` resolves.
///
/// A configuration or bind failure returns before any listener is left
/// running. On shutdown, new accepts stop first, then active connections get
/// at most two seconds before they are aborted.
pub async fn run_with_shutdown<F>(config: Config, shutdown: F) -> Result<(), RuntimeError>
where
    F: Future<Output = ()>,
{
    if config.bind_address != "127.0.0.1" {
        return Err(RuntimeError::InvalidConfig(
            "bind-address must be exactly 127.0.0.1".to_owned(),
        ));
    }
    if config.socks_port == 0 || config.port == 0 {
        return Err(RuntimeError::InvalidConfig(
            "listener ports must be in 1..=65535".to_owned(),
        ));
    }
    if config.socks_port == config.port {
        return Err(RuntimeError::InvalidConfig(
            "socks-port and port must differ".to_owned(),
        ));
    }

    let shared = Shared::from_config(config)?;
    let socks_address = requested_address(shared.config.socks_port);
    let http_address = requested_address(shared.config.port);
    let semaphore = Arc::new(Semaphore::new(usize::from(shared.config.max_connections)));

    let socks_listener =
        TcpListener::bind(socks_address)
            .await
            .map_err(|source| RuntimeError::Bind {
                protocol: SOCKS5_PROTOCOL,
                address: socks_address,
                source,
            })?;
    let http_listener = match TcpListener::bind(http_address).await {
        Ok(listener) => listener,
        Err(source) => {
            drop(socks_listener);
            return Err(RuntimeError::Bind {
                protocol: HTTP_PROTOCOL,
                address: http_address,
                source,
            });
        }
    };

    let socks_bound = socks_listener
        .local_addr()
        .map_err(|source| RuntimeError::Bind {
            protocol: SOCKS5_PROTOCOL,
            address: socks_address,
            source,
        })?;
    let http_bound = http_listener
        .local_addr()
        .map_err(|source| RuntimeError::Bind {
            protocol: HTTP_PROTOCOL,
            address: http_address,
            source,
        })?;
    tracing::info!(protocol = SOCKS5_PROTOCOL, address = %socks_bound, "listener ready");
    tracing::info!(protocol = HTTP_PROTOCOL, address = %http_bound, "listener ready");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tasks = Arc::new(Mutex::new(Vec::<JoinHandle<()>>::new()));
    let socks_task = tokio::spawn(accept_loop(
        socks_listener,
        Arc::clone(&semaphore),
        Arc::clone(&shared),
        shutdown_rx.clone(),
        Arc::clone(&tasks),
        SOCKS5_PROTOCOL,
    ));
    let http_task = tokio::spawn(accept_loop(
        http_listener,
        semaphore,
        shared,
        shutdown_rx,
        Arc::clone(&tasks),
        HTTP_PROTOCOL,
    ));

    shutdown.await;
    let _ = shutdown_tx.send(true);
    let _ = socks_task.await;
    let _ = http_task.await;
    stop_connections(tasks).await;
    Ok(())
}
