//! Connection to the local daemon's `AdminService` (docs/04 §2: works without network or Control Plane).

use magic_dns_proto::v1::admin_service_client::AdminServiceClient;
use tonic::transport::{Channel, Endpoint};

use crate::{CliError, exit};

/// Default Unix socket of the daemon.
pub const DEFAULT_SOCKET: &str = "/run/magic-dns/daemon.sock";
/// Default loopback endpoint where Unix sockets are unavailable (Windows dev).
pub const DEFAULT_TCP: &str = "127.0.0.1:5380";

/// Where to reach the daemon: `--admin host:port` wins; otherwise the Unix socket (Unix) or the
/// loopback default.
#[derive(Debug, Clone)]
pub enum Target {
    Tcp(String),
    #[cfg_attr(not(unix), allow(dead_code))]
    Socket(String),
}

impl Target {
    #[must_use]
    pub fn resolve(admin: Option<String>, socket: Option<String>) -> Self {
        match (admin, socket) {
            (Some(addr), _) => Self::Tcp(addr),
            (None, Some(path)) => Self::Socket(path),
            (None, None) if cfg!(unix) => Self::Socket(DEFAULT_SOCKET.into()),
            (None, None) => Self::Tcp(DEFAULT_TCP.into()),
        }
    }
}

fn unreachable(target: &Target, e: impl std::fmt::Display) -> CliError {
    let place = match target {
        Target::Tcp(a) => a.clone(),
        Target::Socket(p) => p.clone(),
    };
    CliError::new(
        exit::CONNECTIVITY,
        format!("daemon not reachable at {place}: {e}"),
    )
}

/// Connects to the daemon admin API.
///
/// # Errors
/// [`exit::CONNECTIVITY`] when the daemon is not reachable.
pub async fn connect(target: &Target) -> Result<AdminServiceClient<Channel>, CliError> {
    let started = std::time::Instant::now();
    let channel = connect_channel(target).await?;
    crate::debug(1, || {
        format!(
            "daemon admin api {target:?} connected ({} ms)",
            started.elapsed().as_millis()
        )
    });
    Ok(AdminServiceClient::new(channel))
}

async fn connect_channel(target: &Target) -> Result<Channel, CliError> {
    Ok(match target {
        Target::Tcp(addr) => Endpoint::from_shared(format!("http://{addr}"))
            .map_err(|e| unreachable(target, e))?
            .connect()
            .await
            .map_err(|e| unreachable(target, e))?,
        #[cfg(unix)]
        Target::Socket(path) => {
            let path = path.clone();
            // The URI is ignored: the connector always dials the socket.
            Endpoint::from_static("http://[::]:50051")
                .connect_with_connector(tower::service_fn(move |_| {
                    let path = path.clone();
                    async move {
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                            tokio::net::UnixStream::connect(path).await?,
                        ))
                    }
                }))
                .await
                .map_err(|e| unreachable(target, e))?
        }
        #[cfg(not(unix))]
        Target::Socket(_) => {
            return Err(unreachable(
                target,
                "Unix sockets are not available on this platform; use --admin",
            ));
        }
    })
}

/// Maps a gRPC status from the daemon to a CLI error.
#[must_use]
pub fn status_error(status: &tonic::Status) -> CliError {
    let code = match status.code() {
        tonic::Code::InvalidArgument => exit::VALIDATION,
        tonic::Code::Unavailable => exit::CONNECTIVITY,
        _ => exit::GENERIC,
    };
    CliError::new(code, status.message().to_owned())
}
