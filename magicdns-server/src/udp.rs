//! UDP data path (ADR-006, Onda 11): shared-nothing workers, one `SO_REUSEPORT` socket and one
//! single-threaded runtime per worker (the kernel spreads the flows), optional CPU pinning, batched
//! `recvmmsg`/`sendmmsg` over a per-worker slab of buffers, and an optional `io_uring` loop with automatic
//! fallback when the kernel or the seccomp profile refuses it. Elsewhere (Windows dev): one portable loop.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;

use crate::server::Engine;
#[cfg(not(target_os = "linux"))]
use crate::server::udp_loop;

/// `[server]` knobs of the UDP path.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // pinning/io_uring are Linux-only
pub struct Options {
    /// Workers per listen address (0 = one per available CPU).
    pub workers: usize,
    pub cpu_pinning: bool,
    pub io_uring: bool,
    /// Datagrams per `recvmmsg`/`sendmmsg` (1..=64).
    pub batch: usize,
}

/// TCP listener with `SO_REUSEPORT` (Linux): a new daemon can start next to the old one (zero-downtime
/// restart, docs/15), and the kernel spreads connections between them until the old one exits.
pub fn bind_tcp(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Binds every worker's socket now (a bind failure stops the start-up), then starts the workers.
///
/// # Errors
/// Bind failure.
pub fn start(addr: SocketAddr, engine: &Arc<Engine>, opts: Options) -> anyhow::Result<()> {
    let workers = if cfg!(target_os = "linux") {
        match opts.workers {
            0 => std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            n => n,
        }
    } else {
        1 // no SO_REUSEPORT load balancing: one socket
    };
    // Misses resolve on the shared multi-thread runtime: a worker busy draining its socket must never
    // starve them (the recursion tail at saturation otherwise grows to 100+ ms).
    let slow = tokio::runtime::Handle::current();
    let mut sockets = Vec::with_capacity(workers);
    for _ in 0..workers {
        sockets.push(bind(addr).with_context(|| format!("udp bind {addr}"))?);
    }
    for (i, socket) in sockets.into_iter().enumerate() {
        let (engine, slow) = (Arc::clone(engine), slow.clone());
        std::thread::Builder::new()
            .name(format!("dns-udp-{i}"))
            .spawn(move || {
                let _exit = WorkerExit(i);
                worker(i, socket, &engine, opts, &slow);
            })
            .context("udp worker thread")?;
    }
    tracing::info!(%addr, workers, batch = opts.batch, "udp listening");
    Ok(())
}

/// A UDP worker never returns: if it does (error) or unwinds (panic), the node would keep TCP and the
/// admin socket up while deaf on UDP — still announcing anycast. Exit instead; the supervisor restarts.
struct WorkerExit(usize);

impl Drop for WorkerExit {
    fn drop(&mut self) {
        tracing::error!(
            worker = self.0,
            "udp worker stopped; exiting so the supervisor restarts the node"
        );
        std::process::exit(70);
    }
}

/// UDP socket with `SO_REUSEPORT` (Linux), non-blocking, IPv6-only on IPv6 addresses.
pub fn bind(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?; // workers share the port; a new daemon can bind next to the old one
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn worker(
    index: usize,
    socket: std::net::UdpSocket,
    engine: &Arc<Engine>,
    opts: Options,
    slow: &tokio::runtime::Handle,
) {
    #[cfg(target_os = "linux")]
    if opts.cpu_pinning {
        linux::pin(index);
    }
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if opts.io_uring {
        match uring::available() {
            Ok(()) => {
                if index == 0 {
                    tracing::info!("udp i/o: io_uring");
                }
                let socket = match socket.try_clone() {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(error = %e, "udp worker stopped");
                        return;
                    }
                };
                uring::run(socket, Arc::clone(engine), opts.batch);
                return;
            }
            Err(e) => {
                if index == 0 {
                    tracing::warn!(error = %e, "io_uring unavailable; falling back to epoll + recvmmsg");
                }
            }
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    if opts.io_uring && index == 0 {
        tracing::warn!("io_uring requested but this build has no io-uring support; using epoll");
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "udp worker runtime");
            return;
        }
    };
    if index == 0 {
        tracing::info!(
            "udp i/o: {}",
            if cfg!(target_os = "linux") {
                "epoll + recvmmsg/sendmmsg"
            } else {
                "portable loop"
            }
        );
    }
    #[cfg(target_os = "linux")]
    let slow = slow.clone();
    #[cfg(not(target_os = "linux"))]
    let _ = slow; // the portable loop resolves misses on its own runtime
    runtime.block_on(async move {
        let socket = match tokio::net::UdpSocket::from_std(socket) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::error!(error = %e, "udp worker socket");
                return;
            }
        };
        #[cfg(target_os = "linux")]
        linux::mmsg_loop(socket, Arc::clone(engine), opts.batch, slow).await;
        #[cfg(not(target_os = "linux"))]
        udp_loop(socket, Arc::clone(engine)).await;
    });
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{IoSlice, IoSliceMut};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg, sendmmsg};
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use crate::server::{Datagram, Engine, UDP_BUF, datagram};

    const MAX_BATCH: usize = 64;

    /// Pins the calling thread to one CPU (round robin over the CPUs this process may use).
    pub fn pin(index: usize) {
        use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
        use nix::unistd::Pid;
        let Ok(allowed) = sched_getaffinity(Pid::from_raw(0)) else {
            return;
        };
        let cpus: Vec<usize> = (0..CpuSet::count())
            .filter(|&c| allowed.is_set(c).unwrap_or(false))
            .collect();
        let Some(&cpu) = cpus.get(index % cpus.len().max(1)) else {
            return;
        };
        let mut set = CpuSet::new();
        if set.set(cpu).is_ok() && sched_setaffinity(Pid::from_raw(0), &set).is_err() {
            tracing::warn!(cpu, "cpu pinning refused");
        }
    }

    fn to_std(addr: &SockaddrStorage) -> Option<SocketAddr> {
        if let Some(v4) = addr.as_sockaddr_in() {
            return Some(SocketAddr::V4((*v4).into()));
        }
        addr.as_sockaddr_in6()
            .map(|v6| SocketAddr::V6((*v6).into()))
    }

    /// `recvmmsg` → engine → `sendmmsg`, over a slab of `batch` buffers allocated once per worker.
    pub async fn mmsg_loop(
        socket: Arc<UdpSocket>,
        engine: Arc<Engine>,
        batch: usize,
        slow: tokio::runtime::Handle,
    ) {
        let batch = batch.clamp(1, MAX_BATCH);
        // The slab: MAX_BATCH buffers allocated once; only the first `batch` are used.
        let Ok(mut slab): Result<Box<[[u8; UDP_BUF]; MAX_BATCH]>, _> =
            vec![[0u8; UDP_BUF]; MAX_BATCH]
                .into_boxed_slice()
                .try_into()
        else {
            return;
        };
        let mut recv_headers = MultiHeaders::<SockaddrStorage>::preallocate(batch, None);
        let mut send_headers = MultiHeaders::<SockaddrStorage>::preallocate(batch, None);
        let mut got: [(usize, Option<SocketAddr>); MAX_BATCH] = [(0, None); MAX_BATCH];
        let mut out: [(usize, Option<SocketAddr>); MAX_BATCH] = [(0, None); MAX_BATCH];
        let fd = socket.as_raw_fd();
        loop {
            if let Err(e) = socket.readable().await {
                tracing::warn!(error = %e, "udp readiness");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            }
            // Receive up to `batch` datagrams in one syscall.
            let received = socket.try_io(Interest::READABLE, || {
                let mut iovs: [[IoSliceMut<'_>; 1]; MAX_BATCH] =
                    slab.each_mut().map(|b| [IoSliceMut::new(b)]);
                let results = recvmmsg(
                    fd,
                    &mut recv_headers,
                    iovs[..batch].iter_mut(),
                    MsgFlags::MSG_DONTWAIT,
                    None,
                )
                .map_err(std::io::Error::from)?;
                let mut n = 0;
                for r in results {
                    got[n] = (r.bytes, r.address.as_ref().and_then(to_std));
                    n += 1;
                }
                Ok(n)
            });
            let n = match received {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    // Persistent errors must not spin the worker at 100% CPU unnoticed.
                    tracing::warn!(error = %e, "udp recvmmsg");
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    continue;
                }
            };
            // Answer in place; misses go to their own tasks.
            let mut ready = 0;
            for i in 0..n {
                let (len, Some(peer)) = got[i] else {
                    continue;
                };
                match datagram(&engine, &mut slab[i], len, peer) {
                    Datagram::Now(len) => {
                        out[ready] = (len, Some(peer));
                        // Keep answers compact at the front of the slab for one sendmmsg.
                        if ready != i {
                            let (head, tail) = slab.split_at_mut(i);
                            head[ready][..len].copy_from_slice(&tail[0][..len]);
                        }
                        ready += 1;
                    }
                    Datagram::Later(pending) => {
                        let (engine, socket) = (Arc::clone(&engine), Arc::clone(&socket));
                        slow.spawn(async move {
                            let peer = pending.peer();
                            if let Some(response) = (*pending).finish(&engine).await {
                                let _ = socket.send_to(&response, peer).await;
                            }
                        });
                    }
                    Datagram::Nothing => {}
                }
            }
            if ready == 0 {
                continue;
            }
            let sent = {
                let iovs: [[IoSlice<'_>; 1]; MAX_BATCH] =
                    std::array::from_fn(|i| [IoSlice::new(&slab[i][..out[i].0])]);
                let addrs: [Option<SockaddrStorage>; MAX_BATCH] =
                    std::array::from_fn(|i| out[i].1.map(SockaddrStorage::from));
                sendmmsg(
                    fd,
                    &mut send_headers,
                    &iovs[..ready],
                    &addrs[..ready],
                    [],
                    MsgFlags::MSG_DONTWAIT,
                )
                .map_or(0, std::iter::Iterator::count)
            };
            // Socket buffer full for the rest: send them one by one (awaits writability).
            for i in sent..ready {
                if let (len, Some(peer)) = out[i] {
                    let _ = socket.send_to(&slab[i][..len], peer).await;
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod uring {
    use std::rc::Rc;
    use std::sync::Arc;

    use crate::server::{Datagram, Engine, UDP_BUF, datagram};

    /// Probes the kernel/seccomp profile (a refused `io_uring_setup` must not crash the worker).
    pub fn available() -> std::io::Result<()> {
        io_uring::IoUring::new(8).map(drop)
    }

    /// `batch` receives in flight per worker on one ring; misses resolve on local tasks.
    pub fn run(socket: std::net::UdpSocket, engine: Arc<Engine>, batch: usize) {
        tokio_uring::start(async move {
            let socket = Rc::new(tokio_uring::net::UdpSocket::from_std(socket));
            // Same bound as the recvmmsg path; misses stay on local tasks here (io_uring is opt-in).
            let batch = batch.clamp(1, 64);
            let mut receivers = Vec::with_capacity(batch);
            for _ in 0..batch {
                let (socket, engine) = (Rc::clone(&socket), Arc::clone(&engine));
                receivers.push(tokio_uring::spawn(async move {
                    let mut buf = vec![0u8; UDP_BUF];
                    loop {
                        let (result, b) = socket.recv_from(buf).await;
                        buf = b;
                        let Ok((len, peer)) = result else {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            continue;
                        };
                        match datagram(&engine, &mut buf, len, peer) {
                            Datagram::Now(n) => {
                                // Send the receive buffer itself (owned I/O): no copy, no allocation.
                                buf.truncate(n);
                                let (_, b) = socket.send_to(buf, peer).await;
                                buf = b;
                            }
                            Datagram::Later(pending) => {
                                let (socket, engine) = (Rc::clone(&socket), Arc::clone(&engine));
                                tokio_uring::spawn(async move {
                                    let peer = pending.peer();
                                    if let Some(response) = (*pending).finish(&engine).await {
                                        let _ = socket.send_to(response, peer).await;
                                    }
                                });
                            }
                            Datagram::Nothing => {}
                        }
                        buf.resize(UDP_BUF, 0);
                    }
                }));
            }
            for r in receivers {
                let _ = r.await;
            }
        });
    }
}
