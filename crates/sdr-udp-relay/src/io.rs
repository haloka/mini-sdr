use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket as TokioUdpSocket;

pub const DEFAULT_UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Safe (`#![forbid(unsafe_code)]`) batch UDP datagram I/O abstraction used by `CnurV3UdpRelayClient`.
/// Enables both OS GRO/GSO sockets (`OsQuinnUdpIo`) and deterministic Mode A impaired proxies.
pub trait UdpDatagramIo: Send + Sync + std::fmt::Debug + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn gro_segments(&self) -> usize;
    fn max_gso_segments(&self) -> usize;
    fn try_recv_batch(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize>;
    fn try_send_transmit(&self, transmit: &Transmit<'_>) -> io::Result<()>;
    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// Production OS UDP socket backed by `tokio::net::UdpSocket` + `quinn::udp::UdpSocketState`
/// (4 MiB kernel buffers, Linux `UDP_GRO` / `UDP_SEGMENT` GSO, 100% memory-safe).
#[derive(Debug)]
pub struct OsQuinnUdpIo {
    sock: TokioUdpSocket,
    state: UdpSocketState,
}

impl OsQuinnUdpIo {
    pub fn bind(bind_addr: SocketAddr) -> io::Result<Self> {
        let std_sock = build_tuned_std_udp_socket(bind_addr)?;
        Self::from_std(std_sock)
    }

    pub fn from_std(std_sock: StdUdpSocket) -> io::Result<Self> {
        std_sock.set_nonblocking(true)?;
        let state = UdpSocketState::new(UdpSockRef::from(&std_sock))?;
        let _ = state.set_recv_buffer_size(UdpSockRef::from(&std_sock), DEFAULT_UDP_SOCKET_BUFFER_BYTES);
        let _ = state.set_send_buffer_size(UdpSockRef::from(&std_sock), DEFAULT_UDP_SOCKET_BUFFER_BYTES);
        let sock = TokioUdpSocket::from_std(std_sock)?;
        Ok(Self { sock, state })
    }
}

pub fn build_tuned_std_udp_socket(bind_addr: SocketAddr) -> io::Result<StdUdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_recv_buffer_size(DEFAULT_UDP_SOCKET_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(DEFAULT_UDP_SOCKET_BUFFER_BYTES);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(bind_addr))?;
    Ok(sock.into())
}

impl UdpDatagramIo for OsQuinnUdpIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn gro_segments(&self) -> usize {
        self.state.gro_segments().max(1)
    }

    fn max_gso_segments(&self) -> usize {
        self.state.max_gso_segments().max(1)
    }

    fn try_recv_batch(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        self.sock.try_io(Interest::READABLE, || {
            self.state.recv(UdpSockRef::from(&self.sock), bufs, meta)
        })
    }

    fn try_send_transmit(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.sock.try_io(Interest::WRITABLE, || {
            self.state.send(UdpSockRef::from(&self.sock), transmit)
        })
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_recv_ready(cx)
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}
