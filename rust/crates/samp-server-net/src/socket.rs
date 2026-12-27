//! Satu socket UDP (RakNet + query berbagi port) — **TERAMATI**
//! (`re/probe-crate2/handshake-8073280.md` §2).
//!
//! Hanya SATU socket UDP RakNet, dibuat `SocketLayer::CreateBoundSocket`
//! (`0x808e950`), fd di `[rakPeer+0xc0a]`. Paket query dan paket RakNet
//! berbagi socket ini; demux terjadi di `0x808eb30` (query dulu via
//! `0x80d31a0`, lalu de-obfuskasi, lalu `0x8073280`).
//!
//! **KOREKSI terhadap `crates-plan.md` §2:** rencana lama menyebut
//! "dua socket UDP bind port sama (SO_REUSEADDR)" — itu SALAH menurut
//! probe: satu socket saja. Modul ini memakai satu `UdpSocket` std
//! (non-blocking) dan membiarkan `server.rs` melakukan demux.
//!
//! TIDAK ada thread di crate ini — caller menggerakkan `poll()` /
//! `step(now_ms)`.

use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};

/// Wrapper tipis atas `std::net::UdpSocket` (non-blocking).
#[derive(Debug)]
pub struct UdpSocket {
    inner: StdUdpSocket,
}

impl UdpSocket {
    /// Bind socket UDP ke alamat (satu socket untuk RakNet + query).
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = StdUdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(Self { inner: socket })
    }

    /// Alamat lokal socket (port aktual bila bind ke port 0).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Terima satu datagram (non-blocking).
    /// `Ok(None)` = tidak ada datagram (`WouldBlock`).
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        match self.inner.recv_from(buf) {
            Ok((n, src)) => Ok(Some((n, src))),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Kirim satu datagram.
    pub fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.inner.send_to(buf, target)
    }
}
