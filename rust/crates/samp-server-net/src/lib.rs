//! samp-server-net — server RakNet SA-MP 0.3.7 R2-1 / 0.3DL R1.
//!
//! Crate 2 dari `samp-server-rust` (Fase 3.2, `re/phase2/crates-plan.md`
//! §2, diperbarui probe `re/probe-crate2/probe-report.md`). Hanya std,
//! tanpa dependensi eksternal (selain crate 1 `samp-server-protocol`).
//! Target `x86_64-unknown-linux-gnu`.
//!
//! Label klaim mengikuti spesifikasi Fase 2 + probe crate 2:
//! **TERAMATI** = terlihat langsung di binary server / handler client /
//! source open.mp; **INFERENSI** = kesimpulan logis dari yang teramati;
//! **BELUM TERBUKTI** = tidak bisa diputuskan statis (ditandai, jangan dikunci).
//!
//! Modul:
//! - [`obfuscate`] — de-obfuskasi paket masuk (S-box + checksum).
//! - [`cookie`] — rumus cookie `(u16)(cookieSeed ^ IPv4)` (binary,
//!   bukan tabel open.mp).
//! - [`handshake`] — state machine handshake lengkap (security-OFF
//!   default + AuthTable; security-ON synCookie/RSA/TEA state 7).
//! - [`security`] — derivasi synCookie/key16 + RSA raw u256 +
//!   rotasi serverRandom20.
//! - [`tea`] — TEA varian lemah state 7 + framing + checksum RakNet.
//! - [`reliability`] — kontrak `0x8080c60` + 5 pemicu ban 60000 ms.
//! - [`auth`] — gate RPC 25/54 (urutan TERAMATI, `peer_check_0x104` netral).
//! - [`sendrpc`] — 4 helper SendRPC + ordering kanonis binary 4a.
//! - [`flood`] — reuse `FloodGate` crate 1 + rate limit + server-full.
//! - [`banlist`] — list `{ip, expiry}` + `IsBanned` wildcard.
//! - [`socket`] + [`server`] — SATU `UdpSocket`, `RakNetServer`
//!   (tanpa thread; caller menggerakkan `poll()`/`step(now_ms)`).
//! - [`huffman`] — `WriteCompressedStr` encode + decode.
//! - [`disconnect`] — dispatch `0x1d`/`0x1f`/`0x24`.
//! - [`records`] — `RemoteSystem` + tabel record + pending-list
//!   (penulis tunggal Connect).
//! - [`sha1`] — SHA-1 (FIPS 180-1) untuk handshake security-ON.
//! - [`rng`] — RNG kecil (SplitMix64) untuk token/seed/hex acak.
//! - [`freq_table`] — tabel frekuensi Inggris RakNet stock (digenerate).

pub mod auth;
pub mod authtable;
pub mod banlist;
pub mod cookie;
pub mod disconnect;
pub mod flood;
pub mod freq_table;
pub mod handshake;
pub mod huffman;
pub mod obfuscate;
pub mod records;
pub mod reliability;
pub mod rng;
pub mod security;
pub mod sendrpc;
pub mod server;
pub mod sha1;
pub mod socket;
pub mod tea;

pub use auth::{AuthEnv, AuthOutcome, NewConnectionResult};
pub use banlist::{BanEntry, BanList};
pub use cookie::{CookieCheck, CookieState};
pub use flood::{ConnRateLimiter, QueryFloodGateWrapper, ServerFullTracker};
pub use handshake::{HandshakeConfig, HandshakeDeps, OutPacket, OutPacketKind};
pub use records::{ConnectMode, PendingAction, PendingEntry, PendingList, RecordTable, RemoteSystem};
pub use reliability::{BanTrigger, ProcessResult, ReliabilityLimits, ReliabilityState};
pub use security::{generate_rsa_keypair, RsaKeyPair, SecurityMaterial, U256};
pub use sendrpc::{RpcSend, SlotView};
pub use server::{
    NetConfig, QueryFloodCheckHook, QueryFloodDecision, RakNetServer, RconCommandHook, Server,
};
pub use socket::UdpSocket;
pub use tea::TeaState;
