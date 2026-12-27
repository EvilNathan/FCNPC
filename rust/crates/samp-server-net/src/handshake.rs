//! State machine handshake RakNet — **TERAMATI** (security-OFF penuh;
//! security-ON sampai penulis pending-list)
//! (`re/probe-crate2/handshake-8073280.md` §5–§6).
//!
//! Urutan lengkap (TERAMATI):
//! ```text
//! 0x07/0x08 → 0x27 (challenge+token)
//! 0x18 → 0x1a (cookie salah) / 0x18 → {0x19,0} (cookie benar)
//! 0x19 → 0x0b (challenge, lewat pending-list)
//! 0x0b password → 0x0f (57 B, SHA-1, hanya security ON)
//! 0x0f → 0x10 (53 B, kunci XOR 16 B)
//! 0x10 → 0x22 + 0x0c
//! 0x22 → 0x1e (state 8)
//! ```
//! Keep-alive `0x17` tiap 5 dtk (state 8); ping `0x09` (9 B) → update
//! statistik ping; `0x06` (5 B, [u32]) → balas `0x09 [u32][now][now]`
//! rel 6.
//!
//! Modul ini murni logika (tanpa socket): paket keluar ditulis ke
//! `outbox`, paket ke game layer ditulis ke `game_queue` (SPSC),
//! baris log ke `logs`, jam di-inject sebagai `now_ms` — jadi semua
//! transisi bisa diuji tanpa socket nyata.
//!
//! Fase 4c (REA 4a + riset 4b):
//! - Gate `0x806e740` TERAMATI: pemain state-8 (`0x806e6d0`) <
//!   `maximumIncomingConnections` (`rakPeer+9`). Field konfigurasi
//!   `gate_0x806e740` dipertahankan sebagai saklar tambahan.
//! - Penulis pending-list TERAMATI: hanya Connect `0x806fb70` →
//!   `0x806fa90` (lihat `records.rs::PendingList::connect`); state
//!   4 hanya dari branch `0x19` saat entri cocok PlayerID.
//! - `[rakPeer+0xc01]` = MTU size (clamp 512–576), `vtable+0x44` =
//!   maximumNumberOfPeers — di `server.rs`.
//! - Kontrak `0x8080c60` + 5 pemicu ban: `reliability.rs`.
//! - `0x807ce00` = `SetEncryptionOn` (flag TEA saja); crypto paket
//!   = TEA varian lemah (`tea.rs`), kunci `rs+0x851` dari derivasi
//!   synCookie XOR clientRandom (`security.rs`).
//! - Dekripsi 32B paket `0x10` = RSA raw private op (`0x807b150`)
//!   bila key pair terkonfigurasi; tanpa key pair security-on
//!   menolak dengan jelas (**BELUM:** ekstraksi p,q preset client
//!   = probe 4d).
//! - String 16-hex paket `0x0c` dari tabel 256 entri stride 0x60:
//!   sumber tabelnya INFERENSI — implementasi memakai 16 hex digit
//!   acak dari RNG + `[rs+0xc66]` = byte acak indeks tabel.

use crate::banlist::BanList;
use crate::cookie::{CookieCheck, CookieState};
use crate::flood::{ConnRateLimiter, RateLimitDecision, ServerFullTracker};
use crate::records::{PendingList, RecordTable};
use crate::rng::SimpleRng;
use crate::security::{derive_key16, RsaKeyPair};
use crate::sha1::{sha1, sha1_ip_port_material};
use std::net::{Ipv4Addr, SocketAddr};

/// Jenis paket keluar: menentukan perlakuan saat flush ke socket
/// (Fase 5, framing fork §4a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutPacketKind {
    /// Balasan RakNet mentah via `sendto` (cookie/ban/challenge):
    /// diobfuskasi apa adanya, tanpa framing reliability.
    Raw,
    /// Balasan query/RCON (`SAMP...`): dikirim verbatim, TANPA
    /// obfuskasi RakNet.
    RawPlain,
    /// Paket internal RakNet: di-frame reliability (messageNumber,
    /// ordering, split, antre resend) saat flush.
    Framed {
        /// Reliability fork (6/7/8/9/10).
        reliability: u8,
        /// Ordering channel (berarti untuk rel 7/9/10).
        ordering_channel: u8,
    },
    /// Datagram reliability yang sudah ter-frame (ACK/resend):
    /// TEA (bila nyala) + obfuskasi saat flush, tanpa framing ulang.
    Datagram,
}

/// Satu paket keluar (ke socket UDP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPacket {
    /// Alamat tujuan.
    pub addr: SocketAddr,
    /// Byte paket: untuk `Framed` = paket internal (belum di-frame);
    /// untuk `Datagram` = datagram reliability plaintext; untuk
    /// `Raw`/`RawPlain` = byte akhir sebelum obfuskasi (Raw) /
    /// verbatim (RawPlain).
    pub data: Vec<u8>,
    /// Reliability pengiriman via `RakPeer::Send` (`0x80703e0`):
    /// `Some(rel)` untuk `Framed`; `None` untuk raw/datagram.
    /// Dipertahankan sebagai cermin `kind` untuk pembaca lama.
    pub reliability: Option<u8>,
    /// Ordering channel paket `Framed` (0 untuk jenis lain).
    pub ordering_channel: u8,
    /// Jenis perlakuan flush.
    pub kind: OutPacketKind,
}

impl OutPacket {
    /// Paket mentah RakNet via `sendto` (diobfuskasi saat flush).
    pub fn raw(addr: SocketAddr, data: Vec<u8>) -> Self {
        Self {
            addr,
            data,
            reliability: None,
            ordering_channel: 0,
            kind: OutPacketKind::Raw,
        }
    }

    /// Balasan query/RCON verbatim (tanpa obfuskasi).
    pub fn raw_plain(addr: SocketAddr, data: Vec<u8>) -> Self {
        Self {
            addr,
            data,
            reliability: None,
            ordering_channel: 0,
            kind: OutPacketKind::RawPlain,
        }
    }

    /// Paket via `RakPeer::Send` dengan reliability (channel 0).
    pub fn reliable(addr: SocketAddr, data: Vec<u8>, reliability: u8) -> Self {
        Self::reliable_ordered(addr, data, reliability, 0)
    }

    /// Paket via `RakPeer::Send` dengan reliability + ordering channel.
    pub fn reliable_ordered(
        addr: SocketAddr,
        data: Vec<u8>,
        reliability: u8,
        ordering_channel: u8,
    ) -> Self {
        Self {
            addr,
            data,
            reliability: Some(reliability),
            ordering_channel,
            kind: OutPacketKind::Framed {
                reliability,
                ordering_channel,
            },
        }
    }

    /// Datagram reliability plaintext yang sudah ter-frame
    /// (ACK/resend dari `ReliabilityState`).
    pub fn datagram(addr: SocketAddr, data: Vec<u8>) -> Self {
        Self {
            addr,
            data,
            reliability: None,
            ordering_channel: 0,
            kind: OutPacketKind::Datagram,
        }
    }
}

/// Konfigurasi handshake (nilai yang di binary tersebar di global /
/// struct rakPeer — di sini eksplisit agar bisa diuji).
#[derive(Debug, Clone)]
pub struct HandshakeConfig {
    /// Token server (`[0x81aa8a8]`, `rand()` sekali di main).
    pub token: u32,
    /// IP server (untuk paket `0x22`).
    pub server_ip: Ipv4Addr,
    /// Port server (untuk paket `0x22` + kunci de-obfuskasi).
    pub server_port: u16,
    /// Max peers = maximumNumberOfPeers (`rakPeer+7`, vtable+0x44
    /// TERAMATI Fase 4a).
    pub max_peers: usize,
    /// Password server (`[rakPeer+0x233]`, panjang `[rakPeer+0x333]`).
    pub password: Vec<u8>,
    /// Security ON (`[rakPeer+0xd80] == 1`) — bila OFF, password benar
    /// langsung ke `0x22`+`0x0c`. Default server: OFF (AuthTable).
    pub security_on: bool,
    /// Key pair RSA untuk security-on. `None` + security ON →
    /// handshake menolak dengan jelas (BELUM: p,q preset client
    /// = probe 4d).
    pub rsa_keypair: Option<RsaKeyPair>,
    /// Gate `0x806e740` saklar konfigurasi (default `true`); gate
    /// efektif = saklar ini DAN pemain state-8 <
    /// `maximum_incoming_connections` (rumus TERAMATI Fase 4a).
    pub gate_0x806e740: bool,
    /// `maximumIncomingConnections` (`rakPeer+9`, vtable+0x18).
    pub maximum_incoming_connections: u16,
    /// `maxnpc` config (gate jalur serial NPC AuthTable, Fase 5).
    pub max_npc: u16,
    /// Jumlah NPC terhubung kini (gate serial NPC).
    pub npc_count: u16,
    /// Materi 20 B `[rakPeer+0xd85]` (SHA-1 challenge security-ON).
    pub sec_material_d85: [u8; 20],
    /// Materi 20 B `[rakPeer+0xd99]` (alternatif verifikasi `0x10`).
    pub sec_material_d99: [u8; 20],
    /// u32 `[rakPeer+0xc2a]` (bagian paket `0x0f`).
    pub sec_u32_c2a: u32,
    /// 32 B `[rakPeer+0xc4a..0xc66]` (bagian paket `0x0f`).
    pub sec_32_c4a: [u8; 32],
    /// 4 B `[rakPeer+0xd5b]` (verifikasi paket `0x0f` C→S).
    pub sec_check4_d5b: [u8; 4],
    /// 32 B `[rakPeer+0xd5f]` (verifikasi paket `0x0f` C→S).
    pub sec_check32_d5f: [u8; 32],
}

impl HandshakeConfig {
    /// Config dengan nilai default aman untuk test (security OFF,
    /// password kosong, gate allow, materi nol).
    pub fn test_default(token: u32) -> Self {
        Self {
            token,
            server_ip: Ipv4Addr::new(127, 0, 0, 1),
            server_port: 7777,
            max_peers: 50,
            password: Vec::new(),
            security_on: false,
            rsa_keypair: None,
            gate_0x806e740: true,
            maximum_incoming_connections: 50,
            max_npc: 50,
            npc_count: 0,
            sec_material_d85: [0u8; 20],
            sec_material_d99: [0u8; 20],
            sec_u32_c2a: 0,
            sec_32_c4a: [0u8; 32],
            sec_check4_d5b: [0u8; 4],
            sec_check32_d5f: [0u8; 32],
        }
    }
}

/// Dependensi bersama semua fungsi handshake (state server).
pub struct HandshakeDeps<'a> {
    pub records: &'a mut RecordTable,
    pub pending: &'a mut PendingList,
    pub banlist: &'a mut BanList,
    pub cookies: &'a mut CookieState,
    pub rate_limiter: &'a mut ConnRateLimiter,
    pub full_tracker: &'a mut ServerFullTracker,
    pub outbox: &'a mut Vec<OutPacket>,
    pub game_queue: &'a mut Vec<(SocketAddr, Vec<u8>)>,
    pub logs: &'a mut Vec<String>,
    pub rng: &'a mut SimpleRng,
    pub cfg: &'a HandshakeConfig,
}

/// Gate penerimaan koneksi `0x806e740` (TERAMATI Fase 4a):
/// `GetNumberOfConnectedPlayers` (`0x806e6d0`: slot aktif,
/// `rs+0x70f==0`, state 8) < `maximumIncomingConnections`
/// (`rakPeer+9`), DAN saklar konfigurasi `gate_0x806e740`.
pub fn gate_allows(deps: &HandshakeDeps<'_>) -> bool {
    deps.cfg.gate_0x806e740
        && deps.records.connected_count()
            < usize::from(deps.cfg.maximum_incoming_connections)
}

/// `SetEncryptionOn` (`0x807ce00`, flag TEA saja — TERAMATI):
/// nyalakan enkripsi TEA peer dengan kunci `rs+0x851` bila kunci
/// sudah diturunkan (`rs+0x861 != 0`), else matikan. Dipanggil
/// jalur state 7 (datagram pertama `len%8==0`) dan handler `0x22`
/// bila state lama != 5.
pub fn set_encryption_on(deps: &mut HandshakeDeps<'_>, slot: usize) {
    if let Some(rs) = deps.records.get_mut(slot) {
        if rs.key_derived {
            let key = rs.xor_key;
            rs.tea.set_encryption_on(Some(&key));
        } else {
            rs.tea.set_encryption_on(None);
        }
    }
}

/// Kirim paket `0x29` (TERAMATI, `0x80709a0`): `[0x29]` + payload
/// `0x29` terakhir record (bila ada). Reliability: via Send
/// (dipakai jalur `0x22` bila state lama != 5).
pub fn send_0x29(deps: &mut HandshakeDeps<'_>, slot: usize) {
    let Some(rs) = deps.records.get(slot) else {
        return;
    };
    let addr = rs.addr();
    let mut data = vec![0x29u8];
    data.extend_from_slice(&rs.last_0x29_payload);
    deps.outbox.push(OutPacket::reliable(addr, data, 8));
}

/// Tutup koneksi record (`CloseConnection`-ish, `0x80740e0`):
/// bebaskan slot record. Caller menambahkan log/kick bila perlu.
pub fn close_connection(deps: &mut HandshakeDeps<'_>, slot: usize) {
    deps.records.free(slot);
}

/// Langkah 1: challenge `0x07`/`0x08` (len 5, u32) → `0x27 [u32][token]`
/// (TERAMATI, §7.4). `0x08` digate `0x806e740` (bila false → drop
/// diam-diam); `0x07` tidak digate. Balasan via `sendto` (`0x808ed30`).
pub fn handle_challenge(deps: &mut HandshakeDeps<'_>, src: SocketAddr, packet: &[u8]) {
    if packet.len() != 5 || !(packet[0] == 0x07 || packet[0] == 0x08) {
        return;
    }
    if packet[0] == 0x08 && !gate_allows(deps) {
        return; // Gate 0x806e740: state-8 < maximumIncomingConnections.
    }
    // Fase 5 (TERAMATI statis): setter offline-ping tidak pernah
    // dipanggil game -> balasan stok 5 byte `[0x27][u32 echo]`
    // (H1 Fase 4d: 9 byte lama salah).
    let mut data = Vec::with_capacity(5);
    data.push(0x27);
    data.extend_from_slice(&packet[1..5]); // u32 yang sama
    deps.outbox.push(OutPacket::raw(src, data));
}

/// C→S `0x19` mentah tidak ada di aliran nyata Fase 5: `{0x19,0}`
/// adalah balasan server sesudah cookie benar, lalu client mengirim
/// framed `[0x0b]`. Fungsi dipertahankan sebagai no-op agar jalur
/// lama yang memanggilnya tidak menghidupkan challenge `0x0b`
/// S→C / state 4 yang terbukti tidak ada di capture.
pub fn handle_open_connection_reply(_deps: &mut HandshakeDeps<'_>, _src: SocketAddr, _now_ms: u64) {}

/// Cabang `0x18` (len == 3) — cookie / connection request (TERAMATI §5.3).
/// Mengembalikan `true` bila paket ditangani di cabang ini.
pub fn handle_cookie_request(
    deps: &mut HandshakeDeps<'_>,
    src: SocketAddr,
    packet: &[u8],
    now_ms: u64,
) -> bool {
    if packet.len() != 3 || packet[0] != 0x18 {
        return false;
    }
    let ip = match src.ip() {
        std::net::IpAddr::V4(v4) => v4,
        _ => return false,
    };
    // 1. Cek cookie.
    match deps.cookies.check(ip, packet) {
        CookieCheck::Accepted => {}
        CookieCheck::WrongCookie { reply, log } => {
            if let Some(line) = log {
                deps.logs.push(line);
            }
            deps.outbox.push(OutPacket::raw(src, reply.to_vec()));
            return true;
        }
    }
    // 2. Rate limit minConnTime (drop TANPA ban).
    match deps.rate_limiter.check(now_ms, ip) {
        RateLimitDecision::Allow => {}
        RateLimitDecision::Drop { log } => {
            if let Some(line) = log {
                deps.logs.push(line);
            }
            return true;
        }
    }
    // 3. Record sudah ada + [0x70f] != 1 + mode in {8,1,2} -> kirim {0x1d,0}.
    if let Some(slot) = deps.records.find_record(ip, src.port(), true, true) {
        let (challenge_received, mode) = {
            let rs = deps.records.get(slot).unwrap();
            (rs.challenge_received, rs.connect_mode)
        };
        if !challenge_received && (mode == 8 || mode == 1 || mode == 2) {
            deps.outbox.push(OutPacket::raw(src, vec![0x1d, 0]));
        }
    }
    // 4. Server-full.
    let same_ip_count = deps.records.count_same_ip_unverified(ip);
    if same_ip_count < 31 {
        let active = deps.records.active_count();
        if deps
            .full_tracker
            .is_attack_2(ip, now_ms, active, deps.cfg.max_peers)
        {
            deps.logs.push(format!(
                "Blocking {ip} due to a 'server full' attack (2)"
            ));
            deps.banlist.add(&ip.to_string(), 120_000, now_ms);
            return true;
        }
        match deps.records.find_record(ip, src.port(), true, true) {
            Some(_) => {
                deps.outbox.push(OutPacket::raw(src, vec![0x19, 0]));
            }
            None => match deps.records.alloc(ip, src.port(), 6, now_ms) {
                Some(_) => {
                    deps.full_tracker.note_alloc(ip, now_ms);
                    deps.game_queue.push((src, vec![0x18]));
                    deps.outbox.push(OutPacket::raw(src, vec![0x19, 0]));
                }
                None => {
                    deps.outbox.push(OutPacket::raw(src, vec![0x1f, 0]));
                }
            },
        }
    } else {
        deps.logs.push(format!(
            "Blocking {ip} due to a 'server full' attack (1)"
        ));
        deps.banlist.add(&ip.to_string(), 120_000, now_ms);
    }
    true
}

/// Kirim challenge keamanan `0x0f` 57 B, rel 6 (TERAMATI, `0x8071e40`):
/// `[0x0f][synCookie 20B][e u32][n 32B]` dengan
/// `synCookie = SHA1(addr[4]||port[2]||serverRandom20)`.
/// e/n dari key pair RSA bila terkonfigurasi, else field config
/// `sec_u32_c2a`/`sec_32_c4a` (`rakPeer+0xc2a/+0xc4a`). Hanya bila
/// security ON.
pub fn send_security_challenge_0x0f(deps: &mut HandshakeDeps<'_>, slot: usize) {
    let Some(rs) = deps.records.get(slot) else {
        return;
    };
    let addr = rs.addr();
    let digest = crate::security::syn_cookie(rs.ip, rs.port, &deps.cfg.sec_material_d85);
    let (e, n) = match &deps.cfg.rsa_keypair {
        Some(kp) => (kp.e(), kp.n_bytes()),
        None => (deps.cfg.sec_u32_c2a, deps.cfg.sec_32_c4a),
    };
    let mut data = Vec::with_capacity(57);
    data.push(0x0f);
    data.extend_from_slice(&digest);
    data.extend_from_slice(&e.to_le_bytes());
    data.extend_from_slice(&n);
    deps.outbox.push(OutPacket::reliable(addr, data, 6));
}

/// Pilih indeks AuthTable untuk koneksi ini bila belum dipilih
/// (`rand() & 0xff` -> `rs+0xc66`, TERAMATI Fase 5). Idempoten:
/// pengiriman ulang password memakai indeks yang sama.
fn choose_auth_index(deps: &mut HandshakeDeps<'_>, slot: usize) -> Option<u8> {
    let existing = deps.records.get(slot).and_then(|rs| rs.auth_index);
    if let Some(index) = existing {
        return Some(index);
    }
    let index = deps.rng.next_u8();
    if let Some(rs) = deps.records.get_mut(slot) {
        rs.auth_index = Some(index);
        rs.random_byte_0xc66 = index;
    }
    Some(index)
}

/// Kirim kunci AuthTable S→C `[0x0c][len][key+NUL]` rel8
/// (`80713b0`, TERAMATI Fase 5). Key 13-16 hex dari tabel 256.
pub fn send_auth_key_0x0c(deps: &mut HandshakeDeps<'_>, slot: usize) {
    let Some(index) = choose_auth_index(deps, slot) else {
        return;
    };
    let Some(addr) = deps.records.get(slot).map(|rs| rs.addr()) else {
        return;
    };
    deps.outbox.push(OutPacket::reliable(
        addr,
        crate::authtable::auth_key_packet(index),
        8,
    ));
}

/// Kirim penerimaan `[0x22][clientIP][clientPort][index][token]`
/// rel8 sesudah serial AuthTable tervalidasi (pengirim `809e860`,
/// TERAMATI Fase 5): alamat di paket adalah alamat CLIENT, mode
/// menjadi 8, dan paket yang sama di-enqueue ke game layer.
pub fn send_accepted_0x22(deps: &mut HandshakeDeps<'_>, slot: usize) {
    let Some(rs) = deps.records.get(slot) else {
        return;
    };
    let addr = rs.addr();
    let ip = rs.ip;
    let port = rs.port;
    let mut p22 = Vec::with_capacity(13);
    p22.push(0x22);
    p22.extend_from_slice(&ip.octets());
    p22.extend_from_slice(&port.to_le_bytes());
    p22.extend_from_slice(&(slot as u16).to_le_bytes());
    p22.extend_from_slice(&deps.cfg.token.to_le_bytes());
    if let Some(rs) = deps.records.get_mut(slot) {
        rs.player_id = u32::from_le_bytes(ip.octets());
        rs.player_id_port = port;
        rs.connect_mode = 8;
        rs.auth_validated = true;
        // `+0x70f` TIDAK dibersihkan saat auth sukses: binary
        // hanya menulisnya 0 di alokasi slot `0x80730f0` dan 1
        // saat challenge diterbitkan `0x8073280` (TERAMATI
        // Fase 7 W7-5b). Record yang pernah ditantang tetap
        // dikecualikan `connected_count` (`0x806e6d0`).
        rs.closing_until_ms = None;
    }
    deps.outbox.push(OutPacket::reliable(addr, p22.clone(), 8));
    deps.game_queue.push((addr, p22));
}

/// Kompatibilitas nama lama: Fase 5 memisahkan kiriman kunci
/// (`send_auth_key_0x0c`) dari penerimaan (`send_accepted_0x22`);
/// fungsi ini hanya menyimpan kunci security-on bila diberikan
/// lalu mengirim kunci AuthTable (tanpa `0x22`).
pub fn send_accepted_0x22_0x0c(
    deps: &mut HandshakeDeps<'_>,
    slot: usize,
    key: Option<[u8; 16]>,
) {
    if let Some(k) = key {
        if let Some(rs) = deps.records.get_mut(slot) {
            rs.xor_key = k;
            rs.connect_mode = 7;
            rs.xor_key_dword4 = u32::from_le_bytes([k[12], k[13], k[14], k[15]]);
            rs.key_derived = true;
            rs.tea.set_key(&k);
        }
    }
    send_auth_key_0x0c(deps, slot);
}

/// Tutup koneksi diam-diam sesudah serial salah: state 2 lalu
/// record dibebaskan (ACK paket serial sudah diantre server
/// sebelum dispatch, jadi paket berikutnya tidak di-ACK — sesuai
/// capture Fase 5). Tanpa ban.
fn close_silently_state2(deps: &mut HandshakeDeps<'_>, slot: usize) {
    if let Some(rs) = deps.records.get_mut(slot) {
        rs.connect_mode = 2;
        rs.auth_validated = false;
    }
    close_connection(deps, slot);
}

/// Pelanggaran protokol state 6: CloseConnection + ban 10000 ms
/// (timeoutTime default TERAMATI Fase 5).
fn ban_state6_violation(deps: &mut HandshakeDeps<'_>, slot: usize, now_ms: u64) {
    let ip_str = deps
        .records
        .get(slot)
        .map(|rs| rs.ip.to_string())
        .unwrap_or_default();
    close_connection(deps, slot);
    deps.banlist.add(&ip_str, 10_000, now_ms);
}

/// Handler serial C→S `[0x0c][len][serial]` (validator `809ea00`,
/// TERAMATI Fase 5):
/// - serial player cocok (strcmp case-sensitive) -> auth_type 1,
///   kirim `[0x22]`, mode 8.
/// - serial NPC -> auth_type 2 bila `npc_count < maxnpc`.
/// - serial salah -> state 2 + tutup diam-diam, TANPA ban.
/// - `0x0c` tanpa indeks AuthTable / paket rusak -> validator
///   hard-fail: tutup + ban 10000 ms.
/// - kiriman ulang sesudah diterima: serial cocok -> kirim ulang
///   `[0x22]`; tidak cocok -> abaikan.
pub fn handle_serial_0x0c(
    deps: &mut HandshakeDeps<'_>,
    slot: usize,
    packet: &[u8],
    now_ms: u64,
) {
    let Some(serial) = crate::authtable::parse_serial_packet(packet) else {
        ban_state6_violation(deps, slot, now_ms);
        return;
    };
    let (auth_index, auth_validated, auth_type) = match deps.records.get(slot) {
        Some(rs) => (rs.auth_index, rs.auth_validated, rs.auth_type),
        None => return,
    };
    let is_npc = crate::authtable::is_npc_serial(serial);
    let matches = if is_npc {
        auth_type == 2
    } else {
        auth_index.is_some_and(|index| crate::authtable::validate_serial(index, serial))
    };
    if auth_validated {
        if matches {
            send_accepted_0x22(deps, slot);
        }
        return;
    }
    if is_npc {
        if deps.cfg.npc_count < deps.cfg.max_npc {
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.auth_type = 2;
            }
            send_accepted_0x22(deps, slot);
        } else {
            close_silently_state2(deps, slot);
        }
        return;
    }
    let Some(index) = auth_index else {
        ban_state6_violation(deps, slot, now_ms);
        return;
    };
    if crate::authtable::validate_serial(index, serial) {
        if let Some(rs) = deps.records.get_mut(slot) {
            rs.auth_type = 1;
        }
        send_accepted_0x22(deps, slot);
    } else {
        close_silently_state2(deps, slot);
    }
}

/// Cek password `0x0b` (TERAMATI, `0x8072030`).
///
/// - Gate `0x806e740` false (state-8 >= maximumIncomingConnections
///   atau saklar mati) → kirim `{0x1f}`, state 2.
/// - Panjang paket != `password.len() + 1` atau isi != password →
///   kirim `{0x25}`, state 2.
/// - Cocok: security OFF → `0x22`+`0x0c`; security ON → `0x0f` 57 B.
/// - Security ON tanpa key pair RSA → tolak jelas: log + `{0x1f}`,
///   state 2 (BELUM: p,q preset client = probe 4d).
pub fn handle_password_0x0b(deps: &mut HandshakeDeps<'_>, slot: usize, packet: &[u8]) {
    if !gate_allows(deps) {
        if let Some(rs) = deps.records.get_mut(slot) {
            rs.connect_mode = 2;
        }
        let addr = deps.records.get(slot).map(|rs| rs.addr());
        if let Some(addr) = addr {
            deps.outbox.push(OutPacket::reliable(addr, vec![0x1f], 8));
        }
        return;
    }
    let password_ok = packet.len() == deps.cfg.password.len() + 1
        && packet[0] == 0x0b
        && packet[1..] == deps.cfg.password[..];
    if !password_ok {
        if let Some(rs) = deps.records.get_mut(slot) {
            rs.connect_mode = 2;
        }
        let addr = deps.records.get(slot).map(|rs| rs.addr());
        if let Some(addr) = addr {
            deps.outbox.push(OutPacket::reliable(addr, vec![0x25], 8));
        }
        return;
    }
    if deps.cfg.security_on {
        if deps.cfg.rsa_keypair.is_none() {
            // Security-on tanpa key pair: tolak jelas, jangan
            // pura-pura jalan dengan stub (BELUM p,q = probe 4d).
            deps.logs.push(
                "Security-on handshake rejected: no RSA key pair (p,q) configured."
                    .to_string(),
            );
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.connect_mode = 2;
            }
            let addr = deps.records.get(slot).map(|rs| rs.addr());
            if let Some(addr) = addr {
                deps.outbox.push(OutPacket::reliable(addr, vec![0x1f], 8));
            }
            return;
        }
        send_security_challenge_0x0f(deps, slot);
    } else {
        send_auth_key_0x0c(deps, slot);
    }
}

/// C→S `0x0f` tidak ada di aliran server nyata Fase 5: server
/// mengirim `0x0f`, client menjawab `0x10`. Handler lama (jalur
/// client RakNet) dimatikan agar tidak menghidupkan state 4.
pub fn handle_security_0x0f(_deps: &mut HandshakeDeps<'_>, _slot: usize, _packet: &[u8]) {}

/// Handler `0x10` C→S 53 B (TERAMATI, `0x80747f0` handler 0x10).
/// Verifikasi echo synCookie terhadap random kini (`+0xd85`) ATAU
/// sebelumnya (`+0xd99`); tidak cocok → drop. Cocok → RSA private
/// op `0x807b150` atas `paket[21..53]` → clientRandom32,
/// `key16[i] = synCookie[i] ^ clientRandom[i]` → `0x22`+`0x0c`
/// (state 7). Tanpa key pair RSA → tolak jelas (log + state 2 +
/// enqueue `{0x23}`); jalur binary `[rakPeer+0xcaa]==0` diduga tak
/// tercapai saat security ON (BELUM, worker2 §5.5).
pub fn handle_security_0x10(deps: &mut HandshakeDeps<'_>, slot: usize, packet: &[u8]) {
    if packet.len() != 53 || packet[0] != 0x10 {
        return;
    }
    let Some(rs) = deps.records.get(slot) else {
        return;
    };
    let ip_u32 = u32::from_le_bytes(rs.ip.octets());
    let digest_a = sha1_ip_port_material(ip_u32, rs.port, &deps.cfg.sec_material_d85);
    let digest_b = sha1_ip_port_material(ip_u32, rs.port, &deps.cfg.sec_material_d99);
    if packet[1..21] != digest_a && packet[1..21] != digest_b {
        return; // Drop (TERAMATI).
    }
    let Some(kp) = &deps.cfg.rsa_keypair else {
        deps.logs.push(
            "Security-on 0x10 rejected: no RSA key pair (p,q) configured.".to_string(),
        );
        if let Some(rs) = deps.records.get_mut(slot) {
            rs.connect_mode = 2;
        }
        let addr = deps.records.get(slot).map(|rs| rs.addr());
        if let Some(addr) = addr {
            deps.game_queue.push((addr, vec![0x23]));
        }
        return;
    };
    let mut cipher = [0u8; 32];
    cipher.copy_from_slice(&packet[21..53]);
    let decrypted = kp.private_op(&cipher);
    let mut client_random = [0u8; 20];
    client_random.copy_from_slice(&decrypted[..20]);
    let mut syn_echo = [0u8; 20];
    syn_echo.copy_from_slice(&packet[1..21]);
    let key = derive_key16(&syn_echo, &client_random);
    // Fase 5: simpan kunci + mode 7, kirim kunci AuthTable polos;
    // `[0x22]` baru sesudah serial TEA tervalidasi.
    send_accepted_0x22_0x0c(deps, slot, Some(key));
}

/// C→S `0x22` tidak ada di aliran nyata Fase 5: server yang
/// mengirim `[0x22]` sesudah serial valid; client menjawab
/// `[0x1e]` + `[0x29]`. Paket C→S `0x22` diabaikan.
pub fn handle_accepted_0x22(_deps: &mut HandshakeDeps<'_>, _slot: usize, _packet: &[u8]) {}

/// Dispatch paket internal dari pengirim DIKENAL (Fase 5).
///
/// Paket RPC (`0x14`) sudah di-unwrap server sebelum dispatch;
/// fungsi ini hanya menerima paket internal non-RPC + sync mentah.
///
/// - state 6: hanya `0x0b` password, `0x0c` serial, dan `0x10`
///   (security-on) yang sah; selain itu CloseConnection + ban
///   10000 ms (TERAMATI Fase 5).
/// - state 7: hanya `0x0c` serial (sudah terdekripsi TEA).
/// - `0x06` len 5 -> balas `0x09 [u32 echo][now u32]` 9 B rel6.
/// - `0x09` len 9 -> update statistik ping.
/// - `0x1d` -> enqueue disconnect ke game + tutup record.
/// - `0x1e` -> no-op/aktivitas (jawaban client atas `[0x22]`).
/// - `0x29` -> simpan payload + enqueue ke game.
/// - byte pertama > `0x13` (sync 200-212 dsb.) -> enqueue game.
pub fn dispatch_known_packet(
    deps: &mut HandshakeDeps<'_>,
    slot: usize,
    packet: &[u8],
    now_ms: u64,
) {
    if packet.is_empty() {
        return;
    }
    let id = packet[0];
    let len = packet.len();
    // ID mentah pra-framing tidak sah sebagai paket internal.
    match id {
        0x18 | 0x1a | 0x19 | 0x07 | 0x08 | 0x27 => return,
        0x37 if len < 400 => return,
        _ => {}
    }
    let mode = match deps.records.get(slot) {
        Some(rs) => rs.connect_mode,
        None => return,
    };
    if mode == 6 {
        match id {
            0x0b => handle_password_0x0b(deps, slot, packet),
            0x0c => handle_serial_0x0c(deps, slot, packet, now_ms),
            0x10 if deps.cfg.security_on => handle_security_0x10(deps, slot, packet),
            _ => ban_state6_violation(deps, slot, now_ms),
        }
        return;
    }
    if mode == 7 {
        if id == 0x0c {
            handle_serial_0x0c(deps, slot, packet, now_ms);
        }
        return;
    }
    match id {
        0x0b => {
            if mode != 8 {
                handle_password_0x0b(deps, slot, packet);
            }
        }
        0x0c => handle_serial_0x0c(deps, slot, packet, now_ms),
        0x0f => handle_security_0x0f(deps, slot, packet),
        0x10 => {
            if deps.cfg.security_on {
                handle_security_0x10(deps, slot, packet);
            }
        }
        0x22 => handle_accepted_0x22(deps, slot, packet),
        0x1d => {
            let addr = match deps.records.get(slot) {
                Some(rs) => rs.addr(),
                None => return,
            };
            deps.game_queue.push((addr, vec![0x1d]));
            close_connection(deps, slot);
        }
        0x1e => {
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.last_activity_ms = now_ms;
            }
        }
        0x09 => {
            if len == 9 {
                // Pong: [0x09][sendTime u32][remoteTime u32];
                // ping dihitung server + gate sampel `0x80747f0`
                // (TERAMATI Fase 7 W7-5b).
                let send_time_ms =
                    u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]);
                let remote_time_ms =
                    u32::from_le_bytes([packet[5], packet[6], packet[7], packet[8]]);
                if let Some(rs) = deps.records.get_mut(slot) {
                    // Retransmit timeout mengikuti RTT pong hanya
                    // bila sampel diterima (`SetTimeoutTime`).
                    if let Some(ping_ms) =
                        rs.record_pong(now_ms as u32, send_time_ms, remote_time_ms)
                    {
                        rs.reliability.set_rtt_ms(u32::from(ping_ms));
                    }
                    rs.last_activity_ms = now_ms;
                }
            }
        }
        0x06 => {
            if len == 5 {
                let addr = match deps.records.get(slot) {
                    Some(rs) => rs.addr(),
                    None => return,
                };
                let mut reply = Vec::with_capacity(9);
                reply.push(0x09);
                reply.extend_from_slice(&packet[1..5]);
                reply.extend_from_slice(&(now_ms as u32).to_le_bytes());
                deps.outbox.push(OutPacket::reliable(addr, reply, 6));
            }
        }
        0x20 => {
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.connect_mode = 3;
            }
        }
        0x11 => { /* drop */ }
        0x0a => send_0x29(deps, slot),
        0x29 => {
            let addr = match deps.records.get(slot) {
                Some(rs) => rs.addr(),
                None => return,
            };
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.last_0x29_payload = packet[1..].to_vec();
                rs.last_activity_ms = now_ms;
            }
            deps.game_queue.push((addr, packet.to_vec()));
        }
        0x17 => {
            if let Some(rs) = deps.records.get_mut(slot) {
                rs.last_activity_ms = now_ms;
            }
        }
        _ => {
            if id > 0x13 {
                let addr = match deps.records.get(slot) {
                    Some(rs) => rs.addr(),
                    None => return,
                };
                deps.game_queue.push((addr, packet.to_vec()));
            }
        }
    }
}

/// SHA-1 atas input mentah (re-export untuk test handshake).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::CookieState;
    use crate::flood::{ConnRateLimiter, ServerFullTracker};
    use std::net::IpAddr;

    type Deps = (
        RecordTable,
        PendingList,
        BanList,
        CookieState,
        ConnRateLimiter,
        ServerFullTracker,
        Vec<OutPacket>,
        Vec<(SocketAddr, Vec<u8>)>,
        Vec<String>,
        SimpleRng,
        HandshakeConfig,
    );

    fn test_deps() -> Deps {
        (
            RecordTable::new(50),
            PendingList::new(),
            BanList::new(),
            CookieState::new(0x1234_5678, 0),
            ConnRateLimiter::new(),
            ServerFullTracker::default(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            SimpleRng::new(1234),
            HandshakeConfig::test_default(0xAABB_CCDD),
        )
    }

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50000)
    }

    macro_rules! deps {
        ($t:ident) => {
            HandshakeDeps {
                records: &mut $t.0,
                pending: &mut $t.1,
                banlist: &mut $t.2,
                cookies: &mut $t.3,
                rate_limiter: &mut $t.4,
                full_tracker: &mut $t.5,
                outbox: &mut $t.6,
                game_queue: &mut $t.7,
                logs: &mut $t.8,
                rng: &mut $t.9,
                cfg: &$t.10,
            }
        };
    }

    #[test]
    fn challenge_0x07_returns_0x27_5byte() {
        let mut t = test_deps();
        let mut packet = vec![0x07u8];
        packet.extend_from_slice(&0x11223344u32.to_le_bytes());
        {
            let mut d = deps!(t);
            handle_challenge(&mut d, addr(), &packet);
        }
        assert_eq!(t.6.len(), 1);
        let out = &t.6[0];
        assert_eq!(out.addr, addr());
        assert_eq!(out.data[0], 0x27);
        assert_eq!(&out.data[1..5], &0x11223344u32.to_le_bytes());
        assert_eq!(out.data.len(), 5); // Fase 5 H1: tanpa token
        assert_eq!(out.reliability, None); // via sendto
    }

    #[test]
    fn challenge_0x08_gated_by_0x806e740() {
        let mut t = test_deps();
        let mut packet = vec![0x08u8];
        packet.extend_from_slice(&1u32.to_le_bytes());
        {
            let mut d = deps!(t);
            handle_challenge(&mut d, addr(), &packet);
        }
        assert_eq!(t.6.len(), 1); // gate default allow
        // Gate false -> drop diam-diam.
        let mut t2 = test_deps();
        t2.10.gate_0x806e740 = false;
        {
            let mut d = deps!(t2);
            handle_challenge(&mut d, addr(), &packet);
        }
        assert!(t2.6.is_empty());
        // 0x07 tidak digate walau gate false.
        let mut packet7 = vec![0x07u8];
        packet7.extend_from_slice(&1u32.to_le_bytes());
        {
            let mut d = deps!(t2);
            handle_challenge(&mut d, addr(), &packet7);
        }
        assert_eq!(t2.6.len(), 1);
    }

    #[test]
    fn cookie_correct_then_0x18_returns_0x19_and_enqueues() {
        let mut t = test_deps();
        // Paket client benar C-01: [0x18,0x6E,0x3F].
        let packet = [0x18u8, 0x6E, 0x3F];
        let handled = {
            let mut d = deps!(t);
            handle_cookie_request(&mut d, addr(), &packet, 1000)
        };
        assert!(handled);
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data, vec![0x19, 0]);
        assert_eq!(t.7.len(), 1);
        assert_eq!(t.7[0].1, vec![0x18]); // enqueue paket {0x18} ke SPSC
        assert_eq!(t.0.active_count(), 1);
    }

    #[test]
    fn cookie_wrong_returns_0x1a_raw_cookie() {
        let mut t = test_deps();
        let packet = [0x18u8, 0x00, 0x00];
        let handled = {
            let mut d = deps!(t);
            handle_cookie_request(&mut d, addr(), &packet, 1000)
        };
        assert!(handled);
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data, vec![0x1A, 0x07, 0x56]); // cookie mentah C-01
        assert!(t.8.iter().any(|l| l.contains("requests connection cookie")));
        assert_eq!(t.0.active_count(), 0); // tidak ada record dibuat
    }

    #[test]
    fn cookie_alloc_failure_returns_0x1f() {
        // Tabel penuh (max_peers 0) -> {0x1f, 0}.
        let mut t = test_deps();
        t.0 = RecordTable::new(0);
        let packet = [0x18u8, 0x6E, 0x3F];
        {
            let mut d = deps!(t);
            handle_cookie_request(&mut d, addr(), &packet, 1000);
        }
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data, vec![0x1f, 0]);
    }

    #[test]
    fn pending_0x19_is_ignored_no_state4() {
        use crate::records::PendingEntry;
        let mut t = test_deps();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 6, 0).unwrap();
        let mut pid = [0u8; 6];
        pid[0..4].copy_from_slice(&[127, 0, 0, 1]);
        pid[4..6].copy_from_slice(&50000u16.to_le_bytes());
        t.1.insert(PendingEntry {
            player_id: pid,
            expiry_secs: 9999,
            retry_count: 0,
            blob: vec![0x11; 32],
            flag_0x112: false,
            active: true,
        });
        {
            let mut d = deps!(t);
            handle_open_connection_reply(&mut d, addr(), 0);
        }
        // Fase 5: tidak ada challenge 0x0b S->C / state 4.
        assert!(t.6.is_empty());
        let rs = t.0.get(slot).unwrap();
        assert_eq!(rs.connect_mode, 6);
        assert!(!rs.challenge_received);
        assert_eq!(t.1.len(), 1); // entri tidak dikonsumsi 0x19
    }

    /// `+0x70f` tidak dibersihkan auth sukses (TERAMATI Fase 7
    /// W7-5b): record yang pernah ditantang tetap
    /// `challenge_received` sesudah `0x22`, sehingga
    /// `connected_count` (`0x806e6d0`) mengecualikannya.
    #[test]
    fn accepted_0x22_keeps_challenge_flag() {
        let mut t = test_deps();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 6, 0).unwrap();
        t.0.get_mut(slot).unwrap().challenge_received = true;
        {
            let mut d = deps!(t);
            send_accepted_0x22(&mut d, slot);
        }
        let rs = t.0.get(slot).unwrap();
        assert_eq!(rs.connect_mode, 8);
        assert!(rs.auth_validated);
        assert!(rs.challenge_received);
        assert_eq!(t.0.connected_count(), 0);
        // Record tanpa challenge terhitung sesudah mode 8.
        let slot2 = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50001, 6, 0).unwrap();
        {
            let mut d = deps!(t);
            send_accepted_0x22(&mut d, slot2);
        }
        assert_eq!(t.0.connected_count(), 1);
    }

    #[test]
    fn password_correct_security_off_sends_auth_key_then_serial_accepts() {
        let mut t = test_deps();
        t.10.password = b"secret".to_vec();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 6, 0).unwrap();
        let mut packet = vec![0x0bu8];
        packet.extend_from_slice(b"secret");
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        // Fase 5: password benar -> hanya kunci AuthTable [0x0c].
        assert_eq!(t.6.len(), 1);
        let index = t.0.get(slot).unwrap().auth_index.unwrap();
        assert_eq!(t.6[0].data, crate::authtable::auth_key_packet(index));
        assert_eq!(t.6[0].reliability, Some(8));
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 6);
        // Password ulang -> indeks sama (idempoten).
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        assert_eq!(t.6.len(), 2);
        assert_eq!(t.6[1].data, t.6[0].data);
        // Serial benar -> [0x22] alamat client + mode 8 + game_queue.
        let mut serial_packet = vec![0x0cu8, 40];
        serial_packet.extend_from_slice(crate::authtable::auth_serial(index));
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &serial_packet, 1000);
        }
        assert_eq!(t.6.len(), 3);
        let p22 = &t.6[2].data;
        assert_eq!(p22[0], 0x22);
        assert_eq!(p22.len(), 13);
        assert_eq!(&p22[1..5], &[127, 0, 0, 1]);
        assert_eq!(&p22[5..7], &50000u16.to_le_bytes());
        assert_eq!(&p22[7..9], &0u16.to_le_bytes());
        assert_eq!(&p22[9..13], &0xAABB_CCDDu32.to_le_bytes());
        let rs = t.0.get(slot).unwrap();
        assert_eq!(rs.connect_mode, 8);
        assert_eq!(rs.auth_type, 1);
        assert!(rs.auth_validated);
        assert_eq!(t.7.len(), 1);
        assert_eq!(t.7[0].1, *p22);
        // Serial salah pada koneksi baru -> tutup diam-diam, no ban.
        let mut t2 = test_deps();
        let slot2 = t2.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50001, 6, 0).unwrap();
        {
            let mut d = deps!(t2);
            handle_password_0x0b(&mut d, slot2, &[0x0b]);
        }
        let mut bad_serial = vec![0x0cu8, 40];
        bad_serial.extend_from_slice(&[b'F'; 40]);
        {
            let mut d = deps!(t2);
            dispatch_known_packet(&mut d, slot2, &bad_serial, 1000);
        }
        assert!(t2.0.get(slot2).is_none());
        assert_eq!(t2.6.len(), 1); // hanya kunci, tanpa balasan serial
        assert!(!t2.2.is_banned_readonly("127.0.0.1", 1000));
    }

    #[test]
    fn password_wrong_sends_0x25_state2() {
        let mut t = test_deps();
        t.10.password = b"secret".to_vec();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        let mut packet = vec![0x0bu8];
        packet.extend_from_slice(b"wrong!");
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data, vec![0x25]);
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 2);
        // Panjang salah juga 0x25.
        let mut t2 = test_deps();
        t2.10.password = b"secret".to_vec();
        let slot2 = t2.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        {
            let mut d = deps!(t2);
            handle_password_0x0b(&mut d, slot2, &[0x0b, b's', b'e']);
        }
        assert_eq!(t2.6[0].data, vec![0x25]);
    }

    #[test]
    fn password_gate_false_sends_0x1f_state2() {
        let mut t = test_deps();
        t.10.gate_0x806e740 = false;
        t.10.password = b"secret".to_vec();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        let mut packet = vec![0x0bu8];
        packet.extend_from_slice(b"secret");
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        assert_eq!(t.6[0].data, vec![0x1f]);
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 2);
    }

    fn test_rsa_keypair() -> RsaKeyPair {
        // p = 2^127-1, q = 2^107-1 (prima Mersenne), e = 65537.
        let p = crate::security::U256::from_le_bytes32(&{
            let mut b = [0u8; 32];
            b[..15].fill(0xff);
            b[15] = 0x7f;
            b
        });
        let q = crate::security::U256::from_le_bytes32(&{
            let mut b = [0u8; 32];
            b[..13].fill(0xff);
            b[13] = 0x07;
            b
        });
        RsaKeyPair::new(p, q, 65537).unwrap()
    }

    #[test]
    fn security_on_password_correct_sends_0x0f_57b() {
        let mut t = test_deps();
        t.10.security_on = true;
        t.10.rsa_keypair = Some(test_rsa_keypair());
        t.10.password = b"pw".to_vec();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        let mut packet = vec![0x0bu8];
        packet.extend_from_slice(b"pw");
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        assert_eq!(t.6.len(), 1);
        let out = &t.6[0];
        assert_eq!(out.data.len(), 57);
        assert_eq!(out.data[0], 0x0f);
        assert_eq!(out.reliability, Some(6));
        // synCookie = SHA1(addr||port||[d85]=nol) di [1..21].
        let digest = sha1_ip_port_material(0x0100007F, 50000, &[0u8; 20]);
        assert_eq!(&out.data[1..21], &digest);
        // [21..25] = e, [25..57] = n dari key pair.
        let kp = test_rsa_keypair();
        assert_eq!(&out.data[21..25], &kp.e().to_le_bytes());
        assert_eq!(&out.data[25..57], &kp.n_bytes());
    }

    #[test]
    fn security_on_without_keypair_rejects_clearly() {
        let mut t = test_deps();
        t.10.security_on = true;
        t.10.rsa_keypair = None;
        t.10.password = b"pw".to_vec();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        let mut packet = vec![0x0bu8];
        packet.extend_from_slice(b"pw");
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &packet);
        }
        // Tolak jelas: {0x1f} + state 2 + log, BUKAN 0x0f stub.
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data, vec![0x1f]);
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 2);
        assert!(t.8.iter().any(|l| l.contains("no RSA key pair")));
    }

    #[test]
    fn gate_max_incoming_blocks_when_full() {
        // maximumIncomingConnections = 0 -> gate tertutup walau
        // saklar konfigurasi true (rumus 0x806e740 TERAMATI).
        let mut t = test_deps();
        t.10.maximum_incoming_connections = 0;
        let mut packet = vec![0x08u8];
        packet.extend_from_slice(&1u32.to_le_bytes());
        {
            let mut d = deps!(t);
            handle_challenge(&mut d, addr(), &packet);
        }
        assert!(t.6.is_empty());
        // Password benar pun -> {0x1f} state 2.
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 4, 0).unwrap();
        {
            let mut d = deps!(t);
            handle_password_0x0b(&mut d, slot, &[0x0b]);
        }
        assert_eq!(t.6[0].data, vec![0x1f]);
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 2);
    }

    #[test]
    fn security_flow_0x10_then_serial_then_0x22() {
        let kp = test_rsa_keypair();
        let mut t = test_deps();
        t.10.security_on = true;
        t.10.rsa_keypair = Some(test_rsa_keypair());
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 6, 0).unwrap();
        let syn = sha1_ip_port_material(0x0100007F, 50000, &[0u8; 20]);
        // C->S 0x0f tidak ada di aliran server: no-op.
        let mut p0f = vec![0x0fu8];
        p0f.extend_from_slice(&syn);
        p0f.extend_from_slice(&kp.e().to_le_bytes());
        p0f.extend_from_slice(&kp.n_bytes());
        {
            let mut d = deps!(t);
            handle_security_0x0f(&mut d, slot, &p0f);
        }
        assert!(t.6.is_empty());
        // Client kirim 0x10 53 B: [ID][synCookie][RSA(clientRandom)].
        let client_random = [0x42u8; 20];
        let mut m32 = [0u8; 32];
        m32[..20].copy_from_slice(&client_random);
        let mut p10 = vec![0x10u8];
        p10.extend_from_slice(&syn);
        p10.extend_from_slice(&kp.public_op(&m32));
        assert_eq!(p10.len(), 53);
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &p10, 1000);
        }
        // -> kunci AuthTable [0x0c] polos, mode 7, TEA belum nyala.
        assert_eq!(t.6.len(), 1);
        assert_eq!(t.6[0].data[0], 0x0c);
        let rs = t.0.get(slot).unwrap();
        assert_eq!(rs.connect_mode, 7);
        assert_eq!(rs.xor_key, derive_key16(&syn, &client_random));
        assert!(!rs.tea.is_encryption_on());
        assert_eq!(rs.tea.key(), &derive_key16(&syn, &client_random));
        // 0x10 synCookie salah -> drop.
        let mut t3 = test_deps();
        t3.10.security_on = true;
        t3.10.rsa_keypair = Some(test_rsa_keypair());
        let slot3 = t3.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 6, 0).unwrap();
        let mut bad10 = p10.clone();
        bad10[5] ^= 0xFF;
        {
            let mut d = deps!(t3);
            handle_security_0x10(&mut d, slot3, &bad10);
        }
        assert!(t3.6.is_empty());
        // Serial (sudah terdekripsi TEA di jalur server) -> [0x22].
        let index = t.0.get(slot).unwrap().auth_index.unwrap();
        let mut serial_packet = vec![0x0cu8, 40];
        serial_packet.extend_from_slice(crate::authtable::auth_serial(index));
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &serial_packet, 2000);
        }
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 8);
        assert_eq!(t.6.len(), 2);
        assert_eq!(t.6[1].data[0], 0x22);
        assert_eq!(t.7.len(), 1);
        assert_eq!(t.7[0].1[0], 0x22);
        // C->S 0x22 + 0x1e: no-op (server yang mengirim 0x22).
        {
            let mut d = deps!(t);
            handle_accepted_0x22(&mut d, slot, &[0x22; 13]);
            dispatch_known_packet(&mut d, slot, &[0x1e], 3000);
        }
        assert_eq!(t.6.len(), 2);
        assert_eq!(t.0.get(slot).unwrap().last_activity_ms, 3000);
    }

    #[test]
    fn dispatch_ping_0x06_returns_0x09_and_0x09_updates_stats() {
        let mut t = test_deps();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 8, 1000).unwrap();
        let mut p06 = vec![0x06u8];
        p06.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &p06, 2000);
        }
        assert_eq!(t.6.len(), 1);
        let out = &t.6[0];
        assert_eq!(out.data[0], 0x09);
        assert_eq!(&out.data[1..5], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(&out.data[5..9], &2000u32.to_le_bytes());
        assert_eq!(out.data.len(), 9); // Fase 5: pong 9 B
        assert_eq!(out.reliability, Some(6));
        // 0x09 9 B -> update ping (TERAMATI Fase 7: ping
        // dihitung server dari sendTime; pendamping = clock
        // differential). now=3000, send=2958 -> ping 42;
        // offset = 4213 - ((3000+2958)>>1) = 1234.
        let mut p09 = vec![0x09u8];
        p09.extend_from_slice(&2958u32.to_le_bytes());
        p09.extend_from_slice(&4213u32.to_le_bytes());
        assert_eq!(p09.len(), 9);
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &p09, 3000);
        }
        assert_eq!(t.0.get(slot).unwrap().ping_min, 42);
        assert_eq!(t.0.get(slot).unwrap().last_ping(), 42);
        assert_eq!(t.0.get(slot).unwrap().lowest_ping_companion(), 1234);
        // SetTimeoutTime(42) -> interval resend 3×42 = 126 ms.
        assert_eq!(
            t.0.get(slot).unwrap().reliability.retransmit_timeout_ms(),
            126
        );
        // 0x17 keep-alive masuk -> drop, tanpa outbox.
        let before = t.6.len();
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &[0x17], 3000);
        }
        assert_eq!(t.6.len(), before);
        // 0x20 -> state 3.
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &[0x20], 3000);
        }
        assert_eq!(t.0.get(slot).unwrap().connect_mode, 3);
    }

    #[test]
    fn dispatch_game_packet_over_0x13_enqueued_to_spsc() {
        let mut t = test_deps();
        let slot = t.0.alloc(Ipv4Addr::new(127, 0, 0, 1), 50000, 8, 0).unwrap();
        let packet = vec![207u8, 0x01, 0x02, 0x03]; // sync mentah > 0x13
        {
            let mut d = deps!(t);
            dispatch_known_packet(&mut d, slot, &packet, 0);
        }
        assert_eq!(t.7.len(), 1);
        assert_eq!(t.7[0].1, packet);
    }
}
