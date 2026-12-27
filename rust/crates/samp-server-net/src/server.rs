//! `RakNetServer` — orkestrasi server: SATU `UdpSocket` (RakNet +
//! query berbagi port; demux: `"SAMP..."` → jalur query crate 1, else
//! de-obfuskasi → dispatch handshake), record table, ban list,
//! pending-list, cookie state, flood gate, dan auth RPC 25/54.
//!
//! **TIDAK ada thread di crate ini** — caller menggerakkan
//! `poll()` / `step(now_ms)`: terima datagram, kirim keep-alive
//! state 8 tiap 5 dtk, timeout, reseed cookie tiap `connseedtime`.
//!
//! Urutan cek per paket (TERAMATI, `0x8073280` §5):
//! ban gate prolog (`IsBanned` → kirim `{0x24,0}` + return, tanpa
//! record/RPC) → cabang `0x19` (pending-list) → cabang `0x1d`/`0x1f`/
//! `0x24` (disconnect) → cabang `0x18` (cookie) → jalur generik
//! (`find_record` → tak dikenal vs dikenal → reliability layer
//! `0x8080c60` — stub).
//!
//! Demux query terjadi SEBELUM de-obfuskasi (paket query TIDAK
//! ter-obfuskasi — TERAMATI, `0x808eb30`).
//!
//! Catatan arsitektur vs `crates-plan.md` §2: rencana lama menyebut
//! dua socket + thread query — probe membuktikan SATU socket, tanpa
//! thread query (`socket.rs`).

use crate::auth::{AuthEnv, AuthOutcome, authenticate_npc, authenticate_player};
use crate::banlist::BanList;
use crate::cookie::{CookieState, DEFAULT_CONN_SEED_TIME_MS};
use crate::disconnect::{close_for_disconnect, handle_disconnect_packet, is_disconnect_packet};
use crate::flood::{ConnRateLimiter, QueryFloodGateWrapper, ServerFullTracker};
use crate::handshake::{
    HandshakeConfig, HandshakeDeps, OutPacket, OutPacketKind, close_connection,
    dispatch_known_packet, handle_challenge, handle_cookie_request, set_encryption_on,
};
use crate::obfuscate::{deobfuscate_wire, port_byte};
use crate::records::{PendingAction, PendingList, RecordTable};
use crate::reliability::{ProcessResult, ReliabilityLimits, RELIABILITY_BAN_MS};
use crate::security::{RsaKeyPair, SECURITY_ROTATE_MS};
use crate::rng::SimpleRng;
use crate::socket::UdpSocket;
use samp_server_protocol::query::{
    QueryAction, QueryContext, QueryInfo, QueryPlayer, RuleValue, handle_query,
};
use samp_server_protocol::rpc::decode_rpc_wire;
use samp_server_protocol::logfmt;
use samp_server_protocol::rcon::{
    build_rcon_reply, check_rcon_password, dispatch_rcon_command, parse_rcon_frame,
    RconOutcome, RconPlayer, INVALID_PASSWORD_MSG,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Konfigurasi server RakNet.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// Port UDP server (RakNet + query berbagi port).
    pub port: u16,
    /// Bind address (None = 0.0.0.0).
    pub bind: Option<Ipv4Addr>,
    /// `maxplayers` (≤ 1000; clamp di `Server::new`).
    pub maxplayers: u16,
    /// `maxnpc` config (NPC cap, default 50).
    pub max_npc: u16,
    /// Password server ("" = tanpa password).
    pub password: String,
    /// Token server (`rand()` sekali di start). 0 = generate dari RNG.
    pub token: u32,
    /// Cookie seed (`rand()` sekali di start). 0 = generate dari RNG.
    pub cookie_seed: u32,
    /// Gate `conncookies` (default 1).
    pub conncookies: bool,
    /// Gate `cookielogging` (default 1).
    pub cookielogging: bool,
    /// `connseedtime` (default 300000 ms).
    pub connseedtime_ms: u64,
    /// `sleep` main loop (default 5 ms — untuk crate 5, bukan crate 2).
    pub sleep_ms: u64,
    /// minConnTime (default 0 = nonaktif; nilai default BELUM TERBUKTI).
    pub min_conn_time_ms: u64,
    /// `playertimeout` (default 10000 ms — TERAMATI config asli):
    /// peer state-8 yang sudah logon dan tidak mengirim datagram
    /// apa pun selama ini dianggap connection-lost (`0x1f`).
    /// 0 = nonaktif.
    pub player_timeout_ms: u64,
    /// Security handshake ON/OFF (`[rakPeer+0xd80]`). Default OFF
    /// (AuthTable); ON butuh `rsa_keypair` (tanpanya menolak jelas).
    pub security_on: bool,
    /// Key pair RSA security-on (BELUM: p,q preset client = probe 4d).
    pub rsa_keypair: Option<RsaKeyPair>,
    /// Gate `0x806e740` saklar (default allow); gate efektif juga
    /// menuntut pemain state-8 < `maximum_incoming_connections`.
    pub gate_0x806e740: bool,
    /// `maximumIncomingConnections` (`rakPeer+9`). 0 = pakai maxplayers.
    pub maximum_incoming_connections: u16,
    /// MTU size (`rakPeer+0xc01`, clamp 512–576; default 576).
    pub mtu: u16,
    /// `messageholelimit` reliability (default 3000).
    pub message_hole_limit: u32,
    /// `ackslimit` reliability (default 3000).
    pub acks_limit: u32,
    /// `messageslimit` reliability (default 500).
    pub messages_limit: u32,
    /// IP server untuk paket `0x22` (default 127.0.0.1 di test;
    /// produksi: IP bind / IP publik — ditentukan crate 5).
    pub server_ip: Ipv4Addr,
    /// Seed RNG internal (0 = dari jam sistem).
    pub rng_seed: u64,
    /// Hostname untuk query `i` (dari cfg).
    pub hostname: String,
    /// Gamemode untuk query `i` (dari cfg).
    pub gamemode: String,
    /// Language untuk query `i` (dari cfg).
    pub language: String,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            port: 7777,
            bind: None,
            maxplayers: 50,
            max_npc: 50,
            password: String::new(),
            token: 0,
            cookie_seed: 0,
            conncookies: true,
            cookielogging: true,
            connseedtime_ms: DEFAULT_CONN_SEED_TIME_MS,
            sleep_ms: 5,
            min_conn_time_ms: 0,
            player_timeout_ms: 10_000,
            security_on: false,
            rsa_keypair: None,
            gate_0x806e740: true,
            maximum_incoming_connections: 0,
            mtu: 576,
            message_hole_limit: 3000,
            acks_limit: 3000,
            messages_limit: 500,
            server_ip: Ipv4Addr::new(127, 0, 0, 1),
            rng_seed: 0,
            hostname: "SA-MP 0.3 Server".to_string(),
            gamemode: "Unknown".to_string(),
            language: "EN".to_string(),
        }
    }
}

/// Hook perintah RCON (seam Fase 3.5): dipanggil SETELAH frame di-parse
/// dan password RCON diverifikasi. `Some(lines)` = perintah ditangani
/// hook; `None` = fallback `dispatch_rcon_command` crate 1.
pub type RconCommandHook = Box<dyn FnMut(&str, &[RconPlayer]) -> Option<Vec<String>>>;

/// Keputusan hook Custom Query Flood Check (Fase 8, plugin spmn):
/// callback Pawn `OnQueryFloodCheck(queryType, binaryAddress)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryFloodDecision {
    /// Callback mengembalikan 0: proses query.
    Process,
    /// Ada script mengembalikan != 0: jangan proses query.
    Drop,
    /// Tidak ada script yang punya callback: proses SEMUA query +
    /// peringatan log sekali (semantik README plugin asli).
    NoHandler,
}

/// Hook Custom Query Flood Check (seam Fase 8, dipasang crate 5 bila
/// feature `plugin-cqfc` aktif): dipanggil untuk tiap paket query
/// (opcode = byte 10 header query, alamat = IP pengirim) MENGGANTIKAN
/// flood gate bawaan — persis peringatan plugin asli bahwa memasang
/// plugin menonaktifkan flood check bawaan.
pub type QueryFloodCheckHook = Box<dyn FnMut(u8, Ipv4Addr) -> QueryFloodDecision>;

/// Server RakNet (state penuh, tanpa thread).
pub struct RakNetServer {
    /// Konfigurasi (diekspos baca-saja untuk crate 3/5).
    pub config: NetConfig,
    rng: SimpleRng,
    records: RecordTable,
    pending: PendingList,
    banlist: BanList,
    cookies: CookieState,
    rate_limiter: ConnRateLimiter,
    full_tracker: ServerFullTracker,
    flood_gate: QueryFloodGateWrapper,
    /// Paket keluar yang belum dikirim (di-flush `poll()` / dibaca test).
    pub outbox: Vec<OutPacket>,
    /// Antrean SPSC ke game layer: `(pengirim, paket 1 byte / RPC)`.
    pub game_queue: Vec<(SocketAddr, Vec<u8>)>,
    /// Baris log (caller menulis ke `server_log.txt` — crate 5).
    pub logs: Vec<String>,
    /// Socket UDP (None = belum `bind()` — test memakai
    /// `handle_datagram` langsung).
    socket: Option<UdpSocket>,
    /// Materi handshake security-ON (acak saat start; d85/d99
    /// berotasi tiap 5000 ms — `0x806e900`).
    sec_material_d85: [u8; 20],
    sec_material_d99: [u8; 20],
    sec_next_rotate_ms: u64,
    sec_u32_c2a: u32,
    sec_32_c4a: [u8; 32],
    sec_check4_d5b: [u8; 4],
    sec_check32_d5f: [u8; 32],
    /// Slot player yang terisi (stand-in pool crate 3 — slot, nama,
    /// dan NPC count di sini hanya untuk gate auth; crate 3 mengganti
    /// dengan pool sebenarnya).
    slots_taken: Vec<bool>,
    names_taken: Vec<Vec<u8>>,
    npc_count: u16,
    /// Pemain untuk query `c`/`d` (diisi crate 3; default kosong).
    pub query_players: Vec<QueryPlayer>,
    /// IP asli per pemain untuk RCON (`RconPlayer.ip`) — diisi crate 3
    /// bersama `query_players`, key = player id. Tanpa entri → 0.0.0.0
    /// (placeholder lama crate 2).
    pub query_player_ips: Vec<(u16, Ipv4Addr)>,
    /// Rules untuk query `r` (diisi crate 5; default kosong).
    pub query_rules: Vec<(String, RuleValue)>,
    /// Password RCON (untuk opcode query `x`; default "" = dari cfg).
    pub rcon_password: String,
    /// Hook perintah RCON (seam Fase 3.5, dipasang crate 5): dipanggil
    /// SETELAH frame di-parse dan password RCON diverifikasi.
    /// `Some(lines)` = perintah ditangani hook (balasan = `lines`,
    /// boleh kosong); `None` = fallback `dispatch_rcon_command` crate 1
    /// (`echo`/`players` + stub 16 perintah lain).
    pub rcon_command_hook: Option<RconCommandHook>,
    /// Hook Custom Query Flood Check (Fase 8): `Some` = flood gate
    /// bawaan NONAKTIF, keputusan per query dari callback script.
    pub query_flood_check_hook: Option<QueryFloodCheckHook>,
    /// Peringatan "callback tidak ada" sudah dicatat (sekali saja).
    query_flood_warned: bool,
}

impl RakNetServer {
    /// Buat server baru dari config. Token/cookie seed 0 digenerate
    /// dari RNG (seed dari jam bila `rng_seed == 0`).
    pub fn new(mut config: NetConfig) -> Self {
        if config.maxplayers > 1000 {
            config.maxplayers = 1000; // clamp TERAMATI (init §6.2)
        }
        // MTU clamp 512–576 (setter 0x806dd50 TERAMATI).
        config.mtu = config.mtu.clamp(512, 576);
        if config.maximum_incoming_connections == 0 {
            config.maximum_incoming_connections = config.maxplayers;
        }
        let mut rng = if config.rng_seed == 0 {
            SimpleRng::from_time()
        } else {
            SimpleRng::new(config.rng_seed)
        };
        let token = if config.token == 0 {
            rng.next_u32()
        } else {
            config.token
        };
        let cookie_seed = if config.cookie_seed == 0 {
            rng.next_u32()
        } else {
            config.cookie_seed
        };
        config.token = token;
        config.cookie_seed = cookie_seed;
        let mut sec_material_d85 = [0u8; 20];
        let mut sec_material_d99 = [0u8; 20];
        let mut sec_32_c4a = [0u8; 32];
        let mut sec_check4_d5b = [0u8; 4];
        let mut sec_check32_d5f = [0u8; 32];
        rng.fill_bytes(&mut sec_material_d85);
        rng.fill_bytes(&mut sec_material_d99);
        rng.fill_bytes(&mut sec_32_c4a);
        rng.fill_bytes(&mut sec_check4_d5b);
        rng.fill_bytes(&mut sec_check32_d5f);
        let sec_u32_c2a = rng.next_u32();
        let maxplayers = config.maxplayers as usize;
        Self {
            cookies: CookieState {
                seed: cookie_seed,
                conncookies: config.conncookies,
                cookielogging: config.cookielogging,
                connseedtime_ms: config.connseedtime_ms,
                last_reseed_ms: 0,
            },
            rate_limiter: ConnRateLimiter {
                min_conn_time_ms: config.min_conn_time_ms,
                last_conn_req_time_ms: None,
                last_warn_time_ms: 0,
                last_ip: None,
            },
            config,
            rng,
            records: RecordTable::new(maxplayers),
            pending: PendingList::new(),
            banlist: BanList::new(),
            full_tracker: ServerFullTracker::default(),
            flood_gate: QueryFloodGateWrapper::new(),
            outbox: Vec::new(),
            game_queue: Vec::new(),
            logs: Vec::new(),
            socket: None,
            sec_material_d85,
            sec_material_d99,
            sec_next_rotate_ms: SECURITY_ROTATE_MS,
            sec_u32_c2a,
            sec_32_c4a,
            sec_check4_d5b,
            sec_check32_d5f,
            slots_taken: vec![false; maxplayers],
            names_taken: Vec::new(),
            npc_count: 0,
            query_players: Vec::new(),
            query_player_ips: Vec::new(),
            query_rules: Vec::new(),
            rcon_password: String::new(),
            rcon_command_hook: None,
            query_flood_check_hook: None,
            query_flood_warned: false,
        }
    }

    /// Token server saat ini.
    pub fn token(&self) -> u32 {
        self.config.token
    }

    /// Cookie seed saat ini.
    pub fn cookie_seed(&self) -> u32 {
        self.cookies.seed
    }

    /// MTU size saat ini (`rakPeer+0xc01`).
    pub fn mtu(&self) -> u16 {
        self.config.mtu
    }

    /// Setter MTU (`0x806dd50` TERAMATI): gagal (`false`) bila
    /// server aktif (sudah bind); else clamp 512–576, simpan,
    /// `true`.
    pub fn set_mtu(&mut self, mtu: u16) -> bool {
        if self.socket.is_some() {
            return false;
        }
        self.config.mtu = mtu.clamp(512, 576);
        true
    }

    /// Limit reliability dari config.
    fn reliability_limits(&self) -> ReliabilityLimits {
        ReliabilityLimits {
            message_hole_limit: self.config.message_hole_limit,
            acks_limit: self.config.acks_limit,
            messages_limit: self.config.messages_limit,
        }
    }

    /// Akses ban list (untuk RCON `ban`/`unbanip`, loader `samp.ban`).
    pub fn banlist_mut(&mut self) -> &mut BanList {
        &mut self.banlist
    }

    /// Akses ban list (baca).
    pub fn banlist(&self) -> &BanList {
        &self.banlist
    }

    /// Jumlah record aktif.
    pub fn active_peers(&self) -> usize {
        self.records.active_count()
    }

    /// Jumlah entri pending-list (read-only, untuk observabilitas
    /// game layer crate 3 — INFERENSI: penulis pending-list
    /// `[rakPeer+0x3b9]` BELUM TERBUKTI).
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Seam pool nyata crate 3 — gantikan stand-in slot/nama/NPC crate 2.
    /// Game layer memanggil ketiganya setiap kali pool berubah, agar
    /// gate auth (`AuthEnv`) melihat pemain yang sudah login.
    /// (TERAMATI: slot/nama/NPC dicatat server asli; stand-in crate 2
    /// tidak mencatat nama — gap yang ditutup crate 3.)
    pub fn set_slot_taken(&mut self, id: u16, taken: bool) {
        if (id as usize) < self.slots_taken.len() {
            self.slots_taken[id as usize] = taken;
        }
    }

    /// Catat/hapus nama pemain yang diterima (gate nama-terpakai RPC 25/54).
    pub fn set_name_taken(&mut self, name: &[u8], taken: bool) {
        if taken {
            if !self.names_taken.iter().any(|n| n == name) {
                self.names_taken.push(name.to_vec());
            }
        } else {
            self.names_taken.retain(|n| n != name);
        }
    }

    /// Set jumlah NPC (gate `npcCount >= maxnpc` RPC 54).
    pub fn set_npc_count(&mut self, n: u16) {
        self.npc_count = n;
    }

    /// Mulai penutupan record dengan grace (Fase 5): record
    /// dipertahankan sampai antre resend kosong (paket penutup
    /// ter-ACK / retry habis) atau `deadline_ms` lewat, agar
    /// RPC 130 ter-frame benar-benar terkirim sebelum record
    /// dibebaskan. Tanpa paket ter-frame tertunda -> bebas segera.
    fn begin_closing(&mut self, slot: usize, deadline_ms: u64) {
        let Some(rs) = self.records.get(slot) else {
            return;
        };
        let addr = rs.addr();
        let has_framed_outbox = self.outbox.iter().any(|pkt| {
            pkt.addr == addr
                && matches!(
                    pkt.kind,
                    OutPacketKind::Framed { .. } | OutPacketKind::Datagram
                )
        });
        let has_resend = rs.reliability.resend_queue_len() > 0;
        if !has_framed_outbox && !has_resend {
            self.records.free(slot);
            return;
        }
        if let Some(rs) = self.records.get_mut(slot) {
            rs.closing_until_ms = Some(deadline_ms);
            rs.connect_mode = 2;
        }
    }

    /// Tutup record peer berdasarkan alamat (dipakai game layer saat
    /// kick game-side — crate 3). Fase 5: penutupan memakai grace
    /// [`Self::begin_closing`] agar RPC 130 ter-frame ter-flush
    /// sebelum record bebas.
    pub fn close_peer(&mut self, addr: SocketAddr) {
        let IpAddr::V4(ip) = addr.ip() else {
            return;
        };
        let Some(slot) = self.records.find_record(ip, addr.port(), true, true) else {
            return;
        };
        self.begin_closing(slot, u64::MAX);
    }

    /// Bind socket UDP (satu socket RakNet + query).
    pub fn bind(&mut self) -> io::Result<()> {
        let bind_ip = self.config.bind.unwrap_or(Ipv4Addr::new(0, 0, 0, 0));
        let addr = SocketAddr::new(IpAddr::V4(bind_ip), self.config.port);
        let socket = UdpSocket::bind(addr)?;
        self.config.port = socket.local_addr()?.port();
        self.socket = Some(socket);
        Ok(())
    }

    /// Apakah socket sudah di-bind.
    pub fn is_bound(&self) -> bool {
        self.socket.is_some()
    }

    /// Bangun `HandshakeConfig` dari config + materi security server.
    fn handshake_config(&self) -> HandshakeConfig {
        HandshakeConfig {
            token: self.config.token,
            server_ip: self.config.server_ip,
            server_port: self.config.port,
            max_peers: self.config.maxplayers as usize,
            password: self.config.password.clone().into_bytes(),
            security_on: self.config.security_on,
            rsa_keypair: self.config.rsa_keypair.clone(),
            gate_0x806e740: self.config.gate_0x806e740,
            maximum_incoming_connections: self.config.maximum_incoming_connections,
            max_npc: self.config.max_npc,
            npc_count: self.npc_count,
            sec_material_d85: self.sec_material_d85,
            sec_material_d99: self.sec_material_d99,
            sec_u32_c2a: self.sec_u32_c2a,
            sec_32_c4a: self.sec_32_c4a,
            sec_check4_d5b: self.sec_check4_d5b,
            sec_check32_d5f: self.sec_check32_d5f,
        }
    }

    /// Tangani satu datagram UDP yang tiba (entry point utama).
    ///
    /// Urutan (TERAMATI §5 + demux query `0x808eb30`):
    /// 1. Ban gate prolog → `{0x24, 0}` + return.
    /// 2. Query (`"SAMP..."`) → flood gate → `handle_query` / RCON.
    /// 3. De-obfuskasi → drop bila checksum salah.
    /// 4. Cabang `0x19` / `0x1d`/`0x1f`/`0x24` / `0x18` / generik.
    pub fn handle_datagram(&mut self, src: SocketAddr, data: &[u8], now_ms: u64) {
        if data.is_empty() {
            return;
        }
        let IpAddr::V4(src_ip) = src.ip() else {
            return; // Server ini IPv4 saja (seperti binary asli).
        };
        // 1. Ban gate prolog (TERAMATI): IsBanned -> {0x24,0} + return.
        if self.banlist.is_banned(&src_ip.to_string(), now_ms) {
            self.outbox.push(OutPacket::raw(src, vec![0x24, 0]));
            return;
        }
        // 2. Query demux SEBELUM de-obfuskasi (paket query tidak
        //    ter-obfuskasi — TERAMATI).
        if data.len() >= 4 && &data[0..4] == b"SAMP" {
            self.handle_query_datagram(src, src_ip, data, now_ms);
            return;
        }
        // 3. De-obfuskasi paket RakNet.
        let pb = port_byte(self.config.port);
        let Some(payload) = deobfuscate_wire(data, pb) else {
            return; // Checksum salah -> drop diam-diam.
        };
        self.handle_raknet_packet(src, src_ip, &payload, now_ms);
    }

    /// Jalur query (`0x80d31a0`): flood gate → `handle_query` / RCON.
    fn handle_query_datagram(&mut self, src: SocketAddr, src_ip: Ipv4Addr, data: &[u8], now_ms: u64) {
        if let Some(hook) = self.query_flood_check_hook.as_mut() {
            // Custom Query Flood Check: flood gate bawaan diganti
            // keputusan callback script (opcode byte 10; paket lebih
            // pendek dari header 11 byte opcode-nya 0, nanti ditolak
            // handle_query sebagai bentuk rusak).
            let opcode = data.get(10).copied().unwrap_or(0);
            match hook(opcode, src_ip) {
                QueryFloodDecision::Drop => return,
                QueryFloodDecision::Process => {}
                QueryFloodDecision::NoHandler => {
                    if !self.query_flood_warned {
                        self.query_flood_warned = true;
                        self.logs.push(
                            "Custom Query Flood Check: OnQueryFloodCheck tidak ada di script mana pun; semua query diproses tanpa perlindungan flood"
                                .to_string(),
                        );
                    }
                }
            }
        } else if !self.flood_gate.allow(now_ms as u32, src_ip) {
            return; // Flood gate block (TERAMATI, quirk IP-sama allow).
        }
        let info = QueryInfo {
            passworded: !self.config.password.is_empty(),
            player_count: self.query_players.len() as u16,
            max_players: self.config.maxplayers,
            npc_count: self.npc_count,
            hostname: self.config.hostname.clone(),
            gamemode: self.config.gamemode.clone(),
            language: self.config.language.clone(),
        };
        let ctx = QueryContext {
            info: &info,
            players: &self.query_players,
            rules: &self.query_rules,
        };
        match handle_query(data, &ctx) {
            QueryAction::Reply(bytes) => {
                self.outbox.push(OutPacket::raw_plain(src, bytes));
            }
            QueryAction::Rcon => {
                let ips = &self.query_player_ips;
                let players: Vec<RconPlayer> = self
                    .query_players
                    .iter()
                    .map(|p| RconPlayer {
                        id: p.id as u16,
                        name: p.name.clone(),
                        ping: p.ping,
                        // IP asli dari pool crate 3 (`query_player_ips`);
                        // tanpa entri → 0.0.0.0 (placeholder lama).
                        ip: ips
                            .iter()
                            .find(|(id, _)| *id == p.id as u16)
                            .map(|(_, ip)| *ip)
                            .unwrap_or(Ipv4Addr::new(0, 0, 0, 0)),
                    })
                    .collect();
                let outcome = self.handle_rcon_hooked(data, src_ip, &players);
                if let Some(line) = outcome.bad_attempt {
                    self.logs.push(line);
                }
                for reply in outcome.replies {
                    self.outbox.push(OutPacket::raw_plain(src, reply));
                }
            }
            QueryAction::NoReply => {}
        }
    }

    /// RCON dengan hook crate 5 (seam Fase 3.5): logika identik
    /// `handle_rcon` crate 1 (parse → cek password → dispatch), kecuali
    /// perintah yang password-nya lolos ditawarkan dulu ke
    /// `rcon_command_hook`; hook mengembalikan `Some(lines)` bila
    /// menanganinya, `None` untuk fallback `dispatch_rcon_command`.
    fn handle_rcon_hooked(
        &mut self,
        packet: &[u8],
        src_ip: Ipv4Addr,
        players: &[RconPlayer],
    ) -> RconOutcome {
        let Some(frame) = parse_rcon_frame(packet) else {
            return RconOutcome::none();
        };
        if !check_rcon_password(&frame, &self.rcon_password) {
            return RconOutcome {
                replies: vec![build_rcon_reply(&frame.header, INVALID_PASSWORD_MSG)],
                bad_attempt: Some(logfmt::bad_rcon_attempt(
                    logfmt::NO_PREFIX,
                    &src_ip.to_string(),
                )),
            };
        }
        let lines = if let Some(hook) = self.rcon_command_hook.as_mut() {
            match hook(&frame.command, players) {
                Some(lines) => lines,
                None => dispatch_rcon_command(&frame.command, players),
            }
        } else {
            dispatch_rcon_command(&frame.command, players)
        };
        let replies = lines
            .iter()
            .map(|l| build_rcon_reply(&frame.header, l))
            .collect();
        RconOutcome {
            replies,
            bad_attempt: None,
        }
    }

    /// Jalur paket RakNet ter-de-obfuskasi (TERAMATI, `0x8073280` §5).
    fn handle_raknet_packet(&mut self, src: SocketAddr, src_ip: Ipv4Addr, payload: &[u8], now_ms: u64) {
        let id = payload[0];
        // C->S mentah {0x19,0} tidak ada di aliran nyata Fase 5
        // (server yang mengirimnya sesudah cookie benar): abaikan.
        if id == 0x19 && payload.len() < 3 {
            return;
        }
        // Cabang disconnect 0x1d/0x1f/0x24 (len < 3), lalu jalur generik.
        if is_disconnect_packet(payload) {
            let cfg = self.handshake_config();
            let mut deps = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            handle_disconnect_packet(&mut deps, src, payload);
            let mut deps2 = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            close_for_disconnect(&mut deps2, src);
            return;
        }
        // Cabang cookie 0x18 (len == 3).
        if id == 0x18 && payload.len() == 3 {
            let cfg = self.handshake_config();
            let mut deps = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            handle_cookie_request(&mut deps, src, payload, now_ms);
            return;
        }
        // Jalur generik.
        match self.records.find_record(src_ip, src.port(), true, true) {
            None => self.handle_unknown_sender(src, src_ip, payload, now_ms),
            Some(slot) => self.handle_known_sender(src, slot, payload, now_ms),
        }
    }

    /// Jalur generik, pengirim tak dikenal (TERAMATI §5.4).
    fn handle_unknown_sender(&mut self, src: SocketAddr, src_ip: Ipv4Addr, payload: &[u8], now_ms: u64) {
        let id = payload[0];
        let len = payload.len();
        // len > 512 -> AddToBanList 10000 ms.
        if len > 0x200 {
            self.banlist
                .add(&src_ip.to_string(), 10_000, now_ms);
            return;
        }
        // 0x07/0x08 len == 5 -> challenge-response.
        if (id == 0x07 || id == 0x08) && len == 5 {
            let cfg = self.handshake_config();
            let mut deps = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            handle_challenge(&mut deps, src, payload);
            return;
        }
        // Selain 0x27 (5..=404) / 0x37 (2..=401) -> drop diam-diam.
        let is_27 = id == 0x27 && (5..=404).contains(&len);
        let is_37 = id == 0x37 && (2..=401).contains(&len);
        if !is_27 && !is_37 {
            return;
        }
        // Enqueue paket mentah ke SPSC.
        self.game_queue.push((src, payload.to_vec()));
    }

    /// Antre datagram ACK reliability record ke outbox (Fase 5).
    /// Dipanggil SEBELUM dispatch agar paket yang menutup koneksi
    /// (mis. serial salah) tetap ter-ACK seperti capture.
    fn push_ack_datagrams(&mut self, slot: usize, addr: SocketAddr) {
        let acks = match self.records.get_mut(slot) {
            Some(rs) => rs.reliability.take_ack_datagrams(),
            None => return,
        };
        for ack in acks {
            self.outbox.push(OutPacket::datagram(addr, ack));
        }
    }

    /// Jalur generik, pengirim dikenal (Fase 5, framing fork §4a).
    ///
    /// - Record closing: datagram diproses hanya untuk ACK/resend;
    ///   paket internal diabaikan.
    /// - State 7: datagram `len>7 && len%8==0` menyalakan TEA lalu
    ///   diproses terenkripsi; datagram lain (ACK polos) diproses
    ///   polos agar ACK kunci tidak hilang.
    /// - Hasil reliability: Drop -> diam; Ban -> log + ban +
    ///   disconnect game + bebas record; NoPacket/AckOnly -> ACK
    ///   diantre; Packets -> ACK diantre dulu, lalu tiap paket:
    ///   envelope RPC `0x14` di-unwrap (25/54 -> auth gate, lain
    ///   -> game_queue `[rpc_id]+payload`), paket internal lain
    ///   -> `dispatch_known_packet`.
    fn handle_known_sender(&mut self, src: SocketAddr, slot: usize, payload: &[u8], now_ms: u64) {
        let (mode, closing) = match self.records.get(slot) {
            Some(rs) => (rs.connect_mode, rs.closing_until_ms.is_some()),
            None => return,
        };
        if mode == 7 && payload.len() > 7 && payload.len().is_multiple_of(8) {
            let cfg = self.handshake_config();
            let mut deps = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            set_encryption_on(&mut deps, slot);
        }
        let limits = self.reliability_limits();
        let result = {
            let rs = self.records.get_mut(slot).unwrap();
            rs.reliability.set_limits(limits);
            let tea = rs.tea.clone();
            rs.reliability.process_datagram(payload, now_ms, &tea)
        };
        let packets = match result {
            ProcessResult::Drop => return,
            ProcessResult::Ban(trigger) => {
                let ip = self
                    .records
                    .get(slot)
                    .map(|rs| rs.ip.to_string())
                    .unwrap_or_default();
                self.logs.push(trigger.log_line(&ip));
                self.banlist.add(&ip, RELIABILITY_BAN_MS, now_ms);
                self.game_queue.push((src, vec![0x1d]));
                self.records.free(slot);
                return;
            }
            ProcessResult::NoPacket => {
                self.push_ack_datagrams(slot, src);
                if let Some(rs) = self.records.get_mut(slot) {
                    rs.last_activity_ms = now_ms;
                }
                return;
            }
            ProcessResult::AckOnly => {
                self.push_ack_datagrams(slot, src);
                if let Some(rs) = self.records.get_mut(slot) {
                    rs.last_activity_ms = now_ms;
                }
                return;
            }
            ProcessResult::Packets(packets) => packets,
        };
        self.push_ack_datagrams(slot, src);
        if let Some(rs) = self.records.get_mut(slot) {
            rs.last_activity_ms = now_ms;
        }
        if closing {
            return;
        }
        for (data, bit_length) in &packets {
            if data.is_empty() {
                continue;
            }
            if self.records.get(slot).is_none() {
                return;
            }
            if data[0] == samp_server_protocol::rpc::RPC_PACKET_ID {
                let Some((rpc_id, rpc_payload, _bits)) = decode_rpc_wire(data, *bit_length)
                else {
                    continue;
                };
                let mode_now = self.records.get(slot).map(|rs| rs.connect_mode);
                if mode_now == Some(6) {
                    // RPC sebelum serial tervalidasi = pelanggaran
                    // protokol state 6 (ban 10000 ms).
                    let ip = self
                        .records
                        .get(slot)
                        .map(|rs| rs.ip.to_string())
                        .unwrap_or_default();
                    self.records.free(slot);
                    self.banlist.add(&ip, 10_000, now_ms);
                    return;
                }
                if mode_now == Some(7) {
                    continue;
                }
                let mut game_packet = Vec::with_capacity(1 + rpc_payload.len());
                game_packet.push(rpc_id);
                game_packet.extend_from_slice(&rpc_payload);
                if rpc_id == 25 || rpc_id == 54 {
                    self.handle_rpc_connect(src, slot, &game_packet, now_ms);
                } else {
                    self.game_queue.push((src, game_packet));
                }
                continue;
            }
            let cfg = self.handshake_config();
            let mut deps = HandshakeDeps {
                records: &mut self.records,
                pending: &mut self.pending,
                banlist: &mut self.banlist,
                cookies: &mut self.cookies,
                rate_limiter: &mut self.rate_limiter,
                full_tracker: &mut self.full_tracker,
                outbox: &mut self.outbox,
                game_queue: &mut self.game_queue,
                logs: &mut self.logs,
                rng: &mut self.rng,
                cfg: &cfg,
            };
            dispatch_known_packet(&mut deps, slot, data, now_ms);
        }
    }

    /// Auth RPC 25 (player) / 54 (NPC) dari pengirim dikenal.
    fn handle_rpc_connect(&mut self, src: SocketAddr, slot: usize, payload: &[u8], now_ms: u64) {
        let IpAddr::V4(src_ip) = src.ip() else {
            return;
        };
        let mut player_id_6 = [0u8; 6];
        player_id_6[0..4].copy_from_slice(&src_ip.octets());
        player_id_6[4..6].copy_from_slice(&src.port().to_le_bytes());
        let sender_ip_str = src_ip.to_string();
        let sender_addr_str = src.to_string();
        let token = self.config.token;
        let outcome = if payload[0] == 25 {
            let Some(pc) = crate::auth::decode_player_connect(&payload[1..]) else {
                return;
            };
            authenticate_player(&pc, self, token, &player_id_6, &sender_ip_str, &sender_addr_str)
        } else {
            let Some(npc) = crate::auth::decode_npc_connect(&payload[1..]) else {
                return;
            };
            let unassigned = player_id_6 == [0xFF; 6];
            authenticate_npc(
                &npc,
                self,
                token,
                &player_id_6,
                &sender_ip_str,
                &sender_addr_str,
                unassigned,
            )
        };
        match outcome {
            AuthOutcome::Success => {
                if let Some(rs) = self.records.get_mut(slot) {
                    rs.logon = true;
                }
                // Game layer membuat player (OnPlayerConnect — crate 4).
                self.game_queue.push((src, payload.to_vec()));
                // Tandai slot + nama sebagai terpakai (stand-in pool).
                if let Some(index) = self.player_index(&player_id_6) {
                    if (index as usize) < self.slots_taken.len() {
                        self.slots_taken[index as usize] = true;
                    }
                }
                let _ = slot;
            }
            AuthOutcome::KickWithoutRpc { log } => {
                if let Some(line) = log {
                    self.logs.push(line);
                }
                let cfg = self.handshake_config();
                let mut deps = HandshakeDeps {
                    records: &mut self.records,
                    pending: &mut self.pending,
                    banlist: &mut self.banlist,
                    cookies: &mut self.cookies,
                    rate_limiter: &mut self.rate_limiter,
                    full_tracker: &mut self.full_tracker,
                    outbox: &mut self.outbox,
                    game_queue: &mut self.game_queue,
                    logs: &mut self.logs,
                    rng: &mut self.rng,
                    cfg: &cfg,
                };
                close_connection(&mut deps, slot);
            }
            AuthOutcome::Reject {
                payload: rpc130,
                reliability,
                log,
                ..
            } => {
                if let Some(line) = log {
                    self.logs.push(line);
                }
                // RPC 130 dalam envelope wire Fase 5
                // (`[0x14][130][comp bitlen][reason]`), lalu
                // penutupan dengan grace agar ter-flush + ter-ACK.
                let data = samp_server_protocol::rpc::encode_rpc_wire(130, &rpc130);
                self.outbox
                    .push(OutPacket::reliable(src, data, reliability));
                self.begin_closing(slot, now_ms.wrapping_add(10_000));
            }
        }
    }

    /// Game layer menerima paket `{0x18}` dari SPSC dan memanggil
    /// Connect (`0x806fb70`) → `AddToPendingList 0x806fa90`, satu-
    /// satunya penulis entri pending-list (TERAMATI Fase 4a; call
    /// site game-layer persis BELUM ditelusuri — alur INFERENSI).
    /// Entri hanya dibuat di sini; state 4 ditulis branch `0x19`
    /// saat entri cocok PlayerID.
    ///
    /// `expiry_secs` dipertahankan untuk kompatibilitas API crate 3:
    /// expiry entri = `expiry_secs` (binary: expiry = now detik;
    /// caller crate 3 mengirim nilai expiry-nya sendiri).
    pub fn game_layer_accepted_connection(
        &mut self,
        addr: SocketAddr,
        blob: Vec<u8>,
        expiry_secs: u64,
    ) {
        let IpAddr::V4(ip) = addr.ip() else {
            return;
        };
        let mut player_id = [0u8; 6];
        player_id[0..4].copy_from_slice(&ip.octets());
        player_id[4..6].copy_from_slice(&addr.port().to_le_bytes());
        self.pending.connect(player_id, &blob, expiry_secs);
    }

    /// Satu langkah berkala (`RakPeer::Update` sebagian, TERAMATI §7.8):
    /// - reseed cookie tiap `connseedtime`,
    /// - keep-alive `0x17` tiap 5 dtk (state 8),
    /// - timeout: state 1/2 & `(now-[rs+0x738])>20000` → CloseConnection;
    ///   state 8 & `[rs+0xc68]==0` & `(now-[rs+0x84d])>30000` → kick
    ///   `"Kicking %s because they didn't logon to the game."`.
    pub fn step(&mut self, now_ms: u64) {
        // Reseed cookie.
        if self
            .cookies
            .maybe_reseed(now_ms, self.rng.next_u32())
        {
            // Seed baru sudah di-set di dalam maybe_reseed.
        }
        // Rotasi serverRandom20 security-on tiap 5000 ms (0x806e900):
        // d99 <- d85, d85 <- acak baru.
        if now_ms >= self.sec_next_rotate_ms {
            self.sec_material_d99 = self.sec_material_d85;
            self.rng.fill_bytes(&mut self.sec_material_d85);
            self.sec_next_rotate_ms = now_ms.wrapping_add(SECURITY_ROTATE_MS);
        }
        // Pending-list kedaluwarsa (Update 0x80747f0). Fase 5:
        // retry `{0x18,...}` dimatikan (blob kini 1 byte; aliran
        // nyata tidak memakai retry pending). Kedaluwarsa flag==1
        // hanya meng-enqueue `{0x1d}` bila peer tidak pernah
        // diterima (record absen, atau mode 6 belum tervalidasi).
        let now_secs = now_ms / 1000;
        for action in self.pending.update(now_secs) {
            match action {
                PendingAction::Resend { .. } => {}
                PendingAction::Expired {
                    player_id,
                    flag_0x112,
                } => {
                    if flag_0x112 {
                        let ip = Ipv4Addr::new(
                            player_id[0],
                            player_id[1],
                            player_id[2],
                            player_id[3],
                        );
                        let port = u16::from_le_bytes([player_id[4], player_id[5]]);
                        let never_accepted = match self
                            .records
                            .find_record(ip, port, true, true)
                            .and_then(|slot| self.records.get(slot))
                        {
                            None => true,
                            Some(rs) => rs.connect_mode == 6 && !rs.auth_validated,
                        };
                        if never_accepted {
                            let addr = SocketAddr::new(IpAddr::V4(ip), port);
                            self.game_queue.push((addr, vec![0x1d]));
                        }
                    }
                }
            }
        }
        // Fase 5: ACK + resend reliability per record, dan
        // pembebasan record closing yang antre resend-nya habis
        // atau tenggat grace-nya lewat.
        let mut closing_done: Vec<usize> = Vec::new();
        let active_slots: Vec<usize> = self
            .records
            .iter_active()
            .map(|(slot, _)| slot)
            .collect();
        for slot in active_slots {
            let addr = match self.records.get(slot) {
                Some(rs) => rs.addr(),
                None => continue,
            };
            self.push_ack_datagrams(slot, addr);
            let resends = match self.records.get_mut(slot) {
                Some(rs) => rs.reliability.poll_resends(now_ms),
                None => continue,
            };
            for datagram in resends {
                self.outbox.push(OutPacket::datagram(addr, datagram));
            }
            if let Some(rs) = self.records.get(slot) {
                if let Some(deadline) = rs.closing_until_ms {
                    let framed_pending = self.outbox.iter().any(|pkt| {
                        pkt.addr == addr
                            && matches!(
                                pkt.kind,
                                OutPacketKind::Framed { .. } | OutPacketKind::Datagram
                            )
                    });
                    let resend_empty = rs.reliability.resend_queue_len() == 0;
                    if (resend_empty && !framed_pending) || now_ms > deadline {
                        closing_done.push(slot);
                    }
                }
            }
        }
        for slot in closing_done {
            self.records.free(slot);
        }
        // Kumpulkan aksi agar tidak pinjam self sambil mutasi records.
        // Tuple timeout: (slot, log, enqueue_timeout_disconnect).
        let mut keepalive: Vec<SocketAddr> = Vec::new();
        let mut timeouts: Vec<(usize, String, bool)> = Vec::new();
        for (slot, rs) in self.records.iter_active() {
            if rs.closing_until_ms.is_some() {
                continue;
            }
            if rs.connect_mode == 8 {
                if now_ms.wrapping_sub(rs.last_keepalive_ms) >= 5000 {
                    keepalive.push(rs.addr());
                }
                if !rs.logon && now_ms.wrapping_sub(rs.connected_at_ms) > 30_000 {
                    timeouts.push((
                        slot,
                        format!(
                            "Kicking {} because they didn't logon to the game.",
                            rs.ip
                        ),
                        false,
                    ));
                } else if rs.logon
                    && self.config.player_timeout_ms > 0
                    && now_ms.wrapping_sub(rs.last_activity_ms)
                        > self.config.player_timeout_ms
                {
                    // playertimeout (Fase 5b): peer logon yang berhenti
                    // mengirim datagram (client background/quit tanpa
                    // paket disconnect) = connection-lost. Tanpa ini
                    // slot + nama menggantung selamanya dan reconnect
                    // nama sama ditolak "Unacceptable NickName".
                    timeouts.push((slot, String::new(), true));
                }
            } else if (rs.connect_mode == 1
                || rs.connect_mode == 2
                || rs.connect_mode == 6
                || rs.connect_mode == 7)
                && now_ms.wrapping_sub(rs.last_activity_ms) > 20_000
            {
                timeouts.push((slot, String::new(), false));
            }
        }
        for addr in keepalive {
            if let Some(slot) = self
                .records
                .find_record(
                    match addr.ip() {
                        IpAddr::V4(v4) => v4,
                        _ => continue,
                    },
                    addr.port(),
                    true,
                    true,
                )
            {
                if let Some(rs) = self.records.get_mut(slot) {
                    rs.last_keepalive_ms = now_ms;
                }
                self.outbox
                    .push(OutPacket::reliable(addr, vec![0x17], 8));
            }
        }
        // Timeout: tutup dari slot tertinggi dulu agar indeks stabil.
        timeouts.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (slot, log, enqueue_timeout_disconnect) in timeouts {
            if !log.is_empty() {
                self.logs.push(log);
            }
            if enqueue_timeout_disconnect {
                if let Some(rs) = self.records.get(slot) {
                    let addr = rs.addr();
                    self.game_queue.push((addr, vec![0x1f]));
                }
            }
            self.records.free(slot);
        }
    }

    /// Flush outbox menjadi datagram wire (Fase 5): paket
    /// `Framed` di-frame reliability per record (messageNumber,
    /// ordering, split, antre resend), datagram di-TEA-encrypt
    /// bila enkripsi peer nyala; `Raw`/`RawPlain` verbatim
    /// (balasan server tidak ter-obfuskasi — TERAMATI). Paket
    /// `Framed` ke alamat tanpa record dibuang. Mengembalikan
    /// `(alamat, byte wire)` siap `send_to`.
    pub fn flush_outbox(&mut self, now_ms: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let outbox = std::mem::take(&mut self.outbox);
        let mut wire: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for packet in outbox {
            match packet.kind {
                OutPacketKind::Raw | OutPacketKind::RawPlain => {
                    wire.push((packet.addr, packet.data));
                }
                OutPacketKind::Datagram => {
                    let data = self.encrypt_if_needed(packet.addr, packet.data);
                    wire.push((packet.addr, data));
                }
                OutPacketKind::Framed {
                    reliability,
                    ordering_channel,
                } => {
                    let IpAddr::V4(ip) = packet.addr.ip() else {
                        continue;
                    };
                    let Some(slot) =
                        self.records.find_record(ip, packet.addr.port(), true, true)
                    else {
                        continue;
                    };
                    let mtu = self.config.mtu;
                    let datagrams = match self.records.get_mut(slot) {
                        Some(rs) => rs.reliability.queue_outgoing(
                            &packet.data,
                            (packet.data.len() as u32) * 8,
                            reliability,
                            ordering_channel,
                            now_ms,
                            mtu,
                            rs.tea.is_encryption_on(),
                        ),
                        None => continue,
                    };
                    for datagram in datagrams {
                        let data = self.encrypt_if_needed(packet.addr, datagram);
                        wire.push((packet.addr, data));
                    }
                }
            }
        }
        wire
    }

    /// TEA-encrypt datagram bila peer tujuan menyalakan enkripsi.
    fn encrypt_if_needed(&mut self, addr: SocketAddr, data: Vec<u8>) -> Vec<u8> {
        let IpAddr::V4(ip) = addr.ip() else {
            return data;
        };
        let Some(slot) = self.records.find_record(ip, addr.port(), true, true) else {
            return data;
        };
        let tea = match self.records.get(slot) {
            Some(rs) if rs.tea.is_encryption_on() => rs.tea.clone(),
            _ => return data,
        };
        tea.encrypt(&data, &mut self.rng)
    }

    /// Terima datagram dari socket (non-blocking, maks 64 per poll),
    /// proses, `step(now_ms)`, lalu flush outbox ter-frame.
    /// Tanpa socket (`bind()` belum dipanggil) → hanya `step()`
    /// (outbox tetap bisa di-flush manual via `flush_outbox`).
    pub fn poll(&mut self, now_ms: u64) -> io::Result<()> {
        if self.socket.is_some() {
            let mut buf = [0u8; 2048];
            for _ in 0..64 {
                let next = {
                    let socket = self.socket.as_ref().unwrap();
                    socket.recv_from(&mut buf)?
                };
                let Some((n, src)) = next else {
                    break;
                };
                let data = buf[..n].to_vec();
                self.handle_datagram(src, &data, now_ms);
            }
            self.step(now_ms);
            let wire = self.flush_outbox(now_ms);
            if let Some(socket) = self.socket.as_ref() {
                for (addr, data) in &wire {
                    let _ = socket.send_to(data, *addr);
                }
            }
        } else {
            self.step(now_ms);
        }
        Ok(())
    }
}

impl AuthEnv for RakNetServer {
    fn is_slot_taken(&self, index: u16) -> bool {
        self.slots_taken
            .get(index as usize)
            .copied()
            .unwrap_or(false)
    }

    fn player_index(&self, player_id_6bytes: &[u8; 6]) -> Option<u16> {
        // Index = slot record yang cocok (stand-in pool crate 3).
        let ip = Ipv4Addr::new(
            player_id_6bytes[0],
            player_id_6bytes[1],
            player_id_6bytes[2],
            player_id_6bytes[3],
        );
        let port = u16::from_le_bytes([player_id_6bytes[4], player_id_6bytes[5]]);
        self.records
            .find_record(ip, port, true, true)
            .map(|slot| slot as u16)
    }

    fn peer_check_0x104(&self, player_id_6bytes: &[u8; 6]) -> bool {
        // NAMA NETRAL WAJIB — true bila ada remote-system AKTIF.
        let ip = Ipv4Addr::new(
            player_id_6bytes[0],
            player_id_6bytes[1],
            player_id_6bytes[2],
            player_id_6bytes[3],
        );
        let port = u16::from_le_bytes([player_id_6bytes[4], player_id_6bytes[5]]);
        match self.records.find_record(ip, port, false, true) {
            Some(slot) => self
                .records
                .get(slot)
                .map(|rs| rs.active)
                .unwrap_or(false),
            None => false,
        }
    }

    fn is_name_taken(&self, name: &[u8]) -> bool {
        self.names_taken.iter().any(|n| n == name)
    }

    fn npc_count(&self) -> u16 {
        self.npc_count
    }

    fn max_npc(&self) -> u16 {
        self.config.max_npc
    }

    fn auth_type_of(&self, player_id_6bytes: &[u8; 6]) -> Option<u8> {
        let ip = Ipv4Addr::new(
            player_id_6bytes[0],
            player_id_6bytes[1],
            player_id_6bytes[2],
            player_id_6bytes[3],
        );
        let port = u16::from_le_bytes([player_id_6bytes[4], player_id_6bytes[5]]);
        self.records
            .find_record(ip, port, true, true)
            .and_then(|slot| self.records.get(slot))
            .map(|rs| rs.auth_type)
    }
}

/// Alias nama yang dipakai `crates-plan.md` §2 (`Server`).
pub type Server = RakNetServer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfuscate::obfuscate_wire;
    use samp_server_protocol::rpc::PlayerConnect;

    fn test_server() -> RakNetServer {
        let cfg = NetConfig {
            rng_seed: 0xC0FFEE,
            token: 0x1234 ^ 4062,
            cookie_seed: 0x1234_5678,
            port: 7777,
            ..Default::default()
        };
        RakNetServer::new(cfg)
    }

    fn src() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50000)
    }

    /// Kirim paket RakNet (di-obfuskasi seperti client) ke server.
    fn send_raknet(server: &mut RakNetServer, src: SocketAddr, plain: &[u8], now: u64) {
        let wire = obfuscate_wire(plain, port_byte(7777));
        server.handle_datagram(src, &wire, now);
    }

    /// Kirim satu paket internal ter-frame fork §4a (Fase 5).
    #[allow(clippy::too_many_arguments)]
    fn send_framed(
        server: &mut RakNetServer,
        src: SocketAddr,
        mn: u16,
        reliability: u8,
        channel: u8,
        oidx: u16,
        packet: &[u8],
        now: u64,
    ) {
        let dg = crate::reliability::build_datagram(mn, reliability, channel, oidx, packet);
        send_raknet(server, src, &dg, now);
    }

    /// Kirim satu RPC dalam envelope wire `[0x14]...` rel8.
    fn send_rpc(
        server: &mut RakNetServer,
        src: SocketAddr,
        mn: u16,
        rpc_id: u8,
        payload: &[u8],
        now: u64,
    ) {
        let wire = samp_server_protocol::rpc::encode_rpc_wire(rpc_id, payload);
        send_framed(server, src, mn, 8, 0, 0, &wire, now);
    }

    /// Cookie -> password -> serial valid; kembalikan mn client
    /// berikutnya. Record berakhir mode 8.
    fn connect_to_state8(server: &mut RakNetServer, src: SocketAddr, now: u64) -> u16 {
        send_raknet(server, src, &[0x18, 0x6E, 0x3F], now);
        server.outbox.clear();
        server.game_queue.clear();
        send_framed(server, src, 0, 8, 0, 0, &[0x0b], now);
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), src.port(), true, true)
            .unwrap();
        let index = server.records.get(slot).unwrap().auth_index.unwrap();
        let mut serial_packet = vec![0x0cu8, 40];
        serial_packet.extend_from_slice(crate::authtable::auth_serial(index));
        send_framed(server, src, 1, 8, 0, 0, &serial_packet, now);
        assert_eq!(server.records.get(slot).unwrap().connect_mode, 8);
        server.outbox.clear();
        server.game_queue.clear();
        2
    }

    /// Paket internal `Framed` pertama di outbox dengan byte awal `id`.
    fn framed_out(server: &RakNetServer, id: u8) -> Option<&OutPacket> {
        server.outbox.iter().find(|pkt| {
            matches!(pkt.kind, OutPacketKind::Framed { .. })
                && pkt.data.first() == Some(&id)
        })
    }

    #[test]
    fn full_handshake_security_off_to_rpc25_success() {
        let mut server = test_server();
        // 1. Challenge 0x07 -> 0x27 5 byte.
        let mut p07 = vec![0x07u8];
        p07.extend_from_slice(&0x11223344u32.to_le_bytes());
        send_raknet(&mut server, src(), &p07, 1000);
        assert_eq!(server.outbox.len(), 1);
        assert_eq!(server.outbox[0].data.len(), 5);
        assert_eq!(server.outbox[0].data[0], 0x27);
        server.outbox.clear();
        // 2. Cookie benar C-01 -> {0x19,0} + enqueue {0x18}.
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        assert_eq!(server.outbox.len(), 1);
        assert_eq!(server.outbox[0].data, vec![0x19, 0]);
        assert_eq!(server.game_queue.len(), 1);
        assert_eq!(server.game_queue[0].1, vec![0x18]);
        assert_eq!(server.active_peers(), 1);
        server.outbox.clear();
        server.game_queue.clear();
        // 3. Entri pending dibuat game layer; C->S {0x19} mentah
        // diabaikan (Fase 5: tidak ada challenge 0x0b S->C).
        server.game_layer_accepted_connection(src(), vec![0x18], 9999);
        send_raknet(&mut server, src(), &[0x19], 1000);
        assert!(server.outbox.is_empty());
        assert_eq!(server.pending_len(), 1);
        // 4. Framed [0x0b] password kosong -> ACK + kunci [0x0c].
        send_framed(&mut server, src(), 0, 8, 0, 0, &[0x0b], 1000);
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), 50000, true, true)
            .unwrap();
        let index = server.records.get(slot).unwrap().auth_index.unwrap();
        let key_packet = framed_out(&server, 0x0c).unwrap().data.clone();
        assert_eq!(key_packet, crate::authtable::auth_key_packet(index));
        assert!(server
            .outbox
            .iter()
            .any(|pkt| pkt.kind == OutPacketKind::Datagram));
        server.outbox.clear();
        // 5. Framed serial [0x0c] benar -> ACK + [0x22] + game 0x22.
        let mut serial_packet = vec![0x0cu8, 40];
        serial_packet.extend_from_slice(crate::authtable::auth_serial(index));
        send_framed(&mut server, src(), 1, 8, 0, 0, &serial_packet, 1000);
        let p22 = framed_out(&server, 0x22).unwrap().data.clone();
        assert_eq!(p22.len(), 13);
        assert_eq!(&p22[1..5], &[127, 0, 0, 1]);
        assert_eq!(&p22[5..7], &50000u16.to_le_bytes());
        assert_eq!(server.records.get(slot).unwrap().connect_mode, 8);
        assert_eq!(server.game_queue.len(), 1);
        assert_eq!(server.game_queue[0].1, p22);
        server.outbox.clear();
        server.game_queue.clear();
        // 6. [0x1e] no-op, [0x29] diteruskan ke game.
        send_framed(&mut server, src(), 2, 8, 0, 0, &[0x1e], 1000);
        send_framed(&mut server, src(), 3, 8, 0, 0, &[0x29, 0xAA], 1000);
        assert_eq!(server.game_queue.len(), 1);
        assert_eq!(server.game_queue[0].1, vec![0x29, 0xAA]);
        server.outbox.clear();
        server.game_queue.clear();
        // 7. RPC 25 envelope valid -> Success -> game_queue [25]+payload.
        let pc = PlayerConnect {
            version: 4062,
            modded: 1,
            name: b"Farhan".to_vec(),
            challenge_response: 0x1234,
            key: b"3E9".to_vec(),
            version_string: b"0.3.DL".to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        };
        let mut bs = samp_server_protocol::BitStream::new();
        pc.encode(&mut bs);
        send_rpc(&mut server, src(), 4, 25, bs.as_bytes(), 1000);
        assert_eq!(server.game_queue.len(), 1);
        let mut expected = vec![25u8];
        expected.extend_from_slice(bs.as_bytes());
        assert_eq!(server.game_queue[0].1, expected);
        // Tidak ada reject ter-frame; hanya ACK datagram.
        assert!(framed_out(&server, samp_server_protocol::rpc::RPC_PACKET_ID).is_none());
        assert!(server.records.get(slot).unwrap().logon);
        // 8. Flush menghasilkan datagram ACK yang bisa diparse client.
        let wire = server.flush_outbox(1000);
        assert!(!wire.is_empty());
        let mut client = crate::reliability::ReliabilityState::default();
        let mut saw_ack = false;
        for (_, datagram) in &wire {
            if matches!(
                client.process_datagram(
                    datagram,
                    1000,
                    &crate::tea::TeaState::new()
                ),
                crate::reliability::ProcessResult::AckOnly
            ) {
                saw_ack = true;
            }
        }
        assert!(saw_ack);
    }

    #[test]
    fn rpc25_rejected_reason1_sends_rpc130_envelope_and_closing_grace() {
        let mut server = test_server();
        let next_mn = connect_to_state8(&mut server, src(), 1000);
        // RPC 25 challenge salah -> reason 1 envelope RPC130 rel6 (TERAMATI W7-5a).
        let pc = PlayerConnect {
            version: 4062,
            modded: 1,
            name: b"Farhan".to_vec(),
            challenge_response: 0x9999,
            key: b"3E9".to_vec(),
            version_string: b"0.3.DL".to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        };
        let mut bs = samp_server_protocol::BitStream::new();
        pc.encode(&mut bs);
        send_rpc(&mut server, src(), next_mn, 25, bs.as_bytes(), 1000);
        let reject = framed_out(&server, samp_server_protocol::rpc::RPC_PACKET_ID)
            .unwrap()
            .clone();
        assert_eq!(reject.reliability, Some(6));
        let (rpc_id, payload, _bits) = samp_server_protocol::rpc::decode_rpc_wire(
            &reject.data,
            (reject.data.len() as u32) * 8,
        )
        .unwrap();
        assert_eq!(rpc_id, 130);
        assert_eq!(payload, vec![1]);
        // Grace: record masih hidup sebelum ACK/flush selesai.
        assert_eq!(server.active_peers(), 1);
        let wire = server.flush_outbox(1000);
        assert!(wire.len() >= 2); // ACK RPC25 + datagram RPC130
        // Client ACK semua mn server (0=kunci,1=0x22,2=RPC130).
        let ack = crate::reliability::build_ack_datagram(&[(0, 2)]);
        send_raknet(&mut server, src(), &ack, 1100);
        server.step(1100);
        assert_eq!(server.active_peers(), 0);
    }

    #[test]
    fn banned_ip_gets_0x24_without_record_or_rpc() {
        let mut server = test_server();
        // AddToBanList menolak 127.0.0.1 (TERAMATI) — pakai IP lain.
        let banned = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 40000);
        server
            .banlist_mut()
            .add("10.0.0.9", 60_000, 1000);
        // Paket query dari IP ter-ban tetap dijawab (ban gate ada di
        // 0x8073280, query ditangani 0x80d31a0 SEBELUM itu — TERAMATI);
        // yang diuji di sini: paket RakNet -> {0x24,0}.
        let mut p07 = vec![0x07u8];
        p07.extend_from_slice(&1u32.to_le_bytes());
        send_raknet(&mut server, banned, &p07, 1000);
        assert_eq!(server.outbox.len(), 1);
        assert_eq!(server.outbox[0].data, vec![0x24, 0]);
        assert_eq!(server.active_peers(), 0);
        assert!(server.game_queue.is_empty());
    }

    #[test]
    fn unknown_sender_oversize_packet_bans_10s() {
        let mut server = test_server();
        // AddToBanList menolak 127.0.0.1 (TERAMATI) — pakai IP lain.
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 40000);
        let big2 = vec![0x99u8; 513];
        send_raknet(&mut server, other, &big2, 1000);
        assert!(server.banlist.is_banned_readonly("10.0.0.9", 1000));
        assert!(!server.banlist.is_banned_readonly("10.0.0.9", 1000 + 10_001));
    }

    #[test]
    fn query_demux_before_deobfuscation() {
        // Paket query "SAMP..." TIDAK ter-obfuskasi — dikirim mentah.
        let mut server = test_server();
        let mut packet = b"SAMP".to_vec();
        packet.extend_from_slice(&[127, 0, 0, 1]);
        packet.extend_from_slice(&7777u16.to_le_bytes());
        packet.push(b'i');
        assert_eq!(packet.len(), 11);
        server.handle_datagram(src(), &packet, 1000);
        assert_eq!(server.outbox.len(), 1);
        assert_eq!(&server.outbox[0].data[0..4], b"SAMP");
        // Paket RakNet dengan checksum salah -> drop.
        server.outbox.clear();
        let mut bad = obfuscate_wire(&[0x07, 0, 0, 0, 1], port_byte(7777));
        bad[0] ^= 0xFF;
        server.handle_datagram(src(), &bad, 1000);
        assert!(server.outbox.is_empty());
    }

    #[test]
    fn query_flood_check_hook_replaces_builtin_gate() {
        // Custom Query Flood Check (Fase 8): hook terpasang = flood
        // gate bawaan nonaktif, keputusan callback per query.
        let mut packet = b"SAMP".to_vec();
        packet.extend_from_slice(&[127, 0, 0, 1]);
        packet.extend_from_slice(&7777u16.to_le_bytes());
        packet.push(b'i');

        // Drop: tidak ada reply, walau query pertama (gate bawaan
        // pasti mengizinkan yang pertama).
        let mut server = test_server();
        server.query_flood_check_hook = Some(Box::new(|opcode, ip| {
            assert_eq!(opcode, b'i');
            assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 1));
            QueryFloodDecision::Drop
        }));
        server.handle_datagram(src(), &packet, 1000);
        assert!(server.outbox.is_empty());

        // Process: dua query beruntun di ms yang sama dari IP beda
        // dua-duanya dijawab (gate bawaan 24ms global akan memblok
        // yang kedua).
        let mut server = test_server();
        server.query_flood_check_hook = Some(Box::new(|_, _| QueryFloodDecision::Process));
        server.handle_datagram(src(), &packet, 1000);
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 40000);
        server.handle_datagram(other, &packet, 1000);
        assert_eq!(server.outbox.len(), 2);

        // NoHandler: semua diproses + peringatan log tepat sekali.
        let mut server = test_server();
        server.query_flood_check_hook = Some(Box::new(|_, _| QueryFloodDecision::NoHandler));
        server.handle_datagram(src(), &packet, 1000);
        server.handle_datagram(other, &packet, 1000);
        assert_eq!(server.outbox.len(), 2);
        assert_eq!(
            server
                .logs
                .iter()
                .filter(|l| l.contains("OnQueryFloodCheck"))
                .count(),
            1
        );
    }

    #[test]
    fn keepalive_and_timeouts_in_step() {
        let mut server = test_server();
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        // Paksa state 8 + logon false, connected_at 1000.
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), 50000, true, true)
            .unwrap();
        server.records.get_mut(slot).unwrap().connect_mode = 8;
        server.records.get_mut(slot).unwrap().last_keepalive_ms = 1000;
        server.outbox.clear();
        // step di 6000 -> keep-alive 0x17.
        server.step(6000);
        assert_eq!(server.outbox.len(), 1);
        assert_eq!(server.outbox[0].data, vec![0x17]);
        assert_eq!(server.outbox[0].reliability, Some(8));
        // step di 1000+30001 tanpa logon -> kick + log.
        server.outbox.clear();
        server.step(1000 + 30_001);
        assert_eq!(server.active_peers(), 0);
        assert!(server
            .logs
            .iter()
            .any(|l| l.contains("didn't logon to the game")));
    }

    #[test]
    fn logon_peer_times_out_after_player_timeout() {
        // Fase 5b regresi: peer state-8 yang sudah logon lalu berhenti
        // mengirim datagram harus connection-lost (0x1f ke game layer
        // + record bebas), bukan menggantung selamanya.
        let mut server = test_server();
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), 50000, true, true)
            .unwrap();
        {
            let rs = server.records.get_mut(slot).unwrap();
            rs.connect_mode = 8;
            rs.logon = true;
            rs.connected_at_ms = 1000;
            rs.last_activity_ms = 1000;
            rs.last_keepalive_ms = 1000;
        }
        server.game_queue.clear();
        server.outbox.clear();
        // Tepat di batas playertimeout (10000): belum timeout.
        server.step(1000 + 10_000);
        assert_eq!(server.active_peers(), 1);
        assert!(server.game_queue.is_empty());
        // Lewat batas: timeout -> 0x1f + record bebas.
        server.step(1000 + 10_001);
        assert_eq!(server.active_peers(), 0);
        assert_eq!(server.game_queue.len(), 1);
        assert_eq!(server.game_queue[0].1, vec![0x1f]);
    }

    #[test]
    fn disconnect_0x1d_closes_connection() {
        let mut server = test_server();
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        assert_eq!(server.active_peers(), 1);
        server.game_queue.clear();
        send_raknet(&mut server, src(), &[0x1d], 1000);
        assert_eq!(server.active_peers(), 0);
    }

    #[test]
    fn mtu_clamp_512_576_and_setter_blocked_when_bound() {
        let mut server = test_server();
        assert_eq!(server.mtu(), 576);
        assert!(server.set_mtu(100));
        assert_eq!(server.mtu(), 512); // clamp bawah
        assert!(server.set_mtu(9999));
        assert_eq!(server.mtu(), 576); // clamp atas
        assert!(server.set_mtu(540));
        assert_eq!(server.mtu(), 540);
        // Config di luar rentang di-clamp saat new().
        let cfg = NetConfig {
            mtu: 100,
            ..Default::default()
        };
        assert_eq!(RakNetServer::new(cfg).mtu(), 512);
    }

    #[test]
    fn reliability_ban_trigger_bans_60s_via_server() {
        let mut server = test_server();
        // Record state 8 untuk peer.
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), 50000, true, true)
            .unwrap();
        server.records.get_mut(slot).unwrap().connect_mode = 8;
        server.outbox.clear();
        server.game_queue.clear();
        // Datagram ACK range lebar 3001 > messageholelimit -> ban.
        let dg = crate::reliability::build_ack_datagram(&[(0, 3001)]);
        send_raknet(&mut server, src(), &dg, 1000);
        // 127.0.0.1 ditolak AddToBanList (TERAMATI) — cek log +
        // tidak ada dispatch; pakai IP lain untuk cek ban nyata.
        assert!(server
            .logs
            .iter()
            .any(|l| l.contains("messageholelimit exceeded")));
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 40000);
        let slot2 = server
            .records
            .alloc(Ipv4Addr::new(10, 0, 0, 9), 40000, 8, 1000)
            .unwrap();
        let _ = slot2;
        send_raknet(&mut server, other, &dg, 1000);
        assert!(server.banlist.is_banned_readonly("10.0.0.9", 1000));
        assert!(server.banlist.is_banned_readonly("10.0.0.9", 1000 + 59_999));
        assert!(!server.banlist.is_banned_readonly("10.0.0.9", 1000 + 60_001));
    }

    #[test]
    fn state7_waits_for_encrypted_datagram_then_tea_on() {
        let mut server = test_server();
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        let slot = server
            .records
            .find_record(Ipv4Addr::new(127, 0, 0, 1), 50000, true, true)
            .unwrap();
        // Paksa state 7 + kunci + indeks AuthTable (seolah 0x10 selesai).
        let key = [9u8; 16];
        {
            let rs = server.records.get_mut(slot).unwrap();
            rs.connect_mode = 7;
            rs.xor_key = key;
            rs.key_derived = true;
            rs.tea.set_key(&key);
            rs.auth_index = Some(5);
            rs.random_byte_0xc66 = 5;
        }
        server.outbox.clear();
        server.game_queue.clear();
        // Datagram polos ping: diproses polos (ACK saja), state 7
        // hanya menerima serial -> tidak ada balasan 0x09, TEA off.
        send_framed(&mut server, src(), 0, 8, 0, 0, &[0x06, 1, 2, 3, 4], 1000);
        assert!(framed_out(&server, 0x09).is_none());
        assert!(!server.records.get(slot).unwrap().tea.is_encryption_on());
        server.outbox.clear();
        // Datagram serial terenkripsi TEA -> TEA nyala + [0x22].
        let mut tea = crate::tea::TeaState::new();
        tea.set_encryption_on(Some(&key));
        let mut rng = SimpleRng::new(5);
        let mut serial_packet = vec![0x0cu8, 40];
        serial_packet.extend_from_slice(crate::authtable::auth_serial(5));
        let dg = crate::reliability::build_datagram(1, 8, 0, 0, &serial_packet);
        let ct = tea.encrypt(&dg, &mut rng);
        assert_eq!(ct.len() % 8, 0);
        send_raknet(&mut server, src(), &ct, 1000);
        assert!(server.records.get(slot).unwrap().tea.is_encryption_on());
        assert_eq!(server.records.get(slot).unwrap().connect_mode, 8);
        assert!(framed_out(&server, 0x22).is_some());
        // Datagram rusak sesudah TEA on -> NoPacket: tanpa {0x26}.
        server.outbox.clear();
        server.game_queue.clear();
        let mut bad = ct.clone();
        bad[1] ^= 0xff;
        send_raknet(&mut server, src(), &bad, 1000);
        assert!(server.game_queue.is_empty());
        assert!(server.outbox.is_empty());
        assert_eq!(server.records.get(slot).unwrap().reliability.decrypt_failures, 1);
    }

    #[test]
    fn pending_expiry_without_retry_resend_via_step() {
        let mut server = test_server();
        send_raknet(&mut server, src(), &[0x18, 0x6E, 0x3F], 1000);
        server.outbox.clear();
        server.game_queue.clear();
        // Connect expiry 1 detik (now_secs=1).
        server.game_layer_accepted_connection(src(), vec![0x18], 1);
        assert_eq!(server.pending_len(), 1);
        // step 2000ms: retry pending TIDAK mengirim {0x18} (Fase 5).
        server.step(2000);
        assert!(server.outbox.is_empty());
        assert_eq!(server.pending_len(), 1);
        // C->S {0x19} mentah diabaikan; entri tetap.
        send_raknet(&mut server, src(), &[0x19], 2000);
        assert!(server.outbox.is_empty());
        assert_eq!(server.pending_len(), 1);
        // Lewati 6 retry -> kedaluwarsa: peer mode 6 belum
        // tervalidasi -> enqueue {0x1d}.
        for sec in 3..=20u64 {
            server.step(sec * 1000);
            if server.pending_len() == 0 {
                break;
            }
        }
        assert_eq!(server.pending_len(), 0);
        assert!(server.game_queue.iter().any(|(_, pkt)| pkt == &vec![0x1d]));
    }

    #[test]
    fn security_rotation_in_step() {
        let mut server = test_server();
        let d85_before = server.sec_material_d85;
        server.step(4999);
        assert_eq!(server.sec_material_d85, d85_before);
        server.step(5000);
        assert_eq!(server.sec_material_d99, d85_before);
        assert_ne!(server.sec_material_d85, d85_before);
    }

    #[test]
    fn cookie_reseed_in_step() {
        let cfg = NetConfig {
            rng_seed: 5,
            token: 1,
            cookie_seed: 0x1111_1111,
            connseedtime_ms: 300_000,
            ..Default::default()
        };
        let mut server = RakNetServer::new(cfg);
        assert_eq!(server.cookie_seed(), 0x1111_1111);
        server.step(299_999);
        assert_eq!(server.cookie_seed(), 0x1111_1111);
        server.step(300_000);
        assert_ne!(server.cookie_seed(), 0x1111_1111);
    }
}
