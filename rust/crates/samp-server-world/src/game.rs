//! Game layer — consumer SPSC crate 3 (`samp-server-world`, Fase 3.3).
//!
//! `GameLayer` adalah pemilik pool/stream/sync/artwork/NPC dan consumer
//! antrean [`RakNetServer::game_queue`](samp_server_net::RakNetServer::game_queue)
//! crate 2. Crate 2 hanya sampai auth + enqueue; SEMUA yang terjadi
//! sesudahnya (membuat player, menulis pending-list, memproses RPC game,
//! kick game-side, stream tick, relay sync) adalah urusan modul ini.
//!
//! # Alur paket dari `game_queue` (TERAMATI crate 2 / INFERENSI)
//! - `[0x18, lo, hi]` (3 byte) → [`RakNetServer::game_layer_accepted_connection`](samp_server_net::RakNetServer::game_layer_accepted_connection)
//!   — **INFERENSI** (penulis pending-list `[rakPeer+0x3b9]` BELUM TERBUKTI).
//! - `[0x22, ...]` → event `PeerConnected` (peer mencapai state 8).
//! - `[0x1d]` / `[0x1f]` / `[0x24]` (1 byte) → disconnect: cleanup slot,
//!   log `[part]`, broadcast RPC 138. Arti `%u` kedua log `[part]`
//!   **BELUM TERBUKTI** (D-15) — dipakai byte paket mentah sebagai placeholder.
//! - RPC 25 / 54 → buat slot player/NPC, log `[join]`/`[npc:join]`,
//!   broadcast RPC 137, kirim RPC 139 + artwork sync (RPC 179 + RPC 40
//!   bila state byte 2).
//! - RPC 181 / 182 → artwork `handle_file_request`; 184 → callback +
//!   RPC 185.
//! - Paket sync mentah 200–212 → update slot pengirim + relay ke pemain
//!   yang men-stream-kannya (INFERENSI open.mp, W-01).
//! - RPC lain → event `UnhandledRpc` untuk crate 4 (scripting).
//! - Paket `0x27`/`0x37` dari pengirim tak dikenal → diabaikan (tujuan
//!   game-layer-nya BELUM TERBUKTI).
//!
//! # Pengiriman
//! `GameLayer` TIDAK mengirim ke socket — ia menghasilkan rencana:
//! `outbox: Vec<RpcSend>` (RPC, via helper crate 2) dan
//! `raw_outbox: Vec<RawSend>` (paket sync mentah 200–212 + markers 208).
//! Framing reliability RakNet + pengiriman wire adalah tanggung jawab
//! caller (crate 5), karena kontrak `0x8080c60` BELUM TERBUKTI penuh.
//!
//! Label klaim: **TERAMATI** / **INFERENSI** / **BELUM TERBUKTI**.

use crate::artwork::{
    artwork_sync_for_player, encode_arg6, handle_file_request, handle_finish_download,
    AllowAllGate, ArtconfigEntry, ArtworkError, ArtworkLog, ArtworkSyncAction, DownloadGate,
    DownloadSession, FileRequestFail, FileRequestOutcome, FinishedDownloadCallback,
    LzmaChunkCompressor, ModelManager, NoopFinishedCallback, RedirectStore,
    ARTWORK_FAITHFUL_TRUNCATION,
};
use crate::entity_pools::WorldEntities;
use crate::npc::{NoScriptNpcDispatch, NpcDispatch, NpcManager};
use crate::player_pool::{PlayerPool, PlayerState};
use crate::stream::{markers_for, StreamConfig, StreamEngine, StreamEvent};
use crate::sync::{
    bullet_passes_gate, decode_packet, distance_gate_allows, encode_markers, encode_player_init,
    encode_player_join, encode_player_quit, encode_player_stream_out,
    facing_angle_degrees, keys32_from, relay_encode, resolve_bullet_hit_type, sanitize_surfing,
    BulletGateContext, PlayerInit, SyncPacket, VEHICLE_ID_KICK_LIMIT,
};
use samp_server_net::sendrpc::{send_rpc_broadcast_except_auto, send_rpc_single_auto, RpcSend};
use samp_server_net::RakNetServer;
use samp_server_protocol::config::ServerConfig;
use samp_server_protocol::query::QueryPlayer;
use samp_server_protocol::rpc::{
    decode_file_checksum_request, encode_connection_reject, encode_player_close,
    encode_request_spawn_response, encode_spawn_player, FileType, NpcConnect, PlayerConnect,
    RequestClassResponse, SetSpawnInfo,
};
use samp_server_protocol::BitStream;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

/// Ordering channel RPC 179/139/32/185 — **TERAMATI** Fase 4a
/// (channel 2, reliability 9).
pub const ORDERING_CHANNEL_SYNC_RPC: u8 = 2;
/// Ordering channel RPC 130 reject — **TERAMATI** Fase 4a: channel 0
/// dengan reliability 8 langsung di call site (bukan rumus
/// `(ordering!=3)+8`). Pengiriman RPC memakai
/// `send_rpc_single_auto` (tabel kanonis protocol) sehingga pasangan
/// (0, 8) benar-benar terpakai.
pub const ORDERING_CHANNEL_REJECT: u8 = 0;
/// Ordering channel RPC 183 artwork — **TERAMATI** Fase 4a (channel 5).
pub const ORDERING_CHANNEL_DOWNLOAD: u8 = 5;
/// Ordering channel relay sync mentah + markers — **TERAMATI** Fase 4a
/// (RakPeer Send priority 1, reliability 7, orderingChannel 1).
pub const ORDERING_CHANNEL_SYNC_PACKET: u8 = 1;
/// Reliability relay sync mentah + markers — TERAMATI 7.
pub const RELIABILITY_SYNC_PACKET: u8 = 7;
/// Ordering channel default helper SendRPC — TERAMATI 2.
pub const ORDERING_CHANNEL_DEFAULT: u8 = 2;

/// Jarak 3D antar posisi (gate relay `0x80d1310`).
/// Slot senjata GTA dari weapon id (peta sama dengan natives
/// script — dipakai menerapkan blok spawn ke slot world).
fn weapon_slot_of(weapon_id: u32) -> Option<usize> {
    Some(match weapon_id {
        0 | 1 => 0,
        2..=9 => 1,
        22..=24 => 2,
        25..=27 => 3,
        28 | 29 | 32 => 4,
        30 | 31 => 5,
        33 | 34 => 6,
        35..=38 => 7,
        16..=18 | 39 => 8,
        41..=43 => 9,
        10..=15 => 10,
        44..=46 => 11,
        40 => 12,
        _ => return None,
    })
}

/// Rotasi akhir MoveObject: komponen tujuan ≤ −999
/// mempertahankan rotasi awal (sentinel rotasi).
fn move_rot_final(from: [f32; 3], to: [f32; 3]) -> [f32; 3] {
    let mut out = from;
    for i in 0..3 {
        if to[i] > -999.0 {
            out[i] = to[i];
        }
    }
    out
}

fn dist3d(a: [f32; 3], b: [f32; 3]) -> f32 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt()
}

/// Payload RPC 44 CreateObject — layout TERAMATI pengirim binary
/// `0x80d2880`/`0x80c8080` (Fase 7): u16 id, i32 model, pos3,
/// rot3, drawDistance, u8 noCameraCol, u16 attachVehicle, u16
/// attachObject; offset tempel (6×f32) + u8 syncRotation hanya
/// bila salah satu tempel ≠ 0xFFFF; lalu u8 materialCount +
/// entri material (penulis `0x80d24e0`; Fase 7 integrasi:
/// snapshot script kini membawa material ke entity world).
fn encode_object_create(id: u16, o: &crate::entity_pools::Object) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_u16(id);
    bs.write_i32(o.model_id);
    bs.write_f32(o.pos[0]);
    bs.write_f32(o.pos[1]);
    bs.write_f32(o.pos[2]);
    bs.write_f32(o.rot[0]);
    bs.write_f32(o.rot[1]);
    bs.write_f32(o.rot[2]);
    bs.write_f32(o.draw_distance);
    bs.write_u8(u8::from(o.no_camera_col));
    bs.write_u16(o.attach_vehicle);
    bs.write_u16(o.attach_object);
    if o.attach_vehicle != 0xFFFF || o.attach_object != 0xFFFF {
        for f in o.attach_offsets {
            bs.write_f32(f);
        }
        bs.write_u8(u8::from(o.attach_sync_rotation));
    }
    bs.write_u8(o.materials.len() as u8);
    for m in &o.materials {
        m.encode(&mut bs);
    }
    bs.as_bytes().to_vec()
}

/// Payload RPC 36 ShowTextLabel — TERAMATI pengirim `0x804c4a0`:
/// u16 id, u32 color, pos3, drawDistance, u8 testLOS, u16
/// attachPlayer, u16 attachVehicle, teks Huffman.
fn encode_label_show(id: u16, l: &crate::entity_pools::TextLabel) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_u16(id);
    bs.write_u32(l.color);
    bs.write_f32(l.pos[0]);
    bs.write_f32(l.pos[1]);
    bs.write_f32(l.pos[2]);
    bs.write_f32(l.draw_distance);
    bs.write_u8(u8::from(l.test_los));
    bs.write_u16(l.attach_player);
    bs.write_u16(l.attach_vehicle);
    let compressed = samp_server_net::huffman::encode_compressed_str(Some(l.text.as_bytes()));
    bs.write_bytes(&compressed);
    bs.as_bytes().to_vec()
}

/// Payload RPC 173 ApplyActorAnimationForPlayer — TERAMATI
/// pengirim `0x809cb70`: u16 id, u8 len+lib, u8 len+name, f32
/// delta, bit loop/lockX/lockY/freeze, i32 time.
fn encode_actor_animation(id: u16, a: &crate::entity_pools::ActorAnimation) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_u16(id);
    bs.write_u8(a.lib.len().min(255) as u8);
    bs.write_bytes(&a.lib.as_bytes()[..a.lib.len().min(255)]);
    bs.write_u8(a.name.len().min(255) as u8);
    bs.write_bytes(&a.name.as_bytes()[..a.name.len().min(255)]);
    bs.write_f32(a.delta);
    bs.write_bool(a.loop_);
    bs.write_bool(a.lock_x);
    bs.write_bool(a.lock_y);
    bs.write_bool(a.freeze);
    bs.write_i32(a.time);
    bs.as_bytes().to_vec()
}

/// Kanonikalisasi serial client (Key RPC 25) persis handler 25
/// binary `0x80beed0` (**TERAMATI** Fase 6): whitespace awal
/// (`' '`, `'\t'`, `'\r'`, `'\n'`) dilewati, digit hex di-parse
/// ke bignum 100 digit, lalu di-render ulang sebagai hex
/// uppercase tanpa nol depan (nilai 0 → `"0"`). Hasil inilah
/// yang disimpan `AddPlayer 0x80dbc70` ke slot serial pool dan
/// dikembalikan `gpci`. Overflow >100 digit: bignum binary
/// berkapasitas 100 digit — digit teratas hilang (nilai mod
/// 16^100); perilaku overflow persis **INFERENSI** dari
/// kapasitas array. Input non-hex tidak sampai sini (gate net
/// `serial_is_valid` menolaknya); defensif: berhenti di digit
/// non-hex pertama.
pub fn canonical_client_serial(key: &[u8]) -> Vec<u8> {
    let mut digits: Vec<u8> = Vec::new();
    for &b in key {
        if digits.is_empty() && matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let d = match b {
            b'0'..=b'9' => b,
            b'a'..=b'f' => b - b'a' + b'A',
            b'A'..=b'F' => b,
            _ => break,
        };
        digits.push(d);
    }
    // Kapasitas bignum 100 digit: simpan 100 digit terakhir.
    if digits.len() > 100 {
        digits.drain(..digits.len() - 100);
    }
    let first = digits.iter().position(|&d| d != b'0').unwrap_or(digits.len());
    if first >= digits.len() {
        return b"0".to_vec();
    }
    digits[first..].to_vec()
}

/// Expiry entri pending-list saat game layer menerima `{0x18}` —
/// **INFERENSI / placeholder** (nilai yang dipakai test crate 2;
/// nilai asli BELUM TERBUKTI).
pub const PENDING_ENTRY_EXPIRY_SECS: u64 = 9999;

/// Tipe model artconfig: Char = 1 (**INFERENSI** dari contoh M-01
/// type=1), Simple/SimpleTimed = 2 (**TERAMATI**, artwork-dl.md §2.2).
pub const MODEL_TYPE_CHAR: u8 = 1;
pub const MODEL_TYPE_SIMPLE: u8 = 2;

/// Alasan disconnect pemain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// Paket `0x1d` — `ID_DISCONNECTION_NOTIFICATION` (Quit).
    /// Pemetaan paket → alasan mengikuti open.mp — **INFERENSI**.
    Quit,
    /// Paket `0x1f` — `ID_CONNECTION_LOST` (Timeout). **INFERENSI**.
    Timeout,
    /// Paket lain (mis. `0x24`) — byte mentah disimpan apa adanya.
    Other(u8),
    /// Kick game-side dari crate ini / RCON. Nilai = kode
    /// `DeletePlayer` yang diteruskan ke `OnPlayerDisconnect`
    /// dan log `[part]` (Fase 6 Tier-2 **TERAMATI**: KickPlayer
    /// asli memakai reason 2).
    Kicked(u8),
}

impl DisconnectReason {
    /// Dari byte pertama paket disconnect crate 2.
    pub fn from_packet_byte(b: u8) -> Self {
        match b {
            0x1d => DisconnectReason::Quit,
            0x1f => DisconnectReason::Timeout,
            other => DisconnectReason::Other(other),
        }
    }

    /// Byte yang ditulis sebagai `%u` kedua log `[part]` — **BELUM
    /// TERBUKTI** (D-15): untuk Quit/Timeout dipakai byte paket asli
    /// (`0x1d`/`0x1f`); untuk Kicked dipakai kode DeletePlayer
    /// yang dibawa varian (Fase 6 Tier-2: KickPlayer asli = 2,
    /// **TERAMATI**). `kick_reason` dipertahankan untuk
    /// kompatibilitas pemanggil lama dan tidak lagi dipakai.
    pub fn as_log_code(&self, _kick_reason: u8) -> u8 {
        match *self {
            DisconnectReason::Quit => 0x1d,
            DisconnectReason::Timeout => 0x1f,
            DisconnectReason::Other(b) => b,
            DisconnectReason::Kicked(code) => code,
        }
    }
}

/// Hasil permintaan download (untuk event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadOutcome {
    Started,
    Denied,
    UnknownChecksum,
    /// Redirect arg6 terkirim (menang atas chunk).
    Redirected,
    /// Gagal lain (file kosong / fopen gagal) → arg0 terkirim.
    Failed,
    /// Download lain aktif → tidak ada kiriman.
    AlreadyActive,
}

/// Hook `OnPlayerUpdate(playerid)` — return false menekan relay sync
/// primer tick ini (state tetap diterapkan; TERAMATI store→callback).
/// Dispatch PAWN sinkron adalah urusan crate script; world
/// mengonsumsi keputusan akhirnya secara sinkron di handler sync.
pub trait PlayerUpdateGate {
    /// `true` = relay diteruskan, `false` = `syncUpdated` dibersihkan.
    fn on_player_update(&self, player_id: u16) -> bool;
}

/// Gate update default: selalu izinkan (tanpa script).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowPlayerUpdateGate;

impl PlayerUpdateGate for AllowPlayerUpdateGate {
    fn on_player_update(&self, _player_id: u16) -> bool {
        true
    }
}

/// Hook `OnPlayerWeaponShot(playerid, weaponid, hittype, hitid,
/// fX, fY, fZ)` — return false membatalkan broadcast bullet
/// (TERAMATI: broadcast hanya bila hasil akhir nonzero).
pub trait WeaponShotGate {
    /// `true` = lanjut ke bullet gate + broadcast.
    fn on_player_weapon_shot(
        &self,
        player_id: u16,
        weapon_id: u8,
        hit_type: u8,
        hit_id: u16,
        offset: [f32; 3],
    ) -> bool;
}

/// Gate weapon-shot default: selalu izinkan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowWeaponShotGate;

impl WeaponShotGate for AllowWeaponShotGate {
    fn on_player_weapon_shot(
        &self,
        _player_id: u16,
        _weapon_id: u8,
        _hit_type: u8,
        _hit_id: u16,
        _offset: [f32; 3],
    ) -> bool {
        true
    }
}

/// Hook `OnUnoccupiedVehicleUpdate(vehicleid, playerid, passenger_seat,
/// new_x, new_y, new_z, vel_x, vel_y, vel_z)` — return false
/// membatalkan apply + store (TERAMATI).
pub trait UnoccupiedVehicleGate {
    /// `true` = apply + store diteruskan.
    fn on_unoccupied_vehicle_update(
        &self,
        vehicle_id: u16,
        player_id: u16,
        seat_id: u8,
        position: [f32; 3],
        velocity: [f32; 3],
    ) -> bool;
}

/// Gate unoccupied default: selalu izinkan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowUnoccupiedVehicleGate;

impl UnoccupiedVehicleGate for AllowUnoccupiedVehicleGate {
    fn on_unoccupied_vehicle_update(
        &self,
        _vehicle_id: u16,
        _player_id: u16,
        _seat_id: u8,
        _position: [f32; 3],
        _velocity: [f32; 3],
    ) -> bool {
        true
    }
}

/// Hook `OnTrailerUpdate(playerid, trailerid)` — return false menekan
/// relay trailer (kendaraan tetap diterapkan; TERAMATI).
pub trait TrailerGate {
    /// `true` = dirty relay diset.
    fn on_trailer_update(&self, player_id: u16, trailer_id: u16) -> bool;
}

/// Gate trailer default: selalu izinkan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowTrailerGate;

impl TrailerGate for AllowTrailerGate {
    fn on_trailer_update(&self, _player_id: u16, _trailer_id: u16) -> bool {
        true
    }
}

/// Peristiwa game layer — dibaca crate 4 (callback AMX) / crate 5 (log).
#[derive(Debug, Clone, PartialEq)]
pub enum GameEvent {
    /// Peer mencapai state 8 (`0x22`).
    PeerConnected { addr: SocketAddr },
    /// Slot player/NPC dibuat (RPC 25/54 lolos).
    PlayerConnected { id: u16, is_npc: bool },
    /// Spawn terkonfirmasi (sync pertama / C->S RPC 52 saat
    /// spawn-pending) — untuk `OnPlayerSpawn` crate 4 (Fase 5).
    PlayerSpawned { id: u16 },
    /// Slot dibersihkan (disconnect / kick).
    PlayerDisconnected {
        id: u16,
        reason: DisconnectReason,
        name: String,
    },
    /// Paket sync mentah diterima (untuk hook `OnPlayerUpdate` crate 4).
    SyncReceived { player_id: u16, packet: SyncPacket },
    /// RPC 181/182 masuk (keputusan gate terlihat di `outcome`).
    DownloadRequested {
        player_id: u16,
        file_type: FileType,
        crc: u32,
        outcome: DownloadOutcome,
    },
    /// RPC 184 masuk — download selesai di sisi client.
    DownloadFinished { player_id: u16 },
    /// Percobaan login RCON in-game (packet 201) — untuk callback
    /// `OnRconLoginAttempt(ip[], password[], success)` crate script.
    /// `password` = password yang dicoba (token sesudah `login`;
    /// kosong bila perintah bukan login).
    RconLoginAttempt {
        player_id: u16,
        success: bool,
        ip: String,
        password: String,
    },
    /// Perintah RCON in-game dari admin — eksekusi konsol adalah
    /// urusan crate server (`ExecuteConsoleCommand`); world hanya
    /// meneruskan perintah + mencatat log TERAMATI.
    RconCommand { player_id: u16, command: Vec<u8> },
    /// Transisi stream (untuk callback `OnPlayerStreamIn/Out` crate 4).
    Stream(StreamEvent),
    /// Kendaraan mati (health ≤ 0; proses kendaraan binary
    /// `0x814b700` → `OnVehicleDeath(vehicleid, killerid)`).
    VehicleDeath { vehicle: u16, killer: u16 },
    /// Kendaraan respawn (core `0x814b4c0` → `OnVehicleSpawn`).
    VehicleSpawned { vehicle: u16 },
    /// RPC game yang belum ditangani modul ini (untuk crate 4).
    UnhandledRpc {
        player_id: u16,
        rpc_id: u8,
        payload: Vec<u8>,
    },
    /// NPC internal masuk kendaraan (Fase 7 W7-4): okupansi
    /// berubah kosong → kendaraan (PutPlayerInVehicle/playback
    /// driver). Crate server menjalankan `OnPlayerEnterVehicle`
    /// dan relay RPC 26 (cermin RPC 26 client NPC asli); crate
    /// script menjalankan `OnNPCEnterVehicle` di script NPC.
    NpcEnterVehicle {
        id: u16,
        vehicle_id: u16,
        seat_id: u8,
    },
    /// NPC internal keluar kendaraan (Fase 7 W7-4): okupansi
    /// berubah kendaraan → kosong. Crate server menjalankan
    /// `OnPlayerExitVehicle` + relay RPC 154; crate script
    /// menjalankan `OnNPCExitVehicle`.
    NpcExitVehicle { id: u16, vehicle_id: u16 },
    /// Playback `.rec` NPC internal selesai alami (Fase 7 W7-4)
    /// — untuk `OnRecordingPlaybackEnd` script NPC.
    NpcPlaybackEnded { id: u16 },
}

/// Satu rencana kirim paket mentah (sync 200–212 / markers 208).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSend {
    /// ID player target.
    pub target: u16,
    /// Byte paket lengkap (termasuk byte packet ID).
    pub data: Vec<u8>,
    /// Reliability RakNet (9 untuk relay streamed — TERAMATI helper
    /// `0x80abf50`; untuk paket mentah angkanya INFERENSI).
    pub reliability: u8,
    /// Ordering channel (placeholder — lihat `ORDERING_CHANNEL_*`).
    pub ordering_channel: u8,
}

/// Konfigurasi dunia game (dari `ServerConfig` + pilihan server).
#[derive(Debug, Clone)]
pub struct WorldConfig {
    pub max_players: u16,
    pub max_npc: u16,
    pub stream_radius: f32,
    pub stream_rate_ms: u64,
    pub onfoot_rate: u32,
    pub incar_rate: u32,
    pub weapon_rate: u32,
    /// Server varian 0.3DL (artwork + `custom_skin` di RPC 32).
    /// `From<&ServerConfig>`: true bila `useartwork` — **INFERENSI**.
    pub is_dl: bool,
    pub use_artwork: bool,
    pub art_path: String,
    pub server_name: String,
    pub world_time: u8,
    pub weather: u8,
    pub gravity: f32,
    pub lan_mode: bool,
    pub lag_comp_mode: u32,
    /// MTU RakPeer untuk cap piece artwork (default konstruktor 576
    /// TERAMATI; runtime 576 INFERENSI kuat).
    pub mtu: u32,
    /// Password RCON untuk login in-game packet 201.
    pub rcon_password: String,
    /// Mode marker pemain (ShowPlayerMarkers): 0 mati, 1 global,
    /// 2 hanya ter-stream. Sender 208 mensyaratkan
    /// `server+0x54 == 1` persis (TERAMATI W7-5b sender
    /// `0x80c91d0`): mode 2 tidak mengirim 208 (client
    /// menampilkan marker pemain ter-stream sendiri).
    pub show_player_markers: u32,
    /// Radius limit marker (`LimitPlayerMarkerRadius`):
    /// None = flag `server+0x79` mati (tanpa limit jarak).
    /// Independen dari stream_radius (TERAMATI W7-5b: radius
    /// `server+0x7a` float, default init 10000.0).
    pub player_marker_radius: Option<f32>,
    /// Flag PlayerInit dari native flag-store (Fase 4c): diisi server
    /// dari snapshot natives_table sebelum connect diproses.
    pub show_name_tags: bool,
    pub name_tag_draw_distance: f32,
    pub disable_name_tag_los: bool,
    pub disable_interior_enter_exits: bool,
    pub enable_stunt_bonus: bool,
    pub limit_global_chat_radius: Option<f32>,
    pub use_player_ped_anims: bool,
    pub enable_zone_names: bool,
    pub allow_interior_weapons: bool,
    pub manual_vehicle_engine_and_lights: bool,
    pub enable_vehicle_friendly_fire: u32,
    pub set_death_drop_amount: u32,
}

impl Default for WorldConfig {
    fn default() -> Self {
        Self {
            max_players: 50,
            max_npc: 0,
            stream_radius: 200.0,
            stream_rate_ms: 1000,
            onfoot_rate: 30,
            incar_rate: 30,
            weapon_rate: 30,
            is_dl: true,
            use_artwork: false,
            art_path: "models".to_string(),
            server_name: "SA-MP 0.3 Server".to_string(),
            world_time: 12,
            weather: 10,
            gravity: 0.008,
            lan_mode: false,
            lag_comp_mode: 1,
            mtu: 576,
            rcon_password: String::new(),
            show_player_markers: 1,
            player_marker_radius: None,
            show_name_tags: true,
            name_tag_draw_distance: 70.0,
            disable_name_tag_los: false,
            disable_interior_enter_exits: false,
            enable_stunt_bonus: true,
            limit_global_chat_radius: None,
            use_player_ped_anims: false,
            enable_zone_names: false,
            allow_interior_weapons: true,
            manual_vehicle_engine_and_lights: false,
            enable_vehicle_friendly_fire: 0,
            set_death_drop_amount: 0,
        }
    }
}

impl From<&ServerConfig> for WorldConfig {
    fn from(cfg: &ServerConfig) -> Self {
        let stream = StreamConfig::from(cfg);
        Self {
            // Clamp atas 1000 TERAMATI (init `0x80af360`); batas bawah 1
            // INFERENSI (C-15).
            max_players: cfg.max_players.clamp(1, 1000) as u16,
            max_npc: cfg.max_bots.max(0) as u16,
            stream_radius: stream.radius,
            stream_rate_ms: stream.rate_ms,
            onfoot_rate: cfg.network.on_foot_sync_rate.max(0) as u32,
            incar_rate: cfg.network.in_vehicle_sync_rate.max(0) as u32,
            weapon_rate: cfg.network.aiming_sync_rate.max(0) as u32,
            // Varian server (DL/037) menentukan format blok spawn
            // 50B/46B, bukan `useartwork` (Fase 5: harness DL
            // menolak blok 037 dari server DL).
            is_dl: cfg.is_dl,
            use_artwork: cfg.use_artwork,
            art_path: cfg.art_path.clone(),
            server_name: cfg.name.clone(),
            world_time: cfg.world_time as u8,
            weather: cfg.weather as u8,
            gravity: cfg.gravity,
            lan_mode: cfg.network.use_lan_mode,
            lag_comp_mode: cfg.lag_comp_mode.max(0) as u32,
            mtu: cfg.network.mtu.max(1) as u32,
            rcon_password: cfg.rcon.password.clone(),
            show_player_markers: 1,
            ..WorldConfig::default()
        }
    }
}

/// Game layer — pemilik pool/stream/sync/artwork/NPC + consumer SPSC.
pub struct GameLayer {
    /// Pool player nyata (menggantikan stand-in crate 2).
    pub pool: PlayerPool,
    /// Pool entitas dunia.
    pub entities: WorldEntities,
    /// Manager artwork 0.3DL.
    pub models: ModelManager,
    /// Mesin stream.
    pub stream: StreamEngine,
    /// Manager slot NPC.
    pub npc: NpcManager,
    /// URL redirect per pemain (A-06 — hanya penyimpanan).
    pub redirects: RedirectStore,
    /// Konfigurasi dunia.
    pub config: WorldConfig,
    /// Rencana kirim RPC (caller yang mengirim via reliability layer).
    pub outbox: Vec<RpcSend>,
    /// Rencana kirim paket mentah (sync relay + markers).
    pub raw_outbox: Vec<RawSend>,
    /// Peristiwa untuk crate 4 / crate 5.
    pub events: Vec<GameEvent>,
    /// Baris log (caller menulis ke `server_log.txt` — crate 5).
    pub logs: Vec<String>,
    /// Sesi download aktif per player (satu struct per pemain,
    /// padanan `+0x30cf` binary).
    pub downloads: HashMap<u16, DownloadSession>,
    /// Gate script `OnPlayerRequestDownload` (default: izinkan —
    /// TERAMATI preset 1 kedua dispatcher; crate script mengganti
    /// dengan chain FS+GM).
    pub download_gate: Box<dyn DownloadGate>,
    /// Callback `OnPlayerFinishedDownloading` (default: no-op).
    pub finished_callback: Box<dyn FinishedDownloadCallback>,
    /// Gate `OnPlayerUpdate` sinkron (default: izinkan).
    pub player_update_gate: Box<dyn PlayerUpdateGate>,
    /// Gate `OnPlayerWeaponShot` (default: izinkan).
    pub weapon_shot_gate: Box<dyn WeaponShotGate>,
    /// Gate `OnUnoccupiedVehicleUpdate` (default: izinkan).
    pub unoccupied_gate: Box<dyn UnoccupiedVehicleGate>,
    /// Gate `OnTrailerUpdate` (default: izinkan).
    pub trailer_gate: Box<dyn TrailerGate>,
    /// Dispatcher event NPC (default: no-script; crate 4).
    pub npc_dispatch: Box<dyn NpcDispatch>,
    /// State jalan server `server+0x5e` (Fase 7 W7-5b: nilai
    /// TERAMATI {0,1,2}, nama INFERENSI): handler ter-gate
    /// (sync 200/203/204/206/207/209/210/211/212, RPC 168,
    /// Tier-2 26/154) hanya berjalan pada `Running`.
    pub run_state: crate::sync::GameRunState,
    /// State RNG xorshift untuk gate jarak relay (`rand()%2` asli).
    pub rng_state: u32,
    /// Tick terakhir (ms) — nilai RPC 60.
    pub last_tick_ms: u64,
    /// Kirim RPC 60 periodik terakhir (ms).
    pub last_rpc60_ms: u64,
    /// Playback `.rec` aktif per NPC internal (Fase 7 W7-4).
    pub npc_playbacks: HashMap<u16, crate::npc::NpcPlayback>,
    /// Okupansi kendaraan NPC internal tick sebelumnya
    /// `(vehicle_id, seat_id)` untuk deteksi enter/exit
    /// (Fase 7 W7-4).
    npc_prev_vehicle: HashMap<u16, (Option<u16>, u8)>,
}

impl GameLayer {
    pub fn new(config: WorldConfig) -> Self {
        let stream = StreamEngine::new(StreamConfig {
            radius: config.stream_radius,
            rate_ms: config.stream_rate_ms,
        });
        Self {
            pool: PlayerPool::new(config.max_players),
            entities: WorldEntities::new_for_version(config.is_dl),
            models: ModelManager::new(&config.art_path, config.use_artwork),
            stream,
            npc: NpcManager::new(config.max_npc),
            redirects: RedirectStore::new(),
            config,
            outbox: Vec::new(),
            raw_outbox: Vec::new(),
            events: Vec::new(),
            logs: Vec::new(),
            downloads: HashMap::new(),
            download_gate: Box::new(AllowAllGate),
            finished_callback: Box::new(NoopFinishedCallback),
            player_update_gate: Box::new(AllowPlayerUpdateGate),
            weapon_shot_gate: Box::new(AllowWeaponShotGate),
            unoccupied_gate: Box::new(AllowUnoccupiedVehicleGate),
            trailer_gate: Box::new(AllowTrailerGate),
            npc_dispatch: Box::new(NoScriptNpcDispatch),
            run_state: crate::sync::GameRunState::Running,
            rng_state: 0x9E37_79B9,
            last_tick_ms: 0,
            last_rpc60_ms: 0,
            npc_playbacks: HashMap::new(),
            npc_prev_vehicle: HashMap::new(),
        }
    }

    /// Undian `rand()%2==0` untuk gate jarak relay (xorshift32).
    fn next_rand_even(&mut self) -> bool {
        let mut s = self.rng_state;
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        self.rng_state = s;
        s.is_multiple_of(2)
    }

    /// Kirim satu RPC ke pemain via ordering kanonis protocol.
    fn send_rpc(&mut self, target: u16, rpc_id: u8, payload: Vec<u8>) {
        if let Some(s) = send_rpc_single_auto(&self.pool, true, target, rpc_id, payload) {
            self.outbox.push(s);
        }
    }

    /// Kirim RPC dengan ordering eksplisit (native SpawnPlayer
    /// 129 u32=2 memakai channel 2 rel9, bukan kanonis (0,8)).
    fn send_rpc_ordered(
        &mut self,
        target: u16,
        rpc_id: u8,
        payload: Vec<u8>,
        ordering_channel: u8,
        reliability: u8,
    ) {
        if target < 1000 && self.pool.get(target).is_some_and(|s| s.connected) {
            self.outbox.push(RpcSend {
                target_player_id: target,
                rpc_id,
                payload,
                reliability,
                ordering_channel,
            });
        }
    }

    /// Blok spawn default (belum ada class/SetSpawnInfo): team 255,
    /// model 0, posisi nol — pola preset binary (worker1 §4).
    pub fn default_spawn_block(&self) -> SetSpawnInfo {
        SetSpawnInfo {
            team_id: 255,
            model_id: 0,
            custom_model_id: 0,
            unknown1: 0,
            spawn: [0.0, 0.0, 0.0],
            z_angle: 0.0,
            weapons: [0; 3],
            ammos: [0; 3],
            is_dl: self.config.is_dl,
        }
    }

    /// Varian wire pemain: DL bila client 4062, 037 bila 4057
    /// (Fase 6). Slot tak dikenal → varian server (config).
    pub fn player_is_dl(&self, player_id: u16) -> bool {
        self.pool
            .get(player_id)
            .map_or(self.config.is_dl, |s| s.is_dl)
    }

    /// Skin base GTA untuk penonton 037: custom skin (>20000) tidak
    /// dikenal client 037 — kirim base model artwork-nya (lookup
    /// `new_id` → `base_id`). Tanpa entri artwork: skin tersimpan
    /// verbatim — binary menyimpan argumen apa adanya saat
    /// resolve gagal (`SetPlayerSkin` 03DL `0x80e34e0`:
    /// `resolve == -1` → field skin = argumen, custom = 0;
    /// Fase 7, menggantikan fallback 0 Fase 6). Kandidat custom:
    /// `custom_skin` bila >20000, else `skin`.
    pub fn base_skin_for(&self, skin: u32, custom_skin: u32) -> u32 {
        let candidate = if custom_skin > 20000 {
            custom_skin
        } else if skin > 20000 {
            skin
        } else {
            return skin;
        };
        match self.models.find_by_new_id(candidate as i32) {
            Some(idx) => self.models.models[idx].base_id.max(0) as u32,
            None => skin,
        }
    }

    /// Resolve skin custom artwork persis `0x80b9550` (03DL,
    /// TERAMATI decompile `w7-03dl-080b9550.c`): cari entri
    /// model dengan `new_id == skin`, kembalikan `base_id`;
    /// tidak ditemukan → `None` (binary: -1).
    fn resolve_custom_skin_base(&self, skin: i32) -> Option<i32> {
        self.models
            .find_by_new_id(skin)
            .map(|idx| self.models.models[idx].base_id)
    }

    /// Native `SetPlayerSkin` — jalur produksi RPC 153 (Fase 7
    /// W7-3, TERAMATI native 03DL `0x80e34e0` + 037
    /// `0x80d7ce0`, decompile `w7-03dl-080e34e0.c`):
    ///
    /// 1. Validasi: slot ada + `connected` — selain itu `false`
    ///    (return 0 binary; pool NULL / id >999 / tidak
    ///    connected).
    /// 2. Store: artwork aktif && `skin > 20000` (signed) →
    ///    resolve `0x80b9550`: ditemukan → `skin = base`,
    ///    `custom_skin = argumen`; gagal (-1) → `skin =
    ///    argumen` verbatim, `custom_skin = 0`. Selain itu
    ///    `skin = argumen`, `custom_skin = 0`. Blok spawn
    ///    tersimpan ikut diperbarui (field skin binary adalah
    ///    field spawnInfo +0x2fea/+0x2fee).
    /// 3. Gate kirim: spawn-info terpasang (binary dword
    ///    +0x301b, diset `player_set_spawn_info` `0x80d43b0`;
    ///    Rust: `spawn_block.is_some()`). Tanpa itu: simpan
    ///    saja, return `true` tanpa RPC.
    /// 4. Kirim RPC 153 type2 (ch2/rel9): streamed dulu ke
    ///    penonton yang men-stream subjek (gate +0x155),
    ///    lalu unicast ke subjek. Payload per penerima: DL
    ///    `u16 pid + u32 skin + u32 custom`, 037 `u32 pid +
    ///    u32 skin` (skin sudah base hasil store).
    /// 5. Subjek DL menyusul RPC 68 blok spawn terbaru
    ///    (03DL saja; 037 `0x80d7ce0` tidak mengirim 68).
    pub fn set_player_skin(&mut self, player_id: u16, skin: u32) -> bool {
        let (stored_skin, stored_custom) = {
            let Some(slot) = self.pool.get(player_id) else {
                return false;
            };
            if !slot.connected {
                return false;
            }
            let skin_i = skin as i32;
            if self.models.use_artwork && skin_i > 20000 {
                match self.resolve_custom_skin_base(skin_i) {
                    Some(base) => (base.max(0) as u32, skin),
                    None => (skin, 0),
                }
            } else {
                (skin, 0)
            }
        };
        let has_spawn_info = {
            let Some(slot) = self.pool.get_mut(player_id) else {
                return false;
            };
            slot.skin = stored_skin;
            slot.custom_skin = stored_custom;
            if let Some(block) = slot.spawn_block.as_mut() {
                block.model_id = stored_skin;
                block.custom_model_id = stored_custom;
            }
            slot.spawn_block.is_some()
        };
        if !has_spawn_info {
            return true;
        }
        // 153 streamed: penonton yang men-stream subjek.
        let viewers: Vec<u16> = self
            .pool
            .connected_ids()
            .into_iter()
            .filter(|id| {
                *id != player_id
                    && self
                        .pool
                        .get(*id)
                        .is_some_and(|s| s.streamed_players.contains(&player_id))
            })
            .collect();
        for viewer in viewers {
            let payload = self.encode_set_player_skin_153(player_id, viewer);
            self.send_rpc(viewer, 153, payload);
        }
        // 153 unicast subjek.
        let payload = self.encode_set_player_skin_153(player_id, player_id);
        self.send_rpc(player_id, 153, payload);
        // 68 susulan hanya subjek DL (03DL `0x80e34e0`).
        if self.player_is_dl(player_id) {
            let block = self.spawn_block_for(player_id);
            self.apply_spawn_info(player_id, block, true);
        }
        true
    }

    /// Resolusi skin aktor (Fase 7 W7-3): pasangan
    /// `(skin, custom_skin)` persis ctor aktor 03DL
    /// `0x809c700` — lihat
    /// [`crate::entity_pools::Actor::resolve_skin`]. Lookup
    /// base memakai manajer artwork game (padanan
    /// `0x80b9550`); gate artwork = `models.use_artwork`.
    pub fn resolve_actor_skin(&self, model: i32) -> (u32, u32) {
        let (skin, custom) = crate::entity_pools::Actor::resolve_skin(
            model,
            self.models.use_artwork,
            |m| self.resolve_custom_skin_base(m),
        );
        (skin as u32, custom as u32)
    }

    /// Payload RPC 171 ShowActorForPlayer untuk satu penerima:
    /// varian mengikuti versi client penerima (DL 31B
    /// +CustomSkin; 037 27B). Skin aktor sudah teresolusi
    /// saat pembuatan (base/0/verbatim) — pengirim binary
    /// `0x809d3b0` menulis field tersimpan apa adanya
    /// (bulk 0x1f byte, TERAMATI decompile
    /// `w7-03dl-0809d3b0.c`).
    pub fn show_actor_payload(
        &self,
        actor_id: u16,
        actor: &crate::entity_pools::Actor,
        recipient: u16,
    ) -> Vec<u8> {
        let show = samp_server_protocol::rpc::ShowActorForPlayer {
            actor_id,
            skin_id: actor.model_id as u32,
            custom_skin: actor.custom_skin as u32,
            position: actor.pos,
            angle: actor.angle,
            health: actor.health,
            invulnerable: actor.invulnerable,
            is_dl: self.player_is_dl(recipient),
        };
        let mut bs = BitStream::new();
        show.encode(&mut bs);
        bs.as_bytes().to_vec()
    }

    /// Kirim RPC 171 aktor pool dunia ke satu penerima
    /// (ch2/rel9 kanonis). `false` bila aktor tidak ada.
    /// Penerima ditentukan streamer per jarak+VW (stream.rs,
    /// cap 51) — pola stream-in binary `0x80cb440`.
    pub fn send_show_actor(&mut self, actor_id: u16, recipient: u16) -> bool {
        let Some(actor) = self.entities.actors.get(actor_id).cloned() else {
            return false;
        };
        let payload = self.show_actor_payload(actor_id, &actor, recipient);
        self.send_rpc(recipient, 171, payload);
        true
    }

    /// Payload RPC 153 untuk satu penerima: varian mengikuti
    /// versi client penerima (DL 10B +CustomSkin; 037 8B skin
    /// base hasil store).
    fn encode_set_player_skin_153(&self, subject: u16, recipient: u16) -> Vec<u8> {
        let (skin, custom_skin) = self
            .pool
            .get(subject)
            .map_or((0, 0), |s| (s.skin, s.custom_skin));
        let msg = samp_server_protocol::rpc::SetPlayerSkin {
            player_id: u32::from(subject),
            skin,
            custom_skin,
            is_dl: self.player_is_dl(recipient),
        };
        let mut bs = BitStream::new();
        msg.encode(&mut bs);
        bs.as_bytes().to_vec()
    }

    /// Blok spawn efektif pemain (tersimpan atau default).
    /// `is_dl` blok mengikuti versi client PEMAIN (Fase 6), bukan
    /// varian server: RPC 128/68 ke client 037 = 46B tanpa
    /// CustomModelID, ke DL = 50B.
    pub fn spawn_block_for(&self, player_id: u16) -> SetSpawnInfo {
        let mut block = self
            .pool
            .get(player_id)
            .and_then(|s| s.spawn_block.clone())
            .unwrap_or_else(|| self.default_spawn_block());
        block.is_dl = self.player_is_dl(player_id);
        block
    }

    /// Simpan blok spawn; opsional kirim RPC 68 (SetSpawnInfo
    /// native mengirim blok saja, ordering 2 — worker1 §4).
    pub fn apply_spawn_info(&mut self, player_id: u16, mut block: SetSpawnInfo, send_rpc68: bool) {
        block.is_dl = self.player_is_dl(player_id);
        if let Some(s) = self.pool.get_mut(player_id) {
            s.spawn_block = Some(block.clone());
        } else {
            return;
        }
        if send_rpc68 {
            let mut bs = BitStream::new();
            block.encode(&mut bs);
            self.send_rpc(player_id, 68, bs.as_bytes().to_vec());
        }
    }

    /// Mulai spawn: terapkan blok ke slot, set spawn-pending, kirim
    /// RPC 22 per senjata nonzero (worker1 §4). `OnPlayerSpawn`
    /// menyusul saat spawn terkonfirmasi sync/RPC 52.
    pub fn begin_spawn(&mut self, player_id: u16) {
        let block = self.spawn_block_for(player_id);
        let Some(s) = self.pool.get_mut(player_id) else {
            return;
        };
        s.pos = block.spawn;
        s.angle = block.z_angle;
        s.health = 100.0;
        s.armour = 0.0;
        s.skin = block.model_id;
        s.custom_skin = block.custom_model_id;
        s.team = block.team_id;
        s.weapons = [(0, 0); 13];
        for i in 0..3 {
            let weapon = block.weapons[i];
            if weapon != 0 {
                if let Some(slot_idx) = weapon_slot_of(weapon) {
                    s.weapons[slot_idx] = (weapon as u8, block.ammos[i]);
                }
            }
        }
        s.vehicle_id = None;
        s.state = PlayerState::Spawned;
        s.spawn_pending = true;
        for i in 0..3 {
            let weapon = block.weapons[i];
            if weapon != 0 && weapon_slot_of(weapon).is_some() {
                let mut bs = BitStream::new();
                bs.write_i32(weapon as i32);
                bs.write_i32(block.ammos[i] as i32);
                self.send_rpc(player_id, 22, bs.as_bytes().to_vec());
            }
        }
    }

    /// Native SpawnPlayer: mulai spawn + RPC 129 u32=2 channel 2
    /// rel9 (worker1 §4). BUKAN RPC 52 — aliran asli tidak
    /// memakainya (Fase 4d).
    pub fn request_native_spawn(&mut self, player_id: u16) {
        self.begin_spawn(player_id);
        let (channel, reliability) = samp_server_net::sendrpc::spawn_player_ordering();
        self.send_rpc_ordered(
            player_id,
            129,
            encode_spawn_player().as_bytes().to_vec(),
            channel,
            reliability,
        );
    }

    /// Balas RPC 128: selectable u8 + blok spawn (rel8 kanonis).
    pub fn reply_request_class(&mut self, player_id: u16, selectable: u8) {
        let resp = RequestClassResponse {
            selectable,
            spawn: self.spawn_block_for(player_id),
        };
        let mut bs = BitStream::new();
        resp.encode(&mut bs);
        self.send_rpc(player_id, 128, bs.as_bytes().to_vec());
    }

    /// Balas RPC 129 request: u8 allow (rel8 kanonis).
    pub fn reply_request_spawn(&mut self, player_id: u16, allow: bool) {
        self.send_rpc(
            player_id,
            129,
            encode_request_spawn_response(allow).as_bytes().to_vec(),
        );
    }

    /// Konfirmasi spawn: konsumsi spawn-pending sekali dan emit
    /// `PlayerSpawned` (→ `OnPlayerSpawn`).
    pub fn confirm_spawn(&mut self, player_id: u16) {
        if let Some(s) = self.pool.get_mut(player_id) {
            if s.spawn_pending {
                s.spawn_pending = false;
                self.events.push(GameEvent::PlayerSpawned { id: player_id });
            }
        }
    }

    /// Tandai pemain mati (RPC 53): state Wasted + bersihkan
    /// spawn-pending SEBELUM callback `OnPlayerDeath` berjalan
    /// (store→callback, worker1 §4). Core kematian binary
    /// `0x80cb220` juga mengirim RPC 166 (u16) ke semua pemain
    /// lain dan men-stream-out semua pickup untuk yang mati
    /// (`0x80cb1c0`) — streamer akan men-stream-in kembali
    /// pickup sesudah respawn. Urutan callback vs RPC 166
    /// menyimpang dari binary (callback Rust berjalan sesudah
    /// pemrosesan paket; binary inline) — tercatat.
    pub fn mark_player_dead(&mut self, player_id: u16) {
        if let Some(s) = self.pool.get_mut(player_id) {
            s.state = PlayerState::Wasted;
            s.spawn_pending = false;
            s.health = 0.0;
            s.sync_updated = 0;
        }
        let mut bs = BitStream::new();
        bs.write_u16(player_id);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            if pid != player_id {
                self.send_rpc(pid, 166, payload.clone());
            }
        }
        let pickups: Vec<u16> = self
            .pool
            .get(player_id)
            .map(|s| s.streamed_pickups.iter().copied().collect())
            .unwrap_or_default();
        for pickup in pickups {
            let mut bs = BitStream::new();
            bs.write_i32(i32::from(pickup));
            self.send_rpc(player_id, 63, bs.as_bytes().to_vec());
            if let Some(s) = self.pool.get_mut(player_id) {
                s.streamed_pickups.remove(&pickup);
            }
            self.events.push(GameEvent::Stream(StreamEvent::PickupStreamOut {
                viewer: player_id,
                pickup,
            }));
        }
    }

    /// Core damage kendaraan binary `0x814bb90` (TERAMATI
    /// W7-2): tulis damage + relay RPC 106 ke pen-stream
    /// kendaraan. `sender = Some(pid)` (laporan client):
    /// relay ke pen-stream selain pengirim. `sender = None`
    /// (native `UpdateVehicleDamageStatus`): relay ke semua
    /// pen-stream, tanpa callback. `false` bila kendaraan
    /// tidak ada.
    pub fn set_vehicle_damage(
        &mut self,
        vehicle_id: u16,
        sender: Option<u16>,
        panels: u32,
        doors: u32,
        lights: u8,
        tires: u8,
    ) -> bool {
        let Some(v) = self.entities.vehicles.get_mut(vehicle_id) else {
            return false;
        };
        v.damage_panels = panels;
        v.damage_doors = doors;
        v.damage_lights = lights;
        v.damage_tires = tires;
        let mut bs = BitStream::new();
        bs.write_u16(vehicle_id);
        bs.write_u32(panels);
        bs.write_u32(doors);
        bs.write_u8(lights);
        bs.write_u8(tires);
        let relay = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            if Some(pid) != sender
                && self
                    .pool
                    .get(pid)
                    .is_some_and(|s| s.streamed_vehicles.contains(&vehicle_id))
            {
                self.send_rpc(pid, 106, relay.clone());
            }
        }
        true
    }

    /// RPC 106 C→S: payload u16 vehicleid, u32 panels, u32
    /// doors, u8 lights, u8 tires (TERAMATI handler
    /// `0x80b1020`). Gate binary: game berjalan, kendaraan ada,
    /// dan pengirim = pengemudi kendaraan (`veh+0x6a`); di Rust
    /// pengemudi = slot state Driver dengan vehicle_id sama.
    /// `true` = gate lolos + damage ditulis (pemanggil
    /// meneruskan `OnVehicleDamageStatusUpdate` hanya saat
    /// `true` — callback binary menyusul core hanya untuk
    /// laporan client yang lolos gate).
    fn handle_vehicle_damage_rpc(&mut self, sender: u16, payload: &[u8]) -> bool {
        if payload.len() < 12 || !self.run_state.allows_gated_handlers() {
            return false;
        }
        let vehicle_id = u16::from_le_bytes([payload[0], payload[1]]);
        let panels = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
        let doors = u32::from_le_bytes([payload[6], payload[7], payload[8], payload[9]]);
        let lights = payload[10];
        let tires = payload[11];
        let is_driver = self.pool.get(sender).is_some_and(|s| {
            s.state == PlayerState::Driver && s.vehicle_id == Some(vehicle_id)
        });
        if !is_driver {
            return false;
        }
        self.set_vehicle_damage(vehicle_id, Some(sender), panels, doors, lights, tires)
    }

    /// Cari player id dari alamat socket (ip + port).
    pub fn player_id_for_addr(&self, addr: SocketAddr) -> Option<u16> {
        let IpAddr::V4(ip) = addr.ip() else {
            return None;
        };
        self.pool.connected_ids().into_iter().find(|&id| {
            self.pool
                .get(id)
                .map(|s| s.ip == ip && s.port == addr.port())
                .unwrap_or(false)
        })
    }

    /// Sinkronkan cermin query + IP RCON di `RakNetServer` dari pool.
    /// `query_players` memuat SEMUA pemain terhubung (termasuk NPC —
    /// count opcode `i` menghitung NPC, Q-16); builder `c`/`d` crate 1
    /// menyaring NPC sendiri.
    pub fn sync_net_mirrors(&self, net: &mut RakNetServer) {
        let mut players = Vec::new();
        let mut ips = Vec::new();
        for id in self.pool.connected_ids() {
            if let Some(s) = self.pool.get(id) {
                players.push(QueryPlayer {
                    // Wire `d` memakai id u8 — id ≥ 256 terpotong
                    // (format TERAMATI `[id u8]`).
                    id: s.id as u8,
                    name: String::from_utf8_lossy(&s.name).into_owned(),
                    score: s.score,
                    ping: s.ping as i32,
                    is_npc: s.is_npc,
                });
                ips.push((s.id, s.ip));
            }
        }
        net.query_players = players;
        net.query_player_ips = ips;
    }

    /// Kosongkan antrean SPSC crate 2 dan proses tiap paket.
    pub fn drain_game_queue(&mut self, net: &mut RakNetServer) {
        let queue = std::mem::take(&mut net.game_queue);
        for (src, bytes) in queue {
            self.handle_game_packet(net, src, &bytes);
        }
        self.sync_net_mirrors(net);
    }

    /// Dispatch satu paket dari `game_queue` berdasarkan byte pertama.
    fn handle_game_packet(&mut self, net: &mut RakNetServer, src: SocketAddr, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let id = bytes[0];
        match id {
            // `{0x18}` — game layer menerima koneksi. Jalur net
            // meng-enqueue persis 1 byte `vec![0x18]` (Fase 4d
            // BUG-N2); bentuk 3 byte dipertahankan untuk test lama.
            0x18 if bytes.len() == 1 || bytes.len() == 3 => {
                net.game_layer_accepted_connection(src, bytes.to_vec(), PENDING_ENTRY_EXPIRY_SECS);
            }
            // `0x22` — peer mencapai state 8.
            0x22 => {
                self.events.push(GameEvent::PeerConnected { addr: src });
            }
            // Disconnect 1 byte (crate 2 sudah menutup record).
            0x1d | 0x1f | 0x24 if bytes.len() == 1 => {
                self.handle_disconnect(net, src, id);
            }
            // RPC 25 (player) / 54 (NPC).
            25 | 54 => {
                self.handle_connect(net, src, &bytes[1..], id == 54);
            }
            // RPC 181/182 — permintaan file (payload u32 checksum).
            181 | 182 if bytes.len() == 5 => {
                self.handle_file_request(net, src, id, &bytes[1..]);
            }
            // RPC 184 — selesai download.
            184 => {
                self.handle_finish_download(net, src);
            }
            // Paket sync mentah 200–212 (208 write-only → abaikan bila masuk).
            200..=212 => {
                self.handle_sync_packet(net, src, id, &bytes[1..]);
            }
            // RPC 52 C->S: konfirmasi spawn client (konsumsi
            // spawn-pending; tanpa pending diabaikan). Server TIDAK
            // pernah mengirim RPC 52 (Fase 4d/5).
            52 => {
                if let Some(pid) = self.player_id_for_addr(src) {
                    self.confirm_spawn(pid);
                }
            }
            // RPC 53 death: tandai Wasted dulu, lalu teruskan ke
            // crate 4 untuk `OnPlayerDeath` (store→callback).
            53 => {
                if let Some(pid) = self.player_id_for_addr(src) {
                    self.mark_player_dead(pid);
                    self.events.push(GameEvent::UnhandledRpc {
                        player_id: pid,
                        rpc_id: id,
                        payload: bytes[1..].to_vec(),
                    });
                }
            }
            // RPC 106 UpdateVehicleDamageStatus (C→S): handler
            // binary `0x80b1020` — gate game berjalan + pengirim
            // adalah pengemudi kendaraan; tulis damage + relay
            // RPC 106 ke pen-stream kendaraan selain pengirim
            // (core `0x814bb90`; callback
            // `OnVehicleDamageStatusUpdate` diteruskan crate 4
            // lewat UnhandledRpc).
            106 => {
                if let Some(pid) = self.player_id_for_addr(src) {
                    // Callback OnVehicleDamageStatusUpdate hanya
                    // untuk laporan yang lolos gate handler
                    // (game berjalan + pengirim pengemudi).
                    if self.handle_vehicle_damage_rpc(pid, &bytes[1..]) {
                        self.events.push(GameEvent::UnhandledRpc {
                            player_id: pid,
                            rpc_id: id,
                            payload: bytes[1..].to_vec(),
                        });
                    }
                }
            }
            // Paket handshake dari pengirim tak dikenal — tujuan
            // game-layer-nya BELUM TERBUKTI; abaikan diam-diam.
            0x27 | 0x37 => {}
            // RPC game lain → crate 4.
            _ => {
                if let Some(pid) = self.player_id_for_addr(src) {
                    self.events.push(GameEvent::UnhandledRpc {
                        player_id: pid,
                        rpc_id: id,
                        payload: bytes[1..].to_vec(),
                    });
                }
            }
        }
    }

    /// Disconnect: cleanup slot + log `[part]` + broadcast RPC 138.
    fn handle_disconnect(&mut self, net: &mut RakNetServer, src: SocketAddr, pkt: u8) {
        let Some(pid) = self.player_id_for_addr(src) else {
            return;
        };
        let Some(slot) = self.pool.remove_player(pid) else {
            return;
        };
        self.downloads.remove(&pid);
        self.redirects.remove_redirect(pid);
        net.set_slot_taken(pid, false);
        net.set_name_taken(&slot.name, false);
        net.set_npc_count(self.pool.npc_count());
        let reason = DisconnectReason::from_packet_byte(pkt);
        let name = String::from_utf8_lossy(&slot.name).into_owned();
        let code = reason.as_log_code(0);
        if slot.is_npc {
            self.logs.push(format!(
                "[npc:part] {name} has left the server ({pid}:{code})"
            ));
        } else {
            self.logs
                .push(format!("[part] {name} has left the server ({pid}:{code})"));
        }
        // Stream-out pemain yang pergi dari semua viewer (jalur
        // out binary saat ptr pemain null: RPC 163 + callback
        // OnPlayerStreamOut); syncer kendaraan diserahkan ke
        // pen-stream lain.
        for viewer in self.pool.connected_ids() {
            let was_streamed = self
                .pool
                .get_mut(viewer)
                .is_some_and(|s| s.streamed_players.remove(&pid));
            if was_streamed {
                let out = encode_player_stream_out(pid);
                self.send_rpc(viewer, 163, out.as_bytes().to_vec());
                self.events.push(GameEvent::Stream(StreamEvent::PlayerStreamOut {
                    viewer,
                    other: pid,
                }));
            }
        }
        for vid in self.entities.vehicles.occupied_ids() {
            let needs_handover = self
                .entities
                .vehicles
                .get(vid)
                .is_some_and(|v| v.syncer == Some(pid));
            if needs_handover {
                let next = self.pool.connected_ids().into_iter().find(|other| {
                    self.pool
                        .get(*other)
                        .is_some_and(|s| s.streamed_vehicles.contains(&vid))
                });
                if let Some(v) = self.entities.vehicles.get_mut(vid) {
                    v.syncer = next;
                }
            }
        }
        self.events.push(GameEvent::PlayerDisconnected {
            id: pid,
            reason,
            name,
        });
        let quit = encode_player_quit(pid, code);
        self.outbox.extend(send_rpc_broadcast_except_auto(
            &self.pool,
            pid,
            138,
            quit.as_bytes(),
        ));
    }

    /// Connect RPC 25/54: buat slot + log `[join]` + RPC 137/139 + artwork sync.
    fn handle_connect(
        &mut self,
        net: &mut RakNetServer,
        src: SocketAddr,
        payload: &[u8],
        is_npc: bool,
    ) {
        let IpAddr::V4(src_ip) = src.ip() else {
            return;
        };
        // Identitas client untuk GetPlayerVersion/gpci (Fase 6):
        // VersionString ternormalisasi + serial (Key) RPC 25;
        // NPC RPC 54 tanpa keduanya → VersionString "npc"
        // (TERAMATI handler NPC, auth.rs), serial kosong.
        // Nomor versi (4057/4062) menentukan varian wire
        // per-penerima (Fase 6 kompat 037): gate net sudah
        // memvalidasi versi + token sebelum paket sampai sini.
        let (name, version_string, client_serial, client_version) = if is_npc {
            let mut bs = BitStream::from_bytes(payload, true);
            match NpcConnect::decode(&mut bs) {
                Some(n) => (n.name.clone(), b"npc".to_vec(), Vec::new(), n.version),
                None => return,
            }
        } else {
            let mut bs = BitStream::from_bytes(payload, true);
            match PlayerConnect::decode(&mut bs) {
                Some(p) => {
                    // Gate net sudah menolak VersionString >24;
                    // normalisasi defensif: kosong → "unknown".
                    let vs = samp_server_net::auth::normalize_version_string(&p.version_string)
                        .unwrap_or_else(|| b"unknown".to_vec());
                    let serial = canonical_client_serial(&p.key);
                    // AddPlayer 0x80dbc70 (TERAMATI Fase 6)
                    // menolak serial strlen>99 dan version
                    // strlen>23 (slot 101/25) → handler menutup
                    // koneksi tanpa slot. Cerminkan di sini.
                    if serial.len() > 99 || vs.len() > 23 {
                        self.logs.push(format!(
                            "Connect ditolak AddPlayer (serial {} char, version {} char) dari {src}.",
                            serial.len(),
                            vs.len()
                        ));
                        net.close_peer(src);
                        return;
                    }
                    (p.name.clone(), vs, serial, p.version)
                }
                None => return,
            }
        };
        // Gate NPC cap (defensif — crate 2 sudah meng-gate reason 4).
        if is_npc && !self.npc.can_accept_npc(&self.pool) {
            self.logs.push(format!(
                "NPC connect ditolak: maxnpc tercapai ({}).",
                self.config.max_npc
            ));
            return;
        }
        let id = match self.pool.add_player(&name, src_ip, src.port(), is_npc) {
            Ok(id) => id,
            Err(e) => {
                self.logs.push(format!(
                    "Gagal membuat slot player {:?}: {e:?}.",
                    String::from_utf8_lossy(&name)
                ));
                return;
            }
        };
        if let Some(slot) = self.pool.get_mut(id) {
            slot.version_string = version_string;
            slot.client_serial = client_serial;
            slot.client_version = client_version;
            slot.is_dl =
                client_version == samp_server_protocol::rpc::CLIENT_VERSION_03DL;
        }
        // Objek global dikirim semua ke pemain baru (join binary
        // `0x80c8b00`/`0x80d3300`); label/pickup/aktor menyusul
        // lewat streamer tick.
        self.send_all_objects_to(id);
        net.set_slot_taken(id, true);
        net.set_name_taken(&name, true);
        net.set_npc_count(self.pool.npc_count());
        let name_str = String::from_utf8_lossy(&name).into_owned();
        if is_npc {
            self.logs.push(format!(
                "[npc:join] {name_str} has joined the server ({id}:{src_ip})"
            ));
        } else {
            self.logs.push(format!(
                "[join] {name_str} has joined the server ({id}:{src_ip})"
            ));
        }
        self.events.push(GameEvent::PlayerConnected { id, is_npc });
        // RPC 137 PlayerJoin: broadcast ke pemain lain (INFERENSI
        // open.mp `onPeerConnect`).
        let colour = self.pool.get(id).map(|s| s.colour_rgba).unwrap_or(0);
        let join = encode_player_join(id, colour, is_npc, &name);
        self.outbox.extend(send_rpc_broadcast_except_auto(
            &self.pool,
            id,
            137,
            join.as_bytes(),
        ));
        // RPC 137 semua pemain yang sudah ada → pemain baru.
        for other in self.pool.connected_ids() {
            if other == id {
                continue;
            }
            let Some(o) = self.pool.get(other) else {
                continue;
            };
            let oj = encode_player_join(other, o.colour_rgba, o.is_npc, &o.name);
            if let Some(s) = send_rpc_single_auto(&self.pool, true, id, 137, oj.as_bytes().to_vec())
            {
                self.outbox.push(s);
            }
        }
        // Artwork sync `0x80b7030` SEBELUM RPC 139 (urutan wire
        // asli: 179 lalu 139 — audit Fase 5): state byte 1 → semua
        // ModelInfo (state 2 → + RPC 40; arti 1 vs 2 BELUM, A-05).
        // Fase 6: hanya client DL — client 037 tidak punya handler
        // RPC 179/40 artwork (open.mp menyaring `getClientVersion()
        // == 0.3DL`; server DL asli menolak 037 di gate versi,
        // server unified ini menerima 037 tanpa artwork).
        let state_byte = self.pool.get(id).map(|s| s.state_byte).unwrap_or(1);
        let client_is_dl = self.pool.get(id).is_some_and(|s| s.is_dl);
        let artwork_actions = if client_is_dl {
            artwork_sync_for_player(&self.models, state_byte)
        } else {
            Vec::new()
        };
        for action in artwork_actions {
            match action {
                ArtworkSyncAction::SendModelInfo(mr) => {
                    let mut bs = BitStream::new();
                    mr.encode(&mut bs);
                    if let Some(s) =
                        send_rpc_single_auto(&self.pool, true, id, 179, bs.as_bytes().to_vec())
                    {
                        self.outbox.push(s);
                    }
                }
                ArtworkSyncAction::SendRpc40 => {
                    let bs = encode_player_close();
                    if let Some(s) =
                        send_rpc_single_auto(&self.pool, true, id, 40, bs.as_bytes().to_vec())
                    {
                        self.outbox.push(s);
                    }
                }
            }
        }
        // RPC 60 tick saat connect, lalu RPC 139 PlayerInit.
        self.send_rpc(id, 60, (self.last_tick_ms as u32).to_le_bytes().to_vec());
        let init = self.player_init_for(id);
        let init_bs = encode_player_init(&init);
        if let Some(s) =
            send_rpc_single_auto(&self.pool, true, id, 139, init_bs.as_bytes().to_vec())
        {
            self.outbox.push(s);
        }
    }

    /// Buat NPC internal dari `ConnectNPC(name, script)` (Fase 6).
    ///
    /// Server asli menjalankan proses `samp-npc` eksternal yang
    /// connect via RPC 54 dan mengeksekusi script AMX NPC-nya
    /// sendiri (callback `OnNPC*`, playback `.rec`). Di sini NPC
    /// dibuat sebagai slot pool tanpa peer jaringan
    /// (`127.0.0.1:0` — paket Framed ke alamat tanpa record
    /// dibuang net, jadi RPC ke NPC aman): gate `maxnpc` +
    /// validasi nama sama dengan jalur RPC 54, event
    /// `PlayerConnected` → `OnPlayerConnect`, RPC 137 join ke
    /// pemain lain. Script AMX NPC dieksekusi in-process
    /// (W7-4, whitelist native samp-npc) dan NPC juga bisa
    /// digerakkan gamemode lewat native pemain biasa
    /// (`SetPlayerPos`, `ApplyAnimation`, dst.) dan terlihat
    /// lewat stream-in + relay 207 sintetis
    /// ([`GameLayer::npc_synthetic_sync_tick`]). Spawn dilakukan
    /// [`GameLayer::spawn_internal_npc`] sesudah `OnPlayerConnect`
    /// berjalan (agar `SetSpawnInfo` di callback berlaku).
    /// `None` bila gate/nama gagal (log ditulis).
    pub fn create_internal_npc(
        &mut self,
        net: &mut RakNetServer,
        name: &[u8],
        script: &str,
    ) -> Option<u16> {
        if !self.npc.can_accept_npc(&self.pool) {
            self.logs.push(format!(
                "ConnectNPC ditolak: maxnpc tercapai ({}).",
                self.config.max_npc
            ));
            return None;
        }
        let id = match self
            .pool
            .add_player(name, std::net::Ipv4Addr::LOCALHOST, 0, true)
        {
            Ok(id) => id,
            Err(e) => {
                self.logs.push(format!(
                    "ConnectNPC gagal membuat slot {:?}: {e:?}.",
                    String::from_utf8_lossy(name)
                ));
                return None;
            }
        };
        if let Some(slot) = self.pool.get_mut(id) {
            slot.npc_script = Some(script.to_string());
            slot.version_string = b"npc".to_vec();
            slot.client_version = if self.config.is_dl {
                samp_server_protocol::rpc::CLIENT_VERSION_03DL
            } else {
                samp_server_protocol::rpc::CLIENT_VERSION_037
            };
            slot.is_dl = self.config.is_dl;
        }
        net.set_slot_taken(id, true);
        net.set_name_taken(name, true);
        net.set_npc_count(self.pool.npc_count());
        let name_str = String::from_utf8_lossy(name).into_owned();
        self.logs.push(format!(
            "[npc:join] {name_str} has joined the server ({id}:127.0.0.1)"
        ));
        self.events.push(GameEvent::PlayerConnected { id, is_npc: true });
        let colour = self.pool.get(id).map(|s| s.colour_rgba).unwrap_or(0);
        let join = encode_player_join(id, colour, true, name);
        self.outbox.extend(send_rpc_broadcast_except_auto(
            &self.pool,
            id,
            137,
            join.as_bytes(),
        ));
        Some(id)
    }

    /// Spawn NPC internal: terapkan blok spawn (class/SetSpawnInfo
    /// yang sudah disalin server) lalu konfirmasi langsung —
    /// tidak ada client yang mengonfirmasi via sync/RPC 52.
    /// Emit `PlayerSpawned` → `OnPlayerSpawn`; state `OnFoot`
    /// agar relay 207 sintetis berjalan.
    pub fn spawn_internal_npc(&mut self, player_id: u16) {
        let ready = self
            .pool
            .get(player_id)
            .is_some_and(|s| s.npc_script.is_some() && s.state == PlayerState::None);
        if !ready {
            return;
        }
        self.begin_spawn(player_id);
        self.confirm_spawn(player_id);
        if let Some(s) = self.pool.get_mut(player_id) {
            s.state = PlayerState::OnFoot;
            s.npc_last_sync_ms = 0;
        }
    }

    /// Mulai playback `.rec` NPC internal (Fase 7 W7-4; native
    /// `StartRecordingPlayback` script NPC). Rekaman lama (bila
    /// ada) diganti. `false` bila slot bukan NPC internal.
    pub fn start_npc_playback(
        &mut self,
        player_id: u16,
        recording: crate::npc::Recording,
        now_ms: u64,
    ) -> bool {
        let is_npc = self
            .pool
            .get(player_id)
            .is_some_and(|s| s.npc_script.is_some());
        if !is_npc {
            return false;
        }
        self.npc_playbacks
            .insert(player_id, crate::npc::NpcPlayback::new(recording, now_ms));
        true
    }

    /// Hentikan playback NPC (`StopRecordingPlayback`): tanpa
    /// event selesai (hanya selesai alami yang memicu
    /// `OnRecordingPlaybackEnd` — INFERENSI samp-npc).
    pub fn stop_npc_playback(&mut self, player_id: u16) {
        self.npc_playbacks.remove(&player_id);
    }

    /// Pause playback NPC (`PauseRecordingPlayback`).
    pub fn pause_npc_playback(&mut self, player_id: u16, now_ms: u64) {
        if let Some(pb) = self.npc_playbacks.get_mut(&player_id) {
            pb.pause(now_ms);
        }
    }

    /// Resume playback NPC (`ResumeRecordingPlayback`).
    pub fn resume_npc_playback(&mut self, player_id: u16, now_ms: u64) {
        if let Some(pb) = self.npc_playbacks.get_mut(&player_id) {
            pb.resume(now_ms);
        }
    }

    /// Apakah NPC sedang playback (termasuk pause).
    pub fn npc_playback_active(&self, player_id: u16) -> bool {
        self.npc_playbacks.contains_key(&player_id)
    }

    /// Terapkan satu frame playback ke slot/kendaraan NPC
    /// (Fase 7 W7-4). Frame onfoot menulis FootSync langsung
    /// (keys/LR/UD rekaman ikut ter-relay); frame driver
    /// menggerakkan kendaraan yang dinaiki NPC (atau kendaraan
    /// frame bila NPC belum di kendaraan dan kendaraan itu ada
    /// — cermin packet 200 client NPC asli) + VehicleSync.
    fn apply_npc_playback_frame(&mut self, pid: u16, frame: crate::npc::RecFrame, now_ms: u64) {
        match frame {
            crate::npc::RecFrame::OnFoot(f) => {
                let mut sync = f.to_foot_sync();
                if let Some(slot) = self.pool.get_mut(pid) {
                    slot.pos = f.position;
                    slot.angle = f.angle.rem_euclid(360.0);
                    slot.quat = sync.rotation;
                    // R4a: frame TIDAK menimpa health/armour
                    // slot — damage bullet yang sudah diterapkan
                    // tidak boleh pulih oleh frame berikutnya.
                    // Byte sync mengikuti health/armour slot.
                    sync.health_armour = (slot.health, slot.armour);
                    slot.keys = sync.keys32();
                    slot.npc_weapon = f.weapon_additional_key & 0x3F;
                    slot.npc_special_action = f.special_action;
                    slot.vehicle_id = None;
                    slot.state = PlayerState::OnFoot;
                    slot.last_foot_sync = Some(sync);
                    slot.sync_updated = 1;
                    slot.npc_last_sync_ms = now_ms;
                }
            }
            crate::npc::RecFrame::Vehicle(vs) => {
                // Kendaraan target: yang sedang dinaiki NPC bila
                // ada, selain itu vehicleId frame (samp-npc
                // mengirim packet 200 apa adanya).
                let current = self.pool.get(pid).and_then(|s| s.vehicle_id);
                let target = current.unwrap_or(vs.vehicle_id);
                if self.entities.vehicles.get(target).is_none() {
                    // Kendaraan tidak ada: gerakkan slot saja
                    // (NPC tetap terlihat bergerak onfoot).
                    if let Some(slot) = self.pool.get_mut(pid) {
                        slot.pos = vs.position;
                        slot.angle = facing_angle_degrees(vs.rotation);
                        slot.quat = vs.rotation;
                    }
                    return;
                }
                if let Some(v) = self.entities.vehicles.get_mut(target) {
                    v.driver_id = Some(pid);
                    v.pos = vs.position;
                    v.velocity = vs.velocity;
                    v.health = vs.health;
                    v.siren = vs.siren != 0;
                    v.trailer_id = vs.trailer_id;
                    v.angle = facing_angle_degrees(vs.rotation);
                    if v.health <= 0.0 {
                        v.killer_id = pid;
                    }
                }
                let mut sync = vs;
                sync.vehicle_id = target;
                if let Some(slot) = self.pool.get_mut(pid) {
                    slot.pos = sync.position;
                    slot.quat = sync.rotation;
                    slot.angle = facing_angle_degrees(sync.rotation);
                    // R4a: sama seperti onfoot — health/armour
                    // slot menang atas byte rekaman.
                    sync.player_health_armour = (slot.health, slot.armour);
                    slot.keys = sync.keys32();
                    slot.vehicle_id = Some(target);
                    slot.seat_id = 0;
                    slot.state = PlayerState::Driver;
                    slot.last_vehicle_sync = Some(sync);
                    slot.sync_updated = 2;
                    slot.npc_last_sync_ms = now_ms;
                }
            }
        }
    }

    /// Deteksi transisi okupansi kendaraan NPC internal
    /// (Fase 7 W7-4): bandingkan `(vehicle_id, seat_id)` slot
    /// dengan tick sebelumnya; emit `NpcEnterVehicle` /
    /// `NpcExitVehicle`. Okupansi ditulis crate server dari
    /// store script (`PutPlayerInVehicle`) atau frame playback
    /// driver.
    fn npc_vehicle_transition_tick(&mut self, pid: u16) {
        let Some(slot) = self.pool.get(pid) else {
            self.npc_prev_vehicle.remove(&pid);
            return;
        };
        if slot.npc_script.is_none() {
            return;
        }
        let cur = (slot.vehicle_id, slot.seat_id);
        let prev = self.npc_prev_vehicle.insert(pid, cur);
        let Some(prev) = prev else {
            return; // tick pertama: baseline, tanpa event
        };
        if prev == cur {
            return;
        }
        if let Some(old_vid) = prev.0 {
            if cur.0 != Some(old_vid) {
                self.events.push(GameEvent::NpcExitVehicle {
                    id: pid,
                    vehicle_id: old_vid,
                });
            }
        }
        if let Some(vid) = cur.0 {
            if prev.0 != Some(vid) || prev.1 != cur.1 {
                self.events.push(GameEvent::NpcEnterVehicle {
                    id: pid,
                    vehicle_id: vid,
                    seat_id: cur.1,
                });
            }
        }
    }

    /// Sync sintetis NPC internal: bangun sync dari state slot
    /// dan tandai `sync_updated` agar
    /// [`GameLayer::broadcast_sync_tick`] me-relay ke
    /// pen-stream NPC — persis jalur pemain asli.
    ///
    /// Fase 6: onfoot 207 (change-triggered + heartbeat
    /// 200 ms, velocity dari delta posisi). Fase 7 (W7-4):
    /// playback `.rec` diterapkan lebih dulu (frame menulis
    /// sync-nya sendiri), lalu NPC driver/penumpang
    /// disintesis packet 200/211 dari slot + entitas
    /// kendaraan ([`crate::npc::synthesize_vehicle_sync`] /
    /// [`crate::npc::synthesize_passenger_sync`]), dan
    /// transisi okupansi kendaraan dideteksi untuk event
    /// enter/exit. Kematian health≤0 (SetPlayerHealth/damage
    /// script) → RPC 53 sintetis reason 255 killer INVALID;
    /// damage bullet pemain lain ditangani handler bullet
    /// (reason = weapon, killer = penembak).
    /// Bersihkan okupansi kendaraan NPC yang mati: slot
    /// vehicle/seat + `vehicle.driver_id` (jangan tinggal
    /// basi — freeze SetVehiclePos R3 membaca driver_id).
    /// Event exit sesudah death: transisi tick berikutnya
    /// tetap emit NpcExitVehicle; urutan exit-vs-death
    /// terhadap samp-npc asli BELUM TERBUKTI.
    fn clear_npc_vehicle_on_death(&mut self, pid: u16) {
        let vid = self.pool.get(pid).and_then(|s| s.vehicle_id);
        if let Some(vid) = vid {
            if let Some(v) = self.entities.vehicles.get_mut(vid) {
                if v.driver_id == Some(pid) {
                    v.driver_id = None;
                }
            }
        }
        if let Some(slot) = self.pool.get_mut(pid) {
            slot.vehicle_id = None;
            slot.seat_id = 0;
        }
    }

    fn npc_synthetic_sync_tick(&mut self, now_ms: u64) {
        // Playback milik NPC yang sudah disconnect dibuang.
        let connected = self.pool.connected_ids();
        self.npc_playbacks.retain(|pid, _| {
            connected.contains(pid)
                && self
                    .pool
                    .get(*pid)
                    .is_some_and(|s| s.npc_script.is_some())
        });
        for pid in connected {
            let is_npc = self
                .pool
                .get(pid)
                .is_some_and(|s| s.npc_script.is_some());
            if !is_npc {
                continue;
            }
            // Playback: terapkan frame jatuh tempo (menulis
            // sync sendiri); selesai alami → event.
            let mut playback_applied = false;
            let (due_frame, playback_finished) = match self.npc_playbacks.get_mut(&pid) {
                Some(pb) => (pb.advance(now_ms), pb.is_finished()),
                None => (None, false),
            };
            if let Some(frame) = due_frame {
                self.apply_npc_playback_frame(pid, frame, now_ms);
                playback_applied = true;
            }
            if playback_finished {
                self.npc_playbacks.remove(&pid);
                self.events.push(GameEvent::NpcPlaybackEnded { id: pid });
            }
            self.npc_vehicle_transition_tick(pid);
            if playback_applied {
                continue;
            }
            // Salin field yang dibutuhkan dulu (borrow slot
            // tidak boleh hidup melewati panggilan &mut self).
            let snap = {
                let Some(s) = self.pool.get(pid) else {
                    continue;
                };
                if !matches!(
                    s.state,
                    PlayerState::OnFoot
                        | PlayerState::Spawned
                        | PlayerState::Driver
                        | PlayerState::Passenger
                ) {
                    continue;
                }
                (
                    s.state,
                    s.spawn_pending,
                    s.health,
                    s.armour,
                    s.pos,
                    s.angle,
                    s.npc_weapon,
                    s.npc_animation_id,
                    s.npc_animation_flags,
                    s.npc_special_action,
                    s.npc_last_sync_ms,
                    s.last_foot_sync.clone(),
                    s.vehicle_id,
                )
            };
            let (
                state,
                spawn_pending,
                health,
                armour,
                pos,
                angle,
                npc_weapon,
                npc_animation_id,
                npc_animation_flags,
                npc_special_action,
                npc_last_sync_ms,
                prev,
                vehicle_id,
            ) = snap;
            // Respawn via SpawnPlayer native: spawn-pending tanpa
            // client yang mengonfirmasi — konfirmasi di sini agar
            // OnPlayerSpawn terpanggil (spawn awal dikonfirmasi
            // spawn_internal_npc).
            if spawn_pending {
                self.confirm_spawn(pid);
            }
            // Kematian NPC: health 0 → jalur death yang sama
            // dengan RPC 53 client (Wasted + OnPlayerDeath
            // reason 255, killer INVALID).
            if health <= 0.0 {
                self.mark_player_dead(pid);
                self.clear_npc_vehicle_on_death(pid);
                self.npc_playbacks.remove(&pid);
                self.events.push(GameEvent::UnhandledRpc {
                    player_id: pid,
                    rpc_id: 53,
                    payload: vec![255, 0xFF, 0xFF],
                });
                continue;
            }
            // NPC di kendaraan (Fase 7): sintesis 200/211.
            if matches!(state, PlayerState::Driver | PlayerState::Passenger) {
                let Some(vid) = vehicle_id else {
                    continue;
                };
                let Some(vehicle) = self.entities.vehicles.get(vid).cloned() else {
                    continue;
                };
                if state == PlayerState::Driver {
                    let sync = {
                        let Some(slot) = self.pool.get(pid) else {
                            continue;
                        };
                        crate::npc::synthesize_vehicle_sync(slot, &vehicle)
                    };
                    let changed = self
                        .pool
                        .get(pid)
                        .and_then(|s| s.last_vehicle_sync.as_ref())
                        .is_none_or(|p| p != &sync);
                    // R4a: sintesis mengikuti incar_rate config
                    // (client asli dibatasi rate yang sama);
                    // sync pertama sesudah transisi segera,
                    // heartbeat tak-berubah tetap 200 ms.
                    let elapsed = now_ms.saturating_sub(npc_last_sync_ms);
                    let has_prev = self
                        .pool
                        .get(pid)
                        .is_some_and(|s| s.last_vehicle_sync.is_some());
                    if (has_prev
                        && changed
                        && elapsed < u64::from(self.config.incar_rate))
                        || (!changed && elapsed < 200)
                    {
                        continue;
                    }
                    if let Some(slot) = self.pool.get_mut(pid) {
                        slot.pos = vehicle.pos;
                        slot.angle = vehicle.angle;
                        slot.quat = sync.rotation;
                        slot.last_vehicle_sync = Some(sync);
                        slot.sync_updated = 2;
                        slot.npc_last_sync_ms = now_ms;
                    }
                } else {
                    let sync = {
                        let Some(slot) = self.pool.get(pid) else {
                            continue;
                        };
                        crate::npc::synthesize_passenger_sync(slot, &vehicle)
                    };
                    let changed = self
                        .pool
                        .get(pid)
                        .and_then(|s| s.last_passenger_sync.as_ref())
                        .is_none_or(|p| p != &sync);
                    let elapsed = now_ms.saturating_sub(npc_last_sync_ms);
                    let has_prev = self
                        .pool
                        .get(pid)
                        .is_some_and(|s| s.last_passenger_sync.is_some());
                    if (has_prev
                        && changed
                        && elapsed < u64::from(self.config.incar_rate))
                        || (!changed && elapsed < 200)
                    {
                        continue;
                    }
                    if let Some(slot) = self.pool.get_mut(pid) {
                        slot.pos = vehicle.pos;
                        slot.last_passenger_sync = Some(sync);
                        slot.sync_updated = 3;
                        slot.npc_last_sync_ms = now_ms;
                    }
                }
                continue;
            }
            let half = (angle * 0.5).to_radians();
            let quat = [half.cos(), 0.0, 0.0, half.sin()];
            let changed = prev.as_ref().is_none_or(|p| {
                p.position != pos
                    || p.rotation != quat
                    || p.health_armour != (health, armour)
                    || p.weapon() != npc_weapon & 0x3F
                    || p.animation_id != npc_animation_id
                    || p.animation_flags != npc_animation_flags
                    || p.special_action != npc_special_action
            });
            // R4a: onfoot mengikuti onfoot_rate config.
            let elapsed = now_ms.saturating_sub(npc_last_sync_ms);
            if (prev.is_some()
                && changed
                && elapsed < u64::from(self.config.onfoot_rate))
                || (!changed && elapsed < 200)
            {
                continue;
            }
            let velocity = match &prev {
                Some(p) if npc_last_sync_ms > 0 && now_ms > npc_last_sync_ms => {
                    let dt = (now_ms - npc_last_sync_ms) as f32 / 1000.0;
                    [
                        (pos[0] - p.position[0]) / dt,
                        (pos[1] - p.position[1]) / dt,
                        (pos[2] - p.position[2]) / dt,
                    ]
                }
                _ => [0.0; 3],
            };
            let sync = crate::sync::FootSync {
                left_right: 0,
                up_down: 0,
                keys: 0,
                position: pos,
                rotation: quat,
                health_armour: (health, armour),
                weapon_additional_key: npc_weapon & 0x3F,
                special_action: npc_special_action,
                velocity,
                surfing_offset: [0.0; 3],
                surfing_id: 0,
                surfing_type: crate::sync::SurfingType::None,
                animation_id: npc_animation_id,
                animation_flags: npc_animation_flags,
            };
            if let Some(slot) = self.pool.get_mut(pid) {
                slot.state = PlayerState::OnFoot;
                slot.quat = quat;
                slot.last_foot_sync = Some(sync);
                slot.sync_updated = 1;
                slot.npc_last_sync_ms = now_ms;
            }
        }
    }

    /// Bangun `PlayerInit` RPC 139 untuk `player_id` dari config.
    /// Nilai default field yang tidak berasal dari cfg adalah INFERENSI
    /// open.mp (bukan default SA-MP yang teramati).
    pub fn player_init_for(&self, player_id: u16) -> PlayerInit {
        PlayerInit {
            enable_zone_names: self.config.enable_zone_names,
            use_player_ped_anims: self.config.use_player_ped_anims,
            allow_interior_weapons: self.config.allow_interior_weapons,
            use_limit_global_chat_radius: self.config.limit_global_chat_radius.is_some(),
            limit_global_chat_radius: self.config.limit_global_chat_radius.unwrap_or(0.0),
            enable_stunt_bonus: self.config.enable_stunt_bonus,
            set_name_tag_draw_distance: self.config.name_tag_draw_distance,
            disable_interior_enter_exits: self.config.disable_interior_enter_exits,
            disable_name_tag_los: self.config.disable_name_tag_los,
            manual_vehicle_engine_and_lights: self.config.manual_vehicle_engine_and_lights,
            set_spawn_info_count: 0,
            player_id,
            show_name_tags: self.config.show_name_tags,
            show_player_markers: self.config.show_player_markers,
            set_world_time: self.config.world_time,
            set_weather: self.config.weather,
            set_gravity: self.config.gravity,
            lan_mode: self.config.lan_mode,
            set_death_drop_amount: self.config.set_death_drop_amount,
            instagib: false,
            on_foot_rate: self.config.onfoot_rate,
            in_car_rate: self.config.incar_rate,
            weapon_rate: self.config.weapon_rate,
            multiplier: 0,
            lag_compensation: self.config.lag_comp_mode,
            server_name: self.config.server_name.as_bytes().to_vec(),
            vehicle_models: [0u8; crate::sync::MAX_VEHICLE_MODELS],
            enable_vehicle_friendly_fire: self.config.enable_vehicle_friendly_fire,
        }
    }

    /// RPC 181/182: gate → lookup → StartDownload (urutan TERAMATI
    /// handler `0x80b9180`). Semua kegagalan mengirim arg0 (client
    /// error 6001) kecuali download-aktif-lain yang diam.
    fn handle_file_request(
        &mut self,
        _net: &mut RakNetServer,
        src: SocketAddr,
        rpc_id: u8,
        payload: &[u8],
    ) {
        let Some(pid) = self.player_id_for_addr(src) else {
            return;
        };
        // Fase 6: RPC 181/182 hanya dari client DL (037 tidak
        // punya jalur artwork). Permintaan dari client 037
        // diabaikan tanpa RPC 183/sesi download.
        if !self.player_is_dl(pid) {
            return;
        }
        let mut bs = BitStream::from_bytes(payload, true);
        let Some(crc) = decode_file_checksum_request(&mut bs) else {
            return;
        };
        let file_type = FileType::from_u8(if rpc_id == 181 { 1 } else { 2 });
        // State request (handler menulis requestedType/Crc + redirect=0).
        if let Some(s) = self.pool.get_mut(pid) {
            s.download_request = Some((file_type.as_u8(), crc));
            s.download_redirect_sent = false;
        }
        // Redirect tersimpan (native di luar callback) menang atas chunk.
        if let Some(url) = self.redirects.get_redirect(pid).map(str::to_string) {
            let payload = encode_arg6(file_type, crc, &url);
            self.send_rpc(pid, 183, payload);
            if let Some(s) = self.pool.get_mut(pid) {
                s.download_redirect_sent = true;
            }
            self.events.push(GameEvent::DownloadRequested {
                player_id: pid,
                file_type,
                crc,
                outcome: DownloadOutcome::Redirected,
            });
            return;
        }
        // Baca file bila model dikenal (padanan fopen StartDownload);
        // lookup/gate sesungguhnya di artwork::handle_file_request.
        let file_bytes = self.models.lookup_by_crc(crc, file_type).and_then(|entry| {
            let file_name = match file_type {
                FileType::Txd => entry.txd_name.clone(),
                _ => entry.dff_name.clone(),
            };
            let path = Path::new(&self.models.art_path).join(&file_name);
            match std::fs::read(&path) {
                Ok(b) => Some(b),
                Err(_) => {
                    self.logs
                        .push(format!("Failed to read model file: {}.", path.display()));
                    None
                }
            }
        });
        let already_active = self.downloads.contains_key(&pid);
        let outcome = handle_file_request(
            &self.models,
            pid,
            file_type,
            crc,
            &*self.download_gate,
            file_bytes,
            already_active,
            ARTWORK_FAITHFUL_TRUNCATION,
        );
        let event_outcome = match outcome {
            FileRequestOutcome::Started {
                start_payload,
                session,
            } => {
                self.downloads.insert(pid, session);
                self.send_rpc(pid, 183, start_payload);
                DownloadOutcome::Started
            }
            FileRequestOutcome::Redirected { payload } => {
                self.send_rpc(pid, 183, payload);
                if let Some(s) = self.pool.get_mut(pid) {
                    s.download_redirect_sent = true;
                }
                DownloadOutcome::Redirected
            }
            FileRequestOutcome::Failed { payload, reason } => {
                self.send_rpc(pid, 183, payload);
                match reason {
                    FileRequestFail::Denied => DownloadOutcome::Denied,
                    FileRequestFail::UnknownChecksum => DownloadOutcome::UnknownChecksum,
                    FileRequestFail::EmptyFile | FileRequestFail::OpenFailed => {
                        DownloadOutcome::Failed
                    }
                }
            }
            FileRequestOutcome::AlreadyActive => DownloadOutcome::AlreadyActive,
        };
        self.events.push(GameEvent::DownloadRequested {
            player_id: pid,
            file_type,
            crc,
            outcome: event_outcome,
        });
    }

    /// Native `RedirectDownload(playerid, url)`: simpan URL; bila ada
    /// request pending, kirim arg6 sekarang (sender `0x80d9ef0`
    /// memakai requestedType/Crc dari state) dan tandai flag redirect
    /// agar chunk tidak menyusul.
    pub fn redirect_download(&mut self, player_id: u16, url: &str) {
        self.redirects.set_redirect(player_id, url);
        let pending = self.pool.get(player_id).and_then(|s| s.download_request);
        if let Some((type_u8, crc)) = pending {
            let payload = encode_arg6(FileType::from_u8(type_u8), crc, url);
            self.send_rpc(player_id, 183, payload);
            if let Some(s) = self.pool.get_mut(player_id) {
                s.download_redirect_sent = true;
            }
            // Redirect menang: hentikan pump chunk yang berjalan.
            self.downloads.remove(&player_id);
        }
    }

    /// RPC 184: callback `OnPlayerFinishedDownloading(playerid,
    /// virtualworld)`. Tanpa RPC 185 (server asli tidak mengirimnya).
    fn handle_finish_download(&mut self, _net: &mut RakNetServer, src: SocketAddr) {
        let Some(pid) = self.player_id_for_addr(src) else {
            return;
        };
        self.downloads.remove(&pid);
        let virtual_world = self.pool.get(pid).map(|s| s.virtual_world).unwrap_or(0);
        // RPC 185 TIDAK dikirim: capture server asli Fase 4d
        // menunjukkan RPC185 received=False (audit Fase 5).
        let _bs = handle_finish_download(pid, virtual_world, &*self.finished_callback);
        self.events
            .push(GameEvent::DownloadFinished { player_id: pid });
    }

    /// Set virtual world pemain. Callback finished-downloading TIDAK
    /// dipicu di sini — client melapor selesai (RPC 184) sesudah
    /// pergantian VW dan handler 184 yang memicu callback (TERAMATI).
    pub fn set_virtual_world(&mut self, player_id: u16, virtual_world: i32) {
        if let Some(s) = self.pool.get_mut(player_id) {
            s.virtual_world = virtual_world;
        }
    }

    // -----------------------------------------------------------------
    // Streaming entitas script (Fase 7 W7-2) — API world yang
    // meniru core binary; sinkronisasi script→world (koordinator)
    // memanggil API ini alih-alih menulis pool langsung.
    // -----------------------------------------------------------------

    /// Kirim RPC 44 semua objek global ke satu pemain (join —
    /// TERAMATI `0x80c8b00`/`0x80d3300`: tanpa gate jarak/VW).
    pub fn send_all_objects_to(&mut self, player_id: u16) {
        for oid in self.entities.objects.occupied_ids() {
            if let Some(o) = self.entities.objects.get(oid).cloned() {
                let payload = encode_object_create(oid, &o);
                self.send_rpc(player_id, 44, payload);
                if let Some(s) = self.pool.get_mut(player_id) {
                    s.streamed_objects.insert(oid);
                }
            }
        }
    }

    /// Tambah objek global: simpan + RPC 44 ke semua pemain
    /// terhubung (TERAMATI handler CreateObject `0x80eb880`:
    /// loop pemain aktif tanpa cek jarak).
    pub fn add_object(&mut self, id: u16, object: crate::entity_pools::Object) -> bool {
        if !self.entities.objects.insert_at(id, object.clone()) {
            return false;
        }
        let payload = encode_object_create(id, &object);
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 44, payload.clone());
            if let Some(s) = self.pool.get_mut(pid) {
                s.streamed_objects.insert(id);
            }
        }
        true
    }

    /// Hapus objek: RPC 47 ke semua pemain terhubung + bebaskan
    /// slot (TERAMATI DestroyObject broadcast All).
    pub fn remove_object(&mut self, id: u16) -> bool {
        if self.entities.objects.get(id).is_none() {
            return false;
        }
        let mut bs = BitStream::new();
        bs.write_u16(id);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 47, payload.clone());
            if let Some(s) = self.pool.get_mut(pid) {
                s.streamed_objects.remove(&id);
            }
        }
        self.entities.objects.free(id);
        true
    }

    /// SetObjectPos: tulis posisi + RPC 45 broadcast All
    /// (handler binary `0x80ec0a0` hanya menulis pos).
    /// Gerak aktif TIDAK dibatalkan (flag moving binary
    /// tidak disentuh handler — R3c); tick interpolasi
    /// berikutnya menimpa pos entity mengikuti gerak.
    pub fn set_object_pos(&mut self, id: u16, pos: [f32; 3]) -> bool {
        let Some(o) = self.entities.objects.get_mut(id) else {
            return false;
        };
        o.pos = pos;
        let mut bs = BitStream::new();
        bs.write_u16(id);
        bs.write_f32(pos[0]);
        bs.write_f32(pos[1]);
        bs.write_f32(pos[2]);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 45, payload.clone());
        }
        true
    }

    /// SetObjectRot: tulis rotasi + RPC 46 broadcast All.
    pub fn set_object_rot(&mut self, id: u16, rot: [f32; 3]) -> bool {
        let Some(o) = self.entities.objects.get_mut(id) else {
            return false;
        };
        o.rot = rot;
        o.move_rot_from = rot;
        let mut bs = BitStream::new();
        bs.write_u16(id);
        bs.write_f32(rot[0]);
        bs.write_f32(rot[1]);
        bs.write_f32(rot[2]);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 46, payload.clone());
        }
        true
    }

    /// Kirim ulang RPC 44 objek ke semua pemain terhubung —
    /// pola binary untuk attach/material (handler attach
    /// `0x80e0070` dan SetObjectMaterial mengirim ulang 44
    /// sesudah menulis field).
    pub fn refresh_object(&mut self, id: u16) -> bool {
        let Some(o) = self.entities.objects.get(id).cloned() else {
            return false;
        };
        let payload = encode_object_create(id, &o);
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 44, payload.clone());
        }
        true
    }

    /// MoveObject (handler binary `0x80ec7b0`, TERAMATI W7-1):
    /// bila flag gerak menyala, matikan + broadcast RPC 122
    /// dulu; lalu broadcast RPC 99 ke **semua** pemain
    /// terhubung (bukan streamed). Durasi dihitung pemanggil
    /// (core `0x80d2070`: ROUND(dist/speed×1000)); durasi 0 =
    /// posisi/rotasi tujuan langsung diterapkan, RPC 99 tetap
    /// dikirim. Rotasi tujuan komponen ≤ −999 mempertahankan
    /// rotasi kini (sentinel).
    #[allow(clippy::too_many_arguments)] // cermin signature MoveObject
    pub fn move_object(
        &mut self,
        id: u16,
        from: [f32; 3],
        to: [f32; 3],
        speed: f32,
        rot_to: [f32; 3],
        duration_ms: u64,
        now_ms: u64,
    ) -> bool {
        let Some(o) = self.entities.objects.get_mut(id) else {
            return false;
        };
        let was_moving = o.moving;
        o.move_from = from;
        o.move_to = to;
        o.move_rot_from = o.rot;
        o.move_rot_to = rot_to;
        o.move_start_ms = now_ms;
        o.move_duration_ms = duration_ms;
        o.pos = from;
        if duration_ms == 0 {
            o.pos = to;
            o.rot = move_rot_final(o.rot, rot_to);
            o.moving = false;
        } else {
            o.moving = true;
        }
        if was_moving {
            let stop = samp_server_protocol::rpc::encode_stop_object(id)
                .as_bytes()
                .to_vec();
            for pid in self.pool.connected_ids() {
                self.send_rpc(pid, 122, stop.clone());
            }
        }
        let payload = samp_server_protocol::rpc::encode_move_object(id, from, to, speed, rot_to)
            .as_bytes()
            .to_vec();
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 99, payload.clone());
        }
        true
    }

    /// StopObject (handler binary `0x80ecc20`, TERAMATI W7-1):
    /// hanya bila flag gerak menyala → broadcast RPC 122 +
    /// `true`; selain itu `false` tanpa kiriman. `pos` =
    /// posisi interpolasi saat berhenti (dihitung pemanggil
    /// dari state script; interpolasi world tick menjaga
    /// posisi entity tetap sejalan).
    pub fn stop_object(&mut self, id: u16, pos: [f32; 3]) -> bool {
        let Some(o) = self.entities.objects.get_mut(id) else {
            return false;
        };
        if !o.moving {
            return false;
        }
        o.moving = false;
        o.move_duration_ms = 0;
        o.pos = pos;
        let payload = samp_server_protocol::rpc::encode_stop_object(id)
            .as_bytes()
            .to_vec();
        for pid in self.pool.connected_ids() {
            self.send_rpc(pid, 122, payload.clone());
        }
        true
    }

    /// Interpolasi gerak objek per tick: posisi/rotasi entity
    /// mengikuti gerak aktif; selesai → tujuan + flag mati.
    /// Posisi entity dipakai RPC 44 resend/join di tengah
    /// gerak (client menggerakkan objeknya sendiri dari
    /// RPC 99; server binary menyimpan target + flag gerak).
    fn object_move_tick(&mut self, now_ms: u64) {
        for oid in self.entities.objects.occupied_ids() {
            let Some(o) = self.entities.objects.get_mut(oid) else {
                continue;
            };
            if !o.moving || o.move_duration_ms == 0 {
                continue;
            }
            let elapsed = now_ms.saturating_sub(o.move_start_ms);
            let t = (elapsed as f32 / o.move_duration_ms as f32).clamp(0.0, 1.0);
            for i in 0..3 {
                o.pos[i] = o.move_from[i] + (o.move_to[i] - o.move_from[i]) * t;
                if o.move_rot_to[i] > -999.0 {
                    o.rot[i] =
                        o.move_rot_from[i] + (o.move_rot_to[i] - o.move_rot_from[i]) * t;
                }
            }
            if t >= 1.0 {
                o.pos = o.move_to;
                o.rot = move_rot_final(o.move_rot_from, o.move_rot_to);
                o.moving = false;
            }
        }
    }

    /// Tambah label 3D: simpan + kirim segera ke pemain dalam
    /// jangkauan (TERAMATI create core `0x804bf30`: gate state
    /// bukan None/Spectating + jarak 3D <= drawDistance, **tanpa
    /// cek VW** — streamer tick berikutnya mengoreksi VW salah).
    pub fn add_label(&mut self, id: u16, label: crate::entity_pools::TextLabel) -> bool {
        let gate_pos = label.pos;
        self.add_label_at(id, label, gate_pos)
    }

    /// Seperti [`Self::add_label`], tetapi gate kirim-segera
    /// memakai `gate_pos` (posisi create asli). Create+attach
    /// dalam satu tick script: binary create core menggerbang
    /// pos create lalu attach resend ke pen-stream itu;
    /// snapshot script hanya membawa pos=offset, jadi pos
    /// create diteruskan terpisah (R3b).
    pub fn add_label_at(
        &mut self,
        id: u16,
        label: crate::entity_pools::TextLabel,
        gate_pos: [f32; 3],
    ) -> bool {
        if !self.entities.text_labels.insert_at(id, label.clone()) {
            return false;
        }
        let payload = encode_label_show(id, &label);
        for pid in self.pool.connected_ids() {
            let in_range = self.pool.get(pid).is_some_and(|s| {
                !matches!(s.state, PlayerState::None | PlayerState::Spectating)
                    && dist3d(s.pos, gate_pos) <= label.draw_distance
            });
            if in_range {
                self.send_rpc(pid, 36, payload.clone());
                if let Some(s) = self.pool.get_mut(pid) {
                    s.streamed_labels.insert(id);
                }
                self.events.push(GameEvent::Stream(StreamEvent::LabelStreamIn {
                    viewer: pid,
                    label: id,
                }));
            }
        }
        true
    }

    /// Hapus label: RPC 58 ke pen-stream saat ini + bebaskan
    /// slot (TERAMATI core delete `0x804c0d0`).
    pub fn remove_label(&mut self, id: u16) -> bool {
        if self.entities.text_labels.get(id).is_none() {
            return false;
        }
        let mut bs = BitStream::new();
        bs.write_u16(id);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            let streamed = self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_labels.contains(&id));
            if streamed {
                self.send_rpc(pid, 58, payload.clone());
                if let Some(s) = self.pool.get_mut(pid) {
                    s.streamed_labels.remove(&id);
                }
                self.events.push(GameEvent::Stream(StreamEvent::LabelStreamOut {
                    viewer: pid,
                    label: id,
                }));
            }
        }
        self.entities.text_labels.free(id);
        true
    }

    /// Kirim ulang label ke pen-stream saat ini: RPC 58 lalu 36
    /// per pen-stream (TERAMATI resend `0x804c280` dipakai update
    /// teks/warna dan attach).
    fn resend_label(&mut self, id: u16) {
        let Some(l) = self.entities.text_labels.get(id).cloned() else {
            return;
        };
        let mut bs = BitStream::new();
        bs.write_u16(id);
        let hide = bs.as_bytes().to_vec();
        let show = encode_label_show(id, &l);
        for pid in self.pool.connected_ids() {
            let streamed = self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_labels.contains(&id));
            if streamed {
                self.send_rpc(pid, 58, hide.clone());
                self.send_rpc(pid, 36, show.clone());
            }
        }
    }

    /// Update3DTextLabelText: tulis teks+warna + resend.
    pub fn update_label(&mut self, id: u16, color: u32, text: String) -> bool {
        let Some(l) = self.entities.text_labels.get_mut(id) else {
            return false;
        };
        l.color = color;
        l.text = text;
        self.resend_label(id);
        true
    }

    /// Attach3DTextLabelToPlayer/Vehicle: tulis tempel + posisi
    /// menjadi offset + resend (TERAMATI `0x804c730`/`0x804c7d0`).
    /// Pemanggil diff snapshot menetapkan KEDUA tempel persis
    /// dari state script (`None` = 0xFFFF): native attach
    /// binary tidak membersihkan tempel lain, dan state script
    /// meniru itu, jadi snapshot sudah membawa keduanya;
    /// `None` di sini juga menutup label hasil ID-reuse yang
    /// tempel lamanya harus hilang (R3b).
    pub fn set_label_attach(
        &mut self,
        id: u16,
        attach_player: Option<u16>,
        attach_vehicle: Option<u16>,
        offset: [f32; 3],
    ) -> bool {
        let Some(l) = self.entities.text_labels.get_mut(id) else {
            return false;
        };
        l.attach_player = attach_player.unwrap_or(0xFFFF);
        l.attach_vehicle = attach_vehicle.unwrap_or(0xFFFF);
        l.pos = offset;
        self.resend_label(id);
        true
    }

    /// Tambah aktor: simpan saja (streamer tick mengirim 171 —
    /// TERAMATI create core `0x809d210` tanpa kirim segera).
    pub fn add_actor(&mut self, id: u16, actor: crate::entity_pools::Actor) -> bool {
        self.entities.actors.insert_at(id, actor)
    }

    /// Hapus aktor: stream-out (RPC 172 + event) ke pen-stream
    /// saat ini + bebaskan slot (TERAMATI dtor `0x80940e0` →
    /// `0x80d1610`).
    pub fn remove_actor(&mut self, id: u16) -> bool {
        if self.entities.actors.get(id).is_none() {
            return false;
        }
        let mut bs = BitStream::new();
        bs.write_u16(id);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            let streamed = self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_actors.contains(&id));
            if streamed {
                self.send_rpc(pid, 172, payload.clone());
                if let Some(s) = self.pool.get_mut(pid) {
                    s.streamed_actors.remove(&id);
                }
                self.events.push(GameEvent::Stream(StreamEvent::ActorStreamOut {
                    viewer: pid,
                    actor: id,
                }));
            }
        }
        self.entities.actors.free(id);
        true
    }

    /// Kirim RPC aktor ke pen-stream saat ini saja (pola handler
    /// SetActorPos `0x80e9800`: loop pemain, gate matriks).
    fn send_to_actor_streamers(&mut self, actor: u16, rpc_id: u8, payload: Vec<u8>) {
        for pid in self.pool.connected_ids() {
            if self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_actors.contains(&actor))
            {
                self.send_rpc(pid, rpc_id, payload.clone());
            }
        }
    }

    /// SetActorPos: tulis posisi + RPC 176 ke pen-stream.
    pub fn set_actor_pos(&mut self, id: u16, pos: [f32; 3]) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.pos = pos;
        let mut bs = BitStream::new();
        bs.write_u16(id);
        bs.write_f32(pos[0]);
        bs.write_f32(pos[1]);
        bs.write_f32(pos[2]);
        self.send_to_actor_streamers(id, 176, bs.as_bytes().to_vec());
        true
    }

    /// SetActorFacingAngle: tulis sudut + RPC 175 ke pen-stream.
    pub fn set_actor_angle(&mut self, id: u16, angle: f32) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.angle = angle;
        let mut bs = BitStream::new();
        bs.write_u16(id);
        bs.write_f32(angle);
        self.send_to_actor_streamers(id, 175, bs.as_bytes().to_vec());
        true
    }

    /// SetActorHealth: tulis health + RPC 178 ke pen-stream.
    pub fn set_actor_health(&mut self, id: u16, health: f32) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.health = health;
        let mut bs = BitStream::new();
        bs.write_u16(id);
        bs.write_f32(health);
        self.send_to_actor_streamers(id, 178, bs.as_bytes().to_vec());
        true
    }

    /// ApplyActorAnimation / ClearActorAnimations: simpan
    /// animasi (untuk kirim ulang saat stream-in) + RPC 173/174
    /// ke pen-stream.
    pub fn set_actor_animation(
        &mut self,
        id: u16,
        animation: Option<crate::entity_pools::ActorAnimation>,
    ) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.animation = animation.clone();
        match animation {
            Some(anim) => {
                let payload = encode_actor_animation(id, &anim);
                self.send_to_actor_streamers(id, 173, payload);
            }
            None => {
                let mut bs = BitStream::new();
                bs.write_u16(id);
                self.send_to_actor_streamers(id, 174, bs.as_bytes().to_vec());
            }
        }
        true
    }

    /// SetActorVirtualWorld: tulis VW saja (core binary
    /// `0x8094e80` tanpa restream segera; streamer tick
    /// berikutnya mengoreksi).
    pub fn set_actor_virtual_world(&mut self, id: u16, virtual_world: i32) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.virtual_world = virtual_world;
        true
    }

    /// SetActorInvulnerable: tulis field saja (berlaku pada
    /// stream-in berikutnya).
    pub fn set_actor_invulnerable(&mut self, id: u16, invulnerable: bool) -> bool {
        let Some(a) = self.entities.actors.get_mut(id) else {
            return false;
        };
        a.invulnerable = invulnerable;
        true
    }

    /// Tambah pickup: simpan saja (streamer tick mengirim 95 —
    /// TERAMATI create core `0x80d33a0`).
    pub fn add_pickup(&mut self, id: u16, pickup: crate::entity_pools::Pickup) -> bool {
        self.entities.pickups.insert_at(id, pickup)
    }

    /// Hapus pickup: RPC 63 ke pen-stream saat ini + bebaskan
    /// slot (TERAMATI DestroyPickup `0x80d7140`).
    pub fn remove_pickup(&mut self, id: u16) -> bool {
        if self.entities.pickups.get(id).is_none() {
            return false;
        }
        let mut bs = BitStream::new();
        bs.write_i32(i32::from(id));
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            let streamed = self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_pickups.contains(&id));
            if streamed {
                self.send_rpc(pid, 63, payload.clone());
                if let Some(s) = self.pool.get_mut(pid) {
                    s.streamed_pickups.remove(&id);
                }
                self.events.push(GameEvent::Stream(StreamEvent::PickupStreamOut {
                    viewer: pid,
                    pickup: id,
                }));
            }
        }
        self.entities.pickups.free(id);
        true
    }

    /// SetPlayerPos core binary (`0x80d8670`): **hanya** RPC 12
    /// unicast — posisi slot tidak ditulis dan freeze tidak
    /// diset; posisi server mengikuti sync client berikutnya.
    /// NPC internal (tanpa client) menulis slot.pos langsung
    /// agar synthetic sync bergerak (adaptasi NPC internal).
    pub fn player_set_pos(&mut self, player_id: u16, pos: [f32; 3]) -> bool {
        let Some(slot) = self.pool.get_mut(player_id) else {
            return false;
        };
        if slot.is_npc {
            slot.pos = pos;
            return true;
        }
        let mut bs = BitStream::new();
        bs.write_f32(pos[0]);
        bs.write_f32(pos[1]);
        bs.write_f32(pos[2]);
        self.send_rpc(player_id, 12, bs.as_bytes().to_vec());
        true
    }

    /// SetVehiclePos core binary (`0x80d96c0`/`0x80e4fd0`):
    /// pos + spawnPos ditulis; loop pemain menaik — pen-stream
    /// kendaraan menerima RPC 159, dan pengemudi (bila ikut
    /// men-stream) mendapat freeze teleport ke posisi baru
    /// (core `0x80cc020`). Posisi pengemudi/penumpang tidak
    /// ditulis: client bergerak oleh 159 lalu sync 200/211
    /// memperbarui posisi server (freeze menahan relay sync
    /// basi). `false` bila kendaraan tidak ada.
    pub fn set_vehicle_pos(&mut self, vehicle_id: u16, pos: [f32; 3], now_ms: u64) -> bool {
        let Some(v) = self.entities.vehicles.get_mut(vehicle_id) else {
            return false;
        };
        v.pos = pos;
        v.spawn_pos = pos;
        let mut bs = BitStream::new();
        bs.write_u16(vehicle_id);
        bs.write_f32(pos[0]);
        bs.write_f32(pos[1]);
        bs.write_f32(pos[2]);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            let (streamed, is_driver) = match self.pool.get(pid) {
                Some(s) => (
                    s.streamed_vehicles.contains(&vehicle_id),
                    // Freeze hanya pengemudi tercatat veh+0x6a
                    // (R3c: dua seat-0 tidak keduanya freeze).
                    self.entities
                        .vehicles
                        .get(vehicle_id)
                        .is_some_and(|v| v.driver_id == Some(pid)),
                ),
                None => (false, false),
            };
            if !streamed {
                continue;
            }
            self.send_rpc(pid, 159, payload.clone());
            if is_driver {
                if let Some(s) = self.pool.get_mut(pid) {
                    s.teleport_freeze = Some((now_ms, pos));
                }
            }
        }
        true
    }

    /// Respawn kendaraan (core `0x814b4c0`): pos/sudut = spawn,
    /// health 1000, damage/params/mods/paintjob reset, timer
    /// diperbarui, event `OnVehicleSpawn`. Tanpa RPC paksa —
    /// client terkoreksi lewat transisi streamer + sync.
    pub fn respawn_vehicle(&mut self, vehicle_id: u16, now_ms: u64) -> bool {
        let Some(v) = self.entities.vehicles.get_mut(vehicle_id) else {
            return false;
        };
        v.pos = v.spawn_pos;
        v.angle = v.spawn_angle;
        v.health = 1000.0;
        v.damage_doors = 0;
        v.damage_panels = 0;
        v.damage_lights = 0;
        v.damage_tires = 0;
        v.components = [0; 14];
        v.paintjob = -1;
        v.params = [-1; 16];
        v.velocity = [0.0; 3];
        v.trailer_id = 0;
        v.death_notified = false;
        v.killer_id = 0xFFFF;
        v.last_respawn_ms = now_ms;
        v.last_occupied_ms = now_ms;
        self.events.push(GameEvent::VehicleSpawned { vehicle: vehicle_id });
        true
    }

    /// Hapus kendaraan: stream-out (RPC 165 + event) ke
    /// pen-stream saat ini + bebaskan slot.
    pub fn remove_vehicle(&mut self, vehicle_id: u16) -> bool {
        if self.entities.vehicles.get(vehicle_id).is_none() {
            return false;
        }
        let mut bs = BitStream::new();
        bs.write_u16(vehicle_id);
        let payload = bs.as_bytes().to_vec();
        for pid in self.pool.connected_ids() {
            let streamed = self
                .pool
                .get(pid)
                .is_some_and(|s| s.streamed_vehicles.contains(&vehicle_id));
            if streamed {
                self.send_rpc(pid, 165, payload.clone());
                if let Some(s) = self.pool.get_mut(pid) {
                    s.streamed_vehicles.remove(&vehicle_id);
                }
                self.events.push(GameEvent::Stream(StreamEvent::VehicleStreamOut {
                    viewer: pid,
                    vehicle: vehicle_id,
                }));
            }
        }
        self.entities.vehicles.free(vehicle_id);
        true
    }

    /// Proses kendaraan per tick (binary `0x814b700`/`0x814b680`):
    /// kematian health ≤ 0 → event `OnVehicleDeath` sekali lalu
    /// respawn sesudah 10 detik; respawn idle bila delay > 0,
    /// tak berpenghuni > 9999 ms, kendaraan berpindah dari spawn,
    /// dan delay sejak respawn terakhir terlampaui. Sampling
    /// acak 1/20 binary tidak ditiru (cek tiap tick — respawn
    /// dapat terjadi satu tick lebih awal, INFERENSI).
    fn vehicle_process_tick(&mut self, now_ms: u64) {
        for vid in self.entities.vehicles.occupied_ids() {
            let occupied = self.pool.connected_ids().into_iter().any(|pid| {
                self.pool
                    .get(pid)
                    .is_some_and(|s| s.vehicle_id == Some(vid))
            });
            let mut respawn = false;
            if let Some(v) = self.entities.vehicles.get_mut(vid) {
                if occupied {
                    v.last_occupied_ms = now_ms;
                }
                if v.health <= 0.0 && !v.death_notified {
                    v.death_notified = true;
                    v.last_respawn_ms = now_ms;
                    let killer = v.killer_id;
                    self.events.push(GameEvent::VehicleDeath {
                        vehicle: vid,
                        killer,
                    });
                }
                if v.death_notified {
                    respawn = now_ms.saturating_sub(v.last_respawn_ms) > 10_000;
                } else if v.respawn_delay_ms > 0
                    && !occupied
                    && now_ms.saturating_sub(v.last_occupied_ms) > 9_999
                    && v.pos != v.spawn_pos
                    && now_ms.saturating_sub(v.last_respawn_ms) >= v.respawn_delay_ms as u64
                {
                    respawn = true;
                }
            }
            if respawn {
                self.respawn_vehicle(vid, now_ms);
            }
        }
    }

    /// Paket sync 200–212: store + gate per ID (TERAMATI worker3
    /// §4–§5). Relay primer/sekunder dilakukan di tick
    /// (BroadcastSync), bullet segera di sini.
    fn handle_sync_packet(
        &mut self,
        net: &mut RakNetServer,
        src: SocketAddr,
        packet_id: u8,
        payload: &[u8],
    ) {
        let Some(pid) = self.player_id_for_addr(src) else {
            return;
        };
        let Some(packet) = decode_packet(packet_id, payload) else {
            return;
        };
        // Gate server+0x5e==1 (Fase 7 W7-5b): paket
        // 200/203/204/206/207/209/210/211/212 dibuang sebelum
        // handler bila game tidak berjalan; 201/205
        // dikecualikan (TERAMATI).
        if crate::sync::packet_requires_running(packet_id)
            && !self.run_state.allows_gated_handlers()
        {
            return;
        }
        self.events.push(GameEvent::SyncReceived {
            player_id: pid,
            packet: packet.clone(),
        });
        match packet {
            SyncPacket::Foot(mut p) => {
                let pool_size = crate::sync::object_pool_size(self.config.is_dl);
                let entities = &self.entities;
                sanitize_surfing(&mut p, pool_size, |idx| {
                    entities.objects.get(idx + 1).is_some()
                });
                let old_vehicle = self.pool.get(pid).and_then(|s| s.vehicle_id);
                if let Some(vid) = old_vehicle {
                    if let Some(v) = self.entities.vehicles.get_mut(vid) {
                        if v.driver_id == Some(pid) {
                            v.driver_id = None;
                        }
                    }
                }
                if let Some(s) = self.pool.get_mut(pid) {
                    s.pos = p.position;
                    s.quat = p.rotation;
                    s.angle = facing_angle_degrees(p.rotation);
                    s.health = p.health_armour.0;
                    s.armour = p.health_armour.1;
                    s.keys = p.keys32();
                    s.state = PlayerState::OnFoot;
                    s.vehicle_id = None;
                    s.last_foot_sync = Some(p);
                    s.sync_updated = 1;
                }
                self.confirm_spawn(pid);
                self.apply_update_gate(pid);
            }
            SyncPacket::Vehicle(p) => {
                if p.vehicle_id > VEHICLE_ID_KICK_LIMIT {
                    // Kick pengirim sebenarnya (TERAMATI handler 200)
                    // via KickPlayer: 0x20 + DeletePlayer reason 2,
                    // tanpa RPC130 (Fase 6).
                    self.kick_player_no_reject(net, pid, 2);
                    return;
                }
                let streamed = self
                    .pool
                    .get(pid)
                    .is_some_and(|s| s.streamed_vehicles.contains(&p.vehicle_id));
                let exists = self.entities.vehicles.get(p.vehicle_id).is_some();
                if !(p.vehicle_id < 2000 && exists && streamed) {
                    if let Some(s) = self.pool.get_mut(pid) {
                        s.sync_updated = 0;
                    }
                    self.apply_update_gate(pid);
                    return;
                }
                if let Some(v) = self.entities.vehicles.get_mut(p.vehicle_id) {
                    v.driver_id = Some(pid);
                    v.pos = p.position;
                    v.health = p.health;
                    v.velocity = p.velocity;
                    v.siren = p.siren != 0;
                    v.trailer_id = p.trailer_id;
                    v.angle = facing_angle_degrees(p.rotation);
                    // Apply binary `0x814b1e0`: health ≤ 0 → flag
                    // mati + killer = pengemudi pengirim.
                    if v.health <= 0.0 {
                        v.killer_id = pid;
                    }
                }
                if let Some(s) = self.pool.get_mut(pid) {
                    s.pos = p.position;
                    s.quat = p.rotation;
                    s.angle = facing_angle_degrees(p.rotation);
                    s.health = p.player_health_armour.0;
                    s.armour = p.player_health_armour.1;
                    s.keys = p.keys32();
                    s.state = PlayerState::Driver;
                    s.vehicle_id = Some(p.vehicle_id);
                    s.last_vehicle_sync = Some(p);
                    s.sync_updated = 2;
                }
                self.confirm_spawn(pid);
                self.apply_update_gate(pid);
            }
            SyncPacket::Passenger(p) => {
                if p.vehicle_id > VEHICLE_ID_KICK_LIMIT {
                    // Quirk TERAMATI handler 211: target kick =
                    // playerIndex & 0xff (movzbl 0x80aead2) — direplikasi
                    // setia; kick no-op bila slot itu tidak ada.
                    // Jalur KickPlayer (0x20 + reason 2, tanpa RPC130).
                    self.kick_player_no_reject(net, pid & 0xFF, 2);
                    return;
                }
                // Store menyetel vehicle field lebih dulu, lalu return
                // tanpa syncUpdated bila kendaraan tidak ada/>1999.
                if let Some(s) = self.pool.get_mut(pid) {
                    s.vehicle_id = Some(p.vehicle_id);
                }
                if let Some(v) = self.entities.vehicles.get_mut(p.vehicle_id) {
                    if v.driver_id == Some(pid) {
                        v.driver_id = None;
                    }
                }
                let vehicle_pos = self.entities.vehicles.get(p.vehicle_id).map(|v| v.pos);
                let Some(vehicle_pos) = vehicle_pos else {
                    return;
                };
                if p.vehicle_id > 1999 {
                    return;
                }
                if let Some(s) = self.pool.get_mut(pid) {
                    s.pos = vehicle_pos;
                    s.health = p.health_armour.0;
                    s.armour = p.health_armour.1;
                    s.seat_id = p.seat_id();
                    s.keys = p.keys32();
                    s.state = PlayerState::Passenger;
                    s.last_passenger_sync = Some(p);
                    s.sync_updated = 3;
                }
                self.confirm_spawn(pid);
                self.apply_update_gate(pid);
            }
            SyncPacket::Aim(p) => {
                // Store-always; dirty hanya bila gate relay lolos.
                let dirty = p.relay_allowed();
                if let Some(s) = self.pool.get_mut(pid) {
                    s.aim_sync = Some(p);
                    s.aim_dirty = dirty;
                }
            }
            SyncPacket::Weapons(p) => {
                // Packet 204 handler `0x80ac650` (TERAMATI
                // W7-5b): store TargetPlayer/TargetActor +
                // senjata; cam target TIDAK datang dari 204
                // (itu RPC 168).
                if let Some(s) = self.pool.get_mut(pid) {
                    s.store_weapons_update(&p);
                }
            }
            SyncPacket::Stats(p) => {
                // Packet 205 MENIMPA money + drunk dari client (setia).
                if let Some(s) = self.pool.get_mut(pid) {
                    s.apply_stats_sync(p.money, p.drunk_level);
                }
            }
            SyncPacket::Bullet(mut p) => {
                let pool_size = crate::sync::object_pool_size(self.config.is_dl);
                let entities = &self.entities;
                p.hit_type = resolve_bullet_hit_type(
                    p.hit_type,
                    p.hit_id,
                    pool_size,
                    // Indeks objek binary 0-based = ID entitas idx+1.
                    |idx| entities.objects.get(idx + 1).is_some(),
                    // Pool player-object belum dimodelkan di world —
                    // mutasi 3→4 tidak pernah terpicu (BELUM untuk 4d).
                    |_| false,
                );
                // Store SEBELUM callback (handler `0x80ad130`,
                // TERAMATI W7-5b): tembakan yang ditolak
                // callback tetap tercatat
                // GetPlayerLastShotVectors.
                if let Some(s) = self.pool.get_mut(pid) {
                    s.store_bullet_sync(&p);
                }
                if !self.weapon_shot_gate.on_player_weapon_shot(
                    pid,
                    p.weapon_id,
                    p.hit_type,
                    p.hit_id,
                    p.offset,
                ) {
                    return;
                }
                // `0x80ce100`: timestamp broadcast sesudah
                // callback lolos, sebelum gate relay
                // `0x80cdee0`. handle_sync_packet tidak menerima
                // now_ms; last_tick_ms diset di awal tick.
                if let Some(s) = self.pool.get_mut(pid) {
                    s.last_shot_ms = self.last_tick_ms;
                }
                let ctx = {
                    let slot = self.pool.get(pid);
                    BulletGateContext {
                        shooter_id: pid,
                        target_player_active: self.pool.get(p.hit_id).is_some_and(|t| t.connected),
                        target_player_streamed: slot
                            .is_some_and(|s| s.streamed_players.contains(&p.hit_id)),
                        target_vehicle_exists: self.entities.vehicles.get(p.hit_id).is_some(),
                        target_vehicle_streamed: slot
                            .is_some_and(|s| s.streamed_vehicles.contains(&p.hit_id)),
                    }
                };
                if !bullet_passes_gate(&p, &ctx) {
                    return;
                }
                // Broadcast segera flag 0: tanpa gate jarak acak.
                if let Some(data) = relay_encode(&SyncPacket::Bullet(p.clone()), pid) {
                    self.send_to_player_streamers(pid, &data, false);
                }
                // Fase 7 (W7-4): damage ke NPC internal. Client
                // asli menghitung damage di ped korban; NPC
                // internal tidak punya ped, jadi server
                // menerapkan damage senjata (tabel GTA SA,
                // INFERENSI — `npc::weapon_damage`) ke
                // health/armour NPC. Mati → jalur RPC 53 yang
                // sama dengan client (Wasted + OnPlayerDeath
                // reason = weapon, killer = penembak).
                if p.hit_type == 1 {
                    let target_alive = self.pool.get(p.hit_id).is_some_and(|t| {
                        t.npc_script.is_some()
                            && matches!(
                                t.state,
                                PlayerState::OnFoot
                                    | PlayerState::Spawned
                                    | PlayerState::Driver
                                    | PlayerState::Passenger
                            )
                    });
                    if target_alive {
                        let died = {
                            let Some(slot) = self.pool.get_mut(p.hit_id) else {
                                return;
                            };
                            crate::npc::apply_bullet_damage(slot, p.weapon_id).died
                        };
                        if died {
                            let target = p.hit_id;
                            self.mark_player_dead(target);
                            self.clear_npc_vehicle_on_death(target);
                            self.npc_playbacks.remove(&target);
                            self.events.push(GameEvent::UnhandledRpc {
                                player_id: target,
                                rpc_id: 53,
                                payload: vec![
                                    p.weapon_id,
                                    (pid & 0xFF) as u8,
                                    (pid >> 8) as u8,
                                ],
                            });
                        }
                    }
                }
            }
            SyncPacket::Unoccupied(p) => {
                let streamed = self
                    .pool
                    .get(pid)
                    .is_some_and(|s| s.streamed_vehicles.contains(&p.vehicle_id));
                let Some(vehicle) = self.entities.vehicles.get(p.vehicle_id) else {
                    return;
                };
                if p.vehicle_id >= 2000 || !streamed {
                    return;
                }
                // Helper okupansi (nama INFERENSI): tidak ada driver
                // yang sedang menaiki kendaraan ini.
                let has_driver = self.pool.connected_ids().into_iter().any(|id| {
                    self.pool.get(id).is_some_and(|s| {
                        s.vehicle_id == Some(p.vehicle_id) && s.state == PlayerState::Driver
                    })
                });
                if has_driver {
                    return;
                }
                if p.seat_id == 0 && vehicle.syncer != Some(pid) {
                    return;
                }
                if !self.unoccupied_gate.on_unoccupied_vehicle_update(
                    p.vehicle_id,
                    pid,
                    p.seat_id,
                    p.position,
                    p.velocity,
                ) {
                    return;
                }
                if let Some(v) = self.entities.vehicles.get_mut(p.vehicle_id) {
                    v.pos = p.position;
                    v.health = p.health;
                    v.velocity = p.velocity;
                }
                if let Some(s) = self.pool.get_mut(pid) {
                    s.unoccupied_sync = Some(p);
                    s.unoccupied_dirty = true;
                }
            }
            SyncPacket::Trailer(p) => {
                // Store selalu; apply hanya driver + trailer cocok.
                let apply = {
                    let slot = self.pool.get(pid);
                    slot.is_some_and(|s| {
                        s.state == PlayerState::Driver
                            && s.last_vehicle_sync
                                .as_ref()
                                .is_some_and(|vs| vs.trailer_id == p.vehicle_id)
                    }) && self.entities.vehicles.get(p.vehicle_id).is_some()
                };
                if apply {
                    if let Some(v) = self.entities.vehicles.get_mut(p.vehicle_id) {
                        v.pos = p.position;
                        v.health = 1000.0;
                        v.velocity = p.velocity;
                    }
                }
                let dirty = apply && self.trailer_gate.on_trailer_update(pid, p.vehicle_id);
                if let Some(s) = self.pool.get_mut(pid) {
                    s.trailer_sync = Some(p);
                    s.trailer_dirty = dirty;
                }
            }
            SyncPacket::Spectator(p) => {
                if let Some(s) = self.pool.get_mut(pid) {
                    s.pos = p.position;
                    s.keys = keys32_from(p.keys, 0);
                    s.spec_left_right = p.left_right;
                    s.spec_up_down = p.up_down;
                    s.state = PlayerState::Spectating;
                }
                self.apply_update_gate(pid);
            }
            SyncPacket::Rcon(r) => {
                self.handle_rcon_ingame(pid, &r.command);
            }
            SyncPacket::Markers(_) => {}
        }
    }

    /// OnPlayerUpdate sesudah store: return false membersihkan
    /// syncUpdated (relay ditekan, state sudah diterapkan).
    fn apply_update_gate(&mut self, pid: u16) {
        if !self.player_update_gate.on_player_update(pid) {
            if let Some(s) = self.pool.get_mut(pid) {
                s.sync_updated = 0;
            }
        }
    }

    /// Kirim paket mentah ke penerima yang men-stream pengirim
    /// (matriks +0x155). `distance_gate=true` memakai gate jarak
    /// TERAMATI (≥250m drop 50%); bullet memakai false (flag 0).
    fn send_to_player_streamers(&mut self, sender: u16, data: &[u8], distance_gate: bool) {
        let Some(sender_pos) = self.pool.get(sender).map(|s| s.pos) else {
            return;
        };
        for target in self.pool.connected_ids() {
            if target == sender {
                continue;
            }
            let Some(slot) = self.pool.get(target) else {
                continue;
            };
            if !slot.streamed_players.contains(&sender) {
                continue;
            }
            if distance_gate {
                let d = dist3d(sender_pos, slot.pos);
                if !distance_gate_allows(d, self.next_rand_even()) {
                    continue;
                }
            }
            self.raw_outbox.push(RawSend {
                target,
                data: data.to_vec(),
                reliability: RELIABILITY_SYNC_PACKET,
                ordering_channel: ORDERING_CHANNEL_SYNC_PACKET,
            });
        }
    }

    /// Kirim paket mentah ke pen-stream kendaraan (matriks +0x53d,
    /// tanpa gate jarak — jalur 209 TERAMATI).
    fn send_to_vehicle_streamers(&mut self, sender: u16, vehicle_id: u16, data: &[u8]) {
        for target in self.pool.connected_ids() {
            if target == sender {
                continue;
            }
            let Some(slot) = self.pool.get(target) else {
                continue;
            };
            if !slot.streamed_vehicles.contains(&vehicle_id) {
                continue;
            }
            self.raw_outbox.push(RawSend {
                target,
                data: data.to_vec(),
                reliability: RELIABILITY_SYNC_PACKET,
                ordering_channel: ORDERING_CHANNEL_SYNC_PACKET,
            });
        }
    }

    // -----------------------------------------------------------------
    // Money (RPC 18/20) + SendClientMessage (RPC 93) — encoder lokal
    // world; format kanonis protocol belum menyediakan encoder typed
    // untuk ketiganya (dicatat untuk integrasi parent).
    // -----------------------------------------------------------------

    /// `GivePlayerMoney`: wrapping_add + RPC 18 delta (i32, ordering
    /// kanonis 2). Tanpa clamp; NPC ikut (handler asli tanpa cek NPC).
    /// `false` bila pemain tidak terhubung.
    pub fn give_player_money(&mut self, player_id: u16, delta: i32) -> bool {
        let Some(slot) = self.pool.get_mut(player_id) else {
            return false;
        };
        if !slot.connected {
            return false;
        }
        slot.give_money(delta);
        let mut bs = BitStream::new();
        bs.write_i32(delta);
        self.send_rpc(player_id, 18, bs.as_bytes().to_vec());
        true
    }

    /// `ResetPlayerMoney`: money = 0 + RPC 20 payload kosong.
    pub fn reset_player_money(&mut self, player_id: u16) -> bool {
        let Some(slot) = self.pool.get_mut(player_id) else {
            return false;
        };
        if !slot.connected {
            return false;
        }
        slot.reset_money();
        self.send_rpc(player_id, 20, Vec::new());
        true
    }

    /// `GetPlayerMoney`: baca field pool (0 bila tidak ada).
    pub fn get_player_money(&self, player_id: u16) -> i32 {
        self.pool.get(player_id).map(|s| s.get_money()).unwrap_or(0)
    }

    /// `SendClientMessage` RPC 93: u32 colour + DynStr32 message
    /// (format OBS protocol-rpc §3.2; ordering kanonis ch3/rel8).
    pub fn send_client_message(&mut self, player_id: u16, colour: u32, message: &[u8]) {
        let mut bs = BitStream::new();
        bs.write_u32(colour);
        bs.write_dyn_str32(message);
        self.send_rpc(player_id, 93, bs.as_bytes().to_vec());
    }

    /// Packet 201 RCON in-game (TERAMATI worker3 §4.2).
    fn handle_rcon_ingame(&mut self, pid: u16, command: &[u8]) {
        // Warna pesan SERVER 0xFFFFFFFF (TERAMATI W7-5a).
        const SERVER_COLOUR: u32 = 0xFFFF_FFFF;
        let is_admin = self.pool.get(pid).is_some_and(|s| s.is_admin);
        if !is_admin {
            let mut tokens = command.split(|b| *b == b' ' || *b == b'\t');
            let first = tokens.next().unwrap_or(&[]);
            let second = tokens.next().unwrap_or(&[]);
            let login_ok = first.eq_ignore_ascii_case(b"login")
                && second == self.config.rcon_password.as_bytes();
            let ip = self
                .pool
                .get(pid)
                .map(|s| s.ip.to_string())
                .unwrap_or_default();
            let attempted = if first.eq_ignore_ascii_case(b"login") {
                String::from_utf8_lossy(second).into_owned()
            } else {
                String::new()
            };
            if login_ok {
                if let Some(s) = self.pool.get_mut(pid) {
                    s.is_admin = true;
                }
                self.events.push(GameEvent::RconLoginAttempt {
                    player_id: pid,
                    success: true,
                    ip,
                    password: attempted,
                });
                self.send_client_message(
                    pid,
                    SERVER_COLOUR,
                    b"SERVER: You are logged in as admin.",
                );
            } else {
                self.events.push(GameEvent::RconLoginAttempt {
                    player_id: pid,
                    success: false,
                    ip,
                    password: attempted,
                });
                self.send_client_message(
                    pid,
                    SERVER_COLOUR,
                    b"SERVER: Bad admin password. Repeated attempts will get you banned.",
                );
            }
            return;
        }
        if command.is_empty() {
            self.send_client_message(pid, SERVER_COLOUR, b"You forgot the RCON command!");
            return;
        }
        let name = self
            .pool
            .get(pid)
            .map(|s| String::from_utf8_lossy(&s.name).into_owned())
            .unwrap_or_default();
        self.logs.push(format!(
            "RCON (In-Game): Player [{}] sent command: {}",
            name,
            String::from_utf8_lossy(command)
        ));
        self.events.push(GameEvent::RconCommand {
            player_id: pid,
            command: command.to_vec(),
        });
    }

    /// Kick game-side: RPC 130 (channel 0, reliability 8 kanonis) + cleanup
    /// slot + tutup record RakNet + broadcast RPC 138.
    /// `reason` = byte reason RPC 130 (1–4; semantik numerik BELUM
    /// TERBUKTI penuh, D-23 — crate 2 memakai 1=VersionMismatch,
    /// 2=BadName, 3=BadMod, 4=NoPlayerSlot dari SDK open.mp).
    /// Return `true` bila slot ditemukan dan di-kick.
    ///
    /// Catatan Fase 6 Tier-2: KickPlayer asli (`0x80ae8c0`) TIDAK
    /// mengirim RPC130 — ia mengirim notifikasi RakNet `0x20`
    /// lalu DeletePlayer reason 2. Jalur RPC130 di sini adalah
    /// placeholder legacy untuk pemanggil lain (native Kick/RCON/
    /// sync-kick) dan dipertahankan apa adanya di luar scope
    /// Tier-2; jalur persis KickPlayer adalah
    /// [`Self::kick_player_no_reject`].
    pub fn kick_player(&mut self, net: &mut RakNetServer, id: u16, reason: u8) -> bool {
        self.kick_inner(net, id, Some(reason), reason)
    }

    /// Kick persis KickPlayer asli (Fase 6 Tier-2, **TERAMATI**
    /// `0x80ae8c0` + CloseConnection `0x8070ec0` + DeletePlayer
    /// `0x80d0a90`): paket notifikasi RakNet `0x20` reliability 6
    /// ordering channel 0 ke pemain (prioritas 1 di binary asli —
    /// `OutPacket` Rust tidak memodelkan prioritas terpisah),
    /// tanpa RPC130; lalu cleanup slot + tutup peer + log
    /// `[part] ... (id:code)` + event PlayerDisconnected
    /// (`Kicked(code)`) + broadcast RPC138 reason `code`.
    /// `code` = reason DeletePlayer (KickPlayer asli: 2).
    /// Return `true` bila slot ditemukan dan di-kick.
    pub fn kick_player_no_reject(&mut self, net: &mut RakNetServer, id: u16, code: u8) -> bool {
        self.kick_inner(net, id, None, code)
    }

    /// Inti kick bersama: `reject_reason = Some(r)` mengirim
    /// RPC130 reason `r` (legacy); `None` mengirim notifikasi
    /// `0x20` rel6/ch0 (KickPlayer asli). `code` = kode
    /// DeletePlayer untuk log/event/RPC138.
    fn kick_inner(
        &mut self,
        net: &mut RakNetServer,
        id: u16,
        reject_reason: Option<u8>,
        code: u8,
    ) -> bool {
        let Some(slot) = self.pool.get(id) else {
            return false;
        };
        let addr = SocketAddr::new(IpAddr::V4(slot.ip), slot.port);
        let name = slot.name.clone();
        let is_npc = slot.is_npc;
        // Paket penutup masuk net.outbox LANGSUNG agar `close_peer`
        // melihat paket ter-frame dan memberi grace sampai ACK —
        // lewat game.outbox ia baru ter-flush sesudah record bisa
        // ter-free dan paketnya hilang.
        match reject_reason {
            Some(reason) => {
                let reject = encode_connection_reject(reason);
                net.outbox.push(samp_server_net::OutPacket::reliable_ordered(
                    addr,
                    samp_server_protocol::rpc::encode_rpc_wire(130, reject.as_bytes()),
                    8,
                    0,
                ));
            }
            None => {
                net.outbox.push(samp_server_net::OutPacket::reliable_ordered(
                    addr,
                    vec![0x20],
                    6,
                    0,
                ));
            }
        }
        self.pool.remove_player(id);
        self.downloads.remove(&id);
        self.redirects.remove_redirect(id);
        net.set_slot_taken(id, false);
        net.set_name_taken(&name, false);
        net.set_npc_count(self.pool.npc_count());
        net.close_peer(addr);
        let name_str = String::from_utf8_lossy(&name).into_owned();
        if is_npc {
            self.logs.push(format!(
                "[npc:part] {name_str} has left the server ({id}:{code})"
            ));
        } else {
            self.logs.push(format!(
                "[part] {name_str} has left the server ({id}:{code})"
            ));
        }
        self.events.push(GameEvent::PlayerDisconnected {
            id,
            reason: DisconnectReason::Kicked(code),
            name: name_str,
        });
        let quit = encode_player_quit(id, code);
        self.outbox.extend(send_rpc_broadcast_except_auto(
            &self.pool,
            id,
            138,
            quit.as_bytes(),
        ));
        self.sync_net_mirrors(net);
        true
    }

    /// Satu tick game layer pada `now_ms`:
    /// stream update → RPC 32/163 + syncer kendaraan; BroadcastSync
    /// relay primer/sekunder; markers 208 ter-throttle; pump artwork
    /// satu piece per sesi.
    pub fn tick(&mut self, net: &mut RakNetServer, now_ms: u64) {
        self.last_tick_ms = now_ms;
        // RPC 60 `[u32 tick_ms]` rel9/ch2 periodik 30 dtk
        // (TERAMATI audit Fase 5: delta capture 30.002 ms).
        if now_ms.saturating_sub(self.last_rpc60_ms) >= 30_000 {
            self.last_rpc60_ms = now_ms;
            let payload = (now_ms as u32).to_le_bytes().to_vec();
            for pid in self.pool.connected_ids() {
                self.send_rpc(pid, 60, payload.clone());
            }
        }
        // Urutan binary per viewer: markers dulu, lalu streamer
        // (kendaraan → pemain → label → pickup → aktor).
        self.markers_tick(now_ms);
        self.vehicle_process_tick(now_ms);
        self.object_move_tick(now_ms);
        let events = self.stream.update(&mut self.pool, &self.entities, now_ms);
        for ev in events {
            match ev {
                StreamEvent::PlayerStreamIn { viewer, other } => {
                    if let Some(o) = self.pool.get(other) {
                        // Varian RPC 32 mengikuti PENERIMA (viewer):
                        // DL = 54B +CustomSkin; 037 = 50B skin base
                        // (custom >20000 -> base artwork, Fase 6).
                        let viewer_is_dl = self.player_is_dl(viewer);
                        let (skin, custom_skin) = if viewer_is_dl {
                            (o.skin, o.custom_skin)
                        } else {
                            (self.base_skin_for(o.skin, o.custom_skin), 0)
                        };
                        let psi = samp_server_protocol::rpc::PlayerStreamIn {
                            player_id: other,
                            team: o.team,
                            skin,
                            custom_skin,
                            pos: o.pos,
                            angle: o.angle,
                            colour_rgba: o.colour_rgba,
                            fighting_style: o.fighting_style,
                            skill_level: o.skill_level,
                            is_dl: viewer_is_dl,
                        };
                        let mut bs = BitStream::new();
                        psi.encode(&mut bs);
                        self.send_rpc(viewer, 32, bs.as_bytes().to_vec());
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::PlayerStreamOut { viewer, other } => {
                    let out = encode_player_stream_out(other);
                    self.send_rpc(viewer, 163, out.as_bytes().to_vec());
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::VehicleStreamIn { viewer, vehicle } => {
                    // Penugasan syncer unoccupied (INFERENSI): viewer
                    // pertama yang men-stream kendaraan jadi syncer.
                    if let Some(v) = self.entities.vehicles.get_mut(vehicle) {
                        if v.syncer.is_none() {
                            v.syncer = Some(viewer);
                        }
                    }
                    // RPC 164 StreamInVehicle — layout TERAMATI
                    // pengirim binary `0x814cd70` (Fase 7): bulk1
                    // 40B (id, model, pos, angle, color1/2, health,
                    // interior, doors u32, panels u32, lights,
                    // tires, siren) + bulk2 23B dari `veh+0xb7`
                    // (mods[14] byte komponen−999, paintjob+1,
                    // colour1 kini i32, colour2 kini i32 —
                    // TERAMATI W7-1; trailer tidak ada di 164,
                    // datang via sync 200/210 + RPC 148).
                    // Sesudahnya RPC 123 plat bila ada, dan
                    // RPC 24 params bila ada params ≠ −1.
                    if let Some(v) = self.entities.vehicles.get(vehicle).cloned() {
                        let mut bs = BitStream::new();
                        bs.write_u16(vehicle);
                        bs.write_i32(v.model_id);
                        bs.write_f32(v.pos[0]);
                        bs.write_f32(v.pos[1]);
                        bs.write_f32(v.pos[2]);
                        bs.write_f32(v.angle);
                        bs.write_u8(v.color1 as u8);
                        bs.write_u8(v.color2 as u8);
                        bs.write_f32(v.health);
                        bs.write_u8(v.interior as u8);
                        bs.write_u32(v.damage_doors);
                        bs.write_u32(v.damage_panels);
                        bs.write_u8(v.damage_lights);
                        bs.write_u8(v.damage_tires);
                        bs.write_u8(u8::from(v.siren));
                        for c in v.components {
                            bs.write_u8(if c >= 1000 { (c - 999) as u8 } else { 0 });
                        }
                        // Byte paintjob tersimpan = paintjob+1
                        // (0 = belum pernah diset; TERAMATI
                        // W7-1 bulk2 `veh+0xb7`).
                        bs.write_u8(v.paintjob.wrapping_add(1) as u8);
                        // Warna kini i32 ×2 (`veh+0xc6/+0xca`;
                        // entity satu pasang warna efektif —
                        // deviasi tercatat W7-1).
                        bs.write_i32(v.color1);
                        bs.write_i32(v.color2);
                        self.send_rpc(viewer, 164, bs.as_bytes().to_vec());
                        if !v.plate.is_empty() {
                            let mut bs = BitStream::new();
                            bs.write_u16(vehicle);
                            bs.write_u8(v.plate.len().min(255) as u8);
                            bs.write_bytes(&v.plate.as_bytes()[..v.plate.len().min(255)]);
                            self.send_rpc(viewer, 123, bs.as_bytes().to_vec());
                        }
                        if v.params.iter().any(|p| *p != -1) {
                            let mut bs = BitStream::new();
                            bs.write_u16(vehicle);
                            for p in v.params {
                                bs.write_u8(p as u8);
                            }
                            self.send_rpc(viewer, 24, bs.as_bytes().to_vec());
                        }
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::VehicleStreamOut { viewer, vehicle } => {
                    // RPC 165 StreamOutVehicle (u16) — tabel RPC Fase 1.
                    let mut bs = BitStream::new();
                    bs.write_u16(vehicle);
                    self.send_rpc(viewer, 165, bs.as_bytes().to_vec());
                    // Syncer keluar → alihkan ke pen-stream lain.
                    let needs_new = self
                        .entities
                        .vehicles
                        .get(vehicle)
                        .is_some_and(|v| v.syncer == Some(viewer));
                    if needs_new {
                        let replacement = self.pool.connected_ids().into_iter().find(|id| {
                            *id != viewer
                                && self
                                    .pool
                                    .get(*id)
                                    .is_some_and(|s| s.streamed_vehicles.contains(&vehicle))
                        });
                        if let Some(v) = self.entities.vehicles.get_mut(vehicle) {
                            v.syncer = replacement;
                        }
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::ObjectStreamIn { viewer, object } => {
                    // Mesin stream tidak lagi menghasilkan event
                    // objek (broadcast binary); arm dipertahankan
                    // untuk kompatibilitas.
                    if let Some(o) = self.entities.objects.get(object).cloned() {
                        let payload = encode_object_create(object, &o);
                        self.send_rpc(viewer, 44, payload);
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::ObjectStreamOut { viewer, object } => {
                    // RPC 47 DestroyObject (u16) — TERAMATI worker5.
                    let mut bs = BitStream::new();
                    bs.write_u16(object);
                    self.send_rpc(viewer, 47, bs.as_bytes().to_vec());
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::ActorStreamIn { viewer, actor } => {
                    // RPC 171 + animasi ulang RPC 173 bila aktor
                    // beranimasi (TERAMATI pengirim `0x8094c60`).
                    if self.send_show_actor(actor, viewer) {
                        if let Some(anim) = self
                            .entities
                            .actors
                            .get(actor)
                            .and_then(|a| a.animation.clone())
                        {
                            let payload = encode_actor_animation(actor, &anim);
                            self.send_rpc(viewer, 173, payload);
                        }
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::ActorStreamOut { viewer, actor } => {
                    // RPC 172 HideActorForPlayer (u16).
                    let mut bs = BitStream::new();
                    bs.write_u16(actor);
                    self.send_rpc(viewer, 172, bs.as_bytes().to_vec());
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::LabelStreamIn { viewer, label } => {
                    if let Some(l) = self.entities.text_labels.get(label).cloned() {
                        let payload = encode_label_show(label, &l);
                        self.send_rpc(viewer, 36, payload);
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::LabelStreamOut { viewer, label } => {
                    // RPC 58 HideTextLabel (u16).
                    let mut bs = BitStream::new();
                    bs.write_u16(label);
                    self.send_rpc(viewer, 58, bs.as_bytes().to_vec());
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::PickupStreamIn { viewer, pickup } => {
                    // RPC 95: i32 id + struct 20B (model, type, pos).
                    if let Some(p) = self.entities.pickups.get(pickup) {
                        let mut bs = BitStream::new();
                        bs.write_i32(i32::from(pickup));
                        bs.write_i32(p.model_id);
                        bs.write_i32(p.pickup_type);
                        bs.write_f32(p.pos[0]);
                        bs.write_f32(p.pos[1]);
                        bs.write_f32(p.pos[2]);
                        self.send_rpc(viewer, 95, bs.as_bytes().to_vec());
                    }
                    self.events.push(GameEvent::Stream(ev));
                }
                StreamEvent::PickupStreamOut { viewer, pickup } => {
                    // RPC 63: i32 id.
                    let mut bs = BitStream::new();
                    bs.write_i32(i32::from(pickup));
                    self.send_rpc(viewer, 63, bs.as_bytes().to_vec());
                    self.events.push(GameEvent::Stream(ev));
                }
            }
        }
        self.npc_synthetic_sync_tick(now_ms);
        self.broadcast_sync_tick();
        self.download_pump_tick();
        let _ = net;
    }

    /// BroadcastSync (TERAMATI `0x80ca950`+`0x80c9db0`): per pemain
    /// state 1/2/3 dengan syncUpdated != 0 dan tanpa freeze teleport,
    /// kirim sync primer terakhir + sekunder dirty (aim/trailer ke
    /// pen-stream pemain; unoccupied ke pen-stream kendaraan), lalu
    /// bersihkan flag. Gate jarak ≥250m drop 50% untuk jalur pemain.
    fn broadcast_sync_tick(&mut self) {
        for pid in self.pool.connected_ids() {
            let (state, sync_updated, frozen, controllable) = {
                let Some(s) = self.pool.get(pid) else {
                    continue;
                };
                (
                    s.state,
                    s.sync_updated,
                    s.teleport_freeze.is_some(),
                    s.controllable,
                )
            };
            if sync_updated == 0 {
                continue;
            }
            if matches!(state, PlayerState::None | PlayerState::Spectating) {
                continue;
            }
            if frozen {
                continue;
            }
            // Primer menurut pasangan (state, syncUpdated).
            let primary: Option<Vec<u8>> = {
                let Some(s) = self.pool.get(pid) else {
                    continue;
                };
                match (state, sync_updated) {
                    (PlayerState::OnFoot, 1) => s.last_foot_sync.clone().map(|mut p| {
                        if !controllable {
                            p.left_right = 0;
                            p.up_down = 0;
                            p.keys = 0;
                        }
                        relay_encode(&SyncPacket::Foot(p), pid)
                    }),
                    (PlayerState::Driver, 2) => s.last_vehicle_sync.clone().map(|mut p| {
                        if !controllable {
                            p.left_right = 0;
                            p.up_down = 0;
                            p.keys = 0;
                        }
                        relay_encode(&SyncPacket::Vehicle(p), pid)
                    }),
                    (PlayerState::Passenger, 3) => {
                        s.last_passenger_sync.clone().map(|mut p| {
                            if !controllable {
                                p.left_right = 0;
                                p.up_down = 0;
                                p.keys = 0;
                            }
                            // Quirk kamera TERAMATI: weapon 43 → Keys &= 0xfb.
                            if p.weapon() == 43 {
                                p.keys &= 0xFB;
                            }
                            relay_encode(&SyncPacket::Passenger(p), pid)
                        })
                    }
                    _ => None,
                }
                .flatten()
            };
            if let Some(data) = primary {
                self.send_to_player_streamers(pid, &data, true);
            }
            // Sekunder menumpang tick primer ini.
            let (aim, trailer, unoccupied) = {
                let Some(s) = self.pool.get(pid) else {
                    continue;
                };
                (
                    if s.aim_dirty {
                        s.aim_sync.clone()
                    } else {
                        None
                    },
                    if s.trailer_dirty {
                        s.trailer_sync.clone()
                    } else {
                        None
                    },
                    if s.unoccupied_dirty {
                        s.unoccupied_sync.clone()
                    } else {
                        None
                    },
                )
            };
            if let Some(aim) = aim {
                if let Some(data) = relay_encode(&SyncPacket::Aim(aim), pid) {
                    self.send_to_player_streamers(pid, &data, true);
                }
            }
            if let Some(trailer) = trailer {
                if let Some(data) = relay_encode(&SyncPacket::Trailer(trailer), pid) {
                    self.send_to_player_streamers(pid, &data, true);
                }
            }
            if let Some(unoccupied) = unoccupied {
                let vehicle_id = unoccupied.vehicle_id;
                if let Some(data) = relay_encode(&SyncPacket::Unoccupied(unoccupied), pid) {
                    self.send_to_vehicle_streamers(pid, vehicle_id, &data);
                }
            }
            if let Some(s) = self.pool.get_mut(pid) {
                s.sync_updated = 0;
                s.aim_dirty = false;
                s.trailer_dirty = false;
                s.unoccupied_dirty = false;
            }
        }
    }

    /// Markers 208 (TERAMATI `0x80c91d0`, W7-5b): sender
    /// mensyaratkan `server+0x54 == 1` persis — mode 2 tidak
    /// mengirim 208 (client menampilkan marker pemain
    /// ter-stream sendiri). Limit jarak = flag `server+0x79`
    /// + radius `server+0x7a`, independen stream_radius.
    /// Throttle per penerima: `now - last > 2500` ms; NPC
    /// tidak menerima.
    fn markers_tick(&mut self, now_ms: u64) {
        if !crate::sync::markers_packet_sent(self.config.show_player_markers) {
            return;
        }
        let limit = self.config.player_marker_radius.is_some();
        let radius = self
            .config
            .player_marker_radius
            .unwrap_or(crate::sync::DEFAULT_MARKER_RADIUS);
        for viewer in self.pool.connected_ids() {
            let due = {
                let Some(s) = self.pool.get(viewer) else {
                    continue;
                };
                if s.is_npc {
                    continue;
                }
                s.last_markers_ms
                    .is_none_or(|last| now_ms.saturating_sub(last) > 2500)
            };
            if !due {
                continue;
            }
            let entries = markers_for(&self.pool, viewer, radius, limit);
            let tuples: Vec<(u16, Option<[f32; 3]>)> =
                entries.iter().map(|e| (e.player_id, e.pos)).collect();
            let bs = encode_markers(&tuples);
            self.raw_outbox.push(RawSend {
                target: viewer,
                data: bs.as_bytes().to_vec(),
                reliability: RELIABILITY_SYNC_PACKET,
                ordering_channel: ORDERING_CHANNEL_SYNC_PACKET,
            });
            if let Some(s) = self.pool.get_mut(viewer) {
                s.last_markers_ms = Some(now_ms);
            }
        }
    }

    /// Pump artwork: maks satu arg1 piece per sesi per tick
    /// (TERAMATI `0x80da2d0`), cap MTU−40; arg2 menutup sesi.
    fn download_pump_tick(&mut self) {
        let compressor = LzmaChunkCompressor;
        let mtu = self.config.mtu;
        let mut finished = Vec::new();
        let pids: Vec<u16> = self.downloads.keys().copied().collect();
        for pid in pids {
            let payloads = {
                let Some(session) = self.downloads.get_mut(&pid) else {
                    continue;
                };
                let out = session.tick(mtu, &compressor);
                for code in session.compress_errors.drain(..) {
                    self.logs.push(ArtworkLog::CompressError { code }.format());
                }
                if session.is_finished() {
                    finished.push(pid);
                }
                out
            };
            for payload in payloads {
                self.send_rpc(pid, 183, payload);
            }
        }
        for pid in finished {
            self.downloads.remove(&pid);
        }
    }

    /// Daftarkan satu entri artconfig (dengan isi file) + broadcast
    /// RPC 179 ke semua pemain (TERAMATI, artwork-dl.md §3.2).
    /// `type`: Char=1 (INFERENSI), Simple/Timed=2 (TERAMATI).
    pub fn register_artconfig_entry(
        &mut self,
        entry: &ArtconfigEntry,
        dff_bytes: &[u8],
        txd_bytes: &[u8],
    ) -> Result<usize, ArtworkError> {
        let (model_type, a, b, c, dff_name, txd_name, time_on, time_off) = match entry {
            ArtconfigEntry::Char {
                base_id,
                new_id,
                dff,
                txd,
            } => (MODEL_TYPE_CHAR, *base_id, *new_id, -1, dff, txd, 0, 0),
            ArtconfigEntry::Simple {
                base_id,
                new_id,
                virtual_world,
                dff,
                txd,
            } => (
                MODEL_TYPE_SIMPLE,
                *base_id,
                *new_id,
                *virtual_world,
                dff,
                txd,
                0,
                0,
            ),
            ArtconfigEntry::SimpleTimed {
                base_id,
                new_id,
                virtual_world,
                dff,
                txd,
                time_on,
                time_off,
            } => (
                MODEL_TYPE_SIMPLE,
                *base_id,
                *new_id,
                *virtual_world,
                dff,
                txd,
                *time_on,
                *time_off,
            ),
        };
        let idx = self.models.register_model(
            model_type, a, b, c, dff_name, txd_name, dff_bytes, txd_bytes, time_on, time_off,
        )?;
        self.broadcast_model_info(idx as u32);
        Ok(idx)
    }

    /// Broadcast satu RPC 179 ke pemain DL terhubung (Fase 6:
    /// client 037 dilewati — tidak punya handler artwork; open.mp
    /// menyaring versi client yang sama).
    pub fn broadcast_model_info(&mut self, pool_id: u32) {
        let count = self.models.model_count() as i32;
        let Some(entry) = self.models.models.get(pool_id as usize) else {
            return;
        };
        let mr = entry.to_model_request(pool_id, count);
        let mut bs = BitStream::new();
        mr.encode(&mut bs);
        let payload = bs.as_bytes().to_vec();
        for id in self.pool.connected_ids() {
            if !self.player_is_dl(id) {
                continue;
            }
            if let Some(s) = send_rpc_single_auto(&self.pool, true, id, 179, payload.clone()) {
                self.outbox.push(s);
            }
        }
    }

    /// Muat `artconfig.txt` dari direktori artwork: parse baris, baca
    /// file DFF/TXD, daftarkan tiap model. Kembalikan baris log.
    /// Gagal baca file model → byte kosong → CRC 0 → `Bad file`
    /// (TERAMATI: entri tidak dimasukkan; log sudah dicatat
    /// `ModelManager.logs`).
    pub fn load_artconfig_from_dir(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        let text = std::fs::read_to_string(dir.join("artconfig.txt"))?;
        let mut logs = Vec::new();
        for entry in crate::artwork::load_artconfig(&text) {
            let (dff_name, txd_name) = match &entry {
                ArtconfigEntry::Char { dff, txd, .. }
                | ArtconfigEntry::Simple { dff, txd, .. }
                | ArtconfigEntry::SimpleTimed { dff, txd, .. } => (dff.clone(), txd.clone()),
            };
            let dff_bytes = std::fs::read(dir.join(&dff_name)).unwrap_or_default();
            let txd_bytes = std::fs::read(dir.join(&txd_name)).unwrap_or_default();
            if let Err(e) = self.register_artconfig_entry(&entry, &dff_bytes, &txd_bytes) {
                if !matches!(e, ArtworkError::BadFile) {
                    logs.push(format!("artconfig: gagal daftar {dff_name}: {e:?}"));
                }
            }
        }
        for l in self.models.logs.drain(..) {
            logs.push(l.format());
        }
        Ok(logs)
    }

    // Fase 5: `send_player_spawn` (RPC 52 S->C) DIHAPUS — aliran
    // asli menyelesaikan spawn via RPC 129 allow + sync pertama;
    // RPC 52 tidak punya sender binary di jalur spawn (worker1 §4,
    // harness Fase 4d menuntut rpc52_count == 0).

    /// Set state byte artwork pemain (`+0x5e`) — dipakai crate 4 saat
    /// spawn (transisi 1→2 BELUM TERBUKTI, W-07/A-05 — jangan dikunci
    /// bahwa pemanggilan ini "benar" sampai Fase 4).
    pub fn set_player_state_byte(&mut self, player_id: u16, state: u8) {
        if let Some(s) = self.pool.get_mut(player_id) {
            s.state_byte = state;
        }
    }

    /// Kirim ulang artwork sync untuk satu pemain (state byte saat ini).
    /// Client 037 dilewati (Fase 6 — tanpa handler artwork).
    pub fn resync_artwork_for_player(&mut self, player_id: u16) {
        if !self.player_is_dl(player_id) {
            return;
        }
        let state_byte = self.pool.get(player_id).map(|s| s.state_byte).unwrap_or(1);
        for action in artwork_sync_for_player(&self.models, state_byte) {
            match action {
                ArtworkSyncAction::SendModelInfo(mr) => {
                    let mut bs = BitStream::new();
                    mr.encode(&mut bs);
                    if let Some(s) = send_rpc_single_auto(
                        &self.pool,
                        true,
                        player_id,
                        179,
                        bs.as_bytes().to_vec(),
                    ) {
                        self.outbox.push(s);
                    }
                }
                ArtworkSyncAction::SendRpc40 => {
                    let bs = encode_player_close();
                    if let Some(s) = send_rpc_single_auto(
                        &self.pool,
                        true,
                        player_id,
                        40,
                        bs.as_bytes().to_vec(),
                    ) {
                        self.outbox.push(s);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::player_pool::PlayerState;
    use samp_server_net::{AuthEnv, NetConfig, RakNetServer};
    use samp_server_protocol::rpc::{encode_file_checksum_request, PlayerConnect};
    use std::net::Ipv4Addr;

    fn world() -> (GameLayer, RakNetServer) {
        let cfg = WorldConfig {
            max_players: 10,
            max_npc: 2,
            stream_radius: 300.0,
            stream_rate_ms: 1000,
            ..Default::default()
        };
        let net_cfg = NetConfig {
            maxplayers: 10,
            max_npc: 2,
            rng_seed: 0xABCD,
            token: 0x1234,
            ..Default::default()
        };
        (GameLayer::new(cfg), RakNetServer::new(net_cfg))
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
    }

    /// RPC 25 valid (encode crate 1) untuk `name` di `port`.
    fn rpc25(name: &[u8], port: u16) -> (SocketAddr, Vec<u8>) {
        let pc = PlayerConnect {
            version: 4062,
            modded: 1,
            name: name.to_vec(),
            challenge_response: 0x1234,
            key: b"3E9".to_vec(),
            version_string: b"0.3.DL".to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        };
        let mut bs = BitStream::new();
        pc.encode(&mut bs);
        let mut rpc = vec![25u8];
        rpc.extend_from_slice(bs.as_bytes());
        (addr(port), rpc)
    }

    /// RPC 25 dengan versi client tertentu (Fase 6: 4057/4062).
    fn rpc25_ver(name: &[u8], port: u16, version: u32, vs: &[u8]) -> (SocketAddr, Vec<u8>) {
        let pc = PlayerConnect {
            version,
            modded: 1,
            name: name.to_vec(),
            challenge_response: 0x1234,
            key: b"3E9".to_vec(),
            version_string: vs.to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        };
        let mut bs = BitStream::new();
        pc.encode(&mut bs);
        let mut rpc = vec![25u8];
        rpc.extend_from_slice(bs.as_bytes());
        (addr(port), rpc)
    }

    fn connect_ver(g: &mut GameLayer, net: &mut RakNetServer, name: &[u8], port: u16, version: u32, vs: &[u8]) -> u16 {
        let (src, rpc) = rpc25_ver(name, port, version, vs);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(net);
        g.player_id_for_addr(src).expect("slot pemain")
    }

    #[test]
    fn spawn_flow_begin_confirm_death_and_no_rpc52() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        g.outbox.clear();
        g.events.clear();
        // Blok spawn + RPC 68.
        let block = SetSpawnInfo {
            team_id: 3,
            model_id: 305,
            custom_model_id: 20001,
            unknown1: 0,
            spawn: [10.0, 20.0, 30.0],
            z_angle: 90.0,
            weapons: [24, 0, 31],
            ammos: [50, 0, 100],
            is_dl: false,
        };
        g.apply_spawn_info(0, block, true);
        assert!(g.outbox.iter().any(|s| s.rpc_id == 68));
        g.outbox.clear();
        // Balas 128: selectable + blok.
        g.reply_request_class(0, 1);
        let resp = g.outbox.iter().find(|s| s.rpc_id == 128).unwrap();
        assert_eq!(resp.reliability, 8);
        assert_eq!(resp.ordering_channel, 0);
        assert_eq!(resp.payload[0], 1);
        g.outbox.clear();
        // Mulai spawn: pending + RPC 22 x2 + slot terisi.
        g.begin_spawn(0);
        let slot = g.pool.get(0).unwrap();
        assert!(slot.spawn_pending);
        assert_eq!(slot.pos, [10.0, 20.0, 30.0]);
        assert_eq!(slot.skin, 305);
        assert_eq!(slot.custom_skin, 20001);
        assert_eq!(slot.team, 3);
        assert_eq!(slot.weapons[2], (24, 50));
        assert_eq!(slot.weapons[5], (31, 100));
        assert_eq!(g.outbox.iter().filter(|s| s.rpc_id == 22).count(), 2);
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 52));
        // Balas 129 allow u8.
        g.reply_request_spawn(0, true);
        let allow = g.outbox.iter().find(|s| s.rpc_id == 129).unwrap();
        assert_eq!(allow.payload, vec![1]);
        assert_eq!(allow.ordering_channel, 0);
        // Konfirmasi via C->S RPC 52: event sekali.
        net.game_queue.push((src, vec![52u8]));
        g.drain_game_queue(&mut net);
        assert!(!g.pool.get(0).unwrap().spawn_pending);
        assert_eq!(
            g.events
                .iter()
                .filter(|e| matches!(e, GameEvent::PlayerSpawned { id: 0 }))
                .count(),
            1
        );
        // Native SpawnPlayer: 129 u32=2 ch2 rel9, pending lagi.
        g.outbox.clear();
        g.request_native_spawn(0);
        let native = g.outbox.iter().find(|s| s.rpc_id == 129).unwrap();
        assert_eq!(native.payload, 2u32.to_le_bytes().to_vec());
        assert_eq!(native.ordering_channel, 2);
        assert_eq!(native.reliability, 9);
        assert!(g.pool.get(0).unwrap().spawn_pending);
        // Death 53: Wasted + pending bersih + UnhandledRpc untuk callback.
        let mut death = vec![53u8, 255];
        death.extend_from_slice(&0xFFFFu16.to_le_bytes());
        net.game_queue.push((src, death));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(0).unwrap().state, PlayerState::Wasted);
        assert!(!g.pool.get(0).unwrap().spawn_pending);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::UnhandledRpc { rpc_id: 53, .. }
        )));
    }

    #[test]
    fn drain_rpc25_creates_player_join_log_and_rpcs() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        assert!(net.game_queue.is_empty());
        // Slot nyata di pool.
        assert_eq!(g.pool.player_count(), 1);
        assert!(g.pool.is_name_taken(b"Farhan"));
        assert_eq!(g.pool.get(0).unwrap().ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(g.pool.get(0).unwrap().port, 50000);
        // Log [join] TERAMATI L-05.
        assert!(g
            .logs
            .iter()
            .any(|l| l == "[join] Farhan has joined the server (0:127.0.0.1)"));
        // Event PlayerConnected.
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerConnected {
                id: 0,
                is_npc: false
            }
        )));
        // RPC 139 PlayerInit terkirim ke pemain baru (INFERENSI).
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 139 && s.target_player_id == 0));
        // Cermin crate 2 terisi: slot + nama + query + IP RCON.
        assert!(net.is_slot_taken(0));
        assert_eq!(net.query_players.len(), 1);
        assert_eq!(net.query_players[0].name, "Farhan");
        assert_eq!(net.query_player_ips, vec![(0, Ipv4Addr::new(127, 0, 0, 1))]);
    }

    #[test]
    fn drain_rpc25_second_player_gets_join_and_init() {
        let (mut g, mut net) = world();
        let (s1, r1) = rpc25(b"Farhan", 50000);
        let (s2, r2) = rpc25(b"Bagas", 50001);
        net.game_queue.push((s1, r1));
        net.game_queue.push((s2, r2));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.player_count(), 2);
        // Pemain kedua menerima RPC 137 pemain pertama (INFERENSI).
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 137 && s.target_player_id == 1));
        // Broadcast 137 pemain kedua ke pemain pertama.
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 137 && s.target_player_id == 0));
    }

    #[test]
    fn drain_0x18_writes_pending_list_inference() {
        let (mut g, mut net) = world();
        net.game_queue.push((addr(50000), vec![0x18, 0x6E, 0x3F]));
        g.drain_game_queue(&mut net);
        // Entri pending dibuat (INFERENSI — penulis BELUM TERBUKTI).
        assert_eq!(net.pending_len(), 1);
    }

    #[test]
    fn drain_0x18_one_byte_net_path_writes_pending_list() {
        // Regresi BUG-N2 (Fase 4d): jalur net meng-enqueue persis
        // `vec![0x18]` 1 byte (handshake.rs handle_cookie_request).
        // Kode lama hanya menerima len==3 sehingga entri pending
        // tidak pernah dibuat dan handshake macet di {0x19,0}.
        let (mut g, mut net) = world();
        net.game_queue.push((addr(50000), vec![0x18]));
        g.drain_game_queue(&mut net);
        assert_eq!(net.pending_len(), 1);
    }

    #[test]
    fn drain_0x22_emits_peer_connected() {
        let (mut g, mut net) = world();
        net.game_queue.push((addr(50000), vec![0x22, 1, 2, 3]));
        g.drain_game_queue(&mut net);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PeerConnected { addr: a } if *a == addr(50000)
        )));
    }

    #[test]
    fn disconnect_cleans_slot_logs_part_and_broadcasts_quit() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.player_count(), 1);
        // Disconnect 0x1d.
        net.game_queue.push((src, vec![0x1d]));
        g.outbox.clear();
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.player_count(), 0);
        assert!(!g.pool.is_name_taken(b"Farhan"));
        assert!(!net.is_slot_taken(0));
        assert!(net.query_players.is_empty());
        assert!(net.query_player_ips.is_empty());
        // Log [part] — `%u` kedua = byte paket mentah (D-15 BELUM).
        assert!(g
            .logs
            .iter()
            .any(|l| l == "[part] Farhan has left the server (0:29)"));
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerDisconnected {
                id: 0,
                reason: DisconnectReason::Quit,
                ..
            }
        )));
        // RPC 138 broadcast — tidak ada pemain lain, jadi outbox kosong
        // untuk 138 (hanya pemain 0 yang ada, dan ia sudah pergi).
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 138));
    }

    #[test]
    fn kick_player_sends_rpc130_cleans_slot_and_closes_peer() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        // Buat record RakNet agar close_peer punya target: kirim 0x18
        // lewat server (cookie benar C-01) — atau langsung: record dibuat
        // handshake; di sini cukup uji slot + RPC 130 + nama.
        g.drain_game_queue(&mut net);
        g.outbox.clear();
        assert!(g.kick_player(&mut net, 0, 1));
        assert_eq!(g.pool.player_count(), 0);
        assert!(!g.pool.is_name_taken(b"Farhan"));
        // RPC 130 reason 1: envelope di net.outbox, rel8 ch0 (Fase 5).
        let kick = net
            .outbox
            .iter()
            .find(|pkt| pkt.data.first() == Some(&samp_server_protocol::rpc::RPC_PACKET_ID))
            .unwrap();
        let (rpc_id, payload, _bits) = samp_server_protocol::rpc::decode_rpc_wire(
            &kick.data,
            (kick.data.len() as u32) * 8,
        )
        .unwrap();
        assert_eq!(rpc_id, 130);
        assert_eq!(payload, vec![1]);
        assert_eq!(kick.reliability, Some(8));
        assert_eq!(kick.ordering_channel, 0);
        // Kick pemain tak ada → false.
        assert!(!g.kick_player(&mut net, 0, 1));
        assert!(!g.kick_player(&mut net, 9, 1));
    }

    /// Fase 6 Tier-2: kick persis KickPlayer asli — notifikasi
    /// `0x20` rel6/ch0, tanpa RPC130, DeletePlayer reason 2
    /// (log `[part] (0:2)`, event `Kicked(2)`, RPC138 reason 2).
    #[test]
    fn kick_player_no_reject_sends_0x20_and_reason2() {
        let (mut g, mut net) = world();
        g.pool
            .add_player(b"Subjek", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.pool
            .add_player(b"Penonton", Ipv4Addr::LOCALHOST, 50001, false)
            .unwrap();
        assert!(g.kick_player_no_reject(&mut net, 0, 2));
        assert_eq!(g.pool.player_count(), 1);
        assert!(g.pool.get(0).is_none());
        // Paket 0x20 rel6 ch0 ke subjek; tidak ada RPC130.
        let notif = net
            .outbox
            .iter()
            .find(|pkt| pkt.data == vec![0x20])
            .expect("paket notifikasi 0x20");
        assert_eq!(notif.addr.port(), 50000);
        assert_eq!(notif.reliability, Some(6));
        assert_eq!(notif.ordering_channel, 0);
        assert!(
            !net.outbox.iter().any(|pkt| {
                pkt.data.first() == Some(&samp_server_protocol::rpc::RPC_PACKET_ID)
                    && pkt.data.get(1) == Some(&130)
            }),
            "kick Tier-2 tidak boleh mengirim RPC130"
        );
        // Log [part] reason 2 + event Kicked(2).
        assert!(
            g.logs
                .iter()
                .any(|l| l == "[part] Subjek has left the server (0:2)"),
            "log [part] (0:2): {:?}",
            g.logs
        );
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerDisconnected {
                id: 0,
                reason: DisconnectReason::Kicked(2),
                ..
            }
        )));
        // RPC138 reason 2 ke penonton.
        let quit = g
            .outbox
            .iter()
            .find(|s| s.rpc_id == 138)
            .expect("RPC138 ke penonton");
        assert_eq!(quit.target_player_id, 1);
        let mut bs = samp_server_protocol::BitStream::from_bytes(&quit.payload, true);
        assert_eq!(bs.read_u16(), Some(0));
        assert_eq!(bs.read_u8(), Some(2));
        // Pemain tak ada → false.
        assert!(!g.kick_player_no_reject(&mut net, 9, 2));
    }

    #[test]
    fn sync_net_mirrors_npc_counted_but_filtered_by_builders() {
        let (mut g, mut net) = world();
        // 1 player + 1 NPC.
        g.pool
            .add_player(b"Farhan", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.pool
            .add_player(b"Bot1", Ipv4Addr::LOCALHOST, 50001, true)
            .unwrap();
        g.sync_net_mirrors(&mut net);
        // Count `i` memakai query_players.len() (crate 2) = 2 (Q-16).
        assert_eq!(net.query_players.len(), 2);
        // Builder `c` crate 1 menyaring NPC → hanya Farhan.
        let header = samp_server_protocol::query::build_query_header(
            Ipv4Addr::new(127, 0, 0, 1),
            7777,
            b'c',
        );
        let reply =
            samp_server_protocol::query::build_players_reply(&header, &net.query_players).unwrap();
        // count u16 = 1, nama Farhan saja.
        assert_eq!(&reply[11..13], &[1, 0]);
        assert!(reply.windows(6).any(|w| w == b"Farhan"));
        assert!(!reply.windows(4).any(|w| w == b"Bot1"));
    }

    #[test]
    fn artwork_connect_sends_model_info_state1_no_rpc40() {
        let (mut g, mut net) = world();
        // Daftarkan 1 model (byte dummy → CRC != 0).
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "model.dff".to_string(),
            txd: "model.txd".to_string(),
        };
        let idx = g
            .register_artconfig_entry(&entry, b"dff-bytes", b"txd-bytes")
            .unwrap();
        assert_eq!(idx, 0);
        g.outbox.clear();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        // RPC 179 terkirim ke pemain baru (state byte 1).
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 179 && s.target_player_id == 0));
        // RPC 40 TIDAK (hanya state 2).
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 40));
    }

    #[test]
    fn artwork_state2_sends_rpc40() {
        let (mut g, _net) = world();
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "m.dff".to_string(),
            txd: "m.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        g.pool
            .add_player(b"Farhan", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.set_player_state_byte(0, 2);
        g.outbox.clear();
        g.resync_artwork_for_player(0);
        assert!(g.outbox.iter().any(|s| s.rpc_id == 179));
        assert!(g.outbox.iter().any(|s| s.rpc_id == 40));
    }

    #[test]
    fn connect_037_stores_version_and_skips_artwork() {
        let (mut g, mut net) = world();
        let entry = ArtconfigEntry::Char {
            base_id: 7,
            new_id: 20001,
            dff: "skin.dff".to_string(),
            txd: "skin.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff-bytes", b"txd-bytes").unwrap();
        g.outbox.clear();
        let id037 = connect_ver(&mut g, &mut net, b"Pemain037", 50000, 4057, b"0.3.7-R5");
        let slot = g.pool.get(id037).unwrap();
        assert_eq!(slot.client_version, 4057);
        assert!(!slot.is_dl);
        assert_eq!(slot.version_string, b"0.3.7-R5".to_vec());
        // Tanpa RPC 179/40 untuk 037; RPC 139 tetap terkirim.
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 179 && s.target_player_id == id037));
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 40 && s.target_player_id == id037));
        assert!(g.outbox.iter().any(|s| s.rpc_id == 139 && s.target_player_id == id037));
        // Kontrol DL: versi tersimpan + artwork terkirim.
        g.outbox.clear();
        let iddl = connect_ver(&mut g, &mut net, b"PemainDL", 50001, 4062, b"0.3.DL-R1");
        let slot = g.pool.get(iddl).unwrap();
        assert_eq!(slot.client_version, 4062);
        assert!(slot.is_dl);
        assert!(g.outbox.iter().any(|s| s.rpc_id == 179 && s.target_player_id == iddl));
    }

    #[test]
    fn spawn_block_variant_per_client_128_and_68() {
        let (mut g, mut net) = world();
        let id037 = connect_ver(&mut g, &mut net, b"Pemain037", 50000, 4057, b"0.3.7-R5");
        let iddl = connect_ver(&mut g, &mut net, b"PemainDL", 50001, 4062, b"0.3.DL-R1");
        g.outbox.clear();
        g.reply_request_class(id037, 1);
        g.reply_request_class(iddl, 1);
        let p037 = &g.outbox.iter().find(|s| s.rpc_id == 128 && s.target_player_id == id037).unwrap().payload;
        let pdl = &g.outbox.iter().find(|s| s.rpc_id == 128 && s.target_player_id == iddl).unwrap().payload;
        // 037: payload 47B (blok 46B); DL: 51B (blok 50B).
        assert_eq!(p037.len(), 47);
        assert_eq!(pdl.len(), 51);
        let mut bs = BitStream::from_bytes(p037, true);
        assert!(RequestClassResponse::decode(&mut bs, false).is_some());
        let mut bs = BitStream::from_bytes(pdl, true);
        assert!(RequestClassResponse::decode(&mut bs, true).is_some());
        // RPC 68 mengikuti varian yang sama.
        g.outbox.clear();
        let block = g.default_spawn_block();
        g.apply_spawn_info(id037, block.clone(), true);
        g.apply_spawn_info(iddl, block, true);
        let p68_037 = &g.outbox.iter().find(|s| s.rpc_id == 68 && s.target_player_id == id037).unwrap().payload;
        let p68_dl = &g.outbox.iter().find(|s| s.rpc_id == 68 && s.target_player_id == iddl).unwrap().payload;
        assert_eq!(p68_037.len(), 46);
        assert_eq!(p68_dl.len(), 50);
    }

    #[test]
    fn broadcast_model_info_only_to_dl_players() {
        let (mut g, mut net) = world();
        let id037 = connect_ver(&mut g, &mut net, b"Pemain037", 50000, 4057, b"0.3.7-R5");
        let iddl = connect_ver(&mut g, &mut net, b"PemainDL", 50001, 4062, b"0.3.DL-R1");
        g.outbox.clear();
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "m.dff".to_string(),
            txd: "m.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        let targets: Vec<u16> = g.outbox.iter().filter(|s| s.rpc_id == 179).map(|s| s.target_player_id).collect();
        assert_eq!(targets, vec![iddl]);
        assert!(!targets.contains(&id037));
        // Resync juga melewati 037.
        g.outbox.clear();
        g.resync_artwork_for_player(id037);
        assert!(g.outbox.is_empty());
    }

    #[test]
    fn file_request_from_037_ignored_dl_served() {
        let (mut g, mut net) = world();
        let dir = std::env::temp_dir().join("samp-world-test-art-037");
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("m.dff"), b"dff-content").unwrap();
        std::fs::write(dir.join("m.txd"), b"txd-content").unwrap();
        g.models.art_path = dir.to_string_lossy().into_owned();
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "m.dff".to_string(),
            txd: "m.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff-content", b"txd-content").unwrap();
        let crc = crate::artwork::crc32(b"dff-content");
        let id037 = connect_ver(&mut g, &mut net, b"Pemain037", 50000, 4057, b"0.3.7-R5");
        let iddl = connect_ver(&mut g, &mut net, b"PemainDL", 50001, 4062, b"0.3.DL-R1");
        let req = encode_file_checksum_request(crc);
        let mut pkt = vec![181u8];
        pkt.extend_from_slice(req.as_bytes());
        // 037 meminta file -> diabaikan total.
        g.outbox.clear();
        net.game_queue.push((addr(50000), pkt.clone()));
        g.drain_game_queue(&mut net);
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 183));
        assert!(!g.downloads.contains_key(&id037));
        // DL meminta file sama -> StartDownload + sesi aktif.
        g.outbox.clear();
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert!(g.outbox.iter().any(|s| s.rpc_id == 183 && s.target_player_id == iddl));
        assert!(g.downloads.contains_key(&iddl));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streamin_variant_per_viewer_and_base_skin() {
        let (mut g, mut net) = world();
        let entry = ArtconfigEntry::Char {
            base_id: 7,
            new_id: 20001,
            dff: "skin.dff".to_string(),
            txd: "skin.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        // base_skin_for: custom terdaftar -> base; tanpa entri ->
        // skin tersimpan verbatim (Fase 7: resolve-gagal binary
        // menyimpan argumen apa adanya, SetPlayerSkin 0x80e34e0);
        // normal utuh.
        assert_eq!(g.base_skin_for(20001, 0), 7);
        assert_eq!(g.base_skin_for(0, 20001), 7);
        assert_eq!(g.base_skin_for(20099, 0), 20099);
        assert_eq!(g.base_skin_for(0, 20099), 0);
        assert_eq!(g.base_skin_for(7, 20099), 7);
        assert_eq!(g.base_skin_for(7, 0), 7);
        let id037 = connect_ver(&mut g, &mut net, b"Pemain037", 50000, 4057, b"0.3.7-R5");
        let iddl = connect_ver(&mut g, &mut net, b"PemainDL", 50001, 4062, b"0.3.DL-R1");
        // Subjek DL: skin base 0 + custom 20001 (jalur spawn-block).
        // Subjek 037: skin 20001 (jalur SetPlayerSkin), custom 0.
        for (id, skin, custom) in [(iddl, 0, 20001), (id037, 20001, 0)] {
            let s = g.pool.get_mut(id).unwrap();
            s.pos = [100.0, 200.0, 10.0];
            s.state = PlayerState::OnFoot;
            s.skin = skin;
            s.custom_skin = custom;
        }
        g.outbox.clear();
        g.tick(&mut net, 2000);
        // Ke 037: 50B, skin base 7 (custom subjek DL dipetakan).
        let p037 = &g.outbox.iter().find(|s| s.rpc_id == 32 && s.target_player_id == id037).unwrap().payload;
        assert_eq!(p037.len(), 50);
        let mut bs = BitStream::from_bytes(p037, true);
        let psi = samp_server_protocol::rpc::PlayerStreamIn::decode(&mut bs, false).unwrap();
        assert_eq!(psi.player_id, iddl);
        assert_eq!(psi.skin, 7);
        assert_eq!(psi.pos, [100.0, 200.0, 10.0]);
        // Ke DL: 54B, skin passthrough 20001 (representasi asli DL).
        let pdl = &g.outbox.iter().find(|s| s.rpc_id == 32 && s.target_player_id == iddl).unwrap().payload;
        assert_eq!(pdl.len(), 54);
        let mut bs = BitStream::from_bytes(pdl, true);
        let psi = samp_server_protocol::rpc::PlayerStreamIn::decode(&mut bs, true).unwrap();
        assert_eq!(psi.player_id, id037);
        assert_eq!(psi.skin, 20001);
        assert_eq!(psi.custom_skin, 0);
    }

    /// Fase 7 (W7-3) RPC 153 produksi — native `SetPlayerSkin`
    /// binary 03DL `0x80e34e0` / 037 `0x80d7ce0` (TERAMATI
    /// decompile `w7-03dl-080e34e0.c`): validasi connected,
    /// resolve artwork (skin>20000 → base+custom; gagal →
    /// verbatim+custom 0), gate spawn-info terpasang
    /// (+0x301b), kirim 153 streamed ke penonton lalu unicast
    /// ke subjek (type2 = ch2/rel9), subjek DL menyusul RPC 68
    /// blok spawn (037: tanpa 68).
    #[test]
    fn set_player_skin_sends_153_streamed_then_unicast_then_68_dl() {
        let (mut g, mut net) = world();
        g.models.use_artwork = true;
        let entry = ArtconfigEntry::Char {
            base_id: 7,
            new_id: 20001,
            dff: "skin.dff".to_string(),
            txd: "skin.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        let subject = connect_ver(&mut g, &mut net, b"SubjekDL", 50000, 4062, b"0.3.DL-R1");
        let viewer_dl = connect_ver(&mut g, &mut net, b"LihatDL", 50001, 4062, b"0.3.DL-R1");
        let viewer_037 = connect_ver(&mut g, &mut net, b"Lihat037", 50002, 4057, b"0.3.7-R5");
        let bystander = connect_ver(&mut g, &mut net, b"JauhDL", 50003, 4062, b"0.3.DL-R1");
        for id in [subject, viewer_dl, viewer_037] {
            let s = g.pool.get_mut(id).unwrap();
            s.pos = [100.0, 200.0, 10.0];
            s.state = PlayerState::OnFoot;
        }
        g.pool.get_mut(bystander).unwrap().pos = [5000.0, 5000.0, 10.0];
        g.tick(&mut net, 2000);
        // Gate +0x301b: blok spawn terpasang untuk subjek.
        let block = g.default_spawn_block();
        g.apply_spawn_info(subject, block, false);
        g.outbox.clear();
        assert!(g.set_player_skin(subject, 20001));
        // Store binary: skin=base, custom=argumen; blok ikut.
        let s = g.pool.get(subject).unwrap();
        assert_eq!(s.skin, 7);
        assert_eq!(s.custom_skin, 20001);
        let b = s.spawn_block.as_ref().unwrap();
        assert_eq!(b.model_id, 7);
        assert_eq!(b.custom_model_id, 20001);
        // Urutan kirim: 153 streamed (DL lalu 037), 153 unicast
        // subjek, 68 subjek. Bystander tidak menerima apa pun.
        let seq: Vec<(u8, u16)> = g
            .outbox
            .iter()
            .map(|s| (s.rpc_id, s.target_player_id))
            .collect();
        assert_eq!(
            seq,
            vec![
                (153, viewer_dl),
                (153, viewer_037),
                (153, subject),
                (68, subject)
            ]
        );
        for send in &g.outbox {
            assert_eq!(send.reliability, 9);
            assert_eq!(send.ordering_channel, 2);
        }
        // Payload DL: 10B u16 pid + u32 skin base + u32 custom.
        let p_dl = &g.outbox[0].payload;
        assert_eq!(p_dl.len(), 10);
        let mut bs = BitStream::from_bytes(p_dl, true);
        let d = samp_server_protocol::rpc::SetPlayerSkin::decode(&mut bs, true).unwrap();
        assert_eq!(d.player_id, u32::from(subject));
        assert_eq!(d.skin, 7);
        assert_eq!(d.custom_skin, 20001);
        // Payload 037: 8B u32 pid + u32 skin base.
        let p_037 = &g.outbox[1].payload;
        assert_eq!(p_037.len(), 8);
        let mut bs = BitStream::from_bytes(p_037, true);
        let d = samp_server_protocol::rpc::SetPlayerSkin::decode(&mut bs, false).unwrap();
        assert_eq!(d.player_id, u32::from(subject));
        assert_eq!(d.skin, 7);
        // Unicast subjek DL sama dengan payload DL penonton.
        assert_eq!(g.outbox[2].payload, *p_dl);
        // RPC 68: blok DL 50B dengan skin baru.
        assert_eq!(g.outbox[3].payload.len(), 50);
        let mut bs = BitStream::from_bytes(&g.outbox[3].payload, true);
        let blk = SetSpawnInfo::decode(&mut bs, true).unwrap();
        assert_eq!(blk.model_id, 7);
        assert_eq!(blk.custom_model_id, 20001);
    }

    /// Gate +0x301b: tanpa blok spawn terpasang, SetPlayerSkin
    /// hanya menyimpan field (return 1) tanpa RPC 153/68.
    #[test]
    fn set_player_skin_without_spawn_info_stores_only() {
        let (mut g, mut net) = world();
        let subject = connect_ver(&mut g, &mut net, b"Subjek", 50000, 4062, b"0.3.DL-R1");
        g.outbox.clear();
        assert!(g.set_player_skin(subject, 42));
        assert_eq!(g.pool.get(subject).unwrap().skin, 42);
        assert_eq!(g.pool.get(subject).unwrap().custom_skin, 0);
        assert!(g.outbox.is_empty());
        // Pemain tidak ada -> false (return 0 binary).
        assert!(!g.set_player_skin(9, 7));
    }

    /// Resolve gagal (custom tak terdaftar): binary menyimpan
    /// argumen verbatim + custom 0. Subjek 037 tidak menerima
    /// RPC 68 susulan (037 `0x80d7ce0` tanpa 68).
    #[test]
    fn set_player_skin_unregistered_custom_verbatim_037_subject() {
        let (mut g, mut net) = world();
        g.models.use_artwork = true;
        let subject = connect_ver(&mut g, &mut net, b"Subjek037", 50000, 4057, b"0.3.7-R5");
        let viewer = connect_ver(&mut g, &mut net, b"LihatDL", 50001, 4062, b"0.3.DL-R1");
        for id in [subject, viewer] {
            let s = g.pool.get_mut(id).unwrap();
            s.pos = [0.0, 0.0, 10.0];
            s.state = PlayerState::OnFoot;
        }
        g.tick(&mut net, 2000);
        let block = g.default_spawn_block();
        g.apply_spawn_info(subject, block, false);
        g.outbox.clear();
        assert!(g.set_player_skin(subject, 20099));
        let s = g.pool.get(subject).unwrap();
        assert_eq!(s.skin, 20099);
        assert_eq!(s.custom_skin, 0);
        let seq: Vec<(u8, u16)> = g
            .outbox
            .iter()
            .map(|s| (s.rpc_id, s.target_player_id))
            .collect();
        assert_eq!(seq, vec![(153, viewer), (153, subject)]);
        // Penonton DL: skin verbatim 20099, custom 0.
        let mut bs = BitStream::from_bytes(&g.outbox[0].payload, true);
        let d = samp_server_protocol::rpc::SetPlayerSkin::decode(&mut bs, true).unwrap();
        assert_eq!(d.skin, 20099);
        assert_eq!(d.custom_skin, 0);
        // Subjek 037: 8B skin verbatim.
        assert_eq!(g.outbox[1].payload.len(), 8);
        let mut bs = BitStream::from_bytes(&g.outbox[1].payload, true);
        let d = samp_server_protocol::rpc::SetPlayerSkin::decode(&mut bs, false).unwrap();
        assert_eq!(d.skin, 20099);
        // Artwork mati: skin >20000 juga verbatim (gate global
        // artwork binary).
        g.models.use_artwork = false;
        g.outbox.clear();
        assert!(g.set_player_skin(subject, 20001));
        assert_eq!(g.pool.get(subject).unwrap().skin, 20001);
        assert_eq!(g.pool.get(subject).unwrap().custom_skin, 0);
    }

    /// Fase 7 (W7-3) aktor 037: skin aktor teresolusi saat
    /// pembuatan (ctor `0x809c700`) — penonton 037 menerima
    /// base untuk custom terdaftar, 0 untuk tak terdaftar,
    /// verbatim untuk model <=20000 (tanpa clamp 311 lama).
    #[test]
    fn actor_skin_base_for_037_viewer_w7() {
        let (mut g, mut net) = world();
        g.models.use_artwork = true;
        let entry = ArtconfigEntry::Char {
            base_id: 7,
            new_id: 20001,
            dff: "skin.dff".to_string(),
            txd: "skin.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        assert_eq!(g.resolve_actor_skin(20001), (7, 20001));
        assert_eq!(g.resolve_actor_skin(20099), (0, 0));
        assert_eq!(g.resolve_actor_skin(400), (400, 0));
        let viewer_dl = connect_ver(&mut g, &mut net, b"LihatDL", 50000, 4062, b"0.3.DL-R1");
        let viewer_037 = connect_ver(&mut g, &mut net, b"Lihat037", 50001, 4057, b"0.3.7-R5");
        // Aktor custom terdaftar.
        let (skin, custom) = g.resolve_actor_skin(20001);
        let actor_id = g
            .entities
            .actors
            .alloc(crate::entity_pools::Actor {
                model_id: skin as i32,
                custom_skin: custom as i32,
                pos: [1.0, 2.0, 3.0],
                angle: 45.0,
                health: 100.0,
                virtual_world: 0,
                invulnerable: true,
                animation: None,
            })
            .unwrap();
        g.outbox.clear();
        assert!(g.send_show_actor(actor_id, viewer_dl));
        assert!(g.send_show_actor(actor_id, viewer_037));
        assert!(!g.send_show_actor(999, viewer_dl));
        assert_eq!(g.outbox.len(), 2);
        // DL: 31B skin base 7 + custom 20001.
        assert_eq!(g.outbox[0].rpc_id, 171);
        assert_eq!(g.outbox[0].payload.len(), 31);
        let mut bs = BitStream::from_bytes(&g.outbox[0].payload, true);
        let d = samp_server_protocol::rpc::ShowActorForPlayer::decode(&mut bs, true).unwrap();
        assert_eq!(d.skin_id, 7);
        assert_eq!(d.custom_skin, 20001);
        assert!(d.invulnerable);
        // 037: 27B skin base 7.
        assert_eq!(g.outbox[1].payload.len(), 27);
        let mut bs = BitStream::from_bytes(&g.outbox[1].payload, true);
        let d = samp_server_protocol::rpc::ShowActorForPlayer::decode(&mut bs, false).unwrap();
        assert_eq!(d.skin_id, 7);
        // Aktor model 400 (>311, bukan custom): 037 verbatim 400.
        let (skin, custom) = g.resolve_actor_skin(400);
        let actor2 = g
            .entities
            .actors
            .alloc(crate::entity_pools::Actor {
                model_id: skin as i32,
                custom_skin: custom as i32,
                pos: [0.0, 0.0, 0.0],
                angle: 0.0,
                health: 100.0,
                virtual_world: 0,
                invulnerable: true,
                animation: None,
            })
            .unwrap();
        g.outbox.clear();
        assert!(g.send_show_actor(actor2, viewer_037));
        let mut bs = BitStream::from_bytes(&g.outbox[0].payload, true);
        let d = samp_server_protocol::rpc::ShowActorForPlayer::decode(&mut bs, false).unwrap();
        assert_eq!(d.skin_id, 400);
    }

    #[test]
    fn file_request_default_gate_allows_and_pump_sends_lzma_piece() {
        let (mut g, mut net) = world();
        // Gate default = AllowAllGate (TERAMATI preset 1).
        // Model + file di artpath sementara.
        let dir = std::env::temp_dir().join("samp-world-test-art");
        let _ = std::fs::create_dir_all(&dir);
        let dff = vec![0xAAu8; 9000];
        let txd = vec![0xBBu8; 100];
        std::fs::write(dir.join("m.dff"), &dff).unwrap();
        std::fs::write(dir.join("m.txd"), &txd).unwrap();
        g.models.art_path = dir.to_string_lossy().into_owned();
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "m.dff".to_string(),
            txd: "m.txd".to_string(),
        };
        g.register_artconfig_entry(&entry, &dff, &txd).unwrap();
        let crc = crate::artwork::crc32(&dff);
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        // RPC 181 DFF.
        let req = encode_file_checksum_request(crc);
        let mut pkt = vec![181u8];
        pkt.extend_from_slice(req.as_bytes());
        net.game_queue.push((src, pkt));
        g.outbox.clear();
        g.drain_game_queue(&mut net);
        // StartDownload RPC 183: byte 5 + type 1 + CRC.
        let start = g.outbox.iter().find(|s| s.rpc_id == 183).unwrap();
        assert_eq!(start.payload[0], 5);
        assert_eq!(start.payload[1], 1);
        assert_eq!(g.downloads.get(&0).unwrap().total_chunks, 2); // 9000>>12 = 2
                                                                  // Tick → piece pertama chunk LZMA (arg1, ordering 5).
        g.outbox.clear();
        g.tick(&mut net, 1000);
        let chunk = g.outbox.iter().find(|s| s.rpc_id == 183).unwrap();
        assert_eq!(chunk.ordering_channel, 5);
        assert_eq!(chunk.payload[0], 1);
        assert_eq!(chunk.payload[1], 2); // satu piece (0xAA mudah kompres)
        let uncomp = u32::from_le_bytes([
            chunk.payload[2],
            chunk.payload[3],
            chunk.payload[4],
            chunk.payload[5],
        ]);
        assert_eq!(uncomp, 4096);
        let piece_len = u32::from_le_bytes([
            chunk.payload[6],
            chunk.payload[7],
            chunk.payload[8],
            chunk.payload[9],
        ]) as usize;
        let back = crate::lzma::decompress_chunk(&chunk.payload[10..10 + piece_len], 4096).unwrap();
        assert_eq!(back, vec![0xAAu8; 4096]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_request_denied_sends_arg0() {
        let (mut g, mut net) = world();
        g.download_gate = Box::new(crate::artwork::DenyAllGate);
        let entry = ArtconfigEntry::Simple {
            base_id: 400,
            new_id: 20000,
            virtual_world: 0,
            dff: "m.dff".to_string(),
            txd: "m.txd".to_string(),
        };
        let dir = std::env::temp_dir().join("samp-world-test-art2");
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("m.dff"), b"dff").unwrap();
        std::fs::write(dir.join("m.txd"), b"txd").unwrap();
        g.models.art_path = dir.to_string_lossy().into_owned();
        g.register_artconfig_entry(&entry, b"dff", b"txd").unwrap();
        let crc = crate::artwork::crc32(b"dff");
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        let req = encode_file_checksum_request(crc);
        let mut pkt = vec![181u8];
        pkt.extend_from_slice(req.as_bytes());
        net.game_queue.push((src, pkt));
        g.outbox.clear();
        g.drain_game_queue(&mut net);
        // Deny → arg0 terkirim (client error 6001), bukan diam.
        let fail = g.outbox.iter().find(|s| s.rpc_id == 183).unwrap();
        assert_eq!(fail.payload, vec![0]);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::DownloadRequested {
                outcome: DownloadOutcome::Denied,
                ..
            }
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finish_download_no_rpc185() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        net.game_queue.push((src, vec![184u8]));
        g.outbox.clear();
        g.drain_game_queue(&mut net);
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 185));
        assert!(g
            .events
            .iter()
            .any(|e| matches!(e, GameEvent::DownloadFinished { player_id: 0 })));
    }

    #[test]
    fn foot_sync_updates_slot_and_relays_only_to_streaming() {
        let (mut g, mut net) = world();
        // Dua pemain berdekatan → stream-in dulu via tick.
        g.pool
            .add_player(b"AAA", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.pool
            .add_player(b"BBB", Ipv4Addr::LOCALHOST, 50001, false)
            .unwrap();
        for id in [0u16, 1] {
            let s = g.pool.get_mut(id).unwrap();
            s.state = PlayerState::OnFoot;
            s.pos = [0.0, 0.0, 0.0];
        }
        g.pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        g.tick(&mut net, 1001);
        // Stream-in: pemain 1 di-stream untuk 0 (dan sebaliknya).
        assert!(g.pool.get(0).unwrap().streamed_players.contains(&1));
        // FootSync dari pemain 1 (pos baru) → relay ke pemain 0 saja.
        let foot = crate::sync::FootSync {
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [100.0, 50.0, 3.0],
            rotation: [1.0, 0.0, 0.0, 0.0],
            health_armour: (90.0, 50.0),
            weapon_additional_key: 0,
            special_action: 0,
            velocity: [0.0, 0.0, 0.0],
            surfing_offset: [0.0, 0.0, 0.0],
            surfing_id: 0,
            surfing_type: crate::sync::SurfingType::None,
            animation_id: 0,
            animation_flags: 0,
        };
        // Paket client = bulk read 68 byte (quat w-first).
        let mut rbs = BitStream::new();
        foot.write_bulk(&mut rbs);
        let mut pkt = vec![207u8];
        pkt.extend_from_slice(rbs.as_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        // Slot pemain 1 ter-update; relay menunggu tick BroadcastSync.
        assert_eq!(g.pool.get(1).unwrap().pos, [100.0, 50.0, 3.0]);
        assert_eq!(g.pool.get(1).unwrap().state, PlayerState::OnFoot);
        assert_eq!(g.pool.get(1).unwrap().sync_updated, 1);
        g.raw_outbox.clear();
        g.tick(&mut net, 2002);
        // Relay 207 hanya ke pemain 0 (yang men-stream 1), rel7/ch1.
        let relays: Vec<_> = g
            .raw_outbox
            .iter()
            .filter(|r| r.data.first() == Some(&207))
            .collect();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].target, 0);
        assert_eq!(relays[0].reliability, 7);
        assert_eq!(relays[0].ordering_channel, 1);
        // Flag dibersihkan sesudah BroadcastSync.
        assert_eq!(g.pool.get(1).unwrap().sync_updated, 0);
    }

    #[test]
    fn tick_stream_in_sends_rpc32_and_out_sends_rpc163() {
        let (mut g, mut net) = world();
        g.pool
            .add_player(b"AAA", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.pool
            .add_player(b"BBB", Ipv4Addr::LOCALHOST, 50001, false)
            .unwrap();
        for id in [0u16, 1] {
            let s = g.pool.get_mut(id).unwrap();
            s.state = PlayerState::OnFoot;
            s.pos = [0.0, 0.0, 0.0];
        }
        g.pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        g.tick(&mut net, 1001);
        // RPC 32 ke kedua arah (0←1 dan 1←0).
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 32 && s.target_player_id == 0));
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 32 && s.target_player_id == 1));
        // Pindah pemain 1 jauh → tick berikutnya (rate gate per pemain
        // >1000 ms) → RPC 163 stream-out.
        g.pool.get_mut(1).unwrap().pos = [10000.0, 0.0, 0.0];
        g.outbox.clear();
        g.tick(&mut net, 2002);
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 163 && s.target_player_id == 0));
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 163 && s.target_player_id == 1));
    }

    fn add_onfoot(g: &mut GameLayer, name: &[u8], port: u16, pos: [f32; 3], vw: i32) -> u16 {
        let id = g.pool.add_player(name, Ipv4Addr::LOCALHOST, port, false).unwrap();
        let s = g.pool.get_mut(id).unwrap();
        s.state = PlayerState::OnFoot;
        s.pos = pos;
        s.virtual_world = vw;
        id
    }

    fn has_rpc(g: &GameLayer, rpc: u8, target: u16) -> bool {
        g.outbox.iter().any(|s| s.rpc_id == rpc && s.target_player_id == target)
    }

    #[test]
    fn w7_actor_label_pickup_stream_by_distance_and_vw() {
        let (mut g, mut net) = world();
        let near = add_onfoot(&mut g, b"NEA", 50010, [0.0, 0.0, 0.0], 0);
        let far = add_onfoot(&mut g, b"FAR", 50011, [10000.0, 0.0, 0.0], 0);
        let wrong_vw = add_onfoot(&mut g, b"WRV", 50012, [0.0, 0.0, 0.0], 1);
        g.add_actor(0, crate::entity_pools::Actor { pos: [5.0, 0.0, 0.0], ..Default::default() });
        g.add_pickup(0, crate::entity_pools::Pickup { pos: [5.0, 0.0, 0.0], ..Default::default() });
        // Label: kirim segera saat buat tanpa cek VW (binary) —
        // near + wrong_vw menerima 36, far tidak.
        g.add_label(0, crate::entity_pools::TextLabel {
            pos: [5.0, 0.0, 0.0],
            draw_distance: 50.0,
            text: "halo".to_string(),
            ..Default::default()
        });
        assert!(has_rpc(&g, 36, near));
        assert!(has_rpc(&g, 36, wrong_vw));
        assert!(!has_rpc(&g, 36, far));
        g.outbox.clear();
        g.tick(&mut net, 1001);
        // Streamer: aktor/pickup hanya near; label wrong_vw keluar.
        assert!(has_rpc(&g, 171, near));
        assert!(!has_rpc(&g, 171, far));
        assert!(!has_rpc(&g, 171, wrong_vw));
        assert!(has_rpc(&g, 95, near));
        assert!(!has_rpc(&g, 95, wrong_vw));
        assert!(has_rpc(&g, 58, wrong_vw));
        assert!(!has_rpc(&g, 58, near));
        // Aktor bergerak jauh → stream-out 172 untuk near.
        g.set_actor_pos(0, [9000.0, 0.0, 0.0]);
        assert!(has_rpc(&g, 176, near));
        g.outbox.clear();
        g.tick(&mut net, 2002);
        assert!(has_rpc(&g, 172, near));
    }

    #[test]
    fn w7_set_vehicle_pos_driver_freeze_passenger_159() {
        let (mut g, _net) = world();
        let driver = add_onfoot(&mut g, b"DRV", 50020, [0.0, 0.0, 0.0], 0);
        let passenger = add_onfoot(&mut g, b"PSG", 50021, [0.0, 0.0, 0.0], 0);
        let bystander = add_onfoot(&mut g, b"BYS", 50022, [0.0, 0.0, 0.0], 0);
        g.entities.vehicles.insert_at(1, crate::entity_pools::Vehicle {
            driver_id: Some(driver),
            ..Default::default()
        });
        for (pid, state) in [(driver, PlayerState::Driver), (passenger, PlayerState::Passenger)] {
            let s = g.pool.get_mut(pid).unwrap();
            s.state = state;
            s.vehicle_id = Some(1);
            s.streamed_vehicles.insert(1);
        }
        assert!(g.set_vehicle_pos(1, [500.0, 0.0, 0.0], 2000));
        assert!(has_rpc(&g, 159, driver));
        assert!(has_rpc(&g, 159, passenger));
        assert!(!has_rpc(&g, 159, bystander));
        assert!(!g.outbox.iter().any(|s| s.rpc_id == 12));
        assert_eq!(
            g.pool.get(driver).unwrap().teleport_freeze,
            Some((2000, [500.0, 0.0, 0.0]))
        );
        assert_eq!(g.pool.get(passenger).unwrap().teleport_freeze, None);
        let v = g.entities.vehicles.get(1).unwrap();
        assert_eq!(v.pos, [500.0, 0.0, 0.0]);
        assert_eq!(v.spawn_pos, [500.0, 0.0, 0.0]);
    }

    #[test]
    fn w7_player_set_pos_rpc12_without_pos_write() {
        let (mut g, _net) = world();
        let pid = add_onfoot(&mut g, b"POS", 50030, [1.0, 2.0, 3.0], 0);
        assert!(g.player_set_pos(pid, [9.0, 9.0, 9.0]));
        assert!(has_rpc(&g, 12, pid));
        assert_eq!(g.pool.get(pid).unwrap().pos, [1.0, 2.0, 3.0]);
    }

    #[test]
    fn w7_object_broadcast_create_move_destroy_and_join() {
        let (mut g, mut net) = world();
        let a = add_onfoot(&mut g, b"OBA", 50040, [0.0, 0.0, 0.0], 0);
        let b = add_onfoot(&mut g, b"OBB", 50041, [9999.0, 0.0, 0.0], 7);
        // Objek jauh + VW lain tetap broadcast (binary tanpa VW).
        assert!(g.add_object(1, crate::entity_pools::Object {
            model_id: 1234,
            pos: [10000.0, 0.0, 0.0],
            ..Default::default()
        }));
        assert!(has_rpc(&g, 44, a));
        assert!(has_rpc(&g, 44, b));
        let payload = g.outbox.iter().find(|s| s.rpc_id == 44).unwrap().payload.clone();
        assert_eq!(payload.len(), 40);
        g.outbox.clear();
        assert!(g.set_object_pos(1, [1.0, 2.0, 3.0]));
        assert!(has_rpc(&g, 45, a) && has_rpc(&g, 45, b));
        g.outbox.clear();
        assert!(g.remove_object(1));
        assert!(has_rpc(&g, 47, a) && has_rpc(&g, 47, b));
        // Pemain baru menerima semua objek saat join.
        g.add_object(2, crate::entity_pools::Object::default());
        g.outbox.clear();
        let joined = connect_ver(&mut g, &mut net, b"JON", 50042, 4062, b"0.3.DL");
        assert!(has_rpc(&g, 44, joined));
    }

    #[test]
    fn w7_rpc164_layout_damage_plate_params() {
        let (mut g, mut net) = world();
        let viewer = add_onfoot(&mut g, b"VEW", 50050, [0.0, 0.0, 0.0], 0);
        let mut params = [-1i32; 16];
        params[0] = 1;
        let mut components = [0i32; 14];
        components[0] = 1005;
        g.entities.vehicles.insert_at(1, crate::entity_pools::Vehicle {
            model_id: 411,
            pos: [5.0, 0.0, 0.0],
            spawn_pos: [5.0, 0.0, 0.0],
            interior: 7,
            siren: true,
            damage_doors: 0x11223344,
            damage_panels: 0x55667788,
            damage_lights: 3,
            damage_tires: 5,
            plate: "TEST".to_string(),
            params,
            components,
            paintjob: 2,
            ..Default::default()
        });
        g.tick(&mut net, 1001);
        let p = g.outbox.iter().find(|s| s.rpc_id == 164 && s.target_player_id == viewer).unwrap().payload.clone();
        assert_eq!(p.len(), 63);
        assert_eq!(p[28], 7); // interior
        assert_eq!(&p[29..33], &0x11223344u32.to_le_bytes()); // doors
        assert_eq!(&p[33..37], &0x55667788u32.to_le_bytes()); // panels
        assert_eq!(p[37], 3); // lights
        assert_eq!(p[38], 5); // tires
        assert_eq!(p[39], 1); // siren
        assert_eq!(p[40], 6); // mod 1005-999
        assert_eq!(p[54], 3); // paintjob 2+1 (byte tersimpan)
        // Warna kini i32 ×2 (entity warna efektif default 0).
        assert_eq!(&p[55..63], &[0u8; 8]);
        assert!(has_rpc(&g, 123, viewer));
        let p24 = g.outbox.iter().find(|s| s.rpc_id == 24 && s.target_player_id == viewer).unwrap();
        assert_eq!(p24.payload.len(), 18);
        assert_eq!(p24.payload[2], 1);
    }

    #[test]
    fn w7_rpc106_driver_relay_and_gate() {
        let (mut g, _net) = world();
        let driver = add_onfoot(&mut g, b"D06", 50060, [0.0, 0.0, 0.0], 0);
        let watcher = add_onfoot(&mut g, b"W06", 50061, [0.0, 0.0, 0.0], 0);
        g.entities.vehicles.insert_at(1, crate::entity_pools::Vehicle::default());
        {
            let s = g.pool.get_mut(driver).unwrap();
            s.state = PlayerState::Driver;
            s.vehicle_id = Some(1);
            s.streamed_vehicles.insert(1);
        }
        g.pool.get_mut(watcher).unwrap().streamed_vehicles.insert(1);
        let mut bs = BitStream::new();
        bs.write_u16(1);
        bs.write_u32(9);
        bs.write_u32(8);
        bs.write_u8(1);
        bs.write_u8(2);
        assert!(g.handle_vehicle_damage_rpc(driver, bs.as_bytes()));
        let v = g.entities.vehicles.get(1).unwrap();
        assert_eq!((v.damage_panels, v.damage_doors, v.damage_lights, v.damage_tires), (9, 8, 1, 2));
        assert!(has_rpc(&g, 106, watcher));
        assert!(!has_rpc(&g, 106, driver));
        // Bukan pengemudi → ditolak (tanpa callback).
        g.outbox.clear();
        assert!(!g.handle_vehicle_damage_rpc(watcher, bs.as_bytes()));
        assert!(g.outbox.is_empty());
        // Jalur native (sender None): relay ke SEMUA pen-stream
        // termasuk pengemudi, tanpa gate pengemudi.
        assert!(g.set_vehicle_damage(1, None, 5, 6, 7, 8));
        assert!(has_rpc(&g, 106, watcher));
        assert!(has_rpc(&g, 106, driver));
        let v = g.entities.vehicles.get(1).unwrap();
        assert_eq!((v.damage_panels, v.damage_doors, v.damage_lights, v.damage_tires), (5, 6, 7, 8));
        assert!(!g.set_vehicle_damage(99, None, 0, 0, 0, 0));
    }

    #[test]
    fn w7_move_object_broadcast_prestop_and_tick_finalize() {
        let (mut g, mut net) = world();
        let a = add_onfoot(&mut g, b"MVA", 50080, [0.0, 0.0, 0.0], 0);
        let b = add_onfoot(&mut g, b"MVB", 50081, [9000.0, 0.0, 0.0], 0);
        g.add_object(1, crate::entity_pools::Object::default());
        g.outbox.clear();
        // Broadcast 99 ke semua (termasuk pemain jauh — objek
        // tidak di-stream jarak).
        assert!(g.move_object(1, [0.0, 0.0, 0.0], [10.0, 0.0, 0.0], 5.0, [-1000.0; 3], 2000, 1000));
        assert!(has_rpc(&g, 99, a));
        assert!(has_rpc(&g, 99, b));
        assert!(!has_rpc(&g, 122, a));
        // Gerak lagi saat bergerak: 122 dulu, lalu 99.
        g.outbox.clear();
        assert!(g.move_object(1, [2.5, 0.0, 0.0], [0.0, 0.0, 0.0], 5.0, [0.0, 0.0, 90.0], 500, 1500));
        let ids: Vec<u8> = g.outbox.iter().filter(|s| s.target_player_id == a).map(|s| s.rpc_id).collect();
        assert_eq!(ids, vec![122, 99]);
        // Tick melewati durasi: posisi/rotasi tujuan, flag mati.
        g.tick(&mut net, 2001);
        let o = g.entities.objects.get(1).unwrap();
        assert_eq!(o.pos, [0.0, 0.0, 0.0]);
        assert_eq!(o.rot, [0.0, 0.0, 90.0]);
        assert!(!o.moving);
        // StopObject sesudah selesai: false tanpa 122.
        g.outbox.clear();
        assert!(!g.stop_object(1, [0.0, 0.0, 0.0]));
        assert!(g.outbox.is_empty());
        // StopObject saat bergerak: 122 + posisi berhenti.
        assert!(g.move_object(1, [0.0, 0.0, 0.0], [100.0, 0.0, 0.0], 10.0, [-1000.0; 3], 10000, 3000));
        g.outbox.clear();
        assert!(g.stop_object(1, [10.0, 0.0, 0.0]));
        assert!(has_rpc(&g, 122, a));
        assert_eq!(g.entities.objects.get(1).unwrap().pos, [10.0, 0.0, 0.0]);
        // Durasi 0: tujuan langsung, 99 tetap terkirim.
        g.outbox.clear();
        assert!(g.move_object(1, [10.0, 0.0, 0.0], [20.0, 0.0, 0.0], 0.0, [-1000.0; 3], 0, 4000));
        assert!(has_rpc(&g, 99, a));
        assert_eq!(g.entities.objects.get(1).unwrap().pos, [20.0, 0.0, 0.0]);
        assert!(!g.move_object(99, [0.0; 3], [0.0; 3], 1.0, [0.0; 3], 1, 0));
    }

    #[test]
    fn w7_bullet_stored_before_callback_rejection() {
        struct RejectShotGate;
        impl WeaponShotGate for RejectShotGate {
            fn on_player_weapon_shot(&self, _: u16, _: u8, _: u8, _: u16, _: [f32; 3]) -> bool {
                false
            }
        }
        let (mut g, mut net) = two_streamed_players();
        g.weapon_shot_gate = Box::new(RejectShotGate);
        g.last_tick_ms = 4242;
        // Bullet sync 206: hit_type 0 (none), weapon 24.
        let bullet = crate::sync::BulletSync {
            hit_type: 0,
            hit_id: 0,
            origin: [1.0, 2.0, 3.0],
            hit_pos: [4.0, 5.0, 6.0],
            offset: [0.0, 0.0, 0.0],
            weapon_id: 24,
        };
        let mut bs = BitStream::new();
        bullet.write_bulk(&mut bs);
        let mut data = vec![206u8];
        data.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), data));
        g.drain_game_queue(&mut net);
        // Ditolak callback: tidak ada relay, tetapi store tetap
        // tercatat (GetPlayerLastShotVectors binary).
        assert!(g.raw_outbox.is_empty());
        let slot = g.pool.get(1).unwrap();
        assert_eq!(slot.last_bullet_sync.as_ref().map(|b| b.origin), Some([1.0, 2.0, 3.0]));
        assert_eq!(slot.last_shot_vectors(), ([1.0, 2.0, 3.0], [4.0, 5.0, 6.0]));
        // Timestamp broadcast hanya sesudah callback lolos.
        assert_eq!(slot.last_shot_ms, 0);
    }

    #[test]
    fn w7_markers_mode2_sends_nothing_and_radius_limit() {
        let (mut g, mut net) = two_streamed_players();
        // Mode 2: server tidak mengirim 208 sama sekali.
        g.config.show_player_markers = 2;
        g.tick(&mut net, 10_000);
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&208)));
        // Mode 1 + limit radius kecil: target di luar radius
        // marker disembunyikan walau di dalam stream_radius.
        g.config.show_player_markers = 1;
        g.config.player_marker_radius = Some(1.0);
        g.raw_outbox.clear();
        g.tick(&mut net, 20_000);
        let pkt = g.raw_outbox.iter().find(|r| r.target == 0 && r.data.first() == Some(&208)).expect("208 terkirim mode 1");
        // Entry pemain 1 (jarak 10 > radius 1): streamMarker=0.
        let mut bs = BitStream::from_bytes(&pkt.data[1..], true);
        assert_eq!(bs.read_u32(), Some(1));
        assert_eq!(bs.read_u16(), Some(1));
        assert_eq!(bs.read_bool(), Some(false));
    }

    #[test]
    fn w7_death_rpc166_and_pickup_stream_out() {
        let (mut g, _net) = world();
        let dead = add_onfoot(&mut g, b"DED", 50070, [0.0, 0.0, 0.0], 0);
        let alive = add_onfoot(&mut g, b"ALV", 50071, [0.0, 0.0, 0.0], 0);
        g.pool.get_mut(dead).unwrap().streamed_pickups.insert(5);
        g.mark_player_dead(dead);
        assert!(has_rpc(&g, 166, alive));
        assert!(!has_rpc(&g, 166, dead));
        assert!(has_rpc(&g, 63, dead));
        assert!(g.pool.get(dead).unwrap().streamed_pickups.is_empty());
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::Stream(StreamEvent::PickupStreamOut { viewer, pickup: 5 }) if *viewer == dead
        )));
    }

    #[test]
    fn w7_vehicle_death_and_idle_respawn() {
        let (mut g, mut net) = world();
        g.entities.vehicles.insert_at(1, crate::entity_pools::Vehicle {
            pos: [500.0, 0.0, 0.0],
            spawn_pos: [100.0, 0.0, 0.0],
            health: 0.0,
            killer_id: 3,
            ..Default::default()
        });
        g.entities.vehicles.insert_at(2, crate::entity_pools::Vehicle {
            pos: [500.0, 0.0, 0.0],
            spawn_pos: [100.0, 0.0, 0.0],
            respawn_delay_ms: 5000,
            ..Default::default()
        });
        g.tick(&mut net, 1001);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::VehicleDeath { vehicle: 1, killer: 3 }
        )));
        assert_eq!(g.entities.vehicles.get(1).unwrap().pos, [500.0, 0.0, 0.0]);
        g.tick(&mut net, 20000);
        let v1 = g.entities.vehicles.get(1).unwrap();
        assert_eq!(v1.pos, [100.0, 0.0, 0.0]);
        assert_eq!(v1.health, 1000.0);
        assert_eq!(g.entities.vehicles.get(2).unwrap().pos, [100.0, 0.0, 0.0]);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::VehicleSpawned { vehicle: 1 }
        )));
    }

    #[test]
    fn w7_label_update_resend_58_then_36() {
        let (mut g, _net) = world();
        let viewer = add_onfoot(&mut g, b"LBL", 50080, [0.0, 0.0, 0.0], 0);
        g.add_label(0, crate::entity_pools::TextLabel {
            pos: [5.0, 0.0, 0.0],
            draw_distance: 50.0,
            text: "satu".to_string(),
            ..Default::default()
        });
        g.outbox.clear();
        assert!(g.update_label(0, 0xFF0000FF, "dua".to_string()));
        let ids: Vec<u8> = g.outbox.iter().filter(|s| s.target_player_id == viewer).map(|s| s.rpc_id).collect();
        assert_eq!(ids, vec![58, 36]);
        g.outbox.clear();
        assert!(g.remove_label(0));
        assert!(has_rpc(&g, 58, viewer));
        assert!(g.entities.text_labels.get(0).is_none());
    }

    #[test]
    fn canonical_serial_vectors() {
        // Cermin handler 25 binary: hex → bignum → uppercase
        // tanpa nol depan (Fase 6).
        assert_eq!(canonical_client_serial(b"3E9"), b"3E9");
        assert_eq!(canonical_client_serial(b"0003e9"), b"3E9");
        assert_eq!(canonical_client_serial(b"  7d2"), b"7D2");
        assert_eq!(canonical_client_serial(b"\tBBB"), b"BBB");
        assert_eq!(canonical_client_serial(b"0"), b"0");
        assert_eq!(canonical_client_serial(b"0000"), b"0");
        assert_eq!(canonical_client_serial(b""), b"0");
        // 101 digit: nilai mod 16^100 (kapasitas bignum binary).
        let mut long = vec![b'1'];
        long.extend(std::iter::repeat_n(b'0', 100));
        assert_eq!(canonical_client_serial(&long), b"0");
        let f100 = vec![b'F'; 100];
        assert_eq!(canonical_client_serial(&f100).len(), 100);
    }

    #[test]
    fn connect_stores_version_and_canonical_serial() {
        let (mut g, mut net) = world();
        let pc = PlayerConnect {
            version: 4062,
            modded: 1,
            name: b"Farhan".to_vec(),
            challenge_response: 0x1234,
            key: b"0003e9".to_vec(),
            version_string: b"0.3DL-R1".to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        };
        let mut bs = BitStream::new();
        pc.encode(&mut bs);
        let mut rpc = vec![25u8];
        rpc.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50000), rpc));
        g.drain_game_queue(&mut net);
        let slot = g.pool.get(0).unwrap();
        assert_eq!(slot.version_string, b"0.3DL-R1");
        assert_eq!(slot.client_serial, b"3E9");
        // VersionString kosong → "unknown".
        let (src2, rpc2) = rpc25_ver(b"Orang", 50001, 4062, b"");
        net.game_queue.push((src2, rpc2));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(1).unwrap().version_string, b"unknown");
        // VersionString 24 char: AddPlayer binary menolak
        // (strlen>23) → tidak ada slot.
        let (src3, rpc3) = rpc25_ver(b"Panjang", 50002, 4062, &[b'x'; 24]);
        net.game_queue.push((src3, rpc3));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.player_count(), 2);
    }

    #[test]
    fn internal_npc_connect_spawn_stream_relay_death() {
        let (mut g, mut net) = world();
        // Viewer manusia di origin.
        g.pool
            .add_player(b"AAA", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        {
            let s = g.pool.get_mut(0).unwrap();
            s.state = PlayerState::OnFoot;
            s.pos = [0.0, 0.0, 0.0];
        }
        // ConnectNPC → slot NPC id tertinggi (pool 10 → 9).
        let npc = g.create_internal_npc(&mut net, b"BotKu", "botku").unwrap();
        assert_eq!(npc, 9);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerConnected { id: 9, is_npc: true }
        )));
        assert_eq!(g.pool.get(9).unwrap().version_string, b"npc");
        assert_eq!(g.pool.npc_count(), 1);
        // Spawn → OnPlayerSpawn event + OnFoot.
        g.spawn_internal_npc(9);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerSpawned { id: 9 }
        )));
        assert_eq!(g.pool.get(9).unwrap().state, PlayerState::OnFoot);
        // Tick: NPC stream-in ke viewer (RPC 32) + relay 207.
        g.outbox.clear();
        g.raw_outbox.clear();
        g.tick(&mut net, 1001);
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 32 && s.target_player_id == 0));
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
        assert_eq!(
            g.pool.get(9).unwrap().last_foot_sync.as_ref().unwrap().position,
            [0.0, 0.0, 0.0]
        );
        // Gerakkan NPC (SetPlayerPos menulis slot.pos) → relay
        // berikutnya membawa posisi baru.
        g.pool.get_mut(9).unwrap().pos = [5.0, 0.0, 0.0];
        g.raw_outbox.clear();
        g.tick(&mut net, 1300);
        assert_eq!(
            g.pool.get(9).unwrap().last_foot_sync.as_ref().unwrap().position,
            [5.0, 0.0, 0.0]
        );
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
        // Kematian: health 0 → Wasted + UnhandledRpc 53.
        g.pool.get_mut(9).unwrap().health = 0.0;
        g.events.clear();
        g.tick(&mut net, 1600);
        assert_eq!(g.pool.get(9).unwrap().state, PlayerState::Wasted);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::UnhandledRpc { player_id: 9, rpc_id: 53, .. }
        )));
        // maxnpc=2: satu lagi boleh, ketiga ditolak.
        assert!(g.create_internal_npc(&mut net, b"Bot2", "bot2").is_some());
        assert!(g.create_internal_npc(&mut net, b"Bot3", "bot3").is_none());
        // Kick NPC internal membersihkan slot.
        assert!(g.kick_player(&mut net, 9, 0));
        assert!(g.pool.get(9).is_none());
    }

    /// Dunia uji Fase 7: viewer 0 + NPC 9 ter-spawn + kendaraan 1.
    fn world_with_npc_and_vehicle() -> (GameLayer, RakNetServer) {
        let (mut g, mut net) = world();
        g.pool
            .add_player(b"AAA", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        {
            let s = g.pool.get_mut(0).unwrap();
            s.state = PlayerState::OnFoot;
            s.pos = [0.0, 0.0, 0.0];
        }
        g.entities.vehicles.insert_at(
            1,
            crate::entity_pools::Vehicle {
                model_id: 411,
                pos: [3.0, 0.0, 0.0],
                angle: 90.0,
                health: 900.0,
                virtual_world: 0,
                color1: 0,
                color2: 0,
                siren: false,
                velocity: [0.0; 3],
                trailer_id: 0,
                syncer: None,
                interior: 0,
                params: [-1; 16],
                components: [0; 14],
                paintjob: -1,
                ..crate::entity_pools::Vehicle::default()
            },
        );
        let npc = g.create_internal_npc(&mut net, b"BotKu", "botku").unwrap();
        assert_eq!(npc, 9);
        g.spawn_internal_npc(9);
        g.tick(&mut net, 1001); // stream-in NPC + kendaraan ke viewer
        g.events.clear();
        g.outbox.clear();
        g.raw_outbox.clear();
        (g, net)
    }

    #[test]
    fn npc_driver_and_passenger_sync_relayed() {
        let (mut g, mut net) = world_with_npc_and_vehicle();
        // NPC jadi driver kendaraan 1 (cermin PutPlayerInVehicle).
        {
            let s = g.pool.get_mut(9).unwrap();
            s.vehicle_id = Some(1);
            s.seat_id = 0;
            s.state = PlayerState::Driver;
        }
        g.tick(&mut net, 1300);
        // Event enter + relay 200 ke viewer.
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::NpcEnterVehicle { id: 9, vehicle_id: 1, seat_id: 0 }
        )));
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&200)));
        let vs = g.pool.get(9).unwrap().last_vehicle_sync.clone().unwrap();
        assert_eq!(vs.vehicle_id, 1);
        assert_eq!(vs.position, [3.0, 0.0, 0.0]);
        assert_eq!(vs.health, 900.0);
        // Kendaraan bergerak (SetVehiclePos script) → relay 200 baru.
        g.entities.vehicles.get_mut(1).unwrap().pos = [8.0, 0.0, 0.0];
        g.raw_outbox.clear();
        g.tick(&mut net, 1600);
        assert_eq!(
            g.pool.get(9).unwrap().last_vehicle_sync.as_ref().unwrap().position,
            [8.0, 0.0, 0.0]
        );
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&200)));
        // Pindah seat penumpang → relay 211 + event enter seat baru.
        g.events.clear();
        {
            let s = g.pool.get_mut(9).unwrap();
            s.seat_id = 2;
            s.state = PlayerState::Passenger;
        }
        g.raw_outbox.clear();
        g.tick(&mut net, 1900);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::NpcEnterVehicle { id: 9, vehicle_id: 1, seat_id: 2 }
        )));
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&211)));
        let ps = g.pool.get(9).unwrap().last_passenger_sync.clone().unwrap();
        assert_eq!(ps.seat_id(), 2);
        assert_eq!(ps.position, [8.0, 0.0, 0.0]);
        // Keluar kendaraan → event exit + relay 207 lagi.
        g.events.clear();
        {
            let s = g.pool.get_mut(9).unwrap();
            s.vehicle_id = None;
            s.state = PlayerState::OnFoot;
            s.pos = [8.0, 0.0, 0.0];
        }
        g.raw_outbox.clear();
        g.tick(&mut net, 2200);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::NpcExitVehicle { id: 9, vehicle_id: 1 }
        )));
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
    }

    #[test]
    fn npc_bullet_damage_kills_with_killer_and_reason() {
        let (mut g, mut net) = world_with_npc_and_vehicle();
        // Viewer 0 menembak NPC 9 (bullet sync 206 hit_type 1).
        let bullet = crate::sync::BulletSync {
            hit_type: 1,
            hit_id: 9,
            origin: [0.0, 0.0, 0.0],
            hit_pos: [0.0, 0.0, 0.0],
            offset: [0.0, 0.0, 0.0],
            weapon_id: 24, // Desert Eagle 70
        };
        let mut bs = BitStream::new();
        bullet.write_bulk(&mut bs);
        let mut pkt = vec![206u8];
        pkt.extend_from_slice(bs.as_bytes());
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 50000));
        net.game_queue.push((src, pkt.clone()));
        g.drain_game_queue(&mut net);
        // Health 100 - 70 = 30, belum mati; bullet ter-relay ke
        // pen-stream penembak (tidak ada — viewer adalah penembak).
        assert_eq!(g.pool.get(9).unwrap().health, 30.0);
        assert_eq!(g.pool.get(9).unwrap().state, PlayerState::OnFoot);
        // Tembakan kedua membunuh → Wasted + RPC 53 [24, 0, 0].
        g.events.clear();
        net.game_queue.push((src, pkt));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(9).unwrap().state, PlayerState::Wasted);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::UnhandledRpc { player_id: 9, rpc_id: 53, payload }
            if payload == &vec![24, 0, 0]
        )));
        // Armour menyerap dulu: NPC respawn manual, armour 100,
        // satu DE (70) hanya menghabiskan armour.
        {
            let s = g.pool.get_mut(9).unwrap();
            s.state = PlayerState::OnFoot;
            s.health = 100.0;
            s.armour = 100.0;
        }
        let mut bs = BitStream::new();
        bullet.write_bulk(&mut bs);
        let mut pkt = vec![206u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((src, pkt));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(9).unwrap().health, 100.0);
        assert_eq!(g.pool.get(9).unwrap().armour, 30.0);
    }


    #[test]
    fn r4a_playback_keeps_damage_throttle_and_death_cleanup() {
        let (mut g, mut net) = world_with_npc_and_vehicle();
        // Playback onfoot: health rekaman 100 tidak memulihkan
        // health slot 30 hasil damage.
        {
            let s = g.pool.get_mut(9).unwrap();
            s.health = 30.0;
            s.armour = 10.0;
        }
        let frame = |x: f32| {
            let mut b = vec![0u8; 52];
            b[6..10].copy_from_slice(&x.to_le_bytes());
            b[22] = 100;
            b[23] = 100;
            b
        };
        let mut data = Vec::new();
        data.extend_from_slice(&crate::npc::REC_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&crate::npc::REC_TYPE_ONFOOT.to_le_bytes());
        for (ts, x) in [(0u32, 0.0f32), (500, 10.0)] {
            data.extend_from_slice(&ts.to_le_bytes());
            data.extend_from_slice(&frame(x));
        }
        let rec = crate::npc::parse_recording(&data).unwrap();
        assert!(g.start_npc_playback(9, rec, 2000));
        g.tick(&mut net, 2000);
        g.tick(&mut net, 2600);
        let s = g.pool.get(9).unwrap();
        assert_eq!((s.health, s.armour), (30.0, 10.0));
        assert_eq!(
            s.last_foot_sync.as_ref().unwrap().health_armour,
            (30.0, 10.0)
        );
        // Throttle onfoot_rate (30): gerak se-tick 10 ms sesudah
        // sync terakhir tidak emit; sesudah 30 ms emit.
        g.pool.get_mut(9).unwrap().pos = [20.0, 0.0, 0.0];
        g.raw_outbox.clear();
        g.tick(&mut net, 2610);
        assert!(!g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
        g.tick(&mut net, 2630);
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
        // Mati sebagai driver: driver_id kendaraan dibersihkan.
        {
            let s = g.pool.get_mut(9).unwrap();
            s.vehicle_id = Some(1);
            s.seat_id = 0;
            s.state = PlayerState::Driver;
            s.health = 0.0;
        }
        g.entities.vehicles.get_mut(1).unwrap().driver_id = Some(9);
        g.tick(&mut net, 3000);
        assert_eq!(g.entities.vehicles.get(1).unwrap().driver_id, None);
        let s = g.pool.get(9).unwrap();
        assert_eq!(s.vehicle_id, None);
        assert_eq!(s.seat_id, 0);
        assert_eq!(s.state, PlayerState::Wasted);
    }

    #[test]
    fn npc_playback_onfoot_moves_and_ends() {
        let (mut g, mut net) = world_with_npc_and_vehicle();
        // Rekaman onfoot 2 frame: (0,0,0) → (10,0,0) dalam 500 ms.
        let frame = |x: f32| {
            let mut b = vec![0u8; 52];
            b[6..10].copy_from_slice(&x.to_le_bytes());
            b[22] = 100;
            b
        };
        let mut data = Vec::new();
        data.extend_from_slice(&crate::npc::REC_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&crate::npc::REC_TYPE_ONFOOT.to_le_bytes());
        for (ts, x) in [(0u32, 0.0f32), (500, 10.0)] {
            data.extend_from_slice(&ts.to_le_bytes());
            data.extend_from_slice(&frame(x));
        }
        let rec = crate::npc::parse_recording(&data).unwrap();
        assert!(g.start_npc_playback(9, rec, 2000));
        g.tick(&mut net, 2000);
        assert_eq!(g.pool.get(9).unwrap().pos, [0.0, 0.0, 0.0]);
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&207)));
        g.raw_outbox.clear();
        g.tick(&mut net, 2600);
        assert_eq!(g.pool.get(9).unwrap().pos, [10.0, 0.0, 0.0]);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::NpcPlaybackEnded { id: 9 }
        )));
        assert!(!g.npc_playback_active(9));
    }

    #[test]
    fn npc_playback_driver_moves_vehicle() {
        let (mut g, mut net) = world_with_npc_and_vehicle();
        // NPC di kendaraan 1, playback driver menggerakkannya.
        {
            let s = g.pool.get_mut(9).unwrap();
            s.vehicle_id = Some(1);
            s.seat_id = 0;
            s.state = PlayerState::Driver;
        }
        g.tick(&mut net, 1500);
        g.events.clear();
        let vs = crate::sync::VehicleSync {
            vehicle_id: 1,
            left_right: 0,
            up_down: 0,
            keys: 0,
            rotation: [1.0, 0.0, 0.0, 0.0],
            position: [50.0, 0.0, 0.0],
            velocity: [2.0, 0.0, 0.0],
            health: 800.0,
            player_health_armour: (100.0, 0.0),
            additional_key_weapon: 0,
            siren: 0,
            landing_gear: 0,
            trailer_id: 0,
            hydra_thrust_angle: 0,
        };
        let mut bs = BitStream::new();
        vs.write_bulk(&mut bs);
        let mut data = Vec::new();
        data.extend_from_slice(&crate::npc::REC_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&crate::npc::REC_TYPE_DRIVER.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(bs.as_bytes());
        let rec = crate::npc::parse_recording(&data).unwrap();
        assert!(g.start_npc_playback(9, rec, 2000));
        g.raw_outbox.clear();
        g.tick(&mut net, 2000);
        assert_eq!(g.entities.vehicles.get(1).unwrap().pos, [50.0, 0.0, 0.0]);
        assert_eq!(g.pool.get(9).unwrap().pos, [50.0, 0.0, 0.0]);
        assert!(g
            .raw_outbox
            .iter()
            .any(|r| r.target == 0 && r.data.first() == Some(&200)));
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::NpcPlaybackEnded { id: 9 }
        )));
    }

    #[test]
    fn unhandled_rpc_goes_to_event_for_crate4() {
        let (mut g, mut net) = world();
        let (src, rpc) = rpc25(b"Farhan", 50000);
        net.game_queue.push((src, rpc));
        g.drain_game_queue(&mut net);
        // RPC 44 (mis. chat/command) dari pemain 0.
        net.game_queue.push((src, vec![44u8, 0xAA, 0xBB]));
        g.drain_game_queue(&mut net);
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::UnhandledRpc {
                player_id: 0,
                rpc_id: 44,
                ..
            }
        )));
    }

    #[test]
    fn world_config_from_server_config() {
        let cfg_text = "maxplayers 50\nmaxnpc 3\nonfoot_rate 40\nincar_rate 40\nweapon_rate 40\nstream_distance 300.0\nstream_rate 1000\nuseartwork 1\nartpath models\n";
        let cfg = samp_server_protocol::parse_server_cfg(cfg_text);
        let w = WorldConfig::from(&cfg);
        assert_eq!(w.max_players, 50);
        assert_eq!(w.max_npc, 3);
        assert_eq!(w.onfoot_rate, 40);
        assert_eq!(w.stream_radius, 300.0);
        assert_eq!(w.stream_rate_ms, 1000);
        assert!(w.use_artwork);
        assert!(w.is_dl);
    }

    #[test]
    fn load_artconfig_from_dir_registers_and_logs() {
        let mut g = GameLayer::new(WorldConfig::default());
        let dir = std::env::temp_dir().join("samp-world-test-art3");
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(
            dir.join("artconfig.txt"),
            "AddSimpleModel(400, 20000, 0, \"a.dff\", \"a.txd\")\nAddCharModel(1, 20001, \"b.dff\", \"b.txd\")\n",
        )
        .unwrap();
        std::fs::write(dir.join("a.dff"), b"dff-a").unwrap();
        std::fs::write(dir.join("a.txd"), b"txd-a").unwrap();
        std::fs::write(dir.join("b.dff"), b"dff-b").unwrap();
        std::fs::write(dir.join("b.txd"), b"txd-b").unwrap();
        let logs = g.load_artconfig_from_dir(&dir).unwrap();
        assert_eq!(g.models.model_count(), 2);
        assert!(logs.iter().any(|l| l.contains("[artwork:crc]")));
        assert!(!logs.iter().any(|l| l.contains("Bad file")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn two_streamed_players() -> (GameLayer, RakNetServer) {
        let (mut g, mut net) = world();
        g.pool
            .add_player(b"AAA", Ipv4Addr::LOCALHOST, 50000, false)
            .unwrap();
        g.pool
            .add_player(b"BBB", Ipv4Addr::LOCALHOST, 50001, false)
            .unwrap();
        for id in [0u16, 1] {
            let s = g.pool.get_mut(id).unwrap();
            s.state = PlayerState::OnFoot;
            s.pos = [0.0, 0.0, 0.0];
        }
        g.pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        g.tick(&mut net, 1001);
        g.outbox.clear();
        g.raw_outbox.clear();
        g.events.clear();
        (g, net)
    }

    fn foot_packet(pos: [f32; 3]) -> Vec<u8> {
        let foot = crate::sync::FootSync {
            left_right: 7,
            up_down: 8,
            keys: 9,
            position: pos,
            rotation: [1.0, 0.0, 0.0, 0.0],
            health_armour: (100.0, 0.0),
            weapon_additional_key: 0,
            special_action: 0,
            velocity: [0.0, 0.0, 0.0],
            surfing_offset: [0.0, 0.0, 0.0],
            surfing_id: 0,
            surfing_type: crate::sync::SurfingType::None,
            animation_id: 0,
            animation_flags: 0,
        };
        let mut bs = BitStream::new();
        foot.write_bulk(&mut bs);
        let mut pkt = vec![207u8];
        pkt.extend_from_slice(bs.as_bytes());
        pkt
    }

    #[test]
    fn money_api_and_stats_overwrite_without_relay() {
        let (mut g, mut net) = two_streamed_players();
        assert!(g.give_player_money(0, 500));
        let rpc18 = g.outbox.iter().find(|s| s.rpc_id == 18).unwrap();
        assert_eq!(rpc18.payload, 500i32.to_le_bytes().to_vec());
        assert_eq!(g.get_player_money(0), 500);
        assert!(g.give_player_money(0, -200));
        assert_eq!(g.get_player_money(0), 300);
        assert!(g.reset_player_money(0));
        assert_eq!(g.get_player_money(0), 0);
        assert!(g
            .outbox
            .iter()
            .any(|s| s.rpc_id == 20 && s.payload.is_empty()));
        assert!(!g.give_player_money(99, 1));

        // Stats 205 dari client menimpa money server; tidak di-relay.
        g.give_player_money(1, 1000);
        let mut pkt = vec![205u8];
        pkt.extend_from_slice(&42i32.to_le_bytes());
        pkt.extend_from_slice(&7i32.to_le_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.raw_outbox.clear();
        g.drain_game_queue(&mut net);
        assert_eq!(g.get_player_money(1), 42);
        assert_eq!(g.pool.get(1).unwrap().drunk_level, 7);
        g.tick(&mut net, 2002);
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&205)));
    }

    #[test]
    fn vehicle_sync_kick_above_2000_and_store_gate() {
        let (mut g, mut net) = two_streamed_players();
        let vid = g
            .entities
            .vehicles
            .alloc(crate::entity_pools::Vehicle {
                model_id: 400,
                pos: [10.0, 0.0, 0.0],
                ..Default::default()
            })
            .unwrap();
        // Kendaraan belum ter-stream untuk pengirim → store ditolak.
        let vehicle = crate::sync::VehicleSync {
            vehicle_id: vid,
            left_right: 0,
            up_down: 0,
            keys: 0,
            rotation: [1.0, 0.0, 0.0, 0.0],
            position: [10.0, 0.0, 0.0],
            velocity: [0.0, 0.0, 0.0],
            health: 900.0,
            player_health_armour: (100.0, 0.0),
            additional_key_weapon: 0,
            siren: 0,
            landing_gear: 0,
            trailer_id: 0,
            hydra_thrust_angle: 0,
        };
        let mut bs = BitStream::new();
        vehicle.write_bulk(&mut bs);
        let mut pkt = vec![200u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), pkt.clone()));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(1).unwrap().sync_updated, 0);
        assert!(g.pool.get(1).unwrap().last_vehicle_sync.is_none());

        // Stream kendaraan lalu sync diterima.
        g.tick(&mut net, 2002);
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(1).unwrap().sync_updated, 2);
        assert_eq!(g.pool.get(1).unwrap().state, PlayerState::Driver);

        // VehicleID 2001 → kick pengirim.
        let mut bad = vehicle.clone();
        bad.vehicle_id = 2001;
        let mut bs = BitStream::new();
        bad.write_bulk(&mut bs);
        let mut pkt = vec![200u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert!(g.pool.get(1).is_none());
        // Fase 6: sync-kick = KickPlayer asli — notifikasi 0x20,
        // tanpa RPC130, DeletePlayer reason 2.
        assert!(
            net.outbox.iter().any(|pkt| pkt.data == vec![0x20]),
            "sync-kick harus mengirim 0x20"
        );
        assert!(
            !net.outbox.iter().any(|pkt| {
                pkt.data.first() == Some(&samp_server_protocol::rpc::RPC_PACKET_ID)
                    && pkt.data.get(1) == Some(&130)
            }),
            "sync-kick tidak boleh mengirim RPC130"
        );
        assert!(g.events.iter().any(|e| matches!(
            e,
            GameEvent::PlayerDisconnected {
                id: 1,
                reason: DisconnectReason::Kicked(2),
                ..
            }
        )));
    }

    #[test]
    fn passenger_kick_quirk_targets_low_byte() {
        let (mut g, mut net) = two_streamed_players();
        // Passenger sync VehicleID 2001 dari pemain 1 → kick target
        // 1 & 0xff = 1 (dirinya; quirk hanya beda untuk id >= 256).
        let passenger = crate::sync::PassengerSync {
            vehicle_id: 2001,
            drive_by_seat_additional_key_weapon: 0,
            health_armour: (100.0, 0.0),
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0, 0.0, 0.0],
        };
        let mut bs = BitStream::new();
        passenger.write_bulk(&mut bs);
        let mut pkt = vec![211u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert!(g.pool.get(1).is_none());
        assert!(g.pool.get(0).is_some());
        // Fase 6: passenger sync-kick juga KickPlayer (0x20, tanpa RPC130).
        assert!(net.outbox.iter().any(|pkt| pkt.data == vec![0x20]));
        assert!(!net.outbox.iter().any(|pkt| {
            pkt.data.first() == Some(&samp_server_protocol::rpc::RPC_PACKET_ID)
                && pkt.data.get(1) == Some(&130)
        }));
    }

    struct DenyUpdateGate;
    impl PlayerUpdateGate for DenyUpdateGate {
        fn on_player_update(&self, _player_id: u16) -> bool {
            false
        }
    }

    #[test]
    fn update_gate_suppresses_relay_but_keeps_state() {
        let (mut g, mut net) = two_streamed_players();
        g.player_update_gate = Box::new(DenyUpdateGate);
        net.game_queue
            .push((addr(50001), foot_packet([20.0, 0.0, 0.0])));
        g.drain_game_queue(&mut net);
        // State diterapkan, syncUpdated dibersihkan gate.
        assert_eq!(g.pool.get(1).unwrap().pos, [20.0, 0.0, 0.0]);
        assert_eq!(g.pool.get(1).unwrap().sync_updated, 0);
        g.raw_outbox.clear();
        g.tick(&mut net, 2002);
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&207)));
    }

    #[test]
    fn controllable_false_zeroes_keys_in_relay() {
        let (mut g, mut net) = two_streamed_players();
        g.pool.get_mut(1).unwrap().controllable = false;
        net.game_queue
            .push((addr(50001), foot_packet([20.0, 0.0, 0.0])));
        g.drain_game_queue(&mut net);
        g.raw_outbox.clear();
        g.tick(&mut net, 2002);
        let relay = g
            .raw_outbox
            .iter()
            .find(|r| r.data.first() == Some(&207))
            .unwrap();
        let mut bs = BitStream::from_bytes(&relay.data, false);
        assert_eq!(bs.read_u8(), Some(207));
        assert_eq!(bs.read_u16(), Some(1));
        // LR/UD bit 0 (dinolkan), Keys 0.
        assert_eq!(bs.read_bool(), Some(false));
        assert_eq!(bs.read_bool(), Some(false));
        assert_eq!(bs.read_u16(), Some(0));
    }

    #[test]
    fn bullet_relays_immediately_when_gate_passes() {
        let (mut g, mut net) = two_streamed_players();
        let bullet = crate::sync::BulletSync {
            hit_type: 1,
            hit_id: 0,
            origin: [10.0, 0.0, 0.0],
            hit_pos: [0.0, 0.0, 0.0],
            offset: [0.0, 0.0, 0.0],
            weapon_id: 24,
        };
        let mut bs = BitStream::new();
        bullet.write_bulk(&mut bs);
        let mut pkt = vec![206u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        // Segera (tanpa tick) ke pemain 0 yang men-stream penembak.
        let relay = g
            .raw_outbox
            .iter()
            .find(|r| r.data.first() == Some(&206))
            .unwrap();
        assert_eq!(relay.target, 0);
        assert_eq!(relay.reliability, 7);

        // Weapon di luar 22..=34/38 → gate menolak.
        let mut bad = bullet.clone();
        bad.weapon_id = 10;
        let mut bs = BitStream::new();
        bad.write_bulk(&mut bs);
        let mut pkt = vec![206u8];
        pkt.extend_from_slice(bs.as_bytes());
        g.raw_outbox.clear();
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&206)));
    }

    #[test]
    fn aim_secondary_rides_primary_tick() {
        let (mut g, mut net) = two_streamed_players();
        let aim = crate::sync::AimSync {
            cam_mode: 1,
            cam_front_vector: [0.0, 0.0, -1.0],
            cam_pos: [10.0, 0.0, 5.0],
            aim_z: 0.0,
            zoom_wep_state: 0,
            aspect_ratio: 0,
        };
        let mut bs = BitStream::new();
        aim.write_bulk(&mut bs);
        let mut pkt = vec![203u8];
        pkt.extend_from_slice(bs.as_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert!(g.pool.get(1).unwrap().aim_dirty);
        // Tanpa sync primer, tick tidak me-relay aim.
        g.raw_outbox.clear();
        g.tick(&mut net, 2002);
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&203)));
        // Foot sync primer → aim ikut tick yang sama.
        net.game_queue
            .push((addr(50001), foot_packet([20.0, 0.0, 0.0])));
        g.drain_game_queue(&mut net);
        g.raw_outbox.clear();
        g.tick(&mut net, 3003);
        assert!(g.raw_outbox.iter().any(|r| r.data.first() == Some(&207)));
        assert!(g.raw_outbox.iter().any(|r| r.data.first() == Some(&203)));
        assert!(!g.pool.get(1).unwrap().aim_dirty);
    }

    #[test]
    fn rcon_ingame_login_and_command() {
        let (mut g, mut net) = two_streamed_players();
        g.config.rcon_password = "secret".to_string();
        let send_rcon = |g: &mut GameLayer, net: &mut RakNetServer, cmd: &[u8]| {
            let mut pkt = vec![201u8];
            pkt.extend_from_slice(&(cmd.len() as u32).to_le_bytes());
            pkt.extend_from_slice(cmd);
            net.game_queue.push((addr(50000), pkt));
            g.drain_game_queue(net);
        };
        // Password salah → pesan gagal + event success=false.
        send_rcon(&mut g, &mut net, b"login wrong");
        assert!(!g.pool.get(0).unwrap().is_admin);
        assert!(g
            .events
            .iter()
            .any(|e| matches!(e, GameEvent::RconLoginAttempt { success: false, .. })));
        let msg = g.outbox.iter().find(|s| s.rpc_id == 93).unwrap();
        assert_eq!(msg.ordering_channel, 3);
        // Login benar (case-insensitive token login).
        g.outbox.clear();
        send_rcon(&mut g, &mut net, b"LOGIN secret");
        assert!(g.pool.get(0).unwrap().is_admin);
        // Perintah admin → log format TERAMATI + event RconCommand.
        send_rcon(&mut g, &mut net, b"say hello");
        assert!(g
            .logs
            .iter()
            .any(|l| l == "RCON (In-Game): Player [AAA] sent command: say hello"));
        assert!(g
            .events
            .iter()
            .any(|e| matches!(e, GameEvent::RconCommand { player_id: 0, .. })));
        // Perintah kosong dari admin → pesan forgot.
        g.outbox.clear();
        let mut pkt = vec![201u8];
        pkt.extend_from_slice(&1u32.to_le_bytes());
        pkt.push(0);
        net.game_queue.push((addr(50000), pkt));
        g.drain_game_queue(&mut net);
        assert!(g.outbox.iter().any(|s| s.rpc_id == 93));
    }

    #[test]
    fn markers_throttled_2500ms() {
        let (mut g, mut net) = two_streamed_players();
        // two_streamed_players sudah tick 1001 (markers pertama terkirim).
        g.raw_outbox.clear();
        g.tick(&mut net, 3502); // 2501 ms kemudian → kirim lagi
        let first = g
            .raw_outbox
            .iter()
            .filter(|r| r.data.first() == Some(&208))
            .count();
        assert_eq!(first, 2); // kedua viewer non-NPC
        g.raw_outbox.clear();
        g.tick(&mut net, 4503); // 1001 ms kemudian → masih throttle
        assert!(!g.raw_outbox.iter().any(|r| r.data.first() == Some(&208)));
        g.tick(&mut net, 6003); // 2501 ms sesudah kirim terakhir → kirim lagi
        assert!(g.raw_outbox.iter().any(|r| r.data.first() == Some(&208)));
    }

    #[test]
    fn game_started_gate_drops_sync_but_not_stats() {
        let (mut g, mut net) = two_streamed_players();
        g.run_state = crate::sync::GameRunState::NotRunning;
        net.game_queue
            .push((addr(50001), foot_packet([20.0, 0.0, 0.0])));
        g.drain_game_queue(&mut net);
        assert_eq!(g.pool.get(1).unwrap().pos, [10.0, 0.0, 0.0]); // tidak berubah
        let mut pkt = vec![205u8];
        pkt.extend_from_slice(&5i32.to_le_bytes());
        pkt.extend_from_slice(&0i32.to_le_bytes());
        net.game_queue.push((addr(50001), pkt));
        g.drain_game_queue(&mut net);
        assert_eq!(g.get_player_money(1), 5); // 205 dikecualikan gate
    }
}
