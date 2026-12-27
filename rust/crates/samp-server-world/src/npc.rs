//! NPC (`samp-npc` + RPC 54) — `samp-server-world`, Fase 3.3.
//!
//! Sumber: `re/phase2/world-sync.md` §2.2 (offset struct player jalur
//! artwork), §6 (NPC), §2.1 (pool player), §2.3 (pola pool open.mp);
//! `re/phase2/artwork-dl.md` §8.1 (sinkronisasi artwork dipanggil dari
//! handler RPC 54 `0x80ba350`); `re/phase1/vectors/vectors.md` §F (H-07).
//!
//! Label klaim: **TERAMATI** / **INFERENSI** / **BELUM TERBUKTI**.
//! Analisis STATIS saja — binary referensi tidak pernah dieksekusi.
//!
//! # Arsitektur (TERAMATI)
//!
//! `samp-npc` adalah **binary terpisah** (591.652 byte, sama di kedua
//! paket), bukan bagian dari `samp03svr` (world-sync.md §6). Sisi server
//! yang TERAMATI: native `IsPlayerNPC`, config `maxnpc` (cfg bawaan: 0),
//! callback script `@receivestring` / `@receivepacket` / `@keypressed`,
//! RPC 54 `NPCConnect` (handler `0x80b0030` 037 / `0x80ba350` 03DL),
//! NPC count `0x80d1800`, gate `npcCount >= maxnpc` → reason 4.
//!
//! Protokol NPC detail (bagaimana samp-npc connect, paket sync NPC,
//! format `.rec` playback) **BELUM TERBUKTI** (W-14). open.mp
//! mengintegrasikan NPC sebagai komponen server — arsitektur yang
//! **berbeda total** dari binary terpisah SA-MP; ikuti SA-MP asli
//! (proses eksternal + RPC 54).
//!
//! Modul ini HANYA mendefinisikan trait slot + manager + dispatch
//! callback. Implementasi trait [`NpcSlotSource`] untuk `PlayerPool`
//! adalah milik worker pool — modul ini tidak menyentuh pool.

// ---------------------------------------------------------------------------
// authType — TERAMATI dari handler RPC 54
// ---------------------------------------------------------------------------

/// Byte authType +`0xc67` == 1 → player biasa (TERAMATI, world-sync.md
/// §6: "byte authType `+0xc67` harus == 2 (NPC; player == 1)").
pub const AUTH_TYPE_PLAYER: u8 = 1;

/// Byte authType +`0xc67` == 2 → NPC (TERAMATI, world-sync.md §6).
pub const AUTH_TYPE_NPC: u8 = 2;

// ---------------------------------------------------------------------------
// Callback script NPC
// ---------------------------------------------------------------------------

/// Callback script NPC.
///
/// Nama-nama callback ini INFERENSI (world-sync.md §6: "callback script
/// `@receivestring` / `@receivepacket` / `@keypressed` (INFERENSI:
/// callback script NPC)") — nama stringnya teramati sebagai callback
/// script, pemakaian pastinya untuk NPC adalah inferensi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NpcCallback {
    /// `@receivestring`.
    ReceiveString,
    /// `@receivepacket`.
    ReceivePacket,
    /// `@keypressed`.
    KeyPressed,
}

impl NpcCallback {
    /// Nama callback script PAWN.
    pub fn callback_name(&self) -> &'static str {
        match self {
            NpcCallback::ReceiveString => "@receivestring",
            NpcCallback::ReceivePacket => "@receivepacket",
            NpcCallback::KeyPressed => "@keypressed",
        }
    }
}

// ---------------------------------------------------------------------------
// Sumber slot NPC — diimplementasikan worker pool untuk PlayerPool
// ---------------------------------------------------------------------------

/// Kontrak pool player terhadap subsistem NPC.
///
/// Diimplementasikan worker pool untuk `PlayerPool`; modul ini HANYA
/// mendefinisikan trait dan memakainya di [`NpcManager`].
///
/// Fakta pool yang TERAMATI (world-sync.md §2.1): slot NPC ditandai
/// `[pool+i*4+0x2da84]==1`; NPC count `0x80d1800` menghitung slot
/// dengan flag itu; query `'i'` melaporkan
/// `maxPlayers = maxplayers − npcCount`.
pub trait NpcSlotSource {
    /// Alokasi satu slot untuk NPC; `None` bila tidak ada slot kosong.
    ///
    /// **INFERENSI (open.mp):** alokasi NPC di open.mp scan **mundur**
    /// dari `maxPlayers-1` ke 0 mencari slot kosong (`claimHint`) —
    /// NPC menempati ID tertinggi. Untuk SA-MP asli alokasi mundur ini
    /// BELUM TERBUKTI (W-10); tanggung jawab urutan alokasi ada di
    /// implementasi pool, bukan di [`NpcManager`].
    fn alloc_npc_slot(&mut self) -> Option<u16>;
    /// Bebaskan slot NPC.
    fn free_npc_slot(&mut self, id: u16);
    /// Set/clear flag NPC slot (`[pool+i*4+0x2da84]`, TERAMATI §2.1).
    fn set_npc_flag(&mut self, id: u16, is_npc: bool);
    /// Jumlah slot yang saat ini ditandai NPC (`0x80d1800`, TERAMATI).
    fn npc_count(&self) -> u16;
}

// ---------------------------------------------------------------------------
// NpcManager
// ---------------------------------------------------------------------------

/// Manager NPC — gate kapasitas + klaim slot.
///
/// `max_npc` berasal dari config `maxnpc` (cfg bawaan: 0, TERAMATI
/// world-sync.md §6; `maxplayers` di-clamp ke 1000, §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpcManager {
    /// Batas NPC (`maxnpc`).
    pub max_npc: u16,
}

impl NpcManager {
    /// `new(max_npc)`.
    pub fn new(max_npc: u16) -> Self {
        Self { max_npc }
    }

    /// Jumlah NPC saat ini (via [`NpcSlotSource::npc_count`]).
    pub fn npc_count(&self, source: &dyn NpcSlotSource) -> u16 {
        source.npc_count()
    }

    /// Apakah satu NPC lagi masih boleh diterima.
    ///
    /// Gate TERAMATI dari handler RPC 54 (world-sync.md §6;
    /// `protocol-report.md` §1.3): `npcCount >= maxnpc` → reason 4
    /// (penolakan koneksi). `false` = penuh, koneksi NPC ditolak
    /// dengan reason 4.
    pub fn can_accept_npc(&self, source: &dyn NpcSlotSource) -> bool {
        source.npc_count() < self.max_npc
    }

    /// Klaim satu slot NPC via trait (alokasi + set flag NPC).
    ///
    /// Alokasi mundur adalah tanggung jawab implementasi pool
    /// (INFERENSI open.mp — lihat [`NpcSlotSource::alloc_npc_slot`];
    /// W-10 BELUM TERBUKTI untuk SA-MP asli). `None` bila tidak ada
    /// slot kosong. Flag NPC di-set di sini sesudah alokasi berhasil,
    /// agar [`NpcManager::npc_count`] langsung mencerminkan slot baru.
    pub fn claim_slot(&self, source: &mut dyn NpcSlotSource) -> Option<u16> {
        let id = source.alloc_npc_slot()?;
        source.set_npc_flag(id, true);
        Some(id)
    }

    /// Lepas slot NPC: clear flag NPC lalu bebaskan slot.
    pub fn release_slot(&self, source: &mut dyn NpcSlotSource, id: u16) {
        source.set_npc_flag(id, false);
        source.free_npc_slot(id);
    }

    /// Reserve N slot NPC — langkah 7 `ReserveSlots(npcCount)` di
    /// `LegacyNetwork::start()` open.mp (S-03, world-sync.md §7).
    ///
    /// **INFERENSI urutan open.mp** untuk SA-MP asli: urutan init
    /// SA-MP asli (langkah 5–6 §7) menempatkan load gamemode SESUDAH
    /// Start network — beda urutan yang harus diputuskan di Fase 4
    /// (D-19/S-04). Fungsi ini hanya mengklaim slot berurutan via
    /// [`NpcManager::claim_slot`] dan berhenti di kegagalan pertama;
    /// mengembalikan ID-ID yang berhasil diklaim (bisa lebih sedikit
    /// dari `count` bila slot habis).
    pub fn reserve_slots(&self, source: &mut dyn NpcSlotSource, count: u16) -> Vec<u16> {
        let mut ids = Vec::new();
        for _ in 0..count {
            match self.claim_slot(source) {
                Some(id) => ids.push(id),
                None => break,
            }
        }
        ids
    }
}

// ---------------------------------------------------------------------------
// Dispatch event NPC — dispatch sesungguhnya milik crate 4 scripting
// ---------------------------------------------------------------------------

/// Satu event NPC untuk script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcEvent {
    /// Player (NPC) pengirim.
    pub player_id: u16,
    /// Callback script yang dituju.
    pub callback: NpcCallback,
    /// Payload mentah event (string / paket / tombol, tergantung callback).
    pub payload: Vec<u8>,
}

/// Hasil dispatch event NPC ke script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpcDispatchResult {
    /// Tidak ada script yang menangani event ini.
    NotHandled,
    /// Script menangani event ini.
    Handled,
}

/// Dispatcher event NPC ke script (AMX, crate 4 scripting).
pub trait NpcDispatch {
    /// Dispatch satu event; `NotHandled` bila tidak ada handler.
    fn dispatch_npc_event(&self, event: &NpcEvent) -> NpcDispatchResult;
}

/// Dispatcher kosong — selalu `NotHandled`.
///
/// Dispatch sesungguhnya (pemanggilan callback PAWN `@receivestring` /
/// `@receivepacket` / `@keypressed`) milik crate 4 scripting; struct ini
/// hanya placeholder agar subsistem NPC bisa diuji tanpa scripting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoScriptNpcDispatch;

impl NpcDispatch for NoScriptNpcDispatch {
    fn dispatch_npc_event(&self, _event: &NpcEvent) -> NpcDispatchResult {
        NpcDispatchResult::NotHandled
    }
}

// ---------------------------------------------------------------------------
// Fase 7 (W7-4): recording playback `.rec`, sintesis sync kendaraan,
// damage bullet ke NPC internal
// ---------------------------------------------------------------------------
//
// Format `.rec` TERAMATI dari file rekaman paket referensi
// (`npcmodes/recordings/*.rec`, 03DL = 037) + parser legacy open.mp
// (`re/openmp-ref/Server/Components/NPCs/Playback/record_manager.*`):
// header `u32 signature = 1000` + `i32 type` (1 = driver, 2 = onfoot),
// lalu frame `u32 timestamp_ms` + struct sync mentah:
//
// - Driver: struct 63B = bulk read `VehicleSync` packet 200 persis
//   (stride frame 67B; timestamp monoton terverifikasi di 7 file).
// - OnFoot: struct 52B (stride frame 56B; terverifikasi `truth1.rec`
//   424 frame): LR/UD/Keys u16×3, posisi 3×f32, **sudut hadap f32
//   derajat** (bukan quat), health/armour/weapon/special-action u8×4,
//   velocity 3×f32, surfing offset 3×f32, surfing id u16. Struct
//   onfoot 68B open.mp (`LegacyOnFootSyncData`) TIDAK cocok dengan
//   file asli — 52B di atas yang menang (bukti: stride 56 membuat
//   timestamp monoton + posisi masuk akal; stride 72 tidak).
//
// Sintesis sync kendaraan NPC: NPC internal tanpa client tidak
// mengirim packet 200/211; server membangunnya dari state slot +
// entitas kendaraan (cermin sintesis 207 Fase 6). Damage bullet:
// client asli menghitung damage di sisi ped korban; NPC internal
// tidak punya ped client, jadi server menerapkan damage senjata
// (tabel GTA SA — INFERENSI nilai per senjata, lihat
// [`weapon_damage`]) ke health/armour slot NPC.

use crate::entity_pools::Vehicle;
use crate::player_pool::PlayerSlot;
use crate::sync::{FootSync, PassengerSync, SurfingType, VehicleSync};
use samp_server_protocol::BitStream;

/// Signature header `.rec` (TERAMATI: 1000 di semua file referensi).
pub const REC_SIGNATURE: u32 = 1000;
/// Tipe playback driver (`PLAYER_RECORDING_TYPE_DRIVER`).
pub const REC_TYPE_DRIVER: i32 = 1;
/// Tipe playback onfoot (`PLAYER_RECORDING_TYPE_ONFOOT`).
pub const REC_TYPE_ONFOOT: i32 = 2;

/// Satu frame onfoot `.rec` (struct 52B sesudah timestamp).
#[derive(Debug, Clone, PartialEq)]
pub struct RecOnFootFrame {
    pub left_right: u16,
    pub up_down: u16,
    pub keys: u16,
    pub position: [f32; 3],
    /// Sudut hadap derajat (f32 mentah di file).
    pub angle: f32,
    pub health: u8,
    pub armour: u8,
    /// Byte weapon (bit 0–5) + additional key (bit 6–7).
    pub weapon_additional_key: u8,
    pub special_action: u8,
    pub velocity: [f32; 3],
    pub surfing_offset: [f32; 3],
    pub surfing_id: u16,
}

impl RecOnFootFrame {
    /// Konversi ke [`FootSync`] relay: quat dari sudut hadap
    /// (rotasi sumbu Z, pola sintesis 207 Fase 6), health/armour
    /// byte → f32, surfing diklasifikasi seperti decode 207.
    pub fn to_foot_sync(&self) -> FootSync {
        let half = (self.angle * 0.5).to_radians();
        FootSync {
            left_right: self.left_right,
            up_down: self.up_down,
            keys: self.keys,
            position: self.position,
            rotation: [half.cos(), 0.0, 0.0, half.sin()],
            health_armour: (f32::from(self.health), f32::from(self.armour)),
            weapon_additional_key: self.weapon_additional_key,
            special_action: self.special_action,
            velocity: self.velocity,
            surfing_offset: self.surfing_offset,
            surfing_id: self.surfing_id,
            surfing_type: if self.surfing_id == 0 {
                SurfingType::None
            } else if self.surfing_id < 2000 {
                SurfingType::Vehicle
            } else {
                SurfingType::Object
            },
            animation_id: 0,
            animation_flags: 0,
        }
    }
}

/// Satu frame `.rec` bertimestamp.
#[derive(Debug, Clone, PartialEq)]
pub enum RecFrame {
    /// Frame driver (packet 200 mentah).
    Vehicle(VehicleSync),
    /// Frame onfoot (struct 52B).
    OnFoot(RecOnFootFrame),
}

/// Rekaman `.rec` terparse.
#[derive(Debug, Clone, PartialEq)]
pub struct Recording {
    /// `REC_TYPE_DRIVER` / `REC_TYPE_ONFOOT`.
    pub kind: i32,
    /// `(timestamp_ms, frame)` urut file.
    pub frames: Vec<(u32, RecFrame)>,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(off)?, *data.get(off + 1)?]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *data.get(off)?,
        *data.get(off + 1)?,
        *data.get(off + 2)?,
        *data.get(off + 3)?,
    ]))
}

fn read_f32_le(data: &[u8], off: usize) -> Option<f32> {
    read_u32_le(data, off).map(f32::from_bits)
}

/// Parse `.rec`: `None` bila header/tipe tidak dikenal atau tidak
/// ada frame utuh. Frame terakhir yang terpotong dibuang (perilaku
/// parser legacy open.mp: berhenti di frame tak utuh).
pub fn parse_recording(data: &[u8]) -> Option<Recording> {
    if read_u32_le(data, 0)? != REC_SIGNATURE {
        return None;
    }
    let kind = read_u32_le(data, 4)? as i32;
    if kind != REC_TYPE_DRIVER && kind != REC_TYPE_ONFOOT {
        return None;
    }
    let frame_len = if kind == REC_TYPE_DRIVER { 4 + 63 } else { 4 + 52 };
    let mut frames = Vec::new();
    let mut off = 8usize;
    while off + frame_len <= data.len() {
        let ts = read_u32_le(data, off)?;
        let body = &data[off + 4..off + frame_len];
        let frame = if kind == REC_TYPE_DRIVER {
            let mut bs = BitStream::from_bytes(body, true);
            RecFrame::Vehicle(VehicleSync::decode_read(&mut bs)?)
        } else {
            RecFrame::OnFoot(RecOnFootFrame {
                left_right: read_u16_le(body, 0)?,
                up_down: read_u16_le(body, 2)?,
                keys: read_u16_le(body, 4)?,
                position: [
                    read_f32_le(body, 6)?,
                    read_f32_le(body, 10)?,
                    read_f32_le(body, 14)?,
                ],
                angle: read_f32_le(body, 18)?,
                health: *body.get(22)?,
                armour: *body.get(23)?,
                weapon_additional_key: *body.get(24)?,
                special_action: *body.get(25)?,
                velocity: [
                    read_f32_le(body, 26)?,
                    read_f32_le(body, 30)?,
                    read_f32_le(body, 34)?,
                ],
                surfing_offset: [
                    read_f32_le(body, 38)?,
                    read_f32_le(body, 42)?,
                    read_f32_le(body, 46)?,
                ],
                surfing_id: read_u16_le(body, 50)?,
            })
        };
        frames.push((ts, frame));
        off += frame_len;
    }
    if frames.is_empty() {
        return None;
    }
    Some(Recording { kind, frames })
}

/// Mesin playback satu NPC: frame berikutnya jatuh tempo mengikuti
/// timestamp rekaman relatif terhadap frame pertama.
#[derive(Debug, Clone)]
pub struct NpcPlayback {
    recording: Recording,
    /// Indeks frame berikutnya yang belum diterapkan.
    next: usize,
    /// Timestamp frame pertama (acuan relatif).
    first_ts: u32,
    /// `now_ms` server saat playback dimulai (frame pertama
    /// diterapkan segera).
    start_ms: u64,
    paused: bool,
    /// Akumulasi waktu pause (ms) yang menggeser jadwal.
    paused_total_ms: u64,
    pause_started_ms: Option<u64>,
}

impl NpcPlayback {
    pub fn new(recording: Recording, now_ms: u64) -> Self {
        let first_ts = recording.frames.first().map(|(ts, _)| *ts).unwrap_or(0);
        Self {
            recording,
            next: 0,
            first_ts,
            start_ms: now_ms,
            paused: false,
            paused_total_ms: 0,
            pause_started_ms: None,
        }
    }

    pub fn kind(&self) -> i32 {
        self.recording.kind
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Semua frame sudah diterapkan.
    pub fn is_finished(&self) -> bool {
        self.next >= self.recording.frames.len()
    }

    pub fn pause(&mut self, now_ms: u64) {
        if !self.paused {
            self.paused = true;
            self.pause_started_ms = Some(now_ms);
        }
    }

    pub fn resume(&mut self, now_ms: u64) {
        if self.paused {
            self.paused = false;
            if let Some(started) = self.pause_started_ms.take() {
                self.paused_total_ms = self
                    .paused_total_ms
                    .saturating_add(now_ms.saturating_sub(started));
            }
        }
    }

    /// Frame yang jatuh tempo pada `now_ms` (frame terakhir yang
    /// jadwalnya sudah lewat; frame terlewat dilompati — client
    /// asli mengirim sync berkala, frame basi tidak di-replay
    /// berurutan dalam satu tick). `None` bila belum ada yang
    /// jatuh tempo / pause / selesai.
    pub fn advance(&mut self, now_ms: u64) -> Option<RecFrame> {
        if self.paused || self.is_finished() {
            return None;
        }
        let elapsed = now_ms
            .saturating_sub(self.start_ms)
            .saturating_sub(self.paused_total_ms);
        let mut due: Option<RecFrame> = None;
        while self.next < self.recording.frames.len() {
            let (ts, frame) = &self.recording.frames[self.next];
            let rel = u64::from(ts.saturating_sub(self.first_ts));
            if rel > elapsed {
                break;
            }
            due = Some(frame.clone());
            self.next += 1;
        }
        due
    }
}

/// Bangun `VehicleSync` sintetis NPC driver dari slot + kendaraan:
/// posisi/rotasi/velocity/health dari entitas kendaraan (script
/// menggerakkan kendaraan via `SetVehiclePos`/playback), health/
/// armour/weapon pemain dari slot NPC.
pub fn synthesize_vehicle_sync(slot: &PlayerSlot, vehicle: &Vehicle) -> VehicleSync {
    let half = (vehicle.angle * 0.5).to_radians();
    VehicleSync {
        vehicle_id: slot.vehicle_id.unwrap_or(0),
        left_right: 0,
        up_down: 0,
        keys: 0,
        rotation: [half.cos(), 0.0, 0.0, half.sin()],
        position: vehicle.pos,
        velocity: vehicle.velocity,
        health: vehicle.health,
        player_health_armour: (slot.health, slot.armour),
        additional_key_weapon: slot.npc_weapon & 0x3F,
        siren: u8::from(vehicle.siren),
        landing_gear: 0,
        trailer_id: vehicle.trailer_id,
        hydra_thrust_angle: 0,
    }
}

/// Bangun `PassengerSync` sintetis NPC penumpang: posisi dari
/// kendaraan, seat/weapon dari slot (bit drive-by/cuffed mengikuti
/// special action 24 = cuffed, pola penulis passenger client
/// TERAMATI Fase 6).
pub fn synthesize_passenger_sync(slot: &PlayerSlot, vehicle: &Vehicle) -> PassengerSync {
    let mut packed: u16 = u16::from(slot.seat_id & 0x3F);
    if slot.npc_special_action == 24 {
        packed |= 0x80; // cuffed
    }
    packed |= u16::from(slot.npc_weapon & 0x3F) << 8;
    PassengerSync {
        vehicle_id: slot.vehicle_id.unwrap_or(0),
        drive_by_seat_additional_key_weapon: packed,
        health_armour: (slot.health, slot.armour),
        left_right: 0,
        up_down: 0,
        keys: 0,
        position: vehicle.pos,
    }
}

/// Damage satu hit bullet per weapon id — **INFERENSI** dari tabel
/// damage senjata GTA SA (server asli tidak menghitung damage;
/// ped client korban yang melakukannya — NPC internal tidak punya
/// ped, jadi server meniru sisi client). Shotgun (25/26/27)
/// dihitung satu tembakan penuh (bukan per-pellet). Weapon di luar
/// daftar bullet (22..=34, 38) → 0.
pub fn weapon_damage(weapon_id: u8) -> f32 {
    match weapon_id {
        22 => 25.0,  // Colt 45
        23 => 40.0,  // Silenced pistol
        24 => 70.0,  // Desert Eagle
        25 => 30.0,  // Shotgun
        26 => 30.0,  // Sawnoff
        27 => 40.0,  // Combat shotgun
        28 => 20.0,  // Micro SMG
        29 => 25.0,  // MP5
        30 => 30.0,  // AK-47
        31 => 30.0,  // M4
        32 => 20.0,  // Tec-9
        33 => 75.0,  // Country rifle
        34 => 125.0, // Sniper
        38 => 25.0,  // Minigun
        _ => 0.0,
    }
}

/// Hasil menerapkan damage bullet ke NPC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NpcDamageOutcome {
    /// Damage efektif yang diterapkan (sesudah armour menyerap).
    pub applied: f32,
    /// Health mencapai 0 → NPC mati.
    pub died: bool,
}

/// Terapkan damage bullet `weapon_id` ke health/armour NPC:
/// armour menyerap lebih dulu (perilaku ped GTA SA), sisa
/// mengurangi health (clamp 0). Mengembalikan outcome; slot
/// diperbarui di tempat.
pub fn apply_bullet_damage(slot: &mut PlayerSlot, weapon_id: u8) -> NpcDamageOutcome {
    let damage = weapon_damage(weapon_id);
    if damage <= 0.0 {
        return NpcDamageOutcome {
            applied: 0.0,
            died: false,
        };
    }
    let absorbed = slot.armour.min(damage);
    slot.armour -= absorbed;
    let rest = damage - absorbed;
    slot.health = (slot.health - rest).max(0.0);
    NpcDamageOutcome {
        applied: damage,
        died: slot.health <= 0.0,
    }
}

/// Event siklus hidup NPC internal untuk script NPC (callback
/// `a_npc` samp-npc — nama TERAMATI dari string binary `samp-npc`
/// + `npcmodes/npctest.pwn`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpcScriptEvent {
    /// `OnNPCEnterVehicle(vehicleid, seatid)`.
    EnterVehicle { vehicle_id: u16, seat_id: u8 },
    /// `OnNPCExitVehicle()`.
    ExitVehicle,
    /// `OnRecordingPlaybackEnd()`.
    RecordingPlaybackEnd,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Mock `NpcSlotSource`: slot 0..10, alokasi ID bebas terendah.
    /// (Urutan alokasi mock ini BUKAN klaim tentang SA-MP asli —
    /// alokasi mundur open.mp BELUM TERBUKTI, W-10.)
    #[derive(Debug, Default)]
    struct MockPool {
        npc_slots: HashSet<u16>,
        capacity: u16,
    }

    impl MockPool {
        fn new(capacity: u16) -> Self {
            Self {
                npc_slots: HashSet::new(),
                capacity,
            }
        }
    }

    impl NpcSlotSource for MockPool {
        fn alloc_npc_slot(&mut self) -> Option<u16> {
            for id in 0..self.capacity {
                if !self.npc_slots.contains(&id) {
                    // Mock: tandai terisi saat alokasi agar alokasi
                    // berikutnya tidak mengembalikan ID yang sama.
                    self.npc_slots.insert(id);
                    return Some(id);
                }
            }
            None
        }

        fn free_npc_slot(&mut self, id: u16) {
            self.npc_slots.remove(&id);
        }

        fn set_npc_flag(&mut self, id: u16, is_npc: bool) {
            if is_npc {
                self.npc_slots.insert(id);
            } else {
                self.npc_slots.remove(&id);
            }
        }

        fn npc_count(&self) -> u16 {
            self.npc_slots.len() as u16
        }
    }

    #[test]
    fn callback_names() {
        assert_eq!(NpcCallback::ReceiveString.callback_name(), "@receivestring");
        assert_eq!(NpcCallback::ReceivePacket.callback_name(), "@receivepacket");
        assert_eq!(NpcCallback::KeyPressed.callback_name(), "@keypressed");
    }

    #[test]
    fn auth_type_constants() {
        // TERAMATI dari handler RPC 54: player == 1, NPC == 2.
        assert_eq!(AUTH_TYPE_PLAYER, 1);
        assert_eq!(AUTH_TYPE_NPC, 2);
        assert_ne!(AUTH_TYPE_PLAYER, AUTH_TYPE_NPC);
    }

    #[test]
    fn can_accept_npc_below_and_at_cap() {
        let mgr = NpcManager::new(2);
        let mut pool = MockPool::new(10);
        assert!(mgr.can_accept_npc(&pool));
        mgr.claim_slot(&mut pool).expect("slot 1");
        assert!(mgr.can_accept_npc(&pool));
        mgr.claim_slot(&mut pool).expect("slot 2");
        // npcCount (2) >= maxnpc (2) → reason 4, ditolak.
        assert_eq!(mgr.npc_count(&pool), 2);
        assert!(!mgr.can_accept_npc(&pool));
    }

    #[test]
    fn can_accept_npc_zero_max() {
        // maxnpc 0 (cfg bawaan) → tidak ada NPC yang diterima.
        let mgr = NpcManager::new(0);
        let pool = MockPool::new(10);
        assert!(!mgr.can_accept_npc(&pool));
    }

    #[test]
    fn claim_and_release_slot() {
        let mgr = NpcManager::new(5);
        let mut pool = MockPool::new(10);
        let id = mgr.claim_slot(&mut pool).expect("claim");
        assert_eq!(mgr.npc_count(&pool), 1);
        mgr.release_slot(&mut pool, id);
        assert_eq!(mgr.npc_count(&pool), 0);
        // Slot yang dilepas bisa diklaim lagi.
        assert!(mgr.claim_slot(&mut pool).is_some());
        assert_eq!(mgr.npc_count(&pool), 1);
    }

    #[test]
    fn claim_slot_none_when_full() {
        let mgr = NpcManager::new(5);
        let mut pool = MockPool::new(1);
        assert!(mgr.claim_slot(&mut pool).is_some());
        assert_eq!(mgr.claim_slot(&mut pool), None);
    }

    #[test]
    fn reserve_slots_returns_requested_ids() {
        let mgr = NpcManager::new(10);
        let mut pool = MockPool::new(10);
        let ids = mgr.reserve_slots(&mut pool, 3);
        assert_eq!(ids.len(), 3);
        assert_eq!(mgr.npc_count(&pool), 3);
        // ID unik.
        let unique: HashSet<u16> = ids.iter().copied().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn reserve_slots_stops_when_exhausted() {
        let mgr = NpcManager::new(10);
        let mut pool = MockPool::new(2);
        let ids = mgr.reserve_slots(&mut pool, 5);
        assert_eq!(ids.len(), 2);
        assert_eq!(mgr.npc_count(&pool), 2);
    }

    #[test]
    fn reserve_zero_slots() {
        let mgr = NpcManager::new(10);
        let mut pool = MockPool::new(10);
        assert!(mgr.reserve_slots(&mut pool, 0).is_empty());
        assert_eq!(mgr.npc_count(&pool), 0);
    }

    // --- Fase 7: .rec / playback / sintesis / damage -------------------

    fn rec_bytes(kind: i32, frames: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&REC_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        for (ts, body) in frames {
            out.extend_from_slice(&ts.to_le_bytes());
            out.extend_from_slice(body);
        }
        out
    }

    fn onfoot_body() -> Vec<u8> {
        let mut b = vec![0u8; 52];
        b[0..2].copy_from_slice(&0u16.to_le_bytes()); // LR
        b[2..4].copy_from_slice(&0xFF80u16.to_le_bytes()); // UD -128
        b[4..6].copy_from_slice(&8u16.to_le_bytes()); // keys
        b[6..10].copy_from_slice(&2499.5f32.to_le_bytes());
        b[10..14].copy_from_slice(&(-1674.7f32).to_le_bytes());
        b[14..18].copy_from_slice(&13.3f32.to_le_bytes());
        b[18..22].copy_from_slice(&96.8f32.to_le_bytes()); // angle
        b[22] = 100; // health
        b[23] = 50; // armour
        b[24] = 24; // weapon
        b[25] = 0; // special
        b
    }

    #[test]
    fn parse_recording_onfoot_52b_frames() {
        let data = rec_bytes(
            REC_TYPE_ONFOOT,
            &[(339, onfoot_body()), (849, onfoot_body())],
        );
        let rec = parse_recording(&data).expect("parse onfoot");
        assert_eq!(rec.kind, REC_TYPE_ONFOOT);
        assert_eq!(rec.frames.len(), 2);
        let (ts, frame) = &rec.frames[0];
        assert_eq!(*ts, 339);
        let RecFrame::OnFoot(f) = frame else {
            panic!("frame onfoot");
        };
        assert_eq!(f.up_down, 0xFF80);
        assert_eq!(f.position, [2499.5, -1674.7, 13.3]);
        assert_eq!(f.angle, 96.8);
        assert_eq!((f.health, f.armour, f.weapon_additional_key), (100, 50, 24));
        let sync = f.to_foot_sync();
        assert_eq!(sync.position, f.position);
        assert_eq!(sync.health_armour, (100.0, 50.0));
        assert_eq!(sync.weapon(), 24);
        // Quat dari sudut: w = cos(48.4°), z = sin(48.4°).
        assert!((sync.rotation[0] - 0.663).abs() < 0.01);
        assert!((sync.rotation[3] - 0.748).abs() < 0.01);
    }

    #[test]
    fn parse_recording_driver_63b_and_rejects_bad_header() {
        let vs = VehicleSync {
            vehicle_id: 1,
            left_right: 0,
            up_down: 0,
            keys: 0,
            rotation: [0.708, 0.0, 0.0, -0.706],
            position: [1697.0, -1953.6, 14.8],
            velocity: [0.1, 0.0, 0.0],
            health: 1000.0,
            player_health_armour: (100.0, 0.0),
            additional_key_weapon: 0,
            siren: 0,
            landing_gear: 0,
            trailer_id: 0,
            hydra_thrust_angle: 0,
        };
        let mut bs = BitStream::new();
        vs.write_bulk(&mut bs);
        assert_eq!(bs.as_bytes().len(), 63);
        let data = rec_bytes(REC_TYPE_DRIVER, &[(31, bs.as_bytes().to_vec())]);
        let rec = parse_recording(&data).expect("parse driver");
        let RecFrame::Vehicle(got) = &rec.frames[0].1 else {
            panic!("frame driver");
        };
        assert_eq!(got.vehicle_id, 1);
        assert_eq!(got.position, vs.position);
        assert_eq!(got.health, 1000.0);
        // Header salah / tipe salah → None.
        assert!(parse_recording(&[0u8; 16]).is_none());
        assert!(parse_recording(&rec_bytes(7, &[(0, onfoot_body())])).is_none());
        // Frame terpotong dibuang; tanpa frame utuh → None.
        assert!(parse_recording(&rec_bytes(REC_TYPE_ONFOOT, &[(0, vec![0u8; 10])])).is_none());
    }

    #[test]
    fn playback_advance_pause_resume_finish() {
        let data = rec_bytes(
            REC_TYPE_ONFOOT,
            &[
                (100, onfoot_body()),
                (300, onfoot_body()),
                (600, onfoot_body()),
            ],
        );
        let rec = parse_recording(&data).unwrap();
        let mut pb = NpcPlayback::new(rec, 1000);
        // Frame pertama (rel 0) jatuh tempo segera.
        assert!(pb.advance(1000).is_some());
        assert!(pb.advance(1100).is_none(), "frame rel 200 belum due");
        assert!(pb.advance(1200).is_some());
        // Pause menggeser jadwal frame rel 500.
        pb.pause(1250);
        assert!(pb.advance(5000).is_none());
        pb.resume(5250); // pause 4000 ms
        assert!(pb.advance(5499).is_none());
        assert!(pb.advance(5500).is_some());
        assert!(pb.is_finished());
        assert!(pb.advance(9999).is_none());
    }

    #[test]
    fn synthesize_vehicle_and_passenger_sync() {
        let mut slot = PlayerSlot::new(9);
        slot.vehicle_id = Some(7);
        slot.seat_id = 2;
        slot.health = 80.0;
        slot.armour = 25.0;
        slot.npc_weapon = 29;
        slot.npc_special_action = 24; // cuffed
        let vehicle = Vehicle {
            model_id: 411,
            pos: [10.0, 20.0, 3.0],
            angle: 90.0,
            health: 750.0,
            virtual_world: 0,
            color1: 0,
            color2: 0,
            siren: true,
            velocity: [1.0, 0.0, 0.0],
            trailer_id: 3,
            syncer: None,
            interior: 0,
            params: [-1; 16],
            components: [0; 14],
            paintjob: -1,
            ..Vehicle::default()
        };
        let vs = synthesize_vehicle_sync(&slot, &vehicle);
        assert_eq!(vs.vehicle_id, 7);
        assert_eq!(vs.position, [10.0, 20.0, 3.0]);
        assert_eq!(vs.health, 750.0);
        assert_eq!(vs.player_health_armour, (80.0, 25.0));
        assert_eq!(vs.weapon(), 29);
        assert_eq!(vs.siren, 1);
        assert_eq!(vs.trailer_id, 3);
        // Quat 90°: w=z=√2/2.
        assert!((vs.rotation[0] - std::f32::consts::FRAC_1_SQRT_2).abs() < 0.001);
        assert!((vs.rotation[3] - std::f32::consts::FRAC_1_SQRT_2).abs() < 0.001);

        let ps = synthesize_passenger_sync(&slot, &vehicle);
        assert_eq!(ps.vehicle_id, 7);
        assert_eq!(ps.seat_id(), 2);
        assert!(ps.cuffed());
        assert_eq!(ps.weapon(), 29);
        assert_eq!(ps.position, [10.0, 20.0, 3.0]);
        assert_eq!(ps.health_armour, (80.0, 25.0));
    }

    #[test]
    fn bullet_damage_armour_absorbs_then_health() {
        let mut slot = PlayerSlot::new(9);
        slot.health = 100.0;
        slot.armour = 50.0;
        // Desert Eagle 70: armour 50 menyerap, health -20.
        let out = apply_bullet_damage(&mut slot, 24);
        assert_eq!(out.applied, 70.0);
        assert!(!out.died);
        assert_eq!(slot.armour, 0.0);
        assert_eq!(slot.health, 80.0);
        // Sniper 125 → mati.
        let out = apply_bullet_damage(&mut slot, 34);
        assert!(out.died);
        assert_eq!(slot.health, 0.0);
        // Weapon non-bullet tidak merusak.
        slot.health = 100.0;
        let out = apply_bullet_damage(&mut slot, 0);
        assert_eq!(out.applied, 0.0);
        assert_eq!(slot.health, 100.0);
        assert_eq!(weapon_damage(22), 25.0);
        assert_eq!(weapon_damage(38), 25.0);
    }

    #[test]
    fn no_script_dispatch_not_handled() {
        let d = NoScriptNpcDispatch;
        for cb in [
            NpcCallback::ReceiveString,
            NpcCallback::ReceivePacket,
            NpcCallback::KeyPressed,
        ] {
            let event = NpcEvent {
                player_id: 7,
                callback: cb,
                payload: b"hello".to_vec(),
            };
            assert_eq!(d.dispatch_npc_event(&event), NpcDispatchResult::NotHandled);
        }
    }
}
