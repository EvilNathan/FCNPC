//! Pool player — `re/phase2/world-sync.md` §2, `re/phase2/crates-plan.md` §3.
//!
//! Yang **TERAMATI** dari binary `samp03svr` (0.3.7/0.3DL): pool maks
//! 1000 player (`maxplayers` di-clamp ke 1000 di Init `0x80af360`),
//! flag terhubung per slot, nama 25 byte/slot, score i32 per slot,
//! NPC flag per slot, panjang nama valid 3..24 (handler RPC 25/54,
//! `protocol-report.md` §1.3), offset struct player jalur artwork
//! (`+0x5e` state byte, `+0x2fee` custom skin).
//! Yang **INFERENSI** (dari open.mp, TERAMATI untuk open.mp — bukan bukti
//! untuk SA-MP asli): alokasi ID bebas terendah untuk player biasa,
//! scan mundur dari `max-1` untuk NPC, enum `PlayerState`, dan semantik
//! "pool size". Pemetaan gate streamed `+0x155` ke himpunan
//! `streamed_players` **TERAMATI** sejak Fase 7 (W-04, lihat
//! [`StreamView`]).
//! Yang **BELUM TERBUKTI**: arti state byte `+0x5e` (1 vs 2, W-07),
//! alokasi NPC mundur di SA-MP asli (W-10), charset nama yang valid,
//! semantik persis "pool size".

use std::collections::HashSet;
use std::net::Ipv4Addr;

use samp_server_net::sendrpc::SlotView;

/// State lifecycle player.
///
/// **INFERENSI** — enum `PlayerState_*` open.mp (`None`, `OnFoot`,
/// `Driver`, `Passenger`, `Spawned`, `Spectating`, `Wasted`); nilai-nilainya
/// **BELUM TERBUKTI** untuk SA-MP asli (world-sync.md §2.4). Enum ini
/// dipakai sebagai state logis di sisi Rust, bukan sebagai byte wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlayerState {
    /// Belum spawn / tidak ada state sync aktif.
    #[default]
    None,
    /// Jalan kaki (sync on-foot, paket 207).
    OnFoot,
    /// Mengemudi (sync kendaraan, paket 200).
    Driver,
    /// Penumpang (sync penumpang, paket 211).
    Passenger,
    /// Sudah spawn (state umum sesudah RPC 52 PlayerSpawn — pemetaan
    /// RPC 52 ke binary SA-MP **BELUM TERBUKTI**).
    Spawned,
    /// Spectating.
    Spectating,
    /// Mati (wasted).
    Wasted,
}

/// Satu slot player di pool.
///
/// Field `state_byte` dan `custom_skin` adalah offset struct player yang
/// **TERAMATI** di jalur artwork (`world-sync.md` §2.2): `state_byte` =
/// player `+0x5e`, `custom_skin` = player `+0x2fee` (dword, dibaca native
/// `GetPlayerCustomSkin` `0x80f6080`). Arti 1 vs 2 dari `state_byte`
/// **BELUM TERBUKTI** (W-07) — nilai disimpan mentah, JANGAN dikunci.
/// Posisi/rotasi/health/state sync **BELUM TERBUKTI** dari binary (W-06);
/// field `pos`/`angle`/`health`/`armour`/`state` di sini adalah state
/// logis Rust yang diisi dari paket sync (INFERENSI open.mp).
#[derive(Debug, Clone, PartialEq)]
pub struct PlayerSlot {
    /// ID slot (0..max_players).
    pub id: u16,
    /// Nama player, byte mentah (maks 24 byte valid, array 25 byte di binary).
    pub name: Vec<u8>,
    /// Alamat IPv4 peer.
    pub ip: Ipv4Addr,
    /// Port UDP peer.
    pub port: u16,
    /// Score (player `+0xfac`, i32 — TERAMATI).
    pub score: i32,
    /// Ping terakhir (ms).
    pub ping: u16,
    /// Slot ini NPC (flag pool `+0x2da84` == 1 — TERAMATI).
    pub is_npc: bool,
    /// Slot terhubung (flag pool `+0x24de4` — TERAMATI).
    pub connected: bool,
    /// Sudah logon (melewati gate RPC 25/54). Semantik persis field ini
    /// **BELUM TERBUKTI** — jangan disamakan dengan `connected`.
    pub logon: bool,
    /// State byte mentah player `+0x5e`. Arti 1 vs 2 **BELUM TERBUKTI**
    /// (W-07); kandidat: 1 = baru connect, 2 = spawn/ready — INFERENSI.
    pub state_byte: u8,
    /// Custom skin model id, player `+0x2fee` (TERAMATI).
    pub custom_skin: u32,
    /// Virtual world pemain.
    pub virtual_world: i32,
    /// Posisi (x, y, z). Offset di struct binary **BELUM TERBUKTI** (W-06).
    pub pos: [f32; 3],
    /// Sudut hadap dalam **derajat** `[0,360)` — dihitung dari quat sync
    /// (`sync::facing_angle_degrees`, store 207 TERAMATI menormalisasi
    /// ke `[0,360)`). RPC 32 memakai derajat.
    pub angle: f32,
    /// Quat rotasi terakhir `[w,x,y,z]` dari sync 207/200.
    pub quat: [f32; 4],
    /// Health (0..100).
    pub health: f32,
    /// Armour (0..100).
    pub armour: f32,
    /// Money i32 — array pool `+0x1f4c` (037) / `+0x2334` (03DL)
    /// TERAMATI (worker4 §4). Init 0. Packet 205 MENIMPA field ini dari
    /// client (setia ke asli); `give_money` menambah dengan wrapping.
    pub money: i32,
    /// Drunk level i32 — array pool `+0x2eec` TERAMATI; ditimpa packet
    /// 205 dari client.
    pub drunk_level: i32,
    /// Slot senjata `(weapon_id, ammo)` dari packet 204
    /// (`player+0x2c78`/`+0x2c44` TERAMATI; ammo u32).
    pub weapons: [(u8, u32); 13],
    /// `TargetPlayer` terakhir dari packet 204 (`player+0x2c86`).
    /// Awal `0xffff` (ctor `0x80cd8b0` TERAMATI) — sumber native
    /// `GetPlayerTargetPlayer` (`0x80dc5e0`).
    pub target_player: u16,
    /// `TargetActor` terakhir dari packet 204 (`player+0x2c88`).
    /// Awal `0xffff` (ctor TERAMATI).
    pub target_actor: u16,
    /// Target kamera objek dari RPC 168 (`player+0x1f`, u16).
    /// Awal `0xffff`; hanya ditulis bila [`Self::cam_target_enabled`]
    /// (store `0x80c96d0` TERAMATI). Sumber `GetPlayerCameraTargetObject`.
    pub cam_target_object: u16,
    /// Target kamera kendaraan dari RPC 168 (`player+0x21`).
    /// Sumber `GetPlayerCameraTargetVehicle`.
    pub cam_target_vehicle: u16,
    /// Target kamera pemain dari RPC 168 (`player+0x23`).
    /// Sumber `GetPlayerCameraTargetPlayer`.
    pub cam_target_player: u16,
    /// Target kamera aktor dari RPC 168 (`player+0x25`).
    /// Sumber `GetPlayerCameraTargetActor`.
    pub cam_target_actor: u16,
    /// Flag `EnablePlayerCameraTarget` (`player+0x2909` int):
    /// RPC 168 hanya disimpan bila true; transisi true→false
    /// mereset keempat cam target ke `0xffff` (`0x80c96f0`
    /// TERAMATI).
    pub cam_target_enabled: bool,
    /// Struct bullet terakhir (packet 206) — salinan 40 byte di
    /// `player+0x2c8f` (handler `0x80ad130` TERAMATI: disalin
    /// sebelum callback `OnPlayerWeaponShot` dan gate broadcast,
    /// jadi tembakan yang ditolak callback/gate tetap tercatat).
    /// Sumber native `GetPlayerLastShotVectors` (`0x80d88f0`
    /// membaca Origin `+0x2c92` dan HitPos `+0x2c9e`). `None`
    /// setara struct nol ctor (native mengembalikan vektor nol).
    pub last_bullet_sync: Option<crate::sync::BulletSync>,
    /// Timestamp ms broadcast bullet terakhir (`player+0x2c8a`,
    /// diset `0x80ce100` sesudah callback mengizinkan, sebelum
    /// gate; ctor = waktu buat slot). `0` = belum ada broadcast.
    pub last_shot_ms: u64,
    /// Keys 32-bit sesudah pemetaan additional key (store 207/200/211).
    pub keys: u32,
    /// LR/UD analog terakhir dari spectator sync 212 (Fase 5b:
    /// tanpa ini `GetPlayerKeys` lr/ud spectator selalu 0 dan
    /// pemilihan kota grandlarc tidak pernah bergeser).
    pub spec_left_right: u16,
    /// UD analog terakhir dari spectator sync 212.
    pub spec_up_down: u16,
    /// SeatID terakhir dari passenger sync (`player+0x2c31`).
    pub seat_id: u8,
    /// Flag controllable (`player+0x2911`, nama INFERENSI): bila false,
    /// sender menolkan LR/UD/Keys sebelum relay 207/200/211 (TERAMATI).
    pub controllable: bool,
    /// `syncUpdated` (`+0x2969`): 0 tidak ada, 1 foot, 2 vehicle,
    /// 3 passenger — relay primer per tick memakai nilai ini.
    pub sync_updated: u8,
    /// Foot sync tersimpan terakhir (struct `player+0x7e`).
    pub last_foot_sync: Option<crate::sync::FootSync>,
    /// Vehicle sync tersimpan terakhir (struct `player+0x27`).
    pub last_vehicle_sync: Option<crate::sync::VehicleSync>,
    /// Passenger sync tersimpan terakhir (struct `player+0x66`).
    pub last_passenger_sync: Option<crate::sync::PassengerSync>,
    /// Aim sync tersimpan (`player+0x00`, store-always) + dirty relay
    /// (`player+0x2b9d`).
    pub aim_sync: Option<crate::sync::AimSync>,
    /// Dirty flag relay aim.
    pub aim_dirty: bool,
    /// Trailer sync tersimpan (`player+0x117`) + dirty (`+0x2ba1`).
    pub trailer_sync: Option<crate::sync::TrailerSync>,
    /// Dirty flag relay trailer.
    pub trailer_dirty: bool,
    /// Unoccupied sync tersimpan (`player+0xc2`) + dirty (`+0x2ba5`).
    pub unoccupied_sync: Option<crate::sync::UnoccupiedSync>,
    /// Dirty flag relay unoccupied.
    pub unoccupied_dirty: bool,
    /// Freeze teleport (`player+0x28f5`): timestamp mulai ms
    /// (`+0x28f9`) + posisi target (`+0x28fd..`); `None` = tidak freeze.
    pub teleport_freeze: Option<(u64, [f32; 3])>,
    /// Flag admin RCON in-game (`pool+0x2cae4[sender]`, TERAMATI 201).
    pub is_admin: bool,
    /// Timestamp kirim markers 208 terakhir (`player+0x2bf9`);
    /// `None` = belum pernah (kirim pertama tidak menunggu throttle).
    pub last_markers_ms: Option<u64>,
    /// Permintaan download artwork pending: `(file_type, crc diminta)`
    /// dari RPC 180 request terakhir (konteks redirect arg6).
    pub download_request: Option<(u8, u32)>,
    /// Redirect arg6 sudah dikirim untuk request pending (flag
    /// `player+0x1028` jalur artwork — redirect menang atas chunk).
    pub download_redirect_sent: bool,
    /// State lifecycle logis (INFERENSI open.mp).
    pub state: PlayerState,
    /// Himpunan player yang di-stream UNTUK slot ini (viewer-side):
    /// `streamed_players` berisi ID pemain lain yang saat ini
    /// di-stream-in untuk pemain ini. Pemetaan gate streamed `+0x155`
    /// ke himpunan ini adalah INFERENSI (lihat [`StreamView`]).
    pub streamed_players: HashSet<u16>,
    /// Himpunan kendaraan yang di-stream untuk slot ini.
    pub streamed_vehicles: HashSet<u16>,
    /// Himpunan objek yang di-stream untuk slot ini. Objek binary
    /// tidak di-stream jarak: himpunan ini = semua objek global
    /// (diisi saat join/create, dibersihkan saat destroy) agar
    /// target RPC StreamedObject setara broadcast.
    pub streamed_objects: HashSet<u16>,
    /// Himpunan aktor yang di-stream untuk slot ini (matriks
    /// binary `+0x24f5`, cap 51 — TERAMATI Fase 7).
    pub streamed_actors: HashSet<u16>,
    /// Himpunan label 3D yang di-stream untuk slot ini (matriks
    /// binary `+0x10f5`, tanpa cap).
    pub streamed_labels: HashSet<u16>,
    /// Himpunan pickup yang di-stream untuk slot ini (matriks
    /// binary `+0x14f5`, tanpa cap).
    pub streamed_pickups: HashSet<u16>,
    /// Timestamp ms tick stream terakhir untuk slot ini.
    pub last_stream_update_ms: u64,
    /// Kendaraan yang sedang dinaiki pemain ini (`Some(id)` bila
    /// `state` == `Driver`/`Passenger`), bila diketahui. Field pembantu
    /// Rust untuk aturan stream penumpang (world-sync.md §5.2:
    /// penumpang memakai posisi kendaraannya) — BUKAN offset binary
    /// yang teramati.
    pub vehicle_id: Option<u16>,
    /// Skin GTA pemain (untuk RPC 32 `PlayerStreamIn`). Offset di
    /// struct binary BELUM TERBUKTI (W-06); default 0 sampai crate 4
    /// (`SetPlayerSkin` dkk.) mengisinya.
    pub skin: u32,
    /// Team pemain (RPC 32). Default 0.
    pub team: u8,
    /// Warna nama RGBA (RPC 32). Default 0.
    pub colour_rgba: u32,
    /// Fighting style (RPC 32). Default 0.
    pub fighting_style: u8,
    /// Skill level senjata, 11 × u16 (RPC 32, bulk 22 byte).
    /// `NUM_SKILL_LEVELS` = 11 crate 1 (INFERENSI). Default 0.
    pub skill_level: [u16; 11],
    /// Versi client dari RPC 25/54: 4057 (0.3.7) / 4062 (0.3DL),
    /// 0 = belum diketahui (slot belum connect). TERAMATI gate
    /// (auth.rs): kedua versi diterima server unified ini.
    pub client_version: u32,
    /// Client 0.3DL (`client_version == 4062`). Menentukan varian
    /// wire per-penerima (Fase 6): blok spawn RPC 128/68 50B vs 46B,
    /// RPC 32 +CustomSkin, RPC 153/171, artwork RPC 179, RPC 48.
    /// Default `true` (varian server DL) untuk slot pra-connect;
    /// `handle_connect` menimpanya dari RPC 25/54.
    pub is_dl: bool,
    /// Spawn tertunda (Fase 5, worker1 §4): diset saat RPC 129
    /// allow / native SpawnPlayer; dikonsumsi sync Foot/Vehicle/
    /// Passenger pertama atau C->S RPC 52, lalu `OnPlayerSpawn`.
    pub spawn_pending: bool,
    /// Blok spawn pemain (SetSpawnInfo / salinan class RPC 128).
    pub spawn_block: Option<samp_server_protocol::rpc::SetSpawnInfo>,
    /// `VersionString` client dari RPC 25, ternormalisasi
    /// (**TERAMATI** D-22: kosong → `"unknown"`, maks 24). NPC
    /// RPC 54 / NPC internal: `"npc"` (handler NPC mengisi
    /// VersionString `"npc"` — TERAMATI, `auth.rs`). Sumber
    /// native `GetPlayerVersion`. Kosong hanya sebelum connect
    /// selesai.
    pub version_string: Vec<u8>,
    /// Serial client terkanonikalisasi dari `Key` RPC 25 (hex
    /// uppercase tanpa nol depan — cermin handler 25 binary;
    /// lihat `game::canonical_client_serial`). Sumber native
    /// `gpci` (pool serial `+0x5214+id*101` — TERAMATI Fase 6).
    /// NPC: kosong (RPC 54 tanpa serial).
    pub client_serial: Vec<u8>,
    /// Nama script NPC internal (`ConnectNPC(name, script)`):
    /// `Some` = NPC tanpa peer jaringan yang dibuat server
    /// sendiri (Fase 6); `None` = pemain biasa atau NPC
    /// eksternal RPC 54 (proses `samp-npc`). Script AMX NPC
    /// TIDAK dieksekusi server (lihat `game.rs`
    /// `create_internal_npc`) — NPC digerakkan gamemode.
    pub npc_script: Option<String>,
    /// Index animasi sintetis NPC internal untuk relay 207
    /// (dari `ApplyAnimation` script via tabel animasi; 0 =
    /// tanpa animasi). Hanya dipakai NPC internal.
    pub npc_animation_id: u16,
    /// Flags animasi sintetis NPC internal (bit loop/lock/freeze
    /// gaya client; hanya dipakai NPC internal).
    pub npc_animation_flags: u16,
    /// Timestamp ms sync sintetis NPC internal terakhir
    /// (throttle heartbeat relay 207).
    pub npc_last_sync_ms: u64,
    /// Weapon id sintetis NPC internal untuk relay 207 (dari
    /// state script `SetPlayerArmedWeapon`/`GivePlayerWeapon`).
    pub npc_weapon: u8,
    /// Special action sintetis NPC internal untuk relay 207
    /// (dari state script `SetPlayerSpecialAction`).
    pub npc_special_action: u8,
}

impl PlayerSlot {
    /// Slot baru untuk `id`, belum terhubung.
    ///
    /// `state_byte` awal = 1: nilai awal 1 adalah **INFERENSI**
    /// (kandidat "baru connect"); transisi 1→2 **BELUM TERBUKTI**
    /// (W-07/A-05) — jangan mengunci arti transisi itu di kode lain.
    pub fn new(id: u16) -> Self {
        Self {
            id,
            name: Vec::new(),
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
            score: 0,
            ping: 0,
            is_npc: false,
            connected: false,
            logon: false,
            state_byte: 1,
            custom_skin: 0,
            virtual_world: 0,
            pos: [0.0; 3],
            angle: 0.0,
            quat: [1.0, 0.0, 0.0, 0.0],
            health: 100.0,
            armour: 0.0,
            money: 0,
            drunk_level: 0,
            weapons: [(0, 0); 13],
            target_player: 0xffff,
            target_actor: 0xffff,
            cam_target_object: 0xffff,
            cam_target_vehicle: 0xffff,
            cam_target_player: 0xffff,
            cam_target_actor: 0xffff,
            cam_target_enabled: false,
            last_bullet_sync: None,
            last_shot_ms: 0,
            keys: 0,
            spec_left_right: 0,
            spec_up_down: 0,
            seat_id: 0,
            controllable: true,
            sync_updated: 0,
            last_foot_sync: None,
            last_vehicle_sync: None,
            last_passenger_sync: None,
            aim_sync: None,
            aim_dirty: false,
            trailer_sync: None,
            trailer_dirty: false,
            unoccupied_sync: None,
            unoccupied_dirty: false,
            teleport_freeze: None,
            is_admin: false,
            last_markers_ms: None,
            download_request: None,
            download_redirect_sent: false,
            state: PlayerState::None,
            streamed_players: HashSet::new(),
            streamed_vehicles: HashSet::new(),
            streamed_objects: HashSet::new(),
            streamed_actors: HashSet::new(),
            streamed_labels: HashSet::new(),
            streamed_pickups: HashSet::new(),
            last_stream_update_ms: 0,
            vehicle_id: None,
            skin: 0,
            team: 0,
            colour_rgba: 0,
            fighting_style: 0,
            skill_level: [0u16; 11],
            client_version: 0,
            is_dl: true,
            spawn_pending: false,
            spawn_block: None,
            version_string: Vec::new(),
            client_serial: Vec::new(),
            npc_script: None,
            npc_animation_id: 0,
            npc_animation_flags: 0,
            npc_last_sync_ms: 0,
            npc_weapon: 0,
            npc_special_action: 0,
        }
    }
}

impl Default for PlayerSlot {
    fn default() -> Self {
        Self::new(0)
    }
}

impl PlayerSlot {
    /// Tambah money dengan `wrapping_add` (semantik i32 asli: tidak ada
    /// clamp; handler GivePlayerMoney menulis RPC 18 delta apa adanya).
    /// Mengembalikan money baru.
    pub fn give_money(&mut self, delta: i32) -> i32 {
        self.money = self.money.wrapping_add(delta);
        self.money
    }

    /// Reset money ke 0 (handler ResetPlayerMoney → RPC 20).
    pub fn reset_money(&mut self) {
        self.money = 0;
    }

    /// Baca money saat ini.
    pub fn get_money(&self) -> i32 {
        self.money
    }

    /// Terapkan stats sync 205: money + drunk level **ditimpa** dari
    /// client (TERAMATI handler `0x80ad430` — client menang atas
    /// server; JANGAN "diperbaiki").
    pub fn apply_stats_sync(&mut self, money: i32, drunk_level: i32) {
        self.money = money;
        self.drunk_level = drunk_level;
    }

    /// Salin struct bullet 206 ke slot (`player+0x2c8f`, handler
    /// `0x80ad130` TERAMATI). Binary menyalin **sebelum** callback
    /// `OnPlayerWeaponShot` dan gate broadcast — pemanggil wajib
    /// memanggil ini sebelum gate callback agar tembakan yang
    /// ditolak tetap tercatat di `GetPlayerLastShotVectors`.
    /// HitType yang disimpan adalah sesudah mutasi 3→4 handler.
    pub fn store_bullet_sync(&mut self, bullet: &crate::sync::BulletSync) {
        self.last_bullet_sync = Some(bullet.clone());
    }

    /// Vektor tembakan terakhir `(origin, hit_pos)` untuk native
    /// `GetPlayerLastShotVectors` (`0x80d88f0`): dibaca dari
    /// struct tersimpan; belum pernah menembak → vektor nol
    /// (struct ctor `0x80cd8b0` dinolkan, native tetap return 1
    /// untuk pemain aktif).
    pub fn last_shot_vectors(&self) -> ([f32; 3], [f32; 3]) {
        match &self.last_bullet_sync {
            Some(b) => (b.origin, b.hit_pos),
            None => ([0.0; 3], [0.0; 3]),
        }
    }

    /// Terapkan weapons update 204 (handler `0x80ac650`
    /// TERAMATI): `TargetPlayer`/`TargetActor` ditimpa, entri
    /// slot < 13 ditimpa `(weapon_id, ammo)`.
    pub fn store_weapons_update(&mut self, update: &crate::sync::WeaponsUpdate) {
        self.target_player = update.target_player;
        self.target_actor = update.target_actor;
        for (slot_id, weapon_id, ammo) in &update.slots {
            self.weapons[*slot_id as usize] = (*weapon_id, u32::from(*ammo));
        }
    }

    /// Simpan target kamera RPC 168 (store `0x80c96d0`
    /// TERAMATI): 8 byte `(object, vehicle, player, actor)`
    /// disalin ke `player+0x1f..+0x26` **hanya** bila
    /// `cam_target_enabled`; selain itu diabaikan diam-diam.
    pub fn store_camera_targets(
        &mut self,
        object: u16,
        vehicle: u16,
        player: u16,
        actor: u16,
    ) {
        if self.cam_target_enabled {
            self.cam_target_object = object;
            self.cam_target_vehicle = vehicle;
            self.cam_target_player = player;
            self.cam_target_actor = actor;
        }
    }

    /// `EnablePlayerCameraTarget` (`0x80c96f0` TERAMATI):
    /// transisi mati→nyala menyet flag dan meminta kirim RPC 170
    /// bit 1; nyala→mati mereset keempat cam target ke `0xffff`,
    /// menyet flag 0, dan meminta RPC 170 bit 0. Tanpa transisi
    /// tidak ada kiriman. Return `Some(bit)` = kirim RPC 170
    /// dengan bit itu; `None` = tidak kirim.
    pub fn set_camera_target_enabled(&mut self, enabled: bool) -> Option<bool> {
        if enabled {
            if self.cam_target_enabled {
                None
            } else {
                self.cam_target_enabled = true;
                Some(true)
            }
        } else if self.cam_target_enabled {
            self.cam_target_object = 0xffff;
            self.cam_target_vehicle = 0xffff;
            self.cam_target_player = 0xffff;
            self.cam_target_actor = 0xffff;
            self.cam_target_enabled = false;
            Some(false)
        } else {
            None
        }
    }
}

/// Error alokasi / penambahan player.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// Pool penuh — tidak ada slot bebas.
    Full,
    /// Nama invalid (panjang di luar 3..24, atau sudah dipakai).
    BadName,
    /// Slot sudah terisi (untuk operasi yang butuh slot kosong).
    SlotTaken,
    /// ID slot di luar rentang pool.
    InvalidId,
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolError::Full => write!(f, "player pool is full"),
            PoolError::BadName => write!(f, "invalid player name"),
            PoolError::SlotTaken => write!(f, "player slot already taken"),
            PoolError::InvalidId => write!(f, "invalid player id"),
        }
    }
}

impl std::error::Error for PoolError {}

/// Pool player, maks 1000 slot (**TERAMATI**, clamp `maxplayers` di Init).
///
/// Alokasi mengikuti pola open.mp (`player_pool.hpp`, TERAMATI untuk
/// open.mp — **INFERENSI** untuk SA-MP asli, W-10): player biasa memakai
/// ID bebas terendah, NPC memakai scan mundur dari `max-1`.
pub struct PlayerPool {
    slots: Vec<Option<PlayerSlot>>,
    max: u16,
}

impl PlayerPool {
    /// Pool kosong dengan kapasitas `max_players` slot.
    ///
    /// Nilai `max_players` > 1000 TIDAK di-clamp di sini — clamp 1000
    /// adalah urusan Init/config (TERAMATI, `0x80af360`); caller
    /// diharapkan melewatkan nilai yang sudah di-clamp.
    pub fn new(max_players: u16) -> Self {
        Self {
            slots: (0..max_players).map(|_| None).collect(),
            max: max_players,
        }
    }

    /// Jumlah slot maksimum pool.
    pub fn max_players(&self) -> u16 {
        self.max
    }

    /// Tambah player yang sudah lolos gate connect (RPC 25/54).
    ///
    /// Player biasa: ID bebas TERENDAH. NPC (`is_npc == true`): scan
    /// MUNDUR dari `max-1` — **INFERENSI** open.mp (W-10).
    /// Urutan gate di sini: nama dulu (invalid → [`PoolError::BadName`]),
    /// lalu slot (penuh → [`PoolError::Full`]).
    /// Slot yang dibuat `connected = true`, `logon = true`.
    pub fn add_player(
        &mut self,
        name: &[u8],
        ip: Ipv4Addr,
        port: u16,
        is_npc: bool,
    ) -> Result<u16, PoolError> {
        if !Self::is_valid_name(name) || self.is_name_taken(name) {
            return Err(PoolError::BadName);
        }
        let id = if is_npc {
            self.alloc_npc()
        } else {
            self.alloc_player()
        }
        .ok_or(PoolError::Full)?;
        let mut slot = PlayerSlot::new(id);
        slot.name = name.to_vec();
        slot.ip = ip;
        slot.port = port;
        slot.is_npc = is_npc;
        slot.connected = true;
        slot.logon = true;
        self.slots[id as usize] = Some(slot);
        Ok(id)
    }

    /// Hapus slot `id`, kembalikan slot lama bila ada (termasuk slot
    /// yang dicadangkan `alloc_player`/`alloc_npc`).
    pub fn remove_player(&mut self, id: u16) -> Option<PlayerSlot> {
        if (id as usize) >= self.slots.len() {
            return None;
        }
        self.slots[id as usize].take()
    }

    /// Slot `id` (bila ada), apa pun status `connected`-nya.
    pub fn get(&self, id: u16) -> Option<&PlayerSlot> {
        self.slots.get(id as usize)?.as_ref()
    }

    /// Slot `id` mutable.
    pub fn get_mut(&mut self, id: u16) -> Option<&mut PlayerSlot> {
        self.slots.get_mut(id as usize)?.as_mut()
    }

    /// Jumlah player yang terhubung (`connected == true`).
    pub fn player_count(&self) -> u16 {
        self.slots
            .iter()
            .filter(|s| s.as_ref().is_some_and(|p| p.connected))
            .count() as u16
    }

    /// Jumlah NPC yang terhubung.
    pub fn npc_count(&self) -> u16 {
        self.slots
            .iter()
            .filter(|s| s.as_ref().is_some_and(|p| p.connected && p.is_npc))
            .count() as u16
    }

    /// Apakah `name` sudah dipakai pemain yang terhubung.
    pub fn is_name_taken(&self, name: &[u8]) -> bool {
        self.slots.iter().any(|s| {
            s.as_ref()
                .is_some_and(|p| p.connected && p.name.as_slice() == name)
        })
    }

    /// Validasi nama.
    ///
    /// Panjang 3..24 byte **TERAMATI** dari handler RPC 25/54
    /// (`world-sync.md` §2.1). Charset yang diizinkan adalah stub yang
    /// selalu-valid — **BELUM TERBUKTI** (fungsi `IsValidName`
    /// `0x80d5a60` belum dibedah penuh); JANGAN mengunci charset di sini.
    pub fn is_valid_name(name: &[u8]) -> bool {
        (3..=24).contains(&name.len())
    }

    /// "Pool size": ID tertinggi yang terisi + 1 (0 bila pool kosong).
    ///
    /// Semantik "pool size" (ID tertinggi terisi vs jumlah pemain)
    /// **BELUM TERBUKTI** dari binary (world-sync.md §2.1) — definisi
    /// ini mengikuti pola open.mp `PoolStorage`, INFERENSI. Slot yang
    /// dicadangkan (`connected == false`) ikut dihitung sebagai terisi.
    pub fn pool_size(&self) -> u16 {
        match self.slots.iter().rposition(|s| s.is_some()) {
            Some(idx) => idx as u16 + 1,
            None => 0,
        }
    }

    /// ID semua player yang terhubung, urut naik.
    pub fn connected_ids(&self) -> Vec<u16> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.as_ref().is_some_and(|p| p.connected))
            .map(|(i, _)| i as u16)
            .collect()
    }

    /// Cadangkan ID bebas TERENDAH; slot dibuat dengan
    /// `connected = false` (belum logon — caller mengisi/melengkapi
    /// slot, mis. lewat [`PlayerPool::add_player`]).
    pub fn alloc_player(&mut self) -> Option<u16> {
        let id = self.slots.iter().position(|s| s.is_none())? as u16;
        self.slots[id as usize] = Some(PlayerSlot::new(id));
        Some(id)
    }

    /// Cadangkan ID NPC: scan MUNDUR dari `max-1` mencari slot kosong
    /// (**INFERENSI** open.mp, W-10). Slot dicadangkan dengan
    /// `connected = false`, `is_npc = true`.
    pub fn alloc_npc(&mut self) -> Option<u16> {
        let id = self.slots.iter().rposition(|s| s.is_none())? as u16;
        let mut slot = PlayerSlot::new(id);
        slot.is_npc = true;
        self.slots[id as usize] = Some(slot);
        Some(id)
    }
}

impl SlotView for PlayerPool {
    /// Slot ada && `connected`.
    fn is_slot_active(&self, id: u16) -> bool {
        self.get(id).is_some_and(|p| p.connected)
    }

    fn max_players(&self) -> u16 {
        self.max
    }

    /// Gate streamed `+0x155` tanpa konteks sender: `true` bila slot
    /// aktif. Gate sebenarnya butuh sender (pemain X di-stream untuk
    /// pemain Y?) — arti persis byte `+0x155` **BELUM TERBUKTI** (W-04);
    /// untuk gate yang sadar-sender pakai [`StreamView`].
    fn streamed_gate_0x155(&self, id: u16) -> bool {
        self.is_slot_active(id)
    }

    /// Gate streamed2 `+0x53d`: 0 (lolos bound 1999 di helper
    /// `send_rpc_streamed2`). Semantik persis nilai offset ini
    /// **INFERENSI** (world-sync.md §5.4).
    fn streamed2_gate_0x53d(&self, _id: u16) -> u16 {
        0
    }
}

// `NpcSlotSource` diimplementasikan di sini; trait-nya sendiri didefinisikan
// di `crate::npc` (ditulis worker lain) — JANGAN mendefinisikan trait itu
// di file ini (definisi ganda). Bila `npc.rs` masih placeholder, compile
// crate ini gagal sampai koordinator menggabungkan kedua file.
impl crate::npc::NpcSlotSource for PlayerPool {
    /// `alloc_npc_slot` = [`PlayerPool::alloc_npc`].
    fn alloc_npc_slot(&mut self) -> Option<u16> {
        self.alloc_npc()
    }

    /// `free_npc_slot` = [`PlayerPool::remove_player`] (slot dihapus).
    fn free_npc_slot(&mut self, id: u16) {
        self.remove_player(id);
    }

    /// Set flag `is_npc` slot `id` (bila slot ada).
    fn set_npc_flag(&mut self, id: u16, is_npc: bool) {
        if let Some(slot) = self.get_mut(id) {
            slot.is_npc = is_npc;
        }
    }

    /// `npc_count` = [`PlayerPool::npc_count`].
    fn npc_count(&self) -> u16 {
        self.npc_count()
    }
}

/// Tampilan slot yang sadar-sender untuk helper SendRPC streamed.
///
/// [`PlayerPool`] sendiri tidak tahu siapa sender-nya, sehingga gate
/// `+0x155`-nya hanya bisa mengembalikan "slot aktif". `StreamView`
/// mengikat satu `sender` dan menjawab gate dari himpunan
/// `streamed_players` target: gate lolos bila `sender` sedang
/// di-stream untuk target `id`.
/// Pemetaan gate `+0x155` ke himpunan `streamed_players` adalah
/// **TERAMATI** (W-04 ditutup Fase 7 W7-5b): byte
/// `viewer+0x155[subject]` hanya ditulis stream-in `0x80caf00`
/// (byte 0→1 sesudah kirim RPC 32, counter `+0x28dd` < 201),
/// stream-out `0x80cafc0` (byte→0 sesudah kirim RPC 163), dan
/// memset ctor `0x80cd8b0`; dibaca gate relay `0x80abf50`,
/// gate bullet `0x80cdee0`, dan loop stream `0x80cb590`.
/// Subjek terputus: slot pool-nya null → tick stream viewer
/// berikutnya mengambil jalur stream-out (byte dibersihkan +
/// RPC 163 + callback) — setara himpunan Rust yang dibersihkan
/// jalur disconnect game.
pub struct StreamView<'a> {
    /// Pool yang dibaca.
    pub pool: &'a PlayerPool,
    /// ID sender (pemain yang pesannya dikirim).
    pub sender: u16,
}

impl<'a> StreamView<'a> {
    /// Buat view sender-terikat atas `pool`.
    pub fn new(pool: &'a PlayerPool, sender: u16) -> Self {
        Self { pool, sender }
    }
}

impl SlotView for StreamView<'_> {
    fn is_slot_active(&self, id: u16) -> bool {
        self.pool.is_slot_active(id)
    }

    fn max_players(&self) -> u16 {
        self.pool.max_players()
    }

    /// Gate `+0x155`: `pool.get(id).streamed_players` berisi `sender`
    /// (sender di-stream untuk target `id`). **TERAMATI** (W-04,
    /// lihat dokumentasi [`StreamView`]).
    fn streamed_gate_0x155(&self, id: u16) -> bool {
        self.pool
            .get(id)
            .is_some_and(|p| p.streamed_players.contains(&self.sender))
    }

    /// Gate streamed2 `+0x53d`: 0 (lolos bound 1999). Semantik
    /// **INFERENSI** (world-sync.md §5.4).
    fn streamed2_gate_0x53d(&self, _id: u16) -> u16 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, 1)
    }

    #[test]
    fn alloc_lowest_free_id() {
        let mut pool = PlayerPool::new(10);
        assert_eq!(pool.alloc_player(), Some(0));
        assert_eq!(pool.alloc_player(), Some(1));
        assert_eq!(pool.alloc_player(), Some(2));
    }

    #[test]
    fn alloc_reuses_freed_id() {
        let mut pool = PlayerPool::new(10);
        assert_eq!(pool.alloc_player(), Some(0));
        assert_eq!(pool.alloc_player(), Some(1));
        pool.remove_player(0);
        assert_eq!(pool.alloc_player(), Some(0));
    }

    #[test]
    fn add_player_sets_connected_fields() {
        let mut pool = PlayerPool::new(10);
        let id = pool.add_player(b"Farhan", ip(), 7777, false).unwrap();
        assert_eq!(id, 0);
        let slot = pool.get(0).unwrap();
        assert_eq!(slot.name, b"Farhan");
        assert_eq!(slot.ip, ip());
        assert_eq!(slot.port, 7777);
        assert!(slot.connected);
        assert!(slot.logon);
        assert!(!slot.is_npc);
        // state_byte awal 1 (INFERENSI, W-07).
        assert_eq!(slot.state_byte, 1);
        assert_eq!(slot.state, PlayerState::None);
    }

    #[test]
    fn npc_alloc_scans_downward_from_max_minus_one() {
        let mut pool = PlayerPool::new(10);
        assert_eq!(pool.alloc_npc(), Some(9));
        assert_eq!(pool.alloc_npc(), Some(8));
        // Player biasa tetap dari bawah.
        assert_eq!(pool.alloc_player(), Some(0));
        // add_player NPC juga mundur.
        let id = pool.add_player(b"BotKu", ip(), 7777, true).unwrap();
        assert_eq!(id, 7);
        assert!(pool.get(7).unwrap().is_npc);
    }

    #[test]
    fn full_pool_returns_full_error() {
        let mut pool = PlayerPool::new(2);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap();
        pool.add_player(b"BBB", ip(), 7777, false).unwrap();
        assert_eq!(
            pool.add_player(b"CCC", ip(), 7777, false),
            Err(PoolError::Full)
        );
        assert_eq!(pool.alloc_player(), None);
        assert_eq!(pool.alloc_npc(), None);
    }

    #[test]
    fn name_length_boundaries_3_and_24_valid() {
        assert!(PlayerPool::is_valid_name(b"ABC"));
        assert!(PlayerPool::is_valid_name(b"ABCDEFGHIJKLMNOPQRSTUVWX")); // 24
        let mut pool = PlayerPool::new(10);
        assert!(pool.add_player(b"ABC", ip(), 7777, false).is_ok());
        assert!(pool
            .add_player(b"ABCDEFGHIJKLMNOPQRSTUVWX", ip(), 7777, false)
            .is_ok());
    }

    #[test]
    fn name_length_2_rejected() {
        assert!(!PlayerPool::is_valid_name(b"AB"));
        let mut pool = PlayerPool::new(10);
        assert_eq!(
            pool.add_player(b"AB", ip(), 7777, false),
            Err(PoolError::BadName)
        );
    }

    #[test]
    fn name_length_25_rejected() {
        assert!(!PlayerPool::is_valid_name(b"ABCDEFGHIJKLMNOPQRSTUVWXY")); // 25
        let mut pool = PlayerPool::new(10);
        assert_eq!(
            pool.add_player(b"ABCDEFGHIJKLMNOPQRSTUVWXY", ip(), 7777, false),
            Err(PoolError::BadName)
        );
    }

    #[test]
    fn is_name_taken_and_duplicate_rejected() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"Farhan", ip(), 7777, false).unwrap();
        assert!(pool.is_name_taken(b"Farhan"));
        assert!(!pool.is_name_taken(b"OrangLain"));
        assert_eq!(
            pool.add_player(b"Farhan", ip(), 7777, false),
            Err(PoolError::BadName)
        );
        // Nama bebas lagi sesudah slot dihapus.
        pool.remove_player(0);
        assert!(!pool.is_name_taken(b"Farhan"));
    }

    #[test]
    fn npc_count_counts_connected_npcs_only() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap();
        pool.add_player(b"Bot1", ip(), 7777, true).unwrap();
        pool.add_player(b"Bot2", ip(), 7777, true).unwrap();
        assert_eq!(pool.npc_count(), 2);
        assert_eq!(pool.player_count(), 3);
        // Slot dicadangkan (connected=false) tidak dihitung.
        pool.alloc_npc();
        assert_eq!(pool.npc_count(), 2);
        assert_eq!(pool.player_count(), 3);
    }

    #[test]
    fn pool_size_is_highest_occupied_plus_one() {
        let mut pool = PlayerPool::new(10);
        assert_eq!(pool.pool_size(), 0);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap(); // id 0
        assert_eq!(pool.pool_size(), 1);
        pool.alloc_npc(); // id 9
        assert_eq!(pool.pool_size(), 10);
        pool.remove_player(9);
        assert_eq!(pool.pool_size(), 1);
    }

    #[test]
    fn remove_player_frees_slot_and_count_drops() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap();
        pool.add_player(b"BBB", ip(), 7777, false).unwrap();
        assert_eq!(pool.player_count(), 2);
        assert!(pool.remove_player(0).is_some());
        assert_eq!(pool.player_count(), 1);
        assert!(pool.get(0).is_none());
        assert!(pool.remove_player(0).is_none());
        assert!(pool.remove_player(99).is_none());
    }

    #[test]
    fn slotview_active_and_gates() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap();
        pool.alloc_player(); // id 1, connected=false
        assert!(pool.is_slot_active(0));
        assert!(!pool.is_slot_active(1));
        assert!(!pool.is_slot_active(5));
        assert_eq!(pool.max_players(), 10);
        assert!(pool.streamed_gate_0x155(0));
        assert!(!pool.streamed_gate_0x155(1));
        assert_eq!(pool.streamed2_gate_0x53d(0), 0);
    }

    #[test]
    fn streamview_gate_sender_streamed_vs_not() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap(); // 0
        pool.add_player(b"BBB", ip(), 7777, false).unwrap(); // 1
        pool.add_player(b"CCC", ip(), 7777, false).unwrap(); // 2
                                                             // Viewer 1 men-stream sender 0, tapi tidak men-stream 2.
        pool.get_mut(1).unwrap().streamed_players.insert(0);
        let view = StreamView::new(&pool, 0);
        assert!(view.streamed_gate_0x155(1));
        assert!(!view.streamed_gate_0x155(2));
        assert!(!view.streamed_gate_0x155(0)); // sender tidak men-stream dirinya
        assert!(view.is_slot_active(1));
        assert_eq!(view.max_players(), 10);
        assert_eq!(view.streamed2_gate_0x53d(1), 0);
    }

    /// W-04 (TERAMATI Fase 7): gate `+0x155` mengikuti transisi
    /// stream-in/out persis — byte viewer[subject] menyala hanya
    /// sesudah stream-in dan padam sesudah stream-out (termasuk
    /// subjek terputus yang dibersihkan dari himpunan viewer).
    #[test]
    fn w04_gate_follows_stream_transitions() {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", ip(), 7777, false).unwrap(); // 0 subject
        pool.add_player(b"BBB", ip(), 7777, false).unwrap(); // 1 viewer
        let view = StreamView::new(&pool, 0);
        // Belum stream-in: gate padam.
        assert!(!view.streamed_gate_0x155(1));
        // Stream-in (80caf00: byte=1): gate menyala.
        pool.get_mut(1).unwrap().streamed_players.insert(0);
        let view = StreamView::new(&pool, 0);
        assert!(view.streamed_gate_0x155(1));
        // Stream-out (80cafc0: byte=0): gate padam lagi.
        pool.get_mut(1).unwrap().streamed_players.remove(&0);
        let view = StreamView::new(&pool, 0);
        assert!(!view.streamed_gate_0x155(1));
        // Arah tidak simetris: viewer 0 tidak men-stream 1.
        let view_back = StreamView::new(&pool, 1);
        assert!(!view_back.streamed_gate_0x155(0));
    }

    #[test]
    fn money_init_zero_and_wrapping_add() {
        let mut slot = PlayerSlot::new(0);
        assert_eq!(slot.get_money(), 0);
        assert_eq!(slot.give_money(500), 500);
        assert_eq!(slot.give_money(-200), 300);
        assert_eq!(slot.get_money(), 300);
        // Wrapping: i32::MAX + 1 → i32::MIN (tanpa clamp, setia asli).
        slot.money = i32::MAX;
        assert_eq!(slot.give_money(1), i32::MIN);
        slot.reset_money();
        assert_eq!(slot.get_money(), 0);
    }

    #[test]
    fn stats_sync_overwrites_money_and_drunk() {
        let mut slot = PlayerSlot::new(0);
        slot.give_money(1000);
        slot.apply_stats_sync(42, 7);
        assert_eq!(slot.get_money(), 42);
        assert_eq!(slot.drunk_level, 7);
    }

    #[test]
    fn sync_state_defaults() {
        let slot = PlayerSlot::new(3);
        assert!(slot.controllable);
        assert_eq!(slot.sync_updated, 0);
        assert!(slot.last_foot_sync.is_none());
        assert!(!slot.aim_dirty && !slot.trailer_dirty && !slot.unoccupied_dirty);
        assert!(!slot.is_admin);
        assert_eq!(slot.quat, [1.0, 0.0, 0.0, 0.0]);
        assert_eq!(slot.weapons, [(0, 0); 13]);
    }

    /// Ctor binary `0x80cd8b0` (TERAMATI Fase 7 W7-5b): target
    /// 204 + cam target awal `0xffff`, cam-target mati, struct
    /// bullet terakhir nol.
    #[test]
    fn bullet_and_target_ctor_defaults() {
        let slot = PlayerSlot::new(0);
        assert_eq!(slot.target_player, 0xffff);
        assert_eq!(slot.target_actor, 0xffff);
        assert_eq!(slot.cam_target_object, 0xffff);
        assert_eq!(slot.cam_target_vehicle, 0xffff);
        assert_eq!(slot.cam_target_player, 0xffff);
        assert_eq!(slot.cam_target_actor, 0xffff);
        assert!(!slot.cam_target_enabled);
        assert!(slot.last_bullet_sync.is_none());
        assert_eq!(slot.last_shot_vectors(), ([0.0; 3], [0.0; 3]));
    }

    /// Store bullet `player+0x2c8f` (handler `0x80ad130` TERAMATI):
    /// struct disalin sebelum callback/gate — store tidak peduli
    /// hasil gate; `GetPlayerLastShotVectors` membaca Origin/HitPos
    /// dari salinan itu.
    #[test]
    fn store_bullet_keeps_last_shot_vectors() {
        let mut slot = PlayerSlot::new(0);
        let bullet = crate::sync::BulletSync {
            hit_type: 1,
            hit_id: 7,
            origin: [1.0, 2.0, 3.0],
            hit_pos: [4.0, 5.0, 6.0],
            offset: [0.1, 0.2, 0.3],
            weapon_id: 24,
        };
        slot.store_bullet_sync(&bullet);
        assert_eq!(slot.last_bullet_sync, Some(bullet.clone()));
        assert_eq!(
            slot.last_shot_vectors(),
            ([1.0, 2.0, 3.0], [4.0, 5.0, 6.0])
        );
        // Tembakan kedua menimpa salinan (struct tunggal di binary).
        let mut second = bullet;
        second.origin = [9.0, 9.0, 9.0];
        slot.store_bullet_sync(&second);
        assert_eq!(slot.last_shot_vectors().0, [9.0, 9.0, 9.0]);
    }

    /// Store 204 (handler `0x80ac650` TERAMATI): TargetPlayer/
    /// TargetActor + slot senjata ditimpa apa adanya.
    #[test]
    fn store_weapons_update_overwrites_targets_and_slots() {
        let mut slot = PlayerSlot::new(0);
        let update = crate::sync::WeaponsUpdate {
            target_player: 42,
            target_actor: 7,
            slots: vec![(2, 24, 50), (5, 31, 100)],
        };
        slot.store_weapons_update(&update);
        assert_eq!(slot.target_player, 42);
        assert_eq!(slot.target_actor, 7);
        assert_eq!(slot.weapons[2], (24, 50));
        assert_eq!(slot.weapons[5], (31, 100));
        // Slot lain tidak berubah.
        assert_eq!(slot.weapons[0], (0, 0));
    }

    /// Cam target RPC 168 (store `0x80c96d0` TERAMATI): hanya
    /// disimpan bila EnablePlayerCameraTarget aktif; menonaktifkan
    /// (`0x80c96f0`) mereset keempat target ke `0xffff`.
    #[test]
    fn camera_targets_gated_by_enable_flag() {
        let mut slot = PlayerSlot::new(0);
        // Mati: RPC 168 diabaikan.
        slot.store_camera_targets(10, 20, 30, 40);
        assert_eq!(slot.cam_target_player, 0xffff);
        // Nyalakan: transisi 0→1 meminta kirim RPC 170 bit 1.
        assert_eq!(slot.set_camera_target_enabled(true), Some(true));
        // Sudah nyala: tidak ada kiriman ulang.
        assert_eq!(slot.set_camera_target_enabled(true), None);
        slot.store_camera_targets(10, 20, 30, 40);
        assert_eq!(slot.cam_target_object, 10);
        assert_eq!(slot.cam_target_vehicle, 20);
        assert_eq!(slot.cam_target_player, 30);
        assert_eq!(slot.cam_target_actor, 40);
        // Matikan: reset + kirim RPC 170 bit 0.
        assert_eq!(slot.set_camera_target_enabled(false), Some(false));
        assert_eq!(slot.cam_target_object, 0xffff);
        assert_eq!(slot.cam_target_vehicle, 0xffff);
        assert_eq!(slot.cam_target_player, 0xffff);
        assert_eq!(slot.cam_target_actor, 0xffff);
        assert_eq!(slot.set_camera_target_enabled(false), None);
        // Nyalakan lagi tidak mereset (binary hanya reset saat mati).
        assert_eq!(slot.set_camera_target_enabled(true), Some(true));
        slot.store_camera_targets(1, 2, 3, 4);
        assert_eq!(slot.set_camera_target_enabled(true), None);
        assert_eq!(slot.cam_target_player, 3);
    }
}
