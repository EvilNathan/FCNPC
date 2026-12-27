//! Pool entitas dunia — `re/phase2/world-sync.md` §5.5,
//! `re/phase2/crates-plan.md` §3.
//!
//! Struktur internal pool vehicle/object/actor SA-MP asli **BELUM
//! TERBUKTI sama sekali** (W-05) — tidak ada alamat pool, stride, atau
//! batas yang teridentifikasi di Fase 1. Modul ini mengikuti pola
//! open.mp (`MarkedPoolStorage`, TERAMATI untuk open.mp — **INFERENSI**
//! untuk SA-MP asli): ID mulai 1 untuk vehicle/object/actor, alokasi
//! ID bebas terendah, satu pool per jenis entitas.
//!
//! Semua konstanta kapasitas di bawah adalah **BELUM TERBUKTI** — nilai
//! placeholder, bukan batas terverifikasi (SDK open.mp kosong sehingga
//! nilai `*_POOL_SIZE` open.mp pun BELUM TERBUKTI; SA-MP asli hanya
//! punya native `GetVehiclePoolSize`/`GetActorPoolSize` yang TERAMATI
//! ada, tanpa angka batasnya).

/// Kapasitas pool kendaraan.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const VEHICLE_POOL_SIZE: usize = 2000;
/// Kapasitas pool objek 0.3.7 — TERAMATI Fase 4a dari batas
/// surfing/bullet (worker3 §6).
pub const OBJECT_POOL_SIZE: usize = 1000;
/// Kapasitas pool objek 0.3DL — TERAMATI Fase 4a (worker3 §6).
pub const OBJECT_POOL_SIZE_03DL: usize = 2000;
/// Kapasitas pool actor.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const ACTOR_POOL_SIZE: usize = 1000;
/// Kapasitas pool pickup.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const PICKUP_POOL_SIZE: usize = 4096;
/// Kapasitas pool checkpoint.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const CHECKPOINT_POOL_SIZE: usize = 1024;
/// Kapasitas pool gang zone.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const GANGZONE_POOL_SIZE: usize = 1024;
/// Kapasitas pool textdraw.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const TEXTDRAW_POOL_SIZE: usize = 2048;
/// Kapasitas pool text label (3D).
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const TEXTLABEL_POOL_SIZE: usize = 1024;
/// Kapasitas pool menu.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const MENU_POOL_SIZE: usize = 128;
/// Kapasitas pool dialog.
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const DIALOG_POOL_SIZE: usize = 1024;
/// Kapasitas pool class (spawn class).
// BELUM TERBUKTI — nilai placeholder, bukan batas terverifikasi.
pub const CLASS_POOL_SIZE: usize = 320;

/// Pool generik berkapasitas tetap dengan alokasi ID bebas terendah.
///
/// Pola open.mp `MarkedPoolStorage` (INFERENSI untuk SA-MP asli):
/// `alloc` mengembalikan ID bebas terendah mulai `start_id`;
/// `free` mengembalikan nilai lama dan membebaskan slot untuk reuse.
#[derive(Debug, Clone)]
pub struct EntityPool<T> {
    slots: Vec<Option<T>>,
    start_id: u16,
}

impl<T> EntityPool<T> {
    /// Pool kosong berkapasitas `capacity`, ID mulai 0.
    pub fn new(capacity: usize) -> Self {
        Self::with_start_id(capacity, 0)
    }

    /// Pool kosong berkapasitas `capacity`, ID mulai `start_id`.
    ///
    /// `start_id` = 1 untuk vehicle/object/actor (**INFERENSI** open.mp
    /// `MarkedPoolStorage<..., 1, ...>`), 0 untuk jenis lain.
    pub fn with_start_id(capacity: usize, start_id: u16) -> Self {
        Self {
            slots: (0..capacity).map(|_| None).collect(),
            start_id,
        }
    }

    /// ID pertama yang bisa dialokasikan pool ini.
    pub fn start_id(&self) -> u16 {
        self.start_id
    }

    /// Alokasi ID bebas TERENDAH mulai `start_id`; `None` bila penuh.
    pub fn alloc(&mut self, value: T) -> Option<u16> {
        let idx = self.slots.iter().position(|s| s.is_none())?;
        self.slots[idx] = Some(value);
        Some(self.start_id + idx as u16)
    }

    /// Bebaskan slot `id`, kembalikan nilai lama bila slot terisi.
    pub fn free(&mut self, id: u16) -> Option<T> {
        let idx = id.checked_sub(self.start_id)? as usize;
        self.slots.get_mut(idx)?.take()
    }

    /// Tulis nilai pada `id` persis (sinkronisasi script→world Fase
    /// 4c: ID script dipertahankan). `false` bila id di luar pool.
    pub fn insert_at(&mut self, id: u16, value: T) -> bool {
        let Some(idx) = id.checked_sub(self.start_id).map(usize::from) else {
            return false;
        };
        match self.slots.get_mut(idx) {
            Some(slot) => {
                *slot = Some(value);
                true
            }
            None => false,
        }
    }

    /// Entitas `id` (bila terisi).
    pub fn get(&self, id: u16) -> Option<&T> {
        let idx = id.checked_sub(self.start_id)? as usize;
        self.slots.get(idx)?.as_ref()
    }

    /// Entitas `id` mutable.
    pub fn get_mut(&mut self, id: u16) -> Option<&mut T> {
        let idx = id.checked_sub(self.start_id)? as usize;
        self.slots.get_mut(idx)?.as_mut()
    }

    /// ID semua slot terisi, urut naik.
    pub fn occupied_ids(&self) -> Vec<u16> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_some())
            .map(|(i, _)| self.start_id + i as u16)
            .collect()
    }

    /// Jumlah slot terisi.
    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Kapasitas pool (jumlah slot).
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// "Pool size": ID tertinggi yang terisi + 1 (0 bila pool kosong).
    /// Semantik "pool size" **BELUM TERBUKTI** (world-sync.md §2.1) —
    /// definisi ini mengikuti [`crate::player_pool::PlayerPool::pool_size`].
    pub fn pool_size(&self) -> u16 {
        match self.slots.iter().rposition(|s| s.is_some()) {
            Some(idx) => self.start_id + idx as u16 + 1,
            None => 0,
        }
    }
}

/// Kendaraan.
///
/// Field mengikuti struct kendaraan binary (ctor `0x8156ed0`,
/// TERAMATI Fase 7): posisi spawn `+0x86`, sudut spawn `+0x92`,
/// respawn delay ms `+0x9e`, interior `+0xa2`, health `+0xa6`,
/// damage doors `+0xaa`/panels `+0xae`/lights `+0xb2`/tires
/// `+0xb3`, mods `+0xb7..0xc4`, paintjob `+0xc5`, plat `+0xce`,
/// params 16B `+0xef..0xfe` (−1 = belum diset), siren `+0x109`.
#[derive(Debug, Clone, PartialEq)]
pub struct Vehicle {
    /// Model ID kendaraan (400..611 di GTA SA).
    pub model_id: i32,
    /// Posisi (x, y, z).
    pub pos: [f32; 3],
    /// Sudut hadap.
    pub angle: f32,
    /// Health kendaraan.
    pub health: f32,
    /// Virtual world.
    pub virtual_world: i32,
    /// Warna primer.
    pub color1: i32,
    /// Warna sekunder.
    pub color2: i32,
    /// Sirene menyala.
    pub siren: bool,
    /// Velocity terakhir dari sync kendaraan (apply 200/209/210).
    pub velocity: [f32; 3],
    /// Trailer yang menempel (TrailerID apply 200; 0 = tidak ada).
    pub trailer_id: u16,
    /// Syncer unoccupied: pemain yang bertanggung jawab mensync
    /// kendaraan tak berpenghuni (gate 209 seat 0 TERAMATI; penugasan
    /// saat stream-in INFERENSI).
    pub syncer: Option<u16>,
    /// Pengemudi tercatat (binary `veh+0x6a`, satu-satunya
    /// yang di-freeze SetVehiclePos — R3c). Ditulis sync 200,
    /// PutPlayerInVehicle seat 0, playback NPC; dibersihkan
    /// saat pengemudi itu sync onfoot/penumpang/remove.
    pub driver_id: Option<u16>,
    /// Interior kendaraan (LinkVehicleToInterior; stream-in RPC 164).
    pub interior: i32,
    /// Params kendaraan 16 byte (engine, lights, alarm, doors,
    /// bonnet, boot, objective, siren, 4 pintu, 4 jendela;
    /// −1 = belum diset — RPC 24 hanya dikirim bila ada yang ≠ −1).
    pub params: [i32; 16],
    /// Komponen terpasang per slot mod (0 = kosong).
    pub components: [i32; 14],
    /// Paintjob (0..3, -1 = tidak ada).
    pub paintjob: i32,
    /// Posisi spawn (respawn; SetVehiclePos menulis pos + spawn).
    pub spawn_pos: [f32; 3],
    /// Sudut spawn.
    pub spawn_angle: f32,
    /// Respawn delay dalam ms (−1 = tidak pernah respawn idle;
    /// native CreateVehicle: detik ×1000, TERAMATI `0x80d94b0`).
    pub respawn_delay_ms: i32,
    /// Plat nomor (RPC 123 saat stream-in bila tidak kosong).
    pub plate: String,
    /// Damage status pintu (RPC 164/106).
    pub damage_doors: u32,
    /// Damage status panel (RPC 164/106).
    pub damage_panels: u32,
    /// Damage status lampu (RPC 164/106).
    pub damage_lights: u8,
    /// Damage status ban (RPC 164/106).
    pub damage_tires: u8,
    /// Gate streamer `veh+0x7a` (ctor = 1; tidak ada penulis 0
    /// teramati — gate praktis selalu lolos, INFERENSI).
    pub active: bool,
    /// Terakhir ditempati (pengemudi/penumpang) — timer respawn
    /// idle binary `+0x105`.
    pub last_occupied_ms: u64,
    /// Terakhir respawn / kematian tercatat — timer binary `+0x101`.
    pub last_respawn_ms: u64,
    /// Kematian kendaraan sudah diberitakan (binary `+0xff`).
    pub death_notified: bool,
    /// Pembunuh kendaraan (binary `+0xb5` = pengemudi saat health
    /// ≤ 0; 0xFFFF = tidak ada).
    pub killer_id: u16,
}

impl Default for Vehicle {
    /// Default ctor binary: health 1000, params semua −1,
    /// paintjob −1, respawn delay −1, aktif.
    fn default() -> Self {
        Self {
            model_id: 0,
            pos: [0.0; 3],
            angle: 0.0,
            health: 1000.0,
            virtual_world: 0,
            color1: 0,
            color2: 0,
            siren: false,
            velocity: [0.0; 3],
            trailer_id: 0,
            syncer: None,
            driver_id: None,
            interior: 0,
            params: [-1; 16],
            components: [0; 14],
            paintjob: -1,
            spawn_pos: [0.0; 3],
            spawn_angle: 0.0,
            respawn_delay_ms: -1,
            plate: String::new(),
            damage_doors: 0,
            damage_panels: 0,
            damage_lights: 0,
            damage_tires: 0,
            active: true,
            last_occupied_ms: 0,
            last_respawn_ms: 0,
            death_notified: false,
            killer_id: 0xFFFF,
        }
    }
}

/// Objek dunia.
///
/// Struct objek binary (ctor `0x80d1d50`, TERAMATI Fase 7)
/// **tidak punya virtual world** dan tidak di-stream jarak:
/// RPC 44 dikirim ke semua pemain terhubung saat create dan
/// ke pemain baru saat join. Field `virtual_world` dipertahankan
/// untuk kompatibilitas pemanggil lama tetapi **tidak dipakai**
/// streaming (nilai −1 = semua world).
#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    /// Model ID objek.
    pub model_id: i32,
    /// Posisi (x, y, z).
    pub pos: [f32; 3],
    /// Rotasi (rx, ry, rz).
    pub rot: [f32; 3],
    /// Virtual world (tidak dipakai — binary tanpa VW objek).
    pub virtual_world: i32,
    /// Jarak gambar (stream-in RPC 44).
    pub draw_distance: f32,
    /// Tanpa kolisi kamera (stream-in RPC 44).
    pub no_camera_col: bool,
    /// Kendaraan tempel (0xFFFF = tidak menempel; RPC 44).
    pub attach_vehicle: u16,
    /// Objek tempel (0xFFFF = tidak menempel; RPC 44).
    pub attach_object: u16,
    /// Offset tempel (pos3 + rot3) — hanya dikirim RPC 44 bila
    /// salah satu tempel aktif (TERAMATI `0x80d2880`).
    pub attach_offsets: [f32; 6],
    /// Sinkronisasi rotasi tempel (byte ekor RPC 44 bila menempel).
    pub attach_sync_rotation: bool,
    /// Entri material (ekor RPC 44) — store binary append maks
    /// 16 entri, urutan panggilan dipertahankan (TERAMATI
    /// W7-1 core `0x80d22b0`/`0x80d23a0`); snapshot script
    /// membawanya ke world (Fase 7 integrasi).
    pub materials: Vec<samp_server_protocol::rpc::ObjectMaterial>,
    /// Flag gerak MoveObject (binary: flag menyala selama
    /// durasi gerak; pre-stop RPC 122 hanya bila menyala —
    /// TERAMATI W7-1 handler `0x80ec7b0`/`0x80ecc20`).
    pub moving: bool,
    /// Posisi awal gerak kini.
    pub move_from: [f32; 3],
    /// Posisi tujuan gerak kini.
    pub move_to: [f32; 3],
    /// Rotasi awal gerak kini.
    pub move_rot_from: [f32; 3],
    /// Rotasi tujuan gerak kini (komponen ≤ −999 = pertahankan
    /// rotasi kini, sentinel MoveObject).
    pub move_rot_to: [f32; 3],
    /// Tick mulai gerak (ms).
    pub move_start_ms: u64,
    /// Durasi gerak (ms) = ROUND(dist/speed×1000).
    pub move_duration_ms: u64,
}

impl Default for Object {
    fn default() -> Self {
        Self {
            model_id: 0,
            pos: [0.0; 3],
            rot: [0.0; 3],
            virtual_world: -1,
            draw_distance: 0.0,
            no_camera_col: false,
            attach_vehicle: 0xFFFF,
            attach_object: 0xFFFF,
            attach_offsets: [0.0; 6],
            attach_sync_rotation: false,
            materials: Vec::new(),
            moving: false,
            move_from: [0.0; 3],
            move_to: [0.0; 3],
            move_rot_from: [0.0; 3],
            move_rot_to: [0.0; 3],
            move_start_ms: 0,
            move_duration_ms: 0,
        }
    }
}

/// Actor (NPC statis).
///
/// Field skin mengikuti struct aktor binary: `model_id` =
/// skin tersimpan (+0x01), `custom_skin` = custom skin DL
/// (+0x05; struct 037 tidak punya field ini). Resolusi saat
/// pembuatan persis ctor binary — lihat [`Actor::resolve_skin`].
#[derive(Debug, Clone, PartialEq)]
pub struct Actor {
    /// Skin tersimpan (hasil resolusi ctor: base untuk custom
    /// terdaftar, 0 untuk custom tak terdaftar, verbatim
    /// selain itu).
    pub model_id: i32,
    /// Custom skin DL (model custom asal; 0 = tidak ada).
    pub custom_skin: i32,
    /// Posisi (x, y, z).
    pub pos: [f32; 3],
    /// Sudut hadap.
    pub angle: f32,
    /// Health.
    pub health: f32,
    /// Virtual world.
    pub virtual_world: i32,
    /// Tidak bisa dibunuh (default binary: true).
    pub invulnerable: bool,
    /// Animasi aktif — dikirim ulang (RPC 173) sesudah RPC 171
    /// saat stream-in bila ada (TERAMATI `0x8094c60`/`0x809d3b0`).
    pub animation: Option<ActorAnimation>,
}

/// Animasi aktor (struct animasi binary di aktor `+0x1e` 037 /
/// `+0x22` 03DL; payload RPC 173).
#[derive(Debug, Clone, PartialEq)]
pub struct ActorAnimation {
    /// Library animasi.
    pub lib: String,
    /// Nama animasi.
    pub name: String,
    /// Delta kecepatan.
    pub delta: f32,
    /// Loop.
    pub loop_: bool,
    /// Kunci X.
    pub lock_x: bool,
    /// Kunci Y.
    pub lock_y: bool,
    /// Beku di frame terakhir.
    pub freeze: bool,
    /// Durasi ms.
    pub time: i32,
}

impl Default for Actor {
    /// Default ctor binary: skin 0, health 100.0,
    /// invulnerable true.
    fn default() -> Self {
        Self {
            model_id: 0,
            custom_skin: 0,
            pos: [0.0; 3],
            angle: 0.0,
            health: 100.0,
            virtual_world: 0,
            invulnerable: true,
            animation: None,
        }
    }
}

impl Actor {
    /// Resolusi skin aktor persis ctor 03DL `0x809c700`
    /// (TERAMATI decompile `w7-03dl-0809c700.c`): artwork
    /// aktif && `model > 20000` → `resolve(model)` (padanan
    /// `0x80b9550`): base dalam `0..=19999` (cek unsigned
    /// `base <= 0x4e1f`) → `(base, model)`; gagal/base di
    /// luar rentang → `(0, 0)`. Selain itu `(model, 0)`
    /// verbatim — tanpa clamp 311 (037 `0x8094000` selalu
    /// verbatim). Berbeda dari pemain: resolve gagal aktor
    /// menghasilkan 0, pemain verbatim.
    pub fn resolve_skin(
        model: i32,
        artwork_enabled: bool,
        resolve: impl Fn(i32) -> Option<i32>,
    ) -> (i32, i32) {
        if artwork_enabled && model > 20000 {
            return match resolve(model) {
                Some(base) if (0..=19999).contains(&base) => (base, model),
                _ => (0, 0),
            };
        }
        (model, 0)
    }

    /// Aktor baru persis ctor binary: skin teresolusi
    /// ([`Actor::resolve_skin`]), health 100.0, invulnerable
    /// true (byte +0xd4 03DL / +0xd0 037 = 1), virtual world 0.
    pub fn new(
        model: i32,
        pos: [f32; 3],
        angle: f32,
        artwork_enabled: bool,
        resolve: impl Fn(i32) -> Option<i32>,
    ) -> Self {
        let (model_id, custom_skin) = Self::resolve_skin(model, artwork_enabled, resolve);
        Self {
            model_id,
            custom_skin,
            pos,
            angle,
            health: 100.0,
            virtual_world: 0,
            invulnerable: true,
            animation: None,
        }
    }
}

/// Pickup.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Pickup {
    /// Model ID pickup.
    pub model_id: i32,
    /// Tipe pickup.
    pub pickup_type: i32,
    /// Posisi (x, y, z).
    pub pos: [f32; 3],
    /// Virtual world.
    pub virtual_world: i32,
}

/// Checkpoint.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Checkpoint {
    /// Posisi (x, y, z).
    pub pos: [f32; 3],
    /// Radius checkpoint.
    pub radius: f32,
}

/// Gang zone (area 2D di peta).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GangZone {
    /// Sudut minimum (x, y).
    pub min: [f32; 2],
    /// Sudut maksimum (x, y).
    pub max: [f32; 2],
    /// Warna zona (RGBA).
    pub color: u32,
}

/// TextDraw (teks 2D di layar).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TextDraw {
    /// Posisi layar (x, y).
    pub pos: [f32; 2],
    /// Teks.
    pub text: String,
}

/// Text label 3D di dunia.
///
/// Field mengikuti entri label binary (create core `0x804bf30`,
/// TERAMATI Fase 7): warna `+0x04`, posisi `+0x08`, drawDistance
/// `+0x14`, testLOS `+0x18`, VW `+0x19`, attachPlayer `+0x1d`,
/// attachVehicle `+0x1f`. Bila menempel, `pos` adalah offset
/// tempel (core attach menimpa field posisi).
#[derive(Debug, Clone, PartialEq)]
pub struct TextLabel {
    /// Posisi (x, y, z) — atau offset bila menempel.
    pub pos: [f32; 3],
    /// Teks.
    pub text: String,
    /// Virtual world (gate streamer label tanpa tempel; tanpa
    /// kasus khusus −1 — kesetaraan persis, TERAMATI).
    pub virtual_world: i32,
    /// Warna (RGBA u32; RPC 36).
    pub color: u32,
    /// Jarak gambar — radius stream label ini sendiri (3D).
    pub draw_distance: f32,
    /// Tes garis pandang (RPC 36).
    pub test_los: bool,
    /// Pemain tempel (0xFFFF = tidak menempel).
    pub attach_player: u16,
    /// Kendaraan tempel (0xFFFF = tidak menempel).
    pub attach_vehicle: u16,
}

impl Default for TextLabel {
    fn default() -> Self {
        Self {
            pos: [0.0; 3],
            text: String::new(),
            virtual_world: 0,
            color: 0,
            draw_distance: 0.0,
            test_los: false,
            attach_player: 0xFFFF,
            attach_vehicle: 0xFFFF,
        }
    }
}

/// Menu.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Menu {
    /// Judul menu.
    pub title: String,
}

/// Dialog.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Dialog {
    /// Style dialog.
    pub style: u8,
    /// Judul dialog.
    pub title: String,
}

/// Spawn class (skin + posisi spawn).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Class {
    /// Skin class.
    pub skin: i32,
    /// Posisi spawn (x, y, z).
    pub pos: [f32; 3],
    /// Sudut hadap saat spawn.
    pub angle: f32,
}

/// Semua pool entitas dunia.
///
/// ID mulai 1 untuk vehicle/object/actor (**INFERENSI** open.mp
/// `MarkedPoolStorage`), 0 untuk jenis lain. Kapasitas memakai
/// konstanta `*_POOL_SIZE` — semuanya **BELUM TERBUKTI** (placeholder).
#[derive(Debug, Clone)]
pub struct WorldEntities {
    /// Pool kendaraan (ID mulai 1).
    pub vehicles: EntityPool<Vehicle>,
    /// Pool objek (ID mulai 1).
    pub objects: EntityPool<Object>,
    /// Pool actor (ID mulai 1).
    pub actors: EntityPool<Actor>,
    /// Pool pickup (ID mulai 0).
    pub pickups: EntityPool<Pickup>,
    /// Pool checkpoint (ID mulai 0).
    pub checkpoints: EntityPool<Checkpoint>,
    /// Pool gang zone (ID mulai 0).
    pub gang_zones: EntityPool<GangZone>,
    /// Pool textdraw (ID mulai 0).
    pub text_draws: EntityPool<TextDraw>,
    /// Pool text label (ID mulai 0).
    pub text_labels: EntityPool<TextLabel>,
    /// Pool menu (ID mulai 0).
    pub menus: EntityPool<Menu>,
    /// Pool dialog (ID mulai 0).
    pub dialogs: EntityPool<Dialog>,
    /// Pool class (ID mulai 0).
    pub classes: EntityPool<Class>,
}

impl WorldEntities {
    /// Semua pool kosong (versi 0.3.7: pool objek 1000).
    pub fn new() -> Self {
        Self::new_for_version(false)
    }

    /// Semua pool kosong menurut versi server: pool objek 1000 (037)
    /// atau 2000 (03DL) — TERAMATI Fase 4a (worker3 §6). ID objek
    /// entitas 1-based: indeks objek binary 0-based `i` = ID entitas
    /// `i + 1`.
    pub fn new_for_version(is_dl: bool) -> Self {
        Self {
            vehicles: EntityPool::with_start_id(VEHICLE_POOL_SIZE, 1),
            objects: EntityPool::with_start_id(
                if is_dl {
                    OBJECT_POOL_SIZE_03DL
                } else {
                    OBJECT_POOL_SIZE
                },
                1,
            ),
            // ID aktor binary 0..999 (create core 0x809d210).
            actors: EntityPool::new(ACTOR_POOL_SIZE),
            pickups: EntityPool::new(PICKUP_POOL_SIZE),
            checkpoints: EntityPool::new(CHECKPOINT_POOL_SIZE),
            gang_zones: EntityPool::new(GANGZONE_POOL_SIZE),
            text_draws: EntityPool::new(TEXTDRAW_POOL_SIZE),
            text_labels: EntityPool::new(TEXTLABEL_POOL_SIZE),
            menus: EntityPool::new(MENU_POOL_SIZE),
            dialogs: EntityPool::new(DIALOG_POOL_SIZE),
            classes: EntityPool::new(CLASS_POOL_SIZE),
        }
    }

    /// Jumlah kendaraan terisi.
    pub fn vehicle_count(&self) -> usize {
        self.vehicles.count()
    }

    /// Jumlah objek terisi.
    pub fn object_count(&self) -> usize {
        self.objects.count()
    }

    /// Jumlah actor terisi.
    pub fn actor_count(&self) -> usize {
        self.actors.count()
    }
}

impl Default for WorldEntities {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vehicle(model_id: i32, x: f32, y: f32) -> Vehicle {
        Vehicle {
            model_id,
            pos: [x, y, 0.0],
            health: 1000.0,
            ..Vehicle::default()
        }
    }

    #[test]
    fn object_pool_capacity_by_version() {
        assert_eq!(WorldEntities::new().objects.capacity(), 1000);
        assert_eq!(
            WorldEntities::new_for_version(true).objects.capacity(),
            2000
        );
        // ID entitas objek terakhir 03DL = 2000 (indeks binary 1999).
        let mut world = WorldEntities::new_for_version(true);
        for _ in 0..2000 {
            assert!(world.objects.alloc(Object::default()).is_some());
        }
        assert_eq!(world.objects.alloc(Object::default()), None);
        assert!(world.objects.get(2000).is_some());
    }

    #[test]
    fn vehicle_alloc_starts_at_1() {
        let mut pool = EntityPool::<Vehicle>::with_start_id(VEHICLE_POOL_SIZE, 1);
        assert_eq!(pool.alloc(vehicle(400, 0.0, 0.0)), Some(1));
        assert_eq!(pool.alloc(vehicle(401, 0.0, 0.0)), Some(2));
        // ID 0 bukan slot vehicle.
        assert!(pool.get(0).is_none());
    }

    #[test]
    fn alloc_lowest_free_and_reuse() {
        let mut pool = EntityPool::<Vehicle>::with_start_id(10, 1);
        assert_eq!(pool.alloc(vehicle(400, 0.0, 0.0)), Some(1));
        assert_eq!(pool.alloc(vehicle(401, 0.0, 0.0)), Some(2));
        assert_eq!(pool.alloc(vehicle(402, 0.0, 0.0)), Some(3));
        pool.free(2);
        assert_eq!(pool.alloc(vehicle(403, 0.0, 0.0)), Some(2));
        assert_eq!(pool.count(), 3);
    }

    #[test]
    fn free_returns_old_value_and_frees_slot() {
        let mut pool = EntityPool::<Vehicle>::with_start_id(10, 1);
        pool.alloc(vehicle(400, 1.0, 2.0));
        let old = pool.free(1).unwrap();
        assert_eq!(old.model_id, 400);
        assert_eq!(old.pos, [1.0, 2.0, 0.0]);
        assert!(pool.get(1).is_none());
        assert!(pool.free(1).is_none());
        assert!(pool.free(99).is_none());
    }

    #[test]
    fn pickup_alloc_starts_at_0() {
        let mut pool = EntityPool::<Pickup>::new(PICKUP_POOL_SIZE);
        let id = pool.alloc(Pickup {
            model_id: 1239,
            pickup_type: 1,
            pos: [0.0, 0.0, 0.0],
            virtual_world: 0,
        });
        assert_eq!(id, Some(0));
    }

    #[test]
    fn pool_size_highest_occupied_plus_one() {
        let mut pool = EntityPool::<Vehicle>::with_start_id(10, 1);
        assert_eq!(pool.pool_size(), 0);
        pool.alloc(vehicle(400, 0.0, 0.0)); // id 1
        assert_eq!(pool.pool_size(), 2);
        pool.alloc(vehicle(401, 0.0, 0.0)); // id 2
        pool.alloc(vehicle(402, 0.0, 0.0)); // id 3
        assert_eq!(pool.pool_size(), 4);
        pool.free(3);
        assert_eq!(pool.pool_size(), 3);
    }

    #[test]
    fn occupied_ids_and_count() {
        let mut pool = EntityPool::<Object>::with_start_id(10, 1);
        pool.alloc(Object {
            model_id: 1337,
            pos: [0.0, 0.0, 0.0],
            rot: [0.0, 0.0, 0.0],
            virtual_world: 0,
            ..Object::default()
        });
        pool.alloc(Object {
            model_id: 1338,
            pos: [1.0, 0.0, 0.0],
            rot: [0.0, 0.0, 0.0],
            virtual_world: 0,
            ..Object::default()
        });
        pool.free(1);
        assert_eq!(pool.occupied_ids(), vec![2]);
        assert_eq!(pool.count(), 1);
        assert_eq!(pool.capacity(), 10);
    }

    #[test]
    fn capacity_limit_returns_none() {
        let mut pool = EntityPool::<Actor>::with_start_id(2, 1);
        assert!(pool.alloc(Actor::default()).is_some());
        assert!(pool.alloc(Actor::default()).is_some());
        assert_eq!(pool.alloc(Actor::default()), None);
    }

    /// Fase 7 (W7-3) aturan skin aktor binary: ctor 03DL
    /// `0x809c700` — artwork aktif && model >20000 → resolve
    /// `0x80b9550`: base 0..=19999 → (base, model); gagal/base
    /// di luar itu → (0, 0). Selain itu model verbatim
    /// (037 `0x8094000` selalu verbatim; tanpa clamp 311).
    #[test]
    fn actor_skin_resolution_binary_rule_w7() {
        let resolve = |m: i32| match m {
            20001 => Some(7),
            20002 => Some(20050), // base >19999: ditolak ctor
            _ => None,
        };
        // Terdaftar: skin=base, custom=model.
        assert_eq!(Actor::resolve_skin(20001, true, resolve), (7, 20001));
        // Tak terdaftar: (0,0) — beda dari pemain (verbatim).
        assert_eq!(Actor::resolve_skin(20099, true, resolve), (0, 0));
        // Base di luar 0..=19999: (0,0).
        assert_eq!(Actor::resolve_skin(20002, true, resolve), (0, 0));
        // Model <=20000: verbatim, termasuk 312..20000 (tanpa
        // clamp 311) dan negatif.
        assert_eq!(Actor::resolve_skin(400, true, resolve), (400, 0));
        assert_eq!(Actor::resolve_skin(20000, true, resolve), (20000, 0));
        assert_eq!(Actor::resolve_skin(-5, true, resolve), (-5, 0));
        assert_eq!(Actor::resolve_skin(7, true, resolve), (7, 0));
        // Artwork mati: verbatim walau terdaftar.
        assert_eq!(Actor::resolve_skin(20001, false, resolve), (20001, 0));
        // Konstruktor: health 100, invulnerable default true
        // (ctor +0xd4/+0xd0 = 1).
        let a = Actor::new(20001, [1.0, 2.0, 3.0], 90.0, true, resolve);
        assert_eq!(a.model_id, 7);
        assert_eq!(a.custom_skin, 20001);
        assert_eq!(a.health, 100.0);
        assert!(a.invulnerable);
        assert_eq!(a.pos, [1.0, 2.0, 3.0]);
        assert_eq!(a.angle, 90.0);
        assert_eq!(Actor::default().health, 100.0);
        assert!(Actor::default().invulnerable);
    }

    #[test]
    fn world_entities_counts() {
        let mut world = WorldEntities::new();
        assert_eq!(world.vehicle_count(), 0);
        assert_eq!(world.object_count(), 0);
        assert_eq!(world.actor_count(), 0);
        world.vehicles.alloc(vehicle(400, 0.0, 0.0));
        world.vehicles.alloc(vehicle(401, 0.0, 0.0));
        world.objects.alloc(Object {
            model_id: 1337,
            pos: [0.0, 0.0, 0.0],
            rot: [0.0, 0.0, 0.0],
            virtual_world: 0,
            ..Object::default()
        });
        world.actors.alloc(Actor {
            model_id: 1,
            custom_skin: 0,
            pos: [0.0, 0.0, 0.0],
            angle: 0.0,
            health: 100.0,
            virtual_world: 0,
            invulnerable: false,
            animation: None,
        });
        assert_eq!(world.vehicle_count(), 2);
        assert_eq!(world.object_count(), 1);
        assert_eq!(world.actor_count(), 1);
        // Pool lain ikut terisi lewat field pub.
        world.pickups.alloc(Pickup::default());
        assert_eq!(world.pickups.count(), 1);
        world.classes.alloc(Class {
            skin: 0,
            pos: [0.0, 0.0, 0.0],
            angle: 0.0,
        });
        assert_eq!(world.classes.count(), 1);
    }
}
