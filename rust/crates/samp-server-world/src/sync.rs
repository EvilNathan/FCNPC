//! Codec paket sync 200–212 + RPC terkait sync (137/138/139/163/52).
//!
//! Spesifikasi: `re/phase4/worker3-sync.md` (Fase 4a) — layout read bulk
//! dan urutan bit write **TERAMATI** dari binary `samp03svr` 0.3.7/0.3DL.
//! Format wire sync identik antara 037 dan 03DL; perbedaan hanya batas
//! pool objek (1000 vs 2000) untuk surfing/bullet.
//!
//! # Model read vs write (asimetri TERAMATI — jangan "dirapikan")
//! - Read (client → server) adalah **bulk mentah** berukuran tetap per ID:
//!   200=63B, 203=31B, 206=40B, 207=68B, 209=67B, 210=54B, 211=24B,
//!   212=18B. Quat dibaca 4×f32 mentah urutan server `w,x,y,z`
//!   (ekspektasi server TERAMATI; urutan kirim client INFERENSI),
//!   health/armour dua u8 mentah.
//! - Write (server → client) untuk 207/200 adalah **transformasi bit**
//!   (NormQuat, compressed VEC3, nibble `floor(b/7)`, bit kondisional);
//!   untuk 211/203/210/209/206 write adalah bulk struct yang sama
//!   sesudah header `ID + PlayerID`.
//! - 204/205/212 tidak pernah di-relay; 202 tidak ada; 208 write-only;
//!   201 adalah RCON in-game.
//!
//! # Deviasi Rust yang dicatat (malformed behavior)
//! Binary asli mengabaikan return `BitStream::Read` pada paket terpotong
//! dan melanjutkan dengan isi stack sampah. Rust menolak paket terpotong
//! (`None`) dan menolak float NaN/Inf pada semua field float — deviasi
//! sadar demi keamanan memori; perilaku untuk paket valid identik.

use samp_server_protocol::bitstream::BitStream;

// ---------------------------------------------------------------------------
// Konstanta packet ID
// ---------------------------------------------------------------------------

/// Packet 200 — vehicle/driver sync (read 63 byte).
pub const PACKET_VEHICLE_SYNC: u8 = 200;
/// Packet 201 — RCON in-game (bukan sync).
pub const PACKET_RCON_INGAME: u8 = 201;
/// Packet 203 — aim sync (read 31 byte).
pub const PACKET_AIM_SYNC: u8 = 203;
/// Packet 204 — weapons update (variabel).
pub const PACKET_WEAPONS_UPDATE: u8 = 204;
/// Packet 205 — stats sync (money + drunk level, 8 byte).
pub const PACKET_STATS_SYNC: u8 = 205;
/// Packet 206 — bullet sync (read 40 byte).
pub const PACKET_BULLET_SYNC: u8 = 206;
/// Packet 207 — on-foot sync (read 68 byte).
pub const PACKET_FOOT_SYNC: u8 = 207;
/// Packet 208 — markers (write-only, server → client).
pub const PACKET_MARKERS_SYNC: u8 = 208;
/// Packet 209 — unoccupied vehicle sync (read 67 byte).
pub const PACKET_UNOCCUPIED_SYNC: u8 = 209;
/// Packet 210 — trailer sync (read 54 byte).
pub const PACKET_TRAILER_SYNC: u8 = 210;
/// Packet 211 — passenger sync (read 24 byte).
pub const PACKET_PASSENGER_SYNC: u8 = 211;
/// Packet 212 — spectator sync (read 18 byte).
pub const PACKET_SPECTATOR_SYNC: u8 = 212;

// Ukuran bulk read TERAMATI (worker3 §4) — dipakai test vektor ukuran.
pub const VEHICLE_SYNC_READ_SIZE: usize = 63;
pub const AIM_SYNC_READ_SIZE: usize = 31;
pub const BULLET_SYNC_READ_SIZE: usize = 40;
pub const FOOT_SYNC_READ_SIZE: usize = 68;
pub const UNOCCUPIED_SYNC_READ_SIZE: usize = 67;
pub const TRAILER_SYNC_READ_SIZE: usize = 54;
pub const PASSENGER_SYNC_READ_SIZE: usize = 24;
pub const SPECTATOR_SYNC_READ_SIZE: usize = 18;

// ---------------------------------------------------------------------------
// Konstanta pool / slot
// ---------------------------------------------------------------------------

/// Ukuran pool vehicle — TERAMATI 2000 untuk 037 dan 03DL.
pub const VEHICLE_POOL_SIZE: usize = 2000;

/// Ukuran pool objek 0.3.7 — TERAMATI dari batas surfing/bullet.
pub const OBJECT_POOL_SIZE: usize = 1000;
/// Ukuran pool objek 0.3DL — TERAMATI dari batas surfing/bullet.
pub const OBJECT_POOL_SIZE_03DL: usize = 2000;

/// Ukuran pool objek menurut versi server (`is_dl` = 0.3DL).
pub fn object_pool_size(is_dl: bool) -> usize {
    if is_dl {
        OBJECT_POOL_SIZE_03DL
    } else {
        OBJECT_POOL_SIZE
    }
}

/// Jumlah slot senjata — TERAMATI (`slot < 13` disimpan, sisanya dilewati).
pub const MAX_WEAPON_SLOTS: usize = 13;

/// Jumlah model kendaraan di array RPC 139 `PlayerInit` — TERAMATI
/// tepat `0xd4 = 212` byte dari `server+0xc` (worker3 §5.7). Nilai lama
/// 400 (Fase 3) salah untuk SA-MP asli.
pub const MAX_VEHICLE_MODELS: usize = 212;

/// Batas VehicleID kick: `VehicleID > 2000` pada 200/211 → kick pengirim
/// (TERAMATI). `== 2000` lolos handler tetapi ditolak store.
pub const VEHICLE_ID_KICK_LIMIT: u16 = 2000;

// ---------------------------------------------------------------------------
// Validator + helper kompresi (worker3 §2.4, §3)
// ---------------------------------------------------------------------------

/// Validator posisi TERAMATI: finite, `|x|,|y| < 20000`,
/// `-1000 < z < 200000` (ketat).
pub fn position_in_range(v: [f32; 3]) -> bool {
    v.iter().all(|c| c.is_finite())
        && v[0] > -20000.0
        && v[0] < 20000.0
        && v[1] > -20000.0
        && v[1] < 20000.0
        && v[2] > -1000.0
        && v[2] < 200000.0
}

/// Validator velocity TERAMATI: **per komponen** `-100 < c < 100`
/// (ketat). Koreksi §7: BUKAN norma `dot(v,v) <= 10000` open.mp —
/// `(60,60,60)` lolos, `(100,0,0)` ditolak.
pub fn velocity_in_range(v: [f32; 3]) -> bool {
    v.iter().all(|c| c.is_finite() && *c > -100.0 && *c < 100.0)
}

fn read_finite_vec3(bs: &mut BitStream) -> Option<[f32; 3]> {
    let v = bs.read_vec3()?;
    if v.iter().all(|c| c.is_finite()) {
        Some(v)
    } else {
        None
    }
}

/// Baca posisi dengan validator posisi (200/207/210).
pub fn read_pos_vec3(bs: &mut BitStream) -> Option<[f32; 3]> {
    let v = bs.read_vec3()?;
    if position_in_range(v) {
        Some(v)
    } else {
        None
    }
}

/// Tulis posisi mentah 3×f32.
pub fn write_pos_vec3(bs: &mut BitStream, v: [f32; 3]) {
    bs.write_vec3(v);
}

/// Baca quat mentah 4×f32 urutan `w,x,y,z` — TERAMATI dua sisi:
/// server dari call site `WriteNormQuat` + konversi quat→matriks
/// `0x804bb30`; client samp.dll (Fase 6): `CQuaternion` memori =
/// `w,x,y,z` (matrix→quat `0x100b48b0`: out+0 = `sqrt(1+tr)/2`;
/// quat→matrix `0x100b4e40`: m00 = `1−2(y²+z²)`), dan penulis
/// sync client (onfoot `0x10004e00`, vehicle `0x10007200`,
/// trailer `0x10005240`) menyalin quat itu lurus ke struct wire
/// tanpa reorder. Koreksi §7: Rust lama membaca `x,y,z,w`.
pub fn read_gta_quat(bs: &mut BitStream) -> Option<[f32; 4]> {
    let q = [
        bs.read_f32()?,
        bs.read_f32()?,
        bs.read_f32()?,
        bs.read_f32()?,
    ];
    if q.iter().all(|c| c.is_finite()) {
        Some(q)
    } else {
        None
    }
}

/// `WriteNormQuat` TERAMATI (`0x80ce880`): 4 bit tanda `w,x,y,z`
/// (1 bila `< 0`), lalu `|x|,|y|,|z|` u16 `trunc(65535*|c|)` dengan
/// **low-16 wrap** ala `fistpl`+`mov %ax` (koreksi §7: bukan saturasi).
/// Komponen non-finite ditulis 0 (deviasi aman; input valid selalu finite).
pub fn write_gta_quat(bs: &mut BitStream, q: [f32; 4]) {
    let [w, x, y, z] = q;
    bs.write_bool(w < 0.0);
    bs.write_bool(x < 0.0);
    bs.write_bool(y < 0.0);
    bs.write_bool(z < 0.0);
    for c in [x, y, z] {
        bs.write_u16(norm_quat_component(c));
    }
}

/// `trunc(65535*|c|)` low-16 (wrap modulo 65536), non-finite → 0.
pub fn norm_quat_component(c: f32) -> u16 {
    if !c.is_finite() {
        return 0;
    }
    ((c.abs() * 65535.0).trunc() as i64 & 0xFFFF) as u16
}

/// Baca velocity dengan validator per komponen (200/207/210).
pub fn read_vel_vec3(bs: &mut BitStream) -> Option<[f32; 3]> {
    let v = bs.read_vec3()?;
    if velocity_in_range(v) {
        Some(v)
    } else {
        None
    }
}

/// `WriteCompressed<float>` TERAMATI: clamp `[-1,1]`, u16
/// `trunc((c+1)*32767.5)`.
fn write_compressed_float(bs: &mut BitStream, v: f32) {
    let clamped = if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    bs.write_u16(((clamped + 1.0) * 32767.5) as u16);
}

/// `WriteCompressedVEC3` TERAMATI (`0x80cea50`): magnitude f32 mentah;
/// bila `magnitude > 1e-5`, tiga komponen ternormalisasi terkompresi.
pub fn write_vel_vec3(bs: &mut BitStream, v: [f32; 3]) {
    let magnitude = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
    bs.write_f32(if magnitude.is_finite() {
        magnitude
    } else {
        0.0
    });
    if magnitude > 0.00001 {
        let inv = 1.0 / magnitude;
        write_compressed_float(bs, v[0] * inv);
        write_compressed_float(bs, v[1] * inv);
        write_compressed_float(bs, v[2] * inv);
    }
}

/// Baca health/armour read-side: dua u8 mentah (TERAMATI).
pub fn read_compressed_percent_pair(bs: &mut BitStream) -> Option<(f32, f32)> {
    let health = bs.read_u8()?;
    let armour = bs.read_u8()?;
    Some((f32::from(health), f32::from(armour)))
}

/// Nibble health/armour write-side TERAMATI (sender `0x80c9db0`):
/// `b==0 → 0`, `b>99 → 0xF`, selain itu `floor(b/7)`.
///
/// KONFLIK dicatat: open.mp memakai `ceildiv(b,7)`; Fase 4a membuktikan
/// SA-MP asli memakai `floor(b/7)` — **4a menang** (koreksi §7).
pub fn health_nibble_from_byte(b: u8) -> u8 {
    if b == 0 {
        0
    } else if b > 99 {
        0x0F
    } else {
        b / 7
    }
}

/// Byte mentah dari nilai health/armour float: `trunc` clamp 0..=255
/// (state pemain menyimpan `(float)byte`; nilai di luar 0..=255 tidak
/// pernah muncul dari read, clamp hanya pengaman Rust).
pub fn health_byte_from_value(v: f32) -> u8 {
    if !v.is_finite() {
        0
    } else {
        v.trunc().clamp(0.0, 255.0) as u8
    }
}

/// Tulis health/armour write-side: satu byte, nibble tinggi health,
/// nibble rendah armour (TERAMATI).
pub fn write_compressed_percent_pair(bs: &mut BitStream, health: f32, armour: f32) {
    let byte = (health_nibble_from_byte(health_byte_from_value(health)) << 4)
        | health_nibble_from_byte(health_byte_from_value(armour));
    bs.write_u8(byte);
}

/// Baca VEC4 mentah 4×f32 (quat trailer; semantik urutan komponen
/// BELUM dari server saja — di-relay mentah).
pub fn read_vec4(bs: &mut BitStream) -> Option<[f32; 4]> {
    let v = [
        bs.read_f32()?,
        bs.read_f32()?,
        bs.read_f32()?,
        bs.read_f32()?,
    ];
    if v.iter().all(|c| c.is_finite()) {
        Some(v)
    } else {
        None
    }
}

/// Tulis VEC4 mentah 4×f32.
pub fn write_vec4(bs: &mut BitStream, v: [f32; 4]) {
    for c in v {
        bs.write_f32(c);
    }
}

/// Health kendaraan write: u16 `trunc(health)` **low-16 wrap**
/// (TERAMATI `fistpl`+`mov %ax`); non-finite → 0.
pub fn vehicle_health_u16(health: f32) -> u16 {
    if !health.is_finite() {
        0
    } else {
        (health.trunc() as i64 & 0xFFFF) as u16
    }
}

/// Koordinat marker i16 ala `fistps` trunc TERAMATI: di luar rentang
/// i16 (atau NaN) → indefinite `0x8000` (-32768), BUKAN clamp 32767.
pub fn marker_coord(v: f32) -> i16 {
    let t = v.trunc();
    if !t.is_finite() || t > 32767.0 || t < -32768.0 {
        -32768
    } else {
        t as i16
    }
}

fn write_i16(bs: &mut BitStream, v: i16) {
    bs.write_u16(v as u16);
}

/// `keys32` TERAMATI: `Keys | additional` dengan pemetaan bit tinggi
/// byte weapon/additional: `0x40→0x10000`, `0x80→0x20000`,
/// `0xc0→0x40000`.
pub fn keys32_from(keys: u16, weapon_additional_byte: u8) -> u32 {
    let additional = match weapon_additional_byte & 0xC0 {
        0x40 => 0x0001_0000,
        0x80 => 0x0002_0000,
        0xC0 => 0x0004_0000,
        _ => 0,
    };
    u32::from(keys) | additional
}

/// Facing angle derajat `[0,360)` dari quat `[w,x,y,z]` — server
/// menghitung dari matriks quat (`0x804bb30`, atan2) lalu normalisasi;
/// rumus yaw ekuivalen dipakai di sini.
pub fn facing_angle_degrees(q: [f32; 4]) -> f32 {
    let [w, x, y, z] = q;
    let yaw = (2.0 * (w * z + x * y)).atan2(1.0 - 2.0 * (y * y + z * z));
    let deg = yaw.to_degrees();
    let normalized = deg.rem_euclid(360.0);
    if normalized.is_finite() {
        normalized
    } else {
        0.0
    }
}

/// Gate jarak relay TERAMATI (`0x80ac380`): `<150` selalu, `150..250`
/// divisor 1 (selalu), `>=250` divisor 2 (hanya `rand()%2==0`).
/// `rand_even` adalah hasil undian pemanggil untuk broadcast ini.
pub fn distance_gate_allows(distance: f32, rand_even: bool) -> bool {
    distance < 250.0 || rand_even
}

// ---------------------------------------------------------------------------
// Surfing (FootSync)
// ---------------------------------------------------------------------------

/// Klasifikasi surfing dari ID mentah. Write memakai ID mentah apa
/// adanya (TERAMATI); klasifikasi hanya untuk logika store/sanitize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurfingType {
    /// ID mentah 0 — tidak surfing.
    #[default]
    None,
    /// `1 <= id < 2000` — kendaraan.
    Vehicle,
    /// `2000 <= id < 2000+pool` — objek global.
    Object,
    /// Di luar rentang di atas (termasuk `0xffff` penanda invalid
    /// hasil sanitize store) — diteruskan mentah di write.
    Other,
}

/// Klasifikasi ID surfing mentah menurut ukuran pool objek versi server.
pub fn classify_surfing(raw_id: u16, object_pool: usize) -> SurfingType {
    let id = usize::from(raw_id);
    if id == 0 {
        SurfingType::None
    } else if id < VEHICLE_POOL_SIZE {
        SurfingType::Vehicle
    } else if id < VEHICLE_POOL_SIZE + object_pool {
        SurfingType::Object
    } else {
        SurfingType::Other
    }
}

/// Indeks objek global dari ID surfing mentah, bila berada di rentang
/// objek `2000..2000+pool`.
pub fn surfing_object_index(raw_id: u16, object_pool: usize) -> Option<u16> {
    let id = usize::from(raw_id);
    if (VEHICLE_POOL_SIZE..VEHICLE_POOL_SIZE + object_pool).contains(&id) {
        Some((id - VEHICLE_POOL_SIZE) as u16)
    } else {
        None
    }
}

/// Sanitize surfing ala store 207 TERAMATI: ID di rentang objek tetapi
/// objeknya tidak ada → ID menjadi `0xffff`, offset `(0,0,0)`.
/// `object_exists` menerima indeks objek 0-based (ID mentah − 2000).
pub fn sanitize_surfing(
    sync: &mut FootSync,
    object_pool: usize,
    object_exists: impl Fn(u16) -> bool,
) {
    if let Some(index) = surfing_object_index(sync.surfing_id, object_pool) {
        if !object_exists(index) {
            sync.surfing_id = 0xFFFF;
            sync.surfing_offset = [0.0, 0.0, 0.0];
        }
    }
    sync.surfing_type = classify_surfing(sync.surfing_id, object_pool);
}

// ---------------------------------------------------------------------------
// FootSync — packet 207 (read 68 byte)
// ---------------------------------------------------------------------------

/// On-foot sync (packet 207), layout read TERAMATI worker3 §4.8.
#[derive(Debug, Clone, PartialEq)]
pub struct FootSync {
    /// `LeftRight` u16.
    pub left_right: u16,
    /// `UpDown` u16.
    pub up_down: u16,
    /// `Keys` u16.
    pub keys: u16,
    /// `Position` (validator posisi).
    pub position: [f32; 3],
    /// `Rotation` quat `[w,x,y,z]`.
    pub rotation: [f32; 4],
    /// `(health, armour)` dari dua byte mentah.
    pub health_armour: (f32, f32),
    /// Byte weapon (bit 0–5) + additional key (bit 6–7).
    pub weapon_additional_key: u8,
    /// `SpecialAction` u8.
    pub special_action: u8,
    /// `Velocity` (validator per komponen).
    pub velocity: [f32; 3],
    /// `SurfingOffset` 3×f32 (selalu ada di struct read).
    pub surfing_offset: [f32; 3],
    /// `SurfingID` **mentah** (koreksi §7: bukan ternormalisasi).
    pub surfing_id: u16,
    /// Klasifikasi turunan dari `surfing_id` (pool 037 saat decode;
    /// store memperbaruinya lewat [`sanitize_surfing`]).
    pub surfing_type: SurfingType,
    /// `AnimationID` u16.
    pub animation_id: u16,
    /// `AnimationFlags` u16.
    pub animation_flags: u16,
}

impl FootSync {
    /// Weapon = bit 0–5 byte weapon/additional.
    pub fn weapon(&self) -> u8 {
        self.weapon_additional_key & 0x3F
    }

    /// Additional key = bit 6–7 (`0x00/0x40/0x80/0xc0`).
    pub fn additional_key(&self) -> u8 {
        self.weapon_additional_key & 0xC0
    }

    /// Keys 32-bit sesudah pemetaan additional key.
    pub fn keys32(&self) -> u32 {
        keys32_from(self.keys, self.weapon_additional_key)
    }

    /// Animasi gabungan `AnimationID | AnimationFlags<<16` — write
    /// mengirim animasi iff nilai ini `!= 0` (koreksi §7: animasi
    /// flags-saja tetap terkirim).
    pub fn animation_combined(&self) -> u32 {
        u32::from(self.animation_id) | (u32::from(self.animation_flags) << 16)
    }

    /// Decode bulk read 68 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let left_right = bs.read_u16()?;
        let up_down = bs.read_u16()?;
        let keys = bs.read_u16()?;
        let position = read_pos_vec3(bs)?;
        let rotation = read_gta_quat(bs)?;
        let health_armour = read_compressed_percent_pair(bs)?;
        let weapon_additional_key = bs.read_u8()?;
        let special_action = bs.read_u8()?;
        let velocity = read_vel_vec3(bs)?;
        let surfing_offset = read_finite_vec3(bs)?;
        let surfing_id = bs.read_u16()?;
        let animation_id = bs.read_u16()?;
        let animation_flags = bs.read_u16()?;
        Some(Self {
            left_right,
            up_down,
            keys,
            position,
            rotation,
            health_armour,
            weapon_additional_key,
            special_action,
            velocity,
            surfing_offset,
            surfing_id,
            surfing_type: classify_surfing(surfing_id, OBJECT_POOL_SIZE),
            animation_id,
            animation_flags,
        })
    }

    /// Tulis bulk read-format 68 byte (membangun paket client di test;
    /// bukan format relay).
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u16(self.left_right);
        bs.write_u16(self.up_down);
        bs.write_u16(self.keys);
        bs.write_vec3(self.position);
        write_vec4(bs, self.rotation);
        bs.write_u8(health_byte_from_value(self.health_armour.0));
        bs.write_u8(health_byte_from_value(self.health_armour.1));
        bs.write_u8(self.weapon_additional_key);
        bs.write_u8(self.special_action);
        bs.write_vec3(self.velocity);
        bs.write_vec3(self.surfing_offset);
        bs.write_u16(self.surfing_id);
        bs.write_u16(self.animation_id);
        bs.write_u16(self.animation_flags);
    }

    /// Encode relay 207 TERAMATI (worker3 §5.2): header `207+PlayerID`,
    /// LR/UD bit+kondisional (bit 1 iff `(i16)value != 0`), Keys,
    /// Position mentah, NormQuat, nibble, weapon `&0x3f`, SpecialAction,
    /// compressed VEC3, surfing iff ID mentah `!=0` (u16 mentah +
    /// offset), animasi iff gabungan `!=0` (u32 gabungan).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_FOOT_SYNC);
        bs.write_u16(sender_id);
        write_lr_ud(bs, self.left_right);
        write_lr_ud(bs, self.up_down);
        bs.write_u16(self.keys);
        bs.write_vec3(self.position);
        write_gta_quat(bs, self.rotation);
        write_compressed_percent_pair(bs, self.health_armour.0, self.health_armour.1);
        bs.write_u8(self.weapon_additional_key & 0x3F);
        bs.write_u8(self.special_action);
        write_vel_vec3(bs, self.velocity);
        bs.write_bool(self.surfing_id != 0);
        if self.surfing_id != 0 {
            bs.write_u16(self.surfing_id);
            bs.write_vec3(self.surfing_offset);
        }
        let animation = self.animation_combined();
        bs.write_bool(animation != 0);
        if animation != 0 {
            bs.write_u32(animation);
        }
    }
}

/// LR/UD write 207: 1 bit; bit 1 + u16 iff `(i16)value != 0` — untuk
/// u16, `(i16)v != 0` ekuivalen `v != 0`.
fn write_lr_ud(bs: &mut BitStream, value: u16) {
    bs.write_bool(value != 0);
    if value != 0 {
        bs.write_u16(value);
    }
}

// ---------------------------------------------------------------------------
// VehicleSync — packet 200 (read 63 byte)
// ---------------------------------------------------------------------------

/// Vehicle/driver sync (packet 200), layout read TERAMATI worker3 §4.1.
#[derive(Debug, Clone, PartialEq)]
pub struct VehicleSync {
    /// `VehicleID` u16 (`>2000` → kick di handler game).
    pub vehicle_id: u16,
    /// `LeftRight` u16.
    pub left_right: u16,
    /// `UpDown` u16.
    pub up_down: u16,
    /// `Keys` u16.
    pub keys: u16,
    /// `Rotation` quat `[w,x,y,z]`.
    pub rotation: [f32; 4],
    /// `Position` (validator posisi).
    pub position: [f32; 3],
    /// `Velocity` (validator per komponen).
    pub velocity: [f32; 3],
    /// Health kendaraan f32.
    pub health: f32,
    /// `(health, armour)` pemain dari dua byte mentah.
    pub player_health_armour: (f32, f32),
    /// Byte additional key (bit 6–7) + weapon (bit 0–5).
    pub additional_key_weapon: u8,
    /// `Siren` u8 (write: 1 bit `!=0`).
    pub siren: u8,
    /// `LandingGear` u8 (write: 1 bit `!=0`).
    pub landing_gear: u8,
    /// `TrailerID` u16 — `0` berarti tidak ada trailer (koreksi §7:
    /// bukan sentinel `0xFFFF`; `0xFFFF` berarti ada trailer ID 65535).
    pub trailer_id: u16,
    /// `HydraThrustAngle` u32 mentah (union train speed).
    pub hydra_thrust_angle: u32,
}

impl VehicleSync {
    /// Ada trailer iff `trailer_id != 0` (TERAMATI).
    pub fn has_trailer(&self) -> bool {
        self.trailer_id != 0
    }

    /// Weapon = bit 0–5.
    pub fn weapon(&self) -> u8 {
        self.additional_key_weapon & 0x3F
    }

    /// Keys 32-bit sesudah pemetaan additional key.
    pub fn keys32(&self) -> u32 {
        keys32_from(self.keys, self.additional_key_weapon)
    }

    /// Decode bulk read 63 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let vehicle_id = bs.read_u16()?;
        let left_right = bs.read_u16()?;
        let up_down = bs.read_u16()?;
        let keys = bs.read_u16()?;
        let rotation = read_gta_quat(bs)?;
        let position = read_pos_vec3(bs)?;
        let velocity = read_vel_vec3(bs)?;
        let health = bs.read_f32()?;
        if !health.is_finite() {
            return None;
        }
        let player_health_armour = read_compressed_percent_pair(bs)?;
        let additional_key_weapon = bs.read_u8()?;
        let siren = bs.read_u8()?;
        let landing_gear = bs.read_u8()?;
        let trailer_id = bs.read_u16()?;
        let hydra_thrust_angle = bs.read_u32()?;
        Some(Self {
            vehicle_id,
            left_right,
            up_down,
            keys,
            rotation,
            position,
            velocity,
            health,
            player_health_armour,
            additional_key_weapon,
            siren,
            landing_gear,
            trailer_id,
            hydra_thrust_angle,
        })
    }

    /// Tulis bulk read-format 63 byte (paket client untuk test).
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u16(self.vehicle_id);
        bs.write_u16(self.left_right);
        bs.write_u16(self.up_down);
        bs.write_u16(self.keys);
        write_vec4(bs, self.rotation);
        bs.write_vec3(self.position);
        bs.write_vec3(self.velocity);
        bs.write_f32(self.health);
        bs.write_u8(health_byte_from_value(self.player_health_armour.0));
        bs.write_u8(health_byte_from_value(self.player_health_armour.1));
        bs.write_u8(self.additional_key_weapon);
        bs.write_u8(self.siren);
        bs.write_u8(self.landing_gear);
        bs.write_u16(self.trailer_id);
        bs.write_u32(self.hydra_thrust_angle);
    }

    /// Encode relay 200 TERAMATI (worker3 §5.3): header `200+PlayerID`,
    /// VehicleID, LR/UD/Keys polos, NormQuat, Position, compressed
    /// VEC3, health u16 low-16, nibble, weapon `&0x3f`, bit Siren, bit
    /// LandingGear, bit Hydra (`!=0` + u32), bit Trailer (`!=0` + u16).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_VEHICLE_SYNC);
        bs.write_u16(sender_id);
        bs.write_u16(self.vehicle_id);
        bs.write_u16(self.left_right);
        bs.write_u16(self.up_down);
        bs.write_u16(self.keys);
        write_gta_quat(bs, self.rotation);
        bs.write_vec3(self.position);
        write_vel_vec3(bs, self.velocity);
        bs.write_u16(vehicle_health_u16(self.health));
        write_compressed_percent_pair(bs, self.player_health_armour.0, self.player_health_armour.1);
        bs.write_u8(self.additional_key_weapon & 0x3F);
        bs.write_bool(self.siren != 0);
        bs.write_bool(self.landing_gear != 0);
        bs.write_bool(self.hydra_thrust_angle != 0);
        if self.hydra_thrust_angle != 0 {
            bs.write_u32(self.hydra_thrust_angle);
        }
        bs.write_bool(self.trailer_id != 0);
        if self.trailer_id != 0 {
            bs.write_u16(self.trailer_id);
        }
    }
}

// ---------------------------------------------------------------------------
// PassengerSync — packet 211 (read 24 byte)
// ---------------------------------------------------------------------------

/// Passenger sync (packet 211), layout read TERAMATI worker3 §4.12.
/// Posisi TIDAK divalidasi (koreksi §7); posisi pemain server diambil
/// dari kendaraan.
#[derive(Debug, Clone, PartialEq)]
pub struct PassengerSync {
    /// `VehicleID` u16 (`>2000` → kick quirk `pid & 0xff` di game).
    pub vehicle_id: u16,
    /// `DriveBySeatAdditionalKeyWeapon` u16: bit 0–5 SeatID,
    /// bit 6 drive-by, bit 7 cuffed, bit 8–13 WeaponID,
    /// bit 14–15 AdditionalKey — semua TERAMATI Fase 6 dari
    /// penulis passenger client `0x10005400`: seat dari
    /// `GetSeat` (`0x100abe20`, indeks array penumpang
    /// kendaraan), bit 6 dari flag drive-by pemain
    /// (`player+0x1cf`, diset tombol aim + `StartDriveBy`
    /// `0x100acbb0`), bit 7 dari objek borgol ped
    /// (`ped+0x2de != 0`, diset special action 24 =
    /// SPECIAL_ACTION_CUFFED), weapon dari `0x100ab870`,
    /// additional dari kode tombol pad `0x100ab810`
    /// (prioritas kata pad +0x16→1, +0x14→2, +0x12→3;
    /// nama tombol GTA persisnya BELUM dipetakan).
    pub drive_by_seat_additional_key_weapon: u16,
    /// `(health, armour)` dari dua byte mentah.
    pub health_armour: (f32, f32),
    /// `LeftRight` u16.
    pub left_right: u16,
    /// `UpDown` u16.
    pub up_down: u16,
    /// `Keys` u16.
    pub keys: u16,
    /// `Position` 3×f32 tanpa validator range (finite saja).
    pub position: [f32; 3],
}

impl PassengerSync {
    /// SeatID = bit 0–5 (TERAMATI diekstrak store).
    pub fn seat_id(&self) -> u8 {
        (self.drive_by_seat_additional_key_weapon & 0x3F) as u8
    }

    /// Drive-by aktif = bit 6 (TERAMATI Fase 6: flag
    /// `player+0x1cf` client, diset saat penumpang membidik
    /// dengan senjata drive-by).
    pub fn drive_by(&self) -> bool {
        self.drive_by_seat_additional_key_weapon & 0x40 != 0
    }

    /// Cuffed = bit 7 (TERAMATI Fase 6: ped memegang objek
    /// borgol, diset special action 24 SPECIAL_ACTION_CUFFED).
    pub fn cuffed(&self) -> bool {
        self.drive_by_seat_additional_key_weapon & 0x80 != 0
    }

    /// WeaponID = bit 8–13 (TERAMATI).
    pub fn weapon(&self) -> u8 {
        ((self.drive_by_seat_additional_key_weapon >> 8) & 0x3F) as u8
    }

    /// Additional key = bit 14–15 sebagai byte `0x00/0x40/0x80/0xc0`.
    pub fn additional_key(&self) -> u8 {
        (self.drive_by_seat_additional_key_weapon >> 8) as u8 & 0xC0
    }

    /// Keys 32-bit sesudah pemetaan additional key.
    pub fn keys32(&self) -> u32 {
        keys32_from(self.keys, self.additional_key())
    }

    /// Decode bulk read 24 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let vehicle_id = bs.read_u16()?;
        let drive_by_seat_additional_key_weapon = bs.read_u16()?;
        let health_armour = read_compressed_percent_pair(bs)?;
        let left_right = bs.read_u16()?;
        let up_down = bs.read_u16()?;
        let keys = bs.read_u16()?;
        let position = read_finite_vec3(bs)?;
        Some(Self {
            vehicle_id,
            drive_by_seat_additional_key_weapon,
            health_armour,
            left_right,
            up_down,
            keys,
            position,
        })
    }

    /// Tulis bulk 24 byte (relay 211 = header + bulk ini, TERAMATI).
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u16(self.vehicle_id);
        bs.write_u16(self.drive_by_seat_additional_key_weapon);
        bs.write_u8(health_byte_from_value(self.health_armour.0));
        bs.write_u8(health_byte_from_value(self.health_armour.1));
        bs.write_u16(self.left_right);
        bs.write_u16(self.up_down);
        bs.write_u16(self.keys);
        bs.write_vec3(self.position);
    }

    /// Encode relay 211: `211 + PlayerID + bulk 24` (TERAMATI §5.4).
    /// Quirk kamera (weapon 43 → Keys `&= 0xfb` selama kirim) diterapkan
    /// pemanggil pada salinan struct sebelum encode.
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_PASSENGER_SYNC);
        bs.write_u16(sender_id);
        self.write_bulk(bs);
    }
}

// ---------------------------------------------------------------------------
// AimSync — packet 203 (read 31 byte)
// ---------------------------------------------------------------------------

/// Aim sync (packet 203), layout read TERAMATI worker3 §4.4. Store
/// selalu menerima (koreksi §7); gate relay terpisah di
/// [`AimSync::relay_allowed`].
#[derive(Debug, Clone, PartialEq)]
pub struct AimSync {
    /// `CamMode` u8.
    pub cam_mode: u8,
    /// `CamFrontVector` 3×f32.
    pub cam_front_vector: [f32; 3],
    /// `CamPos` 3×f32.
    pub cam_pos: [f32; 3],
    /// `AimZ` f32.
    pub aim_z: f32,
    /// `ZoomWepState` u8.
    pub zoom_wep_state: u8,
    /// `AspectRatio` u8.
    pub aspect_ratio: u8,
}

impl AimSync {
    /// CamZoom = bit tinggi `ZoomWepState` (semantik open.mp, INFERENSI).
    pub fn cam_zoom(&self) -> u8 {
        self.zoom_wep_state >> 2
    }

    /// WeaponState = 2 bit rendah `ZoomWepState` (INFERENSI).
    pub fn weapon_state(&self) -> u8 {
        self.zoom_wep_state & 0x03
    }

    /// Gate dirty relay TERAMATI: `0 < |CamFront|² < 1.5` dan CamPos
    /// lolos validator posisi.
    pub fn relay_allowed(&self) -> bool {
        let f = self.cam_front_vector;
        let len2 = f[0] * f[0] + f[1] * f[1] + f[2] * f[2];
        len2 > 0.0 && len2 < 1.5 && position_in_range(self.cam_pos)
    }

    /// Decode bulk read 31 byte (finite saja; store-always).
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let cam_mode = bs.read_u8()?;
        let cam_front_vector = read_finite_vec3(bs)?;
        let cam_pos = read_finite_vec3(bs)?;
        let aim_z = bs.read_f32()?;
        if !aim_z.is_finite() {
            return None;
        }
        let zoom_wep_state = bs.read_u8()?;
        let aspect_ratio = bs.read_u8()?;
        Some(Self {
            cam_mode,
            cam_front_vector,
            cam_pos,
            aim_z,
            zoom_wep_state,
            aspect_ratio,
        })
    }

    /// Tulis bulk 31 byte.
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u8(self.cam_mode);
        bs.write_vec3(self.cam_front_vector);
        bs.write_vec3(self.cam_pos);
        bs.write_f32(self.aim_z);
        bs.write_u8(self.zoom_wep_state);
        bs.write_u8(self.aspect_ratio);
    }

    /// Encode relay 203: `203 + PlayerID + bulk 31` (TERAMATI §5.4).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_AIM_SYNC);
        bs.write_u16(sender_id);
        self.write_bulk(bs);
    }
}

// ---------------------------------------------------------------------------
// BulletSync — packet 206 (read 40 byte)
// ---------------------------------------------------------------------------

/// Bullet sync (packet 206), layout read TERAMATI worker3 §4.7.
///
/// Kontrak store (Fase 7 W7-5b): handler binary `0x80ad130`
/// menyalin struct ini ke slot pemain (`player+0x2c8f`)
/// **sebelum** callback `OnPlayerWeaponShot` dan gate relay —
/// pemanggil wajib `PlayerSlot::store_bullet_sync` sebelum
/// gate callback (sumber `GetPlayerLastShotVectors`).
/// Deviasi decode yang diketahui: binary membaca 40 byte
/// mentah tanpa validasi finite; decode Rust menolak vektor
/// non-finite (`read_finite_vec3`), jadi bullet NaN/Inf tidak
/// pernah mencapai store/callback (BELUM disamakan).
#[derive(Debug, Clone, PartialEq)]
pub struct BulletSync {
    /// `HitType` u8 (0 none, 1 player, 2 vehicle, 3 object, 4 player-object).
    pub hit_type: u8,
    /// `HitID` u16.
    pub hit_id: u16,
    /// `Origin` 3×f32.
    pub origin: [f32; 3],
    /// `HitPos` 3×f32.
    pub hit_pos: [f32; 3],
    /// `Offset` 3×f32.
    pub offset: [f32; 3],
    /// `WeaponID` u8.
    pub weapon_id: u8,
}

impl BulletSync {
    /// Decode bulk read 40 byte mentah (handler asli
    /// 0x80ad130 menyalin apa adanya termasuk NaN/Inf ke
    /// store+callback; gate relay [`bullet_passes_gate`]
    /// yang menahan offset non-finite).
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let hit_type = bs.read_u8()?;
        let hit_id = bs.read_u16()?;
        let origin = bs.read_vec3()?;
        let hit_pos = bs.read_vec3()?;
        let offset = bs.read_vec3()?;
        let weapon_id = bs.read_u8()?;
        Some(Self {
            hit_type,
            hit_id,
            origin,
            hit_pos,
            offset,
            weapon_id,
        })
    }

    /// Tulis bulk 40 byte.
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u8(self.hit_type);
        bs.write_u16(self.hit_id);
        bs.write_vec3(self.origin);
        bs.write_vec3(self.hit_pos);
        bs.write_vec3(self.offset);
        bs.write_u8(self.weapon_id);
    }

    /// Encode relay 206: `206 + PlayerID + bulk 40` (TERAMATI §5.4).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_BULLET_SYNC);
        bs.write_u16(sender_id);
        self.write_bulk(bs);
    }
}

/// Konteks gate bullet dari state dunia (diisi game layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BulletGateContext {
    /// ID penembak.
    pub shooter_id: u16,
    /// Target pemain (HitType 1) aktif/terhubung.
    pub target_player_active: bool,
    /// Target pemain ter-stream-in untuk penembak.
    pub target_player_streamed: bool,
    /// Kendaraan target (HitType 2) ada.
    pub target_vehicle_exists: bool,
    /// Kendaraan target ter-stream untuk penembak.
    pub target_vehicle_streamed: bool,
}

fn offset_within(offset: [f32; 3], bound: f32) -> bool {
    offset.iter().all(|c| c.is_finite() && c.abs() <= bound)
}

/// Bullet gate TERAMATI (`0x80cdee0`, worker3 §4.7 langkah 4):
/// weapon `22..=34` atau `38`; HitType 1 target bukan diri + aktif +
/// ter-stream; HitType 2 kendaraan ada + ter-stream; offset inklusif
/// ±20000 untuk HitType 0, ±1000 untuk lainnya.
pub fn bullet_passes_gate(bullet: &BulletSync, ctx: &BulletGateContext) -> bool {
    if !((22..=34).contains(&bullet.weapon_id) || bullet.weapon_id == 38) {
        return false;
    }
    match bullet.hit_type {
        1 => {
            bullet.hit_id != ctx.shooter_id
                && ctx.target_player_active
                && ctx.target_player_streamed
                && offset_within(bullet.offset, 1000.0)
        }
        2 => {
            ctx.target_vehicle_exists
                && ctx.target_vehicle_streamed
                && offset_within(bullet.offset, 1000.0)
        }
        0 => offset_within(bullet.offset, 20000.0),
        _ => offset_within(bullet.offset, 1000.0),
    }
}

/// Mutasi HitType 3→4 TERAMATI: bila HitID `< pool` dan objek global
/// tidak ada tetapi player-object penembak ada → 4; selain itu tetap.
/// Indeks objek 0-based (HitID apa adanya).
pub fn resolve_bullet_hit_type(
    hit_type: u8,
    hit_id: u16,
    object_pool: usize,
    global_object_exists: impl Fn(u16) -> bool,
    player_object_exists: impl Fn(u16) -> bool,
) -> u8 {
    if hit_type == 3 && usize::from(hit_id) < object_pool {
        if global_object_exists(hit_id) {
            3
        } else if player_object_exists(hit_id) {
            4
        } else {
            3
        }
    } else {
        hit_type
    }
}

// ---------------------------------------------------------------------------
// StatsSync — packet 205 (8 byte, tidak di-relay)
// ---------------------------------------------------------------------------

/// Stats sync (packet 205): Money i32 + DrunkLevel i32 (TERAMATI §4.6).
/// Handler MENIMPA money/drunk server dari client (setia ke asli).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatsSync {
    /// Money i32 — menimpa `pool+0x1f4c[sender]`.
    pub money: i32,
    /// DrunkLevel i32 — menimpa `pool+0x2eec[sender]`.
    pub drunk_level: i32,
}

impl StatsSync {
    /// Decode 8 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        Some(Self {
            money: bs.read_i32()?,
            drunk_level: bs.read_i32()?,
        })
    }

    /// Cermin bulk 8 byte. BUKAN relay — server tidak pernah mengirim
    /// 205; fungsi ini hanya untuk test/simetri codec.
    pub fn encode_write(&self, bs: &mut BitStream, _sender_id: u16) {
        bs.write_u8(PACKET_STATS_SYNC);
        bs.write_i32(self.money);
        bs.write_i32(self.drunk_level);
    }
}

// ---------------------------------------------------------------------------
// WeaponsUpdate — packet 204 (tidak di-relay)
// ---------------------------------------------------------------------------

/// Weapons update (packet 204), format TERAMATI worker3 §4.5.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WeaponsUpdate {
    /// `TargetPlayer` u16.
    pub target_player: u16,
    /// `TargetActor` u16.
    pub target_actor: u16,
    /// Entri `(slot, weapon_id, ammo)` hanya untuk `slot < 13`
    /// (slot ≥13 dilewati diam-diam, loop lanjut).
    pub slots: Vec<(u8, u8, u16)>,
}

impl WeaponsUpdate {
    /// Jumlah iterasi entri TERAMATI: `count = len>3 ? (len-3)>>2 : 0`
    /// dengan `len` panjang paket termasuk byte ID; counter char
    /// membuat iterasi efektif `count & 0xff` (count 256 → 0).
    pub fn entry_iterations(packet_len: usize) -> usize {
        let count = if packet_len > 3 {
            (packet_len - 3) >> 2
        } else {
            0
        };
        count & 0xFF
    }

    /// Decode: TargetPlayer, TargetActor, lalu entri sebanyak
    /// [`WeaponsUpdate::entry_iterations`]. Entri terpotong menghentikan
    /// loop (deviasi malformed; asli membaca sampah stack).
    pub fn decode_read(bs: &mut BitStream, packet_len: usize) -> Option<Self> {
        let target_player = bs.read_u16()?;
        let target_actor = bs.read_u16()?;
        let mut slots = Vec::new();
        for _ in 0..Self::entry_iterations(packet_len) {
            let Some(slot) = bs.read_u8() else { break };
            let Some(weapon_id) = bs.read_u8() else { break };
            let Some(ammo) = bs.read_u16() else { break };
            if usize::from(slot) < MAX_WEAPON_SLOTS {
                slots.push((slot, weapon_id, ammo));
            }
        }
        Some(Self {
            target_player,
            target_actor,
            slots,
        })
    }

    /// Cermin bulk. BUKAN relay — 204 tidak pernah di-relay server.
    pub fn encode_write(&self, bs: &mut BitStream, _sender_id: u16) {
        bs.write_u8(PACKET_WEAPONS_UPDATE);
        bs.write_u16(self.target_player);
        bs.write_u16(self.target_actor);
        for (slot, weapon_id, ammo) in &self.slots {
            bs.write_u8(*slot);
            bs.write_u8(*weapon_id);
            bs.write_u16(*ammo);
        }
    }
}

// ---------------------------------------------------------------------------
// UnoccupiedSync — packet 209 (read 67 byte)
// ---------------------------------------------------------------------------

/// Unoccupied vehicle sync (packet 209), layout TERAMATI worker3 §4.10.
/// Tanpa validator posisi/velocity (koreksi §7).
#[derive(Debug, Clone, PartialEq)]
pub struct UnoccupiedSync {
    /// `VehicleID` u16.
    pub vehicle_id: u16,
    /// `SeatID` u8.
    pub seat_id: u8,
    /// `Roll` 3×f32.
    pub roll: [f32; 3],
    /// `Rotation` 3×f32.
    pub rotation: [f32; 3],
    /// `Position` 3×f32.
    pub position: [f32; 3],
    /// `Velocity` 3×f32.
    pub velocity: [f32; 3],
    /// `AngularVelocity` 3×f32.
    pub angular_velocity: [f32; 3],
    /// Health kendaraan f32.
    pub health: f32,
}

impl UnoccupiedSync {
    /// Decode bulk read 67 byte (finite saja).
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let vehicle_id = bs.read_u16()?;
        let seat_id = bs.read_u8()?;
        let roll = read_finite_vec3(bs)?;
        let rotation = read_finite_vec3(bs)?;
        let position = read_finite_vec3(bs)?;
        let velocity = read_finite_vec3(bs)?;
        let angular_velocity = read_finite_vec3(bs)?;
        let health = bs.read_f32()?;
        if !health.is_finite() {
            return None;
        }
        Some(Self {
            vehicle_id,
            seat_id,
            roll,
            rotation,
            position,
            velocity,
            angular_velocity,
            health,
        })
    }

    /// Tulis bulk 67 byte.
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u16(self.vehicle_id);
        bs.write_u8(self.seat_id);
        bs.write_vec3(self.roll);
        bs.write_vec3(self.rotation);
        bs.write_vec3(self.position);
        bs.write_vec3(self.velocity);
        bs.write_vec3(self.angular_velocity);
        bs.write_f32(self.health);
    }

    /// Encode relay 209: `209 + PlayerID + bulk 67` (TERAMATI §5.4;
    /// penerima = pen-stream kendaraan, bukan pemain).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_UNOCCUPIED_SYNC);
        bs.write_u16(sender_id);
        self.write_bulk(bs);
    }
}

// ---------------------------------------------------------------------------
// TrailerSync — packet 210 (read 54 byte)
// ---------------------------------------------------------------------------

/// Trailer sync (packet 210), layout TERAMATI worker3 §4.11.
#[derive(Debug, Clone, PartialEq)]
pub struct TrailerSync {
    /// `VehicleID` trailer u16.
    pub vehicle_id: u16,
    /// `Position` (validator posisi).
    pub position: [f32; 3],
    /// Quat 4×f32 mentah urutan `w,x,y,z` (TERAMATI Fase 6:
    /// penulis trailer client `0x10005240` menyalin komponen
    /// CQuaternion w,x,y,z ke offset +14/+18/+22/+26 struct;
    /// di-relay mentah).
    pub quat: [f32; 4],
    /// `Velocity` (validator per komponen).
    pub velocity: [f32; 3],
    /// `TurnVelocity` 3×f32.
    pub turn_velocity: [f32; 3],
}

impl TrailerSync {
    /// Decode bulk read 54 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let vehicle_id = bs.read_u16()?;
        let position = read_pos_vec3(bs)?;
        let quat = read_vec4(bs)?;
        let velocity = read_vel_vec3(bs)?;
        let turn_velocity = read_finite_vec3(bs)?;
        Some(Self {
            vehicle_id,
            position,
            quat,
            velocity,
            turn_velocity,
        })
    }

    /// Tulis bulk 54 byte.
    pub fn write_bulk(&self, bs: &mut BitStream) {
        bs.write_u16(self.vehicle_id);
        bs.write_vec3(self.position);
        write_vec4(bs, self.quat);
        bs.write_vec3(self.velocity);
        bs.write_vec3(self.turn_velocity);
    }

    /// Encode relay 210: `210 + PlayerID + bulk 54` (TERAMATI §5.4).
    pub fn encode_write(&self, bs: &mut BitStream, sender_id: u16) {
        bs.write_u8(PACKET_TRAILER_SYNC);
        bs.write_u16(sender_id);
        self.write_bulk(bs);
    }
}

// ---------------------------------------------------------------------------
// SpectatorSync — packet 212 (read 18 byte, tidak di-relay)
// ---------------------------------------------------------------------------

/// Spectator sync (packet 212), layout TERAMATI worker3 §4.13. Tanpa
/// validator posisi; tidak ada sender 212.
#[derive(Debug, Clone, PartialEq)]
pub struct SpectatorSync {
    /// `LeftRight` u16.
    pub left_right: u16,
    /// `UpDown` u16.
    pub up_down: u16,
    /// `Keys` u16.
    pub keys: u16,
    /// `Position` 3×f32 (finite saja).
    pub position: [f32; 3],
}

impl SpectatorSync {
    /// Decode bulk read 18 byte.
    pub fn decode_read(bs: &mut BitStream) -> Option<Self> {
        let left_right = bs.read_u16()?;
        let up_down = bs.read_u16()?;
        let keys = bs.read_u16()?;
        let position = read_finite_vec3(bs)?;
        Some(Self {
            left_right,
            up_down,
            keys,
            position,
        })
    }

    /// Cermin bulk. BUKAN relay — tidak ada sender 212 di server asli.
    pub fn encode_write(&self, bs: &mut BitStream, _sender_id: u16) {
        bs.write_u8(PACKET_SPECTATOR_SYNC);
        bs.write_u16(self.left_right);
        bs.write_u16(self.up_down);
        bs.write_u16(self.keys);
        bs.write_vec3(self.position);
    }
}

// ---------------------------------------------------------------------------
// RconInGame — packet 201
// ---------------------------------------------------------------------------

/// Packet 201 RCON in-game (TERAMATI worker3 §4.2): u32 length
/// (`1..=256`) + command byte[length], diperlakukan NUL-terminated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RconInGame {
    /// Command sesudah pemotongan di NUL pertama (bisa kosong bila
    /// byte pertama NUL — jalur "You forgot the RCON command!").
    pub command: Vec<u8>,
}

/// Decode payload 201 (tanpa byte ID). Length di luar `1..=256` →
/// `None`; payload lebih pendek dari `4+length` → `None` (deviasi
/// malformed; asli membaca buffer nol/stack).
pub fn decode_rcon_packet(payload: &[u8]) -> Option<RconInGame> {
    if payload.len() < 4 {
        return None;
    }
    let length = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if !(1..=256).contains(&length) {
        return None;
    }
    let length = length as usize;
    if payload.len() < 4 + length {
        return None;
    }
    let raw = &payload[4..4 + length];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    Some(RconInGame {
        command: raw[..end].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// MarkersSync — packet 208 (write-only)
// ---------------------------------------------------------------------------

/// Markers sync (packet 208) write TERAMATI (worker3 §5.5):
/// `208 + u32 count + per pemain (u16 PlayerID + 1 bit streamMarker +
/// [x,y,z i16])`. Count = pemain non-NPC aktif − 1 (pemanggil
/// menyusun entri untuk semua pemain non-NPC lain).
#[derive(Debug, Clone, PartialEq)]
pub struct MarkersSync {
    /// Entri `(player_id, posisi_bila_marker_tampil)`.
    pub entries: Vec<(u16, Option<[f32; 3]>)>,
}

impl MarkersSync {
    /// Encode write 208.
    pub fn encode_write(&self, bs: &mut BitStream, _sender_id: u16) {
        bs.write_u8(PACKET_MARKERS_SYNC);
        bs.write_u32(self.entries.len() as u32);
        for (player_id, position) in &self.entries {
            bs.write_u16(*player_id);
            bs.write_bool(position.is_some());
            if let Some(pos) = position {
                write_i16(bs, marker_coord(pos[0]));
                write_i16(bs, marker_coord(pos[1]));
                write_i16(bs, marker_coord(pos[2]));
            }
        }
    }
}

/// Encode packet 208 dari daftar entri (count = `entries.len()`).
pub fn encode_markers(entries: &[(u16, Option<[f32; 3]>)]) -> BitStream {
    let mut bs = BitStream::new();
    MarkersSync {
        entries: entries.to_vec(),
    }
    .encode_write(&mut bs, 0);
    bs
}

/// Keputusan `streamMarker` TERAMATI: 0 bila state target 0/9, VW
/// berbeda, atau (limit aktif dan jarak 2D² selisih > radius²).
/// Jarak memakai **selisih posisi** (bukan dot-absolut cacat open.mp).
pub fn stream_marker_visible(
    target_state_is_none_or_spectating: bool,
    same_virtual_world: bool,
    limit_active: bool,
    viewer_pos: [f32; 3],
    target_pos: [f32; 3],
    radius: f32,
) -> bool {
    if target_state_is_none_or_spectating || !same_virtual_world {
        return false;
    }
    if limit_active {
        let dx = viewer_pos[0] - target_pos[0];
        let dy = viewer_pos[1] - target_pos[1];
        if dx * dx + dy * dy > radius * radius {
            return false;
        }
    }
    true
}

/// Radius marker bawaan `server+0x7a` (float `0x461c4000` =
/// 10000.0, init `0x80ab8d8` TERAMATI). Berlaku hanya bila flag
/// limit `server+0x79` menyala lewat native
/// `LimitPlayerMarkerRadius` (`0x80dcfc0`: flag=1, radius=nilai
/// argumen); default flag 0 = tanpa limit jarak. Radius ini
/// **independen** dari stream_radius.
pub const DEFAULT_MARKER_RADIUS: f32 = 10000.0;

/// Apakah server mengirim paket markers 208 untuk mode
/// `ShowPlayerMarkers` ini. Sender `0x80c91d0` mensyaratkan
/// `server+0x54 == 1` persis (asm `cmpl $0x1,0x54` TERAMATI):
/// mode 1 (global) mengirim 208; mode 2 (streamed) **tidak**
/// mengirim 208 — client menampilkan marker pemain ter-stream
/// dari data stream-in-nya sendiri; mode 0/lainnya tidak
/// mengirim. Mode disimpan mentah oleh native
/// `ShowPlayerMarkers` (`0x80dd590`), default init 1.
pub fn markers_packet_sent(show_player_markers_mode: u32) -> bool {
    show_player_markers_mode == 1
}

/// State jalan server `server+0x5e` (int) — nama semantik
/// **INFERENSI** dari titik tulis/baca **TERAMATI** (Fase 7
/// W7-5b): diset 1 di akhir Init sesudah log "Number of
/// vehicle models" (`0x80ab93d`), diset 0 pada jalur gagal
/// muat gamemode (`0x80af7a5`/`0x80afc95`), diset 2 pada
/// destruktor server (`0x80abcd7`). Handler sync (selain
/// 201/205), RPC 168 (`0x80b3fb0`), dan handler Tier-2
/// (RPC 26 `0x80b1271` dll.) mensyaratkan nilai persis 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GameRunState {
    /// 0 — gamemode belum dimuat / muat gagal.
    #[default]
    NotRunning,
    /// 1 — gamemode berjalan; handler tergate aktif.
    Running,
    /// 2 — server sedang/ sudah dihancurkan.
    Destroyed,
}

impl GameRunState {
    /// Dari byte/int mentah `server+0x5e`; nilai selain 1/2
    /// diperlakukan sebagai 0 (gate binary hanya menerima 1).
    pub fn from_byte(value: u32) -> Self {
        match value {
            1 => GameRunState::Running,
            2 => GameRunState::Destroyed,
            _ => GameRunState::NotRunning,
        }
    }

    /// Nilai mentah `server+0x5e`.
    pub fn as_byte(self) -> u32 {
        match self {
            GameRunState::NotRunning => 0,
            GameRunState::Running => 1,
            GameRunState::Destroyed => 2,
        }
    }

    /// Gate handler: hanya `Running` (== 1) yang meloloskan
    /// handler sync tergate, RPC 168, dan handler Tier-2.
    pub fn allows_gated_handlers(self) -> bool {
        self == GameRunState::Running
    }
}

/// Apakah handler packet sync ini digerbangi `server+0x5e == 1`
/// (TERAMATI worker3 §2.2 + asm Fase 7): wajib untuk
/// 200/203/204/206/207/209/210/211/212; tidak ada pada 201
/// (RCON) dan 205 (stats); 208 tidak punya handler terima.
pub fn packet_requires_running(packet_id: u8) -> bool {
    matches!(
        packet_id,
        PACKET_VEHICLE_SYNC
            | PACKET_AIM_SYNC
            | PACKET_WEAPONS_UPDATE
            | PACKET_BULLET_SYNC
            | PACKET_FOOT_SYNC
            | PACKET_UNOCCUPIED_SYNC
            | PACKET_TRAILER_SYNC
            | PACKET_PASSENGER_SYNC
            | PACKET_SPECTATOR_SYNC
    )
}

// ---------------------------------------------------------------------------
// SyncPacket + decode/relay
// ---------------------------------------------------------------------------

/// Paket sync hasil decode (payload sesudah byte ID).
#[derive(Debug, Clone, PartialEq)]
pub enum SyncPacket {
    /// 200 vehicle.
    Vehicle(VehicleSync),
    /// 201 RCON in-game.
    Rcon(RconInGame),
    /// 203 aim.
    Aim(AimSync),
    /// 204 weapons.
    Weapons(WeaponsUpdate),
    /// 205 stats.
    Stats(StatsSync),
    /// 206 bullet.
    Bullet(BulletSync),
    /// 207 foot.
    Foot(FootSync),
    /// 208 markers (tidak pernah hasil decode; varian untuk encode).
    Markers(MarkersSync),
    /// 209 unoccupied.
    Unoccupied(UnoccupiedSync),
    /// 210 trailer.
    Trailer(TrailerSync),
    /// 211 passenger.
    Passenger(PassengerSync),
    /// 212 spectator.
    Spectator(SpectatorSync),
}

impl SyncPacket {
    /// Packet ID wire.
    pub fn packet_id(&self) -> u8 {
        match self {
            SyncPacket::Vehicle(_) => PACKET_VEHICLE_SYNC,
            SyncPacket::Rcon(_) => PACKET_RCON_INGAME,
            SyncPacket::Aim(_) => PACKET_AIM_SYNC,
            SyncPacket::Weapons(_) => PACKET_WEAPONS_UPDATE,
            SyncPacket::Stats(_) => PACKET_STATS_SYNC,
            SyncPacket::Bullet(_) => PACKET_BULLET_SYNC,
            SyncPacket::Foot(_) => PACKET_FOOT_SYNC,
            SyncPacket::Markers(_) => PACKET_MARKERS_SYNC,
            SyncPacket::Unoccupied(_) => PACKET_UNOCCUPIED_SYNC,
            SyncPacket::Trailer(_) => PACKET_TRAILER_SYNC,
            SyncPacket::Passenger(_) => PACKET_PASSENGER_SYNC,
            SyncPacket::Spectator(_) => PACKET_SPECTATOR_SYNC,
        }
    }

    /// Apakah paket ini boleh di-relay (204/205/212/201 tidak pernah).
    pub fn is_relayable(&self) -> bool {
        !matches!(
            self,
            SyncPacket::Weapons(_)
                | SyncPacket::Stats(_)
                | SyncPacket::Spectator(_)
                | SyncPacket::Rcon(_)
        )
    }
}

/// Decode payload (tanpa byte ID) menurut `packet_id`. 202 tidak ada,
/// 208 tidak diterima → `None`.
pub fn decode_packet(packet_id: u8, payload: &[u8]) -> Option<SyncPacket> {
    if packet_id == PACKET_RCON_INGAME {
        return decode_rcon_packet(payload).map(SyncPacket::Rcon);
    }
    let mut bs = BitStream::from_bytes(payload, false);
    match packet_id {
        PACKET_VEHICLE_SYNC => VehicleSync::decode_read(&mut bs).map(SyncPacket::Vehicle),
        PACKET_AIM_SYNC => AimSync::decode_read(&mut bs).map(SyncPacket::Aim),
        PACKET_WEAPONS_UPDATE => {
            WeaponsUpdate::decode_read(&mut bs, payload.len() + 1).map(SyncPacket::Weapons)
        }
        PACKET_STATS_SYNC => StatsSync::decode_read(&mut bs).map(SyncPacket::Stats),
        PACKET_BULLET_SYNC => BulletSync::decode_read(&mut bs).map(SyncPacket::Bullet),
        PACKET_FOOT_SYNC => FootSync::decode_read(&mut bs).map(SyncPacket::Foot),
        PACKET_UNOCCUPIED_SYNC => UnoccupiedSync::decode_read(&mut bs).map(SyncPacket::Unoccupied),
        PACKET_TRAILER_SYNC => TrailerSync::decode_read(&mut bs).map(SyncPacket::Trailer),
        PACKET_PASSENGER_SYNC => PassengerSync::decode_read(&mut bs).map(SyncPacket::Passenger),
        PACKET_SPECTATOR_SYNC => SpectatorSync::decode_read(&mut bs).map(SyncPacket::Spectator),
        _ => None,
    }
}

/// Encode relay untuk `sender_id`. Mengembalikan `None` untuk paket
/// yang tidak pernah di-relay (204/205/212/201) — koreksi §7.
pub fn relay_encode(packet: &SyncPacket, sender_id: u16) -> Option<Vec<u8>> {
    let mut bs = BitStream::new();
    match packet {
        SyncPacket::Vehicle(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Aim(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Bullet(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Foot(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Markers(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Unoccupied(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Trailer(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Passenger(p) => p.encode_write(&mut bs, sender_id),
        SyncPacket::Weapons(_)
        | SyncPacket::Stats(_)
        | SyncPacket::Spectator(_)
        | SyncPacket::Rcon(_) => return None,
    }
    Some(bs.as_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// RPC terkait sync: 163 / 137 / 138 / 52 / 139
// ---------------------------------------------------------------------------

/// RPC 163 `PlayerStreamOut` (S→C).
pub const RPC_PLAYER_STREAM_OUT: u8 = 163;

/// Encode RPC 163: PlayerID u16 saja.
pub fn encode_player_stream_out(player_id: u16) -> BitStream {
    let mut bs = BitStream::new();
    bs.write_u16(player_id);
    bs
}

/// RPC 137 `PlayerJoin` (S→C).
pub const RPC_PLAYER_JOIN: u8 = 137;

/// Encode RPC 137: PlayerID u16, Colour u32, IsNPC u8, Name DynStr8.
pub fn encode_player_join(player_id: u16, colour: u32, is_npc: bool, name: &[u8]) -> BitStream {
    let mut bs = BitStream::new();
    bs.write_u16(player_id);
    bs.write_u32(colour);
    bs.write_u8(u8::from(is_npc));
    bs.write_dyn_str8(name);
    bs
}

/// RPC 138 `PlayerQuit` (S→C).
pub const RPC_PLAYER_QUIT: u8 = 138;

/// Encode RPC 138: PlayerID u16, Reason u8.
pub fn encode_player_quit(player_id: u16, reason: u8) -> BitStream {
    let mut bs = BitStream::new();
    bs.write_u16(player_id);
    bs.write_u8(reason);
    bs
}

/// RPC 139 `PlayerInit` (S→C) — pengirim `0x80ade60` TERAMATI.
pub const RPC_PLAYER_INIT: u8 = 139;

/// RPC 52 `PlayerSpawn` (S→C, payload kosong).
pub const RPC_PLAYER_SPAWN: u8 = 52;

/// Encode RPC 52: tanpa payload.
pub fn encode_player_spawn() -> BitStream {
    BitStream::new()
}

/// RPC 139 `PlayerInit`. Field awal mengikuti open.mp `core.hpp:131`;
/// ekor TERAMATI worker3 §5.7: rate u32 ×3, Multiplier, LagCompensation,
/// hostname DynStr8 (terpotong 255), VehicleModels tepat 212 byte,
/// EnableVehicleFriendlyFire u32.
///
/// Urutan rate: alamat global yang ditulis adalah `0x8197de8, de4, de0`
/// (TERAMATI). Penamaan Fase 2 awal (`de0`=onfoot) memberi urutan
/// Weapon,InCar,OnFoot, tetapi worker4 membuktikan dari jalur storage
/// config `de8`=onfoot_rate, `de4`=incar_rate, `de0`=weapon_rate —
/// urutan wire = **OnFoot, InCar, Weapon** (dipakai di sini; konflik
/// penamaan dicatat, bukti storage worker4 menang).
#[derive(Debug, Clone, PartialEq)]
pub struct PlayerInit {
    /// `EnableZoneNames` bit.
    pub enable_zone_names: bool,
    /// `UsePlayerPedAnims` bit.
    pub use_player_ped_anims: bool,
    /// `AllowInteriorWeapons` bit.
    pub allow_interior_weapons: bool,
    /// `UseLimitGlobalChatRadius` bit.
    pub use_limit_global_chat_radius: bool,
    /// `LimitGlobalChatRadius` f32.
    pub limit_global_chat_radius: f32,
    /// `EnableStuntBonus` bit.
    pub enable_stunt_bonus: bool,
    /// `SetNameTagDrawDistance` f32.
    pub set_name_tag_draw_distance: f32,
    /// `DisableInteriorEnterExits` bit.
    pub disable_interior_enter_exits: bool,
    /// `DisableNameTagLOS` bit.
    pub disable_name_tag_los: bool,
    /// `ManualVehicleEngineAndLights` bit.
    pub manual_vehicle_engine_and_lights: bool,
    /// `SetSpawnInfoCount` u32.
    pub set_spawn_info_count: u32,
    /// `PlayerID` u16.
    pub player_id: u16,
    /// `ShowNameTags` bit.
    pub show_name_tags: bool,
    /// `ShowPlayerMarkers` u32.
    pub show_player_markers: u32,
    /// `SetWorldTime` u8.
    pub set_world_time: u8,
    /// `SetWeather` u8.
    pub set_weather: u8,
    /// `SetGravity` f32.
    pub set_gravity: f32,
    /// `LanMode` bit.
    pub lan_mode: bool,
    /// `SetDeathDropAmount` u32.
    pub set_death_drop_amount: u32,
    /// `Instagib` bit.
    pub instagib: bool,
    /// `OnFootRate` u32 (config `onfoot_rate`).
    pub on_foot_rate: u32,
    /// `InCarRate` u32 (config `incar_rate`).
    pub in_car_rate: u32,
    /// `WeaponRate` u32 (config `weapon_rate`).
    pub weapon_rate: u32,
    /// `Multiplier` u32.
    pub multiplier: u32,
    /// `LagCompensation` u32.
    pub lag_compensation: u32,
    /// Hostname DynStr8 (terpotong 255 byte).
    pub server_name: Vec<u8>,
    /// `VehicleModels` tepat 212 byte (TERAMATI).
    pub vehicle_models: [u8; MAX_VEHICLE_MODELS],
    /// `EnableVehicleFriendlyFire` u32.
    pub enable_vehicle_friendly_fire: u32,
}

impl Default for PlayerInit {
    fn default() -> Self {
        Self {
            enable_zone_names: false,
            use_player_ped_anims: false,
            allow_interior_weapons: false,
            use_limit_global_chat_radius: false,
            limit_global_chat_radius: 0.0,
            enable_stunt_bonus: false,
            set_name_tag_draw_distance: 0.0,
            disable_interior_enter_exits: false,
            disable_name_tag_los: false,
            manual_vehicle_engine_and_lights: false,
            set_spawn_info_count: 0,
            player_id: 0,
            show_name_tags: false,
            show_player_markers: 0,
            set_world_time: 0,
            set_weather: 0,
            set_gravity: 0.0,
            lan_mode: false,
            set_death_drop_amount: 0,
            instagib: false,
            on_foot_rate: 0,
            in_car_rate: 0,
            weapon_rate: 0,
            multiplier: 0,
            lag_compensation: 0,
            server_name: Vec::new(),
            vehicle_models: [0u8; MAX_VEHICLE_MODELS],
            enable_vehicle_friendly_fire: 0,
        }
    }
}

impl PlayerInit {
    /// Decode cermin encode (untuk test urutan field).
    #[allow(clippy::field_reassign_with_default)]
    pub fn decode(bs: &mut BitStream) -> Option<Self> {
        let mut init = Self::default();
        init.enable_zone_names = bs.read_bool()?;
        init.use_player_ped_anims = bs.read_bool()?;
        init.allow_interior_weapons = bs.read_bool()?;
        init.use_limit_global_chat_radius = bs.read_bool()?;
        init.limit_global_chat_radius = bs.read_f32()?;
        init.enable_stunt_bonus = bs.read_bool()?;
        init.set_name_tag_draw_distance = bs.read_f32()?;
        init.disable_interior_enter_exits = bs.read_bool()?;
        init.disable_name_tag_los = bs.read_bool()?;
        init.manual_vehicle_engine_and_lights = bs.read_bool()?;
        init.set_spawn_info_count = bs.read_u32()?;
        init.player_id = bs.read_u16()?;
        init.show_name_tags = bs.read_bool()?;
        init.show_player_markers = bs.read_u32()?;
        init.set_world_time = bs.read_u8()?;
        init.set_weather = bs.read_u8()?;
        init.set_gravity = bs.read_f32()?;
        init.lan_mode = bs.read_bool()?;
        init.set_death_drop_amount = bs.read_u32()?;
        init.instagib = bs.read_bool()?;
        init.on_foot_rate = bs.read_u32()?;
        init.in_car_rate = bs.read_u32()?;
        init.weapon_rate = bs.read_u32()?;
        init.multiplier = bs.read_u32()?;
        init.lag_compensation = bs.read_u32()?;
        init.server_name = bs.read_dyn_str8()?;
        let mut models = [0u8; MAX_VEHICLE_MODELS];
        if !bs.read_bytes(&mut models) {
            return None;
        }
        init.vehicle_models = models;
        init.enable_vehicle_friendly_fire = bs.read_u32()?;
        Some(init)
    }
}

/// Encode RPC 139 `PlayerInit`.
pub fn encode_player_init(init: &PlayerInit) -> BitStream {
    let mut bs = BitStream::new();
    bs.write_bool(init.enable_zone_names);
    bs.write_bool(init.use_player_ped_anims);
    bs.write_bool(init.allow_interior_weapons);
    bs.write_bool(init.use_limit_global_chat_radius);
    bs.write_f32(init.limit_global_chat_radius);
    bs.write_bool(init.enable_stunt_bonus);
    bs.write_f32(init.set_name_tag_draw_distance);
    bs.write_bool(init.disable_interior_enter_exits);
    bs.write_bool(init.disable_name_tag_los);
    bs.write_bool(init.manual_vehicle_engine_and_lights);
    bs.write_u32(init.set_spawn_info_count);
    bs.write_u16(init.player_id);
    bs.write_bool(init.show_name_tags);
    bs.write_u32(init.show_player_markers);
    bs.write_u8(init.set_world_time);
    bs.write_u8(init.set_weather);
    bs.write_f32(init.set_gravity);
    bs.write_bool(init.lan_mode);
    bs.write_u32(init.set_death_drop_amount);
    bs.write_bool(init.instagib);
    bs.write_u32(init.on_foot_rate);
    bs.write_u32(init.in_car_rate);
    bs.write_u32(init.weapon_rate);
    bs.write_u32(init.multiplier);
    bs.write_u32(init.lag_compensation);
    bs.write_dyn_str8(&init.server_name);
    bs.write_bytes(&init.vehicle_models);
    bs.write_u32(init.enable_vehicle_friendly_fire);
    bs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_foot() -> FootSync {
        FootSync {
            left_right: 5,
            up_down: 0,
            keys: 0x1234,
            position: [100.0, -200.0, 10.0],
            rotation: [0.5, 0.5, 0.5, 0.5],
            health_armour: (50.0, 99.0),
            weapon_additional_key: 0xC0 | 24,
            special_action: 3,
            velocity: [1.0, 2.0, 3.0],
            surfing_offset: [0.1, 0.2, 0.3],
            surfing_id: 2500,
            surfing_type: SurfingType::Object,
            animation_id: 7,
            animation_flags: 2,
        }
    }

    fn sample_vehicle() -> VehicleSync {
        VehicleSync {
            vehicle_id: 42,
            left_right: 1,
            up_down: 2,
            keys: 3,
            rotation: [1.0, 0.0, 0.0, 0.0],
            position: [10.0, 20.0, 30.0],
            velocity: [4.0, 5.0, 6.0],
            health: 987.6,
            player_health_armour: (100.0, 0.0),
            additional_key_weapon: 0x80 | 31,
            siren: 1,
            landing_gear: 0,
            trailer_id: 0xFFFF,
            hydra_thrust_angle: 0xDEAD_BEEF,
        }
    }

    fn bulk_bytes(write: impl Fn(&mut BitStream)) -> Vec<u8> {
        let mut bs = BitStream::new();
        write(&mut bs);
        bs.as_bytes().to_vec()
    }

    // --- Vektor ukuran TERAMATI (worker3 §4) ---

    #[test]
    fn read_bulk_sizes_match_observed() {
        assert_eq!(
            bulk_bytes(|bs| sample_foot().write_bulk(bs)).len(),
            FOOT_SYNC_READ_SIZE
        );
        assert_eq!(
            bulk_bytes(|bs| sample_vehicle().write_bulk(bs)).len(),
            VEHICLE_SYNC_READ_SIZE
        );
        let passenger = PassengerSync {
            vehicle_id: 1,
            drive_by_seat_additional_key_weapon: 0,
            health_armour: (1.0, 2.0),
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0; 3],
        };
        assert_eq!(
            bulk_bytes(|bs| passenger.write_bulk(bs)).len(),
            PASSENGER_SYNC_READ_SIZE
        );
        let aim = AimSync {
            cam_mode: 0,
            cam_front_vector: [0.0; 3],
            cam_pos: [0.0; 3],
            aim_z: 0.0,
            zoom_wep_state: 0,
            aspect_ratio: 0,
        };
        assert_eq!(
            bulk_bytes(|bs| aim.write_bulk(bs)).len(),
            AIM_SYNC_READ_SIZE
        );
        let bullet = BulletSync {
            hit_type: 0,
            hit_id: 0,
            origin: [0.0; 3],
            hit_pos: [0.0; 3],
            offset: [0.0; 3],
            weapon_id: 0,
        };
        assert_eq!(
            bulk_bytes(|bs| bullet.write_bulk(bs)).len(),
            BULLET_SYNC_READ_SIZE
        );
        let unoccupied = UnoccupiedSync {
            vehicle_id: 0,
            seat_id: 0,
            roll: [0.0; 3],
            rotation: [0.0; 3],
            position: [0.0; 3],
            velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            health: 0.0,
        };
        assert_eq!(
            bulk_bytes(|bs| unoccupied.write_bulk(bs)).len(),
            UNOCCUPIED_SYNC_READ_SIZE
        );
        let trailer = TrailerSync {
            vehicle_id: 0,
            position: [0.0; 3],
            quat: [0.0; 4],
            velocity: [0.0; 3],
            turn_velocity: [0.0; 3],
        };
        assert_eq!(
            bulk_bytes(|bs| trailer.write_bulk(bs)).len(),
            TRAILER_SYNC_READ_SIZE
        );
        let spectator = SpectatorSync {
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0; 3],
        };
        let mut bs = BitStream::new();
        bs.write_u16(spectator.left_right);
        bs.write_u16(spectator.up_down);
        bs.write_u16(spectator.keys);
        bs.write_vec3(spectator.position);
        assert_eq!(bs.as_bytes().len(), SPECTATOR_SYNC_READ_SIZE);
    }

    #[test]
    fn passenger_dbsakw_bitfield_phase6() {
        // Bit DBSAKW TERAMATI Fase 6 (penulis client 0x10005400):
        // seat 0–5, drive-by 6, cuffed 7, weapon 8–13,
        // additional 14–15.
        let p = PassengerSync {
            vehicle_id: 42,
            drive_by_seat_additional_key_weapon: 3 | 0x40 | 0x80 | (24 << 8) | (2 << 14),
            health_armour: (100.0, 50.0),
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0; 3],
        };
        assert_eq!(p.seat_id(), 3);
        assert!(p.drive_by());
        assert!(p.cuffed());
        assert_eq!(p.weapon(), 24);
        assert_eq!(p.additional_key(), 0x80);
        // Roundtrip bulk mempertahankan bit persis.
        let bytes = bulk_bytes(|bs| p.write_bulk(bs));
        let decoded = decode_packet(PACKET_PASSENGER_SYNC, &bytes).unwrap();
        let SyncPacket::Passenger(d) = decoded else {
            panic!()
        };
        assert_eq!(d, p);
        assert!(d.drive_by() && d.cuffed());
        // Bit mati: seat saja.
        let p2 = PassengerSync {
            drive_by_seat_additional_key_weapon: 1,
            ..p.clone()
        };
        assert!(!p2.drive_by() && !p2.cuffed());
        assert_eq!(p2.weapon(), 0);
        assert_eq!(p2.additional_key(), 0);
    }

    #[test]
    fn trailer_quat_wxyz_wire_order_phase6() {
        // Urutan quat trailer w,x,y,z TERAMATI Fase 6 (penulis
        // client 0x10005240: w di offset +14 struct).
        let t = TrailerSync {
            vehicle_id: 7,
            position: [1.0, 2.0, 3.0],
            quat: [0.25, 0.5, 0.75, 1.0],
            velocity: [0.0; 3],
            turn_velocity: [0.0; 3],
        };
        let bytes = bulk_bytes(|bs| t.write_bulk(bs));
        assert_eq!(bytes.len(), TRAILER_SYNC_READ_SIZE);
        // vehicleid u16 + pos 12 B → quat mulai byte 14: w dulu.
        assert_eq!(&bytes[14..18], &0.25f32.to_le_bytes());
        assert_eq!(&bytes[18..22], &0.5f32.to_le_bytes());
        assert_eq!(&bytes[22..26], &0.75f32.to_le_bytes());
        assert_eq!(&bytes[26..30], &1.0f32.to_le_bytes());
        let decoded = decode_packet(PACKET_TRAILER_SYNC, &bytes).unwrap();
        let SyncPacket::Trailer(d) = decoded else {
            panic!()
        };
        assert_eq!(d.quat, [0.25, 0.5, 0.75, 1.0]);
        // read_gta_quat membaca urutan yang sama (onfoot/vehicle).
        let mut bs = BitStream::from_bytes(&bytes[14..30], true);
        assert_eq!(read_gta_quat(&mut bs), Some([0.25, 0.5, 0.75, 1.0]));
    }

    #[test]
    fn truncated_packets_rejected() {
        let foot = bulk_bytes(|bs| sample_foot().write_bulk(bs));
        assert!(decode_packet(PACKET_FOOT_SYNC, &foot[..foot.len() - 1]).is_none());
        let vehicle = bulk_bytes(|bs| sample_vehicle().write_bulk(bs));
        assert!(decode_packet(PACKET_VEHICLE_SYNC, &vehicle[..vehicle.len() - 1]).is_none());
        assert!(decode_packet(PACKET_STATS_SYNC, &[0u8; 7]).is_none());
        assert!(decode_packet(PACKET_SPECTATOR_SYNC, &[0u8; 17]).is_none());
    }

    // --- Round-trip field kunci ---

    #[test]
    fn foot_roundtrip_key_fields() {
        let bytes = bulk_bytes(|bs| sample_foot().write_bulk(bs));
        let decoded = decode_packet(PACKET_FOOT_SYNC, &bytes).unwrap();
        let SyncPacket::Foot(p) = decoded else {
            panic!()
        };
        assert_eq!(p.left_right, 5);
        assert_eq!(p.keys, 0x1234);
        assert_eq!(p.position, [100.0, -200.0, 10.0]);
        assert_eq!(p.rotation, [0.5, 0.5, 0.5, 0.5]);
        assert_eq!(p.health_armour, (50.0, 99.0));
        assert_eq!(p.weapon(), 24);
        assert_eq!(p.additional_key(), 0xC0);
        assert_eq!(p.keys32(), 0x1234 | 0x40000);
        assert_eq!(p.surfing_id, 2500);
        assert_eq!(p.animation_combined(), 7 | (2 << 16));
    }

    #[test]
    fn vehicle_roundtrip_key_fields() {
        let bytes = bulk_bytes(|bs| sample_vehicle().write_bulk(bs));
        let decoded = decode_packet(PACKET_VEHICLE_SYNC, &bytes).unwrap();
        let SyncPacket::Vehicle(p) = decoded else {
            panic!()
        };
        assert_eq!(p.vehicle_id, 42);
        assert_eq!(p.health, 987.6);
        assert_eq!(p.trailer_id, 0xFFFF);
        assert!(p.has_trailer());
        assert_eq!(p.hydra_thrust_angle, 0xDEAD_BEEF);
        assert_eq!(p.weapon(), 31);
    }

    #[test]
    fn passenger_bit_layout() {
        // SeatID 5 (bit0-5), drive-by bit6, WeaponID 43 (bit8-13),
        // AdditionalKey 0x40 (bit14).
        let value: u16 = 5 | 0x40 | (43 << 8) | 0x4000;
        let p = PassengerSync {
            vehicle_id: 9,
            drive_by_seat_additional_key_weapon: value,
            health_armour: (80.0, 20.0),
            left_right: 0,
            up_down: 0,
            keys: 0x10,
            position: [1.0, 2.0, 3.0],
        };
        assert_eq!(p.seat_id(), 5);
        assert_eq!(p.weapon(), 43);
        assert_eq!(p.additional_key(), 0x40);
        assert_eq!(p.keys32(), 0x10 | 0x10000);
        let bytes = bulk_bytes(|bs| p.write_bulk(bs));
        let SyncPacket::Passenger(d) = decode_packet(PACKET_PASSENGER_SYNC, &bytes).unwrap() else {
            panic!()
        };
        assert_eq!(d, p);
    }

    #[test]
    fn stats_roundtrip_and_no_relay() {
        let mut bs = BitStream::new();
        bs.write_i32(-12345);
        bs.write_i32(777);
        let packet = decode_packet(PACKET_STATS_SYNC, bs.as_bytes()).unwrap();
        let SyncPacket::Stats(s) = packet else {
            panic!()
        };
        assert_eq!(s.money, -12345);
        assert_eq!(s.drunk_level, 777);
        assert!(relay_encode(&SyncPacket::Stats(s), 0).is_none());
    }

    // --- Koreksi §7: quat w-first + NormQuat wrap ---

    #[test]
    fn quat_read_is_w_first() {
        let mut bs = BitStream::new();
        bs.write_f32(0.1); // w
        bs.write_f32(0.2); // x
        bs.write_f32(0.3); // y
        bs.write_f32(0.4); // z
        let mut read = BitStream::from_bytes(bs.as_bytes(), false);
        assert_eq!(read_gta_quat(&mut read), Some([0.1, 0.2, 0.3, 0.4]));
    }

    #[test]
    fn norm_quat_sign_bits_and_wrap() {
        assert_eq!(norm_quat_component(0.5), 32767); // trunc(32767.5)
        assert_eq!(norm_quat_component(1.0), 65535);
        assert_eq!(norm_quat_component(1.5), 32766); // 98302 mod 65536
        assert_eq!(norm_quat_component(2.0), 65534); // 131070 mod 65536
        assert_eq!(norm_quat_component(f32::NAN), 0);

        let mut bs = BitStream::new();
        write_gta_quat(&mut bs, [-1.0, 0.5, -0.25, 0.0]);
        let mut read = BitStream::from_bytes(bs.as_bytes(), false);
        assert_eq!(read.read_bool(), Some(true)); // w<0
        assert_eq!(read.read_bool(), Some(false)); // x>=0
        assert_eq!(read.read_bool(), Some(true)); // y<0
        assert_eq!(read.read_bool(), Some(false)); // z>=0
        assert_eq!(read.read_u16(), Some(32767));
        assert_eq!(read.read_u16(), Some(16383)); // trunc(0.25*65535)
        assert_eq!(read.read_u16(), Some(0));
    }

    // --- Koreksi §7: velocity per komponen ---

    #[test]
    fn velocity_validator_per_component() {
        assert!(velocity_in_range([60.0, 60.0, 60.0])); // norma lama menolak
        assert!(!velocity_in_range([100.0, 0.0, 0.0])); // ketat <100
        assert!(!velocity_in_range([-100.0, 0.0, 0.0]));
        assert!(velocity_in_range([99.9, -99.9, 0.0]));
        assert!(!velocity_in_range([f32::NAN, 0.0, 0.0]));

        let mut foot = sample_foot();
        foot.velocity = [60.0, 60.0, 60.0];
        let bytes = bulk_bytes(|bs| foot.write_bulk(bs));
        assert!(decode_packet(PACKET_FOOT_SYNC, &bytes).is_some());
        foot.velocity = [100.0, 0.0, 0.0];
        let bytes = bulk_bytes(|bs| foot.write_bulk(bs));
        assert!(decode_packet(PACKET_FOOT_SYNC, &bytes).is_none());
    }

    // --- Koreksi §7: nibble floor(b/7) ---

    #[test]
    fn health_nibble_floor_div7() {
        assert_eq!(health_nibble_from_byte(0), 0);
        assert_eq!(health_nibble_from_byte(1), 0);
        assert_eq!(health_nibble_from_byte(7), 1);
        assert_eq!(health_nibble_from_byte(50), 7); // ceildiv lama: 8
        assert_eq!(health_nibble_from_byte(99), 14);
        assert_eq!(health_nibble_from_byte(100), 0xF);
        assert_eq!(health_nibble_from_byte(255), 0xF);

        let mut bs = BitStream::new();
        write_compressed_percent_pair(&mut bs, 50.0, 99.0);
        assert_eq!(bs.as_bytes(), &[0x7E]);
    }

    // --- Koreksi §7: relay 207 (LR/UD, mask weapon, surfing mentah,
    //     animasi gabungan) ---

    fn parse_foot_relay(bytes: &[u8]) -> (u8, bool, Option<u16>, u32) {
        // Kembalikan (weapon_byte, surfing_bit, surfing_id, animation).
        let mut bs = BitStream::from_bytes(bytes, false);
        assert_eq!(bs.read_u8(), Some(PACKET_FOOT_SYNC));
        let _pid = bs.read_u16().unwrap();
        let lr_bit = bs.read_bool().unwrap();
        if lr_bit {
            let _ = bs.read_u16().unwrap();
        }
        let ud_bit = bs.read_bool().unwrap();
        if ud_bit {
            let _ = bs.read_u16().unwrap();
        }
        let _keys = bs.read_u16().unwrap();
        let _pos = bs.read_vec3().unwrap();
        for _ in 0..4 {
            let _ = bs.read_bool().unwrap();
        }
        for _ in 0..3 {
            let _ = bs.read_u16().unwrap();
        }
        let _ha = bs.read_u8().unwrap();
        let weapon = bs.read_u8().unwrap();
        let _sa = bs.read_u8().unwrap();
        let magnitude = bs.read_f32().unwrap();
        if magnitude > 0.00001 {
            for _ in 0..3 {
                let _ = bs.read_u16().unwrap();
            }
        }
        let surfing_bit = bs.read_bool().unwrap();
        let surfing_id = if surfing_bit {
            let id = bs.read_u16().unwrap();
            let _off = bs.read_vec3().unwrap();
            Some(id)
        } else {
            None
        };
        let anim_bit = bs.read_bool().unwrap();
        let animation = if anim_bit { bs.read_u32().unwrap() } else { 0 };
        (weapon, surfing_bit, surfing_id, animation)
    }

    #[test]
    fn foot_relay_masks_weapon_and_sends_raw_surfing() {
        let mut foot = sample_foot();
        foot.weapon_additional_key = 0xFF;
        let relay = relay_encode(&SyncPacket::Foot(foot), 7).unwrap();
        let (weapon, surfing_bit, surfing_id, animation) = parse_foot_relay(&relay);
        assert_eq!(weapon, 0x3F); // additional key dibuang
        assert!(surfing_bit);
        assert_eq!(surfing_id, Some(2500)); // mentah, bukan 500
        assert_eq!(animation, 7 | (2 << 16));
    }

    #[test]
    fn foot_relay_animation_flags_only_and_surfing_ffff() {
        let mut foot = sample_foot();
        foot.animation_id = 0;
        foot.animation_flags = 1;
        foot.surfing_id = 0xFFFF;
        let relay = relay_encode(&SyncPacket::Foot(foot), 0).unwrap();
        let (_, surfing_bit, surfing_id, animation) = parse_foot_relay(&relay);
        assert!(surfing_bit); // 0xFFFF != 0 tetap dikirim mentah
        assert_eq!(surfing_id, Some(0xFFFF));
        assert_eq!(animation, 1 << 16); // flags-saja tetap terkirim

        let mut foot = sample_foot();
        foot.animation_id = 0;
        foot.animation_flags = 0;
        foot.surfing_id = 0;
        let relay = relay_encode(&SyncPacket::Foot(foot), 0).unwrap();
        let (_, surfing_bit, surfing_id, animation) = parse_foot_relay(&relay);
        assert!(!surfing_bit);
        assert_eq!(surfing_id, None);
        assert_eq!(animation, 0);
    }

    #[test]
    fn surfing_sanitize_missing_object() {
        let mut foot = sample_foot(); // surfing 2500 → objek 500
        sanitize_surfing(&mut foot, OBJECT_POOL_SIZE, |idx| idx != 500);
        assert_eq!(foot.surfing_id, 0xFFFF);
        assert_eq!(foot.surfing_offset, [0.0, 0.0, 0.0]);
        assert_eq!(foot.surfing_type, SurfingType::Other);

        let mut foot = sample_foot();
        sanitize_surfing(&mut foot, OBJECT_POOL_SIZE, |_| true);
        assert_eq!(foot.surfing_id, 2500);
        assert_eq!(foot.surfing_type, SurfingType::Object);

        // 3500 di luar rentang 037 (2000..3000) → dibiarkan mentah;
        // di 03DL (2000..4000) → disanitize bila objek hilang.
        let mut foot = sample_foot();
        foot.surfing_id = 3500;
        sanitize_surfing(&mut foot, OBJECT_POOL_SIZE, |_| false);
        assert_eq!(foot.surfing_id, 3500);
        sanitize_surfing(&mut foot, OBJECT_POOL_SIZE_03DL, |_| false);
        assert_eq!(foot.surfing_id, 0xFFFF);
    }

    // --- Koreksi §7: relay 200 (trailer !=0, hydra, health low16) ---

    #[test]
    fn vehicle_relay_trailer_and_health_wrap() {
        assert_eq!(vehicle_health_u16(987.6), 987);
        assert_eq!(vehicle_health_u16(70000.0), 4464); // low16 wrap
        assert_eq!(vehicle_health_u16(-5.0), 65531);
        assert_eq!(vehicle_health_u16(f32::NAN), 0);

        let relay = relay_encode(&SyncPacket::Vehicle(sample_vehicle()), 3).unwrap();
        let mut bs = BitStream::from_bytes(&relay, false);
        assert_eq!(bs.read_u8(), Some(PACKET_VEHICLE_SYNC));
        assert_eq!(bs.read_u16(), Some(3));
        assert_eq!(bs.read_u16(), Some(42));
        let _ = bs.read_u16().unwrap(); // LR
        let _ = bs.read_u16().unwrap(); // UD
        let _ = bs.read_u16().unwrap(); // Keys
        for _ in 0..4 {
            let _ = bs.read_bool().unwrap();
        }
        for _ in 0..3 {
            let _ = bs.read_u16().unwrap();
        }
        let _ = bs.read_vec3().unwrap();
        let magnitude = bs.read_f32().unwrap();
        assert!(magnitude > 0.00001);
        for _ in 0..3 {
            let _ = bs.read_u16().unwrap();
        }
        assert_eq!(bs.read_u16(), Some(987));
        assert_eq!(bs.read_u8(), Some(0xF0)); // health 100→F, armour 0→0
        assert_eq!(bs.read_u8(), Some(31)); // weapon mask
        assert_eq!(bs.read_bool(), Some(true)); // siren
        assert_eq!(bs.read_bool(), Some(false)); // landing gear
        assert_eq!(bs.read_bool(), Some(true)); // hydra != 0
        assert_eq!(bs.read_u32(), Some(0xDEAD_BEEF));
        assert_eq!(bs.read_bool(), Some(true)); // trailer 0xFFFF != 0
        assert_eq!(bs.read_u16(), Some(0xFFFF));

        let mut vehicle = sample_vehicle();
        vehicle.trailer_id = 0;
        vehicle.hydra_thrust_angle = 0;
        assert!(!vehicle.has_trailer());
    }

    // --- Koreksi §7: aim store-always + gate relay ---

    #[test]
    fn aim_decode_store_always_relay_gated() {
        let aim = AimSync {
            cam_mode: 1,
            cam_front_vector: [2.0, 0.0, 0.0], // len² = 4 >= 1.5
            cam_pos: [99999.0, 0.0, 0.0],      // di luar validator posisi
            aim_z: 0.5,
            zoom_wep_state: 0,
            aspect_ratio: 0,
        };
        let bytes = bulk_bytes(|bs| aim.write_bulk(bs));
        let SyncPacket::Aim(d) = decode_packet(PACKET_AIM_SYNC, &bytes).unwrap() else {
            panic!()
        };
        assert!(!d.relay_allowed());

        let mut ok = aim.clone();
        ok.cam_front_vector = [0.0, 0.0, -1.0];
        ok.cam_pos = [10.0, 10.0, 10.0];
        assert!(ok.relay_allowed());
        ok.cam_front_vector = [0.0, 0.0, 0.0];
        assert!(!ok.relay_allowed()); // len² == 0
    }

    // --- Koreksi §7: tanpa validator 209/211/212 ---

    #[test]
    fn no_range_validators_on_209_211_212() {
        let passenger = PassengerSync {
            vehicle_id: 1,
            drive_by_seat_additional_key_weapon: 0,
            health_armour: (0.0, 0.0),
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [99999.0, -99999.0, 999999.0],
        };
        let bytes = bulk_bytes(|bs| passenger.write_bulk(bs));
        assert!(decode_packet(PACKET_PASSENGER_SYNC, &bytes).is_some());

        let unoccupied = UnoccupiedSync {
            vehicle_id: 1,
            seat_id: 0,
            roll: [0.0; 3],
            rotation: [0.0; 3],
            position: [99999.0; 3],
            velocity: [5000.0; 3],
            angular_velocity: [0.0; 3],
            health: 1.0,
        };
        let bytes = bulk_bytes(|bs| unoccupied.write_bulk(bs));
        assert!(decode_packet(PACKET_UNOCCUPIED_SYNC, &bytes).is_some());

        let mut bs = BitStream::new();
        bs.write_u16(0);
        bs.write_u16(0);
        bs.write_u16(0);
        bs.write_vec3([-99999.0, 0.0, -5000.0]);
        assert!(decode_packet(PACKET_SPECTATOR_SYNC, bs.as_bytes()).is_some());
    }

    #[test]
    fn nan_rejected_everywhere() {
        let mut foot = sample_foot();
        foot.position = [f32::NAN, 0.0, 0.0];
        let bytes = bulk_bytes(|bs| foot.write_bulk(bs));
        assert!(decode_packet(PACKET_FOOT_SYNC, &bytes).is_none());

        let mut bs = BitStream::new();
        bs.write_u16(0);
        bs.write_u16(0);
        bs.write_u16(0);
        bs.write_vec3([f32::INFINITY, 0.0, 0.0]);
        assert!(decode_packet(PACKET_SPECTATOR_SYNC, bs.as_bytes()).is_none());
    }

    // --- Koreksi §7: weapons count (len-3)>>2 + slot>=13 skip ---

    #[test]
    fn weapons_count_and_slot_skip() {
        assert_eq!(WeaponsUpdate::entry_iterations(3), 0);
        assert_eq!(WeaponsUpdate::entry_iterations(17), 3);
        assert_eq!(WeaponsUpdate::entry_iterations(1027), 0); // count 256 & 0xff

        let mut bs = BitStream::new();
        bs.write_u16(11); // target player
        bs.write_u16(22); // target actor
        for (slot, weapon, ammo) in [(0u8, 24u8, 100u16), (13, 30, 5), (12, 38, 9)] {
            bs.write_u8(slot);
            bs.write_u8(weapon);
            bs.write_u16(ammo);
        }
        let payload = bs.as_bytes().to_vec();
        assert_eq!(payload.len(), 16); // packet_len 17 → 3 iterasi
        let SyncPacket::Weapons(w) = decode_packet(PACKET_WEAPONS_UPDATE, &payload).unwrap() else {
            panic!()
        };
        assert_eq!(w.target_player, 11);
        assert_eq!(w.slots, vec![(0, 24, 100), (12, 38, 9)]); // slot 13 dilewati
        assert!(relay_encode(&SyncPacket::Weapons(w), 0).is_none());
    }

    // --- Packet 201/202/208 ---

    #[test]
    fn rcon_packet_decode() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&11u32.to_le_bytes());
        payload.extend_from_slice(b"login abc\0\0");
        let SyncPacket::Rcon(r) = decode_packet(PACKET_RCON_INGAME, &payload).unwrap() else {
            panic!()
        };
        assert_eq!(r.command, b"login abc");
        assert!(relay_encode(&SyncPacket::Rcon(r), 0).is_none());

        // Length 0 dan 257 invalid.
        let mut bad = Vec::new();
        bad.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_packet(PACKET_RCON_INGAME, &bad).is_none());
        let mut bad = Vec::new();
        bad.extend_from_slice(&257u32.to_le_bytes());
        bad.resize(4 + 257, b'a');
        assert!(decode_packet(PACKET_RCON_INGAME, &bad).is_none());
        // Payload terpotong.
        let mut short = Vec::new();
        short.extend_from_slice(&10u32.to_le_bytes());
        short.extend_from_slice(b"abc");
        assert!(decode_packet(PACKET_RCON_INGAME, &short).is_none());

        assert!(decode_packet(202, &[0u8; 8]).is_none());
        assert!(decode_packet(PACKET_MARKERS_SYNC, &[0u8; 8]).is_none());
    }

    // --- Relay stop 204/205/212 ---

    #[test]
    fn relay_none_for_204_205_212() {
        let spectator = SpectatorSync {
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0; 3],
        };
        assert!(relay_encode(&SyncPacket::Spectator(spectator), 0).is_none());
        assert!(!SyncPacket::Spectator(SpectatorSync {
            left_right: 0,
            up_down: 0,
            keys: 0,
            position: [0.0; 3],
        })
        .is_relayable());
        assert!(SyncPacket::Foot(sample_foot()).is_relayable());
    }

    // --- Bullet gate + mutasi HitType ---

    #[test]
    fn bullet_gate_rules() {
        let base = BulletSync {
            hit_type: 0,
            hit_id: 0,
            origin: [0.0; 3],
            hit_pos: [0.0; 3],
            offset: [20000.0, -20000.0, 0.0],
            weapon_id: 22,
        };
        let ctx = BulletGateContext {
            shooter_id: 5,
            ..Default::default()
        };
        assert!(bullet_passes_gate(&base, &ctx));
        let mut b = base.clone();
        b.offset = [20001.0, 0.0, 0.0];
        assert!(!bullet_passes_gate(&b, &ctx));
        b = base.clone();
        b.weapon_id = 21;
        assert!(!bullet_passes_gate(&b, &ctx));
        b.weapon_id = 38;
        assert!(bullet_passes_gate(&b, &ctx));

        // HitType 1: diri sendiri ditolak; belum stream ditolak.
        b = base.clone();
        b.hit_type = 1;
        b.hit_id = 5;
        b.offset = [0.0; 3];
        let ctx1 = BulletGateContext {
            shooter_id: 5,
            target_player_active: true,
            target_player_streamed: true,
            ..Default::default()
        };
        assert!(!bullet_passes_gate(&b, &ctx1));
        b.hit_id = 6;
        assert!(bullet_passes_gate(&b, &ctx1));
        let ctx2 = BulletGateContext {
            target_player_streamed: false,
            ..ctx1
        };
        assert!(!bullet_passes_gate(&b, &ctx2));

        // HitType 2: kendaraan harus ada + ter-stream.
        b.hit_type = 2;
        b.hit_id = 100;
        assert!(!bullet_passes_gate(&b, &ctx1));
        let ctx3 = BulletGateContext {
            target_vehicle_exists: true,
            target_vehicle_streamed: true,
            ..ctx1
        };
        assert!(bullet_passes_gate(&b, &ctx3));
        b.offset = [1001.0, 0.0, 0.0];
        assert!(!bullet_passes_gate(&b, &ctx3));

        // HitType 3: offset ±1000.
        b.hit_type = 3;
        b.offset = [1000.0, 0.0, 0.0];
        assert!(bullet_passes_gate(&b, &ctx));

        // R4c: decode mentah menerima NaN origin (store/
        // callback asli), gate menahan offset NaN.
        let mut nan = base.clone();
        nan.origin = [f32::NAN, 0.0, 0.0];
        nan.offset = [f32::NAN, 0.0, 0.0];
        let mut bs = BitStream::new();
        nan.write_bulk(&mut bs);
        let mut read = BitStream::from_bytes(bs.as_bytes(), true);
        let decoded = BulletSync::decode_read(&mut read).expect("decode mentah");
        assert!(decoded.origin[0].is_nan());
        assert!(!bullet_passes_gate(&decoded, &ctx));
    }

    #[test]
    fn bullet_hit_type_mutation() {
        // Objek global ada → tetap 3.
        assert_eq!(resolve_bullet_hit_type(3, 10, 1000, |_| true, |_| true), 3);
        // Global tidak ada, player-object ada → 4.
        assert_eq!(resolve_bullet_hit_type(3, 10, 1000, |_| false, |_| true), 4);
        // Keduanya tidak ada → tetap 3.
        assert_eq!(
            resolve_bullet_hit_type(3, 10, 1000, |_| false, |_| false),
            3
        );
        // HitID di luar pool → tetap 3 (037: 1000; 03DL: 2000).
        assert_eq!(
            resolve_bullet_hit_type(3, 1000, 1000, |_| false, |_| true),
            3
        );
        assert_eq!(
            resolve_bullet_hit_type(3, 1000, 2000, |_| false, |_| true),
            4
        );
        // HitType lain tidak dimutasi.
        assert_eq!(resolve_bullet_hit_type(1, 10, 1000, |_| false, |_| true), 1);
    }

    // --- Distance gate + markers ---

    #[test]
    fn distance_gate_thresholds() {
        assert!(distance_gate_allows(100.0, false));
        assert!(distance_gate_allows(249.9, false));
        assert!(distance_gate_allows(250.0, true));
        assert!(!distance_gate_allows(250.0, false));
        assert!(!distance_gate_allows(1000.0, false));
    }

    #[test]
    fn markers_encode_and_coord_cast() {
        assert_eq!(marker_coord(100.9), 100);
        assert_eq!(marker_coord(-100.9), -100);
        assert_eq!(marker_coord(40000.0), -32768); // fistps indefinite
        assert_eq!(marker_coord(32767.0), 32767);
        assert_eq!(marker_coord(f32::NAN), -32768);

        let bs = encode_markers(&[(3, Some([10.0, -20.0, 40000.0])), (4, None)]);
        let mut read = BitStream::from_bytes(bs.as_bytes(), false);
        assert_eq!(read.read_u8(), Some(PACKET_MARKERS_SYNC));
        assert_eq!(read.read_u32(), Some(2));
        assert_eq!(read.read_u16(), Some(3));
        assert_eq!(read.read_bool(), Some(true));
        assert_eq!(read.read_u16(), Some(10));
        assert_eq!(read.read_u16(), Some((-20i16) as u16));
        assert_eq!(read.read_u16(), Some(0x8000));
        assert_eq!(read.read_u16(), Some(4));
        assert_eq!(read.read_bool(), Some(false));
    }

    /// Mode marker (TERAMATI Fase 7 W7-5b): sender 208
    /// `0x80c91d0` mensyaratkan `server+0x54 == 1` persis —
    /// mode 2 tidak mengirim paket 208 (marker streamed
    /// ditangani client dari data stream-in), mode lain juga
    /// tidak. Radius limit berasal dari `LimitPlayerMarkerRadius`
    /// (`server+0x79` flag + `server+0x7a` float, default
    /// 10000.0 flag 0), BUKAN stream_radius.
    #[test]
    fn marker_send_mode_and_radius_semantics() {
        assert!(markers_packet_sent(1));
        assert!(!markers_packet_sent(0));
        assert!(!markers_packet_sent(2));
        assert!(!markers_packet_sent(3));
        assert_eq!(DEFAULT_MARKER_RADIUS, 10000.0);
        // Limit aktif dengan radius kecil menyembunyikan target
        // di luar radius walau di dalam stream_radius (200).
        assert!(!stream_marker_visible(
            false,
            true,
            true,
            [0.0; 3],
            [150.0, 0.0, 0.0],
            100.0
        ));
    }

    /// `server+0x5e` (TERAMATI Fase 7 W7-5b): 0 = gamemode
    /// belum/gagal dimuat, 1 = berjalan, 2 = server dihancurkan.
    /// Handler sync (kecuali 201/205), RPC 168, dan handler
    /// Tier-2 (mis. RPC 26 `0x80b1210`) mensyaratkan nilai 1.
    #[test]
    fn game_run_state_gate_semantics() {
        assert_eq!(GameRunState::from_byte(0), GameRunState::NotRunning);
        assert_eq!(GameRunState::from_byte(1), GameRunState::Running);
        assert_eq!(GameRunState::from_byte(2), GameRunState::Destroyed);
        assert_eq!(GameRunState::Running.as_byte(), 1);
        assert!(GameRunState::Running.allows_gated_handlers());
        assert!(!GameRunState::NotRunning.allows_gated_handlers());
        assert!(!GameRunState::Destroyed.allows_gated_handlers());
        // Sync yang digerbangi: semua kecuali 201 RCON + 205 stats.
        for id in [200u8, 203, 204, 206, 207, 209, 210, 211, 212] {
            assert!(packet_requires_running(id), "packet {id}");
        }
        assert!(!packet_requires_running(201));
        assert!(!packet_requires_running(205));
        assert!(!packet_requires_running(208));
    }

    #[test]
    fn stream_marker_visibility_rules() {
        // State none/spectating → sembunyi.
        assert!(!stream_marker_visible(
            true, true, false, [0.0; 3], [0.0; 3], 100.0
        ));
        // VW berbeda → sembunyi.
        assert!(!stream_marker_visible(
            false, false, false, [0.0; 3], [0.0; 3], 100.0
        ));
        // Tanpa limit → tampil walau jauh.
        assert!(stream_marker_visible(
            false,
            true,
            false,
            [0.0; 3],
            [9999.0, 0.0, 0.0],
            100.0
        ));
        // Limit: jarak² == radius² tampil (syarat sembunyi adalah >).
        assert!(stream_marker_visible(
            false,
            true,
            true,
            [0.0; 3],
            [60.0, 80.0, 0.0],
            100.0
        ));
        assert!(!stream_marker_visible(
            false,
            true,
            true,
            [0.0; 3],
            [61.0, 80.0, 0.0],
            100.0
        ));
        // Selisih posisi, bukan dot absolut: viewer jauh dari origin
        // tetapi dekat target → tampil.
        assert!(stream_marker_visible(
            false,
            true,
            true,
            [10000.0, 10000.0, 0.0],
            [10050.0, 10000.0, 0.0],
            100.0
        ));
    }

    // --- Konstanta + PlayerInit 212 ---

    #[test]
    fn constants_and_player_init_212() {
        assert_eq!(MAX_VEHICLE_MODELS, 212);
        assert_eq!(object_pool_size(false), 1000);
        assert_eq!(object_pool_size(true), 2000);
        assert_eq!(VEHICLE_ID_KICK_LIMIT, 2000);

        let mut init = PlayerInit {
            player_id: 7,
            on_foot_rate: 40,
            in_car_rate: 40,
            weapon_rate: 40,
            server_name: b"Test".to_vec(),
            ..Default::default()
        };
        init.vehicle_models[0] = 1;
        init.vehicle_models[211] = 2;
        let bs = encode_player_init(&init);
        // 395 bit awal + DynStr8(1+4) + 212*8 + 32 = 2163 bit → 271 byte.
        assert_eq!(bs.bits_used(), 2163);
        assert_eq!(bs.bytes_used(), 271);
        let mut read = BitStream::from_bytes(bs.as_bytes(), false);
        let decoded = PlayerInit::decode(&mut read).unwrap();
        assert_eq!(decoded, init);
    }

    #[test]
    fn keys32_and_facing_angle() {
        assert_eq!(keys32_from(0x10, 0x00), 0x10);
        assert_eq!(keys32_from(0x10, 0x40), 0x10010);
        assert_eq!(keys32_from(0x10, 0x80), 0x20010);
        assert_eq!(keys32_from(0x10, 0xC0), 0x40010);
        assert_eq!(facing_angle_degrees([1.0, 0.0, 0.0, 0.0]), 0.0);
        let s = std::f32::consts::FRAC_1_SQRT_2;
        assert!((facing_angle_degrees([s, 0.0, 0.0, s]) - 90.0).abs() < 0.01);
        assert!((facing_angle_degrees([0.0, 0.0, 0.0, 1.0]) - 180.0).abs() < 0.01);
        assert!((facing_angle_degrees([s, 0.0, 0.0, -s]) - 270.0).abs() < 0.01);
    }
}
