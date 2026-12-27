//! Record remote-system (`RemoteSystem`) + tabel record + pending-list.
//!
//! Layout field TERAMATI dari pemakaian di `0x8073280` / `0x80730f0`
//! (`re/probe-crate2/handshake-8073280.md` §4; record stride `0xC69`,
//! array `[rakPeer+0x334]`, kapasitas = maxpeers):
//!
//! | Offset | Isi |
//! | `+0x00` | flag slot (0 = bebas, 1 = terpakai) |
//! | `+0x01` | IP u32 |
//! | `+0x05` | port u16 |
//! | `+0x07` | PlayerID u32 (awal `0xFFFFFFFF`) |
//! | `+0x0b` | PlayerID port u16 (awal `0xFFFF`) |
//! | `+0x70f` | byte: 1 = sudah terima challenge 0x0b |
//! | `+0x710…` | 5 sampel ping (5 × 6 byte: u16 ping, u32 ...) |
//! | `+0x72e` | indeks slot ping (0–4) |
//! | `+0x732` | ping minimum (u16, awal `0xFFFF`) |
//! | `+0x734` | timestamp (INFERENSI: jadwal kirim 0x29 berikutnya) |
//! | `+0x738` | timestamp keep-alive / aktivitas terakhir |
//! | `+0x84d` | timestamp (INFERENSI: waktu koneksi) |
//! | `+0x851` | kunci XOR 16 byte (hasil handshake keamanan) |
//! | `+0x85d` | dword ke-4 kunci (u32) |
//! | `+0x861` | byte: 1 = kunci sudah diturunkan |
//! | `+0xc62` | connectMode u32 (nilai 1,2,3,4,6,7,8) |
//! | `+0xc66` | byte acak (indeks tabel string 0x0c) |
//! | `+0xc67` | authType byte — 1 = player, 2 = NPC |
//! | `+0xc68` | byte: 0 = belum logon ke game |
//!
//! Nama-nama enum `ConnectMode` adalah **INFERENSI** dari pola nilai
//! (cocok dengan enum `ConnectMode` RakNet, tapi nama belum terverifikasi
//! dari kode) — jangan klaim sebagai nama RakNet.
//!
//! `find_record(ip, port, use_index, only_active)` =
//! GetRemoteSystemFromSystemAddress `0x806f560` (TERAMATI Fase 7
//! W7-5b; bukan ban lookup): jalur hash-map tanpa cek flag aktif;
//! linear dengan cek flag + fallback flag-0 bila
//! `only_active == false`; UNASSIGNED → NULL. Hash-map disederhanakan
//! dengan HashMap internal, tapi perilaku observable-nya sama.

use crate::reliability::ReliabilityState;
use crate::tea::TeaState;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};

/// Nilai connectMode (`[rs+0xc62]`) yang TERAMATI.
/// Nama varian = INFERENSI dari pola nilai — bukan nama RakNet terverifikasi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ConnectMode {
    /// 1 — jalur disconnect (TERAMATI sebagai nilai).
    Mode1 = 1,
    /// 2 — jalur disconnect (TERAMATI sebagai nilai).
    Mode2 = 2,
    /// 3 — diset pada paket `0x20`.
    Mode3 = 3,
    /// 4 — diset cabang `0x19` (REQUESTED_CONNECTION, INFERENSI nama).
    Mode4 = 4,
    /// 6 — dibuat `alloc_record` (UNVERIFIED_SENDER, INFERENSI nama).
    Mode6 = 6,
    /// 7 — pemicu `0x807ce00` (SET_ENCRYPTION..., INFERENSI nama).
    Mode7 = 7,
    /// 8 — CONNECTED (keep-alive `0x17`, kick "didn't logon" 30 dtk).
    Mode8 = 8,
}

impl ConnectMode {
    /// Dari nilai u32 mentah; `None` bila nilai tidak dikenal.
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => ConnectMode::Mode1,
            2 => ConnectMode::Mode2,
            3 => ConnectMode::Mode3,
            4 => ConnectMode::Mode4,
            6 => ConnectMode::Mode6,
            7 => ConnectMode::Mode7,
            8 => ConnectMode::Mode8,
            _ => return None,
        })
    }
}

/// Satu sampel ping: `(u16 ping_ms, u32 pendamping)` — isi u32
/// BELUM TERBUKTI (kandidat: clock differential).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingSample {
    pub ping_ms: u16,
    pub companion: u32,
}

impl Default for PingSample {
    fn default() -> Self {
        Self {
            ping_ms: 0xFFFF,
            companion: 0,
        }
    }
}

/// Record remote-system satu peer (field TERAMATI + `reserved`).
#[derive(Debug, Clone)]
pub struct RemoteSystem {
    /// +0x00 flag slot: `true` = terpakai.
    pub active: bool,
    /// +0x01 IP.
    pub ip: Ipv4Addr,
    /// +0x05 port.
    pub port: u16,
    /// +0x07 PlayerID u32 (awal `0xFFFFFFFF`).
    pub player_id: u32,
    /// +0x0b PlayerID port u16 (awal `0xFFFF`).
    pub player_id_port: u16,
    /// +0x70f: 1 = sudah terima challenge 0x0b.
    pub challenge_received: bool,
    /// +0x710: 5 sampel ping.
    pub ping_samples: [PingSample; 5],
    /// +0x72e indeks slot ping (0–4).
    pub ping_index: u32,
    /// +0x732 ping minimum (awal `0xFFFF`).
    pub ping_min: u16,
    /// +0x734 timestamp (INFERENSI: jadwal kirim 0x29 berikutnya).
    pub next_0x29_ms: u64,
    /// +0x738 timestamp keep-alive / aktivitas terakhir.
    pub last_activity_ms: u64,
    /// +0x84d timestamp (INFERENSI: waktu koneksi).
    pub connected_at_ms: u64,
    /// +0x851 kunci XOR 16 byte.
    pub xor_key: [u8; 16],
    /// +0x85d dword ke-4 kunci.
    pub xor_key_dword4: u32,
    /// +0x861: 1 = kunci sudah diturunkan.
    pub key_derived: bool,
    /// +0xc62 connectMode.
    pub connect_mode: u32,
    /// +0xc66 byte acak (indeks tabel string 0x0c).
    pub random_byte_0xc66: u8,
    /// Indeks AuthTable yang dipilih untuk koneksi ini (Fase 5).
    pub auth_index: Option<u8>,
    /// Serial AuthTable sudah tervalidasi untuk koneksi ini.
    pub auth_validated: bool,
    /// Batas grace penutupan: record dipertahankan sampai ACK/resend
    /// paket penutup selesai atau tenggat ini lewat.
    pub closing_until_ms: Option<u64>,
    /// +0xc67 authType: 1 = player, 2 = NPC.
    pub auth_type: u8,
    /// +0xc68: 0 = belum logon ke game.
    pub logon: bool,
    /// Sisa record (reliability layer `+0x0d`, BitStream `0x29` di
    /// `+0x73c`, dsb.) — BELUM dipetakan penuh; dicatat agar struct
    /// tidak mengklaim lengkap.
    pub reserved: Vec<u8>,
    /// Payload `0x29` terakhir (BitStream di `+0x73c`), bila ada.
    pub last_0x29_payload: Vec<u8>,
    /// Waktu keep-alive `0x17` terakhir dikirim (state 8).
    pub last_keepalive_ms: u64,
    /// State TEA peer (objek di `rel+0x463`; flag `SetEncryptionOn`
    /// + kunci `rs+0x851` — lihat `tea.rs`).
    pub tea: TeaState,
    /// State reliability peer (kontrak `0x8080c60` — lihat
    /// `reliability.rs`).
    pub reliability: ReliabilityState,
}

impl RemoteSystem {
    /// Record baru seperti `alloc_record` (`0x80730f0`, TERAMATI):
    /// flag=1, state dari argumen (biasanya 6), ping init
    /// `(0xFFFF, 0)`, `[0x70f]=0`, `[0x732]=0xFFFF`, `[0x7..0xc]` =
    /// UNASSIGNED, `[0xc66]=[0xc67]=[0xc68]=0`, timestamp = now.
    pub fn new(ip: Ipv4Addr, port: u16, state: u32, now_ms: u64) -> Self {
        Self {
            active: true,
            ip,
            port,
            player_id: 0xFFFF_FFFF,
            player_id_port: 0xFFFF,
            challenge_received: false,
            ping_samples: [PingSample::default(); 5],
            ping_index: 0,
            ping_min: 0xFFFF,
            next_0x29_ms: 0,
            last_activity_ms: now_ms,
            connected_at_ms: now_ms,
            xor_key: [0u8; 16],
            xor_key_dword4: 0,
            key_derived: false,
            connect_mode: state,
            random_byte_0xc66: 0,
            auth_index: None,
            auth_validated: false,
            closing_until_ms: None,
            auth_type: 0,
            logon: false,
            reserved: Vec::new(),
            last_0x29_payload: Vec::new(),
            last_keepalive_ms: now_ms,
            tea: TeaState::new(),
            reliability: ReliabilityState::default(),
        }
    }

    /// Alamat socket peer ini.
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip.into(), self.port)
    }

    /// PlayerID 6 byte (IP u32 + port u16) untuk pencocokan
    /// pending-list / UNASSIGNED (`0x8066b30`).
    pub fn player_id_6bytes(&self) -> [u8; 6] {
        let mut out = [0u8; 6];
        out[0..4].copy_from_slice(&self.ip.octets());
        out[4..6].copy_from_slice(&self.port.to_le_bytes());
        out
    }

    /// Terima pong `0x09` (penulis sampel `0x80747f0`, TERAMATI
    /// Fase 7 W7-5b): ping dihitung server sebagai
    /// `now - sendTime` (0 bila `sendTime` di masa depan);
    /// sampel diterima hanya bila ping slot kini 0 atau
    /// (`ping < 3×slot && ping < 1200`). Pendamping yang disimpan
    /// adalah clock differential
    /// `remoteTime - ((now + sendTime) >> 1)`. Return ping
    /// ter-truncate u16 untuk `SetTimeoutTime` bila diterima;
    /// `None` = sampel ditolak (indeks tidak maju, RTT tidak
    /// diperbarui).
    pub fn record_pong(
        &mut self,
        now_ms: u32,
        send_time_ms: u32,
        remote_time_ms: u32,
    ) -> Option<u16> {
        let ping_u32 = now_ms.saturating_sub(send_time_ms);
        let idx = (self.ping_index % 5) as usize;
        let slot_ping = u32::from(self.ping_samples[idx].ping_ms);
        let accepted = slot_ping == 0 || (ping_u32 < slot_ping * 3 && ping_u32 < 1200);
        if !accepted {
            return None;
        }
        let companion =
            remote_time_ms.wrapping_sub(now_ms.wrapping_add(send_time_ms) >> 1);
        let ping_ms = ping_u32 as u16;
        self.ping_samples[idx] = PingSample {
            ping_ms,
            companion,
        };
        self.ping_index = ((idx + 1) % 5) as u32;
        if self.ping_min == 0xFFFF || ping_u32 < u32::from(self.ping_min) {
            self.ping_min = ping_ms;
        }
        Some(ping_ms)
    }

    /// Ping sampel terakhir (`0x8070210` GetLastPing, TERAMATI):
    /// sampel pada indeks sebelum `ping_index` (ring 5);
    /// `0xFFFF` bila belum ada sampel.
    pub fn last_ping(&self) -> u16 {
        let idx = (self.ping_index % 5) as usize;
        if idx == 0 {
            self.ping_samples[4].ping_ms
        } else {
            self.ping_samples[idx - 1].ping_ms
        }
    }

    /// Pembaca 5 sampel ping (`0x806f690`, TERAMATI): u32 pasangan
    /// dari u16 terkecil; loop berhenti pada sampel `0xFFFF`
    /// pertama; 0 bila tidak ada sampel.
    pub fn lowest_ping_companion(&self) -> u32 {
        let mut best_u16 = 0xFFFFu16;
        let mut best_u32 = 0u32;
        for s in &self.ping_samples {
            if s.ping_ms == 0xFFFF {
                break;
            }
            if s.ping_ms < best_u16 {
                best_u16 = s.ping_ms;
                best_u32 = s.companion;
            }
        }
        best_u32
    }
}

/// Tabel record remote-system (`[rakPeer+0x334]`, kapasitas maxpeers).
#[derive(Debug, Default)]
pub struct RecordTable {
    /// Slot record; `None` = slot bebas (flag +0 == 0).
    slots: Vec<Option<RemoteSystem>>,
    /// Indeks terurut (IP, port) → slot, penyederhanaan sorted-index
    /// `[rakPeer+0x338]` (perilaku observable sama, lihat `find_record`).
    index: HashMap<(Ipv4Addr, u16), usize>,
    /// Kapasitas (maxpeers, `[L+0x7]` u16).
    pub capacity: usize,
}

impl RecordTable {
    /// Tabel kosong dengan kapasitas `max_peers`.
    pub fn new(max_peers: usize) -> Self {
        Self {
            slots: vec![None; max_peers],
            index: HashMap::new(),
            capacity: max_peers,
        }
    }

    /// Jumlah slot aktif.
    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// `alloc_record` (`0x80730f0`, TERAMATI): klaim slot bebas
    /// pertama; `None` bila penuh.
    pub fn alloc(&mut self, ip: Ipv4Addr, port: u16, state: u32, now_ms: u64) -> Option<usize> {
        let slot = self.slots.iter().position(|s| s.is_none())?;
        self.slots[slot] = Some(RemoteSystem::new(ip, port, state, now_ms));
        self.index.insert((ip, port), slot);
        Some(slot)
    }

    /// Hapus record (slot dibebaskan).
    pub fn free(&mut self, slot: usize) {
        if let Some(Some(rs)) = self.slots.get(slot) {
            self.index.remove(&(rs.ip, rs.port));
        }
        if slot < self.slots.len() {
            self.slots[slot] = None;
        }
    }

    /// Akses record per slot.
    pub fn get(&self, slot: usize) -> Option<&RemoteSystem> {
        self.slots.get(slot).and_then(|s| s.as_ref())
    }

    /// Akses mutable record per slot.
    pub fn get_mut(&mut self, slot: usize) -> Option<&mut RemoteSystem> {
        self.slots.get_mut(slot).and_then(|s| s.as_mut())
    }

    /// Iterasi `(slot, &record)` atas slot aktif.
    pub fn iter_active(&self) -> impl Iterator<Item = (usize, &RemoteSystem)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|rs| (i, rs)))
    }

    /// `find_record` = GetRemoteSystemFromSystemAddress
    /// (`0x806f560`, TERAMATI Fase 7 W7-5b — **bukan** ban
    /// lookup; ban adalah `IsBanned 0x806f300`):
    /// - alamat UNASSIGNED (6×0xFF) → `None`.
    /// - `use_index == true` (p4=1, jalur hash-map `peer+0x338`):
    ///   return record TANPA memeriksa flag aktif.
    /// - `use_index == false` (linear): cocok + flag != 0 → return
    ///   segera; cocok + flag == 0 → ingat, lanjut; sesudah loop:
    ///   tidak ada yang cocok → `None`; hanya flag-0 dan
    ///   `only_active == true` (p5=1) → `None`; hanya flag-0 dan
    ///   `only_active == false` (p5=0) → return record flag-0
    ///   pertama.
    ///
    /// Karena slot bebas tidak menyimpan alamat di implementasi ini,
    /// jalur linear flag-0 tidak pernah terjadi (slot bebas = `None`);
    /// perilaku observable untuk semua record yang ada sama dengan binary.
    pub fn find_record(
        &self,
        ip: Ipv4Addr,
        port: u16,
        use_index: bool,
        only_active: bool,
    ) -> Option<usize> {
        if ip.octets() == [0xFF; 4] && port == 0xFFFF {
            return None; // UNASSIGNED_PLAYER_ID
        }
        if use_index {
            return self.index.get(&(ip, port)).copied();
        }
        // Linear: cari yang cocok.
        let mut first_inactive: Option<usize> = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(rs) = slot {
                if rs.ip == ip && rs.port == port {
                    if rs.active {
                        return Some(i);
                    }
                    if first_inactive.is_none() {
                        first_inactive = Some(i);
                    }
                }
            }
        }
        if only_active {
            None
        } else {
            first_inactive
        }
    }

    /// Jumlah pemain terhubung untuk gate `0x806e740`:
    /// `0x806e6d0` menghitung slot aktif dengan `rs+0x70f == 0`
    /// (belum ditantang ulang) DAN state 8 (TERAMATI Fase 4a).
    pub fn connected_count(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .filter(|rs| rs.active && !rs.challenge_received && rs.connect_mode == 8)
            .count()
    }

    /// Jumlah record dengan IP sama dan (`connectMode == 6` ATAU
    /// `logon == false`) — hitungan `0x806e7e0` untuk cek server-full
    /// (TERAMATI, handshake §7.3).
    pub fn count_same_ip_unverified(&self, ip: Ipv4Addr) -> usize {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .filter(|rs| rs.ip == ip && (rs.connect_mode == 6 || !rs.logon))
            .count()
    }
}

/// Entri pending-list `[rakPeer+0x3b9]` (TERAMATI dari pemakaian):
/// `+0` PlayerID (6 B), `+6` expiry u32 (detik), `+10` retry count u8,
/// `+0xb` ptr blob heap, `+0x11` blob inline (s.d. 256 B),
/// `+0x111` panjang blob u8, `+0x112` flag u32 (`==1` → entri ikut
/// diproses cabang disconnect), `+0x116` byte aktif, `+0x117` next ptr.
#[derive(Debug, Clone)]
pub struct PendingEntry {
    /// PlayerID pengirim (6 byte: IP + port).
    pub player_id: [u8; 6],
    /// Expiry (detik, untuk retry di Update loop).
    pub expiry_secs: u64,
    /// Retry count (hapus sesudah 6 retry).
    pub retry_count: u8,
    /// Blob challenge (≤ 256 B) yang dikirim sebagai paket `0x0b`.
    pub blob: Vec<u8>,
    /// Flag `+0x112`: `== 1` → entri ikut diproses cabang disconnect.
    pub flag_0x112: bool,
    /// Byte aktif `+0x116`.
    pub active: bool,
}

/// Pending-list `[rakPeer+0x3b9]`.
///
/// **Penulis tunggal (TERAMATI Fase 4a):** entri hanya dibuat
/// `0x806fa90` (AddToPendingList), dipanggil hanya dari
/// `RakPeer::Connect 0x806fb70` (vtable+0x24). Di server ini game
/// layer memanggil Connect sesudah paket `{0x18}` di-enqueue
/// (call site game-layer persis BELUM ditelusuri — INFERENSI alur).
/// State 4 hanya ditulis branch `0x19` saat entri cocok PlayerID.
///
/// `connect()` di bawah adalah satu-satunya jalur produksi
/// pembuatan entri; `insert()` dipertahankan untuk test.
#[derive(Debug, Default)]
pub struct PendingList {
    entries: Vec<PendingEntry>,
}

/// Aksi hasil `PendingList::update` (retry Update `0x80747f0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    /// Kirim ulang `{0x18,...}` ke peer (retry < 6).
    Resend {
        /// PlayerID tujuan.
        player_id: [u8; 6],
        /// Blob challenge entri.
        blob: Vec<u8>,
    },
    /// Entri kedaluwarsa sesudah 6 retry: hapus + enqueue `{0x1d}`
    /// bila flag `+0x112 == 1`.
    Expired {
        /// PlayerID entri.
        player_id: [u8; 6],
        /// Flag `+0x112` entri.
        flag_0x112: bool,
    },
}

impl PendingList {
    /// List kosong.
    pub fn new() -> Self {
        Self::default()
    }

    /// Jumlah entri.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Apakah list kosong.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `AddToPendingList 0x806fa90` — satu-satunya penulis entri
    /// (TERAMATI): hanya dari Connect. Entri: PlayerID, expiry =
    /// now (detik), retry 0, flag `+0x112 = 1`, blob di-clamp
    /// ≤ 255 byte (Connect men-clamp blobLen ≤ 0xff).
    ///
    /// Binary memeriksa `0x806f560(...,0,1)` (sudah ada → return 0);
    /// semantik argumen persisnya di call site ini BELUM teresolusi
    /// (record state 6 sudah ada sebelum Connect di alur server,
    /// jadi cek-record akan selalu menolak). Di sini dedupe pada
    /// entri pending PlayerID yang sama — perilaku observable
    /// (satu entri per PlayerID) sama; catat sebagai BELUM minor.
    /// Mengembalikan `true` bila entri ditambah.
    pub fn connect(&mut self, player_id: [u8; 6], blob: &[u8], now_secs: u64) -> bool {
        if self.lookup(&player_id).is_some() {
            return false;
        }
        let mut blob = blob.to_vec();
        blob.truncate(255);
        self.entries.push(PendingEntry {
            player_id,
            expiry_secs: now_secs,
            retry_count: 0,
            blob,
            flag_0x112: true,
            active: true,
        });
        true
    }

    /// Retry/kedaluwarsa Update loop (TERAMATI probe): entri dengan
    /// expiry < now dan retry != 6 → retry++, expiry = now+1 detik,
    /// kirim ulang `{0x18,...}`; sesudah 6 retry (atau PlayerID
    /// UNASSIGNED) → hapus, enqueue `{0x1d}` bila flag == 1.
    pub fn update(&mut self, now_secs: u64) -> Vec<PendingAction> {
        let mut actions = Vec::new();
        let mut i = 0;
        while i < self.entries.len() {
            let entry = &mut self.entries[i];
            let unassigned = entry.player_id == [0xFF; 6];
            if unassigned || (entry.expiry_secs < now_secs && entry.retry_count >= 6) {
                let removed = self.entries.remove(i);
                actions.push(PendingAction::Expired {
                    player_id: removed.player_id,
                    flag_0x112: removed.flag_0x112,
                });
                continue;
            }
            if entry.expiry_secs < now_secs {
                entry.retry_count += 1;
                entry.expiry_secs = now_secs + 1;
                actions.push(PendingAction::Resend {
                    player_id: entry.player_id,
                    blob: entry.blob.clone(),
                });
            }
            i += 1;
        }
        actions
    }

    /// Tambah entri mentah — HANYA untuk test (produksi: `connect()`).
    pub fn insert(&mut self, entry: PendingEntry) {
        self.entries.push(entry);
    }

    /// Lookup entri berdasarkan PlayerID pengirim (6 byte) — dipakai
    /// cabang `0x19` (`0x8066b30` compare).
    pub fn lookup(&self, player_id: &[u8; 6]) -> Option<usize> {
        self.entries.iter().position(|e| &e.player_id == player_id)
    }

    /// Ambil (dan hapus) entri yang cocok — cabang `0x19`: entri
    /// dihapus sesudah dipakai mengirim `0x0b`.
    pub fn take(&mut self, player_id: &[u8; 6]) -> Option<PendingEntry> {
        let idx = self.lookup(player_id)?;
        Some(self.entries.remove(idx))
    }

    /// Hapus entri dengan PlayerID cocok + flag `+0x112 == 1`
    /// (cabang disconnect `0x1d`/`0x1f`/`0x24`).
    /// Mengembalikan `true` bila ada entri yang dihapus.
    pub fn remove_for_disconnect(&mut self, player_id: &[u8; 6]) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.flag_0x112 && &e.player_id == player_id));
        self.entries.len() != before
    }

    /// Iterasi entri (untuk retry / hapus kedaluwarsa di Update loop).
    pub fn iter(&self) -> std::slice::Iter<'_, PendingEntry> {
        self.entries.iter()
    }

    /// Hapus entri di indeks (untuk retry kedaluwarsa).
    pub fn remove_at(&mut self, idx: usize) -> PendingEntry {
        self.entries.remove(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn alloc_record_defaults_match_binary() {
        let mut table = RecordTable::new(10);
        let slot = table.alloc(ip(1, 2, 3, 4), 7777, 6, 5000).unwrap();
        let rs = table.get(slot).unwrap();
        assert!(rs.active);
        assert_eq!(rs.connect_mode, 6);
        assert_eq!(rs.player_id, 0xFFFF_FFFF);
        assert_eq!(rs.player_id_port, 0xFFFF);
        assert!(!rs.challenge_received);
        assert_eq!(rs.ping_min, 0xFFFF);
        assert_eq!(rs.ping_samples[0], PingSample::default());
        assert_eq!(rs.connected_at_ms, 5000);
        assert_eq!(rs.last_activity_ms, 5000);
        assert_eq!(rs.auth_type, 0);
        assert!(!rs.logon);
        assert_eq!(rs.addr(), SocketAddr::new(ip(1, 2, 3, 4).into(), 7777));
    }

    #[test]
    fn find_record_indexed_and_linear_agree() {
        let mut table = RecordTable::new(10);
        let slot = table.alloc(ip(1, 2, 3, 4), 7777, 6, 0).unwrap();
        assert_eq!(table.find_record(ip(1, 2, 3, 4), 7777, true, true), Some(slot));
        assert_eq!(table.find_record(ip(1, 2, 3, 4), 7777, false, true), Some(slot));
        assert_eq!(table.find_record(ip(1, 2, 3, 4), 7777, false, false), Some(slot));
        assert_eq!(table.find_record(ip(9, 9, 9, 9), 7777, true, true), None);
        // UNASSIGNED -> NULL.
        assert_eq!(table.find_record(ip(255, 255, 255, 255), 0xFFFF, true, true), None);
        // Slot dibebaskan -> tidak ditemukan lagi.
        table.free(slot);
        assert_eq!(table.find_record(ip(1, 2, 3, 4), 7777, true, true), None);
        assert_eq!(table.active_count(), 0);
    }

    /// Semantik p5 `806f560` (TERAMATI Fase 7 W7-5b):
    /// `only_active=true` menolak record flag-0 pada jalur
    /// linear; `only_active=false` mengembalikannya. Jalur
    /// hash-map tidak memeriksa flag.
    #[test]
    fn find_record_only_active_semantics() {
        let mut table = RecordTable::new(10);
        let slot = table.alloc(ip(1, 2, 3, 4), 7777, 6, 0).unwrap();
        table.get_mut(slot).unwrap().active = false;
        assert_eq!(table.find_record(ip(1, 2, 3, 4), 7777, false, true), None);
        assert_eq!(
            table.find_record(ip(1, 2, 3, 4), 7777, false, false),
            Some(slot)
        );
        assert_eq!(
            table.find_record(ip(1, 2, 3, 4), 7777, true, true),
            Some(slot)
        );
    }

    #[test]
    fn alloc_fails_when_full() {
        let mut table = RecordTable::new(1);
        assert!(table.alloc(ip(1, 1, 1, 1), 1, 6, 0).is_some());
        assert!(table.alloc(ip(2, 2, 2, 2), 2, 6, 0).is_none());
    }

    #[test]
    fn ping_samples_five_slots_and_lowest_companion() {
        let mut rs = RemoteSystem::new(ip(1, 2, 3, 4), 7777, 6, 0);
        assert_eq!(rs.lowest_ping_companion(), 0);
        // Pong dengan clock differential terpilih:
        // ping 100, offset 2050-1050=1000.
        assert_eq!(rs.record_pong(1100, 1000, 2050), Some(100));
        // ping 50, offset 4025-2025=2000.
        assert_eq!(rs.record_pong(2050, 2000, 4025), Some(50));
        // ping 200, offset 6100-3100=3000.
        assert_eq!(rs.record_pong(3200, 3000, 6100), Some(200));
        assert_eq!(rs.lowest_ping_companion(), 2000);
        assert_eq!(rs.ping_min, 50);
        assert_eq!(rs.last_ping(), 200);
    }

    /// Gate sampel pong `0x80747f0` (TERAMATI Fase 7 W7-5b):
    /// ping dihitung server (`now - sendTime`, 0 bila sendTime
    /// di masa depan); sampel diterima hanya bila slot ping
    /// kini 0 atau (ping < 3×slot && ping < 1200); pendamping
    /// = clock differential `remote - ((now+send)>>1)`.
    #[test]
    fn pong_sample_gate_and_clock_differential() {
        let mut rs = RemoteSystem::new(ip(1, 2, 3, 4), 7777, 6, 0);
        // Slot kosong (0xffff): ping 100 diterima.
        // now=1100, send=1000 → ping 100; offset = 5000-1050.
        assert_eq!(rs.record_pong(1100, 1000, 5000), Some(100));
        assert_eq!(rs.ping_samples[0].ping_ms, 100);
        assert_eq!(rs.ping_samples[0].companion, 3950);
        assert_eq!(rs.ping_min, 100);
        // Slot kini 0xffff lagi (indeks maju): ping 5000
        // diterima karena slot != 0? Tidak — slot 0xffff:
        // gate (5000 < 0xffff*3 && 5000 < 1200) gagal → ditolak,
        // indeks tidak maju, SetTimeoutTime tidak dipanggil.
        assert_eq!(rs.record_pong(7000, 2000, 9000), None);
        assert_eq!(rs.ping_index, 1);
        assert_eq!(rs.ping_samples[1], PingSample::default());
        // Ping 1199 diterima (< 1200 dan < 3×0xffff).
        assert_eq!(rs.record_pong(3199, 2000, 9000), Some(1199));
        // Putaran ring penuh sampai slot ping 100 lagi:
        // ping 400 ditolak (400 !< 300) walau < 1200.
        assert_eq!(rs.record_pong(5100, 5000, 9000), Some(100));
        assert_eq!(rs.record_pong(6100, 6000, 9000), Some(100));
        assert_eq!(rs.record_pong(7100, 7000, 9000), Some(100));
        // Indeks kembali ke slot 0 (ping 100).
        assert_eq!(rs.record_pong(8400, 8000, 9000), None);
        // Ping 299 diterima (< 300).
        assert_eq!(rs.record_pong(8299, 8000, 9000), Some(299));
        // sendTime di masa depan → ping 0; slot kini 1199:
        // 0 < 3×1199 && 0 < 1200 → diterima sebagai 0 (slot 1).
        assert_eq!(rs.record_pong(9000, 9500, 9000), Some(0));
        // Putar ring slot 2,3,4,0 dengan ping 100 sampai indeks
        // kembali ke slot ping 0 (slot 1).
        assert_eq!(rs.record_pong(10100, 10000, 9000), Some(100));
        assert_eq!(rs.record_pong(11100, 11000, 9000), Some(100));
        assert_eq!(rs.record_pong(12100, 12000, 9000), Some(100));
        assert_eq!(rs.record_pong(13100, 13000, 9000), Some(100));
        // Slot ping 0: sampel berikutnya selalu diterima
        // (cabang slot==0), termasuk ping ≥ 1200.
        assert_eq!(rs.record_pong(15000, 13000, 9000), Some(2000));
        assert_eq!(rs.ping_samples[1].ping_ms, 2000);
        // Offset = 9000 - ((15000+13000)>>1) = -5000 (wrapping).
        assert_eq!(rs.ping_samples[1].companion, 4_294_962_296);
        // ping_min hanya dari sampel diterima.
        assert_eq!(rs.ping_min, 0);
        // Last ping = sampel indeks terakhir.
        assert_eq!(rs.last_ping(), 2000);
    }

    #[test]
    fn pending_list_take_and_disconnect_remove() {
        let mut list = PendingList::new();
        let pid = [1u8, 2, 3, 4, 0x1E, 0x61];
        list.insert(PendingEntry {
            player_id: pid,
            expiry_secs: 100,
            retry_count: 0,
            blob: vec![0xAA; 32],
            flag_0x112: true,
            active: true,
        });
        assert_eq!(list.len(), 1);
        assert!(list.lookup(&pid).is_some());
        assert!(list.lookup(&[9u8; 6]).is_none());
        // Cabang disconnect menghapus entri flag==1.
        assert!(list.remove_for_disconnect(&pid));
        assert!(list.is_empty());
        // take() menghapus entri yang dipakai cabang 0x19.
        list.insert(PendingEntry {
            player_id: pid,
            expiry_secs: 100,
            retry_count: 0,
            blob: vec![0xBB; 4],
            flag_0x112: false,
            active: true,
        });
        let taken = list.take(&pid).unwrap();
        assert_eq!(taken.blob, vec![0xBB; 4]);
        assert!(list.is_empty());
    }

    #[test]
    fn pending_connect_is_sole_writer_with_dedupe_and_clamp() {
        let mut list = PendingList::new();
        let pid = [1u8, 2, 3, 4, 0x1E, 0x61];
        // Blob > 255 di-clamp (Connect clamp blobLen <= 0xff).
        assert!(list.connect(pid, &[0xAA; 300], 100));
        assert_eq!(list.len(), 1);
        assert_eq!(list.iter().next().unwrap().blob.len(), 255);
        assert!(list.iter().next().unwrap().flag_0x112);
        assert_eq!(list.iter().next().unwrap().retry_count, 0);
        // PlayerID sama -> ditolak (sudah ada).
        assert!(!list.connect(pid, &[0xBB; 4], 101));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn pending_update_retries_six_times_then_expires() {
        let mut list = PendingList::new();
        let pid = [1u8, 2, 3, 4, 0x1E, 0x61];
        assert!(list.connect(pid, &[0xAA; 4], 100));
        // Belum kedaluwarsa (expiry == now bukan < now).
        assert!(list.update(100).is_empty());
        // 6 retry: expiry=now+1 tiap retry, jadi retry berikutnya
        // 2 detik kemudian (expiry < now).
        for step in 0..6u64 {
            let actions = list.update(101 + step * 2);
            assert_eq!(actions.len(), 1, "retry {step}");
            assert!(matches!(actions[0], PendingAction::Resend { .. }));
        }
        assert_eq!(list.iter().next().unwrap().retry_count, 6);
        // Sesudah 6 retry: kedaluwarsa + flag -> enqueue {0x1d}.
        let actions = list.update(113);
        assert_eq!(
            actions,
            vec![PendingAction::Expired {
                player_id: pid,
                flag_0x112: true
            }]
        );
        assert!(list.is_empty());
    }

    #[test]
    fn connected_count_counts_state8_unchallenged() {
        let mut table = RecordTable::new(10);
        let slot = table.alloc(ip(1, 2, 3, 4), 7777, 6, 0).unwrap();
        assert_eq!(table.connected_count(), 0);
        table.get_mut(slot).unwrap().connect_mode = 8;
        // +0x70f == 0 (belum ditantang) + state 8 -> terhitung.
        assert_eq!(table.connected_count(), 1);
        table.get_mut(slot).unwrap().challenge_received = true;
        assert_eq!(table.connected_count(), 0);
    }

    #[test]
    fn connect_mode_values() {
        assert_eq!(ConnectMode::from_u32(4), Some(ConnectMode::Mode4));
        assert_eq!(ConnectMode::from_u32(8), Some(ConnectMode::Mode8));
        assert_eq!(ConnectMode::from_u32(5), None);
        assert_eq!(ConnectMode::Mode6 as u32, 6);
    }
}
