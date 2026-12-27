//! Gate RPC 25 (PlayerConnect) / RPC 54 (NPCConnect) — urutan cek
//! **TERAMATI** W7-5a dari handler auth 037 `0x80b46d0` / 03DL
//! `0x80beed0` (4547B, identik) + NPC `0x80b0030`.
//!
//! Player (persis urutan handler):
//! 1. namelen 0 → log `(1) Invalid client connecting from %s` +
//!    CloseConnection, tanpa RPC130.
//! 2. Record null / authType `+0xc67 != 1` → log `(1) Invalid…` +
//!    close, tanpa RPC130.
//! 3. VersionString > 24 (`cmp 0x18`) → log `Invalid client
//!    connecting from %s` + close. Kosong → `"unknown"`.
//! 4. Slot terisi (index < 1000) → log `Player slot (%u) is
//!    taken. Kicking %s.` (ip:port) + KickPlayer, tanpa RPC130.
//! 5. `peer_check_0x104()` false / index > 1000 (1000 lolos) →
//!    RPC130 reason 4.
//! 6. version != 4057/4062 atau `(challenge ^ version) != token`
//!    → reason 1. (Dual-accept 4057+4062 = desain server Rust
//!    kompat per-pemain Fase 6; binary asli masing-masing satu
//!    versi — byte reason sama.)
//! 7. Modded != 1 → reason 3.
//! 8. Nama: `!validName || len <= 2 || len > 20 || nameTaken`
//!    (strcasecmp) → reason 2. Charset validName `0x80d5a60`:
//!    `0-9 A-Z a-z ] [ _ $ = ( ) @ .` (`-` tidak valid).
//! 9. Serial gpci invalid (`% 1001 != 0`) → log `Invalid client
//!    connecting…` + close, tanpa RPC130. (Cek alamat UNASSIGNED
//!    asli ada di jalur RakNet; serial 6×0xFF bukan cek serial.)
//!
//! NPC: alamat UNASSIGNED → log `[connection:npc:error] (0) bad
//! player ID (ip:port)` return; peer false / index >= 1001 →
//! reason 4 + log `(1) bad player ID`; authType != 2 → log `(2)
//! invalid client connecting` + close; `npcCount >= maxnpc` →
//! reason 4; version/token → 1; modded → 3; nama valid &&
//! 3..24 && !taken → accept, selain itu 2. Tanpa cek slot/serial.
//!
//! Kirim RPC130: BitStream 1 byte reason; player reliability
//! **6** semua reason, NPC reliability **8** semua reason
//! (TERAMATI vtable+0x90 player / +0x8c NPC); lalu
//! CloseConnection. KickPlayer (kick native/RCON) tanpa RPC130.
//!
//! Enum `NewConnectionResult`: 0 Ignore, 1 VersionMismatch, 2
//! BadName, 3 BadMod, 4 NoPlayerSlot, 5 Success (TERAMATI SDK).
//! Reject memakai `encode_connection_reject(reason)` crate 1.

use samp_server_protocol::rpc::{
    NpcConnect, PlayerConnect, auth_token, encode_connection_reject,
    CLIENT_VERSION_037, CLIENT_VERSION_03DL,
};
use samp_server_protocol::BitStream;

/// Hasil `NewConnectionResult` (TERAMATI dari SDK `network.hpp:64–72`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NewConnectionResult {
    /// 0 — tidak pernah dikirim (nilai awal).
    Ignore = 0,
    /// 1 — version/token mismatch (reason RPC 130 = 1).
    VersionMismatch = 1,
    /// 2 — nama invalid/duplikat (reason RPC 130 = 2).
    BadName = 2,
    /// 3 — Modded mismatch (reason RPC 130 = 3).
    BadMod = 3,
    /// 4 — penuh / cek +0x104 gagal / index > 1000 (reason RPC 130 = 4).
    NoPlayerSlot = 4,
    /// 5 — diterima (tidak pernah dikirim, hanya nilai internal).
    Success = 5,
}

impl NewConnectionResult {
    /// Byte reason RPC 130 yang bersesuaian (0/5 tidak pernah dikirim).
    pub fn reason_byte(self) -> Option<u8> {
        match self {
            NewConnectionResult::Ignore | NewConnectionResult::Success => None,
            other => Some(other as u8),
        }
    }
}

/// Hasil autentikasi satu RPC 25/54.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Diterima — lanjut ke OnPlayerConnect (game layer).
    Success,
    /// Kick TANPA RPC 130 (serial invalid / slot terisi / NPC bad ID).
    /// `log` = baris log yang harus dicetak (atau `None`).
    KickWithoutRpc {
        /// Baris log (mis. `Invalid client connecting from %s`).
        log: Option<String>,
    },
    /// Reject RPC 130 + Kick (TERAMATI W7-5a: player reliability
    /// 6 semua reason, NPC reliability 8 semua reason).
    Reject {
        /// Reason RPC 130 (1–4) + hasil enum.
        result: NewConnectionResult,
        /// Payload RPC 130 (1 byte reason, dari crate 1).
        payload: Vec<u8>,
        /// Reliability pengiriman reject (player 6, NPC 8).
        reliability: u8,
        /// Baris log pendamping (NPC reason 4 jalur peer).
        log: Option<String>,
    },
}

impl AuthOutcome {
    /// Reject player (reliability 6 — TERAMATI vtable+0x90).
    fn reject_player(result: NewConnectionResult) -> Self {
        AuthOutcome::Reject {
            result,
            payload: encode_connection_reject(result as u8).as_bytes().to_vec(),
            reliability: 6,
            log: None,
        }
    }

    /// Reject NPC (reliability 8 — TERAMATI vtable+0x8c).
    fn reject_npc(result: NewConnectionResult, log: Option<String>) -> Self {
        AuthOutcome::Reject {
            result,
            payload: encode_connection_reject(result as u8).as_bytes().to_vec(),
            reliability: 8,
            log,
        }
    }
}

/// Lingkungan yang dibutuhkan gate auth — disediakan crate 3
/// (player pool) / server (record table). Slot pool milik crate 3;
/// trait ini mencegah duplikasi logika pool di crate 2.
pub trait AuthEnv {
    /// Apakah slot pemain (index dari PlayerID) sudah terisi.
    fn is_slot_taken(&self, index: u16) -> bool;
    /// Index pemain dari PlayerID pengirim (6 byte IP+port).
    /// `None` bila pengirim tidak punya index (diperlakukan > 1000
    /// → reason 4, sesuai cabang `index > 1000`).
    fn player_index(&self, player_id_6bytes: &[u8; 6]) -> Option<u16>;
    /// `peer_check_0x104()` — **NAMA NETRAL WAJIB** (ban-polarity §5.1).
    ///
    /// TERAMATI: `find_record(...) != NULL` — `true` bila ada
    /// remote-system AKTIF untuk pengirim. **JANGAN** namai `is_banned`:
    /// reason 4 = pengirim belum terkoneksi di level RakNet (atau
    /// indeks > 1000), BUKAN "ter-ban" (hipotesis (iii), didukung statis).
    fn peer_check_0x104(&self, player_id_6bytes: &[u8; 6]) -> bool;
    /// Apakah nama sudah dipakai pemain lain.
    fn is_name_taken(&self, name: &[u8]) -> bool;
    /// Jumlah NPC online saat ini.
    fn npc_count(&self) -> u16;
    /// `maxnpc` config.
    fn max_npc(&self) -> u16;
    /// authType record pengirim (`+0xc67`): 1 = player, 2 = NPC.
    /// `None` bila tidak ada record.
    fn auth_type_of(&self, player_id_6bytes: &[u8; 6]) -> Option<u8>;
}

/// Panjang nama minimum: 3 (TERAMATI `len <= 2` ditolak).
pub const NAME_MIN_LEN: usize = 3;
/// Panjang nama maksimum player: 20 (TERAMATI `cmp 0x14`).
pub const NAME_MAX_LEN_PLAYER: usize = 20;
/// Panjang nama maksimum NPC: 24 (TERAMATI `cmp 0x19`).
pub const NAME_MAX_LEN: usize = 24;
/// Panjang VersionString maksimum: 24 (TERAMATI, `cmp $0x18`).
pub const VERSION_STRING_MAX_LEN: usize = 24;

/// `IsValidName` (TERAMATI W7-5a `0x80d5a60`): semua byte harus
/// di charset `0-9 A-Z a-z ] [ _ $ = ( ) @ .` (`-` tidak valid).
/// Nama kosong lolos charset (ditangkap cek panjang).
pub fn is_valid_name(name: &[u8]) -> bool {
    name.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b']' | b'[' | b'_' | b'$' | b'=' | b'(' | b')' | b'@' | b'.')
    })
}

/// Alias kompatibilitas nama lama.
pub fn is_valid_name_stub(name: &[u8]) -> bool {
    is_valid_name(name)
}

/// Validasi serial (TERAMATI, D-22):
/// - `% 1001 == 0` atas bilangan hex (arbitrary precision: proses digit
///   hex satu per satu, `r = (r*16 + digit) % 1001`).
/// - Panjang serial 1..49 JANGAN ditegakkan (tidak ada di binary).
/// - Serial kosong / `"0"`: **BELUM TERBUKTI** — jangan kasus-khusus;
///   aritmetika modularnya memberi 0 (valid secara `% 1001`), dan
///   pemindaian limb-nol binary (`0x80b5544`) belum dipetakan semantiknya.
///   Probe dinamis S-08/S-09 yang memutuskan.
/// - Karakter bukan hex → invalid (perilaku aman; parser ttmath
///   `FromString(16)` binary tidak dipetakan untuk input non-hex —
///   dicatat sebagai asumsi, bukan klaim TERAMATI).
pub fn serial_is_valid(serial_hex: &[u8]) -> bool {
    // (Cek 6x0xFF asli adalah cek alamat UNASSIGNED di jalur
    // RakNet, bukan cek serial — W7-5a.)
    let mut remainder: u32 = 0;
    for &b in serial_hex {
        let digit = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => return false,
        };
        remainder = (remainder * 16 + digit) % 1001;
    }
    remainder == 0
}

/// Normalisasi VersionString (TERAMATI, D-22):
/// - panjang > 24 → invalid (`None`).
/// - kosong → `"unknown"`.
/// - 1..24 → apa adanya.
pub fn normalize_version_string(vs: &[u8]) -> Option<Vec<u8>> {
    if vs.len() > VERSION_STRING_MAX_LEN {
        return None;
    }
    if vs.is_empty() {
        return Some(b"unknown".to_vec());
    }
    Some(vs.to_vec())
}

/// Gate RPC 25 PlayerConnect — urutan TERAMATI W7-5a (doc modul).
///
/// `sender_ip_str` = IP pengirim (log `(1) Invalid…`/`Invalid…`);
/// `sender_addr_str` = ip:port (log slot-taken).
pub fn authenticate_player(
    pc: &PlayerConnect,
    env: &dyn AuthEnv,
    token: u32,
    player_id_6bytes: &[u8; 6],
    sender_ip_str: &str,
    sender_addr_str: &str,
) -> AuthOutcome {
    let invalid1 = || AuthOutcome::KickWithoutRpc {
        log: Some(format!(
            "(1) Invalid client connecting from {sender_ip_str}"
        )),
    };
    // (1) namelen 0.
    if pc.name.is_empty() {
        return invalid1();
    }
    // (2) Record/authType != 1.
    if env.auth_type_of(player_id_6bytes) != Some(1) {
        return invalid1();
    }
    // (3) VersionString > 24.
    if normalize_version_string(&pc.version_string).is_none() {
        return AuthOutcome::KickWithoutRpc {
            log: Some(format!("Invalid client connecting from {sender_ip_str}")),
        };
    }
    let index = env.player_index(player_id_6bytes);
    // (4) Slot terisi (index < 1000) → KickPlayer tanpa RPC130.
    if let Some(idx) = index {
        if idx < 1000 && env.is_slot_taken(idx) {
            return AuthOutcome::KickWithoutRpc {
                log: Some(format!(
                    "Player slot ({idx}) is taken. Kicking {sender_addr_str}."
                )),
            };
        }
    }
    // (5) peer_check_0x104 (nama netral WAJIB) / index > 1000.
    // Index None -> reason 4 (INFERENSI: tak terjangkau praktis).
    if !env.peer_check_0x104(player_id_6bytes) || index.is_none_or(|i| i > 1000) {
        return AuthOutcome::reject_player(NewConnectionResult::NoPlayerSlot);
    }
    // (6) Version 4057/4062 + (challenge ^ version) == token.
    if (pc.version != CLIENT_VERSION_037 && pc.version != CLIENT_VERSION_03DL)
        || auth_token(pc.challenge_response, pc.version) != token
    {
        return AuthOutcome::reject_player(NewConnectionResult::VersionMismatch);
    }
    // (7) Modded == 1.
    if pc.modded != 1 {
        return AuthOutcome::reject_player(NewConnectionResult::BadMod);
    }
    // (8) Nama 3..20 + charset + belum dipakai.
    if pc.name.len() < NAME_MIN_LEN
        || pc.name.len() > NAME_MAX_LEN_PLAYER
        || !is_valid_name(&pc.name)
        || env.is_name_taken(&pc.name)
    {
        return AuthOutcome::reject_player(NewConnectionResult::BadName);
    }
    // (9) Serial gpci.
    if !serial_is_valid(&pc.key) {
        return AuthOutcome::KickWithoutRpc {
            log: Some(format!("Invalid client connecting from {sender_ip_str}")),
        };
    }
    AuthOutcome::Success
}

/// Gate RPC 54 NPCConnect — urutan TERAMATI W7-5a `0x80b0030`
/// (doc modul). Tanpa serial/VersionString/slot-taken.
pub fn authenticate_npc(
    npc: &NpcConnect,
    env: &dyn AuthEnv,
    token: u32,
    player_id_6bytes: &[u8; 6],
    sender_ip_str: &str,
    sender_addr_str: &str,
    sender_player_id_is_unassigned: bool,
) -> AuthOutcome {
    // Alamat UNASSIGNED -> log (0) + return (tanpa close).
    if sender_player_id_is_unassigned {
        return AuthOutcome::KickWithoutRpc {
            log: Some(format!(
                "[connection:npc:error] (0) bad player ID ({sender_addr_str})"
            )),
        };
    }
    // peer false / index >= 1001 -> reason 4 + log (1).
    let index = env.player_index(player_id_6bytes);
    if !env.peer_check_0x104(player_id_6bytes) || index.is_none_or(|i| i >= 1001) {
        return AuthOutcome::reject_npc(
            NewConnectionResult::NoPlayerSlot,
            Some(format!(
                "[connection:npc:error] (1) bad player ID ({sender_addr_str})"
            )),
        );
    }
    // authType harus 2 (NPC).
    if env.auth_type_of(player_id_6bytes) != Some(2) {
        return AuthOutcome::KickWithoutRpc {
            log: Some(format!(
                "[connection:npc:error] (2) invalid client connecting from {sender_ip_str}"
            )),
        };
    }
    // npcCount >= maxnpc -> reason 4.
    if env.npc_count() >= env.max_npc() {
        return AuthOutcome::reject_npc(NewConnectionResult::NoPlayerSlot, None);
    }
    if (npc.version != CLIENT_VERSION_037 && npc.version != CLIENT_VERSION_03DL)
        || auth_token(npc.challenge_response, npc.version) != token
    {
        return AuthOutcome::reject_npc(NewConnectionResult::VersionMismatch, None);
    }
    if npc.modded != 1 {
        return AuthOutcome::reject_npc(NewConnectionResult::BadMod, None);
    }
    if npc.name.len() < NAME_MIN_LEN
        || npc.name.len() > NAME_MAX_LEN
        || !is_valid_name(&npc.name)
        || env.is_name_taken(&npc.name)
    {
        return AuthOutcome::reject_npc(NewConnectionResult::BadName, None);
    }
    AuthOutcome::Success
}

/// Decode RPC 25 dari payload mentah (tanpa byte ID RPC).
pub fn decode_player_connect(payload: &[u8]) -> Option<PlayerConnect> {
    let mut bs = BitStream::from_bytes(payload, true);
    PlayerConnect::decode(&mut bs)
}

/// Decode RPC 54 dari payload mentah (tanpa byte ID RPC).
pub fn decode_npc_connect(payload: &[u8]) -> Option<NpcConnect> {
    let mut bs = BitStream::from_bytes(payload, true);
    NpcConnect::decode(&mut bs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Env mock untuk test auth.
    struct MockEnv {
        taken_slots: Vec<u16>,
        index: Option<u16>,
        peer_ok: bool,
        taken_names: Vec<Vec<u8>>,
        npc_count: u16,
        max_npc: u16,
        auth_type: Option<u8>,
    }

    impl MockEnv {
        fn good() -> Self {
            Self {
                taken_slots: vec![],
                index: Some(0),
                peer_ok: true,
                taken_names: vec![],
                npc_count: 0,
                max_npc: 50,
                auth_type: Some(1),
            }
        }
    }

    impl AuthEnv for MockEnv {
        fn is_slot_taken(&self, index: u16) -> bool {
            self.taken_slots.contains(&index)
        }
        fn player_index(&self, _id: &[u8; 6]) -> Option<u16> {
            self.index
        }
        fn peer_check_0x104(&self, _id: &[u8; 6]) -> bool {
            self.peer_ok
        }
        fn is_name_taken(&self, name: &[u8]) -> bool {
            self.taken_names.iter().any(|n| n == name)
        }
        fn npc_count(&self) -> u16 {
            self.npc_count
        }
        fn max_npc(&self) -> u16 {
            self.max_npc
        }
        fn auth_type_of(&self, _id: &[u8; 6]) -> Option<u8> {
            self.auth_type
        }
    }

    fn good_player() -> PlayerConnect {
        // version 4062, modded 1, nama Farhan, challenge ^ version == token.
        // token = 0x1234 ^ 4062; challenge_response = 0x1234.
        PlayerConnect {
            version: 4062,
            modded: 1,
            name: b"Farhan".to_vec(),
            challenge_response: 0x1234,
            key: b"3E9".to_vec(), // 1001 % 1001 == 0
            version_string: b"0.3.DL".to_vec(),
            is_using_official_client: true,
            omp_version: 0,
        }
    }

    const TOKEN: u32 = 0x1234 ^ 4062;
    const PID: [u8; 6] = [127, 0, 0, 1, 0x1E, 0x61];
    const ADDR: &str = "127.0.0.1:7777";

    #[test]
    fn serial_mod_1001_vectors_s01_to_s07() {
        // Vektor TERAMATI (cookie-d23-d22.md §3.5).
        assert!(serial_is_valid(b"3E9")); // S-01: 1001
        assert!(serial_is_valid(b"7D2")); // S-02: 2002
        assert!(serial_is_valid(b"BBB")); // S-03: 3003
        assert!(!serial_is_valid(b"3E8")); // S-04: 1000
        assert!(!serial_is_valid(b"1")); // S-05: 1
        assert!(!serial_is_valid(b"1388")); // S-06: 5000
        assert!(!serial_is_valid(b"FFFFFFFFFFFF")); // S-07: 281474976710655 % 1001 = 728
        // Arbitrary precision: serial 100 digit hex (jangan parse ke u64).
        let long_valid = "3E9".to_string() + &"0".repeat(97); // 1001 * 16^97
        assert!(serial_is_valid(long_valid.as_bytes()));
        let long_invalid = "3E8".to_string() + &"0".repeat(97);
        assert!(!serial_is_valid(long_invalid.as_bytes()));
        // 6 byte pertama 0xFF -> invalid.
        assert!(!serial_is_valid(&[0xFF; 6]));
        assert!(!serial_is_valid(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, b'3', b'E', b'9']));
    }

    #[test]
    fn version_string_24_ok_25_rejected_empty_is_unknown() {
        assert_eq!(
            normalize_version_string(&[b'x'; 24]),
            Some(vec![b'x'; 24])
        );
        assert_eq!(normalize_version_string(&[b'x'; 25]), None);
        assert_eq!(
            normalize_version_string(b""),
            Some(b"unknown".to_vec())
        );
    }

    #[test]
    fn auth_player_success() {
        let env = MockEnv::good();
        assert_eq!(
            authenticate_player(&good_player(), &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
    }

    #[test]
    fn auth_player_serial_invalid_kicks_without_rpc130() {
        let env = MockEnv::good();
        let mut pc = good_player();
        pc.key = b"3E8".to_vec(); // % 1001 != 0
        assert_eq!(
            authenticate_player(&pc, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc {
                log: Some("Invalid client connecting from 127.0.0.1".to_string()),
            }
        );
        // VersionString > 24 juga jalur yang sama.
        let mut pc2 = good_player();
        pc2.version_string = vec![b'x'; 25];
        assert!(matches!(
            authenticate_player(&pc2, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc { .. }
        ));
    }

    #[test]
    fn auth_player_slot_taken_kicks_without_rpc130() {
        let mut env = MockEnv::good();
        env.taken_slots = vec![0];
        assert_eq!(
            authenticate_player(&good_player(), &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc {
                log: Some("Player slot (0) is taken. Kicking 127.0.0.1:7777.".to_string()),
            }
        );
    }

    #[test]
    fn auth_player_peer_check_false_is_reason4_reliability6() {
        let mut env = MockEnv::good();
        env.peer_ok = false;
        assert_eq!(
            authenticate_player(&good_player(), &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::NoPlayerSlot,
                payload: vec![4],
                reliability: 6,
                log: None,
            }
        );
        // Index > 1000 juga reason 4 (rel 6).
        let mut env2 = MockEnv::good();
        env2.index = Some(1001);
        assert_eq!(
            authenticate_player(&good_player(), &env2, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::NoPlayerSlot,
                payload: vec![4],
                reliability: 6,
                log: None,
            }
        );
    }

    #[test]
    fn auth_player_version_mismatch_is_reason1_reliability8() {
        let env = MockEnv::good();
        let mut pc = good_player();
        pc.challenge_response = 0x9999; // (challenge ^ version) != token
        assert_eq!(
            authenticate_player(&pc, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::VersionMismatch,
                payload: vec![1],
                reliability: 6,
                log: None,
            }
        );
        // Version di luar 4057/4062 juga reason 1.
        let mut pc2 = good_player();
        pc2.version = 9999;
        assert!(matches!(
            authenticate_player(&pc2, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::VersionMismatch,
                ..
            }
        ));
        // Version 4057 (0.3.7) diterima bila token cocok.
        let mut pc3 = good_player();
        pc3.version = 4057;
        assert_eq!(
            authenticate_player(&pc3, &env, 0x1234 ^ 4057, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
    }

    #[test]
    fn auth_player_modded_mismatch_is_reason3() {
        let env = MockEnv::good();
        let mut pc = good_player();
        pc.modded = 0;
        assert_eq!(
            authenticate_player(&pc, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadMod,
                payload: vec![3],
                reliability: 6,
                log: None,
            }
        );
    }

    #[test]
    fn auth_player_bad_name_is_reason2() {
        let env = MockEnv::good();
        // Nama terlalu pendek.
        let mut pc = good_player();
        pc.name = b"Fa".to_vec();
        assert_eq!(
            authenticate_player(&pc, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                payload: vec![2],
                reliability: 6,
                log: None,
            }
        );
        // Nama terlalu panjang (25).
        let mut pc2 = good_player();
        pc2.name = vec![b'x'; 25];
        assert!(matches!(
            authenticate_player(&pc2, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                ..
            }
        ));
        // Nama sudah dipakai.
        let mut env2 = MockEnv::good();
        env2.taken_names = vec![b"Farhan".to_vec()];
        assert!(matches!(
            authenticate_player(&good_player(), &env2, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                ..
            }
        ));
        // Batas player (TERAMATI W7-5a): 3 dan 20 diterima, 21 ditolak.
        let mut pc3 = good_player();
        pc3.name = b"Far".to_vec();
        assert_eq!(
            authenticate_player(&pc3, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
        let mut pc4 = good_player();
        pc4.name = vec![b'x'; 20];
        assert_eq!(
            authenticate_player(&pc4, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
        let mut pc5 = good_player();
        pc5.name = vec![b'x'; 21];
        assert!(matches!(
            authenticate_player(&pc5, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                ..
            }
        ));
        // Charset TERAMATI: '-' invalid, '[', ']', '.', '@' valid.
        let mut pc6 = good_player();
        pc6.name = b"Far-han".to_vec();
        assert!(matches!(
            authenticate_player(&pc6, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                ..
            }
        ));
        let mut pc7 = good_player();
        pc7.name = b"[Far].han@x".to_vec();
        assert_eq!(
            authenticate_player(&pc7, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
    }

    #[test]
    fn w7_auth_gate_order_original() {
        // Nama kosong -> (1) Invalid (cek pertama).
        let env = MockEnv::good();
        let mut pc = good_player();
        pc.name = Vec::new();
        assert_eq!(
            authenticate_player(&pc, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc {
                log: Some("(1) Invalid client connecting from 127.0.0.1".to_string()),
            }
        );
        // authType != 1 -> (1) Invalid.
        let mut env2 = MockEnv::good();
        env2.auth_type = Some(2);
        assert!(matches!(
            authenticate_player(&good_player(), &env2, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc { .. }
        ));
        // Serial invalid + peer false -> reason 4 menang (serial
        // terakhir di urutan asli).
        let mut env3 = MockEnv::good();
        env3.peer_ok = false;
        let mut pc3 = good_player();
        pc3.key = b"3E8".to_vec();
        assert!(matches!(
            authenticate_player(&pc3, &env3, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::NoPlayerSlot,
                ..
            }
        ));
        // Serial invalid + nama buruk -> reason 2 (nama sebelum serial).
        let mut pc4 = good_player();
        pc4.key = b"3E8".to_vec();
        pc4.name = b"Fa".to_vec();
        assert!(matches!(
            authenticate_player(&pc4, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Reject {
                result: NewConnectionResult::BadName,
                ..
            }
        ));
        // Serial invalid saja -> Kick tanpa RPC130 (log Invalid).
        let mut pc5 = good_player();
        pc5.key = b"3E8".to_vec();
        assert_eq!(
            authenticate_player(&pc5, &env, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::KickWithoutRpc {
                log: Some("Invalid client connecting from 127.0.0.1".to_string()),
            }
        );
        // Index 1000 lolos cek peer (slot <1000 saja yang dicek taken).
        let mut env4 = MockEnv::good();
        env4.index = Some(1000);
        env4.taken_slots = vec![1000];
        assert_eq!(
            authenticate_player(&good_player(), &env4, TOKEN, &PID, "127.0.0.1", ADDR),
            AuthOutcome::Success
        );
    }

    #[test]
    fn auth_npc_success_and_gates() {
        let npc = NpcConnect {
            version: 4062,
            modded: 1,
            name: b"Bot1".to_vec(),
            challenge_response: 0x1234,
        };
        let mut env = MockEnv::good();
        env.auth_type = Some(2);
        assert_eq!(
            authenticate_npc(&npc, &env, TOKEN, &PID, "127.0.0.1", ADDR, false),
            AuthOutcome::Success
        );
        // PlayerID UNASSIGNED -> log (0) + return.
        assert_eq!(
            authenticate_npc(&npc, &env, TOKEN, &PID, "127.0.0.1", ADDR, true),
            AuthOutcome::KickWithoutRpc {
                log: Some(
                    "[connection:npc:error] (0) bad player ID (127.0.0.1:7777)".to_string()
                ),
            }
        );
        // authType 1 (player) -> log (2) + Kick.
        let mut env2 = MockEnv::good();
        env2.auth_type = Some(1);
        assert!(matches!(
            authenticate_npc(&npc, &env2, TOKEN, &PID, "127.0.0.1", ADDR, false),
            AuthOutcome::KickWithoutRpc { .. }
        ));
        // npcCount >= maxnpc -> reason 4 (NPC reliability 8).
        let mut env3 = MockEnv::good();
        env3.auth_type = Some(2);
        env3.npc_count = 50;
        env3.max_npc = 50;
        assert_eq!(
            authenticate_npc(&npc, &env3, TOKEN, &PID, "127.0.0.1", ADDR, false),
            AuthOutcome::Reject {
                result: NewConnectionResult::NoPlayerSlot,
                payload: vec![4],
                reliability: 8,
                log: None,
            }
        );
        // Peer false NPC -> reason 4 + log (1) ip:port.
        let mut env4 = MockEnv::good();
        env4.auth_type = Some(2);
        env4.peer_ok = false;
        assert_eq!(
            authenticate_npc(&npc, &env4, TOKEN, &PID, "127.0.0.1", ADDR, false),
            AuthOutcome::Reject {
                result: NewConnectionResult::NoPlayerSlot,
                payload: vec![4],
                reliability: 8,
                log: Some(
                    "[connection:npc:error] (1) bad player ID (127.0.0.1:7777)".to_string()
                ),
            }
        );
    }

    #[test]
    fn new_connection_result_numbers() {
        // TERAMATI dari SDK (D-23).
        assert_eq!(NewConnectionResult::Ignore as u8, 0);
        assert_eq!(NewConnectionResult::VersionMismatch as u8, 1);
        assert_eq!(NewConnectionResult::BadName as u8, 2);
        assert_eq!(NewConnectionResult::BadMod as u8, 3);
        assert_eq!(NewConnectionResult::NoPlayerSlot as u8, 4);
        assert_eq!(NewConnectionResult::Success as u8, 5);
    }

    #[test]
    fn decode_player_connect_roundtrip_via_crate1() {
        let pc = good_player();
        let mut bs = BitStream::new();
        pc.encode(&mut bs);
        let back = decode_player_connect(bs.as_bytes()).unwrap();
        assert_eq!(back, pc);
    }
}
