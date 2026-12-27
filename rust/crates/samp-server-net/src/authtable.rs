//! Tabel auth 256 pasangan key↔serial SA-MP (Fase 5, TERAMATI
//! statis `re/phase4/phase5-static/static-notes.md` §1).
//!
//! Tabel 24.576 byte (256 record × stride `0x60`) identik
//! byte-for-byte di samp03svr 0.3.7 (VA `0x8190920`) dan 0.3DL
//! (VA `0x819d940`), SHA-256
//! `31a6e43988de1268a8673d54ee878c98cb3d8a087bcb8a1135602e04bcf0e753`.
//! Layout record: `+0x00` key hex uppercase 13–16 char + NUL
//! (field 32 byte), `+0x20` serial 40 hex uppercase + NUL
//! (field 64 byte).
//!
//! Mekanisme (TERAMATI): server memilih `rand() & 0xff` →
//! `rs+0xc66`, mengirim `[0x0c][strlen(key)+1][key+NUL]` rel8;
//! client membalas `[0x0c][40][serial 40 hex]`; server
//! `strcmp(serial, record[idx].serial)` case-sensitive. Jalur NPC:
//! serial `"NPC"` (buffer dinolkan, len 3 ikut lolos) + gate
//! maxnpc. Serial salah → authType 0 + state 2, tanpa ban.

/// Byte mentah tabel (256 × 0x60), persis isi binary.
static AUTH_TABLE: &[u8] = include_bytes!("../../../re/phase4/phase5-static/auth-table.bin");

/// Stride satu record tabel.
pub const AUTH_RECORD_STRIDE: usize = 0x60;
/// Jumlah record tabel.
pub const AUTH_TABLE_LEN: usize = 256;
/// Panjang serial hex.
pub const AUTH_SERIAL_LEN: usize = 40;

/// Key record `index` (tanpa NUL terminator).
pub fn auth_key(index: u8) -> &'static [u8] {
    let base = usize::from(index) * AUTH_RECORD_STRIDE;
    let field = &AUTH_TABLE[base..base + 32];
    let len = field.iter().position(|b| *b == 0).unwrap_or(32);
    &field[..len]
}

/// Serial record `index` (40 byte hex uppercase).
pub fn auth_serial(index: u8) -> &'static [u8] {
    let base = usize::from(index) * AUTH_RECORD_STRIDE + 0x20;
    &AUTH_TABLE[base..base + AUTH_SERIAL_LEN]
}

/// Paket S→C `[0x0c][len][key+NUL]` untuk `index`
/// (`len = strlen(key)+1`, TERAMATI pengirim `80713b0`).
pub fn auth_key_packet(index: u8) -> Vec<u8> {
    let key = auth_key(index);
    let mut packet = Vec::with_capacity(key.len() + 3);
    packet.push(0x0c);
    packet.push((key.len() + 1) as u8);
    packet.extend_from_slice(key);
    packet.push(0);
    packet
}

/// Apakah `serial` cocok dengan record `index` (`strcmp`
/// case-sensitive TERAMATI; serial wire tepat 40 hex).
pub fn validate_serial(index: u8, serial: &[u8]) -> bool {
    serial == auth_serial(index)
}

/// Apakah serial adalah jalur NPC (`"NPC"` + NUL pada buffer
/// dinolkan — len 3 `"NPC"` dan len 4 `"NPC\0"` sama-sama lolos
/// banding 4 byte TERAMATI).
pub fn is_npc_serial(serial: &[u8]) -> bool {
    serial == b"NPC" || serial == b"NPC\0"
}

/// Parse paket C→S `[0x0c][len][serial]`: kembalikan byte serial
/// tepat `len` byte. `None` bila bukan paket 0x0c / terpotong.
pub fn parse_serial_packet(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 2 || packet[0] != 0x0c {
        return None;
    }
    let len = usize::from(packet[1]);
    packet.get(2..2 + len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn table_shape_and_records() {
        assert_eq!(AUTH_TABLE.len(), AUTH_TABLE_LEN * AUTH_RECORD_STRIDE);
        assert_eq!(auth_key(0), b"3605359F5AE3211");
        assert_eq!(auth_serial(0), b"3DFFB73BB4D79E532F4873C0BB160178448E8E30");
        assert_eq!(auth_key(255), b"15F838D177F569DC");
        assert_eq!(auth_serial(255), b"38ADAAD5DF8775AEEF22B865506D1341C2A1DA57");
        // Cross-check capture Fase 4d (indeks 222 + 157).
        assert_eq!(auth_key(222), b"1A225ABA6331145A");
        assert_eq!(auth_serial(222), b"47AAB47FDB2E89FC10B80C12ECC54A4E753246DF");
        assert_eq!(auth_key(157), b"42073B237757DE1");
        assert_eq!(auth_serial(157), b"1C0C28D8394A31F5D08E3D098D6C08233A09BB2A");
        let mut keys = HashSet::new();
        let mut serials = HashSet::new();
        for i in 0..=255u8 {
            let key = auth_key(i);
            assert!((13..=16).contains(&key.len()), "key len idx {i}");
            assert!(key.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));
            assert!(keys.insert(key.to_vec()));
            let serial = auth_serial(i);
            assert_eq!(serial.len(), 40);
            assert!(serial.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));
            assert!(serials.insert(serial.to_vec()));
        }
    }

    #[test]
    fn key_packet_and_validation() {
        // Indeks 2: key 16 char -> len 17 (TERAMATI capture len=17).
        let packet = auth_key_packet(2);
        assert_eq!(packet[0], 0x0c);
        assert_eq!(packet[1], 17);
        assert_eq!(&packet[2..18], b"226B4F982407735D");
        assert_eq!(packet[18], 0);
        // Indeks 16: key 13 char -> len 14.
        assert_eq!(auth_key_packet(16)[1], 14);
        assert!(validate_serial(2, auth_serial(2)));
        assert!(!validate_serial(2, auth_serial(3)));
        assert!(!validate_serial(2, b"f8a72cd3326708ac5fac9571759db6e305e2ab8e"));
        // Parse paket serial C->S.
        let mut wire = vec![0x0c, 40];
        wire.extend_from_slice(auth_serial(2));
        assert_eq!(parse_serial_packet(&wire), Some(auth_serial(2)));
        assert_eq!(parse_serial_packet(&[0x0c, 40, 1, 2]), None);
        assert_eq!(parse_serial_packet(&[0x0b, 0]), None);
        assert!(is_npc_serial(b"NPC"));
        assert!(is_npc_serial(b"NPC\0"));
        assert!(!is_npc_serial(b"NPCX"));
    }
}
