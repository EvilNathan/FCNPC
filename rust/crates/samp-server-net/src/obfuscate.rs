//! De-obfuskasi paket masuk RakNet — **TERAMATI**
//! (`re/probe-crate2/handshake-8073280.md` §7.1, fungsi `0x808ca90` /
//! `0x808ca20` / `0x808c9f0`, 037; 03DL setara).
//!
//! Format kawat paket RakNet ke server:
//! ```text
//! [1 byte checksum][payload ter-obfuskasi]
//! ```
//! - Tiap byte payload `i`: kunci = `0` bila `i` genap, `port_byte`
//!   bila `i` ganjil; `b = SBOX[b ^ kunci]`.
//! - `port_byte` = byte rendah `(server_port ^ 0xFFFFCCCC)`
//!   = `(port & 0xFF) ^ 0xCC` (diset `0x808cb10`).
//! - checksum = XOR atas `(byte & 0xAA)` seluruh payload
//!   ter-de-obfuskasi; harus == byte wire 0, bila tidak cocok → drop.
//!
//! S-box 256 byte @ `0x8180460` (037) / `0x818d480` (03DL), identik di
//! kedua binary. File disalin verbatim ke `data/sbox-8180460.bin` dan
//! di-embed dengan `include_bytes!` — **JANGAN** hardcode S-box dari
//! ingatan.
//!
//! Paket query (`"SAMP..."`) TIDAK ter-obfuskasi — demux query dulu
//! sebelum de-obfuskasi (lihat `server.rs`). Balasan server TERAMATI
//! dikirim jelas (tidak ter-obfuskasi), jadi fungsi obfuskasi balik di
//! sini HANYA helper test/harness, berlabel INFERENSI/BELUM TERBUKTI,
//! dan JANGAN dipakai di jalur kirim.

/// S-box 256 byte @ `0x8180460` — salinan file
/// `re/probe-crate2/sbox-8180460.bin`.
///
/// SHA-256 salinan (terverifikasi `cmp` + `sha256sum` saat penyalinan):
/// `4d30544d89af41d2269dfc9f683449791f860aa9cf27737ef559bb4a9d1d6f54`.
pub const SBOX: &[u8; 256] = include_bytes!("../data/sbox-8180460.bin");

/// Byte kunci de-obfuskasi dari port server (TERAMATI, `0x808cb10`):
/// byte rendah `(port ^ 0xFFFFCCCC)` = `(port & 0xFF) ^ 0xCC`.
pub fn port_byte(server_port: u16) -> u8 {
    (server_port as u8) ^ 0xCC
}

/// Checksum paket (TERAMATI, `0x808c9f0`): XOR atas `(byte & 0xAA)`
/// seluruh payload ter-de-obfuskasi.
pub fn checksum(payload: &[u8]) -> u8 {
    payload.iter().fold(0u8, |acc, &b| acc ^ (b & 0xAA))
}

/// De-obfuskasi payload (tanpa byte checksum): `b = SBOX[b ^ kunci]`,
/// kunci selang-seling `0` / `port_byte` (TERAMATI, `0x808ca20`).
pub fn deobfuscate_payload(obfuscated: &[u8], port_byte: u8) -> Vec<u8> {
    obfuscated
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let key = if i % 2 == 0 { 0 } else { port_byte };
            SBOX[(b ^ key) as usize]
        })
        .collect()
}

/// De-obfuskasi satu datagram wire lengkap `[checksum][payload]`.
///
/// Mengembalikan `None` bila panjang < 1 atau checksum tidak cocok
/// (paket di-drop diam-diam — TERAMATI, `0x808ca90` return 0).
pub fn deobfuscate_wire(wire: &[u8], port_byte: u8) -> Option<Vec<u8>> {
    if wire.is_empty() {
        return None;
    }
    let payload = deobfuscate_payload(&wire[1..], port_byte);
    if checksum(&payload) != wire[0] {
        return None;
    }
    Some(payload)
}

/// Tabel invers S-box (dibangun sekali dari `SBOX`).
fn inverse_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    for (i, &v) in SBOX.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    inv
}

/// Obfuskasi balik (invers S-box + kunci sama) — **INFERENSI /
/// BELUM TERBUKTI, HANYA helper test/harness.**
///
/// Balasan server TERAMATI dikirim jelas (tidak ada referensi S-box
/// di jalur kirim), jadi fungsi ini JANGAN dipakai di jalur kirim.
/// Inversnya eksak secara matematis: wire byte =
/// `INV_SBOX[plain] ^ kunci`, sehingga `deobfuscate_payload` atas
/// hasilnya mengembalikan plaintext.
pub fn obfuscate_payload(plain: &[u8], port_byte: u8) -> Vec<u8> {
    let inv = inverse_sbox();
    plain
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let key = if i % 2 == 0 { 0 } else { port_byte };
            inv[b as usize] ^ key
        })
        .collect()
}

/// Bungkus plaintext menjadi datagram wire `[checksum][payload
/// ter-obfuskasi]` — **INFERENSI / BELUM TERBUKTI, HANYA helper
/// test/harness** (checksum dihitung client atas payload plaintext
/// sebelum obfuskasi — TERAMATI, §7.1).
pub fn obfuscate_wire(plain: &[u8], port_byte: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() + 1);
    out.push(checksum(plain));
    out.extend_from_slice(&obfuscate_payload(plain, port_byte));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_is_a_permutation_of_256_bytes() {
        // S-box @ 0x8180460 adalah permutasi (TERAMATI dari file).
        let mut seen = [false; 256];
        for &b in SBOX.iter() {
            assert!(!seen[b as usize], "duplikat S-box {b}");
            seen[b as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn port_byte_formula() {
        // (port & 0xFF) ^ 0xCC; mis. port 7777 (0x1E61) -> 0x61 ^ 0xCC = 0xAD.
        assert_eq!(port_byte(7777), 0x61 ^ 0xCC);
        assert_eq!(port_byte(7777), 0xAD);
        assert_eq!(port_byte(0), 0xCC);
    }

    #[test]
    fn checksum_xors_byte_and_0xaa() {
        assert_eq!(checksum(&[]), 0);
        assert_eq!(checksum(&[0xFF]), 0xAA);
        assert_eq!(checksum(&[0x07]), 0x02);
        assert_eq!(checksum(&[0x07, 0x08]), 0x02 ^ 0x08);
    }

    #[test]
    fn obfuscation_roundtrip_random_payloads() {
        // Round-trip dengan S-box asli, beberapa port + payload acak.
        let mut rng = crate::rng::SimpleRng::new(0xC0FFEE);
        for port in [7777u16, 0, 80, 65535] {
            let pb = port_byte(port);
            for len in [0usize, 1, 2, 3, 5, 13, 64, 255] {
                let mut plain = vec![0u8; len];
                rng.fill_bytes(&mut plain);
                let wire = obfuscate_wire(&plain, pb);
                assert_eq!(wire.len(), len + 1);
                assert_eq!(wire[0], checksum(&plain));
                let back = deobfuscate_wire(&wire, pb).expect("round-trip gagal");
                assert_eq!(back, plain, "port {port} len {len}");
            }
        }
    }

    #[test]
    fn bad_checksum_is_dropped() {
        let plain = [0x07, 0x00, 0x00, 0x00, 0x01];
        let mut wire = obfuscate_wire(&plain, port_byte(7777));
        assert!(deobfuscate_wire(&wire, port_byte(7777)).is_some());
        wire[0] ^= 0xFF; // rusak checksum
        assert_eq!(deobfuscate_wire(&wire, port_byte(7777)), None);
        // Byte payload rusak -> checksum (atas plaintext) ikut rusak.
        let mut wire2 = obfuscate_wire(&plain, port_byte(7777));
        let last = wire2.len() - 1;
        wire2[last] ^= 0x01;
        assert_eq!(deobfuscate_wire(&wire2, port_byte(7777)), None);
    }

    #[test]
    fn empty_wire_is_dropped() {
        assert_eq!(deobfuscate_wire(&[], port_byte(7777)), None);
    }

    #[test]
    fn deobfuscate_known_vector() {
        // Vektor tangan: payload [0x18, 0x6E, 0x3F] (cookie C-01),
        // port 7777 -> wire yang dibangun helper harus ter-de-obfuskasi
        // kembali ke payload yang sama.
        let plain = [0x18u8, 0x6E, 0x3F];
        let wire = obfuscate_wire(&plain, port_byte(7777));
        assert_eq!(deobfuscate_wire(&wire, port_byte(7777)).unwrap(), plain);
    }
}
