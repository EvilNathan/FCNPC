//! SHA-1 (FIPS 180-1) — implementasi kecil dalam crate.
//!
//! Dibutuhkan handshake security-ON (`handshake.rs` langkah 5–6):
//! paket `0x0f` membawa `SHA1(ip, port, [rakPeer+0xd85] 20 B)` dan paket
//! `0x10` diverifikasi terhadap `SHA1(ip,port,[0xd85])` atau
//! `SHA1(ip,port,[0xd99])`. **TERAMATI** dari decompile `0x80742d0` /
//! `0x8071e40` (`re/probe-crate2/handshake-8073280.md` §6).
//!
//! Urutan byte input SHA-1 di sini mengikuti pemakaian di handshake:
//! IP u32 (4 byte, urutan byte sebagaimana diterima dari socket =
//! little-endian host), lalu port u16 LE, lalu 20 byte materi.
//! Fungsi ini sendiri adalah SHA-1 standar; pemakaian urutan itu
//! didokumentasikan di `handshake.rs`.

/// Hitung digest SHA-1 (20 byte) dari `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// SHA-1 atas `ip (u32 LE) || port (u16 LE) || material (20 B)`.
///
/// Urutan ini adalah cara handshake server membangun input hash
/// (`0x80742d0`: SHA1(ip, port, [rakPeer+0xd85]) — **TERAMATI** bahwa
/// ketiga komponen itu di-hash; urutan byte ip/port mengikuti
/// representasi socket (LE host), didokumentasikan sebagai asumsi
/// yang masih perlu validasi wire di Fase 4).
pub fn sha1_ip_port_material(ip: u32, port: u16, material: &[u8; 20]) -> [u8; 20] {
    let mut input = Vec::with_capacity(26);
    input.extend_from_slice(&ip.to_le_bytes());
    input.extend_from_slice(&port.to_le_bytes());
    input.extend_from_slice(material);
    sha1(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_empty_vector() {
        // FIPS 180-1: SHA1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709.
        assert_eq!(
            sha1(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef,
                0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
            ]
        );
    }

    #[test]
    fn sha1_abc_vector() {
        // FIPS 180-1: SHA1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d.
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25,
                0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
    }

    #[test]
    fn sha1_long_message_vector() {
        // FIPS 180-1: SHA1("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a,
                0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1
            ]
        );
    }

    #[test]
    fn sha1_ip_port_material_is_plain_sha1_of_concatenation() {
        let material = [0x11u8; 20];
        let digest = sha1_ip_port_material(0x0100007F, 7777, &material);
        let mut input = Vec::new();
        input.extend_from_slice(&0x0100007Fu32.to_le_bytes());
        input.extend_from_slice(&7777u16.to_le_bytes());
        input.extend_from_slice(&material);
        assert_eq!(digest, sha1(&input));
        assert_ne!(digest, sha1(b""));
    }
}
