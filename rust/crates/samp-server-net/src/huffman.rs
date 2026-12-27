//! `WriteCompressedStr` = `StringCompressor::EncodeString` — **TERAMATI**
//! (`re/probe-crate2/write-compressed-str.md`).
//!
//! Huffman RakNet stock: tabel frekuensi Inggris 256 u32 identik dengan
//! stock (037 @`0x8180560`, 03DL @`0x818d580`; digenerate ke
//! `freq_table.rs` dari `lib/RakNet/Source/StringCompressor.cpp`).
//!
//! Format (TERAMATI):
//! ```text
//! WriteCompressed<u16>(bitLength) + HuffmanBits(bitLength)
//! ```
//! bitLength termasuk padding byte-align. Prefix `WriteCompressed<u16>(L)`:
//! L≥256 → `0`+16 bit (low byte lalu high byte, MSB-first tiap byte);
//! 16–255 → `10`+8 bit; <16 → `11`+4 bit.
//!
//! Pohon Huffman (stock `DS_HuffmanEncodingTree.cpp`):
//! insert SEBELUM elemen pertama dengan bobot >= bobot baru (seri:
//! pendatang didahulukan), pop dua terkecil dari depan, left=lesser
//! (pop pertama), right=greater, bobot 0 → 1; kode = jalan daun→root
//! (left=0, right=1) lalu dibalik.
//!
//! `EncodeArray`: gabung kode tiap byte, padding ke kelipatan 8 bit
//! dengan `remainingBits` bit pertama dari kode pertama (scan byte
//! 0..255) yang bitLength > remainingBits; padding MASUK hitungan
//! bitLength.
//!
//! `EncodeString`: NULL → `WriteCompressed<u16>(0)` (bit `110000`);
//! else `WriteCompressed<u16>(bitLength)` + bit Huffman.
//!
//! **Decode** (`StringCompressor::DecodeString`, TERAMATI Fase 4b
//! §2.6): baca prefix `WriteCompressed<u16>(bitLength)`, walk bit
//! 0=left/1=right sampai leaf, emit byte, reset ke root; padding
//! byte-align adalah prefix symbol berikutnya yang belum mencapai
//! leaf sehingga tidak menghasilkan karakter ekstra. `bitLength`
//! melebihi unread bits → tolak. Vektor uji: `"Hi"` →
//! `84 1f 08 80` round-trip.
//!
//! Caller encode: RPC 44/84/61/36/58 (TERAMATI,
//! write-compressed-str.md §3).
//!
//! Bit ditulis MSB-first per byte memakai `BitStream` crate 1
//! (`write_bool` / `write_bits`), jadi urutan bit eksak; byte absolut
//! di wire tergantung posisi bit field dalam RPC (field tidak
//! byte-aligned) — caveat §4.4 laporan probe.

use crate::freq_table::ENGLISH_FREQUENCIES;
use samp_server_protocol::BitStream;
use std::sync::OnceLock;

/// Satu kode Huffman: bit kode (di bit rendah `len`, dibaca MSB-first)
/// + panjang bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuffmanCode {
    /// Bit kode di `len` bit rendah; bit pertama kode = bit `len-1`.
    pub bits: u32,
    /// Panjang kode dalam bit (3..16, TERAMATI).
    pub len: u8,
}

/// Pohon Huffman + tabel kode, dibangun sekali dari tabel frekuensi.
struct HuffmanTree {
    nodes: Vec<Node>,
    root: usize,
    codes: [HuffmanCode; 256],
}

fn tree() -> &'static HuffmanTree {
    static TREE: OnceLock<HuffmanTree> = OnceLock::new();
    TREE.get_or_init(build_tree)
}

/// Tabel kode Huffman untuk 256 byte.
fn codes() -> &'static [HuffmanCode; 256] {
    &tree().codes
}

#[derive(Debug, Clone)]
struct Node {
    /// `Some(byte)` untuk daun, `None` untuk simpul dalam.
    value: Option<u8>,
    weight: u32,
    left: Option<usize>,
    right: Option<usize>,
    parent: Option<usize>,
}

fn build_tree() -> HuffmanTree {
    // Bangun pohon persis stock: insert sebelum elemen pertama dengan
    // bobot >= bobot baru; pop dua terkecil dari depan.
    let mut nodes: Vec<Node> = Vec::with_capacity(511);
    let mut list: Vec<usize> = Vec::with_capacity(256); // indeks, urut naik bobot
    let mut leaf_of = [0usize; 256];
    for byte in 0..256u16 {
        let weight = {
            let w = ENGLISH_FREQUENCIES[byte as usize];
            if w == 0 {
                1
            } else {
                w
            }
        };
        nodes.push(Node {
            value: Some(byte as u8),
            weight,
            left: None,
            right: None,
            parent: None,
        });
        let idx = nodes.len() - 1;
        leaf_of[byte as usize] = idx;
        let pos = list
            .iter()
            .position(|&e| nodes[e].weight >= weight)
            .unwrap_or(list.len());
        list.insert(pos, idx);
    }
    // Gabung sampai satu simpul tersisa (akar).
    loop {
        let lesser = list.remove(0);
        let greater = list.remove(0);
        let weight = nodes[lesser].weight + nodes[greater].weight;
        nodes.push(Node {
            value: None,
            weight,
            left: Some(lesser),
            right: Some(greater),
            parent: None,
        });
        let idx = nodes.len() - 1;
        nodes[lesser].parent = Some(idx);
        nodes[greater].parent = Some(idx);
        if list.is_empty() {
            break;
        }
        let pos = list
            .iter()
            .position(|&e| nodes[e].weight >= weight)
            .unwrap_or(list.len());
        list.insert(pos, idx);
    }
    // Kode tiap byte: jalan daun→root (left=0, right=1), lalu dibalik.
    // Akar = simpul terakhir yang dibuat (satu-satunya yang tersisa).
    let root = nodes.len() - 1;
    let mut out = [HuffmanCode { bits: 0, len: 0 }; 256];
    for byte in 0..256usize {
        let mut bits: u32 = 0;
        let mut len: u8 = 0;
        let mut cur = leaf_of[byte];
        let mut path: Vec<u8> = Vec::new();
        while cur != root {
            let parent = nodes[cur].parent.expect("daun harus punya parent");
            let bit = if nodes[parent].left == Some(cur) { 0 } else { 1 };
            path.push(bit);
            cur = parent;
        }
        path.reverse();
        for &bit in &path {
            bits = (bits << 1) | u32::from(bit);
            len += 1;
        }
        out[byte] = HuffmanCode { bits, len };
    }
    HuffmanTree {
        nodes,
        root,
        codes: out,
    }
}

/// Kode Huffman satu byte (untuk test / inspeksi).
pub fn huffman_code(byte: u8) -> HuffmanCode {
    codes()[byte as usize]
}

/// Panjang kode minimum dan maksimum atas seluruh 256 byte
/// (TERAMATI: min 3, max 16).
pub fn code_length_range() -> (u8, u8) {
    let mut min = u8::MAX;
    let mut max = 0u8;
    for c in codes().iter() {
        min = min.min(c.len);
        max = max.max(c.len);
    }
    (min, max)
}

/// Tulis bit-bit kode (MSB-first) ke BitStream.
fn write_code(bs: &mut BitStream, code: HuffmanCode) {
    for i in (0..code.len).rev() {
        let bit = (code.bits >> i) & 1 == 1;
        bs.write_bool(bit);
    }
}

/// `WriteCompressed<u16>(L)` — prefix raw (TERAMATI, §4.2).
///
/// L disimpan little-endian di memori; bit ditulis MSB-first per byte.
fn write_compressed_u16_prefix(bs: &mut BitStream, len: u16) {
    if len >= 256 {
        // `0` + 16 bit: low byte MSB-first, lalu high byte MSB-first.
        bs.write_bool(false);
        bs.write_bits(&len.to_le_bytes(), 16, true);
    } else if len >= 16 {
        // `10` + 8 bit low byte MSB-first.
        bs.write_bool(true);
        bs.write_bool(false);
        bs.write_bits(&[len as u8], 8, true);
    } else {
        // `11` + 4 bit low nibble MSB-first.
        bs.write_bool(true);
        bs.write_bool(true);
        bs.write_bits(&[len as u8], 4, true);
    }
}

/// `StringCompressor::EncodeArray` (TERAMATI): gabung kode tiap byte,
/// lalu padding ke kelipatan 8 bit dengan `remainingBits` bit pertama
/// dari kode pertama (scan byte 0..255) yang bitLength > remainingBits.
/// Padding MASUK hitungan bitLength. Mengembalikan jumlah bit total
/// (termasuk padding).
fn encode_array(bs: &mut BitStream, input: &[u8]) -> u16 {
    let table = codes();
    let mut bit_len: u16 = 0;
    for &b in input {
        write_code(bs, table[b as usize]);
        bit_len += u16::from(table[b as usize].len);
    }
    if !bit_len.is_multiple_of(8) {
        let remaining = 8 - (bit_len % 8);
        for code in table.iter() {
            if u16::from(code.len) > remaining {
                // Tulis `remaining` bit pertama kode kandidat.
                for i in (0..remaining).rev() {
                    // Bit ke-`i` dari belakang dihitung dari ujung kode:
                    // bit pertama kode = bit `len-1`; bit ke-k (0-based
                    // dari depan) = bit `len-1-k`.
                    let shift = u16::from(code.len) - 1 - (remaining - 1 - i);
                    let bit = (code.bits >> shift) & 1 == 1;
                    bs.write_bool(bit);
                }
                bit_len += remaining;
                break;
            }
        }
    }
    bit_len
}

/// `WriteCompressedStr` / `StringCompressor::EncodeString` (TERAMATI).
///
/// `None` = string NULL → `WriteCompressed<u16>(0)` (bit `110000`).
/// `Some(s)` = encode `s` (tanpa NUL terminator; `charsToWrite =
/// strlen`, seperti open.mp `EncodeString(data, len+1)`).
///
/// Mengembalikan byte field bila field mulai di batas byte (urutan bit
/// eksak; byte absolut di wire tergantung posisi bit field dalam RPC).
pub fn encode_compressed_str(input: Option<&[u8]>) -> Vec<u8> {
    let mut bs = BitStream::new();
    match input {
        None => write_compressed_u16_prefix(&mut bs, 0),
        Some(s) => {
            // EncodeArray dulu ke stream sementara untuk menghitung
            // bitLength (termasuk padding), seperti binary (tmp BitStream).
            let mut tmp = BitStream::new();
            let bit_len = encode_array(&mut tmp, s);
            write_compressed_u16_prefix(&mut bs, bit_len);
            bs.write_bits(tmp.as_bytes(), u32::from(bit_len), true);
        }
    }
    bs.as_bytes().to_vec()
}

/// Baca prefix `WriteCompressed<u16>` (kebalikan
/// `write_compressed_u16_prefix`): bit pertama 0 → 16 bit
/// (low byte MSB-first, lalu high byte); `10` → 8 bit; `11` → 4 bit.
fn read_compressed_u16_prefix(bs: &mut BitStream) -> Option<u16> {
    if !bs.read_bool()? {
        // `0` + 16 bit.
        let v = bs.read_bits_u32(16, true)?;
        Some(v as u16)
    } else if !bs.read_bool()? {
        // `10` + 8 bit.
        let v = bs.read_bits_u32(8, true)?;
        Some(v as u16)
    } else {
        // `11` + 4 bit.
        let v = bs.read_bits_u32(4, true)?;
        Some(v as u16)
    }
}

/// `StringCompressor::DecodeString` (TERAMATI Fase 4b §2.6):
/// baca prefix bitLength, walk bit 0=left/1=right sampai leaf,
/// emit byte, reset ke root. Padding byte-align tidak menghasilkan
/// karakter ekstra (walk berakhir di tengah pohon).
///
/// `None` bila: prefix tidak terbaca, `bitLength` melebihi unread
/// bits, atau bit habis sebelum bitLength terpenuhi.
/// bitLength 0 (NULL / string kosong) → `Some(vec![])` — NULL dan
/// "" tidak bisa dibedakan di wire.
pub fn decode_compressed_str(bs: &mut BitStream) -> Option<Vec<u8>> {
    let bit_len = read_compressed_u16_prefix(bs)?;
    if u32::from(bit_len) > bs.bits_used() - bs.read_offset() {
        return None; // bit_len melebihi unread bits -> tolak
    }
    let tree = tree();
    let mut out = Vec::new();
    let mut cur = tree.root;
    for _ in 0..bit_len {
        let bit = bs.read_bool()?;
        cur = if bit {
            tree.nodes[cur].right?
        } else {
            tree.nodes[cur].left?
        };
        if let Some(byte) = tree.nodes[cur].value {
            out.push(byte);
            cur = tree.root;
        }
    }
    Some(out)
}

/// Decode field `WriteCompressedStr` dari byte mentah (field mulai
/// di batas byte). Kebalikan `encode_compressed_str`.
pub fn decode_compressed_str_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut bs = BitStream::from_bytes(data, true);
    decode_compressed_str(&mut bs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freq_table_has_256_entries() {
        assert_eq!(ENGLISH_FREQUENCIES.len(), 256);
        // Spot-check nilai yang TERAMATI di laporan probe §1.
        assert_eq!(ENGLISH_FREQUENCIES[b'\n' as usize], 722);
        assert_eq!(ENGLISH_FREQUENCIES[b' ' as usize], 11084);
        assert_eq!(ENGLISH_FREQUENCIES[b'a' as usize], 3611);
        assert_eq!(ENGLISH_FREQUENCIES[b'e' as usize], 5870);
    }

    #[test]
    fn huffman_codes_match_probe_vectors() {
        // Kode TERAMATI (write-compressed-str.md §4.4).
        assert_eq!(huffman_code(b'H'), HuffmanCode { bits: 0b011111000, len: 9 });
        assert_eq!(huffman_code(b'e'), HuffmanCode { bits: 0b000, len: 3 });
        assert_eq!(huffman_code(b' '), HuffmanCode { bits: 0b111, len: 3 });
        assert_eq!(huffman_code(b'l'), HuffmanCode { bits: 0b10010, len: 5 });
        assert_eq!(huffman_code(b'o'), HuffmanCode { bits: 0b1000, len: 4 });
        assert_eq!(
            huffman_code(b'!'),
            HuffmanCode {
                bits: 0b0101011101,
                len: 10
            }
        );
    }

    #[test]
    fn code_length_min_3_max_16() {
        assert_eq!(code_length_range(), (3, 16));
    }

    #[test]
    fn encode_hi_vector() {
        // "Hi" -> 26 bit -> 84 1f 08 80 (TERAMATI §4.4).
        assert_eq!(encode_compressed_str(Some(b"Hi")), vec![0x84, 0x1f, 0x08, 0x80]);
    }

    #[test]
    fn encode_hello_vector() {
        // "Hello" -> 42 bit -> 88 1f 02 52 85 40 (TERAMATI §4.4).
        assert_eq!(
            encode_compressed_str(Some(b"Hello")),
            vec![0x88, 0x1f, 0x02, 0x52, 0x85, 0x40]
        );
    }

    #[test]
    fn encode_test_vector() {
        // "Test" -> 34 bit -> 86 2a 43 76 80 (TERAMATI §4.4).
        assert_eq!(
            encode_compressed_str(Some(b"Test")),
            vec![0x86, 0x2a, 0x43, 0x76, 0x80]
        );
    }

    #[test]
    fn encode_empty_and_null_are_110000() {
        // "" dan NULL -> bit `110000` -> byte 0xC0 (TERAMATI §4.4).
        assert_eq!(encode_compressed_str(Some(b"")), vec![0xC0]);
        assert_eq!(encode_compressed_str(None), vec![0xC0]);
    }

    #[test]
    fn encode_long_string_uses_17_bit_prefix() {
        // String panjang -> bitLength >= 256 -> prefix `0` + 16 bit.
        // 64× 'e' (3 bit) = 192 bit -> prefix 10 bit (16..255).
        let s = vec![b'e'; 64];
        let out = encode_compressed_str(Some(&s));
        // bitLength 192 -> prefix `10` + 0xC0, lalu 192 bit Huffman.
        // Total 202 bit -> 26 byte (ceil(202/8)=26, byte terakhir 2 bit).
        assert_eq!(out.len(), 26);
        // Bit pertama: `10` + `11000000` (192) -> byte pertama 0xB0.
        assert_eq!(out[0], 0xB0);
        // 100× 'e' = 300 bit Huffman; padding ke kelipatan 8 bit (+4)
        // MASUK hitungan bitLength (TERAMATI §4.4) -> bitLength 304.
        // Total = prefix 17 bit + 304 bit = 321 bit -> 41 byte.
        let s2 = vec![b'e'; 100];
        let out2 = encode_compressed_str(Some(&s2));
        assert_eq!(out2.len(), 41);
        // Prefix `0` + low byte 48 (0x30 = 00110000, 304 & 0xFF) +
        // high byte 1 (00000001): bit 0..7 = 0,0,0,1,1,0,0,0 -> 0x18;
        // bit 8..15 = 0,0,0,0,0,0,0,0 -> 0x00 (bit ke-16 = 1 mulai
        // byte ke-2).
        assert_eq!(out2[0], 0x18);
        assert_eq!(out2[1], 0x00);
    }

    #[test]
    fn decode_hi_vector_roundtrip() {
        // Vektor WAJIB Fase 4b §2.6: "Hi" -> 84 1f 08 80 round-trip.
        assert_eq!(
            decode_compressed_str_bytes(&[0x84, 0x1f, 0x08, 0x80]).as_deref(),
            Some(&b"Hi"[..])
        );
        assert_eq!(
            decode_compressed_str_bytes(&encode_compressed_str(Some(b"Hi"))).as_deref(),
            Some(&b"Hi"[..])
        );
    }

    #[test]
    fn decode_known_vectors() {
        assert_eq!(
            decode_compressed_str_bytes(&[0x88, 0x1f, 0x02, 0x52, 0x85, 0x40]).as_deref(),
            Some(&b"Hello"[..])
        );
        assert_eq!(
            decode_compressed_str_bytes(&[0x86, 0x2a, 0x43, 0x76, 0x80]).as_deref(),
            Some(&b"Test"[..])
        );
        // NULL / "" -> bit `110000` -> decode kosong.
        assert_eq!(decode_compressed_str_bytes(&[0xC0]).as_deref(), Some(&b""[..]));
    }

    #[test]
    fn decode_roundtrip_longer_strings() {
        let cases: Vec<Vec<u8>> = vec![
            b"Hello, San Andreas!".to_vec(),
            b"The quick brown fox jumps over the lazy dog".to_vec(),
            vec![b'e'; 100], // prefix 17-bit (bitLength >= 256)
            vec![b'a'; 17],  // prefix 10-bit
            (0u8..=255).collect(), // semua nilai byte
            b"Farhan 12345 !@#$%^&*()".to_vec(),
            b"a".to_vec(),
            b"ab".to_vec(),
        ];
        for case in cases {
            let enc = encode_compressed_str(Some(&case));
            let dec = decode_compressed_str_bytes(&enc);
            assert_eq!(dec.as_deref(), Some(&case[..]), "case len {}", case.len());
        }
    }

    #[test]
    fn decode_rejects_bitlen_beyond_unread_bits() {
        // Prefix menyatakan bitLength besar tapi data terpotong.
        let enc = encode_compressed_str(Some(b"Hello, San Andreas!"));
        let truncated = &enc[..enc.len() - 2];
        assert_eq!(decode_compressed_str_bytes(truncated), None);
        // Prefix `0`+16 bit = 0xFFFF bitLength, tanpa data.
        assert_eq!(decode_compressed_str_bytes(&[0x7f, 0xff, 0x80]), None);
        // Data kosong -> prefix tidak terbaca.
        assert_eq!(decode_compressed_str_bytes(&[]), None);
    }

    #[test]
    fn decode_consumes_only_field_bits() {
        // Field di tengah stream: sesudah decode, read_offset tepat
        // di akhir field (prefix + bitLength).
        let mut bs = BitStream::new();
        let enc = encode_compressed_str(Some(b"Hi"));
        bs.write_bytes(&enc);
        bs.write_u8(0x42);
        let mut rd = BitStream::from_bytes(bs.as_bytes(), true);
        assert_eq!(decode_compressed_str(&mut rd).as_deref(), Some(&b"Hi"[..]));
        // "Hi": prefix 10 bit (bitLength 16) + 16 bit = 26 bit.
        assert_eq!(rd.read_offset(), 26);
    }
}
