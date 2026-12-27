//! Kompresi chunk artwork 0.3DL — LZMA1 RAW (Fase 4c-C).
//!
//! Spesifikasi TERAMATI (`re/phase4/worker1-artwork-rpc.md` §1, call site
//! `0x80da1c0` → `LzmaCompress` SDK @`0x80e3c50`):
//! - LZMA1 **raw**: props byte `0x5d` (lc3 lp0 pb2) + dict `0x00010000`
//!   (65536) TIDAK dikirim di wire — client memakai props tetap
//!   `5d00000100` saat `LzmaUncompress`.
//! - `writeEndMark = 0` — stream TIDAK ditutup end marker; client
//!   mendekompresi dengan output size diketahui (arg1 `uncompSize`)
//!   dan menerima result 0 atau 6 (`SZ_ERROR_DATA` ditoleransi).
//! - Parameter encoder SDK: level 1, fb 32, fast mode (mf hc4),
//!   mc (depth) 16.
//! - Chunk 4096 byte independen: tiap chunk adalah stream LZMA baru.
//!
//! Implementasi memakai crate `lzma-rust` (pure Rust, port xz-for-java):
//! `LZMAWriter::new_no_header(.., use_end_marker=false)` memberi persis
//! raw stream tanpa end marker. Alternatif `xz2` (liblzma) ditolak:
//! raw encoder liblzma selalu menulis end marker (terbukti: python
//! `FORMAT_RAW` hasil liblzma `eof=True`, sedangkan hasil modul ini
//! `eof=False` sesudah decode penuh dengan ukuran diketahui).
//!
//! Verifikasi silang (test `python_format_raw_oracle`): output modul ini
//! didekompresi python `lzma` `FORMAT_RAW` filters
//! `[{id:LZMA1, dict_size:65536, lc:3, lp:0, pb:2}]` dengan output size
//! diketahui — semua vektor `re/phase4/w1-lzma-ref.py` lolos.
//!
//! Kesamaan byte-per-byte dengan encoder SDK asli **TERAMATI**
//! (Fase 7 W7-5b, test `sdk_byte_identical_vectors`): harness
//! `LzmaEnc` SDK (props `5d00000100`, level 1, fb 32, fast/hc4,
//! mc 16, writeEndMark=0) menghasilkan byte yang sama persis
//! dengan modul ini pada 29/29 vektor probe (termasuk chunk
//! artwork nyata + vektor stres). Caveat: SDK pembanding adalah
//! SDK modern (ip7z/7zip main), sedangkan SDK di dalam binary
//! samp03svr era 2018 — kesamaan terhadap binary adalah
//! **INFERENSI kuat** dari parameter call site yang sama +
//! kompatibilitas decode client yang sudah terbukti live
//! (Fase 6 artwork 3/3). Vs liblzma: prefix identik sampai
//! jendela flush akhir (selisih 5–6 byte = end marker liblzma).

use std::io::{Read, Write};

use lzma_rust::{CountingWriter, LZMA2Options, LZMAReader, LZMAWriter};

/// Ukuran dictionary LZMA artwork: 65536 (props5 `5d00000100`).
pub const ARTWORK_DICT_SIZE: u32 = 65536;
/// Props byte LZMA1: `(pb*5+lp)*9+lc = (2*5+0)*9+3 = 0x5d`.
pub const ARTWORK_PROPS_BYTE: u8 = 0x5d;
/// lc (literal context bits) — props TERAMATI.
pub const ARTWORK_LC: u32 = 3;
/// lp (literal position bits) — props TERAMATI.
pub const ARTWORK_LP: u32 = 0;
/// pb (position bits) — props TERAMATI.
pub const ARTWORK_PB: u32 = 2;
/// Nice length (fb) encoder SDK — TERAMATI `0x80da1c0` (fb=32).
pub const ARTWORK_NICE_LEN: u32 = 32;
/// Depth limit (mc) encoder SDK — TERAMATI (mc=16).
pub const ARTWORK_DEPTH_LIMIT: i32 = 16;

/// Opsi encoder persis parameter SDK di call site `0x80da1c0`:
/// level 1 (fast, hc4), fb 32, mc 16, dict 65536, lc3/lp0/pb2.
///
/// Tipe `EncodeMode`/`MFType` tidak diekspor ulang di root crate
/// `lzma-rust` 0.1.7 (modul `enc::encoder`/`lz` privat), jadi
/// mode fast + mf hc4 diambil dari preset 1 — sumber crate
/// terverifikasi menyetel `Fast`+`HC4` untuk preset ≤1
/// (`enc/lzma2_writer.rs`); test `sdk_byte_identical_vectors`
/// mengunci hasil byte-nya terhadap SDK asli.
fn artwork_options() -> LZMA2Options {
    let mut options = LZMA2Options::with_preset(1);
    options.dict_size = ARTWORK_DICT_SIZE;
    options.lc = ARTWORK_LC;
    options.lp = ARTWORK_LP;
    options.pb = ARTWORK_PB;
    options.nice_len = ARTWORK_NICE_LEN;
    options.depth_limit = ARTWORK_DEPTH_LIMIT;
    options
}

/// Kompres satu chunk artwork (maks 4096 byte di pemanggil) menjadi
/// stream LZMA1 raw tanpa header dan tanpa end marker.
///
/// Chunk kosong menghasilkan 5 byte flush range-coder (`00` ×5) —
/// sama seperti encoder SDK untuk input 0 byte sesudah flush.
pub fn compress_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer =
            LZMAWriter::new_no_header(CountingWriter::new(&mut out), &artwork_options(), false)
                .expect("LZMAWriter::new_no_header dengan opsi artwork selalu valid");
        writer
            .write_all(data)
            .expect("menulis ke Vec tidak pernah gagal");
        writer.finish().expect("finish ke Vec tidak pernah gagal");
    }
    out
}

/// Dekompresi stream LZMA1 raw artwork dengan output size diketahui
/// (persis cara client `LzmaUncompress` bekerja). Mengembalikan `None`
/// bila stream rusak / output tidak mencapai `uncompressed_size`.
///
/// Dipakai test round-trip internal; jalur produksi server tidak
/// mendekompresi chunk artwork.
pub fn decompress_chunk(data: &[u8], uncompressed_size: usize) -> Option<Vec<u8>> {
    if uncompressed_size == 0 {
        return Some(Vec::new());
    }
    let mut reader = LZMAReader::new(
        std::io::Cursor::new(data),
        uncompressed_size as u64,
        ARTWORK_LC,
        ARTWORK_LP,
        ARTWORK_PB,
        ARTWORK_DICT_SIZE,
        None,
    )
    .ok()?;
    let mut out = Vec::with_capacity(uncompressed_size);
    reader.read_to_end(&mut out).ok()?;
    if out.len() == uncompressed_size {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text4096() -> Vec<u8> {
        let unit = b"SA-MP 0.3DL artwork chunk test. ";
        let mut v = unit.repeat(128);
        v.truncate(4096);
        v
    }

    fn xorshift4096() -> Vec<u8> {
        let mut s: u32 = 0x1234_5678;
        let mut v = Vec::with_capacity(4096);
        for _ in 0..4096 {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            v.push((s >> 24) as u8);
        }
        v
    }

    fn head_hex(data: &[u8]) -> String {
        data.iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    }

    /// Vektor `re/phase4/w1-lzma-ref.py` (liblzma, dengan end marker)
    /// vs modul ini (tanpa end marker): head identik, ukuran lebih
    /// kecil tepat sebesar end marker + flush.
    #[test]
    fn vectors_match_python_ref_heads() {
        let zeros = compress_chunk(&vec![0u8; 4096]);
        assert_eq!(zeros.len(), 26, "liblzma 32 dengan end marker");
        assert_eq!(head_hex(&zeros), "00006ffdffffa3b7");

        let text = compress_chunk(&text4096());
        assert_eq!(text.len(), 61, "liblzma 66 dengan end marker");
        assert_eq!(head_hex(&text), "00299041a36991c1");

        let short = compress_chunk(&b"hello samp".repeat(10));
        assert_eq!(short.len(), 18, "liblzma 23 dengan end marker");

        let empty = compress_chunk(&[]);
        assert_eq!(empty.len(), 5, "liblzma 10 dengan end marker");
        assert!(empty.iter().all(|b| *b == 0));

        let one = compress_chunk(b"A");
        assert_eq!(one.len(), 6, "liblzma 11 dengan end marker");
    }

    #[test]
    fn internal_roundtrip_all_vectors() {
        let cases: Vec<Vec<u8>> = vec![
            vec![0u8; 4096],
            text4096(),
            b"hello samp".repeat(10),
            vec![],
            b"A".to_vec(),
            xorshift4096(),
            (0..=255u8).collect::<Vec<_>>().repeat(16),
        ];
        for data in cases {
            let compressed = compress_chunk(&data);
            let back = decompress_chunk(&compressed, data.len())
                .expect("round-trip internal harus berhasil");
            assert_eq!(back, data);
        }
    }

    /// Data tak-terkompresi menghasilkan output > 4096 — pemicu mode
    /// faithful-truncation di artwork pump (bug asli, SZ_ERROR 7).
    #[test]
    fn incompressible_chunk_exceeds_4096() {
        let compressed = compress_chunk(&xorshift4096());
        assert_eq!(compressed.len(), 4156);
        assert!(compressed.len() > 4096);
    }

    #[test]
    fn decompress_rejects_garbage() {
        assert!(decompress_chunk(&[0xff; 32], 100).is_none());
        // Stream valid tapi ukuran output yang diminta lebih besar.
        let compressed = compress_chunk(b"hello samp");
        assert!(decompress_chunk(&compressed, 9999).is_none());
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Byte-identical vs SDK LZMA asli (TERAMATI Fase 7 W7-5b):
    /// output `compress_chunk` sama persis dengan `LzmaEnc`
    /// (props `5d00000100`, level 1, fb 32, fast/hc4, mc 16,
    /// writeEndMark=0) pada vektor harness `/tmp/lzmasdk`
    /// (29/29 vektor identik saat probe; subset yang inputnya
    /// dapat direkonstruksi di sini dikunci permanen).
    #[test]
    fn sdk_byte_identical_vectors() {
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            (
                "zeros4096",
                vec![0u8; 4096],
                "00006ffdffffa3b7ff473e481572396151b89228e6a3849e2946",
            ),
            (
                "text4096",
                text4096(),
                "00299041a36991c1b5718d477b5e0b0407ab7c465a0e56da6b00b3a23a1f4d1878eeb5dbbef166e69b8cefda213fd686bc984a63048c5d4554965b7500",
            ),
            (
                "short100",
                b"hello samp".repeat(10),
                "00341949db855c6399d264e8603da3400000",
            ),
            ("empty", vec![], "0000000000"),
            ("one", b"A".to_vec(), "00207ffc0000"),
            (
                "seq4096",
                (0..4096).map(|i| (i & 0xff) as u8).collect(),
                "00000052500a84f99bb28021a969d627e03e065a5f048d53d404ba39570509c15524de9db871593160a19ff96f4973f2c8ea8cba1a8b29692180fe338366af466dec9e898a0b83f03c0e898e3fed5fe79e90d91cff32f4b2e03951b2d21415b4c571badb06e3799a9fbb38c1b000ac930baa0619031208155b9bc848f0322efe2da087c8f0a4e0d251eb8d675692b24d84c5f18631df6a625bc2792dd9f73c73ba747407d83ca9562224a166f85a845f3067d2f64b492e7f20ebdbf8100e947877c73f6befb4cd95e26ff6446e06cf0b821acbdb7af0578d98ff90c03ee6c1124175ee032896eb13fba728ccaf32bba40e25f258b0ded8561c66f0e21b37e346ef00",
            ),
            (
                "rep4096",
                b"abcd".repeat(1024),
                "00309888984c02189d090e1ffd85959013e3a687b075c64700ba8fd622774e",
            ),
            (
                "ff4096",
                vec![0xffu8; 4096],
                "007feffbbffea3b15ee5f83fb2aa2655f868704170150e2418cf",
            ),
            ("zeros100", vec![0u8; 100], "00006ea0457800"),
        ];
        for (name, data, expected_hex) in cases {
            assert_eq!(
                compress_chunk(&data),
                hex_bytes(expected_hex),
                "vektor SDK {name}"
            );
        }
    }

    /// Oracle eksternal: python `lzma` FORMAT_RAW harus bisa
    /// mendekompresi output Rust dengan output size diketahui, dan
    /// `eof` harus False (bukti tidak ada end marker).
    ///
    /// Test dilewati hanya bila `python3` tidak ada di PATH (lingkungan
    /// dev Fase 4c punya python3; CI tanpa python tidak menggagalkan
    /// suite — round-trip internal di atas tetap menjaga codec).
    #[test]
    fn python_format_raw_oracle() {
        use std::process::Command;

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("zeros4096", vec![0u8; 4096]),
            ("text4096", text4096()),
            ("short100", b"hello samp".repeat(10)),
            ("empty", vec![]),
            ("one", b"A".to_vec()),
            ("xorshift4096", xorshift4096()),
        ];
        let dir = std::env::temp_dir().join(format!("samp-lzma-oracle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("buat dir temp oracle");
        let mut manifest = String::new();
        for (name, data) in &cases {
            let compressed = compress_chunk(data);
            std::fs::write(dir.join(format!("{name}.bin")), &compressed).unwrap();
            std::fs::write(dir.join(format!("{name}.raw")), data).unwrap();
            manifest.push_str(name);
            manifest.push('\n');
        }
        std::fs::write(dir.join("manifest.txt"), &manifest).unwrap();

        let script = r#"
import lzma, sys
d = sys.argv[1]
filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2}]
for name in open(d + "/manifest.txt").read().split():
    c = open(f"{d}/{name}.bin", "rb").read()
    raw = open(f"{d}/{name}.raw", "rb").read()
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    out = dec.decompress(c, len(raw)) if raw else dec.decompress(c, 1)
    assert out == raw, f"{name}: mismatch"
    assert not dec.eof, f"{name}: end marker present"
    print(f"{name} OK clen={len(c)}")
print("ALL OK")
"#;
        let output = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(&dir)
            .output();
        let _ = std::fs::remove_dir_all(&dir);
        let output = match output {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("python3 tidak ditemukan — oracle LZMA dilewati");
                return;
            }
            Err(e) => panic!("gagal menjalankan python3: {e}"),
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("ALL OK"),
            "oracle python gagal:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}
