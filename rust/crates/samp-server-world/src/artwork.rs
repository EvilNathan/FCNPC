//! Artwork 0.3DL — custom models / download (`samp-server-world`).
//!
//! Spesifikasi Fase 4a: `re/phase4/worker1-artwork-rpc.md` (LZMA §1,
//! A-01/A-02 §2, pump §1.6–1.7) + verifikasi polaritas dekompilasi
//! Fase 4c-C (disassembly `0x80b9180`/`0x80aca60`/`0x80aff80`).
//! Format RPC kanonis dari crate protocol (`ModelRequest`,
//! `ModelFileStart`, `ModelUrl`, `FileType`) dipakai ulang.
//!
//! Fakta TERAMATI yang mengikat modul ini:
//! - Byte pertama RPC 183 adalah **arg-id**: 0 fail/reset (client
//!   error 6001), 1 chunk piece, 2 verify, 5 StartDownload,
//!   6 redirect. Semua ordering 5.
//! - Gate `OnPlayerRequestDownload`: **nonzero = izinkan, 0 = tolak + arg0**;
//!   urutan FS → GM; redirect menang atas return value; default tanpa
//!   script = izinkan (preset 1 di kedua dispatcher, TERAMATI dari
//!   disassembly Fase 4c-C).
//! - Chunk LZMA1 raw props `5d00000100` tanpa end marker (lihat
//!   [`crate::lzma`]); bug truncasi asli (output >4096 dipotong ke
//!   4096, log `Compress error: 7`) direplikasi mode faithful.
//! - Pump: maks satu piece per tick, cap piece = MTU−40 (576→536,
//!   INFERENSI kuat), `total_chunks = len>>12`, file kelipatan 4096
//!   menghasilkan satu chunk kosong ekstra (semantik `feof`).
//! - RPC 180 = hapus custom model 33 byte broadcast ordering 2;
//!   pemicunya dead code di 03DL R1 — fungsi kirim disediakan, tidak
//!   dipicu otomatis.
//! - `OnPlayerFinishedDownloading(playerid, virtualworld)`: arg2 =
//!   VW pemain dari array pool (TERAMATI handler `0x80be660`), return
//!   diabaikan, picu tiap client melapor selesai (RPC 184, termasuk
//!   sesudah pergantian VW).
//!
//! # `GetPlayerCustomSkin` — hanya doc, tanpa fungsi
//! Native `GetPlayerCustomSkin` (`0x80f6080`) mengembalikan dword
//! player+`0x2fee` ([`PLAYER_CUSTOM_SKIN_OFFSET`]); accessor-nya
//! milik pool, bukan modul ini.

use std::collections::HashMap;
use std::fmt;

use samp_server_protocol::rpc::{
    encode_download_completed, FileType, ModelFileStart, ModelRequest, ModelUrl,
};
use samp_server_protocol::BitStream;

/// Ukuran chunk mentah artwork: 4096 byte (TERAMATI `fread 0x1000`).
pub const ARTWORK_CHUNK_RAW: usize = 4096;
/// Alias lama Fase 3 untuk [`ARTWORK_CHUNK_RAW`].
pub const DOWNLOAD_CHUNK_SIZE: usize = ARTWORK_CHUNK_RAW;
/// `total_chunks = ukuran_file >> 12` (TERAMATI).
pub const DOWNLOAD_CHUNK_SHIFT: u32 = 12;
/// Props5 LZMA artwork (tidak dikirim di wire).
pub const ARTWORK_PROPS5: [u8; 5] = [0x5d, 0x00, 0x00, 0x01, 0x00];
/// Mode faithful default: output LZMA >4096 tertruncasi ke 4096
/// meniru bug asli (buffer + destLen tepat 4096, `SZ_ERROR_OUTPUT_EOF`
/// = 7). Matikan hanya sebagai deviasi sadar — deviasi yang benar
/// memakai chunk mentah lebih kecil ([`ARTWORK_DEVIATION_CHUNK_RAW`]),
/// karena client asli menolak akumulasi compressed >4096.
pub const ARTWORK_FAITHFUL_TRUNCATION: bool = true;
/// Ukuran chunk mentah mode deviasi (non-faithful): 2048, sehingga
/// stream LZMA worst-case tetap ≤4096 dan client asli bisa selesai.
pub const ARTWORK_DEVIATION_CHUNK_RAW: usize = 2048;
/// Overhead piece RPC 183 dari MTU: cap = MTU − 40 (TERAMATI rumus;
/// MTU runtime 576 INFERENSI kuat → cap 536).
pub const ARTWORK_PIECE_MTU_OVERHEAD: u32 = 40;

/// Cap satu piece arg1 untuk MTU tertentu.
pub fn piece_cap(mtu: u32) -> usize {
    mtu.saturating_sub(ARTWORK_PIECE_MTU_OVERHEAD).max(1) as usize
}

/// Offset `PlayerSlot.custom_skin` (dword) di struct player — TERAMATI
/// dari native `GetPlayerCustomSkin` (`0x80f6080`). Hanya dokumentasi.
pub const PLAYER_CUSTOM_SKIN_OFFSET: usize = 0x2fee;

// ---------------------------------------------------------------------------
// CRC32 (A-04: INFERENSI algoritma, vektor standar terverifikasi)
// ---------------------------------------------------------------------------

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

/// CRC32 IEEE (poly `0xEDB88320`, init/xorout `0xFFFFFFFF`).
/// Algoritma CRC SA-MP asli **INFERENSI** dari open.mp (A-04);
/// `crc32(b"123456789") == 0xCBF43926`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------------
// Error + log
// ---------------------------------------------------------------------------

/// Error artwork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtworkError {
    /// Salah satu CRC file == 0 saat register → entri TIDAK dimasukkan
    /// (TERAMATI).
    BadFile,
    /// Baris `artconfig.txt` tidak bisa diparse.
    InvalidArtconfig,
    /// Kompresi chunk gagal (kode SZ; 7 = `SZ_ERROR_OUTPUT_EOF`).
    CompressionFailed,
}

impl fmt::Display for ArtworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArtworkError::BadFile => write!(f, "bad file: CRC is zero"),
            ArtworkError::InvalidArtconfig => write!(f, "invalid artconfig line"),
            ArtworkError::CompressionFailed => write!(f, "chunk compression failed"),
        }
    }
}

impl std::error::Error for ArtworkError {}

/// Satu baris log artwork (format string TERAMATI dari binary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtworkLog {
    /// `"[artwork:crc] %s CRC = 0x%X"` per file.
    Crc {
        /// Nama file (DFF atau TXD).
        file: String,
        /// CRC32 file.
        crc: u32,
    },
    /// `"[artwork:error] Bad file: %s"`.
    BadFile {
        /// Nama file yang CRC-nya 0.
        file: String,
    },
    /// `"Compress error: %d"` (string `0x8166bf4`, TERAMATI) — dicatat
    /// pump mode faithful saat output LZMA melewati 4096 (kode 7).
    CompressError {
        /// Kode error SZ.
        code: i32,
    },
}

impl ArtworkLog {
    /// Render baris log persis format TERAMATI.
    pub fn format(&self) -> String {
        match self {
            ArtworkLog::Crc { file, crc } => {
                format!("[artwork:crc] {file} CRC = 0x{crc:X}")
            }
            ArtworkLog::BadFile { file } => {
                format!("[artwork:error] Bad file: {file}")
            }
            ArtworkLog::CompressError { code } => {
                format!("Compress error: {code}")
            }
        }
    }
}

impl fmt::Display for ArtworkLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format())
    }
}

// ---------------------------------------------------------------------------
// Entri model — struct 0x229 (peta field TERAMATI worker1 §2.8)
// ---------------------------------------------------------------------------

/// Satu entri model — struct 0x229 = 553 byte. Offset field TERAMATI
/// (worker1 §2.8): type +0x000, virtualWorld +0x001, baseId +0x005,
/// newId +0x009, dffName +0x00d[260], txdName +0x112[260],
/// dffChecksum +0x217, txdChecksum +0x21b, dffSize +0x21f,
/// txdSize +0x223, timeOn +0x227, timeOff +0x228.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEntry {
    /// +0x000 — type (u8).
    pub model_type: u8,
    /// +0x001 — virtualWorld.
    pub virtual_world: i32,
    /// +0x005 — baseId.
    pub base_id: i32,
    /// +0x009 — newId.
    pub new_id: i32,
    /// +0x00d — nama file DFF.
    pub dff_name: String,
    /// +0x112 — nama file TXD.
    pub txd_name: String,
    /// +0x217 — checksum DFF (kunci lookup DFF).
    pub dff_checksum: u32,
    /// +0x21b — checksum TXD (kunci lookup TXD).
    pub txd_checksum: u32,
    /// +0x21f — ukuran file DFF (sumber size StartDownload DFF).
    pub dff_size: u32,
    /// +0x223 — ukuran file TXD (sumber size StartDownload TXD).
    pub txd_size: u32,
    /// +0x227 — timeOn.
    pub time_on: u8,
    /// +0x228 — timeOff.
    pub time_off: u8,
}

impl ModelEntry {
    /// Payload RPC 179 ([`ModelRequest`]) dari entri ini — urutan
    /// field TERAMATI sender `0x80b8d40`.
    pub fn to_model_request(&self, pool_id: u32, count: i32) -> ModelRequest {
        ModelRequest {
            pool_id,
            count,
            model_type: self.model_type,
            virtual_world: self.virtual_world,
            base_id: self.base_id,
            new_id: self.new_id,
            dff_checksum: self.dff_checksum,
            txd_checksum: self.txd_checksum,
            dff_size: self.dff_size,
            txd_size: self.txd_size,
            time_on: self.time_on,
            time_off: self.time_off,
        }
    }

    /// Ukuran file menurut tipe (DFF +0x21f, TXD +0x223 — TERAMATI
    /// sumber size StartDownload).
    pub fn file_size(&self, file_type: FileType) -> u32 {
        match file_type {
            FileType::Txd => self.txd_size,
            _ => self.dff_size,
        }
    }
}

/// Encode payload RPC 180 hapus custom model (33 byte, TERAMATI
/// sender `0x80b95a0`): `u32 index | u8 type | u32 virtualWorld |
/// u32 baseId | u32 newId | u32 dffChecksum | u32 txdChecksum |
/// u32 dffSize | u32 txdSize`. Broadcast ordering 2. Client mengabaikan
/// payload dan menghapus indeks 0 (TERAMATI) — encoder tetap setia.
pub fn encode_rpc180_remove_model(index: u32, entry: &ModelEntry) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_u32(index);
    bs.write_u8(entry.model_type);
    bs.write_i32(entry.virtual_world);
    bs.write_i32(entry.base_id);
    bs.write_i32(entry.new_id);
    bs.write_u32(entry.dff_checksum);
    bs.write_u32(entry.txd_checksum);
    bs.write_u32(entry.dff_size);
    bs.write_u32(entry.txd_size);
    bs.as_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// ModelManager
// ---------------------------------------------------------------------------

/// Manager artwork — global `0x81d7934` di binary (TERAMATI).
#[derive(Debug, Clone, Default)]
pub struct ModelManager {
    /// Direktori artwork (file DFF/TXD + `artconfig.txt`).
    pub art_path: String,
    /// Gating total fitur artwork (`useartwork`).
    pub use_artwork: bool,
    /// List entri model (indeks = poolID RPC 179/180).
    pub models: Vec<ModelEntry>,
    /// Rekaman baris log artwork dari registrasi + pump.
    pub logs: Vec<ArtworkLog>,
}

impl ModelManager {
    /// `new(art_path, use_artwork)`.
    pub fn new(art_path: &str, use_artwork: bool) -> Self {
        Self {
            art_path: art_path.to_string(),
            use_artwork,
            models: Vec::new(),
            logs: Vec::new(),
        }
    }

    /// Jumlah model di list.
    pub fn model_count(&self) -> usize {
        self.models.len()
    }

    /// Register model — padanan `0x80b98c0` (TERAMATI). Argumen
    /// posisional `(model_type, base_id, new_id, virtual_world)` —
    /// urutan native `AddSimpleModel(baseId, newId, virtualWorld, …)`.
    /// Bila salah satu CRC == 0 → log BadFile, entri tidak dimasukkan,
    /// `Err(BadFile)`. Sukses → indeks entri (0-based).
    #[allow(clippy::too_many_arguments)]
    pub fn register_model(
        &mut self,
        model_type: u8,
        base_id: i32,
        new_id: i32,
        virtual_world: i32,
        dff_name: &str,
        txd_name: &str,
        dff: &[u8],
        txd: &[u8],
        time_on: u8,
        time_off: u8,
    ) -> Result<usize, ArtworkError> {
        let dff_checksum = crc32(dff);
        let txd_checksum = crc32(txd);
        self.logs.push(ArtworkLog::Crc {
            file: dff_name.to_string(),
            crc: dff_checksum,
        });
        self.logs.push(ArtworkLog::Crc {
            file: txd_name.to_string(),
            crc: txd_checksum,
        });
        let mut bad = false;
        if dff_checksum == 0 {
            self.logs.push(ArtworkLog::BadFile {
                file: dff_name.to_string(),
            });
            bad = true;
        }
        if txd_checksum == 0 {
            self.logs.push(ArtworkLog::BadFile {
                file: txd_name.to_string(),
            });
            bad = true;
        }
        if bad {
            return Err(ArtworkError::BadFile);
        }
        let index = self.models.len();
        self.models.push(ModelEntry {
            model_type,
            virtual_world,
            base_id,
            new_id,
            dff_name: dff_name.to_string(),
            txd_name: txd_name.to_string(),
            dff_checksum,
            txd_checksum,
            dff_size: dff.len() as u32,
            txd_size: txd.len() as u32,
            time_on,
            time_off,
        });
        Ok(index)
    }

    /// Cari model by checksum DFF (+0x217, TERAMATI lookup `0x80b9070`).
    pub fn lookup_by_dff_crc(&self, crc: u32) -> Option<&ModelEntry> {
        self.models.iter().find(|m| m.dff_checksum == crc)
    }

    /// Cari model by checksum TXD (+0x21b, TERAMATI lookup `0x80b90c0`).
    pub fn lookup_by_txd_crc(&self, crc: u32) -> Option<&ModelEntry> {
        self.models.iter().find(|m| m.txd_checksum == crc)
    }

    /// Dispatcher lookup berdasarkan [`FileType`] (1 = DFF, 2 = TXD).
    pub fn lookup_by_crc(&self, crc: u32, file_type: FileType) -> Option<&ModelEntry> {
        match file_type {
            FileType::Dff => self.lookup_by_dff_crc(crc),
            FileType::Txd => self.lookup_by_txd_crc(crc),
            FileType::Unknown(_) => None,
        }
    }

    /// Cari indeks entri by newId — padanan finder `0x80b9860`
    /// (dead code di 03DL R1: tidak ada caller; disediakan tanpa
    /// pemicu otomatis).
    pub fn find_by_new_id(&self, new_id: i32) -> Option<usize> {
        self.models.iter().position(|m| m.new_id == new_id)
    }

    /// Hapus model `index` dan kembalikan payload RPC 180 untuk
    /// di-broadcast (ordering 2) — padanan sender `0x80b95a0`:
    /// bounds check, broadcast, free+erase. `None` bila indeks di luar
    /// list. TIDAK dipicu otomatis oleh register/native mana pun
    /// (dead code TERAMATI); pemanggil memutuskan pengiriman.
    pub fn remove_model(&mut self, index: usize) -> Option<Vec<u8>> {
        let entry = self.models.get(index)?;
        let payload = encode_rpc180_remove_model(index as u32, entry);
        self.models.remove(index);
        Some(payload)
    }
}

// ---------------------------------------------------------------------------
// Parser artconfig.txt (TERAMATI §2.2 Fase 2)
// ---------------------------------------------------------------------------

/// Satu baris `artconfig.txt` yang berhasil diparse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtconfigEntry {
    /// `AddCharModel(baseId, newId, dff, txd)`.
    Char {
        base_id: i32,
        new_id: i32,
        dff: String,
        txd: String,
    },
    /// `AddSimpleModel(baseId, newId, virtualWorld, dff, txd)`.
    Simple {
        base_id: i32,
        new_id: i32,
        virtual_world: i32,
        dff: String,
        txd: String,
    },
    /// `AddSimpleModelTimed(..., timeOn, timeOff)`.
    SimpleTimed {
        base_id: i32,
        new_id: i32,
        virtual_world: i32,
        dff: String,
        txd: String,
        time_on: u8,
        time_off: u8,
    },
}

/// Parse satu baris `artconfig.txt`. Baris kosong/komentar → `None`;
/// int gagal parse → `None` (deviasi sadar dari `atoi` C yang
/// mengembalikan 0).
pub fn parse_artconfig_line(line: &str) -> Option<ArtconfigEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return None;
    }
    let (kind, rest) = trimmed
        .strip_prefix("AddSimpleModelTimed")
        .map(|r| ("timed", r))
        .or_else(|| trimmed.strip_prefix("AddCharModel").map(|r| ("char", r)))
        .or_else(|| {
            trimmed
                .strip_prefix("AddSimpleModel")
                .map(|r| ("simple", r))
        })?;
    let rest = rest.trim_start();
    let inner = rest.strip_prefix('(')?;
    let close = inner.find(')')?;
    let inner = &inner[..close];
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let parse_i32 = |s: &str| s.parse::<i32>().ok();
    let parse_u8 = |s: &str| -> Option<u8> {
        let v = s.parse::<i32>().ok()?;
        u8::try_from(v).ok()
    };
    let file_name = |s: &str| s.trim_matches('"').to_string();
    match kind {
        "char" => {
            if parts.len() != 4 {
                return None;
            }
            Some(ArtconfigEntry::Char {
                base_id: parse_i32(parts[0])?,
                new_id: parse_i32(parts[1])?,
                dff: file_name(parts[2]),
                txd: file_name(parts[3]),
            })
        }
        "simple" => {
            if parts.len() != 5 {
                return None;
            }
            // Urutan artconfig asli: (virtualWorld, baseId, newId).
            Some(ArtconfigEntry::Simple {
                virtual_world: parse_i32(parts[0])?,
                base_id: parse_i32(parts[1])?,
                new_id: parse_i32(parts[2])?,
                dff: file_name(parts[3]),
                txd: file_name(parts[4]),
            })
        }
        "timed" => {
            if parts.len() != 7 {
                return None;
            }
            Some(ArtconfigEntry::SimpleTimed {
                virtual_world: parse_i32(parts[0])?,
                base_id: parse_i32(parts[1])?,
                new_id: parse_i32(parts[2])?,
                dff: file_name(parts[3]),
                txd: file_name(parts[4]),
                time_on: parse_u8(parts[5])?,
                time_off: parse_u8(parts[6])?,
            })
        }
        _ => None,
    }
}

/// Parse seluruh isi `artconfig.txt`; baris gagal dilewati.
pub fn load_artconfig(text: &str) -> Vec<ArtconfigEntry> {
    text.lines().filter_map(parse_artconfig_line).collect()
}

// ---------------------------------------------------------------------------
// Encoder RPC 183 arg 0/1/2/5/6
// ---------------------------------------------------------------------------

/// Payload arg0 fail/reset: `[0]` (client reset + error 6001).
pub fn encode_arg0() -> Vec<u8> {
    vec![0]
}

/// Payload arg2 verify/selesai: `[2]`.
pub fn encode_arg2() -> Vec<u8> {
    vec![2]
}

/// Payload arg1 chunk piece: `u8 1 | u8 more(1/2) | u32
/// uncompressedSize | u32 pieceSize | byte[pieceSize]`.
pub fn encode_arg1_piece(more: u8, uncompressed_size: u32, piece: &[u8]) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_u8(1);
    bs.write_u8(more);
    bs.write_u32(uncompressed_size);
    bs.write_u32(piece.len() as u32);
    bs.write_bytes(piece);
    bs.as_bytes().to_vec()
}

/// Payload arg5 StartDownload via [`ModelFileStart`] protocol:
/// `u8 5 | u8 type | u32 crc` — CRC adalah yang **diminta client**
/// (TERAMATI koreksi sumber CRC).
pub fn encode_arg5(file_type: FileType, requested_crc: u32) -> Vec<u8> {
    let mut bs = BitStream::new();
    ModelFileStart {
        file_type: file_type.as_u8(),
        crc: requested_crc,
    }
    .encode(&mut bs);
    bs.as_bytes().to_vec()
}

/// Percent-encode URL untuk arg6: hanya byte tidak aman URL yang
/// di-encode (`<0x21`, `>0x7E`, `"<>\\^`{|}`) sehingga URL well-formed
/// tidak berubah (identitas). Catatan konflik: server asli mengirim
/// URL **mentah tanpa URI-encode** (TERAMATI worker1 §2.5); tugas
/// Fase 4c meminta percent-encode — resolusi ini meng-encode hanya
/// byte yang tidak valid di URL, perilaku identik untuk URL sah.
pub fn percent_encode_url(url: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(url.len());
    for &b in url.as_bytes() {
        let unsafe_byte = !(0x21..=0x7E).contains(&b)
            || matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            );
        if unsafe_byte {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// Payload arg6 redirect via [`ModelUrl`] protocol: `u8 6 | u8 type |
/// u32 crc | DynStr8 url` (URL percent-encoded, terpotong 255 byte
/// oleh DynStr8 — TERAMATI truncasi u8 pada sender asli).
pub fn encode_arg6(file_type: FileType, requested_crc: u32, url: &str) -> Vec<u8> {
    let mut bs = BitStream::new();
    ModelUrl {
        file_type: file_type.as_u8(),
        file_checksum: requested_crc,
        download_link: percent_encode_url(url),
    }
    .encode(&mut bs);
    bs.as_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// Kompresor chunk
// ---------------------------------------------------------------------------

/// Kompresor satu chunk artwork.
pub trait ChunkCompressor {
    /// Kompresi chunk mentah → stream LZMA1 raw.
    fn compress(&self, chunk: &[u8]) -> Vec<u8>;
}

/// Kompresor LZMA1 raw artwork (props `5d00000100`, tanpa end marker)
/// — implementasi [`crate::lzma::compress_chunk`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LzmaChunkCompressor;

impl ChunkCompressor for LzmaChunkCompressor {
    fn compress(&self, chunk: &[u8]) -> Vec<u8> {
        crate::lzma::compress_chunk(chunk)
    }
}

// ---------------------------------------------------------------------------
// Pump download RPC 183 (state machine TERAMATI worker1 §1.5–1.7)
// ---------------------------------------------------------------------------

/// State pump per sesi (state byte download `+0x08` binary: 1 kirim
/// piece, 2 perlu kompres).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpState {
    /// Menunggu kompresi chunk berikutnya.
    NeedCompress,
    /// Mengirim piece chunk saat ini.
    SendPieces,
    /// Selesai (arg2 terkirim / sesi ditutup).
    Finished,
}

/// Sesi download satu file ke satu player — state machine pump
/// `0x80da2d0` + kompresor `0x80da1c0` dalam memori (file dibaca
/// pemanggil; semantik `feof` C direplikasi eksplisit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadSession {
    /// Player penerima.
    pub player_id: u16,
    /// 1 = DFF, 2 = TXD.
    pub file_type: FileType,
    /// CRC yang diminta client (state `+0x1029`).
    pub crc: u32,
    /// `total_chunks = file_size >> 12` (TERAMATI; dari size entri).
    pub total_chunks: u32,
    /// Indeks chunk berikutnya yang sudah dikompresi (`+0x1024`).
    pub chunk_index: u32,
    /// Seluruh isi file.
    pub file_bytes: Vec<u8>,
    /// Aktif (download `+0x00` == 1).
    pub active: bool,
    /// State pump.
    pub state: PumpState,
    /// Mode faithful-truncation (default [`ARTWORK_FAITHFUL_TRUNCATION`]).
    pub faithful: bool,
    /// Kode error kompresi yang dicatat (7 = output EOF) — pemanggil
    /// memancarkannya sebagai [`ArtworkLog::CompressError`].
    pub compress_errors: Vec<i32>,
    read_pos: usize,
    feof: bool,
    compressed: Vec<u8>,
    sent_offset: usize,
    raw_chunk_size: u32,
}

impl DownloadSession {
    /// Sesi baru sesudah StartDownload berhasil: state NeedCompress,
    /// chunkIndex 0, totalChunks = `file_size>>12`.
    pub fn new(
        player_id: u16,
        file_type: FileType,
        requested_crc: u32,
        file_size: u32,
        file_bytes: Vec<u8>,
        faithful: bool,
    ) -> Self {
        Self {
            player_id,
            file_type,
            crc: requested_crc,
            total_chunks: file_size >> DOWNLOAD_CHUNK_SHIFT,
            chunk_index: 0,
            file_bytes,
            active: true,
            state: PumpState::NeedCompress,
            faithful,
            compress_errors: Vec::new(),
            read_pos: 0,
            feof: false,
            compressed: Vec::new(),
            sent_offset: 0,
            raw_chunk_size: 0,
        }
    }

    /// Ukuran chunk mentah menurut mode: faithful 4096, deviasi 2048.
    fn chunk_limit(&self) -> usize {
        if self.faithful {
            ARTWORK_CHUNK_RAW
        } else {
            ARTWORK_DEVIATION_CHUNK_RAW
        }
    }

    /// Kompres chunk berikutnya (padanan `0x80da1c0`). Mengembalikan
    /// false pada EOF (feof sudah set sebelum baca).
    fn compress_next(&mut self, compressor: &dyn ChunkCompressor) -> bool {
        if self.feof {
            return false;
        }
        let limit = self.chunk_limit();
        let remaining = self.file_bytes.len().saturating_sub(self.read_pos);
        let n = remaining.min(limit);
        let start = self.read_pos;
        self.read_pos += n;
        if n < limit {
            // fread pendek menyetel feof; fread penuh tepat di EOF
            // TIDAK — chunk kosong ekstra menyusul (TERAMATI).
            self.feof = true;
        }
        self.raw_chunk_size = n as u32;
        let mut encoded = compressor.compress(&self.file_bytes[start..start + n]);
        if self.faithful && encoded.len() > ARTWORK_CHUNK_RAW {
            // Bug asli: destLen 4096 → SZ_ERROR_OUTPUT_EOF (7), log,
            // stream terpotong tetap dikirim.
            self.compress_errors.push(7);
            encoded.truncate(ARTWORK_CHUNK_RAW);
        }
        self.compressed = encoded;
        self.sent_offset = 0;
        self.chunk_index += 1;
        self.state = PumpState::SendPieces;
        true
    }

    /// Satu tick pump: kembalikan payload RPC 183 yang harus dikirim
    /// tick ini (0–2 payload: maks satu arg1 piece, plus arg2 bila
    /// selesai). Semua dikirim ordering 5 oleh pemanggil.
    ///
    /// Alur TERAMATI: NeedCompress → kompres (EOF → arg2 + selesai),
    /// lalu kirim satu piece pada tick yang sama; sesudah piece
    /// terakhir, faithful: `chunk_index > total_chunks` → arg2;
    /// deviasi: feof → arg2.
    pub fn tick(&mut self, mtu: u32, compressor: &dyn ChunkCompressor) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.active {
            return out;
        }
        if self.state == PumpState::NeedCompress && !self.compress_next(compressor) {
            out.push(encode_arg2());
            self.finish();
            return out;
        }
        if self.state != PumpState::SendPieces {
            return out;
        }
        let cap = piece_cap(mtu);
        let remaining = self.compressed.len() - self.sent_offset;
        let (piece_len, more) = if remaining <= cap {
            (remaining, 2u8)
        } else {
            (cap, 1u8)
        };
        let start = self.sent_offset;
        out.push(encode_arg1_piece(
            more,
            self.raw_chunk_size,
            &self.compressed[start..start + piece_len],
        ));
        self.sent_offset += piece_len;
        if more == 2 {
            self.state = PumpState::NeedCompress;
            let done = if self.faithful {
                self.chunk_index > self.total_chunks
            } else {
                // Deviasi: selesai begitu seluruh byte terbaca (tanpa
                // chunk kosong ekstra ala feof).
                self.read_pos >= self.file_bytes.len()
            };
            if done {
                out.push(encode_arg2());
                self.finish();
            }
        }
        out
    }

    fn finish(&mut self) {
        self.active = false;
        self.state = PumpState::Finished;
    }

    /// Apakah sesi sudah selesai (arg2 terkirim).
    pub fn is_finished(&self) -> bool {
        self.state == PumpState::Finished
    }
}

/// Hasil StartDownload (`0x80da050`).
#[derive(Debug)]
pub enum StartOutcome {
    /// Arg5 terkirim + sesi pump aktif.
    Started {
        /// Payload arg5.
        start_payload: Vec<u8>,
        /// Sesi pump.
        session: DownloadSession,
    },
    /// Gagal → arg0 (size 0 atau fopen gagal).
    Failed {
        /// Payload arg0.
        payload: Vec<u8>,
    },
    /// Download lain sedang berjalan (`file != NULL`) → return diam
    /// tanpa kirim apa pun (TERAMATI).
    AlreadyActive,
}

/// StartDownload: `file_size` dari entri model, `file_bytes` isi file
/// (`None` = fopen gagal). CRC wire = CRC yang diminta client.
pub fn start_download(
    player_id: u16,
    file_type: FileType,
    requested_crc: u32,
    file_size: u32,
    file_bytes: Option<Vec<u8>>,
    already_active: bool,
    faithful: bool,
) -> StartOutcome {
    if already_active {
        return StartOutcome::AlreadyActive;
    }
    if file_size == 0 {
        return StartOutcome::Failed {
            payload: encode_arg0(),
        };
    }
    let Some(file_bytes) = file_bytes else {
        return StartOutcome::Failed {
            payload: encode_arg0(),
        };
    };
    StartOutcome::Started {
        start_payload: encode_arg5(file_type, requested_crc),
        session: DownloadSession::new(
            player_id,
            file_type,
            requested_crc,
            file_size,
            file_bytes,
            faithful,
        ),
    }
}

// ---------------------------------------------------------------------------
// Gate + callback download
// ---------------------------------------------------------------------------

/// Keputusan script atas `OnPlayerRequestDownload`. Pemetaan PAWN:
/// return nonzero → [`DownloadDecision::Allow`], return 0 →
/// [`DownloadDecision::Deny`] (kecuali `RedirectDownload` dipanggil
/// selama callback → [`DownloadDecision::Redirect`], yang menang atas
/// return value — TERAMATI handler `0x80b9180`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadDecision {
    /// Izinkan download (callback return nonzero).
    Allow,
    /// Tolak → arg0 (callback return 0).
    Deny,
    /// Redirect HTTP → arg6, menang atas chunk dan return value.
    Redirect(String),
}

/// Hook gate world untuk `OnPlayerRequestDownload(playerid, type,
/// crc)` — dispatch PAWN FS→GM adalah urusan crate script; world
/// hanya mengonsumsi keputusan akhirnya.
pub trait DownloadGate {
    /// Keputusan untuk request download satu player.
    fn on_player_request_download(
        &self,
        player_id: u16,
        file_type: FileType,
        crc: u32,
    ) -> DownloadDecision;
}

/// Gate default tanpa script: selalu izinkan — TERAMATI dari preset
/// retval 1 di dispatcher FS `0x80aca60` dan GM `0x80aff80`
/// (verifikasi dekompilasi Fase 4c-C).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowAllGate;

impl DownloadGate for AllowAllGate {
    fn on_player_request_download(
        &self,
        _player_id: u16,
        _file_type: FileType,
        _crc: u32,
    ) -> DownloadDecision {
        DownloadDecision::Allow
    }
}

/// Gate test: selalu menolak (bukan default produksi).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DenyAllGate;

impl DownloadGate for DenyAllGate {
    fn on_player_request_download(
        &self,
        _player_id: u16,
        _file_type: FileType,
        _crc: u32,
    ) -> DownloadDecision {
        DownloadDecision::Deny
    }
}

/// Callback `OnPlayerFinishedDownloading(playerid, virtualworld)` —
/// arg2 = virtual world pemain (TERAMATI handler `0x80be660` membaca
/// array VW pool); return callback diabaikan server. Dipicu tiap
/// client melapor selesai (RPC 184), termasuk sesudah pergantian VW.
pub trait FinishedDownloadCallback {
    /// Dipanggil saat RPC 184 diterima.
    fn on_player_finished_downloading(&self, player_id: u16, virtual_world: i32);
}

/// Callback kosong (tidak ada script).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopFinishedCallback;

impl FinishedDownloadCallback for NoopFinishedCallback {
    fn on_player_finished_downloading(&self, _player_id: u16, _virtual_world: i32) {}
}

// ---------------------------------------------------------------------------
// Handler permintaan file — 0x80b9180
// ---------------------------------------------------------------------------

/// Alasan kegagalan request download (semuanya berujung arg0 kecuali
/// AlreadyActive yang diam).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRequestFail {
    /// Gate menolak (callback return 0).
    Denied,
    /// Model tidak ditemukan untuk type/CRC.
    UnknownChecksum,
    /// Ukuran file entri 0.
    EmptyFile,
    /// `fopen` gagal (pemanggil tidak bisa membaca file).
    OpenFailed,
}

/// Hasil [`handle_file_request`].
#[derive(Debug)]
pub enum FileRequestOutcome {
    /// StartDownload terkirim; pump berjalan.
    Started {
        /// Payload arg5 (ordering 5).
        start_payload: Vec<u8>,
        /// Sesi pump.
        session: DownloadSession,
    },
    /// Redirect menang: payload arg6 (ordering 5), tanpa chunk.
    Redirected {
        /// Payload arg6.
        payload: Vec<u8>,
    },
    /// Gagal: payload arg0 (ordering 5).
    Failed {
        /// Payload arg0.
        payload: Vec<u8>,
        /// Alasan kegagalan.
        reason: FileRequestFail,
    },
    /// Download lain sedang berjalan → tidak ada kiriman (TERAMATI).
    AlreadyActive,
}

/// Handler permintaan download — padanan `0x80b9180` (urutan TERAMATI):
/// 1. Gate script dulu. `Redirect(url)` → arg6 (menang atas segalanya,
///    termasuk CRC tak dikenal — flag redirect dicek sebelum cabang
///    tolak/lookup).
/// 2. `Deny` → arg0.
/// 3. `Allow` → lookup model by type/CRC; tidak ketemu → arg0.
/// 4. StartDownload: size entri 0 / fopen gagal → arg0; download
///    aktif lain → diam; sukses → arg5 (CRC diminta client) + sesi.
///
/// `file_bytes` adalah isi file yang diminta; pemanggil membaca dari
/// `artpath` sesudah lookup berhasil — karena lookup terjadi di sini,
/// pemanggil melewatkan `file_bytes` yang sudah dibaca untuk CRC ini
/// (`None` = gagal baca/fopen).
#[allow(clippy::too_many_arguments)]
pub fn handle_file_request(
    manager: &ModelManager,
    player_id: u16,
    file_type: FileType,
    crc: u32,
    gate: &dyn DownloadGate,
    file_bytes: Option<Vec<u8>>,
    already_active: bool,
    faithful: bool,
) -> FileRequestOutcome {
    match gate.on_player_request_download(player_id, file_type, crc) {
        DownloadDecision::Redirect(url) => FileRequestOutcome::Redirected {
            payload: encode_arg6(file_type, crc, &url),
        },
        DownloadDecision::Deny => FileRequestOutcome::Failed {
            payload: encode_arg0(),
            reason: FileRequestFail::Denied,
        },
        DownloadDecision::Allow => {
            let Some(entry) = manager.lookup_by_crc(crc, file_type) else {
                return FileRequestOutcome::Failed {
                    payload: encode_arg0(),
                    reason: FileRequestFail::UnknownChecksum,
                };
            };
            let file_size = entry.file_size(file_type);
            if file_size == 0 {
                return FileRequestOutcome::Failed {
                    payload: encode_arg0(),
                    reason: FileRequestFail::EmptyFile,
                };
            }
            match start_download(
                player_id,
                file_type,
                crc,
                file_size,
                file_bytes,
                already_active,
                faithful,
            ) {
                StartOutcome::Started {
                    start_payload,
                    session,
                } => FileRequestOutcome::Started {
                    start_payload,
                    session,
                },
                StartOutcome::Failed { payload } => FileRequestOutcome::Failed {
                    payload,
                    reason: FileRequestFail::OpenFailed,
                },
                StartOutcome::AlreadyActive => FileRequestOutcome::AlreadyActive,
            }
        }
    }
}

/// Handler RPC 184 → callback + RPC 185 (TERAMATI handler `0x80be660`):
/// fire `OnPlayerFinishedDownloading(playerid, virtualworld)`, kirim
/// RPC 185 payload kosong (ordering 2). Return BitStream RPC 185.
pub fn handle_finish_download(
    player_id: u16,
    virtual_world: i32,
    callback: &dyn FinishedDownloadCallback,
) -> BitStream {
    callback.on_player_finished_downloading(player_id, virtual_world);
    encode_download_completed()
}

// ---------------------------------------------------------------------------
// Sinkronisasi artwork saat connect/spawn — 0x80b7030
// ---------------------------------------------------------------------------

/// Aksi sinkronisasi artwork untuk satu player.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtworkSyncAction {
    /// Kirim satu RPC 179 `ModelRequest` unicast ke player.
    SendModelInfo(ModelRequest),
    /// Kirim RPC 40 (payload kosong) — pemicu client mulai meminta
    /// download.
    SendRpc40,
}

/// Sinkronisasi artwork dari `0x80b7030`: state byte 1 → semua
/// ModelInfo; state 2 → ModelInfo + RPC 40; state lain → kosong.
/// Arti 1 vs 2 BELUM TERBUKTI (A-05) — jangan dikunci.
pub fn artwork_sync_for_player(models: &ModelManager, state_byte: u8) -> Vec<ArtworkSyncAction> {
    match state_byte {
        1 | 2 => {
            let count = models.model_count() as i32;
            let mut actions: Vec<ArtworkSyncAction> = models
                .models
                .iter()
                .enumerate()
                .map(|(i, m)| ArtworkSyncAction::SendModelInfo(m.to_model_request(i as u32, count)))
                .collect();
            if state_byte == 2 {
                actions.push(ArtworkSyncAction::SendRpc40);
            }
            actions
        }
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// RedirectDownload — native 0x80f5f90 → sender 0x80d9ef0
// ---------------------------------------------------------------------------

/// Penyimpanan URL redirect per player untuk native `RedirectDownload`
/// yang dipanggil di luar callback request (mis. dari timer script).
/// A-06 terjawab Fase 4a: yang disimpan server asli hanya flag
/// redirect; type/CRC berasal dari state request. Store ini menyimpan
/// URL agar game layer bisa mengirim arg6 saat request datang.
#[derive(Debug, Clone, Default)]
pub struct RedirectStore {
    /// player_id → URL.
    pub urls: HashMap<u16, String>,
}

impl RedirectStore {
    /// Store kosong.
    pub fn new() -> Self {
        Self::default()
    }

    /// Simpan URL redirect untuk player.
    pub fn set_redirect(&mut self, player_id: u16, url: &str) {
        self.urls.insert(player_id, url.to_string());
    }

    /// Hapus URL redirect player (disconnect).
    pub fn remove_redirect(&mut self, player_id: u16) {
        self.urls.remove(&player_id);
    }

    /// Ambil URL redirect player, bila ada.
    pub fn get_redirect(&self, player_id: u16) -> Option<&str> {
        self.urls.get(&player_id).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn manager_with_model() -> (ModelManager, u32, u32) {
        let mut manager = ModelManager::new("models", true);
        let dff = b"DFFDATA".repeat(100);
        let txd = b"TXDDATA".repeat(50);
        manager
            .register_model(1, 400, 20000, 0, "a.dff", "a.txd", &dff, &txd, 0, 0)
            .unwrap();
        (manager, crc32(&dff), crc32(&txd))
    }

    fn xorshift(len: usize) -> Vec<u8> {
        let mut s: u32 = 0x1234_5678;
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            v.push((s >> 24) as u8);
        }
        v
    }

    fn run_pump(session: &mut DownloadSession, mtu: u32) -> Vec<Vec<u8>> {
        let compressor = LzmaChunkCompressor;
        let mut all = Vec::new();
        for _ in 0..10000 {
            let out = session.tick(mtu, &compressor);
            all.extend(out);
            if session.is_finished() {
                break;
            }
        }
        all
    }

    fn pieces(payloads: &[Vec<u8>]) -> Vec<(u8, u32, usize)> {
        // (more, uncompressed_size, piece_len) per arg1.
        payloads
            .iter()
            .filter(|p| p.first() == Some(&1))
            .map(|p| {
                let more = p[1];
                let uncomp = u32::from_le_bytes([p[2], p[3], p[4], p[5]]);
                let piece_len = u32::from_le_bytes([p[6], p[7], p[8], p[9]]) as usize;
                assert_eq!(p.len(), 10 + piece_len);
                (more, uncomp, piece_len)
            })
            .collect()
    }

    #[test]
    fn crc32_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn register_and_lookup_by_checksum() {
        let (manager, dff_crc, txd_crc) = manager_with_model();
        let entry = manager.lookup_by_dff_crc(dff_crc).unwrap();
        assert_eq!(entry.base_id, 400);
        assert_eq!(entry.new_id, 20000);
        assert_eq!(entry.virtual_world, 0);
        assert_eq!(entry.dff_size, 700);
        assert!(manager.lookup_by_txd_crc(txd_crc).is_some());
        // Checksum DFF tidak cocok untuk lookup TXD (field berbeda).
        assert!(manager.lookup_by_txd_crc(dff_crc).is_none());
        let req = entry.to_model_request(0, 1);
        assert_eq!(req.dff_checksum, dff_crc);
        assert_eq!(req.txd_checksum, txd_crc);
        assert_eq!(manager.find_by_new_id(20000), Some(0));
    }

    #[test]
    fn rpc180_payload_33_bytes_and_remove() {
        let (mut manager, _, _) = manager_with_model();
        let payload = manager.remove_model(0).unwrap();
        assert_eq!(payload.len(), 33);
        assert_eq!(manager.model_count(), 0);
        let mut bs = BitStream::from_bytes(&payload, false);
        assert_eq!(bs.read_u32(), Some(0)); // index
        assert_eq!(bs.read_u8(), Some(1)); // type
        assert_eq!(bs.read_i32(), Some(0)); // virtualWorld
        assert_eq!(bs.read_i32(), Some(400)); // baseId
        assert_eq!(bs.read_i32(), Some(20000)); // newId
        assert!(manager.remove_model(0).is_none());
    }

    #[test]
    fn gate_deny_and_unknown_send_arg0() {
        let (manager, dff_crc, _) = manager_with_model();
        let outcome = handle_file_request(
            &manager,
            0,
            FileType::Dff,
            dff_crc,
            &DenyAllGate,
            Some(vec![1u8; 10]),
            false,
            true,
        );
        assert!(matches!(
            outcome,
            FileRequestOutcome::Failed {
                reason: FileRequestFail::Denied,
                ..
            }
        ));
        let outcome = handle_file_request(
            &manager,
            0,
            FileType::Dff,
            0xDEAD,
            &AllowAllGate,
            Some(vec![1u8; 10]),
            false,
            true,
        );
        assert!(matches!(
            outcome,
            FileRequestOutcome::Failed {
                reason: FileRequestFail::UnknownChecksum,
                ..
            }
        ));
    }

    struct RedirectGate;
    impl DownloadGate for RedirectGate {
        fn on_player_request_download(
            &self,
            _player_id: u16,
            _file_type: FileType,
            _crc: u32,
        ) -> DownloadDecision {
            DownloadDecision::Redirect("http://cdn.example.com/a b.dff".to_string())
        }
    }

    #[test]
    fn redirect_wins_over_unknown_crc() {
        let (manager, _, _) = manager_with_model();
        let outcome = handle_file_request(
            &manager,
            0,
            FileType::Dff,
            0xDEAD, // CRC tak dikenal — redirect tetap menang
            &RedirectGate,
            None,
            false,
            true,
        );
        let FileRequestOutcome::Redirected { payload } = outcome else {
            panic!("harus Redirected");
        };
        assert_eq!(payload[0], 6);
        // Spasi di-percent-encode; URL sah tidak berubah.
        assert!(payload.windows(3).any(|w| w == b"%20"));
        assert_eq!(
            percent_encode_url("http://x/y.dff?a=1&b=2"),
            b"http://x/y.dff?a=1&b=2".to_vec()
        );
    }

    #[test]
    fn start_download_uses_requested_crc_and_entry_size() {
        let (manager, dff_crc, _) = manager_with_model();
        let outcome = handle_file_request(
            &manager,
            3,
            FileType::Dff,
            dff_crc,
            &AllowAllGate,
            Some(vec![7u8; 700]),
            false,
            true,
        );
        let FileRequestOutcome::Started {
            start_payload,
            session,
        } = outcome
        else {
            panic!("harus Started");
        };
        assert_eq!(start_payload[0], 5);
        assert_eq!(start_payload[1], 1);
        assert_eq!(
            u32::from_le_bytes([
                start_payload[2],
                start_payload[3],
                start_payload[4],
                start_payload[5]
            ]),
            dff_crc
        );
        assert_eq!(session.total_chunks, 0); // 700 >> 12
        assert_eq!(session.crc, dff_crc);
    }

    #[test]
    fn already_active_is_silent() {
        let outcome = start_download(0, FileType::Dff, 123, 100, Some(vec![0u8; 100]), true, true);
        assert!(matches!(outcome, StartOutcome::AlreadyActive));
        let outcome = start_download(0, FileType::Dff, 123, 0, Some(vec![]), false, true);
        assert!(matches!(outcome, StartOutcome::Failed { .. }));
        let outcome = start_download(0, FileType::Dff, 123, 100, None, false, true);
        assert!(matches!(outcome, StartOutcome::Failed { .. }));
    }

    #[test]
    fn pump_small_file_piece_then_arg2() {
        let data = b"hello samp".repeat(10); // 100 byte
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 100, data.clone(), true);
        let out = run_pump(&mut session, 576);
        let ps = pieces(&out);
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0], (2, 100, 18)); // LZMA 18 byte (vektor lzma.rs)
        assert_eq!(out.last().unwrap(), &vec![2]);
        // Payload piece mendekompresi ke data asli.
        let piece = &out[0][10..];
        assert_eq!(crate::lzma::decompress_chunk(piece, 100).unwrap(), data);
    }

    #[test]
    fn pump_exact_4096_produces_extra_empty_chunk() {
        let data = vec![0u8; 4096];
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 4096, data, true);
        assert_eq!(session.total_chunks, 1);
        let out = run_pump(&mut session, 576);
        let ps = pieces(&out);
        // Chunk 4096 (26 byte) + chunk kosong ekstra (uncomp 0, 5 byte).
        assert_eq!(ps, vec![(2, 4096, 26), (2, 0, 5)]);
        assert_eq!(out.last().unwrap(), &vec![2]);
    }

    #[test]
    fn pump_4097_two_chunks() {
        let mut data = vec![0u8; 4096];
        data.push(9);
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 4097, data, true);
        assert_eq!(session.total_chunks, 1);
        let out = run_pump(&mut session, 576);
        let ps = pieces(&out);
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].1, 4096);
        assert_eq!(ps[1].1, 1);
        assert_eq!(out.last().unwrap(), &vec![2]);
    }

    #[test]
    fn pump_faithful_truncation_incompressible() {
        let data = xorshift(4096);
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 4096, data, true);
        let out = run_pump(&mut session, 576);
        assert_eq!(session.compress_errors, vec![7]);
        let ps = pieces(&out);
        // Stream terpotong 4096 byte → piece cap 536: 7×536 + 344.
        let total_piece: usize = ps.iter().map(|p| p.2).sum();
        // Chunk pertama 4096 terpotong + chunk kosong ekstra 5 byte.
        assert_eq!(total_piece, 4096 + 5);
        assert!(ps.iter().all(|p| p.2 <= 536));
        assert_eq!(ps[7].0, 2); // piece terakhir chunk pertama
        assert_eq!(ps[7].2, 344);
        assert_eq!(piece_cap(576), 536);
    }

    #[test]
    fn pump_deviation_mode_smaller_chunks_no_truncation() {
        let data = xorshift(4096);
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 4096, data.clone(), false);
        let out = run_pump(&mut session, 576);
        assert!(session.compress_errors.is_empty());
        let ps = pieces(&out);
        // Dua chunk mentah 2048, masing-masing stream ≤4096.
        let chunk_uncomp: Vec<u32> = ps.iter().filter(|p| p.0 == 2).map(|p| p.1).collect();
        assert_eq!(chunk_uncomp, vec![2048, 2048]);
        // Rakit ulang: gabung piece per chunk lalu dekompresi.
        let mut rebuilt = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        for payload in out.iter().filter(|p| p.first() == Some(&1)) {
            current.extend_from_slice(&payload[10..]);
            if payload[1] == 2 {
                let uncomp =
                    u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]) as usize;
                rebuilt.extend(crate::lzma::decompress_chunk(&current, uncomp).unwrap());
                current.clear();
            }
        }
        assert_eq!(rebuilt, data);
    }

    #[test]
    fn pump_one_piece_per_tick() {
        let data = xorshift(4096);
        let mut session = DownloadSession::new(0, FileType::Dff, 1, 4096, data, true);
        let compressor = LzmaChunkCompressor;
        let first = session.tick(576, &compressor);
        assert_eq!(first.len(), 1); // satu piece (kompresi + piece pertama)
        assert_eq!(first[0][1], 1); // more=1
        let second = session.tick(576, &compressor);
        assert_eq!(second.len(), 1);
    }

    #[test]
    fn finished_callback_receives_virtual_world() {
        struct Recorder(RefCell<Vec<(u16, i32)>>);
        impl FinishedDownloadCallback for Recorder {
            fn on_player_finished_downloading(&self, player_id: u16, virtual_world: i32) {
                self.0.borrow_mut().push((player_id, virtual_world));
            }
        }
        let recorder = Recorder(RefCell::new(Vec::new()));
        let bs = handle_finish_download(7, 42, &recorder);
        assert_eq!(recorder.0.borrow().as_slice(), &[(7, 42)]);
        assert_eq!(bs.bytes_used(), 0); // RPC 185 kosong
    }

    #[test]
    fn arg6_truncates_url_to_255() {
        let url = format!("http://x/{}", "a".repeat(300));
        let payload = encode_arg6(FileType::Dff, 9, &url);
        // 1 + 1 + 4 + 1 + 255
        assert_eq!(payload.len(), 262);
        assert_eq!(payload[6], 255);
    }

    #[test]
    fn artconfig_parse_kept() {
        let entries = load_artconfig(
            "AddSimpleModel(-1, 400, -2000, \"a.dff\", \"a.txd\")\n// komentar\nAddCharModel(1, 2, \"b.dff\", \"b.txd\")\n",
        );
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries[0],
            ArtconfigEntry::Simple { virtual_world: -1, base_id: 400, new_id: -2000, .. }
        ));
        assert!(matches!(entries[1], ArtconfigEntry::Char { .. }));
    }
}
