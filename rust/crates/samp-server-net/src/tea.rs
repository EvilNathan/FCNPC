//! TEA varian lemah state 7 — port `re/phase4/w2-keyref.py`
//! (FAILURES 0) dari disassembly 037 (`re/phase4/worker2-crypto-pending.md`
//! §1).
//!
//! - Block encrypt `0x8092580` / decrypt `0x80927c0`: 32 iterasi,
//!   delta `0x9e3779b9`, sum-init dekripsi `32·delta = 0xc6ef3720`.
//!   Hanya `key[0..3]` yang dipakai (`key[sum&3]`,
//!   `key[(sum>>11)&3]`); `key[4..15]` tidak pernah dibaca cipher
//!   (TERAMATI) — varian TEA lemah RakNet `TEABlockEncryptor`.
//! - Framing encrypt `0x8092620`:
//!   `[checksum 1B][(rand&0xf)<<4|pad][pad byte acak][plaintext]`,
//!   total kelipatan 8, ECB per blok 8B. Decrypt `0x8092860`: tolak
//!   bila len<8 / bukan kelipatan 8 / checksum gagal.
//! - Checksum RakNet `0x804d9b0`/`0x804da80` (bukan CRC32):
//!   `s0 = 55665 (0xd971)`, per byte `x=((s>>8)^byte)&0xff`,
//!   `sum+=x`, `s=((x+s)*52845 + 22719)&0xffff` (52845=`0xce6d`,
//!   22719=`0x58bf`); byte simpan `((sum<<4)^sum)&0xff`.
//! - `0x807ce00` = `SetEncryptionOn` (flag TEA saja — TERAMATI
//!   koreksi Fase 4a): pointer kunci hanya diuji null/tidak, byte
//!   kunci TIDAK disalin jalur itu.
//!
//! **Sumber byte kunci cipher — TERSELESAIKAN Fase 6 (Worker B),
//! pemetaan lama DIBANTAH.** Cross-check client samp.dll +
//! server 037 (decompile `re/phase4/decompiles/w6-*.c`):
//! - `SetEncryptionOn` client `0x10043760` sama dengan server
//!   `0x807ce00`: arg kunci hanya diuji null; flag setter
//!   (`0x10056460` / `0x8092560`) mengabaikan arg sepenuhnya
//!   (TERAMATI).
//! - Cipher client `0x10056480` membaca `key[0..3]` di
//!   `TEA+0x24a` (rel+0x6ad); server `0x8092580` di `TEA+0x259`
//!   (rel+0x6bc). Scan disp menyeluruh kedua binary: TIDAK ADA
//!   penulis byte kunci TEA — ctor/Reset tidak menyentuhnya
//!   (Reset hanya menolkan counter rel+0x6c5/+0x6c9), `lea` TEA
//!   hanya untuk ctor/IsOn/encrypt/decrypt/dtor, dan `SetKey`
//!   base client `0x100250b0` tidak punya caller serta menulis
//!   bigint + struct di TEA+0x234, bukan kunci TEA (TERAMATI).
//! - Kunci handshake 16B memang ditulis ke `rs+0x851` (client
//!   `0x1003e359`, loop XOR `0x10040e28`) dan diteruskan ke
//!   `SetEncryptionOn` (`0x10041f57`), tetapi diabaikan di sana
//!   (TERAMATI). Jadi `key[0..3]=rs+0x851[0..3]` SALAH.
//! - Kunci efektif = byte memori TEA yang tak pernah ditulis;
//!   nol dalam praktik (array rs server hasil mmap nol,
//!   RakClient client heap segar) — **INFERENSI nol** di atas
//!   TERAMATI tak-pernah-ditulis. Cipher di sini memakai kunci
//!   nol (`TEA_EFFECTIVE_KEY`).
//! - Delta client utuh `0x9e3779b9` (TEA+0x25e; anggota rel
//!   berikutnya +0x6c5, TERAMATI). Delta server Linux
//!   terkorupsi overlap layout (impl TEA 0x274 vs layout rel
//!   0x262: byte2 = flag rel+0x6d5, byte3 = ptr array resend
//!   rel+0x6d6; sum-init tertimpa stats rel+0x6cd/+0x6d1) —
//!   server Linux asli tidak interoperabel dengan client asli
//!   pada security-on. Rust meniru sisi client (satu-satunya
//!   yang interoperabel): delta `0x9e3779b9`, sum-init
//!   `32·delta`.

use crate::rng::SimpleRng;

/// Kunci cipher efektif: nol. Byte kunci TEA tidak pernah
/// ditulis di binary server maupun client (TERAMATI Fase 6 —
/// lihat doc modul); isinya nol dari alokasi segar (INFERENSI).
/// Kunci handshake 16B (`rs+0x851`) TIDAK dipakai cipher.
pub const TEA_EFFECTIVE_KEY: [u8; 16] = [0u8; 16];

/// Delta TEA (ctor `0x80924d0`: `0xc0a3da76 ^ 0x5e94a3cf`).
pub const TEA_DELTA: u32 = 0x9e37_79b9;
/// Sum-init dekripsi: `delta << 5` = 32·delta (TEA+0x26c).
pub const TEA_SUM_INIT: u32 = 0xc6ef_3720;
/// `s` awal checksum RakNet (55665).
pub const CHECKSUM_SEED: u32 = 55665;
/// Pengali checksum RakNet (52845).
pub const CHECKSUM_MUL: u32 = 52845;
/// Penambah checksum RakNet (22719).
pub const CHECKSUM_ADD: u32 = 22719;

fn mix(v: u32) -> u32 {
    ((v << 4) ^ (v >> 5)).wrapping_add(v)
}

/// Block encrypt `0x8092580`: 32 iterasi, sum mulai 0.
/// Hanya `key[0..3]` terpakai.
pub fn tea_encrypt_block(v0: u32, v1: u32, key: &[u8; 16]) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut s: u32 = 0;
    for _ in 0..32 {
        v0 = v0.wrapping_add(mix(v1) ^ (u32::from(key[(s & 3) as usize]).wrapping_add(s)));
        s = s.wrapping_add(TEA_DELTA);
        v1 = v1.wrapping_add(mix(v0) ^ (u32::from(key[((s >> 11) & 3) as usize]).wrapping_add(s)));
    }
    (v0, v1)
}

/// Block decrypt `0x80927c0`: 32 iterasi, sum mulai `TEA_SUM_INIT`.
pub fn tea_decrypt_block(v0: u32, v1: u32, key: &[u8; 16]) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut s: u32 = TEA_SUM_INIT;
    for _ in 0..32 {
        v1 = v1.wrapping_sub(mix(v0) ^ (u32::from(key[((s >> 11) & 3) as usize]).wrapping_add(s)));
        s = s.wrapping_sub(TEA_DELTA);
        v0 = v0.wrapping_sub(mix(v1) ^ (u32::from(key[(s & 3) as usize]).wrapping_add(s)));
    }
    (v0, v1)
}

/// Checksum RakNet `0x804da80`: kembalikan u32 `sum` atas `data`.
pub fn raknet_checksum(data: &[u8]) -> u32 {
    let mut s: u32 = CHECKSUM_SEED;
    let mut total: u32 = 0;
    for &byte in data {
        let x = ((s >> 8) ^ u32::from(byte)) & 0xff;
        total = total.wrapping_add(x);
        s = ((x + s).wrapping_mul(CHECKSUM_MUL).wrapping_add(CHECKSUM_ADD)) & 0xffff;
    }
    total
}

/// Byte checksum yang disimpan framing: `((sum<<4)^sum)&0xff`.
pub fn raknet_checksum_byte(data: &[u8]) -> u8 {
    let total = raknet_checksum(data);
    (((total << 4) ^ total) & 0xff) as u8
}

/// Framing encrypt `0x8092620`:
/// `[checksum][(rand&0xf)<<4|pad][pad acak][plaintext]`, ECB 8B.
/// `rand_bytes(n)` mengembalikan n byte acak (binary: PRNG `0x807cd40`).
pub fn tea_encrypt(key: &[u8; 16], plaintext: &[u8], rand_bytes: &mut dyn FnMut(usize) -> Vec<u8>) -> Vec<u8> {
    debug_assert!(!plaintext.is_empty());
    let pad = (8 - ((plaintext.len() + 2) & 7)) & 7;
    let rnd = rand_bytes(1 + pad);
    let mut out = Vec::with_capacity(plaintext.len() + 2 + pad);
    out.push(0u8); // checksum diisi sesudah body dibangun
    out.push(((rnd[0] & 0x0f) << 4) | (pad as u8));
    out.extend_from_slice(&rnd[1..]);
    out.extend_from_slice(plaintext);
    out[0] = raknet_checksum_byte(&out[1..]);
    for chunk in out.as_chunks_mut::<8>().0 {
        let v0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let v1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let (e0, e1) = tea_encrypt_block(v0, v1, key);
        chunk[0..4].copy_from_slice(&e0.to_le_bytes());
        chunk[4..8].copy_from_slice(&e1.to_le_bytes());
    }
    out
}

/// Framing decrypt `0x8092860`. `None` = binary return 0
/// (len<8 / bukan kelipatan 8 / checksum gagal) — caller
/// `0x8080c60` lalu return 0.
pub fn tea_decrypt(key: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 8 || !data.len().is_multiple_of(8) {
        return None;
    }
    let mut out = data.to_vec();
    for chunk in out.as_chunks_mut::<8>().0 {
        let v0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let v1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let (d0, d1) = tea_decrypt_block(v0, v1, key);
        chunk[0..4].copy_from_slice(&d0.to_le_bytes());
        chunk[4..8].copy_from_slice(&d1.to_le_bytes());
    }
    let pad = usize::from(out[1] & 0x0f);
    let out_len = out.len().checked_sub(pad + 2)?;
    if raknet_checksum_byte(&out[1..]) != out[0] {
        return None;
    }
    Some(out[2 + pad..2 + pad + out_len].to_vec())
}

/// State TEA satu peer (objek di `rel+0x463`).
///
/// `set_encryption_on` meniru `0x807ce00` / client `0x10043760`:
/// `Some(key)` → flag=1, `None` → flag=0; arg kunci hanya diuji
/// null di binary (TERAMATI Fase 6). Kunci 16B disimpan di sini
/// hanya sebagai catatan materi handshake (`rs+0x851`); cipher
/// TIDAK memakainya — enkripsi/dekripsi memakai
/// `TEA_EFFECTIVE_KEY` (nol), meniru byte kunci TEA yang tak
/// pernah ditulis di kedua binary.
#[derive(Debug, Clone)]
pub struct TeaState {
    encryption_on: bool,
    key: [u8; 16],
}

impl Default for TeaState {
    fn default() -> Self {
        Self::new()
    }
}

impl TeaState {
    /// State baru: enkripsi mati, kunci nol (ctor rel + `807ce00(rel,0)`
    /// di `alloc_record`).
    pub fn new() -> Self {
        Self {
            encryption_on: false,
            key: [0u8; 16],
        }
    }

    /// `SetEncryptionOn` (`0x807ce00` / client `0x10043760`):
    /// `Some` → nyala, `None` → mati. Di binary arg hanya diuji
    /// null; di sini kunci dicatat sebagai materi handshake saja
    /// dan tidak memengaruhi cipher.
    pub fn set_encryption_on(&mut self, key: Option<&[u8; 16]>) {
        match key {
            Some(k) => {
                self.key = *k;
                self.encryption_on = true;
            }
            None => {
                self.encryption_on = false;
            }
        }
    }

    /// Catat materi kunci handshake 16B (`rs+0x851`) tanpa
    /// mengubah flag; flag dinyalakan jalur state 7 / 0x22.
    /// Cipher tidak memakai materi ini (Fase 6, TERAMATI).
    pub fn set_key(&mut self, key: &[u8; 16]) {
        self.key = *key;
    }

    /// `IsEncryptionOn` (`0x8092550`).
    pub fn is_encryption_on(&self) -> bool {
        self.encryption_on
    }

    /// Materi kunci handshake 16B tersimpan (`rs+0x851`).
    /// BUKAN kunci cipher — cipher memakai `TEA_EFFECTIVE_KEY`.
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// Enkripsi satu payload (framing `0x8092620`) memakai RNG
    /// server dan kunci efektif nol. Panggil hanya bila
    /// `is_encryption_on()`.
    pub fn encrypt(&self, plaintext: &[u8], rng: &mut SimpleRng) -> Vec<u8> {
        tea_encrypt(&TEA_EFFECTIVE_KEY, plaintext, &mut |n| {
            let mut v = vec![0u8; n];
            rng.fill_bytes(&mut v);
            v
        })
    }

    /// Dekripsi satu datagram (framing `0x8092860`) dengan kunci
    /// efektif nol; `None` = gagal.
    pub fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        tea_decrypt(&TEA_EFFECTIVE_KEY, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Kunci sintetik w2-keyref.py: bytes(range(16)); hanya [0..3] terpakai.
    const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn fixed_rand(n: usize) -> Vec<u8> {
        (0..n).map(|i| 0xA0u8.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn block_vectors_from_w2_keyref() {
        // Vektor `python3 re/phase4/w2-keyref.py` (FAILURES 0).
        assert_eq!(tea_encrypt_block(0, 0, &KEY), (0x1e84_0a59, 0xb305_2c0b));
        assert_eq!(tea_encrypt_block(1, 2, &KEY), (0x6a74_33c5, 0x77d8_6373));
        assert_eq!(
            tea_encrypt_block(0xdead_beef, 0x1234_5678, &KEY),
            (0xd413_c566, 0x82b5_76bd)
        );
        assert_eq!(
            tea_encrypt_block(0xffff_ffff, 0x8000_0000, &KEY),
            (0xbcec_d8e9, 0x8707_4077)
        );
        // Roundtrip semua vektor.
        for (v0, v1) in [(0, 0), (1, 2), (0xdead_beef, 0x1234_5678), (0xffff_ffff, 0x8000_0000)] {
            let (e0, e1) = tea_encrypt_block(v0, v1, &KEY);
            assert_eq!(tea_decrypt_block(e0, e1, &KEY), (v0, v1));
        }
    }

    #[test]
    fn key_bytes_4_to_15_ignored() {
        // Varian lemah TERAMATI: key[4..15] tidak pernah dibaca cipher.
        let mut alt = KEY;
        alt[4..].fill(0xff);
        assert_eq!(
            tea_encrypt_block(0x1122_3344, 0x5566_7788, &KEY),
            tea_encrypt_block(0x1122_3344, 0x5566_7788, &alt)
        );
    }

    #[test]
    fn checksum_constants_match_worker2() {
        // s0=55665, mul=52845, add=22719 (worker2 §1.5).
        assert_eq!(CHECKSUM_SEED, 0xd971);
        assert_eq!(CHECKSUM_MUL, 0xce6d);
        assert_eq!(CHECKSUM_ADD, 0x58bf);
        assert_eq!(raknet_checksum(b"hello"), 0x335);
        assert_eq!(raknet_checksum(b""), 0);
    }

    #[test]
    fn framing_vectors_deterministic_rand() {
        // Vektor dari w2-keyref.py dengan rand tetap 0xA0,0xA1,...
        let ct = tea_encrypt(&KEY, b"hello samp", &mut fixed_rand);
        assert_eq!(
            ct,
            vec![
                0x38, 0xaf, 0x3c, 0x8e, 0x6a, 0xb3, 0x7b, 0x9b, 0x1f, 0x0f, 0x47, 0x31, 0x69,
                0x2a, 0x8f, 0x22
            ]
        );
        assert_eq!(tea_decrypt(&KEY, &ct).as_deref(), Some(&b"hello samp"[..]));
        let ct1 = tea_encrypt(&KEY, b"A", &mut fixed_rand);
        assert_eq!(ct1, vec![0x66, 0x2a, 0xdc, 0xb0, 0xe3, 0xfd, 0x09, 0xf2]);
        assert_eq!(tea_decrypt(&KEY, &ct1).as_deref(), Some(&b"A"[..]));
    }

    #[test]
    fn framing_roundtrip_lengths_1_to_39() {
        // Semua residu pad 0..7 (w2-keyref.py: panjang 1..39 OK).
        let mut rng = SimpleRng::new(99);
        for n in 1..40usize {
            let pt: Vec<u8> = (0..n).map(|i| ((i * 37 + n) & 0xff) as u8).collect();
            let ct = tea_encrypt(&KEY, &pt, &mut |m| {
                let mut v = vec![0u8; m];
                rng.fill_bytes(&mut v);
                v
            });
            assert_eq!(ct.len() % 8, 0, "len {n}");
            assert_eq!(tea_decrypt(&KEY, &ct).as_deref(), Some(&pt[..]), "len {n}");
        }
    }

    #[test]
    fn framing_rejects_corrupt_short_odd_wrong_key() {
        let mut ct = tea_encrypt(&KEY, b"hello samp", &mut fixed_rand);
        ct[3] ^= 0xff;
        assert_eq!(tea_decrypt(&KEY, &ct), None);
        assert_eq!(tea_decrypt(&KEY, b"1234567"), None); // <8
        assert_eq!(tea_decrypt(&KEY, b"123456789"), None); // bukan kelipatan 8
        let good = tea_encrypt(&KEY, b"hello samp", &mut fixed_rand);
        assert_eq!(tea_decrypt(&[0x99u8; 16], &good), None); // kunci salah
    }

    #[test]
    fn zero_key_block_and_framing_vectors() {
        // Kunci efektif nol (Fase 6): vektor blok + framing dari
        // implementasi referensi w2-keyref.py dengan key=[0;16].
        assert_eq!(
            tea_encrypt_block(0, 0, &TEA_EFFECTIVE_KEY),
            (0xdee9_d4d8, 0xf713_1ed9)
        );
        assert_eq!(
            tea_encrypt_block(1, 2, &TEA_EFFECTIVE_KEY),
            (0xeb62_3477, 0x8090_e176)
        );
        assert_eq!(
            tea_encrypt_block(0xdead_beef, 0x1234_5678, &TEA_EFFECTIVE_KEY),
            (0xffe1_3250, 0xf952_c281)
        );
        let ct = tea_encrypt(&TEA_EFFECTIVE_KEY, b"hello samp", &mut fixed_rand);
        assert_eq!(
            ct,
            vec![
                0x65, 0x64, 0xeb, 0x80, 0x80, 0x40, 0x15, 0xac, 0xee, 0x9b, 0x6e, 0xbd, 0x2e,
                0xf2, 0x57, 0x24
            ]
        );
        assert_eq!(
            tea_decrypt(&TEA_EFFECTIVE_KEY, &ct).as_deref(),
            Some(&b"hello samp"[..])
        );
        // Kunci handshake bukan-nol tidak membuka ciphertext ini.
        assert_eq!(tea_decrypt(&KEY, &ct), None);
    }

    #[test]
    fn tea_state_set_encryption_on_flag_only_semantics() {
        let mut tea = TeaState::new();
        assert!(!tea.is_encryption_on());
        tea.set_encryption_on(Some(&KEY));
        assert!(tea.is_encryption_on());
        assert_eq!(tea.key(), &KEY);
        tea.set_encryption_on(None);
        assert!(!tea.is_encryption_on());
        // set_key tidak menyalakan flag.
        tea.set_key(&KEY);
        assert!(!tea.is_encryption_on());
        // Enkripsi/dekripsi lewat state memakai kunci efektif
        // nol, BUKAN materi handshake (Fase 6: SetEncryptionOn
        // binary mengabaikan arg kunci, TERAMATI).
        tea.set_encryption_on(Some(&KEY));
        let mut rng = SimpleRng::new(7);
        let ct = tea.encrypt(b"state 7 payload", &mut rng);
        assert_eq!(tea.decrypt(&ct).as_deref(), Some(&b"state 7 payload"[..]));
        assert_eq!(
            tea_decrypt(&TEA_EFFECTIVE_KEY, &ct).as_deref(),
            Some(&b"state 7 payload"[..])
        );
        assert_eq!(tea_decrypt(&KEY, &ct), None);
        // Dua state dengan materi handshake berbeda menghasilkan
        // ciphertext yang saling terbaca (kunci efektif sama).
        let mut other = TeaState::new();
        other.set_encryption_on(Some(&[0x5au8; 16]));
        assert_eq!(other.decrypt(&ct).as_deref(), Some(&b"state 7 payload"[..]));
    }
}
