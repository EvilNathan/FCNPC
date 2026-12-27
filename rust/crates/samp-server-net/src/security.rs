//! Security-on RakNet: SYN-cookie SHA-1 + RSA raw u256
//! (`re/phase4/research-report.md` §2.5, `worker2-crypto-pending.md`
//! §1.8).
//!
//! Derivasi (TERAMATI, source RakNet + binary):
//! ```text
//! synCookie = SHA1(addr[4] || port[2] || serverRandom20[20])
//! key16[i]  = synCookie[i] XOR clientRandom20[i], i = 0..15
//! ```
//! `addr[4]` = oktet IP (urutan jaringan = byte u32 LE host),
//! `port[2]` = port LE. Client mengenkripsi `clientRandom20`
//! (buffer 32B, nol sesudahnya) dengan RSA publik server — raw
//! `m^e mod n`, u256, tanpa padding (`0x807a020` modpow 8 limb);
//! server mendekripsi dengan operasi private `0x807b150` (p,q).
//! Kunci 16B hasil XOR hidup di `rs+0x851`; enkripsi paketnya TEA
//! varian lemah (lihat `tea.rs`), bukan AES — nama "AESKey" di
//! riset 4b merujuk stock RakNet, jalur paket SA-MP fork = TEA
//! (Fase 4a TERAMATI).
//!
//! Handshake security-on (ID SA-MP asli):
//! - S→C `0x0f` 57B: `[ID][synCookie 20][e u32][n 32]`
//! - C→S `0x0f` 57B: echo e/n yang sama (verifikasi `80742d0`)
//! - S→C `0x10` 53B: `[ID][synCookie echo 20][RSA(serverRandom) 32]`
//! - C→S `0x10` 53B: `[ID][synCookie echo 20][RSA(clientRandom) 32]`
//! - lalu `0x22`+`0x0c`, state 7 menunggu datagram terenkripsi
//!   pertama (`len%8==0`) sebelum `SetEncryptionOn`.
//!
//! Rotasi `serverRandom20` (`0x806e900` TERAMATI): tiap 5000 ms,
//! lama → slot "sebelumnya" (`+0xd99`), baru di `+0xd85`;
//! verifikasi `0x10` menerima keduanya.
//!
//! **BELUM (probe 4d):** ekstraksi p,q preset client SA-MP
//! (key pair bawaan tidak ada di open.mp; tanpa p,q yang cocok
//! preset client, security-on kompatibel tidak terbukti).
//! Security-on tanpa key pair terkonfigurasi → handshake menolak
//! dengan jelas (lihat `handshake.rs`).
//!
//! Urutan limb RSA 32B **TERAMATI** (Fase 7 W7-5b): modpow
//! `0x807a020` memproses limb 0 dulu dengan bit LSB-first dan
//! hasil berawal limb0=1; CRT `0x807b150` memakai p/q 4 limb
//! urutan memori menaik — blob wire 32B adalah citra memori
//! bigint 8 limb u32 **little-endian** (limb0 = paling tidak
//! signifikan di alamat terendah). `U256::from_le_bytes32` /
//! `to_le_bytes32` di sini persis urutan itu (random20 di byte
//! rendah agar m < n).

use crate::rng::SimpleRng;
use crate::sha1::sha1;
use std::cmp::Ordering;
use std::net::Ipv4Addr;

/// Interval rotasi serverRandom20: 5000 ms (`0x806e900`).
pub const SECURITY_ROTATE_MS: u64 = 5000;

/// `synCookie = SHA1(addr[4] || port[2] || serverRandom20[20])`.
pub fn syn_cookie(ip: Ipv4Addr, port: u16, server_random20: &[u8; 20]) -> [u8; 20] {
    let mut input = Vec::with_capacity(26);
    input.extend_from_slice(&ip.octets());
    input.extend_from_slice(&port.to_le_bytes());
    input.extend_from_slice(server_random20);
    sha1(&input)
}

/// `key16[i] = synCookie[i] XOR clientRandom20[i]`, i 0..15.
pub fn derive_key16(syn_cookie: &[u8; 20], client_random20: &[u8; 20]) -> [u8; 16] {
    let mut key = [0u8; 16];
    for i in 0..16 {
        key[i] = syn_cookie[i] ^ client_random20[i];
    }
    key
}

/// Materi keamanan server: serverRandom20 kini + sebelumnya +
/// jadwal rotasi (`rakPeer+0xd85/+0xd99/+0xd81`).
#[derive(Debug, Clone)]
pub struct SecurityMaterial {
    /// `+0xd85` — random kini.
    pub current: [u8; 20],
    /// `+0xd99` — random sebelumnya (verifikasi `0x10` menerima).
    pub previous: [u8; 20],
    /// `+0xd81` — waktu rotasi berikutnya (ms).
    pub next_rotate_ms: u64,
}

impl SecurityMaterial {
    /// Materi baru dari RNG (InitializeSecurity memanggil rotasi
    /// pertama; di sini current terisi, previous = current).
    pub fn new(rng: &mut SimpleRng, now_ms: u64) -> Self {
        let mut current = [0u8; 20];
        rng.fill_bytes(&mut current);
        Self {
            previous: current,
            current,
            next_rotate_ms: now_ms.wrapping_add(SECURITY_ROTATE_MS),
        }
    }

    /// Rotasi bila waktunya (`0x806e900`): previous ← current,
    /// current ← 20 byte acak, jadwal +5000 ms. `true` bila rotasi.
    pub fn maybe_rotate(&mut self, now_ms: u64, rng: &mut SimpleRng) -> bool {
        if now_ms < self.next_rotate_ms {
            return false;
        }
        self.previous = self.current;
        rng.fill_bytes(&mut self.current);
        self.next_rotate_ms = now_ms.wrapping_add(SECURITY_ROTATE_MS);
        true
    }

    /// synCookie untuk peer dari random kini.
    pub fn cookie_for(&self, ip: Ipv4Addr, port: u16) -> [u8; 20] {
        syn_cookie(ip, port, &self.current)
    }

    /// Verifikasi echo synCookie paket `0x10` terhadap random kini
    /// ATAU sebelumnya (TERAMATI handler `0x10`).
    pub fn verify_cookie(&self, ip: Ipv4Addr, port: u16, echo: &[u8; 20]) -> bool {
        *echo == syn_cookie(ip, port, &self.current)
            || *echo == syn_cookie(ip, port, &self.previous)
    }
}

// ---------------------------------------------------------------------------
// U256 (4 limb u64 little-endian) — cukup untuk RSA raw 256-bit.
// ---------------------------------------------------------------------------

/// Bilangan 256-bit (limb u64 LE). Operasi yang dibutuhkan RSA:
/// cmp, add, sub, mulmod (shift-subtract), modpow, invers modular.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    /// Dari 32 byte little-endian (serialisasi wire RSA: bigint
    /// RakNet 8 limb u32 LE — random20 menempati byte rendah
    /// sehingga m < 2^160 < n; urutan limb TERAMATI Fase 7
    /// W7-5b dari modpow `0x807a020` + CRT `0x807b150`).
    pub fn from_le_bytes32(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            limbs[i] = u64::from_le_bytes(buf);
        }
        U256(limbs)
    }

    /// Ke 32 byte little-endian.
    pub fn to_le_bytes32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }

    fn cmp256(&self, other: &U256) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    /// `self + other` (wrap mod 2^256; pemanggil menjamin < modulus).
    fn add(&self, other: &U256) -> U256 {
        let mut out = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let v = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
        U256(out)
    }

    /// `self - other`; prasyarat `self >= other`.
    fn sub(&self, other: &U256) -> U256 {
        debug_assert!(self.cmp256(other) != Ordering::Less);
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (v1, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (v2, b2) = v1.overflowing_sub(borrow);
            out[i] = v2;
            borrow = u64::from(b1 || b2);
        }
        U256(out)
    }

    fn shl1(&self) -> U256 {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        U256(out)
    }

    fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// `self % modulus` via long division bit-per-bit.
    fn rem(&self, modulus: &U256) -> U256 {
        if modulus.is_zero() {
            return U256::ZERO;
        }
        if self.cmp256(modulus) == Ordering::Less {
            return *self;
        }
        let mut r = U256::ZERO;
        for i in (0..256).rev() {
            r = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r.cmp256(modulus) != Ordering::Less {
                r = r.sub(modulus);
            }
        }
        r
    }

    /// `(a + b) % modulus` tanpa overflow 256-bit (modulus bisa
    /// mendekati 2^256 untuk n hasil generate-keys).
    fn addmod(a: &U256, b: &U256, modulus: &U256) -> U256 {
        let threshold = modulus.sub(b);
        if a.cmp256(&threshold) != Ordering::Less {
            a.sub(&threshold)
        } else {
            a.add(b)
        }
    }

    /// `(self * other) % modulus` — double-and-add (cukup cepat
    /// untuk handshake: 256 langkah per mulmod).
    fn mulmod(&self, other: &U256, modulus: &U256) -> U256 {
        let mut result = U256::ZERO;
        let mut acc = self.rem(modulus);
        for i in 0..256 {
            if other.bit(i) {
                result = Self::addmod(&result, &acc, modulus);
            }
            acc = Self::addmod(&acc, &acc, modulus);
        }
        result
    }

    /// `self^exp % modulus` (square-and-multiply, gaya `0x807a020`).
    pub fn modpow(&self, exp: &U256, modulus: &U256) -> U256 {
        if modulus.is_zero() || *modulus == U256::ONE {
            return U256::ZERO;
        }
        let mut result = U256::ONE;
        let mut base = self.rem(modulus);
        for i in 0..256 {
            if exp.bit(i) {
                result = result.mulmod(&base, modulus);
            }
            base = base.mulmod(&base, modulus);
        }
        result
    }

    /// Invers modular `self^-1 mod modulus` (Euclid diperluas,
    /// gaya `0x807a4f0`); `None` bila gcd != 1.
    pub fn modinv(&self, modulus: &U256) -> Option<U256> {
        // (t, newt) bertanda; (r, newr) tak bertanda.
        let (mut t_sign, mut t) = (false, U256::ZERO);
        let (mut nt_sign, mut nt) = (false, U256::ONE);
        let mut r = *modulus;
        let mut nr = self.rem(modulus);
        while !nr.is_zero() {
            let q = div(&r, &nr);
            let tmp_t = sub_signed((t_sign, t), mul_signed_u256((nt_sign, nt), &q, modulus), modulus);
            t_sign = nt_sign;
            t = nt;
            nt_sign = tmp_t.0;
            nt = tmp_t.1;
            let tmp_r = r.sub(&mulmod_plain(&q, &nr));
            r = nr;
            nr = tmp_r;
        }
        if r != U256::ONE {
            return None;
        }
        // t mod modulus (t bertanda; normalisasi ke [0, modulus)).
        let t = t.rem(modulus);
        if t_sign && !t.is_zero() {
            Some(modulus.sub(&t))
        } else {
            Some(t)
        }
    }
}

/// Pembagian `a / b` (b != 0) via long division.
fn div(a: &U256, b: &U256) -> U256 {
    if a.cmp256(b) == Ordering::Less {
        return U256::ZERO;
    }
    let mut q = U256::ZERO;
    let mut r = U256::ZERO;
    for i in (0..256).rev() {
        r = r.shl1();
        if a.bit(i) {
            r.0[0] |= 1;
        }
        if r.cmp256(b) != Ordering::Less {
            r = r.sub(b);
            q.0[i / 64] |= 1u64 << (i % 64);
        }
    }
    q
}

/// `a * b` tanpa modulus (wrap 256-bit; hanya dipakai q*nr <= r).
fn mulmod_plain(a: &U256, b: &U256) -> U256 {
    let mut out = U256::ZERO;
    let mut acc = *a;
    for i in 0..256 {
        if b.bit(i) {
            out = out.add(&acc);
        }
        acc = acc.shl1();
    }
    out
}

/// `(sign, mag) * q mod modulus` untuk langkah Euclid.
fn mul_signed_u256(v: (bool, U256), q: &U256, modulus: &U256) -> (bool, U256) {
    (v.0, v.1.mulmod(q, modulus))
}

/// `(sign, mag) - (sign, mag)` dengan magnitudo termodulus.
fn sub_signed(a: (bool, U256), b: (bool, U256), modulus: &U256) -> (bool, U256) {
    // a - b = a + (-b)
    let b_neg = (!b.0, b.1);
    if a.0 == b_neg.0 {
        let sum = a.1.add(&b_neg.1);
        let sum = if sum.cmp256(modulus) != Ordering::Less {
            sum.sub(modulus)
        } else {
            sum
        };
        (a.0, sum)
    } else {
        match a.1.cmp256(&b_neg.1) {
            Ordering::Greater | Ordering::Equal => (a.0, a.1.sub(&b_neg.1)),
            Ordering::Less => (b_neg.0, b_neg.1.sub(&a.1)),
        }
    }
}

// ---------------------------------------------------------------------------
// RSA key pair (raw, tanpa padding)
// ---------------------------------------------------------------------------

/// Key pair RSA server untuk security-on: prima p, q + eksponen
/// publik e (u32 di paket `0x0f`). Operasi private memakai CRT
/// (dP, dQ, qInv dihitung saat konstruksi).
///
/// **BELUM:** p,q preset client SA-MP belum diekstrak (probe 4d);
/// key pair acak tidak kompatibel dengan client asli.
#[derive(Debug, Clone)]
pub struct RsaKeyPair {
    p: U256,
    q: U256,
    e: u32,
    n: U256,
    dp: U256,
    dq: U256,
    q_inv: U256,
}

impl RsaKeyPair {
    /// Bangun dari p, q, e. `None` bila p/q genap/≤1, n melampaui
    /// 256 bit, atau e tidak koprima dengan p-1/q-1.
    pub fn new(p: U256, q: U256, e: u32) -> Option<Self> {
        if e < 3 || e.is_multiple_of(2) {
            return None;
        }
        if p.cmp256(&U256::ONE) != Ordering::Greater
            || q.cmp256(&U256::ONE) != Ordering::Greater
            || !p.is_odd()
            || !q.is_odd()
        {
            return None;
        }
        // n = p*q harus muat 256 bit: cek limb atas hasil kali.
        let n = mul_wide_check(&p, &q)?;
        let e256 = U256::from_u64(u64::from(e));
        let dp = e256.modinv(&p.sub(&U256::ONE))?;
        let dq = e256.modinv(&q.sub(&U256::ONE))?;
        let q_inv = q.modinv(&p)?;
        Some(Self {
            p,
            q,
            e,
            n,
            dp,
            dq,
            q_inv,
        })
    }

    /// Eksponen publik e (u32 paket `0x0f`).
    pub fn e(&self) -> u32 {
        self.e
    }

    /// Modulus n.
    pub fn n(&self) -> U256 {
        self.n
    }

    /// n sebagai 32 byte little-endian (paket `0x0f`).
    pub fn n_bytes(&self) -> [u8; 32] {
        self.n.to_le_bytes32()
    }

    /// Operasi publik `m^e mod n` atas blok 32B LE.
    pub fn public_op(&self, m: &[u8; 32]) -> [u8; 32] {
        let m = U256::from_le_bytes32(m);
        m.modpow(&U256::from_u64(u64::from(self.e)), &self.n)
            .to_le_bytes32()
    }

    /// Operasi private `c^d mod n` (CRT) atas blok 32B LE —
    /// padanan `0x807b150` sisi server.
    pub fn private_op(&self, c: &[u8; 32]) -> [u8; 32] {
        let c = U256::from_le_bytes32(c);
        let m1 = c.modpow(&self.dp, &self.p);
        let m2 = c.modpow(&self.dq, &self.q);
        // h = qInv * (m1 - m2) mod p
        let diff = if m1.cmp256(&m2) == Ordering::Less {
            // m1 - m2 mod p = m1 + p - (m2 mod p)
            let m2p = m2.rem(&self.p);
            if m1.cmp256(&m2p) == Ordering::Less {
                m1.add(&self.p).sub(&m2p)
            } else {
                m1.sub(&m2p)
            }
        } else {
            m1.sub(&m2).rem(&self.p)
        };
        let h = self.q_inv.mulmod(&diff, &self.p);
        // m = m2 + h*q
        m2.add(&mulmod_plain(&h, &self.q)).to_le_bytes32()
    }
}

/// Uji prima Rabin-Miller 5 ronde atas kandidat 128-bit
/// (padanan generate-keys binary: 128-bit, 5 ronde — TERAMATI
/// statis Fase 5).
fn is_probable_prime_128(n: &U256, rng: &mut crate::rng::SimpleRng) -> bool {
    if n.cmp256(&U256::from_u64(3)) != Ordering::Greater {
        return *n == U256::from_u64(2) || *n == U256::from_u64(3);
    }
    if !n.is_odd() {
        return false;
    }
    // n-1 = 2^s * d
    let n_minus_1 = n.sub(&U256::ONE);
    let mut d = n_minus_1;
    let mut s = 0u32;
    while !d.is_odd() {
        // d /= 2
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in (0..4).rev() {
            out[i] = (d.0[i] >> 1) | (carry << 63);
            carry = d.0[i] & 1;
        }
        d = U256(out);
        s += 1;
    }
    'rounds: for _ in 0..5 {
        // Basis acak di [2, n-2]: ambil 128-bit lalu rem.
        let mut limbs = [0u64; 4];
        limbs[0] = rng.next_u64();
        limbs[1] = rng.next_u64();
        let span = n.sub(&U256::from_u64(3));
        let a = U256(limbs).rem(&span).add(&U256::from_u64(2));
        let mut x = a.modpow(&d, n);
        if x == U256::ONE || x == n_minus_1 {
            continue 'rounds;
        }
        for _ in 1..s {
            x = x.mulmod(&x, n);
            if x == n_minus_1 {
                continue 'rounds;
            }
        }
        return false;
    }
    true
}

/// Bangkitkan satu prima 128-bit gaya binary: limb atas
/// `|= WORDHIGHBIT` (bit 127), limb0 ganjil (TERAMATI statis).
fn generate_prime_128(rng: &mut crate::rng::SimpleRng) -> U256 {
    loop {
        let mut limbs = [0u64; 4];
        limbs[0] = rng.next_u64() | 1;
        limbs[1] = rng.next_u64() | (1u64 << 63);
        let cand = U256(limbs);
        if is_probable_prime_128(&cand, rng) {
            return cand;
        }
    }
}

/// Generate-keys security-on (Fase 5): dua prima 128-bit
/// Rabin-Miller 5 ronde, e = 65537 (derivasi binary `0x8079090`
/// mulai `0xffff` — TERAMATI statis; tidak ada preset p/q).
/// Ulangi sampai e koprima dengan p-1/q-1.
pub fn generate_rsa_keypair(rng: &mut crate::rng::SimpleRng) -> RsaKeyPair {
    loop {
        let p = generate_prime_128(rng);
        let q = generate_prime_128(rng);
        if p == q {
            continue;
        }
        if let Some(kp) = RsaKeyPair::new(p, q, 65537) {
            return kp;
        }
    }
}

/// `p * q` bila muat 256 bit, else `None`.
fn mul_wide_check(p: &U256, q: &U256) -> Option<U256> {
    // Hasil kali penuh 512 bit via limb u128; tolak bila limb >= 4 nonzero.
    let mut wide = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let v = u128::from(p.0[i]) * u128::from(q.0[j]) + u128::from(wide[i + j]) + carry;
            wide[i + j] = v as u64;
            carry = v >> 64;
        }
        wide[i + 4] = carry as u64;
    }
    if wide[4..].iter().any(|&l| l != 0) {
        return None;
    }
    Some(U256([wide[0], wide[1], wide[2], wide[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syn_cookie_is_sha1_addr_port_random() {
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let rnd = [0x11u8; 20];
        let mut input = Vec::new();
        input.extend_from_slice(&ip.octets());
        input.extend_from_slice(&50000u16.to_le_bytes());
        input.extend_from_slice(&rnd);
        assert_eq!(syn_cookie(ip, 50000, &rnd), sha1(&input));
        // Port/IP/random berbeda -> cookie berbeda.
        assert_ne!(syn_cookie(ip, 50001, &rnd), syn_cookie(ip, 50000, &rnd));
    }

    #[test]
    fn derive_key16_xor_first_16() {
        let syn = [0xABu8; 20];
        let client = [0x55u8; 20];
        assert_eq!(derive_key16(&syn, &client), [0xFEu8; 16]);
        // Byte 16..19 tidak ikut.
        let mut client2 = client;
        client2[16..].fill(0x00);
        assert_eq!(derive_key16(&syn, &client2), [0xFEu8; 16]);
    }

    #[test]
    fn security_material_rotation_5000ms() {
        let mut rng = SimpleRng::new(42);
        let mut mat = SecurityMaterial::new(&mut rng, 1000);
        let first = mat.current;
        assert!(!mat.maybe_rotate(5999, &mut rng));
        assert_eq!(mat.current, first);
        assert!(mat.maybe_rotate(6000, &mut rng));
        assert_eq!(mat.previous, first);
        assert_ne!(mat.current, first);
        // Verifikasi menerima kini + sebelumnya.
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        assert!(mat.verify_cookie(ip, 7777, &syn_cookie(ip, 7777, &mat.current)));
        assert!(mat.verify_cookie(ip, 7777, &syn_cookie(ip, 7777, &first)));
        assert!(!mat.verify_cookie(ip, 7777, &[0u8; 20]));
    }

    #[test]
    fn u256_be_roundtrip_and_modpow_small() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0xa1;
        bytes[1] = 0x0c; // 3233
        let n = U256::from_le_bytes32(&bytes);
        assert_eq!(n.to_le_bytes32(), bytes);
        // 65^17 mod 3233 = 2790 (contoh RSA klasik p=61 q=53 e=17).
        let c = U256::from_u64(65).modpow(&U256::from_u64(17), &n);
        assert_eq!(c, U256::from_u64(2790));
    }

    /// KAT urutan limb LE (TERAMATI Fase 7 W7-5b): byte 0 =
    /// bit terendah limb u32 0; byte 4 = limb u32 1; byte 31 =
    /// byte tertinggi limb u32 7. Blob wire = citra memori
    /// bigint binary.
    #[test]
    fn rsa_limb_order_le_kat() {
        let mut b = [0u8; 32];
        b[0] = 1;
        assert_eq!(U256::from_le_bytes32(&b), U256::ONE);
        let mut b = [0u8; 32];
        b[4] = 1;
        assert_eq!(U256::from_le_bytes32(&b).0, [1u64 << 32, 0, 0, 0]);
        let mut b = [0u8; 32];
        b[31] = 1;
        assert_eq!(U256::from_le_bytes32(&b).0, [0, 0, 0, 1u64 << 56]);
        assert_eq!(U256([0, 0, 0, 1u64 << 56]).to_le_bytes32()[31], 1);
        // KAT dekripsi klasik: 2790^2753 mod 3233 = 65.
        let n = U256::from_u64(3233);
        assert_eq!(
            U256::from_u64(2790).modpow(&U256::from_u64(2753), &n),
            U256::from_u64(65)
        );
        // Byte asimetris: n=3233 sebagai [0xa1,0x0c,0...] LE.
        let mut nb = [0u8; 32];
        nb[0] = 0xa1;
        nb[1] = 0x0c;
        assert_eq!(U256::from_le_bytes32(&nb).0[0], 3233);
    }

    #[test]
    fn generate_rsa_keypair_roundtrip_e65537() {
        let mut rng = SimpleRng::new(0x5eed);
        let kp = generate_rsa_keypair(&mut rng);
        assert_eq!(kp.e(), 65537);
        // n 256-bit: byte atas nonzero (dua prima 128-bit bit127).
        assert!(kp.n_bytes()[31] != 0);
        let mut m = [0u8; 32];
        m[..20].copy_from_slice(&[0x42u8; 20]);
        let c = kp.public_op(&m);
        assert_eq!(kp.private_op(&c), m);
    }

    #[test]
    fn rsa_classic_vector_61_53() {
        let kp = RsaKeyPair::new(U256::from_u64(61), U256::from_u64(53), 17).unwrap();
        assert_eq!(kp.n(), U256::from_u64(3233));
        let mut m = [0u8; 32];
        m[0] = 65;
        let c = kp.public_op(&m);
        let mut expected = [0u8; 32];
        expected[0] = 0xe6;
        expected[1] = 0x0a; // 2790 = 0x0AE6
        assert_eq!(c, expected);
        assert_eq!(kp.private_op(&c), m);
    }

    #[test]
    fn rsa_roundtrip_128bit_primes() {
        // p = 2^127-1 (prima Mersenne), q = 2^107-1 (prima Mersenne).
        let p = U256::from_le_bytes32(&{
            let mut b = [0u8; 32];
            b[..15].fill(0xff);
            b[15] = 0x7f;
            b
        });
        let q = U256::from_le_bytes32(&{
            let mut b = [0u8; 32];
            b[..13].fill(0xff);
            b[13] = 0x07;
            b
        });
        let kp = RsaKeyPair::new(p, q, 65537).unwrap();
        // m = clientRandom20 (buffer 32B, nol sesudahnya) gaya handshake.
        let mut m = [0u8; 32];
        m[..20].copy_from_slice(&[0x42u8; 20]);
        let c = kp.public_op(&m);
        assert_ne!(c, m);
        assert_eq!(kp.private_op(&c), m);
        // Key derivation ujung-ke-ujung: key16 sama di kedua sisi.
        let syn = [0x11u8; 20];
        let mut client20 = [0u8; 20];
        client20.copy_from_slice(&kp.private_op(&c)[..20]);
        assert_eq!(derive_key16(&syn, &client20), derive_key16(&syn, &[0x42u8; 20]));
    }

    #[test]
    fn rsa_rejects_bad_params() {
        assert!(RsaKeyPair::new(U256::from_u64(60), U256::from_u64(53), 17).is_none()); // p genap
        assert!(RsaKeyPair::new(U256::from_u64(61), U256::from_u64(53), 16).is_none()); // e genap
        assert!(RsaKeyPair::new(U256::ONE, U256::from_u64(53), 17).is_none());
    }

    #[test]
    fn modinv_known_values() {
        // 17^-1 mod 60 = 53 (17*53=901=15*60+1).
        assert_eq!(
            U256::from_u64(17).modinv(&U256::from_u64(60)),
            Some(U256::from_u64(53))
        );
        // 3 tidak koprima dengan 60.
        assert_eq!(U256::from_u64(3).modinv(&U256::from_u64(60)), None);
    }
}

