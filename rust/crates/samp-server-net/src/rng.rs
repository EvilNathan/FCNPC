//! RNG kecil deterministik (SplitMix64) untuk kebutuhan server.
//!
//! std saja — tanpa dependensi eksternal. Dipakai untuk: seed cookie
//! (`rand()` sekali di start, reseed berkala — perilaku binary memakai
//! `rand()` C; nilai pastinya tidak perlu sama, hanya sifatnya:
//! seed u32 baru tiap reseed), token server, string 16-hex acak paket
//! `0x0c`, dan materi acak handshake security-ON (20/32 byte).
//!
//! Seed awal berasal dari jam (`SystemTime`) di `Server::new`; semua
//! logika yang diuji memakai seed eksplisit lewat `NetConfig`, jadi
//! test tetap deterministik.

/// RNG SplitMix64 — state 64 bit, output 64 bit.
#[derive(Debug, Clone)]
pub struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    /// Buat RNG dari seed 64 bit (seed 0 diganti konstanta nonzero agar
    /// tidak terjebak di urutan nol).
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E3779B97F4A7C15 } else { seed },
        }
    }

    /// Seed dari jam sistem (nanos sejak epoch) — hanya untuk start
    /// server nyata, bukan untuk logika yang diuji.
    pub fn from_time() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678_9ABC_DEF0);
        Self::new(nanos ^ 0xA076_1D64_7F3D_1F2B)
    }

    /// u64 berikutnya.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    /// u32 berikutnya (32 bit atas).
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Satu byte acak.
    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    /// Isi buffer dengan byte acak.
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.next_u8();
        }
    }

    /// 16 digit hex acak (lowercase) — untuk string paket `0x0c`.
    /// Sumber tabel 256-entri stride 0x60 di binary adalah INFERENSI
    /// (lihat `handshake.rs`); yang TERAMATI hanyalah "16 hex digit
    /// acak", jadi generator ini memakai RNG langsung.
    pub fn next_hex16(&mut self) -> [u8; 16] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 16];
        for b in out.iter_mut() {
            *b = HEX[(self.next_u64() & 0xF) as usize];
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_deterministic_same_seed() {
        let mut a = SimpleRng::new(42);
        let mut b = SimpleRng::new(42);
        for _ in 0..10 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn rng_hex16_is_16_lowercase_hex_digits() {
        let mut rng = SimpleRng::new(7);
        let hex = rng.next_hex16();
        assert_eq!(hex.len(), 16);
        assert!(hex.iter().all(|b| b.is_ascii_hexdigit()));
        // Seed berbeda -> string berbeda (hampir pasti).
        let mut rng2 = SimpleRng::new(8);
        assert_ne!(hex, rng2.next_hex16());
    }
}
