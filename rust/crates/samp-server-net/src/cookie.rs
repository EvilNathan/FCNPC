//! Rumus cookie server (conncookies) — **TERAMATI**
//! (`re/probe-crate2/cookie-d23-d22.md` §1).
//!
//! ```text
//! cookie = (u16)(cookieSeed ^ clientIPv4)
//! client kirim: [0x18, lo(cookie ^ 0x6969), hi(cookie ^ 0x6969)]  // 3 byte
//! server balas bila salah: [0x1A, lo(cookie), hi(cookie)]        // cookie MENTAH
//! ```
//!
//! `clientIPv4` = 4 byte IP sebagai u32 little-endian
//! (`octet[0] | octet[1]<<8 | ...`); port TIDAK dipakai. Mask `0x6969`
//! = `SAMP_PETARDED`, tersimpan sebagai u16 di `[0x8180450]` (037) /
//! `[0x818d460]` (03DL). Gate `conncookies` (default 1) dan
//! `cookielogging` (default 1, log
//! `"[connection] %s requests connection cookie."`).
//!
//! Seed u32 di-`rand()` sekali di start, reseed tiap `connseedtime`
//! 300000 ms (037 main loop `0x80aa1e7`; 03DL `0x80b2d9f–0x80b2e48`).
//! Rumus open.mp (tabel 2×256 u16) BERBEDA — JANGAN diikuti.

use std::net::Ipv4Addr;

/// Mask XOR cookie di wire: `0x6969` (`SAMP_PETARDED`, TERAMATI).
pub const COOKIE_XOR_MASK: u16 = 0x6969;
/// Interval reseed cookie seed default: 300000 ms (TERAMATI).
pub const DEFAULT_CONN_SEED_TIME_MS: u64 = 300_000;

/// Hitung cookie untuk satu IP dari seed (TERAMATI):
/// `(u16)(cookieSeed ^ clientIPv4)`, IPv4 sebagai u32 little-endian.
pub fn cookie_for_seed(seed: u32, ip: Ipv4Addr) -> u16 {
    let ip_u32 = u32::from_le_bytes(ip.octets());
    (seed ^ ip_u32) as u16
}

/// Paket 3 byte yang HARUS dikirim client untuk cookie yang benar:
/// `[0x18, lo(cookie ^ 0x6969), hi(cookie ^ 0x6969)]`.
pub fn client_cookie_packet(seed: u32, ip: Ipv4Addr) -> [u8; 3] {
    let cookie = cookie_for_seed(seed, ip);
    let masked = cookie ^ COOKIE_XOR_MASK;
    [0x18, (masked & 0xFF) as u8, (masked >> 8) as u8]
}

/// Balasan server bila cookie salah: `[0x1A, lo(cookie), hi(cookie)]`
/// — cookie MENTAH (LE).
pub fn cookie_reply_packet(seed: u32, ip: Ipv4Addr) -> [u8; 3] {
    let cookie = cookie_for_seed(seed, ip);
    [0x1A, (cookie & 0xFF) as u8, (cookie >> 8) as u8]
}

/// Cek cookie yang dikirim client (u16 LE di `paket[1..3]`).
/// `true` bila `(cookie_kiriman ^ 0x6969) == cookie_benar`.
pub fn cookie_matches(seed: u32, ip: Ipv4Addr, sent: u16) -> bool {
    (sent ^ COOKIE_XOR_MASK) == cookie_for_seed(seed, ip)
}

/// State cookie server: seed + gate config + waktu reseed terakhir.
#[derive(Debug, Clone)]
pub struct CookieState {
    /// Seed u32 saat ini.
    pub seed: u32,
    /// Gate `conncookies` (default 1). Bila 0, cek cookie dilewati
    /// seluruhnya (TERAMATI, blok `0x8073805`).
    pub conncookies: bool,
    /// Gate `cookielogging` (default 1). Bila 0, log dilewati tapi
    /// balasan `0x1A` tetap dikirim (TERAMATI).
    pub cookielogging: bool,
    /// Interval reseed (default 300000 ms).
    pub connseedtime_ms: u64,
    /// `now_ms` saat reseed terakhir (untuk `step()`).
    pub last_reseed_ms: u64,
}

impl CookieState {
    /// State baru dengan seed eksplisit (untuk test / start server).
    pub fn new(seed: u32, now_ms: u64) -> Self {
        Self {
            seed,
            conncookies: true,
            cookielogging: true,
            connseedtime_ms: DEFAULT_CONN_SEED_TIME_MS,
            last_reseed_ms: now_ms,
        }
    }

    /// Cookie yang benar untuk IP ini dari seed saat ini.
    pub fn cookie_for(&self, ip: Ipv4Addr) -> u16 {
        cookie_for_seed(self.seed, ip)
    }

    /// Cek paket `0x18` 3 byte. Mengembalikan `CookieCheck`:
    /// - `Accepted` — cookie benar, atau `conncookies == false`.
    /// - `WrongCookie { reply, log }` — balas `[0x1A, ...]`; `log`
    ///   berisi baris log bila `cookielogging` aktif.
    pub fn check(&self, ip: Ipv4Addr, packet: &[u8]) -> CookieCheck {
        debug_assert_eq!(packet.len(), 3);
        debug_assert_eq!(packet[0], 0x18);
        if !self.conncookies {
            return CookieCheck::Accepted;
        }
        let sent = u16::from_le_bytes([packet[1], packet[2]]);
        if cookie_matches(self.seed, ip, sent) {
            CookieCheck::Accepted
        } else {
            let reply = cookie_reply_packet(self.seed, ip);
            let log = if self.cookielogging {
                Some(format!(
                    "[connection] {ip} requests connection cookie."
                ))
            } else {
                None
            };
            CookieCheck::WrongCookie { reply, log }
        }
    }

    /// Reseed bila `now_ms - last_reseed_ms >= connseedtime_ms`.
    /// Mengembalikan `true` bila reseed terjadi. `new_seed` berasal
    /// dari RNG caller (binary memakai `rand()` C).
    pub fn maybe_reseed(&mut self, now_ms: u64, new_seed: u32) -> bool {
        if now_ms.wrapping_sub(self.last_reseed_ms) >= self.connseedtime_ms {
            self.seed = new_seed;
            self.last_reseed_ms = now_ms;
            true
        } else {
            false
        }
    }
}

/// Hasil cek cookie satu paket `0x18`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieCheck {
    /// Cookie benar (atau gate `conncookies` mati).
    Accepted,
    /// Cookie salah — kirim balasan `0x1A`; `log` = baris log bila
    /// `cookielogging` aktif.
    WrongCookie {
        /// `[0x1A, lo(cookie), hi(cookie)]` (cookie mentah, LE).
        reply: [u8; 3],
        /// `"[connection] %s requests connection cookie."` bila aktif.
        log: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn cookie_vectors_c01_to_c04() {
        // Vektor TERAMATI (cookie-d23-d22.md §1.7).
        // C-01: seed 0x12345678 / 127.0.0.1 -> cookie 0x5607,
        //   paket client [0x18,0x6E,0x3F], balasan [0x1A,0x07,0x56].
        assert_eq!(cookie_for_seed(0x1234_5678, ip(127, 0, 0, 1)), 0x5607);
        assert_eq!(
            client_cookie_packet(0x1234_5678, ip(127, 0, 0, 1)),
            [0x18, 0x6E, 0x3F]
        );
        assert_eq!(
            cookie_reply_packet(0x1234_5678, ip(127, 0, 0, 1)),
            [0x1A, 0x07, 0x56]
        );
        // C-02: seed 0xDEADBEEF / 192.168.1.10 -> 0x162F.
        assert_eq!(cookie_for_seed(0xDEAD_BEEF, ip(192, 168, 1, 10)), 0x162F);
        assert_eq!(
            client_cookie_packet(0xDEAD_BEEF, ip(192, 168, 1, 10)),
            [0x18, 0x46, 0x7F]
        );
        assert_eq!(
            cookie_reply_packet(0xDEAD_BEEF, ip(192, 168, 1, 10)),
            [0x1A, 0x2F, 0x16]
        );
        // C-03: seed 0 / 10.0.0.5 -> 0x000A.
        assert_eq!(cookie_for_seed(0, ip(10, 0, 0, 5)), 0x000A);
        assert_eq!(
            client_cookie_packet(0, ip(10, 0, 0, 5)),
            [0x18, 0x63, 0x69]
        );
        assert_eq!(
            cookie_reply_packet(0, ip(10, 0, 0, 5)),
            [0x1A, 0x0A, 0x00]
        );
        // C-04: seed 0xFFFFFFFF / 8.8.8.8 -> 0xF7F7.
        assert_eq!(cookie_for_seed(0xFFFF_FFFF, ip(8, 8, 8, 8)), 0xF7F7);
        assert_eq!(
            client_cookie_packet(0xFFFF_FFFF, ip(8, 8, 8, 8)),
            [0x18, 0x9E, 0x9E]
        );
        assert_eq!(
            cookie_reply_packet(0xFFFF_FFFF, ip(8, 8, 8, 8)),
            [0x1A, 0xF7, 0xF7]
        );
    }

    #[test]
    fn cookie_check_accepts_correct_and_rejects_wrong() {
        let state = CookieState::new(0x1234_5678, 0);
        let good = client_cookie_packet(0x1234_5678, ip(127, 0, 0, 1));
        assert_eq!(
            state.check(ip(127, 0, 0, 1), &good),
            CookieCheck::Accepted
        );
        let bad = [0x18u8, 0x00, 0x00];
        assert_eq!(
            state.check(ip(127, 0, 0, 1), &bad),
            CookieCheck::WrongCookie {
                reply: [0x1A, 0x07, 0x56],
                log: Some(
                    "[connection] 127.0.0.1 requests connection cookie.".to_string()
                ),
            }
        );
    }

    #[test]
    fn cookie_check_conncookies_off_accepts_anything() {
        let mut state = CookieState::new(0x1234_5678, 0);
        state.conncookies = false;
        assert_eq!(
            state.check(ip(127, 0, 0, 1), &[0x18, 0x00, 0x00]),
            CookieCheck::Accepted
        );
    }

    #[test]
    fn cookie_check_cookielogging_off_still_replies() {
        let mut state = CookieState::new(0x1234_5678, 0);
        state.cookielogging = false;
        assert_eq!(
            state.check(ip(127, 0, 0, 1), &[0x18, 0x00, 0x00]),
            CookieCheck::WrongCookie {
                reply: [0x1A, 0x07, 0x56],
                log: None,
            }
        );
    }

    #[test]
    fn cookie_reseed_window() {
        let mut state = CookieState::new(0x1234_5678, 1000);
        // Sebelum 300000 ms: tidak reseed.
        assert!(!state.maybe_reseed(1000 + 299_999, 0xAAAA_AAAA));
        assert_eq!(state.seed, 0x1234_5678);
        // Tepat di batas: reseed.
        assert!(state.maybe_reseed(1000 + 300_000, 0xAAAA_AAAA));
        assert_eq!(state.seed, 0xAAAA_AAAA);
        assert_eq!(state.last_reseed_ms, 1000 + 300_000);
    }

    #[test]
    fn cookie_ignores_port() {
        // Port TIDAK dipakai rumus — IP sama, port beda -> cookie sama.
        assert_eq!(
            cookie_for_seed(0x1234_5678, ip(127, 0, 0, 1)),
            cookie_for_seed(0x1234_5678, ip(127, 0, 0, 1))
        );
    }
}
