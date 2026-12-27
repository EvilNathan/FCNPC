//! Flood gate query + rate limit connection-request + server-full attack.
//!
//! Flood gate query memakai ulang `query::FloodGate` crate 1 —
//! **jangan duplikasi**: modul ini hanya re-export/wrapper.
//!
//! Rate limit connection-request + server-full attack **TERAMATI**
//! (`re/probe-crate2/handshake-8073280.md` §5.3, §7.3):
//! - minConnTime (nilai default BELUM TERBUKTI → field konfigurasi,
//!   default 0 = nonaktif, berlabel BELUM; bila terlampaui: log
//!   `"Warning: Minimum time between new connections (%u) exceeded
//!   for %s. Ignoring the request."` + drop TANPA ban).
//! - server-full attack (1): ≥31 entri IP sama → ban 120000 ms + log
//!   `"Blocking %s due to a 'server full' attack (1)"`.
//! - server-full attack (2): pola lastFullIP/lastFullTime 30 dtk +
//!   jumlah peer == max-1 → attack (2), ban 120000 ms.

use samp_server_protocol::query::FloodGate;
use std::net::Ipv4Addr;

pub use samp_server_protocol::query::FloodGate as QueryFloodGate;
pub use samp_server_protocol::query::FLOOD_THRESHOLD_MS;

/// Durasi ban server-full attack: 120000 ms (TERAMATI, §7.6).
pub const SERVER_FULL_BAN_MS: u64 = 120_000;
/// Ambang entri IP sama untuk attack (1): 31 (TERAMATI, §5.3).
pub const SERVER_FULL_SAME_IP_THRESHOLD: usize = 31;
/// Jendela pola lastFullIP/lastFullTime untuk attack (2): 30000 ms.
pub const SERVER_FULL_WINDOW_MS: u64 = 30_000;

/// Rate limiter connection-request (`0x80738a6`, TERAMATI sebagian).
///
/// Field `min_conn_time_ms`: nilai di `[0x81aa8b4]` — nilai defaultnya
/// BELUM TERBUKTI, jadi field konfigurasi dengan default 0 = nonaktif.
/// `last_conn_req_time_ms == None` = belum ada request (tidak di-rate-limit).
#[derive(Debug, Clone)]
pub struct ConnRateLimiter {
    /// Minimum time between new connections (ms). 0 = nonaktif (BELUM
    /// TERBUKTI berapa nilai default binary — jangan dikunci).
    pub min_conn_time_ms: u64,
    /// `lastConnReqTime` — `None` = belum ada (sentinel `Option`,
    /// karena `now_ms` boleh 0 di test — sentinel 0 rusak di situ).
    pub last_conn_req_time_ms: Option<u64>,
    /// `lastWarnTime` — 0 = belum pernah warning.
    pub last_warn_time_ms: u64,
    /// `lastIP` — IP request terakhir (untuk log).
    pub last_ip: Option<Ipv4Addr>,
}

impl ConnRateLimiter {
    /// Limiter baru (default nonaktif: `min_conn_time_ms = 0`).
    pub fn new() -> Self {
        Self {
            min_conn_time_ms: 0,
            last_conn_req_time_ms: None,
            last_warn_time_ms: 0,
            last_ip: None,
        }
    }

    /// Cek rate limit untuk request baru di `now_ms` dari `ip`.
    ///
    /// - Lolos → `RateLimitDecision::Allow` (dan `lastConnReqTime =
    ///   now`, `lastIP = 0` — TERAMATI §5.3 langkah 2).
    /// - Terlampaui → `RateLimitDecision::Drop { log }`; `log` berisi
    ///   baris warning bila `lastWarnTime == 0` atau
    ///   `minConnTime < (now - lastWarnTime)` (TERAMATI); drop TANPA ban.
    pub fn check(&mut self, now_ms: u64, ip: Ipv4Addr) -> RateLimitDecision {
        if self.min_conn_time_ms == 0 {
            self.last_conn_req_time_ms = Some(now_ms);
            self.last_ip = None;
            return RateLimitDecision::Allow;
        }
        if let Some(last) = self.last_conn_req_time_ms {
            let elapsed = now_ms.wrapping_sub(last);
            if elapsed < self.min_conn_time_ms {
                let log = if self.last_warn_time_ms == 0
                    || self.min_conn_time_ms
                        < now_ms.wrapping_sub(self.last_warn_time_ms)
                {
                    self.last_warn_time_ms = now_ms;
                    Some(format!(
                        "Warning: Minimum time between new connections ({}) exceeded for {ip}. Ignoring the request.",
                        self.min_conn_time_ms
                    ))
                } else {
                    None
                };
                self.last_ip = Some(ip);
                return RateLimitDecision::Drop { log };
            }
        }
        self.last_conn_req_time_ms = Some(now_ms);
        self.last_ip = None;
        RateLimitDecision::Allow
    }
}

impl Default for ConnRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Hasil cek rate limit connection-request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Lolos — lanjut handshake.
    Allow,
    /// Drop diam-diam (tanpa ban); `log` = baris warning bila waktunya.
    Drop {
        /// Baris log warning (atau `None` bila warning di-throttle).
        log: Option<String>,
    },
}

/// State pola server-full attack (2): `lastFullIP` / `lastFullTime`.
#[derive(Debug, Clone, Default)]
pub struct ServerFullTracker {
    /// IP terakhir yang mendapat `{0x19, 0}` (alloc baru).
    pub last_full_ip: Option<Ipv4Addr>,
    /// Waktu `lastFullIP` di-set.
    pub last_full_time_ms: u64,
}

impl ServerFullTracker {
    /// Cek attack (2) (TERAMATI, §5.3 langkah 4): IP sama dengan
    /// `lastFullIP` DAN `(now - lastFullTime) < 30000` DAN jumlah peer
    /// aktif == `max_peers - 1` (arti `vtable+0x44` BELUM TERBUKTI —
    /// parameter ini adalah `max_peers` konfigurasi, bukan konstanta
    /// dari vtable).
    pub fn is_attack_2(&self, ip: Ipv4Addr, now_ms: u64, active_peers: usize, max_peers: usize) -> bool {
        if self.last_full_ip != Some(ip) {
            return false;
        }
        if now_ms.wrapping_sub(self.last_full_time_ms) >= SERVER_FULL_WINDOW_MS {
            return false;
        }
        let Some(max_minus_1) = max_peers.checked_sub(1) else {
            return false;
        };
        active_peers == max_minus_1
    }

    /// Catat alloc baru (TERAMATI: `lastFullIP = ip`, `lastFullTime = now`
    /// saat `alloc_record` berhasil di cabang `0x18`).
    pub fn note_alloc(&mut self, ip: Ipv4Addr, now_ms: u64) {
        self.last_full_ip = Some(ip);
        self.last_full_time_ms = now_ms;
    }
}

/// Flood gate query — wrapper atas `FloodGate` crate 1 (reuse, jangan
/// duplikasi). Quirk IP-sama-tidak-pernah-di-throttle dipertahankan.
#[derive(Debug, Clone)]
pub struct QueryFloodGateWrapper {
    inner: FloodGate,
}

impl QueryFloodGateWrapper {
    /// Gate baru.
    pub fn new() -> Self {
        Self {
            inner: FloodGate::new(),
        }
    }

    /// Keputusan gate (delegasi ke crate 1).
    pub fn allow(&mut self, now_ms: u32, ip: Ipv4Addr) -> bool {
        self.inner.allow(now_ms, ip)
    }

    /// Akses gate crate 1 (untuk test / inspeksi state).
    pub fn inner(&self) -> &FloodGate {
        &self.inner
    }
}

impl Default for QueryFloodGateWrapper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flood_gate_reuse_quirk_same_ip_allow() {
        // Reuse crate 1: quirk IP-sama allow, >24 ms allow, <24 ms IP beda block.
        let mut gate = QueryFloodGateWrapper::new();
        let a = Ipv4Addr::new(1, 2, 3, 4);
        let b = Ipv4Addr::new(5, 6, 7, 8);
        assert!(gate.allow(1000, a)); // first allow
        assert!(gate.allow(1001, a)); // IP sama -> allow tanpa update
        assert!(!gate.allow(1010, b)); // IP beda, <=24 ms -> block
        assert!(gate.allow(1025, b)); // IP beda, >24 ms -> allow
    }

    #[test]
    fn rate_limiter_disabled_by_default() {
        let mut limiter = ConnRateLimiter::new();
        assert_eq!(limiter.min_conn_time_ms, 0);
        assert_eq!(
            limiter.check(1000, Ipv4Addr::new(1, 2, 3, 4)),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check(1001, Ipv4Addr::new(1, 2, 3, 4)),
            RateLimitDecision::Allow
        );
    }

    #[test]
    fn rate_limiter_drops_and_logs_with_throttled_warning() {
        let mut limiter = ConnRateLimiter::new();
        limiter.min_conn_time_ms = 1000;
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        assert_eq!(limiter.check(0, ip), RateLimitDecision::Allow);
        // 500 ms kemudian: drop + log (lastWarnTime == 0).
        assert_eq!(
            limiter.check(500, ip),
            RateLimitDecision::Drop {
                log: Some(
                    "Warning: Minimum time between new connections (1000) exceeded for 1.2.3.4. Ignoring the request."
                        .to_string()
                ),
            }
        );
        // 600 ms: masih drop, tapi warning di-throttle (minConnTime <
        // now-lastWarn belum terpenuhi: 1000 < 100 salah).
        assert_eq!(
            limiter.check(600, ip),
            RateLimitDecision::Drop { log: None }
        );
        // 1600 ms: lolos (elapsed 1600 >= 1000 sejak allow di 0).
        assert_eq!(limiter.check(1600, ip), RateLimitDecision::Allow);
        // 2000 ms: drop lagi (elapsed 400 < 1000); warning boleh lagi
        // (1000 < 2000-500 = 1500).
        match limiter.check(2000, ip) {
            RateLimitDecision::Drop { log } => assert!(log.is_some()),
            other => panic!("expected drop, got {other:?}"),
        }
        // 2100 ms: masih drop, warning di-throttle lagi.
        assert_eq!(
            limiter.check(2100, ip),
            RateLimitDecision::Drop { log: None }
        );
        // 3000 ms: lolos (elapsed 1400 >= 1000 sejak allow di 1600).
        assert_eq!(limiter.check(3000, ip), RateLimitDecision::Allow);
    }

    #[test]
    fn server_full_attack_2_pattern() {
        let mut tracker = ServerFullTracker::default();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        tracker.note_alloc(ip, 1000);
        // max_peers 50, aktif 49 == max-1, dalam 30 dtk -> attack (2).
        assert!(tracker.is_attack_2(ip, 5000, 49, 50));
        // IP beda -> bukan attack.
        assert!(!tracker.is_attack_2(Ipv4Addr::new(9, 9, 9, 9), 5000, 49, 50));
        // Lewat 30 dtk -> bukan attack.
        assert!(!tracker.is_attack_2(ip, 1000 + 30_000, 49, 50));
        // Peer belum max-1 -> bukan attack.
        assert!(!tracker.is_attack_2(ip, 5000, 48, 50));
    }
}
