//! Ban list (string IP + expiry) — **TERAMATI**
//! (`re/probe-crate2/ban-polarity-static.md` §2.2–§2.4;
//! `AddToBanList` 037 `0x806d770` / 03DL `0x8075e20`,
//! `IsBanned` 037 `0x806f300` / 03DL `0x80779b0`).
//!
//! Penyimpanan: list dinamis `{string IP, expiry}` — **BUKAN** array
//! record 3177 byte (koreksi probe: stride `0xC69` adalah record
//! remote-system, bukan entri ban; tidak ada "flag byte entri ban").
//!
//! - `AddToBanList(ip, durasi_ms)`: tolak `127.0.0.1`, string kosong,
//!   `strlen > 15`; expiry = `now + durasi`, atau `0` (= permanen)
//!   bila durasi 0; entri yang sudah ada di-update expiry-nya.
//! - `IsBanned(ip)`: lazy expiry cleanup (entri kedaluwarsa dibuang
//!   saat dicek) + wildcard `*` di pola (TERAMATI, `cmp $0x2a`).
//! - `RemoveFromBanList`, `ClearBanList` (TERAMATI).
//!
//! Tiga situs ban di `0x8073280` (TERAMATI, handshake §7.6):
//! pengirim tak dikenal len > 512 → 10000 ms; flag reliability-layer
//! → 60000 ms; server-full attack → 120000 ms. Penegakan ban ada di
//! prolog `0x8073280` (kirim `{0x24, 0}` + return, tanpa record/RPC).
//!
//! Klarifikasi Fase 7 W7-5b: `0x806f560` **bukan** ban lookup —
//! fungsi itu GetRemoteSystemFromSystemAddress (lihat
//! `records::RecordTable::find_record`); ban lookup adalah
//! `IsBanned 0x806f300` di modul ini.

/// Satu entri ban: string IP + expiry (ms sejak epoch jam injeksi).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanEntry {
    /// String IP (atau pola dengan wildcard `*`).
    pub ip: String,
    /// Expiry dalam ms (`now_ms` yang sama dengan yang dipakai
    /// `is_banned`); `0` = permanen (tidak pernah kedaluwarsa).
    pub expiry_ms: u64,
}

/// Daftar ban server.
#[derive(Debug, Clone, Default)]
pub struct BanList {
    entries: Vec<BanEntry>,
}

impl BanList {
    /// Daftar kosong.
    pub fn new() -> Self {
        Self::default()
    }

    /// Jumlah entri (termasuk yang sudah kedaluwarsa tapi belum
    /// dibersihkan — cleanup bersifat lazy, seperti binary).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Apakah daftar kosong.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Daftar entri (untuk inspeksi / serialisasi `samp.ban`).
    pub fn entries(&self) -> &[BanEntry] {
        &self.entries
    }

    /// `AddToBanList(ip, durasi_ms)` (TERAMATI, `0x806d770`).
    ///
    /// Mengembalikan `false` (tanpa efek) bila IP == `"127.0.0.1"`,
    /// IP kosong, atau `strlen > 15`. Bila entri sudah ada, expiry-nya
    /// di-update; bila belum ada, entri baru di-append.
    /// `duration_ms == 0` → expiry `0` (permanen).
    pub fn add(&mut self, ip: &str, duration_ms: u64, now_ms: u64) -> bool {
        if ip.is_empty() || ip == "127.0.0.1" || ip.len() > 15 {
            return false;
        }
        let expiry_ms = if duration_ms == 0 {
            0
        } else {
            now_ms.wrapping_add(duration_ms)
        };
        if let Some(e) = self.entries.iter_mut().find(|e| e.ip == ip) {
            e.expiry_ms = expiry_ms;
        } else {
            self.entries.push(BanEntry {
                ip: ip.to_string(),
                expiry_ms,
            });
        }
        true
    }

    /// `IsBanned(ip)` (TERAMATI, `0x806f300`).
    ///
    /// Entri kedaluwarsa (`expiry != 0 && expiry < now`) dibuang saat
    /// dicek (lazy cleanup). Pencocokan memakai wildcard `*` di pola
    /// (TERAMATI): `*` cocok dengan sisa string apa pun di posisi itu.
    /// IP NULL/kosong/`strlen > 15` → `false`.
    pub fn is_banned(&mut self, ip: &str, now_ms: u64) -> bool {
        if ip.is_empty() || ip.len() > 15 {
            return false;
        }
        self.entries.retain(|e| e.expiry_ms == 0 || e.expiry_ms >= now_ms);
        self.entries.iter().any(|e| wildcard_match(&e.ip, ip))
    }

    /// `IsBanned` tanpa mutasi (untuk caller yang hanya membaca;
    /// entri kedaluwarsa tetap dihitung tidak aktif).
    pub fn is_banned_readonly(&self, ip: &str, now_ms: u64) -> bool {
        if ip.is_empty() || ip.len() > 15 {
            return false;
        }
        self.entries.iter().any(|e| {
            (e.expiry_ms == 0 || e.expiry_ms >= now_ms) && wildcard_match(&e.ip, ip)
        })
    }

    /// `RemoveFromBanList(ip)` (TERAMATI, `0x806f440`).
    /// Mengembalikan `true` bila ada entri yang dihapus.
    pub fn remove(&mut self, ip: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.ip != ip);
        self.entries.len() != before
    }

    /// `ClearBanList` (TERAMATI, `0x806d8e0`): hapus semua entri.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Pencocokan pola dengan wildcard `*` (TERAMATI dari `IsBanned`:
/// `cmp $0x2a`).
///
/// `*` cocok dengan urutan karakter apa pun (termasuk kosong).
/// Tanpa `*`, pencocokan adalah kesamaan persis.
pub fn wildcard_match(pattern: &str, ip: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = ip.chars().collect();
    wildcard_match_chars(&p, &s)
}

fn wildcard_match_chars(p: &[char], s: &[char]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p[0] == '*' {
        // '*' cocok 0..n karakter.
        for skip in 0..=s.len() {
            if wildcard_match_chars(&p[1..], &s[skip..]) {
                return true;
            }
        }
        return false;
    }
    if s.is_empty() || p[0] != s[0] {
        return false;
    }
    wildcard_match_chars(&p[1..], &s[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_add_and_is_banned() {
        let mut list = BanList::new();
        assert!(list.add("1.2.3.4", 60_000, 1000));
        assert!(list.is_banned("1.2.3.4", 1000));
        assert!(!list.is_banned("1.2.3.5", 1000));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn ban_rejects_localhost_empty_and_too_long() {
        let mut list = BanList::new();
        assert!(!list.add("127.0.0.1", 60_000, 0));
        assert!(!list.add("", 60_000, 0));
        assert!(!list.add("1234567890123456", 60_000, 0)); // 16 karakter
        assert!(list.is_empty());
        // 15 karakter (batas atas) diterima.
        assert!(list.add("123456789012345", 60_000, 0));
        assert!(!list.is_banned("127.0.0.1", 0));
        assert!(!list.is_banned("", 0));
    }

    #[test]
    fn ban_expiry_is_lazy() {
        let mut list = BanList::new();
        assert!(list.add("1.2.3.4", 10_000, 1000)); // expiry 11000
        assert!(list.is_banned("1.2.3.4", 10_999));
        assert!(!list.is_banned("1.2.3.4", 11_001));
        // Entri kedaluwarsa dibuang saat dicek.
        assert_eq!(list.len(), 0);
    }

    #[test]
    fn ban_permanent_zero_duration_never_expires() {
        let mut list = BanList::new();
        assert!(list.add("9.9.9.9", 0, 1000));
        assert!(list.is_banned("9.9.9.9", u64::MAX - 1));
        assert_eq!(list.entries()[0].expiry_ms, 0);
    }

    #[test]
    fn ban_existing_entry_expiry_is_updated() {
        let mut list = BanList::new();
        assert!(list.add("1.2.3.4", 10_000, 1000));
        assert!(list.add("1.2.3.4", 60_000, 2000));
        assert_eq!(list.len(), 1);
        assert_eq!(list.entries()[0].expiry_ms, 62_000);
        assert!(list.is_banned("1.2.3.4", 61_999));
        assert!(!list.is_banned("1.2.3.4", 62_001));
    }

    #[test]
    fn ban_wildcard_star() {
        // Pola '*' TERAMATI di IsBanned (cmp $0x2a).
        let mut list = BanList::new();
        assert!(list.add("192.168.*", 60_000, 0));
        assert!(list.is_banned("192.168.1.10", 0));
        assert!(list.is_banned("192.168.0.1", 0));
        assert!(!list.is_banned("192.169.1.10", 0));
        assert!(!list.is_banned("10.0.0.1", 0));
        assert!(wildcard_match("*", "1.2.3.4"));
        assert!(wildcard_match("1.2.3.4", "1.2.3.4"));
        assert!(!wildcard_match("1.2.3.4", "1.2.3.5"));
        assert!(wildcard_match("10.*.0.5", "10.99.0.5"));
    }

    #[test]
    fn ban_remove_and_clear() {
        let mut list = BanList::new();
        list.add("1.1.1.1", 60_000, 0);
        list.add("2.2.2.2", 60_000, 0);
        assert!(list.remove("1.1.1.1"));
        assert!(!list.remove("1.1.1.1"));
        assert!(!list.is_banned("1.1.1.1", 0));
        assert!(list.is_banned("2.2.2.2", 0));
        list.clear();
        assert!(list.is_empty());
        assert!(!list.is_banned("2.2.2.2", 0));
    }
}
