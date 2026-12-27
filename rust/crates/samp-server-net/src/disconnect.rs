//! Dispatch disconnect `0x1d`/`0x1f`/`0x24` (len < 3) — **TERAMATI**
//! (`re/probe-crate2/handshake-8073280.md` §5.2).
//!
//! - Iterasi pending-list; entri dengan `[+0x112] == 1` dan PlayerID
//!   cocok → hapus dari list, `found = true`.
//! - Bila `found`: alokasi Packet 1 byte berisi `id` (`0x1d`/`0x1f`/
//!   `0x24`), bitLength 8, indeks `0xFFFF`, enqueue ke SPSC.
//! - Lalu jatuh ke jalur generik (§5 langkah 5 — ditangani caller di
//!   `server.rs`).
//! - + CloseConnection/Kick + timeout dari `server.rs` (`step()`).
//!
//! Paket `0x1d` = `ID_DISCONNECTION_NOTIFICATION`,
//! `0x1f` = `ID_CONNECTION_LOST`-ish, `0x24` = penolakan ban —
//! pemetaan nama enum RakNet untuk ID-ID ini BELUM TERBUKTI penuh
//! (nama di atas mengikuti konvensi RakNet stock, dicatat sebagai
//! INFERENSI); yang TERAMATI adalah ID + panjang + perilakunya.

use crate::handshake::{HandshakeDeps, close_connection};
use std::net::SocketAddr;

/// Apakah paket ini paket disconnect (`0x1d`/`0x1f`/`0x24`, len < 3).
pub fn is_disconnect_packet(packet: &[u8]) -> bool {
    packet.len() < 3 && matches!(packet.first(), Some(0x1d) | Some(0x1f) | Some(0x24))
}

/// Tangani cabang disconnect (TERAMATI §5.2).
///
/// Mengembalikan `true` bila ada entri pending yang dihapus + paket
/// 1 byte di-enqueue ke SPSC. Record TIDAK ditutup di sini —
/// penutupan (CloseConnection/Kick) dilakukan jalur generik caller
/// (lihat `server.rs`).
pub fn handle_disconnect_packet(
    deps: &mut HandshakeDeps<'_>,
    src: SocketAddr,
    packet: &[u8],
) -> bool {
    if !is_disconnect_packet(packet) {
        return false;
    }
    let mut player_id = [0u8; 6];
    let SocketAddr::V4(v4) = src else {
        return false;
    };
    player_id[0..4].copy_from_slice(&v4.ip().octets());
    player_id[4..6].copy_from_slice(&v4.port().to_le_bytes());
    let found = deps.pending.remove_for_disconnect(&player_id);
    if found {
        deps.game_queue.push((src, vec![packet[0]]));
    }
    found
}

/// Tutup koneksi peer yang disconnect (CloseConnection + hapus record).
/// Dipakai jalur generik sesudah cabang disconnect.
pub fn close_for_disconnect(deps: &mut HandshakeDeps<'_>, src: SocketAddr) {
    if let SocketAddr::V4(v4) = src {
        if let Some(slot) = deps
            .records
            .find_record(*v4.ip(), v4.port(), true, true)
        {
            close_connection(deps, slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::CookieState;
    use crate::flood::{ConnRateLimiter, ServerFullTracker};
    use crate::handshake::{HandshakeConfig, OutPacket};
    use crate::records::{PendingEntry, PendingList, RecordTable};
    use crate::rng::SimpleRng;
    use crate::banlist::BanList;
    use std::net::{IpAddr, Ipv4Addr};

    type Deps = (
        RecordTable,
        PendingList,
        BanList,
        CookieState,
        ConnRateLimiter,
        ServerFullTracker,
        Vec<OutPacket>,
        Vec<(SocketAddr, Vec<u8>)>,
        Vec<String>,
        SimpleRng,
        HandshakeConfig,
    );

    fn make_deps() -> Deps {
        (
            RecordTable::new(50),
            PendingList::new(),
            BanList::new(),
            CookieState::new(1, 0),
            ConnRateLimiter::new(),
            ServerFullTracker::default(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            SimpleRng::new(1),
            HandshakeConfig::test_default(1),
        )
    }

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 40000)
    }

    #[test]
    fn disconnect_removes_flagged_pending_and_enqueues_1byte() {
        let mut t = make_deps();
        let mut pid = [0u8; 6];
        pid[0..4].copy_from_slice(&[10, 0, 0, 5]);
        pid[4..6].copy_from_slice(&40000u16.to_le_bytes());
        t.1.insert(PendingEntry {
            player_id: pid,
            expiry_secs: 100,
            retry_count: 0,
            blob: vec![],
            flag_0x112: true,
            active: true,
        });
        // Entri flag==0 TIDAK ikut dihapus.
        let mut pid2 = pid;
        pid2[5] ^= 0xFF;
        t.1.insert(PendingEntry {
            player_id: pid2,
            expiry_secs: 100,
            retry_count: 0,
            blob: vec![],
            flag_0x112: false,
            active: true,
        });
        let found = {
            let mut d = HandshakeDeps {
                records: &mut t.0,
                pending: &mut t.1,
                banlist: &mut t.2,
                cookies: &mut t.3,
                rate_limiter: &mut t.4,
                full_tracker: &mut t.5,
                outbox: &mut t.6,
                game_queue: &mut t.7,
                logs: &mut t.8,
                rng: &mut t.9,
                cfg: &t.10,
            };
            handle_disconnect_packet(&mut d, addr(), &[0x1d])
        };
        assert!(found);
        assert_eq!(t.7.len(), 1);
        assert_eq!(t.7[0].1, vec![0x1d]);
        assert_eq!(t.1.len(), 1); // hanya entri flag==0 yang tersisa
    }

    #[test]
    fn disconnect_variants_0x1f_0x24_and_no_pending() {
        let mut t = make_deps();
        for id in [0x1fu8, 0x24] {
            let found = {
                let mut d = HandshakeDeps {
                    records: &mut t.0,
                    pending: &mut t.1,
                    banlist: &mut t.2,
                    cookies: &mut t.3,
                    rate_limiter: &mut t.4,
                    full_tracker: &mut t.5,
                    outbox: &mut t.6,
                    game_queue: &mut t.7,
                    logs: &mut t.8,
                    rng: &mut t.9,
                    cfg: &t.10,
                };
                handle_disconnect_packet(&mut d, addr(), &[id])
            };
            assert!(!found);
        }
        assert!(t.7.is_empty());
        // len >= 3 bukan paket disconnect cabang ini.
        assert!(!is_disconnect_packet(&[0x1d, 0x00, 0x00]));
        assert!(is_disconnect_packet(&[0x1d, 0x00]));
        assert!(is_disconnect_packet(&[0x24]));
        assert!(!is_disconnect_packet(&[0x18]));
    }

    #[test]
    fn close_for_disconnect_frees_record() {
        let mut t = make_deps();
        let slot = t
            .0
            .alloc(Ipv4Addr::new(10, 0, 0, 5), 40000, 8, 0)
            .unwrap();
        assert_eq!(t.0.active_count(), 1);
        {
            let mut d = HandshakeDeps {
                records: &mut t.0,
                pending: &mut t.1,
                banlist: &mut t.2,
                cookies: &mut t.3,
                rate_limiter: &mut t.4,
                full_tracker: &mut t.5,
                outbox: &mut t.6,
                game_queue: &mut t.7,
                logs: &mut t.8,
                rng: &mut t.9,
                cfg: &t.10,
            };
            close_for_disconnect(&mut d, addr());
        }
        assert_eq!(t.0.active_count(), 0);
        assert!(t.0.get(slot).is_none());
    }
}
