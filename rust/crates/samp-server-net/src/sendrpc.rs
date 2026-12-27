//! 4 helper SendRPC — **TERAMATI** (`re/phase2/net-raknet.md` §3.6).
//!
//! Semua helper memanggil `RakPeer::RPC` dengan priority 1 dan
//! reliability 9, atau 8 bila orderingChannel == 3 (rumus
//! `send_rpc_reliability()` crate 1). `uniqueID` di wire = 1 byte ID
//! RPC (string 1-char di binary — `write-compressed-str.md` §3.1:
//! arg `uniqueID` ke `SendRPC` selalu pointer ke string 1-char di
//! `.rodata` yang byte-nya = nomor RPC).
//!
//! Karena pool player milik crate 3, helper menerima trait
//! [`SlotView`] — jangan duplikasi logika pool di crate ini.
//!
//! - single: guard pool + playerID < 1000 + slot aktif.
//! - broadcast-except: loop 0..maxplayers, lewati except + id > 999 +
//!   slot tidak aktif.
//! - streamed: + gate BYTE +0x155 nonzero, reliability TETAP 9.
//! - streamed2: + gate offset 0x53d, bound 1999.
//!
//! Helper di sini menghasilkan daftar [`RpcSend`] (rencana pengiriman)
//! — pengiriman wire sesungguhnya dilakukan caller (reliability layer
//! / `server.rs`), karena framing reliability RakNet adalah tanggung
//! jawab lapisan transport (kontrak `0x8080c60`: `reliability.rs`).
//!
//! Ordering kanonis mengikuti **binary 4a** (REA Fase 4a W1 §3),
//! bukan open.mp (4b §2.2) — konflik ditandai per baris di
//! [`canonical_ordering`]: open.mp menaruh 93/73/16/155 di channel
//! 2 dan 185 di channel 5; binary menaruh 93/73 di channel 3,
//! 155/128/129 di channel 0 (reliability 8, mematahkan rumus
//! channel==3), 185 di channel 2. RPC 130: open.mp UNRELIABLE
//! channel 0, binary reliability 8 — ikuti binary.

use samp_server_protocol::rpc::send_rpc_reliability;

/// Ordering kanonis (channel, reliability) satu RPC S→C menurut
/// binary 4a — delegasi ke tabel kanonis crate protocol
/// (`rpc_ordering`, satu sumber nilai; worker protocol Fase 4c).
/// Nilai kunci tugas 4c-B: 93/73=ch3/rel8, 16=ch2/rel9,
/// 155=ch0/rel8, 139/32/179/180/185=ch2, 183=ch5, 128/129req=
/// ch0/rel8, RPC130 rel8 (binary; konflik open.mp ditandai di
/// `rpc.rs` protocol).
pub fn canonical_ordering(rpc_id: u8) -> (u8, u8) {
    samp_server_protocol::rpc::rpc_ordering(rpc_id)
}

/// Ordering SpawnPlayer native (RPC 129 `u32=2`): channel 2,
/// reliability 9 (binary 4a; berbeda dari response 129 biasa).
pub fn spawn_player_ordering() -> (u8, u8) {
    (
        samp_server_protocol::rpc::ORDERING_CHANNEL_129_SPAWN_PLAYER,
        send_rpc_reliability(samp_server_protocol::rpc::ORDERING_CHANNEL_129_SPAWN_PLAYER),
    )
}

/// SendRPC single dengan ordering kanonis binary 4a
/// ([`canonical_ordering`]) — caller tidak menentukan channel.
pub fn send_rpc_single_auto(
    slots: &dyn SlotView,
    pool_present: bool,
    player_id: u16,
    rpc_id: u8,
    payload: Vec<u8>,
) -> Option<RpcSend> {
    if !pool_present || player_id >= 1000 || !slots.is_slot_active(player_id) {
        return None;
    }
    let (ordering_channel, reliability) = canonical_ordering(rpc_id);
    Some(RpcSend {
        target_player_id: player_id,
        rpc_id,
        payload,
        reliability,
        ordering_channel,
    })
}

/// SendRPC broadcast-except dengan ordering kanonis binary 4a.
pub fn send_rpc_broadcast_except_auto(
    slots: &dyn SlotView,
    except_player_id: u16,
    rpc_id: u8,
    payload: &[u8],
) -> Vec<RpcSend> {
    let (ordering_channel, reliability) = canonical_ordering(rpc_id);
    let mut out = Vec::new();
    for id in 0..slots.max_players() {
        if id == except_player_id || id > 999 {
            continue;
        }
        if !slots.is_slot_active(id) {
            continue;
        }
        out.push(RpcSend {
            target_player_id: id,
            rpc_id,
            payload: payload.to_vec(),
            reliability,
            ordering_channel,
        });
    }
    out
}

/// Tampilan slot player (milik crate 3) yang dibutuhkan SendRPC.
pub trait SlotView {
    /// Apakah slot `id` aktif (terhubung).
    fn is_slot_active(&self, id: u16) -> bool;
    /// Jumlah slot maksimum (`maxplayers`, ≤ 1000).
    fn max_players(&self) -> u16;
    /// Gate streamed: BYTE `[playerSlot + id + 0x155]` nonzero
    /// (TERAMATI, helper `0x80abf50`).
    fn streamed_gate_0x155(&self, id: u16) -> bool;
    /// Gate streamed2: offset `0x53d` (TERAMATI, helper `0x80ac080`).
    /// Mengembalikan nilai u16 di offset itu (bound check vs 1999
    /// dilakukan helper).
    fn streamed2_gate_0x53d(&self, id: u16) -> u16;
}

/// Satu rencana pengiriman RPC (S→C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcSend {
    /// ID player target.
    pub target_player_id: u16,
    /// ID RPC (1 byte di wire).
    pub rpc_id: u8,
    /// Payload BitStream (tanpa byte ID RPC).
    pub payload: Vec<u8>,
    /// Reliability (9, atau 8 bila orderingChannel == 3; streamed
    /// TETAP 9 — lihat `send_rpc_single`).
    pub reliability: u8,
    /// Ordering channel.
    pub ordering_channel: u8,
}

/// SendRPC single-player (TERAMATI, `0x80ac1d0`):
/// guard pool + `playerID < 1000` + slot aktif.
/// `pool_present`: pool player ada (guard `pool != 0`).
pub fn send_rpc_single(
    slots: &dyn SlotView,
    pool_present: bool,
    player_id: u16,
    rpc_id: u8,
    payload: Vec<u8>,
    ordering_channel: u8,
) -> Option<RpcSend> {
    if !pool_present || player_id >= 1000 || !slots.is_slot_active(player_id) {
        return None;
    }
    Some(RpcSend {
        target_player_id: player_id,
        rpc_id,
        payload,
        reliability: send_rpc_reliability(ordering_channel),
        ordering_channel,
    })
}

/// SendRPC broadcast-except (TERAMATI, `0x80abad0`):
/// loop player 0..maxplayers, lewati `except` + id > 999 + slot
/// tidak aktif. Reliability 8 bila orderingChannel == 3, else 9.
pub fn send_rpc_broadcast_except(
    slots: &dyn SlotView,
    except_player_id: u16,
    rpc_id: u8,
    payload: &[u8],
    ordering_channel: u8,
) -> Vec<RpcSend> {
    let reliability = send_rpc_reliability(ordering_channel);
    let mut out = Vec::new();
    for id in 0..slots.max_players() {
        if id == except_player_id || id > 999 {
            continue;
        }
        if !slots.is_slot_active(id) {
            continue;
        }
        out.push(RpcSend {
            target_player_id: id,
            rpc_id,
            payload: payload.to_vec(),
            reliability,
            ordering_channel,
        });
    }
    out
}

/// SendRPC streamed (TERAMATI, `0x80abf50`):
/// seperti broadcast-except + gate BYTE +0x155 nonzero;
/// reliability TETAP 9 (tidak memakai rumus channel==3).
pub fn send_rpc_streamed(
    slots: &dyn SlotView,
    except_player_id: u16,
    rpc_id: u8,
    payload: &[u8],
    ordering_channel: u8,
) -> Vec<RpcSend> {
    let mut out = Vec::new();
    for id in 0..slots.max_players() {
        if id == except_player_id || id > 999 {
            continue;
        }
        if !slots.is_slot_active(id) {
            continue;
        }
        if !slots.streamed_gate_0x155(id) {
            continue;
        }
        out.push(RpcSend {
            target_player_id: id,
            rpc_id,
            payload: payload.to_vec(),
            reliability: 9,
            ordering_channel,
        });
    }
    out
}

/// SendRPC streamed varian 2 (TERAMATI sebagian, `0x80ac080`):
/// seperti broadcast-except + gate offset `0x53d`, bound check vs
/// 0x7cf (1999). Semantik persis INFERENSI (net-raknet.md §3.6):
/// target dikecualikan bila nilai gate >= 1999.
pub fn send_rpc_streamed2(
    slots: &dyn SlotView,
    except_player_id: u16,
    rpc_id: u8,
    payload: &[u8],
    ordering_channel: u8,
) -> Vec<RpcSend> {
    let reliability = send_rpc_reliability(ordering_channel);
    let mut out = Vec::new();
    for id in 0..slots.max_players() {
        if id == except_player_id || id > 999 {
            continue;
        }
        if !slots.is_slot_active(id) {
            continue;
        }
        if slots.streamed2_gate_0x53d(id) >= 1999 {
            continue;
        }
        out.push(RpcSend {
            target_player_id: id,
            rpc_id,
            payload: payload.to_vec(),
            reliability,
            ordering_channel,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSlots {
        active: Vec<u16>,
        max: u16,
        gate_155: Vec<u16>,
        gate_53d: Vec<(u16, u16)>,
    }

    impl SlotView for MockSlots {
        fn is_slot_active(&self, id: u16) -> bool {
            self.active.contains(&id)
        }
        fn max_players(&self) -> u16 {
            self.max
        }
        fn streamed_gate_0x155(&self, id: u16) -> bool {
            self.gate_155.contains(&id)
        }
        fn streamed2_gate_0x53d(&self, id: u16) -> u16 {
            self.gate_53d
                .iter()
                .find(|(i, _)| *i == id)
                .map(|(_, v)| *v)
                .unwrap_or(0)
        }
    }

    fn mock() -> MockSlots {
        MockSlots {
            active: vec![0, 1, 2, 5],
            max: 10,
            gate_155: vec![0, 2],
            gate_53d: vec![(0, 100), (1, 1999), (2, 500), (5, 0)],
        }
    }

    #[test]
    fn send_rpc_reliability_channel3_is_8_else_9() {
        // Rumus crate 1 (TERAMATI): 8 bila channel==3, else 9.
        assert_eq!(send_rpc_reliability(3), 8);
        assert_eq!(send_rpc_reliability(0), 9);
        assert_eq!(send_rpc_reliability(2), 9);
    }

    #[test]
    fn send_rpc_single_guards() {
        let slots = mock();
        // OK: slot aktif, id < 1000, pool ada, channel 2 -> rel 9.
        let ok = send_rpc_single(&slots, true, 1, 44, vec![0xAA], 2).unwrap();
        assert_eq!(ok.target_player_id, 1);
        assert_eq!(ok.reliability, 9);
        // Channel 3 -> rel 8.
        let ok3 = send_rpc_single(&slots, true, 1, 44, vec![], 3).unwrap();
        assert_eq!(ok3.reliability, 8);
        // Slot tidak aktif.
        assert!(send_rpc_single(&slots, true, 3, 44, vec![], 2).is_none());
        // id >= 1000.
        assert!(send_rpc_single(&slots, true, 1000, 44, vec![], 2).is_none());
        // Pool tidak ada.
        assert!(send_rpc_single(&slots, false, 1, 44, vec![], 2).is_none());
    }

    #[test]
    fn send_rpc_broadcast_except_skips_except_and_inactive() {
        let slots = mock();
        let out = send_rpc_broadcast_except(&slots, 1, 93, &[0x01], 0);
        let ids: Vec<u16> = out.iter().map(|s| s.target_player_id).collect();
        assert_eq!(ids, vec![0, 2, 5]);
        assert!(out.iter().all(|s| s.reliability == 9));
        // Channel 3 -> rel 8 untuk semua.
        let out3 = send_rpc_broadcast_except(&slots, 99, 93, &[0x01], 3);
        assert!(out3.iter().all(|s| s.reliability == 8));
    }

    #[test]
    fn send_rpc_streamed_gate_0x155_and_fixed_reliability_9() {
        let slots = mock();
        // Hanya slot 0 dan 2 yang lolos gate +0x155; reliability TETAP 9
        // walau channel 3 (TERAMATI, helper 0x80abf50).
        let out = send_rpc_streamed(&slots, 99, 26, &[0x01], 3);
        let ids: Vec<u16> = out.iter().map(|s| s.target_player_id).collect();
        assert_eq!(ids, vec![0, 2]);
        assert!(out.iter().all(|s| s.reliability == 9));
    }

    #[test]
    fn canonical_ordering_follows_binary_4a() {
        // Binary 4a (W1 §3) menang atas open.mp (4b §2.2).
        assert_eq!(canonical_ordering(93), (3, 8));
        assert_eq!(canonical_ordering(73), (3, 8));
        assert_eq!(canonical_ordering(16), (2, 9));
        assert_eq!(canonical_ordering(155), (0, 8));
        for rpc in [139u8, 32, 179, 180, 185] {
            assert_eq!(canonical_ordering(rpc), (2, 9), "rpc {rpc}");
        }
        assert_eq!(canonical_ordering(183), (5, 9));
        assert_eq!(canonical_ordering(128), (0, 8));
        assert_eq!(canonical_ordering(129), (0, 8));
        // RPC 130: binary reliability 8 (open.mp UNRELIABLE kalah).
        assert_eq!(canonical_ordering(130), (0, 8));
        assert_eq!(spawn_player_ordering(), (2, 9));
        // Tabel protocol juga memuat 55/101 ch3 + 102/151 ch0.
        assert_eq!(canonical_ordering(55), (3, 8));
        assert_eq!(canonical_ordering(102), (0, 8));
        // Default RPC tak terdaftar: channel 2 rel 9.
        assert_eq!(canonical_ordering(44), (2, 9));
        // Delegasi satu sumber ke tabel protocol.
        for rpc in [93u8, 16, 155, 183, 128, 130, 44] {
            assert_eq!(
                canonical_ordering(rpc),
                samp_server_protocol::rpc::rpc_ordering(rpc)
            );
        }
    }

    #[test]
    fn send_rpc_auto_uses_canonical_ordering() {
        let slots = mock();
        // RPC 93 -> channel 3 rel 8 tanpa caller menentukan channel.
        let send = send_rpc_single_auto(&slots, true, 1, 93, vec![0x01]).unwrap();
        assert_eq!((send.ordering_channel, send.reliability), (3, 8));
        // RPC 155 -> channel 0 rel 8 (mematahkan rumus channel==3).
        let send155 = send_rpc_single_auto(&slots, true, 1, 155, vec![]).unwrap();
        assert_eq!((send155.ordering_channel, send155.reliability), (0, 8));
        // Broadcast auto: semua target channel 5 untuk RPC 183.
        let out = send_rpc_broadcast_except_auto(&slots, 99, 183, &[0x01]);
        assert_eq!(out.len(), 4);
        assert!(out
            .iter()
            .all(|s| s.ordering_channel == 5 && s.reliability == 9));
        // Guard sama dengan send_rpc_single.
        assert!(send_rpc_single_auto(&slots, false, 1, 93, vec![]).is_none());
        assert!(send_rpc_single_auto(&slots, true, 1000, 93, vec![]).is_none());
    }

    #[test]
    fn send_rpc_streamed2_gate_0x53d_bound_1999() {
        let slots = mock();
        // Slot 1 punya nilai gate 1999 -> dikecualikan (bound vs 0x7cf).
        let out = send_rpc_streamed2(&slots, 99, 24, &[0x01], 2);
        let ids: Vec<u16> = out.iter().map(|s| s.target_player_id).collect();
        assert_eq!(ids, vec![0, 2, 5]);
    }
}
