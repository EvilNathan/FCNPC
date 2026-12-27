//! Streaming dunia — streamer binary `0x80cb590` (037) /
//! `0x80d5e40` (03DL), TERAMATI Fase 7 (`re/phase4/w7-streaming.md`).
//!
//! Aturan: jarak 2D (x,y) kuadrat untuk kendaraan/pemain/pickup/
//! aktor, jarak 3D terhadap drawDistance untuk label; batas
//! stream-in `dist² <= radius²`; penumpang memakai posisi
//! kendaraannya (kendaraan tidak valid → tanpa transisi); kereta
//! model 569/570 mengambil jalur stream-out; urutan per viewer
//! kendaraan → pemain → label → pickup → aktor; cap pemain 201,
//! kendaraan 701, aktor 51. Objek tidak di-stream di sini
//! (broadcast binary — ditangani game).

use samp_server_protocol::config::ServerConfig;

use crate::entity_pools::WorldEntities;
use crate::player_pool::{PlayerPool, PlayerState};

/// Konfigurasi streaming (radius + interval tick).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StreamConfig {
    /// Jarak stream (`stream_distance`).
    pub radius: f32,
    /// Interval tick stream dalam ms (`stream_rate`).
    pub rate_ms: u64,
}

impl Default for StreamConfig {
    /// Default binary **TERAMATI** (world-sync.md §3.2): radius 200.0,
    /// rate 1000 ms.
    fn default() -> Self {
        Self {
            radius: 200.0,
            rate_ms: 1000,
        }
    }
}

impl From<&ServerConfig> for StreamConfig {
    /// Radius dari `network.stream_radius`, rate dari
    /// `network.stream_rate`.
    ///
    /// Nilai cfg bawaan 300.0/1000 vs default binary 200.0/1000
    /// (world-sync.md §3.1–§3.2): config crate sudah menerapkan
    /// default binary bila kunci cfg absen, jadi `From` di sini hanya
    /// menyalin nilai hasil parse — JANGAN meng-override lagi di sini.
    fn from(cfg: &ServerConfig) -> Self {
        Self {
            radius: cfg.network.stream_radius,
            rate_ms: cfg.network.stream_rate.max(0) as u64,
        }
    }
}

/// Peristiwa transisi stream yang dihasilkan [`StreamEngine::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEvent {
    /// `other` masuk radius stream `viewer`.
    PlayerStreamIn { viewer: u16, other: u16 },
    /// `other` keluar radius stream `viewer`.
    PlayerStreamOut { viewer: u16, other: u16 },
    /// Kendaraan masuk radius stream `viewer`.
    VehicleStreamIn { viewer: u16, vehicle: u16 },
    /// Kendaraan keluar radius stream `viewer`.
    VehicleStreamOut { viewer: u16, vehicle: u16 },
    /// Objek masuk radius stream `viewer`. **Tidak lagi dihasilkan**
    /// mesin ini (Fase 7: objek binary broadcast, bukan stream
    /// jarak) — varian dipertahankan untuk kompatibilitas match
    /// crate script.
    ObjectStreamIn { viewer: u16, object: u16 },
    /// Objek keluar radius stream `viewer` (lihat
    /// [`StreamEvent::ObjectStreamIn`]).
    ObjectStreamOut { viewer: u16, object: u16 },
    /// Aktor masuk radius stream `viewer` (RPC 171; callback
    /// `OnActorStreamIn`).
    ActorStreamIn { viewer: u16, actor: u16 },
    /// Aktor keluar radius stream `viewer` (RPC 172; callback
    /// `OnActorStreamOut`).
    ActorStreamOut { viewer: u16, actor: u16 },
    /// Label 3D masuk stream `viewer` (RPC 36).
    LabelStreamIn { viewer: u16, label: u16 },
    /// Label 3D keluar stream `viewer` (RPC 58).
    LabelStreamOut { viewer: u16, label: u16 },
    /// Pickup masuk radius stream `viewer` (RPC 95).
    PickupStreamIn { viewer: u16, pickup: u16 },
    /// Pickup keluar radius stream `viewer` (RPC 63).
    PickupStreamOut { viewer: u16, pickup: u16 },
}

/// Satu entri marker (paket 208 `PlayerMarkersSync`, world-sync.md §4.7).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MarkerEntry {
    /// ID pemain lain (bukan viewer).
    pub player_id: u16,
    /// Posisi marker bila pemain itu di-stream untuk viewer
    /// (`streamMarker` true), `None` bila tidak.
    pub pos: Option<[f32; 3]>,
}

/// Kuadrat jarak 2D (x, y) — sumbu Z diabaikan (TERAMATI open.mp).
fn dist2d_sq(a: [f32; 3], b: [f32; 3]) -> f32 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    dx * dx + dy * dy
}

/// Jarak 3D (gate freeze teleport memakai jarak posisi ke target).
fn dist3d(a: [f32; 3], b: [f32; 3]) -> f32 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt()
}

/// Kuadrat jarak 3D — label memakai jarak 3D terhadap
/// drawDistance-nya sendiri (TERAMATI `FUN_080c9bb0`).
fn dist3d_sq(a: [f32; 3], b: [f32; 3]) -> f32 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    dx * dx + dy * dy + dz * dz
}

/// Cap stream-in pemain per viewer — TERAMATI Fase 4a
/// (`player+0x28dd < 201`, worker3 §5.6).
pub const MAX_STREAMED_PLAYERS: usize = 201;
/// Cap stream-in kendaraan per viewer — TERAMATI Fase 4a
/// (`player+0x28e1 < 701`, worker3 §5.6).
pub const MAX_STREAMED_VEHICLES: usize = 701;
/// Cap stream-in aktor per viewer — TERAMATI Fase 7
/// (`player+0x28f1 < 0x33` di stream-in aktor `0x80cb440`).
pub const MAX_STREAMED_ACTORS: usize = 51;
/// Batas freeze teleport: 5000 ms (TERAMATI, worker3 §5.1).
pub const TELEPORT_FREEZE_MS: u64 = 5000;

/// Snapshot pemain untuk satu tick stream (hindari borrow bentrok).
struct Snap {
    id: u16,
    pos: [f32; 3],
    vw: i32,
    state: PlayerState,
    vehicle_id: Option<u16>,
}

/// Mesin tick streaming.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamEngine {
    /// Konfigurasi radius + rate.
    pub config: StreamConfig,
    /// Timestamp ms tick stream terakhir yang dieksekusi.
    pub last_tick_ms: u64,
}

impl StreamEngine {
    /// Mesin baru; belum pernah tick (`last_tick_ms = 0`).
    pub fn new(config: StreamConfig) -> Self {
        Self {
            config,
            last_tick_ms: 0,
        }
    }

    /// Satu tick stream pada `now_ms`; kembalikan peristiwa transisi.
    ///
    /// Aturan mengikuti streamer binary `0x80cb590` (037) /
    /// `0x80d5e40` (03DL) — TERAMATI Fase 7, lihat
    /// `re/phase4/w7-streaming.md`:
    ///
    /// - Tick **per pemain**: viewer diproses hanya bila
    ///   `now_ms - slot.last_stream_update_ms > rate_ms`
    ///   (stream_rate, default 1000) — padanan gate posupdate
    ///   `0x80cbcb0`. Viewer state None/Wasted tidak diproses
    ///   (binary: streamer hanya dipanggil dari posupdate sync;
    ///   pemain mati/baru terhubung tidak mengirim sync).
    /// - Freeze teleport: selama freeze dan elapsed `< 5000` ms,
    ///   bila jarak 3D posisi viewer ke target `>` radius,
    ///   streaming viewer dilewati; bila sudah dekat atau 5 detik
    ///   lewat, freeze dibersihkan dan streaming berjalan.
    /// - Urutan per viewer: **kendaraan → pemain → label →
    ///   pickup → aktor** (markers dikirim game sebelum tick ini),
    ///   ID menaik, transisi langsung per entitas.
    /// - Batas: stream-in iff `dist² <= radius²` (2D untuk
    ///   kendaraan/pemain/pickup/aktor; 3D terhadap drawDistance
    ///   label itu sendiri untuk label).
    /// - Kendaraan: `should = aktif && vw sama && model bukan
    ///   569/570 && (viewer di kendaraan itu || dist² <= radius²)`;
    ///   cap [`MAX_STREAMED_VEHICLES`].
    /// - Pemain: `should = state(other) bukan None/Spectating &&
    ///   vw sama && dist² <= radius²`; penumpang memakai posisi
    ///   kendaraannya — kendaraan penumpang tidak valid (tidak
    ///   ada) → **tanpa transisi** (dilewati). Cap
    ///   [`MAX_STREAMED_PLAYERS`].
    /// - Label: menempel pemain → `should = pemain itu ter-stream
    ///   untuk viewer`; menempel kendaraan → kendaraan itu
    ///   ter-stream; selain itu `vw sama (persis, tanpa kasus
    ///   −1) && dist3D² <= drawDistance²`. Tanpa cap.
    /// - Pickup: `(vw == −1 || vw sama) && dist² <= radius²`.
    ///   Tanpa cap.
    /// - Aktor: `vw sama && dist² <= radius²`; cap
    ///   [`MAX_STREAMED_ACTORS`].
    /// - Objek tidak di-stream mesin ini (broadcast binary —
    ///   ditangani game saat join/create/destroy).
    pub fn update(
        &mut self,
        pool: &mut PlayerPool,
        entities: &WorldEntities,
        now_ms: u64,
    ) -> Vec<StreamEvent> {
        let radius_sq = self.config.radius * self.config.radius;
        let mut events = Vec::new();

        // Snapshot viewer/other agar borrow `pool` tidak bentrok dengan
        // mutasi himpunan streamed saat transisi diterapkan.
        let snaps: Vec<Snap> = pool
            .connected_ids()
            .into_iter()
            .filter_map(|id| {
                pool.get(id).map(|p| Snap {
                    id,
                    pos: p.pos,
                    vw: p.virtual_world,
                    state: p.state,
                    vehicle_id: p.vehicle_id,
                })
            })
            .collect();

        // Tentukan viewer yang jatuh tempo tick ini (per-pemain) dan
        // tangani freeze teleport.
        let mut due: Vec<u16> = Vec::new();
        for viewer in &snaps {
            // Binary: streamer hanya berjalan dari posupdate sync —
            // viewer None (belum sync) / Wasted (mati) tidak diproses.
            if matches!(viewer.state, PlayerState::None | PlayerState::Wasted) {
                continue;
            }
            let Some(slot) = pool.get_mut(viewer.id) else {
                continue;
            };
            if let Some((freeze_start, target)) = slot.teleport_freeze {
                let elapsed = now_ms.saturating_sub(freeze_start);
                if elapsed < TELEPORT_FREEZE_MS && dist3d(viewer.pos, target) > self.config.radius {
                    continue; // streaming dilewati selama freeze
                }
                slot.teleport_freeze = None;
            }
            if now_ms.saturating_sub(slot.last_stream_update_ms) > self.config.rate_ms {
                slot.last_stream_update_ms = now_ms;
                due.push(viewer.id);
            }
        }
        if !due.is_empty() {
            self.last_tick_ms = now_ms;
        }

        for viewer in &snaps {
            if !due.contains(&viewer.id) {
                continue;
            }
            self.update_viewer(pool, entities, viewer.id, viewer.pos, viewer.vw, viewer.vehicle_id, &snaps, radius_sq, &mut events);
        }

        events
    }

    /// Transisi satu viewer (urutan binary: kendaraan, pemain,
    /// label, pickup, aktor). `snaps` adalah snapshot semua pemain
    /// terhubung (id, pos, vw, state, vehicle_id) — dipisah agar
    /// aturan penumpang bisa membaca posisi kendaraan dari pool
    /// entitas.
    #[allow(clippy::too_many_arguments)]
    fn update_viewer(
        &self,
        pool: &mut PlayerPool,
        entities: &WorldEntities,
        viewer_id: u16,
        viewer_pos: [f32; 3],
        viewer_vw: i32,
        viewer_vehicle: Option<u16>,
        snaps: &[Snap],
        radius_sq: f32,
        events: &mut Vec<StreamEvent>,
    ) {
        // --- Kendaraan ---
        for vid in entities.vehicles.occupied_ids() {
            let Some(veh) = entities.vehicles.get(vid) else {
                continue;
            };
            let should = veh.active
                && veh.virtual_world == viewer_vw
                && veh.model_id != 569
                && veh.model_id != 570
                && (viewer_vehicle == Some(vid) || dist2d_sq(viewer_pos, veh.pos) <= radius_sq);
            let slot = pool.get_mut(viewer_id).expect("viewer terhubung");
            if should && !slot.streamed_vehicles.contains(&vid) {
                if slot.streamed_vehicles.len() < MAX_STREAMED_VEHICLES {
                    slot.streamed_vehicles.insert(vid);
                    events.push(StreamEvent::VehicleStreamIn {
                        viewer: viewer_id,
                        vehicle: vid,
                    });
                }
            } else if !should && slot.streamed_vehicles.contains(&vid) {
                slot.streamed_vehicles.remove(&vid);
                events.push(StreamEvent::VehicleStreamOut {
                    viewer: viewer_id,
                    vehicle: vid,
                });
            }
        }

        // --- Pemain ---
        for other in snaps {
            let other_id = other.id;
            if other_id == viewer_id {
                continue;
            }
            // Penumpang memakai posisi kendaraan; kendaraan tidak
            // valid → tanpa transisi (TERAMATI streamer binary).
            let other_pos = if other.state == PlayerState::Passenger {
                match other.vehicle_id
                    .and_then(|vid| entities.vehicles.get(vid))
                {
                    Some(veh) => veh.pos,
                    None => continue,
                }
            } else {
                other.pos
            };
            let should = !matches!(
                other.state,
                PlayerState::None | PlayerState::Spectating
            ) && other.vw == viewer_vw
                && dist2d_sq(viewer_pos, other_pos) <= radius_sq;
            let slot = pool.get_mut(viewer_id).expect("viewer terhubung");
            if should && !slot.streamed_players.contains(&other_id) {
                if slot.streamed_players.len() < MAX_STREAMED_PLAYERS {
                    slot.streamed_players.insert(other_id);
                    events.push(StreamEvent::PlayerStreamIn {
                        viewer: viewer_id,
                        other: other_id,
                    });
                }
            } else if !should && slot.streamed_players.contains(&other_id) {
                slot.streamed_players.remove(&other_id);
                events.push(StreamEvent::PlayerStreamOut {
                    viewer: viewer_id,
                    other: other_id,
                });
            }
        }

        // --- Label 3D ---
        for lid in entities.text_labels.occupied_ids() {
            let Some(label) = entities.text_labels.get(lid) else {
                continue;
            };
            let should = if label.attach_player != 0xFFFF {
                pool.get(viewer_id)
                    .is_some_and(|s| s.streamed_players.contains(&label.attach_player))
            } else if label.attach_vehicle != 0xFFFF {
                pool.get(viewer_id)
                    .is_some_and(|s| s.streamed_vehicles.contains(&label.attach_vehicle))
            } else {
                label.virtual_world == viewer_vw
                    && dist3d_sq(viewer_pos, label.pos)
                        <= label.draw_distance * label.draw_distance
            };
            let slot = pool.get_mut(viewer_id).expect("viewer terhubung");
            if should && !slot.streamed_labels.contains(&lid) {
                slot.streamed_labels.insert(lid);
                events.push(StreamEvent::LabelStreamIn {
                    viewer: viewer_id,
                    label: lid,
                });
            } else if !should && slot.streamed_labels.contains(&lid) {
                slot.streamed_labels.remove(&lid);
                events.push(StreamEvent::LabelStreamOut {
                    viewer: viewer_id,
                    label: lid,
                });
            }
        }

        // --- Pickup ---
        for pid in entities.pickups.occupied_ids() {
            let Some(pickup) = entities.pickups.get(pid) else {
                continue;
            };
            let should = (pickup.virtual_world == -1 || pickup.virtual_world == viewer_vw)
                && dist2d_sq(viewer_pos, pickup.pos) <= radius_sq;
            let slot = pool.get_mut(viewer_id).expect("viewer terhubung");
            if should && !slot.streamed_pickups.contains(&pid) {
                slot.streamed_pickups.insert(pid);
                events.push(StreamEvent::PickupStreamIn {
                    viewer: viewer_id,
                    pickup: pid,
                });
            } else if !should && slot.streamed_pickups.contains(&pid) {
                slot.streamed_pickups.remove(&pid);
                events.push(StreamEvent::PickupStreamOut {
                    viewer: viewer_id,
                    pickup: pid,
                });
            }
        }

        // --- Aktor ---
        for aid in entities.actors.occupied_ids() {
            let Some(actor) = entities.actors.get(aid) else {
                continue;
            };
            let should = actor.virtual_world == viewer_vw
                && dist2d_sq(viewer_pos, actor.pos) <= radius_sq;
            let slot = pool.get_mut(viewer_id).expect("viewer terhubung");
            if should && !slot.streamed_actors.contains(&aid) {
                if slot.streamed_actors.len() < MAX_STREAMED_ACTORS {
                    slot.streamed_actors.insert(aid);
                    events.push(StreamEvent::ActorStreamIn {
                        viewer: viewer_id,
                        actor: aid,
                    });
                }
            } else if !should && slot.streamed_actors.contains(&aid) {
                slot.streamed_actors.remove(&aid);
                events.push(StreamEvent::ActorStreamOut {
                    viewer: viewer_id,
                    actor: aid,
                });
            }
        }
    }
}

/// Marker untuk satu viewer (paket 208) — aturan TERAMATI
/// (`0x80c91d0`/`0x80d3a10`): entri hanya untuk pemain lain yang
/// aktif dan **bukan NPC** (count wire = non-NPC − 1);
/// `streamMarker` tampil iff state target bukan None/Spectating
/// (binary state 0/9 — death=7 tetap tampil, TERAMATI Fase 7),
/// VW sama, dan (limit mati atau jarak 2D² **selisih posisi**
/// `<= radius²` — syarat sembunyi adalah `>`).
pub fn markers_for(
    pool: &PlayerPool,
    viewer_id: u16,
    radius: f32,
    limit: bool,
) -> Vec<MarkerEntry> {
    let Some(viewer) = pool.get(viewer_id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for other_id in pool.connected_ids() {
        if other_id == viewer_id {
            continue;
        }
        let Some(other) = pool.get(other_id) else {
            continue;
        };
        if other.is_npc {
            continue;
        }
        let visible = crate::sync::stream_marker_visible(
            // State tersembunyi binary = 0 (None) dan 9 (Spectating)
            // — TERAMATI Fase 7 (state setter 0x80c90d0: death→7,
            // specstore→9; markers 0x80d3a10 menyembunyikan 0/9).
            matches!(other.state, PlayerState::None | PlayerState::Spectating),
            other.virtual_world == viewer.virtual_world,
            limit,
            viewer.pos,
            other.pos,
            radius,
        );
        out.push(MarkerEntry {
            player_id: other_id,
            pos: if visible { Some(other.pos) } else { None },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity_pools::{Object, Vehicle};
    use crate::player_pool::PlayerPool;
    use std::net::Ipv4Addr;

    fn two_players() -> PlayerPool {
        let mut pool = PlayerPool::new(10);
        pool.add_player(b"AAA", Ipv4Addr::LOCALHOST, 7777, false)
            .unwrap();
        pool.add_player(b"BBB", Ipv4Addr::LOCALHOST, 7777, false)
            .unwrap();
        pool.get_mut(0).unwrap().state = PlayerState::OnFoot;
        pool.get_mut(1).unwrap().state = PlayerState::OnFoot;
        pool
    }

    fn engine() -> StreamEngine {
        StreamEngine::new(StreamConfig {
            radius: 300.0,
            rate_ms: 1000,
        })
    }

    #[test]
    fn stream_config_from_server_config() {
        // cfg bawaan 300.0/1000 (C-01); default binary 200.0 (config
        // crate sudah menerapkan default binary bila kunci absen).
        let cfg = ServerConfig::default();
        let sc = StreamConfig::from(&cfg);
        assert_eq!(sc.radius, 200.0);
        assert_eq!(sc.rate_ms, 1000);
        let parsed = samp_server_protocol::config::parse_server_cfg(
            "stream_distance 300.0\nstream_rate 1000\n",
        );
        let sc2 = StreamConfig::from(&parsed);
        assert_eq!(sc2.radius, 300.0);
        assert_eq!(sc2.rate_ms, 1000);
    }

    #[test]
    fn player_stream_in_when_enters_radius() {
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        let ev = eng.update(&mut pool, &entities, 1001);
        // Saling stream-in (0 melihat 1, 1 melihat 0).
        assert!(ev.contains(&StreamEvent::PlayerStreamIn {
            viewer: 0,
            other: 1
        }));
        assert!(ev.contains(&StreamEvent::PlayerStreamIn {
            viewer: 1,
            other: 0
        }));
        assert!(pool.get(0).unwrap().streamed_players.contains(&1));
    }

    #[test]
    fn player_stream_out_when_leaves_radius() {
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        eng.update(&mut pool, &entities, 1001);
        // Pindah jauh, tick berikutnya (2000) harus StreamOut.
        pool.get_mut(1).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev = eng.update(&mut pool, &entities, 2002);
        assert!(ev.contains(&StreamEvent::PlayerStreamOut {
            viewer: 0,
            other: 1
        }));
        assert!(!pool.get(0).unwrap().streamed_players.contains(&1));
    }

    #[test]
    fn different_virtual_world_no_stream() {
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        pool.get_mut(1).unwrap().virtual_world = 1;
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev
            .iter()
            .any(|e| matches!(e, StreamEvent::PlayerStreamIn { .. })));
    }

    #[test]
    fn rate_gate_second_tick_within_rate_empty() {
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        let first = eng.update(&mut pool, &entities, 1001);
        assert!(!first.is_empty());
        // Tick kedua dalam < rate_ms → kosong, tanpa efek.
        let second = eng.update(&mut pool, &entities, 1500);
        assert!(second.is_empty());
        // Tepat 1000 ms sesudah tick pertama → jalan lagi (tanpa event
        // baru karena tidak ada perubahan).
        let third = eng.update(&mut pool, &entities, 2002);
        assert!(third.is_empty());
    }

    #[test]
    fn passenger_uses_vehicle_position() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 400,
                pos: [10.0, 0.0, 0.0],
                angle: 0.0,
                health: 1000.0,
                virtual_world: 0,
                color1: 0,
                ..Vehicle::default()
            })
            .unwrap();
        let mut eng = engine();
        // Penumpang jauh (1000,1000) tapi kendaraannya dekat (10,0) →
        // tetap di-stream untuk viewer 0.
        pool.get_mut(1).unwrap().pos = [1000.0, 1000.0, 0.0];
        pool.get_mut(1).unwrap().state = PlayerState::Passenger;
        pool.get_mut(1).unwrap().vehicle_id = Some(vid);
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::PlayerStreamIn {
            viewer: 0,
            other: 1
        }));
        // Kendaraan pindah jauh → StreamOut walau posisi pemain tetap.
        entities.vehicles.get_mut(vid).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::PlayerStreamOut {
            viewer: 0,
            other: 1
        }));
    }

    #[test]
    fn passenger_with_invalid_vehicle_no_transition_w7() {
        // TERAMATI streamer binary (0x80cb590/0x80d5e40): penumpang
        // dengan kendaraan tidak valid (tidak ada/>1999) DILEWATI
        // tanpa transisi — bukan fallback ke posisi pemain.
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        pool.get_mut(1).unwrap().state = PlayerState::Passenger;
        pool.get_mut(1).unwrap().vehicle_id = Some(999); // tidak ada
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev.contains(&StreamEvent::PlayerStreamIn {
            viewer: 0,
            other: 1
        }));
        // Sudah ter-stream lalu kendaraan hilang: tetap ter-stream
        // (tidak ada stream-out) selama kendaraan tidak valid.
        pool.get_mut(0).unwrap().streamed_players.insert(1);
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(!ev2.contains(&StreamEvent::PlayerStreamOut {
            viewer: 0,
            other: 1
        }));
        assert!(pool.get(0).unwrap().streamed_players.contains(&1));
    }

    #[test]
    fn boundary_distance_equal_radius_streams_in_w7() {
        // TERAMATI: stream-in iff dist² <= radius² (binary memakai
        // `radius² < dist²` untuk stream-out).
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = StreamEngine::new(StreamConfig {
            radius: 100.0,
            rate_ms: 1000,
        });
        pool.get_mut(1).unwrap().pos = [60.0, 80.0, 0.0]; // dist²=10000=100²
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::PlayerStreamIn {
            viewer: 0,
            other: 1
        }));
    }

    #[test]
    fn event_order_vehicles_before_players_w7() {
        // TERAMATI urutan streamer binary per viewer: markers →
        // kendaraan → pemain → label → pickup → aktor.
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 400,
                pos: [10.0, 0.0, 0.0],
                health: 1000.0,
                ..Vehicle::default()
            })
            .unwrap();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        let ev = eng.update(&mut pool, &entities, 1001);
        let veh_idx = ev
            .iter()
            .position(|e| {
                matches!(
                    e,
                    StreamEvent::VehicleStreamIn {
                        viewer: 0,
                        vehicle: v
                    } if *v == vid
                )
            })
            .unwrap();
        let player_idx = ev
            .iter()
            .position(|e| {
                matches!(
                    e,
                    StreamEvent::PlayerStreamIn {
                        viewer: 0,
                        other: 1
                    }
                )
            })
            .unwrap();
        assert!(veh_idx < player_idx, "kendaraan sebelum pemain: {ev:?}");
    }

    #[test]
    fn train_stream_out_when_previously_streamed_w7() {
        // TERAMATI: kereta 569/570 mengambil jalur stream-out
        // (bukan dilewati total).
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 569,
                pos: [10.0, 0.0, 0.0],
                health: 1000.0,
                ..Vehicle::default()
            })
            .unwrap();
        pool.get_mut(0).unwrap().streamed_vehicles.insert(vid);
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::VehicleStreamOut {
            viewer: 0,
            vehicle: vid
        }));
    }

    #[test]
    fn objects_not_distance_streamed_w7() {
        // TERAMATI binary: objek TIDAK di-stream jarak — CreateObject
        // mengirim RPC44 ke semua pemain terhubung dan pemain baru
        // menerima semua objek saat join (0x80c8b00/0x80d3300).
        // Mesin stream tidak menghasilkan event objek.
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        entities.objects.alloc(Object {
            model_id: 1337,
            pos: [10.0, 0.0, 0.0],
            ..Object::default()
        });
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev.iter().any(|e| matches!(
            e,
            StreamEvent::ObjectStreamIn { .. } | StreamEvent::ObjectStreamOut { .. }
        )));
    }

    #[test]
    fn vehicle_stream_in_near_and_out_when_far() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 400,
                pos: [10.0, 0.0, 0.0],
                angle: 0.0,
                health: 1000.0,
                virtual_world: 0,
                color1: 0,
                ..Vehicle::default()
            })
            .unwrap();
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::VehicleStreamIn {
            viewer: 0,
            vehicle: vid
        }));
        entities.vehicles.get_mut(vid).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::VehicleStreamOut {
            viewer: 0,
            vehicle: vid
        }));
    }

    #[test]
    fn vehicle_streamed_when_viewer_occupies_it_despite_distance() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 400,
                pos: [0.0, 0.0, 0.0],
                angle: 0.0,
                health: 1000.0,
                virtual_world: 0,
                color1: 0,
                ..Vehicle::default()
            })
            .unwrap();
        let mut eng = engine();
        // Viewer jauh dari kendaraan, tapi sedang menaikinya.
        pool.get_mut(0).unwrap().pos = [5000.0, 5000.0, 0.0];
        pool.get_mut(0).unwrap().state = PlayerState::Driver;
        pool.get_mut(0).unwrap().vehicle_id = Some(vid);
        pool.get_mut(1).unwrap().pos = [6000.0, 6000.0, 0.0];
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::VehicleStreamIn {
            viewer: 0,
            vehicle: vid
        }));
    }

    #[test]
    fn train_models_569_570_skipped() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        for model in [569, 570] {
            entities.vehicles.alloc(Vehicle {
                model_id: model,
                pos: [10.0, 0.0, 0.0],
                angle: 0.0,
                health: 1000.0,
                virtual_world: 0,
                color1: 0,
                ..Vehicle::default()
            });
        }
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev.iter().any(|e| matches!(
            e,
            StreamEvent::VehicleStreamIn { .. } | StreamEvent::VehicleStreamOut { .. }
        )));
    }

    #[test]
    fn object_stream_in_and_out() {
        // Fase 7 W7-2: objek tidak lagi di-stream mesin ini
        // (broadcast binary) — lihat objects_not_distance_streamed_w7
        // dan test game.rs untuk RPC44 saat join/create.
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        entities.objects.alloc(Object {
            model_id: 1337,
            pos: [10.0, 0.0, 0.0],
            rot: [0.0, 0.0, 0.0],
            virtual_world: 0,
            ..Object::default()
        });
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev.iter().any(|e| matches!(
            e,
            StreamEvent::ObjectStreamIn { .. } | StreamEvent::ObjectStreamOut { .. }
        )));
    }

    #[test]
    fn actor_stream_in_out_distance_and_vw_w7() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let aid = entities
            .actors
            .alloc(crate::entity_pools::Actor {
                pos: [10.0, 0.0, 0.0],
                ..crate::entity_pools::Actor::default()
            })
            .unwrap();
        assert_eq!(aid, 0); // ID aktor binary mulai 0
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::ActorStreamIn {
            viewer: 0,
            actor: aid
        }));
        // Pindah jauh → stream-out.
        entities.actors.get_mut(aid).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::ActorStreamOut {
            viewer: 0,
            actor: aid
        }));
        // VW beda → tidak stream-in walau dekat.
        entities.actors.get_mut(aid).unwrap().pos = [10.0, 0.0, 0.0];
        entities.actors.get_mut(aid).unwrap().virtual_world = 5;
        let ev3 = eng.update(&mut pool, &entities, 3003);
        assert!(!ev3.contains(&StreamEvent::ActorStreamIn {
            viewer: 0,
            actor: aid
        }));
    }

    #[test]
    fn actor_stream_cap_51_w7() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        for _ in 0..60 {
            entities.actors.alloc(crate::entity_pools::Actor {
                pos: [10.0, 0.0, 0.0],
                ..crate::entity_pools::Actor::default()
            });
        }
        let mut eng = engine();
        eng.update(&mut pool, &entities, 1001);
        assert_eq!(pool.get(0).unwrap().streamed_actors.len(), MAX_STREAMED_ACTORS);
    }

    #[test]
    fn label_stream_by_draw_distance_3d_w7() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        // Label di (0,0,400): jarak 2D 0 tetapi 3D 400 > drawDist
        // 300 → tidak stream (label memakai jarak 3D).
        let lid = entities
            .text_labels
            .alloc(crate::entity_pools::TextLabel {
                pos: [0.0, 0.0, 400.0],
                draw_distance: 300.0,
                ..crate::entity_pools::TextLabel::default()
            })
            .unwrap();
        let mut eng = engine(); // radius stream 300
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev.contains(&StreamEvent::LabelStreamIn {
            viewer: 0,
            label: lid
        }));
        // drawDistance label 500 > radius stream: label jauh 400
        // tetap stream (radius per label).
        entities.text_labels.get_mut(lid).unwrap().pos = [400.0, 0.0, 0.0];
        entities.text_labels.get_mut(lid).unwrap().draw_distance = 500.0;
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::LabelStreamIn {
            viewer: 0,
            label: lid
        }));
        // VW beda → stream-out.
        entities.text_labels.get_mut(lid).unwrap().virtual_world = 3;
        let ev3 = eng.update(&mut pool, &entities, 3003);
        assert!(ev3.contains(&StreamEvent::LabelStreamOut {
            viewer: 0,
            label: lid
        }));
    }

    #[test]
    fn label_attached_streams_with_target_w7() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        // Label menempel pemain 1, posisi label jauh: stream iff
        // pemain 1 ter-stream untuk viewer.
        let lid = entities
            .text_labels
            .alloc(crate::entity_pools::TextLabel {
                pos: [5000.0, 0.0, 0.0],
                draw_distance: 10.0,
                attach_player: 1,
                ..crate::entity_pools::TextLabel::default()
            })
            .unwrap();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        let mut eng = engine();
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::LabelStreamIn {
            viewer: 0,
            label: lid
        }));
        // Pemain 1 pergi jauh → label ikut stream-out.
        pool.get_mut(1).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::LabelStreamOut {
            viewer: 0,
            label: lid
        }));
        // Label menempel kendaraan: stream iff kendaraan ter-stream.
        let vid = entities
            .vehicles
            .alloc(Vehicle {
                model_id: 400,
                pos: [10.0, 0.0, 0.0],
                health: 1000.0,
                ..Vehicle::default()
            })
            .unwrap();
        let lid2 = entities
            .text_labels
            .alloc(crate::entity_pools::TextLabel {
                pos: [5000.0, 0.0, 0.0],
                draw_distance: 10.0,
                attach_vehicle: vid,
                ..crate::entity_pools::TextLabel::default()
            })
            .unwrap();
        let ev3 = eng.update(&mut pool, &entities, 3003);
        assert!(ev3.contains(&StreamEvent::LabelStreamIn {
            viewer: 0,
            label: lid2
        }));
    }

    #[test]
    fn pickup_stream_vw_minus_one_and_distance_w7() {
        let mut pool = two_players();
        let mut entities = WorldEntities::new();
        let pid = entities
            .pickups
            .alloc(crate::entity_pools::Pickup {
                model_id: 1239,
                pickup_type: 1,
                pos: [10.0, 0.0, 0.0],
                virtual_world: -1,
            })
            .unwrap();
        assert_eq!(pid, 0);
        pool.get_mut(0).unwrap().virtual_world = 5;
        let mut eng = engine();
        // VW -1: stream ke viewer VW 5.
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(ev.contains(&StreamEvent::PickupStreamIn {
            viewer: 0,
            pickup: pid
        }));
        // Jauh → stream-out.
        entities.pickups.get_mut(pid).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(ev2.contains(&StreamEvent::PickupStreamOut {
            viewer: 0,
            pickup: pid
        }));
        // VW 3 vs viewer 5 → tidak stream-in.
        entities.pickups.get_mut(pid).unwrap().pos = [10.0, 0.0, 0.0];
        entities.pickups.get_mut(pid).unwrap().virtual_world = 3;
        let ev3 = eng.update(&mut pool, &entities, 3003);
        assert!(!ev3.contains(&StreamEvent::PickupStreamIn {
            viewer: 0,
            pickup: pid
        }));
    }

    #[test]
    fn markers_correct_distance_far_from_origin_close_together() {
        // Kasus yang membedakan rumus benar vs bug dot-absolut open.mp
        // (W-13): dua pemain jauh dari origin tapi berdekatan.
        let mut pool = two_players();
        pool.get_mut(0).unwrap().pos = [1000.0, 1000.0, 5.0];
        pool.get_mut(1).unwrap().pos = [1010.0, 1000.0, 5.0];
        // Rumus bug: dot((1000,1000),(1010,1000)) = 2.010.000 > 300²
        // → tidak streamed. Rumus benar: dx=10 → 100 < 90.000 → streamed.
        let markers = markers_for(&pool, 0, 300.0, true);
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].player_id, 1);
        assert_eq!(markers[0].pos, Some([1010.0, 1000.0, 5.0]));
        // Jauh beneran → None.
        pool.get_mut(1).unwrap().pos = [2000.0, 1000.0, 5.0];
        let markers2 = markers_for(&pool, 0, 300.0, true);
        assert_eq!(markers2[0].pos, None);
    }

    #[test]
    fn markers_limit_false_ignores_distance_and_wasted_hidden() {
        let mut pool = two_players();
        pool.get_mut(1).unwrap().pos = [5000.0, 0.0, 0.0];
        // limit=false → jarak diabaikan, tetap streamed.
        let markers = markers_for(&pool, 0, 300.0, false);
        assert_eq!(markers[0].pos, Some([5000.0, 0.0, 0.0]));
        // TERAMATI Fase 7 (state setter 0x80c90d0: death→7,
        // specstore→9): state tersembunyi = 0 (None) dan 9
        // (Spectating). Wasted (7) TAMPIL di marker.
        pool.get_mut(1).unwrap().state = PlayerState::Wasted;
        let markers2 = markers_for(&pool, 0, 300.0, false);
        assert_eq!(markers2[0].pos, Some([5000.0, 0.0, 0.0]));
        pool.get_mut(1).unwrap().state = PlayerState::Spectating;
        let markers2b = markers_for(&pool, 0, 300.0, false);
        assert_eq!(markers2b[0].pos, None);
        // State None juga tidak streamed.
        pool.get_mut(1).unwrap().state = PlayerState::None;
        let markers3 = markers_for(&pool, 0, 300.0, false);
        assert_eq!(markers3[0].pos, None);
    }

    #[test]
    fn markers_exclude_npcs_and_boundary_visible() {
        let mut pool = two_players();
        pool.add_player(b"Bot", Ipv4Addr::LOCALHOST, 7777, true)
            .unwrap();
        let bot = pool.connected_ids()[2];
        pool.get_mut(bot).unwrap().state = PlayerState::OnFoot;
        pool.get_mut(bot).unwrap().pos = [10.0, 0.0, 0.0];
        // Target tepat di batas radius (60,80 → jarak² = 10000 = 100²):
        // tampil (sembunyi hanya bila >).
        pool.get_mut(1).unwrap().pos = [60.0, 80.0, 0.0];
        let markers = markers_for(&pool, 0, 100.0, true);
        assert_eq!(markers.len(), 1); // NPC tidak masuk entri
        assert_eq!(markers[0].player_id, 1);
        assert_eq!(markers[0].pos, Some([60.0, 80.0, 0.0]));
    }

    #[test]
    fn streamed_player_cap_201() {
        let mut pool = PlayerPool::new(300);
        pool.add_player(b"Viewer", Ipv4Addr::LOCALHOST, 7777, false)
            .unwrap();
        for i in 0..205 {
            let name = format!("P{i:03}");
            pool.add_player(name.as_bytes(), Ipv4Addr::LOCALHOST, 7777, false)
                .unwrap();
        }
        for id in pool.connected_ids() {
            pool.get_mut(id).unwrap().state = PlayerState::OnFoot;
            pool.get_mut(id).unwrap().pos = [10.0, 0.0, 0.0];
        }
        let entities = WorldEntities::new();
        let mut eng = engine();
        eng.update(&mut pool, &entities, 1001);
        assert_eq!(
            pool.get(0).unwrap().streamed_players.len(),
            MAX_STREAMED_PLAYERS
        );
    }

    #[test]
    fn teleport_freeze_skips_streaming_until_close_or_timeout() {
        let mut pool = two_players();
        let entities = WorldEntities::new();
        let mut eng = engine();
        pool.get_mut(1).unwrap().pos = [10.0, 0.0, 0.0];
        // Viewer freeze: target jauh (5000), posisi viewer masih 0.
        pool.get_mut(0).unwrap().teleport_freeze = Some((1000, [5000.0, 0.0, 0.0]));
        let ev = eng.update(&mut pool, &entities, 1001);
        assert!(!ev
            .iter()
            .any(|e| matches!(e, StreamEvent::PlayerStreamIn { viewer: 0, .. })));
        assert!(pool.get(0).unwrap().teleport_freeze.is_some());
        // Viewer tiba di dekat target → freeze bersih, streaming jalan.
        pool.get_mut(0).unwrap().pos = [4990.0, 0.0, 0.0];
        pool.get_mut(1).unwrap().pos = [5000.0, 0.0, 0.0];
        let ev2 = eng.update(&mut pool, &entities, 2002);
        assert!(pool.get(0).unwrap().teleport_freeze.is_none());
        assert!(ev2.contains(&StreamEvent::PlayerStreamIn {
            viewer: 0,
            other: 1
        }));
    }
}
