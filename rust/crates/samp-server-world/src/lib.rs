//! samp-server-world — crate 3 dari `samp-server-rust`.
//! Pool player/vehicle/object/actor, streaming, codec paket sync
//! 200–212 (layout TERAMATI Fase 4a), artwork 0.3DL (LZMA1 raw +
//! pump RPC 183), NPC, dan game layer consumer SPSC.
//!
//! Label klaim: **TERAMATI** (binary `samp03svr` Fase 4a/4c) /
//! **INFERENSI** / **BELUM TERBUKTI** — lihat `re/phase4/worker3-sync.md`
//! dan `re/phase4/worker1-artwork-rpc.md`.

pub mod artwork;
pub mod entity_pools;
pub mod game;
pub mod lzma;
pub mod npc;
pub mod player_pool;
pub mod stream;
pub mod sync;

pub use artwork::{
    encode_rpc180_remove_model, AllowAllGate, ArtconfigEntry, ArtworkError, ArtworkLog,
    ArtworkSyncAction, ChunkCompressor, DenyAllGate, DownloadDecision, DownloadGate,
    DownloadSession, FileRequestFail, FileRequestOutcome, FinishedDownloadCallback,
    LzmaChunkCompressor, ModelEntry, ModelManager, NoopFinishedCallback, PumpState, RedirectStore,
    StartOutcome,
};
pub use entity_pools::{EntityPool, WorldEntities};
pub use game::{
    AllowPlayerUpdateGate, AllowTrailerGate, AllowUnoccupiedVehicleGate, AllowWeaponShotGate,
    DisconnectReason, DownloadOutcome, GameEvent, GameLayer, PlayerUpdateGate, RawSend,
    TrailerGate, UnoccupiedVehicleGate, WeaponShotGate, WorldConfig, ORDERING_CHANNEL_DEFAULT,
    ORDERING_CHANNEL_DOWNLOAD, ORDERING_CHANNEL_REJECT, ORDERING_CHANNEL_SYNC_PACKET,
    ORDERING_CHANNEL_SYNC_RPC, PENDING_ENTRY_EXPIRY_SECS, RELIABILITY_SYNC_PACKET,
};
pub use npc::{
    apply_bullet_damage, parse_recording, synthesize_passenger_sync, synthesize_vehicle_sync,
    weapon_damage, NpcCallback, NpcDamageOutcome, NpcDispatch, NpcEvent, NpcManager,
    NpcPlayback, NpcSlotSource, RecFrame, RecOnFootFrame, Recording, REC_SIGNATURE,
    REC_TYPE_DRIVER, REC_TYPE_ONFOOT,
};
pub use player_pool::{PlayerPool, PlayerSlot, PlayerState, StreamView};
pub use stream::{
    MarkerEntry, StreamConfig, StreamEngine, StreamEvent, MAX_STREAMED_PLAYERS,
    MAX_STREAMED_VEHICLES,
};
pub use sync::{
    bullet_passes_gate, decode_packet, decode_rcon_packet, distance_gate_allows, encode_markers,
    encode_player_init, encode_player_join, encode_player_quit, encode_player_spawn,
    encode_player_stream_out, facing_angle_degrees, health_nibble_from_byte, keys32_from,
    markers_packet_sent, object_pool_size, packet_requires_running, relay_encode,
    resolve_bullet_hit_type, sanitize_surfing, AimSync, BulletGateContext, BulletSync, FootSync,
    GameRunState, MarkersSync, PassengerSync, PlayerInit, RconInGame, SpectatorSync, StatsSync,
    SurfingType, SyncPacket, TrailerSync, UnoccupiedSync, VehicleSync, WeaponsUpdate,
    DEFAULT_MARKER_RADIUS, MAX_VEHICLE_MODELS, OBJECT_POOL_SIZE, OBJECT_POOL_SIZE_03DL,
    VEHICLE_ID_KICK_LIMIT,
};
