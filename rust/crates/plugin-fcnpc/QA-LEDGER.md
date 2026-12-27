# FCNPC — QA ledger (Rust, Fase 8)

Clean-room dari `FCNPC.inc` publik (ziggi/FCNPC, include 207).
Source C++ asli tidak dibaca.

| Item | Angka |
|---|---|
| Native .inc | 179 terdaftar (162 terimplementasi state/tick, 17 BELUM eksplisit) |
| Forward .inc | 24 (diterbitkan: OnInit, OnCreate, OnDestroy, OnSpawn, OnRespawn, OnDeath, OnUpdate, OnReachDestination, OnWeaponShot, OnFinishPlayback, OnFinishMovePath, OnFinishMovePathPoint; sisanya butuh event core/client/node) |
| Test crate | 4 (engine create/spawn/GoTo/reach, damage/invulnerable/kill, movepath + playback .rec, ledger) |

BELUM (native terdaftar, return 0): node system 13
(Open/Close/IsNodeOpen/GetNodeType/SetNodePoint/GetNodePointPosition/
GetNodePointCount/GetNodeInfo/PlayNode/StopPlayingNode/
PausePlayingNode/ResumePlayingNode/IsPlayingNode/IsPlayingNodePaused
— hitung: 14 nama di UNSUPPORTED bersama GetClosestEntityInBetween
dan Show/HideInTabListForPlayer = 17 total).

Batas besar: ABI plugin v1 tidak punya permukaan NPC — NPC adalah
entitas state server-side (ID mundur dari max_players), TIDAK
terlihat client, tidak menempati slot pool player core, tidak ada
sync packet NPC, hook damage/stream-in, data node, collision.
EnterVehicle instan (state). Lihat header `src/lib.rs`.
