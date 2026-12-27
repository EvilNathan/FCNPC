//! FCNPC (Fully Controllable NPC, ziggi/OrMisicL) ditulis ulang
//! Rust (Fase 8), clean-room dari `FCNPC.inc` publik (179 native +
//! 24 forward, include version 207) di atas NPC core server
//! (`samp-server-world::npc`). Source C++ plugin asli tidak dibaca.
//!
//! Yang terimplementasi nyata di engine plugin: siklus
//! create/destroy/spawn/respawn/kill, posisi/sudut/quaternion/
//! velocity/speed, interior/virtual world, health/armour/
//! invulnerable, skin, weapon/ammo/clip/skill/state/info+default,
//! keys, special action, animation (state), fighting style,
//! reloading/infinite ammo, GoTo/GoToPlayer/Stop + tick gerak +
//! OnReachDestination, AimAt/AimAtPlayer/StopAim, melee/attack
//! state, TriggerWeaponShot (+OnWeaponShot, ammo berkurang),
//! enter/exit/put/remove vehicle + state kendaraan/surfing,
//! playback .rec (parser + mesin playback core, OnFinishPlayback),
//! move path penuh (create/add/remove/go-by + forward titik/akhir),
//! move mode/pathfinding/crash-log/update/tick rate, streamed-in
//! perkiraan jarak ke player sungguhan (host player_state),
//! OnCreate/OnDestroy/OnSpawn/OnRespawn/OnDeath/OnUpdate.
//!
//! # Batas ABI/core (eksplisit, BELUM)
//!
//! ABI plugin v1 tidak punya permukaan NPC: tidak ada alokasi slot
//! player sungguhan untuk NPC, tidak ada kirim sync packet NPC ke
//! client, tidak ada hook damage/stream-in dari core, tidak ada
//! data node GTA, tidak ada collision/raycast. Akibatnya:
//! - NPC plugin ini adalah entitas state server-side: ID dialokasikan
//!   mundur dari max_players (pola slot NPC core) tetapi NPC TIDAK
//!   terlihat client dan tidak menempati slot pool player core.
//!   Sinkronisasi visual menunggu permukaan NPC di ABI/core.
//! - Node system (13 native FCNPC_*Node* + PlayNode family):
//!   terdaftar, mengembalikan 0/false — BELUM (tidak ada data node).
//! - `FCNPC_GetClosestEntityInBetween`: 0 — BELUM (collision).
//! - `FCNPC_ShowInTabListForPlayer`/`HideInTabListForPlayer`: 0 —
//!   BELUM (tidak ada permukaan tab list).
//! - Forward yang butuh event core/client (OnTakeDamage/
//!   OnGiveDamage dari tembakan player sungguhan, OnStreamIn/Out,
//!   OnVehicleEntry/ExitComplete, OnVehicleTakeDamage,
//!   OnWeaponStateChange, OnChangeHeightPos, node forwards) tidak
//!   diterbitkan; OnTakeDamage hanya dari jalur damage engine
//!   internal. EnterVehicle bersifat instan (state), bukan animasi
//!   masuk kendaraan.

// Indeks loop = indeks argumen native/komponen vektor.
#![allow(clippy::needless_range_loop)]

pub mod engine;
pub mod natives;

use engine::{AimTarget, Arg, Engine, Event, MoveTarget, WeaponInfo, INVALID_PLAYER_ID, INVALID_VEHICLE_ID};
use samp_plugin_sdk::{ForwardTarget, Host, NativeCall, Plugin, Value};
#[cfg(feature = "export")]
use samp_plugin_sdk::export_plugin;
use std::sync::{Arc, Mutex};

pub use natives::{FORWARDS, NATIVES};

/// Native terdaftar yang BELUM didukung (lihat batas modul).
pub const UNSUPPORTED: &[&str] = &[
    "FCNPC_GetClosestEntityInBetween",
    "FCNPC_OpenNode",
    "FCNPC_CloseNode",
    "FCNPC_IsNodeOpen",
    "FCNPC_GetNodeType",
    "FCNPC_SetNodePoint",
    "FCNPC_GetNodePointPosition",
    "FCNPC_GetNodePointCount",
    "FCNPC_GetNodeInfo",
    "FCNPC_PlayNode",
    "FCNPC_StopPlayingNode",
    "FCNPC_PausePlayingNode",
    "FCNPC_ResumePlayingNode",
    "FCNPC_IsPlayingNode",
    "FCNPC_IsPlayingNodePaused",
    "FCNPC_ShowInTabListForPlayer",
    "FCNPC_HideInTabListForPlayer",
];

#[derive(Default)]
pub struct FcnpcPlugin {
    engine: Arc<Mutex<Engine>>,
    host: Option<Host>,
}

impl Plugin for FcnpcPlugin {
    fn name(&self) -> &'static str {
        "FCNPC"
    }
    fn version(&self) -> &'static str {
        "2.0.7"
    }
    fn capabilities(&self) -> u64 {
        samp_plugin_sdk::abi::CAP_TICK | samp_plugin_sdk::abi::CAP_FORWARD
    }
    fn on_load(&mut self, host: &Host) -> Result<(), String> {
        self.host = Some(*host);
        {
            let mut engine = self.engine.lock().expect("fcnpc lock");
            let max = host.max_players();
            if max > 0 {
                engine.max_players = max as i32;
            }
        }
        for (name, sig) in NATIVES {
            let engine = Arc::clone(&self.engine);
            let name_owned = (*name).to_string();
            host.register_native(name, sig, move |call: &mut NativeCall| {
                dispatch(&engine, &name_owned, call)
            })
            .map_err(|e| format!("register {name} gagal: {e}"))?;
        }
        let _ = host.call_forward(ForwardTarget::All, "FCNPC_OnInit", "", &[]);
        Ok(())
    }
    fn on_tick(&mut self, host: &Host, dt_ms: u32) {
        let events = {
            let mut engine = self.engine.lock().expect("fcnpc lock");
            let host = *host;
            engine.tick(dt_ms, &|player| {
                host.player_state(player).map(|s| [s.x, s.y, s.z])
            })
        };
        emit(host, events);
    }
}

fn emit(host: &Host, events: Vec<Event>) {
    for (name, args) in events {
        let sig: String = args
            .iter()
            .map(|a| match a {
                Arg::Cell(_) => 'i',
                Arg::Float(_) => 'f',
            })
            .collect();
        let values: Vec<Value> = args
            .into_iter()
            .map(|a| match a {
                Arg::Cell(v) => Value::Cell(v),
                Arg::Float(v) => Value::Float(v),
            })
            .collect();
        let _ = host.call_forward(ForwardTarget::All, name, &sig, &values);
    }
}

fn fb(v: f32) -> i32 {
    v.to_bits() as i32
}

fn dispatch(engine: &Arc<Mutex<Engine>>, name: &str, call: &mut NativeCall) -> i32 {
    if UNSUPPORTED.contains(&name) {
        return 0;
    }
    let host = call.host();
    let mut events: Vec<Event> = Vec::new();
    let retval = {
        let mut e = engine.lock().expect("fcnpc lock");
        dispatch_inner(&mut e, name, call, &host, &mut events)
    };
    emit(&host, events);
    retval
}

fn dispatch_inner(
    e: &mut Engine,
    name: &str,
    call: &mut NativeCall,
    host: &Host,
    events: &mut Vec<Event>,
) -> i32 {
    let id = call.cell(0);
    // Helper pola getter/setter NPC.
    macro_rules! npc {
        () => {
            match e.npc(id) {
                Some(n) => n,
                None => return 0,
            }
        };
    }
    macro_rules! npc_mut {
        () => {
            match e.npc_mut(id) {
                Some(n) => n,
                None => return 0,
            }
        };
    }
    match name {
        "FCNPC_GetPluginVersion" => {
            call.write_string(0, "2.0.7");
            1
        }
        "FCNPC_SetUpdateRate" => {
            e.update_rate = call.cell(0).max(0);
            1
        }
        "FCNPC_GetUpdateRate" => e.update_rate,
        "FCNPC_SetTickRate" => {
            e.tick_rate = call.cell(0).max(0);
            1
        }
        "FCNPC_GetTickRate" => e.tick_rate,
        "FCNPC_UseMoveMode" => {
            e.move_modes.insert(call.cell(0), call.cell(1) != 0);
            1
        }
        "FCNPC_IsMoveModeUsed" => i32::from(e.move_modes.get(&call.cell(0)).copied().unwrap_or(true)),
        "FCNPC_UseMovePathfinding" => {
            e.move_pathfinding.insert(call.cell(0), call.cell(1) != 0);
            1
        }
        "FCNPC_IsMovePathfindingUsed" => {
            i32::from(e.move_pathfinding.get(&call.cell(0)).copied().unwrap_or(true))
        }
        "FCNPC_UseCrashLog" => {
            e.crash_log = call.cell(0) != 0;
            1
        }
        "FCNPC_IsCrashLogUsed" => i32::from(e.crash_log),
        "FCNPC_Create" => {
            let (new_id, ev) = e.create(&call.string(0));
            events.extend(ev);
            new_id
        }
        "FCNPC_Destroy" => {
            let ev = e.destroy(id);
            let ok = !ev.is_empty();
            events.extend(ev);
            i32::from(ok)
        }
        "FCNPC_Spawn" => {
            let ev = e.spawn(id, call.cell(1), [call.float(2), call.float(3), call.float(4)]);
            let ok = !ev.is_empty();
            events.extend(ev);
            i32::from(ok)
        }
        "FCNPC_Respawn" => {
            let ev = e.respawn(id);
            let ok = !ev.is_empty();
            events.extend(ev);
            i32::from(ok)
        }
        "FCNPC_IsSpawned" => i32::from(e.npc(id).is_some_and(|n| n.spawned)),
        "FCNPC_Kill" => {
            let ev = e.kill(id, INVALID_PLAYER_ID, 255);
            let ok = !ev.is_empty();
            events.extend(ev);
            i32::from(ok)
        }
        "FCNPC_IsDead" => i32::from(e.npc(id).is_some_and(|n| n.dead)),
        "FCNPC_IsValid" => i32::from(e.is_valid(id)),
        "FCNPC_IsStreamedIn" => {
            let Some(npc) = e.npc(id) else { return 0 };
            if !npc.spawned {
                return 0;
            }
            match host.player_state(call.cell(1)) {
                Some(s) if s.connected && s.vw == npc.virtual_world => {
                    let dx = s.x - npc.pos[0];
                    let dy = s.y - npc.pos[1];
                    let dz = s.z - npc.pos[2];
                    i32::from(dx * dx + dy * dy + dz * dz <= 200.0 * 200.0)
                }
                _ => 0,
            }
        }
        "FCNPC_IsStreamedInForAnyone" => {
            let Some(npc) = e.npc(id) else { return 0 };
            if !npc.spawned {
                return 0;
            }
            let pos = npc.pos;
            let vw = npc.virtual_world;
            let max = e.max_players;
            i32::from((0..max).any(|p| match host.player_state(p) {
                Some(s) if s.connected && s.vw == vw => {
                    let dx = s.x - pos[0];
                    let dy = s.y - pos[1];
                    let dz = s.z - pos[2];
                    dx * dx + dy * dy + dz * dz <= 200.0 * 200.0
                }
                _ => false,
            }))
        }
        "FCNPC_GetValidArray" => {
            let ids = e.valid_ids();
            let size = call.cell(1).max(0) as usize;
            let out: Vec<i32> = ids.iter().take(size).copied().collect();
            call.write_array(0, &out);
            ids.len() as i32
        }
        "FCNPC_SetPosition" => {
            npc_mut!().pos = [call.float(1), call.float(2), call.float(3)];
            1
        }
        "FCNPC_GivePosition" => {
            let n = npc_mut!();
            n.pos[0] += call.float(1);
            n.pos[1] += call.float(2);
            n.pos[2] += call.float(3);
            1
        }
        "FCNPC_GetPosition" => {
            let pos = npc!().pos;
            call.write_ref(1, fb(pos[0]));
            call.write_ref(2, fb(pos[1]));
            call.write_ref(3, fb(pos[2]));
            1
        }
        "FCNPC_SetAngle" => {
            let n = npc_mut!();
            n.angle = call.float(1);
            n.sync_quat_from_angle();
            1
        }
        "FCNPC_GiveAngle" => {
            let n = npc_mut!();
            n.angle += call.float(1);
            n.sync_quat_from_angle();
            fb(n.angle)
        }
        "FCNPC_SetAngleToPos" => {
            let n = npc_mut!();
            let dx = call.float(1) - n.pos[0];
            let dy = call.float(2) - n.pos[1];
            n.angle = (-dx).atan2(dy).to_degrees();
            if n.angle < 0.0 {
                n.angle += 360.0;
            }
            n.sync_quat_from_angle();
            1
        }
        "FCNPC_SetAngleToPlayer" => match host.player_state(call.cell(1)) {
            Some(s) => {
                let n = npc_mut!();
                let dx = s.x - n.pos[0];
                let dy = s.y - n.pos[1];
                n.angle = (-dx).atan2(dy).to_degrees();
                if n.angle < 0.0 {
                    n.angle += 360.0;
                }
                n.sync_quat_from_angle();
                1
            }
            None => 0,
        },
        "FCNPC_GetAngle" => fb(e.npc(id).map_or(0.0, |n| n.angle)),
        "FCNPC_SetQuaternion" => {
            npc_mut!().quat = [call.float(1), call.float(2), call.float(3), call.float(4)];
            1
        }
        "FCNPC_GiveQuaternion" => {
            let n = npc_mut!();
            for (i, q) in n.quat.iter_mut().enumerate() {
                *q += call.float(1 + i);
            }
            1
        }
        "FCNPC_GetQuaternion" => {
            let q = npc!().quat;
            for (i, v) in q.iter().enumerate() {
                call.write_ref(1 + i, fb(*v));
            }
            1
        }
        "FCNPC_SetVelocity" => {
            let n = npc_mut!();
            n.velocity = [call.float(1), call.float(2), call.float(3)];
            if call.cell(4) != 0 {
                for i in 0..3 {
                    n.pos[i] += n.velocity[i];
                }
            }
            1
        }
        "FCNPC_GiveVelocity" => {
            let n = npc_mut!();
            for i in 0..3 {
                n.velocity[i] += call.float(1 + i);
            }
            if call.cell(4) != 0 {
                for i in 0..3 {
                    n.pos[i] += n.velocity[i];
                }
            }
            1
        }
        "FCNPC_GetVelocity" => {
            let v = npc!().velocity;
            for i in 0..3 {
                call.write_ref(1 + i, fb(v[i]));
            }
            1
        }
        "FCNPC_SetSpeed" => {
            npc_mut!().speed = call.float(1);
            1
        }
        "FCNPC_GetSpeed" => fb(e.npc(id).map_or(0.0, |n| n.speed)),
        "FCNPC_SetInterior" => {
            npc_mut!().interior = call.cell(1);
            1
        }
        "FCNPC_GetInterior" => e.npc(id).map_or(0, |n| n.interior),
        "FCNPC_SetVirtualWorld" => {
            npc_mut!().virtual_world = call.cell(1);
            1
        }
        "FCNPC_GetVirtualWorld" => e.npc(id).map_or(0, |n| n.virtual_world),
        "FCNPC_SetHealth" => {
            let health = call.float(1);
            if health <= 0.0 {
                let ev = e.kill(id, INVALID_PLAYER_ID, 255);
                events.extend(ev);
            } else if let Some(n) = e.npc_mut(id) {
                n.health = health;
            } else {
                return 0;
            }
            1
        }
        "FCNPC_GiveHealth" => {
            let n = npc_mut!();
            n.health += call.float(1);
            fb(n.health)
        }
        "FCNPC_GetHealth" => fb(e.npc(id).map_or(0.0, |n| n.health)),
        "FCNPC_SetArmour" => {
            npc_mut!().armour = call.float(1);
            1
        }
        "FCNPC_GiveArmour" => {
            let n = npc_mut!();
            n.armour += call.float(1);
            fb(n.armour)
        }
        "FCNPC_GetArmour" => fb(e.npc(id).map_or(0.0, |n| n.armour)),
        "FCNPC_SetInvulnerable" => {
            npc_mut!().invulnerable = call.cell(1) != 0;
            1
        }
        "FCNPC_IsInvulnerable" => i32::from(e.npc(id).is_some_and(|n| n.invulnerable)),
        "FCNPC_SetSkin" => {
            npc_mut!().skin = call.cell(1);
            1
        }
        "FCNPC_GetSkin" => e.npc(id).map_or(0, |n| n.skin),
        "FCNPC_SetWeapon" => {
            npc_mut!().weapon = call.cell(1);
            1
        }
        "FCNPC_GetWeapon" => e.npc(id).map_or(0, |n| n.weapon),
        "FCNPC_SetAmmo" => {
            npc_mut!().ammo = call.cell(1);
            1
        }
        "FCNPC_GiveAmmo" => {
            let n = npc_mut!();
            n.ammo += call.cell(1);
            n.ammo
        }
        "FCNPC_GetAmmo" => e.npc(id).map_or(0, |n| n.ammo),
        "FCNPC_SetAmmoInClip" => {
            npc_mut!().ammo_in_clip = call.cell(1);
            1
        }
        "FCNPC_GiveAmmoInClip" => {
            let n = npc_mut!();
            n.ammo_in_clip += call.cell(1);
            n.ammo_in_clip
        }
        "FCNPC_GetAmmoInClip" => e.npc(id).map_or(0, |n| n.ammo_in_clip),
        "FCNPC_SetWeaponSkillLevel" => {
            npc_mut!().weapon_skill.insert(call.cell(1), call.cell(2));
            1
        }
        "FCNPC_GiveWeaponSkillLevel" => {
            let n = npc_mut!();
            let v = n.weapon_skill.get(&call.cell(1)).copied().unwrap_or(0) + call.cell(2);
            n.weapon_skill.insert(call.cell(1), v);
            v
        }
        "FCNPC_GetWeaponSkillLevel" => e
            .npc(id)
            .and_then(|n| n.weapon_skill.get(&call.cell(1)).copied())
            .unwrap_or(0),
        "FCNPC_SetWeaponState" => {
            npc_mut!().weapon_state = call.cell(1);
            1
        }
        "FCNPC_GetWeaponState" => e.npc(id).map_or(0, |n| n.weapon_state),
        "FCNPC_SetWeaponReloadTime" => {
            let weapon = call.cell(1);
            let mut info = e.weapon_info(Some(id), weapon);
            info.reload_time = call.cell(2);
            npc_mut!().weapon_info.insert(weapon, info);
            1
        }
        "FCNPC_GetWeaponReloadTime" | "FCNPC_GetWeaponActualReloadTime" => {
            e.weapon_info(Some(id), call.cell(1)).reload_time
        }
        "FCNPC_SetWeaponShootTime" => {
            let weapon = call.cell(1);
            let mut info = e.weapon_info(Some(id), weapon);
            info.shoot_time = call.cell(2);
            npc_mut!().weapon_info.insert(weapon, info);
            1
        }
        "FCNPC_GetWeaponShootTime" => e.weapon_info(Some(id), call.cell(1)).shoot_time,
        "FCNPC_SetWeaponClipSize" => {
            let weapon = call.cell(1);
            let mut info = e.weapon_info(Some(id), weapon);
            info.clip_size = call.cell(2);
            npc_mut!().weapon_info.insert(weapon, info);
            1
        }
        "FCNPC_GetWeaponClipSize" | "FCNPC_GetWeaponActualClipSize" => {
            e.weapon_info(Some(id), call.cell(1)).clip_size
        }
        "FCNPC_SetWeaponAccuracy" => {
            let weapon = call.cell(1);
            let mut info = e.weapon_info(Some(id), weapon);
            info.accuracy = call.float(2);
            npc_mut!().weapon_info.insert(weapon, info);
            1
        }
        "FCNPC_GetWeaponAccuracy" => fb(e.weapon_info(Some(id), call.cell(1)).accuracy),
        "FCNPC_SetWeaponInfo" => {
            npc_mut!().weapon_info.insert(
                call.cell(1),
                WeaponInfo {
                    reload_time: call.cell(2),
                    shoot_time: call.cell(3),
                    clip_size: call.cell(4),
                    accuracy: call.float(5),
                },
            );
            1
        }
        "FCNPC_GetWeaponInfo" => {
            let info = e.weapon_info(Some(id), call.cell(1));
            call.write_ref(2, info.reload_time);
            call.write_ref(3, info.shoot_time);
            call.write_ref(4, info.clip_size);
            call.write_ref(5, fb(info.accuracy));
            1
        }
        "FCNPC_SetWeaponDefaultInfo" => {
            e.weapon_defaults.insert(
                call.cell(0),
                WeaponInfo {
                    reload_time: call.cell(1),
                    shoot_time: call.cell(2),
                    clip_size: call.cell(3),
                    accuracy: call.float(4),
                },
            );
            1
        }
        "FCNPC_GetWeaponDefaultInfo" => {
            let info = e.weapon_info(None, call.cell(0));
            call.write_ref(1, info.reload_time);
            call.write_ref(2, info.shoot_time);
            call.write_ref(3, info.clip_size);
            call.write_ref(4, fb(info.accuracy));
            1
        }
        "FCNPC_SetKeys" => {
            npc_mut!().keys = (call.cell(1), call.cell(2), call.cell(3));
            1
        }
        "FCNPC_GetKeys" => {
            let keys = npc!().keys;
            call.write_ref(1, keys.0);
            call.write_ref(2, keys.1);
            call.write_ref(3, keys.2);
            1
        }
        "FCNPC_SetSpecialAction" => {
            npc_mut!().special_action = call.cell(1);
            1
        }
        "FCNPC_GetSpecialAction" => e.npc(id).map_or(0, |n| n.special_action),
        "FCNPC_SetAnimation" => {
            let n = npc_mut!();
            n.animation.id = call.cell(1);
            n.animation.delta = call.float(2);
            n.animation.loop_ = call.cell(3);
            n.animation.lock_x = call.cell(4);
            n.animation.lock_y = call.cell(5);
            n.animation.freeze = call.cell(6);
            n.animation.time = call.cell(7);
            1
        }
        "FCNPC_SetAnimationByName" => {
            let anim_name = call.string(1);
            let n = npc_mut!();
            n.animation.name = anim_name;
            n.animation.delta = call.float(2);
            n.animation.loop_ = call.cell(3);
            n.animation.lock_x = call.cell(4);
            n.animation.lock_y = call.cell(5);
            n.animation.freeze = call.cell(6);
            n.animation.time = call.cell(7);
            1
        }
        "FCNPC_ResetAnimation" | "FCNPC_ClearAnimations" => {
            npc_mut!().animation = Default::default();
            1
        }
        "FCNPC_GetAnimation" => {
            let a = npc!().animation.clone();
            call.write_ref(1, a.id);
            call.write_ref(2, fb(a.delta));
            call.write_ref(3, a.loop_);
            call.write_ref(4, a.lock_x);
            call.write_ref(5, a.lock_y);
            call.write_ref(6, a.freeze);
            call.write_ref(7, a.time);
            1
        }
        "FCNPC_ApplyAnimation" => {
            let lib = call.string(1);
            let anim_name = call.string(2);
            let n = npc_mut!();
            n.animation.lib = lib;
            n.animation.name = anim_name;
            n.animation.delta = call.float(3);
            n.animation.loop_ = call.cell(4);
            n.animation.lock_x = call.cell(5);
            n.animation.lock_y = call.cell(6);
            n.animation.freeze = call.cell(7);
            n.animation.time = call.cell(8);
            1
        }
        "FCNPC_SetFightingStyle" => {
            npc_mut!().fighting_style = call.cell(1);
            1
        }
        "FCNPC_GetFightingStyle" => e.npc(id).map_or(0, |n| n.fighting_style),
        "FCNPC_UseReloading" => {
            npc_mut!().use_reloading = call.cell(1) != 0;
            1
        }
        "FCNPC_IsReloadingUsed" => i32::from(e.npc(id).is_some_and(|n| n.use_reloading)),
        "FCNPC_UseInfiniteAmmo" => {
            npc_mut!().infinite_ammo = call.cell(1) != 0;
            1
        }
        "FCNPC_IsInfiniteAmmoUsed" => i32::from(e.npc(id).is_some_and(|n| n.infinite_ammo)),
        "FCNPC_GoTo" => {
            npc_mut!().move_target = Some(MoveTarget {
                dest: [call.float(1), call.float(2), call.float(3)],
                move_type: call.cell(4),
                speed: call.float(5),
                mode: call.cell(6),
                pathfinding: call.cell(7),
                radius: call.float(8),
                set_angle: call.cell(9) != 0,
                min_distance: call.float(10),
                stop_delay: call.cell(11),
                target_player: None,
                dist_check: 1.5,
            });
            1
        }
        "FCNPC_GoToPlayer" => {
            let player = call.cell(1);
            let dest = host.player_state(player).map_or([0.0; 3], |s| [s.x, s.y, s.z]);
            npc_mut!().move_target = Some(MoveTarget {
                dest,
                move_type: call.cell(2),
                speed: call.float(3),
                mode: call.cell(4),
                pathfinding: call.cell(5),
                radius: call.float(6),
                set_angle: call.cell(7) != 0,
                min_distance: call.float(8),
                stop_delay: call.cell(10),
                target_player: Some(player),
                dist_check: call.float(9),
            });
            1
        }
        "FCNPC_Stop" => {
            let n = npc_mut!();
            n.move_target = None;
            n.move_path = None;
            n.speed = 0.0;
            1
        }
        "FCNPC_IsMoving" => i32::from(
            e.npc(id)
                .is_some_and(|n| n.move_target.is_some() || n.move_path.is_some()),
        ),
        "FCNPC_IsMovingAtPlayer" => i32::from(e.npc(id).is_some_and(|n| {
            n.move_target
                .as_ref()
                .is_some_and(|t| t.target_player == Some(call.cell(1)))
        })),
        "FCNPC_GetDestinationPoint" => {
            let dest = npc!()
                .move_target
                .as_ref()
                .map_or([0.0; 3], |t| t.dest);
            for i in 0..3 {
                call.write_ref(1 + i, fb(dest[i]));
            }
            1
        }
        "FCNPC_AimAt" => {
            npc_mut!().aim = Some(AimTarget {
                pos: [
                    call.float(1) + call.float(7),
                    call.float(2) + call.float(8),
                    call.float(3) + call.float(9),
                ],
                player: None,
                shoot: call.cell(4) != 0,
            });
            1
        }
        "FCNPC_AimAtPlayer" => {
            let player = call.cell(1);
            let pos = host.player_state(player).map_or([0.0; 3], |s| {
                [
                    s.x + call.float(5),
                    s.y + call.float(6),
                    s.z + call.float(7),
                ]
            });
            npc_mut!().aim = Some(AimTarget {
                pos,
                player: Some(player),
                shoot: call.cell(2) != 0,
            });
            1
        }
        "FCNPC_StopAim" => {
            npc_mut!().aim = None;
            1
        }
        "FCNPC_MeleeAttack" => {
            npc_mut!().attacking = true;
            1
        }
        "FCNPC_StopAttack" => {
            let n = npc_mut!();
            n.attacking = false;
            n.aim = None;
            1
        }
        "FCNPC_IsAttacking" => i32::from(e.npc(id).is_some_and(|n| n.attacking)),
        "FCNPC_IsAiming" => i32::from(e.npc(id).is_some_and(|n| n.aim.is_some())),
        "FCNPC_IsAimingAtPlayer" => i32::from(e.npc(id).is_some_and(|n| {
            n.aim.as_ref().is_some_and(|a| a.player == Some(call.cell(1)))
        })),
        "FCNPC_GetAimingPlayer" => e
            .npc(id)
            .and_then(|n| n.aim.as_ref().and_then(|a| a.player))
            .unwrap_or(INVALID_PLAYER_ID),
        "FCNPC_IsShooting" => i32::from(
            e.npc(id)
                .is_some_and(|n| n.aim.as_ref().is_some_and(|a| a.shoot)),
        ),
        "FCNPC_IsReloading" => i32::from(e.npc(id).is_some_and(|n| n.reloading)),
        "FCNPC_TriggerWeaponShot" => {
            let weapon = call.cell(1);
            {
                let n = npc_mut!();
                if !n.infinite_ammo {
                    if n.ammo_in_clip > 0 {
                        n.ammo_in_clip -= 1;
                    } else if n.ammo > 0 {
                        n.ammo -= 1;
                    }
                }
            }
            events.push((
                "FCNPC_OnWeaponShot",
                vec![
                    Arg::Cell(id),
                    Arg::Cell(weapon),
                    Arg::Cell(call.cell(2)),
                    Arg::Cell(call.cell(3)),
                    Arg::Float(call.float(4)),
                    Arg::Float(call.float(5)),
                    Arg::Float(call.float(6)),
                ],
            ));
            1
        }
        "FCNPC_EnterVehicle" | "FCNPC_PutInVehicle" => {
            let n = npc_mut!();
            n.vehicle_id = call.cell(1);
            n.vehicle_seat = call.cell(2);
            n.move_target = None;
            1
        }
        "FCNPC_ExitVehicle" | "FCNPC_RemoveFromVehicle" => {
            let n = npc_mut!();
            n.vehicle_id = INVALID_VEHICLE_ID;
            n.vehicle_seat = 0;
            1
        }
        "FCNPC_GetVehicleID" => e.npc(id).map_or(INVALID_VEHICLE_ID, |n| n.vehicle_id),
        "FCNPC_GetVehicleSeat" => e.npc(id).map_or(0, |n| n.vehicle_seat),
        "FCNPC_UseVehicleSiren" => {
            npc_mut!().vehicle_siren = call.cell(1) != 0;
            1
        }
        "FCNPC_IsVehicleSirenUsed" => i32::from(e.npc(id).is_some_and(|n| n.vehicle_siren)),
        "FCNPC_SetVehicleHealth" => {
            npc_mut!().vehicle_health = call.float(1);
            1
        }
        "FCNPC_GetVehicleHealth" => fb(e.npc(id).map_or(0.0, |n| n.vehicle_health)),
        "FCNPC_SetVehicleHydraThrusters" => {
            npc_mut!().vehicle_hydra = call.cell(1);
            1
        }
        "FCNPC_GetVehicleHydraThrusters" => e.npc(id).map_or(0, |n| n.vehicle_hydra),
        "FCNPC_SetVehicleGearState" => {
            npc_mut!().vehicle_gear = call.cell(1);
            1
        }
        "FCNPC_GetVehicleGearState" => e.npc(id).map_or(0, |n| n.vehicle_gear),
        "FCNPC_SetVehicleTrainSpeed" => {
            npc_mut!().vehicle_train_speed = call.float(1);
            1
        }
        "FCNPC_GetVehicleTrainSpeed" => fb(e.npc(id).map_or(0.0, |n| n.vehicle_train_speed)),
        "FCNPC_SetSurfingOffsets" => {
            npc_mut!().surfing_offsets = [call.float(1), call.float(2), call.float(3)];
            1
        }
        "FCNPC_GiveSurfingOffsets" => {
            let n = npc_mut!();
            for i in 0..3 {
                n.surfing_offsets[i] += call.float(1 + i);
            }
            1
        }
        "FCNPC_GetSurfingOffsets" => {
            let o = npc!().surfing_offsets;
            for i in 0..3 {
                call.write_ref(1 + i, fb(o[i]));
            }
            1
        }
        "FCNPC_SetSurfingVehicle" => {
            npc_mut!().surfing_vehicle = call.cell(1);
            1
        }
        "FCNPC_GetSurfingVehicle" => e.npc(id).map_or(INVALID_VEHICLE_ID, |n| n.surfing_vehicle),
        "FCNPC_SetSurfingObject" => {
            npc_mut!().surfing_object = call.cell(1);
            1
        }
        "FCNPC_GetSurfingObject" => e.npc(id).map_or(INVALID_PLAYER_ID, |n| n.surfing_object),
        "FCNPC_SetSurfingPlayerObject" => {
            npc_mut!().surfing_player_object = call.cell(1);
            1
        }
        "FCNPC_GetSurfingPlayerObject" => {
            e.npc(id).map_or(INVALID_PLAYER_ID, |n| n.surfing_player_object)
        }
        "FCNPC_StopSurfing" => {
            let n = npc_mut!();
            n.surfing_vehicle = INVALID_VEHICLE_ID;
            n.surfing_object = INVALID_PLAYER_ID;
            n.surfing_player_object = INVALID_PLAYER_ID;
            1
        }
        "FCNPC_LoadPlayingPlayback" => load_playback_file(e, &call.string(0)),
        "FCNPC_UnloadPlayingPlayback" => i32::from(e.records.remove(&call.cell(0)).is_some()),
        "FCNPC_StartPlayingPlayback" => {
            let file = call.string(1);
            let mut record_id = call.cell(2);
            if record_id < 0 && !file.is_empty() {
                record_id = load_playback_file(e, &file);
            }
            let Some(recording) = e.records.get(&record_id).cloned() else {
                return 0;
            };
            let now = e.now_ms;
            let n = npc_mut!();
            n.playback = Some(samp_server_world::npc::NpcPlayback::new(recording, now));
            n.playback_record_id = record_id;
            n.playback_auto_unload = call.cell(3) != 0;
            if !file.is_empty() {
                n.playback_path = file;
            }
            1
        }
        "FCNPC_StopPlayingPlayback" => {
            npc_mut!().playback = None;
            1
        }
        "FCNPC_PausePlayingPlayback" => {
            let now = e.now_ms;
            if let Some(pb) = npc_mut!().playback.as_mut() {
                pb.pause(now);
            }
            1
        }
        "FCNPC_ResumePlayingPlayback" => {
            let now = e.now_ms;
            if let Some(pb) = npc_mut!().playback.as_mut() {
                pb.resume(now);
            }
            1
        }
        "FCNPC_SetPlayingPlaybackPath" => {
            npc_mut!().playback_path = call.string(1);
            1
        }
        "FCNPC_GetPlayingPlaybackPath" => {
            let path = npc!().playback_path.clone();
            call.write_string(1, &path);
            1
        }
        "FCNPC_CreateMovePath" => e.create_path(),
        "FCNPC_DestroyMovePath" => i32::from(e.paths.remove(&call.cell(0)).is_some()),
        "FCNPC_IsValidMovePath" => i32::from(e.paths.contains_key(&call.cell(0))),
        "FCNPC_AddPointToMovePath" => match e.paths.get_mut(&call.cell(0)) {
            Some(points) => {
                points.push([call.float(1), call.float(2), call.float(3)]);
                points.len() as i32 - 1
            }
            None => -1,
        },
        "FCNPC_AddPointsToMovePath" => {
            let cells = call.array(1);
            let size = call.cell(2).max(0) as usize;
            match e.paths.get_mut(&call.cell(0)) {
                Some(points) => {
                    for i in 0..size {
                        let base = i * 3;
                        if base + 2 < cells.len() {
                            points.push([
                                f32::from_bits(cells[base] as u32),
                                f32::from_bits(cells[base + 1] as u32),
                                f32::from_bits(cells[base + 2] as u32),
                            ]);
                        }
                    }
                    1
                }
                None => 0,
            }
        }
        "FCNPC_AddPointsToMovePath2" => {
            let xs = call.array(1);
            let ys = call.array(2);
            let zs = call.array(3);
            let size = call.cell(4).max(0) as usize;
            match e.paths.get_mut(&call.cell(0)) {
                Some(points) => {
                    for i in 0..size.min(xs.len()).min(ys.len()).min(zs.len()) {
                        points.push([
                            f32::from_bits(xs[i] as u32),
                            f32::from_bits(ys[i] as u32),
                            f32::from_bits(zs[i] as u32),
                        ]);
                    }
                    1
                }
                None => 0,
            }
        }
        "FCNPC_RemovePointFromMovePath" => match e.paths.get_mut(&call.cell(0)) {
            Some(points) if (0..points.len() as i32).contains(&call.cell(1)) => {
                points.remove(call.cell(1) as usize);
                1
            }
            _ => 0,
        },
        "FCNPC_IsValidMovePathPoint" => i32::from(
            e.paths
                .get(&call.cell(0))
                .is_some_and(|p| (0..p.len() as i32).contains(&call.cell(1))),
        ),
        "FCNPC_GetMovePathPoint" => {
            let point = e
                .paths
                .get(&call.cell(0))
                .and_then(|p| p.get(call.cell(1).max(0) as usize))
                .copied();
            match point {
                Some(p) => {
                    for i in 0..3 {
                        call.write_ref(2 + i, fb(p[i]));
                    }
                    1
                }
                None => 0,
            }
        }
        "FCNPC_GetNumberMovePathPoint" => {
            e.paths.get(&call.cell(0)).map_or(0, |p| p.len() as i32)
        }
        "FCNPC_GoByMovePath" => {
            let path_id = call.cell(1);
            if !e.paths.contains_key(&path_id) {
                return 0;
            }
            npc_mut!().move_path = Some((
                path_id,
                call.cell(2).max(0) as usize,
                MoveTarget {
                    dest: [0.0; 3],
                    move_type: call.cell(3),
                    speed: call.float(4),
                    mode: call.cell(5),
                    pathfinding: call.cell(6),
                    radius: call.float(7),
                    set_angle: call.cell(8) != 0,
                    min_distance: call.float(9),
                    stop_delay: 0,
                    target_player: None,
                    dist_check: 1.5,
                },
            ));
            1
        }
        "FCNPC_SetMoveMode" => {
            npc_mut!().move_mode = call.cell(1);
            1
        }
        "FCNPC_GetMoveMode" => e.npc(id).map_or(-1, |n| n.move_mode),
        "FCNPC_SetMinHeightPosCall" => {
            npc_mut!().min_height_call = call.float(1);
            1
        }
        "FCNPC_GetMinHeightPosCall" => fb(e.npc(id).map_or(0.0, |n| n.min_height_call)),
        _ => 0,
    }
}

/// Cari file .rec: path apa adanya, lalu npcmodes/recordings/
/// (layout server SA-MP), dengan/tanpa ekstensi .rec.
fn load_playback_file(e: &mut Engine, file: &str) -> i32 {
    if file.is_empty() || file.contains("..") {
        return -1;
    }
    let candidates = [
        file.to_string(),
        format!("{file}.rec"),
        format!("npcmodes/recordings/{file}"),
        format!("npcmodes/recordings/{file}.rec"),
        format!("scriptfiles/{file}"),
        format!("scriptfiles/{file}.rec"),
    ];
    for candidate in candidates {
        if let Ok(data) = std::fs::read(&candidate) {
            return e.load_recording_bytes(&data);
        }
    }
    -1
}

#[cfg(feature = "export")]
export_plugin!(FcnpcPlugin);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_179_native_24_forward_17_belum() {
        assert_eq!(NATIVES.len(), 179);
        assert_eq!(FORWARDS.len(), 24);
        assert_eq!(UNSUPPORTED.len(), 17);
        for name in UNSUPPORTED {
            assert!(NATIVES.iter().any(|(n, _)| n == name), "{name}");
        }
        // Nama unik.
        let mut names: Vec<&str> = NATIVES.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 179);
    }
}
