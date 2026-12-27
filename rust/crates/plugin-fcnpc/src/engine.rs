//! Engine FCNPC Rust: state NPC di atas NPC core server
//! (`samp-server-world::npc`: NpcManager slot, parse_recording,
//! NpcPlayback, weapon_damage). Engine murni state + tick; lapisan
//! native di lib.rs menerjemahkan ke/dari Pawn dan forward.

use samp_server_world::npc::{
    parse_recording, weapon_damage, NpcManager, NpcPlayback, NpcSlotSource, RecFrame, Recording,
};
use std::collections::{HashMap, HashSet};

pub const INVALID_PLAYER_ID: i32 = 65535;
pub const INVALID_VEHICLE_ID: i32 = 65535;
pub const MOVE_SPEED_WALK: f32 = 0.1552086;
pub const MOVE_SPEED_RUN: f32 = 0.56444;
pub const MOVE_SPEED_SPRINT: f32 = 0.926784;

/// Event forward untuk lapisan native: (nama, argumen).
#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Cell(i32),
    Float(f32),
}
pub type Event = (&'static str, Vec<Arg>);

fn ev(name: &'static str, args: Vec<Arg>) -> Event {
    (name, args)
}
fn c(v: i32) -> Arg {
    Arg::Cell(v)
}
fn f(v: f32) -> Arg {
    Arg::Float(v)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WeaponInfo {
    pub reload_time: i32,
    pub shoot_time: i32,
    pub clip_size: i32,
    pub accuracy: f32,
}

impl Default for WeaponInfo {
    fn default() -> Self {
        WeaponInfo {
            reload_time: -1,
            shoot_time: -1,
            clip_size: -1,
            accuracy: 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MoveTarget {
    pub dest: [f32; 3],
    pub move_type: i32,
    pub speed: f32,
    pub mode: i32,
    pub pathfinding: i32,
    pub radius: f32,
    pub set_angle: bool,
    pub min_distance: f32,
    pub stop_delay: i32,
    pub target_player: Option<i32>,
    pub dist_check: f32,
}

#[derive(Debug, Clone)]
pub struct AimTarget {
    pub pos: [f32; 3],
    pub player: Option<i32>,
    pub shoot: bool,
}

#[derive(Debug, Clone)]
pub struct Animation {
    pub id: i32,
    pub lib: String,
    pub name: String,
    pub delta: f32,
    pub loop_: i32,
    pub lock_x: i32,
    pub lock_y: i32,
    pub freeze: i32,
    pub time: i32,
}

impl Default for Animation {
    fn default() -> Self {
        Animation {
            id: 0,
            lib: String::new(),
            name: String::new(),
            delta: 4.1,
            loop_: 0,
            lock_x: 1,
            lock_y: 1,
            freeze: 0,
            time: 1,
        }
    }
}

pub struct Npc {
    pub name: String,
    pub spawned: bool,
    pub dead: bool,
    pub skin: i32,
    pub pos: [f32; 3],
    pub spawn_pos: [f32; 3],
    pub angle: f32,
    pub quat: [f32; 4],
    pub velocity: [f32; 3],
    pub speed: f32,
    pub interior: i32,
    pub virtual_world: i32,
    pub health: f32,
    pub armour: f32,
    pub invulnerable: bool,
    pub weapon: i32,
    pub ammo: i32,
    pub ammo_in_clip: i32,
    pub weapon_skill: HashMap<i32, i32>,
    pub weapon_state: i32,
    pub weapon_info: HashMap<i32, WeaponInfo>,
    pub keys: (i32, i32, i32),
    pub special_action: i32,
    pub animation: Animation,
    pub fighting_style: i32,
    pub use_reloading: bool,
    pub infinite_ammo: bool,
    pub reloading: bool,
    pub move_target: Option<MoveTarget>,
    pub aim: Option<AimTarget>,
    pub attacking: bool,
    pub vehicle_id: i32,
    pub vehicle_seat: i32,
    pub vehicle_siren: bool,
    pub vehicle_health: f32,
    pub vehicle_hydra: i32,
    pub vehicle_gear: i32,
    pub vehicle_train_speed: f32,
    pub surfing_offsets: [f32; 3],
    pub surfing_vehicle: i32,
    pub surfing_object: i32,
    pub surfing_player_object: i32,
    pub playback: Option<NpcPlayback>,
    pub playback_path: String,
    pub playback_record_id: i32,
    pub playback_auto_unload: bool,
    pub move_path: Option<(i32, usize, MoveTarget)>,
    pub move_mode: i32,
    pub min_height_call: f32,
}

impl Npc {
    fn new(name: String) -> Self {
        Npc {
            name,
            spawned: false,
            dead: false,
            skin: 0,
            pos: [0.0; 3],
            spawn_pos: [0.0; 3],
            angle: 0.0,
            quat: [1.0, 0.0, 0.0, 0.0],
            velocity: [0.0; 3],
            speed: 0.0,
            interior: 0,
            virtual_world: 0,
            health: 100.0,
            armour: 0.0,
            invulnerable: false,
            weapon: 0,
            ammo: 0,
            ammo_in_clip: 0,
            weapon_skill: HashMap::new(),
            weapon_state: 0,
            weapon_info: HashMap::new(),
            keys: (0, 0, 0),
            special_action: 0,
            animation: Animation::default(),
            fighting_style: 4,
            use_reloading: false,
            infinite_ammo: false,
            reloading: false,
            move_target: None,
            aim: None,
            attacking: false,
            vehicle_id: INVALID_VEHICLE_ID,
            vehicle_seat: 0,
            vehicle_siren: false,
            vehicle_health: 1000.0,
            vehicle_hydra: 0,
            vehicle_gear: 0,
            vehicle_train_speed: 0.0,
            surfing_offsets: [0.0; 3],
            surfing_vehicle: INVALID_VEHICLE_ID,
            surfing_object: INVALID_PLAYER_ID,
            surfing_player_object: INVALID_PLAYER_ID,
            playback: None,
            playback_path: String::new(),
            playback_record_id: -1,
            playback_auto_unload: false,
            move_path: None,
            move_mode: -1,
            min_height_call: 0.0,
        }
    }

    pub fn sync_quat_from_angle(&mut self) {
        let half = (self.angle * 0.5).to_radians();
        self.quat = [half.cos(), 0.0, 0.0, half.sin()];
    }
}

/// Sumber slot untuk NpcManager core: alokasi mundur dari
/// max_players-1 (pola NPC menempati ID tertinggi), hanya slot
/// yang belum dipakai NPC plugin ini. Slot player sungguhan tidak
/// terlihat ABI — lihat batas di lib.rs.
struct SlotSource<'a> {
    max_players: u16,
    used: &'a mut HashSet<u16>,
}

impl NpcSlotSource for SlotSource<'_> {
    fn alloc_npc_slot(&mut self) -> Option<u16> {
        (0..self.max_players)
            .rev()
            .find(|id| !self.used.contains(id))
    }
    fn free_npc_slot(&mut self, id: u16) {
        self.used.remove(&id);
    }
    fn set_npc_flag(&mut self, id: u16, is_npc: bool) {
        if is_npc {
            self.used.insert(id);
        } else {
            self.used.remove(&id);
        }
    }
    fn npc_count(&self) -> u16 {
        self.used.len() as u16
    }
}

pub struct Engine {
    pub npcs: HashMap<i32, Npc>,
    used_slots: HashSet<u16>,
    pub max_players: i32,
    pub update_rate: i32,
    pub tick_rate: i32,
    pub move_modes: HashMap<i32, bool>,
    pub move_pathfinding: HashMap<i32, bool>,
    pub crash_log: bool,
    pub weapon_defaults: HashMap<i32, WeaponInfo>,
    pub paths: HashMap<i32, Vec<[f32; 3]>>,
    next_path: i32,
    pub records: HashMap<i32, Recording>,
    next_record: i32,
    pub now_ms: u64,
    last_update_ms: u64,
}

impl Default for Engine {
    fn default() -> Self {
        Engine {
            npcs: HashMap::new(),
            used_slots: HashSet::new(),
            max_players: 1000,
            update_rate: 50,
            tick_rate: 50,
            move_modes: HashMap::new(),
            move_pathfinding: HashMap::new(),
            crash_log: false,
            weapon_defaults: HashMap::new(),
            paths: HashMap::new(),
            next_path: 0,
            records: HashMap::new(),
            next_record: 0,
            now_ms: 0,
            last_update_ms: 0,
        }
    }
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&mut self, name: &str) -> (i32, Vec<Event>) {
        if name.is_empty() || name.len() > 24 {
            return (INVALID_PLAYER_ID, Vec::new());
        }
        let max = self.max_players.clamp(1, 1000) as u16;
        let manager = NpcManager::new(max);
        let mut source = SlotSource {
            max_players: max,
            used: &mut self.used_slots,
        };
        match manager.claim_slot(&mut source) {
            Some(id) => {
                let id = i32::from(id);
                self.npcs.insert(id, Npc::new(name.to_string()));
                (id, vec![ev("FCNPC_OnCreate", vec![c(id)])])
            }
            None => (INVALID_PLAYER_ID, Vec::new()),
        }
    }

    pub fn destroy(&mut self, id: i32) -> Vec<Event> {
        if self.npcs.remove(&id).is_some() {
            if (0..=u16::MAX as i32).contains(&id) {
                self.used_slots.remove(&(id as u16));
            }
            vec![ev("FCNPC_OnDestroy", vec![c(id)])]
        } else {
            Vec::new()
        }
    }

    pub fn npc(&self, id: i32) -> Option<&Npc> {
        self.npcs.get(&id)
    }
    pub fn npc_mut(&mut self, id: i32) -> Option<&mut Npc> {
        self.npcs.get_mut(&id)
    }
    pub fn is_valid(&self, id: i32) -> bool {
        self.npcs.contains_key(&id)
    }
    pub fn valid_ids(&self) -> Vec<i32> {
        let mut ids: Vec<i32> = self.npcs.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub fn spawn(&mut self, id: i32, skin: i32, pos: [f32; 3]) -> Vec<Event> {
        let Some(npc) = self.npcs.get_mut(&id) else {
            return Vec::new();
        };
        npc.skin = skin;
        npc.pos = pos;
        npc.spawn_pos = pos;
        npc.spawned = true;
        npc.dead = false;
        npc.health = 100.0;
        vec![ev("FCNPC_OnSpawn", vec![c(id)])]
    }

    pub fn respawn(&mut self, id: i32) -> Vec<Event> {
        let Some(npc) = self.npcs.get_mut(&id) else {
            return Vec::new();
        };
        npc.pos = npc.spawn_pos;
        npc.spawned = true;
        npc.dead = false;
        npc.health = 100.0;
        npc.move_target = None;
        vec![
            ev("FCNPC_OnRespawn", vec![c(id)]),
            ev("FCNPC_OnSpawn", vec![c(id)]),
        ]
    }

    pub fn kill(&mut self, id: i32, killer: i32, reason: i32) -> Vec<Event> {
        let Some(npc) = self.npcs.get_mut(&id) else {
            return Vec::new();
        };
        if npc.dead {
            return Vec::new();
        }
        npc.dead = true;
        npc.health = 0.0;
        npc.move_target = None;
        npc.aim = None;
        npc.attacking = false;
        vec![ev("FCNPC_OnDeath", vec![c(id), c(killer), c(reason)])]
    }

    /// Damage senjata core (weapon_damage tabel GTA) ke NPC,
    /// armour menyerap dulu; invulnerable menolak.
    pub fn apply_weapon_damage(
        &mut self,
        id: i32,
        issuer: i32,
        weapon: i32,
        bodypart: i32,
    ) -> Vec<Event> {
        let amount = weapon_damage(weapon.clamp(0, 255) as u8);
        let Some(npc) = self.npcs.get_mut(&id) else {
            return Vec::new();
        };
        if npc.invulnerable || npc.dead || amount <= 0.0 {
            return Vec::new();
        }
        let absorbed = npc.armour.min(amount);
        npc.armour -= absorbed;
        npc.health -= amount - absorbed;
        let mut events = vec![ev(
            "FCNPC_OnTakeDamage",
            vec![c(id), c(issuer), f(amount), c(weapon), c(bodypart)],
        )];
        if npc.health <= 0.0 {
            events.extend(self.kill(id, issuer, weapon));
        }
        events
    }

    pub fn weapon_info(&self, npc_id: Option<i32>, weapon: i32) -> WeaponInfo {
        if let Some(id) = npc_id {
            if let Some(info) = self.npcs.get(&id).and_then(|n| n.weapon_info.get(&weapon)) {
                return *info;
            }
        }
        self.weapon_defaults
            .get(&weapon)
            .copied()
            .unwrap_or_default()
    }

    pub fn create_path(&mut self) -> i32 {
        self.next_path += 1;
        let id = self.next_path;
        self.paths.insert(id, Vec::new());
        id
    }

    /// Muat rekaman .rec (parser core npc.rs) dari byte.
    pub fn load_recording_bytes(&mut self, data: &[u8]) -> i32 {
        match parse_recording(data) {
            Some(rec) => {
                self.next_record += 1;
                let id = self.next_record;
                self.records.insert(id, rec);
                id
            }
            None => -1,
        }
    }

    fn move_speed(target: &MoveTarget) -> f32 {
        if target.speed > 0.0 {
            target.speed
        } else {
            match target.move_type {
                0 => MOVE_SPEED_WALK,
                2 => MOVE_SPEED_SPRINT,
                3 => MOVE_SPEED_RUN * 4.0,
                _ => MOVE_SPEED_RUN,
            }
        }
    }

    /// Satu tick engine. `player_pos` menyelesaikan posisi player
    /// sungguhan (host player_state) untuk GoToPlayer/AimAtPlayer.
    pub fn tick(
        &mut self,
        dt_ms: u32,
        player_pos: &dyn Fn(i32) -> Option<[f32; 3]>,
    ) -> Vec<Event> {
        self.now_ms = self.now_ms.saturating_add(u64::from(dt_ms));
        let now = self.now_ms;
        let mut events = Vec::new();
        let ids = self.valid_ids();
        for id in ids {
            // Playback .rec core.
            let mut playback_done = false;
            let mut auto_unload = None;
            if let Some(npc) = self.npcs.get_mut(&id) {
                if let Some(mut pb) = npc.playback.take() {
                    if let Some(frame) = pb.advance(now) {
                        match frame {
                            RecFrame::OnFoot(fr) => {
                                npc.pos = fr.position;
                                npc.angle = fr.angle;
                                npc.sync_quat_from_angle();
                                npc.health = f32::from(fr.health);
                                npc.armour = f32::from(fr.armour);
                                npc.velocity = fr.velocity;
                            }
                            RecFrame::Vehicle(vs) => {
                                npc.pos = vs.position;
                                npc.velocity = vs.velocity;
                                npc.vehicle_health = vs.health;
                            }
                        }
                    }
                    if pb.is_finished() {
                        playback_done = true;
                        if npc.playback_auto_unload {
                            auto_unload = Some(npc.playback_record_id);
                        }
                    } else {
                        npc.playback = Some(pb);
                    }
                }
            }
            if playback_done {
                events.push(ev("FCNPC_OnFinishPlayback", vec![c(id)]));
                if let Some(record_id) = auto_unload {
                    self.records.remove(&record_id);
                }
            }

            // Gerak menuju target / titik movepath.
            let target = self.npcs.get(&id).and_then(|n| {
                n.move_target.clone().or_else(|| {
                    n.move_path.as_ref().and_then(|(path_id, point, params)| {
                        self.paths
                            .get(path_id)
                            .and_then(|pts| pts.get(*point))
                            .map(|dest| {
                                let mut t = params.clone();
                                t.dest = *dest;
                                t
                            })
                    })
                })
            });
            if let Some(mut target) = target {
                if let Some(player) = target.target_player {
                    if let Some(pos) = player_pos(player) {
                        target.dest = pos;
                    }
                }
                let npc = self.npcs.get_mut(&id).expect("npc ada");
                if npc.spawned && !npc.dead {
                    let dx = target.dest[0] - npc.pos[0];
                    let dy = target.dest[1] - npc.pos[1];
                    let dz = target.dest[2] - npc.pos[2];
                    let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                    let arrive = target.radius.max(target.min_distance).max(0.1);
                    // Kecepatan .inc per 100 ms (walk 0.155 ~1,55 m/s).
                    let step = Self::move_speed(&target) * (dt_ms as f32) / 100.0;
                    npc.speed = Self::move_speed(&target);
                    if target.set_angle && dist > 0.01 {
                        npc.angle = (-dx).atan2(dy).to_degrees();
                        if npc.angle < 0.0 {
                            npc.angle += 360.0;
                        }
                        npc.sync_quat_from_angle();
                    }
                    if dist <= arrive.max(step) {
                        npc.pos = target.dest;
                        npc.speed = 0.0;
                        npc.velocity = [0.0; 3];
                        if npc.move_path.is_some() && npc.move_target.is_none() {
                            let (path_id, point, _) = npc.move_path.clone().unwrap();
                            let total = self.paths.get(&path_id).map_or(0, |p| p.len());
                            events.push(ev(
                                "FCNPC_OnFinishMovePathPoint",
                                vec![c(id), c(path_id), c(point as i32)],
                            ));
                            if point + 1 >= total {
                                npc.move_path = None;
                                events.push(ev(
                                    "FCNPC_OnFinishMovePath",
                                    vec![c(id), c(path_id)],
                                ));
                                events.push(ev("FCNPC_OnReachDestination", vec![c(id)]));
                            } else if let Some((_, next, _)) = npc.move_path.as_mut() {
                                *next = point + 1;
                            }
                        } else {
                            npc.move_target = None;
                            events.push(ev("FCNPC_OnReachDestination", vec![c(id)]));
                        }
                    } else if dist > 0.0 {
                        let s = step / dist;
                        npc.pos[0] += dx * s;
                        npc.pos[1] += dy * s;
                        npc.pos[2] += dz * s;
                        npc.velocity = [
                            dx / dist * Self::move_speed(&target),
                            dy / dist * Self::move_speed(&target),
                            dz / dist * Self::move_speed(&target),
                        ];
                    }
                }
            }

            // Aim mengikuti player.
            if let Some(npc) = self.npcs.get_mut(&id) {
                if let Some(aim) = npc.aim.as_mut() {
                    if let Some(player) = aim.player {
                        if let Some(pos) = player_pos(player) {
                            aim.pos = pos;
                        }
                    }
                    let dx = aim.pos[0] - npc.pos[0];
                    let dy = aim.pos[1] - npc.pos[1];
                    if dx != 0.0 || dy != 0.0 {
                        npc.angle = (-dx).atan2(dy).to_degrees();
                        if npc.angle < 0.0 {
                            npc.angle += 360.0;
                        }
                        npc.sync_quat_from_angle();
                    }
                }
            }
        }

        // FCNPC_OnUpdate sesuai update_rate.
        if self.update_rate > 0
            && now.saturating_sub(self.last_update_ms) >= self.update_rate as u64
        {
            self.last_update_ms = now;
            for id in self.valid_ids() {
                if self.npcs.get(&id).is_some_and(|n| n.spawned) {
                    events.push(ev("FCNPC_OnUpdate", vec![c(id)]));
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_spawn_goto_reach() {
        let mut e = Engine::new();
        e.max_players = 100;
        let (id, events) = e.create("FirstNPC");
        assert_eq!(id, 99, "slot NPC tertinggi");
        assert_eq!(events[0].0, "FCNPC_OnCreate");
        e.spawn(id, 0, [0.0, 0.0, 0.0]);
        e.npc_mut(id).unwrap().move_target = Some(MoveTarget {
            dest: [10.0, 0.0, 0.0],
            move_type: 1,
            speed: -1.0,
            mode: -1,
            pathfinding: -1,
            radius: 0.0,
            set_angle: true,
            min_distance: 0.0,
            stop_delay: 250,
            target_player: None,
            dist_check: 1.5,
        });
        let mut reached = false;
        for _ in 0..100 {
            let events = e.tick(100, &|_| None);
            if events.iter().any(|(n, _)| *n == "FCNPC_OnReachDestination") {
                reached = true;
                break;
            }
        }
        assert!(reached);
        assert_eq!(e.npc(id).unwrap().pos, [10.0, 0.0, 0.0]);
        assert!(!e.destroy(id).is_empty());
        assert!(!e.is_valid(id));
    }

    #[test]
    fn damage_invulnerable_dan_kill() {
        let mut e = Engine::new();
        let (id, _) = e.create("Target");
        e.spawn(id, 0, [0.0; 3]);
        e.npc_mut(id).unwrap().armour = 50.0;
        let events = e.apply_weapon_damage(id, 1, 24, 3);
        assert_eq!(events[0].0, "FCNPC_OnTakeDamage");
        assert_eq!(e.npc(id).unwrap().health, 80.0);
        e.npc_mut(id).unwrap().invulnerable = true;
        assert!(e.apply_weapon_damage(id, 1, 34, 3).is_empty());
        e.npc_mut(id).unwrap().invulnerable = false;
        let events = e.apply_weapon_damage(id, 1, 34, 3);
        assert!(events.iter().any(|(n, _)| *n == "FCNPC_OnDeath"));
        assert!(e.npc(id).unwrap().dead);
    }

    #[test]
    fn movepath_dan_playback_rec() {
        let mut e = Engine::new();
        let (id, _) = e.create("Walker");
        e.spawn(id, 0, [0.0; 3]);
        let path = e.create_path();
        e.paths.get_mut(&path).unwrap().push([1.0, 0.0, 0.0]);
        e.paths.get_mut(&path).unwrap().push([2.0, 0.0, 0.0]);
        e.npc_mut(id).unwrap().move_path = Some((
            path,
            0,
            MoveTarget {
                dest: [0.0; 3],
                move_type: 2,
                speed: -1.0,
                mode: -1,
                pathfinding: -1,
                radius: 0.0,
                set_angle: true,
                min_distance: 0.0,
                stop_delay: 0,
                target_player: None,
                dist_check: 1.5,
            },
        ));
        let mut finished = false;
        for _ in 0..50 {
            let events = e.tick(100, &|_| None);
            if events.iter().any(|(n, _)| *n == "FCNPC_OnFinishMovePath") {
                finished = true;
                break;
            }
        }
        assert!(finished);
        // .rec onfoot buatan: header + 1 frame 52B.
        let mut data = Vec::new();
        data.extend_from_slice(&1000u32.to_le_bytes());
        data.extend_from_slice(&2i32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        let mut body = vec![0u8; 52];
        body[6..10].copy_from_slice(&5.0f32.to_le_bytes());
        body[22] = 90;
        data.extend_from_slice(&body);
        let record = e.load_recording_bytes(&data);
        assert!(record > 0);
        assert_eq!(e.load_recording_bytes(&[0u8; 4]), -1);
    }
}
