//! Reliability layer RakNet fork SA-MP — framing wire Fase 4d §4a
//! (TERAMATI capture samptest↔server asli) + kontrak ban `0x8080c60`
//! (`re/phase4/worker2-crypto-pending.md` §3).
//!
//! Format datagram fork (bukan stock RakNet):
//! ```text
//! datagram: [isACK 1 bit]                      (tanpa nomor urut datagram)
//! ACK:      WriteCompressed<u16>(count)
//!           per range: [1 bit min==max][min u16][max u16 bila beda]
//! paket internal:
//!           [messageNumber u16][reliability 4 bit]
//!           [orderingChannel 5 bit + orderingIndex u16]  (rel 7/9/10)
//!           [isSplit 1 bit]
//!           [splitId u16 + WriteCompressed<u32>(splitIndex)
//!            + WriteCompressed<u32>(splitCount)]         (bila split)
//!           [WriteCompressed<u16>(dataBitLength)]
//!           [padding ke batas byte][data]
//! ```
//! Reliability: 6=UNRELIABLE, 7=UNRELIABLE_SEQUENCED, 8=RELIABLE,
//! 9=RELIABLE_ORDERED, 10=RELIABLE_SEQUENCED. Paket reliable
//! (8/9/10) di-ACK per messageNumber; UNREL tidak di-ACK (TERAMATI:
//! ACK `[(2,2),(4,4)]` melewati mn3 UNREL).
//!
//! Kontrak `0x8080c60` (return): Drop = 1+flag0 (len<2); NoPacket =
//! 0 tanpa paket internal (dekripsi/parse gagal, hole ordering,
//! split belum lengkap, duplikat reliable); AckOnly = datagram ACK
//! valid (ekstensi Rust: caller tidak enqueue `{0x26}` untuk ACK
//! murni); Ban = 1+flag1 (ban 60000 ms di caller).
//!
//! Lima pemicu ban (semua menuju `LAB_08081819`):
//! 1. `messageholelimit (1)`: lebar ACK-range > messageholelimit.
//! 2. `ackslimit`: ACK/detik > ackslimit (jendela 1 detik).
//! 3. `messageslimit`: pesan/detik > messageslimit.
//! 4. `messageholelimit (2)`: messageNumber reliable melompat >
//!    messageholelimit dari tertinggi yang pernah diterima.
//! 5. Ordering-hole: hole ordering-channel (rel9) > messageholelimit.
//!
//! Default limit (global binary): messageholelimit 3000,
//! ackslimit 3000, messageslimit 500.
//!
//! Sisi kirim: counter messageNumber per paket internal, ordering
//! index per channel (rel 7/9/10), split >MTU, antrean resend.
//!
//! **Cap split/resend — TERAMATI Fase 6 (Worker B)** (decompile
//! `w6-svr037-807e090/807d5d5/807da89/807f840/807dd10/807dd60.c`):
//! - Terima: paket split dari client **dibuang** di parser
//!   (`0x807e090`: bit split=1 → log "[warning] dropping a split
//!   packet from client" lalu buang; sisa datagram tak diproses).
//!   Reassembly fork tak pernah terpicu dari jalur ini — cap
//!   fragmen/byte/timeout reassembly tidak ada karena tidak ada
//!   reassembly. Data per paket internal dibatasi ≤575 byte
//!   (`cmp 0x23f; jbe`) dan >0.
//! - Kirim: split bila `dataBytes > mtu − headerBytes − 28`
//!   (enkripsi mati) / `− 36` (enkripsi nyala); payload fragmen =
//!   budget itu; jumlah fragmen `ceil(dataBytes/budget)` tanpa
//!   cap eksplisit (`0x807d8e0`/`0x807d5c0`).
//! - Resend: interval = retransmit timeout `max(30 ms, 3×RTT)`
//!   (`0x807dd10`); RTT dari pong 0x09 lewat `SetTimeoutTime`
//!   (`0x807dd60`: RTT>timeoutTime(10000)→500, min 30, ≥2×lag);
//!   awal RTT=1000 → interval 3000 ms. **Tanpa cap jumlah
//!   resend**: kirim ulang sampai ACK; koneksi mati lewat
//!   timeoutTime 10000 ms tanpa terima (`0x807ff90`).

use crate::tea::TeaState;
use samp_server_protocol::BitStream;
use std::collections::{BTreeMap, BTreeSet};

/// Durasi ban pemicu reliability: 60000 ms (TERAMATI).
pub const RELIABILITY_BAN_MS: u64 = 60_000;
/// Jumlah ordering channel (5 bit).
pub const ORDERING_CHANNELS: usize = 32;
/// Reliability UNRELIABLE (fork).
pub const REL_UNRELIABLE: u8 = 6;
/// Reliability UNRELIABLE_SEQUENCED (fork).
pub const REL_UNRELIABLE_SEQUENCED: u8 = 7;
/// Reliability RELIABLE (fork).
pub const REL_RELIABLE: u8 = 8;
/// Reliability RELIABLE_ORDERED (fork).
pub const REL_RELIABLE_ORDERED: u8 = 9;
/// Reliability RELIABLE_SEQUENCED (fork).
pub const REL_RELIABLE_SEQUENCED: u8 = 10;
/// RTT awal sebelum pong pertama (Reset memanggil
/// `SetTimeoutTime(1000)`, TERAMATI Fase 6).
pub const INITIAL_RTT_MS: u32 = 1000;
/// RTT minimum sesudah clamp `SetTimeoutTime` (`0x807dd60`).
pub const MIN_RTT_MS: u32 = 30;
/// Pengganti RTT bila sampel > timeoutTime (`0x807dd60`).
pub const RTT_OVER_TIMEOUT_MS: u32 = 500;
/// timeoutTime koneksi (ctor rel+0x2d3 = 10000 ms).
pub const CONNECTION_TIMEOUT_MS: u32 = 10_000;
/// Maks byte data satu paket internal masuk (`0x807e090`:
/// `(dataBitLength+7)>>3 ≤ 0x23f`).
pub const MAX_PACKET_DATA_BYTES: usize = 575;
/// Overhead budget split kirim, enkripsi mati (`0x807d8e0`:
/// `mtu − headerBytes − 0x1c`).
pub const SPLIT_OVERHEAD_ENC_OFF: u32 = 28;
/// Overhead budget split kirim, enkripsi nyala (`− 0x24`).
pub const SPLIT_OVERHEAD_ENC_ON: u32 = 36;
/// Jendela dedupe messageNumber reliable yang dipertahankan.
const RELIABLE_WINDOW: i32 = 4096;
/// Maks range per datagram ACK kiriman.
const MAX_RANGES_PER_ACK: usize = 128;

/// Limit reliability dari config (global binary `0x8197dc0/dc4/dc8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliabilityLimits {
    /// `messageholelimit` (default 3000).
    pub message_hole_limit: u32,
    /// `ackslimit` (default 3000).
    pub acks_limit: u32,
    /// `messageslimit` (default 500).
    pub messages_limit: u32,
}

impl Default for ReliabilityLimits {
    fn default() -> Self {
        Self {
            message_hole_limit: 3000,
            acks_limit: 3000,
            messages_limit: 500,
        }
    }
}

/// Pemicu ban reliability (5 situs menuju `LAB_08081819`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanTrigger {
    /// (1) Lebar ACK-range > messageholelimit.
    MessageHoleAckRange,
    /// (2) ACK/detik > ackslimit.
    AcksLimit,
    /// (3) Pesan/detik > messageslimit.
    MessagesLimit,
    /// (4) Lompatan messageNumber > messageholelimit.
    MessageHoleSeq,
    /// (5) Hole ordering-channel > messageholelimit.
    OrderingHole,
}

impl BanTrigger {
    /// Baris log peringatan (string binary memuat nama limit;
    /// teks persis per situs INFERENSI dari nama limit).
    pub fn log_line(&self, ip: &str) -> String {
        let what = match self {
            BanTrigger::MessageHoleAckRange | BanTrigger::MessageHoleSeq => {
                "messageholelimit exceeded"
            }
            BanTrigger::AcksLimit => "ackslimit exceeded",
            BanTrigger::MessagesLimit => "messageslimit exceeded",
            BanTrigger::OrderingHole => {
                "Too many out-of-order messages (messageholelimit)"
            }
        };
        format!("Warning: {what} from {ip}. Banning for 60000 ms.")
    }
}

/// Hasil proses satu datagram (kontrak return `0x8080c60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessResult {
    /// Return 1 + flag0: drop diam-diam.
    Drop,
    /// Return 0 tanpa paket internal siap dispatch (dekripsi/parse
    /// gagal, hole ordering, split belum lengkap, duplikat).
    NoPacket,
    /// Datagram ACK valid terproses (resend dibersihkan); tidak ada
    /// paket game dan caller tidak enqueue `{0x26}`.
    AckOnly,
    /// Paket internal siap dispatch (berurutan per ordering channel),
    /// masing-masing sebagai `(bytes, bit_length)`.
    Packets(Vec<(Vec<u8>, u32)>),
    /// Return 1 + flag1: ban 60000 ms.
    Ban(BanTrigger),
}

/// Penghitung jendela 1 detik (window-start + berjalan + jendela
/// lalu — 3 counter TERAMATI per limit).
#[derive(Debug, Clone, Copy, Default)]
struct WindowCounter {
    window_start_ms: u64,
    count: u32,
    last_window_count: u32,
    started: bool,
}

impl WindowCounter {
    /// Catat satu kejadian; kembalikan hitungan efektif
    /// (berjalan + jendela lalu, aproksimasi geser RakNet).
    fn record(&mut self, now_ms: u64) -> u32 {
        if !self.started {
            self.started = true;
            self.window_start_ms = now_ms;
        }
        if now_ms.wrapping_sub(self.window_start_ms) >= 1000 {
            self.last_window_count = self.count;
            self.count = 0;
            self.window_start_ms = now_ms;
        }
        self.count += 1;
        self.count + self.last_window_count
    }
}

/// `IsOlderOrderedPacket` (16-bit wraparound, `0x807ceb0`):
/// `seq` lebih tua dari `expected` dalam jendela setengah range.
pub fn is_older_ordered(seq: u16, expected: u16) -> bool {
    if seq < expected {
        expected - seq < 32768
    } else {
        seq - expected > 32768
    }
}

/// Jarak wraparound bertanda `seq - expected` dalam [-32768, 32767].
fn seq_distance(seq: u16, expected: u16) -> i32 {
    let d = i32::from(seq) - i32::from(expected);
    if d > 32767 {
        d - 65536
    } else if d < -32768 {
        d + 65536
    } else {
        d
    }
}

/// Apakah reliability ini reliable (di-ACK + di-resend)?
fn is_reliable(reliability: u8) -> bool {
    matches!(
        reliability,
        REL_RELIABLE | REL_RELIABLE_ORDERED | REL_RELIABLE_SEQUENCED
    )
}

/// Ukuran header paket internal dalam byte — cermin
/// `GetHeaderSize` fork (`0x807cfd0`, TERAMATI Fase 6): bit =
/// 53 (reliability 4 + messageNumber 16 + bit split 1 +
/// dataBitLength 16 + 16 cadangan fork) + 21 bila ber-ordering
/// (channel 5 + index 16) + 80 bila split (id 16 + index 32 +
/// count 32), dibulatkan ke byte.
fn header_bytes(reliability: u8, split: bool) -> u32 {
    let mut bits = 53u32;
    if has_ordering(reliability) {
        bits += 21;
    }
    if split {
        bits += 80;
    }
    bits.div_ceil(8)
}

/// Apakah reliability ini membawa ordering channel/index?
fn has_ordering(reliability: u8) -> bool {
    matches!(
        reliability,
        REL_UNRELIABLE_SEQUENCED | REL_RELIABLE_ORDERED | REL_RELIABLE_SEQUENCED
    )
}

/// Info split satu paket internal.
#[derive(Debug, Clone, Copy)]
struct SplitInfo {
    id: u16,
    index: u32,
    count: u32,
}

/// Satu paket internal hasil parse datagram.
#[derive(Debug, Clone)]
struct InternalPacket {
    message_number: u16,
    reliability: u8,
    ordering_channel: u8,
    ordering_index: u16,
    data: Vec<u8>,
    bit_length: u32,
}

/// Entri antrean resend satu paket reliable terkirim.
#[derive(Debug, Clone)]
struct ResendEntry {
    datagram: Vec<u8>,
    last_sent_ms: u64,
    retries: u32,
    reliability: u8,
    ordering_channel: u8,
    ordering_index: u16,
}

/// State reliability satu peer (`rel` di `rs+0xd`).
#[derive(Debug, Clone)]
pub struct ReliabilityState {
    limits: ReliabilityLimits,
    ack_counter: WindowCounter,
    message_counter: WindowCounter,
    /// Ordering index berikutnya per channel (`rel+0x24b+ch*2`).
    waiting_ordered: [u16; ORDERING_CHANNELS],
    /// Paket ordered yang menunggu hole terisi, per channel.
    ordered_buffer: [Vec<(u16, Vec<u8>, u32)>; ORDERING_CHANNELS],
    /// Ordering index sequenced terakhir terkirim per channel.
    sequenced_last: [Option<u16>; ORDERING_CHANNELS],
    /// messageNumber reliable yang sudah diterima (dedupe).
    received_reliable: BTreeSet<u16>,
    /// messageNumber reliable tertinggi yang pernah diterima.
    highest_reliable: Option<u16>,
    /// messageNumber reliable menunggu ACK terkirim.
    pending_ack: BTreeSet<u16>,
    /// Estimasi RTT ms untuk retransmit timeout (`rel+0x2cd`;
    /// awal [`INITIAL_RTT_MS`], diperbarui pong 0x09).
    rtt_ms: u32,
    /// Lag simulasi ms (`rel+0x6ea`, setter `0x807d270`).
    /// Server SA-MP tidak pernah menyetelnya (tidak ada native/
    /// config) — tetap 0; field dipertahankan agar clamp
    /// `SetTimeoutTime` setia.
    simulated_lag_ms: i32,
    /// Variansi lag simulasi (`rel+0x6ee`): di binary, kiriman
    /// ditunda `lag` + `rand % variance` µs bila salah satu
    /// nonzero (`0x807ff90`). Antrean tunda tidak dimodelkan
    /// karena tidak terjangkau di server SA-MP (lag selalu 0).
    simulated_lag_variance: i32,
    /// Counter messageNumber kiriman berikutnya.
    next_message_number: u16,
    /// Counter ordering index kiriman per channel.
    next_ordering_index: [u16; ORDERING_CHANNELS],
    /// Counter splitId kiriman berikutnya.
    next_split_id: u16,
    /// Antrean resend per messageNumber.
    resend: BTreeMap<u16, ResendEntry>,
    /// Statistik dekripsi gagal (`rel+0x3af` count).
    pub decrypt_failures: u32,
}

impl Default for ReliabilityState {
    fn default() -> Self {
        Self::new(ReliabilityLimits::default())
    }
}

impl ReliabilityState {
    /// State baru dengan limit config.
    pub fn new(limits: ReliabilityLimits) -> Self {
        Self {
            limits,
            ack_counter: WindowCounter::default(),
            message_counter: WindowCounter::default(),
            waiting_ordered: [0; ORDERING_CHANNELS],
            ordered_buffer: std::array::from_fn(|_| Vec::new()),
            sequenced_last: [None; ORDERING_CHANNELS],
            received_reliable: BTreeSet::new(),
            highest_reliable: None,
            pending_ack: BTreeSet::new(),
            rtt_ms: INITIAL_RTT_MS,
            simulated_lag_ms: 0,
            simulated_lag_variance: 0,
            next_message_number: 0,
            next_ordering_index: [0; ORDERING_CHANNELS],
            next_split_id: 0,
            resend: BTreeMap::new(),
            decrypt_failures: 0,
        }
    }

    /// Batas bawah RTT dari lag simulasi: `2×(lag+variance)`
    /// (aritmetika i32 binary `0x807dd60`: `(6ee+6ea)*2`
    /// dibandingkan unsigned terhadap RTT).
    fn lag_floor_ms(&self) -> u32 {
        self.simulated_lag_variance
            .wrapping_add(self.simulated_lag_ms)
            .wrapping_mul(2) as u32
    }

    /// Perbarui estimasi RTT dari sampel pong 0x09 — clamp
    /// `SetTimeoutTime` (`0x807dd60`, TERAMATI Fase 6+7):
    /// sampel > timeoutTime → 500, minimum 30, lalu tidak
    /// pernah di bawah `2×(lag+variance)` (clamp lag-variance).
    pub fn set_rtt_ms(&mut self, rtt_ms: u32) {
        let clamped = if rtt_ms > CONNECTION_TIMEOUT_MS {
            RTT_OVER_TIMEOUT_MS
        } else {
            rtt_ms.max(MIN_RTT_MS)
        };
        self.rtt_ms = clamped.max(self.lag_floor_ms());
    }

    /// Setter lag simulasi (`0x807d270`, TERAMATI Fase 7):
    /// simpan lag+variance; bila RTT kini di bawah
    /// `2×(lag+variance)`, RTT dinaikkan ke batas itu (binary
    /// tidak menghitung ulang retransmit di setter — di sini
    /// interval dihitung dari RTT saat dipakai, setara untuk
    /// semua jalur yang terjangkau server SA-MP).
    pub fn set_simulated_lag(&mut self, lag_ms: i32, variance: i32) {
        self.simulated_lag_ms = lag_ms;
        self.simulated_lag_variance = variance;
        let floor = self.lag_floor_ms();
        if self.rtt_ms < floor {
            self.rtt_ms = floor;
        }
    }

    /// Lag simulasi aktif `(lag_ms, variance)`.
    pub fn simulated_lag(&self) -> (i32, i32) {
        (self.simulated_lag_ms, self.simulated_lag_variance)
    }

    /// Interval resend aktif: `max(30, 3×RTT)` ms (`0x807dd10`).
    pub fn retransmit_timeout_ms(&self) -> u64 {
        u64::from((self.rtt_ms * 3).max(MIN_RTT_MS))
    }

    /// Limit aktif.
    pub fn limits(&self) -> ReliabilityLimits {
        self.limits
    }

    /// Ganti limit (config dimuat ulang).
    pub fn set_limits(&mut self, limits: ReliabilityLimits) {
        self.limits = limits;
    }

    /// Jumlah hole (paket ter-buffer) satu channel — inspeksi test.
    pub fn ordering_holes(&self, channel: usize) -> usize {
        self.ordered_buffer[channel].len()
    }

    /// Jumlah paket reliable menunggu ACK dari peer.
    pub fn resend_queue_len(&self) -> usize {
        self.resend.len()
    }

    /// Jumlah messageNumber menunggu ACK terkirim ke peer.
    pub fn pending_ack_len(&self) -> usize {
        self.pending_ack.len()
    }

    // -----------------------------------------------------------------
    // Sisi terima
    // -----------------------------------------------------------------

    /// Proses satu datagram dari peer dikenal (kontrak `0x8080c60`).
    ///
    /// `data` = payload ter-de-obfuskasi. Bila TEA nyala, dekripsi
    /// dulu (gagal → `NoPacket`). Datagram wajib framing fork §4a;
    /// kegagalan struktural → `NoPacket` (return 0 binary).
    pub fn process_datagram(
        &mut self,
        data: &[u8],
        now_ms: u64,
        tea: &TeaState,
    ) -> ProcessResult {
        // Return 1+flag0: len<2.
        if data.len() < 2 {
            return ProcessResult::Drop;
        }
        // Dekripsi TEA bila enkripsi on (8092860); gagal → return 0.
        let decrypted;
        let payload: &[u8] = if tea.is_encryption_on() {
            match tea.decrypt(data) {
                Some(pt) => {
                    decrypted = pt;
                    &decrypted
                }
                None => {
                    self.decrypt_failures += 1;
                    return ProcessResult::NoPacket;
                }
            }
        } else {
            data
        };
        if payload.len() < 2 {
            return ProcessResult::Drop;
        }
        match parse_datagram(payload) {
            Some(ParsedDatagram::Ack(ranges)) => self.process_ack(&ranges, now_ms),
            Some(ParsedDatagram::AckParseFailed) => ProcessResult::NoPacket,
            Some(ParsedDatagram::Packets(packets)) => {
                self.process_packets(packets, now_ms)
            }
            None => ProcessResult::NoPacket,
        }
    }

    fn process_ack(&mut self, ranges: &[(u16, u16)], now_ms: u64) -> ProcessResult {
        let mut removed: Vec<ResendEntry> = Vec::new();
        for (start, end) in ranges {
            let width = seq_distance(*end, *start);
            if width < 0 {
                return ProcessResult::NoPacket;
            }
            // Pemicu 1: lebar range > messageholelimit.
            if width as u32 > self.limits.message_hole_limit {
                return ProcessResult::Ban(BanTrigger::MessageHoleAckRange);
            }
            // Pemicu 2: ACK/detik > ackslimit (per messageNumber
            // terkonfirmasi).
            let mut effective = 0;
            for _ in 0..=(width as u32) {
                effective = self.ack_counter.record(now_ms);
            }
            if effective > self.limits.acks_limit {
                return ProcessResult::Ban(BanTrigger::AcksLimit);
            }
            // Bersihkan antrean resend untuk range ini.
            let mut mn = *start;
            loop {
                if let Some(entry) = self.resend.remove(&mn) {
                    removed.push(entry);
                }
                if mn == *end {
                    break;
                }
                mn = mn.wrapping_add(1);
            }
        }
        // Reliable-sequenced: ACK satu paket membuang sequenced
        // lebih tua di channel yang sama (stock RakNet
        // RemovePacketFromResendListAndDeleteOlderReliableSequenced).
        for entry in &removed {
            if entry.reliability == REL_RELIABLE_SEQUENCED {
                let ch = entry.ordering_channel;
                let oidx = entry.ordering_index;
                self.resend.retain(|_, e| {
                    !(e.reliability == REL_RELIABLE_SEQUENCED
                        && e.ordering_channel == ch
                        && e.ordering_index != oidx
                        && is_older_ordered(e.ordering_index, oidx))
                });
            }
        }
        ProcessResult::AckOnly
    }

    fn process_packets(
        &mut self,
        packets: Vec<InternalPacket>,
        now_ms: u64,
    ) -> ProcessResult {
        let mut delivered: Vec<(Vec<u8>, u32)> = Vec::new();
        for packet in packets {
            // Pemicu 3: messageslimit (per paket internal).
            if self.message_counter.record(now_ms) > self.limits.messages_limit {
                return ProcessResult::Ban(BanTrigger::MessagesLimit);
            }
            match self.deliver(packet, now_ms) {
                Ok(mut out) => delivered.append(&mut out),
                Err(trigger) => return ProcessResult::Ban(trigger),
            }
        }
        if delivered.is_empty() {
            ProcessResult::NoPacket
        } else {
            ProcessResult::Packets(delivered)
        }
    }

    /// Dedupe + ordering satu paket internal.
    fn deliver(
        &mut self,
        packet: InternalPacket,
        _now_ms: u64,
    ) -> Result<Vec<(Vec<u8>, u32)>, BanTrigger> {
        if is_reliable(packet.reliability) {
            let mn = packet.message_number;
            // Pemicu 4: lompatan messageNumber terlalu jauh.
            if let Some(highest) = self.highest_reliable {
                if seq_distance(mn, highest) > self.limits.message_hole_limit as i32 {
                    return Err(BanTrigger::MessageHoleSeq);
                }
            }
            self.pending_ack.insert(mn);
            if !self.received_reliable.insert(mn) {
                // Duplikat reliable: ACK tetap dikirim, data dibuang.
                return Ok(Vec::new());
            }
            if self
                .highest_reliable
                .is_none_or(|h| seq_distance(mn, h) > 0)
            {
                self.highest_reliable = Some(mn);
                let highest = mn;
                self.received_reliable
                    .retain(|m| seq_distance(*m, highest) >= -RELIABLE_WINDOW);
            }
        }
        // Paket split tidak pernah sampai sini: parser membuangnya
        // (fork `0x807e090`, TERAMATI Fase 6).
        let ready = packet;
        let ch = ready.ordering_channel as usize;
        match ready.reliability {
            REL_RELIABLE_ORDERED => self.deliver_ordered(ch, ready),
            REL_UNRELIABLE_SEQUENCED | REL_RELIABLE_SEQUENCED => {
                if let Some(last) = self.sequenced_last[ch] {
                    if ready.ordering_index == last
                        || is_older_ordered(ready.ordering_index, last)
                    {
                        return Ok(Vec::new()); // sequenced basi
                    }
                }
                self.sequenced_last[ch] = Some(ready.ordering_index);
                Ok(vec![(ready.data, ready.bit_length)])
            }
            _ => Ok(vec![(ready.data, ready.bit_length)]),
        }
    }

    fn deliver_ordered(
        &mut self,
        ch: usize,
        packet: InternalPacket,
    ) -> Result<Vec<(Vec<u8>, u32)>, BanTrigger> {
        let expected = self.waiting_ordered[ch];
        if packet.ordering_index == expected {
            self.waiting_ordered[ch] = expected.wrapping_add(1);
            let mut out = vec![(packet.data, packet.bit_length)];
            loop {
                let next = self.waiting_ordered[ch];
                let pos = self.ordered_buffer[ch]
                    .iter()
                    .position(|(idx, _, _)| *idx == next);
                match pos {
                    Some(p) => {
                        let (_, data, bits) = self.ordered_buffer[ch].remove(p);
                        out.push((data, bits));
                        self.waiting_ordered[ch] = next.wrapping_add(1);
                    }
                    None => break,
                }
            }
            Ok(out)
        } else if is_older_ordered(packet.ordering_index, expected) {
            Ok(Vec::new()) // duplikat/lebih tua
        } else {
            // Hole: buffer; pemicu 5 bila hole > messageholelimit.
            let holes = seq_distance(packet.ordering_index, expected).unsigned_abs();
            if self.ordered_buffer[ch]
                .iter()
                .any(|(idx, _, _)| *idx == packet.ordering_index)
            {
                return Ok(Vec::new());
            }
            self.ordered_buffer[ch].push((packet.ordering_index, packet.data, packet.bit_length));
            let buffered = self.ordered_buffer[ch].len() as u32;
            if holes > self.limits.message_hole_limit
                || buffered > self.limits.message_hole_limit
            {
                return Err(BanTrigger::OrderingHole);
            }
            Ok(Vec::new())
        }
    }

    // -----------------------------------------------------------------
    // Sisi kirim
    // -----------------------------------------------------------------

    /// Antrekan satu paket internal untuk dikirim: tetapkan
    /// messageNumber (+ ordering index bila ber-ordering), split
    /// bila data melebihi budget fork, simpan salinan resend
    /// untuk reliability reliable. Kembalikan datagram siap kirim
    /// (plaintext; enkripsi TEA adalah urusan caller per datagram).
    ///
    /// Budget split fork (`0x807d8e0`/`0x807d5c0`, TERAMATI
    /// Fase 6): split bila `dataBytes > mtu − headerBytes −
    /// overhead`, overhead 28 (enkripsi mati) / 36 (nyala);
    /// payload fragmen = budget dengan header split.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_outgoing(
        &mut self,
        data: &[u8],
        bit_length: u32,
        reliability: u8,
        ordering_channel: u8,
        now_ms: u64,
        mtu: u16,
        encryption_on: bool,
    ) -> Vec<Vec<u8>> {
        let rel = if (REL_UNRELIABLE..=REL_RELIABLE_SEQUENCED).contains(&reliability) {
            reliability
        } else {
            REL_RELIABLE
        };
        let ch = ordering_channel & 31;
        let bit_length = bit_length.min((data.len() as u32) * 8);
        let oidx = if has_ordering(rel) {
            let v = self.next_ordering_index[ch as usize];
            self.next_ordering_index[ch as usize] = v.wrapping_add(1);
            v
        } else {
            0
        };
        let overhead = if encryption_on {
            SPLIT_OVERHEAD_ENC_ON
        } else {
            SPLIT_OVERHEAD_ENC_OFF
        };
        let data_bytes = bit_length.div_ceil(8);
        let budget_single = u32::from(mtu)
            .saturating_sub(overhead)
            .saturating_sub(header_bytes(rel, false));
        let frag_budget = u32::from(mtu)
            .saturating_sub(overhead)
            .saturating_sub(header_bytes(rel, true));
        let mut max_frag_bits = if data_bytes <= budget_single {
            bit_length.max(8)
        } else {
            (frag_budget * 8).clamp(8, 65_535)
        };
        loop {
            let frag_count = if bit_length == 0 {
                1
            } else {
                bit_length.div_ceil(max_frag_bits)
            };
            let mut datagrams = Vec::new();
            let mut fits = true;
            if frag_count == 1 {
                let mn = self.next_message_number;
                let dg = encode_internal_datagram(mn, rel, ch, oidx, None, data, bit_length);
                if dg.len() <= usize::from(mtu) || bit_length == 0 {
                    self.register_outgoing(mn, rel, ch, oidx, &dg, now_ms);
                    datagrams.push(dg);
                } else {
                    fits = false;
                }
            } else {
                let sid = self.next_split_id;
                let mut src = BitStream::from_bytes_bits(data, bit_length, true);
                let mut pending: Vec<(u16, Vec<u8>)> = Vec::new();
                let mut remaining = bit_length;
                for idx in 0..frag_count {
                    let take = remaining.min(max_frag_bits);
                    let frag = src.read_bits_vec(take).unwrap_or_default();
                    remaining -= take;
                    let mn = self
                        .next_message_number
                        .wrapping_add(idx as u16);
                    let dg = encode_internal_datagram(
                        mn,
                        rel,
                        ch,
                        oidx,
                        Some(SplitInfo {
                            id: sid,
                            index: idx,
                            count: frag_count,
                        }),
                        &frag,
                        take,
                    );
                    if dg.len() > usize::from(mtu) {
                        fits = false;
                        break;
                    }
                    pending.push((mn, dg));
                }
                if fits {
                    self.next_split_id = self.next_split_id.wrapping_add(1);
                    for (mn, dg) in pending {
                        self.register_outgoing(mn, rel, ch, oidx, &dg, now_ms);
                        datagrams.push(dg);
                    }
                }
            }
            if fits {
                return datagrams;
            }
            if max_frag_bits <= 8 {
                // MTU terlalu kecil untuk header; kirim apa adanya
                // (caller clamp MTU 512-576, jalur ini tak tercapai).
                let mn = self.next_message_number;
                let dg = encode_internal_datagram(mn, rel, ch, oidx, None, data, bit_length);
                self.register_outgoing(mn, rel, ch, oidx, &dg, now_ms);
                return vec![dg];
            }
            max_frag_bits = max_frag_bits.saturating_sub(8);
        }
    }

    fn register_outgoing(
        &mut self,
        mn: u16,
        reliability: u8,
        ordering_channel: u8,
        ordering_index: u16,
        datagram: &[u8],
        now_ms: u64,
    ) {
        self.next_message_number = mn.wrapping_add(1);
        if is_reliable(reliability) {
            self.resend.insert(
                mn,
                ResendEntry {
                    datagram: datagram.to_vec(),
                    last_sent_ms: now_ms,
                    retries: 0,
                    reliability,
                    ordering_channel,
                    ordering_index,
                },
            );
        }
    }

    /// Ambil datagram ACK untuk semua messageNumber reliable yang
    /// diterima sejak panggilan terakhir (range digabung).
    pub fn take_ack_datagrams(&mut self) -> Vec<Vec<u8>> {
        if self.pending_ack.is_empty() {
            return Vec::new();
        }
        let mns: Vec<u16> = self.pending_ack.iter().copied().collect();
        self.pending_ack.clear();
        let mut ranges: Vec<(u16, u16)> = Vec::new();
        let mut start = mns[0];
        let mut prev = mns[0];
        for &mn in &mns[1..] {
            if mn == prev.wrapping_add(1) {
                prev = mn;
            } else {
                ranges.push((start, prev));
                start = mn;
                prev = mn;
            }
        }
        ranges.push((start, prev));
        ranges
            .chunks(MAX_RANGES_PER_ACK)
            .map(build_ack_datagram)
            .collect()
    }

    /// Datagram resend yang jatuh tempo pada `now_ms`: interval
    /// [`Self::retransmit_timeout_ms`] (`max(30, 3×RTT)` ms),
    /// **tanpa cap jumlah resend** — fork mengirim ulang sampai
    /// ACK; koneksi mati lewat timeoutTime (TERAMATI Fase 6).
    pub fn poll_resends(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let timeout = self.retransmit_timeout_ms();
        let due: Vec<u16> = self
            .resend
            .iter()
            .filter(|(_, e)| now_ms.wrapping_sub(e.last_sent_ms) >= timeout)
            .map(|(mn, _)| *mn)
            .collect();
        let mut out = Vec::new();
        for mn in due {
            let Some(entry) = self.resend.get_mut(&mn) else {
                continue;
            };
            entry.retries += 1;
            entry.last_sent_ms = now_ms;
            out.push(entry.datagram.clone());
        }
        out
    }
}

enum ParsedDatagram {
    Ack(Vec<(u16, u16)>),
    AckParseFailed,
    Packets(Vec<InternalPacket>),
}

/// Parse datagram fork §4a. `None` = kegagalan struktural.
fn parse_datagram(data: &[u8]) -> Option<ParsedDatagram> {
    let mut bs = BitStream::from_bytes(data, true);
    let is_ack = bs.read_bool()?;
    if is_ack {
        let count = bs.read_compressed_u16()?;
        let mut ranges = Vec::new();
        for _ in 0..count {
            let eq = bs.read_bool()?;
            let start = bs.read_u16()?;
            let end = if eq { start } else { bs.read_u16()? };
            if seq_distance(end, start) < 0 {
                return Some(ParsedDatagram::AckParseFailed);
            }
            ranges.push((start, end));
        }
        if bs.remaining_bits() >= 8 {
            return None;
        }
        return Some(ParsedDatagram::Ack(ranges));
    }
    let mut packets = Vec::new();
    while bs.remaining_bits() >= 23 {
        let message_number = bs.read_u16()?;
        let reliability = bs.read_bits_u32(4, true)? as u8;
        if message_number == 0 && reliability == 0 {
            break; // padding nol akhir datagram
        }
        if !(REL_UNRELIABLE..=REL_RELIABLE_SEQUENCED).contains(&reliability) {
            return None;
        }
        let (ordering_channel, ordering_index) = if has_ordering(reliability) {
            (
                bs.read_bits_u32(5, true)? as u8,
                bs.read_u16()?,
            )
        } else {
            (0, 0)
        };
        // Fork membuang paket split dari client di parser
        // (`0x807e090`: bit split=1 → warning + buang, sisa
        // datagram tak diproses) — TERAMATI Fase 6.
        if bs.read_bool()? {
            break;
        }
        let bit_length = u32::from(bs.read_compressed_u16()?);
        // Cap data per paket internal fork: 1..=575 byte
        // (`0x807e090`); di luar itu paket + sisa datagram dibuang.
        let data_bytes = bit_length.div_ceil(8);
        if data_bytes == 0 || data_bytes as usize > MAX_PACKET_DATA_BYTES {
            break;
        }
        if !bs.align_read_to_byte() {
            return None;
        }
        let data = bs.read_bits_vec(bit_length)?;
        if !bs.align_read_to_byte() {
            return None;
        }
        packets.push(InternalPacket {
            message_number,
            reliability,
            ordering_channel,
            ordering_index,
            data,
            bit_length,
        });
    }
    if packets.is_empty() {
        return None;
    }
    Some(ParsedDatagram::Packets(packets))
}

/// Encode satu datagram berisi satu paket internal (fork §4a).
fn encode_internal_datagram(
    message_number: u16,
    reliability: u8,
    ordering_channel: u8,
    ordering_index: u16,
    split: Option<SplitInfo>,
    data: &[u8],
    bit_length: u32,
) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_bool(false); // bukan ACK
    bs.write_u16(message_number);
    bs.write_bits_u32(u32::from(reliability), 4, true);
    if has_ordering(reliability) {
        bs.write_bits_u32(u32::from(ordering_channel & 31), 5, true);
        bs.write_u16(ordering_index);
    }
    match split {
        Some(s) => {
            bs.write_bool(true);
            bs.write_u16(s.id);
            bs.write_compressed_u32(s.index);
            bs.write_compressed_u32(s.count);
        }
        None => bs.write_bool(false),
    }
    bs.write_compressed_u16(bit_length as u16);
    bs.align_write_to_byte();
    bs.write_bits(data, bit_length, false);
    bs.as_bytes().to_vec()
}

/// Bangun datagram fork berisi satu paket internal (test/helper).
pub fn build_datagram(
    message_number: u16,
    reliability: u8,
    ordering_channel: u8,
    ordering_index: u16,
    data: &[u8],
) -> Vec<u8> {
    encode_internal_datagram(
        message_number,
        reliability,
        ordering_channel,
        ordering_index,
        None,
        data,
        (data.len() as u32) * 8,
    )
}

/// Bangun datagram ACK fork: ranges `(start, end)` inklusif.
pub fn build_ack_datagram(ranges: &[(u16, u16)]) -> Vec<u8> {
    let mut bs = BitStream::new();
    bs.write_bool(true);
    bs.write_compressed_u16(ranges.len() as u16);
    for (start, end) in ranges {
        bs.write_bool(start == end);
        bs.write_u16(*start);
        if start != end {
            bs.write_u16(*end);
        }
    }
    bs.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SimpleRng;

    fn state() -> ReliabilityState {
        ReliabilityState::default()
    }

    fn no_tea() -> TeaState {
        TeaState::new()
    }

    #[test]
    fn defaults_match_binary_globals() {
        let limits = ReliabilityLimits::default();
        assert_eq!(limits.message_hole_limit, 3000);
        assert_eq!(limits.acks_limit, 3000);
        assert_eq!(limits.messages_limit, 500);
        assert_eq!(RELIABILITY_BAN_MS, 60_000);
    }

    #[test]
    fn len_under_2_drops() {
        let mut st = state();
        assert_eq!(st.process_datagram(&[0x19], 0, &no_tea()), ProcessResult::Drop);
        assert_eq!(st.process_datagram(&[], 0, &no_tea()), ProcessResult::Drop);
    }

    #[test]
    fn framed_datagram_delivers_and_acks() {
        let mut st = state();
        let dg = build_datagram(0, REL_RELIABLE_ORDERED, 2, 0, &[0x0b]);
        assert_eq!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Packets(vec![(vec![0x0b], 8)])
        );
        // ACK range [(0,0)] tersedia.
        let acks = st.take_ack_datagrams();
        assert_eq!(acks.len(), 1);
        let mut peer = state();
        peer.queue_outgoing(&[0x0b], 8, REL_RELIABLE, 0, 0, 576, false);
        assert_eq!(peer.resend_queue_len(), 1);
        assert_eq!(peer.process_datagram(&acks[0], 0, &no_tea()), ProcessResult::AckOnly);
        assert_eq!(peer.resend_queue_len(), 0);
    }

    #[test]
    fn ack_ranges_skip_unreliable() {
        // mn0 REL, mn1 UNREL, mn2 REL -> ACK [(0,0),(2,2)] (TERAMATI 4d).
        let mut st = state();
        for (mn, rel) in [(0u16, REL_RELIABLE), (1, REL_UNRELIABLE), (2, REL_RELIABLE)] {
            let dg = build_datagram(mn, rel, 0, 0, &[0x17]);
            assert!(matches!(
                st.process_datagram(&dg, 0, &no_tea()),
                ProcessResult::Packets(_)
            ));
        }
        let acks = st.take_ack_datagrams();
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0], build_ack_datagram(&[(0, 0), (2, 2)]));
        assert!(st.take_ack_datagrams().is_empty());
    }

    #[test]
    fn duplicate_reliable_deduped_but_acked_again() {
        let mut st = state();
        let dg = build_datagram(0, REL_RELIABLE, 0, 0, &[0x0b]);
        assert!(matches!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Packets(_)
        ));
        assert_eq!(st.take_ack_datagrams().len(), 1);
        // Duplikat mn sama: tidak di-deliver ulang, ACK lagi.
        assert_eq!(st.process_datagram(&dg, 0, &no_tea()), ProcessResult::NoPacket);
        assert_eq!(st.take_ack_datagrams().len(), 1);
    }

    #[test]
    fn ordered_delivery_buffers_hole_then_drains() {
        let mut st = state();
        let dg1 = build_datagram(1, REL_RELIABLE_ORDERED, 2, 1, &[0xAA]);
        assert_eq!(st.process_datagram(&dg1, 0, &no_tea()), ProcessResult::NoPacket);
        assert_eq!(st.ordering_holes(2), 1);
        let dg0 = build_datagram(0, REL_RELIABLE_ORDERED, 2, 0, &[0xBB]);
        assert_eq!(
            st.process_datagram(&dg0, 0, &no_tea()),
            ProcessResult::Packets(vec![(vec![0xBB], 8), (vec![0xAA], 8)])
        );
        assert_eq!(st.ordering_holes(2), 0);
        // Duplikat ordering index 0 (mn baru) -> dibuang.
        let dup = build_datagram(2, REL_RELIABLE_ORDERED, 2, 0, &[0xCC]);
        assert_eq!(st.process_datagram(&dup, 0, &no_tea()), ProcessResult::NoPacket);
    }

    #[test]
    fn sequenced_stale_dropped() {
        let mut st = state();
        let dg1 = build_datagram(0, REL_UNRELIABLE_SEQUENCED, 1, 5, &[0x01]);
        assert!(matches!(
            st.process_datagram(&dg1, 0, &no_tea()),
            ProcessResult::Packets(_)
        ));
        // oidx 3 < 5 basi -> dibuang; oidx 5 sama -> dibuang.
        let dg_old = build_datagram(1, REL_UNRELIABLE_SEQUENCED, 1, 3, &[0x02]);
        assert_eq!(st.process_datagram(&dg_old, 0, &no_tea()), ProcessResult::NoPacket);
        let dg_same = build_datagram(2, REL_UNRELIABLE_SEQUENCED, 1, 5, &[0x03]);
        assert_eq!(st.process_datagram(&dg_same, 0, &no_tea()), ProcessResult::NoPacket);
        let dg_new = build_datagram(3, REL_UNRELIABLE_SEQUENCED, 1, 6, &[0x04]);
        assert_eq!(
            st.process_datagram(&dg_new, 0, &no_tea()),
            ProcessResult::Packets(vec![(vec![0x04], 8)])
        );
        // UNREL tidak di-ACK.
        assert!(st.take_ack_datagrams().is_empty());
    }

    #[test]
    fn ban_trigger_1_ack_range_too_wide() {
        let mut st = state();
        let dg = build_ack_datagram(&[(0, 3001)]);
        assert_eq!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Ban(BanTrigger::MessageHoleAckRange)
        );
        let mut st2 = state();
        let dg2 = build_ack_datagram(&[(10, 20)]);
        assert_eq!(st2.process_datagram(&dg2, 0, &no_tea()), ProcessResult::AckOnly);
    }

    #[test]
    fn ban_trigger_2_ackslimit() {
        let mut st = ReliabilityState::new(ReliabilityLimits {
            message_hole_limit: 3000,
            acks_limit: 10,
            messages_limit: 500,
        });
        let dg = build_ack_datagram(&[(0, 10)]);
        assert_eq!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Ban(BanTrigger::AcksLimit)
        );
    }

    #[test]
    fn ban_trigger_3_messageslimit() {
        let mut st = ReliabilityState::new(ReliabilityLimits {
            message_hole_limit: 3000,
            acks_limit: 3000,
            messages_limit: 3,
        });
        for i in 0..3u16 {
            let dg = build_datagram(i, REL_RELIABLE, 0, 0, &[0x0b]);
            assert!(matches!(
                st.process_datagram(&dg, 0, &no_tea()),
                ProcessResult::Packets(_)
            ));
        }
        let dg = build_datagram(3, REL_RELIABLE, 0, 0, &[0x0b]);
        assert_eq!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Ban(BanTrigger::MessagesLimit)
        );
        // Hitungan efektif = jendela berjalan + jendela lalu:
        // t=2000 masih 1+4=5 > 3; sesudah dua rotasi t=3000 -> 2.
        let dg2 = build_datagram(4, REL_RELIABLE, 0, 0, &[0x0b]);
        assert_eq!(
            st.process_datagram(&dg2, 2000, &no_tea()),
            ProcessResult::Ban(BanTrigger::MessagesLimit)
        );
        let dg3 = build_datagram(5, REL_RELIABLE, 0, 0, &[0x0b]);
        assert!(matches!(
            st.process_datagram(&dg3, 3000, &no_tea()),
            ProcessResult::Packets(_)
        ));
    }

    #[test]
    fn ban_trigger_4_message_number_jump() {
        let mut st = state();
        let dg0 = build_datagram(0, REL_RELIABLE, 0, 0, &[0x0b]);
        assert!(matches!(
            st.process_datagram(&dg0, 0, &no_tea()),
            ProcessResult::Packets(_)
        ));
        let dg1 = build_datagram(3002, REL_RELIABLE, 0, 0, &[0x0b]);
        assert_eq!(
            st.process_datagram(&dg1, 0, &no_tea()),
            ProcessResult::Ban(BanTrigger::MessageHoleSeq)
        );
    }

    #[test]
    fn ban_trigger_5_ordering_hole() {
        let mut st = ReliabilityState::new(ReliabilityLimits {
            message_hole_limit: 5,
            acks_limit: 3000,
            messages_limit: 500,
        });
        let dg = build_datagram(0, REL_RELIABLE_ORDERED, 2, 6, &[0xAA]);
        assert_eq!(
            st.process_datagram(&dg, 0, &no_tea()),
            ProcessResult::Ban(BanTrigger::OrderingHole)
        );
    }

    #[test]
    fn ack_parse_failure_returns_no_packet() {
        let mut st = state();
        let dg = build_ack_datagram(&[(20, 10)]);
        assert_eq!(st.process_datagram(&dg, 0, &no_tea()), ProcessResult::NoPacket);
    }

    #[test]
    fn split_send_budget_and_receiver_drops_split() {
        // Budget fork (Fase 6): RELIABLE_ORDERED header split =
        // ceil((53+21+80)/8) = 20 B; payload fragmen = 576−28−20
        // = 528 B → 2000 B = 4 fragmen. Receiver server membuang
        // paket split (fork 0x807e090) — reassembly hanya di
        // client asli.
        let data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let mut sender = state();
        let dgs = sender.queue_outgoing(
            &data,
            (data.len() as u32) * 8,
            REL_RELIABLE_ORDERED,
            2,
            0,
            576,
            false,
        );
        assert_eq!(dgs.len(), 4, "ceil(2000/528) fragmen");
        assert!(dgs.iter().all(|d| d.len() <= 576));
        // Enkripsi nyala: overhead 36 → budget 520 → tetap 4.
        let mut sender_enc = state();
        let dgs_enc = sender_enc.queue_outgoing(
            &data,
            (data.len() as u32) * 8,
            REL_RELIABLE_ORDERED,
            2,
            0,
            576,
            true,
        );
        assert_eq!(dgs_enc.len(), 4);
        // Di bawah budget single (576−28−10=538 B): tak split.
        let small = vec![0x11u8; 538];
        let mut sender2 = state();
        let dgs2 = sender2.queue_outgoing(&small, 538 * 8, REL_RELIABLE_ORDERED, 2, 0, 576, false);
        assert_eq!(dgs2.len(), 1);
        let over = vec![0x11u8; 539];
        let mut sender3 = state();
        let dgs3 = sender3.queue_outgoing(&over, 539 * 8, REL_RELIABLE_ORDERED, 2, 0, 576, false);
        assert_eq!(dgs3.len(), 2);
        // Receiver: semua fragmen split dibuang (NoPacket).
        let mut receiver = state();
        for dg in &dgs {
            assert_eq!(
                receiver.process_datagram(dg, 0, &no_tea()),
                ProcessResult::NoPacket
            );
        }
        // Paket non-split sesudahnya tetap diproses.
        let ok = build_datagram(0, REL_RELIABLE, 0, 0, &[0x0b]);
        assert!(matches!(
            receiver.process_datagram(&ok, 0, &no_tea()),
            ProcessResult::Packets(_)
        ));
    }

    #[test]
    fn split_small_mtu_fragments_fit() {
        // MTU 64, RELIABLE: header split 17 B → budget 19 B →
        // 200 B = 11 fragmen, semua ≤64 B.
        let data = vec![0x5Au8; 200];
        let mut sender = state();
        let dgs = sender.queue_outgoing(&data, 1600, REL_RELIABLE, 0, 0, 64, false);
        assert_eq!(dgs.len(), 11);
        assert!(dgs.iter().all(|d| d.len() <= 64));
    }

    #[test]
    fn packet_data_over_575_bytes_dropped() {
        // Cap fork 0x807e090: data >575 B dibuang di parser.
        let mut st = state();
        let big = vec![0x22u8; MAX_PACKET_DATA_BYTES + 1];
        let dg = build_datagram(0, REL_RELIABLE, 0, 0, &big);
        assert_eq!(st.process_datagram(&dg, 0, &no_tea()), ProcessResult::NoPacket);
        let edge = vec![0x22u8; MAX_PACKET_DATA_BYTES];
        let dg2 = build_datagram(1, REL_RELIABLE, 0, 0, &edge);
        assert!(matches!(
            st.process_datagram(&dg2, 0, &no_tea()),
            ProcessResult::Packets(_)
        ));
    }

    #[test]
    fn resend_rtt_timeout_ack_and_unbounded_retries() {
        let mut sender = state();
        // Awal: RTT 1000 → interval 3000 ms.
        assert_eq!(sender.retransmit_timeout_ms(), 3000);
        let dgs = sender.queue_outgoing(&[0x0b], 8, REL_RELIABLE, 0, 1000, 576, false);
        assert_eq!(dgs.len(), 1);
        assert_eq!(sender.resend_queue_len(), 1);
        assert!(sender.poll_resends(1000 + 2999).is_empty());
        let resent = sender.poll_resends(1000 + 3000);
        assert_eq!(resent, dgs);
        // RTT 100 → interval 300 ms.
        sender.set_rtt_ms(100);
        assert_eq!(sender.retransmit_timeout_ms(), 300);
        assert!(sender.poll_resends(4000 + 299).is_empty());
        assert_eq!(sender.poll_resends(4000 + 300).len(), 1);
        // Clamp SetTimeoutTime: >10000 → 500 (interval 1500);
        // <30 → 30 (interval 90).
        sender.set_rtt_ms(20_000);
        assert_eq!(sender.retransmit_timeout_ms(), 1500);
        sender.set_rtt_ms(5);
        assert_eq!(sender.retransmit_timeout_ms(), 90);
        // ACK membersihkan antrean.
        let ack = build_ack_datagram(&[(0, 0)]);
        assert_eq!(
            sender.process_datagram(&ack, 5000, &no_tea()),
            ProcessResult::AckOnly
        );
        assert_eq!(sender.resend_queue_len(), 0);
        // Tanpa ACK: resend tanpa cap (fork; mati lewat
        // timeoutTime koneksi, bukan jumlah retry).
        let mut sender2 = state();
        sender2.set_rtt_ms(30);
        sender2.queue_outgoing(&[0x0b], 8, REL_RELIABLE, 0, 0, 576, false);
        let mut total = 0;
        for i in 1..=50u64 {
            total += sender2.poll_resends(i * 90).len();
        }
        assert_eq!(total, 50);
        assert_eq!(sender2.resend_queue_len(), 1);
    }

    /// Clamp lag-variance `SetTimeoutTime` (`0x807dd60`) +
    /// setter lag (`0x807d270`), TERAMATI Fase 7 W7-5b:
    /// RTT tidak pernah di bawah `2×(lag+variance)`.
    #[test]
    fn rtt_clamped_by_simulated_lag_variance() {
        let mut st = state();
        // Default lag/variance 0: clamp tidak berpengaruh.
        assert_eq!(st.simulated_lag(), (0, 0));
        st.set_rtt_ms(100);
        assert_eq!(st.retransmit_timeout_ms(), 300);
        // Setter lag menaikkan RTT seketika: 2×(80+20)=200 > 100.
        st.set_simulated_lag(80, 20);
        assert_eq!(st.simulated_lag(), (80, 20));
        assert_eq!(st.retransmit_timeout_ms(), 600);
        // Sampel pong kecil sesudahnya tetap ter-clamp ke 200.
        st.set_rtt_ms(50);
        assert_eq!(st.retransmit_timeout_ms(), 600);
        // Sampel besar menang atas clamp lag.
        st.set_rtt_ms(1000);
        assert_eq!(st.retransmit_timeout_ms(), 3000);
        // Clamp >timeoutTime→500 lalu lag: 2×(80+20)=200 < 500.
        st.set_rtt_ms(20_000);
        assert_eq!(st.retransmit_timeout_ms(), 1500);
        // Lag besar: setter menaikkan RTT melewati 500.
        st.set_simulated_lag(400, 100);
        assert_eq!(st.retransmit_timeout_ms(), 3000);
        // Lag diturunkan: RTT tidak ikut turun (binary hanya
        // menaikkan); sampel berikutnya menentukan.
        st.set_simulated_lag(0, 0);
        assert_eq!(st.retransmit_timeout_ms(), 3000);
        st.set_rtt_ms(40);
        assert_eq!(st.retransmit_timeout_ms(), 120);
    }

    #[test]
    fn outgoing_ordering_indices_per_channel() {
        let mut sender = state();
        let mut receiver = state();
        // Dua paket ch2 oidx 0,1 dan satu ch5 oidx 0: receiver
        // ordered mengharapkan oidx mulai 0 per channel.
        let d1 = sender.queue_outgoing(&[0x01], 8, REL_RELIABLE_ORDERED, 2, 0, 576, false);
        let d2 = sender.queue_outgoing(&[0x02], 8, REL_RELIABLE_ORDERED, 2, 0, 576, false);
        let d3 = sender.queue_outgoing(&[0x03], 8, REL_RELIABLE_ORDERED, 5, 0, 576, false);
        for dg in [&d1[0], &d2[0], &d3[0]] {
            assert!(matches!(
                receiver.process_datagram(dg, 0, &no_tea()),
                ProcessResult::Packets(_)
            ));
        }
    }

    #[test]
    fn tea_encrypted_datagram_decrypts_and_corrupt_fails() {
        let mut st = state();
        let key = [7u8; 16];
        let mut tea = TeaState::new();
        tea.set_encryption_on(Some(&key));
        let mut rng = SimpleRng::new(3);
        let dg = build_datagram(0, REL_RELIABLE_ORDERED, 2, 0, &[0x0b]);
        let ct = tea.encrypt(&dg, &mut rng);
        assert_eq!(
            st.process_datagram(&ct, 0, &tea),
            ProcessResult::Packets(vec![(vec![0x0b], 8)])
        );
        let mut bad = ct.clone();
        bad[0] ^= 0xff;
        assert_eq!(st.process_datagram(&bad, 0, &tea), ProcessResult::NoPacket);
        assert_eq!(st.decrypt_failures, 1);
    }

    #[test]
    fn rpc_wire_payload_survives_framing() {
        // Envelope RPC (BUG-N3): data paket internal = [0x14]...
        let payload = vec![0xABu8; 81];
        let wire = samp_server_protocol::rpc::encode_rpc_wire(25, &payload);
        let dg = build_datagram(0, REL_RELIABLE, 0, 0, &wire);
        let mut st = state();
        let ProcessResult::Packets(packets) = st.process_datagram(&dg, 0, &no_tea()) else {
            panic!("framing RPC gagal");
        };
        let (id, back, bits) =
            samp_server_protocol::rpc::decode_rpc_wire(&packets[0].0, packets[0].1)
                .unwrap();
        assert_eq!(id, 25);
        assert_eq!(back, payload);
        assert_eq!(bits, 648);
    }

    #[test]
    fn is_older_ordered_wraparound() {
        assert!(is_older_ordered(5, 10));
        assert!(!is_older_ordered(10, 5));
        assert!(!is_older_ordered(10, 10));
        assert!(is_older_ordered(65530, 5));
        assert!(!is_older_ordered(5, 65530));
    }
}
