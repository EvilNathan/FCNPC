# samp-server-net — server RakNet SA-MP 0.3.7 R2-1 / 0.3DL R1

Crate 2 dari `samp-server-rust` (Fase 3.2). Hanya std, tanpa dependensi
eksternal selain crate 1 `samp-server-protocol` (dipakai ulang, bukan
diduplikasi: `BitStream`, `auth_token`, `encode_connection_reject`,
`send_rpc_reliability`, `PlayerConnect`/`NpcConnect`,
`query::FloodGate`, query builders, `handle_rcon`).

Spesifikasi otoritatif: `re/probe-crate2/probe-report.md` +
`re/phase2/net-raknet.md`, `crates-plan.md` §2/§8, `ban-announce.md` §1–§7.
Klaim penting berlabel **TERAMATI** / **INFERENSI** / **BELUM TERBUKTI**
(di komentar kode maupun di `PROGRESS.md` §8).

## Yang ada

| Modul | Isi |
|---|---|
| `obfuscate.rs` | De-obfuskasi paket masuk (S-box @ `0x8180460` + checksum XOR `& 0xAA`). S-box disalin dari `re/probe-crate2/sbox-8180460.bin` ke `data/sbox-8180460.bin` (sha256 `4d30544d89af41d2269dfc9f683449791f860aa9cf27737ef559bb4a9d1d6f54`, terverifikasi `cmp`). Obfuskasi balik hanya helper test (INFERENSI) — balasan server dikirim jelas. |
| `cookie.rs` | `cookie = (u16)(cookieSeed ^ IPv4)` (IPv4 u32 LE, port tidak dipakai); gate `conncookies`/`cookielogging`; reseed tiap `connseedtime` 300000 ms. |
| `handshake.rs` | State machine lengkap: `0x07/0x08 → 0x27`, `0x18 → 0x19/0x1F/0x1A`, `0x19 → 0x0b`, `0x0b` password, security-ON `0x0f → 0x10 → 0x22+0x0c → 0x22 → 0x1e`, keep-alive `0x17`, ping `0x06 → 0x09`. |
| `auth.rs` | Gate RPC 25/54 persis urutan TERAMATI (serial `% 1001`, slot, `peer_check_0x104` — nama netral wajib, version+token, Modded, nama); NPC (authType 2, UNASSIGNED, `npcCount >= maxnpc`). |
| `sendrpc.rs` | 4 helper SendRPC (single / broadcast-except / streamed / streamed2) via trait `SlotView` (pool milik crate 3). |
| `flood.rs` | Reuse `FloodGate` crate 1 (quirk IP-sama tidak pernah di-throttle) + rate limit connection-request + server-full attack (ban 120000 ms). |
| `banlist.rs` | `{ip, expiry_ms}` + `IsBanned` wildcard `*` + lazy expiry; tolak `127.0.0.1`/kosong/`strlen>15`. |
| `socket.rs` + `server.rs` | SATU `UdpSocket` (RakNet + query berbagi port; demux `"SAMP..."` dulu). `RakNetServer` tanpa thread — caller menggerakkan `poll()`/`step(now_ms)`. |
| `huffman.rs` | `WriteCompressedStr` = `StringCompressor::EncodeString` (encode saja). Tabel frekuensi digenerate dari open.mp `StringCompressor.cpp`, 256 entri. |
| `disconnect.rs` | Dispatch `0x1d/0x1f/0x24` + cleanup pending-list + enqueue SPSC. |
| `records.rs` | `RemoteSystem` (field TERAMATI + `reserved`) + `RecordTable` (`find_record` semantik probe §3.4) + `PendingList`. |
| `sha1.rs` | SHA-1 (FIPS 180-1) untuk handshake security-ON. |
| `rng.rs` | SplitMix64 untuk token/seed/hex acak. |

## Desain untuk test

State machine/dispatch diuji tanpa socket nyata: `Outbox`
(`Vec<OutPacket>`) untuk paket keluar + jam injeksi (`now_ms: u64`).
Tidak ada `SystemTime::now()` di dalam logika yang diuji (hanya di
`SimpleRng::from_time()` untuk start server nyata).

## Verifikasi

```sh
cargo test --workspace        # crate 1: 87/87, crate 2: 86/86 (total 173)
cargo build --workspace       # 0 warning
cargo clippy --workspace -- -D warnings   # 0 warning
```

## Koreksi terhadap probe (ditemukan saat implementasi)

- **Echo `0x10` S→C = 20 byte, bukan 16.** Probe-report §6 menulis
  `[0x10][16 B echo paket[1..16]][32 B]` = 49 B, tetapi menyebut paket
  53 B. Decompile `80742d0.c` menyalin 5 dword (`paket+1`, `+5`, `+9`,
  `+0xd`, `+0x11` → paket[1..20]) dan panjang kirim `0x1a8` bit =
  53 B. Implementasi memakai 20 B echo (1+20+32 = 53). TERAMATI dari
  decompile; probe-report §6 salah di angka ini.

## BELUM TERBUKTI (stub/placeholder eksplisit — jangan dikunci)

- Derivasi kunci enkripsi penuh (`0x807ce00`, state 7) — stub.
- Penulis pending-list `[rakPeer+0x3b9]` (state 4) — `PendingList`
  ada, pembuatan entri saat game layer terima `{0x18}` = INFERENSI.
- Kontrak return reliability processor `0x8080c60` — enum BELUM.
- Arti `[rakPeer+0xc01]` + `vtable+0x44` — `max_peers` jadi config.
- Gate `0x806e740` (untuk `0x08`/password) — predikat konfigurasi,
  default allow. Nilai default `minConnTime` — config, default 0.
- `IsValidName` charset — stub selalu valid.
- Decode `WriteCompressedStr` sisi client — tidak diimplementasi.
- `0x0c` 16-hex dari "tabel 256 entri stride 0x60" — 16 hex acak dari
  RNG + byte acak indeks tabel (INFERENSI untuk sumber tabelnya).
