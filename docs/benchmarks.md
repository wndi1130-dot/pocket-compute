# Benchmarks

Moved from the README without changes to the numbers. These are the author's own measurements on one phone; the raw logs are not in this repository.

The test counts in the first table come from an earlier version. The latest CI run on `main` (run 51567638501, 2026-12-24) reported 144 passed and 1 ignored on Ubuntu, and 145 passed and 1 ignored on Windows.

Measured on a stock non-root **Samsung Galaxy Note 20 Ultra (`SM-N986N`, Snapdragon 865+ SM8250, 1×3.09 GHz A77 + 3×2.42 GHz A77 + 4×1.80 GHz A55, 12 GB LPDDR5, 226 GB UFS 3.0, Android 13 SDK 33, Knox `0x0`, SELinux Enforcing)** running Termux `v0.118.3` paired with a Windows 11 Controller PC and a Windows 11 Secondary Laptop (`i5-1335U`, 32 GB RAM) over USB 3.2 and Tailscale Direct P2P.

## 1. Verification Gates (G1–G6)

| Gate | Scenario Tested | Measured Result | Status |
|---|---|---|---|
| **Unit Tests** | Windows x86_64 (`cargo test`) & Native ARM64 Android (`cargo test` ON device) | **36/36** Windows (`3.86 s`), **34/34** Android ARM64 (`0.49 s`), **0** clippy warnings (`-D warnings`) | PASS |
| **G1: Cpuset & PPK** | `Cpus_allowed_list` inside spawned job + 48 concurrent Python child processes | `Cpus_allowed_list: 0-7` / `0-2,4-7` (all 4 big A77 cores active); **48/48 exit 0**, **0 `SIGKILL`** (`1.88 s`) | PASS |
| **G2a: Process Tree** | Nested subshell + 3 grandchildren (`sleep 123`) with `--timeout 2` | `phase=timed_out` (`2.14 s`), `active=0/1`, `quarantined=false`, **0 lingering processes** | PASS |
| **G2b: Long-Job Survival** | 18 s job exceeding HTTP Keep-Alive idle window (`15 s`) | `ALIVE_AFTER_18S`, `exit=0` (`18.08 s`) — zero false `PR_SET_PDEATHSIG` kills | PASS |
| **G3: Latency & Sync** | Warm ping (5×) + 102-file (`2.50 MB`) & 400-file (`8.64 MB`) workspaces | USB ping **`10–21 ms`** (wall `22–32 ms`), daemon `/v1/health` **`0.49 ms`**; USB 102-file cold **`113 ms`** (`4.39×`), 0-delta **`19 ms`** (`4.00×`), 400-file cold **`270 ms`** (`32.0 MB/s` effective), 0-delta **`47 ms`** | PASS |
| **G4: Compute & 3-Min Thermal** | NumPy FP64 GEMM, FFmpeg 1080p60 H.264, Rust `--release` build, 180 s 4T stress | **21.57 peak / 21.14 avg GFLOPS** (**98.0% retention** over 180 s), batt **`25.3°C → 29.0°C`**, FFmpeg **`64.7 fps`**, Rust build **`19.11 s`** | PASS |
| **G5: Heterogeneous Overflow** | Fail-closed PowerShell guard + Slot-saturation overflow + RAM-floor overflow + Laptop→Phone P2P | PowerShell blocked fail-closed (`exit 3`); 2/2 slot & RAM-floor auto-overflowed to `aarch64` + `--pull` in **`282–311 ms`**; direct Laptop→Phone Tailscale compute + pull **`308 ms`** | PASS |
| **G6: Cold Reboot & Wireless Failover** | `adb reboot` zero-touch survival (45 s post-boot) + physical USB unplug → Tailscale failover + USB replug | `Termux:Boot` auto-started `sshd` + `pcompute daemon` (`cpus=0-2,4-7`) and `Always-on VPN` reconnected Tailscale with **0 touch**; USB unplug seamlessly ran remote NumPy + `--pull` over Tailscale (`558 ms`); USB replug auto-restored `usb-adb` | PASS |

## 2. OCPK1 Sync & Control-Plane Optimization (Verified Before vs. After)

Implemented zero-dependency engine optimizations: direct ADB `127.0.0.1:5037` socket protocol, parallel `nodes` probing, coalesced single-packet HTTP framing, 8-byte word-wide LZ4 + `extend_from_within` decompression, multi-threaded parallel SHA-256 / LZ4 packing / zero-copy `unpack_slice`, batch atomic rename with deduplicated directory `fsync`, persistent client + incremental server hash caches, and `OnceLock` + 500 ms TTL thermal sensor caching.

| Workload / Metric | Before (`v2.0.0` initial) | After (Optimized) | Speedup |
|---|---:|---:|---:|
| Daemon internal `/v1/health` (med / max) | `3.30 ms` / `27.54 ms` | **`0.49 ms` / `0.79 ms`** | **`6.7×` med / `34.9×` max** |
| Local ADB device + forward check | `~22 ms` (`adb.exe` spawn) | **`< 0.5 ms`** (`127.0.0.1:5037`) | **`~50×`** |
| Client ping overhead (`wall - rtt`) | `~42 ms` | **`~7–10 ms`** | **`4.2×–6.0×`** |
| 102-file server unpack disk commit (UFS 3.0) | `329.5 ms` (`204` `fsync`s) | **`32.2 ms`** (batch rename + dir sync) | **`10.2×`** |
| USB 3.2 — 102-file (`2.50 MB`) Cold Sync | `496 ms` | **`113 ms`** (`551 KB` LZ4) | **`4.39×`** |
| USB 3.2 — 102-file Zero-Delta Verify | `76 ms` | **`19 ms`** (`0 B` wire) | **`4.00×`** |
| USB 3.2 — 102-file 1-File Delta Sync | `52 ms` | **`33 ms`** (`317 B` wire) | **`1.58×`** |
| USB 3.2 — 400-file (`8.64 MB`) Cold / 0-Delta Sync | — | **`270 ms` (`32.0 MB/s`) / `47 ms`** | — |
| Wireless 2.4 GHz (`1.72 MB/s` RF) — 102-file Cold Sync | `710 ms` (`389 ms` non-RF) | **`393 ms`** (**`72 ms` non-RF** + `321 ms` RF) | **`1.81×` total (`5.4×` non-RF)** |
| Wireless 2.4 GHz — 102-file Zero-Delta Verify | `130 ms` (`251 ms` wall) | **`45–54 ms`** (`90–115 ms` wall) | **`2.4×–2.9×`** |
| Fleet `pcompute nodes` (2 hosts, parallel) | `5,908 ms` (cold serial) | **`215 ms`** (warm parallel) | **`27.5×`** |

## 3. Real Compute & 3-Minute Sustained Thermal Stability (Note 20 Ultra, Non-Root)

| Workload (on Android ARM64) | Threads | Result | Elapsed |
|---|---:|---|---:|
| NumPy `2.5.5` (OpenBLAS `0.3.34`) `2048×2048` FP64 GEMM | 4 | **21.55 GFLOPS** (`797.1 ms` best) | `3.59 s` |
| NumPy `2.5.5` `2048×2048` FP64 GEMM | 8 | **21.49 GFLOPS** (`799.3 ms` best) | `3.56 s` |
| FFmpeg `9.1` `1920×1080@60` 5 s H.264 (`libx264 -preset veryfast`) | 4 | **64.7 fps** (`300` frames, `4.51 MB` MP4) | `4.64 s` |
| Native `rustc 1.100.1` `cargo build --release` (`pocket-compute`) | 4 | `975 KB` ARM64 binary | `19.11 s` |
| Native `cargo test -j 4` (`pocket-compute` full suite) | 4 | **34 passed, 0 failed** | `6.61 s` build / `0.49 s` test |
| **3-Minute Sustained FP64 GEMM Stress (`222` iters, `3.81 TFLOPs`)** | 4 | **21.14 avg GFLOPS** (**98.0%** of `21.57` peak), Battery `25.3°C → 29.0°C`, SoC die `84.9–86.1°C`, live `/v1/health` ping `22–41 ms`, **0 OOM / 0 SIGKILL** | `180.4 s` |
