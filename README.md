# pocket-compute (`pcompute`)

**`pocket-compute` (`pcompute`) turns a spare, non-root Android smartphone (via Termux) into a crash-safe, thermally guarded ARM64 Linux compute worker that seamlessly pairs with Windows and Linux hosts in a heterogeneous automatic-overflow mesh.**

Built as a **zero-dependency single Rust binary** (~900 KB stripped on Android ARM64, ~975 KB on Windows x86_64 — zero external crates in `Cargo.toml`), `pocket-compute` streams workspaces with custom `OCPK1` LZ4 delta sync over USB 3.2 (`adb forward`) or Ed25519 SSH tunnels (e.g., Tailscale Direct P2P), automatically overflows portable jobs when a primary laptop's RAM or job slots saturate, and preserves stock device security (**non-root, Knox `0x0`, SELinux Enforcing**).

---

## Why `pocket-compute`?

Spare flagship phones sit in drawers with 8–12 GB LPDDR5 RAM, 8-core ARM64 SoCs, and 200+ GB UFS 3.0 storage — yet naive SSH scripts break on Android because of:

1. **Android 12+ Phantom Process Killer (PPK)** silently sending `SIGKILL` once child processes exceed 32.
2. **Background `cpuset` trapping** pinning headless shells to 3 little cores (`0-2`) instead of all 8 cores (`0-7`).
3. **Orphan grandchildren & battery overheating** on non-root Android where cgroup v2 write access is unavailable.
4. **Silent cross-OS failure** when a Windows PowerShell command is blindly overflowed to an Android POSIX node.

`pocket-compute` solves all four with a Virtual State Machine (VSM) daemon, fail-closed capability matching, multi-layer POSIX process-tree containment, and hardware thermal/RAM admission gates.

---

## Architecture

```mermaid
flowchart LR
    C["Controller PC<br/>(pcompute CLI)"] -->|"Priority 10: SSH Tunnel<br/>(Windows / Linux)"| T1["Tier 1: Secondary Laptop<br/>(oldlapd v1.10+ / pcompute)<br/>overflow_ram_mb: 4096"]
    C -->|"Priority 20: USB 3.2 ADB<br/>or Tailscale SSH Tunnel"| T2["Tier 2: Non-Root Android ARM64<br/>(Termux + pcompute daemon)<br/>127.0.0.1:19421 · Knox 0x0"]
    T1 -.->|"Direct Tailscale P2P<br/>Overflow when RAM/slots full"| T2
```

### Core Engineering Guarantees

- **Zero External Dependencies (`Cargo.toml` `[dependencies]` is empty)**: Custom HTTP/1.1 Keep-Alive parser, bounded RFC 8259 JSON parser, SHA-256 (NIST vectors verified), LZ4 block codec, Win32 Job Objects / SDDL ACLs, and Linux/Android `openat`/`flock`/`prctl` syscalls.
- **USB 3.2 Auto-Preference + Tailscale SSH Failover**: Checks local `adb forward` first (`16–41 ms` warm RTT); seamlessly falls back to persistent Ed25519 SSH tunneling (`40–48 ms` warm RTT over Tailscale Direct P2P) when unplugged.
- **Duplicate-Execution Proof Auto-Overflow (`--node auto`)**: Overflows to the next tier **only** before submission or on explicit pre-execution admission rejection (`429 F-GATE-CONCURRENCY`, `503 F-GATE-RAM/DISK/THERMAL/QUARANTINE`). Any transport error after `POST /v1/jobs/submit` halts with `F-UNKNOWN` (exit `3`) and never double-submits.
- **Fail-Closed Cross-OS Capability Routing**: Legacy nodes omitting `os`/`arch`/`shells`/`tools` default to `unknown` unless an explicit `legacy_profile` is configured in `nodes.json`. Shell (`sh`/`bash` vs `cmd`/`powershell`), `--require` tools, and `--arch` must match before dispatch; Windows-bound uploads also reject NTFS case collisions.
- **Non-Root Android Safety**:
  - Dedicated per-job runner thread so `PR_SET_PDEATHSIG(SIGKILL)` never false-kills long jobs after HTTP Keep-Alive connections close.
  - `setsid()` + `PR_SET_CHILD_SUBREAPER` + `PC_JOB_TOKEN` + multi-round `SIGSTOP → (pid, starttime) /proc sweep → SIGKILL` with fail-closed `quarantined` state on unresolved descendants.
  - Component-by-component `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` path traversal with exact `aarch64` vs `x86_64` Linux `fcntl.h` constants.
  - Fail-closed CPU/battery thermal hysteresis gate (`--max-cpu-temp`, `--max-batt-temp`) reading Android `/sys/class/thermal/thermal_zone*` directly inside SELinux Enforcing Termux.
  - Durable state transitions: `write → fsync(file) → rename → fsync(parent_dir)`.

---

## Verified Empirical Benchmarks

Measured on a stock non-root **Samsung Galaxy Note 20 Ultra (`SM-N986N`, Snapdragon 865+ SM8250, 1×3.09 GHz A77 + 3×2.42 GHz A77 + 4×1.80 GHz A55, 12 GB LPDDR5, 226 GB UFS 3.0, Android 13 SDK 33, Knox `0x0`, SELinux Enforcing)** running Termux `v0.118.3` paired with a Windows 11 Controller PC and a Windows 11 Secondary Laptop (`i5-1335U`, 32 GB RAM) over USB 3.2 and Tailscale Direct P2P.

### 1. Verification Gates (G1–G6)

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

### 2. OCPK1 Sync & Control-Plane Optimization (Verified Before vs. After)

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

### 3. Real Compute & 3-Minute Sustained Thermal Stability (Note 20 Ultra, Non-Root)

| Workload (on Android ARM64) | Threads | Result | Elapsed |
|---|---:|---|---:|
| NumPy `2.5.5` (OpenBLAS `0.3.34`) `2048×2048` FP64 GEMM | 4 | **21.55 GFLOPS** (`797.1 ms` best) | `3.59 s` |
| NumPy `2.5.5` `2048×2048` FP64 GEMM | 8 | **21.49 GFLOPS** (`799.3 ms` best) | `3.56 s` |
| FFmpeg `9.1` `1920×1080@60` 5 s H.264 (`libx264 -preset veryfast`) | 4 | **64.7 fps** (`300` frames, `4.51 MB` MP4) | `4.64 s` |
| Native `rustc 1.100.1` `cargo build --release` (`pocket-compute`) | 4 | `975 KB` ARM64 binary | `19.11 s` |
| Native `cargo test -j 4` (`pocket-compute` full suite) | 4 | **34 passed, 0 failed** | `6.61 s` build / `0.49 s` test |
| **3-Minute Sustained FP64 GEMM Stress (`222` iters, `3.81 TFLOPs`)** | 4 | **21.14 avg GFLOPS** (**98.0%** of `21.57` peak), Battery `25.3°C → 29.0°C`, SoC die `84.9–86.1°C`, live `/v1/health` ping `22–41 ms`, **0 OOM / 0 SIGKILL** | `180.4 s` |

---

## Quick Start

### 1. Prepare Non-Root Android Device (One-Time ADB Hardening)

Install official GitHub releases of **Termux** (`v0.118.3+`, `arm64-v8a`) and **Termux:Boot**, plus **Tailscale** (optional, for wireless/cross-subnet mesh). Then apply non-root stability settings from your PC:

```bash
# Disable Android 12+ Phantom Process Killer (32-process cap)
adb shell "/system/bin/device_config set_sync_disabled_for_tests persistent"
adb shell "/system/bin/device_config put activity_manager max_phantom_processes 2147483647"
adb shell "settings put global settings_enable_monitor_phantom_procs false"

# Samsung 85% battery longevity cap (optional, recommended for 24/7 plugged-in nodes)
adb shell "settings put global protect_battery 1"

# Whitelist Termux & Tailscale from Doze throttling
for pkg in com.termux com.termux.boot com.tailscale.ipn; do
  adb shell "dumpsys deviceidle whitelist +$pkg"
  adb shell "cmd appops set $pkg RUN_ANY_IN_BACKGROUND allow"
  adb shell "am set-standby-bucket $pkg active"
done

# Required for zero-touch cold reboot: exit Termux:Boot's stopped state & enable Tailscale Always-on VPN
adb shell "monkey -p com.termux.boot -c android.intent.category.LAUNCHER 1"
adb shell "settings put secure always_on_vpn_app com.tailscale.ipn"
adb shell "settings put secure always_on_vpn_lockdown 0"
```

### 2. Bootstrap Termux Toolchain & Hardened `sshd`

Inside Termux on the Android device, run [`scripts/setup-termux.sh`](scripts/setup-termux.sh):

```bash
bash scripts/setup-termux.sh
```

This upgrades Termux `libc++` cleanly first, installs `openssh`, `python`, `python-numpy`, `clang`, `rust`, `ffmpeg`, `nodejs`, `git`, and `ripgrep`, locks `sshd` to port `8022` with `PasswordAuthentication no` + `PermitOpen 127.0.0.1:19421`, and creates `~/.termux/boot/start-pcompute.sh`.

### 3. Build `pcompute` (Windows / Linux / Android ARM64)

```bash
# Host controller (Windows / Linux / macOS)
cargo build --release

# Android ARM64 — Option A: Cross-compile from Windows with Android NDK (API 33+)
powershell -File scripts/build-android.ps1

# Android ARM64 — Option B: Compile natively inside Termux (~19s on Snapdragon 865+)
mkdir -p "$HOME/bin" && cargo build --release && install -m 755 target/release/pcompute "$HOME/bin/pcompute.new" && mv -f "$HOME/bin/pcompute.new" "$HOME/bin/pcompute"
# Hot-restart daemon without killing start-pcompute.sh (keeps Termux Foreground Service alive):
pkill -x pcompute || true
```

Start the daemon on Android (`~/.termux/boot/start-pcompute.sh`):

```bash
pcompute daemon \
  --port 19421 \
  --root "$HOME/pocket-compute" \
  --min-ram-mb 2048 \
  --min-disk-mb 5120 \
  --max-concurrent 1 \
  --max-cpu-temp 82 \
  --max-batt-temp 42
```

Copy `$HOME/pocket-compute/pcompute.token` (mode `0600`) to your controller PC (e.g., `~/.pocket-compute/android-arm64.token`), copy [`examples/nodes.example.json`](examples/nodes.example.json) to `~/.pocket-compute/nodes.json`, and edit your SSH host / optional `adb_serial`.

---

## Daily CLI Usage

```bash
# Check fleet status (transport, RAM, disk, CPU/battery temps, slots, cpuset)
pcompute nodes
pcompute doctor --node android-arm64
pcompute ping --node android-arm64

# Run with automatic overflow (Tier 1 laptop -> Tier 2 Android when RAM or slots saturate)
pcompute run --node auto --ws ml_batch --sync ./project \
  --require python --threads 4 \
  --cmd "python train.py" --pull out --to ./out

# Target Android directly over USB 3.2 (auto-falls back to Tailscale SSH if unplugged)
pcompute run --node android-arm64 --ws video_job --sync ./clips \
  --shell bash --threads 4 --timeout 600 \
  --cmd "ffmpeg -y -i in.mp4 -c:v libx264 -preset veryfast out/encoded.mp4" \
  --pull out --to ./encoded

# Async job lifecycle & workspace sync
pcompute sync   --node android-arm64 --ws my_ws --sync ./src
pcompute submit --node android-arm64 --ws my_ws --cmd "cargo test -j 4"
pcompute status --node android-arm64 <job_id>
pcompute wait   --node android-arm64 <job_id>
pcompute logs   --node android-arm64 <job_id> --tail 65536
pcompute cancel --node android-arm64 <job_id>
pcompute prune  --node android-arm64 --days 7
```

---

### Cargo checks without flags

```bash
# From anywhere inside a Cargo project: picks the node, syncs, runs, prints, exits with cargo's code
pcompute cargo clippy --all-targets -- -D warnings
pcompute cargo test
pcompute cargo --node android-arm64 test  # a node with another OS/arch is used only when named
pcompute cargo --fresh test             # ignore the stored result and run again
pcompute stats --days 7                 # runs, hits, waits, time spent and time saved
```

- A successful `check`, `clippy`, `test` or `fmt --check` is stored for 24 hours under a key made of every
  synced file's content, the cargo arguments, `--env`, the node, its OS/arch and its tool versions. Asking for
  the same thing again prints the stored output without contacting the node; the last stderr line always says
  `cached result: saved ... not executed this time`. Failures are never stored.
- Use `--fresh` when the outcome depends on something outside the tree: the clock, the network, random seeds, or a
  toolchain changed on the node since the last real run.
- The project is the highest folder with a `Cargo.toml` inside the current checkout. Path dependencies outside it are
  not sent; use `pcompute run --sync <dir>` for those.
- Files deleted locally, and folders they leave empty, are deleted in the node's copy before the command starts.
  Files that a job itself creates outside `target` stay there, as they would in a local checkout.
- When a run shows that a node's compiler changed, stored results of every project on that node are dropped. Two
  projects pinned to different toolchains therefore keep dropping each other's; that costs time, never correctness.
- A crate excluded from the root workspace and without its own `Cargo.lock` is checked against whatever its
  dependencies resolve to that day; use `--fresh` there.
- One run at a time uses a given node workspace on this machine. Runs of the same project from another machine, or
  with another state directory, are not ordered against it.

`run` and `submit` wait up to 600 s for a busy slot (`--slot-wait N`, or `--no-wait` to fail at once; a full disk or a
quarantined node fails at once anyway), and
`pcompute run ... -- program arg 'arg with spaces'` quotes the arguments for whichever shell the node uses.
On a phone that mixes slow and fast cores, a job of up to as many threads as there are fast cores runs on those only
(`--threads` defaults to 4 there). Pass a higher `--threads` to let a job use every core.
Names that look like credentials (`.env`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/`, ...) are never sent, not even with
`--include-all`; the names left out are listed on stderr.

## Security & Protocol Specification

- **Threat Model**: See [`SECURITY.md`](SECURITY.md). `pocket-compute` is designed for **trusted personal workloads** on loopback-bound daemons behind USB ADB or key-only SSH tunnels. Non-root Android executes the daemon and jobs under the same Termux UID — **do not run untrusted third-party code on a non-root Termux node**.
- **Wire Protocol**: See [`protocol/OCPK1.md`](protocol/OCPK1.md) for the HTTP/1.1 + `OCPK1` streaming LZ4 framing specification and `v1.10.x` legacy interoperability rules.

---

## License

MIT — see [`LICENSE`](LICENSE).
