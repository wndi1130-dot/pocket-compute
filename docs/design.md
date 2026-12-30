# Design

Moved from the README. The opening summary of the old README is kept here as it was written.

**`pocket-compute` (`pcompute`) turns a spare, non-root Android smartphone (via Termux) into a crash-safe, thermally guarded ARM64 Linux compute worker that seamlessly pairs with Windows and Linux hosts in a heterogeneous automatic-overflow mesh.**

Built as a **zero-dependency single Rust binary** (~900 KB stripped on Android ARM64, ~975 KB on Windows x86_64 — zero external crates in `Cargo.toml`), `pocket-compute` streams workspaces with custom `OCPK1` LZ4 delta sync over USB 3.2 (`adb forward`) or Ed25519 SSH tunnels (e.g., Tailscale Direct P2P), automatically overflows portable jobs when a primary laptop's RAM or job slots saturate, and preserves stock device security (**non-root, Knox `0x0`, SELinux Enforcing**).

## Why `pocket-compute`?

Spare flagship phones sit in drawers with 8–12 GB LPDDR5 RAM, 8-core ARM64 SoCs, and 200+ GB UFS 3.0 storage — yet naive SSH scripts break on Android because of:

1. **Android 12+ Phantom Process Killer (PPK)** silently sending `SIGKILL` once child processes exceed 32.
2. **Background `cpuset` trapping** pinning headless shells to 3 little cores (`0-2`) instead of all 8 cores (`0-7`).
3. **Orphan grandchildren & battery overheating** on non-root Android where cgroup v2 write access is unavailable.
4. **Silent cross-OS failure** when a Windows PowerShell command is blindly overflowed to an Android POSIX node.

`pocket-compute` solves all four with a Virtual State Machine (VSM) daemon, fail-closed capability matching, multi-layer POSIX process-tree containment, and hardware thermal/RAM admission gates.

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
