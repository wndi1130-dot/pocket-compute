# Android setup

The full one-time setup for a non-root Android phone, moved from the README.

## 1. Prepare Non-Root Android Device (One-Time ADB Hardening)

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

## 2. Bootstrap Termux Toolchain & Hardened `sshd`

Inside Termux on the Android device, run [`scripts/setup-termux.sh`](scripts/setup-termux.sh):

```bash
bash scripts/setup-termux.sh
```

This upgrades Termux `libc++` cleanly first, installs `openssh`, `python`, `python-numpy`, `clang`, `rust`, `ffmpeg`, `nodejs`, `git`, and `ripgrep`, locks `sshd` to port `8022` with `PasswordAuthentication no` + `PermitOpen 127.0.0.1:19421`, and creates `~/.termux/boot/start-pcompute.sh`.

## 3. Build `pcompute` (Windows / Linux / Android ARM64)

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
