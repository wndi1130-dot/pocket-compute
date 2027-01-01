<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="pocket-compute. A spare phone takes the jobs your laptop can't. A laptop whose job slots are all full passes one more job tile to a phone lying in an open drawer, where one tile glows as the job running now." width="100%">
</picture>

# pocket-compute

[![CI](https://github.com/wndi1130-dot/pocket-compute/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/pocket-compute/actions/workflows/ci.yml)

An old Android phone in a drawer still has a fast ARM64 processor and plenty of memory, but plain SSH scripts break on it: Android kills busy background processes and parks shells on the slow cores. `pocket-compute` runs a small daemon on the phone inside Termux, without root, and a CLI on your Windows or Linux PC. When your main machine runs out of RAM or job slots, `pcompute run --node auto` copies the workspace to the next machine that can take the job, runs it there, and brings the output back.

English · [한국어](README.ko.md)

[Android setup](docs/android-setup.md) · [Usage](docs/usage.md) · [Design](docs/design.md) · [Benchmarks](docs/benchmarks.md) · [Wire protocol](protocol/OCPK1.md) · [Security](SECURITY.md)

## At a glance

| | |
|---|---|
| What runs where | `pcompute daemon` on each worker (Termux on Android, or Windows/Linux); the `pcompute` CLI on your PC |
| Transport | `adb forward` over USB first, then an SSH tunnel (for example over Tailscale) when the cable is out |
| Overflow | `--node auto` moves a job to the next node only before it is submitted, or when a node refuses it up front. A connection lost after submit stops with `F-UNKNOWN` instead of running the job twice |
| Matching | Shell, `--require` tools and `--arch` must match the node, so a PowerShell job is never sent to a phone |
| Phone safety | Refuses new jobs when RAM, disk, job slots, CPU or battery temperature cross the limits you set |
| Cargo shortcut | `pcompute cargo test` syncs the current project, runs it on a node, and reuses a passing result for 24 hours |
| Dependencies | None. `[dependencies]` in `Cargo.toml` is empty; HTTP, JSON, SHA-256 and LZ4 are written in the crate |
| Tests | 144 pass on Ubuntu and 145 on Windows in CI (1 ignored on each), plus a test of the Termux setup script |

Speed, sync and thermal numbers measured on a Galaxy Note 20 Ultra are in [docs/benchmarks.md](docs/benchmarks.md) with the full setup.

## Getting started

You need a Rust toolchain on the PC, and on the phone the GitHub builds of Termux and Termux:Boot. Tailscale is optional, for running without the USB cable.

1. Apply the one-time ADB settings that stop Android from killing long jobs. They are listed in [docs/android-setup.md](docs/android-setup.md#1-prepare-non-root-android-device-one-time-adb-hardening).

2. Inside Termux on the phone, install the toolchain, a key-only `sshd` on port 8022, and the Termux:Boot start script:

   ```bash
   bash scripts/setup-termux.sh
   ```

3. Build `pcompute` on the phone (or cross-compile with `scripts/build-android.ps1`) and install it as `$HOME/bin/pcompute`:

   ```bash
   mkdir -p "$HOME/bin"
   cargo build --release
   install -m 755 target/release/pcompute "$HOME/bin/pcompute.new"
   mv -f "$HOME/bin/pcompute.new" "$HOME/bin/pcompute"
   ```

   Run `~/.termux/boot/start-pcompute.sh`. It starts the daemon on `127.0.0.1:19421` and restarts it if it stops.

4. On the PC, build the CLI and put `target/release` on your `PATH`. Copy `$HOME/pocket-compute/pcompute.token` from the phone to `~/.pocket-compute/android-arm64.token` and [`examples/nodes.example.json`](examples/nodes.example.json) to `~/.pocket-compute/nodes.json`. Edit the SSH host and the optional `adb_serial`.

   ```bash
   cargo build --release
   pcompute nodes
   pcompute run --node auto --ws ml_batch --sync ./project \
     --require python --threads 4 \
     --cmd "python train.py" --pull out --to ./out
   ```

More commands, including `sync`, `submit`, `wait`, `logs` and `pcompute cargo`, are in [docs/usage.md](docs/usage.md).

## How it works

```mermaid
flowchart LR
    C["Your PC<br/>pcompute CLI"] -->|"priority 10: SSH tunnel"| L["Second laptop<br/>pcompute daemon"]
    C -->|"priority 20: USB adb forward,<br/>or SSH over Tailscale"| P["Android phone<br/>Termux + pcompute daemon"]
    L -.->|"overflow when RAM or slots are full"| P
```

Each node in `nodes.json` has a priority. The CLI checks each node's health (free RAM, disk, temperatures, free slots, OS and tools), sends only the files that changed, submits the job once, and pulls the output folder back. On the phone, each job runs in its own session and process group; when it ends or times out, the daemon stops every process it left behind. If it cannot confirm that, the node marks itself quarantined and takes no new jobs.

## Limits

- I built it for my own trusted jobs. On a non-root phone the daemon and the jobs run as the same Termux user, so a job can read the token. Do not run untrusted third-party code on a Termux node. See [SECURITY.md](SECURITY.md).
- The daemon listens on `127.0.0.1` only. Reach it through USB `adb forward` or a key-only SSH tunnel, and do not expose `sshd` to public networks.
- Without root there is no cgroup control, so a hostile process that clears its environment, double-forks and starts a new session can escape tracking.
- Path dependencies outside the project folder are not sent by `pcompute cargo`; use `pcompute run --sync <dir>` for those.
- Files that look like credentials (`.env`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/`) are never uploaded.
- CI runs on Ubuntu and Windows. The Android numbers come from one phone, a Galaxy Note 20 Ultra.

## Learn more

- [docs/android-setup.md](docs/android-setup.md): ADB settings, Termux setup, builds and daemon flags
- [docs/usage.md](docs/usage.md): daily commands and how `pcompute cargo` caches results
- [docs/design.md](docs/design.md): why plain SSH breaks on Android, and the guarantees the daemon keeps
- [docs/benchmarks.md](docs/benchmarks.md): verification gates, sync speed, and a 3-minute thermal run
- [protocol/OCPK1.md](protocol/OCPK1.md): HTTP endpoints and the `OCPK1` LZ4 sync format
- [SECURITY.md](SECURITY.md): threat model

## License

MIT. See [LICENSE](LICENSE).

<sub>Made by [Gwijebi](https://wndi1130-dot.github.io/).</sub>
