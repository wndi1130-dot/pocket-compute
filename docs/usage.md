# Usage

Everyday commands and the `pcompute cargo` shortcut, moved from the README. Run `pcompute` with no arguments for the full list of flags.

## Daily CLI usage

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

## Cargo checks without flags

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
