# Security Policy & Threat Model

## Scope: Trusted-Workload Personal Compute Mesh

`pocket-compute` (`pcompute`) is engineered as a **trusted-workload personal compute node** for repurposing spare non-root Android phones (via Termux) alongside personal Windows/Linux hosts.

- **In Scope (Protected)**:
  - **Network exposure**: The daemon (`pcompute daemon`) binds strictly to `127.0.0.1` (loopback only). Remote access is routed exclusively through USB `adb forward` or Ed25519 SSH port forwarding over a private mesh (e.g., Tailscale) with `PermitOpen 127.0.0.1:<port>` and `PasswordAuthentication no`.
  - **Bearer authentication**: Every HTTP endpoint requires a 256-bit CSPRNG Bearer token (`pcompute.token`) created atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` mode `0600` (POSIX) or owner-only SDDL DACL (Windows) and verified in constant time.
  - **Path traversal & symlink escape**: Every workspace sync and file extraction path is validated against relative-path rules, Windows reserved device names, and component-by-component `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` traversal on POSIX (or reparse-point checks on Windows).
  - **Resource & thermal safety**: Fail-closed admission gates reject new jobs when RAM, disk headroom, slot concurrency, or CPU/battery thermal sensors exceed thresholds (with hysteresis cooldown).
  - **Duplicate execution prevention**: Automatic overflow (`--node auto`) fires **only** before submission or on explicit pre-execution admission rejection (`429 F-GATE-CONCURRENCY`, `503 F-GATE-RAM/DISK/THERMAL/QUARANTINE`). Any transport failure after `POST /v1/jobs/submit` halts with `F-UNKNOWN` rather than double-submitting.

- **Explicit Non-Goals / Residual Boundaries (Non-Root Android)**:
  - **Not a multi-tenant untrusted sandbox**: Inside non-root Termux, the daemon and spawned jobs execute under the same Android app UID. A malicious job running under that UID can read files owned by that UID (including local token/state files). **Never execute untrusted third-party code on a non-root Termux node.**
  - **POSIX process-tree containment vs. Windows Job Objects**: On Windows, `KillOnCloseJob` enforces kernel-level `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. On non-root Android (no cgroup v2 write access), `pocket-compute` combines `setsid()`, `PR_SET_CHILD_SUBREAPER`, `PR_SET_PDEATHSIG(SIGKILL)` bound to the job-runner thread, `PC_JOB_TOKEN` tagging, and multi-round `(pid, starttime)` `/proc` descendant sweeps. If termination cannot be verified, the node enters a fail-closed `quarantined` state. However, an adversarial grandchild that simultaneously calls `clearenv()`, double-forks, and calls `setsid()` cannot be tracked without kernel cgroups.
  - **Device security**: Keep `Knox 0x0`, `SELinux Enforcing`, and non-root intact. Do not expose `sshd` to public untrusted networks without Tailscale ACLs and key-only authentication.
