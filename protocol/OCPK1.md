# OCPK1 Wire Protocol & Heterogeneous Capability Contract

`pocket-compute` uses an HTTP/1.1 Keep-Alive control plane with `OCPK1` streaming LZ4-compressed delta sync, wire-compatible with `oldlap-compute` (`v1.10.x`) and extended in `v2.0.0` for cross-OS/cross-architecture routing.

## 1. Endpoints (All Require `Authorization: Bearer <64-hex-token>`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/health` | Lock-free atomic snapshot: `version`, `node_id`, `os`, `arch`, `shells`, `tools`, `cpus_allowed`, `ram_free_mb`, `ram_total_mb`, `disk_free_mb`, `cpu_temp_c`, `batt_temp_c`, `thermal_throttled`, `quarantined`, `active_jobs`, `max_concurrent` |
| `POST` | `/v1/ws/<ws>/diff` | Client sends local `manifest` (`rel -> {s, m, h}`); server returns `need: [...]` delta list |
| `POST` | `/v1/ws/<ws>/upload` | Client uploads `OCPK1` binary pack (`application/octet-stream`); server verifies SHA-256 per file and atomically replaces (`fsync -> rename -> dir fsync`) |
| `POST` | `/v1/ws/<ws>/pull` | Client sends `{subpath, local_manifest}`; server streams `OCPK1` pack of changed outputs |
| `POST` | `/v1/jobs/submit` | Idempotent job submission (`id`, `workspace`, `cmd`, `shell`, `threads`, `timeout_secs`, `env`). Returns `201` on commit, `409 F-DUPLICATE-ID` on duplicate, or explicit pre-exec admission errors (`429 F-GATE-CONCURRENCY`, `503 F-GATE-RAM/DISK/THERMAL/QUARANTINE`) |
| `GET` | `/v1/jobs/<id>` | Current VSM `JobRecord` |
| `GET` | `/v1/jobs/<id>/wait?timeout=N` | 0% CPU `Condvar` long-poll until terminal phase or timeout |
| `GET` | `/v1/jobs/<id>/logs?tail=N` | Bounded JSON payload (`stdout`, `stderr`, byte counts, truncation flags) |
| `POST` | `/v1/jobs/<id>/cancel` | Cancels job and sweeps process tree |
| `POST` | `/v1/admin/prune` | Tombstone-isolated cleanup of finished jobs older than `days` |
| `POST` | `/v1/admin/shutdown` | Graceful drain-and-exit (rejects with `409` if jobs/uploads are active unless forced) |

## 2. `OCPK1` Binary Pack Framing

```text
[ 5B Magic "OCPK1" ]
[ 4B u32_le file_count (<= 50,000) ]
Repeat file_count times:
  [ 4B u32_le rel_path_len (1..=1024) ] [ rel_path UTF-8 POSIX '/' normalized ]
  [ 8B u64_le raw_size (<= 512 MiB) ]
  [ 64B ASCII hex expected SHA-256 ]
  [ 4B u32_le chunk_count (<= 2048) ]
  Repeat chunk_count times:
    [ 1B flag: 0 = raw, 1 = LZ4 block ]
    [ 4B u32_le raw_chunk_len (<= 512 KiB) ]
    [ 4B u32_le wire_chunk_len ]
    [ wire_chunk_len bytes ]
```

## 3. Legacy `v1.10.x` Interoperability & Fail-Closed Capability Rules

- Legacy daemons omitting `os`, `arch`, `shells`, or `tools` on `/v1/health` are treated as `unknown` and **never** matched automatically unless an explicit `legacy_profile` is declared in `nodes.json`.
- Before uploading from a case-sensitive filesystem (Linux/Android F2FS) to a Windows node, the client runs `find_case_collision` and fails closed on NTFS conflicts.
- `OCPK1` never rewrites line endings of synced user files (preserving exact SHA-256 digests). Only the daemon's generated wrapper script (`run.sh`) normalizes CRLF to LF.
