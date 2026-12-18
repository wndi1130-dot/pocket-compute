//! Strict HTTP/1.1 Keep-Alive wire framing (absolute header deadline, blanket duplicate
//! Content-Length rejection, pre-auth split) + OCPK1 streaming LZ4-compressed delta pack/unpack
//! with shared volume disk-headroom reservation, wire cap, and full reparse-point guards.

use crate::json::{parse_json_bounded, J};
use crate::lz4::{compress_block, decompress_block};
use crate::platform::{
    atomic_replace_batch, ensure_no_reparse_in_tree, free_disk_mb, is_reparse_point, sync_dirs,
};
use crate::sha256::{hex_of_file, hex_of_file_with_buf, Sha256};
use crate::vsm::safe_rel_path;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const OCPK_MAGIC: &[u8; 5] = b"OCPK1";
const CHUNK_SIZE: usize = 512 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 64;
pub const MAX_RESPONSE_BODY_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_UPLOAD_BODY_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_CONTROL_BODY_BYTES: usize = 4 * 1024 * 1024;

// OCPK1 bomb & strict disk headroom limits (R2-05, R2-10)
const MAX_PACK_FILES: usize = 50_000;
const MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TOTAL_UNPACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_CHUNKS_PER_FILE: u32 = 2048;
const MIN_UNPACK_DISK_HEADROOM_MB: u64 = 1024;

static PART_SEQ: AtomicU64 = AtomicU64::new(1);
/// Serializes volume free-disk measurement, reservation approval, and release across concurrent unpacks (R3-07).
static DISK_BUDGET_LOCK: Mutex<u64> = Mutex::new(0);

pub const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".oldlap_meta",
    ".pcompute_meta",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "Library",
    "Temp",
    "Obj",
];

fn is_already_compressed_ext(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    for ext in [
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".zip", ".gz", ".zst", ".xz", ".7z", ".rar",
        ".mp4", ".mkv", ".mov", ".mp3", ".ogg", ".flac", ".woff2", ".pdf", ".glb",
    ] {
        if lower.ends_with(ext) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub size: u64,
    pub mtime_ns: u64,
    pub sha256: String,
}

pub type Manifest = BTreeMap<String, FileEntry>;

fn mtime_ns_of(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Checks that the hash cache file, its `.pcompute_meta` parent dir, and workspace grandparent are NOT reparse points (R3-08).
pub fn cache_path_safe(cache_path: &Path) -> bool {
    if cache_path.exists() && is_reparse_point(cache_path) {
        return false;
    }
    if let Some(p) = cache_path.parent() {
        if p.exists() && is_reparse_point(p) {
            return false;
        }
        if let Some(gp) = p.parent() {
            if gp.exists() && is_reparse_point(gp) {
                return false;
            }
        }
    }
    true
}

pub const DEFAULT_SCAN_MEM_BUDGET_BYTES: usize = 16 * 1024 * 1024;

fn charge_scan_mem(used: &mut usize, max_mem: usize, delta: usize) -> Result<(), String> {
    let next = used.saturating_add(delta);
    if next > max_mem {
        return Err(format!(
            "F-LIMIT: workspace manifest scan exceeds {max_mem} bytes memory budget"
        ));
    }
    *used = next;
    Ok(())
}

fn load_hash_cache_bounded(
    cache_path: &Path,
    mem_used: &mut usize,
    max_mem_bytes: usize,
) -> HashMap<String, (u64, u64, String)> {
    let mut map = HashMap::new();
    if !cache_path_safe(cache_path) {
        return map;
    }
    // Cap cache to 1/4 of scan budget and read via hard Read::take (immune to concurrent file growth TOCTOU, R7-04!)
    let cache_cap = max_mem_bytes / 4;
    let max_file_bytes = cache_cap / 8;
    if max_file_bytes < 64 {
        return map;
    }
    let Ok(f) = File::open(cache_path) else {
        return map;
    };
    let mut raw = Vec::new();
    if f.take((max_file_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
        || raw.is_empty()
        || raw.len() > max_file_bytes
    {
        return map;
    }
    let Ok(text) = String::from_utf8(raw) else {
        return map;
    };
    let Ok(J::Obj(entries)) = parse_json_bounded(&text, cache_cap) else {
        return map;
    };
    drop(text);
    let mut cache_mem = 0usize;
    for (rel, val) in entries {
        if let (Some(sz), Some(mt), Some(h)) = (
            val.u64_of("s"),
            val.str_of("m")
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| val.u64_of("m")),
            val.str_of("h"),
        ) {
            // R8-W01: Enforce exact 64-char ASCII hex digest before accepting cache entry
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let entry_bytes = rel.len().saturating_add(h.len()).saturating_add(192);
            if cache_mem.saturating_add(entry_bytes) > cache_cap {
                break;
            }
            cache_mem = cache_mem.saturating_add(entry_bytes);
            map.insert(rel, (sz, mt, h.to_string()));
        }
    }
    *mem_used = mem_used.saturating_add(cache_mem);
    map
}

fn write_json_escaped_str<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
    w.write_all(b"\"")?;
    for c in s.chars() {
        match c {
            '"' => w.write_all(b"\\\"")?,
            '\\' => w.write_all(b"\\\\")?,
            '\n' => w.write_all(b"\\n")?,
            '\r' => w.write_all(b"\\r")?,
            '\t' => w.write_all(b"\\t")?,
            c if (c as u32) < 0x20 => write!(w, "\\u{:04x}", c as u32)?,
            c => {
                let mut buf = [0u8; 4];
                w.write_all(c.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    w.write_all(b"\"")
}

/// Filesystem mtime granularity is at most 2s, so anything modified this recently before a scan
/// could still be rewritten with the same (size, mtime) after being hashed (§4-6).
pub const RACY_WINDOW_NS: u64 = 2_000_000_000;

/// Streams hash cache JSON directly to disk with budget-capped BufWriter (R7-04 + R8-W01: ZERO
/// duplicate AST/String clone!), skipping entries whose mtime is at or after
/// `newest_trusted_mtime_ns`: those were hashed inside the scan's racy window, so a rewrite
/// keeping their (size, mtime) would go unnoticed.
fn save_hash_cache_filtered(
    cache_path: &Path,
    man: &Manifest,
    writer_buf_bytes: usize,
    newest_trusted_mtime_ns: u64,
) {
    if !cache_path_safe(cache_path) || man.len() > MAX_PACK_FILES {
        return;
    }
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
        if is_reparse_point(parent) {
            return;
        }
    }
    let buf_cap = writer_buf_bytes.clamp(1024, 64 * 1024);
    let tmp = cache_path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        PART_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let Ok(f) = OpenOptions::new().write(true).create_new(true).open(&tmp) else {
        // Never remove `tmp` if we did not create it (COS R2-P1).
        return;
    };
    let write_res = (|| -> io::Result<()> {
        let mut w = std::io::BufWriter::with_capacity(buf_cap, f);
        w.write_all(b"{")?;
        let mut wrote_entry = false;
        for (rel, e) in man.iter() {
            if e.mtime_ns >= newest_trusted_mtime_ns {
                continue;
            }
            if wrote_entry {
                w.write_all(b",")?;
            }
            wrote_entry = true;
            write_json_escaped_str(&mut w, rel)?;
            write!(w, ":{{\"s\":{},\"m\":\"{}\",\"h\":", e.size, e.mtime_ns)?;
            write_json_escaped_str(&mut w, &e.sha256)?;
            w.write_all(b"}")?;
        }
        w.write_all(b"}")?;
        w.flush()
    })();
    if write_res.is_ok() {
        if cache_path_safe(cache_path) {
            if atomic_replace_batch(&tmp, cache_path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

/// Incrementally merges newly unpacked file entries into an existing `hash_cache.json`
/// instead of deleting the entire cache on upload. Files written within the racy window are left
/// out, so the next `diff` hashes just those again.
pub fn merge_hash_cache_entries(
    cache_path: &Path,
    updates: &[(String, FileEntry)],
    max_mem_bytes: usize,
) {
    if updates.is_empty() || !cache_path_safe(cache_path) {
        return;
    }
    let mut mem_used = 0usize;
    let existing = load_hash_cache_bounded(cache_path, &mut mem_used, max_mem_bytes);
    let mut merged = Manifest::new();
    for (rel, (size, mtime_ns, sha256)) in existing {
        merged.insert(
            rel,
            FileEntry {
                size,
                mtime_ns,
                sha256,
            },
        );
    }
    for (rel, entry) in updates {
        if merged.len() >= MAX_PACK_FILES && !merged.contains_key(rel) {
            break;
        }
        merged.insert(rel.clone(), entry.clone());
    }
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let trusted = now_ns.saturating_sub(RACY_WINDOW_NS);
    save_hash_cache_filtered(cache_path, &merged, 64 * 1024, trusted);
}

pub fn scan_manifest(
    root: &Path,
    excludes: &[String],
    cache_path: Option<&Path>,
    force_full_hash: bool,
) -> Result<Manifest, String> {
    scan_manifest_bounded(
        root,
        excludes,
        cache_path,
        force_full_hash,
        DEFAULT_SCAN_MEM_BUDGET_BYTES,
    )
}

/// Scans a directory into a `Manifest` while incrementally enforcing `max_mem_bytes` across
/// hash cache entries, directory traversal stack, and manifest entries BEFORE allocation (R6-04).
pub fn scan_manifest_bounded(
    root: &Path,
    excludes: &[String],
    cache_path: Option<&Path>,
    force_full_hash: bool,
    max_mem_bytes: usize,
) -> Result<Manifest, String> {
    if !root.exists() {
        return Ok(Manifest::new());
    }
    let scan_start_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    if is_reparse_point(root) {
        return Err(format!(
            "F-SCOPE: root is a reparse point: {}",
            root.display()
        ));
    }
    let mut mem_used = 0usize;
    // R8-W01: Reserve writer scratch upfront within max_mem_bytes when hash cache saving is active
    let writer_buf = if cache_path.is_some() {
        let wb = (max_mem_bytes / 16).clamp(1024, 64 * 1024);
        if wb < max_mem_bytes {
            charge_scan_mem(&mut mem_used, max_mem_bytes, wb)?;
            wb
        } else {
            0
        }
    } else {
        0
    };
    let cache = match (cache_path, force_full_hash) {
        (Some(p), false) => load_hash_cache_bounded(p, &mut mem_used, max_mem_bytes),
        _ => HashMap::new(),
    };
    let mut man = Manifest::new();

    if root.is_file() {
        let name = root
            .file_name()
            .ok_or("F-INPUT: invalid file name")?
            .to_string_lossy()
            .into_owned();
        if !safe_rel_path(&name) {
            return Err(format!("F-SCOPE: unsafe file name: {name}"));
        }
        let meta = fs::metadata(root).map_err(|e| format!("F-INPUT: {}: {e}", root.display()))?;
        let mt = mtime_ns_of(&meta);
        let h = match cache.get(&name) {
            Some((sz, m, h)) if *sz == meta.len() && *m == mt => h.clone(),
            _ => hex_of_file(root).map_err(|e| format!("F-INPUT: {}: {e}", root.display()))?,
        };
        drop(cache);
        charge_scan_mem(
            &mut mem_used,
            max_mem_bytes,
            name.len().saturating_add(h.len()).saturating_add(192),
        )?;
        man.insert(
            name,
            FileEntry {
                size: meta.len(),
                mtime_ns: mt,
                sha256: h,
            },
        );
        if let Some(cp) = cache_path {
            if writer_buf > 0 {
                save_hash_cache_filtered(
                    cp,
                    &man,
                    writer_buf,
                    scan_start_ns.saturating_sub(RACY_WINDOW_NS),
                );
            }
        }
        return Ok(man);
    }

    let mut stack = vec![root.to_path_buf()];
    let mut pending_hash: Vec<(String, PathBuf, u64, u64)> = Vec::new();
    charge_scan_mem(
        &mut mem_used,
        max_mem_bytes,
        root.as_os_str().len().saturating_add(96),
    )?;
    while let Some(dir) = stack.pop() {
        if is_reparse_point(&dir) {
            continue;
        }
        let rd = fs::read_dir(&dir).map_err(|e| format!("F-INPUT: {}: {e}", dir.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("F-INPUT: {e}"))?;
            let path = ent.path();
            let ft = ent.file_type().map_err(|e| format!("F-INPUT: {e}"))?;
            if ft.is_symlink() || is_reparse_point(&path) {
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.ends_with(".ocpart") {
                continue;
            }
            if ft.is_dir() {
                if excludes.iter().any(|ex| ex.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                charge_scan_mem(
                    &mut mem_used,
                    max_mem_bytes,
                    path.as_os_str().len().saturating_add(96),
                )?;
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| format!("F-INPUT: {e}"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                if !safe_rel_path(&rel) {
                    continue;
                }
                if man.len() + pending_hash.len() >= MAX_PACK_FILES {
                    return Err(format!("F-LIMIT: workspace exceeds {MAX_PACK_FILES} files"));
                }
                charge_scan_mem(
                    &mut mem_used,
                    max_mem_bytes,
                    rel.len().saturating_mul(2).saturating_add(320),
                )?;
                let meta = ent.metadata().map_err(|e| format!("F-INPUT: {e}"))?;
                let sz = meta.len();
                let mt = mtime_ns_of(&meta);
                if let Some((csz, cmt, ch)) = cache.get(&rel) {
                    if *csz == sz && *cmt == mt {
                        man.insert(
                            rel,
                            FileEntry {
                                size: sz,
                                mtime_ns: mt,
                                sha256: ch.clone(),
                            },
                        );
                        continue;
                    }
                }
                pending_hash.push((rel, path, sz, mt));
            }
        }
    }
    let cache_had_len = cache.len();
    drop(cache);
    drop(stack);
    let cache_dirty = !pending_hash.is_empty() || man.len() + pending_hash.len() != cache_had_len;

    if pending_hash.len() >= 4 {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 8)
            .min(pending_hash.len());
        let next_idx = AtomicUsize::new(0);
        let results: Mutex<Vec<(String, FileEntry)>> =
            Mutex::new(Vec::with_capacity(pending_hash.len()));
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut local = Vec::new();
                    loop {
                        if first_err.lock().unwrap().is_some() {
                            break;
                        }
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= pending_hash.len() {
                            break;
                        }
                        let (ref rel, ref path, sz, mt) = pending_hash[i];
                        match hex_of_file_with_buf(path, &mut buf) {
                            Ok(h) => local.push((
                                rel.clone(),
                                FileEntry {
                                    size: sz,
                                    mtime_ns: mt,
                                    sha256: h,
                                },
                            )),
                            Err(e) => {
                                *first_err.lock().unwrap() =
                                    Some(format!("F-INPUT: {}: {e}", path.display()));
                                break;
                            }
                        }
                    }
                    if !local.is_empty() {
                        results.lock().unwrap().extend(local);
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
        for (rel, entry) in results.into_inner().unwrap() {
            man.insert(rel, entry);
        }
    } else if !pending_hash.is_empty() {
        let mut buf = vec![0u8; 64 * 1024];
        for (rel, path, sz, mt) in pending_hash {
            let h = hex_of_file_with_buf(&path, &mut buf)
                .map_err(|e| format!("F-INPUT: {}: {e}", path.display()))?;
            man.insert(
                rel,
                FileEntry {
                    size: sz,
                    mtime_ns: mt,
                    sha256: h,
                },
            );
        }
    }

    if cache_dirty {
        if let Some(cp) = cache_path {
            if writer_buf > 0 {
                save_hash_cache_filtered(
                    cp,
                    &man,
                    writer_buf,
                    scan_start_ns.saturating_sub(RACY_WINDOW_NS),
                );
            }
        }
    }
    Ok(man)
}

pub fn diff_needed(want: &Manifest, have: &Manifest) -> Vec<String> {
    let mut need = Vec::new();
    for (rel, we) in want {
        match have.get(rel) {
            Some(he) if he.size == we.size && he.sha256 == we.sha256 => {}
            _ => need.push(rel.clone()),
        }
    }
    need
}

pub fn manifest_to_json(man: &Manifest) -> J {
    let mut entries = Vec::with_capacity(man.len());
    for (rel, e) in man {
        entries.push((
            rel.clone(),
            J::obj().with("s", J::n(e.size)).with("h", J::s(&e.sha256)),
        ));
    }
    J::Obj(entries)
}

pub fn manifest_from_json(v: &J) -> Result<Manifest, String> {
    let entries = match v {
        J::Obj(o) => o,
        _ => return Err("F-SCHEMA: manifest must be object".into()),
    };
    if entries.len() > MAX_PACK_FILES {
        return Err(format!("F-LIMIT: manifest exceeds {MAX_PACK_FILES} files"));
    }
    let mut man = Manifest::new();
    for (rel, fv) in entries {
        if !safe_rel_path(rel) {
            return Err(format!("F-SCOPE: invalid rel path in manifest: {rel}"));
        }
        let sz = fv.u64_of("s").ok_or("F-SCHEMA: missing file size")?;
        let h = fv.str_of("h").ok_or("F-SCHEMA: missing file sha256")?;
        if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("F-SCHEMA: invalid sha256 for {rel}"));
        }
        man.insert(
            rel.clone(),
            FileEntry {
                size: sz,
                mtime_ns: 0,
                sha256: h.to_ascii_lowercase(),
            },
        );
    }
    Ok(man)
}

#[derive(Debug)]
pub struct PackStats {
    pub files: usize,
    pub raw_bytes: u64,
    pub wire_bytes: u64,
    pub unpacked: Vec<(String, FileEntry)>,
}

/// Grows `out` amortized-O(1) while strictly guaranteeing `out.capacity() <= max_wire_bytes` (R3-06).
fn reserve_bounded(out: &mut Vec<u8>, extra: usize, max_wire_bytes: usize) -> Result<(), String> {
    let need_len = out
        .len()
        .checked_add(extra)
        .ok_or("F-LIMIT: pack wire size overflow")?;
    if need_len > max_wire_bytes {
        return Err(format!(
            "F-LIMIT: pack wire size exceeds {max_wire_bytes} bytes"
        ));
    }
    if need_len > out.capacity() {
        let target = out
            .capacity()
            .saturating_mul(2)
            .max(need_len)
            .min(max_wire_bytes);
        out.try_reserve_exact(target - out.len())
            .map_err(|_| "F-LIMIT: out of memory reserving pack buffer".to_string())?;
    }
    Ok(())
}

/// Packs selected relative paths into an in-memory LZ4-compressed OCPK1 stream,
/// strictly bounding BOTH `out.len()` AND `out.capacity() <= max_wire_bytes` (R2-05, R3-06).
/// Cross-platform safe join of a forward-slash OCPK1 relative path onto a host root directory.
/// Produces `root/a/b` on POSIX and `root\a\b` on Windows without leaking literal backslashes.
pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for seg in rel.replace('\\', "/").split('/') {
        if !seg.is_empty() {
            p.push(seg);
        }
    }
    p
}

fn pack_single_record(
    p: &Path,
    rel: &str,
    entry: &FileEntry,
    buf: &mut [u8],
    out: &mut Vec<u8>,
    max_wire_bytes: usize,
) -> Result<(), String> {
    let mut f = File::open(p).map_err(|e| format!("F-INPUT: {}: {e}", p.display()))?;
    let rel_b = rel.as_bytes();
    let hdr_need = 4 + rel_b.len() + 8 + 64 + 4;
    reserve_bounded(out, hdr_need, max_wire_bytes)?;
    out.extend_from_slice(&(rel_b.len() as u32).to_le_bytes());
    out.extend_from_slice(rel_b);
    out.extend_from_slice(&entry.size.to_le_bytes());
    out.extend_from_slice(entry.sha256.as_bytes());

    let skip_comp = is_already_compressed_ext(rel);
    let expected_chunks = if entry.size == 0 {
        0u32
    } else {
        entry.size.div_ceil(CHUNK_SIZE as u64) as u32
    };
    out.extend_from_slice(&expected_chunks.to_le_bytes());

    let mut remaining = entry.size;
    let mut chunks_written = 0u32;
    while remaining > 0 {
        let want = (remaining as usize).min(CHUNK_SIZE);
        f.read_exact(&mut buf[..want])
            .map_err(|e| format!("F-INPUT: file changed while packing {}: {e}", p.display()))?;
        let slice = &buf[..want];
        let comp_buf: Vec<u8>;
        let (flag, payload): (u8, &[u8]) = if !skip_comp && want >= 64 {
            comp_buf = compress_block(slice);
            if comp_buf.len() + 16 < want {
                (1, &comp_buf)
            } else {
                (0, slice)
            }
        } else {
            (0, slice)
        };
        let chunk_need = 9 + payload.len();
        reserve_bounded(out, chunk_need, max_wire_bytes)?;
        out.push(flag);
        out.extend_from_slice(&(want as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        remaining -= want as u64;
        chunks_written += 1;
    }
    if chunks_written != expected_chunks {
        return Err("F-INTERNAL: chunk count mismatch".into());
    }
    Ok(())
}

pub fn pack_files_to_vec(
    root: &Path,
    rels: &[String],
    man: &Manifest,
    max_wire_bytes: usize,
) -> Result<(Vec<u8>, PackStats), String> {
    if rels.len() > MAX_PACK_FILES {
        return Err(format!("F-LIMIT: file count exceeds {MAX_PACK_FILES}"));
    }
    let single_file = root.is_file();
    let mut raw_bytes = 0u64;
    let mut tasks: Vec<(PathBuf, &str, &FileEntry)> = Vec::with_capacity(rels.len());

    for rel in rels {
        if !safe_rel_path(rel) {
            return Err(format!("F-SCOPE: invalid rel path {rel}"));
        }
        let entry = man
            .get(rel)
            .ok_or_else(|| format!("F-INPUT: rel missing in manifest: {rel}"))?;
        if entry.size > MAX_SINGLE_FILE_BYTES {
            return Err(format!("F-LIMIT: file too large: {rel}"));
        }
        raw_bytes = raw_bytes
            .checked_add(entry.size)
            .ok_or("F-LIMIT: total pack size overflow")?;
        if raw_bytes > MAX_TOTAL_UNPACK_BYTES {
            return Err("F-LIMIT: total pack size exceeds quota".into());
        }
        let p: PathBuf = if single_file {
            if is_reparse_point(root) {
                return Err(format!("F-SCOPE: reparse point: {}", root.display()));
            }
            root.to_path_buf()
        } else {
            ensure_no_reparse_in_tree(root, rel)?;
            join_rel(root, rel)
        };
        tasks.push((p, rel.as_str(), entry));
    }

    let init_cap = (64 * 1024).min(max_wire_bytes);
    let mut out = Vec::new();
    out.try_reserve_exact(init_cap)
        .map_err(|_| "F-LIMIT: out of memory initializing pack buffer".to_string())?;
    reserve_bounded(&mut out, 9, max_wire_bytes)?;
    out.extend_from_slice(OCPK_MAGIC);
    out.extend_from_slice(&(rels.len() as u32).to_le_bytes());

    if tasks.len() >= 4 && !single_file {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 8)
            .min(tasks.len());
        let next_idx = AtomicUsize::new(0);
        let packed_slots: Mutex<Vec<Option<Vec<u8>>>> = Mutex::new(vec![None; tasks.len()]);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = vec![0u8; CHUNK_SIZE];
                    loop {
                        if first_err.lock().unwrap().is_some() {
                            break;
                        }
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        if i >= tasks.len() {
                            break;
                        }
                        let (ref p, rel, entry) = tasks[i];
                        let mut rec =
                            Vec::with_capacity((entry.size as usize).min(64 * 1024) + 128);
                        match pack_single_record(p, rel, entry, &mut buf, &mut rec, max_wire_bytes)
                        {
                            Ok(()) => {
                                packed_slots.lock().unwrap()[i] = Some(rec);
                            }
                            Err(e) => {
                                *first_err.lock().unwrap() = Some(e);
                                break;
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
        let slots = packed_slots.into_inner().unwrap();
        let total_rec_bytes: usize = slots
            .iter()
            .map(|o| o.as_ref().map(|v| v.len()).unwrap_or(0))
            .sum();
        reserve_bounded(&mut out, total_rec_bytes, max_wire_bytes)?;
        for rec in slots.into_iter().flatten() {
            out.extend_from_slice(&rec);
        }
    } else {
        let mut buf = vec![0u8; CHUNK_SIZE];
        for (p, rel, entry) in tasks {
            pack_single_record(&p, rel, entry, &mut buf, &mut out, max_wire_bytes)?;
        }
    }

    let wire_bytes = out.len() as u64;
    Ok((
        out,
        PackStats {
            files: rels.len(),
            raw_bytes,
            wire_bytes,
            unpacked: Vec::new(),
        },
    ))
}

fn read_u32_le<R: Read>(r: &mut R) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)
        .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated u32: {e}"))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)
        .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated u64: {e}"))?;
    Ok(u64::from_le_bytes(b))
}

/// Computes strict unpack byte budget respecting headroom & concurrent volume reservations (R2-10).
pub fn strict_unpack_budget(free_mb: u64, already_reserved_bytes: u64) -> Result<u64, String> {
    if free_mb <= MIN_UNPACK_DISK_HEADROOM_MB {
        return Err(format!(
            "F-GATE-DISK: insufficient disk headroom ({free_mb}MB <= {MIN_UNPACK_DISK_HEADROOM_MB}MB)"
        ));
    }
    let avail_above_headroom = (free_mb - MIN_UNPACK_DISK_HEADROOM_MB).saturating_mul(1024 * 1024);
    let net = avail_above_headroom.saturating_sub(already_reserved_bytes);
    if net == 0 {
        return Err("F-GATE-DISK: volume disk budget exhausted by concurrent unpacks".into());
    }
    Ok(MAX_TOTAL_UNPACK_BYTES.min(net))
}

/// Serialized disk headroom reservation guard (R3-07):
/// Measures `free_disk_mb` INSIDE `DISK_BUDGET_LOCK` together with `*reserved`, and releases
/// each file's reservation immediately once flushed onto disk (eliminating stale-measurement races
/// and double-counting).
struct DiskReserveGuard(u64);
impl DiskReserveGuard {
    fn new() -> Self {
        Self(0)
    }
    fn reserve_more(&mut self, dest_root: &Path, add_bytes: u64) -> Result<(), String> {
        let mut reserved = DISK_BUDGET_LOCK.lock().unwrap();
        let free_mb = free_disk_mb(&dest_root.to_string_lossy())
            .map(|d| d.0)
            .unwrap_or(0);
        let budget = strict_unpack_budget(free_mb, *reserved)?;
        if add_bytes > budget {
            return Err(format!(
                "F-GATE-DISK: file ({add_bytes}B) exceeds strict disk headroom budget ({budget}B)"
            ));
        }
        *reserved = reserved
            .checked_add(add_bytes)
            .ok_or("F-LIMIT: disk reservation overflow")?;
        self.0 = self.0.saturating_add(add_bytes);
        Ok(())
    }
    fn release_written(&mut self, written_bytes: u64) {
        let rel = written_bytes.min(self.0);
        if rel > 0 {
            let mut reserved = DISK_BUDGET_LOCK.lock().unwrap();
            *reserved = reserved.saturating_sub(rel);
            self.0 -= rel;
        }
    }
}
impl Drop for DiskReserveGuard {
    fn drop(&mut self) {
        if self.0 > 0 {
            let mut reserved = DISK_BUDGET_LOCK.lock().unwrap();
            *reserved = reserved.saturating_sub(self.0);
            self.0 = 0;
        }
    }
}

pub fn unpack_stream<R: Read>(mut r: R, dest_root: &Path) -> Result<PackStats, String> {
    let mut magic = [0u8; 5];
    r.read_exact(&mut magic)
        .map_err(|e| format!("F-PAYLOAD-INTEGRITY: missing magic: {e}"))?;
    if &magic != OCPK_MAGIC {
        return Err("F-PAYLOAD-INTEGRITY: bad OCPK1 magic".into());
    }
    let file_count = read_u32_le(&mut r)? as usize;
    if file_count > MAX_PACK_FILES {
        return Err(format!(
            "F-LIMIT: file_count {file_count} > {MAX_PACK_FILES}"
        ));
    }
    fs::create_dir_all(dest_root)
        .map_err(|e| format!("F-IO: mkdir {}: {e}", dest_root.display()))?;
    if is_reparse_point(dest_root) {
        return Err(format!(
            "F-SCOPE: dest_root is reparse point: {}",
            dest_root.display()
        ));
    }

    let mut disk_guard = DiskReserveGuard::new();
    let mut total_raw = 0u64;
    let mut wire_bytes = 9u64;
    let mut wire_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_rels: HashSet<String> = HashSet::with_capacity(file_count);
    let mut unpacked: Vec<(String, FileEntry)> = Vec::with_capacity(file_count);

    for _ in 0..file_count {
        let rel_len = read_u32_le(&mut r)? as usize;
        if rel_len == 0 || rel_len > 1024 {
            return Err("F-PAYLOAD-INTEGRITY: invalid rel_len".into());
        }
        let mut rel_b = vec![0u8; rel_len];
        r.read_exact(&mut rel_b)
            .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated rel: {e}"))?;
        let rel = String::from_utf8(rel_b)
            .map_err(|_| "F-PAYLOAD-INTEGRITY: non-UTF8 rel path".to_string())?;
        if !safe_rel_path(&rel) {
            return Err(format!("F-SCOPE: forbidden path in stream: {rel}"));
        }
        let dedup_key = if cfg!(windows) {
            rel.replace('\\', "/").to_ascii_lowercase()
        } else {
            rel.replace('\\', "/")
        };
        if !seen_rels.insert(dedup_key) {
            return Err(format!(
                "F-PAYLOAD-INTEGRITY: duplicate path in stream: {rel}"
            ));
        }
        let raw_size = read_u64_le(&mut r)?;
        if raw_size > MAX_SINGLE_FILE_BYTES {
            return Err(format!("F-LIMIT: file {rel} exceeds single-file cap"));
        }
        let projected = total_raw
            .checked_add(raw_size)
            .ok_or("F-LIMIT: cumulative unpack size overflow")?;
        if projected > MAX_TOTAL_UNPACK_BYTES {
            return Err(format!(
                "F-LIMIT: cumulative unpack size {projected} exceeds cap {MAX_TOTAL_UNPACK_BYTES}"
            ));
        }
        // Round up to 4 KiB NTFS allocation cluster boundary (including 0-byte metadata overhead, R4-W04)
        let reserve_sz = raw_size.max(4096).div_ceil(4096).saturating_mul(4096);
        disk_guard.reserve_more(dest_root, reserve_sz)?;

        let mut hex_b = [0u8; 64];
        r.read_exact(&mut hex_b)
            .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated sha256: {e}"))?;
        let expected_sha = std::str::from_utf8(&hex_b)
            .map_err(|_| "F-PAYLOAD-INTEGRITY: non-ASCII sha256".to_string())?
            .to_ascii_lowercase();
        let chunk_count = read_u32_le(&mut r)?;
        if chunk_count > MAX_CHUNKS_PER_FILE {
            return Err(format!(
                "F-LIMIT: chunk_count {chunk_count} > {MAX_CHUNKS_PER_FILE}"
            ));
        }
        wire_bytes += 4 + rel_len as u64 + 8 + 64 + 4;

        ensure_no_reparse_in_tree(dest_root, &rel)?;
        let target = join_rel(dest_root, &rel);
        if let Some(parent) = target.parent() {
            if !touched_dirs.contains(parent) {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("F-IO: mkdir {}: {e}", parent.display()))?;
                ensure_no_reparse_in_tree(dest_root, &rel)?;
                touched_dirs.insert(parent.to_path_buf());
            }
        }

        let seq = PART_SEQ.fetch_add(1, Ordering::Relaxed);
        let part = target.with_file_name(format!(
            "{}.{}.{}.ocpart",
            target
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            std::process::id(),
            seq
        ));

        let write_res: Result<(), String> = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part)
                .map_err(|e| format!("F-IO: create_new {}: {e}", part.display()))?;
            let mut hasher = Sha256::new();
            let mut got_bytes = 0u64;

            for _ in 0..chunk_count {
                let mut flag_b = [0u8; 1];
                r.read_exact(&mut flag_b)
                    .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated flag: {e}"))?;
                let raw_chunk_len = read_u32_le(&mut r)? as usize;
                let wire_chunk_len = read_u32_le(&mut r)? as usize;
                if raw_chunk_len > CHUNK_SIZE * 2 || wire_chunk_len > CHUNK_SIZE * 2 {
                    return Err("F-PAYLOAD-INTEGRITY: oversized chunk".into());
                }
                let next_got = got_bytes
                    .checked_add(raw_chunk_len as u64)
                    .ok_or("F-LIMIT: file size overflow")?;
                if next_got > raw_size {
                    return Err(format!(
                        "F-PAYLOAD-INTEGRITY: chunk sum {next_got} exceeds declared raw_size {raw_size} for {rel}"
                    ));
                }
                wire_buf.resize(wire_chunk_len, 0);
                r.read_exact(&mut wire_buf[..wire_chunk_len])
                    .map_err(|e| format!("F-PAYLOAD-INTEGRITY: truncated chunk body: {e}"))?;
                wire_bytes += 9 + wire_chunk_len as u64;

                let decomp_buf: Vec<u8>;
                let plain: &[u8] = match flag_b[0] {
                    0 => {
                        if wire_chunk_len != raw_chunk_len {
                            return Err("F-PAYLOAD-INTEGRITY: raw chunk length mismatch".into());
                        }
                        &wire_buf[..wire_chunk_len]
                    }
                    1 => {
                        decomp_buf = decompress_block(&wire_buf[..wire_chunk_len], raw_chunk_len)?;
                        &decomp_buf
                    }
                    other => return Err(format!("F-PAYLOAD-INTEGRITY: unknown flag {other}")),
                };
                hasher.update(plain);
                f.write_all(plain)
                    .map_err(|e| format!("F-IO: write {}: {e}", part.display()))?;
                got_bytes = next_got;
            }
            f.flush()
                .map_err(|e| format!("F-IO: flush {}: {e}", part.display()))?;
            drop(f);

            if got_bytes != raw_size {
                return Err(format!(
                    "F-PAYLOAD-INTEGRITY: size mismatch for {rel} ({got_bytes} != {raw_size})"
                ));
            }
            if hasher.hex() != expected_sha {
                return Err(format!("F-PAYLOAD-INTEGRITY: sha256 mismatch for {rel}"));
            }
            ensure_no_reparse_in_tree(dest_root, &rel)?;
            if target.exists() && is_reparse_point(&target) {
                return Err(format!("F-SCOPE: target is reparse point: {rel}"));
            }
            atomic_replace_batch(&part, &target)?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
        if let Ok(meta) = fs::metadata(&target) {
            unpacked.push((
                rel,
                FileEntry {
                    size: raw_size,
                    mtime_ns: mtime_ns_of(&meta),
                    sha256: expected_sha,
                },
            ));
        }
        disk_guard.release_written(reserve_sz);
        total_raw = projected;
    }

    if !touched_dirs.is_empty() {
        let dirs_vec: Vec<PathBuf> = touched_dirs.into_iter().collect();
        sync_dirs(&dirs_vec)?;
    }

    Ok(PackStats {
        files: file_count,
        raw_bytes: total_raw,
        wire_bytes,
        unpacked,
    })
}

/// Zero-copy indexed, multi-threaded OCPK1 unpacker for in-memory upload/pull buffers.
/// Pass 1 validates all headers, reserves batch disk headroom ONCE (`statvfs` x1), and creates/verifies
/// unique parent dirs ONCE (`openat` x1 per dir). Pass 2 runs LZ4 decompression, SHA-256 verification,
/// `.ocpart` write, and atomic rename in parallel across CPU cores. Pass 3 fsyncs unique dirs once.
pub fn unpack_slice(data: &[u8], dest_root: &Path) -> Result<PackStats, String> {
    if data.len() < 9 {
        return Err("F-PAYLOAD-INTEGRITY: truncated OCPK1 header".into());
    }
    if &data[0..5] != OCPK_MAGIC {
        return Err("F-PAYLOAD-INTEGRITY: bad OCPK1 magic".into());
    }
    let file_count = u32::from_le_bytes([data[5], data[6], data[7], data[8]]) as usize;
    if file_count > MAX_PACK_FILES {
        return Err(format!(
            "F-LIMIT: file_count {file_count} > {MAX_PACK_FILES}"
        ));
    }
    if file_count < 4 {
        return unpack_stream(std::io::Cursor::new(data), dest_root);
    }
    fs::create_dir_all(dest_root)
        .map_err(|e| format!("F-IO: mkdir {}: {e}", dest_root.display()))?;
    if is_reparse_point(dest_root) {
        return Err(format!(
            "F-SCOPE: dest_root is reparse point: {}",
            dest_root.display()
        ));
    }

    struct IndexedFile<'a> {
        rel: String,
        target: PathBuf,
        raw_size: u64,
        expected_sha: String,
        chunks: Vec<(u8, usize, &'a [u8])>,
    }

    let mut pos = 9usize;
    let take = |pos: &mut usize, n: usize, label: &str| -> Result<&[u8], String> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| format!("F-PAYLOAD-INTEGRITY: offset overflow at {label}"))?;
        if end > data.len() {
            return Err(format!("F-PAYLOAD-INTEGRITY: truncated {label}"));
        }
        let s = &data[*pos..end];
        *pos = end;
        Ok(s)
    };

    let mut items: Vec<IndexedFile<'_>> = Vec::with_capacity(file_count);
    let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_rels: HashSet<String> = HashSet::with_capacity(file_count);
    let mut total_raw = 0u64;
    let mut total_reserve = 0u64;

    // Pass 1: Zero-copy parse, quota validation, deduplicated dir creation & symlink verification
    for _ in 0..file_count {
        let b4 = take(&mut pos, 4, "rel_len")?;
        let rel_len = u32::from_le_bytes([b4[0], b4[1], b4[2], b4[3]]) as usize;
        if rel_len == 0 || rel_len > 1024 {
            return Err("F-PAYLOAD-INTEGRITY: invalid rel_len".into());
        }
        let rel_b = take(&mut pos, rel_len, "rel")?;
        let rel = std::str::from_utf8(rel_b)
            .map_err(|_| "F-PAYLOAD-INTEGRITY: non-UTF8 rel path".to_string())?
            .to_string();
        if !safe_rel_path(&rel) {
            return Err(format!("F-SCOPE: forbidden path in stream: {rel}"));
        }
        let dedup_key = if cfg!(windows) {
            rel.replace('\\', "/").to_ascii_lowercase()
        } else {
            rel.replace('\\', "/")
        };
        if !seen_rels.insert(dedup_key) {
            return Err(format!(
                "F-PAYLOAD-INTEGRITY: duplicate path in stream: {rel}"
            ));
        }
        let b8 = take(&mut pos, 8, "raw_size")?;
        let raw_size = u64::from_le_bytes([b8[0], b8[1], b8[2], b8[3], b8[4], b8[5], b8[6], b8[7]]);
        if raw_size > MAX_SINGLE_FILE_BYTES {
            return Err(format!("F-LIMIT: file {rel} exceeds single-file cap"));
        }
        total_raw = total_raw
            .checked_add(raw_size)
            .ok_or("F-LIMIT: cumulative unpack size overflow")?;
        if total_raw > MAX_TOTAL_UNPACK_BYTES {
            return Err(format!(
                "F-LIMIT: cumulative unpack size {total_raw} exceeds cap {MAX_TOTAL_UNPACK_BYTES}"
            ));
        }
        let reserve_sz = raw_size.max(4096).div_ceil(4096).saturating_mul(4096);
        total_reserve = total_reserve
            .checked_add(reserve_sz)
            .ok_or("F-LIMIT: disk reservation overflow")?;

        let hex_b = take(&mut pos, 64, "sha256")?;
        let expected_sha = std::str::from_utf8(hex_b)
            .map_err(|_| "F-PAYLOAD-INTEGRITY: non-ASCII sha256".to_string())?
            .to_ascii_lowercase();
        let cc_b = take(&mut pos, 4, "chunk_count")?;
        let chunk_count = u32::from_le_bytes([cc_b[0], cc_b[1], cc_b[2], cc_b[3]]);
        if chunk_count > MAX_CHUNKS_PER_FILE {
            return Err(format!(
                "F-LIMIT: chunk_count {chunk_count} > {MAX_CHUNKS_PER_FILE}"
            ));
        }

        let mut chunks = Vec::with_capacity(chunk_count as usize);
        let mut got_bytes = 0u64;
        for _ in 0..chunk_count {
            let flag = take(&mut pos, 1, "flag")?[0];
            let rc_b = take(&mut pos, 4, "raw_chunk_len")?;
            let wc_b = take(&mut pos, 4, "wire_chunk_len")?;
            let raw_chunk_len = u32::from_le_bytes([rc_b[0], rc_b[1], rc_b[2], rc_b[3]]) as usize;
            let wire_chunk_len = u32::from_le_bytes([wc_b[0], wc_b[1], wc_b[2], wc_b[3]]) as usize;
            if raw_chunk_len > CHUNK_SIZE * 2 || wire_chunk_len > CHUNK_SIZE * 2 {
                return Err("F-PAYLOAD-INTEGRITY: oversized chunk".into());
            }
            got_bytes = got_bytes
                .checked_add(raw_chunk_len as u64)
                .ok_or("F-LIMIT: file size overflow")?;
            if got_bytes > raw_size {
                return Err(format!(
                    "F-PAYLOAD-INTEGRITY: chunk sum {got_bytes} exceeds declared raw_size {raw_size} for {rel}"
                ));
            }
            let payload = take(&mut pos, wire_chunk_len, "chunk body")?;
            chunks.push((flag, raw_chunk_len, payload));
        }
        if got_bytes != raw_size {
            return Err(format!(
                "F-PAYLOAD-INTEGRITY: size mismatch for {rel} ({got_bytes} != {raw_size})"
            ));
        }

        let target = join_rel(dest_root, &rel);
        if let Some(parent) = target.parent() {
            if !touched_dirs.contains(parent) {
                ensure_no_reparse_in_tree(dest_root, &rel)?;
                fs::create_dir_all(parent)
                    .map_err(|e| format!("F-IO: mkdir {}: {e}", parent.display()))?;
                ensure_no_reparse_in_tree(dest_root, &rel)?;
                touched_dirs.insert(parent.to_path_buf());
            }
        }
        items.push(IndexedFile {
            rel,
            target,
            raw_size,
            expected_sha,
            chunks,
        });
    }

    let mut disk_guard = DiskReserveGuard::new();
    disk_guard.reserve_more(dest_root, total_reserve)?;

    // Pass 2: Parallel LZ4 decompress + SHA-256 verify + .ocpart write + atomic rename
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 6)
        .min(items.len());
    let next_idx = AtomicUsize::new(0);
    let unpacked_out: Mutex<Vec<(String, FileEntry)>> = Mutex::new(Vec::with_capacity(items.len()));
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let pid = std::process::id();

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                let mut local_unpacked = Vec::new();
                loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let item = &items[i];
                    let seq = PART_SEQ.fetch_add(1, Ordering::Relaxed);
                    let part = item.target.with_file_name(format!(
                        "{}.{}.{}.ocpart",
                        item.target
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        pid,
                        seq
                    ));
                    let res: Result<(), String> = (|| {
                        let mut f = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&part)
                            .map_err(|e| format!("F-IO: create_new {}: {e}", part.display()))?;
                        let mut hasher = Sha256::new();
                        for &(flag, raw_chunk_len, payload) in &item.chunks {
                            let decomp_buf: Vec<u8>;
                            let plain: &[u8] = match flag {
                                0 => {
                                    if payload.len() != raw_chunk_len {
                                        return Err(
                                            "F-PAYLOAD-INTEGRITY: raw chunk length mismatch".into(),
                                        );
                                    }
                                    payload
                                }
                                1 => {
                                    decomp_buf = decompress_block(payload, raw_chunk_len)?;
                                    &decomp_buf
                                }
                                other => {
                                    return Err(format!(
                                        "F-PAYLOAD-INTEGRITY: unknown flag {other}"
                                    ))
                                }
                            };
                            hasher.update(plain);
                            f.write_all(plain)
                                .map_err(|e| format!("F-IO: write {}: {e}", part.display()))?;
                        }
                        f.flush()
                            .map_err(|e| format!("F-IO: flush {}: {e}", part.display()))?;
                        drop(f);

                        if hasher.hex() != item.expected_sha {
                            return Err(format!(
                                "F-PAYLOAD-INTEGRITY: sha256 mismatch for {}",
                                item.rel
                            ));
                        }
                        if item.target.exists() && is_reparse_point(&item.target) {
                            return Err(format!("F-SCOPE: target is reparse point: {}", item.rel));
                        }
                        atomic_replace_batch(&part, &item.target)?;
                        Ok(())
                    })();
                    if let Err(e) = res {
                        let _ = fs::remove_file(&part);
                        *first_err.lock().unwrap() = Some(e);
                        break;
                    }
                    if let Ok(meta) = fs::metadata(&item.target) {
                        local_unpacked.push((
                            item.rel.clone(),
                            FileEntry {
                                size: item.raw_size,
                                mtime_ns: mtime_ns_of(&meta),
                                sha256: item.expected_sha.clone(),
                            },
                        ));
                    }
                }
                if !local_unpacked.is_empty() {
                    unpacked_out.lock().unwrap().extend(local_unpacked);
                }
            });
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }

    if !touched_dirs.is_empty() {
        let dirs_vec: Vec<PathBuf> = touched_dirs.into_iter().collect();
        sync_dirs(&dirs_vec)?;
    }

    Ok(PackStats {
        files: file_count,
        raw_bytes: total_raw,
        wire_bytes: pos as u64,
        unpacked: unpacked_out.into_inner().unwrap(),
    })
}

/// Bounded line reader with optional absolute wall-clock deadline (blocks Slowloris, R2-04).
pub fn read_line_bounded<R: BufRead>(
    r: &mut R,
    max_bytes: usize,
    sock: Option<&TcpStream>,
    abs_deadline: Option<Instant>,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        if let Some(dl) = abs_deadline {
            let now = Instant::now();
            if now >= dl {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "absolute header deadline exceeded",
                ));
            }
            if let Some(s) = sock {
                let _ =
                    s.set_read_timeout(Some(dl.duration_since(now).max(Duration::from_millis(10))));
            }
        }
        let avail = match r.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            got => got?,
        };
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before newline",
            ));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP line exceeds max_bytes",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            r.consume(take);
            break;
        } else {
            let take = avail.len();
            if buf.len() + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP line exceeds max_bytes",
                ));
            }
            buf.extend_from_slice(avail);
            r.consume(take);
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))
}

/// Strict HTTP header parser: rejects ANY duplicate Content-Length (even identical values),
/// non-numeric Content-Length, and unsupported Transfer-Encoding (P1-13 / R2 §4).
fn parse_headers_strict<R: BufRead>(
    r: &mut R,
    initial_bytes: usize,
    sock: Option<&TcpStream>,
    abs_deadline: Option<Instant>,
) -> io::Result<(HashMap<String, String>, usize)> {
    let mut headers = HashMap::new();
    let mut total_hdr = initial_bytes;
    let mut count = 0usize;
    let mut content_length: Option<usize> = None;

    loop {
        let Some(hl) = read_line_bounded(r, MAX_LINE_BYTES, sock, abs_deadline)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF in headers",
            ));
        };
        total_hdr += hl.len();
        if total_hdr > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        let t = hl.trim_end_matches(&['\r', '\n'][..]);
        if t.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADER_COUNT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many headers",
            ));
        }
        let Some((k_raw, v_raw)) = t.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed header",
            ));
        };
        let k = k_raw.trim().to_ascii_lowercase();
        let v = v_raw.trim().to_string();
        if k == "transfer-encoding" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Transfer-Encoding not supported",
            ));
        }
        if k == "content-length" {
            if content_length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Content-Length header rejected",
                ));
            }
            if !v.bytes().all(|b| b.is_ascii_digit()) || v.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Content-Length",
                ));
            }
            let parsed = v.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Content-Length overflow")
            })?;
            content_length = Some(parsed);
        }
        headers.insert(k, v);
    }

    Ok((headers, content_length.unwrap_or(0)))
}

pub struct HttpHead {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub content_length: usize,
}

pub fn read_http_head<R: BufRead>(
    r: &mut R,
    sock: Option<&TcpStream>,
    abs_deadline: Option<Instant>,
) -> io::Result<Option<HttpHead>> {
    let Some(line) = read_line_bounded(r, MAX_LINE_BYTES, sock, abs_deadline)? else {
        return Ok(None);
    };
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = trimmed.split_whitespace();
    let (Some(method), Some(path), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad request line",
        ));
    };
    if !ver.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported HTTP version",
        ));
    }
    let (headers, content_length) = parse_headers_strict(r, line.len(), sock, abs_deadline)?;
    Ok(Some(HttpHead {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        content_length,
    }))
}

pub fn read_http_body<R: Read>(r: &mut R, len: usize) -> io::Result<Vec<u8>> {
    let mut body = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut body)?;
    }
    Ok(body)
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub fn write_http_response<W: Write>(
    w: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    if body.len() <= 64 * 1024 {
        let mut frame = Vec::with_capacity(hdr.len() + body.len());
        frame.extend_from_slice(hdr.as_bytes());
        frame.extend_from_slice(body);
        w.write_all(&frame)?;
    } else {
        w.write_all(hdr.as_bytes())?;
        w.write_all(body)?;
    }
    w.flush()
}

pub fn send_http_request<W: Write, R: BufRead>(
    writer: &mut W,
    reader: &mut R,
    method: &str,
    path: &str,
    token: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<HttpResponse> {
    let hdr = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    if body.is_empty() {
        writer.write_all(hdr.as_bytes())?;
    } else if body.len() <= 64 * 1024 {
        let mut frame = Vec::with_capacity(hdr.len() + body.len());
        frame.extend_from_slice(hdr.as_bytes());
        frame.extend_from_slice(body);
        writer.write_all(&frame)?;
    } else {
        writer.write_all(hdr.as_bytes())?;
        writer.write_all(body)?;
    }
    writer.flush()?;

    let Some(status_line) = read_line_bounded(reader, MAX_LINE_BYTES, None, None)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty response",
        ));
    };
    let mut sp = status_line.split_whitespace();
    let ver = sp.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad status version",
        ));
    }
    let status: u16 = sp
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad status code"))?;

    let (headers, cl) = parse_headers_strict(reader, status_line.len(), None, None)?;
    if cl > MAX_RESPONSE_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response exceeds MAX_RESPONSE_BODY_BYTES",
        ));
    }
    let mut rbody = vec![0u8; cl];
    if cl > 0 {
        reader.read_exact(&mut rbody)?;
    }
    Ok(HttpResponse {
        status,
        headers,
        body: rbody,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    /// A socket with a read timeout reports a signal as an error instead of reading on.
    #[test]
    fn an_interrupted_read_does_not_end_the_connection() {
        struct Signalled<'a>(&'a [u8], bool);
        impl Read for Signalled<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let n = buf.len().min(3);
                self.0.read(&mut buf[..n])
            }
        }
        let mut r = BufReader::new(Signalled(b"HTTP/1.1 200 OK\r\nrest", false));
        let line = read_line_bounded(&mut r, 100, None, None).unwrap();
        assert_eq!(line.as_deref(), Some("HTTP/1.1 200 OK\r\n"));
    }

    #[test]
    fn pack_unpack_roundtrip_with_korean_and_lz4_compression() {
        let base = std::env::temp_dir().join(format!("pcompute_ocpk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("한글 폴더")).unwrap();
        let big = "{\"metric\":0.99,\"status\":\"ok\",\"msg\":\"hello\"}\n".repeat(5000);
        fs::write(src.join("big.json"), &big).unwrap();
        fs::write(src.join("한글 폴더").join("메모 — 판1.txt"), "가나다라\n").unwrap();
        fs::write(src.join("empty.bin"), b"").unwrap();

        let man = scan_manifest(&src, &[], None, true).unwrap();
        assert_eq!(man.len(), 3);
        let rels: Vec<String> = man.keys().cloned().collect();
        let (wire, pstats) = pack_files_to_vec(&src, &rels, &man, MAX_UPLOAD_BODY_BYTES).unwrap();
        assert!(pstats.wire_bytes * 5 < pstats.raw_bytes);

        let ustats = unpack_stream(Cursor::new(&wire), &dst).unwrap();
        assert_eq!(ustats.files, 3);
        assert_eq!(ustats.raw_bytes, pstats.raw_bytes);

        let man2 = scan_manifest(&dst, &[], None, true).unwrap();
        assert!(diff_needed(&man, &man2).is_empty());

        let mut corrupt = wire.clone();
        let last = corrupt.len() - 5;
        corrupt[last] ^= 0xff;
        assert!(unpack_stream(Cursor::new(&corrupt), &base.join("bad")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parallel_pack_and_unpack_slice_roundtrip_and_corruption_check() {
        let base = std::env::temp_dir().join(format!("pcompute_par_ocpk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("nested/한글")).unwrap();
        let payload = "{\"k\":\"val\",\"nums\":[1,2,3,4,5,6,7,8]}\n".repeat(400);
        for i in 0..16 {
            let p = if i % 2 == 0 {
                src.join(format!("f_{i:02}.json"))
            } else {
                src.join("nested/한글").join(format!("문서_{i:02}.txt"))
            };
            fs::write(&p, format!("{payload}// id={i}")).unwrap();
        }
        let cache_file = base.join("client.cache.json");
        let man = scan_manifest(&src, &[], Some(&cache_file), false).unwrap();
        assert_eq!(man.len(), 16);
        assert!(cache_file.exists());
        // Second scan hits 100% cache cleanly
        let man_cached = scan_manifest(&src, &[], Some(&cache_file), false).unwrap();
        assert!(diff_needed(&man, &man_cached).is_empty());

        let rels: Vec<String> = man.keys().cloned().collect();
        let (wire, pstats) = pack_files_to_vec(&src, &rels, &man, MAX_UPLOAD_BODY_BYTES).unwrap();
        let ustats = unpack_slice(&wire, &dst).unwrap();
        assert_eq!(ustats.files, 16);
        assert_eq!(ustats.unpacked.len(), 16);
        assert_eq!(ustats.raw_bytes, pstats.raw_bytes);

        let man2 = scan_manifest(&dst, &[], None, true).unwrap();
        assert!(diff_needed(&man, &man2).is_empty());

        // Corrupt a byte in the last payload chunk -> parallel unpack MUST reject!
        let mut corrupt = wire.clone();
        let last = corrupt.len() - 3;
        corrupt[last] ^= 0x55;
        assert!(unpack_slice(&corrupt, &base.join("bad_par")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn strict_http_rejects_all_duplicate_cl_and_bad_framing() {
        // Identical duplicate Content-Length MUST ALSO be rejected (R2 §4)
        let dup_same =
            b"POST /v1/health HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
        assert!(
            read_http_head(&mut BufReader::new(Cursor::new(&dup_same[..])), None, None).is_err()
        );

        let dup_diff =
            b"POST /v1/health HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
        assert!(
            read_http_head(&mut BufReader::new(Cursor::new(&dup_diff[..])), None, None).is_err()
        );

        let bad_cl = b"POST /v1/health HTTP/1.1\r\nContent-Length: abc\r\n\r\n";
        assert!(read_http_head(&mut BufReader::new(Cursor::new(&bad_cl[..])), None, None).is_err());

        let te = b"POST /v1/health HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(read_http_head(&mut BufReader::new(Cursor::new(&te[..])), None, None).is_err());

        let huge = vec![b'A'; MAX_LINE_BYTES + 100];
        assert!(read_http_head(&mut BufReader::new(Cursor::new(&huge[..])), None, None).is_err());
    }

    #[test]
    fn strict_disk_headroom_never_allows_below_1024mb() {
        assert!(strict_unpack_budget(1024, 0).is_err());
        assert_eq!(strict_unpack_budget(1050, 0).unwrap(), 26 * 1024 * 1024);
        assert_eq!(
            strict_unpack_budget(1050, 20 * 1024 * 1024).unwrap(),
            6 * 1024 * 1024
        );
        assert!(strict_unpack_budget(1050, 26 * 1024 * 1024).is_err());
    }

    #[test]
    fn ocpk_rejects_file_count_bomb() {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(OCPK_MAGIC);
        bomb.extend_from_slice(&(MAX_PACK_FILES as u32 + 1).to_le_bytes());
        let dst = std::env::temp_dir().join(format!("pcompute_bomb_{}", std::process::id()));
        assert!(unpack_stream(Cursor::new(&bomb), &dst)
            .unwrap_err()
            .starts_with("F-LIMIT"));
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn scan_manifest_bounded_rejects_when_memory_budget_exceeded() {
        let dir = std::env::temp_dir().join(format!("pcompute_scan_b_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for i in 0..15 {
            fs::write(dir.join(format!("file_{i:02}.txt")), "hello").unwrap();
        }
        // Tight budget (1024 bytes) MUST abort with F-LIMIT before scanning all 15 files
        let err = scan_manifest_bounded(&dir, &[], None, true, 1024).unwrap_err();
        assert!(err.starts_with("F-LIMIT:"), "got {err}");
        // Generous budget succeeds, streams hash cache to disk without duplicate AST, and round-trips via bounded reader
        let cache = dir.join(".pcompute_meta").join("hash_cache.json");
        let excl = vec![".pcompute_meta".to_string()];
        let ok = scan_manifest_bounded(&dir, &excl, Some(&cache), true, 64 * 1024).unwrap();
        assert_eq!(ok.len(), 15);
        assert!(cache.is_file());
        let ok2 = scan_manifest_bounded(&dir, &excl, Some(&cache), false, 64 * 1024).unwrap();
        assert_eq!(ok2.len(), 15);
        // Oversized cache file is safely skipped by Read::take bound instead of blowing budget
        fs::write(&cache, "x".repeat(32 * 1024)).unwrap();
        let mut used = 0usize;
        let skipped = load_hash_cache_bounded(&cache, &mut used, 64 * 1024);
        assert!(skipped.is_empty());
        assert_eq!(used, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpack_rejects_duplicate_target_paths() {
        let src = std::env::temp_dir().join(format!("pcompute_dup_src_{}", std::process::id()));
        let dst = std::env::temp_dir().join(format!("pcompute_dup_dst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("a.txt"), "hello").unwrap();
        let man = scan_manifest_bounded(&src, &[], None, true, 64 * 1024).unwrap();
        let (single, _) =
            pack_files_to_vec(&src, &["a.txt".to_string()], &man, 1024 * 1024).unwrap();
        // Build a synthetic 2-file stream containing `a.txt` twice
        let mut dup = Vec::new();
        dup.extend_from_slice(OCPK_MAGIC);
        dup.extend_from_slice(&2u32.to_le_bytes());
        dup.extend_from_slice(&single[9..]);
        dup.extend_from_slice(&single[9..]);
        assert!(unpack_slice(&dup, &dst)
            .unwrap_err()
            .contains("duplicate path"));
        assert!(unpack_stream(Cursor::new(&dup), &dst)
            .unwrap_err()
            .contains("duplicate path"));
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    /// Scratch tree under `temp_dir`, removed on drop so tests never touch a real profile.
    struct ScanDir(PathBuf);

    impl ScanDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("pcompute_{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            ScanDir(p)
        }

        fn src(&self) -> PathBuf {
            let p = self.0.join("src");
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn cache(&self) -> PathBuf {
            self.0.join("hash_cache.json")
        }
    }

    impl Drop for ScanDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn cache_keys(cache: &Path) -> Vec<String> {
        let text = fs::read_to_string(cache).unwrap_or_default();
        match crate::json::parse_json(&text) {
            Ok(J::Obj(entries)) => entries.into_iter().map(|(k, _)| k).collect(),
            _ => Vec::new(),
        }
    }

    fn cache_has(cache: &Path, key: &str) -> bool {
        cache_keys(cache).contains(&key.to_string())
    }

    fn set_mtime_after(p: &Path, delta: Duration, future: bool) {
        let f = OpenOptions::new().write(true).open(p).unwrap();
        let t = if future {
            SystemTime::now() + delta
        } else {
            SystemTime::now() - delta
        };
        f.set_modified(t).unwrap();
    }

    #[test]
    fn hash_cache_does_not_persist_entries_inside_the_racy_window() {
        let d = ScanDir::new("racy_window_skip");
        let src = d.src();
        fs::write(src.join("fresh.txt"), "aaaa").unwrap();
        let cache = d.cache();
        scan_manifest(&src, &[], Some(&cache), false).unwrap();
        assert!(cache.is_file());
        assert!(!cache_has(&cache, "fresh.txt"));
    }

    /// A job can rewrite a file right after it was unpacked, inside one clock tick and at the
    /// same size, so a hash taken at unpack time may not be stored either.
    #[test]
    fn merged_entries_inside_the_racy_window_are_not_persisted() {
        let d = ScanDir::new("racy_merge");
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let entry = |mtime_ns: u64| FileEntry {
            size: 4,
            mtime_ns,
            sha256: "a".repeat(64),
        };
        let updates = [
            ("fresh.txt".to_string(), entry(now)),
            ("old.txt".to_string(), entry(now - 10_000_000_000)),
        ];
        let cache = d.cache();
        merge_hash_cache_entries(&cache, &updates, 64 * 1024 * 1024);
        assert!(cache_has(&cache, "old.txt"));
        assert!(!cache_has(&cache, "fresh.txt"));
    }

    #[test]
    fn hash_cache_persists_entries_older_than_the_racy_window() {
        let d = ScanDir::new("racy_window_keep");
        let src = d.src();
        let f = src.join("old.txt");
        fs::write(&f, "aaaa").unwrap();
        set_mtime_after(&f, Duration::from_secs(10), false);
        let cache = d.cache();
        scan_manifest(&src, &[], Some(&cache), false).unwrap();
        assert!(cache_has(&cache, "old.txt"));
    }

    #[test]
    fn same_size_rewrite_with_restored_mtime_inside_the_window_is_rehashed() {
        let d = ScanDir::new("racy_window_rewrite");
        let src = d.src();
        let f = src.join("swap.txt");
        fs::write(&f, "aaaa").unwrap();
        let cache = d.cache();
        let first = scan_manifest(&src, &[], Some(&cache), false).unwrap();
        let first_sha = first.get("swap.txt").unwrap().sha256.clone();
        let orig_mtime = fs::metadata(&f).unwrap().modified().unwrap();

        fs::write(&f, "bbbb").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();
        let second = scan_manifest(&src, &[], Some(&cache), false).unwrap();
        assert_ne!(second.get("swap.txt").unwrap().sha256, first_sha);
    }

    #[test]
    fn future_mtimes_are_never_persisted() {
        let d = ScanDir::new("racy_window_future");
        let src = d.src();
        let f = src.join("future.txt");
        fs::write(&f, "aaaa").unwrap();
        set_mtime_after(&f, Duration::from_secs(3600), true);
        let cache = d.cache();
        scan_manifest(&src, &[], Some(&cache), false).unwrap();
        assert!(!cache_has(&cache, "future.txt"));
    }
}
