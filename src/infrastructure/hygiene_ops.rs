// [LAYER: INFRASTRUCTURE]
//! Zero-`unsafe` kernel locking (`fs2`), timeout-bounded subprocess execution, blake3 external
//! hygiene state persistence, fail-closed Git tracking/worktree protection, atomic O(1) trash
//! staging, permission-healing removal, and CWD-verified process advisories.

use crate::domain::hygiene_models::{HygieneLedgerState, HygieneSchedulePolicy};
use crate::plumbing::hygiene_utils::{
    SWEEP_TRASH_PREFIX, is_safe_relative_sweep_path, is_sweep_trash_dir_name, parse_df_pk_output,
    parse_du_sk_output, parse_lsof_cwd_output,
};
use crate::plumbing::rot_healer::blake3_hex;
use fs2::FileExt;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_REPO_HYGIENE_CONFIG_BYTES: u64 = 16 * 1024;
static TRASH_SEQ: AtomicU64 = AtomicU64::new(1);
static LEDGER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Non-blocking single-flight kernel lock preventing concurrent sweeps on the same workspace.
/// 100% safe Rust (zero `unsafe` via `fs2::FileExt`).
pub struct HygieneLock {
    file: fs::File,
}

impl Drop for HygieneLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Exclusive non-blocking kernel lock guard held across atomic cache-directory renames/prunes
/// so Cargo/Swift cannot acquire `.cargo-lock` / `.lock` during the TOCTOU window.
pub struct BuildDirLockGuard {
    file: fs::File,
}

impl Drop for BuildDirLockGuard {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

pub use crate::plumbing::hash_utils::now_ms;

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Executes a child command with a strict wall-clock timeout and bounded pipe reads.
pub fn run_command_with_timeout(mut cmd: Command, timeout_ms: u64) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn command: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let mut limited = pipe.take(4 * 1024 * 1024);
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let mut limited = pipe.take(512 * 1024);
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(format!("command timed out after {timeout_ms}ms"));
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

pub fn default_hygiene_state_root() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MEOW_JOY_STATE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir).join("hygiene");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("meow-joy")
                .join("hygiene");
        }
    }
    std::env::temp_dir().join("meow-joy-hygiene")
}

/// Collision-resistant 64-bit `blake3` external state directory per canonical workspace root.
pub fn workspace_hygiene_state_dir(workspace_root: &Path, state_root: Option<&Path>) -> PathBuf {
    let canonical = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let ws_hash = blake3_hex(canonical.to_string_lossy().as_bytes());
    let base = state_root
        .map(PathBuf::from)
        .unwrap_or_else(default_hygiene_state_root);
    base.join(&ws_hash[..16])
}

pub fn load_hygiene_ledger(workspace_root: &Path, state_root: Option<&Path>) -> HygieneLedgerState {
    let path = workspace_hygiene_state_dir(workspace_root, state_root).join("hygiene_state.json");
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<HygieneLedgerState>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_hygiene_ledger(
    workspace_root: &Path,
    state_root: Option<&Path>,
    state: &HygieneLedgerState,
) -> Result<(), String> {
    let dir = workspace_hygiene_state_dir(workspace_root, state_root);
    fs::create_dir_all(&dir).map_err(|e| format!("create hygiene state dir: {e}"))?;
    let path = dir.join("hygiene_state.json");
    let seq = LEDGER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        "hygiene_state.json.tmp.{}.{seq}",
        std::process::id()
    ));
    let body = serde_json::to_string_pretty(state)
        .map_err(|e| format!("serialize hygiene ledger: {e}"))?;
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create temp ledger: {e}"))?;
    f.write_all(body.as_bytes())
        .map_err(|e| format!("write temp ledger: {e}"))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit hygiene ledger: {e}")
    })
}

/// Loads optional repository-scoped `.meow-joy/hygiene.json` or `.heav3ns/hygiene.json` policy
/// overrides without weakening safety invariants, surfacing any parse errors as structured warnings.
pub fn merge_repo_hygiene_override(
    workspace_root: &Path,
    base: &HygieneSchedulePolicy,
) -> (HygieneSchedulePolicy, Vec<String>) {
    let mut warnings = Vec::new();
    let candidates = [
        workspace_root.join(".meow-joy").join("hygiene.json"),
        workspace_root.join(".heav3ns").join("hygiene.json"),
    ];
    let Some(cfg_path) = candidates
        .into_iter()
        .find(|p| fs::symlink_metadata(p).is_ok())
    else {
        return (base.clone().sanitized(), warnings);
    };
    let Ok(meta) = fs::symlink_metadata(&cfg_path) else {
        return (base.clone().sanitized(), warnings);
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_REPO_HYGIENE_CONFIG_BYTES
    {
        warnings.push(format!(
            "Ignored hygiene override '{}': symlink, non-file, or exceeds 16KB limit",
            cfg_path.display()
        ));
        return (base.clone().sanitized(), warnings);
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        warnings.push(format!(
            "Failed to read hygiene override '{}'",
            cfg_path.display()
        ));
        return (base.clone().sanitized(), warnings);
    };
    let val = match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!(
                "Invalid JSON in hygiene override '{}': {err} (fell back to base policy)",
                cfg_path.display()
            ));
            return (base.clone().sanitized(), warnings);
        }
    };
    let mut merged = base.clone();
    if let Some(en) = val.get("enabled").and_then(|v| v.as_bool()) {
        merged.enabled = en;
    }
    if let Some(h) = val.get("intervalHours").and_then(|v| v.as_u64()) {
        merged.interval_secs = h.max(1).saturating_mul(3600);
    } else if let Some(s) = val.get("intervalSecs").and_then(|v| v.as_u64()) {
        merged.interval_secs = s;
    }
    if let Some(age) = val.get("minArtifactAgeSecs").and_then(|v| v.as_u64()) {
        merged.min_artifact_age_secs = age;
    }
    if let Some(full_age) = val.get("staleFullTargetAgeSecs").and_then(|v| v.as_u64()) {
        merged.stale_full_target_age_secs = full_age;
    }
    if let Some(gc) = val.get("sweepGitGc").and_then(|v| v.as_bool()) {
        merged.sweep_git_gc = gc;
    }
    if let Some(arr) = val.get("protectedPaths").and_then(|v| v.as_array()) {
        for item in arr.iter().filter_map(|x| x.as_str()) {
            merged.protected_paths.push(item.to_string());
        }
    }
    (merged.sanitized(), warnings)
}

/// Attempts a non-blocking exclusive kernel lock for `workspace_root`.
pub fn try_acquire_hygiene_lock(
    workspace_root: &Path,
    state_root: Option<&Path>,
) -> Result<Option<HygieneLock>, String> {
    let dir = workspace_hygiene_state_dir(workspace_root, state_root);
    fs::create_dir_all(&dir).map_err(|e| format!("create hygiene lock dir: {e}"))?;
    let lock_path = dir.join("hygiene.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open hygiene lock: {e}"))?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(HygieneLock { file })),
        Err(_) => Ok(None),
    }
}

pub fn probe_disk_space(workspace_root: &Path) -> (u64, u64) {
    let mut cmd = Command::new("df");
    cmd.arg("-Pk").arg(workspace_root);
    if let Ok(output) = run_command_with_timeout(cmd, 3_000) {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(pair) = parse_df_pk_output(&stdout) {
                return pair;
            }
        }
    }
    (0, 0)
}

pub fn probe_dir_size_du_sk(path: &Path) -> Option<u64> {
    let mut cmd = Command::new("du");
    cmd.arg("-sk").arg(path);
    let output = run_command_with_timeout(cmd, 2_000).ok()?;
    if !output.status.success() {
        return None;
    }
    parse_du_sk_output(&String::from_utf8_lossy(&output.stdout))
}

fn try_acquire_existing_flock(lock_file: &Path) -> Result<Option<BuildDirLockGuard>, ()> {
    let Ok(meta) = fs::symlink_metadata(lock_file) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_file)
    else {
        return Err(());
    };
    if file.try_lock_exclusive().is_err() {
        return Err(());
    }
    Ok(Some(BuildDirLockGuard { file }))
}

/// Acquires non-blocking exclusive kernel locks on any compiler lockfiles inside `dir`.
pub fn try_acquire_build_dir_locks(dir: &Path, dir_name: &str) -> Option<Vec<BuildDirLockGuard>> {
    let lock_names: &[&str] = match dir_name {
        "target" => &[".cargo-lock"],
        ".build" => &[".lock", "build.db-lock"],
        _ => return Some(Vec::new()),
    };
    let mut guards = Vec::new();
    for name in lock_names {
        match try_acquire_existing_flock(&dir.join(name)) {
            Ok(Some(g)) => guards.push(g),
            Ok(None) => {}
            Err(()) => return None,
        }
    }
    Some(guards)
}

pub fn is_build_dir_actively_locked(dir: &Path, dir_name: &str) -> bool {
    try_acquire_build_dir_locks(dir, dir_name).is_none()
}

/// Resolves the active Git metadata directory for both standard repos and linked worktrees.
pub fn resolve_git_dir(workspace_root: &Path) -> Option<PathBuf> {
    let dot_git = workspace_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if meta.is_file() && meta.len() <= 4096 {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let line = raw.lines().next()?.trim();
        let target = line.strip_prefix("gitdir:")?.trim();
        if target.is_empty() {
            return None;
        }
        let p = PathBuf::from(target);
        let resolved = if p.is_absolute() {
            p
        } else {
            workspace_root.join(p)
        };
        if resolved.is_dir() {
            return Some(resolved);
        }
    }
    None
}

fn resolve_git_common_dir(git_dir: &Path) -> PathBuf {
    let common_file = git_dir.join("commondir");
    if let Ok(meta) = fs::symlink_metadata(&common_file) {
        if meta.is_file() && meta.len() <= 4096 {
            if let Ok(raw) = fs::read_to_string(&common_file) {
                let rel = raw.trim();
                if !rel.is_empty() {
                    let p = PathBuf::from(rel);
                    let resolved = if p.is_absolute() { p } else { git_dir.join(p) };
                    if resolved.is_dir() {
                        return resolved;
                    }
                }
            }
        }
    }
    git_dir.to_path_buf()
}

pub fn is_git_repo(workspace_root: &Path) -> bool {
    resolve_git_dir(workspace_root).is_some()
}

pub fn is_git_index_locked(workspace_root: &Path) -> bool {
    let Some(git_dir) = resolve_git_dir(workspace_root) else {
        return false;
    };
    let common_dir = resolve_git_common_dir(&git_dir);
    git_dir.join("index.lock").exists()
        || common_dir.join("index.lock").exists()
        || common_dir.join("gc.pid").exists()
        || common_dir.join("packed-refs.lock").exists()
}

/// Single-call batched fail-closed Git tracking check across multiple candidate relative paths.
pub fn batch_tracked_git_paths(workspace_root: &Path, rel_paths: &[String]) -> HashSet<String> {
    let mut tracked_candidates = HashSet::new();
    if rel_paths.is_empty() || !is_git_repo(workspace_root) {
        return tracked_candidates;
    }
    for chunk in rel_paths.chunks(64) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(workspace_root)
            .args(["ls-files", "-z", "--"]);
        for rel in chunk {
            cmd.arg(rel.trim_end_matches('/'));
        }
        match run_command_with_timeout(cmd, 5_000) {
            Ok(res) if res.status.success() => {
                for raw in res.stdout.split(|b| *b == 0) {
                    if raw.is_empty() {
                        continue;
                    }
                    let tracked_file = String::from_utf8_lossy(raw);
                    for cand in chunk {
                        let clean = cand.trim_end_matches('/');
                        if tracked_file == clean || tracked_file.starts_with(&format!("{clean}/")) {
                            tracked_candidates.insert(clean.to_string());
                        }
                    }
                }
            }
            _ => {
                for cand in chunk {
                    tracked_candidates.insert(cand.trim_end_matches('/').to_string());
                }
            }
        }
    }
    tracked_candidates
}

pub fn probe_git_objects(workspace_root: &Path, max_entries: usize) -> (u64, usize) {
    let Some(git_dir) = resolve_git_dir(workspace_root) else {
        return (0, 0);
    };
    let common_dir = resolve_git_common_dir(&git_dir);
    let mut budget = max_entries.min(25_000);
    let (bytes, _, _, hit_cap) = measure_path_bounded(&common_dir, &mut budget);
    let accurate_bytes = if hit_cap {
        probe_dir_size_du_sk(&common_dir).unwrap_or(bytes)
    } else {
        bytes
    };
    let mut loose = 0usize;
    let objects_dir = common_dir.join("objects");
    if let Ok(entries) = fs::read_dir(&objects_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.len() == 2 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(sub) = fs::read_dir(entry.path()) {
                    for obj in sub.flatten() {
                        if obj.file_type().map(|t| t.is_file()).unwrap_or(false) {
                            loose += 1;
                            if loose >= 25_000 {
                                return (accurate_bytes, loose);
                            }
                        }
                    }
                }
            }
        }
    }
    (accurate_bytes, loose)
}

pub fn run_git_gc(workspace_root: &Path, prune_now: bool) -> Result<bool, String> {
    if !is_git_repo(workspace_root) || is_git_index_locked(workspace_root) {
        return Ok(false);
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(workspace_root).arg("gc").arg("--quiet");
    if prune_now {
        cmd.arg("--prune=now");
    } else {
        cmd.arg("--auto");
    }
    let output = run_command_with_timeout(cmd, 45_000)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git gc failed: {}", stderr.trim()));
    }
    Ok(true)
}

pub fn file_allocated_bytes(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let blocks_bytes = meta.blocks().saturating_mul(512);
        if blocks_bytes > 0 && blocks_bytes < meta.len() {
            blocks_bytes
        } else {
            meta.len()
        }
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Measures size, file count, newest mtime (unix secs), and whether the walk cap was reached.
pub fn measure_path_bounded(path: &Path, remaining_budget: &mut usize) -> (u64, usize, u64, bool) {
    let (bytes, files, newest_nanos, hit_cap) = measure_path_bounded_nanos(path, remaining_budget);
    (bytes, files, (newest_nanos / 1_000_000_000) as u64, hit_cap)
}

/// Nanosecond-precision bounded measurement preventing sub-second mtime truncation bugs.
pub fn measure_path_bounded_nanos(
    path: &Path,
    remaining_budget: &mut usize,
) -> (u64, usize, u128, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0, 0, false);
    };
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    if meta.file_type().is_symlink() {
        return (0, 0, mtime_nanos, false);
    }
    if meta.is_file() {
        *remaining_budget = remaining_budget.saturating_sub(1);
        return (file_allocated_bytes(&meta), 1, mtime_nanos, false);
    }
    if !meta.is_dir() {
        return (0, 0, mtime_nanos, false);
    }

    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut newest_mtime = mtime_nanos;
    let mut hit_cap = false;
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if *remaining_budget == 0 {
            hit_cap = true;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if *remaining_budget == 0 {
                hit_cap = true;
                break;
            }
            *remaining_budget = remaining_budget.saturating_sub(1);
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if let Ok(mod_t) = m.modified() {
                if let Ok(dur) = mod_t.duration_since(UNIX_EPOCH) {
                    if dur.as_nanos() > newest_mtime {
                        newest_mtime = dur.as_nanos();
                    }
                }
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                total_bytes = total_bytes.saturating_add(file_allocated_bytes(&m));
                file_count += 1;
            }
        }
    }

    (total_bytes, file_count, newest_mtime, hit_cap)
}

/// Removes a validated relative target strictly confined inside `canon_workspace_root`.
pub fn remove_confined_target(canon_workspace_root: &Path, rel_path: &str) -> Result<(), String> {
    if !is_safe_relative_sweep_path(rel_path) {
        return Err(format!("Refusing unsafe sweep path: '{rel_path}'"));
    }
    let mut cursor = canon_workspace_root.to_path_buf();
    for seg in rel_path.replace('\\', "/").split('/') {
        if seg.is_empty() {
            continue;
        }
        cursor.push(seg);
        let meta = fs::symlink_metadata(&cursor)
            .map_err(|e| format!("stat '{}': {e}", cursor.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to sweep symlink path component '{}'",
                cursor.display()
            ));
        }
    }
    let canon_target = cursor
        .canonicalize()
        .map_err(|e| format!("canonicalize '{}': {e}", cursor.display()))?;
    if !canon_target.starts_with(canon_workspace_root) || canon_target == canon_workspace_root {
        return Err(format!(
            "Refusing path outside workspace root: '{}'",
            canon_target.display()
        ));
    }
    let meta = fs::symlink_metadata(&canon_target)
        .map_err(|e| format!("stat target '{}': {e}", canon_target.display()))?;
    if !meta.is_dir() {
        return fs::remove_file(&canon_target)
            .map_err(|e| format!("remove_file '{}': {e}", canon_target.display()));
    }

    let target_name = canon_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let build_locks = try_acquire_build_dir_locks(&canon_target, target_name)
        .ok_or_else(|| format!("Active compiler lock acquired on '{rel_path}'; skipping sweep"))?;
    if !is_sweep_trash_dir_name(target_name) {
        if let Some(parent) = canon_target.parent() {
            let seq = TRASH_SEQ.fetch_add(1, Ordering::Relaxed);
            let trash_name = format!(
                "{SWEEP_TRASH_PREFIX}{}-{}-{seq}",
                std::process::id(),
                now_ms()
            );
            let trash_path = parent.join(trash_name);
            if fs::rename(&canon_target, &trash_path).is_ok() {
                drop(build_locks);
                return remove_dir_all_confined_healing(&trash_path)
                    .map_err(|e| format!("remove staged trash '{}': {e}", trash_path.display()));
            }
        }
    }
    let res = remove_dir_all_confined_healing(&canon_target)
        .map_err(|e| format!("remove_dir_all '{}': {e}", canon_target.display()));
    drop(build_locks);
    res
}

/// Iterative, stack-safe, symlink-safe directory removal with read-only (`0o444`/`0o555`) permission healing.
pub fn remove_dir_all_confined_healing(root: &Path) -> std::io::Result<()> {
    if fs::remove_dir_all(root).is_ok() {
        return Ok(());
    }
    #[cfg(unix)]
    fn heal_owner_perms(path: &Path, is_dir: bool) {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return;
            }
            let mode = meta.permissions().mode();
            let desired = if is_dir { mode | 0o700 } else { mode | 0o600 };
            if desired != mode {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(desired));
            }
        }
    }
    #[cfg(not(unix))]
    fn heal_owner_perms(_path: &Path, _is_dir: bool) {}

    heal_owner_perms(root, true);
    let mut dirs_to_visit: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut dirs_postorder: Vec<PathBuf> = Vec::new();
    while let Some((dir, depth)) = dirs_to_visit.pop() {
        if depth > 64 {
            continue;
        }
        heal_owner_perms(&dir, true);
        dirs_postorder.push(dir.clone());
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                if fs::remove_file(&p).is_err() {
                    heal_owner_perms(&p, false);
                    let _ = fs::remove_file(&p);
                }
            } else {
                dirs_to_visit.push((p, depth + 1));
            }
        }
    }
    for dir in dirs_postorder.into_iter().rev() {
        let _ = fs::remove_dir(&dir);
    }
    if root.exists() {
        fs::remove_dir_all(root)
    } else {
        Ok(())
    }
}

fn probe_process_cwd(pid: &str) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(link) = fs::read_link(format!("/proc/{pid}/cwd")) {
            return Some(link);
        }
    }
    let mut cmd = Command::new("lsof");
    cmd.args(["-a", "-p", pid, "-d", "cwd", "-Fn"]);
    let out = run_command_with_timeout(cmd, 2_000).ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = parse_lsof_cwd_output(&String::from_utf8_lossy(&out.stdout))?;
    let p = PathBuf::from(&raw);
    Some(p.canonicalize().unwrap_or(p))
}

/// Read-only advisory probe for long-running build/test processes in this workspace.
pub fn detect_long_running_workspace_processes(canon_workspace_root: &Path) -> Vec<String> {
    let mut advisories = Vec::new();
    let root_str = canon_workspace_root.to_string_lossy();
    let mut cmd = Command::new("ps");
    cmd.args(["-eo", "pid=,etime=,args="]);
    let Ok(res) = run_command_with_timeout(cmd, 3_000) else {
        return advisories;
    };
    if !res.status.success() {
        return advisories;
    }
    let my_pid = std::process::id().to_string();
    let mut cwd_probes = 0usize;
    for line in String::from_utf8_lossy(&res.stdout).lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let pid = parts.next().unwrap_or("").trim();
        let rest = parts.next().unwrap_or("").trim_start();
        let mut rest_parts = rest.splitn(2, char::is_whitespace);
        let etime = rest_parts.next().unwrap_or("").trim();
        let args = rest_parts.next().unwrap_or("").trim();
        if pid.is_empty() || pid == my_pid || args.is_empty() {
            continue;
        }
        let is_long_running = etime.contains('-') || etime.matches(':').count() >= 2;
        if !is_long_running {
            continue;
        }
        let is_build_tool = args.contains("cargo ")
            || args.contains("rustc ")
            || args.contains("swift test")
            || args.contains("swift build")
            || args.contains("vitest")
            || args.contains("jest")
            || args.contains("wrangler");
        if !is_build_tool {
            continue;
        }
        let matches_ws = if args.contains(root_str.as_ref()) {
            true
        } else if cwd_probes < 12 {
            cwd_probes += 1;
            probe_process_cwd(pid).is_some_and(|cwd| cwd.starts_with(canon_workspace_root))
        } else {
            false
        };
        if matches_ws {
            let preview: String = args.chars().take(96).collect();
            advisories.push(format!(
                "PID {pid} running for {etime}: {preview} (left untouched)"
            ));
            if advisories.len() >= 5 {
                break;
            }
        }
    }
    advisories
}
