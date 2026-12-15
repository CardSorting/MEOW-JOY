// [LAYER: INFRASTRUCTURE]
//! Shared concurrency-safe (`fs2` advisory locked) atomic JSON persistence and unified
//! external state-directory resolution for all `MEOW-JOY` stores (`trust`, `arch`, `zenith`, `sweep`).
//! Guarantees:
//! - Exclusive/shared OS file locks prevent lost updates under concurrent multi-agent runs.
//! - Unique temp files + `fs::rename` guarantee atomic updates; failed writes always unlink temp files.
//! - Unified env precedence: `MEOW_JOY_STATE_DIR` -> `XDG_STATE_HOME/meow-joy` -> `~/.local/state/meow-joy`.

use fs2::FileExt;
use serde::{de::DeserializeOwned, Serialize};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolves a canonical external state subdirectory (`trust`, `arch`, `zenith`, `sweep`).
pub fn default_state_subdir(subdir: &str) -> PathBuf {
    if let Ok(env_dir) = std::env::var("MEOW_JOY_STATE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir).join(subdir);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("meow-joy").join(subdir);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("meow-joy")
            .join(subdir);
    }
    std::env::temp_dir().join(format!("meow-joy-{subdir}"))
}

fn acquire_lock(lock_path: &Path, exclusive: bool) -> Result<File, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create state dir {parent:?}: {e}"))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| format!("Failed to open lock file {lock_path:?}: {e}"))?;
    if exclusive {
        FileExt::lock_exclusive(&file)
            .map_err(|e| format!("Failed to acquire exclusive state lock: {e}"))?;
    } else {
        FileExt::lock_shared(&file)
            .map_err(|e| format!("Failed to acquire shared state lock: {e}"))?;
    }
    Ok(file)
}

/// Atomically writes bytes to `target` using a sibling temp file, cleaning up the temp file on any error.
pub fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create dir {parent:?}: {e}"))?;
        }
    }
    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = target.with_extension(format!("tmp.{}.{}", std::process::id(), seq));
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to write temp file {tmp:?}: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to persist {target:?} atomically: {e}"));
    }
    Ok(())
}

/// Reads and deserializes a JSON state file under a shared `fs2` lock.
pub fn locked_read_json<T: DeserializeOwned>(
    target: &Path,
    lock_path: &Path,
) -> Result<Option<T>, String> {
    if !target.exists() {
        return Ok(None);
    }
    let _lock = acquire_lock(lock_path, false)?;
    if !target.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(target)
        .map_err(|e| format!("Failed to read state file {target:?}: {e}"))?;
    let parsed = serde_json::from_str::<T>(&raw)
        .map_err(|e| format!("Corrupt JSON state file {target:?}: {e}"))?;
    Ok(Some(parsed))
}

/// Serializes and atomically writes a JSON state file under an exclusive `fs2` lock.
pub fn locked_write_json<T: Serialize>(
    target: &Path,
    lock_path: &Path,
    value: &T,
) -> Result<(), String> {
    let _lock = acquire_lock(lock_path, true)?;
    let encoded = serde_json::to_string_pretty(value)
        .map_err(|e| format!("Failed to serialize JSON state: {e}"))?;
    write_bytes_atomic(target, encoded.as_bytes())
}

/// Performs an atomic read-modify-write JSON update while holding a single exclusive `fs2` lock.
/// Prevents lost updates when multiple subagents or processes mutate the same store concurrently.
pub fn locked_update_json<T, F>(
    target: &Path,
    lock_path: &Path,
    default_fn: impl FnOnce() -> T,
    mutate: F,
) -> Result<T, String>
where
    T: DeserializeOwned + Serialize,
    F: FnOnce(&mut T) -> Result<(), String>,
{
    let _lock = acquire_lock(lock_path, true)?;
    let mut state = if target.exists() {
        let raw = fs::read_to_string(target)
            .map_err(|e| format!("Failed to read state file {target:?}: {e}"))?;
        serde_json::from_str::<T>(&raw)
            .map_err(|e| format!("Corrupt JSON state file {target:?}: {e}"))?
    } else {
        default_fn()
    };
    mutate(&mut state)?;
    let encoded = serde_json::to_string_pretty(&state)
        .map_err(|e| format!("Failed to serialize updated JSON state: {e}"))?;
    write_bytes_atomic(target, encoded.as_bytes())?;
    Ok(state)
}

/// Performs an atomic read-modify-write update on an optional JSON file under a single exclusive `fs2` lock.
pub fn locked_update_optional_json<T, F>(
    target: &Path,
    lock_path: &Path,
    mutate: F,
) -> Result<T, String>
where
    T: DeserializeOwned + Serialize,
    F: FnOnce(Option<T>) -> Result<T, String>,
{
    let _lock = acquire_lock(lock_path, true)?;
    let existing = if target.exists() {
        let raw = fs::read_to_string(target)
            .map_err(|e| format!("Failed to read state file {target:?}: {e}"))?;
        let parsed = serde_json::from_str::<T>(&raw)
            .map_err(|e| format!("Corrupt JSON state file {target:?}: {e}"))?;
        Some(parsed)
    } else {
        None
    };
    let next = mutate(existing)?;
    let encoded = serde_json::to_string_pretty(&next)
        .map_err(|e| format!("Failed to serialize updated JSON state: {e}"))?;
    write_bytes_atomic(target, encoded.as_bytes())?;
    Ok(next)
}
