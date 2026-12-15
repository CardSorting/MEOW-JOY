// [LAYER: INFRASTRUCTURE]
//! Persistent, versioned binary incremental cache (`bincode`) stored outside target repositories
//! so repeated audits and post-edit hooks skip parsing unchanged files without polluting target git trees.

use crate::domain::docs_rules::DocsCheckReport;
use crate::domain::interfaces::IAnalysisCache;
use crate::domain::models::AuditReport;
use crate::infrastructure::workspace_index::{
    get_or_build_workspace_index, is_workspace_contents_fresh_on_disk,
};
use crate::plumbing::code_types::FileAnalysis;
use crate::plumbing::rot_healer::blake3_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::UNIX_EPOCH;

const CACHE_SCHEMA_VERSION: u32 = 8;
const MAX_HOT_REPOS: usize = 16;
const MAX_HOT_REPORTS: usize = 32;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static L1_HITS: AtomicU64 = AtomicU64::new(0);
static L1_MISSES: AtomicU64 = AtomicU64::new(0);
static REPORT_L1_HITS: AtomicU64 = AtomicU64::new(0);
static REPORT_L1_MISSES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct HotAuditReportEntry {
    root: PathBuf,
    cfg_stamp: Option<(u64, u128)>,
    report: AuditReport,
}

#[derive(Clone)]
struct HotDocsReportEntry {
    root: PathBuf,
    cfg_stamp: Option<(u64, u128)>,
    report: DocsCheckReport,
}

fn hot_audit_report_cache() -> &'static RwLock<HashMap<String, HotAuditReportEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<String, HotAuditReportEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn hot_docs_report_cache() -> &'static RwLock<HashMap<String, HotDocsReportEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<String, HotDocsReportEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn lookup_hot_audit_report(cache_key: &str, root: &Path) -> Option<AuditReport> {
    let entry = hot_audit_report_cache()
        .read()
        .ok()?
        .get(cache_key)
        .cloned()?;
    let cfg_path = root.join("stability.config.json");
    let cur_cfg = disk_stat_stamp(&cfg_path);
    if cur_cfg == entry.cfg_stamp && is_workspace_contents_fresh_on_disk(&entry.root) {
        REPORT_L1_HITS.fetch_add(1, Ordering::Relaxed);
        return Some(entry.report);
    }
    if let Ok(mut g) = hot_audit_report_cache().write() {
        g.remove(cache_key);
    }
    REPORT_L1_MISSES.fetch_add(1, Ordering::Relaxed);
    None
}

pub fn store_hot_audit_report(cache_key: String, root: &Path, report: &AuditReport) {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    // Ensure workspace content index is primed so subsequent freshness checks are sub-millisecond.
    let _ = get_or_build_workspace_index(&canon);
    let cfg_stamp = disk_stat_stamp(&canon.join("stability.config.json"));
    if let Ok(mut g) = hot_audit_report_cache().write() {
        if g.len() >= MAX_HOT_REPORTS && !g.contains_key(&cache_key) {
            if let Some(evict) = g.keys().next().cloned() {
                g.remove(&evict);
            }
        }
        g.insert(
            cache_key,
            HotAuditReportEntry {
                root: canon,
                cfg_stamp,
                report: report.clone(),
            },
        );
    }
}

pub fn lookup_hot_docs_report(
    cache_key: &str,
    root: &Path,
    cfg_path: Option<&Path>,
) -> Option<DocsCheckReport> {
    let entry = hot_docs_report_cache()
        .read()
        .ok()?
        .get(cache_key)
        .cloned()?;
    let resolved_cfg = cfg_path
        .map(PathBuf::from)
        .or_else(|| {
            [
                root.join(".meow-joy").join("docs.config.json"),
                root.join("docs.config.json"),
            ]
            .into_iter()
            .find(|p| p.is_file())
        });
    let cur_cfg = resolved_cfg.as_ref().and_then(disk_stat_stamp);
    if cur_cfg == entry.cfg_stamp && is_workspace_contents_fresh_on_disk(&entry.root) {
        REPORT_L1_HITS.fetch_add(1, Ordering::Relaxed);
        return Some(entry.report);
    }
    if let Ok(mut g) = hot_docs_report_cache().write() {
        g.remove(cache_key);
    }
    REPORT_L1_MISSES.fetch_add(1, Ordering::Relaxed);
    None
}

pub fn store_hot_docs_report(
    cache_key: String,
    root: &Path,
    cfg_path: Option<&Path>,
    report: &DocsCheckReport,
) {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let _ = get_or_build_workspace_index(&canon);
    let resolved_cfg = cfg_path
        .map(PathBuf::from)
        .or_else(|| {
            [
                canon.join(".meow-joy").join("docs.config.json"),
                canon.join("docs.config.json"),
            ]
            .into_iter()
            .find(|p| p.is_file())
        });
    let cfg_stamp = resolved_cfg.as_ref().and_then(disk_stat_stamp);
    if let Ok(mut g) = hot_docs_report_cache().write() {
        if g.len() >= MAX_HOT_REPORTS && !g.contains_key(&cache_key) {
            if let Some(evict) = g.keys().next().cloned() {
                g.remove(&evict);
            }
        }
        g.insert(
            cache_key,
            HotDocsReportEntry {
                root: canon,
                cfg_stamp,
                report: report.clone(),
            },
        );
    }
}

pub fn evict_hot_reports_for_path(path: &Path) {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mut g) = hot_audit_report_cache().write() {
        g.retain(|_, v| !canon.starts_with(&v.root));
    }
    if let Ok(mut g) = hot_docs_report_cache().write() {
        g.retain(|_, v| !canon.starts_with(&v.root));
    }
}

pub fn report_hot_cache_stats() -> (usize, u64, u64) {
    let a = hot_audit_report_cache().read().map(|g| g.len()).unwrap_or(0);
    let d = hot_docs_report_cache().read().map(|g| g.len()).unwrap_or(0);
    (
        a + d,
        REPORT_L1_HITS.load(Ordering::Relaxed),
        REPORT_L1_MISSES.load(Ordering::Relaxed),
    )
}

#[derive(Clone)]
struct HotRepoEntry {
    disk_len: u64,
    disk_mtime_ns: u128,
    entries: HashMap<String, FileAnalysis>,
}

fn hot_analysis_cache() -> &'static RwLock<HashMap<PathBuf, HotRepoEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, HotRepoEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn disk_stat_stamp(path: &PathBuf) -> Option<(u64, u128)> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime_ns))
}

/// Returns process-wide L1 hot cache metrics for diagnostics and `cache.stats`.
pub fn analysis_hot_cache_stats() -> (usize, u64, u64) {
    let repos = hot_analysis_cache()
        .read()
        .map(|g| g.len())
        .unwrap_or(0);
    (
        repos,
        L1_HITS.load(Ordering::Relaxed),
        L1_MISSES.load(Ordering::Relaxed),
    )
}

/// Clears the process-wide L1 analysis and report caches (useful for tests or explicit `cache.clear`).
pub fn clear_analysis_hot_cache() {
    if let Ok(mut g) = hot_analysis_cache().write() {
        g.clear();
    }
    if let Ok(mut g) = hot_audit_report_cache().write() {
        g.clear();
    }
    if let Ok(mut g) = hot_docs_report_cache().write() {
        g.clear();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheSnapshot {
    schema_version: u32,
    entries: HashMap<String, FileAnalysis>,
}

#[derive(Debug, Clone)]
pub struct BinaryDiskCache {
    cache_root: PathBuf,
}

impl BinaryDiskCache {
    pub fn new(cache_root: Option<PathBuf>) -> Self {
        let resolved = cache_root.unwrap_or_else(default_external_cache_dir);
        Self {
            cache_root: resolved,
        }
    }

    fn cache_file_for(&self, root_dir: &str) -> PathBuf {
        let canonical = fs::canonicalize(root_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| root_dir.to_string());
        let repo_key = blake3_hex(canonical.as_bytes());
        self.cache_root.join(format!("repo-{}.bin", &repo_key[..16]))
    }
}

impl IAnalysisCache for BinaryDiskCache {
    fn load(&self, root_dir: &str) -> HashMap<String, FileAnalysis> {
        let path = self.cache_file_for(root_dir);
        let disk_stamp = disk_stat_stamp(&path);
        if let Some((len, mtime_ns)) = disk_stamp {
            if let Ok(guard) = hot_analysis_cache().read() {
                if let Some(hit) = guard.get(&path) {
                    if hit.disk_len == len && hit.disk_mtime_ns == mtime_ns {
                        L1_HITS.fetch_add(1, Ordering::Relaxed);
                        return hit.entries.clone();
                    }
                }
            }
        }
        L1_MISSES.fetch_add(1, Ordering::Relaxed);
        let Ok(bytes) = fs::read(&path) else {
            return HashMap::new();
        };
        let Ok(snapshot) = bincode::deserialize::<CacheSnapshot>(&bytes) else {
            // Corrupted or stale binary cache: degrade cleanly to empty cache
            return HashMap::new();
        };
        if snapshot.schema_version != CACHE_SCHEMA_VERSION {
            return HashMap::new();
        }
        if let Some((len, mtime_ns)) = disk_stat_stamp(&path) {
            if let Ok(mut guard) = hot_analysis_cache().write() {
                if guard.len() >= MAX_HOT_REPOS && !guard.contains_key(&path) {
                    if let Some(evict_key) = guard.keys().next().cloned() {
                        guard.remove(&evict_key);
                    }
                }
                guard.insert(
                    path,
                    HotRepoEntry {
                        disk_len: len,
                        disk_mtime_ns: mtime_ns,
                        entries: snapshot.entries.clone(),
                    },
                );
            }
        }
        snapshot.entries
    }

    fn save(
        &self,
        root_dir: &str,
        entries: &HashMap<String, FileAnalysis>,
    ) -> Result<(), String> {
        fs::create_dir_all(&self.cache_root)
            .map_err(|e| format!("Failed to create cache dir {:?}: {e}", self.cache_root))?;

        let path = self.cache_file_for(root_dir);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("bin.tmp.{}.{seq}", std::process::id()));
        let snapshot = CacheSnapshot {
            schema_version: CACHE_SCHEMA_VERSION,
            entries: entries.clone(),
        };
        let encoded = bincode::serialize(&snapshot)
            .map_err(|e| format!("Failed to encode cache snapshot: {e}"))?;

        fs::write(&tmp, encoded)
            .map_err(|e| format!("Failed to write temp cache file: {e}"))?;
        fs::rename(&tmp, &path)
            .map_err(|e| format!("Failed to atomically persist cache file: {e}"))?;

        if let Some((len, mtime_ns)) = disk_stat_stamp(&path) {
            if let Ok(mut guard) = hot_analysis_cache().write() {
                if guard.len() >= MAX_HOT_REPOS && !guard.contains_key(&path) {
                    if let Some(evict_key) = guard.keys().next().cloned() {
                        guard.remove(&evict_key);
                    }
                }
                guard.insert(
                    path,
                    HotRepoEntry {
                        disk_len: len,
                        disk_mtime_ns: mtime_ns,
                        entries: entries.clone(),
                    },
                );
            }
        }
        Ok(())
    }
}

/// No-op in-memory cache implementation for `--no-cache` or pure library tests.
#[derive(Debug, Default, Clone)]
pub struct NoopAnalysisCache;

impl IAnalysisCache for NoopAnalysisCache {
    fn load(&self, _root_dir: &str) -> HashMap<String, FileAnalysis> {
        HashMap::new()
    }

    fn save(
        &self,
        _root_dir: &str,
        _entries: &HashMap<String, FileAnalysis>,
    ) -> Result<(), String> {
        Ok(())
    }
}

pub fn default_external_cache_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MEOW_JOY_CACHE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".cache").join("meow-joy");
    }
    std::env::temp_dir().join("meow-joy-cache")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn degrades_gracefully_on_corrupt_or_stale_schema_cache() {
        let cache_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        let cache = BinaryDiskCache::new(Some(cache_dir.path().to_path_buf()));
        let target = repo_dir.path().to_str().unwrap();

        // Write corrupted bytes directly to cache file
        let cache_file = cache.cache_file_for(target);
        fs::write(&cache_file, b"not-valid-bincode").unwrap();
        assert!(cache.load(target).is_empty());

        // Write mismatched schema version (v1)
        let stale = CacheSnapshot {
            schema_version: 1,
            entries: HashMap::new(),
        };
        fs::write(&cache_file, bincode::serialize(&stale).unwrap()).unwrap();
        assert!(cache.load(target).is_empty());

        // Concurrent saves from multiple threads in the same process must never collide
        std::thread::scope(|s| {
            for _ in 0..4 {
                let c = &cache;
                s.spawn(move || {
                    c.save(target, &HashMap::new()).unwrap();
                });
            }
        });
    }
}
