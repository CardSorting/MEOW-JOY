// [LAYER: INFRASTRUCTURE]
//! Concrete filesystem adapters for TRUST & INTEGRITY:
//! - `FsTrustScanner`: Universal repo discovery + parallel static security scanner with explicit
//!   excluded/binary/oversized/inaccessible coverage accounting and zero raw secret file reads.
//! - `FsTrustStore`: External atomic JSON ledger store under `~/.local/state/meow-joy/trust/`
//!   (never pollutes target git repositories).

use crate::domain::interfaces::{ITrustScanner, ITrustStore};
use crate::domain::trust_models::{AssetInventoryEntry, TrustLedger, TrustWorkspaceSnapshot};
use crate::plumbing::path_utils::normalize_slashes;
use crate::plumbing::rot_healer::blake3_hex;
use crate::plumbing::security_scanner::{
    classify_asset_kind, detect_ecosystem, extract_surface_signals, scan_file_security,
    scan_sensitive_path_signal, DiscoveredAssetKind, FileSurfaceSignals, RawSecuritySignal,
};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TRUST_FILE_BYTES: u64 = 2 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const EXCLUDED_DIRS: &[&str] = &[
    ".git", "target", "node_modules", "dist", "build", ".next", ".nuxt",
    ".venv", "venv", "__pycache__", ".meow-cache", ".meow-state",
    ".meow-joy-archive", "vendor",
];

#[derive(Debug, Default, Clone)]
pub struct FsTrustScanner;

impl FsTrustScanner {
    pub fn new() -> Self {
        Self
    }
}

struct WalkSummary {
    candidates: Vec<(PathBuf, String, u64)>,
    skipped_excluded: usize,
    skipped_oversized: usize,
    inaccessible: usize,
}

struct PerFileResult {
    asset: AssetInventoryEntry,
    surface: Option<(String, FileSurfaceSignals)>,
    signals: Vec<RawSecuritySignal>,
}

fn is_excluded_rel(rel: &str) -> bool {
    rel.split('/').any(|seg| EXCLUDED_DIRS.contains(&seg))
}

fn collect_walk_candidates(canon_root: &Path) -> WalkSummary {
    let mut builder = WalkBuilder::new(canon_root);
    builder
        .follow_links(false)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .filter_entry(|e| {
            e.depth() == 0 || !EXCLUDED_DIRS.contains(&e.file_name().to_string_lossy().as_ref())
        });

    let mut summary = WalkSummary {
        candidates: Vec::new(),
        skipped_excluded: 0,
        skipped_oversized: 0,
        inaccessible: 0,
    };
    for entry_res in builder.build() {
        let Ok(entry) = entry_res else {
            summary.inaccessible += 1;
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let Ok(rel_os) = path.strip_prefix(canon_root) else {
            continue;
        };
        let rel = normalize_slashes(&rel_os.to_string_lossy());
        if is_excluded_rel(&rel) {
            summary.skipped_excluded += 1;
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            summary.inaccessible += 1;
            continue;
        };
        if meta.len() > MAX_TRUST_FILE_BYTES {
            summary.skipped_oversized += 1;
            continue;
        }
        summary.candidates.push((path.to_path_buf(), rel, meta.len()));
    }
    summary
}

fn inspect_single_file(
    abs_path: &Path,
    rel: String,
    len: u64,
    skipped_binary: &AtomicUsize,
    read_errors: &AtomicUsize,
) -> Option<PerFileResult> {
    let kind = classify_asset_kind(&rel);
    let eco = detect_ecosystem(&rel).map(String::from);

    if let Some(sens_sig) = scan_sensitive_path_signal(&rel) {
        let meta_hash = blake3_hex(format!("sensitive:{rel}:{len}").as_bytes());
        return Some(PerFileResult {
            asset: AssetInventoryEntry {
                path: rel,
                kind,
                ecosystem: eco,
                bytes: len,
                blake3_hash: meta_hash,
                owner: "Unknown".to_string(),
                verification_status: "metadata_only_content_withheld".to_string(),
            },
            surface: None,
            signals: vec![sens_sig],
        });
    }

    let Ok(bytes) = fs::read(abs_path) else {
        read_errors.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    if bytes.iter().take(1024).any(|&b| b == 0) {
        skipped_binary.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let Ok(content) = String::from_utf8(bytes) else {
        skipped_binary.fetch_add(1, Ordering::Relaxed);
        return None;
    };

    let hash = blake3_hex(content.as_bytes());
    let surface = if matches!(
        kind,
        DiscoveredAssetKind::SourceCode
            | DiscoveredAssetKind::Script
            | DiscoveredAssetKind::AgentConfig
            | DiscoveredAssetKind::RecoveryOrRunbook
            | DiscoveredAssetKind::ContainerOrIac
            | DiscoveredAssetKind::CiWorkflow
    ) {
        Some((rel.clone(), extract_surface_signals(&rel, &content)))
    } else {
        None
    };
    let signals = scan_file_security(&rel, &content, kind);
    Some(PerFileResult {
        asset: AssetInventoryEntry {
            path: rel,
            kind,
            ecosystem: eco,
            bytes: len,
            blake3_hash: hash,
            owner: "Unknown".to_string(),
            verification_status: "observed_static".to_string(),
        },
        surface,
        signals,
    })
}

impl ITrustScanner for FsTrustScanner {
    fn scan_trust_workspace(&self, root_dir: &str) -> Result<TrustWorkspaceSnapshot, String> {
        let root = Path::new(root_dir);
        if !root.exists() {
            return Err(format!("Target directory does not exist: {root_dir}"));
        }
        if !root.is_dir() {
            return Err(format!("Target path is not a directory: {root_dir}"));
        }
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let walk = collect_walk_candidates(&canon_root);
        let skipped_binary = AtomicUsize::new(0);
        let read_errors = AtomicUsize::new(0);

        let mut per_file: Vec<PerFileResult> = walk
            .candidates
            .into_par_iter()
            .filter_map(|(abs, rel, len)| {
                inspect_single_file(&abs, rel, len, &skipped_binary, &read_errors)
            })
            .collect();
        per_file.sort_by(|a, b| a.asset.path.cmp(&b.asset.path));

        let mut merkle_material = String::new();
        let mut asset_entries = Vec::with_capacity(per_file.len());
        let mut surface_signals = Vec::new();
        let mut raw_signals = Vec::new();
        for item in per_file {
            merkle_material.push_str(&item.asset.path);
            merkle_material.push(':');
            merkle_material.push_str(&item.asset.blake3_hash);
            merkle_material.push('\n');
            asset_entries.push(item.asset);
            if let Some(s) = item.surface {
                surface_signals.push(s);
            }
            raw_signals.extend(item.signals);
        }

        let scanned_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Ok(TrustWorkspaceSnapshot {
            root_dir: canon_root.to_string_lossy().to_string(),
            merkle_root: blake3_hex(merkle_material.as_bytes()),
            scanned_at_ms,
            files_inspected: asset_entries.len(),
            files_skipped_excluded: walk.skipped_excluded,
            files_skipped_binary: skipped_binary.load(Ordering::Relaxed),
            files_skipped_oversized: walk.skipped_oversized,
            files_inaccessible: walk.inaccessible + read_errors.load(Ordering::Relaxed),
            asset_entries,
            surface_signals,
            raw_signals,
        })
    }
}

#[derive(Debug, Clone)]
pub struct FsTrustStore {
    state_root: PathBuf,
}

impl FsTrustStore {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        Self {
            state_root: state_dir.unwrap_or_else(default_external_trust_dir),
        }
    }

    fn repo_dir(&self, root_dir: &str) -> PathBuf {
        let canonical = fs::canonicalize(root_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| root_dir.to_string());
        let repo_key = blake3_hex(canonical.as_bytes());
        self.state_root.join(format!("repo-{}", &repo_key[..16]))
    }
}

impl ITrustStore for FsTrustStore {
    fn load_ledger(&self, root_dir: &str) -> Result<Option<TrustLedger>, String> {
        let path = self.repo_dir(root_dir).join("ledger.json");
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read trust ledger {path:?}: {e}"))?;
        let parsed = serde_json::from_str::<TrustLedger>(&raw)
            .map_err(|e| format!("Corrupt trust ledger JSON {path:?}: {e}"))?;
        Ok(Some(parsed))
    }

    fn save_ledger(&self, root_dir: &str, ledger: &TrustLedger) -> Result<(), String> {
        let dir = self.repo_dir(root_dir);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create trust ledger dir {dir:?}: {e}"))?;
        let target = dir.join("ledger.json");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("ledger.json.tmp.{}.{}", std::process::id(), seq));
        let encoded = serde_json::to_string_pretty(ledger)
            .map_err(|e| format!("Failed to serialize trust ledger: {e}"))?;
        fs::write(&tmp, encoded)
            .map_err(|e| format!("Failed to write temp trust ledger: {e}"))?;
        fs::rename(&tmp, &target)
            .map_err(|e| format!("Failed to persist trust ledger atomically: {e}"))?;
        Ok(())
    }
}

fn default_external_trust_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("meow-joy").join("trust");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("state").join("meow-joy").join("trust");
    }
    std::env::temp_dir().join("meow-joy-trust-state")
}

/// Atomically writes a rendered Markdown trust report to disk.
pub fn write_trust_report_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create report dir {parent:?}: {e}"))?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), seq));
    fs::write(&tmp, content).map_err(|e| format!("Failed to write temp report {tmp:?}: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("Failed to persist report {path:?}: {e}"))?;
    Ok(())
}
