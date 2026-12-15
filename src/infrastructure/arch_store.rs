// [LAYER: INFRASTRUCTURE]
//! External filesystem store for Architectural Baselines (`FsArchBaselineStore`).
//! Persists baselines under `~/.local/state/meow-joy/arch/<repo-hash>/` with atomic writes
//! and path-traversal validation, never polluting target repositories.

use crate::domain::arch_models::{ArchitecturalBaseline, RemediationDecision};
use crate::domain::interfaces::IArchBaselineStore;
use crate::plumbing::rot_healer::blake3_hex;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

const MAX_RETAINED_AUTO_BASELINES: usize = 64;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct FsArchBaselineStore {
    state_root: PathBuf,
}

impl FsArchBaselineStore {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        let resolved = state_dir.unwrap_or_else(default_external_arch_dir);
        Self { state_root: resolved }
    }

    fn repo_dir(&self, root_dir: &str) -> PathBuf {
        let canonical = fs::canonicalize(root_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| root_dir.to_string());
        let repo_key = blake3_hex(canonical.as_bytes());
        self.state_root.join(format!("repo-{}", &repo_key[..16]))
    }

    fn validate_id(id: &str) -> Result<(), String> {
        if id.is_empty()
            || id.contains("..")
            || id.contains('/')
            || id.contains('\\')
            || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("Invalid baseline id `{id}`"));
        }
        Ok(())
    }
}

impl IArchBaselineStore for FsArchBaselineStore {
    fn save_baseline(&self, baseline: &ArchitecturalBaseline) -> Result<String, String> {
        Self::validate_id(&baseline.baseline_id)?;
        let dir = self.repo_dir(&baseline.root_dir);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create arch baseline dir {dir:?}: {e}"))?;
        let target = dir.join(format!("{}.json", baseline.baseline_id));
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("{}.json.tmp.{}.{}", baseline.baseline_id, std::process::id(), seq));
        let encoded = serde_json::to_string_pretty(baseline)
            .map_err(|e| format!("Failed to serialize baseline: {e}"))?;
        fs::write(&tmp, encoded)
            .map_err(|e| format!("Failed to write temp baseline: {e}"))?;
        fs::rename(&tmp, &target)
            .map_err(|e| format!("Failed to persist baseline atomically: {e}"))?;
        self.prune_old_auto_baselines(&baseline.root_dir);
        Ok(baseline.baseline_id.clone())
    }

    fn load_baseline(
        &self,
        root_dir: &str,
        baseline_id: &str,
    ) -> Result<Option<ArchitecturalBaseline>, String> {
        Self::validate_id(baseline_id)?;
        let path = self.repo_dir(root_dir).join(format!("{baseline_id}.json"));
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read baseline {baseline_id}: {e}"))?;
        let parsed = serde_json::from_str::<ArchitecturalBaseline>(&raw)
            .map_err(|e| format!("Corrupt baseline JSON {baseline_id}: {e}"))?;
        Ok(Some(parsed))
    }

    fn load_latest_baseline(
        &self,
        root_dir: &str,
    ) -> Result<Option<ArchitecturalBaseline>, String> {
        let ids = self.list_baselines(root_dir)?;
        let Some(latest_id) = ids.last() else {
            return Ok(None);
        };
        self.load_baseline(root_dir, latest_id)
    }

    fn list_baselines(&self, root_dir: &str) -> Result<Vec<String>, String> {
        let dir = self.repo_dir(root_dir);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries: Vec<(u64, String)> = Vec::new();
        let read_dir = fs::read_dir(&dir)
            .map_err(|e| format!("Failed to read arch baseline dir {dir:?}: {e}"))?;
        for item in read_dir.flatten() {
            let p = item.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if stem == "decisions" || stem == "index" || Self::validate_id(stem).is_err() {
                        continue;
                    }
                    let ts = parse_base_epoch_ms(stem).unwrap_or_else(|| {
                        item.metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0)
                    });
                    entries.push((ts, stem.to_string()));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(entries.into_iter().map(|(_, id)| id).collect())
    }

    fn record_decision(&self, root_dir: &str, decision: &RemediationDecision) -> Result<(), String> {
        Self::validate_id(&decision.proposal_id)?;
        let dir = self.repo_dir(root_dir);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Failed to create arch decision dir {dir:?}: {e}"))?;
        let mut all = self.load_decisions(root_dir)?;
        all.push(decision.clone());
        let path = dir.join("decisions.json");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("decisions.json.tmp.{}.{}", std::process::id(), seq));
        let encoded = serde_json::to_string_pretty(&all)
            .map_err(|e| format!("Failed to serialize decisions: {e}"))?;
        fs::write(&tmp, encoded)
            .map_err(|e| format!("Failed to write temp decisions: {e}"))?;
        fs::rename(&tmp, &path)
            .map_err(|e| format!("Failed to persist decisions atomically: {e}"))?;
        Ok(())
    }

    fn load_decisions(&self, root_dir: &str) -> Result<Vec<RemediationDecision>, String> {
        let path = self.repo_dir(root_dir).join("decisions.json");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read decisions.json: {e}"))?;
        serde_json::from_str::<Vec<RemediationDecision>>(&raw)
            .map_err(|e| format!("Corrupt decisions.json: {e}"))
    }
}

impl FsArchBaselineStore {
    fn prune_old_auto_baselines(&self, root_dir: &str) {
        let Ok(ids) = self.list_baselines(root_dir) else {
            return;
        };
        let auto_ids: Vec<String> = ids.into_iter().filter(|id| id.starts_with("base_")).collect();
        if auto_ids.len() <= MAX_RETAINED_AUTO_BASELINES {
            return;
        }
        let dir = self.repo_dir(root_dir);
        let to_remove = auto_ids.len() - MAX_RETAINED_AUTO_BASELINES;
        for old_id in auto_ids.into_iter().take(to_remove) {
            let _ = fs::remove_file(dir.join(format!("{old_id}.json")));
        }
    }
}

fn parse_base_epoch_ms(stem: &str) -> Option<u64> {
    let rest = stem.strip_prefix("base_")?;
    let ts_str = rest.split('_').next()?;
    ts_str.parse::<u64>().ok()
}

pub fn default_external_arch_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("MEOW_JOY_STATE_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir).join("arch");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("state").join("meow-joy").join("arch");
    }
    std::env::temp_dir().join("meow-joy-arch")
}
