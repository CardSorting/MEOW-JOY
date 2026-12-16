// [LAYER: INFRASTRUCTURE]
//! Safe, zero-`unsafe`, bounded, anti-thrashing workspace build-cache & Git maintenance sweeper
//! (`WorkspaceHygieneSweeper`). Decoupled from agent runtimes so every repo & host shares one
//! hardened implementation with explicit observability warnings.

use crate::domain::hygiene_models::{
    DiskPressureLevel, HygieneCandidateAction, HygieneSchedulePolicy, HygieneSweepMode,
    HygieneSweepReport,
};
use crate::domain::interfaces::IWorkspaceHygieneSweeper;
use crate::infrastructure::hygiene_discovery::{discover_candidates, has_runaway_cache_bloat};
use crate::infrastructure::hygiene_ops::{
    detect_long_running_workspace_processes, is_git_index_locked, is_git_repo, load_hygiene_ledger,
    merge_repo_hygiene_override, now_ms, probe_disk_space, probe_git_objects,
    remove_confined_target, run_git_gc, save_hygiene_ledger, try_acquire_hygiene_lock,
};
use crate::infrastructure::hygiene_surgical::surgical_rust_target_pass;
use crate::plumbing::hygiene_utils::{format_bytes_human, is_schedule_interval_elapsed};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

const FAILURE_BACKOFF_MS: u64 = 15 * 60 * 1000;
const MIN_EARLY_TRIGGER_GAP_MS: u64 = 15 * 60 * 1000;
const HYGIENE_AUDIT_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct CachedHygieneAudit {
    cached_at: Instant,
    stamps: Vec<(PathBuf, Option<SystemTime>)>,
    report: HygieneSweepReport,
}

fn hygiene_audit_cache() -> &'static RwLock<HashMap<PathBuf, CachedHygieneAudit>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, CachedHygieneAudit>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn capture_hygiene_stamps(canon_root: &Path) -> Vec<(PathBuf, Option<SystemTime>)> {
    let probes = [
        canon_root.to_path_buf(),
        canon_root.join("target"),
        canon_root.join("native/.build"),
        canon_root.join(".git/objects"),
        canon_root.join(".heav3ns/hygiene.json"),
    ];
    probes
        .into_iter()
        .map(|p| {
            let m = fs::metadata(&p).ok().and_then(|md| md.modified().ok());
            (p, m)
        })
        .collect()
}

fn stamps_unchanged(stamps: &[(PathBuf, Option<SystemTime>)]) -> bool {
    stamps
        .iter()
        .all(|(p, prev)| fs::metadata(p).ok().and_then(|md| md.modified().ok()) == *prev)
}

#[derive(Debug, Default, Clone)]
pub struct WorkspaceHygieneSweeper {
    state_root: Option<PathBuf>,
}

impl WorkspaceHygieneSweeper {
    pub fn new() -> Self {
        Self { state_root: None }
    }

    pub fn with_state_dir(state_root: Option<PathBuf>) -> Self {
        Self { state_root }
    }

    fn execute_pass(
        &self,
        workspace_root: &Path,
        policy: &HygieneSchedulePolicy,
        force: bool,
        mode: HygieneSweepMode,
    ) -> Result<HygieneSweepReport, String> {
        let started_at_ms = now_ms();
        let canon_root = workspace_root
            .canonicalize()
            .map_err(|e| format!("canonicalize workspace '{}': {e}", workspace_root.display()))?;
        if !canon_root.is_dir() {
            return Err(format!(
                "Workspace root '{}' is not a directory",
                canon_root.display()
            ));
        }
        let (policy, mut warnings) = merge_repo_hygiene_override(&canon_root, policy);

        let _lock = if mode != HygieneSweepMode::Audit {
            match try_acquire_hygiene_lock(&canon_root, self.state_root.as_deref())? {
                Some(l) => Some(l),
                None => {
                    return Err(
                        "Another workspace hygiene sweep is already in progress.".to_string()
                    );
                }
            }
        } else {
            None
        };

        let (disk_free_bytes, disk_total_bytes) = probe_disk_space(&canon_root);
        let disk_pressure = DiskPressureLevel::evaluate(
            disk_free_bytes,
            disk_total_bytes,
            policy.low_disk_free_bytes,
        );

        let (candidates, walk_budget_reached) =
            discover_candidates(&canon_root, &policy, force, disk_pressure);
        if walk_budget_reached {
            warnings.push(format!(
                "Filesystem walk cap ({} entries) reached; some deeply nested caches may be estimated.",
                policy.max_walk_entries
            ));
        }
        let (git_bytes_before, git_loose_before) =
            probe_git_objects(&canon_root, policy.max_walk_entries / 2);

        let mut removed_items = Vec::new();
        let mut untouched_advisories = Vec::new();
        let mut skipped_items = Vec::new();
        let mut reclaimable_bytes = 0u64;
        let mut reclaimed_bytes = 0u64;

        for mut item in candidates {
            match item.action {
                HygieneCandidateAction::Sweep => {
                    reclaimable_bytes = reclaimable_bytes.saturating_add(item.size_bytes);
                    if mode == HygieneSweepMode::Audit {
                        removed_items.push(item);
                    } else {
                        let clean_rel = item.relative_path.trim_end_matches('/');
                        match remove_confined_target(&canon_root, clean_rel) {
                            Ok(()) => {
                                reclaimed_bytes = reclaimed_bytes.saturating_add(item.size_bytes);
                                removed_items.push(item);
                            }
                            Err(err) => {
                                warnings
                                    .push(format!("Sweep skipped '{}': {err}", item.relative_path));
                                item.action = HygieneCandidateAction::SkipActive;
                                item.reason = format!("Skipped due to removal error: {err}");
                                skipped_items.push(item);
                            }
                        }
                    }
                }
                HygieneCandidateAction::PruneSurgical => {
                    reclaimable_bytes = reclaimable_bytes.saturating_add(item.size_bytes);
                    if mode == HygieneSweepMode::Audit {
                        removed_items.push(item);
                    } else {
                        let clean_rel = item.relative_path.trim_end_matches('/');
                        let target_path = canon_root.join(clean_rel);
                        let (pruned_bytes, pruned_files) = surgical_rust_target_pass(
                            &target_path,
                            policy.min_artifact_age_secs,
                            false,
                            policy.max_walk_entries / 2,
                        );
                        if pruned_bytes > 0 {
                            item.size_bytes = pruned_bytes;
                            item.file_count = pruned_files;
                            reclaimed_bytes = reclaimed_bytes.saturating_add(pruned_bytes);
                            removed_items.push(item);
                        } else {
                            item.action = HygieneCandidateAction::SkipFresh;
                            item.reason =
                                "Warm Rust cache required no surgical pruning".to_string();
                            skipped_items.push(item);
                        }
                    }
                }
                HygieneCandidateAction::KeepProtected => untouched_advisories.push(item),
                HygieneCandidateAction::SkipActive
                | HygieneCandidateAction::SkipTracked
                | HygieneCandidateAction::SkipFresh => skipped_items.push(item),
            }
        }

        let should_run_git_gc = mode != HygieneSweepMode::Audit
            && policy.sweep_git_gc
            && is_git_repo(&canon_root)
            && !is_git_index_locked(&canon_root)
            && (git_loose_before >= policy.git_gc_loose_threshold
                || (force && git_loose_before > 0)
                || (disk_pressure.is_urgent() && git_loose_before >= 100));

        let mut git_gc_ran = false;
        let mut git_bytes_after = git_bytes_before;
        if should_run_git_gc {
            let prune_now = force
                || git_loose_before >= policy.git_gc_loose_threshold.saturating_mul(2)
                || disk_pressure.is_urgent();
            match run_git_gc(&canon_root, prune_now) {
                Ok(true) => {
                    git_gc_ran = true;
                    let (after_bytes, _) =
                        probe_git_objects(&canon_root, policy.max_walk_entries / 2);
                    git_bytes_after = after_bytes;
                    reclaimed_bytes = reclaimed_bytes
                        .saturating_add(git_bytes_before.saturating_sub(git_bytes_after));
                }
                Ok(false) => {}
                Err(err) => warnings.push(format!("git gc warning: {err}")),
            }
        }

        let orphan_process_advisories = detect_long_running_workspace_processes(&canon_root);
        if mode != HygieneSweepMode::Audit && (reclaimed_bytes > 0 || git_gc_ran) {
            crate::infrastructure::workspace_index::invalidate_all_workspace_caches();
        }
        let finished_ms = now_ms();
        let duration_ms = finished_ms.saturating_sub(started_at_ms);
        let removed_count = removed_items.len();

        let next_scheduled_at_ms = if policy.enabled {
            finished_ms.saturating_add(policy.interval_secs.saturating_mul(1_000))
        } else {
            0
        };

        let summary = match mode {
            HygieneSweepMode::Audit => {
                if reclaimable_bytes == 0 {
                    "Workspace is clean; no stale build caches need sweeping.".to_string()
                } else {
                    format!(
                        "Found {} across {} reclaimable cache item(s) ({} protected item(s) left untouched).",
                        format_bytes_human(reclaimable_bytes),
                        removed_count,
                        untouched_advisories.len()
                    )
                }
            }
            HygieneSweepMode::Scheduled | HygieneSweepMode::Manual => {
                if reclaimed_bytes == 0 && !git_gc_ran {
                    "Workspace sweep checked repository health; no stale caches required removal."
                        .to_string()
                } else if git_gc_ran {
                    format!(
                        "Reclaimed {} ({} cache item(s) cleaned + git gc compacted {} -> {}).",
                        format_bytes_human(reclaimed_bytes),
                        removed_count,
                        format_bytes_human(git_bytes_before),
                        format_bytes_human(git_bytes_after)
                    )
                } else {
                    format!(
                        "Reclaimed {} across {} stale build cache item(s); git status remains clean.",
                        format_bytes_human(reclaimed_bytes),
                        removed_count
                    )
                }
            }
        };

        let mut ledger = load_hygiene_ledger(&canon_root, self.state_root.as_deref());
        if mode == HygieneSweepMode::Audit {
            ledger.last_audit_at_ms = finished_ms;
        } else {
            ledger.last_sweep_at_ms = finished_ms;
            ledger.last_reclaimed_bytes = reclaimed_bytes;
            ledger.total_reclaimed_bytes =
                ledger.total_reclaimed_bytes.saturating_add(reclaimed_bytes);
            ledger.sweep_count = ledger.sweep_count.saturating_add(1);
            ledger.consecutive_failures = 0;
            ledger.cooldown_until_ms = 0;
            ledger.last_summary = Some(summary.clone());
        }
        if let Err(err) = save_hygiene_ledger(&canon_root, self.state_root.as_deref(), &ledger) {
            warnings.push(format!("Failed to persist hygiene ledger: {err}"));
        }

        Ok(HygieneSweepReport {
            workspace_root: canon_root.to_string_lossy().to_string(),
            mode,
            started_at_ms,
            duration_ms,
            reclaimable_bytes,
            reclaimed_bytes,
            removed_count,
            git_gc_ran,
            git_loose_objects_before: git_loose_before,
            git_bytes_before,
            git_bytes_after,
            cas_reconciled: false,
            disk_free_bytes,
            disk_total_bytes,
            disk_pressure,
            walk_budget_reached,
            removed_items,
            untouched_advisories,
            skipped_items,
            orphan_process_advisories,
            warnings,
            next_scheduled_at_ms,
            summary,
        })
    }
}

impl IWorkspaceHygieneSweeper for WorkspaceHygieneSweeper {
    fn audit_workspace(
        &self,
        workspace_root: &Path,
        policy: &HygieneSchedulePolicy,
    ) -> Result<HygieneSweepReport, String> {
        let canon = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        if let Ok(guard) = hygiene_audit_cache().read() {
            if let Some(hit) = guard.get(&canon) {
                if hit.cached_at.elapsed() <= HYGIENE_AUDIT_CACHE_TTL
                    && stamps_unchanged(&hit.stamps)
                {
                    return Ok(hit.report.clone());
                }
            }
        }
        let stamps = capture_hygiene_stamps(&canon);
        let report = self.execute_pass(workspace_root, policy, false, HygieneSweepMode::Audit)?;
        if let Ok(mut guard) = hygiene_audit_cache().write() {
            if guard.len() >= 16 && !guard.contains_key(&canon) {
                if let Some(evict) = guard.keys().next().cloned() {
                    guard.remove(&evict);
                }
            }
            guard.insert(
                canon,
                CachedHygieneAudit {
                    cached_at: Instant::now(),
                    stamps,
                    report: report.clone(),
                },
            );
        }
        Ok(report)
    }

    fn sweep_workspace(
        &self,
        workspace_root: &Path,
        policy: &HygieneSchedulePolicy,
        force: bool,
        mode: HygieneSweepMode,
    ) -> Result<HygieneSweepReport, String> {
        if let Ok(canon) = workspace_root.canonicalize() {
            if let Ok(mut guard) = hygiene_audit_cache().write() {
                guard.remove(&canon);
            }
        }
        match self.execute_pass(workspace_root, policy, force, mode) {
            Ok(report) => Ok(report),
            Err(err) => {
                if let Ok(canon) = workspace_root.canonicalize() {
                    let mut ledger = load_hygiene_ledger(&canon, self.state_root.as_deref());
                    ledger.consecutive_failures = ledger.consecutive_failures.saturating_add(1);
                    let backoff = FAILURE_BACKOFF_MS
                        .saturating_mul((ledger.consecutive_failures as u64).min(8));
                    ledger.cooldown_until_ms = now_ms().saturating_add(backoff);
                    let _ = save_hygiene_ledger(&canon, self.state_root.as_deref(), &ledger);
                }
                Err(err)
            }
        }
    }

    fn status_snapshot(
        &self,
        workspace_root: &Path,
        policy: &HygieneSchedulePolicy,
    ) -> Result<Value, String> {
        let canon = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let (policy, warnings) = merge_repo_hygiene_override(&canon, policy);
        let ledger = load_hygiene_ledger(&canon, self.state_root.as_deref());
        let (free, total) = probe_disk_space(&canon);
        let pressure = DiskPressureLevel::evaluate(free, total, policy.low_disk_free_bytes);
        let now = now_ms();
        let due = self.is_sweep_due(&canon, &policy, now);
        let next_scheduled = if !policy.enabled {
            0
        } else if ledger.last_sweep_at_ms == 0 {
            now
        } else {
            ledger
                .last_sweep_at_ms
                .saturating_add(policy.interval_secs.saturating_mul(1_000))
        };
        Ok(json!({
            "workspaceRoot": canon.to_string_lossy(),
            "enabled": policy.enabled,
            "policy": policy,
            "due": due,
            "lastSweepAtMs": ledger.last_sweep_at_ms,
            "lastAuditAtMs": ledger.last_audit_at_ms,
            "nextScheduledAtMs": next_scheduled,
            "lastReclaimedBytes": ledger.last_reclaimed_bytes,
            "totalReclaimedBytes": ledger.total_reclaimed_bytes,
            "sweepCount": ledger.sweep_count,
            "consecutiveFailures": ledger.consecutive_failures,
            "lastSummary": ledger.last_summary,
            "diskFreeBytes": free,
            "diskTotalBytes": total,
            "diskFreeHuman": format_bytes_human(free),
            "diskPressure": pressure.as_str(),
            "warnings": warnings,
        }))
    }

    fn is_sweep_due(
        &self,
        workspace_root: &Path,
        policy: &HygieneSchedulePolicy,
        current_ms: u64,
    ) -> bool {
        let canon = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let (policy, _) = merge_repo_hygiene_override(&canon, policy);
        if !policy.enabled {
            return false;
        }
        let ledger = load_hygiene_ledger(&canon, self.state_root.as_deref());
        if ledger.cooldown_until_ms > current_ms {
            return false;
        }
        if is_schedule_interval_elapsed(
            ledger.last_sweep_at_ms,
            current_ms,
            policy.interval_secs,
            ledger.cooldown_until_ms,
        ) {
            return true;
        }
        if current_ms.saturating_sub(ledger.last_sweep_at_ms) < MIN_EARLY_TRIGGER_GAP_MS {
            return false;
        }
        let (free, total) = probe_disk_space(&canon);
        let pressure = DiskPressureLevel::evaluate(free, total, policy.low_disk_free_bytes);
        if pressure.is_urgent() {
            return true;
        }
        has_runaway_cache_bloat(&canon, &policy)
    }
}
