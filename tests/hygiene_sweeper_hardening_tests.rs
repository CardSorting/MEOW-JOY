// [LAYER: CORE]
//! Adversarial regression tests for the hardened MEOW-JOY Workspace Hygiene Sweeper,
//! zero-Git-pollution external trash staging, strict read-only audit, bounded self-pruning
//! state GC, anti-thrash exponential backoff, fail-closed Git tracking, and bounded stores.

use meow_joy::domain::hygiene_models::{
    HygieneLedgerState, HygieneSchedulePolicy, HygieneSweepMode,
};
use meow_joy::domain::interfaces::{IPressureStore, IWorkspaceHygieneSweeper};
use meow_joy::domain::pressure_models::PressureLevel;
use meow_joy::infrastructure::hygiene_ops::{
    load_hygiene_ledger, now_ms, prune_hygiene_state_root, save_hygiene_ledger,
    try_acquire_hygiene_lock, workspace_hygiene_state_dir,
};
use meow_joy::infrastructure::hygiene_sweeper::WorkspaceHygieneSweeper;
use meow_joy::infrastructure::pressure_store::FsPressureStore;
use meow_joy::plumbing::hygiene_utils::{
    compute_failure_backoff_ms, is_path_protected, is_safe_relative_sweep_path,
    parse_lsof_batched_cwds,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn write_bytes(path: &Path, len: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, vec![b'x'; len]).unwrap();
}

/// Proves zero-Git-pollution external staging, legacy `.meow-sweep-trash-*` evacuation,
/// deep (>70-level) directory healing removal, read-only (`0o444`) file removal, and zero
/// leftover `.trash/` or in-tree trash directories after `hygiene_sweep`.
#[test]
fn hygiene_sweep_never_spawns_in_tree_trash_and_keeps_git_clean() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = tmp.path();

    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(root.join(".gitignore"), "/target\n").unwrap();
    fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["add", ".gitignore", "Cargo.toml", "src/lib.rs"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .status()
            .unwrap()
            .success()
    );

    // Seed `target/` with nested build files, a read-only file, and a >70-level deep directory
    write_bytes(&root.join("target/debug/deps/libfoo-0123456789abcdef.rlib"), 8_192);
    let ro_file = root.join("target/debug/readonly.dat");
    write_bytes(&ro_file, 1_024);
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    let mut deep = root.join("target/deep");
    for i in 0..72 {
        deep.push(format!("d{i}"));
    }
    write_bytes(&deep.join("leaf.o"), 512);

    // Also seed a legacy stranded `.meow-sweep-trash-*` dir inside the repo root
    write_bytes(&root.join(".meow-sweep-trash-99999-1-1/orphan.o"), 2_048);

    let report = meow_joy::hygiene_sweep(
        root.to_str().unwrap(),
        &HygieneSchedulePolicy::default(),
        true,
        HygieneSweepMode::Manual,
        Some(state.path().to_path_buf()),
    )
    .unwrap();

    assert!(report.reclaimed_bytes >= 8_192 + 1_024 + 512 + 2_048);
    assert!(!root.join("target").exists(), "target/ must be completely removed");
    assert!(
        !root.join(".meow-sweep-trash-99999-1-1").exists(),
        "legacy in-tree trash dir must be completely evacuated and removed"
    );
    for entry in fs::read_dir(root).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".meow-sweep-trash-") && !name.starts_with(".heav3ns-sweep-trash-"),
            "sweeper leaked in-tree trash dir: {name}"
        );
    }
    assert!(
        !state.path().join(".trash").exists(),
        "external .trash staging directory must be removed after sweep completes"
    );
    let status_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        status_out.stdout.is_empty(),
        "git status must be 100% clean, got: {}",
        String::from_utf8_lossy(&status_out.stdout)
    );
}

/// Proves the Strict Read-Only Audit Invariant (audit NEVER spawns state dirs/files on disk)
/// and policy-aware audit caching (different policies never collide in the 5s cache).
#[test]
fn hygiene_audit_is_strictly_read_only_and_policy_aware_cached() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = ws.path();

    write_bytes(&root.join("package.json"), 32);
    write_bytes(&root.join("node_modules/pkg/index.js"), 4_096);

    let default_policy = HygieneSchedulePolicy {
        min_artifact_age_secs: 0,
        include_node_modules: false,
        ..Default::default()
    };
    let rep1 = meow_joy::hygiene_audit(
        root.to_str().unwrap(),
        &default_policy,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(rep1.reclaimable_bytes, 0);
    assert_eq!(rep1.untouched_advisories.len(), 1);
    assert_eq!(
        fs::read_dir(state.path()).unwrap().count(),
        0,
        "read-only hygiene_audit must NEVER create state directories or files"
    );

    let opt_in_policy = HygieneSchedulePolicy {
        min_artifact_age_secs: 0,
        include_node_modules: true,
        ..Default::default()
    };
    let rep2 = meow_joy::hygiene_audit(
        root.to_str().unwrap(),
        &opt_in_policy,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        rep2.reclaimable_bytes >= 4_096,
        "policy-aware audit cache must distinguish include_node_modules=true from false"
    );
    assert_eq!(fs::read_dir(state.path()).unwrap().count(), 0);
}

/// Proves bounded self-pruning state GC reaps dead-workspace dirs and enforces the 128-dir ceiling,
/// and proves external `.trash` crash recovery drains leftover staged directories automatically.
#[test]
fn hygiene_state_gc_enforces_cap_and_drains_external_trash() {
    let state = TempDir::new().unwrap();
    let live_ws = TempDir::new().unwrap();
    let canon_live = live_ws.path().canonicalize().unwrap();

    for i in 0..5 {
        let dead_path = state.path().join(format!("dead_ws_{i:010}"));
        fs::create_dir_all(&dead_path).unwrap();
        let ledger = HygieneLedgerState {
            workspace_root: Some(format!("/nonexistent/deleted_temp_ws_{i}")),
            sweep_count: 1,
            ..Default::default()
        };
        fs::write(
            dead_path.join("hygiene_state.json"),
            serde_json::to_string(&ledger).unwrap(),
        )
        .unwrap();
    }
    for i in 0..135 {
        let d = state.path().join(format!("live_ws_{i:010}"));
        fs::create_dir_all(&d).unwrap();
        let ledger = HygieneLedgerState {
            workspace_root: Some(canon_live.to_string_lossy().into_owned()),
            sweep_count: 1,
            ..Default::default()
        };
        fs::write(
            d.join("hygiene_state.json"),
            serde_json::to_string(&ledger).unwrap(),
        )
        .unwrap();
    }

    let pruned = prune_hygiene_state_root(Some(state.path()), None, true);
    assert!(
        pruned >= 12,
        "expected >= 12 pruned dirs (5 dead + >=7 excess over 128 cap), got {pruned}"
    );
    let remaining = fs::read_dir(state.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .count();
    assert!(
        remaining <= 128,
        "state root must be strictly bounded to <= 128 workspaces, found {remaining}"
    );

    let ws_hash = workspace_hygiene_state_dir(&canon_live, Some(state.path()))
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let crashed_trash = state
        .path()
        .join(".trash")
        .join(format!("{ws_hash}-99999-1-1"));
    write_bytes(&crashed_trash.join("leftover.rlib"), 6_144);
    save_hygiene_ledger(&canon_live, Some(state.path()), &HygieneLedgerState::default()).unwrap();

    let swept = meow_joy::hygiene_sweep(
        canon_live.to_str().unwrap(),
        &HygieneSchedulePolicy::default(),
        false,
        HygieneSweepMode::Manual,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert!(swept.reclaimed_bytes >= 6_144);
    assert!(!crashed_trash.exists());
    assert!(!state.path().join(".trash").exists());
}

/// Proves zero-allocation path guards, prefix protection accuracy, batched `lsof` parsing,
/// and exponential failure backoff clamping.
#[test]
fn hygiene_utils_zero_alloc_guards_batched_lsof_and_backoff() {
    assert!(!is_safe_relative_sweep_path(".meow-joy/hygiene.json"));
    assert!(!is_safe_relative_sweep_path("foo/.git/objects"));
    assert!(!is_safe_relative_sweep_path("../escape"));
    assert!(is_safe_relative_sweep_path("target"));
    assert!(is_safe_relative_sweep_path("crates/sub/target"));

    let protected = vec!["dist".to_string(), "apps/web/build".to_string()];
    assert!(is_path_protected("dist", &protected));
    assert!(is_path_protected("dist/assets", &protected));
    assert!(!is_path_protected("dist_other", &protected));
    assert!(is_path_protected("apps/web/build", &protected));

    let lsof_out = "p101\nfcwd\nn/Users/dev/repo-a\np202\nfcwd\nn/Users/dev/repo-b\n";
    let parsed = parse_lsof_batched_cwds(lsof_out);
    assert_eq!(
        parsed,
        vec![("101", "/Users/dev/repo-a"), ("202", "/Users/dev/repo-b")]
    );

    assert_eq!(compute_failure_backoff_ms(0, 1_000, 10_000), 0);
    assert_eq!(compute_failure_backoff_ms(1, 1_000, 10_000), 1_000);
    assert_eq!(compute_failure_backoff_ms(2, 1_000, 10_000), 2_000);
    assert_eq!(compute_failure_backoff_ms(5, 1_000, 10_000), 10_000);
}

/// Proves anti-thrash exponential backoff engages on contention failure (suppressing `is_sweep_due`
/// during cooldown) and Git-tracked cache directories are preserved fail-closed.
#[test]
fn hygiene_sweep_backoff_on_failure_and_fail_closed_git_tracking() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = tmp.path();

    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(root.join("package.json"), "{}\n").unwrap();
    write_bytes(&root.join("dist/tracked_bundle.js"), 1_024);
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["add", "package.json", "dist/tracked_bundle.js"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "track dist",
            ])
            .status()
            .unwrap()
            .success()
    );

    write_bytes(&root.join("Cargo.toml"), 32);
    write_bytes(&root.join("target/debug/app.o"), 4_096);

    let sweeper = WorkspaceHygieneSweeper::with_state_dir(Some(state.path().to_path_buf()));
    let policy = HygieneSchedulePolicy {
        min_artifact_age_secs: 0,
        ..Default::default()
    };

    let rep = sweeper
        .sweep_workspace(root, &policy, true, HygieneSweepMode::Manual)
        .unwrap();
    assert!(
        root.join("dist/tracked_bundle.js").is_file(),
        "Git-tracked dist/ must never be deleted"
    );
    assert!(!root.join("target").exists());
    assert!(rep.skipped_items.iter().any(|s| s.relative_path == "dist/"));

    let _held_lock = try_acquire_hygiene_lock(root, Some(state.path()))
        .unwrap()
        .expect("must acquire lock");
    let err = sweeper.sweep_workspace(root, &policy, false, HygieneSweepMode::Scheduled);
    assert!(err.is_err());
    drop(_held_lock);

    let ledger = load_hygiene_ledger(root, Some(state.path()));
    assert!(ledger.consecutive_failures >= 1);
    assert!(ledger.cooldown_until_ms > now_ms());
    assert!(
        !sweeper.is_sweep_due(root, &policy, now_ms()),
        "is_sweep_due must return false during failure backoff cooldown"
    );
}

/// Proves `FsPressureStore` uses a single shared `pressure.lock` and caps retained sessions to <= 64.
#[test]
fn pressure_store_uses_shared_lock_and_bounds_sessions_on_disk() {
    let ws = TempDir::new().unwrap();
    fs::write(ws.path().join("README.md"), "<!-- [LAYER: UI] -->\n# Demo\n").unwrap();
    let state = TempDir::new().unwrap();
    let (template, _) = meow_joy::pressure_invoke(
        ws.path().to_str().unwrap(),
        PressureLevel::Level4DownwardAuraCollapse,
        Some("pc_seed"),
        None,
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .unwrap();
    let store = FsPressureStore::new(Some(state.path().to_path_buf()));

    for i in 0..70 {
        let mut sess = template.clone();
        sess.session_id = format!("pc_{i:04}");
        sess.updated_at_ms = 1_000 + i as u64;
        store.save_session(&sess).unwrap();
    }

    let mut jsonb_count = 0usize;
    let mut lock_count = 0usize;
    for entry in fs::read_dir(state.path()).unwrap().flatten() {
        let n = entry.file_name().to_string_lossy().into_owned();
        if n.ends_with(".jsonb") {
            jsonb_count += 1;
        } else if n.ends_with(".lock") {
            lock_count += 1;
        }
    }
    assert_eq!(lock_count, 1, "must use single shared pressure.lock");
    assert!(
        jsonb_count <= 64,
        "pressure store must cap retained sessions to <= 64, found {jsonb_count}"
    );
}
