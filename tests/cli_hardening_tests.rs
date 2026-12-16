// [LAYER: UI]
//! CLI-wide systemic hardening & ergonomics regression tests:
//! 1. Path confinement & credential protection on `FsWorkspaceScanner::read_file`/`write_file`
//! 2. Concurrent multi-thread `fs2` locking on `FsArchBaselineStore::record_decision` (zero lost updates)
//! 3. Secret redaction in `meow-joy/v1` protocol error responses
//! 4. Unified `meow-joy doctor` CLI, `--strict`, `--json`, and protocol `"doctor"` contract.

use meow_joy::domain::arch_models::RemediationDecision;
use meow_joy::domain::interfaces::{IArchBaselineStore, IWorkspaceScanner};
use meow_joy::domain::trust_models::{FindingSeverity, TrustDecisionRequest, TrustMode};
use meow_joy::infrastructure::arch_store::FsArchBaselineStore;
use meow_joy::infrastructure::fs_scanner::FsWorkspaceScanner;
use meow_joy::protocol::{ProtocolRequest, dispatch_request};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_meow-joy"))
}

fn write_rel(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn fs_workspace_scanner_enforces_path_confinement_symlink_and_credential_guards() {
    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let root_s = ws.path().to_str().unwrap();

    write_rel(ws.path(), "src/safe.rs", "pub fn ok() {}\n");
    write_rel(ws.path(), ".env", "API_KEY=SUPER_SECRET_123456\n");
    write_rel(outside.path(), "victim.txt", "OUTSIDE_CONTENT\n");

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside.path().join("victim.txt"),
        ws.path().join("escape_link.txt"),
    )
    .unwrap();

    let scanner = FsWorkspaceScanner::new();

    // Legitimate in-workspace read/write succeeds
    assert!(scanner.read_file(root_s, "src/safe.rs").is_ok());
    assert!(
        scanner
            .write_file(root_s, "src/safe.rs", "pub fn ok() -> u8 { 1 }\n")
            .is_ok()
    );

    // Traversal `..`, absolute paths, credential stores, and symlink escapes MUST be rejected!
    assert!(scanner.read_file(root_s, "../victim.txt").is_err());
    assert!(scanner.write_file(root_s, "../pwned.txt", "bad").is_err());
    assert!(
        scanner
            .read_file(root_s, outside.path().join("victim.txt").to_str().unwrap())
            .is_err()
    );
    assert!(scanner.read_file(root_s, ".env").is_err());
    assert!(scanner.write_file(root_s, ".env", "OVERWRITE=1").is_err());
    #[cfg(unix)]
    {
        assert!(scanner.read_file(root_s, "escape_link.txt").is_err());
        assert!(
            scanner
                .write_file(root_s, "escape_link.txt", "OVERWRITE")
                .is_err()
        );
    }
}

#[test]
fn concurrent_arch_decision_writes_lose_zero_records_under_fs2_locking() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root_s = ws.path().to_str().unwrap().to_string();
    let store = Arc::new(FsArchBaselineStore::new(Some(state.path().to_path_buf())));

    let mut handles = Vec::new();
    for i in 0..8 {
        let st = Arc::clone(&store);
        let r = root_s.clone();
        handles.push(std::thread::spawn(move || {
            let dec = RemediationDecision {
                proposal_id: format!("prop_{i}"),
                status: "approved".to_string(),
                merkle_root: "merkle123".to_string(),
                rationale: format!("concurrent decision {i}"),
                decided_epoch_ms: i as u64,
            };
            st.record_decision(&r, &dec).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let loaded = store.load_decisions(&root_s).unwrap();
    assert_eq!(
        loaded.len(),
        8,
        "fs2 locked_update_json must preserve all 8 concurrent writes"
    );
}

#[test]
fn protocol_error_frames_redact_embedded_secrets() {
    let secret = "sk-ant-api03-1234567890ABCDEFGHIJKLMNOPQRSTUV";
    let resp = dispatch_request(&ProtocolRequest {
        v: 1,
        id: "err-redact".to_string(),
        method: "explain".to_string(),
        params: json!({ "code": secret }),
    });
    assert!(!resp.ok);
    let msg = resp.error.unwrap().message;
    assert!(
        !msg.contains(secret),
        "secret leaked into protocol error response: {msg}"
    );
    assert!(msg.contains("[REDACTED:anthropic_key]"));
}

#[test]
fn cli_and_protocol_workspace_doctor_contract() {
    let state = TempDir::new().unwrap();
    let state_s = state.path().to_str().unwrap();
    let repo = env!("CARGO_MANIFEST_DIR");

    // 1. CLI `meow-joy doctor` on MEOW-JOY itself
    let out = bin()
        .args(["--state-dir", state_s, "doctor", repo, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "doctor stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schemaVersion"], "meow-joy/doctor-v1");
    assert_eq!(v["failCount"], Value::from(0));
    assert_eq!(v["pillars"].as_array().unwrap().len(), 5);

    // 2. Protocol `doctor` method
    let resp = dispatch_request(&ProtocolRequest {
        v: 1,
        id: "doc-1".to_string(),
        method: "doctor".to_string(),
        params: json!({ "root": repo, "stateDir": state_s }),
    });
    assert!(resp.ok, "protocol doctor failed: {:?}", resp.error);
    assert!(
        resp.result.unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("Workspace Doctor")
    );

    // 3. `meow-joy --help` surfaces Quick Workflows navigation including `init` & `doctor`
    let help = bin().arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("QUICK WORKFLOWS:"));
    assert!(help_txt.contains("meow-joy init"));

    // 4. CLI stderr MUST redact secrets even on invalid-code error paths
    let secret = "sk-ant-api03-9999999999ABCDEFGHIJKLMNOPQRSTUV";
    let err_out = bin().args(["explain", secret]).output().unwrap();
    assert_eq!(err_out.status.code(), Some(2));
    let stderr_txt = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        !stderr_txt.contains(secret),
        "raw secret leaked to CLI stderr: {stderr_txt}"
    );
    assert!(stderr_txt.contains("[REDACTED:anthropic_key]"));
}

#[test]
fn cli_init_and_docs_fail_closed_confinement_contract() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = ws.path();
    let root_s = root.to_str().unwrap();
    let state_s = state.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    write_rel(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write_rel(root, "Cargo.lock", "# lock\n");
    write_rel(
        root,
        ".github/workflows/ci.yml",
        "name: ci\npermissions:\n  contents: read\njobs:\n  t:\n    steps:\n      - run: cargo test\n",
    );
    write_rel(
        root,
        "src/lib.rs",
        "// [LAYER: CORE]\n#![forbid(unsafe_code)]\npub fn ok() -> u32 { 1 }\n",
    );
    write_rel(
        root,
        "README.md",
        "<!-- [LAYER: UI] -->\n# Demo\n[bad-abs](/etc/hosts)\n",
    );

    // 1. docs-check fail-closed rejects absolute link `/etc/hosts` outside workspace
    let dc = meow_joy::docs_check(root_s, None).unwrap();
    assert!(!dc.passed, "absolute host path link must be flagged broken");

    // Fix README link so Day-0 init passes cleanly
    write_rel(root, "README.md", "<!-- [LAYER: UI] -->\n# Demo\n");

    // 2. One-command `meow-joy init` deploys skills + scaffolds + external arch & trust baselines + runs doctor
    let init_out = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "init",
            root_s,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let v: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(v["schemaVersion"], "meow-joy/init-v1");
    assert!(v["archBaselineId"].is_string());
    assert!(v["trustEngagementId"].is_string());
    assert_eq!(v["doctor"]["failCount"], Value::from(0));
    assert!(
        root.join(".agents/skills/trust-integrity/SKILL.md")
            .exists()
    );
    assert!(root.join(".agents/skills/dogfood-qa/SKILL.md").exists());
    assert!(root.join(".agents/skills/visual-docs/SKILL.md").exists());
    assert!(
        root.join(".agents/trust-integrity-engagement/ENGAGEMENT_CHARTER.md")
            .exists()
    );

    // Verify external ledger was sealed cleanly and target repo was NOT polluted with state/cache dirs
    let ledger = meow_joy::trust_ledger(root_s, Some(state.path().to_path_buf()))
        .unwrap()
        .unwrap();
    assert!(meow_joy::trust_verify_ledger_integrity(&ledger).verified);
    assert!(!root.join("ledger.json").exists());
    assert!(!root.join(".meow-state").exists());
}

#[test]
fn skill_deployer_refuses_symlink_overwrite_even_with_force() {
    #[allow(unused_variables)]
    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let victim = outside.path().join("host_file.txt");
    fs::write(&victim, "DO_NOT_OVERWRITE\n").unwrap();

    #[cfg(unix)]
    {
        let skill_dir = ws.path().join(".agents/skills/trust-integrity");
        fs::create_dir_all(&skill_dir).unwrap();
        std::os::unix::fs::symlink(&victim, skill_dir.join("SKILL.md")).unwrap();

        let res = meow_joy::skills_deploy(
            ws.path().to_str().unwrap(),
            &["trust-integrity".to_string()],
            false,
            true, // --force MUST STILL refuse symlink overwrite!
        );
        assert!(
            res.is_err(),
            "deploy --force must refuse overwriting symlink"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "DO_NOT_OVERWRITE\n");
    }
}

#[test]
fn concurrent_trust_decisions_stay_linearizable_with_valid_blake3_chain() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root_s = ws.path().to_str().unwrap().to_string();
    write_rel(ws.path(), "src/app.js", "const x = eval(input);\n");

    let scan = meow_joy::trust_scan(
        &root_s,
        TrustMode::FullAudit,
        &[],
        true,
        Some("eng-conc"),
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    let finding_id = scan
        .findings
        .iter()
        .find(|f| f.rule_id == "SEC-101")
        .unwrap()
        .id
        .clone();

    let mut handles = Vec::new();
    for i in 0..8 {
        let r = root_s.clone();
        let fid = finding_id.clone();
        let st = state.path().to_path_buf();
        handles.push(std::thread::spawn(move || {
            meow_joy::trust_decide(
                &r,
                &TrustDecisionRequest {
                    decision_id: format!("DEC-{i:03}"),
                    finding_id: fid,
                    chosen_action: "remediate".to_string(),
                    owner: format!("owner-{i}"),
                    rationale: format!("concurrent rationale {i}"),
                    rejected_alternatives: Vec::new(),
                    validation_requirements: String::new(),
                    review_conditions: String::new(),
                },
                Some(st),
            )
            .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let ledger = meow_joy::trust_ledger(&root_s, Some(state.path().to_path_buf()))
        .unwrap()
        .unwrap();
    assert_eq!(
        ledger.decisions.len(),
        8,
        "all 8 concurrent trust decisions must be preserved"
    );
    assert_eq!(
        ledger.audit_log.len(),
        9,
        "1 scan + 8 decisions = 9 chained audit events"
    );
    let integrity = meow_joy::trust_verify_ledger_integrity(&ledger);
    assert!(
        integrity.verified,
        "BLAKE3 chain must stay 100% intact under concurrency: {}",
        integrity.detail
    );
}

#[test]
fn git_tracked_dotenv_stays_critical_even_when_listed_in_gitignore() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = ws.path();
    let root_s = root.to_str().unwrap();

    // Initialize real git repo, stage .env FIRST, then add .env to .gitignore afterward
    let init_ok = Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .is_ok_and(|s| s.success());
    if !init_ok {
        return;
    }
    write_rel(root, ".env", "PROD_SECRET=1234567890abcdef\n");
    let _ = Command::new("git")
        .args(["add", "-f", ".env"])
        .current_dir(root)
        .status();
    write_rel(root, ".gitignore", ".env\n");

    let report = meow_joy::trust_scan(
        root_s,
        TrustMode::FullAudit,
        &[],
        false,
        None,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    let env_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "SEC-002")
        .expect("SEC-002 must fire");
    assert_eq!(
        env_finding.severity,
        FindingSeverity::Critical,
        "git-tracked .env must remain Critical even if .gitignore later mentions .env"
    );
}
