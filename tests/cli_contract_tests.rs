// [LAYER: UI]
//! CLI boundary contract tests for the `meow-joy` binary.
//! Scope: ONLY guarantees that library tests cannot prove — exit codes, CLI flags,
//! output schemas (JSON/SARIF 2.1.0/GitHub/Compact), `explain` catalog, `heal --json` idempotency,
//! `zenith` CLI session lifecycle, and `MEOW-JOY`'s own Zenith self-audit gate.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_meow-joy"))
}

fn write_rel(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn cli_self_audit_passes_zenith_sovereign() {
    let out = bin()
        .args([
            "check",
            env!("CARGO_MANIFEST_DIR"),
            "--rot",
            "--doctor",
            "--theme",
            "zenith",
            "--no-cache",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "self-audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["passed"], Value::Bool(true));
    assert_eq!(v["summary"]["violationCount"], Value::from(0));
    assert_eq!(v["summary"]["rotIndex"], Value::from(100.0));
}

#[test]
fn cli_exit_codes_and_output_formats_contract() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();
    write_rel(root, "src/index.ts", "export const x = 1;\n");

    // Exit 1 on blocking violation + SARIF 2.1.0 schema
    let sarif_out = bin()
        .args([
            "check",
            root_s,
            "--theme",
            "zenith",
            "--no-cache",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    // GitHub annotations & compact formats
    let gh = bin()
        .args([
            "check",
            root_s,
            "--theme",
            "zenith",
            "--no-cache",
            "--format",
            "github",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&gh.stdout).contains("::error file=src/index.ts,"));

    let compact = bin()
        .args([
            "check",
            root_s,
            "--theme",
            "zenith",
            "--no-cache",
            "--format",
            "compact",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&compact.stdout).contains("E SPI-100 src/index.ts:1"));

    // Usage / input validation exit code 2
    for args in [
        vec!["check", root_s, "--theme", "bogus", "--no-cache"],
        vec![
            "check",
            root.join("src/index.ts").to_str().unwrap(),
            "--no-cache",
        ],
        vec!["check", root_s, "--scope", "src/missing.ts", "--no-cache"],
        vec!["explain", "UNKNOWN_CODE"],
    ] {
        let res = bin().args(&args).output().unwrap();
        assert_eq!(res.status.code(), Some(2), "expected exit 2 for {args:?}");
    }

    // Explain catalog covers all documented codes
    for code in [
        "SPI-100", "SPI-112", "SPI-115", "SPI-201", "SPI-205", "SPI-303", "ZENITH",
    ] {
        let res = bin().args(["explain", code]).output().unwrap();
        assert_eq!(res.status.code(), Some(0), "explain {code} failed");
    }
}

#[test]
fn cli_heal_idempotency_and_zenith_lifecycle_contract() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();
    let state_s = state.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    write_rel(
        root,
        "src/index.ts",
        "import { a, dead } from \"./b.ts\";\nconsole.log(a);\n",
    );
    write_rel(
        root,
        "src/b.ts",
        "export const a = 1;\nexport const dead = 2;\n",
    );

    // 1. Heal dry-run does not mutate; apply mutates; second apply is idempotent (0 changes)
    let dry = bin()
        .args(["heal", root_s, "--headers", "--rot", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    assert!(
        !fs::read_to_string(root.join("src/index.ts"))
            .unwrap()
            .contains("[LAYER:")
    );

    let h1 = bin()
        .args(["heal", root_s, "--headers", "--rot", "--json"])
        .output()
        .unwrap();
    assert_eq!(h1.status.code(), Some(0));
    let h2 = bin()
        .args(["heal", root_s, "--headers", "--rot", "--json"])
        .output()
        .unwrap();
    let h2_json: Value = serde_json::from_slice(&h2.stdout).unwrap();
    assert_eq!(h2_json[0]["totalChanges"], Value::from(0));
    assert_eq!(h2_json[1]["totalChanges"], Value::from(0));

    // 2. Zenith CLI lifecycle with external state & cache dirs + path-traversal guard
    let bad = bin()
        .args([
            "--state-dir",
            state_s,
            "zenith",
            "start",
            root_s,
            "--id",
            "../evil",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));

    let s0 = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "zenith",
            "start",
            root_s,
            "--id",
            "zcli",
        ])
        .output()
        .unwrap();
    assert_eq!(s0.status.code(), Some(0));
    assert!(!root.join(".meow-cache").exists());
    assert!(!root.join(".meow-state").exists());

    let list = bin()
        .args(["--state-dir", state_s, "zenith", "list"])
        .output()
        .unwrap();
    let list_v: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_v.as_array().unwrap().len(), 1);

    let fin = bin()
        .args(["--state-dir", state_s, "zenith", "finish", "zcli"])
        .output()
        .unwrap();
    assert_eq!(fin.status.code(), Some(0));
}

#[test]
fn cli_sweep_scan_and_apply_authorization_contract() {
    let state = TempDir::new().unwrap();
    let state_s = state.path().to_str().unwrap();

    // Mode A scan via CLI returns valid JSON with aggregate + self-measured telemetry
    let scan = bin()
        .args([
            "--state-dir",
            state_s,
            "sweep",
            "scan",
            env!("CARGO_MANIFEST_DIR"),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(v["mode"], "dry_run");
    assert_eq!(v["aggregate"]["workspaceCount"], Value::from(1));
    assert!(v["aggregate"]["totalTests"].as_u64().unwrap() >= 25);

    // Mode B apply without --proposal or --apply-safe must exit 2
    let unauth = bin()
        .args([
            "--state-dir",
            state_s,
            "sweep",
            "apply",
            env!("CARGO_MANIFEST_DIR"),
        ])
        .output()
        .unwrap();
    assert_eq!(unauth.status.code(), Some(2));
}

#[test]
fn cli_arch_baseline_list_alias_and_history_table_work() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root_s = ws.path().to_str().unwrap();
    let state_s = state.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    fs::create_dir_all(ws.path().join("src/domain")).unwrap();
    fs::write(
        ws.path().join("src/domain/sample.ts"),
        "// [LAYER: DOMAIN]\nexport function ok(x: number): number { return x + 1; }\n",
    )
    .unwrap();

    let save_out = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "arch",
            "baseline",
            root_s,
            "--save",
            "--id",
            "b1",
        ])
        .output()
        .unwrap();
    assert_eq!(save_out.status.code(), Some(0));

    let list_text = bin()
        .args(["--state-dir", state_s, "arch", "baseline", root_s, "--list"])
        .output()
        .unwrap();
    assert_eq!(list_text.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&list_text.stdout);
    assert!(txt.contains("ARCHITECTURAL BASELINE HISTORY"));
    assert!(txt.contains("b1"));

    let list_json = bin()
        .args([
            "--state-dir",
            state_s,
            "arch",
            "baseline",
            root_s,
            "--list",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(list_json.status.code(), Some(0));
    let ids: Value = serde_json::from_slice(&list_json.stdout).unwrap();
    assert_eq!(ids, serde_json::json!(["b1"]));
}
