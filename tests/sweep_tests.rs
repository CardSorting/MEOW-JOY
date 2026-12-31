// [LAYER: CORE]
//! Focused behavioral tests for the Cross-Workspace Test Suite Sweeper & Consolidator:
//! polyglot discovery, semantic contract preservation, Mode A dry-run, Mode B safe apply,
//! byte-for-byte rollback, auto-rollback on verification failure, and hash-validated knowledge.

use meow_joy::domain::sweep_models::{ContractBoundary, SweepFindingKind, TestValueClass};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_rel(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn sweeps_polyglot_workspaces_and_preserves_distinct_contract_boundaries() {
    let ws_ts = TempDir::new().unwrap();
    let ws_py = TempDir::new().unwrap();
    let ws_go = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();

    // Workspace 1: TypeScript (Vitest) with a DomainUnit test AND a CliContract test sharing tokens
    // plus a flaky test and a 0-assertion low-value test and an unused test helper
    write_rel(
        ws_ts.path(),
        "tests/domain_billing.test.ts",
        r#"import { test, expect } from "vitest";
import { calcInvoice } from "../src/billing";

test("calculates invoice discount SPI-205", () => {
  const total = calcInvoice(100, 20);
  expect(total).toBe(80);
  expect(total).toBeGreaterThan(0);
});

test("flaky sleep test", () => {
  setTimeout(() => {}, 50);
  const p = "/tmp/shared-fixture.json";
  expect(p).toContain("shared");
});

test("empty assertion smoke", () => {
  calcInvoice(10, 0);
});
"#,
    );
    write_rel(
        ws_ts.path(),
        "tests/cli_billing.test.ts",
        r#"import { test, expect } from "vitest";
import { execSync } from "node:child_process";

test("cli calculates invoice discount SPI-205", () => {
  const out = execSync("billing-cli --amount 100 --discount 20").toString();
  expect(out).toContain("80");
  expect(out).toContain("SPI-205");
});
"#,
    );
    write_rel(
        ws_ts.path(),
        "tests/unused_helper.ts",
        "export function deadFixtureHelper() { return 42; }\n",
    );

    // Workspace 2: Python (pytest)
    write_rel(
        ws_py.path(),
        "tests/test_pricing.py",
        r#"import pytest

def test_apply_coupon():
    price = 100 - 15
    assert price == 85
"#,
    );

    // Workspace 3: Go (go-test)
    write_rel(
        ws_go.path(),
        "pricing_test.go",
        r#"package pricing

import "testing"

func TestCalculateTax(t *testing.T) {
    got := 10 * 2
    if got != 20 {
        t.Fatalf("expected 20, got %d", got)
    }
}
"#,
    );

    let roots = vec![
        ws_ts.path().to_str().unwrap().to_string(),
        ws_py.path().to_str().unwrap().to_string(),
        ws_go.path().to_str().unwrap().to_string(),
    ];
    let report = meow_joy::sweep_workspaces(&roots, Some(state.path().to_path_buf())).unwrap();

    assert_eq!(report.aggregate.workspace_count, 3);
    assert_eq!(report.aggregate.total_tests, 6);

    let ts_ws = &report.workspaces[0];
    assert!(ts_ws.detected_languages.contains(&"typescript".to_string()));
    assert!(ts_ws.detected_frameworks.contains(&"vitest".to_string()));
    assert!(
        ts_ws
            .findings
            .iter()
            .any(|f| f.kind == SweepFindingKind::FlakyHazard)
    );
    assert!(
        ts_ws
            .findings
            .iter()
            .any(|f| f.kind == SweepFindingKind::LowValueNoAssertions)
    );
    assert!(
        ts_ws
            .findings
            .iter()
            .any(|f| f.kind == SweepFindingKind::ExcessiveInfrastructure
                && f.file.contains("unused_helper"))
    );

    // HARD CONTRACT PRESERVATION: DomainUnit vs CliContract must NEVER be marked safe_to_auto_apply
    for p in &ts_ws.proposals {
        if p.primary_boundary != p.redundant_boundaries[0] {
            assert!(
                !p.safe_to_auto_apply,
                "cross-boundary proposal must never auto-apply"
            );
            assert_eq!(p.action, TestValueClass::Retain);
        }
    }

    let py_ws = &report.workspaces[1];
    assert!(py_ws.detected_languages.contains(&"python".to_string()));
    assert!(py_ws.detected_frameworks.contains(&"pytest".to_string()));

    let go_ws = &report.workspaces[2];
    assert!(go_ws.detected_languages.contains(&"go".to_string()));
    assert!(go_ws.detected_frameworks.contains(&"go-test".to_string()));
    assert_eq!(
        go_ws.classified_tests[0].contract_boundary,
        ContractBoundary::DomainUnit
    );
}

#[test]
fn mode_b_safe_apply_rollback_and_hash_validated_rejection() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = ws.path();
    let root_s = root.to_str().unwrap();

    let original_content = r#"// [LAYER: CORE]
#[test]
fn validates_order_total_primary() {
    let subtotal = 100;
    let discount = 15;
    let tax = 5;
    let total = subtotal - discount + tax;
    assert_eq!(total, 90);
    assert!(total > 0);
}

#[test]
fn validates_order_total_duplicate() {
    let amount = 100;
    let rebate = 15;
    let fee = 5;
    let final_sum = amount - rebate + fee;
    assert_eq!(final_sum, 90);
    assert!(final_sum > 0);
}
"#;
    write_rel(root, "tests/orders_test.rs", original_content);

    // 1. Mode A scan detects exact structural duplicate safe to consolidate
    let scan = meow_joy::sweep_workspaces(&[root_s.to_string()], Some(state.path().to_path_buf()))
        .unwrap();
    assert_eq!(scan.aggregate.safe_auto_apply_proposals, 1);
    let prop = &scan.workspaces[0].proposals[0];
    assert!(prop.safe_to_auto_apply);
    assert!(prop.contract_preserved);
    assert!(prop.potentially_lost_guarantees.is_empty());

    // 2. Mode B refuses without explicit authorization
    assert!(
        meow_joy::sweep_apply(
            root_s,
            &[],
            false,
            false,
            false,
            Some(state.path().to_path_buf())
        )
        .is_err()
    );

    // 3. Dry-run preview does not mutate workspace
    let dry = meow_joy::sweep_apply(
        root_s,
        &[],
        true,
        true,
        false,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(dry.measured_tests_removed, 1);
    assert_eq!(
        fs::read_to_string(root.join("tests/orders_test.rs")).unwrap(),
        original_content
    );

    // 4. Reject proposal -> next scan marks REJECTED_KNOWN and disables auto-apply
    let rej = meow_joy::sweep_reject(
        root_s,
        &prop.proposal_id,
        "Intentional regression duplicate during migration",
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(rej.decision, "REJECTED");

    let scan_after_reject =
        meow_joy::sweep_workspaces(&[root_s.to_string()], Some(state.path().to_path_buf()))
            .unwrap();
    assert_eq!(
        scan_after_reject.workspaces[0].proposals[0].status,
        "REJECTED_KNOWN"
    );
    assert!(!scan_after_reject.workspaces[0].proposals[0].safe_to_auto_apply);

    // 5. Modifying the file invalidates the rejection automatically (hash-validated knowledge!)
    let modified_content = format!("{original_content}\n// touched\n");
    write_rel(root, "tests/orders_test.rs", &modified_content);
    let scan_after_edit =
        meow_joy::sweep_workspaces(&[root_s.to_string()], Some(state.path().to_path_buf()))
            .unwrap();
    assert_eq!(
        scan_after_edit.workspaces[0].proposals[0].status,
        "PROPOSED"
    );
    assert!(scan_after_edit.workspaces[0].proposals[0].safe_to_auto_apply);

    // 6. Controlled Mode B apply removes only the redundant duplicate & records snapshot
    let applied = meow_joy::sweep_apply(
        root_s,
        &[],
        true,
        false,
        false,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(applied.files_modified, 1);
    assert_eq!(applied.measured_tests_removed, 1);
    assert!(!applied.rolled_back);
    let snap_id = applied.snapshot_id.clone().unwrap();

    let after_apply = fs::read_to_string(root.join("tests/orders_test.rs")).unwrap();
    assert!(after_apply.contains("validates_order_total_primary"));
    assert!(!after_apply.contains("validates_order_total_duplicate"));

    // 7. Rollback restores byte-for-byte original content
    let rb = meow_joy::sweep_rollback(&snap_id, Some(state.path().to_path_buf())).unwrap();
    assert_eq!(rb.files_restored, 1);
    assert_eq!(
        fs::read_to_string(root.join("tests/orders_test.rs")).unwrap(),
        modified_content
    );
}

#[test]
fn mode_b_auto_rolls_back_when_verification_fails() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = ws.path();
    let root_s = root.to_str().unwrap();

    // Minimal Cargo project with a deliberately failing third test so `cargo test --quiet` fails
    write_rel(
        root,
        "Cargo.toml",
        "[package]\nname = \"verify_rb_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_rel(
        root,
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    let test_src = r#"use verify_rb_demo::add;

#[test]
fn dup_one() {
    let x = add(10, 20);
    let y = add(x, 5);
    assert_eq!(y, 35);
    assert!(y > 0);
}

#[test]
fn dup_two() {
    let a = add(10, 20);
    let b = add(a, 5);
    assert_eq!(b, 35);
    assert!(b > 0);
}

#[test]
fn intentional_failure_triggers_rollback() {
    assert_eq!(add(1, 1), 999);
}
"#;
    write_rel(root, "tests/math_test.rs", test_src);

    let applied = meow_joy::sweep_apply(
        root_s,
        &[],
        true,
        false,
        true,
        Some(state.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        applied.rolled_back,
        "failed verification must trigger automatic rollback"
    );
    assert_eq!(applied.verification_status, "FAILED_ROLLED_BACK");
    assert_eq!(
        fs::read_to_string(root.join("tests/math_test.rs")).unwrap(),
        test_src,
        "file must be restored byte-for-byte on failed verification"
    );

    let kb = meow_joy::sweep_history(root_s, Some(state.path().to_path_buf())).unwrap();
    assert!(kb.decisions.iter().any(|d| d.decision == "FAILED_ROLLBACK"));
}

#[test]
fn preserves_structurally_identical_tests_with_distinct_literals() {
    let ws = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = ws.path();
    let root_s = root.to_str().unwrap();

    // Two Python tests with identical control-flow/structure but distinct SQL fixture paths & expected strings,
    // plus two genuinely identical tests with the exact same literals.
    write_rel(
        root,
        "tests/test_sql_fixtures.py",
        r#"def test_billing_proc_a():
    sql = open("database/billing_a.sql").read()
    assert "UPDLOCK" in sql
    assert "HOLDLOCK" in sql
    assert "billing_a_proc" in sql

def test_billing_proc_b():
    sql = open("database/billing_b.sql").read()
    assert "UPDLOCK" in sql
    assert "HOLDLOCK" in sql
    assert "billing_b_proc" in sql

def test_identical_one():
    payload = open("database/shared_check.sql").read()
    assert "SELECT 1" in payload
    assert "WITH (NOLOCK)" not in payload
    assert len(payload) > 10

def test_identical_two():
    payload = open("database/shared_check.sql").read()
    assert "SELECT 1" in payload
    assert "WITH (NOLOCK)" not in payload
    assert len(payload) > 10
"#,
    );

    let report =
        meow_joy::sweep_workspaces(&[root_s.to_string()], Some(state.path().to_path_buf()))
            .unwrap();
    let ws_rep = &report.workspaces[0];

    let distinct_lit_proposals: Vec<_> = ws_rep
        .proposals
        .iter()
        .filter(|p| {
            p.preservation_notes
                .contains("PRESERVED DISTINCT TEST LITERALS")
        })
        .collect();
    assert!(
        !distinct_lit_proposals.is_empty(),
        "must preserve structurally identical tests that exercise distinct SQL/fixture literals"
    );
    for p in distinct_lit_proposals {
        assert!(!p.safe_to_auto_apply);
        assert_eq!(p.action, TestValueClass::Retain);
        assert!(!p.potentially_lost_guarantees.is_empty());
    }

    let true_dup_proposals: Vec<_> = ws_rep
        .proposals
        .iter()
        .filter(|p| p.safe_to_auto_apply)
        .collect();
    assert_eq!(
        true_dup_proposals.len(),
        1,
        "genuinely identical tests with matching literals should remain safe_to_auto_apply"
    );
}

#[test]
fn sweep_store_bounds_snapshot_files_on_disk() {
    use meow_joy::domain::interfaces::ISweepStore;
    use meow_joy::domain::sweep_models::SweepRollbackSnapshot;
    use meow_joy::infrastructure::sweep_store::FsSweepStore;

    let state = TempDir::new().unwrap();
    let store = FsSweepStore::new(Some(state.path().to_path_buf()));

    for i in 0..72 {
        let snap = SweepRollbackSnapshot {
            snapshot_id: format!("snap_{i:04}"),
            root_dir: "/tmp/ws".to_string(),
            applied_proposals: vec![format!("sw_{i:04}")],
            files: Vec::new(),
            status: "active".to_string(),
        };
        store.save_snapshot(&snap).unwrap();
    }

    let snap_files = fs::read_dir(state.path().join("snapshots"))
        .unwrap()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.ends_with(".jsonb") || n.ends_with(".json")
        })
        .count();
    assert!(
        snap_files <= 64,
        "sweep store must cap retained snapshots to <= 64, found {snap_files}"
    );
}
