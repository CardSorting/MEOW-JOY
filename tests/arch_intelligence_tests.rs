// [LAYER: UI]
//! Comprehensive verification suite for Spider Engine Architectural Intelligence:
//! - Workspace, subsystem, class, function, state & responsibility baselines
//! - Function-level traceability & responsibility vs complexity distinction
//! - Kernel responsibility creep, dependency creep, behavioral duplicate subsystems,
//!   cache/state bloat, and explicit uncertainty preservation (`Unknown`/`Inferred`)
//! - Evidence-gated remediation proposals, impact graphs, historical diffing & incremental cache invalidation
//! - CLI `arch` subcommands & MEOW-JOY self-governance verification

use meow_joy::domain::arch_models::{ArchFindingCategory, EvidenceLevel};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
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
fn builds_reproducible_baseline_with_function_traceability_and_uncertainty() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    // Domain module with responsibility creep (I/O + persistence) & complexity outlier
    write_rel(
        root,
        "src/domain/pricing.ts",
        r#"// [LAYER: DOMAIN]
import fs from "node:fs";

export class PricingEngine {
  run(x: number, y: number, z: number): number {
    if (x > 0) {
      if (y > 0) {
        if (z > 0) {
          for (let i = 0; i < 10; i++) {
            if (i % 2 === 0 && x > i) {
              fs.readFileSync("prices.json", "utf-8");
              return x + y + z + i;
            }
          }
        }
      }
    }
    return 0;
  }
}
"#,
    );

    // Core orchestrator vs Dumping ground class + unbounded cache + dynamic uncertainty
    write_rel(
        root,
        "src/core/orchestrator.ts",
        r#"// [LAYER: CORE]
import { PricingEngine } from "../domain/pricing.ts";
import { DiskAdapter } from "../infrastructure/disk.ts";

export class OrderOrchestrator {
  constructor(private pricing: PricingEngine) {}
  coordinate(x: number): number {
    return this.pricing.run(x, 1, 1);
  }
}

export class DumpingManager {
  private cache = new Map<string, any>();
  private dirty = false;
  handleAll(mode: string, a: number, b: number, c: number): void {
    this.dirty = true;
    this.cache.set(mode, a);
    if (mode === "save") {
      localStorage.setItem("k", String(a));
    } else if (mode === "net") {
      fetch("/api");
    } else if (mode === "dyn") {
      Reflect.get({}, mode);
    }
    new DiskAdapter().persist(b + c);
  }
}
"#,
    );

    // Infrastructure adapter
    write_rel(
        root,
        "src/infrastructure/disk.ts",
        r#"// [LAYER: INFRASTRUCTURE]
export class DiskAdapter {
  persist(val: number): void {
    if (val > 0) {
      console.log(val);
    }
  }
}
"#,
    );

    // Duplicate behavior in two distinct subsystems
    write_rel(
        root,
        "src/billing/calc.ts",
        r#"// [LAYER: CORE]
export function computeTotalA(items: number[], taxRate: number, discount: number): number {
  let subtotal = 0;
  for (const item of items) {
    if (item > 0) {
      subtotal += item;
    }
  }
  const taxed = subtotal * (1 + taxRate);
  if (discount > 0 && taxed > discount) {
    return taxed - discount;
  }
  return taxed;
}
export function computeFeeA(amount: number, rate: number): number {
  if (amount <= 0) return 0;
  const base = amount * rate;
  if (base > 100) return base + 5;
  return base + 1;
}
"#,
    );
    write_rel(
        root,
        "src/invoicing/calc.ts",
        r#"// [LAYER: CORE]
export function computeTotalB(rows: number[], vatRate: number, rebate: number): number {
  let sum = 0;
  for (const row of rows) {
    if (row > 0) {
      sum += row;
    }
  }
  const gross = sum * (1 + vatRate);
  if (rebate > 0 && gross > rebate) {
    return gross - rebate;
  }
  return gross;
}
export function computeFeeB(val: number, pct: number): number {
  if (val <= 0) return 0;
  const raw = val * pct;
  if (raw > 100) return raw + 5;
  return raw + 1;
}
"#,
    );

    let b1 = meow_joy::arch_baseline(
        root_s,
        true,
        true,
        Some("baseline_v1"),
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    // Reproducibility: identical merkle root & counts on second run
    let b2 = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(b1.merkle_root, b2.merkle_root);
    assert_eq!(b1.workspace.total_functions, b2.workspace.total_functions);

    // Function-level traceability & kernel creep
    assert!(b1.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::ResponsibilityCreep)
            && f.responsible_functions
                .iter()
                .any(|rf| rf.contains("PricingEngine.run"))
    }));

    // Dependency creep / boundary violation with concrete path
    assert!(b1.findings.iter().any(|f| {
        matches!(
            f.category,
            ArchFindingCategory::DependencyCreep | ArchFindingCategory::BoundaryViolation
        ) && f.dependency_path.len() >= 2
    }));

    // Duplicate subsystem detection via behavioral overlap
    assert!(b1.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::DuplicateSubsystem)
            && matches!(f.confidence, EvidenceLevel::Corroborated)
    }));

    // State/cache bloat detection (unbounded Map without eviction)
    assert!(b1.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::StateCacheBloat)
            && f.affected_components.iter().any(|c| c.contains("cache"))
    }));

    // Legitimate orchestrator vs dumping ground distinction
    let orch = b1
        .classes
        .iter()
        .find(|c| c.name == "OrderOrchestrator")
        .unwrap();
    assert!(orch.is_legitimate_orchestrator);
    assert!(!orch.is_dumping_ground);

    // Uncertainty preservation & analysis-only remediation proposals
    assert!(b1.workspace.unresolved_relationships > 0);
    assert!(b1.proposals.iter().all(|p| !p.authorized));
    assert!(b1.proposals.iter().any(|p| p.impact.has_uncertainty));

    // Entity explainability answers all 5 questions & explicit uncertainty
    let explained = meow_joy::arch_explain(
        root_s,
        "OrderOrchestrator",
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(!explained.why_it_exists.is_empty());
    assert!(!explained.cannot_establish.is_empty());

    // Incremental cache invalidation + historical diffing:
    // Edit pricing.ts to remove I/O creep and simplify complexity
    write_rel(
        root,
        "src/domain/pricing.ts",
        r#"// [LAYER: DOMAIN]
export class PricingEngine {
  run(x: number, y: number, z: number): number {
    return x + y + z;
  }
}
"#,
    );
    let diff = meow_joy::arch_diff(
        root_s,
        Some("baseline_v1"),
        None,
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_ne!(diff.before_merkle, diff.after_merkle);
    assert!(!diff.resolved_findings.is_empty());
    assert!(!diff.improvements.is_empty());
}

#[test]
fn cli_arch_commands_work_on_meow_joy_self_governance() {
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let state_s = state.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();
    let repo = env!("CARGO_MANIFEST_DIR");

    let base_out = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "arch",
            "baseline",
            repo,
            "--save",
            "--id",
            "self_v1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(base_out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&base_out.stdout).unwrap();
    assert!(v["workspace"]["totalFunctions"].as_u64().unwrap() > 50);
    assert!(v["workspace"]["totalClasses"].as_u64().unwrap() > 10);
    assert_eq!(v["economics"]["classDumpingGroundCount"], Value::from(0));
    assert_eq!(v["economics"]["stateUnboundedCaches"], Value::from(0));
    let total_fns = v["workspace"]["totalFunctions"].as_u64().unwrap().max(1);
    let outlier_fns = v["economics"]["functionOutlierCount"].as_u64().unwrap();
    assert!(
        outlier_fns * 100 <= total_fns * 7,
        "outlier ratio {outlier_fns}/{total_fns} exceeds 7% cap"
    );
    let plumbing_sub = v["subsystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "src/plumbing")
        .unwrap();
    assert_eq!(plumbing_sub["exceedsIntendedBoundary"], Value::Bool(false));
    let ui_sub = v["subsystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "src/ui")
        .unwrap();
    assert!(ui_sub["testCoverageRatio"].as_f64().unwrap() > 0.0);
    let core_sub = v["subsystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "src/core")
        .unwrap();
    assert!(core_sub["testCoverageRatio"].as_f64().unwrap() >= 0.40);
    let spider_cls = v["classes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "SpiderEngine")
        .unwrap();
    assert!(spider_cls["cohesionScore"].as_f64().unwrap() >= 0.70);
    assert!(
        !spider_cls["responsibilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "persistence")
    );
    let disk_cache_cls = v["classes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "BinaryDiskCache")
        .unwrap();
    assert!(disk_cache_cls["publicMethodCount"].as_u64().unwrap() >= 3);
    let detect_fn = v["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "detect_kernel_and_arch_findings")
        .unwrap();
    assert_eq!(detect_fn["isComplexityOutlier"], Value::Bool(false));

    let explain_out = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "arch",
            "explain",
            "SpiderEngine",
            repo,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(explain_out.status.code(), Some(0));
    let exp: Value = serde_json::from_slice(&explain_out.stdout).unwrap();
    assert_eq!(exp["entityKind"], "struct");

    let rem_out = bin()
        .args([
            "--state-dir",
            state_s,
            "--cache-dir",
            cache_s,
            "arch",
            "remediate",
            repo,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(rem_out.status.code(), Some(0));
    let props: Value = serde_json::from_slice(&rem_out.stdout).unwrap();
    assert!(
        props
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["authorized"] == Value::Bool(false))
    );

    let hist_out = bin()
        .args(["--state-dir", state_s, "arch", "history", repo, "--json"])
        .output()
        .unwrap();
    assert_eq!(hist_out.status.code(), Some(0));
    let hist: Value = serde_json::from_slice(&hist_out.stdout).unwrap();
    assert_eq!(hist.as_array().unwrap()[0], "self_v1");
}

#[test]
fn hardened_extractors_eliminate_literal_scalar_and_adapter_false_positives() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    // 1. Plumbing Rust file with string/char literals ('{', "fs::", "File::") must NOT trigger I/O or swallow subsequent functions
    write_rel(
        root,
        "src/plumbing/lexer.rs",
        r#"// [LAYER: PLUMBING]
pub fn scan_tokens(s: &str) -> usize {
    let mut count = 0;
    for ch in s.chars() {
        if ch == '{' || ch == '}' {
            count += 1;
        }
    }
    let _hint = "fs::read File::open";
    count
}

pub fn pure_helper(a: usize) -> usize {
    a + 1
}
"#,
    );

    // 2. Domain DTO with scalar/config/path/borrowed fields must NOT emit StateCacheBloat
    write_rel(
        root,
        "src/domain/contracts.rs",
        r#"// [LAYER: DOMAIN]
use std::path::PathBuf;

pub trait IStore {
    fn save(&self, key: &str) -> Result<(), String>;
}

pub struct AuditCfg<'a, T> {
    pub use_cache: bool,
    pub cache_hits: usize,
    pub cache_dir: Option<PathBuf>,
    pub restored_paths: Vec<String>,
    pub inner: &'a T,
}
"#,
    );

    // 3. Cohesive Infrastructure store implementing IStore + duplicate caches in two modules
    write_rel(
        root,
        "src/infrastructure/fs_store.rs",
        r#"// [LAYER: INFRASTRUCTURE]
use std::collections::HashMap;
use std::fs;
use crate::domain::contracts::IStore;

pub struct FsStore {
    cache: HashMap<String, String>,
}

impl IStore for FsStore {
    fn save(&self, key: &str) -> Result<(), String> {
        let _ = fs::read_to_string(key);
        Ok(())
    }
}
"#,
    );
    write_rel(
        root,
        "src/infrastructure/mem_cache.rs",
        r#"// [LAYER: INFRASTRUCTURE]
use std::collections::HashMap;

pub struct MemCache {
    cache: HashMap<String, String>,
}
"#,
    );

    let base = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    // Both Rust functions in lexer.rs must be extracted cleanly (no swallowed brace block)
    let lexer_fns: Vec<_> = base
        .functions
        .iter()
        .filter(|f| f.file == "src/plumbing/lexer.rs")
        .collect();
    assert_eq!(lexer_fns.len(), 2);
    assert!(lexer_fns.iter().all(|f| f.io_ops.is_empty()));

    // Plumbing must NOT exceed boundary
    let plumbing = base
        .subsystems
        .iter()
        .find(|s| s.name == "src/plumbing")
        .unwrap();
    assert!(!plumbing.exceeds_intended_boundary);

    // Scalar/DTO fields in contracts.rs must NOT produce StateRecords
    assert!(
        base.states
            .iter()
            .all(|s| s.file != "src/domain/contracts.rs")
    );

    // Cohesive FsStore must NOT be flagged as dumping ground
    let fs_store = base.classes.iter().find(|c| c.name == "FsStore").unwrap();
    assert!(!fs_store.is_dumping_ground);

    // Duplicate cache detection across fs_store.rs and mem_cache.rs
    assert!(base.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::StateCacheBloat)
            && f.responsibility_explanation
                .contains("Duplicate cache surfaces")
    }));

    // Module-path `arch explain` & populated `interface_consumers` for IStore trait
    let explained = meow_joy::arch_explain(
        root_s,
        "src/domain/contracts.rs",
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(explained.entity_kind, "module");
    assert!(
        explained
            .what_happens_if_changed
            .interface_consumers
            .iter()
            .any(|c| c.contains("FsStore"))
    );
}

#[test]
fn graph_constrained_callers_transitive_creep_and_contradicted_evidence() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    // 1. Same-named `compute` in core (imports domain) and domain (does NOT import core)
    write_rel(
        root,
        "src/core/engine.ts",
        r#"// [LAYER: CORE]
import { compute } from "../domain/math.ts";

export function runEngine(x: number): number {
  return compute(x);
}
"#,
    );
    write_rel(
        root,
        "src/domain/math.ts",
        r#"// [LAYER: DOMAIN]
export function compute(n: number): number {
  return n * 2;
}
"#,
    );

    // 2. 2-hop transitive dependency creep: domain/entry -> domain/mid -> infrastructure/db
    //    AND declared [LAYER: DOMAIN] with fs.readFileSync -> EvidenceLevel::Contradicted
    write_rel(
        root,
        "src/domain/entry.ts",
        r#"// [LAYER: DOMAIN]
import fs from "node:fs";
import { midStep } from "./mid.ts";

export function entryDomain(p: string): number {
  fs.readFileSync(p, "utf-8");
  return midStep(1);
}
"#,
    );
    write_rel(
        root,
        "src/domain/mid.ts",
        r#"// [LAYER: DOMAIN]
import { writeDb } from "../infrastructure/db.ts";

export function midStep(v: number): number {
  return writeDb(v);
}
"#,
    );
    write_rel(
        root,
        "src/infrastructure/db.ts",
        r#"// [LAYER: INFRASTRUCTURE]
export function writeDb(v: number): number {
  return v + 1;
}
"#,
    );

    let base = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    // Graph-constrained callers: domain/math.ts:compute must list core/engine.ts:runEngine,
    // and core/engine.ts:runEngine must NEVER be called by domain/math.ts
    let math_compute = base
        .functions
        .iter()
        .find(|f| f.file == "src/domain/math.ts" && f.name == "compute")
        .unwrap();
    assert!(
        math_compute
            .direct_callers
            .iter()
            .any(|c| c.contains("src/core/engine.ts:runEngine"))
    );
    let core_run = base
        .functions
        .iter()
        .find(|f| f.file == "src/core/engine.ts" && f.name == "runEngine")
        .unwrap();
    assert!(
        core_run
            .direct_callers
            .iter()
            .all(|c| !c.contains("src/domain/"))
    );

    // Transitive 2-hop dependency creep: entry.ts -> mid.ts -> db.ts
    assert!(base.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::DependencyCreep)
            && f.file == "src/domain/entry.ts"
            && f.dependency_path.len() == 3
            && f.dependency_path[2] == "src/infrastructure/db.ts"
            && matches!(f.confidence, EvidenceLevel::Corroborated)
    }));

    // Declared [LAYER: DOMAIN] performing fs.readFileSync -> EvidenceLevel::Contradicted
    assert!(base.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::ResponsibilityCreep)
            && f.file == "src/domain/entry.ts"
            && matches!(f.confidence, EvidenceLevel::Contradicted)
    }));
}

#[test]
fn subsystem_cycles_trait_visibility_and_merkle_bound_remediation_decisions() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    // Subsystem cycle WITHOUT any file-level cycle:
    // src/alpha/a.ts -> src/beta/b.ts, AND src/beta/c.ts -> src/alpha/d.ts
    write_rel(
        root,
        "src/alpha/a.ts",
        r#"// [LAYER: CORE]
import { bFn } from "../beta/b.ts";
export function aFn(x: number): number { return bFn(x); }
"#,
    );
    write_rel(
        root,
        "src/beta/b.ts",
        r#"// [LAYER: CORE]
export function bFn(x: number): number { return x + 1; }
"#,
    );
    write_rel(
        root,
        "src/beta/c.ts",
        r#"// [LAYER: CORE]
import { dFn } from "../alpha/d.ts";
export function cFn(x: number): number { return dFn(x); }
"#,
    );
    write_rel(
        root,
        "src/alpha/d.ts",
        r#"// [LAYER: CORE]
import fs from "node:fs";
export function dFn(x: number): number {
  fs.readFileSync("cfg.json", "utf-8");
  return x + 2;
}
"#,
    );

    let base = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    // 1. Subsystem cycle detected even with 0 file-level cycles
    assert!(base.findings.iter().any(|f| {
        matches!(f.category, ArchFindingCategory::BoundaryViolation)
            && f.responsibility_explanation
                .contains("Circular subsystem dependency cycle")
            && f.dependency_path.contains(&"src/alpha".to_string())
            && f.dependency_path.contains(&"src/beta".to_string())
    }));

    // 2. Merkle-bound remediation decision ledger
    let prop_id = base.proposals[0].proposal_id.clone();
    assert!(!base.proposals[0].authorized);

    let dec = meow_joy::arch_decide(
        root_s,
        &prop_id,
        "approved",
        "Verified safe extraction",
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(dec.merkle_root, base.merkle_root);

    let after_approve = meow_joy::arch_remediate(
        root_s,
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        after_approve
            .iter()
            .find(|p| p.proposal_id == prop_id)
            .unwrap()
            .authorized
    );

    // Mutate workspace -> merkle_root changes -> stale approval is automatically revoked!
    write_rel(
        root,
        "src/beta/b.ts",
        r#"// [LAYER: CORE]
export function bFn(x: number): number { return x + 99; }
"#,
    );
    let after_edit = meow_joy::arch_remediate(
        root_s,
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        !after_edit
            .iter()
            .find(|p| p.proposal_id == prop_id)
            .unwrap()
            .authorized
    );

    // 3. decisions.json must NEVER leak into arch_list_baselines or break arch_diff
    let _saved = meow_joy::arch_baseline(
        root_s,
        true,
        true,
        Some("snap_1"),
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    let listed = meow_joy::arch_list_baselines(root_s, Some(state.path().to_path_buf())).unwrap();
    assert_eq!(listed, vec!["snap_1".to_string()]);
    assert!(!listed.iter().any(|id| id == "decisions"));
    let diff = meow_joy::arch_diff(
        root_s,
        None,
        None,
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(diff.before_id, "snap_1");
}

#[test]
fn go_and_python_extractors_track_receivers_and_state_records() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    write_rel(
        root,
        "src/infrastructure/store.go",
        r#"// [LAYER: INFRASTRUCTURE]
package store

type UserStore struct {
    cache map[string]string
}

func (s *UserStore) Get(id string, opts int) string {
    return s.cache[id]
}
"#,
    );
    write_rel(
        root,
        "src/core/auth.py",
        r#"# [LAYER: CORE]
SESSION_CACHE = {}

class AuthService:
    def verify(self, token):
        return token in SESSION_CACHE
"#,
    );

    let base = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    let go_cls = base.classes.iter().find(|c| c.name == "UserStore").unwrap();
    assert_eq!(go_cls.public_method_count, 1);
    let go_fn = base
        .functions
        .iter()
        .find(|f| f.file == "src/infrastructure/store.go" && f.name == "Get")
        .unwrap();
    assert_eq!(go_fn.param_count, 2);
    assert_eq!(go_fn.owner_class.as_deref(), Some("UserStore"));

    assert!(
        base.states
            .iter()
            .any(|s| s.file == "src/infrastructure/store.go"
                && s.name == "cache"
                && s.kind == "cache"
                && s.is_unbounded)
    );
    assert!(base.states.iter().any(|s| s.file == "src/core/auth.py"
        && s.name == "SESSION_CACHE"
        && s.kind == "cache"
        && s.is_unbounded));
}

#[test]
fn recursion_accuracy_ambiguous_explain_and_version_mismatch_guard() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    write_rel(
        root,
        "src/plumbing/math.rs",
        r#"// [LAYER: PLUMBING]
pub fn add_one(x: usize) -> usize {
    x + 1
}

pub fn fact(n: usize) -> usize {
    if n <= 1 { 1 } else { n * fact(n - 1) }
}
"#,
    );

    let mut base = meow_joy::arch_baseline(
        root_s,
        true,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    let add_one = base.functions.iter().find(|f| f.name == "add_one").unwrap();
    assert!(!add_one.is_recursive);
    assert!(!add_one.direct_callees.contains(&"add_one".to_string()));

    let fact = base.functions.iter().find(|f| f.name == "fact").unwrap();
    assert!(fact.is_recursive);

    // Ambiguous query `"new"` against MEOW-JOY must surface explicit ambiguity
    let explained = meow_joy::arch_explain(
        env!("CARGO_MANIFEST_DIR"),
        "new",
        true,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(explained.evidence_level, EvidenceLevel::Inferred);
    assert!(
        explained
            .cannot_establish
            .iter()
            .any(|u| u.contains("Ambiguous query"))
    );

    // Version-mismatch guard on compare_baselines
    let after = base.clone();
    base.analysis_version = "arch-v0.0.0-old".to_string();
    let diff = meow_joy::domain::arch_remediation::compare_baselines(&base, &after);
    assert!(diff.analysis_version_mismatch);
}

#[test]
fn symbol_scoped_state_ignores_frozen_and_catches_unmasked_leaks() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    // 1. JS/TS: frozen + read-only lookup maps must NOT be flagged;
    //    one bounded map calling `.delete()` must NOT mask an unrelated leaky map in the same file.
    write_rel(
        root,
        "src/core/caches.ts",
        r#"// [LAYER: CORE]
export const ALLOWED = Object.freeze(new Set(["a", "b"]));
export const LOOKUP = new Map([["a", 1]]);

const boundedMap = new Map<string, number>();
export function putBounded(k: string, v: number): void {
  boundedMap.set(k, v);
  if (boundedMap.size > 10) {
    boundedMap.delete(k);
  }
}

const leakyMap = new Map<string, number>();
export function putLeaky(k: string, v: number): void {
  leakyMap.set(k, v);
}

const weakStore = new WeakMap<object, number>();
export function putWeak(k: object, v: number): void {
  weakStore.set(k, v);
}
"#,
    );

    // 2. Rust: immutable OnceLock lookup table and bounded VecDeque ring with pop_front() must NOT be flagged.
    write_rel(
        root,
        "src/plumbing/rings.rs",
        r#"// [LAYER: PLUMBING]
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

static STATIC_TABLE: OnceLock<HashMap<&'static str, u32>> = OnceLock::new();
static RING: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

pub fn push_ring(v: u64) {
    let mut g = RING.lock().unwrap();
    if g.len() >= 16 {
        g.pop_front();
    }
    g.push_back(v);
}
"#,
    );

    let base = meow_joy::arch_baseline(
        root_s,
        false,
        false,
        None,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    assert_eq!(
        base.economics.state_unbounded_caches, 1,
        "expected only `leakyMap` to be flagged as unbounded; got states: {:?}",
        base.states
    );
    let leaky = base
        .states
        .iter()
        .find(|s| s.name == "leakyMap")
        .expect("leakyMap must be tracked");
    assert!(leaky.is_unbounded);

    for safe_name in [
        "ALLOWED",
        "LOOKUP",
        "boundedMap",
        "weakStore",
        "STATIC_TABLE",
        "RING",
    ] {
        if let Some(st) = base.states.iter().find(|s| s.name == safe_name) {
            assert!(
                !st.is_unbounded,
                "expected `{safe_name}` to NOT be flagged as unbounded: {st:?}"
            );
        }
    }
}

#[test]
fn private_helper_extraction_does_not_regress_qa_coverage() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    let root_s = root.to_str().unwrap();

    write_rel(
        root,
        "src/domain/pricing.ts",
        r#"// [LAYER: DOMAIN]
export function calculatePrice(qty: number, unit: number): number {
  const safeQty = qty < 0 ? 0 : qty;
  const safeUnit = unit < 0 ? 0 : unit;
  return safeQty * safeUnit;
}
"#,
    );
    write_rel(
        root,
        "tests/pricing.test.ts",
        r#"import { test, expect } from "vitest";
import { calculatePrice } from "../src/domain/pricing";

test("calculatePrice multiplies qty and unit", () => {
  expect(calculatePrice(3, 10)).toBe(30);
});
"#,
    );

    let before = meow_joy::arch_baseline(
        root_s,
        false,
        true,
        Some("before-extract"),
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    // Decompose into private helpers without adding direct tests for private helpers
    write_rel(
        root,
        "src/domain/pricing.ts",
        r#"// [LAYER: DOMAIN]
function normalizeQty(qty: number): number {
  return qty < 0 ? 0 : qty;
}
function normalizeUnit(unit: number): number {
  return unit < 0 ? 0 : unit;
}
export function calculatePrice(qty: number, unit: number): number {
  return normalizeQty(qty) * normalizeUnit(unit);
}
"#,
    );

    let diff = meow_joy::arch_verify(
        root_s,
        Some("before-extract"),
        false,
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        !diff.regression_detected,
        "extracting private helpers must not trip false QA coverage regression: {:?}",
        diff.regressions
    );
    let _ = before;
}
