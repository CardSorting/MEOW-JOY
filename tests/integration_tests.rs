// [LAYER: CORE]
//! End-to-end integration tests for `meow_joy`: Repo Rot forensics, Joyzoning boundaries,
//! external incremental disk cache, surgical healing, bounded Zenith loop, and crash safety.

use meow_joy::domain::models::{AuditOptions, Theme, ZenithPolicy};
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
fn detects_full_repo_rot_spectrum_and_boundaries() {
    let tmp = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();

    // Production entrypoint
    write_rel(
        root,
        "src/index.ts",
        r#"/** [LAYER: CORE] */
import { usedHelper, unusedHelper } from "./plumbing/helpers.ts";
import { activeService } from "./core/service.ts";
console.log(usedHelper(1), activeService());
"#,
    );

    // Plumbing with zombie export, self-recursive dead internal, and mutable top-level let
    write_rel(
        root,
        "src/plumbing/helpers.ts",
        r#"/** [LAYER: PLUMBING] */
let badMutableState = 0;

function deadSelfRecursive(n: number): number {
  if (n <= 0) return 0;
  return deadSelfRecursive(n - 1);
}

export function usedHelper(x: number): number {
  return x + 1 + badMutableState;
}

export function unusedHelper(x: number): number {
  return x * 2;
}

export function zombieExport(x: number): number {
  return x * 3;
}
"#,
    );

    // Core service with commented-out code, unreachable branch, and forwarding barrel class
    write_rel(
        root,
        "src/core/service.ts",
        r#"/** [LAYER: CORE] */
import { computeClone } from "./cloneA.ts";

class ProxyBarrel {
  private inner: any;
  constructor(inner: any) { this.inner = inner; }
  a(x: number) { return this.inner.a(x); }
  b(x: number) { return this.inner.b(x); }
  c(x: number) { return this.inner.c(x); }
}

export function activeService(): number {
  if (false) {
    return -1;
  }
  // const oldA = 1;
  // const oldB = 2;
  // const oldC = oldA + oldB;
  // return oldC;
  const p = new ProxyBarrel({ a: (x: number) => x, b: (x: number) => x, c: (x: number) => x });
  return computeClone(10) + p.a(1);
}
"#,
    );

    // Cross-module AST clone pair
    let clone_body = r#"
export function computeClone(input: number): number {
  let acc = 0;
  for (let i = 0; i < input; i++) {
    if (i % 2 === 0) {
      acc += i * 3 + 7;
    } else {
      acc -= i - 2;
    }
  }
  return acc > 100 ? acc - 50 : acc + 10;
}
"#;
    write_rel(
        root,
        "src/core/cloneA.ts",
        &format!("/** [LAYER: CORE] */\n{clone_body}"),
    );
    write_rel(
        root,
        "src/domain/cloneB.ts",
        &format!("/** [LAYER: DOMAIN] */\nimport fs from \"node:fs\";\nvoid fs;\n{clone_body}"),
    );

    // Dead feature island (only imported by a test, zero path from production entrypoint)
    write_rel(
        root,
        "src/core/deadIsland/orphan.ts",
        r#"/** [LAYER: CORE] */
export function orphanFeature(): number {
  return 42;
}
"#,
    );
    write_rel(
        root,
        "tests/orphan.test.ts",
        r#"/** [LAYER: CORE] */
import { orphanFeature } from "../src/core/deadIsland/orphan.ts";
console.log(orphanFeature());
"#,
    );

    let report = meow_joy::audit_project_with_cache(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Zenith),
            use_cache: true,
            ..AuditOptions::default()
        },
        Some(cache.path().to_path_buf()),
    )
    .unwrap();

    let codes: Vec<&str> = report.violations.iter().map(|d| d.code.as_str()).collect();
    assert!(!report.summary.passed);
    assert!(
        codes.contains(&"SPI-112"),
        "expected unused import SPI-112, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-113"),
        "expected self-recursive dead internal SPI-113, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-103"),
        "expected zombie export SPI-103, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-114"),
        "expected dead branch/commented code SPI-114, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-115"),
        "expected test-only dead feature island SPI-115, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-116"),
        "expected forwarding barrel class SPI-116, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-109"),
        "expected cross-module AST clone SPI-109, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-105"),
        "expected Domain I/O purity SPI-105, got {codes:?}"
    );
    assert!(
        codes.contains(&"SPI-106"),
        "expected Stateful PLUMBING SPI-106, got {codes:?}"
    );

    // Verify external cache did NOT pollute target repo
    assert!(!root.join(".meow-cache").exists());
    assert_eq!(report.telemetry.cache_hits, 0);
    assert!(report.telemetry.cache_misses >= 6);

    // Second run hits cache 100%
    let report2 = meow_joy::audit_project_with_cache(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Zenith),
            use_cache: true,
            ..AuditOptions::default()
        },
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(report2.telemetry.cache_misses, 0);
    assert_eq!(report2.telemetry.cache_hits, report2.summary.total_files);
    assert_eq!(report2.summary.merkle_root, report.summary.merkle_root);
}

#[test]
fn detects_cycles_and_heals_headers_and_unused_imports() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/core/a.ts",
        "import { b } from \"./b.ts\";\nimport { neverUsed } from \"./b.ts\";\nexport function a() { return b(); }\n",
    );
    write_rel(
        root,
        "src/core/b.ts",
        "import { a } from \"./a.ts\";\nexport function b() { return a(); }\nexport const neverUsed = 1;\n",
    );

    let report = meow_joy::audit_project(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Zenith),
            use_cache: false,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.doctor.cycle_count, 1);
    assert!(report.violations.iter().any(|d| d.code == "SPI-201"));
    assert!(report.violations.iter().any(|d| d.code == "SPI-100"));
    assert!(report.violations.iter().any(|d| d.code == "SPI-112"));

    // Dry-run heal leaves files untouched
    let dry = meow_joy::heal_headers(root.to_str().unwrap(), true).unwrap();
    assert_eq!(dry.files_modified, 2);
    assert!(
        !fs::read_to_string(root.join("src/core/a.ts"))
            .unwrap()
            .contains("[LAYER:")
    );

    // Apply header heal + rot heal
    let h1 = meow_joy::heal_headers(root.to_str().unwrap(), false).unwrap();
    assert_eq!(h1.files_modified, 2);
    let h2 = meow_joy::heal_rot(root.to_str().unwrap(), false).unwrap();
    assert_eq!(h2.files_modified, 1);
    assert_eq!(h2.total_changes, 1);

    let healed_a = fs::read_to_string(root.join("src/core/a.ts")).unwrap();
    assert!(healed_a.starts_with("/** [LAYER: CORE] */"));
    assert!(!healed_a.contains("neverUsed"));
}

#[test]
fn zenith_loop_escalates_and_stops_on_zenith_reached() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        "import { add, deadOne } from \"./plumbing/math.ts\";\nconsole.log(add(1, 2));\n",
    );
    write_rel(
        root,
        "src/plumbing/math.ts",
        "export function add(a: number, b: number) { return a + b; }\nexport function deadOne() { return 0; }\n",
    );

    let session = meow_joy::zenith_start(
        "z-test",
        root.to_str().unwrap(),
        ZenithPolicy::default(),
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
        true,
    )
    .unwrap();
    assert_eq!(session.status, "active");
    assert!(session.next_directive.is_some());

    // Fix all headers and rot
    write_rel(
        root,
        "src/index.ts",
        "/** [LAYER: CORE] */\nimport { add } from \"./plumbing/math.ts\";\nconsole.log(add(1, 2));\n",
    );
    write_rel(
        root,
        "src/plumbing/math.ts",
        "/** [LAYER: PLUMBING] */\nexport function add(a: number, b: number) { return a + b; }\n",
    );

    let (updated, obs) = meow_joy::zenith_observe(
        "z-test",
        None,
        Some(true),
        "Fixed headers and pruned dead import + zombie export".to_string(),
        Some(state.path().to_path_buf()),
        Some(cache.path().to_path_buf()),
        true,
    )
    .unwrap();
    assert_eq!(obs.verdict, "STOP_ZENITH_REACHED");
    assert!(!obs.should_continue);
    assert_eq!(updated.status, "completed");
}

#[test]
fn never_crashes_on_invalid_utf8_or_corrupted_syntax() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Write invalid UTF-8 / binary garbage with a `.ts` extension
    fs::create_dir_all(root.join("src/core")).unwrap();
    fs::write(
        root.join("src/core/binary_corrupt.ts"),
        [0u8, 0xFF, 0xFE, 0x80, 0x00],
    )
    .unwrap();
    // Write wildly malformed TS syntax
    write_rel(
        root,
        "src/core/broken_syntax.ts",
        "/** [LAYER: CORE] */\nexport function {{{{{ const = => ((((( \n",
    );
    write_rel(
        root,
        "src/index.ts",
        "/** [LAYER: CORE] */\nexport const ok = 1;\n",
    );

    let report = meow_joy::audit_project(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Relaxed),
            use_cache: false,
            ..AuditOptions::default()
        },
    )
    .unwrap();

    assert_eq!(report.telemetry.skipped_binary_files, 1);
    assert_eq!(report.summary.total_files, 2);
}

#[test]
fn rust_cfg_test_mod_does_not_hide_subsequent_production_mods() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write_rel(root, "src/lib.rs", "// [LAYER: CORE]\npub mod core;\n");
    write_rel(
        root,
        "src/core/mod.rs",
        "// [LAYER: CORE]\n#[cfg(test)]\npub mod alpha_tests;\npub(crate) mod live_worker;\n",
    );
    write_rel(
        root,
        "src/core/alpha_tests.rs",
        "// [LAYER: CORE]\n#[test]\nfn ok() {}\n",
    );
    write_rel(
        root,
        "src/core/live_worker.rs",
        "// [LAYER: CORE]\npub fn work() -> usize { 1 }\n",
    );

    let report = meow_joy::audit_project(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Zenith),
            use_cache: false,
            ..AuditOptions::default()
        },
    )
    .unwrap();

    assert!(
        report.summary.passed,
        "expected live_worker reachable and alpha_tests treated as test, got violations: {:?}",
        report.violations
    );
    assert_eq!(report.rot.dead_feature_island_count, 0);
}

#[test]
fn spider_check_reports_real_ast_rot_cycles_markdown_and_incomplete_paths() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/core/entry.ts",
        "import { helper, unusedOne } from \"./helper.ts\";\nimport path from \"node:path\";\nexport function run() { return path.join(helper()); }\n",
    );
    write_rel(
        root,
        "src/core/helper.ts",
        "/** [LAYER: CORE] */\nexport function helper() { return \"ok\"; }\n",
    );
    write_rel(root, "docs/guide.md", "# Guide without layer header\n");

    let opts = AuditOptions {
        theme: Some(Theme::Zenith),
        use_cache: false,
        ..AuditOptions::default()
    };

    // 1. Source file with missing header (SPI-100) + unused import (SPI-112)
    let rep = meow_joy::spider_check(
        root.to_str().unwrap(),
        &["src/core/entry.ts".to_string()],
        &opts,
    )
    .unwrap();
    assert_eq!(rep.version, 1);
    assert_eq!(rep.outcome, "findings");
    assert_eq!(rep.requested_paths, vec!["src/core/entry.ts"]);
    assert_eq!(rep.files.len(), 1);
    assert_eq!(rep.files[0].hash.len(), 64);
    assert_eq!(rep.coverage.relative_imports, 1);
    assert_eq!(rep.coverage.external_imports, 1);
    assert!(rep.findings.iter().any(|f| f.rule == "SPI-100"));
    assert!(rep.findings.iter().any(|f| f.rule == "SPI-112"));
    assert!(rep.findings.iter().all(|f| f.line >= 1
        && f.column >= 1
        && (f.severity == "error" || f.severity == "warning")));

    // 2. Markdown file without [LAYER:] tag reports SPI-100 warning
    let md_rep = meow_joy::spider_check(
        root.to_str().unwrap(),
        &["docs/guide.md".to_string()],
        &opts,
    )
    .unwrap();
    assert_eq!(md_rep.outcome, "findings");
    assert!(md_rep.findings.iter().any(|f| f.rule == "SPI-100"));

    // 3. Invalid / escaping path produces transparent incomplete outcome
    let bad_rep =
        meow_joy::spider_check(root.to_str().unwrap(), &["../escape.ts".to_string()], &opts)
            .unwrap();
    assert_eq!(bad_rep.outcome, "incomplete");
    assert_eq!(bad_rep.coverage.skipped, 1);
    assert!(!bad_rep.coverage.limitations.is_empty());

    // 4. Crate-root explain & version helpers work
    assert!(!meow_joy::engine_version().is_empty());
    assert!(meow_joy::explain("SPI-112").unwrap().contains("SPI-112"));
    assert!(meow_joy::explain_rule("SPI-201").is_some());
}

#[test]
fn protocol_v1_l1_hot_cache_and_serve_daemon_interop() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let tmp = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let root = tmp.path();
    write_rel(root, "src/domain/item.rs", "pub struct Item;\n");
    write_rel(root, "docs.config.json", r#"{"requiredDocs":[]}"#);
    write_rel(root, "README.md", "<!-- [LAYER: UI] -->\n# Demo\n");

    // 1. Versioned protocol dispatch (in-process) + error/version guards
    let hello =
        meow_joy::protocol::dispatch_json_line(r#"{"v":1,"id":"p1","method":"hello","params":{}}"#);
    assert!(hello.ok);
    assert_eq!(hello.result.as_ref().unwrap()["protocol"], "meow-joy/v1");

    let bad_ver = meow_joy::protocol::dispatch_json_line(
        r#"{"v":99,"id":"p2","method":"hello","params":{}}"#,
    );
    assert!(!bad_ver.ok);
    assert_eq!(
        bad_ver.error.as_ref().unwrap().code,
        "UNSUPPORTED_PROTOCOL_VERSION"
    );

    let bad_json = meow_joy::protocol::dispatch_json_line("{not valid json");
    assert!(!bad_json.ok);
    assert_eq!(bad_json.error.as_ref().unwrap().code, "INVALID_JSON");

    // 2. L1 hot cache warms on repeat audit and invalidates cleanly on atomic heal write
    meow_joy::clear_hot_caches();
    let opts = AuditOptions {
        theme: Some(Theme::Strict),
        use_cache: true,
        ..AuditOptions::default()
    };
    let r1 = meow_joy::audit_project_with_cache(
        root.to_str().unwrap(),
        &opts,
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(!r1.summary.passed);
    let r2 = meow_joy::audit_project_with_cache(
        root.to_str().unwrap(),
        &opts,
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(!r2.summary.passed);
    assert_eq!(r2.telemetry.cache_misses, 0);
    assert_eq!(r2.telemetry.cache_hits, r2.summary.total_files);
    let stats = meow_joy::hot_cache_stats();
    assert!(
        stats["reportL1Hits"].as_u64().unwrap_or(0) >= 1
            || (stats["analysisL1Hits"].as_u64().unwrap_or(0) >= 1
                && stats["fileL1Hits"].as_u64().unwrap_or(0) >= 1),
        "expected L1 report or analysis+file hit, got {stats}"
    );

    // Atomic heal stamps header & evicts L1 cache so next audit immediately sees the fix
    let healed = meow_joy::heal_headers(root.to_str().unwrap(), false).unwrap();
    assert_eq!(healed.files_modified, 1);
    let r3 = meow_joy::audit_project_with_cache(
        root.to_str().unwrap(),
        &opts,
        Some(cache.path().to_path_buf()),
    )
    .unwrap();
    assert!(
        r3.summary.passed,
        "expected pass immediately after atomic heal"
    );

    // 3. Persistent `meow-joy serve` NDJSON daemon end-to-end
    let bin = env!("CARGO_BIN_EXE_meow-joy");
    let mut child = Command::new(bin)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn meow-joy serve");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["protocol"], "meow-joy/v1");

    let req = serde_json::json!({
        "v": 1,
        "id": "d1",
        "method": "spider.check",
        "params": { "rootDir": root.to_str().unwrap(), "paths": ["src/domain/item.rs"] }
    });
    writeln!(stdin, "{req}").unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let d1: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["id"], "d1");
    assert_eq!(d1["result"]["outcome"], "no-findings");

    writeln!(
        stdin,
        r#"{{"v":1,"id":"d2","method":"shutdown","params":{{}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let d2: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(d2["ok"], true);
    assert_eq!(d2["result"]["shutdown"], true);
    let status = child.wait().unwrap();
    assert!(status.success());

    // 4. Prose comment mentioning [LAYER: DOMAIN] mid-sentence must NOT suppress SPI-100
    let (raw_prose, norm_prose) = meow_joy::plumbing::comment_styles::extract_header_tag(
        "// Checks for missing [LAYER: DOMAIN] header\npub struct X;\n",
    );
    assert!(raw_prose.is_none() && norm_prose.is_none());
    let (raw_real, norm_real) = meow_joy::plumbing::comment_styles::extract_header_tag(
        "// [LAYER: DOMAIN]\npub struct X;\n",
    );
    assert_eq!(raw_real.as_deref(), Some("DOMAIN"));
    assert_eq!(norm_real.as_deref(), Some("domain"));
}
