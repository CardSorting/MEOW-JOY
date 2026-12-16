// [LAYER: CORE]
//! Evidence-backed regression test suite derived from the MEOW-JOY Principal QA Commission
//! (`MJ-QA-001` through `MJ-QA-009`). Covers both Rust library APIs and black-box `meow-joy` CLI execution.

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

/// MJ-QA-001: `heal --headers` must never destroy executable code containing `[LAYER:`
/// and must never insert a comment before a `#!` shebang (even without trailing newline).
#[test]
fn qa_001_heal_headers_preserves_code_and_shebang_without_newline() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/domain/parser.ts",
        "export function formatTag() {\n  return \"[LAYER: UI]\";\n}\n",
    );
    write_rel(root, "src/shebang_only.mjs", "#!/usr/bin/env node");

    let report = meow_joy::heal_headers(root.to_str().unwrap(), false).unwrap();
    assert_eq!(report.files_modified, 2);

    let parser = fs::read_to_string(root.join("src/domain/parser.ts")).unwrap();
    assert!(parser.starts_with("/** [LAYER: DOMAIN] */\n"));
    assert!(
        parser.contains("return \"[LAYER: UI]\";"),
        "executable code containing [LAYER: was destroyed: {parser}"
    );

    let shebang = fs::read_to_string(root.join("src/shebang_only.mjs")).unwrap();
    assert!(
        shebang.starts_with("#!/usr/bin/env node\n/** [LAYER: CORE] */"),
        "shebang was pushed off line 1: {shebang}"
    );
}

/// MJ-QA-002: `heal --rot` must preserve valid TS syntax when imports contain inline `//` comments,
/// handle `import Default, * as ns from "..."`, and preserve CRLF line endings.
#[test]
fn qa_002_heal_rot_comment_safety_default_namespace_and_crlf() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        concat!(
            "/** [LAYER: CORE] */\r\n",
            "import {\r\n",
            "  unused1,\r\n",
            "  used1 // keep this\r\n",
            "} from \"./dep.ts\";\r\n",
            "import {\r\n",
            "  used2, // inline comment\r\n",
            "  unused2\r\n",
            "} from \"./dep.ts\";\r\n",
            "import UnusedDef, * as unusedNs from \"./dep.ts\";\r\n",
            "import UsedDef, * as unusedNs2 from \"./dep.ts\";\r\n",
            "import UnusedDef2, * as usedNs3 from \"./dep.ts\";\r\n",
            "console.log(used1, used2, UsedDef, usedNs3);\r\n",
        ),
    );
    write_rel(
        root,
        "src/dep.ts",
        concat!(
            "/** [LAYER: CORE] */\r\n",
            "export const used1 = 1;\r\n",
            "export const unused1 = 2;\r\n",
            "export const used2 = 3;\r\n",
            "export const unused2 = 4;\r\n",
            "export default function def() { return 5; }\r\n",
        ),
    );

    let heal = meow_joy::heal_rot(root.to_str().unwrap(), false).unwrap();
    assert_eq!(heal.files_modified, 1);
    assert_eq!(heal.total_changes, 6);

    let healed = fs::read_to_string(root.join("src/index.ts")).unwrap();
    assert!(
        healed.contains("\r\n"),
        "CRLF line endings should be preserved"
    );
    assert!(healed.contains("import { used1 } from \"./dep.ts\";"));
    assert!(healed.contains("import { used2 } from \"./dep.ts\";"));
    assert!(healed.contains("import UsedDef from \"./dep.ts\";"));
    assert!(healed.contains("import * as usedNs3 from \"./dep.ts\";"));

    let audit = meow_joy::audit_project(
        root.to_str().unwrap(),
        &AuditOptions {
            theme: Some(Theme::Zenith),
            use_cache: false,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        audit.telemetry.oxc_parsed_files, 2,
        "healed file must remain syntactically valid for oxc_parser"
    );
    assert_eq!(audit.rot.unused_import_count, 0);
}

/// MJ-QA-003: Reject file paths as target dir, reject malformed `stability.config.json`,
/// and reject `--scope` when zero paths match any workspace file (no silent false-pass).
#[test]
fn qa_003_rejects_file_target_malformed_config_and_unmatched_scope() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        "/** [LAYER: CORE] */\nexport const ok = 1;\n",
    );

    // 1. Passing a file instead of a directory must return Err for audit and heal
    let file_target = root.join("src/index.ts");
    let file_str = file_target.to_str().unwrap();
    assert!(
        meow_joy::audit_project(
            file_str,
            &AuditOptions {
                use_cache: false,
                ..AuditOptions::default()
            }
        )
        .is_err(),
        "file target must not silently succeed"
    );
    assert!(
        meow_joy::heal_headers(file_str, false).is_err(),
        "heal on file target must not silently succeed"
    );

    // 2. Unmatched --scope must return Err instead of silently dropping all diagnostics
    assert!(
        meow_joy::audit_project(
            root.to_str().unwrap(),
            &AuditOptions {
                use_cache: false,
                scope_files: vec!["src/does_not_exist.ts".into()],
                ..AuditOptions::default()
            },
        )
        .is_err(),
        "unmatched --scope must fail rather than returning 0 violations"
    );

    // 3. Malformed stability.config.json must fail loudly
    write_rel(root, "stability.config.json", "{ invalid json !!!");
    assert!(
        meow_joy::audit_project(
            root.to_str().unwrap(),
            &AuditOptions {
                use_cache: false,
                ..AuditOptions::default()
            },
        )
        .is_err(),
        "malformed stability.config.json must return Err"
    );
}

/// MJ-QA-004: Idiomatic Rust `mod.rs` trees must not produce false `SPI-201` cycles,
/// while grouped/multiline `use crate::{...}` imports must resolve and enforce `SPI-205`.
#[test]
fn qa_004_rust_mod_tree_no_false_cycle_and_multiline_use_enforces_boundaries() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write_rel(
        root,
        "src/lib.rs",
        "// [LAYER: CORE]\npub mod core;\npub mod domain;\npub mod infrastructure;\n",
    );
    write_rel(
        root,
        "src/domain/mod.rs",
        "// [LAYER: DOMAIN]\npub mod types;\n",
    );
    write_rel(
        root,
        "src/domain/types.rs",
        "// [LAYER: DOMAIN]\npub struct Item;\n",
    );
    write_rel(
        root,
        "src/infrastructure/mod.rs",
        "// [LAYER: INFRASTRUCTURE]\npub mod db;\n",
    );
    write_rel(
        root,
        "src/infrastructure/db.rs",
        "// [LAYER: INFRASTRUCTURE]\npub fn connect() {}\n",
    );
    write_rel(
        root,
        "src/core/mod.rs",
        "// [LAYER: CORE]\npub mod alpha;\npub mod beta;\npub fn shared_in_mod() -> usize { 1 }\n",
    );
    write_rel(
        root,
        "src/core/alpha.rs",
        "// [LAYER: CORE]\nuse super::beta::helper;\npub fn run() -> usize { helper() }\n",
    );
    write_rel(
        root,
        "src/core/beta.rs",
        "// [LAYER: CORE]\nuse crate::core::shared_in_mod;\nuse crate::{\n    domain::types::Item,\n    infrastructure::db::connect,\n};\npub fn helper() -> usize { connect(); let _ = Item; shared_in_mod() }\n",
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

    assert_eq!(
        report.doctor.cycle_count, 0,
        "idiomatic Rust mod.rs + super/crate::parent use must not create false SPI-201 cycles: {:?}",
        report.doctor.cycles
    );
    assert_eq!(report.rot.dead_feature_island_count, 0);
    assert!(
        report
            .violations
            .iter()
            .any(|d| d.code == "SPI-205" && d.file == "src/core/beta.rs"),
        "grouped multiline `use crate::{{ infrastructure::db::connect }}` must trigger SPI-205, got {:?}",
        report.violations
    );
}

/// MJ-QA-005: `@deprecated` JSDoc on one declaration must not spill over onto adjacent declarations.
#[test]
fn qa_005_deprecated_jsdoc_does_not_spill_to_adjacent_declarations() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        r#"/** [LAYER: CORE] */
/** @deprecated remove soon */
function oldHelper() {
  return 1;
}
export function liveMain() {
  return 2;
}
console.log(liveMain());
"#,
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

    let dep_diags: Vec<&str> = report
        .violations
        .iter()
        .filter(|d| d.code == "SPI-114" && d.message.contains("DEPRECATED_DECLARATION"))
        .map(|d| d.message.as_str())
        .collect();
    assert_eq!(
        dep_diags.len(),
        1,
        "expected exactly 1 deprecated finding, got {dep_diags:?}"
    );
    assert!(dep_diags[0].contains("oldHelper"));
}

/// MJ-QA-006: `export * as ns from` barrels and NodeNext `.mjs`/`.cjs`/`.jsx` imports
/// must resolve cleanly without false `SPI-103` or `SPI-115`.
#[test]
fn qa_006_namespace_barrel_reexport_and_nodenext_extensions() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        r#"/** [LAYER: CORE] */
import { ns } from "./core/index.ts";
import { a } from "./core/alpha.mjs";
import { b } from "./core/beta.jsx";
console.log(ns.foo(), a, b);
"#,
    );
    write_rel(
        root,
        "src/core/index.ts",
        "/** [LAYER: CORE] */\nexport * as ns from \"./impl.ts\";\n",
    );
    write_rel(
        root,
        "src/core/impl.ts",
        "/** [LAYER: CORE] */\nexport function foo() { return 1; }\n",
    );
    write_rel(
        root,
        "src/core/alpha.mts",
        "/** [LAYER: CORE] */\nexport const a = 2;\n",
    );
    write_rel(
        root,
        "src/core/beta.tsx",
        "/** [LAYER: CORE] */\nexport const b = 3;\n",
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
        "expected SOVEREIGN pass, got violations: {:?}",
        report.violations
    );
    assert_eq!(report.rot.total_rot_findings, 0);
}

/// MJ-QA-007: Unchanged consecutive Zenith regressions must halt with `HALT_ROLLBACK`
/// (not false `HALT_OSCILLATION`), and duplicate `zenith start` on an active session must fail.
#[test]
fn qa_007_zenith_unchanged_regression_halts_rollback_and_blocks_duplicate_start() {
    let tmp = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        "/** [LAYER: CORE] */\nimport { a, dead } from \"./lib.ts\";\nconsole.log(a);\n",
    );
    write_rel(
        root,
        "src/lib.ts",
        "/** [LAYER: CORE] */\nexport const a = 1;\nexport const dead = 2;\n",
    );

    let s0 = meow_joy::zenith_start(
        "qa007",
        root.to_str().unwrap(),
        ZenithPolicy::default(),
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .unwrap();
    assert_eq!(s0.status, "active");

    // Duplicate start on active session must error
    let dup = meow_joy::zenith_start(
        "qa007",
        root.to_str().unwrap(),
        ZenithPolicy::default(),
        Some(state.path().to_path_buf()),
        None,
        false,
    );
    assert!(dup.is_err(), "duplicate start on active session must fail");

    // Two consecutive unchanged regressions -> CONTINUE_REGRESSION then HALT_ROLLBACK
    let (_, obs1) = meow_joy::zenith_observe(
        "qa007",
        None,
        Some(false),
        "test failure 1".into(),
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .unwrap();
    assert_eq!(obs1.verdict, "CONTINUE_REGRESSION");

    let (s2, obs2) = meow_joy::zenith_observe(
        "qa007",
        None,
        Some(false),
        "test failure 2".into(),
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .unwrap();
    assert_eq!(obs2.verdict, "HALT_ROLLBACK");
    assert_eq!(s2.status, "halted");
}

/// MJ-QA-008 & MJ-QA-009: `@joyzoning-bypass` / `@joyzoning-ignore` apply to ROT rules
/// (incrementing `bypassed_count`), and English prose comments ending in `;` do not trigger `SPI-114`.
#[test]
fn qa_008_009_rot_bypass_directives_and_prose_comment_safety() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    write_rel(
        root,
        "src/index.ts",
        r#"/** [LAYER: CORE] */
// @joyzoning-ignore SPI-112
import { unused } from "./core/a.ts";
// Note: this function parses inputs (e.g., foo=bar);
// It handles edge cases (such as x=1);
// Always call init() before start();
// Finally clean up resources (if needed);
console.log("ok");
"#,
    );
    write_rel(
        root,
        "src/core/a.ts",
        "/** [LAYER: CORE] */\n// @joyzoning-bypass\nexport const unused = 1;\n",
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
        "bypassed ROT rules and prose comments should not fail, got: {:?}",
        report.violations
    );
    assert_eq!(report.summary.bypassed_count, 3);
}
