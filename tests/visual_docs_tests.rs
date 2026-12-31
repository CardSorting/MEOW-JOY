// [LAYER: UI]
//! End-to-end integration tests for Visual Documentation pedagogy, SemVer doc/visual
//! versioning, deterministic 4-archetype SVG fallback, non-destructive archive-and-seal
//! sweeping, cryptographic tamper detection, and `meow-joy/v1` protocol round-trips.

use meow_joy::domain::protocol_models::ProtocolRequest;
use meow_joy::domain::visual_docs::{
    ArenaCard, KpiCard, LanePanel, ScoreboardRow, SemVersion, VisualPlateKind, VisualPlateSpec,
    VisualTheme, default_visual_version, extract_doc_version_header, render_mermaid_fallback,
    render_svg_plate, split_versioned_filename,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn visual_docs_trigger_svg_fallback_escaping_confinement_and_protocol_contract() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs")).unwrap();

    // Prose-heavy README with zero visuals triggers `visual_trigger_ready` once docs pass
    let mut prose =
        String::from("<!-- [LAYER: UI] -->\n<!-- [DOC-VERSION: v1.2.0] -->\n# Engine\n\n");
    for i in 1..=25 {
        prose.push_str(&format!(
            "Paragraph {i} explaining subsystem design details.\n"
        ));
    }
    fs::write(ws.join("README.md"), &prose).unwrap();

    let check = meow_joy::docs_check(ws.to_str().unwrap(), None).unwrap();
    assert!(check.passed);
    assert!(check.visual_readiness.visual_trigger_ready);
    assert_eq!(check.visual_readiness.versioned_docs_found, 1);
    assert!(
        check
            .visual_readiness
            .docs_needing_visuals
            .contains(&"README.md".to_string())
    );

    // All 4 SVG archetypes render cleanly, embed version metadata, escape XML/XSS, and support dark+light
    let all_specs = vec![
        VisualPlateSpec {
            id: "01-arena".into(),
            filename: "01_arena.svg".into(),
            version: "v1.2.0".into(),
            title: "ARENA <script>&\"'".into(),
            subtitle: "6 Suites".into(),
            badge: Some("6/6 PASS".into()),
            badge_sublabel: None,
            takeaway: "Arena takeaway <tag>".into(),
            kind: VisualPlateKind::Arena {
                cards: vec![ArenaCard {
                    index: "01".into(),
                    title: "Rust ECS".into(),
                    detail: "AABB & Hash".into(),
                    status: Some("PASS".into()),
                }],
                pipeline_steps: vec!["Clone".into(), "Heal".into(), "Pass".into()],
            },
        },
        VisualPlateSpec {
            id: "02-lanes".into(),
            filename: "02_lanes.svg".into(),
            version: default_visual_version(),
            title: "BURST LANES".into(),
            subtitle: "92.6x".into(),
            badge: Some("92.6x".into()),
            badge_sublabel: Some("44.5 -> 0.48 ms".into()),
            takeaway: "Split control and I/O lanes.".into(),
            kind: VisualPlateKind::BeforeAfter {
                before: LanePanel {
                    header: "Single Mutex".into(),
                    lane_title: "1 Mutex".into(),
                    items: vec!["Blocked".into()],
                    metric_primary: "44.5 ms".into(),
                    metric_secondary: "89.1 ms".into(),
                },
                after: LanePanel {
                    header: "Split Lanes".into(),
                    lane_title: "2 Daemons".into(),
                    items: vec!["Express".into()],
                    metric_primary: "0.48 ms".into(),
                    metric_secondary: "45.9 ms".into(),
                },
            },
        },
        VisualPlateSpec {
            id: "03-gate".into(),
            filename: "03_gate.svg".into(),
            version: default_visual_version(),
            title: "FRESHNESS GATE".into(),
            subtitle: "Zero Stale".into(),
            badge: None,
            badge_sublabel: None,
            takeaway: "Stat gate blocks stale cache hits.".into(),
            kind: VisualPlateKind::DecisionGate {
                baseline_bug_steps: vec!["Edit".into(), "Stale!".into()],
                entry_label: "Audit".into(),
                gate_label: "Stat Gate".into(),
                gate_sublabel: "len+mtime".into(),
                fast_path_label: "FRESH".into(),
                fast_path_title: "L1 Hit".into(),
                fast_path_pills: vec!["1.97 ms".into()],
                slow_path_label: "CHANGED".into(),
                slow_path_steps: vec!["Evict".into(), "Rescan".into()],
            },
        },
        VisualPlateSpec {
            id: "04-score".into(),
            filename: "04_score.svg".into(),
            version: default_visual_version(),
            title: "SCOREBOARD".into(),
            subtitle: "Baseline vs Zenith".into(),
            badge: None,
            badge_sublabel: None,
            takeaway: "Empirical proof.".into(),
            kind: VisualPlateKind::Scoreboard {
                baseline_legend: "Baseline".into(),
                zenith_legend: "Zenith".into(),
                rows: vec![ScoreboardRow {
                    label: "hygiene.audit".into(),
                    baseline_value: 385.8,
                    zenith_value: 16.0,
                    unit: "ms".into(),
                    speedup_badge: "24.2x".into(),
                }],
                kpi_cards: vec![KpiCard {
                    label: "Suites".into(),
                    value: "6/6".into(),
                    detail: "100% Pass".into(),
                }],
            },
        },
    ];

    for spec in &all_specs {
        let dark_svg = render_svg_plate(spec, VisualTheme::Dark);
        let light_svg = render_svg_plate(spec, VisualTheme::Light);
        assert!(dark_svg.starts_with("<svg ") && dark_svg.contains("</svg>"));
        assert!(dark_svg.contains(&format!("data-visual-version=\"{}\"", spec.version)));
        assert!(light_svg.contains("#F8FAFC"));
        assert!(
            !dark_svg.contains("<script>"),
            "XML escaping must neutralize raw script tags"
        );
        let mm = render_mermaid_fallback(spec);
        assert!(mm.starts_with("```mermaid\nflowchart "));
    }

    // Path traversal filename must fail closed
    let mut bad_spec = all_specs[0].clone();
    bad_spec.filename = "../escape.svg".into();
    assert!(
        meow_joy::visual_render(
            &[bad_spec],
            &ws.join("docs/visuals"),
            VisualTheme::Dark,
            false
        )
        .is_err()
    );

    // Protocol v1 `visual.plan` -> `visual.render` round-trip + post-render `docs_check` green
    let plan_resp = meow_joy::protocol::dispatch_request(&ProtocolRequest {
        v: 1,
        id: "vp-1".into(),
        method: "visual.plan".into(),
        params: serde_json::json!({ "root": ws.to_str().unwrap() }),
    });
    assert!(plan_resp.ok, "visual.plan failed: {:?}", plan_resp.error);

    let out_dir = ws.join("docs/visuals");
    let render_resp = meow_joy::protocol::dispatch_request(&ProtocolRequest {
        v: 1,
        id: "vr-1".into(),
        method: "visual.render".into(),
        params: serde_json::json!({
            "root": ws.to_str().unwrap(),
            "outDir": out_dir.to_str().unwrap(),
            "version": "v1.0.0",
            "theme": "dark",
            "writeGuide": true
        }),
    });
    assert!(
        render_resp.ok,
        "visual.render failed: {:?}",
        render_resp.error
    );
    let guide = fs::read_to_string(out_dir.join("VISUAL_GUIDE.md")).unwrap();
    assert_eq!(
        extract_doc_version_header(&guide).as_deref(),
        Some("v1.0.0")
    );

    let post_check = meow_joy::docs_check(ws.to_str().unwrap(), None).unwrap();
    assert!(
        post_check.passed,
        "post-render docs_check failed: {post_check:?}"
    );
    assert!(post_check.visual_readiness.visual_assets_found >= 2);
    assert!(post_check.visual_readiness.missing_alt_text.is_empty());

    // Empty alt-text detection + opt-in strict `requireVisualAltText`
    fs::write(
        ws.join("docs/no_alt.md"),
        "<!-- [LAYER: UI] -->\n![](visuals/01_docs_architecture_v1.0.0.svg)\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs.config.json"),
        r#"{"requireVisualAltText": true}"#,
    )
    .unwrap();
    let alt_check = meow_joy::docs_check(ws.to_str().unwrap(), None).unwrap();
    assert!(!alt_check.passed);
    assert_eq!(alt_check.visual_readiness.missing_alt_text.len(), 1);
}

#[test]
fn versioned_docs_and_visuals_archive_sweeper_seals_verifies_and_detects_tampering() {
    // 1. Numeric SemVer parsing & ordering (`v10.0.0 > v2.0.0 > v1.0.0`)
    assert!(SemVersion::parse("v10.0.0").unwrap() > SemVersion::parse("v2.0.0").unwrap());
    let (stem, ver, ext) = split_versioned_filename("BENCHMARK_REPORT_v10.2.1.md").unwrap();
    assert_eq!(stem, "BENCHMARK_REPORT");
    assert_eq!(ver.format_tag(), "v10.2.1");
    assert_eq!(ext, "md");

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    let docs_dir = ws.join("docs");
    let vis_dir = docs_dir.join("visuals");
    fs::create_dir_all(&vis_dir).unwrap();

    // Seed versioned docs family: v1.0.0, v2.0.0, v10.0.0 (v10.0.0 MUST stay active; v1 & v2 archived!)
    fs::write(
        docs_dir.join("REPORT_v1.0.0.md"),
        "<!-- [LAYER: UI] -->\n<!-- [DOC-VERSION: v1.0.0] -->\n# Report v1\n",
    )
    .unwrap();
    fs::write(
        docs_dir.join("REPORT_v2.0.0.md"),
        "<!-- [LAYER: UI] -->\n<!-- [DOC-VERSION: v2.0.0] -->\n# Report v2\n",
    )
    .unwrap();
    fs::write(
        docs_dir.join("REPORT_v10.0.0.md"),
        "<!-- [LAYER: UI] -->\n<!-- [DOC-VERSION: v10.0.0] -->\n# Report v10\n",
    )
    .unwrap();

    // Render v1.0.0 visuals, then mint v2.0.0 visuals (superseding v1.0.0!)
    let plan = meow_joy::visual_plan(ws.to_str().unwrap(), None).unwrap();
    let specs: Vec<VisualPlateSpec> = plan.plates.into_iter().map(|p| p.spec).collect();
    meow_joy::visual_render_versioned(&specs, &vis_dir, VisualTheme::Dark, true, Some("v1.0.0"))
        .unwrap();
    meow_joy::visual_render_versioned(&specs, &vis_dir, VisualTheme::Dark, true, Some("v2.0.0"))
        .unwrap();

    // Also add one unreferenced orphan visual
    fs::write(vis_dir.join("legacy_diagram.svg"), "<svg>legacy</svg>").unwrap();

    // `docs_check` should detect superseded candidates and recommend archive sweep
    let pre_docs = meow_joy::docs_check(ws.to_str().unwrap(), None).unwrap();
    assert!(pre_docs.passed);
    assert!(pre_docs.visual_readiness.archive_sweep_recommended);
    assert_eq!(pre_docs.visual_readiness.superseded_candidates_count, 4); // 2 docs + 2 visuals

    // 2. Dry-run sweep MUST NOT modify workspace or create archive
    let dry =
        meow_joy::visual_sweep(ws.to_str().unwrap(), None, false, false, "dry-check").unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.candidates_found, 4);
    assert_eq!(dry.archived_count, 0);
    assert!(dry.seal.is_none());
    assert!(docs_dir.join("REPORT_v1.0.0.md").is_file());

    // 3. Apply sweep via `meow-joy/v1` protocol (`includeOrphans: true` sweeps orphan too -> 5 total)
    let sweep_resp = meow_joy::protocol::dispatch_request(&ProtocolRequest {
        v: 1,
        id: "sw-1".into(),
        method: "visual.sweep".into(),
        params: serde_json::json!({
            "root": ws.to_str().unwrap(),
            "apply": true,
            "includeOrphans": true,
            "reason": "v10-release-seal"
        }),
    });
    assert!(sweep_resp.ok, "visual.sweep failed: {:?}", sweep_resp.error);
    let res = sweep_resp.result.unwrap();
    assert_eq!(res["report"]["archivedCount"], 5);
    let seal_id = res["report"]["seal"]["sealId"]
        .as_str()
        .unwrap()
        .to_string();

    // Active latest versions MUST remain untouched; superseded versions removed from active tree
    assert!(docs_dir.join("REPORT_v10.0.0.md").is_file());
    assert!(!docs_dir.join("REPORT_v1.0.0.md").exists());
    assert!(!docs_dir.join("REPORT_v2.0.0.md").exists());
    assert!(vis_dir.join("01_docs_architecture_v2.0.0.svg").is_file());
    assert!(!vis_dir.join("01_docs_architecture_v1.0.0.svg").exists());
    assert!(!vis_dir.join("legacy_diagram.svg").exists());

    // Archived copies MUST exist in the separate sealed directory and be read-only
    let bundle_dir = ws.join(".meow-joy-archive/docs-visuals").join(&seal_id);
    let archived_doc = bundle_dir.join("files/docs/REPORT_v1.0.0.md");
    assert!(archived_doc.is_file());
    assert!(
        fs::metadata(&archived_doc)
            .unwrap()
            .permissions()
            .readonly()
    );
    assert!(
        fs::metadata(bundle_dir.join("SEAL.json"))
            .unwrap()
            .permissions()
            .readonly()
    );

    // 4. Cryptographic seal verification via protocol MUST pass cleanly
    let verify_resp = meow_joy::protocol::dispatch_request(&ProtocolRequest {
        v: 1,
        id: "vf-1".into(),
        method: "visual.verify-archive".into(),
        params: serde_json::json!({ "root": ws.to_str().unwrap() }),
    });
    assert!(verify_resp.ok);
    assert_eq!(verify_resp.result.unwrap()["report"]["passed"], true);

    // Active workspace `docs_check` MUST pass with 0 remaining superseded candidates
    let post_docs = meow_joy::docs_check(ws.to_str().unwrap(), None).unwrap();
    assert!(post_docs.passed);
    assert_eq!(post_docs.visual_readiness.superseded_candidates_count, 0);
    assert!(!post_docs.visual_readiness.archive_sweep_recommended);

    // 5. Tamper detection proof: unseal & mutate one archived byte -> verify MUST FAIL!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&archived_doc, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = fs::metadata(&archived_doc).unwrap().permissions();
            perms.set_readonly(false);
            fs::set_permissions(&archived_doc, perms).unwrap();
        }
    }
    fs::write(&archived_doc, "TAMPERED CONTENT").unwrap();

    let tampered = meow_joy::visual_verify_archive(ws.to_str().unwrap(), None).unwrap();
    assert!(!tampered.passed, "verify-archive must detect tampering");
    assert!(
        tampered.bundles[0]
            .issues
            .iter()
            .any(|i| i.contains("BLAKE3 tamper detected"))
    );

    // 6. Verify no stray `.staging-*` dirs were left behind and unsealed dirs fail closed
    let archive_root = ws.join(".meow-joy-archive/docs-visuals");
    for entry in fs::read_dir(&archive_root).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".staging-"),
            "atomic staging dir must never leak: {name}"
        );
    }
    fs::create_dir_all(archive_root.join("seal-unsealed-orphan")).unwrap();
    let unsealed = meow_joy::visual_verify_archive(ws.to_str().unwrap(), None).unwrap();
    assert!(!unsealed.passed);
    assert!(
        unsealed
            .bundles
            .iter()
            .any(|b| b.issues.iter().any(|i| i.contains("missing SEAL.json")))
    );
}
