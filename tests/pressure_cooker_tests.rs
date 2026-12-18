// [LAYER: CORE]
use meow_joy::domain::pressure_models::{
    AdversarialCategory, ComplexityJustification, EvidenceLevel, FindingDispositionAction,
    PressureCeilingRequest, PressureDispositionRequest, PressureFindingRequest, PressureLevel,
    PressureRecursiveRequest, PressureScenarioRequest, PressureTerminateRequest,
    PressureTribunalRequest, PressureVerifyRequest, RemediationCompletionStatus, TerminationReason,
    TribunalRole,
};
use meow_joy::domain::trust_models::FindingSeverity;
use meow_joy::protocol::{PROTOCOL_WIRE_MAJOR, ProtocolRequest, dispatch_request};
use meow_joy::ui::pressure_formatters::format_pressure_dossier_markdown;
use serde_json::json;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn make_sample_workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join("src/domain")).unwrap();
    fs::create_dir_all(dir.path().join("tests")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/domain/calc.rs"),
        "// [LAYER: DOMAIN]\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("tests/calc_test.rs"),
        "#[test]\nfn adds_numbers() { assert_eq!(2 + 2, 4); }\n",
    )
    .unwrap();
    dir
}

#[test]
fn pressure_cooker_full_stage_0_to_8_lifecycle_and_14_section_dossier() {
    let ws = make_sample_workspace();
    let state = TempDir::new().unwrap();
    let root = ws.path().to_str().unwrap();

    // Stage 0-5 invoke (MAJO: DOWNWARD PRESSURE, Level 4)
    let (sess, gate) = meow_joy::pressure_invoke(
        root,
        PressureLevel::Level4DownwardAuraCollapse,
        Some("pc-e2e-1"),
        None,
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .expect("invoke");

    assert_eq!(sess.invocation, "MAJO: DOWNWARD PRESSURE");
    assert_eq!(sess.pressure_level, PressureLevel::Level4DownwardAuraCollapse);
    assert!(sess.capability_ledger.source_access);
    assert!(!sess.capability_ledger.actions_performed.is_empty());
    assert!(!sess.capability_ledger.actions_not_performed.is_empty());
    assert_eq!(gate.tribunal_roles_covered, 9);
    assert!(gate.ledger_integrity.verified);

    // Stage 2 concrete scenario
    let sc = meow_joy::pressure_add_scenario(
        "pc-e2e-1",
        &PressureScenarioRequest {
            category: AdversarialCategory::Correctness,
            title: "Integer overflow in add".into(),
            affected_component: "src/domain/calc.rs".into(),
            triggering_condition: "Caller supplies i32::MAX and 1".into(),
            expected_behavior: "Checked arithmetic returns bounded error".into(),
            potential_impact: "Release wraparound or debug panic".into(),
            detection_mechanism: "Boundary unit test at i32::MAX".into(),
            recovery_behavior: "Replace `+` with `checked_add`".into(),
            evidence_level: EvidenceLevel::E3,
            evidence_detail: "Direct inspection of src/domain/calc.rs line 2".into(),
        },
        Some(state.path().to_path_buf()),
    )
    .expect("add scenario");
    assert!(sc.scenario_id.starts_with("SC-"));

    // Stage 4 tribunal challenge
    let tr = meow_joy::pressure_add_tribunal(
        "pc-e2e-1",
        &PressureTribunalRequest {
            role: TribunalRole::SecurityExecutioner,
            affected_component: "src/domain/calc.rs".into(),
            strongest_target_version: "Pure domain function with zero I/O".into(),
            challenge: "Unchecked arithmetic wraps in release builds".into(),
            counterargument: "Internal callers may clamp ranges upstream".into(),
            evidence_level: EvidenceLevel::E3,
            evidence_basis: "Observed `a + b` without checked arithmetic".into(),
        },
        Some(state.path().to_path_buf()),
    )
    .expect("add tribunal");
    assert!(tr.challenge_id.starts_with("TR-"));

    // Stage 5 critical finding with Principle 7 complexity justification
    let finding = meow_joy::pressure_add_finding(
        "pc-e2e-1",
        &PressureFindingRequest {
            severity: FindingSeverity::Critical,
            evidence_level: EvidenceLevel::E3,
            affected_component: "src/domain/calc.rs".into(),
            failure_mechanism: "Signed integer overflow in add()".into(),
            root_cause: "Unchecked `+` operator on untrusted i32 bounds".into(),
            recommended_remediation: "Use i32::checked_add and return Option/Result".into(),
            strongest_counterargument: "Small inputs never reach i32::MAX".into(),
            potential_side_effects: "Signature changes from i32 to Option<i32>".into(),
            verification_procedure: "Test add(i32::MAX, 1) returns None without panic".into(),
            likelihood: "medium".into(),
            blast_radius: "subsystem".into(),
            reversibility: "easy".into(),
            remediation_cost: "low".into(),
            complexity_justification: Some(ComplexityJustification {
                failure_prevented: "Silent release wraparound & debug panic".into(),
                why_existing_insufficient: "Raw `+` has no overflow guard".into(),
                operational_cost: "One Option unwrap at call sites".into(),
                new_failure_modes: "Callers must handle None branch".into(),
                verification_method: "Boundary regression test at i32::MAX".into(),
            }),
        },
        Some(state.path().to_path_buf()),
    )
    .expect("add finding");
    assert!(finding.finding_id.starts_with("PC-"));

    // Gate must block termination while critical finding is open
    let blocked_gate =
        meow_joy::pressure_gate("pc-e2e-1", Some(state.path().to_path_buf())).expect("gate");
    assert!(!blocked_gate.can_terminate);
    assert_eq!(blocked_gate.executive_verdict, "CRITICAL_UNRESOLVED");
    assert_eq!(blocked_gate.open_critical_count, 1);

    // Stage 5 disposition -> remediate
    let disposed = meow_joy::pressure_dispose(
        "pc-e2e-1",
        &PressureDispositionRequest {
            finding_id: finding.finding_id.clone(),
            action: FindingDispositionAction::Remediate,
            justification: Some("Critical overflow risk".into()),
            owner: Some("core-eng".into()),
            condition: None,
            counterevidence: None,
            implementer: Some("impl-agent".into()),
            complexity_justification: None,
        },
        Some(state.path().to_path_buf()),
    )
    .expect("dispose");
    assert_eq!(
        disposed.completion_status,
        RemediationCompletionStatus::RemediatedUnverified
    );

    // Simulate code remediation on disk
    fs::write(
        ws.path().join("src/domain/calc.rs"),
        "// [LAYER: DOMAIN]\npub fn add(a: i32, b: i32) -> Option<i32> { a.checked_add(b) }\n",
    )
    .unwrap();

    // Stage 6 independent Post-Remediation Assault (verifier != implementer)
    let verify = meow_joy::pressure_verify(
        "pc-e2e-1",
        &PressureVerifyRequest {
            finding_id: finding.finding_id.clone(),
            verifier: "independent-reviewer".into(),
            implementer: None, // resolved from finding's recorded implementer
            defect_addressed: true,
            existing_behavior_intact: true,
            no_new_regressions: true,
            no_worse_failure_mode: true,
            tests_exercise_fix: true,
            reproducible: true,
            evidence_summary: "Reproduced overflow pre-fix; checked_add boundary test passes".into(),
        },
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .expect("verify");
    assert!(verify.passed);
    assert_eq!(verify.evidence_level, EvidenceLevel::E4);
    assert!(verify.workspace_delta_note.contains("workspace modified"));

    // Stage 7 Recursive Pressure (meta_reviewer != target_agent)
    let rec = meow_joy::pressure_recursive(
        "pc-e2e-1",
        &PressureRecursiveRequest {
            target_role: "verifier".into(),
            target_agent: "independent-reviewer".into(),
            meta_reviewer: "meta-auditor".into(),
            challenge: "Confirm boundary test also covers i32::MIN - 1 underflow".into(),
            shared_assumptions: vec!["Assumed inputs remain within 32-bit range".into()],
            tool_failures: vec![],
            overstated_evidence: vec![],
            complexity_added: vec!["Option return type adds minimal match overhead".into()],
            verification_limitations: vec!["No fuzzing run yet".into()],
            evidence_level: EvidenceLevel::E2,
        },
        Some(state.path().to_path_buf()),
    )
    .expect("recursive");
    assert!(rec.audit_id.starts_with("RA-"));

    // Stage 8 Quality Ceiling Determination
    let ceiling = meow_joy::pressure_set_ceiling(
        "pc-e2e-1",
        &PressureCeilingRequest {
            demonstrably_strong: vec!["Checked arithmetic verified at E4".into()],
            remains_weak: vec!["No fuzz harness attached".into()],
            unknowns: vec!["Production workload distribution".into()],
            prevents_further_improvement: vec!["No live runtime harness".into()],
            fundamental_limitations: vec!["Static analysis cannot prove runtime liveness".into()],
            implementation_choice_limitations: vec!["32-bit integer API width".into()],
            highest_leverage_improvements: vec!["Add property-based fuzz tests".into()],
            evidence_to_raise_assessment: vec!["1M-case property test pass".into()],
        },
        Some(state.path().to_path_buf()),
    )
    .expect("ceiling");
    assert!(ceiling.explicitly_authored);

    // Section VI Termination
    let (closed_sess, final_gate) = meow_joy::pressure_terminate(
        "pc-e2e-1",
        &PressureTerminateRequest {
            reason: TerminationReason::CriticalRemediatedAndVerified,
            explanation: "Critical overflow remediated and independently verified at E4".into(),
            disclose_unresolved: false,
        },
        Some(state.path().to_path_buf()),
    )
    .expect("terminate");
    assert!(closed_sess.terminated);
    assert!(final_gate.can_terminate);
    assert_eq!(final_gate.executive_verdict, "REMEDIATED_QUALIFIED");

    // Section V — 14-Section Final Dossier completeness check
    let dossier = format_pressure_dossier_markdown(&closed_sess, &final_gate);
    for section in [
        "## 1. Executive Verdict",
        "## 2. Scope and Capability Ledger",
        "## 3. Architecture Assessment",
        "## 4. Adversarial Scenario Catalogue",
        "## 5. Evidence Ledger",
        "## 6. Findings and Severity Classifications",
        "## 7. Contradictions and Unresolved Questions",
        "## 8. Verification Integrity Assessment",
        "## 9. Reviewer Integrity Assessment",
        "## 10. Remediation Register",
        "## 11. Post-Remediation Verification Results",
        "## 12. Residual Risk Assessment",
        "## 13. Quality Ceiling Analysis",
        "## 14. Explicit Limitations and Confidence",
    ] {
        assert!(
            dossier.contains(section),
            "Dossier missing mandatory section: {section}"
        );
    }
}

#[test]
fn pressure_cooker_enforces_immutable_doctrine_invariants_and_tamper_detection() {
    let ws = make_sample_workspace();
    let state = TempDir::new().unwrap();
    let root = ws.path().to_str().unwrap();

    meow_joy::pressure_invoke(
        root,
        PressureLevel::Level4DownwardAuraCollapse,
        Some("pc-invariants"),
        None,
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .expect("invoke");

    // Principle 2: cannot directly fabricate E4 on a new finding
    let e4_err = meow_joy::pressure_add_finding(
        "pc-invariants",
        &PressureFindingRequest {
            severity: FindingSeverity::High,
            evidence_level: EvidenceLevel::E4,
            affected_component: "src/domain/calc.rs".into(),
            failure_mechanism: "Claimed verified".into(),
            root_cause: "None".into(),
            recommended_remediation: "None".into(),
            strongest_counterargument: "None".into(),
            potential_side_effects: "None".into(),
            verification_procedure: "None".into(),
            likelihood: "low".into(),
            blast_radius: "low".into(),
            reversibility: "easy".into(),
            remediation_cost: "low".into(),
            complexity_justification: None,
        },
        Some(state.path().to_path_buf()),
    )
    .unwrap_err();
    assert!(e4_err.contains("Principle 2"));

    // Principle 7: incomplete complexity justification rejected
    let p7_err = meow_joy::pressure_add_finding(
        "pc-invariants",
        &PressureFindingRequest {
            severity: FindingSeverity::High,
            evidence_level: EvidenceLevel::E3,
            affected_component: "src/domain/calc.rs".into(),
            failure_mechanism: "Bug".into(),
            root_cause: "Root".into(),
            recommended_remediation: "Add cache".into(),
            strongest_counterargument: "Overhead".into(),
            potential_side_effects: "Stale cache".into(),
            verification_procedure: "Test".into(),
            likelihood: "medium".into(),
            blast_radius: "low".into(),
            reversibility: "easy".into(),
            remediation_cost: "low".into(),
            complexity_justification: Some(ComplexityJustification {
                failure_prevented: "Latency".into(),
                why_existing_insufficient: "".into(),
                operational_cost: "Memory".into(),
                new_failure_modes: "Staleness".into(),
                verification_method: "Bench".into(),
            }),
        },
        Some(state.path().to_path_buf()),
    )
    .unwrap_err();
    assert!(p7_err.contains("Principle 7"));

    // Valid critical finding for disposition + self-cert tests
    let f = meow_joy::pressure_add_finding(
        "pc-invariants",
        &PressureFindingRequest {
            severity: FindingSeverity::Critical,
            evidence_level: EvidenceLevel::E3,
            affected_component: "src/domain/calc.rs".into(),
            failure_mechanism: "Critical defect".into(),
            root_cause: "Missing validation".into(),
            recommended_remediation: "Add guard".into(),
            strongest_counterargument: "Trusted caller".into(),
            potential_side_effects: "Error return".into(),
            verification_procedure: "Unit test".into(),
            likelihood: "high".into(),
            blast_radius: "wide".into(),
            reversibility: "medium".into(),
            remediation_cost: "low".into(),
            complexity_justification: None,
        },
        Some(state.path().to_path_buf()),
    )
    .expect("add finding");

    // Principle 4: accept without justification rejected; defer without condition rejected; reject without counterevidence rejected
    assert!(
        meow_joy::pressure_dispose(
            "pc-invariants",
            &PressureDispositionRequest {
                finding_id: f.finding_id.clone(),
                action: FindingDispositionAction::Accept,
                justification: None,
                owner: None,
                condition: None,
                counterevidence: None,
                implementer: None,
                complexity_justification: None,
            },
            Some(state.path().to_path_buf()),
        )
        .is_err()
    );
    assert!(
        meow_joy::pressure_dispose(
            "pc-invariants",
            &PressureDispositionRequest {
                finding_id: f.finding_id.clone(),
                action: FindingDispositionAction::Defer,
                justification: None,
                owner: Some("eng".into()),
                condition: None,
                counterevidence: None,
                implementer: None,
                complexity_justification: None,
            },
            Some(state.path().to_path_buf()),
        )
        .is_err()
    );
    assert!(
        meow_joy::pressure_dispose(
            "pc-invariants",
            &PressureDispositionRequest {
                finding_id: f.finding_id.clone(),
                action: FindingDispositionAction::Reject,
                justification: None,
                owner: None,
                condition: None,
                counterevidence: None,
                implementer: None,
                complexity_justification: None,
            },
            Some(state.path().to_path_buf()),
        )
        .is_err()
    );

    // Principle 5: No Self-Certification (verifier == implementer case-insensitively) MUST fail
    let sc_err = meow_joy::pressure_verify(
        "pc-invariants",
        &PressureVerifyRequest {
            finding_id: f.finding_id.clone(),
            verifier: "Agent-Alpha".into(),
            implementer: Some("agent-alpha".into()),
            defect_addressed: true,
            existing_behavior_intact: true,
            no_new_regressions: true,
            no_worse_failure_mode: true,
            tests_exercise_fix: true,
            reproducible: true,
            evidence_summary: "Self check".into(),
        },
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .unwrap_err();
    assert!(sc_err.contains("No Self-Certification"));

    // Stage 6 partial failure must NOT close finding or promote to E4
    let partial = meow_joy::pressure_verify(
        "pc-invariants",
        &PressureVerifyRequest {
            finding_id: f.finding_id.clone(),
            verifier: "independent-rev".into(),
            implementer: Some("agent-alpha".into()),
            defect_addressed: true,
            existing_behavior_intact: true,
            no_new_regressions: false, // regression detected!
            no_worse_failure_mode: true,
            tests_exercise_fix: true,
            reproducible: true,
            evidence_summary: "Found regression in sibling module".into(),
        },
        Some(state.path().to_path_buf()),
        None,
        false,
    )
    .expect("partial verify recorded");
    assert!(!partial.passed);
    assert_eq!(partial.evidence_level, EvidenceLevel::E3);

    // Stage 7: Meta-reviewer self-certification MUST fail
    let meta_err = meow_joy::pressure_recursive(
        "pc-invariants",
        &PressureRecursiveRequest {
            target_role: "reviewer".into(),
            target_agent: "rev-1".into(),
            meta_reviewer: "REV-1".into(),
            challenge: "Self review".into(),
            shared_assumptions: vec![],
            tool_failures: vec![],
            overstated_evidence: vec![],
            complexity_added: vec![],
            verification_limitations: vec![],
            evidence_level: EvidenceLevel::E2,
        },
        Some(state.path().to_path_buf()),
    )
    .unwrap_err();
    assert!(meta_err.contains("No Reviewer Self-Certification"));

    // Section VI: Silent termination with open critical MUST fail
    assert!(
        meow_joy::pressure_terminate(
            "pc-invariants",
            &PressureTerminateRequest {
                reason: TerminationReason::DiminishingReturns,
                explanation: "Trying to stop early".into(),
                disclose_unresolved: false,
            },
            Some(state.path().to_path_buf()),
        )
        .is_err()
    );

    // Path traversal session ID rejected
    assert!(
        meow_joy::pressure_status("../escape", Some(state.path().to_path_buf())).is_err()
    );

    // Tamper detection: re-encode a forged session on disk -> status reports BLAKE3 tamper & mutations refuse
    let jsonb_path = state.path().join("pc-invariants.jsonb");
    assert!(jsonb_path.exists(), "pressure session must persist as compressed GLXB v3 .jsonb");
    let (mut forged_sess, _) =
        meow_joy::pressure_status("pc-invariants", Some(state.path().to_path_buf())).unwrap();
    forged_sess.findings[0].failure_mechanism = "Tampered harmless note".to_string();
    let (forged_bytes, _) = meow_joy::plumbing::jsonb::encode_jsonb_document(&forged_sess).unwrap();
    fs::write(&jsonb_path, forged_bytes).unwrap();
    meow_joy::clear_hot_caches();
    let (_, tampered_gate) =
        meow_joy::pressure_status("pc-invariants", Some(state.path().to_path_buf())).unwrap();
    assert!(!tampered_gate.ledger_integrity.verified);
    let mutate_err = meow_joy::pressure_terminate(
        "pc-invariants",
        &PressureTerminateRequest {
            reason: TerminationReason::AuthorizationOrAccessLimit,
            explanation: "Cannot proceed".into(),
            disclose_unresolved: true,
        },
        Some(state.path().to_path_buf()),
    )
    .unwrap_err();
    assert!(mutate_err.contains("tampered"));
}

#[test]
fn pressure_cooker_cli_protocol_explain_and_skill_deploy_contract() {
    let ws = make_sample_workspace();
    let state = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    let root_s = ws.path().to_str().unwrap();
    let state_s = state.path().to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_meow-joy");

    // 1. CLI explain PRESSURE & MAJO
    let explain_out = Command::new(bin)
        .args(["explain", "PRESSURE"])
        .output()
        .expect("explain PRESSURE");
    assert!(explain_out.status.success());
    let explain_txt = String::from_utf8_lossy(&explain_out.stdout);
    assert!(explain_txt.contains("MAJO: DOWNWARD PRESSURE"));
    assert!(explain_txt.contains("DOWNWARD AURA COLLAPSE"));

    // 2. CLI `meow-joy pressure deploy --scaffold`
    let deploy_out = Command::new(bin)
        .args(["pressure", "deploy", root_s, "--scaffold", "--json"])
        .output()
        .expect("pressure deploy");
    assert!(deploy_out.status.success());
    assert!(ws.path().join(".agents/skills/pressure-cooker/SKILL.md").is_file());
    assert!(
        ws.path()
            .join(".agents/skills/pressure-cooker/references/pressure-doctrine-and-engine.md")
            .is_file()
    );
    assert!(
        ws.path()
            .join(".agents/skills/pressure-cooker/references/tribunal-and-dossier-schemas.md")
            .is_file()
    );
    assert!(
        ws.path()
            .join(".agents/skills/pressure-cooker/scripts/run-pressure-cooker.sh")
            .is_file()
    );
    assert!(
        ws.path()
            .join(".agents/pressure-cooker-engagement/PRESSURE_CHARTER.md")
            .is_file()
    );
    assert!(
        ws.path()
            .join(".agents/pressure-cooker-engagement/TRIBUNAL_WORKSHEET.md")
            .is_file()
    );

    // 3. CLI `meow-joy pressure invoke`, `gate`, `dossier --out`
    let inv_out = Command::new(bin)
        .args([
            "--state-dir",
            state_s,
            "pressure",
            "invoke",
            root_s,
            "--level",
            "4",
            "--id",
            "cli-pc-1",
            "--json",
        ])
        .output()
        .expect("pressure invoke");
    assert!(
        inv_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inv_out.stderr)
    );

    let dossier_path = out_dir.path().join("final-dossier.md");
    let dos_out = Command::new(bin)
        .args([
            "--state-dir",
            state_s,
            "pressure",
            "dossier",
            "cli-pc-1",
            "--out",
            dossier_path.to_str().unwrap(),
        ])
        .output()
        .expect("pressure dossier");
    assert!(dos_out.status.success());
    let md = fs::read_to_string(&dossier_path).unwrap();
    assert!(md.contains("# PRESSURE-COOKER FINAL DOSSIER"));
    assert!(md.contains("## 14. Explicit Limitations and Confidence"));

    // 4. Protocol (`meow-joy/v1`) dispatch contract for pressure.*
    let p_inv = dispatch_request(&ProtocolRequest {
        v: PROTOCOL_WIRE_MAJOR,
        id: "p1".into(),
        method: "pressure.invoke".into(),
        params: json!({
            "rootDir": root_s,
            "stateDir": state_s,
            "id": "proto-pc-1",
            "level": 4,
            "useCache": false
        }),
    });
    assert!(p_inv.ok, "err={:?}", p_inv.error);

    let p_dos = dispatch_request(&ProtocolRequest {
        v: PROTOCOL_WIRE_MAJOR,
        id: "p2".into(),
        method: "pressure.dossier".into(),
        params: json!({
            "sessionId": "proto-pc-1",
            "stateDir": state_s
        }),
    });
    assert!(p_dos.ok, "err={:?}", p_dos.error);
    let md_proto = p_dos.result.unwrap()["markdown"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(md_proto.contains("## 1. Executive Verdict"));
    assert!(md_proto.contains("## 13. Quality Ceiling Analysis"));
}
