// [LAYER: UI]
//! CLI command handler for `meow-joy trust` (`scan`, `report`, `ledger`, `verify`, `decide`, `deploy`).
//! Hard Invariant: Zero imports from `infrastructure`; delegates strictly through `crate::` facade.

use crate::domain::trust_models::{
    FindingDisposition, ReportAudience, TrustMode, VerificationLevel,
};
use crate::ui::cli_args::{OutputFormat, TrustCommand};
use crate::ui::trust_formatters::{
    format_skill_deploy_text, format_trust_ledger_text, format_trust_report_markdown,
    format_trust_scan_compact, format_trust_scan_sarif, format_trust_scan_text,
};
use std::path::PathBuf;
use std::process::ExitCode;

pub fn handle_trust_command(action: TrustCommand, state_dir: Option<PathBuf>) -> ExitCode {
    match action {
        TrustCommand::Scan { target, mode, scope, save, id, format, json, markdown } => {
            run_scan(target, &mode, scope, save, id, format, json, markdown, state_dir)
        }
        TrustCommand::Report { target, audience, mode, out, json } => {
            run_report(&target, &audience, &mode, out, json, state_dir)
        }
        TrustCommand::Ledger { target, json } => run_ledger(&target, json, state_dir),
        TrustCommand::Verify {
            target, finding, level, verifier, implementer, reproduced, evidence, regression_test, disposition, json,
        } => run_verify(
            &target, &finding, level, &verifier, implementer.as_deref(), reproduced,
            &evidence, regression_test, &disposition, json, state_dir,
        ),
        TrustCommand::Decide {
            target, id, finding, action, owner, rationale, rejected, validation, review, json,
        } => run_decide(
            &target, &id, &finding, &action, &owner, &rationale, rejected,
            &validation, &review, json, state_dir,
        ),
        TrustCommand::Deploy { target, skills, scaffold, force, json } => {
            run_deploy(&target, skills, scaffold, force, json)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    target: String,
    mode_raw: &str,
    scope: Option<String>,
    save: bool,
    id: Option<String>,
    format: OutputFormat,
    json: bool,
    markdown: bool,
    state_dir: Option<PathBuf>,
) -> ExitCode {
    let Some(mode) = TrustMode::from_str_name(mode_raw) else {
        eprintln!(
            "[meow-joy] error: invalid --mode `{mode_raw}` (expected full-audit|red-team|harden|deep-review|verify|workspace-hygiene|supply-chain|resilience|trust-report|continuous-assurance)"
        );
        return ExitCode::from(2);
    };
    let scope_files: Vec<String> = scope
        .unwrap_or_default()
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();

    let report = match crate::trust_scan(&target, mode, &scope_files, save, id.as_deref(), state_dir.clone()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            return ExitCode::from(2);
        }
    };
    let rendered = render_scan_output(&report, &target, format, json, markdown, state_dir);
    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    if report.assurance_status == "ACTION_REQUIRED" || report.assurance_status == "INCOMPLETE" {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn render_scan_output(
    report: &crate::domain::trust_models::TrustScanReport,
    target: &str,
    format: OutputFormat,
    json: bool,
    markdown: bool,
    state_dir: Option<PathBuf>,
) -> String {
    if markdown {
        let ledger = crate::trust_ledger(target, state_dir).ok().flatten();
        return format_trust_report_markdown(report, ledger.as_ref(), ReportAudience::Engineering);
    }
    match if json { OutputFormat::Json } else { format } {
        OutputFormat::Json => serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into()),
        OutputFormat::Sarif => format_trust_scan_sarif(report),
        OutputFormat::Compact => format_trust_scan_compact(report),
        _ => format_trust_scan_text(report),
    }
}

fn run_report(
    target: &str,
    audience_raw: &str,
    mode_raw: &str,
    out: Option<PathBuf>,
    json: bool,
    state_dir: Option<PathBuf>,
) -> ExitCode {
    let Some(audience) = ReportAudience::from_str_name(audience_raw) else {
        eprintln!(
            "[meow-joy] error: invalid --audience `{audience_raw}` (expected engineering|executive|public)"
        );
        return ExitCode::from(2);
    };
    let Some(mode) = TrustMode::from_str_name(mode_raw) else {
        eprintln!("[meow-joy] error: invalid --mode `{mode_raw}`");
        return ExitCode::from(2);
    };
    match crate::trust_scan(target, mode, &[], false, None, state_dir.clone()) {
        Ok(report) => {
            let ledger = crate::trust_ledger(target, state_dir).ok().flatten();
            let md = format_trust_report_markdown(&report, ledger.as_ref(), audience);
            if let Some(out_path) = out {
                if let Err(e) = crate::trust_write_report_file(&out_path, &md) {
                    eprintln!("[meow-joy] error: {e}");
                    return ExitCode::from(1);
                }
                if json {
                    let payload = serde_json::json!({
                        "written": out_path.to_string_lossy(),
                        "audience": audience,
                        "assuranceStatus": report.assurance_status,
                    });
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
                } else {
                    println!("[meow-joy] wrote trust report to {}", out_path.display());
                }
            } else if json {
                let payload = serde_json::json!({
                    "audience": audience,
                    "assuranceStatus": report.assurance_status,
                    "markdown": md,
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
            } else {
                print!("{md}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_ledger(target: &str, json: bool, state_dir: Option<PathBuf>) -> ExitCode {
    match crate::trust_ledger(target, state_dir) {
        Ok(Some(ledger)) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ledger).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print!("{}", format_trust_ledger_text(&ledger));
            }
            ExitCode::SUCCESS
        }
        Ok(None) => {
            if json {
                println!("null");
            } else {
                println!(
                    "[meow-joy] no persisted trust ledger for `{target}` (run `meow-joy trust scan {target} --save`)"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            ExitCode::from(2)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_verify(
    target: &str,
    finding: &str,
    level_raw: u8,
    verifier: &str,
    implementer: Option<&str>,
    reproduced: bool,
    evidence: &str,
    regression_test: Option<String>,
    disposition_raw: &str,
    json: bool,
    state_dir: Option<PathBuf>,
) -> ExitCode {
    let Some(level) = VerificationLevel::from_u8(level_raw) else {
        eprintln!("[meow-joy] error: invalid --level `{level_raw}` (expected 0..=5)");
        return ExitCode::from(2);
    };
    let Some(disposition) = FindingDisposition::from_str_name(disposition_raw) else {
        eprintln!(
            "[meow-joy] error: invalid --disposition `{disposition_raw}` (expected open|in-investigation|remediated|verified|accepted-risk|false-positive|contradicted)"
        );
        return ExitCode::from(2);
    };
    match crate::trust_verify(
        target,
        finding,
        level,
        verifier,
        implementer,
        reproduced,
        evidence,
        regression_test,
        disposition,
        state_dir,
    ) {
        Ok(rec) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "[meow-joy] verified {} at {} (verifier={}, separated={}, disposition={})",
                    rec.finding_id,
                    rec.verification_level.label(),
                    rec.verifier,
                    rec.independent_separation_satisfied,
                    rec.disposition.as_str()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            ExitCode::from(2)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_decide(
    target: &str,
    decision_id: &str,
    finding: &str,
    action: &str,
    owner: &str,
    rationale: &str,
    rejected: Vec<String>,
    validation: &str,
    review: &str,
    json: bool,
    state_dir: Option<PathBuf>,
) -> ExitCode {
    match crate::trust_decide(
        target,
        decision_id,
        finding,
        action,
        owner,
        rationale,
        rejected,
        validation,
        review,
        state_dir,
    ) {
        Ok(rec) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "[meow-joy] recorded EBDR {} for {} (action={}, owner={}, merkle={})",
                    rec.decision_id,
                    rec.finding_id,
                    rec.chosen_action,
                    rec.owner,
                    &rec.merkle_root[..16.min(rec.merkle_root.len())]
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_deploy(
    target: &str,
    skills: Vec<String>,
    scaffold: bool,
    force: bool,
    json: bool,
) -> ExitCode {
    let resolved = if skills.is_empty() {
        vec!["trust-integrity".to_string()]
    } else {
        skills
    };
    match crate::skills_deploy(target, &resolved, scaffold, force) {
        Ok(rep) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print!("{}", format_skill_deploy_text(&rep));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[meow-joy] error: {e}");
            ExitCode::from(2)
        }
    }
}
