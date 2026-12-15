// [LAYER: UI]
//! Presentation formatter and CLI command handler for `meow-joy doctor`:
//! single-command 5-pillar workspace readiness & security diagnostic dashboard.
//! Hard Invariant: Zero imports from `infrastructure`; delegates strictly through `crate::` facade.

use crate::domain::doctor_models::WorkspaceDoctorReport;

pub fn format_workspace_doctor_text(rep: &WorkspaceDoctorReport) -> String {
    let mut out = format!(
        "MEOW-JOY v{} — Workspace Doctor ({})\nVerdict: {} | Pillars: {} pass, {} warn, {} fail | {:.1}ms\n\n",
        rep.engine_version,
        rep.root_dir,
        rep.verdict,
        rep.pass_count,
        rep.warn_count,
        rep.fail_count,
        rep.duration_ms
    );
    for p in &rep.pillars {
        out.push_str(&format!("  [{:<4}] {:<28} — {}\n", p.status, p.name, p.summary));
    }
    if !rep.next_actions.is_empty() {
        out.push_str("\nNext Recommended Actions:\n");
        for (idx, act) in rep.next_actions.iter().enumerate() {
            out.push_str(&format!("  {}. {}\n", idx + 1, act));
        }
    }
    out.push_str(&format!("\nQualification: {}\n", rep.qualification_note));
    out
}

#[cfg(feature = "cli")]
pub fn handle_doctor_command(
    target: &str,
    strict: bool,
    json: bool,
    state_dir: Option<std::path::PathBuf>,
    cache_dir: Option<std::path::PathBuf>,
    use_cache: bool,
) -> std::process::ExitCode {
    use std::process::ExitCode;
    match crate::workspace_doctor(target, state_dir, cache_dir, use_cache) {
        Ok(rep) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print!("{}", format_workspace_doctor_text(&rep));
            }
            if rep.fail_count > 0 || (strict && rep.warn_count > 0) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!(
                "[meow-joy] error: {}",
                crate::plumbing::secret_redactor::DeterministicSecretRedactor::redact(&e)
            );
            ExitCode::from(2)
        }
    }
}
