// [LAYER: CORE]
//! TRUST & INTEGRITY — Zenith Assurance Engine (`TrustEngine`).
//! Orchestrates universal system discovery, evidence-first security scanning,
//! persistent ledger reconciliation (no duplicate work), Evidence-Based Decision Records,
//! and Separation-of-Duties verification gates.
//! Hard Invariant: Zero direct I/O; zero `infrastructure` or `ui` imports.

use crate::domain::interfaces::{ITrustScanner, ITrustStore};
use crate::domain::trust_models::{
    EvidenceDecisionRecord, FindingDisposition, TrustLedger, TrustMode, TrustScanReport,
    VerificationLevel, VerificationRecord,
};
use crate::domain::trust_rules::{
    apply_decision_record, apply_verification_record, build_trust_scan_report, merge_into_ledger,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct TrustEngine<'a, S: ITrustScanner, T: ITrustStore> {
    scanner: &'a S,
    store: &'a T,
}

impl<'a, S: ITrustScanner, T: ITrustStore> TrustEngine<'a, S, T> {
    pub fn new(scanner: &'a S, store: &'a T) -> Self {
        Self { scanner, store }
    }

    pub fn scan(
        &self,
        root_dir: &str,
        mode: TrustMode,
        scope_filter: &[String],
        save_ledger: bool,
        custom_engagement_id: Option<&str>,
    ) -> Result<TrustScanReport, String> {
        let started = Instant::now();
        let snapshot = self.scanner.scan_trust_workspace(root_dir)?;
        let existing_ledger = self.store.load_ledger(&snapshot.root_dir)?;
        let engagement_id = match custom_engagement_id {
            Some(id) if !id.trim().is_empty() => validate_engagement_id(id)?,
            _ => format!(
                "eng-{}-{}",
                snapshot.scanned_at_ms,
                &snapshot.merkle_root[..8.min(snapshot.merkle_root.len())]
            ),
        };
        let duration_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let report = build_trust_scan_report(
            &snapshot,
            mode,
            engagement_id,
            scope_filter,
            existing_ledger.as_ref(),
            env!("CARGO_PKG_VERSION"),
            duration_ms,
            save_ledger,
        );
        if save_ledger {
            let merged = merge_into_ledger(existing_ledger, &report);
            self.store.save_ledger(&snapshot.root_dir, &merged)?;
        }
        Ok(report)
    }

    pub fn load_ledger(&self, root_dir: &str) -> Result<Option<TrustLedger>, String> {
        self.store.load_ledger(root_dir)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_finding(
        &self,
        root_dir: &str,
        finding_id: &str,
        level: VerificationLevel,
        verifier: &str,
        implementer: Option<&str>,
        reproduced_before_fix: bool,
        evidence_summary: &str,
        regression_test_ref: Option<String>,
        disposition: FindingDisposition,
    ) -> Result<VerificationRecord, String> {
        let mut ledger = self.store.load_ledger(root_dir)?.ok_or_else(|| {
            format!("No persisted trust ledger for `{root_dir}`; run `meow-joy trust scan {root_dir} --save` first.")
        })?;
        let now_ms = current_epoch_ms();
        let rec = apply_verification_record(
            &mut ledger,
            finding_id,
            level,
            verifier,
            implementer,
            reproduced_before_fix,
            evidence_summary,
            regression_test_ref,
            disposition,
            now_ms,
        )?;
        self.store.save_ledger(root_dir, &ledger)?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_decision(
        &self,
        root_dir: &str,
        decision_id: &str,
        finding_id: &str,
        chosen_action: &str,
        owner: &str,
        rationale: &str,
        rejected_alternatives: Vec<String>,
        validation_requirements: &str,
        review_conditions: &str,
    ) -> Result<EvidenceDecisionRecord, String> {
        let clean_id = validate_engagement_id(decision_id)?;
        let mut ledger = self.store.load_ledger(root_dir)?.ok_or_else(|| {
            format!("No persisted trust ledger for `{root_dir}`; run `meow-joy trust scan {root_dir} --save` first.")
        })?;
        let now_ms = current_epoch_ms();
        let rec = apply_decision_record(
            &mut ledger,
            &clean_id,
            finding_id,
            chosen_action,
            owner,
            rationale,
            rejected_alternatives,
            validation_requirements,
            review_conditions,
            now_ms,
        )?;
        self.store.save_ledger(root_dir, &ledger)?;
        Ok(rec)
    }
}

fn validate_engagement_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Invalid identifier `{id}` (allowed: ASCII alphanumeric, `-`, `_`)"
        ));
    }
    Ok(trimmed.to_string())
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
