// [LAYER: PLUMBING]
//! Compile-time bundled canonical `MEOW-JOY` agent skills (`visual-docs`, `dogfood-qa`).
//! Served over the versioned `meow-joy/v1` protocol (`skills.list`, `skills.get`) and CLI
//! (`meow-joy skills`) so external harnesses like `HEAV3NS-MICRO` can consume skills natively
//! with ZERO duplicated Markdown files and ZERO filesystem coupling.
//! Hard Invariant: 0% I/O, zero unsafe, single source of truth via `include_str!`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillSummary {
    pub name: String,
    pub version: String,
    pub summary: String,
    pub triggers: Vec<String>,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillDocument {
    pub name: String,
    pub version: String,
    pub summary: String,
    pub content: String,
    pub references: Vec<SkillReferenceDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillReferenceDoc {
    pub name: String,
    pub content: String,
}

const VISUAL_DOCS_SKILL: &str =
    include_str!("../../.agents/skills/visual-docs/SKILL.md");
const VISUAL_DOCS_PEDAGOGY_REF: &str =
    include_str!("../../.agents/skills/visual-docs/references/pedagogy-and-design-system.md");
const VISUAL_DOCS_FALLBACK_REF: &str =
    include_str!("../../.agents/skills/visual-docs/references/fallback-ladder-and-schemas.md");
const DOGFOOD_QA_SKILL: &str =
    include_str!("../../.agents/skills/dogfood-qa/SKILL.md");

/// Lists all canonical skills bundled inside this `MEOW-JOY` binary/crate.
pub fn list_bundled_skills() -> Vec<SkillSummary> {
    vec![
        SkillSummary {
            name: "visual-docs".to_string(),
            version: "v1.0.0".to_string(),
            summary: "Show, Less Tell visual documentation trigger, 4-tier fallback ladder (AI image -> deterministic 16:9 SVG -> Generative UI -> Mermaid), SemVer doc/visual versioning, and non-destructive archive-and-seal sweeper.".to_string(),
            triggers: vec![
                "docs.check passed with visualReadiness.visualTriggerReady".to_string(),
                "docs.check reports archiveSweepRecommended".to_string(),
                "completed README, ADR, benchmark report, or architecture guide".to_string(),
            ],
            references: vec![
                "pedagogy-and-design-system.md".to_string(),
                "fallback-ladder-and-schemas.md".to_string(),
            ],
        },
        SkillSummary {
            name: "dogfood-qa".to_string(),
            version: "v1.0.0".to_string(),
            summary: "Evidence-driven product dogfooding, risk-based layered validation (Layers 1-5), cross-workspace test suite sweeping, and non-destructive doc/visual archive sealing.".to_string(),
            triggers: vec![
                "auditing product reliability or reproducing defects".to_string(),
                "validating changes by blast radius".to_string(),
                "sweeping redundant or flaky tests".to_string(),
            ],
            references: vec![],
        },
    ]
}

/// Retrieves a bundled canonical skill by name (case-insensitive, supports hyphen or underscore).
pub fn get_bundled_skill(name: &str, include_references: bool) -> Option<SkillDocument> {
    let norm = name.trim().to_ascii_lowercase().replace('_', "-");
    match norm.as_str() {
        "visual-docs" | "visual" => Some(SkillDocument {
            name: "visual-docs".to_string(),
            version: "v1.0.0".to_string(),
            summary: "Show, Less Tell visual documentation, 4-tier fallback ladder, versioning, and sealed archive sweeper.".to_string(),
            content: VISUAL_DOCS_SKILL.to_string(),
            references: if include_references {
                vec![
                    SkillReferenceDoc {
                        name: "pedagogy-and-design-system.md".to_string(),
                        content: VISUAL_DOCS_PEDAGOGY_REF.to_string(),
                    },
                    SkillReferenceDoc {
                        name: "fallback-ladder-and-schemas.md".to_string(),
                        content: VISUAL_DOCS_FALLBACK_REF.to_string(),
                    },
                ]
            } else {
                Vec::new()
            },
        }),
        "dogfood-qa" | "dogfood" | "qa" => Some(SkillDocument {
            name: "dogfood-qa".to_string(),
            version: "v1.0.0".to_string(),
            summary: "Principal QA, evidence-driven product dogfooding, and risk-based regression economics.".to_string(),
            content: DOGFOOD_QA_SKILL.to_string(),
            references: Vec::new(),
        }),
        _ => None,
    }
}
