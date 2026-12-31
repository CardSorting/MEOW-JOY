<!-- [LAYER: UI] -->
<!-- [DOC-VERSION: v2.0.0] -->
# MEOW-JOY

**Standalone, memory-safe Rust package library and native CLI for multi-million-LOC Joyzoning architectural conformance, Repo Rot & Sediment forensics, surgical healing, and bounded Zenith convergence loops.**

Designed intentionally to live **outside** target repositories and agent harnesses:

- **Zero harness entanglement**: Fix rules or upgrade analysis once in `MEOW-JOY`, rebuild one binary/crate, and every target repo immediately benefits.
- **Zero target-repo pollution**: Persistent incremental `bincode` caches (`~/.cache/meow-joy`) and Zenith session ledgers (`~/.local/state/meow-joy`) live strictly outside target git trees by default.
- **Zero memory-safety crashes**: Enforced with `#![forbid(unsafe_code)]`, zero `mmap` (`SIGBUS`-immune on concurrent git checkouts), UTF-8 binary filtering, and per-file `catch_unwind` panic isolation.
- **True Multi-Million-LOC speed**: Parallel `ignore` (ripgrep) traversal + `rayon` multi-core execution + pure-Rust `oxc_parser`/`oxc_semantic` JS/TS AST analysis + SIMD `blake3` incremental caching + flat `u32` CSR dependency graphs + $O(N \log N)$ Gini + iterative stack-overflow-proof Tarjan SCC.

---

## Install & Build

```bash
cargo build --release
# Binary is at ./target/release/meow-joy
# Optional: install globally on PATH
cargo install --path .
```

## CLI Usage (Against Any External Repository)

```bash
# One-command onboarding: deploy skills + scaffolds, capture baselines & run 5-pillar doctor
meow-joy init /path/to/any-repo

# Unified 5-pillar workspace diagnostic (Architecture/Rot, Security/Trust, Docs, Hygiene, Agent Skills)
meow-joy doctor /path/to/any-repo

# Full architectural + Repo Rot audit with zero-rot blocking Zenith theme
meow-joy check /path/to/any-repo --rot --doctor --theme zenith

# Machine-readable JSON / SARIF / GitHub Actions / Compact output
meow-joy check /path/to/any-repo --json
meow-joy check /path/to/any-repo --format sarif
meow-joy check /path/to/any-repo --format compact

# Post-edit fast neighborhood audit (warm incremental cache: milliseconds)
meow-joy check /path/to/any-repo --rot-local --scope src/core/engine.ts --neighborhood 1

# Surgically heal missing/misaligned [LAYER: <ZONE>] headers & unused JS/TS imports (SPI-112)
meow-joy heal /path/to/any-repo --headers --rot --dry-run
meow-joy heal /path/to/any-repo --headers --rot

# Bounded self-judging Zenith convergence loop (external state dir)
meow-joy zenith start /path/to/any-repo --id z1 --max-passes 4 --min-gravity 1.0
meow-joy zenith observe z1 --tests-passed true --summary "Pruned dead imports and dead feature island"
meow-joy zenith status z1
meow-joy zenith finish z1

# Explain any SPI-xxx, SEC-xxx, TRUST, or ZENITH protocol
meow-joy explain SPI-115
meow-joy explain TRUST
meow-joy explain SEC-001

# Workspace Build-Cache Hygiene (zero-Git-pollution external .trash staging & strict read-only audit)
meow-joy hygiene audit /path/to/any-repo
meow-joy hygiene sweep /path/to/any-repo
meow-joy hygiene sweep /path/to/any-repo --force
meow-joy hygiene status /path/to/any-repo

# TRUST & INTEGRITY — Zenith Assurance security scanning, drift diff, §43 review, verification & skill deployment
meow-joy trust scan /path/to/any-repo --mode full-audit --fail-on high --save
meow-joy trust scan /path/to/any-repo --mode supply-chain --format sarif
meow-joy trust diff /path/to/any-repo --fail-on-new
meow-joy trust zenith-review /path/to/any-repo
meow-joy trust rules --category supply_chain
meow-joy trust ledger /path/to/any-repo
meow-joy trust decide /path/to/any-repo --id DEC-001 --finding TF-xxxxxxxxxxxx --action remediate --owner sec-eng --rationale "Remove shell interpolation"
meow-joy trust verify /path/to/any-repo --finding TF-xxxxxxxxxxxx --level 4 --verifier independent-rev --implementer dev-agent --reproduced --evidence "Reproduced pre-fix; regression test passes"
meow-joy trust report /path/to/any-repo --audience executive
meow-joy trust deploy /path/to/any-repo --scaffold
meow-joy skills deploy all /path/to/any-repo
```

## Rust Library Usage (`Cargo.toml`)

```toml
[dependencies]
meow-joy = { path = "../MEOW-JOY" }
```

```rust
use meow_joy::domain::models::{AuditOptions, Theme};

let report = meow_joy::audit_project(
    "/path/to/target-repo",
    &AuditOptions {
        theme: Some(Theme::Zenith),
        ..AuditOptions::default()
    },
)?;
println!("Status: {} | Rot Index: {:.1}% | {:.1}ms",
    report.summary.status, report.summary.rot_index, report.telemetry.total_ms);
```

## Release Benchmarks & Zenith Documentation (v2.0.0)

Empirical measurements for `./target/release/meow-joy` (`8.30 MB` stripped LTO binary, macOS-26.5.1-arm64, 10 CPUs, `rustc 1.88.0`, auditing MEOW-JOY's 118 source files / 56,018 LOC / 346 edges and 158 trust files):

| Workload | Median Wall Time | Highlight |
| :--- | :---: | :--- |
| `docs-check . --json` | **8.71 ms** | Bounded reads, `[LAYER]` tags & fail-closed link verification |
| `check --rot-local --neighborhood 1` | **22.28 ms** | 1-hop neighborhood rot check (**1.95x** vs cold) |
| `check --theme zenith` (warm cache) | **23.05 ms** | **1.88x** faster than cold (`43.37 ms`), `95.3%` stability, `100.0%` rot |
| `trust scan . --mode full-audit` | **31.48 ms** | 158 files (`RegexSet` DFAs: **+33% files/ms** vs v1.0.0), `33.99 ms` with `--save` |
| `hygiene audit .` | **350.00 ms** | Audits `9.32 GB` `target/` with **0 state files/dirs written** |
| `doctor .` (parallel 5-pillar) | **387.59 ms** | Parallel 5-pillar diagnostic (includes `9.32 GB` `target/` hygiene walk) |

- **Empirical Benchmark Report**: [docs/BENCHMARKS_v2.0.0.md](./docs/BENCHMARKS_v2.0.0.md)
- **Zenith Hardening & Excavation Changelog (Passes 1–8)**: [docs/CHANGELOG_ZENITH_v2.0.0.md](./docs/CHANGELOG_ZENITH_v2.0.0.md)
- **Workspace Hygiene Sweeper & State-IO Hardening**: [docs/SWEEPER_HARDENING_v2.0.0.md](./docs/SWEEPER_HARDENING_v2.0.0.md)
- **Grounded 16:9 Visual Plates & Guide**: [docs/visuals/VISUAL_GUIDE.md](./docs/visuals/VISUAL_GUIDE.md)

## Self-Joyzoned 5-Zone Architecture

Every source file in `MEOW-JOY` obeys Joyzoning's 5 canonical zones (`src/plumbing`, `src/domain`, `src/infrastructure`, `src/core`, `src/ui`) with `#![forbid(unsafe_code)]`, formal Domain traits (`IWorkspaceScanner`, `IAnalysisCache`, `IZenithStore`), and Tier-1 file size caps (`<= 800` lines).
