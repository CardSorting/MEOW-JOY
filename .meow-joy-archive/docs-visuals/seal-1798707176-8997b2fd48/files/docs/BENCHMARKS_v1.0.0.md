<!-- [LAYER: UI] -->
<!-- [DOC-VERSION: v1.0.0] -->
# MEOW-JOY v0.1.0 — Empirical Benchmarks & Release Performance Report

Grounded end-to-end release benchmarks of `./target/release/meow-joy` following the 5-pass **TRUST & INTEGRITY — Zenith Assurance Architecture** implementation and CLI-wide hardening campaign.

![Plate 1 — MEOW-JOY Zenith Release Benchmarks Scoreboard](./visuals/02_release_benchmarks_scoreboard_v1.0.0.svg)

*Measured on the stripped LTO release binary (`7.12 MB`), MEOW-JOY completes full-repo security audits in `33.0 ms`, warm architectural checks in `20.0 ms`, and parallel 5-pillar diagnostics in `346.9 ms` across 41,122 lines of Rust.*

---

## 1. Benchmark Environment & Corpus

Every metric below was captured verbatim from `./target/release/meow-joy` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `#![forbid(unsafe_code)]`) with isolated temporary `--cache-dir` and `--state-dir` roots:

| Property | Measured Value |
| :--- | :--- |
| **OS / Architecture** | `macOS-26.5.1-arm64` (10 logical CPUs, Apple Silicon) |
| **Rust Toolchain** | `rustc 1.88.0 (6b00bc388 2025-06-23)` |
| **Release Binary Size** | `7.12 MB` (`7,467,824` bytes, zero runtime dependencies) |
| **Target Corpus (Self-Audit)** | `98` source files (`41,122` LOC, `278` internal edges across 5 zones: `14` core, `23` domain, `19` infrastructure, `28` plumbing, `14` ui) |
| **Trust Discovery Surface** | `125` UTF-8 repository files inspected (source, manifests, lockfiles, CI workflows, `.agents/skills/**`, tests, docs) |
| **Self-Audit Posture** | `SOVEREIGN` · Stability `96.02%` (up from `95.7%` baseline) · Rot Index `100.0%` (`SPOTLESS`) · `0` violations · `0` bypasses |
| **Automated Test Suite** | `72 / 72` passing (`0` failed, `0` ignored) · `cargo clippy --all-targets -- -D warnings` clean · `--no-default-features` clean |

---

## 2. End-to-End CLI Latency Benchmarks (Release Binary)

Each command was executed end-to-end as a fresh OS subprocess (including process spawn, CLI parsing, filesystem discovery, analysis, and JSON serialization):

| Benchmark | Runs | Exit | Min (ms) | **Median (ms)** | Max (ms) | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `meow-joy docs-check . --json` | 5 | `0` | `6.21` | **`6.79`** | `7.80` | `[LAYER]` headers, link confinement, visual readiness |
| `meow-joy check . --rot-local --scope src/core/trust_engine.rs --neighborhood 1 --json` | 5 | `0` | `18.59` | **`19.27`** | `19.73` | Post-edit 1-hop scoped audit (warm binary cache) |
| `meow-joy check . --theme zenith --json` *(warm cache)* | 5 | `0` | `18.77` | **`19.98`** | `20.82` | **1.90x faster** than cold uncached check |
| `meow-joy trust zenith-review . --json` | 5 | `0` | `31.58` | **`32.96`** | `34.00` | Full 125-file scan + 8-point §43 closure gate (`READY_QUALIFIED`) |
| `meow-joy trust scan . --mode full-audit --fail-on high --json` | 5 | `0` | `31.76` | **`33.04`** | `33.89` | Discovery + secrets/PEM/CI/manifest/symlink/agentic + threat model |
| `meow-joy trust diff . --json` | 5 | `0` | `32.35` | **`33.07`** | `34.78` | Full scan + BLAKE3 ledger verification + §42 drift triggers |
| `meow-joy arch baseline . --json` | 5 | `0` | `32.18` | **`33.23`** | `34.88` | Full workspace/subsystem/class/function architectural baseline |
| `meow-joy trust scan . --mode full-audit --fail-on high --save --json` | 3 | `0` | `33.09` | **`33.32`** | `35.99` | Full scan + `fs2` exclusive lock + BLAKE3 chain seal (**+0.28 ms** overhead) |
| `meow-joy check . --theme zenith --no-cache --json` *(cold)* | 5 | `0` | `36.64` | **`38.02`** | `39.03` | Zero-cache cold parse + CSR graph + Gini + Tarjan SCC (`41,122` LOC) |
| `meow-joy init <external-repo> --force --json` | 3 | `0` | `205.39` | **`214.64`** | `221.36` | Deploys all 3 skills + scaffolds + Day-0 arch & trust baselines + 5-pillar doctor |
| `meow-joy doctor . --json` *(parallel 5 pillars)* | 5 | `0` | `338.39` | **`346.88`** | `354.90` | **1.61x faster** than pre-parallel `560.0 ms` (includes `5.8 GB` `target/` hygiene walk) |

---

## 3. Key Performance & Engineering Deltas

| Optimization / Hardening | Before | After | Measured Gain / Guarantee |
| :--- | :--- | :--- | :--- |
| **`check --theme zenith` (Cold → Warm Cache)** | `38.02 ms` | `19.98 ms` | **1.90x speedup** via SIMD BLAKE3 + `bincode` cache |
| **`doctor` 5-Pillar Diagnostic (Sequential → Scoped Threads)** | `560.00 ms` | `346.88 ms` | **1.61x speedup** using zero-dep `std::thread::scope` |
| **Tamper-Evident Ledger Seal Overhead (`scan` vs `scan --save`)** | `33.04 ms` | `33.32 ms` | **`+0.28 ms`** (`0.8%`) for `fs2` locking + BLAKE3 audit chain |
| **Self-Audit Architectural Stability** | `95.70%` | `96.02%` | **`+0.32%`** stability while adding 14 new files & 11 new CLI commands |
| **External Store Persistence Boilerplate** | 4 bespoke implementations | 1 shared `state_io.rs` | **`-185` LOC** duplicated I/O; 0 lost updates across 8-thread contention tests |

---

## 4. Reproducibility & Qualification (§36–§37)

- **Scope & Limitations**: Timings reflect local NVMe SSD + 10-core arm64 hardware on a ~41K-LOC Rust repository. `meow-joy doctor` latency on `MEOW-JOY` is dominated by walking the `~5.8 GB` local `target/` build directory in the `Workspace Build Hygiene` pillar; clean repositories without multi-GB `target/` directories finish `init` + `doctor` in `~215 ms`.
- **Reproduce**:
  ```bash
  cargo build --release
  ./target/release/meow-joy check . --theme zenith --no-cache
  ./target/release/meow-joy trust scan . --mode full-audit --fail-on high
  ./target/release/meow-joy trust zenith-review .
  ./target/release/meow-joy doctor .
  ```
- See [CHANGELOG_ZENITH_v1.0.0.md](./CHANGELOG_ZENITH_v1.0.0.md) for the complete Pass 1–5 architectural and security changelog, and [VISUAL_GUIDE.md](./visuals/VISUAL_GUIDE.md) for all grounded 16:9 visual plates.
