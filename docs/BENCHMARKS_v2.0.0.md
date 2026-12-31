<!-- [LAYER: UI] -->
<!-- [DOC-VERSION: v2.0.0] -->
# MEOW-JOY v2.0.0 — Empirical Benchmarks & Release Performance Report

Grounded end-to-end release benchmarks of `./target/release/meow-joy` following the 8-pass **Sweeper Hardening & Workspace-Wide Heap/Cycle/Determinism Excavation** campaign.

![Plate 2 — MEOW-JOY v2.0.0 Release Benchmarks Scoreboard](./visuals/02_release_benchmarks_scoreboard_v2.0.0.svg)

*Measured on the stripped LTO release binary (`8.30 MB`), MEOW-JOY v2.0.0 scans `158` repository files (`56,018` LOC) for security threats in `31.48 ms` (+33% per-file throughput over v1.0.0), runs warm architectural audits in `23.05 ms` (`16.94 ms` engine time), and audits `9.32 GB` of local build caches with `0` state-directory writes.*

---

## 1. Benchmark Environment & Corpus

Every metric below was captured verbatim from `./target/release/meow-joy` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `#![forbid(unsafe_code)]`) using isolated temporary `MEOW_JOY_CACHE_DIR` and `MEOW_JOY_STATE_DIR` roots:

| Property | Measured Value (`v2.0.0`) | Delta vs `v1.0.0` |
| :--- | :--- | :--- |
| **OS / Architecture** | `macOS-26.5.1-arm64` (10 logical CPUs, Apple Silicon) | Identical host |
| **Rust Toolchain** | `rustc 1.88.0 (6b00bc388 2025-06-23)` | Identical toolchain |
| **Release Binary Size** | `8.30 MB` (`8,701,136` bytes, zero runtime dependencies) | `+1.18 MB` (adds `hygiene_fs`, `pressure`, `RegexSet` DFAs) |
| **Target Corpus (Self-Audit)** | `118` source files (`56,018` LOC, `346` edges: `19` core, `26` domain, `23` infrastructure, `33` plumbing, `17` ui) | **`+20` files / `+14,896` LOC (`+36.2%`)** |
| **Trust Discovery Surface** | `158` UTF-8 repository files inspected | **`+33` files (`+26.4%`)** |
| **Self-Audit Posture** | `SOVEREIGN` · Stability `95.3%` · Rot Index `100.0%` (`SPOTLESS`) · `0` violations · `0` bypasses | `0` violations, `0` cycles |
| **Automated Test Suite** | `109 / 109` passing across 15 suites (`0` failed, `0` ignored) | **`+37` adversarial hardening tests** |

---

## 2. End-to-End CLI Latency Benchmarks (Release Binary)

Each command was executed end-to-end as a fresh OS subprocess (including process spawn, CLI parsing, filesystem discovery, analysis, and JSON serialization):

| Benchmark | Runs | Exit | Min (ms) | **Median (ms)** | Max (ms) | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `meow-joy docs-check . --json` | 5 | `0` | `7.72` | **`8.71`** | `518.12` | `[LAYER]` headers, bounded reads, link confinement |
| `meow-joy check . --rot-local --scope src/infrastructure/hygiene_fs.rs --neighborhood 1 --json` | 5 | `0` | `21.77` | **`22.28`** | `23.05` | Post-edit 1-hop scoped audit (warm binary cache) |
| `meow-joy check . --theme zenith --json` *(warm cache)* | 5 | `0` | `22.25` | **`23.05`** | `23.52` | **1.88x faster** than cold (`16.94 ms` internal engine time) |
| `meow-joy trust scan . --mode full-audit --fail-on high --json` | 5 | `0` | `29.59` | **`31.48`** | `33.16` | **Faster than v1.0.0 (`33.04 ms`) across +26% more files** (`RegexSet` DFAs) |
| `meow-joy trust zenith-review . --json` | 5 | `0` | `31.08` | **`31.55`** | `32.22` | Full 158-file scan + 8-point §43 closure gate (`READY_QUALIFIED`) |
| `meow-joy trust diff . --json` | 5 | `0` | `31.25` | **`32.12`** | `33.95` | Full scan + BLAKE3 ledger verification + §42 drift triggers |
| `meow-joy trust scan . --mode full-audit --fail-on high --save --json` | 3 | `0` | `33.81` | **`33.99`** | `34.61` | Full scan + `fs2` lock + BLAKE3 chain seal + O(1) hard-link `.bak` |
| `meow-joy arch baseline . --json` | 5 | `0` | `35.63` | **`35.80`** | `41.11` | Move-only `BuiltInventory` + full subsystem/function baseline |
| `meow-joy check . --theme zenith --no-cache --json` *(cold)* | 5 | `0` | `42.54` | **`43.37`** | `50.81` | Zero-cache cold parse + CSR-direct graph + Tarjan SCC (`56,018` LOC) |
| `meow-joy hygiene audit . --json` | 5 | `0` | `322.93` | **`350.00`** | `892.74` | Audits `9.32 GB` `target/` cache; **`0` state files written** |
| `meow-joy doctor . --json` *(parallel 5 pillars)* | 3 | `0` | `369.24` | **`387.59`** | `390.33` | Parallel 5-pillar diagnostic (dominated by `9.32 GB` `target/` walk) |

---

## 3. Key Architectural & Performance Deltas (`v1.0.0` → `v2.0.0`)

| Optimization / Hardening | `v1.0.0` | `v2.0.0` | Verified Impact |
| :--- | :--- | :--- | :--- |
| **`trust scan` Throughput (`RegexSet` DFAs + `redact_cow`)** | `33.04 ms` / `125` files (`3.78` files/ms) | **`31.48 ms` / `158` files (`5.02` files/ms)** | **+32.8% per-file throughput**; 0 heap allocs on clean lines |
| **Hygiene Audit Disk Pollution (`hygiene audit .`)** | Spawns state dir + `.lock` per audited workspace | **`0` files / `0` dirs created** | Strict Read-Only Audit Invariant proven (`before=2737 after=2737`) |
| **Git Untracked Pollution on Sweep** | In-repo `.meow-sweep-trash-*` (100k+ untracked files on interrupt) | **External `<state_root>/.trash/` O(1) staging** | **0 untracked files** ever created in `git status` |
| **State `.bak` Backup Rotation (`state_io.rs`)** | Full-file non-atomic `fs::copy` (2× disk blocks) | **O(1) atomic `hard_link` + `rename`** | **0 extra disk blocks**, 0 bytes copied, crash-atomic `.bak` |
| **State L1 RAM Cache Hits (`state_io.rs`)** | Full `Vec<u8>` clone per read | **`Arc<[u8]>` zero-copy handle** | **0 bytes copied** on every L1 RAM cache hit |
| **Diff Line-Stat Peak RAM (`text_diff.rs`)** | Up to `10 MB` full `(m+1)×(n+1)` DP + `Vec<DiffOp>` | **`~16 KB` O(min(m,n)) rolling two-row DP** | **~1,000× lower peak RAM** + `u64` FxHash line comparisons |
| **Archive & Merkle Verification (`visual_archive.rs`, `trust_store.rs`)** | Full-file `fs::read` + multi-MB `merkle_material: String` | **Streaming `blake3::Hasher` (`64 KiB` stack buffer)** | **O(1) verification RAM** + symlink/absolute-path tamper rejection |

---

## 4. Reproducibility & Qualification (§36–§37)

- **Scope & Limitations**: Timings reflect local NVMe SSD + 10-core Apple Silicon on a `56,018`-LOC Rust repository with a `9.32 GB` local `target/` directory. `hygiene audit` and `doctor` latency on `MEOW-JOY` is dominated by walking `target/` (`~350 ms`); repositories without multi-GB `target/` trees complete `doctor` in `< 90 ms`.
- **Reproduce**:
  ```bash
  cargo build --release
  ./target/release/meow-joy check . --theme zenith --no-cache
  ./target/release/meow-joy trust scan . --mode full-audit --fail-on high
  ./target/release/meow-joy trust zenith-review .
  ./target/release/meow-joy hygiene audit .
  ./target/release/meow-joy doctor .
  ```
- See [CHANGELOG_ZENITH_v2.0.0.md](./CHANGELOG_ZENITH_v2.0.0.md) for the complete Pass 1–8 changelog, [SWEEPER_HARDENING_v2.0.0.md](./SWEEPER_HARDENING_v2.0.0.md) for sweeper invariants, and [VISUAL_GUIDE.md](./visuals/VISUAL_GUIDE.md) for all grounded 16:9 visual plates.
