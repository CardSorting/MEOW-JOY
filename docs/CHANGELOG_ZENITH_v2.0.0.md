<!-- [LAYER: UI] -->
<!-- [DOC-VERSION: v2.0.0] -->
# MEOW-JOY — Zenith Hardening & Low-Level Excavation Changelog (v2.0.0)

Comprehensive record of the 8-pass **Sweeper Hardening & Workspace-Wide Heap/Cycle/Determinism Excavation** campaign built atop the `v1.0.0` **TRUST & INTEGRITY — Zenith Assurance Architecture** foundation.

![Plate 1 — MEOW-JOY 5-Zone & 5-Pillar Zenith Architecture Arena](./visuals/01_zenith_architecture_arena_v2.0.0.svg)

*MEOW-JOY v2.0.0 unifies Joyzoning, TRUST & INTEGRITY auditing, zero-Git-pollution workspace hygiene, O(1) atomic hard-link backups, and vectorized `RegexSet` scanning in a single zero-unsafe `8.30 MB` native binary.*

---

## Summary of Hardening & Optimization Passes (Passes 1–8)

### Passes 1–2 — Sweeper Root-Cause Remediation, Zero-Git-Pollution Staging & Store Bounds
- **Eliminated 100k+ Untracked Git File Explosion** (`src/infrastructure/hygiene_fs.rs`, `src/infrastructure/hygiene_ops.rs`, `.gitignore`):
  - Extracted strict DAG leaf `hygiene_fs.rs` (`hygiene_ops -> hygiene_fs`, zero circular dependencies, `< 800` lines).
  - Replaced in-repo `.meow-sweep-trash-*` staging with O(1) same-volume external staging under `<state_root>/.trash/<ws_hash>-<pid>-<ms>-<seq>` so zero untracked files ever appear in `git status`; cross-device (`EXDEV`) fallback deletes in-place inside already-ignored target dirs.
  - Added crash-recovery `drain_external_trash`, bounded self-pruning state GC (`prune_hygiene_state_root`: 128-workspace cap, 14-day TTL, dead/ephemeral workspace & orphan `.tmp.*` reaping), and iterative O(depth)-RAM `remove_dir_all_confined_healing` with reusable `PathBuf` scratch buffer, depth limit `256`, `0o700`/`0o600` permission healing, and transient retry.
- **Strict Read-Only Audit Invariant & Anti-Thrash Circuit Breaker** (`src/infrastructure/hygiene_sweeper.rs`, `src/plumbing/hygiene_utils.rs`, `src/domain/hygiene_models.rs`):
  - `HygieneSweepMode::Audit` performs zero disk writes, zero directory creation, and zero lock files; policy-fingerprinted audit cache (`(PathBuf, u64)`) tracks `.meow-joy/hygiene.json`.
  - Exponential failure backoff on `removal_failures` (no longer resets `consecutive_failures = 0`); skips process probing on clean audits.
- **Subprocess, Discovery & Store Hardening** (`src/infrastructure/hygiene_ops.rs`, `hygiene_discovery.rs`, `hygiene_surgical.rs`, `state_io.rs`, `visual_archive.rs`, `suite_sweeper.rs`, `sweep_store.rs`, `pressure_store.rs`, `zenith_store.rs`, `arch_store.rs`, `fs_scanner.rs`, `workspace_index.rs`, `traversal_guard.rs`):
  - Adaptive subprocess poll backoff (`200 µs -> 10 ms`), 2s TTL `probe_disk_space` cache, single-pass `.git` probe, single batched `lsof -a -p pid1,pid2,...`, and truncation-safe fail-closed `batch_tracked_git_paths`.
  - Deferred surgical preview on non-audit sweeps (eliminating double-walk of `target/`), priority depth-0 legacy `.meow-sweep-trash-*` recovery, and `d_type` fast paths.
  - Added RAII `TempFileGuard` + `locked_write_json_no_backup`, exclusive `fs2` `.archive.lock` + RAII `StagingDirGuard` in `visual_archive`, partial-write rollback & Rayon parallel import analysis in `suite_sweeper`, and bounded caps across `pressure_store` (64), `zenith_store` (64), `arch_store` (16 auto baselines / 500 decisions), and `sweep_store` (64 snapshots / 500 decisions).

### Pass 3 — Intrusive LRU, RAII Subprocess/Write Guards & Zero-Clone Cache Saves
- **Intrusive LRU & Single-Alloc Keys** (`src/plumbing/intrusive_lru.rs`): Switched to `FxHashMap`, single-allocation `Arc<str>` keys, zero-clone slot-based `retain()`, and empty-arena capacity compaction.
- **Leak-Proof Guards & Repo-Escape Protection** (`src/infrastructure/workspace_fs.rs`, `hygiene_fs.rs`, `hygiene_ops.rs`, `src/lib.rs`): Added RAII `AtomicTempGuard` in `atomic_write_file_raw`, RAII `ChildKillGuard` preventing zombie subprocesses on timeout/panic, explicit refusal of staging inside `canon_workspace_root` when `--state-dir` points in-repo, and exported `hygiene_prune_state`.
- **Zero-Clone Disk Cache & Bounded Scanners** (`src/infrastructure/disk_cache.rs`, `docs_scanner.rs`, `trust_store.rs`, `workspace_search.rs`): Added borrowed `CacheSnapshotRef<'a>` eliminating full `HashMap<String, FileAnalysis>` cloning on `save()`, bounded walks, `.meow-sweep-trash-*` exclusion, binary-extension short-circuiting, and O(1) symbol line pre-filtering.

### Pass 4 — Single-Alloc `GLXB` v3 Framing, Spider Graph & Symlinked State-Dir Hardening
- **Zero-Copy `GLXB` v3 Binary Codec** (`src/plumbing/compression.rs`, `src/plumbing/jsonb.rs`): Implemented single-allocation `compress_winner_take_all_with_prefix`, direct length-patched `serde_json::to_writer`, and zero-copy `Cow::Borrowed` raw v3 decoding.
- **Graph & Queue Memory Hygiene** (`src/core/spider_engine.rs`, `src/plumbing/fifo_queue.rs`): Switched `spider_engine` to `FxHashMap<&str, usize>` with hoisted `seen_targets: FxHashSet<usize>`; `fifo_queue` shrinks idle `VecDeque` capacity after bursts.
- **Pre-Creation Canonical Containment** (`src/infrastructure/hygiene_fs.rs`, `hygiene_discovery.rs`): Runs `canonicalize_best_effort(&base_state)` before `create_dir_all(&trash_root)` (closing macOS `/var -> /private/var` non-existent in-repo state-dir edge cases) and added backlog-aware unthrottling (`1,024` scan budget).

### Pass 5 — CSR-Direct Articulation Points, Zero-Clone Single-Flight & Move-Only Baselines
- **CSR-Direct Graph Metrics** (`src/domain/graph_metrics.rs`): Eliminated `Vec<Vec<u32>>` adjacency copy in `find_articulation_points` (operates directly on flat CSR slices), switched Gini to integer `sort_unstable` + `i128`/`u128` arithmetic, and added OOB bounds guards.
- **Zero-Clone Single-Flight & Move-Only Arch Engine** (`src/infrastructure/sharded_cache.rs`, `src/core/arch_engine.rs`, `fs_scanner.rs`, `spider_check.rs`, `hygiene_sweeper.rs`): `SingleFlightGroup` uses `FxHashMap<Arc<str>, _>` and skips `result.clone()` when 0 followers attached; `arch_engine` moves `BuiltInventory` directly into `ArchitecturalBaseline`; `FsWorkspaceScanner::read_file` uses FD-verified bounded reads; `hygiene_sweeper` forwards `force` into `prune_hygiene_state_root`.

### Pass 6 — Zero-Alloc Path Classifiers, Direct NDJSON Streaming & Bounded Discovery
- **Zero-Alloc Path & Wildcard Engine** (`src/plumbing/path_utils.rs`): Rewrote `compute_directory_depth`, `count_parent_traversals`, `is_barrel_file_name`, `is_test_file_path`, `is_example_or_doc_path`, `is_entrypoint_script_path`, and ASCII wildcard matching with zero heap allocations; unified import/Rust module resolution onto a single scratch buffer.
- **Zero-Hop Stdio Protocol & Bounded Manifests** (`src/protocol.rs`, `src/infrastructure/project_discovery.rs`): Removed dead `PriorityFifoQueue` hop in synchronous `serve_stdio_ndjson`, streamed JSON directly via `serde_json::to_writer`, shrunk oversized line buffers (`> 64 KiB -> 4 KiB`), and bounded `package.json` (`1 MiB`) and `Makefile` (`512 KiB`) reads.

### Pass 7 — POSIX `rename()` Mtime Race Fix, Lock-Free State GC & Streaming Clone Hashing
- **POSIX `rename()` Mtime Concurrency Race Fix** (`src/plumbing/hygiene_utils.rs`, `src/infrastructure/hygiene_fs.rs`): Because POSIX `rename()` preserves the source `target/` directory's old mtime, concurrent sweeps on sibling repos could mistake freshly staged trash for an expired orphan. Added `parse_staged_trash_timestamp_ms` and `is_external_trash_entry_stale` using the embedded `staged_at_ms` timestamp (30-minute orphan window).
- **Lock-Free Cache-Bypassing State GC & `SIGPIPE` Git Fix** (`src/infrastructure/hygiene_fs.rs`, `hygiene_ops.rs`): Replaced `locked_read_json` inside `prune_hygiene_state_root` with bounded direct `probe_ledger_for_gc` (`Missing`/`Corrupt`/`Valid`), preventing 1,024× lock storms and L1 cache thrashing; handled `SIGPIPE` early-close status on truncated `git ls-files` outputs while remaining fail-closed.
- **Zero-Alloc Clone Hashing & Zero-Clone WAL Coalescing** (`src/plumbing/rot_healer.rs`, `src/infrastructure/wal_queue.rs`, `src/plumbing/polyglot_scanner.rs`): Replaced per-function 51-keyword `HashSet` + `normalized: String` in `compute_normalized_clone_hash` with compile-time `matches!` + streaming `blake3::Hasher`; added single-write WAL fast path and borrowed `FxHashMap<&Path, usize>` coalescing; added `!content.contains("@joyzoning-")` SIMD short-circuit.

### Pass 8 — Fail-Closed Truncation, O(1) Hard-Link Backups, `RegexSet` Vectorization & UTF-8 Panic Fix
- **Fail-Closed Truncated Walks & `deps/` Heap Reaping** (`src/infrastructure/hygiene_surgical.rs`, `hygiene_discovery.rs`, `hygiene_utils.rs`):
  - Fixed fail-open deletion of `incremental/` sessions when `measure_path_bounded_nanos` hits its walk budget (`if truncated { continue; }`); switched `deps/` deduplication to `FxHashMap`/`FxHashSet<u64>` (`parse_cargo_hash_u64`), `OsString` filenames + reusable `PathBuf` scratch buffer, and `d_type` + bounded profile discovery.
  - Tracked `mtime_incomplete` in `hygiene_discovery`, sampling immediate child mtimes on capped walks and failing closed on false age-based `stale_full` Rust wipes.
- **Zero-Copy L1 State Cache & O(1) Atomic Hard-Link `.bak` Rotation** (`src/infrastructure/state_io.rs`): Switched `CachedStateBlob.bytes` to `Arc<[u8]>` (zero-copy L1 hits), replaced full-file `fs::copy` backups with O(1) zero-copy atomic `hard_link` + `rename` (0 extra disk blocks, copy fallback), bounded state/backup reads at 64 MiB, and cut `read_state_unlocked` `stat` syscalls from 5 to 1–2.
- **UTF-8 Panic Fix, `RegexSet` DFA Vectorization & Zero-Dynamic-Regex Shell Guard** (`src/plumbing/secret_redactor.rs`, `security_scanner.rs`, `shell_guard.rs`):
  - Fixed live UTF-8 byte-slice panic in `security_scanner::redacted_excerpt` (`safe_utf8_prefix(&redacted, 157)`).
  - Vectorized `DeterministicSecretRedactor::redact_cow` (18-pattern `RegexSet` + zero-alloc `Cow::Borrowed`), `SafetyPolicy::scan_for_threats` (11-pattern `RegexSet` + `is_ascii()` SIMD skip), and `scan_pattern_rules` (`RegexSet` + `u64` applicability bitmask + stack `[u8; 12]` counters).
  - Replaced per-heredoc `Regex::new(&pat)` in `shell_guard.rs` with zero-alloc `collect_closing_delimiter_targets`.
- **Workspace-Wide Bounded Reads, Streaming BLAKE3 & ~1,000× Lower Diff RAM** (`src/infrastructure/workspace_fs.rs`, `fs_scanner.rs`, `disk_cache.rs`, `docs_scanner.rs`, `trust_store.rs`, `visual_archive.rs`, `src/plumbing/text_diff.rs`):
  - Added FD-verified `read_bytes_bounded` across all remaining raw file reads; switched `trust_store` Merkle root and `visual_archive` verification to streaming `blake3::Hasher` (64 KiB stack buffer) while rejecting absolute-path and symlink entries in tampered `SEAL.json` manifests.
  - Replaced full `(m+1)×(n+1)` matrix + `Vec<DiffOp>` in `text_diff::count_diff_line_stats` with O(min(m, n)) rolling two-row DP and pre-hashed `u64` (`FxHasher`) line comparisons.

---

## Verification Matrix (v2.0.0)

| Gate | Command | Result |
| :--- | :--- | :--- |
| Static Analysis | `cargo clippy --all-targets -- -D warnings` | **0 warnings, 0 errors** |
| Library-Only Build | `cargo clippy --no-default-features -- -D warnings` | **0 warnings, 0 errors** |
| Test Suites | `cargo test --quiet` (15 suites, incl. Pass 1–8 hardening) | **109 / 109 PASS** |
| Zenith Self-Audit | `./target/release/meow-joy check . --theme zenith --no-cache` | **`SOVEREIGN` (`95.3%` stability, `100.0%` rot, `0` violations)** |
| Read-Only Audit Invariant | `./target/release/meow-joy hygiene audit .` | **`0` state files/dirs created (`before=2737 after=2737`)** |
| Trust Scan & §43 Review | `./target/release/meow-joy trust scan . --fail-on high && trust zenith-review .` | **`READY_QUALIFIED` (`31.48 ms` across `158` files)** |
| Docs Sovereignty | `./target/release/meow-joy docs-check .` | **PASS (`100%` `[LAYER]` tagged, `0` broken links)** |

See [BENCHMARKS_v2.0.0.md](./BENCHMARKS_v2.0.0.md) for full release latency distributions, [SWEEPER_HARDENING_v2.0.0.md](./SWEEPER_HARDENING_v2.0.0.md) for sweeper invariants, and [VISUAL_GUIDE.md](./visuals/VISUAL_GUIDE.md) for grounded 16:9 visual plates.
