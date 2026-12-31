<!-- [LAYER: UI] -->
<!-- [DOC-VERSION: v2.0.0] -->
# MEOW-JOY — Workspace Hygiene Sweeper & State-IO Hardening Architecture (v2.0.0)

Technical reference for the 8-pass remediation of the `meow-joy` workspace hygiene sweeper, eliminating infinite/runaway disk file spawns, 100,000+ untracked Git files, concurrency races, and fail-open truncation hazards.

![Plate 3 — Workspace Hygiene Sweeper Hardening Before vs After](./visuals/03_sweeper_hardening_before_after_v2.0.0.svg)

*Moving sweep staging outside target repositories into `<state_root>/.trash/` with embedded timestamps, fail-closed truncation guards, and bounded 128-workspace GC eliminates Git pollution and runaway state-directory accumulation.*

---

## 1. Root Cause of the 100k+ Untracked File Explosion

The original sweeper exhibited four compounding failure modes:
1. **In-Repo Trash Staging**: Renaming `target/` or `node_modules/` to `.meow-sweep-trash-<pid>-<ms>` *inside* the Git working tree instantly turned an ignored build directory into an **unignored** directory with 100,000+ untracked files whenever removal was interrupted, locked, or hit read-only files.
2. **Audit-Side State Spawning**: Running read-only `hygiene audit` created state directories and `.lock` files under `~/.local/state/meow-joy/hygiene/` for every transient or temp workspace, accumulating thousands of orphaned directories over time.
3. **Failure-Streak Reset & Thrashing**: Partial `removal_failures` reset `consecutive_failures = 0`, causing scheduled sweeps to immediately retry unremovable directories in a tight loop.
4. **Silent Fail-Open Truncation & POSIX `rename()` Mtime Race**: Exhausting bounded walk budgets ignored `truncated == true` on `incremental/` and `target/` mtimes, and `rename()` preserved old source mtimes on staged trash so sibling sweeps could race actively draining trash.

---

## 2. Hard Invariants Enforced in v2.0.0

| Invariant | Module(s) | Guarantee |
| :--- | :--- | :--- |
| **Zero-Git-Pollution Staging** | `src/infrastructure/hygiene_fs.rs` | Primary path atomically renames target directories out of the repo into `<state_root>/.trash/<ws_hash>-<pid>-<staged_at_ms>-<seq>` (verifying `canonicalize_best_effort(&base_state)` is strictly outside `canon_workspace_root` *before* `create_dir_all`). Cross-device (`EXDEV`) fallback deletes in-place inside the already-ignored directory — **never** creates `.meow-sweep-trash-*` in-repo. |
| **Strict Read-Only Audit** | `src/infrastructure/hygiene_sweeper.rs` | `HygieneSweepMode::Audit` creates `0` files, `0` directories, and `0` locks on disk; caches results by `(canon_root, policy_fingerprint())` with 5s TTL + mtime stamp checks. |
| **Embedded Staging Timestamp** | `src/plumbing/hygiene_utils.rs`, `hygiene_fs.rs` | `is_external_trash_entry_stale` parses `staged_at_ms` from the directory name (30-minute orphan window), making concurrent drains immune to POSIX `rename()` preserving days-old source mtimes. |
| **Bounded Self-Pruning State GC** | `src/infrastructure/hygiene_fs.rs` | `prune_hygiene_state_root` enforces a 128-workspace cap, 14-day TTL, dead/ephemeral workspace reaping, orphan `.tmp.*` cleanup, and lock-free RAM-cache-bypassing `probe_ledger_for_gc` (healing corrupt ledgers without L1 cache eviction or lock storms). |
| **Iterative O(depth)-RAM Healing Deletion** | `src/infrastructure/hygiene_fs.rs` | `remove_dir_all_confined_healing` uses an explicit post-order stack + single reusable `PathBuf` scratch buffer (0 heap allocs per regular file), depth guard `256`, `0o700`/`0o600` permission healing, and transient retry. |
| **Fail-Closed Truncation & Git Tracking** | `hygiene_surgical.rs`, `hygiene_discovery.rs`, `hygiene_ops.rs` | Truncated `measure_path_bounded_nanos` skips deleting `incremental/` sessions; truncated `target/` walks disable false age-based `stale_full` wipes; `batch_tracked_git_paths` handles `SIGPIPE` early-close and fails closed on truncated output. |
| **Anti-Thrash Backoff & Zombie Guard** | `hygiene_sweeper.rs`, `hygiene_ops.rs` | `removal_failures > 0` increments `consecutive_failures` and applies capped exponential backoff (`15m -> 24h`); `ChildKillGuard` kills/reaps subprocesses on timeout or panic. |
| **Zero-Copy L1 & O(1) Hard-Link `.bak`** | `src/infrastructure/state_io.rs` | `CachedStateBlob` holds `Arc<[u8]>` (0-copy L1 hits); `rotate_backup_atomic` uses O(1) `hard_link` + atomic `rename` (0 extra disk blocks); all state reads are FD-verified and capped at `64 MiB`. |

---

## 3. Module DAG & Verification

`hygiene_fs.rs` is a strict leaf in the infrastructure DAG (`hygiene_sweeper -> hygiene_ops -> hygiene_fs`, `hygiene_discovery -> hygiene_ops`, `hygiene_surgical -> hygiene_ops`), maintaining `0` circular dependencies (`SPI-201`) and `< 800` lines per module (`SPI-203`).

Every invariant above is verified by 24 dedicated adversarial integration tests across [hygiene_sweeper_hardening_tests.rs](../tests/hygiene_sweeper_hardening_tests.rs) (17 tests) and [pass8_hardening_tests.rs](../tests/pass8_hardening_tests.rs) (7 tests).
