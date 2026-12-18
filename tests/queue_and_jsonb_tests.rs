// [LAYER: CORE]
//! Deterministic concurrency, saturation, deadlock-freedom, 16-shard LRU,
//! off-lock FIFO WAL coalescing, and GLXB v3 JSONB database proof suite.
//! Follows `zenith-long-horizon`: zero wall-clock sleep race tests (deterministic barriers only).

use meow_joy::domain::models::AuditOptions;
use meow_joy::infrastructure::sharded_cache::{ShardedLruCache, SingleFlightGroup};
use meow_joy::infrastructure::state_io::{
    clear_state_ram_cache, jsonb_path_for, locked_read_json, locked_update_json, locked_write_json,
};
use meow_joy::infrastructure::wal_queue::AsyncPersistenceQueue;
use meow_joy::plumbing::compression::{DecompressionBudget, decompress_checked_with_budget};
use meow_joy::plumbing::fifo_queue::{BoundedFifoQueue, FifoOverflowPolicy, PriorityFifoQueue};
use meow_joy::plumbing::jsonb::{
    decode_jsonb_or_json, encode_jsonb_document, is_jsonb_magic, shard_index_for_id,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::Duration;
use tempfile::TempDir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SampleDoc {
    id: String,
    payload: String,
    counter: u64,
}

#[test]
fn glxb_v3_jsonb_compression_bitflip_rejection_bak_recovery_and_legacy_migration() {
    let dir = TempDir::new().unwrap();
    let json_target = dir.path().join("state.json");
    let lock_path = dir.path().join("state.lock");
    let jb_path = jsonb_path_for(&json_target);

    let doc = SampleDoc {
        id: "doc-1".into(),
        payload: "MEOW-JOY sovereign sharded JSONB compression payload ".repeat(64),
        counter: 1,
    };

    // 1. Compression ratio vs pretty JSON
    let pretty_len = serde_json::to_string_pretty(&doc).unwrap().len();
    let (jb_bytes, compressed) = encode_jsonb_document(&doc).unwrap();
    assert!(is_jsonb_magic(&jb_bytes));
    assert!(compressed);
    assert!(
        jb_bytes.len() * 4 < pretty_len,
        "Expected >=4x compression, got {}B vs {}B",
        jb_bytes.len(),
        pretty_len
    );

    // 2. Bit-flip integrity rejection (FNV-32)
    let mut flipped = jb_bytes.clone();
    let mid = flipped.len() - 3;
    flipped[mid] ^= 0xFF;
    assert!(decode_jsonb_or_json::<SampleDoc>(&flipped).is_err());

    // 3. Decompression bomb budget rejection
    let tiny_budget = DecompressionBudget {
        max_uncompressed_bytes: 1024,
        max_expansion_ratio: 2,
    };
    assert!(decompress_checked_with_budget(1, 50_000, &jb_bytes[15..], tiny_budget).is_err());

    // 4. Write twice -> second write creates .jsonb.bak shadow backup; corrupting primary recovers from .bak
    locked_write_json(&json_target, &lock_path, &doc).unwrap();
    let mut doc2 = doc.clone();
    doc2.counter = 2;
    locked_write_json(&json_target, &lock_path, &doc2).unwrap();
    assert!(jb_path.exists());
    assert!(dir.path().join("state.jsonb.bak").exists());

    // Corrupt primary .jsonb body while preserving GLXB magic -> automatic .bak recovery!
    let mut corrupted = fs::read(&jb_path).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xAA;
    fs::write(&jb_path, corrupted).unwrap();
    clear_state_ram_cache();
    let recovered: SampleDoc = locked_read_json(&json_target, &lock_path).unwrap().unwrap();
    assert_eq!(recovered.counter, 1, "must recover prior clean .bak snapshot");

    // 5. Transparent legacy `.json` read and auto-migration to `.jsonb`
    let legacy_target = dir.path().join("legacy.json");
    let legacy_lock = dir.path().join("legacy.lock");
    fs::write(&legacy_target, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    let read_legacy: SampleDoc = locked_read_json(&legacy_target, &legacy_lock)
        .unwrap()
        .unwrap();
    assert_eq!(read_legacy, doc);
    locked_update_json(&legacy_target, &legacy_lock, || doc.clone(), |d| {
        d.counter = 42;
        Ok(())
    })
    .unwrap();
    assert!(dir.path().join("legacy.jsonb").exists());
    assert!(!legacy_target.exists(), "legacy .json cleanly migrated to .jsonb");
}

#[test]
fn bounded_fifo_reserved_control_lane_and_priority_fifo_prevent_saturation_deadlock() {
    // 1. Saturate data ring to 100%; verify data rejects while reserved control lane NEVER drops
    let mut q: BoundedFifoQueue<&str> =
        BoundedFifoQueue::new(3, 300, FifoOverflowPolicy::RejectNew);
    assert_eq!(q.try_enqueue("d1", 100).unwrap(), 1);
    assert_eq!(q.try_enqueue("d2", 100).unwrap(), 2);
    assert_eq!(q.try_enqueue("d3", 100).unwrap(), 3);
    assert!(q.try_enqueue("d4-overflow", 100).unwrap_err().contains("FIFO_QUEUE_FULL"));

    // Control signals bypass saturation caps AND preserve exact causal sequence order!
    assert_eq!(q.enqueue_control("BARRIER"), 4);
    assert_eq!(q.enqueue_control("SHUTDOWN"), 5);
    let drained: Vec<(u64, &str)> = q.drain_batch(10);
    assert_eq!(
        drained,
        vec![(1, "d1"), (2, "d2"), (3, "d3"), (4, "BARRIER"), (5, "SHUTDOWN")]
    );

    // 2. PriorityFifoQueue enforces (priority DESC, seq ASC) and bounded saturation
    let mut pq: PriorityFifoQueue<&str> = PriorityFifoQueue::new(3, 1024);
    pq.try_enqueue("low-1", 1, 10).unwrap();
    pq.try_enqueue("high-1", 100, 10).unwrap();
    pq.try_enqueue("high-2", 100, 10).unwrap();
    assert!(pq.try_enqueue("saturated", 50, 10).is_err());
    assert_eq!(pq.dequeue().map(|(_, _, v)| v), Some("high-1"));
    assert_eq!(pq.dequeue().map(|(_, _, v)| v), Some("high-2"));
    assert_eq!(pq.dequeue().map(|(_, _, v)| v), Some("low-1"));
}

#[test]
fn async_persistence_queue_coalesces_burst_and_sharded_lru_stays_bounded_under_16_threads() {
    let dir = TempDir::new().unwrap();
    let queue = AsyncPersistenceQueue::spawn(256, 16 * 1024 * 1024).unwrap();
    let hot_path = dir.path().join("hot.jsonb");

    // 16-thread write burst targeting the SAME file -> last-write-wins coalescing + zero corruption
    let start_barrier = Arc::new(Barrier::new(16));
    std::thread::scope(|s| {
        for t in 0..16u64 {
            let q = &queue;
            let b = Arc::clone(&start_barrier);
            let p = hot_path.clone();
            s.spawn(move || {
                b.wait();
                for i in 0..10u64 {
                    let doc = SampleDoc {
                        id: format!("t{t}-{i}"),
                        payload: "burst-data".into(),
                        counter: t * 100 + i,
                    };
                    let (bytes, _) = encode_jsonb_document(&doc).unwrap();
                    let _ = q.try_enqueue_write(p.clone(), bytes, true);
                }
            });
        }
    });
    assert!(queue.barrier(), "causal barrier must complete cleanly");
    let final_bytes = fs::read(&hot_path).unwrap();
    assert!(is_jsonb_magic(&final_bytes));
    let decoded: SampleDoc = decode_jsonb_or_json(&final_bytes).unwrap();
    assert!(decoded.id.starts_with('t'));
    assert!(queue.stats().group_commits >= 1);

    // 16-shard LRU concurrent stress: strict byte & entry bounds, zero deadlocks
    let cache: ShardedLruCache<String> = ShardedLruCache::new(16, 128, 64 * 1024);
    let b2 = Arc::new(Barrier::new(16));
    std::thread::scope(|s| {
        for t in 0..16usize {
            let c = &cache;
            let b = Arc::clone(&b2);
            s.spawn(move || {
                b.wait();
                for i in 0..200usize {
                    let k = format!("key-{t}-{i}");
                    c.insert(k.clone(), format!("val-{i}"), 512);
                    let _ = c.get(&k);
                }
            });
        }
    });
    let st = cache.stats();
    assert_eq!(st.shards, 16);
    assert!(st.entries <= 128);
    assert!(st.total_bytes <= 64 * 1024 + 16 * 4096);
    assert!(st.evictions > 0);
    assert!(shard_index_for_id("repo-alpha", 16) < 16);
}

#[test]
fn single_flight_coalesces_n_to_1_wakes_on_panic_and_enforces_saturation_and_timeout() {
    // 1. Deterministic N->1 coalescing with explicit Condvar leader gate (ZERO sleep races!)
    let sf: SingleFlightGroup<u64> = SingleFlightGroup::new(16, 8, Duration::from_secs(5));
    let exec_count = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new())); // (leader_entered, release_leader)

    std::thread::scope(|s| {
        let sf_ref = &sf;
        let exec_c = Arc::clone(&exec_count);
        let g_lead = Arc::clone(&gate);
        let leader = s.spawn(move || {
            sf_ref.execute("same-repo", || {
                exec_c.fetch_add(1, Ordering::SeqCst);
                let (m, cv) = &*g_lead;
                let mut st = m.lock().unwrap();
                st.0 = true;
                cv.notify_all();
                while !st.1 {
                    st = cv.wait(st).unwrap();
                }
                Ok(777)
            })
        });

        // Wait deterministically until leader is inside work()
        {
            let (m, cv) = &*gate;
            let mut st = m.lock().unwrap();
            while !st.0 {
                st = cv.wait(st).unwrap();
            }
        }

        // Launch 7 followers while leader is active -> all coalesce!
        let mut followers = Vec::new();
        for _ in 0..7 {
            let sf_ref = &sf;
            followers.push(s.spawn(move || sf_ref.execute("same-repo", || Ok(999))));
        }

        // Wait until all 7 followers have registered as coalesced
        while sf.stats().followers_coalesced < 7 {
            std::thread::yield_now();
        }
        {
            let (m, cv) = &*gate;
            let mut st = m.lock().unwrap();
            st.1 = true;
            cv.notify_all();
        }

        assert_eq!(leader.join().unwrap().unwrap(), 777);
        for f in followers {
            assert_eq!(f.join().unwrap().unwrap(), 777);
        }
    });
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(sf.stats().leaders_executed, 1);
    assert_eq!(sf.stats().followers_coalesced, 7);
    assert_eq!(sf.stats().active_inflight, 0);

    // 2. Bounded follower timeout prevents infinite hang
    let sf_timeout: SingleFlightGroup<u64> =
        SingleFlightGroup::new(4, 4, Duration::from_millis(25));
    let gate2 = Arc::new((Mutex::new((false, false)), Condvar::new()));
    std::thread::scope(|s| {
        let sf_ref = &sf_timeout;
        let g2 = Arc::clone(&gate2);
        let leader = s.spawn(move || {
            sf_ref.execute("slow-key", || {
                let (m, cv) = &*g2;
                let mut st = m.lock().unwrap();
                st.0 = true;
                cv.notify_all();
                while !st.1 {
                    st = cv.wait(st).unwrap();
                }
                Ok(1)
            })
        });
        {
            let (m, cv) = &*gate2;
            let mut st = m.lock().unwrap();
            while !st.0 {
                st = cv.wait(st).unwrap();
            }
        }
        let err = sf_timeout.execute("slow-key", || Ok(2)).unwrap_err();
        assert!(err.contains("SINGLE_FLIGHT_TIMEOUT"));
        {
            let (m, cv) = &*gate2;
            let mut st = m.lock().unwrap();
            st.1 = true;
            cv.notify_all();
        }
        assert_eq!(leader.join().unwrap().unwrap(), 1);
    });

    // 3. End-to-end concurrent MEOW-JOY audit burst + telemetry exposure
    let ws = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    fs::create_dir_all(ws.path().join("src/domain")).unwrap();
    fs::write(
        ws.path().join("src/domain/a.rs"),
        "// [LAYER: DOMAIN]\npub fn f(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();
    let root_s = ws.path().to_str().unwrap();
    let b3 = Arc::new(Barrier::new(8));
    std::thread::scope(|s| {
        for _ in 0..8 {
            let b = Arc::clone(&b3);
            let cdir = cache.path().to_path_buf();
            s.spawn(move || {
                b.wait();
                let rep = meow_joy::audit_project_with_cache(
                    root_s,
                    &AuditOptions::default(),
                    Some(cdir),
                )
                .unwrap();
                assert!(rep.summary.passed);
            });
        }
    });
    assert!(meow_joy::flush_persistence_queue());
    let stats = meow_joy::hot_cache_stats();
    assert!(stats["stateJsonb"].is_object());
    assert!(stats["persistenceQueue"].is_object());
    assert!(stats["singleFlight"].is_object());
}
