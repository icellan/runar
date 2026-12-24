// F-0239 (AG-BUG-068): `next_wallet_index()` seeded from the process id with a
// racy first-call protocol. The first caller read 0 from `fetch_add`, then
// stored `seed + 1`; any thread that called `fetch_add` between those two
// steps got a tiny index (1, 2, 3, ...) instead of a pid-derived one. Those
// are well-known private keys that other processes and earlier regtest runs
// also use, so two test processes could hold the same, already-funded wallet.
//
// What this proves: with many threads racing to create their first wallet,
// every wallet's key index is in this process's pid-derived range
// (>= pid * 1000) and no two wallets share a key. The interleaving is a
// property of one process start, so the pre-fix failure is probabilistic per
// run; run the test binary repeatedly to see it.
// What it does not prove: absence of key collisions BETWEEN processes whose
// pid ranges overlap after more than 1000 wallets, or anything on-chain. It
// needs no regtest node.

use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread;

use crate::helpers;

fn key_index(priv_key_hex: &str) -> u64 {
    // create_wallet() writes the index big-endian into the last 8 key bytes.
    u64::from_str_radix(&priv_key_hex[priv_key_hex.len() - 16..], 16).expect("hex key")
}

#[test]
fn concurrent_first_wallets_are_unique_and_pid_seeded() {
    const THREADS: usize = 64;
    const PER_THREAD: usize = 8;
    let floor = std::process::id() as u64 * 1000;
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                (0..PER_THREAD)
                    .map(|_| key_index(&helpers::create_wallet().priv_key_hex))
                    .collect::<Vec<_>>()
            })
        })
        .collect();

    let mut seen = HashSet::new();
    for h in handles {
        for idx in h.join().expect("wallet thread panicked") {
            assert!(
                idx >= floor,
                "wallet key index {idx} is below this process's pid-derived floor {floor}"
            );
            assert!(seen.insert(idx), "wallet key index {idx} was handed out twice");
        }
    }
    assert_eq!(seen.len(), THREADS * PER_THREAD);
}
