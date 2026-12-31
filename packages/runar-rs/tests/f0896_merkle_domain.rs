//! F-0896: the Merkle root mocks took any depth, index and proof length. The
//! compiler refuses a depth outside 1..64, and the script aborts on an index
//! outside [0, 2^depth) and on a proof that is not 32 * depth bytes (executed in
//! packages/runar-testing/src/__tests__/r120-merkle-index-domain.test.ts).

use runar_lang::prelude::{merkle_root_hash256, merkle_root_sha256};

fn refusal(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let err = std::panic::catch_unwind(f).expect_err("the script refuses this input");
    err.downcast_ref::<String>().cloned().unwrap_or_default()
}

#[test]
fn merkle_roots_refuse_what_the_script_refuses() {
    for root in [merkle_root_sha256, merkle_root_hash256] {
        let leaf = [0x11u8; 32];
        let proof = [0x22u8; 65];
        assert_eq!(root(&leaf, &proof[..64], 3, 2).len(), 32, "the last leaf is in the domain");
        for index in [4, -1, 1 << 40] {
            assert!(refusal(move || drop(root(&leaf, &proof[..64], index, 2))).contains("is outside [0, 2^2)"));
        }
        for len in [32, 63, 65] {
            assert!(refusal(move || drop(root(&leaf, &proof[..len], 0, 2))).contains("expected exactly 64 (32 * depth)"));
        }
        for depth in [0, -1, 65] {
            assert!(refusal(move || drop(root(&leaf, &[], 0, depth))).contains("depth must be between 1 and 64"));
        }
        assert_eq!(root(&leaf, &[0u8; 64 * 32], i64::MAX, 64).len(), 32, "depth 64 is allowed");
    }
}
