// `~` is Rúnar's bitwise NOT and not a Rust operator; `native_contract!`
// rewrites it with the others, so the contract runs natively here.
//
// The caller supplies the expected results and the contract checks them
// (F-167). The on-chain verdict for the same values is pinned by
// conformance/witnesses/real-crypto/bitwise-ops.json.
runar::native_contract! {
    #[path = "BitwiseOps.runar.rs"]
    mod contract;
}

use contract::*;

const C: BitwiseOps = BitwiseOps { a: 12, b: 10 };

#[test]
fn test_shift_and_bitwise() {
    C.test_shift(48, 6);
    C.test_bitwise(8, 14, 6);
}

#[test]
#[should_panic(expected = "left == expected_left")]
fn test_shift_wrong_result_rejected() {
    C.test_shift(49, 6);
}

#[test]
#[should_panic(expected = "xor_result == expected_xor")]
fn test_bitwise_wrong_result_rejected() {
    C.test_bitwise(8, 14, 7);
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("BitwiseOps.runar.rs"),
        "BitwiseOps.runar.rs",
    )
    .unwrap();
}
