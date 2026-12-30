runar::native_contract! {
    #[path = "BabyBearExt4Demo.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::*;

/// Ext4 identity: (a0,a1,a2,a3) * (1,0,0,0) = (a0,a1,a2,a3).
#[test]
fn test_check_mul_identity() {
    let c = BabyBearExt4Demo {};
    let a = (7i64, 11i64, 13i64, 17i64);
    let b = (1i64, 0i64, 0i64, 0i64);
    let expected = (
        bb_ext4_mul0(a.0, a.1, a.2, a.3, b.0, b.1, b.2, b.3),
        bb_ext4_mul1(a.0, a.1, a.2, a.3, b.0, b.1, b.2, b.3),
        bb_ext4_mul2(a.0, a.1, a.2, a.3, b.0, b.1, b.2, b.3),
        bb_ext4_mul3(a.0, a.1, a.2, a.3, b.0, b.1, b.2, b.3),
    );
    assert_eq!(expected, a);
    c.check_mul(
        a.0, a.1, a.2, a.3,
        b.0, b.1, b.2, b.3,
        expected.0, expected.1, expected.2, expected.3,
    );
}

#[test]
fn test_check_inv_roundtrip() {
    let c = BabyBearExt4Demo {};
    let a = (100i64, 200i64, 300i64, 400i64);
    let inv = (
        bb_ext4_inv0(a.0, a.1, a.2, a.3),
        bb_ext4_inv1(a.0, a.1, a.2, a.3),
        bb_ext4_inv2(a.0, a.1, a.2, a.3),
        bb_ext4_inv3(a.0, a.1, a.2, a.3),
    );
    // Feed the computed inverse back through check_inv.
    c.check_inv(a.0, a.1, a.2, a.3, inv.0, inv.1, inv.2, inv.3);

    // Sanity: a * inv(a) = (1, 0, 0, 0) in Ext4.
    let prod = (
        bb_ext4_mul0(a.0, a.1, a.2, a.3, inv.0, inv.1, inv.2, inv.3),
        bb_ext4_mul1(a.0, a.1, a.2, a.3, inv.0, inv.1, inv.2, inv.3),
        bb_ext4_mul2(a.0, a.1, a.2, a.3, inv.0, inv.1, inv.2, inv.3),
        bb_ext4_mul3(a.0, a.1, a.2, a.3, inv.0, inv.1, inv.2, inv.3),
    );
    assert_eq!(prod, (1, 0, 0, 0));
}

// F-1028 / F-1030: independently computed Ext4 vectors (BabyBear p = 2013265921,
// quartic extension x^4 = 11). The tests above use the Ext4 identity or derive the
// expected tuple from the same `bb_ext4_*` helpers the contract calls, so they cannot
// catch a wrong reduction, and `check_fri_fold` was never called at all.
//
// The mul vector was computed with a plain-Python schoolbook product + reduction
// (4x4 convolution, x^(4+k) -> 11*x^k) sharing no code with the crate; the same
// reference reproduces all 226 vectors of tests/vectors/babybear_ext4_mul.json. The
// fold vector is the Plonky3-generated "generator power: x = g^1" row of
// tests/vectors/fri_colinearity.json (x = 31, distinct f(x)/f(-x), non-scalar alpha).
// Each tuple is accepted as a control, then each expected coordinate is mutated alone
// (+1 mod p) and must panic, so dropping any one per-coordinate assertion makes exactly
// one coordinate fail. Native Rust only: not emitted Script.
const FIELD_P: i64 = 2013265921;
const MUL_A: [i64; 4] = [2013265920, 2013265919, 2013265900, 1234567]; // three coefficients within 21 of p
const MUL_B: [i64; 4] = [2013265919, 2013265918, 7, 2013265800];
const MUL_E: [i64; 4] = [1972526257, 95089617, 370057285, 2010796957];

const FOLD_X: i64 = 31;
const FOLD_FX: [i64; 4] = [1082605915, 1318806220, 797456116, 1030451475];
const FOLD_FNX: [i64; 4] = [1911913, 1095584267, 552172615, 686283703];
const FOLD_ALPHA: [i64; 4] = [151366831, 679764828, 1591477843, 518711627];
const FOLD_EG: [i64; 4] = [1199941803, 1032289871, 927308593, 1013705011];

fn mutate(e: [i64; 4], i: usize) -> [i64; 4] {
    let mut m = e;
    m[i] = (m[i] + 1) % FIELD_P;
    m
}

fn rejects<F: FnOnce() + std::panic::UnwindSafe>(f: F) -> bool {
    std::panic::catch_unwind(f).is_err()
}

fn run_mul(e: [i64; 4]) {
    let c = BabyBearExt4Demo {};
    c.check_mul(
        MUL_A[0], MUL_A[1], MUL_A[2], MUL_A[3],
        MUL_B[0], MUL_B[1], MUL_B[2], MUL_B[3],
        e[0], e[1], e[2], e[3],
    );
}

fn run_fold(eg: [i64; 4]) {
    let c = BabyBearExt4Demo {};
    c.check_fri_fold(
        FOLD_X,
        FOLD_FX[0], FOLD_FX[1], FOLD_FX[2], FOLD_FX[3],
        FOLD_FNX[0], FOLD_FNX[1], FOLD_FNX[2], FOLD_FNX[3],
        FOLD_ALPHA[0], FOLD_ALPHA[1], FOLD_ALPHA[2], FOLD_ALPHA[3],
        eg[0], eg[1], eg[2], eg[3],
    );
}

#[test]
fn test_check_mul_independent_reduced_near_modulus_product() {
    run_mul(MUL_E); // control: the full reference tuple is accepted
    for i in 0..4 {
        let e = mutate(MUL_E, i);
        assert!(rejects(move || run_mul(e)), "mul coordinate {i} + 1 must be rejected");
    }
}

#[test]
fn test_check_fri_fold_plonky3_vector() {
    run_fold(FOLD_EG); // control: the full reference tuple is accepted
    for i in 0..4 {
        let eg = mutate(FOLD_EG, i);
        assert!(rejects(move || run_fold(eg)), "fold coordinate {i} + 1 must be rejected");
    }
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("BabyBearExt4Demo.runar.rs"),
        "BabyBearExt4Demo.runar.rs",
    )
    .unwrap();
}
