runar::native_contract! {
    #[path = "ConvergenceProof.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::*;

/// The owner of every contract in this file is Alice.
fn owner() -> PubKey {
    ALICE.pub_key.to_vec()
}

fn owner_sig() -> Sig {
    ALICE.sign_test_message()
}

#[test]
fn test_valid_delta() {
    let token: Bigint = 42;
    let o_a: Bigint = 100;
    let o_b: Bigint = 37;

    let r_a = ec_mul_gen(token + o_a);
    let r_b = ec_mul_gen(token + o_b);
    let delta_o = o_a - o_b;

    let c = ConvergenceProof { r_a, r_b, owner: owner() };
    c.prove_convergence(&owner_sig(), delta_o); // should not panic
}

// F-1251: a bare #[should_panic] also passes when the FIXTURE panics (ec_mul_gen,
// an overflow) before the contract runs. `expected` pins the contract's own
// X-coordinate comparison, which fires first because the committed points are
// on the curve; a fixture or on-curve failure carries a different message.
#[test]
#[should_panic(expected = "ec_point_x(&diff) == ec_point_x(&expected)")]
fn test_wrong_delta() {
    let token: Bigint = 42;
    let o_a: Bigint = 100;
    let o_b: Bigint = 37;

    let r_a = ec_mul_gen(token + o_a);
    let r_b = ec_mul_gen(token + o_b);
    let wrong_delta = o_a - o_b + 1;

    let c = ConvergenceProof { r_a, r_b, owner: owner() };
    c.prove_convergence(&owner_sig(), wrong_delta);
}

#[test]
#[should_panic(expected = "ec_point_x(&diff) == ec_point_x(&expected)")]
fn test_different_tokens() {
    let token_a: Bigint = 42;
    let token_b: Bigint = 99;
    let o_a: Bigint = 100;
    let o_b: Bigint = 37;

    let r_a = ec_mul_gen(token_a + o_a);
    let r_b = ec_mul_gen(token_b + o_b);
    let delta_o = o_a - o_b;

    let c = ConvergenceProof { r_a, r_b, owner: owner() };
    c.prove_convergence(&owner_sig(), delta_o);
}

#[test]
fn test_larger_scalars() {
    let token: Bigint = 1_234_567_890;
    let o_a: Bigint = 987_654_321;
    let o_b: Bigint = 111_111_111;

    let r_a = ec_mul_gen(token + o_a);
    let r_b = ec_mul_gen(token + o_b);
    let delta_o = o_a - o_b;

    let c = ConvergenceProof { r_a, r_b, owner: owner() };
    c.prove_convergence(&owner_sig(), delta_o);
}

#[test]
fn test_compile() {
    runar::compile_check(
        include_str!("ConvergenceProof.runar.rs"),
        "ConvergenceProof.runar.rs",
    )
    .unwrap();
}

// F-0201: the delta is valid; only the signature is by another key.
#[test]
#[should_panic(expected = "check_sig(sig, &self.owner)")]
fn test_wrong_signer() {
    let c = ConvergenceProof { r_a: ec_mul_gen(142), r_b: ec_mul_gen(79), owner: owner() };
    c.prove_convergence(&BOB.sign_test_message(), 63);
}
