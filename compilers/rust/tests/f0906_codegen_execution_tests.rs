//! F-0906: execution tests for the crypto codegen modules.
//!
//! Each test wraps the Rust emitter's ops in a locking script, runs it on the
//! bsv-sdk `Spend` interpreter and compares the result with a reference that
//! is not this compiler: published KAT vectors (tests/vectors,
//! conformance/runtime-vectors), the `sha2` crate, or affine curve arithmetic
//! written here over num-bigint. Every script must leave exactly the expected
//! items and nothing else.
//!
//! Not executed here: `fiat_shamir_kb` (crate-private, tested inside the
//! module) and the EC scalar ladders / ECDSA verifiers (over the interpreter's
//! opcode limit; byte pins against Go instead).

use bsv::script::locking_script::LockingScript;
use bsv::script::spend::{Spend, SpendParams};
use bsv::script::unlocking_script::UnlockingScript;
use num_bigint::BigInt;
use num_traits::{Signed, Zero};
use runar_compiler_rust::codegen::babybear::*;
use runar_compiler_rust::codegen::blake3::*;
use runar_compiler_rust::codegen::ec::*;
use runar_compiler_rust::codegen::emit::emit_method;
use runar_compiler_rust::codegen::koalabear::*;
use runar_compiler_rust::codegen::merkle::*;
use runar_compiler_rust::codegen::optimizer::optimize_stack_ops;
use runar_compiler_rust::codegen::p256_p384::*;
use runar_compiler_rust::codegen::poseidon2_koalabear::*;
use runar_compiler_rust::codegen::poseidon2_merkle::*;
use runar_compiler_rust::codegen::sha256::*;
use runar_compiler_rust::codegen::stack::{PushValue, StackMethod, StackOp};
use runar_compiler_rust::codegen::wots::emit_verify_wots;
use runar_compiler_rust::codegen::wots_plus::emit_verify_wots_plus;
use serde_json::Value;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Item {
    Int(BigInt),
    Bytes(Vec<u8>),
}

fn int<T: Into<BigInt>>(v: T) -> Item {
    Item::Int(v.into())
}

fn bytes(v: impl AsRef<[u8]>) -> Item {
    Item::Bytes(v.as_ref().to_vec())
}

fn push(i: &Item) -> StackOp {
    StackOp::Push(match i {
        Item::Int(n) => PushValue::Int(n.clone()),
        Item::Bytes(b) => PushValue::Bytes(b.clone()),
    })
}

fn op(code: &str) -> StackOp {
    StackOp::Opcode(code.into())
}

type Emitter<'a> = &'a dyn Fn(&mut dyn FnMut(StackOp));

fn ops_of(f: Emitter) -> Vec<StackOp> {
    let mut ops = Vec::new();
    f(&mut |o| ops.push(o));
    ops
}

/// Two places where bsv-sdk 0.2.89 is not BSV consensus, spelled around here:
/// - it predates Chronicle and refuses OP_2MUL / OP_2DIV (x*2, x/2);
/// - its OP_MOD drops the dividend's sign (-1 % 7 gives 1, consensus gives -1),
///   so `a b OP_MOD` is run as `a - b * (a / b)`.
///
/// Nothing else is rewritten.
fn consensus_spelling(ops: Vec<StackOp>) -> Vec<StackOp> {
    let mut out = Vec::with_capacity(ops.len());
    for o in &ops {
        match o {
            StackOp::Opcode(c) if c == "OP_2MUL" => out.extend([push(&int(2)), op("OP_MUL")]),
            StackOp::Opcode(c) if c == "OP_2DIV" => out.extend([push(&int(2)), op("OP_DIV")]),
            StackOp::Opcode(c) if c == "OP_MOD" => {
                out.extend(["OP_2DUP", "OP_DIV", "OP_MUL", "OP_SUB"].map(op))
            }
            StackOp::If { then_ops, else_ops, .. } => out.push(StackOp::If {
                then_ops: consensus_spelling(then_ops.clone()),
                else_ops: consensus_spelling(else_ops.clone()),
                then_locs: Vec::new(),
                else_locs: Vec::new(),
            }),
            other => out.push(other.clone()),
        }
    }
    out
}

fn execute(ops: Vec<StackOp>) -> Result<(), String> {
    let method = StackMethod {
        name: "t".into(),
        ops: consensus_spelling(ops),
        max_stack_depth: 0,
        source_locs: Vec::new(),
        uses_code_part: false,
        needs_code_separator: false,
    };
    let hex = emit_method(&method).expect("emit").script_hex;
    let lock: Vec<u8> = unhex(&hex);
    let mut spend = Spend::new(SpendParams {
        locking_script: LockingScript::from_binary(&lock),
        unlocking_script: UnlockingScript::from_binary(&[]),
        source_txid: "0".repeat(64),
        source_output_index: 0,
        source_satoshis: 0,
        transaction_version: 1,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: Vec::new(),
        other_outputs: Vec::new(),
        input_index: 0,
    });
    match spend.validate() {
        Ok(true) => Ok(()),
        Ok(false) => Err("script evaluated to false".into()),
        Err(e) => Err(format!("{:?}", e)),
    }
}

/// Push `inputs`, run `body`, require the stack to be exactly `expected`
/// (last element on top).
fn run(inputs: &[Item], body: &[StackOp], expected: &[Item]) -> Result<(), String> {
    let mut ops: Vec<StackOp> = inputs.iter().map(push).collect();
    ops.extend_from_slice(body);
    for e in expected.iter().rev() {
        ops.push(push(e));
        ops.push(op(match e {
            Item::Int(_) => "OP_NUMEQUALVERIFY",
            Item::Bytes(_) => "OP_EQUALVERIFY",
        }));
    }
    ops.extend([op("OP_DEPTH"), op("OP_0"), op("OP_NUMEQUALVERIFY"), op("OP_1")]);
    execute(ops)
}

/// A refusal must come from a VERIFY, not from the interpreter falling over.
fn refused(r: Result<(), String>, what: &str) {
    let e = r.expect_err(what);
    assert!(
        e.to_uppercase().contains("VERIFY"),
        "{what}: refused for another reason: {e}"
    );
}

fn unhex(s: &str) -> Vec<u8> {
    ::hex::decode(s).expect("hex")
}

fn repo_json(rel: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p:?}: {e}")))
        .expect("json")
}

/// A number or a list of numbers; some vector files quote the list.
fn nums(v: &Value) -> Vec<i64> {
    match v {
        Value::Number(n) => vec![n.as_i64().unwrap()],
        Value::Array(a) => a.iter().map(|x| x.as_i64().unwrap()).collect(),
        Value::String(s) => nums(&serde_json::from_str(s).unwrap()),
        _ => panic!("not numeric: {v}"),
    }
}

fn items(v: &[i64]) -> Vec<Item> {
    v.iter().map(|&x| int(x)).collect()
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("no string field {k}"))
}

// ---------------------------------------------------------------------------
// BabyBear and KoalaBear (tests/vectors/*.json, generated from Plonky3)
// ---------------------------------------------------------------------------

type Plain = fn(&mut dyn FnMut(StackOp));

fn check_binary(file: &str, f: Plain) {
    let v = repo_json(&format!("tests/vectors/{file}.json"));
    let body = ops_of(&f);
    let vectors = v["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 10, "{file}: {} vectors", vectors.len());
    for t in vectors {
        let mut inputs = nums(&t["a"]);
        if !t["b"].is_null() {
            inputs.extend(nums(&t["b"]));
        }
        run(&items(&inputs), &body, &items(&nums(&t["expected"])))
            .unwrap_or_else(|e| panic!("{file} {}: {e}", t["description"]));
    }
}

/// Each ext4 component is its own emitter returning one coefficient.
fn check_ext4(file: &str, parts: [Plain; 4]) {
    let v = repo_json(&format!("tests/vectors/{file}.json"));
    let vectors = v["vectors"].as_array().unwrap();
    // Every script is run, so take a spread of the file, not all of it.
    let picked: Vec<&Value> = vectors.iter().step_by(1 + vectors.len() / 12).collect();
    assert!(picked.len() >= 6, "{file}: {} vectors", picked.len());
    for (i, f) in parts.iter().enumerate() {
        let body = ops_of(f);
        for t in &picked {
            let mut inputs = nums(&t["a"]);
            if !t["b"].is_null() {
                inputs.extend(nums(&t["b"]));
            }
            run(&items(&inputs), &body, &items(&nums(&t["expected"])[i..=i]))
                .unwrap_or_else(|e| panic!("{file} [{i}] {}: {e}", t["description"]));
        }
    }
}

#[test]
fn f0906_babybear_field_vectors() {
    check_binary("babybear_add", emit_bb_field_add);
    check_binary("babybear_sub", emit_bb_field_sub);
    check_binary("babybear_mul", emit_bb_field_mul);
    check_binary("babybear_inv", emit_bb_field_inv);
}

#[test]
fn f0906_babybear_ext4_vectors() {
    check_ext4(
        "babybear_ext4_mul",
        [emit_bb_ext4_mul_0, emit_bb_ext4_mul_1, emit_bb_ext4_mul_2, emit_bb_ext4_mul_3],
    );
    check_ext4(
        "babybear_ext4_inv",
        [emit_bb_ext4_inv_0, emit_bb_ext4_inv_1, emit_bb_ext4_inv_2, emit_bb_ext4_inv_3],
    );
}

#[test]
fn f0906_koalabear_field_vectors() {
    check_binary("koalabear_add", emit_kb_field_add);
    check_binary("koalabear_sub", emit_kb_field_sub);
    check_binary("koalabear_mul", emit_kb_field_mul);
    check_binary("koalabear_inv", emit_kb_field_inv);
}

#[test]
fn f0906_koalabear_ext4_vectors() {
    check_ext4(
        "koalabear_ext4_mul",
        [emit_kb_ext4_mul_0, emit_kb_ext4_mul_1, emit_kb_ext4_mul_2, emit_kb_ext4_mul_3],
    );
    check_ext4(
        "koalabear_ext4_inv",
        [emit_kb_ext4_inv_0, emit_kb_ext4_inv_1, emit_kb_ext4_inv_2, emit_kb_ext4_inv_3],
    );
}

#[test]
fn f0906_field_builtins_refuse_non_canonical_operands() {
    for (p, f) in [
        (2013265921i64, emit_bb_field_mul as Plain),
        (2130706433i64, emit_kb_field_mul as Plain),
    ] {
        let body = ops_of(&f);
        run(&items(&[p - 1, 1]), &body, &items(&[p - 1])).expect("p-1 is canonical");
        refused(run(&items(&[p, 1]), &body, &items(&[0])), "operand p");
        refused(run(&items(&[-1, 1]), &body, &items(&[-1])), "operand -1");
    }
}

// ---------------------------------------------------------------------------
// Poseidon2 KoalaBear and its Merkle tree
// ---------------------------------------------------------------------------

fn poseidon_vectors(kind: &str) -> Vec<Value> {
    let v = repo_json("tests/vectors/poseidon2_koalabear.json");
    v["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["op"] == kind)
        .cloned()
        .collect()
}

#[test]
fn f0906_poseidon2_permute_and_compress_vectors() {
    let permute = ops_of(&emit_poseidon2_kb_permute);
    let compress = ops_of(&emit_poseidon2_kb_compress);
    let p = poseidon_vectors("permute");
    let c = poseidon_vectors("compress");
    assert!(p.len() >= 10 && c.len() >= 10);
    for t in p.iter().take(8) {
        run(&items(&nums(&t["input"])), &permute, &items(&nums(&t["expected"])))
            .unwrap_or_else(|e| panic!("permute {}: {e}", t["description"]));
    }
    for t in c.iter().rev().take(6) {
        let mut inputs = nums(&t["left"]);
        inputs.extend(nums(&t["right"]));
        run(&items(&inputs), &compress, &items(&nums(&t["expected"])))
            .unwrap_or_else(|e| panic!("compress {}: {e}", t["description"]));
    }
}

/// Depth 1: the root IS a compress KAT, with the leaf on either side.
#[test]
fn f0906_poseidon2_merkle_depth1_matches_compress_vectors() {
    let body = ops_of(&|e| emit_poseidon2_merkle_root(e, 1));
    for t in poseidon_vectors("compress").iter().rev().take(4) {
        let (l, r, root) = (nums(&t["left"]), nums(&t["right"]), nums(&t["expected"]));
        for (leaf, sib, index) in [(&l, &r, 0), (&r, &l, 1)] {
            let mut inputs = leaf.clone();
            inputs.extend(sib);
            inputs.push(index);
            run(&items(&inputs), &body, &items(&root))
                .unwrap_or_else(|e| panic!("index {index} {}: {e}", t["description"]));
        }
        let mut inputs = l.clone();
        inputs.extend(&r);
        inputs.push(2);
        refused(run(&items(&inputs), &body, &items(&root)), "index 2 at depth 1");
    }
}

/// Depth 2, all four indices. Expected roots are the Go runtime's
/// `runar.MerkleRootPoseidon2KB` (graded against Plonky3 in runar-go) on the
/// same leaf and siblings: the last two compress vectors.
#[test]
fn f0906_poseidon2_merkle_depth2_matches_go_runtime() {
    let c = poseidon_vectors("compress");
    let mut fixed = nums(&c[c.len() - 1]["left"]);
    fixed.extend(nums(&c[c.len() - 1]["right"]));
    fixed.extend(nums(&c[c.len() - 2]["left"]));
    let roots: [[i64; 8]; 4] = [
        [379139252, 1824432236, 1417855887, 556061351, 1410009387, 331307068, 1128712021, 1903419711],
        [1102009176, 128647603, 1568815794, 1155279020, 772984895, 1840867824, 762241717, 1669649876],
        [2013754050, 697738948, 950617040, 1700525360, 1277778301, 71814718, 1399909716, 1354301370],
        [818909771, 628850462, 1215829152, 43969991, 458268039, 1181686124, 1043740781, 1877397005],
    ];
    let body = ops_of(&|e| emit_poseidon2_merkle_root(e, 2));
    for (index, root) in roots.iter().enumerate() {
        let mut inputs = fixed.clone();
        inputs.push(index as i64);
        run(&items(&inputs), &body, &items(root)).unwrap_or_else(|e| panic!("index {index}: {e}"));
    }
}

#[test]
fn f0906_poseidon2_root_pack_is_base_2_pow_32() {
    let limbs: Vec<i64> = (1..=8).map(|i| i * 123_456_789).collect();
    let packed = limbs
        .iter()
        .enumerate()
        .fold(BigInt::zero(), |a, (i, &x)| a + (BigInt::from(x) << (32 * i)));
    run(&items(&limbs), &ops_of(&emit_poseidon2_root_pack), &[Item::Int(packed)]).expect("pack");
}

#[test]
fn f0906_poseidon2_limb_gate_and_negative_index() {
    let p = 2130706433i64;
    let gate = ops_of(&emit_poseidon2_kb_canonical_limb_gate);
    for x in [0, p - 1] {
        run(&items(&[x]), &gate, &items(&[x])).expect("canonical limb");
    }
    for x in [p, -1] {
        refused(run(&items(&[x]), &gate, &items(&[x])), "non-canonical limb");
    }
    // -1 walks the same path as index 1, so expect the index-1 root.
    let body = ops_of(&|e| emit_poseidon2_merkle_root(e, 1));
    let c = poseidon_vectors("compress");
    let t = &c[c.len() - 1];
    let mut inputs = nums(&t["right"]);
    inputs.extend(nums(&t["left"]));
    inputs.push(-1);
    refused(run(&items(&inputs), &body, &items(&nums(&t["expected"]))), "index -1");
}

// ---------------------------------------------------------------------------
// SHA-256 Merkle roots
// ---------------------------------------------------------------------------

#[test]
fn f0906_merkle_sha256_vectors() {
    for (file, accept) in [("merkle_inclusion", true), ("merkle_rejection", false)] {
        let v = repo_json(&format!("tests/vectors/{file}.json"));
        let vectors = v["vectors"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for t in vectors {
            let depth = t["depth"].as_u64().unwrap() as usize;
            let inputs = [
                bytes(unhex(text(t, "leaf"))),
                bytes(unhex(text(t, "proof"))),
                int(t["leaf_index"].as_i64().unwrap()),
            ];
            let body = ops_of(&|e| emit_merkle_root_sha256(e, depth));
            let r = run(&inputs, &body, &[bytes(unhex(text(t, "root")))]);
            if accept {
                r.unwrap_or_else(|e| panic!("{file} {}: {e}", t["description"]));
            } else {
                // A short proof runs out inside OP_SPLIT; all others fail a VERIFY.
                let e = r.expect_err(text(t, "description"));
                assert!(
                    e.contains("VerifyFailed") || e.contains("split position"),
                    "{file} {}: {e}",
                    t["description"]
                );
            }
        }
    }
}

#[test]
fn f0906_merkle_hash256_matches_sha2_and_bounds_its_inputs() {
    let h = |b: &[u8]| Sha256::digest(Sha256::digest(b)).to_vec();
    let leaf = h(b"leaf");
    let sibs: Vec<Vec<u8>> = (0..3u8).map(|i| h(&[i])).collect();
    let body = ops_of(&|e| emit_merkle_root_hash256(e, 3));
    for index in 0..8i64 {
        let mut cur = leaf.clone();
        for (i, s) in sibs.iter().enumerate() {
            cur = if (index >> i) & 1 == 0 {
                h(&[cur.as_slice(), s].concat())
            } else {
                h(&[s.as_slice(), &cur].concat())
            };
        }
        let good = [bytes(&leaf), bytes(sibs.concat()), int(index)];
        run(&good, &body, &[bytes(&cur)]).unwrap_or_else(|e| panic!("index {index}: {e}"));
        let aliased = [bytes(&leaf), bytes(sibs.concat()), int(index + 8)];
        refused(run(&aliased, &body, &[bytes(&cur)]), "index + 2^depth");
        let long = [bytes(&leaf), bytes([sibs.concat(), vec![0]].concat()), int(index)];
        refused(run(&long, &body, &[bytes(&cur)]), "over-long proof");
    }
}

/// -1 walks the same path as index 1, so each case expects the index-1 root.
#[test]
fn f0906_merkle_negative_index_is_refused() {
    let leaf = Sha256::digest(b"leaf").to_vec();
    let sib = Sha256::digest(b"sib").to_vec();
    let joined = [sib.clone(), leaf.clone()].concat();
    let single = Sha256::digest(&joined).to_vec();
    let double = Sha256::digest(&single).to_vec();
    let cases: [(Vec<StackOp>, Vec<u8>); 2] = [
        (ops_of(&|e| emit_merkle_root_sha256(e, 1)), single),
        (ops_of(&|e| emit_merkle_root_hash256(e, 1)), double),
    ];
    for (body, root) in cases {
        let want = [bytes(root)];
        run(&[bytes(&leaf), bytes(&sib), int(1)], &body, &want).expect("index 1");
        refused(run(&[bytes(&leaf), bytes(&sib), int(-1)], &body, &want), "index -1");
    }
}

// ---------------------------------------------------------------------------
// SHA-256 and BLAKE3
// ---------------------------------------------------------------------------

const SHA256_IV: &str = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19";

#[test]
fn f0906_sha256_compress_and_finalize_match_sha2() {
    // One block: "abc" padded by hand (FIPS 180-4).
    let mut block = b"abc".to_vec();
    block.push(0x80);
    block.resize(62, 0);
    block.extend([0, 24]);
    let compress = ops_of(&emit_sha256_compress);
    run(
        &[bytes(unhex(SHA256_IV)), bytes(&block)],
        &compress,
        &[bytes(Sha256::digest(b"abc"))],
    )
    .expect("compress abc");

    // finalize: one-block, two-block padding, and after a compressed block.
    let finalize = ops_of(&emit_sha256_finalize);
    let msg: Vec<u8> = (0..200u8).collect();
    for n in [0usize, 3, 55, 56, 64, 119] {
        run(
            &[bytes(unhex(SHA256_IV)), bytes(&msg[..n]), int(8 * n as i64)],
            &finalize,
            &[bytes(Sha256::digest(&msg[..n]))],
        )
        .unwrap_or_else(|e| panic!("finalize len {n}: {e}"));
    }
    let mut ops = vec![push(&bytes(unhex(SHA256_IV))), push(&bytes(&msg[..64]))];
    ops.extend(compress);
    ops.push(push(&bytes(&msg[64..100])));
    ops.push(push(&int(800)));
    run(&[], &[ops, finalize].concat(), &[bytes(Sha256::digest(&msg[..100]))])
        .expect("compress then finalize");
}

/// finalize must refuse a msgBitLen that is not 512k + 8*len(remaining), k >= 0.
/// The expected digest is built in the same script from the padded blocks an
/// ungated finalize would hash, so only the gate can fail.
#[test]
fn f0906_sha256_finalize_refuses_impossible_bit_lengths() {
    let compress = ops_of(&emit_sha256_compress);
    let finalize = ops_of(&emit_sha256_finalize);
    let pad = |msg: &[u8], bit_len: u64| {
        let mut b = msg.to_vec();
        b.push(0x80);
        while b.len() % 64 != 56 {
            b.push(0);
        }
        b.extend(bit_len.to_be_bytes());
        b
    };
    // (len 3, 32): not a multiple of 512 apart. (len 64, 0): k = -1.
    for (len, bit_len) in [(3usize, 32u64), (64, 0)] {
        let msg = vec![0x61u8; len];
        let mut ops = vec![push(&bytes(unhex(SHA256_IV)))];
        for block in pad(&msg, bit_len).chunks(64) {
            ops.push(push(&bytes(block)));
            ops.extend(compress.clone());
        }
        ops.extend([
            push(&bytes(unhex(SHA256_IV))),
            push(&bytes(&msg)),
            push(&int(bit_len)),
        ]);
        ops.extend(finalize.clone());
        ops.extend([op("OP_EQUALVERIFY"), op("OP_1")]);
        refused(execute(ops), &format!("len {len} bitLen {bit_len}"));
    }
}

#[test]
fn f0906_blake3_official_kats() {
    let v = repo_json("conformance/runtime-vectors/blake3-official-kat.json");
    let hash = ops_of(&emit_blake3_hash);
    let compress = ops_of(&emit_blake3_compress);
    // BLAKE3 IV words, little-endian (the same eight words as SHA-256's).
    let iv: Vec<u8> = unhex(SHA256_IV)
        .chunks(4)
        .flat_map(|w| w.iter().rev().copied().collect::<Vec<_>>())
        .collect();
    let (mut hashed, mut compressed) = (0, 0);
    for t in v["blake3_hash_official"].as_array().unwrap() {
        let input = unhex(text(t, "input"));
        if input.len() > 64 {
            continue;
        }
        let want = [bytes(unhex(text(t, "expected")))];
        run(&[bytes(&input)], &hash, &want)
            .unwrap_or_else(|e| panic!("blake3 len {}: {e}", input.len()));
        hashed += 1;
        if input.len() == 64 {
            run(&[bytes(&iv), bytes(&input)], &compress, &want).expect("compress len 64");
            compressed += 1;
        }
    }
    assert!(hashed >= 5 && compressed == 1, "{hashed} hashed, {compressed} compressed");
}

// ---------------------------------------------------------------------------
// Elliptic curves. Reference: affine short-Weierstrass arithmetic below.
// ---------------------------------------------------------------------------

fn big(h: &str) -> BigInt {
    BigInt::parse_bytes(h.as_bytes(), 16).unwrap()
}

struct Curve {
    p: BigInt,
    a: i64,
    g: (BigInt, BigInt),
    len: usize,
}

impl Curve {
    fn md(&self, x: BigInt) -> BigInt {
        let r = x % &self.p;
        if r.is_negative() {
            r + &self.p
        } else {
            r
        }
    }
    fn add(&self, p: &(BigInt, BigInt), q: &(BigInt, BigInt)) -> (BigInt, BigInt) {
        let (num, den) = if p == q {
            (BigInt::from(3) * &p.0 * &p.0 + self.a, BigInt::from(2) * &p.1)
        } else {
            (&q.1 - &p.1, &q.0 - &p.0)
        };
        let inv = self.md(den).modpow(&(&self.p - 2), &self.p);
        let l = self.md(num * inv);
        let x = self.md(&l * &l - &p.0 - &q.0);
        let y = self.md(&l * (&p.0 - &x) - &p.1);
        (x, y)
    }
    fn be(&self, x: &BigInt) -> Vec<u8> {
        let b = x.to_bytes_be().1;
        [vec![0; self.len - b.len()], b].concat()
    }
    fn pt(&self, p: &(BigInt, BigInt)) -> Item {
        Item::Bytes([self.be(&p.0), self.be(&p.1)].concat())
    }
    fn compressed(&self, p: &(BigInt, BigInt)) -> Item {
        let tag = if (&p.1 % 2u8).is_zero() { 2u8 } else { 3 };
        Item::Bytes([vec![tag], self.be(&p.0)].concat())
    }
}

fn secp256k1() -> Curve {
    Curve {
        p: big("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
        a: 0,
        g: (
            big("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
            big("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
        ),
        len: 32,
    }
}

fn p256() -> Curve {
    Curve {
        p: big("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        a: -3,
        g: (
            big("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            big("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        ),
        len: 32,
    }
}

fn p384() -> Curve {
    Curve {
        p: big("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
        a: -3,
        g: (
            big("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
            big("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
        ),
        len: 48,
    }
}

struct Group {
    c: Curve,
    add: Plain,
    negate: Plain,
    on_curve: Plain,
    encode: Plain,
}

fn check_group(g: Group) {
    let c = &g.c;
    let p2 = c.add(&c.g, &c.g);
    let p3 = c.add(&p2, &c.g);
    let ok = |inputs: &[Item], f: Plain, want: Item, what: &str| {
        run(inputs, &ops_of(&f), &[want]).unwrap_or_else(|e| panic!("{what}: {e}"));
    };
    ok(&[c.pt(&p2), c.pt(&p3)], g.add, c.pt(&c.add(&p2, &p3)), "add");
    ok(&[c.pt(&p3), c.pt(&p3)], g.add, c.pt(&c.add(&p3, &p3)), "add as double");
    let neg = (p3.0.clone(), &c.p - &p3.1);
    ok(&[c.pt(&p3)], g.negate, c.pt(&neg), "negate");
    ok(&[c.pt(&p2)], g.on_curve, int(1), "on curve");
    ok(&[c.pt(&(p2.0.clone(), &p2.1 + 1))], g.on_curve, int(0), "off curve");
    // The first multiple of G whose last two y bytes differ in parity, so that
    // reading the neighbouring byte shows. With its negation, both prefixes.
    let mut q = p2.clone();
    while (&q.1 % 2u8).is_zero() == (&(&q.1 >> 8u32) % 2u8).is_zero() {
        q = c.add(&q, &c.g);
    }
    for pt in [p2.clone(), p3.clone(), q] {
        let negated = (pt.0.clone(), &c.p - &pt.1);
        ok(&[c.pt(&pt)], g.encode, c.compressed(&pt), "encode");
        ok(&[c.pt(&negated)], g.encode, c.compressed(&negated), "encode negation");
    }
    // Coordinate gate: the expected point is what an ungated negate returns.
    let wide = (c.p.clone(), p3.1.clone());
    let wide_neg = (c.p.clone(), &c.p - &p3.1);
    refused(run(&[c.pt(&wide)], &ops_of(&g.negate), &[c.pt(&wide_neg)]), "negate x = p");
}

#[test]
fn f0906_ec_secp256k1() {
    // Published 2G, so the reference arithmetic itself is anchored.
    let c = secp256k1();
    assert_eq!(
        c.add(&c.g, &c.g),
        (
            big("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
            big("1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"),
        )
    );
    let p2 = c.add(&c.g, &c.g);
    let (x, y) = (Item::Int(p2.0.clone()), Item::Int(p2.1.clone()));
    let one = |inputs: &[Item], f: Plain, want: Item, what: &str| {
        run(inputs, &ops_of(&f), &[want]).unwrap_or_else(|e| panic!("{what}: {e}"));
    };
    one(&[x.clone(), y.clone()], emit_ec_make_point, c.pt(&p2), "make_point");
    one(&[c.pt(&p2)], emit_ec_point_x, x, "point_x");
    one(&[c.pt(&p2)], emit_ec_point_y, y, "point_y");
    one(&[int(-7), int(5)], emit_ec_mod_reduce, int(3), "mod_reduce negative");
    one(&[int(7), int(5)], emit_ec_mod_reduce, int(2), "mod_reduce non-negative");
    // Field-element gate: the expected blob is what an ungated make_point returns.
    let make = ops_of(&emit_ec_make_point);
    for (x, y) in [(c.p.clone(), p2.1.clone()), (p2.0.clone(), c.p.clone())] {
        let ungated = c.pt(&(x.clone(), y.clone()));
        refused(run(&[Item::Int(x), Item::Int(y)], &make, &[ungated]), "make_point coordinate p");
    }
    check_group(Group {
        c,
        add: emit_ec_add,
        negate: emit_ec_negate,
        on_curve: emit_ec_on_curve,
        encode: emit_ec_encode_compressed,
    });
}

#[test]
fn f0906_p256_group() {
    let c = p256();
    assert_eq!(
        c.add(&c.g, &c.g),
        (
            big("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"),
            big("07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"),
        )
    );
    check_group(Group {
        c,
        add: emit_p256_add,
        negate: emit_p256_negate,
        on_curve: emit_p256_on_curve,
        encode: emit_p256_encode_compressed,
    });
}

#[test]
fn f0906_p384_group() {
    let c = p384();
    assert_eq!(
        c.add(&c.g, &c.g),
        (
            big("08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61"),
            big("8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80"),
        )
    );
    check_group(Group {
        c,
        add: emit_p384_add,
        negate: emit_p384_negate,
        on_curve: emit_p384_on_curve,
        encode: emit_p384_encode_compressed,
    });
}

/// The scalar ladders and ECDSA verifiers execute more than the 100 000
/// opcodes bsv-sdk's `Spend` allows, so they are not run here. Their bytes are
/// held to the Go tier instead: SHA-256 of the script hex from the Go emitters
/// (`codegen.Emit` of `codegen.OptimizeStackOps` of `codegen.EmitEcMul` etc.).
/// Both sides run the peephole pass, as a real compile does.
///
/// A pin says nothing about correctness by itself. Execution of these
/// primitives lives elsewhere, on TS-compiled bytes that conformance holds
/// equal across tiers: conformance/witnesses/real-crypto (ec-unit,
/// p256-primitives, p384-primitives, r1-k1-wallet) and runar-testing's
/// p256-p384-ecdsa-verify.test.ts. A byte-moving change must re-pin these.
#[test]
fn f0906_scalar_ladders_and_ecdsa_match_go_bytes() {
    let pins: [(&str, Plain, &str); 8] = [
        ("ec_mul", emit_ec_mul, "6412eb37c177e4b864523c8a3bbf996fa74cb7ab337c70fe9d1767475cafc624"),
        ("ec_mul_gen", emit_ec_mul_gen, "293063fd1cddfa4e079f3bfc2b1d5266d7d94e69315e694c033bef9c64252188"),
        ("p256_mul", emit_p256_mul, "5300de6cccd7f21c31f602a56ff59ce390a7e5a6b5a62f0d5ff2b488ed50ba31"),
        ("p256_mul_gen", emit_p256_mul_gen, "7eeaa503c22637dc22b6d452fe713f75094288197d2836934e30711339b80f04"),
        ("p384_mul", emit_p384_mul, "f8749c87691d7311a3c0d92a603ae9c7f8ce3e41b84747a2b752a6ab26f457f2"),
        ("p384_mul_gen", emit_p384_mul_gen, "9c97cae8558d2e7239fe98ef8aa401d021845df296a472a84fde91901e624442"),
        ("ecdsa_p256", emit_verify_ecdsa_p256, "e8170979c63b7553d6fa1438f8e0d3360f9e882dc7e8b37490caf1c485525096"),
        ("ecdsa_p384", emit_verify_ecdsa_p384, "0aff11e0bb92f4bc99493277df569e0074c9bf239ab37f4500ecae52b76cf34a"),
    ];
    for (name, f, want) in pins {
        let method = StackMethod {
            name: "t".into(),
            ops: optimize_stack_ops(&ops_of(&f)),
            max_stack_depth: 0,
            source_locs: Vec::new(),
            uses_code_part: false,
            needs_code_separator: false,
        };
        let hex = emit_method(&method).expect("emit").script_hex;
        assert_eq!(::hex::encode(Sha256::digest(hex.as_bytes())), want, "{name}");
    }
}

// ---------------------------------------------------------------------------
// WOTS+
// ---------------------------------------------------------------------------

/// The legacy (non-RFC) scheme: F(j, x) = SHA-256(seed || chain || j || x).
/// Signer written from that definition (packages/runar-go/wots.go).
#[test]
fn f0906_wots_legacy_signature() {
    let seed = [7u8; 32];
    let chain = |mut x: Vec<u8>, i: usize, from: usize, to: usize| {
        for j in from..to {
            x = Sha256::digest([&seed[..], &[i as u8, j as u8], &x].concat()).to_vec();
        }
        x
    };
    let msg = b"f0906 legacy wots".to_vec();
    let mut digits: Vec<usize> = Sha256::digest(&msg)
        .iter()
        .flat_map(|b| [(b >> 4) as usize, (b & 15) as usize])
        .collect();
    let csum: usize = digits.iter().map(|d| 15 - d).sum();
    digits.extend([(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]);
    let (mut sig, mut ends) = (Vec::new(), Vec::new());
    for (i, &d) in digits.iter().enumerate() {
        let sk = Sha256::digest([i as u8, 0x5a]).to_vec();
        let s = chain(sk, i, 0, d);
        sig.extend(&s);
        ends.extend(chain(s, i, d, 15));
    }
    let pk = [&seed[..], &Sha256::digest(&ends)].concat();
    let body = ops_of(&emit_verify_wots);
    run(&[bytes(&msg), bytes(&sig), bytes(&pk)], &body, &[int(1)]).expect("honest signature");
    for i in [0usize, 63, 66] {
        let mut bad = sig.clone();
        bad[32 * i] ^= 1;
        run(&[bytes(&msg), bytes(&bad), bytes(&pk)], &body, &[int(0)])
            .unwrap_or_else(|e| panic!("tampered chain {i}: {e}"));
    }
    run(&[bytes(b"other"), bytes(&sig), bytes(&pk)], &body, &[int(0)]).expect("other message");
    let long = [sig.clone(), vec![0]].concat();
    refused(run(&[bytes(&msg), bytes(&long), bytes(&pk)], &body, &[int(1)]), "over-long sig");
}

/// Signatures of the RFC 8391 reference implementation.
#[test]
fn f0906_wots_plus_rfc_reference_vectors() {
    let v = repo_json("tests/vectors/wots-rfc8391/xmss-reference-vectors.json");
    let body = ops_of(&emit_verify_wots_plus);
    let vectors = v.as_array().unwrap();
    assert!(vectors.len() >= 3);
    for t in vectors.iter().take(3) {
        let pk = [
            unhex(text(t, "pubSeed")),
            unhex(text(t, "otsAddr"))[..20].to_vec(),
            unhex(text(t, "ltreeAddr"))[..20].to_vec(),
            unhex(text(t, "leaf")),
        ]
        .concat();
        let msg = unhex(text(t, "msg"));
        let sig = unhex(text(t, "sig"));
        run(&[bytes(&msg), bytes(&sig), bytes(&pk)], &body, &[int(1)])
            .unwrap_or_else(|e| panic!("{}: {e}", t["name"]));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        run(&[bytes(&msg), bytes(&bad), bytes(&pk)], &body, &[int(0)])
            .unwrap_or_else(|e| panic!("{} tampered: {e}", t["name"]));
        let long = [sig.clone(), vec![0]].concat();
        refused(run(&[bytes(&msg), bytes(&long), bytes(&pk)], &body, &[int(1)]), "over-long sig");
    }
}
