//! BN254 codegen -- BN254 elliptic curve field arithmetic and G1 point operations
//! for Bitcoin Script.
//!
//! Port of compilers/go/codegen/bn254.go (bn254.go only -- bn254_flat.go is a
//! Go-only optimization and is NOT ported).
//!
//! Follows the ec.rs / koalabear.rs pattern: self-contained module imported by
//! stack.rs. Uses a BN254Tracker (mirrors ECTracker) for named stack state
//! tracking with an alt-stack prime cache.
//!
//! BN254 parameters:
//!   Field prime: p = 21888242871839275222246405745257275088696311157297823662689037894645226208583
//!   Curve order: r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
//!   Curve:       y^2 = x^3 + 3
//!   Generator:   G1 = (1, 2)
//!
//! Point representation: 64 bytes (x[32] || y[32], big-endian unsigned).
//! Internal arithmetic uses Jacobian coordinates for scalar multiplication.

use num_bigint::BigInt;
use super::ec::emit_point_len_verify;
use super::stack::{PushValue, StackOp};

// ===========================================================================
// Constants
// ===========================================================================

/// BN254 field prime p in big-endian bytes.
/// p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
#[allow(dead_code)]
const BN254_FIELD_P_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
    0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d,
    0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

/// BN254 field prime p as a Bitcoin script number (little-endian sign-magnitude).
/// 32 bytes; MSB (0x30) has bit 7 clear so no sign byte is needed.
const BN254_FIELD_P_SCRIPT_NUM: [u8; 32] = [
    0x47, 0xfd, 0x7c, 0xd8, 0x16, 0x8c, 0x20, 0x3c,
    0x8d, 0xca, 0x71, 0x68, 0x91, 0x6a, 0x81, 0x97,
    0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8,
    0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
];

/// BN254 curve order r as a Bitcoin script number (little-endian sign-magnitude).
/// r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
/// 32 bytes; MSB (0x30) has bit 7 clear so no sign byte is needed.
const BN254_CURVE_R_SCRIPT_NUM: [u8; 32] = [
    0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43,
    0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33, 0x28,
    0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8,
    0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
];

/// p - 2 in big-endian bytes (for Fermat's little theorem modular inverse).
/// Only differs from p in the low byte (0x47 -> 0x45).
const BN254_FIELD_P_MINUS_2_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
    0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d,
    0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x45,
];

/// Test bit `i` of p - 2, where bit 0 is the LSB.
fn bn254_p_minus_2_bit(i: usize) -> bool {
    let byte_from_lsb = i / 8;
    let bit = i % 8;
    // BE array: byte at index (31 - byte_from_lsb) is the byte containing bit `i`.
    let byte_idx = 31 - byte_from_lsb;
    (BN254_FIELD_P_MINUS_2_BE[byte_idx] >> bit) & 1 == 1
}

/// BN254 curve order r as a `BigInt`.
fn bn254_curve_r() -> BigInt {
    BigInt::from_bytes_le(num_bigint::Sign::Plus, &BN254_CURVE_R_SCRIPT_NUM)
}

/// Collect ops into a Vec via closure.
fn collect_ops(f: impl FnOnce(&mut dyn FnMut(StackOp))) -> Vec<StackOp> {
    let mut ops = Vec::new();
    f(&mut |op| ops.push(op));
    ops
}

// ===========================================================================
// BN254Tracker -- named stack state tracker (mirrors ECTracker)
// ===========================================================================

pub(crate) struct BN254Tracker<'a> {
    pub(crate) nm: Vec<String>,
    pub(crate) e: &'a mut dyn FnMut(StackOp),
    pub(crate) prime_cache_active: bool,
}

#[allow(dead_code)]
impl<'a> BN254Tracker<'a> {
    pub(crate) fn new(init: &[&str], emit: &'a mut dyn FnMut(StackOp)) -> Self {
        BN254Tracker {
            nm: init.iter().map(|s| s.to_string()).collect(),
            e: emit,
            prime_cache_active: false,
        }
    }

    pub(crate) fn new_from_strings(init: &[String], emit: &'a mut dyn FnMut(StackOp)) -> Self {
        BN254Tracker {
            nm: init.to_vec(),
            e: emit,
            prime_cache_active: false,
        }
    }

    pub(crate) fn depth(&self) -> usize {
        self.nm.len()
    }

    pub(crate) fn find_depth(&self, name: &str) -> usize {
        for i in (0..self.nm.len()).rev() {
            if self.nm[i] == name {
                return self.nm.len() - 1 - i;
            }
        }
        panic!("BN254Tracker: '{}' not on stack {:?}", name, self.nm);
    }

    pub(crate) fn push_bytes(&mut self, n: &str, v: Vec<u8>) {
        (self.e)(StackOp::Push(PushValue::Bytes(v)));
        self.nm.push(n.to_string());
    }

    pub(crate) fn push_int(&mut self, n: &str, v: i128) {
        (self.e)(StackOp::Push(PushValue::Int(BigInt::from(v))));
        self.nm.push(n.to_string());
    }

    /// Push the BN254 field prime p as a script number.
    pub(crate) fn push_field_p(&mut self, n: &str) {
        self.push_bytes(n, BN254_FIELD_P_SCRIPT_NUM.to_vec());
    }

    /// Push the BN254 curve order r as a script number.
    ///
    /// Emitted as `PushValue::Int`, NOT `push_bytes`. The two encode to the
    /// identical 32 script-number bytes, but the Stack-IR tag is what the
    /// peephole chain-folding rule keys on: `PUSH(a) ADD PUSH(b) ADD ->
    /// PUSH(a+b) ADD` bails out on a raw-bytes push, so with `push_bytes` the
    /// ladder's `+r +r +r` stayed three separate adds while Go / TS / Python /
    /// Ruby (which all push r as an integer) folded it into a single `+3r`.
    /// That was a 67-byte cross-tier divergence in every `bn254G1ScalarMul`.
    pub(crate) fn push_curve_r(&mut self, n: &str) {
        (self.e)(StackOp::Push(PushValue::Int(bn254_curve_r())));
        self.nm.push(n.to_string());
    }

    pub(crate) fn dup(&mut self, n: &str) {
        (self.e)(StackOp::Dup);
        self.nm.push(n.to_string());
    }

    pub(crate) fn drop(&mut self) {
        (self.e)(StackOp::Drop);
        if !self.nm.is_empty() {
            self.nm.pop();
        }
    }

    pub(crate) fn nip(&mut self) {
        (self.e)(StackOp::Nip);
        let len = self.nm.len();
        if len >= 2 {
            self.nm.remove(len - 2);
        }
    }

    pub(crate) fn over(&mut self, n: &str) {
        (self.e)(StackOp::Over);
        self.nm.push(n.to_string());
    }

    pub(crate) fn swap(&mut self) {
        (self.e)(StackOp::Swap);
        let len = self.nm.len();
        if len >= 2 {
            self.nm.swap(len - 1, len - 2);
        }
    }

    pub(crate) fn rot(&mut self) {
        (self.e)(StackOp::Rot);
        let len = self.nm.len();
        if len >= 3 {
            let r = self.nm.remove(len - 3);
            self.nm.push(r);
        }
    }

    pub(crate) fn op(&mut self, code: &str) {
        (self.e)(StackOp::Opcode(code.into()));
    }

    pub(crate) fn roll(&mut self, d: usize) {
        if d == 0 {
            return;
        }
        if d == 1 {
            self.swap();
            return;
        }
        if d == 2 {
            self.rot();
            return;
        }
        (self.e)(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
        self.nm.push(String::new());
        (self.e)(StackOp::Roll { depth: d });
        self.nm.pop();
        let idx = self.nm.len() - 1 - d;
        let item = self.nm.remove(idx);
        self.nm.push(item);
    }

    pub(crate) fn pick(&mut self, d: usize, n: &str) {
        if d == 0 {
            self.dup(n);
            return;
        }
        if d == 1 {
            self.over(n);
            return;
        }
        (self.e)(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
        self.nm.push(String::new());
        (self.e)(StackOp::Pick { depth: d });
        self.nm.pop();
        self.nm.push(n.to_string());
    }

    pub(crate) fn to_top(&mut self, name: &str) {
        let d = self.find_depth(name);
        if d == 0 {
            return;
        }
        self.roll(d);
    }

    pub(crate) fn copy_to_top(&mut self, name: &str, n: &str) {
        let d = self.find_depth(name);
        self.pick(d, n);
    }

    pub(crate) fn to_alt(&mut self) {
        self.op("OP_TOALTSTACK");
        if !self.nm.is_empty() {
            self.nm.pop();
        }
    }

    pub(crate) fn from_alt(&mut self, n: &str) {
        self.op("OP_FROMALTSTACK");
        self.nm.push(n.to_string());
    }

    pub(crate) fn rename(&mut self, n: &str) {
        if let Some(last) = self.nm.last_mut() {
            *last = n.to_string();
        }
    }

    /// Emit raw opcodes; tracker only records net stack effect.
    pub(crate) fn raw_block(
        &mut self,
        consume: &[&str],
        produce: Option<&str>,
        f: impl FnOnce(&mut dyn FnMut(StackOp)),
    ) {
        for _ in consume {
            if !self.nm.is_empty() {
                self.nm.pop();
            }
        }
        f(self.e);
        if let Some(p) = produce {
            self.nm.push(p.to_string());
        }
    }

    /// Push the BN254 field prime onto the alt-stack for caching.
    /// Subsequent field-mod calls use OP_FROMALTSTACK/DUP/OP_TOALTSTACK
    /// instead of pushing the 34-byte prime literal every time.
    pub(crate) fn push_prime_cache(&mut self) {
        self.push_field_p("_pcache_p");
        self.op("OP_TOALTSTACK");
        if !self.nm.is_empty() {
            self.nm.pop();
        }
        self.prime_cache_active = true;
    }

    /// Remove the cached field prime from the alt-stack.
    pub(crate) fn pop_prime_cache(&mut self) {
        self.op("OP_FROMALTSTACK");
        self.nm.push("_pcache_cleanup".to_string());
        self.drop();
        self.prime_cache_active = false;
    }
}

// ===========================================================================
// Field arithmetic helpers
// ===========================================================================

/// bn254_field_mod: reduce TOS mod p, ensure non-negative.
/// Pattern: (a % p + p) % p
pub(crate) fn bn254_field_mod(t: &mut BN254Tracker, a_name: &str, result_name: &str) {
    t.to_top(a_name);
    let active = t.prime_cache_active;
    if active {
        t.raw_block(&[a_name], Some(result_name), |e| {
            e(StackOp::Opcode("OP_FROMALTSTACK".into()));
            e(StackOp::Opcode("OP_DUP".into()));
            e(StackOp::Opcode("OP_TOALTSTACK".into()));
            // [a, p] -> TUCK -> [p, a, p]
            e(StackOp::Opcode("OP_TUCK".into()));
            // [p, a, p] -> MOD -> [p, a%p]
            e(StackOp::Opcode("OP_MOD".into()));
            // [p, a%p] -> OVER -> [p, a%p, p]
            e(StackOp::Over);
            // [p, a%p, p] -> ADD -> [p, a%p+p]
            e(StackOp::Opcode("OP_ADD".into()));
            // [p, a%p+p] -> SWAP -> [a%p+p, p]
            e(StackOp::Swap);
            // [a%p+p, p] -> MOD -> [(a%p+p)%p]
            e(StackOp::Opcode("OP_MOD".into()));
        });
    } else {
        t.push_field_p("_fmod_p");
        t.raw_block(&[a_name, "_fmod_p"], Some(result_name), |e| {
            e(StackOp::Opcode("OP_TUCK".into()));
            e(StackOp::Opcode("OP_MOD".into()));
            e(StackOp::Over);
            e(StackOp::Opcode("OP_ADD".into()));
            e(StackOp::Swap);
            e(StackOp::Opcode("OP_MOD".into()));
        });
    }
}

/// bn254_field_mod_positive: reduce a non-negative value mod p using a single OP_MOD.
/// SAFETY: only use when the input is guaranteed non-negative.
pub(crate) fn bn254_field_mod_positive(
    t: &mut BN254Tracker,
    a_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    let active = t.prime_cache_active;
    if active {
        t.raw_block(&[a_name], Some(result_name), |e| {
            e(StackOp::Opcode("OP_FROMALTSTACK".into()));
            e(StackOp::Opcode("OP_DUP".into()));
            e(StackOp::Opcode("OP_TOALTSTACK".into()));
            // [a, p] -> a % p
            e(StackOp::Opcode("OP_MOD".into()));
        });
    } else {
        t.push_field_p("_fmodp_p");
        t.raw_block(&[a_name, "_fmodp_p"], Some(result_name), |e| {
            e(StackOp::Opcode("OP_MOD".into()));
        });
    }
}

/// bn254_field_add: (a + b) mod p.
pub(crate) fn bn254_field_add(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    t.raw_block(&[a_name, b_name], Some("_fadd_sum"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
    bn254_field_mod_positive(t, "_fadd_sum", result_name);
}

/// bn254_field_add_unreduced: a + b WITHOUT modular reduction.
#[allow(dead_code)]
pub(crate) fn bn254_field_add_unreduced(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    t.raw_block(&[a_name, b_name], Some(result_name), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
}

/// bn254_field_sub_unreduced: a - b WITHOUT modular reduction.
#[allow(dead_code)]
pub(crate) fn bn254_field_sub_unreduced(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    t.raw_block(&[a_name, b_name], Some(result_name), |e| {
        e(StackOp::Opcode("OP_SUB".into()));
    });
}

/// bn254_field_mul_unreduced: a * b WITHOUT modular reduction.
#[allow(dead_code)]
pub(crate) fn bn254_field_mul_unreduced(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    t.raw_block(&[a_name, b_name], Some(result_name), |e| {
        e(StackOp::Opcode("OP_MUL".into()));
    });
}

/// bn254_field_sub: (a - b) mod p (non-negative).
/// Pattern: (a - b + p) mod p.
pub(crate) fn bn254_field_sub(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    let active = t.prime_cache_active;
    if active {
        t.raw_block(&[a_name, b_name], Some(result_name), |e| {
            e(StackOp::Opcode("OP_SUB".into())); // [diff]
            e(StackOp::Opcode("OP_FROMALTSTACK".into()));
            e(StackOp::Opcode("OP_DUP".into()));
            e(StackOp::Opcode("OP_TOALTSTACK".into()));
            // [diff, p] -> TUCK -> [p, diff, p]
            e(StackOp::Opcode("OP_TUCK".into()));
            // [p, diff, p] -> ADD -> [p, diff+p]
            e(StackOp::Opcode("OP_ADD".into()));
            // [p, diff+p] -> SWAP -> [diff+p, p]
            e(StackOp::Swap);
            // [diff+p, p] -> MOD -> [(diff+p)%p]
            e(StackOp::Opcode("OP_MOD".into()));
        });
    } else {
        t.raw_block(&[a_name, b_name], Some("_fsub_diff"), |e| {
            e(StackOp::Opcode("OP_SUB".into()));
        });
        bn254_field_mod(t, "_fsub_diff", result_name);
    }
}

/// bn254_field_mul: (a * b) mod p.
pub(crate) fn bn254_field_mul(
    t: &mut BN254Tracker,
    a_name: &str,
    b_name: &str,
    result_name: &str,
) {
    t.to_top(a_name);
    t.to_top(b_name);
    t.raw_block(&[a_name, b_name], Some("_fmul_prod"), |e| {
        e(StackOp::Opcode("OP_MUL".into()));
    });
    bn254_field_mod_positive(t, "_fmul_prod", result_name);
}

/// bn254_field_sqr: (a * a) mod p.
pub(crate) fn bn254_field_sqr(t: &mut BN254Tracker, a_name: &str, result_name: &str) {
    t.copy_to_top(a_name, "_fsqr_copy");
    bn254_field_mul(t, a_name, "_fsqr_copy", result_name);
}

/// bn254_field_neg: (p - a) mod p.
pub(crate) fn bn254_field_neg(t: &mut BN254Tracker, a_name: &str, result_name: &str) {
    t.to_top(a_name);
    let active = t.prime_cache_active;
    if active {
        t.raw_block(&[a_name], Some(result_name), |e| {
            // [a]
            e(StackOp::Opcode("OP_FROMALTSTACK".into()));
            e(StackOp::Opcode("OP_DUP".into()));
            e(StackOp::Opcode("OP_TOALTSTACK".into()));
            // [a, p] -> DUP -> [a, p, p]
            e(StackOp::Opcode("OP_DUP".into()));
            // [a, p, p] -> ROT -> [p, p, a]
            e(StackOp::Rot);
            // [p, p, a] -> SUB -> [p, p-a]
            e(StackOp::Opcode("OP_SUB".into()));
            // [p, p-a] -> SWAP -> [p-a, p]
            e(StackOp::Swap);
            // [p-a, p] -> MOD -> [(p-a)%p]
            e(StackOp::Opcode("OP_MOD".into()));
        });
    } else {
        t.push_field_p("_fneg_p");
        t.raw_block(&[a_name, "_fneg_p"], Some(result_name), |e| {
            e(StackOp::Opcode("OP_DUP".into()));
            e(StackOp::Rot);
            e(StackOp::Opcode("OP_SUB".into()));
            e(StackOp::Swap);
            e(StackOp::Opcode("OP_MOD".into()));
        });
    }
}

/// bn254_field_mul_const: (a * c) mod p where c is a small positive constant.
pub(crate) fn bn254_field_mul_const(
    t: &mut BN254Tracker,
    a_name: &str,
    c: i64,
    result_name: &str,
) {
    t.to_top(a_name);
    t.raw_block(&[a_name], Some("_bn_mc"), |e| {
        if c == 2 {
            e(StackOp::Opcode("OP_2MUL".into()));
        } else {
            e(StackOp::Push(PushValue::Int(BigInt::from(c as i128))));
            e(StackOp::Opcode("OP_MUL".into()));
        }
    });
    bn254_field_mod_positive(t, "_bn_mc", result_name);
}

/// bn254_field_inv: a^(p-2) mod p via square-and-multiply (Fermat's little theorem).
///
/// BN254 p is a 254-bit prime, so p-2 is also 254 bits with MSB at bit 253.
/// Initializing result = a is equivalent to processing bit 253 with an empty
/// accumulator; then loop over bits 252 down to 0. 253 squarings + 109 multiplies.
pub(crate) fn bn254_field_inv(t: &mut BN254Tracker, a_name: &str, result_name: &str) {
    // result = a implicitly handles bit 253 (the MSB of p-2, always set)
    t.copy_to_top(a_name, "_inv_r");

    // Process bits 252 down to 0 (253 iterations, one squaring each)
    for i in (0..=252i32).rev() {
        // Always square
        bn254_field_sqr(t, "_inv_r", "_inv_r2");
        t.rename("_inv_r");

        // Multiply if bit is set
        if bn254_p_minus_2_bit(i as usize) {
            t.copy_to_top(a_name, "_inv_a");
            bn254_field_mul(t, "_inv_r", "_inv_a", "_inv_m");
            t.rename("_inv_r");
        }
    }

    // Clean up original input and rename result
    t.to_top(a_name);
    t.drop();
    t.to_top("_inv_r");
    t.rename(result_name);
}

// ===========================================================================
// Point decompose / compose
// ===========================================================================

/// Emit inline byte reversal for a 32-byte value on TOS.
fn emit_reverse_32(e: &mut dyn FnMut(StackOp)) {
    // Push empty accumulator, swap with data
    e(StackOp::Opcode("OP_0".into()));
    e(StackOp::Swap);
    // 32 iterations: peel first byte, prepend to accumulator
    for _i in 0..32 {
        e(StackOp::Push(PushValue::Int(BigInt::from(1))));
        e(StackOp::Opcode("OP_SPLIT".into()));
        e(StackOp::Rot);
        e(StackOp::Rot);
        e(StackOp::Swap);
        e(StackOp::Opcode("OP_CAT".into()));
        e(StackOp::Swap);
    }
    e(StackOp::Drop);
}

/// bn254_decompose_point: decompose a 64-byte Point into (x_num, y_num) on stack.
/// Consumes pointName, produces xName and yName.
pub(crate) fn bn254_decompose_point(
    t: &mut BN254Tracker,
    point_name: &str,
    x_name: &str,
    y_name: &str,
) {
    t.to_top(point_name);
    // R-141: gate the WIDTH here, so every consumer that decomposes a BN254
    // Point inherits the check -- the same placement CL-BUG-095 chose for
    // ec_decompose_point. Without it OP_SPLIT at 32 discards whatever follows
    // byte 64, so `bn254G1OnCurve(G || 0xff)` returned TRUE. ABORTING form:
    // emit_bn254_g1_on_curve must stay TOTAL, so it clamps and flags the length
    // BEFORE calling this, exactly as emit_ec_on_curve does.
    t.raw_block(&[point_name], None, |e| {
        emit_point_len_verify(e, 64);
        e(StackOp::Push(PushValue::Int(BigInt::from(32))));
        e(StackOp::Opcode("OP_SPLIT".into()));
    });
    // Manually track the two new items
    t.nm.push("_dp_xb".to_string());
    t.nm.push("_dp_yb".to_string());

    // Convert y_bytes (on top) to num
    t.raw_block(&["_dp_yb"], Some(y_name), |e| {
        emit_reverse_32(e);
        e(StackOp::Push(PushValue::Bytes(vec![0x00])));
        e(StackOp::Opcode("OP_CAT".into()));
        e(StackOp::Opcode("OP_BIN2NUM".into()));
    });

    // Convert x_bytes to num
    t.to_top("_dp_xb");
    t.raw_block(&["_dp_xb"], Some(x_name), |e| {
        emit_reverse_32(e);
        e(StackOp::Push(PushValue::Bytes(vec![0x00])));
        e(StackOp::Opcode("OP_CAT".into()));
        e(StackOp::Opcode("OP_BIN2NUM".into()));
    });

    // Stack: [yName, xName] -- swap to standard order [xName, yName]
    t.swap();
}

/// bn254_compose_point: composes (x_num, y_num) into a 64-byte Point.
pub(crate) fn bn254_compose_point(
    t: &mut BN254Tracker,
    x_name: &str,
    y_name: &str,
    result_name: &str,
) {
    // Convert x to 32-byte big-endian
    t.to_top(x_name);
    t.raw_block(&[x_name], Some("_cp_xb"), |e| {
        e(StackOp::Push(PushValue::Int(BigInt::from(33))));
        e(StackOp::Opcode("OP_NUM2BIN".into()));
        // Drop the sign byte (last byte) -- split at 32, keep left
        e(StackOp::Push(PushValue::Int(BigInt::from(32))));
        e(StackOp::Opcode("OP_SPLIT".into()));
        e(StackOp::Drop);
        emit_reverse_32(e);
    });

    // Convert y to 32-byte big-endian
    t.to_top(y_name);
    t.raw_block(&[y_name], Some("_cp_yb"), |e| {
        e(StackOp::Push(PushValue::Int(BigInt::from(33))));
        e(StackOp::Opcode("OP_NUM2BIN".into()));
        e(StackOp::Push(PushValue::Int(BigInt::from(32))));
        e(StackOp::Opcode("OP_SPLIT".into()));
        e(StackOp::Drop);
        emit_reverse_32(e);
    });

    // Cat: x_be || y_be (x is below y after the two to_top calls)
    t.to_top("_cp_xb");
    t.to_top("_cp_yb");
    t.raw_block(&["_cp_xb", "_cp_yb"], Some(result_name), |e| {
        e(StackOp::Opcode("OP_CAT".into()));
    });
}

// ===========================================================================
// Point at infinity for the bn254G1Add builtin
// ===========================================================================

/// bn254_g1_infinity_flag: computes `_notinf`, 0 exactly when P == -Q and 1
/// otherwise, from px/py/qx/qy WITHOUT consuming them. Call it before
/// bn254_g1_affine_add; apply the result with bn254_g1_mask_infinity after.
///
/// P + (-P) is the point at infinity, which affine x||y cannot represent. This
/// codegen already has an encoding for O -- the ALL-ZERO blob, which is what
/// bn254G1ScalarMul returns for k = 0 mod r and what secp256k1 (ec_affine_add)
/// and both NIST curves (c_affine_add) return for their own P + (-P).
/// bn254G1Add is a general contract-callable builtin, so it owes callers the
/// same answer rather than the off-curve blob the unified slope produces there
/// (py + qy == 0 and bn254_field_inv is Fermat, so inv(0) = 0). O is not on
/// the curve (0^2 != 0^3 + 3), so the documented assert(bn254G1OnCurve(r))
/// idiom still rejects the result.
///
/// THE PREDICATE IS px == qx AND py != qy, NOT a zero denominator. BN254 has
/// j-invariant 0 with p = 1 mod 3, so F_p holds a primitive cube root of unity
/// w and Q = (w*px, -py) is an ordinary point that also zeroes py + qy while
/// P + Q is an ordinary point, not O. Masking on the denominator would answer
/// "infinity" there: plausible and wrong -- the exact failure mode 03f50d48
/// introduced on the NIST curves and f16790a9 had to undo. Testing px == qx
/// ALONE would be wrong in the other direction: it would swallow doubling.
///
/// Deliberately NOT inside bn254_g1_affine_add: the Groth16 MSM bind shares
/// that helper to accumulate vk_x against a witness-supplied point and keeps
/// its fail-closed behaviour and its bytes unchanged.
///
/// Byte-identical to `bn254G1InfinityFlag` in compilers/go/codegen/bn254.go.
pub(crate) fn bn254_g1_infinity_flag(t: &mut BN254Tracker) {
    t.copy_to_top("px", "_inf_px");
    t.copy_to_top("qx", "_inf_qx");
    t.raw_block(&["_inf_px", "_inf_qx"], Some("_xeq"), |e| {
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
    });
    t.copy_to_top("py", "_inf_py");
    t.copy_to_top("qy", "_inf_qy");
    t.raw_block(&["_inf_py", "_inf_qy"], Some("_yeq"), |e| {
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
    });
    // cond = xeq AND yeq: 1 when doubling.
    t.copy_to_top("_xeq", "_xeq_c");
    t.to_top("_yeq");
    t.raw_block(&["_xeq_c", "_yeq"], Some("_cond"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });
    // notinf = NOT(xeq - cond): xeq - cond is 1 exactly when px == qx and the
    // points are not equal, i.e. exactly the P == -Q case.
    t.to_top("_xeq");
    t.to_top("_cond");
    t.raw_block(&["_xeq", "_cond"], Some("_notinf"), |e| {
        e(StackOp::Opcode("OP_SUB".into()));
        e(StackOp::Opcode("OP_NOT".into()));
    });
}

/// bn254_g1_omega_collision_verify -- F-091: abort when py + qy == 0 mod p
/// while px != qx, reading px/py/qx/qy WITHOUT consuming them.
///
/// That input is not P == -Q: it is the omega-partner pair Q = (w*px, -py) or
/// (w^2*px, -py), w a primitive cube root of unity. The unified slope is 0/0,
/// Fermat gives inv(0) = 0, and bn254_g1_affine_add returns (-(px+qx), -py) --
/// ON the curve and NOT P + Q, so assert(bn254G1OnCurve(r)) cannot catch it.
/// Fail closed instead. The condition is (py + qy mod p != 0) OR (px == qx),
/// so general addition, doubling and P == -Q keep their answers. O + Q and
/// Q + O pass too (y == 0 only at O) and bn254_g1_save_identity_sum answers
/// them. Builtin entry point only: the Groth16 MSM path keeps its bytes.
///
/// Byte-identical to `bn254G1OmegaCollisionVerify` in compilers/go/codegen/bn254.go.
pub(crate) fn bn254_g1_omega_collision_verify(t: &mut BN254Tracker) {
    t.copy_to_top("px", "_om_px");
    t.copy_to_top("qx", "_om_qx");
    t.raw_block(&["_om_px", "_om_qx"], Some("_om_xeq"), |e| {
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
    });
    t.copy_to_top("py", "_om_py");
    t.copy_to_top("qy", "_om_qy");
    bn254_field_add(t, "_om_py", "_om_qy", "_om_den");
    t.raw_block(&["_om_xeq", "_om_den"], None, |e| {
        e(StackOp::Opcode("OP_BOOLOR".into()));
        e(StackOp::Opcode("OP_VERIFY".into()));
    });
}

/// bn254_g1_mask_infinity: zeroes rx and ry when `_notinf` is 0, consuming it.
///
/// The mask is a bare OP_MUL with no reduction: rx, ry are already in [0, p)
/// and notinf is 0 or 1, so the product is canonical either way.
pub(crate) fn bn254_g1_mask_infinity(t: &mut BN254Tracker) {
    t.to_top("rx");
    t.copy_to_top("_notinf", "_notinf_x");
    t.raw_block(&["rx", "_notinf_x"], Some("rx"), |e| {
        e(StackOp::Opcode("OP_MUL".into()));
    });
    t.to_top("ry");
    t.to_top("_notinf");
    t.raw_block(&["ry", "_notinf"], Some("ry"), |e| {
        e(StackOp::Opcode("OP_MUL".into()));
    });
}

/// F-0084: the point at infinity as an OPERAND of the bn254G1Add builtin.
/// Reads px/py/qx/qy WITHOUT consuming them. Runs after the infinity flag and
/// before the affine add, which consumes them.
///
/// O is the all-zero blob, and this codegen produces it itself (P + (-P), and
/// bn254G1ScalarMul for k = 0 mod r). The unified slope has no case for it: O + Q
/// gave a point that is not on the curve. The coordinates of O are 0, so when an
/// operand is O the plain integer sum (px + qx, py + qy) IS the other operand,
/// already in [0, p); O + O gives O.
///
/// _bothfin = (px OR py) AND (qx OR qy); _idx and _idy hold that sum if
/// _bothfin is 0, else 0; _notinf is ANDed with _bothfin, so the infinity mask
/// drops the slope result and exactly one term is nonzero.
///
/// Builtin entry point only: the Groth16 MSM path keeps its bytes.
/// Byte-identical to `bn254G1SaveIdentitySum` in compilers/go/codegen/bn254.go.
pub(crate) fn bn254_g1_save_identity_sum(t: &mut BN254Tracker) {
    t.copy_to_top("px", "_id_px");
    t.copy_to_top("py", "_id_py");
    t.raw_block(&["_id_px", "_id_py"], Some("_pfin"), |e| {
        e(StackOp::Opcode("OP_BOOLOR".into()));
    });
    t.copy_to_top("qx", "_id_qx");
    t.copy_to_top("qy", "_id_qy");
    t.raw_block(&["_id_qx", "_id_qy"], Some("_qfin"), |e| {
        e(StackOp::Opcode("OP_BOOLOR".into()));
    });
    t.raw_block(&["_pfin", "_qfin"], Some("_bothfin"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });
    for (p_name, q_name, result_name) in [("px", "qx", "_idx"), ("py", "qy", "_idy")] {
        t.copy_to_top(p_name, "_id_p");
        t.copy_to_top(q_name, "_id_q");
        t.raw_block(&["_id_p", "_id_q"], Some("_id_sum"), |e| {
            e(StackOp::Opcode("OP_ADD".into()));
        });
        t.copy_to_top("_bothfin", "_id_bf");
        t.raw_block(&["_id_sum", "_id_bf"], Some(result_name), |e| {
            e(StackOp::Opcode("OP_NOT".into()));
            e(StackOp::Opcode("OP_MUL".into()));
        });
    }
    t.to_top("_notinf");
    t.to_top("_bothfin");
    t.raw_block(&["_notinf", "_bothfin"], Some("_notinf"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });
}

/// Adds the values the identity sum saved to rx and ry, consuming them. Runs
/// after the infinity mask. No reduction: one term of each sum is 0 and the other
/// is in [0, p). Byte-identical to `bn254G1AddIdentitySum` in
/// compilers/go/codegen/bn254.go.
pub(crate) fn bn254_g1_add_identity_sum(t: &mut BN254Tracker) {
    t.to_top("rx");
    t.to_top("_idx");
    t.raw_block(&["rx", "_idx"], Some("rx"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
    t.to_top("ry");
    t.to_top("_idy");
    t.raw_block(&["ry", "_idy"], Some("ry"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
}

// ===========================================================================
// Affine point addition (for bn254G1Add)
// ===========================================================================

/// bn254_g1_affine_add: affine point addition on BN254 G1.
/// Expects px, py, qx, qy on tracker. Produces rx, ry. Consumes all four inputs.
///
/// Uses the unified slope formula
///
/// ```text
/// s = (px^2 + px*qx + qx^2) / (py + qy)
/// ```
///
/// which works for both the addition case (P != Q) and the doubling case
/// (P == Q) on y^2 = x^3 + b.
pub(crate) fn bn254_g1_affine_add(t: &mut BN254Tracker) {
    // s_num = px^2 + px*qx + qx^2
    t.copy_to_top("px", "_px_sq_in");
    bn254_field_sqr(t, "_px_sq_in", "_px_sq");
    t.copy_to_top("px", "_px_m");
    t.copy_to_top("qx", "_qx_m");
    bn254_field_mul(t, "_px_m", "_qx_m", "_px_qx");
    t.copy_to_top("qx", "_qx_sq_in");
    bn254_field_sqr(t, "_qx_sq_in", "_qx_sq");
    bn254_field_add(t, "_px_sq", "_px_qx", "_s_num_tmp");
    bn254_field_add(t, "_s_num_tmp", "_qx_sq", "_s_num");

    // s_den = py + qy
    t.copy_to_top("py", "_py_a");
    t.copy_to_top("qy", "_qy_a");
    bn254_field_add(t, "_py_a", "_qy_a", "_s_den");

    // s = s_num / s_den mod p
    bn254_field_inv(t, "_s_den", "_s_den_inv");
    bn254_field_mul(t, "_s_num", "_s_den_inv", "_s");

    // rx = s^2 - px - qx mod p
    t.copy_to_top("_s", "_s_keep");
    bn254_field_sqr(t, "_s", "_s2");
    t.copy_to_top("px", "_px2");
    bn254_field_sub(t, "_s2", "_px2", "_rx1");
    t.copy_to_top("qx", "_qx2");
    bn254_field_sub(t, "_rx1", "_qx2", "rx");

    // ry = s * (px - rx) - py mod p
    t.copy_to_top("px", "_px3");
    t.copy_to_top("rx", "_rx2");
    bn254_field_sub(t, "_px3", "_rx2", "_px_rx");
    bn254_field_mul(t, "_s_keep", "_px_rx", "_s_px_rx");
    t.copy_to_top("py", "_py2");
    bn254_field_sub(t, "_s_px_rx", "_py2", "ry");

    // Clean up original points
    t.to_top("px"); t.drop();
    t.to_top("py"); t.drop();
    t.to_top("qx"); t.drop();
    t.to_top("qy"); t.drop();
}

// ===========================================================================
// Jacobian point operations (for bn254G1ScalarMul)
// ===========================================================================

/// bn254_g1_jacobian_double: Jacobian point doubling (a=0 for BN254).
/// Expects jx, jy, jz on tracker. Replaces with updated values.
pub(crate) fn bn254_g1_jacobian_double(t: &mut BN254Tracker) {
    // Save copies of jx, jy, jz for later use
    t.copy_to_top("jy", "_jy_save");
    t.copy_to_top("jx", "_jx_save");
    t.copy_to_top("jz", "_jz_save");

    // A = jy^2
    bn254_field_sqr(t, "jy", "_A");

    // B = 4 * jx * A
    t.copy_to_top("_A", "_A_save");
    bn254_field_mul(t, "jx", "_A", "_xA");
    t.push_int("_four", 4);
    bn254_field_mul(t, "_xA", "_four", "_B");

    // C = 8 * A^2
    bn254_field_sqr(t, "_A_save", "_A2");
    t.push_int("_eight", 8);
    bn254_field_mul(t, "_A2", "_eight", "_C");

    // D = 3 * X^2
    bn254_field_sqr(t, "_jx_save", "_x2");
    t.push_int("_three", 3);
    bn254_field_mul(t, "_x2", "_three", "_D");

    // nx = D^2 - 2*B
    t.copy_to_top("_D", "_D_save");
    t.copy_to_top("_B", "_B_save");
    bn254_field_sqr(t, "_D", "_D2");
    t.copy_to_top("_B", "_B1");
    bn254_field_mul_const(t, "_B1", 2, "_2B");
    bn254_field_sub(t, "_D2", "_2B", "_nx");

    // ny = D*(B - nx) - C
    t.copy_to_top("_nx", "_nx_copy");
    bn254_field_sub(t, "_B_save", "_nx_copy", "_B_nx");
    bn254_field_mul(t, "_D_save", "_B_nx", "_D_B_nx");
    bn254_field_sub(t, "_D_B_nx", "_C", "_ny");

    // nz = 2 * Y * Z
    bn254_field_mul(t, "_jy_save", "_jz_save", "_yz");
    bn254_field_mul_const(t, "_yz", 2, "_nz");

    // Clean up leftovers: _B and old jz
    t.to_top("_B"); t.drop();
    t.to_top("jz"); t.drop();
    t.to_top("_nx"); t.rename("jx");
    t.to_top("_ny"); t.rename("jy");
    t.to_top("_nz"); t.rename("jz");
}

/// bn254_g1_jacobian_to_affine: Jacobian -> Affine conversion.
/// Consumes jx, jy, jz; produces rxName, ryName.
pub(crate) fn bn254_g1_jacobian_to_affine(
    t: &mut BN254Tracker,
    rx_name: &str,
    ry_name: &str,
) {
    bn254_field_inv(t, "jz", "_zinv");
    t.copy_to_top("_zinv", "_zinv_keep");
    bn254_field_sqr(t, "_zinv", "_zinv2");
    t.copy_to_top("_zinv2", "_zinv2_keep");
    bn254_field_mul(t, "_zinv_keep", "_zinv2", "_zinv3");
    bn254_field_mul(t, "jx", "_zinv2_keep", rx_name);
    bn254_field_mul(t, "jy", "_zinv3", ry_name);
}

// ===========================================================================
// Jacobian mixed addition (P_jacobian + Q_affine)
// ===========================================================================

/// bn254_build_jacobian_add_affine_standard: emits the standard Jacobian mixed-add
/// sequence assuming the doubling case has already been excluded by the caller.
///
/// Consumes jx, jy, jz on the tracker (the affine base point ax, ay is read
/// via copy-to-top) and produces replacement jx, jy, jz.
///
/// WARNING: this function fails (H = 0 in the chord formula) when the
/// Jacobian accumulator equals the affine base point in affine form.
fn bn254_build_jacobian_add_affine_standard(it: &mut BN254Tracker) {
    // Save copies of values that get consumed but are needed later
    it.copy_to_top("jz", "_jz_for_z1cu"); // consumed by Z1sq, needed for Z1cu
    it.copy_to_top("jz", "_jz_for_z3");   // needed for Z3
    it.copy_to_top("jy", "_jy_for_y3");   // consumed by R, needed for Y3
    it.copy_to_top("jx", "_jx_for_u1h2"); // consumed by H, needed for U1H2

    // Z1sq = jz^2
    bn254_field_sqr(it, "jz", "_Z1sq");

    // Z1cu = _jz_for_z1cu * Z1sq (copy Z1sq for U2)
    it.copy_to_top("_Z1sq", "_Z1sq_for_u2");
    bn254_field_mul(it, "_jz_for_z1cu", "_Z1sq", "_Z1cu");

    // U2 = ax * Z1sq_for_u2
    it.copy_to_top("ax", "_ax_c");
    bn254_field_mul(it, "_ax_c", "_Z1sq_for_u2", "_U2");

    // S2 = ay * Z1cu
    it.copy_to_top("ay", "_ay_c");
    bn254_field_mul(it, "_ay_c", "_Z1cu", "_S2");

    // H = U2 - jx
    bn254_field_sub(it, "_U2", "jx", "_H");

    // R = S2 - jy
    bn254_field_sub(it, "_S2", "jy", "_R");

    // Save copies of H
    it.copy_to_top("_H", "_H_for_h3");
    it.copy_to_top("_H", "_H_for_z3");

    // H2 = H^2
    bn254_field_sqr(it, "_H", "_H2");

    // Save H2 for U1H2
    it.copy_to_top("_H2", "_H2_for_u1h2");

    // H3 = H_for_h3 * H2
    bn254_field_mul(it, "_H_for_h3", "_H2", "_H3");

    // U1H2 = _jx_for_u1h2 * H2_for_u1h2
    bn254_field_mul(it, "_jx_for_u1h2", "_H2_for_u1h2", "_U1H2");

    // Save R, U1H2, H3 for Y3 computation
    it.copy_to_top("_R", "_R_for_y3");
    it.copy_to_top("_U1H2", "_U1H2_for_y3");
    it.copy_to_top("_H3", "_H3_for_y3");

    // X3 = R^2 - H3 - 2*U1H2
    bn254_field_sqr(it, "_R", "_R2");
    bn254_field_sub(it, "_R2", "_H3", "_x3_tmp");
    bn254_field_mul_const(it, "_U1H2", 2, "_2U1H2");
    bn254_field_sub(it, "_x3_tmp", "_2U1H2", "_X3");

    // Y3 = R_for_y3*(U1H2_for_y3 - X3) - jy_for_y3*H3_for_y3
    it.copy_to_top("_X3", "_X3_c");
    bn254_field_sub(it, "_U1H2_for_y3", "_X3_c", "_u_minus_x");
    bn254_field_mul(it, "_R_for_y3", "_u_minus_x", "_r_tmp");
    bn254_field_mul(it, "_jy_for_y3", "_H3_for_y3", "_jy_h3");
    bn254_field_sub(it, "_r_tmp", "_jy_h3", "_Y3");

    // Z3 = _jz_for_z3 * _H_for_z3
    bn254_field_mul(it, "_jz_for_z3", "_H_for_z3", "_Z3");

    // Rename results to jx/jy/jz
    it.to_top("_X3"); it.rename("jx");
    it.to_top("_Y3"); it.rename("jy");
    it.to_top("_Z3"); it.rename("jz");
}

/// bn254_build_jacobian_add_affine_inline: doubling-safe wrapper around the
/// standard mixed-add. Checks H == 0 at runtime and branches to Jacobian
/// doubling on the accumulator when the mixed-add would otherwise divide by zero.
///
/// Stack layout: [..., ax, ay, _k, jx, jy, jz]
/// After:        [..., ax, ay, _k, jx', jy', jz']
fn bn254_build_jacobian_add_affine_inline(
    e: &mut dyn FnMut(StackOp),
    t: &BN254Tracker,
    strict: bool,
) {
    // Create inner tracker with cloned stack state
    let cloned_nm: Vec<String> = t.nm.clone();
    let mut it = BN254Tracker::new_from_strings(&cloned_nm, e);
    // Propagate prime cache state: the cached prime on the alt-stack is
    // accessible within OP_IF branches since alt-stack persists across
    // IF/ELSE/ENDIF boundaries.
    it.prime_cache_active = t.prime_cache_active;

    // ------------------------------------------------------------------
    // Doubling-case detection: H = ax*jz^2 - jx == 0 ?
    // ------------------------------------------------------------------
    // Compute U2 = ax * jz^2 without consuming jx, jy, or jz, then
    // compare against a fresh copy of jx. Consumes only the copies.
    it.copy_to_top("jz", "_jz_chk_in");
    bn254_field_sqr(&mut it, "_jz_chk_in", "_jz_chk_sq");
    if strict {
        // Z1sq is consumed by U2 below; keep a copy for Z1cu.
        it.copy_to_top("_jz_chk_sq", "_jz_chk_sq_keep");
    }
    it.copy_to_top("ax", "_ax_chk_copy");
    bn254_field_mul(&mut it, "_ax_chk_copy", "_jz_chk_sq", "_u2_chk");
    it.copy_to_top("jx", "_jx_chk_copy");
    it.raw_block(&["_u2_chk", "_jx_chk_copy"], Some("_h_is_zero"), |e| {
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
    });

    let mut cond_name = "_h_is_zero";
    if strict {
        // R = ay*jz^3 - jy == 0 ? Only H == 0 AND R == 0 means the two
        // operands are the SAME point; H == 0 with R != 0 means they are
        // negatives, whose sum is O -- and the standard mixed-add already
        // answers that correctly, with Z3 = jz*H = 0 flowing through the
        // Fermat inverse to the all-zero point.
        it.copy_to_top("jz", "_jz_chk_for_cu");
        bn254_field_mul(&mut it, "_jz_chk_for_cu", "_jz_chk_sq_keep", "_z1cu_chk");
        it.copy_to_top("ay", "_ay_chk_copy");
        bn254_field_mul(&mut it, "_ay_chk_copy", "_z1cu_chk", "_s2_chk");
        it.copy_to_top("jy", "_jy_chk_copy");
        it.raw_block(&["_s2_chk", "_jy_chk_copy"], Some("_r_is_zero"), |e| {
            e(StackOp::Opcode("OP_NUMEQUAL".into()));
        });
        it.to_top("_h_is_zero");
        it.to_top("_r_is_zero");
        it.raw_block(&["_h_is_zero", "_r_is_zero"], Some("_dbl_cond"), |e| {
            e(StackOp::Opcode("OP_BOOLAND".into()));
        });
        cond_name = "_dbl_cond";
    }

    // Move the condition to top so OP_IF can consume it.
    it.to_top(cond_name);
    it.nm.pop(); // consumed by IF

    // ------------------------------------------------------------------
    // Gather doubling-branch ops
    // ------------------------------------------------------------------
    let doubling_nm = it.nm.clone();
    let doubling_ops = {
        let mut ops: Vec<StackOp> = Vec::new();
        {
            let mut doubling_emit = |op: StackOp| ops.push(op);
            let mut doubling_tracker = BN254Tracker::new_from_strings(&doubling_nm, &mut doubling_emit);
            doubling_tracker.prime_cache_active = it.prime_cache_active;
            bn254_g1_jacobian_double(&mut doubling_tracker);
        }
        ops
    };

    // ------------------------------------------------------------------
    // Gather standard-add-branch ops
    // ------------------------------------------------------------------
    let add_nm = it.nm.clone();
    let (add_ops, final_nm) = {
        let mut ops: Vec<StackOp> = Vec::new();
        let final_nm;
        {
            let mut add_emit = |op: StackOp| ops.push(op);
            let mut add_tracker = BN254Tracker::new_from_strings(&add_nm, &mut add_emit);
            add_tracker.prime_cache_active = it.prime_cache_active;
            bn254_build_jacobian_add_affine_standard(&mut add_tracker);
            final_nm = add_tracker.nm.clone();
        }
        (ops, final_nm)
    };

    // Both branches leave (jx, jy, jz) replacing the originals with the
    // same stack layout.
    (it.e)(StackOp::If {
        then_ops: doubling_ops,
        else_ops: add_ops,
        then_locs: Vec::new(),
        else_locs: Vec::new(),
    });
    it.nm = final_nm;
}

// ===========================================================================
// G1 point negation
// ===========================================================================

/// bn254_g1_negate: negates a point: (x, p - y).
pub(crate) fn bn254_g1_negate(t: &mut BN254Tracker, point_name: &str, result_name: &str) {
    bn254_decompose_point(t, point_name, "_nx", "_ny");
    // R-141: bn254_compose_point below is documented as requiring [0, p-1] and
    // does not check, so without this the negation of a non-canonical point
    // re-emitted its x half verbatim -- a value builtin PRODUCING a blob that
    // is not a point.
    bn254_emit_coord_canon_verify(t, "_nx", "_ny");
    // Use bn254_field_neg which already handles prime caching
    bn254_field_neg(t, "_ny", "_neg_y");
    bn254_compose_point(t, "_nx", "_neg_y", result_name);
}

// ===========================================================================
// Public emit functions -- entry points called from stack.rs
// ===========================================================================

/// bn254_emit_field_canon_verify -- F-196: every operand of the five public
/// BN254 scalar-field entry points must BE a field element, aborting form.
/// Port of Go's bn254EmitFieldCanonVerify (the R-119 gate for this field):
/// before it, bn254FieldAdd(-1, 0) returned -1 through the bare-OP_MOD
/// reduction, and p was accepted as a second spelling of 0. Emitted before
/// push_prime_cache.
fn bn254_emit_field_canon_verify(t: &mut BN254Tracker, names: &[&str]) {
    for n in names {
        t.copy_to_top(n, "_bn_fcv");
        t.push_int("_bn_fcv_lo", 0);
        t.push_field_p("_bn_fcv_p");
        t.raw_block(&["_bn_fcv", "_bn_fcv_lo", "_bn_fcv_p"], None, |e| {
            e(StackOp::Opcode("OP_WITHIN".into()));
            e(StackOp::Opcode("OP_VERIFY".into()));
        });
    }
}

/// emit_bn254_field_add: BN254 field addition.
/// Stack in: [..., a, b] (b on top)
/// Stack out: [..., (a + b) mod p]
pub fn emit_bn254_field_add(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["a", "b"], emit);
    bn254_emit_field_canon_verify(&mut t, &["a", "b"]);
    t.push_prime_cache();
    bn254_field_add(&mut t, "a", "b", "result");
    t.pop_prime_cache();
}

/// emit_bn254_field_sub: BN254 field subtraction.
/// Stack in: [..., a, b] (b on top)
/// Stack out: [..., (a - b) mod p]
pub fn emit_bn254_field_sub(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["a", "b"], emit);
    bn254_emit_field_canon_verify(&mut t, &["a", "b"]);
    t.push_prime_cache();
    bn254_field_sub(&mut t, "a", "b", "result");
    t.pop_prime_cache();
}

/// emit_bn254_field_mul: BN254 field multiplication.
/// Stack in: [..., a, b] (b on top)
/// Stack out: [..., (a * b) mod p]
pub fn emit_bn254_field_mul(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["a", "b"], emit);
    bn254_emit_field_canon_verify(&mut t, &["a", "b"]);
    t.push_prime_cache();
    bn254_field_mul(&mut t, "a", "b", "result");
    t.pop_prime_cache();
}

/// emit_bn254_field_inv: BN254 field multiplicative inverse.
/// Stack in: [..., a]
/// Stack out: [..., a^(p-2) mod p]
pub fn emit_bn254_field_inv(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["a"], emit);
    bn254_emit_field_canon_verify(&mut t, &["a"]);
    t.push_prime_cache();
    bn254_field_inv(&mut t, "a", "result");
    t.pop_prime_cache();
}

/// emit_bn254_field_neg: BN254 field negation.
/// Stack in: [..., a]
/// Stack out: [..., (p - a) mod p]
pub fn emit_bn254_field_neg(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["a"], emit);
    bn254_emit_field_canon_verify(&mut t, &["a"]);
    t.push_prime_cache();
    bn254_field_neg(&mut t, "a", "result");
    t.pop_prime_cache();
}

/// bn254_emit_point_length_gate -- R-141, CLAMPING form, the BN254 twin of
/// `emit_point_length_gate` in ec.rs. Leaves [flag, clamped] on the tracker.
/// Used by `emit_bn254_g1_on_curve`, whose job is to answer "is this an
/// acceptable point?" over untrusted bytes: for a wrong-length blob the correct
/// answer is FALSE, not an aborted script.
fn bn254_emit_point_length_gate(t: &mut BN254Tracker, name: &str, want: usize, flag_name: &str) {
    t.to_top(name);
    t.raw_block(&[name], None, |e| {
        e(StackOp::Opcode("OP_SIZE".into()));
        e(StackOp::Push(PushValue::Int(BigInt::from(want))));
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
        e(StackOp::Swap);
        e(StackOp::Push(PushValue::Bytes(vec![0u8; want])));
        e(StackOp::Opcode("OP_CAT".into()));
        e(StackOp::Push(PushValue::Int(BigInt::from(want))));
        e(StackOp::Opcode("OP_SPLIT".into()));
        e(StackOp::Drop);
    });
    t.nm.push(flag_name.to_string());
    t.nm.push(name.to_string());
}

/// bn254_emit_coord_canon_verify -- R-141: a BN254 G1 Point's two coordinates
/// must be FIELD ELEMENTS, aborting form. The direct analogue of
/// `emit_coord_canon_verify` (R-117), with the placement decision re-derived
/// for this curve rather than copied.
///
/// `bn254_decompose_point` BIN2NUMs each half as an UNSIGNED integer, so any
/// value that fits 32 bytes is accepted. On BN254 that is wider than on
/// secp256k1: p is ~2^253.6, so `x + p < 2^256` for EVERY x < p -- the alias
/// exists for every point on the curve. Measured on the go-sdk interpreter
/// before this gate, with G = (1, 2):
///
/// ```text
/// bn254G1OnCurve(G)          -> 1
/// bn254G1OnCurve((1+p) || 2) -> 1
/// bn254G1OnCurve(1 || (2+p)) -> 1
/// bn254G1OnCurve(G || 0xff)  -> 1
/// ```
///
/// WHY THE VALUE BUILTINS ABORT. Unlike secp256k1's affine_add, BN254's adder
/// is NOT fooled into a wrong answer by the alias -- measured,
/// `bn254G1Add(G, (1+p)||2)` returns the correct 2G, because
/// `bn254_g1_infinity_flag` reduces before it compares. The reason is
/// different: `bn254_compose_point`'s own contract says callers must supply
/// [0, p-1] and that it does not check, and `bn254_g1_negate` handed it the RAW
/// decomposed x -- a value builtin PRODUCING something that is not a point.
///
/// Deliberately NOT folded into `bn254_decompose_point`, for R-117's reason:
/// that helper also runs inside `emit_bn254_g1_on_curve`, which must return
/// FALSE rather than abort, and inside the Groth16 / pairing preambles.
fn bn254_emit_coord_canon_verify(t: &mut BN254Tracker, x_name: &str, y_name: &str) {
    t.copy_to_top(x_name, "_cc_x");
    t.push_field_p("_cc_px");
    t.raw_block(&["_cc_x", "_cc_px"], Some("_cc_xok"), |e| {
        e(StackOp::Opcode("OP_LESSTHAN".into()));
    });
    t.copy_to_top(y_name, "_cc_y");
    t.push_field_p("_cc_py");
    t.raw_block(&["_cc_y", "_cc_py"], Some("_cc_yok"), |e| {
        e(StackOp::Opcode("OP_LESSTHAN".into()));
    });
    t.raw_block(&["_cc_xok", "_cc_yok"], None, |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
        e(StackOp::Opcode("OP_VERIFY".into()));
    });
}

/// F-0063, the BN254 twin of the R-157 gate on ecMul: the base point of the
/// scalar ladder must be ON the curve or be the all-zero O. ABORTS otherwise.
/// Reads both coordinates WITHOUT consuming them.
///
/// The ladder computes ((k mod r) + 3r)*P, and +3r is a no-op only when ord(P)
/// divides r. An off-curve P lies on another curve y^2 = x^3 + b', so the ladder
/// returned a different point, and for P = (x, 0) it returned O for every k. O is
/// exempt because the builtins produce it and it is not on the curve; k*O is O.
///
/// The caller checks first that x and y are in [0, p), so x == 0 AND y == 0 is
/// exactly the all-zero blob.
/// Byte-identical to `bn254EmitPointGate` in compilers/go/codegen/bn254.go.
fn bn254_emit_point_gate(t: &mut BN254Tracker, x_name: &str, y_name: &str) {
    // lhs = y^2
    t.copy_to_top(y_name, "_pg_y");
    bn254_field_sqr(t, "_pg_y", "_pg_y2");
    // rhs = x^3 + 3
    t.copy_to_top(x_name, "_pg_x");
    bn254_field_sqr(t, "_pg_x", "_pg_x2");
    t.copy_to_top(x_name, "_pg_xc");
    bn254_field_mul(t, "_pg_x2", "_pg_xc", "_pg_x3");
    t.push_int("_pg_three", 3);
    bn254_field_add(t, "_pg_x3", "_pg_three", "_pg_rhs");
    t.raw_block(&["_pg_y2", "_pg_rhs"], Some("_pg_on"), |e| {
        e(StackOp::Opcode("OP_NUMEQUAL".into()));
    });
    // isO = NOT (x OR y)
    t.copy_to_top(x_name, "_pg_xz");
    t.copy_to_top(y_name, "_pg_yz");
    t.raw_block(&["_pg_xz", "_pg_yz"], Some("_pg_isO"), |e| {
        e(StackOp::Opcode("OP_BOOLOR".into()));
        e(StackOp::Opcode("OP_NOT".into()));
    });
    t.raw_block(&["_pg_on", "_pg_isO"], None, |e| {
        e(StackOp::Opcode("OP_BOOLOR".into()));
        e(StackOp::Opcode("OP_VERIFY".into()));
    });
}

/// emit_bn254_g1_add: adds two BN254 G1 points. The all-zero O is the identity.
/// Stack in: [point_a, point_b] (b on top)
/// Stack out: [result_point]
pub fn emit_bn254_g1_add(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["_pa", "_pb"], emit);
    t.push_prime_cache();
    bn254_decompose_point(&mut t, "_pa", "px", "py");
    bn254_decompose_point(&mut t, "_pb", "qx", "qy");
    // R-141: both points must be canonical before anything consumes them.
    bn254_emit_coord_canon_verify(&mut t, "px", "py");
    bn254_emit_coord_canon_verify(&mut t, "qx", "qy");
    // F-091: the omega-partner 0/0 slope fails closed.
    bn254_g1_omega_collision_verify(&mut t);
    // The flag must be computed BEFORE the add: bn254_g1_affine_add consumes
    // px/py/qx/qy.
    bn254_g1_infinity_flag(&mut t);
    // F-0084: an operand that is O gives the other operand.
    bn254_g1_save_identity_sum(&mut t);
    bn254_g1_affine_add(&mut t);
    bn254_g1_mask_infinity(&mut t);
    bn254_g1_add_identity_sum(&mut t);
    bn254_compose_point(&mut t, "rx", "ry", "_result");
    t.pop_prime_cache();
}

/// bn254_emit_scalar_reduce reduces a scalar to [0, r-1]: ((k mod r) + r) mod r.
///
/// OP_MOD takes the sign of the DIVIDEND, so `k mod r` alone lands in
/// (-r, r); the `+ r, mod r` normalises the negative half. One push of r
/// covers both reductions - the same shape as emit_scalar_reduce in ec.rs,
/// whose numbers do NOT carry here (see emit_bn254_g1_scalar_mul for the
/// BN254 interval bounds).
///
/// Without it the ladder below is correct only while 2^255 <= k + 3r < 2^256.
/// A scalar >= 2^256 - 3r (about 2.2902*r) sets bit 256, which the loop never
/// reads, and one <= 2^255 - 3r drops k' under 2^255, invalidating the
/// accumulator seed; either way the ladder returns a DIFFERENT multiple of P
/// rather than failing. In Groth16 the scalars are the caller-supplied PUBLIC
/// INPUTS of vk_x = IC[0] + sum(IC[i] * pub_i), so the domain is
/// attacker-chosen.
fn bn254_emit_scalar_reduce(t: &mut BN254Tracker, k_name: &str, result_name: &str) {
    t.push_curve_r("_r_red");
    t.raw_block(&[k_name, "_r_red"], Some(result_name), |e| {
        e(StackOp::Opcode("OP_2DUP".into()));
        e(StackOp::Opcode("OP_MOD".into()));
        e(StackOp::Rot);
        e(StackOp::Drop);
        e(StackOp::Over);
        e(StackOp::Opcode("OP_ADD".into()));
        e(StackOp::Swap);
        e(StackOp::Opcode("OP_MOD".into()));
    });
}

/// emit_bn254_g1_scalar_mul: scalar multiplication P * k on BN254 G1.
/// Stack in: [point, scalar] (scalar on top)
/// Stack out: [result_point]
///
/// ABORTS unless the point is on the curve or is the all-zero O.
///
/// Uses 255-iteration double-and-add with Jacobian coordinates.
/// k' = k + 3*r guarantees bit 255 is set (r is the curve order).
pub fn emit_bn254_g1_scalar_mul(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["_pt", "_k"], emit);
    t.push_prime_cache();
    // Decompose to affine base point
    bn254_decompose_point(&mut t, "_pt", "ax", "ay");
    // R-141: the ladder's base point must be canonical.
    bn254_emit_coord_canon_verify(&mut t, "ax", "ay");
    // F-0063: it must also be on the curve, or be O.
    bn254_emit_point_gate(&mut t, "ax", "ay");

    // Reduce first: the +3r trick below is only sound for k in [0, r-1], and
    // the scalar is caller input.
    t.to_top("_k");
    bn254_emit_scalar_reduce(&mut t, "_k", "_kr");
    t.rename("_k");

    // k' = k + 3r: guarantees bit 255 is set.
    t.to_top("_k");
    t.push_curve_r("_r1");
    t.raw_block(&["_k", "_r1"], Some("_kr1"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
    t.push_curve_r("_r2");
    t.raw_block(&["_kr1", "_r2"], Some("_kr2"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
    t.push_curve_r("_r3");
    t.raw_block(&["_kr2", "_r3"], Some("_kr3"), |e| {
        e(StackOp::Opcode("OP_ADD".into()));
    });
    t.rename("_k");

    // Init accumulator = P (bit 255 of k+3r is always 1)
    t.copy_to_top("ax", "jx");
    t.copy_to_top("ay", "jy");
    t.push_int("jz", 1);

    // 255 iterations: bits 254 down to 0
    for bit in (0..=254i32).rev() {
        // Double accumulator
        bn254_g1_jacobian_double(&mut t);

        // Extract bit: (k >> bit) & 1
        t.copy_to_top("_k", "_k_copy");
        if bit == 1 {
            // Single-bit shift: OP_2DIV (no push needed)
            t.raw_block(&["_k_copy"], Some("_shifted"), |e| {
                e(StackOp::Opcode("OP_2DIV".into()));
            });
        } else if bit > 1 {
            // Multi-bit shift: push shift amount, OP_RSHIFTNUM
            t.push_int("_shift", bit as i128);
            t.raw_block(&["_k_copy", "_shift"], Some("_shifted"), |e| {
                e(StackOp::Opcode("OP_RSHIFTNUM".into()));
            });
        } else {
            t.rename("_shifted");
        }
        t.push_int("_two", 2);
        t.raw_block(&["_shifted", "_two"], Some("_bit"), |e| {
            e(StackOp::Opcode("OP_MOD".into()));
        });

        // Move _bit to TOS and remove from tracker BEFORE generating add ops,
        // because OP_IF consumes _bit and the add ops run with _bit already gone.
        t.to_top("_bit");
        t.nm.pop(); // _bit consumed by IF
        // Only the LAST step can be handed accumulator == -base (k = 0 mod r);
        // see bn254_build_jacobian_add_affine_inline for why the strict
        // H == 0 AND R == 0 test is paid there and nowhere else.
        let add_ops = collect_ops(|add_emit| {
            bn254_build_jacobian_add_affine_inline(add_emit, &t, bit == 0);
        });
        (t.e)(StackOp::If {
            then_ops: add_ops,
            else_ops: vec![],
            then_locs: Vec::new(),
            else_locs: Vec::new(),
        });
    }

    // Convert Jacobian to affine
    bn254_g1_jacobian_to_affine(&mut t, "_rx", "_ry");

    // Clean up base point and scalar
    t.to_top("ax"); t.drop();
    t.to_top("ay"); t.drop();
    t.to_top("_k"); t.drop();

    // Compose result
    bn254_compose_point(&mut t, "_rx", "_ry", "_result");
    t.pop_prime_cache();
}

/// emit_bn254_g1_negate: negates a BN254 G1 point (x, p - y).
/// Stack in: [point]
/// Stack out: [negated_point]
pub fn emit_bn254_g1_negate(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["_pt"], emit);
    t.push_prime_cache();
    bn254_g1_negate(&mut t, "_pt", "_result");
    t.pop_prime_cache();
}

/// emit_bn254_g1_on_curve: checks if point is on BN254 G1 (y^2 = x^3 + 3 mod p).
/// Stack in: [point]
/// Stack out: [boolean]
pub fn emit_bn254_g1_on_curve(emit: &mut dyn FnMut(StackOp)) {
    let mut t = BN254Tracker::new(&["_pt"], emit);
    t.push_prime_cache();

    // R-141: width. `bn254G1OnCurve(G || 0xff)` returned TRUE -- the OP_SPLIT
    // at 32 inside the decomposer discarded the surplus byte. Clamp and
    // remember the width rather than abort, because this predicate must stay
    // TOTAL; the flag is ANDed into the result at the end.
    bn254_emit_point_length_gate(&mut t, "_pt", 64, "_len_ok");

    bn254_decompose_point(&mut t, "_pt", "_x", "_y");

    // R-141: coordinate canonicity. The decomposer BIN2NUMs each coordinate as
    // an unsigned value that may be >= p, and the field arithmetic below
    // silently reduces mod p, so a non-canonical ENCODING of a real point
    // passed. Reject it -- require x < p AND y < p -- and AND the result in at
    // the end so the predicate still returns a boolean.
    t.copy_to_top("_x", "_x_lt");
    t.push_field_p("_p_for_x");
    t.raw_block(&["_x_lt", "_p_for_x"], Some("_x_canon"), |e| {
        e(StackOp::Opcode("OP_LESSTHAN".into()));
    });
    t.copy_to_top("_y", "_y_lt");
    t.push_field_p("_p_for_y");
    t.raw_block(&["_y_lt", "_p_for_y"], Some("_y_canon"), |e| {
        e(StackOp::Opcode("OP_LESSTHAN".into()));
    });
    t.to_top("_x_canon");
    t.to_top("_y_canon");
    t.raw_block(&["_x_canon", "_y_canon"], Some("_canon"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });

    // lhs = y^2
    bn254_field_sqr(&mut t, "_y", "_y2");

    // rhs = x^3 + 3
    t.copy_to_top("_x", "_x_copy");
    bn254_field_sqr(&mut t, "_x", "_x2");
    bn254_field_mul(&mut t, "_x2", "_x_copy", "_x3");
    t.push_int("_three", 3); // b = 3 for BN254
    bn254_field_add(&mut t, "_x3", "_three", "_rhs");

    // Compare
    t.to_top("_y2");
    t.to_top("_rhs");
    t.raw_block(&["_y2", "_rhs"], Some("_curve_eq"), |e| {
        e(StackOp::Opcode("OP_EQUAL".into()));
    });

    // on-curve = right width AND canonical AND curve-equation
    t.to_top("_canon");
    t.to_top("_curve_eq");
    t.raw_block(&["_canon", "_curve_eq"], Some("_eq_ok"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });
    t.to_top("_len_ok");
    t.to_top("_eq_ok");
    t.raw_block(&["_len_ok", "_eq_ok"], Some("_result"), |e| {
        e(StackOp::Opcode("OP_BOOLAND".into()));
    });
    t.pop_prime_cache();
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::emit::emit_method;
    use crate::codegen::stack::StackMethod;
    use sha2::{Digest, Sha256};

    /// SHA-256 of the hex string of the raw (pre-peephole) `bn254G1ScalarMul`
    /// ladder, taken from the Go reference compiler
    /// (`codegen.EmitBN254G1ScalarMul` -> `codegen.Emit`) and independently
    /// reproduced by the TypeScript tier. 42 910 ops, 134 245 bytes.
    ///
    /// This pin is the whole cross-tier contract for the ladder. It moved when
    /// the mod-r scalar reduce and the strict last-step `H == 0 AND R == 0`
    /// test were ported here from Go; before that this tier emitted a ladder
    /// that silently returned a different multiple of P for any scalar outside
    /// (2^255 - 3r, 2^256 - 3r).
    /// R-141 moved it again: `bn254G1ScalarMul` now gates its base point's
    /// coordinates (`bn254_emit_coord_canon_verify`) and inherits the
    /// OP_SIZE-64 verify that `bn254_decompose_point` gained, because the
    /// predicate used to certify `(x+p) || y` and a 65-byte blob as points.
    /// 42_910 ops / 134_245 bytes -> 42_921 ops / 134_321 bytes; the new digest
    /// was produced by Go and independently reproduced, byte for byte, by the
    /// TypeScript, Python and Ruby tiers before it was written down here.
    /// F-0063 moved it again: the ladder now aborts unless its base point is on the
    /// curve or is the all-zero O. 42_921 ops / 134_321 bytes -> 42_966 ops /
    /// 134_366 bytes; produced by Go and reproduced, byte for byte, by the
    /// TypeScript, Python, Ruby and Rust tiers before it was written down here.
    const BN254_SCALAR_MUL_SHA256: &str =
        "fd00f677d36b8e6baec32eead60ff747c6a9baf5866d1f6ffd182b88654d5afd";

    /// r, spelled out here rather than taken from the module so this test
    /// module compiles unchanged against the pre-fix source when reproducing
    /// the RED state.
    fn curve_r() -> num_bigint::BigInt {
        "21888242871839275222246405745257275088548364400416034343698204186575808495617"
            .parse()
            .unwrap()
    }

    fn ladder_hex() -> String {
        let ops = collect_ops(|e| emit_bn254_g1_scalar_mul(e));
        let method = StackMethod {
            name: "t".to_string(),
            ops,
            max_stack_depth: 0,
            source_locs: Vec::new(),
            uses_code_part: false,
            needs_code_separator: false,
        };
        emit_method(&method).expect("emit").script_hex
    }

    #[test]
    fn scalar_mul_matches_the_cross_tier_pin() {
        let hex = ladder_hex();
        let digest = hex::encode(Sha256::digest(hex.as_bytes()));
        assert_eq!(
            digest, BN254_SCALAR_MUL_SHA256,
            "bn254G1ScalarMul diverged from the six-tier reference ladder \
             ({} bytes emitted)",
            hex.len() / 2
        );
    }

    /// The scalar reduce is `PUSH(r) OP_2DUP OP_MOD OP_ROT OP_DROP OP_OVER
    /// OP_ADD OP_SWAP OP_MOD`, emitted once, before the `+3r` offset. Pinned
    /// separately from the digest so a failure says WHICH half broke.
    #[test]
    fn scalar_mul_reduces_the_scalar_mod_r_before_the_ladder() {
        let ops = collect_ops(|e| emit_bn254_g1_scalar_mul(e));
        let names: Vec<String> = ops
            .iter()
            .map(|op| match op {
                StackOp::Opcode(c) => c.clone(),
                StackOp::Rot => "OP_ROT".to_string(),
                StackOp::Drop => "OP_DROP".to_string(),
                StackOp::Over => "OP_OVER".to_string(),
                StackOp::Swap => "OP_SWAP".to_string(),
                StackOp::Push(PushValue::Int(v)) if *v == curve_r() => "PUSH_R".to_string(),
                _ => "_".to_string(),
            })
            .collect();
        let want = [
            "PUSH_R", "OP_2DUP", "OP_MOD", "OP_ROT", "OP_DROP", "OP_OVER", "OP_ADD", "OP_SWAP",
            "OP_MOD",
        ];
        let hits = names.windows(want.len()).filter(|w| w == &want).count();
        assert_eq!(hits, 1, "expected exactly one mod-r scalar reduce");
    }

    /// `strict` is paid at the LAST ladder step only: the final conditional
    /// add carries the extra `R == 0` test (two field multiplications plus an
    /// OP_BOOLAND) that separates accumulator == -base from accumulator ==
    /// +base. Every earlier step keeps the cheap H == 0 test.
    #[test]
    fn only_the_last_ladder_step_is_strict() {
        let ops = collect_ops(|e| emit_bn254_g1_scalar_mul(e));
        let branches: Vec<&Vec<StackOp>> = ops
            .iter()
            .filter_map(|op| match op {
                StackOp::If { then_ops, .. } => Some(then_ops),
                _ => None,
            })
            .collect();
        assert_eq!(branches.len(), 255, "expected 255 conditional additions");

        let boolands = |b: &Vec<StackOp>| -> usize {
            b.iter()
                .filter(|op| matches!(op, StackOp::Opcode(c) if c == "OP_BOOLAND"))
                .count()
        };
        // The last branch gains exactly one OP_BOOLAND over its predecessor.
        assert_eq!(
            boolands(branches[254]),
            boolands(branches[253]) + 1,
            "the final step must combine H == 0 with R == 0"
        );
        for (i, b) in branches.iter().enumerate().take(254) {
            assert_eq!(
                boolands(b),
                boolands(branches[0]),
                "step {i} must not pay the strict test"
            );
        }
    }
}
