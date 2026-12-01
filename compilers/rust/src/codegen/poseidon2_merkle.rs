//! Poseidon2 Merkle proof codegen -- Merkle root computation for Bitcoin Script
//! using Poseidon2 KoalaBear compression.
//!
//! Port of compilers/go/codegen/poseidon2_merkle.go.
//!
//! Unlike the SHA-256 Merkle variants (which use 32-byte hash digests),
//! Poseidon2 KoalaBear Merkle trees represent each node as 8 KoalaBear field
//! elements. Compression feeds two 8-element digests (16 elements total) into
//! the Poseidon2 permutation and takes the first 8 elements of the output.
//!
//! The depth parameter must be a compile-time constant because the loop is
//! unrolled at compile time (Bitcoin Script has no loops).
//!
//! Stack convention:
//!   Input:  [..., leaf_0..leaf_7, sib0_0..sib0_7, ..., sib(D-1)_0..sib(D-1)_7, index]
//!   Output: [..., root_0..root_7]
//!
//! Where D = depth.

use num_bigint::BigInt;
use super::poseidon2_koalabear::emit_poseidon2_kb_compress;
use super::stack::{PushValue, StackOp};

/// emit_roll emits a ROLL operation for a given depth.
fn emit_roll(emit: &mut dyn FnMut(StackOp), d: usize) {
    if d == 0 {
        return;
    }
    if d == 1 {
        emit(StackOp::Swap);
        return;
    }
    if d == 2 {
        emit(StackOp::Rot);
        return;
    }
    emit(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
    emit(StackOp::Roll { depth: d });
}

/// Largest Merkle depth `emit_poseidon2_merkle_root` can emit (Go R-172's
/// `poseidon2MerkleMaxDepth`). Higher depths produce quadratically larger
/// scripts because of the roll operations at each level. The stack lowering
/// reads it too, so the author-facing gate and the emitter's bound agree.
pub const POSEIDON2_MERKLE_MAX_DEPTH: usize = 32;

/// emit_poseidon2_kb_canonical_limb_gate asserts the stack top is a canonical
/// KoalaBear element, 0 <= x < p, leaving it in place (F-0046). Mirrors Go's
/// `EmitPoseidon2KBCanonicalLimbGate` byte for byte: without it every integer
/// congruent to a leaf/sibling limb yields the same root, so the limb value the
/// contract holds is attacker-chosen within its residue class.
pub fn emit_poseidon2_kb_canonical_limb_gate(emit: &mut dyn FnMut(StackOp)) {
    emit(StackOp::Opcode("OP_DUP".into()));
    emit(StackOp::Push(PushValue::Int(BigInt::from(0))));
    emit(StackOp::Push(PushValue::Int(BigInt::from(
        super::koalabear::KB_P,
    ))));
    emit(StackOp::Opcode("OP_WITHIN".into()));
    emit(StackOp::Opcode("OP_VERIFY".into()));
}

/// emit_poseidon2_merkle_root emits Poseidon2 Merkle root computation.
///
/// Stack in:  [..., leaf(8 elems), proof(depth*8 elems), index]
/// Stack out: [..., root(8 elems)]
///
/// depth is a compile-time constant (unrolled loop). Must be in [1, 32].
pub fn emit_poseidon2_merkle_root(emit: &mut dyn FnMut(StackOp), depth: usize) {
    assert!(
        depth >= 1 && depth <= POSEIDON2_MERKLE_MAX_DEPTH,
        "emit_poseidon2_merkle_root: depth must be in [1, {}], got {}",
        POSEIDON2_MERKLE_MAX_DEPTH,
        depth
    );

    // Strategy overview:
    //
    // At each level i, the stack is:
    //   [..., current(8), sib_i(8), future_sibs((depth-i-1)*8), index]
    //
    // 1. Save index to alt-stack (it stays there for the whole level).
    // 2. Compute direction bit from index (DUP before saving).
    // 3. Roll current(8)+sib_i(8) above future_sibs so they become the top 16.
    // 4. Retrieve bit from alt, do conditional swap.
    // 5. Poseidon2 compress (top 16 -> top 8).
    // 6. Roll new_current(8) back below future_sibs.
    // 7. Restore index from alt.
    //
    // At the end, drop index and leave root(8) on the stack.

    // R-120: bound the index BEFORE walking the tree. Identical hole to the SHA-256
    // Merkle emitter, identical gate -- bit i is read at level i, nothing above bit
    // depth-1 is ever consulted, and the index is then dropped, so index and
    // index + 2^depth authenticate the same path. There is no proof-remainder twin
    // here because the siblings are separate stack items, not one splittable blob.
    emit(StackOp::Opcode("OP_DUP".into()));
    emit(StackOp::Push(PushValue::Int(BigInt::from(0))));
    emit(StackOp::Push(PushValue::Int(BigInt::from(1) << depth)));
    emit(StackOp::Opcode("OP_WITHIN".into()));
    emit(StackOp::Opcode("OP_VERIFY".into()));

    for i in 0..depth {
        // Stack: [..., current(8), sib_i(8), future_sibs(F*8), index]
        // where F = depth - i - 1 (number of future sibling groups).
        let future_elems = (depth - i - 1) * 8;

        // ----- Compute direction bit and save index + bit to alt -----
        emit(StackOp::Dup); // dup index
        if i > 0 {
            if i == 1 {
                emit(StackOp::Opcode("OP_2DIV".into()));
            } else {
                emit(StackOp::Push(PushValue::Int(BigInt::from(i as i128))));
                emit(StackOp::Opcode("OP_RSHIFTNUM".into()));
            }
        }
        emit(StackOp::Push(PushValue::Int(BigInt::from(2))));
        emit(StackOp::Opcode("OP_MOD".into()));
        // Stack: [..., current(8), sib_i(8), future_sibs, index, bit]

        // Save bit then index to alt-stack
        emit(StackOp::Opcode("OP_TOALTSTACK".into())); // save bit
        emit(StackOp::Opcode("OP_TOALTSTACK".into())); // save index
        // Stack: [..., current(8), sib_i(8), future_sibs]
        // Alt (top->bottom): [index, bit]

        // ----- Roll current+sib_i above future_sibs -----
        if future_elems > 0 {
            let roll_depth = future_elems + 15;
            for _ in 0..16 {
                emit_roll(emit, roll_depth);
            }
        }
        // Stack: [..., future_sibs, current(8), sib_i(8)]

        // ----- Retrieve bit and conditional swap -----
        emit(StackOp::Opcode("OP_FROMALTSTACK".into())); // get index
        emit(StackOp::Opcode("OP_FROMALTSTACK".into())); // get bit
        // Stack: [..., future_sibs, current(8), sib_i(8), index, bit]

        // Save index back to alt
        emit(StackOp::Swap);
        emit(StackOp::Opcode("OP_TOALTSTACK".into())); // save index
        // Stack: [..., future_sibs, current(8), sib_i(8), bit]
        // Alt: [index]

        // OP_IF consumes bit. If bit==1, swap current and sibling groups.
        emit(StackOp::If {
            then_ops: vec![
                // bit==1: swap the two groups of 8 elements.
                // 8x roll(15) moves each element of the bottom group (current)
                // above the top group (sibling), producing [sibling(8), current(8)].
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
                StackOp::Push(PushValue::Int(BigInt::from(15))),
                StackOp::Roll { depth: 15 },
            ],
            // bit==0: already in correct order [current(8), sibling(8)]
            else_ops: vec![],
            then_locs: Vec::new(),
            else_locs: Vec::new(),
        });
        // Stack: [..., future_sibs, left(8), right(8)]

        // ----- Poseidon2 compress -----
        emit_poseidon2_kb_compress(emit);
        // Stack: [..., future_sibs, new_current(8)]

        // ----- Roll new_current back below future_sibs -----
        if future_elems > 0 {
            let roll_depth = 7 + future_elems;
            for _ in 0..future_elems {
                emit_roll(emit, roll_depth);
            }
        }
        // Stack: [..., new_current(8), future_sibs]

        // ----- Restore index from alt -----
        emit(StackOp::Opcode("OP_FROMALTSTACK".into()));
        // Stack: [..., new_current(8), future_sibs, index]
    }

    // After all levels: [..., root(8), index]
    emit(StackOp::Drop);
    // Stack: [..., root_0..root_7]
}

/// emit_poseidon2_root_pack folds the 8-element Poseidon2 KoalaBear root that
/// `emit_poseidon2_merkle_root` leaves on the stack into ONE Script integer.
/// Port of Go's `EmitPoseidon2RootPack` (R-056 / CL-BUG-099), byte for byte.
///
/// Stack in:  [..., root_0, root_1, ..., root_7]   (root_7 on top)
/// Stack out: [..., packed]   where packed = sum(root_i * (2^32)^i)
///
/// `merkleRootPoseidon2KB` is typed as returning one `bigint`. Every KoalaBear
/// element is < p < 2^32, so base-2^32 packing is injective over the whole
/// root: equality on the packed value is equality on all eight limbs, rather
/// than on root_7 alone (the seven-OP_NIP truncation Go and Python fixed).
///
/// Deliberately NOT applied inside `emit_poseidon2_merkle_root`: Go's SP1 FRI
/// verifier consumes the eight raw limbs and compares each one itself.
pub fn emit_poseidon2_root_pack(emit: &mut dyn FnMut(StackOp)) {
    // Horner from the top of the stack down: after step k the top holds the
    // packed suffix and the next-lower limb sits directly below it, so OP_ADD
    // folds it in with no rolls.
    for _ in 0..7 {
        emit(StackOp::Push(PushValue::Int(BigInt::from(1u64 << 32))));
        emit(StackOp::Opcode("OP_MUL".into()));
        emit(StackOp::Opcode("OP_ADD".into()));
    }
}
