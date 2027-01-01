//! Pass 5: Stack Lower -- converts ANF IR to Stack IR.
//!
//! The fundamental challenge: ANF uses named temporaries but Bitcoin Script
//! operates on an anonymous stack. We maintain a "stack map" that tracks
//! which named value lives at which stack position, then emit PICK/ROLL/DUP
//! operations to shuttle values to the top when they are needed.
//!
//! This matches the TypeScript reference compiler and aligned Go compiler:
//! - Private methods are inlined at call sites rather than compiled separately
//! - Constructor is skipped
//! - @ref: aliases are handled via PICK (non-consuming copy)
//! - @this is a compile-time placeholder (push 0)
//! - super() is a no-op at stack level

use num_bigint::BigInt;
use std::collections::{HashMap, HashSet};

use crate::ir::{ANFBinding, ANFMethod, ANFProgram, ANFProperty, ANFValue, ConstValue, MERGED_LOCAL_TEMP_PREFIX};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MAX_STACK_DEPTH: usize = 800;

/// The largest exponent `pow(base, exp)` computes, and therefore the largest
/// one the emitted script ACCEPTS — `lower_pow` unrolls exactly this many
/// conditional multiplies and refuses anything outside
/// `0 <= exp <= POW_EXPONENT_LIMIT`. The same number lives in
/// `frontend/constant_fold.rs` (which must decline to fold outside it); they
/// have to move together or `pow` means different things folded and executed
/// (R-169).
const POW_EXPONENT_LIMIT: u32 = 32;

// ---------------------------------------------------------------------------
// Stack IR types
// ---------------------------------------------------------------------------

/// A single stack-machine operation.
#[derive(Clone)]
pub enum StackOp {
    Push(PushValue),
    Dup,
    Swap,
    Roll { depth: usize },
    Pick { depth: usize },
    Drop,
    Nip,
    Over,
    Rot,
    Tuck,
    Opcode(String),
    If {
        then_ops: Vec<StackOp>,
        else_ops: Vec<StackOp>,
        /// N-222: per-op source locations of each arm, parallel to `then_ops`
        /// / `else_ops` (a method's `source_locs` covers its top-level ops
        /// only). Empty, or any other length, means "no location" for every
        /// op of that arm — what a codegen module's literal arms carry, as in
        /// TS, where only ops lowered from a located ANF binding have one.
        then_locs: Vec<Option<crate::ir::SourceLocation>>,
        else_locs: Vec<Option<crate::ir::SourceLocation>>,
    },
    Placeholder {
        param_index: usize,
        param_name: String,
    },
    PushCodeSepIndex,
    /// R-095 — pin `SIZE(_codePart)` against the code part's own DEPLOYED byte
    /// length.
    ///
    /// Consumes nothing: expects the numeric `SIZE(_codePart)` on top of the
    /// stack and leaves it there, aborting via OP_VERIFY when the claimed code
    /// part is not the length the deployed script actually has.
    ///
    /// The length is not known when the stack lowerer runs (byte offsets only
    /// exist after `emit`), so the emitter resolves it: it reserves a
    /// FIXED-WIDTH 9-byte sequence
    ///
    /// ```text
    /// OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
    /// ```
    ///
    /// and back-patches `LL LL LL LL` (little-endian) once the whole script has
    /// been emitted. The width is fixed so that the patched value can never
    /// change the length it is describing — a minimal script-number push would
    /// be self-referential.
    ///
    /// `delta` is the deploy-time byte GROWTH of the template's OP_0
    /// placeholders, so `deployedCodeLen = emittedTemplateLen + delta`.
    /// `exact` says whether every placeholder's growth is type-determined.
    /// The pin is ALWAYS an equality (OP_NUMEQUAL, N-051): when `exact` is
    /// false the emitted value is only the compile-time lower bound and the
    /// field is recorded as a `codePartLenSlots` entry that the SDK overwrites
    /// with the real deployed length. Both are resolved by
    /// `pin_code_part_length` once every method has been lowered.
    VerifyCodePartLen {
        /// Deploy-time byte growth of the template's OP_0 placeholders.
        delta: i64,
        /// true → value is final at compile time; false → deploy-time slot.
        exact: bool,
    },
    /// An opaque opcode-byte span emitted verbatim by a `raw_script` ANF node.
    /// The stack effect is declared via `in_arity` / `out_arity`; the bytes are
    /// never inspected and the peephole optimizer treats this op as a hard
    /// barrier.
    RawBytes {
        bytes: Vec<u8>,
        in_arity: usize,
        out_arity: usize,
    },
}

/// Hand-written to render exactly what `#[derive(Debug)]` rendered before
/// N-222 added `then_locs` / `else_locs`: tests fingerprint lowered ops through
/// their `{:?}` rendering, and source locations are neither opcodes nor
/// operands, so they are left out.
impl std::fmt::Debug for StackOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StackOp::Push(v) => f.debug_tuple("Push").field(v).finish(),
            StackOp::Dup => f.write_str("Dup"),
            StackOp::Swap => f.write_str("Swap"),
            StackOp::Roll { depth } => f.debug_struct("Roll").field("depth", depth).finish(),
            StackOp::Pick { depth } => f.debug_struct("Pick").field("depth", depth).finish(),
            StackOp::Drop => f.write_str("Drop"),
            StackOp::Nip => f.write_str("Nip"),
            StackOp::Over => f.write_str("Over"),
            StackOp::Rot => f.write_str("Rot"),
            StackOp::Tuck => f.write_str("Tuck"),
            StackOp::Opcode(code) => f.debug_tuple("Opcode").field(code).finish(),
            StackOp::If { then_ops, else_ops, .. } => f
                .debug_struct("If")
                .field("then_ops", then_ops)
                .field("else_ops", else_ops)
                .finish(),
            StackOp::Placeholder { param_index, param_name } => f
                .debug_struct("Placeholder")
                .field("param_index", param_index)
                .field("param_name", param_name)
                .finish(),
            StackOp::PushCodeSepIndex => f.write_str("PushCodeSepIndex"),
            StackOp::VerifyCodePartLen { delta, exact } => f
                .debug_struct("VerifyCodePartLen")
                .field("delta", delta)
                .field("exact", exact)
                .finish(),
            StackOp::RawBytes { bytes, in_arity, out_arity } => f
                .debug_struct("RawBytes")
                .field("bytes", bytes)
                .field("in_arity", in_arity)
                .field("out_arity", out_arity)
                .finish(),
        }
    }
}

/// N-264: an if-op's arms are dropped on an explicit work list. The derived
/// drop glue recursed once per nested if-op, and private methods are inlined,
/// so a chain of D helpers that each call the next under K nested ifs nests
/// D*K if-ops: dropping the finished tree overflowed a thread stack on its
/// own, after the iterative lowering had built it.
impl Drop for StackOp {
    fn drop(&mut self) {
        let StackOp::If { then_ops, else_ops, .. } = self else { return };
        if then_ops.is_empty() && else_ops.is_empty() {
            return;
        }
        let mut work = vec![std::mem::take(then_ops), std::mem::take(else_ops)];
        while let Some(mut list) = work.pop() {
            for op in list.iter_mut() {
                if let StackOp::If { then_ops, else_ops, .. } = op {
                    work.push(std::mem::take(then_ops));
                    work.push(std::mem::take(else_ops));
                }
            }
            // `list` drops here; every if-op in it now has empty arms.
        }
    }
}

/// Typed value for push operations.
#[derive(Debug, Clone)]
pub enum PushValue {
    Bool(bool),
    /// Arbitrary-precision integer push.
    ///
    /// Widened from `i128` to `num_bigint::BigInt` so 256-bit constants
    /// (e.g. the secp256k1 group order in schnorr-zkp's s-bound assert)
    /// round-trip through the stack-IR and into the final push-encoded
    /// Bitcoin Script bytes without truncation. Mirrors Go's
    /// `PushValue.Kind="bigint"` (carries `*big.Int`).
    Int(num_bigint::BigInt),
    Bytes(Vec<u8>),
}

/// A stack-lowered method.
#[derive(Debug, Clone)]
pub struct StackMethod {
    pub name: String,
    pub ops: Vec<StackOp>,
    pub max_stack_depth: usize,
    /// Parallel to `ops`: optional source location for each stack operation.
    /// Used for generating source maps in the emit phase.
    pub source_locs: Vec<Option<crate::ir::SourceLocation>>,
    /// True if the unlocking script is prefixed with `_codePart` — needed for
    /// continuation builders OR terminal methods that read variable-length
    /// (ByteString) state (issue #100). Propagated to ABIMethod.uses_code_part.
    pub uses_code_part: bool,
    /// True if this method's lowering needs the script-level OP_CODESEPARATOR
    /// the emitter places at offset 1 of the locking script (R-010).
    /// Contract-level: true for every method of a contract in which ANY method
    /// authenticates a `_codePart` witness.
    pub needs_code_separator: bool,
}

// ---------------------------------------------------------------------------
// Builtin function -> opcode mapping
// ---------------------------------------------------------------------------

fn is_ec_builtin(name: &str) -> bool {
    matches!(
        name,
        "ecAdd"
            | "ecMul"
            | "ecMulGen"
            | "ecNegate"
            | "ecOnCurve"
            | "ecModReduce"
            | "ecEncodeCompressed"
            | "ecMakePoint"
            | "ecPointX"
            | "ecPointY"
    )
}

fn is_bb_builtin(name: &str) -> bool {
    matches!(
        name,
        "bbFieldAdd" | "bbFieldSub" | "bbFieldMul" | "bbFieldInv"
            | "bbExt4Mul0" | "bbExt4Mul1" | "bbExt4Mul2" | "bbExt4Mul3"
            | "bbExt4Inv0" | "bbExt4Inv1" | "bbExt4Inv2" | "bbExt4Inv3"
    )
}

fn is_kb_builtin(name: &str) -> bool {
    matches!(
        name,
        "kbFieldAdd" | "kbFieldSub" | "kbFieldMul" | "kbFieldInv"
            | "kbExt4Mul0" | "kbExt4Mul1" | "kbExt4Mul2" | "kbExt4Mul3"
            | "kbExt4Inv0" | "kbExt4Inv1" | "kbExt4Inv2" | "kbExt4Inv3"
    )
}

fn is_bn254_builtin(name: &str) -> bool {
    matches!(
        name,
        "bn254FieldAdd"
            | "bn254FieldSub"
            | "bn254FieldMul"
            | "bn254FieldInv"
            | "bn254FieldNeg"
            | "bn254G1Add"
            | "bn254G1ScalarMul"
            | "bn254G1Negate"
            | "bn254G1OnCurve"
    )
}

fn is_nist_ec_builtin(name: &str) -> bool {
    matches!(
        name,
        "p256Add" | "p256Mul" | "p256MulGen"
            | "p256Negate" | "p256OnCurve" | "p256EncodeCompressed"
            | "p384Add" | "p384Mul" | "p384MulGen"
            | "p384Negate" | "p384OnCurve" | "p384EncodeCompressed"
    )
}

fn is_merkle_builtin(name: &str) -> bool {
    // merkleRootPoseidon2KB is NOT here: it is variadic (8*depth + 10 args) and
    // has its own lowering, `lower_merkle_root_poseidon2_kb` (N-237).
    matches!(name, "merkleRootSha256" | "merkleRootHash256")
}

/// Fixed byte width a numeric state-field type occupies in the state section,
/// or 0 when the type is not numeric state.
///
/// Single source of truth for BOTH sides of the state section: the READER
/// (`is_numeric_state_type`, below) and the two state SERIALIZERS in
/// `lower_get_state_script` / `lower_add_output`. Those serializers used to
/// carry their own literal `prop.prop_type == "bigint"` test and drifted from
/// this list when the reader alone was widened for `RabinSig` / `RabinPubKey`
/// — a writer that emits a value's minimal script-number encoding into a
/// section the reader splits at a fixed width builds a continuation its own
/// script cannot re-read.
fn numeric_state_type_width(t: &str) -> usize {
    match t {
        // `RabinSig`/`RabinPubKey` are bigint aliases, same 8-byte layout.
        "bigint" | "RabinSig" | "RabinPubKey" => 8,
        "boolean" => 1,
        _ => 0,
    }
}

/// State-field types that are stored as script numbers (require OP_BIN2NUM
/// after extraction).
fn is_numeric_state_type(t: &str) -> bool {
    numeric_state_type_width(t) > 0
}

/// State-field types that are stored with a push-data length prefix and thus
/// require `emit_push_data_decode` instead of a fixed OP_SPLIT.
fn is_variable_length_state_type(t: &str) -> bool {
    matches!(t, "ByteString" | "Sig" | "SigHashPreimage")
}

/// N-045: the declared byte width of a fixed-width byte type, or 0 for every
/// other type. MUST match the reader's size table in
/// `lower_deserialize_state` and the shared STATE_FIELD_WIDTHS table. Also the
/// width table of the #180 / #213 parameter entry gate.
fn fixed_width_state_bytes(t: &str) -> usize {
    match t {
        "PubKey" => 33,
        "Addr" | "Ripemd160" => 20,
        "Sha256" => 32,
        "Point" | "P256Point" => 64,
        "P384Point" => 96,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// #180 / #213 / D13: which public-method parameters get a width gate
// ---------------------------------------------------------------------------

/// Built-ins that consume a PubKey's bytes without copying them anywhere: a
/// signature check, or a fixed-width digest.
const PUBKEY_VERIFY_FUNCS: [&str; 3] = ["checkSig", "checkMultiSig", "hash160"];

/// Every binding reachable from `bs` in pre-order, nested `if` arms and loop
/// bodies included.
fn flatten_bindings<'a>(bs: &'a [ANFBinding], out: &mut Vec<&'a ANFBinding>) {
    for b in bs {
        out.push(b);
        match &b.value {
            ANFValue::If { then, else_branch, .. } => {
                flatten_bindings(then, out);
                flatten_bindings(else_branch, out);
            }
            ANFValue::Loop { body, .. } => flatten_bindings(body, out),
            _ => {}
        }
    }
}

/// The temps a value reads DIRECTLY (nested arms are visited as their own
/// bindings by `flatten_bindings`). Exhaustive over `ANFValue`: a new ANF kind
/// must be added here, in all seven tiers and in the Lean model
/// (`directRefs`).
fn direct_refs(v: &ANFValue) -> Vec<&str> {
    match v {
        ANFValue::LoadConst { value } => match value.as_str().and_then(|s| s.strip_prefix("@ref:")) {
            Some(r) => vec![r],
            None => vec![],
        },
        ANFValue::BinOp { left, right, .. } => vec![left.as_str(), right.as_str()],
        ANFValue::UnaryOp { operand, .. } => vec![operand.as_str()],
        ANFValue::Call { args, .. } => args.iter().map(String::as_str).collect(),
        ANFValue::MethodCall { object, args, .. } => {
            std::iter::once(object.as_str()).chain(args.iter().map(String::as_str)).collect()
        }
        ANFValue::If { cond, .. } => vec![cond.as_str()],
        ANFValue::Assert { value, .. } => vec![value.as_str()],
        ANFValue::UpdateProp { value, .. } => vec![value.as_str()],
        ANFValue::CheckPreimage { preimage, .. } => vec![preimage.as_str()],
        ANFValue::DeserializeState { preimage } => vec![preimage.as_str()],
        ANFValue::AddOutput { satoshis, state_values, preimage } => std::iter::once(satoshis.as_str())
            .chain(state_values.iter().map(String::as_str))
            .chain(std::iter::once(preimage.as_str()))
            .collect(),
        ANFValue::AddRawOutput { satoshis, script_bytes }
        | ANFValue::AddDataOutput { satoshis, script_bytes } => vec![satoshis.as_str(), script_bytes.as_str()],
        ANFValue::ArrayLiteral { elements } => elements.iter().map(String::as_str).collect(),
        ANFValue::LoadParam { .. }
        | ANFValue::LoadProp { .. }
        | ANFValue::GetStateScript {}
        | ANFValue::Loop { .. }
        | ANFValue::RawScript { .. } => vec![],
    }
}

/// The names of the bindings whose value flows OUT of a body without being
/// referenced: the last binding of the method body (a private helper's return
/// value) and of every nested `if` arm and loop body (an arm's value, e.g. a
/// ternary). Such a temp has no direct reference to inspect, so it counts as
/// an "other use" (fail closed).
fn collect_value_tails<'a>(bs: &'a [ANFBinding], out: &mut HashSet<&'a str>) {
    if let Some(last) = bs.last() {
        out.insert(last.name.as_str());
    }
    for b in bs {
        match &b.value {
            ANFValue::If { then, else_branch, .. } => {
                collect_value_tails(then, out);
                collect_value_tails(else_branch, out);
            }
            ANFValue::Loop { body, .. } => collect_value_tails(body, out),
            _ => {}
        }
    }
}

/// D13: does the temp `name` (defined in a method whose flattened body is
/// `body`) only ever reach `PUBKEY_VERIFY_FUNCS` — directly, through an
/// `@ref:` alias, an array literal, or a private helper's parameter? Any other
/// use (cat, comparison, output, state write, another built-in, ...) answers
/// false, and so does a temp in `tails` (it leaves its body as an arm's or a
/// helper's value; see `collect_value_tails`). A name already on `on_path`
/// (branch merges re-bind locals by name) is a cycle and answers false, as the
/// Lean model's fuel-bounded walk does.
fn only_verified_temp<'a>(
    name: &'a str,
    body: &[&'a ANFBinding],
    tails: &HashSet<&str>,
    private_methods: &HashMap<String, ANFMethod>,
    on_path: &mut HashSet<&'a str>,
) -> bool {
    if tails.contains(name) {
        return false;
    }
    if !on_path.insert(name) {
        return false;
    }
    let r = only_verified_temp_walk(name, body, tails, private_methods, on_path);
    on_path.remove(name);
    r
}

fn only_verified_temp_walk<'a>(
    name: &'a str,
    body: &[&'a ANFBinding],
    tails: &HashSet<&str>,
    private_methods: &HashMap<String, ANFMethod>,
    on_path: &mut HashSet<&'a str>,
) -> bool {
    for b in body {
        let v = &b.value;
        if !direct_refs(v).contains(&name) {
            continue;
        }
        match v {
            ANFValue::Call { func, .. } => {
                if PUBKEY_VERIFY_FUNCS.contains(&func.as_str()) {
                    continue;
                }
                return false;
            }
            ANFValue::LoadConst { .. } | ANFValue::ArrayLiteral { .. } => {
                if only_verified_temp(&b.name, body, tails, private_methods, on_path) {
                    continue;
                }
                return false;
            }
            ANFValue::MethodCall { object, method, args } if object != name => {
                let pm = match private_methods.get(method) {
                    Some(pm) => pm,
                    None => return false,
                };
                for (i, a) in args.iter().enumerate() {
                    if a != name {
                        continue;
                    }
                    match pm.params.get(i) {
                        Some(p) if only_verified_param(&p.name, pm, private_methods) => {}
                        _ => return false,
                    }
                }
                continue;
            }
            _ => return false,
        }
    }
    true
}

/// Every `load_param pname` in `m`'s body satisfies `only_verified_temp`.
fn only_verified_param(
    pname: &str,
    m: &ANFMethod,
    private_methods: &HashMap<String, ANFMethod>,
) -> bool {
    let mut body = Vec::new();
    flatten_bindings(&m.body, &mut body);
    let mut tails = HashSet::new();
    collect_value_tails(&m.body, &mut tails);
    body.iter().all(|b| match &b.value {
        ANFValue::LoadParam { name } if name == pname => {
            only_verified_temp(&b.name, &body, &tails, private_methods, &mut HashSet::new())
        }
        _ => true,
    })
}

/// #180 / #213 / D13 — THE rule (spec/type-system.md, "Fixed-width
/// parameters"): a public method's parameter is width-gated at entry iff its
/// type is fixed-width (`fixed_width_state_bytes`), except a `PubKey` whose
/// value only ever reaches checkSig / checkMultiSig / hash160. That exemption
/// keeps a plain P2PKH on its standard template; OP_CHECKSIG and the 20-byte
/// digest consume such a key without copying its bytes anywhere. A raw_script
/// (asm) takes its operands by stack position, so one with inputs that the
/// method reaches ends the exemption for all its keys (F-0408). `Sig` is
/// never gated (variable-width DER). Mirrored by `paramWidthGate?` in
/// runar-verification/RunarVerification/Pipeline.lean and by the TS reference
/// (`paramNeedsWidthGate` in packages/runar-compiler/src/passes/05-stack-lower.ts).
fn param_needs_width_gate(
    name: &str,
    t: &str,
    method: &ANFMethod,
    private_methods: &HashMap<String, ANFMethod>,
) -> bool {
    if fixed_width_state_bytes(t) == 0 {
        return false;
    }
    if t == "PubKey" {
        return !only_verified_param(name, method, private_methods)
            || pops_slots(method, private_methods);
    }
    true
}

/// Whether `method` reaches an `asm()` span that pops stack slots.
fn pops_slots(method: &ANFMethod, private_methods: &HashMap<String, ANFMethod>) -> bool {
    some_reachable_binding(&method.body, Some(private_methods), |v| {
        matches!(v, ANFValue::RawScript { in_arity, .. } if *in_arity > 0)
    })
}

/// Marks an output of an `asm()` span that an inlined helper left on the stack.
const SPAN_OUTPUT_SUFFIX: &str = "#@asm";

const ARM_OUTPUT_MESSAGE: &str =
    "an asm() span in an arm of an `if` leaves an output below a later value of that arm. \
     A conditional leaves at most one value, so the output would be dropped and a later \
     asm() span would pop the wrong operands. Let the arm end with the span, and give it one output.";

/// Does every binding of `name` in `m` leave a stack slot of that name? One that
/// leaves none (an assert, an array literal, a call of a helper without a
/// result) still satisfies the IR scope rule, and an operand naming it then
/// finds an outer slot. A name no binding of `m` has is a parameter or a loop
/// iterator, which has a slot. `seen` holds the names already being checked.
fn leaves_slot(
    name: &str,
    m: &ANFMethod,
    private_methods: &HashMap<String, ANFMethod>,
    seen: &mut HashSet<(String, String)>,
) -> bool {
    if !seen.insert((m.name.clone(), name.to_string())) {
        return true;
    }
    let mut body = Vec::new();
    flatten_bindings(&m.body, &mut body);
    body.iter().filter(|b| b.name == name).all(|b| {
        let mut tail = |bs: &[ANFBinding], of: &ANFMethod| {
            bs.last().map_or(false, |last| leaves_slot(&last.name, of, private_methods, seen))
        };
        match &b.value {
            ANFValue::LoadConst { .. } => {
                direct_refs(&b.value).iter().all(|r| leaves_slot(r, m, private_methods, seen))
            }
            ANFValue::Call { func, .. } => !matches!(func.as_str(), "assert" | "exit" | "super"),
            ANFValue::If { then, else_branch, results, .. } => {
                results.is_empty() && tail(then, m) && tail(else_branch, m)
            }
            ANFValue::MethodCall { method, .. } => {
                private_methods.get(method).map_or(false, |callee| tail(&callee.body, callee))
            }
            ANFValue::RawScript { out_arity, .. } => *out_arity == 1,
            ANFValue::Assert { .. }
            | ANFValue::UpdateProp { .. }
            | ANFValue::DeserializeState { .. }
            | ANFValue::ArrayLiteral { .. }
            | ANFValue::Loop { .. } => false,
            _ => true,
        }
    })
}

/// F-0408: the first use of a PubKey parameter that `param_needs_width_gate`
/// does not see.
///
/// The gate follows `load_param` bindings, which is how every frontend reads a
/// parameter. `--ir` input can also name the parameter's slot directly, or
/// read it through a name some method on the way gave it (an inlined helper's
/// undeclared `load_param` finds whatever slot carries that name). This walk
/// follows the key by name through every method it reaches and ignores order
/// and rebinding, so it can see too many uses, never too few.
///
/// A key named like a mutable property waits under `__param_<name>` (issue
/// #130), so there the name itself means the state slot, not the key.
struct KeyWalk<'a> {
    private_methods: &'a HashMap<String, ANFMethod>,
    properties: &'a [ANFProperty],
    key: &'a str,
    /// The methods the key may be live in, each with the names that may hold it.
    reached: Vec<(&'a ANFMethod, HashSet<String>)>,
    /// Those names over all methods: what an undeclared read may find.
    anywhere: HashSet<String>,
    returning: HashSet<String>,
    changed: bool,
}

impl<'a> KeyWalk<'a> {
    /// The index in `reached` of `m`.
    fn reach(&mut self, m: &'a ANFMethod) -> usize {
        if let Some(i) = self.reached.iter().position(|(known, _)| std::ptr::eq(*known, m)) {
            return i;
        }
        self.reached.push((m, HashSet::new()));
        self.changed = true;
        self.reached.len() - 1
    }

    fn hold(&mut self, at: usize, name: &str) {
        self.changed |= self.reached[at].1.insert(name.to_string());
    }

    fn refs_hold(&self, at: usize, v: &ANFValue) -> bool {
        direct_refs(v).iter().any(|r| self.ref_holds(at, r))
    }

    /// May a slot some other method named `name`, or a hidden one (`__param_k`,
    /// `k#@1`), hold the key?
    fn outer_holds(&self, name: &str) -> bool {
        let slot = name.split('#').next().unwrap_or(name);
        let slot = slot.strip_prefix("__param_").unwrap_or(slot);
        slot == self.key || self.anywhere.contains(slot) || self.anywhere.contains(name)
    }

    /// Does the operand `r` in method `at` yield the key?
    fn ref_holds(&self, at: usize, r: &str) -> bool {
        let (m, names) = &self.reached[at];
        names.contains(r)
            || (self.outer_holds(r)
                && (r.contains('#') || !leaves_slot(r, m, self.private_methods, &mut HashSet::new())))
    }

    /// Does the last binding of `bs`, its value, hold the key?
    fn tail_holds(&self, at: usize, bs: &[ANFBinding]) -> bool {
        bs.last().map_or(false, |b| self.ref_holds(at, &b.name))
    }

    /// Does a read of `name` in method `at` (0 is the key's own) yield the
    /// key? `prop` is the property a `load_prop` names, if it is declared.
    fn read_holds(&mut self, at: usize, name: &str, prop: Option<&ANFProperty>) -> bool {
        if let Some(p) = prop {
            return !p.readonly && self.anywhere.contains(name);
        }
        let (m, names) = &self.reached[at];
        if m.params.iter().any(|p| p.name == name) {
            return names.contains(name) || (at == 0 && name == self.key);
        }
        if self.outer_holds(name) {
            self.hold(at, name);
        }
        self.reached[at].1.contains(name)
    }

    /// One pass over a block of method `at`; the name of the first binding that
    /// uses the key.
    fn block(&mut self, at: usize, bs: &'a [ANFBinding]) -> Option<&'a str> {
        for b in bs {
            let v = &b.value;
            let holds = match v {
                ANFValue::LoadParam { name, .. } => self.read_holds(at, name, None),
                ANFValue::LoadProp { name, .. } => {
                    let properties = self.properties;
                    self.read_holds(at, name, properties.iter().find(|p| p.name == *name))
                }
                ANFValue::GetStateScript {} => {
                    if self.properties.iter().any(|p| !p.readonly && self.anywhere.contains(&p.name)) {
                        return Some(&b.name);
                    }
                    false
                }
                ANFValue::LoadConst { .. } | ANFValue::ArrayLiteral { .. } => self.refs_hold(at, v),
                ANFValue::MethodCall { object, method, args }
                    if !self.reached[at].1.contains(object) && self.private_methods.contains_key(method) =>
                {
                    let private_methods = self.private_methods;
                    let callee = &private_methods[method];
                    let to = self.reach(callee);
                    for (arg, param) in args.iter().zip(&callee.params) {
                        if self.ref_holds(at, arg) {
                            self.hold(to, &param.name);
                            self.changed |= self.anywhere.insert(param.name.clone());
                        }
                    }
                    self.returning.contains(&callee.name)
                }
                ANFValue::Call { func, .. } if PUBKEY_VERIFY_FUNCS.contains(&func.as_str()) => false,
                _ if self.refs_hold(at, v) => return Some(&b.name),
                ANFValue::If { then, else_branch, .. } => {
                    for arm in [then, else_branch] {
                        if let Some(used) = self.block(at, arm) {
                            return Some(used);
                        }
                    }
                    self.tail_holds(at, then) || self.tail_holds(at, else_branch)
                }
                ANFValue::Loop { body, .. } => {
                    if let Some(used) = self.block(at, body) {
                        return Some(used);
                    }
                    self.tail_holds(at, body)
                }
                _ => false,
            };
            if holds {
                self.hold(at, &b.name);
                self.changed |= self.anywhere.insert(b.name.clone());
            }
        }
        None
    }

    /// The method and binding of the first use of `method`'s parameter `key`.
    fn find(mut self, method: &'a ANFMethod) -> Option<(&'a str, &'a str)> {
        if !self.properties.iter().any(|p| p.name == self.key && !p.readonly) {
            self.anywhere.insert(self.key.to_string());
        }
        self.reached.push((method, self.anywhere.clone()));
        self.changed = true;
        while self.changed {
            self.changed = false;
            let mut at = 0;
            while at < self.reached.len() {
                let m = self.reached[at].0;
                if let Some(used) = self.block(at, &m.body) {
                    return Some((&m.name, used));
                }
                if self.tail_holds(at, &m.body) {
                    self.changed |= self.returning.insert(m.name.clone());
                }
                at += 1;
            }
        }
        None
    }
}

/// F-0408: refuse an `--ir` program whose script leaves out the width gate of a
/// PubKey parameter and still copies the parameter somewhere. Run on the ANF
/// that was lowered, where the gate was decided. The source path does not run
/// it: the frontends read a parameter's value through `load_param`. Shared
/// diagnostic, 7 tiers.
pub fn assert_ir_pubkey_width_gates(program: &ANFProgram) -> Result<(), String> {
    let private_methods: HashMap<String, ANFMethod> = program
        .methods
        .iter()
        .filter(|m| !m.is_public && m.name != "constructor")
        .map(|m| (m.name.clone(), m.clone()))
        .collect();
    for m in program.methods.iter().filter(|m| m.is_public && m.name != "constructor") {
        for p in &m.params {
            if p.param_type != "PubKey" || param_needs_width_gate(&p.name, &p.param_type, m, &private_methods) {
                continue;
            }
            let walk = KeyWalk {
                private_methods: &private_methods,
                properties: &program.properties,
                key: &p.name,
                reached: Vec::new(),
                anywhere: HashSet::new(),
                returning: HashSet::new(),
                changed: false,
            };
            if let Some((use_method, binding)) = walk.find(m) {
                return Err(format!(
                    "IR validation: method '{}': PubKey parameter '{}' is used by binding '{binding}' of method '{use_method}' \
                     outside checkSig / checkMultiSig / hash160, and is reached there by name, not through load_param of the parameter; \
                     its width gate (#180/#213) would be left out",
                    m.name, p.name
                ));
            }
        }
    }
    Ok(())
}

fn builtin_opcodes(name: &str) -> Option<Vec<&'static str>> {
    match name {
        "sha256" => Some(vec!["OP_SHA256"]),
        "ripemd160" => Some(vec!["OP_RIPEMD160"]),
        "hash160" => Some(vec!["OP_HASH160"]),
        "hash256" => Some(vec!["OP_HASH256"]),
        "checkSig" => Some(vec!["OP_CHECKSIG"]),
        "checkMultiSig" => Some(vec!["OP_CHECKMULTISIG"]),
        "len" => Some(vec!["OP_SIZE"]),
        "cat" => Some(vec!["OP_CAT"]),
        "num2bin" => Some(vec!["OP_NUM2BIN"]),
        "bin2num" => Some(vec!["OP_BIN2NUM"]),
        "abs" => Some(vec!["OP_ABS"]),
        "min" => Some(vec!["OP_MIN"]),
        "max" => Some(vec!["OP_MAX"]),
        "within" => Some(vec!["OP_WITHIN"]),
        "split" => Some(vec!["OP_SPLIT"]),
        "left" => Some(vec!["OP_SPLIT", "OP_DROP"]),
        "int2str" => Some(vec!["OP_NUM2BIN"]),
        "bool" => Some(vec!["OP_0NOTEQUAL"]),
        "unpack" => Some(vec!["OP_BIN2NUM"]),
        _ => None,
    }
}

fn binop_opcodes(op: &str) -> Option<Vec<&'static str>> {
    match op {
        "+" => Some(vec!["OP_ADD"]),
        "-" => Some(vec!["OP_SUB"]),
        "*" => Some(vec!["OP_MUL"]),
        "/" => Some(vec!["OP_DIV"]),
        "%" => Some(vec!["OP_MOD"]),
        "===" => Some(vec!["OP_NUMEQUAL"]),
        "!==" => Some(vec!["OP_NUMEQUAL", "OP_NOT"]),
        "<" => Some(vec!["OP_LESSTHAN"]),
        ">" => Some(vec!["OP_GREATERTHAN"]),
        "<=" => Some(vec!["OP_LESSTHANOREQUAL"]),
        ">=" => Some(vec!["OP_GREATERTHANOREQUAL"]),
        "&&" => Some(vec!["OP_BOOLAND"]),
        "||" => Some(vec!["OP_BOOLOR"]),
        "&" => Some(vec!["OP_AND"]),
        "|" => Some(vec!["OP_OR"]),
        "^" => Some(vec!["OP_XOR"]),
        "<<" => Some(vec!["OP_LSHIFT"]),
        ">>" => Some(vec!["OP_RSHIFT"]),
        _ => None,
    }
}

fn unaryop_opcodes(op: &str) -> Option<Vec<&'static str>> {
    match op {
        "!" => Some(vec!["OP_NOT"]),
        "-" => Some(vec!["OP_NEGATE"]),
        "~" => Some(vec!["OP_INVERT"]),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Stack map
// ---------------------------------------------------------------------------

/// Tracks named values on the stack. Index 0 is the bottom; last is the top.
/// Empty string means anonymous/consumed slot.
#[derive(Debug, Clone)]
struct StackMap {
    slots: Vec<String>,
}

impl StackMap {
    fn new(initial: &[String]) -> Self {
        StackMap {
            slots: initial.to_vec(),
        }
    }

    fn depth(&self) -> usize {
        self.slots.len()
    }

    fn push(&mut self, name: &str) {
        self.slots.push(name.to_string());
    }

    fn pop(&mut self) -> String {
        self.slots.pop().expect("stack underflow")
    }

    fn find_depth(&self, name: &str) -> Option<usize> {
        for (i, slot) in self.slots.iter().enumerate().rev() {
            if slot == name {
                return Some(self.slots.len() - 1 - i);
            }
        }
        None
    }

    fn has(&self, name: &str) -> bool {
        self.slots.iter().any(|s| s == name)
    }

    /// How many slots carry the given name (F-0165).
    fn count(&self, name: &str) -> usize {
        self.slots.iter().filter(|s| s.as_str() == name).count()
    }

    fn remove_at_depth(&mut self, depth_from_top: usize) -> String {
        let index = self.slots.len() - 1 - depth_from_top;
        self.slots.remove(index)
    }

    fn peek_at_depth(&self, depth_from_top: usize) -> &str {
        let index = self.slots.len() - 1 - depth_from_top;
        &self.slots[index]
    }

    fn rename_at_depth(&mut self, depth_from_top: usize, new_name: &str) {
        let idx = self.slots.len() - 1 - depth_from_top;
        self.slots[idx] = new_name.to_string();
    }

    fn swap(&mut self) {
        let n = self.slots.len();
        assert!(n >= 2, "stack underflow on swap");
        self.slots.swap(n - 1, n - 2);
    }

    fn dup(&mut self) {
        assert!(!self.slots.is_empty(), "stack underflow on dup");
        let top = self.slots.last().unwrap().clone();
        self.slots.push(top);
    }

    /// Get the set of all non-empty slot names.
    fn named_slots(&self) -> HashSet<String> {
        self.slots.iter().filter(|s| !s.is_empty()).cloned().collect()
    }

    /// How many slots carry each name. The model resolves a name to its
    /// SHALLOWEST slot, so a name held more than once has one live slot and the
    /// rest are dead residue — but they are all still "the name" to a
    /// set-membership test, which is what NEW-018 turned on. See `lower_if`.
    fn name_counts(&self) -> HashMap<String, usize> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for s in &self.slots {
            if !s.is_empty() {
                *counts.entry(s.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// The depths to drop for a multiset of names, taking the SHALLOWEST
    /// occurrences of a name listed more than once — the shallowest slot is the
    /// live one, and it is the one the sibling arm consumed. Returned
    /// deepest-first so removing a deeper slot does not shift a shallower one.
    /// For a name listed once this is exactly `find_depth`, which also resolves
    /// to the shallowest slot.
    fn drop_depths_for(&self, names: &[String]) -> Vec<usize> {
        let mut need: HashMap<&str, usize> = HashMap::new();
        for n in names {
            *need.entry(n.as_str()).or_insert(0) += 1;
        }
        let mut depths: Vec<usize> = Vec::with_capacity(names.len());
        for d in 0..self.depth() {
            let name = self.peek_at_depth(d);
            if name.is_empty() {
                continue;
            }
            if let Some(want) = need.get_mut(name) {
                if *want > 0 {
                    depths.push(d);
                    *want -= 1;
                }
            }
        }
        depths.sort_by(|a, b| b.cmp(a));
        depths
    }

    /// Debug string of the slot names (bottom -> top) for error messages.
    fn debug_slots(&self) -> String {
        self.slots.join(", ")
    }
}

// ---------------------------------------------------------------------------
// Use analysis
// ---------------------------------------------------------------------------

/// Replay `rolls` (arm indices, in turn) over a stack of `depth` slots and
/// return the depth each one rolls from.
fn roll_sequence(depth: usize, rolls: &[usize]) -> Vec<usize> {
    let mut current: Vec<usize> = (0..depth).collect();
    let mut depths = Vec::with_capacity(rolls.len());
    for &index in rolls {
        let pos = current.iter().position(|&c| c == index).unwrap();
        depths.push(current.len() - 1 - pos);
        current.remove(pos);
        current.push(index);
    }
    depths
}

/// Last-use indices of `bindings`, seeded with the array_literal metadata of an ENCLOSING
/// scope (F-081): an if-arm or loop body can consume an array declared before
/// it, and its own bindings do not contain that array_literal. Without the
/// seed an element reached only through the outer array had no last-use here
/// and was consumed at its first read.
fn compute_last_uses_with_arrays(
    bindings: &[ANFBinding],
    inherited_arrays: Option<&HashMap<String, Vec<String>>>,
) -> HashMap<String, usize> {
    let mut last_use = HashMap::new();
    // Pre-scan: map each array_literal binding to its element refs. Used to
    // propagate last-use across the array indirection (the array binding is
    // pure metadata in lower_array_literal — its elements must remain live
    // until the array's consumer, not until the array_literal binding itself).
    let mut array_elems: HashMap<String, Vec<String>> =
        inherited_arrays.cloned().unwrap_or_default();
    // Followed in binding order: a name bound to a second array keeps the first
    // one's elements alive for the reads before that.
    for (i, binding) in bindings.iter().enumerate() {
        // array_literal is metadata-only — do NOT advance its elements'
        // last-use to here; defer to the array's consumer.
        if let ANFValue::ArrayLiteral { elements } = &binding.value {
            array_elems.insert(binding.name.clone(), elements.clone());
            continue;
        }
        // F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus the
        // alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS. Without
        // following it the elements got no last-use at all and were consumed at
        // the first checkMultiSig, so a second read failed.
        if let Some(elems) = ref_target(&binding.value).and_then(|t| array_elems.get(&t).cloned()) {
            array_elems.insert(binding.name.clone(), elems);
        }
        for r in collect_refs(&binding.value) {
            if let Some(elems) = array_elems.get(&r) {
                for e in elems {
                    last_use.insert(e.clone(), i);
                }
            }
            last_use.insert(r, i);
        }
    }
    last_use
}

/// The name an `@ref:<name>` load_const reads.
fn ref_target(value: &ANFValue) -> Option<String> {
    match value.const_value() {
        Some(ConstValue::Str(s)) => s.strip_prefix("@ref:").map(str::to_string),
        _ => None,
    }
}

/// Collect every binding name defined anywhere in a binding sequence,
/// recursing into nested if-branches and loop bodies. Used by lower_loop to
/// distinguish loop-internal (re)definitions from true outer-scope refs.
fn collect_deep_binding_names(bindings: &[ANFBinding]) -> HashSet<String> {
    fn walk(bindings: &[ANFBinding], names: &mut HashSet<String>) {
        for b in bindings {
            names.insert(b.name.clone());
            match &b.value {
                ANFValue::If { then, else_branch, .. } => {
                    walk(then, names);
                    walk(else_branch, names);
                }
                ANFValue::Loop { body, .. } => {
                    walk(body, names);
                }
                _ => {}
            }
        }
    }
    let mut names = HashSet::new();
    walk(bindings, &mut names);
    names
}

/// Locals a loop body REBINDS and then READS AGAIN in the same iteration.
///
/// `compute_last_uses_with_arrays` maps a name to the MAXIMUM index that references it, so
/// for a body like
///
/// ```text
/// t3   = acc + step     (index 1 — reads the value carried in)
/// acc  = @ref:t3        (index 2 — rebinds: renames t3's slot to `acc`)
/// t4   = wacc + acc     (index 3 — reads the value just rebound)
/// ```
///
/// `acc` gets last-use 3. Index 1 is therefore NOT a last use and copies (PICK)
/// instead of consuming, leaving the incoming slot on the stack under the same
/// name as the rebound one; index 3 then IS the last use, and `find_depth`
/// resolves to the topmost match — so it consumes the UPDATED value and leaves
/// the dead incoming one. The next iteration reads that dead slot, and every
/// iteration recomputes from the pre-loop value:
/// `for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc + acc; }`
/// produced `wacc = step*N` where the source says `step*N*(N+1)/2` — silently
/// in a stateless contract, and as a permanently unspendable UTXO in a stateful
/// one (the covenant commits to a continuation the SDK never builds).
/// `outer_refs` does not cover it: `acc` is excluded there precisely because the
/// body binds it.
///
/// The value these names hold at the end of an iteration is live at the start of
/// the next one, so `lower_loop` protects them from consumption exactly like an
/// outer ref. The incoming slot each rebinding shadows is left behind and
/// drained with the rest of the frame at method exit — a name always resolves to
/// its newest slot, so the reads stay correct.
///
/// Both halves of the predicate are load-bearing:
///   - read BEFORE the first rebinding: the name is carried IN from the
///     enclosing scope, rather than being a body-private temp that merely
///     happens to be read after it is bound;
///   - read AFTER the last rebinding: without it the rebound value is dead at
///     the end of the iteration and consuming it is correct. This is what keeps
///     every shipped accumulator (`sum = sum + i`, `off = off + len`)
///     byte-for-byte unchanged.
///
/// NESTED loops: the scan runs over `flatten_nested_loop_bodies(body)`, not
/// over `body` itself. A name rebound only inside an INNER loop is bound at no
/// top-level index of the outer body, so the raw scan classified it as neither
/// an outer ref (`collect_deep_binding_names` excludes it — the body does bind
/// it, deeply) nor a carried rebind, and the outer loop never marked it live.
/// The inner loop's final iteration then consumed it, because `used_after_loop`
/// asks the enclosing scope and the enclosing scope had not been told either,
/// so every outer iteration restarted from the slot the previous one left
/// behind: `for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }`
/// with step = 3 produced `wacc = 24` where the source says 30. Splicing the
/// inner body in at the loop's position preserves the read/rebind/read ordering
/// the inner level already sees, so the outer level draws the same conclusion.
fn collect_loop_carried_rebinds(body: &[ANFBinding]) -> HashSet<String> {
    let flat = flatten_nested_loop_bodies(body);

    let mut first_bind: HashMap<&str, usize> = HashMap::new();
    let mut last_bind: HashMap<&str, usize> = HashMap::new();
    for (i, b) in flat.iter().enumerate() {
        first_bind.entry(b.name.as_str()).or_insert(i);
        last_bind.insert(b.name.as_str(), i);
    }

    let mut read_before_bind: HashSet<String> = HashSet::new();
    let mut read_after_bind: HashSet<String> = HashSet::new();
    for (i, b) in flat.iter().enumerate() {
        for r in collect_refs(&b.value) {
            if first_bind.get(r.as_str()).is_some_and(|&first| i < first) {
                read_before_bind.insert(r.clone());
            }
            if last_bind.get(r.as_str()).is_some_and(|&last| i > last) {
                read_after_bind.insert(r);
            }
        }
    }

    read_before_bind
        .into_iter()
        .filter(|r| read_after_bind.contains(r))
        .collect()
}

/// The binding sequence with every nested `loop` binding — and every `if`
/// binding — replaced, in place, by its own (recursively flattened) body.
///
/// Only `collect_loop_carried_rebinds` uses this, and only to order reads
/// against rebindings. Neither replaced binding contributes a stack slot that
/// predicate reasons about, so dropping it loses nothing; splicing the sub-body
/// in at its position is what lets an enclosing loop see a rebinding one level
/// down.
///
/// `if` arms ARE spliced, in `then ++ else` order, even though they are
/// alternatives rather than a sequence. The predicate asks only "is this name
/// read, then rebound, then read again", and treating the arms as a sequence
/// can only ADD names to the carried set, never remove one — conservative in
/// the safe direction. Without it a local rebound ONLY inside an `if` arm was
/// bound at no index the predicate could see: neither an outer ref
/// (`deep_body_binding_names` excludes it, since the body does bind it, deeply)
/// nor a carried rebind. The loop consumed it and the next iteration had
/// nothing to read, so `for (i<2) { if (i<5) { acc = acc + step; }
/// wacc = wacc + acc; }` was REJECTED outright with
/// `Value 'acc' not found on stack` — the loud face of the same gap the
/// merged-local protection in `lower_if` fixes silently at K>=2.
///
/// The `if` binding itself is NOT re-appended after its arms. Appending it
/// would count the arms' reads a second time at an index past every arm
/// rebinding, making a local that BOTH arms rebind look "read after its last
/// rebinding" — which protected a K=1 alias that must stay consumable.
///
/// A body with no nested loop and no `if` is returned entry-for-entry
/// unchanged, which is what makes this byte-neutral for every flat loop.
fn flatten_nested_loop_bodies(body: &[ANFBinding]) -> Vec<&ANFBinding> {
    if !body
        .iter()
        .any(|b| matches!(b.value, ANFValue::Loop { .. } | ANFValue::If { .. }))
    {
        return body.iter().collect();
    }
    let mut flat: Vec<&ANFBinding> = Vec::with_capacity(body.len());
    for b in body {
        match &b.value {
            ANFValue::Loop { body: inner, .. } => {
                flat.extend(flatten_nested_loop_bodies(inner));
            }
            ANFValue::If {
                then, else_branch, ..
            } => {
                flat.extend(flatten_nested_loop_bodies(then));
                flat.extend(flatten_nested_loop_bodies(else_branch));
            }
            _ => flat.push(b),
        }
    }
    flat
}


/// F-0032: which names a binding sequence reads and rebinds, path by path.
///
/// The two arms of an `if` are alternatives: a rebinding in one arm only is
/// not on every path, and a read in one arm does not see the other arm's
/// rebinding. A loop body counts as run once, which gives the same three sets
/// as running it any larger number of times; a loop with a zero count binds
/// nothing (its reads are still counted, as `collect_refs` counts them).
#[derive(Default)]
struct NameFlow {
    /// Read on some path before that path rebinds the name.
    read_first: HashSet<String>,
    /// Rebound on every path.
    always_bound: HashSet<String>,
    /// Read on some path and not rebound after that read.
    read_last: HashSet<String>,
}

impl NameFlow {
    fn reads(refs: impl IntoIterator<Item = String>) -> NameFlow {
        let read_first: HashSet<String> = refs.into_iter().collect();
        NameFlow { read_last: read_first.clone(), read_first, ..NameFlow::default() }
    }

    /// Append the flow of the code that runs next.
    fn then(&mut self, next: NameFlow) {
        for n in next.read_first {
            if !self.always_bound.contains(&n) {
                self.read_first.insert(n);
            }
        }
        for n in next.always_bound {
            self.read_last.remove(&n);
            self.always_bound.insert(n);
        }
        self.read_last.extend(next.read_last);
    }
}

fn name_flow(bindings: &[ANFBinding]) -> NameFlow {
    let mut flow = NameFlow::default();
    for b in bindings {
        match &b.value {
            ANFValue::If { cond, then, else_branch, .. } => {
                flow.then(NameFlow::reads([cond.clone()]));
                let mut t = name_flow(then);
                let e = name_flow(else_branch);
                t.read_first.extend(e.read_first);
                t.read_last.extend(e.read_last);
                t.always_bound.retain(|n| e.always_bound.contains(n));
                flow.then(t);
            }
            ANFValue::Loop { count, body, .. } => {
                let mut f = name_flow(body);
                if *count == 0 {
                    f.always_bound.clear();
                }
                flow.then(f);
            }
            v => flow.then(NameFlow::reads(collect_refs(v))),
        }
        flow.read_last.remove(&b.name);
        flow.always_bound.insert(b.name.clone());
    }
    flow
}

/// F-0032: for each of `names`, one more than the index of the last of
/// `bindings` that rebinds it on every path, or 0 when none does.
fn last_rebinds(names: &HashSet<String>, bindings: &[ANFBinding]) -> HashMap<String, usize> {
    let mut last: HashMap<String, usize> = names.iter().map(|n| (n.clone(), 0)).collect();
    if last.is_empty() {
        return last;
    }
    for (i, b) in bindings.iter().enumerate() {
        for n in name_flow(std::slice::from_ref(b)).always_bound {
            if let Some(l) = last.get_mut(&n) {
                *l = i + 1;
            }
        }
    }
    last
}

/// F-0032: the names whose LAST read in a loop body can consume the value the
/// lap ends with: the read is not followed by a rebinding on some path.
///
/// The last-use map knows nothing past the end of the body, so that read ROLLs
/// the slot away. When the next lap or the code after the loop still reads the
/// name, it finds the slot of an EARLIER value under the same name:
/// `for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)` checked `e`
/// against the value `acc` had before the loop, byte-identically in all seven
/// tiers. `lower_loop` keeps such a slot when the value is live at the end of
/// the lap.
///
/// `x + x` is left out: a name read by both operands is copied for each of
/// them (`operand_consume`), so its slot survives anyway.
fn last_reads_reaching_end(body: &[ANFBinding]) -> HashSet<String> {
    let mut reaching = HashSet::new();
    let mut decided: HashSet<String> = HashSet::new();
    for b in body.iter().rev() {
        let f = name_flow(std::slice::from_ref(b));
        let copied = matches!(&b.value, ANFValue::BinOp { left, right, .. } if left == right);
        for n in f.read_last {
            if !decided.contains(&n) && !copied {
                reaching.insert(n);
            }
        }
        decided.extend(f.always_bound);
        decided.extend(collect_refs(&b.value));
    }
    reaching
}

fn collect_refs(value: &ANFValue) -> Vec<String> {
    let mut refs = Vec::new();
    match value {
        ANFValue::LoadParam { name } => {
            // Track param name so last-use analysis keeps the param on the stack
            // (via PICK) until its final load_param, then consumes it (via ROLL).
            refs.push(name.clone());
        }
        ANFValue::LoadProp { .. }
        | ANFValue::GetStateScript { .. } => {}

        ANFValue::LoadConst { value: v } => {
            // load_const with @ref: values reference another binding.
            // F-268 / CL-BUG-049: `strip_prefix` never panics on a non-ASCII
            // string (unlike the old `s.len() > 5 && &s[..5] == "@ref:"`).
            if let Some(s) = v.as_str() {
                if let Some(ref_name) = s.strip_prefix("@ref:") {
                    refs.push(ref_name.to_string());
                }
            }
        }

        ANFValue::BinOp { left, right, .. } => {
            refs.push(left.clone());
            refs.push(right.clone());
        }
        ANFValue::UnaryOp { operand, .. } => {
            refs.push(operand.clone());
        }
        ANFValue::Call { args, .. } => {
            refs.extend(args.iter().cloned());
        }
        ANFValue::MethodCall { object, args, .. } => {
            refs.push(object.clone());
            refs.extend(args.iter().cloned());
        }
        ANFValue::If {
            cond,
            then,
            else_branch,
            ..
        } => {
            refs.push(cond.clone());
            for b in then {
                refs.extend(collect_refs(&b.value));
            }
            for b in else_branch {
                refs.extend(collect_refs(&b.value));
            }
        }
        ANFValue::Loop { body, .. } => {
            for b in body {
                refs.extend(collect_refs(&b.value));
            }
        }
        ANFValue::Assert { value, .. } => {
            refs.push(value.clone());
        }
        ANFValue::UpdateProp { value, .. } => {
            refs.push(value.clone());
        }
        ANFValue::CheckPreimage { preimage, .. } => {
            refs.push(preimage.clone());
        }
        ANFValue::DeserializeState { preimage } => {
            refs.push(preimage.clone());
        }
        ANFValue::AddOutput { satoshis, state_values, preimage } => {
            refs.push(satoshis.clone());
            refs.extend(state_values.iter().cloned());
            if !preimage.is_empty() {
                refs.push(preimage.clone());
            }
        }
        ANFValue::AddRawOutput { satoshis, script_bytes } => {
            refs.push(satoshis.clone());
            refs.push(script_bytes.clone());
        }
        ANFValue::AddDataOutput { satoshis, script_bytes } => {
            refs.push(satoshis.clone());
            refs.push(script_bytes.clone());
        }
        ANFValue::ArrayLiteral { elements } => {
            refs.extend(elements.iter().cloned());
        }
        ANFValue::RawScript { .. } => {
            // Opaque byte span — no SSA operand refs. Stack effect is declared
            // via in_arity / out_arity.
        }
    }
    refs
}

// ---------------------------------------------------------------------------
// N-264: iterative lowering
// ---------------------------------------------------------------------------

/// A suspended step of the lowering. `lower_bindings`, `lower_if`,
/// `lower_loop` and `inline_method_call` are tasks: each place one used to
/// CALL another (an if's two arms, a loop body, an inlined private method's
/// body) now RETURNS the child as a [`LowerStep`], and [`run_lower_tasks`]
/// keeps the suspended parents on an explicit heap stack.
///
/// Why: private methods are inlined at every call site, so F-213's per-method
/// nesting bound (128) and N-180's call-depth bound (128) compose
/// multiplicatively — a chain of D helpers that each call the next under K
/// nested ifs is D*K nested ifs here, and the recursive lowering overflowed a
/// 2 MiB thread stack at D=8 x 120 and the CLI's main thread at D=32 x 120
/// (user decision R106: lower iteratively). Every statement runs in the same
/// order, against the same state, as in the recursive version, so the
/// emitted ops are unchanged. A panic abandons the whole lowering, as before.
///
/// Branch arms lower in their OWN context: a task that returns
/// [`LowerStep::Arm`] hands that context to the driver, the arm's task runs
/// against it, and the driver hands it back through `receive_arm` when the
/// arm is done. Every other task runs against the context of the task below
/// it (an inlined body or a loop body lowers in the caller's context).
enum LowerTask<'a> {
    Bindings(BindingsTask<'a>),
    If(Box<IfTask<'a>>),
    Inline(InlineTask<'a>),
    Loop(Box<LoopTask<'a>>),
}

enum LowerStep<'a> {
    /// The task is finished.
    Done,
    /// Run this child in the same context, then step the task again.
    Child(LowerTask<'a>),
    /// Run this child in the given branch-arm context, then hand the context
    /// back (`receive_arm`) and step the task again.
    Arm(LoweringContext, LowerTask<'a>),
}

impl<'a> LowerTask<'a> {
    fn step(&mut self, ctx: &mut LoweringContext, arena: &'a HashMap<String, ANFMethod>) -> LowerStep<'a> {
        match self {
            LowerTask::Bindings(t) => t.step(ctx, arena),
            LowerTask::If(t) => t.step(ctx),
            LowerTask::Inline(t) => t.step(ctx),
            LowerTask::Loop(t) => t.step(ctx, arena),
        }
    }

    fn receive_arm(&mut self, arm: LoweringContext) {
        match self {
            LowerTask::If(t) => t.receive_arm(arm),
            _ => unreachable!("only an if-task lowers a branch arm"),
        }
    }
}

/// Run `root` against `root_ctx`, and every child it returns, depth-first on
/// an explicit stack. `arena` holds the private methods whose bodies inlined
/// calls lower — content-equal to every context's `private_methods`.
fn run_lower_tasks<'a>(
    root_ctx: &mut LoweringContext,
    arena: &'a HashMap<String, ANFMethod>,
    root: LowerTask<'a>,
) {
    // Each task, and whether it runs in an arm context of its own.
    let mut tasks: Vec<(LowerTask<'a>, bool)> = vec![(root, false)];
    let mut arms: Vec<LoweringContext> = Vec::new();
    while let Some((task, _)) = tasks.last_mut() {
        let ctx = match arms.last_mut() {
            Some(arm) => arm,
            None => &mut *root_ctx,
        };
        match task.step(ctx, arena) {
            LowerStep::Done => {
                let (_, owns_arm) = tasks.pop().unwrap();
                if owns_arm {
                    let arm = arms.pop().unwrap();
                    tasks.last_mut().unwrap().0.receive_arm(arm);
                }
            }
            LowerStep::Child(child) => tasks.push((child, false)),
            LowerStep::Arm(arm, child) => {
                arms.push(arm);
                tasks.push((child, true));
            }
        }
    }
}

/// `lower_bindings` as a resumable task (N-264).
struct BindingsTask<'a> {
    bindings: &'a [ANFBinding],
    last_uses: HashMap<String, usize>,
    last_assert_idx: isize,
    terminal_if_idx: isize,
    i: usize,
    awaiting_child: bool,
}

impl<'a> BindingsTask<'a> {
    /// `lower_bindings`' setup, run against `ctx` when the task is built —
    /// immediately before its first step. `inherited_arrays` is the enclosing
    /// scope's array_literal metadata, which a branch arm's liveness must see
    /// (F-081).
    fn start(
        ctx: &mut LoweringContext,
        bindings: &'a [ANFBinding],
        terminal_assert: bool,
        inherited_arrays: Option<&HashMap<String, Vec<String>>>,
    ) -> Self {
        ctx.local_bindings = bindings.iter().map(|b| b.name.clone()).collect();
        let mut last_uses = compute_last_uses_with_arrays(bindings, inherited_arrays);
        ctx.extend_last_uses_for_helpers(bindings, &mut last_uses);

        // Protect parent-scope refs that are still needed after this scope
        if let Some(ref protected) = ctx.outer_protected_refs {
            for r in protected {
                last_uses.insert(r.clone(), bindings.len());
            }
        }

        // Find the terminal binding index (if terminal_assert is set).
        // If the last binding is an 'if' whose branches end in asserts,
        // that 'if' is the terminal point (not an earlier standalone assert).
        // Only an assert that IS the last binding may leave its value as the
        // result (N-005): any later binding (e.g. a terminal asm() raw_script
        // with out_arity 1) pushes its own result, the cleanup NIPs the
        // assert's value away, and the check is never enforced. Such an
        // assert gets OP_VERIFY.
        let mut last_assert_idx: isize = -1;
        let mut terminal_if_idx: isize = -1;
        if terminal_assert {
            let last_binding = bindings.last();
            if let Some(b) = last_binding {
                if matches!(&b.value, ANFValue::If { .. }) {
                    terminal_if_idx = (bindings.len() - 1) as isize;
                } else if matches!(&b.value, ANFValue::Assert { .. }) {
                    last_assert_idx = (bindings.len() - 1) as isize;
                }
            }
        }
        BindingsTask {
            bindings,
            last_uses,
            last_assert_idx,
            terminal_if_idx,
            i: 0,
            awaiting_child: false,
        }
    }

    fn step(&mut self, ctx: &mut LoweringContext, arena: &'a HashMap<String, ANFMethod>) -> LowerStep<'a> {
        if self.awaiting_child {
            self.awaiting_child = false;
            if self.i + 1 < self.bindings.len() {
                ctx.refuse_unread_result(&self.bindings[self.i], &self.last_uses);
            }
            ctx.current_source_loc = None;
            self.i += 1;
        }
        let last_assert_idx = self.last_assert_idx;
        let terminal_if_idx = self.terminal_if_idx;
        while self.i < self.bindings.len() {
            let i = self.i;
            let binding: &'a ANFBinding = &self.bindings[i];
            let last_uses = &self.last_uses;
            // Propagate source location from ANF binding to StackOps
            ctx.current_source_loc = binding.source_loc.clone();

            let child = if matches!(&binding.value, ANFValue::Assert { .. }) && i as isize == last_assert_idx {
                // Terminal assert: leave value on stack instead of OP_VERIFY
                if let ANFValue::Assert { value, .. } = &binding.value {
                    ctx.lower_assert(value, i, last_uses, true);
                }
                None
            } else if matches!(&binding.value, ANFValue::If { .. }) && i as isize == terminal_if_idx {
                // Terminal if: propagate terminalAssert into both branches
                if let ANFValue::If { cond, then, else_branch, results } = &binding.value {
                    Some(ctx.lower_if_task(&binding.name, cond, then, else_branch, results, i, last_uses, true))
                } else {
                    None
                }
            } else {
                ctx.note_last_arg_literal(self.bindings, i);
                ctx.lower_binding_task(binding, &self.bindings[i + 1..], i, last_uses, arena)
            };
            if let Some(child) = child {
                self.awaiting_child = true;
                return LowerStep::Child(child);
            }
            // N-385: the TS reference clears the location after every binding,
            // so the ops emitted after the last one (the method-tail cleanup,
            // the dispatch OP_ELSE/OP_ENDIF) stay unmapped.
            ctx.current_source_loc = None;
            self.i += 1;
        }
        LowerStep::Done
    }
}

/// `lower_if` as a resumable task (N-264): the head ran when the task was
/// built; each arm is lowered as a child task in its own context; the tail
/// reconciles the arms exactly as the recursive version did.
struct IfTask<'a> {
    binding_name: &'a str,
    then_bindings: &'a [ANFBinding],
    else_bindings: &'a [ANFBinding],
    results: &'a [String],
    terminal_assert: bool,
    protected_refs: Option<HashSet<String>>,
    pre_if_names: HashSet<String>,
    /// F-0032: names an enclosing loop reads again after this `if`.
    live_after: HashSet<String>,
    /// Whether a later binding reads the value of this `if`.
    value_read: bool,
    then_ctx: Option<LoweringContext>,
    else_ctx: Option<LoweringContext>,
    phase: u8,
}

impl<'a> IfTask<'a> {
    fn step(&mut self, ctx: &mut LoweringContext) -> LowerStep<'a> {
        match self.phase {
            0 => {
                self.phase = 1;
                let mut then_ctx = self.then_ctx.take().unwrap();
                let task = BindingsTask::start(
                    &mut then_ctx, self.then_bindings, self.terminal_assert, Some(&ctx.array_elements),
                );
                LowerStep::Arm(then_ctx, LowerTask::Bindings(task))
            }
            1 => {
                self.phase = 2;
                let then_ctx = self.then_ctx.as_mut().unwrap();
                let mut else_ctx = ctx.lower_if_mid(
                    then_ctx, &self.pre_if_names, self.protected_refs.take().unwrap(), self.terminal_assert,
                    &self.live_after, self.else_bindings,
                );
                let task = BindingsTask::start(
                    &mut else_ctx, self.else_bindings, self.terminal_assert, Some(&ctx.array_elements),
                );
                LowerStep::Arm(else_ctx, LowerTask::Bindings(task))
            }
            _ => {
                ctx.lower_if_tail(
                    self.binding_name,
                    self.then_bindings,
                    self.else_bindings,
                    self.results,
                    &self.pre_if_names,
                    self.terminal_assert,
                    self.value_read,
                    self.then_ctx.take().unwrap(),
                    self.else_ctx.take().unwrap(),
                );
                for arm in [self.then_bindings, self.else_bindings] {
                    for name in collect_deep_binding_names(arm) {
                        ctx.forget_arrays(&name, false);
                    }
                }
                LowerStep::Done
            }
        }
    }

    fn receive_arm(&mut self, arm: LoweringContext) {
        if self.phase == 1 {
            self.then_ctx = Some(arm);
        } else {
            self.else_ctx = Some(arm);
        }
    }
}

/// `inline_method_call` as a resumable task (N-264): the arguments were bound
/// when the task was built; the body lowers in the caller's context as a
/// child task; then the result is renamed and the caller's hidden names restored.
struct InlineTask<'a> {
    binding_name: &'a str,
    method: &'a ANFMethod,
    /// X-0004 / X-0005: the names hidden from the helper and the suffix that
    /// hid them (see `hide_caller_slots`).
    hidden: (HashSet<String>, String),
    /// The slot origins the helper body lowers under; the caller's while it is
    /// lowered.
    slot_origins: HashMap<String, Option<String>>,
    body_lowered: bool,
    /// The protected-ref set the helper body lowers under (None: unchanged),
    /// and the caller's own, restored after the body.
    protected: Option<HashSet<String>>,
    prev_protected: Option<HashSet<String>>,
    /// F-0130: the caller's `declared_arm`, cleared while the body lowers.
    prev_declared_arm: Option<std::rc::Rc<(HashMap<String, usize>, Vec<String>)>>,
    prev_in_inlined_helper: bool,
    /// F-0032: the caller's `live_at_end`, cleared while the body lowers.
    prev_live_at_end: HashMap<String, usize>,
    /// The caller's array metadata: the helper's arrays and the caller's share
    /// no names either way.
    prev_arrays: (HashMap<String, Vec<String>>, HashMap<String, usize>),
    /// The caller's own bindings, for its `@ref:` aliases after the call: with
    /// the helper's names left here, each of them was copied and the original
    /// stayed on the stack.
    prev_local_bindings: HashSet<String>,
    prev_span_outputs: HashSet<String>,
    /// The slots below the helper's arguments (see `drop_helper_leftovers`).
    caller_slots: Vec<String>,
}

impl<'a> InlineTask<'a> {
    fn step(&mut self, ctx: &mut LoweringContext) -> LowerStep<'a> {
        if !self.body_lowered {
            self.body_lowered = true;
            if let Some(p) = self.protected.take() {
                ctx.outer_protected_refs = Some(p);
            }
            // F-0130: the helper's own bindings are not rebindings of the
            // caller's names, even where they share one. See
            // `drop_rebind_predecessors`.
            self.prev_declared_arm = ctx.declared_arm.take();
            self.prev_in_inlined_helper = ctx.in_inlined_helper;
            ctx.in_inlined_helper = true;
            self.prev_live_at_end = std::mem::take(&mut ctx.live_at_end);
            self.prev_arrays = (std::mem::take(&mut ctx.array_elements), std::mem::take(&mut ctx.array_lengths));
            self.prev_local_bindings = ctx.local_bindings.clone();
            self.prev_span_outputs = std::mem::take(&mut ctx.span_outputs);
            std::mem::swap(&mut self.slot_origins, &mut ctx.slot_origins);
            // Lower the method body
            let task = BindingsTask::start(ctx, &self.method.body, false, None);
            return LowerStep::Child(LowerTask::Bindings(task));
        }
        ctx.live_at_end = std::mem::take(&mut self.prev_live_at_end);
        (ctx.array_elements, ctx.array_lengths) = std::mem::take(&mut self.prev_arrays);
        ctx.in_inlined_helper = self.prev_in_inlined_helper;
        ctx.declared_arm = self.prev_declared_arm.take();
        ctx.outer_protected_refs = self.prev_protected.take();
        ctx.local_bindings = std::mem::take(&mut self.prev_local_bindings);
        std::mem::swap(&mut self.slot_origins, &mut ctx.slot_origins);
        ctx.inline_method_call_tail(self.binding_name, self.method, &self.hidden, &self.caller_slots, std::mem::take(&mut self.prev_span_outputs));
        LowerStep::Done
    }
}

/// `lower_loop` as a resumable task (N-264).
struct LoopTask<'a> {
    count: usize,
    body: &'a [ANFBinding],
    iter_var: &'a str,
    start_bigint: BigInt,
    step_bigint: BigInt,
    loop_binding_index: Option<usize>,
    enclosing_last_uses: Option<HashMap<String, usize>>,
    outer_refs: HashSet<String>,
    outer_arrays: HashMap<String, Vec<String>>,
    prev_local_bindings: Option<HashSet<String>>,
    /// Current iteration, and body index within it (`None`: not begun).
    i: usize,
    j: Option<usize>,
    last_uses: HashMap<String, usize>,
    loop_loc: Option<crate::ir::SourceLocation>,
    awaiting_child: bool,
    /// F-0165: slots named like the iterator before this lap pushed it.
    shadowed: usize,
    /// F-0032: see the set-up in `lower_loop_task`.
    reaching: HashSet<String>,
    live_mid: HashSet<String>,
    live_final: HashSet<String>,
    end_of_mid_lap: HashMap<String, usize>,
    end_of_final_lap: HashMap<String, usize>,
    drop_superseded: HashMap<String, usize>,
    prev_live_at_end: HashMap<String, usize>,
}

impl<'a> LoopTask<'a> {
    /// F-0032: body binding `j` has just been lowered.
    fn drop_superseded(&self, ctx: &mut LoweringContext, j: usize) {
        let name = &self.body[j].name;
        if let Some(&held) = self.drop_superseded.get(name) {
            ctx.drop_superseded_slots(name, held);
        }
    }

    fn step(&mut self, ctx: &mut LoweringContext, arena: &'a HashMap<String, ANFMethod>) -> LowerStep<'a> {
        if self.awaiting_child {
            self.awaiting_child = false;
            if let Some(j) = self.j {
                ctx.refuse_unread_result(&self.body[j], &self.last_uses);
                ctx.drop_rebind_predecessors(&self.body[j].name); // F-0130
                self.drop_superseded(ctx, j);
            }
            ctx.current_source_loc = self.loop_loc.clone();
            self.j = self.j.map(|j| j + 1);
        }
        loop {
            if self.j.is_none() {
                if self.i >= self.count {
                    break;
                }
                let i = self.i;
                // Push the iteration variable value: start + i*step (issue #121).
                let iter_val = &self.start_bigint + BigInt::from(i as i128) * &self.step_bigint;
                // F-0165: slots already carrying the iterator's name belong to an
                // enclosing scope (an inlined helper's loop named like a caller local).
                self.shadowed = ctx.sm.count(self.iter_var);
                ctx.emit_op(StackOp::Push(PushValue::Int(iter_val)));
                ctx.sm.push(self.iter_var);

                let mut last_uses = compute_last_uses_with_arrays(self.body, Some(&self.outer_arrays));
                ctx.extend_last_uses_for_helpers(self.body, &mut last_uses);

                // Prevent outer-scope refs from being consumed by setting their
                // last-use beyond any body binding index:
                //  - in non-final iterations: always (the next iteration re-reads them);
                //  - in the FINAL iteration: when the enclosing scope still references
                //    them AFTER the loop. Previously the final iteration consumed
                //    every outer ref at its last body use, so a method param (or
                //    const) referenced after the loop was gone from the stack and was
                //    silently lowered to an OP_0/empty push — compilation succeeded,
                //    the env-based interpreter passed, but the emitted Script failed
                //    at runtime (silent interpreter <-> Script divergence).
                let is_final_iteration = i == self.count - 1;
                for ref_name in &self.outer_refs {
                    let used_after_loop = match (self.loop_binding_index, self.enclosing_last_uses.as_ref()) {
                        (Some(idx), Some(elu)) => elu.get(ref_name).map_or(false, |&lu| lu > idx),
                        _ => false,
                    };
                    if !is_final_iteration || used_after_loop {
                        last_uses.insert(ref_name.clone(), self.body.len());
                    }
                }

                let live = if is_final_iteration { &self.live_final } else { &self.live_mid };
                for n in self.reaching.intersection(live) {
                    last_uses.insert(n.clone(), self.body.len());
                }
                self.prev_live_at_end = std::mem::replace(
                    &mut ctx.live_at_end,
                    if is_final_iteration { self.end_of_final_lap.clone() } else { self.end_of_mid_lap.clone() },
                );

                self.last_uses = last_uses;
                // F-259: each body binding's ops carry that binding's own location
                // (a binding without one keeps the loop's). The iteration-variable
                // push above and the cleanup below stay on the loop's location.
                self.loop_loc = ctx.current_source_loc.clone();
                self.j = Some(0);
            }
            let mut j = self.j.unwrap();
            while j < self.body.len() {
                let binding: &'a ANFBinding = &self.body[j];
                if binding.source_loc.is_some() {
                    ctx.current_source_loc = binding.source_loc.clone();
                }
                ctx.note_last_arg_literal(self.body, j);
                if let Some(child) = ctx.lower_binding_task(binding, &self.body[j + 1..], j, &self.last_uses, arena) {
                    self.j = Some(j);
                    self.awaiting_child = true;
                    return LowerStep::Child(child);
                }
                ctx.drop_rebind_predecessors(&binding.name); // F-0130
                self.drop_superseded(ctx, j);
                ctx.current_source_loc = self.loop_loc.clone();
                j += 1;
            }
            ctx.live_at_end = std::mem::take(&mut self.prev_live_at_end);

            // Clean up the iteration variable if it was not consumed by the body.
            // The body may not reference iter_var at all, leaving it on the stack.
            //
            // R-186 / R-292: it is not always on TOP when that happens. A body
            // whose last binding LEAVES a value — the accumulator
            // `sum = sum + x`, which rebinds `sum` in place and ends holding it
            // — buries the iteration variable one slot down. Dropping only at
            // depth 0 left one slot behind per iteration, until the leak alone
            // crossed MAX_STACK_DEPTH and the compiler refused a contract with a
            // working set of three. Removing it wherever it sits is the same
            // operation `drain_branch_private_residue` performs, spelled the
            // same way.
            //
            // F-0165: inside an inlined helper, only when the body left the
            // iterator's OWN slot. A name lookup alone also finds an enclosing
            // slot of the same name — the caller's local — and dropped it once
            // the body had consumed the iterator. The iterator is pushed above
            // every such slot and every lookup of the name resolves to it while
            // it lives, so when the count exceeds `shadowed` the shallowest
            // match is the iterator. With no collision `shadowed` is 0: the old
            // condition. Outside a helper the name test is kept as it was: the
            // frontend alpha-renames a same-method collision (N-046), so only
            // hand-built --ir reaches one, and its pinned bytes (F-0092) stay put.
            let own_slot_left = if ctx.in_inlined_helper {
                ctx.sm.count(self.iter_var) > self.shadowed
            } else {
                ctx.sm.has(self.iter_var)
            };
            if own_slot_left {
                match ctx.sm.find_depth(self.iter_var) {
                    Some(0) => {
                        ctx.emit_op(StackOp::Drop);
                        ctx.sm.pop();
                    }
                    Some(1) => {
                        ctx.emit_op(StackOp::Nip);
                        ctx.sm.remove_at_depth(1);
                    }
                    Some(depth) => {
                        ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                        ctx.sm.push("");
                        ctx.emit_op(StackOp::Roll { depth });
                        ctx.sm.pop();
                        let rolled = ctx.sm.remove_at_depth(depth);
                        ctx.sm.push(&rolled);
                        ctx.emit_op(StackOp::Drop);
                        ctx.sm.pop();
                    }
                    None => {}
                }
            }
            self.i += 1;
            self.j = None;
        }
        // Restore localBindings
        ctx.local_bindings = self.prev_local_bindings.take().unwrap();
        // Note: loops are statements, not expressions — they don't produce a
        // physical stack value. Do NOT push a dummy stackMap entry, as it would
        // desync the stackMap depth from the physical stack.
        LowerStep::Done
    }
}

// ---------------------------------------------------------------------------
// Lowering context
// ---------------------------------------------------------------------------

struct LoweringContext {
    sm: StackMap,
    ops: Vec<StackOp>,
    /// Parallel to `ops`: source location for each emitted op.
    source_locs: Vec<Option<crate::ir::SourceLocation>>,
    max_depth: usize,
    properties: Vec<ANFProperty>,
    /// Shared, not owned: every branch-arm context carries the same map, and
    /// cloning it per arm deep-copied every private method's body once per
    /// nested if — O(D^2 * K^2) for N-264's D-helper x K-if chain.
    private_methods: std::rc::Rc<HashMap<String, ANFMethod>>,
    /// R-010: true when the emitter supplies the script-level
    /// OP_CODESEPARATOR, so `lower_check_preimage` must not emit its own.
    script_level_code_separator: bool,
    /// Binding names defined in the current lowerBindings scope.
    /// Used by @ref: handler to decide whether to consume (local) or copy (outer-scope).
    local_bindings: HashSet<String>,
    /// Parent-scope refs that must not be consumed (used after current if-branch).
    outer_protected_refs: Option<HashSet<String>>,
    /// True when executing inside an if-branch. update_prop skips old-value
    /// removal so that the same-property detection in lower_if can handle it.
    inside_branch: bool,
    /// F-0130: also set on the arms of an `if` without results that is nested
    /// in such an arm (its own, empty, results apply).
    /// F-0130: set on the arm of an `if` that declares results, as
    /// `(parent name counts, declared results)`. `None` everywhere else, and
    /// while an inlined helper's body is lowered. See
    /// `drop_rebind_predecessors`.
    declared_arm: Option<std::rc::Rc<(HashMap<String, usize>, Vec<String>)>>,
    /// F-0130: true while an inlined helper's body is lowered, and in every
    /// arm context created under it. An `if` there never sets `declared_arm`:
    /// the helper's bindings are numbered from `t0` again, so a name its loop
    /// body binds can also name a slot of the CALLER that is live across the
    /// call.
    in_inlined_helper: bool,
    /// True when the public method being lowered reaches an `asm()` span that
    /// pops slots (`raw_script` with `in_arity` above 0), in every arm context
    /// too. Such a span finds its operands by position, so an inlined helper may
    /// leave only its result. See `drop_helper_leftovers`.
    slots_read_by_position: bool,
    /// Names of slots that hold an output of an `asm()` span, in the method
    /// being lowered. A call or an `if` whose result is such a slot adds its own
    /// name, so the output is still known after it was renamed.
    span_outputs: HashSet<String>,
    /// Names of the slots that `asm()` spans popped in this context, without
    /// the own slots of inlined helpers. `lower_if` keeps those the arm
    /// inherited.
    span_pops: Vec<String>,
    /// While helpers are inlined in this context: the name a slot had in the
    /// body the context lowers, or `None` for a slot that one of the helpers
    /// owns. A name that is not in the map stands for itself.
    slot_origins: HashMap<String, Option<String>>,
    /// How many outputs of `asm()` spans helpers left; numbers the next one.
    helper_outputs: usize,
    /// F-0032: enclosing-loop locals whose value at the end of the sequence
    /// being lowered is read again, by the next lap or after the loop. The
    /// last-use map does not say so for a name the sequence does not read last,
    /// so `lower_if` checks this map before it lets a stale copy of such a name
    /// win. Emits nothing.
    live_at_end: HashMap<String, usize>,
    /// In an `if` arm: how often the parent held each name when the arm began.
    parent_counts: HashMap<String, usize>,
    /// Current source location from the ANF binding being lowered.
    current_source_loc: Option<crate::ir::SourceLocation>,
    /// The integer literal the last argument of the call being lowered holds
    /// (a Merkle depth), set by [`Self::note_last_arg_literal`].
    last_arg_literal: Option<num_bigint::BigInt>,
    /// Element counts for array_literal bindings (used by checkMultiSig).
    array_lengths: HashMap<String, usize>,
    /// Element refs for array_literal bindings (used by checkMultiSig).
    array_elements: HashMap<String, Vec<String>>,
    /// Method params whose names collide with a MUTABLE property. Maps the
    /// param name to the reserved stack-slot name its witness value lives
    /// under, so `lower_load_param` reads the param and not the same-named
    /// deserialized property slot (issue #130). Empty for the common
    /// no-collision case, so all other contracts are byte-identical.
    renamed_params: HashMap<String, String>,
    /// Memo for `helper_outer_reads`, per private method name; shared by
    /// every branch-arm context of one contract (like `private_methods`).
    helper_reads_memo: std::rc::Rc<std::cell::RefCell<HashMap<String, HashSet<String>>>>,
    /// F-0048: for each `getStateScript()` in the method body or an `if` arm
    /// of it (keyed by the ANF value's address), the mutable properties it may
    /// CONSUME — those no later binding reads. Shared by every arm context.
    /// A call not in the map (loop body, inlined helper) copies every slot.
    gss_consumable: std::rc::Rc<HashMap<*const ANFValue, HashSet<String>>>,
}

/// The caller-scope stack slots a private method reads: every `load_param`
/// name that is not one of its own parameters and every `load_prop` name that
/// is not a contract property (`this.txPreimage` and `currentBlockHeight()` in
/// a helper lower to `load_prop txPreimage`, the CALLER's preimage slot),
/// including what the helpers it calls read, minus its own parameters (bound
/// by the call). Searched through if arms and loop bodies. Private methods are
/// inlined, so these are reads of the caller's slots at the call site;
/// `collect_refs` of a `method_call` is its arguments only, so without
/// `extend_last_uses_for_helpers` the caller consumed its preimage before the
/// helper read it. N-264: an explicit work list over both the nesting and the
/// call graph; a call cycle (`--ir` only) contributes nothing. Mirrors
/// `helperOuterReads` in 05-stack-lower.ts.
/// X-0004 / X-0005: every name an inlined private method can put a slot
/// under: its parameters, the bindings of its body (temporaries included,
/// through if arms and loop bodies) and its loops' iteration variables. Names
/// of the methods IT calls are not included: each of those calls is inlined,
/// and hidden from, on its own.
fn inlined_helper_names(method: &ANFMethod) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut names: Vec<String> = Vec::new();
    let mut add = |n: &str, names: &mut Vec<String>| {
        if seen.insert(n.to_string()) {
            names.push(n.to_string());
        }
    };
    for p in &method.params {
        add(&p.name, &mut names);
    }
    let mut work: Vec<&[ANFBinding]> = vec![&method.body];
    while let Some(bs) = work.pop() {
        for b in bs {
            add(&b.name, &mut names);
            match &b.value {
                ANFValue::If { then, else_branch, .. } => {
                    work.push(then);
                    work.push(else_branch);
                }
                ANFValue::Loop { body, iter_var, .. } => {
                    add(iter_var, &mut names);
                    work.push(body);
                }
                _ => {}
            }
        }
    }
    names
}

fn helper_outer_reads(
    method: &ANFMethod,
    private_methods: &HashMap<String, ANFMethod>,
    property_names: &HashSet<String>,
    memo: &mut HashMap<String, HashSet<String>>,
) -> HashSet<String> {
    fn direct<'m>(
        m: &'m ANFMethod,
        private_methods: &'m HashMap<String, ANFMethod>,
        property_names: &HashSet<String>,
    ) -> (HashSet<String>, Vec<&'m ANFMethod>) {
        let mut reads = HashSet::new();
        let mut callees = Vec::new();
        // F-0165: each work item carries the iteration variables of the loops
        // enclosing that block of THIS method. A loop reads its iterator
        // through `load_param <iterVar>`, and that read resolves to the
        // iterator's own slot, never to a caller slot of the same name;
        // counting it made the caller protect its same-named slot across the
        // call, so a helper local of that name was left above it and answered
        // the caller's later read.
        let mut work: Vec<(&[ANFBinding], Vec<&'m str>)> = vec![(&m.body, Vec::new())];
        while let Some((bs, iters)) = work.pop() {
            for b in bs {
                match &b.value {
                    ANFValue::LoadParam { name } => {
                        if !iters.contains(&name.as_str()) {
                            reads.insert(name.clone());
                        }
                    }
                    ANFValue::LoadProp { name, .. } => {
                        if !property_names.contains(name) {
                            reads.insert(name.clone());
                        }
                    }
                    ANFValue::If { then, else_branch, .. } => {
                        work.push((then, iters.clone()));
                        work.push((else_branch, iters.clone()));
                    }
                    ANFValue::Loop { body, iter_var, .. } => {
                        let mut inner = iters.clone();
                        inner.push(iter_var.as_str());
                        work.push((body, inner));
                    }
                    ANFValue::MethodCall { method, .. } => {
                        if let Some(callee) = private_methods.get(method) {
                            callees.push(callee);
                        }
                    }
                    _ => {}
                }
            }
        }
        (reads, callees)
    }
    type Info<'m> = (HashSet<String>, Vec<&'m ANFMethod>);
    let mut on_path: HashSet<String> = HashSet::new();
    let mut stack: Vec<(&ANFMethod, Option<Info>)> = vec![(method, None)];
    while let Some(top) = stack.last_mut() {
        let m = top.0;
        if memo.contains_key(&m.name) {
            stack.pop();
            continue;
        }
        if top.1.is_none() {
            let info = direct(m, private_methods, property_names);
            on_path.insert(m.name.clone());
            let pending: Vec<&ANFMethod> = info
                .1
                .iter()
                .copied()
                .filter(|c| !memo.contains_key(&c.name) && !on_path.contains(&c.name))
                .collect();
            top.1 = Some(info);
            for c in pending {
                stack.push((c, None));
            }
            continue;
        }
        let (m, info) = stack.pop().unwrap();
        let (mut reads, callees) = info.unwrap();
        for c in callees {
            if let Some(r) = memo.get(&c.name) {
                reads.extend(r.iter().cloned());
            }
        }
        for p in &m.params {
            reads.remove(&p.name);
        }
        memo.insert(m.name.clone(), reads);
        on_path.remove(&m.name);
    }
    memo.get(&method.name).cloned().unwrap_or_default()
}

/// Whether an `if` arm or loop body inside `value`, at any depth, binds `name`,
/// or a loop iterates it.
fn binds_nested(value: &ANFValue, name: &str) -> bool {
    let binds = |body: &[ANFBinding]| body.iter().any(|b| b.name == name || binds_nested(&b.value, name));
    match value {
        ANFValue::If { then, else_branch, .. } => binds(then) || binds(else_branch),
        ANFValue::Loop { iter_var, body, .. } => iter_var == name || binds(body),
        _ => false,
    }
}

impl LoweringContext {
    fn new(params: &[String], properties: &[ANFProperty]) -> Self {
        let mut ctx = LoweringContext {
            sm: StackMap::new(params),
            ops: Vec::new(),
            source_locs: Vec::new(),
            max_depth: 0,
            properties: properties.to_vec(),
            private_methods: std::rc::Rc::new(HashMap::new()),
            script_level_code_separator: false,
            local_bindings: HashSet::new(),
            outer_protected_refs: None,
            inside_branch: false,
            declared_arm: None,
            in_inlined_helper: false,
            slots_read_by_position: false,
            span_outputs: HashSet::new(),
            span_pops: Vec::new(),
            slot_origins: HashMap::new(),
            helper_outputs: 0,
            live_at_end: HashMap::new(),
            parent_counts: HashMap::new(),
            current_source_loc: None,
            last_arg_literal: None,
            array_lengths: HashMap::new(),
            array_elements: HashMap::new(),
            renamed_params: HashMap::new(),
            helper_reads_memo: std::rc::Rc::new(std::cell::RefCell::new(HashMap::new())),
            gss_consumable: std::rc::Rc::new(HashMap::new()),
        };

        // Issue #130 (stack layer): a method param whose name collides with a
        // MUTABLE property gets a duplicate stackMap slot once
        // `deserialize_state` pushes that property under the same name. Name
        // lookups resolve to the shallowest match (the deserialized property),
        // so `load_param` would read the stale on-chain state instead of the
        // witness value. Rename the colliding param's slot to a reserved,
        // collision-proof name up front and remember the mapping so
        // `lower_load_param` targets the real param slot. Only mutable
        // properties are deserialized onto the stack, so readonly shadows
        // (handled purely by ANF resolution) never enter this map, and
        // non-colliding contracts get an empty map — byte-identical output.
        let mutable_prop_names: HashSet<&str> = properties
            .iter()
            .filter(|p| !p.readonly)
            .map(|p| p.name.as_str())
            .collect();
        for name in params {
            if mutable_prop_names.contains(name.as_str()) {
                if let Some(depth) = ctx.sm.find_depth(name) {
                    let renamed = format!("__param_{}", name);
                    ctx.sm.rename_at_depth(depth, &renamed);
                    ctx.renamed_params.insert(name.clone(), renamed);
                }
            }
        }

        ctx.track_depth();
        ctx
    }

    fn track_depth(&mut self) {
        if self.sm.depth() > self.max_depth {
            self.max_depth = self.sm.depth();
        }
    }

    fn emit_op(&mut self, op: StackOp) {
        self.ops.push(op);
        self.source_locs.push(self.current_source_loc.clone());
        self.track_depth();
    }

    /// Push an op from a delegated codegen module, keeping `source_locs` in step.
    ///
    /// R-166: the crypto / EC / hash delegates emit through a `&mut |op| ...`
    /// callback, and every one of them pushed straight onto `self.ops`. That
    /// left `source_locs` SHORTER than `ops`, and the peephole's
    /// loc-preserving variant blanks every location when the two lengths
    /// disagree — so any contract touching EC, SHA-256, BLAKE3, WOTS+,
    /// SLH-DSA, Rabin, Merkle, BN254, BabyBear or KoalaBear codegen shipped an
    /// empty source map.
    ///
    /// Deliberately does NOT call `track_depth()`: these modules manage the
    /// stack model themselves around the delegated block, and adding depth
    /// tracking here would change `maxStackDepth`. The op stream is untouched,
    /// so this is byte-neutral — only the location vector grows.
    fn push_delegated_op(&mut self, op: StackOp) {
        self.ops.push(op);
        self.source_locs.push(self.current_source_loc.clone());
    }

    /// Emit a Bitcoin varint encoding of the length on top of the stack.
    ///
    /// Expects stack: `[..., script, len]`
    /// Leaves stack:  `[..., script, varint_bytes]`
    ///
    /// Bitcoin varint format:
    ///   len < 0xfd:        1 byte (len itself)
    ///   len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
    ///   len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
    ///   otherwise:         0xff + 8 bytes LE                (9 bytes — never used in
    ///                                                        practice for BSV scripts)
    ///
    /// We must support all four shapes; emitting a 3-byte varint for a script whose
    /// length exceeds 0xffff produces a truncated value that no longer matches what
    /// the BSV node uses for hashOutputs, breaking the state-continuation hash
    /// equality assertion downstream. (This is the second of the two bugs fixed
    /// alongside `parse_variable_length_state_fields`'s varint stripping — see
    /// `integration/go/contracts/RollupBug.runar.go`.)
    ///
    /// OP_NUM2BIN uses sign-magnitude encoding where high-bit values need an extra
    /// sign byte; we generate one extra byte and then SPLIT off the unsigned low
    /// bytes to get the correct unsigned varint payload.
    fn emit_varint_encoding(&mut self) {
        // Stack: [..., script, len]

        // emit_num_to_low_bytes: [..., len] -> [..., low_n_bytes]. Uses
        // NUM2BIN(n+1) then SPLIT(n) DROP to drop the sign byte.
        fn emit_num_to_low_bytes(ctx: &mut LoweringContext, n_bytes: i128) {
            ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(n_bytes + 1))));
            ctx.sm.push("");
            ctx.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
            ctx.sm.pop();
            ctx.sm.pop();
            ctx.sm.push("");
            ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(n_bytes))));
            ctx.sm.push("");
            ctx.emit_op(StackOp::Opcode("OP_SPLIT".into()));
            ctx.sm.pop();
            ctx.sm.pop();
            ctx.sm.push("");
            ctx.sm.push("");
            ctx.emit_op(StackOp::Drop);
            ctx.sm.pop();
        }

        // emit_prefix: [..., script, low_bytes] -> [..., script, prefix||low_bytes].
        fn emit_prefix(ctx: &mut LoweringContext, prefix_byte: u8) {
            ctx.emit_op(StackOp::Push(PushValue::Bytes(vec![prefix_byte])));
            ctx.sm.push("");
            ctx.emit_op(StackOp::Swap);
            ctx.sm.swap();
            ctx.sm.pop();
            ctx.sm.pop();
            ctx.emit_op(StackOp::Opcode("OP_CAT".into()));
            ctx.sm.push("");
        }

        // IF len < 253: 1-byte varint.
        self.emit_op(StackOp::Dup);
        self.sm.dup();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(253))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_1_byte = self.sm.clone();
        emit_num_to_low_bytes(self, 1);
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_1_byte.clone();

        // ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
        self.emit_op(StackOp::Dup);
        self.sm.dup();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0x10000i64))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_3_byte = self.sm.clone();
        emit_num_to_low_bytes(self, 2);
        emit_prefix(self, 0xfd);
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_3_byte.clone();

        // ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
        self.emit_op(StackOp::Dup);
        self.sm.dup();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0x100000000i64))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_5_byte = self.sm.clone();
        emit_num_to_low_bytes(self, 4);
        emit_prefix(self, 0xfe);
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_5_byte.clone();

        // ELSE: 0xff + 8-byte LE. (>= 4 GiB script — practically unreachable on
        // BSV but kept for spec completeness so we never silently truncate.)
        emit_num_to_low_bytes(self, 8);
        emit_prefix(self, 0xff);

        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        // --- Stack: [..., script, varint] ---
    }

    /// Emit push-data encoding for a ByteString value on top of the stack.
    ///
    /// Expects stack: [..., bs_value]
    /// Leaves stack:  [..., pushdata_encoded_value]
    fn emit_push_data_encode(&mut self) {
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(76))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_outer_if = self.sm.clone();

        // THEN: len <= 75
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");
        let sm_end_target = self.sm.clone();

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_outer_if.clone();

        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(256))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_inner_if = self.sm.clone();

        // THEN: 76-255 → 0x4c + 1-byte
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x4c])));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_inner_if;

        // ELSE: >= 256
        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(65536))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_pd4_if = self.sm.clone();

        // THEN: 256-65535 → 0x4d + 2-byte LE
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x4d])));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_pd4_if;

        // ELSE: >= 65536 → 0x4e + 4-byte LE (N-044: this arm was missing, so
        // the length was silently truncated mod 65536). NUM2BIN 5 + SPLIT 4
        // gives the unsigned 4-byte LE length.
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(5))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x4e])));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.sm = sm_end_target;
    }

    /// Emit push-data decoding for a ByteString state field.
    ///
    /// Expects stack: [..., state_bytes]
    /// Leaves stack:  [..., data, remaining_state]
    ///
    /// Accepts exactly the headers `emit_push_data_encode` writes: < 76 (the
    /// header is the length), 0x4c (1-byte length), 0x4d (2-byte LE), 0x4e
    /// (4-byte LE); any other header fails the script. The header and every
    /// length are read UNSIGNED (`emit_unsigned_bin2num`) — bare OP_BIN2NUM
    /// read 0x80 as 0 and 0x81..0xff as negative (N-044).
    fn emit_push_data_decode(&mut self) {
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.emit_unsigned_bin2num(); // [..., rest, hb]
        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(76))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_outer_if = self.sm.clone();

        // THEN: hb < 76 → direct length
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        let sm_end_target = self.sm.clone();

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_outer_if.clone();

        // ELSE: map the header to its length width (1, 2 or 4).
        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(76))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUAL".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_pd1_if = self.sm.clone();
        // 0x4c → width 1
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        let sm_width = self.sm.clone();

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_pd1_if;
        self.emit_op(StackOp::Dup);
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(77))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUAL".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_after_pd2_if = self.sm.clone();
        // 0x4d → width 2
        self.emit_op(StackOp::Drop); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_after_pd2_if;
        // 0x4e → width 4; any other header fails the script
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(78))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUALVERIFY".into()));
        self.sm.pop(); self.sm.pop();
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.sm = sm_width;
        // [..., rest, width]
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Swap); self.sm.swap();
        self.emit_unsigned_bin2num(); // [..., rest2, len]
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.sm = sm_end_target;
    }

    /// Fail the script unless the value on top (the rest of the state section
    /// after the last field) is empty, and pop it: the last state field must
    /// consume the state section exactly (N-044).
    fn emit_assert_state_consumed(&mut self) {
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_EQUALVERIFY".into()));
        self.sm.pop(); self.sm.pop();
    }

    /// Assert that the value on top of the stack has exactly the declared
    /// width of its fixed-width type (Sha256, PubKey, Addr, Ripemd160, Point,
    /// P256Point, P384Point):
    ///
    ///   [..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]
    ///
    /// No-op for every other type. Two callers:
    ///
    /// - N-045, state writes: before a fixed-width state value is committed to
    ///   a continuation. The writer copies these values as they are and the
    ///   next spend's reader slices each at its declared width, so a
    ///   wrong-width value shifts every later field.
    /// - #180 / #213, public-method parameters: `emit_fixed_width_param_gate`,
    ///   at method entry (this includes the compiler-injected `_changePKH`).
    fn emit_fixed_width_check(&mut self, t: &str) {
        let width = fixed_width_state_bytes(t);
        if width == 0 {
            return;
        }
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(width))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUALVERIFY".into()));
        self.sm.pop();
        self.sm.pop();
    }

    /// The caller-scope slots `method` reads (see `helper_outer_reads`).
    fn helper_reads(&mut self, method: &ANFMethod) -> HashSet<String> {
        let props: HashSet<String> = self.properties.iter().map(|p| p.name.clone()).collect();
        let pm = std::rc::Rc::clone(&self.private_methods);
        let memo = std::rc::Rc::clone(&self.helper_reads_memo);
        let mut memo = memo.borrow_mut();
        helper_outer_reads(method, &pm, &props, &mut memo)
    }

    /// A `method_call` to a private method at binding `i` (anywhere inside it,
    /// if arms and loop bodies included) is a use, at `i`, of every
    /// caller-scope slot the helper reads, so the caller keeps that slot on
    /// the stack through the call. Only ever moves a last use LATER, and only
    /// for a slot a helper reads. Mirrors `extendLastUsesForHelpers`.
    fn extend_last_uses_for_helpers(&mut self, bindings: &[ANFBinding], last_uses: &mut HashMap<String, usize>) {
        // N-264: an explicit work list over the nesting, not recursion.
        fn calls<'b>(v: &'b ANFValue, out: &mut Vec<&'b str>) {
            let mut work = vec![v];
            while let Some(v) = work.pop() {
                match v {
                    ANFValue::MethodCall { method, .. } => out.push(method.as_str()),
                    ANFValue::If { then, else_branch, .. } => {
                        work.extend(then.iter().chain(else_branch.iter()).map(|b| &b.value));
                    }
                    ANFValue::Loop { body, .. } => work.extend(body.iter().map(|b| &b.value)),
                    _ => {}
                }
            }
        }
        let pm = std::rc::Rc::clone(&self.private_methods);
        for (i, b) in bindings.iter().enumerate() {
            let mut names = Vec::new();
            calls(&b.value, &mut names);
            for m in names {
                if let Some(callee) = pm.get(m) {
                    for n in self.helper_reads(callee) {
                        match last_uses.get(&n) {
                            Some(&last) if last >= i => {}
                            _ => {
                                last_uses.insert(n, i);
                            }
                        }
                    }
                }
            }
        }
    }

    fn is_last_use(&self, name: &str, current_index: usize, last_uses: &HashMap<String, usize>) -> bool {
        match last_uses.get(name) {
            None => true,
            Some(&last) => last <= current_index,
        }
    }

    /// Consume-vs-copy decision for one operand of a multi-operand ANF value.
    ///
    /// `operands` is the FULL operand-ref list of the value (including
    /// `operand_ref` itself). The load may consume (ROLL / move) the ref only
    /// when this binding is the ref's last use AND the ref occurs exactly
    /// once in the operand list. A ref that is read at more than one operand
    /// position of the same value must be copied (PICK / DUP) at EVERY
    /// position: each operand position needs its own stack slot, and a
    /// consume-mode load of a ref that is already on top of the stack is a
    /// no-op (see `bring_to_top`), so two consume-mode loads of the same ref
    /// would leave a single slot for an opcode that pops one item per operand
    /// (e.g. `t := x + x` underflowing OP_ADD), or — when the ref sits below
    /// other live slots — silently pair the opcode with the wrong slot. The
    /// original value then simply stays on the stack, exactly like any ref
    /// whose last use is a later binding.
    ///
    /// Unreachable from the frontend (ANF lowering gives every operand a
    /// fresh temp); reachable via `compile_from_ir` / CLI `--ir` hand-written
    /// ANF.
    fn operand_consume<S: AsRef<str>>(
        &self,
        operand_ref: &str,
        operands: &[S],
        current_index: usize,
        last_uses: &HashMap<String, usize>,
    ) -> bool {
        if !self.is_last_use(operand_ref, current_index, last_uses) {
            return false;
        }
        operands.iter().filter(|o| o.as_ref() == operand_ref).count() <= 1
    }

    fn bring_to_top(&mut self, name: &str, consume: bool) {
        let depth = self
            .sm
            .find_depth(name)
            .unwrap_or_else(|| panic!("value '{}' not found on stack", name));

        if depth == 0 {
            if !consume {
                self.emit_op(StackOp::Dup);
                self.sm.dup();
            }
            return;
        }

        if depth == 1 && consume {
            self.emit_op(StackOp::Swap);
            self.sm.swap();
            return;
        }

        if consume {
            if depth == 2 {
                self.emit_op(StackOp::Rot);
                let removed = self.sm.remove_at_depth(2);
                self.sm.push(&removed);
            } else {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                self.sm.push(""); // temporary depth literal
                self.emit_op(StackOp::Roll { depth });
                self.sm.pop(); // remove depth literal
                let rolled = self.sm.remove_at_depth(depth);
                self.sm.push(&rolled);
            }
        } else {
            if depth == 1 {
                self.emit_op(StackOp::Over);
                let picked = self.sm.peek_at_depth(1).to_string();
                self.sm.push(&picked);
            } else {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                self.sm.push(""); // temporary
                self.emit_op(StackOp::Pick { depth });
                self.sm.pop(); // remove depth literal
                let picked = self.sm.peek_at_depth(depth).to_string();
                self.sm.push(&picked);
            }
        }

        self.track_depth();
    }

    /// W3 / BoolBamboozle — enforce the `boolean` ABI domain on-chain.
    ///
    /// The source type `boolean` denotes `{true, false}`, but a witness item is
    /// arbitrary bytes. Nothing used to check the domain, and comparisons lower
    /// to `OP_NUMEQUAL`, so a raw spender pushing `OP_2` matched neither
    /// `=== true` nor `=== false`: an exhaustive-looking two-arm split took
    /// NEITHER arm and every guard inside both arms was skipped.
    ///
    /// Emitted once per `boolean` parameter of a PUBLIC method, at the
    /// unlocking boundary, before any of the method body runs. Private helpers
    /// inherit the guarantee because their arguments come from an already-gated
    /// caller.
    ///
    /// ```text
    /// <copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
    ///                  OP_BOOLOR OP_VERIFY
    /// ```
    ///
    /// `OP_EQUAL` (bytewise), not `OP_NUMEQUAL`: the ABI encoding is exactly
    /// the empty item or `{0x01}`, so non-minimal spellings of 0/1 are rejected
    /// too, and an over-long witness item fails cleanly instead of overflowing
    /// the script-number decoder.
    ///
    /// Deliberately NOT `OP_0NOTEQUAL`: canonicalising to truthiness would map
    /// `2` onto `true` and silently run an arm the author never authorised.
    ///
    /// Net stack effect is zero.
    fn emit_boolean_param_gate(&mut self, name: &str) {
        let slot = self
            .renamed_params
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string());

        // Copy of the witness value on top; the original stays in its slot.
        self.bring_to_top(&slot, false);

        self.emit_op(StackOp::Dup);
        self.sm.dup();

        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_EQUAL".to_string()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push(""); // isFalse

        self.emit_op(StackOp::Swap);
        self.sm.swap();

        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_EQUAL".to_string()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push(""); // isTrue

        self.emit_op(StackOp::Opcode("OP_BOOLOR".to_string()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");

        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
        self.sm.pop();

        self.track_depth();
    }

    /// #180 / #213 — enforce a fixed-width parameter's declared width on-chain.
    ///
    /// A public method's witness items are arbitrary bytes. A `Point` /
    /// `Sha256` / `Ripemd160` / ... parameter that the body splices into a
    /// script (`cat` into `addRawOutput`, a state write, the change output)
    /// could otherwise carry extra bytes, opcodes included. The
    /// compiler-injected `_changePKH` (Ripemd160) is such a parameter: without
    /// the gate a spender extended it so the covenant's change output
    /// serialised as the change output followed by an extra output of the
    /// spender's choosing (#213).
    ///
    /// Emitted at the unlocking boundary for each parameter
    /// `param_needs_width_gate` selects, in declaration order together with
    /// the boolean gate:
    ///
    ///   <copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP
    ///
    /// Net stack effect is zero.
    fn emit_fixed_width_param_gate(&mut self, name: &str, t: &str) {
        let slot = self
            .renamed_params
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string());
        self.bring_to_top(&slot, false);
        self.emit_fixed_width_check(t);
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        self.track_depth();
    }

    /// Drain branch-private residue from below TOS at the end of a branch
    /// body, so both branches converge to a layout the parent stack model can
    /// faithfully describe before OP_ENDIF (issue #36).
    ///
    /// A slot is residue when its name is NOT in `pre_if_names` (the snapshot
    /// of the parent's named slots taken before the branch ran). This catches
    /// both anonymous slots (empty-named, pushed by intrinsics like substr's
    /// OP_SPLIT residue) and named branch-local bindings that lingered past
    /// their last-use (e.g. dead-code load_const intermediates the optimizer
    /// didn't fold).
    ///
    /// Slots whose name was already in `pre_if_names` are kept — including
    /// duplicates created by reassigning an outer-scope local from inside the
    /// branch. The TOS slot is also kept regardless.
    /// The call or `if` `b` has just been lowered as a statement: refuse it when it
    /// left a value on top that nothing reads (a returned value that is not used, or
    /// the last local of a helper or an arm; ANF cannot tell the two apart). An `asm()`
    /// span would pop it as an operand. An output of a span is meant to stay.
    fn refuse_unread_result(&self, b: &ANFBinding, last_uses: &HashMap<String, usize>) {
        if !self.slots_read_by_position
            || !matches!(b.value, ANFValue::MethodCall { .. } | ANFValue::If { .. })
        {
            return;
        }
        if last_uses.contains_key(&b.name) || self.sm.depth() == 0 || self.sm.peek_at_depth(0) != b.name {
            return;
        }
        if !self.leaves_span_output() {
            panic!(
                "nothing reads the value that a call or an `if` leaves here, and an asm() span in this method \
                 pops its operands by position, so it could pop that value. To pass it to the span, assign it: \
                 `const v = this.f(x);`. If not, remove the local that the called method or the arm ends with."
            );
        }
    }

    /// Physically remove the stack slot `depth` places below the top.
    fn drop_slot_at_depth(&mut self, depth: usize) {
        if depth == 0 {
            self.emit_op(StackOp::Drop);
            self.sm.pop();
            return;
        }
        if depth == 1 {
            self.emit_op(StackOp::Nip);
            self.sm.remove_at_depth(1);
            return;
        }
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
        self.sm.push("");
        self.emit_op(StackOp::Roll { depth });
        self.sm.pop();
        let rolled = self.sm.remove_at_depth(depth);
        self.sm.push(&rolled);
        self.emit_op(StackOp::Drop);
        self.sm.pop();
    }

    fn drain_branch_private_residue(&mut self, pre_if_names: &HashSet<String>) {
        let mut drain_depths: Vec<usize> = Vec::new();
        for d in 1..self.sm.depth() {
            let name = self.sm.peek_at_depth(d);
            if name.is_empty() {
                drain_depths.push(d);
            } else if !pre_if_names.contains(name) {
                drain_depths.push(d);
            }
        }
        if drain_depths.is_empty() {
            return;
        }
        if self.slots_read_by_position
            && drain_depths.iter().any(|d| self.is_span_output(self.sm.peek_at_depth(*d)))
        {
            panic!("{}", ARM_OUTPUT_MESSAGE);
        }
        drain_depths.sort_by(|a, b| b.cmp(a));
        for depth in drain_depths {
            if depth == 1 {
                self.emit_op(StackOp::Nip);
                self.sm.remove_at_depth(1);
            } else {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                self.sm.push("");
                self.emit_op(StackOp::Roll { depth });
                self.sm.pop();
                let rolled = self.sm.remove_at_depth(depth);
                self.sm.push(&rolled);
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
        }
    }

    /// F-0130: a loop body in the arm of an `if` that declares results has just
    /// bound `name`. When `name` is an enclosing name that is not one of those
    /// results, drop the slots it supersedes, so the arm goes on holding the
    /// name exactly as often as the parent does, the new value on top.
    ///
    /// An arm rebinds such a name in place when the rebinding consumes the old
    /// slot. A loop body often cannot: a local it rebinds and reads back
    /// (`acc += 1n; b = acc;`) is loop-carried, so the old slot is COPIED, and
    /// a plain assignment (`x = i;`) never reads the old slot at all. The arm
    /// then held the name once more than the parent, the live value on top of
    /// the stale one. `inherited_slots` matches a name's DEEPEST occurrences to
    /// the parent, so the trim to the declared results kept the stale slot and
    /// dropped the live one, and everything after the `if` read the pre-`if`
    /// value: a script that accepts what the source rejects, byte-identical in
    /// all seven tiers.
    ///
    /// Done here, at the rebinding, because this is the one place the new slot
    /// is known to BE that name's new value: a block-scoped shadow has its own
    /// ANF name (`x@1`), and an inlined helper's parameters and locals, which
    /// can share a caller's name, are lowered with `declared_arm` cleared (and
    /// an `if` inside the helper never sets it, see `in_inlined_helper`).
    /// Dropping the extra same-named slots at the end of the arm instead
    /// cannot tell a rebinding from such a helper leftover.
    ///
    /// Emits nothing outside such an arm, for a result, or for a name the arm
    /// still holds no more often than the parent.
    fn drop_rebind_predecessors(&mut self, name: &str) {
        let Some(arm) = self.declared_arm.clone() else { return };
        let (parent_counts, results) = (&arm.0, &arm.1);
        if results.iter().any(|r| r == name) {
            return;
        }
        let held = parent_counts.get(name).copied().unwrap_or(0);
        if held == 0 {
            return;
        }
        self.drop_superseded_slots(name, held);
    }

    /// F-0032: for the context of an `if` arm, whether `name` is read after that
    /// `if`: by the code that follows it, or by a later lap of an enclosing loop.
    fn read_after_arm(&self, name: &str) -> bool {
        self.live_at_end.contains_key(name)
            || self.outer_protected_refs.as_ref().is_some_and(|p| p.contains(name))
    }

    /// `name` has just been bound, on top of the stack: drop the slots under it
    /// that carry the same name, shallowest first, until `held` are left. Emits
    /// nothing when `name` is not on top.
    fn drop_superseded_slots(&mut self, name: &str, held: usize) {
        if self.sm.depth() == 0 || self.sm.peek_at_depth(0) != name {
            return;
        }
        loop {
            let mut count = 0;
            let mut predecessor = 0;
            for d in 0..self.sm.depth() {
                if self.sm.peek_at_depth(d) != name {
                    continue;
                }
                count += 1;
                if count == 2 {
                    predecessor = d;
                }
            }
            if count <= held {
                return;
            }
            self.drop_slot_at_depth(predecessor);
        }
    }

    /// The slots this arm inherited from the parent, as arm stack indices
    /// (bottom = 0) in the arm's current order. A slot is matched to the parent
    /// by name and multiplicity: for each name, the deepest
    /// `min(parent count, arm count)` occurrences. Everything else the arm
    /// holds (its results, a rebound local's new value) is not inherited.
    fn inherited_slots(&self, parent: &StackMap) -> Vec<usize> {
        let parent_counts = parent.name_counts();
        let mut seen: HashMap<&str, usize> = HashMap::new();
        let mut inherited = Vec::new();
        for (i, n) in self.sm.slots.iter().enumerate() {
            if n.is_empty() {
                continue;
            }
            let k = seen.entry(n.as_str()).or_insert(0);
            if *k < parent_counts.get(n).copied().unwrap_or(0) {
                inherited.push(i);
            }
            *k += 1;
        }
        inherited
    }

    /// The parent's order for the slots this arm inherited: the parent's named
    /// slots, bottom first, keeping for each name only its deepest occurrences,
    /// as many as the arm inherited. Phase 2 drops the SHALLOWEST occurrence of
    /// a name a sibling consumed, and the post-ENDIF reconcile removes the
    /// parent's shallowest occurrence, so this is exactly the order the parent
    /// goes on modelling after OP_ENDIF.
    fn parent_order(&self, parent: &StackMap) -> Vec<String> {
        let mut want: HashMap<&str, usize> = HashMap::new();
        for i in self.inherited_slots(parent) {
            *want.entry(self.sm.slots[i].as_str()).or_insert(0) += 1;
        }
        let mut order = Vec::new();
        for n in &parent.slots {
            if n.is_empty() {
                continue;
            }
            if let Some(left) = want.get_mut(n.as_str()) {
                if *left > 0 {
                    order.push(n.clone());
                    *left -= 1;
                }
            }
        }
        order
    }

    /// The arm slots to roll to the top, in turn, so that the inherited slots
    /// stand in `order` (names, bottom first) with everything else above them
    /// in its current order. The longest run at the bottom already in place
    /// stays. Same-named slots keep their relative order, so a name held twice
    /// keeps its dead-below-live layout.
    fn alignment_rolls(&self, parent: &StackMap, order: &[String]) -> Vec<usize> {
        let inherited = self.inherited_slots(parent);
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for &i in &inherited {
            by_name.entry(self.sm.slots[i].as_str()).or_default().push(i);
        }
        let in_set: HashSet<usize> = inherited.iter().copied().collect();
        let mut target: Vec<usize> = Vec::with_capacity(self.sm.depth());
        let mut taken: HashMap<&str, usize> = HashMap::new();
        for n in order {
            let k = taken.entry(n.as_str()).or_insert(0);
            target.push(by_name[n.as_str()][*k]);
            *k += 1;
        }
        for i in 0..self.sm.depth() {
            if !in_set.contains(&i) {
                target.push(i);
            }
        }
        // Slots never rolled keep their relative order and sink to the bottom,
        // so the longest increasing prefix of `target` stays and the rest is
        // rolled.
        let mut keep = 0;
        while keep < target.len() && (keep == 0 || target[keep] > target[keep - 1]) {
            keep += 1;
        }
        target.split_off(keep)
    }

    /// Put this arm's inherited slots in `order` (issue #178): see
    /// `alignment_rolls`. Emits nothing when they already are.
    fn align_inherited_layout(&mut self, parent: &StackMap, order: &[String]) {
        let rolls = self.alignment_rolls(parent, order);
        for depth in roll_sequence(self.sm.depth(), &rolls) {
            match depth {
                0 => {}
                1 => {
                    self.emit_op(StackOp::Swap);
                    self.sm.swap();
                }
                2 => {
                    self.emit_op(StackOp::Rot);
                    let rolled = self.sm.remove_at_depth(2);
                    self.sm.push(&rolled);
                }
                _ => {
                    self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                    self.sm.push("");
                    self.emit_op(StackOp::Roll { depth });
                    self.sm.pop();
                    let rolled = self.sm.remove_at_depth(depth);
                    self.sm.push(&rolled);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Lower bindings
    // -----------------------------------------------------------------------

    /// Lower `bindings` in this context, with `arena` holding the private
    /// methods inlined calls lower (N-264: iteratively; see [`LowerTask`]).
    fn lower_bindings_in(
        &mut self,
        bindings: &[ANFBinding],
        terminal_assert: bool,
        arena: &HashMap<String, ANFMethod>,
    ) {
        let root = LowerTask::Bindings(BindingsTask::start(self, bindings, terminal_assert, None));
        run_lower_tasks(self, arena, root);
    }

    /// Lowers `binding`, which `rest` follows in its sequence; for a binding that lowers a nested body (an inlined
    /// private call, an if, a loop) returns the task that does so instead,
    /// for the caller to run (N-264). Otherwise returns `None`.
    fn lower_binding_task<'a>(
        &mut self,
        binding: &'a ANFBinding,
        rest: &'a [ANFBinding],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
        arena: &'a HashMap<String, ANFMethod>,
    ) -> Option<LowerTask<'a>> {
        // R-138: publish where we are, so a refusal raised anywhere below —
        // there are 34 panic sites in this file — reports the contract line it
        // died on rather than nothing at all.
        // `ir::SourceLocation` and `ast::SourceLocation` are the same three
        // fields declared twice (the AST/IR split this repo carries); the
        // diagnostic channel speaks the AST one.
        crate::refusal::set_refusal_location(binding.source_loc.as_ref().map(|l| {
            crate::frontend::ast::SourceLocation {
                file: l.file.clone(),
                line: l.line,
                column: l.column,
            }
        }));
        let name = &binding.name;
        if !self.array_elements.is_empty() {
            let binds_array = matches!(binding.value, ANFValue::ArrayLiteral { .. })
                || ref_target(&binding.value).map_or(false, |t| self.array_elements.contains_key(&t));
            self.forget_arrays(name, binds_array);
        }
        match &binding.value {
            ANFValue::LoadParam {
                name: param_name, ..
            } => {
                self.lower_load_param(name, param_name, binding_index, last_uses);
            }
            ANFValue::LoadProp {
                name: prop_name, ..
            } => {
                self.lower_load_prop(name, prop_name);
            }
            ANFValue::LoadConst { .. } => {
                self.lower_load_const(name, &binding.value, binding_index, last_uses);
            }
            ANFValue::BinOp {
                op, left, right, result_type, ..
            } => {
                self.lower_bin_op(name, op, left, right, binding_index, last_uses, result_type.as_deref());
            }
            ANFValue::UnaryOp { op, operand, .. } => {
                self.lower_unary_op(name, op, operand, binding_index, last_uses);
            }
            ANFValue::Call {
                func: func_name,
                args,
            } => {
                self.lower_call(name, func_name, args, binding_index, last_uses);
            }
            ANFValue::MethodCall {
                object,
                method,
                args,
            } => {
                return self.lower_method_call_task(name, object, method, args, binding_index, last_uses, arena, &binding.value);
            }
            ANFValue::If {
                cond,
                then,
                else_branch,
                results,
            } => {
                return Some(self.lower_if_task(name, cond, then, else_branch, results, binding_index, last_uses, false));
            }
            ANFValue::Loop {
                count,
                body,
                iter_var,
                start,
                step,
            } => {
                return Some(self.lower_loop_task(name, *count, body, iter_var, start, *step, rest, Some(binding_index), Some(last_uses)));
            }
            ANFValue::Assert { value, .. } => {
                self.lower_assert(value, binding_index, last_uses, false);
            }
            ANFValue::UpdateProp {
                name: prop_name,
                value,
            } => {
                self.lower_update_prop(prop_name, value, binding_index, last_uses);
            }
            ANFValue::GetStateScript {} => {
                self.lower_get_state_script(name, &binding.value);
            }
            ANFValue::CheckPreimage { preimage, sighash_flag, binding_variant } => {
                self.lower_check_preimage(name, preimage, *sighash_flag, binding_variant.as_deref(), binding_index, last_uses);
            }
            ANFValue::DeserializeState { preimage } => {
                self.lower_deserialize_state(preimage, binding_index, last_uses);
            }
            ANFValue::AddOutput { satoshis, state_values, preimage } => {
                self.lower_add_output(name, satoshis, state_values, preimage, binding_index, last_uses);
            }
            ANFValue::AddRawOutput { satoshis, script_bytes } => {
                self.lower_add_raw_output(name, satoshis, script_bytes, binding_index, last_uses);
            }
            ANFValue::AddDataOutput { satoshis, script_bytes } => {
                // Wire shape matches add_raw_output: amount(8LE) + varint(scriptLen) + scriptBytes.
                // The distinction lives in the continuation-hash composition (ANF lowering).
                self.lower_add_raw_output(name, satoshis, script_bytes, binding_index, last_uses);
            }
            ANFValue::ArrayLiteral { elements } => {
                self.lower_array_literal(name, elements, binding_index, last_uses);
            }
            ANFValue::RawScript { bytes, in_arity, out_arity } => {
                self.lower_raw_script(name, bytes, *in_arity, *out_arity);
            }
        }
        None
    }

    // -----------------------------------------------------------------------
    // Individual lowering methods
    // -----------------------------------------------------------------------

    fn lower_load_param(
        &mut self,
        binding_name: &str,
        param_name: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // The parameter is on the stack under its original name — or, for a
        // param that shadows a mutable property, under a reserved renamed slot
        // (issue #130) so it is not confused with the deserialized property
        // slot.
        let slot_name = self
            .renamed_params
            .get(param_name)
            .cloned()
            .unwrap_or_else(|| param_name.to_string());
        if self.sm.has(&slot_name) {
            let is_last = self.is_last_use(param_name, binding_index, last_uses);
            self.bring_to_top(&slot_name, is_last);
            self.sm.pop();
            self.sm.push(binding_name);
        } else {
            // Parameter no longer on the stack — a compiler invariant violation
            // (historically caused by unrolled loops consuming outer refs; see
            // lower_loop). Silently emitting OP_0 here produced scripts that
            // compiled, passed the env-based interpreter, and then failed on
            // chain — fail loudly instead.
            panic!(
                "Stack lowering: method parameter '{}' is not on the stack at a \
                 post-consumption reference (stack: [{}]). Refusing to emit a \
                 silent OP_0 placeholder.",
                param_name,
                self.sm.debug_slots()
            );
        }
    }

    fn lower_load_prop(&mut self, binding_name: &str, prop_name: &str) {
        let prop = self.properties.iter().find(|p| p.name == prop_name).cloned();

        // N-016: only a MUTABLE property ever lives on the stack
        // (deserialize_state / update_prop). A readonly property is a
        // deploy-time constant, so a slot that merely shares its name is a
        // param, local or temp — reading it made `this.target` return whatever
        // that slot held.
        let may_be_on_stack = prop.as_ref().map_or(true, |p| !p.readonly);
        if may_be_on_stack && self.sm.has(prop_name) {
            // Property has been updated (via update_prop) — use the stack value.
            // Must check this BEFORE initial_value — after update_prop, we need the
            // updated value, not the original constant.
            self.bring_to_top(prop_name, false);
            self.sm.pop();
        } else if let Some(ref p) = prop {
            if let Some(ref val) = p.initial_value {
                self.push_json_value(val, prop_name);
            } else {
                // Property value will be provided at deployment time; emit a placeholder.
                // The emitter records byte offsets so the SDK can splice in real values.
                let param_index = self.ctor_param_index_or_panic(prop_name);
                self.emit_op(StackOp::Placeholder {
                    param_index,
                    param_name: prop_name.to_string(),
                });
            }
        } else {
            // Property not found and not on stack — must still be a real
            // constructor-param slot, otherwise there is nothing to splice.
            let param_index = self.ctor_param_index_or_panic(prop_name);
            self.emit_op(StackOp::Placeholder {
                param_index,
                param_name: prop_name.to_string(),
            });
        }
        self.sm.push(binding_name);
    }

    /// Resolve `prop_name`'s constructor slot for a placeholder, or fail loudly.
    ///
    /// #119 tail (H1): a property that reaches the placeholder fallback with no
    /// matching constructor slot has no deploy-time bytes of its own. The
    /// previous behaviour coerced it onto slot 0 (`.unwrap_or(0)`), silently
    /// splicing an UNRELATED constructor argument's placeholder into the
    /// locking script — a silent-wrong-code path. Fail loudly instead. (A real
    /// constructor-param property — readonly, or a mutable state field whose
    /// initial value is spliced at deploy — is found by `position` and is
    /// unaffected: zero golden churn.)
    fn ctor_param_index_or_panic(&self, prop_name: &str) -> usize {
        // Initialized properties are excluded from the constructor, so only
        // uninitialized (deploy-time) properties own a constructor slot.
        match self
            .properties
            .iter()
            .filter(|p| p.initial_value.is_none())
            .position(|p| p.name == prop_name)
        {
            Some(idx) => idx,
            None => {
                let loc = self
                    .current_source_loc
                    .as_ref()
                    .map(|l| format!(" at {}:{}:{}", l.file, l.line, l.column.saturating_sub(1)))
                    .unwrap_or_default();
                let ctor_props: Vec<&str> = self
                    .properties
                    .iter()
                    .filter(|p| p.initial_value.is_none())
                    .map(|p| p.name.as_str())
                    .collect();
                panic!(
                    "Stack lowering: property '{}'{} is neither on the stack, \
                     initialized, nor a constructor parameter, so it has no \
                     deploy-time slot. Refusing to emit a placeholder for an \
                     unrelated constructor argument (slot 0). Known \
                     constructor-param properties: [{}].",
                    prop_name,
                    loc,
                    ctor_props.join(", ")
                );
            }
        }
    }

    /// Push a property `initialValue` straight from its IR JSON encoding.
    ///
    /// The encoding is the cross-tier one documented on
    /// [`crate::ir::parse_const_value`], so decoding goes through that single
    /// reader rather than being re-derived here. In particular an oversize
    /// integer arrives EITHER as a decimal string with a trailing `n` (what
    /// `frontend::anf_lower::bigint_to_json` writes) OR as an
    /// arbitrary-precision JSON number (what the Go tier writes) — never as
    /// hex. Only a plain string that is not a decimal-BigInt literal is hex
    /// `ByteString` bytes.
    fn push_json_value(&mut self, val: &serde_json::Value, prop_name: &str) {
        match crate::ir::parse_const_value(val) {
            Some(ConstValue::Bool(b)) => {
                self.emit_op(StackOp::Push(PushValue::Bool(b)));
            }
            Some(ConstValue::Int(bi)) => {
                self.emit_op(StackOp::Push(PushValue::Int(bi)));
            }
            Some(ConstValue::Str(s)) => {
                let bytes = hex_to_bytes(&s);
                self.emit_op(StackOp::Push(PushValue::Bytes(bytes)));
            }
            None => {
                // F-258 / CL-BUG-151: a property initializer is supposed to
                // be a literal (bool/number/string) -- the language only
                // allows BigIntLiteral / BoolLiteral / ByteStringLiteral
                // initializers. `--ir` skips the frontend that enforces
                // that, so a hand-written IR file can hand this an array or
                // object. Silently pushing 0 compiled a working-looking
                // script whose property always reads as 0 -- fail loudly
                // instead.
                panic!(
                    "Stack lowering: property '{}' has a non-literal initializer \
                     ({}). Refusing to emit a silent OP_0 placeholder.",
                    prop_name, val
                );
            }
        }
    }

    fn lower_load_const(&mut self, binding_name: &str, value: &ANFValue, binding_index: usize, last_uses: &HashMap<String, usize>) {
        // Handle @ref: aliases (ANF variable aliasing)
        // When a load_const has a string value starting with "@ref:", it's an alias
        // to another binding. We bring that value to the top via PICK (non-consuming)
        // unless this is the last use, in which case we consume it via ROLL.
        if let Some(ConstValue::Str(ref s)) = value.const_value() {
            // F-268 / CL-BUG-049: `s.len() > 5 && &s[..5] == "@ref:"` byte-
            // sliced an arbitrary `load_const` string with no char-boundary
            // check — a string whose 5th byte lands inside a multi-byte
            // UTF-8 character (e.g. a hand-written `--ir` constant) panicked
            // Rust's slicing instead of being refused as a diagnostic.
            // `str::starts_with` compares bytes directly without ever
            // constructing an invalid slice, so it is safe for any input;
            // `strip_prefix` returning `Some` guarantees byte offset 5 is a
            // valid char boundary (it is exactly after the 5 ASCII bytes of
            // "@ref:"), so the remainder slice it hands back is always safe.
            if let Some(ref_name) = s.strip_prefix("@ref:") {
                // Special case: aliasing an array_literal (metadata-only
                // binding, not present in the stack-map). Copy the array
                // metadata under the new binding name and emit no stack moves.
                if let Some(refs) = self.array_elements.get(ref_name).cloned() {
                    self.array_elements.insert(binding_name.to_string(), refs);
                    if let Some(len) = self.array_lengths.get(ref_name).copied() {
                        self.array_lengths.insert(binding_name.to_string(), len);
                    }
                    return;
                }
                if self.sm.has(ref_name) {
                    // Only consume (ROLL) if the ref target is a local binding in the
                    // current scope. Outer-scope refs must be copied (PICK) so that the
                    // parent stackMap stays in sync (critical for IfElse branches and
                    // BoundedLoop iterations).
                    let consume = self.local_bindings.contains(ref_name)
                        && self.is_last_use(ref_name, binding_index, last_uses);
                    self.bring_to_top(ref_name, consume);
                    self.sm.pop();
                    self.sm.push(binding_name);
                } else {
                    // Referenced value no longer on the stack — a compiler
                    // invariant violation (see lower_load_param for the loop-
                    // consumption history). Fail loudly instead of silently
                    // emitting OP_0.
                    panic!(
                        "Stack lowering: value '{}' referenced by '{}' is not on the \
                         stack (stack: [{}]). Refusing to emit a silent OP_0 placeholder.",
                        ref_name,
                        binding_name,
                        self.sm.debug_slots()
                    );
                }
                return;
            }
            // Handle @this marker -- compile-time concept, not a runtime value
            if s == "@this" {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
                self.sm.push(binding_name);
                return;
            }
        }

        let cv = value.const_value();
        match &cv {
            Some(ConstValue::Bool(b)) => {
                self.emit_op(StackOp::Push(PushValue::Bool(*b)));
            }
            Some(ConstValue::Int(n)) => {
                self.emit_op(StackOp::Push(PushValue::Int(n.clone())));
            }
            Some(ConstValue::Str(s)) => {
                let bytes = hex_to_bytes(s);
                self.emit_op(StackOp::Push(PushValue::Bytes(bytes)));
            }
            None => {
                // F-258 / CL-BUG-151: `load_const.value` must decode to a
                // bool / number / string (see `parse_const_value`). Unlike
                // Go/Python/Ruby, this tier's IR loader does not eagerly
                // validate `load_const` values at load time, so a
                // hand-written `--ir` file naming an array or object here
                // reached this point and silently compiled to a bare OP_0 --
                // fail loudly instead.
                let raw = match value {
                    ANFValue::LoadConst { value: raw } => raw.to_string(),
                    _ => "<unknown>".to_string(),
                };
                panic!(
                    "Stack lowering: binding '{}' has an undecodable load_const value \
                     ({}). Refusing to emit a silent OP_0 placeholder.",
                    binding_name, raw
                );
            }
        }
        self.sm.push(binding_name);
    }

    fn lower_bin_op(
        &mut self,
        binding_name: &str,
        op: &str,
        left: &str,
        right: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
        result_type: Option<&str>,
    ) {
        let left_consume = self.operand_consume(left, &[left, right], binding_index, last_uses);
        self.bring_to_top(left, left_consume);

        let right_consume = self.operand_consume(right, &[left, right], binding_index, last_uses);
        self.bring_to_top(right, right_consume);

        self.sm.pop();
        self.sm.pop();

        // For equality operators, choose OP_EQUAL vs OP_NUMEQUAL based on operand type.
        // For addition, choose OP_CAT vs OP_ADD based on operand type.
        if result_type == Some("bytes") && op == "+" {
            self.emit_op(StackOp::Opcode("OP_CAT".to_string()));
        } else if result_type == Some("bytes") && (op == "===" || op == "!==") {
            self.emit_op(StackOp::Opcode("OP_EQUAL".to_string()));
            if op == "!==" {
                self.emit_op(StackOp::Opcode("OP_NOT".to_string()));
            }
        } else {
            let codes = binop_opcodes(op)
                .unwrap_or_else(|| panic!("unknown binary operator: {}", op));
            for code in codes {
                self.emit_op(StackOp::Opcode(code.to_string()));
            }
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_unary_op(
        &mut self,
        binding_name: &str,
        op: &str,
        operand: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        let is_last = self.is_last_use(operand, binding_index, last_uses);
        self.bring_to_top(operand, is_last);

        self.sm.pop();

        let codes = unaryop_opcodes(op)
            .unwrap_or_else(|| panic!("unknown unary operator: {}", op));
        for code in codes {
            self.emit_op(StackOp::Opcode(code.to_string()));
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_call(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Special handling for assert
        if func_name == "assert" {
            if !args.is_empty() {
                let is_last = self.is_last_use(&args[0], binding_index, last_uses);
                self.bring_to_top(&args[0], is_last);
                self.sm.pop();
                self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
                // No result slot: OP_VERIFY leaves nothing behind, and a
                // model-only slot puts every later PICK/ROLL one item too
                // deep (F-072). Same model as lower_assert.
            }
            return;
        }

        // exit(condition) => condition OP_VERIFY — same as assert
        if func_name == "exit" {
            if !args.is_empty() {
                let is_last = self.is_last_use(&args[0], binding_index, last_uses);
                self.bring_to_top(&args[0], is_last);
                self.sm.pop();
                self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
                // No result slot: OP_VERIFY leaves nothing behind, and a
                // model-only slot puts every later PICK/ROLL one item too
                // deep (F-072). Same model as lower_assert.
            }
            return;
        }

        // super() in constructor -- no opcode emission needed.
        // Constructor args are already on the stack.
        if func_name == "super" {
            // No opcode, so no stack slot either (F-072).
            return;
        }

        // checkMultiSig(sigs, pks) — special handling for OP_CHECKMULTISIG.
        if func_name == "checkMultiSig" && args.len() == 2 {
            self.lower_check_multi_sig(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "__array_access" {
            self.lower_array_access(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "reverseBytes" {
            self.lower_reverse_bytes(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "substr" {
            self.lower_substr(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "verifyRabinSig" {
            self.lower_verify_rabin_sig(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "verifyWOTSPlus" {
            self.lower_verify_wots_plus(binding_name, args, binding_index, last_uses);
            return;
        }
        if func_name == "verifyWOTS" {
            self.lower_verify_wots(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name.starts_with("verifySLHDSA_") {
            let param_key = func_name.trim_start_matches("verifySLHDSA_");
            self.lower_verify_slh_dsa(binding_name, param_key, args, binding_index, last_uses);
            return;
        }

        if func_name == "sha256Compress" {
            self.lower_sha256_compress(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "sha256Finalize" {
            self.lower_sha256_finalize(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "blake3Compress" {
            self.lower_blake3_compress(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "blake3Hash" {
            self.lower_blake3_hash(binding_name, args, binding_index, last_uses);
            return;
        }

        if is_ec_builtin(func_name) {
            self.lower_ec_builtin(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if is_nist_ec_builtin(func_name) {
            self.lower_nist_ec_builtin(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "verifyECDSA_P256" || func_name == "verifyECDSA_P384" {
            self.lower_verify_ecdsa(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if is_bb_builtin(func_name) {
            self.lower_bb_field_builtin(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if is_kb_builtin(func_name) {
            self.lower_kb_field_builtin(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if is_bn254_builtin(func_name) {
            self.lower_bn254_builtin(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if is_merkle_builtin(func_name) {
            self.lower_merkle_root(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "merkleRootPoseidon2KB" {
            self.lower_merkle_root_poseidon2_kb(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "safediv" {
            self.lower_safediv(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "safemod" {
            self.lower_safemod(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "clamp" {
            self.lower_clamp(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "pow" {
            self.lower_pow(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "mulDiv" {
            self.lower_mul_div(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "percentOf" {
            self.lower_percent_of(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "sqrt" {
            self.lower_sqrt(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "gcd" {
            self.lower_gcd(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "divmod" {
            self.lower_divmod(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "log2" {
            self.lower_log2(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "sign" {
            self.lower_sign(binding_name, args, binding_index, last_uses);
            return;
        }

        if func_name == "right" {
            self.lower_right(binding_name, args, binding_index, last_uses);
            return;
        }

        // pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
        // cast: an unlocking argument is spender-chosen and may be padded, so
        // OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
        if func_name == "pack" {
            if !args.is_empty() {
                let is_last = self.is_last_use(&args[0], binding_index, last_uses);
                self.bring_to_top(&args[0], is_last);
                self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
                self.emit_op(StackOp::Opcode("OP_SIZE".into()));
                self.sm.push("");
                self.track_depth();
                self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
                self.sm.pop();
                self.sm.pop();
            }
            self.sm.push(binding_name);
            return;
        }

        // toByteString is a no-op: the value is already on the stack in the
        // correct representation. We just consume the arg and rename.
        if func_name == "toByteString" {
            if !args.is_empty() {
                let is_last = self.is_last_use(&args[0], binding_index, last_uses);
                self.bring_to_top(&args[0], is_last);
                self.sm.pop();
            }
            self.sm.push(binding_name);
            return;
        }

        // computeStateOutputHash(preimage, stateBytes) — builds full BIP-143 output
        // serialization for single-output stateful continuation, then hashes it.
        if func_name == "computeStateOutputHash" {
            self.lower_compute_state_output_hash(binding_name, args, binding_index, last_uses);
            return;
        }

        // computeStateOutput(preimage, stateBytes) — same as computeStateOutputHash
        // but returns raw output bytes WITHOUT hashing. Used when the output bytes
        // need to be concatenated with a change output before hashing.
        if func_name == "computeStateOutput" {
            self.lower_compute_state_output(binding_name, args, binding_index, last_uses);
            return;
        }

        // buildChangeOutput(pkh, amount) — builds a P2PKH output serialization:
        //   amount(8LE) + varint(25) + OP_DUP OP_HASH160 OP_PUSHBYTES_20 <pkh> OP_EQUALVERIFY OP_CHECKSIG
        //   = amount(8LE) + 0x19 + 76a914 <pkh:20> 88ac
        if func_name == "buildChangeOutput" {
            self.lower_build_change_output(binding_name, args, binding_index, last_uses);
            return;
        }

        // Preimage field extractors — each needs a custom OP_SPLIT sequence
        // because OP_SPLIT produces two stack values and the intermediate stack
        // management cannot be expressed in the simple builtin_opcodes table.
        if func_name.starts_with("extract") {
            self.lower_extractor(binding_name, func_name, args, binding_index, last_uses);
            return;
        }

        // General builtin: push args in order, then emit opcodes
        for arg in args {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }

        for _ in args {
            self.sm.pop();
        }

        if let Some(codes) = builtin_opcodes(func_name) {
            for code in codes {
                self.emit_op(StackOp::Opcode(code.to_string()));
            }
        } else {
            // Unknown function. The previous behaviour here was to push a
            // constant-0 placeholder and carry on, which had two consequences,
            // both silent: the call's semantics became the literal `0` (a
            // `hash160` guarding a P2PKH compiled away to `OP_0`, leaving
            // `OP_0 OP_0 OP_EQUALVERIFY` — a check that always passes), and the
            // arguments brought to the top of the stack above were removed from
            // the MODEL by the loop just before this `if` without any opcode
            // consuming them, so every later ROLL/PICK depth in the method was
            // computed against a model short by `args.len()`.
            //
            // Refuse instead, the way the sibling name-resolution failures in
            // this file already do. Pass 5 runs under `crate::refusal::
            // catch_refusal`, so this surfaces to the caller as a diagnostic.
            let loc = self
                .current_source_loc
                .as_ref()
                .map(|l| format!(" at {}:{}:{}", l.file, l.line, l.column.saturating_sub(1)))
                .unwrap_or_default();
            panic!(
                "Stack lowering: unknown function '{}'{} — the name resolves to \
                 no builtin opcode sequence, intrinsic, crypto builtin, or \
                 inlinable private method. Refusing to emit a constant-0 \
                 placeholder: that would silently replace the call's result with \
                 `0` and leave its {} argument(s) on the stack that the stack \
                 model believes were consumed.",
                func_name,
                loc,
                args.len()
            );
        }

        // Some builtins leave more on the runtime stack than the binding names.
        if func_name == "split" {
            // OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
            // binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
            // typecheckers) -- so the left half is dropped here, exactly as `substr`,
            // `right` and `__array_access` already drop the halves they do not bind.
            //
            // It used to be recorded as an anonymous empty-named slot instead. Nothing
            // ever consumed that slot -- it is unnameable, because no surface parser
            // accepts array destructuring -- so every later bringToTop had to step over
            // it and any read after a split resolved to the wrong slot.
            // conformance/split_residue_execution_test.go spends the result.
            self.emit_op(StackOp::Opcode("OP_NIP".to_string()));
            self.sm.push(binding_name);
        } else if func_name == "len" {
            // OP_SIZE leaves original on stack and pushes length on top.
            // Emit OP_NIP to remove the original value, keeping only the size.
            self.emit_op(StackOp::Opcode("OP_NIP".to_string()));
            self.sm.push(binding_name); // size only
        } else {
            self.sm.push(binding_name);
        }

        self.track_depth();
    }

    /// Returns the inlining task for a private-method call (N-264), else `None`.
    fn lower_method_call_task<'a>(
        &mut self,
        binding_name: &'a str,
        object: &str,
        method: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
        arena: &'a HashMap<String, ANFMethod>,
        value: &ANFValue,
    ) -> Option<LowerTask<'a>> {
        // Consume the @this object reference — it's a compile-time concept,
        // not a runtime value. Without this, 0n stays on the stack.
        if self.sm.has(object) {
            self.bring_to_top(object, true);
            self.emit_op(StackOp::Drop);
            self.sm.pop();
        }

        // Check if this is a private method call that should be inlined. The
        // body is read from `arena`, which holds the same methods as
        // `self.private_methods`.
        if self.private_methods.contains_key(method) {
            let private_method = arena.get(method).expect("private method in the lowering arena");
            return Some(self.inline_method_call_task(binding_name, private_method, args, binding_index, last_uses));
        }

        // F-0173: a method_call that names no private method used to fall
        // through to the builtin of that name, as if it were a `call`,
        // skipping every IR rule keyed on kind `call`. The source path reaches
        // it too (`this.<publicName>(...)`), so it is refused here, not only in
        // the IR gate (ir/method_call_targets.rs). `getStateScript` is not
        // exempt: the frontend lowers `this.getStateScript()` to the
        // `get_state_script` kind.
        let _ = (binding_name, args, binding_index, last_uses, value);
        panic!("{}", crate::ir::method_call_targets::method_call_target_message(method));
    }

    /// Inline a private method by lowering its body in the current context.
    /// The method's parameters are bound to the call arguments.
    fn inline_method_call_task<'a>(
        &mut self,
        binding_name: &'a str,
        method: &'a ANFMethod,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) -> LowerTask<'a> {
        // N-055: see IR_OUTPUT_DELEGATION_ERROR.
        if contains_output_intrinsic(&method.body) {
            panic!("{}", IR_OUTPUT_DELEGATION_ERROR);
        }

        // N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
        // checks its own -- checking in the lowerer rather than the typechecker also
        // covers the `--ir` input path, which never runs a typecheck.
        //
        // The binding loop below skips every argument past the last parameter. Skipped
        // is not the same as ignored: a surplus argument never reaches
        // operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
        // at this call site stays live on the stack and every later depth shifts under
        // it. The emitted script changes, with no diagnostic.
        //
        // Measured on the checked-in `multi-method` golden, whose `computeThreshold`
        // takes two parameters:
        //
        //   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
        //   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
        //
        // All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
        // tiers were identical and identically wrong. A surplus ref naming a binding
        // that does not exist at all (`tZZZ`) was likewise accepted silently.
        //
        // Only the surplus side is checked. Too FEW arguments already fails, naming
        // the unbound parameter ("method parameter 'b' is not on the stack at a
        // post-consumption reference"); that path works and is pinned by existing
        // tests.
        if args.len() > method.params.len() {
            // `panic!` is this lowerer's idiom for an invariant violation --
            // the same one `lower_check_multi_sig` uses a few hundred lines
            // down; `inline_method_call` returns `()`, and the CLI turns the
            // panic into `Compilation error: stack lowering: ...`.
            panic!(
                "method_call to '{}' passes {} arguments but '{}' declares {} parameter{}: \
                 surplus arguments are not bound to any parameter, and leaving them \
                 unconsumed on the stack silently changes the emitted script",
                method.name,
                args.len(),
                method.name,
                method.params.len(),
                if method.params.len() == 1 { "" } else { "s" }
            );
        }

        // Bind call arguments to private method params. X-0004: each bound
        // argument waits under a placeholder until every argument is on top,
        // so a later argument that names a caller slot (`h(a, i)` with the
        // caller's `i`) can never resolve to an earlier parameter of the same
        // name.
        for (i, arg) in args.iter().enumerate() {
            if i < method.params.len() {
                let consume = self.operand_consume(arg, args, binding_index, last_uses);
                self.bring_to_top(arg, consume);
                self.sm.pop();

                self.sm.push(&format!("{}#@arg", method.params[i].name));
            }
        }
        for i in 0..args.len() {
            self.sm.rename_at_depth(args.len() - 1 - i, &method.params[i].name);
        }

        // X-0004 / X-0005: the caller's slots that carry one of the helper's
        // own names are out of the helper's sight while its body is lowered.
        let (hidden_names, own_names, suffix) = self.hide_caller_slots(method, args.len());
        let caller_slots = if self.slots_read_by_position {
            self.sm.slots[..self.sm.depth() - args.len()].to_vec()
        } else {
            Vec::new()
        };

        // A caller-scope slot the helper reads and the caller reads again
        // after this call must survive the helper's body: protect it exactly
        // as lower_if protects a parent-scope ref still needed after the `if`.
        // One whose last caller use IS this call may be consumed by the
        // helper's own last read.
        let prev_protected = self.outer_protected_refs.clone();
        let mut protected_refs: HashSet<String> = prev_protected.clone().unwrap_or_default();
        for n in self.helper_reads(method) {
            if last_uses.get(&n).map_or(false, |&l| l > binding_index) && self.sm.has(&n) {
                protected_refs.insert(n);
            }
        }
        // An enclosing `if` protects names of its own scope. A parameter or local
        // of the helper that shares one gives up its slot at its last read as
        // always; kept, it would be an operand of the next `asm()` span.
        if self.slots_read_by_position {
            protected_refs.retain(|n| !own_names.contains(n));
        }
        let protected = if protected_refs.is_empty() && !self.slots_read_by_position {
            None
        } else {
            Some(protected_refs)
        };
        let mut slot_origins = self.slot_origins.clone();
        for n in &hidden_names {
            let origin = self.slot_origins.get(n).cloned().unwrap_or_else(|| Some(n.clone()));
            slot_origins.insert(format!("{}{}", n, suffix), origin);
        }
        slot_origins.extend(own_names.into_iter().map(|n| (n, None)));
        LowerTask::Inline(InlineTask {
            binding_name,
            method,
            hidden: (hidden_names, suffix),
            slot_origins,
            body_lowered: false,
            protected,
            prev_protected,
            prev_declared_arm: None,
            prev_in_inlined_helper: false,
            prev_live_at_end: HashMap::new(),
            prev_arrays: Default::default(),
            prev_local_bindings: HashSet::new(),
            prev_span_outputs: HashSet::new(),
            caller_slots,
        })
    }

    /// The part of `inline_method_call` after the body is lowered (N-264).
    fn inline_method_call_tail(
        &mut self,
        binding_name: &str,
        method: &ANFMethod,
        hidden: &(HashSet<String>, String),
        caller_slots: &[String],
        prev_span_outputs: HashSet<String>,
    ) {
        let (hidden_names, suffix) = hidden;
        // The last binding's result should be on top of the stack. It is
        // identified here, by position, before any renaming below.
        let result_on_top = !method.body.is_empty()
            && self.sm.depth() > 0
            && self.sm.peek_at_depth(0) == method.body[method.body.len() - 1].name;
        let top_is_span_output = self.leaves_span_output();
        if self.slots_read_by_position {
            self.drop_helper_leftovers(caller_slots, result_on_top);
        }
        self.span_outputs = prev_span_outputs;
        if result_on_top && top_is_span_output {
            self.span_outputs.insert(binding_name.to_string());
        }

        // X-0004 / X-0005: what the helper left below its result under a name
        // it hid from the caller (an unread parameter, an unread local) must
        // not answer the caller's later read of that name once the caller's
        // slots are back under their names. It is renamed to a name no source
        // identifier can spell; the epilogue still removes it as before.
        for d in (if result_on_top { 1 } else { 0 })..self.sm.depth() {
            let n = self.sm.peek_at_depth(d).to_string();
            if hidden_names.contains(&n) {
                self.sm.rename_at_depth(d, &format!("{}#{}", n, method.name));
            }
        }

        // Rename the result to the calling binding name.
        if result_on_top {
            self.sm.pop();
            self.sm.push(binding_name);
        }

        // The caller's hidden slots get their names back.
        for d in 0..self.sm.depth() {
            let n = self.sm.peek_at_depth(d).to_string();
            if let Some(orig) = n.strip_suffix(suffix.as_str()) {
                let orig = orig.to_string();
                self.sm.rename_at_depth(d, &orig);
            }
        }
    }

    /// An `asm()` span popped the slot `name`.
    fn note_span_pop(&mut self, name: String) {
        match self.slot_origins.get(&name) {
            Some(None) => {}
            Some(Some(origin)) => self.span_pops.push(origin.clone()),
            None => self.span_pops.push(name),
        }
    }

    /// An arm of an `if` in a method whose slots are read by position: the slots
    /// of the enclosing scope (`parent`) that its `asm()` spans popped, sorted,
    /// and how many span outputs it leaves.
    fn arm_span_effect(&self, parent: &StackMap) -> (Vec<&str>, usize) {
        let mut pops: Vec<&str> = self.span_pops.iter().map(String::as_str).filter(|n| parent.has(n)).collect();
        pops.sort_unstable();
        let names: HashSet<&String> = self.sm.slots.iter().filter(|n| self.is_span_output(n)).collect();
        let outputs = names.iter().map(|n| self.sm.count(n).saturating_sub(parent.count(n))).sum();
        (pops, outputs)
    }

    /// OP_ENDIF needs the same slots from both arms. Where only one arm has an
    /// `asm()` span that pops a slot of the enclosing scope or leaves an output,
    /// the other would have to drop that slot or push a made-up output, and the
    /// next span would pop a value the source never put there. Refuse instead.
    fn refuse_unequal_span_effects(&mut self, then_ctx: &LoweringContext, else_ctx: &LoweringContext) {
        let (then_pops, then_outputs) = then_ctx.arm_span_effect(&self.sm);
        let (else_pops, else_outputs) = else_ctx.arm_span_effect(&self.sm);
        if then_outputs > 1 || else_outputs > 1 {
            panic!("{}", ARM_OUTPUT_MESSAGE);
        }
        if then_outputs != else_outputs || then_pops != else_pops {
            panic!(
                "the arms of an `if` have asm() spans with different effects on the stack: only one arm \
                 leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` \
                 counts as an arm that does neither). The other path would get an operand the source does \
                 not have. Give both arms spans with the same effect, or move the span out of the `if`."
            );
        }
        for n in &then_ctx.span_pops {
            self.note_span_pop(n.clone());
        }
        self.helper_outputs = then_ctx.helper_outputs.max(else_ctx.helper_outputs);
    }

    /// Whether the slot `name` holds an output of an `asm()` span.
    fn is_span_output(&self, name: &str) -> bool {
        name.ends_with(SPAN_OUTPUT_SUFFIX) || self.span_outputs.contains(name)
    }

    /// Whether the top slot, the result an `if` arm or a helper leaves, is a
    /// span output.
    fn leaves_span_output(&self) -> bool {
        self.sm.depth() > 0 && self.is_span_output(self.sm.peek_at_depth(0))
    }

    /// Drop what an inlined helper leaves on the stack besides its result: an
    /// unread parameter or local. Everywhere else the method epilogue removes
    /// it, but an `asm()` span in the caller would pop it as if it were a value
    /// the caller computed. The outputs of a span in the helper stay: leaving
    /// them there is what the span declares.
    ///
    /// `caller_slots` are the slots below the helper's arguments when its body
    /// started. The body can consume some of them; what is left of them is still
    /// at the bottom, in the same order.
    fn drop_helper_leftovers(&mut self, caller_slots: &[String], result_on_top: bool) {
        let slots = self.sm.slots.clone();
        let mut own = 0;
        let mut c = 0;
        while own < slots.len() {
            while c < caller_slots.len() && caller_slots[c] != slots[own] {
                c += 1;
            }
            if c >= caller_slots.len() {
                break;
            }
            c += 1;
            own += 1;
        }
        let end = slots.len() - usize::from(result_on_top);
        for i in own..end {
            let depth = slots.len() - 1 - i;
            let n = slots[i].as_str();
            if n.ends_with(SPAN_OUTPUT_SUFFIX) {
                continue;
            }
            if self.is_span_output(n) {
                self.helper_outputs += 1;
                self.sm.rename_at_depth(depth, &format!("{}#{}{}", n, self.helper_outputs, SPAN_OUTPUT_SUFFIX));
            } else {
                self.drop_slot_at_depth(depth);
            }
        }
    }

    /// X-0004 / X-0005: rename, for the duration of an inlined helper's body,
    /// every CALLER slot whose name is also one of the helper's own names (its
    /// parameters, its bindings including temporaries and arm-local ones, its
    /// loops' iteration variables; see `inlined_helper_names`).
    ///
    /// Private helpers are inlined into the caller's stack, and slots are
    /// found by name, shallowest first. While the two methods shared one
    /// namespace, a name of the helper could resolve to, consume, or "rebind"
    /// a caller slot: an arm-local `let i` of the helper was merged as a
    /// rebind of the caller's `i` and consumed it (X-0005), and after the call
    /// a helper slot left under its name (an unread parameter or local)
    /// answered the caller's later read (X-0004). Hiding the caller's slot
    /// removes the collision before the body is lowered instead of repairing
    /// it afterwards. This replaces the old `__shadowed_` renaming, which only
    /// covered the topmost caller slot named like a parameter.
    ///
    /// Exempt (still visible) unless the name is one of the helper's
    /// parameters: a name the helper reads from its caller's scope
    /// (`helper_reads`, e.g. `txPreimage`) and a contract property name, both
    /// of which the body has to find on the caller's side. The `arg_count`
    /// parameter slots on top are the helper's own and are never hidden.
    ///
    /// The hidden name is the original plus `#@<level>`, where level is one
    /// more than the deepest level already on the stack, so a helper inlined
    /// inside another helper (or inside one of its arms, whose stack is a
    /// copy) can never confuse its hidden slots with the outer call's. Only
    /// names change: no opcode is emitted. With no shared name nothing is
    /// renamed.
    fn hide_caller_slots(&mut self, method: &ANFMethod, arg_count: usize) -> (HashSet<String>, HashSet<String>, String) {
        let helper_names: HashSet<String> = inlined_helper_names(method).into_iter().collect();
        let params: HashSet<&str> = method.params.iter().map(|p| p.name.as_str()).collect();
        let reads = self.helper_reads(method);
        let mut level: u64 = 0;
        for d in 0..self.sm.depth() {
            let n = self.sm.peek_at_depth(d);
            if let Some(i) = n.rfind("#@") {
                if let Ok(k) = n[i + 2..].parse::<u64>() {
                    level = level.max(k);
                }
            }
        }
        let suffix = format!("#@{}", level + 1);
        let mut names = HashSet::new();
        for d in arg_count..self.sm.depth() {
            let n = self.sm.peek_at_depth(d).to_string();
            if n.is_empty() || !helper_names.contains(&n) {
                continue;
            }
            let exempt = reads.contains(&n) || self.properties.iter().any(|p| p.name == n);
            if !params.contains(n.as_str()) && exempt {
                continue;
            }
            self.sm.rename_at_depth(d, &format!("{}{}", n, suffix));
            names.insert(n);
        }
        let own = helper_names
            .into_iter()
            .filter(|n| {
                params.contains(n.as_str()) || !(reads.contains(n) || self.properties.iter().any(|p| p.name == *n))
            })
            .collect();
        (names, own, suffix)
    }


    fn lower_if_task<'a>(
        &mut self,
        binding_name: &'a str,
        cond: &str,
        then_bindings: &'a [ANFBinding],
        else_bindings: &'a [ANFBinding],
        // `results` is the `if` node's declared result slots, deepest first
        // (see `ANFValue::If::results`). Empty for an `if` that carries at most
        // one result, and then every path below behaves exactly as it did
        // before the multi-result contract existed.
        results: &'a [String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
        terminal_assert: bool,
    ) -> LowerTask<'a> {
        // The ANF wire format has no version field, and `--ir` / `--ir-parity`
        // are documented surfaces that feed a checked-in ANF JSON straight into
        // this pass. An ANF produced BEFORE the multi-result node carries the
        // trailing `__merge$` block WITHOUT `results` — back then the block was
        // a naming CONVENTION this pass recognised, and no tier recognises it
        // any more. It deserialises cleanly, the declared count is 0, and the
        // result count falls back to `then_depth - parent_depth`, which counts
        // the arm's untrimmed block residue as results. Refuse it: the block can
        // only be emitted by `append_branch_results`, which only runs for an
        // `if` that declares `results`. Emits no opcodes.
        if results.is_empty() {
            if let Some(stale) = then_bindings
                .iter()
                .chain(else_bindings.iter())
                .find(|b| b.name.starts_with(MERGED_LOCAL_TEMP_PREFIX))
            {
                panic!(
                    "ANF produced by a pre-multi-result compiler: the conditional's \
                     arm carries a '{}' block but the node declares no results \
                     (binding '{}'). That block used to be a naming convention this \
                     pass inferred results from; it is now a declared contract, and \
                     no tier reads the convention any more. Recompile the source \
                     with the current compiler instead of reusing the stored ANF. \
                     binding='{}'.",
                    MERGED_LOCAL_TEMP_PREFIX, stale.name, binding_name
                );
            }
        }

        // Result slots are identified BY NAME — two identically-named results
        // are indistinguishable, so the layout assertion would be satisfied by
        // coincidence while one value silently replaced the other. ANF lowering
        // refuses the source shape; this guards the `--ir` path, where the list
        // arrives as data.
        if results.len() > 1 {
            let unique: HashSet<&String> = results.iter().collect();
            if unique.len() != results.len() {
                panic!(
                    "Internal codegen error: the conditional declares duplicate \
                     result names [{}]. Result slots are matched by name, so \
                     duplicates cannot be told apart and one value would silently \
                     replace the other. binding='{}'.",
                    results.join(", "),
                    binding_name
                );
            }
        }

        // NEW-015: does an ARM read the condition again?
        //
        // `last_uses` is keyed by the index of the ENCLOSING binding, and
        // `collect_refs` deliberately recurses into `then` / `else` so an
        // arm-only ref is not dropped early. Both facts together mean an arm's
        // read of the condition lands on THIS binding's index —
        // indistinguishable from a ref used only as the condition.
        // `is_last_use` then said "yes, consume it", `bring_to_top` ROLLed the
        // slot away, and the arm looked for a value that was no longer there:
        //
        //     let f: boolean = c > 0n;
        //     assert(f ? c > 10n : !f);
        //     //  Value 'f' not found on stack (stack has 1 items: [c])
        //
        // Legal source, accepted by validate and typecheck, rejected here — so
        // there was no diagnostic a developer could act on. It only ever bit
        // when the condition local was DEAD after the `if`; one that stayed
        // live was already covered by the `last_idx > binding_index` rule
        // below, which is why the shape looked like it worked. `&&` / `||`
        // desugar to this node, so `f || !f` routes through the same path.
        let cond_read_in_arms = then_bindings
            .iter()
            .chain(else_bindings.iter())
            .any(|b| collect_refs(&b.value).iter().any(|r| r == cond));

        let is_last = !cond_read_in_arms && self.is_last_use(cond, binding_index, last_uses);
        self.bring_to_top(cond, is_last);
        self.sm.pop(); // OP_IF consumes condition

        // Identify parent-scope items still needed after this if-expression.
        let mut protected_refs = HashSet::new();
        for (ref_name, &last_idx) in last_uses.iter() {
            if last_idx > binding_index && self.sm.has(ref_name) {
                protected_refs.insert(ref_name.clone());
            }
        }

        // A condition the arms re-read was PICKed just above, so the slot
        // survived OP_IF. Protect it for the same reason the merged-local block
        // below is protected: only ONE arm may hold the read, so letting that
        // arm consume the slot would leave the two arms at different depths
        // over a name the parent still models.
        if cond_read_in_arms && self.sm.has(cond) {
            protected_refs.insert(cond.to_string());
        }

        // The K>=2 merged-local block reads every merged local in BOTH arms,
        // and that read is RECONCILIATION, not a use: it is what makes each arm
        // leave exactly K equally-named result slots for the N>=2 reconcile
        // below to adopt. So the merged locals must be copied, never consumed —
        // regardless of whether the ENCLOSING scope reads them again.
        //
        // `append_merged_local_results` (ANF lowering) states that as its
        // premise: "pass 1 always COPIES ... because a local live after the
        // `if` is in `outer_protected_refs`". Enclosing-scope liveness is the
        // wrong question, and the premise silently failed for every merged
        // local whose last enclosing use IS this `if` — which is EVERY merged
        // local of an `if` in a loop body, since the body's last-use map ends
        // at the `if` itself.
        //
        // What happened then: pass 1 ROLLED instead of picking, the arm's stack
        // effect stopped being +K, the arms ended at different depths, phase 3
        // padded the shortfall with EMPTY pushes, the N-result layout check saw
        // an unnamed slot where it needed the merged name, and control fell
        // through to the single-slot fallback `push(binding_name)` — ONE
        // stackMap name registered for K physical results, with `acc`/`wacc`
        // still naming the dead pre-`if` slots.
        // `for (i<2) { if (i<5) { acc = acc + step; wacc = wacc + acc; } }`
        // with step = 3 produced wacc = 3 where the source says 9: silently in
        // a stateless contract, and as a permanently unspendable UTXO in a
        // stateful one.
        //
        // Byte-neutral for every program whose merged locals were already live
        // after the `if`: those names are already protected above, which is
        // precisely why those programs compiled correctly.
        //
        // Now driven by the node's DECLARED results instead of by recognising a
        // trailing `__merge$` block, so an arm-written property is protected on
        // the same footing as a rebound local.
        for name in results {
            if self.sm.has(name) {
                protected_refs.insert(name.clone());
            }
        }

        // Snapshot parent stackMap names before branches run
        let pre_if_names = self.sm.named_slots();

        // Lower then-branch
        let mut then_ctx = LoweringContext::new(&[], &self.properties);
        then_ctx.sm = self.sm.clone();
        then_ctx.outer_protected_refs = Some(protected_refs.clone());
        // R-010: branch arms lower in a FRESH context, so the contract-level
        // OP_CODESEPARATOR decision has to be carried in explicitly. Without
        // this a `checkPreimage` inside an if-branch emits a stray per-method
        // separator, which executes AFTER the script-level one and re-narrows
        // `scriptCode`.
        then_ctx.script_level_code_separator = self.script_level_code_separator;
        // N-051: same reason as R-010 above. `LoweringContext::new` starts with
        // an EMPTY `private_methods` map, so a `MethodCall` inside an arm found
        // no callee and `lower_method_call` fell through to `lower_call`, which
        // refused the unknown name. Rust rejected a program the spec allows
        // (`spec/semantics.md` §6.3 — private helpers are source-level
        // substitution, which stack lowering performs); Go and Python, lacking
        // that guard, silently emitted a constant-0 placeholder instead. An arm
        // is not a different scope for inlining.
        then_ctx.private_methods = self.private_methods.clone();
        then_ctx.helper_reads_memo = std::rc::Rc::clone(&self.helper_reads_memo);
        then_ctx.gss_consumable = std::rc::Rc::clone(&self.gss_consumable); // F-0048
        // N-007 / issue #130: the arm's cloned stack carries the parent's
        // reserved `__param_<name>` slot for a param that shadows a mutable
        // property, so the arm must resolve `load_param` through the same map.
        // `LoweringContext::new` starts with it EMPTY, and the arm then read
        // the same-named deserialized PROPERTY slot — the stale on-chain state
        // — in place of the caller's witness argument.
        then_ctx.renamed_params = self.renamed_params.clone();
        // F-081: the same holds for array_literal metadata. An array declared
        // before the `if` is visible in the arm, and `checkMultiSig(sigs, pks)`
        // there needs its element refs; a fresh context has none and failed
        // with "array_literal metadata missing". Cloned, so an arm-local array
        // does not leak out.
        then_ctx.array_elements = self.array_elements.clone();
        then_ctx.array_lengths = self.array_lengths.clone();
        then_ctx.inside_branch = true;
        // F-0130: see `drop_rebind_predecessors`. An `if` that declares
        // results trims its arms down to them; the other cases are below,
        // where `declared_arm` is set. The else-arm takes the same value in `lower_if_mid`.
        then_ctx.in_inlined_helper = self.in_inlined_helper;
        then_ctx.slots_read_by_position = self.slots_read_by_position;
        then_ctx.helper_outputs = self.helper_outputs;
        // F-0032: names an enclosing loop reads again although nothing after
        // this `if` in its body does, unless the rest of the body rebinds them.
        let live_after: HashSet<String> = self
            .live_at_end
            .iter()
            .filter(|(_, &rebound)| rebound <= binding_index + 1)
            .map(|(n, _)| n.clone())
            .collect();
        then_ctx.live_at_end = last_rebinds(&live_after, then_bindings);
        then_ctx.parent_counts = self.sm.name_counts();
        // An `if` WITHOUT results nested in such an arm gets the rule too,
        // against its own parent's counts: whatever its arms leave behind
        // flows straight into the enclosing arm's trim, results of the
        // enclosing `if` included. So does an `if` with an else-arm (issue
        // #280): its arms must leave the same slots, and only the arm with the
        // loop holds the extra copy.
        if (!results.is_empty() || !else_bindings.is_empty() || self.declared_arm.is_some()) && !terminal_assert && !self.in_inlined_helper {
            then_ctx.declared_arm = Some(std::rc::Rc::new((self.sm.name_counts(), results.to_vec())));
        }
        LowerTask::If(Box::new(IfTask {
            binding_name,
            then_bindings,
            else_bindings,
            results,
            terminal_assert,
            protected_refs: Some(protected_refs),
            pre_if_names,
            live_after,
            value_read: last_uses.contains_key(binding_name),
            then_ctx: Some(then_ctx),
            else_ctx: None,
            phase: 0,
        }))
    }

    /// `lower_if` between its arms (N-264): finishes the then-arm and builds
    /// the else-arm's context.
    fn lower_if_mid(
        &mut self,
        then_ctx: &mut LoweringContext,
        pre_if_names: &HashSet<String>,
        protected_refs: HashSet<String>,
        terminal_assert: bool,
        live_after: &HashSet<String>,
        else_bindings: &[ANFBinding],
    ) -> LoweringContext {
        // N-222: the arm's statements are done; what follows is reconcile
        // bookkeeping that belongs to none of them (TS clears the location
        // after every binding).
        then_ctx.current_source_loc = None;
        then_ctx.drain_branch_private_residue(pre_if_names);

        if terminal_assert && then_ctx.sm.depth() > 1 {
            let excess = then_ctx.sm.depth() - 1;
            for _ in 0..excess {
                then_ctx.emit_op(StackOp::Nip);
                then_ctx.sm.remove_at_depth(1);
            }
        }
        // N-072: under a terminal assert the arm's one remaining slot is its
        // VERDICT, which nothing reads by name. It must not keep the name of the
        // parent local it asserted (`const x = a; if (c) { assert(x); } else
        // { assert(b); }`): phase 1 below would then see "the else-arm consumed
        // `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
        // the depth back with OP_0 -- an arm that always fails.
        if terminal_assert && then_ctx.sm.depth() >= 1 {
            then_ctx.sm.pop();
            then_ctx.sm.push("");
        }

        // Lower else-branch
        let mut else_ctx = LoweringContext::new(&[], &self.properties);
        else_ctx.sm = self.sm.clone();
        else_ctx.outer_protected_refs = Some(protected_refs);
        else_ctx.script_level_code_separator = self.script_level_code_separator;
        else_ctx.private_methods = self.private_methods.clone(); // N-051, see then_ctx above
        else_ctx.helper_reads_memo = std::rc::Rc::clone(&self.helper_reads_memo);
        else_ctx.gss_consumable = std::rc::Rc::clone(&self.gss_consumable); // F-0048
        else_ctx.renamed_params = self.renamed_params.clone(); // N-007, see then_ctx above
        else_ctx.array_elements = self.array_elements.clone(); // F-081, see then_ctx above
        else_ctx.array_lengths = self.array_lengths.clone();
        else_ctx.inside_branch = true;
        else_ctx.declared_arm = then_ctx.declared_arm.clone(); // F-0130, see then_ctx
        else_ctx.in_inlined_helper = self.in_inlined_helper;
        else_ctx.slots_read_by_position = self.slots_read_by_position;
        else_ctx.helper_outputs = self.helper_outputs;
        else_ctx.live_at_end = last_rebinds(live_after, else_bindings); // F-0032, see then_ctx
        else_ctx.parent_counts = then_ctx.parent_counts.clone();
        else_ctx
    }

    /// `lower_if` after its arms (N-264): the reconciliation.
    #[allow(clippy::too_many_arguments)]
    fn lower_if_tail(
        &mut self,
        binding_name: &str,
        then_bindings: &[ANFBinding],
        else_bindings: &[ANFBinding],
        results: &[String],
        pre_if_names: &HashSet<String>,
        terminal_assert: bool,
        value_read: bool,
        mut then_ctx: LoweringContext,
        mut else_ctx: LoweringContext,
    ) {
        else_ctx.current_source_loc = None; // N-222, see lower_if_mid
        else_ctx.drain_branch_private_residue(pre_if_names);

        if terminal_assert && else_ctx.sm.depth() > 1 {
            let excess = else_ctx.sm.depth() - 1;
            for _ in 0..excess {
                else_ctx.emit_op(StackOp::Nip);
                else_ctx.sm.remove_at_depth(1);
            }
        }
        // N-072, see then_ctx above
        if terminal_assert && else_ctx.sm.depth() >= 1 {
            else_ctx.sm.pop();
            else_ctx.sm.push("");
        }

        if self.slots_read_by_position && !terminal_assert {
            self.refuse_unequal_span_effects(&then_ctx, &else_ctx);
        }

        // Balance stack between branches so both end at the same depth.
        // When addOutput is inside an if-then with no else, the then-branch
        // consumes stack items and pushes a serialized output, while the
        // else-branch leaves the stack unchanged. Both must end at the same
        // depth for correct execution after OP_ENDIF.
        //
        // Fix: identify items consumed by the then-branch (present in parent
        // but gone after then). Emit targeted ROLL+DROP in the else-branch
        // to remove those same items, then push empty bytes as placeholder.
        // OP_CAT with empty bytes is identity (no-op for output hashing).
        // Identify items consumed asymmetrically between branches.
        // Phase 1: collect consumed names from both directions.
        //
        // NEW-018: counted by MULTIPLICITY, not by name-set membership.
        //
        // A parent stack legitimately holds the same name in more than one slot
        // — a loop rebinding a local leaves one slot per unrolled iteration, all
        // named `acc`, of which only the shallowest is ever read (the model
        // resolves a name to its shallowest slot). When an arm ROLLs that live
        // slot away, the name is STILL in the arm's name SET because the dead
        // residue slot beneath it carries the same name — so the set-difference
        // this phase used to compute saw nothing consumed, emitted no matching
        // drop in the sibling, and left the two arms one slot apart.
        //
        // Phase 3 then "fixed" the depth with an anonymous pad. A pad restores
        // the COUNT but not the POSITION: the arm that lost a slot from the
        // middle of the region gets a placeholder next to its result, while the
        // sibling still holds the real value in the original slot. The two arms
        // leave positionally different stacks, the parent adopts one of them,
        // and every slot the other arm holds below the result is off by one:
        //
        //     let acc = p; let wacc = 0n;
        //     for (…) for (…) { acc = acc + p; wacc = wacc + acc; }
        //     let br0 = 0n; const sib0 = p;
        //     if (p === 0n) { br0 = p; }
        //     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
        //
        // The inner conditional is the CONDITION of the outer one. Its then-arm
        // consumes the live `acc`; the parent holds `acc` twice, so phase 1
        // missed it and the arms came back as `[t · br0 sib0 …]` against
        // `[t br0 sib0 acc …]`. With p = 1 the source ACCEPTS and the AST
        // interpreter accepts; the script engines reject the spend with "The top
        // stack element must be truthy after script evaluation" — an ordinary
        // contract deployed to a permanently unspendable UTXO. It needs no `&&`:
        // a plain nested ternary reaches it, and `a && b && c` is
        // left-associative, so it is also what blocked the short-circuit
        // desugar.
        //
        // Counting occurrences instead makes the sibling drop its matching slot,
        // both arms end at the same depth with the same layout, and no pad is
        // needed at all. Byte-neutral for every parent stack with no duplicated
        // name: for a name held once, "parent has 1, arm has 0" is exactly the
        // old `!post_then_names.contains(name)`, and the drop depths are the
        // same list.
        let pre_if_counts = self.sm.name_counts();
        let then_counts = then_ctx.sm.name_counts();
        let else_counts = else_ctx.sm.name_counts();
        let mut consumed_names: Vec<String> = Vec::new();
        let mut else_consumed_names: Vec<String> = Vec::new();
        // Iterate the parent's slots, not the count map, so the result order is
        // deterministic — `HashMap` iteration order is not.
        let mut seen: HashSet<&str> = HashSet::new();
        for i in 0..self.sm.depth() {
            let name = self.sm.peek_at_depth(i);
            if name.is_empty() || !seen.insert(name) {
                continue;
            }
            let held = *pre_if_counts.get(name).unwrap_or(&0);
            // An arm can also hold MORE copies of a name than the parent: two
            // conditionals in a row that rebind it leave a slot each. The sibling
            // then drops every copy beyond the ones the other arm still has, not one
            // per slot the other arm lost. The same number unless the arm has extras.
            let in_then = *then_counts.get(name).unwrap_or(&0);
            let in_else = *else_counts.get(name).unwrap_or(&0);
            if in_then < held.min(in_else) {
                for _ in in_then..in_else {
                    consumed_names.push(name.to_string());
                }
            } else if in_else < held.min(in_then) {
                for _ in in_else..in_then {
                    else_consumed_names.push(name.to_string());
                }
            }
        }

        // F-0032: matching the arms drops the SHALLOWEST slot of the name in
        // the sibling, its live value. That is only right for a name nothing
        // reads again. Checked rather than assumed. Emits no opcodes.
        for name in consumed_names.iter().chain(else_consumed_names.iter()) {
            if then_ctx.read_after_arm(name) {
                panic!(
                    "Internal codegen error: one arm of the conditional gives up a slot of '{}', which is read after it, so the other arm would lose the live value and keep an earlier copy. binding='{}'.",
                    name, binding_name
                );
            }
        }

        // Phase 2: perform ALL drops before any placeholder pushes.
        // This prevents double-placeholder when bilateral drops balance each other.
        if !consumed_names.is_empty() {
            let depths: Vec<usize> = else_ctx.sm.drop_depths_for(&consumed_names);
            for depth in depths {
                if depth == 0 {
                    else_ctx.emit_op(StackOp::Drop);
                    else_ctx.sm.pop();
                } else if depth == 1 {
                    else_ctx.emit_op(StackOp::Nip);
                    else_ctx.sm.remove_at_depth(1);
                } else {
                    else_ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                    else_ctx.sm.push("");
                    else_ctx.emit_op(StackOp::Roll { depth });
                    else_ctx.sm.pop();
                    let rolled = else_ctx.sm.remove_at_depth(depth);
                    else_ctx.sm.push(&rolled);
                    else_ctx.emit_op(StackOp::Drop);
                    else_ctx.sm.pop();
                }
            }
        }
        if !else_consumed_names.is_empty() {
            let depths: Vec<usize> = then_ctx.sm.drop_depths_for(&else_consumed_names);
            for depth in depths {
                if depth == 0 {
                    then_ctx.emit_op(StackOp::Drop);
                    then_ctx.sm.pop();
                } else if depth == 1 {
                    then_ctx.emit_op(StackOp::Nip);
                    then_ctx.sm.remove_at_depth(1);
                } else {
                    then_ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(depth as i128))));
                    then_ctx.sm.push("");
                    then_ctx.emit_op(StackOp::Roll { depth });
                    then_ctx.sm.pop();
                    let rolled = then_ctx.sm.remove_at_depth(depth);
                    then_ctx.sm.push(&rolled);
                    then_ctx.emit_op(StackOp::Drop);
                    then_ctx.sm.pop();
                }
            }
        }

        // Issue #178: both arms now hold the same inherited slots, but not
        // necessarily in the parent's ORDER. Rebinding a local that is dead
        // after the `if` consumes its slot and pushes the new value on top
        // (`w = w - 1n` turns `[w k]` into `[k w]`); a nested `if` without
        // `else` that rebinds a live local leaves the new value on top of its
        // neighbours. Everything below reads the arms by position and the
        // parent goes on modelling its own order, so a read of a moved slot on
        // that path took its neighbour's value.
        //
        // Roll each arm's inherited slots back into the parent's pre-`if`
        // order: the same contract the #149 `sink_below` repair keeps for
        // declared results, one layer earlier, so the parent's model of every
        // slot it does not adopt stays "the depth it recorded before the
        // branch" on every path. Emits nothing for an arm already in that
        // order. Before the result trim, which removes the slots just beneath
        // the results and so needs every inherited slot below them.
        let inherited_order = then_ctx.parent_order(&self.sm);
        let else_inherited_order = else_ctx.parent_order(&self.sm);
        if inherited_order != else_inherited_order {
            panic!(
                "internal codegen error: the conditional's arms inherit different parent slots ({:?} after the then-arm, {:?} after the else-arm); binding={:?}",
                inherited_order, else_inherited_order, binding_name
            );
        }
        then_ctx.align_inherited_layout(&self.sm, &inherited_order);
        else_ctx.align_inherited_layout(&self.sm, &inherited_order);

        // Trim each arm down to exactly its declared result slots.
        //
        // ANF lowering ends both arms with an identical N-binding block that
        // rebinds every declared result from a `__merge$<i>` temp (see
        // `append_branch_results`). That block leaves the N live values on top
        // in the same canonical order in both arms — but BENEATH them each arm
        // still holds whatever its own body produced, and those differ per arm.
        // Everything beneath the N results is dead: the block copied each
        // result before rebinding it, and a branch-local binding is not visible
        // after the `if`.
        //
        // Runs AFTER the phase-2 consumption drops, so both arms have given up
        // the same parent slots and share one base depth.
        //
        // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is.
        // Phase 1 now makes both arms give up the same slot of a name the parent
        // holds twice, so the base depth has to count that slot as given up too
        // — otherwise `target_depth` is one too high, the trim below does
        // nothing, and the layout assertion fires on a well-formed program.
        let n_declared = results.len();
        if n_declared >= 1 {
            let still_held_counts = then_ctx.sm.name_counts();
            let consumed_from_parent: usize = pre_if_counts
                .iter()
                .map(|(name, held)| held.saturating_sub(*still_held_counts.get(name).unwrap_or(&0)))
                .sum();
            let target_depth = self.sm.depth() - consumed_from_parent + n_declared;
            for arm_ctx in [&mut then_ctx, &mut else_ctx] {
                while arm_ctx.sm.depth() > target_depth {
                    // X-0032: the trim assumes every slot beneath the results
                    // is dead. A local the arm reassigns only inside a NESTED
                    // conditional is not among `results`, its new value sits
                    // here and an earlier copy stays deeper; dropping it leaves
                    // every later read on the earlier copy. Refuse (emits no
                    // opcodes). The arm's `outer_protected_refs` is this `if`'s
                    // protected set. Same rule as the TS reference.
                    let doomed = arm_ctx.sm.peek_at_depth(n_declared).to_string();
                    if !doomed.is_empty()
                        && arm_ctx.read_after_arm(&doomed)
                        && !results.iter().any(|r| *r == doomed)
                        && arm_ctx.sm.count(&doomed) > 1
                    {
                        panic!(
                            "conditional reassigns local '{0}' only inside a nested conditional of one arm, so '{0}' is not among the values the conditional merges and its new value would be discarded in favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: also assign '{0}' directly in that arm, after the nested conditional.",
                            doomed
                        );
                    }
                    arm_ctx.drop_slot_at_depth(n_declared);
                }
            }

            // The declared contract, checked rather than assumed: after the
            // trim, each arm's top N slots must BE the declared results, in the
            // declared order (`results[0]` deepest). `append_branch_results` is
            // what makes this true; if it ever stops being true the arms
            // disagree on layout, which is precisely the failure that produced
            // the 2026-08 miscompile family. Emits no opcodes.
            for (label, arm_ctx) in [("then", &then_ctx), ("else", &else_ctx)] {
                if arm_ctx.sm.depth() != target_depth {
                    panic!(
                        "internal codegen error: branch result layout mismatch — the {}-arm of the conditional ends at depth {}, but its {} declared result(s) require depth {}; binding={:?}",
                        label, arm_ctx.sm.depth(), n_declared, target_depth, binding_name
                    );
                }
                for i in 0..n_declared {
                    let want = &results[n_declared - 1 - i];
                    let got = arm_ctx.sm.peek_at_depth(i);
                    if got != want.as_str() {
                        panic!(
                            "internal codegen error: branch result layout mismatch — the {}-arm of the conditional holds {:?} where the node declares {:?} (slot {} of [{}]); every later operand would resolve to the wrong slot; binding={:?}",
                            label, got, want, n_declared - 1 - i, results.join(", "), binding_name
                        );
                    }
                }
            }
        }

        // Besides its value, an arm can leave unread locals of a private method
        // called there: the last one is on top when the method returns nothing,
        // and one named like a leftover of an earlier call is not drained. When
        // the arms leave different ones, phase 3 or the depth check after
        // OP_ENDIF refuses, so drop them. The value is the slot named like the
        // arm's last binding. When only one arm has one, the conditional has no
        // value: drop that slot too. A slot of a property is state, which no use
        // list names: leave it to the checks.
        if n_declared == 0 && !terminal_assert && !self.slots_read_by_position {
            if let (Some(then_last), Some(else_last)) = (then_bindings.last(), else_bindings.last()) {
                let arm_counts = then_ctx.sm.name_counts();
                let given_up: usize = pre_if_counts
                    .iter()
                    .map(|(name, held)| held.saturating_sub(*arm_counts.get(name).unwrap_or(&0)))
                    .sum();
                let base = self.sm.depth() - given_up;
                let extras = |c: &LoweringContext| -> Vec<String> {
                    (0..c.sm.depth().saturating_sub(base)).map(|d| c.sm.peek_at_depth(d).to_string()).collect()
                };
                let (a, b) = (extras(&then_ctx), extras(&else_ctx));
                let differ = a.len() != b.len() || (a.len() >= 2 && (a.iter().any(|n| n.is_empty()) || a != b));
                let keep = usize::from(a.first() == Some(&then_last.name) && b.first() == Some(&else_last.name));
                if differ
                    && (keep == 1 || !value_read)
                    && !a[keep..].iter().chain(&b[keep..]).any(|n| {
                        !n.is_empty()
                            && (then_ctx.read_after_arm(n) || self.properties.iter().any(|p| p.name == *n))
                    })
                {
                    for arm_ctx in [&mut then_ctx, &mut else_ctx] {
                        while arm_ctx.sm.depth() > base + keep {
                            arm_ctx.drop_slot_at_depth(keep);
                        }
                    }
                }
            }
        }

        // Phase 3: depth-balance reconciliation after ALL drops.
        //
        // Compensate the FULL depth difference between the branches — NOT just a
        // single item. A conditional write of N state fields leaves N result
        // values on the then-branch, so the (empty) else-branch must preserve N
        // old values. Issue #99 Bug 1: the previous single-shot check only
        // balanced a 1-item difference, leaving N>=2 conditional writes
        // imbalanced by (N-1) and the update branch unspendable.
        while then_ctx.sm.depth() > else_ctx.sm.depth() {
            let result_depth = then_ctx.sm.depth() - else_ctx.sm.depth() - 1;
            let then_name = then_ctx.sm.peek_at_depth(result_depth).to_string();
            if else_bindings.is_empty() && !then_name.is_empty() && else_ctx.sm.has(&then_name) {
                let var_depth = else_ctx.sm.find_depth(&then_name).unwrap();
                if var_depth == 0 {
                    else_ctx.emit_op(StackOp::Dup);
                } else {
                    else_ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(var_depth as i128))));
                    else_ctx.sm.push("");
                    else_ctx.emit_op(StackOp::Pick { depth: var_depth });
                    else_ctx.sm.pop();
                }
                else_ctx.sm.push(&then_name);
            } else {
                // N-262: padding an EMPTY else arm is the legitimate #99
                // fallback; padding a NON-EMPTY one writes a placeholder the
                // post-ENDIF code reads as a value. Same sentence as Go's R-161
                // guard.
                if !else_bindings.is_empty() {
                    panic!(
                        "internal codegen error: conditional needs {} placeholder push(es) to balance a NON-EMPTY else arm (then depth {} != else depth {}); an empty push there becomes a value the post-ENDIF code reads (see GitHub issue #99 and the OP_0-in-the-taken-arm shape); binding={:?}",
                        then_ctx.sm.depth() - else_ctx.sm.depth(),
                        then_ctx.sm.depth(),
                        else_ctx.sm.depth(),
                        binding_name
                    );
                }
                else_ctx.emit_op(StackOp::Push(PushValue::Bytes(Vec::new())));
                else_ctx.sm.push("");
            }
        }
        while else_ctx.sm.depth() > then_ctx.sm.depth() {
            if !then_bindings.is_empty() {
                panic!(
                    "internal codegen error: conditional needs {} placeholder push(es) to balance a NON-EMPTY then arm (else depth {} != then depth {}); binding={:?}",
                    else_ctx.sm.depth() - then_ctx.sm.depth(),
                    else_ctx.sm.depth(),
                    then_ctx.sm.depth(),
                    binding_name
                );
            }
            then_ctx.emit_op(StackOp::Push(PushValue::Bytes(Vec::new())));
            then_ctx.sm.push("");
        }

        // Layer B — branch-balance invariant (#99 Bug 1 guard). After
        // reconciliation the two arms of an OP_IF/OP_ELSE MUST leave the stack
        // at identical depth; otherwise the post-ENDIF code (generated against a
        // single assumed depth) is only correct for the branch the spender does
        // not take, producing a silently-unspendable script. The VM does not
        // enforce branch balance, so this is the compiler's responsibility.
        if then_ctx.sm.depth() != else_ctx.sm.depth() {
            panic!(
                "internal codegen error: conditional emitted stack-imbalanced branches (then depth {} != else depth {}); would produce an unspendable script (see GitHub issue #99); binding={:?}",
                then_ctx.sm.depth(),
                else_ctx.sm.depth(),
                binding_name
            );
        }

        // Layer D: equal depth is not enough, the arms must agree slot by slot
        // on every name the parent can read after OP_ENDIF. A slot only one arm
        // names is skipped: a phase-3 placeholder, or the `if`'s own value,
        // which each arm binds under its own temporary. Two different parent
        // names at the same depth mean one path reads its neighbour's value
        // (#178). Emits no opcodes.
        for d in 0..then_ctx.sm.depth() {
            let tn = then_ctx.sm.peek_at_depth(d);
            let en = else_ctx.sm.peek_at_depth(d);
            if !tn.is_empty() && !en.is_empty() && tn != en && pre_if_names.contains(tn) && pre_if_names.contains(en) {
                panic!(
                    "internal codegen error: conditional arms leave different stack layouts (depth {} holds {:?} after the then-arm and {:?} after the else-arm), so every later read of either slot would take the wrong value on one path (see GitHub issue #178); binding={:?}",
                    d, tn, en, binding_name
                );
            }
        }

        // NEW-018 needs the arms' post-branch name MULTISET. Snapshotted here
        // because the arms' op lists are consumed immediately after this point.
        let post_branch_counts = then_ctx.sm.name_counts();

        // F-0032: each arm's top name, when it is read after this `if`. Taken
        // here because the arm contexts are partly moved into the op below.
        let arm_tops_read_later = [&then_ctx, &else_ctx].map(|arm| {
            (arm.sm.depth() > 0 && arm.read_after_arm(arm.sm.peek_at_depth(0)))
                .then(|| arm.sm.peek_at_depth(0).to_string())
        });

        let arm_leaves_span_output =
            then_ctx.leaves_span_output() || else_ctx.leaves_span_output();
        let then_ops = then_ctx.ops;
        let else_ops = else_ctx.ops;

        // N-222: the arms keep their own per-op locations, so each body op is
        // attributed to its own statement rather than to the enclosing `if`.
        self.emit_op(StackOp::If {
            then_ops,
            else_ops: if else_ops.is_empty() {
                Vec::new()
            } else {
                else_ops
            },
            then_locs: then_ctx.source_locs,
            else_locs: else_ctx.source_locs,
        });

        // Physical slots this function drops AFTER OP_ENDIF, while reconciling
        // the parent stackMap against the arms' results. Counted because the
        // invariant at the end of `lower_if` cannot compare the two depths
        // directly: the post-ENDIF reconcile legitimately ROLL/DROPs stale slots
        // out from under the results, so those drops have to be added back
        // before comparing.
        let mut post_endif_drops = 0usize;

        // Reconcile parent stackMap: remove items consumed by the branches.
        //
        // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When
        // the arms consume the live slot of a name the parent holds twice, the
        // parent must give up one slot too — the set test kept both, so the
        // parent modelled one more slot than the arms physically left and the
        // adopt below saw `arm_depth == parent_depth` and pushed nothing at all.
        for (name, held) in &pre_if_counts {
            let mut excess = held.saturating_sub(*post_branch_counts.get(name).unwrap_or(&0));
            while excess > 0 && self.sm.has(name) {
                if let Some(depth) = self.sm.find_depth(name) {
                    self.sm.remove_at_depth(depth);
                }
                excess -= 1;
            }
        }

        // #178: what the parent still models is exactly the slots both arms
        // inherited, and the arms were rolled into the parent's order above.
        // Checked rather than assumed. Emits no opcodes.
        {
            let modelled: Vec<String> =
                self.sm.slots.iter().filter(|n| !n.is_empty()).cloned().collect();
            if modelled != inherited_order {
                panic!(
                    "internal codegen error: after OP_ENDIF the parent models {:?} but both arms leave their inherited slots as {:?}; binding={:?}",
                    modelled, inherited_order, binding_name
                );
            }
        }

        // C27: the N>=2 result reconcile below also applies when the else-branch
        // is PRESENT and BOTH arms wrote the same N mutable fields (e.g. each
        // branch runs `this.a = ...; this.b = ...`). This is the else-present twin
        // of the empty-else fix (#99 Bug 1). Without it, lower_if falls through to
        // `push(binding_name)` further down — registering ONE stackMap name for N
        // physical results — so the state serialization emits against the wrong
        // slot (OP_NUM2BIN on a byte string) and the continuation is unspendable (a
        // funds-safety bug). Only fire when both arms leave the identical top-N
        // property names in the identical order, so a single post-ENDIF reconcile
        // is valid regardless of which branch the spender takes. The single-field
        // same-property case (N==1, "turn flip") is unaffected — it still takes the
        // dedicated path below. Empty slot names ("") are treated as "not a match".
        let n_results = then_ctx.sm.depth() as isize - self.sm.depth() as isize;
        let else_matches_then_n_result_layout = !else_bindings.is_empty()
            && n_results >= 2
            && (else_ctx.sm.depth() as isize - self.sm.depth() as isize) == n_results
            && (0..n_results as usize).all(|i| {
                let tn = then_ctx.sm.peek_at_depth(i);
                !tn.is_empty()
                    && tn == else_ctx.sm.peek_at_depth(i)
            });

        // X-0032, zero-result route: the fallback below registers the arms'
        // top slot under the `if`'s own name. When that slot is a local an arm
        // reassigned only inside a nested conditional, the parent keeps the
        // earlier copy under the local's name and every later read takes it.
        // Refuse (emits no opcodes). Computed here (pure reads) and raised only
        // on the fallback paths. Same rule as the TS reference.
        let stale_fallback_adopt: Option<String> = arm_tops_read_later
            .into_iter()
            .flatten()
            .find(|top| !top.is_empty() && top != binding_name && self.sm.has(top));
        fn refuse_stale_fallback_adopt(name: &Option<String>) {
            if let Some(n) = name {
                panic!(
                    "conditional reassigns local '{0}' only inside a nested conditional of one arm, so '{0}' is not among the values the conditional merges and its new value would be discarded in favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: also assign '{0}' directly in that arm, after the nested conditional.",
                    n
                );
            }
        }

        // The if expression may produce a result value on top.
        if n_declared >= 1 {
            // DECLARED RESULTS. Both arms were normalised by
            // `append_branch_results` and the layout check above proved they
            // hold exactly `results`, so the parent adopts them BY THE DECLARED
            // ORDER — no counting of trailing `__merge$` bindings, no
            // comparison of arm depths, no inference of which names are still
            // live. `results[0]` is the deepest slot, matching the order pass 2
            // of the normalisation rebound them in.
            //
            // Then each parent slot the block shadows (the pre-`if` binding of
            // a merged local, the stale value of a written property) is
            // physically rolled out from under the results, exactly as the
            // pre-existing N>=2 reconcile did — which is why the four
            // `__merge$` goldens keep their bytes.
            for name in results {
                self.sm.push(name);
            }
            // How far below the result block the deepest stale slot sat.
            // Adopting a result puts it ON TOP, but its pre-`if` binding lived
            // at depth `d`, i.e. BENEATH the `d - n_declared` slots in between.
            // Removing the stale copy does not reorder those in-between slots,
            // so after the loop the adopted result has crossed them: the layout
            // is rotated even though the NAME SET and the DEPTH are both
            // unchanged. That is invisible to the reconcile's name-set check and
            // to the depth check below, and it is the whole of issue #149 — see
            // `sink_below` below.
            let mut sink_below = 0usize;
            for i in (0..n_declared).rev() {
                let name = &results[i];
                let mut d = n_declared;
                while d < self.sm.depth() {
                    if self.sm.peek_at_depth(d) == name.as_str() {
                        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
                        self.sm.push("");
                        self.emit_op(StackOp::Roll { depth: d });
                        self.sm.pop();
                        let rolled = self.sm.remove_at_depth(d);
                        self.sm.push(&rolled);
                        self.emit_op(StackOp::Drop);
                        self.sm.pop();
                        post_endif_drops += 1;
                        let crossed = d - n_declared;
                        if crossed < sink_below {
                            sink_below -= 1;
                        } else {
                            sink_below = crossed;
                        }
                        break;
                    }
                    d += 1;
                }
            }

            // Restore the inherited layout: sink the whole result block back
            // under the `sink_below` slots it just crossed, so BOTH paths of the
            // enclosing `if` leave the same slot order and every post-OP_ENDIF
            // read resolves against the layout it was generated for. Rolling the
            // deepest item of the (n_declared + sink_below) window to the top,
            // `sink_below` times, lifts those slots back above the results while
            // preserving their own relative order.
            // Applied unconditionally, NOT gated on this `if`'s own else. The
            // asymmetry that makes #149 unspendable belongs to the ENCLOSING
            // `if` (whose fall-through path keeps the pre-`if` layout), and
            // `lower_if` has no view of its parent here. Gating on
            // `else_bindings.is_empty()` was measured and is WRONG: the #149
            // inner `if` has a real else, so the gate disables the repair
            // exactly where it is needed. Restoring the pre-`if` order
            // unconditionally keeps the parent's own model — names at the depths
            // it recorded before the branch — true on every path.
            if sink_below > 0 {
                let window_size = n_declared + sink_below;
                // F-0031: the lift is only sound for slots the results do not shadow.
                // `x = x + 1n` copies `x` when the name is read again later, so the
                // previous value stays behind as a dead slot still NAMED `x`. Lifted
                // above the adopted result `x` it would win every later read. Leave the
                // results on top then: the stack map already describes that layout, and
                // an enclosing arm rolls its inherited slots back into its parent's
                // order itself (#178).
                let result_shadowed = (n_declared..window_size).any(|d| {
                    let dead = self.sm.peek_at_depth(d);
                    !dead.is_empty() && results.iter().any(|r| r.as_str() == dead)
                });
                let lifts = if result_shadowed { 0 } else { sink_below };
                for _ in 0..lifts {
                    self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(
                        (window_size - 1) as i128,
                    ))));
                    self.sm.push("");
                    self.emit_op(StackOp::Roll { depth: window_size - 1 });
                    self.sm.pop();
                    let lifted = self.sm.remove_at_depth(window_size - 1);
                    self.sm.push(&lifted);
                }
            }
        } else if then_ctx.sm.depth() > self.sm.depth()
            && n_results >= 2
            && (else_bindings.is_empty() || else_matches_then_n_result_layout)
        {
            // #99 Bug 1: a conditional write of N>=2 state fields leaves N result
            // values on top (new values if taken, preserved old values if
            // skipped). Record the N results in their on-stack order, then
            // physically remove the N stale old property values beneath them.
            let result_count = then_ctx.sm.depth() - self.sm.depth();
            for i in (0..result_count).rev() {
                let mut name = then_ctx.sm.peek_at_depth(i).to_string();
                if name.is_empty() {
                    name = binding_name.to_string();
                }
                self.sm.push(&name);
            }
            let result_names: Vec<String> = (0..result_count)
                .map(|i| self.sm.peek_at_depth(i).to_string())
                .collect();
            for name in &result_names {
                if name.is_empty() {
                    continue;
                }
                let mut d = result_count;
                while d < self.sm.depth() {
                    if self.sm.peek_at_depth(d) == name.as_str() {
                        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
                        self.sm.push("");
                        self.emit_op(StackOp::Roll { depth: d });
                        self.sm.pop();
                        let rolled = self.sm.remove_at_depth(d);
                        self.sm.push(&rolled);
                        self.emit_op(StackOp::Drop);
                        self.sm.pop();
                        post_endif_drops += 1;
                        break;
                    }
                    d += 1;
                }
            }
        } else if then_ctx.sm.depth() > self.sm.depth() {
            let then_top = then_ctx.sm.peek_at_depth(0).to_string();
            let else_top = if else_ctx.sm.depth() > 0 {
                else_ctx.sm.peek_at_depth(0).to_string()
            } else {
                String::new()
            };
            let is_property = self.properties.iter().any(|p| p.name == then_top);
            if is_property && !then_top.is_empty() && then_top == else_top
                && then_top != binding_name && self.sm.has(&then_top)
            {
                // Both branches did update_prop for the same property
                self.sm.push(&then_top);
                for d in 1..self.sm.depth() {
                    if self.sm.peek_at_depth(d) == then_top {
                        if d == 1 {
                            self.emit_op(StackOp::Nip);
                            self.sm.remove_at_depth(1);
                        } else {
                            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
                            self.sm.push("");
                            self.emit_op(StackOp::Roll { depth: d });
                            self.sm.pop();
                            let rolled = self.sm.remove_at_depth(d);
                            self.sm.push(&rolled);
                            self.emit_op(StackOp::Drop);
                            self.sm.pop();
                        }
                        post_endif_drops += 1;
                        break;
                    }
                }
            } else if !then_top.is_empty() && !is_property && else_bindings.is_empty()
                && then_top != binding_name && self.sm.has(&then_top)
            {
                // If-without-else: then-branch reassigned a local variable that
                // was PICKed (outer-protected), leaving a stale copy on the stack.
                // Push the local name and remove the stale entry.
                self.sm.push(&then_top);
                for d in 1..self.sm.depth() {
                    if self.sm.peek_at_depth(d) == then_top {
                        if d == 1 {
                            self.emit_op(StackOp::Nip);
                            self.sm.remove_at_depth(1);
                        } else {
                            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
                            self.sm.push("");
                            self.emit_op(StackOp::Roll { depth: d });
                            self.sm.pop();
                            let rolled = self.sm.remove_at_depth(d);
                            self.sm.push(&rolled);
                            self.emit_op(StackOp::Drop);
                            self.sm.pop();
                        }
                        post_endif_drops += 1;
                        break;
                    }
                }
            } else {
                refuse_stale_fallback_adopt(&stale_fallback_adopt);
                self.sm.push(binding_name);
            }
        } else if else_ctx.sm.depth() > self.sm.depth() {
            refuse_stale_fallback_adopt(&stale_fallback_adopt);
            self.sm.push(binding_name);
        } else {
            // Void if — don't push phantom
        }

        // Layer C — branch result-depth invariant.
        //
        // The stackMap is the compiler's ONLY model of the stack, so a stackMap
        // that names FEWER slots than the arms physically left is not detectable
        // anywhere downstream: every later operand silently resolves N slots
        // off. That single failure mode produced the whole 2026-08 branch/loop
        // miscompile family — wrong-but-accepted state continuations at best,
        // and scripts the interpreter rejects outright (locked funds) at worst.
        //
        // What must hold when `lower_if` returns: the parent stackMap describes
        // exactly the physical stack. Both arms ended at `arm_depth` (the
        // branch-balance guard above proves they agree), OP_ENDIF changes
        // nothing, and the only physical effect after it is the
        // `post_endif_drops` stale-slot drops the reconcile emitted. So:
        //
        //     self.sm.depth() + post_endif_drops == arm_depth
        //
        // The naive `self.sm.depth() == arm_depth` is WRONG — the reconcile
        // legitimately ROLL/DROPs stale slots out from under the results, which
        // is exactly what `post_endif_drops` counts.
        //
        // A failure here is always a codegen bug, never a user error. Emits no
        // opcodes: byte-neutral by construction. Same genre as the
        // branch-balance guard (#99), added for the same reason.
        let arm_depth = then_ctx.sm.depth();
        if self.sm.depth() + post_endif_drops != arm_depth {
            panic!(
                "internal codegen error: branch result depth mismatch — the parent stack model does not describe the physical stack after OP_ENDIF (stackMap depth {} + {} post-ENDIF drop(s) != arm depth {}); the arms leave {} more physical slot(s) than the compiler recorded, so every later operand would resolve to the wrong slot and the script would be wrong or unspendable; binding={:?}",
                self.sm.depth(),
                post_endif_drops,
                arm_depth,
                arm_depth as isize - self.sm.depth() as isize - post_endif_drops as isize,
                binding_name
            );
        }

        if arm_leaves_span_output && self.sm.depth() > 0 && self.sm.peek_at_depth(0) == binding_name {
            self.span_outputs.insert(binding_name.to_string());
        }

        self.track_depth();

        if then_ctx.max_depth > self.max_depth {
            self.max_depth = then_ctx.max_depth;
        }
        if else_ctx.max_depth > self.max_depth {
            self.max_depth = else_ctx.max_depth;
        }
    }

    /// `lower_loop` as a resumable task (N-264): the loop is unrolled exactly
    /// as before, but a body binding that lowers a nested body (if / inlined
    /// call / inner loop) runs as a child task. The setup below runs when the
    /// task is built, immediately before its first step.
    #[allow(clippy::too_many_arguments)]
    fn lower_loop_task<'a>(
        &mut self,
        _binding_name: &str,
        count: usize,
        body: &'a [ANFBinding],
        iter_var: &'a str,
        start: &serde_json::Value,
        step: i64,
        rest: &[ANFBinding],
        loop_binding_index: Option<usize>,
        enclosing_last_uses: Option<&HashMap<String, usize>>,
    ) -> LowerTask<'a> {
        // Iteration `i` binds `iterVar = start + i*step` (issue #121).
        // Zero-start counting-up loops (start=0, step=1) reduce to `BigInt(i)`,
        // preserving the historical byte-for-byte lowering.
        let start_bigint = match crate::ir::parse_const_value(start) {
            Some(ConstValue::Int(n)) => n,
            _ => BigInt::from(0),
        };
        let step_bigint = BigInt::from(step);
        // Names (re)defined anywhere inside the loop body, nested branches
        // included. A name the body itself binds is NOT an outer ref —
        // reassigned locals (e.g. `off = off + ...` inside an if) flow through
        // lower_if's branch-reassignment reconciliation, not through protection
        // here.
        let deep_body_binding_names = collect_deep_binding_names(body);
        let body_binding_names: HashSet<String> = body.iter().map(|b| b.name.clone()).collect();

        // Collect ALL outer-scope refs used anywhere in the body — including
        // refs that only occur inside nested if-branches (collect_refs recurses).
        // The previous top-level-only scan missed nested references: a const
        // defined before the loop and referenced only inside an if-branch was
        // consumed by the first iteration, making iteration 2 fail with
        // "value 'X' not found on stack".
        let mut outer_refs = HashSet::new();
        for b in body {
            for r in collect_refs(&b.value) {
                if r.as_str() != iter_var && !deep_body_binding_names.contains(&r) {
                    outer_refs.insert(r);
                }
            }
        }
        // An inlined helper's caller-scope reads are outer refs of the body
        // too (see extend_last_uses_for_helpers): the next iteration reads them.
        let mut helper_uses = HashMap::new();
        self.extend_last_uses_for_helpers(body, &mut helper_uses);
        for r in helper_uses.into_keys() {
            if r.as_str() != iter_var && !deep_body_binding_names.contains(&r) {
                outer_refs.insert(r);
            }
        }

        // A local the body REBINDS and then READS AGAIN in the same iteration
        // is carried across iterations through the rebound slot, so it must
        // survive the body exactly like an outer ref. `deep_body_binding_names`
        // above excludes it precisely because the body binds it — which is what
        // made the updated value consumable. See `collect_loop_carried_rebinds`.
        for r in collect_loop_carried_rebinds(body) {
            if r.as_str() != iter_var {
                outer_refs.insert(r);
            }
        }

        // F-0032: the body's rebound locals whose value is still read once a
        // lap ends, by the next lap (`live_mid`) or after the last one
        // (`live_final`). What the enclosing scope reads is asked precisely: a
        // read that comes after a rebinding there does not see this loop's value.
        let flow = name_flow(body);
        let after = name_flow(rest);
        let enclosing_len = loop_binding_index.map_or(0, |i| i + 1) + rest.len();
        let mut live_mid: HashSet<String> = HashSet::new();
        let mut live_final: HashSet<String> = HashSet::new();
        for n in &deep_body_binding_names {
            if n == iter_var {
                continue;
            }
            let read_after_loop = after.read_first.contains(n)
                || (!after.always_bound.contains(n)
                    && (self.live_at_end.contains_key(n)
                        || enclosing_last_uses
                            .and_then(|elu| elu.get(n))
                            .is_some_and(|&last| last >= enclosing_len)));
            if read_after_loop {
                live_final.insert(n.clone());
            }
            if read_after_loop || flow.read_first.contains(n) {
                live_mid.insert(n.clone());
            }
        }
        let reaching = last_reads_reaching_end(body);
        // A name `collect_loop_carried_rebinds` already protects keeps the slot
        // each rebinding shadows, as it always did. For the others the
        // superseded slot is dropped at the rebinding, so that a later `if`
        // cannot pick a stale copy. An arm goes on holding the name as often as
        // its parent does: the reconcile in `lower_if` counts same-named slots.
        let mut drop_superseded: HashMap<String, usize> = HashMap::new();
        for n in &reaching {
            if !outer_refs.contains(n)
                && (live_final.contains(n) || (count > 1 && live_mid.contains(n)))
            {
                let held = self.parent_counts.get(n).copied().unwrap_or(0).max(1);
                drop_superseded.insert(n.clone(), held);
            }
        }

        // F-081: an outer array_literal binding is metadata only — its
        // ELEMENTS are the stack slots. Protecting the array name protects
        // nothing, so the first iteration consumed the elements and the second
        // failed with "value 't0' not found on stack". Protect the elements
        // themselves.
        let outer_arrays = self.array_elements.clone();
        let array_refs: Vec<String> = outer_refs.iter().cloned().collect();
        for r in array_refs {
            if let Some(elems) = outer_arrays.get(&r) {
                for e in elems {
                    outer_refs.insert(e.clone());
                }
            }
        }

        // Temporarily extend localBindings with body binding names so
        // @ref: to body-internal values can consume on last use.
        let prev_local_bindings = self.local_bindings.clone();
        self.local_bindings = self.local_bindings.union(&body_binding_names).cloned().collect();
        LowerTask::Loop(Box::new(LoopTask {
            count,
            body,
            iter_var,
            start_bigint,
            step_bigint,
            loop_binding_index,
            enclosing_last_uses: enclosing_last_uses.cloned(),
            outer_refs,
            outer_arrays,
            prev_local_bindings: Some(prev_local_bindings),
            i: 0,
            j: None,
            last_uses: HashMap::new(),
            loop_loc: None,
            awaiting_child: false,
            shadowed: 0,
            reaching,
            end_of_mid_lap: last_rebinds(&live_mid, body),
            end_of_final_lap: last_rebinds(&live_final, body),
            live_mid,
            live_final,
            drop_superseded,
            prev_live_at_end: HashMap::new(),
        }))
    }

    fn lower_assert(
        &mut self,
        value_ref: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
        terminal: bool,
    ) {
        let is_last = self.is_last_use(value_ref, binding_index, last_uses);
        self.bring_to_top(value_ref, is_last);
        if terminal {
            // Terminal assert: leave value on stack for Bitcoin Script's
            // final truthiness check (no OP_VERIFY).
        } else {
            self.sm.pop();
            self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
        }
        self.track_depth();
    }

    fn lower_update_prop(
        &mut self,
        prop_name: &str,
        value_ref: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        let is_last = self.is_last_use(value_ref, binding_index, last_uses);
        self.bring_to_top(value_ref, is_last);
        self.sm.pop();
        self.sm.push(prop_name);

        // When NOT inside an if-branch, remove the old property entry from
        // the stack. After liftBranchUpdateProps transforms conditional
        // property updates into flat if-expressions + top-level update_prop,
        // the old value is dead and must be removed to keep stack depth correct.
        // Inside branches, the old value is kept for lower_if's same-property
        // detection to handle correctly.
        if !self.inside_branch {
            for d in 1..self.sm.depth() {
                if self.sm.peek_at_depth(d) == prop_name {
                    if d == 1 {
                        self.emit_op(StackOp::Nip);
                        self.sm.remove_at_depth(1);
                    } else {
                        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(d as i128))));
                        self.sm.push("");
                        self.emit_op(StackOp::Roll { depth: d });
                        self.sm.pop();
                        let rolled = self.sm.remove_at_depth(d);
                        self.sm.push(&rolled);
                        self.emit_op(StackOp::Drop);
                        self.sm.pop();
                    }
                    break;
                }
            }
        }

        self.track_depth();
    }

    fn lower_get_state_script(&mut self, binding_name: &str, value: &ANFValue) {
        let state_props: Vec<ANFProperty> = self
            .properties
            .iter()
            .filter(|p| !p.readonly)
            .cloned()
            .collect();

        if state_props.is_empty() {
            self.emit_op(StackOp::Push(PushValue::Bytes(Vec::new())));
            self.sm.push(binding_name);
            return;
        }

        // F-0048: a slot is consumed only when nothing after this call reads
        // the property. That always holds for the auto-injected continuation
        // (the last reader), so its bytes are unchanged; a user call followed
        // by a read copies, or every later read fell back to the deploy-time
        // placeholder and the continuation to a literal 0.
        let consumable = self.gss_consumable.get(&(value as *const ANFValue)).cloned();
        let mut first = true;
        for prop in &state_props {
            if self.sm.has(&prop.name) {
                let consume = consumable.as_ref().map_or(false, |c| c.contains(&prop.name));
                self.bring_to_top(&prop.name, consume);
            } else if let Some(ref val) = prop.initial_value {
                self.push_json_value(val, &prop.name);
                self.sm.push("");
            } else {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
                self.sm.push("");
            }

            // N-045: a fixed-width byte value must have its declared width.
            self.emit_fixed_width_check(&prop.prop_type);

            // Convert numeric/boolean values to fixed-width bytes via OP_NUM2BIN.
            // The width MUST come from `numeric_state_type_width` — the same
            // table the reader splits on — or this continuation cannot be
            // re-read.
            let numeric_width = numeric_state_type_width(&prop.prop_type);
            if numeric_width > 0 {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(numeric_width))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_NUM2BIN".to_string()));
                self.sm.pop(); // pop the width
            } else if is_variable_length_state_type(&prop.prop_type) {
                // Prepend push-data length prefix (matching SDK format).
                // MUST classify exactly what `lower_deserialize_state` decodes,
                // or the continuation this method builds cannot be read by the
                // next spend: the reader would take the value's own first byte
                // (a DER 0x30, say) as a push length.
                self.emit_push_data_encode();
            }
            // Fixed-width byte types (PubKey, Sha256, Addr, ...) need no conversion

            if !first {
                self.sm.pop();
                self.sm.pop();
                self.emit_op(StackOp::Opcode("OP_CAT".to_string()));
                self.sm.push("");
            }
            first = false;
        }

        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Builds the full BIP-143 output serialization for a single-output stateful
    /// continuation and hashes it with SHA256d. Uses _codePart implicit parameter
    /// for the code portion and extracts the amount from the preimage.
    fn lower_compute_state_output_hash(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &std::collections::HashMap<String, usize>,
    ) {
        let preimage_ref = &args[0];
        let state_bytes_ref = &args[1];

        // Bring stateBytes to stack first.
        let sb_consume =
            self.operand_consume(state_bytes_ref, &[preimage_ref, state_bytes_ref], binding_index, last_uses);
        self.bring_to_top(state_bytes_ref, sb_consume);

        // Extract amount from preimage for the continuation output.
        let pre_consume =
            self.operand_consume(preimage_ref, &[preimage_ref, state_bytes_ref], binding_index, last_uses);
        self.bring_to_top(preimage_ref, pre_consume);

        // Extract amount: last 52 bytes, take 8 bytes at offset 0.
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(52)))); // 8 (amount) + 44 (tail)
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SUB".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into())); // [prefix, amountAndTail]
        self.sm.pop();
        self.sm.pop();
        self.sm.push(""); // prefix
        self.sm.push(""); // amountAndTail
        self.emit_op(StackOp::Nip); // drop prefix
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into())); // [amount(8), tail(44)]
        self.sm.pop();
        self.sm.pop();
        self.sm.push(""); // amount
        self.sm.push(""); // tail
        self.emit_op(StackOp::Drop); // drop tail
        self.sm.pop();
        // --- Stack: [..., stateBytes, amount(8LE)] ---

        // Save amount to altstack
        self.emit_op(StackOp::Opcode("OP_TOALTSTACK".into()));
        self.sm.pop();

        // Bring _codePart to top (PICK — never consume, reused across outputs)
        self.bring_to_top("_codePart", false);
        // --- Stack: [..., stateBytes, codePart] ---

        // Append OP_RETURN + stateBytes. F-0052: the separator only when
        // there is a state section (as lower_add_output, R-010).
        if self.has_state_section() {
            self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x6a])));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_CAT".into()));
            self.sm.pop();
            self.sm.pop();
            self.sm.push("");
        }
        // --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        // Compute varint prefix for script length
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_varint_encoding();

        // Prepend varint to script
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");

        // Prepend amount from altstack
        self.emit_op(StackOp::Opcode("OP_FROMALTSTACK".into()));
        self.sm.push("");
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");

        // Hash with SHA256d
        self.emit_op(StackOp::Opcode("OP_HASH256".into()));

        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// `computeStateOutput(preimage, stateBytes, newAmount)` — builds the continuation
    /// output using _newAmount and _codePart instead of extracting from preimage.
    /// Returns raw output bytes WITHOUT the final OP_HASH256.
    fn lower_compute_state_output(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &std::collections::HashMap<String, usize>,
    ) {
        let preimage_ref = &args[0];
        let state_bytes_ref = &args[1];
        let new_amount_ref = &args[2];

        let cso_operands = [preimage_ref, state_bytes_ref, new_amount_ref];

        // Consume preimage ref (no longer needed — we use _codePart and _newAmount).
        let pre_consume = self.operand_consume(preimage_ref, &cso_operands, binding_index, last_uses);
        self.bring_to_top(preimage_ref, pre_consume);
        self.emit_op(StackOp::Drop);
        self.sm.pop();

        // Step 1: Convert _newAmount to 8-byte LE and save to altstack.
        let amount_consume = self.operand_consume(new_amount_ref, &cso_operands, binding_index, last_uses);
        self.bring_to_top(new_amount_ref, amount_consume);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_TOALTSTACK".into()));
        self.sm.pop();

        // Step 2: Bring stateBytes to stack.
        let sb_consume = self.operand_consume(state_bytes_ref, &cso_operands, binding_index, last_uses);
        self.bring_to_top(state_bytes_ref, sb_consume);

        // Step 3: Bring _codePart to top (PICK — never consume, reused across outputs)
        self.bring_to_top("_codePart", false);
        // --- Stack: [..., stateBytes, codePart] ---

        // Step 4: Append OP_RETURN + stateBytes. F-0052: the separator only when
        // there is a state section (as lower_add_output, R-010).
        if self.has_state_section() {
            self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x6a])));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_CAT".into()));
            self.sm.pop();
            self.sm.pop();
            self.sm.push("");
        }
        // --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        // Step 5: Compute varint prefix for script length
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_varint_encoding();

        // Step 6: Prepend varint to script
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");

        // Step 7: Prepend _newAmount (8-byte LE) from altstack.
        self.emit_op(StackOp::Opcode("OP_FROMALTSTACK".into()));
        self.sm.push("");
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        // --- Stack: [..., fullOutputSerialization] --- (NO hash)

        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// `buildChangeOutput(pkh, amount)` — builds a P2PKH output serialization:
    ///   amount(8LE) + 0x19 + 76a914 <pkh:20bytes> 88ac
    /// Total: 34 bytes (8 + 1 + 25).
    fn lower_build_change_output(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &std::collections::HashMap<String, usize>,
    ) {
        let pkh_ref = &args[0];
        let amount_ref = &args[1];

        // Step 1: Build the P2PKH locking script with length prefix.
        // Push prefix: varint(25) + OP_DUP + OP_HASH160 + OP_PUSHBYTES_20 = 0x1976a914
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x19, 0x76, 0xa9, 0x14])));
        self.sm.push("");

        // Push the 20-byte PKH
        let pkh_consume = self.operand_consume(pkh_ref, &[pkh_ref, amount_ref], binding_index, last_uses);
        self.bring_to_top(pkh_ref, pkh_consume);
        // CAT: prefix || pkh
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");

        // Push suffix: OP_EQUALVERIFY + OP_CHECKSIG = 0x88ac
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x88, 0xac])));
        self.sm.push("");
        // CAT: (prefix || pkh) || suffix
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        // --- Stack: [..., 0x1976a914{pkh}88ac] ---

        // Step 2: Prepend amount as 8-byte LE.
        let amount_consume = self.operand_consume(amount_ref, &[pkh_ref, amount_ref], binding_index, last_uses);
        self.bring_to_top(amount_ref, amount_consume);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".into()));
        self.sm.pop(); // pop width
        // Stack: [..., script, amount(8LE)]
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        // Stack: [..., amount(8LE), script]
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");
        // --- Stack: [..., amount(8LE)+0x1976a914{pkh}88ac] ---

        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_add_output(
        &mut self,
        binding_name: &str,
        satoshis: &str,
        state_values: &[String],
        _preimage: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Build a full BIP-143 output serialization:
        //   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
        // Uses _codePart implicit parameter (passed by SDK) instead of extracting
        // codePart from the preimage. This is simpler and works with OP_CODESEPARATOR.

        let state_props: Vec<ANFProperty> = self
            .properties
            .iter()
            .filter(|p| !p.readonly)
            .cloned()
            .collect();
        let output_operands: Vec<&str> = std::iter::once(satoshis)
            .chain(state_values.iter().map(|s| s.as_str()))
            .collect();

        // Step 1: Bring _codePart to top (PICK — never consume, reused across outputs)
        self.bring_to_top("_codePart", false);
        // --- Stack: [..., codePart] ---

        // Step 2: Append OP_RETURN byte (0x6a) — but ONLY when there is a state
        // section for it to separate. R-010: with zero mutable properties the
        // SDK's `get_locking_script` emits the bare code and stops, so a
        // separator here would make the continuation output one byte longer
        // than the script the SDK deploys.
        if !state_props.is_empty() {
            self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x6a])));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_CAT".into()));
            self.sm.pop();
            self.sm.pop();
            self.sm.push("");
        }
        // --- Stack: [..., codePart(+OP_RETURN when stateful)] ---

        // Step 3: Serialize each state value and concatenate.
        for (i, value_ref) in state_values.iter().enumerate() {
            if i >= state_props.len() {
                break;
            }
            let prop = &state_props[i];

            let consume = self.operand_consume(value_ref, &output_operands, binding_index, last_uses);
            self.bring_to_top(value_ref, consume);

            // N-045: a fixed-width byte value must have its declared width.
            self.emit_fixed_width_check(&prop.prop_type);

            // Same table as the reader — see `numeric_state_type_width`.
            let numeric_width = numeric_state_type_width(&prop.prop_type);
            if numeric_width > 0 {
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(numeric_width))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_NUM2BIN".to_string()));
                self.sm.pop();
            } else if is_variable_length_state_type(&prop.prop_type) {
                // Prepend push-data length prefix (matching SDK format).
                // MUST classify exactly what `lower_deserialize_state` decodes.
                self.emit_push_data_encode();
            }

            self.sm.pop();
            self.sm.pop();
            self.emit_op(StackOp::Opcode("OP_CAT".to_string()));
            self.sm.push("");
        }
        // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        // Step 4: Compute varint prefix for the full script length.
        self.emit_op(StackOp::Opcode("OP_SIZE".into())); // [script, len]
        self.sm.push("");
        self.emit_varint_encoding();
        // --- Stack: [..., script, varint] ---

        // Step 5: Prepend varint to script: SWAP CAT
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.push("");
        // --- Stack: [..., varint+script] ---

        // Step 6: Prepend satoshis as 8-byte LE.
        let satoshis_consume = self.operand_consume(satoshis, &output_operands, binding_index, last_uses);
        self.bring_to_top(satoshis, satoshis_consume);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".to_string()));
        self.sm.pop(); // pop the width
        // Stack: [..., varint+script, satoshis(8LE)]
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".to_string())); // satoshis || varint+script
        self.sm.push("");
        // --- Stack: [..., amount(8LE)+varint+scriptPubKey] ---

        // Rename top to binding name
        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// `add_raw_output(satoshis, scriptBytes)` — builds a raw output serialization:
    ///   amount(8LE) + varint(scriptLen) + scriptBytes
    /// The scriptBytes are used as-is (no codePart/state insertion).
    fn lower_add_raw_output(
        &mut self,
        binding_name: &str,
        satoshis: &str,
        script_bytes: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Step 1: Bring scriptBytes to top
        let script_consume =
            self.operand_consume(script_bytes, &[satoshis, script_bytes], binding_index, last_uses);
        self.bring_to_top(script_bytes, script_consume);

        // Step 2: Compute varint prefix for script length
        self.emit_op(StackOp::Opcode("OP_SIZE".to_string())); // [script, len]
        self.sm.push("");
        self.emit_varint_encoding();
        // --- Stack: [..., script, varint] ---

        // Step 3: Prepend varint to script: SWAP CAT
        self.emit_op(StackOp::Swap); // [varint, script]
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".to_string())); // [varint+script]
        self.sm.push("");

        // Step 4: Prepend satoshis as 8-byte LE
        let sat_consume =
            self.operand_consume(satoshis, &[satoshis, script_bytes], binding_index, last_uses);
        self.bring_to_top(satoshis, sat_consume);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUM2BIN".to_string()));
        self.sm.pop(); // pop width
        // Stack: [..., varint+script, satoshis(8LE)]
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_CAT".to_string())); // satoshis || varint+script
        self.sm.push("");

        // Rename top to binding name
        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// `name` is bound again, here or in an arm of a conditional that just ended:
    /// an array holding it as an element now names the wrong value, and an array
    /// called `name` is gone unless this binding replaces it (`binds_array`).
    /// Pass 4 never leaves such an array to be read; if one is, the read is
    /// refused.
    fn forget_arrays(&mut self, name: &str, binds_array: bool) {
        self.array_elements
            .retain(|array, elems| (array != name || binds_array) && !elems.iter().any(|e| e == name));
        let elements = &self.array_elements;
        self.array_lengths.retain(|array, _| elements.contains_key(array));
    }

    fn lower_array_literal(
        &mut self,
        binding_name: &str,
        elements: &[String],
        _binding_index: usize,
        _last_uses: &HashMap<String, usize>,
    ) {
        // Metadata-only. Array literals in Rúnar today only feed into
        // checkMultiSig. Pre-laying the elements onto the runtime stack here
        // would desync the stack-map from the runtime stack (the map can only
        // model one slot per binding, but an array binding spans N runtime
        // slots). lower_check_multi_sig pulls each element to TOS at the use site.
        self.array_lengths
            .insert(binding_name.to_string(), elements.len());
        self.array_elements
            .insert(binding_name.to_string(), elements.to_vec());
    }

    /// Lower a `raw_script` ANF node to a single opaque `raw_bytes` StackOp.
    ///
    /// The bytes pass through verbatim — the emit pass writes them as-is, and
    /// the peephole optimizer must not bridge across them. Stack-tracker
    /// bookkeeping consumes `in_arity` items and pushes `out_arity` items named
    /// after the binding so downstream PICK/ROLL/DROP refer to the correct
    /// logical slot.
    fn lower_raw_script(
        &mut self,
        binding_name: &str,
        bytes_hex: &str,
        in_arity: usize,
        out_arity: usize,
    ) {
        if self.sm.depth() < in_arity {
            panic!(
                "raw_script binding '{}' requires {} stack items but only {} are present",
                binding_name,
                in_arity,
                self.sm.depth()
            );
        }
        let bytes = hex::decode(bytes_hex).unwrap_or_else(|e| {
            panic!(
                "raw_script binding '{}' has invalid hex bytes: {}",
                binding_name, e
            )
        });
        self.emit_op(StackOp::RawBytes {
            bytes,
            in_arity,
            out_arity,
        });
        for _ in 0..in_arity {
            let popped = self.sm.pop();
            self.note_span_pop(popped);
        }
        for i in 0..out_arity {
            let slot_name = if out_arity != 1 {
                format!("{}#{}", binding_name, i)
            } else {
                binding_name.to_string()
            };
            self.sm.push(&slot_name);
            self.span_outputs.insert(slot_name);
        }
        self.track_depth();
    }

    fn lower_check_multi_sig(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Lower checkMultiSig([sig1..sigN], [pk1..pkM]).
        //
        // OP_CHECKMULTISIG expects the stack (bottom -> top):
        //   <dummy=OP_0> <sig1> ... <sigN> <N> <pk1> ... <pkM> <M>
        //
        // args[0] and args[1] are bindings produced by array_literal. Those
        // bindings are NOT physical stack slots — their element refs live on
        // the stack-map as individual named bindings. We pull each element to
        // TOS via bring_to_top. compute_last_uses_with_arrays propagates each element's
        // last-use through the array indirection to THIS binding.
        let sigs_ref = &args[0];
        let pks_ref = &args[1];
        let sig_elems = self
            .array_elements
            .get(sigs_ref)
            .cloned()
            .unwrap_or_else(|| panic!("checkMultiSig: array_literal metadata missing for sigs={}", sigs_ref));
        let pk_elems = self
            .array_elements
            .get(pks_ref)
            .cloned()
            .unwrap_or_else(|| panic!("checkMultiSig: array_literal metadata missing for pks={}", pks_ref));

        // Degenerate thresholds are rejected here, not defended against with
        // extra opcodes — emitting a runtime guard would move bytes for every
        // existing valid contract. Checking in the lowerer (rather than the
        // typechecker) also covers the `--ir` input path, which never runs a
        // typecheck.
        if sig_elems.is_empty() {
            panic!(
                "checkMultiSig requires at least one signature: the signature array is \
                 empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts \
                 unconditionally (anyone-can-spend)"
            );
        }
        if pk_elems.is_empty() {
            panic!("checkMultiSig requires at least one public key: the public key array is empty");
        }
        if sig_elems.len() > pk_elems.len() {
            panic!(
                "checkMultiSig signature count ({}) cannot exceed public key count ({}): \
                 the resulting script is unspendable",
                sig_elems.len(),
                pk_elems.len()
            );
        }

        // Dummy OP_0 (historical CHECKMULTISIG off-by-one).
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        self.sm.push("");

        // A ref repeated across the combined element list (e.g. the same
        // pubkey twice) must be copied at every position — see operand_consume.
        let msig_operands: Vec<&str> = sig_elems
            .iter()
            .map(|s| s.as_str())
            .chain(pk_elems.iter().map(|s| s.as_str()))
            .collect();

        // Bring each sig element to TOS in declaration order.
        for sig in &sig_elems {
            let consume = self.operand_consume(sig, &msig_operands, binding_index, last_uses);
            self.bring_to_top(sig, consume);
        }

        // Push nSigs.
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(sig_elems.len()))));
        self.sm.push("");

        // Bring each pubkey element to TOS in declaration order.
        for pk in &pk_elems {
            let consume = self.operand_consume(pk, &msig_operands, binding_index, last_uses);
            self.bring_to_top(pk, consume);
        }

        // Push nPKs.
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(pk_elems.len()))));
        self.sm.push("");

        // OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
        let consumed = 1 + sig_elems.len() + 1 + pk_elems.len() + 1;
        for _ in 0..consumed {
            self.sm.pop();
        }

        self.emit_op(StackOp::Opcode("OP_CHECKMULTISIG".to_string()));
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Convert the 4-byte little-endian field on top of the stack to an
    /// UNSIGNED script number.
    ///
    /// `nVersion`, `nSequence`, `nLockTime` and the trailing sighash type are
    /// unsigned 32-bit wire fields, but a Bitcoin script number is
    /// sign-magnitude: the high bit of the LAST byte is the sign. A bare
    /// `OP_BIN2NUM` therefore reads `feffffff` (`0xfffffffe`, the SDK's
    /// non-final default) as -2147483646 and `ffffffff` (the finality
    /// sentinel) as -2147483647, which makes `extractSequence(p) < 0xffffffff`
    /// true for the exact value it exists to exclude (W1 / FinalCountdown).
    /// Appending a zero byte first makes the value a five-byte non-negative
    /// number, so the whole 0..2^32-1 range reads as itself. Same trick
    /// `emit_strip_script_code_varint` already uses for `0xfd`/`0xfe`/`0xff`.
    fn emit_unsigned_bin2num(&mut self) {
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0])));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
    }

    /// Strip the BIP-143 scriptCode varint length prefix.
    ///
    ///   `[..., varint || scriptCode]` -> `[..., scriptCode]`
    ///
    /// All four varint shapes must be handled; stripping only the 1- and
    /// 3-byte forms corrupts extraction for scripts whose scriptCode exceeds
    /// 65,535 bytes (e.g. embedded BN254 verifiers) and surfaces as
    /// `Invalid OP_SPLIT range` on regtest.
    fn emit_strip_script_code_varint(&mut self) {
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); // firstByte
        self.sm.push(""); // rest
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        // Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
        // as negative script numbers.
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0])));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
        // Stack: [..., rest, fb_num]

        // emit_drop_more_varint_bytes drops `n` additional varint bytes
        // from the top-of-stack `rest`. Stack in: [..., rest], stack out:
        // [..., rest_minus_n].
        fn emit_drop_more_varint_bytes(ctx: &mut LoweringContext, n: i128) {
            ctx.emit_op(StackOp::Push(PushValue::Int(BigInt::from(n))));
            ctx.sm.push("");
            ctx.emit_op(StackOp::Opcode("OP_SPLIT".into()));
            ctx.sm.pop();
            ctx.sm.pop();
            ctx.sm.push("");
            ctx.sm.push("");
            ctx.emit_op(StackOp::Nip);
            ctx.sm.pop();
            ctx.sm.pop();
            ctx.sm.push("");
        }

        // IF fb_num < 253: 1-byte varint, drop fb_num.
        self.emit_op(StackOp::Dup);
        let top0 = self.sm.peek_at_depth(0).to_string();
        self.sm.push(&top0);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(253))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_1_byte_if = self.sm.clone();
        // THEN: 1-byte varint
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_1_byte_if.clone();
        // ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
        self.emit_op(StackOp::Dup);
        let top1 = self.sm.peek_at_depth(0).to_string();
        self.sm.push(&top1);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(254))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUAL".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_fe_if = self.sm.clone();
        // THEN: 5-byte varint (0xfe + 4 bytes LE).
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        emit_drop_more_varint_bytes(self, 4);
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_fe_if.clone();
        // ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
        self.emit_op(StackOp::Dup);
        let top2 = self.sm.peek_at_depth(0).to_string();
        self.sm.push(&top2);
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(255))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_NUMEQUAL".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_IF".into()));
        self.sm.pop();
        let sm_at_ff_if = self.sm.clone();
        // THEN: 9-byte varint (0xff + 8 bytes LE).
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        emit_drop_more_varint_bytes(self, 8);
        self.emit_op(StackOp::Opcode("OP_ELSE".into()));
        self.sm = sm_at_ff_if.clone();
        // ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        emit_drop_more_varint_bytes(self, 2);
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
        self.emit_op(StackOp::Opcode("OP_ENDIF".into()));
    }

    /// Whether the deployed locking script carries a trailing
    /// `OP_RETURN || state` section at all (R-010).
    ///
    /// NOT the same question as "is the state section empty". A
    /// `StatefulSmartContract` with zero mutable properties compiles to an
    /// artifact with no state fields, and the SDK's `get_locking_script`
    /// appends neither the separator nor any payload — the deployed script IS
    /// the code part. `fixed_state_section_length` answers `Some(0)` for that
    /// shape, which reads as "a fixed section of length zero" and made clause
    /// 8a pin `SIZE(rest) == 1` for a remainder that is always empty, locking
    /// the contract's funds.
    fn has_state_section(&self) -> bool {
        self.properties.iter().any(|p| !p.readonly)
    }

    /// Byte length of the serialized state section (excluding the OP_RETURN
    /// separator) when every mutable property is fixed-size, else `None`.
    ///
    /// Mirrors the size table in `lower_deserialize_state`; a ByteString
    /// property makes the section variable-length and its exact length
    /// un-pinnable at compile time.
    ///
    /// Only meaningful when `has_state_section()` is true: with no mutable
    /// properties the sum is vacuously 0, which means "no section", not "an
    /// empty section".
    fn fixed_state_section_length(&self) -> Option<usize> {
        let mut total = 0usize;
        for prop in &self.properties {
            if prop.readonly {
                continue;
            }
            total += match prop.prop_type.as_str() {
                "bigint" | "RabinSig" | "RabinPubKey" => 8,
                "boolean" => 1,
                "PubKey" => 33,
                "Addr" | "Ripemd160" => 20,
                "Sha256" => 32,
                "Point" | "P256Point" => 64,
                "P384Point" => 96,
                _ => return None,
            };
        }
        Some(total)
    }

    /// Bind the spender-supplied `_codePart` witness to the script that is
    /// actually executing (R-010 / CL-BUG-091).
    ///
    /// `_codePart` is the locking script minus the trailing
    /// `OP_RETURN || state` section. It is pushed by the spender and OP_CAT'd
    /// verbatim as the script prefix of every reconstructed state-continuation
    /// output, so an unauthenticated `_codePart` is a complete break: the
    /// spender picks the script the contract's own funds move to.
    ///
    /// With the OP_CODESEPARATOR hoisted to offset 1 of the locking script,
    /// the BIP-143 scriptCode carried in the (already tx-bound) preimage is
    ///
    ///   `scriptCode = lockingScript[2..] = codePart[2..] || 0x6a || state`
    ///
    /// so the whole of `_codePart` is recoverable from it:
    ///
    ///   `codePart == 0x61ab || scriptCode[0 .. SIZE(codePart) - 2]`
    ///
    /// plus a pin on the split point, without which a spender could claim a
    /// SHORTER code part whose bytes are a genuine prefix — in the degenerate
    /// case just the two prologue bytes, which turns the continuation output
    /// into a bare OP_RETURN that anyone can spend.
    ///
    /// Consumes nothing: `[..., preimage]` in, `[..., preimage]` out, aborting
    /// the script via OP_EQUALVERIFY when the witness does not match.
    fn emit_code_part_authentication(&mut self) {
        // 1. Work on a copy — the caller still needs the preimage.
        self.emit_op(StackOp::Dup);
        self.sm.dup();

        // 2. Drop the fixed 104-byte BIP-143 header.
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(104))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Nip);
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        // 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 +
        //    hashOutputs 32 + nLocktime 4 + sighashType 4).
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(52))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SUB".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop);
        self.sm.pop();

        // 4. Strip the length varint. Stack: [..., preimage, scriptCode]
        self.emit_strip_script_code_varint();

        // 5. Copy the witness code part up.
        self.bring_to_top("_codePart", false);
        self.sm.rename_at_depth(0, "");

        // 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode omits).
        self.emit_op(StackOp::Opcode("OP_SIZE".into()));
        self.sm.push("");

        // 6a. R-095 — pin SIZE(codePart) itself on the VARIABLE-length-state
        //     path.
        //
        //     Clause 8a below pins the split point through the REMAINDER's
        //     length, which only works while the state section is a
        //     compile-time constant. With a ByteString state field it is not,
        //     8a is skipped, and the only surviving constraint on where the
        //     code part ENDS is 8b's `rest[0] == 0x6a` — which a genuine PREFIX
        //     of the executing script satisfies at any offset whose byte
        //     happens to be 0x6a.
        //
        //     The state's length is unknown at compile time; the CODE's is not.
        //     The emitted template's byte length is fixed once emit finishes,
        //     and the only thing deployment adds is the growth of the OP_0
        //     placeholders. So the emitter back-patches `emittedLength + delta`
        //     and pins SIZE(codePart) against it directly, which no truncation
        //     can satisfy. Net stack effect is zero.
        //
        //     Cost: 9 bytes per authenticating method, and only on this path —
        //     fixed-size-state contracts keep clause 8a untouched.
        if self.has_state_section() && self.fixed_state_section_length().is_none() {
            // delta / exact are refined by `pin_code_part_length` once every
            // method has been lowered and the full placeholder set is known.
            // The defaults here are the SOUND ones: `exact: false` makes the
            // field a deploy-time `codePartLenSlots` entry (N-051) that the SDK
            // patches with the real deployed length.
            self.emit_op(StackOp::VerifyCodePartLen { delta: 0, exact: false });
        }

        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SUB".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        // 7. Reorder to [..., codePart, scriptCode, n].
        self.emit_op(StackOp::Rot);
        let rotated = self.sm.remove_at_depth(2);
        self.sm.push(&rotated);
        self.emit_op(StackOp::Swap);
        self.sm.swap();

        // 8. Split scriptCode at n into the claimed code tail and the rest.
        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");

        // 8a. Pin the split point. Variable-length state layouts are pinned by
        //     clause 6a instead, from the CODE side. R-010: with no mutable
        //     properties there is no state section and no separator, so the
        //     remainder must be EMPTY.
        let has_state = self.has_state_section();
        let fixed_state_len = if has_state {
            self.fixed_state_section_length()
        } else {
            Some(0)
        };
        if let Some(fixed_state_len) = fixed_state_len {
            let rest_len = if has_state { 1 + fixed_state_len } else { 0 };
            self.emit_op(StackOp::Opcode("OP_SIZE".into()));
            self.sm.push("");
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(rest_len))));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_NUMEQUALVERIFY".into()));
            self.sm.pop(); self.sm.pop();
        }
        // 8b. When a state section exists, the byte immediately after the code
        //     part must be the OP_RETURN separator. With no state section
        //     clause 8a has already pinned the remainder to zero bytes, which
        //     is strictly stronger than any byte test.
        if has_state {
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
            self.sm.pop(); self.sm.pop();
            self.sm.push(""); self.sm.push("");
            self.emit_op(StackOp::Drop);
            self.sm.pop();
            self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x6a])));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_EQUALVERIFY".into()));
            self.sm.pop(); self.sm.pop();
        } else {
            // Clause 8a consumed the remainder's SIZE but not the remainder;
            // with 8b skipped it is dead and must still be dropped so the
            // stack shape matches the state-bearing path.
            self.emit_op(StackOp::Drop);
            self.sm.pop();
        }

        // 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
        self.emit_op(StackOp::Push(PushValue::Bytes(vec![0x61, 0xab])));
        self.sm.push("");
        self.emit_op(StackOp::Swap);
        self.sm.swap();
        self.emit_op(StackOp::Opcode("OP_CAT".into()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        // 10. Byte-for-byte or the script dies here.
        self.emit_op(StackOp::Opcode("OP_EQUALVERIFY".into()));
        self.sm.pop(); self.sm.pop();
    }

    fn lower_check_preimage(
        &mut self,
        binding_name: &str,
        preimage: &str,
        sighash_flag: Option<i64>,
        binding_variant: Option<&str>,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
        // current spending transaction. The signature is DERIVED FROM THE PREIMAGE
        // ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*k⁻¹ mod n, with
        // fixed nonce k and privkey d=1 (pubkey = G). OP_CHECKSIG(sig, G) then passes
        // iff hash256(preimage) equals the node's real tx sighash — closing BUG-100.
        // The unlocking script pushes ONLY <preimage> (no witness signature).
        // See emit_check_preimage_binding (oppushtx.rs) for the construction.

        // R-010 / CL-BUG-091: OP_CODESEPARATOR placement. The separator used to
        // sit at each method's entry, so the BIP-143 scriptCode covered only
        // the code AFTER it — leaving the dispatch preamble and every preceding
        // method body invisible to the running script, and those are exactly
        // the bytes the spender-supplied `_codePart` claims to reproduce. When
        // any method of this contract carries `_codePart`, the separator is
        // emitted ONCE at offset 1 of the locking script instead.
        if !self.script_level_code_separator {
            // No `_codePart` anywhere in this contract, so nothing needs
            // authenticating: keep the pre-R-010 layout — a separator right
            // here, at the method's entry, which keeps `scriptCode` (and the
            // preimage) small.
            self.emit_op(StackOp::Opcode("OP_CODESEPARATOR".to_string()));
        }

        // Bring the preimage to the top (kept for field extractors below).
        let is_last = self.is_last_use(preimage, binding_index, last_uses);
        self.bring_to_top(preimage, is_last);

        // Derive + verify the signature on-chain (single opaque raw_bytes blob).
        // For the default ALL|FORKID (sighash_flag None) the blob is
        // byte-identical to the pinned cross-tier constant; issue #123 lets a
        // method declare a different mode, which only changes the appended
        // sighash flag byte. Net stack effect is zero.
        self.emit_check_preimage_binding(sighash_flag, binding_variant);

        // R-010: the preimage is now proven to be THIS transaction's preimage,
        // so its scriptCode field is authentic. Pin the spender-supplied
        // `_codePart` to it before any continuation output is built from it.
        if self.sm.has("_codePart") {
            self.emit_code_part_authentication();
        }

        // The preimage is now on top. Rename to binding name so field extractors
        // can reference it.
        self.sm.pop();
        self.sm.push(binding_name);

        self.track_depth();
    }

    /// Emit the on-chain preimage binding as one opaque `raw_bytes` op. Net stack
    /// effect is 0 (preimage in → preimage out), declared as in=1/out=1 so the
    /// static analyzer keeps the depth consistent. The stack tracker is updated
    /// by the caller (`lower_check_preimage`), mirroring the Go reference.
    fn emit_check_preimage_binding(&mut self, sighash_flag: Option<i64>, binding_variant: Option<&str>) {
        self.emit_op(StackOp::RawBytes {
            bytes: super::oppushtx::check_preimage_binding_bytes_with_flag(sighash_flag, binding_variant),
            in_arity: 1,
            out_arity: 1,
        });
    }

    /// Lower `deserialize_state(preimage)` — extracts mutable property values
    /// from the BIP-143 preimage's scriptCode field. The state is stored as the
    /// last `stateLen` bytes of the scriptCode (after OP_RETURN).
    ///
    /// For each mutable property, the value is extracted, converted to the
    /// correct type (BIN2NUM for bigint/boolean), and pushed onto the stack
    /// with the property name in the stackMap. This allows `load_prop` to
    /// find the deserialized values instead of using hardcoded initial values.
    fn lower_deserialize_state(
        &mut self,
        preimage_ref: &str,
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        let mut prop_names: Vec<String> = Vec::new();
        let mut prop_types: Vec<String> = Vec::new();
        let mut prop_sizes: Vec<i128> = Vec::new();
        let mut has_variable_length = false;

        for p in &self.properties {
            if p.readonly {
                continue;
            }
            prop_names.push(p.name.clone());
            prop_types.push(p.prop_type.clone());
            let sz: i128 = match p.prop_type.as_str() {
                "bigint" => 8,
                // RabinSig / RabinPubKey are bigint aliases — same 8-byte layout.
                "RabinSig" | "RabinPubKey" => 8,
                "boolean" => 1,
                "PubKey" => 33,
                "Addr" => 20,
                // Ripemd160 is 20 bytes (same underlying type as Addr).
                "Ripemd160" => 20,
                "Sha256" => 32,
                "Point" => 64,
                // P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
                "P256Point" => 64,
                // P-384 point: x[48] || y[48] = 96 bytes.
                "P384Point" => 96,
                // ByteString-typed variable-length fields — treated the same as
                // ByteString (push-data-prefixed in state).
                "ByteString" | "Sig" | "SigHashPreimage" => { has_variable_length = true; -1 },
                _ => panic!("deserialize_state: unsupported type: {}", p.prop_type),
            };
            prop_sizes.push(sz);
        }

        if prop_names.is_empty() {
            return;
        }

        let is_last = self.is_last_use(preimage_ref, binding_index, last_uses);
        self.bring_to_top(preimage_ref, is_last);

        // 1. Skip first 104 bytes (header), drop prefix.
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(104))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Nip);
        self.sm.pop(); self.sm.pop();
        self.sm.push("");

        // 2. Drop tail 44 bytes.
        self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(44))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop);
        self.sm.pop();

        // 3. Drop amount (last 8 bytes).
        self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
        self.sm.push("");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
        self.sm.pop(); self.sm.pop();
        self.sm.push("");
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.pop(); self.sm.pop();
        self.sm.push(""); self.sm.push("");
        self.emit_op(StackOp::Drop);
        self.sm.pop();

        if !has_variable_length {
            let state_len: i128 = prop_sizes.iter().sum();

            // 4. Extract last stateLen bytes.
            self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
            self.sm.push("");
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(state_len))));
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
            self.sm.pop(); self.sm.pop();
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
            self.sm.pop(); self.sm.pop();
            self.sm.push(""); self.sm.push("");
            self.emit_op(StackOp::Nip);
            self.sm.pop(); self.sm.pop();
            self.sm.push("");

            // 5. Split fixed-size state fields.
            self.split_fixed_state_fields(&prop_names, &prop_types, &prop_sizes);
        } else if !self.sm.has("_codePart") {
            // Variable-length state but _codePart not available (terminal method).
            self.emit_op(StackOp::Drop);
            self.sm.pop();
        } else {
            // Variable-length path: strip varint, use _codePart to find state
            // Strip varint prefix from varint+scriptCode.
            //
            // BIP-143 scriptCode is prefixed by a Bitcoin varint:
            //   length < 0xfd:        1 byte (length itself)
            //   length <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
            //   length <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
            //   otherwise:            0xff + 8 bytes LE                (9 bytes)
            //
            // We must support all four shapes, otherwise scripts whose scriptCode
            // exceeds 65,535 bytes (e.g. embedded BN254 verifiers) silently
            // strip too few varint bytes and corrupt the subsequent
            // state-extraction OP_SPLITs (this is the bug fixed here — see
            // `integration/go/contracts/RollupBug.runar.go`).
            self.emit_strip_script_code_varint();

            // Compute skip = SIZE(_codePart) - codeSepIdx
            self.bring_to_top("_codePart", false);
            self.emit_op(StackOp::Opcode("OP_SIZE".into()));
            self.sm.push("");
            self.emit_op(StackOp::Nip);
            self.sm.pop(); self.sm.pop();
            self.sm.push("");
            self.emit_op(StackOp::PushCodeSepIndex);
            self.sm.push("");
            self.emit_op(StackOp::Opcode("OP_SUB".into()));
            self.sm.pop(); self.sm.pop();
            self.sm.push("");

            // Split scriptCode at skip to get state
            self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
            self.sm.pop(); self.sm.pop();
            self.sm.push(""); self.sm.push("");
            self.emit_op(StackOp::Nip);
            self.sm.pop(); self.sm.pop();
            self.sm.push("");

            // Parse variable-length state fields
            self.parse_variable_length_state_fields(&prop_names, &prop_types, &prop_sizes);
        }

        self.track_depth();
    }

    fn split_fixed_state_fields(
        &mut self,
        prop_names: &[String],
        prop_types: &[String],
        prop_sizes: &[i128],
    ) {
        let num_props = prop_names.len();
        if num_props == 1 {
            if is_numeric_state_type(&prop_types[0]) {
                self.emit_op(StackOp::Opcode("OP_BIN2NUM".to_string()));
            }
            self.sm.pop();
            self.sm.push(&prop_names[0]);
        } else {
            for i in 0..num_props {
                let sz = prop_sizes[i];
                if i < num_props - 1 {
                    self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(sz))));
                    self.sm.push("");
                    self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                    self.sm.pop(); self.sm.pop();
                    self.sm.push(""); self.sm.push("");
                    self.emit_op(StackOp::Swap);
                    self.sm.swap();
                    if is_numeric_state_type(&prop_types[i]) {
                        self.emit_op(StackOp::Opcode("OP_BIN2NUM".to_string()));
                    }
                    self.emit_op(StackOp::Swap);
                    self.sm.swap();
                    self.sm.pop(); self.sm.pop();
                    self.sm.push(&prop_names[i]);
                    self.sm.push("");
                } else {
                    if is_numeric_state_type(&prop_types[i]) {
                        self.emit_op(StackOp::Opcode("OP_BIN2NUM".to_string()));
                    }
                    self.sm.pop();
                    self.sm.push(&prop_names[i]);
                }
            }
        }
    }

    fn parse_variable_length_state_fields(
        &mut self,
        prop_names: &[String],
        prop_types: &[String],
        prop_sizes: &[i128],
    ) {
        let num_props = prop_names.len();
        if num_props == 1 {
            if is_variable_length_state_type(&prop_types[0]) {
                // Variable-length byte-string: decode push-data prefix; the
                // remainder must be empty (N-044).
                self.emit_push_data_decode(); // [..., data, remaining]
                self.emit_assert_state_consumed(); // [..., data]
            } else if is_numeric_state_type(&prop_types[0]) {
                self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
            }
            self.sm.pop();
            self.sm.push(&prop_names[0]);
        } else {
            for i in 0..num_props {
                if i < num_props - 1 {
                    if is_variable_length_state_type(&prop_types[i]) {
                        // Variable-length byte-string: decode push-data prefix, extract data
                        self.emit_push_data_decode(); // [..., data, rest]
                        self.sm.pop(); self.sm.pop();
                        self.sm.push(&prop_names[i]);
                        self.sm.push(""); // rest on top
                    } else {
                        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(prop_sizes[i]))));
                        self.sm.push("");
                        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
                        self.sm.pop(); self.sm.pop();
                        self.sm.push(""); self.sm.push("");
                        self.emit_op(StackOp::Swap); self.sm.swap();
                        if is_numeric_state_type(&prop_types[i]) {
                            self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
                        }
                        self.emit_op(StackOp::Swap); self.sm.swap();
                        self.sm.pop(); self.sm.pop();
                        self.sm.push(&prop_names[i]);
                        self.sm.push("");
                    }
                } else {
                    // Last field: it must consume the state section exactly (N-044).
                    if is_variable_length_state_type(&prop_types[i]) {
                        self.emit_push_data_decode(); // [..., data, remaining]
                        self.emit_assert_state_consumed(); // [..., data]
                    } else {
                        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(prop_sizes[i]))));
                        self.sm.push("");
                        self.emit_op(StackOp::Opcode("OP_SPLIT".into()));
                        self.sm.pop(); self.sm.pop();
                        self.sm.push(""); self.sm.push("");
                        self.emit_assert_state_consumed(); // [..., field]
                        if is_numeric_state_type(&prop_types[i]) {
                            self.emit_op(StackOp::Opcode("OP_BIN2NUM".into()));
                        }
                    }
                    self.sm.pop();
                    self.sm.push(&prop_names[i]);
                }
            }
        }
    }

    /// Lower a preimage field extractor call.
    ///
    /// The SigHashPreimage follows BIP-143 format:
    ///   Offset  Bytes  Field
    ///   0       4      nVersion (LE uint32)
    ///   4       32     hashPrevouts
    ///   36      32     hashSequence
    ///   68      36     outpoint (txid 32 + vout 4)
    ///   104     var    scriptCode (varint-prefixed)
    ///   var     8      amount (satoshis, LE int64)
    ///   var     4      nSequence
    ///   var     32     hashOutputs
    ///   var     4      nLocktime
    ///   var     4      sighashType
    ///
    /// Fixed-offset fields use absolute OP_SPLIT positions.
    /// Variable-offset fields use end-relative positions via OP_SIZE.
    fn lower_extractor(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "{} requires exactly 1 argument, got {}",
            func_name,
            args.len()
        );
        let is_last = self.is_last_use(&args[0], binding_index, last_uses);
        self.bring_to_top(&args[0], is_last);

        // The preimage is now on top of the stack.
        self.sm.pop(); // consume the preimage from stack map

        match func_name {
            "extractVersion" => {
                // <preimage> 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
                self.emit_unsigned_bin2num(); // UNSIGNED 32-bit wire field (W1)
            }
            "extractHashPrevouts" => {
                // <preimage> 4 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(32))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (32)
                self.sm.pop(); // pop data being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
            "extractHashSequence" => {
                // <preimage> 36 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(36))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(32))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (32)
                self.sm.pop(); // pop data being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
            "extractOutpoint" => {
                // <preimage> 68 OP_SPLIT OP_NIP 36 OP_SPLIT OP_DROP
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(68))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(36))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (36)
                self.sm.pop(); // pop data being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
            "extractSigHashType" => {
                // End-relative: last 4 bytes, converted to number.
                // <preimage> OP_SIZE 4 OP_SUB OP_SPLIT OP_NIP <0x00> OP_CAT OP_BIN2NUM
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_unsigned_bin2num(); // UNSIGNED 32-bit wire field (W1)
            }
            "extractLocktime" => {
                // End-relative: 4 bytes before the last 4 (sighashType).
                // <preimage> OP_SIZE 8 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (4)
                self.sm.pop(); // pop value being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
                self.emit_unsigned_bin2num(); // UNSIGNED 32-bit wire field (W1)
            }
            "extractOutputHash" | "extractOutputs" => {
                // End-relative: 32 bytes before the last 8 (nLocktime 4 + sighashType 4).
                // <preimage> OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(40))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(32))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (32)
                self.sm.pop(); // pop value being split (last40)
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
            "extractAmount" => {
                // End-relative: 8 bytes at offset -(52) from end.
                // <preimage> OP_SIZE 52 OP_SUB OP_SPLIT OP_NIP 8 OP_SPLIT OP_DROP OP_BIN2NUM
                // NOT zero-padded, unlike the four 32-bit extractors: satoshis is 8 bytes
                // and a value large enough to set the sign bit would be 2^63 satoshis, far
                // beyond the 21e14 ever minted.
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(52))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (8)
                self.sm.pop(); // pop value being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
                self.emit_op(StackOp::Opcode("OP_BIN2NUM".to_string()));
            }
            "extractSequence" => {
                // End-relative: 4 bytes (nSequence) at offset -(44) from end.
                // <preimage> OP_SIZE 44 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(44))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (4)
                self.sm.pop(); // pop value being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
                self.emit_unsigned_bin2num(); // UNSIGNED 32-bit wire field (W1)
            }
            "extractScriptCode" => {
                // Variable-length field at offset 104. End-relative tail = 52 bytes.
                // <preimage> 104 OP_SPLIT OP_NIP OP_SIZE 52 OP_SUB OP_SPLIT OP_DROP
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(104))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(52))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SUB".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
            }
            "extractInputIndex" => {
                // Input index = vout field of outpoint, at offset 100, 4 bytes.
                // <preimage> 100 OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP OP_BIN2NUM
                // NOT zero-padded: an input index is bounded far below 2^31, so the sign bit
                // is unreachable. See emitUnsignedBin2Num for the four fields that DO need
                // it.
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(100))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop();
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Nip);
                self.sm.pop();
                self.sm.pop();
                self.sm.push("");
                self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(4))));
                self.sm.push("");
                self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
                self.sm.pop(); // pop position (4)
                self.sm.pop(); // pop value being split
                self.sm.push("");
                self.sm.push("");
                self.emit_op(StackOp::Drop);
                self.sm.pop();
                self.emit_op(StackOp::Opcode("OP_BIN2NUM".to_string()));
            }
            _ => panic!("unknown extractor: {}", func_name),
        }

        // Rename top of stack to the binding name
        self.sm.pop();
        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Lower `__array_access(data, index)` — ByteString byte-level indexing.
    ///
    /// Compiled to:
    ///   `<data> <index> OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM`
    ///
    /// Stack trace:
    ///   `[..., data, index]`
    ///   `OP_SPLIT  → [..., left, right]`       (split at index)
    ///   `OP_NIP    → [..., right]`             (discard left)
    ///   `push 1    → [..., right, 1]`
    ///   `OP_SPLIT  → [..., firstByte, rest]`   (split off first byte)
    ///   `OP_DROP   → [..., firstByte]`         (discard rest)
    ///   `<00> OP_CAT OP_BIN2NUM → [..., numericValue]`  (byte read UNSIGNED, 0..255)
    ///
    /// F-0166: a bare OP_BIN2NUM reads the byte sign-magnitude (0x80 = -0,
    /// 0x81..0xff = -1..-127) while the interpreter and the source read 0..255,
    /// so `assert(data[0n] < 100n)` accepted 0xff on chain. Appending a zero
    /// byte (`emit_unsigned_bin2num`) makes every byte read as itself.
    fn lower_array_access(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "__array_access requires exactly 2 arguments (object, index), got {}",
            args.len()
        );

        let obj = &args[0];
        let index = &args[1];

        // Push the data (ByteString) onto the stack
        let obj_consume = self.operand_consume(obj, args, binding_index, last_uses);
        self.bring_to_top(obj, obj_consume);

        // Push the index onto the stack
        let index_consume = self.operand_consume(index, args, binding_index, last_uses);
        self.bring_to_top(index, index_consume);

        // OP_SPLIT at index: stack = [..., left, right]
        self.sm.pop();  // index consumed
        self.sm.pop();  // data consumed
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.push("");  // left part (discard)
        self.sm.push("");  // right part (keep)

        // OP_NIP: discard left, keep right: stack = [..., right]
        self.emit_op(StackOp::Nip);
        self.sm.pop();
        let right_part = self.sm.pop();
        self.sm.push(&right_part);

        // Push 1 for the next split (extract 1 byte)
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));
        self.sm.push("");

        // OP_SPLIT: split off first byte: stack = [..., firstByte, rest]
        self.sm.pop();  // 1 consumed
        self.sm.pop();  // right consumed
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.push("");  // first byte (keep)
        self.sm.push("");  // rest (discard)

        // OP_DROP: discard rest: stack = [..., firstByte]
        self.emit_op(StackOp::Drop);
        self.sm.pop();
        self.sm.pop();
        self.sm.push("");

        // <00> OP_CAT OP_BIN2NUM: convert the byte to an UNSIGNED number (F-0166)
        self.emit_unsigned_bin2num();
        self.sm.pop();

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_reverse_bytes(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "reverseBytes requires exactly 1 argument, got {}",
            args.len()
        );
        let is_last = self.is_last_use(&args[0], binding_index, last_uses);
        self.bring_to_top(&args[0], is_last);

        // Variable-length byte reversal using bounded unrolled loop.
        // Each iteration peels off the first byte and prepends it to the result.
        // 520 iterations covers the maximum BSV element size.
        self.sm.pop();

        // Push empty result (OP_0), swap so data is on top
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        self.emit_op(StackOp::Swap);

        // 520 iterations (max BSV element size)
        for _ in 0..520 {
            // Stack: [result, data]
            self.emit_op(StackOp::Opcode("OP_DUP".to_string()));
            self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));
            self.emit_op(StackOp::Nip);
            self.emit_op(StackOp::If {
                then_ops: vec![
                    StackOp::Push(PushValue::Int(BigInt::from(1))),
                    StackOp::Opcode("OP_SPLIT".to_string()),
                    StackOp::Swap,
                    StackOp::Rot,
                    StackOp::Opcode("OP_CAT".to_string()),
                    StackOp::Swap,
                ],
                else_ops: vec![],
                then_locs: Vec::new(),
                else_locs: Vec::new(),
            });
        }

        // Stack: [reversed_result, remainder]. D12 BM-F3: the remainder is
        // empty only when the input fit in the 520 unrolled iterations. It
        // used to be dropped unchecked, so a longer input "reversed" to the
        // reverse of its first 520 bytes and the rest was silently discarded
        // (two different inputs could satisfy the same claim). Fail closed
        // instead: the script aborts unless the remainder is empty (OP_0
        // OP_EQUALVERIFY consumes it).
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        self.emit_op(StackOp::Opcode("OP_EQUALVERIFY".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_substr(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "substr requires exactly 3 arguments, got {}",
            args.len()
        );

        let data = &args[0];
        let start = &args[1];
        let length = &args[2];

        let data_consume = self.operand_consume(data, args, binding_index, last_uses);
        self.bring_to_top(data, data_consume);

        let start_consume = self.operand_consume(start, args, binding_index, last_uses);
        self.bring_to_top(start, start_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.push("");
        self.sm.push("");

        self.emit_op(StackOp::Nip);
        self.sm.pop();
        let right_part = self.sm.pop();
        self.sm.push(&right_part);

        let len_consume = self.operand_consume(length, args, binding_index, last_uses);
        self.bring_to_top(length, len_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));
        self.sm.push("");
        self.sm.push("");

        self.emit_op(StackOp::Drop);
        self.sm.pop();
        self.sm.pop();

        self.sm.push(binding_name);
        self.track_depth();
    }
    /// Lower verifyRabinSig(msg, sig, padding, pubKey).
    /// The 10-opcode emission delegates to `super::rabin`.
    ///
    /// Stack input (bottom->top): msg sig padding pubKey
    /// Stack output:              bool
    fn lower_verify_rabin_sig(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 4,
            "verifyRabinSig requires exactly 4 arguments, got {}",
            args.len()
        );

        // Bring all 4 args to the top in argument order: msg sig padding pubKey
        for arg in args {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }

        // Pop all 4 args from stack map
        self.sm.pop();
        self.sm.pop();
        self.sm.pop();
        self.sm.pop();

        super::rabin::emit_verify_rabin_sig(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Lower sign(x) to Script that avoids division by zero for x == 0.
    /// OP_DUP OP_IF OP_DUP OP_ABS OP_SWAP OP_DIV OP_ENDIF
    fn lower_sign(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "sign requires exactly 1 argument, got {}",
            args.len()
        );
        let x = &args[0];

        let x_is_last = self.is_last_use(x, binding_index, last_uses);
        self.bring_to_top(x, x_is_last);
        self.sm.pop();

        self.emit_op(StackOp::Opcode("OP_DUP".to_string()));
        self.emit_op(StackOp::If {
            then_ops: vec![
                StackOp::Opcode("OP_DUP".to_string()),
                StackOp::Opcode("OP_ABS".to_string()),
                StackOp::Swap,
                StackOp::Opcode("OP_DIV".to_string()),
            ],
            else_ops: vec![],
            then_locs: Vec::new(),
            else_locs: Vec::new(),
        });

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Lower right(data, len) to Script.
    /// OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP
    fn lower_right(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "right requires exactly 2 arguments, got {}",
            args.len()
        );
        let data = &args[0];
        let length = &args[1];

        let data_consume = self.operand_consume(data, args, binding_index, last_uses);
        self.bring_to_top(data, data_consume);

        let length_consume = self.operand_consume(length, args, binding_index, last_uses);
        self.bring_to_top(length, length_consume);

        self.sm.pop(); // len
        self.sm.pop(); // data

        self.emit_op(StackOp::Swap);                                     // <len> <data>
        self.emit_op(StackOp::Opcode("OP_SIZE".to_string()));            // <len> <data> <size>
        self.emit_op(StackOp::Rot);                                      // <data> <size> <len>
        self.emit_op(StackOp::Opcode("OP_SUB".to_string()));             // <data> <size-len>
        self.emit_op(StackOp::Opcode("OP_SPLIT".to_string()));           // <left> <right>
        self.emit_op(StackOp::Nip);                                      // <right>

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// Legacy WOTS+ signature verification (simplified tweak, not RFC 8391).
    /// Brings all 3 args to the top, pops them, delegates to wots::emit_verify_wots,
    /// and pushes the boolean result.
    fn lower_verify_wots(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "verifyWOTS requires exactly 3 arguments (msg, sig, pubkey), got {}",
            args.len()
        );

        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..3 { self.sm.pop(); }

        // Delegate to wots module
        super::wots::emit_verify_wots(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// RFC 8391 WOTS+ with the XMSS L-tree (wots_plus.rs); same operand
    /// handling as `lower_verify_wots`.
    fn lower_verify_wots_plus(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "verifyWOTSPlus requires exactly 3 arguments (msg, sig, pubkey), got {}",
            args.len()
        );
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..3 { self.sm.pop(); }

        super::wots_plus::emit_verify_wots_plus(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// SLH-DSA (FIPS 205) signature verification.
    /// Brings all 3 args to the top, pops them, delegates to slh_dsa::emit_verify_slh_dsa,
    /// and pushes the boolean result.
    fn lower_verify_slh_dsa(
        &mut self,
        binding_name: &str,
        param_key: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "verifySLHDSA requires exactly 3 arguments (msg, sig, pubkey), got {}",
            args.len()
        );

        // Bring args to top in order: msg, sig, pubkey
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..3 {
            self.sm.pop();
        }

        // Delegate to slh_dsa module
        super::slh_dsa::emit_verify_slh_dsa(&mut |op| self.push_delegated_op(op), param_key);

        self.sm.push(binding_name);
        self.track_depth();
    }

    // =========================================================================
    // SHA-256 compression -- delegates to sha256.rs
    // =========================================================================

    fn lower_sha256_compress(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "sha256Compress requires exactly 2 arguments (state, block), got {}",
            args.len()
        );
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..2 {
            self.sm.pop();
        }

        super::sha256::emit_sha256_compress(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_sha256_finalize(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "sha256Finalize requires exactly 3 arguments (state, remaining, msgBitLen), got {}",
            args.len()
        );
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..3 {
            self.sm.pop();
        }

        super::sha256::emit_sha256_finalize(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_blake3_compress(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "blake3Compress requires exactly 2 arguments (chainingValue, block), got {}",
            args.len()
        );
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..2 {
            self.sm.pop();
        }

        super::blake3::emit_blake3_compress(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_blake3_hash(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "blake3Hash requires exactly 1 argument (message), got {}",
            args.len()
        );
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in 0..1 {
            self.sm.pop();
        }

        super::blake3::emit_blake3_hash(&mut |op| self.push_delegated_op(op));

        self.sm.push(binding_name);
        self.track_depth();
    }

    fn lower_ec_builtin(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Bring args to top in order
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in args {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "ecAdd" => super::ec::emit_ec_add(emit),
            "ecMul" => super::ec::emit_ec_mul(emit),
            "ecMulGen" => super::ec::emit_ec_mul_gen(emit),
            "ecNegate" => super::ec::emit_ec_negate(emit),
            "ecOnCurve" => super::ec::emit_ec_on_curve(emit),
            "ecModReduce" => super::ec::emit_ec_mod_reduce(emit),
            "ecEncodeCompressed" => super::ec::emit_ec_encode_compressed(emit),
            "ecMakePoint" => super::ec::emit_ec_make_point(emit),
            "ecPointX" => super::ec::emit_ec_point_x(emit),
            "ecPointY" => super::ec::emit_ec_point_y(emit),
            _ => panic!("unknown EC builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // NIST EC operations (P-256 / P-384) -- delegates to p256_p384.rs
    // -----------------------------------------------------------------------

    fn lower_nist_ec_builtin(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Bring args to top in order
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in args {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "p256Add" => super::p256_p384::emit_p256_add(emit),
            "p256Mul" => super::p256_p384::emit_p256_mul(emit),
            "p256MulGen" => super::p256_p384::emit_p256_mul_gen(emit),
            "p256Negate" => super::p256_p384::emit_p256_negate(emit),
            "p256OnCurve" => super::p256_p384::emit_p256_on_curve(emit),
            "p256EncodeCompressed" => super::p256_p384::emit_p256_encode_compressed(emit),
            "p384Add" => super::p256_p384::emit_p384_add(emit),
            "p384Mul" => super::p256_p384::emit_p384_mul(emit),
            "p384MulGen" => super::p256_p384::emit_p384_mul_gen(emit),
            "p384Negate" => super::p256_p384::emit_p384_negate(emit),
            "p384OnCurve" => super::p256_p384::emit_p384_on_curve(emit),
            "p384EncodeCompressed" => super::p256_p384::emit_p384_encode_compressed(emit),
            _ => panic!("unknown NIST EC builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // ECDSA verification (P-256 / P-384) -- delegates to p256_p384.rs
    // -----------------------------------------------------------------------

    fn lower_verify_ecdsa(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "{} requires exactly 3 arguments (msg, sig, pubkey)",
            func_name
        );
        // Bring all 3 args to top in order: msg, sig, pubkey
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        self.sm.pop(); // pubkey
        self.sm.pop(); // sig
        self.sm.pop(); // msg

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        if func_name == "verifyECDSA_P256" {
            super::p256_p384::emit_verify_ecdsa_p256(emit);
        } else {
            super::p256_p384::emit_verify_ecdsa_p384(emit);
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // Baby Bear field arithmetic -- delegates to babybear.rs
    // -----------------------------------------------------------------------

    fn lower_bb_field_builtin(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Bring all args to stack top
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in args {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "bbFieldAdd" => super::babybear::emit_bb_field_add(emit),
            "bbFieldSub" => super::babybear::emit_bb_field_sub(emit),
            "bbFieldMul" => super::babybear::emit_bb_field_mul(emit),
            "bbFieldInv" => super::babybear::emit_bb_field_inv(emit),
            "bbExt4Mul0" => super::babybear::emit_bb_ext4_mul_0(emit),
            "bbExt4Mul1" => super::babybear::emit_bb_ext4_mul_1(emit),
            "bbExt4Mul2" => super::babybear::emit_bb_ext4_mul_2(emit),
            "bbExt4Mul3" => super::babybear::emit_bb_ext4_mul_3(emit),
            "bbExt4Inv0" => super::babybear::emit_bb_ext4_inv_0(emit),
            "bbExt4Inv1" => super::babybear::emit_bb_ext4_inv_1(emit),
            "bbExt4Inv2" => super::babybear::emit_bb_ext4_inv_2(emit),
            "bbExt4Inv3" => super::babybear::emit_bb_ext4_inv_3(emit),
            _ => panic!("unknown Baby Bear builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // KoalaBear field arithmetic -- delegates to koalabear.rs
    // -----------------------------------------------------------------------

    fn lower_kb_field_builtin(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Bring all args to stack top
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in args {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "kbFieldAdd" => super::koalabear::emit_kb_field_add(emit),
            "kbFieldSub" => super::koalabear::emit_kb_field_sub(emit),
            "kbFieldMul" => super::koalabear::emit_kb_field_mul(emit),
            "kbFieldInv" => super::koalabear::emit_kb_field_inv(emit),
            "kbExt4Mul0" => super::koalabear::emit_kb_ext4_mul_0(emit),
            "kbExt4Mul1" => super::koalabear::emit_kb_ext4_mul_1(emit),
            "kbExt4Mul2" => super::koalabear::emit_kb_ext4_mul_2(emit),
            "kbExt4Mul3" => super::koalabear::emit_kb_ext4_mul_3(emit),
            "kbExt4Inv0" => super::koalabear::emit_kb_ext4_inv_0(emit),
            "kbExt4Inv1" => super::koalabear::emit_kb_ext4_inv_1(emit),
            "kbExt4Inv2" => super::koalabear::emit_kb_ext4_inv_2(emit),
            "kbExt4Inv3" => super::koalabear::emit_kb_ext4_inv_3(emit),
            _ => panic!("unknown KoalaBear builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // BN254 field + G1 operations -- delegates to bn254.rs
    // -----------------------------------------------------------------------

    fn lower_bn254_builtin(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // Bring all args to stack top in order
        for arg in args.iter() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        for _ in args {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "bn254FieldAdd" => super::bn254::emit_bn254_field_add(emit),
            "bn254FieldSub" => super::bn254::emit_bn254_field_sub(emit),
            "bn254FieldMul" => super::bn254::emit_bn254_field_mul(emit),
            "bn254FieldInv" => super::bn254::emit_bn254_field_inv(emit),
            "bn254FieldNeg" => super::bn254::emit_bn254_field_neg(emit),
            "bn254G1Add" => super::bn254::emit_bn254_g1_add(emit),
            "bn254G1ScalarMul" => super::bn254::emit_bn254_g1_scalar_mul(emit),
            "bn254G1Negate" => super::bn254::emit_bn254_g1_negate(emit),
            "bn254G1OnCurve" => super::bn254::emit_bn254_g1_on_curve(emit),
            _ => panic!("unknown BN254 builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    // -----------------------------------------------------------------------
    // Merkle proof verification -- delegates to merkle.rs
    // -----------------------------------------------------------------------

    /// F-0404: publish the integer literal the last argument of the call at
    /// `body[index]` holds, or `None`. The last binding of the name before that
    /// index must be that literal, and nothing nested in between may bind the
    /// name. A name bound only outside the body (a parameter, an enclosing
    /// scope, the caller of an inlined helper) has no literal here.
    fn note_last_arg_literal(&mut self, body: &[ANFBinding], index: usize) {
        self.last_arg_literal = None;
        let ANFValue::Call { args, .. } = &body[index].value else { return };
        let Some(name) = args.last() else { return };
        for b in body[..index].iter().rev() {
            if &b.name == name {
                if let Some(ConstValue::Int(n)) = b.value.const_value() {
                    self.last_arg_literal = Some(n);
                }
                return;
            }
            if binds_nested(&b.value, name) {
                return;
            }
        }
    }

    fn lower_merkle_root(
        &mut self,
        binding_name: &str,
        func_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        // args: [leaf, proof, index, depth]
        // depth must be a compile-time constant
        assert!(
            args.len() == 4,
            "{} requires exactly 4 arguments (leaf, proof, index, depth)",
            func_name
        );

        // Extract depth constant from ANF binding
        let depth_arg = &args[3];
        let depth = match self.last_arg_literal.take() {
            Some(n) => {
                use num_traits::ToPrimitive;
                n.to_usize().unwrap_or_else(|| panic!(
                    "{}: depth (4th argument) must fit in usize, got {}", func_name, n
                ))
            }
            _ => panic!(
                "{}: depth (4th argument) must be a compile-time constant integer literal. \
                 Got a runtime value for '{}'.",
                func_name, depth_arg
            ),
        };
        assert!(
            depth >= 1 && depth <= 64,
            "{}: depth must be between 1 and 64, got {}",
            func_name, depth
        );

        // Remove depth from the real stack FIRST (compile-time constant, not runtime).
        // A depth binding that is read again stays.
        if self.sm.has(depth_arg) && self.operand_consume(depth_arg, args, binding_index, last_uses) {
            self.bring_to_top(depth_arg, true);
            self.emit_op(StackOp::Drop);
            self.sm.pop();
        }

        // Bring leaf, proof, index to stack top for the codegen
        for i in 0..3 {
            let arg = &args[i];
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
        }
        // Pop the 3 args -- the codegen consumes them and produces 1 result
        for _ in 0..3 {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);

        match func_name {
            "merkleRootSha256" => super::merkle::emit_merkle_root_sha256(emit, depth),
            "merkleRootHash256" => super::merkle::emit_merkle_root_hash256(emit, depth),
            _ => panic!("unknown Merkle builtin: {}", func_name),
        }

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// merkleRootPoseidon2KB(leaf_0..leaf_7, sib0_0..sib(D-1)_7, index, depth).
    /// Mirrors Go's `lowerMerkleRootPoseidon2KB` step for step (Go-only-parity
    /// policy: a non-Go port matches Go byte for byte or refuses). N-237: this
    /// used to fall into `lower_merkle_root`, whose 4-argument assert made the
    /// emitter unreachable from `--ir`.
    fn lower_merkle_root_poseidon2_kb(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        use super::poseidon2_merkle::POSEIDON2_MERKLE_MAX_DEPTH;
        let n_args = args.len();
        assert!(
            n_args >= 10,
            "merkleRootPoseidon2KB requires at least 10 arguments, got {}",
            n_args
        );

        // depth is the LAST argument and must be a compile-time constant.
        let depth_arg = &args[n_args - 1];
        let depth = match self.last_arg_literal.take() {
            Some(n) => {
                use num_traits::ToPrimitive;
                n.to_usize().unwrap_or_else(|| panic!(
                    "merkleRootPoseidon2KB: depth must be between 1 and {}, got {}",
                    POSEIDON2_MERKLE_MAX_DEPTH, n
                ))
            }
            _ => panic!(
                "merkleRootPoseidon2KB: depth (last argument) must be a compile-time constant \
                 integer literal. Got a runtime value for '{}'.",
                depth_arg
            ),
        };
        // 32, not 64 (Go R-172): the emitter's own bound.
        assert!(
            depth >= 1 && depth <= POSEIDON2_MERKLE_MAX_DEPTH,
            "merkleRootPoseidon2KB: depth must be between 1 and {}, got {}",
            POSEIDON2_MERKLE_MAX_DEPTH, depth
        );

        // 8 leaf + depth*8 proof + index + depth
        let expected_args = 8 + depth * 8 + 1 + 1;
        assert!(
            n_args == expected_args,
            "merkleRootPoseidon2KB: expected {} arguments (8 leaf + {}*8 proof + index + depth), got {}",
            expected_args, depth, n_args
        );

        // Remove depth from the real stack FIRST (compile-time constant, not runtime).
        // A depth binding that is read again stays.
        if self.sm.has(depth_arg) && self.operand_consume(depth_arg, args, binding_index, last_uses) {
            self.bring_to_top(depth_arg, true);
            self.emit_op(StackOp::Drop);
            self.sm.pop();
        }

        // Bring all runtime args (leaf*8 + proof*depth*8 + index) to the top in order.
        let runtime_arg_count = n_args - 1;
        for (i, arg) in args[..runtime_arg_count].iter().enumerate() {
            let consume = self.operand_consume(arg, args, binding_index, last_uses);
            self.bring_to_top(arg, consume);
            // F-0046: every leaf/sibling limb must be canonical (0 <= x < p);
            // the index (last runtime arg) has its own R-120 gate. Mirrors Go.
            if i < runtime_arg_count - 1 {
                let emit = &mut |op: StackOp| self.push_delegated_op(op);
                super::poseidon2_merkle::emit_poseidon2_kb_canonical_limb_gate(emit);
            }
        }
        // The codegen consumes them and leaves root_0..root_7 ...
        for _ in 0..runtime_arg_count {
            self.sm.pop();
        }

        let emit = &mut |op: StackOp| self.push_delegated_op(op);
        super::poseidon2_merkle::emit_poseidon2_merkle_root(emit, depth);
        // ... which are packed into the single bigint the type system models.
        super::poseidon2_merkle::emit_poseidon2_root_pack(emit);

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// safediv(a, b): a / b with division-by-zero check.
    /// Stack: a b -> OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV -> result
    fn lower_safediv(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "safediv requires exactly 2 arguments, got {}",
            args.len()
        );

        let a_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], a_consume);

        let b_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], b_consume);

        self.sm.pop();
        self.sm.pop();

        self.emit_op(StackOp::Opcode("OP_DUP".to_string()));
        self.emit_op(StackOp::Opcode("OP_0NOTEQUAL".to_string()));
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
        self.emit_op(StackOp::Opcode("OP_DIV".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// safemod(a, b): a % b with division-by-zero check.
    /// Stack: a b -> OP_DUP OP_0NOTEQUAL OP_VERIFY OP_MOD -> result
    fn lower_safemod(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "safemod requires exactly 2 arguments, got {}",
            args.len()
        );

        let a_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], a_consume);

        let b_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], b_consume);

        self.sm.pop();
        self.sm.pop();

        self.emit_op(StackOp::Opcode("OP_DUP".to_string()));
        self.emit_op(StackOp::Opcode("OP_0NOTEQUAL".to_string()));
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));
        self.emit_op(StackOp::Opcode("OP_MOD".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// clamp(val, lo, hi): clamp val to [lo, hi].
    /// Stack: val lo hi -> val lo OP_MAX hi OP_MIN -> result
    fn lower_clamp(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "clamp requires exactly 3 arguments, got {}",
            args.len()
        );

        let val_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], val_consume);

        let lo_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], lo_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_MAX".to_string()));
        self.sm.push(""); // intermediate result

        let hi_consume = self.operand_consume(&args[2], args, binding_index, last_uses);
        self.bring_to_top(&args[2], hi_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_MIN".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// pow(base, exp): base^exp via 32-iteration bounded conditional multiply.
    /// Strategy: swap to get exp base, push 1 (acc), then 32 rounds of:
    ///   2 OP_PICK (get exp), push(i+1), OP_GREATERTHAN, OP_IF, OP_OVER, OP_MUL, OP_ENDIF
    /// After iterations: OP_NIP OP_NIP to get result.
    fn lower_pow(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "pow requires exactly 2 arguments, got {}",
            args.len()
        );

        let base_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], base_consume);

        let exp_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], exp_consume);

        self.sm.pop();
        self.sm.pop();

        // Stack: base exp
        // THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the `pow` half).
        // The 32 rounds below compute base^min(exp, 32). Before this guard an
        // exponent outside 0..32 returned that CLAMPED value with no error,
        // while `frontend/constant_fold.rs` computed the true power for
        // exp <= 256 — so for 33 <= exp <= 256 the fold-ON and fold-OFF
        // scripts accepted mutually exclusive inputs. A negative exponent was
        // a third disagreement: script returned 1, interpreter threw, folder
        // declined. Six bytes per callsite refuse the whole outside.
        self.emit_op(StackOp::Opcode("OP_DUP".to_string()));          // base exp exp
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));  // base exp exp 0
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(
            POW_EXPONENT_LIMIT + 1,
        ))));                                                         // ... 33
        self.emit_op(StackOp::Opcode("OP_WITHIN".to_string()));        // base exp (0<=exp<33)
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string()));        // base exp

        self.emit_op(StackOp::Swap);                                  // exp base
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(1))));               // exp base 1(acc)

        for i in 0..POW_EXPONENT_LIMIT {
            // Stack: exp base acc
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(2))));
            self.emit_op(StackOp::Opcode("OP_PICK".to_string()));     // exp base acc exp
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(i))));
            self.emit_op(StackOp::Opcode("OP_GREATERTHAN".to_string())); // exp base acc (exp > i)
            self.emit_op(StackOp::If {
                then_ops: vec![
                    StackOp::Over,                                    // exp base acc base
                    StackOp::Opcode("OP_MUL".to_string()),           // exp base (acc*base)
                ],
                else_ops: vec![],
                then_locs: Vec::new(),
                else_locs: Vec::new(),
            });
        }
        // Stack: exp base result
        self.emit_op(StackOp::Nip);                                   // exp result
        self.emit_op(StackOp::Nip);                                   // result

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// mulDiv(a, b, c): (a * b) / c
    /// Stack: a b c -> a b OP_MUL c OP_DIV -> result
    fn lower_mul_div(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 3,
            "mulDiv requires exactly 3 arguments, got {}",
            args.len()
        );

        let a_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], a_consume);

        let b_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], b_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_MUL".to_string()));
        self.sm.push(""); // a*b

        let c_consume = self.operand_consume(&args[2], args, binding_index, last_uses);
        self.bring_to_top(&args[2], c_consume);

        self.sm.pop();
        self.sm.pop();
        self.emit_op(StackOp::Opcode("OP_DIV".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// percentOf(amount, bps): (amount * bps) / 10000
    /// Stack: amount bps -> OP_MUL 10000 OP_DIV -> result
    fn lower_percent_of(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "percentOf requires exactly 2 arguments, got {}",
            args.len()
        );

        let amount_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], amount_consume);

        let bps_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], bps_consume);

        self.sm.pop();
        self.sm.pop();

        self.emit_op(StackOp::Opcode("OP_MUL".to_string()));
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(10000))));
        self.emit_op(StackOp::Opcode("OP_DIV".to_string()));

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// sqrt(n): integer square root via Newton's method, 256 iterations.
    ///
    /// Algorithm, identical to the constant folder and the reference
    /// interpreter so that all three agree at every input (R-169):
    ///
    /// ```text
    /// guess = n
    /// repeat 256 times:
    ///   next  = (guess + n / guess) / 2
    ///   guess = min(guess, next)        // the convergence break
    /// ```
    ///
    /// `OP_MIN` IS the break. Bitcoin Script has no loops, so the rounds are
    /// unrolled and unconditional; what stops them changing the answer is that
    /// the Newton sequence seeded at `guess = n` is strictly DECREASING while
    /// `guess > isqrt(n)` and non-decreasing once `guess == isqrt(n)`. Clamping
    /// each round to the running minimum makes `isqrt(n)` a fixed point and
    /// every post-convergence round a no-op. Without the clamp the iteration
    /// reaches `isqrt(n)` and then OSCILLATES between it and `isqrt(n)+1`, so a
    /// fixed round count returns whichever side the parity lands on —
    /// `sqrt(8)` = 3, `sqrt(63)` = 8.
    ///
    /// 256 matches the folder's bound, because seeded at `guess = n` the
    /// iterate only halves per round until it nears sqrt(n): a correct answer
    /// needs ~log2(n)/2 rounds (20 for 32-bit, 37 for 64-bit, 135 for 256-bit).
    /// The previous 16 was not short by a tuning margin, it was short by an
    /// unbounded one — `sqrt(10^12)` came out as 15280627.
    ///
    /// DOMAIN: exact for every `0 <= n < 2^497` (measured against
    /// `s*s <= n < (s+1)^2`, not against a peer implementation; the narrowest
    /// input the 256 rounds get wrong is 498 bits). Both ends are ENFORCED,
    /// because outside them the iteration returns a wrong number rather than
    /// failing, and a silently wrong number is the whole defect:
    ///
    /// ```text
    /// OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
    /// OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n encodes in <= 62 bytes
    /// ```
    ///
    /// Nine bytes, and the second is a size test rather than a comparison
    /// against a 63-byte constant so that no tier has to agree on the encoding
    /// of a bignum push. A minimally-encoded script number of at most 62 bytes
    /// is at most `2^495 - 1`, so the enforced domain is `0 <= n < 2^495`,
    /// inside the proven-exact `2^497`. The upper guard is not theoretical: a
    /// 500-byte `n` ran to completion on the real ScriptVM and returned a wrong
    /// root with no error.
    ///
    /// Guards against `n == 0` to avoid division by zero. A negative `n` in
    /// particular is a fixed point of the min-clamped recurrence, so without
    /// the first guard the iteration would return `n` itself. Before this the
    /// three implementations of one builtin disagreed three ways on a negative
    /// input: script returned `n`, interpreter threw, folder declined to fold.
    /// Refusing is the only one of the three that is not a wrong answer, so all
    /// three now refuse.
    fn lower_sqrt(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "sqrt requires exactly 1 argument, got {}",
            args.len()
        );

        let n_is_last = self.is_last_use(&args[0], binding_index, last_uses);
        self.bring_to_top(&args[0], n_is_last);

        self.sm.pop();

        // Stack: n
        // Guard: refuse anything outside the exact domain (see the doc
        // comment). Both leave n on the stack.
        self.emit_op(StackOp::Opcode("OP_DUP".to_string())); // n n
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0)))); // n n 0
        self.emit_op(StackOp::Opcode("OP_GREATERTHANOREQUAL".to_string())); // n (n>=0)
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string())); // n
        self.emit_op(StackOp::Opcode("OP_SIZE".to_string())); // n size(n)
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(63)))); // n size(n) 63
        self.emit_op(StackOp::Opcode("OP_LESSTHAN".to_string())); // n (size<63)
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string())); // n

        // Guard: if n == 0, skip Newton iteration entirely (result is 0).
        self.emit_op(StackOp::Opcode("OP_DUP".to_string()));
        // Stack: n n

        // Build the Newton iteration ops inside the OP_IF branch
        let mut newton_ops = Vec::new();
        // Stack inside IF: n  (the DUP'd copy was consumed by OP_IF)
        // DUP to get initial guess = n
        newton_ops.push(StackOp::Opcode("OP_DUP".to_string()));
        // Stack: n guess

        // guess = min(guess, (guess + n/guess) / 2), 256 times.
        for _ in 0..256 {
            // Stack: n guess
            newton_ops.push(StackOp::Over);                               // n guess n
            newton_ops.push(StackOp::Over);                               // n guess n guess
            newton_ops.push(StackOp::Opcode("OP_DIV".to_string()));      // n guess (n/guess)
            newton_ops.push(StackOp::Over);                               // n guess (n/guess) guess
            newton_ops.push(StackOp::Opcode("OP_ADD".to_string()));      // n guess (guess + n/guess)
            newton_ops.push(StackOp::Push(PushValue::Int(BigInt::from(2))));            // n guess (guess + n/guess) 2
            newton_ops.push(StackOp::Opcode("OP_DIV".to_string()));      // n guess next
            newton_ops.push(StackOp::Opcode("OP_MIN".to_string()));      // n min(guess, next)
        }

        // Stack: n guess
        // Drop n, keep guess
        newton_ops.push(StackOp::Opcode("OP_NIP".to_string()));

        self.emit_op(StackOp::If {
            then_ops: newton_ops,
            else_ops: vec![],  // n == 0, result is already 0 on stack,
            then_locs: Vec::new(),
            else_locs: Vec::new(),
        });

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// gcd(a, b): Euclidean algorithm, 256 iterations with conditional OP_IF.
    /// Each iteration: if b != 0 then (b, a % b) else (a, 0)
    /// The script aborts when 256 iterations do not reach b == 0 (F-0049).
    fn lower_gcd(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "gcd requires exactly 2 arguments, got {}",
            args.len()
        );

        let a_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], a_consume);

        let b_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], b_consume);

        self.sm.pop();
        self.sm.pop();

        // Stack: a b
        // Both should be absolute values
        self.emit_op(StackOp::Opcode("OP_ABS".to_string()));
        self.emit_op(StackOp::Swap);
        self.emit_op(StackOp::Opcode("OP_ABS".to_string()));
        self.emit_op(StackOp::Swap);
        // Stack: |a| |b|

        // 256 iterations of Euclidean algorithm
        for _ in 0..256 {
            // Stack: a b
            // Check if b != 0
            self.emit_op(StackOp::Opcode("OP_DUP".to_string()));      // a b b
            self.emit_op(StackOp::Opcode("OP_0NOTEQUAL".to_string())); // a b (b!=0)

            self.emit_op(StackOp::If {
                then_ops: vec![
                    // Stack: a b (b != 0)
                    // Compute a % b, then swap: new a = b, new b = a%b
                    StackOp::Opcode("OP_TUCK".to_string()),            // b a b
                    StackOp::Opcode("OP_MOD".to_string()),             // b (a%b)
                ],
                else_ops: vec![
                    // Stack: a b (b == 0), just keep as-is
                ],
                then_locs: Vec::new(),
                else_locs: Vec::new(),
            });
        }

        // Stack: a b. b != 0 means 256 rounds were not enough, and a is a
        // partial remainder, not the gcd: abort (F-0049).
        self.emit_op(StackOp::Opcode("OP_NOT".to_string()));    // a (b==0)
        self.emit_op(StackOp::Opcode("OP_VERIFY".to_string())); // a

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// divmod(a, b): computes both a/b and a%b, returns a/b (drops a%b).
    /// Stack: a b -> OP_2DUP OP_DIV OP_ROT OP_ROT OP_MOD OP_DROP -> quotient
    fn lower_divmod(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 2,
            "divmod requires exactly 2 arguments, got {}",
            args.len()
        );

        let a_consume = self.operand_consume(&args[0], args, binding_index, last_uses);
        self.bring_to_top(&args[0], a_consume);

        let b_consume = self.operand_consume(&args[1], args, binding_index, last_uses);
        self.bring_to_top(&args[1], b_consume);

        self.sm.pop();
        self.sm.pop();

        // Stack: a b
        self.emit_op(StackOp::Opcode("OP_2DUP".to_string()));         // a b a b
        self.emit_op(StackOp::Opcode("OP_DIV".to_string()));          // a b (a/b)
        self.emit_op(StackOp::Opcode("OP_ROT".to_string()));          // a (a/b) b
        self.emit_op(StackOp::Opcode("OP_ROT".to_string()));          // (a/b) b a
        self.emit_op(StackOp::Opcode("OP_MOD".to_string()));          // (a/b) (a%b) -- wait
        // ROT ROT on a b (a/b): ROT -> b (a/b) a, ROT -> (a/b) a b
        // Then MOD -> (a/b) (a%b)
        // DROP -> (a/b)
        self.emit_op(StackOp::Drop);

        self.sm.push(binding_name);
        self.track_depth();
    }

    /// log2(n): exact floor(log2(n)) for every n > 0; n <= 0 aborts (N-103,
    /// user decision R86). No iteration cap: the bit length is read off the
    /// minimal Script-number encoding.
    ///
    ///   OP_BIN2NUM                              n        (minimal re-encoding)
    ///   OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
    ///   OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
    ///   OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
    ///   OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
    ///   7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
    ///   OP_NIP                                  b + #{c : t >= c}
    ///
    /// t = 0 only as the sign-padding byte, where n's bit length is exactly
    /// 8(s-1). Mirrors `05-stack-lower.ts#lowerLog2`.
    fn lower_log2(
        &mut self,
        binding_name: &str,
        args: &[String],
        binding_index: usize,
        last_uses: &HashMap<String, usize>,
    ) {
        assert!(
            args.len() == 1,
            "log2 requires exactly 1 argument, got {}",
            args.len()
        );

        let n_is_last = self.is_last_use(&args[0], binding_index, last_uses);
        self.bring_to_top(&args[0], n_is_last);

        self.sm.pop();

        let op = |s: &mut Self, code: &str| s.emit_op(StackOp::Opcode(code.to_string()));
        op(self, "OP_BIN2NUM");
        op(self, "OP_DUP");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(0))));
        op(self, "OP_GREATERTHAN");
        op(self, "OP_VERIFY");
        op(self, "OP_SIZE");
        op(self, "OP_1SUB");
        op(self, "OP_TUCK");
        op(self, "OP_SPLIT");
        op(self, "OP_NIP");
        op(self, "OP_BIN2NUM");
        op(self, "OP_SWAP");
        self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(8))));
        op(self, "OP_MUL");
        op(self, "OP_1SUB");
        for c in [1i64, 2, 4, 8, 16, 32, 64] {
            op(self, "OP_OVER");
            self.emit_op(StackOp::Push(PushValue::Int(BigInt::from(c))));
            op(self, "OP_GREATERTHANOREQUAL");
            op(self, "OP_ADD");
        }
        op(self, "OP_NIP");

        self.sm.push(binding_name);
        self.track_depth();
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Lower an ANF program to Stack IR.
/// Private methods are inlined at call sites rather than compiled separately.
/// The constructor is skipped since it's not emitted to Bitcoin Script.
pub fn lower_to_stack(program: &ANFProgram) -> Result<Vec<StackMethod>, crate::refusal::Refusal> {
    // Convert any panic (stack underflow, unknown operator, type mismatch, or a
    // deliberate refusal) into an error return instead of crashing the process
    // — and without the default panic hook printing a crash report first. See
    // `crate::refusal`.
    //
    // R-138: the error carries the location `lower_binding` published for the
    // binding it died on, so the caller can build a located Diagnostic instead
    // of passing `None`.
    crate::refusal::catch_refusal("stack lowering", || lower_to_stack_inner(program)).and_then(
        |inner| {
            inner.map_err(|message| crate::refusal::Refusal {
                message,
                loc: None,
            })
        },
    )
}

/// Refuse a method that uses the array a private method returned.
///
/// An array has no stack slot: only the body that builds it knows the names of its
/// elements. Such a call used to reach checkMultiSig when a temporary of the caller
/// happened to have the name of an array in the helper, which could be another array
/// than the returned one: the wrong keys could sign. A call whose result is ignored
/// is legal.
fn refuse_returned_arrays(program: &ANFProgram, private_methods: &HashMap<String, ANFMethod>) -> Result<(), String> {
    // The private methods whose last binding is an array. Repeated until it
    // stops growing, for a method that returns the result of another one.
    let mut returning: HashSet<&str> = HashSet::new();
    loop {
        let size = returning.len();
        for (name, method) in private_methods {
            if !returning.contains(name.as_str()) && ends_in_array(&method.body, &returning) {
                returning.insert(name);
            }
        }
        if returning.len() == size {
            break;
        }
    }
    if returning.is_empty() {
        return Ok(());
    }

    // N-264: explicit work lists, here and in `ends_in_array`, not recursion.
    // The map is binding -> the private method whose array it is.
    let mut work: Vec<(&str, &[ANFBinding], HashMap<String, &str>)> = program
        .methods
        .iter()
        .rev()
        .filter(|m| m.is_public && m.name != "constructor")
        .map(|m| (m.name.as_str(), m.body.as_slice(), HashMap::new()))
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    while let Some((method, body, mut results)) = work.pop() {
        for b in body {
            if !results.is_empty() {
                if let Some(helper) = collect_refs(&b.value).iter().find_map(|r| results.get(r)) {
                    return Err(format!(
                        "method '{}' uses the array that private method '{}' returns, but the elements of a \
                         returned array are not known at compile time: build the array in the method that uses it",
                        method, helper
                    ));
                }
            }
            results.remove(&b.name);
            match &b.value {
                ANFValue::If { then, else_branch, .. } => {
                    work.push((method, then, results.clone()));
                    work.push((method, else_branch, results.clone()));
                    if let Some(helper) = helper_array_at_end(&b.value, &returning) {
                        results.insert(b.name.clone(), helper);
                    }
                }
                ANFValue::Loop { body, .. } => work.push((method, body, results.clone())),
                ANFValue::MethodCall { method: callee, .. } => {
                    if returning.contains(callee.as_str()) {
                        results.insert(b.name.clone(), callee);
                    }
                    if let Some(m) = private_methods.get(callee) {
                        if seen.insert(callee) {
                            work.push((callee, &m.body, HashMap::new()));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The private method whose array is the value of an arm of `value`, as in
/// `c ? this.mk() : [a, b]`.
fn helper_array_at_end<'a>(value: &'a ANFValue, returning: &HashSet<&str>) -> Option<&'a str> {
    let mut work = vec![value];
    while let Some(next) = work.pop() {
        match next {
            ANFValue::MethodCall { method, .. } if returning.contains(method.as_str()) => return Some(method),
            ANFValue::If { then, else_branch, .. } => {
                work.extend([else_branch, then].into_iter().filter_map(|arm| arm.last()).map(|b| &b.value));
            }
            _ => {}
        }
    }
    None
}

/// Whether the last binding of `body` can be an array; `returning` are the
/// methods that return one.
fn ends_in_array(body: &[ANFBinding], returning: &HashSet<&str>) -> bool {
    /// The first `end` bindings of `body`, which is an arm of the last one of
    /// the scope at index `up`.
    struct Scope<'a> {
        body: &'a [ANFBinding],
        end: usize,
        up: Option<usize>,
    }
    let mut scopes = vec![Scope { body, end: body.len(), up: None }];
    let mut work = vec![0usize];
    let mut seen: HashSet<*const ANFBinding> = HashSet::new();
    while let Some(at) = work.pop() {
        let Scope { body, end, .. } = scopes[at];
        if end == 0 || !seen.insert(&body[end - 1]) {
            continue;
        }
        match &body[end - 1].value {
            ANFValue::ArrayLiteral { .. } => return true,
            ANFValue::MethodCall { method, .. } if returning.contains(method.as_str()) => return true,
            ANFValue::If { then, else_branch, .. } => {
                for arm in [then, else_branch] {
                    work.push(scopes.len());
                    scopes.push(Scope { body: arm, end: arm.len(), up: Some(at) });
                }
            }
            value @ ANFValue::LoadConst { .. } => {
                let Some(target) = ref_target(value) else { continue };
                let mut scope = Some(at);
                while let Some(s) = scope {
                    let Scope { body, end, up } = scopes[s];
                    if let Some(i) = body[..end - 1].iter().rposition(|b| b.name == target) {
                        work.push(scopes.len());
                        scopes.push(Scope { body, end: i + 1, up });
                        break;
                    }
                    scope = up;
                }
            }
            _ => {}
        }
    }
    false
}

fn lower_to_stack_inner(program: &ANFProgram) -> Result<Vec<StackMethod>, String> {
    // Build map of private methods for inlining
    let mut private_methods: HashMap<String, ANFMethod> = HashMap::new();
    for method in &program.methods {
        if !method.is_public && method.name != "constructor" {
            private_methods.insert(method.name.clone(), method.clone());
        }
    }
    refuse_returned_arrays(program, &private_methods)?;

    let mut methods = Vec::new();

    // R-010 / CL-BUG-091: OP_CODESEPARATOR placement is a CONTRACT-level
    // decision, taken before any method is lowered.
    //
    //   * If any method authenticates a `_codePart` witness, the contract gets a
    //     single separator at offset 1 of the locking script (emitted by `emit`)
    //     and NO per-method ones, so `scriptCode` spans the whole script and
    //     every byte of `_codePart` is recoverable from it.
    //   * Otherwise nothing needs authenticating, and each `checkPreimage` keeps
    //     its own separator at the method's entry — the pre-R-010 layout, which
    //     keeps the preimage small and, for a stateless contract, keeps a user
    //     `checkSig` on the near side of the separator where the SDK's signing
    //     path expects it.
    //
    // The two schemes are never mixed: a per-method separator emitted after the
    // script-level one would win and re-narrow `scriptCode`.
    let script_level_code_separator = program.methods.iter().any(|m| {
        (m.name == "constructor" || m.is_public)
            && compute_uses_code_part(m, &program.properties, &private_methods)
    });

    for method in &program.methods {
        // Skip constructor and private methods
        if method.name == "constructor" || (!method.is_public && method.name != "constructor") {
            continue;
        }
        let sm = lower_method_with_private_methods(
            method,
            &program.properties,
            &private_methods,
            script_level_code_separator,
        )?;
        methods.push(sm);
    }

    pin_code_part_length(&mut methods, &program.properties);

    Ok(methods)
}

/// Baked value width, in bytes, of every fixed-size constructor-arg type.
/// Mirrors the `raw`-encoded entries of the shared `STATE_FIELD_WIDTHS` table.
pub(crate) fn constructor_slot_value_bytes(prop_type: &str) -> Option<i64> {
    match prop_type {
        "PubKey" => Some(33),
        "Sha256" => Some(32),
        "Addr" | "Ripemd160" => Some(20),
        "Point" | "P256Point" => Some(64),
        "P384Point" => Some(96),
        _ => None,
    }
}

/// Byte length of the push header `encodePushData` puts in front of an N-byte
/// payload: the length byte itself up to 75, then OP_PUSHDATA1 / 2 / 4.
fn push_header_len(value_bytes: i64) -> i64 {
    if value_bytes <= 75 {
        1
    } else if value_bytes <= 0xff {
        2
    } else if value_bytes <= 0xffff {
        3
    } else {
        5
    }
}

/// Deploy-time byte GROWTH of the single OP_0 placeholder a constructor slot of
/// this type occupies in the template, or `None` when the type has no
/// compile-time width.
///
/// Mirrors the SDK's `encodeArg`: a fixed-size data type bakes as
/// `<push header><N value bytes>` over a 1-byte placeholder, so it grows the
/// script by `push_header_len(N) + N - 1`.
///
/// The header is NOT always one byte, and this function used to assume it was.
/// `P384Point` is 96 bytes — past the 75-byte direct-push ceiling — so the SDK
/// bakes it through OP_PUSHDATA1 as `4c 60 || <96>` and it grows the script by
/// 97, not 96. Under-counting by one emits an `exact` pin one byte short, and
/// every honest spend of such a contract fails OP_VERIFY with the funds already
/// locked. Deriving the header from the width keeps the next type above 75
/// bytes from repeating that silently.
///
/// A boolean bakes as a single OP_TRUE/OP_0 opcode, the same width as the
/// placeholder, so it grows the script by nothing. `bigint` (minimally-encoded
/// Script number) and `ByteString` (arbitrary-length data push) depend on the
/// VALUE, which the compiler never sees — those return `None`, and the pin's
/// length field becomes a deploy-time `codePartLenSlots` entry (N-051).
fn constructor_slot_growth(prop_type: &str) -> Option<i64> {
    if prop_type == "boolean" {
        return Some(0);
    }
    let value_bytes = constructor_slot_value_bytes(prop_type)?;
    Some(push_header_len(value_bytes) + value_bytes - 1)
}

/// Collect every `Placeholder` param index and note whether any
/// `VerifyCodePartLen` pin is present, recursing into if/else branches.
///
/// N-264: pre-order on an explicit stack — inlined private methods nest D*K
/// if-ops here, too deep to recurse on.
fn collect_code_part_len_inputs(ops: &[StackOp], placeholders: &mut Vec<usize>, has_pin: &mut bool) {
    let mut stack: Vec<std::slice::Iter<'_, StackOp>> = vec![ops.iter()];
    while let Some(iter) = stack.last_mut() {
        let Some(op) = iter.next() else {
            stack.pop();
            continue;
        };
        match op {
            StackOp::If { then_ops, else_ops, .. } => {
                stack.push(else_ops.iter());
                stack.push(then_ops.iter());
            }
            StackOp::Placeholder { param_index, .. } => placeholders.push(*param_index),
            StackOp::VerifyCodePartLen { .. } => *has_pin = true,
            _ => {}
        }
    }
}

/// Write the resolved `delta` / `exact` onto every `VerifyCodePartLen` op.
/// N-264: on an explicit work list (every op gets the same values, so the
/// visiting order is immaterial).
fn assign_code_part_len(ops: &mut [StackOp], new_delta: i64, new_exact: bool) {
    let mut work: Vec<&mut [StackOp]> = vec![ops];
    while let Some(list) = work.pop() {
        for op in list.iter_mut() {
            match op {
                StackOp::If { then_ops, else_ops, .. } => {
                    work.push(else_ops);
                    work.push(then_ops);
                }
                StackOp::VerifyCodePartLen { delta, exact } => {
                    *delta = new_delta;
                    *exact = new_exact;
                }
                _ => {}
            }
        }
    }
}

/// R-095 — resolve `delta` / `exact` on every `VerifyCodePartLen` op.
///
/// A constructor slot exists only where a property is actually LOADED, and a
/// method is lowered before the methods after it, so no single method knows the
/// contract's full placeholder set. This runs once the whole program is lowered
/// and counts the placeholders that were really emitted, so an unused readonly
/// property contributes nothing — over-counting would inflate the pin and make
/// every honest spend unspendable.
///
/// The `constructor` StackMethod is skipped because `emit` never writes it, so
/// the placeholders it carries never become deploy-time slots. (Rust's
/// `lower_to_stack_inner` already drops the constructor before this point; the
/// filter mirrors `emit`'s own so the two can never drift.)
fn pin_code_part_length(methods: &mut [StackMethod], properties: &[ANFProperty]) {
    let mut placeholders: Vec<usize> = Vec::new();
    let mut has_pin = false;
    for m in methods.iter() {
        if m.name == "constructor" {
            continue;
        }
        collect_code_part_len_inputs(&m.ops, &mut placeholders, &mut has_pin);
    }
    if !has_pin {
        return;
    }

    // Matches the paramIndex space `ctor_param_index_or_panic` assigns.
    let ctor_props: Vec<&ANFProperty> = properties
        .iter()
        .filter(|p| p.initial_value.is_none())
        .collect();

    let mut delta: i64 = 0;
    let mut exact = true;
    for param_index in placeholders {
        let prop_type = ctor_props
            .get(param_index)
            .map(|p| p.prop_type.as_str())
            .unwrap_or("");
        match constructor_slot_growth(prop_type) {
            // No compile-time width. Growth is never negative, so the running
            // sum is a lower bound — not the deployed length, which the SDK
            // patches into the pin's `codePartLenSlots` field (N-051).
            None => exact = false,
            Some(growth) => delta += growth,
        }
    }

    for m in methods.iter_mut() {
        if m.name == "constructor" {
            continue;
        }
        assign_code_part_len(&mut m.ops, delta, exact);
    }
}

/// Check whether a method's body contains a CheckPreimage binding,
/// recursing through if/loop branches and into private-method bodies.
/// If found, the unlocking script will push an implicit <sig>
/// parameter before all declared parameters (OP_PUSH_TX pattern).
/// Recursion is the 2026-04-30 audit finding F7 fix.
fn method_uses_check_preimage(
    bindings: &[ANFBinding],
    private_methods: Option<&HashMap<String, ANFMethod>>,
) -> bool {
    some_reachable_binding(bindings, private_methods, |v| matches!(v, ANFValue::CheckPreimage { .. }))
}

/// True when `pred` holds for some binding reachable from `bindings` through
/// if arms, loop bodies and (when `private_methods` is given) the bodies of
/// called private methods, each visited once. N-264: an explicit work list,
/// not recursion — a chain of D helpers each calling the next under K nested
/// ifs is D*K levels deep through those edges. Same answer as the recursive
/// walk, which shared one `seen` set across the whole search.
fn some_reachable_binding(
    bindings: &[ANFBinding],
    private_methods: Option<&HashMap<String, ANFMethod>>,
    pred: impl Fn(&ANFValue) -> bool,
) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let mut work: Vec<&[ANFBinding]> = vec![bindings];
    while let Some(list) = work.pop() {
        for b in list {
            if pred(&b.value) {
                return true;
            }
            match &b.value {
                ANFValue::If { then, else_branch, .. } => {
                    work.push(else_branch);
                    work.push(then);
                }
                ANFValue::Loop { body, .. } => work.push(body),
                ANFValue::MethodCall { method, .. } => {
                    if let Some(target) = private_methods.and_then(|privs| privs.get(method)) {
                        if seen.insert(target.name.clone()) {
                            work.push(&target.body);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// N-055: the one diagnostic all seven tiers give an `--ir` program whose
/// `method_call` reaches a private method holding an output intrinsic. The
/// source frontend inlines such helpers before ANF, so the intrinsic always
/// sits in the public method; `--ir` has no delegation support.
const IR_OUTPUT_DELEGATION_ERROR: &str = "output intrinsics must be called from the public method or an inlined helper; --ir method_call delegation is not supported";

/// True if `bindings`, at any `if` / `loop` depth, hold an output intrinsic.
fn contains_output_intrinsic(bindings: &[ANFBinding]) -> bool {
    bindings.iter().any(|b| match &b.value {
        ANFValue::AddOutput { .. } | ANFValue::AddRawOutput { .. } | ANFValue::AddDataOutput { .. } => true,
        ANFValue::If { then, else_branch, .. } => {
            contains_output_intrinsic(then) || contains_output_intrinsic(else_branch)
        }
        ANFValue::Loop { body, .. } => contains_output_intrinsic(body),
        _ => false,
    })
}

/// Check whether a method has add_output, add_raw_output, or computeStateOutput/
/// computeStateOutputHash calls (recursively). Only methods that construct
/// continuation outputs need the _codePart implicit parameter.
fn method_uses_code_part(bindings: &[ANFBinding]) -> bool {
    bindings.iter().any(|b| match &b.value {
        // R-287: `AddDataOutput` belongs here too. The five non-TS/Rust tiers
        // already listed it; from source the omission was invisible because
        // `continuation_shape` makes `has_data_output` imply a continuation,
        // so the `computeStateOutput` arm below always fired first. The `--ir`
        // front door carries no such coupling, and an ANF program whose only
        // trigger is a data output compiled to a different script here than in
        // Go / Python / Ruby / Java / Zig.
        ANFValue::AddOutput { .. }
        | ANFValue::AddRawOutput { .. }
        | ANFValue::AddDataOutput { .. } => true,
        ANFValue::Call { func, .. } if func == "computeStateOutput" || func == "computeStateOutputHash" => true,
        ANFValue::If { then, else_branch, .. } => method_uses_code_part(then) || method_uses_code_part(else_branch),
        ANFValue::Loop { body, .. } => method_uses_code_part(body),
        _ => false,
    })
}

/// Whether a method READS a mutable variable-length (ByteString) state field's
/// value (via `load_prop`), recursing into branches and loops. Issue #100: such
/// a terminal method needs `_codePart` for the preimage-relative state offset.
/// A method that only reads readonly fields (baked into the locking script) or
/// fixed-size mutable fields does NOT need `_codePart` — narrowing to the live
/// var-length read avoids over-provisioning (e.g. MessageBoard.burn reads only
/// the readonly owner and must keep its original terminal codegen).
/// Also recurses into private-method bodies (deep-review finding C18): private
/// methods are inlined into the caller's stack context, so a read that only
/// happens inside a private helper still needs `_codePart` in the public entry.
fn method_reads_var_len_state(
    bindings: &[ANFBinding],
    var_len_props: &std::collections::HashSet<String>,
    private_methods: Option<&HashMap<String, ANFMethod>>,
) -> bool {
    some_reachable_binding(bindings, private_methods, |v| {
        matches!(v, ANFValue::LoadProp { name, .. } if var_len_props.contains(name))
            // F-0048: getStateScript() reads every mutable property.
            || (!var_len_props.is_empty() && is_get_state_script(v))
    })
}

/// True for a `this.getStateScript()` binding, in either ANF spelling.
fn is_get_state_script(v: &ANFValue) -> bool {
    matches!(v, ANFValue::GetStateScript {})
        || matches!(v, ANFValue::MethodCall { method, .. } if method == "getStateScript")
}

/// F-0048: add to `reads` every mutable property `bindings` read, at any
/// if / loop depth and through private helpers: a load_prop reads its
/// property, a getStateScript() reads every mutable property.
fn state_reads_in(
    bindings: &[ANFBinding],
    properties: &[ANFProperty],
    private_methods: &HashMap<String, ANFMethod>,
    reads: &mut HashSet<String>,
) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut work: Vec<&[ANFBinding]> = vec![bindings];
    while let Some(list) = work.pop() {
        for b in list {
            if is_get_state_script(&b.value) {
                for p in properties.iter().filter(|p| !p.readonly) {
                    reads.insert(p.name.clone());
                }
            } else if let ANFValue::LoadProp { name, .. } = &b.value {
                if properties.iter().any(|p| !p.readonly && &p.name == name) {
                    reads.insert(name.clone());
                }
            }
            match &b.value {
                ANFValue::If { then, else_branch, .. } => {
                    work.push(else_branch);
                    work.push(then);
                }
                ANFValue::Loop { body, .. } => work.push(body),
                ANFValue::MethodCall { method, .. } => {
                    if let Some(target) = private_methods.get(method) {
                        if seen.insert(target.name.clone()) {
                            work.push(&target.body);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// F-0048: which mutable-property slots each `getStateScript()` may CONSUME.
/// Recorded only for a call in the method body or an `if` arm of it (any
/// depth): there "later" is well defined, and a property no later binding
/// reads (`read_after` carries what the enclosing scopes read after the arm)
/// is consumed exactly as before. A call in a loop body runs again on the
/// next iteration and a call in a private helper can be inlined at several
/// sites, so those are not recorded and copy every slot; the leftover slots
/// are removed by the method's final cleanup.
fn record_consumable_state_props(
    bindings: &[ANFBinding],
    read_after: &HashSet<String>,
    properties: &[ANFProperty],
    private_methods: &HashMap<String, ANFMethod>,
    out: &mut HashMap<*const ANFValue, HashSet<String>>,
) {
    let mut after = read_after.clone();
    for b in bindings.iter().rev() {
        if is_get_state_script(&b.value) {
            let consumable = properties
                .iter()
                .filter(|p| !p.readonly && !after.contains(&p.name))
                .map(|p| p.name.clone())
                .collect();
            out.insert(&b.value as *const ANFValue, consumable);
        } else if let ANFValue::If { then, else_branch, .. } = &b.value {
            record_consumable_state_props(then, &after, properties, private_methods, out);
            record_consumable_state_props(else_branch, &after, properties, private_methods, out);
        }
        state_reads_in(std::slice::from_ref(b), properties, private_methods, &mut after);
    }
}

/// Whether a method's unlocking script carries the `_codePart` implicit
/// parameter: it verifies a preimage AND either builds a continuation output or
/// reads variable-length state (issue #100).
///
/// Hoisted out of `lower_method_with_private_methods` because R-010 needs the
/// answer for EVERY method before lowering ANY of them — OP_CODESEPARATOR
/// placement is a contract-level decision (see `lower_to_stack_inner`).
fn compute_uses_code_part(
    method: &ANFMethod,
    properties: &[ANFProperty],
    private_methods: &HashMap<String, ANFMethod>,
) -> bool {
    if !method_uses_check_preimage(&method.body, Some(private_methods)) {
        return false;
    }
    // This predicate MUST agree with the branch `lower_deserialize_state`
    // actually takes, and that branch keys off a CONTRACT-level fact:
    // `has_variable_length` — does ANY mutable property carry a push-data
    // length prefix. When one does, the state section can only be located via
    // the `_codePart`-relative offset, so the WHOLE deserialization is gated on
    // `_codePart`; without it the pass hits its `!self.sm.has("_codePart")`
    // shortcut, pushes NO mutable property, and every `load_prop` falls through
    // to the DEPLOY-TIME constructor placeholder instead of the live on-chain
    // value.
    //
    // Two narrower versions of this question have already been wrong here:
    //   R-015 (CL-BUG-138) asked the wrong TYPE question — "is it literally
    //   ByteString" rather than what `is_variable_length_state_type` says.
    //   R-074 asked the wrong SCOPE question — "does this method read a
    //   var-length property", when reading the fixed-size SIBLING of one is
    //   just as gated. A terminal read of a `bigint` next to a `ByteString`
    //   authorised against the deploy-time value forever.
    // So ask the deserializer's own question: if the contract has var-length
    // state, EVERY mutable-property read needs `_codePart`.
    let has_var_len = properties
        .iter()
        .any(|p| !p.readonly && is_variable_length_state_type(&p.prop_type));
    let reads_need_code_part: HashSet<String> = if has_var_len {
        properties
            .iter()
            .filter(|p| !p.readonly)
            .map(|p| p.name.clone())
            .collect()
    } else {
        HashSet::new()
    };
    method_uses_code_part(&method.body)
        || method_reads_var_len_state(&method.body, &reads_need_code_part, Some(private_methods))
}

fn lower_method_with_private_methods(
    method: &ANFMethod,
    properties: &[ANFProperty],
    private_methods: &HashMap<String, ANFMethod>,
    script_level_code_separator: bool,
) -> Result<StackMethod, String> {
    let mut param_names: Vec<String> = method.params.iter().map(|p| p.name.clone()).collect();

    // If the method uses checkPreimage, the unlocking script pushes implicit
    // params before all declared parameters (OP_PUSH_TX pattern).
    // _codePart: full code script (locking script minus state) as ByteString.
    // (BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
    // preimage — see lower_check_preimage — so NO _opPushTxSig witness item is
    // pushed. The unlocking script provides only the preimage.)
    // _codePart is needed for continuation builders (add_output/add_raw_output)
    // OR when the method reads a mutable variable-length (ByteString) state
    // field — the deserialization needs it for the preimage-relative offset
    // (issue #100).
    // (The var-length property set itself lives in `compute_uses_code_part`,
    // which R-010 hoisted out of this function; the copy that used to sit here
    // was dead and, being a second hand-maintained copy of the type list, was
    // the R-015 divergence waiting to happen again.)
    let uses_code_part = compute_uses_code_part(method, properties, private_methods);
    if uses_code_part {
        param_names.insert(0, "_codePart".to_string());
    }

    let mut ctx = LoweringContext::new(&param_names, properties);
    ctx.slots_read_by_position = pops_slots(method, private_methods);
    ctx.private_methods = std::rc::Rc::new(private_methods.clone());
    // R-010: when `emit` places the script-level separator, `lower_check_preimage`
    // must NOT emit a per-method one — a later separator would win and re-narrow
    // `scriptCode`, undoing the `_codePart` authentication.
    ctx.script_level_code_separator = script_level_code_separator;

    // W3 / BoolBamboozle: a public method's `boolean` parameters arrive from
    // the unlocking script as arbitrary bytes. Pin each of them to the ABI
    // domain {empty, 0x01} before a single body opcode runs — see
    // `emit_boolean_param_gate`. Constructor args are baked into the locking
    // script by the assembler, never pushed by a spender, so only public
    // methods need the gate.
    //
    // #180 / #213: likewise pin each fixed-width parameter to its declared
    // width (see `emit_fixed_width_param_gate` / `param_needs_width_gate`).
    // One loop, in declaration order, so every tier and the Lean model agree
    // on the order.
    if method.is_public {
        for p in &method.params {
            if p.param_type == "boolean" {
                ctx.emit_boolean_param_gate(&p.name);
            } else if param_needs_width_gate(&p.name, &p.param_type, method, private_methods) {
                ctx.emit_fixed_width_param_gate(&p.name, &p.param_type);
            }
        }
    }

    // Pass terminal_assert=true for public methods so the last assert leaves
    // its value on the stack (Bitcoin Script requires a truthy top-of-stack).
    // F-0048: only a method holding a recordable call pays for the walk
    // (helpers are not searched: a call there is never recorded).
    if some_reachable_binding(&method.body, None, is_get_state_script) {
        let mut consumable = HashMap::new();
        record_consumable_state_props(&method.body, &HashSet::new(), properties, private_methods, &mut consumable);
        ctx.gss_consumable = std::rc::Rc::new(consumable);
    }
    ctx.lower_bindings_in(&method.body, method.is_public, private_methods);

    // Clean up excess stack items below the top-of-stack boolean (CLEANSTACK).
    // Excess items can come from deserialize_state (stateful methods reading
    // mutable fields) or from readonly-field-binding patterns in all-readonly
    // terminal methods. The depth>1 guard keeps this a no-op for already-clean
    // methods.
    if method.is_public && ctx.sm.depth() > 1 {
        let excess = ctx.sm.depth() - 1;
        for _ in 0..excess {
            ctx.emit_op(StackOp::Nip);
            ctx.sm.remove_at_depth(1);
        }
    }

    if ctx.max_depth > MAX_STACK_DEPTH {
        return Err(format!(
            "method '{}' exceeds maximum stack depth of {} (actual: {}). Simplify the contract logic.",
            method.name, MAX_STACK_DEPTH, ctx.max_depth
        ));
    }

    Ok(StackMethod {
        name: method.name.clone(),
        source_locs: ctx.source_locs,
        ops: ctx.ops,
        max_stack_depth: ctx.max_depth,
        uses_code_part,
        needs_code_separator: script_level_code_separator,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode a hex string into bytes, STRICTLY.
///
/// N-132: the length check was already here, but each pair was then decoded
/// with `u8::from_str_radix(..).unwrap_or(0)` — so a pair that is not hex
/// became `0x00` and the function could not fail. Measured on a property's
/// `initialValue`, where the two callers are: `"zz"` pushed `0x00` and
/// `"1.5n"` pushed `0x0000`, while go, python, zig and java all refused both.
/// Bytes in a locking script that the IR did not contain, arrived at by a
/// decoder with no failure mode — the same shape as the float boundary
/// (N-131), in the one decoder nobody audited because a bad hex string looks
/// obviously bad.
///
/// Panicking rather than returning `Result` matches the length check directly
/// above and the rest of this pass: `compile_from_ir_str` wraps stack lowering
/// in `catch_unwind`, so the refusal reaches the CLI as `Compilation error:
/// stack lowering: …` and exit 1, exactly as the odd-length case already did.
fn hex_to_bytes(hex_str: &str) -> Vec<u8> {
    // F-268 / CL-BUG-049: this used to index with `&hex_str[i..i + 2]`, a
    // byte-range slice into a `str`. `hex_str.len()` is already a BYTE
    // count (same value as `hex_str.as_bytes().len()`), so the length check
    // above was never the problem — but a non-ASCII byte in the input can
    // still put `i` or `i + 2` in the middle of a multi-byte UTF-8 character,
    // and slicing a `str` (unlike a `[u8]`) panics on an off-boundary index
    // instead of just returning unexpected bytes. Working on `as_bytes()`
    // directly removes the UTF-8 validity constraint entirely: every `u8` is
    // a valid input, so indexing is always safe, and a non-hex-digit byte
    // (which includes every UTF-8 continuation byte) is rejected by
    // `to_digit(16)` exactly as it already was for ASCII non-hex bytes.
    let bytes = hex_str.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    assert!(
        bytes.len() % 2 == 0,
        "invalid hex string length: {}",
        bytes.len()
    );
    bytes
        .chunks_exact(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16);
            let lo = (pair[1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => ((h as u8) << 4) | (l as u8),
                _ => panic!("invalid hex string: {hex_str}"),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ANFBinding, ANFMethod, ANFParam, ANFProgram, ANFProperty, ANFValue};

    /// Build a minimal P2PKH IR program for testing stack lowering.
    fn p2pkh_program() -> ANFProgram {
        ANFProgram {
            contract_name: "P2PKH".to_string(),
            parent_class: String::new(),
            properties: vec![ANFProperty {
                name: "pubKeyHash".to_string(),
                prop_type: "Addr".to_string(),
                readonly: true,
                initial_value: None,
                synthetic_array_chain: None,
            }],
            methods: vec![ANFMethod {
                name: "unlock".to_string(),
                params: vec![
                    ANFParam {
                        name: "sig".to_string(),
                        param_type: "Sig".to_string(),
                    },
                    ANFParam {
                        name: "pubKey".to_string(),
                        param_type: "PubKey".to_string(),
                    },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam {
                            name: "sig".to_string(),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::LoadParam {
                            name: "pubKey".to_string(),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadProp {
                            name: "pubKeyHash".to_string(),
                            preserve: false,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::Call {
                            func: "hash160".to_string(),
                            args: vec!["t1".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::BinOp {
                            op: "===".to_string(),
                            left: "t3".to_string(),
                            right: "t2".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t5".to_string(),
                        value: ANFValue::Assert { value: "t4".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t6".to_string(),
                        value: ANFValue::Call {
                            func: "checkSig".to_string(),
                            args: vec!["t0".to_string(), "t1".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t7".to_string(),
                        value: ANFValue::Assert { value: "t6".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        }
    }

    #[test]
    fn test_p2pkh_stack_lowering_produces_placeholder_ops() {
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].name, "unlock");

        // There should be at least one Placeholder op (for the pubKeyHash property)
        let has_placeholder = methods[0].ops.iter().any(|op| {
            matches!(op, StackOp::Placeholder { .. })
        });
        assert!(
            has_placeholder,
            "P2PKH should have Placeholder ops for constructor params, ops: {:?}",
            methods[0].ops
        );
    }

    #[test]
    fn test_placeholder_has_correct_param_index() {
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        // Find the Placeholder op and check its param_index
        let placeholders: Vec<&StackOp> = methods[0]
            .ops
            .iter()
            .filter(|op| matches!(op, StackOp::Placeholder { .. }))
            .collect();

        assert!(
            !placeholders.is_empty(),
            "should have at least one Placeholder"
        );

        // pubKeyHash is the only property at index 0
        if let StackOp::Placeholder {
            param_index,
            param_name,
        } = placeholders[0]
        {
            assert_eq!(*param_index, 0);
            assert_eq!(param_name, "pubKeyHash");
        } else {
            panic!("expected Placeholder op");
        }
    }

    #[test]
    fn test_with_initial_values_no_placeholder_ops() {
        let mut program = p2pkh_program();
        // Set an initial value for the property -- this bakes it in
        program.properties[0].initial_value =
            Some(serde_json::Value::String("aabbccdd".to_string()));

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let has_placeholder = methods[0].ops.iter().any(|op| {
            matches!(op, StackOp::Placeholder { .. })
        });
        assert!(
            !has_placeholder,
            "with initial values, there should be no Placeholder ops"
        );
    }

    #[test]
    fn test_stack_lowering_produces_standard_opcodes() {
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        // Collect all Opcode strings
        let opcodes: Vec<&str> = methods[0]
            .ops
            .iter()
            .filter_map(|op| match op {
                StackOp::Opcode(code) => Some(code.as_str()),
                _ => None,
            })
            .collect();

        // P2PKH should contain OP_HASH160, OP_NUMEQUAL (from ===), OP_VERIFY, OP_CHECKSIG
        assert!(
            opcodes.contains(&"OP_HASH160"),
            "expected OP_HASH160 in opcodes: {:?}",
            opcodes
        );
        assert!(
            opcodes.contains(&"OP_CHECKSIG"),
            "expected OP_CHECKSIG in opcodes: {:?}",
            opcodes
        );
    }

    #[test]
    fn test_max_stack_depth_is_tracked() {
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        assert!(
            methods[0].max_stack_depth > 0,
            "max_stack_depth should be > 0"
        );
        // P2PKH has 2 params + some intermediates, so depth should be reasonable
        assert!(
            methods[0].max_stack_depth <= 10,
            "max_stack_depth should be reasonable for P2PKH, got: {}",
            methods[0].max_stack_depth
        );
    }

    // -----------------------------------------------------------------------
    // Helper: collect all opcodes from a StackOp list (including inside If)
    // -----------------------------------------------------------------------

    fn collect_all_opcodes(ops: &[StackOp]) -> Vec<String> {
        let mut result = Vec::new();
        for op in ops {
            match op {
                StackOp::Opcode(code) => result.push(code.clone()),
                StackOp::If { then_ops, else_ops, .. } => {
                    result.push("OP_IF".to_string());
                    result.extend(collect_all_opcodes(then_ops));
                    result.push("OP_ELSE".to_string());
                    result.extend(collect_all_opcodes(else_ops));
                    result.push("OP_ENDIF".to_string());
                }
                StackOp::Push(PushValue::Int(n)) => {
                    result.push(format!("PUSH({})", n));
                }
                StackOp::Drop => result.push("OP_DROP".to_string()),
                StackOp::Swap => result.push("OP_SWAP".to_string()),
                StackOp::Dup => result.push("OP_DUP".to_string()),
                StackOp::Over => result.push("OP_OVER".to_string()),
                StackOp::Rot => result.push("OP_ROT".to_string()),
                StackOp::Nip => result.push("OP_NIP".to_string()),
                _ => {}
            }
        }
        result
    }

    fn collect_opcodes_in_if_branches(ops: &[StackOp]) -> (Vec<String>, Vec<String>) {
        for op in ops {
            if let StackOp::If { then_ops, else_ops, .. } = op {
                return (collect_all_opcodes(then_ops), collect_all_opcodes(else_ops));
            }
        }
        (vec![], vec![])
    }

    // -----------------------------------------------------------------------
    // Fix #1: extractOutputHash offset must be 40, not 44
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_output_hash_uses_offset_40() {
        // Build a stateful contract that calls extractOutputHash on a preimage
        let program = ANFProgram {
            contract_name: "TestExtract".to_string(),
            parent_class: String::new(),
            properties: vec![ANFProperty {
                name: "val".to_string(),
                prop_type: "bigint".to_string(),
                readonly: false,
                initial_value: Some(serde_json::Value::Number(serde_json::Number::from(0))),
                synthetic_array_chain: None,
            }],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "preimage".to_string(), param_type: "SigHashPreimage".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "preimage".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "extractOutputHash".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst { value: serde_json::Value::Bool(true) },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // The offset 40 should appear as PUSH(40), not PUSH(44)
        assert!(
            opcodes.contains(&"PUSH(40)".to_string()),
            "extractOutputHash should use offset 40 (BIP-143 hashOutputs starts at size-40), ops: {:?}",
            opcodes
        );
        assert!(
            !opcodes.contains(&"PUSH(44)".to_string()),
            "extractOutputHash should NOT use offset 44, ops: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Fix #3: Terminal-if propagation
    // -----------------------------------------------------------------------

    #[test]
    fn test_terminal_if_propagates_terminal_assert() {
        // A public method ending with if/else where both branches have asserts.
        // The terminal asserts in both branches should NOT emit OP_VERIFY.
        let program = ANFProgram {
            contract_name: "TerminalIf".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "mode".to_string(), param_type: "boolean".to_string() },
                    ANFParam { name: "x".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "mode".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::LoadParam { name: "x".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::If {
                            cond: "t0".to_string(),
                            then: vec![
                                ANFBinding {
                                    name: "t3".to_string(),
                                    value: ANFValue::LoadConst {
                                        value: serde_json::Value::Number(serde_json::Number::from(10)),
                                    },
                                    source_loc: None,
                                },
                                ANFBinding {
                                    name: "t4".to_string(),
                                    value: ANFValue::BinOp {
                                        op: ">".to_string(),
                                        left: "t1".to_string(),
                                        right: "t3".to_string(),
                                        result_type: None,
                                    },
                                    source_loc: None,
                                },
                                ANFBinding {
                                    name: "t5".to_string(),
                                    value: ANFValue::Assert { value: "t4".to_string(), is_auto_injected_state_check: false },
                                    source_loc: None,
                                },
                            ],
                            else_branch: vec![
                                ANFBinding {
                                    name: "t6".to_string(),
                                    value: ANFValue::LoadConst {
                                        value: serde_json::Value::Number(serde_json::Number::from(5)),
                                    },
                                    source_loc: None,
                                },
                                ANFBinding {
                                    name: "t7".to_string(),
                                    value: ANFValue::BinOp {
                                        op: ">".to_string(),
                                        left: "t1".to_string(),
                                        right: "t6".to_string(),
                                        result_type: None,
                                    },
                                    source_loc: None,
                                },
                                ANFBinding {
                                    name: "t8".to_string(),
                                    value: ANFValue::Assert { value: "t7".to_string(), is_auto_injected_state_check: false },
                                    source_loc: None,
                                },
                            ],
                            results: Vec::new(),
                        },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        // Get the opcodes inside the if branches
        let (then_opcodes, else_opcodes) = collect_opcodes_in_if_branches(&methods[0].ops);

        // Neither branch should contain OP_VERIFY — the asserts are terminal
        assert!(
            !then_opcodes.contains(&"OP_VERIFY".to_string()),
            "then branch should not contain OP_VERIFY (terminal assert), got: {:?}",
            then_opcodes
        );
        assert!(
            !else_opcodes.contains(&"OP_VERIFY".to_string()),
            "else branch should not contain OP_VERIFY (terminal assert), got: {:?}",
            else_opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Fix #8: pack/unpack/toByteString builtins
    // -----------------------------------------------------------------------

    #[test]
    fn test_unpack_emits_bin2num() {
        let program = ANFProgram {
            contract_name: "TestUnpack".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "data".to_string(), param_type: "ByteString".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "data".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "unpack".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Number(serde_json::Number::from(42)),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::BinOp {
                            op: "===".to_string(),
                            left: "t1".to_string(),
                            right: "t2".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::Assert { value: "t3".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);
        assert!(
            opcodes.contains(&"OP_BIN2NUM".to_string()),
            "unpack should emit OP_BIN2NUM, got: {:?}",
            opcodes
        );
    }

    #[test]
    fn test_pack_emits_minimal_encoding() {
        let program = ANFProgram {
            contract_name: "TestPack".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "x".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "x".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "pack".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Bool(true),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);
        // #320: pack is the minimal script-number encoding, not a cast.
        assert!(
            opcodes.windows(3).any(|w| w == ["OP_BIN2NUM", "OP_SIZE", "OP_NUM2BIN"]),
            "pack should emit OP_BIN2NUM OP_SIZE OP_NUM2BIN, got: {:?}",
            opcodes
        );
    }

    #[test]
    fn test_to_byte_string_is_noop() {
        let program = ANFProgram {
            contract_name: "TestToByteString".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "x".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "x".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "toByteString".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Bool(true),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);
        // toByteString should NOT emit any conversion opcode — just pass through
        assert!(
            !opcodes.contains(&"OP_BIN2NUM".to_string()),
            "toByteString should not emit OP_BIN2NUM, got: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Fix #25: sqrt(0) guard
    // -----------------------------------------------------------------------

    #[test]
    fn test_sqrt_has_zero_guard() {
        let program = ANFProgram {
            contract_name: "TestSqrt".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "n".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "n".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "sqrt".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Number(serde_json::Number::from(0)),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::BinOp {
                            op: ">=".to_string(),
                            left: "t1".to_string(),
                            right: "t2".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::Assert { value: "t3".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // The sqrt implementation should have OP_DUP followed by OP_IF (the zero guard).
        // The DUP duplicates n, then IF checks if n != 0 before Newton iteration.
        let dup_idx = opcodes.iter().position(|o| o == "OP_DUP");
        let if_idx = opcodes.iter().position(|o| o == "OP_IF");

        assert!(
            dup_idx.is_some() && if_idx.is_some(),
            "sqrt should have OP_DUP and OP_IF for zero guard, got: {:?}",
            opcodes
        );
        assert!(
            dup_idx.unwrap() < if_idx.unwrap(),
            "OP_DUP should come before OP_IF in sqrt zero guard, got: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Fix #28: Loop cleanup of unused iteration variables
    // -----------------------------------------------------------------------

    #[test]
    fn test_loop_cleans_up_unused_iter_var() {
        // A loop whose body has only asserts (which consume stack values).
        // After the body, the iter var ends up on top of the stack (depth 0),
        // so it should be dropped. The TS reference does this cleanup.
        let program = ANFProgram {
            contract_name: "TestLoopCleanup".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "x".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "x".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t_loop".to_string(),
                        value: ANFValue::Loop {
                            count: 3,
                            start: serde_json::json!(0),
                            step: 1,
                            body: vec![
                                // Body uses x but not iter var __i, and asserts consume
                                ANFBinding {
                                    name: "t1".to_string(),
                                    value: ANFValue::LoadParam { name: "x".to_string() },
                                    source_loc: None,
                                },
                                ANFBinding {
                                    name: "t2".to_string(),
                                    value: ANFValue::Assert { value: "t1".to_string(), is_auto_injected_state_check: false },
                                    source_loc: None,
                                },
                            ],
                            iter_var: "__i".to_string(),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t_final".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Bool(true),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t_assert".to_string(),
                        value: ANFValue::Assert { value: "t_final".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // Each iteration pushes __i, then the body asserts (consuming its value).
        // After each iteration, __i is on top (depth 0) and should be dropped.
        // With 3 iterations, we expect at least 3 OP_DROP ops (one per iter var cleanup).
        let drop_count = opcodes.iter().filter(|o| o.as_str() == "OP_DROP").count();
        assert!(
            drop_count >= 3,
            "unused iter var should be dropped after each iteration; expected >= 3 OP_DROPs, got {}: {:?}",
            drop_count,
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Fix #29: PushValue::Int uses i128 (no overflow for large values)
    // -----------------------------------------------------------------------

    #[test]
    fn test_push_value_int_large_values() {
        use num_traits::ToPrimitive;
        // Verify that PushValue::Int can hold values larger than i64::MAX
        let large_val: i128 = (i64::MAX as i128) + 1;
        let push = PushValue::Int(BigInt::from(large_val));
        if let PushValue::Int(v) = push {
            assert_eq!(v.to_i128(), Some(large_val), "PushValue::Int should store values > i64::MAX without truncation");
        } else {
            panic!("expected PushValue::Int");
        }

        // Also test negative extreme
        let neg_val: i128 = (i64::MIN as i128) - 1;
        let push_neg = PushValue::Int(BigInt::from(neg_val));
        if let PushValue::Int(v) = push_neg {
            assert_eq!(v.to_i128(), Some(neg_val), "PushValue::Int should store values < i64::MIN without truncation");
        } else {
            panic!("expected PushValue::Int");
        }
    }

    #[test]
    fn test_push_value_int_encodes_large_number() {
        // Verify that a large number (> i64::MAX) can be pushed and encoded
        use crate::codegen::emit::encode_push_int;

        let large_val: i128 = 1i128 << 100;
        let (hex, _asm) = encode_push_int(&BigInt::from(large_val));
        // Should produce a valid hex encoding, not panic or truncate
        assert!(!hex.is_empty(), "encoding of 2^100 should produce non-empty hex");

        // Verify the encoding length is reasonable for a 13-byte number
        // 2^100 needs 13 bytes in script number encoding (sign-magnitude)
        // Push data: 0x0d (length 13) + 13 bytes = 14 bytes = 28 hex chars
        assert!(
            hex.len() >= 26,
            "2^100 should need at least 13 bytes of push data, got hex length {}: {}",
            hex.len(),
            hex
        );
    }

    // -----------------------------------------------------------------------
    // log2 reads the minimal encoding exactly (N-103)
    //
    // N-103 (user decision R86, 2026-10-21): this used to pin the 64-iteration
    // halving loop (OP_DIV / OP_1ADD present, no OP_SIZE / OP_MUL), which
    // saturated at 64. The lowering is now an exact, branch-free read of the
    // operand's minimal encoding; this pins that whole sequence. Execution is
    // covered by conformance/negatives/n103-log2-exact-parity.test.ts.
    // -----------------------------------------------------------------------

    fn n103_log2_window() -> Vec<String> {
        let mut w: Vec<String> = [
            "OP_BIN2NUM", "OP_DUP", "PUSH(0)", "OP_GREATERTHAN", "OP_VERIFY",
            "OP_SIZE", "OP_1SUB", "OP_TUCK", "OP_SPLIT", "OP_NIP", "OP_BIN2NUM",
            "OP_SWAP", "PUSH(8)", "OP_MUL", "OP_1SUB",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for c in [1, 2, 4, 8, 16, 32, 64] {
            w.push("OP_OVER".to_string());
            w.push(format!("PUSH({})", c));
            w.push("OP_GREATERTHANOREQUAL".to_string());
            w.push("OP_ADD".to_string());
        }
        w.push("OP_NIP".to_string());
        w
    }

    #[test]
    fn test_log2_reads_minimal_encoding_exactly() {
        let program = ANFProgram {
            contract_name: "TestLog2".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "n".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "n".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "log2".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Number(serde_json::Number::from(0)),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::BinOp {
                            op: ">=".to_string(),
                            left: "t1".to_string(),
                            right: "t2".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::Assert { value: "t3".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);
        let want = n103_log2_window();
        assert!(
            opcodes.windows(want.len()).any(|w| w == want.as_slice()),
            "log2 should emit the N-103 sequence {:?}, got: {:?}",
            want,
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // reverseBytes uses OP_SPLIT + OP_CAT (not non-existent OP_REVERSE)
    // -----------------------------------------------------------------------

    #[test]
    fn test_reverse_bytes_uses_split_cat_not_op_reverse() {
        let program = ANFProgram {
            contract_name: "TestReverse".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "data".to_string(), param_type: "ByteString".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "data".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "reverseBytes".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Bool(true),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // Must NOT contain the non-existent OP_REVERSE
        assert!(
            !opcodes.contains(&"OP_REVERSE".to_string()),
            "reverseBytes must NOT emit OP_REVERSE (does not exist), got: {:?}",
            opcodes
        );

        // Must use OP_SPLIT and OP_CAT for byte-by-byte reversal
        assert!(
            opcodes.contains(&"OP_SPLIT".to_string()),
            "reverseBytes should emit OP_SPLIT for byte peeling, got: {:?}",
            opcodes
        );
        assert!(
            opcodes.contains(&"OP_CAT".to_string()),
            "reverseBytes should emit OP_CAT for reassembly, got: {:?}",
            opcodes
        );

        // Should use OP_SIZE to check remaining length
        assert!(
            opcodes.contains(&"OP_SIZE".to_string()),
            "reverseBytes should emit OP_SIZE for length check, got: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Test: only public methods appear in stack output (method count)
    // -----------------------------------------------------------------------

    #[test]
    fn test_method_count_matches_public_methods() {
        // P2PKH program has 1 public method (unlock) and 1 constructor (non-public)
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        // Should have exactly 1 method (unlock) — constructor is skipped
        assert_eq!(
            methods.len(),
            1,
            "expected 1 stack method (unlock), got {}: {:?}",
            methods.len(),
            methods.iter().map(|m| &m.name).collect::<Vec<_>>()
        );
        assert_eq!(methods[0].name, "unlock");
    }

    // -----------------------------------------------------------------------
    // Test: multi-method contract has correct number of StackMethods
    // -----------------------------------------------------------------------

    #[test]
    fn test_multi_method_dispatch() {
        let program = ANFProgram {
            contract_name: "Multi".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![
                ANFMethod {
                    name: "constructor".to_string(),
                    params: vec![],
                    body: vec![],
                    is_public: false,
                    sighash_type: None,
                },
                ANFMethod {
                    name: "method1".to_string(),
                    params: vec![ANFParam {
                        name: "x".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![
                        ANFBinding {
                            name: "t0".to_string(),
                            value: ANFValue::LoadParam { name: "x".to_string() },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t1".to_string(),
                            value: ANFValue::LoadConst {
                                value: serde_json::Value::Number(serde_json::Number::from(42)),
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t2".to_string(),
                            value: ANFValue::BinOp {
                                op: "===".to_string(),
                                left: "t0".to_string(),
                                right: "t1".to_string(),
                                result_type: None,
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t3".to_string(),
                            value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                            source_loc: None,
                        },
                    ],
                    is_public: true,
                    sighash_type: None,
                },
                ANFMethod {
                    name: "method2".to_string(),
                    params: vec![ANFParam {
                        name: "y".to_string(),
                        param_type: "bigint".to_string(),
                    }],
                    body: vec![
                        ANFBinding {
                            name: "t0".to_string(),
                            value: ANFValue::LoadParam { name: "y".to_string() },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t1".to_string(),
                            value: ANFValue::LoadConst {
                                value: serde_json::Value::Number(serde_json::Number::from(100)),
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t2".to_string(),
                            value: ANFValue::BinOp {
                                op: "===".to_string(),
                                left: "t0".to_string(),
                                right: "t1".to_string(),
                                result_type: None,
                            },
                            source_loc: None,
                        },
                        ANFBinding {
                            name: "t3".to_string(),
                            value: ANFValue::Assert { value: "t2".to_string(), is_auto_injected_state_check: false },
                            source_loc: None,
                        },
                    ],
                    is_public: true,
                    sighash_type: None,
                },
            ],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        assert_eq!(
            methods.len(),
            2,
            "expected 2 stack methods, got {}: {:?}",
            methods.len(),
            methods.iter().map(|m| &m.name).collect::<Vec<_>>()
        );
    }

    // -----------------------------------------------------------------------
    // Test: extractOutputs uses offset 40, not 44
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_outputs_uses_offset_40() {
        let program = ANFProgram {
            contract_name: "OutputsCheck".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![ANFParam {
                    name: "preimage".to_string(),
                    param_type: "SigHashPreimage".to_string(),
                }],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "preimage".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "extractOutputs".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::Assert { value: "t1".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // The offset for extractOutputs should be 40 (hashOutputs(32) + nLocktime(4) + sighashType(4))
        // Encoded as PUSH(40)
        assert!(
            opcodes.contains(&"PUSH(40)".to_string()),
            "expected PUSH(40) for extractOutputs offset, got: {:?}",
            opcodes
        );
        // Must NOT use the old incorrect offset 44
        assert!(
            !opcodes.contains(&"PUSH(44)".to_string()),
            "extractOutputs should NOT use offset 44, got: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Test: arithmetic binary op (a + b) produces OP_ADD in stack output
    // Mirrors Go TestLowerToStack_ArithmeticOps
    // -----------------------------------------------------------------------

    #[test]
    fn test_arithmetic_ops_contains_add() {
        // Contract: verify(a, b) { assert(a + b === target) }
        let program = ANFProgram {
            contract_name: "ArithCheck".to_string(),
            parent_class: String::new(),
            properties: vec![ANFProperty {
                name: "target".to_string(),
                prop_type: "bigint".to_string(),
                readonly: true,
                initial_value: None,
                synthetic_array_chain: None,
            }],
            methods: vec![ANFMethod {
                name: "verify".to_string(),
                params: vec![
                    ANFParam { name: "a".to_string(), param_type: "bigint".to_string() },
                    ANFParam { name: "b".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "a".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::LoadParam { name: "b".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::BinOp {
                            op: "+".to_string(),
                            left: "t0".to_string(),
                            right: "t1".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::LoadProp { name: "target".to_string(), preserve: false },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::BinOp {
                            op: "===".to_string(),
                            left: "t2".to_string(),
                            right: "t3".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t5".to_string(),
                        value: ANFValue::Assert { value: "t4".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        // The a + b operation should emit OP_ADD
        assert!(
            opcodes.contains(&"OP_ADD".to_string()),
            "expected OP_ADD in stack ops for 'a + b', got: {:?}",
            opcodes
        );

        // The === comparison should emit OP_NUMEQUAL
        assert!(
            opcodes.contains(&"OP_NUMEQUAL".to_string()),
            "expected OP_NUMEQUAL in stack ops for '===', got: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // S18: PICK/ROLL depth ≤ max_stack_depth (stack invariant)
    // After lowering P2PKH, verify no Pick or Roll references a depth ≥ max_stack_depth
    // -----------------------------------------------------------------------

    #[test]
    fn test_s18_pick_roll_depth_within_max_stack_depth() {
        let program = p2pkh_program();
        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        let max_depth = methods[0].max_stack_depth;

        fn check_ops(ops: &[StackOp], max_depth: usize) {
            for op in ops {
                match op {
                    StackOp::Pick { depth } => {
                        assert!(
                            *depth < max_depth,
                            "Pick depth {} must be < max_stack_depth {}",
                            depth,
                            max_depth
                        );
                    }
                    StackOp::Roll { depth } => {
                        assert!(
                            *depth < max_depth,
                            "Roll depth {} must be < max_stack_depth {}",
                            depth,
                            max_depth
                        );
                    }
                    StackOp::If { then_ops, else_ops, .. } => {
                        check_ops(then_ops, max_depth);
                        check_ops(else_ops, max_depth);
                    }
                    _ => {}
                }
            }
        }

        check_ops(&methods[0].ops, max_depth);
    }

    // -----------------------------------------------------------------------
    // Row 190: ByteString concatenation (bin_op "+", result_type="bytes") → OP_CAT
    // Row 189 (bigint add) → OP_ADD is already tested above.
    // -----------------------------------------------------------------------

    #[test]
    fn test_bytestring_concat_emits_op_cat() {
        let program = ANFProgram {
            contract_name: "CatCheck".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "verify".to_string(),
                params: vec![
                    ANFParam { name: "a".to_string(), param_type: "ByteString".to_string() },
                    ANFParam { name: "b".to_string(), param_type: "ByteString".to_string() },
                    ANFParam { name: "expected".to_string(), param_type: "ByteString".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "a".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::LoadParam { name: "b".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::BinOp {
                            op: "+".to_string(),
                            left: "t0".to_string(),
                            right: "t1".to_string(),
                            result_type: Some("bytes".to_string()), // ByteString concat
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::LoadParam { name: "expected".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::BinOp {
                            op: "===".to_string(),
                            left: "t2".to_string(),
                            right: "t3".to_string(),
                            result_type: Some("bytes".to_string()),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t5".to_string(),
                        value: ANFValue::Assert { value: "t4".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");
        let opcodes = collect_all_opcodes(&methods[0].ops);

        assert!(
            opcodes.contains(&"OP_CAT".to_string()),
            "ByteString '+' (result_type='bytes') should emit OP_CAT; got opcodes: {:?}",
            opcodes
        );
        assert!(
            !opcodes.contains(&"OP_ADD".to_string()),
            "ByteString '+' should NOT emit OP_ADD (that's for bigint); got opcodes: {:?}",
            opcodes
        );
    }

    // -----------------------------------------------------------------------
    // Row 201: log2 is branch-free (N-103). Before N-103 (user decision R86,
    // 2026-10-21) this pinned exactly 64 if-ops — the halving loop that capped
    // log2 at 64; the exact encoding read has none.
    // -----------------------------------------------------------------------

    #[test]
    fn test_log2_emits_no_if_ops() {
        let program = ANFProgram {
            contract_name: "TestLog2Count".to_string(),
            parent_class: String::new(),
            properties: vec![],
            methods: vec![ANFMethod {
                name: "check".to_string(),
                params: vec![
                    ANFParam { name: "n".to_string(), param_type: "bigint".to_string() },
                ],
                body: vec![
                    ANFBinding {
                        name: "t0".to_string(),
                        value: ANFValue::LoadParam { name: "n".to_string() },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t1".to_string(),
                        value: ANFValue::Call {
                            func: "log2".to_string(),
                            args: vec!["t0".to_string()],
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t2".to_string(),
                        value: ANFValue::LoadConst {
                            value: serde_json::Value::Number(serde_json::Number::from(0)),
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t3".to_string(),
                        value: ANFValue::BinOp {
                            op: ">=".to_string(),
                            left: "t1".to_string(),
                            right: "t2".to_string(),
                            result_type: None,
                        },
                        source_loc: None,
                    },
                    ANFBinding {
                        name: "t4".to_string(),
                        value: ANFValue::Assert { value: "t3".to_string(), is_auto_injected_state_check: false },
                        source_loc: None,
                    },
                ],
                is_public: true,
                sighash_type: None,
            }],
        };

        let methods = lower_to_stack(&program).expect("stack lowering should succeed");

        // Count OP_IF occurrences — there should be none
        fn count_if_ops(ops: &[StackOp]) -> usize {
            let mut count = 0;
            for op in ops {
                match op {
                    StackOp::If { then_ops, else_ops, .. } => {
                        count += 1;
                        count += count_if_ops(then_ops);
                        count += count_if_ops(else_ops);
                    }
                    _ => {}
                }
            }
            count
        }

        let if_count = count_if_ops(&methods[0].ops);
        assert_eq!(
            if_count, 0,
            "log2 should be branch-free; got {} if-ops",
            if_count
        );
    }
}
