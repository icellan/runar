//! Pass 4: ANF Lower -- transforms a ContractNode (AST) into an ANFProgram (IR).
//!
//! Every subexpression becomes a named temporary binding (t0, t1, t2...).
//! This is A-Normal Form: all intermediate values are explicitly named.
//!
//! Example:
//!   hash160(pubKey) === this.pubKeyHash
//! becomes:
//!   t0 = load_param("pubKey")
//!   t1 = call("hash160", [t0])
//!   t2 = load_prop("pubKeyHash")
//!   t3 = bin_op("===", t1, t2, result_type="bytes")
//!
//! Stateful contracts get automatic preimage checking, state deserialization,
//! and output hash verification injected into public methods.

const std = @import("std");
const types = @import("../ir/types.zig");
const sighash_directive = @import("../frontend/sighash_directive.zig");
const input_limits = @import("../frontend/input_limits.zig");
const stateful_scaffold = @import("../ir/stateful_scaffold.zig");
const continuation_binding = @import("continuation_binding.zig");
const typecheck = @import("typecheck.zig");
const validate = @import("validate.zig");
const loop_var_write = @import("loop_var_write.zig");
const array_locals = @import("array_locals.zig");

const Allocator = std.mem.Allocator;

// IR types used throughout
const ANFProgram = types.ANFProgram;
const ANFProperty = types.ANFProperty;
const ANFMethod = types.ANFMethod;
const ANFBinding = types.ANFBinding;
const ANFValue = types.ANFValue;
const ParamNode = types.ParamNode;
const ContractNode = types.ContractNode;
const ConstructorNode = types.ConstructorNode;
const MethodNode = types.MethodNode;
const PropertyNode = types.PropertyNode;
const Expression = types.Expression;
const Statement = types.Statement;
const ConstValue = types.ConstValue;
const RunarType = types.RunarType;
const BinOperator = types.BinOperator;
const UnaryOperator = types.UnaryOperator;
const ParentClass = types.ParentClass;

// ============================================================================
// Public API
// ============================================================================

pub const LowerError = error{
    OutOfMemory,
    UnsupportedExpression,
    UnsupportedStatement,
    /// A for-loop condition whose left-hand side is not the iterator (W4).
    /// The unroll takes its trip count from the bound alone, so a computed or
    /// stray left-hand side runs a different number of laps than the source
    /// says -- `i + 1n < 2n` is one iteration in the source language and two
    /// here. `passes/validate.zig` refuses it with a located diagnostic; this
    /// is the backstop for callers that lower without validating.
    LoopConditionNotIterator,
    /// A conditional declares outputs AND leaves something else the parent
    /// scope can still observe — two or more merged locals, a binding after the
    /// arm's output, a property write, or a rebound local read after the `if`.
    /// The arms' single value is already the output concat the continuation
    /// hash consumes, so the extra result has nowhere to go. Refused rather
    /// than emitting an unspendable script. See `branchOutputRejectionReason`.
    UnrepresentableBranchOutputs,
    /// A MUTABLE bigint property is initialised to a magnitude the fixed
    /// 8-byte sign-magnitude state word (`num2bin-le8`) cannot hold. Refused
    /// rather than emitting a script that deploys and can never be spent. See
    /// `checkStateBigintMagnitude`.
    UnrepresentableStateBigint,
    /// A local variable shares a contract property's name and a conditional
    /// assigns BOTH. The branch's declared result slots are identified by name,
    /// so the two cannot be told apart: both entries take the property path and
    /// the local's value is silently replaced by the property's, with the
    /// layout assertion satisfied by coincidence. Refused rather than
    /// miscompiled.
    ShadowedResultName,
    /// A for loop's compile-time bound unrolls to more iterations than
    /// `types.MAX_LOOP_COUNT` allows — or to a count no machine integer can
    /// hold. The count is narrowed to a `u32` to drive the unroller, and
    /// `@intCast` on an out-of-range value is illegal behaviour (a
    /// safety-checked panic in Debug/ReleaseSafe, undefined behaviour in
    /// ReleaseFast), so the magnitude has to be refused BEFORE the narrowing.
    /// CL-BUG-088.
    LoopCountTooLarge,
    /// F-0170: a bare local read that a later sibling `++`/`--`es in the same
    /// expression. See `refuseReadBeforeIncrement`.
    ReadBeforeIncrement,
    /// An `asm({...})` `in_arity` / `out_arity` literal that does not fit the
    /// `i32` arity of the `raw_script` node. `passes/validate.zig` refuses it
    /// with a located diagnostic; this is the backstop for callers that lower
    /// without validating, because the alternative at this site is an
    /// `@intCast` abort. F-0003.
    AsmArityOutOfRange,
    /// A call to a private method passes an argument count the method's
    /// parameter list does not match. See `checkPrivateCallArity` (R-189).
    PrivateCallArityMismatch,
    /// A private method selected for ANF inlining lowered to zero bindings, so
    /// the call site has no value to reference. See
    /// `inlinePrivateMethodCall` (R-290).
    EmptyInlinedPrivateBody,
    /// F-024 (R14): `continuationAmount()` used where no `_newAmount` witness
    /// exists (a private helper, a terminal method, an addOutput method).
    ContinuationAmountUnavailable,
    /// `requireOutputP2PKH(i, ...)` with a literal `i` other than 0 (W2).
    /// The emitted assertion reads output i at byte offset i*34, which is an
    /// output boundary only if every earlier output is exactly 34 bytes --
    /// nothing enforces that, and an attacker who sizes output 0 freely can put
    /// the expected P2PKH bytes inside its OP_RETURN payload at that offset
    /// while the transaction's real output i pays someone else.
    /// `passes/typecheck.zig` refuses it with a located diagnostic; this is the
    /// backstop for callers that lower without typechecking (R-012).
    OutputIndexMustBeZero,
    /// GK-GAP-013: a malformed intent-intrinsic call -- `extractPrevOutputScript`
    /// with other than 2 or 3 arguments or a non-literal input index / prefix
    /// length, `requireOutputP2PKH` with other than 3 arguments or a non-literal
    /// output index. The typechecker refuses each shape with a located
    /// diagnostic; lowering used to emit `load_const ""` in place of the hash
    /// assertion / output pin. This is the backstop for callers that lower
    /// without typechecking (R-012).
    ExtractPrevOutputScriptArity,
    ExtractPrevOutputScriptIndexNotLiteral,
    ExtractPrevOutputScriptPrefixLenNotLiteral,
    RequireOutputP2PKHArity,
    RequireOutputP2PKHIndexNotLiteral,
    /// An output intrinsic (addOutput / addRawOutput / addDataOutput) inside a
    /// for-loop body (R-127). The body lowers into a sub-context whose output
    /// refs never reach the method's continuation hash, and merging them cannot
    /// work (one body name denotes N unrolled slots). `passes/validate.zig`
    /// refuses it with a located diagnostic; this is the backstop for callers
    /// that lower without validating (N-006).
    OutputIntrinsicInLoop,
    /// An `if` or a loop assigns an array local a different number of elements
    /// than it has outside. The count is fixed at compile time. See
    /// `requireSameArrayLengths`.
    ArrayLocalLengthMismatch,
    /// An array local bound element by element is assigned a value whose
    /// elements pass 4 does not know. See `assignScalarArray`.
    ArrayLocalElementsUnknown,
    /// A write to the loop variable inside the loop body (F-0028). The unroll
    /// takes its trip count from the header alone and rebinds the iterator on
    /// every lap, so the write would be ignored and the source's skipped lap
    /// would still run. `passes/validate.zig` refuses it with a located
    /// diagnostic; this is the backstop for callers that lower without
    /// validating.
    LoopVariableWrite,
    /// An output intrinsic inside a ternary arm (N-049). Each arm lowers into a
    /// sub-context whose output refs never reach the method's continuation
    /// hash. `passes/validate.zig` refuses it first; this is the backstop for
    /// callers that lower without validating.
    OutputIntrinsicInTernaryArm,
    /// D12 FE-F1: a `+` / `===` / `!==` / `& | ^` / `~` node carries no
    /// operand family from the type checker (see `requireOperandType`).
    UntypedOperator,
};

/// Name set used for the "what does the code after this statement still read"
/// liveness question `branchOutputRejectionReason` asks.
const NameSet = std.StringHashMapUnmanaged(void);

/// Shared empty read-set, so the common call sites allocate nothing.
const EMPTY_NAME_SET = NameSet{};

/// Optional out-parameter carrying the human-readable detail behind a
/// `LowerError` whose name alone is not actionable — which locals collided,
/// what to move where. Zig errors carry no payload, and pass 5 only ever
/// `std.log.warn`s its equivalent detail (see `SilentOpZeroRefused` in
/// stack_lower.zig), which drops it on the floor for library callers. Handing
/// the text back lets `compiler_api.compileSource` and the CLI print the same
/// diagnostic the other six tiers do.
///
/// `message` is allocated with the allocator passed to `lowerToANFWithDiagnostic`,
/// so it lives exactly as long as the rest of the lowering output.
pub const LowerDiagnostic = struct {
    message: ?[]const u8 = null,
};

/// F-024 (R14): the one diagnostic every tier emits for a misplaced continuationAmount().
pub const CONTINUATION_AMOUNT_UNAVAILABLE = "continuationAmount() is only available in a public StatefulSmartContract method whose state " ++
    "continues through the default single-output continuation (it mutates state or emits a data " ++
    "output, and does not call addOutput/addRawOutput)";

/// Lower a type-checked ContractNode AST into an ANFProgram IR.
pub fn lowerToANF(allocator: Allocator, contract: ContractNode) LowerError!ANFProgram {
    return lowerToANFWithDiagnostic(allocator, contract, null);
}

/// Lower a type-checked ContractNode AST into an ANFProgram IR, recording the
/// detail behind any refusal in `diag` (see `LowerDiagnostic`). Pass `null` for
/// the plain `lowerToANF` behaviour.
pub fn lowerToANFWithDiagnostic(
    allocator: Allocator,
    contract: ContractNode,
    diag: ?*LowerDiagnostic,
) LowerError!ANFProgram {
    // D12 FE-F1: operator lowering reads the operand family typecheck records
    // on the AST. `compileSource` always type-checks first; a caller handing
    // this public entry point a contract that never went through the type
    // checker gets it run here (its diagnostics are the caller's business), so
    // the types still come from the checker and never from a guess. A node the
    // checker could not type keeps no annotation and is refused below.
    if (hasUntypedOperator(contract)) {
        if (typecheck.typeCheck(allocator, contract)) |tc| {
            tc.deinit(allocator);
        } else |_| {}
    }
    // D25: the same for the twin-input binding. A caller that assembles its
    // own pipeline and skips continuation_binding.inject would otherwise lower
    // a mixed contract with no _spentOutpointHash, leaving its continuations
    // unbound. Idempotent: a contract that already carries the field is
    // returned unchanged, so the compiler's own path is unaffected. When it
    // does inject, only the new property slice is allocated; the ANF copies
    // each property by value (the field's strings are static), so the slice
    // is freed once lowering is done.
    const bound = try continuation_binding.inject(allocator, contract);
    defer if (bound.properties.ptr != contract.properties.ptr) allocator.free(bound.properties);
    return lowerBoundToANF(allocator, bound, diag);
}

fn lowerBoundToANF(
    allocator: Allocator,
    contract: ContractNode,
    diag: ?*LowerDiagnostic,
) LowerError!ANFProgram {
    const properties = try lowerPropertiesWithDiagnostic(allocator, contract, diag);
    const methods = try lowerMethods(allocator, contract, diag);

    // Post-pass: lift update_prop from if-else branches into flat conditionals.
    // This prevents phantom stack entries in stack lowering for patterns like
    // position dispatch (different properties updated in different branches).
    // Mirrors the TS reference compiler's liftBranchUpdateProps
    // (packages/runar-compiler/src/passes/04-anf-lower.ts).
    for (methods) |*m| {
        const old_bindings = m.bindings;
        const lifted = try liftBranchUpdateProps(allocator, old_bindings, contract.properties, !m.is_public);
        // Release the outer slice from `lowerMethods`. Inner ANFBinding entries
        // that survived (those that did not match the lift pattern) are
        // copied by value into `lifted`, so the strings/sub-slices they
        // reference remain valid and are NOT freed here.
        if (old_bindings.len > 0) allocator.free(old_bindings);
        m.bindings = lifted;
        m.body = lifted;
        if (m.is_public) try dropTerminalIfResults(allocator, m.body);
    }

    return ANFProgram{
        .contract_name = contract.name,
        .parent_class = contract.parent_class,
        .properties = properties,
        .methods = methods,
    };
}

// ============================================================================
// Byte-type detection
// ============================================================================

/// D12 FE-F1: the operand family typecheck recorded on an operator node.
///
/// There is deliberately no fallback. The previous heuristic
/// (`isByteTypedExpr`) defaulted to numeric whenever it could not see a byte
/// type -- a ternary, a helper result, `this.arr[i]`, a bitwise result, or a
/// local built from one -- and compiled byte-string `+` to OP_ADD and `===`
/// to OP_NUMEQUAL. A node without the annotation was never type-checked, so
/// it is refused.
fn requireOperandType(ctx: *LowerCtx, op: []const u8, t: ?types.OperandType) LowerError!types.OperandType {
    if (t) |v| return v;
    ctx.setDiagnostic(
        "ANF lowering: operator '{s}' carries no operand type from the type checker; " ++
            "run typeCheck() on the contract before lowerToANF() (refusing to guess byte string vs number)",
        .{op},
    );
    return LowerError.UntypedOperator;
}

/// Does any operator whose lowering needs an operand type lack one?
pub fn hasUntypedOperator(contract: ContractNode) bool {
    for (contract.properties) |p| if (p.initializer) |e| if (exprHasUntyped(e)) return true;
    for (contract.constructor.super_args) |e| if (exprHasUntyped(e)) return true;
    for (contract.constructor.assignments) |a| if (exprHasUntyped(a.value)) return true;
    if (stmtsHaveUntyped(contract.constructor.body)) return true;
    for (contract.methods) |m| if (stmtsHaveUntyped(m.body)) return true;
    return false;
}

fn stmtsHaveUntyped(stmts: []const Statement) bool {
    for (stmts) |st| {
        const hit = switch (st) {
            .const_decl => |d| exprHasUntyped(d.value),
            .let_decl => |d| if (d.value) |v| exprHasUntyped(v) else false,
            .assign => |a| exprHasUntyped(a.value) or
                (if (a.index_target) |t| exprHasUntyped(t.object) or exprHasUntyped(t.index) else false),
            .if_stmt => |i| exprHasUntyped(i.condition) or stmtsHaveUntyped(i.then_body) or
                (if (i.else_body) |e| stmtsHaveUntyped(e) else false),
            .for_stmt => |f| stmtsHaveUntyped(f.body) or
                (if (f.update) |u| stmtsHaveUntyped(&[_]Statement{u.*}) else false),
            .assert_stmt => |a| exprHasUntyped(a.condition),
            .expr_stmt => |e| exprHasUntyped(e.expr),
            .return_stmt => |r| if (r.value) |v| exprHasUntyped(v) else false,
        };
        if (hit) return true;
    }
    return false;
}

fn exprHasUntyped(e: Expression) bool {
    return switch (e) {
        .binary_op => |b| (typecheck.isTypedBinaryOp(b.op) and b.operand_type == null) or
            exprHasUntyped(b.left) or exprHasUntyped(b.right),
        .unary_op => |u| (u.op == .bitnot and u.operand_type == null) or exprHasUntyped(u.operand),
        .call => |c| argsHaveUntyped(c.args),
        .method_call => |m| argsHaveUntyped(m.args),
        .ternary => |t| exprHasUntyped(t.condition) or exprHasUntyped(t.then_expr) or exprHasUntyped(t.else_expr),
        .index_access => |i| exprHasUntyped(i.object) or exprHasUntyped(i.index),
        .increment => |i| exprHasUntyped(i.operand),
        .decrement => |d| exprHasUntyped(d.operand),
        .array_literal => |elems| argsHaveUntyped(elems),
        else => false,
    };
}

fn argsHaveUntyped(args: []const Expression) bool {
    for (args) |a| if (exprHasUntyped(a)) return true;
    return false;
}

// ============================================================================
// Properties
// ============================================================================

fn lowerProperties(allocator: Allocator, contract: ContractNode) LowerError![]ANFProperty {
    return lowerPropertiesWithDiagnostic(allocator, contract, null);
}

/// Magnitude a bigint state field gets: `num2bin-le8` is a fixed 8-byte
/// little-endian SIGN-MAGNITUDE word, so bytes 0..6 plus the low 7 bits of
/// byte 7 carry the magnitude and 0x80 of byte 7 carries the sign.
const STATE_BIGINT_MAGNITUDE_LIMIT: i128 = @as(i128, 1) << 63;

/// Reject a MUTABLE bigint property initialised beyond the 8-byte state word.
///
/// The state section writes every bigint field with OP_NUM2BIN 8, which cannot
/// represent a magnitude of 2^63 or more. Nothing used to check: the compiler
/// stamped `encoding: "num2bin-le8"` on the field and carried the initializer
/// verbatim, the SDK wrote the low 8 bytes of it into the deployed state
/// section, and the covenant then rebuilt the continuation with its own
/// OP_NUM2BIN 8 — which produces different bytes — so hash256(outputs) never
/// matched and the UTXO was permanently unspendable. It deployed cleanly, with
/// no diagnostic at compile time or deploy time.
///
/// This catches the statically-known half. Values that only exist at call time
/// are stopped by the SDK serializer (packages/runar-zig/src/sdk/state.zig).
///
/// READONLY properties are deliberately exempt: they are baked into the
/// locking script as script-number pushes, never into the state section, and
/// BSV script numbers are arbitrary-precision after Genesis.
fn checkStateBigintMagnitude(
    allocator: Allocator,
    prop: ANFProperty,
    diag: ?*LowerDiagnostic,
) LowerError!void {
    if (prop.readonly) return;
    if (!std.mem.eql(u8, prop.type_name, "bigint") and !std.mem.eql(u8, prop.type_name, "int")) return;
    const value = prop.initial_value orelse return;

    var text: []const u8 = undefined;
    var owned = false;
    switch (value) {
        .integer => |v| {
            if (v > -STATE_BIGINT_MAGNITUDE_LIMIT and v < STATE_BIGINT_MAGNITUDE_LIMIT) return;
            text = try std.fmt.allocPrint(allocator, "{d}", .{v});
            owned = true;
        },
        // `big_integer` exists precisely for literals that overflow i128, so
        // every one of them is far past 2^63.
        .big_integer => |t| text = t,
        else => return,
    }
    defer if (owned) allocator.free(text);

    if (diag) |sink| {
        sink.message = std.fmt.allocPrint(
            allocator,
            "Cannot compile state property '{s}' initialised to {s}: it does not " ++
                "fit the fixed 8-byte sign-magnitude state word (magnitude must be " ++
                "< 2^63). Reduce the value, or make the property readonly if it is " ++
                "a constant rather than state.",
            .{ prop.name, text },
        ) catch null;
    }
    return LowerError.UnrepresentableStateBigint;
}

fn isConstructorParam(contract: ContractNode, name: []const u8) bool {
    for (contract.constructor.params) |p| {
        if (std.mem.eql(u8, p.name, name)) return true;
    }
    return false;
}

/// True when the constructor gives `prop_name` its value from exactly one
/// constructor PARAMETER, and that parameter feeds no other property.
///
/// Such a property gets its value from the deploy-time argument, so any
/// initializer on it is a default the argument overrides — baking the default
/// into the artifact would silently discard the argument (NEW-001). The
/// property must instead stay in the constructor slot list so the SDK writes
/// the argument.
///
/// Deliberately narrow in three ways.
///
///  1. Only a BARE parameter reference counts. `.a = 5` assigns a literal, not
///     an argument, and keeps its initializer.
///  2. The property<->parameter mapping must be ONE-TO-ONE. The artifact model
///     is positional, so a parameter feeding two properties has no
///     representation — that shape is already undeployable today when written
///     without initializers, and belongs to NEW-002.
///  3. A property assigned more than once in the constructor is skipped, for
///     the same reason.
fn constructorAssignsUniquely(contract: ContractNode, prop_name: []const u8) bool {
    var param: ?[]const u8 = null;
    var assign_count: usize = 0;

    for (contract.constructor.assignments) |a| {
        if (!std.mem.eql(u8, a.target, prop_name)) continue;
        assign_count += 1;
        switch (a.value) {
            .identifier => |name| {
                if (!isConstructorParam(contract, name)) return false;
                param = name;
            },
            else => return false,
        }
    }
    if (assign_count != 1) return false;
    const p = param orelse return false;

    var feeds: usize = 0;
    for (contract.constructor.assignments) |a| {
        switch (a.value) {
            .identifier => |name| {
                if (std.mem.eql(u8, name, p)) feeds += 1;
            },
            else => {},
        }
    }
    return feeds == 1;
}

fn lowerPropertiesWithDiagnostic(
    allocator: Allocator,
    contract: ContractNode,
    diag: ?*LowerDiagnostic,
) LowerError![]ANFProperty {
    if (contract.properties.len == 0) return &.{};

    var result: std.ArrayListUnmanaged(ANFProperty) = .empty;
    for (contract.properties) |prop| {
        var anf_prop = ANFProperty{
            .name = prop.name,
            .type_name = types.runarTypeToString(prop.type_info),
            .type_info = prop.type_info,
            .readonly = prop.readonly,
            .synthetic_array_chain = prop.synthetic_array_chain,
        };
        // Only emit initialValue for properties that have defaults AND do NOT
        // take their value from a constructor argument. See
        // `constructorAssignsUniquely`.
        if (prop.initializer) |init_expr| {
            if (!constructorAssignsUniquely(contract, prop.name)) {
                anf_prop.initial_value = try extractInitialValue(allocator, init_expr);
            }
        }
        try checkStateBigintMagnitude(allocator, anf_prop, diag);
        try result.append(allocator, anf_prop);
    }
    return try result.toOwnedSlice(allocator);
}

/// The ANF initial value of a property initializer the validator accepted.
///
/// F-0180: `isLiteralExpression` in validate.zig accepts `-<literal_bigint>`
/// (a negative literal of magnitude >= 2^63), but `extractLiteralValue` is
/// allocation-free and returned null for it. A null initial value is not
/// "no default": the property is still left out of the auto constructor, so
/// stack lowering gave its load a constructor placeholder carrying the NEXT
/// constructor property's slot index, and the deployer's argument for that
/// property was spliced in where the constant belonged. The value is kept as
/// `-` + the operand's canonical decimal text, the same `big_integer` shape
/// the unnegated literal_bigint takes, so it serialises as the
/// `"-<n>n"` initialValue the other six tiers emit.
fn extractInitialValue(allocator: Allocator, expr: Expression) LowerError!?ConstValue {
    if (expr == .unary_op and expr.unary_op.op == .negate and expr.unary_op.operand == .literal_bigint) {
        const magnitude = expr.unary_op.operand.literal_bigint;
        return .{ .big_integer = try std.fmt.allocPrint(allocator, "-{s}", .{magnitude}) };
    }
    return extractLiteralValue(expr);
}

fn extractLiteralValue(expr: Expression) ?ConstValue {
    switch (expr) {
        .literal_int => |v| return .{ .integer = v },
        .literal_bigint => |s| return .{ .big_integer = s },
        .literal_bool => |v| return .{ .boolean = v },
        .literal_bytes => |v| return .{ .string = v.value },
        .unary_op => |uop| {
            if (uop.op == .negate) {
                switch (uop.operand) {
                    .literal_int => |v| return .{ .integer = -v },
                    // Negate of a literal_bigint needs an allocator to
                    // prepend the `-`; `extractInitialValue` handles it.
                    else => {},
                }
            }
        },
        // `toByteString('<hex>')` IS the ByteStringLiteral production (see
        // spec/grammar.md section 11 and the peer check in validate.zig).
        // UNWRAP it so `initial_value` holds the bare value, byte-identical to
        // what the bare `'<hex>'` spelling produces. Without this the
        // validator would accept the property and this function would return
        // null for it -- silently DROPPING the default rather than storing a
        // call node. Literal argument only.
        .call => |c| {
            if (validate.isToByteStringLiteral(expr)) {
                return .{ .string = c.args[0].literal_bytes.value };
            }
        },
        else => {},
    }
    return null;
}

// ============================================================================
// Methods
// ============================================================================

fn lowerMethods(allocator: Allocator, contract: ContractNode, diag: ?*LowerDiagnostic) LowerError![]ANFMethod {
    var result: std.ArrayListUnmanaged(ANFMethod) = .empty;

    // Lower constructor — do NOT register constructor params with addParam;
    // the TS/Go/Rust/Python compilers treat constructor param names as property
    // references (load_prop) rather than parameter references (load_param).
    {
        var ctor_ctx = LowerCtx.init(allocator, contract);
        ctor_ctx.diagnostic = diag;
        ctor_ctx.lift_untrusted_inputs = true;
        defer ctor_ctx.deinit();
        try lowerConstructorBody(&ctor_ctx, contract.constructor);
        const bindings = try ctor_ctx.bindings.toOwnedSlice(allocator);
        try result.append(allocator, ANFMethod{
            .name = "constructor",
            .is_public = false,
            .params = contract.constructor.params,
            .bindings = bindings,
            .body = bindings,
        });
    }

    // Issue #109: readonly fields carrying a `/** @embedAlways */` directive
    // must survive DCE into the locking script. A readonly field no method
    // references lowers to no load_prop, so no constructor slot is emitted and
    // the field's deploy-time bytes vanish. We inject a preserved load_prop
    // for each such field into the FIRST public method's body — it keeps the
    // field's constructor-slot placeholder in the deployed script, and stack
    // lowering threads the pushed value through and NIPs it at method end.
    // One slot in the deployed script suffices; every spending branch shares it.
    var embed_injected = false;

    // Lower each method
    for (contract.methods) |method| {
        var method_ctx = LowerCtx.init(allocator, contract);
        method_ctx.diagnostic = diag;
        method_ctx.lift_untrusted_inputs = !method.is_public;
        defer method_ctx.deinit();
        for (method.params) |param| {
            // N-453: a StatefulContext handle is not a value and is never
            // loaded; leaving it unregistered is what lets a call site tell a
            // bare handle argument apart from a same-named value parameter.
            if (isStatefulContextTypedParam(param)) continue;
            try method_ctx.addParam(param.name);
            // N-016: a private helper's parameter is not part of any ABI, so
            // one that shadows a property is bound under the collision-proof
            // local name. (A PUBLIC parameter keeps its ABI name.) N-360: a
            // public one the body REASSIGNS is renamed too — its rebinding is
            // merged out of an if by name, where a property result of the same
            // name would capture it. The ABI keeps the source name either way.
            if (method_ctx.isProperty(param.name) and
                (!method.is_public or statementsReassign(method.body, param.name)))
            {
                try method_ctx.renamed_private_params.put(allocator, param.name, try method_ctx.localName(param.name));
            }
        }

        // Issue #123: a non-default @sighash mode drives the OP_PUSH_TX binding
        // flag for any checkPreimage (auto-injected below, or a manual call) in
        // this method, and rides on the ANF method as a carrier the artifact
        // assembler copies to ABIMethod.sighash_type (omitted for the default).
        var method_sighash: ?i32 = null;
        if (method.sighash_type) |st| {
            if (st != sighash_directive.SIGHASH_DEFAULT) {
                method_ctx.sighash_flag = st;
                method_sighash = st;
            }
        }
        // Ports #170: `@bindingVariant all` selects the compact binding for
        // every checkPreimage in this method (auto-injected or manual).
        method_ctx.binding_variant_all = method.binding_variant_all;

        if (contract.parent_class == .stateful_smart_contract and method.is_public) {
            try lowerStatefulPublicMethod(allocator, &method_ctx, method, contract, &embed_injected);
        } else {
            // Issue #109: stateless public methods (and stateless contracts'
            // spending entry points) are lowered here — inject @embedAlways
            // preservation into the first PUBLIC one before its body.
            if (!embed_injected and method.is_public) {
                if (try emitEmbedAlwaysPreservation(&method_ctx, contract)) embed_injected = true;
            }
            method_ctx.array_plan = try planArrays(allocator, method.body, &.{});
            try lowerStatements(&method_ctx, method.body);
            const bindings = try method_ctx.bindings.toOwnedSlice(allocator);
            // Private methods can also call the intent intrinsics; append
            // any auto-injected witness params to their ABI. (Private methods
            // are inlined into public bodies via inlinePrivateMethodCall —
            // that path reuses the caller's context so the auto-injection
            // registers at the public method's ABI augmentation step. The
            // private's own ABI is still informative for non-inlined callees.)
            // Fast path: when no intrinsics auto-injected anything, borrow
            // the parser-owned slice unchanged to avoid an extra allocation
            // (matches the pre-Phase-13 behaviour expected by callers that
            // do not own the returned ANFProgram's params slice).
            // N-453: a StatefulContext handle is elided here as it is on a
            // public method (lowerStatefulPublicMethod).
            var params_out: []ParamNode = method.params;
            if (method_ctx.methodScope().auto_injected_params.items.len > 0 or
                method_ctx.renamed_private_params.count() > 0 or
                valueParamCount(method.params) != method.params.len)
            {
                var nonpub_params: std.ArrayListUnmanaged(ParamNode) = .empty;
                for (method.params) |p| {
                    if (isStatefulContextTypedParam(p)) continue;
                    var renamed = p;
                    renamed.name = method_ctx.paramSlot(p.name);
                    try nonpub_params.append(allocator, renamed);
                }
                for (method_ctx.methodScope().auto_injected_params.items) |p| {
                    try nonpub_params.append(allocator, p);
                }
                params_out = try nonpub_params.toOwnedSlice(allocator);
            }
            try result.append(allocator, ANFMethod{
                .name = method.name,
                .is_public = method.is_public,
                .params = params_out,
                .bindings = bindings,
                .body = bindings,
                .sighash_type = method_sighash,
            });
        }

        if (contract.parent_class == .stateful_smart_contract and method.is_public) {
            // Build augmented params.
            // Methods that use addOutput, addDataOutput, or mutate state need hashOutputs
            // verification (i.e. change output support).
            const has_data_output = methodHasAddDataOutput(method, contract);
            // N-038: under a SIGHASH_SINGLE base the change output is not
            // committed, so the method takes no _changePKH / _changeAmount.
            const needs_change_output = stateful_scaffold.includesChange(
                methodMutatesState(method, contract) or methodHasAddOutput(method, contract) or has_data_output,
                method.sighash_type,
            );
            // Single-output continuation needs _newAmount to allow changing the UTXO
            // satoshis. Multi-output (addOutput) methods specify amounts explicitly.
            // Methods that emit only data outputs (no addOutput) still run the
            // single-output continuation path for their state continuation, so they
            // also need _newAmount.
            const needs_new_amount = (methodMutatesState(method, contract) or has_data_output) and !methodHasAddOutput(method, contract);

            var aug_params: std.ArrayListUnmanaged(ParamNode) = .empty;
            for (method.params) |param| {
                if (!std.mem.eql(u8, param.type_name, "StatefulContext")) {
                    var slotted = param;
                    slotted.name = method_ctx.paramSlot(param.name);
                    try aug_params.append(allocator, slotted);
                }
            }
            if (needs_change_output) {
                try aug_params.append(allocator, .{ .name = "_changePKH", .type_info = .ripemd160, .type_name = "Ripemd160" });
                try aug_params.append(allocator, .{ .name = "_changeAmount", .type_info = .bigint, .type_name = "bigint" });
            }
            if (needs_new_amount) {
                try aug_params.append(allocator, .{ .name = "_newAmount", .type_info = .bigint, .type_name = "bigint" });
            }
            try aug_params.append(allocator, .{ .name = "txPreimage", .type_info = .sig_hash_preimage, .type_name = "SigHashPreimage" });

            // Intent-covenant intrinsic auto-injected witness params (BSVM
            // Phase 13). extractPrevOutputScript adds `_prevOutScript_<i>`
            // (one per distinct literal index referenced in the method);
            // requireOutputP2PKH adds a single `_serialisedOutputs`. Order
            // follows insertion order via the method scope's
            // auto_injected_params. Appended AFTER txPreimage so unlocking
            // scripts push them adjacent to the preimage (matches existing
            // _changePKH / _changeAmount / _newAmount convention of trailing
            // the user args before the preimage anchor).
            for (method_ctx.methodScope().auto_injected_params.items) |p| {
                try aug_params.append(allocator, p);
            }

            const bindings = try method_ctx.bindings.toOwnedSlice(allocator);
            try result.append(allocator, ANFMethod{
                .name = method.name,
                .is_public = true,
                .params = try aug_params.toOwnedSlice(allocator),
                .bindings = bindings,
                .body = bindings,
                .sighash_type = method_sighash,
            });
        }
    }

    return try result.toOwnedSlice(allocator);
}

fn lowerConstructorBody(ctx: *LowerCtx, ctor: ConstructorNode) LowerError!void {
    // Always lower super() call — even with zero args, the call must appear in the
    // constructor body to match the TypeScript reference compiler output.
    // N-481: the super arguments' load_prop bindings and the call itself carry
    // the super statement's location, as in TS.
    const prev_loc = ctx.current_source_loc;
    defer ctx.current_source_loc = prev_loc;
    ctx.current_source_loc = ctor.super_loc orelse ctx.current_source_loc;
    var arg_refs: std.ArrayListUnmanaged([]const u8) = .empty;
    for (ctor.super_args) |arg| {
        const ref = try lowerExprToRef(ctx, arg);
        try arg_refs.append(ctx.allocator, ref);
    }
    _ = try ctx.emit(.{ .call = .{
        .func = "super",
        .args = try arg_refs.toOwnedSlice(ctx.allocator),
    } });
    ctx.current_source_loc = prev_loc;

    // R-040: a surface with an explicit constructor body hands us the whole
    // thing (super call already stripped), so lower it statement by statement
    // exactly as the other six tiers do. Anything else — an `assert` on a
    // constructor argument, a local declaration — used to be silently dropped
    // here, because only `assignments` was ever read.
    if (ctor.body.len > 0) {
        ctx.array_plan = try planArrays(ctx.allocator, ctor.body, &.{});
        try lowerStatements(ctx, ctor.body);
        return;
    }

    // Synthesized constructor (no source body): lower the assignments the
    // parser derived from the property list. `this.x = param`.
    // N-487: they carry the constructor's location, as in TS.
    ctx.current_source_loc = ctor.super_loc orelse ctx.current_source_loc;
    for (ctor.assignments) |assign| {
        const value_ref = try lowerExprToRef(ctx, assign.value);
        _ = try ctx.emit(.{ .update_prop = .{
            .name = assign.target,
            .value = value_ref,
        } });
    }
}

/// Issue #109: emit a DCE-surviving preservation `load_prop` for each
/// `@embedAlways` readonly field into the given (public) method context.
/// Returns true when at least one field was injected (so the caller marks the
/// one-shot injection done). The load_prop carries `preserve = true`, so
/// `dce.hasSideEffect` keeps it even though nothing references it; stack
/// lowering then emits the field's constructor-slot placeholder and NIPs the
/// unused value off the stack at method end. The field's bytes therefore remain
/// in the deployed locking script for downstream recovery.
///
/// Every tier runs a fixpoint DCE, so the `load_prop` + `@ref` alias trick the
/// other six tiers used to carry cannot work anywhere: sweep 1 drops the
/// unreferenced alias, sweep 2 then drops the load_prop it was protecting.
/// Marking the injected load_prop directly is now the shape in all seven tiers
/// (R-032 for Rust/Python/Ruby/Java, N-021 for TypeScript/Go). The observable
/// output is byte-identical.
fn emitEmbedAlwaysPreservation(ctx: *LowerCtx, contract: ContractNode) LowerError!bool {
    var injected = false;
    for (contract.properties) |prop| {
        if (prop.readonly and prop.embed_always) {
            _ = try ctx.emit(.{ .load_prop = .{ .name = prop.name, .preserve = true } });
            injected = true;
        }
    }
    return injected;
}

fn lowerStatefulPublicMethod(
    allocator: Allocator,
    ctx: *LowerCtx,
    method: MethodNode,
    contract: ContractNode,
    embed_injected: *bool,
) LowerError!void {
    // Methods that use addOutput, addDataOutput, or mutate state need hashOutputs
    // verification (change output support).
    const has_data_output = methodHasAddDataOutput(method, contract);
    // N-038: under a SIGHASH_SINGLE base the change output is not committed
    // (hashOutputs = hash256(output[inputIndex])), so there are no change
    // params and the continuation hash has no change segment.
    const needs_change_output = stateful_scaffold.includesChange(
        methodMutatesState(method, contract) or methodHasAddOutput(method, contract) or has_data_output,
        method.sighash_type,
    );
    // Single-output continuation needs _newAmount. Methods that emit only data
    // outputs (no addOutput) still run the single-output continuation path, so
    // they also need _newAmount.
    const needs_new_amount = (methodMutatesState(method, contract) or has_data_output) and !methodHasAddOutput(method, contract);

    // Register implicit parameters
    if (needs_change_output) {
        try ctx.addParam("_changePKH");
        try ctx.addParam("_changeAmount");
    }
    if (needs_new_amount) {
        try ctx.addParam("_newAmount");
    }
    try ctx.addParam("txPreimage");

    // Issue #123: the declared per-method sighash mode (default ALL|FORKID).
    // Drives BOTH the OP_PUSH_TX binding flag (so the derived sig re-computes
    // the tx sighash under this mode) AND the runtime preimage-type assert.
    const sighash_mode: i32 = method.sighash_type orelse sighash_directive.SIGHASH_DEFAULT;
    const is_default_sighash = sighash_mode == sighash_directive.SIGHASH_DEFAULT;

    // Inject checkPreimage(txPreimage). Omit the sighash flag for the default so
    // the ANF (and pinned binding blob) is byte-identical to every existing
    // contract.
    const preimage_ref = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
    const check_result = try ctx.emit(.{ .check_preimage = .{
        .preimage = preimage_ref,
        .sighash_flag = if (is_default_sighash) 0 else sighash_mode,
        .binding_variant_all = ctx.binding_variant_all,
    } });
    _ = try ctx.emit(.{ .assert = .{ .value = check_result } });

    // GAP-302 / #123: pin the sighash type to the declared mode. Without this
    // check the spend could use a DIFFERENT sighash flag than declared that
    // zeroes out preimage fields the contract (or its continuation) relies on
    // (hashOutputs / hashPrevouts / hashSequence). The value defaults to 0x41
    // (SIGHASH_ALL|FORKID) so existing contracts emit byte-identical ANF.
    const sig_hash_preimage_ref = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
    const sig_hash_type_ref = try ctx.emit(.{ .call = .{
        .func = "extractSigHashType",
        .args = try ctx.allocSlice(&.{sig_hash_preimage_ref}),
    } });
    const expected_sig_hash_ref = try ctx.emit(makeLoadConstInt(sighash_mode));
    const sig_hash_ok_ref = try ctx.emit(.{ .bin_op = .{
        .op = "===",
        .left = sig_hash_type_ref,
        .right = expected_sig_hash_ref,
        .result_type = null,
    } });
    _ = try ctx.emit(.{ .assert = .{ .value = sig_hash_ok_ref } });

    // Deserialize state if there are mutable properties
    const has_mutable_state = for (contract.properties) |p| {
        if (!p.readonly) break true;
    } else false;

    if (has_mutable_state) {
        const preimage_ref3 = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
        _ = try ctx.emit(.{ .deserialize_state = .{ .preimage = preimage_ref3 } });
    }

    // Issue #109: preserve @embedAlways fields at the first user-statement
    // position (after the checkPreimage/deserialize preamble), mirroring where
    // a `const _bind = this.field;` idiom would sit.
    if (!embed_injected.*) {
        if (try emitEmbedAlwaysPreservation(ctx, contract)) embed_injected.* = true;
    }

    // Lower the developer's method body
    ctx.array_plan = try planArrays(ctx.allocator, method.body, &.{});
    try lowerStatements(ctx, method.body);

    // Determine state continuation type.
    //
    // === Continuation-hash construction ===
    //
    // The auto-injected continuation assertion verifies that the spending
    // transaction's hashOutputs field matches a compiler-constructed hash
    // over the outputs this method declares. Outputs are concatenated in
    // the following order before hashing with hash256:
    //
    //   1. state outputs   (from this.addOutput / this.addRawOutput)
    //   2. data outputs    (from this.addDataOutput)
    //   3. change output   (P2PKH to _changePKH, value = _changeAmount)
    //
    // For the "single-output" fast path (no addOutput used, but state is
    // mutated OR data outputs were declared), the state output is computed
    // on the fly from (preimage, stateScript, _newAmount). Data outputs may
    // still be declared in this mode and are inserted BETWEEN the single
    // state output and the change output.
    const add_output_refs = ctx.getAddOutputRefs();
    const add_data_output_refs = ctx.getAddDataOutputRefs();
    _ = allocator;

    if (add_output_refs.len > 0 or add_data_output_refs.len > 0 or methodMutatesState(method, contract)) {
        // F-024 (R14): the default single-output continuation carries the
        // spender-chosen `_newAmount` into the new state UTXO. Without this
        // check a spender sets `_newAmount = 1` and pays the rest of the input
        // value to their own change output — the committed outputs then match
        // the covenant's hash exactly. Value may grow (a deposit) but never
        // shrink below the input amount. addOutput/addRawOutput methods size
        // their outputs explicitly and terminal methods have no continuation.
        // Mirrors 04-anf-lower.ts binding for binding.
        if (add_output_refs.len == 0) {
            const amount_preimage_ref = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            const input_amount_ref = try ctx.emit(.{ .call = .{
                .func = "extractAmount",
                .args = try ctx.allocSlice(&.{amount_preimage_ref}),
            } });
            const new_amount_check_ref = try ctx.emit(.{ .load_param = .{ .name = "_newAmount" } });
            const amount_ok_ref = try ctx.emit(.{ .bin_op = .{
                .op = ">=",
                .left = new_amount_check_ref,
                .right = input_amount_ref,
            } });
            _ = try ctx.emit(.{ .assert = .{ .value = amount_ok_ref } });
        }

        // Build the P2PKH change output for hashOutputs verification.
        //
        // Issue #116: the SDK's buildCallTransaction OMITS the change output when
        // `change <= 0` (an exact-cover call) and passes `_changeAmount = 0`.
        // Gate the change segment on `_changeAmount != 0` at runtime so the hashed
        // output set matches the SDK at the exact-zero boundary — the segment is
        // the P2PKH change output when non-zero, and empty bytes (cat with empty
        // is a no-op) when zero, reproducing the omission. For any change > 0 the
        // hashed bytes are unchanged; only the emitted script gains the guard.
        //
        // N-038: under a SIGHASH_SINGLE base there is no change segment.
        var change_output_ref: ?[]const u8 = null;
        if (needs_change_output) {
            const change_pkh_ref = try ctx.emit(.{ .load_param = .{ .name = "_changePKH" } });
            const change_amount_ref = try ctx.emit(.{ .load_param = .{ .name = "_changeAmount" } });
            const zero_ref = try ctx.emit(makeLoadConstInt(0));
            const change_nonzero_ref = try ctx.emit(.{ .bin_op = .{
                .op = "!==",
                .left = change_amount_ref,
                .right = zero_ref,
            } });
            var change_then_ctx = try ctx.subContext();
            _ = try change_then_ctx.emit(.{ .call = .{
                .func = "buildChangeOutput",
                .args = try change_then_ctx.allocSlice(&.{ change_pkh_ref, change_amount_ref }),
            } });
            ctx.syncCounter(&change_then_ctx);
            var change_else_ctx = try ctx.subContext();
            _ = try change_else_ctx.emit(makeLoadConstString(change_else_ctx.allocator, ""));
            ctx.syncCounter(&change_else_ctx);
            const change_if = try ctx.allocator.create(types.ANFIf);
            change_if.* = .{
                .cond = change_nonzero_ref,
                .then = try change_then_ctx.bindings.toOwnedSlice(ctx.allocator),
                .@"else" = try change_else_ctx.bindings.toOwnedSlice(ctx.allocator),
            };
            change_output_ref = try ctx.emit(.{ .@"if" = change_if });
        }

        if (add_output_refs.len > 0) {
            // Multi-output: concat all state outputs, then all data outputs,
            // then change output, then hash, verify.
            var accumulated: []const u8 = add_output_refs[0];
            for (add_output_refs[1..]) |aor| {
                accumulated = try ctx.emit(.{ .call = .{
                    .func = "cat",
                    .args = try ctx.allocSlice(&.{ accumulated, aor }),
                } });
            }
            for (add_data_output_refs) |dref| {
                accumulated = try ctx.emit(.{ .call = .{
                    .func = "cat",
                    .args = try ctx.allocSlice(&.{ accumulated, dref }),
                } });
            }
            if (change_output_ref) |cref| {
                accumulated = try ctx.emit(.{ .call = .{
                    .func = "cat",
                    .args = try ctx.allocSlice(&.{ accumulated, cref }),
                } });
            }
            const hash_ref = try ctx.emit(.{ .call = .{
                .func = "hash256",
                .args = try ctx.allocSlice(&.{accumulated}),
            } });
            const preimage_ref2 = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            const output_hash_ref = try ctx.emit(.{ .call = .{
                .func = "extractOutputHash",
                .args = try ctx.allocSlice(&.{preimage_ref2}),
            } });
            const eq_ref = try ctx.emit(.{ .bin_op = .{
                .op = "===",
                .left = hash_ref,
                .right = output_hash_ref,
                .result_type = "bytes",
            } });
            _ = try ctx.emit(.{ .assert = .{ .value = eq_ref, .is_auto_injected_state_check = true } });
        } else {
            // Single-output continuation: build raw state output bytes, then
            // splice in declared data outputs, then concat with change,
            // then hash.
            // D25: a bound contract first records the spent outpoint in its
            // hidden last state field, so this continuation differs from
            // every other input's and no two inputs can share one output list.
            if (continuation_binding.bindsOutpoint(ctx.contract)) {
                const binding_ref = try emitOutpointBinding(ctx);
                _ = try ctx.emit(.{ .update_prop = .{
                    .name = continuation_binding.TWIN_BINDING_FIELD,
                    .value = binding_ref,
                } });
            }
            const state_script_ref = try ctx.emit(.{ .get_state_script = {} });
            const preimage_ref2 = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            const new_amount_ref = try ctx.emit(.{ .load_param = .{ .name = "_newAmount" } });
            const contract_output_ref = try ctx.emit(.{ .call = .{
                .func = "computeStateOutput",
                .args = try ctx.allocSlice(&.{ preimage_ref2, state_script_ref, new_amount_ref }),
            } });
            var accumulated: []const u8 = contract_output_ref;
            for (add_data_output_refs) |dref| {
                accumulated = try ctx.emit(.{ .call = .{
                    .func = "cat",
                    .args = try ctx.allocSlice(&.{ accumulated, dref }),
                } });
            }
            const all_outputs = if (change_output_ref) |cref| try ctx.emit(.{ .call = .{
                .func = "cat",
                .args = try ctx.allocSlice(&.{ accumulated, cref }),
            } }) else accumulated;
            const hash_ref = try ctx.emit(.{ .call = .{
                .func = "hash256",
                .args = try ctx.allocSlice(&.{all_outputs}),
            } });
            const preimage_ref4 = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            const output_hash_ref = try ctx.emit(.{ .call = .{
                .func = "extractOutputHash",
                .args = try ctx.allocSlice(&.{preimage_ref4}),
            } });
            const eq_ref = try ctx.emit(.{ .bin_op = .{
                .op = "===",
                .left = hash_ref,
                .right = output_hash_ref,
                .result_type = "bytes",
            } });
            _ = try ctx.emit(.{ .assert = .{ .value = eq_ref, .is_auto_injected_state_check = true } });
        }
    }
}

/// D25: `sha256(extractOutpoint(txPreimage))`, the value a bound contract
/// stores in its hidden last state field in every continuation it makes
/// (mirrors `emitOutpointBinding` in stateful-scaffold.ts). Returns the hash's
/// binding name.
fn emitOutpointBinding(ctx: *LowerCtx) LowerError![]const u8 {
    const preimage_ref = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
    const outpoint_ref = try ctx.emit(.{ .call = .{
        .func = "extractOutpoint",
        .args = try ctx.allocSlice(&.{preimage_ref}),
    } });
    return try ctx.emit(.{ .call = .{
        .func = "sha256",
        .args = try ctx.allocSlice(&.{outpoint_ref}),
    } });
}

// ============================================================================
// MethodScope -- per-method bookkeeping SHARED with every sub-context
// ============================================================================

/// State that belongs to the METHOD BODY, not to the block currently lowering.
/// `subContext()` builds each `if` arm / `for` body / ternary arm in a fresh
/// `LowerCtx` and re-plumbs the parent's state field by field; the arm's own
/// copies are then discarded when its bindings are moved to the parent. Any
/// per-method fact an arm DISCOVERS therefore has to live behind a pointer the
/// parent also holds, or it is lost.
///
/// R-072: the three fields below are exactly that — written by the intent
/// intrinsics wherever they are called, read once at the end of the method.
/// Kept together, and shared by pointer, so the next field of this kind has an
/// obvious home instead of becoming a fourth hand-plumbed line in
/// `subContext`. Mirrors Go's `methodScopeT`
/// (compilers/go/frontend/anf_lower.go), which shares the same struct by
/// pointer for the same reason.
const MethodScope = struct {
    /// Intent sub-covenant intrinsics (BSVM Phase 13). Auto-injected witness
    /// params needed by extractPrevOutputScript (`_prevOutScript_<i>`) and
    /// requireOutputP2PKH (`_serialisedOutputs`). Insertion-order list +
    /// dedup set; appended to the method's ABI params list AFTER txPreimage.
    auto_injected_params: std.ArrayListUnmanaged(ParamNode) = .empty,
    auto_injected_set: std.StringHashMapUnmanaged(void) = .empty,
    /// N-046 / N-047: the last `<name>@<n>` suffix handed out in this method,
    /// shared by every sub-context and inlined helper body.
    shadow_seq: u32 = 0,
    /// F-0167: the binding names declared by each inlined helper body being
    /// lowered (innermost last), and every binding name an inlined body that
    /// has already been left declared in this method. A helper that ends on a
    /// named local hands the caller that local's NAME as the call's value, and
    /// the helper's scope is gone by the time a second inline in the same
    /// expression declares the same name, so `this.h(a) + this.h(b)` read the
    /// second binding twice. A declaration in an inlined body is therefore
    /// renamed when a FINISHED inlined body already bound its name. A body's
    /// names join the set only when the body is left, so sibling scopes inside
    /// one body keep their names, and a helper inlined once keeps its IR. The
    /// keys are borrowed binding names.
    inlined_bodies: std.ArrayListUnmanaged(std.StringHashMapUnmanaged(void)) = .empty,
    inlined_binding_names: std.StringHashMapUnmanaged(void) = .empty,

    /// N-046: a method-unique `<name>@<n>` binding name.
    fn nextShadowName(self: *MethodScope, allocator: Allocator, name: []const u8) Allocator.Error![]const u8 {
        self.shadow_seq += 1;
        return std.fmt.allocPrint(allocator, "{s}@{d}", .{ name, self.shadow_seq });
    }

    /// Record an intent-intrinsic-injected witness param. Idempotent — a
    /// repeat call with the same name is a no-op. Insertion order is
    /// preserved so the ABI augmentation appends them in source order.
    fn recordAutoInjectedParam(
        self: *MethodScope,
        allocator: Allocator,
        name: []const u8,
        type_info: RunarType,
        type_name: []const u8,
    ) Allocator.Error!void {
        if (self.auto_injected_set.contains(name)) return;
        try self.auto_injected_set.put(allocator, name, {});
        try self.auto_injected_params.append(allocator, .{
            .name = name,
            .type_info = type_info,
            .type_name = type_name,
        });
    }

    fn deinit(self: *MethodScope, allocator: Allocator) void {
        self.auto_injected_params.deinit(allocator);
        self.auto_injected_set.deinit(allocator);
        for (self.inlined_bodies.items) |*body| body.deinit(allocator);
        self.inlined_bodies.deinit(allocator);
        self.inlined_binding_names.deinit(allocator);
    }
};

// ============================================================================
// LowerCtx -- manages temp variable generation and binding emission
// ============================================================================

/// N-016: suffix of the binding name of a local that shadows a property.
const SHADOW_LOCAL_SUFFIX = "@local";

/// N-016 / N-046: the source spelling of a local's binding name (undoes
/// `localName` and `declareLocal`: everything before the first `@`).
fn sourceLocalName(binding_name: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, binding_name, '@')) |at| {
        return binding_name[0..at];
    }
    return binding_name;
}

/// N-047: the caller scope saved around an inlined helper body.
const InlinedScopeState = struct {
    scope_renames: std.StringHashMapUnmanaged([]const u8),
    local_names: std.StringHashMapUnmanaged(void),
    local_aliases: std.StringHashMapUnmanaged([]const u8),
    loop_vars: std.StringHashMapUnmanaged(void),
    array_plan: *const array_locals.Plan,
    scalar_arrays: std.StringHashMapUnmanaged(usize),
    slotless_arrays: std.StringHashMapUnmanaged(void),
};

const EMPTY_ARRAY_PLAN = array_locals.Plan{};

const LowerCtx = struct {
    allocator: Allocator,
    contract: ContractNode,
    /// F-0169: this context lowers a method that is not public (a private
    /// helper that stays a `method_call`, or the constructor). Its parameters
    /// and the properties it reads hold whatever its caller passed or stored,
    /// so the lift trusts none of them (see `liftSeedWritten`).
    lift_untrusted_inputs: bool = false,
    bindings: std.ArrayListUnmanaged(ANFBinding),
    counter: u32,
    local_names: std.StringHashMapUnmanaged(void),
    param_names: std.StringHashMapUnmanaged(void),
    local_aliases: std.StringHashMapUnmanaged([]const u8),
    /// N-016: private-helper params renamed because they shadow a property.
    renamed_private_params: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// N-016: loop variables in scope whose name is a property's.
    shadowing_loop_vars: std.StringHashMapUnmanaged(void) = .empty,
    /// N-046 / N-047: source name -> binding name of a declaration that reused
    /// a name already bound in an enclosing scope (an outer local, a parameter,
    /// a loop variable, or, inside an inlined helper, a caller local). Copied
    /// by value into sub-contexts, so the rename ends with the declaring block.
    scope_renames: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// N-046: source names of the loop variables in scope.
    loop_vars: std.StringHashMapUnmanaged(void) = .empty,
    /// How the array locals of the body being lowered are bound (see
    /// `array_locals.zig`).
    array_plan: *const array_locals.Plan = &EMPTY_ARRAY_PLAN,
    /// Array locals bound element by element: binding name -> element count.
    scalar_arrays: std.StringHashMapUnmanaged(usize) = .empty,
    /// The other array locals in scope, by binding name. They have no stack
    /// slot.
    slotless_arrays: std.StringHashMapUnmanaged(void) = .empty,
    add_output_refs: std.ArrayListUnmanaged([]const u8),
    /// Tracks addDataOutput binding refs — data outputs are included in the
    /// continuation hash AFTER state outputs and BEFORE the change output.
    add_data_output_refs: std.ArrayListUnmanaged([]const u8),
    /// Param substitution stack used when inlining a private method's body
    /// directly into this context. While the inlined body lowers, identifier
    /// references to that param resolve to the caller's arg ref instead of
    /// emitting load_param. Stacked so nested inlines compose correctly.
    /// Mirrors TS / Go reference compilers' paramAliasStack.
    param_alias_stack: std.StringHashMapUnmanaged(std.ArrayListUnmanaged([]const u8)),
    /// Current source location — set before lowering each statement, stamped on bindings.
    current_source_loc: ?types.SourceLocation = null,
    /// The per-method intrinsic scope this context OWNS. Only ever read
    /// through `methodScope()`, and only meaningful on the context a method
    /// body is lowered into — a sub-context leaves its own copy empty and
    /// borrows the owner's via `method_scope` below.
    owned_method_scope: MethodScope = .{},
    /// Non-null in every context produced by `subContext()`: a borrowed
    /// pointer to the method context's `owned_method_scope`. R-072 — an
    /// intrinsic called inside an `if` arm / `for` body / ternary arm must
    /// register its witness param where the method's ABI augmentation will
    /// see it.
    method_scope: ?*MethodScope = null,
    /// Issue #123: the declared non-default `@sighash` flag for the method
    /// being lowered, so a MANUAL checkPreimage(pre) call binds under the same
    /// mode as the method's declared sighash. Null = default ALL|FORKID,
    /// keeping the pinned binding blob unchanged. Propagated into sub-contexts
    /// so a manual call inside an if/for body picks it up.
    sighash_flag: ?i32 = null,
    /// Ports #170: the method's `@bindingVariant all`, inherited by
    /// sub-contexts like `sighash_flag`. False = default lowS.
    binding_variant_all: bool = false,
    /// True in every context produced by `subContext()` — inside an if arm, a
    /// loop body, or an inlined helper's block — and false only in the context
    /// a method's own body is lowered into. `liftBranchUpdateProps` walks
    /// `method.body` and does NOT recurse, so an `if` its recogniser accepts is
    /// only actually REWRITTEN at method top level.
    nested: bool = false,
    /// R-072. `requireOutputP2PKH` emits its
    /// `hash256(_serialisedOutputs) === extractOutputHash(txPreimage)`
    /// commitment at most once per CONTROL-FLOW PATH, so this lives on the
    /// context and deliberately NOT on `MethodScope` (which sub-contexts borrow
    /// by pointer).
    ///
    /// `subContext()` copies the parent's value in, because a commitment on a
    /// dominating path really has been established by the time the nested block
    /// runs; the copy means writes inside the block stay there, so an `if`'s two
    /// arms cannot latch the flag for each other. Exactly one arm executes on
    /// chain, and the arm-local per-output assertion only compares a substring
    /// of the spender-supplied `_serialisedOutputs` witness: an arm without its
    /// own commitment constrains nothing about the transaction's real outputs,
    /// and the bond it claims to enforce can be satisfied with invented bytes.
    did_emit_hash_outputs_check: bool = false,
    /// N-202: the product of the counts of every for-loop enclosing the block
    /// this context lowers (1 at method top level). Copied unchanged into if /
    /// ternary arms; a loop body gets `enclosing * count`. The per-loop
    /// MAX_LOOP_COUNT check bounds one loop; this bounds the unrolled work along
    /// a nesting path, the rule the --ir loader applies (F-283).
    enclosing_loop_count: u64 = 1,
    /// Optional sink for the detail behind a refusal (see `LowerDiagnostic`).
    /// Null when the caller used `lowerToANF`. Propagated into sub-contexts so
    /// a refusal raised inside an if/for body still reaches the caller.
    diagnostic: ?*LowerDiagnostic = null,

    fn init(allocator: Allocator, contract: ContractNode) LowerCtx {
        return .{
            .allocator = allocator,
            .contract = contract,
            .bindings = .empty,
            .counter = 0,
            .local_names = .empty,
            .param_names = .empty,
            .local_aliases = .empty,
            .add_output_refs = .empty,
            .add_data_output_refs = .empty,
            .param_alias_stack = .empty,
        };
    }

    /// The per-method intrinsic scope: the owner's own struct, or the pointer
    /// a `subContext()` borrowed from it.
    fn methodScope(self: *LowerCtx) *MethodScope {
        return self.method_scope orelse &self.owned_method_scope;
    }

    fn freshTemp(self: *LowerCtx) ![]const u8 {
        const name = try std.fmt.allocPrint(self.allocator, "t{d}", .{self.counter});
        self.counter += 1;
        return name;
    }

    fn emit(self: *LowerCtx, value: ANFValue) LowerError![]const u8 {
        const name = try self.freshTemp();
        try self.bindings.append(self.allocator, ANFBinding{ .name = name, .value = value, .source_loc = self.current_source_loc });
        return name;
    }

    fn emitNamed(self: *LowerCtx, name: []const u8, value: ANFValue) LowerError!void {
        try self.bindings.append(self.allocator, ANFBinding{ .name = name, .value = value, .source_loc = self.current_source_loc });
    }

    fn addLocal(self: *LowerCtx, name: []const u8) Allocator.Error!void {
        try self.local_names.put(self.allocator, name, {});
    }

    fn isLocal(self: *const LowerCtx, name: []const u8) bool {
        return self.local_names.get(name) != null;
    }

    fn addParam(self: *LowerCtx, name: []const u8) Allocator.Error!void {
        try self.param_names.put(self.allocator, name, {});
    }

    fn isParam(self: *const LowerCtx, name: []const u8) bool {
        return self.param_names.get(name) != null;
    }

    fn setLocalAlias(self: *LowerCtx, local_name: []const u8, binding_name: []const u8) Allocator.Error!void {
        try self.local_aliases.put(self.allocator, local_name, binding_name);
    }

    fn getLocalAlias(self: *const LowerCtx, local_name: []const u8) ?[]const u8 {
        return self.local_aliases.get(local_name);
    }

    fn pushParamAlias(self: *LowerCtx, name: []const u8, alias_ref: []const u8) Allocator.Error!void {
        const gop = try self.param_alias_stack.getOrPut(self.allocator, name);
        if (!gop.found_existing) {
            gop.value_ptr.* = .empty;
        }
        try gop.value_ptr.append(self.allocator, alias_ref);
    }

    fn popParamAlias(self: *LowerCtx, name: []const u8) void {
        if (self.param_alias_stack.getPtr(name)) |list_ptr| {
            if (list_ptr.items.len > 0) {
                _ = list_ptr.pop();
            }
            if (list_ptr.items.len == 0) {
                list_ptr.deinit(self.allocator);
                _ = self.param_alias_stack.remove(name);
            }
        }
    }

    fn getParamAlias(self: *const LowerCtx, name: []const u8) ?[]const u8 {
        if (self.param_alias_stack.get(name)) |list| {
            if (list.items.len == 0) return null;
            return list.items[list.items.len - 1];
        }
        return null;
    }

    /// True iff `name` is a private method that (transitively) emits state or
    /// data outputs. Triggers ANF-level inlining so the helper's add_output /
    /// add_data_output refs register on the caller's continuation hash.
    fn shouldInlinePrivate(self: *const LowerCtx, name: []const u8) bool {
        const m = lookupPrivateMethod(self.contract, name) orelse return false;
        // N-070: a helper that calls requireOutputP2PKH is inlined too, so the
        // _serialisedOutputs witness lands on the public method. N-315: the
        // same for extractPrevOutputScript and _prevOutScript_<i>.
        return methodHasAddOutput(m, self.contract) or methodHasAddDataOutput(m, self.contract) or
            methodCallsRequireOutputP2PKH(m, self.contract, false) or
            methodCallsExtractPrevOutputScript(m, self.contract);
    }

    /// Refuse a call to a private method whose argument count does not match
    /// that method's parameter count.
    ///
    /// R-189: typecheck resolves a BARE-IDENTIFIER call against the builtin
    /// table first, while ANF lowering resolves it against the contract's
    /// private methods first. A private method that shadows a builtin name
    /// with a different arity — `private min(a, b, c)` called as `min(x, y)` —
    /// therefore passes the arity check for `min` the BUILTIN and then lowers
    /// as `min` the METHOD. Nothing forbids the shadowing.
    ///
    /// Downstream, params and args were zipped with `@min(params.len,
    /// args.len)`, so the surplus was dropped on the floor: the extra argument
    /// was evaluated and discarded, or the unbound parameter compiled to a
    /// dangling reference. When the unbound parameter happened to be UNUSED
    /// the contract compiled clean — an arity mismatch silently accepted. When
    /// it was used, it surfaced two passes later as "method parameter 'c' is
    /// not on the stack", naming a pass the author never wrote in.
    ///
    /// Refused here, where both counts are known, on every call form and for
    /// both the inlined and the method_call lowering path.
    fn checkPrivateCallArity(self: *LowerCtx, name: []const u8, arg_refs: []const []const u8) LowerError!void {
        const m = lookupPrivateMethod(self.contract, name) orelse return;
        // N-453: a StatefulContext handle is not an argument (the call site
        // drops it, see `withoutStatefulContextArgs`).
        const expected = valueParamCount(m.params);
        if (expected == arg_refs.len) return;
        self.setDiagnostic(
            "private method '{s}' expects {d} argument(s), got {d}.",
            .{ name, expected, arg_refs.len },
        );
        return LowerError.PrivateCallArityMismatch;
    }

    fn addOutputRef(self: *LowerCtx, ref: []const u8) Allocator.Error!void {
        try self.add_output_refs.append(self.allocator, ref);
    }

    fn getAddOutputRefs(self: *const LowerCtx) []const []const u8 {
        return self.add_output_refs.items;
    }

    /// Track an addDataOutput binding ref — kept separate from state output
    /// refs so the continuation-hash composition can concatenate data
    /// outputs after state outputs and before the change output.
    fn addDataOutputRef(self: *LowerCtx, ref: []const u8) Allocator.Error!void {
        try self.add_data_output_refs.append(self.allocator, ref);
    }

    fn getAddDataOutputRefs(self: *const LowerCtx) []const []const u8 {
        return self.add_data_output_refs.items;
    }

    fn isProperty(self: *const LowerCtx, name: []const u8) bool {
        for (self.contract.properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    /// N-016: the ANF binding name for a source-level local (or loop variable,
    /// or private-helper parameter) called `name`. Binding names and property
    /// names share one namespace downstream — stack lowering resolves
    /// `load_prop` / `update_prop` / the state continuation / an `if`'s
    /// `results` by name — so a local bound as `x` next to a property `x` made
    /// `this.x` read the local. A property-named local is bound under
    /// `<name>@local` (`@` is in no surface's identifiers, so it cannot collide
    /// with a property, another local or a temp); every other name is returned
    /// unchanged, keeping non-shadowing ANF byte-identical.
    fn localName(self: *const LowerCtx, name: []const u8) Allocator.Error![]const u8 {
        if (self.scope_renames.get(name)) |renamed| return renamed;
        if (!self.isProperty(name)) return name;
        return std.fmt.allocPrint(self.allocator, "{s}" ++ SHADOW_LOCAL_SUFFIX, .{name});
    }

    /// N-016: the in-scope binding of a local that shadows property `name`,
    /// or null. Non-allocating (a lookup must not leak a probe string).
    fn shadowLocalBinding(self: *const LowerCtx, name: []const u8) ?[]const u8 {
        if (!self.isProperty(name)) return null;
        var it = self.local_names.keyIterator();
        while (it.next()) |key| {
            const k = key.*;
            if (k.len == name.len + SHADOW_LOCAL_SUFFIX.len and
                std.mem.startsWith(u8, k, name) and
                std.mem.endsWith(u8, k, SHADOW_LOCAL_SUFFIX)) return k;
        }
        return null;
    }

    /// N-016: the binding a read of / write to the bare identifier `name`
    /// resolves to when it names a local — the renamed binding of a local that
    /// shadows a property, otherwise the name itself, exactly as before.
    fn localTarget(self: *const LowerCtx, name: []const u8) []const u8 {
        if (self.scope_renames.get(name)) |renamed| return renamed;
        return self.shadowLocalBinding(name) orelse name;
    }

    /// N-046 / N-047: the binding name of a block-scoped declaration of `name`.
    /// A declaration that reuses a name already bound in an enclosing scope (an
    /// outer local, a parameter, a loop variable, an inlined helper's
    /// parameter) is bound under the fresh `<name>@<n>` and recorded in this
    /// scope, so it can never be mistaken for a reassignment of the outer
    /// binding (if-arm reconciliation matches arm bindings to outer locals BY
    /// NAME). A declaration that collides with nothing keeps `localName(name)`,
    /// which keeps non-shadowing ANF byte-identical.
    fn declareLocal(self: *LowerCtx, name: []const u8) Allocator.Error![]const u8 {
        const in_scope = self.scope_renames.contains(name) or
            self.isLocal(self.localTarget(name)) or
            self.isParam(name) or
            self.getParamAlias(name) != null or
            self.loop_vars.contains(name) or
            // F-0167: taken by an earlier inlined helper body in this method.
            (self.methodScope().inlined_bodies.items.len > 0 and self.inlinedBindingTaken(name));
        const binding = if (!in_scope) try self.localName(name) else blk: {
            const fresh = try self.methodScope().nextShadowName(self.allocator, name);
            try self.scope_renames.put(self.allocator, name, fresh);
            break :blk fresh;
        };
        const ms = self.methodScope();
        if (ms.inlined_bodies.items.len > 0) {
            try ms.inlined_bodies.items[ms.inlined_bodies.items.len - 1].put(self.allocator, binding, {});
        }
        return binding;
    }

    /// F-0167: whether `localName(name)` was already bound by a declaration in
    /// an inlined helper body of this method that has been left. Non-allocating, like
    /// `shadowLocalBinding`.
    fn inlinedBindingTaken(self: *LowerCtx, name: []const u8) bool {
        const taken = &self.methodScope().inlined_binding_names;
        if (self.scope_renames.get(name)) |renamed| return taken.contains(renamed);
        if (!self.isProperty(name)) return taken.contains(name);
        var it = taken.keyIterator();
        while (it.next()) |key| {
            const k = key.*;
            if (k.len == name.len + SHADOW_LOCAL_SUFFIX.len and
                std.mem.startsWith(u8, k, name) and
                std.mem.endsWith(u8, k, SHADOW_LOCAL_SUFFIX)) return true;
        }
        return false;
    }

    /// N-047: enter an inlined private helper's body. The helper is its own
    /// lexical scope: none of the caller's renames apply inside it, and none of
    /// its locals outlive it. Returns the state `leaveInlinedScope` restores.
    fn enterInlinedScope(self: *LowerCtx) Allocator.Error!InlinedScopeState {
        const saved = InlinedScopeState{
            .scope_renames = self.scope_renames,
            .local_names = try self.local_names.clone(self.allocator),
            .local_aliases = try self.local_aliases.clone(self.allocator),
            .loop_vars = try self.loop_vars.clone(self.allocator),
            .array_plan = self.array_plan,
            .scalar_arrays = self.scalar_arrays,
            .slotless_arrays = self.slotless_arrays,
        };
        self.scope_renames = .empty;
        self.scalar_arrays = .empty;
        self.slotless_arrays = .empty;
        try self.methodScope().inlined_bodies.append(self.allocator, .empty);
        return saved;
    }

    fn leaveInlinedScope(self: *LowerCtx, saved: InlinedScopeState) Allocator.Error!void {
        const ms = self.methodScope();
        var body = ms.inlined_bodies.pop().?;
        defer body.deinit(self.allocator);
        var it = body.keyIterator();
        while (it.next()) |key| try ms.inlined_binding_names.put(self.allocator, key.*, {});
        self.scope_renames.deinit(self.allocator);
        self.local_names.deinit(self.allocator);
        self.local_aliases.deinit(self.allocator);
        self.loop_vars.deinit(self.allocator);
        self.scalar_arrays.deinit(self.allocator);
        self.slotless_arrays.deinit(self.allocator);
        self.scope_renames = saved.scope_renames;
        self.local_names = saved.local_names;
        self.local_aliases = saved.local_aliases;
        self.loop_vars = saved.loop_vars;
        self.array_plan = saved.array_plan;
        self.scalar_arrays = saved.scalar_arrays;
        self.slotless_arrays = saved.slotless_arrays;
    }

    /// N-016: the `load_param` name a source parameter resolves to.
    fn paramSlot(self: *const LowerCtx, name: []const u8) []const u8 {
        return self.renamed_private_params.get(name) orelse name;
    }

    /// N-360: the binding a WRITE to the bare identifier `name` rebinds — the
    /// local's binding when a local of that name is in scope, else a renamed
    /// parameter's slot (it is read from there), else the name itself.
    fn writeTarget(self: *const LowerCtx, name: []const u8) []const u8 {
        const local = self.localTarget(name);
        if (self.isLocal(local)) return local;
        if (self.isParam(name)) return self.paramSlot(name);
        return local;
    }

    /// N-360: whether `name` is the `load_param` slot of one of this method's
    /// parameters.
    fn isParamSlot(self: *const LowerCtx, name: []const u8) bool {
        var it = self.param_names.keyIterator();
        while (it.next()) |key| {
            if (std.mem.eql(u8, self.paramSlot(key.*), name)) return true;
        }
        return false;
    }

    fn subContext(self: *LowerCtx) Allocator.Error!LowerCtx {
        var sub = LowerCtx.init(self.allocator, self.contract);
        sub.counter = self.counter;
        // #123: nested manual checkPreimage inherits the method's mode.
        sub.sighash_flag = self.sighash_flag;
        sub.binding_variant_all = self.binding_variant_all;
        sub.nested = true;
        // A refusal raised inside the branch must reach the same sink.
        sub.diagnostic = self.diagnostic;
        // R-072: borrowed, not copied. A witness param an intrinsic registers
        // inside this branch has to land on the list the METHOD's ABI
        // augmentation reads; copying by value would lose it.
        sub.method_scope = self.methodScope();
        // R-072: the hashOutputs commitment flag travels the other way — copied
        // by VALUE. A parent commitment dominates this block, but one emitted
        // inside it must not flow back out to a sibling arm.
        sub.did_emit_hash_outputs_check = self.did_emit_hash_outputs_check;
        // N-202: if / ternary arms inherit the enclosing loop product.
        sub.enclosing_loop_count = self.enclosing_loop_count;
        // Copy local names
        var local_it = self.local_names.iterator();
        while (local_it.next()) |entry| {
            try sub.local_names.put(self.allocator, entry.key_ptr.*, {});
        }
        // Copy param names
        var param_it = self.param_names.iterator();
        while (param_it.next()) |entry| {
            try sub.param_names.put(self.allocator, entry.key_ptr.*, {});
        }
        // Copy local aliases
        var alias_it = self.local_aliases.iterator();
        while (alias_it.next()) |entry| {
            try sub.local_aliases.put(self.allocator, entry.key_ptr.*, entry.value_ptr.*);
        }
        // N-016: copy the shadowing renames.
        var rp_it = self.renamed_private_params.iterator();
        while (rp_it.next()) |entry| {
            try sub.renamed_private_params.put(self.allocator, entry.key_ptr.*, entry.value_ptr.*);
        }
        var lv_it = self.shadowing_loop_vars.iterator();
        while (lv_it.next()) |entry| {
            try sub.shadowing_loop_vars.put(self.allocator, entry.key_ptr.*, {});
        }
        // N-046: the block inherits the enclosing renames and loop variables
        // by value, so a rename made inside it ends with it.
        var sr_it = self.scope_renames.iterator();
        while (sr_it.next()) |entry| {
            try sub.scope_renames.put(self.allocator, entry.key_ptr.*, entry.value_ptr.*);
        }
        var loop_it = self.loop_vars.iterator();
        while (loop_it.next()) |entry| {
            try sub.loop_vars.put(self.allocator, entry.key_ptr.*, {});
        }
        sub.array_plan = self.array_plan;
        sub.scalar_arrays = try self.scalar_arrays.clone(self.allocator);
        sub.slotless_arrays = try self.slotless_arrays.clone(self.allocator);
        // Deep-copy the inlined-param alias stack. `inlinePrivateMethodCall`
        // pushes the caller's argument refs onto the CURRENT context before
        // lowering the private body; without this, an `if` arm / `for` body /
        // ternary arm inside that body lowers with no aliases and falls through
        // to `load_param` naming the PRIVATE's own parameter — which resolves to
        // the CALLER's same-named parameter instead of the argument that was
        // passed in. `spec/semantics.md` §6.3 makes inlining substitution, so the
        // helper form and the hand-inlined form must compile to the same script.
        // Copied (not shared) because push/pop inside the nested block are
        // balanced there and must not disturb the parent's frames.
        var pa_it = self.param_alias_stack.iterator();
        while (pa_it.next()) |entry| {
            var copy: std.ArrayListUnmanaged([]const u8) = .empty;
            try copy.appendSlice(self.allocator, entry.value_ptr.items);
            try sub.param_alias_stack.put(self.allocator, entry.key_ptr.*, copy);
        }
        return sub;
    }

    /// Record the detail behind a refusal about to be returned as a
    /// `LowerError`. A no-op when the caller passed no sink; a formatting /
    /// allocation failure leaves the sink empty rather than masking the
    /// refusal, so the typed error is always what the caller sees.
    fn setDiagnostic(self: *LowerCtx, comptime fmt: []const u8, args: anytype) void {
        const sink = self.diagnostic orelse return;
        sink.message = std.fmt.allocPrint(self.allocator, fmt, args) catch null;
    }

    /// Narrow an `asm({...})` arity literal to the `i32` the `raw_script` node
    /// carries, or refuse it. `@intCast` on an out-of-range value is illegal
    /// behaviour (a safety-checked panic in Debug/ReleaseSafe, undefined
    /// behaviour in ReleaseFast), and `in_arity: 3000000000` is an ordinary
    /// `i64` literal. The window is the Go tier's (`ir.IntValueExact`). F-0003.
    fn asmArity(self: *LowerCtx, comptime which: []const u8, value: i64) LowerError!i32 {
        return std.math.cast(i32, value) orelse {
            self.setDiagnostic(
                "asm() " ++ which ++ ": value {d} is out of range for a compile-time integer",
                .{value},
            );
            return LowerError.AsmArityOutOfRange;
        };
    }

    /// Refuse a loop whose iteration count overflowed the i64 arithmetic that
    /// computes it. The bound is all that is left to name — the count itself is
    /// the thing that could not be represented.
    fn refuseLoopCount(self: *LowerCtx, bound: i64) LowerError {
        self.setDiagnostic(
            "For loop unrolls to more iterations than can be counted (bound {d}), " ++
                "exceeding the maximum loop count of {d}.",
            .{ bound, types.MAX_LOOP_COUNT },
        );
        return LowerError.LoopCountTooLarge;
    }

    fn syncCounter(self: *LowerCtx, sub: *const LowerCtx) void {
        if (sub.counter > self.counter) {
            self.counter = sub.counter;
        }
    }

    fn deinit(self: *LowerCtx) void {
        self.local_names.deinit(self.allocator);
        self.param_names.deinit(self.allocator);
        self.local_aliases.deinit(self.allocator);
        self.renamed_private_params.deinit(self.allocator);
        self.shadowing_loop_vars.deinit(self.allocator);
        self.scope_renames.deinit(self.allocator);
        self.loop_vars.deinit(self.allocator);
        self.scalar_arrays.deinit(self.allocator);
        self.slotless_arrays.deinit(self.allocator);
        self.add_output_refs.deinit(self.allocator);
        self.add_data_output_refs.deinit(self.allocator);
        var alias_it = self.param_alias_stack.iterator();
        while (alias_it.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.param_alias_stack.deinit(self.allocator);
        // Only the OWNER frees the scope. A sub-context's own
        // `owned_method_scope` is always empty (it borrowed the owner's), and
        // freeing the BORROWED one here would hand the method context a pair
        // of already-freed maps to keep writing into.
        if (self.method_scope == null) self.owned_method_scope.deinit(self.allocator);
    }

    /// Record an intent-intrinsic-injected witness param on the per-method
    /// scope, so a call inside a nested block registers where the method's ABI
    /// augmentation will read it.
    fn recordAutoInjectedParam(self: *LowerCtx, name: []const u8, type_info: RunarType, type_name: []const u8) Allocator.Error!void {
        try self.methodScope().recordAutoInjectedParam(self.allocator, name, type_info, type_name);
    }

    /// Allocate a slice of string refs on the arena allocator.
    fn allocSlice(self: *LowerCtx, items: []const []const u8) LowerError![]const []const u8 {
        const result = try self.allocator.alloc([]const u8, items.len);
        @memcpy(result, items);
        return result;
    }
};

// ============================================================================
// Statement lowering
// ============================================================================

fn lowerStatements(ctx: *LowerCtx, stmts: []const Statement) LowerError!void {
    try lowerStatementsWithReads(ctx, stmts, &EMPTY_NAME_SET);
}

/// Lower a statement block, threading down the set of identifiers the enclosing
/// blocks still read after this block ends. Only the block-forming statements
/// (if / for) consume it; see `readsAfterStatement`.
fn lowerStatementsWithReads(ctx: *LowerCtx, stmts: []const Statement, reads_after_block: *const NameSet) LowerError!void {
    for (stmts, 0..) |stmt, i| {
        // Early-return nesting: if a then-block ends with return and there's no else-branch,
        // remaining statements become the else-branch.
        if (stmt == .if_stmt) {
            const if_s = stmt.if_stmt;
            // R-298: an EMPTY else-list means the same thing as no else. Keying
            // on null alone suppresses this rewrite for any frontend (or --ir
            // input) that spells it as an empty list, leaving the trailing
            // statements after the if where the last one becomes the result.
            const has_no_else = if (if_s.else_body) |eb| eb.len == 0 else true;
            if (has_no_else and (i + 1 < stmts.len) and branchEndsWithReturn(if_s.then_body)) {
                const remaining = stmts[i + 1 ..];
                // N-467: the rebuilt if keeps the if statement's location, as
                // lowerStatement would give it (TS keeps it on the rebuilt IfStmt).
                const prev_loc = ctx.current_source_loc;
                defer ctx.current_source_loc = prev_loc;
                ctx.current_source_loc = if_s.source_loc orelse ctx.current_source_loc;
                try lowerIfStatementWithElse(ctx, if_s.condition, if_s.then_body, remaining, reads_after_block);
                return;
            }
        }
        // Only the block-forming statements need to know what the code after
        // them still reads; computing it for every statement would be quadratic
        // for no benefit.
        switch (stmt) {
            .if_stmt, .for_stmt => {
                var reads_after = try readsAfterStatement(ctx, stmts, i, reads_after_block);
                try lowerStatementWithReads(ctx, stmt, &reads_after);
            },
            else => try lowerStatement(ctx, stmt),
        }
    }
}

/// The identifiers still readable once statement `index` of this block has run:
/// everything the following statements in this block read, plus whatever the
/// enclosing blocks read after this block.
///
/// Used by `lowerIfStatementFull` to tell a branch-merged local that is dead
/// after the `if` (safe) from one that is still live (not representable
/// alongside a branch output — see `branchOutputRejectionReason`).
fn readsAfterStatement(ctx: *LowerCtx, stmts: []const Statement, index: usize, reads_after_block: *const NameSet) LowerError!NameSet {
    var reads = NameSet{};
    var it = reads_after_block.iterator();
    while (it.next()) |entry| {
        try reads.put(ctx.allocator, entry.key_ptr.*, {});
    }
    for (stmts[index + 1 ..]) |stmt| {
        try collectStatementReads(ctx, stmt, &reads);
    }
    return reads;
}

/// Collect every identifier a statement READS. The Zig AST models an assignment
/// target as a bare name, so it never contributes a read; its index expression
/// (when the target is `this.x[i]`) still can.
fn collectStatementReads(ctx: *LowerCtx, stmt: Statement, out: *NameSet) LowerError!void {
    switch (stmt) {
        .const_decl => |d| try collectExpressionReads(ctx.allocator, d.value, out),
        .let_decl => |d| {
            if (d.value) |v| try collectExpressionReads(ctx.allocator, v, out);
        },
        .assign => |a| {
            if (a.index_target) |ia| try collectExpressionReads(ctx.allocator, ia.index, out);
            try collectExpressionReads(ctx.allocator, a.value, out);
        },
        .if_stmt => |s| {
            try collectExpressionReads(ctx.allocator, s.condition, out);
            for (s.then_body) |inner| try collectStatementReads(ctx, inner, out);
            if (s.else_body) |eb| {
                for (eb) |inner| try collectStatementReads(ctx, inner, out);
            }
        },
        .for_stmt => |s| {
            for (s.body) |inner| try collectStatementReads(ctx, inner, out);
        },
        .assert_stmt => |s| try collectExpressionReads(ctx.allocator, s.condition, out),
        .expr_stmt => |s| try collectExpressionReads(ctx.allocator, s.expr, out),
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |e| try collectExpressionReads(ctx.allocator, e, out);
        },
    }
}

/// N-360: whether any statement writes the bare identifier `name` — an
/// assignment to it, or a `++` / `--` of it — anywhere, nested blocks included.
fn statementsReassign(stmts: []const Statement, name: []const u8) bool {
    for (stmts) |s| {
        if (statementReassigns(s, name)) return true;
    }
    return false;
}

fn statementReassigns(stmt: Statement, name: []const u8) bool {
    return switch (stmt) {
        .const_decl => |d| expressionReassigns(d.value, name),
        .let_decl => |d| if (d.value) |v| expressionReassigns(v, name) else false,
        .assign => |a| (!a.target_is_property and std.mem.eql(u8, a.target, name)) or
            (if (a.index_target) |ia| expressionReassigns(ia.index, name) else false) or
            expressionReassigns(a.value, name),
        .if_stmt => |s| expressionReassigns(s.condition, name) or
            statementsReassign(s.then_body, name) or
            (if (s.else_body) |eb| statementsReassign(eb, name) else false),
        .for_stmt => |s| (if (s.update) |u| statementReassigns(u.*, name) else false) or
            statementsReassign(s.body, name),
        .assert_stmt => |s| expressionReassigns(s.condition, name),
        .expr_stmt => |s| expressionReassigns(s.expr, name),
        .return_stmt => |maybe_expr| if (maybe_expr.value) |e| expressionReassigns(e, name) else false,
    };
}

/// F-0170: the one diagnostic every tier emits for a local read before a
/// later `++`/`--` of it in the same expression.
pub const READ_BEFORE_INCREMENT_FMT = "Local variable '{s}' is read and then changed by ++/-- later in the same expression; " ++
    "the read would see the changed value, which is not source order. " ++
    "Copy it into a separate local in an earlier statement first";

/// F-0170: whether reading `name` lowers to the bare binding name a `++`/`--`
/// of it rebinds (mirrors `lowerIdentifier`'s non-emitting branches).
fn isBareLocalRead(ctx: *const LowerCtx, name: []const u8) bool {
    var local: []const u8 = undefined;
    if (ctx.scope_renames.get(name)) |renamed| {
        local = renamed;
    } else if (ctx.getParamAlias(name) != null or ctx.isParam(name)) {
        return false;
    } else {
        local = ctx.localTarget(name);
    }
    return ctx.isLocal(local) and ctx.getLocalAlias(local) == null and
        std.mem.eql(u8, local, ctx.writeTarget(name));
}

/// F-0170: a bare read of a local is the local's own binding NAME, and it is
/// consumed only when its parent operation is emitted, after every later
/// sibling has been lowered. A later sibling that `++`/`--`es the same local
/// rebinds that name first, so the earlier read would see the new value
/// (`x + x++`, `x += x++`, `x === x++`, `max(x, x++)`, `x + ++x`). Such an
/// expression is refused, the same in every tier. A read AFTER the update in
/// evaluation order (`x++ + x`) is correct and is not affected; neither is a
/// read through a fresh temp (a parameter, a property, an if-merged alias).
fn refuseReadBeforeIncrement(ctx: *LowerCtx, operands: []const Expression) LowerError!void {
    if (operands.len < 2) return;
    for (operands[0 .. operands.len - 1], 0..) |e, i| {
        if (e != .identifier) continue;
        const name = e.identifier;
        if (!isBareLocalRead(ctx, name)) continue;
        for (operands[i + 1 ..]) |later| {
            if (expressionReassigns(later, name)) {
                ctx.setDiagnostic(READ_BEFORE_INCREMENT_FMT, .{name});
                return LowerError.ReadBeforeIncrement;
            }
        }
    }
}

/// The raw call arguments, then the addOutput-flattened view of them (the
/// array literal's elements become siblings of the satoshis argument), as the
/// other tiers check both.
fn refuseReadBeforeIncrementInArgs(ctx: *LowerCtx, args: []const Expression) LowerError!void {
    try refuseReadBeforeIncrement(ctx, args);
    if (args.len == 2 and args[1] == .array_literal) {
        const elems = args[1].array_literal;
        var flat: std.ArrayListUnmanaged(Expression) = .empty;
        try flat.append(ctx.allocator, args[0]);
        try flat.appendSlice(ctx.allocator, elems);
        try refuseReadBeforeIncrement(ctx, flat.items);
    } else {
        try refuseReadBeforeIncrement(ctx, args);
    }
}

fn expressionReassigns(expr: Expression, name: []const u8) bool {
    return switch (expr) {
        .binary_op => |b| expressionReassigns(b.left, name) or expressionReassigns(b.right, name),
        .unary_op => |u| expressionReassigns(u.operand, name),
        .call => |c| blk: {
            for (c.args) |a| {
                if (expressionReassigns(a, name)) break :blk true;
            }
            break :blk false;
        },
        .method_call => |m| blk: {
            for (m.args) |a| {
                if (expressionReassigns(a, name)) break :blk true;
            }
            break :blk false;
        },
        .ternary => |t| expressionReassigns(t.condition, name) or
            expressionReassigns(t.then_expr, name) or
            expressionReassigns(t.else_expr, name),
        .index_access => |ia| expressionReassigns(ia.object, name) or expressionReassigns(ia.index, name),
        .increment => |i| (i.operand == .identifier and std.mem.eql(u8, i.operand.identifier, name)) or
            expressionReassigns(i.operand, name),
        .decrement => |d| (d.operand == .identifier and std.mem.eql(u8, d.operand.identifier, name)) or
            expressionReassigns(d.operand, name),
        .array_literal => |elements| blk: {
            for (elements) |e| {
                if (expressionReassigns(e, name)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

/// Collect every identifier an expression reads.
fn collectExpressionReads(allocator: Allocator, expr: Expression, out: *NameSet) Allocator.Error!void {
    switch (expr) {
        .identifier => |name| try out.put(allocator, name, {}),
        .binary_op => |b| {
            try collectExpressionReads(allocator, b.left, out);
            try collectExpressionReads(allocator, b.right, out);
        },
        .unary_op => |u| try collectExpressionReads(allocator, u.operand, out),
        .call => |c| {
            for (c.args) |a| try collectExpressionReads(allocator, a, out);
        },
        .method_call => |m| {
            for (m.args) |a| try collectExpressionReads(allocator, a, out);
        },
        .ternary => |t| {
            try collectExpressionReads(allocator, t.condition, out);
            try collectExpressionReads(allocator, t.then_expr, out);
            try collectExpressionReads(allocator, t.else_expr, out);
        },
        .index_access => |ia| {
            try collectExpressionReads(allocator, ia.object, out);
            try collectExpressionReads(allocator, ia.index, out);
        },
        .increment => |i| try collectExpressionReads(allocator, i.operand, out),
        .decrement => |d| try collectExpressionReads(allocator, d.operand, out),
        .array_literal => |elements| {
            for (elements) |e| try collectExpressionReads(allocator, e, out);
        },
        // Literals and `this.x` property access read no locals.
        else => {},
    }
}

/// The parts of pass 4 `array_locals` plans with.
const ArrayPlanner = array_locals.Planner(struct {
    pub fn collectReads(allocator: Allocator, expr: Expression, out: *NameSet) Allocator.Error!void {
        return collectExpressionReads(allocator, expr, out);
    }

    pub fn endsWithReturn(stmts: []const Statement) bool {
        return branchEndsWithReturn(stmts);
    }
});

/// The plan for one body's array locals. A body without any allocates nothing.
fn planArrays(allocator: Allocator, body: []const Statement, bound_params: []const []const u8) Allocator.Error!*const array_locals.Plan {
    if (!array_locals.bindsArrayLiteral(body)) return &EMPTY_ARRAY_PLAN;
    const plan = try allocator.create(array_locals.Plan);
    plan.* = try ArrayPlanner.plan(allocator, body, bound_params);
    return plan;
}

/// The binding of element `i` of a scalar array local. No identifier can spell
/// it.
fn arrayElementName(ctx: *LowerCtx, array: []const u8, i: usize) LowerError![]const u8 {
    return std.fmt.allocPrint(ctx.allocator, "{s}@e{d}", .{ array, i });
}

/// The current refs of a scalar array local's elements.
fn arrayElementRefs(ctx: *LowerCtx, array: []const u8) LowerError![][]const u8 {
    const refs = try ctx.allocator.alloc([]const u8, ctx.scalar_arrays.get(array).?);
    for (refs, 0..) |*ref, i| {
        const name = try arrayElementName(ctx, array, i);
        ref.* = ctx.getLocalAlias(name) orelse name;
    }
    return refs;
}

/// The binding a bare identifier names, or null if it names a parameter (or
/// `expr` is no identifier).
fn localBinding(ctx: *const LowerCtx, expr: Expression) ?[]const u8 {
    if (expr != .identifier) return null;
    const name = expr.identifier;
    if (ctx.scope_renames.get(name)) |renamed| return renamed;
    if (ctx.getParamAlias(name) != null or ctx.isParam(name)) return null;
    return ctx.localTarget(name);
}

/// The binding of `expr` if it names a scalar array local.
fn scalarArrayOf(ctx: *const LowerCtx, expr: Expression) ?[]const u8 {
    const binding = localBinding(ctx, expr) orelse return null;
    return if (ctx.scalar_arrays.contains(binding)) binding else null;
}

/// Whether `expr` is an array value that gets no stack slot.
fn isSlotlessArray(ctx: *const LowerCtx, expr: Expression) bool {
    if (expr == .array_literal) return true;
    const binding = localBinding(ctx, expr) orelse return false;
    return ctx.scalar_arrays.contains(binding) or ctx.slotless_arrays.contains(binding);
}

/// The element refs of an array value, or null if they are not known here.
fn lowerArrayElements(ctx: *LowerCtx, expr: Expression) LowerError!?[][]const u8 {
    if (expr == .array_literal) {
        const elems = expr.array_literal;
        try refuseReadBeforeIncrement(ctx, elems);
        const refs = try ctx.allocator.alloc([]const u8, elems.len);
        for (elems, refs) |elem, *ref| ref.* = try lowerExprToRef(ctx, elem);
        return refs;
    }
    const array = scalarArrayOf(ctx, expr) orelse return null;
    return try arrayElementRefs(ctx, array);
}

/// Bind each element of a scalar array local.
fn bindArrayElements(ctx: *LowerCtx, array: []const u8, refs: []const []const u8) LowerError!void {
    for (refs, 0..) |ref, i| {
        const name = try arrayElementName(ctx, array, i);
        try ctx.addLocal(name);
        try ctx.emitNamed(name, makeLoadConstString(ctx.allocator, try refString(ctx.allocator, ref)));
    }
    try ctx.scalar_arrays.put(ctx.allocator, array, refs.len);
}

/// Lower the value bound to the local `name`. An array that holds locals
/// reassigned before it is read gets copies of them.
fn lowerArrayValue(ctx: *LowerCtx, name: []const u8, value: Expression) LowerError![]const u8 {
    const copied = ctx.array_plan.snapshots.get(name) orelse return lowerExprToRef(ctx, value);
    const refs = (try lowerArrayElements(ctx, value)) orelse return lowerExprToRef(ctx, value);
    for (refs, 0..) |*ref, i| {
        const source = if (value == .array_literal) value.array_literal[i] else value;
        if (source != .identifier or !copied.contains(source.identifier)) continue;
        ref.* = try ctx.emit(makeLoadConstString(ctx.allocator, try refString(ctx.allocator, ref.*)));
    }
    return ctx.emit(.{ .array_literal = .{ .elements = refs } });
}

/// Lower `target = value` for the scalar array local bound as `array`.
fn assignScalarArray(ctx: *LowerCtx, array: []const u8, assign: types.Assign) LowerError!void {
    if (assign.value == .ternary) {
        // `k = c ? a : b` is `if (c) { k = a; } else { k = b; }`.
        const t = assign.value.ternary;
        var arms = [_]Statement{ .{ .assign = assign }, .{ .assign = assign } };
        arms[0].assign.value = t.then_expr;
        arms[1].assign.value = t.else_expr;
        return lowerIfStatementFull(ctx, t.condition, arms[0..1], arms[1..2], &EMPTY_NAME_SET);
    }
    const refs = (try lowerArrayElements(ctx, assign.value)) orelse {
        ctx.setDiagnostic(
            "Array local '{s}' is assigned a value whose elements are not known at compile time: " ++
                "assign an array literal or another array local",
            .{sourceLocalName(array)},
        );
        return LowerError.ArrayLocalElementsUnknown;
    };
    try bindArrayElements(ctx, array, refs);
}

/// The element count of an array local is fixed at compile time, so a nested
/// block may not change it for the code after the block. Of several arrays the
/// one that sorts first is reported, as in every tier.
fn requireSameArrayLengths(ctx: *LowerCtx, block: *const LowerCtx) LowerError!void {
    var found: ?[]const u8 = null;
    var it = ctx.scalar_arrays.iterator();
    while (it.next()) |entry| {
        const inner = block.scalar_arrays.get(entry.key_ptr.*) orelse continue;
        if (inner == entry.value_ptr.*) continue;
        if (found == null or std.mem.lessThan(u8, entry.key_ptr.*, found.?)) found = entry.key_ptr.*;
    }
    const array = found orelse return;
    ctx.setDiagnostic(
        "Array local '{s}' has {d} element(s) before a conditional or loop that assigns it {d}: " ++
            "the number of elements must be the same on every path",
        .{ sourceLocalName(array), ctx.scalar_arrays.get(array).?, block.scalar_arrays.get(array).? },
    );
    return LowerError.ArrayLocalLengthMismatch;
}

/// Lower `const name = init` / `let name = init`.
fn lowerLocalDecl(ctx: *LowerCtx, name: []const u8, init: Expression) LowerError!void {
    if (ctx.array_plan.scalar.contains(name)) {
        if (try lowerArrayElements(ctx, init)) |refs| {
            const array = try ctx.declareLocal(name);
            try ctx.addLocal(array);
            return bindArrayElements(ctx, array, refs);
        }
    }
    const value_ref = try lowerArrayValue(ctx, name, init);
    const slotless = isSlotlessArray(ctx, init);
    // N-046 / N-047: a declaration reusing an enclosing binding's name is
    // alpha-renamed (see `declareLocal`).
    const binding_name = try ctx.declareLocal(name);
    try ctx.addLocal(binding_name);
    if (slotless) try ctx.slotless_arrays.put(ctx.allocator, binding_name, {});
    try ctx.emitNamed(binding_name, makeLoadConstString(ctx.allocator, try refString(ctx.allocator, value_ref)));
}

fn lowerStatement(ctx: *LowerCtx, stmt: Statement) LowerError!void {
    try lowerStatementWithReads(ctx, stmt, &EMPTY_NAME_SET);
}

fn lowerStatementWithReads(ctx: *LowerCtx, stmt: Statement, reads_after: *const NameSet) LowerError!void {
    // Extract source_loc from the statement variant and set it on the context.
    // All bindings emitted while processing this statement will inherit it.
    const prev_loc = ctx.current_source_loc;
    defer ctx.current_source_loc = prev_loc;
    ctx.current_source_loc = switch (stmt) {
        .const_decl => |d| d.source_loc,
        .let_decl => |d| d.source_loc,
        .assign => |a| a.source_loc,
        .if_stmt => |i| i.source_loc,
        .for_stmt => |f| f.source_loc,
        .assert_stmt => |a| a.source_loc,
        .expr_stmt => |e| e.source_loc,
        .return_stmt => |r| r.source_loc,
    } orelse ctx.current_source_loc;

    switch (stmt) {
        .const_decl => |decl| {
            try lowerLocalDecl(ctx, decl.name, decl.value);
        },
        .let_decl => |decl| {
            if (decl.value) |val| {
                try lowerLocalDecl(ctx, decl.name, val);
            } else {
                try ctx.addLocal(try ctx.localName(decl.name));
                _ = try ctx.emit(makeLoadConstInt(0));
            }
        },
        .assign => |assign| {
            // Discard assignments `_ = expr` (the .runar.go blank identifier;
            // .runar.zig's `_ = expr;` is an expression statement by parse
            // time). N-053: the VALUE is discarded, not the evaluation -- a
            // helper called for its asserts must keep them. N-153: `_` is
            // bound like any other name (TS `lowerAssignment`), bare names
            // included, so the bytes match the reference.
            if (std.mem.eql(u8, assign.target, "_")) {
                const discard_ref = try lowerExprToRef(ctx, assign.value);
                try ctx.emitNamed(ctx.localTarget(assign.target), makeLoadConstString(ctx.allocator, try refString(ctx.allocator, discard_ref)));
                return;
            }
            const value_ref = if (assign.target_is_property)
                try lowerExprToRef(ctx, assign.value)
            else blk: {
                const array = ctx.localTarget(assign.target);
                if (ctx.scalar_arrays.contains(array)) return assignScalarArray(ctx, array, assign);
                break :blk try lowerArrayValue(ctx, assign.target, assign.value);
            };
            // Does this assignment write a contract property?
            //
            // The parsers strip `this.` before building Assign, so the target
            // name alone cannot answer that: a LOCAL that shadows a property
            // name carries the same string. `target_is_property` is the
            // parser's answer and is authoritative when set.
            //
            // The `isProperty` fallback is kept for Assign nodes built without
            // the flag (hand-constructed AST in tests), but is now guarded by
            // `!isLocal`, so a shadowing local is never mistaken for a
            // property write. The read path (`lowerIdentifier`) already
            // resolves isLocal first; matching that order here is what makes
            // the two consistent.
            // N-016: a property-named local is bound under `localName`.
            const local = ctx.localTarget(assign.target);
            // N-129: a parameter is rebound like a local (TS `lowerAssignment`).
            const rebinds = ctx.isLocal(local) or ctx.isParam(assign.target);
            const writes_property = assign.target_is_property or
                (!rebinds and ctx.isProperty(assign.target));
            if (writes_property) {
                _ = try ctx.emit(.{ .update_prop = .{
                    .name = assign.target,
                    .value = value_ref,
                } });
            } else if (rebinds) {
                try ctx.emitNamed(ctx.writeTarget(assign.target), makeLoadConstString(ctx.allocator, try refString(ctx.allocator, value_ref)));
            } else {
                _ = try lowerExprToRef(ctx, .{ .identifier = assign.target });
            }
        },
        .if_stmt => |if_s| {
            try lowerIfStatementFull(ctx, if_s.condition, if_s.then_body, if_s.else_body, reads_after);
        },
        .for_stmt => |for_s| {
            try lowerForStatement(ctx, for_s, reads_after);
        },
        .expr_stmt => |expr| {
            // F-0170: a statement `x++;` has no value, so it never needs the
            // old-value copy a postfix expression makes.
            switch (expr.expr) {
                .increment => |inc| {
                    _ = try lowerIncrementExpr(ctx, inc, true);
                },
                .decrement => |dec| {
                    _ = try lowerDecrementExpr(ctx, dec, true);
                },
                else => {
                    _ = try lowerExprToRef(ctx, expr.expr);
                },
            }
        },
        .assert_stmt => |assert_s| {
            const cond_ref = try lowerExprToRef(ctx, assert_s.condition);
            _ = try ctx.emit(.{ .assert = .{ .value = cond_ref } });
        },
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |expr| {
                const ref = try lowerExprToRef(ctx, expr);
                // If the returned ref is not the last emitted binding, emit explicit load
                // F-0131: an empty context (an arm whose only statement is `return r`, r an outer local) needs the load too, or the arm carries no value.
                if (ctx.bindings.items.len == 0 or !std.mem.eql(u8, ctx.bindings.items[ctx.bindings.items.len - 1].name, ref)) {
                    _ = try ctx.emit(makeLoadConstString(ctx.allocator, try refString(ctx.allocator, ref)));
                }
            }
        },
    }
}

fn lowerIfStatementFull(ctx: *LowerCtx, condition: Expression, then_body: []const Statement, else_body: ?[]const Statement, reads_after: *const NameSet) LowerError!void {
    const cond_ref = try lowerExprToRef(ctx, condition);

    // Lower then-block
    var then_ctx = try ctx.subContext();
    try lowerStatementsWithReads(&then_ctx, then_body, reads_after);
    ctx.syncCounter(&then_ctx);

    // Lower else-block
    var else_ctx = try ctx.subContext();
    if (else_body) |eb| {
        try lowerStatementsWithReads(&else_ctx, eb, reads_after);
    }
    ctx.syncCounter(&else_ctx);
    try requireSameArrayLengths(ctx, &then_ctx);
    try requireSameArrayLengths(ctx, &else_ctx);

    // 2026-04-30 audit finding F2: when a branch contains output
    // intrinsics, append a cat-chain inside each branch so the
    // branch's terminal value is the concat of its output bytes
    // (state then data, in declaration order). Balances runtime
    // stack effects across branches and lets the parent's
    // continuation hash see one ref per if representing the chosen
    // branch's full output set.
    const branch_has_state_output = then_ctx.getAddOutputRefs().len > 0
        or else_ctx.getAddOutputRefs().len > 0;
    const branch_has_outputs = branch_has_state_output
        or then_ctx.getAddDataOutputRefs().len > 0
        or else_ctx.getAddDataOutputRefs().len > 0;

    var then_output_bytes: []const u8 = "";
    var else_output_bytes: []const u8 = "";
    if (branch_has_outputs) {
        then_output_bytes = try appendBranchOutputConcat(&then_ctx);
        else_output_bytes = try appendBranchOutputConcat(&else_ctx);
    }

    // Branch-merged locals (2 or more). An `if` expression carries exactly ONE
    // value, so the alias below can only rewire post-branch references for a
    // SINGLE merged local. With two or more — or with the arms reassigning
    // DIFFERENT locals — every later reference kept naming the pre-branch
    // binding, i.e. the dead initial value, and stack lowering then registered
    // one stack-map slot for N physical results and resolved every later
    // operand one slot off. Reported privately 2026-08-03; see
    // packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
    //
    // Fix: give both arms the SAME result set in the SAME order by appending an
    // explicit rebind of every merged local to each arm.
    //
    // A local an arm reassigns only inside a NESTED `if` changes on that arm
    // just the same (X-0032), so it is appended when something reads it after this
    // `if`. An arm that emits outputs has no second result to give, so there the
    // nested names stay out and stack lowering refuses what it cannot represent.
    const direct_locals = try collectBranchMergedLocals(ctx, &then_ctx, &else_ctx);
    const merged_locals = if (branch_has_outputs)
        direct_locals
    else
        try withNestedMergedLocals(ctx, &then_ctx, &else_ctx, reads_after, direct_locals);

    if (branch_has_outputs) {
        if (try branchOutputRejectionReason(
            ctx,
            &then_ctx,
            &else_ctx,
            then_output_bytes,
            else_output_bytes,
            merged_locals,
            reads_after,
        )) |reason| {
            ctx.setDiagnostic(
                "Cannot compile conditional that both declares outputs and {s}. " ++
                    "Move the addOutput/addRawOutput/addDataOutput call after the " ++
                    "if-statement.",
                .{reason},
            );
            return LowerError.UnrepresentableBranchOutputs;
        }
    }

    // The `if`'s multi-result contract. Locals first, in the canonical merge
    // order both arms agree on, then the properties either arm writes, in
    // contract declaration order — so all seven tiers derive the same list from
    // the same source. `results[0]` is the deepest slot of the block.
    var arm_props: std.ArrayListUnmanaged([]const u8) = .empty;
    defer arm_props.deinit(ctx.allocator);
    try collectUpdatedProps(ctx, then_ctx.bindings.items, &arm_props);
    try collectUpdatedProps(ctx, else_ctx.bindings.items, &arm_props);

    var result_names: std.ArrayListUnmanaged([]const u8) = .empty;
    defer result_names.deinit(ctx.allocator);
    for (merged_locals) |name| try result_names.append(ctx.allocator, name);
    for (ctx.contract.properties) |prop| {
        for (arm_props.items) |written| {
            if (std.mem.eql(u8, written, prop.name)) {
                try result_names.append(ctx.allocator, prop.name);
                break;
            }
        }
    }

    // The result list is keyed by NAME everywhere downstream, so a local that
    // shares a contract property's name appears TWICE and both entries take the
    // PROPERTY path — the local's value is silently replaced by the property's,
    // and the layout assertion cannot see it because both slots are legitimately
    // named the same. Refuse the exact collision only.
    for (merged_locals) |local_name| {
        for (arm_props.items) |written| {
            if (std.mem.eql(u8, written, local_name)) {
                ctx.setDiagnostic(
                    "Local variable '{s}' shadows contract property 'this.{s}', and " ++
                        "the conditional assigns both. The branch's result slots are " ++
                        "identified by name, so the two cannot be told apart and the " ++
                        "local's value would be silently replaced by the property's. " ++
                        "Rename the local.",
                    .{ local_name, local_name },
                );
                return LowerError.ShadowedResultName;
            }
        }
    }

    // When to materialise the contract instead of leaving the arms to the
    // stack-lowerer's inference:
    //
    //   - two or more merged locals — the pre-existing normalisation. Kept on
    //     exactly its old trigger so the four `__merge$` goldens do not move.
    //   - any result at all when the ELSE arm carries code. This is the new
    //     case, and it is where every measured miscompile lives: one arm
    //     rebinds its local IN PLACE (net depth 0) while the other pushes a
    //     fresh slot (net +1), or an arm writes a property beside a rebound
    //     local, or the two arms write the same properties in a different
    //     order. The arms then leave different LAYOUTS, which no depth or
    //     liveness predicate can see.
    //
    // An `if` WITHOUT an else keeps the preserve-the-old-value path in
    // `lowerIfExpr` (phase 3 copies each missing slot's same-named parent
    // value), which already produces exactly these results by construction —
    // deliberately left intact. An arm that emits outputs is excluded: its
    // single value is the serialised output bytes, and
    // `branchOutputRejectionReason` above already refuses every combination
    // that would need a second result.
    //
    // EXCLUDED: an `if` that liftBranchUpdateProps will rewrite. That pass
    // (deep-review finding C20) turns a conditional-property-assignment chain
    // into one flat single-valued `if` per property plus a top-level
    // update_prop, so the surviving `if`s carry no property result and need no
    // declaration. Appending the normalisation block first would ALSO silently
    // disable that pass: its recogniser requires the arm's last binding to be
    // the update_prop with everything before it side-effect free, and the block
    // adds a second update_prop behind it. TicTacToe's position dispatch is
    // exactly that shape, and losing the lift there produced an unspendable
    // `move` script.
    //
    // The exclusion must be exactly "the lift WILL rewrite this `if`", which is
    // narrower than "the lift's recogniser accepts it" in TWO ways — both were
    // live defects producing an unspendable UTXO: the lift only rewrites chains
    // of TWO OR MORE branches (`collectUpdateBranches` returns a ONE-element
    // list for the assert-false-else guard), and it only walks `method.body`,
    // passing loop bodies and surviving arms through untouched, while
    // `declares_results` is evaluated at EVERY nesting depth.
    //
    // A chain's DEEPEST `if` is never at top level, so it now declares results
    // and carries a normalisation block — which is why `collectUpdateBranches`
    // strips a declared block before matching (`stripDeclaredResults`).
    var prefix_written: NameSet = .empty;
    defer prefix_written.deinit(ctx.allocator);
    try liftSeedWritten(ctx.allocator, ctx.lift_untrusted_inputs, ctx.contract.properties, &prefix_written);
    try liftWrittenNames(ctx.allocator, ctx.bindings.items, ctx.contract.properties, &prefix_written);
    const lifted_maybe = try collectUpdateBranches(
        ctx.allocator,
        cond_ref,
        then_ctx.bindings.items,
        else_ctx.bindings.items,
        &prefix_written,
    );
    const will_be_lifted = !ctx.nested and
        (if (lifted_maybe) |l| l.len >= 2 else false);
    const declares_results = !branch_has_outputs and !will_be_lifted and
        (merged_locals.len >= 2 or
            (result_names.items.len >= 1 and else_ctx.bindings.items.len > 0));

    if (declares_results) {
        try appendBranchResults(ctx, &then_ctx, result_names.items, arm_props.items);
        ctx.syncCounter(&then_ctx);
        try appendBranchResults(ctx, &else_ctx, result_names.items, arm_props.items);
        ctx.syncCounter(&else_ctx);
    }

    const if_val = try ctx.allocator.create(types.ANFIf);
    if_val.* = .{
        .cond = cond_ref,
        .then = try then_ctx.bindings.toOwnedSlice(ctx.allocator),
        .@"else" = try else_ctx.bindings.toOwnedSlice(ctx.allocator),
        .results = if (declares_results)
            try ctx.allocator.dupe([]const u8, result_names.items)
        else
            &.{},
    };
    const if_name = try ctx.emit(.{ .@"if" = if_val });

    if (branch_has_outputs) {
        // F-0251: the concats above were minted after the arms' counters were
        // synced. Sync again so no later temporary reuses one of their names.
        ctx.syncCounter(&then_ctx);
        ctx.syncCounter(&else_ctx);
        // Register the if's value once with the parent's continuation
        // tracker. CRITICAL: pick the right tracker. If either branch
        // produces a STATE output, the parent must take the
        // multi-output continuation path, so we register as a state
        // output ref. If neither branch produces a state output and
        // at least one branch produces a data output, we register as
        // a DATA output ref so the parent keeps its single-output
        // `computeStateOutput` continuation and the data-output
        // bytes splice in BETWEEN the state output and the change
        // output. Without this, a branch with only `addDataOutput`
        // was incorrectly forced onto the multi-output path,
        // dropping the canonical state continuation.
        if (branch_has_state_output) {
            try ctx.addOutputRef(if_name);
        } else {
            try ctx.addDataOutputRef(if_name);
        }
    }

    // Alias detection: if both branches end by reassigning the same SINGLE
    // local variable. Skipped when the arms were normalised above: there the
    // `if` DECLARES its results, and each one keeps its OWN name through the
    // reconcile in the stack lowerer.
    if (!declares_results and if_val.then.len > 0 and if_val.@"else".len > 0) {
        const then_last = if_val.then[if_val.then.len - 1];
        const else_last = if_val.@"else"[if_val.@"else".len - 1];
        if (std.mem.eql(u8, then_last.name, else_last.name) and ctx.isLocal(then_last.name) and
            !ctx.slotless_arrays.contains(then_last.name))
        {
            try ctx.setLocalAlias(then_last.name, if_name);
        }
    }
}

fn lowerIfStatementWithElse(ctx: *LowerCtx, condition: Expression, then_body: []const Statement, else_body: []const Statement, reads_after: *const NameSet) LowerError!void {
    try lowerIfStatementFull(ctx, condition, then_body, else_body, reads_after);
}

/// Why an `if` whose arms declare outputs cannot be represented — or `null`
/// when it can. The result is the reason clause the diagnostic embeds.
///
/// An `if` expression carries exactly ONE value, and when an arm emits an output
/// that value is already spoken for: it is the output bytes the continuation
/// hash consumes (`appendBranchOutputConcat`). Anything ELSE the arm leaves
/// behind breaks one of two invariants that nothing downstream enforces:
///
///   INV-A  the parent registers the if-expression's value as the branch's
///          contribution to the continuation hash, so "the branch's output
///          bytes" really means "whatever the arm's LAST binding is". A binding
///          that lands after the output — a rebound local, a property write —
///          silently replaces the serialized output with an unrelated value,
///          and the residue drain then physically drops the real output.
///   INV-B  an arm that emits an output AND leaves any other slot the parent
///          can still name — a property write anywhere in the arm, or a rebound
///          local that is still read after the `if` — leaves 2+ results against
///          the ONE stack-map name the stack lowerer registers, desyncing the
///          parent stack by a slot from there on.
///
/// Neither is visible off-chain, so both shipped as permanently unspendable
/// locking scripts. Refuse rather than emit one. See
/// packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
/// for the real-Script-VM proof of each shape.
///
/// The clauses are checked in a fixed order so all seven tiers report the same
/// reason for a source that trips more than one.
fn branchOutputRejectionReason(
    ctx: *LowerCtx,
    then_ctx: *const LowerCtx,
    else_ctx: *const LowerCtx,
    then_output_bytes: []const u8,
    else_output_bytes: []const u8,
    merged_locals: []const []const u8,
    reads_after: *const NameSet,
) LowerError!?[]const u8 {
    // 1. Two or more merged locals: normalising them would need a multi-result
    //    `if` node, and the arms' single value is already the output concat.
    if (merged_locals.len >= 2) {
        const names = std.mem.join(ctx.allocator, ", ", merged_locals) catch "";
        return try std.fmt.allocPrint(
            ctx.allocator,
            "merges {d} local variables ({s})",
            .{ merged_locals.len, names },
        );
    }

    const labels = [_][]const u8{ "then", "else" };
    const branches = [_]*const LowerCtx{ then_ctx, else_ctx };
    const output_bytes = [_][]const u8{ then_output_bytes, else_output_bytes };

    // 2. INV-A: the arm's terminal binding must BE its output bytes.
    for (branches, 0..) |branch_ctx, i| {
        const items = branch_ctx.bindings.items;
        if (items.len == 0 or !std.mem.eql(u8, items[items.len - 1].name, output_bytes[i])) {
            return try std.fmt.allocPrint(
                ctx.allocator,
                "continues past its output in the {s}-branch",
                .{labels[i]},
            );
        }
    }

    // 3. INV-B: a property write leaves a slot the parent can still name,
    //    wherever in the arm it sits.
    var written_props: std.ArrayListUnmanaged([]const u8) = .empty;
    for (branches) |branch_ctx| {
        try collectUpdatedProps(ctx, branch_ctx.bindings.items, &written_props);
    }
    if (written_props.items.len > 0) {
        const names = std.mem.join(ctx.allocator, ", ", written_props.items) catch "";
        return try std.fmt.allocPrint(
            ctx.allocator,
            "assigns contract properties ({s}) inside the branch",
            .{names},
        );
    }

    // 4. INV-B: a rebound local that survives the `if` is protected from being
    //    rolled away, so the arm ends one slot deeper than lowerIf accounts for.
    var live_merged: std.ArrayListUnmanaged([]const u8) = .empty;
    for (merged_locals) |name| {
        if (reads_after.contains(sourceLocalName(name))) try live_merged.append(ctx.allocator, name);
    }
    if (live_merged.items.len > 0) {
        const names = std.mem.join(ctx.allocator, ", ", live_merged.items) catch "";
        return try std.fmt.allocPrint(
            ctx.allocator,
            "reassigns local variables read after it ({s})",
            .{names},
        );
    }

    return null;
}

/// Append every property name an ANF binding list assigns, including the ones
/// nested inside an `if` arm or a `loop` body — a nested write is just as much a
/// named slot the enclosing arm leaves behind — and the ones a private method
/// called from it makes, itself or through the methods it calls. Stack lowering
/// inlines that method into the arm, so its writes are slots of the arm too: left
/// out of the declared results, the trim to them dropped the new value and the
/// continuation committed to the old one.
fn collectUpdatedProps(ctx: *LowerCtx, bindings: []const types.ANFBinding, out: *std.ArrayListUnmanaged([]const u8)) LowerError!void {
    for (bindings) |binding| {
        switch (binding.value) {
            .update_prop => |up| try appendUnique(ctx, out, up.name),
            .@"if" => |if_val| {
                try collectUpdatedProps(ctx, if_val.then, out);
                try collectUpdatedProps(ctx, if_val.@"else", out);
            },
            .loop => |loop_val| try collectUpdatedProps(ctx, loop_val.body, out),
            .method_call => |mc| {
                const target = lookupPrivateMethod(ctx.contract, mc.method) orelse continue;
                for (ctx.contract.properties, 0..) |prop, i| {
                    // Does it write this one property? Ask with the others left out.
                    var only = ctx.contract;
                    only.properties = ctx.contract.properties[i .. i + 1];
                    if (methodMutatesState(target, only)) try appendUnique(ctx, out, prop.name);
                }
            },
            else => {},
        }
    }
}

fn appendUnique(ctx: *LowerCtx, out: *std.ArrayListUnmanaged([]const u8), name: []const u8) LowerError!void {
    for (out.items) |seen| if (std.mem.eql(u8, seen, name)) return;
    try out.append(ctx.allocator, name);
}

fn lowerForStatement(ctx: *LowerCtx, for_s: types.ForStmt, reads_after: *const NameSet) LowerError!void {
    // Resolve the loop's compile-time shape: start value, step direction, and
    // iteration count (issue #121). The loop is unrolled `count` times; on
    // iteration `i` the iterator holds `start + i*step`. Zero-start counting-up
    // loops (start=0, step=1) reproduce the historical `i = 0..count-1`
    // lowering byte-for-byte. Non-zero starts and countdowns (`step = -1`) are
    // now supported — the C-style parsers record the raw operator direction
    // (`descending`) and inclusivity (`inclusive`); range parsers fold any
    // inclusive endpoint into `bound` and stay ascending.
    // W4 backstop. The user-facing refusal lives in `passes/validate.zig`,
    // which is where a located diagnostic belongs -- but ANF lowering is
    // reachable without it, and then the count below comes from
    // `bound - start` while the condition tested something else entirely:
    // `i + 1n < 2n` runs once in the source language and twice here. The
    // parsers record `cond_tests_iter` because this tier's `ForStmt` keeps no
    // condition expression to re-examine.
    if (!for_s.cond_tests_iter) return error.LoopConditionNotIterator;

    const start: i64 = for_s.init_value;
    const step: i8 = if (for_s.descending) -1 else 1;

    // count = number of iterations before the condition first turns false.
    //
    // Range-check the count BEFORE narrowing it. `@intCast` to the `u32` count
    // is illegal behaviour for an out-of-range value — a safety-checked panic
    // in Debug/ReleaseSafe, undefined behaviour in ReleaseFast — and a bound of
    // 2^32 + 5 reaches it from an ordinary `i64` literal. The subtraction and
    // the inclusive `+ 1` can overflow `i64` outright at the extremes, so both
    // are checked too; an overflow means a magnitude far past the ceiling,
    // which is the same refusal. CL-BUG-088.
    const base: i64 = if (for_s.descending)
        std.math.sub(i64, start, for_s.bound) catch return ctx.refuseLoopCount(for_s.bound)
    else
        std.math.sub(i64, for_s.bound, start) catch return ctx.refuseLoopCount(for_s.bound);
    const raw: i64 = if (for_s.inclusive)
        std.math.add(i64, base, 1) catch return ctx.refuseLoopCount(for_s.bound)
    else
        base;
    if (raw > types.MAX_LOOP_COUNT) {
        ctx.setDiagnostic(
            "For loop unrolls to {d} iterations, exceeding the maximum loop count of {d}.",
            .{ raw, types.MAX_LOOP_COUNT },
        );
        return LowerError.LoopCountTooLarge;
    }
    const count: u32 = if (raw > 0) @intCast(raw) else 0;

    // N-202: bound the PRODUCT along the nesting path, not just this loop. Both
    // operands are already <= MAX_LOOP_COUNT, so the u64 product cannot overflow.
    const total_loop_count: u64 = ctx.enclosing_loop_count * @as(u64, count);
    if (total_loop_count > types.MAX_LOOP_COUNT) {
        ctx.setDiagnostic(
            "For loop unrolls to {d} iterations nested inside an enclosing loop of total count {d}, " ++
                "producing {d} total iterations, exceeding the maximum loop count of {d}.",
            .{ count, ctx.enclosing_loop_count, total_loop_count, types.MAX_LOOP_COUNT },
        );
        return LowerError.LoopCountTooLarge;
    }

    // F-0028 backstop: see `LowerError.LoopVariableWrite`.
    {
        var writes: loop_var_write.Writes = .empty;
        defer writes.deinit(ctx.allocator);
        try loop_var_write.find(ctx.allocator, for_s.body, for_s.var_name, &writes);
        if (writes.items.len > 0) {
            ctx.setDiagnostic(loop_var_write.MESSAGE_FMT, .{for_s.var_name});
            return LowerError.LoopVariableWrite;
        }
    }

    // Lower body. The body repeats, so every read anywhere in it is a read that
    // happens after any given statement inside it.
    var body_reads = NameSet{};
    var reads_it = reads_after.iterator();
    while (reads_it.next()) |entry| {
        try body_reads.put(ctx.allocator, entry.key_ptr.*, {});
    }
    for (for_s.body) |s| {
        try collectStatementReads(ctx, s, &body_reads);
    }

    var body_ctx = try ctx.subContext();
    body_ctx.enclosing_loop_count = total_loop_count;
    if (ctx.isProperty(for_s.var_name)) {
        try body_ctx.shadowing_loop_vars.put(ctx.allocator, for_s.var_name, {});
    }
    // N-046: a loop variable reusing an enclosing binding's name is
    // alpha-renamed in the body's scope (see `declareLocal`).
    const iter_binding = try body_ctx.declareLocal(for_s.var_name);
    try body_ctx.loop_vars.put(ctx.allocator, for_s.var_name, {});
    try lowerStatementsWithReads(&body_ctx, for_s.body, &body_reads);
    ctx.syncCounter(&body_ctx);
    try requireSameArrayLengths(ctx, &body_ctx);

    // N-006 backstop for R-127 (mirrors Go's F-005 fix). An output intrinsic in
    // the body registered its ref on body_ctx, which is dropped here, so the
    // continuation hash would not commit to that output. Merging the refs
    // cannot work (one body name denotes N unrolled slots), so refuse.
    if (body_ctx.getAddOutputRefs().len > 0 or body_ctx.getAddDataOutputRefs().len > 0) {
        const intrinsic = firstOutputIntrinsic(body_ctx.bindings.items) orelse "addOutput";
        ctx.setDiagnostic(validate.LOOP_OUTPUT_INTRINSIC_FMT, .{ intrinsic, "" });
        return LowerError.OutputIntrinsicInLoop;
    }

    const loop_val = try ctx.allocator.create(types.ANFLoop);
    loop_val.* = .{
        .count = count,
        .body = try body_ctx.bindings.toOwnedSlice(ctx.allocator),
        .iter_var = iter_binding,
        .start = start,
        .step = step,
    };
    _ = try ctx.emit(.{ .loop = loop_val });
}

/// Name the source intrinsic of the first output node in `bindings`, searching
/// nested if/loop bodies, for the N-006 refusal.
fn firstOutputIntrinsic(bindings: []const ANFBinding) ?[]const u8 {
    for (bindings) |b| {
        const found: ?[]const u8 = switch (b.value) {
            .add_output => "addOutput",
            .add_raw_output => "addRawOutput",
            .add_data_output => "addDataOutput",
            .@"if" => |i| firstOutputIntrinsic(i.then) orelse firstOutputIntrinsic(i.@"else"),
            .loop => |l| firstOutputIntrinsic(l.body),
            else => null,
        };
        if (found) |name| return name;
    }
    return null;
}

// ============================================================================
// Expression lowering (the core ANF conversion)
// ============================================================================

/// The SigHash flag members and their values (read as `SigHash.ALL` or, on
/// surfaces that spell it as a call, `SigHash.ALL()`).
const SIG_HASH_FLAGS = std.StaticStringMap(i64).initComptime(.{
    .{ "ALL", 0x01 },          .{ "NONE", 0x02 },
    .{ "SINGLE", 0x03 },       .{ "FORKID", 0x40 },
    .{ "ANYONECANPAY", 0x80 },
});

fn lowerExprToRef(ctx: *LowerCtx, expr: Expression) LowerError![]const u8 {
    switch (expr) {
        .literal_int => |v| {
            return try ctx.emit(makeLoadConstInt(v));
        },
        .literal_bigint => |s| {
            return try ctx.emit(makeLoadConstBigInt(s));
        },
        .literal_bool => |v| {
            return try ctx.emit(makeLoadConstBool(v));
        },
        .literal_bytes => |v| {
            return try ctx.emit(makeLoadConstString(ctx.allocator, v.value));
        },
        .identifier => |name| {
            return try lowerIdentifier(ctx, name);
        },
        .property_access => |pa| {
            // F-0252: `SigHash.ALL` is the flag constant, whatever else is
            // named `ALL` or `SigHash` in scope, as in the other six tiers.
            // Below, only the member name is kept, so `SigHash.ALL` used to
            // read a contract property or parameter named `ALL` (and, with
            // none, was refused in stack lowering). The type checker admits
            // `SigHash.<x>` only for the five flags.
            if (std.mem.eql(u8, pa.object, "SigHash")) {
                if (SIG_HASH_FLAGS.get(pa.property)) |val| {
                    return try ctx.emit(makeLoadConstInt(val));
                }
            }
            // Explicit `this.x`: a real contract property always wins, even when
            // a method param shares the name (issue #130). Zig registers declared
            // method params via addParam, so without this isProperty-first check
            // `this.balance` (with a `balance` param) would lower to load_param.
            if (ctx.isProperty(pa.property)) {
                return try ctx.emit(.{ .load_prop = .{ .name = pa.property } });
            }
            // this.txPreimage in StatefulSmartContract -> load_param (an implicit
            // injected param, not a stored property).
            if (ctx.isParam(pa.property)) {
                return try ctx.emit(.{ .load_param = .{ .name = pa.property } });
            }
            if (isStatefulContextParam(ctx, pa.object) and std.mem.eql(u8, pa.property, "txPreimage")) {
                return try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            }
            // this.x -> load_prop
            return try ctx.emit(.{ .load_prop = .{ .name = pa.property } });
        },
        .binary_op => |bop| {
            // NEW-014: `&&` and `||` SHORT-CIRCUIT. They desugar to the
            // ternary, which stack lowering already emits as real OP_IF /
            // OP_ELSE control flow:
            //
            //     a && b   ==>   a ? b : false
            //     a || b   ==>   a ? true : b
            //
            // They used to lower to `bin_op`, i.e. OP_BOOLAND / OP_BOOLOR —
            // binary stack ops, so BOTH operands were pushed and therefore
            // both evaluated. `spec/semantics.md` §3.7 licensed that with
            // "This is safe in Rúnar because all expressions are pure (no side
            // effects beyond `assert`)". Purity is not TOTALITY: the same
            // document's §10 and §11.3 list division by zero as a runtime
            // failure, and OP_SPLIT / OP_NUM2BIN abort out of range.
            // Evaluating the operand the source skipped therefore aborted the
            // script, and the ordinary defensive guard —
            //
            //     assert(d === 0n || (100n / d) > 1n);
            //
            // — compiled to a locking script the chain rejects for exactly the
            // input the guard exists to protect, while the AST interpreter
            // (which short-circuits, like every surface syntax the frontends
            // accept) reported success. §3.9 already specifies the ternary's
            // untaken arm as unevaluated, so laziness was already in the
            // language; `&&` / `||` were the sole eager outlier.
            //
            // Only SOURCE-level `&&` / `||` desugar here. The compiler still
            // synthesises `bin_op` `&&` / `||` internally to fold if/else-chain
            // guard conditions; those operands are already-bound refs to plain
            // comparison results, so they cannot abort and stay on the cheap
            // opcodes.
            if (bop.op == .and_op or bop.op == .or_op) {
                const is_or = bop.op == .or_op;
                const constant: Expression = .{ .literal_bool = is_or };
                const t = try ctx.allocator.create(types.Ternary);
                t.* = .{
                    .condition = bop.left,
                    .then_expr = if (is_or) constant else bop.right,
                    .else_expr = if (is_or) bop.right else constant,
                };
                return try lowerTernaryExpr(ctx, t);
            }

            try refuseReadBeforeIncrement(ctx, &.{ bop.left, bop.right });
            const left_ref = try lowerExprToRef(ctx, bop.left);
            const right_ref = try lowerExprToRef(ctx, bop.right);

            var result_type: ?[]const u8 = null;
            const op_str = bop.op.toTsString();

            // D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL /
            // OP_NUMEQUAL) and `& | ^` (byte string vs number) are lowered
            // from the operand family the TYPE CHECKER resolved and recorded
            // on the node -- never from a guess.
            if (typecheck.isTypedBinaryOp(bop.op) and
                try requireOperandType(ctx, op_str, bop.operand_type) == .bytes)
            {
                result_type = "bytes";
            }

            return try ctx.emit(.{ .bin_op = .{
                .op = op_str,
                .left = left_ref,
                .right = right_ref,
                .result_type = result_type,
            } });
        },
        .unary_op => |uop| {
            const operand_ref = try lowerExprToRef(ctx, uop.operand);
            var result_type: ?[]const u8 = null;
            // D12 FE-F1: see `.binary_op`.
            if (uop.op == .bitnot and try requireOperandType(ctx, "~", uop.operand_type) == .bytes) {
                result_type = "bytes";
            }
            return try ctx.emit(.{ .unary_op = .{
                .op = uop.op.toTsString(),
                .operand = operand_ref,
                .result_type = result_type,
            } });
        },
        .call => |c| {
            return try lowerCallExpr(ctx, c);
        },
        .method_call => |mc| {
            return try lowerMethodCallExpr(ctx, mc);
        },
        .ternary => |t| {
            return try lowerTernaryExpr(ctx, t);
        },
        .index_access => |ia| {
            try refuseReadBeforeIncrement(ctx, &.{ ia.object, ia.index });
            const obj_ref = try lowerExprToRef(ctx, ia.object);
            const idx_ref = try lowerExprToRef(ctx, ia.index);
            return try ctx.emit(.{ .call = .{
                .func = "__array_access",
                .args = try ctx.allocSlice(&.{ obj_ref, idx_ref }),
            } });
        },
        .increment => |inc| {
            return try lowerIncrementExpr(ctx, inc, false);
        },
        .decrement => |dec| {
            return try lowerDecrementExpr(ctx, dec, false);
        },
        .array_literal => |elems| {
            try refuseReadBeforeIncrement(ctx, elems);
            var refs: std.ArrayListUnmanaged([]const u8) = .empty;
            for (elems) |elem| {
                const ref = try lowerExprToRef(ctx, elem);
                try refs.append(ctx.allocator, ref);
            }
            return try ctx.emit(.{ .array_literal = .{
                .elements = try refs.toOwnedSlice(ctx.allocator),
            } });
        },
    }
}

fn lowerIdentifier(ctx: *LowerCtx, name: []const u8) LowerError![]const u8 {
    // 'this' is not a first-class runtime value in ANF.
    if (std.mem.eql(u8, name, "this")) {
        return try ctx.emit(makeLoadConstString(ctx.allocator, "@this"));
    }

    // An array local bound element by element is rebuilt where it is read.
    if (scalarArrayOf(ctx, .{ .identifier = name })) |array| {
        return ctx.emit(.{ .array_literal = .{ .elements = try arrayElementRefs(ctx, array) } });
    }

    // N-046 / N-047: a declaration that shadowed an enclosing binding is the
    // innermost binding of its name, ahead of params and param aliases. A
    // renamed loop variable is not a local; it is read with load_param like
    // every loop variable.
    if (ctx.scope_renames.get(name)) |renamed| {
        if (ctx.isLocal(renamed)) {
            if (ctx.getLocalAlias(renamed)) |alias| return alias;
            return renamed;
        }
        return try ctx.emit(.{ .load_param = .{ .name = renamed } });
    }

    // Param alias takes precedence over normal param lookup. Set when a
    // private method's body is being inlined into this context — the
    // private's param names map to the caller's arg refs.
    if (ctx.getParamAlias(name)) |alias| {
        return alias;
    }

    // Check if it's a registered parameter
    if (ctx.isParam(name)) {
        return try ctx.emit(.{ .load_param = .{ .name = ctx.paramSlot(name) } });
    }

    // Check if it's a local variable
    const local = ctx.localTarget(name);
    if (ctx.isLocal(local)) {
        if (ctx.getLocalAlias(local)) |alias| {
            return alias;
        }
        return local;
    }

    // N-016: a loop variable named like a property is the loop variable, not
    // the property (it used to fall through to load_prop below).
    if (ctx.shadowing_loop_vars.get(name) != null) {
        return try ctx.emit(.{ .load_param = .{ .name = try ctx.localName(name) } });
    }

    // Check if it's a contract property
    if (ctx.isProperty(name)) {
        return try ctx.emit(.{ .load_prop = .{ .name = name } });
    }

    // Default: treat as parameter
    return try ctx.emit(.{ .load_param = .{ .name = name } });
}

/// N-453: a `ctx: runar.StatefulContext` parameter — a handle, not a value.
fn isStatefulContextTypedParam(p: ParamNode) bool {
    return std.mem.eql(u8, p.type_name, "StatefulContext");
}

/// N-453: a method's parameter count without its StatefulContext handles.
fn valueParamCount(params: []const ParamNode) usize {
    var n: usize = 0;
    for (params) |p| {
        if (!isStatefulContextTypedParam(p)) n += 1;
    }
    return n;
}

/// N-453: `args` of a `self.helper(...)` call without the bare identifiers
/// that name a StatefulContext handle. The handle is elided from every
/// method's parameter list, so the call drops it too and the arities line up
/// (typecheck.zig refuses a bare handle anywhere else). A name bound in the
/// current scope as a value (param, inlined-helper alias, local) is kept.
fn withoutStatefulContextArgs(ctx: *LowerCtx, args: []const Expression) LowerError![]const Expression {
    var drop: usize = 0;
    for (args) |arg| {
        if (isStatefulContextArg(ctx, arg)) drop += 1;
    }
    if (drop == 0) return args;
    const out = try ctx.allocator.alloc(Expression, args.len - drop);
    var n: usize = 0;
    for (args) |arg| {
        if (isStatefulContextArg(ctx, arg)) continue;
        out[n] = arg;
        n += 1;
    }
    return out;
}

fn isStatefulContextArg(ctx: *LowerCtx, arg: Expression) bool {
    if (arg != .identifier) return false;
    const name = arg.identifier;
    if (!isStatefulContextParam(ctx, name)) return false;
    if (ctx.scope_renames.get(name) != null) return false;
    if (ctx.getParamAlias(name) != null) return false;
    if (ctx.isParam(name)) return false;
    if (ctx.isLocal(ctx.localTarget(name))) return false;
    return true;
}

fn isStatefulContextParam(ctx: *const LowerCtx, name: []const u8) bool {
    for (ctx.contract.methods) |method| {
        for (method.params) |param| {
            if (std.mem.eql(u8, param.name, name) and std.mem.eql(u8, param.type_name, "StatefulContext")) {
                return true;
            }
        }
    }
    return false;
}

fn lowerCallExpr(ctx: *LowerCtx, c: *const types.CallExpr) LowerError![]const u8 {
    try refuseReadBeforeIncrementInArgs(ctx, c.args);
    // `toByteString('<hex>')` IS the ByteStringLiteral production — see
    // spec/grammar.md section 11:
    //
    //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
    //
    // so it must reach the IR as a literal, indistinguishable from the bare
    // `'<hex>'` spelling the other surfaces use. Lowering it to a `toByteString`
    // call node instead made the `.runar.rs` surface — where a bare literal is
    // not valid Rust and this wrapper is the ONLY spelling that is both valid
    // Rust and valid Rúnar — unable to match the one `expected-ir.json` every
    // format is compared against.
    //
    // Literal argument only. `toByteString(x)` for a non-literal `x` is not this
    // production; it stays an identity-cast call node (the typechecker types it
    // ByteString -> ByteString and stack lowering already treats it as a no-op),
    // so its behaviour is unchanged.
    if (std.mem.eql(u8, c.callee, "toByteString") and c.args.len == 1) {
        switch (c.args[0]) {
            .literal_bytes => return try lowerExprToRef(ctx, c.args[0]),
            else => {},
        }
    }

    // super() call
    if (std.mem.eql(u8, c.callee, "super")) {
        const arg_refs = try lowerArgs(ctx, c.args);
        return try ctx.emit(.{ .call = .{
            .func = "super",
            .args = arg_refs,
        } });
    }

    // asm({...}) compiler intrinsic — the parser has already normalised the
    // object-literal argument into three positional args
    // (body, in_arity, out_arity). Lower to a single opaque raw_script ANF
    // binding; the hex body passes through unchanged. Diagnostics for
    // malformed args were already pushed by the validator — here we
    // defensively coerce missing values to safe defaults.
    if (std.mem.eql(u8, c.callee, "asm")) {
        var body_hex: []const u8 = "";
        var in_arity: i32 = 0;
        var out_arity: i32 = 1;
        if (c.args.len >= 1) {
            switch (c.args[0]) {
                .literal_bytes => |bs| body_hex = bs.value,
                else => {},
            }
        }
        if (c.args.len >= 2) {
            switch (c.args[1]) {
                .literal_int => |i| in_arity = try ctx.asmArity("in_arity", i),
                else => {},
            }
        }
        if (c.args.len >= 3) {
            switch (c.args[2]) {
                .literal_int => |i| out_arity = try ctx.asmArity("out_arity", i),
                else => {},
            }
        }
        return try ctx.emit(.{ .raw_script = .{
            .bytes = body_hex,
            .in_arity = in_arity,
            .out_arity = out_arity,
        } });
    }

    // assert(expr)
    if (std.mem.eql(u8, c.callee, "assert")) {
        if (c.args.len >= 1) {
            const value_ref = try lowerExprToRef(ctx, c.args[0]);
            return try ctx.emit(.{ .assert = .{ .value = value_ref } });
        }
        const false_ref = try ctx.emit(makeLoadConstBool(false));
        return try ctx.emit(.{ .assert = .{ .value = false_ref } });
    }

    // checkPreimage(preimage)
    if (std.mem.eql(u8, c.callee, "checkPreimage")) {
        if (c.args.len >= 1) {
            const preimage_ref = try lowerExprToRef(ctx, c.args[0]);
            // Issue #123: honour the method's declared @sighash on manual calls.
            return try ctx.emit(.{ .check_preimage = .{
                .preimage = preimage_ref,
                .sighash_flag = ctx.sighash_flag orelse 0,
                .binding_variant_all = ctx.binding_variant_all,
            } });
        }
    }

    // extractPrevOutputScript(inputIndex_literal, expectedScriptHash) -> ByteString.
    // extractPrevOutputScript(inputIndex_literal, expectedScriptPrefixHash, prefixLen_literal) -> ByteString.
    //
    // Witness-bridge sugar (BSVM Phase 13). Auto-injects a hidden method
    // parameter named `_prevOutScript_<inputIndex>` (one per distinct index
    // in the method body), emits a hash assertion, and returns the witness
    // ref for caller substring extraction.
    //
    // 2-arg form: hash256(witness) === expectedScriptHash. Pins the full
    //   prev-output script byte-for-byte.
    // 3-arg form: hash256(substr(witness, 0, prefixLen)) ===
    //   expectedScriptPrefixHash. Pins the policy prefix only, leaving the
    //   pushdata tail free to vary (BSVM Mode 3 step-in intent templates).
    if (std.mem.eql(u8, c.callee, "extractPrevOutputScript")) {
        // GK-GAP-013: refuse rather than emit an empty constant in place of
        // the hash assertion.
        if (c.args.len != 2 and c.args.len != 3) return LowerError.ExtractPrevOutputScriptArity;
        const idx: i64 = switch (c.args[0]) {
            .literal_int => |v| v,
            else => return LowerError.ExtractPrevOutputScriptIndexNotLiteral,
        };
        const param_name = try std.fmt.allocPrint(ctx.allocator, "_prevOutScript_{d}", .{idx});
        try ctx.recordAutoInjectedParam(param_name, .byte_string, "ByteString");
        try ctx.addParam(param_name);
        const witness_ref = try ctx.emit(.{ .load_param = .{ .name = param_name } });
        const expected_hash_ref = try lowerExprToRef(ctx, c.args[1]);

        // Determine which bytes to hash: full witness (2-arg) or prefix (3-arg).
        // The substr happens at script-execution time; the literal prefixLen
        // is baked into the emitted Stack-IR.
        var bytes_to_hash_ref: []const u8 = witness_ref;
        if (c.args.len == 3) {
            const prefix_len: i64 = switch (c.args[2]) {
                .literal_int => |v| v,
                else => return LowerError.ExtractPrevOutputScriptPrefixLenNotLiteral,
            };
            const zero_ref = try ctx.emit(makeLoadConstInt(0));
            const prefix_len_ref = try ctx.emit(makeLoadConstInt(prefix_len));
            bytes_to_hash_ref = try ctx.emit(.{ .call = .{
                .func = "substr",
                .args = try ctx.allocSlice(&.{ witness_ref, zero_ref, prefix_len_ref }),
            } });
        }

        const actual_hash_ref = try ctx.emit(.{ .call = .{
            .func = "hash256",
            .args = try ctx.allocSlice(&.{bytes_to_hash_ref}),
        } });
        const eq_ref = try ctx.emit(.{ .bin_op = .{
            .op = "===",
            .left = actual_hash_ref,
            .right = expected_hash_ref,
            .result_type = "bytes",
        } });
        _ = try ctx.emit(.{ .assert = .{ .value = eq_ref } });
        return witness_ref;
    }

    // requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount) -> void.
    // Asserts that the tx's output at outputIndex is a standard P2PKH paying
    // `amount` satoshis to `pubkeyHash`. Auto-injects `_serialisedOutputs`
    // (once per method) and emits hash256(serialisedOutputs) ==
    // extractOutputHash(txPreimage) the first time the intrinsic is called
    // on a given CONTROL-FLOW PATH. A later call on the same path skips the
    // commitment (already established there) and emits only the per-output
    // substring assertion; a call on a path the commitment does not dominate
    // emits its own (R-072 — the substring assertion alone only constrains the
    // spender-supplied witness, not the transaction).
    //
    // Byte offset of output i is i*34, which is an output BOUNDARY only when
    // every earlier output is exactly 34 bytes -- and nothing in a transaction
    // makes that true. v1 therefore accepts index 0 ONLY (W2 / OutputInception);
    // see `LowerError.OutputIndexMustBeZero`.
    if (std.mem.eql(u8, c.callee, "requireOutputP2PKH")) {
        // GK-GAP-013: refuse rather than emit an empty constant in place of the pin.
        if (c.args.len != 3) return LowerError.RequireOutputP2PKHArity;
        const idx: i64 = switch (c.args[0]) {
            .literal_int => |v| v,
            else => return LowerError.RequireOutputP2PKHIndexNotLiteral,
        };
        // W2 backstop -- see `LowerError.OutputIndexMustBeZero`. The located
        // refusal lives in the typechecker; this covers callers that lower
        // without typechecking (R-012), and is unreachable in the normal
        // pipeline.
        if (idx != 0) return LowerError.OutputIndexMustBeZero;

        try ctx.recordAutoInjectedParam("_serialisedOutputs", .byte_string, "ByteString");
        try ctx.addParam("_serialisedOutputs");

        // Emit the hashOutputs(preimage) commitment once per control-flow path
        // (R-072 — see `LowerCtx.did_emit_hash_outputs_check`).
        if (!ctx.did_emit_hash_outputs_check) {
            ctx.did_emit_hash_outputs_check = true;
            const serialised_ref0 = try ctx.emit(.{ .load_param = .{ .name = "_serialisedOutputs" } });
            const actual_out_hash_ref = try ctx.emit(.{ .call = .{
                .func = "hash256",
                .args = try ctx.allocSlice(&.{serialised_ref0}),
            } });
            const preimage_ref = try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } });
            const expected_out_hash_ref = try ctx.emit(.{ .call = .{
                .func = "extractOutputHash",
                .args = try ctx.allocSlice(&.{preimage_ref}),
            } });
            const hash_eq_ref = try ctx.emit(.{ .bin_op = .{
                .op = "===",
                .left = actual_out_hash_ref,
                .right = expected_out_hash_ref,
                .result_type = "bytes",
            } });
            _ = try ctx.emit(.{ .assert = .{ .value = hash_eq_ref } });
        }

        // Lower the user-supplied args (pubkeyHash, amount).
        const pubkey_hash_ref = try lowerExprToRef(ctx, c.args[1]);
        const amount_ref = try lowerExprToRef(ctx, c.args[2]);

        // Construct expected P2PKH output bytes:
        //   <amount: 8-byte LE> ‖ 0x19 0x76 0xa9 0x14 ‖ <pubkeyHash: 20 bytes> ‖ 0x88 0xac
        const eight_ref = try ctx.emit(makeLoadConstInt(8));
        const amount_bytes_ref = try ctx.emit(.{ .call = .{
            .func = "num2bin",
            .args = try ctx.allocSlice(&.{ amount_ref, eight_ref }),
        } });
        // 0x19 0x76 0xa9 0x14 — script length byte + OP_DUP OP_HASH160 OP_PUSH20
        const prefix_ref = try ctx.emit(makeLoadConstString(ctx.allocator, "1976a914"));
        // 0x88 0xac — OP_EQUALVERIFY OP_CHECKSIG
        const suffix_ref = try ctx.emit(makeLoadConstString(ctx.allocator, "88ac"));
        const cat1_ref = try ctx.emit(.{ .call = .{
            .func = "cat",
            .args = try ctx.allocSlice(&.{ amount_bytes_ref, prefix_ref }),
        } });
        const cat2_ref = try ctx.emit(.{ .call = .{
            .func = "cat",
            .args = try ctx.allocSlice(&.{ cat1_ref, pubkey_hash_ref }),
        } });
        const expected_output_ref = try ctx.emit(.{ .call = .{
            .func = "cat",
            .args = try ctx.allocSlice(&.{ cat2_ref, suffix_ref }),
        } });

        // Substring extract at idx*34 length 34, assert equal.
        const serialised_ref = try ctx.emit(.{ .load_param = .{ .name = "_serialisedOutputs" } });
        const offset_ref = try ctx.emit(makeLoadConstInt(idx * 34));
        const length_ref = try ctx.emit(makeLoadConstInt(34));
        const extracted_ref = try ctx.emit(.{ .call = .{
            .func = "substr",
            .args = try ctx.allocSlice(&.{ serialised_ref, offset_ref, length_ref }),
        } });
        const out_eq_ref = try ctx.emit(.{ .bin_op = .{
            .op = "===",
            .left = extracted_ref,
            .right = expected_output_ref,
            .result_type = "bytes",
        } });
        return try ctx.emit(.{ .assert = .{ .value = out_eq_ref } });
    }

    // continuationAmount() -> bigint. F-024 (R14): a read-only view of the
    // auto-injected `_newAmount` witness. It exists only in a public
    // StatefulSmartContract method that continues through the default
    // single-output continuation; anywhere else (private helpers, terminal
    // methods, addOutput methods) it is refused. Mirrors 04-anf-lower.ts.
    if (std.mem.eql(u8, c.callee, "continuationAmount")) {
        if (!ctx.isParam("_newAmount")) {
            ctx.setDiagnostic("{s}", .{CONTINUATION_AMOUNT_UNAVAILABLE});
            return LowerError.ContinuationAmountUnavailable;
        }
        return try ctx.emit(.{ .load_param = .{ .name = "_newAmount" } });
    }

    // currentBlockHeight() -> bigint. Desugars to extractLocktime(this.txPreimage)
    // AND pins the locktime domain at the use site (an nLockTime >= 500000000
    // is a Unix timestamp). One pin per call; emission order matches
    // 04-anf-lower.ts byte for byte. The value is the extractLocktime binding.
    // Only valid in StatefulSmartContract methods (typecheck enforces).
    // The preimage resolves as `this.txPreimage` does here: load_param in a
    // public method, load_prop in a private helper (an inlined helper's
    // load_param is its own last use of the caller's preimage and consumed it).
    if (std.mem.eql(u8, c.callee, "currentBlockHeight")) {
        const preimage_ref = if (ctx.isParam("txPreimage"))
            try ctx.emit(.{ .load_param = .{ .name = "txPreimage" } })
        else
            try ctx.emit(.{ .load_prop = .{ .name = "txPreimage" } });
        const height_ref = try ctx.emit(.{ .call = .{
            .func = "extractLocktime",
            .args = try ctx.allocSlice(&.{preimage_ref}),
        } });
        const threshold_ref = try ctx.emit(makeLoadConstInt(500000000));
        const in_domain_ref = try ctx.emit(.{ .bin_op = .{
            .op = "<",
            .left = height_ref,
            .right = threshold_ref,
        } });
        _ = try ctx.emit(.{ .assert = .{ .value = in_domain_ref } });
        return height_ref;
    }

    // Check if callee is a contract method (private helper) — emit method_call with @this
    for (ctx.contract.methods) |method| {
        if (std.mem.eql(u8, method.name, c.callee)) {
            const arg_refs = try lowerArgs(ctx, c.args);
            try ctx.checkPrivateCallArity(c.callee, arg_refs);
            if (ctx.shouldInlinePrivate(c.callee)) {
                return try inlinePrivateMethodCall(ctx, c.callee, arg_refs);
            }
            const this_ref = try ctx.emit(makeLoadConstString(ctx.allocator, "@this"));
            return try ctx.emit(.{ .method_call = .{
                .object = this_ref,
                .method = c.callee,
                .args = arg_refs,
            } });
        }
    }

    // Direct function call: sha256(x), checkSig(sig, pk), etc.
    const arg_refs = try lowerArgs(ctx, c.args);
    return try ctx.emit(.{ .call = .{
        .func = c.callee,
        .args = arg_refs,
    } });
}

fn lowerMethodCallExpr(ctx: *LowerCtx, mc: *const types.MethodCall) LowerError![]const u8 {
    try refuseReadBeforeIncrementInArgs(ctx, mc.args);
    const is_self = std.mem.eql(u8, mc.object, "this");
    const is_stateful_ctx = isStatefulContextParam(ctx, mc.object);

    // this.addOutput(satoshis, val1, val2, ...)
    if ((is_self or is_stateful_ctx) and std.mem.eql(u8, mc.method, "addOutput")) {
        const arg_refs = try lowerAddOutputArgs(ctx, mc.args);
        if (arg_refs.len > 0) {
            var state_values: []const []const u8 = if (arg_refs.len > 1) arg_refs[1..] else &.{};
            // D25: a bound contract's hidden last state field is the spent outpoint.
            if (continuation_binding.bindsOutpoint(ctx.contract)) {
                const bound = try ctx.allocator.alloc([]const u8, state_values.len + 1);
                @memcpy(bound[0..state_values.len], state_values);
                bound[state_values.len] = try emitOutpointBinding(ctx);
                state_values = bound;
            }
            const ref = try ctx.emit(.{ .add_output = .{
                .satoshis = arg_refs[0],
                .state_values = state_values,
                .preimage = "",
            } });
            try ctx.addOutputRef(ref);
            return ref;
        }
    }

    // this.addRawOutput(satoshis, scriptBytes)
    if ((is_self or is_stateful_ctx) and std.mem.eql(u8, mc.method, "addRawOutput")) {
        const arg_refs = try lowerArgs(ctx, mc.args);
        if (arg_refs.len >= 2) {
            const ref = try ctx.emit(.{ .add_raw_output = .{
                .satoshis = arg_refs[0],
                .script_bytes = arg_refs[1],
            } });
            try ctx.addOutputRef(ref);
            return ref;
        }
    }

    // this.addDataOutput(satoshis, scriptBytes) — wire shape identical to
    // addRawOutput, but included in the continuation hash AFTER state
    // outputs and BEFORE the change output (tracked separately).
    if ((is_self or is_stateful_ctx) and std.mem.eql(u8, mc.method, "addDataOutput")) {
        const arg_refs = try lowerArgs(ctx, mc.args);
        if (arg_refs.len >= 2) {
            const ref = try ctx.emit(.{ .add_data_output = .{
                .satoshis = arg_refs[0],
                .script_bytes = arg_refs[1],
            } });
            try ctx.addDataOutputRef(ref);
            return ref;
        }
    }

    // this.getStateScript()
    if ((is_self or is_stateful_ctx) and std.mem.eql(u8, mc.method, "getStateScript")) {
        return try ctx.emit(.{ .get_state_script = {} });
    }

    // SigHash enum members
    if (std.mem.eql(u8, mc.object, "SigHash")) {
        if (SIG_HASH_FLAGS.get(mc.method)) |val| {
            return try ctx.emit(makeLoadConstInt(val));
        }
    }

    // this.method(...) -> method_call
    if (is_self) {
        const arg_refs = try lowerArgs(ctx, try withoutStatefulContextArgs(ctx, mc.args));
        try ctx.checkPrivateCallArity(mc.method, arg_refs);
        if (ctx.shouldInlinePrivate(mc.method)) {
            return try inlinePrivateMethodCall(ctx, mc.method, arg_refs);
        }
        const this_ref = try ctx.emit(makeLoadConstString(ctx.allocator, "@this"));
        return try ctx.emit(.{ .method_call = .{
            .object = this_ref,
            .method = mc.method,
            .args = arg_refs,
        } });
    }

    // General member access or method call
    const arg_refs = try lowerArgs(ctx, mc.args);
    const obj_ref = try lowerExprToRef(ctx, .{ .identifier = mc.object });
    return try ctx.emit(.{ .method_call = .{
        .object = obj_ref,
        .method = mc.method,
        .args = arg_refs,
    } });
}

// Inline a private method's body directly into the caller's context. Used
// when the private has continuation-relevant side effects (addOutput /
// addRawOutput / addDataOutput) so that its emitted ANF nodes register
// their output refs on the caller's continuation hash.
//
// The caller's arg refs are mapped onto the private's parameter names via
// pushParamAlias. While the body lowers, identifier references to those
// param names resolve to the caller's ref via lowerIdentifier's alias check.
//
// Recursion across private helpers is forbidden by validation, so this
// always terminates.
fn inlinePrivateMethodCall(ctx: *LowerCtx, method_name: []const u8, arg_refs: []const []const u8) LowerError![]const u8 {
    const method = lookupPrivateMethod(ctx.contract, method_name) orelse {
        const this_ref = try ctx.emit(makeLoadConstString(ctx.allocator, "@this"));
        return try ctx.emit(.{ .method_call = .{
            .object = this_ref,
            .method = method_name,
            .args = arg_refs,
        } });
    };

    // Bind caller arg refs to the private's parameter names. N-362: a parameter
    // the body reassigns is not aliased — a write cannot rebind an alias, so the
    // helper read the caller's argument after it and the write landed on the
    // caller's same-named variable. It is bound as a local of the helper below.
    var aliased_params: std.ArrayListUnmanaged([]const u8) = .empty;
    defer aliased_params.deinit(ctx.allocator);
    // N-453: arg refs line up with the ctx-free parameter list (a
    // StatefulContext handle is neither a parameter nor an argument here).
    const Rebound = struct { param: usize, arg: usize };
    var reassigned: std.ArrayListUnmanaged(Rebound) = .empty;
    defer reassigned.deinit(ctx.allocator);
    var arg_i: usize = 0;
    for (method.params, 0..) |param, pi| {
        if (isStatefulContextTypedParam(param)) continue;
        if (arg_i >= arg_refs.len) break;
        const ai = arg_i;
        arg_i += 1;
        const param_name = param.name;
        if (statementsReassign(method.body, param_name)) {
            try reassigned.append(ctx.allocator, .{ .param = pi, .arg = ai });
            continue;
        }
        try ctx.pushParamAlias(param_name, arg_refs[ai]);
        try aliased_params.append(ctx.allocator, param_name);
    }

    // N-047: the helper body is its own lexical scope. Its locals are declared
    // against the caller's (a collision is alpha-renamed by `declareLocal`)
    // and go out of scope when it returns.
    const caller_scope = try ctx.enterInlinedScope();
    // N-362: `let <param> = <arg>` for each reassigned parameter (spec §6.3).
    for (reassigned.items) |k| {
        const param = method.params[k.param];
        const binding_name = try ctx.declareLocal(param.name);
        try ctx.addLocal(binding_name);
        try ctx.emitNamed(binding_name, makeLoadConstString(ctx.allocator, try refString(ctx.allocator, arg_refs[k.arg])));
    }
    const start_index = ctx.bindings.items.len;
    const bound_params = try ctx.allocator.alloc([]const u8, reassigned.items.len);
    for (reassigned.items, bound_params) |k, *name| name.* = method.params[k.param].name;
    ctx.array_plan = try planArrays(ctx.allocator, method.body, bound_params);
    try lowerStatements(ctx, method.body);
    try ctx.leaveInlinedScope(caller_scope);
    const end_index = ctx.bindings.items.len;

    // Pop aliases in reverse order so nested inlines compose correctly.
    var j: usize = aliased_params.items.len;
    while (j > 0) {
        j -= 1;
        ctx.popParamAlias(aliased_params.items[j]);
    }

    if (end_index > start_index) {
        return ctx.bindings.items[end_index - 1].name;
    }
    // R-290: the body emitted nothing, so there is no value for the caller
    // to reference.
    //
    // Refuse it. The alternative is what was here before: a `load_const "@void"`
    // sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
    // special-cased). It survived pass 4 and died in pass 6's hex decoder —
    // "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
    // messages that name neither the method nor the problem, and that only fire
    // because the string happens to be odd-length and non-hex. An even-length
    // sentinel would decode to zeros in the Rust decoder's
    // `from_str_radix(..).unwrap_or(0)` and reach the script.
    //
    // Reachable from source that parses, validates and type-checks: declare a public
    // method BEFORE two same-named privates. The side-effect summary resolves the
    // name through a last-wins map and caches the OUTPUT-EMITTING one, so
    // `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
    // whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
    // IR, `--hex` exit 1 with the hex-decoder message.
    ctx.setDiagnostic(
        "private method '{s}' was inlined but produced no bindings, so the call " ++
            "site has no value to reference.",
        .{method_name},
    );
    return LowerError.EmptyInlinedPrivateBody;
}

/// Lower one arm of a ternary, guaranteeing the arm ENDS with the binding that
/// holds its result.
///
/// NEW-016: `lowerExprToRef` returns an existing ref without emitting anything
/// when the arm is a bare identifier — `g ? f : c === 0n` produced `then: []`,
/// an `if` arm with no bindings at all. Stack lowering reads an arm's result
/// off its stack effect, so a +0 arm has no result to adopt and the depth
/// reconcile padded the shortfall with an EMPTY push. The contract compiled
/// clean, the AST interpreter accepted it, and the real engine rejected the
/// spend with "OP_VERIFY requires the top stack value to be truthy" over a
/// stack of `[01, ]` — the arm's `true` replaced by an empty (false) value. An
/// ordinary contract deployed to a permanently unspendable UTXO.
///
/// Aliasing through `load_const "@ref:"` — the same idiom `let x = y` and the
/// increment/decrement lowerings already use — makes the arm's stack effect +1
/// and copies the parent slot instead of trying to move it. The alias is only
/// emitted when the result was NOT produced inside the arm, so every arm that
/// already ended on its own result keeps its exact bytes.
fn lowerTernaryArm(ctx: *LowerCtx, e: Expression) LowerError!void {
    const ref = try lowerExprToRef(ctx, e);
    const ends_on_result = ctx.bindings.items.len > 0 and
        std.mem.eql(u8, ctx.bindings.items[ctx.bindings.items.len - 1].name, ref);
    if (!ends_on_result) {
        _ = try ctx.emit(makeLoadConstString(ctx.allocator, try refString(ctx.allocator, ref)));
    }
}

fn lowerTernaryExpr(ctx: *LowerCtx, t: *const types.Ternary) LowerError![]const u8 {
    const cond_ref = try lowerExprToRef(ctx, t.condition);

    var then_ctx = try ctx.subContext();
    try lowerTernaryArm(&then_ctx, t.then_expr);
    ctx.syncCounter(&then_ctx);

    var else_ctx = try ctx.subContext();
    try lowerTernaryArm(&else_ctx, t.else_expr);
    ctx.syncCounter(&else_ctx);

    // N-049 backstop: an output intrinsic in an arm registered its ref on the
    // arm's sub-context, which is dropped here, so the continuation hash would
    // not commit to that output.
    for ([_]*LowerCtx{ &then_ctx, &else_ctx }) |arm_ctx| {
        if (arm_ctx.getAddOutputRefs().len > 0 or arm_ctx.getAddDataOutputRefs().len > 0) {
            const intrinsic = firstOutputIntrinsic(arm_ctx.bindings.items) orelse "addOutput";
            ctx.setDiagnostic(validate.TERNARY_OUTPUT_INTRINSIC_FMT, .{ intrinsic, "" });
            return LowerError.OutputIntrinsicInTernaryArm;
        }
    }

    const if_val = try ctx.allocator.create(types.ANFIf);
    if_val.* = .{
        .cond = cond_ref,
        .then = try then_ctx.bindings.toOwnedSlice(ctx.allocator),
        .@"else" = try else_ctx.bindings.toOwnedSlice(ctx.allocator),
    };
    return try ctx.emit(.{ .@"if" = if_val });
}

fn lowerAddOutputArgs(ctx: *LowerCtx, args: []const Expression) LowerError![]const []const u8 {
    if (args.len == 2) {
        switch (args[1]) {
            .array_literal => |elems| {
                var refs: std.ArrayListUnmanaged([]const u8) = .empty;
                try refs.append(ctx.allocator, try lowerExprToRef(ctx, args[0]));
                for (elems) |elem| {
                    try refs.append(ctx.allocator, try lowerExprToRef(ctx, elem));
                }
                return try refs.toOwnedSlice(ctx.allocator);
            },
            else => {},
        }
    }
    return try lowerArgs(ctx, args);
}

fn lowerIncrementExpr(ctx: *LowerCtx, inc: *const types.IncrementExpr, value_discarded: bool) LowerError![]const u8 {
    const operand_ref = try lowerExprToRef(ctx, inc.operand);
    // F-0170: for a local, the operand's ref is the local's own name, which the
    // rebind below makes mean the NEW value. A postfix whose value is used
    // copies the old value to a fresh temp first and yields that temp.
    var old_ref = operand_ref;
    if (!inc.prefix and !value_discarded and inc.operand == .identifier and
        std.mem.eql(u8, operand_ref, ctx.writeTarget(inc.operand.identifier)))
    {
        old_ref = try ctx.emit(makeLoadConstString(ctx.allocator, try refString(ctx.allocator, operand_ref)));
    }
    const one_ref = try ctx.emit(makeLoadConstInt(1));
    const result = try ctx.emit(.{ .bin_op = .{
        .op = "+",
        .left = operand_ref,
        .right = one_ref,
    } });

    // If operand is a named variable, update it
    switch (inc.operand) {
        .identifier => |name| {
            try ctx.emitNamed(ctx.writeTarget(name), makeLoadConstString(ctx.allocator, try refString(ctx.allocator, result)));
        },
        .property_access => |pa| {
            if (isReadonlyProperty(ctx.contract.properties, pa.property)) {
                return error.UnsupportedExpression; // cannot increment readonly property
            }
            _ = try ctx.emit(.{ .update_prop = .{
                .name = pa.property,
                .value = result,
            } });
        },
        else => {},
    }

    if (inc.prefix) return result;
    return old_ref;
}

fn lowerDecrementExpr(ctx: *LowerCtx, dec: *const types.DecrementExpr, value_discarded: bool) LowerError![]const u8 {
    const operand_ref = try lowerExprToRef(ctx, dec.operand);
    // F-0170: for a local, the operand's ref is the local's own name, which the
    // rebind below makes mean the NEW value. A postfix whose value is used
    // copies the old value to a fresh temp first and yields that temp.
    var old_ref = operand_ref;
    if (!dec.prefix and !value_discarded and dec.operand == .identifier and
        std.mem.eql(u8, operand_ref, ctx.writeTarget(dec.operand.identifier)))
    {
        old_ref = try ctx.emit(makeLoadConstString(ctx.allocator, try refString(ctx.allocator, operand_ref)));
    }
    const one_ref = try ctx.emit(makeLoadConstInt(1));
    const result = try ctx.emit(.{ .bin_op = .{
        .op = "-",
        .left = operand_ref,
        .right = one_ref,
    } });

    // If operand is a named variable, update it
    switch (dec.operand) {
        .identifier => |name| {
            try ctx.emitNamed(ctx.writeTarget(name), makeLoadConstString(ctx.allocator, try refString(ctx.allocator, result)));
        },
        .property_access => |pa| {
            if (isReadonlyProperty(ctx.contract.properties, pa.property)) {
                return error.UnsupportedExpression; // cannot decrement readonly property
            }
            _ = try ctx.emit(.{ .update_prop = .{
                .name = pa.property,
                .value = result,
            } });
        },
        else => {},
    }

    if (dec.prefix) return result;
    return old_ref;
}

fn lowerArgs(ctx: *LowerCtx, args: []const Expression) LowerError![]const []const u8 {
    if (args.len == 0) return &.{};
    var result: std.ArrayListUnmanaged([]const u8) = .empty;
    for (args) |arg| {
        const ref = try lowerExprToRef(ctx, arg);
        try result.append(ctx.allocator, ref);
    }
    return try result.toOwnedSlice(ctx.allocator);
}

// ============================================================================
// ANFValue constructors
// ============================================================================

fn makeLoadConstInt(val: i64) ANFValue {
    return .{ .load_const = .{ .value = .{ .integer = val } } };
}

/// Wrap an oversize decimal-text integer literal (already validated by the
/// frontend parser as ASCII digits with optional leading `-`, no `n`
/// suffix) in a `load_const` ANF node. Mirrors Go's `makeLoadConstInt` and
/// Python's `_make_load_const_int` for the overflow path. The text is held
/// by reference: the parser owns the backing buffer (its arena outlives
/// ANF lowering), so we don't dupe here.
fn makeLoadConstBigInt(decimal: []const u8) ANFValue {
    return .{ .load_const = .{ .value = .{ .big_integer = decimal } } };
}

fn makeLoadConstBool(val: bool) ANFValue {
    return .{ .load_const = .{ .value = .{ .boolean = val } } };
}

/// The locals from the enclosing scope that either arm of an if-statement
/// reassigns, in a canonical order both arms can agree on: the then-arm's
/// reassignments in order of last rebind, then the else-only ones in the same
/// order.
///
/// Only names the PARENT already knows as locals count — subContext copies the
/// local-name set by value, so a local declared inside a branch never reaches
/// the parent's set and is correctly excluded (it is not live after the if).
fn collectBranchMergedLocals(
    ctx: *LowerCtx,
    then_ctx: *LowerCtx,
    else_ctx: *LowerCtx,
) LowerError![]const []const u8 {
    var merged: std.ArrayListUnmanaged([]const u8) = .empty;
    for ([_]*LowerCtx{ then_ctx, else_ctx }) |branch| {
        var arm: std.ArrayListUnmanaged([]const u8) = .empty;
        defer arm.deinit(ctx.allocator);
        for (branch.bindings.items) |b| {
            // An array without a slot has nothing to merge, and nothing reads it
            // after the `if` (`array_locals` would have made it scalar).
            if (ctx.slotless_arrays.contains(b.name)) continue;
            // N-360: a reassigned parameter merges like a local (by its slot name).
            if (!ctx.isLocal(b.name) and !ctx.isParamSlot(b.name)) continue;
            var seen = false;
            for (arm.items, 0..) |existing, i| {
                if (std.mem.eql(u8, existing, b.name)) {
                    // Move to the back: canonical order is last rebind.
                    _ = arm.orderedRemove(i);
                    try arm.append(ctx.allocator, b.name);
                    seen = true;
                    break;
                }
            }
            if (!seen) try arm.append(ctx.allocator, b.name);
        }
        for (arm.items) |name| {
            var dup = false;
            for (merged.items) |existing| {
                if (std.mem.eql(u8, existing, name)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) try merged.append(ctx.allocator, name);
        }
    }
    return merged.toOwnedSlice(ctx.allocator);
}

/// X-0032: `direct_locals`, then the locals an arm reassigns only inside an
/// `if` nested in it, at any depth, and that are read after this
/// `if`. In the order their first nested reassignment appears, then-arm first.
///
/// Left out of the results, such a local's new value was one of the slots the
/// stack lowerer trims as dead, and later reads took an earlier copy.
///
/// Only live names are listed: one nothing reads again needs no result, and
/// listing it would grow the script for nothing.
///
/// What a loop body assigns directly is not listed, also in a nested arm: stack
/// lowering updates that slot in place (F-0130).
fn withNestedMergedLocals(
    ctx: *LowerCtx,
    then_ctx: *LowerCtx,
    else_ctx: *LowerCtx,
    reads_after: *const NameSet,
    direct_locals: []const []const u8,
) LowerError![]const []const u8 {
    var merged: std.ArrayListUnmanaged([]const u8) = .empty;
    try merged.appendSlice(ctx.allocator, direct_locals);
    try appendNestedRebinds(ctx, then_ctx.bindings.items, false, reads_after, &merged);
    try appendNestedRebinds(ctx, else_ctx.bindings.items, false, reads_after, &merged);
    return merged.toOwnedSlice(ctx.allocator);
}

fn appendNestedRebinds(
    ctx: *LowerCtx,
    bindings: []const ANFBinding,
    in_nested_arm: bool,
    reads_after: *const NameSet,
    merged: *std.ArrayListUnmanaged([]const u8),
) LowerError!void {
    bindings: for (bindings) |b| {
        if (b.value == .@"if") {
            try appendNestedRebinds(ctx, b.value.@"if".then, true, reads_after, merged);
            try appendNestedRebinds(ctx, b.value.@"if".@"else", true, reads_after, merged);
            continue;
        }
        if (b.value == .loop) {
            try appendNestedRebinds(ctx, b.value.loop.body, false, reads_after, merged);
            continue;
        }
        if (!in_nested_arm) continue;
        if (!ctx.isLocal(b.name) and !ctx.isParamSlot(b.name)) continue;
        if (ctx.slotless_arrays.contains(b.name)) continue;
        if (!reads_after.contains(sourceLocalName(b.name))) continue;
        for (merged.items) |existing| {
            if (std.mem.eql(u8, existing, b.name)) continue :bindings;
        }
        try merged.append(ctx.allocator, b.name);
    }
}

/// Append the canonical result block to one arm of an if-statement: a copy of
/// every declared result, in the declared order, rebound under its own name.
/// This is what makes the `if` node's `results` contract true rather than
/// hoped-for.
///
/// Two passes on purpose. Pass 1 always COPIES: for a LOCAL, `@ref:<local>`
/// resolves to the arm's own new value if it rebound one, else to the
/// enclosing scope's value; for a PROPERTY, `load_prop` picks the arm's updated
/// slot when the arm wrote it and otherwise the enclosing value. Either way
/// stack lowering picks (never rolls) it, because a declared result is
/// outer-protected. Pass 2 always CONSUMES, because the temps are bound in this
/// arm and this is their last use. The arm's stack effect is therefore exactly
/// +N regardless of which of the N results it assigned.
///
/// Semantically a no-op for the off-chain ANF interpreters: every binding is an
/// ordinary read-then-write of a value the arm already holds.
fn appendBranchResults(
    ctx: *LowerCtx,
    branch_ctx: *LowerCtx,
    result_names: []const []const u8,
    props: []const []const u8,
) LowerError!void {
    _ = ctx;
    for (result_names, 0..) |name, i| {
        const temp = try std.fmt.allocPrint(
            branch_ctx.allocator,
            "{s}{d}",
            .{ types.merged_local_temp_prefix, i },
        );
        if (containsName(props, name)) {
            try branch_ctx.emitNamed(temp, .{ .load_prop = .{ .name = name } });
        } else {
            try branch_ctx.emitNamed(temp, makeLoadConstString(
                branch_ctx.allocator,
                try refString(branch_ctx.allocator, name),
            ));
        }
    }
    for (result_names, 0..) |name, i| {
        const temp = try std.fmt.allocPrint(
            branch_ctx.allocator,
            "{s}{d}",
            .{ types.merged_local_temp_prefix, i },
        );
        if (containsName(props, name)) {
            _ = try branch_ctx.emit(.{ .update_prop = .{ .name = name, .value = temp } });
        } else {
            try branch_ctx.emitNamed(name, makeLoadConstString(
                branch_ctx.allocator,
                try refString(branch_ctx.allocator, temp),
            ));
        }
    }
}

/// N-261: mirrors the TS reference's `dropTerminalIfResults`. A TERMINAL `if`
/// (the last binding of a public method body, or recursively of an arm of a
/// terminal `if` -- the rule stack lowering uses for terminal_assert) carries
/// no results. Its arms' final asserts are the script's verdict, so nothing
/// reads a merged local afterwards, but the `appendBranchResults` block sat
/// AFTER the assert and every tier refused the legal
/// `let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n; assert(b); }`.
/// Strips exactly that block (N `__merge$i` copies then N rebinds of LOCAL
/// results) and the results list; any other shape is left alone. In place:
/// the arm slices are shortened, never freed (ANFProgram.deinit does not free
/// arm slices either).
fn dropTerminalIfResults(allocator: Allocator, bindings: []ANFBinding) LowerError!void {
    if (bindings.len == 0) return;
    const node = switch (bindings[bindings.len - 1].value) {
        .@"if" => |v| v,
        else => return,
    };
    const n = node.results.len;
    if (n > 0 and
        try isTerminalResultBlock(allocator, node.then, node.results) and
        try isTerminalResultBlock(allocator, node.@"else", node.results))
    {
        node.then = node.then[0 .. node.then.len - 2 * n];
        node.@"else" = node.@"else"[0 .. node.@"else".len - 2 * n];
        node.results = &.{};
    }
    try dropTerminalIfResults(allocator, node.then);
    try dropTerminalIfResults(allocator, node.@"else");
}

/// True iff `arm` ends with exactly the block `appendBranchResults` emits for
/// LOCAL `results`: N `__merge$i = @ref:<results[i]>` then N
/// `<results[i]> = @ref:__merge$i`.
fn isTerminalResultBlock(allocator: Allocator, arm: []ANFBinding, results: []const []const u8) LowerError!bool {
    const n = results.len;
    if (arm.len < 2 * n) return false;
    const block = arm[arm.len - 2 * n ..];
    for (results, 0..) |name, i| {
        const temp = try std.fmt.allocPrint(allocator, "{s}{d}", .{ types.merged_local_temp_prefix, i });
        defer allocator.free(temp);
        const ref_name = try std.fmt.allocPrint(allocator, "@ref:{s}", .{name});
        defer allocator.free(ref_name);
        const ref_temp = try std.fmt.allocPrint(allocator, "@ref:{s}", .{temp});
        defer allocator.free(ref_temp);
        if (!std.mem.eql(u8, block[i].name, temp) or !isConstStringRef(block[i].value, ref_name)) return false;
        if (!std.mem.eql(u8, block[n + i].name, name) or !isConstStringRef(block[n + i].value, ref_temp)) return false;
    }
    return true;
}

fn isConstStringRef(value: ANFValue, want: []const u8) bool {
    return switch (value) {
        .load_const => |lc| switch (lc.value) {
            .string => |s| std.mem.eql(u8, s, want),
            else => false,
        },
        else => false,
    };
}

fn containsName(haystack: []const []const u8, needle: []const u8) bool {
    for (haystack) |h| {
        if (std.mem.eql(u8, h, needle)) return true;
    }
    return false;
}

fn makeLoadConstString(allocator: Allocator, val: []const u8) ANFValue {
    _ = allocator;
    return .{ .load_const = .{ .value = .{ .string = val } } };
}

/// Concatenate a branch's output refs (state then data, in
/// declaration order) into a single bytes-ref appended to the
/// branch's bindings. If the branch has no outputs, emits an empty
/// `load_const` so the branch still leaves one item on the stack —
/// required to balance the if's branch shapes when the OTHER branch
/// has outputs. 2026-04-30 audit finding F2 fix.
fn appendBranchOutputConcat(branch_ctx: *LowerCtx) LowerError![]const u8 {
    const state_refs = branch_ctx.getAddOutputRefs();
    const data_refs = branch_ctx.getAddDataOutputRefs();
    const total = state_refs.len + data_refs.len;
    if (total == 0) {
        return try branch_ctx.emit(makeLoadConstString(branch_ctx.allocator, ""));
    }
    var all_refs: std.ArrayListUnmanaged([]const u8) = .empty;
    defer all_refs.deinit(branch_ctx.allocator);
    try all_refs.appendSlice(branch_ctx.allocator, state_refs);
    try all_refs.appendSlice(branch_ctx.allocator, data_refs);
    if (all_refs.items.len == 1) return all_refs.items[0];
    var accumulated = all_refs.items[0];
    for (all_refs.items[1..]) |next_ref| {
        const args = try branch_ctx.allocator.alloc([]const u8, 2);
        args[0] = accumulated;
        args[1] = next_ref;
        accumulated = try branch_ctx.emit(.{ .call = .{ .func = "cat", .args = args } });
    }
    return accumulated;
}

/// Create an "@ref:NAME" string for local variable aliasing.
fn refString(allocator: Allocator, name: []const u8) LowerError![]const u8 {
    return try std.fmt.allocPrint(allocator, "@ref:{s}", .{name});
}

// ============================================================================
// Property helpers
// ============================================================================

fn isReadonlyProperty(properties: []const PropertyNode, name: []const u8) bool {
    for (properties) |p| {
        if (std.mem.eql(u8, p.name, name)) return p.readonly;
    }
    return false;
}

// ============================================================================
// State mutation + intrinsic-call analysis (recursive across private calls)
// ============================================================================
//
// Mirrors `packages/runar-compiler/src/passes/side-effect-summary.ts` —
// side effects detected here include those reachable transitively through
// private-method calls, not just direct ones in the public method body.
// This is the F1+F3 fix from the 2026-04-30 TS compiler audit. Without
// recursion, a public method that delegates state mutation or an
// addOutput / addDataOutput intrinsic to a private helper would be
// silently classified as terminal — the ABI would omit `_changePKH`,
// `_changeAmount`, `_newAmount`, and the deployed locking script would
// carry no `hashOutputs` continuation.

fn lookupPrivateMethod(contract: ContractNode, name: []const u8) ?MethodNode {
    for (contract.methods) |m| {
        if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
    }
    return null;
}

// Maximum depth for the private-call recursion. N-279: this must be at
// least `input_limits.MAX_CALL_DEPTH` (128) -- the deepest private-call
// chain `validate.zig` actually admits -- or a mutation / addOutput /
// addDataOutput / requireOutputP2PKH reachable only through a legal, deeper
// chain gets cut off and the method is silently misclassified TERMINAL. Tied
// to the same constant so the two limits cannot drift apart again.
const MAX_PRIVATE_CALL_DEPTH: u32 = @intCast(input_limits.MAX_CALL_DEPTH);

// N-264: the predicates below reach private helpers through a QUEUE, not by
// recursing into a callee's body from the middle of the caller's statement
// walk. A chain of D helpers that each call the next under K nested ifs held
// D*K frames at once (capped only by the 64-hop cutoff above) and overflowed
// the thread stack. The queue is breadth-first, so each private method is
// scanned once, at its SHORTEST call distance from the method being
// classified, and only while that distance is within MAX_PRIVATE_CALL_DEPTH —
// exactly the methods the recursive walk (which re-walked every path, and cut
// a path off past the cap) reached. The answer is the same boolean.

/// A body still to scan, with its call distance from the classified method.
const PendingBody = struct {
    stmts: []const Statement,
    params: []const ParamNode,
    depth: u32,
};

const CalleeQueue = struct {
    allocator: Allocator,
    /// The call distance of the body being scanned.
    depth: u32 = 0,
    pending: std.ArrayListUnmanaged(PendingBody) = .empty,
    next: usize = 0,
    visited: std.StringHashMapUnmanaged(void) = .empty,

    /// Queue `target`'s body one hop further out, unless it is past the cap
    /// or already queued.
    fn enqueue(q: *CalleeQueue, target: MethodNode) void {
        if (q.depth + 1 > MAX_PRIVATE_CALL_DEPTH) return;
        const gop = q.visited.getOrPut(q.allocator, target.name) catch @panic("out of memory");
        if (gop.found_existing) return;
        q.pending.append(q.allocator, .{ .stmts = target.body, .params = target.params, .depth = q.depth + 1 }) catch @panic("out of memory");
    }
};

/// True when `scanner.scan` finds its effect in `body` or in the body of a
/// private helper reachable from it within MAX_PRIVATE_CALL_DEPTH hops.
fn anyReachableBody(contract: ContractNode, body: []const Statement, params: []const ParamNode, scanner: anytype) bool {
    _ = contract;
    var fallback = std.heap.stackFallback(4096, std.heap.page_allocator);
    var q: CalleeQueue = .{ .allocator = fallback.get() };
    defer {
        q.pending.deinit(q.allocator);
        q.visited.deinit(q.allocator);
    }
    q.pending.append(q.allocator, .{ .stmts = body, .params = params, .depth = 0 }) catch @panic("out of memory");
    while (q.next < q.pending.items.len) {
        const pending = q.pending.items[q.next];
        q.next += 1;
        q.depth = pending.depth;
        if (scanner.scan(pending.stmts, pending.params, &q)) return true;
    }
    return false;
}

const MutatesStateScan = struct {
    contract: ContractNode,
    fn scan(self: MutatesStateScan, stmts: []const Statement, params: []const ParamNode, q: *CalleeQueue) bool {
        _ = params;
        return bodyMutatesStateRec(stmts, self.contract, q);
    }
};

const IntrinsicCallScan = struct {
    contract: ContractNode,
    names: []const []const u8,
    fn scan(self: IntrinsicCallScan, stmts: []const Statement, params: []const ParamNode, q: *CalleeQueue) bool {
        return bodyHasIntrinsicCallRec(stmts, params, self.contract, self.names, q);
    }
};

const RequireOutputP2PKHScan = struct {
    contract: ContractNode,
    zero_only: bool,
    fn scan(self: RequireOutputP2PKHScan, stmts: []const Statement, params: []const ParamNode, q: *CalleeQueue) bool {
        _ = params;
        return bodyCallsRequireOutputP2PKHRec(stmts, self.contract, self.zero_only, q);
    }
};

const ExtractPrevOutputScriptScan = struct {
    contract: ContractNode,
    fn scan(self: ExtractPrevOutputScriptScan, stmts: []const Statement, params: []const ParamNode, q: *CalleeQueue) bool {
        _ = params;
        return bodyCallsExtractPrevOutputScriptRec(stmts, self.contract, q);
    }
};

pub fn methodMutatesState(method: MethodNode, contract: ContractNode) bool {
    var has_mutable = false;
    for (contract.properties) |p| {
        if (!p.readonly) {
            has_mutable = true;
            break;
        }
    }
    if (!has_mutable) return false;

    return anyReachableBody(contract, method.body, method.params, MutatesStateScan{ .contract = contract });
}

fn bodyMutatesStateRec(stmts: []const Statement, contract: ContractNode, q: *CalleeQueue) bool {
    for (stmts) |stmt| {
        if (stmtMutatesStateRec(stmt, contract, q)) return true;
    }
    return false;
}

// CL-BUG-155: the two walkers below used to visit only `.expr_stmt`, the
// bodies of `.if_stmt` / `.for_stmt` and `.return_stmt`. A `.const_decl` /
// `.let_decl` / `.assert_stmt`, an if-condition, an assignment's value and a
// call argument were all invisible, so a side effect reachable only through
// one of them never reached the continuation-shape decision. The four tiers
// that ship a dedicated `side_effect_summary` module (TS, Go, Rust, Python)
// walk all of them; both failure modes here are unsafe. An output intrinsic
// behind an initialiser makes the body load `_changePKH` that the method
// header never declared (stack lowering then refuses), and a state mutation
// behind one silently marks the method TERMINAL, so the deployed script
// carries no continuation covenant at all.

fn stmtMutatesStateRec(stmt: Statement, contract: ContractNode, q: *CalleeQueue) bool {
    switch (stmt) {
        .assign => |assign| {
            // R-028 sibling: `assign.target` is a BARE name — every surface
            // parser strips the `this.` — so the name alone cannot tell a
            // property write from a local that shadows a property. Only
            // `target_is_property` can, and `lowerBinding` above already keys
            // its `update_prop` emission on it. Comparing the bare name here
            // meant the two disagreed within the tier: the rebind lowered as a
            // local, yet the method was still declared as mutating, which
            // injected `_changePKH` / `_changeAmount` / `_newAmount` and a
            // state continuation that the six reference tiers do not emit
            // (`side-effect-summary.ts` keys on the target node's KIND being a
            // property access). Same bare-name confusion the lowering path was
            // fixed for in `tests/local_shadowing_property.zig`.
            if (assign.target_is_property) {
                for (contract.properties) |p| {
                    if (!p.readonly and std.mem.eql(u8, p.name, assign.target)) return true;
                }
            }
            // F-0177: an element target's index can hold a call too.
            if (assign.index_target) |it| {
                if (exprMutatesStateRec(it.object, contract, q)) return true;
                if (exprMutatesStateRec(it.index, contract, q)) return true;
            }
            return exprMutatesStateRec(assign.value, contract, q);
        },
        .const_decl => |cd| return exprMutatesStateRec(cd.value, contract, q),
        .let_decl => |ld| {
            if (ld.value) |v| return exprMutatesStateRec(v, contract, q);
            return false;
        },
        .expr_stmt => |expr| return exprMutatesStateRec(expr.expr, contract, q),
        // The canonical AST has no assert node — the reference tiers see an
        // expression-statement calling `assert` and walk its argument. The
        // sol / rust / ruby surface parsers here lower it to `.assert_stmt`.
        .assert_stmt => |as_s| return exprMutatesStateRec(as_s.condition, contract, q),
        .if_stmt => |if_s| {
            if (exprMutatesStateRec(if_s.condition, contract, q)) return true;
            if (bodyMutatesStateRec(if_s.then_body, contract, q)) return true;
            if (if_s.else_body) |eb| {
                if (bodyMutatesStateRec(eb, contract, q)) return true;
            }
            return false;
        },
        // `ForStmt` carries an integer init/bound, not expressions, so the
        // loop header holds nothing to walk.
        .for_stmt => |for_s| return bodyMutatesStateRec(for_s.body, contract, q),
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |expr| {
                return exprMutatesStateRec(expr, contract, q);
            }
            return false;
        },
    }
}

fn exprMutatesStateRec(expr: Expression, contract: ContractNode, q: *CalleeQueue) bool {
    switch (expr) {
        // A write of a mutable property; otherwise (F-0177) descend into the
        // operand, which can hold a call (`this.arr[this.h()]++`).
        .increment => |inc| {
            switch (inc.operand) {
                .property_access => |pa| {
                    for (contract.properties) |p| {
                        if (!p.readonly and std.mem.eql(u8, p.name, pa.property)) return true;
                    }
                },
                else => {},
            }
            if (exprMutatesStateRec(inc.operand, contract, q)) return true;
        },
        .decrement => |dec| {
            switch (dec.operand) {
                .property_access => |pa| {
                    for (contract.properties) |p| {
                        if (!p.readonly and std.mem.eql(u8, p.name, pa.property)) return true;
                    }
                },
                else => {},
            }
            if (exprMutatesStateRec(dec.operand, contract, q)) return true;
        },
        .call => |call| {
            // Bareword call: callee is the function name. Recurse into
            // a private helper if the name matches one.
            if (lookupPrivateMethod(contract, call.callee)) |target| {
                q.enqueue(target);
            }
            for (call.args) |arg| {
                if (exprMutatesStateRec(arg, contract, q)) return true;
            }
        },
        .method_call => |mc| {
            // this.X / self.X — recurse into the helper.
            if (lookupPrivateMethod(contract, mc.method)) |target| {
                q.enqueue(target);
            }
            for (mc.args) |arg| {
                if (exprMutatesStateRec(arg, contract, q)) return true;
            }
        },
        .binary_op => |bin| {
            if (exprMutatesStateRec(bin.left, contract, q)) return true;
            if (exprMutatesStateRec(bin.right, contract, q)) return true;
        },
        .unary_op => |un| {
            if (exprMutatesStateRec(un.operand, contract, q)) return true;
        },
        .ternary => |tern| {
            if (exprMutatesStateRec(tern.condition, contract, q)) return true;
            if (exprMutatesStateRec(tern.then_expr, contract, q)) return true;
            if (exprMutatesStateRec(tern.else_expr, contract, q)) return true;
        },
        .index_access => |idx| {
            if (exprMutatesStateRec(idx.object, contract, q)) return true;
            if (exprMutatesStateRec(idx.index, contract, q)) return true;
        },
        .array_literal => |elems| {
            for (elems) |el| {
                if (exprMutatesStateRec(el, contract, q)) return true;
            }
        },
        else => {},
    }
    return false;
}

// ============================================================================
// addOutput / addDataOutput detection (recursive across private calls)
// ============================================================================
//
// Like methodMutatesState, recurses into private-method bodies so a public
// method that delegates an addOutput / addDataOutput intrinsic to a
// private helper is correctly classified.

pub fn methodHasAddOutput(method: MethodNode, contract: ContractNode) bool {
    return anyReachableBody(contract, method.body, method.params, IntrinsicCallScan{ .contract = contract, .names = &STATE_OUTPUT_METHODS });
}

/// Return true when a method body contains at least one this.addDataOutput call.
pub fn methodHasAddDataOutput(method: MethodNode, contract: ContractNode) bool {
    return anyReachableBody(contract, method.body, method.params, IntrinsicCallScan{ .contract = contract, .names = &DATA_OUTPUT_METHODS });
}

const STATE_OUTPUT_METHODS = [_][]const u8{ "addOutput", "addRawOutput" };
const DATA_OUTPUT_METHODS = [_][]const u8{"addDataOutput"};

fn bodyHasIntrinsicCallRec(
    stmts: []const Statement,
    params: []const ParamNode,
    contract: ContractNode,
    names: []const []const u8,
    q: *CalleeQueue,
) bool {
    for (stmts) |stmt| {
        if (stmtHasIntrinsicCallRec(stmt, params, contract, names, q)) return true;
    }
    return false;
}

fn stmtHasIntrinsicCallRec(
    stmt: Statement,
    params: []const ParamNode,
    contract: ContractNode,
    names: []const []const u8,
    q: *CalleeQueue,
) bool {
    switch (stmt) {
        .expr_stmt => |expr| return exprHasIntrinsicCallRec(expr.expr, params, contract, names, q),
        .const_decl => |cd| return exprHasIntrinsicCallRec(cd.value, params, contract, names, q),
        .let_decl => |ld| {
            if (ld.value) |v| return exprHasIntrinsicCallRec(v, params, contract, names, q);
            return false;
        },
        .assign => |assign| {
            // F-0177: an element target's index can hold a call too.
            if (assign.index_target) |it| {
                if (exprHasIntrinsicCallRec(it.object, params, contract, names, q)) return true;
                if (exprHasIntrinsicCallRec(it.index, params, contract, names, q)) return true;
            }
            return exprHasIntrinsicCallRec(assign.value, params, contract, names, q);
        },
        // The canonical AST has no assert node — the reference tiers see an
        // expression-statement calling `assert` and walk its argument. The
        // sol / rust / ruby surface parsers here lower it to `.assert_stmt`.
        .assert_stmt => |as_s| return exprHasIntrinsicCallRec(as_s.condition, params, contract, names, q),
        .if_stmt => |if_s| {
            if (exprHasIntrinsicCallRec(if_s.condition, params, contract, names, q)) return true;
            if (bodyHasIntrinsicCallRec(if_s.then_body, params, contract, names, q)) return true;
            if (if_s.else_body) |eb| {
                if (bodyHasIntrinsicCallRec(eb, params, contract, names, q)) return true;
            }
            return false;
        },
        // `ForStmt` carries an integer init/bound, not expressions, so the
        // loop header holds nothing to walk.
        .for_stmt => |for_s| return bodyHasIntrinsicCallRec(for_s.body, params, contract, names, q),
        // Ruby's parse_ruby promotes a private method's trailing
        // expression-statement to a return-statement for implicit-return
        // semantics. Walk the return value the same way.
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |expr| {
                return exprHasIntrinsicCallRec(expr, params, contract, names, q);
            }
            return false;
        },
    }
}

fn exprHasIntrinsicCallRec(
    expr: Expression,
    params: []const ParamNode,
    contract: ContractNode,
    names: []const []const u8,
    q: *CalleeQueue,
) bool {
    switch (expr) {
        .method_call => |mc| {
            if (std.mem.eql(u8, mc.object, "this") or paramIsStatefulContext(params, mc.object)) {
                // Direct intrinsic match.
                for (names) |n| {
                    if (std.mem.eql(u8, mc.method, n)) return true;
                }
                // Recurse into private helper if this is a method call
                // on `this` / stateful-context.
                if (lookupPrivateMethod(contract, mc.method)) |target| {
                    q.enqueue(target);
                }
            }
            for (mc.args) |arg| {
                if (exprHasIntrinsicCallRec(arg, params, contract, names, q)) return true;
            }
        },
        .call => |call| {
            // Bareword identifier call on a private helper.
            if (lookupPrivateMethod(contract, call.callee)) |target| {
                q.enqueue(target);
            }
            for (call.args) |arg| {
                if (exprHasIntrinsicCallRec(arg, params, contract, names, q)) return true;
            }
        },
        .binary_op => |bin| {
            if (exprHasIntrinsicCallRec(bin.left, params, contract, names, q)) return true;
            if (exprHasIntrinsicCallRec(bin.right, params, contract, names, q)) return true;
        },
        .unary_op => |un| {
            if (exprHasIntrinsicCallRec(un.operand, params, contract, names, q)) return true;
        },
        // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
        .increment => |inc| {
            if (exprHasIntrinsicCallRec(inc.operand, params, contract, names, q)) return true;
        },
        .decrement => |dec| {
            if (exprHasIntrinsicCallRec(dec.operand, params, contract, names, q)) return true;
        },
        .ternary => |tern| {
            if (exprHasIntrinsicCallRec(tern.condition, params, contract, names, q)) return true;
            if (exprHasIntrinsicCallRec(tern.then_expr, params, contract, names, q)) return true;
            if (exprHasIntrinsicCallRec(tern.else_expr, params, contract, names, q)) return true;
        },
        .index_access => |idx| {
            if (exprHasIntrinsicCallRec(idx.object, params, contract, names, q)) return true;
            if (exprHasIntrinsicCallRec(idx.index, params, contract, names, q)) return true;
        },
        .array_literal => |elems| {
            for (elems) |el| {
                if (exprHasIntrinsicCallRec(el, params, contract, names, q)) return true;
            }
        },
        else => {},
    }
    return false;
}

// ============================================================================
// requireOutputP2PKH detection (recursive across private calls)
// ============================================================================
//
// F-075: consumed by typecheck.zig's requireOutputP2PKH output-layout guards
// (together with the three `pub` predicates above) so the guards see the same
// transitive effects the continuation is injected from.

/// True if `method` (or a private helper it reaches) calls
/// `requireOutputP2PKH(...)`; with `zero_only`, only a call whose output index
/// is the literal 0 counts.
pub fn methodCallsRequireOutputP2PKH(method: MethodNode, contract: ContractNode, zero_only: bool) bool {
    return anyReachableBody(contract, method.body, method.params, RequireOutputP2PKHScan{ .contract = contract, .zero_only = zero_only });
}

fn bodyCallsRequireOutputP2PKHRec(stmts: []const Statement, contract: ContractNode, zero_only: bool, q: *CalleeQueue) bool {
    for (stmts) |stmt| {
        if (stmtCallsRequireOutputP2PKHRec(stmt, contract, zero_only, q)) return true;
    }
    return false;
}

fn stmtCallsRequireOutputP2PKHRec(stmt: Statement, contract: ContractNode, zero_only: bool, q: *CalleeQueue) bool {
    switch (stmt) {
        .expr_stmt => |expr| return exprCallsRequireOutputP2PKHRec(expr.expr, contract, zero_only, q),
        .const_decl => |cd| return exprCallsRequireOutputP2PKHRec(cd.value, contract, zero_only, q),
        .let_decl => |ld| {
            if (ld.value) |v| return exprCallsRequireOutputP2PKHRec(v, contract, zero_only, q);
            return false;
        },
        .assign => |assign| {
            // F-0177: an element target's index can hold a call too.
            if (assign.index_target) |it| {
                if (exprCallsRequireOutputP2PKHRec(it.object, contract, zero_only, q)) return true;
                if (exprCallsRequireOutputP2PKHRec(it.index, contract, zero_only, q)) return true;
            }
            return exprCallsRequireOutputP2PKHRec(assign.value, contract, zero_only, q);
        },
        .assert_stmt => |as_s| return exprCallsRequireOutputP2PKHRec(as_s.condition, contract, zero_only, q),
        .if_stmt => |if_s| {
            if (exprCallsRequireOutputP2PKHRec(if_s.condition, contract, zero_only, q)) return true;
            if (bodyCallsRequireOutputP2PKHRec(if_s.then_body, contract, zero_only, q)) return true;
            if (if_s.else_body) |eb| {
                if (bodyCallsRequireOutputP2PKHRec(eb, contract, zero_only, q)) return true;
            }
            return false;
        },
        .for_stmt => |for_s| return bodyCallsRequireOutputP2PKHRec(for_s.body, contract, zero_only, q),
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |expr| return exprCallsRequireOutputP2PKHRec(expr, contract, zero_only, q);
            return false;
        },
    }
}

fn exprCallsRequireOutputP2PKHRec(expr: Expression, contract: ContractNode, zero_only: bool, q: *CalleeQueue) bool {
    switch (expr) {
        .call => |call| {
            if (std.mem.eql(u8, call.callee, "requireOutputP2PKH")) {
                if (!zero_only) return true;
                if (call.args.len > 0) {
                    switch (call.args[0]) {
                        .literal_int => |v| if (v == 0) return true,
                        else => {},
                    }
                }
            }
            if (lookupPrivateMethod(contract, call.callee)) |target| {
                q.enqueue(target);
            }
            for (call.args) |arg| {
                if (exprCallsRequireOutputP2PKHRec(arg, contract, zero_only, q)) return true;
            }
        },
        .method_call => |mc| {
            if (std.mem.eql(u8, mc.object, "this")) {
                if (lookupPrivateMethod(contract, mc.method)) |target| {
                    q.enqueue(target);
                }
            }
            for (mc.args) |arg| {
                if (exprCallsRequireOutputP2PKHRec(arg, contract, zero_only, q)) return true;
            }
        },
        .binary_op => |bin| {
            if (exprCallsRequireOutputP2PKHRec(bin.left, contract, zero_only, q)) return true;
            if (exprCallsRequireOutputP2PKHRec(bin.right, contract, zero_only, q)) return true;
        },
        .unary_op => |un| {
            if (exprCallsRequireOutputP2PKHRec(un.operand, contract, zero_only, q)) return true;
        },
        // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
        .increment => |inc| {
            if (exprCallsRequireOutputP2PKHRec(inc.operand, contract, zero_only, q)) return true;
        },
        .decrement => |dec| {
            if (exprCallsRequireOutputP2PKHRec(dec.operand, contract, zero_only, q)) return true;
        },
        .ternary => |tern| {
            if (exprCallsRequireOutputP2PKHRec(tern.condition, contract, zero_only, q)) return true;
            if (exprCallsRequireOutputP2PKHRec(tern.then_expr, contract, zero_only, q)) return true;
            if (exprCallsRequireOutputP2PKHRec(tern.else_expr, contract, zero_only, q)) return true;
        },
        .index_access => |idx| {
            if (exprCallsRequireOutputP2PKHRec(idx.object, contract, zero_only, q)) return true;
            if (exprCallsRequireOutputP2PKHRec(idx.index, contract, zero_only, q)) return true;
        },
        .array_literal => |elems| {
            for (elems) |el| {
                if (exprCallsRequireOutputP2PKHRec(el, contract, zero_only, q)) return true;
            }
        },
        else => {},
    }
    return false;
}

// ============================================================================
// extractPrevOutputScript detection (recursive across private calls)
// ============================================================================
//
// N-315: consumed by shouldInlinePrivate so the auto-injected
// `_prevOutScript_<i>` witness lands on the public method.

/// True if `method` (or a private helper it reaches) calls
/// `extractPrevOutputScript(...)`.
pub fn methodCallsExtractPrevOutputScript(method: MethodNode, contract: ContractNode) bool {
    return anyReachableBody(contract, method.body, method.params, ExtractPrevOutputScriptScan{ .contract = contract });
}

fn bodyCallsExtractPrevOutputScriptRec(stmts: []const Statement, contract: ContractNode, q: *CalleeQueue) bool {
    for (stmts) |stmt| {
        if (stmtCallsExtractPrevOutputScriptRec(stmt, contract, q)) return true;
    }
    return false;
}

fn stmtCallsExtractPrevOutputScriptRec(stmt: Statement, contract: ContractNode, q: *CalleeQueue) bool {
    switch (stmt) {
        .expr_stmt => |expr| return exprCallsExtractPrevOutputScriptRec(expr.expr, contract, q),
        .const_decl => |cd| return exprCallsExtractPrevOutputScriptRec(cd.value, contract, q),
        .let_decl => |ld| {
            if (ld.value) |v| return exprCallsExtractPrevOutputScriptRec(v, contract, q);
            return false;
        },
        .assign => |assign| {
            // F-0177: an element target's index can hold a call too.
            if (assign.index_target) |it| {
                if (exprCallsExtractPrevOutputScriptRec(it.object, contract, q)) return true;
                if (exprCallsExtractPrevOutputScriptRec(it.index, contract, q)) return true;
            }
            return exprCallsExtractPrevOutputScriptRec(assign.value, contract, q);
        },
        .assert_stmt => |as_s| return exprCallsExtractPrevOutputScriptRec(as_s.condition, contract, q),
        .if_stmt => |if_s| {
            if (exprCallsExtractPrevOutputScriptRec(if_s.condition, contract, q)) return true;
            if (bodyCallsExtractPrevOutputScriptRec(if_s.then_body, contract, q)) return true;
            if (if_s.else_body) |eb| {
                if (bodyCallsExtractPrevOutputScriptRec(eb, contract, q)) return true;
            }
            return false;
        },
        .for_stmt => |for_s| return bodyCallsExtractPrevOutputScriptRec(for_s.body, contract, q),
        .return_stmt => |maybe_expr_r| {
            const maybe_expr = maybe_expr_r.value;
            if (maybe_expr) |expr| return exprCallsExtractPrevOutputScriptRec(expr, contract, q);
            return false;
        },
    }
}

fn exprCallsExtractPrevOutputScriptRec(expr: Expression, contract: ContractNode, q: *CalleeQueue) bool {
    switch (expr) {
        .call => |call| {
            if (std.mem.eql(u8, call.callee, "extractPrevOutputScript")) return true;
            if (lookupPrivateMethod(contract, call.callee)) |target| {
                q.enqueue(target);
            }
            for (call.args) |arg| {
                if (exprCallsExtractPrevOutputScriptRec(arg, contract, q)) return true;
            }
        },
        .method_call => |mc| {
            if (std.mem.eql(u8, mc.object, "this")) {
                if (lookupPrivateMethod(contract, mc.method)) |target| {
                    q.enqueue(target);
                }
            }
            for (mc.args) |arg| {
                if (exprCallsExtractPrevOutputScriptRec(arg, contract, q)) return true;
            }
        },
        .binary_op => |bin| {
            if (exprCallsExtractPrevOutputScriptRec(bin.left, contract, q)) return true;
            if (exprCallsExtractPrevOutputScriptRec(bin.right, contract, q)) return true;
        },
        .unary_op => |un| {
            if (exprCallsExtractPrevOutputScriptRec(un.operand, contract, q)) return true;
        },
        // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
        .increment => |inc| {
            if (exprCallsExtractPrevOutputScriptRec(inc.operand, contract, q)) return true;
        },
        .decrement => |dec| {
            if (exprCallsExtractPrevOutputScriptRec(dec.operand, contract, q)) return true;
        },
        .ternary => |tern| {
            if (exprCallsExtractPrevOutputScriptRec(tern.condition, contract, q)) return true;
            if (exprCallsExtractPrevOutputScriptRec(tern.then_expr, contract, q)) return true;
            if (exprCallsExtractPrevOutputScriptRec(tern.else_expr, contract, q)) return true;
        },
        .index_access => |idx| {
            if (exprCallsExtractPrevOutputScriptRec(idx.object, contract, q)) return true;
            if (exprCallsExtractPrevOutputScriptRec(idx.index, contract, q)) return true;
        },
        .array_literal => |elems| {
            for (elems) |el| {
                if (exprCallsExtractPrevOutputScriptRec(el, contract, q)) return true;
            }
        },
        else => {},
    }
    return false;
}

fn paramIsStatefulContext(params: []const ParamNode, name: []const u8) bool {
    for (params) |param| {
        if (std.mem.eql(u8, param.name, name) and std.mem.eql(u8, param.type_name, "StatefulContext")) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Helpers
// ============================================================================

fn branchEndsWithReturn(stmts: []const Statement) bool {
    if (stmts.len == 0) return false;
    const last = stmts[stmts.len - 1];
    switch (last) {
        .return_stmt => return true,
        .if_stmt => |if_s| {
            if (if_s.else_body) |eb| {
                return branchEndsWithReturn(if_s.then_body) and branchEndsWithReturn(eb);
            }
            return false;
        },
        else => return false,
    }
}

// ============================================================================
// liftBranchUpdateProps — flatten if-else chains that write properties
// ============================================================================
//
// Mirrors the TypeScript reference compiler's liftBranchUpdateProps
// (packages/runar-compiler/src/passes/04-anf-lower.ts) and Go/Rust/Ruby ports.
//
// Transforms if-else chains where each branch ends with update_prop into
// flat conditional assignments. This is critical for stateful contracts
// because Bitcoin Script requires ALL state fields to be explicitly on the
// stack after method execution — nested update_props leave phantom stack
// entries in stack lowering.
//
// Before:
//   if (pos === 0) { this.c0 = turn; }
//   else if (pos === 1) { this.c1 = turn; }
//   else { assert(false); }
//
// After:
//   this.c0 = (pos === 0)           ? turn : this.c0;
//   this.c1 = (!cond0 && pos === 1) ? turn : this.c1;

const UpdateBranch = struct {
    cond_setup_bindings: []const ANFBinding,
    cond_ref: ?[]const u8, // null for final else
    prop_name: []const u8,
    value_bindings: []const ANFBinding,
    value_ref: []const u8,
    /// N-350: location of the branch's original update_prop statement.
    update_loc: ?types.SourceLocation = null,
};

/// Find the max temp index (e.g. "t47" → 47) in a binding tree.
fn maxTempIndex(bindings: []const ANFBinding) i64 {
    var max: i64 = -1;
    for (bindings) |b| {
        if (b.name.len > 1 and b.name[0] == 't') {
            var n: i64 = 0;
            var valid = true;
            for (b.name[1..]) |ch| {
                if (ch >= '0' and ch <= '9') {
                    n = n * 10 + (ch - '0');
                } else {
                    valid = false;
                    break;
                }
            }
            if (valid and n > max) max = n;
        }
        switch (b.value) {
            .@"if" => |ifv| {
                const t = maxTempIndex(ifv.then);
                if (t > max) max = t;
                const e = maxTempIndex(ifv.@"else");
                if (e > max) max = e;
            },
            .loop => |lp| {
                const t = maxTempIndex(lp.body);
                if (t > max) max = t;
            },
            else => {},
        }
    }
    return max;
}

/// Check if a binding value is side-effect-free (safe to hoist).
/// F-003: every ANFValue variant is enumerated explicitly (no `else`) so
/// adding a new variant fails at Zig compile time here instead of silently
/// defaulting to "not pure" — which would conservatively block hoisting but
/// hide the missed dispatch update.
fn isSideEffectFree(v: ANFValue) bool {
    return switch (v) {
        .load_prop, .load_param, .load_const, .bin_op, .unary_op => true,
        .call,
        .method_call,
        .@"if",
        .loop,
        .assert,
        .update_prop,
        .get_state_script,
        .check_preimage,
        .deserialize_state,
        .add_output,
        .add_raw_output,
        .add_data_output,
        .array_literal,
        .raw_script,
        => false,
    };
}

/// Whether `name` is a compiler temp, `t<digits>` — the family reserved-names
/// refuses as a source identifier.
fn isTempName(name: []const u8) bool {
    if (name.len < 2 or name[0] != 't') return false;
    for (name[1..]) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return true;
}

/// Whether an arm prefix (or an else-if's condition setup) can be hoisted out
/// of its arm by `liftBranchUpdateProps`: every binding is a pure computation
/// AND is bound to a compiler temp.
///
/// The temp-name half is F-0027. The lift copies these bindings under FRESH
/// temp names, so a binding named after a local or a parameter slot — a
/// reassignment such as `k = p + 5n` inside the arm — stopped rebinding that
/// name, and the excluded `if` declared no results either: code after the
/// chain read the pre-branch value on every path (a guard bypass, or an
/// unspendable method). Such a chain is not lifted; its `if` declares results
/// like any other.
fn allBindingsSideEffectFree(bindings: []const ANFBinding) bool {
    for (bindings) |b| {
        if (!isTempName(b.name)) return false;
        if (!isSideEffectFree(b.value)) return false;
    }
    return true;
}

/// Binary operators that cannot fail when both operands are minimally encoded
/// numbers (or, for `===` / `!==` with `result_type: "bytes"`, any byte
/// strings: OP_EQUAL never fails), and whose result is again minimal: OP_ADD /
/// OP_SUB / OP_MUL (the number size limit is out of reach of any practical
/// spend), the comparisons, OP_BOOLAND / OP_BOOLOR. `+` on bytes is OP_CAT and
/// is not admitted.
const lift_safe_bin_ops = [_][]const u8{ "+", "-", "*", "===", "!==", "<", ">", "<=", ">=", "&&", "||" };

/// OP_NOT and OP_NEGATE: cannot fail on a minimal number, and return one.
const lift_safe_unary_ops = [_][]const u8{ "!", "-" };

fn liftOpIn(op: []const u8, comptime set: []const []const u8) bool {
    for (set) |o| {
        if (std.mem.eql(u8, op, o)) return true;
    }
    return false;
}

/// Adds to `into` the names a method prefix may have rebound: every binding
/// that is not a compiler temp (locals, reassigned parameters, merge temps)
/// and every property an `update_prop` writes, at any depth. A `load_param` or
/// `load_prop` of such a name reads whatever was stored there, which need not
/// be a minimal number (`d = ~d`, `this.b = ~d`). A `method_call` (a private
/// helper that stays a call) can write any mutable property, so it counts as
/// writing every non-readonly entry of `props`.
/// A name no identifier can take: in `written`, it marks EVERY parameter as
/// rebound, so `condSetupCannotAbort` trusts no `load_param`.
const lift_all_params = "*params";

/// Seeds `into` with the names a method's prefix starts from. A public
/// method's parameters are the spender's own pushes and its properties come
/// from the deserialized state, so nothing is seeded. A method that is not
/// public (a private helper that stays a `method_call`, or the constructor)
/// receives its parameters and the mutable property values from its caller,
/// which may pass a non-minimal number (`this.pick(sel, ~d)`, or
/// `this.b = ~d` before the call): every parameter and every mutable property
/// counts as rebound. Readonly properties and literals stay trusted.
fn liftSeedWritten(allocator: Allocator, untrusted: bool, props: []const types.PropertyNode, into: *NameSet) LowerError!void {
    if (!untrusted) return;
    try into.put(allocator, lift_all_params, {});
    for (props) |p| {
        if (!p.readonly) try into.put(allocator, p.name, {});
    }
}

fn liftWrittenNames(allocator: Allocator, bindings: []const ANFBinding, props: []const types.PropertyNode, into: *NameSet) LowerError!void {
    for (bindings) |b| {
        if (!isTempName(b.name)) try into.put(allocator, b.name, {});
        switch (b.value) {
            .update_prop => |u| try into.put(allocator, u.name, {}),
            .method_call => {
                for (props) |p| {
                    if (!p.readonly) try into.put(allocator, p.name, {});
                }
            },
            .@"if" => |v| {
                try liftWrittenNames(allocator, v.then, props, into);
                try liftWrittenNames(allocator, v.@"else", props, into);
            },
            .loop => |l| try liftWrittenNames(allocator, l.body, props, into),
            else => {},
        }
    }
}

fn liftBoundEarlier(earlier: []const ANFBinding, name: []const u8) bool {
    for (earlier) |e| {
        if (std.mem.eql(u8, e.name, name)) return true;
    }
    return false;
}

/// Whether an else-if's condition setup provably cannot abort the script
/// (F-0169). The lift hoists that setup in front of the whole chain, so it
/// runs on paths where an earlier condition held and the source never
/// evaluates it: `if (d == 0) {...} else if (100 / d > 5) {...}` divided by
/// zero for d = 0, and `const x = ~d; ... else if (x > 5)` fed a non-minimal
/// number to OP_GREATERTHAN. Fail-closed: every binding must be a literal, a
/// read of a parameter or property that `written` shows was not rebound before
/// the chain, or a lift-safe operator over operands bound earlier in this same
/// setup. Anything else (`/`, `%`, shifts, bitwise ops, `~`, a `@ref` alias, a
/// local, an outer temp, a call) keeps the chain un-lifted: it lowers as a
/// nested `if` with declared results, which keeps the condition inside its arm.
fn condSetupCannotAbort(bindings: []const ANFBinding, written: *const NameSet) bool {
    for (bindings, 0..) |b, i| {
        const earlier = bindings[0..i];
        const ok = switch (b.value) {
            .load_const => |c| switch (c.value) {
                .string => |str| !std.mem.startsWith(u8, str, "@ref:"),
                else => true,
            },
            .load_param => |lp| !written.contains(lp.name) and !written.contains(lift_all_params),
            .load_prop => |lp| !written.contains(lp.name),
            .bin_op => |bop| liftOpIn(bop.op, &lift_safe_bin_ops) and
                !(std.mem.eql(u8, bop.op, "+") and bop.result_type != null and std.mem.eql(u8, bop.result_type.?, "bytes")) and
                liftBoundEarlier(earlier, bop.left) and liftBoundEarlier(earlier, bop.right),
            .unary_op => |uop| liftOpIn(uop.op, &lift_safe_unary_ops) and liftBoundEarlier(earlier, uop.operand),
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// Extract the update_prop target from a branch's last binding.
/// Returns null if the branch doesn't end with a simple update_prop.
const BranchUpdate = struct {
    prop_name: []const u8,
    value_bindings: []const ANFBinding,
    value_ref: []const u8,
    update_loc: ?types.SourceLocation = null,
};

fn extractBranchUpdate(bindings: []const ANFBinding) ?BranchUpdate {
    if (bindings.len == 0) return null;
    const last = bindings[bindings.len - 1];
    switch (last.value) {
        .update_prop => |up| {
            const value_bindings = bindings[0 .. bindings.len - 1];
            if (!allBindingsSideEffectFree(value_bindings)) return null;
            return .{
                .prop_name = up.name,
                .value_bindings = value_bindings,
                .value_ref = up.value,
                .update_loc = last.source_loc,
            };
        },
        else => return null,
    }
}

/// Check if an else branch is just `assert(false)` — unreachable dead code.
fn isAssertFalseElse(bindings: []const ANFBinding) bool {
    if (bindings.len == 0) return false;
    const last = bindings[bindings.len - 1];
    const assert_ref = switch (last.value) {
        .assert => |a| a.value,
        else => return false,
    };
    for (bindings) |b| {
        if (std.mem.eql(u8, b.name, assert_ref)) {
            switch (b.value) {
                .load_const => |lc| switch (lc.value) {
                    .boolean => |bv| return !bv,
                    else => return false,
                },
                else => return false,
            }
        }
    }
    return false;
}

/// An arm with its declared-results block removed.
///
/// `appendBranchResults` adds exactly `2 * results.len` trailing bindings to
/// each arm of an `if` that declares results. They are a materialisation
/// mechanism, not program logic, and they hide the arm's real shape from this
/// pass. A dispatch chain's deepest `if` is nested by definition, so it declares
/// results; without this the enclosing chain stops being recognised and
/// TicTacToe's position dispatch loses the C20 lift (an unspendable script).
fn stripDeclaredResults(bindings: []const ANFBinding, results: []const []const u8) []const ANFBinding {
    if (results.len == 0) return bindings;
    const drop = 2 * results.len;
    if (bindings.len <= drop) return bindings[0..0];
    return bindings[0 .. bindings.len - drop];
}

/// Recursively collect update branches from a nested if-else chain.
/// Returns null if the chain cannot be flattened.
fn collectUpdateBranches(
    allocator: Allocator,
    if_cond: []const u8,
    then_bindings: []const ANFBinding,
    else_bindings: []const ANFBinding,
    written: *const NameSet,
) LowerError!?[]UpdateBranch {
    const then_update = extractBranchUpdate(then_bindings) orelse return null;

    var branches: std.ArrayListUnmanaged(UpdateBranch) = .empty;
    try branches.append(allocator, .{
        .cond_setup_bindings = &.{},
        .cond_ref = if_cond,
        .prop_name = then_update.prop_name,
        .value_bindings = then_update.value_bindings,
        .value_ref = then_update.value_ref,
        .update_loc = then_update.update_loc,
    });

    if (else_bindings.len == 0) {
        branches.deinit(allocator);
        return null;
    }

    // Check if else is another if (else-if chain)
    const last_else = else_bindings[else_bindings.len - 1];
    switch (last_else.value) {
        .@"if" => |inner_if| {
            const cond_setup = else_bindings[0 .. else_bindings.len - 1];
            if (!allBindingsSideEffectFree(cond_setup) or !condSetupCannotAbort(cond_setup, written)) {
                branches.deinit(allocator);
                return null;
            }

            const inner_maybe = try collectUpdateBranches(
                allocator,
                inner_if.cond,
                stripDeclaredResults(inner_if.then, inner_if.results),
                stripDeclaredResults(inner_if.@"else", inner_if.results),
                written,
            );
            const inner = inner_maybe orelse {
                branches.deinit(allocator);
                return null;
            };

            // Prepend condition setup to first inner branch
            const merged = try allocator.alloc(ANFBinding, cond_setup.len + inner[0].cond_setup_bindings.len);
            @memcpy(merged[0..cond_setup.len], cond_setup);
            @memcpy(merged[cond_setup.len..], inner[0].cond_setup_bindings);
            inner[0].cond_setup_bindings = merged;

            try branches.appendSlice(allocator, inner);
            return try branches.toOwnedSlice(allocator);
        },
        else => {},
    }

    // Otherwise, else branch should end with update_prop (final else)
    if (extractBranchUpdate(else_bindings)) |eu| {
        try branches.append(allocator, .{
            .cond_setup_bindings = &.{},
            .cond_ref = null,
            .prop_name = eu.prop_name,
            .value_bindings = eu.value_bindings,
            .value_ref = eu.value_ref,
            .update_loc = eu.update_loc,
        });
        return try branches.toOwnedSlice(allocator);
    }

    // Handle unreachable else: assert(false)
    if (isAssertFalseElse(else_bindings)) {
        return try branches.toOwnedSlice(allocator);
    }

    branches.deinit(allocator);
    return null;
}

/// Remap temp references in an ANF value according to a name mapping.
fn remapValueRefs(
    allocator: Allocator,
    value: ANFValue,
    name_map: *const std.StringHashMapUnmanaged([]const u8),
) LowerError!ANFValue {
    const r = struct {
        fn f(nm: *const std.StringHashMapUnmanaged([]const u8), s: []const u8) []const u8 {
            if (nm.get(s)) |mapped| return mapped;
            return s;
        }
    }.f;

    switch (value) {
        .load_param, .load_prop, .get_state_script => return value,
        .load_const => |lc| {
            switch (lc.value) {
                .string => |s| {
                    if (s.len > 5 and std.mem.startsWith(u8, s, "@ref:")) {
                        const target = s[5..];
                        if (name_map.get(target)) |mapped| {
                            const new_s = try std.fmt.allocPrint(allocator, "@ref:{s}", .{mapped});
                            return .{ .load_const = .{ .value = .{ .string = new_s } } };
                        }
                    }
                },
                else => {},
            }
            return value;
        },
        .bin_op => |bop| {
            return .{ .bin_op = .{
                .op = bop.op,
                .left = r(name_map, bop.left),
                .right = r(name_map, bop.right),
                .result_type = bop.result_type,
            } };
        },
        .unary_op => |uop| {
            return .{ .unary_op = .{
                .op = uop.op,
                .operand = r(name_map, uop.operand),
                .result_type = uop.result_type,
            } };
        },
        .call => |c| {
            const new_args = try allocator.alloc([]const u8, c.args.len);
            for (c.args, 0..) |a, i| new_args[i] = r(name_map, a);
            return .{ .call = .{ .func = c.func, .args = new_args } };
        },
        .method_call => |mc| {
            const new_args = try allocator.alloc([]const u8, mc.args.len);
            for (mc.args, 0..) |a, i| new_args[i] = r(name_map, a);
            return .{ .method_call = .{
                .object = r(name_map, mc.object),
                .method = mc.method,
                .args = new_args,
            } };
        },
        .assert => |a| {
            // R-296: is_auto_injected_state_check must ride along. Omitting it
            // let the struct default (false) silently replace a true marker,
            // which tells an SDK interpreter the compiler's own continuation
            // check is a developer covenant assert.
            return .{ .assert = .{
                .value = r(name_map, a.value),
                .is_auto_injected_state_check = a.is_auto_injected_state_check,
            } };
        },
        .update_prop => |up| {
            return .{ .update_prop = .{ .name = up.name, .value = r(name_map, up.value) } };
        },
        .check_preimage => |cp| {
            // R-296: sighash_flag must ride along. Omitting it let the struct
            // default (0 = ALL|FORKID) silently replace a declared @sighash
            // mode, so the on-chain OP_PUSH_TX binding would commit to a
            // different sighash type than the author wrote.
            return .{ .check_preimage = .{
                .preimage = r(name_map, cp.preimage),
                .sighash_flag = cp.sighash_flag,
                .binding_variant_all = cp.binding_variant_all,
            } };
        },
        .deserialize_state => |ds| {
            return .{ .deserialize_state = .{ .preimage = r(name_map, ds.preimage) } };
        },
        .add_output => |ao| {
            const new_sv = try allocator.alloc([]const u8, ao.state_values.len);
            for (ao.state_values, 0..) |s, i| new_sv[i] = r(name_map, s);
            const new_sr = try allocator.alloc([]const u8, ao.state_refs.len);
            for (ao.state_refs, 0..) |s, i| new_sr[i] = r(name_map, s);
            return .{ .add_output = .{
                .satoshis = r(name_map, ao.satoshis),
                .state_values = new_sv,
                .preimage = if (ao.preimage.len > 0) r(name_map, ao.preimage) else ao.preimage,
                .state_refs = new_sr,
            } };
        },
        .add_raw_output => |aro| {
            return .{ .add_raw_output = .{
                .satoshis = r(name_map, aro.satoshis),
                .script_bytes = if (aro.script_bytes.len > 0) r(name_map, aro.script_bytes) else aro.script_bytes,
            } };
        },
        .add_data_output => |ado| {
            return .{ .add_data_output = .{
                .satoshis = r(name_map, ado.satoshis),
                .script_bytes = if (ado.script_bytes.len > 0) r(name_map, ado.script_bytes) else ado.script_bytes,
            } };
        },
        .@"if" => |ifv| {
            const new_if = try allocator.create(types.ANFIf);
            new_if.* = .{
                .cond = r(name_map, ifv.cond),
                .then = ifv.then,
                .@"else" = ifv.@"else",
                // R-296: declared results must ride along; the default is an
                // empty slice, which loses the branch's result declaration.
                .results = ifv.results,
            };
            return .{ .@"if" = new_if };
        },
        // F-003: explicit per-variant arms (no `else`) so adding a new
        // ANFValue variant fails at Zig compile time here instead of silently
        // skipping the rename and corrupting downstream IR. Mirrors the
        // `UnknownANFKindError` default in TS
        // `passes/04-anf-lower.ts#remapValueRefs`.
        .loop => return value,
        .array_literal => |al| {
            const new_elems = try allocator.alloc([]const u8, al.elements.len);
            for (al.elements, 0..) |e, i| new_elems[i] = r(name_map, e);
            return .{ .array_literal = .{ .elements = new_elems } };
        },
        .raw_script => return value,
    }
}

/// Transform if-bindings whose branches all end with update_prop into
/// flat conditional assignments.
fn liftBranchUpdateProps(
    allocator: Allocator,
    bindings: []const ANFBinding,
    props: []const types.PropertyNode,
    untrusted: bool,
) LowerError![]ANFBinding {
    var next_idx: i64 = maxTempIndex(bindings) + 1;
    const FreshCtx = struct {
        allocator: Allocator,
        next_idx: *i64,
        fn fresh(self: @This()) LowerError![]const u8 {
            const name = try std.fmt.allocPrint(self.allocator, "t{d}", .{self.next_idx.*});
            self.next_idx.* += 1;
            return name;
        }
    };
    const fctx = FreshCtx{ .allocator = allocator, .next_idx = &next_idx };

    var result: std.ArrayListUnmanaged(ANFBinding) = .empty;
    // F-0169: names rebound by the bindings before the current one.
    var written: NameSet = .empty;
    defer written.deinit(allocator);
    try liftSeedWritten(allocator, untrusted, props, &written);

    for (bindings) |binding| {
        const if_val = switch (binding.value) {
            .@"if" => |v| v,
            else => {
                try liftWrittenNames(allocator, &.{binding}, props, &written);
                try result.append(allocator, binding);
                continue;
            },
        };

        // N-350: the rewrite replaces this located `if`; keep its location on
        // the shared condition temporaries, and each branch's own update
        // statement location on that branch's synthesized bindings (Java F-188).
        const if_loc = binding.source_loc;
        const branches_maybe = try collectUpdateBranches(
            allocator,
            if_val.cond,
            stripDeclaredResults(if_val.then, if_val.results),
            stripDeclaredResults(if_val.@"else", if_val.results),
            &written,
        );
        // Only now: the chain's own names are not part of its prefix.
        try liftWrittenNames(allocator, &.{binding}, props, &written);
        const branches = branches_maybe orelse {
            try result.append(allocator, binding);
            continue;
        };
        if (branches.len < 2) {
            try result.append(allocator, binding);
            continue;
        }

        // --- Transform: flatten into conditional assignments ---

        // 1. Hoist condition setup bindings with fresh names.
        var name_map: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer name_map.deinit(allocator);

        var cond_refs: std.ArrayListUnmanaged(?[]const u8) = .empty;
        defer cond_refs.deinit(allocator);

        for (branches) |branch| {
            for (branch.cond_setup_bindings) |csb| {
                const new_name = try fctx.fresh();
                try name_map.put(allocator, csb.name, new_name);
                const remapped = try remapValueRefs(allocator, csb.value, &name_map);
                try result.append(allocator, .{
                    .name = new_name,
                    .value = remapped,
                    .source_loc = csb.source_loc orelse if_loc,
                });
            }
            if (branch.cond_ref) |cr| {
                const mapped: []const u8 = if (name_map.get(cr)) |m| m else cr;
                try cond_refs.append(allocator, mapped);
            } else {
                try cond_refs.append(allocator, null);
            }
        }

        // 2. Compute effective condition for each branch.
        var effective_conds: std.ArrayListUnmanaged([]const u8) = .empty;
        defer effective_conds.deinit(allocator);

        var negated_conds: std.ArrayListUnmanaged([]const u8) = .empty;
        defer negated_conds.deinit(allocator);

        for (branches, 0..) |_, i| {
            if (i == 0) {
                try effective_conds.append(allocator, cond_refs.items[0].?);
                continue;
            }

            // Negate any prior conditions not yet negated.
            var j: usize = negated_conds.items.len;
            while (j < i) : (j += 1) {
                const cr = cond_refs.items[j] orelse continue;
                const neg_name = try fctx.fresh();
                try result.append(allocator, .{
                    .name = neg_name,
                    .value = .{ .unary_op = .{ .op = "!", .operand = cr } },
                    .source_loc = if_loc,
                });
                try negated_conds.append(allocator, neg_name);
            }

            // AND all negated conditions together.
            var and_ref: []const u8 = negated_conds.items[0];
            const limit = if (negated_conds.items.len < i) negated_conds.items.len else i;
            var k: usize = 1;
            while (k < limit) : (k += 1) {
                const and_name = try fctx.fresh();
                try result.append(allocator, .{
                    .name = and_name,
                    .value = .{ .bin_op = .{
                        .op = "&&",
                        .left = and_ref,
                        .right = negated_conds.items[k],
                        .result_type = null,
                    } },
                    .source_loc = if_loc,
                });
                and_ref = and_name;
            }

            if (cond_refs.items[i]) |cr| {
                // Middle branch: AND with own condition.
                const final_name = try fctx.fresh();
                try result.append(allocator, .{
                    .name = final_name,
                    .value = .{ .bin_op = .{
                        .op = "&&",
                        .left = and_ref,
                        .right = cr,
                        .result_type = null,
                    } },
                    .source_loc = if_loc,
                });
                try effective_conds.append(allocator, final_name);
            } else {
                // Final else: just the AND of negations.
                try effective_conds.append(allocator, and_ref);
            }
        }

        // 2b. C20 — preserve a dropped terminal `assert(false)` else.
        //
        // `collectUpdateBranches` transforms a dispatch chain whose branches each
        // end in a single `update_prop` into this flat conditional-assignment form.
        // When the chain's terminal else is `assert(false)` it returns the branches
        // WITHOUT a catch-all final branch (every branch keeps a non-null cond_ref),
        // dropping the abort. But that assert(false) is the ONLY thing rejecting a
        // selector value that matches no branch: without it, an unmatched selector
        // leaves every property at its old value — a spendable NO-OP state
        // continuation instead of a failed script (a funds-safety bug).
        //
        // A real final else (`else { prop = ... }`) instead yields a catch-all
        // branch with cond_ref == null, and needs no guard because every selector
        // value maps to some branch. So the presence of a null-condRef terminal
        // branch exactly distinguishes the two cases.
        //
        // Re-introduce the abort as `assert(cond0 || cond1 || ... || cond_{N-1})`:
        // if no branch condition held, the OR is false and the script aborts —
        // byte-identical to the original `assert(false)` semantics for the
        // unmatched position, and a no-op (`assert(true)`) whenever a branch runs.
        const has_catch_all_else = cond_refs.items[cond_refs.items.len - 1] == null;
        if (!has_catch_all_else) {
            // Every branch here has a non-null cond_ref (only a catch-all final
            // else is null, and there is none), so the OR fully covers the
            // selector space.
            var or_ref: []const u8 = cond_refs.items[0].?;
            var i: usize = 1;
            while (i < cond_refs.items.len) : (i += 1) {
                const or_name = try fctx.fresh();
                try result.append(allocator, .{
                    .name = or_name,
                    .value = .{ .bin_op = .{
                        .op = "||",
                        .left = or_ref,
                        .right = cond_refs.items[i].?,
                        .result_type = null,
                    } },
                    .source_loc = if_loc,
                });
                or_ref = or_name;
            }
            try result.append(allocator, .{
                .name = try fctx.fresh(),
                .value = .{ .assert = .{ .value = or_ref } },
                .source_loc = if_loc,
            });
        }

        // 3. For each branch, emit: load_old, conditional if-expression, update_prop.
        for (branches, 0..) |branch, i| {
            const branch_loc = branch.update_loc orelse if_loc;

            // Load old property value.
            const old_prop_ref = try fctx.fresh();
            try result.append(allocator, .{
                .name = old_prop_ref,
                .value = .{ .load_prop = .{ .name = branch.prop_name } },
                .source_loc = branch_loc,
            });

            // Remap value bindings for the then-branch.
            var branch_map: std.StringHashMapUnmanaged([]const u8) = .empty;
            defer branch_map.deinit(allocator);
            var map_it = name_map.iterator();
            while (map_it.next()) |entry| {
                try branch_map.put(allocator, entry.key_ptr.*, entry.value_ptr.*);
            }

            var then_bindings: std.ArrayListUnmanaged(ANFBinding) = .empty;
            for (branch.value_bindings) |vb| {
                const new_name = try fctx.fresh();
                try branch_map.put(allocator, vb.name, new_name);
                const remapped = try remapValueRefs(allocator, vb.value, &branch_map);
                try then_bindings.append(allocator, .{
                    .name = new_name,
                    .value = remapped,
                    .source_loc = vb.source_loc orelse branch_loc,
                });
            }

            // An arm's VALUE is its LAST binding. value_bindings is everything
            // before the original update_prop, which ends on the assigned value
            // only when that value was computed INSIDE the arm. When the arm
            // assigns something bound outside it — a local, or anything hoisted
            // before the chain — value_bindings does not contain it and is
            // usually empty, so the arm was emitted EMPTY and stack lowering
            // padded it with a zero push: `if (p == 0n) { this.c0 = someLocal }`
            // compiled to `this.c0 = 0`, silently corrupting state on the
            // MATCHED branch. (TicTacToe's `this.cN = this.turn` escapes only
            // because its load_prop lands inside the arm.)
            //
            // Materialise the value explicitly whenever the arm does not
            // already end on it. When it does — every shape that compiled
            // correctly before — this is a no-op and no bytes move.
            const mapped_value_ref = branch_map.get(branch.value_ref) orelse branch.value_ref;
            const needs_value = then_bindings.items.len == 0 or
                !std.mem.eql(u8, then_bindings.items[then_bindings.items.len - 1].name, mapped_value_ref);
            if (needs_value) {
                try then_bindings.append(allocator, .{
                    .name = try fctx.fresh(),
                    .value = .{ .load_const = .{ .value = .{
                        .string = try std.fmt.allocPrint(allocator, "@ref:{s}", .{mapped_value_ref}),
                    } } },
                    .source_loc = branch_loc,
                });
            }

            // Else branch: keep old property value.
            const keep_name = try fctx.fresh();
            var else_bindings_list: std.ArrayListUnmanaged(ANFBinding) = .empty;
            try else_bindings_list.append(allocator, .{
                .name = keep_name,
                .value = .{ .load_const = .{ .value = .{
                    .string = try std.fmt.allocPrint(allocator, "@ref:{s}", .{old_prop_ref}),
                } } },
                .source_loc = branch_loc,
            });

            // Emit conditional if-expression.
            const cond_if_ref = try fctx.fresh();
            const new_if = try allocator.create(types.ANFIf);
            new_if.* = .{
                .cond = effective_conds.items[i],
                .then = try then_bindings.toOwnedSlice(allocator),
                .@"else" = try else_bindings_list.toOwnedSlice(allocator),
            };
            try result.append(allocator, .{
                .name = cond_if_ref,
                .value = .{ .@"if" = new_if },
                .source_loc = branch_loc,
            });

            // Emit update_prop.
            const update_name = try fctx.fresh();
            try result.append(allocator, .{
                .name = update_name,
                .value = .{ .update_prop = .{
                    .name = branch.prop_name,
                    .value = cond_if_ref,
                } },
                .source_loc = branch_loc,
            });
        }
    }

    return try result.toOwnedSlice(allocator);
}

// ============================================================================
// Tests
// ============================================================================

test "fresh temp names are sequential" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });

    const t0 = try ctx.freshTemp();
    defer allocator.free(t0);
    const t1 = try ctx.freshTemp();
    defer allocator.free(t1);
    const t2 = try ctx.freshTemp();
    defer allocator.free(t2);

    try std.testing.expectEqualStrings("t0", t0);
    try std.testing.expectEqualStrings("t1", t1);
    try std.testing.expectEqualStrings("t2", t2);
    try std.testing.expectEqual(@as(u32, 3), ctx.counter);
}

test "emit produces binding with correct name" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });

    const ref = try ctx.emit(makeLoadConstInt(42));
    defer allocator.free(ref);
    defer ctx.bindings.deinit(allocator);

    try std.testing.expectEqualStrings("t0", ref);
    try std.testing.expectEqual(@as(usize, 1), ctx.bindings.items.len);
    try std.testing.expectEqualStrings("t0", ctx.bindings.items[0].name);
}

test "lower literal int expression" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer ctx.bindings.deinit(allocator);

    const ref = try lowerExprToRef(&ctx, .{ .literal_int = 99 });
    defer allocator.free(ref);

    try std.testing.expectEqualStrings("t0", ref);
    try std.testing.expectEqual(@as(usize, 1), ctx.bindings.items.len);

    // Verify it's a load_const integer
    switch (ctx.bindings.items[0].value) {
        .load_const => |lc| {
            switch (lc.value) {
                .integer => |v| try std.testing.expectEqual(@as(i128, 99), v),
                else => return error.TestExpectedEqual,
            }
        },
        else => return error.TestExpectedEqual,
    }
}

test "lower binary expression flattens subexpressions" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer {
        for (ctx.bindings.items) |b| {
            switch (b.value) {
                .load_const, .bin_op => {},
                else => {},
            }
            allocator.free(b.name);
        }
        ctx.bindings.deinit(allocator);
    }

    // 1 + 2 should produce: t0 = load_const(1), t1 = load_const(2), t2 = bin_op(+, t0, t1)
    const bop = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bop);
    bop.* = .{
        .op = .add,
        .left = .{ .literal_int = 1 },
        .right = .{ .literal_int = 2 },
        // D12 FE-F1: lowerExprToRef is called directly here, bypassing the
        // type checker, so the node carries the family typecheck would record.
        .operand_type = .numeric,
    };

    const ref = try lowerExprToRef(&ctx, .{ .binary_op = bop });
    _ = ref;

    try std.testing.expectEqual(@as(usize, 3), ctx.bindings.items.len);
    try std.testing.expectEqualStrings("t0", ctx.bindings.items[0].name);
    try std.testing.expectEqualStrings("t1", ctx.bindings.items[1].name);
    try std.testing.expectEqualStrings("t2", ctx.bindings.items[2].name);

    // Verify the bin_op references t0 and t1
    switch (ctx.bindings.items[2].value) {
        .bin_op => |op| {
            try std.testing.expectEqualStrings("+", op.op);
            try std.testing.expectEqualStrings("t0", op.left);
            try std.testing.expectEqualStrings("t1", op.right);
        },
        else => return error.TestExpectedEqual,
    }
}

test "lower identifier as parameter" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer {
        for (ctx.bindings.items) |b| allocator.free(b.name);
        ctx.bindings.deinit(allocator);
    }

    // An unknown identifier is treated as a parameter
    const ref = try lowerExprToRef(&ctx, .{ .identifier = "pubKey" });
    _ = ref;

    try std.testing.expectEqual(@as(usize, 1), ctx.bindings.items.len);
    switch (ctx.bindings.items[0].value) {
        .load_param => |lp| try std.testing.expectEqualStrings("pubKey", lp.name),
        else => return error.TestExpectedEqual,
    }
}

test "lower property access" {
    const allocator = std.testing.allocator;

    const props = try allocator.alloc(PropertyNode, 1);
    defer allocator.free(props);
    props[0] = .{ .name = "pubKeyHash", .type_info = .ripemd160, .readonly = true };

    var ctx = LowerCtx.init(allocator, .{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer {
        for (ctx.bindings.items) |b| allocator.free(b.name);
        ctx.bindings.deinit(allocator);
    }

    // this.pubKeyHash -> load_prop
    const ref = try lowerExprToRef(&ctx, .{ .property_access = .{ .object = "this", .property = "pubKeyHash" } });
    _ = ref;

    try std.testing.expectEqual(@as(usize, 1), ctx.bindings.items.len);
    switch (ctx.bindings.items[0].value) {
        .load_prop => |lp| try std.testing.expectEqualStrings("pubKeyHash", lp.name),
        else => return error.TestExpectedEqual,
    }
}

test "explicit this.x resolves to load_prop even when x is a registered param (#130)" {
    const allocator = std.testing.allocator;

    const props = try allocator.alloc(PropertyNode, 1);
    defer allocator.free(props);
    props[0] = .{ .name = "balance", .type_info = .bigint, .readonly = false };

    var ctx = LowerCtx.init(allocator, .{
        .name = "ShadowRepro",
        .parent_class = .stateful_smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer {
        for (ctx.bindings.items) |b| allocator.free(b.name);
        ctx.bindings.deinit(allocator);
        ctx.param_names.deinit(allocator);
    }

    // A method param named `balance` shadows the mutable property `balance`.
    try ctx.addParam("balance");

    // Bare identifier `balance` -> load_param (the witness value).
    const id_ref = try lowerIdentifier(&ctx, "balance");
    _ = id_ref;
    switch (ctx.bindings.items[0].value) {
        .load_param => |lp| try std.testing.expectEqualStrings("balance", lp.name),
        else => return error.TestExpectedLoadParam,
    }

    // Explicit `this.balance` -> load_prop (the property always wins).
    const prop_ref = try lowerExprToRef(&ctx, .{ .property_access = .{ .object = "this", .property = "balance" } });
    _ = prop_ref;
    switch (ctx.bindings.items[1].value) {
        .load_prop => |lp| try std.testing.expectEqualStrings("balance", lp.name),
        else => return error.TestExpectedLoadProp,
    }
}

test "lower assert expression" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer {
        for (ctx.bindings.items) |b| allocator.free(b.name);
        ctx.bindings.deinit(allocator);
    }

    // assert(true) -> t0 = load_const(true), t1 = assert(t0)
    const assert_args = try allocator.alloc(Expression, 1);
    defer allocator.free(assert_args);
    assert_args[0] = .{ .literal_bool = true };

    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    call.* = .{ .callee = "assert", .args = assert_args };

    const ref = try lowerExprToRef(&ctx, .{ .call = call });
    _ = ref;

    try std.testing.expectEqual(@as(usize, 2), ctx.bindings.items.len);
    // First binding: load_const(true)
    switch (ctx.bindings.items[0].value) {
        .load_const => |lc| {
            switch (lc.value) {
                .boolean => |v| try std.testing.expect(v),
                else => return error.TestExpectedEqual,
            }
        },
        else => return error.TestExpectedEqual,
    }
    // Second binding: assert(t0)
    switch (ctx.bindings.items[1].value) {
        .assert => |a| try std.testing.expectEqualStrings("t0", a.value),
        else => return error.TestExpectedEqual,
    }
}

test "P2PKH contract full lowering" {
    const allocator = std.testing.allocator;

    // Build a P2PKH contract AST:
    //   contract P2PKH extends SmartContract {
    //     readonly pubKeyHash: Addr;
    //     constructor(pubKeyHash: Addr) { super(pubKeyHash); }
    //     public unlock(sig: Sig, pubKey: PubKey) {
    //       assert(hash160(pubKey) === this.pubKeyHash);
    //       assert(checkSig(sig, pubKey));
    //     }
    //   }

    // Properties
    const props = try allocator.alloc(PropertyNode, 1);
    defer allocator.free(props);
    props[0] = .{ .name = "pubKeyHash", .type_info = .ripemd160, .readonly = true };

    // Constructor
    const ctor_params = try allocator.alloc(ParamNode, 1);
    defer allocator.free(ctor_params);
    ctor_params[0] = .{ .name = "pubKeyHash", .type_info = .ripemd160, .type_name = "Addr" };

    const ctor_assignments = try allocator.alloc(types.AssignmentNode, 1);
    defer allocator.free(ctor_assignments);
    ctor_assignments[0] = .{ .target = "pubKeyHash", .value = .{ .identifier = "pubKeyHash" } };

    // Method body: two assert statements
    // Statement 1: assert(hash160(pubKey) === this.pubKeyHash)
    const hash_args = try allocator.alloc(Expression, 1);
    defer allocator.free(hash_args);
    hash_args[0] = .{ .identifier = "pubKey" };
    const hash_call = try allocator.create(types.CallExpr);
    defer allocator.destroy(hash_call);
    hash_call.* = .{ .callee = "hash160", .args = hash_args };

    const eq_op = try allocator.create(types.BinaryOp);
    defer allocator.destroy(eq_op);
    eq_op.* = .{
        .op = .eq,
        .left = .{ .call = hash_call },
        .right = .{ .property_access = .{ .object = "this", .property = "pubKeyHash" } },
    };

    const assert1_args = try allocator.alloc(Expression, 1);
    defer allocator.free(assert1_args);
    assert1_args[0] = .{ .binary_op = eq_op };
    const assert1_call = try allocator.create(types.CallExpr);
    defer allocator.destroy(assert1_call);
    assert1_call.* = .{ .callee = "assert", .args = assert1_args };

    // Statement 2: assert(checkSig(sig, pubKey))
    const check_args = try allocator.alloc(Expression, 2);
    defer allocator.free(check_args);
    check_args[0] = .{ .identifier = "sig" };
    check_args[1] = .{ .identifier = "pubKey" };
    const check_call = try allocator.create(types.CallExpr);
    defer allocator.destroy(check_call);
    check_call.* = .{ .callee = "checkSig", .args = check_args };

    const assert2_args = try allocator.alloc(Expression, 1);
    defer allocator.free(assert2_args);
    assert2_args[0] = .{ .call = check_call };
    const assert2_call = try allocator.create(types.CallExpr);
    defer allocator.destroy(assert2_call);
    assert2_call.* = .{ .callee = "assert", .args = assert2_args };

    // Build method body as statement slice
    const body = try allocator.alloc(Statement, 2);
    defer allocator.free(body);
    body[0] = .{ .expr_stmt = .{ .expr = .{ .call = assert1_call } } };
    body[1] = .{ .expr_stmt = .{ .expr = .{ .call = assert2_call } } };

    // Method params
    const method_params = try allocator.alloc(ParamNode, 2);
    defer allocator.free(method_params);
    method_params[0] = .{ .name = "sig", .type_info = .sig, .type_name = "Sig" };
    method_params[1] = .{ .name = "pubKey", .type_info = .pub_key, .type_name = "PubKey" };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = method_params, .body = body };

    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = props,
        .constructor = .{ .params = ctor_params, .super_args = &.{}, .assignments = ctor_assignments },
        .methods = methods,
    };

    const program = try lowerToANF(allocator, contract);

    // Free all allocated temp names and nested structures
    defer {
        for (program.methods) |m| {
            for (m.bindings) |b| {
                // Free temp names (t0, t1, ...) and @ref: strings
                if (b.name.len >= 2 and b.name[0] == 't') {
                    allocator.free(b.name);
                }
                // Free nested allocations in values
                switch (b.value) {
                    .load_const => |lc| {
                        switch (lc.value) {
                            .string => |s| {
                                if (s.len > 5 and std.mem.startsWith(u8, s, "@ref:")) {
                                    allocator.free(s);
                                }
                            },
                            else => {},
                        }
                    },
                    .call => |c| {
                        if (c.args.len > 0) allocator.free(c.args);
                    },
                    else => {},
                }
            }
            if (m.bindings.len > 0) allocator.free(m.bindings);
        }
        allocator.free(program.methods);
        allocator.free(program.properties);
    }

    // Validate structure
    try std.testing.expectEqualStrings("P2PKH", program.contract_name);
    try std.testing.expectEqual(@as(usize, 1), program.properties.len);
    try std.testing.expectEqualStrings("pubKeyHash", program.properties[0].name);
    try std.testing.expect(program.properties[0].readonly);

    // Should have 2 methods: constructor + unlock
    try std.testing.expectEqual(@as(usize, 2), program.methods.len);
    try std.testing.expectEqualStrings("constructor", program.methods[0].name);
    try std.testing.expectEqualStrings("unlock", program.methods[1].name);
    try std.testing.expect(program.methods[1].is_public);

    // Constructor should have 1 assignment binding (update_prop)
    const ctor_bindings = program.methods[0].bindings;
    try std.testing.expect(ctor_bindings.len >= 1);

    // Unlock method body should have bindings for the P2PKH logic:
    //   t0 = load_param("pubKey")
    //   t1 = call("hash160", [t0])
    //   t2 = load_prop("pubKeyHash")
    //   t3 = bin_op("===", t1, t2, result_type="bytes")
    //   t4 = assert(t3)
    //   t5 = load_param("sig")
    //   t6 = load_param("pubKey")
    //   t7 = call("checkSig", [t5, t6])
    //   t8 = assert(t7)
    const unlock_bindings = program.methods[1].bindings;
    try std.testing.expect(unlock_bindings.len >= 9);

    // Verify first binding is load_param("pubKey")
    switch (unlock_bindings[0].value) {
        .load_param => |lp| try std.testing.expectEqualStrings("pubKey", lp.name),
        else => return error.TestExpectedEqual,
    }

    // Verify second binding is call("hash160", ...)
    switch (unlock_bindings[1].value) {
        .call => |c| try std.testing.expectEqualStrings("hash160", c.func),
        else => return error.TestExpectedEqual,
    }

    // Verify third binding is load_prop("pubKeyHash")
    switch (unlock_bindings[2].value) {
        .load_prop => |lp| try std.testing.expectEqualStrings("pubKeyHash", lp.name),
        else => return error.TestExpectedEqual,
    }

    // Verify fourth binding is bin_op("===", ...) with bytes result type
    switch (unlock_bindings[3].value) {
        .bin_op => |op| {
            try std.testing.expectEqualStrings("===", op.op);
            try std.testing.expectEqualStrings("t1", op.left);
            try std.testing.expectEqualStrings("t2", op.right);
            if (op.result_type) |rt| {
                try std.testing.expectEqualStrings("bytes", rt);
            } else {
                return error.TestExpectedEqual;
            }
        },
        else => return error.TestExpectedEqual,
    }

    // Verify fifth binding is assert
    switch (unlock_bindings[4].value) {
        .assert => |a| try std.testing.expectEqualStrings("t3", a.value),
        else => return error.TestExpectedEqual,
    }
}

test "stateful contract injects checkPreimage at public method entry" {
    // GAP-m6: a public method of a StatefulSmartContract must have the
    // compiler auto-inject `checkPreimage(txPreimage)` as the first three
    // bindings: load_param("txPreimage") -> check_preimage -> assert.
    const allocator = std.testing.allocator;

    // contract Counter extends StatefulSmartContract {
    //   count: bigint;                       // mutable state
    //   constructor(count: bigint) { super(count); }
    //   public touch() { assert(1); }
    // }
    const props = try allocator.alloc(PropertyNode, 1);
    defer allocator.free(props);
    props[0] = .{ .name = "count", .type_info = .bigint, .readonly = false };

    const ctor_params = try allocator.alloc(ParamNode, 1);
    defer allocator.free(ctor_params);
    ctor_params[0] = .{ .name = "count", .type_info = .bigint, .type_name = "bigint" };

    const ctor_assignments = try allocator.alloc(types.AssignmentNode, 1);
    defer allocator.free(ctor_assignments);
    ctor_assignments[0] = .{ .target = "count", .value = .{ .identifier = "count" } };

    // Method body: assert(1) — a trivial public spend path. The body content
    // is irrelevant; what matters is that checkPreimage is injected ahead of it.
    const assert_args = try allocator.alloc(Expression, 1);
    defer allocator.free(assert_args);
    assert_args[0] = .{ .literal_int = 1 };
    const assert_call = try allocator.create(types.CallExpr);
    defer allocator.destroy(assert_call);
    assert_call.* = .{ .callee = "assert", .args = assert_args };

    const body = try allocator.alloc(Statement, 1);
    defer allocator.free(body);
    body[0] = .{ .expr_stmt = .{ .expr = .{ .call = assert_call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "touch", .is_public = true, .params = &.{}, .body = body };

    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = props,
        .constructor = .{ .params = ctor_params, .super_args = &.{}, .assignments = ctor_assignments },
        .methods = methods,
    };

    const program = try lowerToANF(allocator, contract);
    defer {
        for (program.methods) |m| {
            for (m.bindings) |b| {
                if (b.name.len >= 2 and b.name[0] == 't') allocator.free(b.name);
                switch (b.value) {
                    .call => |c| if (c.args.len > 0) allocator.free(c.args),
                    else => {},
                }
            }
            if (m.bindings.len > 0) allocator.free(m.bindings);
        }
        // The public stateful method (`touch`, index 1) has an augmented
        // params slice freshly allocated by lowerMethods (original params +
        // implicit txPreimage / change-output params). The constructor's
        // params alias `contract.constructor.params` and must not be freed here.
        allocator.free(program.methods[1].params);
        allocator.free(program.methods);
        allocator.free(program.properties);
    }

    // methods = [constructor, touch]
    try std.testing.expectEqual(@as(usize, 2), program.methods.len);
    try std.testing.expectEqualStrings("touch", program.methods[1].name);
    try std.testing.expect(program.methods[1].is_public);

    const touch_bindings = program.methods[1].bindings;
    try std.testing.expect(touch_bindings.len >= 3);

    // Binding 0: load_param("txPreimage")
    switch (touch_bindings[0].value) {
        .load_param => |lp| try std.testing.expectEqualStrings("txPreimage", lp.name),
        else => return error.TestExpectedEqual,
    }
    // Binding 1: check_preimage over that param
    switch (touch_bindings[1].value) {
        .check_preimage => |cp| try std.testing.expectEqualStrings(touch_bindings[0].name, cp.preimage),
        else => return error.TestExpectedEqual,
    }
    // Binding 2: assert over the check_preimage result
    switch (touch_bindings[2].value) {
        .assert => |a| try std.testing.expectEqualStrings(touch_bindings[1].name, a.value),
        else => return error.TestExpectedEqual,
    }
}

test "sub_context shares counter" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, .{
        .name = "Test",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });

    // Emit a few temps
    const t0 = try ctx.freshTemp();
    defer allocator.free(t0);
    const t1 = try ctx.freshTemp();
    defer allocator.free(t1);

    try std.testing.expectEqual(@as(u32, 2), ctx.counter);

    // Sub-context starts where parent left off
    var sub = try ctx.subContext();
    const t2 = try sub.freshTemp();
    defer allocator.free(t2);

    try std.testing.expectEqualStrings("t2", t2);
    try std.testing.expectEqual(@as(u32, 3), sub.counter);

    // Sync back
    ctx.syncCounter(&sub);
    try std.testing.expectEqual(@as(u32, 3), ctx.counter);
}

test "extractLiteralValue handles all literal types" {
    // Integer
    const int_val = extractLiteralValue(.{ .literal_int = 42 });
    try std.testing.expect(int_val != null);
    switch (int_val.?) {
        .integer => |v| try std.testing.expectEqual(@as(i128, 42), v),
        else => return error.TestExpectedEqual,
    }

    // Boolean
    const bool_val = extractLiteralValue(.{ .literal_bool = true });
    try std.testing.expect(bool_val != null);
    switch (bool_val.?) {
        .boolean => |v| try std.testing.expect(v),
        else => return error.TestExpectedEqual,
    }

    // Bytes
    const bytes_val = extractLiteralValue(.{ .literal_bytes = .{ .value = "deadbeef" } });
    try std.testing.expect(bytes_val != null);
    switch (bytes_val.?) {
        .string => |v| try std.testing.expectEqualStrings("deadbeef", v),
        else => return error.TestExpectedEqual,
    }

    // Unsupported
    const none_val = extractLiteralValue(.{ .identifier = "x" });
    try std.testing.expect(none_val == null);
}

test "builtinReturnsBytes (formerly anf_lower.isByteReturningFunction)" {
    try std.testing.expect(typecheck.builtinReturnsBytes("sha256"));
    try std.testing.expect(typecheck.builtinReturnsBytes("hash160"));
    try std.testing.expect(typecheck.builtinReturnsBytes("ripemd160"));
    try std.testing.expect(typecheck.builtinReturnsBytes("cat"));
    try std.testing.expect(!typecheck.builtinReturnsBytes("checkSig"));
    try std.testing.expect(!typecheck.builtinReturnsBytes("add"));
}

test "isByteFamily (formerly anf_lower.isByteType)" {
    try std.testing.expect(typecheck.isByteFamily(.byte_string));
    try std.testing.expect(typecheck.isByteFamily(.pub_key));
    try std.testing.expect(typecheck.isByteFamily(.sig));
    try std.testing.expect(typecheck.isByteFamily(.ripemd160));
    try std.testing.expect(!typecheck.isByteFamily(.bigint));
    try std.testing.expect(!typecheck.isByteFamily(.boolean));
}

test "branchEndsWithReturn" {
    // Empty body
    try std.testing.expect(!branchEndsWithReturn(&.{}));

    // Body ending with return
    const stmts_ret = [_]Statement{.{ .return_stmt = .{ .value = .{ .literal_int = 1 } } }};
    try std.testing.expect(branchEndsWithReturn(&stmts_ret));

    // Body ending with non-return
    const stmts_no_ret = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .literal_int = 1 } } }};
    try std.testing.expect(!branchEndsWithReturn(&stmts_no_ret));
}

test "lower properties with initial values" {
    const allocator = std.testing.allocator;

    const props = try allocator.alloc(PropertyNode, 2);
    defer allocator.free(props);
    props[0] = .{ .name = "counter", .type_info = .bigint, .readonly = false, .initializer = .{ .literal_int = 0 } };
    props[1] = .{ .name = "owner", .type_info = .ripemd160, .readonly = true };

    const result = try lowerProperties(allocator, .{
        .name = "Test",
        .parent_class = .stateful_smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    });
    defer allocator.free(result);

    try std.testing.expectEqual(@as(usize, 2), result.len);
    try std.testing.expectEqualStrings("counter", result[0].name);
    try std.testing.expect(!result[0].readonly);
    try std.testing.expect(result[0].initial_value != null);
    switch (result[0].initial_value.?) {
        .integer => |v| try std.testing.expectEqual(@as(i128, 0), v),
        else => return error.TestExpectedEqual,
    }
    try std.testing.expectEqualStrings("owner", result[1].name);
    try std.testing.expect(result[1].readonly);
    try std.testing.expect(result[1].initial_value == null);
}

// -- #121: lowerForStatement resolves the compile-time loop shape (start / step
// / count) for non-zero-start and countdown loops. Uses an arena so all
// allocations are freed together.

/// Find method "m"'s loop node and return it (or null).
fn findLoweredLoop(program: ANFProgram) ?types.ANFLoop {
    for (program.methods) |m| {
        if (!std.mem.eql(u8, m.name, "m")) continue;
        for (m.bindings) |b| {
            switch (b.value) {
                .loop => |lp| return lp.*,
                else => {},
            }
        }
    }
    return null;
}

fn lowerContractWithLoop(alloc: Allocator, for_stmt: types.ForStmt) LowerError!ANFProgram {
    const props = try alloc.alloc(PropertyNode, 1);
    props[0] = .{ .name = "x", .type_info = .bigint, .readonly = true };

    const ctor_params = try alloc.alloc(ParamNode, 1);
    ctor_params[0] = .{ .name = "x", .type_info = .bigint, .type_name = "bigint" };
    const ctor_assignments = try alloc.alloc(types.AssignmentNode, 1);
    ctor_assignments[0] = .{ .target = "x", .value = .{ .identifier = "x" } };

    const body = try alloc.alloc(Statement, 2);
    body[0] = .{ .for_stmt = for_stmt };
    body[1] = .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } };

    const methods = try alloc.alloc(MethodNode, 1);
    methods[0] = .{ .name = "m", .is_public = true, .params = &.{}, .body = body };

    return lowerToANF(alloc, .{
        .name = "C",
        .parent_class = .smart_contract,
        .properties = props,
        .constructor = .{ .params = ctor_params, .super_args = &.{}, .assignments = ctor_assignments },
        .methods = methods,
    });
}

test "lowering supports a countdown loop (#121)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    // for (let i = 3; i > 0; i--)  -> start 3, step -1, count 3
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 3, .bound = 0, .descending = true, .body = &.{} };
    const program = try lowerContractWithLoop(arena.allocator(), for_stmt);
    const lp = findLoweredLoop(program) orelse return error.TestExpectedLoop;
    try std.testing.expectEqual(@as(u32, 3), lp.count);
    try std.testing.expectEqual(@as(i64, 3), lp.start);
    try std.testing.expectEqual(@as(i8, -1), lp.step);
}

test "lowering supports a non-zero-start loop (#121)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    // for (let i = 1; i <= 3; i++)  -> start 1, step +1, count 3
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 1, .bound = 3, .inclusive = true, .body = &.{} };
    const program = try lowerContractWithLoop(arena.allocator(), for_stmt);
    const lp = findLoweredLoop(program) orelse return error.TestExpectedLoop;
    try std.testing.expectEqual(@as(u32, 3), lp.count);
    try std.testing.expectEqual(@as(i64, 1), lp.start);
    try std.testing.expectEqual(@as(i8, 1), lp.step);
}

test "lowering still accepts a zero-start counting-up loop" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    // for (let i = 0; i < 4; i++)
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 0, .bound = 4, .body = &.{} };
    const program = try lowerContractWithLoop(arena.allocator(), for_stmt);
    // Find method "m" and confirm it lowered a loop with count 4.
    var found_loop = false;
    for (program.methods) |m| {
        if (!std.mem.eql(u8, m.name, "m")) continue;
        for (m.bindings) |b| {
            switch (b.value) {
                .loop => |lp| {
                    found_loop = true;
                    try std.testing.expectEqual(@as(u32, 4), lp.count);
                },
                else => {},
            }
        }
    }
    try std.testing.expect(found_loop);
}

// ---------------------------------------------------------------------------
// R-296 (CL-GAP-091): remapValueRefs must carry every field of the node it
// rebuilds, not only the ones holding SSA refs.
//
// The function rebuilds each ANFValue variant explicitly to rewrite the binding
// names inside it, and three arms listed only the ref fields:
//
//   .assert          dropped is_auto_injected_state_check  (default false)
//   .check_preimage  dropped sighash_flag                  (default 0)
//   .@"if"           dropped results                       (default &.{})
//
// Zig's struct-literal defaults are what make this silent: the rebuild compiles
// and every dropped field comes back as its default. The Java and Ruby peers
// preserve all three.
//
// The reviewer called it unreachable today, and that is right — the callers are
// restricted to the branch-lift's condition-setup and value bindings, which are
// pure. It is worth fixing anyway because of WHICH fields these are:
// sighash_flag reverting to 0 means the on-chain OP_PUSH_TX binding commits to
// ALL|FORKID instead of the mode the author declared, and
// is_auto_injected_state_check reverting to false means an SDK interpreter
// treats the compiler's own continuation check as a developer covenant assert.
// Both are silent, and both are decided by a field default rather than by
// anything anyone wrote.
// ---------------------------------------------------------------------------

test "remapValueRefs preserves the assert auto-injected marker" {
    const allocator = std.testing.allocator;
    var name_map: std.StringHashMapUnmanaged([]const u8) = .{};
    defer name_map.deinit(allocator);
    try name_map.put(allocator, "t0", "t9");

    const out = try remapValueRefs(
        allocator,
        .{ .assert = .{ .value = "t0", .is_auto_injected_state_check = true } },
        &name_map,
    );

    try std.testing.expectEqualStrings("t9", out.assert.value);
    try std.testing.expect(out.assert.is_auto_injected_state_check);
}

test "remapValueRefs preserves the check_preimage sighash flag" {
    const allocator = std.testing.allocator;
    var name_map: std.StringHashMapUnmanaged([]const u8) = .{};
    defer name_map.deinit(allocator);
    try name_map.put(allocator, "t0", "t9");

    const out = try remapValueRefs(
        allocator,
        .{ .check_preimage = .{ .preimage = "t0", .sighash_flag = 0x43 } },
        &name_map,
    );

    try std.testing.expectEqualStrings("t9", out.check_preimage.preimage);
    try std.testing.expectEqual(@as(i32, 0x43), out.check_preimage.sighash_flag);
}

test "remapValueRefs preserves the if node's declared results" {
    const allocator = std.testing.allocator;
    var name_map: std.StringHashMapUnmanaged([]const u8) = .{};
    defer name_map.deinit(allocator);
    try name_map.put(allocator, "c0", "c9");

    const results = [_][]const u8{ "r0", "r1" };
    var if_node = types.ANFIf{
        .cond = "c0",
        .then = &.{},
        .@"else" = &.{},
        .results = &results,
    };

    const out = try remapValueRefs(allocator, .{ .@"if" = &if_node }, &name_map);
    defer allocator.destroy(out.@"if");

    try std.testing.expectEqualStrings("c9", out.@"if".cond);
    try std.testing.expectEqual(@as(usize, 2), out.@"if".results.len);
    try std.testing.expectEqualStrings("r0", out.@"if".results[0]);
    try std.testing.expectEqualStrings("r1", out.@"if".results[1]);
}
