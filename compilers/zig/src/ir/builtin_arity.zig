//! Builtin call arities for ANF IR that never went through the frontend
//! (F-0018; port of the six peers' loader table, R-163 / R-165).
//!
//! The source pipeline type-checks every call. `--ir` runs no frontend, and
//! stack lowering pushes every argument of a builtin call and pops that many
//! from its stack MODEL, while the emitter consumes a FIXED number of real
//! stack items. A surplus argument therefore leaves the model one item short
//! of the stack, and every later pick lands one slot off. Measured: with
//! `ecPointX(x0, x1)` ahead of a provenance-clean four-argument
//! verifyRabinSig, the roll meant for the vetted key reached a spender
//! parameter instead.
//!
//! The table is the arity half of the builtin signatures, copied from
//! `compilers/go/ir/builtin_arity.go` name for name, so that this tier refuses
//! what the peers refuse, in their words. Values are the ALLOWED argument
//! counts: `assert` takes 1 or 2 (optional message), `extractPrevOutputScript`
//! 2 or 3 (optional prefix length). A name that is not in the table (`super`,
//! anything unknown) is not this rule's business and passes through.

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");

pub const Error = error{BuiltinArityMismatch};

/// F-0410: calls the compiler itself emits and no source program may spell.
/// Kept out of `builtin_arity`, whose keys decide which names count as builtins.
const intrinsic_arity = std.StaticStringMap([]const usize).initComptime(.{
    .{ "__array_access", &.{2} },
    .{ "computeStateOutput", &.{3} },
    .{ "computeStateOutputHash", &.{2} },
});

const builtin_arity = std.StaticStringMap([]const usize).initComptime(.{
    .{ "abs", &.{1} },
    .{ "assert", &.{ 1, 2 } },
    .{ "assertGroth16WitnessAssisted", &.{0} },
    .{ "assertGroth16WitnessAssistedWithMSM", &.{0} },
    .{ "bbExt4Inv0", &.{4} },
    .{ "bbExt4Inv1", &.{4} },
    .{ "bbExt4Inv2", &.{4} },
    .{ "bbExt4Inv3", &.{4} },
    .{ "bbExt4Mul0", &.{8} },
    .{ "bbExt4Mul1", &.{8} },
    .{ "bbExt4Mul2", &.{8} },
    .{ "bbExt4Mul3", &.{8} },
    .{ "bbFieldAdd", &.{2} },
    .{ "bbFieldInv", &.{1} },
    .{ "bbFieldMul", &.{2} },
    .{ "bbFieldSub", &.{2} },
    .{ "bin2num", &.{1} },
    .{ "blake3Compress", &.{2} },
    .{ "blake3Hash", &.{1} },
    .{ "bn254FieldAdd", &.{2} },
    .{ "bn254FieldInv", &.{1} },
    .{ "bn254FieldMul", &.{2} },
    .{ "bn254FieldNeg", &.{1} },
    .{ "bn254FieldSub", &.{2} },
    .{ "bn254G1Add", &.{2} },
    .{ "bn254G1Negate", &.{1} },
    .{ "bn254G1OnCurve", &.{1} },
    .{ "bn254G1ScalarMul", &.{2} },
    .{ "bn254MultiPairing3", &.{27} },
    .{ "bn254MultiPairing4", &.{20} },
    .{ "bn254Pairing", &.{5} },
    .{ "bool", &.{1} },
    .{ "buildChangeOutput", &.{2} },
    .{ "cat", &.{2} },
    .{ "checkMultiSig", &.{2} },
    .{ "checkPreimage", &.{1} },
    .{ "checkSig", &.{2} },
    .{ "clamp", &.{3} },
    .{ "currentBlockHeight", &.{0} },
    .{ "continuationAmount", &.{0} },
    .{ "divmod", &.{2} },
    .{ "ecAdd", &.{2} },
    .{ "ecEncodeCompressed", &.{1} },
    .{ "ecMakePoint", &.{2} },
    .{ "ecModReduce", &.{2} },
    .{ "ecMul", &.{2} },
    .{ "ecMulGen", &.{1} },
    .{ "ecNegate", &.{1} },
    .{ "ecOnCurve", &.{1} },
    .{ "ecPointX", &.{1} },
    .{ "ecPointY", &.{1} },
    .{ "exit", &.{1} },
    .{ "extractAmount", &.{1} },
    .{ "extractHashPrevouts", &.{1} },
    .{ "extractHashSequence", &.{1} },
    .{ "extractInputIndex", &.{1} },
    .{ "extractLocktime", &.{1} },
    .{ "extractOutpoint", &.{1} },
    .{ "extractOutputHash", &.{1} },
    .{ "extractOutputs", &.{1} },
    .{ "extractPrevOutputScript", &.{ 2, 3 } },
    .{ "extractScriptCode", &.{1} },
    .{ "extractSequence", &.{1} },
    .{ "extractSigHashType", &.{1} },
    .{ "extractVersion", &.{1} },
    .{ "gcd", &.{2} },
    .{ "groth16PublicInput", &.{1} },
    .{ "hash160", &.{1} },
    .{ "hash256", &.{1} },
    .{ "int2str", &.{2} },
    .{ "kbExt4Inv0", &.{4} },
    .{ "kbExt4Inv1", &.{4} },
    .{ "kbExt4Inv2", &.{4} },
    .{ "kbExt4Inv3", &.{4} },
    .{ "kbExt4Mul0", &.{8} },
    .{ "kbExt4Mul1", &.{8} },
    .{ "kbExt4Mul2", &.{8} },
    .{ "kbExt4Mul3", &.{8} },
    .{ "kbFieldAdd", &.{2} },
    .{ "kbFieldInv", &.{1} },
    .{ "kbFieldMul", &.{2} },
    .{ "kbFieldSub", &.{2} },
    .{ "left", &.{2} },
    .{ "len", &.{1} },
    .{ "log2", &.{1} },
    .{ "max", &.{2} },
    .{ "merkleRootHash256", &.{4} },
    .{ "merkleRootSha256", &.{4} },
    .{ "min", &.{2} },
    .{ "mulDiv", &.{3} },
    .{ "num2bin", &.{2} },
    .{ "p256Add", &.{2} },
    .{ "p256EncodeCompressed", &.{1} },
    .{ "p256Mul", &.{2} },
    .{ "p256MulGen", &.{1} },
    .{ "p256Negate", &.{1} },
    .{ "p256OnCurve", &.{1} },
    .{ "p384Add", &.{2} },
    .{ "p384EncodeCompressed", &.{1} },
    .{ "p384Mul", &.{2} },
    .{ "p384MulGen", &.{1} },
    .{ "p384Negate", &.{1} },
    .{ "p384OnCurve", &.{1} },
    .{ "pack", &.{1} },
    .{ "percentOf", &.{2} },
    .{ "pow", &.{2} },
    .{ "requireOutputP2PKH", &.{3} },
    .{ "reverseBytes", &.{1} },
    .{ "right", &.{2} },
    .{ "ripemd160", &.{1} },
    .{ "safediv", &.{2} },
    .{ "safemod", &.{2} },
    .{ "sha256", &.{1} },
    .{ "sha256Compress", &.{2} },
    .{ "sha256Finalize", &.{3} },
    .{ "sign", &.{1} },
    .{ "split", &.{2} },
    .{ "sqrt", &.{1} },
    .{ "substr", &.{3} },
    .{ "toByteString", &.{1} },
    .{ "unpack", &.{1} },
    .{ "verifyECDSA_P256", &.{3} },
    .{ "verifyECDSA_P384", &.{3} },
    .{ "verifyRabinSig", &.{4} },
    .{ "verifySLHDSA_SHA2_128f", &.{3} },
    .{ "verifySLHDSA_SHA2_128s", &.{3} },
    .{ "verifySLHDSA_SHA2_192f", &.{3} },
    .{ "verifySLHDSA_SHA2_192s", &.{3} },
    .{ "verifySLHDSA_SHA2_256f", &.{3} },
    .{ "verifySLHDSA_SHA2_256s", &.{3} },
    .{ "verifySP1FRI", &.{3} },
    .{ "verifyWOTS", &.{3} },
    .{ "verifyWOTSPlus", &.{3} },
    .{ "within", &.{3} },
});

/// Whether `a` and `b` are the same name ignoring ASCII case and underscores.
pub fn lookalike(a: []const u8, b: []const u8) bool {
    var i: usize = 0;
    var j: usize = 0;
    while (true) {
        while (i < a.len and a[i] == '_') i += 1;
        while (j < b.len and b[j] == '_') j += 1;
        if (i == a.len or j == b.len) return i == a.len and j == b.len;
        if (std.ascii.toLower(a[i]) != std.ascii.toLower(b[j])) return false;
        i += 1;
        j += 1;
    }
}

/// Whether `name` is exactly the name of a built-in function (F-0029).
pub fn isBuiltinName(name: []const u8) bool {
    return builtin_arity.has(name) or std.mem.eql(u8, name, "merkleRootPoseidon2KB");
}

/// F-0033: whether `name` is spelled like a built-in function, ignoring case
/// and underscores. The builtin set is the one all seven tiers share (this
/// table plus the variadic `merkleRootPoseidon2KB`). The comparison is loose
/// because the snake_case surfaces spell builtins differently (`safe_div`,
/// `verify_wots`) and the tiers do not agree on the AST name such a spelling
/// gets as a METHOD name (`safediv` in some, `safeDiv` in others); folding
/// both onto one key is what makes the seven verdicts agree. `int_to_str` is
/// the one spelling of a builtin (`int2str`) the comparison does not fold.
pub fn isBuiltinLookalikeName(name: []const u8) bool {
    if (lookalike(name, "merkleRootPoseidon2KB") or lookalike(name, "intToStr")) return true;
    for (builtin_arity.keys()) |b| {
        if (lookalike(name, b)) return true;
    }
    return false;
}

/// F-0187: builtin aliases that a surface parser resolves at a call site but
/// that `lookalike` does not fold onto their built-in, as (alias, built-in)
/// pairs per source format. A helper declared with one of these spellings
/// (`fun reverse_byte_string`) is declared under the generic snake->camel
/// name (`reverseByteString`) in some tiers while a bare call of it resolves
/// to the built-in (`reverseBytes`) in others. Only the call-site formats
/// carry entries: on `.runar.rb` / `.zig` / `.sol` / `.java` these spellings
/// are not aliases and every tier compiles the helper.
const AliasPair = struct { []const u8, []const u8 };

fn surfaceAliasPairs(format: []const u8) []const AliasPair {
    if (std.mem.eql(u8, format, "py")) return &.{.{ "intToStr", "int2str" }};
    if (std.mem.eql(u8, format, "rs")) return &.{
        .{ "reverseByteString", "reverseBytes" },
        .{ "boolCast", "bool" },
        .{ "bin2numBig", "bin2num" },
        .{ "num2binBig", "num2bin" },
    };
    if (std.mem.eql(u8, format, "move")) return &.{
        .{ "reverseByteString", "reverseBytes" },
        .{ "boolCast", "bool" },
    };
    return &.{};
}

/// `name` with the `.runar.<format>` surface's alias spellings folded onto
/// their built-in (F-0187).
fn surfaceFold(name: []const u8, format: []const u8) []const u8 {
    for (surfaceAliasPairs(format)) |pair| {
        if (lookalike(name, pair[0])) return pair[1];
    }
    return name;
}

/// F-0033 / F-0187: whether `a` and `b` are the same name ignoring ASCII case
/// and underscores, after folding the `.runar.<format>` surface's alias
/// spellings onto their built-in.
pub fn surfaceLookalike(a: []const u8, b: []const u8, format: []const u8) bool {
    return lookalike(surfaceFold(a, format), surfaceFold(b, format));
}

/// F-0033 / F-0187: whether `name` is spelled like a built-in, or like one of
/// the built-in aliases of the `.runar.<format>` surface.
pub fn isSurfaceBuiltinLookalikeName(name: []const u8, format: []const u8) bool {
    return isBuiltinLookalikeName(surfaceFold(name, format));
}

/// Refuse the first builtin call in `m` -- nested `if` arms and `loop` bodies
/// included -- whose argument count its builtin does not take. The message
/// travels on required_fields' diagnostic channel.
pub fn check(method_name: []const u8, bindings: []const types.ANFBinding) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .call => |c| try checkCall(method_name, b.name, c.func, c.args.len),
            .@"if" => |iv| {
                try check(method_name, iv.then);
                try check(method_name, iv.@"else");
            },
            .loop => |lv| try check(method_name, lv.body),
            else => {},
        }
    }
}

fn checkCall(method_name: []const u8, binding_name: []const u8, func: []const u8, got: usize) Error!void {
    // `merkleRootPoseidon2KB` takes 8 leaf elements + 8 per proof level +
    // index + depth, i.e. 8*depth + 10: a rule, not a count.
    if (std.mem.eql(u8, func, "merkleRootPoseidon2KB")) {
        const rule: []const u8 = if (got < 10)
            "at least 10 arguments (8 leaf + index + depth)"
        else if ((got - 10) % 8 != 0)
            "8*depth + 10 arguments"
        else
            return;
        required_fields.setDiag("IR validation: method {s} binding {s} calls {s}() with {d} argument(s); it takes {s}", .{ method_name, binding_name, func, got, rule });
        return Error.BuiltinArityMismatch;
    }

    const allowed = builtin_arity.get(func) orelse intrinsic_arity.get(func) orelse return;
    for (allowed) |want| {
        if (got == want) return;
    }
    // "2", or "2 or 3": no builtin allows more than two counts.
    if (allowed.len == 2) {
        required_fields.setDiag("IR validation: method {s} binding {s} calls {s}() with {d} argument(s); it takes {d} or {d}", .{ method_name, binding_name, func, got, allowed[0], allowed[1] });
    } else {
        required_fields.setDiag("IR validation: method {s} binding {s} calls {s}() with {d} argument(s); it takes {d}", .{ method_name, binding_name, func, got, allowed[0] });
    }
    return Error.BuiltinArityMismatch;
}

comptime {
    // The two message shapes above cover one or two allowed counts only.
    for (builtin_arity.values()) |allowed| {
        if (allowed.len != 1 and allowed.len != 2) @compileError("builtin_arity: an entry must allow one or two argument counts");
    }
}
