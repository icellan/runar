//! F-0414 (CL-BUG-095) — an `--ir` `unary_op` with an operator outside
//! `-`, `!`, `~` is refused, never lowered as the identity.
//!
//! `stack_lower.lowerUnaryOp` emitted OP_NEGATE / OP_NOT / OP_INVERT for the
//! three operators the ANF grammar defines and NOTHING for any other string,
//! then renamed the operand's stack slot to the result. `ir/json.zig` did not
//! check the operator either. A hand-written or foreign-producer ANF that
//! spelled logical not differently (`"not"`) compiled with the negation
//! silently dropped, which turns `assert(!flag)` into `assert(flag)`.
//! Measured on `n = unary_op(op, x); assert(n === y)`: this tier answered
//! `9c` for `"foo"`, `"+"` and `"not"`, while go, rust, python, ruby, java and
//! ts all refuse with "unknown unary operator: <op>".
//!
//! Both sites now refuse: the loader returns `InvalidOperator` (the error was
//! already declared and unused), and `lowerUnaryOp` returns
//! `UnsupportedOperation` for a program that reaches it some other way.
//!
//! WHAT THESE TESTS PROVE: the loader refuses each unknown operator with
//! `InvalidOperator`; the three defined operators still load and `-` still
//! compiles to the hex every other tier emits (`7c8f7c9c`); and the stack
//! lowerer, handed an already-loaded program whose operator was changed after
//! loading, refuses instead of emitting nothing.
//!
//! WHAT THEY DO NOT PROVE: the CLI's exit status and diagnostic text (the
//! cross-tier gate `conformance/negatives/f0414-ir-unknown-unary-op-parity.test.ts`
//! covers that), or anything about `bin_op` operators.

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const types = @import("../ir/types.zig");
const stack_lower = @import("../passes/stack_lower.zig");
const peephole = @import("../passes/peephole.zig");
const emit = @import("../codegen/emit.zig");

/// `unlock(x, y) { t1 = <op> x; assert(t1 === y) }`, stateless.
fn unaryIr(allocator: std.mem.Allocator, op: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"U","parentClass":"SmartContract","properties":[],"methods":[{{"name":"constructor","isPublic":false,"params":[],"body":[{{"name":"t0","value":{{"kind":"call","func":"super","args":[]}}}}]}},{{"name":"unlock","isPublic":true,"params":[{{"name":"x","type":"bigint"}},{{"name":"y","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_param","name":"x"}}}},{{"name":"t1","value":{{"kind":"unary_op","op":"{s}","operand":"t0"}}}},{{"name":"t2","value":{{"kind":"load_param","name":"y"}}}},{{"name":"t3","value":{{"kind":"bin_op","op":"===","left":"t1","right":"t2"}}}},{{"name":"t4","value":{{"kind":"assert","value":"t3"}}}}]}}]}}
    , .{op});
}

fn compileProgramToHex(allocator: std.mem.Allocator, program: types.ANFProgram) ![]const u8 {
    const stack_program = try stack_lower.lower(allocator, program);
    const optimized_methods = try peephole.optimize(allocator, stack_program.methods);
    const optimized_stack_program = types.StackProgram{
        .methods = optimized_methods,
        .contract_name = stack_program.contract_name,
        .properties = stack_program.properties,
        .constructor_params = stack_program.constructor_params,
    };
    const artifact = try emit.emitArtifact(allocator, optimized_stack_program, program);
    const marker = "\"script\":\"";
    const idx = std.mem.indexOf(u8, artifact, marker) orelse return error.MissingHex;
    const after = idx + marker.len;
    const end = std.mem.indexOfPos(u8, artifact, after, "\"") orelse return error.MissingHex;
    return artifact[after..end];
}

test "F-0414: the IR loader refuses a unary_op operator outside - ! ~" {
    for ([_][]const u8{ "foo", "+", "not", "" }) |op| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try std.testing.expectError(error.InvalidOperator, json_parser.parseANFProgram(a, try unaryIr(a, op)));
    }
}

test "F-0414 control: the three defined unary operators load" {
    for ([_][]const u8{ "-", "!", "~" }) |op| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        _ = try json_parser.parseANFProgram(a, try unaryIr(a, op));
    }
}

test "F-0414 control: negation compiles to the peers' hex" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const program = try json_parser.parseANFProgram(a, try unaryIr(a, "-"));
    // OP_SWAP OP_NEGATE OP_SWAP OP_NUMEQUAL: the bytes go, rust, python,
    // ruby, java and ts emit for the same IR.
    try std.testing.expectEqualStrings("7c8f7c9c", try compileProgramToHex(a, program));
}

test "F-0414: stack lowering refuses an unknown unary operator instead of dropping it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const program = try json_parser.parseANFProgram(a, try unaryIr(a, "-"));
    // Swap the operator AFTER loading, so the lowerer's own guard is what is
    // tested, not the loader's.
    var patched = false;
    for (program.methods) |*m| {
        for (m.body) |*b| {
            switch (b.value) {
                .unary_op => |*u| {
                    u.op = "not";
                    patched = true;
                },
                else => {},
            }
        }
    }
    try std.testing.expect(patched);
    try std.testing.expectError(error.UnsupportedOperation, stack_lower.lower(a, program));
}
