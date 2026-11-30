//! F-0003 — a source-level `asm({ in_arity, out_arity })` literal above i32
//! must be refused with a diagnostic, never abort the compiler.
//!
//! The parser normalises the asm object literal into three positional args and
//! carries each arity as an `i64` `literal_int`. The validator only checked
//! `< 0`, and ANF lowering then narrowed into the `i32` arity of the
//! `raw_script` node with a bare `@intCast`:
//!
//!     asm({ body: '51', in_arity: 3000000000, out_arity: 1 });
//!
//! Measured before the fix: `rc=134`, "panic: integer does not fit in
//! destination type", `anf_lower.zig` in `lowerCallExpr`. The Go tier refuses
//! the same source ("asm() in_arity: value 3000000000 is out of range for a
//! compile-time integer"), with the same int32 window (`ir.IntValueExact`).
//!
//! WHAT THESE TESTS PROVE: (1) the validator reports an out-of-range arity as
//! an ordinary diagnostic; (2) the full pipeline returns `ValidationFailed`
//! instead of aborting; (3) `lowerToANF`, which is `pub` and can be called
//! without validating, returns `AsmArityOutOfRange` on its own. A panic never
//! returns to the test runner, so none of these could pass pre-fix.
//!
//! WHAT THEY DO NOT PROVE: anything about how a large but in-range arity
//! behaves in stack lowering, or about the other eight source formats — the
//! parsers all normalise to the same three positional args, but only the
//! TypeScript surface is exercised here.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const anf_lower = @import("../passes/anf_lower.zig");
const compiler_api = @import("../compiler_api.zig");
const types = @import("../ir/types.zig");

fn asmSource(alloc: std.mem.Allocator, in_arity: []const u8, out_arity: []const u8) ![]const u8 {
    return std.fmt.allocPrint(alloc,
        \\import {{ UnsafeSmartContract, asm }} from 'runar-lang';
        \\
        \\class AsmBig extends UnsafeSmartContract {{
        \\  constructor() {{
        \\    super();
        \\  }}
        \\
        \\  public unlock() {{
        \\    asm({{ body: '51', in_arity: {s}, out_arity: {s} }});
        \\  }}
        \\}}
        \\
    , .{ in_arity, out_arity });
}

fn parse(alloc: std.mem.Allocator, source: []const u8) !types.ContractNode {
    const parsed = parse_ts.parseTs(alloc, source, "AsmBig.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    return parsed.contract orelse error.TestUnexpectedResult;
}

fn hasError(errors: anytype, needle: []const u8) bool {
    for (errors) |e| {
        if (std.mem.indexOf(u8, e.message, needle) != null) return true;
    }
    return false;
}

test "F-0003: the validator refuses an asm() arity above i32" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const big_in = try parse(alloc, try asmSource(alloc, "3000000000", "1"));
    const r_in = try validate.validate(alloc, big_in);
    try std.testing.expect(hasError(r_in.errors, "asm() in_arity is out of range"));

    const big_out = try parse(alloc, try asmSource(alloc, "0", "3000000000"));
    const r_out = try validate.validate(alloc, big_out);
    try std.testing.expect(hasError(r_out.errors, "asm() out_arity is out of range"));
}

test "F-0003: the full pipeline refuses an oversize asm() arity instead of aborting" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    // 3000000000 is compiler-pipeline-a-148's AsmBig.runar.ts probe.
    for ([_][]const u8{ "2147483648", "3000000000", "9223372036854775807" }) |v| {
        try std.testing.expectError(
            error.ValidationFailed,
            compiler_api.compileSource(alloc, try asmSource(alloc, v, "1"), "AsmBig.runar.ts"),
        );
    }
}

test "F-0003: ANF lowering refuses an oversize asm() arity when called without validating" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const cases = [_]struct { in: []const u8, out: []const u8 }{
        .{ .in = "3000000000", .out = "1" },
        .{ .in = "0", .out = "3000000000" },
    };
    for (cases) |tc| {
        const contract = try parse(alloc, try asmSource(alloc, tc.in, tc.out));
        var diag: anf_lower.LowerDiagnostic = .{};
        try std.testing.expectError(
            anf_lower.LowerError.AsmArityOutOfRange,
            anf_lower.lowerToANFWithDiagnostic(alloc, contract, &diag),
        );
        const message = diag.message orelse return error.TestExpectedDiagnostic;
        try std.testing.expect(std.mem.indexOf(u8, message, "3000000000") != null);
    }
}

test "F-0003 control: an ordinary asm() still compiles byte-identically" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const result = try compiler_api.compileSourceWithOptions(alloc, try asmSource(alloc, "0", "1"), "AsmBig.runar.ts", true);
    try std.testing.expectEqualStrings("51", result.script_hex);
}
