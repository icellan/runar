//! F-0518 (CL-BUG-008, crypto-022): `--ir` input calling `size`, `blake3` or
//! `slhDsaVerify` is refused, as in the six other tiers.
//!
//! The defect: stack_lower.zig's `builtin_map` listed `size` (an alias of
//! `len`), `blake3` (an alias of `blake3Hash`) and `slhDsaVerify`. No
//! typechecker in this tier registers those names, so only an IR document
//! reached them: the audit probes B3.ir.json and SZ.ir.json (a compiled
//! contract's IR with `blake3Hash` / `len` renamed) compiled in Zig to the
//! same bytes as the originals, while go, rust, python, ruby and java refuse
//! "call to unknown function" and ts "Unknown builtin function". SLH.ir.json
//! already failed in Zig (InvalidBuiltin, later, in crypto_builtins).
//!
//! What this proves: lowering a program whose call is `size`, `blake3` or
//! `slhDsaVerify` fails with InvalidBuiltin, the error every other unknown
//! name gets here; `len` and `blake3Hash` still lower.
//! What it does NOT prove: the CLI's exit code (see the 7-tier negative
//! conformance/negatives/f0518-ir-builtin-alias-parity.test.ts); this
//! tier's wording (InvalidBuiltin names no function, unlike the peers).

const std = @import("std");
const stack_lower = @import("../passes/stack_lower.zig");
const types = @import("../ir/types.zig");

fn programCalling(allocator: std.mem.Allocator, func: []const u8) !types.ANFProgram {
    const args = try allocator.alloc([]const u8, 1);
    args[0] = "t0";

    const bindings = try allocator.alloc(types.ANFBinding, 3);
    bindings[0] = .{ .name = "t0", .value = .{ .load_param = .{ .name = "x" } } };
    bindings[1] = .{ .name = "t1", .value = .{ .call = .{ .func = func, .args = args } } };
    bindings[2] = .{ .name = "t2", .value = .{ .assert = .{ .value = "t1" } } };

    const params = try allocator.alloc(types.ANFParam, 1);
    params[0] = .{ .name = "x", .type_info = .byte_string };

    const methods = try allocator.alloc(types.ANFMethod, 1);
    methods[0] = .{ .name = "go", .params = params, .body = bindings, .is_public = true };

    return .{ .contract_name = "Alias", .properties = &.{}, .methods = methods };
}

test "F-0518: size, blake3 and slhDsaVerify are refused by stack lowering" {
    for ([_][]const u8{ "size", "blake3", "slhDsaVerify" }) |name| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try std.testing.expectError(error.InvalidBuiltin, stack_lower.lower(a, try programCalling(a, name)));
    }
}

test "F-0518 controls: len and blake3Hash still lower" {
    for ([_][]const u8{ "len", "blake3Hash" }) |name| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        _ = try stack_lower.lower(a, try programCalling(a, name));
    }
}
