//! F-0027 — the branch lift must not drop a LOCAL reassigned inside a lifted arm.
//!
//! `liftBranchUpdateProps` flattens an if/else chain whose arms each end in a
//! property write, copying every arm's prefix bindings under FRESH temp names.
//! A local reassigned inside an arm (`k = p + 5n`) is a prefix binding named
//! `k`; once renamed it no longer rebinds `k`, and the `if` the lift replaces
//! declared no results, so code after the chain read the pre-branch value on
//! every path (a guard bypass in `step`, an unspendable `step2`).
//!
//! The fix refuses to lift an arm whose prefix binds anything but a compiler
//! temp, so the `if` survives and merges the local like any other.
//!
//! What this proves: in this tier's ANF, each method below still carries a
//! binding NAMED after its reassigned local inside an arm of a surviving `if`
//! (before the fix there was none: the rebind had become an anonymous temp),
//! and a chain with no such rebind is still lifted.
//! What it does NOT prove: that the script executes correctly. That is
//! packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
//! for the TS tier, with cross-tier byte identity carrying it here.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const typecheck = @import("../passes/typecheck.zig");
const expand_fixed_arrays = @import("../passes/expand_fixed_arrays.zig");
const anf_lower = @import("../passes/anf_lower.zig");
const types = @import("../ir/types.zig");

const LIFT3 =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\
    \\export class Lift3 extends StatefulSmartContract {
    \\  a: bigint;
    \\  constructor(a: bigint) { super(a); this.a = a; }
    \\
    \\  public step(c: bigint, p: bigint, want: bigint) {
    \\    let k = p;
    \\    if (c === 0n) {
    \\      k = p + 5n;
    \\      this.a = 1n;
    \\    } else {
    \\      this.a = 2n;
    \\    }
    \\    assert(k === want);
    \\  }
    \\
    \\  public step2(c: bigint) {
    \\    let ok = false;
    \\    if (c === 0n) {
    \\      ok = true;
    \\      this.a = 1n;
    \\    } else {
    \\      ok = true;
    \\      this.a = 2n;
    \\    }
    \\    assert(ok);
    \\  }
    \\
    \\  public step3(c: bigint, p: bigint, want: bigint) {
    \\    let k = p;
    \\    if (c === 0n) {
    \\      this.a = 1n;
    \\    } else {
    \\      k = p + 7n;
    \\      if (c === 1n) {
    \\        this.a = 2n;
    \\      } else {
    \\        this.a = 3n;
    \\      }
    \\    }
    \\    assert(k === want);
    \\  }
    \\
    \\  public step4(c: bigint, p: bigint, want: bigint) {
    \\    let k = p;
    \\    if (c === 0n) {
    \\      this.a = 1n;
    \\    } else if (c === 1n) {
    \\      k = p + 7n;
    \\      this.a = 2n;
    \\    } else {
    \\      this.a = 3n;
    \\    }
    \\    assert(k === want);
    \\  }
    \\
    \\  public pure(c: bigint) {
    \\    if (c === 0n) {
    \\      this.a = 1n;
    \\    } else {
    \\      this.a = 2n;
    \\    }
    \\  }
    \\}
;

fn lower(alloc: std.mem.Allocator) !types.ANFProgram {
    const parsed = parse_ts.parseTs(alloc, LIFT3, "Lift3.runar.ts");
    if (parsed.errors.len > 0) return error.ParseFailed;
    const contract = parsed.contract orelse return error.ParseFailed;
    const val = try validate.validate(alloc, contract);
    if (val.errors.len > 0) return error.ValidateFailed;
    const tc = try typecheck.typeCheck(alloc, contract);
    if (tc.errors.len > 0) return error.TypeCheckFailed;
    const expanded = try expand_fixed_arrays.expand(alloc, contract);
    if (expanded.errors.len > 0) return error.ExpandFailed;
    return try anf_lower.lowerToANF(alloc, expanded.contract);
}

fn body(program: types.ANFProgram, method: []const u8) ![]const types.ANFBinding {
    for (program.methods) |m| {
        if (std.mem.eql(u8, m.name, method)) return m.bindings;
    }
    return error.MethodNotFound;
}

/// Whether any `if` arm in `bindings` (at any depth) holds a binding called `name`.
fn armBinds(bindings: []const types.ANFBinding, name: []const u8, in_arm: bool) bool {
    for (bindings) |b| {
        if (in_arm and std.mem.eql(u8, b.name, name)) return true;
        switch (b.value) {
            .@"if" => |iff| {
                if (armBinds(iff.then, name, true) or armBinds(iff.@"else", name, true)) return true;
            },
            else => {},
        }
    }
    return false;
}

test "F-0027: the branch lift keeps a local reassigned in an arm" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const program = try lower(alloc);
    const cases = [_][2][]const u8{
        .{ "step", "k" },
        .{ "step2", "ok" },
        .{ "step3", "k" },
        .{ "step4", "k" },
    };
    for (cases) |c| {
        // No `if` arm rebinding the local means the lift renamed the
        // reassignment to a temp: code after the chain reads the stale value.
        try std.testing.expect(armBinds(try body(program, c[0]), c[1], false));
    }
}

test "F-0027: the branch lift still fires without a local rebind" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const program = try lower(alloc);
    const pure = try body(program, "pure");
    var lifted = false;
    for (pure) |b| {
        const up = switch (b.value) {
            .update_prop => |u| u,
            else => continue,
        };
        for (pure) |c| {
            if (!std.mem.eql(u8, c.name, up.value)) continue;
            if (c.value == .@"if") lifted = true;
        }
    }
    try std.testing.expect(lifted);
}
