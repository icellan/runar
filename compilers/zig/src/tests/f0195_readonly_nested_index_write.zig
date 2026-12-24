//! F-0195 (CL-BUG-183): a write to an element of a READONLY nested
//! FixedArray (`self.grid[0][1] = v`) outside the constructor is refused.
//!
//! The defect: every surface parser stores an index assignment's base
//! property name in `Assign.target` only for a single index
//! (`this.arr[i] = v`); for a nested one the object of the outer index is
//! itself an index, so `target` is "unknown". `validate.zig`'s readonly-write
//! rule keyed off `target`, so a write to a readonly, initialised grid passed
//! it: the audit probe ZigGridRo (and its .runar.ts twin TsGridRo) compiled in
//! this tier while the other six refuse it with "cannot assign to readonly
//! property 'grid'". The rule now resolves the root of `index_target`.
//!
//! What this proves: ZigGridRo (`=` and `+=`) and TsGridRo are refused with
//! the rule's sentence naming `grid`; the same write to a mutable grid, and a
//! readonly grid that is only read, draw no readonly diagnostic.
//! What it does NOT prove: anything past the validator (see
//! conformance/negatives/f0195-readonly-nested-index-write-parity.test.ts), or
//! the related state-continuation issue DYN-25.

const std = @import("std");
const parse_zig = @import("../passes/parse_zig.zig");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const validate = @import("../passes/validate.zig");

const GRID_RO = "cannot assign to readonly property 'grid' outside the constructor";

fn diagnostics(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) ![]const []const u8 {
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    const r = if (comptime std.mem.eql(u8, ext, "zig"))
        parse_zig.parseZig(work, src, "T.runar.zig")
    else if (comptime std.mem.eql(u8, ext, "sol"))
        parse_sol.parseSol(work, src, "T.runar.sol")
    else
        parse_ts.parseTs(work, src, "T.runar.ts");
    for (r.errors) |e| try out.append(work, e);
    if (r.contract) |c| {
        const res = try validate.validateForFormat(work, c, ext);
        for (res.errors) |d| try out.append(work, d.message);
    }
    return out.items;
}

fn expectRefused(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8, msg: []const u8) !void {
    const ds = try diagnostics(work, ext, src);
    for (ds) |d| {
        if (std.mem.indexOf(u8, d, msg) != null) return;
    }
    std.debug.print("F-0195: not refused with `{s}`; {d} diagnostics\n{s}\n", .{ msg, ds.len, src });
    for (ds) |d| std.debug.print("  {s}\n", .{d});
    return error.TestUnexpectedResult;
}

fn expectNoReadonlyError(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) !void {
    const ds = try diagnostics(work, ext, src);
    for (ds) |d| {
        if (std.mem.indexOf(u8, d, "readonly") != null) {
            std.debug.print("F-0195 control refused: {s}\n{s}\n", .{ d, src });
            return error.TestUnexpectedResult;
        }
    }
}

fn zigGrid(work: std.mem.Allocator, field_type: []const u8, write: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\const runar = @import("runar");
        \\pub const ZigGridRo = struct {{
        \\    pub const Contract = runar.StatefulSmartContract;
        \\    count: i64 = 0,
        \\    grid: {s} = .{{ .{{ 0, 0 }}, .{{ 0, 0 }} }},
        \\    pub fn set(self: *ZigGridRo, v: i64) void {{
        \\        {s}
        \\        self.count = self.count + 1;
        \\        runar.assert(v > 0);
        \\    }}
        \\}};
        \\
    , .{ field_type, write });
}

test "F-0195: a nested index write to a readonly FixedArray is refused" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // Audit probe ZigGridRo, verbatim apart from the template.
    try expectRefused(work, "zig", try zigGrid(work, "runar.Readonly([2][2]i64)", "self.grid[0][1] = v;"), GRID_RO);
    try expectRefused(work, "zig", try zigGrid(work, "runar.Readonly([2][2]i64)", "self.grid[0][1] += v;"), GRID_RO);
    // Audit probe TsGridRo.
    try expectRefused(work, "ts",
        \\import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';
        \\class TsGridRo extends StatefulSmartContract {
        \\  count: bigint = 0n;
        \\  readonly grid: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];
        \\  constructor() { super(); }
        \\  public set(v: bigint) { this.grid[0][1] = v; this.count = this.count + 1n; assert(v > 0n); }
        \\}
        \\
    , GRID_RO);
}

test "F-0195 controls: a mutable grid, and a readonly grid that is only read" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectNoReadonlyError(work, "zig", try zigGrid(work, "[2][2]i64", "self.grid[0][1] = v;"));
    try expectNoReadonlyError(work, "zig", try zigGrid(work, "runar.Readonly([2][2]i64)", "runar.assert(self.grid[0][1] == 0);"));
}

fn solGrid(work: std.mem.Allocator, modifier: []const u8, stmt: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\pragma runar ^0.1.0;
        \\contract SolGridRoBare is StatefulSmartContract {{
        \\    bigint count = 0;
        \\    bigint[2][2] {s} grid = [[0, 0], [0, 0]];
        \\    constructor() {{}}
        \\    function set(bigint v) public {{
        \\        {s}
        \\        this.count = this.count + 1;
        \\        require(v > 0);
        \\    }}
        \\}}
        \\
    , .{ modifier, stmt });
}

// Round 2 (review): Solidity writes a property element bare
// (`grid[0][1] = v`). parse_sol rewrites the root of `index_target` to
// `this.grid` but leaves `target_is_property` false, so the rule, gated on
// that flag, let the write to an `immutable` grid through (stale Zig compiled
// it; the six other tiers refuse it). The rule now also keys off a property
// root of the index chain.
test "F-0195 round 2: a bare Solidity write to an immutable nested grid is refused" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefused(work, "sol", try solGrid(work, "immutable", "grid[0][1] = v;"), GRID_RO);
    try expectRefused(work, "sol", try solGrid(work, "immutable", "grid[0][1] += v;"), GRID_RO);
    try expectRefused(work, "sol", try solGrid(work, "immutable", "this.grid[0][1] = v;"), GRID_RO);
    // Controls: the same bare write to a mutable grid.
    try expectNoReadonlyError(work, "sol", try solGrid(work, "", "grid[0][1] = v;"));
    try expectNoReadonlyError(work, "sol", try solGrid(work, "", "grid[0][1] += v;"));
}
