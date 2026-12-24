//! F-0254 (CL-BUG-140): on .runar.py, .runar.rb, .runar.rs, .runar.move,
//! .runar.zig and .runar.go a source-level `this` is not the receiver. This
//! tier's parsers gave it the receiver's spelling, so `this.count = v` and
//! `this.arr[i]` compiled as the contract property while the other six tiers
//! refused them.
//!
//! What this proves: on each of the six surfaces the parser refuses a write, a
//! compound write, an element write and an element read through a bare `this`,
//! and accepts the same statements through the surface's own receiver and a
//! scalar read of `this.count`.
//! What it does NOT prove: anything past the parser, or the other tiers (see
//! conformance/negatives/f0254-bare-this-target-parity.test.ts).

const std = @import("std");
const types = @import("../ir/types.zig");
const parse_python = @import("../passes/parse_python.zig");
const parse_ruby = @import("../passes/parse_ruby.zig");
const parse_rust = @import("../passes/parse_rust.zig");
const parse_move = @import("../passes/parse_move.zig");
const parse_zig = @import("../passes/parse_zig.zig");
const parse_go = @import("../passes/parse_go.zig");

const Row = struct { stmt: []const u8, msg: ?[]const u8 };
const W = types.INVALID_ASSIGNMENT_TARGET;
const I = types.BARE_THIS_INDEX;

/// `before ++ stmt ++ after` is one contract.
const Surface = struct { ext: []const u8, before: []const u8, after: []const u8, rows: []const Row };

fn errorsOf(a: std.mem.Allocator, ext: []const u8, src: []const u8) []const []const u8 {
    if (std.mem.eql(u8, ext, "py")) return parse_python.parsePython(a, src, "P.runar.py").errors;
    if (std.mem.eql(u8, ext, "rb")) return parse_ruby.parseRuby(a, src, "P.runar.rb").errors;
    if (std.mem.eql(u8, ext, "rs")) return parse_rust.parseRust(a, src, "P.runar.rs").errors;
    if (std.mem.eql(u8, ext, "move")) return parse_move.parseMove(a, src, "P.runar.move").errors;
    if (std.mem.eql(u8, ext, "zig")) return parse_zig.parseZig(a, src, "P.runar.zig").errors;
    if (std.mem.eql(u8, ext, "go")) return parse_go.parseGo(a, src, "P.runar.go").errors;
    unreachable;
}

const SURFACES = [_]Surface{
    .{
        .ext = "py",
        .before =
        \\from runar import StatefulSmartContract, Bigint, FixedArray, public
        \\
        \\
        \\class P(StatefulSmartContract):
        \\    count: Bigint
        \\    arr: FixedArray[Bigint, 3] = [0, 0, 0]
        \\
        \\    def __init__(self, count: Bigint):
        \\        super().__init__(count)
        \\        self.count = count
        \\
        \\    @public
        \\    def go(self):
        \\
        ,
        .after =
        \\
        \\
        ,
        .rows = &.{
            .{ .stmt = "        this.count = self.count + 1", .msg = W },
            .{ .stmt = "        this.count += 1", .msg = W },
            .{ .stmt = "        this.arr[1] = 5", .msg = I },
            .{ .stmt = "        self.count = this.arr[1]", .msg = I },
            .{ .stmt = "        self.count = self.count + 1", .msg = null },
            .{ .stmt = "        self.count += 1", .msg = null },
            .{ .stmt = "        self.arr[1] = 5", .msg = null },
            .{ .stmt = "        self.count = self.arr[1]", .msg = null },
            .{ .stmt = "        self.count = this.count + 1", .msg = null },
        },
    },
    .{
        .ext = "rb",
        .before =
        \\require 'runar'
        \\
        \\class P < Runar::StatefulSmartContract
        \\  prop :count, Bigint
        \\  prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]
        \\
        \\  def initialize(count)
        \\    super(count)
        \\    @count = count
        \\  end
        \\
        \\  runar_public
        \\  def go
        \\
        ,
        .after =
        \\
        \\  end
        \\end
        \\
        ,
        .rows = &.{
            .{ .stmt = "    this.count = @count + 1", .msg = W },
            .{ .stmt = "    this.count += 1", .msg = W },
            .{ .stmt = "    this.arr[1] = 5", .msg = I },
            .{ .stmt = "    @count = this.arr[1]", .msg = I },
            .{ .stmt = "    @count = @count + 1", .msg = null },
            .{ .stmt = "    @count += 1", .msg = null },
            .{ .stmt = "    @arr[1] = 5", .msg = null },
            .{ .stmt = "    @count = @arr[1]", .msg = null },
            .{ .stmt = "    @count = this.count + 1", .msg = null },
        },
    },
    .{
        .ext = "rs",
        .before =
        \\use runar::prelude::*;
        \\
        \\#[runar::stateful_contract]
        \\pub struct P {
        \\    pub count: Bigint,
        \\    pub arr: [Bigint; 3],
        \\}
        \\
        \\impl P {
        \\    pub fn init(&mut self) {
        \\        self.arr = [0, 0, 0];
        \\    }
        \\
        \\    pub fn go(&mut self) {
        \\
        ,
        .after =
        \\
        \\    }
        \\}
        \\
        ,
        .rows = &.{
            .{ .stmt = "        this.count = self.count + 1;", .msg = W },
            .{ .stmt = "        this.count += 1;", .msg = W },
            .{ .stmt = "        this.arr[1] = 5;", .msg = I },
            .{ .stmt = "        self.count = this.arr[1];", .msg = I },
            .{ .stmt = "        self.count = self.count + 1;", .msg = null },
            .{ .stmt = "        self.count += 1;", .msg = null },
            .{ .stmt = "        self.arr[1] = 5;", .msg = null },
            .{ .stmt = "        self.count = self.arr[1];", .msg = null },
            .{ .stmt = "        self.count = this.count + 1;", .msg = null },
        },
    },
    .{
        .ext = "move",
        .before =
        \\module P {
        \\    use runar::types::{Bigint};
        \\
        \\    resource struct P {
        \\        count: &mut Bigint,
        \\        arr: &mut FixedArray<bigint, 3> = [0, 0, 0],
        \\    }
        \\
        \\    public fun go(contract: &mut P) {
        \\
        ,
        .after =
        \\
        \\    }
        \\}
        \\
        ,
        .rows = &.{
            .{ .stmt = "        this.count = contract.count + 1;", .msg = W },
            .{ .stmt = "        this.count += 1;", .msg = W },
            .{ .stmt = "        this.arr[1] = 5;", .msg = I },
            .{ .stmt = "        contract.count = this.arr[1];", .msg = I },
            .{ .stmt = "        contract.count = contract.count + 1;", .msg = null },
            .{ .stmt = "        contract.count += 1;", .msg = null },
            .{ .stmt = "        contract.arr[1] = 5;", .msg = null },
            .{ .stmt = "        contract.count = contract.arr[1];", .msg = null },
            .{ .stmt = "        contract.count = this.count + 1;", .msg = null },
        },
    },
    .{
        .ext = "zig",
        .before =
        \\const runar = @import("runar");
        \\
        \\pub const P = struct {
        \\    pub const Contract = runar.StatefulSmartContract;
        \\
        \\    count: i64,
        \\    arr: [3]i64 = .{ 0, 0, 0 },
        \\
        \\    pub fn init(count: i64) P {
        \\        return .{ .count = count };
        \\    }
        \\
        \\    pub fn go(self: *P) void {
        \\
        ,
        .after =
        \\
        \\    }
        \\};
        \\
        ,
        .rows = &.{
            .{ .stmt = "        this.count = self.count + 1;", .msg = W },
            .{ .stmt = "        this.count += 1;", .msg = W },
            .{ .stmt = "        this.arr[1] = 5;", .msg = I },
            .{ .stmt = "        self.count = this.arr[1];", .msg = I },
            .{ .stmt = "        self.count = self.count + 1;", .msg = null },
            .{ .stmt = "        self.count += 1;", .msg = null },
            .{ .stmt = "        self.arr[1] = 5;", .msg = null },
            .{ .stmt = "        self.count = self.arr[1];", .msg = null },
            .{ .stmt = "        self.count = this.count + 1;", .msg = null },
        },
    },
    .{
        .ext = "go",
        .before =
        \\package contract
        \\
        \\import runar "github.com/icellan/runar/packages/runar-go"
        \\
        \\type P struct {
        \\    runar.StatefulSmartContract
        \\    Count runar.Bigint
        \\    Arr   [3]runar.Bigint
        \\}
        \\
        \\func (c *P) init() {
        \\    c.Arr = [3]runar.Bigint{0, 0, 0}
        \\}
        \\
        \\func (c *P) Go() {
        \\
        ,
        .after =
        \\
        \\}
        \\
        ,
        .rows = &.{
            .{ .stmt = "    this.Count = c.Count + 1", .msg = W },
            .{ .stmt = "    this.Count += 1", .msg = W },
            .{ .stmt = "    this.Arr[1] = 5", .msg = I },
            .{ .stmt = "    c.Count = this.Arr[1]", .msg = I },
            .{ .stmt = "    c.Count = c.Count + 1", .msg = null },
            .{ .stmt = "    c.Count += 1", .msg = null },
            .{ .stmt = "    c.Arr[1] = 5", .msg = null },
            .{ .stmt = "    c.Count = c.Arr[1]", .msg = null },
            .{ .stmt = "    c.Count = this.Count + 1", .msg = null },
        },
    },
};

test "F-0254: a bare this is not a writable or indexable receiver" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (SURFACES) |s| {
        for (s.rows) |row| {
            const src = try std.mem.concat(a, u8, &.{ s.before, row.stmt, s.after });
            const errs = errorsOf(a, s.ext, src);
            const ok = if (row.msg) |m| blk: {
                for (errs) |e| {
                    if (std.mem.indexOf(u8, e, m) != null) break :blk true;
                }
                break :blk false;
            } else errs.len == 0;
            if (!ok) {
                std.debug.print("F-0254: .runar.{s} `{s}`: {d} parser errors\n", .{ s.ext, row.stmt, errs.len });
                for (errs) |e| std.debug.print("  {s}\n", .{e});
                return error.TestUnexpectedResult;
            }
        }
    }
}
