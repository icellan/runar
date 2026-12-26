//! F-0466 (CL-BUG-404): only a surface parser decides that `self` is the
//! contract; it then names the receiver `this`. The type checker, the
//! validator and ANF lowering used to take any `self` for the contract, so on
//! .runar.ts `self.h(x)` with an undeclared `self` ran the contract's method,
//! and `this.bump(self)` with a local `self` compiled to a script that passed
//! the contract marker instead of the local. The .runar.rb parser turned
//! `self.count = x` into `@count = x`, and the .runar.py parser turned a bare
//! `self` into `this`.
//!
//! `self` as a declared name: .runar.rb reads an ordinary name, as the six other
//! tiers do (it was refused); .runar.py and .runar.rs refuse it (.rs took a
//! local, a loop variable, a property and a method, and any other keyword).
//!
//! What this proves: `self` calls and bare `self` values are refused on .ts,
//! .rb, .py and .zig; a local named `self` compiles to the script of the same
//! program with another name; `self.m()` on .zig still calls the method.
//! What it does not prove: the other tiers and surfaces
//! (conformance/negatives/f0466-self-not-receiver-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const typecheck = @import("../passes/typecheck.zig");

const TS_HEAD =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\class P extends StatefulSmartContract {
    \\  count: bigint;
    \\  constructor(count: bigint) { super(count); this.count = count; }
    \\  private bump(a: bigint): void { this.count = a; }
    \\  public go(x: bigint): void {
;
const TS_TAIL = "\n  }\n}\n";

const RB_HEAD =
    \\require 'runar'
    \\
    \\class P < Runar::StatefulSmartContract
    \\  prop :count, Bigint
    \\
    \\  def initialize(count)
    \\    super(count)
    \\    @count = count
    \\  end
    \\
    \\  runar_public x: Bigint
    \\  def go(x)
    \\
;
const RB_TAIL = "\n  end\nend\n";

const RS_HEAD =
    \\#[runar::stateful_contract]
    \\pub struct P {
    \\    pub count: Bigint,
    \\}
    \\
    \\impl P {
    \\    pub fn go(&mut self, x: Bigint) {
    \\
;
const RS_TAIL = "\n    }\n}\n";

const PY_HEAD =
    \\from runar import StatefulSmartContract, Bigint, public
    \\
    \\class P(StatefulSmartContract):
    \\    count: Bigint
    \\
    \\    def __init__(self, count: Bigint):
    \\        super().__init__(count)
    \\        self.count = count
    \\
    \\    @public
    \\    def go(self, x: Bigint):
    \\
;

const ZIG_HEAD =
    \\const runar = @import("runar");
    \\pub const P = struct {
    \\    pub const Contract = runar.StatefulSmartContract;
    \\    count: i64 = 0,
    \\    pub fn init(count: i64) P { return .{ .count = count }; }
    \\    fn bump(self: *P, a: i64) void { self.count = a; }
    \\    pub fn go(self: *P, x: i64) void {
;
const ZIG_TAIL = "\n    }\n};\n";

fn accepted(work: std.mem.Allocator, file: []const u8, src: []const u8) !bool {
    const p = compiler_api.parseSource(work, src, file);
    if (p.errors.len != 0) return false;
    const r = try typecheck.typeCheck(work, p.contract orelse return false);
    return r.errors.len == 0;
}

test "F-0466: self is not the contract unless the surface says so" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for ([_][2][]const u8{
        .{ "P.runar.ts", TS_HEAD ++ "self.bump(x);" ++ TS_TAIL },
        .{ "P.runar.ts", TS_HEAD ++ "self.addOutput(1000n, x);" ++ TS_TAIL },
        .{ "P.runar.ts", TS_HEAD ++ "const self: bigint = 1n; self.bump(x);" ++ TS_TAIL },
        .{ "P.runar.ts", TS_HEAD ++ "const y = self; this.count = x;" ++ TS_TAIL },
        .{ "P.runar.rb", RB_HEAD ++ "    self.count = x" ++ RB_TAIL },
        .{ "P.runar.rb", RB_HEAD ++ "    self.count += x" ++ RB_TAIL },
        .{ "P.runar.rb", RB_HEAD ++ "    self.add_output(1000, x)" ++ RB_TAIL },
        .{ "P.runar.py", PY_HEAD ++ "        y = self\n        self.count = x\n" },
        .{ "P.runar.zig", ZIG_HEAD ++ "const y = self; self.count = x;" ++ ZIG_TAIL },
        .{ "P.runar.py", PY_HEAD ++ "        self = x\n        self.count = x\n" },
        .{ "P.runar.py", PY_HEAD ++ "        self: Bigint = x\n        self.count = x\n" },
        .{ "P.runar.py", PY_HEAD ++ "        for self in range(3):\n            self.count = x\n" },
        .{ "P.runar.rs", RS_HEAD ++ "let self = x; self.count = x;" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "let mut self = x; self.count = x;" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "for self in 0..3 { self.count = x; }" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "self.count = x; } fn self(&self, a: Bigint) { assert!(a > 0);" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "self.count = x; } fn let(&self, a: Bigint) { assert!(a > 0);" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "let if = x; self.count = x;" ++ RS_TAIL },
        .{ "P.runar.rs", "#[runar::stateful_contract]\npub struct P { pub self: Bigint, }\nimpl P { pub fn go(&mut self, x: Bigint) { self.self = x; } }\n" },
    }) |c| {
        if (try accepted(work, c[0], c[1])) {
            std.debug.print("accepted:\n{s}\n", .{c[1]});
            return error.TestUnexpectedResult;
        }
    }
    for ([_][2][]const u8{
        .{ "P.runar.rb", RB_HEAD ++ "    @count = x" ++ RB_TAIL },
        .{ "P.runar.py", PY_HEAD ++ "        self.count = x\n" },
        .{ "P.runar.zig", ZIG_HEAD ++ "self.bump(x);" ++ ZIG_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "let q = x; self.count = q;" ++ RS_TAIL },
        .{ "P.runar.rs", RS_HEAD ++ "self.count = x; } fn h(&self, a: Bigint) { assert!(a > 0);" ++ RS_TAIL },
    }) |c| try std.testing.expect(try accepted(work, c[0], c[1]));
}

test "F-0466: a local named self is that local" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for ([_][3][]const u8{
        .{
            "P.runar.ts",
            TS_HEAD ++ "let self: bigint = x; self++; this.bump(self);" ++ TS_TAIL,
            TS_HEAD ++ "let q: bigint = x; q++; this.bump(q);" ++ TS_TAIL,
        },
        .{
            "P.runar.rb",
            RB_HEAD ++ "    self = x\n    self += 1\n    @count = self" ++ RB_TAIL,
            RB_HEAD ++ "    q = x\n    q += 1\n    @count = q" ++ RB_TAIL,
        },
    }) |c| {
        const got = try compiler_api.compileSourceToHex(work, c[1], c[0]);
        const want = try compiler_api.compileSourceToHex(work, c[2], c[0]);
        try std.testing.expectEqualStrings(want, got);
    }
}
