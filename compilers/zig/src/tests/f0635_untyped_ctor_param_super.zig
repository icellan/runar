//! F-0635 (CL-BUG-406): on a non-Zig surface, one untyped constructor
//! parameter no longer switches validation into Zig constructor mode, so a
//! constructor without super() is refused, as in the six other tiers.
//!
//! The defect: validate.zig decided Zig constructor mode from "some parameter
//! has no spelled type" even when the source format was known. The audit
//! probe PyNoSuper (`def __init__(self, a: Bigint, b):`, no super call)
//! compiled in Zig to `0000939c`; ts, go, python, ruby and java refuse it
//! with "constructor must call super() as its first statement" (rust adds a
//! type-annotation error). The Ruby spelling `def initialize(x)` with no
//! super, where `x` names no property and so stays untyped, compiled the same
//! way (`009c`).
//!
//! What this proves: `validateForFormat` with the source's own format reports
//! "constructor must call super()" for both probes; the PyNoSuper constructor
//! with super() draws no such error.
//! What it does NOT prove: the format-less `validate` entry point (it keeps
//! the parameter-annotation guess for callers that do not know the format);
//! whether an untyped .runar.py constructor parameter WITH super() should be
//! refused (ts and rust refuse it, go/python/ruby/java/zig accept: a separate
//! cross-tier split, not addressed). The 7-tier shape is
//! conformance/negatives/f0635-untyped-ctor-param-super-parity.test.ts.

const std = @import("std");
const parse_python = @import("../passes/parse_python.zig");
const parse_ruby = @import("../passes/parse_ruby.zig");
const validate = @import("../passes/validate.zig");

const MSG = "constructor must call super()";

const PY_NO_SUPER =
    \\from runar import SmartContract, Bigint, public, assert_
    \\
    \\class PyNoSuper(SmartContract):
    \\    a: Bigint
    \\    b: Bigint
    \\
    \\    def __init__(self, a: Bigint, b):
    \\        self.a = a
    \\        self.b = b
    \\
    \\    @public
    \\    def unlock(self, x: Bigint):
    \\        assert_(x == self.a + self.b)
    \\
;

const PY_WITH_SUPER =
    \\from runar import SmartContract, Bigint, public, assert_
    \\
    \\class PyNoSuper(SmartContract):
    \\    a: Bigint
    \\    b: Bigint
    \\
    \\    def __init__(self, a: Bigint, b: Bigint):
    \\        super().__init__(a, b)
    \\        self.a = a
    \\        self.b = b
    \\
    \\    @public
    \\    def unlock(self, x: Bigint):
    \\        assert_(x == self.a + self.b)
    \\
;

const RB_NO_SUPER =
    \\require 'runar'
    \\
    \\class RbNoSuper < Runar::SmartContract
    \\  prop :a, Bigint
    \\
    \\  def initialize(x)
    \\    @a = x
    \\  end
    \\
    \\  runar_public y: Bigint
    \\  def unlock(y)
    \\    assert y == @a
    \\  end
    \\end
    \\
;

fn superErrors(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) !usize {
    const r = if (comptime std.mem.eql(u8, ext, "rb"))
        parse_ruby.parseRuby(work, src, "RbNoSuper.runar.rb")
    else
        parse_python.parsePython(work, src, "PyNoSuper.runar.py");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0635: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validateForFormat(work, r.contract.?, ext);
    var n: usize = 0;
    for (res.errors) |d| {
        if (std.mem.indexOf(u8, d.message, MSG) != null) n += 1;
    }
    return n;
}

test "F-0635: PyNoSuper (one untyped constructor parameter, no super()) is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try superErrors(arena.allocator(), "py", PY_NO_SUPER));
}

test "F-0635: a Ruby constructor with an untyped non-property parameter and no super() is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try superErrors(arena.allocator(), "rb", RB_NO_SUPER));
}

test "F-0635 control: the PyNoSuper constructor with super() draws no super() error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 0), try superErrors(arena.allocator(), "py", PY_WITH_SUPER));
}
