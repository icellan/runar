//! F-0776: a constructor that does not start with `super(...)` is refused.
//!
//! The defect: the .runar.{ts,py,rb,java} parsers collected the arguments of
//! `super` from wherever the call stood, so validation could not see its place,
//! and it did not look at a constructor without parameters at all.
//! ts, go, rust, python, ruby and java refuse both with "constructor must call
//! super() as its first statement".
//!
//! Proves: this tier reports that error on the four surfaces, and not once
//! `super` comes first. The 7-tier shape is the N560..N564 fixtures of
//! conformance/negatives.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_python = @import("../passes/parse_python.zig");
const parse_ruby = @import("../passes/parse_ruby.zig");
const parse_java = @import("../passes/parse_java.zig");
const validate = @import("../passes/validate.zig");

const MSG = "constructor must call super() as its first statement";

const TS_LATE =
    \\import { SmartContract, assert } from 'runar-lang';
    \\class C extends SmartContract {
    \\  readonly y: bigint;
    \\  constructor(y: bigint) { this.y = y; super(y); }
    \\  public unlock(x: bigint) { assert(x === this.y); }
    \\}
    \\
;

const TS_FIRST =
    \\import { SmartContract, assert } from 'runar-lang';
    \\class C extends SmartContract {
    \\  readonly y: bigint;
    \\  constructor(y: bigint) { super(y); this.y = y; }
    \\  public unlock(x: bigint) { assert(x === this.y); }
    \\}
    \\
;

const PY_LATE =
    \\from runar import SmartContract, Bigint, public, assert_
    \\
    \\class C(SmartContract):
    \\    y: Bigint
    \\    def __init__(self, y: Bigint):
    \\        self.y = y
    \\        super().__init__(y)
    \\    @public
    \\    def unlock(self, x: Bigint):
    \\        assert_(x == self.y)
    \\
;

const PY_FIRST =
    \\from runar import SmartContract, Bigint, public, assert_
    \\
    \\class C(SmartContract):
    \\    y: Bigint
    \\    def __init__(self, y: Bigint):
    \\        super().__init__(y)
    \\        self.y = y
    \\    @public
    \\    def unlock(self, x: Bigint):
    \\        assert_(x == self.y)
    \\
;

const RB_LATE =
    \\require 'runar'
    \\
    \\class C < Runar::SmartContract
    \\  prop :y, Bigint
    \\
    \\  def initialize(y)
    \\    @y = y
    \\    super(y)
    \\  end
    \\
    \\  runar_public x: Bigint
    \\  def unlock(x)
    \\    assert x == @y
    \\  end
    \\end
    \\
;

const RB_FIRST =
    \\require 'runar'
    \\
    \\class C < Runar::SmartContract
    \\  prop :y, Bigint
    \\
    \\  def initialize(y)
    \\    super(y)
    \\    @y = y
    \\  end
    \\
    \\  runar_public x: Bigint
    \\  def unlock(x)
    \\    assert x == @y
    \\  end
    \\end
    \\
;

const JAVA_LATE =
    \\package contracts;
    \\
    \\import runar.lang.SmartContract;
    \\import runar.lang.annotations.Public;
    \\import runar.lang.annotations.Readonly;
    \\import runar.lang.types.Bigint;
    \\import runar.lang.types.PubKey;
    \\import runar.lang.types.Sig;
    \\import static runar.lang.Builtins.*;
    \\
    \\class C extends SmartContract {
    \\    @Readonly Bigint y;
    \\
    \\    C(Bigint y) {
    \\        this.y = y;
    \\        super(y);
    \\    }
    \\
    \\    @Public
    \\    void unlock(Bigint x, Sig s, PubKey p) {
    \\        assertThat(x.eq(this.y));
    \\    }
    \\}
    \\
;

const JAVA_FIRST =
    \\package contracts;
    \\
    \\import runar.lang.SmartContract;
    \\import runar.lang.annotations.Public;
    \\import runar.lang.annotations.Readonly;
    \\import runar.lang.types.Bigint;
    \\import runar.lang.types.PubKey;
    \\import runar.lang.types.Sig;
    \\import static runar.lang.Builtins.*;
    \\
    \\class C extends SmartContract {
    \\    @Readonly Bigint y;
    \\
    \\    C(Bigint y) {
    \\        super(y);
    \\        this.y = y;
    \\    }
    \\
    \\    @Public
    \\    void unlock(Bigint x, Sig s, PubKey p) {
    \\        assertThat(x.eq(this.y));
    \\    }
    \\}
    \\
;

const TS_NO_PARAM =
    \\import { SmartContract, assert } from 'runar-lang';
    \\class C extends SmartContract {
    \\  constructor() { }
    \\  public unlock(x: bigint) { assert(x === 1n); }
    \\}
    \\
;

fn superErrors(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) !usize {
    const name = "C.runar." ++ ext;
    const r = if (comptime std.mem.eql(u8, ext, "ts"))
        parse_ts.parseTs(work, src, name)
    else if (comptime std.mem.eql(u8, ext, "py"))
        parse_python.parsePython(work, src, name)
    else if (comptime std.mem.eql(u8, ext, "rb"))
        parse_ruby.parseRuby(work, src, name)
    else
        parse_java.parseJava(work, src, name);
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0776: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validateForFormat(work, r.contract.?, ext);
    var n: usize = 0;
    for (res.errors) |d| {
        if (std.mem.eql(u8, d.message, MSG)) n += 1;
    }
    return n;
}

test "F-0776: super() after another statement is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqual(@as(usize, 1), try superErrors(a, "ts", TS_LATE));
    try std.testing.expectEqual(@as(usize, 1), try superErrors(a, "py", PY_LATE));
    try std.testing.expectEqual(@as(usize, 1), try superErrors(a, "rb", RB_LATE));
    try std.testing.expectEqual(@as(usize, 1), try superErrors(a, "java", JAVA_LATE));
}

test "F-0776: a constructor without parameters still needs super()" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try superErrors(arena.allocator(), "ts", TS_NO_PARAM));
}

test "F-0776 control: super() first draws no error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqual(@as(usize, 0), try superErrors(a, "ts", TS_FIRST));
    try std.testing.expectEqual(@as(usize, 0), try superErrors(a, "py", PY_FIRST));
    try std.testing.expectEqual(@as(usize, 0), try superErrors(a, "rb", RB_FIRST));
    try std.testing.expectEqual(@as(usize, 0), try superErrors(a, "java", JAVA_FIRST));
}
