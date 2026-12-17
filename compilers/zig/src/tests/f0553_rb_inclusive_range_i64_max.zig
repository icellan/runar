//! F-0553 (CL-BUG-187): a Ruby inclusive range ending at i64 max is refused
//! with a diagnostic instead of aborting the compiler.
//!
//! The defect: parse_ruby.zig converts an ascending inclusive range's end to
//! an exclusive bound with `bound = v + 1`, unchecked, so `for i in
//! 0..9223372036854775807` overflowed and the compiler died with "panic:
//! integer overflow" (exit 134). The six other tiers refuse that loop with
//! "For loop unrolls to 9223372036854775808 iterations, exceeding the maximum
//! loop count of 10000."
//!
//! What this proves: the audit probe RbOver parses to that exact sentence; a
//! two-iteration range ending at i64 max (`9223372036854775806..
//! 9223372036854775807`) is refused with this tier's range sentence for the
//! exclusive endpoint, 2^63; an ordinary inclusive range parses cleanly.
//! Before the fix the first two cases aborted the test process.
//! What it does NOT prove: the two-iteration range compiling (the six other
//! tiers compile it; this tier's loop model counts in an i64, so it stays a
//! refusal). The 7-tier shape is
//! conformance/negatives/f0553-rb-inclusive-range-i64-max-parity.test.ts.

const std = @import("std");
const parse_ruby = @import("../passes/parse_ruby.zig");

const COUNT = "For loop unrolls to 9223372036854775808 iterations, exceeding the maximum loop count of 10000.";
const RANGE = "For loop endpoint 9223372036854775808 does not fit in a 64-bit signed integer; the unrolled loop cannot represent it";

fn src(work: std.mem.Allocator, range: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\require 'runar'
        \\
        \\class RbOver < Runar::SmartContract
        \\  prop :k, Bigint
        \\
        \\  def initialize(k)
        \\    super(k)
        \\    @k = k
        \\  end
        \\
        \\  runar_public a: Bigint
        \\  def unlock(a)
        \\    s = 0
        \\    for i in {s}
        \\      s = s + 1
        \\    end
        \\    assert s + a == @k
        \\  end
        \\end
        \\
    , .{range});
}

fn countWith(work: std.mem.Allocator, range: []const u8, msg: []const u8) !usize {
    const r = parse_ruby.parseRuby(work, try src(work, range), "RbOver.runar.rb");
    var n: usize = 0;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, msg) != null) n += 1;
    }
    return n;
}

test "F-0553: RbOver (0..9223372036854775807) is refused with the peers' loop-count sentence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try countWith(arena.allocator(), "0..9223372036854775807", COUNT));
}

test "F-0553: a short inclusive range ending at i64 max is refused for its range" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try countWith(arena.allocator(), "9223372036854775806..9223372036854775807", RANGE));
}

test "F-0553 control: an ordinary inclusive range parses with no error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parse_ruby.parseRuby(arena.allocator(), try src(arena.allocator(), "0..5"), "RbOver.runar.rb");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}
