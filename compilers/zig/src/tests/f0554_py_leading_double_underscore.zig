//! F-0554 (CL-BUG-191): the .runar.py name conversion keeps the empty first
//! part of a non-dunder `__name`, as the other six tiers do, so `__x`
//! converts to `X`, not `x`.
//!
//! The defect: parse_python.zig's snake->camel loop skipped every empty part,
//! so the first NON-empty part became the head: `__x` -> `x`, where ts, go,
//! rust, python, ruby and java give `X` (they write `parts[0]`, empty here,
//! then capitalise the rest). Names therefore collided differently in this
//! tier alone: PyDunderX (`__x` and `X` in one method) compiled in Zig to
//! `7c8b7c007b7c9c77` while the six peers refuse "identifier collision: 'X'
//! and '__x' both convert to 'X'", and PyDunderBuiltin (`__sha256(a)`)
//! compiled to `a80087` as a call to sha256 where the peers refuse the
//! unknown function 'Sha256'.
//!
//! What this proves: parsing PyDunderX reports the collision; in PyDunderX2
//! (no collision) the local `__x` is named `X`, as in the peers' ABI/IR.
//! What it does NOT prove: names that are dunders (`__x__`), which are kept
//! verbatim and are unchanged. The 7-tier shape is
//! conformance/negatives/f0554-py-leading-double-underscore-parity.test.ts.

const std = @import("std");
const parse_python = @import("../passes/parse_python.zig");

fn src(work: std.mem.Allocator, body: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\from runar import SmartContract, Bigint, public, assert_
        \\
        \\class PyDunderX(SmartContract):
        \\    k: Bigint
        \\
        \\    def __init__(self, k: Bigint):
        \\        super().__init__(k)
        \\        self.k = k
        \\
        \\    @public
        \\    def unlock(self, a: Bigint, b: Bigint):
        \\{s}
        \\        assert_(__x == self.k)
        \\
    , .{body});
}

test "F-0554: PyDunderX, `__x` and `X` in one method, is refused as an identifier collision" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const r = parse_python.parsePython(work, try src(work, "        __x: Bigint = a + 1\n        X: Bigint = b"), "PyDunderX.runar.py");
    var n: usize = 0;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "identifier collision") != null and
            std.mem.indexOf(u8, e, "both convert to 'X'") != null) n += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), n);
}

test "F-0554: with no collision, the local `__x` is named `X`" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const r = parse_python.parsePython(work, try src(work, "        __x: Bigint = a + 1"), "PyDunderX.runar.py");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    var found = false;
    for (r.contract.?.methods) |m| {
        if (!std.mem.eql(u8, m.name, "unlock")) continue;
        for (m.body) |stmt| {
            const name: ?[]const u8 = switch (stmt) {
                .let_decl => |d| d.name,
                .const_decl => |d| d.name,
                else => null,
            };
            if (name) |nm| {
                try std.testing.expectEqualStrings("X", nm);
                found = true;
            }
        }
    }
    try std.testing.expect(found);
}
