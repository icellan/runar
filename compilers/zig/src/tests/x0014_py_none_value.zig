//! X-0014: `None` used as a VALUE in a .runar.py contract is refused with the
//! shared text. This tier (like the other six) mapped the name `None` to the
//! bigint literal 0 (parse_python.zig), so `fee = None; assert_(paid >= fee)`
//! compiled as `paid >= 0` (hex 00a2, identical to `fee = 0`) and
//! `paid == None` as `paid == 0`.
//!
//! What this proves: the Zig Python-format parser refuses each value-position
//! shape (assignment, typed local, argument, return, comparison, class-level
//! property initializer) with the shared text at the line of the `None`, and
//! still parses the `-> None` return annotation (the one exemption), True and
//! False, and `None` inside comments, a docstring, a bytes literal and an
//! identifier. What it does NOT prove: the other tiers or the emitted bytes
//! (conformance/negatives/x0014-py-none-value-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const want = "None is not supported: Rúnar has no null value; initialise with an explicit value";

fn py(work: std.mem.Allocator, body: []const u8, helper: []const u8, props: []const u8, annot: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work, "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n" ++
        "class U(SmartContract):\n    t: Bigint\n{s}\n" ++
        "    def __init__(self, t: Bigint):\n        super().__init__(t)\n        self.t = t\n{s}\n" ++
        "    @public\n    def verify(self, paid: Bigint, b: ByteString){s}:\n{s}\n", .{ props, helper, annot, body });
}

fn noneLine(src: []const u8) usize {
    var it = std.mem.splitScalar(u8, src, '\n');
    var i: usize = 1;
    while (it.next()) |l| : (i += 1) {
        if (std.mem.indexOf(u8, l, "None") != null) return i;
    }
    return 0;
}

fn expectRefused(work: std.mem.Allocator, src: []const u8) !void {
    const prefix = try std.fmt.allocPrint(work, "U.runar.py:{d}:", .{noneLine(src)});
    const r = compiler_api.parseSource(work, src, "U.runar.py");
    for (r.errors) |e| {
        if (std.mem.endsWith(u8, e, want) and std.mem.startsWith(u8, e, prefix)) return;
    }
    std.debug.print("want '{s}...{s}', got {d} errors:\n", .{ prefix, want, r.errors.len });
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

fn expectAccepted(work: std.mem.Allocator, src: []const u8) !void {
    const r = compiler_api.parseSource(work, src, "U.runar.py");
    if (r.errors.len != 0 or r.contract == null) {
        std.debug.print("unexpected refusal:\n", .{});
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
}

test "X-0014: None as a value in .runar.py is refused; -> None and controls parse" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const w = arena.allocator();

    try expectRefused(w, try py(w, "        fee = None\n        assert_(paid >= fee)", "", "", ""));
    try expectRefused(w, try py(w, "        fee: Bigint = None\n        assert_(paid >= fee)", "", "", ""));
    try expectRefused(w, try py(w, "        assert_(paid >= self.f(None))", "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n", "", ""));
    try expectRefused(w, try py(w, "        assert_(paid >= self.f())", "\n    def f(self) -> Bigint:\n        return None\n", "", ""));
    try expectRefused(w, try py(w, "        assert_(paid == None)", "", "", ""));
    try expectRefused(w, try py(w, "        assert_(paid >= self.fee)", "", "    fee: Bigint = None\n", ""));

    try expectAccepted(w, try py(w, "        assert_(paid >= 0)", "", "", " -> None"));
    try expectAccepted(w, try py(w, "        self.g(paid)\n        assert_(paid >= 0)", "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n", "", ""));
    try expectAccepted(w, try py(w, "        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)", "", "", ""));
    try expectAccepted(w, try py(w, "        \"\"\"None again\"\"\"\n        none_fee = 0  # None\n        assert_(b != b\"None\")\n        assert_(paid >= none_fee)", "", "", ""));
}
