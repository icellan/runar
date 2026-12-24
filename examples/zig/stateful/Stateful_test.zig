const std = @import("std");
const root = @import("../examples_test.zig");
const Stateful = @import("Stateful.runar.zig").Stateful;

fn contractPath(comptime basename: []const u8) []const u8 {
    return "stateful/" ++ basename;
}

fn runCompileChecks(comptime basename: []const u8) !void {
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, contractPath(basename));
}

test "compile-check Stateful.runar.zig" {
    try runCompileChecks("Stateful.runar.zig");
}

test "Stateful.increment advances count up to the maximum" {
    var c = Stateful.init(0, 10);
    c.increment(3);
    try std.testing.expectEqual(@as(i64, 3), c.count);
    c.increment(7);
    try std.testing.expectEqual(@as(i64, 10), c.count);
}

test "Stateful.reset clears count back to zero" {
    var c = Stateful.init(5, 10);
    c.reset();
    try std.testing.expectEqual(@as(i64, 0), c.count);
}

// F-1148: the ceiling assertion itself. Runs in the shared assert probe (a
// failing `runar.assert` is a panic, so it cannot be caught in-process); the
// helper checks that the process died with the Runar assertion marker, not just
// any non-zero exit. The control is the same call shape one unit lower.
test "Stateful.increment past the ceiling aborts through the ceiling assertion" {
    try root.expectProbeSucceeds("stateful-increment-at-ceiling-control");
    try root.expectAssertFailure("stateful-increment-past-ceiling");
}
