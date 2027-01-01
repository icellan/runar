const std = @import("std");
const root = @import("../examples_test.zig");
const runar = @import("runar");
const IntentCurrentBlockHeight = @import("IntentCurrentBlockHeight.runar.zig").IntentCurrentBlockHeight;

fn contractPath(comptime basename: []const u8) []const u8 {
    return "intent-current-block-height/" ++ basename;
}

fn runCompileChecks(comptime basename: []const u8) !void {
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, contractPath(basename));
}

test "compile-check IntentCurrentBlockHeight.runar.zig" {
    try runCompileChecks("IntentCurrentBlockHeight.runar.zig");
}

// Proves: spend() reads the height the native mock reports (runar.setMockBlockHeight, the native counterpart of extractLocktime(txPreimage)): at or above the deadline it passes and bumps count; one below the deadline it aborts with the Runar assertion. Also pins that currentBlockHeight is reachable as runar.currentBlockHeight (N-375: it was defined in builtins.zig but never re-exported, so this file could not build natively).
// Does not prove: that the compiled script reads the preimage locktime (conformance / on-chain property), nor that a real transaction's nLockTime and nSequence are what the mocks report. tests/f0258-block-height-gate.test.ts runs those on the script engine.

test "IntentCurrentBlockHeight spend passes at and above the deadline" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    const prev = runar.setMockBlockHeight(100);
    defer _ = runar.setMockBlockHeight(prev);
    var c = IntentCurrentBlockHeight.init(100, 0);
    c.spend(ctx);
    try std.testing.expectEqual(@as(i64, 1), c.count);
    _ = runar.setMockBlockHeight(101);
    c.spend(ctx);
    try std.testing.expectEqual(@as(i64, 2), c.count);
}

test "IntentCurrentBlockHeight spend aborts before the deadline" {
    try root.expectAssertFailure("intent-current-block-height-before-deadline");
}

// Proves: a timestamp-domain mock height (500000000, above the deadline) aborts
// with the Runar assertion, as the compiled script's currentBlockHeight pin does.
test "IntentCurrentBlockHeight spend aborts on a timestamp-domain locktime" {
    try root.expectAssertFailure("intent-current-block-height-timestamp-locktime");
}

test "IntentCurrentBlockHeight spend aborts on a final input" {
    try root.expectAssertFailure("intent-current-block-height-final-sequence");
}
