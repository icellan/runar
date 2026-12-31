const std = @import("std");
const root = @import("../examples_test.zig");
const runar = @import("runar");
const AttributedToken = @import("AttributedToken.runar.zig").AttributedToken;

// Proves: both contracts pass the Rúnar frontend, and the native split, retire
// and revoke of AttributedToken add the expected outputs.
// Does not prove: that a verifier spend is accepted. The scripts are the same as
// those of examples/ts/companion-verifier, and
// tests/f0917-companion-verifier-spend.test.ts executes them.

fn runCompileChecks(comptime basename: []const u8) !void {
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, "companion-verifier/" ++ basename);
}

test "compile-check AttributedToken.runar.zig" {
    try runCompileChecks("AttributedToken.runar.zig");
}

test "compile-check CompanionVerifier.runar.zig" {
    try runCompileChecks("CompanionVerifier.runar.zig");
}

fn expectOutput(output: runar.OutputSnapshot, owner: []const u8, amount: i64, status: i64) !void {
    try std.testing.expectEqual(@as(i64, 1), output.satoshis);
    try std.testing.expectEqual(@as(usize, 3), output.values.len);
    try std.testing.expectEqualSlices(u8, owner, output.values[0].bytes);
    try std.testing.expectEqual(amount, output.values[1].bigint);
    try std.testing.expectEqual(status, output.values[2].bigint);
}

test "AttributedToken split keeps the total amount" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    var token = AttributedToken.init(runar.ALICE.pubKey, 100, 1, runar.CHARLIE.pubKey, 2, "batch");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));

    token.split(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 40, 1);

    try std.testing.expectEqual(@as(usize, 2), ctx.outputs().len);
    try expectOutput(ctx.outputs()[0], runar.BOB.pubKey, 40, 1);
    try expectOutput(ctx.outputs()[1], runar.ALICE.pubKey, 60, 1);
}

test "AttributedToken retire and revoke set the status" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    var token = AttributedToken.init(runar.ALICE.pubKey, 100, 1, runar.CHARLIE.pubKey, 2, "batch");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));

    token.retire(ctx, runar.signTestMessage(runar.ALICE), 1);
    token.revoke(ctx, runar.signTestMessage(runar.CHARLIE), 1);

    try std.testing.expectEqual(@as(usize, 2), ctx.outputs().len);
    try expectOutput(ctx.outputs()[0], runar.ALICE.pubKey, 100, 3);
    try expectOutput(ctx.outputs()[1], runar.ALICE.pubKey, 100, 4);
}
