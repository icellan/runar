const std = @import("std");

const root = @import("../examples_test.zig");
const runar = @import("runar");
const CovenantVault = @import("CovenantVault.runar.zig").CovenantVault;

fn contractPath(comptime basename: []const u8) []const u8 {
    return "covenant-vault/" ++ basename;
}

fn runCompileChecks(comptime basename: []const u8) !void {
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, contractPath(basename));
}

fn buildExpectedOutput(recipient: []const u8, min_amount: i64) []const u8 {
    const script_prefix = runar.cat(runar.hexToBytes("1976a914"), recipient);
    const p2pkh_script = runar.cat(script_prefix, runar.hexToBytes("88ac"));
    const amount_bytes = runar.num2bin(min_amount, 8);
    return runar.cat(amount_bytes, p2pkh_script);
}

test "compile-check CovenantVault.runar.zig" {
    try runCompileChecks("CovenantVault.runar.zig");
}

test "CovenantVault init stores owner recipient and amount" {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);

    try std.testing.expectEqualSlices(u8, runar.ALICE.pubKey, vault.owner);
    try std.testing.expectEqualSlices(u8, recipient, vault.recipient);
    try std.testing.expectEqual(@as(i64, 5000), vault.minAmount);
}

test "CovenantVault spend accepts the expected output hash and signature" {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const expected_output = buildExpectedOutput(recipient, 5000);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(expected_output),
    });

    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

test "CovenantVault spend rejects the wrong output hash" {
    try root.expectAssertFailure("covenant-vault-wrong-output");
}

test "CovenantVault spend rejects the wrong signature" {
    try root.expectAssertFailure("covenant-vault-wrong-sig");
}

// -- Control: the adversarial probes' own helper output is accepted ---------
//
// F-0443: the probes below build their outputs with assert_probe.zig's
// `covenantExpectedOutput`, which used ASCII "1976a914"/"88ac" and so never
// matched the contract: every probe aborted whatever the output shape. This
// control runs the unmodified helper output through the same probe binary and
// must exit 0. It does NOT prove on-chain behaviour (native Zig run only).
test "CovenantVault spend accepts the adversarial probes' unmodified required output" {
    try root.expectProbeSucceeds("covenant-vault-control");
}

// -- Adversarial: wrong output count --------------------------------------

test "CovenantVault spend rejects a transaction that commits zero outputs" {
    try root.expectAssertFailure("covenant-vault-zero-outputs");
}

test "CovenantVault spend rejects a transaction that commits an extra output" {
    try root.expectAssertFailure("covenant-vault-extra-output");
}

// -- Adversarial: extra output placed before the required one --------------
//
// F-1023: this is NOT an order-only probe. CovenantVault commits to exactly one
// output, so it has no accepted multi-output baseline to reorder; prepending an
// unauthorised output changes the count and the position together. It is named for
// what it varies.

test "CovenantVault spend rejects a transaction that commits an extra output before the required one" {
    try root.expectAssertFailure("covenant-vault-prepended-output");
}

// -- Adversarial: value at boundary ---------------------------------------

test "CovenantVault spend rejects an output one satoshi below minAmount" {
    try root.expectAssertFailure("covenant-vault-amount-minus-one");
}

test "CovenantVault spend rejects an output one satoshi above minAmount" {
    try root.expectAssertFailure("covenant-vault-amount-plus-one");
}
