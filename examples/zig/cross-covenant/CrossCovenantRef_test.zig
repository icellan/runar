const std = @import("std");

const root = @import("../examples_test.zig");
const runar = @import("runar");
const CrossCovenantRef = @import("CrossCovenantRef.runar.zig").CrossCovenantRef;

fn contractPath(comptime basename: []const u8) []const u8 {
    return "cross-covenant/" ++ basename;
}

fn runCompileChecks(comptime basename: []const u8) !void {
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, contractPath(basename));
}

test "compile-check CrossCovenantRef.runar.zig" {
    try runCompileChecks("CrossCovenantRef.runar.zig");
}

test "CrossCovenantRef verifyAndExtract accepts valid output with correct state root" {
    // Layout: 16 bytes prefix + 32 bytes state root + 8 bytes suffix
    const prefix = runar.hexToBytes("aabbccddee0011223344556677889900");
    const state_root = runar.hexToBytes("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    const suffix = runar.hexToBytes("0102030405060708");
    const referenced_output = runar.bytesConcat(runar.bytesConcat(prefix, state_root), suffix);

    // Hash of the referenced output
    const output_hash = runar.hash256(referenced_output);

    const contract = CrossCovenantRef.init(output_hash, runar.ALICE.pubKey);
    contract.verifyAndExtract(runar.signTestMessage(runar.ALICE), referenced_output, state_root, 16);
}

// F-1252: the example only had the accepting case. The two rejection probes in
// assert_probe.zig each break exactly ONE of the two conditions (digest, root)
// and keep the other valid; the control probe runs the same helper with both
// valid, so an abort in the attacked probes is the attacked condition and not the
// helper. Each probe checks its own preconditions from the bytes and exits with a
// non-assertion error when they do not hold. `expectAssertFailure` requires the
// Runar assertion marker.
test "CrossCovenantRef verifyAndExtract probe accepts when digest and root both match (control)" {
    try root.expectProbeSucceeds("cross-covenant-valid-control");
}

test "CrossCovenantRef verifyAndExtract rejects a tampered output whose root bytes are intact (digest mismatch only)" {
    try root.expectAssertFailure("cross-covenant-tampered-output");
}

test "CrossCovenantRef verifyAndExtract rejects a wrong expected root under a matching digest (root mismatch only)" {
    try root.expectAssertFailure("cross-covenant-wrong-root");
}

test "CrossCovenantRef verifyAndExtract rejects a signature by another key (F-0201)" {
    try root.expectAssertFailure("cross-covenant-wrong-sig");
}
