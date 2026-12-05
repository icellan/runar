// F-0141 (AG-BUG-044): an artifact whose ONLY template slots are
// codePartLenSlots (no constructorSlots, no codeSepIndexSlots) must still get
// its SIZE(_codePart) length pin patched. The SDK used to skip the patch step,
// so it deployed the template placeholder (00000000) and every honest spend
// failed OP_NUMEQUAL OP_VERIFY. No compiler emits this shape today (the defect
// is latent); the fixture is a 9-byte script that is only the pin, so the
// patched value is the script length, 9. The expected hex is the Java SDK
// output for the same artifact; every tier asserts the same literal.
// Proves: the guard no longer skips codePartLenSlots-only artifacts.
// Does not prove: on-chain acceptance (see the TS runar-sdk test
// f0141-codepart-len-only-slots.test.ts, which deploys and spends).
const std = @import("std");
const types = @import("sdk_types.zig");
const contract_mod = @import("sdk_contract.zig");

const RunarContract = contract_mod.RunarContract;

const ARTIFACT_JSON =
    \\{"version":"runar-v1.0.0-rc.1","compilerVersion":"1.0.0-rc.1","contractName":"CodePartLenOnly","abi":{"constructor":{"params":[]},"methods":[]},"script":"760400000000819c69","asm":"","buildTimestamp":"2026-12-05T00:00:00.000Z","codePartLenSlots":[{"byteOffset":2}]}
;

test "F-0141: a codePartLenSlots-only artifact gets its length pin patched" {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT_JSON);
    defer artifact.deinit();
    const args = [_]types.StateValue{};
    var contract = try RunarContract.init(allocator, &artifact, &args);
    defer contract.deinit();
    const locking = try contract.getLockingScript();
    defer allocator.free(locking);
    try std.testing.expectEqualStrings("760409000000819c69", locking);
}
