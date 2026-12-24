//! F-0473 (CL-BUG-418): a `boolean` state field with an initializer deploys.
//!
//! The compiler spells the type `boolean` (see
//! sdk_state_boolean_spelling_test.zig). `parseInitialValue` in
//! sdk_contract.zig matched only "bool", so `flag: boolean = true` was seeded
//! as `.bytes = "true"`, which the state encoder refuses with NotABoolean:
//! getLockingScript and deploy failed for every such contract. The same held
//! for each leaf of a `FixedArray<boolean, N>` initializer.
//!
//! Proves (once run under the CI Zig 0.16 toolchain): `initialValue: true` /
//! `false` on a `boolean` field (and on the `bool` alias, and on each leaf of a
//! `FixedArray<boolean, 2>`) seeds `.boolean` and serializes to one raw byte
//! 01 / 00; an initialValue on a boolean field that is not a JSON boolean
//! (`"yes"`, and the strings `"true"` / `"false"`, scalar or per leaf) is
//! refused at artifact load with error.InvalidArtifact instead of being
//! carried as bytes or read as a boolean.
//! Does NOT prove: anything until CI runs it (the host Zig 0.17.1 cannot
//! build this package); other SDKs; on-chain behaviour.

const std = @import("std");
const types = @import("sdk_types.zig");
const state_mod = @import("sdk_state.zig");
const contract_mod = @import("sdk_contract.zig");

fn expectInitialState(json: []const u8, want_hex: []const u8) !void {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &[_]types.StateValue{});
    defer contract.deinit();
    const hex = try state_mod.serializeState(allocator, artifact.state_fields, contract.state);
    defer allocator.free(hex);
    try std.testing.expectEqualStrings(want_hex, hex);
}

test "F-0473: a boolean field with initialValue true seeds .boolean = true" {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"flag","type":"boolean","index":0,"initialValue":true}]}
    );
    defer artifact.deinit();
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &[_]types.StateValue{});
    defer contract.deinit();
    try std.testing.expect(contract.state[0] == .boolean);
    try std.testing.expectEqual(true, contract.state[0].boolean);
    // getLockingScript used to fail with NotABoolean.
    const ls = try contract.getLockingScript();
    defer allocator.free(ls);
    try std.testing.expect(std.mem.endsWith(u8, ls, "6a01"));
}

test "F-0473: boolean initial values serialize as one raw byte, with a trailing bigint" {
    try expectInitialState(
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"on","type":"boolean","index":0,"initialValue":true},
        \\   {"name":"off","type":"boolean","index":1,"initialValue":false},
        \\   {"name":"alias","type":"bool","index":2,"initialValue":true},
        \\   {"name":"tail","type":"bigint","index":3,"initialValue":"5n"}]}
    , "01" ++ "00" ++ "01" ++ "0500000000000000");
}

test "F-0473: a FixedArray<boolean, 2> initialValue seeds boolean leaves" {
    try expectInitialState(
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"bits","type":"FixedArray<boolean, 2>","index":0,
        \\   "initialValue":[false,true],
        \\   "fixedArray":{"elementType":"boolean","length":2,
        \\     "syntheticNames":["bits__0","bits__1"]}}]}
    , "00" ++ "01");
}

test "F-0473: a boolean initialValue that is not true/false is refused" {
    // Refused when the artifact is loaded: a JSON string is not a boolean.
    try std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(std.testing.allocator,
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"flag","type":"boolean","index":0,"initialValue":"yes"}]}
    ));
}

// Review round 2: the JSON STRINGS "true" / "false" were stored as the same
// text as the JSON booleans, so they seeded a boolean field and deployed; the
// TS, Python and Rust SDKs refuse them ("must be a boolean, got string").
test "F-0473: a JSON string \"true\" / \"false\" boolean initialValue is refused" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"flag","type":"boolean","index":0,"initialValue":"true"}]}
    ));
    try std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"flag","type":"bool","index":0,"initialValue":"false"}]}
    ));
    // Per leaf for a FixedArray<boolean, 2>.
    try std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"T","parentClass":"StatefulSmartContract","script":"51",
        \\ "abi":{"constructor":{"params":[]},"methods":[]},
        \\ "stateFields":[{"name":"bits","type":"FixedArray<boolean, 2>","index":0,
        \\   "initialValue":[false,"true"],
        \\   "fixedArray":{"elementType":"boolean","length":2,
        \\     "syntheticNames":["bits__0","bits__1"]}}]}
    ));
}
