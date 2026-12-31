//! Refuses the published test keys on mainnet (F-1693).

const std = @import("std");
const deploy_mod = @import("sdk_deploy.zig");

// The Rúnar SDKs ship these keys for tests, so anyone can spend coins paid to
// their public key hashes (F-1693). Every SDK holds the union of the seven key lists; the
// Go list has another CHARLIE.
const published_test_key_hashes = [_][]const u8{
    "9a1c78a507689f6f54b847ad1cef1e614ee23f1e", // ALICE
    "89b460e4e984ef496ff0b135712f3d9b9fc80482", // BOB
    "66c1d8577d77be82e3e0e6ac0e14402e3fc67ff3", // CHARLIE
    "d88306005f88e2f485f0b36cbbbc19a4690a6937", // DAVE
    "9fe66d04519c5bb39a5e458d817206e7e0eb80ec", // EVE
    "fc7250a211deddc70ee5a2738de5f07817351cef", // FRANK
    "531260aa2a199e228c537dfa42c82bea2c7c1f4d", // GRACE
    "3bc28d6d92d9073fb5e3adf481795eaf446bceed", // HEIDI
    "cc1b07838e387deacd0e5232e1e8b49f4c29e484", // IVAN
    "e1fae3324e28a4ef5ee01f14dd337ac6c85d1d90", // JUDY
    "ba7206de89300d9a565304c45154f567d96b3184", // CHARLIE (Go)
};

/// Refuses a deploy that pays from, or sends its change to, a published test key,
/// unless the provider reports a test network. Any other name may be mainnet. The
/// key hash is compared, because the same key also has a testnet address. Only a
/// deploy: a call is how coins get out of a contract.
pub fn assertNoPublishedTestKey(
    allocator: std.mem.Allocator,
    network: []const u8,
    funding: []const u8,
    change: []const u8,
) error{ PublishedTestKeyOnMainnet, OutOfMemory }!void {
    if (std.mem.eql(u8, network, "testnet") or std.mem.eql(u8, network, "regtest")) return;
    for ([_][]const u8{ funding, change }) |address| {
        const script = deploy_mod.buildP2PKHScript(allocator, address) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // Not an address: the deploy itself reports that for the change.
            else => continue,
        };
        defer allocator.free(script);
        for (published_test_key_hashes) |published| {
            if (std.ascii.eqlIgnoreCase(script[6..46], published)) return error.PublishedTestKeyOnMainnet;
        }
    }
}

// Proves: RunarContract.deploy refuses, unless the provider reports a test network,
// a funding signer or a change address that belongs to one of the 11 published test
// keys, in every form the SDK accepts as an address; it accepts them on testnet, and
// an ordinary key on mainnet.
// Does not prove: anything about a wallet-funded deploy; there the wallet picks the
// coins.
test "F-1693: a published test key cannot fund a mainnet deploy or get its change" {
    const allocator = std.testing.allocator;
    const signer_mod = @import("sdk_signer.zig");
    const test_keys = @import("test_keys.zig");
    const ordinary = "0123456789abcdef" ** 4;

    // The test keys of all seven SDKs. c3...: Go's Charlie.
    const keys = [_][]const u8{
        test_keys.ALICE.privKey, test_keys.BOB.privKey, test_keys.CHARLIE.privKey,
        "cafebabe" ** 8,         "abcdef01" ** 8,       "11" ** 32,
        "22" ** 32,              "33" ** 32,            "44" ** 32,
        "55" ** 32,              "c3" ** 32,
    };
    for (keys) |key| {
        try testDeploy(key, "mainnet", null, .mainnet, true);
        try testDeploy(key, "mainnet", null, .testnet, true);
        try testDeploy(key, "testnet", null, .mainnet, false);

        var signer = try signer_mod.LocalSigner.fromHex(key);
        const mainnet_address = try signer.signer().getAddress(allocator);
        defer allocator.free(mainnet_address);
        signer.network = .testnet;
        const testnet_address = try signer.signer().getAddress(allocator);
        defer allocator.free(testnet_address);
        const pub_key = try signer.signer().getPublicKey(allocator);
        defer allocator.free(pub_key);
        const script = try deploy_mod.buildP2PKHScript(allocator, pub_key);
        defer allocator.free(script);
        var upper_hash: [40]u8 = undefined;
        _ = std.ascii.upperString(&upper_hash, script[6..46]);
        for ([_][]const u8{ mainnet_address, testnet_address, pub_key, &upper_hash }) |form| {
            try testDeploy(ordinary, "mainnet", form, .mainnet, true);
        }
        // deploy takes an address only: it fails on the other two forms, on any network.
        try testDeploy(ordinary, "testnet", mainnet_address, .mainnet, false);
        try testDeploy(ordinary, "testnet", testnet_address, .mainnet, false);
    }
    try testDeploy(ordinary, "mainnet", null, .mainnet, false);
    // A network name that is not a known test network may be mainnet.
    try testDeploy(test_keys.ALICE.privKey, "main", null, .mainnet, true);
    try testDeploy(ordinary, "main", null, .mainnet, false);
}

fn testDeploy(
    key: []const u8,
    network: []const u8,
    change_address: ?[]const u8,
    address_network: @import("bsvz").primitives.network.Network,
    refused: bool,
) !void {
    const allocator = std.testing.allocator;
    const types = @import("sdk_types.zig");
    var artifact = try types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"Always","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
        \\"abi":{"constructor":{"params":[]},"methods":[]},
        \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    );
    defer artifact.deinit();

    var signer = try @import("sdk_signer.zig").LocalSigner.fromHex(key);
    signer.network = address_network;
    const address = try signer.signer().getAddress(allocator);
    defer allocator.free(address);
    const script = try deploy_mod.buildP2PKHScript(allocator, address);
    defer allocator.free(script);
    var provider = @import("sdk_provider.zig").MockProvider.init(allocator, network);
    defer provider.deinit();
    try provider.addUtxo(address, .{ .txid = "ab" ** 32, .output_index = 0, .satoshis = 100_000, .script = script });

    var contract = try @import("sdk_contract.zig").RunarContract.init(allocator, &artifact, &.{});
    defer contract.deinit();
    const result = contract.deploy(provider.provider(), signer.signer(), .{ .satoshis = 1000, .change_address = change_address });
    if (refused) {
        try std.testing.expectError(error.PublishedTestKeyOnMainnet, result);
    } else {
        allocator.free(try result);
    }
}
