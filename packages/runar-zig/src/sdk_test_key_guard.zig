//! Refuses the published test keys on mainnet (F-1693).

const std = @import("std");

// The Rúnar SDKs ship these keys for tests, so anyone can spend coins sent to
// their addresses (F-1693). Every SDK holds the union of the seven key lists; the
// Go list has another CHARLIE.
const published_test_key_addresses = [_][]const u8{
    "1F3sAm6ZtwLAUnj7d38pGFxtP3RVEvtsbV", // ALICE
    "1DZ7fCVer2DBK7XvMQxvFc1hbXLRyunQM4", // BOB
    "1ANL9AEytMoMwB8uTBRWcK6JhUNs7PDbxC", // CHARLIE
    "1Ljov72Bymu55PFahaptQnHxy9yKg5PSQG", // DAVE
    "1FaUUmdrRT33RRtFbZTRwffysKmq1vxz2W", // EVE
    "1Q1pE5vPGEEMqRcVRMbtBK842Y6Pzo6nK9", // FRANK
    "18aF6pYXKDSXjXHpidt2G6okdVdBr8zA7z", // GRACE
    "16Syw4SugWs4siKbK8cuxJXM2ukh2GKpRi", // HEIDI
    "1KcDEAcEYgV661HME6Sb6h4kQotaCanyHb", // IVAN
    "1Mbsb8YKL3d38qyEom29NRzLcQc1ajYQNH", // JUDY
    "1HzqHQR7KRxPSAgNAA5Xy3F4WFerFkcnrf", // CHARLIE (Go)
};

/// Refuses to fund a mainnet deploy from a published test key. Only a deploy: a
/// call is how coins get out of a contract.
pub fn assertNotPublishedTestKey(network: []const u8, address: []const u8) error{PublishedTestKeyOnMainnet}!void {
    if (!std.mem.eql(u8, network, "mainnet")) return;
    for (published_test_key_addresses) |published| {
        if (std.mem.eql(u8, address, published)) return error.PublishedTestKeyOnMainnet;
    }
}

// Proves: RunarContract.deploy refuses, on mainnet, a funding signer that holds one
// of the test keys (test_keys.zig, or Go's Charlie), and accepts the same signer on
// testnet and an ordinary key on mainnet.
// Does not prove: anything about a wallet-funded deploy; there the wallet picks the
// coins.
test "F-1693: a published test key cannot fund a mainnet deploy" {
    const allocator = std.testing.allocator;
    const contract_mod = @import("sdk_contract.zig");
    const provider_mod = @import("sdk_provider.zig");
    const signer_mod = @import("sdk_signer.zig");
    const types = @import("sdk_types.zig");
    const test_keys = @import("test_keys.zig");

    var artifact = try types.RunarArtifact.fromJson(allocator,
        \\{"contractName":"Always","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
        \\"abi":{"constructor":{"params":[]},"methods":[]},
        \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    );
    defer artifact.deinit();

    const Case = struct { key: []const u8, network: []const u8, refused: bool };
    const cases = [_]Case{
        .{ .key = test_keys.ALICE.privKey, .network = "mainnet", .refused = true },
        .{ .key = test_keys.BOB.privKey, .network = "mainnet", .refused = true },
        .{ .key = test_keys.CHARLIE.privKey, .network = "mainnet", .refused = true },
        .{ .key = "c3" ** 32, .network = "mainnet", .refused = true },
        .{ .key = test_keys.ALICE.privKey, .network = "testnet", .refused = false },
        .{ .key = "0123456789abcdef" ** 4, .network = "mainnet", .refused = false },
    };
    for (cases) |case| {
        var signer = try signer_mod.LocalSigner.fromHex(case.key);
        const address = try signer.signer().getAddress(allocator);
        defer allocator.free(address);
        const script = try @import("sdk_deploy.zig").buildP2PKHScript(allocator, address);
        defer allocator.free(script);
        var provider = provider_mod.MockProvider.init(allocator, case.network);
        defer provider.deinit();
        try provider.addUtxo(address, .{ .txid = "ab" ** 32, .output_index = 0, .satoshis = 100_000, .script = script });

        var contract = try contract_mod.RunarContract.init(allocator, &artifact, &.{});
        defer contract.deinit();
        const result = contract.deploy(provider.provider(), signer.signer(), .{ .satoshis = 1000 });
        if (case.refused) {
            try std.testing.expectError(error.PublishedTestKeyOnMainnet, result);
        } else {
            allocator.free(try result);
        }
    }
}
