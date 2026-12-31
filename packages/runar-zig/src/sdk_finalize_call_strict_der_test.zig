//! `finalizeCall` takes an empty signature, or strict DER (BIP66) followed by
//! one sighash-type byte, and refuses everything else. The verdicts are the
//! cross-SDK vectors in conformance/sdk-der/finalize-vectors.json, which the
//! TypeScript suite compares with @bsv/sdk `Spend`.
//!
//! Proves: the verdict on every vector; a refused signature broadcasts nothing
//! and leaves the `PreparedCall` usable. Does not prove anything about the
//! curve arithmetic, a high S or the sighash type.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const ContractError = contract_mod.ContractError;

// The script is a stand-in: MockProvider runs no scripts.
const ARTIFACT =
    \\{"contractName":"T","version":"1","compilerVersion":"1.0","script":"00ab00","asm":"",
    \\"abi":{"constructor":{"params":[{"name":"count","type":"bigint"}]},"methods":[{"name":"m","params":[{"name":"sig","type":"Sig"},{"name":"other","type":"Sig"},{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
    \\"stateFields":[{"name":"count","type":"bigint","index":0,"ctorParamIndex":0}],
    \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],"codeSeparatorIndex":1,"buildTimestamp":"2024-01-01"}
;

const Vector = struct { id: []const u8, sig: []const u8, ok: bool };

test "finalizeCall takes only strict DER or an empty signature" {
    const a = std.testing.allocator;
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "../../conformance/sdk-der/finalize-vectors.json", a, .limited(1024 * 1024));
    defer a.free(text);
    const doc = try std.json.parseFromSlice(struct { vectors: []const Vector }, a, text, .{ .ignore_unknown_fields = true });
    defer doc.deinit();
    const vectors = doc.value.vectors;
    try std.testing.expect(vectors.len > 0 and vectors[0].ok);
    const good = vectors[0].sig;

    var failures: usize = 0;
    for (vectors) |v| {
        var artifact = try types.RunarArtifact.fromJson(a, ARTIFACT);
        defer artifact.deinit();
        var prov = provider_mod.MockProvider.init(a, "testnet");
        defer prov.deinit();
        var local = try signer_mod.LocalSigner.fromHex("00" ** 31 ++ "05");
        const signer = local.signer();
        const addr = try signer.getAddress(a);
        defer a.free(addr);
        for ([_][]const u8{ "aa" ** 32, "bb" ** 32 }) |txid| {
            try prov.addUtxo(addr, .{ .txid = txid, .output_index = 0, .satoshis = 500_000, .script = "76a914" ++ "00" ** 20 ++ "88ac" });
        }
        var contract = try contract_mod.RunarContract.init(a, &artifact, &.{.{ .int = 0 }});
        defer contract.deinit();
        a.free(try contract.deploy(prov.provider(), signer, .{ .satoshis = 5000 }));
        var prepared = try contract.prepareCall("m", &.{ .{ .int = 0 }, .{ .int = 0 } }, prov.provider(), signer, null);
        defer prepared.deinit(a);

        if (contract.finalizeCall(&prepared, &.{ good, v.sig }, prov.provider())) |txid| {
            a.free(txid);
            if (!v.ok) {
                failures += 1;
                std.debug.print("{s}: accepted\n", .{v.id});
            }
            continue;
        } else |err| if (v.ok or (err != ContractError.SignatureNotStrictDer and err != ContractError.SignatureNotHex)) {
            failures += 1;
            std.debug.print("{s}: refused: {any}\n", .{ v.id, err });
            continue;
        }
        // Only the deploy was broadcast, and the PreparedCall still works.
        try std.testing.expectEqual(@as(usize, 1), prov.getBroadcastedTxs().len);
        a.free(try contract.finalizeCall(&prepared, &.{ good, good }, prov.provider()));
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}
