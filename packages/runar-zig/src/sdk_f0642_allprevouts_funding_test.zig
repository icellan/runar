//! F-0642 -- `call()` sized the auto-resolved `allPrevouts` placeholder for
//! exactly ONE funding input (36 * (1 + extra + 1) zero bytes), before coin
//! selection decided how many funding inputs the call needs. The real prevouts
//! substituted after the fee was fixed cover every input, so a call funded by
//! k > 1 inputs broadcast a tx 36 * (k - 1) bytes larger than the one its fee
//! was computed for. The stateless path never substituted at all and broadcast
//! the zero placeholder.
//!
//! The stateful fixture is the synthetic SignedCounter used by the prepareCall
//! tests in sdk_contract.zig, with an `allPrevouts: ByteString` param added.
//! The wallet holds five 500-sat UTXOs and the provider's rate is 1000 sat/kB,
//! so the fee (several hundred sats) cannot be covered by one funding input and
//! selection must take at least two; the 2000-sat contract input pays exactly
//! the 2000-sat continuation, so the fee comes from funding alone and a change
//! output remains.
//!
//! Proves: the broadcast tx pays at least (size - 2 bytes per input) * rate /
//! 1000 when funded by more than one input (the slack absorbs the SDK's
//! existing 72-byte signature sizing, see the test), and a stateless call that asks for allPrevouts is
//! refused. Does not prove: that the contract would accept the prevouts on
//! chain (MockProvider runs no scripts; this tier has no ScriptVM), or the fee
//! when the change output is dropped.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const RunarContract = contract_mod.RunarContract;
const KEY = "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725";
const RATE: i64 = 1000;
const CONTRACT_SATS: i64 = 2000;
const FUND_SATS: i64 = 500;

const Cursor = struct {
    hex: []const u8,
    pos: usize = 0,

    fn byte(self: *Cursor) !u8 {
        const b = try std.fmt.parseInt(u8, self.hex[self.pos .. self.pos + 2], 16);
        self.pos += 2;
        return b;
    }
    fn skip(self: *Cursor, n: usize) void {
        self.pos += n * 2;
    }
    fn le(self: *Cursor, n: usize) !u64 {
        var v: u64 = 0;
        for (0..n) |i| v |= @as(u64, try self.byte()) << @intCast(8 * i);
        return v;
    }
    fn varint(self: *Cursor) !u64 {
        const b = try self.byte();
        return switch (b) {
            0xfd => try self.le(2),
            0xfe => try self.le(4),
            0xff => try self.le(8),
            else => @as(u64, b),
        };
    }
};

/// Number of inputs and the sum of all output values of a raw tx.
fn inputsAndOutputTotal(tx_hex: []const u8) !struct { inputs: u64, out_total: i64 } {
    var c = Cursor{ .hex = tx_hex };
    c.skip(4); // version
    const n_in = try c.varint();
    for (0..@as(usize, @intCast(n_in))) |_| {
        c.skip(36);
        const l = try c.varint();
        c.skip(@intCast(l));
        c.skip(4);
    }
    const n_out = try c.varint();
    var total: i64 = 0;
    for (0..@as(usize, @intCast(n_out))) |_| {
        total += @intCast(try c.le(8));
        const l = try c.varint();
        c.skip(@intCast(l));
    }
    return .{ .inputs = n_in, .out_total = total };
}

test "F-0642: a stateful allPrevouts call funded by several inputs pays at least size * rate / 1000" {
    const allocator = std.testing.allocator;
    const json =
        \\{"contractName":"SignedCounter","version":"1","compilerVersion":"1.0","script":"00ab00","asm":"OP_0 OP_1 OP_0",
        \\"abi":{"constructor":{"params":[{"name":"count","type":"int"}]},"methods":[{"name":"increment","params":[{"name":"sig","type":"Sig"},{"name":"allPrevouts","type":"ByteString"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
        \\"stateFields":[{"name":"count","type":"int","index":0,"ctorParamIndex":0}],
        \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],
        \\"codeSeparatorIndex":1,"buildTimestamp":"2024-01-01"}
    ;
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();

    var contract = try RunarContract.init(allocator, &artifact, &[_]types.StateValue{.{ .int = 0 }});
    defer contract.deinit();

    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    prov.fee_rate = RATE;
    var signer = try signer_mod.LocalSigner.fromHex(KEY);

    try prov.addKnownOutpoint("ee" ** 32, 0, "00ab00", CONTRACT_SATS);
    try contract.setCurrentUtxo(.{ .txid = "ee" ** 32, .output_index = 0, .satoshis = CONTRACT_SATS, .script = "00ab00" });

    const p2pkh = try signer.signer().getAddress(allocator);
    defer allocator.free(p2pkh);
    const fund_script = "76a914" ++ ("00" ** 20) ++ "88ac";
    const fund_txids = [_][]const u8{ "a1" ** 32, "a2" ** 32, "a3" ** 32, "a4" ** 32, "a5" ** 32 };
    for (fund_txids) |t| {
        try prov.addUtxo(p2pkh, .{ .txid = t, .output_index = 0, .satoshis = FUND_SATS, .script = fund_script });
        try prov.addKnownOutpoint(t, 0, fund_script, FUND_SATS);
    }

    const new_state = [_]types.StateValue{.{ .int = 1 }};
    // `.int = 0`: auto-sign the Sig, auto-resolve allPrevouts.
    const args = [_]types.StateValue{ .{ .int = 0 }, .{ .int = 0 } };
    const txid = try contract.call("increment", &args, prov.provider(), signer.signer(), .{ .new_state = &new_state });
    defer allocator.free(txid);

    const txs = prov.getBroadcastedTxs();
    try std.testing.expectEqual(@as(usize, 1), txs.len);
    const shape = try inputsAndOutputTotal(txs[0]);
    // The fixture only bites with more than one funding input.
    try std.testing.expect(shape.inputs >= 3);
    const in_total = CONTRACT_SATS + FUND_SATS * @as(i64, @intCast(shape.inputs - 1));
    const fee = in_total - shape.out_total;
    const size: i64 = @intCast(txs[0].len / 2);
    // Slack of 2 bytes per input: the SDK sizes every signature at 72 bytes
    // (contract placeholder, 148-byte P2PKH estimate) and an RFC 6979 DER
    // signature plus its sighash byte can be one byte longer, a pre-existing
    // approximation outside this item. The defect is 36 bytes per extra
    // funding input, far above this slack.
    const slack: i64 = 2 * @as(i64, @intCast(shape.inputs));
    if (fee * 1000 < (size - slack) * RATE) {
        std.debug.print("F-0642: {d}-input tx of {d} bytes pays {d} sat, needs {d}\n", .{ shape.inputs, size, fee, @divTrunc(size * RATE + 999, 1000) });
        return error.UnderpaidFee;
    }
}

test "F-0642: a stateless call that asks for allPrevouts is refused, not sent with a zero placeholder" {
    const allocator = std.testing.allocator;
    const json =
        \\{"contractName":"Plain","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
        \\"abi":{"constructor":{"params":[]},"methods":[{"name":"unlock","params":[{"name":"allPrevouts","type":"ByteString"}],"isPublic":true}]},
        \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    ;
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();
    var contract = try RunarContract.init(allocator, &artifact, &.{});
    defer contract.deinit();

    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(KEY);

    try prov.addKnownOutpoint("ee" ** 32, 0, "51", CONTRACT_SATS);
    try contract.setCurrentUtxo(.{ .txid = "ee" ** 32, .output_index = 0, .satoshis = CONTRACT_SATS, .script = "51" });
    const p2pkh = try signer.signer().getAddress(allocator);
    defer allocator.free(p2pkh);
    const fund_script = "76a914" ++ ("00" ** 20) ++ "88ac";
    try prov.addUtxo(p2pkh, .{ .txid = "a1" ** 32, .output_index = 0, .satoshis = 10_000, .script = fund_script });
    try prov.addKnownOutpoint("a1" ** 32, 0, fund_script, 10_000);

    const args = [_]types.StateValue{.{ .int = 0 }};
    try std.testing.expectError(
        contract_mod.ContractError.InvalidMethodArg,
        contract.call("unlock", &args, prov.provider(), signer.signer(), null),
    );
    try std.testing.expectEqual(@as(usize, 0), prov.getBroadcastedTxs().len);
}
