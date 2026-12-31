//! F-0204 / F-0250: the artifact's `scriptCodeParams` says which part of the
//! locking script each Sig and SigHashPreimage param is checked against.
//!
//! Vector: conformance/sdk-call/script-code-params.json, shared by all seven SDKs
//! and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
//!
//! What this proves: Zig builds the same prepared tx, sighash and broadcast tx as
//! TS, through call() and through prepareCall() + finalizeCall(); refuses with the
//! same text, broadcasting nothing, when no single digest covers the params,
//! unless the caller passes the signatures; and an artifact without the field,
//! or a method whose script part depends on the branch taken, still signs a
//! stateless method over the whole script. With Sigs on exclusive paths that
//! cover different parts, both ways give each Sig its own part. What it does not
//! prove: acceptance by a node.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const errors_mod = @import("sdk_errors.zig");

const AUTO: types.StateValue = .{ .int = 0 };

/// One case of the shared vector; the contract keeps pointers into it.
const Replay = struct {
    artifact: types.RunarArtifact,
    prov: provider_mod.MockProvider,
    signer: signer_mod.LocalSigner,
    contract: contract_mod.RunarContract,

    fn init(self: *Replay, arena: std.mem.Allocator, vector: std.json.ObjectMap, case: std.json.ObjectMap, with_field: bool) !void {
        const gpa = std.testing.allocator;
        const entry = vector.get("contracts").?.object.get(case.get("contract").?.string).?.object;
        const json = try std.json.Stringify.valueAlloc(arena, entry.get("artifact").?, .{});
        self.artifact = try types.RunarArtifact.fromJson(gpa, json);
        errdefer self.artifact.deinit();
        if (!with_field) {
            for (self.artifact.script_code_params.?) |e| {
                gpa.free(e.method);
                gpa.free(e.param);
            }
            gpa.free(self.artifact.script_code_params.?);
            self.artifact.script_code_params = null;
        }
        self.signer = try signer_mod.LocalSigner.fromHex(vector.get("privKeyHex").?.string);
        self.prov = provider_mod.MockProvider.init(gpa, "testnet");
        errdefer self.prov.deinit();
        const utxo = utxoOf(entry.get("contractUtxo").?);
        try self.prov.addKnownOutpoint(utxo.txid, utxo.output_index, utxo.script, utxo.satoshis);
        if (case.get("funded").?.bool) {
            try self.prov.addUtxo(try self.signer.signer().getAddress(arena), utxoOf(vector.get("fundingUtxo").?));
        }
        self.contract = try contract_mod.RunarContract.fromUtxo(gpa, &self.artifact, utxo);
    }

    fn deinit(self: *Replay) void {
        self.contract.deinit();
        self.prov.deinit();
        self.artifact.deinit();
    }

    fn expectBroadcast(self: *Replay, want: []const u8) !void {
        const txs = self.prov.getBroadcastedTxs();
        try std.testing.expectEqual(@as(usize, 1), txs.len);
        try std.testing.expectEqualStrings(want, txs[0]);
    }
};

fn utxoOf(json: std.json.Value) types.UTXO {
    const u = json.object;
    return .{
        .txid = u.get("txid").?.string,
        .output_index = @intCast(u.get("outputIndex").?.integer),
        .satoshis = u.get("satoshis").?.integer,
        .script = u.get("script").?.string,
    };
}

test "F-0204: every case of the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/script-code-params.json",
        arena,
        .limited(4 * 1024 * 1024),
    );
    const vector = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;
    const cases = vector.get("cases").?.object;
    try std.testing.expectEqual(@as(usize, 39), cases.count());

    for (cases.keys(), cases.values()) |name, value| {
        const case = value.object;
        const method = case.get("method").?.string;
        var args: std.ArrayListUnmanaged(types.StateValue) = .empty;
        for (case.get("args").?.array.items) |arg| {
            try args.append(arena, switch (arg) {
                .null => AUTO,
                .string => |hex| .{ .bytes = hex },
                else => .{ .int = arg.integer },
            });
        }
        var options: ?types.CallOptions = null;
        if (case.get("terminalOutputs")) |list| {
            var outputs: std.ArrayListUnmanaged(types.ContractOutput) = .empty;
            for (list.array.items) |o| {
                try outputs.append(arena, .{
                    .script = o.object.get("scriptHex").?.string,
                    .satoshis = o.object.get("satoshis").?.integer,
                });
            }
            options = .{ .terminal_outputs = outputs.items };
        }

        var direct: Replay = undefined;
        try direct.init(arena, vector, case, true);
        defer direct.deinit();
        var r: Replay = undefined;
        try r.init(arena, vector, case, true);
        defer r.deinit();

        // Zig supplies every preimage param itself, whatever the caller passed.
        const refused = if (std.mem.eql(u8, name, "missingSeparatorPreimageSupplied"))
            cases.get("missingSeparator").?.object.get("refused")
        else if (std.mem.eql(u8, case.get("contract").?.string, "TwoPreimages"))
            cases.get("bothPreimagesNull").?.object.get("refused")
        else
            case.get("refused");
        if (refused) |text| {
            const refusal: anyerror = if (std.mem.indexOf(u8, text.string, "more than one part") != null)
                error.NoSingleScriptCode
            else
                error.CodeSeparatorNotFound;
            errors_mod.last_script_code_len = 0;
            try std.testing.expectError(refusal, direct.contract.call(method, args.items, direct.prov.provider(), direct.signer.signer(), options));
            try std.testing.expectEqualStrings(text.string, errors_mod.lastScriptCodeMessage());
            errors_mod.last_script_code_len = 0;
            try std.testing.expectError(refusal, r.contract.prepareCall(method, args.items, r.prov.provider(), r.signer.signer(), options));
            try std.testing.expectEqualStrings(text.string, errors_mod.lastScriptCodeMessage());
            try std.testing.expectEqual(@as(usize, 0), direct.prov.getBroadcastedTxs().len);
            if (std.mem.eql(u8, name, "bothSides")) {
                // Signatures passed by the caller need no single digest.
                const sig: types.StateValue = .{ .bytes = "30" ++ "00" ** 71 };
                var prepared = try r.contract.prepareCall(method, &.{ sig, sig, AUTO }, r.prov.provider(), r.signer.signer(), options);
                defer prepared.deinit(gpa);
                try std.testing.expectEqual(@as(usize, 0), prepared.sig_indices.len);
            }
            continue;
        }

        const want_tx = case.get("broadcastTxHex").?.string;
        // A branch-dependent method: Zig signs the whole script on both paths.
        const accepted = if (case.get("accepted")) |part| part.string else null;
        const returned = if (accepted != null) case.get("wholeScript").?.object else case;
        const right = if (accepted) |part| case.get(part).?.object else case;
        gpa.free(try direct.contract.call(method, args.items, direct.prov.provider(), direct.signer.signer(), options));
        if (accepted == null or std.mem.eql(u8, accepted.?, "wholeScript")) {
            try direct.expectBroadcast(want_tx);
        } else {
            try std.testing.expect(std.mem.indexOf(u8, direct.prov.getBroadcastedTxs()[0], returned.get("signature").?.string) != null);
        }

        var prepared = try r.contract.prepareCall(method, args.items, r.prov.provider(), r.signer.signer(), options);
        defer prepared.deinit(gpa);
        try std.testing.expectEqualStrings(case.get("preparedTxHex").?.string, prepared.tx_hex);
        var signatures: std.ArrayListUnmanaged([]const u8) = .empty;
        for (prepared.sighashes) |sighash| {
            // Sigs that cover different parts have a sighash each.
            const own = if (case.get("perSig")) |sigs| sigs.array.items[signatures.items.len].object else null;
            try std.testing.expectEqualStrings((own orelse returned).get("sighash").?.string, sighash);
            try signatures.append(arena, (own orelse right).get("signature").?.string);
        }
        gpa.free(try r.contract.finalizeCall(&prepared, signatures.items, r.prov.provider()));
        try r.expectBroadcast(want_tx);

        // Without the field Zig signs a stateless method over the whole script
        // (separator -1), whatever the order; the other SDKs' `legacySighash`
        // is over the part after the separator.
        if (std.mem.eql(u8, name, "sigFirst")) {
            var old: Replay = undefined;
            try old.init(arena, vector, case, false);
            defer old.deinit();
            var legacy = try old.contract.prepareCall(method, args.items, old.prov.provider(), old.signer.signer(), options);
            defer legacy.deinit(gpa);
            try std.testing.expectEqualStrings(case.get("sighash").?.string, legacy.sighashes[0]);
        }
    }
}
