//! F-0227: `executeOnChainAuthoritative` over compiled stateful methods, from
//! the cross-SDK vectors in conformance/sdk-preimage (made and validated with
//! @bsv/sdk `Spend` by the TypeScript suite).
//!
//! Proves: the preimage of a real terminal spend is accepted, with the state
//! unchanged; one that hashes to the given sighash but carries another state,
//! sighash type, field or script is refused, and so is any preimage without the
//! artifact; a method with a continuation is refused.

const std = @import("std");
const interp = @import("sdk_anf_interpreter.zig");
const RunarArtifact = @import("sdk_types.zig").RunarArtifact;

const ANFValue = interp.ANFValue;
const VECTORS = "../../conformance/sdk-preimage/vectors.json";

fn revive(v: std.json.Value) !ANFValue {
    switch (v) {
        .bool => |b| return .{ .boolean = b },
        .string => |s| {
            if (std.mem.endsWith(u8, s, "n")) return .{ .int = try std.fmt.parseInt(i64, s[0 .. s.len - 1], 10) };
            return .{ .bytes = s };
        },
        else => return error.UnexpectedVectorValue,
    }
}

fn reviveMap(a: std.mem.Allocator, v: std.json.Value) !std.StringHashMap(ANFValue) {
    var out = std.StringHashMap(ANFValue).init(a);
    var it = v.object.iterator();
    while (it.next()) |e| try out.put(e.key_ptr.*, try revive(e.value_ptr.*));
    return out;
}

test "F-0227: on-chain mode accepts exactly the preimage of the contract's script" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, VECTORS, a, .limited(4 * 1024 * 1024));
    const doc = (try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{})).object;
    try replay(a, doc);
    try replay(a, doc.get("stateless").?.object);
    try replay(a, doc.get("asm").?.object);
}

fn replay(a: std.mem.Allocator, doc: std.json.ObjectMap) !void {
    const anf = try interp.parseANFFromJson(a, try std.json.Stringify.valueAlloc(a, doc.get("anf").?, .{}));
    var ctor: std.ArrayList(ANFValue) = .empty;
    for (doc.get("constructorArgs").?.array.items) |v| try ctor.append(a, try revive(v));

    const cases = doc.get("cases").?.array.items;
    try std.testing.expect(cases.len > 0);
    var failures: usize = 0;
    for (cases) |c| {
        const case = c.object;
        const method = case.get("method").?.string;
        var fields = try doc.get("artifact").?.object.clone(a);
        if (case.get("scriptCodeParams")) |params| try fields.put(a, "scriptCodeParams", params);
        var artifact = try RunarArtifact.fromJson(a, try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = fields }, .{}));
        const name = case.get("name").?.string;
        const state = try reviveMap(a, case.get("state").?);
        var sighash: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&sighash, case.get("sighash").?.string);
        var info: interp.AssertionFailureInfo = .{};
        const got = interp.executeOnChainAuthoritativeWithFailureInfo(
            a,
            &anf,
            method,
            state,
            try reviveMap(a, case.get("args").?),
            ctor.items,
            .{ .sighash = sighash, .artifact = &artifact },
            &info,
        );
        const refused: []const u8 = switch (case.get("refused").?) {
            .string => |s| s,
            else => "",
        };
        const ok = if (got) |res| ok: {
            if (refused.len != 0 or res.state.count() != state.count()) break :ok false;
            var it = state.iterator();
            while (it.next()) |e| {
                const after = res.state.get(e.key_ptr.*) orelse break :ok false;
                if (!std.meta.eql(std.meta.activeTag(after), std.meta.activeTag(e.value_ptr.*))) break :ok false;
                const same = switch (after) {
                    .int => |n| n == e.value_ptr.int,
                    .boolean => |b| b == e.value_ptr.boolean,
                    .bytes => |b| std.mem.eql(u8, b, e.value_ptr.bytes),
                    else => false,
                };
                if (!same) break :ok false;
            }
            var bare: interp.AssertionFailureInfo = .{};
            _ = interp.executeOnChainAuthoritativeWithFailureInfo(
                a,
                &anf,
                method,
                state,
                try reviveMap(a, case.get("args").?),
                ctor.items,
                .{ .sighash = sighash },
                &bare,
            ) catch |err| break :ok err == error.AssertionFailure and
                std.mem.eql(u8, bare.reason, "the artifact is needed to compare the preimage's scriptCode with the contract's script");
            break :ok false;
        } else |err| ok: {
            if (std.mem.eql(u8, refused, "abort")) break :ok err == error.ScriptNumberError;
            const reason: []const u8 = if (std.mem.eql(u8, refused, "assert"))
                ""
            else if (std.mem.eql(u8, refused, "state"))
                "the preimage's scriptCode does not carry the state the call runs with"
            else if (std.mem.eql(u8, refused, "continuation"))
                "the continuation outputs cannot be rebuilt off-chain, so their hash cannot be checked against the preimage hashOutputs"
            else if (std.mem.eql(u8, refused, "script"))
                "the preimage's scriptCode is not the script of this contract"
            else if (std.mem.eql(u8, refused, "build"))
                "the contract's script cannot be built"
            else if (std.mem.eql(u8, refused, "argument"))
                "the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked"
            else if (std.mem.eql(u8, refused, "recompile"))
                "the artifact does not record which part of the script the preimage is checked against; compile the contract again with a current compiler"
            else if (std.mem.eql(u8, refused, "digest"))
                "a signature covers another digest than the supplied sighash: it is checked at another point of the script than the preimage, or has another sighash type"
            else if (std.mem.eql(u8, refused, "version"))
                "the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1"
            else if (std.mem.eql(u8, refused, "asm"))
                "an asm() span of the method cannot be checked off-chain"
            else
                break :ok false;
            break :ok err == error.AssertionFailure and std.mem.eql(u8, info.reason, reason);
        };
        if (!ok) {
            failures += 1;
            std.debug.print("{s}: {s}: want '{s}', got {any} '{s}'\n", .{ method, name, refused, if (got) |_| error.Accepted else |e| e, info.reason });
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

test "F-0227: a preimage in upper-case hex is the same preimage" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, VECTORS, a, .limited(4 * 1024 * 1024));
    const doc = (try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{})).object;
    const anf = try interp.parseANFFromJson(a, try std.json.Stringify.valueAlloc(a, doc.get("anf").?, .{}));
    var ctor: std.ArrayList(ANFValue) = .empty;
    for (doc.get("constructorArgs").?.array.items) |v| try ctor.append(a, try revive(v));
    for (doc.get("cases").?.array.items) |c| {
        const case = c.object;
        if (!std.mem.eql(u8, case.get("name").?.string, "every field of the preimage")) continue;
        var args = try reviveMap(a, case.get("args").?);
        try args.put("txPreimage", .{ .bytes = try std.ascii.allocUpperString(a, args.get("txPreimage").?.bytes) });
        var sighash: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&sighash, case.get("sighash").?.string);
        var artifact = try RunarArtifact.fromJson(a, try std.json.Stringify.valueAlloc(a, doc.get("artifact").?, .{}));
        _ = try interp.executeOnChainAuthoritative(a, &anf, case.get("method").?.string, try reviveMap(a, case.get("state").?), args, ctor.items, .{ .sighash = sighash, .artifact = &artifact });
        return;
    }
    return error.VectorMissing;
}
