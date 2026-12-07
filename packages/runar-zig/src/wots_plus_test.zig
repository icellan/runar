//! RFC 8391 WOTS+ against bytes emitted by the RFC reference implementation
//! (xmss-reference 171ccbd): tests/vectors/wots-rfc8391/.

const std = @import("std");
const wp = @import("wots_plus.zig");
const builtins = @import("builtins.zig");

fn loadVectors(allocator: std.mem.Allocator) !std.json.Parsed(std.json.Value) {
    return loadVectorFile(allocator, "xmss-reference-vectors.json");
}

fn loadVectorFile(allocator: std.mem.Allocator, name: []const u8) !std.json.Parsed(std.json.Value) {
    const initial = try std.process.currentPathAlloc(std.testing.io, allocator);
    var current: []u8 = try allocator.dupe(u8, initial);
    allocator.free(initial);
    defer allocator.free(current);
    while (current.len > 0) {
        const candidate = try std.fs.path.join(allocator, &.{ current, "tests", "vectors", "wots-rfc8391", name });
        defer allocator.free(candidate);
        const data = std.Io.Dir.cwd().readFileAlloc(std.testing.io, candidate, allocator, .limited(1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => {
                const parent = std.fs.path.dirname(current) orelse break;
                if (std.mem.eql(u8, parent, current)) break;
                const parent_dup = try allocator.dupe(u8, parent);
                allocator.free(current);
                current = parent_dup;
                continue;
            },
            else => return err,
        };
        defer allocator.free(data);
        return std.json.parseFromSlice(std.json.Value, allocator, data, .{});
    }
    return error.VectorsNotFound;
}

fn field(obj: std.json.Value, key: []const u8) []const u8 {
    return obj.object.get(key).?.string;
}

fn unhex(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

test "wots_plus: matches the RFC 8391 reference implementation byte for byte" {
    try checkVectorFile("xmss-reference-vectors.json", 5);
}

test "wots_plus: matches the random reference vectors byte for byte" {
    try checkVectorFile("xmss-reference-random-vectors.json", 24);
}

fn checkVectorFile(name: []const u8, want: usize) !void {
    const a = std.testing.allocator;
    var parsed = try loadVectorFile(a, name);
    defer parsed.deinit();
    const vectors = parsed.value.array.items;
    try std.testing.expectEqual(want, vectors.len);
    for (vectors) |v| {
        const sk = try unhex(a, field(v, "skSeed"));
        defer a.free(sk);
        const ps = try unhex(a, field(v, "pubSeed"));
        defer a.free(ps);
        const msg = try unhex(a, field(v, "msg"));
        defer a.free(msg);
        const ots = try unhex(a, field(v, "otsAddr"));
        defer a.free(ots);
        const lt = try unhex(a, field(v, "ltreeAddr"));
        defer a.free(lt);
        const want_pk = try unhex(a, field(v, "pk"));
        defer a.free(want_pk);
        const want_sig = try unhex(a, field(v, "sig"));
        defer a.free(want_sig);
        const want_leaf = try unhex(a, field(v, "leaf"));
        defer a.free(want_leaf);

        try std.testing.expectEqualSlices(u8, want_pk, &wp.pkGen(sk, ps, ots[0..20]));
        const pk = wp.keygen(sk, ps, ots[0..20], lt[0..20]);
        try std.testing.expectEqualSlices(u8, want_leaf, pk[72..104]);
        try std.testing.expectEqualSlices(u8, want_sig, &wp.sign(msg, sk, ps, ots[0..20]));
        try std.testing.expect(builtins.verifyWOTSPlus(msg, want_sig, &pk));
    }
}

test "wots_plus: rejects tamper and wrong lengths" {
    const sk = [_]u8{7} ** 32;
    const ps = [_]u8{9} ** 32;
    const zero20 = [_]u8{0} ** 20;
    const pk = wp.keygen(&sk, &ps, &zero20, &zero20);
    const msg = [_]u8{0x42} ** 32;
    const sig = wp.sign(&msg, &sk, &ps, &zero20);
    try std.testing.expect(builtins.verifyWOTSPlus(&msg, &sig, &pk));
    var bad = sig;
    bad[100] ^= 1;
    try std.testing.expect(!builtins.verifyWOTSPlus(&msg, &bad, &pk));
    try std.testing.expect(!builtins.verifyWOTSPlus(&([_]u8{0x43} ** 32), &sig, &pk));
    try std.testing.expect(!builtins.verifyWOTSPlus(&(msg ++ [_]u8{0}), &sig, &pk));
    try std.testing.expect(!builtins.verifyWOTSPlus(msg[0..31], &sig, &pk));
    try std.testing.expect(!builtins.verifyWOTSPlus(&msg, &(sig ++ [_]u8{0}), &pk));
    try std.testing.expect(!builtins.verifyWOTSPlus(&msg, &sig, pk[0..103]));
}
