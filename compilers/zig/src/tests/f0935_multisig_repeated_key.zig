//! F-0935: a key listed twice in one checkMultiSig list warns and still compiles.
//!
//! Proves: validate gives the shared text once for a repeated property, and no
//! such text when the keys differ. Does not prove: the CLI output, the other
//! shapes, or the other six tiers
//! (conformance/negatives/f0935-repeated-multisig-key-warning-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const multisig_repeated_key = @import("../passes/multisig_repeated_key.zig");

const HEAD =
    \\import { SmartContract, assert, checkMultiSig } from 'runar-lang';
    \\import type { PubKey, Sig } from 'runar-lang';
    \\class Shares extends SmartContract {
    \\  readonly a: PubKey;
    \\  readonly b: PubKey;
    \\  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
    \\  public spend(s1: Sig, s2: Sig) {
    \\
;

fn repeats(a: std.mem.Allocator, src: []const u8) ![]const []const u8 {
    const file = "Shares.runar.ts";
    const parsed = compiler_api.parseSource(a, src, file);
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const val = try compiler_api.validateForFile(a, parsed.contract.?, file);
    try std.testing.expectEqual(@as(usize, 0), val.errors.len);
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    for (val.warnings) |w| {
        if (std.mem.startsWith(u8, w.message, "checkMultiSig()")) try out.append(a, w.message);
    }
    return out.items;
}

test "F-0935: a repeated key warns with the shared text" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const got = try repeats(a, HEAD ++ "assert(checkMultiSig([s1, s2], [this.a, this.b, this.a])); } }\n");
    try std.testing.expectEqual(@as(usize, 1), got.len);
    const want = try std.fmt.allocPrint(a, multisig_repeated_key.REPEATED_KEY_FMT, .{ "spend", "a" });
    try std.testing.expectEqualStrings(want, got[0]);
}

test "F-0935: different keys do not warn" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const got = try repeats(arena.allocator(), HEAD ++ "assert(checkMultiSig([s1, s2], [this.a, this.b])); } }\n");
    try std.testing.expectEqual(@as(usize, 0), got.len);
}

test "F-0935: a list assigned to itself many times does not grow the walk" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var src: std.ArrayListUnmanaged(u8) = .empty;
    try src.appendSlice(a, HEAD ++ "let k = [this.a, this.b, this.a];\n");
    for (0..64) |_| try src.appendSlice(a, "k = k;\nk = 1n > 0n ? k : k;\n");
    try src.appendSlice(a, "assert(checkMultiSig([s1, s2], k)); } }\n");
    try std.testing.expectEqual(@as(usize, 1), (try repeats(a, src.items)).len);
}
