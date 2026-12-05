//! F-0134 (AG-BUG-039, defect 4) — the Zig tier's asm() array-form
//! `push(<integer>)` silently truncated any literal longer than 64 digits.
//!
//! `encodeAsmPushLiteral` (passes/parse_ts.zig) copied the literal's digits
//! into a fixed `[64]u8` buffer, dropping every digit past the 64th without a
//! diagnostic. A 64-digit value overflows `i64`, so the truncated text went to
//! the N-119 arbitrary-precision fallback, which encoded the WRONG number. Any
//! 65+ digit literal therefore compiled to a 27-byte push of its first 64
//! digits: secp256k1's n and p (78 digits), the BN254 scalar field (77),
//! 2^255 and 2^256 - 1, and every 0x...n literal of 65+ decimal digits (the
//! lexer canonicalises them to decimal first). The other six tiers emit the
//! correct minimal push for all of them.
//!
//! Expected hex below is computed independently of every Rúnar tier (a plain
//! BigInt script-number encoder: little-endian magnitude, sign bit in the top
//! byte, minimal push opcode), not copied from a compiler's output.
//!
//! Proves: for literals of 65, 77, 78 and 1301 digits, positive and negative,
//! decimal / hex / underscore-separated, the Zig tier's push bytes equal the
//! independent encoding; the 64-digit boundary and an i64-fit value keep
//! their bytes.
//!
//! Does not prove: on-chain execution (the cross-tier test
//! conformance/runner/__tests__/f0134-asm-push-wide-decimal.test.ts runs
//! every tier's bytes on ScriptVM), or the other eight surfaces (none of them
//! has an array-form push() body).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn compilePush(a: std.mem.Allocator, literal: []const u8) ![]const u8 {
    const src = try std.fmt.allocPrint(a,
        \\import {{ UnsafeSmartContract, asm }} from 'runar-lang';
        \\
        \\class Probe extends UnsafeSmartContract {{
        \\  constructor() {{
        \\    super();
        \\  }}
        \\
        \\  public unlock() {{
        \\    asm({{ body: [push({s})], in_arity: 0, out_arity: 1 }});
        \\  }}
        \\}}
        \\
    , .{literal});
    defer a.free(src);
    return compiler_api.compileSourceToHex(a, src, "Probe.runar.ts");
}

const Case = struct { literal: []const u8, hex: []const u8 };

const CASES = [_]Case{
    // secp256k1 group order n, 78 digits.
    .{ .literal = "115792089237316195423570985008687907852837564279074904382605163141518161494337n", .hex = "21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff00" },
    // BN254 scalar field r, 77 digits.
    .{ .literal = "21888242871839275222246405745257275088548364400416034343698204186575808495617n", .hex = "20010000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430" },
    // -(2^256 - 1), 78 digits after the minus.
    .{ .literal = "-115792089237316195423570985008687907853269984665640564039457584007913129639935n", .hex = "21ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80" },
    // 2^255: sign bit set in the top magnitude byte, so a 0x00 byte follows.
    .{ .literal = "57896044618658097711785492504343953926634992332820282019728792003956564819968n", .hex = "21000000000000000000000000000000000000000000000000000000000000008000" },
    // 10^64, 65 digits: the first length past the old buffer.
    .{ .literal = "10000000000000000000000000000000000000000000000000000000000000000n", .hex = "1b0000000000000000011f6abf64ed386eed97a7daf4f93fe9034f18" },
    .{ .literal = "-10000000000000000000000000000000000000000000000000000000000000000n", .hex = "1b0000000000000000011f6abf64ed386eed97a7daf4f93fe9034f98" },
    // Same 10^64 with digit separators.
    .{ .literal = "10_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000n", .hex = "1b0000000000000000011f6abf64ed386eed97a7daf4f93fe9034f18" },
    // secp256k1 n as a hex literal (canonicalised to 78 decimal digits).
    .{ .literal = "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n", .hex = "21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff00" },
    // Controls: 64 digits (10^64 - 1) and an i64-fit value keep their bytes.
    .{ .literal = "9999999999999999999999999999999999999999999999999999999999999999n", .hex = "1bffffffffffffffff001f6abf64ed386eed97a7daf4f93fe9034f18" },
    .{ .literal = "-36893488147419103231n", .hex = "09ffffffffffffffff81" },
};

test "F-0134: asm push() of a >64-digit literal emits the independent script-number bytes" {
    const a = std.testing.allocator;
    for (CASES) |c| {
        const hex = try compilePush(a, c.literal);
        defer a.free(hex);
        std.testing.expectEqualStrings(c.hex, hex) catch |err| {
            std.debug.print("F-0134: push({s}) emitted the wrong bytes\n", .{c.literal});
            return err;
        };
    }
}

test "F-0134: asm push() of a 1301-digit literal (2^4320 - 1) is not truncated" {
    const a = std.testing.allocator;
    // Decimal text of 2^4320 - 1 from std.math.big, independent of the parser.
    var v = try std.math.big.int.Managed.initSet(a, 1);
    defer v.deinit();
    try v.shiftLeft(&v, 4320);
    try v.addScalar(&v, -1);
    const dec = try v.toString(a, 10, .lower);
    defer a.free(dec);
    try std.testing.expectEqual(@as(usize, 1301), dec.len);
    const lit = try std.fmt.allocPrint(a, "{s}n", .{dec});
    defer a.free(lit);

    const hex = try compilePush(a, lit);
    defer a.free(hex);
    // 540 bytes of 0xff, then 0x00 for the sign: 541 = 0x021d, OP_PUSHDATA2.
    const want = try std.mem.concat(a, u8, &.{ "4d1d02", "ff" ** 540, "00" });
    defer a.free(want);
    try std.testing.expectEqualStrings(want, hex);
}
