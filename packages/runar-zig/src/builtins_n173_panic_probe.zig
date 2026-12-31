// N-173 test support: a tiny standalone executable that calls one of the
// length-gated runtime builtins in builtins.zig with a bad-length operand and
// lets it panic.
//
// A Zig `@panic` aborts the whole process (and, in-process, the whole test
// binary -- see the "Zig panic aborts the whole test binary" comments
// elsewhere in builtins.zig), so the only way to assert on the exact panic
// text is out-of-process: builtins_n173_panic_probe_test.zig spawns this
// binary with a case name as argv[1], captures its stderr, and checks the
// text.
//
// argv[1] selects the case:
//   sha256Compress-state      sha256Compress-block
//   sha256Finalize-state      sha256Finalize-remaining
//   sha256Finalize-bitlen     (GK-BUG-013: msgBitLen -24, outside [0, 2^64))
//   sha256Finalize-tail       (F-0389: msgBitLen 32 for a 3-byte tail)
//   blake3Compress-chaining   blake3Compress-block
//   blake3Hash-message
//   ecPointX                  ecPointY
//   <fn>-x, <fn>-y            (F-0044: x = p, y = p) for ecPointX, ecPointY,
//                             ecEncodeCompressed, p256EncodeCompressed and
//                             p384EncodeCompressed
//   ecModReduce-zero          (D12 SECP-F1: modulus 0 aborts)
//   merkle-depth, merkle-index, merkle-negative-index, merkle-proof
//                             (F-0896: outside the domain the script accepts)
//   num2bin-size              (F-0199: OP_NUM2BIN fails on size -1)
//   safediv-min, divmod-min, muldiv-min   (F-0199: minInt(i64) / -1)
//   ok                        (control: valid-length call, exits 0)
//
// Mirrors the CLI shim pattern of analyzer_cli.zig / canonicalise_cli.zig.

const std = @import("std");
const builtins = @import("builtins.zig");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var args_list: std.ArrayListUnmanaged([]const u8) = .empty;
    defer args_list.deinit(allocator);
    var args_iter = std.process.Args.Iterator.init(init.minimal.args);
    while (args_iter.next()) |arg| try args_list.append(allocator, arg);
    const args = args_list.items;

    if (args.len < 2) {
        try writeStderr(io, "usage: runar-n173-panic-probe <case>\n");
        std.process.exit(2);
    }
    const case = args[1];

    const state32 = [_]u8{0} ** 32;
    const block64 = [_]u8{0} ** 64;
    const point64 = [_]u8{0} ** 64;

    if (std.mem.eql(u8, case, "sha256Compress-state")) {
        _ = builtins.sha256Compress(state32[0..31], &block64);
    } else if (std.mem.eql(u8, case, "sha256Compress-block")) {
        _ = builtins.sha256Compress(&state32, block64[0..63]);
    } else if (std.mem.eql(u8, case, "sha256Finalize-state")) {
        _ = builtins.sha256Finalize(state32[0..31], "", 0);
    } else if (std.mem.eql(u8, case, "sha256Finalize-remaining")) {
        const remaining_120 = [_]u8{0} ** 120;
        _ = builtins.sha256Finalize(&state32, &remaining_120, 0);
    } else if (std.mem.eql(u8, case, "sha256Finalize-bitlen")) {
        _ = builtins.sha256Finalize(&state32, "abc", -24);
    } else if (std.mem.eql(u8, case, "sha256Finalize-tail")) {
        _ = builtins.sha256Finalize(&state32, "abc", 32);
    } else if (std.mem.eql(u8, case, "blake3Compress-chaining")) {
        _ = builtins.blake3Compress(state32[0..31], &block64);
    } else if (std.mem.eql(u8, case, "blake3Compress-block")) {
        _ = builtins.blake3Compress(&state32, block64[0..63]);
    } else if (std.mem.eql(u8, case, "blake3Hash-message")) {
        const message_65 = [_]u8{0} ** 65;
        _ = builtins.blake3Hash(&message_65);
    } else if (std.mem.eql(u8, case, "ecPointX")) {
        _ = builtins.ecPointX(point64[0..63]);
    } else if (std.mem.eql(u8, case, "ecPointY")) {
        _ = builtins.ecPointY(point64[0..63]);
    } else if (try runCoordinateCase(case)) {
        // F-0044: returned a value. Falls through to "did not panic".
    } else if (std.mem.eql(u8, case, "ecModReduce-zero")) {
        // D12 SECP-F1: OP_MOD by zero aborts the script; the mock returned 0.
        _ = builtins.ecModReduce(5, 0);
    } else if (std.mem.eql(u8, case, "merkle-depth")) {
        _ = builtins.merkleRootSha256(&state32, "", 0, 65);
    } else if (std.mem.eql(u8, case, "merkle-index")) {
        _ = builtins.merkleRootSha256(&state32, &block64, 4, 2);
    } else if (std.mem.eql(u8, case, "merkle-negative-index")) {
        _ = builtins.merkleRootHash256(&state32, &block64, -1, 2);
    } else if (std.mem.eql(u8, case, "merkle-proof")) {
        _ = builtins.merkleRootHash256(&state32, &([_]u8{0} ** 65), 0, 2);
    } else if (std.mem.eql(u8, case, "num2bin-size")) {
        _ = builtins.num2bin(@as(i64, 5), -1);
    } else if (std.mem.eql(u8, case, "safediv-min")) {
        _ = builtins.safediv(std.math.minInt(i64), -1);
    } else if (std.mem.eql(u8, case, "divmod-min")) {
        _ = builtins.divmod(std.math.minInt(i64), -1);
    } else if (std.mem.eql(u8, case, "muldiv-min")) {
        _ = builtins.mulDiv(std.math.minInt(i64), 1, -1);
    } else if (std.mem.eql(u8, case, "ok")) {
        // Control: valid-length operands must not panic.
        _ = builtins.sha256Compress(&state32, &block64);
        _ = builtins.merkleRootSha256(&state32, &block64, 3, 2);
        std.process.exit(0);
    } else {
        try writeStderr(io, "unknown case\n");
        std.process.exit(2);
    }

    // Unreachable for every bad-length case above: the builtin panics before
    // returning. Reaching here means the case did NOT abort, which the test
    // must treat as a failure of the thing under test, not a probe bug.
    try writeStderr(io, "did not panic\n");
    std.process.exit(3);
}

/// F-0044: `<fn>-x` / `<fn>-y` calls `fn` on a point whose x / y is exactly p,
/// the other coordinate 0. Returns false when `case` is not one of these.
fn runCoordinateCase(case: []const u8) !bool {
    if (case.len < 2 or case[case.len - 2] != '-') return false;
    const at_x = switch (case[case.len - 1]) {
        'x' => true,
        'y' => false,
        else => return false,
    };
    const name = case[0 .. case.len - 2];

    const secp_p = try hexArray(32, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    const p256_p = try hexArray(32, "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    const p384_p = try hexArray(48, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");

    if (std.mem.eql(u8, name, "ecPointX")) {
        _ = builtins.ecPointX(&pointAt(32, secp_p, at_x));
    } else if (std.mem.eql(u8, name, "ecPointY")) {
        _ = builtins.ecPointY(&pointAt(32, secp_p, at_x));
    } else if (std.mem.eql(u8, name, "ecEncodeCompressed")) {
        _ = builtins.ecEncodeCompressed(&pointAt(32, secp_p, at_x));
    } else if (std.mem.eql(u8, name, "p256EncodeCompressed")) {
        _ = builtins.p256EncodeCompressed(&pointAt(32, p256_p, at_x));
    } else if (std.mem.eql(u8, name, "p384EncodeCompressed")) {
        _ = builtins.p384EncodeCompressed(&pointAt(48, p384_p, at_x));
    } else return false;
    return true;
}

fn hexArray(comptime n: usize, comptime hex: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex);
    return out;
}

fn pointAt(comptime n: usize, coord: [n]u8, at_x: bool) [2 * n]u8 {
    var out: [2 * n]u8 = undefined;
    @memset(&out, 0);
    const offset: usize = if (at_x) 0 else n;
    @memcpy(out[offset..][0..n], &coord);
    return out;
}

fn writeStderr(io: std.Io, data: []const u8) !void {
    var buf: [4096]u8 = undefined;
    var w = std.Io.File.stderr().writer(io, &buf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}
