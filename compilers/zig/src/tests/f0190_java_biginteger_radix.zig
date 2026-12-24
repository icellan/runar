//! F-0190 (CL-BUG-178): `new BigInteger(str, radix)` in a `.runar.java`
//! source folds to the value java.math.BigInteger gives it.
//!
//! The defect, in `parse_java.zig`'s `parseNewExpr`: the radix argument was
//! consumed and ignored, and the string was decoded as decimal, so
//! `new BigInteger("10", 16)` folded to 10 where Java and the other six tiers
//! read 16 (the audit probe JavaRadix compiled to `5a9c`, OP_10, accepting
//! a = 10 and refusing a = 16 on bitcoin-sv), `("101", 2)` folded to 101 and
//! `("102", 2)` compiled although Java throws. Hex digits made it refuse
//! (`"ff", 16`). The decimal string was also copied into a 128-byte buffer and
//! the rest dropped, so a 200-digit string folded to its first 128 digits.
//!
//! What this proves, at the parser: the property initializer
//! `new BigInteger(<s>, <radix>)` is the literal Java gives it for radix 16, 2
//! and 36 (signed, upper and lower case, past i64), a 200-digit decimal string
//! keeps every digit, and a digit outside the radix, an empty string and a
//! radix outside 2..36 are refused with `cannot parse 'new BigInteger("<s>",
//! <radix>)'`. The radix-10 path (`new BigInteger("10")`) is unchanged.
//! What it does NOT prove: anything past the parser (see
//! conformance/negatives/f0190-java-biginteger-radix-parity.test.ts), or a
//! radix that is not an integer literal (still refused as before).

const std = @import("std");
const types = @import("../ir/types.zig");
const parse_java = @import("../passes/parse_java.zig");

fn source(work: std.mem.Allocator, args: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import java.math.BigInteger;
        \\import runar.lang.SmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.annotations.Readonly;
        \\import static runar.lang.Builtins.assertThat;
        \\class T extends SmartContract {{
        \\    @Readonly BigInteger k = new BigInteger({s});
        \\    T() {{ super(); }}
        \\    @Public
        \\    void unlock(BigInteger a) {{
        \\        assertThat(a == this.k);
        \\    }}
        \\}}
        \\
    , .{args});
}

fn initializerOf(work: std.mem.Allocator, args: []const u8) !types.Expression {
    const r = parse_java.parseJava(work, try source(work, args), "T.runar.java");
    if (r.errors.len != 0 or r.contract == null) {
        std.debug.print("F-0190: new BigInteger({s}) not parsed; {d} errors\n", .{ args, r.errors.len });
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    return r.contract.?.properties[0].initializer orelse error.TestUnexpectedResult;
}

fn expectInt(work: std.mem.Allocator, args: []const u8, want: i64) !void {
    const e = try initializerOf(work, args);
    if (e != .literal_int or e.literal_int != want) {
        std.debug.print("F-0190: new BigInteger({s}) is not {d}: {s}\n", .{ args, want, @tagName(e) });
        return error.TestUnexpectedResult;
    }
}

fn expectBig(work: std.mem.Allocator, args: []const u8, want: []const u8) !void {
    const e = try initializerOf(work, args);
    if (e != .literal_bigint or !std.mem.eql(u8, e.literal_bigint, want)) {
        std.debug.print("F-0190: new BigInteger({s}) is not {s}: {s}\n", .{ args, want, @tagName(e) });
        return error.TestUnexpectedResult;
    }
}

fn expectRefused(work: std.mem.Allocator, args: []const u8, msg: []const u8) !void {
    const r = parse_java.parseJava(work, try source(work, args), "T.runar.java");
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, msg) != null) return;
    }
    std.debug.print("F-0190: new BigInteger({s}) not refused with `{s}`; {d} errors\n", .{ args, msg, r.errors.len });
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

test "F-0190: new BigInteger(s, radix) honours the radix" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // Audit probes JavaRadix / JavaRadix2.
    try expectInt(work, "\"10\", 16", 16);
    try expectInt(work, "\"ff\", 16", 255);
    try expectInt(work, "\"-FF\", 16", -255);
    try expectInt(work, "\"+ff\", 16", 255);
    try expectInt(work, "\"101\", 2", 5);
    try expectInt(work, "\"-z\", 36", -35);
    // secp256k1's group order, past i64.
    try expectBig(
        work,
        "\"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141\", 16",
        "115792089237316195423570985008687907852837564279074904382605163141518161494337",
    );
    // Radix 10, explicit or not, keeps the decimal path.
    try expectInt(work, "\"10\", 10", 10);
    try expectInt(work, "\"10\"", 10);
}

test "F-0190: a decimal string longer than 128 characters keeps every digit" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // "1" followed by 199 "2"s, built at run time.
    const digits = try work.alloc(u8, 200);
    @memset(digits, '2');
    digits[0] = '1';
    try expectBig(work, try std.fmt.allocPrint(work, "\"{s}\"", .{digits}), digits);
}

test "F-0190: a string or radix java.math.BigInteger rejects is refused" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefused(work, "\"g\", 16", "cannot parse 'new BigInteger(\"g\", 16)'");
    try expectRefused(work, "\"102\", 2", "cannot parse 'new BigInteger(\"102\", 2)'");
    try expectRefused(work, "\"\", 16", "cannot parse 'new BigInteger(\"\", 16)'");
    try expectRefused(work, "\"-\", 16", "cannot parse 'new BigInteger(\"-\", 16)'");
    try expectRefused(work, "\"ff\", 1", "cannot parse 'new BigInteger(\"ff\", 1)'");
    try expectRefused(work, "\"ff\", 37", "cannot parse 'new BigInteger(\"ff\", 37)'");
}
