//! X-0007: a lone carriage return (`\r` not followed by `\n`) is refused on
//! the .runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go surfaces by
//! `compiler_api.parseSource`, before any tokenizer runs (.runar.go since F-0263), with the diagnostic
//! every tier shares. Line = 1 + the LFs before the CR; column = 1 + the
//! UTF-8 bytes since the last LF.
//!
//! What this proves: the guard fires for each of those eight surfaces (and for
//! no file name, which means .runar.ts), reports the first lone CR at the right
//! position, and stays silent on CRLF, on .runar.py (X-0006: a line
//! break there) and on an unknown extension.
//! The per-format entries (`parseTs`, `parseSol`, `parseMove`, `parseRust`,
//! `parseRuby`, `parseZig`, `parseJava`, `parseGo`) carry the same guard, as they carry
//! the size guard (N-136): called directly on each format's comment-CR P2PKH
//! they refuse and return no contract.
//! What it does NOT prove: end-to-end compiles or the other tiers (see
//! conformance/negatives/x0007-lone-cr-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const parse_move = @import("../passes/parse_move.zig");
const parse_rust = @import("../passes/parse_rust.zig");
const parse_zig = @import("../passes/parse_zig.zig");
const parse_ruby = @import("../passes/parse_ruby.zig");
const parse_java = @import("../passes/parse_java.zig");
const parse_go = @import("../passes/parse_go.zig");

const EXTS = [_][]const u8{ ".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go" };
const UPPER = [_][]const u8{ ".RUNAR.TS", ".RUNAR.SOL", ".RUNAR.MOVE", ".RUNAR.RS", ".RUNAR.ZIG", ".RUNAR.RB", ".RUNAR.JAVA", ".RUNAR.GO" };

fn expectRefused(work: std.mem.Allocator, file: []const u8, src: []const u8, line: usize, col: usize) !void {
    const want = try std.fmt.allocPrint(work, "lone carriage return (\\r not followed by \\n) at line {d}, column {d} is not allowed in a source file; use \\n or \\r\\n line endings", .{ line, col });
    const r = compiler_api.parseSource(work, src, file);
    if (r.errors.len != 1 or !std.mem.eql(u8, r.errors[0], want)) {
        std.debug.print("{s} {any}: got {d} errors, first: {s}\n", .{ file, src, r.errors.len, if (r.errors.len > 0) r.errors[0] else "" });
        return error.TestUnexpectedResult;
    }
}

fn expectSilent(work: std.mem.Allocator, file: []const u8, src: []const u8) !void {
    const r = compiler_api.parseSource(work, src, file);
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "lone carriage return") != null) {
            std.debug.print("{s}: guard fired: {s}\n", .{ file, e });
            return error.TestUnexpectedResult;
        }
    }
}

test "X-0007: a lone CR is refused with the shared diagnostic" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefused(work, "X.runar.sol", "a\r\nbb\rc", 2, 3);
    try expectRefused(work, "X.runar.move", "// \u{e9}\r", 1, 6);
    try expectRefused(work, "X.runar.java", "x\r\r\ny\r", 1, 2);
    try expectRefused(work, "", "// c\rclass X {}", 1, 5);
    // F-0263: inside a backtick string too, where Go discards the CR.
    try expectRefused(work, "X.runar.go", "package p\nvar x = `a\rb`", 2, 11);
    for (EXTS, UPPER) |ext, up| {
        const f = try std.fmt.allocPrint(work, "X{s}", .{ext});
        try expectRefused(work, f, "\r", 1, 1);
        try expectRefused(work, f, "a // c\rb", 1, 7);
        try expectRefused(work, try std.fmt.allocPrint(work, "X{s}", .{up}), "a\rb", 1, 2);
    }
}

test "X-0007: the guard is silent on CRLF, .runar.py and an unknown extension" {
    // Expected refusals from the parsers themselves: keep them off stderr.
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectSilent(work, "X.runar.py", "a  # c\rb");
    try expectSilent(work, "X.txt", "\r");
    for (EXTS) |ext| try expectSilent(work, try std.fmt.allocPrint(work, "X{s}", .{ext}), "a\r\nb\r\n");
}

fn containsIgnoreCase(hay: []const u8, needle: []const u8) bool {
    return std.ascii.indexOfIgnoreCase(hay, needle) != null;
}

test "X-0007: the per-format parse entries refuse the comment-CR P2PKH directly" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const io = std.testing.io;
    const entries = .{
        .{ "ts/p2pkh/P2PKH.runar.ts", "//", parse_ts.parseTs },
        .{ "sol/p2pkh/P2PKH.runar.sol", "//", parse_sol.parseSol },
        .{ "move/p2pkh/P2PKH.runar.move", "//", parse_move.parseMove },
        .{ "rust/p2pkh/P2PKH.runar.rs", "//", parse_rust.parseRust },
        .{ "zig/p2pkh/P2PKH.runar.zig", "//", parse_zig.parseZig },
        .{ "ruby/p2pkh/P2PKH.runar.rb", "#", parse_ruby.parseRuby },
        .{ "java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", parse_java.parseJava },
        .{ "go/p2pkh/P2PKH.runar.go", "//", parse_go.parseGo },
    };
    inline for (entries) |e| {
        const path = "../../examples/" ++ e[0];
        const raw = try std.Io.Dir.cwd().readFileAlloc(io, path, work, .limited(1024 * 1024));
        var lines: std.ArrayListUnmanaged([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, raw, '\n');
        while (it.next()) |l| try lines.append(work, l);
        var hi: ?usize = null;
        var ci: ?usize = null;
        for (lines.items, 0..) |l, i| {
            if (hi == null and containsIgnoreCase(l, "hash160(") and (containsIgnoreCase(l, "assert") or containsIgnoreCase(l, "require"))) {
                hi = i;
            } else if (hi != null and ci == null and (containsIgnoreCase(l, "checksig(") or containsIgnoreCase(l, "check_sig("))) {
                ci = i;
            }
        }
        const h = hi.?;
        const c = ci.?;
        const head = try std.mem.join(work, "\n", lines.items[0 .. h + 1]);
        const tail = try std.mem.join(work, "\n", lines.items[c..]);
        const src = try std.mem.concat(work, u8, &.{ head, "  " ++ e[1] ++ " c\r", tail });
        const want = try std.fmt.allocPrint(work, "lone carriage return (\\r not followed by \\n) at line {d}, column {d} is not allowed in a source file; use \\n or \\r\\n line endings", .{ h + 1, lines.items[h].len + ("  " ++ e[1] ++ " c").len + 1 });
        const file = comptime std.fs.path.basename(e[0]);
        const r = e[2](work, src, file);
        if (r.contract != null or r.errors.len != 1 or !std.mem.eql(u8, r.errors[0], want)) {
            std.debug.print("{s}: contract={} errors={d} first={s}\n", .{ file, r.contract != null, r.errors.len, if (r.errors.len > 0) r.errors[0] else "" });
            return error.TestUnexpectedResult;
        }
        const ok = e[2](work, raw, file);
        if (ok.contract == null or ok.errors.len != 0) {
            std.debug.print("{s}: LF copy no longer parses\n", .{file});
            return error.TestUnexpectedResult;
        }
    }
}
