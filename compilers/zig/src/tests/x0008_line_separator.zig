//! X-0008: VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in a
//! source of every format (.runar.py and .runar.go included), by
//! `compiler_api.parseSource` and by every per-format parse entry, before any
//! tokenizer runs, with the diagnostic every tier shares:
//!
//!   line separator U+XXXX at line N, column M is not allowed in a source file
//!
//! Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
//! Before the fix, P2PKH with `<hash160 assert>  // c<SEP><checkSig assert>`
//! compiled to `a9008777` (no signature check) in this tier for every format
//! and separator.
//!
//! What this proves: for the nine P2PKH examples x five separators x {after a
//! comment, after a statement, at EOF, as first char}, `parseSource` refuses
//! with the shared diagnostic at the right position; each direct entry refuses
//! the comment shape and returns no contract; the first offending character
//! wins (a lone CR first keeps its X-0007 message; .go/.py still allow a lone
//! CR); the LF copies still parse.
//! What it does NOT prove: end-to-end compiles or the other tiers (see
//! conformance/negatives/x0008-line-separator-parity.test.ts).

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
const parse_python = @import("../passes/parse_python.zig");

const SEPS = [_]struct { cp: u21, bytes: []const u8 }{
    .{ .cp = 0x2028, .bytes = "\u{2028}" },
    .{ .cp = 0x2029, .bytes = "\u{2029}" },
    .{ .cp = 0x85, .bytes = "\u{85}" },
    .{ .cp = 0x0b, .bytes = "\x0b" },
    .{ .cp = 0x0c, .bytes = "\x0c" },
};

fn msg(work: std.mem.Allocator, cp: u21, line: usize, col: usize) ![]const u8 {
    return std.fmt.allocPrint(work, "line separator U+{X:0>4} at line {d}, column {d} is not allowed in a source file", .{ cp, line, col });
}

fn containsIgnoreCase(hay: []const u8, needle: []const u8) bool {
    return std.ascii.indexOfIgnoreCase(hay, needle) != null;
}

const Shape = struct { name: []const u8, src: []const u8, line: usize, col: usize };

/// The four shapes of `raw` with separator `sep` and comment marker `cm`.
fn shapes(work: std.mem.Allocator, raw: []const u8, cm: []const u8, sep: []const u8) ![4]Shape {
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
    const cmt = try std.mem.concat(work, u8, &.{ "  ", cm, " c" });
    return .{
        .{ .name = "after a comment", .src = try std.mem.concat(work, u8, &.{ head, cmt, sep, tail }), .line = h + 1, .col = lines.items[h].len + cmt.len + 1 },
        .{ .name = "after a statement", .src = try std.mem.concat(work, u8, &.{ head, sep, tail }), .line = h + 1, .col = lines.items[h].len + 1 },
        .{ .name = "at EOF", .src = try std.mem.concat(work, u8, &.{ raw, sep }), .line = lines.items.len, .col = 1 },
        .{ .name = "as first char", .src = try std.mem.concat(work, u8, &.{ sep, raw }), .line = 1, .col = 1 },
    };
}

const ENTRIES = .{
    .{ "ts/p2pkh/P2PKH.runar.ts", "//", parse_ts.parseTs },
    .{ "sol/p2pkh/P2PKH.runar.sol", "//", parse_sol.parseSol },
    .{ "move/p2pkh/P2PKH.runar.move", "//", parse_move.parseMove },
    .{ "rust/p2pkh/P2PKH.runar.rs", "//", parse_rust.parseRust },
    .{ "zig/p2pkh/P2PKH.runar.zig", "//", parse_zig.parseZig },
    .{ "ruby/p2pkh/P2PKH.runar.rb", "#", parse_ruby.parseRuby },
    .{ "java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", parse_java.parseJava },
    .{ "go/p2pkh/P2PKH.runar.go", "//", parse_go.parseGo },
    .{ "python/p2pkh/P2PKH.runar.py", "#", parse_python.parsePython },
};

test "X-0008: parseSource refuses every separator in every shape on all nine surfaces" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const io = std.testing.io;
    inline for (ENTRIES) |e| {
        const raw = try std.Io.Dir.cwd().readFileAlloc(io, "../../examples/" ++ e[0], work, .limited(1024 * 1024));
        const file = comptime std.fs.path.basename(e[0]);
        for (SEPS) |sep| {
            for (try shapes(work, raw, e[1], sep.bytes)) |s| {
                const want = try msg(work, sep.cp, s.line, s.col);
                const r = compiler_api.parseSource(work, s.src, file);
                if (r.contract != null or r.errors.len != 1 or !std.mem.eql(u8, r.errors[0], want)) {
                    std.debug.print("{s} U+{X:0>4} {s}: contract={} errors={d} first={s}\n", .{ file, sep.cp, s.name, r.contract != null, r.errors.len, if (r.errors.len > 0) r.errors[0] else "" });
                    return error.TestUnexpectedResult;
                }
            }
        }
        const ok = compiler_api.parseSource(work, raw, file);
        if (ok.contract == null or ok.errors.len != 0) {
            std.debug.print("{s}: LF copy no longer parses\n", .{file});
            return error.TestUnexpectedResult;
        }
    }
}

test "X-0008: position, first offending character, .go/.py lone CR still allowed" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const cr = "lone carriage return (\\r not followed by \\n) at line 1, column 2 is not allowed in a source file; use \\n or \\r\\n line endings";
    const cases = [_]struct { file: []const u8, src: []const u8, want: []const u8 }{
        .{ .file = "X.runar.sol", .src = "// \u{e9}\u{2028}", .want = try msg(work, 0x2028, 1, 6) },
        .{ .file = "X.runar.py", .src = "a\nb\u{1F600}\x0c", .want = try msg(work, 0x0c, 2, 6) },
        .{ .file = "X.runar.move", .src = "a\rb\u{85}", .want = cr },
        .{ .file = "X.runar.move", .src = "a\u{85}b\r", .want = try msg(work, 0x85, 1, 2) },
        .{ .file = "X.runar.go", .src = "a\rb\u{2029}", .want = try msg(work, 0x2029, 1, 4) },
        .{ .file = "X.runar.py", .src = "a\rb\x0b", .want = try msg(work, 0x0b, 1, 4) },
        .{ .file = "", .src = "// c\u{2028}class X {}", .want = try msg(work, 0x2028, 1, 5) },
        .{ .file = "X.RUNAR.GO", .src = "\x0b", .want = try msg(work, 0x0b, 1, 1) },
    };
    for (cases) |c| {
        const r = compiler_api.parseSource(work, c.src, c.file);
        if (r.errors.len != 1 or !std.mem.eql(u8, r.errors[0], c.want)) {
            std.debug.print("{s} {any}: got {d} errors, first: {s}\n", .{ c.file, c.src, r.errors.len, if (r.errors.len > 0) r.errors[0] else "" });
            return error.TestUnexpectedResult;
        }
    }
}

test "X-0008: the per-format parse entries refuse a separator after a comment directly" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const io = std.testing.io;
    inline for (ENTRIES) |e| {
        const raw = try std.Io.Dir.cwd().readFileAlloc(io, "../../examples/" ++ e[0], work, .limited(1024 * 1024));
        const file = comptime std.fs.path.basename(e[0]);
        for (SEPS) |sep| {
            const s = (try shapes(work, raw, e[1], sep.bytes))[0];
            const want = try msg(work, sep.cp, s.line, s.col);
            const r = e[2](work, s.src, file);
            if (r.contract != null or r.errors.len != 1 or !std.mem.eql(u8, r.errors[0], want)) {
                std.debug.print("{s} U+{X:0>4}: contract={} errors={d} first={s}\n", .{ file, sep.cp, r.contract != null, r.errors.len, if (r.errors.len > 0) r.errors[0] else "" });
                return error.TestUnexpectedResult;
            }
        }
        const ok = e[2](work, raw, file);
        if (ok.contract == null or ok.errors.len != 0) {
            std.debug.print("{s}: LF copy no longer parses\n", .{file});
            return error.TestUnexpectedResult;
        }
    }
}
