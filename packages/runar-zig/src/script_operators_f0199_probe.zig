//! Evaluates one row of the shared operator table, or one refusal, through the
//! rewritten operators of fixtures/script_operators/ScriptOps.runar.zig. A Zig
//! panic ends the process, so script_operators_f0199_test.zig runs this program.
//!
//!     probe bytes|number <row>     prints the result, or "abort: <message>"
//!     probe refuse <case>

const std = @import("std");
const runar = @import("runar");
const ScriptOps = @import("ScriptOps").ScriptOps;

const Row = struct { rpn: []const []const u8, bytes: []const u8, num: ?[]const u8 = null };
const Table = struct { _doc: []const u8, rows: []const Row };

fn onPanic(message: []const u8, _: ?usize) noreturn {
    std.debug.print("abort: {s}\n", .{message});
    std.process.exit(0);
}
pub const panic = std.debug.FullPanic(onPanic);

fn evaluate(rpn: []const []const u8) [16]i64 {
    var stack: [16]i64 = @splat(0);
    var len: usize = 0;
    for (rpn) |token| {
        if (std.fmt.parseInt(i64, token, 10)) |n| {
            stack[len] = n;
            len += 1;
            continue;
        } else |_| {}
        if (std.mem.eql(u8, token, "neg") or std.mem.eql(u8, token, "not") or std.mem.eql(u8, token, "abs")) {
            stack[len - 1] = ScriptOps.applyUnary(token, stack[len - 1]);
            continue;
        }
        len -= 1;
        stack[len - 1] = ScriptOps.apply(token, stack[len - 1], stack[len]);
    }
    return stack;
}

pub fn main(init: std.process.Init) !void {
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    const mode = args.next().?;
    const what = args.next().?;
    var buf: [130]u8 = undefined;

    if (std.mem.eql(u8, mode, "refuse")) {
        const reserved: i64 = -0x6b3f_9d21_c470_0000 + 7;
        var c: ScriptOps = .{ .count = 1 };
        if (std.mem.eql(u8, what, "literals")) {
            _ = ScriptOps.literals();
        } else if (std.mem.eql(u8, what, "restore-after-halve")) {
            c.halve();
            c.restore();
        } else if (std.mem.eql(u8, what, "index-by-raw")) {
            _ = c.cellAtRaw();
        } else if (std.mem.eql(u8, what, "assert")) {
            c.check(3);
        } else if (std.mem.eql(u8, what, "wide-state")) {
            c.count = std.math.maxInt(i64);
            c.double();
        } else if (std.mem.eql(u8, what, "reserved-state")) {
            c.count = reserved;
            c.double();
        } else if (std.mem.eql(u8, what, "reserved-argument")) {
            c.average(reserved);
        } else return error.UnknownCase;
        std.debug.print("accepted\n", .{});
        return;
    }

    const parsed = try std.json.parseFromSlice(Table, init.gpa, @embedFile("fixtures/f0199-native-operators-onchain.json"), .{});
    defer parsed.deinit();
    const rpn = parsed.value.rows[try std.fmt.parseInt(usize, what, 10)].rpn;
    if (std.mem.eql(u8, rpn[rpn.len - 1], "num2bin")) {
        const stack = evaluate(rpn[0 .. rpn.len - 1]);
        const bytes = ScriptOps.atSize(stack[0], stack[1]);
        std.debug.print("{x}\n", .{bytes});
        return;
    }
    if (std.mem.eql(u8, rpn[rpn.len - 1], "pack")) {
        std.debug.print("{x}\n", .{ScriptOps.packOf(evaluate(rpn[0 .. rpn.len - 1])[0])});
        return;
    }
    const v = evaluate(rpn)[0];
    if (std.mem.eql(u8, mode, "bytes")) {
        std.debug.print("{s}\n", .{runar.script_operators.stackHex(v, &buf)});
    } else {
        std.debug.print("{s}\n", .{runar.script_operators.stackHex(ScriptOps.plusZero(v), &buf)});
    }
}
