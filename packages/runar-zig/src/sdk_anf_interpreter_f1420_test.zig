//! F-1420: the SDK ANF interpreter reads `data[i]` as the script does, the
//! unsigned value of one byte, and aborts when there is no byte at `i`. It used
//! to refuse every read as not modelled. The vectors are executed on the Spend
//! engine by conformance/negatives/f1420-bytestring-index-parity.test.ts.

const std = @import("std");
const interp = @import("sdk_anf_interpreter.zig");
const ANFValue = interp.ANFValue;

fn byteAt(data: []const u8, i: i64) !i64 {
    const allocator = std.testing.allocator;
    const args = [_][]const u8{ "t0", "t1" };
    var body = [_]interp.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .bytes = data } } } },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .int = i } } } },
        .{ .name = "t2", .value = .{ .call = .{ .func = "__array_access", .args = &args } } },
        .{ .name = "t3", .value = .{ .update_prop = .{ .name = "out", .value = "t2" } } },
    };
    var props = [_]interp.ANFProperty{.{ .name = "out", .type_name = "bigint", .readonly = false }};
    var methods = [_]interp.ANFMethod{.{ .name = "read", .params = &.{}, .body = &body, .is_public = true }};
    const anf = interp.ANFProgram{ .contract_name = "ByteStore", .properties = &props, .methods = &methods };
    var state = std.StringHashMap(ANFValue).init(allocator);
    defer state.deinit();
    try state.put("out", .{ .int = 7 });
    var env = std.StringHashMap(ANFValue).init(allocator);
    defer env.deinit();
    var next = try interp.computeNewState(allocator, &anf, "read", state, env, &.{});
    defer next.deinit();
    return next.get("out").?.int;
}

test "F-1420: the byte is unsigned" {
    for ([_]i64{ 0, 127, 128, 255 }, 0..) |want, i| {
        try std.testing.expectEqual(want, try byteAt("007f80ff", @intCast(i)));
    }
}

test "F-1420: an index without a byte aborts" {
    for ([_]i64{ 4, 5, -1, 1 << 32, std.math.maxInt(i64) }) |i| {
        try std.testing.expectError(error.ScriptNumberError, byteAt("007f80ff", i));
    }
    try std.testing.expectError(error.ScriptNumberError, byteAt("", 0));
}
