//! F-0415 (CL-BUG-096) — an `--ir` loop's `step` must be 1 or -1, and its
//! `count` must be present.
//!
//! `ir/json.zig` read any integer step as its sign: 0 and 2 became 1, -2
//! became -1. The other six tiers honoured the literal value, so the same
//! input compiled to different scripts across tiers, and no frontend can
//! produce a non-unit step in the first place. The loader now refuses any
//! other value with `InvalidLoopStep`.
//!
//! The reviewer's other two Zig claims were stale at 4411dbb1f: a missing
//! `count` was already `MissingField` (pinned below as a regression), and the
//! iterator `start + n*step` is summed in i128 since F-0024.
//!
//! WHAT THESE TESTS PROVE: step 0, 2 and -2 are refused with
//! `InvalidLoopStep`; step 1, -1, null and absent still load; a missing count
//! is `MissingField`.
//!
//! WHAT THEY DO NOT PROVE: the CLI exit status (the cross-tier gate
//! `conformance/negatives/f0415-ir-loop-count-step-parity.test.ts` covers it)
//! or the emitted bytes of the accepted shapes.

const std = @import("std");
const json_parser = @import("../ir/json.zig");

/// A one-method contract whose single loop carries `fields` verbatim.
fn loopIr(allocator: std.mem.Allocator, fields: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"L","parentClass":"SmartContract","properties":[],"methods":[{{"name":"unlock","isPublic":true,"params":[],"body":[{{"name":"t0","value":{{"kind":"loop",{s}"iterVar":"i","body":[{{"name":"t1","value":{{"kind":"load_const","value":0}}}}]}}}},{{"name":"_ok","value":{{"kind":"load_const","value":true}}}},{{"name":"_ok_assert","value":{{"kind":"assert","value":"_ok"}}}}]}}]}}
    , .{fields});
}

fn expectRefused(expected: anyerror, fields: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(expected, json_parser.parseANFProgram(a, try loopIr(a, fields)));
}

fn expectParses(fields: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    _ = try json_parser.parseANFProgram(a, try loopIr(a, fields));
}

test "F-0415: a loop step other than 1 or -1 is refused" {
    try expectRefused(error.InvalidLoopStep, "\"count\":2,\"step\":0,");
    try expectRefused(error.InvalidLoopStep, "\"count\":2,\"step\":2,");
    try expectRefused(error.InvalidLoopStep, "\"count\":2,\"step\":-2,");
}

test "F-0415: a loop with no count is refused" {
    try expectRefused(error.MissingField, "\"step\":1,");
}

test "F-0415 control: unit, null and absent steps load" {
    try expectParses("\"count\":2,\"step\":1,");
    try expectParses("\"count\":2,\"step\":-1,");
    try expectParses("\"count\":2,\"step\":null,");
    try expectParses("\"count\":2,");
}
