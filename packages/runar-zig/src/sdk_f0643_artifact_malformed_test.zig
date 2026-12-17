//! F-0643 -- `RunarArtifact.fromJson` panicked on malformed artifacts (an
//! illegal union access on a non-object root or entry, an `@intCast` of a
//! negative or float value; undefined behaviour in ReleaseFast) and silently
//! defaulted a missing `paramIndex` / `byteOffset` to 0, which splices param 0
//! at byte 0. A non-string `unsoundPrimitives` entry was dropped from the
//! R-062 gate, and the ABI param arrays leaked their parsed entries when a
//! later one failed.
//!
//! Proves: each malformed artifact below is refused with error.InvalidArtifact,
//! and nothing parsed before the refusal leaks (std.testing.allocator); a
//! well-formed artifact with every touched field still parses to the same
//! values. Does not prove: refusal of malformed shapes in fields this item did
//! not touch, or ReleaseFast behaviour.

const std = @import("std");
const types = @import("sdk_types.zig");

fn expectInvalid(json: []const u8) !void {
    std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(std.testing.allocator, json)) catch |e| {
        std.debug.print("F-0643: not refused: {s}\n", .{json});
        return e;
    };
}

test "F-0643: fromJson refuses the item's three malformed artifacts" {
    try expectInvalid("[]");
    try expectInvalid("{\"constructorSlots\":[{}]}");
    try expectInvalid(
        \\{"stateFields":[{"name":"a","type":"bigint","index":0,
        \\ "fixedArray":{"elementType":"bigint","length":-1,"syntheticNames":[]}}]}
    );
}

test "F-0643: fromJson refuses malformed slots, indices and entries" {
    const cases = [_][]const u8{
        // constructorSlots: a missing field, a float, a negative, a non-object.
        "{\"constructorSlots\":[{\"paramIndex\":0}]}",
        "{\"constructorSlots\":[{\"byteOffset\":3}]}",
        "{\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":1.5}]}",
        "{\"constructorSlots\":[{\"paramIndex\":-1,\"byteOffset\":0}]}",
        "{\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0,\"fixedValueByteLength\":-1}]}",
        "{\"constructorSlots\":[7]}",
        // codeSepIndexSlots / codePartLenSlots: missing fields.
        "{\"codeSepIndexSlots\":[{\"byteOffset\":0}]}",
        "{\"codePartLenSlots\":[{}]}",
        // codeSeparatorIndices: a non-integer entry used to become 0.
        "{\"codeSeparatorIndices\":[1,\"x\"]}",
        "{\"codeSeparatorIndex\":4294967296}",
        // stateFields / ABI entries that are not objects.
        "{\"stateFields\":[1]}",
        "{\"abi\":{\"methods\":[1]}}",
        "{\"abi\":{\"constructor\":{\"params\":[{\"name\":\"a\",\"type\":\"bigint\"},1]}}}",
        "{\"abi\":{\"methods\":[{\"name\":\"m\",\"params\":[{\"name\":\"a\",\"type\":\"bigint\"},1]}]}}",
        // R-062: a non-string unsoundPrimitives entry.
        "{\"unsoundPrimitives\":[\"verifySP1FRI\",7]}",
    };
    for (cases) |json| try expectInvalid(json);
}

test "F-0643: a well-formed artifact still parses every touched field" {
    const json =
        \\{"contractName":"C","script":"51",
        \\ "abi":{"constructor":{"params":[{"name":"a","type":"bigint"}]},
        \\        "methods":[{"name":"m","isPublic":true,"params":[{"name":"b","type":"bigint"}]}]},
        \\ "constructorSlots":[{"paramIndex":0,"byteOffset":3,"fixedValueByteLength":20}],
        \\ "codeSepIndexSlots":[{"byteOffset":5,"codeSepIndex":9}],
        \\ "codePartLenSlots":[{"byteOffset":7}],
        \\ "codeSeparatorIndex":2,"codeSeparatorIndices":[2,4],
        \\ "unsoundPrimitives":["verifySP1FRI"],
        \\ "stateFields":[{"name":"s","type":"bigint","index":0,
        \\   "fixedArray":{"elementType":"bigint","length":2,"syntheticNames":["s__0","s__1"]}}]}
    ;
    var art = try types.RunarArtifact.fromJson(std.testing.allocator, json);
    defer art.deinit();
    try std.testing.expectEqual(@as(usize, 1), art.constructor_slots.len);
    try std.testing.expectEqual(@as(i32, 0), art.constructor_slots[0].param_index);
    try std.testing.expectEqual(@as(i32, 3), art.constructor_slots[0].byte_offset);
    try std.testing.expectEqual(@as(?i32, 20), art.constructor_slots[0].fixed_value_byte_length);
    try std.testing.expectEqual(@as(i32, 9), art.code_sep_index_slots[0].code_sep_index);
    try std.testing.expectEqual(@as(i32, 7), art.code_part_len_slots[0].byte_offset);
    try std.testing.expectEqual(@as(?i32, 2), art.code_separator_index);
    try std.testing.expectEqualSlices(i32, &.{ 2, 4 }, art.code_separator_indices);
    try std.testing.expectEqual(@as(usize, 1), art.unsound_primitives.len);
    try std.testing.expectEqual(@as(usize, 1), art.abi.methods[0].params.len);
    try std.testing.expectEqual(@as(u32, 2), art.state_fields[0].fixed_array.?.length);
}
