//! F-0450 (CL-BUG-302): serializeState flattened a grouped FixedArray value
//! without looking at its shape. `[[1,2,3],[4]]` in a 2x2 field has four leaves,
//! so it was written as `[[1,2],[3,4]]`, extra leaves were dropped and missing
//! ones were written as zero.
//!
//! Proves: a value whose length differs from the declared one at any depth is
//! refused. Does NOT prove: anything about a non-array value, which still fills
//! every slot (pinned by sdk_state_fixed_array_test.zig).

const std = @import("std");
const types = @import("sdk_types.zig");
const state_mod = @import("sdk_state.zig");

const V = types.StateValue;

fn serialize(grid: V) ![]u8 {
    var names = [_][]const u8{ "grid__0__0", "grid__0__1", "grid__1__0", "grid__1__1" };
    const fields = [_]types.StateField{.{
        .name = "grid",
        .type_name = "FixedArray<FixedArray<bigint, 2>, 2>",
        .index = 0,
        .fixed_array = .{ .element_type = "FixedArray<bigint, 2>", .length = 2, .synthetic_names = &names },
    }};
    return state_mod.serializeState(std.testing.allocator, &fields, &[_]V{grid});
}

test "F-0450: a misshaped FixedArray state value is refused" {
    const one = [_]V{.{ .int = 4 }};
    const two = [_]V{ .{ .int = 1 }, .{ .int = 2 } };
    const three = [_]V{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } };
    const four_leaves = [_]V{ .{ .array_value = &three }, .{ .array_value = &one } };
    const missing_leaf = [_]V{ .{ .array_value = &two }, .{ .array_value = &one } };
    const extra_row = [_]V{ .{ .array_value = &two }, .{ .array_value = &two }, .{ .array_value = &two } };
    for ([_][]const V{ &four_leaves, &missing_leaf, &extra_row, &two }) |grid| {
        try std.testing.expectError(error.FixedArrayShapeMismatch, serialize(.{ .array_value = grid }));
    }

    const good = [_]V{ .{ .array_value = &two }, .{ .array_value = &two } };
    const hex = try serialize(.{ .array_value = &good });
    defer std.testing.allocator.free(hex);
    try std.testing.expectEqualStrings("0100000000000000" ++ "0200000000000000" ++ "0100000000000000" ++ "0200000000000000", hex);
}
