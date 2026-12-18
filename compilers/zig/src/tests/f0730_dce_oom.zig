//! F-0730: DCE's error cleanup visited uninitialised hash maps.
//!
//! `eliminateDeadBindingsFiltered` allocates `own_refs`, one reference set per
//! binding, and registered a cleanup that deinitialises EVERY slot before it
//! had initialised any of them: slot `i` was initialised only when the loop
//! reached binding `i`, and collecting that binding's references can fail. An
//! allocation failure partway through therefore ran `deinit` on `undefined`
//! maps, so an ordinary OutOfMemory became an invalid free.
//!
//! The bindings below put a name into the reference set from the second binding
//! on, so the failing allocation lands after slot 0 is initialised and before
//! slots 2 and 3 are.
//!
//! Proves: with every allocation of one DCE run failed in turn, over
//! `std.testing.allocator` (which aborts on a bad free and fails on a leak),
//! each failure surfaces as OutOfMemory and the run with no failure left
//! returns all four bindings. Does not prove: failures in a second fixpoint
//! iteration, which this input never reaches (nothing is dead, so one iteration
//! runs); `std.testing.FailingAllocator` fails the chosen allocation and every
//! later one, which is enough for this path.
//!
//! Host note: written against Zig 0.16.0 (CI). It has been checked by reading,
//! `zig ast-check` and `zig fmt --check` only; the host's Zig 0.17.1 cannot
//! build this repo.

const std = @import("std");
const dce = @import("../passes/dce.zig");
const types = @import("../ir/types.zig");

test "F-0730: DCE under allocation failure returns OutOfMemory without visiting uninitialised maps" {
    const alloc = std.testing.allocator;

    var body = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } }, .source_loc = null },
        .{ .name = "t1", .value = .{ .bin_op = .{ .op = "+", .left = "t0", .right = "t0" } }, .source_loc = null },
        .{ .name = "t2", .value = .{ .bin_op = .{ .op = "+", .left = "t1", .right = "t0" } }, .source_loc = null },
        .{ .name = "t3", .value = .{ .assert = .{ .value = "t2" } }, .source_loc = null },
    };

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = fail_index });
        const outcome = dce.eliminateDeadBindings(failing.allocator(), &body);
        if (outcome) |kept| {
            defer alloc.free(kept);
            // No failure left to induce: every allocation of the run was swept.
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(@as(usize, 4), kept.len);
            break;
        } else |err| {
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expect(err == error.OutOfMemory);
        }
    }
    // The own_refs array, at least two reference sets' allocations and the
    // result were swept, so the failing allocation reached past slot 0.
    try std.testing.expect(fail_index >= 4);
}
