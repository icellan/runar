//! F-0249: two crypto emitters freed the same buffer twice when an allocation
//! failed.
//!
//! `nist_ec_emitters.zig` allocates the two arms of an `if`, registers an
//! `errdefer` free for each, and hands both to the tracker. The `errdefer`s
//! stayed armed after the hand-over, so a later OutOfMemory in the same
//! function freed the arms there and again in the tracker's own `deinit`.
//! `poseidon2_koalabear.zig` did the same with the three names each S-box hands
//! to the tracker.
//!
//! Each test fails one allocation (and every later one) of an emitter run over
//! `std.testing.allocator`, which aborts on a second free and fails on a leak.
//!
//! The same item: the work counter the peephole keeps for tests was a plain
//! global that every compile wrote, so compiles on two threads raced. It is per
//! thread now.
//!
//! Proves: with every allocation of the compressed-key builders failed in turn,
//! and each of the Poseidon2 permutation's first 600 (its four external
//! opening rounds start there), the failure surfaces as OutOfMemory with
//! nothing freed twice and nothing leaked; and an undisturbed run succeeds. The
//! third `if`, in point decompression, is private to nist_ec_emitters.zig and
//! has its test there.
//! A second thread's writes to the counter do not reach this thread's.
//! Does not prove: the Poseidon2 failure points past the first 600, or anything
//! about the other crypto emitters; or that `stateful_scaffold.zig`'s private
//! message buffer, made per thread in the same change, is (by reading only).
//! `stack_lower.spliced_insts` is still a plain global.

const std = @import("std");
const ec = @import("../passes/helpers/ec_emitters.zig");
const nist = @import("../passes/helpers/nist_ec_emitters.zig");
const poseidon2 = @import("../passes/helpers/poseidon2_koalabear.zig");
const registry = @import("../passes/helpers/crypto_builtins.zig");
const peephole = @import("../passes/peephole.zig");

/// Fail each of the first `limit` allocations of `build(allocator, args...)` in
/// turn (with every later one), stopping when a run needs no more than were
/// allowed. Returns the number of failing runs.
fn sweep(comptime build: anytype, args: anytype, limit: usize) !usize {
    for (0..limit) |fail_index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        const outcome: anyerror!ec.EcOpBundle = @call(.auto, build, .{failing.allocator()} ++ args);
        if (outcome) |built| {
            var bundle = built;
            defer bundle.deinit();
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expect(bundle.ops.len > 0);
            return fail_index;
        } else |err| {
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expect(err == error.OutOfMemory);
        }
    }
    return limit;
}

test "F-0249: compressed-key encoding frees its if arms once when an allocation fails" {
    inline for (.{ registry.CryptoBuiltin.p256_encode_compressed, registry.CryptoBuiltin.p384_encode_compressed }) |b| {
        const failures = try sweep(nist.buildBuiltinOps, .{b}, 100);
        try std.testing.expect(failures >= 4 and failures < 100); // it ended with a clean run
    }
}

test "F-0249: a Poseidon2 S-box frees its names once when an allocation fails" {
    try std.testing.expectEqual(@as(usize, 600), try sweep(poseidon2.buildPermuteBundleOps, .{}, 600));
}

test "F-0249: the peephole's work counter is per thread" {
    peephole.ops_visited = 5;
    defer peephole.ops_visited = 0;
    const other = try std.Thread.spawn(.{}, struct {
        fn f() void {
            peephole.ops_visited += 100;
        }
    }.f, .{});
    other.join();
    try std.testing.expectEqual(@as(usize, 5), peephole.ops_visited);
}
