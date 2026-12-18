//! F-0639 -- the Zig SDK panicked (Debug, ReleaseSafe) or hit undefined
//! behaviour (ReleaseFast) on caller- or provider-supplied extreme values
//! instead of refusing them or computing the right answer:
//!
//!   * `encodeScriptNumber` / `encodeScriptInt` negated an i64 (`-n`), which
//!     overflows for minInt(i64). -2^63 is a valid 9-byte script number, and
//!     the Go (uint64) and Rust (i128) encoders produce it.
//!   * `encodeBigScriptNumber` converted every character with `c - '0'`
//!     unchecked (a u8 underflow below '0', garbage above '9'), and a bare
//!     "-" left no digits, so the sign step indexed an empty list.
//!   * `buildCallTransaction` / `buildDeployTransaction` summed satoshis,
//!     multiplied the size by the fee rate and cast `output_index` to u32
//!     without checks; `estimateCallFee` / `estimateDeployFee` /
//!     `selectUtxos` did the same arithmetic.
//!
//! The interpreter half (safediv / divmod / split-family bounds) is tested in
//! sdk_anf_interpreter.zig next to F-134, because it needs that file's private
//! `runAliasBody` harness.
//!
//! Proves: each listed input now returns the stated error or value instead of
//! panicking; -2^63 encodes to the sign-magnitude bytes derived by hand
//! (magnitude 2^63 = 00..00 80 little-endian, top bit set, so a 0x80 sign
//! byte is appended: 9 bytes, push header 09).
//! Does not prove: ReleaseFast behaviour (the suite runs in Debug), every
//! other unchecked arithmetic site in sdk_contract.zig's own fee and satoshi
//! bookkeeping, or anything on chain.

const std = @import("std");
const types = @import("sdk_types.zig");
const state_mod = @import("sdk_state.zig");
const call_mod = @import("sdk_call.zig");
const deploy_mod = @import("sdk_deploy.zig");

const MAX = std.math.maxInt(i64);

test "F-0639: -2^63 encodes as a script number instead of overflowing" {
    const allocator = std.testing.allocator;
    const want = "09" ++ "000000000000008080";

    const a = try state_mod.encodeScriptNumber(allocator, std.math.minInt(i64));
    defer allocator.free(a);
    try std.testing.expectEqualStrings(want, a);

    const b = try state_mod.encodeScriptInt(allocator, std.math.minInt(i64));
    defer allocator.free(b);
    try std.testing.expectEqualStrings(want, b);

    // The big-number entry point reaches the same encoder through parseInt.
    const c = try state_mod.encodeBigScriptNumber(allocator, "-9223372036854775808");
    defer allocator.free(c);
    try std.testing.expectEqualStrings(want, c);
}

test "F-0639: encodeBigScriptNumber refuses a non-decimal string" {
    const allocator = std.testing.allocator;
    // A bare sign: no digits at all.
    try std.testing.expectError(error.NotAnInteger, state_mod.encodeBigScriptNumber(allocator, "-"));
    // Past i64 (so parseInt does not take it), with a character below '0'.
    try std.testing.expectError(error.NotAnInteger, state_mod.encodeBigScriptNumber(allocator, "123456789012345678901234567890!"));
    // Past i64, with a character above '9' (was silently encoded as garbage).
    try std.testing.expectError(error.NotAnInteger, state_mod.encodeBigScriptNumber(allocator, "99999999999999999999x"));
}

const CONTRACT_UTXO = types.UTXO{
    .txid = "aa" ** 32,
    .output_index = 0,
    .satoshis = 1000,
    .script = "5100",
};

test "F-0639: buildCallTransaction refuses a negative output index" {
    var bad = CONTRACT_UTXO;
    bad.output_index = -1;
    try std.testing.expectError(error.InvalidOutputIndex, call_mod.buildCallTransaction(
        std.testing.allocator,
        bad,
        "51",
        "",
        0,
        null,
        &.{},
        100,
        null,
    ));

    const funding = [_]types.UTXO{.{ .txid = "bb" ** 32, .output_index = -1, .satoshis = 5000, .script = "5100" }};
    try std.testing.expectError(error.InvalidOutputIndex, call_mod.buildCallTransaction(
        std.testing.allocator,
        CONTRACT_UTXO,
        "51",
        "",
        0,
        null,
        &funding,
        100,
        null,
    ));
}

test "F-0639: buildCallTransaction refuses an overflowing fee or satoshi total" {
    try std.testing.expectError(error.FeeOverflow, call_mod.buildCallTransaction(
        std.testing.allocator,
        CONTRACT_UTXO,
        "51",
        "",
        0,
        null,
        &.{},
        MAX,
        null,
    ));

    const funding = [_]types.UTXO{.{ .txid = "bb" ** 32, .output_index = 0, .satoshis = MAX, .script = "5100" }};
    try std.testing.expectError(error.InvalidSatoshis, call_mod.buildCallTransaction(
        std.testing.allocator,
        CONTRACT_UTXO,
        "51",
        "",
        0,
        null,
        &funding,
        100,
        null,
    ));
}

test "F-0639: buildDeployTransaction refuses a negative output index or an overflowing total" {
    const negative = [_]types.UTXO{.{ .txid = "aa" ** 32, .output_index = -1, .satoshis = 100_000, .script = "5100" }};
    try std.testing.expectError(deploy_mod.DeployError.BuildFailed, deploy_mod.buildDeployTransaction(
        std.testing.allocator,
        "51",
        &negative,
        1000,
        null,
        100,
    ));

    const huge = [_]types.UTXO{
        .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = MAX, .script = "5100" },
        .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = MAX, .script = "5100" },
    };
    try std.testing.expectError(deploy_mod.DeployError.BuildFailed, deploy_mod.buildDeployTransaction(
        std.testing.allocator,
        "51",
        &huge,
        1000,
        null,
        100,
    ));
}

test "F-0639: fee estimators saturate and selectUtxos does not overflow" {
    try std.testing.expectEqual(@as(i64, MAX), deploy_mod.estimateDeployFee(1, 10, MAX, 0, 0));
    try std.testing.expectEqual(@as(i64, MAX), deploy_mod.estimateDeployFee(1, 10, 100, MAX, 0));
    try std.testing.expectEqual(@as(i64, MAX), call_mod.estimateCallFee(1, &.{}, 0, false, MAX));

    // The estimate saturates at maxInt(i64) and the running total is i128, so
    // selection neither panics nor wraps: it stops once 2*MAX covers
    // 1000 + MAX, and buildDeployTransaction's checked sum then refuses the
    // overflowing pair. Previously `total * rate` in the estimator panicked.
    const allocator = std.testing.allocator;
    const utxos = [_]types.UTXO{
        .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = MAX, .script = "5100" },
        .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = MAX, .script = "5100" },
    };
    const selected = try deploy_mod.selectUtxos(allocator, &utxos, 1000, 25, MAX, 0, 0);
    defer {
        for (selected) |*u| u.deinit(allocator);
        allocator.free(selected);
    }
    try std.testing.expectEqual(@as(usize, 2), selected.len);
}
