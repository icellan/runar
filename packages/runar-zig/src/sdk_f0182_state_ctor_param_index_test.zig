//! F-0182 (CL-BUG-125): state fields are seeded from
//! constructor_args[ctorParamIndex].
//!
//! `stateFields[].index` is the declaration position among ALL properties
//! (initialized ones included), so it is not a constructor-argument position
//! once an initialized property precedes the field. Before the fix this SDK
//! read constructor_args[index]: `readonly fee = 10n; count; readonly limit`
//! deployed with (1, 99) put count = 99 on chain, and the Own contract put
//! the BACKUP key in the `owner` state slot. A field with no seed source fell
//! through to `.int = 0`.
//!
//! The artifacts in `fixtures/f0182/` were compiled by the Go compiler from
//! the sources in packages/runar-go/sdk_f0182_state_ctor_param_index_test.go
//! (all six runnable compilers emit the same script and stateFields for them).
//!
//! Proves (once run under the CI Zig 0.16 toolchain): the Zig SDK seeds the
//! deployed locking script from ctorParamIndex for the base, owner/backup,
//! renamed, crossed, initializer-overridden and FixedArray-before shapes, and
//! refuses a field with neither initial value nor a valid ctorParamIndex, a
//! field carrying both, a FixedArray field with no initial value, and a
//! non-integer ctorParamIndex at load.
//! Does NOT prove: anything until CI runs it (not executed locally: the host
//! Zig 0.17.1 cannot build this package); other SDKs; on-chain behaviour.

const std = @import("std");
const types = @import("sdk_types.zig");
const contract_mod = @import("sdk_contract.zig");

const idx_json = @embedFile("fixtures/f0182/Idx.json");
const own_json = @embedFile("fixtures/f0182/Own.json");
const ren_json = @embedFile("fixtures/f0182/Ren.json");
const crs_json = @embedFile("fixtures/f0182/Crs.json");
const dflt_json = @embedFile("fixtures/f0182/Dflt.json");
const arr_json = @embedFile("fixtures/f0182/Arr.json");

const key_a = "02" ++ ("11" ** 32);
const key_b = "03" ++ ("22" ** 32);
const count_one_tail = "6a0100000000000000";

fn expectTail(json: []const u8, args: []const types.StateValue, tail: []const u8) !void {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, args);
    defer contract.deinit();
    const ls = try contract.getLockingScript();
    defer allocator.free(ls);
    try std.testing.expect(std.mem.endsWith(u8, ls, tail));
}

const one_99 = [_]types.StateValue{ .{ .int = 1 }, .{ .int = 99 } };

test "F-0182: the compiler declares ctorParamIndex" {
    const allocator = std.testing.allocator;
    var a = try types.RunarArtifact.fromJson(allocator, crs_json);
    defer a.deinit();
    try std.testing.expectEqual(@as(i32, 1), a.state_fields[0].index);
    try std.testing.expectEqual(@as(?i64, 1), a.state_fields[0].ctor_param_index);
    var b = try types.RunarArtifact.fromJson(allocator, arr_json);
    defer b.deinit();
    try std.testing.expectEqual(@as(?i64, null), b.state_fields[0].ctor_param_index);
    try std.testing.expectEqual(@as(i32, 2), b.state_fields[1].index);
    try std.testing.expectEqual(@as(?i64, 0), b.state_fields[1].ctor_param_index);
}

test "F-0182: state is seeded from ctorParamIndex" {
    try expectTail(idx_json, &one_99, count_one_tail);
    try expectTail(ren_json, &one_99, count_one_tail);
    // Crossed: parameter "count" seeds limit, parameter "x" seeds count.
    try expectTail(crs_json, &[_]types.StateValue{ .{ .int = 99 }, .{ .int = 1 } }, count_one_tail);
    try expectTail(dflt_json, &one_99, count_one_tail);
    // State order: slots[0], slots[1], count.
    try expectTail(arr_json, &one_99, "6a" ++ ("00" ** 16) ++ "0100000000000000");
    // PubKey state is serialized raw; n = 0 follows it.
    try expectTail(own_json, &[_]types.StateValue{ .{ .bytes = key_a }, .{ .bytes = key_b } }, "6a" ++ key_a ++ "0000000000000000");
}

fn initMutated(json: []const u8, mutate: *const fn (*types.RunarArtifact) void) !void {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();
    mutate(&artifact);
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &one_99);
    defer contract.deinit();
}

fn dropCpi(a: *types.RunarArtifact) void {
    a.state_fields[0].ctor_param_index = null;
}
fn cpiMinusOne(a: *types.RunarArtifact) void {
    a.state_fields[0].ctor_param_index = -1;
}
fn cpiTwo(a: *types.RunarArtifact) void {
    a.state_fields[0].ctor_param_index = 2;
}
fn arrBoth(a: *types.RunarArtifact) void {
    a.state_fields[0].ctor_param_index = 0;
}
fn arrNoInit(a: *types.RunarArtifact) void {
    const f = &a.state_fields[0];
    if (f.initial_array) |ia| {
        for (ia) |leaf| a.allocator.free(leaf);
        a.allocator.free(ia);
    }
    f.initial_array = null;
}

test "F-0182: a field with no declared seed source is refused" {
    try std.testing.expectError(error.UnseedableStateField, initMutated(idx_json, dropCpi));
    try std.testing.expectError(error.UnseedableStateField, initMutated(idx_json, cpiMinusOne));
    try std.testing.expectError(error.UnseedableStateField, initMutated(idx_json, cpiTwo));
    try std.testing.expectError(error.UnseedableStateField, initMutated(arr_json, arrBoth));
    try std.testing.expectError(error.UnseedableStateField, initMutated(arr_json, arrNoInit));
}

fn replaced(needle: []const u8, with: []const u8, json: []const u8) ![]u8 {
    const out = try std.mem.replaceOwned(u8, std.testing.allocator, json, needle, with);
    try std.testing.expect(!std.mem.eql(u8, out, json));
    return out;
}

test "F-0182: both initialValue and ctorParamIndex is refused" {
    // Idx's count has ctorParamIndex 0; give it an initialValue as well.
    const j = try replaced("\"ctorParamIndex\": 0", "\"ctorParamIndex\": 0, \"initialValue\": 0", idx_json);
    defer std.testing.allocator.free(j);
    var artifact = try types.RunarArtifact.fromJson(std.testing.allocator, j);
    defer artifact.deinit();
    try std.testing.expectError(
        error.UnseedableStateField,
        contract_mod.RunarContract.init(std.testing.allocator, &artifact, &one_99),
    );
}

test "F-0182: a non-integer ctorParamIndex is refused at load" {
    for ([_][]const u8{ "1.5", "\"0\"", "true" }) |bad| {
        const with = try std.fmt.allocPrint(std.testing.allocator, "\"ctorParamIndex\": {s}", .{bad});
        defer std.testing.allocator.free(with);
        const j = try replaced("\"ctorParamIndex\": 0", with, idx_json);
        defer std.testing.allocator.free(j);
        try std.testing.expectError(error.InvalidArtifact, types.RunarArtifact.fromJson(std.testing.allocator, j));
    }
}
